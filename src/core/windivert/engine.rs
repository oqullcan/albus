//! WinDivert packet engine with the Linux eBPF manager's lifecycle surface.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::{self, JoinHandle};
use tracing::{debug, info, warn};

use super::api::{self, Handle, WinDivertAddress};

use super::packet::{build_fake, clamp_mss, is_tls_client_hello, parse_tcp, parse_udp, FakePacket};

/// A poisoned live-config lock must not kill the packet loop: the guarded data
/// is a plain config snapshot, so the inner value is still safe to use.
fn live_config_read(live: &RwLock<LiveConfig>) -> RwLockReadGuard<'_, LiveConfig> {
    live.read().unwrap_or_else(|e| e.into_inner())
}

fn live_config_write(live: &RwLock<LiveConfig>) -> RwLockWriteGuard<'_, LiveConfig> {
    live.write().unwrap_or_else(|e| e.into_inner())
}
use crate::core::autottl::AutoTtlEstimator;
use crate::core::firewall::{
    kill_switch_active, network_lockdown_active, quic_blocked, stun_blocked,
};
use crate::dns::server::DnsServer;

/// Kept so the Windows manager has the same public surface as the Linux one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReaderState {
    pub complete: bool,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct PacketManagerConfig {
    pub mss: u16,
    pub min_mss: u16,
    pub restore_mss: u16,
    pub restore_after_bytes: u32,
    pub ports: Vec<u16>,
    pub exclude_ips: Vec<Ipv4Addr>,
    pub exclude_ips_v6: Vec<Ipv6Addr>,
    pub cgroup_path: String,
    pub fake_ttl: u8,
    pub fake_sni: Option<String>,
    pub fake_bad_checksum: bool,
    pub pqc: bool,
    pub auto_ttl_estimator: AutoTtlEstimator,
}

/// Values the packet loop reads per packet (hot-reloadable fields).
#[derive(Clone)]
struct LiveConfig {
    mss: u16,
    min_mss: u16,
    restore_mss: u16,
    restore_after_bytes: u32,
    ports: HashSet<u16>,
    exclude_ips: HashSet<IpAddr>,
    fallback_ttl: u8,
    bad_checksum: bool,
    fake_payloads: Vec<Vec<u8>>,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
struct FlowKey {
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
}

/// Hard cap on tracked TCP flows in the packet worker. Without this bound a
/// permanent entry was created for every distinct outbound 4-tuple, growing for
/// the whole service lifetime. When full, completed (`done`) flows are evicted
/// first (least-recently-used among them); if none are completed, the
/// least-recently-used active flow is evicted. This keeps the elevated engine's
/// memory bounded regardless of how many distinct tuples it observes.
const MAX_FLOWS: usize = 4096;

#[derive(Default)]
struct FlowState {
    bytes: u64,
    done: bool,
    /// Monotonic recency stamp set on every touch; used for deterministic LRU
    /// eviction once `MAX_FLOWS` is reached.
    last_seen: u64,
}

/// Remove one entry when the flow map is full. Completed flows are preferred
/// victims; within that class (and otherwise among all flows) the entry with
/// the oldest `last_seen` stamp is chosen, making eviction deterministic.
fn evict_flow(flows: &mut HashMap<FlowKey, FlowState>) {
    let victim = flows
        .iter()
        .min_by_key(|(_, s)| (if s.done { 0u8 } else { 1u8 }, s.last_seen))
        .map(|(key, _)| *key);
    if let Some(key) = victim {
        flows.remove(&key);
    }
}

/// Record a touch of `key` at recency `tick`, evicting first when the map is at
/// capacity. Returns the (mutable) state so callers can keep updating bytes /
/// decoy flags exactly as before.
fn touch_flow(flows: &mut HashMap<FlowKey, FlowState>, key: FlowKey, tick: u64) -> &mut FlowState {
    if !flows.contains_key(&key) && flows.len() >= MAX_FLOWS {
        evict_flow(flows);
    }
    let state = flows.entry(key).or_default();
    state.last_seen = tick;
    state
}

/// MSS to write into a SYN option. Under the byte budget we keep the jittered
/// low value; once the budget is exhausted we restore the normal MSS
/// (`restore_mss`, or 1460 when configured as auto). This is the WinDivert
/// counterpart of the eBPF manager's post-threshold TCP_MAXSEG restore.
fn mss_for_flow(bytes: u64, threshold: u32, jitter_mss: u16, restore_mss: u16) -> u16 {
    if bytes >= threshold as u64 {
        if restore_mss == 0 {
            1460
        } else {
            restore_mss
        }
    } else {
        jitter_mss
    }
}

/// Owns the WinDivert handle shared with the poll thread.
struct HandleGuard {
    handle: Handle,
    api: &'static api::Api,
}
unsafe impl Send for HandleGuard {}
unsafe impl Sync for HandleGuard {}
impl Drop for HandleGuard {
    fn drop(&mut self) {
        self.api.close(self.handle);
    }
}

pub struct PacketManager {
    cfg: PacketManagerConfig,
    readers: ReaderState,
    running: Arc<AtomicBool>,
    live: Option<Arc<RwLock<LiveConfig>>>,
    handle: Option<Arc<HandleGuard>>,
    worker: Option<JoinHandle<()>>,
}

impl PacketManager {
    pub fn new(cfg: PacketManagerConfig) -> Self {
        Self {
            cfg,
            readers: ReaderState::default(),
            running: Arc::new(AtomicBool::new(false)),
            live: None,
            handle: None,
            worker: None,
        }
    }

    pub fn readers_complete(&self) -> bool {
        self.readers.complete
    }

    pub fn reader_count(&self) -> usize {
        self.readers.count
    }

    pub fn reader_state(&self) -> ReaderState {
        self.readers
    }

    /// Builds a filter capturing only traffic this engine can act on.
    fn filter(cfg: &PacketManagerConfig) -> String {
        Self::filter_with_lockdown(cfg, network_lockdown_active())
    }

    /// `lockdown` is passed in so the policy can be tested without touching the
    /// process-wide atomic. When it is active the engine must capture TCP 80/443
    /// too, otherwise its drop loop cannot enforce the fail-closed policy.
    fn filter_with_lockdown(cfg: &PacketManagerConfig, lockdown: bool) -> String {
        let mut terms: Vec<String> = cfg
            .ports
            .iter()
            .map(|p| format!("(tcp.DstPort == {0} or tcp.SrcPort == {0})", p))
            .collect();
        if lockdown {
            // 443 may already be in `ports`, but 80 and the "whenever lockdown is
            // active" semantics must not depend on the configured port list.
            terms.push("(tcp.DstPort == 80 or tcp.DstPort == 443)".to_string());
        }
        if quic_blocked() || kill_switch_active() {
            terms.push("(udp.DstPort == 443)".to_string());
        }
        if stun_blocked() {
            terms.push("(udp.DstPort == 3478 or udp.DstPort == 5349)".to_string());
        }
        // DNS is always captured: the kill switch needs it and overhead is negligible.
        terms.push("(udp.DstPort == 53 or udp.SrcPort == 53)".to_string());
        terms.push(
            "(tcp.DstPort == 53 or tcp.SrcPort == 53 or tcp.DstPort == 853 or tcp.SrcPort == 853)"
                .to_string(),
        );
        format!("({})", terms.join(" or "))
    }

    fn build_live(cfg: &PacketManagerConfig) -> LiveConfig {
        let fake_payloads: Vec<Vec<u8>> = match cfg.fake_sni.as_deref() {
            Some(sni) if !sni.is_empty() && sni != "www.google.com" => {
                vec![crate::core::fake::clienthello::build_fake_client_hello_opts(sni, cfg.pqc)]
            }
            _ => crate::core::fake::sni::DEFAULT_DECOY_SNI_POOL
                .iter()
                .map(|&s| crate::core::fake::clienthello::build_fake_client_hello_opts(s, cfg.pqc))
                .collect(),
        };
        let mut exclude_ips: HashSet<IpAddr> =
            cfg.exclude_ips.iter().map(|ip| IpAddr::V4(*ip)).collect();
        exclude_ips.extend(cfg.exclude_ips_v6.iter().map(|ip| IpAddr::V6(*ip)));

        LiveConfig {
            mss: cfg.mss,
            min_mss: cfg.min_mss,
            restore_mss: cfg.restore_mss,
            restore_after_bytes: cfg.restore_after_bytes,
            ports: cfg.ports.iter().copied().collect(),
            exclude_ips,
            fallback_ttl: cfg.fake_ttl,
            bad_checksum: cfg.fake_bad_checksum,
            fake_payloads,
        }
    }

    /// Opens WinDivert and starts the packet loop; open failure is fatal.
    pub fn start(
        &mut self,
        dns_server: Option<Arc<DnsServer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let api = api::api()?;
        let filter = Self::filter(&self.cfg);
        info!(filter = %filter, "opening WinDivert NETWORK layer");
        let handle = api.open(&filter)?;
        api.set_queue_length(handle, 8192);
        let guard = Arc::new(HandleGuard { handle, api });

        let live = Arc::new(RwLock::new(Self::build_live(&self.cfg)));
        self.live = Some(live.clone());

        self.running.store(true, Ordering::SeqCst);
        let running = self.running.clone();
        let worker_handle = guard.clone();
        let estimator = self.cfg.auto_ttl_estimator.clone();

        info!(
            mss = self.cfg.mss,
            min_mss = self.cfg.min_mss,
            ports = ?self.cfg.ports,
            fake_sni = ?self.cfg.fake_sni,
            bad_checksum = self.cfg.fake_bad_checksum,
            pqc = self.cfg.pqc,
            "WinDivert DPI bypass engine active"
        );

        let handle = thread::Builder::new()
            .name("albus-windivert".into())
            .spawn(move || {
                // Auto-TTL and DNS reverse lookup are async, so the worker needs a runtime.
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
                    .ok();
                let _enter = rt.as_ref().map(|r| r.enter());
                let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
                let mut decoy_idx: usize = 0;
                let mut tick: u64 = 0;
                let mut buf = vec![0u8; 65535];

                while running.load(Ordering::Relaxed) {
                    tick = tick.wrapping_add(1);
                    let mut addr = WinDivertAddress::zeroed();
                    let n = match api.recv(worker_handle.handle, &mut buf, &mut addr) {
                        Ok(n) => n,
                        Err(e) => {
                            if !running.load(Ordering::Relaxed) {
                                break;
                            }
                            warn!("WinDivertRecv failed: {}", e);
                            thread::sleep(std::time::Duration::from_millis(10));
                            continue;
                        }
                    };
                    if n == 0 || n > buf.len() {
                        continue;
                    }
                    let packet = &mut buf[..n];
                    let outbound = addr.outbound();
                    let loopback = addr.loopback();
                    let (
                        cfg_mss,
                        cfg_min_mss,
                        cfg_restore_mss,
                        threshold,
                        cfg_ttl,
                        bad_cs,
                        payloads,
                        excluded,
                    ) = {
                        let g = live_config_read(&live);
                        (
                            g.mss,
                            g.min_mss,
                            g.restore_mss,
                            g.restore_after_bytes,
                            g.fallback_ttl,
                            g.bad_checksum,
                            g.fake_payloads.clone(),
                            g.exclude_ips.clone(),
                        )
                    };
                    let ports = live_config_read(&live).ports.clone();

                    // Loopback is exempt so the local DoH listener can reach 127.0.0.1:53.
                    let mut drop = false;
                    if !loopback {
                        if let Some(u) = parse_udp(packet) {
                            if outbound && quic_blocked() && u.dst_port == 443 {
                                debug!("dropping outbound UDP/443");
                                drop = true;
                            }
                            if outbound
                                && stun_blocked()
                                && (u.dst_port == 3478 || u.dst_port == 5349)
                            {
                                debug!("dropping STUN datagram");
                                drop = true;
                            }
                            if kill_switch_active() && (u.dst_port == 53 || u.src_port == 53) {
                                debug!("dropping non-loopback plaintext DNS");
                                drop = true;
                            }
                        }
                        if let Some(t) = parse_tcp(packet) {
                            if kill_switch_active()
                                && (t.dst_port == 53
                                    || t.src_port == 53
                                    || t.dst_port == 853
                                    || t.src_port == 853)
                            {
                                debug!("dropping plaintext DNS over TCP");
                                drop = true;
                            }
                            if outbound
                                && network_lockdown_active()
                                && (t.dst_port == 80 || t.dst_port == 443)
                            {
                                debug!("dropping outbound web traffic (lockdown)");
                                drop = true;
                            }
                        }
                    }
                    if drop {
                        debug!(len = n, "dropping packet by albus policy");
                        continue; // not re-injected => dropped
                    }

                    if let Some(t) = parse_tcp(packet) {
                        let target_port = if outbound {
                            ports.contains(&t.dst_port)
                        } else {
                            ports.contains(&t.src_port)
                        };
                        if target_port
                            && !excluded.contains(&t.dst_ip)
                            && (t.is_syn() || t.is_syn_ack())
                        {
                            // Both directions of a connection share one flow so a
                            // SYN-ACK can observe bytes recorded outbound.
                            let forward = FlowKey {
                                src: t.src_ip,
                                sport: t.src_port,
                                dst: t.dst_ip,
                                dport: t.dst_port,
                            };
                            let reverse = FlowKey {
                                src: t.dst_ip,
                                sport: t.dst_port,
                                dst: t.src_ip,
                                dport: t.src_port,
                            };
                            let bytes = flows
                                .get(&forward)
                                .or_else(|| flows.get(&reverse))
                                .map(|s| s.bytes)
                                .unwrap_or(0);
                            let jitter = if t.seq % 8 == 0 { cfg_min_mss } else { cfg_mss };
                            let restored = bytes >= threshold as u64;
                            let new_mss = mss_for_flow(bytes, threshold, jitter, cfg_restore_mss);
                            if let Some((old, new)) = clamp_mss(packet, new_mss) {
                                addr.set_checksum_flags(!t.ipv6, true, false);
                                debug!(old, new, restored, "MSS written");
                            }
                        }
                    }

                    let mut fake: Option<FakePacket> = None;
                    if outbound {
                        if let Some(t) = parse_tcp(packet) {
                            if ports.contains(&t.dst_port)
                                && !excluded.contains(&t.dst_ip)
                                && t.payload_len > 0
                            {
                                let key = FlowKey {
                                    src: t.src_ip,
                                    sport: t.src_port,
                                    dst: t.dst_ip,
                                    dport: t.dst_port,
                                };
                                let state = touch_flow(&mut flows, key, tick);
                                state.bytes = state.bytes.saturating_add(t.payload_len as u64);
                                if state.bytes >= threshold as u64 {
                                    state.done = true;
                                }
                                if !state.done
                                    && is_tls_client_hello(t.payload(packet))
                                    && !payloads.is_empty()
                                {
                                    let payload = &payloads[decoy_idx % payloads.len()];
                                    decoy_idx = decoy_idx.wrapping_add(1);
                                    let ttl = match t.dst_ip {
                                        IpAddr::V4(v4) => estimator.get_ttl(v4),
                                        IpAddr::V6(_) => cfg_ttl,
                                    };
                                    fake = build_fake(packet, payload, ttl, bad_cs);
                                    state.done = true;

                                    let mut dst_desc = format!("{}:{}", t.dst_ip, t.dst_port);
                                    if let (Some(server), Some(rt)) = (&dns_server, &rt) {
                                        if let IpAddr::V4(v4) = t.dst_ip {
                                            if let Some(domain) = rt.block_on(server.pop_domain(v4))
                                            {
                                                dst_desc = format!("{}:{}", domain, t.dst_port);
                                            }
                                        }
                                    }
                                    info!(
                                        event = "inject",
                                        dst = %dst_desc,
                                        seq = t.seq,
                                        ttl,
                                        bad_cs,
                                        "fake ClientHello injected"
                                    );
                                }
                            }
                        }
                    }

                    if let Some(f) = fake {
                        let mut fake_addr = addr;
                        fake_addr.set_impostor(true);
                        fake_addr.set_checksum_flags(!addr.ipv6(), f.tcp_checksum_valid, false);
                        if let Err(e) = api.send(worker_handle.handle, &f.bytes, &fake_addr) {
                            warn!("failed to inject decoy packet: {}", e);
                        }
                    }

                    if let Err(e) = api.send(worker_handle.handle, packet, &addr) {
                        debug!("failed to reinject captured packet: {}", e);
                    }
                }
                debug!("WinDivert packet loop exiting");
            })?;

        self.worker = Some(handle);
        self.handle = Some(guard);
        self.readers = ReaderState {
            complete: true,
            count: 1,
        };
        Ok(())
    }

    /// Live-updates map-backed fields; decoy payload and injector flags stay fixed.
    pub fn reload_maps(
        &mut self,
        new_cfg: &PacketManagerConfig,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(live) = self.live.as_ref() else {
            return Err("WinDivert engine not started yet — start before reload".into());
        };
        {
            let mut g = live_config_write(live);
            g.mss = new_cfg.mss;
            g.min_mss = new_cfg.min_mss;
            g.restore_mss = new_cfg.restore_mss;
            g.restore_after_bytes = new_cfg.restore_after_bytes;
            g.ports = new_cfg.ports.iter().copied().collect();
        }
        self.cfg = new_cfg.clone();
        info!(
            mss = new_cfg.mss,
            ports = ?new_cfg.ports,
            "WinDivert runtime configuration reloaded"
        );
        Ok(())
    }

    pub fn stop(&mut self) {
        if !self.running.swap(false, Ordering::SeqCst) {
            return;
        }
        info!("Stopping WinDivert engine");
        if let Some(h) = self.handle.as_ref() {
            self_handle_shutdown(h);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.handle = None;
        self.live = None;
        self.readers = ReaderState::default();
        info!("WinDivert engine stopped");
    }
}

fn self_handle_shutdown(guard: &Arc<HandleGuard>) {
    guard.api.shutdown(guard.handle);
}

impl Drop for PacketManager {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_live_config_lock_is_recovered_without_panicking() {
        let live = RwLock::new(PacketManager::build_live(&cfg()));
        let poison = std::panic::catch_unwind(|| {
            let _guard = live.write().expect("poisoning test");
            panic!("poison the config lock");
        });
        assert!(poison.is_err());
        assert!(live.is_poisoned());

        assert_eq!(live_config_read(&live).mss, 88);
        live_config_write(&live).mss = 500;
        assert_eq!(live_config_read(&live).mss, 500);
    }

    fn cfg() -> PacketManagerConfig {
        PacketManagerConfig {
            mss: 88,
            min_mss: 64,
            restore_mss: 0,
            restore_after_bytes: 600,
            ports: vec![443, 8443],
            exclude_ips: vec!["9.9.9.9".parse().unwrap()],
            exclude_ips_v6: vec![],
            cgroup_path: "/sys/fs/cgroup".into(),
            fake_ttl: 8,
            fake_sni: None,
            fake_bad_checksum: false,
            pqc: true,
            auto_ttl_estimator: AutoTtlEstimator::new(
                crate::core::autottl::AutoTtlConfig::default(),
            ),
        }
    }

    #[test]
    fn filter_covers_target_ports_and_dns() {
        let f = PacketManager::filter(&cfg());
        assert!(f.contains("tcp.DstPort == 443"));
        assert!(f.contains("tcp.SrcPort == 8443"));
        assert!(f.contains("udp.DstPort == 53"));
        assert!(f.contains("tcp.DstPort == 853"));
    }

    #[test]
    fn lockdown_filter_captures_tcp_web_ports() {
        let mut no_ports = cfg();
        no_ports.ports = Vec::new();

        let idle = PacketManager::filter_with_lockdown(&no_ports, false);
        assert!(
            !idle.contains("tcp.DstPort == 80"),
            "without lockdown port 80 need not be captured: {}",
            idle
        );

        let locked = PacketManager::filter_with_lockdown(&no_ports, true);
        assert!(
            locked.contains("tcp.DstPort == 80") && locked.contains("tcp.DstPort == 443"),
            "an active lockdown must capture TCP 80/443 so the drop loop can enforce it: {}",
            locked
        );
    }

    #[test]
    fn live_config_uses_exclusion_and_decoy_pool() {
        let live = PacketManager::build_live(&cfg());
        assert!(live
            .exclude_ips
            .contains(&IpAddr::V4("9.9.9.9".parse().unwrap())));
        assert!(live.ports.contains(&443));
        assert!(!live.fake_payloads.is_empty());
        assert!(!live.bad_checksum);
    }

    #[test]
    fn mss_is_restored_after_byte_budget() {
        assert_eq!(mss_for_flow(0, 600, 88, 1460), 88);
        assert_eq!(mss_for_flow(599, 600, 88, 1460), 88);
        assert_eq!(mss_for_flow(600, 600, 88, 1460), 1460);
        assert_eq!(mss_for_flow(2048, 600, 64, 1200), 1200);
    }

    #[test]
    fn restore_mss_zero_uses_default_1460() {
        assert_eq!(mss_for_flow(10_000, 600, 88, 0), 1460);
    }

    #[test]
    fn live_config_carries_restore_mss() {
        let mut c = cfg();
        c.restore_mss = 1200;
        c.restore_after_bytes = 900;
        let live = PacketManager::build_live(&c);
        assert_eq!(live.restore_mss, 1200);
        assert_eq!(live.restore_after_bytes, 900);
    }

    /// Build a distinct outbound 4-tuple for index `n`.
    fn flow_key(n: u32) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            sport: n as u16,
            dst: IpAddr::V4(Ipv4Addr::new(93, 184, 216, (n & 0xff) as u8)),
            dport: 443,
        }
    }

    #[test]
    fn flows_map_stays_capped_under_many_distinct_flows() {
        let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
        // Feed well over the cap with distinct tuples, as a hostile local
        // process generating many outbound data segments would.
        let total = MAX_FLOWS * 2 + 37;
        for n in 0..total {
            touch_flow(&mut flows, flow_key(n as u32), n as u64);
        }
        assert_eq!(
            flows.len(),
            MAX_FLOWS,
            "flow map must stay bounded at MAX_FLOWS regardless of distinct-tuple count"
        );
    }

    #[test]
    fn completed_flows_are_evicted_before_active_flows() {
        let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
        // Fill to capacity: the lower half is completed (`done`) with older
        // recency stamps, the upper half is still active.
        for i in 0..MAX_FLOWS {
            let state = touch_flow(&mut flows, flow_key(i as u32), i as u64);
            if i < MAX_FLOWS / 2 {
                state.done = true;
            }
        }

        // Inserting one more distinct flow forces an eviction. The least-
        // recently-used completed flow (index 0) must be the victim; every
        // active flow must survive.
        let newcomer = flow_key(MAX_FLOWS as u32);
        touch_flow(&mut flows, newcomer, MAX_FLOWS as u64);

        assert_eq!(flows.len(), MAX_FLOWS);
        assert!(
            !flows.contains_key(&flow_key(0)),
            "the least-recently-used completed flow should be evicted first"
        );
        assert!(flows.contains_key(&newcomer));
        for i in MAX_FLOWS / 2..MAX_FLOWS {
            assert!(
                flows.contains_key(&flow_key(i as u32)),
                "active flow {} must not be evicted while completed flows exist",
                i
            );
        }
    }

    #[test]
    fn manager_starts_unstarted() {
        let mut m = PacketManager::new(cfg());
        assert!(!m.readers_complete());
        assert_eq!(m.reader_count(), 0);
        assert!(
            m.reload_maps(&cfg()).is_err(),
            "reload before start must fail"
        );
    }
}
