//! lifecycle orchestrator coordinating doh dns proxy, iptables filtering, and ebpf desync engine.

use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
#[cfg(windows)]
use tokio::sync::watch;
use tracing::{error, info, warn};

/// Bounded DNS restore retries: a transient failure must not strand the host
/// resolver pointed at a listener that is about to be torn down.
const DNS_RESTORE_ATTEMPTS: usize = 3;
const DNS_RESTORE_RETRY_DELAY: Duration = Duration::from_millis(50);
/// Real (bounded) window during which the listener genuinely stays up after a
/// failed restore, so in-flight queries can finish before process exit.
const DNS_RESTORE_GRACE: Duration = Duration::from_millis(250);

#[cfg(test)]
mod restore_hook {
    use std::cell::RefCell;

    type RestoreHook = Box<dyn Fn() -> Result<(), String>>;

    thread_local! {
        /// Test-only replacement for the platform DNS restore. Each unit test
        /// runs on its own thread, so hooks cannot leak between tests.
        pub(super) static RESTORE: RefCell<Option<RestoreHook>> =
            const { RefCell::new(None) };
    }
}

fn restore_system_dns_once() -> Result<(), String> {
    #[cfg(test)]
    {
        if let Some(outcome) =
            restore_hook::RESTORE.with(|slot| slot.borrow().as_ref().map(|f| (f.as_ref())()))
        {
            return outcome;
        }
    }
    restore_system_dns().map_err(|e| e.to_string())
}

/// Generic bounded retry: `op` is attempted at most `attempts` times and
/// `backoff` runs only between attempts. Kept generic so tests need no sleeping.
fn retry_with_backoff<T, E, F, S>(attempts: usize, mut op: F, mut backoff: S) -> Result<T, E>
where
    F: FnMut() -> Result<T, E>,
    S: FnMut(),
{
    debug_assert!(attempts >= 1);
    let mut last = None;
    for attempt in 1..=attempts {
        match op() {
            Ok(value) => return Ok(value),
            Err(e) => {
                last = Some(e);
                if attempt < attempts {
                    backoff();
                }
            }
        }
    }
    Err(last.expect("at least one attempt was made"))
}

fn restore_dns_with_retry() -> Result<(), String> {
    retry_with_backoff(DNS_RESTORE_ATTEMPTS, restore_system_dns_once, || {
        std::thread::sleep(DNS_RESTORE_RETRY_DELAY)
    })
}

#[cfg(unix)]
const ENGINE_NAME: &str = "eBPF sock_ops";
#[cfg(windows)]
const ENGINE_NAME: &str = "WinDivert";

use crate::app::config::Config;
use crate::core::autottl::{AutoTtlConfig, AutoTtlEstimator};
use crate::core::ebpf::{has_service_privileges, PacketManager, PacketManagerConfig};
use crate::core::firewall::{
    block_quic, block_stun, disable_kill_switch, disable_network_lockdown, enable_kill_switch,
    enable_network_lockdown, unblock_quic, unblock_stun,
};
use crate::dns::{
    extract_upstream_ips, extract_upstream_ips_v6, restore_system_dns, set_system_dns, DnsServer,
};

pub struct Engine {
    cfg: Config,
    dns_server: Option<Arc<DnsServer>>,
    bpf_manager: PacketManager,
    applied_quic: bool,
    applied_stun: bool,
    applied_kill: bool,
    applied_dns: bool,
    #[cfg(windows)]
    stop_rx: Option<watch::Receiver<bool>>,
    #[cfg(windows)]
    ready_tx: Option<watch::Sender<bool>>,
}

impl Engine {
    pub fn new(cfg: Config) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        cfg.validate()?;
        let exclude_ips = if cfg.doh_enabled {
            extract_upstream_ips(&cfg.doh_upstream, &cfg.doh_bootstrap_ips)
        } else {
            Vec::new()
        };
        let exclude_ips_v6 = if cfg.doh_enabled {
            extract_upstream_ips_v6(&cfg.doh_upstream, &[])
        } else {
            Vec::new()
        };

        let auto_ttl_config = AutoTtlConfig {
            enabled: cfg.auto_ttl,
            default_ttl: cfg.fake_ttl,
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl,
        };
        let auto_ttl_estimator = AutoTtlEstimator::new(auto_ttl_config);

        let bpf_cfg = PacketManagerConfig {
            mss: cfg.mss,
            min_mss: cfg.min_mss,
            restore_mss: cfg.restore_mss,
            restore_after_bytes: cfg.restore_after_bytes,
            ports: cfg.ports.clone(),
            exclude_ips,
            exclude_ips_v6,
            cgroup_path: cfg.cgroup_path.clone(),
            fake_ttl: cfg.fake_ttl,
            fake_sni: cfg.fake_sni.clone(),
            fake_bad_checksum: cfg.fake_bad_checksum,
            pqc: cfg.pqc,
            auto_ttl_estimator,
        };

        let dns_server = if cfg.doh_enabled {
            Some(Arc::new(DnsServer::new_with_policies(
                &cfg.doh_upstream,
                &cfg.doh_bootstrap_ips,
                cfg.block_ipv6,
                cfg.dnssec,
                cfg.pqc,
                cfg.pq_policy,
                cfg.ech_policy,
            )?))
        } else {
            None
        };

        let bpf_manager = PacketManager::new(bpf_cfg);

        Ok(Self {
            cfg,
            dns_server,
            bpf_manager,
            applied_quic: false,
            applied_stun: false,
            applied_kill: false,
            applied_dns: false,
            #[cfg(windows)]
            stop_rx: None,
            #[cfg(windows)]
            ready_tx: None,
        })
    }

    /// Windows service stop channel; shutdown remains the single cleanup path.
    #[cfg(windows)]
    pub fn set_stop_receiver(&mut self, rx: watch::Receiver<bool>) {
        self.stop_rx = Some(rx);
    }

    /// Handle used by the SCM control code 128 (Flush Cache).
    #[cfg(windows)]
    pub fn dns_handle(&self) -> Option<Arc<DnsServer>> {
        self.dns_server.clone()
    }

    /// Signals SCM readiness once the engine loop is up.
    #[cfg(windows)]
    pub fn set_ready_sender(&mut self, tx: watch::Sender<bool>) {
        self.ready_tx = Some(tx);
    }

    pub async fn run(&mut self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !has_service_privileges() {
            #[cfg(unix)]
            {
                return Err("root or the albus service user required — run with sudo".into());
            }
            #[cfg(windows)]
            {
                return Err(
                    "Administrator required (WinDivert driver + port 53) — run elevated".into(),
                );
            }
        }

        // Restore DNS left behind by an unclean previous run.
        #[cfg(windows)]
        match crate::dns::cleanup_system_dns() {
            Ok(true) => info!("restored a stale DNS configuration left by a previous run"),
            Ok(false) => {}
            Err(e) => warn!("could not check for a stale DNS snapshot: {}", e),
        }

        if self.cfg.block_quic {
            match block_quic() {
                Ok(()) => self.applied_quic = true,
                Err(e) => warn!(
                    "QUIC (UDP 443) block NOT installed ({}). DPI evasion is degraded, \
                     but DNS confidentiality is unaffected; continuing.",
                    e
                ),
            }
        }
        if self.cfg.block_stun {
            match block_stun() {
                Ok(()) => self.applied_stun = true,
                Err(e) => warn!(
                    "WebRTC STUN block NOT installed ({}). Browser IP leakage \
                     protection is unavailable; continuing.",
                    e
                ),
            }
        }

        // Kill-switch is fail-closed: abort before touching DNS if the rule cannot be installed.
        if self.cfg.kill_switch {
            match enable_kill_switch() {
                Ok(()) => self.applied_kill = true,
                Err(e) => {
                    // Undo partial install so no kill-switch rules leak on exit.
                    if let Err(ce) = disable_kill_switch() {
                        warn!(
                            "kill-switch rollback after a failed install also failed ({}): \
                             residual DROP rules may remain",
                            ce
                        );
                    }
                    return Err(format!(
                        "DNS kill-switch requested but the packet filter refused the rule \
                         ({}). Refusing to start and claim plaintext DNS is blocked when \
                         it is not. Your DNS configuration is unchanged.",
                        e
                    )
                    .into());
                }
            }
        }

        if let Some(ref dns) = self.dns_server {
            dns.start().await?;
            if let Err(e) = set_system_dns() {
                // full revert: resolvectl links may already be pointed at loopback
                crate::dns::system::revert_resolvectl_dns();
                let _ = restore_system_dns();
                dns.stop();
                self.cleanup_firewall_only();
                return Err(format!("failed to configure /etc/resolv.conf: {}", e).into());
            }
            self.applied_dns = true;
            info!(event = "dns", "encrypted DNS active");
        }

        match self.bpf_manager.start(self.dns_server.clone()) {
            Ok(_) => {
                let complete = self.bpf_manager.readers_complete();
                let readers = self.bpf_manager.reader_count();
                if complete {
                    info!(
                        readers = readers,
                        "{} DPI bypass engine active", ENGINE_NAME
                    );
                } else {
                    warn!(
                        readers = readers,
                        "{} DEGRADED — perf readers missing on some CPUs; decoy injection may miss flows",
                        ENGINE_NAME
                    );
                }
            }
            Err(e) => {
                // On Windows the packet engine is the firewall; refusing avoids unenforced policy.
                #[cfg(windows)]
                if self.cfg.kill_switch {
                    if self.applied_dns {
                        crate::dns::system::revert_resolvectl_dns();
                        let _ = restore_system_dns();
                        if let Some(ref dns) = self.dns_server {
                            dns.stop();
                        }
                        self.applied_dns = false;
                    }
                    self.cleanup_firewall_only();
                    return Err(format!(
                        "WinDivert unavailable ({}) with kill-switch enabled; refusing to start. \
                         DNS and policy rolled back.",
                        e
                    )
                    .into());
                }
                warn!(
                    "{} engine unavailable ({}); DNS stays active, DPI bypass off",
                    ENGINE_NAME, e
                );
                if self.cfg.network_lockdown {
                    // Last defence: install an OS-enforced block. On Windows this
                    // programs Windows Firewall rules (not just an AtomicBool whose
                    // only reader is the packet loop that failed to start); on Linux
                    // it installs the existing iptables DROP rules. A failure is
                    // fatal so we never signal readiness with an unenforced policy.
                    match enable_network_lockdown() {
                        Ok(()) => info!("fail-closed network lockdown installed; running DNS-only"),
                        Err(e) => {
                            self.cleanup_firewall_only();
                            return Err(format!(
                                "no DPI engine and no OS-enforced lockdown ({}); \
                                 refusing to report ready",
                                e
                            )
                            .into());
                        }
                    }
                } else {
                    warn!("network_lockdown OFF — no DPI bypass; use --network-lockdown for fail-closed mode");
                }
            }
        }

        // Signal SCM readiness once the loop is up (or DNS-only fallback).
        #[cfg(windows)]
        if let Some(ready) = self.ready_tx.as_ref() {
            let _ = ready.send(true);
        }

        info!("albus is running — press Ctrl+C to stop");

        #[cfg(unix)]
        {
            let mut sigterm = signal(SignalKind::terminate())?;
            let mut sigusr1 = signal(SignalKind::user_defined1())?;
            let mut sighup = signal(SignalKind::hangup())?;

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        info!("Ctrl+C received, shutting down...");
                        break;
                    }
                    _ = sigterm.recv() => {
                        info!("SIGTERM received, shutting down...");
                        break;
                    }
                    _ = sigusr1.recv() => {
                        if let Some(ref dns) = self.dns_server {
                            dns.flush_cache();
                        }
                    }
                    _ = sighup.recv() => {
                        info!("SIGHUP — reloading maps (firewall/DNS need restart)");
                        self.reload_config();
                    }
                }
            }
        }

        // Windows has no SIGHUP/SIGUSR1; Ctrl+C is the shutdown signal.
        #[cfg(windows)]
        {
            loop {
                if let Some(stop_rx) = self.stop_rx.as_mut() {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            info!("Ctrl+C received, shutting down...");
                            break;
                        }
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                info!("service stop signal received, shutting down...");
                                break;
                            }
                        }
                    }
                } else if tokio::signal::ctrl_c().await.is_ok() {
                    info!("Ctrl+C received, shutting down...");
                    break;
                }
            }
        }

        // Fail closed: a DNS restore failure must surface to the caller instead
        // of being hidden behind a successful return.
        self.shutdown()?;
        Ok(())
    }

    // Hot-reload map-backed fields only; commit memory after the kernel accepts them.
    pub fn reload_config(&mut self) {
        let new_cfg = Config::load_or_default();
        if let Err(e) = new_cfg.validate() {
            warn!("ignoring invalid reloaded config: {}", e);
            return;
        }
        if let Err(e) = self.apply_reload(&new_cfg) {
            warn!(
                "Failed to reload eBPF maps dynamically: {} — keeping the previous \
                 configuration in memory (the kernel rejected the new one)",
                e
            );
        }
    }

    /// Applies `new_cfg` after the kernel accepts every map push.
    fn apply_reload(
        &mut self,
        new_cfg: &Config,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!(
            "Reloading eBPF maps from {}",
            Config::default_config_path().display()
        );

        if new_cfg.kill_switch != self.cfg.kill_switch
            || new_cfg.block_quic != self.cfg.block_quic
            || new_cfg.block_stun != self.cfg.block_stun
            || new_cfg.doh_enabled != self.cfg.doh_enabled
            || new_cfg.block_ipv6 != self.cfg.block_ipv6
            || new_cfg.cgroup_path != self.cfg.cgroup_path
            || new_cfg.network_lockdown != self.cfg.network_lockdown
        {
            warn!("firewall/DNS-affecting options changed — restart albus to apply (hot-reload skipped for those)");
        }

        let restart_only = Self::restart_only_fields(&self.cfg, new_cfg);
        if !restart_only.is_empty() {
            warn!(
                "injector-payload options changed ({}): restart albus to apply — these \
                 are captured by value at start and no live reload can change them",
                restart_only.join(", ")
            );
        }

        let exclude_ips = if self.cfg.doh_enabled {
            extract_upstream_ips(&self.cfg.doh_upstream, &self.cfg.doh_bootstrap_ips)
        } else {
            Vec::new()
        };
        let exclude_ips_v6 = if self.cfg.doh_enabled {
            extract_upstream_ips_v6(&self.cfg.doh_upstream, &[])
        } else {
            Vec::new()
        };

        let auto_ttl_config = AutoTtlConfig {
            enabled: new_cfg.auto_ttl,
            default_ttl: new_cfg.fake_ttl,
            min_ttl: new_cfg.min_ttl,
            max_ttl: new_cfg.max_ttl,
        };
        let auto_ttl_estimator = AutoTtlEstimator::new(auto_ttl_config);

        // only hot-reload eBPF-safe fields; keep firewall/DNS identity from running cfg
        let bpf_cfg = PacketManagerConfig {
            mss: new_cfg.mss,
            min_mss: new_cfg.min_mss,
            restore_mss: new_cfg.restore_mss,
            restore_after_bytes: new_cfg.restore_after_bytes,
            ports: new_cfg.ports.clone(),
            exclude_ips,
            exclude_ips_v6,
            cgroup_path: self.cfg.cgroup_path.clone(),
            fake_ttl: new_cfg.fake_ttl,
            fake_sni: new_cfg.fake_sni.clone(),
            fake_bad_checksum: new_cfg.fake_bad_checksum,
            pqc: new_cfg.pqc,
            auto_ttl_estimator,
        };

        // `?` is the transaction boundary: keep `self.cfg` matching the kernel.
        self.bpf_manager.reload_maps(&bpf_cfg)?;

        info!("maps reloaded (ports/MSS; exclusions/cgroup need restart)");

        // Commit only kernel-accepted fields to keep memory in sync with the process.
        Self::apply_hot_reloadable(&mut self.cfg, new_cfg);
        Ok(())
    }

    /// Fields captured by value at engine start: changing them needs a restart.
    fn restart_only_fields(old: &Config, new: &Config) -> Vec<&'static str> {
        let mut names = Vec::new();
        if new.fake_ttl != old.fake_ttl {
            names.push("fake_ttl");
        }
        if new.fake_sni != old.fake_sni {
            names.push("fake_sni");
        }
        if new.fake_bad_checksum != old.fake_bad_checksum {
            names.push("fake_bad_checksum");
        }
        if new.auto_ttl != old.auto_ttl {
            names.push("auto_ttl");
        }
        if new.min_ttl != old.min_ttl {
            names.push("min_ttl");
        }
        if new.max_ttl != old.max_ttl {
            names.push("max_ttl");
        }
        if new.pqc != old.pqc {
            names.push("pqc");
        }
        names
    }

    /// Copies live-reloadable fields from `new_cfg` into the running config.
    fn apply_hot_reloadable(target: &mut Config, new_cfg: &Config) {
        target.mss = new_cfg.mss;
        target.min_mss = new_cfg.min_mss;
        target.restore_mss = new_cfg.restore_mss;
        target.restore_after_bytes = new_cfg.restore_after_bytes;
        target.ports = new_cfg.ports.clone();
        // `verbose` is read live, unlike injector fields captured at start.
        target.verbose = new_cfg.verbose;
    }

    fn cleanup_firewall_only(&mut self) {
        let mut removed = 0usize;
        let mut teardown_ok = true;
        let mut steps: Vec<(&str, crate::core::firewall::FwCount)> = Vec::new();
        if self.cfg.network_lockdown {
            steps.push(("disable_network_lockdown", disable_network_lockdown()));
        }
        if self.applied_kill {
            steps.push(("disable_kill_switch", disable_kill_switch()));
            self.applied_kill = false;
        }
        if self.applied_stun {
            steps.push(("unblock_stun", unblock_stun()));
            self.applied_stun = false;
        }
        if self.applied_quic {
            steps.push(("unblock_quic", unblock_quic()));
            self.applied_quic = false;
        }
        for (name, r) in steps {
            match r {
                Ok(k) => removed += k,
                Err(e) => {
                    teardown_ok = false;
                    warn!("firewall teardown {} failed: {}", name, e);
                }
            }
        }
        if teardown_ok {
            info!(
                "firewall teardown removed {} albus rule(s) (bounded delete: residue, if \
                 any, is pre-hardening comment-less and is documented, not blindly removed)",
                removed
            );
        } else {
            warn!(
                "firewall teardown could not verify every rule ({} removed) — residual albus \
                 rules may still be installed; inspect `iptables -S OUTPUT | grep albus`",
                removed
            );
        }
    }

    // Order matters: stop injection, restore DNS, then firewall (no leak window).
    /// Returns an error when DNS could not be restored so `run()` cannot report a
    /// clean shutdown while the host resolver is left in an unknown state.
    pub fn shutdown(&mut self) -> Result<(), String> {
        self.bpf_manager.stop();

        let mut restore_failure: Option<String> = None;
        if self.applied_dns {
            match restore_dns_with_retry() {
                Ok(()) => info!("system DNS restored"),
                Err(e) => {
                    restore_failure = Some(e.clone());
                    // The old `safe_to_stop_listener` flag promised the listener
                    // would stay up, but run() returns immediately after shutdown
                    // and drops the tokio runtime, aborting that task. Keep the
                    // listener genuinely alive for a bounded grace period (in-flight
                    // queries finish), then stop it and state the truth: the process
                    // is exiting, no listener can survive, and the host resolver may
                    // need a manual repair.
                    error!(
                        "failed to restore system DNS after {} bounded attempts: {}. Keeping \
                         the DNS listener up for a further {:?}, then stopping it: this process \
                         is exiting and its tokio runtime will be torn down, so no listener can \
                         be left running. The host resolver may still point at 127.0.0.1 and must \
                         be repaired manually (e.g. `sudo albus cleanup`).",
                        DNS_RESTORE_ATTEMPTS, e, DNS_RESTORE_GRACE
                    );
                    std::thread::sleep(DNS_RESTORE_GRACE);
                }
            }
            self.applied_dns = false;
        }
        // Always stop the listener: there is no mechanism that keeps a spawned
        // task alive after run() returns.
        if let Some(ref dns) = self.dns_server {
            dns.stop();
        }

        self.cleanup_firewall_only();

        match restore_failure {
            Some(e) => Err(format!("system DNS could not be restored: {}", e)),
            None => Ok(()),
        }
    }
}

/// Last-resort idempotent cleanup. Unconditional (not just `cfg(windows)`) so
/// Unix early returns — signal registration failure and the packet-engine /
/// lockdown failure branch — cannot strand DNS or firewall state.
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod service_stop_tests {
    #[cfg(windows)]
    #[test]
    fn test_stop_signal_and_dns_handle_are_available() {
        use super::{Config, Engine};
        let cfg = Config {
            doh_enabled: false,
            ..Default::default()
        };
        let mut engine = Engine::new(cfg).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        engine.set_stop_receiver(rx);
        assert!(engine.dns_handle().is_none(), "no DNS server before run");
        tx.send(true).unwrap();
    }
}

#[cfg(test)]
mod reload_commit_tests {
    use super::*;

    fn cfg() -> Config {
        Config::default()
    }

    #[test]
    fn test_injector_payload_fields_are_not_committed() {
        let mut running = cfg();
        let mut reloaded = cfg();

        reloaded.fake_ttl = 42;
        reloaded.fake_sni = Some("cdn.example".into());
        reloaded.fake_bad_checksum = true;
        reloaded.auto_ttl = !reloaded.auto_ttl;
        reloaded.min_ttl = reloaded.min_ttl.wrapping_add(3);
        reloaded.max_ttl = reloaded.max_ttl.wrapping_add(5);
        reloaded.pqc = !reloaded.pqc;

        let before = running.clone();
        Engine::apply_hot_reloadable(&mut running, &reloaded);

        assert_eq!(
            running.fake_ttl, before.fake_ttl,
            "fake_ttl must not change"
        );
        assert_eq!(
            running.fake_sni, before.fake_sni,
            "fake_sni must not change"
        );
        assert_eq!(
            running.fake_bad_checksum, before.fake_bad_checksum,
            "fake_bad_checksum must not change"
        );
        assert_eq!(
            running.auto_ttl, before.auto_ttl,
            "auto_ttl must not change"
        );
        assert_eq!(running.min_ttl, before.min_ttl, "min_ttl must not change");
        assert_eq!(running.max_ttl, before.max_ttl, "max_ttl must not change");
        assert_eq!(running.pqc, before.pqc, "pqc must not change");
    }

    #[test]
    fn test_map_backed_fields_are_committed() {
        let mut running = cfg();
        let mut reloaded = cfg();
        reloaded.mss = 1300;
        reloaded.min_mss = 1100;
        reloaded.restore_mss = 1460;
        reloaded.restore_after_bytes = 9_000_000;
        reloaded.ports = vec![443, 8443];

        Engine::apply_hot_reloadable(&mut running, &reloaded);

        assert_eq!(running.mss, 1300);
        assert_eq!(running.min_mss, 1100);
        assert_eq!(running.restore_mss, 1460);
        assert_eq!(running.restore_after_bytes, 9_000_000);
        assert_eq!(running.ports, vec![443, 8443]);
    }

    /// `verbose` is read live, so it is committed.
    #[test]
    fn test_verbose_is_committed_because_it_is_read_live() {
        let mut running = cfg();
        let mut reloaded = cfg();
        reloaded.verbose = !running.verbose;
        Engine::apply_hot_reloadable(&mut running, &reloaded);
        assert_eq!(running.verbose, reloaded.verbose);
    }

    /// A fresh engine has no maps, so rejection is deterministic.
    #[test]
    fn test_rejected_reload_does_not_commit_to_memory() {
        let mut before = cfg();
        before.doh_enabled = false; // avoid binding port 53 in tests
        let mut reloaded = before.clone();
        reloaded.mss = 1300;
        reloaded.min_mss = 1100;
        reloaded.restore_mss = 1460;
        reloaded.restore_after_bytes = 9_000_000;
        reloaded.ports = vec![443, 8443];
        reloaded.verbose = !before.verbose;

        let mut engine = Engine::new(before.clone()).unwrap();

        // No maps loaded -> rejection happens before the commit.
        assert!(
            engine.apply_reload(&reloaded).is_err(),
            "reload with no loaded maps must be rejected"
        );

        // A diverged baseline would break the next reload's delete-set.
        assert_eq!(engine.cfg.mss, before.mss);
        assert_eq!(engine.cfg.min_mss, before.min_mss);
        assert_eq!(engine.cfg.restore_mss, before.restore_mss);
        assert_eq!(engine.cfg.restore_after_bytes, before.restore_after_bytes);
        assert_eq!(engine.cfg.ports, before.ports);
        assert_eq!(engine.cfg.verbose, before.verbose);
    }

    #[test]
    fn test_restart_warning_names_the_injector_fields() {
        let mut reloaded = Config::default();
        reloaded.fake_ttl += 1;
        reloaded.fake_sni = Some("example.test".into());
        reloaded.fake_bad_checksum = !reloaded.fake_bad_checksum;
        reloaded.auto_ttl = !reloaded.auto_ttl;
        reloaded.min_ttl += 1;
        reloaded.max_ttl += 1;
        reloaded.pqc = !reloaded.pqc;
        let names = Engine::restart_only_fields(&Config::default(), &reloaded);
        assert_eq!(
            names,
            vec![
                "fake_ttl",
                "fake_sni",
                "fake_bad_checksum",
                "auto_ttl",
                "min_ttl",
                "max_ttl",
                "pqc"
            ]
        );
    }
}

#[cfg(test)]
mod shutdown_guard_tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn test_cfg() -> Config {
        Config {
            doh_enabled: false, // no listener bind / host DNS write in tests
            kill_switch: false,
            network_lockdown: false, // avoids touching the OS firewall backend
            block_quic: false,
            block_stun: false,
            ..Default::default()
        }
    }

    fn set_restore_hook(hook: Box<dyn Fn() -> Result<(), String>>) {
        restore_hook::RESTORE.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    fn clear_restore_hook() {
        restore_hook::RESTORE.with(|slot| *slot.borrow_mut() = None);
    }

    #[test]
    fn test_retry_stops_on_success_and_is_bounded() {
        let attempts = RefCell::new(0);
        let backoffs = RefCell::new(0);
        let result: Result<String, ()> = retry_with_backoff(
            4,
            || {
                *attempts.borrow_mut() += 1;
                if *attempts.borrow() < 3 {
                    Err(())
                } else {
                    Ok("restored".to_string())
                }
            },
            || *backoffs.borrow_mut() += 1,
        );
        assert_eq!(result.unwrap(), "restored");
        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(*backoffs.borrow(), 2, "no backoff after the final attempt");
    }

    #[test]
    fn test_retry_returns_last_error_after_bounded_attempts() {
        let attempts = RefCell::new(0);
        let backoffs = RefCell::new(0);
        let result: Result<(), String> = retry_with_backoff(
            3,
            || {
                *attempts.borrow_mut() += 1;
                Err(format!("attempt {}", *attempts.borrow()))
            },
            || *backoffs.borrow_mut() += 1,
        );
        assert_eq!(result.unwrap_err(), "attempt 3");
        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(*backoffs.borrow(), 2);
    }

    #[test]
    fn test_shutdown_rolls_back_dns_without_touching_host() {
        let calls = Rc::new(RefCell::new(0));
        let counter = calls.clone();
        set_restore_hook(Box::new(move || {
            *counter.borrow_mut() += 1;
            Ok(())
        }));

        let mut engine = Engine::new(test_cfg()).unwrap();
        engine.applied_dns = true;
        engine.shutdown().expect("restore succeeded");
        assert_eq!(*calls.borrow(), 1, "DNS restore must run exactly once");
        assert!(!engine.applied_dns);
        clear_restore_hook();
    }

    /// The Unix early-return paths (signal registration failure and the
    /// engine/lockdown failure branch) never reach the tail shutdown() call;
    /// the unconditional Drop guard must still roll state back.
    #[test]
    fn test_drop_rolls_back_dns_on_early_return_path() {
        let calls = Rc::new(RefCell::new(0));
        let counter = calls.clone();
        set_restore_hook(Box::new(move || {
            *counter.borrow_mut() += 1;
            Ok(())
        }));

        {
            let mut engine = Engine::new(test_cfg()).unwrap();
            engine.applied_dns = true;
            // No explicit shutdown(): simulate an early return from run().
        }
        assert_eq!(
            *calls.borrow(),
            1,
            "Drop must restore DNS even when run() returns early"
        );
        clear_restore_hook();
    }

    /// A persistent restore failure must fail closed (return an error), be
    /// bounded, and never claim that a listener was left running.
    #[test]
    fn test_shutdown_fails_closed_when_restore_keeps_failing() {
        let attempts = Rc::new(RefCell::new(0));
        let counter = attempts.clone();
        set_restore_hook(Box::new(move || {
            *counter.borrow_mut() += 1;
            Err("synthetic restore failure".to_string())
        }));

        let mut engine = Engine::new(test_cfg()).unwrap();
        engine.applied_dns = true;
        let err = engine
            .shutdown()
            .expect_err("an unrecoverable DNS restore failure must fail closed");
        assert!(
            err.contains("could not be restored"),
            "the error must name the unresolved DNS state: {}",
            err
        );
        assert_eq!(*attempts.borrow(), DNS_RESTORE_ATTEMPTS);
        assert!(!engine.applied_dns);
        clear_restore_hook();
    }
}
