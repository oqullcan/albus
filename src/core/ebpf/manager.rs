//! high-level ebpf manager coordinating kernel hooks, raw packet injection, and ring buffer polling.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tracing::{info, warn};

use super::loader::{BpfConfig, BpfEngine, BpfMapHandles, RawConnEvent};
use crate::core::autottl::AutoTtlEstimator;
use crate::core::fake::clienthello::{build_fake_client_hello, FAKE_TLS_CLIENT_HELLO};
use crate::core::rawsock::{ConnInfo, RawSocket};
use crate::dns::server::DnsServer;

/// Map parameters captured so the commit_start closure need not borrow self.
struct PushParams {
    mss: u16,
    restore_mss: u16,
    restore_after_bytes: u32,
    min_mss: u16,
    ports: Vec<u16>,
    exclude_ips: Vec<Ipv4Addr>,
    exclude_ips_v6: Vec<Ipv6Addr>,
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

/// Perf-reader set recorded when the engine was started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReaderState {
    /// Whether every CPU got a perf reader.
    pub complete: bool,
    /// Perf readers actually installed.
    pub count: usize,
}

pub struct PacketManager {
    cfg: PacketManagerConfig,
    engine: Option<BpfEngine>,
    /// Recorded in `start()` before the engine is moved to the poll worker.
    readers: ReaderState,
    map_handles: Option<BpfMapHandles>,
    running: Arc<AtomicBool>,
    worker_handle: Option<JoinHandle<()>>,
}

impl PacketManager {
    pub fn new(cfg: PacketManagerConfig) -> Self {
        Self {
            cfg,
            engine: None,
            readers: ReaderState::default(),
            map_handles: None,
            running: Arc::new(AtomicBool::new(false)),
            worker_handle: None,
        }
    }

    /// Whether every CPU has a perf reader; false means decoys may miss connections.
    pub fn readers_complete(&self) -> bool {
        self.readers.complete
    }

    /// Perf readers actually installed.
    pub fn reader_count(&self) -> usize {
        self.readers.count
    }

    /// The recorded reader set, for callers that want both at once.
    pub fn reader_state(&self) -> ReaderState {
        self.readers
    }

    /// Publish descriptors only after every fallible push succeeds.
    fn commit_start(
        &mut self,
        handles: BpfMapHandles,
        push: impl FnOnce(&BpfMapHandles) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        push(&handles)?;
        self.map_handles = Some(handles);
        Ok(())
    }

    /// Guards the fallible steps after `commit_start`: if any of them fails the
    /// local `BpfEngine` is dropped and closes the map fds, so the descriptors
    /// published by `commit_start` must be retracted before returning the error.
    fn finish_start_after_commit<T, E, F>(&mut self, step: F) -> Result<T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        match step() {
            Ok(value) => Ok(value),
            Err(e) => {
                self.map_handles = None;
                self.readers = ReaderState::default();
                Err(e)
            }
        }
    }

    /// A live engine is either still owned here or was handed to the poll worker
    /// (`self.engine` is taken after `running` is set). Published handles with
    /// neither condition are stale: their owner was dropped on a failed start.
    fn engine_is_live(&self) -> bool {
        self.engine.is_some() || self.running.load(Ordering::SeqCst)
    }

    pub fn reload_maps(
        &mut self,
        new_cfg: &PacketManagerConfig,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(handles) = self.map_handles else {
            return Err("eBPF maps not loaded yet — start the engine before reload".into());
        };
        if !self.engine_is_live() {
            // Retract rather than issue BPF_MAP_UPDATE_ELEM against descriptors
            // whose fds may already have been closed by a failed start.
            self.map_handles = None;
            return Err(
                "eBPF engine is not live — refusing reload against stale map descriptors".into(),
            );
        }
        let bpf_cfg = BpfConfig::new(
            new_cfg.mss,
            new_cfg.restore_mss,
            new_cfg.restore_after_bytes,
            new_cfg.min_mss,
            true,
        );
        let old = &self.cfg;
        let applied = (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            handles.push_config(bpf_cfg)?;
            handles.sync_target_ports(&old.ports, &new_cfg.ports)?;
            handles.sync_exclude_ips(&old.exclude_ips, &new_cfg.exclude_ips)?;
            handles.sync_exclude_ips_v6(&old.exclude_ips_v6, &new_cfg.exclude_ips_v6)?;
            Ok(())
        })();
        if let Err(e) = applied {
            // Best-effort rollback, including the scalar config map.
            let old_cfg = BpfConfig::new(
                old.mss,
                old.restore_mss,
                old.restore_after_bytes,
                old.min_mss,
                true,
            );
            let _ = handles.push_config(old_cfg);
            let _ = handles.sync_target_ports(&new_cfg.ports, &old.ports);
            let _ = handles.sync_exclude_ips(&new_cfg.exclude_ips, &old.exclude_ips);
            let _ = handles.sync_exclude_ips_v6(&new_cfg.exclude_ips_v6, &old.exclude_ips_v6);
            return Err(e);
        }
        // Adopt the new config only after all pushes succeed.
        self.cfg = new_cfg.clone();
        info!(
            mss = new_cfg.mss,
            min_mss = new_cfg.min_mss,
            ports = ?new_cfg.ports,
            exclude_count = new_cfg.exclude_ips.len(),
            exclude_v6_count = new_cfg.exclude_ips_v6.len(),
            "eBPF runtime maps reloaded dynamically"
        );
        Ok(())
    }

    pub fn start(
        &mut self,
        dns_server: Option<Arc<DnsServer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        info!("Loading eBPF sock_ops program");

        let engine = BpfEngine::load_and_attach(&self.cfg.cgroup_path)?;

        let handles = engine.map_handles();

        let params = PushParams {
            mss: self.cfg.mss,
            restore_mss: self.cfg.restore_mss,
            restore_after_bytes: self.cfg.restore_after_bytes,
            min_mss: self.cfg.min_mss,
            ports: self.cfg.ports.clone(),
            exclude_ips: self.cfg.exclude_ips.clone(),
            exclude_ips_v6: self.cfg.exclude_ips_v6.clone(),
        };
        self.commit_start(handles, move |target: &BpfMapHandles| {
            // Push via these handles so validated and published descriptors are identical.
            target.push_config(BpfConfig::new(
                params.mss,
                params.restore_mss,
                params.restore_after_bytes,
                params.min_mss,
                true,
            ))?;
            target.push_target_ports(&params.ports)?;
            target.push_exclude_ips(&params.exclude_ips)?;
            target.push_exclude_ips_v6(&params.exclude_ips_v6)?;
            Ok(())
        })?;

        // Last fallible step after commit_start: retract the published handles on
        // failure, otherwise a later SIGHUP reload would use stale (closed) fds.
        let raw_socket = Arc::new(self.finish_start_after_commit(RawSocket::new)?);
        let estimator = self.cfg.auto_ttl_estimator.clone();
        let running = self.running.clone();
        let fake_sni = self.cfg.fake_sni.clone();
        let fake_bad_checksum = self.cfg.fake_bad_checksum;
        let fake_ttl_fallback = self.cfg.fake_ttl;
        running.store(true, Ordering::SeqCst);

        self.engine = Some(engine);

        info!(
            mss = self.cfg.mss,
            min_mss = self.cfg.min_mss,
            fallback_ttl = self.cfg.fake_ttl,
            fake_sni = ?self.cfg.fake_sni,
            bad_checksum = self.cfg.fake_bad_checksum,
            pqc = self.cfg.pqc,
            ports = ?self.cfg.ports,
            "albus active — MSS fragmentation + Auto-TTL fake injection"
        );

        // Record before the engine is moved: self.engine becomes None afterwards.
        self.readers = match &self.engine {
            Some(e) => ReaderState {
                complete: e.readers_complete(),
                count: e.reader_count(),
            },
            None => ReaderState::default(),
        };
        let mut engine_poll = self.engine.take().unwrap();
        let running_clone = running.clone();

        let fake_payloads: Vec<Vec<u8>> = if let Some(ref sni) = fake_sni {
            if sni != "www.google.com" && !sni.is_empty() {
                vec![
                    crate::core::fake::clienthello::build_fake_client_hello_opts(sni, self.cfg.pqc),
                ]
            } else {
                crate::core::fake::sni::DEFAULT_DECOY_SNI_POOL
                    .iter()
                    .map(|&s| {
                        crate::core::fake::clienthello::build_fake_client_hello_opts(
                            s,
                            self.cfg.pqc,
                        )
                    })
                    .collect()
            }
        } else {
            crate::core::fake::sni::DEFAULT_DECOY_SNI_POOL
                .iter()
                .map(|&s| {
                    crate::core::fake::clienthello::build_fake_client_hello_opts(s, self.cfg.pqc)
                })
                .collect()
        };

        let handle = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .ok();
            // Enter guard so sync get_ttl sees a runtime context on this thread.
            let _enter_guard = rt.as_ref().map(|r| r.enter());
            let mut decoy_idx: usize = 0;

            while running_clone.load(Ordering::Relaxed) {
                let mut received = false;
                engine_poll.poll_events(|raw_evt: RawConnEvent| {
                    received = true;
                    // RawConnEvent is #[repr(packed)]: read fields unaligned, never by reference.
                    let (src_ip, dst_ip, src_port, dst_port, seq, ack, family, src_ip6, dst_ip6) = unsafe {
                        let p = &raw_evt as *const RawConnEvent;
                        (
                            std::ptr::addr_of!((*p).src_ip).read_unaligned(),
                            std::ptr::addr_of!((*p).dst_ip).read_unaligned(),
                            std::ptr::addr_of!((*p).src_port).read_unaligned(),
                            std::ptr::addr_of!((*p).dst_port).read_unaligned(),
                            std::ptr::addr_of!((*p).seq).read_unaligned(),
                            std::ptr::addr_of!((*p).ack).read_unaligned(),
                            std::ptr::addr_of!((*p).family).read_unaligned(),
                            std::ptr::addr_of!((*p).src_ip6).read_unaligned(),
                            std::ptr::addr_of!((*p).dst_ip6).read_unaligned(),
                        )
                    };
                    let conn = if family == 10 {
                        let mut src_octets = [0u8; 16];
                        let mut dst_octets = [0u8; 16];
                        for i in 0..4 {
                            src_octets[i * 4..(i + 1) * 4].copy_from_slice(&src_ip6[i].to_ne_bytes());
                            dst_octets[i * 4..(i + 1) * 4].copy_from_slice(&dst_ip6[i].to_ne_bytes());
                        }
                        ConnInfo::new_v6(
                            Ipv6Addr::from(src_octets),
                            Ipv6Addr::from(dst_octets),
                            src_port,
                            dst_port,
                            seq,
                            ack,
                        )
                    } else {
                        ConnInfo::new_v4(
                            Ipv4Addr::from(src_ip.to_ne_bytes()),
                            Ipv4Addr::from(dst_ip.to_ne_bytes()),
                            src_port,
                            dst_port,
                            seq,
                            ack,
                        )
                    };

                    let optimal_ttl = match conn.dst_ip {
                        IpAddr::V4(v4) => estimator.get_ttl(v4),
                        IpAddr::V6(_) => fake_ttl_fallback,
                    };

                    let payload = &fake_payloads[decoy_idx % fake_payloads.len()];
                    decoy_idx = decoy_idx.wrapping_add(1);

                    if let Err(e) = raw_socket.send_fake_opts(&conn, payload, optimal_ttl, fake_bad_checksum) {
                        warn!("Failed to inject fake ClientHello: {}", e);
                    } else {
                        let mut dst_desc = format!("{}:{}", conn.dst_ip, conn.dst_port);

                        if let (Some(server), Some(runtime)) = (&dns_server, &rt) {
                            if let IpAddr::V4(v4) = conn.dst_ip {
                                if let Some(domain) = runtime.block_on(server.pop_domain(v4)) {
                                    dst_desc = format!("{}:{}", domain, conn.dst_port);
                                }
                            }
                        }

                        info!(
                            dst = %dst_desc,
                            seq = conn.seq,
                            ack = conn.ack,
                            ttl = optimal_ttl,
                            bad_cs = fake_bad_checksum,
                            "fake ClientHello injected"
                        );
                    }
                });

                if !received {
                    thread::sleep(Duration::from_micros(200));
                }
            }

            let _ = engine_poll.detach();
        });

        self.worker_handle = Some(handle);
        Ok(())
    }

    pub fn stop(&mut self) {
        if self.running.load(Ordering::SeqCst) {
            info!("Stopping albus eBPF manager");
            self.running.store(false, Ordering::SeqCst);
            if let Some(handle) = self.worker_handle.take() {
                let _ = handle.join();
            }
            info!("albus eBPF manager stopped");
        }
        self.map_handles = None;
        self.readers = ReaderState::default();
    }
}

impl Drop for PacketManager {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod map_handle_lifecycle_tests {
    use super::*;
    use std::io;

    /// Sentinel fds never passed to a syscall; tests drive only the state machine.
    fn handles() -> BpfMapHandles {
        BpfMapHandles {
            config_map_fd: 1001,
            target_ports_fd: 1002,
            exclude_ips_fd: 1003,
            exclude_ips_v6_fd: 1004,
        }
    }

    fn manager() -> PacketManager {
        PacketManager::new(PacketManagerConfig {
            mss: 1200,
            min_mss: 1000,
            restore_mss: 1440,
            restore_after_bytes: 4 << 20,
            ports: vec![443],
            exclude_ips: vec![],
            exclude_ips_v6: vec![],
            cgroup_path: "/sys/fs/cgroup".into(),
            fake_ttl: 8,
            fake_sni: None,
            fake_bad_checksum: false,
            pqc: false,
            auto_ttl_estimator: AutoTtlEstimator::new(
                crate::core::autottl::AutoTtlConfig::default(),
            ),
        })
    }

    /// A failed push must leave the handles unpublished.
    #[test]
    fn test_failed_push_does_not_publish_map_handles() {
        let mut m = manager();
        assert!(m.map_handles.is_none(), "precondition: nothing published");

        let r = m.commit_start(handles(), |_h| {
            Err(io::Error::new(
                io::ErrorKind::Other,
                "synthetic push failure",
            ))
        });

        assert!(r.is_err(), "the failing push must surface");
        assert!(
            m.map_handles.is_none(),
            "EBPF-04: descriptors must not be published when a push fails"
        );
    }

    /// A later reload must hit the "not loaded" precondition, not a stale-fd syscall.
    #[test]
    fn test_reload_after_failed_start_reports_not_loaded_not_a_syscall_error() {
        let mut m = manager();
        let _ = m.commit_start(handles(), |_h| {
            Err(io::Error::new(
                io::ErrorKind::Other,
                "synthetic push failure",
            ))
        });

        let err = m
            .reload_maps(&m.cfg.clone())
            .expect_err("reload must not succeed against a failed start");
        let msg = err.to_string();
        assert!(
            msg.contains("not loaded"),
            "reload must fail at the precondition, not at a syscall: {}",
            msg
        );
        assert!(
            !msg.contains("BPF_MAP_UPDATE_ELEM") && !msg.contains("bpf("),
            "no kernel call may be attempted against a stale descriptor: {}",
            msg
        );
    }

    /// A successful push still publishes the handles.
    #[test]
    fn test_successful_push_publishes_map_handles() {
        let mut m = manager();
        let mut pushed = false;
        m.commit_start(handles(), |_h| {
            pushed = true;
            Ok(())
        })
        .expect("push succeeds");

        assert!(pushed, "the push closure must have run");
        let published = m.map_handles.expect("handles must be published");
        assert_eq!(published.config_map_fd, 1001);
        assert_eq!(published.exclude_ips_v6_fd, 1004);
    }

    /// stop() must retract handles even when never running.
    #[test]
    fn test_stop_clears_map_handles_even_when_not_running() {
        let mut m = manager();
        m.commit_start(handles(), |_h| Ok(())).expect("push");
        assert!(m.map_handles.is_some(), "precondition: published");
        assert!(
            !m.running.load(Ordering::SeqCst),
            "precondition: never marked running"
        );

        m.stop();

        assert!(
            m.map_handles.is_none(),
            "EBPF-04: stop() must retract unconditionally, not only when running"
        );
    }

    /// Drop calls stop() and must not panic while never started.
    #[test]
    fn test_drop_after_failed_start_leaves_nothing_published() {
        let mut m = manager();
        let _ = m.commit_start(handles(), |_h| {
            Err(io::Error::new(io::ErrorKind::Other, "synthetic"))
        });
        drop(m);
    }

    /// A successful commit_start with a live engine publishes handles visible to reload_maps.
    #[test]
    fn test_published_handles_are_visible_to_reload_maps() {
        let mut m = manager();
        m.commit_start(handles(), |_h| Ok(()))
            .expect("successful push publishes");
        // Simulate the engine handed to the poll worker: no local engine, but live.
        m.running.store(true, Ordering::SeqCst);

        let err = m
            .reload_maps(&m.cfg.clone())
            .expect_err("sentinel fds are not real BPF maps");
        let msg = err.to_string();
        assert!(
            !msg.contains("not loaded"),
            "reload must see the handles published by commit_start: {}",
            msg
        );
        assert!(
            msg.contains("BPF_MAP_UPDATE_ELEM"),
            "reload must reach the map update against the published handles: {}",
            msg
        );
    }

    /// Reader state must survive the engine handoff to the poll worker.
    #[test]
    fn reader_state_survives_engine_handoff() {
        let mut m = manager();

        assert_eq!(m.reader_state(), ReaderState::default());
        assert!(!m.readers_complete());
        assert_eq!(m.reader_count(), 0);

        m.readers = ReaderState {
            complete: true,
            count: 6,
        };
        m.engine = None;

        assert!(
            m.readers_complete(),
            "a complete reader set must still be reported complete after the engine \
             is moved to the poll worker"
        );
        assert_eq!(m.reader_count(), 6);
        assert_eq!(
            m.reader_state(),
            ReaderState {
                complete: true,
                count: 6
            }
        );
    }

    /// A partial reader set must still be reported incomplete.
    #[test]
    fn partial_reader_set_is_still_reported_incomplete() {
        let mut m = manager();
        m.readers = ReaderState {
            complete: false,
            count: 4,
        };
        m.engine = None;

        assert!(
            !m.readers_complete(),
            "a partial reader set must never be announced as active"
        );
        assert_eq!(m.reader_count(), 4);
    }

    /// stop() must clear the recorded reader state.
    #[test]
    fn stop_clears_recorded_reader_state() {
        let mut m = manager();
        m.readers = ReaderState {
            complete: true,
            count: 6,
        };
        m.stop();
        assert_eq!(
            m.reader_state(),
            ReaderState::default(),
            "a stopped manager must not keep advertising readers"
        );
    }

    /// A fallible step after commit_start (e.g. RawSocket::new) must retract the
    /// handles whose fds are closed when the local BpfEngine is dropped.
    #[test]
    fn test_post_commit_failure_retracts_published_handles() {
        let mut m = manager();
        m.commit_start(handles(), |_h| Ok(()))
            .expect("push succeeds");
        assert!(m.map_handles.is_some(), "precondition: published");

        let result: Result<(), io::Error> = m.finish_start_after_commit(|| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "synthetic raw socket failure",
            ))
        });
        assert!(result.is_err(), "the post-commit failure must surface");
        assert!(
            m.map_handles.is_none(),
            "a failed start must retract descriptors closed by BpfEngine::drop"
        );
    }

    /// Even if handles are somehow published without a live engine, reload must
    /// refuse before touching a descriptor (and retract the stale handles).
    #[test]
    fn test_reload_refuses_when_no_live_engine_owns_handles() {
        let mut m = manager();
        m.commit_start(handles(), |_h| Ok(()))
            .expect("push succeeds");
        assert!(!m.engine_is_live(), "precondition: no engine, not running");

        let err = m
            .reload_maps(&m.cfg.clone())
            .expect_err("reload must refuse against a dead owner");
        let msg = err.to_string();
        assert!(
            msg.contains("not live") || msg.contains("stale"),
            "the refusal must name the stale-owner problem: {}",
            msg
        );
        assert!(
            !msg.contains("BPF_MAP_UPDATE_ELEM") && !msg.contains("bpf("),
            "no kernel call may be attempted against stale descriptors: {}",
            msg
        );
        assert!(
            m.map_handles.is_none(),
            "a refused reload must retract the stale descriptors"
        );
    }
}
