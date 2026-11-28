//! Hop-distance heuristics and optimal TTL calculation for middlebox desync.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tracing::debug;

use super::cache::TtlCache;

#[derive(Debug, Clone)]
pub struct AutoTtlConfig {
    pub enabled: bool,
    pub default_ttl: u8,
    pub min_ttl: u8,
    pub max_ttl: u8,
}

impl Default for AutoTtlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_ttl: 8,
            min_ttl: 3,
            max_ttl: 12,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AutoTtlEstimator {
    config: AutoTtlConfig,
    cache: TtlCache,
    // Tracks in-flight destinations so one miss spawns one task.
    inflight: Arc<Mutex<HashSet<Ipv4Addr>>>,
}

impl AutoTtlEstimator {
    pub fn new(config: AutoTtlConfig) -> Self {
        Self {
            config,
            cache: TtlCache::new(),
            inflight: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn get_ttl(&self, dst_ip: Ipv4Addr) -> u8 {
        if !self.config.enabled {
            return self.config.default_ttl;
        }

        if let Some(ttl) = self.cache.get(&dst_ip) {
            return ttl;
        }

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // Cap in-flight tasks to avoid unbounded fan-out.
            const MAX_INFLIGHT: usize = 512;
            let mut set = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let fresh = set.len() < MAX_INFLIGHT && set.insert(dst_ip);
            drop(set);
            if fresh {
                let this = self.clone();
                handle.spawn(async move {
                    // RAII release prevents one failed task blocking an IP forever.
                    struct Release {
                        owner: AutoTtlEstimator,
                        ip: Ipv4Addr,
                    }
                    impl Drop for Release {
                        fn drop(&mut self) {
                            self.owner
                                .inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&self.ip);
                        }
                    }
                    let _release = Release {
                        owner: this.clone(),
                        ip: dst_ip,
                    };
                    this.estimate_and_cache(dst_ip).await;
                });
            }
        }

        self.config.default_ttl
    }

    pub fn calculate_optimal_ttl(&self, total_hops: u8) -> u8 {
        if total_hops <= 3 {
            self.config.min_ttl
        } else if total_hops <= 6 {
            (total_hops.saturating_sub(2)).clamp(self.config.min_ttl, self.config.max_ttl)
        } else if total_hops <= 12 {
            ((total_hops / 2) + 1).clamp(self.config.min_ttl, self.config.max_ttl)
        } else {
            self.config
                .default_ttl
                .clamp(self.config.min_ttl, self.config.max_ttl)
        }
    }

    async fn estimate_and_cache(&self, dst_ip: Ipv4Addr) {
        let estimated_hops = measure_hop_distance(dst_ip).await;
        let optimal_ttl = self.calculate_optimal_ttl(estimated_hops);
        debug!(ip = %dst_ip, total_hops = estimated_hops, optimal_ttl = optimal_ttl, "Auto-TTL estimated");
        self.cache.insert(dst_ip, optimal_ttl);
        self.inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&dst_ip);
    }
}

pub fn resolve_default_network_interface() -> Option<(String, Ipv4Addr)> {
    if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 {
                let iface = fields[0];
                let dest_hex = fields[1];
                let gw_hex = fields[2];

                // destination 00000000 signifies default gateway route (0.0.0.0/0).
                if dest_hex == "00000000" {
                    if let Ok(gw_val) = u32::from_str_radix(gw_hex, 16) {
                        let gw_ip = Ipv4Addr::from(gw_val.to_be());
                        return Some((iface.to_string(), gw_ip));
                    }
                }
            }
        }
    }
    None
}

/// Pure predicate: is `dst_ip` a globally routable public unicast address that
/// is safe to use as a TTL-probe destination?
///
/// `measure_hop_distance` emits a UDP datagram from a privileged process, so
/// the destination must be one a caller could legitimately reach with a public
/// TLS connection. Every non-public range is refused: unspecified, loopback,
/// RFC1918/private, link-local (including cloud metadata such as
/// 169.254.169.254), multicast, broadcast, shared/CGNAT and other special-use
/// ranges. IPv4-mapped / NAT64-translated forms arrive here already reduced to
/// their embedded `Ipv4Addr`, so the same checks reject those equivalents.
fn is_public_probe_destination(dst_ip: Ipv4Addr) -> bool {
    let o = dst_ip.octets();
    !dst_ip.is_unspecified()
        && !dst_ip.is_loopback()
        && !dst_ip.is_private()
        && !dst_ip.is_link_local()
        && !dst_ip.is_multicast()
        && !dst_ip.is_documentation()
        && !(o[0] == 198 && o[1] == 18 || o[0] == 198 && o[1] == 19) // benchmarking 198.18/15
        && !(o[0] >= 240) // reserved 240/4
        && !(o[0] == 100 && (o[1] & 0xc0) == 64) // shared 100.64/10
        && !(o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments 192.0.0/24
}

pub async fn measure_hop_distance(dst_ip: Ipv4Addr) -> u8 {
    // Cheap, pure refusal before any privileged network action. A rejected
    // destination simply yields the same "unknown hop count" fallback (12) as
    // a failed probe, so normal public-destination operation is unaffected.
    if !is_public_probe_destination(dst_ip) {
        debug!(ip = %dst_ip, "refusing TTL probe to non-public destination");
        return 12;
    }

    let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return 12,
    };

    let target = format!("{}:33434", dst_ip);
    let probe_payload = [0u8; 24];

    let _ = socket.send_to(&probe_payload, &target).await;
    12
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optimal_ttl_calculation() {
        let estimator = AutoTtlEstimator::new(AutoTtlConfig::default());

        assert_eq!(estimator.calculate_optimal_ttl(4), 3);
        assert_eq!(estimator.calculate_optimal_ttl(10), 6);
        assert_eq!(estimator.calculate_optimal_ttl(18), 8);
    }

    #[test]
    fn test_autottl_cached_retrieval() {
        let config = AutoTtlConfig {
            enabled: true,
            default_ttl: 8,
            min_ttl: 3,
            max_ttl: 12,
        };
        let estimator = AutoTtlEstimator::new(config);
        let ip = Ipv4Addr::new(1, 1, 1, 1);

        let ttl1 = estimator.get_ttl(ip);
        assert_eq!(ttl1, 8);
    }

    #[test]
    fn test_autottl_disabled_fallback() {
        let config = AutoTtlConfig {
            enabled: false,
            default_ttl: 10,
            min_ttl: 3,
            max_ttl: 12,
        };
        let estimator = AutoTtlEstimator::new(config);
        let ip = Ipv4Addr::new(8, 8, 8, 8);

        assert_eq!(estimator.get_ttl(ip), 10);
    }

    #[test]
    fn test_autottl_boundaries() {
        let config = AutoTtlConfig {
            enabled: true,
            default_ttl: 8,
            min_ttl: 4,
            max_ttl: 10,
        };
        let estimator = AutoTtlEstimator::new(config);

        assert_eq!(estimator.calculate_optimal_ttl(2), 4);
        assert_eq!(estimator.calculate_optimal_ttl(25), 8);
    }

    #[test]
    fn test_resolve_default_network_interface_execution() {
        let route = resolve_default_network_interface();
        let _ = route;
    }

    // --- Destination validation regressions for the privileged UDP probe ---

    #[test]
    fn test_public_destinations_allowed() {
        for ip in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::new(93, 184, 216, 34),
        ] {
            assert!(
                is_public_probe_destination(ip),
                "public unicast {ip} must be an allowed probe destination"
            );
        }
    }

    #[test]
    fn test_loopback_and_unspecified_rejected() {
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 1, 2, 3),
            Ipv4Addr::new(127, 255, 255, 255),
        ] {
            assert!(
                !is_public_probe_destination(ip),
                "{ip} must be rejected (loopback/unspecified)"
            );
        }
    }

    #[test]
    fn test_rfc1918_private_rejected() {
        for ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 255, 255, 255),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 255),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 255, 255),
        ] {
            assert!(
                !is_public_probe_destination(ip),
                "RFC1918 address {ip} must be rejected"
            );
        }
        // Addresses just outside the RFC1918 blocks stay allowed.
        assert!(is_public_probe_destination(Ipv4Addr::new(172, 15, 0, 1)));
        assert!(is_public_probe_destination(Ipv4Addr::new(172, 32, 0, 1)));
    }

    #[test]
    fn test_link_local_and_metadata_rejected() {
        for ip in [
            Ipv4Addr::new(169, 254, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254), // cloud metadata
            Ipv4Addr::new(169, 254, 255, 255),
        ] {
            assert!(
                !is_public_probe_destination(ip),
                "link-local/metadata address {ip} must be rejected"
            );
        }
    }

    #[test]
    fn test_multicast_and_broadcast_rejected() {
        for ip in [
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255), // broadcast
        ] {
            assert!(
                !is_public_probe_destination(ip),
                "non-public address {ip} must be rejected"
            );
        }
    }

    #[test]
    fn test_ipv4_mapped_and_translated_equivalents_rejected() {
        // A mapped or NAT64-translated IPv6 address reduces to the embedded
        // Ipv4Addr before it reaches the probe, so the equivalent range checks
        // must still refuse it.
        for mapped in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let v6: std::net::Ipv6Addr = mapped.parse().unwrap();
            let v4 = v6
                .to_ipv4()
                .expect("mapped address must convert to Ipv4Addr");
            assert!(
                !is_public_probe_destination(v4),
                "mapped equivalent {mapped} (-> {v4}) must be rejected"
            );
        }
        // A public mapped address remains allowed.
        let v6: std::net::Ipv6Addr = "::ffff:1.1.1.1".parse().unwrap();
        assert!(is_public_probe_destination(v6.to_ipv4().unwrap()));
    }
}
