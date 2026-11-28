//! encrypted dns-over-https (doh) subsystem, in-memory wire cache, and resolv.conf manager.

pub mod cache;
pub mod dnssec;
pub mod doh;
pub mod ech;
pub mod server;
#[cfg(unix)]
pub mod system;
#[cfg(windows)]
pub use crate::platform::windows::dns as system;

pub use dnssec::{DnssecState, DnssecValidator};
pub use doh::{extract_upstream_ips, extract_upstream_ips_v6};
pub use server::DnsServer;
pub use system::{cleanup_system_dns, restore_system_dns, set_system_dns};

/// Reserved transaction ID. A failed CSPRNG must never turn into a
/// time/pid-derived (predictable) ID: callers treat this value as "do not send".
pub(crate) const INVALID_QUERY_ID: u16 = 0;

/// Bounded number of `getrandom` attempts before failing closed.
const QUERY_ID_ATTEMPTS: usize = 8;

/// True when an ID may be placed on the wire.
#[inline]
pub(crate) fn query_id_is_usable(id: u16) -> bool {
    id != INVALID_QUERY_ID
}

/// Draws an ID from an injected entropy source, retrying both errors and zero
/// results. The injection point keeps the fail-closed path testable offline.
fn query_id_from_entropy(mut entropy: impl FnMut(&mut [u8]) -> bool) -> u16 {
    let mut buf = [0u8; 2];
    for _ in 0..QUERY_ID_ATTEMPTS {
        if !entropy(&mut buf) {
            continue;
        }
        let id = u16::from_ne_bytes(buf);
        if query_id_is_usable(id) {
            return id;
        }
    }
    INVALID_QUERY_ID
}

/// Unpredictable 16-bit DNS transaction ID from the OS CSPRNG.
///
/// On total CSPRNG failure this returns `INVALID_QUERY_ID`; every caller must
/// refuse to send a query carrying that ID rather than substituting a
/// predictable fallback.
pub(crate) fn secure_query_id() -> u16 {
    query_id_from_entropy(|buf| getrandom::getrandom(buf).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_query_id_is_usable() {
        for _ in 0..64 {
            assert!(query_id_is_usable(secure_query_id()));
        }
    }

    #[test]
    fn test_zero_and_entropy_failures_fail_closed() {
        let mut attempts = 0;
        let all_zero = query_id_from_entropy(|buf| {
            attempts += 1;
            buf.copy_from_slice(&[0, 0]);
            true
        });
        assert_eq!(all_zero, INVALID_QUERY_ID);
        assert_eq!(attempts, QUERY_ID_ATTEMPTS);

        let mut attempts = 0;
        let all_err = query_id_from_entropy(|_| {
            attempts += 1;
            false
        });
        assert_eq!(all_err, INVALID_QUERY_ID);
        assert_eq!(attempts, QUERY_ID_ATTEMPTS);
    }

    #[test]
    fn test_entropy_recovers_after_transient_failure() {
        let mut calls = 0;
        let id = query_id_from_entropy(|buf| {
            calls += 1;
            if calls == 1 {
                return false;
            }
            if calls == 2 {
                buf.copy_from_slice(&[0, 0]);
            } else {
                buf.copy_from_slice(&[0x12, 0x34]);
            }
            true
        });
        assert_eq!(calls, 3);
        assert!(query_id_is_usable(id));
        assert_ne!(id, INVALID_QUERY_ID);
    }
}
