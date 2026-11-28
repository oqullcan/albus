//! Thread-safe cache mapping IPv4 destinations to optimal TTL values.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Instant;

const MAX_CACHE_ENTRIES: usize = 2048;

#[derive(Debug, Clone)]
struct CacheEntry {
    ttl: u8,
    inserted_at: Instant,
}

impl Drop for CacheEntry {
    fn drop(&mut self) {
        // volatile zeroization of sensitive route distance metadata
        unsafe {
            std::ptr::write_volatile(&mut self.ttl, 0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct TtlCache {
    inner: Arc<RwLock<HashMap<Ipv4Addr, CacheEntry>>>,
}

impl TtlCache {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Cached TTL, expired on read at the 3600s horizon.
    pub fn get(&self, ip: &Ipv4Addr) -> Option<u8> {
        let guard = self.inner.read().ok()?;
        let entry = guard.get(ip)?;
        if entry.inserted_at.elapsed().as_secs() < 3600 {
            Some(entry.ttl)
        } else {
            None
        }
    }

    pub fn insert(&self, ip: Ipv4Addr, ttl: u8) {
        if let Ok(mut guard) = self.inner.write() {
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.retain(|_, entry| entry.inserted_at.elapsed().as_secs() < 3600);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    if let Some(oldest) = guard.keys().next().cloned() {
                        guard.remove(&oldest);
                    }
                }
            }
            guard.insert(
                ip,
                CacheEntry {
                    ttl,
                    inserted_at: Instant::now(),
                },
            );
        }
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for TtlCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ttl_cache_basic() {
        let cache = TtlCache::new();
        let ip = Ipv4Addr::new(93, 184, 216, 34);

        assert_eq!(cache.get(&ip), None);
        cache.insert(ip, 6);
        assert_eq!(cache.get(&ip), Some(6));
    }
}
