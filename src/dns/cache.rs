//! in-memory dns response wire cache with ttl-bounded expiration and transaction id rewriting.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Cache key derived from the queried name, type, class, and DO bit.
///
/// QCLASS is part of the key so an IN answer can never be served to a CH
/// (or any other class) query with the same QNAME/QTYPE/DO-bit combination.
#[derive(Clone, Hash, Eq, PartialEq, Debug)]
pub struct DnsCacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub do_bit: bool,
}

/// Cached response wire bytes and their expiry instant.
#[derive(Clone, Debug)]
pub struct DnsCacheEntry {
    pub response_wire: Vec<u8>,
    pub expires_at: Instant,
}

impl Drop for DnsCacheEntry {
    fn drop(&mut self) {
        // Volatile writes keep the zeroing from being optimized away.
        for byte in self.response_wire.iter_mut() {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}

/// Bounded in-memory cache of raw DNS wire responses.
pub struct DnsCache {
    entries: Mutex<HashMap<DnsCacheKey, DnsCacheEntry>>,
    max_entries: usize,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::with_capacity(max_entries)),
            max_entries,
        }
    }

    /// Returns a cached response with its transaction ID rewritten for the query.
    pub fn get(&self, query_bytes: &[u8]) -> Option<Vec<u8>> {
        if query_bytes.len() < 12 {
            return None;
        }

        let key = extract_query_key(query_bytes)?;
        let now = Instant::now();

        let mut map = self.entries.lock().ok()?;
        if let Some(entry) = map.get(&key) {
            if entry.expires_at > now {
                let mut resp = entry.response_wire.clone();
                if resp.len() >= 2 {
                    resp[0] = query_bytes[0];
                    resp[1] = query_bytes[1];
                }
                return Some(resp);
            } else {
                map.remove(&key);
            }
        }

        None
    }

    /// Number of live entries.
    pub fn len(&self) -> usize {
        self.entries.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.entries.lock() {
            map.clear();
        }
    }

    /// Caches a response using the minimum TTL across its answers.
    pub fn insert(&self, query_bytes: &[u8], response_bytes: &[u8]) {
        if query_bytes.len() < 12 || response_bytes.len() < 12 {
            return;
        }

        let key = match extract_query_key(query_bytes) {
            Some(k) => k,
            None => return,
        };

        let ttl_secs = extract_min_ttl(response_bytes).clamp(5, 600);
        let ttl_secs = match scan_rrsig_expiration(response_bytes) {
            // A malformed signature cannot vouch for the response lifetime.
            RrsigScan::Malformed => return,
            RrsigScan::Absent => ttl_secs,
            RrsigScan::Present { expiration } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(u64::MAX);
                let remaining = (expiration as u64)
                    .saturating_sub(now)
                    .min(u64::from(ttl_secs));
                // An expired signature must not keep an AD=1 answer alive.
                if remaining == 0 {
                    return;
                }
                remaining as u32
            }
        };
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs as u64);

        let mut map = match self.entries.lock() {
            Ok(m) => m,
            Err(_) => return,
        };

        if map.len() >= self.max_entries {
            let now = Instant::now();
            map.retain(|_, v| v.expires_at > now);
            if map.len() >= self.max_entries {
                if let Some(oldest_key) = map.keys().next().cloned() {
                    map.remove(&oldest_key);
                }
            }
        }

        map.insert(
            key,
            DnsCacheEntry {
                response_wire: response_bytes.to_vec(),
                expires_at,
            },
        );
    }
}

/// OPT-scan outcome; malformed is distinct from absent so callers fail closed.
pub(crate) enum OptScan {
    Malformed,
    Absent,
    Present { ttl_offset: usize },
}

// Strictly bounded: None on any truncation.
fn skip_name(data: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    loop {
        if pos >= data.len() || steps > 64 {
            return None;
        }
        steps += 1;
        let len = data[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > data.len() {
                return None;
            }
            // Pointer ends the name; target not followed since only the DO bit is needed.
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + (len as usize);
    }
}

/// Locates the OPT RR's TTL field (DO flag in its low 16 bits).
pub(crate) fn scan_opt(data: &[u8]) -> OptScan {
    if data.len() < 12 {
        return OptScan::Malformed;
    }
    let arcount = (((data[10] as u16) << 8) | (data[11] as u16)) as usize;
    if arcount == 0 {
        return OptScan::Absent;
    }
    let mut pos = match skip_name(data, 12) {
        Some(p) => p,
        None => return OptScan::Malformed,
    };
    if pos + 4 > data.len() {
        return OptScan::Malformed;
    }
    pos += 4;
    for _ in 0..arcount {
        pos = match skip_name(data, pos) {
            Some(p) => p,
            None => return OptScan::Malformed,
        };
        if pos + 10 > data.len() {
            return OptScan::Malformed;
        }
        let rr_type = ((data[pos] as u16) << 8) | (data[pos + 1] as u16);
        let rdlen = (((data[pos + 8] as u16) << 8) | data[pos + 9] as u16) as usize;
        if rr_type == 41 {
            return OptScan::Present {
                ttl_offset: pos + 4,
            };
        }
        pos += 10;
        if pos + rdlen > data.len() {
            return OptScan::Malformed;
        }
        pos += rdlen;
    }
    OptScan::Absent
}

/// Exact RFC 6891 DO bit from the OPT TTL; None on malformed input.
pub fn extract_do_bit(data: &[u8]) -> Option<bool> {
    match scan_opt(data) {
        OptScan::Malformed => None,
        OptScan::Absent => Some(false),
        OptScan::Present { ttl_offset } => {
            let ttl = u32::from_be_bytes([
                data[ttl_offset],
                data[ttl_offset + 1],
                data[ttl_offset + 2],
                data[ttl_offset + 3],
            ]);
            Some(ttl & 0x8000 != 0)
        }
    }
}

/// Extracts the cache key (name, qtype, qclass, DO bit) from a query wire.
pub fn extract_query_key(data: &[u8]) -> Option<DnsCacheKey> {
    if data.len() < 16 {
        return None;
    }

    let qdcount = ((data[4] as u16) << 8) | (data[5] as u16);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12;
    let mut labels: Vec<String> = Vec::new();

    loop {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // Reserved label types (incl. pointers) must not terminate the name.
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1;
        if pos + len > data.len() {
            return None;
        }
        let label = std::str::from_utf8(&data[pos..pos + len]).ok()?;
        if !crate::dns::server::label_is_safe(label) {
            return None;
        }
        labels.push(label.to_lowercase());
        pos += len;
    }

    if labels.is_empty() {
        return None;
    }
    // A question is QNAME + QTYPE + QCLASS (4 bytes after the name).
    if pos + 4 > data.len() {
        return None;
    }

    let qtype = ((data[pos] as u16) << 8) | (data[pos + 1] as u16);
    let qclass = ((data[pos + 2] as u16) << 8) | (data[pos + 3] as u16);
    // DO bit in the key prevents cross-serving DNSSEC on/off responses.
    let do_bit = extract_do_bit(data)?;
    Some(DnsCacheKey {
        name: labels.join("."),
        qtype,
        qclass,
        do_bit,
    })
}

/// Computes the lowest TTL across the answer records.
pub fn extract_min_ttl(data: &[u8]) -> u32 {
    if data.len() < 12 {
        return 60;
    }

    let qdcount = ((data[4] as usize) << 8) | (data[5] as usize);
    let ancount = ((data[6] as usize) << 8) | (data[7] as usize);

    if ancount == 0 {
        return 60;
    }

    let mut pos = 12;

    for _ in 0..qdcount {
        while pos < data.len() {
            let len = data[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + len;
        }
        pos += 4;
    }

    let mut min_ttl = 300u32;

    for _ in 0..ancount {
        if pos >= data.len() {
            break;
        }

        if (data[pos] & 0xC0) == 0xC0 {
            pos += 2;
        } else {
            while pos < data.len() {
                let len = data[pos] as usize;
                if len == 0 {
                    pos += 1;
                    break;
                }
                if (len & 0xC0) == 0xC0 {
                    pos += 2;
                    break;
                }
                pos += 1 + len;
            }
        }

        if pos + 10 > data.len() {
            break;
        }

        let ttl = ((data[pos + 4] as u32) << 24)
            | ((data[pos + 5] as u32) << 16)
            | ((data[pos + 6] as u32) << 8)
            | (data[pos + 7] as u32);
        let rdlength = ((data[pos + 8] as usize) << 8) | (data[pos + 9] as usize);
        pos += 10 + rdlength;

        if ttl > 0 && ttl < min_ttl {
            min_ttl = ttl;
        }
    }

    min_ttl
}

/// RRSIG scan outcome; malformed is distinct from absent so callers fail closed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RrsigScan {
    Malformed,
    Absent,
    Present { expiration: u32 },
}

/// Finds the earliest RRSIG signature expiration (Unix seconds) across all RR
/// sections. Any truncation makes the whole response malformed, so callers can
/// refuse to cache a response whose signature lifetime cannot be established.
pub(crate) fn scan_rrsig_expiration(data: &[u8]) -> RrsigScan {
    if data.len() < 12 {
        return RrsigScan::Malformed;
    }

    let counts: [usize; 4] = [4, 6, 8, 10]
        .map(|i| ((data[i] as usize) << 8) | (data[i + 1] as usize));
    let mut pos = 12usize;

    for _ in 0..counts[0] {
        // The legacy cache tolerates a question that ends early; such a
        // response has no readable RRSIG to cap its TTL with.
        pos = match skip_name(data, pos) {
            Some(p) => p,
            None => return RrsigScan::Absent,
        };
        pos = match pos.checked_add(4) {
            Some(p) => p,
            None => return RrsigScan::Absent,
        };
        if pos > data.len() {
            return RrsigScan::Absent;
        }
    }

    let mut earliest: Option<u32> = None;
    for &count in &counts[1..] {
        for _ in 0..count {
            pos = match skip_name(data, pos) {
                Some(p) => p,
                None => return RrsigScan::Malformed,
            };
            if pos + 10 > data.len() {
                return RrsigScan::Malformed;
            }
            let rr_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
            let rd_start = pos + 10;
            let rd_end = match rd_start.checked_add(rdlen) {
                Some(end) => end,
                None => return RrsigScan::Malformed,
            };
            if rd_end > data.len() {
                return RrsigScan::Malformed;
            }
            if rr_type == 46 && rdlen >= 12 {
                // RRSIG RDATA: type covered(2), alg(1), labels(1),
                // original TTL(4), signature expiration(4), ...
                let expiration = u32::from_be_bytes([
                    data[rd_start + 8],
                    data[rd_start + 9],
                    data[rd_start + 10],
                    data[rd_start + 11],
                ]);
                earliest = Some(earliest.map_or(expiration, |e: u32| e.min(expiration)));
            }
            pos = rd_end;
        }
    }

    match earliest {
        Some(expiration) => RrsigScan::Present { expiration },
        None => RrsigScan::Absent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_cache_hit_and_id_replacement() {
        let cache = DnsCache::new(100);

        let query1 = vec![
            0x12, 0x34, // ID 0x1234
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
        ];

        let mut fake_resp = query1.clone();
        fake_resp[2] = 0x81;
        fake_resp[3] = 0x80;
        fake_resp[7] = 0x01; // ancount = 1
        fake_resp.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 93, 184, 216,
            34,
        ]);

        cache.insert(&query1, &fake_resp);

        let mut query2 = query1.clone();
        query2[0] = 0xAB;
        query2[1] = 0xCD;

        let hit = cache.get(&query2).expect("cache should hit");
        assert_eq!(hit[0], 0xAB);
        assert_eq!(hit[1], 0xCD);
        assert_eq!(&hit[hit.len() - 4..], &[93, 184, 216, 34]);
    }

    /// QCLASS must segregate cache entries: an IN answer must never be served
    /// to a CH query that otherwise has the same name, type and DO bit.
    #[test]
    fn test_in_insert_is_not_served_to_ch_query() {
        let cache = DnsCache::new(100);

        // fp06_query ends with QTYPE=A, QCLASS=IN and no additionals.
        let in_query = fp06_query(&[]);
        let mut ch_query = in_query.clone();
        let last = ch_query.len();
        ch_query[last - 2] = 0x00;
        ch_query[last - 1] = 0x03; // CH

        let in_key = extract_query_key(&in_query).expect("IN query has a key");
        let ch_key = extract_query_key(&ch_query).expect("CH query has a key");
        assert_eq!(in_key.qclass, 1);
        assert_eq!(ch_key.qclass, 3);
        assert_eq!(in_key.name, ch_key.name);
        assert_eq!(in_key.qtype, ch_key.qtype);
        assert_eq!(in_key.do_bit, ch_key.do_bit);
        assert_ne!(
            in_key, ch_key,
            "IN and CH must not share a single cache key"
        );

        // Minimum valid response header: no answers means the cached TTL is
        // clamped to the default, which is enough to prove the hit/miss split.
        let mut response = in_query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        cache.insert(&in_query, &response);

        let in_hit = cache.get(&in_query).expect("control: IN query must hit");
        assert_eq!(in_hit[0], in_query[0]);
        assert_eq!(in_hit[1], in_query[1]);
        assert!(
            cache.get(&ch_query).is_none(),
            "a CH query must not receive the cached IN answer"
        );
    }

    /// A question truncated before QCLASS must fail closed rather than keying
    /// on a partially parsed question.
    #[test]
    fn test_question_without_qclass_is_rejected() {
        let mut q = fp06_query(&[]);
        q.truncate(q.len() - 1);
        assert!(extract_query_key(&q).is_none());
    }

    fn fp06_query(arcount_extra: &[u8]) -> Vec<u8> {
        let mut q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, // arcount patched below
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, 0x00, 0x01,
        ];
        if !arcount_extra.is_empty() {
            q[10] = 0x00;
            q[11] = 0x01;
            q.extend_from_slice(arcount_extra);
        }
        q
    }

    /// DO-bit variants must never share a cache key.
    #[test]
    fn test_do_bit_exact_not_arcount_proxy() {
        // no additionals → false
        assert_eq!(extract_do_bit(&fp06_query(&[])), Some(false));
        // OPT without DO → false
        let no_do = [
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(extract_do_bit(&fp06_query(&no_do)), Some(false));
        // OPT with DO → true
        let with_do = [
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
        ];
        assert_eq!(extract_do_bit(&fp06_query(&with_do)), Some(true));
        // keys segregate
        let k_plain = extract_query_key(&fp06_query(&[])).unwrap();
        let k_nodo = extract_query_key(&fp06_query(&no_do)).unwrap();
        let k_do = extract_query_key(&fp06_query(&with_do)).unwrap();
        assert!(!k_nodo.do_bit);
        assert!(k_do.do_bit);
        assert_ne!(k_nodo, k_do);
        assert_eq!(k_plain.do_bit, k_nodo.do_bit);
        // truncated additionals → None (fail closed, skip cache)
        let mut bad = fp06_query(&no_do);
        bad.truncate(bad.len() - 3);
        // arcount still 1 but OPT truncated
        assert_eq!(extract_query_key(&bad), None);
    }

    fn rrsig_record(expiration: u32) -> Vec<u8> {
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes()); // type covered: A
        rdata.push(8); // algorithm
        rdata.push(2); // labels
        rdata.extend_from_slice(&300u32.to_be_bytes()); // original TTL
        rdata.extend_from_slice(&expiration.to_be_bytes());
        rdata.extend_from_slice(&expiration.saturating_sub(60).to_be_bytes());
        rdata.extend_from_slice(&1234u16.to_be_bytes()); // key tag
        rdata.push(0); // signer name: root

        let mut rr = vec![0xC0, 0x0C, 0x00, 46, 0x00, 0x01];
        rr.extend_from_slice(&300u32.to_be_bytes());
        rr.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        rr.extend_from_slice(&rdata);
        rr
    }

    fn response_with_rrsig(answer_ttl: u32, expiration: u32) -> Vec<u8> {
        let mut resp = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0];
        resp.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ]);
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&answer_ttl.to_be_bytes());
        resp.extend_from_slice(&[0, 4, 93, 184, 216, 34]);
        resp.extend_from_slice(&rrsig_record(expiration));
        resp
    }

    fn unix_secs() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after the epoch")
            .as_secs() as u32
    }

    #[test]
    fn test_rrsig_expiration_caps_cached_ttl_below_signature_lifetime() {
        let cache = DnsCache::new(16);
        let query = fp06_query(&[]);
        let expiration = unix_secs() + 30;
        let resp = response_with_rrsig(3600, expiration);

        assert_eq!(
            scan_rrsig_expiration(&resp),
            RrsigScan::Present { expiration }
        );
        cache.insert(&query, &resp);

        let entry = cache
            .entries
            .lock()
            .expect("cache lock")
            .values()
            .next()
            .cloned()
            .expect("entry cached");
        let remaining = entry.expires_at.saturating_duration_since(Instant::now());
        assert!(
            remaining <= Duration::from_secs(31),
            "an AD=1 answer must not outlive its RRSIG: {:?}",
            remaining
        );
        assert!(
            remaining >= Duration::from_secs(25),
            "the normal TTL bounds must still allow a short cache life: {:?}",
            remaining
        );
    }

    #[test]
    fn test_expired_rrsig_is_not_cached() {
        let cache = DnsCache::new(16);
        let expiration = unix_secs().saturating_sub(10);
        cache.insert(&fp06_query(&[]), &response_with_rrsig(600, expiration));
        assert_eq!(cache.len(), 0, "an expired signature must not be cached");
    }

    #[test]
    fn test_earliest_rrsig_expiration_wins_and_malformed_fails_closed() {
        let mut resp = response_with_rrsig(600, unix_secs() + 600);
        resp[7] = 3; // ancount
        resp.extend_from_slice(&rrsig_record(unix_secs() + 20));
        match scan_rrsig_expiration(&resp) {
            RrsigScan::Present { expiration } => {
                assert!(expiration <= unix_secs() + 21);
            }
            other => panic!("expected an RRSIG expiration, got {:?}", other),
        }

        resp.push(0); // truncated trailing RR
        resp[7] = 4; // declare it so the scanner must parse it
        assert!(matches!(scan_rrsig_expiration(&resp), RrsigScan::Malformed));
        cache_insert_rejects_malformed(&resp);
    }

    fn cache_insert_rejects_malformed(resp: &[u8]) {
        let cache = DnsCache::new(16);
        cache.insert(&fp06_query(&[]), resp);
        assert_eq!(cache.len(), 0, "malformed signatures must not be cached");
    }

    #[test]
    fn test_unsigned_response_keeps_existing_ttl_bounds() {
        let cache = DnsCache::new(16);
        let query = fp06_query(&[]);
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ancount
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&3600u32.to_be_bytes());
        resp.extend_from_slice(&[0, 4, 93, 184, 216, 34]);
        assert!(matches!(scan_rrsig_expiration(&resp), RrsigScan::Absent));

        cache.insert(&query, &resp);
        let entry = cache
            .entries
            .lock()
            .expect("cache lock")
            .values()
            .next()
            .cloned()
            .expect("entry cached");
        let remaining = entry.expires_at.saturating_duration_since(Instant::now());
        assert!(
            remaining <= Duration::from_secs(301),
            "the existing TTL must stay within the cache bounds: {:?}",
            remaining
        );
        assert!(
            remaining >= Duration::from_secs(295),
            "the existing bounds must remain: {:?}",
            remaining
        );
    }
}

#[cfg(test)]
mod key_injectivity_tests {
    use super::*;

    /// Builds a minimal 33-byte DNS query. `labels` are the raw QNAME labels.
    fn query(labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut m: Vec<u8> = Vec::new();
        m.extend_from_slice(&[0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01]); // id, qr, qdcount=1
        m.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // an/ns/ar
        for l in labels {
            assert!(l.len() < 64);
            m.push(l.len() as u8);
            m.extend_from_slice(l);
        }
        m.push(0x00); // root label
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0x00, 0x01]); // qclass IN
        m
    }

    /// A smuggled single-label name must not collide with the real domain's key.
    #[test]
    fn test_single_label_smuggled_name_cannot_collide() {
        let victim = query(&[b"example", b"com"], 1);
        let attacker = query(&[b"example.com"], 1);

        let vk = extract_query_key(&victim).expect("legitimate query has a key");
        let ak = extract_query_key(&attacker);
        assert_ne!(
            ak.as_ref().map(|k| &k.name),
            Some(&vk.name),
            "smuggled single-label name must not share the victim's cache key"
        );
        assert!(
            ak.is_none(),
            "label containing '.' must be rejected outright"
        );
    }

    /// Invalid UTF-8 was silently dropped, which also merged names.
    #[test]
    fn test_invalid_utf8_label_is_rejected_not_dropped() {
        let q = query(&[&[0xff, 0x00], b"com"], 1);
        assert!(
            extract_query_key(&q).is_none(),
            "an undecodable label must reject the query, not vanish from the key"
        );
        // And it must not collide with the surviving suffix alone.
        let survivor = query(&[b"com"], 1);
        let sk = extract_query_key(&survivor).expect("com is valid");
        assert_ne!(
            extract_query_key(&q).as_ref().map(|k| &k.name),
            Some(&sk.name)
        );
    }

    /// A compression pointer in the question section is forbidden by
    /// RFC 1035 §4.1.2. Previously it terminated the name and QTYPE was read
    /// from the pointer's own bytes, yielding an attacker-chosen key.
    #[test]
    fn test_compression_pointer_in_question_is_rejected() {
        let mut q = query(&[b"example", b"com"], 1);
        // Replace the QNAME with a pointer to offset 12.
        let mut p = Vec::new();
        p.extend_from_slice(&q[..12]);
        p.push(0xC0);
        p.push(0x0C);
        p.extend_from_slice(&1u16.to_be_bytes()); // qtype read from pointer bytes
        p.extend_from_slice(&[0x00, 0x01]);
        q.clear();
        assert!(
            extract_query_key(&p).is_none(),
            "a compression pointer in the question must be rejected"
        );
    }

    /// Reserved label types in general.
    #[test]
    fn test_reserved_label_types_are_rejected() {
        for first in [0x40u8, 0x80, 0xC0, 0xE0] {
            let mut p = Vec::new();
            p.extend_from_slice(&[0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01]);
            p.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            p.push(first);
            p.extend_from_slice(b"com");
            p.push(0x00);
            p.extend_from_slice(&1u16.to_be_bytes());
            p.extend_from_slice(&[0x00, 0x01]);
            assert!(
                extract_query_key(&p).is_none(),
                "label type {:#04x} must be rejected",
                first
            );
        }
    }

    /// Ordinary names must keep working — the fix is not over-broad.
    #[test]
    fn test_legitimate_names_still_key() {
        for (labels, expected) in [
            (
                vec![b"example".as_slice(), b"com".as_slice()],
                "example.com",
            ),
            (
                vec![
                    b"_dmarc".as_slice(),
                    b"example".as_slice(),
                    b"com".as_slice(),
                ],
                "_dmarc.example.com",
            ),
            (vec![b"a-b".as_slice(), b"c".as_slice()], "a-b.c"),
            (
                vec![b"xn--80ak6aa92e".as_slice(), b"com".as_slice()],
                "xn--80ak6aa92e.com",
            ),
        ] {
            let q = query(&labels, 1);
            let k = extract_query_key(&q)
                .unwrap_or_else(|| panic!("{:?} must produce a key", expected));
            assert_eq!(k.name, expected);
            assert_eq!(k.qtype, 1);
        }
    }

    /// Case folding must still happen (DNS names are case-insensitive) while
    /// remaining injective for the wire forms that actually occur.
    #[test]
    fn test_case_insensitivity_is_preserved() {
        let upper = query(&[b"EXAMPLE", b"COM"], 1);
        let lower = query(&[b"example", b"com"], 1);
        assert_eq!(
            extract_query_key(&upper).map(|k| k.name),
            extract_query_key(&lower).map(|k| k.name),
            "DNS names are case-insensitive and must fold to one key"
        );
    }

    /// An empty QNAME must not produce the empty-string key.
    #[test]
    fn test_empty_name_is_rejected() {
        let q = query(&[], 1);
        assert!(extract_query_key(&q).is_none());
    }
}
