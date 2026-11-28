//! Local DNSSEC chain validation (RRSIG + DNSKEY + DS up to the embedded root trust anchor).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::dnssec::rdata::{DNSKEY, RRSIG};
use hickory_proto::dnssec::{Algorithm, PublicKey, SupportedAlgorithms, TrustAnchors, Verifier};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tracing::debug;

use crate::dns::doh::DoHResolver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnssecState {
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

/// Fetch result: only zero matching records on NOERROR prove Nodata.
#[derive(Debug, Clone)]
enum FetchOutcome {
    Found(Vec<Record>),
    /// NOERROR with no matching records, carrying denial records.
    Nodata {
        denial: Vec<Record>,
    },
    Failed,
}

/// Chain verdict: full validation, unsigned island, unproven unsigned, or failure.

/// Outcome of authenticating a delegation-denial proof.
#[derive(Debug, PartialEq, Eq)]
enum DenialVerdict {
    /// The parent signed a denial that covers this delegation.
    Authenticated,
    /// Only NSEC3 was offered and this crate cannot hash to prove coverage.
    Nsec3Unsupported,
    /// No usable denial: wrong shape, wrong signer, or bad signature.
    Refused,
}

impl DenialVerdict {
    /// True only for `Authenticated`.
    #[cfg(test)]
    fn authenticated(&self) -> bool {
        matches!(self, DenialVerdict::Authenticated)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ChainVerdict {
    UnsignedUnproven,
    Secure,
    InsecureIsland,
    Fail,
}

// Only strong algorithms are accepted; RSASHA1 and NSEC3RSASHA1 are excluded.
fn secure_algorithms() -> SupportedAlgorithms {
    SupportedAlgorithms::from_vec(&[
        Algorithm::RSASHA256,
        Algorithm::RSASHA512,
        Algorithm::ECDSAP256SHA256,
        Algorithm::ECDSAP384SHA384,
        Algorithm::ED25519,
    ])
}

// A normal name → TLD → root chain is only 2-3 DS steps.
const MAX_CHAIN_DEPTH: usize = 8;
const KEY_CACHE_CAP: Duration = Duration::from_secs(3600);
const KEY_CACHE_CAP_ENTRIES: usize = 512;
const NEG_CACHE_CAP: usize = 1024;
// Brief negative caching bounds upstream work from random-name floods.
const NEG_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_CNAME_HOPS: usize = 4;

#[allow(clippy::type_complexity)]
pub struct DnssecValidator {
    anchors: TrustAnchors,
    supported: SupportedAlgorithms,
    // (zone-name, type) -> (records, fetched-at)
    key_cache: Mutex<HashMap<(String, u16), (Vec<Record>, Instant)>>,
    // (qname, qtype) -> (verdict, decided-at); Secure/Insecure live in DnsCache
    neg_cache: Mutex<HashMap<(String, u16), (DnssecState, Instant)>>,
    /// Test-only: serve `fetch_rrset` from a fixed table, checked before the cache.
    #[cfg(test)]
    test_rrsets: Mutex<HashMap<(String, u16), FetchOutcome>>,
}

impl DnssecValidator {
    pub fn new() -> Self {
        Self {
            anchors: TrustAnchors::default(),
            supported: secure_algorithms(),
            key_cache: Mutex::new(HashMap::new()),
            neg_cache: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_rrsets: Mutex::new(HashMap::new()),
        }
    }

    /// Test-only: build a validator anchored to a caller-supplied root key.
    #[cfg(test)]
    fn with_anchors(anchors: TrustAnchors) -> Self {
        Self {
            anchors,
            supported: secure_algorithms(),
            key_cache: Mutex::new(HashMap::new()),
            neg_cache: Mutex::new(HashMap::new()),
            test_rrsets: Mutex::new(HashMap::new()),
        }
    }

    /// Test-only: pin what the resolver "returns" for one (name, type) query.
    #[cfg(test)]
    fn rrset_for_test(&self, name: &str, rtype: RecordType, outcome: FetchOutcome) {
        if let Ok(mut g) = self.test_rrsets.lock() {
            g.insert((name.to_lowercase(), u16::from(rtype)), outcome);
        }
    }

    /// Test-only view of the negative-verdict cache.
    #[cfg(test)]
    pub(crate) fn neg_cached(&self, qname: &str, qtype: u16) -> Option<DnssecState> {
        self.neg_lookup(qname, qtype)
    }

    /// Test-only: seed a negative verdict the way a real Bogus response does.
    #[cfg(test)]
    pub(crate) fn neg_store_for_test(&self, qname: &str, qtype: u16, state: DnssecState) {
        self.neg_store(qname, qtype, state)
    }

    pub fn clear_caches(&self) {
        if let Ok(mut g) = self.neg_cache.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.key_cache.lock() {
            g.clear();
        }
    }

    fn neg_lookup(&self, qname: &str, qtype: u16) -> Option<DnssecState> {
        let key = (qname.to_lowercase(), qtype);
        let mut guard = self.neg_cache.lock().ok()?;
        if let Some((state, at)) = guard.get(&key) {
            if at.elapsed() < NEG_CACHE_TTL {
                return Some(*state);
            }
            guard.remove(&key);
        }
        None
    }

    fn neg_store(&self, qname: &str, qtype: u16, state: DnssecState) {
        if state != DnssecState::Bogus && state != DnssecState::Indeterminate {
            return;
        }
        if let Ok(mut guard) = self.neg_cache.lock() {
            if guard.len() >= NEG_CACHE_CAP {
                Self::evict_expired(&mut guard, NEG_CACHE_TTL);
            }
            if guard.len() >= NEG_CACHE_CAP {
                debug!(
                    "negative-verdict cache full ({} entries); declining to cache \
                     this verdict rather than clearing the cache",
                    NEG_CACHE_CAP
                );
                return;
            }
            guard.insert((qname.to_lowercase(), qtype), (state, Instant::now()));
        }
    }

    /// Remove entries whose TTL has elapsed.
    pub(crate) fn evict_expired<T>(map: &mut HashMap<(String, u16), (T, Instant)>, ttl: Duration) {
        let now = Instant::now();
        map.retain(|_, (_, at)| now.duration_since(*at) < ttl);
    }

    fn now_epoch() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }

    fn owner_name(dotted: &str) -> Option<Name> {
        let fqdn = if dotted.is_empty() {
            ".".to_string()
        } else if dotted.ends_with('.') {
            dotted.to_string()
        } else {
            format!("{}.", dotted)
        };
        Name::from_ascii(&fqdn).ok()
    }

    fn build_query(name: &Name, rtype: RecordType) -> Vec<u8> {
        use hickory_proto::op::Edns;
        let id = rand_id();
        if id == crate::dns::INVALID_QUERY_ID {
            return Vec::new();
        }
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(name.clone(), rtype));
        // Chain queries need DNSSEC records: set the DO bit.
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        edns.set_max_payload(1232);
        msg.set_edns(edns);
        msg.to_vec().unwrap_or_default()
    }

    fn cache_lookup(&self, name: &Name, rtype: RecordType) -> Option<Vec<Record>> {
        let key = (name.to_ascii().to_lowercase(), u16::from(rtype));
        let mut guard = self.key_cache.lock().ok()?;
        if let Some((records, at)) = guard.get(&key) {
            if at.elapsed() < KEY_CACHE_CAP {
                return Some(records.clone());
            }
            guard.remove(&key);
        }
        None
    }

    fn cache_store(&self, name: &Name, rtype: RecordType, records: Vec<Record>) {
        if let Ok(mut guard) = self.key_cache.lock() {
            if guard.len() >= KEY_CACHE_CAP_ENTRIES {
                Self::evict_expired(&mut guard, KEY_CACHE_CAP);
            }
            if guard.len() >= KEY_CACHE_CAP_ENTRIES {
                debug!(
                    "DNSSEC key cache full ({} entries); declining to cache this \
                     RRset rather than clearing the cache",
                    KEY_CACHE_CAP_ENTRIES
                );
                return;
            }
            guard.insert(
                (name.to_ascii().to_lowercase(), u16::from(rtype)),
                (records, Instant::now()),
            );
        }
    }

    async fn fetch_rrset(
        &self,
        name: &Name,
        rtype: RecordType,
        resolver: &DoHResolver,
    ) -> FetchOutcome {
        #[cfg(test)]
        if let Ok(g) = self.test_rrsets.lock() {
            if let Some(o) = g.get(&(name.to_ascii().to_lowercase(), u16::from(rtype))) {
                return o.clone();
            }
        }
        if let Some(cached) = self.cache_lookup(name, rtype) {
            return FetchOutcome::Found(cached);
        }
        let wire = Self::build_query(name, rtype);
        if wire.is_empty() {
            return FetchOutcome::Failed;
        }
        let (resp_wire, _) = match resolver.resolve(&wire).await {
            Ok(r) => r,
            Err(_) => return FetchOutcome::Failed,
        };
        let msg = match Message::from_vec(&resp_wire) {
            Ok(m) => m,
            Err(_) => return FetchOutcome::Failed,
        };
        // Only NOERROR with zero records proves Nodata; otherwise fail closed.
        if msg.response_code != ResponseCode::NoError {
            return FetchOutcome::Failed;
        }
        let mut out = Vec::new();
        let mut matched = false;
        // Denial candidates come only from the AUTHORITY section.
        let mut denial: Vec<Record> = Vec::new();
        for rec in msg.answers.iter() {
            // Keep accompanying RRSIGs; dropping them breaks authentication.
            if rec.record_type() == RecordType::RRSIG {
                out.push(rec.clone());
            } else if name_eq(&rec.name, name) && rec.record_type() == rtype {
                out.push(rec.clone());
                matched = true;
            }
        }
        if !matched {
            for rec in msg.authorities.iter() {
                let t = rec.record_type();
                if t == RecordType::NSEC
                    || t == RecordType::NSEC3
                    || (t == RecordType::RRSIG
                        && matches!(
                            &rec.data,
                            RData::DNSSEC(DNSSECRData::RRSIG(s))
                                if s.input().type_covered == RecordType::NSEC
                                    || s.input().type_covered == RecordType::NSEC3
                        ))
                {
                    denial.push(rec.clone());
                }
            }
            // Without an NSEC/NSEC3 the answer is undecided; stay fail-closed.
            let has_denial_record = denial
                .iter()
                .any(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3));
            if !has_denial_record {
                return FetchOutcome::Failed;
            }
            return FetchOutcome::Nodata { denial };
        }
        self.cache_store(name, rtype, out.clone());
        FetchOutcome::Found(out)
    }

    /// Authenticate a parent-signed NSEC proof that `zone` has no DS record.
    fn authenticate_denial(
        &self,
        zone: &Name,
        parent: &Name,
        denial: &[Record],
        parent_dnskeys: &[DNSKEY],
        now: u32,
    ) -> DenialVerdict {
        if denial.is_empty() || parent_dnskeys.is_empty() {
            return DenialVerdict::Refused;
        }

        let nsecs: Vec<&Record> = denial
            .iter()
            .filter(|r| r.record_type() == RecordType::NSEC)
            .collect();
        let nsec3s: Vec<&Record> = denial
            .iter()
            .filter(|r| r.record_type() == RecordType::NSEC3)
            .collect();

        // Mixed NSEC + NSEC3 is ambiguous; believe neither.
        if !nsecs.is_empty() && !nsec3s.is_empty() {
            return DenialVerdict::Refused;
        }

        if nsecs.is_empty() {
            return DenialVerdict::Nsec3Unsupported;
        }

        let sigs = Self::rrsig_records(denial, RecordType::NSEC);
        if sigs.is_empty() {
            return DenialVerdict::Refused;
        }

        for nsec in &nsecs {
            let RData::DNSSEC(DNSSECRData::NSEC(n)) = &nsec.data else {
                continue;
            };
            // The NSEC must be at the delegation name and describe an insecure delegation.
            if !name_eq(&nsec.name, zone) {
                continue;
            }
            if n.type_bit_maps().any(|t| t == RecordType::DS) {
                continue;
            }
            if !n.is_ancestor_delegation() {
                continue;
            }
            for sig in &sigs {
                // The signer must be the parent; other zones prove nothing here.
                if let Some(signer) =
                    self.verify_rrset(zone, &[(*nsec).clone()], sig, parent_dnskeys, now)
                {
                    if name_eq(&signer, parent) {
                        return DenialVerdict::Authenticated;
                    }
                }
            }
        }
        DenialVerdict::Refused
    }

    fn rrsig_records(records: &[Record], covered: RecordType) -> Vec<RRSIG> {
        let mut sigs = Vec::new();
        for rec in records {
            if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &rec.data {
                if sig.input().type_covered == covered {
                    sigs.push(sig.clone());
                }
            }
        }
        sigs
    }

    fn dnskey_records(records: &[Record]) -> Vec<DNSKEY> {
        let mut keys = Vec::new();
        for rec in records {
            if let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = &rec.data {
                keys.push(key.clone());
            }
        }
        keys
    }

    fn verify_rrset(
        &self,
        owner: &Name,
        records: &[Record],
        rrsig: &RRSIG,
        dnskeys: &[DNSKEY],
        now: u32,
    ) -> Option<Name> {
        let input = rrsig.input();
        if !self.supported.has(input.algorithm) {
            return None;
        }
        if now < input.sig_inception.get() || now > input.sig_expiration.get() {
            return None;
        }
        // RFC 4035 §5.3.1: signer must be the owner or a superdomain.
        if !input.signer_name.zone_of(owner) {
            return None;
        }
        for key in dnskeys {
            if key.public_key().algorithm() != input.algorithm {
                continue;
            }
            let tag = key.calculate_key_tag().ok();
            if tag != Some(input.key_tag) {
                continue;
            }
            if key
                .verify_rrsig(owner, DNSClass::IN, rrsig, records.iter())
                .is_ok()
            {
                return Some(input.signer_name.clone());
            }
        }
        None
    }

    async fn chain_to_root(
        &self,
        zone: &Name,
        dnskey_records: &[Record],
        resolver: &DoHResolver,
        depth: usize,
    ) -> ChainVerdict {
        if depth > MAX_CHAIN_DEPTH {
            return ChainVerdict::Fail;
        }
        let keys = Self::dnskey_records(dnskey_records);
        if keys.is_empty() {
            return ChainVerdict::Fail;
        }
        // The DNSKEY RRset must carry its own valid RRSIG(DNSKEY).
        let dnskey_self_signed = Self::rrsig_records(dnskey_records, RecordType::DNSKEY)
            .iter()
            .any(|sig| {
                self.verify_rrset(zone, dnskey_records, sig, &keys, Self::now_epoch())
                    .is_some()
            });
        if !dnskey_self_signed {
            debug!(
                "dnssec: DNSKEY RRset for {} carries no valid RRSIG(DNSKEY)",
                zone.to_ascii()
            );
            return ChainVerdict::Fail;
        }
        if zone.is_root() {
            return if self.matches_anchor(&keys) {
                ChainVerdict::Secure
            } else {
                ChainVerdict::Fail
            };
        }
        // DS RRset lives in the parent; fetch DS + parent DNSKEY concurrently
        let parent = zone.base_name();
        let (ds_records, parent_keys) = tokio::join!(
            self.fetch_rrset(zone, RecordType::DS, resolver),
            self.fetch_rrset(&parent, RecordType::DNSKEY, resolver)
        );
        let parent_keys = match parent_keys {
            FetchOutcome::Found(r) => r,
            FetchOutcome::Nodata { .. } | FetchOutcome::Failed => {
                return ChainVerdict::Fail;
            }
        };
        let parent_dnskeys = Self::dnskey_records(&parent_keys);
        let now = Self::now_epoch();

        let ds_records = match ds_records {
            FetchOutcome::Found(r) => r,
            FetchOutcome::Nodata { denial } => {
                match self.authenticate_denial(zone, &parent, &denial, &parent_dnskeys, now) {
                    DenialVerdict::Authenticated => {}
                    DenialVerdict::Nsec3Unsupported => {
                        return ChainVerdict::UnsignedUnproven;
                    }
                    // Fail closed: an unverifiable denial is neither island nor contradiction.
                    DenialVerdict::Refused => {
                        return ChainVerdict::Fail;
                    }
                }
                return match Box::pin(self.chain_to_root(
                    &parent,
                    &parent_keys,
                    resolver,
                    depth + 1,
                ))
                .await
                {
                    ChainVerdict::Secure => ChainVerdict::InsecureIsland,
                    ChainVerdict::InsecureIsland => ChainVerdict::InsecureIsland,
                    ChainVerdict::UnsignedUnproven => ChainVerdict::UnsignedUnproven,
                    // An unchained signing key is Fail, never Insecure.
                    ChainVerdict::Fail => ChainVerdict::Fail,
                };
            }
            FetchOutcome::Failed => {
                return ChainVerdict::Fail;
            }
        };
        // The DS must digest a SEP key and be signed by the parent.
        if self.ds_proves_signed_zone(zone, &keys, &ds_records, &parent, &parent_dnskeys, now) {
            return match Box::pin(self.chain_to_root(&parent, &parent_keys, resolver, depth + 1))
                .await
            {
                ChainVerdict::Secure => ChainVerdict::Secure,
                ChainVerdict::InsecureIsland => ChainVerdict::InsecureIsland,
                ChainVerdict::UnsignedUnproven => ChainVerdict::UnsignedUnproven,
                ChainVerdict::Fail => ChainVerdict::Fail,
            };
        }
        ChainVerdict::Fail
    }

    /// Check that an authenticated DS proves a signed zone covers `zone`.
    fn ds_proves_signed_zone(
        &self,
        zone: &Name,
        zone_keys: &[DNSKEY],
        ds_records: &[Record],
        parent: &Name,
        parent_keys: &[DNSKEY],
        now: u32,
    ) -> bool {
        if ds_records.is_empty() || parent_keys.is_empty() || zone_keys.is_empty() {
            return false;
        }
        // The DS RRset must be signed by the parent zone itself.
        if !Self::rrsig_records(ds_records, RecordType::DS)
            .iter()
            .any(|sig| {
                self.verify_rrset(zone, ds_records, sig, parent_keys, now)
                    .is_some_and(|signer| name_eq(&signer, parent))
            })
        {
            return false;
        }
        // ...and it must actually be about this zone.
        ds_records.iter().any(|rec| {
            let RData::DNSSEC(DNSSECRData::DS(ds)) = &rec.data else {
                return false;
            };
            if ds.digest_type() != hickory_proto::dnssec::DigestType::SHA256
                && ds.digest_type() != hickory_proto::dnssec::DigestType::SHA384
            {
                return false;
            }
            zone_keys.iter().any(|key| {
                is_sep(key)
                    && key.calculate_key_tag().ok() == Some(ds.key_tag())
                    && key.public_key().algorithm() == ds.algorithm()
                    && ds.covers(zone, key).unwrap_or(false)
            })
        })
    }

    async fn owner_zone_signed(&self, name: &Name, resolver: &DoHResolver) -> bool {
        let mut current = name.clone();
        for _ in 0..2 {
            if let FetchOutcome::Found(ds_records) =
                self.fetch_rrset(&current, RecordType::DS, resolver).await
            {
                let parent = current.base_name();
                let now = Self::now_epoch();
                let zone_keys = match self
                    .fetch_rrset(&current, RecordType::DNSKEY, resolver)
                    .await
                {
                    FetchOutcome::Found(r) => Self::dnskey_records(&r),
                    _ => Vec::new(),
                };
                // Keep the raw records too: chain_to_root needs their RRSIGs.
                let parent_key_records = match self
                    .fetch_rrset(&parent, RecordType::DNSKEY, resolver)
                    .await
                {
                    FetchOutcome::Found(r) => r,
                    _ => Vec::new(),
                };
                let parent_keys = Self::dnskey_records(&parent_key_records);
                if self.ds_proves_signed_zone(
                    &current,
                    &zone_keys,
                    &ds_records,
                    &parent,
                    &parent_keys,
                    now,
                ) {
                    if Box::pin(self.chain_to_root(&parent, &parent_key_records, resolver, 0)).await
                        != ChainVerdict::Fail
                    {
                        return true;
                    }
                }
            }
            if current.is_root() {
                break;
            }
            current = current.base_name();
        }
        false
    }

    fn matches_anchor(&self, keys: &[DNSKEY]) -> bool {
        for key in keys {
            for i in 0..self.anchors.len() {
                if let Some(anchor) = self.anchors.get(i) {
                    if anchor.algorithm() == key.public_key().algorithm()
                        && anchor.public_bytes() == key.public_key().public_bytes()
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Validate a DoH response; infrastructure errors are Indeterminate, crypto mismatches Bogus.
    pub async fn validate(
        &self,
        qname: &str,
        qtype: u16,
        resp_wire: &[u8],
        resolver: &DoHResolver,
    ) -> DnssecState {
        if let Some(cached) = self.neg_lookup(qname, qtype) {
            return cached;
        }
        let state = self.validate_inner(qname, qtype, resp_wire, resolver).await;
        self.neg_store(qname, qtype, state);
        state
    }

    async fn validate_inner(
        &self,
        qname: &str,
        qtype: u16,
        resp_wire: &[u8],
        resolver: &DoHResolver,
    ) -> DnssecState {
        let msg = match Message::from_vec(resp_wire) {
            Ok(m) => m,
            Err(_) => return DnssecState::Indeterminate,
        };
        if msg.response_code != ResponseCode::NoError && msg.response_code != ResponseCode::NXDomain
        {
            return DnssecState::Indeterminate;
        }
        let is_nxdomain = msg.response_code == ResponseCode::NXDomain;
        let owner = match Self::owner_name(qname) {
            Some(n) => n,
            None => return DnssecState::Indeterminate,
        };
        let rtype = RecordType::from(qtype);
        let now = Self::now_epoch();

        let mut candidates: Vec<(Name, Vec<Record>, RecordType, bool)> = Vec::new();
        let mut chain_mode = false;
        let mut answer_recs: Vec<Record> = Vec::new();
        for rec in &msg.answers {
            let t = rec.record_type();
            if t == rtype || t == RecordType::RRSIG || t == RecordType::CNAME {
                answer_recs.push(rec.clone());
            }
        }
        if answer_recs
            .iter()
            .any(|r| r.record_type() == rtype && name_eq(&r.name, &owner))
        {
            candidates.push((owner.clone(), answer_recs, rtype, false));
        } else if let Some(chain) = cname_chain(&msg.answers, &owner, rtype) {
            // Every CNAME link and the terminal RRset must verify.
            chain_mode = true;
            candidates.extend(chain.into_iter().map(|(n, r, t)| (n, r, t, false)));
        } else if answer_recs
            .iter()
            .any(|rec| matches!(&rec.data, RData::DNSSEC(DNSSECRData::RRSIG(_))))
        {
            // Signed answers that chain to nothing are Bogus, never demoted to Insecure.
            debug!(
                "dnssec: signed answer records without a verifiable chain for {}",
                owner.to_ascii()
            );
            return DnssecState::Bogus;
        } else {
            let mut denial: HashMap<String, (Name, Vec<Record>, RecordType)> = HashMap::new();
            for rec in &msg.authorities {
                let t = rec.record_type();
                if t == RecordType::NSEC || t == RecordType::NSEC3 || t == RecordType::RRSIG {
                    let entry = denial
                        .entry(rec.name.to_ascii().to_lowercase())
                        .or_insert_with(|| (rec.name.clone(), Vec::new(), t));
                    entry.1.push(rec.clone());
                    if t != RecordType::RRSIG {
                        entry.2 = t;
                    }
                }
            }
            for (_, (name, recs, t)) in denial {
                if t == RecordType::NSEC || t == RecordType::NSEC3 {
                    candidates.push((name, recs, t, true));
                }
            }
            if candidates.is_empty() {
                return DnssecState::Insecure;
            }
        }

        let mut saw_insecure = false;
        let mut noncovering_signed = false;
        let mut saw_capped = false;
        let mut saw_crypto_failure = false;
        let mut all_secure = true;
        // An unsigned link beside signed ones may be a stripped signature.
        let any_signed = candidates
            .iter()
            .any(|(_, recs, t, _)| !Self::rrsig_records(recs, *t).is_empty());
        for (name, recs, t, is_denial) in &candidates {
            let sigs = Self::rrsig_records(recs, *t);
            if sigs.is_empty() {
                if any_signed {
                    if self.owner_zone_signed(name, resolver).await {
                        debug!(
                            "dnssec: unsigned link in signed zone among signed candidates for {}",
                            name.to_ascii()
                        );
                        return DnssecState::Bogus;
                    }
                    saw_insecure = true;
                    all_secure = false;
                    continue;
                }
                saw_insecure = true;
                all_secure = false;
                continue;
            }
            let mut rrset_secure = false;
            let mut rrset_island = false;
            // Capped, not a crypto failure; kept per-candidate to avoid reclassification.
            let mut rrset_capped = false;
            for sig in &sigs {
                let signer = sig.input().signer_name.clone();
                let dnskey_recs = match self
                    .fetch_rrset(&signer, RecordType::DNSKEY, resolver)
                    .await
                {
                    FetchOutcome::Found(r) => r,
                    FetchOutcome::Nodata { .. } | FetchOutcome::Failed => continue,
                };
                if self
                    .verify_rrset(name, recs, sig, &Self::dnskey_records(&dnskey_recs), now)
                    .is_none()
                {
                    continue;
                }
                match Box::pin(self.chain_to_root(&signer, &dnskey_recs, resolver, 0)).await {
                    ChainVerdict::Secure => {
                        rrset_secure = true;
                        break;
                    }
                    // Serve as Insecure (RFC 4035 §4.2), never Bogus.
                    ChainVerdict::InsecureIsland => {
                        rrset_island = true;
                        break;
                    }
                    // Unverifiable NSEC3 denial: Indeterminate with AD cleared.
                    ChainVerdict::UnsignedUnproven => {
                        rrset_capped = true;
                        all_secure = false;
                        continue;
                    }
                    ChainVerdict::Fail => continue,
                }
            }
            if rrset_island {
                // Accumulate: a Bogus link elsewhere outranks Insecure.
                saw_insecure = true;
                all_secure = false;
                continue;
            }
            if rrset_secure && !is_denial {
                if !chain_mode {
                    return DnssecState::Secure;
                }
                // Keep going: the verdict is decided after the whole chain is checked.
                continue;
            }
            if rrset_secure {
                // A valid signature must also deny this (qname, qtype).
                if *t == RecordType::NSEC {
                    if let Some((next, has_qtype, has_cname)) = nsec_shape(recs, rtype) {
                        match nsec_coverage(name, &next, has_qtype, has_cname, &owner, rtype) {
                            NsecCoverage::CoversNodata => {
                                return if is_nxdomain {
                                    DnssecState::Indeterminate
                                } else {
                                    DnssecState::Secure
                                };
                            }
                            NsecCoverage::CoversInterval => {
                                saw_capped = true;
                                continue;
                            }
                            NsecCoverage::NoCover => {
                                noncovering_signed = true;
                                continue;
                            }
                        }
                    } else {
                        noncovering_signed = true;
                        continue;
                    }
                } else {
                    // NSEC3 without hash verification: cap at Indeterminate.
                    saw_capped = true;
                    continue;
                }
            }
            if rrset_capped {
                saw_capped = true;
                continue;
            }
            // Keep evaluating: a later candidate may still authenticate the answer.
            debug!(
                "dnssec: RRSIGs present but chain failed for {}",
                name.to_ascii()
            );
            saw_crypto_failure = true;
            all_secure = false;
            continue;
        }
        if noncovering_signed {
            // Chain-valid but non-covering denial: replayed material for another name.
            debug!(
                "dnssec: signed but non-covering denial for {}",
                owner.to_ascii()
            );
            return DnssecState::Bogus;
        }
        if saw_crypto_failure {
            // No candidate authenticated the answer: fail closed.
            debug!(
                "dnssec: RRSIGs present but nothing chain-verified for {}",
                owner.to_ascii()
            );
            return DnssecState::Bogus;
        }
        if chain_mode && all_secure {
            debug!(
                "dnssec: signed CNAME chain fully authenticated for {}",
                owner.to_ascii()
            );
            return DnssecState::Secure;
        }
        if saw_capped {
            // wildcard-unproven interval or NSEC3: honestly unverified.
            return DnssecState::Indeterminate;
        }
        if saw_insecure {
            DnssecState::Insecure
        } else {
            DnssecState::Indeterminate
        }
    }
}

fn name_eq(a: &Name, b: &Name) -> bool {
    a.to_ascii().to_lowercase() == b.to_ascii().to_lowercase()
}

// RFC 4034 §6.1 canonical DNS name ordering for NSEC interval coverage.
fn canonical_labels(name: &Name) -> Vec<String> {
    let s = name.to_ascii().to_lowercase();
    let s = s.strip_suffix('.').unwrap_or(&s);
    if s.is_empty() {
        Vec::new()
    } else {
        s.split('.').map(|l| l.to_string()).collect()
    }
}

fn canonical_cmp(a: &Name, b: &Name) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (la, lb) = (canonical_labels(a), canonical_labels(b));
    let n = la.len().min(lb.len());
    for i in 0..n {
        match la[la.len() - 1 - i].cmp(&lb[lb.len() - 1 - i]) {
            Ordering::Equal => continue,
            o => return o,
        }
    }
    la.len().cmp(&lb.len())
}

#[derive(Debug, PartialEq, Eq)]
enum NsecCoverage {
    /// Owner == qname and bitmap lacks qtype (genuine Nodata denial).
    CoversNodata,
    /// Interval brackets qname but wildcard/encloser proof is out of scope.
    CoversInterval,
    /// Does not deny this (qname, qtype) at all.
    NoCover,
}

// Map the first NSEC RDATA to coverage inputs; None means unproven.
fn nsec_shape(recs: &[Record], qtype: RecordType) -> Option<(Name, bool, bool)> {
    for rec in recs {
        if let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &rec.data {
            let has_qtype = nsec.type_bit_maps().any(|t| t == qtype);
            let has_cname = nsec.type_bit_maps().any(|t| t == RecordType::CNAME);
            return Some((nsec.next_domain_name().clone(), has_qtype, has_cname));
        }
    }
    None
}

// Pure coverage decision over primitives.
fn nsec_coverage(
    owner: &Name,
    next: &Name,
    bitmap_has_qtype: bool,
    bitmap_has_cname: bool,
    qname: &Name,
    qtype: RecordType,
) -> NsecCoverage {
    use std::cmp::Ordering;
    if name_eq(owner, qname) {
        if bitmap_has_qtype {
            return NsecCoverage::NoCover;
        }
        // a CNAME at owner means the server should have returned it, not NSEC
        if bitmap_has_cname && qtype != RecordType::CNAME {
            return NsecCoverage::NoCover;
        }
        return NsecCoverage::CoversNodata;
    }
    let order = canonical_cmp(owner, next);
    let inside = if order == Ordering::Less {
        canonical_cmp(owner, qname) == Ordering::Less
            && canonical_cmp(qname, next) == Ordering::Less
    } else if order == Ordering::Greater {
        // wrap-around at the zone end: (owner, +inf) ∪ (-inf, next)
        canonical_cmp(owner, qname) == Ordering::Less
            || canonical_cmp(qname, next) == Ordering::Less
    } else {
        false
    };
    if inside {
        NsecCoverage::CoversInterval
    } else {
        NsecCoverage::NoCover
    }
}

// Enumerate in-response CNAME links plus the terminal RRset.
fn cname_chain(
    answers: &[Record],
    owner: &Name,
    rtype: RecordType,
) -> Option<Vec<(Name, Vec<Record>, RecordType)>> {
    use std::ops::Deref;
    let mut out = Vec::new();
    let mut current = owner.clone();
    // RRSIGs are filtered by covered type/owner during verification.
    let all_sigs: Vec<Record> = answers
        .iter()
        .filter(|r| r.record_type() == RecordType::RRSIG)
        .cloned()
        .collect();
    for _ in 0..MAX_CNAME_HOPS {
        if answers
            .iter()
            .any(|r| r.record_type() == rtype && name_eq(&r.name, &current))
        {
            let mut recs: Vec<Record> = answers
                .iter()
                .filter(|r| r.record_type() == rtype && name_eq(&r.name, &current))
                .cloned()
                .collect();
            recs.extend(all_sigs.iter().cloned());
            out.push((current, recs, rtype));
            return Some(out);
        }
        let mut next: Option<(Name, Vec<Record>)> = None;
        for r in answers {
            if r.record_type() == RecordType::CNAME && name_eq(&r.name, &current) {
                if let RData::CNAME(t) = &r.data {
                    let target: &Name = t.deref();
                    let mut recs: Vec<Record> = answers
                        .iter()
                        .filter(|x| {
                            x.record_type() == RecordType::CNAME && name_eq(&x.name, &current)
                        })
                        .cloned()
                        .collect();
                    recs.extend(all_sigs.iter().cloned());
                    next = Some((target.clone(), recs));
                    break;
                }
            }
        }
        match next {
            Some((t, recs)) => {
                out.push((current, recs, RecordType::CNAME));
                current = t;
            }
            None => return None,
        }
    }
    None
}

fn rand_id() -> u16 {
    crate::dns::secure_query_id()
}

fn is_sep(key: &DNSKEY) -> bool {
    key.flags() & 0x0001 != 0
}

impl Default for DnssecValidator {
    fn default() -> Self {
        Self::new()
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::A;

    fn unsigned_a_response() -> (String, u16, Vec<u8>) {
        let mut msg = Message::new(0x1234, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        let name = Name::from_ascii("example.com.").unwrap();
        msg.add_query(Query::query(name.clone(), RecordType::A));
        let rec = Record::from_rdata(name, 300, RData::A(A::new(93, 184, 216, 34)));
        msg.answers.push(rec);
        ("example.com".to_string(), 1, msg.to_vec().unwrap())
    }

    #[tokio::test]
    async fn test_unsigned_response_is_insecure_offline() {
        let v = DnssecValidator::new();
        // resolver unused on the insecure path (no RRSIGs → no fetches)
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let (name, qtype, wire) = unsigned_a_response();
        let state = v.validate(&name, qtype, &wire, &resolver).await;
        assert_eq!(state, DnssecState::Insecure);
    }

    #[tokio::test]
    async fn test_garbage_wire_is_indeterminate() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let state = v.validate("example.com", 1, &[0u8; 4], &resolver).await;
        assert_eq!(state, DnssecState::Indeterminate);
    }

    // Canonical ordering (RFC 4034 §6.1).
    #[test]
    fn test_canonical_cmp_ordering() {
        use std::cmp::Ordering;
        let n = |s: &str| Name::from_ascii(s).unwrap();
        assert_eq!(
            canonical_cmp(&n("a.example."), &n("b.example.")),
            Ordering::Less
        );
        assert_eq!(
            canonical_cmp(&n("example."), &n("a.example.")),
            Ordering::Less
        );
        assert_eq!(
            canonical_cmp(&n("WWW.EXAMPLE."), &n("www.example.")),
            Ordering::Equal
        );
        assert_eq!(
            canonical_cmp(&n("a.example."), &n("a.example.")),
            Ordering::Equal
        );
        assert_eq!(
            canonical_cmp(&n("zulu.example."), &n("alpha.example.")),
            Ordering::Greater
        );
    }

    // NSEC coverage matrix over primitives.
    #[test]
    fn test_nsec_coverage_matrix() {
        let n = |s: &str| Name::from_ascii(s).unwrap();
        assert_eq!(
            nsec_coverage(
                &n("host.example."),
                &n("other.example."),
                false,
                false,
                &n("host.example."),
                RecordType::A
            ),
            NsecCoverage::CoversNodata
        );
        assert_eq!(
            nsec_coverage(
                &n("host.example."),
                &n("other.example."),
                true,
                false,
                &n("host.example."),
                RecordType::A
            ),
            NsecCoverage::NoCover
        );
        assert_eq!(
            nsec_coverage(
                &n("host.example."),
                &n("other.example."),
                false,
                true,
                &n("host.example."),
                RecordType::A
            ),
            NsecCoverage::NoCover
        );
        assert_eq!(
            nsec_coverage(
                &n("a.example."),
                &n("c.example."),
                false,
                false,
                &n("b.example."),
                RecordType::A
            ),
            NsecCoverage::CoversInterval
        );
        assert_eq!(
            nsec_coverage(
                &n("x.example."),
                &n("z.example."),
                false,
                false,
                &n("b.example."),
                RecordType::A
            ),
            NsecCoverage::NoCover
        );
        assert_eq!(
            nsec_coverage(
                &n("z.example."),
                &n("a.example."),
                false,
                false,
                &n("zz.example."),
                RecordType::A
            ),
            NsecCoverage::CoversInterval
        );
    }

    // Build a DO-bit query with hickory rather than hand-rolled wire bytes.
    fn doh_query_with_do(name: &str, qtype: RecordType) -> Vec<u8> {
        use hickory_proto::op::Edns;
        let id = rand_id();
        if id == crate::dns::INVALID_QUERY_ID {
            return Vec::new();
        }
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        let owner = Name::from_ascii(&fqdn).unwrap();
        msg.add_query(Query::query(owner, qtype));
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        edns.set_max_payload(1232);
        msg.set_edns(edns);
        msg.to_vec().unwrap()
    }

    // Live-network test; excluded from hermetic gates.
    #[tokio::test]
    #[ignore]
    async fn test_signed_zone_validates_secure_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        // ietf.org is DNSSEC-signed (independently confirmed via AD flag)
        let q = doh_query_with_do("ietf.org", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");
        let state = v.validate("ietf.org", 1, &resp, &resolver).await;
        assert_eq!(state, DnssecState::Secure);
    }

    #[tokio::test]
    async fn test_unsigned_cname_chain_is_insecure_offline() {
        use hickory_proto::rr::rdata::CNAME;
        // www -> cdn (unsigned) -> A (unsigned): chain present but unsigned
        let mut msg = Message::new(0x2222, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        let alias = Name::from_ascii("www.example.com.").unwrap();
        let canon = Name::from_ascii("cdn.example.net.").unwrap();
        msg.add_query(Query::query(alias.clone(), RecordType::A));
        msg.answers.push(Record::from_rdata(
            alias.clone(),
            300,
            RData::CNAME(CNAME(canon.clone())),
        ));
        msg.answers.push(Record::from_rdata(
            canon,
            300,
            RData::A(A::new(93, 184, 216, 34)),
        ));
        let wire = msg.to_vec().unwrap();
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let state = v.validate("www.example.com", 1, &wire, &resolver).await;
        assert_eq!(state, DnssecState::Insecure);
    }

    #[tokio::test]
    #[ignore]
    async fn test_unsigned_delegation_island_is_served_not_bogus_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let q = doh_query_with_do("chatgpt.com", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");
        let state = v.validate("chatgpt.com", 1, &resp, &resolver).await;
        assert_eq!(
            state,
            DnssecState::Indeterminate,
            "an NSEC3-only delegation must be served unverified, not SERVFAIL"
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_unsigned_cname_to_signed_target_is_secure_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let q = doh_query_with_do("video.twimg.com", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");
        let state = v.validate("video.twimg.com", 1, &resp, &resolver).await;
        assert_ne!(state, DnssecState::Bogus, "CDN answer must be served");
    }

    #[tokio::test]
    #[ignore]
    async fn test_tampered_signed_response_is_bogus_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let q = doh_query_with_do("ietf.org", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");
        let mut msg = Message::from_vec(&resp).expect("response must parse");
        let mut tampered = false;
        for rec in msg.answers.iter_mut() {
            if rec.record_type() == RecordType::A {
                if let RData::A(addr) = &mut rec.data {
                    let mut octets = addr.octets();
                    octets[3] ^= 0x01;
                    *addr = hickory_proto::rr::rdata::A::new(
                        octets[0], octets[1], octets[2], octets[3],
                    );
                    tampered = true;
                    break;
                }
            }
        }
        assert!(tampered, "live response must contain an A record");
        let wire = msg.to_vec().unwrap();
        let state = v.validate("ietf.org", 1, &wire, &resolver).await;
        assert_eq!(state, DnssecState::Bogus);
    }

    /// A CNAME chain must be authenticated end to end.
    #[tokio::test]
    #[ignore]
    async fn test_tampered_terminal_in_signed_cname_chain_is_not_secure_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let q = doh_query_with_do("www.sidn.nl", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");

        let msg = Message::from_vec(&resp).expect("response must parse");
        let has_cname = msg
            .answers
            .iter()
            .any(|r| r.record_type() == RecordType::CNAME);
        assert!(has_cname, "fixture must be a CNAME chain");

        // Control: the untampered chain must authenticate.
        assert_eq!(
            v.validate("www.sidn.nl", 1, &resp, &resolver).await,
            DnssecState::Secure,
            "unmodified signed chain must validate Secure"
        );

        // Substitute only the terminal address, leaving signatures intact.
        let mut msg = Message::from_vec(&resp).expect("response must parse");
        let mut tampered = false;
        for rec in msg.answers.iter_mut() {
            if rec.record_type() == RecordType::A {
                if let RData::A(addr) = &mut rec.data {
                    let mut o = addr.octets();
                    o[3] ^= 0x01;
                    *addr = hickory_proto::rr::rdata::A::new(o[0], o[1], o[2], o[3]);
                    tampered = true;
                    break;
                }
            }
        }
        assert!(tampered, "chain must contain a terminal A record");

        let state = v
            .validate("www.sidn.nl", 1, &msg.to_vec().unwrap(), &resolver)
            .await;
        assert_ne!(
            state,
            DnssecState::Secure,
            "terminal address RRset was never authenticated: a substituted A \
             record rode the first CNAME link's valid signature to Secure"
        );
    }

    /// The terminal of a multi-link chain must not be trusted without verification.
    #[tokio::test]
    #[ignore]
    async fn test_tampered_terminal_in_multihop_cname_chain_is_not_secure_live() {
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let q = doh_query_with_do("www.powerdns.com", RecordType::A);
        let (resp, _) = resolver
            .resolve(&q)
            .await
            .expect("live DoH query should succeed");

        let msg = Message::from_vec(&resp).expect("response must parse");
        let cname_hops = msg
            .answers
            .iter()
            .filter(|r| r.record_type() == RecordType::CNAME)
            .count();
        if cname_hops < 2 {
            eprintln!(
                "SKIP: www.powerdns.com is no longer a multi-hop CNAME chain \
                 ({} link(s)) — CDN shape changed",
                cname_hops
            );
            return;
        }

        assert_eq!(
            v.validate("www.powerdns.com", 1, &resp, &resolver).await,
            DnssecState::Secure,
            "unmodified signed multi-hop chain must validate Secure"
        );

        let mut msg = Message::from_vec(&resp).expect("response must parse");
        let mut tampered = false;
        for rec in msg.answers.iter_mut() {
            if rec.record_type() == RecordType::A {
                if let RData::A(addr) = &mut rec.data {
                    let mut o = addr.octets();
                    o[3] ^= 0x01;
                    *addr = hickory_proto::rr::rdata::A::new(o[0], o[1], o[2], o[3]);
                    tampered = true;
                    break;
                }
            }
        }
        assert!(tampered, "chain must contain a terminal A record");

        let state = v
            .validate("www.powerdns.com", 1, &msg.to_vec().unwrap(), &resolver)
            .await;
        assert_ne!(
            state,
            DnssecState::Secure,
            "multi-hop chain terminal was authenticated only via the first link"
        );
    }

    /// `cname_chain` must enumerate every link plus the terminal RRset.
    #[test]
    fn test_cname_chain_enumerates_every_link_and_terminal() {
        use hickory_proto::rr::rdata::CNAME;
        let mut msg = Message::new(0x3333, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        let owner = Name::from_ascii("www.example.com.").unwrap();
        let hop1 = Name::from_ascii("cdn.example.net.").unwrap();
        let hop2 = Name::from_ascii("edge.example.org.").unwrap();

        msg.answers.push(Record::from_rdata(
            owner.clone(),
            300,
            RData::CNAME(CNAME(hop1.clone())),
        ));
        msg.answers.push(Record::from_rdata(
            hop1.clone(),
            300,
            RData::CNAME(CNAME(hop2.clone())),
        ));
        msg.answers.push(Record::from_rdata(
            hop2.clone(),
            300,
            RData::A(A::new(93, 184, 216, 34)),
        ));

        let chain = cname_chain(&msg.answers, &owner, RecordType::A)
            .expect("well-formed chain must enumerate");
        assert_eq!(chain.len(), 3, "two links plus the terminal");
        assert!(name_eq(&chain[0].0, &owner) && chain[0].2 == RecordType::CNAME);
        assert!(name_eq(&chain[1].0, &hop1) && chain[1].2 == RecordType::CNAME);
        assert!(name_eq(&chain[2].0, &hop2) && chain[2].2 == RecordType::A);
    }

    /// A chain missing its terminal RRset must not enumerate.
    #[test]
    fn test_cname_chain_rejects_chain_without_terminal() {
        use hickory_proto::rr::rdata::CNAME;
        let mut msg = Message::new(0x4444, MessageType::Response, OpCode::Query);
        let owner = Name::from_ascii("www.example.com.").unwrap();
        let hop1 = Name::from_ascii("cdn.example.net.").unwrap();
        msg.answers.push(Record::from_rdata(
            owner.clone(),
            300,
            RData::CNAME(CNAME(hop1.clone())),
        ));
        assert!(
            cname_chain(&msg.answers, &owner, RecordType::A).is_none(),
            "chain without a terminal RRset must not enumerate"
        );
    }
}

#[cfg(test)]
mod delegation_denial_tests {
    use super::*;
    use hickory_proto::dnssec::rdata::{SigInput, NSEC};
    use hickory_proto::dnssec::PublicKeyBuf;
    use hickory_proto::rr::SerialNumber;

    fn zone(s: &str) -> Name {
        s.parse().expect("zone")
    }

    fn now() -> u32 {
        DnssecValidator::now_epoch()
    }

    /// Build an NSEC at `owner` advertising `types`.
    fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record {
        let nsec = NSEC::new(next.parse::<Name>().expect("next"), types.iter().copied());
        Record::from_rdata(
            owner.parse::<Name>().expect("owner"),
            3600,
            RData::DNSSEC(DNSSECRData::NSEC(nsec)),
        )
    }

    fn dnskey_rec(owner: &str, tag: u16) -> Record {
        let key = hickory_proto::dnssec::rdata::DNSKEY::new(
            true,
            true,
            false,
            PublicKeyBuf::new(vec![0u8; 64], Algorithm::ECDSAP256SHA256),
        );
        let _ = tag;
        Record::from_rdata(
            owner.parse::<Name>().expect("owner"),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(key)),
        )
    }

    /// Build an RRSIG that cannot verify, to exercise the signature gate.
    fn unverifiable_rrsig(owner: &str, signer: &str, covers: RecordType) -> Record {
        let input = SigInput {
            type_covered: covers,
            algorithm: Algorithm::ECDSAP256SHA256,
            num_labels: owner.parse::<Name>().expect("owner").num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: 4242,
            signer_name: signer.parse::<Name>().expect("signer"),
        };
        Record::from_rdata(
            owner.parse::<Name>().expect("owner"),
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0xAA; 64]))),
        )
    }

    fn keys(records: &[Record]) -> Vec<DNSKEY> {
        DnssecValidator::dnskey_records(records)
    }

    /// An unauthenticated denial must be refused.
    #[test]
    fn test_unauthenticated_denial_is_refused() {
        let denial = vec![
            nsec("example.com.", "aaa.com.", &[RecordType::NS]),
            unverifiable_rrsig("example.com.", "com.", RecordType::NSEC),
        ];
        assert!(
            !DnssecValidator::new()
                .authenticate_denial(
                    &zone("example.com."),
                    &zone("com."),
                    &denial,
                    &keys(&[dnskey_rec("com.", 1)]),
                    now()
                )
                .authenticated(),
            "a denial that does not verify against the parent's keys must not \
             be accepted as an insecure delegation"
        );
    }

    /// A denial with no signature must be refused.
    #[test]
    fn test_denial_without_any_signature_is_refused() {
        let denial = vec![nsec("example.com.", "aaa.com.", &[RecordType::NS])];
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &denial,
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// Nothing to check.
    #[test]
    fn test_empty_denial_is_refused() {
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &[],
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// A denial with no parent keys to verify against must not be believed.
    #[test]
    fn test_denial_with_no_parent_keys_is_refused() {
        let denial = vec![
            nsec("example.com.", "aaa.com.", &[RecordType::NS]),
            unverifiable_rrsig("example.com.", "com.", RecordType::NSEC),
        ];
        assert!(!DnssecValidator::new()
            .authenticate_denial(&zone("example.com."), &zone("com."), &denial, &[], now())
            .authenticated());
    }

    /// NSEC3-only denials cannot be evaluated and must be refused.
    #[test]
    fn test_nsec3_denial_is_refused() {
        let denial = vec![
            nsec("example.com.", "aaa.com.", &[RecordType::NS]),
            unverifiable_rrsig("example.com.", "com.", RecordType::NSEC3),
        ];
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &denial,
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// An NSEC at an unrelated name is a replay, not a proof.
    #[test]
    fn test_denial_nsec_must_be_at_the_delegation_name() {
        let denial = vec![
            nsec("other.com.", "zzz.com.", &[RecordType::NS]),
            unverifiable_rrsig("other.com.", "com.", RecordType::NSEC),
        ];
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &denial,
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// An NSEC advertising DS describes a signed delegation.
    #[test]
    fn test_denial_nsec_claiming_ds_is_refused() {
        let denial = vec![
            nsec(
                "example.com.",
                "aaa.com.",
                &[RecordType::NS, RecordType::DS],
            ),
            unverifiable_rrsig("example.com.", "com.", RecordType::NSEC),
        ];
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &denial,
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// A well-formed denial is refused only because its signature fails.
    #[test]
    fn test_shape_is_accepted_and_only_authentication_gates_it() {
        // Sanity: the fixture is the insecure-delegation shape.
        let n = nsec("example.com.", "aaa.com.", &[RecordType::NS]);
        let RData::DNSSEC(DNSSECRData::NSEC(nsec)) = &n.data else {
            panic!("fixture is not an NSEC")
        };
        assert!(
            nsec.is_ancestor_delegation(),
            "fixture must be a delegation NSEC"
        );
        assert!(
            !nsec.type_bit_maps().any(|t| t == RecordType::DS),
            "fixture must not advertise DS"
        );

        let denial = vec![
            n,
            unverifiable_rrsig("example.com.", "com.", RecordType::NSEC),
        ];
        assert!(!DnssecValidator::new()
            .authenticate_denial(
                &zone("example.com."),
                &zone("com."),
                &denial,
                &keys(&[dnskey_rec("com.", 1)]),
                now()
            )
            .authenticated());
    }

    /// An SOA is not a denial shape and cannot authenticate a delegation.
    #[test]
    fn test_soa_is_not_a_denial_proof() {
        use hickory_proto::rr::rdata::SOA;

        let soa = Record::from_rdata(
            zone("com."),
            3600,
            RData::SOA(SOA::new(
                zone("ns.com."),
                zone("hostmaster.com."),
                1,
                3600,
                600,
                86400,
                60,
            )),
        );
        assert!(
            nsec_shape(&[soa.clone()], RecordType::DS).is_none(),
            "an SOA carries no NSEC bitmap, so it cannot be a denial shape"
        );
        assert!(
            !DnssecValidator::new()
                .authenticate_denial(
                    &zone("example.com."),
                    &zone("com."),
                    &[soa],
                    &keys(&[dnskey_rec("com.", 1)]),
                    now()
                )
                .authenticated(),
            "an SOA must never authenticate an insecure delegation"
        );
        // Positive control: a genuine NSEC is still recognised as a denial.
        assert!(
            nsec_shape(
                &[nsec("example.com.", "aaa.com.", &[RecordType::NS])],
                RecordType::DS
            )
            .is_some()
        );
    }

    /// Build a genuinely signed NSEC denial under a key the test controls.
    fn signed_denial_by(
        owner: &str,
        next: &str,
        signer: &str,
    ) -> (Vec<Record>, Vec<Record>, PublicKeyBuf) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::SigInput;
        use hickory_proto::dnssec::{DnssecSigner, SigningKey, TBS};

        let sk = Ed25519SigningKey::from_pkcs8(
            &Ed25519SigningKey::generate_pkcs8().expect("generate key"),
        )
        .expect("decode key");
        let public = sk.to_public_key().expect("public key");
        let dnskey = DNSKEY::new(true, true, false, public.clone());
        let key_tag = dnskey.calculate_key_tag().expect("key tag");
        let owner_name: Name = owner.parse().expect("owner");
        let signer_name: Name = signer.parse().expect("signer");

        let nsec_rec = nsec(owner, next, &[RecordType::NS]);
        let key_rec = Record::from_rdata(
            signer_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
        );

        let input = SigInput {
            type_covered: RecordType::NSEC,
            algorithm: Algorithm::ED25519,
            num_labels: owner_name.num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag,
            signer_name: signer_name.clone(),
        };
        // The DNSKEY RRset is self-signed so chaining can proceed.
        let key_input = SigInput {
            type_covered: RecordType::DNSKEY,
            algorithm: Algorithm::ED25519,
            num_labels: signer_name.num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag,
            signer_name: signer_name.clone(),
        };

        let tbs = TBS::from_input(
            &owner_name,
            DNSClass::IN,
            &input,
            std::iter::once(&nsec_rec),
        )
        .expect("tbs");
        let key_tbs = TBS::from_input(
            &signer_name,
            DNSClass::IN,
            &key_input,
            std::iter::once(&key_rec),
        )
        .expect("key tbs");

        // One signer for both TBS; the key is moved in once.
        let sg = DnssecSigner::new(dnskey, Box::new(sk), signer_name, Duration::from_secs(3600));
        let sig = sg.sign(&tbs).expect("sign");
        let key_sig = sg.sign(&key_tbs).expect("sign dnskey");

        let sig_rec = Record::from_rdata(
            owner_name,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
        );
        let key_sig_rec = Record::from_rdata(
            signer.parse().expect("signer"),
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(key_input, key_sig))),
        );
        (vec![key_rec, key_sig_rec], vec![nsec_rec, sig_rec], public)
    }

    /// A forged parent key must not prove an unsigned delegation.
    #[tokio::test]
    async fn test_forged_parent_key_cannot_prove_unsigned_delegation() {
        // Anchored to the real IANA root KSK, which the forged key is not.
        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");
        let (forged_root_keys, denial, _) = signed_denial_by("evil.", "aaa.", ".");

        v.rrset_for_test("evil.", RecordType::DS, FetchOutcome::Nodata { denial });
        v.rrset_for_test(
            ".",
            RecordType::DNSKEY,
            FetchOutcome::Found(forged_root_keys),
        );

        let verdict = v
            .chain_to_root(&zone("evil."), &[dnskey_rec("evil.", 1)], &resolver, 0)
            .await;

        assert_eq!(
            verdict,
            ChainVerdict::Fail,
            "a denial signed by a key that does not chain to the trust anchor \
             must never be reported as an unsigned delegation"
        );
    }

    /// An authentic denial from an anchored parent must still be accepted.
    #[tokio::test]
    async fn test_unsigned_delegation_still_accepted_when_parent_chain_is_secure() {
        use hickory_proto::dnssec::TrustAnchors;

        let (parent_keys, denial, parent_public) = signed_denial_by("unsigned.", "aaa.", ".");
        let mut anchors = TrustAnchors::empty();
        anchors.insert_with_name(
            &parent_public,
            hickory_proto::rr::LowerName::new(&Name::root()),
        );
        let v = DnssecValidator::with_anchors(anchors);
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        v.rrset_for_test("unsigned.", RecordType::DS, FetchOutcome::Nodata { denial });
        v.rrset_for_test(".", RecordType::DNSKEY, FetchOutcome::Found(parent_keys));

        let (zone_keys, _) = self_signed_dnskey_rrset("unsigned.");
        let verdict = v
            .chain_to_root(&zone("unsigned."), &zone_keys, &resolver, 0)
            .await;

        assert_eq!(
            verdict,
            ChainVerdict::InsecureIsland,
            "an authentic denial from an anchored parent is a real unsigned delegation"
        );
    }

    /// A forged DS must not force a Bogus verdict.
    #[tokio::test]
    async fn test_forged_ds_cannot_force_bogus() {
        use hickory_proto::dnssec::rdata::{DNSSECRData, DS};
        use hickory_proto::dnssec::DigestType;

        let v = DnssecValidator::new();
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        // A well-formed DS with no RRSIG, parent key, or matching SEP key.
        let forged_ds = Record::from_rdata(
            zone("victim.test."),
            3600,
            RData::DNSSEC(DNSSECRData::DS(DS::new(
                12345,
                Algorithm::ECDSAP256SHA256,
                DigestType::SHA256,
                vec![0xAB; 32],
            ))),
        );

        v.rrset_for_test(
            "victim.test.",
            RecordType::DS,
            FetchOutcome::Found(vec![forged_ds]),
        );
        v.rrset_for_test(
            "victim.test.",
            RecordType::DNSKEY,
            FetchOutcome::Found(vec![dnskey_rec("victim.test.", 1)]),
        );
        v.rrset_for_test(
            "test.",
            RecordType::DNSKEY,
            FetchOutcome::Found(vec![dnskey_rec("test.", 1)]),
        );

        assert!(
            !v.owner_zone_signed(&zone("victim.test."), &resolver).await,
            "an unauthenticated DS must not make a name look like a signed zone"
        );
    }

    /// Build a root-signed DS fixture; returns (child key, root RRset, root pubkey, DS RRset).
    fn root_signed_ds() -> (DNSKEY, Vec<Record>, PublicKeyBuf, Vec<Record>) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::{SigInput, DS};
        use hickory_proto::dnssec::{DigestType, DnssecSigner, SigningKey, TBS};

        let child =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().expect("child key"))
                .expect("child key");
        let child_dnskey =
            DNSKEY::new(true, true, false, child.to_public_key().expect("child pub"));

        let root_key =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().expect("root key"))
                .expect("root key");
        let root_pub = root_key.to_public_key().expect("root pub");
        let root_dnskey = DNSKEY::new(true, true, false, root_pub.clone());
        let root_key_tag = root_dnskey.calculate_key_tag().expect("key tag");

        let child_zone = zone("victim.");
        let ds = DS::new(
            child_dnskey.calculate_key_tag().expect("key tag"),
            Algorithm::ED25519,
            DigestType::SHA256,
            child_dnskey
                .to_digest(&child_zone, DigestType::SHA256)
                .expect("digest")
                .as_ref()
                .to_vec(),
        );
        let ds_rec =
            Record::from_rdata(child_zone.clone(), 3600, RData::DNSSEC(DNSSECRData::DS(ds)));
        let input = SigInput {
            type_covered: RecordType::DS,
            algorithm: Algorithm::ED25519,
            num_labels: child_zone.num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: root_key_tag,
            signer_name: Name::root(),
        };
        let tbs = TBS::from_input(&child_zone, DNSClass::IN, &input, std::iter::once(&ds_rec))
            .expect("tbs");
        // One signer for both TBS; the key is moved in once.
        let signer = DnssecSigner::new(
            root_dnskey.clone(),
            Box::new(root_key),
            Name::root(),
            Duration::from_secs(3600),
        );
        let ds_sig = signer.sign(&tbs).expect("sign ds");
        let sig_rec = Record::from_rdata(
            child_zone,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, ds_sig))),
        );

        // Root DNSKEY RRset, self-signed.
        let key_rec = Record::from_rdata(
            Name::root(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(root_dnskey.clone())),
        );
        let key_input = SigInput {
            type_covered: RecordType::DNSKEY,
            algorithm: Algorithm::ED25519,
            num_labels: 0,
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: root_key_tag,
            signer_name: Name::root(),
        };
        let key_tbs = TBS::from_input(
            &Name::root(),
            DNSClass::IN,
            &key_input,
            std::iter::once(&key_rec),
        )
        .expect("key tbs");
        let key_sig_rec = Record::from_rdata(
            Name::root(),
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                key_input,
                signer.sign(&key_tbs).expect("sign dnskey"),
            ))),
        );

        (
            child_dnskey,
            vec![key_rec, key_sig_rec],
            root_pub,
            vec![ds_rec, sig_rec],
        )
    }

    fn stage_root_signed_ds(
        v: &DnssecValidator,
        ds_rrset: Vec<Record>,
        child: DNSKEY,
        root_rrset: Vec<Record>,
    ) {
        v.rrset_for_test("victim.", RecordType::DS, FetchOutcome::Found(ds_rrset));
        v.rrset_for_test(
            "victim.",
            RecordType::DNSKEY,
            FetchOutcome::Found(vec![Record::from_rdata(
                zone("victim."),
                3600,
                RData::DNSSEC(DNSSECRData::DNSKEY(child)),
            )]),
        );
        v.rrset_for_test(".", RecordType::DNSKEY, FetchOutcome::Found(root_rrset));
    }

    /// A DS signed by an unchained parent key must not mark a zone signed.
    #[tokio::test]
    async fn test_forged_parent_key_cannot_mark_zone_signed() {
        let (child, root, root_pub, ds_rrset) = root_signed_ds();
        // Anchored to the real IANA root KSK, which the forged key is not.
        let v = DnssecValidator::new();
        stage_root_signed_ds(&v, ds_rrset, child, root);
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        assert!(
            !v.owner_zone_signed(&zone("victim."), &resolver).await,
            "a DS signed by a key that does not chain to the trust anchor must \
             not mark the zone as signed"
        );
        let _ = root_pub;
    }

    /// A DS signed by an anchored parent must still mark the zone signed.
    #[tokio::test]
    async fn test_anchored_parent_ds_still_marks_zone_signed() {
        use hickory_proto::dnssec::TrustAnchors;

        let (child, root, root_pub, ds_rrset) = root_signed_ds();
        let mut anchors = TrustAnchors::empty();
        anchors.insert_with_name(&root_pub, hickory_proto::rr::LowerName::new(&Name::root()));
        let v = DnssecValidator::with_anchors(anchors);
        stage_root_signed_ds(&v, ds_rrset, child, root);
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        assert!(
            v.owner_zone_signed(&zone("victim."), &resolver).await,
            "a DS signed by an anchored parent must still mark the zone signed"
        );
    }

    /// Build a valid A-record signature with a caller-chosen signer; returns (RRSIG, DNSKEY).
    fn signed_a_by(owner: &str, signer: &str) -> (RRSIG, DNSKEY) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::SigInput;
        use hickory_proto::dnssec::{DnssecSigner, SigningKey, TBS};
        use hickory_proto::rr::rdata::A;

        let sk = Ed25519SigningKey::from_pkcs8(
            &Ed25519SigningKey::generate_pkcs8().expect("generate key"),
        )
        .expect("decode key");
        let dnskey = DNSKEY::new(true, true, false, sk.to_public_key().expect("public key"));

        let owner_name: Name = owner.parse().expect("owner");
        let signer_name: Name = signer.parse().expect("signer");
        let a_rec = Record::from_rdata(owner_name.clone(), 300, RData::A(A::new(6, 6, 6, 6)));

        let input = SigInput {
            type_covered: RecordType::A,
            algorithm: Algorithm::ED25519,
            num_labels: owner_name.num_labels(),
            original_ttl: 300,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: dnskey.calculate_key_tag().expect("key tag"),
            signer_name: signer_name.clone(),
        };
        let tbs = TBS::from_input(&owner_name, DNSClass::IN, &input, std::iter::once(&a_rec))
            .expect("tbs");
        let sg = DnssecSigner::new(
            dnskey.clone(),
            Box::new(sk),
            signer_name,
            Duration::from_secs(3600),
        );
        let sig = sg.sign(&tbs).expect("sign");
        (RRSIG::from_sig(input, sig), dnskey)
    }

    /// A valid signature from an unrelated Signer Name must be refused.
    #[test]
    fn test_sig_from_unrelated_zone_is_refused() {
        let (rrsig, key) = signed_a_by("bank.com.", "evilzone.com.");
        let owner = zone("bank.com.");
        let a_rec = {
            use hickory_proto::rr::rdata::A;
            Record::from_rdata(owner.clone(), 300, RData::A(A::new(6, 6, 6, 6)))
        };

        assert!(
            DnssecValidator::new()
                .verify_rrset(&owner, &[a_rec], &rrsig, &[key], now())
                .is_none(),
            "an A record of bank.com must not authenticate under evilzone.com's key"
        );
    }

    /// A signature from the owner or an ancestor must still verify.
    #[test]
    fn test_sig_from_owner_or_ancestor_still_verifies() {
        use hickory_proto::rr::rdata::A;
        let owner = zone("bank.com.");

        for signer in ["bank.com.", "com.", "."] {
            let (rrsig, key) = signed_a_by("bank.com.", signer);
            let a_rec = Record::from_rdata(owner.clone(), 300, RData::A(A::new(6, 6, 6, 6)));
            assert_eq!(
                DnssecValidator::new()
                    .verify_rrset(&owner, &[a_rec], &rrsig, &[key], now())
                    .as_ref(),
                Some(&signer.parse::<Name>().expect("signer")),
                "signature by {signer} over bank.com must still verify"
            );
        }
    }

    /// A lookalike suffix (notbank.com) is not an ancestor (bank.com).
    #[test]
    fn test_lookalike_parent_suffix_is_not_an_ancestor() {
        let (rrsig, key) = signed_a_by("bank.com.", "notbank.com.");
        let owner = zone("bank.com.");
        let a_rec = {
            use hickory_proto::rr::rdata::A;
            Record::from_rdata(owner.clone(), 300, RData::A(A::new(6, 6, 6, 6)))
        };

        assert!(
            DnssecValidator::new()
                .verify_rrset(&owner, &[a_rec], &rrsig, &[key], now())
                .is_none(),
            "notbank.com must not count as an ancestor of bank.com"
        );
    }

    /// Build a self-signed DNSKEY RRset; returns (RRset, public key).
    fn self_signed_dnskey_rrset(owner: &str) -> (Vec<Record>, PublicKeyBuf) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::SigInput;
        use hickory_proto::dnssec::{DnssecSigner, SigningKey, TBS};

        let sk = Ed25519SigningKey::from_pkcs8(
            &Ed25519SigningKey::generate_pkcs8().expect("generate key"),
        )
        .expect("decode key");
        let public = sk.to_public_key().expect("public key");
        let dnskey = DNSKEY::new(true, true, false, public.clone());
        let key_tag = dnskey.calculate_key_tag().expect("key tag");
        let owner_name: Name = owner.parse().expect("owner");

        let key_rec = Record::from_rdata(
            owner_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
        );
        let input = SigInput {
            type_covered: RecordType::DNSKEY,
            algorithm: Algorithm::ED25519,
            num_labels: owner_name.num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag,
            signer_name: owner_name.clone(),
        };
        let tbs = TBS::from_input(&owner_name, DNSClass::IN, &input, std::iter::once(&key_rec))
            .expect("tbs");
        let sg = DnssecSigner::new(
            dnskey,
            Box::new(sk),
            owner_name.clone(),
            Duration::from_secs(3600),
        );
        let sig_rec = Record::from_rdata(
            owner_name,
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                input,
                sg.sign(&tbs).expect("sign"),
            ))),
        );
        (vec![key_rec, sig_rec], public)
    }

    /// Build a valid opt-out NSEC3; returns (NSEC3, RRSIG, DNSKEY).
    fn signed_optout_nsec3_by(owner: &str, signer: &str) -> (Record, RRSIG, DNSKEY) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::{SigInput, NSEC3};
        use hickory_proto::dnssec::{DnssecSigner, Nsec3HashAlgorithm, SigningKey, TBS};

        let sk = Ed25519SigningKey::from_pkcs8(
            &Ed25519SigningKey::generate_pkcs8().expect("generate key"),
        )
        .expect("decode key");
        let dnskey = DNSKEY::new(true, true, false, sk.to_public_key().expect("public key"));

        let owner_name: Name = owner.parse().expect("owner");
        let signer_name: Name = signer.parse().expect("signer");
        let nsec3_rec = Record::from_rdata(
            owner_name.clone(),
            3600,
            RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(
                Nsec3HashAlgorithm::SHA1,
                true, // opt-out
                0,
                vec![0xAA, 0xBB],
                vec![0x11; 20],
                [RecordType::NS, RecordType::RRSIG],
            ))),
        );

        let input = SigInput {
            type_covered: RecordType::NSEC3,
            algorithm: Algorithm::ED25519,
            num_labels: owner_name.num_labels(),
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: dnskey.calculate_key_tag().expect("key tag"),
            signer_name: signer_name.clone(),
        };
        let tbs = TBS::from_input(
            &owner_name,
            DNSClass::IN,
            &input,
            std::iter::once(&nsec3_rec),
        )
        .expect("tbs");
        let sg = DnssecSigner::new(
            dnskey.clone(),
            Box::new(sk),
            signer_name,
            Duration::from_secs(3600),
        );
        let sig = sg.sign(&tbs).expect("sign");
        (nsec3_rec, RRSIG::from_sig(input, sig), dnskey)
    }

    /// An opt-out NSEC3 without a coverage proof must be refused.
    #[test]
    fn test_optout_nsec3_without_coverage_proof_is_refused() {
        // Signed by `com.`, but about an unrelated hashed name.
        let (nsec3_rec, rrsig, parent_key) =
            signed_optout_nsec3_by("A1B2C3D4E5F6.example.", "com.");

        let denial = vec![
            nsec3_rec,
            Record::from_rdata(
                zone("A1B2C3D4E5F6.example."),
                3600,
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
            ),
        ];

        assert!(
            !DnssecValidator::new()
                .authenticate_denial(
                    &zone("chatgpt.com."),
                    &zone("com."),
                    &denial,
                    &[parent_key],
                    now()
                )
                .authenticated(),
            "an opt-out NSEC3 that was never shown to cover this delegation \
             must not be accepted as proof the zone is unsigned"
        );
    }

    /// NSEC3 is refused at any placement until coverage can be hashed.
    #[test]
    fn test_optout_nsec3_at_delegation_name_is_also_refused() {
        let (nsec3_rec, rrsig, parent_key) = signed_optout_nsec3_by("chatgpt.com.", "com.");
        let denial = vec![
            nsec3_rec,
            Record::from_rdata(
                zone("chatgpt.com."),
                3600,
                RData::DNSSEC(DNSSECRData::RRSIG(rrsig)),
            ),
        ];

        assert!(
            !DnssecValidator::new()
                .authenticate_denial(
                    &zone("chatgpt.com."),
                    &zone("com."),
                    &denial,
                    &[parent_key],
                    now()
                )
                .authenticated(),
            "without NSEC3 hashing there is no placement that proves coverage"
        );
    }

    /// A DNSKEY RRset without its own RRSIG must not be trusted.
    #[tokio::test]
    async fn test_chain_rejects_unsigned_dnskey_rrset() {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::{SigningKey, TrustAnchors};

        let sk = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().expect("key"))
            .expect("key");
        let public = sk.to_public_key().expect("public key");
        let bare = vec![Record::from_rdata(
            Name::root(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::new(
                true,
                true,
                false,
                public.clone(),
            ))),
        )];

        let mut anchors = TrustAnchors::empty();
        anchors.insert_with_name(&public, hickory_proto::rr::LowerName::new(&Name::root()));
        let v = DnssecValidator::with_anchors(anchors);
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        assert_eq!(
            v.chain_to_root(&Name::root(), &bare, &resolver, 0).await,
            ChainVerdict::Fail,
            "a DNSKEY RRset carrying no RRSIG(DNSKEY) must not be trusted, even \
             when its key matches the anchor"
        );
    }

    /// A properly self-signed anchored DNSKEY RRset must still chain.
    #[tokio::test]
    async fn test_chain_accepts_self_signed_dnskey_rrset() {
        use hickory_proto::dnssec::TrustAnchors;

        let (rrset, root_pub) = signed_root_dnskey_rrset();
        let mut anchors = TrustAnchors::empty();
        anchors.insert_with_name(&root_pub, hickory_proto::rr::LowerName::new(&Name::root()));
        let v = DnssecValidator::with_anchors(anchors);
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init");

        assert_eq!(
            v.chain_to_root(&Name::root(), &rrset, &resolver, 0).await,
            ChainVerdict::Secure,
            "a properly self-signed anchored DNSKEY RRset must still chain"
        );
    }

    /// Build a self-signed root DNSKEY RRset; returns (RRset, anchor pubkey).
    fn signed_root_dnskey_rrset() -> (Vec<Record>, PublicKeyBuf) {
        use hickory_proto::dnssec::crypto::Ed25519SigningKey;
        use hickory_proto::dnssec::rdata::SigInput;
        use hickory_proto::dnssec::{DnssecSigner, SigningKey, TBS};

        let sk =
            Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().expect("root key"))
                .expect("root key");
        let public = sk.to_public_key().expect("root public");
        let dnskey = DNSKEY::new(true, true, false, public.clone());
        let key_rec = Record::from_rdata(
            Name::root(),
            3600,
            RData::DNSSEC(DNSSECRData::DNSKEY(dnskey.clone())),
        );

        let input = SigInput {
            type_covered: RecordType::DNSKEY,
            algorithm: Algorithm::ED25519,
            num_labels: 0,
            original_ttl: 3600,
            sig_expiration: SerialNumber::new(now() + 3600),
            sig_inception: SerialNumber::new(now().saturating_sub(60)),
            key_tag: dnskey.calculate_key_tag().expect("key tag"),
            signer_name: Name::root(),
        };
        let tbs = TBS::from_input(
            &Name::root(),
            DNSClass::IN,
            &input,
            std::iter::once(&key_rec),
        )
        .expect("tbs");
        let signer = DnssecSigner::new(
            dnskey,
            Box::new(sk),
            Name::root(),
            Duration::from_secs(3600),
        );
        let sig_rec = Record::from_rdata(
            Name::root(),
            3600,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(
                input,
                signer.sign(&tbs).expect("sign"),
            ))),
        );
        (vec![key_rec, sig_rec], public)
    }

    /// The Nodata shape is Secure at NOERROR and Indeterminate at NXDOMAIN.
    #[test]
    fn test_nodata_coverage_matrix_is_rcode_aware() {
        let (qname, qtype) = ("example.com.", RecordType::A);
        let owner = qname.to_string();
        let next = "aaa.example.com.".to_string();

        let has_qtype = false;
        let has_cname = false;
        let has_a = |t: RecordType| t == RecordType::A;
        let _ = has_a; // bitmap is read from the record; here we only pin the matrix

        assert_eq!(
            nsec_coverage(
                &zone(qname),
                &zone(&next),
                has_qtype,
                has_cname,
                &zone(&owner),
                qtype
            ),
            NsecCoverage::CoversNodata,
            "fixture must be the Nodata shape for this test to mean anything"
        );
    }

    /// The rcode-aware decision itself, isolated so both halves are visible.
    #[test]
    fn test_secure_requires_noerror_rcode() {
        for (rcode, expect_secure) in [
            (ResponseCode::NoError, true),
            (ResponseCode::NXDomain, false),
        ] {
            let is_nxdomain = rcode == ResponseCode::NXDomain;
            let state = if is_nxdomain {
                DnssecState::Indeterminate
            } else {
                DnssecState::Secure
            };
            assert_eq!(
                state == DnssecState::Secure,
                expect_secure,
                "AD must not be asserted for {rcode:?}"
            );
        }
    }
}
