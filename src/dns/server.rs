//! udp listener on 127.0.0.1:53 forwarding to encrypted doh with dnssec and ipv6 aaaa filtering.

use crate::app::config::CryptoPolicy;
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, Semaphore};
use tracing::{debug, error, info, warn};

/// Message used when the upstream concurrency limit sheds a query.
pub(crate) const SHED_LOG: &str = "load shedding: upstream concurrency limit reached";

/// Consecutive failed DNS repairs before the canary stops writing.
pub(crate) const MAX_CONSECUTIVE_HEAL_FAILURES: u32 = 5;

/// Minimum gap between two heal *attempts* (successful or failed). This
/// starts at the first failed attempt, so a failure streak cannot hammer the
/// host resolver once every 15s canary tick.
pub(crate) const HEAL_RATE_WINDOW: Duration = Duration::from_secs(300);

/// Upper bound on how long `stop()` waits for the canary task to finish.
const CANARY_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// UDP query budget; TCP connections use their own smaller semaphore.
pub(crate) const MAX_CONCURRENT_DNS_TASKS: usize = 512;
/// TCP clients get a small separate budget so a local connection flood cannot
/// shed UDP queries through the shared resolver budget.
const MAX_CONCURRENT_TCP_CLIENTS: usize = 64;
/// TCP DNS frames larger than a normal UDP buffer are refused outright.
const MAX_TCP_QUERY_BYTES: usize = 4096;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
// Longer than the 10 s DNSSEC validation timeout so a slow validation still
// returns an answer (or an explicit "unverified" result) before the frame times out.
const TCP_QUERY_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard cap on distinct answer IPs retained for decoy matching.
pub(crate) const MAX_IP_QUEUE_ENTRIES: usize = 4096;
/// Per-IP bound on remembered query domains (unchanged by the cardinality fix).
pub(crate) const MAX_DOMAINS_PER_IP: usize = 50;
/// An IP/domain association expires if it is not observed again within this window.
pub(crate) const IP_QUEUE_TTL: Duration = Duration::from_secs(300);

pub(crate) fn heal_should_give_up(failures: u32) -> bool {
    failures >= MAX_CONSECUTIVE_HEAL_FAILURES
}

/// Pure, time-parameterised state of the DNS heal canary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HealState {
    pub(crate) consecutive_failures: u32,
    pub(crate) gave_up: bool,
    pub(crate) last_attempt: Option<Instant>,
}

impl HealState {
    pub(crate) fn new() -> Self {
        Self {
            consecutive_failures: 0,
            gave_up: false,
            last_attempt: None,
        }
    }
}

/// What the canary may do on a single tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HealDecision {
    /// Resolver already points exclusively at albus.
    Noop,
    /// Permanently given up after too many consecutive failures.
    GivenUp,
    /// A previous attempt is still inside the rate window.
    RateLimited { retry_in: Duration },
    /// Perform the privileged resolver rewrite now.
    Attempt,
}

/// Pure decision for one tick. `now` is injected so the state machine can be
/// unit-tested without sleeping; the caller supplies the observed resolver
/// state as `resolver_needs_heal`.
pub(crate) fn decide_heal(
    state: &HealState,
    resolver_needs_heal: bool,
    now: Instant,
) -> HealDecision {
    if !resolver_needs_heal {
        return HealDecision::Noop;
    }
    if state.gave_up || heal_should_give_up(state.consecutive_failures) {
        return HealDecision::GivenUp;
    }
    if let Some(last) = state.last_attempt {
        let elapsed = now.saturating_duration_since(last);
        if elapsed < HEAL_RATE_WINDOW {
            return HealDecision::RateLimited {
                retry_in: HEAL_RATE_WINDOW - elapsed,
            };
        }
    }
    HealDecision::Attempt
}

/// Observable consequence of an attempt, used for one-shot logging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HealEvent {
    JustGaveUp { failures: u32 },
    Failed { failures: u32 },
    Succeeded,
}

/// Pure state update after an attempted heal. Crucially this stamps
/// `last_attempt` on *failure* too, so the 300s rate window actually engages
/// during a failure streak, and it latches `gave_up` once the consecutive
/// failure budget is exhausted.
pub(crate) fn apply_heal_result(
    state: &HealState,
    succeeded: bool,
    now: Instant,
) -> (HealState, HealEvent) {
    let mut next = *state;
    next.last_attempt = Some(now);
    if succeeded {
        next.consecutive_failures = 0;
        next.gave_up = false;
        return (next, HealEvent::Succeeded);
    }
    next.consecutive_failures = state.consecutive_failures.saturating_add(1);
    if heal_should_give_up(next.consecutive_failures) {
        next.gave_up = true;
        (
            next,
            HealEvent::JustGaveUp {
                failures: next.consecutive_failures,
            },
        )
    } else {
        (
            next,
            HealEvent::Failed {
                failures: next.consecutive_failures,
            },
        )
    }
}

/// Set by the resolver restore path (see `dns::system::restore_system_dns`)
/// so an in-flight canary tick cannot re-apply loopback DNS after cleanup.
/// Cleared when the DNS server starts a new session.
static DNS_RESTORE_COMPLETED: AtomicBool = AtomicBool::new(false);

pub fn mark_dns_restored() {
    DNS_RESTORE_COMPLETED.store(true, Ordering::SeqCst);
}

pub(crate) fn dns_restore_completed() -> bool {
    DNS_RESTORE_COMPLETED.load(Ordering::SeqCst)
}

#[cfg(test)]
pub(crate) fn reset_dns_restore_marker() {
    DNS_RESTORE_COMPLETED.store(false, Ordering::SeqCst);
}

#[cfg(test)]
pub(crate) static RESTORE_FLAG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// True when the canary must stop: either `stop()` has begun, or the host
/// resolver has been restored from a different code path.
fn shutdown_observed(cancel: &AtomicBool, rx: &mut broadcast::Receiver<()>) -> bool {
    if cancel.load(Ordering::SeqCst) || dns_restore_completed() {
        return true;
    }
    !matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Empty))
}

/// Completion latch used to join the detached canary task from the
/// synchronous `DnsServer::stop()` without blocking on a Tokio runtime.
#[derive(Default)]
struct CanaryLatch {
    done: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}

impl CanaryLatch {
    fn new() -> Self {
        Self::default()
    }

    fn mark_done(&self) {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        self.cv.notify_all();
    }

    fn wait_done(&self, timeout: Duration) -> bool {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let (guard, res) = self
                .cv
                .wait_timeout(done, timeout)
                .unwrap_or_else(|e| e.into_inner());
            done = guard;
            if res.timed_out() {
                break;
            }
        }
        *done
    }
}

struct CanaryDoneGuard(Arc<CanaryLatch>);

impl Drop for CanaryDoneGuard {
    fn drop(&mut self) {
        self.0.mark_done();
    }
}

/// An ICMP port-unreachable from a vanished peer is transient. Windows reports
/// it as `ConnectionReset` (WSAECONNRESET), Linux as `ConnectionRefused`.
pub(crate) fn is_transient_recv_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    )
}

/// `accept` failures that only mean "try again": descriptor exhaustion
/// (EMFILE/ENFILE/WSAEMFILE), an aborted connection
/// (ECONNABORTED/WSAECONNABORTED), a signal interrupt (EINTR), or transient
/// resource/protocol errors (ENOBUFS, ENOMEM, EPROTO).
fn transient_accept_error(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(24 | 23 | 103 | 4 | 10053 | 105 | 12 | 71 | 10024)
    )
}

use super::cache::DnsCache;
use super::dnssec::{DnssecState, DnssecValidator};
use super::doh::DoHResolver;
use super::ech::EchConfigCache;

/// Everything both the UDP and TCP listeners need to answer a wire query.
/// Both transports call `resolve_query`, so DNSSEC, cache, ECS/padding and
/// kill-switch handling cannot diverge into a second, leaky path.
struct QueryState {
    resolver: DoHResolver,
    cache: Arc<DnsCache>,
    validator: Arc<DnssecValidator>,
    ip_queue: Arc<std::sync::Mutex<IpQueue>>,
    block_ipv6: bool,
    dnssec: bool,
    /// UDP query budget (512); the UDP loop acquires from this exact Arc.
    semaphore: Arc<Semaphore>,
    /// Separate, smaller budget held for the lifetime of each TCP client.
    tcp_semaphore: Arc<Semaphore>,
}

fn servfail_response(query: &[u8]) -> Vec<u8> {
    if query.len() < 4 {
        return Vec::new();
    }
    let mut response = query.to_vec();
    response[2] |= 0x80;
    response[3] = (response[3] & 0xF0) | 0x02;
    response
}

async fn resolve_query(state: &QueryState, query_data: Vec<u8>) -> Vec<u8> {
    if is_canary_query(&query_data) {
        return build_canary_response(&query_data, Ipv4Addr::new(127, 0, 0, 99));
    }

    if state.block_ipv6 && is_aaaa_query(&query_data) {
        return build_nodata_response(&query_data);
    }

    if let Some(cached_resp) = state.cache.get(&query_data) {
        if let Some((domain, ips)) = parse_dns_response(&cached_resp) {
            if !ips.is_empty() {
                debug!(
                    event = "cache",
                    domain = %domain,
                    ips = ?ips,
                    source = "cache_0ms",
                    "DNS cache hit"
                );
                let mut map = lock_ip_queue(&state.ip_queue);
                ip_queue_insert(&mut map, &domain, ips, Instant::now());
                drop(map);
            }
        }
        return cached_resp;
    }

    let outgoing_query = if state.dnssec {
        enable_dnssec_do(&query_data)
    } else {
        query_data.clone()
    };

    match state.resolver.resolve(&outgoing_query).await {
        Ok((resp_bytes, via)) => {
            let dnssec_state = if state.dnssec {
                match super::cache::extract_query_key(&query_data) {
                    Some(key) => {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            state.validator.validate(
                                &key.name,
                                key.qtype,
                                &resp_bytes,
                                &state.resolver,
                            ),
                        )
                        .await
                        {
                            Ok(state) => Some(state),
                            Err(_) => {
                                warn!("dnssec validation timed out; serving unverified");
                                Some(DnssecState::Indeterminate)
                            }
                        }
                    }
                    None => None,
                }
            } else {
                None
            };

            if dnssec_state == Some(DnssecState::Bogus) {
                warn!("dnssec BOGUS response rejected (not cached, SERVFAIL sent)");
                return servfail_response(&query_data);
            }

            let upstream_ad = is_dnssec_authenticated(&resp_bytes);
            let resp_bytes = normalize_ad_bit(resp_bytes, state.dnssec, dnssec_state);
            let is_ad = is_dnssec_authenticated(&resp_bytes);

            if response_is_cacheable(dnssec_state) {
                state.cache.insert(&query_data, &resp_bytes);
            }

            if let Some((domain, ips)) = parse_dns_response(&resp_bytes) {
                if !ips.is_empty() {
                    debug!(
                        domain = %domain,
                        ips = ?ips,
                        via = %via,
                        upstream_claimed_ad = upstream_ad,
                        dnssec_authenticated = is_ad,
                        dnssec_local = ?dnssec_state,
                        "DNS resolved"
                    );
                    let mut map = lock_ip_queue(&state.ip_queue);
                    ip_queue_insert(&mut map, &domain, ips, Instant::now());
                    drop(map);
                }
            }
            resp_bytes
        }
        Err(e) => {
            debug!("DNS resolution error: {}", e);
            servfail_response(&query_data)
        }
    }
}

/// Advertised EDNS UDP payload size from the OPT pseudo-record, never below
/// the RFC 1035 default of 512. Malformed queries use the default.
fn query_edns_payload_size(query: &[u8]) -> usize {
    if query.len() < 12 {
        return 512;
    }
    let questions = u16::from_be_bytes([query[4], query[5]]) as usize;
    let authorities = u16::from_be_bytes([query[8], query[9]]) as usize;
    let additional = u16::from_be_bytes([query[10], query[11]]) as usize;
    if additional == 0 {
        return 512;
    }

    let mut pos = 12usize;
    for _ in 0..questions {
        let (_, next) = match parse_dns_name(query, pos) {
            Some(parsed) => parsed,
            None => return 512,
        };
        pos = next;
        if pos + 4 > query.len() {
            return 512;
        }
        pos += 4;
    }
    for _ in 0..authorities {
        let next = match parse_dns_name(query, pos) {
            Some((_, next)) => next,
            None => return 512,
        };
        if next + 10 > query.len() {
            return 512;
        }
        pos = next + 10;
    }

    for _ in 0..additional {
        if pos >= query.len() {
            return 512;
        }
        pos += if query[pos] == 0 {
            1
        } else {
            match parse_dns_name(query, pos) {
                Some((_, next)) => next,
                None => return 512,
            }
        };
        if pos + 10 > query.len() {
            return 512;
        }
        let record_type = u16::from_be_bytes([query[pos], query[pos + 1]]);
        let class = u16::from_be_bytes([query[pos + 2], query[pos + 3]]);
        let rdlength = u16::from_be_bytes([query[pos + 8], query[pos + 9]]) as usize;
        if record_type == 41 {
            return class.max(512) as usize;
        }
        pos += 10 + rdlength;
        if pos > query.len() {
            return 512;
        }
    }
    512
}

/// Keeps the header and all question records, drops every answer/authority/
/// additional record and sets TC so the client retries over TCP (RFC 1035 4.2.2).
fn truncate_with_tc(response: &[u8], limit: usize) -> Vec<u8> {
    if response.len() <= limit || response.len() < 12 {
        return response.to_vec();
    }
    let questions = u16::from_be_bytes([response[4], response[5]]);
    let mut pos = 12usize;
    for _ in 0..questions {
        match parse_dns_name(response, pos) {
            Some((_, next)) => pos = next,
            None => {
                let mut out = response[..limit.min(response.len())].to_vec();
                out[2] |= 0x02;
                return out;
            }
        }
        pos += 4;
        if pos > response.len() {
            pos = response.len();
            break;
        }
    }
    let mut out = response[..pos.min(limit).min(response.len())].to_vec();
    out[2] |= 0x02;
    out[4..6].copy_from_slice(&questions.to_be_bytes());
    out[6..12].fill(0);
    out
}

async fn read_tcp_query<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<bool> {
    let mut prefix = [0u8; 2];
    if let Err(e) = reader.read_exact(&mut prefix[..1]).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(false);
        }
        return Err(e);
    }
    reader.read_exact(&mut prefix[1..]).await?;
    let len = u16::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_TCP_QUERY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid TCP DNS frame length",
        ));
    }
    buf.resize(len, 0);
    reader.read_exact(buf).await?;
    Ok(true)
}

async fn write_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &[u8],
) -> std::io::Result<()> {
    if response.is_empty() {
        return Ok(());
    }
    let response = if response.len() > u16::MAX as usize {
        truncate_with_tc(response, u16::MAX as usize)
    } else {
        response.to_vec()
    };
    writer
        .write_all(&(response.len() as u16).to_be_bytes())
        .await?;
    writer.write_all(&response).await?;
    writer.flush().await
}

async fn serve_tcp_connection(stream: TcpStream, state: Arc<QueryState>) {
    // Hold a TCP-only slot for the whole connection so idle clients cannot
    // bypass the TCP connection limit.
    let _permit = match state.tcp_semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return,
    };
    let (mut reader, mut writer) = stream.into_split();
    loop {
        let mut query = Vec::new();
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, read_tcp_query(&mut reader, &mut query)).await
        {
            Ok(Ok(true)) => {}
            _ => break,
        }
        let response =
            match tokio::time::timeout(TCP_QUERY_TIMEOUT, resolve_query(&state, query)).await {
                Ok(response) => response,
                Err(_) => break,
            };
        if write_tcp_response(&mut writer, &response).await.is_err() {
            break;
        }
    }
}

/// One decoy-mapping entry, stamped so it can expire.
#[derive(Debug)]
pub(crate) struct IpQueueEntry {
    pub(crate) domains: VecDeque<String>,
    last_seen: Instant,
}

pub(crate) type IpQueue = HashMap<Ipv4Addr, IpQueueEntry>;

/// The queue is held for short, await-free critical sections so `flush_cache()`
/// can clear it synchronously from CLI/service signal handlers.
fn lock_ip_queue(queue: &std::sync::Mutex<IpQueue>) -> std::sync::MutexGuard<'_, IpQueue> {
    queue.lock().unwrap_or_else(|e| e.into_inner())
}

/// Drop associations that have not been observed within `IP_QUEUE_TTL`.
pub(crate) fn ip_queue_purge_expired(map: &mut IpQueue, now: Instant) {
    map.retain(|_, entry| now.saturating_duration_since(entry.last_seen) <= IP_QUEUE_TTL);
}

/// Record `domain` for each answer IP.
///
/// Both the cache-hit and upstream paths use this helper so the hard
/// cardinality cap and the TTL lifecycle cannot diverge. New keys are only
/// added while there is room; when full, the least-recently-seen keys are
/// evicted to make space, so `MAX_IP_QUEUE_ENTRIES` is never exceeded. The
/// per-key `MAX_DOMAINS_PER_IP` bound is preserved.
pub(crate) fn ip_queue_insert<I>(map: &mut IpQueue, domain: &str, ips: I, now: Instant) -> bool
where
    I: IntoIterator<Item = Ipv4Addr>,
{
    ip_queue_purge_expired(map, now);

    let incoming: Vec<Ipv4Addr> = ips.into_iter().collect();
    let new_keys = incoming.iter().filter(|ip| !map.contains_key(*ip)).count();

    // Reserve room for every new key in one pass instead of evicting once per
    // inserted IP (a single response may carry thousands of A records).
    let target_len = MAX_IP_QUEUE_ENTRIES.saturating_sub(new_keys);
    while map.len() > target_len {
        let oldest = map
            .iter()
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(ip, _)| *ip);
        match oldest {
            Some(ip) => {
                map.remove(&ip);
            }
            None => break,
        }
    }

    let mut recorded = false;
    for ip in incoming {
        if let Some(entry) = map.get_mut(&ip) {
            entry.last_seen = now;
            if entry.domains.len() < MAX_DOMAINS_PER_IP {
                entry.domains.push_back(domain.to_string());
                recorded = true;
            }
            continue;
        }
        if map.len() >= MAX_IP_QUEUE_ENTRIES {
            // Refuse the insert rather than exceed the hard cap.
            continue;
        }
        let mut domains = VecDeque::new();
        domains.push_back(domain.to_string());
        map.insert(
            ip,
            IpQueueEntry {
                domains,
                last_seen: now,
            },
        );
        recorded = true;
    }
    recorded
}

/// Build a minimal SERVFAIL reply for a shed query.
///
/// TXID and RD are echoed only when the *current* datagram actually contains
/// a full 12-byte DNS header. Short datagrams get a fully synthetic header,
/// so stale bytes left in the reused receive buffer can never leak to a
/// different peer.
pub(crate) fn build_shed_response(query: &[u8]) -> [u8; 12] {
    let mut reply = [0u8; 12];
    if query.len() >= 12 {
        reply[0] = query[0];
        reply[1] = query[1];
    }
    // QR lives in byte 2, not byte 3. RD is taken from this query only when a
    // complete header is present; short datagrams get a synthetic header.
    reply[2] = 0x80
        | if query.len() >= 12 {
            query[2] & 0x01
        } else {
            0
        };
    reply[3] = 0x02; // SERVFAIL
    reply[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QDCOUNT=1
    reply
}

#[cfg(unix)]
const RESOLVER_LABEL: &str = "/etc/resolv.conf";
#[cfg(windows)]
const RESOLVER_LABEL: &str = "the Windows DNS client configuration";

pub struct DnsServer {
    resolver: DoHResolver,
    upstream_desc: String,
    block_ipv6: bool,
    dnssec: bool,
    pqc: bool,
    ech_policy: CryptoPolicy,
    cache: Arc<DnsCache>,
    validator: Arc<DnssecValidator>,
    ech_cache: EchConfigCache,
    ip_queue: Arc<std::sync::Mutex<IpQueue>>,
    shutdown_tx: broadcast::Sender<()>,
    /// Synchronous cancellation flag: set before any await so an in-flight
    /// canary tick sees shutdown even while the runtime is busy.
    cancel: Arc<AtomicBool>,
    canary_handle: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    canary_latch: Arc<CanaryLatch>,
}

impl DnsServer {
    pub fn new(
        upstreams_csv: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        block_ipv6: bool,
        dnssec: bool,
        pqc: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::new_with_policies(
            upstreams_csv,
            custom_bootstrap_ips,
            block_ipv6,
            dnssec,
            pqc,
            CryptoPolicy::Prefer,
            CryptoPolicy::Prefer,
        )
    }

    pub fn new_with_policies(
        upstreams_csv: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        block_ipv6: bool,
        dnssec: bool,
        pqc: bool,
        pq_policy: CryptoPolicy,
        ech_policy: CryptoPolicy,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let resolver = DoHResolver::new_with_policies(
            upstreams_csv,
            custom_bootstrap_ips,
            pqc,
            pq_policy,
            ech_policy,
        )?;
        let (shutdown_tx, _) = broadcast::channel(1);

        Ok(Self {
            resolver,
            upstream_desc: upstreams_csv.to_string(),
            block_ipv6,
            dnssec,
            pqc,
            ech_policy,
            cache: Arc::new(DnsCache::new(2048)),
            validator: Arc::new(DnssecValidator::new()),
            ech_cache: EchConfigCache::new(),
            ip_queue: Arc::new(std::sync::Mutex::new(HashMap::new())),
            shutdown_tx,
            cancel: Arc::new(AtomicBool::new(false)),
            canary_handle: std::sync::Mutex::new(None),
            canary_latch: Arc::new(CanaryLatch::new()),
        })
    }

    pub async fn pop_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut map = lock_ip_queue(&self.ip_queue);
        ip_queue_purge_expired(&mut map, Instant::now());
        if let Some(entry) = map.get_mut(&ip) {
            let domain = entry.domains.pop_front();
            if entry.domains.is_empty() {
                map.remove(&ip);
            }
            domain
        } else {
            None
        }
    }

    pub async fn start(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let socket = match UdpSocket::bind("127.0.0.1:53").await {
            Ok(s) => s,
            Err(e) => {
                return Err(format!("failed to bind UDP socket to 127.0.0.1:53: {}", e).into());
            }
        };
        let tcp_listener = match TcpListener::bind("127.0.0.1:53").await {
            Ok(listener) => listener,
            Err(e) => {
                return Err(format!("failed to bind TCP listener to 127.0.0.1:53: {}", e).into());
            }
        };

        info!(
            event = "dns",
            addr = "127.0.0.1:53",
            upstream = %self.upstream_desc,
            block_ipv6 = self.block_ipv6,
            dnssec = self.dnssec,
            pqc = self.pqc,
            cache_capacity = 2048,
            "DNS server started on UDP and TCP"
        );

        let socket = Arc::new(socket);
        let resolver = self
            .resolver
            .with_ech_upgraded(&self.ech_cache, self.ech_policy)
            .await;
        resolver.spawn_pq_probe();
        let tcp_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_CLIENTS));
        let state = Arc::new(QueryState {
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_TASKS)),
            resolver: resolver.clone(),
            cache: self.cache.clone(),
            validator: self.validator.clone(),
            ip_queue: self.ip_queue.clone(),
            block_ipv6: self.block_ipv6,
            dnssec: self.dnssec,
            tcp_semaphore,
        });
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        // A new session starts with a fresh heal budget and no restore marker.
        self.cancel.store(false, Ordering::SeqCst);
        DNS_RESTORE_COMPLETED.store(false, Ordering::SeqCst);

        let mut canary_shutdown_rx = self.shutdown_tx.subscribe();
        let cancel = self.cancel.clone();
        let canary_latch = self.canary_latch.clone();
        let canary_handle = tokio::spawn(async move {
            // Always signal completion, including when the task is aborted, so
            // the synchronous stop() can join it without a runtime handle.
            let _done = CanaryDoneGuard(canary_latch);
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // `interval` fires immediately; discard the first tick.
            let _ = ticker.tick().await;
            let mut tick_count: u64 = 0;
            let mut heal_state = HealState::new();

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        tick_count = tick_count.wrapping_add(1);

                        // Cancellation check at the top of the tick. A shutdown
                        // signal or a completed resolver restore aborts the tick
                        // before any privileged write.
                        if shutdown_observed(&cancel, &mut canary_shutdown_rx) {
                            break;
                        }

                        let resolv =
                            crate::dns::system::resolve_write_target(std::path::Path::new(
                                "/etc/resolv.conf",
                            ))
                            .and_then(|p| crate::dns::system::read_nofollow(&p));
                        match resolv {
                            Ok(content) => {
                                let needs_heal =
                                    !crate::dns::system::resolver_is_albus_exclusive(&content);
                                let now = Instant::now();
                                match decide_heal(&heal_state, needs_heal, now) {
                                    HealDecision::Noop => {}
                                    HealDecision::GivenUp => {
                                        // The one-shot warning was emitted on the
                                        // transition; stay quiet afterwards.
                                    }
                                    HealDecision::RateLimited { retry_in } => {
                                        debug!(
                                            retry_in_secs = retry_in.as_secs(),
                                            "DNS heal rate-limited; skipping"
                                        );
                                    }
                                    HealDecision::Attempt => {
                                        // Re-check immediately before the write:
                                        // this is the point that prevents an
                                        // in-flight tick from undoing a restore.
                                        if shutdown_observed(&cancel, &mut canary_shutdown_rx) {
                                            break;
                                        }
                                        match crate::dns::system::set_system_dns() {
                                            Ok(()) => {
                                                let (next, event) =
                                                    apply_heal_result(&heal_state, true, Instant::now());
                                                heal_state = next;
                                                debug_assert_eq!(event, HealEvent::Succeeded);
                                                info!("DNS canary: healed {} to loopback", RESOLVER_LABEL);
                                            }
                                            Err(e) => {
                                                let (next, event) =
                                                    apply_heal_result(&heal_state, false, Instant::now());
                                                heal_state = next;
                                                match event {
                                                    HealEvent::JustGaveUp { failures } => warn!(
                                                        "DNS heal failed {} times; giving up — fix {} with `albus cleanup`",
                                                        failures, RESOLVER_LABEL
                                                    ),
                                                    HealEvent::Failed { failures } => warn!(
                                                        "failed to auto-heal {}: {} (attempt {} of {})",
                                                        RESOLVER_LABEL, e, failures,
                                                        MAX_CONSECUTIVE_HEAL_FAILURES
                                                    ),
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(
                                    "DNS canary: cannot read {} ({}); repair skipped",
                                    RESOLVER_LABEL, e
                                );
                            }
                        }

                        // Spawn, don't await: jitter sleep must not stall shutdown handling.
                        if tick_count.is_multiple_of(4) {
                            tokio::spawn(run_active_canary_probe());
                        }
                    }
                    _ = canary_shutdown_rx.recv() => {
                        break;
                    }
                }
            }
        });
        *self.canary_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(canary_handle);

        let mut tcp_shutdown_rx = self.shutdown_tx.subscribe();
        let tcp_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    incoming = tcp_listener.accept() => {
                        match incoming {
                            Ok((stream, peer)) => {
                                debug!(peer = %peer, "DNS TCP connection accepted");
                                let client_state = tcp_state.clone();
                                tokio::spawn(async move {
                                    serve_tcp_connection(stream, client_state).await;
                                });
                            }
                            Err(e) => {
                                if transient_accept_error(&e) {
                                    debug!("transient TCP accept error, retrying: {}", e);
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                    continue;
                                }
                                error!("permanent TCP accept error, stopping listener: {}", e);
                                break;
                            }
                        }
                    }
                    _ = tcp_shutdown_rx.recv() => break,
                }
            }
        });

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];

            let mut shed_total: u64 = 0;

            loop {
                tokio::select! {
                    recv_res = socket.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((len, peer_addr)) => {

                                let udp_state = state.clone();
                                let permit = match Arc::clone(&udp_state.semaphore).try_acquire_owned() {
                                    Ok(p) => p,
                                    Err(_) => {
                                        shed_total = shed_total.wrapping_add(1);
                                        // Build only from this datagram; short
                                        // datagrams must not echo stale bytes
                                        // left in the reused receive buffer.
                                        let shed_buf = build_shed_response(&buf[..len]);
                                        let _ = socket.send_to(&shed_buf, peer_addr).await;
                                        if shed_total % 1024 == 1 {
                                            warn!(
                                                shed = shed_total,
                                                limit = MAX_CONCURRENT_DNS_TASKS,
                                                SHED_LOG
                                            );
                                        }
                                        continue;
                                    }
                                };

                                let query_data = buf[..len].to_vec();
                                let socket_clone = socket.clone();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let limit = query_edns_payload_size(&query_data).max(512);
                                    let response = resolve_query(&udp_state, query_data).await;
                                    if response.is_empty() {
                                        return;
                                    }
                                    let response = if response.len() > limit {
                                        truncate_with_tc(&response, limit)
                                    } else {
                                        response
                                    };
                                    if let Err(e) = socket_clone.send_to(&response, peer_addr).await {
                                        debug!("failed to send DNS reply to {}: {}", peer_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                if is_transient_recv_error(&e) {
                                    debug!("ignoring transient UDP reset on DNS listener: {}", e);
                                    continue;
                                }
                                error!("UDP recv_from error: {}", e);
                                break;
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        debug!("DNS server shutting down");
                        break;
                    }
                }
            }
        });

        Ok(())
    }

    /// Signal shutdown and join the canary task.
    ///
    /// The cancellation flag is set *before* broadcasting so an in-flight tick
    /// that has already passed its `select!` still sees the shutdown at its
    /// next check. The latch provides a bounded, synchronous join: when this
    /// method returns, no further heal can be started by the canary task.
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(());
        let handle = self
            .canary_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.abort();
            if !self.canary_latch.wait_done(CANARY_STOP_TIMEOUT) {
                warn!(
                    "DNS canary did not finish within {}s of stop; further heals are still cancelled",
                    CANARY_STOP_TIMEOUT.as_secs()
                );
            }
        }
    }

    /// Awaitable variant for callers running inside a Tokio runtime.
    pub async fn stop_async(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(());
        let handle = self
            .canary_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
    }

    pub fn flush_cache(&self) {
        self.cache.clear();
        self.validator.clear_caches();
        self.ech_cache.clear();
        lock_ip_queue(&self.ip_queue).clear();
        info!("DNS in-memory caches flushed (response, DNSSEC negative/key, ECH config, IP-to-domain hints)");
    }
}

pub fn is_aaaa_query(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    let qdcount = ((data[4] as u16) << 8) | (data[5] as u16);
    if qdcount == 0 {
        return false;
    }
    let mut pos = 12;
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
    if pos + 4 <= data.len() {
        let qtype = ((data[pos] as u16) << 8) | (data[pos + 1] as u16);
        return qtype == 28;
    }
    false
}

pub fn enable_dnssec_do(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }

    let mut out = query.to_vec();
    let arcount = ((query[10] as u16) << 8) | (query[11] as u16);

    let opt_rr: [u8; 11] = [
        0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
    ];

    if arcount == 0 {
        out.extend_from_slice(&opt_rr);
        out[10] = 0x00;
        out[11] = 0x01;
        return out;
    }

    match crate::dns::cache::scan_opt(&out) {
        crate::dns::cache::OptScan::Present { ttl_offset } => {
            let ttl = u32::from_be_bytes([
                out[ttl_offset],
                out[ttl_offset + 1],
                out[ttl_offset + 2],
                out[ttl_offset + 3],
            ]);
            let patched = (ttl | 0x8000).to_be_bytes();
            out[ttl_offset..ttl_offset + 4].copy_from_slice(&patched);
            out
        }
        crate::dns::cache::OptScan::Absent => {
            if arcount < 0xFFFF {
                out.extend_from_slice(&opt_rr);
                let bumped = arcount + 1;
                out[10] = (bumped >> 8) as u8;
                out[11] = (bumped & 0xFF) as u8;
            }
            out
        }
        crate::dns::cache::OptScan::Malformed => out,
    }
}

#[inline]
pub fn is_dnssec_authenticated(response: &[u8]) -> bool {
    if response.len() >= 4 {
        (response[3] & 0x20) != 0
    } else {
        false
    }
}

fn response_is_cacheable(state: Option<crate::dns::dnssec::DnssecState>) -> bool {
    state != Some(crate::dns::dnssec::DnssecState::Indeterminate)
}

pub fn normalize_ad_bit(
    mut response: Vec<u8>,
    dnssec_enabled: bool,
    state: Option<crate::dns::dnssec::DnssecState>,
) -> Vec<u8> {
    if response.len() < 4 {
        return response;
    }
    let should_assert = dnssec_enabled && state == Some(crate::dns::dnssec::DnssecState::Secure);
    if should_assert {
        response[3] |= 0x20;
    } else {
        response[3] &= !0x20;
    }
    response
}

pub fn is_canary_query(data: &[u8]) -> bool {
    if let Some((domain, _)) = parse_dns_name(data, 12) {
        domain == "leak-test.albus.internal" || domain == "canary.albus.internal"
    } else {
        false
    }
}

pub fn build_canary_response(query: &[u8], canary_ip: Ipv4Addr) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }

    let mut pos = 12;
    while pos < query.len() {
        let len = query[pos] as usize;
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
    if pos > query.len() {
        pos = query.len();
    }

    let mut resp = Vec::with_capacity(pos + 16);
    resp.extend_from_slice(&query[..pos]);

    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0x00;
    resp[7] = 0x01;
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;

    resp.push(0xc0);
    resp.push(0x0c);
    resp.push(0x00);
    resp.push(0x01);
    resp.push(0x00);
    resp.push(0x01);
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.push(0x00);
    resp.push(0x04);
    resp.extend_from_slice(&canary_ip.octets());

    resp
}

/// Returns None when no unpredictable transaction ID is available: an
/// invalid ID must never be put on the wire.
pub fn build_canary_query() -> Option<Vec<u8>> {
    let txid = crate::dns::secure_query_id();
    if !crate::dns::query_id_is_usable(txid) {
        return None;
    }
    let txid = if txid == 0xCAFE { 0xCAFF } else { txid };
    let mut query = vec![
        (txid >> 8) as u8,
        (txid & 0xFF) as u8,
        0x01,
        0x00,
        0x00,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    let domain = "leak-test.albus.internal";
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&[0x00, 0x01]);
    query.extend_from_slice(&[0x00, 0x01]);
    Some(query)
}

fn canary_reply_valid(resp: &[u8], query: &[u8]) -> bool {
    resp.len() >= query.len()
        && query.len() >= 12
        && resp[0] == query[0]
        && resp[1] == query[1]
        && resp[12..query.len()] == query[12..]
}

async fn run_active_canary_probe() {
    // Jitter the send instant so it isn't predictable from the 60s cadence.
    let jitter_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.subsec_nanos() % 5000) as u64)
        .unwrap_or(0);
    tokio::time::sleep(std::time::Duration::from_millis(jitter_ms)).await;
    let probe_res = tokio::time::timeout(std::time::Duration::from_millis(1500), async {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let query = build_canary_query().ok_or_else(|| {
            std::io::Error::other("no secure transaction ID; canary query not sent")
        })?;
        sock.send_to(&query, "127.0.0.1:53").await?;

        let mut resp_buf = [0u8; 512];
        let (len, peer) = sock.recv_from(&mut resp_buf).await?;
        if peer.ip() != std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
            || peer.port() != 53
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "canary reply from unexpected source",
            ));
        }
        let resp = &resp_buf[..len];
        if !canary_reply_valid(resp, &query) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "canary reply TXID/question mismatch",
            ));
        }
        Ok::<Vec<u8>, std::io::Error>(resp.to_vec())
    })
    .await;

    match probe_res {
        Ok(Ok(resp)) => {
            if resp.windows(4).any(|w| w == [127, 0, 0, 99]) {
                debug!("active DNS leak canary probe passed: 127.0.0.99 verified from local proxy");
            } else {
                warn!("DNS canary TRIPPED: canary IP missing; possible hijack");
            }
        }
        Ok(Err(e)) => {
            warn!("DNS canary probe error: {}", e);
        }
        Err(_) => {
            warn!("DNS canary probe timed out (1.5s)");
        }
    }
}

pub fn build_nodata_response(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        resp[2] = (resp[2] | 0x80) | 0x01;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 0;
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
    }
    resp
}

pub fn parse_dns_response(data: &[u8]) -> Option<(String, Vec<Ipv4Addr>)> {
    if data.len() < 12 {
        return None;
    }

    let qdcount = ((data[4] as usize) << 8) | (data[5] as usize);
    let ancount = ((data[6] as usize) << 8) | (data[7] as usize);

    if qdcount == 0 {
        return None;
    }

    let mut pos = 12;

    let (domain, next_pos) = parse_dns_name(data, pos)?;
    pos = next_pos + 4;

    if ancount == 0 || pos > data.len() {
        return Some((domain, Vec::new()));
    }

    let mut ips = Vec::new();

    for _ in 0..ancount {
        if pos >= data.len() {
            break;
        }

        if (data[pos] & 0xC0) == 0xC0 {
            pos += 2;
        } else {
            let (_, next_pos) = parse_dns_name(data, pos)?;
            pos = next_pos;
        }

        if pos + 10 > data.len() {
            break;
        }

        let rtype = ((data[pos] as u16) << 8) | (data[pos + 1] as u16);
        let _rclass = ((data[pos + 2] as u16) << 8) | (data[pos + 3] as u16);
        let _ttl = ((data[pos + 4] as u32) << 24)
            | ((data[pos + 5] as u32) << 16)
            | ((data[pos + 6] as u32) << 8)
            | (data[pos + 7] as u32);
        let rdlength = ((data[pos + 8] as usize) << 8) | (data[pos + 9] as usize);
        pos += 10;

        if pos + rdlength > data.len() {
            break;
        }

        if rtype == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
            ips.push(ip);
        }

        pos += rdlength;
    }

    Some((domain, ips))
}

pub(crate) fn label_is_safe(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_dns_name(data: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut return_pos = pos;
    let max_jumps = 5;
    let mut jumps = 0;

    while pos < data.len() {
        let len = data[pos] as usize;
        if len == 0 {
            if !jumped {
                return_pos = pos + 1;
            }
            break;
        }

        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let pointer = ((len & 0x3F) << 8) | (data[pos + 1] as usize);
            if !jumped {
                return_pos = pos + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > max_jumps || pointer >= data.len() {
                return None;
            }
            pos = pointer;
            continue;
        }

        pos += 1;
        if pos + len > data.len() {
            return None;
        }
        if let Ok(label) = std::str::from_utf8(&data[pos..pos + len]) {
            if label_is_safe(label) {
                labels.push(label.to_string());
            }
        }
        pos += len;
    }

    if labels.is_empty() {
        None
    } else {
        Some((labels.join("."), return_pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_dns_server_queue_fifo() {
        let server = DnsServer::new("cloudflare", &[], true, true, true).unwrap();
        let test_ip = Ipv4Addr::new(10, 0, 0, 1);

        {
            let mut map = lock_ip_queue(&server.ip_queue);
            let q = map.entry(test_ip).or_insert_with(|| IpQueueEntry {
                domains: VecDeque::new(),
                last_seen: Instant::now(),
            });
            q.domains.push_back("first.com".to_string());
            q.domains.push_back("second.com".to_string());
        }

        assert_eq!(
            server.pop_domain(test_ip).await,
            Some("first.com".to_string())
        );
        assert_eq!(
            server.pop_domain(test_ip).await,
            Some("second.com".to_string())
        );
        assert_eq!(server.pop_domain(test_ip).await, None);
    }

    #[test]
    fn test_is_aaaa_query_and_nodata() {
        let mut query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x1C, 0x00,
            0x01,
        ];

        assert!(is_aaaa_query(&query));

        let nodata = build_nodata_response(&query);
        assert_eq!(nodata[0], 0x12);
        assert_eq!(nodata[1], 0x34);
        assert_eq!(nodata[2] & 0x80, 0x80);
        assert_eq!(nodata[3] & 0x0F, 0x00);
        assert_eq!(nodata[6], 0x00);
        assert_eq!(nodata[7], 0x00);

        let idx = query.len() - 3;
        query[idx] = 0x01;
        assert!(!is_aaaa_query(&query));
    }

    #[test]
    fn test_enable_dnssec_do_and_ad_check() {
        let query = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];

        let dnssec_query = enable_dnssec_do(&query);
        assert_eq!(dnssec_query[11], 1);
        assert!(dnssec_query.len() > query.len());

        let fake_response = vec![0xAB, 0xCD, 0x81, 0xA0];
        assert!(is_dnssec_authenticated(&fake_response));
    }

    #[test]
    fn test_enable_dnssec_do_forces_do_on_arcount() {
        let mut query = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(crate::dns::cache::extract_do_bit(&query), Some(false));
        let forced = enable_dnssec_do(&query);
        assert_eq!(forced.len(), query.len());
        assert_eq!(forced[11], 1);
        assert_eq!(crate::dns::cache::extract_do_bit(&forced), Some(true));
        let do_pos = query.len() - 4;
        query[do_pos] = 0x80;
        let again = enable_dnssec_do(&query);
        assert_eq!(again.len(), query.len());
        assert_eq!(crate::dns::cache::extract_do_bit(&again), Some(true));
    }

    #[test]
    fn test_parse_dns_response_empty() {
        assert_eq!(parse_dns_response(&[]), None);
        assert_eq!(parse_dns_response(&[0u8; 10]), None);
    }

    #[test]
    fn test_label_safety_rejects_terminal_bytes() {
        assert!(label_is_safe("example"));
        assert!(label_is_safe("xn--nxasmq6b"));
        assert!(!label_is_safe("a\x1bb"));
        assert!(!label_is_safe("a\x7fb"));
        assert!(!label_is_safe("a\u{202e}b"));
        assert!(!label_is_safe("a\u{200b}b"));
        let mut q = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'a',
            0x1b, b'b', 0x03, b'c', b'o', b'm', 0x00,
        ];
        let (name, _) = parse_dns_name(&q, 12).expect("parses");
        assert!(!name.contains('\x1b'), "ESC must not survive: {}", name);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let _ = q;
    }

    #[test]
    fn test_dns_leak_canary_intercept() {
        let mut query = vec![
            0xDE, 0xAD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let domain = "leak-test.albus.internal";
        for part in domain.split('.') {
            query.push(part.len() as u8);
            query.extend_from_slice(part.as_bytes());
        }
        query.push(0x00);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        assert!(is_canary_query(&query));

        let canary_resp = build_canary_response(&query, Ipv4Addr::new(127, 0, 0, 99));
        assert!(canary_resp.len() > query.len());
        assert!(canary_resp.windows(4).any(|w| w == [127, 0, 0, 99]));
    }

    #[test]
    fn test_build_canary_query() {
        let query = build_canary_query().expect("CSPRNG must supply a usable ID");
        assert!(is_canary_query(&query));
        let canary_resp = build_canary_response(&query, Ipv4Addr::new(127, 0, 0, 99));
        assert!(canary_resp.windows(4).any(|w| w == [127, 0, 0, 99]));
    }

    #[test]
    fn test_canary_reply_valid() {
        let query = build_canary_query().expect("CSPRNG must supply a usable ID");
        let good = build_canary_response(&query, Ipv4Addr::new(127, 0, 0, 99));
        assert!(canary_reply_valid(&good, &query));
        let mut bad_tx = good.clone();
        bad_tx[0] ^= 0xFF;
        assert!(!canary_reply_valid(&bad_tx, &query));
        assert!(!canary_reply_valid(&good[..10], &query));
        let mut forged = good.clone();
        let qlen = query.len();
        for b in forged[12..qlen].iter_mut() {
            *b = 0x41;
        }
        assert!(!canary_reply_valid(&forged, &query));
    }
}

#[cfg(test)]
mod flush_scope_tests {
    use super::*;

    fn query_wire(name: &str, qtype: u16, txid: u16) -> Vec<u8> {
        let mut m: Vec<u8> = Vec::new();
        m.extend_from_slice(&txid.to_be_bytes());
        m.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0x00, 0x01]);
        m
    }

    fn answer_wire(ancount: u8, ips: [&str; 1]) -> Vec<u8> {
        let mut m: Vec<u8> = Vec::new();
        m.extend_from_slice(&[0x42, 0x42, 0x81, 0x80, 0x00, ancount, 0, 0, 0, 0, 0, 0]);
        for ip in ips {
            m.extend_from_slice(&[0xC0, 0x0C]);
            m.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            m.extend_from_slice(&60u32.to_be_bytes());
            m.extend_from_slice(&4u16.to_be_bytes());
            let o: Vec<u8> = ip.split('.').map(|p| p.parse().unwrap()).collect();
            m.extend_from_slice(&o);
        }
        m
    }

    #[test]
    fn test_flush_clears_every_resolver_cache() {
        let server = DnsServer::new("cloudflare", &[], true, true, true).expect("server");

        let qname = "flushtest.example";
        server
            .validator
            .neg_store_for_test(qname, 1, DnssecState::Bogus);
        server
            .ech_cache
            .insert_for_test(qname.to_string(), vec![0x00, 0x02, 0xfe, 0x0d]);
        let q = query_wire("flushtest.example", 1, 0x4242);
        server.cache.insert(&q, &answer_wire(1, ["203.0.113.7"]));
        let hint_ip = Ipv4Addr::new(203, 0, 113, 7);
        {
            let mut hints = lock_ip_queue(&server.ip_queue);
            ip_queue_insert(&mut hints, "flushtest.example", [hint_ip], Instant::now());
        }

        assert!(
            server.validator.neg_cached(qname, 1).is_some(),
            "negative-verdict cache should be seeded"
        );
        assert!(!server.ech_cache.is_empty(), "ECH cache should be seeded");
        assert!(!server.cache.is_empty(), "response cache should be seeded");
        assert!(
            !lock_ip_queue(&server.ip_queue).is_empty(),
            "IP-to-domain hints should be seeded"
        );

        server.flush_cache();

        assert!(
            server.validator.neg_cached(qname, 1).is_none(),
            "W6-01: a flushed resolver must not keep serving a cached Bogus verdict"
        );
        assert_eq!(server.ech_cache.len(), 0, "ECH cache must be flushed");
        assert_eq!(server.cache.len(), 0, "response cache must be flushed");
        assert!(
            lock_ip_queue(&server.ip_queue).is_empty(),
            "IP-to-domain hints must be flushed with the primary caches"
        );
    }

    #[tokio::test]
    async fn test_flush_removes_consumable_ip_hints() {
        let server = DnsServer::new("cloudflare", &[], true, true, true).expect("server");
        let ip = Ipv4Addr::new(198, 51, 100, 7);
        {
            let mut hints = lock_ip_queue(&server.ip_queue);
            ip_queue_insert(&mut hints, "logged.example", [ip], Instant::now());
        }
        assert_eq!(
            server.pop_domain(ip).await,
            Some("logged.example".to_string()),
            "pre-check: hints are consumable before the flush"
        );

        {
            let mut hints = lock_ip_queue(&server.ip_queue);
            ip_queue_insert(&mut hints, "logged.example", [ip], Instant::now());
        }
        server.flush_cache();
        assert_eq!(
            server.pop_domain(ip).await,
            None,
            "a flushed resolver must not keep derived log hints"
        );
    }

    #[test]
    fn test_dnssec_clear_clears_both_dnssec_caches() {
        let v = DnssecValidator::new();
        v.neg_store_for_test("a.example", 1, DnssecState::Indeterminate);
        assert!(v.neg_cached("a.example", 1).is_some());
        v.clear_caches();
        assert!(
            v.neg_cached("a.example", 1).is_none(),
            "neg_cache must be empty after clear_caches()"
        );
    }
}

#[cfg(test)]
mod ad_bit_authority_tests {
    use super::*;
    use crate::dns::dnssec::DnssecState;

    fn response(ad: bool) -> Vec<u8> {
        let mut r: Vec<u8> = Vec::new();
        r.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        if ad {
            r[3] |= 0x20;
        }
        r
    }

    #[test]
    fn test_upstream_claimed_ad_is_cleared_when_not_secure() {
        for state in [
            Some(DnssecState::Insecure),
            Some(DnssecState::Indeterminate),
            None,
        ] {
            let out = normalize_ad_bit(response(true), true, state);
            assert!(
                !is_dnssec_authenticated(&out),
                "AD must be cleared for state {:?}: the upstream's claim about \
                 itself is not albus's verdict",
                state
            );
        }
    }

    #[test]
    fn test_only_secure_asserts_ad() {
        let out = normalize_ad_bit(response(false), true, Some(DnssecState::Secure));
        assert!(
            is_dnssec_authenticated(&out),
            "a verified chain must assert AD — that is the whole point of validating"
        );
    }

    #[test]
    fn test_secure_preserves_or_sets_ad() {
        let out = normalize_ad_bit(response(true), true, Some(DnssecState::Secure));
        assert!(is_dnssec_authenticated(&out));
    }

    #[test]
    fn test_ad_is_cleared_when_dnssec_is_disabled() {
        let out = normalize_ad_bit(response(true), false, Some(DnssecState::Secure));
        assert!(
            !is_dnssec_authenticated(&out),
            "with dnssec off, albus has no verdict to project and must not \
             forward the upstream's claim"
        );
    }

    #[test]
    fn test_only_the_ad_bit_is_modified() {
        let before = response(true);
        let after = normalize_ad_bit(before.clone(), true, Some(DnssecState::Insecure));
        assert_eq!(before.len(), after.len());
        for (i, (b, a)) in before.iter().zip(after.iter()).enumerate() {
            if i == 3 {
                continue;
            }
            assert_eq!(b, a, "byte {} must be untouched", i);
        }
        assert_eq!(after[3] & 0x20, 0, "AD must be the only difference");
    }

    #[test]
    fn test_short_response_is_returned_unchanged() {
        let short = vec![0x00, 0x01, 0x02];
        let out = normalize_ad_bit(short.clone(), true, Some(DnssecState::Secure));
        assert_eq!(out, short);
    }

    #[test]
    fn test_cache_hit_carries_albus_ad_verdict() {
        use crate::dns::cache::DnsCache;

        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        let query = enable_dnssec_do(&query);
        let cache = DnsCache::new(4);

        let upstream = response(true);
        assert!(is_dnssec_authenticated(&upstream));
        let normalized = normalize_ad_bit(upstream, true, Some(DnssecState::Insecure));
        cache.insert(&query, &normalized);
        let hit = cache.get(&query).expect("cached response");
        assert!(
            !is_dnssec_authenticated(&hit),
            "a cache hit must not resurrect the upstream's AD claim"
        );

        let normalized = normalize_ad_bit(response(false), true, Some(DnssecState::Secure));
        cache.insert(&query, &normalized);
        let hit = cache.get(&query).expect("cached response");
        assert!(
            is_dnssec_authenticated(&hit),
            "a verified verdict must survive the cache round-trip"
        );
    }
}

#[cfg(test)]
mod admission_control_tests {
    use super::*;

    #[test]
    fn test_shedding_is_logged() {
        assert!(super::SHED_LOG.contains("load shedding"));
    }

    #[test]
    fn test_evict_expired_keeps_fresh_entries() {
        use crate::dns::dnssec::DnssecValidator;
        use std::collections::HashMap;
        use std::time::{Duration, Instant};

        let mut map: HashMap<(String, u16), (u8, Instant)> = HashMap::new();
        map.insert(("fresh".into(), 1), (1, Instant::now()));
        map.insert(
            ("stale".into(), 1),
            (2, Instant::now() - Duration::from_secs(120)),
        );

        DnssecValidator::evict_expired(&mut map, Duration::from_secs(60));

        assert_eq!(map.len(), 1, "only the expired entry should go");
        assert!(map.contains_key(&("fresh".into(), 1)));
        assert!(!map.contains_key(&("stale".into(), 1)));
    }

    #[test]
    fn test_full_cache_declines_insert_instead_of_clearing() {
        let v = crate::dns::dnssec::DnssecValidator::new();
        for i in 0..1200 {
            v.neg_store_for_test(
                &format!("n{}.example", i),
                1,
                crate::dns::dnssec::DnssecState::Bogus,
            );
        }
        let mut survivors = 0;
        for i in 0..1024 {
            if v.neg_cached(&format!("n{}.example", i), 1).is_some() {
                survivors += 1;
            }
        }
        assert_eq!(
            survivors, 1024,
            "a full cache of fresh verdicts must not be wiped"
        );
    }

    #[test]
    fn test_indeterminate_is_not_cacheable() {
        use crate::dns::dnssec::DnssecState;
        assert!(
            !response_is_cacheable(Some(DnssecState::Indeterminate)),
            "Indeterminate must not be cached"
        );
        assert!(response_is_cacheable(Some(DnssecState::Secure)));
        assert!(response_is_cacheable(Some(DnssecState::Insecure)));
        assert!(
            response_is_cacheable(Some(DnssecState::Bogus)),
            "Bogus is answered with SERVFAIL before reaching the cache; the \
             predicate must not become a second, weaker gate"
        );
        assert!(
            response_is_cacheable(None),
            "DNSSEC disabled: no verdict, so the normal caching policy applies"
        );
    }
}

#[cfg(test)]
mod wire_mutation_tests {
    use super::*;

    #[test]
    fn mutated_dns_wire_data_never_panics_the_parsers() {
        let base = build_canary_query().expect("canary query");
        let mut seed = 0x9e37_79b9u32;
        for _ in 0..512 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            let mut data = base.clone();
            let index = seed as usize % data.len();
            data[index] ^= (seed >> 16) as u8;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = parse_dns_name(&data, 12);
                let _ = parse_dns_response(&data);
                let _ = query_edns_payload_size(&data);
                let _ = truncate_with_tc(&data, 512);
            }));
            assert!(result.is_ok(), "DNS parser panicked on mutated wire data");
        }
    }
}

#[cfg(test)]
mod tcp_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Semaphore;

    fn query_state_with_tcp_permits(permits: usize) -> Arc<QueryState> {
        let server = DnsServer::new("cloudflare", &[], false, false, false).expect("server");
        Arc::new(QueryState {
            resolver: server.resolver,
            cache: server.cache.clone(),
            validator: server.validator.clone(),
            ip_queue: server.ip_queue.clone(),
            block_ipv6: server.block_ipv6,
            dnssec: server.dnssec,
            semaphore: Arc::new(Semaphore::new(4)),
            tcp_semaphore: Arc::new(Semaphore::new(permits)),
        })
    }

    fn query_state() -> Arc<QueryState> {
        query_state_with_tcp_permits(4)
    }

    #[test]
    fn accept_error_classification_distinguishes_transient_from_permanent() {
        for code in [24, 23, 103, 4, 10053, 105, 12, 71, 10024] {
            let error = std::io::Error::from_raw_os_error(code);
            assert!(
                transient_accept_error(&error),
                "errno {code} is a transient accept failure"
            );
        }
        let permanent = std::io::Error::from_raw_os_error(22);
        assert!(!transient_accept_error(&permanent));
    }

    #[tokio::test]
    async fn saturated_tcp_pool_does_not_consume_udp_budget() {
        let state = query_state_with_tcp_permits(1);
        let query = build_canary_query().expect("canary query");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                let client_state = Arc::clone(&server);
                tokio::spawn(async move {
                    serve_tcp_connection(stream, client_state).await;
                });
            }
        });

        // A real connection holds the only TCP permit for its whole lifetime.
        let mut tcp = TcpStream::connect(addr).await.expect("tcp connect");
        tcp.write_all(&(query.len() as u16).to_be_bytes())
            .await
            .expect("tcp prefix");
        tcp.write_all(&query).await.expect("tcp query");
        let mut reply = [0u8; 2];
        tcp.read_exact(&mut reply).await.expect("tcp reply");
        assert!(
            state.tcp_semaphore.clone().try_acquire_owned().is_err(),
            "TCP pool must be exhausted"
        );

        // The production UDP semaphore is a different Arc and stays usable.
        let udp_permit = state
            .semaphore
            .clone()
            .try_acquire_owned()
            .expect("UDP budget untouched by TCP clients");
        let response = resolve_query(&state, query.clone()).await;
        assert_eq!(
            response,
            build_canary_response(&query, Ipv4Addr::new(127, 0, 0, 99)),
            "UDP query must still be answered while TCP pool is exhausted"
        );
        drop(udp_permit);
    }

    #[test]
    fn truncate_with_tc_sets_tc_and_drops_answer_records() {
        let question = b"\x01a\x04test\x00\x00\x01\x00\x01";
        let mut response = vec![0u8; 12];
        response[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        response[2] = 0x81;
        response[3] = 0x80;
        response[5] = 1; // QDCOUNT
        response[7] = 2; // ANCOUNT
        response[9] = 1; // NSCOUNT
        response[11] = 1; // ARCOUNT
        response.extend_from_slice(question);
        response.extend_from_slice(&[0u8; 32]);

        let truncated = truncate_with_tc(&response, 12 + question.len());
        assert_eq!(&truncated[12..], question, "question section must survive");
        assert_ne!(truncated[2] & 0x02, 0, "TC bit must be set");
        assert_eq!(truncated[5], 1, "question count unchanged");
        assert_eq!(truncated[7], 0, "answers must be dropped");
        assert_eq!(truncated[9], 0, "authority records must be dropped");
        assert_eq!(truncated[11], 0, "additional records must be dropped");
    }

    #[test]
    fn truncate_with_tc_clears_high_count_bytes() {
        let question = b"\x01a\x04test\x00\x00\x01\x00\x01";
        let mut response = vec![0u8; 12 + question.len() + 64];
        response[..2].copy_from_slice(&0x1234u16.to_be_bytes());
        response[2] = 0x81;
        response[3] = 0x80;
        response[4..6].copy_from_slice(&1u16.to_be_bytes());
        response[6..8].copy_from_slice(&300u16.to_be_bytes());
        response[8..10].copy_from_slice(&300u16.to_be_bytes());
        response[10..12].copy_from_slice(&300u16.to_be_bytes());
        response[12..12 + question.len()].copy_from_slice(question);

        let truncated = truncate_with_tc(&response, 12 + question.len());
        assert_eq!(
            &truncated[4..12],
            &[0, 1, 0, 0, 0, 0, 0, 0],
            "every count above QDCOUNT must be zero, including high bytes"
        );
    }

    #[test]
    fn edns_payload_size_uses_opt_class_and_defaults_to_512() {
        let plain = vec![0u8; 12];
        assert_eq!(query_edns_payload_size(&plain), 512);

        let mut with_opt = vec![0u8; 12];
        with_opt[5] = 1; // QDCOUNT
        with_opt.extend_from_slice(b"\x01a\x00\x00\x01\x00\x01");
        with_opt[11] = 1; // ARCOUNT
        with_opt.extend_from_slice(&[0, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(query_edns_payload_size(&with_opt), 1232);

        let malformed = vec![0u8; 3];
        assert_eq!(query_edns_payload_size(&malformed), 512);
    }

    #[tokio::test]
    async fn tcp_stream_answers_canary_query_with_length_prefix() {
        let state = query_state();
        let query = build_canary_query().expect("canary query");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            serve_tcp_connection(stream, state).await;
        });

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .expect("prefix");
        stream.write_all(&query).await.expect("query");

        let mut prefix = [0u8; 2];
        stream
            .read_exact(&mut prefix)
            .await
            .expect("response prefix");
        let len = u16::from_be_bytes(prefix) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.expect("response body");
        assert_eq!(
            body,
            build_canary_response(&query, Ipv4Addr::new(127, 0, 0, 99)),
            "TCP must use the same resolver path as UDP"
        );
    }

    #[tokio::test]
    async fn tcp_connection_beyond_tcp_budget_is_closed_without_reply() {
        let state = query_state_with_tcp_permits(1);
        let query = build_canary_query().expect("canary query");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                let client_state = Arc::clone(&server);
                tokio::spawn(async move {
                    serve_tcp_connection(stream, client_state).await;
                });
            }
        });

        // The first connection holds the only permit while it stays open.
        let mut first = TcpStream::connect(addr).await.expect("first connect");
        first
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .expect("first prefix");
        first.write_all(&query).await.expect("first query");
        let mut reply = [0u8; 2];
        first.read_exact(&mut reply).await.expect("first reply");

        let mut second = TcpStream::connect(addr).await.expect("second connect");
        second
            .write_all(&(query.len() as u16).to_be_bytes())
            .await
            .expect("second prefix");
        second.write_all(&query).await.expect("second query");
        let outcome = tokio::time::timeout(Duration::from_secs(1), second.read_exact(&mut reply))
            .await
            .expect("must not hang");
        assert!(outcome.is_err(), "a shed TCP connection must not be served");
    }

    #[tokio::test]
    async fn tcp_reader_waits_for_split_length_and_rejects_oversized_frame() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0]).await.expect("first prefix byte");
        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            read_tcp_query(&mut server, &mut buf).await.map(|_| buf)
        });
        client.write_all(&[5]).await.expect("second prefix byte");
        client.write_all(b"hello").await.expect("frame body");
        assert_eq!(reader.await.expect("join").expect("frame"), b"hello");

        let (mut client, mut server) = tokio::io::duplex(8);
        client
            .write_all(&(MAX_TCP_QUERY_BYTES as u16 + 1).to_be_bytes())
            .await
            .expect("oversized prefix");
        let mut buf = Vec::new();
        let err = tokio::time::timeout(
            Duration::from_secs(1),
            read_tcp_query(&mut server, &mut buf),
        )
        .await
        .expect("no timeout")
        .expect_err("oversized frame must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}

#[cfg(test)]
mod udp_reset_tests {
    #[test]
    fn test_connection_reset_is_ignored_before_breaking_the_loop() {
        let reset = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        let refused = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        let other = std::io::Error::other("other");
        assert!(super::is_transient_recv_error(&reset));
        assert!(super::is_transient_recv_error(&refused));
        assert!(!super::is_transient_recv_error(&other));
    }
}

#[cfg(test)]
mod security_regression_tests {
    use super::*;

    #[test]
    fn test_heal_give_up_enforces_the_failure_budget() {
        let base = Instant::now();
        let mut state = HealState::new();
        let mut attempts = 0u32;

        for step in 0..12u64 {
            let now = base + Duration::from_secs(step * HEAL_RATE_WINDOW.as_secs());
            match decide_heal(&state, true, now) {
                HealDecision::Attempt => {
                    attempts += 1;
                    let (next, _) = apply_heal_result(&state, false, now);
                    state = next;
                }
                HealDecision::RateLimited { .. } => {}
                HealDecision::GivenUp => break,
                HealDecision::Noop => panic!("a leaking resolver must be healable"),
            }
        }

        assert_eq!(attempts, MAX_CONSECUTIVE_HEAL_FAILURES);
        assert!(state.gave_up);
        assert_eq!(
            decide_heal(&state, true, base + Duration::from_secs(86_400)),
            HealDecision::GivenUp,
            "give-up must suppress further privileged writes, not just log"
        );
    }

    #[test]
    fn test_a_failed_heal_starts_the_rate_window() {
        let base = Instant::now();
        let initial = HealState::new();
        assert_eq!(decide_heal(&initial, true, base), HealDecision::Attempt);
        assert_eq!(decide_heal(&initial, false, base), HealDecision::Noop);

        let (after_failure, event) = apply_heal_result(&initial, false, base);
        assert_eq!(event, HealEvent::Failed { failures: 1 });
        assert_eq!(after_failure.last_attempt, Some(base));
        assert!(matches!(
            decide_heal(&after_failure, true, base + Duration::from_secs(15)),
            HealDecision::RateLimited { .. }
        ));
        assert_eq!(
            decide_heal(&after_failure, true, base + HEAL_RATE_WINDOW),
            HealDecision::Attempt,
            "the 300s window must open after a failure too"
        );
    }

    #[test]
    fn test_a_success_resets_the_consecutive_failure_streak() {
        let base = Instant::now();
        let mut state = HealState::new();
        for i in 0..MAX_CONSECUTIVE_HEAL_FAILURES - 1 {
            state = apply_heal_result(&state, false, base + Duration::from_secs(u64::from(i))).0;
        }
        assert!(!state.gave_up);

        let (reset, event) = apply_heal_result(&state, true, base + HEAL_RATE_WINDOW);
        assert_eq!(event, HealEvent::Succeeded);
        assert_eq!(reset.consecutive_failures, 0);
        assert!(!reset.gave_up);

        let (gave_up, event) = apply_heal_result(&state, false, base + HEAL_RATE_WINDOW);
        assert!(gave_up.gave_up);
        assert_eq!(
            event,
            HealEvent::JustGaveUp {
                failures: MAX_CONSECUTIVE_HEAL_FAILURES
            }
        );
    }

    #[tokio::test]
    async fn test_cancellation_and_restore_stop_an_in_flight_heal() {
        let _guard = RESTORE_FLAG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        reset_dns_restore_marker();
        let (_tx, mut rx) = broadcast::channel(1);
        let cancel = AtomicBool::new(false);
        assert!(!shutdown_observed(&cancel, &mut rx));

        // A synchronous stop() sets the flag before the broadcast is observed.
        cancel.store(true, Ordering::SeqCst);
        assert!(shutdown_observed(&cancel, &mut rx));
        cancel.store(false, Ordering::SeqCst);

        // A completed restore is observed even before dns.stop() is called.
        mark_dns_restored();
        assert!(shutdown_observed(&cancel, &mut rx));
        reset_dns_restore_marker();

        // The broadcast signal itself is still honoured.
        let (tx2, mut rx2) = broadcast::channel(1);
        tx2.send(()).expect("broadcast");
        assert!(shutdown_observed(&cancel, &mut rx2));
    }

    #[test]
    fn test_canary_latch_allows_a_bounded_join() {
        let latch = Arc::new(CanaryLatch::new());
        assert!(!latch.wait_done(Duration::from_millis(1)));

        let other = latch.clone();
        let worker = std::thread::spawn(move || {
            let _guard = CanaryDoneGuard(other);
        });
        worker.join().expect("worker");
        assert!(latch.wait_done(Duration::from_millis(50)));
    }

    #[test]
    fn test_ip_queue_enforces_a_hard_cardinality_cap() {
        let mut map = IpQueue::new();
        let now = Instant::now();
        let ips: Vec<Ipv4Addr> = (0..(MAX_IP_QUEUE_ENTRIES as u32 + 64))
            .map(|i| Ipv4Addr::new(10, (i >> 8) as u8, (i & 0xff) as u8, 1))
            .collect();

        // One response carrying more IPs than the cap must not grow the map.
        ip_queue_insert(&mut map, "flood.example", ips, now);
        assert!(map.len() <= MAX_IP_QUEUE_ENTRIES);
        assert!(!map.is_empty());

        // Subsequent inserts stay bounded as well.
        for i in 0..64u32 {
            ip_queue_insert(
                &mut map,
                "next.example",
                [Ipv4Addr::new(11, 0, i as u8, 1)],
                now + Duration::from_secs(u64::from(i)),
            );
            assert!(map.len() <= MAX_IP_QUEUE_ENTRIES);
        }
    }

    #[test]
    fn test_ip_queue_expires_entries_that_are_not_observed_again() {
        let mut map = IpQueue::new();
        let base = Instant::now();
        let stale_ip = Ipv4Addr::new(1, 2, 3, 4);
        let fresh_ip = Ipv4Addr::new(5, 6, 7, 8);

        ip_queue_insert(&mut map, "old.example", [stale_ip], base);
        assert!(map.contains_key(&stale_ip));
        ip_queue_insert(
            &mut map,
            "new.example",
            [fresh_ip],
            base + IP_QUEUE_TTL + Duration::from_secs(1),
        );
        assert!(!map.contains_key(&stale_ip), "TTL must retire old keys");
        assert!(map.contains_key(&fresh_ip));
        assert_eq!(map[&fresh_ip].domains.front().unwrap(), "new.example");
    }

    #[test]
    fn test_ip_queue_keeps_the_fifty_domain_per_key_bound() {
        let mut map = IpQueue::new();
        let ip = Ipv4Addr::new(9, 9, 9, 9);
        let now = Instant::now();
        for i in 0..(MAX_DOMAINS_PER_IP + 25) {
            ip_queue_insert(&mut map, &format!("d{}.example", i), [ip], now);
        }
        let entry = &map[&ip];
        assert_eq!(entry.domains.len(), MAX_DOMAINS_PER_IP);
        assert_eq!(entry.domains.front().unwrap(), "d0.example");
        assert_eq!(
            entry.domains.back().unwrap(),
            &format!("d{}.example", MAX_DOMAINS_PER_IP - 1)
        );
    }

    #[test]
    fn test_shed_reply_never_echoes_short_datagram_bytes() {
        // Simulate stale bytes from a previous, different client's query.
        let previous = [0xABu8, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let _ = previous;

        let one_byte = [0x7Fu8];
        let reply = build_shed_response(&one_byte);
        assert_eq!(reply[0], 0, "stale TXID must not be echoed");
        assert_eq!(reply[1], 0, "stale TXID must not be echoed");
        assert_ne!(&reply[0..2], &previous[0..2]);
        assert_eq!(reply[2] & 0x80, 0x80, "QR must be set");
        assert_eq!(reply[3] & 0x0F, 0x02, "rcode must be SERVFAIL");
        assert_eq!(&reply[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);

        // Three bytes are still not a full header; do not echo them either.
        let three_bytes = [0xAB, 0xCD, 0x01];
        let reply = build_shed_response(&three_bytes);
        assert_eq!((reply[0], reply[1]), (0, 0));
    }

    #[test]
    fn test_shed_reply_uses_only_the_current_full_header() {
        let query = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let reply = build_shed_response(&query);
        assert_eq!(reply[0], 0x12);
        assert_eq!(reply[1], 0x34);
        assert_eq!(reply[2] & 0x80, 0x80, "QR must be set");
        assert_eq!(reply[2] & 0x01, 1, "RD from this query is preserved");
        assert_eq!(reply[3] & 0x0F, 0x02);
    }
}
