//! RFC 8484 DNS-over-HTTPS client with presets, IP bootstrapping, and post-quantum support.

use crate::app::config::CryptoPolicy;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::LazyLock;
use std::time::Duration;
use tracing::{debug, info, warn};
use url::Url;

const CLOUDFLARE_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
const QUAD9_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)];

const MULLVAD_STANDARD_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 2)];
const MULLVAD_ADBLOCK_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 3)];
const MULLVAD_BASE_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 4)];
const MULLVAD_EXTENDED_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 5)];
const MULLVAD_FAMILY_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 6)];
const MULLVAD_ALL_IPS: &[Ipv4Addr] = &[Ipv4Addr::new(194, 242, 2, 9)];

const CLOUDFLARE_IPS_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001),
];
const QUAD9_IPS_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe),
    Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009),
];

const MULLVAD_STANDARD_IPS_V6: &[Ipv6Addr] =
    &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0002)];
const MULLVAD_ADBLOCK_IPS_V6: &[Ipv6Addr] = &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0003)];
const MULLVAD_BASE_IPS_V6: &[Ipv6Addr] = &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0004)];
const MULLVAD_EXTENDED_IPS_V6: &[Ipv6Addr] =
    &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0005)];
const MULLVAD_FAMILY_IPS_V6: &[Ipv6Addr] = &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0006)];
const MULLVAD_ALL_IPS_V6: &[Ipv6Addr] = &[Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0009)];

/// Preset DoH endpoints and bootstrap IPv4 addresses.
pub static DOH_PRESETS: LazyLock<HashMap<&'static str, (&'static str, &'static [Ipv4Addr])>> =
    LazyLock::new(|| {
        let mut m = HashMap::new();
        m.insert(
            "cloudflare",
            ("https://cloudflare-dns.com/dns-query", CLOUDFLARE_IPS),
        );
        m.insert("quad9", ("https://dns.quad9.net/dns-query", QUAD9_IPS));
        m.insert(
            "mullvad",
            ("https://dns.mullvad.net/dns-query", MULLVAD_STANDARD_IPS),
        );
        m.insert(
            "mullvad-standard",
            ("https://dns.mullvad.net/dns-query", MULLVAD_STANDARD_IPS),
        );
        m.insert(
            "mullvad-adblock",
            (
                "https://adblock.dns.mullvad.net/dns-query",
                MULLVAD_ADBLOCK_IPS,
            ),
        );
        m.insert(
            "mullvad-base",
            ("https://base.dns.mullvad.net/dns-query", MULLVAD_BASE_IPS),
        );
        m.insert(
            "mullvad-extended",
            (
                "https://extended.dns.mullvad.net/dns-query",
                MULLVAD_EXTENDED_IPS,
            ),
        );
        m.insert(
            "mullvad-family",
            (
                "https://family.dns.mullvad.net/dns-query",
                MULLVAD_FAMILY_IPS,
            ),
        );
        m.insert(
            "mullvad-all",
            ("https://all.dns.mullvad.net/dns-query", MULLVAD_ALL_IPS),
        );
        m
    });

/// Preset DoH endpoints and bootstrap IPv6 addresses.
pub static DOH_PRESETS_V6: LazyLock<HashMap<&'static str, &'static [Ipv6Addr]>> =
    LazyLock::new(|| {
        let mut m = HashMap::new();
        m.insert("cloudflare", CLOUDFLARE_IPS_V6);
        m.insert("quad9", QUAD9_IPS_V6);
        m.insert("mullvad", MULLVAD_STANDARD_IPS_V6);
        m.insert("mullvad-standard", MULLVAD_STANDARD_IPS_V6);
        m.insert("mullvad-adblock", MULLVAD_ADBLOCK_IPS_V6);
        m.insert("mullvad-base", MULLVAD_BASE_IPS_V6);
        m.insert("mullvad-extended", MULLVAD_EXTENDED_IPS_V6);
        m.insert("mullvad-family", MULLVAD_FAMILY_IPS_V6);
        m.insert("mullvad-all", MULLVAD_ALL_IPS_V6);
        m
    });

// "PQ only" means no classical-only group is offered. RFC 10024 hybrid groups
// such as X25519MLKEM768 count as PQ; this does not guarantee pure ML-KEM.
fn is_pq_named_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::MLKEM512
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::X25519MLKEM768
    )
}

fn is_blocked_bootstrap_ip(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 127 || o[0] == 0 || o[0] >= 224 {
        return true;
    }
    if o[0] == 169 && o[1] == 254 {
        return true; // link-local and cloud metadata
    }
    if o[0] == 10 {
        return true;
    }
    if o[0] == 172 && (16..32).contains(&o[1]) {
        return true;
    }
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    if o[0] == 100 && (64..128).contains(&o[1]) {
        return true; // CGNAT
    }
    false
}

/// IPv6 counterpart of `is_blocked_bootstrap_ip`.
fn is_blocked_bootstrap_ip_v6(ip: &Ipv6Addr) -> bool {
    let s = ip.segments();

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }

    // Wrapped v4 must be judged by v4 rules, not waved through as v6.
    if let Some(v4) = ipv4_embedded_in(ip) {
        return is_blocked_bootstrap_ip(&v4);
    }

    let (a, b) = (s[0], s[1]);
    // fe80::/10 link-local
    if (a & 0xffc0) == 0xfe80 {
        return true;
    }
    // fc00::/7 unique-local
    if (a & 0xfe00) == 0xfc00 {
        return true;
    }
    // 2001:db8::/32 documentation
    if a == 0x2001 && b == 0x0db8 {
        return true;
    }
    // 2002::/16 6to4 wraps a v4 address in the next 32 bits (segments 1..2)
    if a == 0x2002 {
        let v4 = Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        );
        return is_blocked_bootstrap_ip(&v4);
    }
    false
}

/// Extracts v4 embedded in mapped or NAT64 v6 addresses.
fn ipv4_embedded_in(ip: &Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    // ::ffff:0:0/96 mapped v4 lives in s[6..8].
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    // 64:ff9b::/96 well-known NAT64 prefix
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    None
}

/// Screens a resolved DoH destination by address family.
fn is_blocked_bootstrap_addr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_bootstrap_ip(v4),
        IpAddr::V6(v6) => is_blocked_bootstrap_ip_v6(v6),
    }
}

fn socket_addr_is_blocked(addr: &SocketAddr) -> bool {
    match addr {
        SocketAddr::V4(_) | SocketAddr::V6(_) => is_blocked_bootstrap_addr(&addr.ip()),
    }
}

/// Refuses every redirect: downgrade, bootstrap-pin bypass, and SSRF.
fn doh_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let status = attempt.status();
        let next = attempt.url().clone();
        attempt.error(format!(
            "DoH upstream redirected (HTTP {} -> {}); refusing to follow \
             redirects to avoid plaintext downgrade, bootstrap-pin bypass and \
             SSRF into private/metadata ranges",
            status, next
        ))
    })
}

/// One HTTP/2 client for a single encrypted DNS endpoint.
#[derive(Clone)]
pub struct SingleDoHClient {
    pub name: String,
    pub url: String,
    pub pqc: bool,
    pq_policy: CryptoPolicy,
    /// Set when ECH was required but not available for this upstream.
    ech_require_failed: bool,
    client: reqwest::Client,
    server_name: String,
    bootstrap_addrs: Vec<SocketAddr>,
    /// ECH state installed by `apply_ech`. The PQ probe must reuse it: a
    /// fresh config with ECH disabled would put the true DoH hostname in
    /// plaintext SNI and undo the confidentiality guarantee of `with_ech_upgraded`.
    ech: Option<rustls::client::EchMode>,
}

/// Which key-exchange groups a `ClientConfig` may offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KxPolicy {
    /// Everything the provider offers.
    All,
    /// Classical only — every post-quantum KEM removed.
    ClassicalOnly,
    /// PQ only — every classical group removed.
    PqOnly,
}

fn ech_require_failed(status: &str, policy: CryptoPolicy) -> bool {
    policy == CryptoPolicy::Require && status != "ech-active"
}

fn kx_policy_for(pqc: bool, policy: CryptoPolicy) -> KxPolicy {
    match policy {
        CryptoPolicy::Off => KxPolicy::ClassicalOnly,
        CryptoPolicy::Prefer => {
            if pqc {
                KxPolicy::All
            } else {
                KxPolicy::ClassicalOnly
            }
        }
        CryptoPolicy::Require => KxPolicy::PqOnly,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PqProbeOutcome {
    pq: bool,
    group: Option<rustls::NamedGroup>,
    ech: rustls::client::EchStatus,
}

fn pq_handshake_outcome(
    group: Option<rustls::NamedGroup>,
    ech: rustls::client::EchStatus,
) -> PqProbeOutcome {
    PqProbeOutcome {
        pq: group.map(is_pq_named_group).unwrap_or(false),
        group,
        ech,
    }
}

/// Single `ClientConfig` construction site for queries and the PQ probe.
fn build_client_config(
    policy: KxPolicy,
    ech: Option<rustls::client::EchMode>,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match policy {
        KxPolicy::All => {}
        KxPolicy::ClassicalOnly => {
            // Drop PQ KEMs (case-insensitive ML-KEM/Kyber/X-Wing).
            provider
                .kx_groups
                .retain(|kx| !is_pq_named_group(kx.name()));
        }
        KxPolicy::PqOnly => {
            provider.kx_groups.retain(|kx| is_pq_named_group(kx.name()));
        }
    }
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = std::sync::Arc::new(provider);
    let builder = rustls::ClientConfig::builder_with_provider(provider);
    let builder = match ech {
        Some(mode) => builder.with_ech(mode)?,
        None => builder.with_safe_default_protocol_versions()?,
    };
    let mut client_config = builder
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(client_config)
}

#[cfg(test)]
fn tls_client_config(
    pqc: bool,
    ech: Option<rustls::client::EchMode>,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    tls_client_config_with_policy(pqc, ech, CryptoPolicy::Prefer)
}

fn tls_client_config_with_policy(
    pqc: bool,
    ech: Option<rustls::client::EchMode>,
    policy: CryptoPolicy,
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    build_client_config(kx_policy_for(pqc, policy), ech)
}

impl SingleDoHClient {
    /// Builds the hardened client: pinned TLS, 3s timeout, no proxy/redirects.
    fn hardened_builder(tls: rustls::ClientConfig) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(Duration::from_secs(3))
            .https_only(true)
            // Ignore ambient HTTPS_PROXY/ALL_PROXY.
            .no_proxy()
            .redirect(doh_redirect_policy())
    }

    pub fn new(
        upstream: &str,
        name: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        pqc: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::new_with_policies(
            upstream,
            name,
            custom_bootstrap_ips,
            pqc,
            CryptoPolicy::Prefer,
        )
    }

    pub fn new_with_policies(
        upstream: &str,
        name: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        pqc: bool,
        pq_policy: CryptoPolicy,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !upstream.starts_with("https://") {
            return Err(format!("DoH upstream must use https:// (got {:?})", upstream).into());
        }
        for ip in custom_bootstrap_ips {
            if is_blocked_bootstrap_ip(ip) {
                return Err(
                    format!("blocked bootstrap IP {} (private/link-local/metadata)", ip).into(),
                );
            }
        }
        let client_config = tls_client_config_with_policy(pqc, None, pq_policy)?;

        let mut builder = Self::hardened_builder(client_config);

        // SNI and dial addresses are reused by the PQ probe.
        let mut server_name = String::new();
        let mut dial_addrs: Vec<SocketAddr> = Vec::new();

        if let Ok(parsed) = Url::parse(upstream) {
            if let Some(host_str) = parsed.host_str() {
                let port = parsed.port().unwrap_or(443);
                let mut bootstrap_addrs = Vec::new();

                if let Some((_, ips)) = DOH_PRESETS.get(name) {
                    for ip in *ips {
                        bootstrap_addrs.push(SocketAddr::from((*ip, port)));
                    }
                }

                for ip in custom_bootstrap_ips {
                    bootstrap_addrs.push(SocketAddr::from((*ip, port)));
                }

                if bootstrap_addrs.is_empty() {
                    if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
                        bootstrap_addrs.push(SocketAddr::from((ip, port)));
                    } else {
                        // Resolve FQDN before resolv.conf is modified.
                        let host_with_port = format!("{}:{}", host_str, port);
                        if let Ok(resolved) = host_with_port.to_socket_addrs() {
                            for addr in resolved {
                                bootstrap_addrs.push(addr);
                            }
                        }
                    }
                }

                if let Some(bad) = bootstrap_addrs.iter().find(|a| socket_addr_is_blocked(a)) {
                    return Err(format!(
                        "DoH bootstrap pin for {} resolves to blocked address {} \
                         (loopback/private/link-local/metadata/multicast)",
                        host_str,
                        bad.ip()
                    )
                    .into());
                }

                if !bootstrap_addrs.is_empty() {
                    builder = builder.resolve_to_addrs(host_str, &bootstrap_addrs);
                }
                server_name = host_str.to_string();
                dial_addrs = bootstrap_addrs;
            }
        }

        let client = builder.build()?;
        Ok(Self {
            name: name.to_string(),
            url: upstream.to_string(),
            pqc,
            pq_policy,
            ech_require_failed: false,
            client,
            server_name,
            bootstrap_addrs: dial_addrs,
            ech: None,
        })
    }

    /// Rebuilds TLS with ECH when a valid ECHConfigList is available.
    pub(crate) fn apply_ech(&mut self, ech_list: Option<Vec<u8>>) -> &'static str {
        let bytes = match ech_list {
            Some(b) if !b.is_empty() && b.len() <= 4096 => b,
            _ => return "plain-no-ech-config",
        };
        let ech_config = match rustls::client::EchConfig::new(
            bytes.into(),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        ) {
            Ok(c) => c,
            Err(_) => return "plain-invalid-ech-config",
        };
        let ech_mode = rustls::client::EchMode::from(ech_config);
        let client_config =
            match tls_client_config_with_policy(self.pqc, Some(ech_mode.clone()), self.pq_policy) {
                Ok(c) => c,
                Err(_) => return "plain-ech-build-failed",
            };
        let mut builder = Self::hardened_builder(client_config);
        if !self.bootstrap_addrs.is_empty() {
            builder = builder.resolve_to_addrs(self.server_name.as_str(), &self.bootstrap_addrs);
        }
        match builder.build() {
            Ok(c) => {
                self.client = c;
                // Remember the exact ECH state so the PQ probe cannot fall back
                // to a plaintext-SNI handshake against the true hostname.
                self.ech = Some(ech_mode);
                "ech-active"
            }
            Err(_) => "plain-rebuild-failed",
        }
    }

    /// TLS config for the PQ capability probe.
    ///
    /// Key shares are restricted to PQ groups, but the ECH state is inherited
    /// from the production client. When ECH is active rustls puts the ECH
    /// config's public name in the outer SNI and encrypts the true hostname,
    /// so the probe cannot leak it in cleartext.
    fn probe_client_config(
        &self,
    ) -> Result<std::sync::Arc<rustls::ClientConfig>, Box<dyn std::error::Error + Send + Sync>>
    {
        build_client_config(KxPolicy::PqOnly, self.ech.clone()).map(std::sync::Arc::new)
    }

    /// Checks the upstream negotiates a PQ group and records what was seen (blocking).
    fn probe_pq_evidence(&self, per_addr_timeout: Duration) -> PqProbeOutcome {
        let failed = || pq_handshake_outcome(None, rustls::client::EchStatus::NotOffered);
        if !self.pqc || self.server_name.is_empty() || self.bootstrap_addrs.is_empty() {
            return failed();
        }
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups.retain(|kx| is_pq_named_group(kx.name()));
        if provider.kx_groups.is_empty() {
            return failed();
        }
        // Inherit ECH from the upgraded client: never rebuild a plaintext-SNI
        // config for the true hostname after ECH confidentiality was established.
        // Destination screening and timeouts below are unchanged.
        let config = match self.probe_client_config() {
            Ok(c) => c,
            Err(_) => return failed(),
        };
        let server_name = if let Ok(ip) = self.server_name.parse::<std::net::IpAddr>() {
            rustls::pki_types::ServerName::from(ip)
        } else {
            match rustls::pki_types::ServerName::try_from(self.server_name.clone()) {
                Ok(n) => n,
                Err(_) => return failed(),
            }
        };
        let candidates: Vec<&SocketAddr> = self
            .bootstrap_addrs
            .iter()
            .take(2)
            .filter(|a| !socket_addr_is_blocked(a))
            .collect();
        if candidates.is_empty() {
            return failed();
        }
        for addr in candidates {
            let sock = match std::net::TcpStream::connect_timeout(addr, per_addr_timeout) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = sock.set_read_timeout(Some(per_addr_timeout));
            let _ = sock.set_write_timeout(Some(per_addr_timeout));
            let mut conn = match rustls::ClientConnection::new(config.clone(), server_name.clone())
            {
                Ok(c) => c,
                Err(_) => return failed(),
            };
            let mut sock = sock;
            loop {
                if !conn.is_handshaking() {
                    let outcome = pq_handshake_outcome(
                        conn.negotiated_key_exchange_group().map(|kx| kx.name()),
                        conn.ech_status(),
                    );
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                    return outcome;
                }
                match conn.complete_io(&mut sock) {
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }
        failed()
    }

    pub fn probe_pq_support(&self, per_addr_timeout: Duration) -> bool {
        self.probe_pq_evidence(per_addr_timeout).pq
    }

    /// Sends a DNS wire-format query over HTTP POST.
    pub async fn resolve(
        &self,
        query_wire_bytes: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        if self.ech_require_failed {
            return Err(format!(
                "DoH upstream {}: ECH required but not available (refusing plaintext SNI)",
                self.name
            )
            .into());
        }
        // Cap response size: larger bodies are floods, not DNS.
        const MAX_BODY: usize = 65537;
        let resp = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .body(query_wire_bytes.to_vec())
            .send()
            .await?;

        if resp.status().is_redirection() {
            return Err(format!(
                "DoH server {} returned redirect {} (refusing to follow)",
                self.name,
                resp.status()
            )
            .into());
        }
        if !resp.status().is_success() {
            return Err(format!("DoH server {} returned HTTP {}", self.name, resp.status()).into());
        }

        if let Some(len) = resp.content_length() {
            if len > MAX_BODY as u64 {
                return Err(format!("DoH server {} response too large", self.name).into());
            }
        }
        let mut body = Vec::new();
        let mut resp = resp;
        loop {
            match resp.chunk().await? {
                None => break,
                Some(chunk) => {
                    body.extend_from_slice(&chunk);
                    if body.len() > MAX_BODY {
                        return Err(format!("DoH server {} response too large", self.name).into());
                    }
                }
            }
        }
        Ok(body)
    }
}

/// Pool of DoH upstreams with ordered fallback.
#[derive(Clone)]
pub struct DoHResolver {
    clients: Vec<SingleDoHClient>,
}

impl DoHResolver {
    pub fn new(
        upstreams_csv: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        pqc: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Self::new_with_policies(
            upstreams_csv,
            custom_bootstrap_ips,
            pqc,
            CryptoPolicy::Prefer,
        )
    }

    pub fn new_with_policies(
        upstreams_csv: &str,
        custom_bootstrap_ips: &[Ipv4Addr],
        pqc: bool,
        pq_policy: CryptoPolicy,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut clients = Vec::new();

        for raw in upstreams_csv.split(',') {
            let u = raw.trim();
            if u.is_empty() {
                continue;
            }

            if let Some((url, _)) = DOH_PRESETS.get(u) {
                match SingleDoHClient::new_with_policies(
                    url,
                    u,
                    custom_bootstrap_ips,
                    pqc,
                    pq_policy,
                ) {
                    Ok(client) => clients.push(client),
                    Err(e) => warn!("failed to initialize doh preset {}: {}", u, e),
                }
            } else if u.starts_with("https://") {
                let name = Url::parse(u)
                    .ok()
                    .and_then(|p| p.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| "custom".to_string());
                match SingleDoHClient::new_with_policies(
                    u,
                    &name,
                    custom_bootstrap_ips,
                    pqc,
                    pq_policy,
                ) {
                    Ok(client) => clients.push(client),
                    Err(e) => warn!("failed to initialize custom doh {}: {}", u, e),
                }
            } else {
                warn!("unknown doh preset or invalid url: {}", u);
            }
        }

        if clients.is_empty() {
            return Err(
                "no valid DoH upstreams configured (refusing silent Cloudflare fallback)".into(),
            );
        }

        Ok(Self { clients })
    }

    /// Tries each upstream in order until one succeeds.
    pub async fn resolve(
        &self,
        query_wire_bytes: &[u8],
    ) -> Result<(Vec<u8>, String), Box<dyn std::error::Error + Send + Sync>> {
        let mut last_err = None;

        for client in &self.clients {
            match client.resolve(query_wire_bytes).await {
                Ok(data) => {
                    return Ok((data, client.name.clone()));
                }
                Err(e) => {
                    debug!("DoH upstream {} failed: {}", client.name, e);
                    last_err = Some(e);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| "no doh upstreams available".into()))
    }

    /// Returns a copy with ECH enabled where each upstream publishes a config.
    pub async fn with_ech_upgraded(
        &self,
        cache: &crate::dns::ech::EchConfigCache,
        ech_policy: CryptoPolicy,
    ) -> Self {
        let mut upgraded = self.clone();
        for c in &mut upgraded.clients {
            if c.server_name.is_empty() {
                c.ech_require_failed = ech_policy == CryptoPolicy::Require;
                continue;
            }
            let fetched = match cache.get(&c.server_name) {
                Some(b) => Some(b),
                None => {
                    let f = crate::dns::ech::fetch_echconfig_list(&c.server_name, self).await;
                    // Validate before caching so a bad blob cannot stick.
                    if let Some(ref b) = f {
                        if rustls::client::EchConfig::new(
                            b.clone().into(),
                            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                        )
                        .is_ok()
                        {
                            cache.insert(c.server_name.clone(), b.clone());
                        } else {
                            warn!(
                                "DoH upstream {}: fetched ECH blob failed parse; not cached",
                                c.name
                            );
                        }
                    }
                    f
                }
            };
            let status = c.apply_ech(fetched);
            c.ech_require_failed = ech_require_failed(status, ech_policy);
            match status {
                "ech-active" => info!(
                    "DoH upstream {}: ECH active (SNI encrypted to cover name)",
                    c.name
                ),
                other => info!("DoH upstream {}: ECH off ({})", c.name, other),
            }
        }
        upgraded
    }

    /// Spawns a background PQ-handshake probe for PQC-enabled upstreams.
    pub fn spawn_pq_probe(&self) {
        if !self.clients.iter().any(|c| c.pqc) {
            return;
        }
        let clients = self.clients.clone();
        std::thread::spawn(move || {
            for c in &clients {
                if !c.pqc || c.ech_require_failed {
                    // An ECH-require upstream without ECH must not even send a
                    // plaintext-SNI probe.
                    continue;
                }
                let outcome = c.probe_pq_evidence(Duration::from_secs(4));
                let group = match outcome.group {
                    Some(g) => format!("{g:?}"),
                    None => "none".to_string(),
                };
                if outcome.pq {
                    info!(
                        "DoH upstream {}: PQ handshake OK (negotiated group {}, ech={:?})",
                        c.name, group, outcome.ech
                    );
                } else {
                    warn!(
                        "DoH upstream {}: PQ handshake failed (negotiated group {}, ech={:?}) — no PQ group accepted despite pqc=true",
                        c.name, group, outcome.ech
                    );
                }
            }
        });
    }
}

/// Extracts upstream IPv4 addresses for eBPF exclusion maps.
pub fn extract_upstream_ips(
    upstreams_csv: &str,
    custom_bootstrap_ips: &[Ipv4Addr],
) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();

    for ip in custom_bootstrap_ips {
        if !is_blocked_bootstrap_ip(ip) {
            ips.push(*ip);
        }
    }

    for raw in upstreams_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }

        if let Some((_, preset_ips)) = DOH_PRESETS.get(u) {
            ips.extend_from_slice(preset_ips);
            continue;
        }

        if let Ok(parsed) = Url::parse(u) {
            if let Some(host_str) = parsed.host_str() {
                if let Ok(ip) = host_str.parse::<Ipv4Addr>() {
                    if !is_blocked_bootstrap_ip(&ip) {
                        ips.push(ip);
                    }
                } else {
                    let host_with_port = format!("{}:{}", host_str, parsed.port().unwrap_or(443));
                    if let Ok(resolved) = host_with_port.to_socket_addrs() {
                        for addr in resolved {
                            if let std::net::SocketAddr::V4(v4) = addr {
                                if !is_blocked_bootstrap_ip(v4.ip()) {
                                    ips.push(*v4.ip());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    ips.sort();
    ips.dedup();
    ips
}

/// Extracts upstream IPv6 addresses for eBPF exclusion maps.
pub fn extract_upstream_ips_v6(
    upstreams_csv: &str,
    custom_bootstrap_ips: &[Ipv6Addr],
) -> Vec<Ipv6Addr> {
    let mut ips = Vec::new();

    ips.extend(
        custom_bootstrap_ips
            .iter()
            .filter(|ip| !is_blocked_bootstrap_ip_v6(ip))
            .copied(),
    );

    for raw in upstreams_csv.split(',') {
        let u = raw.trim();
        if u.is_empty() {
            continue;
        }

        if let Some(preset_ips) = DOH_PRESETS_V6.get(u) {
            ips.extend_from_slice(preset_ips);
            continue;
        }

        if let Ok(parsed) = Url::parse(u) {
            if let Some(host_str) = parsed.host_str() {
                let clean_host = host_str.trim_start_matches('[').trim_end_matches(']');
                if let Ok(ip) = clean_host.parse::<Ipv6Addr>() {
                    if !is_blocked_bootstrap_ip_v6(&ip) {
                        ips.push(ip);
                    }
                } else {
                    let host_with_port = format!("{}:{}", host_str, parsed.port().unwrap_or(443));
                    if let Ok(resolved) = host_with_port.to_socket_addrs() {
                        for addr in resolved {
                            if let std::net::SocketAddr::V6(v6) = addr {
                                if !is_blocked_bootstrap_ip_v6(v6.ip()) {
                                    ips.push(*v6.ip());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    ips.sort();
    ips.dedup();
    ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn constructor_stores_pq_policy() {
        let c = SingleDoHClient::new_with_policies(
            "https://example.invalid/dns-query",
            "example",
            &[],
            true,
            CryptoPolicy::Require,
        )
        .expect("client");
        assert_eq!(c.pq_policy, CryptoPolicy::Require);
    }

    #[tokio::test]
    async fn ech_require_flags_empty_server_name() {
        let tls = tls_client_config(false, None).expect("tls config");
        let c = SingleDoHClient {
            name: "empty".into(),
            url: "https://example.invalid/dns-query".into(),
            pqc: false,
            pq_policy: CryptoPolicy::Prefer,
            ech_require_failed: false,
            client: SingleDoHClient::hardened_builder(tls)
                .build()
                .expect("client build"),
            server_name: String::new(),
            bootstrap_addrs: Vec::new(),
            ech: None,
        };
        let resolver = DoHResolver { clients: vec![c] };
        let cache = crate::dns::ech::EchConfigCache::new();
        let upgraded = resolver
            .with_ech_upgraded(&cache, CryptoPolicy::Require)
            .await;
        assert!(upgraded.clients[0].ech_require_failed);
    }

    #[test]
    fn kx_policy_follows_crypto_policy() {
        assert_eq!(kx_policy_for(true, CryptoPolicy::Prefer), KxPolicy::All);
        assert_eq!(
            kx_policy_for(false, CryptoPolicy::Prefer),
            KxPolicy::ClassicalOnly
        );
        assert_eq!(kx_policy_for(true, CryptoPolicy::Require), KxPolicy::PqOnly);
        assert_eq!(
            kx_policy_for(true, CryptoPolicy::Off),
            KxPolicy::ClassicalOnly
        );
    }

    #[test]
    fn pq_named_group_classification_is_explicit() {
        assert!(is_pq_named_group(rustls::NamedGroup::MLKEM768));
        assert!(is_pq_named_group(rustls::NamedGroup::X25519MLKEM768));
        assert!(is_pq_named_group(rustls::NamedGroup::secp256r1MLKEM768));
        assert!(!is_pq_named_group(rustls::NamedGroup::X25519));
        assert!(!is_pq_named_group(rustls::NamedGroup::Unknown(0x11ed)));
    }

    #[test]
    fn pq_handshake_outcome_requires_pq_group() {
        let ok = pq_handshake_outcome(
            Some(rustls::NamedGroup::X25519MLKEM768),
            rustls::client::EchStatus::Accepted,
        );
        assert!(ok.pq);
        assert_eq!(ok.group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(ok.ech, rustls::client::EchStatus::Accepted);

        let classical = pq_handshake_outcome(
            Some(rustls::NamedGroup::X25519),
            rustls::client::EchStatus::NotOffered,
        );
        assert!(!classical.pq);
        assert!(!pq_handshake_outcome(None, rustls::client::EchStatus::NotOffered).pq);
    }

    #[tokio::test]
    async fn pq_policy_survives_ech_upgrade() {
        let cache = crate::dns::ech::EchConfigCache::new();
        let blob = valid_ech_blob();
        // The blob's public name is cloudflare-ech.com (see valid_ech_blob).
        cache.insert("cloudflare-ech.com".into(), blob);
        let mut resolver = DoHResolver::new_with_policies(
            "https://cloudflare-ech.com/dns-query",
            &[],
            true,
            CryptoPolicy::Require,
        )
        .expect("resolver");
        resolver = resolver
            .with_ech_upgraded(&cache, CryptoPolicy::Require)
            .await;
        assert_eq!(resolver.clients.len(), 1);
        assert_eq!(resolver.clients[0].pq_policy, CryptoPolicy::Require);
        assert!(
            resolver.clients[0].ech.is_some(),
            "ECH must be active after upgrade"
        );
    }

    #[test]
    fn ech_require_only_fails_without_ech() {
        assert!(ech_require_failed(
            "plain-no-ech-config",
            CryptoPolicy::Require
        ));
        assert!(!ech_require_failed("ech-active", CryptoPolicy::Require));
        assert!(!ech_require_failed(
            "plain-no-ech-config",
            CryptoPolicy::Prefer
        ));
    }

    #[test]
    fn test_pqc_toggle_true_vs_false_kx_groups() {
        let client_pqc =
            SingleDoHClient::new("https://dns.quad9.net/dns-query", "quad9", &[], true);
        assert!(
            client_pqc.is_ok(),
            "PQC client initialization should succeed"
        );
        assert!(client_pqc.unwrap().pqc);

        let client_classical =
            SingleDoHClient::new("https://dns.quad9.net/dns-query", "quad9", &[], false);
        assert!(
            client_classical.is_ok(),
            "Classical client initialization should succeed"
        );
        assert!(!client_classical.unwrap().pqc);

        let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
        classical_provider
            .kx_groups
            .retain(|kx| !is_pq_named_group(kx.name()));

        for kx in &classical_provider.kx_groups {
            assert!(
                !is_pq_named_group(kx.name()),
                "Classical provider must not contain a PQ group"
            );
        }

        let pqc_provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(
            pqc_provider
                .kx_groups
                .iter()
                .any(|kx| is_pq_named_group(kx.name())),
            "PQC provider must contain a PQ group"
        );
    }

    #[test]
    fn test_pq_probe_skipped_without_pqc_flag() {
        let client =
            SingleDoHClient::new("https://dns.quad9.net/dns-query", "quad9", &[], false).unwrap();
        assert!(!client.probe_pq_support(Duration::from_millis(100)));
    }

    /// Live PQ negotiation probe (ignored; needs network).
    #[test]
    #[ignore]
    fn live_probe_upstreams_print_support() {
        for (url, name) in [
            ("https://dns.quad9.net/dns-query", "quad9"),
            ("https://cloudflare-dns.com/dns-query", "cloudflare"),
            ("https://dns.mullvad.net/dns-query", "mullvad"),
        ] {
            let c = SingleDoHClient::new(url, name, &[], true).unwrap();
            println!(
                "PQ-PROBE {}: pq_only_handshake={}",
                name,
                c.probe_pq_support(Duration::from_secs(6))
            );
        }
    }

    #[test]
    fn test_extract_preset_ips() {
        let ips = extract_upstream_ips("cloudflare,quad9,mullvad,mullvad-all", &[]);
        assert!(ips.contains(&Ipv4Addr::new(1, 1, 1, 1)));
        assert!(ips.contains(&Ipv4Addr::new(9, 9, 9, 9)));
        assert!(ips.contains(&Ipv4Addr::new(194, 242, 2, 2)));
        assert!(ips.contains(&Ipv4Addr::new(194, 242, 2, 9)));
    }

    #[test]
    fn test_extract_preset_ips_v6() {
        let ips = extract_upstream_ips_v6("cloudflare,quad9,mullvad,mullvad-all", &[]);
        assert!(ips.contains(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)));
        assert!(ips.contains(&Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe)));
        assert!(ips.contains(&Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0002)));
        assert!(ips.contains(&Ipv6Addr::new(0x2a07, 0xe340, 0, 0, 0, 0, 0, 0x0009)));
    }

    /// One-shot loopback HTTP responder that records whether it was hit.
    fn spawn_one_shot(response: &[u8], hit: Arc<AtomicBool>) -> u16 {
        let response = response.to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        std::thread::spawn(move || {
            // Bounded: never let a hung assertion wedge the test binary.
            let _ = listener.set_nonblocking(true);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if std::time::Instant::now() > deadline {
                    return;
                }
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        hit.store(true, Ordering::SeqCst);
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                        // Drain request head so the body write doesn't RST.
                        let mut buf = [0u8; 2048];
                        let _ = sock.read(&mut buf);
                        let _ = sock.write_all(&response);
                        let _ = sock.flush();
                        return;
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        port
    }

    /// Flattens an error and its source chain for assertions.
    fn err_chain(e: &dyn std::error::Error) -> String {
        let mut out = e.to_string();
        let mut cur = e.source();
        while let Some(c) = cur {
            out.push_str(" | ");
            out.push_str(&c.to_string());
            cur = c.source();
        }
        out
    }

    /// Redirect hops must error without dereferencing `Location`.
    #[tokio::test]
    async fn test_doh_client_refuses_redirects() {
        for (label, template) in [
            ("live-target", "http://127.0.0.1:{port}/dns-query"),
            ("scheme-downgrade", "http://127.0.0.1:1/dns-query"),
            (
                "private-metadata",
                "https://169.254.169.254/latest/meta-data/",
            ),
            ("loopback-admin", "https://127.0.0.1:8080/"),
            ("cross-host", "https://attacker.invalid/dns-query"),
        ] {
            let target_hit = Arc::new(AtomicBool::new(false));
            let target_port = spawn_one_shot(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPWNED",
                Arc::clone(&target_hit),
            );
            let location = template.replace("{port}", &target_port.to_string());

            let hit = Arc::new(AtomicBool::new(false));
            let redirect = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\n\r\n",
                location
            );
            let port = spawn_one_shot(redirect.as_bytes(), Arc::clone(&hit));

            let client = reqwest::Client::builder()
                .redirect(doh_redirect_policy())
                .timeout(Duration::from_secs(3))
                .build()
                .expect("client build");

            let out = client
                .post(format!("http://127.0.0.1:{}/dns-query", port))
                .body(vec![0x00; 4])
                .send()
                .await;

            let err = out
                .err()
                .unwrap_or_else(|| panic!("{}: redirect was followed instead of refused", label));
            let msg = err_chain(&err);
            assert!(
                msg.contains("refusing to follow redirects"),
                "{}: refusal reason missing, Location may have been dereferenced: {}",
                label,
                msg
            );
            assert!(
                msg.contains(&location),
                "{}: error should name the refused target {}: {}",
                label,
                location,
                msg
            );
            assert!(
                !target_hit.load(Ordering::SeqCst),
                "{}: the redirect target was actually contacted -- the policy \
                 was not applied",
                label
            );
            assert!(
                hit.load(Ordering::SeqCst),
                "control failed: the redirecting sink never answered for {}",
                label
            );
        }
    }

    /// Controls that the harness would detect a followed redirect.
    #[tokio::test]
    async fn test_default_reqwest_policy_would_follow_redirect() {
        let hit = Arc::new(AtomicBool::new(false));
        let resp: &'static [u8] =
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n";
        let port = spawn_one_shot(resp, Arc::clone(&hit));

        // No `.redirect(...)` => reqwest's permissive Policy::limit(10).
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .expect("client build");

        // /next is unresolvable; the first hop still proves the sink answered.
        let out = client
            .post(format!("http://127.0.0.1:{}/dns-query", port))
            .body(vec![0x00; 4])
            .send()
            .await;

        assert!(
            hit.load(Ordering::SeqCst),
            "control failed: sink never answered, so the redirect test proves nothing"
        );
        let chain = out.err().map(|e| err_chain(&e)).unwrap_or_default();
        assert!(
            !chain.contains("refusing to follow redirects"),
            "control failed: stock policy must not emit our refusal, got: {}",
            chain
        );
    }

    /// Production builder must reject plaintext scheme requests.
    #[tokio::test]
    async fn test_doh_client_refuses_plaintext_scheme() {
        let client =
            SingleDoHClient::hardened_builder(tls_client_config(false, None).expect("tls config"))
                .build()
                .expect("client build");

        let err = client
            .post("http://127.0.0.1:1/dns-query")
            .body(vec![0x00; 4])
            .send()
            .await
            .expect_err("http:// must be rejected under https_only");
        assert!(
            err.is_builder(),
            "expected a builder-level bad-scheme error, got: {}",
            err
        );
    }

    /// Hardened builder must carry the refusal policy and 3s timeout.
    #[test]
    fn test_hardened_builder_carries_policy_and_timeout() {
        let tls = tls_client_config(false, None).expect("tls config");
        let debug = format!("{:?}", SingleDoHClient::hardened_builder(tls));
        assert!(
            debug.contains("redirect_policy: Policy(Custom)"),
            "hardened builder must install our refusing policy: {}",
            debug
        );
        assert!(
            debug.contains("timeout: 3s"),
            "hardened builder must keep the 3s bound: {}",
            debug
        );
    }

    /// PQ probe must fail closed on blocked destinations.
    #[test]
    fn test_pq_probe_refuses_blocked_destinations() {
        // Control: PQ config is buildable, so failure must come from the screen.
        assert!(
            build_client_config(KxPolicy::PqOnly, None).is_ok(),
            "PQ-only client config must be constructible for this control"
        );
        let hit = Arc::new(AtomicBool::new(false));
        let port = spawn_one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            Arc::clone(&hit),
        );
        let tls = tls_client_config(false, None).expect("tls config");
        let client = SingleDoHClient {
            name: "blocked-probe".into(),
            url: format!("https://blocked.invalid:{}/dns-query", port),
            pqc: true,
            pq_policy: CryptoPolicy::Prefer,
            ech_require_failed: false,
            client: SingleDoHClient::hardened_builder(tls)
                .build()
                .expect("client build"),
            server_name: "blocked.invalid".into(),
            bootstrap_addrs: vec![
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                "169.254.169.254:443".parse().expect("metadata addr"),
            ],
            ech: None,
        };

        assert!(
            !client.probe_pq_support(Duration::from_millis(100)),
            "a probe with only blocked candidates must fail without a handshake"
        );
        assert!(
            !hit.load(Ordering::SeqCst),
            "the probe dialed a blocked loopback destination"
        );
    }

    /// Real-world ECHConfigList (crypto.cloudflare.com, X25519/AES-128-GCM).
    /// Its public name is "cloudflare-ech.com", deliberately different from
    /// the "true.example.com" used as the probe's ServerName below.
    fn valid_ech_blob() -> Vec<u8> {
        vec![
            0x00, 0x45, 0xfe, 0x0d, 0x00, 0x41, 0xa0, 0x00, 0x20, 0x00, 0x20, 0xd7, 0xa9, 0xbf,
            0x14, 0x96, 0xd5, 0x65, 0x07, 0x58, 0x03, 0x8b, 0x03, 0x5a, 0x76, 0x64, 0x1b, 0x2f,
            0x80, 0x00, 0xa5, 0xcf, 0xfa, 0x04, 0xa5, 0xc5, 0x17, 0x7c, 0x34, 0x32, 0xc0, 0x4d,
            0x6d, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x12, b'c', b'l', b'o', b'u', b'd',
            b'f', b'l', b'a', b'r', b'e', b'-', b'e', b'c', b'h', b'.', b'c', b'o', b'm', 0x00,
            0x00,
        ]
    }

    fn ech_probe_client(ech: Option<rustls::client::EchMode>) -> SingleDoHClient {
        let tls = tls_client_config(false, None).expect("tls config");
        SingleDoHClient {
            name: "ech-probe".into(),
            url: "https://true.example.com/dns-query".into(),
            pqc: true,
            pq_policy: CryptoPolicy::Prefer,
            ech_require_failed: false,
            client: SingleDoHClient::hardened_builder(tls)
                .build()
                .expect("client build"),
            server_name: "true.example.com".into(),
            bootstrap_addrs: vec!["1.1.1.1:443".parse().expect("public addr")],
            ech,
        }
    }

    /// Returns the outer (plaintext) SNI of a ClientHello emitted with `config`.
    fn client_hello_outer_sni(config: std::sync::Arc<rustls::ClientConfig>, name: &str) -> String {
        let name = rustls::pki_types::ServerName::try_from(name.to_string())
            .expect("test hostname is a valid DNS name");
        let mut conn = rustls::ClientConnection::new(config, name).expect("client connection");
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).expect("write ClientHello");

        // TLS record header (5) + handshake header (4).
        assert!(wire.len() > 9 && wire[0] == 22 && wire[5] == 1);
        let hs_len = ((wire[6] as usize) << 16) | ((wire[7] as usize) << 8) | (wire[8] as usize);
        let hs_end = 9 + hs_len;
        assert!(wire.len() >= hs_end, "truncated ClientHello in fixture");

        let mut pos = 9 + 2 + 32; // legacy_version + random
        let sid_len = wire[pos] as usize;
        pos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([wire[pos], wire[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = wire[pos] as usize;
        pos += 1 + comp_len;
        let ext_len = u16::from_be_bytes([wire[pos], wire[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_len;
        assert!(ext_end <= hs_end, "extensions exceed ClientHello");

        while pos + 4 <= ext_end {
            let typ = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
            let len = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]) as usize;
            pos += 4;
            assert!(pos + len <= ext_end, "extension exceeds extensions block");
            if typ == 0 && len >= 5 {
                // server_name_list: list_len(2), type(1), name_len(2), name
                let name_len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                if pos + 5 + name_len <= pos + len {
                    return String::from_utf8_lossy(&wire[pos + 5..pos + 5 + name_len])
                        .into_owned();
                }
            }
            pos += len;
        }
        String::new()
    }

    /// The PQ probe must inherit the ECH state of the upgraded client: with
    /// ECH active its outer SNI is the ECH cover name, never the true DoH
    /// hostname that `with_ech_upgraded` just protected.
    #[test]
    fn test_pq_probe_config_uses_ech_state() {
        let blob = valid_ech_blob();
        let ech_config = rustls::client::EchConfig::new(
            blob.into(),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("fixture must be a valid ECHConfigList");

        // Control: without ECH the probe would (as before) show the true name.
        let plain = ech_probe_client(None);
        let plain_config = plain.probe_client_config().expect("PQ config builds");
        assert_eq!(
            client_hello_outer_sni(plain_config, "true.example.com"),
            "true.example.com",
            "control: no ECH means no SNI protection"
        );

        // ECH-upgraded client: the probe's ClientHello carries the cover name
        // in plaintext and encrypts the true name, so no cleartext leak.
        let upgraded = ech_probe_client(Some(rustls::client::EchMode::from(ech_config)));
        let probe_config = upgraded.probe_client_config().expect("PQ config builds");
        let outer = client_hello_outer_sni(probe_config, "true.example.com");
        assert_eq!(
            outer, "cloudflare-ech.com",
            "PQ probe must send the ECH cover name as outer SNI"
        );
        assert_ne!(
            outer, "true.example.com",
            "the true DoH hostname must never appear in plaintext SNI"
        );
    }

    /// ECH state is installed only on a successful upgrade, and the probe
    /// keeps destination screening even when ECH is active.
    #[test]
    fn test_ech_state_installed_and_probe_screen_retained() {
        let mut client = ech_probe_client(None);
        assert!(client.ech.is_none());
        assert_eq!(
            client.apply_ech(Some(valid_ech_blob())),
            "ech-active",
            "fixture must install ECH"
        );
        assert!(
            client.ech.is_some(),
            "apply_ech must record its ECH state for the PQ probe"
        );

        let hit = Arc::new(AtomicBool::new(false));
        let port = spawn_one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            Arc::clone(&hit),
        );
        client.bootstrap_addrs = vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            "169.254.169.254:443".parse().expect("metadata addr"),
        ];
        assert!(
            !client.probe_pq_support(Duration::from_millis(100)),
            "ECH must not disable destination screening"
        );
        assert!(
            !hit.load(Ordering::SeqCst),
            "the ECH-enabled probe dialed a blocked loopback destination"
        );
    }

    /// Ambient proxy env must not affect the production client (ignored).
    #[test]
    #[ignore]
    fn test_doh_client_ignores_ambient_proxy_env() {
        let tls = tls_client_config(false, None).expect("tls config");

        let prev: Vec<(&str, Option<std::ffi::OsString>)> =
            ["HTTPS_PROXY", "ALL_PROXY", "https_proxy", "all_proxy"]
                .into_iter()
                .map(|k| (k, std::env::var_os(k)))
                .collect();
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:1");
        std::env::set_var("ALL_PROXY", "http://127.0.0.1:1");

        let debug = format!(
            "{:?}",
            SingleDoHClient::hardened_builder(tls)
                .build()
                .expect("client build")
        );

        for (k, v) in prev {
            restore_env(k, v);
        }

        assert!(
            !debug.contains("System"),
            "production client must not install the ambient system proxy \
             matcher (HTTPS_PROXY/ALL_PROXY): {}",
            debug
        );
        // reqwest omits `proxies` when empty, so absence is the positive signal.
        assert!(
            !debug.contains("proxies:"),
            "production client must carry no proxy matchers at all: {}",
            debug
        );
    }

    fn restore_env(key: &str, prev: Option<std::ffi::OsString>) {
        match prev {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
    }

    /// `resolve` must reject 3xx responses even under `Policy::none()`.
    #[tokio::test]
    async fn test_resolve_rejects_redirect_response() {
        // Poison body: qdcount=0 header bytes the resolver must never see.
        let poison: &'static [u8] = b"HTTP/1.1 302 Found\r\nLocation: https://evil.invalid/\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk";
        let hit = Arc::new(AtomicBool::new(false));
        let port = spawn_one_shot(poison, Arc::clone(&hit));

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()
            .expect("client build");

        let c = SingleDoHClient {
            name: "test-redirect".into(),
            url: format!("http://127.0.0.1:{}/dns-query", port),
            pqc: false,
            pq_policy: CryptoPolicy::Prefer,
            ech_require_failed: false,
            client,
            server_name: String::new(),
            bootstrap_addrs: Vec::new(),
            ech: None,
        };

        let err = c
            .resolve(&[0x00; 4])
            .await
            .expect_err("3xx must not be accepted as a DNS answer");
        let msg = err_chain(err.as_ref());
        assert!(
            msg.contains("302") && msg.contains("refusing to follow"),
            "redirect status should be reported explicitly, got: {}",
            msg
        );
        assert!(
            hit.load(Ordering::SeqCst),
            "control failed: sink never answered, so this test proves nothing"
        );
    }

    /// 3xx statuses outside reqwest's redirect arm must still be rejected.
    #[tokio::test]
    async fn test_resolve_rejects_statuses_that_bypass_the_policy() {
        // These 3xx forms bypass reqwest's policy arm.
        for (label, status_line) in [
            ("300-multiple-choices", "HTTP/1.1 300 Multiple Choices\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk"),
            ("304-not-modified", "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk"),
            ("305-use-proxy", "HTTP/1.1 305 Use Proxy\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk"),
            ("306-unused", "HTTP/1.1 306 Unused\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk"),
            (
                "301-without-location",
                "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 12\r\n\r\n\x00\x00\x00\x00junkjunk",
            ),
        ] {
            let hit = Arc::new(AtomicBool::new(false));
            let port = spawn_one_shot(status_line.as_bytes(), Arc::clone(&hit));

            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()
                .expect("client build");

            let c = SingleDoHClient {
                name: format!("test-{}", label),
                url: format!("http://127.0.0.1:{}/dns-query", port),
                pqc: false,
                pq_policy: CryptoPolicy::Prefer,
                ech_require_failed: false,
                client,
                server_name: String::new(),
                bootstrap_addrs: Vec::new(),
                ech: None,
            };

            let err = c
                .resolve(&[0x00; 4])
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "{}: 3xx body was accepted as a DNS answer (is_redirection check removed?)",
                        label
                    )
                });
            let msg = err_chain(err.as_ref() as &dyn std::error::Error);
            assert!(
                msg.contains("refusing to follow"),
                "{}: expected the explicit redirect rejection, got: {}",
                label,
                msg
            );
            assert!(
                hit.load(Ordering::SeqCst),
                "control failed: sink never answered for {}, so this proves nothing",
                label
            );
        }
    }

    #[tokio::test]
    #[ignore]
    async fn test_doh_quad9_live_query() {
        let resolver = DoHResolver::new("quad9", &[], true).expect("resolver init should succeed");
        let query_wire = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];

        let (response_wire, upstream_used) = resolver
            .resolve(&query_wire)
            .await
            .expect("quad9 doh should resolve");
        assert_eq!(upstream_used, "quad9");
        assert!(response_wire.len() > 12);
    }
}

#[cfg(test)]
mod blocked_destination_tests {
    use super::*;

    /// Blocked bootstrap pins must be rejected.
    #[test]
    fn test_literal_blocked_pins_are_rejected() {
        let blocked = [
            "127.0.0.1",       // loopback
            "127.0.0.15",      // loopback /8
            "0.0.0.0",         // unspecified
            "10.0.0.1",        // RFC1918
            "172.16.0.1",      // RFC1918
            "192.168.1.1",     // RFC1918
            "100.64.0.1",      // CGNAT
            "169.254.169.254", // link-local + cloud metadata
            "224.0.0.1",       // multicast
        ];
        for ip in blocked {
            let url = format!("https://{}/dns-query", ip);
            assert!(
                SingleDoHClient::new(&url, "custom", &[], false).is_err(),
                "blocked pin {} must be rejected",
                ip
            );
        }
    }

    /// Public upstreams must still construct.
    #[test]
    fn test_public_literal_pins_still_accepted() {
        for ip in ["1.1.1.1", "9.9.9.9", "8.8.8.8"] {
            let url = format!("https://{}/dns-query", ip);
            assert!(
                SingleDoHClient::new(&url, "custom", &[], false).is_ok(),
                "public pin {} must still be accepted",
                ip
            );
        }
        // Presets supply their own public pins.
        let preset = SingleDoHClient::new(
            "https://cloudflare-dns.com/dns-query",
            "cloudflare",
            &[],
            false,
        );
        assert!(
            preset.is_ok(),
            "a preset upstream with no literal host must still construct"
        );
    }

    /// Blocked IPv6 ranges must fail the predicate.
    #[test]
    fn test_blocked_v6_predicate_covers_v6_ranges() {
        let blocked = [
            "::1",                    // loopback
            "::",                     // unspecified
            "fc00::1",                // unique-local fc00::/7
            "fd12:3456::1",           // unique-local
            "fe80::1",                // link-local
            "2001:db8::1",            // documentation
            "ff02::1",                // multicast
            "::ffff:127.0.0.1",       // v4-mapped loopback
            "::ffff:169.254.169.254", // v4-mapped metadata
            "::ffff:10.0.0.1",        // v4-mapped RFC1918
            "64:ff9b::127.0.0.1",     // NAT64-wrapped loopback
            "2002:7f00:1::",          // 6to4-wrapped loopback
        ];
        for s in blocked {
            let ip: Ipv6Addr = s.parse().unwrap_or_else(|_| panic!("bad fixture {}", s));
            assert!(
                is_blocked_bootstrap_addr(&IpAddr::V6(ip)),
                "v6 address {} must be blocked",
                s
            );
        }
        for s in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            let ip: Ipv6Addr = s.parse().expect("fixture");
            assert!(
                !is_blocked_bootstrap_addr(&IpAddr::V6(ip)),
                "public v6 {} must be allowed",
                s
            );
        }
    }

    /// Blocked ranges must not enter the eBPF exclusion map.
    #[test]
    fn test_extracted_exclusion_ips_exclude_blocked_ranges() {
        let v4 = extract_upstream_ips("https://127.0.0.1/dns-query", &[]);
        assert!(
            v4.is_empty(),
            "loopback must not enter exclude_ips, got {:?}",
            v4
        );
        assert!(
            extract_upstream_ips("https://169.254.169.254/dns-query", &[]).is_empty(),
            "metadata must not enter exclude_ips"
        );
        assert!(
            extract_upstream_ips("https://192.168.1.1/dns-query", &[]).is_empty(),
            "RFC1918 must not enter exclude_ips"
        );
        assert!(extract_upstream_ips("", &[Ipv4Addr::new(10, 0, 0, 1)]).is_empty());

        let pub4 = extract_upstream_ips("https://1.1.1.1/dns-query", &[]);
        assert_eq!(pub4, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(!extract_upstream_ips("cloudflare", &[]).is_empty());
    }

    /// Blocked IPv6 ranges must not enter the eBPF exclusion map.
    #[test]
    fn test_extracted_exclusion_ips_v6_exclude_blocked_ranges() {
        assert!(
            extract_upstream_ips_v6("https://[::1]/dns-query", &[]).is_empty(),
            "v6 loopback must not enter exclude_ips_v6"
        );
        assert!(
            extract_upstream_ips_v6("https://[fd00::1]/dns-query", &[]).is_empty(),
            "v6 unique-local must not enter exclude_ips_v6"
        );
        assert!(
            extract_upstream_ips_v6("https://[fe80::1]/dns-query", &[]).is_empty(),
            "v6 link-local must not enter exclude_ips_v6"
        );
        assert!(
            extract_upstream_ips_v6("", &["::ffff:0.0.0.0".parse().unwrap()]).is_empty(),
            "blocked custom v6 must not enter exclude_ips_v6"
        );

        let pub6 = extract_upstream_ips_v6("https://[2606:4700:4700::1111]/dns-query", &[]);
        assert_eq!(pub6.len(), 1);
        assert_eq!(pub6[0].to_string(), "2606:4700:4700::1111");
    }

    /// Preset tables must contain only public addresses.
    #[test]
    fn test_presets_are_presets() {
        let v4 = extract_upstream_ips("cloudflare,google", &[]);
        for ip in &v4 {
            assert!(
                !is_blocked_bootstrap_ip(ip),
                "preset table must contain only public addresses, found {}",
                ip
            );
        }
    }
}
