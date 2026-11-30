//! Command-line definition (clap derive).

use clap::{Args, Parser, Subcommand};

use crate::app::config::CryptoPolicy;

fn parse_crypto_policy(s: &str) -> Result<CryptoPolicy, String> {
    match s {
        "off" => Ok(CryptoPolicy::Off),
        "prefer" => Ok(CryptoPolicy::Prefer),
        "require" => Ok(CryptoPolicy::Require),
        _ => Err(format!(
            "invalid crypto policy {s} (expected off, prefer or require)"
        )),
    }
}

/// Parses `restore_after_bytes`, rejecting values too small to be useful.
fn parse_restore_after_bytes(s: &str) -> Result<u32, String> {
    let v: u32 = s
        .parse()
        .map_err(|_| format!("invalid restore_after_bytes {}", s))?;
    if v < 64 {
        return Err(format!(
            "invalid restore_after_bytes {} (expected >= 64)",
            s
        ));
    }
    Ok(v)
}

/// Parses `restore_mss`: 0 means auto (1460), otherwise 64..=1460.
fn parse_restore_mss(s: &str) -> Result<u16, String> {
    let v: u16 = s
        .parse()
        .map_err(|_| format!("invalid restore_mss {}", s))?;
    if v != 0 && !(64..=1460).contains(&v) {
        return Err(format!(
            "invalid restore_mss {} (expected 0 or 64..=1460)",
            s
        ));
    }
    Ok(v)
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "albus",
    author = "oqullcan",
    version = "2.3.0",
    about = "TCP MSS fragmentation and DoH proxy (eBPF on Linux, WinDivert on Windows)",
    long_about = "albus is a kernel-level DPI bypass tool with a local validating DoH resolver.",
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Run the engine in the foreground.
    Run(RunArgs),

    /// Manage the background service.
    Service(ServiceArgs),

    /// Show the live telemetry panel or follow the service log.
    Monitor,

    /// Inspect or update persistent configuration.
    Config(ConfigArgs),

    /// Show platform and engine status.
    Status(StatusArgs),

    /// Restore DNS and firewall state after a crash.
    Cleanup,
}

#[derive(Args, Debug, Clone)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: Option<ConfigCommands>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ConfigCommands {
    /// Print the active configuration as JSON.
    Get,

    /// Update configuration values and persist them.
    Set(ConfigSetArgs),
}

/// Optional fields keep unsupplied settings intact on `config set`.
#[derive(Args, Debug, Clone, Default)]
pub struct ConfigSetArgs {
    /// TTL for injected decoy packets.
    #[arg(long)]
    pub fake_ttl: Option<u8>,

    /// Custom decoy SNI.
    #[arg(long)]
    pub fake_sni: Option<String>,

    /// Corrupt decoy TCP checksums.
    #[arg(long, action = clap::ArgAction::Set)]
    pub fake_bad_checksum: Option<bool>,

    /// Enable hop-distance TTL estimation.
    #[arg(long, action = clap::ArgAction::Set)]
    pub auto_ttl: Option<bool>,

    /// Lower TTL bound.
    #[arg(long)]
    pub min_ttl: Option<u8>,

    /// Upper TTL bound.
    #[arg(long)]
    pub max_ttl: Option<u8>,

    /// Run a local DoH listener.
    #[arg(long, action = clap::ArgAction::Set)]
    pub doh: Option<bool>,

    /// Upstream preset or https:// URL.
    #[arg(long)]
    pub doh_upstream: Option<String>,

    /// Comma-separated bootstrap IPv4 addresses.
    #[arg(long = "doh-bootstrap-ips", alias = "doh-bootstrap", value_delimiter = ',', value_parser = parse_optional_ipv4)]
    pub doh_bootstrap_ips: Option<Vec<std::net::Ipv4Addr>>,

    /// Validate DNSSEC locally.
    #[arg(long, action = clap::ArgAction::Set)]
    pub dnssec: Option<bool>,

    /// Drop outbound UDP/443.
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_quic: Option<bool>,

    /// Drop WebRTC STUN traffic.
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_stun: Option<bool>,

    /// Drop non-loopback plaintext DNS.
    #[arg(long, action = clap::ArgAction::Set)]
    pub kill_switch: Option<bool>,

    /// Fail-closed web traffic drop.
    #[arg(long, action = clap::ArgAction::Set)]
    pub network_lockdown: Option<bool>,

    /// Filter AAAA queries.
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_ipv6: Option<bool>,

    /// Initial TCP MSS.
    #[arg(long)]
    pub mss: Option<u16>,

    /// Jitter floor for MSS.
    #[arg(long)]
    pub min_mss: Option<u16>,

    /// Bytes before restoring native MSS.
    #[arg(long, value_parser = parse_restore_after_bytes)]
    pub restore_after_bytes: Option<u32>,

    /// MSS after restoration.
    #[arg(long, value_parser = parse_restore_mss)]
    pub restore_mss: Option<u16>,

    /// Comma-separated target ports.
    #[arg(long, value_delimiter = ',')]
    pub ports: Option<Vec<u16>>,

    /// cgroup v2 path.
    #[arg(long)]
    pub cgroup: Option<String>,

    /// Offer post-quantum key exchange.
    #[arg(long, action = clap::ArgAction::Set)]
    pub pqc: Option<bool>,

    /// Post-quantum policy: off, prefer or require (fail closed).
    #[arg(long, value_parser = parse_crypto_policy)]
    pub pq_policy: Option<CryptoPolicy>,

    /// ECH policy: off, prefer or require (fail closed).
    #[arg(long, value_parser = parse_crypto_policy)]
    pub ech_policy: Option<CryptoPolicy>,

    /// Keep state out of persistent storage.
    #[arg(long, action = clap::ArgAction::Set)]
    pub ram_only: Option<bool>,

    /// Enable debug logging.
    #[arg(short, long, action = clap::ArgAction::Set)]
    pub verbose: Option<bool>,
}

#[derive(Args, Debug, Clone)]
pub struct StatusArgs {
    /// Emit a JSON payload for status bars.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct ServiceArgs {
    #[command(subcommand)]
    pub command: ServiceCommands,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ServiceCommands {
    /// Install the service unit.
    Install(RunArgs),

    /// Remove the service unit.
    Uninstall,

    /// Start the background service.
    Start,

    /// Stop the background service.
    Stop,
}

/// Fields are `Option` so an absent flag is distinguishable from a supplied
/// default. That is what lets a `run` override reach the Config without
/// silently resetting a persisted policy to CLI defaults.
#[derive(Args, Debug, Clone)]
pub struct RunArgs {
    /// Load an explicit configuration file.
    #[arg(short, long)]
    pub config: Option<String>,

    /// TTL for injected decoy packets.
    #[arg(long)]
    pub fake_ttl: Option<u8>,

    /// Custom decoy SNI (default: rotating pool).
    #[arg(long)]
    pub fake_sni: Option<String>,

    /// Corrupt decoy TCP checksums with 0xDEAD.
    #[arg(long, action = clap::ArgAction::Set)]
    pub fake_bad_checksum: Option<bool>,

    /// Enable hop-distance TTL estimation.
    #[arg(long, action = clap::ArgAction::Set)]
    pub auto_ttl: Option<bool>,

    /// Lower bound for TTL estimation.
    #[arg(long)]
    pub min_ttl: Option<u8>,

    /// Upper bound for TTL estimation.
    #[arg(long)]
    pub max_ttl: Option<u8>,

    /// Run a local DoH listener on 127.0.0.1:53.
    #[arg(long, action = clap::ArgAction::Set)]
    pub doh: Option<bool>,

    /// Upstream preset or an https:// URL.
    #[arg(long)]
    pub doh_upstream: Option<String>,

    /// Comma-separated bootstrap IPv4 addresses for custom DoH hosts.
    #[arg(long = "doh-bootstrap-ips", alias = "doh-bootstrap", value_delimiter = ',', value_parser = parse_optional_ipv4)]
    pub doh_bootstrap_ips: Option<Vec<std::net::Ipv4Addr>>,

    /// Validate DNSSEC chains locally.
    #[arg(long, action = clap::ArgAction::Set)]
    pub dnssec: Option<bool>,

    /// Drop outbound UDP/443 to force TCP fallback.
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_quic: Option<bool>,

    /// Drop WebRTC STUN traffic (UDP 3478/5349).
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_stun: Option<bool>,

    /// Drop non-loopback plaintext DNS.
    #[arg(long, action = clap::ArgAction::Set)]
    pub kill_switch: Option<bool>,

    /// Fail-closed: drop web traffic if the engine is unavailable.
    #[arg(long, action = clap::ArgAction::Set)]
    pub network_lockdown: Option<bool>,

    /// Filter AAAA queries to prevent IPv6 bypass.
    #[arg(long, action = clap::ArgAction::Set)]
    pub block_ipv6: Option<bool>,

    /// Initial TCP MSS (keep >= 350 on Windows).
    #[arg(long)]
    pub mss: Option<u16>,

    /// Jitter floor for MSS randomization.
    #[arg(long)]
    pub min_mss: Option<u16>,

    /// Outbound bytes before restoring native MSS.
    #[arg(long, value_parser = parse_restore_after_bytes)]
    pub restore_after_bytes: Option<u32>,

    /// MSS after restoration (0 = 1460).
    #[arg(long, value_parser = parse_restore_mss)]
    pub restore_mss: Option<u16>,

    /// Comma-separated target ports.
    #[arg(long, value_delimiter = ',')]
    pub ports: Option<Vec<u16>>,

    /// cgroup v2 path (Linux only, ignored on Windows).
    #[arg(long)]
    pub cgroup: Option<String>,

    /// Offer post-quantum key exchange where supported.
    #[arg(long, action = clap::ArgAction::Set)]
    pub pqc: Option<bool>,

    /// Post-quantum policy: off, prefer or require (fail closed).
    #[arg(long, value_parser = parse_crypto_policy)]
    pub pq_policy: Option<CryptoPolicy>,

    /// ECH policy: off, prefer or require (fail closed).
    #[arg(long, value_parser = parse_crypto_policy)]
    pub ech_policy: Option<CryptoPolicy>,

    /// Keep volatile state out of persistent storage.
    #[arg(long, action = clap::ArgAction::Set)]
    pub ram_only: Option<bool>,

    /// Enable debug logging.
    #[arg(short, long, action = clap::ArgAction::Set)]
    pub verbose: Option<bool>,
}

impl RunArgs {
    /// Applies only the flags the caller actually supplied. Absent flags keep
    /// the loaded config (or built-in default) value, so `albus run` never
    /// downgrades a persisted fail-closed policy. `Config::validate()` is the
    /// single bounds gate and must be called after this method.
    pub fn apply_overrides(&self, cfg: &mut crate::app::config::Config) {
        macro_rules! set_if {
            ($field:ident, $value:expr) => {
                if let Some(v) = $value {
                    cfg.$field = v;
                }
            };
        }
        set_if!(mss, self.mss);
        set_if!(min_mss, self.min_mss);
        set_if!(restore_mss, self.restore_mss);
        set_if!(restore_after_bytes, self.restore_after_bytes);
        set_if!(ports, self.ports.clone());
        if let Some(ref v) = self.cgroup {
            cfg.cgroup_path = v.clone();
        }
        set_if!(fake_ttl, self.fake_ttl);
        if let Some(ref v) = self.fake_sni {
            cfg.fake_sni = Some(v.clone());
        }
        set_if!(fake_bad_checksum, self.fake_bad_checksum);
        set_if!(auto_ttl, self.auto_ttl);
        set_if!(min_ttl, self.min_ttl);
        set_if!(max_ttl, self.max_ttl);
        set_if!(doh_enabled, self.doh);
        if let Some(ref v) = self.doh_upstream {
            cfg.doh_upstream = v.clone();
        }
        set_if!(doh_bootstrap_ips, self.doh_bootstrap_ips.clone());
        set_if!(block_quic, self.block_quic);
        set_if!(block_stun, self.block_stun);
        set_if!(kill_switch, self.kill_switch);
        set_if!(network_lockdown, self.network_lockdown);
        set_if!(block_ipv6, self.block_ipv6);
        set_if!(dnssec, self.dnssec);
        set_if!(pqc, self.pqc);
        set_if!(ram_only, self.ram_only);
        set_if!(verbose, self.verbose);
    }

    /// The supplied flags rendered as CLI tokens. Service installers (which
    /// bake flags into ExecStart/ImagePath) must propagate these so a restart
    /// keeps the same policy; install code lives outside this file.
    pub fn explicit_flags(&self) -> Vec<String> {
        let mut out = Vec::new();
        macro_rules! push {
            ($flag:literal, $value:expr) => {
                if let Some(v) = $value {
                    out.push($flag.to_string());
                    out.push(v.to_string());
                }
            };
        }
        if let Some(ref v) = self.config {
            out.push("--config".to_string());
            out.push(v.clone());
        }
        push!("--fake-ttl", self.fake_ttl);
        if let Some(ref v) = self.fake_sni {
            out.push("--fake-sni".to_string());
            out.push(v.clone());
        }
        push!("--fake-bad-checksum", self.fake_bad_checksum);
        push!("--auto-ttl", self.auto_ttl);
        push!("--min-ttl", self.min_ttl);
        push!("--max-ttl", self.max_ttl);
        push!("--doh", self.doh);
        if let Some(ref v) = self.doh_upstream {
            out.push("--doh-upstream".to_string());
            out.push(v.clone());
        }
        if let Some(ref v) = self.doh_bootstrap_ips {
            out.push("--doh-bootstrap-ips".to_string());
            out.push(
                v.iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if let Some(v) = self.pq_policy {
            out.push("--pq-policy".to_string());
            out.push(v.as_str().to_string());
        }
        if let Some(v) = self.ech_policy {
            out.push("--ech-policy".to_string());
            out.push(v.as_str().to_string());
        }
        push!("--dnssec", self.dnssec);
        push!("--block-quic", self.block_quic);
        push!("--block-stun", self.block_stun);
        push!("--kill-switch", self.kill_switch);
        push!("--network-lockdown", self.network_lockdown);
        push!("--block-ipv6", self.block_ipv6);
        push!("--mss", self.mss);
        push!("--min-mss", self.min_mss);
        push!("--restore-after-bytes", self.restore_after_bytes);
        push!("--restore-mss", self.restore_mss);
        if let Some(ref v) = self.ports {
            out.push("--ports".to_string());
            out.push(
                v.iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if let Some(ref v) = self.cgroup {
            out.push("--cgroup".to_string());
            out.push(v.clone());
        }
        push!("--pqc", self.pqc);
        push!("--ram-only", self.ram_only);
        push!("--verbose", self.verbose);
        out
    }
}

/// Parses one comma-separated bootstrap IPv4 address.
fn parse_optional_ipv4(s: &str) -> Result<std::net::Ipv4Addr, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty ip string".to_string());
    }
    trimmed.parse().map_err(|e| format!("{}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn run_args(tokens: &[&str]) -> RunArgs {
        match Cli::parse_from(tokens).command {
            Some(Commands::Run(args)) => args,
            other => panic!("expected run subcommand, got {:?}", other),
        }
    }

    #[test]
    fn explicit_run_flags_reach_config_and_validate() {
        let args = run_args(&[
            "albus",
            "run",
            "--network-lockdown",
            "true",
            "--mss",
            "500",
            "--doh",
            "false",
        ]);
        let mut cfg = crate::app::config::Config::default();
        let before = serde_json::to_string(&cfg).unwrap();
        args.apply_overrides(&mut cfg);
        assert!(cfg.network_lockdown, "--network-lockdown must reach Config");
        assert_eq!(cfg.mss, 500, "--mss must reach Config");
        assert!(!cfg.doh_enabled, "--doh must reach Config");
        assert!(
            cfg.kill_switch && cfg.block_ipv6 && cfg.dnssec,
            "unsupplied flags must keep their previous values"
        );
        // validate() is the single bounds gate for the merged result.
        assert!(cfg.validate().is_ok());
        assert_ne!(before, serde_json::to_string(&cfg).unwrap());
    }

    #[test]
    fn crypto_policy_flags_parse_and_propagate() {
        let args = run_args(&[
            "albus",
            "run",
            "--pq-policy",
            "require",
            "--ech-policy",
            "off",
        ]);
        assert_eq!(args.pq_policy, Some(CryptoPolicy::Require));
        assert_eq!(args.ech_policy, Some(CryptoPolicy::Off));
        let tokens = args.explicit_flags();
        assert!(tokens.windows(2).any(|w| w == ["--pq-policy", "require"]));
        assert!(tokens.windows(2).any(|w| w == ["--ech-policy", "off"]));
    }

    #[test]
    fn absent_run_flags_preserve_loaded_values() {
        let args = run_args(&["albus", "run"]);
        let mut cfg = crate::app::config::Config {
            mss: 420,
            network_lockdown: true,
            fake_sni: Some("example.com".to_string()),
            ..Default::default()
        };
        let before = serde_json::to_string(&cfg).unwrap();
        args.apply_overrides(&mut cfg);
        assert_eq!(before, serde_json::to_string(&cfg).unwrap());
    }

    #[test]
    fn explicit_flags_roundtrip_for_service_propagation() {
        let args = run_args(&[
            "albus",
            "run",
            "--mss",
            "500",
            "--network-lockdown",
            "true",
            "--ports",
            "443,8443",
            "--doh-bootstrap-ips",
            "9.9.9.9,1.1.1.1",
        ]);
        let tokens = args.explicit_flags();
        let mut owned: Vec<String> = vec!["albus".to_string(), "run".to_string()];
        owned.extend(tokens);
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let replayed = run_args(&refs);
        let mut a = crate::app::config::Config::default();
        let mut b = crate::app::config::Config::default();
        args.apply_overrides(&mut a);
        replayed.apply_overrides(&mut b);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap(),
            "service-installed flags must reproduce the interactive policy"
        );
        assert_eq!(a.mss, 500);
        assert_eq!(a.ports, vec![443, 8443]);
        assert!(a.network_lockdown);
    }
}
