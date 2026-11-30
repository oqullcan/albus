//! binary entrypoint for daemon lifecycle, cli dispatch, and engine execution.

// Pinned Rust 1.88 clippy rejects positional `format!` arguments under
// -D warnings; keep the existing call sites instead of rewriting them.
#![allow(clippy::uninlined_format_args)]

use albus::app::cli::{Cli, Commands, ConfigCommands, RunArgs};
use albus::app::config::Config;
use albus::app::monitor;
use albus::app::service;
use albus::core::ebpf::is_root;
use albus::core::engine::Engine;
use albus::core::firewall;
use albus::dns;
use clap::Parser;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    albus::output::init();

    // Must run before clap parses arguments.
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some(albus::app::service::SERVICE_FLAG) {
        // The service BinaryPathName may carry explicit run flags after
        // `--service`; parse them through the same clap definition as the
        // foreground CLI so the installed service honours operator settings.
        let mut argv = vec!["albus".to_string(), "run".to_string()];
        argv.extend(std::env::args().skip(2));
        let run_args = match Cli::try_parse_from(argv) {
            Ok(Cli {
                command: Some(Commands::Run(args)),
                ..
            }) => args,
            // An argument-free parse yields the canonical RunArgs defaults.
            Ok(_) => match Cli::try_parse_from(["albus", "run"]) {
                Ok(Cli {
                    command: Some(Commands::Run(args)),
                    ..
                }) => args,
                _ => unreachable!("clap run subcommand must parse"),
            },
            Err(e) => {
                eprintln!("invalid service arguments: {e}");
                std::process::exit(2);
            }
        };
        albus::app::service::service_main(run_args);
    }

    let cli = Cli::parse();

    // Guard: only the foreground engine may restore DNS/firewall state.
    #[cfg(windows)]
    if matches!(&cli.command, Some(Commands::Run(_)) | None) {
        albus::platform::windows::console::install_console_handler();
    }

    match cli.command {
        Some(Commands::Status(status_args)) => {
            albus::app::status::handle_status_command(status_args.json);
            Ok(())
        }
        Some(Commands::Config(config_args)) => {
            match config_args.command {
                Some(ConfigCommands::Get) => {
                    let cfg = Config::load_or_default();
                    let json = serde_json::to_string_pretty(&cfg)?;
                    println!("{}", json);
                    Ok(())
                }
                Some(ConfigCommands::Set(args)) => {
                    let mut cfg = Config::load_or_default();
                    // Only overwrite fields the caller actually supplied.
                    macro_rules! set_if {
                        ($field:ident, $value:expr) => {
                            if let Some(v) = $value {
                                cfg.$field = v;
                            }
                        };
                    }
                    set_if!(mss, args.mss);
                    set_if!(min_mss, args.min_mss);
                    set_if!(restore_mss, args.restore_mss);
                    set_if!(restore_after_bytes, args.restore_after_bytes);
                    set_if!(ports, args.ports);
                    set_if!(cgroup_path, args.cgroup);
                    set_if!(fake_ttl, args.fake_ttl);
                    if args.fake_sni.is_some() {
                        cfg.fake_sni = args.fake_sni.clone();
                    }
                    set_if!(fake_bad_checksum, args.fake_bad_checksum);
                    set_if!(auto_ttl, args.auto_ttl);
                    set_if!(min_ttl, args.min_ttl);
                    set_if!(max_ttl, args.max_ttl);
                    set_if!(doh_enabled, args.doh);
                    set_if!(doh_upstream, args.doh_upstream);
                    set_if!(doh_bootstrap_ips, args.doh_bootstrap_ips);
                    set_if!(block_quic, args.block_quic);
                    set_if!(block_stun, args.block_stun);
                    set_if!(kill_switch, args.kill_switch);
                    set_if!(network_lockdown, args.network_lockdown);
                    set_if!(block_ipv6, args.block_ipv6);
                    set_if!(dnssec, args.dnssec);
                    set_if!(pqc, args.pqc);
                    set_if!(pq_policy, args.pq_policy);
                    set_if!(ech_policy, args.ech_policy);
                    set_if!(ram_only, args.ram_only);
                    set_if!(verbose, args.verbose);
                    cfg.validate()?;

                    let path = Config::default_config_path();
                    cfg.save_to_file(&path)?;
                    if cfg.ram_only {
                        albus::output::ok(&format!(
                            "configuration saved (volatile): {}",
                            Config::volatile_config_path().display()
                        ));
                    } else {
                        albus::output::ok(&format!("configuration saved: {}", path.display()));
                    }

                    if is_root() {
                        #[cfg(unix)]
                        {
                            let is_active = albus::app::service::systemctl()
                                .args(["is-active", "--quiet", "albus.service"])
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            if is_active {
                                let _ = albus::app::service::systemctl()
                                    .args(["kill", "-s", "HUP", "albus.service"])
                                    .status();
                                albus::output::ok("configuration reloaded (SIGHUP)");
                            }
                        }
                        #[cfg(windows)]
                        {
                            // Windows has no SIGHUP; injector options require a restart.
                            if matches!(
                                albus::app::service::query_state(),
                                Ok(albus::app::service::ServiceState::Running)
                            ) {
                                if let Err(e) = albus::output::spinner(
                                    "restarting service",
                                    albus::app::service::restart,
                                ) {
                                    albus::output::err(&format!("service restart failed: {}", e));
                                }
                            } else {
                                albus::output::info(
                                    "restart `albus run` or `albus service start` to apply",
                                );
                            }
                        }
                    } else {
                        albus::output::info("restart the daemon to apply");
                    }

                    Ok(())
                }
                None => {
                    let cfg = Config::load_or_default();
                    let json = serde_json::to_string_pretty(&cfg)?;
                    println!("{}", json);
                    Ok(())
                }
            }
        }
        Some(Commands::Service(service_args)) => {
            service::handle_service_command(service_args.command)
        }
        Some(Commands::Monitor) => monitor::run_monitor(),
        Some(Commands::Cleanup) => {
            if !is_root() {
                #[cfg(unix)]
                albus::output::err("cleanup requires root — run with sudo");
                #[cfg(windows)]
                albus::output::err("cleanup requires Administrator — run elevated");
                return Ok(());
            }
            albus::output::rule("albus cleanup");
            let mut failed: Vec<String> = Vec::new();
            let fw_steps: [(&str, firewall::FwCount); 4] = [
                ("unblock_quic", firewall::unblock_quic()),
                ("unblock_stun", firewall::unblock_stun()),
                ("disable_kill_switch", firewall::disable_kill_switch()),
                (
                    "disable_network_lockdown",
                    firewall::disable_network_lockdown(),
                ),
            ];
            for (name, r) in fw_steps {
                match r {
                    Ok(n) => albus::output::ok(&format!("{}: removed {} rule(s)", name, n)),
                    Err(e) => failed.push(format!("{} ({})", name, e)),
                }
            }
            match dns::cleanup_system_dns() {
                Ok(true) => albus::output::ok("system DNS restored"),
                Ok(false) => albus::output::info("no albus DNS markers; resolver untouched"),
                Err(e) => failed.push(format!("DNS restore ({})", e)),
            }
            if failed.is_empty() {
                albus::output::ok("cleanup complete");
                Ok(())
            } else {
                #[cfg(unix)]
                albus::output::err(&format!("cleanup incomplete: {}", failed.join(", ")));
                #[cfg(windows)]
                albus::output::err(&format!("cleanup incomplete: {}", failed.join(", ")));
                Err(format!("cleanup incomplete: {}", failed.join("; ")).into())
            }
        }
        Some(Commands::Run(args)) => run_engine(args).await,
        None => Err("a subcommand is required (try `albus run`)".into()),
    }
}

/// Loads the file/default config and applies only explicitly supplied `run`
/// flags. `Config::validate()` stays the single bounds gate; absent flags leave
/// the loaded (or built-in default) value intact.
fn prepare_config(args: &RunArgs) -> Result<Config, Box<dyn std::error::Error + Send + Sync>> {
    let mut cfg = if let Some(ref path) = args.config {
        Config::load_from_file_root_checked(path)?
    } else {
        Config::load_or_default()
    };
    args.apply_overrides(&mut cfg);
    cfg.validate()?;
    Ok(cfg)
}

async fn run_engine(args: RunArgs) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(windows)]
    if matches!(
        albus::app::service::query_state(),
        Ok(albus::app::service::ServiceState::Running)
            | Ok(albus::app::service::ServiceState::StartPending)
    ) {
        return Err("albus service is running and owns the DNS listener; run 'albus service stop' before 'albus run'".into());
    }
    albus::output::init_tracing(args.verbose.unwrap_or(false));

    let cfg = prepare_config(&args)?;

    let platform = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    #[cfg(unix)]
    let engine_label = "eBPF sock_ops";
    #[cfg(windows)]
    let engine_label = "WinDivert";
    print_run_summary(&cfg, &platform, engine_label);

    let stop_rate = Arc::new(AtomicBool::new(false));
    let rate_stop = Arc::clone(&stop_rate);
    let rate_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.tick().await;
        while !rate_stop.load(Ordering::Relaxed) {
            ticker.tick().await;
            if let Some(count) = albus::output::flush_inject_rate(std::time::Instant::now()) {
                tracing::info!(event = "inject", rate = count, "{}", format!("{count}/s"));
            }
        }
    });

    let mut engine = Engine::new(cfg)?;
    let result = engine.run().await;
    stop_rate.store(true, Ordering::Relaxed);
    rate_task.abort();
    result
}

fn bool_word(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

fn summary_rows(cfg: &Config, platform: &str, engine: &str) -> Vec<(String, String)> {
    let upstream = if cfg.doh_upstream.is_empty() {
        "built-in"
    } else {
        &cfg.doh_upstream
    };
    let dpi = engine.rsplit(' ').next().unwrap_or(engine).to_lowercase();
    let ports = cfg
        .ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    vec![
        ("platform".into(), platform.into()),
        ("engine".into(), engine.into()),
        (
            "dns".into(),
            format!(
                "127.0.0.1:53 → {upstream} · dnssec {}",
                bool_word(cfg.dnssec)
            ),
        ),
        ("dpi".into(), format!("{dpi} · ports {ports}")),
        (
            "guard".into(),
            format!(
                "kill-switch {} · quic {} · stun {}",
                bool_word(cfg.kill_switch),
                bool_word(cfg.block_quic),
                bool_word(cfg.block_stun)
            ),
        ),
        (
            "crypto".into(),
            format!(
                "pq {} · ech {}",
                cfg.pq_policy.as_str(),
                cfg.ech_policy.as_str()
            ),
        ),
    ]
}

fn print_run_summary(cfg: &Config, platform: &str, engine: &str) {
    for (label, value) in summary_rows(cfg, platform, engine) {
        albus::output::kv(&label, &value);
    }
    albus::output::info("Ctrl+C stop · --verbose raw logs");
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn write_config(path: &std::path::Path, cfg: &Config) {
        std::fs::write(path, serde_json::to_string(cfg).unwrap()).unwrap();
    }

    fn run_args_with(path: &std::path::Path, extra: &[&str]) -> RunArgs {
        let path_str = path.to_str().expect("temp path must be UTF-8");
        let mut tokens = vec!["albus", "run", "--config", path_str];
        tokens.extend_from_slice(extra);
        match Cli::parse_from(tokens).command {
            Some(Commands::Run(args)) => args,
            other => panic!("expected run subcommand, got {:?}", other),
        }
    }

    #[test]
    fn summary_rows_show_every_needed_field() {
        let cfg = Config {
            ports: vec![443],
            doh_upstream: "quad9".into(),
            dnssec: true,
            kill_switch: true,
            block_quic: true,
            block_stun: true,
            pq_policy: albus::app::config::CryptoPolicy::Require,
            ech_policy: albus::app::config::CryptoPolicy::Prefer,
            ..Default::default()
        };
        assert_eq!(
            summary_rows(&cfg, "linux/x86_64", "eBPF sock_ops"),
            vec![
                ("platform".into(), "linux/x86_64".into()),
                ("engine".into(), "eBPF sock_ops".into()),
                ("dns".into(), "127.0.0.1:53 → quad9 · dnssec on".into()),
                ("dpi".into(), "sock_ops · ports 443".into()),
                ("guard".into(), "kill-switch on · quic on · stun on".into()),
                ("crypto".into(), "pq require · ech prefer".into()),
            ]
        );
    }

    #[test]
    fn explicit_run_flags_reach_the_engine_config() {
        let dir = std::env::temp_dir().join(format!("albus_main_flags_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let base = Config {
            mss: 350,
            network_lockdown: false,
            ..Default::default()
        };
        write_config(&path, &base);

        let args = run_args_with(&path, &["--mss", "500", "--network-lockdown", "true"]);
        let cfg = prepare_config(&args).unwrap();
        assert_eq!(cfg.mss, 500);
        assert!(cfg.network_lockdown);
        assert!(
            cfg.doh_enabled,
            "unsupplied flags must keep the file's value"
        );

        // The on-disk config is never mutated by a per-run override.
        let on_disk = Config::load_from_file(&path).unwrap();
        assert_eq!(on_disk.mss, 350);
        assert!(!on_disk.network_lockdown);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_run_flags_preserve_file_config() {
        let dir = std::env::temp_dir().join(format!("albus_main_no_flags_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let base = Config {
            mss: 420,
            network_lockdown: true,
            ..Default::default()
        };
        write_config(&path, &base);

        let args = run_args_with(&path, &[]);
        let cfg = prepare_config(&args).unwrap();
        assert_eq!(
            serde_json::to_string(&cfg).unwrap(),
            serde_json::to_string(&base).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
