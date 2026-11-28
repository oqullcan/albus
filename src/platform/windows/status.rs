//! Windows status output, read directly from the SCM.

use crate::app::service::{query_state, ServiceState};
use crate::core::ebpf::has_service_privileges;
use std::process::Command;

/// Absolute path of the SCM CLI. Never resolve `sc.exe` by name: an elevated
/// process must not search a caller-controlled CWD or PATH.
const SC_EXE: &str = r"C:\Windows\System32\sc.exe";

/// PATH pinned to the OS installation, mirroring the other privileged helpers'
/// `env_clear()` plus fixed-PATH pattern.
const PINNED_PATH: &str = r"C:\Windows\System32;C:\Windows";

/// Builds an `sc.exe` invocation with a scrubbed environment and pinned PATH.
fn sc_command() -> Command {
    let mut cmd = Command::new(SC_EXE);
    cmd.env_clear();
    cmd.env("PATH", PINNED_PATH);
    cmd
}

pub fn handle_status_command(json: bool) {
    if json {
        show_status_json();
    } else {
        show_status();
    }
}

pub(crate) fn status_probe() -> bool {
    if matches!(query_state(), Ok(ServiceState::Running)) {
        return true;
    }
    // Foreground `run` has no SCM service but still holds a WinDivert handle.
    sc_command()
        .args(["query", "windivert"])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("RUNNING"))
        .unwrap_or(false)
}

pub fn show_status() {
    use crate::output::{info, kv, kv_status, rule};
    rule("albus status");
    kv("platform", &format!("windows/{}", std::env::consts::ARCH));
    kv("engine", "WinDivert");
    let active = status_probe();
    kv(
        "service",
        &format!("{:?}", query_state().unwrap_or(ServiceState::Unknown(0))),
    );
    kv_status("active", if active { "yes" } else { "no" }, active);
    if !has_service_privileges() {
        info("run elevated for accurate driver detection");
    }
}

pub fn show_status_json() {
    let active = status_probe();
    let cfg = crate::app::config::Config::load_or_default();
    let payload = if active {
        serde_json::json!({
            "text": "󰞌",
            "alt": "active",
            "class": "active",
            "active": true,
            "doh_upstream": cfg.doh_upstream,
        })
    } else {
        serde_json::json!({
            "text": "󰞏",
            "alt": "inactive",
            "class": "inactive",
            "active": false,
            "doh_upstream": cfg.doh_upstream,
        })
    };
    println!("{}", payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_query_uses_pinned_path_and_clean_environment() {
        let cmd = sc_command();
        assert_eq!(cmd.get_program().to_str().unwrap(), SC_EXE);

        let envs: Vec<_> = cmd.get_envs().collect();
        assert_eq!(envs.len(), 1, "only the pinned PATH may be set: {:?}", envs);
        let (key, value) = envs[0];
        assert_eq!(key.to_str().unwrap(), "PATH");
        assert_eq!(
            value.expect("PATH must have a value").to_str().unwrap(),
            PINNED_PATH
        );
    }
}
