//! kernel feature inspection, cgroup v2 verification, and status bar telemetry emission.

use crate::core::ebpf::features::{
    has_service_privileges, have_sock_ops, is_cgroup_v2, is_root, service_uid,
};
use std::env;
use std::process::Command;

pub fn handle_status_command(json: bool) {
    if json {
        show_status_json();
    } else {
        show_status();
    }
}

pub fn show_status() {
    use crate::output::{info, kv, kv_status, rule};
    rule("albus status");
    kv("platform", &format!("linux/{}", env::consts::ARCH));
    kv("engine", "eBPF sock_ops");

    if !has_service_privileges() {
        info("run with sudo for accurate capability detection");
        return;
    }

    kv_status("root", format_bool(is_root()), is_root());
    let cgroup = is_cgroup_v2("/sys/fs/cgroup");
    kv_status("cgroup_v2", format_bool(cgroup), cgroup);
    let sockops = have_sock_ops();
    kv_status("sock_ops", format_bool(sockops), sockops);
    kv_status("setsockopt", format_bool(sockops), sockops);
}

fn verified_albus_process() -> bool {
    use std::os::unix::fs::MetadataExt;

    let self_exe = std::env::current_exe().ok();
    let my_pid = std::process::id();

    let out = std::process::Command::new("/usr/bin/pgrep")
        .args(["-x", "albus"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output();
    let out = match out {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    let s = String::from_utf8_lossy(&out.stdout);
    for line in s.lines() {
        let pid: u32 = match line.trim().parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid_is_verified_albus(pid, &self_exe, my_pid) {
            return true;
        }
    }
    false
}

fn pid_is_verified_albus(pid: u32, self_exe: &Option<std::path::PathBuf>, my_pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;

    if pid == my_pid || pid == 0 {
        return false;
    }
    let system_bin = std::path::PathBuf::from("/usr/local/bin/albus");
    let exe_ok = match std::fs::read_link(format!("/proc/{}/exe", pid)) {
        Ok(exe) => Some(&exe) == self_exe.as_ref() || exe == system_bin,
        Err(_) => false,
    };
    if !exe_ok {
        return false;
    }
    std::fs::metadata(format!("/proc/{}", pid))
        .map(|m| m.uid() == 0 || Some(m.uid()) == service_uid())
        .unwrap_or(false)
}

pub fn show_status_json() {
    let is_service_active = crate::app::service::systemctl()
        .args(["is-active", "--quiet", "albus.service"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let is_process_running = verified_albus_process();

    let is_active = is_service_active || is_process_running;
    let cfg = crate::app::config::Config::load_or_default();

    // serde_json escaping prevents doh_upstream JSON injection
    let payload = if is_active {
        serde_json::json!({
            "text": "󰞌",
            "alt": "active",
            "tooltip": "albus DPI Bypass: ACTIVE\nEngine: eBPF sock_ops\nDNS: 127.0.0.1 (Encrypted DoH)",
            "class": "active",
            "active": true,
            "doh_upstream": cfg.doh_upstream,
        })
    } else {
        serde_json::json!({
            "text": "󰞏",
            "alt": "inactive",
            "tooltip": "albus DPI Bypass: INACTIVE\nRun 'sudo albus run' or 'sudo albus service start'",
            "class": "inactive",
            "active": false,
            "doh_upstream": cfg.doh_upstream,
        })
    };
    println!("{}", payload);
}

fn format_bool(ok: bool) -> &'static str {
    if ok {
        "supported"
    } else {
        "NOT supported"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pid_spoof_rejected() {
        let self_exe = std::env::current_exe().ok();
        let my_pid = std::process::id();
        // self is always excluded
        assert!(!pid_is_verified_albus(my_pid, &self_exe, my_pid));
        // init/systemd (pid 1) is never the albus test binary
        if self_exe
            .as_ref()
            .map(|p| p.to_string_lossy().contains("albus-"))
            .unwrap_or(false)
        {
            assert!(!pid_is_verified_albus(1, &self_exe, my_pid));
        }
        // live spoof: process named albus backed by /usr/bin/sleep
        let mut child = std::process::Command::new("/usr/bin/bash")
            .args(["-c", "exec -a albus sleep 30"])
            .spawn()
            .expect("spawn spoof");
        let spoof_pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            !pid_is_verified_albus(spoof_pid, &self_exe, my_pid),
            "exec -a spoof must not verify"
        );
        let _ = child.kill();
        let _ = child.wait();
    }
}
