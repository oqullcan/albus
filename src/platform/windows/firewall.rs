//! Windows packet-filter policy for the WinDivert backend.
//!
//! QUIC/STUN/kill-switch stay as WinDivert packet-loop flags. Network lockdown is
//! different: it is the last-resort fail-closed policy that must survive the
//! packet engine being unavailable, so it is enforced by an OS (Windows
//! Firewall) rule whose installation is verified before we report success.

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, info};

pub type FwResult = Result<(), FirewallError>;
/// Number of policy switches actually cleared by a teardown step.
pub type FwCount = Result<usize, FirewallError>;

#[derive(Debug)]
pub struct FirewallError(pub String);

impl std::fmt::Display for FirewallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for FirewallError {}

static QUIC: AtomicBool = AtomicBool::new(false);
static STUN: AtomicBool = AtomicBool::new(false);
static KILL: AtomicBool = AtomicBool::new(false);
static LOCKDOWN: AtomicBool = AtomicBool::new(false);

/// Stable display name of the OS-enforced lockdown rule. Fixed so installation
/// is idempotent and teardown can remove residue from a previous run.
pub const LOCKDOWN_RULE_NAME: &str = "albus-network-lockdown";

/// True when the WinDivert engine must drop UDP/443.
pub fn quic_blocked() -> bool {
    QUIC.load(Ordering::Acquire)
}
/// True when the WinDivert engine must drop WebRTC STUN datagrams.
pub fn stun_blocked() -> bool {
    STUN.load(Ordering::Acquire)
}
/// True when non-loopback plaintext DNS must be dropped.
pub fn kill_switch_active() -> bool {
    KILL.load(Ordering::Acquire)
}
/// True when outbound TCP 80/443 must be blocked (packet loop and OS rule).
pub fn network_lockdown_active() -> bool {
    LOCKDOWN.load(Ordering::Acquire)
}

/// Drops all *flags* and returns the number cleared.
///
/// OS-enforced rules are removed by `disable_network_lockdown()` (called by the
/// engine's cleanup path); this flag-only sweep is the interactive last resort.
pub fn clear_all() -> usize {
    let mut n = 0;
    for flag in [&QUIC, &STUN, &KILL, &LOCKDOWN] {
        if flag.swap(false, Ordering::AcqRel) {
            n += 1;
        }
    }
    n
}

/// Blocks QUIC to force browsers onto TCP fallback.
pub fn block_quic() -> FwResult {
    QUIC.store(true, Ordering::Release);
    info!("QUIC (UDP 443) drop policy installed — forcing browsers to TCP");
    Ok(())
}

pub fn unblock_quic() -> FwCount {
    Ok(if QUIC.swap(false, Ordering::AcqRel) {
        debug!("QUIC drop policy removed");
        1
    } else {
        0
    })
}

/// Blocks WebRTC STUN to prevent browser IP leaks.
pub fn block_stun() -> FwResult {
    STUN.store(true, Ordering::Release);
    info!(
        event = "guard",
        "WebRTC STUN (UDP 3478, 5349) drop policy installed"
    );
    Ok(())
}

pub fn unblock_stun() -> FwCount {
    Ok(if STUN.swap(false, Ordering::AcqRel) {
        debug!("STUN drop policy removed");
        1
    } else {
        0
    })
}

/// Enables the fail-closed plaintext DNS kill switch.
pub fn enable_kill_switch() -> FwResult {
    KILL.store(true, Ordering::Release);
    info!(
        event = "guard",
        "DNS Kill-Switch ACTIVE — non-loopback plaintext DNS will be dropped"
    );
    Ok(())
}

pub fn disable_kill_switch() -> FwCount {
    Ok(if KILL.swap(false, Ordering::AcqRel) {
        debug!("DNS kill-switch deactivated");
        1
    } else {
        0
    })
}

// ---------------------------------------------------------------------------
// OS-enforced network lockdown (survives a dead WinDivert packet loop)
// ---------------------------------------------------------------------------

/// Seam so tests can drive the rule lifecycle without touching the host firewall.
pub trait FirewallExecutor {
    /// Returns stdout on success, or a human-readable reason on failure.
    fn run(&self, script: &str) -> Result<String, String>;
}

/// Production executor: a clean-environment PowerShell invocation, mirroring
/// the Windows DNS helper's environment handling.
pub struct PowerShellFirewall;

impl FirewallExecutor for PowerShellFirewall {
    fn run(&self, script: &str) -> Result<String, String> {
        // Non-interactive -Command does not auto-load NetSecurity on Windows;
        // without this the cmdlet exits 1 with no stdout or stderr.
        let script = format!("Import-Module NetSecurity\n{script}\nexit 0");
        let ps = crate::platform::windows::dns::powershell_path()
            .map_err(|e| format!("cannot resolve pinned PowerShell: {e}"))?;
        let mut cmd = Command::new(&ps);
        cmd.env_clear();
        for var in ["SystemRoot", "TEMP", "TMP", "USERPROFILE", "ComSpec"] {
            if let Some(v) = std::env::var_os(var) {
                cmd.env(var, v);
            }
        }
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ]);
        let out = cmd
            .output()
            .map_err(|e| format!("could not run PowerShell: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "PowerShell firewall command failed (exit {:?}): stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// Self-verifying install script: a successful `run` means the OS rule exists,
/// is enabled and is set to Block. Any failure raises a terminating error.
pub fn lockdown_install_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $name = '{name}'\n\
         Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue\n\
         New-NetFirewallRule -DisplayName $name -Direction Outbound -Action Block \
           -Protocol TCP -LocalPort 80,443 -Profile Any -Enabled True -ErrorAction Stop | Out-Null\n\
         $rule = Get-NetFirewallRule -DisplayName $name -ErrorAction Stop\n\
         if (@($rule).Count -ne 1 -or $rule.Enabled -ne 'True' -or $rule.Action -ne 'Block') {{\n\
           throw 'albus lockdown rule verification failed'\n\
         }}\n",
        name = LOCKDOWN_RULE_NAME
    )
}

/// Idempotent teardown script for the same named rule.
pub fn lockdown_remove_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         Remove-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue\n",
        name = LOCKDOWN_RULE_NAME
    )
}

/// Installs the OS rule first and only then publishes the flag: callers can
/// trust `network_lockdown_active()` as evidence that a real block exists.
fn install_lockdown_with<E: FirewallExecutor + ?Sized>(exec: &E, flag: &AtomicBool) -> FwResult {
    if let Err(e) = exec.run(&lockdown_install_script()) {
        // A partially created rule must not be left behind on a failed install.
        let _ = exec.run(&lockdown_remove_script());
        return Err(FirewallError(format!(
            "OS-enforced network lockdown could not be installed ({}): refusing to run \
             without a working fail-closed block",
            e
        )));
    }
    flag.store(true, Ordering::Release);
    info!(
        rule = LOCKDOWN_RULE_NAME,
        "OS-enforced network lockdown ACTIVE — outbound TCP 80/443 blocked by Windows Firewall"
    );
    Ok(())
}

/// Removes the OS rule; only clears the flag when removal is confirmed.
fn remove_lockdown_with<E: FirewallExecutor + ?Sized>(exec: &E, flag: &AtomicBool) -> FwCount {
    if let Err(e) = exec.run(&lockdown_remove_script()) {
        return Err(FirewallError(format!(
            "could not remove the OS-enforced network lockdown rule ({}): a residual \
             block may remain",
            e
        )));
    }
    Ok(if flag.swap(false, Ordering::AcqRel) {
        debug!("OS-enforced network lockdown deactivated");
        1
    } else {
        0
    })
}

/// Enables the last-resort fail-closed lockdown with an OS-enforced block.
pub fn enable_network_lockdown() -> FwResult {
    install_lockdown_with(&PowerShellFirewall, &LOCKDOWN)
}

/// Removes the OS-enforced lockdown block.
pub fn disable_network_lockdown() -> FwCount {
    remove_lockdown_with(&PowerShellFirewall, &LOCKDOWN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Scripted executor; records every script and can fail rule installation.
    struct MockFirewall {
        fail_install: bool,
        fail_remove: bool,
        scripts: RefCell<Vec<String>>,
    }

    impl MockFirewall {
        fn new() -> Self {
            Self {
                fail_install: false,
                fail_remove: false,
                scripts: RefCell::new(Vec::new()),
            }
        }
    }

    impl FirewallExecutor for MockFirewall {
        fn run(&self, script: &str) -> Result<String, String> {
            self.scripts.borrow_mut().push(script.to_string());
            if self.fail_install && script.contains("New-NetFirewallRule") {
                return Err("synthetic install failure".into());
            }
            if self.fail_remove && script.contains("Remove-NetFirewallRule") {
                return Err("synthetic remove failure".into());
            }
            Ok(String::new())
        }
    }

    #[test]
    fn powershell_executor_propagates_terminating_errors() {
        let result = PowerShellFirewall
            .run("Get-NetFirewallRule -DisplayName '__albus_nonexistent__' -ErrorAction Stop");
        assert!(
            result.is_err(),
            "a terminating cmdlet error must not be swallowed by exit 0: {result:?}"
        );
    }

    #[test]
    fn powershell_executor_loads_netsecurity_module() {
        // A harmless read proves the module is available under -Command;
        // without an explicit import this exits 1 with empty output.
        let result = PowerShellFirewall.run(
            "Get-NetFirewallRule -DisplayName '__albus_nonexistent__' -ErrorAction SilentlyContinue",
        );
        assert!(result.is_ok(), "NetSecurity cmdlets must work: {result:?}");
    }

    #[test]
    fn policies_install_and_clear() {
        clear_all();
        assert!(!quic_blocked());
        block_quic().unwrap();
        block_stun().unwrap();
        enable_kill_switch().unwrap();
        // Use the injected executor: the real one would touch the host firewall.
        install_lockdown_with(&MockFirewall::new(), &LOCKDOWN).unwrap();
        assert!(quic_blocked() && stun_blocked());
        assert!(kill_switch_active() && network_lockdown_active());
        assert_eq!(unblock_quic().unwrap(), 1);
        assert_eq!(unblock_quic().unwrap(), 0, "a second removal counts zero");
        assert_eq!(clear_all(), 3);
        assert_eq!(clear_all(), 0, "clearing twice is idempotent");
    }

    #[test]
    fn lockdown_install_script_targets_web_ports_and_verifies() {
        let script = lockdown_install_script();
        assert!(
            script.contains("-LocalPort 80,443"),
            "the OS rule must block both web ports: {}",
            script
        );
        assert!(script.contains("-Direction Outbound"));
        assert!(script.contains("-Action Block"));
        assert!(script.contains("-Protocol TCP"));
        assert!(
            script.contains("Get-NetFirewallRule"),
            "installation must be verified before it is reported as active"
        );
        assert!(script.contains(LOCKDOWN_RULE_NAME));
    }

    #[test]
    fn lockdown_install_failure_keeps_flag_clear_and_removes_partial_rule() {
        let flag = AtomicBool::new(false);
        let mut mock = MockFirewall::new();
        mock.fail_install = true;

        let err = install_lockdown_with(&mock, &flag).expect_err("install must fail");
        assert!(
            !flag.load(Ordering::Acquire),
            "a failed install must never advertise lockdown as active"
        );
        assert!(
            err.to_string().contains("refusing to run"),
            "failure must be expressed as a refusal to run: {}",
            err
        );
        let scripts = mock.scripts.borrow();
        assert!(
            scripts.iter().any(|s| s.contains("New-NetFirewallRule")),
            "install must be attempted"
        );
        assert!(
            scripts.iter().any(|s| s.contains("Remove-NetFirewallRule")),
            "a partial rule must be rolled back on failure"
        );
    }

    #[test]
    fn lockdown_install_success_publishes_flag_only_after_verification() {
        let flag = AtomicBool::new(false);
        let mock = MockFirewall::new();

        install_lockdown_with(&mock, &flag).expect("install succeeds");
        assert!(
            flag.load(Ordering::Acquire),
            "a verified OS rule must publish the flag"
        );
        assert_eq!(
            mock.scripts.borrow().len(),
            1,
            "only the install script runs"
        );
    }

    #[test]
    fn lockdown_remove_clears_flag_only_after_os_rule_removed() {
        let flag = AtomicBool::new(true);
        let mut mock = MockFirewall::new();
        mock.fail_remove = true;
        assert!(
            remove_lockdown_with(&mock, &flag).is_err(),
            "a failed removal must surface"
        );
        assert!(
            flag.load(Ordering::Acquire),
            "flag must stay set while the OS rule may still be installed"
        );

        let ok = MockFirewall::new();
        assert_eq!(remove_lockdown_with(&ok, &flag).unwrap(), 1);
        assert!(
            !flag.load(Ordering::Acquire),
            "a confirmed removal clears the flag"
        );
    }
}
