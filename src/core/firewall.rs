//! iptables and ip6tables packet filtering rules for quic fallback, webrtc stun drop, and dns leak kill-switch.

use std::path::Path;
use std::process::Command;
use tracing::{debug, info};

const IPTABLES_CANDIDATES: &[&str] = &["/usr/sbin/iptables", "/sbin/iptables"];
const IP6TABLES_CANDIDATES: &[&str] = &["/usr/sbin/ip6tables", "/sbin/ip6tables"];
const MAX_RULE_DELETE_ITER: usize = 32;

/// True when `path` is safe to exec with the daemon's elevated capabilities.
#[cfg(all(unix, test))]
fn helper_is_trusted_with(path: &Path, trusted_uids: &[libc::uid_t]) -> bool {
    helper_trusted_real_path(path, trusted_uids).is_some()
}

/// Resolves the helper and returns it only when its identity checks out.
fn helper_trusted_real_path(
    path: &Path,
    trusted_uids: &[libc::uid_t],
) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;

    // Resolve before validating so the check sees the real target.
    let real = match std::fs::canonicalize(path) {
        Ok(r) => r,
        Err(_) => return None,
    };

    let meta = match std::fs::metadata(&real) {
        Ok(m) => m,
        Err(_) => return None,
    };
    if !meta.is_file() {
        return None;
    }
    if !trusted_uids.contains(&meta.uid()) {
        return None;
    }
    // Group/world write access would let another principal swap the helper.
    if meta.mode() & 0o022 != 0 {
        return None;
    }

    // A writable ancestor could swap the target between check and exec.
    let mut dir = real.parent();
    while let Some(d) = dir {
        match std::fs::metadata(d) {
            Ok(dm) => {
                if dm.mode() & 0o022 != 0 {
                    return None;
                }
            }
            // An ancestor we cannot stat is an ancestor we cannot vouch for.
            Err(_) => return None,
        }
        dir = d.parent();
    }
    Some(real)
}

/// UIDs allowed to own a privileged helper: root and the albus service account.
#[cfg(unix)]
fn trusted_helper_uids() -> Vec<libc::uid_t> {
    let mut uids = vec![0u32];
    if let Some(su) = crate::core::ebpf::features::service_uid() {
        uids.push(su);
    }
    uids
}

#[cfg(all(unix, test))]
fn helper_is_trusted(path: &Path) -> bool {
    helper_is_trusted_with(path, &trusted_helper_uids())
}

#[cfg(all(not(unix), test))]
fn helper_is_trusted(_path: &Path) -> bool {
    true
}

/// First candidate whose identity checks out.
fn resolve_binary_with<'a>(
    candidates: &'a [&str],
    trusted_uids: &[libc::uid_t],
) -> Result<&'a str, FirewallError> {
    for c in candidates {
        if helper_trusted_real_path(Path::new(c), trusted_uids).is_some() {
            // Deliberately the CANDIDATE, not the canonical path.
            return Ok(c);
        }
    }
    Err(FirewallError(format!(
        "no trusted iptables/ip6tables helper found among {:?}: each candidate must be a \
         root- or albus-owned regular file reached through no group/world-writable \
         directory",
        candidates
    )))
}

#[cfg(unix)]
fn resolve_binary<'a>(candidates: &'a [&str]) -> Result<&'a str, FirewallError> {
    resolve_binary_with(candidates, &trusted_helper_uids())
}

#[cfg(not(unix))]
fn resolve_binary<'a>(candidates: &'a [&str]) -> Result<&'a str, FirewallError> {
    candidates
        .first()
        .copied()
        .ok_or_else(|| FirewallError("no iptables candidates configured".into()))
}

fn iptables_base() -> Result<Command, FirewallError> {
    let bin = resolve_binary(IPTABLES_CANDIDATES)?;
    let mut c = Command::new(bin);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    Ok(c)
}

fn ip6tables_base() -> Result<Command, FirewallError> {
    let bin = resolve_binary(IP6TABLES_CANDIDATES)?;
    let mut c = Command::new(bin);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    Ok(c)
}

pub type FwResult = Result<(), FirewallError>;

/// Rules removed, or the reason the removal state is unknown.
pub type FwCount = Result<usize, FirewallError>;

#[derive(Debug)]
pub struct FirewallError(pub String);

impl std::fmt::Display for FirewallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for FirewallError {}

/// Outcome of one iptables invocation: exit code, or a spawn failure.
pub type ExecResult = Result<i32, std::io::Error>;

/// Invocation seam: production runs iptables, tests inject a synthetic executor.
pub trait Executor {
    fn run(&self, v6: bool, args: &[&str]) -> ExecResult;
}

pub struct RealIptables;

impl Executor for RealIptables {
    fn run(&self, v6: bool, args: &[&str]) -> ExecResult {
        // Report helper selection failures as spawn errors, not rule states.
        let base = if v6 {
            ip6tables_base()
        } else {
            iptables_base()
        };
        let mut cmd = match base {
            Ok(c) => c,
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    e.to_string(),
                ))
            }
        };
        match cmd.args(args).output() {
            Ok(o) => Ok(o.status.code().unwrap_or(-1)),
            Err(e) => Err(e),
        }
    }
}

/// Idempotently install a rule and verify it is present afterward.
pub fn ensure_rule(v6: bool, args: &[&str], comment: &str) -> FwResult {
    ensure_rule_with(&RealIptables, v6, args, comment)
}

pub fn ensure_rule_with<E: Executor + ?Sized>(
    exec: &E,
    v6: bool,
    args: &[&str],
    comment: &str,
) -> FwResult {
    let mut spec: Vec<&str> = Vec::with_capacity(args.len() + 4);
    spec.extend_from_slice(args);
    spec.extend_from_slice(&["-m", "comment", "--comment", comment]);

    let mut check_args: Vec<&str> = vec!["-C", "OUTPUT"];
    check_args.extend_from_slice(&spec);

    match exec.run(v6, &check_args) {
        Ok(0) => return Ok(()),
        Ok(1) => {}
        Ok(code) => {
            return Err(FirewallError(format!(
                "iptables -C OUTPUT {:?} exited {} (not 0, not 1): the rule state \
                 could not be determined, so it is not being installed",
                args, code
            )));
        }
        Err(e) => {
            return Err(FirewallError(format!(
                "iptables -C OUTPUT {:?} could not run: {}; refusing to assume \
                 the rule is absent and insert over an unknown filter state",
                args, e
            )));
        }
    }

    let mut insert_args: Vec<&str> = vec!["-I", "OUTPUT"];
    insert_args.extend_from_slice(&spec);
    match exec.run(v6, &insert_args) {
        Ok(0) => {}
        Ok(code) => {
            return Err(FirewallError(format!(
                "iptables -I OUTPUT {:?} exited {}: the rule was NOT installed",
                args, code
            )));
        }
        Err(e) => {
            return Err(FirewallError(format!(
                "iptables -I OUTPUT {:?} could not run: {}: the rule was NOT installed",
                args, e
            )));
        }
    }

    // Re-check after insert: the insert's own exit status is not proof it exists.
    match exec.run(v6, &check_args) {
        Ok(0) => Ok(()),
        Ok(code) => Err(FirewallError(format!(
            "iptables -C OUTPUT {:?} exited {} immediately after a successful \
             insert: the rule is not present",
            args, code
        ))),
        Err(e) => Err(FirewallError(format!(
            "iptables -C OUTPUT {:?} could not run for verification: {}",
            args, e
        ))),
    }
}

/// Bounded delete: avoids infinite loop if binary is shimmed.
fn delete_rule_bounded_with<E: Executor + ?Sized>(exec: &E, v6: bool, args: &[&str]) -> FwCount {
    let mut removed = 0;
    for comment in [
        "albus-quic",
        "albus-stun",
        "albus-kill",
        "albus-lockdown",
        "albus",
    ] {
        for _ in 0..MAX_RULE_DELETE_ITER {
            let mut del_args: Vec<&str> = vec!["-D", "OUTPUT"];
            del_args.extend_from_slice(args);
            del_args.extend_from_slice(&["-m", "comment", "--comment", comment]);
            match exec.run(v6, &del_args) {
                Ok(0) => {
                    removed += 1;
                    continue;
                }
                Ok(1) => break,
                Ok(code) => {
                    return Err(FirewallError(format!(
                        "iptables -D OUTPUT {:?} exited {}: rule removal state is \
                         unknown, so residual rules may still be installed",
                        args, code
                    )));
                }
                Err(e) => {
                    return Err(FirewallError(format!(
                        "iptables -D OUTPUT {:?} could not run: {}: rule removal state \
                         is unknown, so residual rules may still be installed",
                        args, e
                    )));
                }
            }
        }
    }
    Ok(removed)
}

/// Removes rules, returning the count or why the removal state is unknown.
pub fn delete_rule_bounded(v6: bool, args: &[&str]) -> FwCount {
    delete_rule_bounded_with(&RealIptables, v6, args)
}

/// Blocks QUIC (UDP 443) with REJECT.
pub fn block_quic() -> FwResult {
    ensure_rule(
        false,
        &["-p", "udp", "--dport", "443", "-j", "REJECT"],
        "albus-quic",
    )?;
    ensure_rule(
        true,
        &["-p", "udp", "--dport", "443", "-j", "REJECT"],
        "albus-quic",
    )?;

    info!(
        event = "guard",
        "QUIC (UDP 443) blocked — forcing browsers to TCP for DPI bypass"
    );
    Ok(())
}

/// Removes the QUIC rules and returns the number deleted.
pub fn unblock_quic() -> FwCount {
    let mut n = 0;
    n += delete_rule_bounded(false, &["-p", "udp", "--dport", "443", "-j", "REJECT"])?;
    n += delete_rule_bounded(true, &["-p", "udp", "--dport", "443", "-j", "REJECT"])?;

    debug!("QUIC firewall rules cleaned up");
    Ok(n)
}

/// Blocks outbound WebRTC STUN traffic to prevent client IP leaks.
pub fn block_stun() -> FwResult {
    for port in &["3478", "5349"] {
        ensure_rule(
            false,
            &["-p", "udp", "--dport", port, "-j", "REJECT"],
            "albus-stun",
        )?;
        ensure_rule(
            true,
            &["-p", "udp", "--dport", port, "-j", "REJECT"],
            "albus-stun",
        )?;
    }

    info!(
        event = "guard",
        "WebRTC STUN (UDP 3478, 5349) blocked — preventing browser IP address leaks"
    );
    Ok(())
}

/// Removes the STUN rules and returns the number deleted.
pub fn unblock_stun() -> FwCount {
    let mut n = 0;
    for port in &["3478", "5349"] {
        n += delete_rule_bounded(false, &["-p", "udp", "--dport", port, "-j", "REJECT"])?;
        n += delete_rule_bounded(true, &["-p", "udp", "--dport", port, "-j", "REJECT"])?;
    }

    debug!("STUN firewall rules cleaned up");
    Ok(n)
}

/// Drops non-loopback plaintext DNS with DROP to avoid signaling middleboxes.
pub fn enable_kill_switch() -> FwResult {
    let udp = ["!", "-o", "lo", "-p", "udp", "--dport", "53", "-j", "DROP"];
    let tcp = ["!", "-o", "lo", "-p", "tcp", "--dport", "53", "-j", "DROP"];
    // DoT 853 also blocked to prevent plaintext-adjacent leak
    let dot = ["!", "-o", "lo", "-p", "tcp", "--dport", "853", "-j", "DROP"];
    ensure_rule(false, &udp, "albus-kill")?;
    ensure_rule(false, &tcp, "albus-kill")?;
    ensure_rule(false, &dot, "albus-kill")?;
    ensure_rule(true, &udp, "albus-kill")?;
    ensure_rule(true, &tcp, "albus-kill")?;
    ensure_rule(true, &dot, "albus-kill")?;

    info!(
        event = "guard",
        "DNS Kill-Switch ACTIVE — all non-loopback plaintext DNS queries blocked"
    );
    Ok(())
}

/// Removes the DNS kill-switch rules and returns the number deleted.
pub fn disable_kill_switch() -> FwCount {
    // Cover both DROP and REJECT rules left by prior installs.
    let mut n = 0;
    for target in ["DROP", "REJECT"] {
        let udp = ["!", "-o", "lo", "-p", "udp", "--dport", "53", "-j", target];
        let tcp = ["!", "-o", "lo", "-p", "tcp", "--dport", "53", "-j", target];
        let dot = ["!", "-o", "lo", "-p", "tcp", "--dport", "853", "-j", target];
        n += delete_rule_bounded(false, &udp)?;
        n += delete_rule_bounded(false, &tcp)?;
        n += delete_rule_bounded(false, &dot)?;
        n += delete_rule_bounded(true, &udp)?;
        n += delete_rule_bounded(true, &tcp)?;
        n += delete_rule_bounded(true, &dot)?;
    }

    debug!("DNS Kill-Switch deactivated");
    Ok(n)
}

/// Fail-closed block of non-loopback HTTP/HTTPS when eBPF fails.
pub fn enable_network_lockdown() -> FwResult {
    for port in &["80", "443"] {
        let rule = ["!", "-o", "lo", "-p", "tcp", "--dport", port, "-j", "DROP"];
        ensure_rule(false, &rule, "albus-lockdown")?;
        ensure_rule(true, &rule, "albus-lockdown")?;
    }

    info!("Network Lockdown ACTIVE (fail-closed) — outbound HTTP/HTTPS (ports 80, 443) blocked");
    Ok(())
}

/// Removes the network lockdown rules and returns the number deleted.
pub fn disable_network_lockdown() -> FwCount {
    let mut n = 0;
    for port in &["80", "443"] {
        for target in ["DROP", "REJECT"] {
            let rule = ["!", "-o", "lo", "-p", "tcp", "--dport", port, "-j", target];
            n += delete_rule_bounded(false, &rule)?;
            n += delete_rule_bounded(true, &rule)?;
        }
    }

    debug!("Network Lockdown deactivated — outbound HTTP/HTTPS restored");
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captures every iptables invocation for call-sequence assertions.
    struct Recorder {
        /// exit code per (args[0] op, occurrence index)
        script: Vec<(String, ExecResult)>,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl Recorder {
        fn new(script: &[(&str, ExecResult)]) -> Self {
            Self {
                script: script
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone_shallow()))
                    .collect(),
                calls: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    // Error is not Clone, so the shim carries only kind and message.
    trait ShallowClone {
        fn clone_shallow(&self) -> ExecResult;
    }
    impl ShallowClone for ExecResult {
        fn clone_shallow(&self) -> ExecResult {
            match self {
                Ok(c) => Ok(*c),
                Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
            }
        }
    }

    impl Executor for &Recorder {
        fn run(&self, _v6: bool, args: &[&str]) -> ExecResult {
            let op = args[0].to_string();
            self.calls
                .borrow_mut()
                .push(format!("{} {}", op, args[1..].join(" ")));
            let mut idx = 0;
            for (k, _) in &self.script {
                if *k == op {
                    if idx == 0 {
                        return self
                            .script
                            .iter()
                            .find(|(kk, _)| kk == &op)
                            .unwrap()
                            .1
                            .clone_shallow();
                    }
                    idx += 1;
                }
            }
            Ok(0)
        }
    }

    fn io_err(kind: std::io::ErrorKind) -> ExecResult {
        Err(std::io::Error::new(kind, "synthetic spawn failure"))
    }

    /// A non-zero insert exit must surface as an error.
    #[test]
    fn test_nonzero_exit_on_insert_is_an_error() {
        let rec = Recorder::new(&[("-C", Ok(1)), ("-I", Ok(4))]);
        let r = ensure_rule_with(
            &&rec,
            false,
            &["-p", "udp", "--dport", "443", "-j", "REJECT"],
            "albus-quic",
        );
        assert!(
            r.is_err(),
            "a non-zero insert exit must not be reported as a working rule"
        );
        let calls = rec.calls.borrow();
        assert!(
            calls.iter().any(|c| c.starts_with("-C")),
            "probe must have run"
        );
        assert!(
            calls.iter().any(|c| c.starts_with("-I")),
            "insert must have been attempted"
        );
        assert_eq!(
            calls.len(),
            2,
            "a failed insert must not be followed by a verification probe: {:?}",
            calls
        );
    }

    /// A failing probe leaves filter state unknown, so no insert is attempted.
    #[test]
    fn test_indeterminate_check_does_not_insert() {
        for code in [2, 3, 4] {
            let rec = Recorder::new(&[("-C", Ok(code))]);
            let r = ensure_rule_with(
                &&rec,
                false,
                &["-p", "udp", "--dport", "443", "-j", "REJECT"],
                "albus-quic",
            );
            assert!(r.is_err(), "check exit {} must be an error", code);
            assert!(
                !rec.calls.borrow().iter().any(|c| c.starts_with("-I")),
                "check exit {} must not lead to an insert",
                code
            );
        }
    }

    /// A check that exits 0 short-circuits: the rule is present, so no insert.
    #[test]
    fn test_check_exit_zero_short_circuits_without_insert() {
        let rec = Recorder::new(&[("-C", Ok(0))]);
        let r = ensure_rule_with(
            &&rec,
            true,
            &["-p", "udp", "--dport", "53", "-j", "DROP"],
            "albus-kill",
        );
        assert!(r.is_ok());
        let calls = rec.calls.borrow();
        assert_eq!(calls.len(), 1, "expected a single probe, got {:?}", calls);
        assert!(calls[0].starts_with("-C"));
    }

    /// A spawn failure must not be treated as "rule absent".
    #[test]
    fn test_spawn_failure_is_distinguishable_from_absent() {
        let rec = Recorder::new(&[("-C", io_err(std::io::ErrorKind::NotFound))]);
        let r = ensure_rule_with(
            &&rec,
            false,
            &["-p", "tcp", "--dport", "80", "-j", "DROP"],
            "albus-lockdown",
        );
        assert!(
            r.is_err(),
            "an unrunnable probe must not be treated as 'rule absent'"
        );
        let calls = rec.calls.borrow();
        assert!(
            !calls.iter().any(|c| c.starts_with("-I")),
            "no insert should be attempted over an unknown filter state: {:?}",
            calls
        );
    }

    /// Only exit 1 means "absent"; 2/3/4 are errors that must abort.
    #[test]
    fn test_only_exit_one_is_read_as_absent() {
        for code in [2, 3, 4] {
            let rec = Recorder::new(&[("-C", Ok(code))]);
            let r = ensure_rule_with(
                &&rec,
                false,
                &["-p", "udp", "--dport", "853", "-j", "DROP"],
                "albus-kill",
            );
            assert!(r.is_err(), "check exit {} must be an error", code);
            assert!(
                !rec.calls.borrow().iter().any(|c| c.starts_with("-I")),
                "check exit {} must not lead to an insert",
                code
            );
        }
        let rec = Recorder::new(&[("-C", Ok(1))]);
        let _ = ensure_rule_with(
            &&rec,
            false,
            &["-p", "udp", "--dport", "853", "-j", "DROP"],
            "albus-kill",
        );
        assert!(
            rec.calls.borrow().iter().any(|c| c.starts_with("-I")),
            "exit 1 means absent and must lead to an insert"
        );
    }

    /// A successful insert is re-verified against the observed filter state.
    #[test]
    fn test_insert_success_is_verified_not_assumed() {
        // -C returns 1 (absent) then 4 (still absent after "insert")
        struct TwoPhase(RefCell<usize>);
        impl Executor for TwoPhase {
            fn run(&self, _v6: bool, args: &[&str]) -> ExecResult {
                if args[0] == "-C" {
                    let mut n = self.0.borrow_mut();
                    *n += 1;
                    Ok(if *n == 1 { 1 } else { 4 })
                } else {
                    Ok(0)
                }
            }
        }
        use std::cell::RefCell;
        let tp = TwoPhase(RefCell::new(0));
        let r = ensure_rule_with(
            &tp,
            false,
            &["-p", "udp", "--dport", "443", "-j", "REJECT"],
            "albus-quic",
        );
        assert!(
            r.is_err(),
            "an unverified insert must not be reported as a working rule"
        );
    }

    /// The success path end to end: absent -> insert -> verified present.
    #[test]
    fn test_absent_then_inserted_then_verified_succeeds() {
        struct Happy(RefCell<usize>);
        impl Executor for Happy {
            fn run(&self, _v6: bool, args: &[&str]) -> ExecResult {
                if args[0] == "-C" {
                    let mut n = self.0.borrow_mut();
                    *n += 1;
                    Ok(if *n == 1 { 1 } else { 0 })
                } else {
                    Ok(0)
                }
            }
        }
        use std::cell::RefCell;
        let h = Happy(RefCell::new(0));
        let r = ensure_rule_with(
            &h,
            true,
            &["-p", "udp", "--dport", "53", "-j", "DROP"],
            "albus-kill",
        );
        assert!(r.is_ok(), "the ordinary absent-then-install path must work");
    }
}

#[cfg(test)]
mod delete_outcome_tests {
    use super::*;

    /// Removes `n` rules, then returns "no such rule" (the steady state).
    struct Deleter {
        remaining: std::cell::Cell<usize>,
    }
    impl Executor for Deleter {
        fn run(&self, _v6: bool, args: &[&str]) -> ExecResult {
            assert_eq!(args[0], "-D");
            let n = self.remaining.get();
            if n == 0 {
                Ok(1)
            } else {
                self.remaining.set(n - 1);
                Ok(0)
            }
        }
    }

    /// Ok(0) is the normal uninstall case and must count as success.
    #[test]
    fn test_nothing_to_remove_is_ok() {
        let d = Deleter {
            remaining: std::cell::Cell::new(0),
        };
        let r = delete_rule_bounded_with(&d, false, &["-p", "udp", "--dport", "53", "-j", "DROP"]);
        assert_eq!(r.expect("absent rules are not a failure"), 0);
    }

    #[test]
    fn test_rules_actually_removed_are_counted() {
        let d = Deleter {
            remaining: std::cell::Cell::new(3),
        };
        let r = delete_rule_bounded_with(&d, false, &["-p", "udp", "--dport", "53", "-j", "DROP"]);
        assert_eq!(r.expect("clean removal"), 3);
    }

    /// A non-1 delete exit means residual rules may remain and is an error.
    #[test]
    fn test_non_one_exit_on_delete_is_an_error() {
        struct Failing;
        impl Executor for Failing {
            fn run(&self, _v6: bool, _args: &[&str]) -> ExecResult {
                Ok(4) // xtables lock held
            }
        }
        let r = delete_rule_bounded_with(
            &Failing,
            false,
            &["-p", "udp", "--dport", "443", "-j", "REJECT"],
        );
        assert!(
            r.is_err(),
            "a locked xtables must not be reported as a clean removal"
        );
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("unknown") || msg.contains("may still"),
            "{}",
            msg
        );
    }

    /// A spawn failure on the delete path is an error.
    #[test]
    fn test_spawn_failure_on_delete_is_an_error() {
        struct Broken;
        impl Executor for Broken {
            fn run(&self, _v6: bool, _args: &[&str]) -> ExecResult {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no iptables",
                ))
            }
        }
        assert!(delete_rule_bounded_with(
            &Broken,
            true,
            &["-p", "tcp", "--dport", "80", "-j", "DROP"]
        )
        .is_err());
    }
}

#[cfg(test)]
mod helper_identity_tests {
    use super::*;
    use std::path::PathBuf;

    /// Unique fixture directory, removed on drop; no exec or host mutation.
    struct Fixture {
        dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            // Not under temp_dir(): /tmp is world-writable and would fail validation.
            let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
            let dir = base.join(format!("albus-helper-{}-{}", tag, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("fixture dir");
            // 0755: a group/world-writable ancestor is itself a rejection case.
            set_mode(&dir, 0o755);
            Self { dir }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[cfg(unix)]
    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
    }

    #[cfg(unix)]
    fn uid_of(p: &Path) -> Option<u32> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(p).ok().map(|m| m.uid())
    }

    /// Trusted owner is injected; rejections are exercised by production logic.
    #[cfg(unix)]
    fn test_uids() -> Vec<libc::uid_t> {
        vec![0, unsafe { libc::getuid() }]
    }

    #[cfg(unix)]
    fn trusted(p: &Path) -> bool {
        helper_is_trusted_with(p, &test_uids())
    }

    /// A trusted-owned regular file at a safe path is accepted.
    #[test]
    fn test_accepts_root_owned_regular_file() {
        let f = Fixture::new("accept");
        let p = f.path("iptables");
        std::fs::write(&p, b"#!/bin/true\n").expect("write");
        set_mode(&p, 0o755);

        let is_root_owned = uid_of(&p) == Some(0);
        let is_service = crate::core::ebpf::features::service_uid()
            .map(|su| su == uid_of(&p).unwrap_or(u32::MAX))
            .unwrap_or(false);

        assert!(
            trusted(&p),
            "a trusted-owned regular file at a non-writable path must be accepted \
             (root_owned={} service_owned={} uid={:?})",
            is_root_owned,
            is_service,
            uid_of(&p)
        );
    }

    /// A directory must never be accepted as a helper.
    #[test]
    fn test_rejects_directory() {
        let f = Fixture::new("dir");
        let p = f.path("iptables");
        std::fs::create_dir_all(&p).expect("dir");
        set_mode(&p, 0o755);
        assert!(
            !helper_is_trusted(&p),
            "a directory must never be selected as a helper"
        );
    }

    /// A path that does not exist, and a dangling symlink, must both fail.
    #[test]
    fn test_rejects_missing_and_dangling_symlink() {
        let f = Fixture::new("missing");
        assert!(!trusted(&f.path("nope")));

        #[cfg(unix)]
        {
            let link = f.path("dangling");
            std::os::unix::fs::symlink(f.path("gone"), &link).expect("symlink");
            assert!(
                !trusted(&link),
                "a dangling symlink must be rejected (metadata() cannot resolve it)"
            );
        }
    }

    /// A symlink to a trusted target is accepted (Arch xtables-nft-multi layout).
    #[test]
    fn test_symlink_to_trusted_target_is_accepted() {
        let f = Fixture::new("symlink-ok");
        let real = f.path("xtables-multi");
        std::fs::write(&real, b"#!/bin/true\n").expect("write");
        set_mode(&real, 0o755);
        let link = f.path("iptables");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).expect("symlink");
            assert!(
                trusted(&link),
                "the shipped /usr/sbin/iptables -> xtables-nft-multi layout must keep working"
            );
        }
    }

    /// A helper reached through a writable directory is rejected.
    #[test]
    fn test_rejects_symlink_into_untrusted_directory() {
        let f = Fixture::new("symlink-bad");
        let world = f.path("world");
        std::fs::create_dir_all(&world).expect("dir");
        std::fs::write(world.join("evil"), b"#!/bin/true\n").expect("write");
        set_mode(&world, 0o777);
        let link = f.path("iptables");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(world.join("evil"), &link).expect("symlink");
            assert!(
                !trusted(&link),
                "a helper reached through a world-writable directory must be rejected"
            );
        }
    }

    /// An absent helper is an explicit error rather than a guessed candidate.
    #[test]
    fn test_resolve_binary_reports_an_untrusted_or_absent_helper() {
        let f = Fixture::new("resolve");
        let good = f.path("good");
        std::fs::write(&good, b"#!/bin/true\n").expect("write");
        set_mode(&good, 0o755);
        let good_s = good.to_string_lossy().to_string();

        let bad = f.path("bad");
        std::fs::write(&bad, b"#!/bin/true\n").expect("write");
        set_mode(&bad, 0o755);
        let _bad_s = bad.to_string_lossy().to_string();
        // Use a writable ancestor; untrusted-owner setup needs root.
        let untrusted_dir = f.path("loose");
        std::fs::create_dir_all(&untrusted_dir).expect("dir");
        let inside = untrusted_dir.join("iptables");
        std::fs::write(&inside, b"#!/bin/true\n").expect("write");
        set_mode(&inside, 0o755);
        set_mode(&untrusted_dir, 0o777);
        let loose_s = inside.to_string_lossy().to_string();

        let uids = test_uids();
        let cands = vec![loose_s.as_str(), good_s.as_str()];
        assert_eq!(
            resolve_binary_with(&cands, &uids).expect("a trusted candidate exists"),
            good_s.as_str(),
            "an untrusted candidate must be skipped in favour of a trusted one"
        );

        let only_bad = vec![loose_s.as_str()];
        let err = resolve_binary_with(&only_bad, &uids).expect_err("must not guess");
        assert!(
            err.to_string().contains("no trusted"),
            "the failure must name the problem: {}",
            err
        );
    }

    /// Helper selection returns the configured candidate path.
    #[test]
    fn test_resolve_binary_returns_the_resolved_path() {
        let f = Fixture::new("resolved-exec");
        let real = f.path("iptables");
        std::fs::write(&real, "#!/bin/sh\n").expect("write helper");
        set_mode(&real, 0o755);
        let link = f.path("iptables-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let uids = test_uids();
        let link_s = link.to_str().expect("utf8");
        let cands = vec![link_s];
        let got = resolve_binary_with(&cands, &uids)
            .expect("a symlink to a trusted regular file is still trusted");

        assert_eq!(
            got, link_s,
            "the CANDIDATE must be returned, not the canonical target: iptables is \
             a symlink to xtables-nft-multi, which dispatches on argv[0], so \
             exec'ing the resolved path makes every rule fail to install"
        );
        assert_ne!(
            got,
            std::fs::canonicalize(&real)
                .expect("canonicalize")
                .to_str()
                .expect("utf8"),
            "exec'ing the canonical target is the exact bug being pinned here"
        );
    }

    /// A world-writable helper must be refused even when its owner is trusted.
    #[test]
    fn test_world_writable_helper_is_refused() {
        let f = Fixture::new("loose-exec");
        let bin = f.path("iptables");
        std::fs::write(&bin, "#!/bin/sh\n").expect("write helper");
        set_mode(&bin, 0o777);

        let uids = test_uids();
        assert!(
            !helper_is_trusted_with(&bin, &uids),
            "a world-writable helper must not be trusted just because it is root-owned"
        );
        let err = resolve_binary_with(&[bin.to_str().expect("utf8")], &uids)
            .expect_err("a world-writable helper must not resolve");
        assert!(
            err.0.contains("no trusted iptables"),
            "unexpected error shape: {err:?}"
        );
    }
}
