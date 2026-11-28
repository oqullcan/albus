//! linux kernel capability probing, euid privilege verification, and cgroup v2 mount validation.

use std::fs;
use std::path::Path;

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

// Linux capability numbers (linux/capability.h).
pub const CAP_DAC_OVERRIDE: u64 = 1;
pub const CAP_NET_BIND_SERVICE: u64 = 10;
pub const CAP_NET_ADMIN: u64 = 12;
pub const CAP_NET_RAW: u64 = 13;
pub const CAP_PERFMON: u64 = 38;
pub const CAP_BPF: u64 = 39;

pub const REQUIRED_SERVICE_CAPS: u64 = (1 << CAP_DAC_OVERRIDE)
    | (1 << CAP_NET_BIND_SERVICE)
    | (1 << CAP_NET_ADMIN)
    | (1 << CAP_NET_RAW)
    | (1 << CAP_PERFMON)
    | (1 << CAP_BPF);

/// Whether this process may run the engine: root or a service user with all required caps.
pub fn has_service_privileges() -> bool {
    if is_root() {
        return true;
    }
    match cap_eff_self() {
        Some(eff) => eff & REQUIRED_SERVICE_CAPS == REQUIRED_SERVICE_CAPS,
        None => false,
    }
}

/// Parse the effective capability mask from /proc/self/status text; malformed input yields None.
pub fn cap_eff_from_status(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("CapEff:")?;
        u64::from_str_radix(rest.trim(), 16).ok()
    })
}

fn cap_eff_self() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    cap_eff_from_status(&text)
}

/// The properties a dedicated, non-login service account must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountCheck {
    pub uid: libc::uid_t,
    pub gid: libc::gid_t,
    /// Shell from the passwd entry; must be a nologin/false shell.
    pub shell_is_nologin: bool,
    /// A usable password would hand the uid and its capabilities to a human.
    pub password_is_locked: bool,
    /// Supplementary groups (wheel, disk, ...) mean it is not a dedicated identity.
    pub supplementary_groups: Vec<libc::gid_t>,
}

impl ServiceAccountCheck {
    /// Structural invariants that need no privilege and never touch /etc/shadow.
    /// Shared by the install-time and the already-running-daemon paths.
    fn structural_rejection(&self) -> Option<String> {
        if self.uid == 0 {
            return Some("uid 0 is root, not a service account".into());
        }
        // uid >= 1000 is the admin's interactive login range, unlike --system accounts.
        if self.uid >= 1000 {
            return Some(format!(
                "uid {} is in the normal-login range, so this is an interactive \
                 account rather than a dedicated system service",
                self.uid
            ));
        }
        if !self.shell_is_nologin {
            return Some("shell is not a nologin/false shell".into());
        }
        None
    }

    fn supplementary_groups_rejection(&self) -> Option<String> {
        if let Some(g) = self.supplementary_groups.first() {
            return Some(format!(
                "account is a member of supplementary group {}, so it is not a \
                 dedicated identity",
                g
            ));
        }
        None
    }

    /// Full install-time validation: why the account is not usable as the daemon
    /// identity, or None if it is. This strict check is used by `service install`
    /// and is never relaxed: it always consults the shadow password lock and
    /// fails closed when that cannot be determined.
    pub fn rejection(&self) -> Option<String> {
        if let Some(reason) = self.structural_rejection() {
            return Some(reason);
        }
        if !self.password_is_locked {
            return Some("password is not locked, so the account can be logged into".into());
        }
        if let Some(reason) = self.supplementary_groups_rejection() {
            return Some(reason);
        }
        None
    }

    /// Self-validation for the already-running NON-ROOT daemon (User=albus).
    ///
    /// Deliberately a separate path, not a relaxation of `rejection()`: a non-root
    /// process cannot read /etc/shadow, so the password lock cannot be rechecked.
    /// It may only be used after `validation_path()` proves the caller already
    /// *is* the inspected albus uid — that account was validated with the full
    /// `rejection()` check at install time. Only the shadow-free checks apply.
    pub fn self_rejection(&self) -> Option<String> {
        if let Some(reason) = self.structural_rejection() {
            return Some(reason);
        }
        self.supplementary_groups_rejection()
    }

    pub fn is_usable(&self) -> bool {
        self.rejection().is_none()
    }
}

/// Pure classification of a shadow password field (`sp_pwdp`).
///
/// Only an explicit lock prefix (`!` or `*`) proves the password cannot be used.
/// A real hash (e.g. `$6$...`) means a live password, and an empty field means a
/// passwordless account — neither is a locked password, so both fail closed.
pub fn shadow_password_field_is_locked(field: &str) -> bool {
    field.starts_with('!') || field.starts_with('*')
}

/// Pure parse of `/etc/shadow` text: the password field for `user`, if present.
pub fn shadow_field_from_content<'a>(content: &'a str, user: &str) -> Option<&'a str> {
    for line in content.lines() {
        let mut fields = line.split(':');
        if fields.next() == Some(user) {
            return fields.next();
        }
    }
    None
}

/// Reads the shadow password field for `user` via libc, falling back to
/// `/etc/shadow`. Both need privilege; failure yields None (caller fails closed).
fn shadow_password_field_for(user: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(c_user) = std::ffi::CString::new(user) {
            unsafe {
                let spwd = libc::getspnam(c_user.as_ptr());
                if !spwd.is_null() && !(*spwd).sp_pwdp.is_null() {
                    let field = std::ffi::CStr::from_ptr((*spwd).sp_pwdp)
                        .to_string_lossy()
                        .into_owned();
                    return Some(field);
                }
            }
        }
    }
    let content = fs::read_to_string("/etc/shadow").ok()?;
    shadow_field_from_content(&content, user).map(str::to_string)
}

/// True only when the shadow entry definitively locks the password. When the
/// shadow state cannot be determined this fails closed (returns false).
fn shadow_password_is_locked(user: &str) -> bool {
    shadow_password_field_for(user)
        .as_deref()
        .map(shadow_password_field_is_locked)
        .unwrap_or(false)
}

/// Inspect the `albus` passwd entry; None if it does not resolve.
pub fn inspect_service_account() -> Option<ServiceAccountCheck> {
    let c_user = std::ffi::CString::new("albus").ok()?;
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() {
            return None;
        }

        let shell = std::ffi::CStr::from_ptr((*pwd).pw_shell);
        let shell_s = shell.to_string_lossy();
        let shell_is_nologin = matches!(
            shell_s.as_ref(),
            "" | "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
        );

        // A marker in the passwd field is NOT proof of a locked password: "x"
        // only says the hash lives in /etc/shadow, and an empty field can mean a
        // passwordless account. Consult the shadow entry instead, and fail closed
        // when it cannot be determined.
        let password_is_locked = shadow_password_is_locked("albus");

        // `getgroups()` returns the CALLING PROCESS's groups, not the account's
        let supplementary_groups = {
            let mut buf: Vec<libc::gid_t> = vec![0; 32];
            // "albus\0" has no interior NUL, so this cannot fail.
            let c_name = std::ffi::CStr::from_bytes_with_nul(b"albus\0").expect("literal");
            loop {
                let mut n: libc::c_int = buf.len() as libc::c_int;
                let rc =
                    libc::getgrouplist(c_name.as_ptr(), (*pwd).pw_gid, buf.as_mut_ptr(), &mut n);
                if rc >= 0 {
                    buf.truncate(n.max(0) as usize);
                    // getgrouplist returns the primary gid first; the rest are supplementary.
                    break buf.split_off(1.min(buf.len()));
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ERANGE) && buf.len() < 4096 {
                    buf.resize(buf.len() * 2, 0);
                    continue;
                }
                // On enumeration failure, reject via a sentinel rather than silently passing.
                break vec![libc::gid_t::MAX];
            }
        };

        Some(ServiceAccountCheck {
            uid: (*pwd).pw_uid,
            gid: (*pwd).pw_gid,
            shell_is_nologin,
            password_is_locked,
            supplementary_groups,
        })
    }
}

/// Which validation path applies to the caller of `service_uid()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceValidationPath {
    /// Root / install time: strict validation, including the shadow password lock.
    InstallTime,
    /// The process already runs as the inspected albus uid (non-root daemon):
    /// shadow-free self-validation; the password lock was checked at install time.
    SelfValidation,
}

impl ServiceValidationPath {
    fn label(self) -> &'static str {
        match self {
            ServiceValidationPath::InstallTime => "install-time",
            ServiceValidationPath::SelfValidation => "self-validation",
        }
    }
}

/// Pure choice of validation path for the caller's effective uid.
///
/// Only two callers are trusted: root (install time) and a non-root process whose
/// euid is exactly the passwd uid of `albus` (the daemon started by the unit).
/// Any other non-root uid, and an account with uid 0, receive no trust at all.
fn validation_path(euid: libc::uid_t, account_uid: libc::uid_t) -> Option<ServiceValidationPath> {
    if account_uid == 0 {
        return None;
    }
    if euid == 0 {
        return Some(ServiceValidationPath::InstallTime);
    }
    if euid == account_uid {
        return Some(ServiceValidationPath::SelfValidation);
    }
    None
}

/// Pure decision made by `service_uid()`, split out so both validation paths can
/// be regression-tested without touching the real passwd/shadow databases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceUidDecision {
    /// Caller is neither root nor the service uid: no trust.
    Untrusted,
    /// Caller is trusted, but the account failed that path's validation.
    Rejected {
        path: ServiceValidationPath,
        reason: String,
    },
    /// Caller is trusted and the account passed that path's validation.
    Accepted { uid: libc::uid_t },
}

fn decide_service_uid(euid: libc::uid_t, account: &ServiceAccountCheck) -> ServiceUidDecision {
    let path = match validation_path(euid, account.uid) {
        Some(path) => path,
        None => return ServiceUidDecision::Untrusted,
    };
    let rejection = match path {
        // Root/install time: full strict check, including the shadow password lock.
        ServiceValidationPath::InstallTime => account.rejection(),
        // Already-running daemon: only the shadow-free checks. The password lock
        // was enforced at install time and /etc/shadow is unreadable here.
        ServiceValidationPath::SelfValidation => account.self_rejection(),
    };
    match rejection {
        Some(reason) => ServiceUidDecision::Rejected { path, reason },
        None => ServiceUidDecision::Accepted { uid: account.uid },
    }
}

/// Resolve the service uid only if the caller is trusted and the account passes
/// the validation appropriate for that caller.
///
/// - root (`service install`): strict validation — a pre-existing `albus` account
///   with a live/unknown password is never accepted, even if useradd is absent.
/// - the already-running non-root daemon (euid == the albus passwd uid): the
///   install-time-validated identity is accepted via shadow-free self-validation.
pub fn service_uid() -> Option<libc::uid_t> {
    let account = inspect_service_account()?;
    let euid = unsafe { libc::geteuid() };
    match decide_service_uid(euid, &account) {
        ServiceUidDecision::Accepted { uid } => Some(uid),
        ServiceUidDecision::Rejected { path, reason } => {
            tracing::warn!(
                "refusing to trust the 'albus' passwd entry as the daemon identity \
                 ({} validation): {}",
                path.label(),
                reason
            );
            None
        }
        ServiceUidDecision::Untrusted => None,
    }
}

pub fn is_cgroup_v2(path: &str) -> bool {
    let p = Path::new(path);
    if !p.exists() || !p.is_dir() {
        return false;
    }

    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[2] == "cgroup2" && mount_covers(parts[1], path) {
                return true;
            }
        }
    }

    p.join("cgroup.procs").exists() || p.join("cgroup.controllers").exists()
}

/// Pure mount-coverage check with `/`-bounded prefixes (plain starts_with over-matches).
pub fn mount_covers(mount_point: &str, path: &str) -> bool {
    mount_point == path || mount_point == "/" || path.starts_with(&format!("{}/", mount_point))
}

pub fn has_btf() -> bool {
    Path::new("/sys/kernel/btf/vmlinux").exists()
}

pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major = parts
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u32>()
        .ok()?;
    let minor = parts
        .next()?
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse::<u32>()
        .ok()?;
    Some((major, minor))
}

pub fn have_sock_ops() -> bool {
    if !has_service_privileges() {
        return false;
    }

    if let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") {
        if let Some((major, minor)) = parse_kernel_version(&release) {
            if major < 5 || (major == 5 && minor < 10) {
                return false;
            }
        }
    }

    if !is_cgroup_v2("/sys/fs/cgroup") {
        return false;
    }

    true
}

pub fn list_active_interfaces() -> Vec<String> {
    let mut interfaces = Vec::new();
    if let Ok(content) = fs::read_to_string("/proc/net/dev") {
        for line in content.lines().skip(2) {
            if let Some(colon_idx) = line.find(':') {
                let iface_name = line[..colon_idx].trim().to_string();
                if iface_name != "lo" && !iface_name.is_empty() {
                    interfaces.push(iface_name);
                }
            }
        }
    }
    interfaces
}

pub fn capability_summary() -> (bool, bool, bool, bool) {
    (
        is_root(),
        is_cgroup_v2("/sys/fs/cgroup"),
        have_sock_ops(),
        has_btf(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_root_boolean() {
        let _ = is_root();
    }

    #[test]
    fn test_list_active_interfaces_non_empty_or_valid() {
        let ifaces = list_active_interfaces();
        assert!(!ifaces.contains(&"lo".to_string()));
    }

    #[test]
    fn test_parse_kernel_version() {
        assert_eq!(parse_kernel_version("6.13.5-arch1"), Some((6, 13)));
        assert_eq!(parse_kernel_version("5.10.0-8-amd64"), Some((5, 10)));
        assert_eq!(parse_kernel_version("4.19.128"), Some((4, 19)));
        assert_eq!(parse_kernel_version("invalid"), None);
    }

    #[test]
    fn test_capability_summary() {
        let (root, cgroup, sockops, btf) = capability_summary();
        let _ = (root, cgroup, sockops, btf);
    }

    #[test]
    fn test_cap_eff_parsing() {
        let sample = "Name:\talbus\nUid:\t996\t996\t996\t996\nCapEff:\t00000000800405fb\n";
        assert_eq!(cap_eff_from_status(sample), Some(0x800405fb));
        assert_eq!(cap_eff_from_status("no caps here\n"), None);
        assert_eq!(cap_eff_from_status("CapEff:\tZZZ\n"), None);
        assert_eq!(cap_eff_from_status(""), None);
    }

    #[test]
    fn test_required_caps_shape() {
        let mut count = 0u32;
        let mut bits = REQUIRED_SERVICE_CAPS;
        while bits != 0 {
            count += (bits & 1) as u32;
            bits >>= 1;
        }
        assert_eq!(count, 6);
        for cap in [
            CAP_DAC_OVERRIDE,
            CAP_NET_BIND_SERVICE,
            CAP_NET_ADMIN,
            CAP_NET_RAW,
            CAP_PERFMON,
            CAP_BPF,
        ] {
            assert_ne!(REQUIRED_SERVICE_CAPS & (1 << cap), 0);
        }
    }

    #[test]
    fn test_mount_covers() {
        assert!(mount_covers("/sys/fs/cgroup", "/sys/fs/cgroup"));
        assert!(mount_covers("/sys/fs/cgroup", "/sys/fs/cgroup/albus"));
        assert!(mount_covers("/", "/etc/albus"));
        assert!(!mount_covers("/sys/fs/cgroup", "/sys/fs/cgroupfoo"));
        assert!(!mount_covers("/sys/fs/cgroup", "/sys/fs/other"));
    }

    #[test]
    fn test_service_privileges_boolean() {
        let _ = has_service_privileges();
        let _ = service_uid();
    }
}

#[cfg(test)]
mod service_account_tests {
    use super::*;

    fn ok_account() -> ServiceAccountCheck {
        ServiceAccountCheck {
            uid: 957,
            gid: 956,
            shell_is_nologin: true,
            password_is_locked: true,
            supplementary_groups: vec![],
        }
    }

    /// Extract an accepted uid from a pure decision (test helper).
    fn accepted(decision: &ServiceUidDecision) -> Option<libc::uid_t> {
        match decision {
            ServiceUidDecision::Accepted { uid } => Some(*uid),
            _ => None,
        }
    }

    /// A dedicated non-login account with a locked password must be accepted.
    #[test]
    fn test_system_nologin_account_is_accepted() {
        let a = ok_account();
        assert!(a.is_usable(), "{:?}", a.rejection());
    }

    /// uid 0 is root, not a service identity.
    #[test]
    fn test_uid_zero_is_rejected() {
        let a = ServiceAccountCheck {
            uid: 0,
            ..ok_account()
        };
        assert!(!a.is_usable());
        assert!(a.rejection().unwrap().contains("root"));
    }

    /// An interactive login account named `albus` must be rejected.
    #[test]
    fn test_login_range_account_is_rejected() {
        let a = ServiceAccountCheck {
            uid: 1000,
            ..ok_account()
        };
        let reason = a.rejection().expect("must be rejected");
        assert!(reason.contains("normal-login range"), "{}", reason);
    }

    /// A login shell makes it a human account regardless of uid.
    #[test]
    fn test_login_shell_is_rejected() {
        let a = ServiceAccountCheck {
            shell_is_nologin: false,
            ..ok_account()
        };
        let reason = a.rejection().expect("must be rejected");
        assert!(reason.contains("nologin"), "{}", reason);
    }

    /// An unlocked password lets a human take the account's uid and capabilities.
    #[test]
    fn test_unlocked_password_is_rejected() {
        let a = ServiceAccountCheck {
            password_is_locked: false,
            ..ok_account()
        };
        let reason = a.rejection().expect("must be rejected");
        assert!(reason.contains("password"), "{}", reason);
    }

    /// Supplementary groups mean the account is not a dedicated identity.
    #[test]
    fn test_supplementary_group_is_rejected() {
        let a = ServiceAccountCheck {
            supplementary_groups: vec![10], // wheel
            ..ok_account()
        };
        let reason = a.rejection().expect("must be rejected");
        assert!(reason.contains("supplementary group"), "{}", reason);
    }

    /// A shadow lock prefix (including a locked hash) must count as locked.
    #[test]
    fn test_shadow_field_lock_prefixes_are_locked() {
        for locked in ["!", "!!", "!*", "!$6$salt$hash", "*", "*nologin"] {
            assert!(
                shadow_password_field_is_locked(locked),
                "shadow field {:?} must count as locked",
                locked
            );
        }
    }

    /// Regression: passwd "x" / empty are not proof of a lock. In /etc/shadow a
    /// real hash is a live password and an empty field is passwordless — neither
    /// may be classified as locked, or a non-dedicated account inherits the unit's
    /// capabilities and unauthenticated polkit grants.
    #[test]
    fn test_shadow_hash_and_empty_and_x_are_not_locks() {
        for not_locked in ["", "x", "$6$salt$hash", "$y$j9T$salt$hash", "plaintextish"] {
            assert!(
                !shadow_password_field_is_locked(not_locked),
                "shadow field {:?} must NOT count as locked (fail closed)",
                not_locked
            );
        }
    }

    /// Pure /etc/shadow parsing must select only the requested user's field.
    #[test]
    fn test_shadow_field_from_content() {
        let content = "root:$6$root$hash:19000:0:99999:7:::\n\
                       albus:!$6$albus$hash:19000:0:99999:7:::\n\
                       other:*:19000:0:99999:7:::\n";
        assert_eq!(
            shadow_field_from_content(content, "albus"),
            Some("!$6$albus$hash")
        );
        assert_eq!(shadow_field_from_content(content, "other"), Some("*"));
        assert_eq!(
            shadow_field_from_content(content, "root"),
            Some("$6$root$hash")
        );
        assert_eq!(shadow_field_from_content(content, "missing"), None);
    }

    /// Combined: a live hash in the shadow entry must not validate the account.
    #[test]
    fn test_live_shadow_hash_does_not_validate_account() {
        let content = "albus:$6$albus$livehash:19000:0:99999:7:::\n";
        let field = shadow_field_from_content(content, "albus").expect("field");
        assert!(!shadow_password_field_is_locked(field));
    }

    /// service_uid() must trust only a validated account. Host-independent:
    /// exercise the pure decision, since the live databases and the test runner's
    /// euid are environment-specific (the smoke test above still calls the real
    /// service_uid()).
    #[test]
    fn test_service_uid_is_root_equivalent_only_for_a_valid_account() {
        let good = ok_account();
        let good_uid = good.uid;
        assert!(good.is_usable());
        assert_eq!(accepted(&decide_service_uid(0, &good)), Some(good_uid));
        assert_eq!(
            accepted(&decide_service_uid(good_uid, &good)),
            Some(good_uid)
        );

        let bad = ServiceAccountCheck {
            shell_is_nologin: false,
            ..ok_account()
        };
        let bad_uid = bad.uid;
        assert!(!bad.is_usable());
        assert_eq!(accepted(&decide_service_uid(0, &bad)), None);
        assert_eq!(accepted(&decide_service_uid(bad_uid, &bad)), None);
    }

    /// Only root or the already-running albus uid is a trusted caller. Every
    /// other non-root uid, and an account with uid 0, get no trust at all.
    #[test]
    fn test_validation_path_selection() {
        assert_eq!(
            validation_path(0, 957),
            Some(ServiceValidationPath::InstallTime)
        );
        assert_eq!(
            validation_path(957, 957),
            Some(ServiceValidationPath::SelfValidation)
        );
        assert_eq!(validation_path(1234, 957), None);
        assert_eq!(validation_path(0, 0), None);
        assert_eq!(validation_path(957, 0), None);
    }

    /// Regression (install-time path): a pre-existing `albus` account with a
    /// live/unknown password is NEVER accepted, even when useradd is unavailable
    /// and there is no create path to fall back on. The strict `rejection()`
    /// check used by `service install` must agree.
    #[test]
    fn test_install_time_rejects_live_password() {
        let account = ServiceAccountCheck {
            password_is_locked: false, // live hash, or shadow unreadable => not provably locked
            ..ok_account()
        };
        let decision = decide_service_uid(0, &account);
        match &decision {
            ServiceUidDecision::Rejected { path, reason } => {
                assert_eq!(*path, ServiceValidationPath::InstallTime);
                assert!(reason.contains("password"), "{}", reason);
            }
            other => panic!("expected install-time rejection, got {:?}", other),
        }
        assert_eq!(accepted(&decision), None);
        assert!(!account.is_usable());
    }

    /// Regression (install-time path): root accepts only a fully validated
    /// account, including the shadow password lock.
    #[test]
    fn test_install_time_accepts_validated_account() {
        let account = ok_account();
        assert!(account.is_usable());
        assert_eq!(
            accepted(&decide_service_uid(0, &account)),
            Some(account.uid)
        );
    }

    /// Regression (self-validation path): the already-running non-root `albus`
    /// daemon can resolve its own uid without shadow access. `getspnam` fails for
    /// a non-root process, so `password_is_locked` is false here; that invariant
    /// was enforced by the install-time check, so it is not rechecked on this path.
    #[test]
    fn test_self_validation_accepts_daemon_uid_without_shadow() {
        let account = ServiceAccountCheck {
            password_is_locked: false, // getspnam /etc/shadow unreadable as albus
            ..ok_account()
        };
        let uid = account.uid;
        let decision = decide_service_uid(uid, &account);
        match &decision {
            ServiceUidDecision::Accepted { uid: got } => assert_eq!(*got, uid),
            other => panic!("expected self-validation acceptance, got {:?}", other),
        }
        assert_eq!(accepted(&decision), Some(uid));
    }

    /// The two paths stay distinct: the same account with a live password is
    /// rejected at install time but accepted for the already-running daemon.
    /// This is NOT a relaxation of the install-time check.
    #[test]
    fn test_self_validation_is_distinct_from_install_time_validation() {
        let account = ServiceAccountCheck {
            password_is_locked: false,
            ..ok_account()
        };
        let uid = account.uid;
        assert_eq!(accepted(&decide_service_uid(0, &account)), None);
        assert_eq!(accepted(&decide_service_uid(uid, &account)), Some(uid));
    }

    /// Self-validation still applies every shadow-free structural check.
    #[test]
    fn test_self_validation_still_rejects_insecure_accounts() {
        let cases = [
            ServiceAccountCheck {
                uid: 1000,
                ..ok_account()
            }, // interactive login range
            ServiceAccountCheck {
                shell_is_nologin: false,
                ..ok_account()
            }, // login shell
            ServiceAccountCheck {
                supplementary_groups: vec![10], // wheel
                ..ok_account()
            },
        ];
        for account in cases {
            let uid = account.uid;
            assert_eq!(
                accepted(&decide_service_uid(uid, &account)),
                None,
                "self-validation must reject {:?}",
                account
            );
        }
        // uid 0 is never a dedicated service identity on any path.
        let root_account = ServiceAccountCheck {
            uid: 0,
            ..ok_account()
        };
        assert_eq!(accepted(&decide_service_uid(0, &root_account)), None);
        assert_eq!(accepted(&decide_service_uid(957, &root_account)), None);
    }

    /// An unrelated non-root process must never claim the service identity,
    /// even when the account itself is fully valid.
    #[test]
    fn test_unrelated_non_root_uid_is_not_trusted() {
        let account = ok_account();
        assert_eq!(
            accepted(&decide_service_uid(account.uid + 1, &account)),
            None
        );
    }
}
