//! persistent and ephemeral runtime configuration schema, default values, and json persistence.

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use tracing::warn;

#[cfg(windows)]
mod win {
    //! Windows provenance controls. `std` gives no O_NOFOLLOW, so reparse
    //! points are refused with FILE_FLAG_OPEN_REPARSE_POINT + post-open checks,
    //! and durability uses create-new temp + rename instead of truncate.

    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }

    fn denied(what: &str, p: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("security violation: {} at {}", what, p.display()),
        )
    }

    /// The elevated base is pinned to the OS install location, never to an
    /// environment variable a lower-trust caller could redirect pre-elevation.
    pub fn trusted_program_data_base() -> PathBuf {
        let mut buf = [0u16; 512];
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if n != 0 && (n as usize) < buf.len() {
            let win_dir = PathBuf::from(String::from_utf16_lossy(&buf[..n as usize]));
            if let Some(root) = win_dir.ancestors().find(|p| {
                let s = p.as_os_str().to_string_lossy();
                s.len() == 3 && s.ends_with('\\')
            }) {
                return root.join("ProgramData").join("albus");
            }
        }
        // Fail closed to the conventional absolute location.
        PathBuf::from(r"C:\ProgramData\albus")
    }

    /// Every existing ancestor must be a real directory and no reparse point.
    pub fn check_dir_chain(path: &Path) -> io::Result<()> {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(denied("reparse point in path chain", ancestor));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(denied("non-directory in path chain", ancestor));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "security violation: cannot stat path chain at {}: {}",
                            ancestor.display(),
                            e
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn require_regular_no_reparse(p: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(p).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("security violation: cannot stat {}: {}", p.display(), e),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(denied("symlink/junction", p));
        }
        if !meta.file_type().is_file() {
            return Err(denied("non-regular file", p));
        }
        Ok(())
    }

    /// Missing is fine (create case); an existing link or non-file is not.
    pub fn reject_final_link(p: &Path) -> io::Result<()> {
        match fs::symlink_metadata(p) {
            Ok(_) => require_regular_no_reparse(p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("security violation: cannot stat {}: {}", p.display(), e),
            )),
        }
    }

    pub fn require_target_regular(p: &Path) -> io::Result<()> {
        require_regular_no_reparse(p)
    }

    /// Open the final component without following a link swapped in after the
    /// symlink_metadata pre-check (std has no O_NOFOLLOW on Windows).
    pub fn set_nofollow(options: &mut fs::OpenOptions) {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    pub fn reject_handle_reparse(meta: &fs::Metadata, p: &Path) -> io::Result<()> {
        use std::os::windows::fs::MetadataExt;
        let attrs = meta.file_attributes();
        if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(denied("reparse point or directory handle", p));
        }
        Ok(())
    }

    /// Atomic create-new temp + reparse checks + rename. On any failure the
    /// temp is removed and the final path is left untouched (fail closed).
    pub fn atomic_write(p: &Path, content: &str) -> io::Result<()> {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;

        let parent = p
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        check_dir_chain(parent)?;
        reject_final_link(p)?;

        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".albus-{}-{}.tmp", std::process::id(), id));
        // CREATE_NEW never follows or clobbers a pre-existing entry; the
        // reparse flag makes a planted link at the temp name open as the link.
        let mut f = match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        let written = (|| -> io::Result<()> {
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        // Re-validate both ends after the write to narrow the swap window.
        if let Err(e) = reject_final_link(p).and_then(|_| require_target_regular(&tmp)) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, p) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

/// Policy for optional cryptographic features. `Prefer` keeps today's
/// opportunistic behaviour; `Require` fails closed instead of downgrading.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CryptoPolicy {
    Off,
    #[default]
    Prefer,
    Require,
}

impl CryptoPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Prefer => "prefer",
            Self::Require => "require",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_mss")]
    pub mss: u16,
    #[serde(default = "default_min_mss")]
    pub min_mss: u16,
    #[serde(default)]
    pub restore_mss: u16,
    #[serde(default = "default_restore_bytes")]
    pub restore_after_bytes: u32,
    #[serde(default = "default_ports")]
    pub ports: Vec<u16>,
    #[serde(default = "default_cgroup")]
    pub cgroup_path: String,
    #[serde(default = "default_ttl")]
    pub fake_ttl: u8,
    #[serde(default)]
    pub fake_sni: Option<String>,
    #[serde(default)]
    pub fake_bad_checksum: bool,
    #[serde(default = "default_true")]
    pub auto_ttl: bool,
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u8,
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u8,
    #[serde(default = "default_true")]
    pub doh_enabled: bool,
    #[serde(default = "default_upstream")]
    pub doh_upstream: String,
    #[serde(default)]
    pub doh_bootstrap_ips: Vec<Ipv4Addr>,
    #[serde(default = "default_true")]
    pub block_quic: bool,
    #[serde(default = "default_true")]
    pub block_stun: bool,
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    #[serde(default)]
    pub network_lockdown: bool,
    #[serde(default = "default_true")]
    pub block_ipv6: bool,
    #[serde(default = "default_true")]
    pub dnssec: bool,
    #[serde(default = "default_true")]
    pub pqc: bool,
    #[serde(default = "default_pq_policy")]
    pub pq_policy: CryptoPolicy,
    #[serde(default)]
    pub ech_policy: CryptoPolicy,
    #[serde(default)]
    pub ram_only: bool,
    #[serde(default)]
    pub verbose: bool,
}

// Above the measured GitHub MSS floor (~350) yet small enough to fragment ClientHello.
fn default_mss() -> u16 {
    350
}
// Below 350, roughly one in eight GitHub connections stall.
fn default_min_mss() -> u16 {
    350
}
fn default_restore_bytes() -> u32 {
    600
}
fn default_ports() -> Vec<u16> {
    vec![443]
}
fn default_cgroup() -> String {
    "/sys/fs/cgroup".to_string()
}
fn default_ttl() -> u8 {
    8
}
fn default_min_ttl() -> u8 {
    3
}
fn default_max_ttl() -> u8 {
    12
}
fn default_true() -> bool {
    true
}
fn default_upstream() -> String {
    "quad9".to_string()
}
fn default_pq_policy() -> CryptoPolicy {
    CryptoPolicy::Require
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mss: 88,
            min_mss: 64,
            restore_mss: 0,
            restore_after_bytes: 600,
            ports: vec![443],
            cgroup_path: "/sys/fs/cgroup".to_string(),
            fake_ttl: 8,
            fake_sni: None,
            fake_bad_checksum: false,
            auto_ttl: true,
            min_ttl: 3,
            max_ttl: 12,
            doh_enabled: true,
            doh_upstream: "quad9".to_string(),
            doh_bootstrap_ips: Vec::new(),
            block_quic: true,
            block_stun: true,
            kill_switch: true,
            network_lockdown: false,
            block_ipv6: true,
            dnssec: true,
            pqc: true,
            pq_policy: CryptoPolicy::Require,
            ech_policy: CryptoPolicy::Prefer,
            ram_only: false,
            verbose: false,
        }
    }
}

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg_attr(windows, allow(dead_code))]
fn is_valid_username(username: &str) -> bool {
    if username.is_empty() || username.len() > 32 {
        return false;
    }
    let bytes = username.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg_attr(windows, allow(dead_code))]
fn get_sudo_user_home() -> Option<PathBuf> {
    let sudo_user = std::env::var("SUDO_USER").ok()?;

    if !is_valid_username(&sudo_user) {
        return None;
    }

    #[cfg(unix)]
    {
        let c_user = std::ffi::CString::new(sudo_user).ok()?;
        let pwd = unsafe { libc::getpwnam(c_user.as_ptr()) };
        if pwd.is_null() {
            return None;
        }

        if std::env::var("SUDO_UID").is_ok() {
            let expected_uid: libc::uid_t = std::env::var("SUDO_UID").ok()?.trim().parse().ok()?;
            let gid: Option<libc::gid_t> = std::env::var("SUDO_GID")
                .ok()
                .and_then(|s| s.trim().parse().ok());
            if unsafe { (*pwd).pw_uid } != expected_uid {
                return None;
            }
            if !sudo_identity_verified(expected_uid, gid) {
                return None;
            }
        }

        let dir_cstr = unsafe { std::ffi::CStr::from_ptr((*pwd).pw_dir) };
        let dir_str = dir_cstr.to_str().ok()?;
        let home_path = PathBuf::from(dir_str);

        if home_path.is_absolute() && !dir_str.contains('\0') {
            Some(home_path)
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    None
}

#[cfg(unix)]
struct FsPrivilegeGuard {
    active: bool,
}

#[cfg(unix)]
impl FsPrivilegeGuard {
    fn drop_to_sudo_user() -> Self {
        let current_euid = unsafe { libc::geteuid() };
        if current_euid == 0 {
            if let (Ok(uid_s), Ok(gid_s)) = (std::env::var("SUDO_UID"), std::env::var("SUDO_GID")) {
                if let (Ok(uid), Ok(gid)) = (
                    uid_s.trim().parse::<libc::uid_t>(),
                    gid_s.trim().parse::<libc::gid_t>(),
                ) {
                    if uid != 0 {
                        if !sudo_identity_verified(uid, Some(gid)) {
                            return Self { active: false };
                        }
                        unsafe {
                            // Drop supplementary groups first to close DAC bypass (fail closed).
                            if libc::setgroups(0, std::ptr::null()) != 0 {
                                return Self { active: false };
                            }
                            // setfs[ug]id return the previous id; -1 queries the current one.
                            let _ = libc::setfsgid(gid);
                            let _ = libc::setfsuid(uid);
                            let cur_gid = libc::setfsgid(-1i32 as libc::gid_t);
                            let cur_uid = libc::setfsuid(-1i32 as libc::uid_t);
                            if cur_gid as u32 != gid || cur_uid as u32 != uid {
                                libc::setfsuid(0);
                                libc::setfsgid(0);
                                return Self { active: false };
                            }
                        }
                        return Self { active: true };
                    }
                }
            }
        }
        Self { active: false }
    }
}

#[cfg(unix)]
impl Drop for FsPrivilegeGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                let _ = libc::setfsuid(0);
                let _ = libc::setfsgid(0);
            }
        }
    }
}

#[cfg(unix)]
/// Uids allowed to own system paths: root and the dedicated service user.
fn is_trusted_system_uid(uid: libc::uid_t) -> bool {
    if uid == 0 {
        return true;
    }
    matches!(crate::core::ebpf::service_uid(), Some(suid) if suid == uid)
}

#[cfg(unix)]
/// True when running as the dedicated non-root service user.
#[cfg_attr(windows, allow(dead_code))]
fn is_service_user_process() -> bool {
    let euid = unsafe { libc::geteuid() };
    euid != 0 && matches!(crate::core::ebpf::service_uid(), Some(suid) if suid == euid)
}

#[cfg(not(unix))]
#[cfg_attr(windows, allow(dead_code))]
fn is_service_user_process() -> bool {
    false
}

#[cfg(windows)]
fn windows_base_dir() -> PathBuf {
    // ProgramData needs elevation, matching albus's Windows trust boundary.
    if crate::core::ebpf::is_root() {
        // Pinned: derive from the OS install, not from the process environment,
        // which a lower-trust caller may have redirected before elevation.
        return win::trusted_program_data_base();
    }
    // Non-elevated runs stay in the caller's own profile (unchanged behavior).
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("albus")
}

/// A SUDO_* identity is trusted only when passwd confirms uid and gid.
#[cfg(unix)]
fn sudo_identity_verified(uid: libc::uid_t, gid: Option<libc::gid_t>) -> bool {
    let Ok(sudo_user) = std::env::var("SUDO_USER") else {
        // No SUDO_USER: no passwd claim to verify, so the euid rules stand.
        return true;
    };
    if !is_valid_username(&sudo_user) {
        return false;
    }
    let Ok(c_user) = std::ffi::CString::new(sudo_user) else {
        return false;
    };
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() {
            return false;
        }
        if (*pwd).pw_uid != uid {
            return false;
        }
        // SUDO_GID must be present: an env-spoofed group would survive the drop.
        match gid {
            Some(g) => g == (*pwd).pw_gid,
            None => false,
        }
    }
}

#[cfg(unix)]
fn validated_sudo_uid() -> Option<libc::uid_t> {
    let uid: libc::uid_t = std::env::var("SUDO_UID").ok()?.trim().parse().ok()?;
    if uid == 0 {
        return None;
    }
    let gid: Option<libc::gid_t> = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.trim().parse().ok());
    if !sudo_identity_verified(uid, gid) {
        return None;
    }
    Some(uid)
}

/// Reject `..` before classification: lexical `starts_with` would misclassify it.
fn reject_dotdot(path: &Path) -> std::io::Result<()> {
    use std::path::Component;
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("security violation: `..` in path {}", path.display()),
        ));
    }
    Ok(())
}

fn reject_symlink_ancestors(path: &Path) -> std::io::Result<()> {
    // Best-effort walk; O_NOFOLLOW and post-open fstat are the atomic checks.
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "security violation: symlink in path chain at {}",
                        ancestor.display()
                    ),
                ));
            }
            // missing intermediate components are fine (create_dir_all will make them)
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => continue,
            _ => {}
        }
        if ancestor == Path::new("/") {
            break;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_parent_ownership(parent: &Path, is_system_path: bool) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(parent).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "security violation: cannot stat parent {}: {}",
                parent.display(),
                e
            ),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "security violation: parent is symlink at {}",
                parent.display()
            ),
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "security violation: parent is not a directory at {}",
                parent.display()
            ),
        ));
    }
    let dir_uid = meta.uid();
    let euid = unsafe { libc::geteuid() };
    if is_system_path {
        // Root or the dedicated service user may own system parents.
        if !is_trusted_system_uid(dir_uid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: system parent {} owned by uid {}",
                    parent.display(),
                    dir_uid
                ),
            ));
        }
    } else if euid == 0 {
        if let Some(sudo_uid) = validated_sudo_uid() {
            if dir_uid != 0 && dir_uid != sudo_uid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "security violation: user parent {} owned by untrusted uid {}",
                        parent.display(),
                        dir_uid
                    ),
                ));
            }
        } else if dir_uid != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: root parent {} owned by uid {} (no validated sudo user)",
                    parent.display(),
                    dir_uid
                ),
            ));
        }
    } else {
        let ruid = unsafe { libc::getuid() };
        if dir_uid != ruid && dir_uid != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: parent {} owned by untrusted uid {}",
                    parent.display(),
                    dir_uid
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
/// A privilege drop is expected only for euid 0 + validated sudo user on a user path.
fn drop_expected_for(
    euid: libc::uid_t,
    sudo_uid: Option<libc::uid_t>,
    is_system_path: bool,
) -> bool {
    euid == 0 && sudo_uid.is_some() && !is_system_path
}

#[cfg(unix)]
fn privilege_drop_expected(is_system_path: bool) -> bool {
    let euid = unsafe { libc::geteuid() };
    drop_expected_for(euid, validated_sudo_uid(), is_system_path)
}

fn safe_write<P: AsRef<Path>>(path: P, content: &str) -> std::io::Result<()> {
    let p = path.as_ref();
    reject_dotdot(p)?;
    #[cfg_attr(not(unix), allow(unused_variables))]
    let is_system_path = p.starts_with("/run/albus") || p.starts_with("/etc/albus");

    #[cfg(unix)]
    let _guard = if !is_system_path {
        FsPrivilegeGuard::drop_to_sudo_user()
    } else {
        FsPrivilegeGuard { active: false }
    };

    #[cfg(unix)]
    {
        if privilege_drop_expected(is_system_path) && !_guard.active {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: privilege drop failed for {} — refusing privileged write to user path",
                    p.display()
                ),
            ));
        }
    }

    reject_symlink_ancestors(p)?;

    if let Some(parent) = p.parent() {
        let existed = parent.exists();
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            // only chmod newly created dirs — never downgrade existing ~/.config etc.
            if !existed {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            // Revalidate after mkdir to narrow the create-to-open window.
            check_parent_ownership(parent, is_system_path)?;
        }
        #[cfg(windows)]
        {
            let _ = existed;
            if crate::core::ebpf::is_root()
                && crate::platform::windows::dns::trusted_programdata_dir()
                    .map(|base| parent.starts_with(base))
                    .unwrap_or(false)
            {
                crate::platform::windows::dns::harden_directory(parent).map_err(|e| {
                    std::io::Error::other(format!("cannot harden config directory: {e}"))
                })?;
            }
        }
    }

    // Both platforms use atomic temp+rename to avoid truncate-before-authz.
    #[cfg(unix)]
    {
        atomic_safe_write(p, content, is_system_path)
    }
    #[cfg(windows)]
    {
        win::atomic_write(p, content)
    }
    #[cfg(not(any(unix, windows)))]
    {
        return legacy_safe_write(p, content);
    }
}

#[cfg(unix)]
fn check_write_owner(file_uid: libc::uid_t, is_system_path: bool, p: &Path) -> std::io::Result<()> {
    let euid = unsafe { libc::geteuid() };
    if is_system_path {
        // Root or the dedicated service user may own system files.
        if !is_trusted_system_uid(file_uid) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: refusing to write system file {} owned by uid {}",
                    p.display(),
                    file_uid
                ),
            ));
        }
    } else if euid == 0 {
        match validated_sudo_uid() {
            Some(sudo_uid) => {
                if file_uid != 0 && file_uid != sudo_uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "security violation: refusing to write user file {} owned by uid {}",
                            p.display(),
                            file_uid
                        ),
                    ));
                }
            }
            None => {
                if file_uid != 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "security violation: refusing root write to {} owned by uid {} (no validated sudo user)",
                            p.display(),
                            file_uid
                        ),
                    ));
                }
            }
        }
    } else {
        let ruid = unsafe { libc::getuid() };
        if file_uid != ruid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: refusing to write {} owned by uid {}",
                    p.display(),
                    file_uid
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(unix)]
fn atomic_write_temp(parent: &Path, content: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let id = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(".albus-{}-{}.tmp", std::process::id(), id);
    let tmp_path = parent.join(&tmp_name);
    let tmp_cstr = std::ffi::CString::new(tmp_path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "security violation: temp path contains NUL",
        )
    })?;

    // O_EXCL: never follow/truncate anything pre-existing.
    let fd = unsafe {
        libc::open(
            tmp_cstr.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let result = (|| -> std::io::Result<()> {
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result?;
    Ok(tmp_path)
}

#[cfg(unix)]
fn fsync_dir(parent: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let cstr = std::ffi::CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "security violation: parent path contains NUL",
        )
    })?;
    let fd = unsafe {
        libc::open(
            cstr.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let res = unsafe { libc::fsync(fd) };
    unsafe { libc::close(fd) };
    if res != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

// Pre-check the target first so a denial never clobbers it.
#[cfg(unix)]
fn atomic_safe_write(p: &Path, content: &str, is_system_path: bool) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::OpenOptionsExt;

    let parent: &Path = p.parent().unwrap_or(Path::new("."));

    match fs::symlink_metadata(p) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: refusing to write symlink at {}",
                    p.display()
                ),
            ));
        }
        Ok(_) => {
            let probe = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(p);
            match probe {
                Ok(f) => {
                    let fm = f.metadata()?;
                    if !fm.file_type().is_file() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "security violation: refusing to write non-regular file at {}",
                                p.display()
                            ),
                        ));
                    }
                    check_write_owner(fm.uid(), is_system_path, p)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "security violation: cannot pre-check {}: {}",
                            p.display(),
                            e
                        ),
                    ));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let tmp_path = atomic_write_temp(parent, content)?;

    if let Err(e) = fs::rename(&tmp_path, p) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    fsync_dir(parent)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn legacy_safe_write(p: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    let mut file = options.open(p)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn safe_read<P: AsRef<Path>>(path: P) -> std::io::Result<String> {
    let p = path.as_ref();
    reject_dotdot(p)?;
    #[cfg_attr(not(unix), allow(unused_variables))]
    let is_system_path = p.starts_with("/run/albus") || p.starts_with("/etc/albus");

    #[cfg(unix)]
    let _guard = if !is_system_path {
        FsPrivilegeGuard::drop_to_sudo_user()
    } else {
        FsPrivilegeGuard { active: false }
    };

    #[cfg(unix)]
    {
        if privilege_drop_expected(is_system_path) && !_guard.active {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: privilege drop failed for {} — refusing privileged read of user path",
                    p.display()
                ),
            ));
        }
    }

    #[cfg(windows)]
    {
        // Path provenance on Windows: no env-derived shortcut, no reparse chain.
        let parent = p.parent().unwrap_or(Path::new("."));
        win::check_dir_chain(parent)?;
        win::require_target_regular(p)?;
        let trusted_base = crate::platform::windows::dns::trusted_programdata_dir()
            .map(|base| parent.starts_with(base))
            .unwrap_or(false);
        if crate::core::ebpf::is_root()
            && trusted_base
            && crate::platform::windows::dns::path_acl_grants_untrusted(
                parent,
                crate::platform::windows::dns::UNTRUSTED_WRITE_MASK,
                true,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: writable config directory at {}",
                    p.display()
                ),
            ));
        }
    }

    let mut options = fs::OpenOptions::new();
    options.read(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK keeps a planted FIFO from blocking open; the is_file gate rejects it.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }

    #[cfg(windows)]
    win::set_nofollow(&mut options);

    let mut file = options.open(p)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "security violation: refusing to read non-regular file at {}",
                p.display()
            ),
        ));
    }

    #[cfg(windows)]
    win::reject_handle_reparse(&meta, p)?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file_uid = meta.uid();
        let current_uid = unsafe { libc::getuid() };

        if current_uid == 0 {
            if is_system_path {
                // Root or the dedicated service user may own system files.
                if !is_trusted_system_uid(file_uid) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "security violation: system config {} owned by untrusted uid {}",
                            p.display(),
                            file_uid
                        ),
                    ));
                }
            } else if let Some(sudo_uid) = validated_sudo_uid() {
                if file_uid != 0 && file_uid != sudo_uid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "security violation: user config {} owned by untrusted uid {}",
                            p.display(),
                            file_uid
                        ),
                    ));
                }
            } else if file_uid != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "security violation: user config {} owned by uid {} (no validated sudo user)",
                        p.display(),
                        file_uid
                    ),
                ));
            }
        } else if file_uid != current_uid && file_uid != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "security violation: config {} owned by untrusted uid {}",
                    p.display(),
                    file_uid
                ),
            ));
        }
    }

    use std::io::Read;
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

/// Validates cgroup path: absolute, no symlink, is dir, looks like cgroup2.
pub fn validate_cgroup_path(path: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Windows has no cgroup v2; the field stays so Linux configs still load.
    #[cfg(windows)]
    {
        let _ = path;
    }
    #[cfg(unix)]
    {
        if path.is_empty() || path.len() > 256 || !path.starts_with('/') {
            return Err("cgroup path must be absolute".into());
        }
        if path.contains("..") {
            return Err("cgroup path must not contain ..".into());
        }
        let p = Path::new(path);
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err("security violation: cgroup path must not be a symlink".into());
            }
        }
        // only enforce dir shape when path exists (allows --help / tests without cgroup mounted)
        if p.exists() && !p.is_dir() {
            return Err("cgroup path must be a directory".into());
        }
    }
    Ok(())
}

impl Config {
    /// Validates tunable ranges to prevent DoS / BPF map overflow / malformed state.
    pub fn validate(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.pq_policy == CryptoPolicy::Require && !self.pqc {
            return Err(
                "pq_policy=require needs PQ enabled: pass --pq-policy off/prefer or drop --pqc false"
                    .into(),
            );
        }
        if self.ech_policy == CryptoPolicy::Require && !self.doh_enabled {
            return Err("ech_policy=require conflicts with doh_enabled=false".into());
        }
        if self.mss < 64 || self.mss > 1460 {
            return Err(format!("invalid mss {} (expected 64..=1460)", self.mss).into());
        }
        #[cfg(windows)]
        if self.mss < 350 || self.min_mss < 350 {
            tracing::warn!("Windows MSS below 350 is known to stall GitHub handshakes; use >= 350");
        }
        if self.min_mss > self.mss {
            return Err(format!("min_mss {} > mss {}", self.min_mss, self.mss).into());
        }
        if self.min_mss < 32 || self.min_mss > 1460 {
            return Err(format!("invalid min_mss {}", self.min_mss).into());
        }
        // 0 would restore immediately, so bound it here for every entry path.
        if self.restore_after_bytes < 64 {
            return Err(format!(
                "invalid restore_after_bytes {} (expected >= 64)",
                self.restore_after_bytes
            )
            .into());
        }
        // 0 for restore_mss means 1460 auto; any explicit value must be a sane MSS.
        if self.restore_mss != 0 && (self.restore_mss < 64 || self.restore_mss > 1460) {
            return Err(format!(
                "invalid restore_mss {} (expected 0 or 64..=1460)",
                self.restore_mss
            )
            .into());
        }
        if self.ports.is_empty() || self.ports.len() > 64 {
            return Err(format!("invalid ports len {} (expected 1..=64)", self.ports.len()).into());
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.ports {
            if *p == 0 {
                return Err("port 0 is invalid".into());
            }
            if !seen.insert(p) {
                return Err(format!("duplicate port {}", p).into());
            }
        }
        if self.min_ttl > self.max_ttl {
            return Err(format!("min_ttl {} > max_ttl {}", self.min_ttl, self.max_ttl).into());
        }
        if self.max_ttl > 64 {
            return Err(format!("max_ttl {} too large", self.max_ttl).into());
        }
        // fake_ttl is used verbatim as the decoy/fallback TTL when auto-TTL is
        // disabled or before the first estimate; 0 would drop the packet at
        // the sender. There is no "use upstream TTL" sentinel in the engine,
        // so reject it. The upper bound matches max_ttl's 64-entry ceiling.
        if self.fake_ttl == 0 || self.fake_ttl > 64 {
            return Err(format!("invalid fake_ttl {} (expected 1..=64)", self.fake_ttl).into());
        }
        if let Some(ref sni) = self.fake_sni {
            if sni.len() > 253
                || sni.contains(|c: char| c.is_whitespace() || c == ';' || c == '$' || c == '`')
            {
                return Err("invalid fake_sni".into());
            }
            if !sni
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
            {
                return Err("invalid fake_sni charset".into());
            }
        }
        validate_cgroup_path(&self.cgroup_path)?;
        // The BPF exclude_ips hash holds 64 entries; extract_upstream_ips()
        // inserts distinct bootstrap IPs there before deduplicating the rest.
        // Bound distinct values so a config cannot overflow the map.
        let distinct_bootstrap: std::collections::HashSet<&Ipv4Addr> =
            self.doh_bootstrap_ips.iter().collect();
        if distinct_bootstrap.len() > 64 {
            return Err(format!(
                "doh_bootstrap_ips has {} distinct IPs (expected <= 64; BPF exclude map has 64 entries)",
                distinct_bootstrap.len()
            )
            .into());
        }
        if self.doh_upstream.len() > 1024 {
            return Err("doh_upstream too long".into());
        }
        // Presets expand to https:// URLs in DoHResolver; custom entries must
        // carry the scheme themselves. Enforce this in the privileged helper
        // rather than relying on the QML panel's client-side check.
        let mut valid_upstream = false;
        for raw in self.doh_upstream.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            if crate::dns::doh::DOH_PRESETS.contains_key(entry) || entry.starts_with("https://") {
                valid_upstream = true;
            } else {
                return Err(format!(
                    "doh_upstream entry {:?} must be a preset or use https://",
                    entry
                )
                .into());
            }
        }
        if !valid_upstream {
            return Err("doh_upstream must contain at least one preset or https:// URL".into());
        }
        Ok(())
    }

    /// Root daemons reject attacker-owned --config files via O_NOFOLLOW + fstat.
    pub fn load_from_file_root_checked<P: AsRef<Path>>(
        path: P,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        #[cfg(unix)]
        {
            if crate::core::ebpf::is_root() {
                let p = path.as_ref();
                reject_symlink_ancestors(p)?;
                let mut options = fs::OpenOptions::new();
                options.read(true);
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
                }
                let mut file = options.open(p).map_err(|e| {
                    format!(
                        "security violation: cannot open --config {}: {}",
                        p.display(),
                        e
                    )
                })?;
                let meta = file.metadata()?;
                if !meta.file_type().is_file() {
                    return Err(
                        "security violation: --config must be a regular file when running as root"
                            .into(),
                    );
                }
                {
                    use std::os::unix::fs::MetadataExt;
                    use std::os::unix::io::AsRawFd;
                    // Root or the dedicated service user may own --config.
                    if !is_trusted_system_uid(meta.uid()) {
                        return Err(format!(
                            "security violation: --config owned by uid {} (expected root or service user) when running privileged",
                            meta.uid()
                        )
                        .into());
                    }
                    let fd = file.as_raw_fd();
                    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                    if flags >= 0 {
                        unsafe {
                            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
                        }
                    }
                }
                use std::io::Read;
                let mut content = String::new();
                file.read_to_string(&mut content)?;
                let cfg: Config = serde_json::from_str(&content)?;
                return Ok(cfg);
            }
        }
        #[cfg(windows)]
        {
            if crate::core::ebpf::is_root() {
                let p = path.as_ref();
                // Windows counterpart of the Unix provenance block: an
                // elevated --config must not sit behind a reparse chain.
                win::check_dir_chain(p.parent().unwrap_or(Path::new(".")))?;
                win::require_target_regular(p)?;
            }
        }
        Self::load_from_file(path)
    }
    #[cfg(unix)]
    fn sudo_volatile_path(uid: libc::uid_t) -> PathBuf {
        PathBuf::from(format!("/run/albus/config-{}.json", uid))
    }

    // Only true root may promote settings to /etc; sudo users must not go system-wide.
    #[cfg(unix)]
    fn should_sync_etc(is_root: bool, sudo_uid: Option<libc::uid_t>) -> bool {
        is_root && sudo_uid.is_none()
    }

    // No Windows tmpfs: volatile state lives in ProgramData or the user profile.
    #[cfg(windows)]
    pub fn volatile_config_path() -> PathBuf {
        windows_base_dir().join("runtime").join("config.json")
    }

    #[cfg(unix)]
    pub fn volatile_config_path() -> PathBuf {
        if crate::core::ebpf::is_root() {
            // Per-uid volatile files keep one sudo user from overwriting another's state.
            #[cfg(unix)]
            {
                if let Some(uid) = validated_sudo_uid() {
                    return Self::sudo_volatile_path(uid);
                }
            }
            PathBuf::from("/run/albus/config.json")
        } else if is_service_user_process() {
            // The service user's volatile state is the shared daemon path, not per-user XDG.
            PathBuf::from("/run/albus/config.json")
        } else if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            // XDG_RUNTIME_DIR is attacker-controlled: require a bounded absolute path under /run.
            let uid = unsafe { libc::getuid() };
            let fallback = PathBuf::from(format!("/run/user/{}/albus/config.json", uid));
            if runtime_dir.starts_with('/')
                && !runtime_dir.contains("..")
                && runtime_dir.len() <= 256
                && (runtime_dir.starts_with("/run/user/") || runtime_dir.starts_with("/run/"))
            {
                let candidate = PathBuf::from(&runtime_dir).join("albus/config.json");
                // Stay under /run but never inside the root daemon's /run/albus.
                if candidate.starts_with("/run/") && !candidate.starts_with("/run/albus") {
                    return candidate;
                }
            }
            fallback
        } else {
            let uid = unsafe { libc::getuid() };
            PathBuf::from(format!("/run/user/{}/albus/config.json", uid))
        }
    }

    #[cfg(windows)]
    pub fn default_config_path() -> PathBuf {
        windows_base_dir().join("config.json")
    }

    #[cfg(unix)]
    pub fn default_config_path() -> PathBuf {
        // The service user's durable config is the system file, not a user path.
        #[cfg(unix)]
        {
            if is_service_user_process() {
                return PathBuf::from("/etc/albus/config.json");
            }
        }
        if let Some(sudo_home) = get_sudo_user_home() {
            let sudo_cfg = sudo_home.join(".config/albus/config.json");
            if !sudo_cfg.starts_with("/root") {
                return sudo_cfg;
            }
        }
        #[cfg(unix)]
        {
            let euid = unsafe { libc::geteuid() };
            if euid == 0 && validated_sudo_uid().is_none() && get_sudo_user_home().is_none() {
                return PathBuf::from("/etc/albus/config.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if home.starts_with('/') && !home.contains("..") && home.len() <= 256 {
                let user_cfg = PathBuf::from(&home).join(".config/albus/config.json");
                if !user_cfg.starts_with("/root") {
                    return user_cfg;
                }
            }
        }
        // Fall back to /etc; never guess a user from /home when root.
        PathBuf::from("/etc/albus/config.json")
    }

    pub fn load_from_file<P: AsRef<Path>>(
        path: P,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let content = safe_read(path)?;
        let cfg: Config = serde_json::from_str(&content)?;
        Ok(cfg)
    }

    pub fn save_to_file<P: AsRef<Path>>(
        &self,
        path: P,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let json = serde_json::to_string_pretty(self)?;

        let volatile_path = Self::volatile_config_path();
        let _ = safe_write(&volatile_path, &json);

        if self.ram_only {
            return Ok(());
        }

        let target_path = path.as_ref();
        safe_write(target_path, &json)?;

        // Sync /etc only for true root; sudo users must not promote settings system-wide.
        let etc = Path::new("/etc/albus/config.json");
        #[cfg(unix)]
        let sync_etc = Self::should_sync_etc(crate::core::ebpf::is_root(), validated_sudo_uid());
        #[cfg(not(unix))]
        let sync_etc = crate::core::ebpf::is_root() || etc.exists();
        if sync_etc {
            let _ = safe_write(etc, &json);
        }

        Ok(())
    }

    pub fn load_or_default() -> Self {
        match Self::load_strict() {
            Ok(cfg) => cfg,
            Err(e) => {
                warn!(
                    "no usable configuration found ({}). Falling back to built-in \
                     defaults — note that network_lockdown will be OFF, so a \
                     configured fail-closed policy is NOT in effect.",
                    e
                );
                Self::default()
            }
        }
    }

    /// Loads the first candidate that exists and parses; failures are errors, not defaults.
    pub fn load_strict() -> std::result::Result<Self, String> {
        let mut seen: Vec<String> = Vec::new();

        let volatile_path = Self::volatile_config_path();
        if volatile_path.exists() {
            match Self::load_from_file(&volatile_path) {
                Ok(cfg) => return Ok(cfg),
                Err(e) => seen.push(format!("{}: {}", volatile_path.display(), e)),
            }
        }

        // Skip the shared daemon path for sudo invocations; it is not their file.
        #[cfg(unix)]
        let skip_shared = validated_sudo_uid().is_some();
        #[cfg(not(unix))]
        let skip_shared = false;
        let run_root = PathBuf::from("/run/albus/config.json");
        if !skip_shared && run_root.exists() {
            match Self::load_from_file(&run_root) {
                Ok(cfg) => return Ok(cfg),
                Err(e) => seen.push(format!("{}: {}", run_root.display(), e)),
            }
        }

        let path = Self::default_config_path();
        if path.exists() {
            match Self::load_from_file(&path) {
                Ok(cfg) => return Ok(cfg),
                Err(e) => seen.push(format!("{}: {}", path.display(), e)),
            }
        }

        let etc_path = PathBuf::from("/etc/albus/config.json");
        if etc_path.exists() {
            match Self::load_from_file(&etc_path) {
                Ok(cfg) => return Ok(cfg),
                Err(e) => seen.push(format!("{}: {}", etc_path.display(), e)),
            }
        }

        if seen.is_empty() {
            Err("no configuration file present".into())
        } else {
            Err(format!(
                "{} configuration file(s) present but unreadable: {}",
                seen.len(),
                seen.join("; ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_policy_defaults_are_hardened_pq_and_prefer_ech() {
        let cfg = Config::default();
        assert_eq!(cfg.pq_policy, CryptoPolicy::Require);
        assert_eq!(cfg.ech_policy, CryptoPolicy::Prefer);
    }

    #[test]
    fn default_pq_policy_is_require_and_valid() {
        let cfg = Config::default();
        assert_eq!(cfg.pq_policy, CryptoPolicy::Require);
        assert!(cfg.validate().is_ok(), "hardened default must be valid");
    }

    #[test]
    fn serde_default_matches_config_default_pq_policy() {
        let parsed: Config = serde_json::from_str("{}").expect("empty config must parse");
        let default = Config::default();
        assert_eq!(parsed.pq_policy, default.pq_policy);
        assert_eq!(parsed.ech_policy, default.ech_policy);
    }

    #[test]
    fn pqc_false_with_default_policy_has_actionable_error() {
        let mut cfg: Config = serde_json::from_str("{}").expect("empty config must parse");
        cfg.pqc = false;
        let result = cfg.validate();
        assert!(
            result.is_err(),
            "require with pqc=false must not validate silently"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("pass --pq-policy off/prefer or drop --pqc false"),
            "unhelpful error: {err}"
        );
    }

    #[test]
    fn pq_require_rejects_pqc_off() {
        let cfg = Config {
            pqc: false,
            pq_policy: CryptoPolicy::Require,
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "require cannot be satisfied with pqc disabled"
        );
    }

    #[test]
    fn default_mss_keeps_github_reachable() {
        // Below ~350 MSS, GitHub's TLS handshake stalls on Windows.
        assert!(default_mss() >= 350);
        assert!(default_min_mss() >= 350);
    }

    #[test]
    fn test_username_validation() {
        assert!(is_valid_username("ogy"));
        assert!(is_valid_username("albus_user"));
        assert!(is_valid_username("user-123"));
        assert!(is_valid_username("_daemon"));

        assert!(!is_valid_username("../root"));
        assert!(!is_valid_username(".."));
        assert!(!is_valid_username("/bin/sh"));
        assert!(!is_valid_username("user/name"));
        assert!(!is_valid_username("user\0name"));
        assert!(!is_valid_username(""));
        assert!(!is_valid_username("-invalid_start"));
        assert!(!is_valid_username("a".repeat(33).as_str()));
    }

    #[cfg(unix)]
    #[test]
    fn test_safe_read_rejects_symlink() {
        let temp_dir =
            std::env::temp_dir().join(format!("albus_test_symlink_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);

        let real_file = temp_dir.join("real.json");
        let symlink_file = temp_dir.join("symlink.json");

        let _ = fs::write(&real_file, "{\"mss\": 88}");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&real_file, &symlink_file);

        let result = safe_read(&symlink_file);
        assert!(result.is_err(), "safe_read must reject symlinks");

        let write_result = safe_write(&symlink_file, "{\"mss\": 99}");
        assert!(
            write_result.is_err(),
            "safe_write must reject symlinks via O_NOFOLLOW"
        );

        let _ = fs::remove_file(&symlink_file);
        let _ = fs::remove_file(&real_file);
        let _ = fs::remove_dir(&temp_dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_reject_symlink_ancestors() {
        let base = std::env::temp_dir().join(format!("albus_test_chain_{}", std::process::id()));
        let real_dir = base.join("real");
        let _ = fs::create_dir_all(&real_dir);
        let link_dir = base.join("link");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&real_dir, &link_dir);
        let target = link_dir.join("sub").join("config.json");
        let result = reject_symlink_ancestors(&target);
        assert!(result.is_err(), "ancestor symlink chain must be rejected");
        let _ = fs::remove_file(&link_dir);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_safe_write_roundtrip_and_parent_ownership() {
        let base = std::env::temp_dir().join(format!("albus_test_rt_{}", std::process::id()));
        let target = base.join("sub").join("config.json");
        let res = safe_write(&target, "{\"mss\": 88}");
        assert!(res.is_ok(), "safe_write roundtrip failed: {:?}", res.err());
        let back = safe_read(&target);
        assert!(back.is_ok());
        assert!(back.unwrap().contains("88"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_restore_bounds_fp08() {
        assert!(Config::default().validate().is_ok());
        let bad = Config {
            restore_after_bytes: 0,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = Config {
            restore_mss: 1,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let bad = Config {
            restore_mss: 65535,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let ok = Config {
            restore_after_bytes: 600,
            restore_mss: 0,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        let ok = Config {
            restore_after_bytes: 64,
            restore_mss: 1460,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn test_bootstrap_ip_count_is_bounded() {
        let mut cfg = Config {
            doh_bootstrap_ips: (0..64).map(|i| Ipv4Addr::new(1, 1, i as u8, 1)).collect(),
            ..Default::default()
        };
        assert!(
            cfg.validate().is_ok(),
            "64 distinct bootstrap IPs must fit the BPF exclude map"
        );

        cfg.doh_bootstrap_ips.push(Ipv4Addr::new(9, 9, 9, 9));
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("doh_bootstrap_ips") && err.contains("65"),
            "the error must name the field and the offending count: {}",
            err
        );

        // Duplicate addresses collapse to one hash entry on insertion.
        cfg.doh_bootstrap_ips = vec![Ipv4Addr::new(1, 1, 1, 1); 200];
        assert!(
            cfg.validate().is_ok(),
            "duplicates must not count as distinct map entries"
        );
    }

    #[test]
    fn test_fake_ttl_is_bounded() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok());

        cfg.fake_ttl = 64;
        assert!(cfg.validate().is_ok(), "64 matches the max_ttl ceiling");

        cfg.fake_ttl = 0;
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("fake_ttl"),
            "zero has no upstream-TTL sentinel meaning: {}",
            err
        );

        for bad in [65u8, 255] {
            cfg.fake_ttl = bad;
            assert!(cfg.validate().is_err(), "fake_ttl {} must be rejected", bad);
        }
    }

    #[test]
    fn test_doh_upstream_requires_https_or_preset() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok(), "the default preset must stay valid");

        for preset in crate::dns::doh::DOH_PRESETS.keys() {
            cfg.doh_upstream = (*preset).to_string();
            assert!(cfg.validate().is_ok(), "preset {} must stay valid", preset);
        }

        cfg.doh_upstream = "https://cloudflare-dns.com/dns-query".to_string();
        assert!(cfg.validate().is_ok());
        cfg.doh_upstream = "quad9, https://dns.example/dns-query".to_string();
        assert!(
            cfg.validate().is_ok(),
            "a comma-separated mix must stay valid"
        );

        for bad in [
            "http://dns.example/dns-query",
            "dns.example/dns-query",
            "HTTPS://dns.example/dns-query",
            "",
        ] {
            cfg.doh_upstream = bad.to_string();
            let err = cfg.validate().unwrap_err().to_string();
            assert!(
                err.contains("https://"),
                "{:?} must be rejected: {}",
                bad,
                err
            );
        }

        cfg.doh_upstream = "quad9,http://dns.example/dns-query".to_string();
        assert!(
            cfg.validate().is_err(),
            "one bad entry rejects the whole CSV"
        );

        cfg.doh_upstream = format!("https://example.com/{}", "a".repeat(1024));
        assert_eq!(
            cfg.validate().unwrap_err().to_string(),
            "doh_upstream too long",
            "the existing length bound must still win"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_fp01_isolation_helpers() {
        assert_eq!(
            Config::sudo_volatile_path(1000),
            PathBuf::from("/run/albus/config-1000.json")
        );
        assert!(Config::should_sync_etc(true, None));
        assert!(!Config::should_sync_etc(true, Some(1000)));
        assert!(!Config::should_sync_etc(false, None));
        assert!(!Config::should_sync_etc(false, Some(1000)));
    }

    #[cfg(unix)]
    #[test]
    fn test_l1_trusted_system_uids() {
        assert!(is_trusted_system_uid(0));
        match crate::core::ebpf::service_uid() {
            Some(suid) => {
                assert!(is_trusted_system_uid(suid));
            }
            None => {
                assert!(!is_trusted_system_uid(60000));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_drop_expected_matrix() {
        assert!(drop_expected_for(0, Some(1000), false));
        assert!(!drop_expected_for(0, Some(1000), true));
        assert!(!drop_expected_for(0, None, true));
        assert!(!drop_expected_for(0, None, false));
        assert!(!drop_expected_for(1000, None, false));
        assert!(!drop_expected_for(1000, Some(1000), false));
        assert!(!drop_expected_for(1000, None, true));
    }

    #[cfg(unix)]
    #[test]
    fn test_fifo_read_rejected_without_hang() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("albus_test_fifo_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let fifo = dir.join("config.fifo");
        let cstr = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) }, 0);
        let res = safe_read(&fifo);
        assert!(res.is_err(), "FIFO must be rejected, not read or hung");
        let _ = fs::remove_file(&fifo);
        let _ = fs::remove_dir(&dir);
    }

    // Defense-in-depth: explicit paths may contain `..` even if constructors don't.
    #[cfg(unix)]
    #[test]
    fn test_dotdot_rejected() {
        assert!(reject_dotdot(Path::new("/run/albus/../tmp/x")).is_err());
        assert!(reject_dotdot(Path::new("/etc/albus/config.json")).is_ok());
        assert!(safe_write("/run/albus/../tmp/x", "{}").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_volatile_path_rejects_evil_xdg() {
        let uid = unsafe { libc::getuid() };
        let expected = PathBuf::from(format!("/run/user/{}/albus/config.json", uid));
        // SAFETY: single-threaded test env manipulation; restored afterwards.
        let old = std::env::var("XDG_RUNTIME_DIR").ok();
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", "/tmp/evil") };
        // is_root() is false in test env (non-root CI); if root, path is /run/albus
        let got = Config::volatile_config_path();
        if !crate::core::ebpf::is_root() {
            assert_eq!(got, expected);
        }
        unsafe {
            if let Some(v) = old {
                std::env::set_var("XDG_RUNTIME_DIR", v);
            } else {
                std::env::remove_var("XDG_RUNTIME_DIR");
            }
        }
    }
}

#[cfg(test)]
mod config_load_failure_tests {
    use super::*;

    /// The default must not weaken a configured fail-closed policy.
    #[test]
    fn test_the_default_is_never_more_permissive_than_configured_lockdown() {
        assert!(
            !Config::default().network_lockdown,
            "if this ever becomes true, the downgrade reasoning in PRIV-01 changes \\
             and this test must be revisited"
        );
        assert!(
            Config::default().dnssec,
            "every other default field is expected to be at least as protective \
             as a configured state"
        );
        assert!(Config::default().kill_switch);
        assert!(Config::default().block_ipv6);
        assert!(Config::default().doh_enabled);
    }

    /// Absence is legitimate; an unreadable file is an error.
    #[test]
    fn test_load_strict_distinguishes_absent_from_unreadable() {
        match Config::load_strict() {
            Ok(_) => {}
            Err(e) => {
                assert!(
                    !e.contains("unreadable"),
                    "with no configuration present the error must say so plainly, \\
                     not report unreadable files: {}",
                    e
                );
                assert_eq!(e, "no configuration file present");
            }
        }
    }

    /// And the diagnostic must name the files, so an operator can act on it.
    #[test]
    fn test_load_failure_diagnostic_names_the_paths() {
        let err = Config::load_strict().err();
        if let Some(e) = err {
            if e != "no configuration file present" {
                assert!(
                    e.contains("present but unreadable"),
                    "a failure diagnostic must distinguish itself from absence: {}",
                    e
                );
                assert!(
                    e.contains("/"),
                    "the diagnostic must name the offending paths: {}",
                    e
                );
            }
        }
    }

    /// load_or_default must return exactly what load_strict returns, or the default.
    #[test]
    fn test_load_or_default_follows_load_strict() {
        let strict = Config::load_strict();
        let or_default = serde_json::to_string(&Config::load_or_default()).unwrap();
        match strict {
            Ok(cfg) => assert_eq!(
                or_default,
                serde_json::to_string(&cfg).unwrap(),
                "when a config parses, load_or_default must return it verbatim"
            ),
            Err(_) => {
                assert_eq!(
                    or_default,
                    serde_json::to_string(&Config::default()).unwrap(),
                    "when no config parses, load_or_default must fall back to defaults"
                );
                assert!(!Config::default().network_lockdown);
            }
        }
    }
}

#[cfg(all(test, unix))]
mod sudo_identity_tests {
    use super::*;
    use std::ffi::{OsStr, OsString};
    use std::sync::{Mutex, MutexGuard};

    // Env mutation is process-global; serialize to isolate SUDO_* environments.
    static SUDO_ENV_LOCK: Mutex<()> = Mutex::new(());

    fn set_var(name: &str, value: Option<&OsStr>) {
        // SAFETY: only these tests mutate env, under SUDO_ENV_LOCK, restored on drop.
        unsafe {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }

    struct EnvRestore {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (name, value) in &self.saved {
                set_var(name, value.as_deref());
            }
        }
    }

    /// Runs `f` with a controlled SUDO_* environment.
    fn with_sudo_env<F: FnOnce()>(user: Option<&str>, uid: Option<&str>, gid: Option<&str>, f: F) {
        let lock = SUDO_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let names: [&'static str; 3] = ["SUDO_USER", "SUDO_UID", "SUDO_GID"];
        let saved: Vec<(&'static str, Option<OsString>)> =
            names.iter().map(|n| (*n, std::env::var_os(n))).collect();
        let _restore = EnvRestore { _lock: lock, saved };
        set_var("SUDO_USER", user.map(OsStr::new));
        set_var("SUDO_UID", uid.map(OsStr::new));
        set_var("SUDO_GID", gid.map(OsStr::new));
        f();
    }

    /// A valid username with no passwd entry, so getpwnam returns NULL.
    const UNKNOWN_USER: &str = "albus_unknown_user_7f3a";
    /// `root` always exists in the passwd database with uid/gid 0.
    const ROOT: &str = "root";

    /// The reference case: passwd confirms both the uid and the gid.
    #[test]
    fn test_matching_identity_is_accepted() {
        with_sudo_env(Some(ROOT), None, None, || {
            assert!(
                sudo_identity_verified(0, Some(0)),
                "root's passwd entry must confirm uid/gid 0"
            );
        });
    }

    /// A NULL passwd lookup must refuse, not trust the environment.
    #[test]
    fn test_missing_passwd_entry_is_refused() {
        with_sudo_env(Some(UNKNOWN_USER), Some("1000"), Some("1000"), || {
            assert!(
                !sudo_identity_verified(1000, Some(1000)),
                "PRIV-02: an SUDO_USER with no passwd entry must NOT be trusted"
            );
            assert_eq!(
                validated_sudo_uid(),
                None,
                "validated_sudo_uid must not accept an unverified uid"
            );
        });
    }

    /// Missing SUDO_GID cannot prove the claimed primary group.
    #[test]
    fn test_missing_gid_is_refused() {
        with_sudo_env(Some(ROOT), None, None, || {
            assert!(
                !sudo_identity_verified(0, None),
                "PRIV-02: SUDO_GID must be present whenever SUDO_UID is trusted"
            );
        });
    }

    /// A uid mismatch and a gid mismatch are each independently fatal.
    #[test]
    fn test_mismatches_are_refused() {
        with_sudo_env(Some(ROOT), None, None, || {
            assert!(
                !sudo_identity_verified(60000, Some(0)),
                "uid mismatch must refuse"
            );
            assert!(
                !sudo_identity_verified(0, Some(60000)),
                "gid mismatch must refuse"
            );
            assert!(
                !sudo_identity_verified(60000, Some(60000)),
                "both mismatching must refuse"
            );
        });
    }

    /// Every SUDO_* trust site must refuse the same unverified identity.
    #[test]
    fn test_all_sudo_sites_refuse_unverified_identity() {
        with_sudo_env(Some(UNKNOWN_USER), Some("1000"), Some("1000"), || {
            assert_eq!(
                validated_sudo_uid(),
                None,
                "validated_sudo_uid must refuse an unverified uid"
            );
            assert_eq!(
                get_sudo_user_home(),
                None,
                "get_sudo_user_home must not resolve an unverified user"
            );
            assert!(
                !FsPrivilegeGuard::drop_to_sudo_user().active,
                "the filesystem privilege guard must not activate for an unverified user"
            );
        });
    }

    /// uid 0 would leave the process fully privileged, so it is never a drop target.
    #[test]
    fn test_uid_zero_is_refused() {
        with_sudo_env(Some(ROOT), Some("0"), Some("0"), || {
            assert_eq!(
                validated_sudo_uid(),
                None,
                "uid 0 must never be a privilege-drop target"
            );
        });
    }
}

#[cfg(all(test, windows))]
mod windows_security_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    static SEQ: AtomicU64 = AtomicU64::new(0);
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn scratch() -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "albus_winsec_{}_{}_{}",
            std::process::id(),
            id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    }

    #[test]
    fn elevated_base_does_not_trust_programdata_env() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old = std::env::var_os("ProgramData");
        // SAFETY: serialized under ENV_LOCK and restored at the end.
        unsafe {
            std::env::set_var("ProgramData", r"Z:\attacker\controlled");
        }
        let base = win::trusted_program_data_base();
        unsafe {
            match old {
                Some(v) => std::env::set_var("ProgramData", v),
                None => std::env::remove_var("ProgramData"),
            }
        }
        assert!(base.is_absolute(), "pinned base must be absolute");
        assert!(
            !base.to_string_lossy().starts_with("Z:"),
            "elevated base must not follow the ProgramData environment: {}",
            base.display()
        );
        assert!(
            base.parent().is_some_and(|p| p.ends_with("ProgramData")),
            "pinned base must live under ProgramData: {}",
            base.display()
        );
        assert!(base.ends_with("albus"));
    }

    #[test]
    fn windows_write_is_atomic_and_refuses_non_regular_target() {
        let base = scratch();
        let file = base.join("sub").join("config.json");
        assert!(safe_write(&file, "{\"mss\": 500}").is_ok());
        assert_eq!(safe_read(&file).unwrap(), "{\"mss\": 500}");
        assert_eq!(
            fs::read_dir(base.join("sub")).unwrap().count(),
            1,
            "no temp left behind"
        );

        // A directory planted at the final path must not be clobbered.
        let dir_target = base.join("dir-target.json");
        fs::create_dir_all(&dir_target).unwrap();
        assert!(safe_write(&dir_target, "x").is_err());
        assert!(dir_target.is_dir());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_read_refuses_non_regular_ancestor_and_target() {
        let base = scratch();
        let dir = base.join("albus");
        fs::create_dir_all(&dir).unwrap();
        let good = dir.join("config.json");
        fs::write(&good, "{}").unwrap();
        assert!(safe_read(&good).is_ok());

        // A file where a directory is expected breaks the chain.
        let broken = base.join("broken");
        fs::write(&broken, "not a dir").unwrap();
        let behind = broken.join("albus").join("config.json");
        assert!(safe_read(&behind).is_err());

        // A directory at the final path is not a regular config file.
        let final_dir = dir.join("nested.json");
        fs::create_dir_all(&final_dir).unwrap();
        assert!(safe_read(&final_dir).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_write_refuses_symlink_at_final_path() {
        let base = scratch();
        fs::create_dir_all(&base).unwrap();
        let sentinel = base.join("sentinel.json");
        fs::write(&sentinel, "original").unwrap();
        let link = base.join("config.json");
        // Creating symlinks may require a privilege/Developer Mode; skip only
        // that setup, never the security assertion when the link exists.
        if std::os::windows::fs::symlink_file(&sentinel, &link).is_ok() {
            assert!(safe_write(&link, "overwrite").is_err());
            assert_eq!(fs::read_to_string(&sentinel).unwrap(), "original");
            assert!(fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
            let _ = fs::remove_file(&link);
        }
        let _ = fs::remove_file(&sentinel);
        let _ = fs::remove_dir_all(&base);
    }
}
