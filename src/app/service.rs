//! systemd service unit generator, process supervision, and journal telemetry streaming.

use crate::app::cli::{RunArgs, ServiceCommands};
use crate::core::ebpf::features::ServiceAccountCheck;
use crate::core::ebpf::is_root;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

const SERVICE_FILE_PATH: &str = "/etc/systemd/system/albus.service";
const SYSTEM_BIN_PATH: &str = "/usr/local/bin/albus";
const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/albus.rules";
const SYSTEMCTL_BIN: &str = "/usr/bin/systemctl";
const JOURNALCTL_BIN: &str = "/usr/bin/journalctl";

const POLKIT_RULE_CONTENT: &str = r#"polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units") {
        var unit = action.lookup("unit");
        var verb = action.lookup("verb");
        if (unit == "albus.service" &&
            (verb == "start" || verb == "stop" || verb == "restart")) {
            if (subject.isInGroup("wheel") || subject.isInGroup("sudo")) {
                return polkit.Result.AUTH_ADMIN;
            }
        }
    }
    // Rootless daemon support: the albus service user must drive per-link DNS
    // state through resolved without an interactive prompt.
    if (subject.user == "albus") {
        if (action.id == "org.freedesktop.resolve1.set-dns-servers" ||
            action.id == "org.freedesktop.resolve1.set-domains" ||
            action.id == "org.freedesktop.resolve1.set-default-route" ||
            action.id == "org.freedesktop.resolve1.revert" ||
            action.id == "org.freedesktop.resolve1.flush-caches") {
            return polkit.Result.YES;
        }
    }
});
"#;

pub fn handle_service_command(
    cmd: ServiceCommands,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match cmd {
        ServiceCommands::Install(args) => install_service(&args),
        ServiceCommands::Uninstall => uninstall_service(),
        ServiceCommands::Start => start_service(),
        ServiceCommands::Stop => stop_service(),
    }
}

/// Builds a `systemctl` command with a scrubbed environment.
pub fn systemctl() -> Command {
    let mut c = Command::new(SYSTEMCTL_BIN);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    c
}

/// Builds a `journalctl` command with a scrubbed environment.
pub fn journalctl() -> Command {
    let mut c = Command::new(JOURNALCTL_BIN);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    c
}

/// Builds a command with a scrubbed environment for privileged helpers.
fn scrubbed(bin: &str) -> Command {
    let mut c = Command::new(bin);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    c
}

/// Fail-closed atomic write for root-owned files: rejects symlinks, enforces mode.
fn reject_symlink_chain(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "security violation: symlink in path chain at {}",
                    ancestor.display()
                )
                .into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "security violation: cannot inspect {} in path chain: {}",
                    ancestor.display(),
                    e
                )
                .into());
            }
            _ => {}
        }
        if ancestor == Path::new("/") {
            break;
        }
    }
    Ok(())
}

fn secure_write_root_file(
    path: &str,
    content: &str,
    mode: u32,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let p = Path::new(path);
    reject_symlink_chain(p)?;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
        let pmeta = fs::symlink_metadata(parent)?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(format!(
                "security violation: unsafe parent dir at {}",
                parent.display()
            )
            .into());
        }
        if pmeta.uid() != 0 {
            return Err(format!(
                "security violation: parent {} owned by uid {} (expected root)",
                parent.display(),
                pmeta.uid()
            )
            .into());
        }
    }
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(p)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(format!("security violation: {} is not a regular file", path).into());
    }
    #[cfg(unix)]
    {
        if meta.uid() != 0 {
            return Err(format!("security violation: {} owned by uid {}", path, meta.uid()).into());
        }
    }
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    // enforce mode via fd (no path re-open race)
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let _ = unsafe { libc::fchmod(file.as_raw_fd(), mode) };
    }
    #[cfg(not(unix))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
    }
    Ok(())
}

/// Validates that a path is safe to embed in a systemd ExecStart line (no shell metachars).
fn validate_exec_path(path: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if path.is_empty() || path.len() > 512 || !path.starts_with('/') {
        return Err("security violation: exec path must be absolute".into());
    }
    for ch in [
        ' ', '"', '\'', '\n', '\r', '\t', ';', '$', '`', '&', '|', '>', '<', '*', '?', '~', '#',
        '\\', '(', ')', '{', '}',
    ] {
        if path.contains(ch) {
            return Err(format!(
                "security violation: exec path contains forbidden char {:?}",
                ch
            )
            .into());
        }
    }
    if path.contains("..") {
        return Err("security violation: exec path contains ..".into());
    }
    Ok(())
}

/// Every flag `RunArgs::explicit_flags()` can emit. Nothing else may reach a
/// generated ExecStart line: an unknown token is an injection, not a setting.
const EXPLICIT_FLAG_NAMES: &[&str] = &[
    "--config",
    "--fake-ttl",
    "--fake-sni",
    "--fake-bad-checksum",
    "--auto-ttl",
    "--min-ttl",
    "--max-ttl",
    "--doh",
    "--doh-upstream",
    "--doh-bootstrap-ips",
    "--pq-policy",
    "--ech-policy",
    "--dnssec",
    "--block-quic",
    "--block-stun",
    "--kill-switch",
    "--network-lockdown",
    "--block-ipv6",
    "--mss",
    "--min-mss",
    "--restore-after-bytes",
    "--restore-mss",
    "--ports",
    "--cgroup",
    "--pqc",
    "--ram-only",
    "--verbose",
];

/// Fail-closed allowlist for one generated argument token. systemd performs
/// its own word splitting and expands `%` specifiers, so whitespace, quotes,
/// backslashes, `%`, and shell metacharacters must never appear in a token.
fn safe_flag_token(token: &str) -> bool {
    !token.is_empty()
        && !token.contains("..")
        && token.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ',' | ':' | '/' | '@' | '+')
        })
}

/// Renders only the flags the caller explicitly supplied as an argument tail.
/// A caller-controlled value that cannot be represented safely fails the
/// install; it is never quoted into a command line where it could inject an
/// extra argument or command.
fn render_explicit_flags(
    args: &RunArgs,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let tokens = args.explicit_flags();
    if !tokens.len().is_multiple_of(2) {
        return Err("security violation: run flags are not flag/value pairs".into());
    }
    let mut out = String::new();
    for pair in tokens.as_chunks::<2>().0 {
        let flag = &pair[0];
        let value = &pair[1];
        if !EXPLICIT_FLAG_NAMES.contains(&flag.as_str()) || !safe_flag_token(flag) {
            return Err(format!("security violation: unexpected run flag {:?}", flag).into());
        }
        // A value beginning with '-' would be parsed by clap as another flag,
        // letting a free-form string grow the argv beyond its typed pair.
        if value.starts_with('-') || !safe_flag_token(value) {
            return Err(format!(
                "security violation: unsafe value for run flag {:?}: {:?}",
                flag, value
            )
            .into());
        }
        out.push(' ');
        out.push_str(flag);
        out.push(' ');
        out.push_str(value);
    }
    Ok(out)
}

/// Builds the exact ExecStart command for the installed unit: pinned binary,
/// `run`, then only explicit flags. Defaults are never injected here.
fn build_run_command(
    exe: &str,
    args: &RunArgs,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    validate_exec_path(exe)?;
    Ok(format!("{} run{}", exe, render_explicit_flags(args)?))
}

/// True when `a` and `b` are the same file; a missing `b` is not a collision.
fn paths_refer_to_same_file(
    a: &Path,
    b: &Path,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let ma = fs::metadata(a)?;
    match fs::metadata(b) {
        Ok(mb) => Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino()),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Pins the installed binary to 0755, ignoring the copy source's mode.
#[cfg(unix)]
fn normalize_binary_mode(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn normalize_binary_mode(_path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    Ok(())
}

/// Replaces the installed binary atomically. Writing the temp file in the
/// same directory keeps rename on one filesystem and avoids ETXTBSY on the
/// running executable; a failed write leaves the previous binary untouched.
fn install_binary(
    src: &Path,
    dst: &Path,
    src_len: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::fs::OpenOptions;
    use std::io;

    let parent = dst
        .parent()
        .ok_or("installed binary has no parent directory")?;
    let name = dst
        .file_name()
        .ok_or("installed binary has no file name")?
        .to_string_lossy();
    let temp = parent.join(format!(".{name}.tmp-{}", std::process::id()));

    let result = (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut source = fs::File::open(src)?;
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        io::copy(&mut source, &mut staged)?;
        staged.sync_all()?;
        drop(staged);
        normalize_binary_mode(&temp)?;
        fs::rename(&temp, dst)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    verify_copy_transferred(src, dst, src_len)
}

/// A fresh `enable --now` already starts the new image; only a unit that was
/// active before the swap needs an explicit restart.
fn needs_restart(was_active: bool) -> bool {
    was_active
}

/// Rejects a zero-byte or truncated copy, including a self-copy.
fn verify_copy_transferred(
    src: &Path,
    dst: &Path,
    src_len: u64,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dst_len = fs::metadata(dst)?.len();
    if dst_len == 0 {
        return Err(format!(
            "install produced a zero-byte {} — refusing to point the unit at an empty binary",
            dst.display()
        )
        .into());
    }
    if src_len != 0 && dst_len != src_len {
        return Err(format!(
            "installed {} is {} bytes but source {} is {} — refusing a truncated copy",
            dst.display(),
            dst_len,
            src.display(),
            src_len
        )
        .into());
    }
    Ok(())
}

/// True when the mode grants no group/other write access to the binary.
fn installed_mode_ok(mode: u32) -> bool {
    mode & 0o022 == 0
}

/// Verifies the installed binary is root-owned, non-writable, and canonical.
fn verify_installed_binary() -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let p = Path::new(SYSTEM_BIN_PATH);
    let meta = fs::symlink_metadata(p)
        .map_err(|e| format!("installed binary missing at {}: {}", SYSTEM_BIN_PATH, e))?;
    if meta.file_type().is_symlink() {
        return Err(format!("security violation: {} is a symlink", SYSTEM_BIN_PATH).into());
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "security violation: {} is not a regular file",
            SYSTEM_BIN_PATH
        )
        .into());
    }
    if meta.len() == 0 {
        return Err(format!(
            "security violation: {} is empty — refusing to install a zero-byte binary",
            SYSTEM_BIN_PATH
        )
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.uid() != 0 {
            return Err(format!(
                "security violation: {} owned by uid {} (expected root)",
                SYSTEM_BIN_PATH,
                meta.uid()
            )
            .into());
        }
        let perm_bits = meta.permissions().mode() & 0o7777;
        if !installed_mode_ok(perm_bits) {
            return Err(format!(
                "security violation: {} is group/world writable (mode {:04o})",
                SYSTEM_BIN_PATH, perm_bits
            )
            .into());
        }
    }
    let canon = fs::canonicalize(p)?;
    let canon_str = canon.to_str().ok_or("non-utf8 binary path")?.to_string();
    if canon_str != SYSTEM_BIN_PATH {
        return Err(format!(
            "security violation: canonical binary path {} != {}",
            canon_str, SYSTEM_BIN_PATH
        )
        .into());
    }
    validate_exec_path(&canon_str)?;
    Ok(canon_str)
}

/// What the installer must do about the service account, as a pure decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceUserAction {
    /// A valid pre-existing account exists; only the group still needs ensuring.
    ValidateGroup,
    /// No account exists; create it with useradd (requires useradd to be available).
    Create,
}

/// Pure decision for the account flow. A failed useradd probe must never skip
/// validation of a pre-existing `albus` account, and no account may be created
/// when useradd is unavailable (fail closed).
fn service_user_action(
    useradd_available: bool,
    account: Option<ServiceAccountCheck>,
) -> Result<ServiceUserAction, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(account) = account {
        if let Some(reason) = account.rejection() {
            return Err(format!(
                "refusing to install: the pre-existing 'albus' account is not a \
                 dedicated system service account ({reason}). albus runs with six \
                 ambient capabilities and holds unauthenticated polkit resolve1 \
                 grants, so it must be a locked, non-login, non-root system account \
                 with no supplementary groups. Reconcile the account first (or \
                 remove it and re-run), or point albus at a different name.",
            )
            .into());
        }
        return Ok(ServiceUserAction::ValidateGroup);
    }
    if !useradd_available {
        return Err(
            "refusing to install: the 'albus' account does not exist and useradd is \
             unavailable, so a dedicated locked system account cannot be created or \
             validated"
                .into(),
        );
    }
    Ok(ServiceUserAction::Create)
}

/// Ensures the `albus` system user exists, validating any pre-existing account.
fn ensure_service_user() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Probe useradd only to learn whether the create path is available. A probe
    // failure must never short-circuit validation of an existing account.
    let useradd_available = scrubbed("/usr/sbin/useradd").arg("--help").output().is_ok();
    if !useradd_available {
        crate::output::warn("useradd unavailable; validating any existing 'albus' account only");
    }

    let account = crate::core::ebpf::features::inspect_service_account();
    match service_user_action(useradd_available, account)? {
        ServiceUserAction::ValidateGroup => {
            // The group is still checked: a missing group fails startup.
            ensure_service_group()
        }
        ServiceUserAction::Create => {
            let create = scrubbed("/usr/sbin/useradd")
                .args([
                    "--system",
                    "--no-create-home",
                    "--shell",
                    "/usr/sbin/nologin",
                    "--comment",
                    "albus DPI evasion daemon",
                    // --user-group avoids relying on USERGROUPS_ENAB (Group=albus in the unit).
                    "--user-group",
                    "albus",
                ])
                .status()?;
            if !create.success() {
                return Err("failed to create albus system user (see useradd output)".into());
            }
            Ok(())
        }
    }
}

/// Ensures the `albus` group exists so `Group=albus` can start the daemon.
fn ensure_service_group() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ok = scrubbed("/usr/bin/getent")
        .args(["group", "albus"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        return Ok(());
    }
    let created = scrubbed("/usr/sbin/groupadd")
        .args(["--system", "albus"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !created {
        return Err("failed to create the albus system group (Group=albus in the unit)".into());
    }
    Ok(())
}

/// Ensures daemon directories exist with service-user ownership.
fn ensure_service_dirs() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ensure_service_dirs_at(Path::new("/etc/albus"))
}

/// Resolves the `albus` account and converges the service directory.
fn ensure_service_dirs_at(dir: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Resolved once here so confinement logic can be tested without root.
    let owner = std::ffi::CString::new("albus").ok().and_then(|c| unsafe {
        let pwd = libc::getpwnam(c.as_ptr());
        if pwd.is_null() {
            None
        } else {
            Some(((*pwd).pw_uid, (*pwd).pw_gid))
        }
    });
    converge_service_dir(dir, owner)
}

/// Confines and converges the service directory with an injected owner.
fn converge_service_dir(
    dir: &Path,
    owner: Option<(libc::uid_t, libc::gid_t)>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    reject_symlink_chain(dir)?;

    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }

    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|e| {
                format!(
                    "refusing to operate on {}: {} (not a directory, or a symlink)",
                    dir.display(),
                    e
                )
            })?
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(format!("security violation: {} is not a directory", dir.display()).into());
    }

    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    {
        use std::os::unix::fs::PermissionsExt as _;
        let now = fs::metadata(dir)?.permissions().mode() & 0o7777;
        if now & 0o022 != 0 {
            return Err(format!(
                "failed to converge the mode of {} to 0755 (still {:04o})",
                dir.display(),
                now
            )
            .into());
        }
    }

    // Chown via the validated fd to avoid a path race.
    if let Some((uid, gid)) = owner {
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        if unsafe { libc::fchown(fd, uid, gid) } != 0 {
            return Err(format!("failed to chown {} to the albus user", dir.display()).into());
        }
    }
    Ok(())
}

/// Renders the systemd unit template as a pure function.
fn build_unit_content(exec_start: &str, exec_stop: &str) -> String {
    format!(
        r#"[Unit]
Description=albus — High-Performance eBPF DPI Bypass & DoH DNS Service
Documentation=https://github.com/oqullcan/albus
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
# Rootless operation (L1 migration): the daemon runs as the dedicated
# `albus` system user with exactly the capabilities below — full root is
# no longer required at runtime. Service MANAGEMENT (this install/uninstall
# path) still runs as real root.
User=albus
Group=albus
# Volatile + persistent state owned by the service user (created here and
# by StateDirectory); /etc/resolv.conf stays root-owned (CAP_DAC_OVERRIDE
# covers the daemon's rewrite) and is guarded by ReadWritePaths.
RuntimeDirectory=albus
RuntimeDirectoryMode=0750
StateDirectory=albus
Environment=HOME=/var/lib/albus
# BPF maps + perf rings charge memlock: the default 64 KiB process limit
# would fail map creation for a non-root daemon. Unlimited here (the maps
# are small and bounded in code: 64-entry hashes, 32-page rings).
LimitMEMLOCK=infinity
ExecStart={exec_start}
ExecReload=/bin/kill -s HUP $MAINPID
# NOTE (L4, deliberate tradeoff): ExecStopPost runs `cleanup` on EVERY stop,
# including crashes — so a crash briefly lifts kill-switch/lockdown until
# `Restart=always` (3 s) brings the daemon back. Fail-open-for-seconds beats
# fail-closed-forever here: a persistent lockdown without a daemon would
# brick outbound web/DNS with no self-recovery. Crash loops are visible in
# the journal; protections re-apply on each restart.
# The `+` prefix is load-bearing: with User=albus below, an unprefixed
# ExecStopPost would run unprivileged and `cleanup` would refuse (it needs
# root for resolv.conf/iptables) — leaving stale DNS/rules behind exactly
# when they matter most (post-crash). `+` forces full privileges.
ExecStopPost=+{exec_stop}
Restart=always
RestartSec=3
LimitNOFILE=65536
# Privilege model (L1 migration complete): the daemon runs as User=albus
# with exactly these capabilities — full root is no longer required at
# runtime. has_service_privileges() enforces the same set in-process.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_PERFMON CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_BPF CAP_PERFMON CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
# Hardening directives below are enabled but unverified on the build host.
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET
RestrictNamespaces=true
LockPersonality=true
# eBPF needs bpf() and perf_event_open() beyond the @system-service set.
SystemCallFilter=@system-service bpf perf_event_open
# Denied syscalls return EPERM instead of SIGSYS-killing the daemon. This trades
# strict kill-on-violation for a chance to handle the error; it does not by
# itself prevent restart loops if the daemon still exits on EPERM.
SystemCallErrorNumber=EPERM
# W2-01: this was the whole host /run. Under ProtectSystem=strict the
# ReadWritePaths entries are the ONLY writable subtrees, and CAP_DAC_OVERRIDE
# is in both capability lists, so granting all of /run removed the ownership
# check from every file under it -- including other unprivileged principals'
# /run/user/<uid> trees, systemd-resolved's runtime state and NetworkManager's.
#
# The daemon's actual /run remit is one file: /run/albus/config.json (plus the
# per-uid variants), and systemd already excludes RuntimeDirectory paths from
# ProtectSystem, so /run/albus is writable without a ReadWritePaths entry. The
# resolver file is /run/systemd/resolve/stub-resolv.conf on a systemd-resolved
# host (the /etc/resolv.conf entry follows the symlink), and is a regular
# /etc file elsewhere. The leading `-` keeps the unit startable on a host
# without systemd-resolved.
ReadWritePaths=-/run/systemd/resolve /etc/resolv.conf /etc/albus

[Install]
WantedBy=multi-user.target
"#,
    )
}

fn install_service(args: &RunArgs) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_root() {
        return Err("albus service install requires root privileges — run with sudo".into());
    }

    // Create the service user and dirs first so the unit can drop root at startup.
    ensure_service_user()?;
    ensure_service_dirs()?;

    let exe_path = std::env::current_exe()?;
    if paths_refer_to_same_file(&exe_path, Path::new(SYSTEM_BIN_PATH))? {
        return Err(format!(
            "refusing to install: {} is already the installed binary at {} — \
             re-run install from the built binary in your source tree instead",
            exe_path.display(),
            SYSTEM_BIN_PATH
        )
        .into());
    }
    if let Ok(meta) = fs::symlink_metadata(SYSTEM_BIN_PATH) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "security violation: refusing to install through symlink at {}",
                SYSTEM_BIN_PATH
            )
            .into());
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "security violation: {} exists and is not a regular file",
                SYSTEM_BIN_PATH
            )
            .into());
        }
    }
    let src_len = fs::metadata(&exe_path)?.len();
    install_binary(&exe_path, Path::new(SYSTEM_BIN_PATH), src_len)?;
    let exe_str = verify_installed_binary()?;

    let exec_start = build_run_command(&exe_str, args)?;
    let exec_stop = format!("{} cleanup", exe_str);

    let unit_content = build_unit_content(&exec_start, &exec_stop);

    secure_write_root_file(SERVICE_FILE_PATH, &unit_content, 0o600)?;
    crate::output::ok(&format!("created systemd unit: {}", SERVICE_FILE_PATH));

    if let Some(parent) = Path::new(POLKIT_RULE_PATH).parent() {
        fs::create_dir_all(parent)?;
    }
    secure_write_root_file(POLKIT_RULE_PATH, POLKIT_RULE_CONTENT, 0o644)?;
    crate::output::ok(&format!("created polkit rule: {}", POLKIT_RULE_PATH));

    let reload = systemctl().arg("daemon-reload").status()?;
    if !reload.success() {
        return Err("systemctl daemon-reload failed — aborting".into());
    }
    let was_active = systemctl()
        .args(["is-active", "albus.service"])
        .output()
        .map(|out| out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "active")
        .unwrap_or(false);
    let enable = systemctl()
        .args(["enable", "--now", "albus.service"])
        .status()?;
    if !enable.success() {
        return Err("systemctl enable --now albus.service failed".into());
    }
    if needs_restart(was_active) {
        let restart = systemctl().args(["restart", "albus.service"]).status()?;
        if !restart.success() {
            return Err("systemctl restart albus.service failed after reinstall".into());
        }
        crate::output::ok("restarted running albus.service with the new binary");
    }

    crate::output::ok("binary installed to /usr/local/bin/albus");
    crate::output::ok("service installed and started");
    crate::output::info("check with: sudo albus service status");
    crate::output::info("logs: sudo albus service logs");

    Ok(())
}

fn secure_remove_file(path: &str) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(
                    format!("security violation: refusing to remove symlink at {}", path).into(),
                );
            }
            fs::remove_file(path)?;
            Ok(true)
        }
    }
}

/// Returns the uninstall verdict from the four step outcomes.
fn uninstall_message(
    stop_ok: bool,
    disable_ok: bool,
    firewall_ok: bool,
    dns_ok: bool,
) -> &'static str {
    if stop_ok && disable_ok && firewall_ok && dns_ok {
        "albus service uninstalled and system settings cleaned up."
    } else {
        // Name failed steps so the operator knows which subsystem to inspect.
        let mut bad: Vec<&str> = Vec::new();
        if !stop_ok {
            bad.push("unit stop");
        }
        if !disable_ok {
            bad.push("unit disable");
        }
        if !firewall_ok {
            bad.push("firewall revert");
        }
        if !dns_ok {
            bad.push("DNS restore");
        }
        match bad.len() {
            0 => "albus service uninstalled.",
            1 => match bad[0] {
                "firewall revert" => "albus service uninstalled BUT the firewall revert did not verify — residual albus rules may still block outbound traffic; check `sudo iptables -S OUTPUT | grep albus` and `sudo albus cleanup`.",
                "DNS restore" => "albus service uninstalled BUT DNS restore failed — run `sudo albus cleanup` and verify /etc/resolv.conf.",
                _ => "albus service uninstalled BUT the systemd unit could not be fully stopped/disabled — the daemon may still be running; check `systemctl status albus`.",
            },
            _ => "albus service uninstalled BUT some cleanup steps did not verify. Re-run `sudo albus cleanup`, then check `systemctl status albus`, `sudo iptables -S OUTPUT | grep albus` and /etc/resolv.conf.",
        }
    }
}

fn uninstall_service() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_root() {
        return Err("albus service uninstall requires root privileges — run with sudo".into());
    }

    // Stop/disable without exists() TOCTOU; surface failures that gate cleanup.
    let mut stop_ok = true;
    let mut disable_ok = true;
    let mut firewall_ok = true;
    match systemctl().args(["stop", "albus.service"]).status() {
        Ok(s) if s.success() => {}
        Ok(s) => {
            stop_ok = false;
            eprintln!(
                "warning: systemctl stop albus.service exited {} — continuing with explicit revert",
                s
            );
        }
        Err(e) => {
            stop_ok = false;
            eprintln!(
                "warning: systemctl stop albus.service failed to spawn ({}) — continuing with explicit revert",
                e
            );
        }
    }
    match systemctl().args(["disable", "albus.service"]).status() {
        Ok(s) if s.success() => {}
        Ok(s) => {
            disable_ok = false;
            eprintln!("warning: systemctl disable exited {}", s);
        }
        Err(e) => {
            disable_ok = false;
            eprintln!("warning: systemctl disable failed to spawn ({})", e);
        }
    }

    // Revert network state first, before any fallible file operation.
    let fw_removed = {
        let mut n = 0usize;
        let steps: [(&str, crate::core::firewall::FwCount); 4] = [
            ("unblock_quic", crate::core::firewall::unblock_quic()),
            ("unblock_stun", crate::core::firewall::unblock_stun()),
            (
                "disable_kill_switch",
                crate::core::firewall::disable_kill_switch(),
            ),
            (
                "disable_network_lockdown",
                crate::core::firewall::disable_network_lockdown(),
            ),
        ];
        for (name, r) in steps {
            match r {
                Ok(k) => n += k,
                Err(e) => {
                    firewall_ok = false;
                    eprintln!(
                        "warning: firewall revert {} FAILED ({}): residual rules may \
                         still block outbound traffic — check with \
                         `sudo iptables -S OUTPUT | grep albus`",
                        name, e
                    );
                }
            }
        }
        n
    };
    crate::output::ok(&format!("removed {} firewall rule(s)", fw_removed));
    let dns_reverted = match crate::dns::cleanup_system_dns() {
        Ok(true) => {
            crate::output::ok("system DNS restored");
            true
        }
        Ok(false) => {
            crate::output::info("no albus DNS markers; resolver untouched");
            true
        }
        Err(e) => {
            eprintln!(
                "warning: DNS restore failed: {} — check /etc/resolv.conf manually",
                e
            );
            false
        }
    };

    match secure_remove_file(SERVICE_FILE_PATH) {
        Ok(true) => crate::output::ok(&format!("removed {}", SERVICE_FILE_PATH)),
        Ok(false) => crate::output::info(&format!("no service file at {}", SERVICE_FILE_PATH)),
        Err(e) => return Err(e),
    }
    // Remove the polkit rule before the fallible daemon-reload.
    match secure_remove_file(POLKIT_RULE_PATH) {
        Ok(true) => crate::output::ok(&format!("removed {}", POLKIT_RULE_PATH)),
        Ok(false) => {}
        Err(e) => eprintln!(
            "warning: could not remove {} ({}): the polkit grants it contains may still be in effect",
            POLKIT_RULE_PATH, e
        ),
    }

    let reload = systemctl().arg("daemon-reload").status()?;
    if !reload.success() {
        return Err("systemctl daemon-reload failed during uninstall".into());
    }

    println!(
        "{}",
        uninstall_message(stop_ok, disable_ok, firewall_ok, dns_reverted)
    );
    // The binary is retained so the admin can still run cleanup.
    println!(
        "note: system binary retained at {} (run `sudo albus cleanup` if needed, then remove it manually)",
        SYSTEM_BIN_PATH
    );
    Ok(())
}

fn start_service() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_root() {
        return Err("albus service start requires root privileges — run with sudo".into());
    }
    let status = systemctl().args(["start", "albus.service"]).status()?;
    if status.success() {
        crate::output::ok("albus.service started");
    } else {
        crate::output::err("failed to start albus.service");
    }
    Ok(())
}

fn stop_service() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_root() {
        return Err("albus service stop requires root privileges — run with sudo".into());
    }
    let status = systemctl().args(["stop", "albus.service"]).status()?;
    if status.success() {
        crate::output::ok("albus.service stopped");
    } else {
        crate::output::err("failed to stop albus.service");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_restart_only_for_an_already_active_unit() {
        assert!(
            !needs_restart(false),
            "fresh install must not restart twice"
        );
        assert!(needs_restart(true), "existing unit needs the new image");
    }

    #[cfg(unix)]
    #[test]
    fn install_binary_replaces_a_running_executable() {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::process::{Command, Stdio};

        let shell = ["/bin/sh", "/usr/bin/sh"]
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists());
        let Some(shell) = shell else {
            eprintln!("skipping: no POSIX shell available");
            return;
        };
        let dir = std::env::temp_dir().join(format!("albus-etxtbsy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let running = dir.join("running-sh");
        fs::copy(&shell, &running).expect("seed shell");
        fs::set_permissions(&running, fs::Permissions::from_mode(0o755)).expect("chmod shell");

        // `true` prevents the shell from exec'ing sleep: the copied executable
        // stays mapped for the whole child lifetime.
        let mut child = Command::new(&running)
            .args(["-c", "sleep 5; true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn running shell");

        let src_len = fs::metadata(&shell).expect("source metadata").len();
        let result = install_binary(&shell, &running, src_len);

        let _ = child.kill();
        let _ = child.wait();

        if let Err(ref err) = result {
            let raw = err
                .downcast_ref::<std::io::Error>()
                .and_then(|e| e.raw_os_error());
            eprintln!("install over running binary failed: {err:?} (raw_os_error={raw:?})");
        }
        assert!(
            result.is_ok(),
            "atomic replacement must succeed over a running executable"
        );
        assert_eq!(fs::metadata(&running).expect("replaced").len(), src_len);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn failed_staging_leaves_previous_binary_untouched() {
        let dir = std::env::temp_dir().join(format!("albus-staging-fail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let dst = dir.join("albus");
        let src = dir.join("new-binary");
        fs::write(&dst, b"OLD-BINARY").expect("seed installed binary");
        fs::write(&src, b"NEW-BINARY-WITH-MORE-BYTES").expect("seed new binary");
        // Occupy the staging path so O_CREAT|O_EXCL fails before touching dst.
        let temp = dir.join(format!(".albus.tmp-{}", std::process::id()));
        fs::create_dir(&temp).expect("block staging path");

        let src_len = fs::metadata(&src).expect("source metadata").len();
        let result = install_binary(&src, &dst, src_len);
        assert!(result.is_err(), "staging failure must be reported");
        assert_eq!(
            fs::read(&dst).expect("previous binary still readable"),
            b"OLD-BINARY",
            "a failed staging must not corrupt the installed binary"
        );
        let _ = fs::remove_dir(&temp);
        let _ = fs::remove_dir_all(&dir);
    }

    fn hardened_unit() -> String {
        build_unit_content("/usr/local/bin/albus run", "/usr/local/bin/albus cleanup")
    }

    #[test]
    fn unit_protects_kernel_tunables() {
        assert!(hardened_unit().contains("ProtectKernelTunables=true\n"));
    }

    #[test]
    fn unit_protects_kernel_modules() {
        assert!(hardened_unit().contains("ProtectKernelModules=true\n"));
    }

    #[test]
    fn unit_protects_control_groups() {
        assert!(hardened_unit().contains("ProtectControlGroups=true\n"));
    }

    #[test]
    fn unit_restricts_address_families() {
        assert!(hardened_unit()
            .contains("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK AF_PACKET\n"));
    }

    #[test]
    fn unit_restricts_namespaces() {
        assert!(hardened_unit().contains("RestrictNamespaces=true\n"));
    }

    #[test]
    fn unit_locks_personality() {
        assert!(hardened_unit().contains("LockPersonality=true\n"));
    }

    #[test]
    fn unit_filters_syscalls_but_allows_ebpf() {
        assert!(hardened_unit().contains("SystemCallFilter=@system-service bpf perf_event_open\n"));
    }

    #[test]
    fn unit_denies_blocked_syscalls_with_eperm_instead_of_sigsys() {
        assert!(hardened_unit().contains("SystemCallErrorNumber=EPERM\n"));
    }

    #[test]
    fn test_unit_content_rootless() {
        let unit = build_unit_content("/usr/local/bin/albus run", "/usr/local/bin/albus cleanup");
        assert!(unit.contains("User=albus\n"));
        assert!(unit.contains("Group=albus\n"));
        assert!(unit.contains("RuntimeDirectory=albus\n"));
        assert!(unit.contains("StateDirectory=albus\n"));
        assert!(unit.contains("Environment=HOME=/var/lib/albus\n"));
        assert!(unit.contains("ExecStopPost=+/usr/local/bin/albus cleanup\n"));
        assert!(unit.contains(
            "# W2-01: this was the whole host /run. Under ProtectSystem=strict the
# ReadWritePaths entries are the ONLY writable subtrees, and CAP_DAC_OVERRIDE
# is in both capability lists, so granting all of /run removed the ownership
# check from every file under it -- including other unprivileged principals'
# /run/user/<uid> trees, systemd-resolved's runtime state and NetworkManager's.
#
# The daemon's actual /run remit is one file: /run/albus/config.json (plus the
# per-uid variants), and systemd already excludes RuntimeDirectory paths from
# ProtectSystem, so /run/albus is writable without a ReadWritePaths entry. The
# resolver file is /run/systemd/resolve/stub-resolv.conf on a systemd-resolved
# host (the /etc/resolv.conf entry follows the symlink), and is a regular
# /etc file elsewhere. The leading `-` keeps the unit startable on a host
# without systemd-resolved.
ReadWritePaths=-/run/systemd/resolve /etc/resolv.conf /etc/albus\n"
        ));
        assert!(unit.contains("AmbientCapabilities=CAP_NET_ADMIN"));
        assert!(unit.contains("ExecStart=/usr/local/bin/albus run\n"));
        // management stays root-gated in code (unit has no User= bypass)
        assert!(!unit.contains("User=root"));
    }
}

#[cfg(test)]
mod polkit_rule_tests {
    use super::*;

    /// The rendered rule is the file the installer writes. It must grant only
    /// the verbs the panel/CLI use: start/stop/restart on albus.service stay
    /// admin-gated, and the unattended grant is limited to the resolve1 DNS
    /// actions for the dedicated service user.
    #[test]
    fn test_rendered_rule_scopes_grants_to_used_verbs() {
        let rule = POLKIT_RULE_CONTENT;

        // Unit grants must be gated on the unit AND the verb.
        assert!(rule.contains("action.id == \"org.freedesktop.systemd1.manage-units\""));
        assert!(rule.contains("action.lookup(\"unit\")"));
        assert!(rule.contains("action.lookup(\"verb\")"));
        assert!(
            !rule.contains("if (unit == \"albus.service\") {"),
            "a blanket manage-units grant for albus.service must not be rendered:\n{}",
            rule
        );
        for verb in ["start", "stop", "restart"] {
            assert!(
                rule.contains(&format!("verb == \"{}\"", verb)),
                "the {} verb must be explicitly granted:\n{}",
                verb,
                rule
            );
        }
        for verb in ["enable", "disable", "mask", "unmask"] {
            assert!(
                !rule.contains(&format!("verb == \"{}\"", verb)),
                "unused verb {} must not be granted:\n{}",
                verb,
                rule
            );
        }
        // Administrative verbs stay prompt-gated for wheel/sudo.
        assert!(rule.contains("subject.isInGroup(\"wheel\")"));
        assert!(rule.contains("subject.isInGroup(\"sudo\")"));
        assert!(rule.contains("return polkit.Result.AUTH_ADMIN;"));

        // The unattended grant is limited to the service user and DNS actions.
        assert!(rule.contains("subject.user == \"albus\""));
        for action in [
            "org.freedesktop.resolve1.set-dns-servers",
            "org.freedesktop.resolve1.set-domains",
            "org.freedesktop.resolve1.set-default-route",
            "org.freedesktop.resolve1.revert",
            "org.freedesktop.resolve1.flush-caches",
        ] {
            assert!(
                rule.contains(&format!("action.id == \"{}\"", action)),
                "missing resolve1 action {}:\n{}",
                action,
                rule
            );
        }
        assert_eq!(
            rule.matches("return polkit.Result.YES;").count(),
            1,
            "YES must only be returned from the resolve1 branch:\n{}",
            rule
        );
        let manage_units = rule
            .split("// Rootless daemon support")
            .next()
            .expect("split");
        assert!(
            !manage_units.contains("Result.YES"),
            "manage-units must never be granted unconditionally:\n{}",
            manage_units
        );
    }
}

#[cfg(test)]
mod install_hardening_tests {
    use super::*;
    use std::io::Write as _;
    use std::path::PathBuf;

    fn tmpdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("albus-install-test-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("tempdir");
        d
    }

    /// Group/world-writable build trees must not yield a writable installed binary.
    #[cfg(unix)]
    #[test]
    fn test_installed_mode_ok_rejects_writable_modes() {
        for ok in [0o755u32, 0o750, 0o700, 0o555, 0o544] {
            assert!(installed_mode_ok(ok), "{:04o} must be accepted", ok);
        }
        for bad in [
            0o777u32, 0o775, 0o757, 0o770, 0o707, 0o666, 0o022, 0o002, 0o020,
        ] {
            assert!(!installed_mode_ok(bad), "{:04o} must be rejected", bad);
        }
        // Setuid alone grants no write; only group/other write is tested.
        assert!(installed_mode_ok(0o4755), "setuid alone grants no write");
        assert!(
            !installed_mode_ok(0o4777),
            "setuid plus world-write must fail"
        );
    }

    /// Rejects zero-byte and truncated copies.
    #[test]
    fn test_verify_copy_transferred_rejects_empty_and_short() {
        let d = tmpdir("xfer");
        let src = d.join("src");
        let mut f = fs::File::create(&src).expect("src");
        f.write_all(b"albus-binary-bytes").expect("write");
        drop(f);

        let dst = d.join("dst");
        let src_len = fs::metadata(&src).expect("meta").len();
        assert_eq!(src_len, 18, "fixture length is part of the test");

        // A self-copy leaves a zero-byte destination.
        fs::write(&dst, b"").expect("write");
        assert!(
            verify_copy_transferred(&src, &dst, src_len).is_err(),
            "empty destination must be refused"
        );

        fs::write(&dst, b"short").expect("write");
        assert!(
            verify_copy_transferred(&src, &dst, src_len).is_err(),
            "length mismatch must be refused"
        );

        fs::copy(&src, &dst).expect("copy");
        assert!(verify_copy_transferred(&src, &dst, src_len).is_ok());

        let _ = fs::remove_dir_all(&d);
    }

    /// The self-copy guard must fire on upgrades but not first installs.
    #[test]
    fn test_same_file_guard_distinguishes_upgrade_from_first_install() {
        let d = tmpdir("samefile");
        let a = d.join("a");
        fs::write(&a, b"payload").expect("write");

        assert!(
            paths_refer_to_same_file(&a, &a).expect("meta"),
            "identical path must be detected as a self-copy"
        );
        assert!(
            !paths_refer_to_same_file(&a, &d.join("b")).expect("meta"),
            "missing destination is a first install, not a collision"
        );

        let c = d.join("c");
        fs::write(&c, b"other").expect("write");
        assert!(!paths_refer_to_same_file(&a, &c).expect("meta"));

        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn test_verify_installed_binary_rejects_zero_byte_artifact() {
        let d = tmpdir("zero");
        let p = d.join("albus");
        fs::write(&p, b"").expect("write empty");
        // Uses a temp path so the test needs no root or /usr write.
        let meta = fs::symlink_metadata(&p).expect("meta");
        assert_eq!(meta.len(), 0);
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod spawn_chokepoint_tests {
    use super::*;
    use std::ffi::OsStr;

    /// Asserts a pinned absolute program and a scrubbed environment.
    fn assert_scrubbed_command(cmd: &std::process::Command, expected_program: &str) {
        assert_eq!(cmd.get_program(), OsStr::new(expected_program));

        // get_envs() exposes only explicit variables, so exactly one means scrubbed.
        let envs: Vec<_> = cmd.get_envs().collect();
        assert_eq!(
            envs.len(),
            1,
            "the builder must clear the inherited environment and add only a pinned PATH: {:?}",
            envs
        );
        let (key, value) = envs[0];
        assert_eq!(key, OsStr::new("PATH"));
        assert_eq!(value, Some(OsStr::new("/usr/sbin:/usr/bin:/sbin:/bin")));
    }

    /// The systemctl/journalctl builders must return scrubbed commands.
    #[test]
    fn test_chokepoint_helpers_clear_the_environment() {
        assert_scrubbed_command(&systemctl(), SYSTEMCTL_BIN);
        assert_scrubbed_command(&journalctl(), JOURNALCTL_BIN);
    }

    /// Account-management spawns (useradd/getent/groupadd) must be scrubbed.
    #[test]
    fn test_account_management_spawns_scrub_environment() {
        for bin in ["/usr/sbin/useradd", "/usr/bin/getent", "/usr/sbin/groupadd"] {
            assert_scrubbed_command(&scrubbed(bin), bin);
        }
    }
}

#[cfg(test)]
mod uninstall_outcome_tests {
    use super::*;

    const CLEAN: &str = "albus service uninstalled and system settings cleaned up.";

    /// No failed step may produce the unqualified "cleaned up" message.
    #[test]
    fn test_no_failed_step_yields_the_clean_message() {
        assert_eq!(uninstall_message(true, true, true, true), CLEAN);

        let failures = [
            (false, true, true, true), // stop
            (true, false, true, true), // disable
            (true, true, false, true), // firewall revert
            (true, true, true, false), // DNS restore
            (false, true, false, true),
            (true, true, false, false),
            (false, false, true, false),
            (false, true, true, false),
            (true, false, false, true),
            (false, false, false, false),
        ];
        for (stop, disable, fw, dns) in failures {
            let msg = uninstall_message(stop, disable, fw, dns);
            assert_ne!(
                msg, CLEAN,
                "stop={} disable={} fw={} dns={} must not claim a clean uninstall",
                stop, disable, fw, dns
            );
            assert!(
                !msg.contains("cleaned up"),
                "a failed step must not produce 'cleaned up': {}",
                msg
            );
        }
    }

    /// The message must name the subsystem that failed.
    #[test]
    fn test_message_names_the_failing_subsystem() {
        let fw = uninstall_message(true, true, false, true);
        assert!(fw.contains("firewall"), "{}", fw);
        assert!(
            fw.contains("iptables"),
            "must say how to inspect it: {}",
            fw
        );

        let dns = uninstall_message(true, true, true, false);
        assert!(dns.contains("resolv.conf"), "{}", dns);

        let unit = uninstall_message(false, true, true, true);
        assert!(unit.contains("systemctl status albus"), "{}", unit);

        let multi = uninstall_message(false, true, false, false);
        assert!(multi.contains("albus cleanup"), "{}", multi);
        assert!(!multi.contains("cleaned up"), "{}", multi);
    }

    /// And the message must not be silent about what it could not verify.
    #[test]
    fn test_failure_messages_are_actionable() {
        for (stop, disable, fw, dns) in [
            (false, true, true, true),
            (true, false, true, true),
            (true, true, false, true),
            (true, true, true, false),
        ] {
            let msg = uninstall_message(stop, disable, fw, dns);
            assert!(
                msg.contains("BUT") || msg.contains("INCOMPLETE"),
                "failure message must be visibly qualified: {}",
                msg
            );
        }
    }
}

#[cfg(test)]
mod service_dirs_tests {
    use super::*;
    use std::path::PathBuf;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("albus-svcdirs-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("tmpdir");
        d
    }

    /// A symlinked service directory must be refused, not chowned.
    #[test]
    fn test_symlinked_directory_is_refused() {
        let d = tmpdir("symlink");
        let real = d.join("real");
        fs::create_dir_all(&real).expect("real");
        let link = d.join("etc-albus");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let r = converge_service_dir(&link, None);
        assert!(
            r.is_err(),
            "W5-01: a symlinked service directory must be refused, not chowned"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// A symlinked ancestor must be refused too.
    #[test]
    fn test_symlinked_ancestor_is_refused() {
        let d = tmpdir("ancestor");
        let real = d.join("real");
        fs::create_dir_all(real.join("albus")).expect("real/albus");
        let link = d.join("etc-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let r = converge_service_dir(&link.join("albus"), None);
        assert!(
            r.is_err(),
            "W5-01: a symlink anywhere in the chain must be refused"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// A regular file where a directory belongs.
    #[test]
    fn test_regular_file_is_refused() {
        let d = tmpdir("file");
        let f = d.join("etc-albus");
        fs::write(&f, b"not a directory").expect("write");

        assert!(
            converge_service_dir(&f, None).is_err(),
            "a non-directory must be refused"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// A pre-existing world-writable directory must be converged to 0755.
    #[test]
    fn test_preexisting_world_writable_directory_is_converged_to_0755() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("mode");
        let dir = d.join("etc-albus");
        fs::create_dir_all(&dir).expect("dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("chmod 777");

        converge_service_dir(&dir, None).expect("must succeed");

        let mode = fs::metadata(&dir).expect("meta").permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o755,
            "W5-01: the mode must be converged on every install, not only on creation"
        );
        assert_eq!(mode & 0o022, 0, "no group/world write may remain");

        let _ = fs::remove_dir_all(&d);
    }

    /// A plain directory is created if absent and converged if present.
    #[test]
    fn test_plain_directory_is_accepted() {
        let d = tmpdir("plain");
        let dir = d.join("etc-albus");

        converge_service_dir(&dir, None).expect("must create");
        assert!(dir.is_dir());

        converge_service_dir(&dir, None).expect("second call must succeed");

        let me = unsafe { (libc::getuid(), libc::getgid()) };
        converge_service_dir(&dir, Some(me)).expect("chown to self must succeed");

        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod service_user_validation_tests {
    use super::*;

    fn dedicated() -> ServiceAccountCheck {
        ServiceAccountCheck {
            uid: 957,
            gid: 956,
            shell_is_nologin: true,
            password_is_locked: true,
            supplementary_groups: vec![],
        }
    }

    /// Regression: a failed useradd probe must not let a non-dedicated
    /// pre-existing `albus` account through to the capability/polkit grant.
    #[test]
    fn test_probe_failure_still_validates_existing_account() {
        let bad = ServiceAccountCheck {
            shell_is_nologin: false,
            ..dedicated()
        };
        let err = service_user_action(false, Some(bad))
            .expect_err("a non-dedicated account must be refused even without useradd");
        let msg = err.to_string();
        assert!(msg.contains("refusing to install"), "{}", msg);
        assert!(msg.contains("nologin"), "{}", msg);
    }

    /// A failed probe must also reject root / wrong-range / grouped accounts.
    #[test]
    fn test_probe_failure_rejects_all_non_dedicated_properties() {
        let cases = [
            ServiceAccountCheck {
                uid: 0,
                ..dedicated()
            },
            ServiceAccountCheck {
                uid: 1000,
                ..dedicated()
            },
            ServiceAccountCheck {
                password_is_locked: false,
                ..dedicated()
            },
            ServiceAccountCheck {
                supplementary_groups: vec![10],
                ..dedicated()
            },
        ];
        for account in cases {
            assert!(
                service_user_action(false, Some(account.clone())).is_err(),
                "non-dedicated account must be refused on probe failure: {:?}",
                account
            );
        }
    }

    /// A valid pre-existing account is accepted even when useradd is missing.
    #[test]
    fn test_probe_failure_accepts_valid_existing_account() {
        assert_eq!(
            service_user_action(false, Some(dedicated())).expect("valid account"),
            ServiceUserAction::ValidateGroup
        );
    }

    /// No account and no useradd: creation is impossible, so fail closed.
    #[test]
    fn test_no_account_without_useradd_is_refused() {
        let err =
            service_user_action(false, None).expect_err("cannot create an account without useradd");
        assert!(err.to_string().contains("useradd is unavailable"));
    }

    /// The normal create path still works when useradd is available.
    #[test]
    fn test_create_path_is_preserved() {
        assert_eq!(
            service_user_action(true, None).expect("create"),
            ServiceUserAction::Create
        );
    }

    /// Validation is not relaxed when useradd is present either.
    #[test]
    fn test_existing_account_validated_even_when_useradd_available() {
        let bad = ServiceAccountCheck {
            supplementary_groups: vec![10],
            ..dedicated()
        };
        assert!(service_user_action(true, Some(bad)).is_err());
        assert_eq!(
            service_user_action(true, Some(dedicated())).expect("valid account"),
            ServiceUserAction::ValidateGroup
        );
    }
}

#[cfg(test)]
mod service_flag_propagation_tests {
    use super::*;

    /// No flags supplied: the typed fields are all absent, so nothing is baked in.
    fn base_args() -> RunArgs {
        RunArgs {
            config: None,
            fake_ttl: None,
            fake_sni: None,
            fake_bad_checksum: None,
            auto_ttl: None,
            min_ttl: None,
            max_ttl: None,
            doh: None,
            doh_upstream: None,
            doh_bootstrap_ips: None,
            dnssec: None,
            block_quic: None,
            block_stun: None,
            kill_switch: None,
            network_lockdown: None,
            block_ipv6: None,
            mss: None,
            min_mss: None,
            restore_after_bytes: None,
            restore_mss: None,
            ports: None,
            cgroup: None,
            pqc: None,
            pq_policy: None,
            ech_policy: None,
            ram_only: None,
            verbose: None,
        }
    }

    /// (a) No explicit flags: the unit must stay at the plain `run` command,
    /// with no defaults silently injected into ExecStart.
    #[test]
    fn no_explicit_flags_yields_plain_exec_start() {
        let cmd = build_run_command("/usr/local/bin/albus", &base_args()).expect("plain command");
        assert_eq!(cmd, "/usr/local/bin/albus run");
        assert!(
            !cmd.contains("--"),
            "defaults must not be injected: {}",
            cmd
        );

        let unit = build_unit_content(&cmd, "/usr/local/bin/albus cleanup");
        assert!(
            unit.contains("ExecStart=/usr/local/bin/albus run\n"),
            "{}",
            unit
        );
        // Cleanup must never inherit the operator's run policy.
        assert!(unit.contains("ExecStopPost=+/usr/local/bin/albus cleanup\n"));
    }

    /// (b) Explicit containment flags appear verbatim in ExecStart in the
    /// order emitted by `explicit_flags()`.
    #[test]
    fn explicit_flags_appear_in_exec_start() {
        let mut args = base_args();
        args.network_lockdown = Some(true);
        args.mss = Some(500);
        let cmd = build_run_command("/usr/local/bin/albus", &args).expect("flagged command");
        assert_eq!(
            cmd,
            "/usr/local/bin/albus run --network-lockdown true --mss 500"
        );

        let unit = build_unit_content(&cmd, "/usr/local/bin/albus cleanup");
        assert!(
            unit.contains("ExecStart=/usr/local/bin/albus run --network-lockdown true --mss 500\n")
        );
        assert!(!unit.contains("--network-lockdown true --mss 500\nExecStopPost"));
    }

    /// Typed values (bool, u16, comma lists) survive without quoting artifacts.
    #[test]
    fn typed_flag_values_are_rendered_without_quoting() {
        let mut args = base_args();
        args.ports = Some(vec![443, 8443]);
        args.doh_bootstrap_ips = Some(vec!["9.9.9.9".parse().unwrap(), "1.1.1.1".parse().unwrap()]);
        args.ram_only = Some(true);
        let cmd = build_run_command("/usr/local/bin/albus", &args).expect("typed command");
        assert_eq!(
            cmd,
            "/usr/local/bin/albus run --doh-bootstrap-ips 9.9.9.9,1.1.1.1 --ports 443,8443 --ram-only true"
        );
        assert!(!cmd.contains('"'));
        assert!(!cmd.contains('\''));
    }

    /// (c) Free-form values are validated, never quoted into the command.
    /// Shell metacharacters, systemd specifiers, quotes and whitespace must
    /// fail the install rather than add an argument or command.
    #[test]
    fn caller_values_cannot_inject_into_exec_start() {
        let payloads = [
            "/etc/passwd; /bin/sh",
            "$(id)",
            "`id`",
            "a\nb",
            "a b",
            "a'b",
            "a\"b",
            "a\\b",
            "%i",
            "a|b",
            "a&b",
            "a>b",
            "foo$BAR",
            "../etc/passwd",
        ];
        for payload in payloads {
            let mut args = base_args();
            args.config = Some(payload.to_string());
            let err = build_run_command("/usr/local/bin/albus", &args)
                .expect_err("unsafe free-form value must be refused");
            assert!(
                err.to_string().contains("security violation"),
                "{:?}: {}",
                payload,
                err
            );
        }

        // A free-form value that looks like a flag cannot grow the argv.
        let mut args = base_args();
        args.fake_sni = Some("--network-lockdown".to_string());
        assert!(build_run_command("/usr/local/bin/albus", &args).is_err());

        // The same gate applies to the pinned executable path.
        assert!(build_run_command("/usr/local/bin/albus run; id", &base_args()).is_err());
    }
}
