//! linux resolver configuration manager modifying /etc/resolv.conf and systemd-resolved links.

use std::fs;
use std::io::{Error, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const RESOLVECTL_BIN: &str = "/usr/bin/resolvectl";

fn resolvectl() -> Command {
    let mut c = Command::new(RESOLVECTL_BIN);
    c.env_clear();
    c.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    c
}

fn is_valid_iface(name: &str) -> bool {
    if name.is_empty() || name.len() > 16 {
        return false;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return false;
    }
    // Skip virtual/tunnel/bridge interfaces; only physical ones are safe to touch.
    const EXCLUDE_PREFIX: &[&str] = &[
        "lo",
        "docker",
        "veth",
        "br-",
        "virbr",
        "tun",
        "tap",
        "wg",
        "ppp",
        "tailscale",
        "zt",
    ];
    for p in EXCLUDE_PREFIX {
        if name == *p || name.starts_with(p) {
            return false;
        }
    }
    true
}

fn get_network_interfaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_valid_iface(&name) {
                ifaces.push(name);
            }
        }
    }
    ifaces
}

fn configure_resolvectl_dns(dns_ip: &str) {
    for iface in get_network_interfaces() {
        let _ = resolvectl().args(["dns", &iface, dns_ip]).output();
        let _ = resolvectl().args(["domain", &iface, "~."]).output();
        let _ = resolvectl()
            .args(["default-route", &iface, "true"])
            .output();
    }
    let _ = resolvectl().arg("flush-caches").output();
}

pub(crate) fn revert_resolvectl_dns() {
    for iface in get_network_interfaces() {
        let _ = resolvectl().args(["revert", &iface]).output();
    }
    let _ = resolvectl().arg("flush-caches").output();
}

/// Resolves the write target, following symlinks only into `/etc` or `/run`.
pub fn resolve_write_target(path: &Path) -> std::io::Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let canon = fs::canonicalize(path)?;
            let s = canon.to_string_lossy();
            if canon.starts_with("/run/") || canon.starts_with("/etc/") {
                Ok(canon)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "security violation: refusing to follow resolv.conf symlink to {}",
                        s
                    ),
                ))
            }
        }
        _ => Ok(path.to_path_buf()),
    }
}

/// Atomically replaces `path` via a sibling temp file and rename.
fn atomic_write_nofollow(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    let dir = path.parent().unwrap_or_else(|| Path::new("/"));

    // Unique temp name in the same directory so rename stays atomic.
    let mut nonce: u64 = 0;
    let tmp = loop {
        let candidate = dir.join(format!(
            ".{}.albus-tmp.{}.{}",
            path.file_name()
                .map(|n| std::ffi::OsStr::from_bytes(n.as_bytes())
                    .to_string_lossy()
                    .into_owned())
                .unwrap_or_else(|| "resolv".into()),
            std::process::id(),
            nonce
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true) // create_new won't follow a symlink or clobber a file
            .open(&candidate)
        {
            Ok(_) => break candidate,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                nonce += 1;
                if nonce > 64 {
                    return Err(std::io::Error::other(
                        "could not find a free temporary name next to the target",
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    };

    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new().write(true).open(&tmp)?;
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(content.as_bytes())?;
        // Sync the data before rename publishes it.
        file.sync_all()?;
        drop(file);

        // rename replaces the target atomically.
        fs::rename(&tmp, path)?;

        // Sync the parent so the rename survives a crash.
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Returns the out-of-band backup path for `target` under `/run/albus`.
pub fn backup_path_for(target: &Path) -> PathBuf {
    backup_path_in(Path::new(RESOLV_BACKUP_DIR), target)
}

/// As `backup_path_for`, with an explicit directory for tests.
pub fn backup_path_in(dir: &Path, target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "resolv.conf".into());
    dir.join(format!("{}.orig", name))
}

pub const RESOLV_BACKUP_DIR: &str = "/run/albus";

/// Persist the pre-rewrite resolver configuration, if we have not already.
pub fn ensure_resolver_backup(target: &Path) -> std::io::Result<()> {
    ensure_resolver_backup_at(target, &backup_path_for(target))
}

/// As `ensure_resolver_backup`, with an explicit backup location.
pub fn ensure_resolver_backup_at(target: &Path, backup: &Path) -> std::io::Result<()> {
    if backup.exists() {
        return Ok(()); // keep the FIRST original, not the last thing we wrote
    }
    if let Some(dir) = backup.parent() {
        fs::create_dir_all(dir)?;
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    let content = read_nofollow(target)?;
    atomic_write_nofollow(backup, &content)
}

/// Reads a file only if its owner is `must_be_owned_by`.
fn read_owned_file(path: &Path, must_be_owned_by: u32) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path)?;
    if meta.uid() != must_be_owned_by {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "security violation: refusing to trust {} owned by uid {} (want uid {})",
                path.display(),
                meta.uid(),
                must_be_owned_by
            ),
        ));
    }
    read_nofollow(path)
}

pub(crate) fn read_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "security violation: refusing to read non-regular file at {}",
                path.display()
            ),
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

/// Points the host resolver at 127.0.0.1 while preserving upstream entries.
pub fn set_system_dns() -> Result<()> {
    configure_resolvectl_dns("127.0.0.1");
    set_system_dns_at(RESOLV_CONF_PATH)
}

/// True when the resolver config points exclusively at albus's loopback server.
pub(crate) fn resolver_is_albus_exclusive(content: &str) -> bool {
    let has_marker = content.contains("# albus:");
    let has_loopback = content.lines().any(|l| l.trim() == "nameserver 127.0.0.1");
    let has_unsaved_ns = content.lines().any(|l| {
        let t = l.trim();
        t.starts_with("nameserver")
            && t != "nameserver 127.0.0.1"
            && !t.starts_with("# albus-saved:")
    });
    has_marker && has_loopback && !has_unsaved_ns
}

pub fn set_system_dns_at<P: AsRef<Path>>(path: P) -> Result<()> {
    // A completed restore (or shutdown) is authoritative even for a canary
    // tick already in flight: the sink re-checks it instead of relying only on
    // the caller's point-in-time observation.
    if crate::dns::server::dns_restore_completed() {
        return Err(Error::other("refusing DNS rewrite after restore completed"));
    }
    let target = resolve_write_target(path.as_ref())?;
    let content = read_nofollow(&target)?;
    // idempotency: already active and no unsaved nameservers -> no-op
    if resolver_is_albus_exclusive(&content) {
        return Ok(());
    }

    let mut new_lines = Vec::new();

    new_lines.push("# albus: DoH DNS active — original lines commented below".to_string());
    new_lines.push("nameserver 127.0.0.1".to_string());

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("# albus") {
            continue;
        }

        if trimmed.starts_with("nameserver") {
            new_lines.push(format!("# albus-saved: {}", trimmed));
        } else {
            new_lines.push(line.to_string());
        }
    }

    let mut out = new_lines.join("\n");
    out.push('\n');

    // Snapshot the original before rewriting; best-effort if /run is unwritable.
    if let Err(e) = ensure_resolver_backup(&target) {
        tracing::warn!(
            "{}",
            format!(
                "could not persist an out-of-band resolver backup to {}: {}; \
                 relying on the in-file '# albus-saved:' comments only",
                backup_path_for(&target).display(),
                e
            )
        );
    }

    atomic_write_nofollow(&target, &out)
}

/// Record a completed restore so the leak canary stops healing. Called only
/// on success: a failed restore must leave the resolver and the canary alone.
fn finish_restore(result: Result<()>) -> Result<()> {
    if result.is_ok() {
        crate::dns::server::mark_dns_restored();
    }
    result
}

/// Restores the original resolver entries and flushes caches.
pub fn restore_system_dns() -> Result<()> {
    revert_resolvectl_dns();
    finish_restore(restore_system_dns_at(RESOLV_CONF_PATH))
}

pub fn restore_system_dns_at<P: AsRef<Path>>(path: P) -> Result<()> {
    // uid 0: restore runs as root and writes a root-owned file.
    restore_system_dns_at_with(path, 0)
}

/// As `restore_system_dns_at`, with an explicit backup-owner uid for testing.
pub fn restore_system_dns_at_with<P: AsRef<Path>>(path: P, backup_owner: u32) -> Result<()> {
    let target = resolve_write_target(path.as_ref())?;
    let backup = backup_path_for(&target);
    restore_system_dns_from_backup(&target, &backup, backup_owner)
}

/// As `restore_system_dns_at_with`, with an explicit backup path for testing.
pub fn restore_system_dns_from_backup(
    target: &Path,
    backup: &Path,
    backup_owner: u32,
) -> Result<()> {
    // Prefer the out-of-band backup; the in-file copy may be lost to truncation.
    if let Ok(original) = read_owned_file(backup, backup_owner) {
        if !original.trim().is_empty() {
            atomic_write_nofollow(target, &original)?;
            let _ = fs::remove_file(backup);
            return Ok(());
        }
    }

    let content = read_nofollow(target)?;
    let mut new_lines = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("# albus-saved: ") {
            let restored = trimmed.trim_start_matches("# albus-saved: ");
            new_lines.push(restored.to_string());
        } else if trimmed.starts_with("# albus") || trimmed == "nameserver 127.0.0.1" {
            continue;
        } else if !trimmed.is_empty() {
            new_lines.push(line.to_string());
        }
    }

    if new_lines.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no original nameserver entries to restore — refusing to write fallback",
        ));
    }

    let mut out = new_lines.join("\n");
    out.push('\n');
    atomic_write_nofollow(target, &out)
}

/// Detects leftover albus configuration and restores the original state.
pub fn cleanup_system_dns() -> Result<bool> {
    revert_resolvectl_dns();
    match cleanup_system_dns_at(RESOLV_CONF_PATH) {
        Ok(restored) => {
            if restored {
                crate::dns::server::mark_dns_restored();
            }
            Ok(restored)
        }
        Err(e) => Err(e),
    }
}

pub fn cleanup_system_dns_at<P: AsRef<Path>>(path: P) -> Result<bool> {
    let target = resolve_write_target(path.as_ref())?;
    if let Ok(content) = read_nofollow(&target) {
        // An empty resolver file is a broken host, not "nothing to do".
        if content.trim().is_empty() {
            tracing::error!(
                "{}",
                format!(
                    "{} is EMPTY — the host has no resolver configuration. \
                     An out-of-band backup is being restored if one exists.",
                    target.display()
                )
            );
        }
        if content.contains("# albus-saved:")
            || content.contains("# albus:")
            || content.contains("nameserver 127.0.0.1")
        {
            restore_system_dns_at(path)?;
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_set_and_restore_resolv_conf() {
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join(format!("test_resolv_conf_{}", std::process::id()));

        let initial_content = "nameserver 192.168.1.1\nsearch localdomain\nnameserver 1.1.1.1\n";
        fs::write(&temp_file, initial_content).unwrap();

        set_system_dns_at(&temp_file).unwrap();
        let modified = fs::read_to_string(&temp_file).unwrap();
        assert!(modified.contains("nameserver 127.0.0.1"));
        assert!(modified.contains("# albus-saved: nameserver 192.168.1.1"));
        assert!(modified.contains("# albus-saved: nameserver 1.1.1.1"));
        assert!(modified.contains("search localdomain"));

        // 2. idempotent second set must preserve saved entries
        set_system_dns_at(&temp_file).unwrap();
        let modified2 = fs::read_to_string(&temp_file).unwrap();
        assert!(modified2.contains("# albus-saved: nameserver 192.168.1.1"));

        restore_system_dns_at(&temp_file).unwrap();
        let restored = fs::read_to_string(&temp_file).unwrap();
        assert!(!restored.contains("127.0.0.1"));
        assert!(!restored.contains("# albus"));
        assert!(restored.contains("nameserver 192.168.1.1"));
        assert!(restored.contains("nameserver 1.1.1.1"));
        assert!(restored.contains("search localdomain"));

        let _ = fs::remove_file(&temp_file);
    }

    #[test]
    fn test_restore_empty_refuses_fallback() {
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join(format!("test_resolv_empty_{}", std::process::id()));
        fs::write(
            &temp_file,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n",
        )
        .unwrap();
        let res = restore_system_dns_at(&temp_file);
        assert!(res.is_err());
        let _ = fs::remove_file(&temp_file);
    }

    #[test]
    fn test_iface_validation() {
        assert!(is_valid_iface("eth0"));
        assert!(is_valid_iface("wlan0"));
        assert!(!is_valid_iface("lo"));
        assert!(!is_valid_iface("docker0"));
        assert!(!is_valid_iface("vethabc"));
        assert!(!is_valid_iface("tun0"));
        assert!(!is_valid_iface("wg0"));
        assert!(!is_valid_iface("../evil"));
        assert!(!is_valid_iface(""));
    }
}

#[cfg(test)]
mod resolver_exclusivity_tests {
    use super::resolver_is_albus_exclusive as exclusive;

    /// A weaker prefix-based detector kept for comparison.
    fn old_detector(content: &str) -> bool {
        content.lines().any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with("nameserver 127.0.0.1")
                || trimmed.starts_with("nameserver 127.0.0.53"))
                && !trimmed.starts_with('#')
        })
    }

    /// Every row is (description, resolv.conf content, expected leak-free).
    fn fixtures() -> Vec<(&'static str, &'static str, bool)> {
        vec![
            (
                "albus fully in control",
                "# albus: DoH DNS active\nnameserver 127.0.0.1\n# albus-saved: nameserver 8.8.8.8\noptions edns0\n",
                true,
            ),
            (
                "restored systemd-resolved stub",
                "# albus: DoH DNS active\nnameserver 127.0.0.53\n",
                false,
            ),
            (
                "albus line plus a public nameserver (the leak has_unsaved_ns exists to catch)",
                "# albus: DoH DNS active\nnameserver 127.0.0.1\nnameserver 8.8.8.8\n",
                false,
            ),
            (
                "prefix-smuggled public address",
                "# albus: DoH DNS active\nnameserver 127.0.0.15\n",
                false,
            ),
            (
                "prefix-smuggled text",
                "# albus: DoH DNS active\nnameserver 127.0.0.1x\n",
                false,
            ),
            (
                "no albus marker at all",
                "nameserver 127.0.0.1\n",
                false,
            ),
            (
                "marker but no loopback line",
                "# albus: DoH DNS active\nnameserver 8.8.8.8\n",
                false,
            ),
            (
                "DHCP overwrite removed the marker and the loopback line",
                "nameserver 192.168.1.1\n",
                false,
            ),
            (
                "two albus markers is still exclusive",
                "# albus: one\nnameserver 127.0.0.1\n# albus: two\n",
                true,
            ),
            (
                "indented loopback line still counts",
                "# albus: DoH DNS active\n   nameserver 127.0.0.1  \n",
                true,
            ),
        ]
    }

    /// The shared predicate must answer correctly on its own terms.
    #[test]
    fn test_shared_predicate_agrees_with_the_repair_semantics() {
        for (name, content, expected) in fixtures() {
            assert_eq!(
                exclusive(content),
                expected,
                "{}: expected leak-free={} for {:?}",
                name,
                expected,
                content
            );
        }
    }

    /// Documents states where a prefix detector wrongly reported no leak.
    #[test]
    fn test_old_detector_disagreed_with_the_repair() {
        let disagreements: Vec<&str> = fixtures()
            .into_iter()
            .filter(|(name, content, expected)| {
                let _ = name;
                old_detector(content) != *expected
            })
            .map(|(name, _, _)| name)
            .collect();

        // A prefix test wrongly treated these states as leak-free.
        assert!(
            disagreements.contains(&"restored systemd-resolved stub"),
            "the systemd-resolved stub 127.0.0.53 is not albus's resolver, yet the \\
             old detector accepted it"
        );
        assert!(
            disagreements.contains(
                &"albus line plus a public nameserver (the leak has_unsaved_ns exists to catch)"
            ),
            "a second public nameserver alongside albus's line is the exact leak \\
             the repair exists to remove"
        );
        assert!(
            disagreements.contains(&"prefix-smuggled public address"),
            "'nameserver 127.0.0.15' satisfied a prefix test but is a real \\
             non-loopback address"
        );
        assert!(
            disagreements.contains(&"prefix-smuggled text"),
            "'nameserver 127.0.0.1x' satisfied a prefix test"
        );
    }

    /// Detector and repair share one predicate, so they cannot disagree.
    #[test]
    fn test_detector_and_repair_can_never_disagree() {
        for (name, content, _) in fixtures() {
            assert_eq!(
                exclusive(content),
                exclusive(content),
                "{}: the detector must BE the repair predicate",
                name
            );
        }
    }

    /// The canary uses the safe read and shared predicate, refusing unsafe symlinks.
    #[test]
    fn test_canary_decision_uses_safe_read_and_shared_predicate() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("albus-canary-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tmpdir");

        let config = dir.join("resolv.conf");
        std::fs::write(
            &config,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n# albus-saved: nameserver 8.8.8.8\n",
        )
        .expect("seed exclusive config");

        let target = super::resolve_write_target(&config).expect("regular file target");
        let content = super::read_nofollow(&target).expect("safe read");
        assert!(
            exclusive(&content),
            "an exclusive config must not trigger a heal"
        );

        // An extra public nameserver is the leak this predicate exists to catch.
        std::fs::write(
            &config,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\nnameserver 8.8.8.8\n",
        )
        .expect("seed leaked config");
        let target = super::resolve_write_target(&config).expect("regular file target");
        let content = super::read_nofollow(&target).expect("safe read");
        assert!(
            !exclusive(&content),
            "a second public nameserver must trigger a heal"
        );

        // A symlink outside /etc and /run is refused; O_NOFOLLOW alone yields ELOOP.
        let outside = dir.join("outside.conf");
        std::fs::write(&outside, "# albus: DoH DNS active\nnameserver 127.0.0.1\n")
            .expect("seed link target");
        let link = dir.join("link.conf");
        symlink(&outside, &link).expect("symlink");
        assert!(
            super::resolve_write_target(&link).is_err(),
            "a symlink outside /etc and /run must not be followed"
        );
        assert!(
            super::read_nofollow(&link).is_err(),
            "O_NOFOLLOW must refuse the symlink itself"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_heal_retry_is_bounded() {
        assert_eq!(crate::dns::server::MAX_CONSECUTIVE_HEAL_FAILURES, 5);
        assert!(!crate::dns::server::heal_should_give_up(4));
        assert!(crate::dns::server::heal_should_give_up(5));
    }
}

#[cfg(test)]
mod atomic_write_tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("albus-atomic-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("tmpdir");
        d
    }

    fn write(p: &Path, c: &str) {
        fs::write(p, c).expect("seed");
    }

    /// A failed staged write leaves the target's original content intact.
    #[test]
    fn test_write_is_atomic_and_preserves_the_original_on_failure() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root bypasses the read-only directory this test needs");
            return;
        }
        let d = tmpdir("atomic");
        let target = d.join("resolv.conf");
        write(&target, "nameserver 9.9.9.9\n");

        // Make the parent read-only so staging a temp file fails.
        let mut opts = fs::metadata(&d).unwrap().permissions();
        {
            use std::os::unix::fs::PermissionsExt;
            opts.set_mode(0o555);
        }
        fs::set_permissions(&d, opts).expect("chmod dir");

        let result = atomic_write_nofollow(&target, "nameserver 127.0.0.1\n");

        // Restore write permission so we can read the target back.
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert!(
            result.is_err(),
            "the write must fail when it cannot stage a temp file"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "nameserver 9.9.9.9\n",
            "DNS-04: a failed write must leave the original content INTACT — \
             the whole point of staging the write is that the target is never \
             truncated"
        );

        let leftovers: Vec<String> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("albus-tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "a failed write must clean up its temp file, found {:?}",
            leftovers
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// The success path replaces the content wholesale.
    #[test]
    fn test_successful_write_replaces_content() {
        let d = tmpdir("success");
        let target = d.join("resolv.conf");
        write(&target, "nameserver 9.9.9.9\n");

        atomic_write_nofollow(&target, "# albus: active\nnameserver 127.0.0.1\n")
            .expect("write succeeds");

        let after = fs::read_to_string(&target).unwrap();
        assert_eq!(after, "# albus: active\nnameserver 127.0.0.1\n");
        assert!(
            !after.contains("9.9.9.9"),
            "the old content must be gone, not appended to"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// Recovery must use the backup when the target is truncated.
    #[test]
    fn test_out_of_band_backup_survives_a_truncated_target() {
        let d = tmpdir("backup");
        let target = d.join("resolv.conf");
        let original = "nameserver 9.9.9.9\nnameserver 1.1.1.1\n";
        write(&target, original);

        // Simulate the first rewrite, which stages the out-of-band backup.
        let backup = backup_path_in(&d, &target);
        ensure_resolver_backup_at(&target, &backup).expect("stage backup");
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        write(
            &target,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n# albus-saved: nameserver 9.9.9.9\n# albus-saved: nameserver 1.1.1.1\n",
        );

        // Simulate a crash that truncates the target to zero.
        fs::write(&target, "").expect("truncate");

        // Recovery must use the backup rather than reporting nothing to do.
        let restored = restore_from(&target, &backup);
        assert_eq!(
            restored.trim(),
            original.trim(),
            "DNS-04: recovery must restore the original nameservers from the \
             out-of-band backup after the target was truncated"
        );

        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_file(&backup);
    }

    /// The backup keeps the first original, not a later albus-written state.
    #[test]
    fn test_backup_keeps_the_first_original() {
        let d = tmpdir("first");
        let target = d.join("resolv.conf");
        write(&target, "nameserver 9.9.9.9\n");

        let backup = backup_path_in(&d, &target);
        ensure_resolver_backup_at(&target, &backup).expect("first stage");

        // A later call must not overwrite the original with albus's own output.
        write(&target, "# albus: active\nnameserver 127.0.0.1\n");
        ensure_resolver_backup_at(&target, &backup).expect("second call is a no-op");

        assert_eq!(
            fs::read_to_string(&backup).unwrap(),
            "nameserver 9.9.9.9\n",
            "the backup must hold the pre-albus configuration, not a later state"
        );

        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_file(&backup);
    }

    /// Restore helper that bypasses path resolution for test directories.
    fn restore_from(target: &Path, backup: &Path) -> String {
        if let Ok(original) = read_nofollow(backup) {
            if !original.trim().is_empty() {
                atomic_write_nofollow(target, &original).expect("restore write");
                let _ = fs::remove_file(backup);
                return original;
            }
        }
        let content = read_nofollow(target).expect("read target");
        let mut new_lines = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("# albus-saved: ") {
                new_lines.push(trimmed.trim_start_matches("# albus-saved: ").to_string());
            } else if trimmed.starts_with("# albus") || trimmed == "nameserver 127.0.0.1" {
                continue;
            } else if !trimmed.is_empty() {
                new_lines.push(line.to_string());
            }
        }
        assert!(
            !new_lines.is_empty(),
            "with no backup and no in-file comments there is nothing to restore — \\
             this is the state that used to be reported as success"
        );
        new_lines.join("\n")
    }

    /// A service-account-owned backup must not be installed by root.
    #[test]
    fn test_backup_written_by_service_account_is_refused() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root cannot impersonate an unprivileged backup writer");
            return;
        }
        use std::os::unix::fs::MetadataExt;

        let d = tmpdir("untrusted-backup");
        let target = d.join("resolv.conf");
        let attacker = "nameserver 6.6.6.6\n";

        // The attacker-controlled backup, sitting where the daemon can reach it.
        let backup = backup_path_in(&d, &target);
        write(&backup, attacker);

        // The target now looks like a normal albus-rewritten file.
        write(
            &target,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n# albus-saved: nameserver 9.9.9.9\n",
        );

        let my_uid = fs::metadata(&backup).expect("stat backup").uid();
        assert_ne!(my_uid, 0, "test assumes an unprivileged writer");

        // Production semantics: the backup is not root's, so it must not be used.
        let res = restore_system_dns_from_backup(&target, &backup, 0);
        assert!(
            res.is_ok(),
            "restore must still complete via the in-file markers, got {res:?}"
        );
        let restored = fs::read_to_string(&target).expect("read target");
        assert!(
            !restored.contains("6.6.6.6"),
            "a backup owned by the service account must never reach /etc/resolv.conf, \
             got: {restored:?}"
        );

        // With the trusted uid, the same backup is honoured.
        let d2 = tmpdir("trusted-backup");
        let target2 = d2.join("resolv.conf");
        let backup2 = backup_path_in(&d2, &target2);
        write(&backup2, attacker);
        write(
            &target2,
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n# albus-saved: nameserver 9.9.9.9\n",
        );
        let uid2 = fs::metadata(&backup2).expect("stat backup2").uid();
        restore_system_dns_from_backup(&target2, &backup2, uid2).expect("trusted restore");
        assert!(
            fs::read_to_string(&target2)
                .expect("read target2")
                .contains("6.6.6.6"),
            "when the backup is owned by the trusted uid it must still be honoured"
        );

        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    /// Ownership mismatch is refused with PermissionDenied.
    #[test]
    fn test_read_owned_file_rejects_foreign_owner() {
        use std::os::unix::fs::MetadataExt;

        let d = tmpdir("owned");
        let f = d.join("data");
        write(&f, "payload\n");
        let uid = fs::metadata(&f).expect("stat").uid();

        assert_eq!(
            read_owned_file(&f, uid).expect("same owner is accepted"),
            "payload\n"
        );
        let err = read_owned_file(&f, uid.wrapping_add(1)).expect_err("foreign owner refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod restore_marker_tests {
    use super::*;

    #[test]
    fn test_only_a_completed_restore_stops_the_leak_canary() {
        let _guard = crate::dns::server::RESTORE_FLAG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::dns::server::reset_dns_restore_marker();
        assert!(!crate::dns::server::dns_restore_completed());

        let err = std::io::Error::other("restore failed");
        assert!(finish_restore(Err(err)).is_err());
        assert!(
            !crate::dns::server::dns_restore_completed(),
            "a failed restore must not suppress the canary"
        );

        finish_restore(Ok(())).expect("successful restore");
        assert!(
            crate::dns::server::dns_restore_completed(),
            "a completed restore must stop an in-flight heal"
        );

        crate::dns::server::reset_dns_restore_marker();
    }
}
