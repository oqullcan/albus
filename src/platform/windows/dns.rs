//! Windows resolver configuration manager.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Error, Read, Result, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::info;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation,
    GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid, TokenUser,
    WinBuiltinAdministratorsSid, WinCreatorOwnerSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE,
    ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Virtual resolv.conf path read by the shared leak canary.
pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// Serialises DNS rewrites against concurrent restores.
static DNS_STATE_LOCK: Mutex<()> = Mutex::new(());

/// One-way, process-local latch: once shutdown/restore starts, no more rewrites.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static DNS_RESTORED: AtomicBool = AtomicBool::new(false);

/// Marker required before a snapshot is trusted for replay.
const SNAPSHOT_MARKER: &str = "albus-dns-snapshot-v2";

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

/// Rights that must never be grantable to an untrusted principal on our files.
pub(crate) const UNTRUSTED_WRITE_MASK: u32 = 0x0000_0002 // FILE_WRITE_DATA
    | 0x0000_0004 // FILE_APPEND_DATA
    | 0x0000_0010 // FILE_WRITE_EA
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn MoveFileExW(lpExistingFileName: *const u16, lpNewFileName: *const u16, dwFlags: u32) -> i32;
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct DnsSnapshot {
    /// Provenance marker; snapshots without it are never replayed.
    #[serde(default)]
    marker: String,
    /// Empty servers means DNS came from DHCP.
    interfaces: Vec<InterfaceState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InterfaceState {
    index: u32,
    alias: String,
    servers: Vec<String>,
}

pub(crate) fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

struct SdGuard(PSECURITY_DESCRIPTOR);

impl Drop for SdGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

struct HandleGuard(*mut std::ffi::c_void);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// Kernel-reported system directory, never an inherited environment variable.
fn system_directory() -> Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || len as usize >= buf.len() {
        return Err(Error::last_os_error());
    }
    Ok(PathBuf::from(std::ffi::OsString::from_wide(
        &buf[..len as usize],
    )))
}

/// System drive root, e.g. `C:\`, derived from the kernel system directory.
pub(crate) fn system_drive_root() -> Result<PathBuf> {
    let sys = system_directory()?;
    sys.ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .ok_or_else(|| Error::other("cannot derive the system drive root"))
}

/// Pinned, absolute elevated state directory (`<system drive>\ProgramData\albus`).
pub(crate) fn trusted_programdata_dir() -> Result<PathBuf> {
    Ok(system_drive_root()?.join("ProgramData").join("albus"))
}

fn snapshot_dir() -> Result<PathBuf> {
    if crate::core::ebpf::is_root() {
        // Elevated: pin the directory. ProgramData/LOCALAPPDATA from the
        // environment is caller-influenced and must not redirect this path.
        trusted_programdata_dir()
    } else {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| Error::other("LOCALAPPDATA is not set"))?;
        if !base.is_absolute() {
            return Err(Error::other("LOCALAPPDATA is not an absolute path"));
        }
        Ok(base.join("albus"))
    }
}

fn snapshot_path() -> Result<PathBuf> {
    Ok(snapshot_dir()?.join("dns-original.json"))
}

/// A SID is trusted when it is SYSTEM, Administrators, or this process's own
/// token user (an elevated admin's user SID, not the BA group SID).
pub(crate) fn is_trusted_sid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    unsafe {
        if IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(sid, WinCreatorOwnerSid) != 0
        {
            return true;
        }
        // Program Files is owned by TrustedInstaller on a stock Windows image;
        // treating that default as untrusted would make the pinned service
        // image impossible to install.
        let trusted_installer =
            wide("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        let mut ti_buf = [0u8; 68];
        let mut ti: PSID = ti_buf.as_mut_ptr() as PSID;
        if ConvertStringSidToSidW(trusted_installer.as_ptr(), &mut ti) != 0
            && EqualSid(sid, ti) != 0
        {
            return true;
        }
        let token = GetCurrentProcess();
        let mut token_handle: *mut std::ffi::c_void = std::ptr::null_mut();
        if OpenProcessToken(token, TOKEN_QUERY, &mut token_handle) == 0 {
            return false;
        }
        let _guard = HandleGuard(token_handle);
        // Aligned storage: TOKEN_USER contains pointers and must not be read
        // through an unaligned byte buffer.
        let mut buf = [0u64; 128];
        let mut needed = 0u32;
        if GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            (buf.len() * 8) as u32,
            &mut needed,
        ) == 0
        {
            return false;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        EqualSid(user.User.Sid, sid) != 0
    }
}

/// Checks whether an ACL grants `mask` to trusted (`true`) or untrusted
/// (`false`) trustees. A NULL DACL grants everybody and is fail-closed.
pub(crate) fn dacl_grants(dacl: *mut ACL, mask: u32, want_trusted: bool) -> Result<bool> {
    if dacl.is_null() {
        return Ok(!want_trusted);
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    let ok = unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    for i in 0..info.AceCount {
        let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
            return Err(Error::last_os_error());
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
            continue; // deny/audit ACEs do not grant rights
        }
        let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
        let sid = std::ptr::addr_of!((*allowed).SidStart) as PSID;
        if is_trusted_sid(sid) == want_trusted && allowed.Mask & mask != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn dacl_from_sd(sd: PSECURITY_DESCRIPTOR) -> Result<*mut ACL> {
    let mut present = 0i32;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut defaulted = 0i32;
    let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 || present == 0 || dacl.is_null() {
        return Err(Error::other("security descriptor has no DACL"));
    }
    Ok(dacl)
}

fn open_no_follow_raw(path: &Path, opts: &OpenOptions, directory: bool) -> Result<File> {
    let mut opts = opts.clone();
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    let file = opts.open(path)?;
    let attrs = file.metadata()?.file_attributes();
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(Error::other(format!(
            "refusing reparse point at {}",
            path.display()
        )));
    }
    let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
    if is_dir != directory {
        return Err(Error::other(format!(
            "unexpected file type at {}",
            path.display()
        )));
    }
    Ok(file)
}

pub(crate) fn open_no_follow(path: &Path, opts: &OpenOptions) -> Result<File> {
    let file = open_no_follow_raw(path, opts, false)?;
    let handle = file.as_raw_handle() as *mut std::ffi::c_void;
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(Error::other(format!("GetSecurityInfo failed: {}", rc)));
    }
    let _guard = SdGuard(sd);
    if !is_trusted_sid(owner) {
        return Err(Error::other(format!(
            "refusing untrusted owner at {}",
            path.display()
        )));
    }
    Ok(file)
}

fn open_dir_no_follow(path: &Path) -> Result<File> {
    open_no_follow_raw(path, OpenOptions::new().read(true), true)
}

/// True if a directory/file ACL grants write rights to an untrusted principal.
pub(crate) fn path_acl_grants_untrusted(path: &Path, mask: u32, directory: bool) -> Result<bool> {
    let file = if directory {
        open_dir_no_follow(path)?
    } else {
        open_no_follow(path, OpenOptions::new().read(true))?
    };
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle() as *mut std::ffi::c_void,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(Error::other(format!("GetSecurityInfo failed: {}", rc)));
    }
    let _guard = SdGuard(sd);
    dacl_grants(dacl, mask, false)
}

/// Creates the state directory and pins an administrators/SYSTEM-only DACL
/// that children inherit. Fails closed if the directory is a link or cannot
/// be hardened.
pub(crate) fn harden_directory(path: &Path) -> Result<()> {
    // A non-elevated process uses its own LOCALAPPDATA; there is no privilege
    // boundary to harden there, and stripping the owner's ACE would lock it out.
    if !crate::core::ebpf::is_root() {
        return fs::create_dir_all(path);
    }

    // Elevated: create with the protected descriptor in one step so the
    // directory never exists briefly with inherited, user-writable ACEs.
    let sddl = wide("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sd_size = 0u32;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    let _sd_guard = SdGuard(sd);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide_path = wide(path.to_string_lossy().as_ref());
    let created = unsafe { CreateDirectoryW(wide_path.as_ptr(), &attributes) };
    if created == 0 {
        let err = Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(err);
        }
    }

    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(Error::other(format!(
            "refusing non-directory state path {}",
            path.display()
        )));
    }
    let wide_path = wide(path.to_string_lossy().as_ref());
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            WRITE_DAC | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return Err(Error::last_os_error());
    }
    let dir = HandleGuard(handle);
    let dacl = dacl_from_sd(sd)?;
    // Take ownership as well: a pre-existing untrusted owner keeps WRITE_DAC
    // even after the DACL is replaced and could re-grant itself write access.
    let mut sid_buf = [0u8; 68];
    let mut sid_len = sid_buf.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sid_buf.as_mut_ptr() as PSID,
            &mut sid_len,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    // A trusted current owner needs no owner reassignment; setting an owner
    // requires SeTakeOwnershipPrivilege, which an ordinary elevated token need
    // not have enabled. Reassign only when the existing owner is untrusted.
    let mut current_owner: PSID = std::ptr::null_mut();
    let mut owner_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let owner_rc = unsafe {
        GetSecurityInfo(
            dir.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut current_owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut owner_sd,
        )
    };
    if owner_rc != 0 {
        return Err(Error::other(format!(
            "GetSecurityInfo(owner) failed: {owner_rc}"
        )));
    }
    let _owner_guard = SdGuard(owner_sd);
    let take_owner = !is_trusted_sid(current_owner);
    let rc = unsafe {
        SetSecurityInfo(
            dir.0,
            SE_FILE_OBJECT,
            if take_owner {
                DACL_SECURITY_INFORMATION
                    | OWNER_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            },
            if take_owner {
                sid_buf.as_ptr() as PSID
            } else {
                std::ptr::null_mut()
            },
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(Error::other(format!(
            "SetSecurityInfo(fail-closed DACL{}) failed: {}",
            if take_owner { " and owner" } else { "" },
            rc
        )));
    }
    if path_acl_grants_untrusted(path, UNTRUSTED_WRITE_MASK, true)? {
        return Err(Error::other(format!(
            "refusing writable state directory {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn powershell_path() -> Result<PathBuf> {
    // Absolute, kernel-derived path. Never resolve `powershell.exe` by name:
    // env_clear() cannot stop the application-directory/CWD search order.
    Ok(system_directory()?
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe"))
}

fn powershell(script: &str) -> Result<String> {
    let mut cmd = Command::new(powershell_path()?);
    cmd.env_clear();
    // PowerShell needs SystemRoot and a usable TEMP even with a clean env.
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
        script,
    ]);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(Error::other(format!(
            "PowerShell DNS command failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn query_interfaces() -> Result<Vec<InterfaceState>> {
    let script = r#"
Get-DnsClientServerAddress -AddressFamily IPv4 |
  Where-Object { $_.ServerAddresses.Count -gt 0 -and $_.InterfaceAlias -notlike '*Loopback*' } |
  ForEach-Object {
    [pscustomobject]@{
      index = $_.InterfaceIndex
      alias = $_.InterfaceAlias
      servers = @($_.ServerAddresses | ForEach-Object { $_.ToString() })
    }
  } | ConvertTo-Json -Compress -Depth 4
"#;
    let text = powershell(script)?;
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(text.trim())
        .map_err(|e| Error::other(format!("could not parse DNS interface snapshot: {}", e)))?;
    let rows = match value {
        serde_json::Value::Array(a) => a,
        serde_json::Value::Null => Vec::new(),
        other => vec![other], // a single object when there is one interface
    };
    let mut out = Vec::new();
    for row in rows {
        let index = row
            .get("index")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| Error::other("DNS interface row has no numeric index"))?
            as u32;
        let alias = row
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let servers = row
            .get("servers")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        out.push(InterfaceState {
            index,
            alias,
            servers,
        });
    }
    Ok(out)
}

/// Validates IP literals before splicing them into PowerShell commands.
fn validate_servers(servers: &[String]) -> Result<()> {
    for s in servers {
        if s.parse::<std::net::IpAddr>().is_err() {
            return Err(Error::other(format!(
                "refusing non-IP DNS server in snapshot: {:?}",
                s
            )));
        }
    }
    Ok(())
}

fn parse_snapshot(text: &str) -> Result<DnsSnapshot> {
    let snapshot: DnsSnapshot = serde_json::from_str(text)
        .map_err(|e| Error::other(format!("invalid DNS snapshot: {}", e)))?;
    if snapshot.marker != SNAPSHOT_MARKER {
        return Err(Error::other(
            "refusing DNS snapshot without the albus provenance marker",
        ));
    }
    for iface in &snapshot.interfaces {
        validate_servers(&iface.servers)?;
    }
    Ok(snapshot)
}

/// Atomically installs a snapshot: exclusive temp create, no-follow checks,
/// then a replacing move that never follows a reparse point at the target.
fn write_snapshot(snapshot: &DnsSnapshot) -> Result<()> {
    let dir = snapshot_dir()?;
    harden_directory(&dir)?;
    let final_path = dir.join("dns-original.json");

    // Refuse to touch a planted link or non-regular destination.
    match fs::symlink_metadata(&final_path) {
        Ok(meta) => {
            let attrs = meta.file_attributes();
            if attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(Error::other(format!(
                    "refusing non-regular DNS snapshot path {}",
                    final_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let json = serde_json::to_string_pretty(snapshot)
        .map_err(|e| Error::other(format!("could not serialize DNS snapshot: {}", e)))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        "dns-original.json.tmp-{}-{}",
        std::process::id(),
        nanos
    ));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = open_no_follow(&tmp, &opts)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
    }
    let from = wide(&tmp);
    let to = wide(&final_path);
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        let err = Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn read_snapshot() -> Result<DnsSnapshot> {
    let path = snapshot_path()?;
    // FILE_FLAG_OPEN_REPARSE_POINT + post-open owner/type checks: a planted
    // link is refused rather than followed into the elevated replay path.
    let mut file = open_no_follow(&path, OpenOptions::new().read(true))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    parse_snapshot(&text)
}

fn set_interfaces(interfaces: &[InterfaceState], servers: &[String]) -> Result<()> {
    validate_servers(servers)?;
    let literals = servers
        .iter()
        .map(|s| format!("'{}'", s))
        .collect::<Vec<_>>()
        .join(",");
    for iface in interfaces {
        let script = format!(
            "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}) -ErrorAction Stop",
            iface.index, literals
        );
        powershell(&script)?;
    }
    let _ = powershell("Clear-DnsClientCache");
    Ok(())
}

fn reset_interfaces(interfaces: &[InterfaceState]) -> Result<()> {
    let mut failed = Vec::new();
    for iface in interfaces {
        validate_servers(&iface.servers)?;
        let script = if iface.servers.is_empty() {
            format!(
                "Reset-DnsClientServerAddress -InterfaceIndex {} -ErrorAction Stop",
                iface.index
            )
        } else {
            let literals = iface
                .servers
                .iter()
                .map(|s| format!("'{}'", s))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}) -ErrorAction Stop",
                iface.index, literals
            )
        };
        if let Err(e) = powershell(&script) {
            failed.push(format!("{} (index {}): {}", iface.alias, iface.index, e));
        }
    }
    let _ = powershell("Clear-DnsClientCache");
    if failed.is_empty() {
        Ok(())
    } else {
        Err(Error::other(format!(
            "could not restore DNS on: {}",
            failed.join("; ")
        )))
    }
}

/// No-op on Windows so both platforms share one rollback sequence.
pub fn revert_resolvectl_dns() {}

/// Prevents any further privileged resolver rewrite (canary heal included).
pub(crate) fn begin_shutdown() {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn shutdown_started() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

/// Bounded wait for the central shutdown path to finish its DNS restore.
pub(crate) fn wait_for_restore(timeout: Duration) -> bool {
    let start = Instant::now();
    while !DNS_RESTORED.load(Ordering::SeqCst) && start.elapsed() < timeout {
        thread::sleep(Duration::from_millis(10));
    }
    DNS_RESTORED.load(Ordering::SeqCst)
}

/// Points active interfaces at the local DoH listener, snapshotting the originals.
pub fn set_system_dns() -> Result<()> {
    // Serialise so racing callers cannot overwrite each other's snapshot.
    let _guard = DNS_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if shutdown_started() || crate::dns::server::dns_restore_completed() {
        return Err(Error::other(
            "DNS shutdown/restore completed; refusing further rewrite",
        ));
    }

    // A pre-existing snapshot is preserved only after it passes marker, owner,
    // reparse and IP-literal validation. A planted/unvalidated file is refused
    // (never replayed and never silently replaced).
    let path = snapshot_path()?;
    let existing = match fs::symlink_metadata(&path) {
        Ok(_) => Some(read_snapshot()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if existing.is_none() {
        let snapshot = DnsSnapshot {
            marker: SNAPSHOT_MARKER.to_string(),
            interfaces: query_interfaces()?,
        };
        write_snapshot(&snapshot)?;
        info!(
            interfaces = snapshot.interfaces.len(),
            "saved original Windows DNS configuration"
        );
    }
    let interfaces = query_interfaces()?;
    set_interfaces(&interfaces, &["127.0.0.1".to_string()])?;
    DNS_RESTORED.store(false, Ordering::SeqCst);
    Ok(())
}

/// Restores the per-interface configuration from the snapshot.
pub fn restore_system_dns() -> Result<()> {
    // Pairs with the set lock so restore never sees a half-written snapshot.
    let _guard = DNS_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let path = snapshot_path()?;
    let snapshot = read_snapshot()?;
    reset_interfaces(&snapshot.interfaces)?;
    fs::remove_file(&path)?;
    // Stop the shared leak canary on Windows too (the Unix backend already
    // does this). An in-flight tick can then no longer re-apply loopback DNS.
    crate::dns::server::mark_dns_restored();
    DNS_RESTORED.store(true, Ordering::SeqCst);
    info!("system DNS restored from snapshot");
    Ok(())
}

/// Restores DNS only when an albus snapshot exists.
pub fn cleanup_system_dns() -> Result<bool> {
    revert_resolvectl_dns();
    let path = snapshot_path()?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    restore_system_dns()?;
    Ok(true)
}

/// Returns the virtual path itself as the canary's write target.
pub fn resolve_write_target(path: &Path) -> Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// Renders live DNS state as resolv.conf text for the shared canary.
pub fn read_nofollow(_path: &Path) -> Result<String> {
    static CACHE: OnceLock<Mutex<Option<(Instant, String)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((at, text)) = guard.as_ref() {
            if at.elapsed() < Duration::from_secs(5) {
                return Ok(text.clone());
            }
        }
    }
    let interfaces = query_interfaces()?;
    let mut exclusive = !interfaces.is_empty();
    let mut lines = vec!["# albus: DoH DNS active".to_string()];
    for iface in &interfaces {
        if iface.servers.len() != 1 || iface.servers[0] != "127.0.0.1" {
            exclusive = false;
            for s in &iface.servers {
                lines.push(format!("nameserver {}", s));
            }
        }
    }
    if exclusive {
        lines.push("nameserver 127.0.0.1".to_string());
    }
    let text = format!("{}\n", lines.join("\n"));
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), text.clone()));
    }
    Ok(text)
}

/// True when albus alone owns DNS with a single loopback nameserver.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_directory_creates_a_protected_directory() {
        let dir = std::env::temp_dir().join(format!("albus_harden_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        harden_directory(&dir).expect("harden temp directory");
        assert!(dir.is_dir(), "protected directory must exist");
        if crate::core::ebpf::is_root() {
            assert!(
                !path_acl_grants_untrusted(&dir, UNTRUSTED_WRITE_MASK, true).expect("ACL check"),
                "elevated directory must not grant untrusted write access"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exclusivity_predicate_matches_the_repair() {
        assert!(resolver_is_albus_exclusive(
            "# albus: DoH DNS active\nnameserver 127.0.0.1\n"
        ));
        assert!(!resolver_is_albus_exclusive(
            "# albus: DoH DNS active\nnameserver 127.0.0.1\nnameserver 8.8.8.8\n"
        ));
        assert!(!resolver_is_albus_exclusive("nameserver 192.168.1.1\n"));
    }

    #[test]
    fn server_literals_are_validated() {
        assert!(validate_servers(&["127.0.0.1".into(), "::1".into()]).is_ok());
        assert!(validate_servers(&["8.8.8.8; Remove-DnsClientServerAddress".into()]).is_err());
    }

    #[test]
    fn snapshot_round_trips() {
        let snap = DnsSnapshot {
            marker: SNAPSHOT_MARKER.to_string(),
            interfaces: vec![InterfaceState {
                index: 7,
                alias: "Ethernet".into(),
                servers: vec!["192.168.1.1".into()],
            }],
        };
        let json = serde_json::to_string(&snap).unwrap();
        let back = parse_snapshot(&json).unwrap();
        assert_eq!(back.interfaces[0].index, 7);
        assert_eq!(back.interfaces[0].servers, vec!["192.168.1.1"]);
    }

    #[test]
    fn unmarked_or_injected_snapshot_is_rejected() {
        let unmarked =
            r#"{"interfaces":[{"index":7,"alias":"Ethernet","servers":["192.168.1.1"]}]}"#;
        assert!(parse_snapshot(unmarked).is_err());

        let injected = format!(
            r#"{{"marker":"{}","interfaces":[{{"index":7,"alias":"Ethernet","servers":["8.8.8.8; Remove-DnsClientServerAddress"]}}]}}"#,
            SNAPSHOT_MARKER
        );
        assert!(parse_snapshot(&injected).is_err());
    }

    #[test]
    fn powershell_is_pinned_to_an_absolute_system_path() {
        let path = powershell_path().unwrap();
        assert!(path.is_absolute());
        assert_eq!(path.file_name().unwrap(), "powershell.exe");
        assert!(path.ends_with("WindowsPowerShell\\v1.0\\powershell.exe"));
    }

    #[test]
    fn elevated_state_dir_is_pinned_under_the_system_drive() {
        let dir = trusted_programdata_dir().unwrap();
        assert!(dir.is_absolute());
        assert!(dir.ends_with("ProgramData\\albus"));
        assert!(!dir.to_string_lossy().contains("LOCALAPPDATA"));
    }

    #[test]
    fn null_dacl_is_fail_closed() {
        assert!(dacl_grants(std::ptr::null_mut(), UNTRUSTED_WRITE_MASK, false).unwrap());
        assert!(!dacl_grants(std::ptr::null_mut(), UNTRUSTED_WRITE_MASK, true).unwrap());
        assert!(!is_trusted_sid(std::ptr::null_mut()));
    }

    #[test]
    fn no_op_revert_does_not_panic() {
        revert_resolvectl_dns();
    }
}
