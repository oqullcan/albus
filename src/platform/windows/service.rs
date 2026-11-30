//! Windows service management surface.

use crate::app::cli::{RunArgs, ServiceCommands};
use crate::core::ebpf::is_root;
use crate::platform::windows::dns as win_dns;
use std::error::Error;
use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tracing::info;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
    SE_SERVICE,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceObjectSecurity,
    QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION, SC_ACTION_NONE, SC_ACTION_RESTART,
    SC_MANAGER_ALL_ACCESS, SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_USER_DEFINED_CONTROL,
    SERVICE_WIN32_OWN_PROCESS,
};

const FLUSH_CACHE_CONTROL: u32 = 128;
const STATE_POLL_TIMEOUT: Duration = Duration::from_secs(15);
const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
/// GENERIC_EXECUTE/ALL map to SERVICE_USER_DEFINED_CONTROL for services.
const FLUSH_RIGHTS_MASK: u32 = SERVICE_USER_DEFINED_CONTROL
    | 0x2000_0000 // GENERIC_EXECUTE
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000 // GENERIC_WRITE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000; // WRITE_OWNER
/// Only SYSTEM and Administrators may hold user-defined-control rights;
/// ordinary users keep status queries for the panel but get no control rights.
const SERVICE_SDDL: &str = "D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)\
(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LC;;;IU)(A;;LC;;;BU)";

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> u32;
    fn ExitProcess(code: u32) -> !;
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// Builds the fail-closed service DACL (SYSTEM + Administrators only).
fn service_security_descriptor() -> Result<PSECURITY_DESCRIPTOR, DynErr> {
    let sddl = win_dns::wide(SERVICE_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut size = 0u32;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut size,
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(failure(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    Ok(sd)
}

fn dacl_of(sd: PSECURITY_DESCRIPTOR) -> Result<*mut windows_sys::Win32::Security::ACL, DynErr> {
    let mut present = 0i32;
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut defaulted = 0i32;
    let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    if ok == 0 || present == 0 || dacl.is_null() {
        return Err("service security descriptor has no DACL".into());
    }
    Ok(dacl)
}

/// Pins the service DACL both at install and whenever an existing service is
/// verified, so control 128 is never governed by the SCM default DACL.
fn pin_service_dacl(handle: windows_sys::Win32::System::Services::SC_HANDLE) -> Result<(), DynErr> {
    let sd = service_security_descriptor()?;
    let _guard = SecurityDescriptorGuard(sd);
    let dacl = dacl_of(sd)?;
    let rc = unsafe {
        SetSecurityInfo(
            handle,
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("SetSecurityInfo(service DACL) failed: {}", rc).into());
    }
    Ok(())
}

/// Runtime check in the control handler: refuse control 128 if the installed
/// service DACL has been loosened to let a non-administrator send it.
fn flush_control_authorised() -> bool {
    let svc = match service(SERVICE_QUERY_CONFIG | READ_CONTROL_ACCESS) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceObjectSecurity(
            svc.0,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if ok != 0 || needed == 0 {
        return false;
    }
    // Aligned storage for the self-relative security descriptor returned by SCM.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8) + 1];
    let sd = buf.as_mut_ptr() as PSECURITY_DESCRIPTOR;
    let ok = unsafe {
        QueryServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd, needed, &mut needed)
    };
    if ok == 0 {
        return false;
    }
    let dacl = match dacl_of(sd) {
        Ok(d) => d,
        Err(_) => return false,
    };
    !win_dns::dacl_grants(dacl, FLUSH_RIGHTS_MASK, false).unwrap_or(true)
        && win_dns::dacl_grants(dacl, FLUSH_RIGHTS_MASK, true).unwrap_or(false)
}

type DynErr = Box<dyn Error + Send + Sync>;

fn failure(what: &str) -> DynErr {
    let code = unsafe { GetLastError() };
    format!(
        "{} failed: {} (win32 error {})",
        what,
        std::io::Error::from_raw_os_error(code as i32),
        code
    )
    .into()
}

fn require_admin(action: &str) -> Result<(), DynErr> {
    if !is_root() {
        return Err(format!(
            "{} requires Administrator privileges â€” run from an elevated terminal",
            action
        )
        .into());
    }
    Ok(())
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// SCM service state, preserving unknown raw codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    Unknown(u32),
}

pub const SERVICE_NAME: &str = "albus";

pub fn parse_state(raw: u32) -> ServiceState {
    match raw {
        1 => ServiceState::Stopped,
        2 => ServiceState::StartPending,
        3 => ServiceState::StopPending,
        4 => ServiceState::Running,
        5 => ServiceState::ContinuePending,
        6 => ServiceState::PausePending,
        7 => ServiceState::Paused,
        other => ServiceState::Unknown(other),
    }
}

struct ScHandle(windows_sys::Win32::System::Services::SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn manager() -> Result<ScHandle, DynErr> {
    let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
    if h.is_null() {
        Err(failure("OpenSCManagerW"))
    } else {
        Ok(ScHandle(h))
    }
}

fn service(desired: u32) -> Result<ScHandle, DynErr> {
    let mgr = manager()?;
    let name = wide(SERVICE_NAME);
    let h = unsafe { OpenServiceW(mgr.0, name.as_ptr(), desired) };
    if h.is_null() {
        Err(failure(&format!(
            "OpenServiceW({}) â€” is the service installed?",
            SERVICE_NAME
        )))
    } else {
        Ok(ScHandle(h))
    }
}

fn binary_path(handle: &ScHandle) -> Result<String, DynErr> {
    let mut needed: u32 = 0;
    let ok = unsafe { QueryServiceConfigW(handle.0, std::ptr::null_mut(), 0, &mut needed) };
    if ok != 0 || needed == 0 {
        return Err(failure("QueryServiceConfigW(size)"));
    }
    // Over-aligned buffer: the config struct contains pointers.
    let words = (needed as usize).div_ceil(8);
    let mut buf = vec![0u64; words];
    let ok = unsafe {
        QueryServiceConfigW(
            handle.0,
            buf.as_mut_ptr() as *mut _,
            (words * 8) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(failure("QueryServiceConfigW"));
    }
    let cfg = unsafe {
        &*buf
            .as_ptr()
            .cast::<windows_sys::Win32::System::Services::QUERY_SERVICE_CONFIGW>()
    };
    if cfg.lpBinaryPathName.is_null() {
        return Err("service has no binary path".into());
    }
    // Decode the wide string directly; CStr is single-byte.
    let mut units = Vec::new();
    let mut p = cfg.lpBinaryPathName;
    for _ in 0..32768 {
        let c = unsafe { *p };
        if c == 0 {
            break;
        }
        units.push(c);
        p = unsafe { p.add(1) };
    }
    Ok(String::from_utf16_lossy(&units))
}

/// Absolute, trusted install location. Never register `current_exe()` blindly:
/// the documented per-user location is writable by the invoking user and would
/// become LocalSystem code at boot.
fn pinned_install_image() -> Result<PathBuf, DynErr> {
    Ok(win_dns::system_drive_root()?
        .join("Program Files")
        .join("albus")
        .join("albus.exe"))
}

/// Validates the final ImagePath file and every parent before registration.
fn validate_service_image(image: &Path, requested: &Path) -> Result<(), DynErr> {
    if !image.is_absolute() {
        return Err("service image path must be absolute".into());
    }
    let meta = std::fs::symlink_metadata(image)
        .map_err(|e| format!("service image is missing or unreadable: {}", e))?;
    let attrs = meta.file_attributes();
    if !meta.is_file() || attrs & (0x0000_0010 | 0x0000_0400) != 0 {
        return Err("service image is not a regular, non-reparse file".into());
    }

    let mut parent = image.parent();
    while let Some(dir) = parent {
        // The drive root carries stock ACL entries for Authenticated Users;
        // it is OS-protected and not a writable install location.
        if dir.parent().is_none() {
            break;
        }
        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("cannot inspect service image parent: {}", e))?;
        if meta.file_attributes() & 0x0000_0400 != 0 {
            return Err(format!(
                "refusing reparse point in service image parent {}",
                dir.display()
            )
            .into());
        }
        if win_dns::path_acl_grants_untrusted(dir, win_dns::UNTRUSTED_WRITE_MASK, true)? {
            return Err(format!(
                "service image parent {} is writable by an untrusted principal",
                dir.display()
            )
            .into());
        }
        parent = dir.parent();
    }

    if win_dns::path_acl_grants_untrusted(image, win_dns::UNTRUSTED_WRITE_MASK, false)? {
        return Err("service image is writable by an untrusted principal".into());
    }
    if requested.canonicalize()? != image.canonicalize()? {
        return Err(format!(
            "refusing to install a service image from {}; place the binary at {} first",
            requested.display(),
            image.display()
        )
        .into());
    }
    Ok(())
}

/// Every flag `RunArgs::explicit_flags()` can emit. An unknown token is an
/// injection, not a setting, so it must never reach an ImagePath.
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

/// Fail-closed allowlist for one generated argument token. Quotes and
/// whitespace must not survive: the SCM splits ImagePath arguments, so a
/// caller-controlled quote could otherwise break out of the pinned image path.
fn safe_flag_token(token: &str) -> bool {
    !token.is_empty()
        && !token.contains("..")
        && token.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ',' | ':' | '/' | '@' | '+')
        })
}

/// Renders only flags the caller explicitly supplied into an ImagePath-safe
/// argument tail. Unsafe free-form values fail the install instead of being
/// quoted into a LocalSystem command line.
fn render_explicit_flags(args: &RunArgs) -> Result<String, DynErr> {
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
        // A value beginning with '-' could be parsed as another switch by the
        // CLI, growing argv beyond the typed flag/value pair it belongs to.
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

/// Builds the LocalSystem service BinaryPathName: the pinned absolute image,
/// the hidden `--service` marker, then only explicit run flags. Defaults and
/// caller-controlled paths never enter this string.
fn build_binary_path(image: &Path, args: &RunArgs) -> Result<String, DynErr> {
    let image_str = image.to_string_lossy();
    if image_str.is_empty() || image_str.contains('"') || image_str.chars().any(|c| c.is_control())
    {
        return Err("security violation: service image path contains unsafe characters".into());
    }
    Ok(format!(
        "\"{}\" {}{}",
        image_str,
        SERVICE_FLAG,
        render_explicit_flags(args)?
    ))
}

/// Installs (or verifies) the `albus` demand-start service.
pub fn install(exe_path: &Path, args: &RunArgs) -> Result<(), DynErr> {
    require_admin("service install")?;
    let image = pinned_install_image()?;
    validate_service_image(&image, exe_path)?;
    let binary = build_binary_path(&image, args)?;
    let mgr = manager()?;
    let name = wide(SERVICE_NAME);
    let display = wide("albus DPI");
    let binary_w = wide(&binary);
    let existing = unsafe { OpenServiceW(mgr.0, name.as_ptr(), SERVICE_ALL_ACCESS) };
    if !existing.is_null() {
        let existing = ScHandle(existing);
        let current = binary_path(&existing)?;
        if current == binary {
            // Re-pin even a previously installed service: its DACL may have
            // been created by an older build with the SCM default.
            pin_service_dacl(existing.0)?;
            info!("albus service already installed with the same binary path");
            return Ok(());
        }
        return Err(format!(
            "albus service is installed with a different binary path ({:?}); uninstall it first",
            current
        )
        .into());
    }
    let h = unsafe {
        CreateServiceW(
            mgr.0,
            name.as_ptr(),
            display.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            binary_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if h.is_null() {
        return Err(failure("CreateServiceW"));
    }
    // Immediately replace the SCM default DACL: it may grant
    // SERVICE_USER_DEFINED_CONTROL to a standard user.
    pin_service_dacl(h)?;
    // A trailing NONE action stops endless restarts of a failing service.
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 1000,
        },
        SC_ACTION {
            Type: SC_ACTION_NONE,
            Delay: 0,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 3600,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    let ok = unsafe {
        ChangeServiceConfig2W(
            h,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &failure_actions as *const _ as *const std::ffi::c_void,
        )
    };
    unsafe { CloseServiceHandle(h) };
    if ok == 0 {
        return Err(failure("ChangeServiceConfig2W(FAILURE_ACTIONS)"));
    }
    info!("installed albus service: {}", binary);
    Ok(())
}

pub fn uninstall() -> Result<(), DynErr> {
    require_admin("service uninstall")?;
    if query_state()? != ServiceState::Stopped {
        return Err("albus service is still running; stop it before uninstalling".into());
    }
    let svc = service(SERVICE_ALL_ACCESS)?;
    let ok = unsafe { DeleteService(svc.0) };
    if ok == 0 {
        return Err(failure("DeleteService"));
    }
    info!("uninstalled albus service");
    Ok(())
}

fn wait_for_state(target: ServiceState) -> Result<(), DynErr> {
    let start = Instant::now();
    loop {
        let state = query_state()?;
        if state == target {
            return Ok(());
        }
        if matches!(state, ServiceState::Stopped) && target != ServiceState::Stopped {
            return Err(format!("albus service stopped while waiting for {:?}", target).into());
        }
        if start.elapsed() > STATE_POLL_TIMEOUT {
            return Err(
                format!("timed out waiting for {:?} (current: {:?})", target, state).into(),
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn start() -> Result<(), DynErr> {
    require_admin("service start")?;
    let svc = service(SERVICE_START | SERVICE_QUERY_STATUS)?;
    if query_state()? == ServiceState::Running {
        return Ok(());
    }
    let ok = unsafe { StartServiceW(svc.0, 0, std::ptr::null()) };
    if ok == 0 {
        return Err(failure("StartServiceW"));
    }
    wait_for_state(ServiceState::Running)
}

pub fn stop() -> Result<(), DynErr> {
    require_admin("service stop")?;
    let svc = service(SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    if query_state()? == ServiceState::Stopped {
        return Ok(());
    }
    let mut status = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let ok = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        return Err(failure("ControlService(STOP)"));
    }
    wait_for_state(ServiceState::Stopped)
}

pub fn restart() -> Result<(), DynErr> {
    if query_state()? != ServiceState::Stopped {
        stop()?;
    }
    start()
}

pub fn query_state() -> Result<ServiceState, DynErr> {
    let svc = service(SERVICE_QUERY_STATUS)?;
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed: u32 = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            &mut status as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(failure("QueryServiceStatusEx"));
    }
    Ok(parse_state(status.dwCurrentState))
}

/// Panel's Flush Cache action: user-defined service control code 128.
pub fn send_flush_cache() -> Result<(), DynErr> {
    require_admin("flush cache")?;
    let svc = service(SERVICE_ALL_ACCESS)?;
    let mut status = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    let ok = unsafe { ControlService(svc.0, FLUSH_CACHE_CONTROL, &mut status) };
    if ok == 0 {
        return Err(failure("ControlService(FLUSH_CACHE)"));
    }
    Ok(())
}

/// Stable name of a service command, used in logs and by the CLI test.
pub(crate) fn service_command_name(cmd: &ServiceCommands) -> &'static str {
    match cmd {
        ServiceCommands::Install(_) => "install",
        ServiceCommands::Uninstall => "uninstall",
        ServiceCommands::Start => "start",
        ServiceCommands::Stop => "stop",
    }
}

pub fn handle_service_command(
    cmd: ServiceCommands,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    info!(command = service_command_name(&cmd), "service command");
    match cmd {
        ServiceCommands::Install(args) => {
            let exe = std::env::current_exe()?;
            crate::output::spinner("installing service", || install(&exe, &args))
        }
        ServiceCommands::Uninstall => crate::output::spinner("uninstalling service", uninstall),
        ServiceCommands::Start => crate::output::spinner("starting service", start),
        ServiceCommands::Stop => crate::output::spinner("stopping service", stop),
    }
}

/// Exact hidden flag used by the generated service binary path.
pub const SERVICE_FLAG: &str = "--service";

/// Safe: the status handle is only used under CONTEXT.
struct StatusHandle(SERVICE_STATUS_HANDLE);
unsafe impl Send for StatusHandle {}
unsafe impl Sync for StatusHandle {}

struct ServiceContext {
    status: Mutex<StatusHandle>,
    stop_tx: watch::Sender<bool>,
    dns: Mutex<Option<Arc<crate::dns::DnsServer>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}
static CONTEXT: OnceLock<ServiceContext> = OnceLock::new();

/// Explicit run flags installed into the service BinaryPathName, parsed by
/// `main` before the SCM dispatcher takes over.
static SERVICE_ARGS: OnceLock<RunArgs> = OnceLock::new();

pub(crate) fn service_log_path() -> Result<PathBuf, DynErr> {
    // Pinned to the kernel-derived elevated directory; never the env-derived
    // runtime_dir() with its '.' fallback.
    Ok(win_dns::trusted_programdata_dir()?.join("service.log"))
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct SharedFile(Arc<Mutex<std::fs::File>>);

impl std::io::Write for SharedFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        lock(&self.0).flush()
    }
}

fn open_service_log() -> Result<std::fs::File, DynErr> {
    let path = service_log_path()?;
    let dir = path
        .parent()
        .ok_or_else(|| "service log has no parent directory".to_string())?;
    win_dns::harden_directory(dir)?;
    // FILE_FLAG_OPEN_REPARSE_POINT keeps the open on the final object; the
    // helper verifies owner, regular-file type and reparse-point absence.
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    Ok(win_dns::open_no_follow(&path, &opts)?)
}

fn service_log(msg: &str) {
    let mut file = match open_service_log() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("albus: service log unavailable: {}", e);
            return;
        }
    };
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Err(e) = writeln!(file, "{} {}", secs, msg) {
        eprintln!("albus: service log write failed: {}", e);
    }
}

fn set_service_status(current: u32, wait_hint: u32) {
    let Some(ctx) = CONTEXT.get() else { return };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current,
        dwControlsAccepted: SERVICE_ACCEPT_STOP,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe {
        SetServiceStatus(lock(&ctx.status).0, &status);
    }
}

unsafe extern "system" fn service_handler(
    control: u32,
    _event: u32,
    _data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(ctx) = CONTEXT.get() {
                let _ = ctx.stop_tx.send(true);
            }
            set_service_status(SERVICE_STOP_PENDING, 10_000);
        }
        FLUSH_CACHE_CONTROL => {
            // The SCM does not pass the sender's token to a handler, so the
            // privileged operation is gated on the installed service DACL
            // being restricted to Administrators/SYSTEM. Fail closed if it
            // cannot be verified.
            if !flush_control_authorised() {
                service_log("refused unauthorised flush cache control");
                return 0;
            }
            if let Some(ctx) = CONTEXT.get() {
                if let Some(dns) = lock(&ctx.dns).as_ref() {
                    dns.flush_cache();
                }
            }
        }
        _ => {}
    }
    0
}

/// Signals the engine's central shutdown path for service-mode stops.
pub(crate) fn notify_service_stop() {
    if let Some(ctx) = CONTEXT.get() {
        let _ = ctx.stop_tx.send(true);
    }
}

unsafe extern "system" fn service_entry(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    let status = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null())
    };
    if status.is_null() {
        service_log("RegisterServiceCtrlHandlerExW failed");
        unsafe { ExitProcess(1) };
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut stop_observer = stop_tx.subscribe();
    let (ready_tx, mut ready_rx) = watch::channel(false);
    CONTEXT.get_or_init(|| ServiceContext {
        status: Mutex::new(StatusHandle(status)),
        stop_tx,
        dns: Mutex::new(None),
        worker: Mutex::new(None),
    });
    set_service_status(SERVICE_START_PENDING, 10_000);

    let worker = thread::Builder::new()
        .name("albus-service-engine".into())
        .spawn(move || {
            // No console in a service: route tracing to the pinned log.
            match open_service_log() {
                Ok(file) => {
                    let writer = Arc::new(Mutex::new(file));
                    let subscriber = tracing_subscriber::fmt()
                        .with_max_level(tracing::Level::INFO)
                        .with_ansi(false)
                        .with_writer(move || SharedFile(writer.clone()))
                        .finish();
                    let _ = tracing::subscriber::set_global_default(subscriber);
                }
                Err(e) => eprintln!("albus: service tracing log unavailable: {}", e),
            }
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build();
            let result = match runtime {
                Ok(rt) => rt.block_on(async {
                    let mut cfg = crate::app::config::Config::load_or_default();
                    if let Some(args) = SERVICE_ARGS.get() {
                        args.apply_overrides(&mut cfg);
                    }
                    cfg.validate()?;
                    let mut engine = crate::core::engine::Engine::new(cfg)?;
                    engine.set_stop_receiver(stop_rx);
                    engine.set_ready_sender(ready_tx);
                    if let Some(ctx) = CONTEXT.get() {
                        *lock(&ctx.dns) = engine.dns_handle();
                    }
                    let stop_rate = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let rate_stop = Arc::clone(&stop_rate);
                    let rate_task = tokio::spawn(async move {
                        let mut ticker = tokio::time::interval(Duration::from_secs(1));
                        ticker.tick().await;
                        while !rate_stop.load(std::sync::atomic::Ordering::Relaxed) {
                            ticker.tick().await;
                            if let Some(count) = crate::output::flush_inject_rate(Instant::now()) {
                                tracing::info!(
                                    event = "inject",
                                    rate = count,
                                    "{}",
                                    format!("{count}/s")
                                );
                            }
                        }
                    });
                    let result = engine.run().await;
                    stop_rate.store(true, std::sync::atomic::Ordering::Relaxed);
                    rate_task.abort();
                    result
                }),
                Err(e) => Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>),
            };
            if let Err(e) = result {
                service_log(&format!("engine error: {}", e));
            }
        });

    match worker {
        Ok(handle) => {
            if let Some(ctx) = CONTEXT.get() {
                *lock(&ctx.worker) = Some(handle);
            }
        }
        Err(e) => {
            service_log(&format!("failed to spawn engine thread: {}", e));
            unsafe { ExitProcess(1) };
        }
    }

    // Stay START_PENDING until ready so failed opens are reported as failures.
    let start_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if *ready_rx.borrow_and_update() {
            set_service_status(SERVICE_RUNNING, 0);
            break;
        }
        if *stop_observer.borrow_and_update() {
            service_log("stop requested during START_PENDING");
            set_service_status(SERVICE_STOPPED, 0);
            unsafe { ExitProcess(0) };
        }
        let finished = CONTEXT
            .get()
            .and_then(|c| lock(&c.worker).as_ref().map(|h| h.is_finished()))
            .unwrap_or(false);
        if finished || Instant::now() > start_deadline {
            service_log("engine exited or timed out during startup");
            set_service_status(SERVICE_STOPPED, 0);
            unsafe { ExitProcess(1) };
        }
        thread::sleep(Duration::from_millis(200));
    }

    // Cleanup belongs to Engine::shutdown(), not this thread.
    loop {
        let finished = CONTEXT
            .get()
            .and_then(|c| lock(&c.worker).as_ref().map(|h| h.is_finished()))
            .unwrap_or(false);
        if finished {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    set_service_status(SERVICE_STOPPED, 0);
    unsafe { ExitProcess(0) };
}

/// Service entry point. Called only by `albus.exe --service`.
pub fn service_main(args: RunArgs) -> ! {
    let _ = SERVICE_ARGS.set(args);
    let name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr() as windows_sys::core::PWSTR,
            lpServiceProc: Some(service_entry),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        service_log("StartServiceCtrlDispatcherW failed");
        unsafe { ExitProcess(1) };
    }
    unsafe { ExitProcess(0) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_commands_have_stable_names() {
        assert_eq!(
            service_command_name(&ServiceCommands::Uninstall),
            "uninstall"
        );
        assert_eq!(service_command_name(&ServiceCommands::Start), "start");
        assert_eq!(service_command_name(&ServiceCommands::Stop), "stop");
    }

    #[test]
    fn test_service_flag_is_exact() {
        assert_eq!(SERVICE_FLAG, "--service");
    }

    #[test]
    fn test_parse_state_covers_scm_values() {
        assert_eq!(parse_state(1), ServiceState::Stopped);
        assert_eq!(parse_state(2), ServiceState::StartPending);
        assert_eq!(parse_state(3), ServiceState::StopPending);
        assert_eq!(parse_state(4), ServiceState::Running);
        assert_eq!(parse_state(7), ServiceState::Paused);
        assert_eq!(parse_state(99), ServiceState::Unknown(99));
    }

    #[test]
    fn service_image_is_pinned_outside_user_writable_locations() {
        let image = pinned_install_image().unwrap();
        assert!(image.is_absolute());
        assert_eq!(image.file_name().unwrap(), "albus.exe");
        assert!(image.ends_with("Program Files\\albus\\albus.exe"));
        assert!(!image.to_string_lossy().contains("LOCALAPPDATA"));
    }

    #[test]
    fn service_dacl_grants_flush_only_to_admin_and_system() {
        assert!(SERVICE_SDDL.contains(";;;SY"));
        assert!(SERVICE_SDDL.contains(";;;BA"));
        assert!(SERVICE_SDDL.contains("CR")); // SERVICE_USER_DEFINED_CONTROL
                                              // Non-admin ACEs only carry LC (SERVICE_QUERY_STATUS), never CR/WP.
        assert!(SERVICE_SDDL.contains("(A;;LC;;;IU)"));
        assert!(SERVICE_SDDL.contains("(A;;LC;;;BU)"));
        assert!(!SERVICE_SDDL.contains(";;;WD"));
        assert!(!SERVICE_SDDL.contains("CR;;;IU"));
        assert!(!SERVICE_SDDL.contains("CR;;;BU"));
    }

    #[test]
    fn notify_service_stop_without_context_is_a_noop() {
        notify_service_stop();
    }

    /// No flags supplied: same shape as the historical pinned ImagePath.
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

    /// (a) No explicit flags: the BinaryPathName keeps the pinned absolute
    /// image and the hidden service marker, with no injected defaults.
    #[test]
    fn no_explicit_flags_yields_pinned_binary_path() {
        let image = pinned_install_image().expect("pinned image");
        let binary = build_binary_path(&image, &base_args()).expect("plain binary path");
        assert_eq!(binary, format!("\"{}\" --service", image.display()));
        assert!(
            binary.starts_with('"'),
            "image must stay quoted: {}",
            binary
        );
        assert!(binary.contains("Program Files\\albus\\albus.exe"));
        assert!(!binary.contains("--mss"), "no defaults: {}", binary);
    }

    /// (b) Explicit flags are appended after `--service`, preserving the pin.
    #[test]
    fn explicit_flags_are_appended_to_binary_path() {
        let image = pinned_install_image().expect("pinned image");
        let mut args = base_args();
        args.network_lockdown = Some(true);
        args.mss = Some(500);
        let binary = build_binary_path(&image, &args).expect("flagged binary path");
        assert_eq!(
            binary,
            format!(
                "\"{}\" --service --network-lockdown true --mss 500",
                image.display()
            )
        );
        assert!(binary.starts_with(&format!("\"{}\"", image.display())));
    }

    /// Typed values survive without quoting artifacts that could be misparsed
    /// by the SCM argument splitter.
    #[test]
    fn typed_flag_values_are_rendered_without_quoting() {
        let image = pinned_install_image().expect("pinned image");
        let mut args = base_args();
        args.ports = Some(vec![443, 8443]);
        args.doh_bootstrap_ips = Some(vec!["9.9.9.9".parse().unwrap(), "1.1.1.1".parse().unwrap()]);
        args.ram_only = Some(true);
        let binary = build_binary_path(&image, &args).expect("typed binary path");
        assert_eq!(
            binary,
            format!(
                "\"{}\" --service --doh-bootstrap-ips 9.9.9.9,1.1.1.1 --ports 443,8443 --ram-only true",
                image.display()
            )
        );
        assert_eq!(binary.matches('"').count(), 2, "only the image is quoted");
    }

    /// (c) A free-form value cannot break out of the quoted image path, add a
    /// switch, or inject a second command into the LocalSystem ImagePath.
    #[test]
    fn caller_values_cannot_inject_into_binary_path() {
        let image = pinned_install_image().expect("pinned image");
        let payloads = [
            "evil\" --network-lockdown true",
            "a;calc.exe",
            "a|calc.exe",
            "a&calc.exe",
            "a\nb",
            "a b",
            "a' b",
            "a\\b",
            "%COMSPEC%",
            "$(id)",
            "..\\..\\evil.exe",
        ];
        for payload in payloads {
            let mut args = base_args();
            args.fake_sni = Some(payload.to_string());
            let err = build_binary_path(&image, &args)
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
        args.config = Some("--mss".to_string());
        assert!(build_binary_path(&image, &args).is_err());
    }
}
