//! Dynamic loader and FFI surface for the WinDivert 2.2 userspace API.

#![cfg(windows)]

use std::ffi::{c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub type Handle = *mut c_void;

const WINDIVERT_DLL: &[u8] = include_bytes!("../../../vendor/windivert/WinDivert.dll");
const WINDIVERT_SYS: &[u8] = include_bytes!("../../../vendor/windivert/WinDivert64.sys");

pub const LAYER_NETWORK: i32 = 0;
pub const SHUTDOWN_RECV: i32 = 0x1;
pub const SHUTDOWN_BOTH: i32 = 0x3;
pub const PARAM_QUEUE_LENGTH: i32 = 0;
pub const PARAM_QUEUE_TIME: i32 = 1;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetLastError() -> u32;
}

/// `WINDIVERT_ADDRESS` (WinDivert 2.2): layer/event/flag/reserved bytes packed into `flags`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl WinDivertAddress {
    pub fn zeroed() -> Self {
        // SAFETY: all-zero is a valid representation for every field.
        unsafe { std::mem::zeroed() }
    }

    fn flag_byte(&self) -> u32 {
        (self.flags >> 16) & 0xFF
    }

    pub fn layer(&self) -> u8 {
        (self.flags & 0xFF) as u8
    }

    pub fn outbound(&self) -> bool {
        self.flag_byte() & (1 << 1) != 0
    }

    pub fn loopback(&self) -> bool {
        self.flag_byte() & (1 << 2) != 0
    }

    pub fn ipv6(&self) -> bool {
        self.flag_byte() & (1 << 4) != 0
    }

    /// Marks an injected packet as an impostor to avoid recapture.
    pub fn set_impostor(&mut self, v: bool) {
        let mut f = self.flag_byte();
        if v {
            f |= 1 << 3;
        } else {
            f &= !(1 << 3);
        }
        self.flags = (self.flags & 0x0000_FFFF) | (f << 16);
    }

    /// Marks which checksums in the rewritten packet are valid.
    pub fn set_checksum_flags(&mut self, ip: bool, tcp: bool, udp: bool) {
        let mut f = self.flag_byte() & !(0b111 << 5);
        if ip {
            f |= 1 << 5;
        }
        if tcp {
            f |= 1 << 6;
        }
        if udp {
            f |= 1 << 7;
        }
        self.flags = (self.flags & 0x0000_FFFF) | (f << 16);
    }
}

type OpenFn = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> Handle;
type RecvFn =
    unsafe extern "system" fn(Handle, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type SendFn =
    unsafe extern "system" fn(Handle, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type ShutdownFn = unsafe extern "system" fn(Handle, i32) -> i32;
type CloseFn = unsafe extern "system" fn(Handle) -> i32;
type SetParamFn = unsafe extern "system" fn(Handle, i32, u64) -> i32;

/// Owns the loaded DLL and the handful of entry points albus calls.
pub struct Api {
    _lib: libloading::Library,
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    shutdown: ShutdownFn,
    close: CloseFn,
    set_param: SetParamFn,
}

// Process-wide read-only state, safe to share across threads.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

// The WinDivert handle is owned by Api/HandleGuard; Rust never dereferences it.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
impl Api {
    pub fn load() -> std::io::Result<Self> {
        let dll = ensure_runtime_files()?;
        let lib = unsafe { libloading::Library::new(&dll) }.map_err(|e| {
            std::io::Error::other(format!(
                "failed to load {} (the embedded WinDivert DLL may be blocked by antivirus): {}",
                dll.display(),
                e
            ))
        })?;

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let sym =
                    unsafe { lib.get::<$ty>(concat!($name, "\0").as_bytes()) }.map_err(|e| {
                        std::io::Error::other(format!("WinDivert DLL is missing {}: {}", $name, e))
                    })?;
                *sym
            }};
        }

        Ok(Self {
            open: sym!("WinDivertOpen", OpenFn),
            recv: sym!("WinDivertRecv", RecvFn),
            send: sym!("WinDivertSend", SendFn),
            shutdown: sym!("WinDivertShutdown", ShutdownFn),
            close: sym!("WinDivertClose", CloseFn),
            set_param: sym!("WinDivertSetParam", SetParamFn),
            _lib: lib,
        })
    }

    pub fn open(&self, filter: &str) -> std::io::Result<Handle> {
        let c = std::ffi::CString::new(filter)
            .map_err(|_| std::io::Error::other("WinDivert filter contains a NUL byte"))?;
        let handle = unsafe { (self.open)(c.as_ptr(), LAYER_NETWORK, 0, 0) };
        if handle.is_null() {
            Err(last_error("WinDivertOpen"))
        } else {
            Ok(handle)
        }
    }

    /// Blocks until a packet is captured or the handle is shut down.
    pub fn recv(
        &self,
        handle: Handle,
        buf: &mut [u8],
        addr: &mut WinDivertAddress,
    ) -> std::io::Result<usize> {
        let mut len: u32 = 0;
        let ok = unsafe {
            (self.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut len,
                addr,
            )
        };
        if ok == 0 {
            Err(last_error("WinDivertRecv"))
        } else {
            Ok(len as usize)
        }
    }

    pub fn send(
        &self,
        handle: Handle,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> std::io::Result<()> {
        let mut len: u32 = 0;
        let ok = unsafe {
            (self.send)(
                handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut len,
                addr,
            )
        };
        if ok == 0 {
            Err(last_error("WinDivertSend"))
        } else if len as usize != packet.len() {
            Err(std::io::Error::other(format!(
                "WinDivertSend wrote {} of {} bytes",
                len,
                packet.len()
            )))
        } else {
            Ok(())
        }
    }

    pub fn shutdown(&self, handle: Handle) {
        unsafe {
            (self.shutdown)(handle, SHUTDOWN_BOTH);
        }
    }

    pub fn close(&self, handle: Handle) {
        unsafe {
            (self.close)(handle);
        }
    }

    pub fn set_queue_length(&self, handle: Handle, len: u64) {
        unsafe {
            (self.set_param)(handle, PARAM_QUEUE_LENGTH, len);
        }
    }
}

pub fn last_error(what: &str) -> std::io::Error {
    let code = unsafe { GetLastError() };
    std::io::Error::other(format!(
        "{} failed: {} (win32 error {})",
        what,
        std::io::Error::from_raw_os_error(code as i32),
        code
    ))
}

/// Non-elevated runtime directory: only the caller's own profile is allowed.
/// A missing or relative `LOCALAPPDATA` is an error, never a fallback to the
/// process directory or the drive root.
fn non_elevated_runtime_dir(
    base: Option<std::ffi::OsString>,
) -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    let base = base.ok_or_else(|| std::io::Error::other("LOCALAPPDATA is not set"))?;
    let base = PathBuf::from(base);
    if !base.is_absolute() {
        return Err(std::io::Error::other("LOCALAPPDATA is not an absolute path").into());
    }
    Ok(base.join("albus").join("runtime"))
}

/// Directory holding the extracted DLL and driver (ProgramData when elevated).
pub fn runtime_dir() -> Result<PathBuf, Box<dyn std::error::Error + Send + Sync>> {
    if crate::core::ebpf::is_root() {
        // Elevated extraction must not follow an environment-supplied base.
        let dir = crate::platform::windows::dns::trusted_programdata_dir()?;
        Ok(dir.join("runtime"))
    } else {
        non_elevated_runtime_dir(std::env::var_os("LOCALAPPDATA"))
    }
}

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn denied(what: &str, path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("security violation: {} at {}", what, path.display()),
    )
}

fn require_regular_no_reparse(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "security violation: cannot stat WinDivert asset {}: {}",
                path.display(),
                e
            ),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(denied("symlink/junction", path));
    }
    if !meta.file_type().is_file() {
        return Err(denied("non-regular file", path));
    }
    Ok(())
}

/// Missing is fine (extraction case); an existing link or non-file is not.
fn reject_final_link(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => require_regular_no_reparse(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(std::io::Error::new(
            e.kind(),
            format!(
                "security violation: cannot stat WinDivert asset {}: {}",
                path.display(),
                e
            ),
        )),
    }
}

/// Re-extraction is gated on the full byte content of the embedded asset,
/// never on its length. The handle is opened with FILE_FLAG_OPEN_REPARSE_POINT
/// so a link substituted after the pre-check is rejected, not followed.
fn asset_matches(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    use std::io::Read;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    reject_final_link(path)?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file()
        || meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(denied("reparse point or non-regular asset", path));
    }
    let mut on_disk = Vec::new();
    file.read_to_end(&mut on_disk)?;
    Ok(on_disk.as_slice() == bytes)
}

/// Create-new temp + no-follow reparse checks + rename. On any failure the
/// temp is removed and the final path is left untouched (fail closed).
fn write_asset(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    reject_final_link(path)?;

    let id = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".albus-windivert-{}-{}.tmp",
        std::process::id(),
        id
    ));
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    let written = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = reject_final_link(path).and_then(|_| require_regular_no_reparse(&tmp)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn ensure_asset(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match asset_matches(path, bytes) {
        Ok(true) => Ok(()),
        Ok(false) => write_asset(path, bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => write_asset(path, bytes),
        // A reparse point, directory or metadata error fails closed: the DLL
        // is never mapped from an unverified path.
        Err(e) => Err(e),
    }
}

fn ensure_runtime_files() -> std::io::Result<PathBuf> {
    let dir = runtime_dir()
        .map_err(|e| std::io::Error::other(format!("cannot resolve runtime directory: {e}")))?;
    let parent = dir
        .parent()
        .ok_or_else(|| denied("runtime directory has no parent", &dir))?;
    let harden = |p: &Path| {
        crate::platform::windows::dns::harden_directory(p)
            .map_err(|e| std::io::Error::other(format!("cannot harden {}: {}", p.display(), e)))
    };
    harden(parent)?;
    harden(&dir)?;
    let dll = dir.join("WinDivert.dll");
    let sys = dir.join("WinDivert64.sys");
    ensure_asset(&dll, WINDIVERT_DLL)?;
    ensure_asset(&sys, WINDIVERT_SYS)?;
    // No version stamp: bytes are verified directly, so a stamp would be an
    // unverifiable second source of truth that is never read.
    Ok(dll)
}

/// Cached API instance; the engine is the only consumer.
pub fn api() -> std::io::Result<&'static Api> {
    // Cache only success so a transient failure does not poison the process.
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let loaded = Api::load()?;
    Ok(API.get_or_init(|| loaded))
}

#[cfg(test)]
mod runtime_dir_tests {
    use super::non_elevated_runtime_dir;
    use std::ffi::OsString;
    use std::path::PathBuf;

    #[test]
    fn non_elevated_runtime_dir_refuses_missing_and_relative_bases() {
        assert!(non_elevated_runtime_dir(None).is_err());
        assert!(non_elevated_runtime_dir(Some(OsString::from("relative"))).is_err());
    }

    #[test]
    fn non_elevated_runtime_dir_stays_under_the_absolute_localappdata_base() {
        let base = OsString::from("C:\\Users\\tester\\AppData\\Local");
        let dir = non_elevated_runtime_dir(Some(base)).expect("absolute base");
        assert_eq!(
            dir,
            PathBuf::from("C:\\Users\\tester\\AppData\\Local\\albus\\runtime")
        );
    }
}

#[cfg(test)]
mod asset_hash_tests {
    use super::{WINDIVERT_DLL, WINDIVERT_SYS};

    const SUMS: &str = include_str!("../../../vendor/windivert/SHA256SUMS");

    fn pinned_hash(file: &str) -> &'static str {
        for line in SUMS.lines() {
            let mut fields = line.split_whitespace();
            if let (Some(hash), Some(name)) = (fields.next(), fields.next()) {
                if name == file {
                    return hash;
                }
            }
        }
        panic!("SHA256SUMS has no entry for {file}");
    }

    fn sha256_hex(data: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h = [
            0x6a09e667u32,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut padded = data.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());

        for chunk in padded.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in w[..16].iter_mut().enumerate() {
                *word = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
            let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
            for (i, word) in w.iter().enumerate() {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let choose = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(choose)
                    .wrapping_add(K[i])
                    .wrapping_add(*word);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let majority = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(majority);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }

        let mut out = String::with_capacity(64);
        for word in h {
            out.push_str(&format!("{word:08x}"));
        }
        out
    }

    #[test]
    fn sha256_helper_matches_known_empty_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn embedded_windivert_assets_match_pinned_sha256() {
        assert_eq!(sha256_hex(WINDIVERT_DLL), pinned_hash("WinDivert.dll"));
        assert_eq!(sha256_hex(WINDIVERT_SYS), pinned_hash("WinDivert64.sys"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_driver_assets_are_pe_images() {
        assert!(WINDIVERT_DLL.starts_with(b"MZ"), "DLL must be a PE image");
        assert!(
            WINDIVERT_SYS.starts_with(b"MZ"),
            "driver must be a PE image"
        );
        assert!(WINDIVERT_DLL.len() > 10_000);
        assert!(WINDIVERT_SYS.len() > 10_000);
    }

    #[test]
    fn address_flags_use_the_documented_bit_layout() {
        let mut a = WinDivertAddress::zeroed();
        assert_eq!(a.layer(), 0);
        // Layer byte 0, event byte 1, flags byte starts at bit 16.
        a.flags = (1 << 17) | (1 << 20); // outbound | IPv6
        assert!(a.outbound());
        assert!(a.ipv6());
        assert!(!a.loopback());

        a.set_impostor(true);
        assert!(a.flags & (1 << 19) != 0, "impostor is flags byte bit 3");

        a.set_checksum_flags(false, true, false);
        assert!(a.flags & (1 << 22) != 0, "TCP checksum flag is bit 22");
        assert!(a.flags & (1 << 21) == 0, "IP checksum flag must be clear");
        assert!(
            a.outbound() && a.ipv6(),
            "other flags must survive rewrites"
        );
    }

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("albus_windivert_{}_{}", name, std::process::id()))
    }

    #[test]
    fn asset_identity_uses_full_content_not_length() {
        let dir = scratch_dir("identity");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("WinDivert.dll");
        let good = b"MZ embedded payload bytes";
        std::fs::write(&path, good).unwrap();
        assert!(asset_matches(&path, good).unwrap());

        let mut tampered = good.to_vec();
        tampered[2] = b'X';
        assert_eq!(tampered.len(), good.len());
        std::fs::write(&path, &tampered).unwrap();
        assert!(
            !asset_matches(&path, good).unwrap(),
            "a same-length tampered image must not be accepted"
        );

        ensure_asset(&path, good).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), &good[..]);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "atomic write must leave no temp file behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_refuses_non_regular_final_path() {
        let dir = scratch_dir("nonregular");
        let target = dir.join("WinDivert64.sys");
        std::fs::create_dir_all(&target).unwrap();
        let err = ensure_asset(&target, b"MZ");
        assert!(
            err.is_err(),
            "a directory must never be replaced by an asset"
        );
        assert!(target.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn asset_refuses_symlink_at_final_path() {
        let dir = scratch_dir("symlink");
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.dll");
        std::fs::write(&real, b"original").unwrap();
        let link = dir.join("WinDivert.dll");
        // Symlink creation may need a privilege/Developer Mode; skip only the
        // setup when unavailable, never the assertion when the link exists.
        if std::os::windows::fs::symlink_file(&real, &link).is_ok() {
            assert!(ensure_asset(&link, b"MZ replacement").is_err());
            assert_eq!(std::fs::read(&real).unwrap(), &b"original"[..]);
            assert!(std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
            let _ = std::fs::remove_file(&link);
        }
        let _ = std::fs::remove_file(&real);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live smoke test: requires elevation and installs the WinDivert driver.
    /// Run explicitly with `cargo test -- --ignored --nocapture`.
    #[test]
    #[ignore = "opens a real WinDivert handle and touches the driver service"]
    fn open_and_close_handle() {
        let handle = api()
            .expect("load DLL")
            .open("tcp.DstPort == 1")
            .expect("open WinDivert (run the test as Administrator)");
        api().unwrap().close(handle);
    }
}
