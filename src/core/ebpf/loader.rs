//! direct linux ebpf elf parser, map creation, cgroup sock_ops attachment, and perf ring buffer poller.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Error, ErrorKind, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use tracing::{info, warn};

pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_PROG_ATTACH: u32 = 8;
pub const BPF_PROG_DETACH: u32 = 9;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PERF_EVENT_ARRAY: u32 = 4;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

pub const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
pub const BPF_CGROUP_SOCK_OPS: u32 = 3;

pub const BPF_ANY: u64 = 0;
pub const BPF_PSEUDO_MAP_FD: u8 = 1;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct RawConnEvent {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub family: u8,
    pub reserved: [u8; 3],
    pub src_ip6: [u32; 4],
    pub dst_ip6: [u32; 4],
}

impl Default for RawConnEvent {
    fn default() -> Self {
        Self {
            src_ip: 0,
            dst_ip: 0,
            src_port: 0,
            dst_port: 0,
            seq: 0,
            ack: 0,
            family: 2, // AF_INET default
            reserved: [0; 3],
            src_ip6: [0; 4],
            dst_ip6: [0; 4],
        }
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct BpfConfig {
    pub mss: u16,
    pub restore_mss: u16,
    pub restore_after_bytes: u32,
    pub min_mss: u16,
    pub enabled: u8,
    pub reserved: [u8; 5],
}

impl BpfConfig {
    pub fn new(
        mss: u16,
        restore_mss: u16,
        restore_after_bytes: u32,
        min_mss: u16,
        enabled: bool,
    ) -> Self {
        Self {
            mss,
            restore_mss,
            restore_after_bytes,
            min_mss,
            enabled: if enabled { 1 } else { 0 },
            reserved: [0; 5],
        }
    }
}

pub struct BpfEngine {
    pub prog_fd: RawFd,
    pub cgroup_fd: RawFd,
    pub config_map_fd: RawFd,
    pub target_ports_fd: RawFd,
    pub exclude_ips_fd: RawFd,
    pub exclude_ips_v6_fd: RawFd,
    pub conn_events_fd: RawFd,
    pub connections_fd: RawFd,
    pub perf_readers: Vec<PerfReader>,
    pub attached: bool,
    /// False when some CPUs lack a perf reader.
    pub readers_complete: bool,
}

impl BpfEngine {
    /// True when every CPU has a perf reader.
    pub fn readers_complete(&self) -> bool {
        self.readers_complete
    }

    /// Perf readers actually installed.
    pub fn reader_count(&self) -> usize {
        self.perf_readers.len()
    }
}

/// Opens a cgroup directory with `O_NOFOLLOW`/`O_DIRECTORY` for safe attachment.
fn open_cgroup_dir(path: &str) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "security violation: cgroup path {} is not a directory",
                path
            ),
        ));
    }
    Ok(file)
}

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            libc::close(fd);
        }
    }
}

impl BpfEngine {
    pub fn load_and_attach(cgroup_path: &str) -> Result<Self> {
        let elf_bytes = include_bytes!(env!("ALBUS_BPF_BYTECODE"));
        let num_cpus = get_possible_cpus().max(1);

        let config_map_fd = bpf_create_map(
            BPF_MAP_TYPE_ARRAY,
            4,
            std::mem::size_of::<BpfConfig>() as u32,
            1,
            "config_map",
        )?;
        let target_ports_fd = bpf_create_map(BPF_MAP_TYPE_HASH, 2, 1, 64, "target_ports")?;
        let exclude_ips_fd = bpf_create_map(BPF_MAP_TYPE_HASH, 4, 1, 64, "exclude_ips")?;
        let exclude_ips_v6_fd = bpf_create_map(BPF_MAP_TYPE_HASH, 16, 1, 64, "exclude_ips_v6")?;
        let conn_events_fd = bpf_create_map(
            BPF_MAP_TYPE_PERF_EVENT_ARRAY,
            4,
            4,
            (num_cpus.max(128)) as u32,
            "conn_events",
        )?;
        let connections_fd = bpf_create_map(BPF_MAP_TYPE_LRU_HASH, 8, 8, 65536, "connections")?;

        let mut map_fds = HashMap::new();
        map_fds.insert("config_map".to_string(), config_map_fd);
        map_fds.insert("target_ports".to_string(), target_ports_fd);
        map_fds.insert("exclude_ips".to_string(), exclude_ips_fd);
        map_fds.insert("exclude_ips_v6".to_string(), exclude_ips_v6_fd);
        map_fds.insert("conn_events".to_string(), conn_events_fd);
        map_fds.insert("connections".to_string(), connections_fd);

        let insns = parse_elf_sockops(elf_bytes, &map_fds).inspect_err(|_e| {
            for fd in [
                config_map_fd,
                target_ports_fd,
                exclude_ips_fd,
                exclude_ips_v6_fd,
                conn_events_fd,
                connections_fd,
            ] {
                close_fd(fd);
            }
        })?;

        let prog_fd = bpf_load_program(BPF_PROG_TYPE_SOCK_OPS, &insns, "albus_sockops")
            .inspect_err(|_e| {
                for fd in [
                    config_map_fd,
                    target_ports_fd,
                    exclude_ips_fd,
                    exclude_ips_v6_fd,
                    conn_events_fd,
                    connections_fd,
                ] {
                    close_fd(fd);
                }
            })?;

        if cgroup_path.is_empty() || !cgroup_path.starts_with('/') || cgroup_path.contains("..") {
            close_fd(prog_fd);
            close_fd(config_map_fd);
            close_fd(target_ports_fd);
            close_fd(exclude_ips_fd);
            close_fd(exclude_ips_v6_fd);
            close_fd(conn_events_fd);
            close_fd(connections_fd);
            return Err(Error::other(format!(
                "invalid cgroup path: {}",
                cgroup_path
            )));
        }
        let cgroup_file = open_cgroup_dir(cgroup_path).inspect_err(|_e| {
            close_fd(prog_fd);
            close_fd(config_map_fd);
            close_fd(target_ports_fd);
            close_fd(exclude_ips_fd);
            close_fd(exclude_ips_v6_fd);
            close_fd(conn_events_fd);
            close_fd(connections_fd);
        })?;
        let cgroup_fd = cgroup_file.as_raw_fd();
        std::mem::forget(cgroup_file); // keep the fd alive for the attachment

        if let Err(e) = bpf_prog_attach(prog_fd, cgroup_fd, BPF_CGROUP_SOCK_OPS) {
            unsafe {
                libc::close(cgroup_fd);
                libc::close(prog_fd);
                libc::close(config_map_fd);
                libc::close(target_ports_fd);
                libc::close(exclude_ips_fd);
                libc::close(exclude_ips_v6_fd);
                libc::close(conn_events_fd);
                libc::close(connections_fd);
            }
            return Err(Error::other(format!("bpf(BPF_PROG_ATTACH) failed: {}", e)));
        }

        let mut perf_readers = Vec::new();
        let mut readers_failed = 0usize;
        for cpu in 0..num_cpus {
            match PerfReader::new(cpu as i32) {
                Ok(reader) => {
                    let key = cpu as u32;
                    let val = reader.fd as u32;
                    if let Err(e) = bpf_map_update(conn_events_fd, &key, &val) {
                        readers_failed += 1;
                        warn!(
                            "bpf_map_update conn_events on cpu {}: {} (decoy injection \
                             will not run for this CPU)",
                            cpu, e
                        );
                    }
                    perf_readers.push(reader);
                }
                Err(e) => {
                    readers_failed += 1;
                    warn!("could not attach perf event on cpu {}: {}", cpu, e);
                }
            }
        }

        if perf_readers.is_empty() {
            unsafe {
                libc::close(cgroup_fd);
                libc::close(prog_fd);
                libc::close(config_map_fd);
                libc::close(target_ports_fd);
                libc::close(exclude_ips_fd);
                libc::close(exclude_ips_v6_fd);
                libc::close(conn_events_fd);
                libc::close(connections_fd);
            }
            return Err(Error::other(format!(
                "eBPF program attached but NO perf event reader could be opened \
                 (0 of {} cpus, {} failures): refusing to report an engine that \
                 cannot receive kernel events",
                num_cpus, readers_failed
            )));
        }
        if readers_failed > 0 {
            warn!(
                "perf event readers available on only {}/{} cpus ({} failed): decoy \
                 injection will miss connections handled by the remaining cpus",
                perf_readers.len(),
                num_cpus,
                readers_failed
            );
        }

        info!(
            event = "init",
            cgroup = %cgroup_path,
            readers = perf_readers.len(),
            cpus = num_cpus,
            "eBPF sock_ops attached successfully"
        );

        Ok(Self {
            prog_fd,
            cgroup_fd,
            config_map_fd,
            target_ports_fd,
            exclude_ips_fd,
            exclude_ips_v6_fd,
            conn_events_fd,
            connections_fd,
            perf_readers,
            attached: true,
            readers_complete: readers_failed == 0,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BpfMapHandles {
    pub config_map_fd: RawFd,
    pub target_ports_fd: RawFd,
    pub exclude_ips_fd: RawFd,
    pub exclude_ips_v6_fd: RawFd,
}

impl BpfMapHandles {
    pub fn push_config(&self, cfg: BpfConfig) -> Result<()> {
        let key = 0u32;
        bpf_map_update(self.config_map_fd, &key, &cfg)
    }

    pub fn push_target_ports(&self, ports: &[u16]) -> Result<()> {
        let val = 1u8;
        for &port in ports {
            bpf_map_update(self.target_ports_fd, &port, &val)?;
        }
        Ok(())
    }

    pub fn push_exclude_ips(&self, ips: &[Ipv4Addr]) -> Result<()> {
        let val = 1u8;
        for ip in ips {
            let key = u32::from_ne_bytes(ip.octets());
            bpf_map_update(self.exclude_ips_fd, &key, &val)?;
        }
        Ok(())
    }

    pub fn push_exclude_ips_v6(&self, ips: &[Ipv6Addr]) -> Result<()> {
        let val = 1u8;
        for ip in ips {
            let key = ip.octets();
            bpf_map_update(self.exclude_ips_v6_fd, &key, &val)?;
        }
        Ok(())
    }

    // Delete stale keys so shrunk configs do not leave old entries active.
    pub fn sync_target_ports(&self, old: &[u16], new: &[u16]) -> Result<()> {
        for port in old {
            if !new.contains(port) {
                bpf_map_delete(self.target_ports_fd, port)?;
            }
        }
        self.push_target_ports(new)
    }

    pub fn sync_exclude_ips(&self, old: &[Ipv4Addr], new: &[Ipv4Addr]) -> Result<()> {
        for ip in old {
            if !new.contains(ip) {
                let key = u32::from_ne_bytes(ip.octets());
                bpf_map_delete(self.exclude_ips_fd, &key)?;
            }
        }
        self.push_exclude_ips(new)
    }

    pub fn sync_exclude_ips_v6(&self, old: &[Ipv6Addr], new: &[Ipv6Addr]) -> Result<()> {
        for ip in old {
            if !new.contains(ip) {
                let key = ip.octets();
                bpf_map_delete(self.exclude_ips_v6_fd, &key)?;
            }
        }
        self.push_exclude_ips_v6(new)
    }
}

impl BpfEngine {
    pub fn map_handles(&self) -> BpfMapHandles {
        BpfMapHandles {
            config_map_fd: self.config_map_fd,
            target_ports_fd: self.target_ports_fd,
            exclude_ips_fd: self.exclude_ips_fd,
            exclude_ips_v6_fd: self.exclude_ips_v6_fd,
        }
    }

    pub fn push_config(&self, cfg: BpfConfig) -> Result<()> {
        self.map_handles().push_config(cfg)
    }

    pub fn push_target_ports(&self, ports: &[u16]) -> Result<()> {
        self.map_handles().push_target_ports(ports)
    }

    pub fn push_exclude_ips(&self, ips: &[Ipv4Addr]) -> Result<()> {
        self.map_handles().push_exclude_ips(ips)
    }

    pub fn push_exclude_ips_v6(&self, ips: &[Ipv6Addr]) -> Result<()> {
        self.map_handles().push_exclude_ips_v6(ips)
    }

    pub fn poll_events<F>(&mut self, mut callback: F)
    where
        F: FnMut(RawConnEvent),
    {
        for reader in &mut self.perf_readers {
            reader.read_events(&mut callback);
        }
    }

    pub fn detach(&mut self) -> Result<()> {
        if self.attached {
            let res = bpf_prog_detach(self.cgroup_fd, BPF_CGROUP_SOCK_OPS);
            // Only forget the attachment once the kernel confirms the detach;
            // otherwise Drop must retry instead of leaking a live sock_ops hook.
            if res.is_ok() {
                self.attached = false;
            }
            res
        } else {
            Ok(())
        }
    }
}

impl Drop for BpfEngine {
    fn drop(&mut self) {
        let _ = self.detach();
        unsafe {
            if self.prog_fd >= 0 {
                libc::close(self.prog_fd);
            }
            if self.cgroup_fd >= 0 {
                libc::close(self.cgroup_fd);
            }
            if self.config_map_fd >= 0 {
                libc::close(self.config_map_fd);
            }
            if self.target_ports_fd >= 0 {
                libc::close(self.target_ports_fd);
            }
            if self.exclude_ips_fd >= 0 {
                libc::close(self.exclude_ips_fd);
            }
            if self.exclude_ips_v6_fd >= 0 {
                libc::close(self.exclude_ips_v6_fd);
            }
            if self.conn_events_fd >= 0 {
                libc::close(self.conn_events_fd);
            }
            if self.connections_fd >= 0 {
                libc::close(self.connections_fd);
            }
        }
    }
}

fn sys_bpf(cmd: u32, attr: *const libc::c_void, size: usize) -> libc::c_long {
    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: libc::c_long = 321;
    #[cfg(target_arch = "aarch64")]
    const SYS_BPF: libc::c_long = 280;

    unsafe { libc::syscall(SYS_BPF, cmd, attr, size) }
}

fn bpf_create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    name: &str,
) -> Result<RawFd> {
    #[repr(C)]
    struct BpfAttrMap {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        inner_map_fd: u32,
        numa_node: u32,
        map_name: [u8; 16],
        map_ifindex: u32,
        btf_fd: u32,
        btf_key_type_id: u32,
        btf_value_type_id: u32,
        btf_vmlinux_value_type_id: u32,
        map_extra: u64,
    }

    let mut attr: BpfAttrMap = unsafe { std::mem::zeroed() };
    attr.map_type = map_type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = max_entries;

    let bytes = name.as_bytes();
    let len = bytes.len().min(15);
    attr.map_name[..len].copy_from_slice(&bytes[..len]);

    let res = sys_bpf(
        BPF_MAP_CREATE,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrMap>(),
    );
    if res < 0 {
        Err(Error::other(format!(
            "bpf(BPF_MAP_CREATE, {}) failed: {}",
            name,
            Error::last_os_error()
        )))
    } else {
        Ok(res as RawFd)
    }
}

fn bpf_map_update<K, V>(map_fd: RawFd, key: &K, value: &V) -> Result<()> {
    #[repr(C)]
    struct BpfAttrMapElem {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    let attr = BpfAttrMapElem {
        map_fd: map_fd as u32,
        pad: 0,
        key: key as *const _ as u64,
        value: value as *const _ as u64,
        flags: BPF_ANY,
    };

    let res = sys_bpf(
        BPF_MAP_UPDATE_ELEM,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrMapElem>(),
    );
    if res < 0 {
        Err(Error::other(format!(
            "bpf(BPF_MAP_UPDATE_ELEM) failed: {}",
            Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn bpf_map_delete<K>(map_fd: RawFd, key: &K) -> Result<()> {
    #[repr(C)]
    struct BpfAttrMapKey {
        map_fd: u32,
        pad: u32,
        key: u64,
    }

    let attr = BpfAttrMapKey {
        map_fd: map_fd as u32,
        pad: 0,
        key: key as *const _ as u64,
    };

    let res = sys_bpf(
        BPF_MAP_DELETE_ELEM,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrMapKey>(),
    );
    if res < 0 {
        let err = Error::last_os_error();
        // deleting an absent key already yields the desired state
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(Error::other(format!(
            "bpf(BPF_MAP_DELETE_ELEM) failed: {}",
            err
        )));
    }
    Ok(())
}

fn bpf_load_program(prog_type: u32, insns: &[BpfInsn], name: &str) -> Result<RawFd> {
    #[repr(C)]
    struct BpfAttrProg {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    let mut log_buf = vec![0u8; 65536];
    let license = b"GPL\0";

    let mut attr: BpfAttrProg = unsafe { std::mem::zeroed() };
    attr.prog_type = prog_type;
    attr.insn_cnt = insns.len() as u32;
    attr.insns = insns.as_ptr() as u64;
    attr.license = license.as_ptr() as u64;
    attr.log_level = 1;
    attr.log_size = log_buf.len() as u32;
    attr.log_buf = log_buf.as_mut_ptr() as u64;

    let bytes = name.as_bytes();
    let len = bytes.len().min(15);
    attr.prog_name[..len].copy_from_slice(&bytes[..len]);

    let res = sys_bpf(
        BPF_PROG_LOAD,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrProg>(),
    );
    if res < 0 {
        let log = String::from_utf8_lossy(&log_buf);
        let cleaned = log.trim_matches(char::from(0));
        // truncate verifier log to avoid kernel fingerprint leak into journal
        let short: String = cleaned.chars().take(4096).collect();
        Err(Error::other(format!(
            "bpf(BPF_PROG_LOAD) failed: {}\nBPF Verifier log (truncated):\n{}",
            Error::last_os_error(),
            short
        )))
    } else {
        Ok(res as RawFd)
    }
}

fn bpf_prog_attach(prog_fd: RawFd, target_fd: RawFd, attach_type: u32) -> Result<()> {
    #[repr(C)]
    struct BpfAttrAttach {
        target_fd: u32,
        attach_bpf_fd: u32,
        attach_type: u32,
        attach_flags: u32,
        replace_bpf_fd: u32,
    }

    let attr = BpfAttrAttach {
        target_fd: target_fd as u32,
        attach_bpf_fd: prog_fd as u32,
        attach_type,
        attach_flags: 0,
        replace_bpf_fd: 0,
    };

    let res = sys_bpf(
        BPF_PROG_ATTACH,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrAttach>(),
    );
    if res < 0 {
        Err(Error::other(format!(
            "bpf(BPF_PROG_ATTACH) failed: {}",
            Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

fn bpf_prog_detach(target_fd: RawFd, attach_type: u32) -> Result<()> {
    #[repr(C)]
    struct BpfAttrDetach {
        target_fd: u32,
        attach_bpf_fd: u32,
        attach_type: u32,
    }

    let attr = BpfAttrDetach {
        target_fd: target_fd as u32,
        attach_bpf_fd: 0,
        attach_type,
    };

    let res = sys_bpf(
        BPF_PROG_DETACH,
        &attr as *const _ as *const libc::c_void,
        std::mem::size_of::<BpfAttrDetach>(),
    );
    if res < 0 {
        Err(Error::other(format!(
            "bpf(BPF_PROG_DETACH) failed: {}",
            Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_reg: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            dst_reg: (src << 4) | (dst & 0x0F),
            off,
            imm,
        }
    }
}

pub fn parse_elf_sockops(
    elf_bytes: &[u8],
    map_fds: &HashMap<String, RawFd>,
) -> Result<Vec<BpfInsn>> {
    if elf_bytes.len() < 64 || &elf_bytes[0..4] != b"\x7FELF" {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid ELF binary format",
        ));
    }

    let e_shoff = u64::from_le_bytes(
        elf_bytes
            .get(40..48)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "truncated ehdr"))?
            .try_into()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "ehdr conv"))?,
    ) as usize;
    let e_shentsize = u16::from_le_bytes(
        elf_bytes
            .get(58..60)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "truncated ehdr"))?
            .try_into()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "ehdr conv"))?,
    ) as usize;
    let e_shnum = u16::from_le_bytes(
        elf_bytes
            .get(60..62)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "truncated ehdr"))?
            .try_into()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "ehdr conv"))?,
    ) as usize;
    let e_shstrndx = u16::from_le_bytes(
        elf_bytes
            .get(62..64)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "truncated ehdr"))?
            .try_into()
            .map_err(|_| Error::new(ErrorKind::InvalidData, "ehdr conv"))?,
    ) as usize;

    if e_shentsize != 64 || e_shnum == 0 || e_shnum > 64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "invalid section header count/size: e_shentsize must be 64",
        ));
    }
    if e_shstrndx >= e_shnum {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "e_shstrndx out of range",
        ));
    }

    let region = |off: usize, size: usize| -> Result<&[u8]> {
        let end = off
            .checked_add(size)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "section extent overflow"))?;
        elf_bytes
            .get(off..end)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "section out of bounds"))
    };
    let table_len = e_shnum
        .checked_mul(e_shentsize)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "sh overflow"))?;
    let table_end = e_shoff
        .checked_add(table_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "sh overflow"))?;
    if table_end > elf_bytes.len() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "ELF section header table out of bounds",
        ));
    }

    let shstrtab_hdr_offset = (e_shoff + (e_shstrndx * e_shentsize))
        .checked_sub(0)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "shstrtab hdr overflow"))?;
    let hdr = region(shstrtab_hdr_offset, 40)?;
    let shstrtab_offset =
        u64::from_le_bytes(hdr[24..32].try_into().expect("40-byte section header")) as usize;
    let shstrtab_size =
        u64::from_le_bytes(hdr[32..40].try_into().expect("40-byte section header")) as usize;
    let shstrtab = region(shstrtab_offset, shstrtab_size)?;

    let get_sh_name = |name_offset: usize| -> String {
        if name_offset < shstrtab.len() {
            let slice = &shstrtab[name_offset..];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            String::from_utf8_lossy(&slice[..end]).to_string()
        } else {
            String::new()
        }
    };

    let mut sockops_section = None;
    let mut symtab_section = None;
    let mut strtab_section = None;
    let mut rel_section = None;

    for i in 0..e_shnum {
        let sh_offset = e_shoff + (i * e_shentsize);
        let sh_name_off = u32::from_le_bytes(
            elf_bytes[sh_offset..sh_offset + 4]
                .try_into()
                .expect("section header table bounds checked"),
        ) as usize;
        let sh_type = u32::from_le_bytes(
            elf_bytes[sh_offset + 4..sh_offset + 8]
                .try_into()
                .expect("section header table bounds checked"),
        );
        let sh_offset_val = u64::from_le_bytes(
            elf_bytes[sh_offset + 24..sh_offset + 32]
                .try_into()
                .expect("section header table bounds checked"),
        ) as usize;
        let sh_size = u64::from_le_bytes(
            elf_bytes[sh_offset + 32..sh_offset + 40]
                .try_into()
                .expect("section header table bounds checked"),
        ) as usize;
        let sh_link = u32::from_le_bytes(
            elf_bytes[sh_offset + 40..sh_offset + 44]
                .try_into()
                .expect("section header table bounds checked"),
        ) as usize;
        let sh_entsize_val = u64::from_le_bytes(
            elf_bytes[sh_offset + 56..sh_offset + 64]
                .try_into()
                .expect("section header table bounds checked"),
        ) as usize;

        let name = get_sh_name(sh_name_off);

        if name == "sockops" || (sh_type == 1 && name.contains("sockops")) {
            if sockops_section.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "duplicate sockops program section",
                ));
            }
            sockops_section = Some((i, sh_offset_val, sh_size));
        } else if sh_type == 2 || name == ".symtab" {
            if symtab_section.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "duplicate symbol table section",
                ));
            }
            symtab_section = Some((sh_offset_val, sh_size, sh_link));
        } else if sh_type == 3 && (name == ".strtab" || (strtab_section.is_none() && i == 1)) {
            strtab_section = Some((sh_offset_val, sh_size));
        } else if (sh_type == 4 || sh_type == 9)
            && (name == ".relsockops"
                || name == ".rel.sockops"
                || name == ".relasockops"
                || name == ".rela.sockops")
        {
            if rel_section.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "duplicate relocation section",
                ));
            }
            let ent_size = if sh_entsize_val > 0 {
                sh_entsize_val
            } else if sh_type == 4 {
                24
            } else {
                16
            };
            rel_section = Some((sh_type, sh_offset_val, sh_size, ent_size));
        }
    }

    let (_, code_offset, code_size) = sockops_section.ok_or_else(|| {
        Error::new(
            ErrorKind::NotFound,
            "could not find 'sockops' program section in BPF ELF",
        )
    })?;

    let code_end = code_offset
        .checked_add(code_size)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "code overflow"))?;
    if code_end > elf_bytes.len() || code_size % 8 != 0 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "sockops section out of bounds",
        ));
    }
    let code_bytes = &elf_bytes[code_offset..code_end];
    let mut insns = Vec::with_capacity(code_size / 8);

    for chunk in code_bytes.as_chunks::<8>().0 {
        insns.push(BpfInsn {
            code: chunk[0],
            dst_reg: chunk[1],
            off: i16::from_le_bytes([chunk[2], chunk[3]]),
            imm: i32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
        });
    }

    if let (Some((sym_off, sym_size, sym_link)), Some((_, rel_off, rel_size, entry_size))) =
        (symtab_section, rel_section)
    {
        let strtab = if sym_link < e_shnum {
            let str_hdr = e_shoff
                .checked_add(
                    sym_link
                        .checked_mul(e_shentsize)
                        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "strtab hdr overflow"))?,
                )
                .ok_or_else(|| Error::new(ErrorKind::InvalidData, "strtab hdr overflow"))?;
            let hdr = region(str_hdr, 40)?;
            let s_off = u64::from_le_bytes(hdr[24..32].try_into().expect("40-byte section header"))
                as usize;
            let s_size = u64::from_le_bytes(hdr[32..40].try_into().expect("40-byte section header"))
                as usize;
            region(s_off, s_size)?
        } else if let Some((str_off, str_size)) = strtab_section {
            region(str_off, str_size)?
        } else {
            &[]
        };

        let get_sym_name = |name_offset: usize| -> String {
            if name_offset < strtab.len() {
                let slice = &strtab[name_offset..];
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                String::from_utf8_lossy(&slice[..end]).to_string()
            } else {
                String::new()
            }
        };

        region(sym_off, sym_size)?;
        let num_syms = sym_size / 24;
        let mut symbols = Vec::with_capacity(num_syms.min(65536));
        for i in 0..num_syms {
            let Some(s_off) = sym_off.checked_add(i * 24) else {
                break;
            };
            let Some(st) = elf_bytes.get(s_off..s_off + 4) else {
                break;
            };
            let st_name =
                u32::from_le_bytes(st.try_into().expect("4-byte symbol name index")) as usize;
            symbols.push(get_sym_name(st_name));
        }

        if entry_size < 16 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "relocation entry size below 16",
            ));
        }
        region(rel_off, rel_size)?;
        let num_rels = rel_size / entry_size;

        for i in 0..num_rels {
            let Some(r_off) = rel_off.checked_add(i * entry_size) else {
                break;
            };
            let Some(entry) = elf_bytes.get(r_off..r_off + 16) else {
                break;
            };
            let r_offset =
                u64::from_le_bytes(entry[0..8].try_into().expect("16-byte relocation entry"))
                    as usize;
            let r_info =
                u64::from_le_bytes(entry[8..16].try_into().expect("16-byte relocation entry"));
            let sym_idx = (r_info >> 32) as usize;

            let insn_idx = r_offset / 8;
            if insn_idx < insns.len() && sym_idx < symbols.len() {
                let sym_name = &symbols[sym_idx];
                if let Some(&fd) = map_fds.get(sym_name) {
                    insns[insn_idx].dst_reg =
                        (BPF_PSEUDO_MAP_FD << 4) | (insns[insn_idx].dst_reg & 0x0F);
                    insns[insn_idx].imm = fd;
                }
            }
        }
    }

    Ok(insns)
}

fn get_possible_cpus() -> usize {
    if let Ok(content) = fs::read_to_string("/sys/devices/system/cpu/possible") {
        if let Some(last) = content.trim().split('-').next_back() {
            if let Ok(num) = last.parse::<usize>() {
                return num + 1;
            }
        }
    }
    1
}

pub struct PerfReader {
    pub fd: RawFd,
    page_size: usize,
    mmap_ptr: *mut libc::c_void,
    mmap_size: usize,
}

unsafe impl Send for PerfReader {}
unsafe impl Sync for PerfReader {}

impl PerfReader {
    pub fn new(cpu: i32) -> Result<Self> {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let num_pages: usize = 8;
        debug_assert!(
            num_pages.is_power_of_two(),
            "perf ring pages must be power-of-two"
        );
        let mmap_size = (1 + num_pages) * page_size;

        #[repr(C)]
        struct PerfEventAttr {
            event_type: u32,
            size: u32,
            config: u64,
            sample_period: u64,
            sample_type: u64,
            read_format: u64,
            flags: u64,
            wakeup_events: u32,
            bp_type: u32,
            config1: u64,
            config2: u64,
            branch_sample_type: u64,
            sample_regs_user: u64,
            sample_stack_user: u32,
            clockid: i32,
            sample_regs_intr: u64,
            aux_watermark: u32,
            sample_max_stack: u16,
            reserved: u16,
        }

        const PERF_TYPE_SOFTWARE: u32 = 1;
        const PERF_COUNT_SW_BPF_OUTPUT: u64 = 10;
        const PERF_SAMPLE_RAW: u64 = 1 << 10;

        let mut attr: PerfEventAttr = unsafe { std::mem::zeroed() };
        attr.event_type = PERF_TYPE_SOFTWARE;
        attr.size = std::mem::size_of::<PerfEventAttr>() as u32;
        attr.config = PERF_COUNT_SW_BPF_OUTPUT;
        attr.sample_period = 1;
        attr.sample_type = PERF_SAMPLE_RAW;
        attr.wakeup_events = 1;

        #[cfg(target_arch = "x86_64")]
        const SYS_PERF_EVENT_OPEN: libc::c_long = 298;
        #[cfg(target_arch = "aarch64")]
        const SYS_PERF_EVENT_OPEN: libc::c_long = 241;

        let fd = unsafe {
            libc::syscall(
                SYS_PERF_EVENT_OPEN,
                &attr as *const _ as *const libc::c_void,
                -1,
                cpu,
                -1,
                0,
            ) as RawFd
        };

        if fd < 0 {
            return Err(Error::last_os_error());
        }

        let mmap_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mmap_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };

        if mmap_ptr == libc::MAP_FAILED {
            let err = Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }

        const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 9216;
        unsafe {
            libc::ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
        }

        Ok(Self {
            fd,
            page_size,
            mmap_ptr,
            mmap_size,
        })
    }

    pub fn read_events<F>(&mut self, callback: &mut F)
    where
        F: FnMut(RawConnEvent),
    {
        #[repr(C)]
        struct PerfEventMmapPage {
            _pad: [u8; 1024],
            data_head: u64,
            data_tail: u64,
            data_offset: u64,
            data_size: u64,
        }

        let header = unsafe { &mut *(self.mmap_ptr as *mut PerfEventMmapPage) };
        let head = unsafe { std::ptr::read_volatile(&header.data_head) };
        let mut tail = unsafe { std::ptr::read_volatile(&header.data_tail) };

        if head == tail {
            return;
        }

        // smp_rmb: synchronize with kernel's perf ring write before reading data section
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);

        let data_ptr = unsafe { (self.mmap_ptr as *const u8).add(self.page_size) };
        let data_len = self.mmap_size - self.page_size;
        let data_mask = data_len - 1;

        let read_ring_bytes = |offset: usize, dst: &mut [u8]| {
            for (i, b) in dst.iter_mut().enumerate() {
                let idx = (offset + i) & data_mask;
                *b = unsafe { *data_ptr.add(idx) };
            }
        };

        while tail < head {
            let record_offset = (tail as usize) & data_mask;

            let mut hdr_bytes = [0u8; 8];
            read_ring_bytes(record_offset, &mut hdr_bytes);

            let event_type =
                u32::from_ne_bytes(hdr_bytes[0..4].try_into().expect("8-byte perf header"));
            let size = u16::from_ne_bytes(hdr_bytes[6..8].try_into().expect("8-byte perf header"))
                as usize;

            if size == 0 || tail + (size as u64) > head {
                break;
            }

            const PERF_RECORD_SAMPLE: u32 = 9;
            if event_type == PERF_RECORD_SAMPLE {
                let mut len_bytes = [0u8; 4];
                read_ring_bytes((record_offset + 8) & data_mask, &mut len_bytes);
                let raw_size = u32::from_ne_bytes(len_bytes) as usize;

                if raw_size >= std::mem::size_of::<RawConnEvent>() {
                    let mut evt_bytes = [0u8; std::mem::size_of::<RawConnEvent>()];
                    read_ring_bytes((record_offset + 12) & data_mask, &mut evt_bytes);
                    let event =
                        unsafe { std::ptr::read(evt_bytes.as_ptr() as *const RawConnEvent) };
                    callback(event);
                }
            }

            tail += size as u64;
        }

        // smp_mb: ensure all ring data reads have completed before advancing data_tail
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        unsafe {
            std::ptr::write_volatile(&mut header.data_tail, tail);
        }
    }
}

impl Drop for PerfReader {
    fn drop(&mut self) {
        unsafe {
            if !self.mmap_ptr.is_null() && self.mmap_ptr != libc::MAP_FAILED {
                libc::munmap(self.mmap_ptr, self.mmap_size);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elf_parser_relocation_integrity() {
        let elf_bytes = include_bytes!(concat!(env!("OUT_DIR"), "/sockops.bpf.o"));
        assert!(elf_bytes.len() > 100);

        let mut map_fds = HashMap::new();
        map_fds.insert("config_map".to_string(), 100);
        map_fds.insert("exclude_ips".to_string(), 101);
        map_fds.insert("exclude_ips_v6".to_string(), 105);
        map_fds.insert("target_ports".to_string(), 102);
        map_fds.insert("conn_events".to_string(), 103);
        map_fds.insert("connections".to_string(), 104);

        let insns = parse_elf_sockops(elf_bytes, &map_fds).expect("elf parsing should succeed");
        assert!(!insns.is_empty(), "instructions must not be empty");

        let imms: Vec<i32> = insns.iter().map(|i| i.imm).collect();
        assert!(
            imms.contains(&100),
            "config_map relocation (fd 100) must be applied"
        );
        assert!(
            imms.contains(&101),
            "exclude_ips relocation (fd 101) must be applied"
        );
        assert!(
            imms.contains(&105),
            "exclude_ips_v6 relocation (fd 105) must be applied"
        );
        assert!(
            imms.contains(&102),
            "target_ports relocation (fd 102) must be applied"
        );
        assert!(
            imms.contains(&103),
            "conn_events relocation (fd 103) must be applied"
        );
        assert!(
            imms.contains(&104),
            "connections relocation (fd 104) must be applied"
        );

        let conn_count = imms.iter().filter(|&&imm| imm == 104).count();
        assert_eq!(
            conn_count, 3,
            "connections map should be relocated 3 times in bpf bytecode"
        );
    }

    #[test]
    fn test_perf_reader_creation() {
        if let Ok(mut reader) = PerfReader::new(0) {
            let mut count = 0;
            reader.read_events(&mut |_evt| {
                count += 1;
            });
            assert_eq!(count, 0);
        }
    }
}

#[cfg(test)]
mod perf_reader_policy_tests {

    /// Zero readers is an error; partial coverage is degraded; all is ok.
    #[derive(Debug, PartialEq, Eq)]
    enum ReaderPolicy {
        Ok { degraded: bool },
        Err,
    }

    fn reader_policy(ok: usize, attempted: usize) -> ReaderPolicy {
        if ok == 0 {
            ReaderPolicy::Err
        } else if ok < attempted {
            ReaderPolicy::Ok { degraded: true }
        } else {
            ReaderPolicy::Ok { degraded: false }
        }
    }

    #[test]
    fn test_all_readers_failing_is_an_error() {
        assert_eq!(
            reader_policy(0, 8),
            ReaderPolicy::Err,
            "an engine that cannot receive kernel events must not report success"
        );
    }

    #[test]
    fn test_partial_readers_is_degraded_buccessful() {
        assert_eq!(
            reader_policy(5, 8),
            ReaderPolicy::Ok { degraded: true },
            "a partial reader set must be reported as degraded"
        );
        assert_eq!(reader_policy(1, 8), ReaderPolicy::Ok { degraded: true });
    }

    #[test]
    fn test_all_readers_available_is_fully_successful() {
        assert_eq!(reader_policy(8, 8), ReaderPolicy::Ok { degraded: false });
        assert_eq!(
            reader_policy(1, 1),
            ReaderPolicy::Ok { degraded: false },
            "a single-CPU host with its one reader present is not degraded"
        );
    }
}

#[cfg(test)]
mod cgroup_open_tests {
    use super::*;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("albus-cgroup-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("tmpdir");
        d
    }

    #[test]
    fn test_open_refuses_a_symlink_at_the_leaf() {
        let d = tmpdir("symlink");
        let real = d.join("real");
        fs::create_dir_all(&real).expect("real dir");
        let link = d.join("cgroup");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let r = open_cgroup_dir(link.to_str().expect("path"));
        assert!(
            r.is_err(),
            "PRIV-03: O_NOFOLLOW must refuse a symlinked leaf, so the attached fd \
             can never be the link target"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// A regular file where a directory is expected must be refused.
    #[test]
    fn test_open_refuses_a_regular_file() {
        let d = tmpdir("regular");
        let f = d.join("cgroup");
        fs::write(&f, b"not a directory").expect("write");

        let r = open_cgroup_dir(f.to_str().expect("path"));
        assert!(r.is_err(), "O_DIRECTORY must refuse a non-directory");

        let _ = fs::remove_dir_all(&d);
    }

    /// The positive control: a real directory opens and is a directory.
    #[test]
    fn test_open_accepts_a_real_directory() {
        let d = tmpdir("real");
        let ok = open_cgroup_dir(d.to_str().expect("path")).expect("must open");
        assert!(ok.metadata().expect("metadata").file_type().is_dir());

        let _ = fs::remove_dir_all(&d);
    }

    /// A missing path is an error, not a silent default.
    #[test]
    fn test_open_reports_a_missing_path() {
        let d = tmpdir("missing");
        let r = open_cgroup_dir(d.join("nope").to_str().expect("path"));
        assert!(
            r.is_err(),
            "a missing cgroup path must be an explicit error"
        );

        let _ = fs::remove_dir_all(&d);
    }

    /// Validation and the loader must accept the same path shapes.
    #[test]
    fn test_validator_and_loader_agree_on_shape() {
        let d = tmpdir("agree");
        let real = d.join("real");
        fs::create_dir_all(&real).expect("real dir");

        assert!(crate::app::config::validate_cgroup_path("relative/path").is_err());
        assert!(crate::app::config::validate_cgroup_path("/a/../b").is_err());

        let real_s = real.to_str().expect("path");
        assert!(
            crate::app::config::validate_cgroup_path(real_s).is_ok(),
            "an existing real directory must pass validation"
        );
        assert!(
            open_cgroup_dir(real_s).is_ok(),
            "and the loader must be able to open the same path"
        );

        let link = d.join("cgroup");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let link_s = link.to_str().expect("path");
        assert!(
            crate::app::config::validate_cgroup_path(link_s).is_err(),
            "validation already refuses a symlinked leaf"
        );
        assert!(
            open_cgroup_dir(link_s).is_err(),
            "and the loader must agree rather than following it"
        );

        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod elf_range_tests {
    use super::*;

    /// Builds a minimal ELF64 with a valid section table.
    fn elf_with(shnum: u16, shstrndx: u16, shoff: u64) -> Vec<u8> {
        let shentsize: u16 = 64;
        let table_len = shnum as usize * shentsize as usize;
        let total = shoff as usize + table_len;
        let mut e = vec![0u8; total.max(0x40)];
        e[0] = 0x7f;
        e[1] = b'E';
        e[2] = b'L';
        e[3] = b'F';
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // little endian
        e[6] = 1; // version
        e[16..18].copy_from_slice(&1u16.to_le_bytes()); // e_type ET_REL
        e[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine
        e[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        e[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        e[52..54].copy_from_slice(&shnum.to_le_bytes()); // e_shnum
        e[58..60].copy_from_slice(&shstrndx.to_le_bytes()); // e_shstrndx
        e[60..62].copy_from_slice(&shentsize.to_le_bytes()); // e_shentsize
        e
    }

    /// Asserts the parser returns Err rather than panicking.
    fn assert_returns_err(bytes: &[u8], what: &str) {
        let fds: std::collections::HashMap<String, i32> = std::collections::HashMap::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parse_elf_sockops(bytes, &fds).is_err()
        }));
        assert!(
            result.unwrap_or(false),
            "{}: parse_elf_sockops must RETURN Err, not panic",
            what
        );
    }

    #[test]
    fn test_parse_elf_rejects_out_of_range_shstrndx() {
        let e = elf_with(4, 99, 0x40);
        assert_returns_err(&e, "e_shstrndx=99 with e_shnum=4");
    }

    #[test]
    fn test_parse_elf_rejects_oversized_section_extents() {
        let shoff = 0x40u64;
        let mut e = elf_with(2, 1, shoff);
        let hdr = (shoff + 64) as usize;
        e[hdr + 24..hdr + 32].copy_from_slice(&0u64.to_le_bytes());
        e[hdr + 32..hdr + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_returns_err(&e, "shstrtab extent of u64::MAX");
    }

    #[test]
    fn test_parse_elf_rejects_symtab_past_end_of_buffer() {
        let shoff = 0x40u64;
        let mut e = elf_with(3, 2, shoff);
        let strtab_hdr = (shoff + 64 * 2) as usize;
        e[strtab_hdr + 24..strtab_hdr + 32].copy_from_slice(&0u64.to_le_bytes());
        e[strtab_hdr + 32..strtab_hdr + 40].copy_from_slice(&1u64.to_le_bytes());
        e[strtab_hdr..strtab_hdr + 4].copy_from_slice(&0u32.to_le_bytes());
        e[0x40 + 24..0x40 + 32].copy_from_slice(&0u64.to_le_bytes());
        e[0x40 + 32..0x40 + 40].copy_from_slice(&1u64.to_le_bytes());
        // 2 = SYMTAB
        e[shoff as usize + 64 * 2 + 4..shoff as usize + 64 * 2 + 8]
            .copy_from_slice(&2u32.to_le_bytes());
        assert_returns_err(&e, "symtab extending past the buffer");
    }

    #[test]
    fn test_parse_elf_rejects_short_rel_entsize() {
        let shoff = 0x40u64;
        let mut e = elf_with(5, 0, shoff);
        let sh = |i: usize| shoff as usize + i * 64;
        let names_off = sh(5);
        let names = b"\0sockops\0.symtab\0.strtab\0.rela.sockops\0";
        e.resize(names_off + names.len(), 0);
        e[names_off..].copy_from_slice(names);

        // Section 0 doubles as the section-name string table (e_shstrndx = 0).
        e[sh(0) + 24..sh(0) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(0) + 32..sh(0) + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());

        // Section 1: a sockops section with one instruction.
        e[sh(1)..sh(1) + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name
        e[sh(1) + 4..sh(1) + 8].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
        e[sh(1) + 24..sh(1) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(1) + 32..sh(1) + 40].copy_from_slice(&8u64.to_le_bytes());

        // Section 2: .symtab, one symbol, names linked to section 3.
        e[sh(2)..sh(2) + 4].copy_from_slice(&9u32.to_le_bytes()); // sh_name
        e[sh(2) + 4..sh(2) + 8].copy_from_slice(&2u32.to_le_bytes()); // SYMTAB
        e[sh(2) + 24..sh(2) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(2) + 32..sh(2) + 40].copy_from_slice(&24u64.to_le_bytes());
        e[sh(2) + 40..sh(2) + 44].copy_from_slice(&3u32.to_le_bytes()); // sh_link

        // Section 3: .strtab, also the symtab's name source.
        e[sh(3)..sh(3) + 4].copy_from_slice(&17u32.to_le_bytes()); // sh_name
        e[sh(3) + 4..sh(3) + 8].copy_from_slice(&3u32.to_le_bytes()); // STRTAB
        e[sh(3) + 24..sh(3) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(3) + 32..sh(3) + 40].copy_from_slice(&8u64.to_le_bytes());

        // Section 4: .rela.sockops with a bogus 8-byte entry size.
        e[sh(4)..sh(4) + 4].copy_from_slice(&25u32.to_le_bytes()); // sh_name
        e[sh(4) + 4..sh(4) + 8].copy_from_slice(&4u32.to_le_bytes()); // RELA
        e[sh(4) + 24..sh(4) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(4) + 32..sh(4) + 40].copy_from_slice(&24u64.to_le_bytes());
        e[sh(4) + 56..sh(4) + 64].copy_from_slice(&8u64.to_le_bytes()); // sh_entsize
        assert_returns_err(&e, "relocation entry size below 16");
    }

    #[test]
    fn test_valid_but_empty_elf_is_rejected_cleanly() {
        let e = elf_with(2, 1, 0x40);
        assert_returns_err(&e, "well-formed ELF with no sockops section");
    }

    #[test]
    fn test_parse_elf_rejects_strtab_extent_overflow() {
        let shoff = 0x40u64;
        let mut e = elf_with(5, 0, shoff);
        let sh = |i: usize| shoff as usize + i * 64;
        let names_off = sh(5);
        let names = b"\0sockops\0.symtab\0.strtab\0.rela.sockops\0";
        e.resize(names_off + names.len(), 0);
        e[names_off..].copy_from_slice(names);

        e[sh(0) + 24..sh(0) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(0) + 32..sh(0) + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());

        e[sh(1)..sh(1) + 4].copy_from_slice(&1u32.to_le_bytes());
        e[sh(1) + 4..sh(1) + 8].copy_from_slice(&1u32.to_le_bytes());
        e[sh(1) + 24..sh(1) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(1) + 32..sh(1) + 40].copy_from_slice(&8u64.to_le_bytes());

        e[sh(2)..sh(2) + 4].copy_from_slice(&9u32.to_le_bytes());
        e[sh(2) + 4..sh(2) + 8].copy_from_slice(&2u32.to_le_bytes());
        e[sh(2) + 24..sh(2) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(2) + 32..sh(2) + 40].copy_from_slice(&24u64.to_le_bytes());
        e[sh(2) + 40..sh(2) + 44].copy_from_slice(&99u32.to_le_bytes()); // sh_link out of range

        e[sh(3)..sh(3) + 4].copy_from_slice(&17u32.to_le_bytes());
        e[sh(3) + 4..sh(3) + 8].copy_from_slice(&3u32.to_le_bytes());
        e[sh(3) + 24..sh(3) + 32].copy_from_slice(&u64::MAX.to_le_bytes()); // sh_offset
        e[sh(3) + 32..sh(3) + 40].copy_from_slice(&2u64.to_le_bytes()); // sh_size

        e[sh(4)..sh(4) + 4].copy_from_slice(&25u32.to_le_bytes());
        e[sh(4) + 4..sh(4) + 8].copy_from_slice(&4u32.to_le_bytes());
        e[sh(4) + 24..sh(4) + 32].copy_from_slice(&(names_off as u64).to_le_bytes());
        e[sh(4) + 32..sh(4) + 40].copy_from_slice(&24u64.to_le_bytes());

        assert_returns_err(&e, "strtab extent overflow");
    }
}

#[cfg(test)]
mod elf_hardening_tests {
    use super::*;

    struct Sec {
        name: &'static str,
        ty: u32,
        data: Vec<u8>,
        link: u32,
        entsize: u64,
    }

    fn null_sec() -> Sec {
        Sec {
            name: "",
            ty: 0,
            data: Vec::new(),
            link: 0,
            entsize: 0,
        }
    }

    fn with_null(rest: Vec<Sec>) -> Vec<Sec> {
        let mut all = vec![null_sec()];
        all.extend(rest);
        all
    }

    impl Sec {
        fn code(name: &'static str) -> Self {
            Self {
                name,
                ty: 1,
                data: vec![0x18, 0, 0, 0, 0, 0, 0, 0],
                link: 0,
                entsize: 0,
            }
        }

        fn symtab(link: u32) -> Self {
            Self {
                name: ".symtab",
                ty: 2,
                data: vec![0u8; 24],
                link,
                entsize: 24,
            }
        }

        fn strtab() -> Self {
            Self {
                name: ".strtab",
                ty: 3,
                data: b"\0config_map\0".to_vec(),
                link: 0,
                entsize: 0,
            }
        }

        fn rela() -> Self {
            Self {
                name: ".rela.sockops",
                ty: 4,
                data: vec![0u8; 24],
                link: 0,
                entsize: 24,
            }
        }
    }

    /// Builds an ELF64 with correct header offsets; section 0 holds section names.
    fn make_elf(shentsize: u16, sections: &[Sec]) -> Vec<u8> {
        const SHOFF: usize = 0x40;
        let mut e = vec![0u8; SHOFF + sections.len() * 64];
        e[0..4].copy_from_slice(b"\x7fELF");
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // little endian
        e[6] = 1; // version
        e[40..48].copy_from_slice(&(SHOFF as u64).to_le_bytes());
        e[58..60].copy_from_slice(&shentsize.to_le_bytes());
        e[60..62].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        e[62..64].copy_from_slice(&0u16.to_le_bytes());

        let mut names = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections.len());
        for s in sections {
            name_offsets.push(names.len() as u32);
            names.extend_from_slice(s.name.as_bytes());
            names.push(0);
        }
        let names_off = e.len();
        e.extend_from_slice(&names);

        let mut offsets = Vec::with_capacity(sections.len());
        for s in sections {
            offsets.push(e.len());
            e.extend_from_slice(&s.data);
        }

        for (i, s) in sections.iter().enumerate() {
            let h = SHOFF + i * 64;
            let (off, size) = if i == 0 {
                (names_off as u64, names.len() as u64)
            } else {
                (offsets[i] as u64, s.data.len() as u64)
            };
            e[h..h + 4].copy_from_slice(&(if i == 0 { 0 } else { name_offsets[i] }).to_le_bytes());
            e[h + 4..h + 8].copy_from_slice(&s.ty.to_le_bytes());
            e[h + 24..h + 32].copy_from_slice(&off.to_le_bytes());
            e[h + 32..h + 40].copy_from_slice(&size.to_le_bytes());
            e[h + 40..h + 44].copy_from_slice(&s.link.to_le_bytes());
            e[h + 56..h + 64].copy_from_slice(&s.entsize.to_le_bytes());
        }
        e
    }

    fn patch(e: &mut [u8], i: usize, field_off: usize, value: &[u8]) {
        let h = 0x40 + i * 64 + field_off;
        e[h..h + value.len()].copy_from_slice(value);
    }

    fn assert_invalid(bytes: &[u8], what: &str) {
        let fds = HashMap::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            parse_elf_sockops(bytes, &fds)
        }));
        match result {
            Ok(Err(err)) => assert_eq!(
                err.kind(),
                ErrorKind::InvalidData,
                "{what}: expected InvalidData, got {err:?}"
            ),
            Ok(Ok(_)) => panic!("{what}: expected Err, parsing succeeded"),
            Err(_) => panic!("{what}: parse_elf_sockops panicked"),
        }
    }

    #[test]
    fn test_shentsize_must_be_exactly_64() {
        let fds = HashMap::new();
        let valid = make_elf(64, &with_null(vec![Sec::code("sockops")]));
        assert!(
            parse_elf_sockops(&valid, &fds).is_ok(),
            "a canonical ELF64 section header size must be accepted"
        );
        for bad in [0u16, 63, 65, 128] {
            let e = make_elf(bad, &with_null(vec![Sec::code("sockops")]));
            let err = parse_elf_sockops(&e, &fds).expect_err("non-64 shentsize must be rejected");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }
    }

    #[test]
    fn test_duplicate_program_sections_are_rejected() {
        let e = make_elf(
            64,
            &with_null(vec![Sec::code("sockops"), Sec::code("sockops")]),
        );
        assert_invalid(&e, "two sockops sections");
    }

    #[test]
    fn test_duplicate_symbol_tables_are_rejected() {
        let e = make_elf(
            64,
            &with_null(vec![
                Sec::code("sockops"),
                Sec::symtab(3),
                Sec::symtab(3),
                Sec::strtab(),
            ]),
        );
        assert_invalid(&e, "two symbol tables");
    }

    #[test]
    fn test_duplicate_relocation_sections_are_rejected() {
        let e = make_elf(
            64,
            &with_null(vec![
                Sec::code("sockops"),
                Sec::symtab(3),
                Sec::strtab(),
                Sec::rela(),
                Sec::rela(),
            ]),
        );
        assert_invalid(&e, "two relocation sections");
    }

    #[test]
    fn test_symtab_linked_strtab_must_be_in_bounds() {
        let build = || {
            make_elf(
                64,
                &with_null(vec![
                    Sec::code("sockops"),
                    Sec::symtab(3),
                    Sec::strtab(),
                    Sec::rela(),
                ]),
            )
        };

        let mut e = build();
        patch(&mut e, 3, 24, &u64::MAX.to_le_bytes()); // sh_offset overflows with sh_size
        assert_invalid(&e, "symtab-linked strtab with overflowing offset");

        let mut e = build();
        patch(&mut e, 3, 32, &u64::MAX.to_le_bytes()); // sh_size overflows with sh_offset
        assert_invalid(&e, "symtab-linked strtab with overflowing size");

        let mut e = build();
        let last = e.len() - 2;
        patch(&mut e, 3, 24, &(last as u64).to_le_bytes());
        patch(&mut e, 3, 32, &16u64.to_le_bytes());
        assert_invalid(&e, "symtab-linked strtab truncated at the end of the file");
    }

    #[test]
    fn test_symtab_linked_strtab_resolves_relocations() {
        let mut sym = vec![0u8; 24];
        sym[0..4].copy_from_slice(&1u32.to_le_bytes()); // st_name -> "config_map"
        let e = make_elf(
            64,
            &with_null(vec![
                Sec::code("sockops"),
                Sec {
                    name: ".symtab",
                    ty: 2,
                    data: sym,
                    link: 3,
                    entsize: 24,
                },
                Sec::strtab(),
                Sec::rela(),
            ]),
        );

        let mut fds = HashMap::new();
        fds.insert("config_map".to_string(), 42);
        let insns = parse_elf_sockops(&e, &fds).expect("relocation should parse");
        assert_eq!(insns.len(), 1);
        assert_eq!(
            insns[0].imm, 42,
            "linked strtab must supply the symbol name"
        );
        assert_eq!(insns[0].dst_reg, BPF_PSEUDO_MAP_FD << 4);
    }

    #[test]
    fn test_short_relocation_entry_size_is_rejected() {
        let mut e = make_elf(
            64,
            &with_null(vec![
                Sec::code("sockops"),
                Sec::symtab(3),
                Sec::strtab(),
                Sec::rela(),
            ]),
        );
        patch(&mut e, 4, 56, &8u64.to_le_bytes());
        assert_invalid(&e, "relocation entry size of 8");
    }

    #[test]
    fn test_failed_detach_keeps_attachment_for_drop_retry() {
        let mut engine = BpfEngine {
            prog_fd: -1,
            cgroup_fd: -1,
            config_map_fd: -1,
            target_ports_fd: -1,
            exclude_ips_fd: -1,
            exclude_ips_v6_fd: -1,
            conn_events_fd: -1,
            connections_fd: -1,
            perf_readers: Vec::new(),
            attached: true,
            readers_complete: false,
        };
        assert!(
            engine.detach().is_err(),
            "detaching through an invalid cgroup fd must fail"
        );
        assert!(
            engine.attached,
            "a failed detach must stay attached so Drop retries it"
        );
    }

    #[test]
    fn mutated_elf_headers_never_panic_the_parser() {
        let base = make_elf(
            64,
            &with_null(vec![
                Sec::code("sockops"),
                Sec::symtab(3),
                Sec::strtab(),
                Sec::rela(),
            ]),
        );
        let mut seed = 0x1234_5678u32;
        for _ in 0..256 {
            let mut bytes = base.clone();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                let index = seed as usize % bytes.len();
                bytes[index] ^= (seed >> 16) as u8;
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = parse_elf_sockops(&bytes, &HashMap::new());
            }));
            assert!(result.is_ok(), "ELF parser panicked on a mutated object");
        }
    }
}
