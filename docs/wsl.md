# WSL2 notes

These notes reflect an Ubuntu 26.04.1 WSL2 distro with kernel
`6.18.58.1-microsoft-standard-WSL2` and systemd enabled. Other WSL kernels may
behave differently.

## Setup

On Windows, install WSL2 if needed (`wsl --install -d Ubuntu-24.04`) and reboot
when prompted. An already installed distro can be used instead; no second
distro is required. The checks recorded here used an existing Ubuntu 26.04.1
distro.

Inside WSL, enable systemd:

```bash
printf '[boot]\nsystemd=true\n' | sudo tee /etc/wsl.conf
```

From Windows run `wsl --shutdown`, then reopen WSL and check
`systemctl is-system-running` (expect `running`).

Install build and eBPF dependencies:

```bash
sudo apt update && sudo apt install -y build-essential clang llvm pkg-config libbpf-dev linux-libc-dev iptables iproute2 bpftool curl git
```

Install Rust 1.88.0 (the version pinned in CI) and stable with rustup, then
clone the repository **inside the WSL filesystem**:

```bash
git clone https://github.com/oqullcan/albus.git ~/albus
cd ~/albus && git switch dev && git pull
```

Do not build from `/mnt/c/...`: drvfs has different permission bits and is much
slower, and the permission-related tests behave differently there.

## Verified in this environment

- `cargo +1.88.0 build --release --locked`
- `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and
  `cargo test --lib --locked` with both `stable` and `1.88.0` (324 tests passed
  on the base revision, 325 after the latest test additions)
- Tests both as the normal user and as root (`wsl -u root`); the two
  permission-dependent tests skip with a message when euid is 0
- `cargo deny check` and `cargo audit` (both clean)
- `albus service install` and `systemctl start albus.service`: unit installed,
  service reached `active` at least once
- `systemd-analyze security albus.service` ran; the journal showed no
  `signal=SYS`, `status=31`, `SIGSYS` or `EPERM`. That journal predates the
  `SystemCallErrorNumber=EPERM` directive, so it only confirms no denied
  syscall was observed, not that the new directive works.
- `albus run --ports 443 --doh false` loaded and attached the eBPF `sock_ops`
  program on cgroup v2 (`/sys/fs/cgroup`, 6 readers, 6 CPUs) and shut down
  cleanly on SIGTERM
- The engine logged QUIC and STUN blocking, DNS kill-switch activation and a
  firewall teardown that removed 12 rules. The rules were not independently
  inspected with `iptables -S`.

## Running with DoH in WSL

The symlink policy in `src/dns/system.rs` is intentional and was not relaxed.
WSL's generated `/etc/resolv.conf` points outside `/etc` and `/run`, so the
resolver refuses to follow it. Make it a regular file instead:

1. Keep `[boot] systemd=true` and add to `/etc/wsl.conf`:

   ```ini
   [network]
   generateResolvConf=false
   ```

2. On Windows run `wsl --shutdown`, then reopen WSL and check
   `systemctl is-system-running`.
3. Replace the symlink with a real file (use the nameserver currently reported
   by WSL):

   ```bash
   sudo rm /etc/resolv.conf
   printf 'nameserver 10.255.255.254\nsearch hgw.local\n' | sudo tee /etc/resolv.conf
   ```

4. Start the engine with DoH enabled:

   ```bash
   sudo ./target/release/albus run --ports 443
   ```

This was verified in this environment: DNS server started on `127.0.0.1:53`,
`encrypted DNS active`, eBPF `sock_ops` attached, SIGTERM restored DNS and
tore down the firewall rules. `albus cleanup` afterwards reported
`cleanup complete` and left the regular `resolv.conf` file in place.
`--doh false` is a kernel-only diagnostic flag, not a production setting.

## WSL-specific limits

- The default generated `/etc/resolv.conf` symlink makes a plain `albus run`
  fail with
  `security violation: refusing to follow resolv.conf symlink to /mnt/wsl/resolv.conf`.
  The workaround above keeps the security rule intact.
- ETXTBSY was **not reproduced by a naive `cp` over a running service** in an
  earlier attempt, but that attempt did not prove the installed binary was
  actually executing at copy time. A later hermetic test did reproduce
  `Os { code: 26, kind: ExecutableFileBusy }` with a definitely-running
  executable, and the atomic-replacement fix passes that test. With a real
  service running from `/usr/local/bin/albus` (`/proc/<pid>/exe` confirmed),
  re-running `service install` succeeded after the fix.
- Effective end-to-end DPI evasion against a real middlebox: **not tested**.
- Runtime effect of every systemd hardening directive on a physical host:
  **not tested**; WSL only showed the absence of SIGSYS.
- Windows service, WinDivert driver and `harden_directory` ACLs are outside
  this environment; see the Windows section of the main README.

## CI coverage

The `kernel-ebpf` job now runs on `dev` pushes and master PRs and is a merge
gate after its first green hosted-kernel run. The `dpi-sim` job is advisory
(`continue-on-error: true`); its Stage A/Stage B results and the topology limit
are recorded in [dpi-simulation.md](dpi-simulation.md). Neither replaces a
real-middlebox test.
