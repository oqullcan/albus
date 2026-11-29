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

## WSL-specific limits

- `/etc/resolv.conf` is a symlink to `/mnt/wsl/resolv.conf`. The resolver's
  security check refuses to follow it, so a plain `albus run` or a default
  service start fails with
  `security violation: refusing to follow resolv.conf symlink to /mnt/wsl/resolv.conf`.
  The fallback behaviour was deliberately not changed; use `--doh false` for
  kernel-only diagnostics, not as a production configuration.
- ETXTBSY was **not reproduced**: re-running `service install` with the daemon
  active, and even copying over the running binary, succeeded on this kernel.
  The real-Linux reinstall-over-running-service case still needs testing on a
  physical kernel.
- Effective end-to-end DPI evasion against a real middlebox: **not tested**.
- Runtime effect of every systemd hardening directive on a physical host:
  **not tested**; WSL only showed the absence of SIGSYS.
- Windows service, WinDivert driver and `harden_directory` ACLs are outside
  this environment; see the Windows section of the main README.
