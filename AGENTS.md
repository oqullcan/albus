# AGENTS.md

Notes for agents working in this repo. Facts here were verified against the
code, not assumed. If you verify something non-obvious, add it.

## What albus is

DPI bypass with a hardened DNS resolver. A loopback resolver at `127.0.0.1:53`
forwards queries over DoH, while the packet engine injects fake TLS ClientHello
packets with a low TTL so a middlebox sees a decoy and the real connection
survives. Linux uses eBPF sock_ops plus raw sockets; Windows uses WinDivert.
One binary, one CLI, no system-tray application, and a Windows service managed
only from the CLI. `Panel.qml` / `BarWidget.qml` are an optional Quickshell bar
widget package, not a tray panel; they ship separately from the daemon.

## Layout

```
src/app/        CLI, config, status, cleanup, service management, monitor, output
src/core/       engine lifecycle and platform-neutral policy
  ebpf/         Linux eBPF loader, perf reader, packet manager, privilege gate
  windivert/    Windows API loading, address ABI, packet parsing, engine
  autottl/      TTL estimation via a bounded UDP probe
  fake/         decoy ClientHello construction
  rawsock/      Linux raw packet injection
src/dns/        loopback resolver: DoH, DNSSEC, ECH, response cache, system DNS
src/platform/windows/  DNS takeover, firewall, privilege, SCM service, status
bpf/            sock_ops C program and headers
vendor/windivert/      DLL, SYS, header, licence
build.rs        compiles bpf/sockops.bpf.c on Linux; no-op on Windows
Panel.qml / BarWidget.qml / manifest.json   optional Quickshell panel
```

Two packet engines behind one `core::engine::Engine`: `core/ebpf` on Unix and
`core/windivert` on Windows. `src/core/mod.rs` re-exports the platform module,
so `core::firewall` is iptables on Unix and a process-local flag store plus a
verified Windows Firewall rule on Windows. Do not assume the two backends
provide the same guarantee.

## Build and test

On this host the MinGW compiler is not on PATH by default; prefix cargo commands:

```powershell
$env:PATH = "C:\ProgramData\mingw64\mingw64\bin;" + $env:PATH
cargo check --all-targets
cargo test
```

`ring` and `aws-lc-sys` need `gcc.exe`, which is why the PATH matters even
though the project itself has no C code on Windows. `build.rs` returns early on
non-Linux targets; on Linux it pins `CC` when it is an absolute path, otherwise
tries `/usr/bin/clang` and `/usr/lib/llvm/bin/clang`. A checked-in
`bpf/sockops.bpf.o` fallback exists but fails closed unless
`ALBUS_ALLOW_UNVERIFIED_BPF_OBJECT=1` is set by the owner; do not set it in CI.
Adding or changing the BPF program means rebuilding it; the fallback is a
compile-time artifact only.

All tests live inside the parent `.rs` files as `#[cfg(test)]` modules. There
are no `include_str!` test files and no separate test crate. Eleven tests are
ignored because they require live network access; local runs report them as
ignored, not failed.

## Commands

`albus run`, `albus config get`, `albus config set --flag value`,
`albus status [--json]`, `albus cleanup`, `albus service
install|start|stop|uninstall`, and `albus monitor`. On Unix monitor follows the
journal; on Windows it follows the pinned service log. The hidden
`--service` argument is parsed before clap by `main.rs`; it dispatches the SCM
service and carries explicit run flags appended to the BinaryPathName.

`run` applies flags as overrides on top of the loaded config and validates
once. `config set` applies only fields the caller supplied. Absent flags never
reset a field to its default. Service install renders the same explicit flags
into the systemd `ExecStart` and the Windows `BinaryPathName`; do not add a
default flag to either path.

## Config and identity

- Config is JSON. Unix: `/etc/albus/config.json`, with per-uid volatile state
  under `/run/albus`. Windows: the elevated path is pinned from the kernel
  system directory to `<system drive>\ProgramData\albus`, never from the
  `ProgramData` environment variable and never with a `.` fallback.
- `Config::validate()` is the single bounds gate (MSS, min/max TTL, ports,
  fake SNI charset, cgroup path, upstream length). It does not check file
  provenance. Ownership and symlink checks happen in `safe_read` / `safe_write`.
- Unix sudo callers are verified against `SUDO_USER`/`SUDO_UID`/`SUDO_GID`
  before `setfsuid`/`setfsgid`. The non-root `albus` daemon uses a separate
  self-validation path because it cannot read `/etc/shadow`; install-time
  validation of the `albus` account stays strict and reads the shadow entry.
- The systemd unit runs as `User=albus` with six ambient capabilities,
  `NoNewPrivileges`, `ProtectSystem=strict` and narrow `ReadWritePaths`. It
  grants resolve1 DNS changes to that uid through a polkit rule, which is why
  account validation must fail closed.

## Windows facts

Verified, and each one changes a decision.

- **WinDivert is embedded.** `src/core/windivert/api.rs` embeds
  `vendor/windivert/WinDivert.dll` and `WinDivert64.sys` with `include_bytes!`.
  Nothing is shipped beside the binary. Runtime extraction verifies full byte
  identity, refuses reparse points, writes an exclusive temp file and renames
  it. Length equality is not identity.
- **PowerShell is pinned.** Both the DNS helper and the firewall executor use
  an absolute path under the kernel system directory
  (`WindowsPowerShell\v1.0\powershell.exe`), with `env_clear()` and a fixed
  variable allowlist. Server literals are validated as IP addresses before
  they reach `-Command`. `harden_directory` opens the directory with
  `WRITE_DAC | READ_CONTROL`, sets a protected DACL so inherited ACEs cannot
  reintroduce user write access, and reassigns the owner only when the current
  owner is untrusted.
- **Elevated paths are pinned, not inherited.** The DNS snapshot, service log,
  config directory and WinDivert runtime directory derive from
  `GetSystemDirectoryW`, not from `ProgramData`/`LOCALAPPDATA` and not from the
  process CWD. Directory DACLs
  are hardened with SDDL and verified; no-follow is emulated with
  `FILE_FLAG_OPEN_REPARSE_POINT` plus post-open checks, because std has no
  `O_NOFOLLOW` on Windows.
- **The service image is pinned.** `service install` requires
  `<system drive>\Program Files\albus\albus.exe`, validates the binary and its
  parents before `CreateServiceW`, and pins a service DACL that grants
  user-defined control only to SYSTEM and Administrators. Installing from
  `%LOCALAPPDATA%\albus` no longer works; relocate the binary first.
- **Fail-closed lockdown is a real firewall rule.** When the packet engine
  cannot start, `enable_network_lockdown()` creates and verifies a Windows
  Firewall outbound rule for TCP 80/443 before the flag is published. If the
  rule cannot be installed, `Engine::run` returns an error and SCM readiness is
  never signalled. On Linux the same call installs iptables rules.
- Control code 128 (cache flush) is authorized by the service DACL and
  re-verified in the handler. `HandlerEx` does not expose the sender token, so
  the DACL check is the authorization boundary.
- Closing a foreground console does not call `Engine::shutdown()` directly;
  the handler signals the central path and only then uses a bounded fallback.

## Linux and DNS facts

- The resolver binds only `127.0.0.1:53`. DNSSEC verdicts are computed locally;
  the upstream AD bit is never trusted. Bogus responses get SERVFAIL and are
  not cached.
- DoH uses `https_only`, a no-proxy client, webpki roots and a redirect policy
  that refuses every redirect. Bootstrap addresses are screened against
  loopback, private, link-local, metadata and wrapped IPv4 ranges before a
  dial. ECH is fetched from HTTPS/SVCB records and validated by rustls before
  being applied; the PQ capability probe inherits the ECH state so the true
  hostname is not sent in plaintext SNI.
- The response cache key includes QNAME, QTYPE, QCLASS and the DO bit. A hit
  rewrites only the transaction ID. `ip_queue` maps answer IPs to domains for
  log decoration; it is hard-capped and TTL-purged, and `pop_domain` consumes
  it. Do not add a second reader that steals a domain from the injector.
- The canary heal loop enforces a five-failure give-up and a 300-second rate
  window, and observes both shutdown and a completed restore marker before a
  privileged resolver rewrite.
- `Engine::shutdown()` stops injection, restores DNS, then stops the listener;
  `Drop` is the last-resort cleanup on every platform. A restore failure is
  retried, logged truthfully, and fails closed.

## Conventions

- Comments describe the current state. No phase or plan references in code,
  CLI help, or docs; keep comments minimal and only where the invariant is not
  obvious from the code.
- Tests are inline in the file they test. No new `include_str!` test files.
- Prefer std-only fixes and existing dependencies. New crates need a reason.
- Run `cargo check --all-targets` and `cargo test` before calling work done.
- Commits are conventional, imperative, lowercase subject, no trailing period,
  no AI attribution. Branches are `feat/<author>_<description>` or
  `fix/<author>_<description>`. Local changes stay local: no push or merge
  unless explicitly requested.

## Invariants that look like cleanup opportunities

Both were bugs once. Removing either guard reintroduces the finding.

- **Never trust an environment-derived path for an elevated resource.** The
  Windows config base, DNS snapshot, log directory and service image are
  pinned from the OS installation. Replacing a pinned base with
  `std::env::var("ProgramData")` or `current_exe()` undoes the provenance fix.
- **A policy flag is not enforcement.** The Windows LOCKDOWN atomic is only
  published after a verified firewall rule exists; its only other reader is a
  packet loop that may not be running. Moving verification after the flag, or
  reporting readiness before enforcement succeeds, reopens the fail-open.
- **Engine cleanup must be reachable from every exit path.** `shutdown()` at
  the tail of `run()` is not enough; early returns after DNS or firewall state
  is applied must roll back through `Drop` or an explicit guard.
- **Pinned paths need hardened containers.** Pinning an elevated path is not
  enough: `harden_directory` sets both the owner and the DACL, and it is called
  for the config parent, DNS snapshot dir, service log dir and WinDivert runtime
  dir. `set_system_dns_at` refuses a rewrite after the restore marker is set.
