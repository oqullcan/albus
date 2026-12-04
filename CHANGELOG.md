# Changelog

## Unreleased

- README now describes the kill-switch crash tradeoff instead of claiming a
  fail-closed guarantee.
- DNS resolver also listens on TCP/53 with RFC 1035 length prefixes and an idle
  timeout. UDP queries keep the 512-slot budget; TCP connections use a separate
  64-slot budget. Oversized UDP replies are truncated with the TC bit using the
  client's advertised EDNS size.
- Added an unsigned Windows release workflow with SHA256SUMS and pinned action
  refs, plus a Windows build/test gate.
- Pinned WinDivert 2.2.2 x64 hashes in `vendor/windivert/SHA256SUMS` and added a
  hermetic embedded-bytes hash test.
- Pinned Rust 1.88.0 and `rust-version`, added `cargo deny check`, a manual
  real-kernel eBPF smoke job and dependency-free DNS/ELF mutation tests.
- Production panic sites were audited: every `unwrap` call was converted to a
  documented `expect` (about 16 remain in Linux production code and still abort
  the daemon if the invariant is violated). Poisoned WinDivert config locks now
  recover instead of panicking; DNS modules have no production panics.
- Windows: state directories are now created with the protected DACL in one
  step, and the WinDivert runtime path refuses missing or relative
  `LOCALAPPDATA` instead of falling back to the process directory or drive root.
- Added SECURITY.md, CONTRIBUTING.md and this changelog.
- Security gates now run on `dev` pushes as well as `master`. Pinned Rust 1.88
  clippy findings were cleared without changing runtime behaviour.
- systemd unit gained kernel/namespace/syscall hardening directives with
  pure-function unit tests; runtime verification on a real host is pending.
- TCP DNS clients use a separate 64-connection budget so a local connection
  flood cannot shed UDP queries; transient `accept` errors are retried.
- The manual real-kernel eBPF job no longer aborts before logging and cleanup;
  it fails closed after printing the daemon log and stopping the process.
- `cargo-deny` now warns on duplicate crate versions instead of relying on
  version-pinned skip entries.
- `service install` now stages the new binary with `O_CREAT|O_EXCL`, `fsync`s it
  and atomically renames it over the installed path, then restarts an already
  active unit. A hermetic test reproduced `ETXTBSY` (errno 26) before the fix and
  passes after it; WSL also proved the running process came from
  `/usr/local/bin/albus` via `/proc/<pid>/exe`.
- `docs/wsl.md` now documents the static-`resolv.conf` flow that lets DoH run in
  WSL2; verified there. The symlink security check was not weakened.
- Windows firewall executor now imports `NetSecurity` and ends scripts with
  `exit 0`; without it PowerShell `-Command` exited 1 with no output. Verified
  on the Windows host: service started, `icacls` showed only SYSTEM and
  Administrators with full control, and `cleanup` completed. Starting required
  moving a legacy unmarked DNS snapshot aside; the provenance rule was kept.
- Windows host `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
  and `cargo test --lib` passed.
- The `kernel-ebpf` CI job now actually runs on `dev` pushes and master PRs.
  First real green run attached `albus_sockops` on Azure kernel
  `7.0.0-1020-azure`; `continue-on-error` was removed after that run.
- `service install` captures `was_active` before `enable --now` via a tested
  `needs_restart` decision, avoiding a redundant restart on fresh installs.
- Windows firewall tests prove that `Import-Module NetSecurity` works and that
  a `-ErrorAction Stop` failure is not swallowed by the trailing `exit 0`.
- Added `scripts/verify-systemd-hardening.sh` for per-directive verification on
  a real host. The script was written but **not executed** here.
- The netns DPI simulator is a merge gate. With a real TLS server, CONTROL
  (TLS completed, server saw `allowed.example`) and Stage A (RST, no TLS, no
  server delivery) pass. Stage B currently **fails**: the decoy is classified
  at `r1`, but the real `blocked.example` ClientHello does not reach the server
  and TLS does not complete (CI runs `47440120148`, `47441461619`). Sequence
  logging shows the decoy and real ClientHello share TCP seq `1383877441`,
  pointing to a real injection/sequence problem; details in
  `docs/dpi-simulation.md`.
- End-to-end DPI evasion against a real middlebox: **not tested**. End-to-end
  TLS completion through the injected decoy: **not proven**.
- Added `CryptoPolicy` (`off`/`prefer`/`require`) for PQ and ECH with CLI flags
  (`--pq-policy`, `--ech-policy`) and fail-closed validation. `require` maps PQ
  to a PQ-only key-exchange offer and refuses an upstream without ECH config.
- `albus run` summary now shows the effective PQ/ECH policies.
- PQ policy now defaults to `require` both with and without a config file, so
  the default configuration offers no classical-only key exchange; ECH still
  defaults to `prefer`. `--pqc false` with the default policy fails with an
  actionable message instead of silently changing the security level.
- Regression tests proved and fixed a PQ-policy reset during ECH upgrade and an
  ECH-require bypass for empty server names; docs now state the bootstrap limit
  of `require` (initial ECH config fetch/pre-upgrade queries are not covered).
- Parser mutation tests remain in CI. The DPI simulator now uses a stateful
  first-payload middlebox, a root-netns client/engine topology, server-side SNI
  evidence and a DPI-decision Stage B; CONTROL/A/B/C pass in CI and
  `continue-on-error` was removed. End-to-end TLS through the injected decoy is
  not proven in hosted CI.
- `scripts/verify-systemd-hardening.sh` now runs a baseline first and only
  reports a directive as suspect when disabling it changes FAIL to PASS.

## [2.3.0]

- Completed the Windows WinDivert backend: DNS takeover, firewall, SCM service,
  privilege checks and status reporting from the same minimal CLI.
- Hardened privileged paths on both platforms: pinned elevated directories,
  protected DACLs, symlink refusal and verified binary identity.
- Squashed development history into a single reviewed commit and cleared all
  dependency advisories with an empty `audit.toml` ignore list.
