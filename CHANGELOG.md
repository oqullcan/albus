# Changelog

## Unreleased

- README now describes the kill-switch crash tradeoff instead of claiming a
  fail-closed guarantee.
- DNS resolver also listens on TCP/53 with RFC 1035 length prefixes, an idle
  timeout and the shared concurrency limit; oversized UDP replies are truncated
  with the TC bit using the client's advertised EDNS size.
- Added an unsigned Windows release workflow with SHA256SUMS and pinned action
  refs, plus a Windows build/test gate.
- Pinned WinDivert 2.2.2 x64 hashes in `vendor/windivert/SHA256SUMS` and added a
  hermetic embedded-bytes hash test.
- Pinned Rust 1.88.0 and `rust-version`, added `cargo deny check`, a manual
  real-kernel eBPF smoke job and dependency-free DNS/ELF mutation tests.
- Production panic sites were audited (21 before, 0 bare `unwrap`/`expect`
  left): poisoned WinDivert config locks recover instead of panicking, and
  fixed-size ELF/perf slices carry documented `expect` reasons. DNS modules had
  no production panics.
- Windows: state directories are now created with the protected DACL in one
  step, and the WinDivert runtime path refuses missing or relative
  `LOCALAPPDATA` instead of falling back to the process directory or drive root.
- Added SECURITY.md, CONTRIBUTING.md and this changelog.

## [2.3.0]

- Completed the Windows WinDivert backend: DNS takeover, firewall, SCM service,
  privilege checks and status reporting from the same minimal CLI.
- Hardened privileged paths on both platforms: pinned elevated directories,
  protected DACLs, symlink refusal and verified binary identity.
- Squashed development history into a single reviewed commit and cleared all
  dependency advisories with an empty `audit.toml` ignore list.
