# Windows packaging design (not implemented)

Current installation is manual: copy `albus.exe` to
`C:\Program Files\albus\albus.exe`, then run `albus service install` from an
elevated terminal. `service install` pins the SCM image path to Program Files and
refuses `%LOCALAPPDATA%`, so any package must install there too.

## Preferred path: winget manifest first

A winget manifest is the smallest step from the existing unsigned release
assets. Publish a manifest under `oqullcan.albus` with version `2.3.0`, an
`exes` installer pointing at the GitHub release asset, and `SHA256` from the
published `SHA256SUMS`. The package should invoke the existing CLI for service
registration rather than introducing a second installer path.

Constraints to resolve before submission:

- winget's submission checks may reject an unsigned executable. A code-signing
  secret is needed for a warning-free install; without it the manifest may only
  be usable from a local source.
- Upgrade behavior must call `albus service stop` before replacing the binary
  (overwriting a running image fails on Windows), then `albus service install`
  and `albus service start`. The Linux reinstall-over-running-service path has
  the same unresolved gap.

## Later path: MSI

An MSI is only worthwhile once code signing is available. A WiX project should:

- install to `Program Files\albus` with a protected `ProgramData\albus` state
  directory;
- run `albus service install` as a deferred custom action with elevated
  privileges, and `albus service uninstall` on removal;
- keep DNS/firewall state restoration in the existing `cleanup` command;
- publish `albus.exe` and `SHA256SUMS` as the release source of truth.

No tray panel or second GUI is part of either package; the service remains
CLI-managed.

## Status

Design only. Implementation waits on a code-signing secret and on a verified
in-place upgrade flow. The unsigned Windows release workflow is already in
place; this document is the handoff for the packaging follow-up.
