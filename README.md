# albus

![albus](preview.png)

DPI bypass with a local encrypted-DNS resolver for Linux and Windows. One binary,
one CLI, no tray panel.

## What it does

- Splits and delays TLS ClientHello packets so a middlebox sees a decoy and the
  real connection survives (eBPF `sock_ops` on Linux, WinDivert on Windows).
- Runs a DNS resolver on `127.0.0.1:53` and forwards queries over DoH, with
  DNSSEC validation, ECH support and an optional post-quantum probe.
- Installs a kill-switch that drops plaintext DNS bypassing the local resolver
  while the daemon is running. A crash briefly lifts it during the automatic
  cleanup, then `Restart=always` restores it after 3 s (see Service behaviour).
- Exposes status as JSON for bars and panels, plus a log-following `monitor`
  command on both platforms.

## Quick start

### Linux

Requirements: kernel 5.10+, cgroup v2, Rust 1.75+. Building the eBPF program
needs `clang`, LLVM and kernel headers.

```bash
cargo build --release
sudo ./target/release/albus service install   # binary, systemd unit, polkit rule; starts the daemon
albus status
albus monitor                                  # follow journal events, Ctrl+C to exit
```

The daemon runs as a dedicated `albus` user with the capabilities it needs.
To run in the foreground instead, stop the service first:
`sudo albus service stop && sudo albus run`.

### Windows

Requirements: Administrator rights; WinDivert 2.2.2 DLL and driver are embedded
in the binary, so nothing extra is shipped beside it. Building from source needs
MinGW (`gcc.exe`) in `PATH` for the crypto dependencies. GitHub release binaries
are **unsigned** (no code-signing secret is configured in CI); verify the
published `SHA256SUMS` before running them.

1. Copy the binary to `C:\Program Files\albus\albus.exe`.
2. From an elevated terminal:

```powershell
albus service install      # registers the LocalSystem service, auto-start, one crash restart
albus service start
albus status
albus monitor              # follows C:\ProgramData\albus\service.log
```

`albus run` needs port 53. If the service is already running, stop it first:
`albus service stop`. Installing from `%LOCALAPPDATA%\albus` is refused; the
image path is pinned to Program Files.

WSL2 setup notes and the limits verified there are in [docs/wsl.md](docs/wsl.md).
Real-kernel CI coverage is described in [docs/dpi-simulation.md](docs/dpi-simulation.md);
per-directive systemd checks are in
[docs/systemd-hardening-verification.md](docs/systemd-hardening-verification.md).

`albus run` prints a compact status summary and quiet event lines by default;
`--verbose` restores the raw timestamped logs. Crypto policy is configurable:
`--pq-policy require` offers only post-quantum key exchange and refuses a
classical downgrade; `--ech-policy require` refuses an upstream with no ECH
config instead of sending plaintext SNI. `pq-policy` defaults to `require`
both with and without a config file; `ech-policy` defaults to `prefer`.
Disabling PQ with `--pqc false` therefore needs `--pq-policy off|prefer` too.
`require`
does not cover the initial ECH config fetch or queries before the ECH upgrade
completes — see [docs/crypto-policy.md](docs/crypto-policy.md).

## Commands

| Command | Purpose |
| --- | --- |
| `albus run [flags]` | Run the engine in the foreground; flags override the loaded config |
| `albus config get` | Print the active configuration |
| `albus config set --flag value` | Persist only the supplied fields, then reload/restart the daemon |
| `albus status [--json]` | Show status; `--json` is for panels |
| `albus cleanup` | Restore DNS and firewall state after a crash or manual stop |
| `albus service install \| start \| stop \| uninstall` | Manage the background service |
| `albus monitor` | Follow live events: journal on Linux, service log on Windows |

## Configuration

Precedence, highest first: explicit `--config` file, per-user volatile state,
the platform default path, then a built-in config. Only fields you pass on the
command line are changed; absent flags keep the stored value.

| Platform | Persistent config | Runtime/volatile state |
| --- | --- | --- |
| Linux | `/etc/albus/config.json` | `/run/albus/` |
| Windows | `<system drive>\ProgramData\albus\config.json` | `<system drive>\ProgramData\albus\runtime\` |

The Windows paths are derived from the OS installation directory, not from
environment variables, so an elevated process cannot be redirected by a
caller-supplied `ProgramData` value.

**MSS defaults:** when a `config.json` field is missing, the file defaults are
`350/350`, which keeps GitHub handshakes working on Windows. A process started
with no config file at all uses the built-in DPI values `88/64`. Set `--mss`
and `--min-mss` explicitly if you need a specific behaviour.

## Flags

The same flags work with `albus run --flag value` and
`albus config set --flag value`. Booleans take an explicit `true`/`false`.

| Area | Flag | File default | Purpose |
| --- | --- | --- | --- |
| Evasion | `--mss` | `350` | Initial TCP MSS |
| Evasion | `--min-mss` | `350` | MSS jitter floor |
| Evasion | `--restore-after-bytes` | `600` | Bytes before restoring native MSS |
| Evasion | `--restore-mss` | `0` | MSS after restoration (`0` = 1460) |
| Evasion | `--ports` | `443` | Target TCP ports, comma-separated |
| Evasion | `--fake-ttl` | `8` | TTL of injected decoys |
| Evasion | `--fake-sni` | rotating pool | Override decoy SNI |
| Evasion | `--fake-bad-checksum` | `false` | Corrupt decoy checksums |
| Evasion | `--auto-ttl` | `true` | Hop-distance TTL estimation |
| Evasion | `--min-ttl` / `--max-ttl` | `3` / `12` | TTL estimator bounds |
| DNS | `--doh` | `true` | Local DoH listener on `127.0.0.1:53` |
| DNS | `--doh-upstream` | `quad9` | Preset name or `https://` URL |
| DNS | `--doh-bootstrap-ips` | none | Comma-separated bootstrap IPv4 addresses |
| DNS | `--dnssec` | `true` | Validate DNSSEC locally |
| DNS | `--block-ipv6` | `true` | Filter AAAA queries |
| DNS | `--pqc` | `true` | Offer post-quantum key exchange |
| Containment | `--block-quic` | `true` | Drop outbound UDP/443 |
| Containment | `--block-stun` | `true` | Drop WebRTC STUN |
| Containment | `--kill-switch` | `true` | Drop non-loopback plaintext DNS |
| Containment | `--network-lockdown` | `false` | Block web traffic if the engine cannot start |
| Other | `--ram-only` | `false` | Keep volatile state out of persistent storage |
| Other | `--cgroup` | `/sys/fs/cgroup` | Linux only, ignored on Windows |
| Other | `--verbose` | `false` | Debug logging |

## Service behaviour

- Linux: systemd unit runs as `User=albus`, `Restart=always` (3 s), with
  `ExecStopPost` cleanup on every stop, including crashes. That means the
  kill-switch and network lockdown are briefly lifted after a crash and
  re-applied on restart — a deliberate tradeoff so a daemon that fails to
  start cannot leave the host locked down with no way to recover. Polkit rules
  cover DNS changes and manage-units.
- Windows: SCM service runs as LocalSystem, starts automatically and is
  configured for one restart after a crash. Control code 128 (cache flush) is
  allowed only for SYSTEM and Administrators. The Windows section below makes
  no fail-closed claim: protection is active while the service runs.
- Both platforms restore the original DNS configuration before the process
  exits. If a restore fails, run `albus cleanup` manually.

## Platform notes

### Windows

- `C:\ProgramData\albus` is hardened to SYSTEM/Administrators with a protected
  DACL; the snapshot, config, log and WinDivert runtime files live under it.
- Some antivirus products flag WinDivert as "HackTool" because a packet
  inspection driver can also be used to block traffic. The bundled DLL and
  driver are the officially signed WinDivert 2.2.2 files (hashes pinned in
  `vendor/windivert/SHA256SUMS`); verify those hashes before adding an exclusion.
- `service.log` records engine and DNS events; `albus monitor` follows it.
- Network lockdown installs a verified Windows Firewall rule for TCP 80/443.
  It needs Windows PowerShell and the `NetSecurity` module.
- There is no Windows tray panel or `status.json`; use the CLI.

### Linux / Omarchy

Kernel 5.10+ with cgroup v2 is required. The Quickshell panel files
(`BarWidget.qml`, `Panel.qml`, `manifest.json`) are included for Omarchy.

![Panel logs](assets/panel_logs.png)

![Panel settings](assets/panel_settings.png)

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `failed to bind socket to 127.0.0.1:53` | The service is running; use `albus service stop` before `albus run` |
| DNS stops working after a forced shutdown | `albus cleanup` restores the saved resolver configuration |
| Need to see what the engine is doing | `albus monitor` |
| Windows service refuses to install | Move the binary to `C:\Program Files\albus\albus.exe` first |
| GitHub TLS stalls | Keep MSS at 350 or higher |

## License

GPL-3.0. WinDivert is dual-licensed LGPL-3.0 or GPL-2.0; albus uses the
LGPL-3.0 option (`vendor/windivert/LICENSE`). Version 2.3.0.
