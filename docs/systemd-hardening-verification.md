# Verifying systemd hardening on a real host

`scripts/verify-systemd-hardening.sh` checks each of the eight hardening
directives in `albus.service` that were added without runtime verification.
It was written but **not executed** by the developer; it must be run by someone
with a real Linux host and root access.

## Usage

Install and start the service first, then:

```bash
sudo bash ./scripts/verify-systemd-hardening.sh
```

The script warns before it begins, creates one temporary drop-in per directive
(empty assignment, e.g. `ProtectKernelModules=`), reloads systemd, restarts the
service, waits 10 seconds and prints a PASS/FAIL table. `PASS` means the unit
still reaches `active` and the journal shows no `signal=SYS`, `status=31`,
`EPERM` or `Operation not permitted`; `FAIL` means disabling that directive
prevents a clean start or produces a denial. A `trap` removes every drop-in,
reloads systemd, stops the service and runs `albus cleanup` on exit so DNS and
firewall state are restored.

## Caveats

- Run on a physical/VM Linux host, not inside WSL: WSL's kernel and systemd may
  behave differently. Results from WSL are not proof for a real kernel.
- The script temporarily lowers protections one at a time; keep a manual
  `albus cleanup` ready in case the trap cannot run.
- It does not replace runtime traffic tests (DPI evasion, DNS resolution) or
  the `kernel-ebpf` CI job.
