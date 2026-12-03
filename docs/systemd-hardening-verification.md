# Verifying systemd hardening on a real host

`scripts/verify-systemd-hardening.sh` finds which systemd hardening directive
breaks `albus.service`. It was written but **not executed** by the developer; it
must be run by someone with a real Linux host and root access.

## Usage

Install and start the service first, then:

```bash
sudo bash ./scripts/verify-systemd-hardening.sh
```

## What it does

1. **Baseline first.** With no drop-ins, it restarts the unit, waits 10 seconds
   and inspects only that invocation's journal (using `InvocationID`). If the
   unit reaches `active`, `ExecMainStatus`/`Result` are clean and the journal has
   no `signal=SYS`, `status=31` or `code=killed`, it prints
   `BASELINE PASS: all directives work together; no further testing needed`
   and exits. Lowering directives one by one would otherwise prove nothing when
   the full unit is healthy.
2. **Only if baseline fails**, it disables each directive individually with a
   temporary drop-in (empty assignment, e.g. `ProtectKernelModules=`) and looks
   for a directive whose removal turns FAIL into PASS. Those are printed as
   `SUSPECT:` lines — that is the broken directive, not a healthy one.
3. If no single directive fixes it, it disables them cumulatively and reports
   the first set that turns PASS; otherwise it reports `UNRESOLVED`.

Journal evidence is scoped with `journalctl _SYSTEMD_INVOCATION_ID=<id>` instead
of a time window. `signal=SYS`, `status=31` and `code=killed` are hard FAIL.
`EPERM` and `Operation not permitted` are WARN only, because some daemons probe
operations that may legitimately be denied.

A `trap` removes every drop-in, reloads systemd, stops the service and runs
`albus cleanup` on exit so DNS and firewall state are restored.

## Caveats

- Run on a physical/VM Linux host, not inside WSL: WSL's kernel and systemd may
  behave differently. Results from WSL are not proof for a real kernel.
- The script temporarily lowers protections and restarts the daemon; keep a
  manual `albus cleanup` ready in case the trap cannot run.
- It does not replace runtime traffic tests (DPI evasion, DNS resolution) or
  the `kernel-ebpf` CI job.
