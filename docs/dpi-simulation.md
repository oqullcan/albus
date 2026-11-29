# DPI simulation in CI

`scripts/dpi_sim.sh` runs in the `dpi-sim` GitHub Actions job on `ubuntu-latest`
(kernel `7.0.0-1020-azure` at the time of writing). It creates three network
namespaces: client, middlebox and TLS server. The middlebox forwards traffic
and resets TCP segments on port 443 whose payload contains `blocked.example`
(the plaintext SNI of a `openssl s_client` ClientHello).

## Observed result

- **Stage A — without albus: PASS.** The client received `write:errno=104`
  (`ECONNRESET`), proving the iptables string rule really fires. Without this,
  the simulator would be a false-negative test and is treated as a failure.
- **Stage B — with albus: FAIL (advisory).** The engine attached `sock_ops`
  successfully and logged a fake ClientHello injection with `ttl=8`, but the
  real ClientHello still reached the adjacent middlebox and was reset
  (`write:errno=104`, exit code 5).

This topology cannot reproduce the production TTL trick: the middlebox is one
veth hop away from the client, so a packet with a TTL low enough to be dropped
at the middlebox can never reach the server behind it. A realistic simulation
needs the inspection point on a separate path or a longer hop chain; that is
not implemented here. The `dpi-sim` job therefore remains `continue-on-error:
true` and is not a merge gate.

## Commands

```bash
cargo build --release --locked
sudo bash ./scripts/dpi_sim.sh
```

If the kernel lacks `xt_string`, the script exits with `MIDDLEBOX_FAILED` and
prints `uname -r`; the exact message is kept in the CI log instead of being
recorded as a runner limitation without evidence.
