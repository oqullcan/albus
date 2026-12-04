# DPI simulation in CI

`scripts/dpi_sim.sh` runs in the `dpi-sim` GitHub Actions job and is a merge
gate. The client and albus run in the root network namespace so `sock_ops`
attaches to the root cgroup; routers `r1` (DPI) and `r2` and the server run in
their own namespaces. Links are distinct /24s with forwarding on both routers.
`scripts/dpi_middlebox.py` uses NFQUEUE on `r1` and classifies each TCP flow
**once**, on its first payload-carrying packet: an SNI containing
`blocked.example` gets a TCP RST and the flow is blocked; every other flow
passes. Later packets of a known flow are accepted or dropped according to that
first decision.

## What it models, and what it does not

- Modeled: a stateful DPI that decides on the first payload of a flow, plus the
  TTL trick. The injected decoy uses `--fake-ttl 2 --auto-ttl false`: `r1` sees
  it in `FORWARD`, `r2` drops it when TTL reaches zero, so it never reaches the
  server. A normal MSS is used so the ClientHello is not fragmented by the
  simulator.
- Not modeled: TCP reassembly, packet coalescing, retransmission handling, or a
  DPI that inspects every segment. Conntrack is disabled for port 443 on the
  routers so the decoy and the real ClientHello (same tuple and sequence) are
  not merged into one flow.
- Not proven: end-to-end TLS completion with an injected decoy. Hosted runners
  stall the client handshake after `r1` has accepted the flow, so the job checks
  the DPI decision and server-side delivery instead. It does not claim that a
  production TLS session completed through the bypass.

## Evidence

`scripts/dpi_server.py` replaces `openssl s_server`: it logs the raw bytes of
every ClientHello that reaches the server. Hosted-runner `tcpdump` captures come
back empty, so this log is the reliable server-side evidence. The middlebox
prints each flow decision.

## Stages

- **CONTROL** — `allowed.example` without albus must appear in the server log.
  Without this, a middlebox that blocks everything would make Stage A a false
  positive.
- **Stage A** — `blocked.example` without albus must produce `ECONNRESET`
  (`errno=104`) and must not appear in the server log.
- **Stage B** — `blocked.example` with albus must show a benign decoy SNI
  classified `ALLOW` at `r1`, no `RESET` for the real flow, and no decoy SNI in
  the server log. The client may time out; that is not a Stage B failure.
- **Stage C (informational)** — the old stateless `iptables -m string` rule is
  applied with albus running and the outcome is logged only; it does not gate.

## Status

`continue-on-error` was removed after a CI run where CONTROL, Stage A, Stage B
and Stage C all passed. If it fails, the exact error, `uname -r` and any missing
NFQUEUE/xt_string module message are reported rather than labelled a generic
runner limitation.

Run locally on a trusted Linux host with:

```bash
cargo build --release --locked
sudo bash ./scripts/dpi_sim.sh
```
