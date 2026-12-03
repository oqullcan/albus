# DPI simulation in CI

`scripts/dpi_sim.sh` runs in the advisory `dpi-sim` GitHub Actions job. It builds
a four-namespace network: `client -- r1(DPI) -- r2 -- server`, with IP forwarding
on both routers and distinct /24 links in between. `scripts/dpi_middlebox.py`
uses NFQUEUE on `r1` and classifies each TCP flow **once**, on its first
payload-carrying packet: an SNI containing `blocked.example` gets a TCP RST and
the flow is blocked; every other flow passes. Later packets of a known flow are
accepted or dropped according to that first decision.

## What it models, and what it does not

- Modeled: a stateful DPI that decides on the first payload of a flow, plus the
  TTL trick. The injected decoy uses `--fake-ttl 2`: `r1` sees it in `FORWARD`,
  `r2` drops it when TTL reaches zero, so it never reaches the TLS server. The
  real ClientHello keeps its normal TTL and reaches the server.
- Not modeled: TCP reassembly, packet coalescing, retransmission handling, or a
  DPI that inspects every segment. The middlebox does not reassemble streams.

## Stages

- **CONTROL** — `allowed.example` without albus must succeed. Without this, a
  middlebox that blocks everything would make Stage A a false positive.
- **Stage A** — `blocked.example` without albus must fail with `ECONNRESET`
  (`errno=104`). Any other failure (timeout, certificate) is a failure of the
  simulator, not evidence.
- **Stage B** — `blocked.example` with albus
  (`--ports 443 --doh false --fake-ttl 2`) must succeed. Albus is started in the
  root namespace (`ip netns exec` loses the cgroup descriptor for
  `BPF_PROG_ATTACH`). A server-side `tcpdump` capture must show no decoy SNI
  (`www.google.com`, `cloudflare.com`, `www.microsoft.com`, `aws.amazon.com`,
  `apple.com`); if a decoy reaches the server, TTL is wrong and the stage fails.
- **Stage C (informational)** — the old stateless `iptables -m string` rule is
  applied with albus running and the outcome is logged only; it does not gate.

## Status

Results are recorded from each real CI run in the `dpi-sim` job log. The job
remains `continue-on-error: true` until CONTROL, Stage A and Stage B all pass in
CI; then the flag is removed and it becomes a merge gate. If it fails, the exact
error, `uname -r` and any missing NFQUEUE/xt_string module message are reported
rather than labelled a generic runner limitation.

Run locally on a trusted Linux host with:

```bash
cargo build --release --locked
sudo bash ./scripts/dpi_sim.sh
```
