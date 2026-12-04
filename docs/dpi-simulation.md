# DPI simulation in CI

`scripts/dpi_sim.sh` runs in the `dpi-sim` GitHub Actions job, which is a merge
gate. The client and albus share the root network namespace so `sock_ops`
attaches to the root cgroup; routers `r1` (DPI) and `r2` and the server have
their own namespaces. `scripts/dpi_middlebox.py` uses NFQUEUE on `r1` and
classifies each TCP flow once, on its first payload-carrying packet: an SNI
containing `blocked.example` gets a TCP RST; other flows pass.

## Evidence

The server is `openssl s_server -msg -www` with a generated self-signed cert, so
handshakes can actually complete. Its `-msg` log contains the ClientHello as
hex; `server_saw()` in the simulator decodes the SNI bytes from that log.
`tcpdump` captures came back empty on hosted runners, so they are not used as
evidence.

## Stages

- **CONTROL** — `allowed.example` without albus: TLS must complete and the
  server log must contain `allowed.example`.
- **Stage A** — `blocked.example` without albus: client must see `errno=104`,
  TLS must not complete, and the server log must not contain `blocked.example`.
- **Stage B** — `blocked.example` with albus: benign decoy must be classified
  `ALLOW` at `r1`, no `RESET` for the real flow, no decoy SNI at the server, the
  real `blocked.example` SNI must appear in the server log, and TLS must
  complete. On failure the engine, server and middlebox logs are printed.
- **Stage C (informational)** — the old stateless `iptables -m string` rule is
  applied with albus running and logged only; it does not gate.

## Current status (not a pass)

- CI run `47438621198`: adding `server_saw blocked.example` to Stage B made the
  job fail with `STAGE_B_FAIL: real ClientHello did not reach the server`
  (exit 8). This proved the earlier DPI-decision-only assertion could pass even
  if the real packet were lost.
- CI run `47440120148`, after replacing the non-TLS Python listener with a real
  `openssl s_server`: **CONTROL_PASS** (TLS completed, server saw
  `allowed.example`) and **STAGE_A_PASS** (RST, no TLS, no server delivery), but
  Stage B still failed with `real ClientHello did not reach the server`. The
  decoy was classified `ALLOW` at `r1`; neither the decoy nor the real
  ClientHello appears at the server.

- CI run `47441461619`, after adding TCP sequence logging in the middlebox:
  the decoy was `ALLOW flow=(..., 40746, ...) seq=1383877441
  sni=b'www.google.com'`; the next packet on the same flow was
  `ALLOW-EXISTING ... seq=1383877441 payload=1448` — the real ClientHello
  arrived with the **same sequence number** as the decoy. It was accepted by
  `r1`, yet `blocked.example` still did not appear in the server log and TLS
  did not complete.

The earlier explanation that hosted runners "stall the handshake" was wrong:
the Python listener never spoke TLS. With a real TLS server, CONTROL completes,
so the remaining Stage B failure is not explained by the server or by a generic
runner limitation. The measured sequence collision is consistent with a real
bug in albus's decoy construction (TTL or TCP sequence interaction), not with a
simulator-only artifact. This is **not** reported as a passing evasion test;
it needs investigation on a host where the packet flow can be captured
reliably.

Run locally on a trusted Linux host with:

```bash
cargo build --release --locked
sudo bash ./scripts/dpi_sim.sh
```
