# Crypto policy limits

`--pq-policy` and `--ech-policy` accept `off`, `prefer` (default) and `require`.

- `pq-policy require` builds DoH TLS clients with a PQ-only key-exchange offer.
  A server that cannot negotiate a post-quantum group cannot complete the
  handshake; there is no silent classical fallback.
- `ech-policy require` refuses an upstream that has no valid ECH config: the
  client is marked unusable and queries return an `ECH required but not
  available` error instead of sending plaintext SNI. The startup PQ probe also
  skips such clients.

## What `require` does not cover

ECH configuration itself is discovered by a DNS query over the existing DoH
upstream. That first fetch necessarily happens **before** ECH is upgraded, so it
uses the true hostname in plaintext SNI. Queries issued before the upgrade
completes follow the same path. This is the bootstrap limitation of ECH and
cannot be closed without making the config impossible to obtain.

`require` therefore guarantees the steady-state DoH path after startup. It does
not retroactively protect the bootstrap query. rustls itself hard-fails an ECH
rejection during the handshake; the policy adds an explicit refusal for
upstreams with no ECH configuration at all.

Post-handshake introspection of the negotiated group or ECH status is not
available through the reqwest client, so enforcement is offer-side plus
`apply_ech` status, verified independently by the raw PQ probe and unit tests.

## Usage

```bash
albus run --pq-policy require --ech-policy require
```

`albus status`/the `albus run` summary show the effective policy on the
`crypto` row. Live negotiation against a production upstream was not tested;
behaviour is pinned by unit tests in `src/dns/doh.rs`.
