# Crypto policy limits

`--pq-policy` and `--ech-policy` accept `off`, `prefer` and `require`. The
default is `require` for PQ and `prefer` for ECH, both for `Config::default()`
and for a config file that omits the keys (`#[serde(default = "default_pq_policy")]`).
`--pqc false` with the default policy is rejected with an actionable message:
pass `--pq-policy off|prefer` or drop `--pqc false`.

- `pq-policy require` builds DoH TLS clients that offer only non-classical
  key-exchange groups, so there is no classical-only fallback. This includes
  RFC 10024 hybrid groups such as `X25519MLKEM768` (ML-KEM plus X25519); it
  does **not** guarantee pure ML-KEM. A server that cannot negotiate any such
  group cannot complete the handshake.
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

Post-handshake introspection is not available through the reqwest client, so
production-client enforcement is offer-side plus `apply_ech` status. The
separate raw TLS probe uses rustls directly and now records the actually
negotiated key-exchange group and ECH status; `pq-policy require` counts the
probe as successful only when that group is a PQ or PQ/T hybrid group.

## Live PQ-only handshake results

Measured from WSL on 2026-12-05 with
`openssl s_client -groups X25519MLKEM768 -brief` against the preset DoH hosts:

- `cloudflare-dns.com:443` — TLS 1.3, `X25519MLKEM768` negotiated.
- `dns.quad9.net:443` — `SSL alert handshake failure` (alert 40); no PQ-only
  handshake.
- `dns.mullvad.net:443` — `SSL alert handshake failure` (alert 40); no PQ-only
  handshake.

The default upstream is Quad9, so the default `pq-policy require` cannot be
expected to resolve through that preset on hosts where this measurement holds.
These are direct TLS measurements, not a full DoH query run through albus.

## Usage

```bash
albus run --pq-policy require --ech-policy require
```

`albus status`/the `albus run` summary show the effective policy on the
`crypto` row. Per-upstream live handshake results are recorded above; a full
DoH query through albus against a production upstream was not run.
