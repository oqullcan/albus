# Contributing

## Branch flow

Work on `dev`, not `master`. `master` receives finished releases by merge from
`dev`; do not commit, push or merge directly to `master`. Create one commit per
change with a conventional, imperative, lowercase subject and no trailing
period, for example `fix(dns): reject oversized TCP frames`.

## Before each commit

Run these from the repository root (MinGW must be on `PATH` on Windows hosts):

```powershell
$env:PATH = "C:\ProgramData\mingw64\mingw64\bin;" + $env:PATH
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --lib
```

On Linux and macOS:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --lib
```

All three must pass. If clippy cannot run in your environment, say so in the
commit message; CI runs the same gate with pinned Rust 1.88.0 on pushes to both
`master` and `dev`.

## Dependencies

Prefer std-only fixes and the dependencies already in `Cargo.toml`. A new
crate needs a written reason in the commit. Licenses must be compatible with
GPL-3.0 and pass `cargo deny check`. Vulnerability ignore lists (`audit.toml`,
`deny.toml`) stay empty unless a report has a dated justification and tracking
issue.

Pinned action refs in `.github/workflows/` must remain full 40-character
commit SHAs; the CI lint rejects floating refs.
