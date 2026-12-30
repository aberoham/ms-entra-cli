# Contributing to `entra`

Thank you for considering a contribution. Bug reports (especially on Windows
and Linux), documentation improvements, test coverage, read-only commands, and
well-scoped fixes are all welcome.

Please read [AGENTS.md](AGENTS.md) for the full repository invariants and
architecture notes before making substantial changes.

## Prerequisites and toolchain

`rust-toolchain.toml` pins the exact Rust release used in CI (`1.100.1` with
`clippy` and `rustfmt`). Install via `rustup` so Cargo picks it up
automatically:

```bash
rustup toolchain install
```

Optional tools used by CI and helper checks:

- `shellcheck` (for changes under `contrib/*.sh`)
- `python3` (for `.github/scripts/test_macos_signing.py`)
- `cargo-deny` (for dependency changes, checked against `deny.toml`)
- `actionlint` / `zizmor` (for workflow edits under `.github/workflows/`)

## Local verification

Run these before opening a pull request:

```bash
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

Additional checks when relevant:

- Shell scripts: `bash -n contrib/*.sh && shellcheck contrib/*.sh`
- Signing helper: `python3 .github/scripts/test_macos_signing.py`
- Dependencies: `cargo deny check advisories bans sources`
- macOS pre-release keychain feature:
  `cargo clippy --all-targets --locked --features keychain-selftest -- -D warnings && cargo test --all-targets --locked --features keychain-selftest`
- live macOS source install (builds, tests, and signs with your local
  `entra-cli-signer` certificate in Keychain Access; fails if no certificate
  exists): `./contrib/install.sh`

Note: mock HTTP tests use `wiremock`, which binds a local loopback port.

## Project layout

- `src/cli.rs`: Clap command tree, global options, account selection and
  dispatch
- `src/graph.rs`: the Microsoft Graph HTTP transport for all commands,
  including `send_once` for single-send writes, retry/pagination logic, lookup
  fallbacks and error classification (only `src/auth.rs` also performs a Graph
  `/me` profile lookup during sign-in)
- `src/auth.rs`: OAuth 2.0 device-code and PKCE browser flows, scope flags and
  token refresh
- `src/secrets.rs` / `src/protected.rs` / `src/audit_credential.rs`: OS
  credential stores and Touch ID-protected audit credential handling
- `src/change.rs`: shared dry-run helpers, confirmation prompts, response
  outcome interpretation (`sent`) and `ChangeReport` (with `pass_gate` in
  `src/cli.rs` enforcing `--no-write` and `--no-input`)
- `src/output.rs`: table, `--plain` TSV, `--json`, `--select`, terminal
  sanitisation and `--wrap-untrusted` markers
- `src/user_write.rs`, `src/group_write.rs`, `src/group_edit.rs`,
  `src/app_write.rs`, `src/role.rs`, `src/methods.rs`, `src/mfa.rs`,
  `src/coverage.rs`, `src/domains.rs`, `src/policy.rs`, `src/audit.rs`,
  `src/audit_records.rs`, `src/device.rs`, `src/dirlog.rs`: command handlers
- `tests/cli.rs`: end-to-end CLI process tests (`assert_cmd`; HTTP mock tests
  using `wiremock` live alongside the modules in `src/*.rs`)
- `tests/write_paths.rs`: static audit enforcing that only reviewed methods in
  `src/graph.rs` and `src/auth.rs` send mutating requests or hold HTTP clients

## Rules to keep in mind

1. **Public repository privacy:** Never commit or paste access tokens, refresh
   tokens, real tenant IDs, client IDs, enterprise application IDs, internal
   URLs, organisation names or real directory records in code, tests, docs or
   commit messages. Use `<tenant-id>`, `<application-client-id>`,
   `00000000-0000-4000-8000-...` UUIDs and `example.com` / `example.test`.
2. **Offline tests only:** Tests must use `wiremock`, in-memory credential
   stores, `assert_cmd` and `proptest`. Never require live Entra credentials or
   touch the real OS keyring in `cargo test`.
3. **Command Graph transport:** All command Graph requests go through
   `GraphClient` in `src/graph.rs` with redirects disabled, encoded path
   segments, bounded reads and typed `EntraError` classification.
4. **Adding or changing directory writes:** Please open an issue to discuss
   the permission scope and safety model before implementing a new write
   command. Every directory write must follow `src/change.rs`, mark its CLI
   help with `(changes the directory)`, request its permission only through its
   dedicated sign-in flag, respect `--no-write`, `--no-input` and `--dry-run`,
   send once without retries, and be covered in `tests/write_paths.rs` and
   `tests/cli.rs`.
5. **Keep docs in sync:** User-visible changes to commands, flags, permissions,
   account fallback or output formats should update `README.md`,
   `docs/command-reference.md`, `docs/auth.md`, `docs/troubleshooting.md` and
   `SKILL.md` in the same pull request. Keep `.agents/skills/entra-cli/SKILL.md`
   identical to `SKILL.md` (enforced by `tests/cli.rs`).
