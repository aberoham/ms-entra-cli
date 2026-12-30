# Security policy

## Supported versions

Security fixes are provided for the latest release of `entra` (`main`).

## Reporting a vulnerability

Please **do not open a public GitHub issue** for security vulnerabilities.

Report vulnerabilities privately through GitHub Private Vulnerability
Reporting:

- <https://github.com/aberoham/ms-entra-cli/security/advisories/new>

When reporting, include enough detail to reproduce the issue (command, flags,
OS/architecture and `entra version`), and **never include real access tokens,
refresh tokens, tenant IDs, client IDs or real directory data**.

## Security model and boundaries

`entra` is designed around least-privilege access and explicit write opt-in:

- **Read-only by default:** Everyday lookups do not request directory write
  permissions. Write commands require opt-in permissions — normally requested
  via dedicated sign-in flags (`--groups-write`, `--users-write`,
  `--roles-write`, `--sign-in-methods-write`, `--apps-write`, `--apps-consent`)
  — and can be blocked globally with `--no-write`.
- **Static write-path enforcement:** `tests/write_paths.rs` checks the source
  tree in CI so HTTP clients exist only in `src/graph.rs` and `src/auth.rs`
  and mutating methods are strictly limited to reviewed call sites.
- **OS credential storage:** Tokens are stored in the OS credential store
  (macOS Login Keychain, Windows Credential Manager with a per-user lock file,
  or Linux kernel `keyutils`), never in plain files. On macOS release builds,
  `entra audit` stores its separate refresh token in the Data Protection
  Keychain behind Touch ID (`biometryCurrentSet`, no password fallback).
- **Transport safety:** HTTP redirects are disabled so bearer tokens are never
  forwarded, route segments are URL-encoded, OData string literals are
  escaped, and Graph responses and page counts are bounded.
- **Output and prompt-injection safety:** Terminal output strips control and
  invisible Unicode characters (`sanitize`), and `--wrap-untrusted` wraps
  directory-controlled free text in JSON results and error messages.
- **Supply-chain checks:** Release pages publish SHA-256 checksums
  (`checksums-sha256.txt`) and repository-level Sigstore build provenance
  attestations (`gh attestation verify`), macOS releases are Developer ID
  signed and notarized, and `.github/workflows/audit.yml` runs
  `cargo deny check` weekly against `deny.toml`.
