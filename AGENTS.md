# AGENTS.md

## Repository purpose

This repository builds `entra`, a small read-only Rust CLI for Microsoft Entra
ID directory lookups through Microsoft Graph. It exists to inspect people,
addresses, manager relationships and reporting lines without widening the
permissions of unrelated Teams or Outlook tools.

The safety boundary is intentional: there is no directory write path. Keep it
that way unless a change explicitly introduces a reviewed write workflow.

This is a public repository. Never log or commit access tokens, refresh
tokens, tenant IDs, application (client) IDs, enterprise application object
IDs, organisation names, internal URLs or real directory data, in code,
fixtures, docs, commit messages or issues. Use placeholders such as
`<tenant-id>` and `<application-client-id>` in documentation, and
`00000000-0000-4000-8000-…` UUIDs and `example.test` or `example.com`
addresses in tests. Well-known Microsoft constants, such as the Microsoft
Graph application ID and published permission IDs, are fine.

```bash
cargo build --release
./target/release/entra --help
./target/release/entra user get someone@example.com
```

## Architecture

- `src/main.rs` is the async binary entry point.
- `src/cli.rs` defines the Clap command tree, resolves shared configuration and
  authentication, dispatches commands, and owns human/JSON error output.
- `src/graph.rs` is the only Microsoft Graph transport. It owns safe endpoint
  construction, retries, pagination, lookup fallback, permission
  classification and deep reads. Do not issue stray Graph requests from
  command handlers.
- `src/model.rs` contains the typed summary `User` model. Deep records remain
  `serde_json::Value` maps so new Graph properties are not silently dropped.
- `src/attributes.rs` defines the deep attribute groups and `$select` lists.
- `src/auth.rs` implements device-code and browser authorization-code login,
  refresh, account metadata and the compatibility format for existing tokens.
- `src/secrets.rs` stores refresh tokens in the operating-system keyring.
- `src/config.rs` stores non-secret account/app metadata as the existing JSON
  format under the platform config directory.
- `src/output.rs` implements table, plain TSV, JSON envelopes, field selection,
  terminal sanitisation, and untrusted-content wrapping.
- `contrib/create-entra-app.sh` provisions the Entra app registration.
  `contrib/resign.sh` gives local macOS builds a stable signing identity for
  keychain access. `contrib/install.sh` owns the verified signed installation
  to the per-user `~/.local/bin/entra` location.
- `.github/workflows/ci.yml` runs formatting, lint and tests on Linux, macOS
  and Windows, and reports line coverage from `cargo llvm-cov` without gating
  on it. `.github/workflows/audit.yml` runs `cargo deny` against `deny.toml`
  weekly and whenever the dependencies change; an accepted advisory is
  listed there with its reason. `.github/workflows/release.yml` builds the release archives
  when a `v*` tag is pushed; the tag must equal `v` plus the `Cargo.toml`
  version. The Homebrew formula lives in the separate `aberoham/homebrew-tap`
  repository, which reads new releases by itself.
- `docs/` and the root `SKILL.md` describe the shipped command contract.

## Command and output contracts

- Human table/detail output is the default. `--json` emits
  `{ "results": ..., "count": ... }`; `--results-only` removes that envelope.
- Deep `user get --all/--group` output is Graph's unmapped object in JSON
  mode, matching the original command contract.
- `--plain` is always tab-separated with no header row. A list is one row per
  item. A single record is one `field<TAB>value` line per field, named as in
  `--json`, through `write_plain_record`; a deep record has a line for every
  requested attribute. A list or object value is compact JSON, null is empty,
  and every value is sanitised so it holds no tab or line break. Where the
  table prints a sentence, `--plain` prints nothing. A deep `user list` has
  too many columns for a table and needs `--json` or `--plain`; its columns
  lead with `id` and never depend on the order or repetition of `--group`.
- JSON errors are `{ "error": { "code": ..., "status": ..., "message": ... } }`.
  Human errors go to stderr. Do not place diagnostics on JSON stdout.
- Commands return exit code `0` on success and `1` on failure, including
  argument validation failures.
- Sanitize directory-controlled strings before every human terminal output,
  including detail views, messages and warnings. `sanitize` removes control
  characters and Unicode default-ignorable code points (zero-width,
  bidirectional and other invisible characters), and turns line breaks, tabs
  and Unicode spaces into one space; `sanitize_multiline` keeps line breaks
  and tabs. Both keep other non-ASCII code points, because real names use
  them; removing joiners or variation selectors can still change how some
  text renders. JSON output keeps the directory value unchanged. Preserve `--wrap-untrusted` for typed JSON
  result types.
- There is no write guard flag, because there is nothing to guard: every
  Graph command is read only. Any future mutation needs a new, explicitly
  reviewed safety design.
- `--no-input` must prevent prompts in automation.

## Graph client behaviour

All Graph calls go through `GraphClient`, except the one `/me` read in
`auth.rs` that names the account at the end of a sign-in. Preserve these
transport guarantees:

- Bearer tokens are never logged and redirects are disabled.
- User-controlled route values are encoded as one URL path segment; construct
  query parameters through `url::Url`, never string concatenation.
- OData literals go through `odata_literal`; keep the length,
  control-character and quote-doubling tests.
- Reads have a timeout and an 8 MiB response bound.
- Network failures, 429 and 5xx responses use bounded retries; 429 honours
  numeric `Retry-After`.
- Pagination accepts next links only from the configured Graph scheme/host,
  detects repeated links, and has a page ceiling.
- The Copilot usage report routes are read from Graph's beta endpoint, on the
  same host, because v1.0 serves them only as CSV. Every other route uses
  v1.0. Usage-report refusals arrive as 403 with codes such as
  `S2SUnauthorized`, so the reports layer classifies them by status.
- A 401 makes the client replace its access token once, through the
  refresher the command layer supplies, and repeat the request. One
  replacement per client, shared by its clones, so a token Graph keeps
  refusing cannot loop. A 401 is never an authorization failure and never
  moves a command to another account. `auth status` builds its client
  without a refresher, because it reports on the stored token as it is.
- Graph errors remain typed by HTTP status and Graph code. Human messages may
  add context, but control flow must not depend on Microsoft's prose.

Microsoft Graph's `/users/{key}` route accepts an object id or
`userPrincipalName`, but a person's primary mail or proxy alias may differ.
User-facing commands therefore retry a direct 404 with a bounded OData search
over `mail`, `userPrincipalName`, and `proxyAddresses`, then use the resolved
object id for relationship and deep-attribute reads.

A key with no `@` that is not a UUID can only be a name, because every
sign-in name contains `@`. `resolve_person` in `cli.rs` resolves such a key
once, through `GraphClient::resolve_by_name`, a prefix match on display name
and surname only, before the command's first read. Summary `user get` uses the
matched record; every other command passes its object id on. An empty key is
refused before authentication, and a match without an object id is an error,
not a skipped row. Several matches fail with `AmbiguousUser` and never pick
one; none is `UserNotFound`. Addresses and object ids never trigger the name
search.

A name match must never reach a script unannounced. Table output opens with a
`WARNING:` line on stdout naming the person. JSON and plain output accept only
an exact display name or surname (`InexactNameMatch` otherwise), write a
`notice:` to stderr, and record `lookup` in the `{results, count}` envelope.

Preserve that behaviour across summary `user get`, `--all`, `--group`,
`manager`, `reports`, `chain` and `groups`. Do not treat Graph's generic
`Request_ResourceNotFound` reference-property wording as proof that an optional
attribute or relationship is absent. Only a typed not-found result triggers
the address fallback.

Deep attribute groups deliberately exclude navigation properties such as
`manager`, `directReports`, and `memberOf`. `signInActivity` remains opt-in
because it needs `AuditLog.Read.All`, an eligible Entra licence, and a supported
role on the signed-in account; Reports Reader is the least-privileged built-in
choice.

## Authentication and compatibility

Login uses delegated Microsoft Graph permissions. Basic profile reads use
`User.ReadBasic.All`; the `--directory` profile requests administrator-consented
`User.Read.All` and `AuditLog.Read.All`. Sign-in activity also needs an eligible
Entra licence and remains opt-in per query.

Tokens belong only in the OS keyring. Preserve service name `entra`, key
`entra:token:<lowercase-email>`, and the existing refresh-token JSON shape so
users do not have to log in again after an upgrade. Preserve the existing
`config.json` and account-file shapes for the same reason; `object_id` in the
account file is optional, and files without it must keep loading.

An account is named by primary mail, else sign-in name, as `account_name` in
`auth.rs` decides. When that mail already names a stored account for a
different directory object, the sign-in is stored under its sign-in name, so
a guest sign-in in another tenant cannot replace the home account's token.
When no name is free the sign-in is refused; it is never stored over another
object's token.

Never change the permissions of a configuration directory that already
exists. Create missing ones with mode `0700` given at creation, refuse the
directory or its `accounts` directory before reading either when its group or
other users can write to it, and warn when they can list it.

On Linux the `keyring` crate's `linux-native` feature stores tokens in the
kernel key-retention service (keyutils), not Secret Service. Those entries are
in memory only and do not survive a reboot; the documentation says so, and a
change of backend must update it.

For user commands without `--account`, try the default authenticated account
first and fall back to other stored identities only on typed authorization or
role failures, and only to identities signed in to the same directory: equal
saved tenant IDs, or equal `/organization` IDs when a saved tenant is
`common` or another name that fits any tenant, or when `config.json` and the
account file disagree. An account that cannot be shown to share the
directory, or cannot be opened, is skipped, and the loop goes on to the next;
`run_user_with_fallback` in `cli.rs` is the one place this is decided. The JSON envelope names an account
that answered in place of the default as `account`. `licences` and `reports` commands run under one identity, the
default or the explicit `--account`, and never fall back; a refusal under the
default account names `--account`.
Explicit `--account` is strict but resolves primary mail, UPN
and proxy aliases against each stored identity's `/me` profile. Never switch an
explicitly selected identity, infer identity from display names, or treat a
network/data error as permission to use a different account.

On macOS and Linux, update the existing keyring item in place so refresh does
not discard its access-control list. On Windows, preserve the bounded raw-byte
chunk format headed by the canonical token key, its two alternating chunk slots
(a rewrite never touches the slot the live header uses), stale-chunk cleanup,
and legacy single-entry reads, and the cross-process lock: `store_value`,
`get_value` and `delete_value` each hold an exclusive lock on
`credentials.lock` in the per-user local data directory (not the config
directory, which `ENTRA_CONFIG_DIR` moves while the credential store stays
put), for storage operations only, never across a network refresh. Reads are
exclusive too, so overlapping readers cannot starve a writer. A timeout is the
typed `CredentialLockBusy` error, and a lock file that cannot be found,
opened or locked is `CredentialLockFailed`; account alias resolution passes
both on rather than reporting that no account matches. Logout deletes the
header before its chunks. Only `KeyringStore` on Windows locks; macOS and
Linux replace a single item atomically. Background refresh may fall back to a not-yet-
expired access token; explicit `auth refresh` must persist successfully.

macOS keychain items must retain the account-specific `entra — <account>` label
and Microsoft Entra ID token description. Without a label, the authorisation
dialog names the stored item as an empty string. Apply metadata updates in place
so fixing the prompt does not discard an existing access-control list.

The macOS keychain grant is tied to the binary signature. Rebuilds intended
for live use should be followed by:

```bash
cargo build --release && ./contrib/resign.sh
```

For a normal local installation from source, use `./contrib/install.sh`; do
not point the installed command into a build directory.

Tests must use in-memory credentials and synthetic directory records. They
must not touch the real keyring or Microsoft Graph.

## Implementation conventions

- Validate command arguments before authentication or network work.
- Prefer `EntraError` variants and typed predicates over parsing rendered
  errors. Human errors should state the failed operation and likely correction;
  machine errors must retain a useful Graph code and HTTP status.
- Use typed models for stable summary views and preserve unmapped JSON for deep
  records.
- Keep asynchronous I/O under Tokio and carry request timeouts through the
  shared clients.
- Use `wiremock` for HTTP behaviour, in-memory credential stores for token
  tests, and `assert_cmd` for process-level CLI contracts. The binary cannot
  reach a mock Graph, so `tests/cli.rs` holds only what needs a real process:
  argument refusals, exit codes and which stream an error goes to. Test
  behaviour that joins accounts, tokens and Graph in `src/cli.rs`, through
  the functions that take a client per account (`run_user_with_fallback`,
  `resolve_account_among`) and a device-code sign-in against a mock tenant.
  Use `proptest` for functions that must hold for any directory text, such
  as `sanitize` and `odata_literal`. Never require live
  tenant credentials in automated tests.
- Keep `README.md`, `docs/command-reference.md`, `docs/auth.md`,
  `docs/troubleshooting.md`, and `SKILL.md` consistent with user-visible flags,
  permissions, fallback behaviour, or output changes.

## Verification

Run these through rustup, so `rust-toolchain.toml` picks the same Rust
release CI uses; a Rust installed another way ignores that file. For ordinary
Rust changes, run:

```bash
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

For shell changes, also run `bash -n` and ShellCheck. For workflow changes,
run `actionlint` and `zizmor`. For dependency changes, run
`cargo deny check advisories bans sources`. Mock tests need loopback access because
`wiremock` binds a local port. A passing suite is not evidence that the tenant
granted the advertised scopes; report live Graph validation separately and use
only a test account you are authorised to use.

Before finishing, inspect `git diff --check` and the complete diff, preserve
unrelated worktree changes, and ensure no credentials, tenant identifiers or
real directory data entered tests, docs, logs, or commits.
