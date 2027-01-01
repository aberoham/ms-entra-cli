# AGENTS.md

## Repository purpose

This repository builds `entra`, a small Rust CLI for Microsoft Entra ID
through Microsoft Graph: directory lookups, and the common tasks of a
directory administrator. It is read-only with the permissions its setup
script grants. It exists to inspect people, addresses, manager relationships
and reporting lines without widening the permissions of unrelated Teams or
Outlook tools, and to make routine changes without the admin centre.

The safety boundary is intentional: every command reads, except the reviewed
writes. `entra audit query create` creates a unified audit log query object
in the tenant and changes no directory data (see "The audit query write"
below). The commands that change the directory, under `group`, `user`,
`role`, `mfa` and `app`, each need a permission that only their own sign-in flag
requests, and all follow one design (see "The directory writes" below). A
new write must follow that design, be marked "(changes the directory)" in
its help, and be listed in `tests/write_paths.rs` and `tests/cli.rs`.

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
- `src/user_batch.rs` implements `user get --jsonl`: collecting the inputs
  before sign-in, one JSON line per input, and which errors stop the batch.
- `src/group.rs` implements the `group` commands (`get`, `members`, `owners`,
  `search`): key checks, the member and owner rows and their output.
  `src/group_review.rs` implements `group list`: one listing of the groups,
  then the owners and direct members of each cloud group, read as advanced
  queries (`$count=true`, which makes `get_with_token` send
  `ConsistencyLevel: eventual`) and joined into derived rows with pruning
  findings. Graph refuses `$expand` of owners or members on the group list
  under `GroupMember.Read.All`, so do not go back to it. `--finding` naming
  only owner or only member findings leaves the other unread. A group Graph
  refuses to show keeps its row; the command fails only when it shows none.
  `--activity` joins Microsoft's group activity report by object id, read
  first so that a refusal comes early; a report that matches no Microsoft 365
  group is refused, because concealed ids would make every group look unused,
  unless the report settings say names are shown. That and an empty report
  are a `notice:`.
  `src/group_write.rs` implements the commands that change a group's
  members and owners, delete it or restore it, and `src/group_edit.rs`
  implements `group create` and `group update`.
- `src/change.rs` holds what every command that changes the directory
  shares: `WriteFlags` (`--yes`, `--dry-run`), the `Gate` that `--no-write`
  and `--no-input` read, the confirmation, `sent`, which turns the outcome
  of the one request into a result, and `ChangeReport`.
- `src/user_write.rs` implements the `user` commands that change a person
  (`create`, `update`, `disable`, `enable`, `delete`, `restore`, `invite`,
  `reset-password`, `revoke-sessions`, `set-manager`, `remove-manager`,
  `add-licence`, `remove-licence`) and the two listings `user deleted` and
  `user guests`.
- `src/role.rs` implements `role list`, `assignments`, `assign` and
  `remove`; `src/methods.rs` implements `mfa methods` and
  `mfa remove-method`; `src/app.rs` implements the `app` commands that
  list (`list`, `credentials`, `grants`, `assignments`), `src/device.rs`
  `device list` and `src/dirlog.rs` `log audit`, the directory audit log
  read with the everyday sign-in. These three only read. They read through
  `GraphClient::read_list` and `read_one`, whose `Access` names the
  permission a refusal needs.
- `src/app_write.rs` implements `app get` and `app deleted` and every `app`
  command that changes an application: its registration, its enterprise
  application, the consent it holds and who is assigned to it. One `match`
  in `plan` turns a command into a `Step`, as in `group_write.rs`.
- `src/mfa.rs` implements `mfa registration`, the MFA registration report;
  `src/coverage.rs` implements `mfa coverage`, which joins that report,
  domain federation, Security Defaults and Conditional Access policies per
  user, resolving group and role targets through their members, and does not
  claim to evaluate Conditional Access. Its rows are derived records with no
  `raw`;
  `src/domains.rs` implements `domains list` and `domains federation`;
  `src/policy.rs` implements `policy conditional-access` and
  `policy security-defaults`. Each keeps Graph's whole object under `raw` in
  JSON, and runs under one identity with no account fallback.
- `src/audit.rs` implements `audit query create`, `list` and `get`: argument
  checks, the create request body, reconciliation and `--wait`.
  `src/audit_record_types.rs` lists Graph's audit record types.
- `src/audit_records.rs` implements `audit records`: the status check, the
  `--jsonl`, `--count-by` and buffered output modes, their bounds and
  `--wrap-untrusted` for records. The pager it reads through is
  `AuditRecordPages` in `graph.rs`.
- `src/audit_credential.rs` defines the audit credential record, the
  `ProtectedStore` trait, the in-memory test store, and the sequences that
  store, remove and redeem the audit sign-in under its per-account lock.
- `src/protected.rs`, macOS only, reads the signature's entitlements and
  implements `ProtectedStore` on the data protection keychain behind Touch ID.
  The `auth keychain-selftest` command inside it is compiled only with the
  `keychain-selftest` cargo feature, and runs through the same store.
  Pre-release builds enable the feature; stable builds must not.
- `src/config.rs` stores non-secret account/app metadata as the existing JSON
  format under the platform config directory.
- `src/output.rs` implements table, plain TSV, JSON envelopes, field selection,
  terminal sanitisation, and untrusted-content wrapping.
- `contrib/create-entra-app.sh` provisions the Entra app registration.
  `contrib/resign.sh` gives local macOS builds a stable signing identity for
  keychain access. `contrib/install.sh` owns the verified signed installation
  to the per-user `~/.local/bin/entra` location.
- `.github/workflows/ci.yml` runs formatting, lint and tests on Linux, macOS
  and Windows. `.github/workflows/release.yml` builds the release archives
  when a `v*` tag is pushed; the tag must equal `v` plus the `Cargo.toml`
  version. macOS archives hold a signed `Entra.app` bundle and a relative
  `bin/entra` link into it; `docs/macos-signing.md` explains why. The Homebrew formula lives in the separate `aberoham/homebrew-tap`
  repository, which reads new releases by itself.
- `docs/` and the root `SKILL.md` describe the shipped command contract.

## Command and output contracts

- Human table/detail output is the default. `--json` emits
  `{ "results": ..., "count": ... }`; `--results-only` removes that envelope.
- Deep `user get --all/--group` output in JSON is Graph's unmapped object,
  with no envelope.
- `--plain` is always tab-separated with no header row. A list is one row per
  item. A single record is one `field<TAB>value` line per field, named as in
  `--json`, through `write_plain_record`; a deep record has a line for every
  requested attribute. A list or object value is compact JSON, null is empty,
  and every value is sanitised so it holds no tab or line break. Where the
  table prints a sentence, `--plain` prints nothing. A deep `user list` has
  too many columns for a table and needs `--json` or `--plain`; its columns
  lead with `id` and never depend on the order or repetition of `--group`.
  JSON wins over `--plain` when both are requested, with a `warning:` on
  standard error.
- JSON errors are `{ "error": { "code": ..., "status": ..., "message": ... } }`,
  with `untrustedNotice` beside `error` when the message holds markers.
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
  result types. It also covers JSON errors: `EntraError::with_untrusted_marked`
  marks the people, groups and Graph text inside a message, so give a new
  variant that carries such text an arm there. Never format server or
  directory text into `EntraError::message` or `context`, where it can no
  longer be told apart: use `EntraError::quoted`, and
  `OutputOptions::diagnostic_text` for notices. Addresses, sign-in names,
  aliases and object ids stay unmarked outside audit output, because the next
  command takes them as input.
- `--no-write` refuses `audit query create` and every command that changes
  the directory before account lookup, any prompt or any network call,
  whatever other flags they carry; every other command only reads and still
  runs. `pass_gate` in `cli.rs` is the one place it is decided, from the
  command's `Gate`. A process test in `tests/cli.rs` reads the help of every
  command group and fails unless each command marked "(changes the
  directory)" is refused, so mark a new one that way.
- A refusal names the missing permission (`EntraError::Permission`). The
  clients of the commands that run under one identity know the scopes their
  token was granted, and `GraphClient::explain_refusal` turns that error
  into `AccountNotAllowed` when the sign-in already holds the permission:
  the account itself was refused, and the message names the usual role
  instead of asking for consent. Graph sends the same 403 for both, so the
  scopes decide; with none reported the consent wording stays. Keep
  `role_hint` in `error.rs` to roles Microsoft documents.
- `--no-input` must prevent prompts in automation.

## Graph client behaviour

All Graph calls go through `GraphClient`. Preserve these transport guarantees:

- Bearer tokens are never logged and redirects are disabled.
- User-controlled route values are encoded as one URL path segment; construct
  query parameters through `url::Url`, never string concatenation.
- OData literals go through `odata_literal`; keep the length,
  control-character and quote-doubling tests.
- Reads have a timeout and an 8 MiB response bound.
- Every read is a GET, sent by `get_bytes` or, for audit record
  pages, `get_bytes_shown`, the same loop with a shorter log line. The other
  requests are the audit query POST and the directory changes, each sent
  once by a method of its own. Network
  failures, 429 and 5xx responses use bounded retries; 429 honours numeric
  `Retry-After`. Only GETs are retried.
- A 401 on a GET makes the client replace its access token once, through the
  `TokenRefresher` the everyday clients carry, and send the read again. One
  replacement per client, shared by concurrent reads, so a session Graph
  keeps refusing cannot loop. A 401 whose code names a missing permission is
  a permission refusal and is not replaced. The audit clients carry no
  refresher, and `create_audit_query` reads the token as it is and never
  repeats its POST.
- A loop that sends requests for each of many items counts them with
  `GraphClient::item_progress` and reads through `without_progress()`, because
  paged reads write to the same line. Call `hide` before writing anything else
  to standard error inside the loop. Progress goes to a terminal only.
- Pagination accepts next links only from the configured Graph scheme/host,
  detects repeated links, and has a page ceiling.
- The Copilot usage report routes and the group activity report are read
  from Graph's beta endpoint, on the same host, because v1.0 serves them only as CSV. Every other route uses
  v1.0. Usage-report refusals arrive as 403 with codes such as
  `S2SUnauthorized`, so the reports layer classifies them by status.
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
not a skipped row. Of several matches, `choose_named` first sets aside an
administrator account named after another match ("Alex Smith Admin" beside
"Alex Smith") unless its surname is Admin, then chooses the one match left or
a single exact display name (not surname) among those left. It chooses only when
the search read every match, up to `NAME_CHOICE_LIMIT`; anything else fails
with `AmbiguousUser` and picks none. The warning or notice names
the matches set aside, and `lookup` counts them as `setAside`. None is
`UserNotFound`. Addresses and object ids never trigger the name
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

The `group` commands take an address or object id, never a name, because
group names are not unique; a name is refused before sign-in and pointed at
`group search`. An address is matched against `mail` and SMTP
`proxyAddresses` with default (not advanced) OData filters, `$top=2`, and two
matches fail with `AmbiguousGroup`. They share the user commands' account
fallback through `DirectoryCommand`. A person or group member without a name
is a permission error; contacts, devices and service principals without one
are listed with a `notice:`.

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
When no name is free the sign-in is refused, and so is one whose name is held
by an account file that cannot be read. Two limits: a stored account with no
`object_id` is another object only when both tenants are specific and differ,
and the credential store is shared by every `ENTRA_CONFIG_DIR`, so the check
sees only the accounts of the directory in use. The audit sign-in keeps the plain address, mail else sign-in
name, and `AuditSignIn::is_account` matches it to the everyday account by
directory object when both record one, else by address or sign-in name, so an
account stored under its sign-in name can still add an audit sign-in.

Never change the permissions of a configuration directory that already
exists. Create missing ones with mode `0700` given at creation, refuse the
directory or its `accounts` directory before reading either when another user
owns it (`root` excepted) or its group or other users can write to it, and warn when they can list it.

On Linux the `keyring` crate's `linux-native` feature stores tokens in the
kernel key-retention service (keyutils), not Secret Service. Those entries are
in memory only and do not survive a reboot; the documentation says so, and a
change of backend must update it.

For `user` and `group` commands without `--account`, try the default
authenticated account first and fall back to other stored identities only on
typed authorization or role failures, and only to identities signed in to the
same directory: equal saved tenant IDs, or, when either was saved against a
generic tenant or its two saved tenants disagree, equal directory ids from
`GraphClient::directory_id`. An account elsewhere, one whose directory cannot
be confirmed and one whose sign-in cannot be opened are skipped with a
`notice:`; a credential-lock error stops the command instead.
`run_directory_with_fallback` in `cli.rs` is the one place this is decided.
The JSON envelope names an account other than the default that answered as
`account`. `user get --jsonl` is the exception and never falls back, and neither do
the listings `user deleted` and `user guests`.
`licences`, `reports`, `mfa`, `domains` and `policy` commands run under one
identity, the default or the explicit `--account`, and never fall back; a refusal under the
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

## The audit sign-in

`auth login --audit` is a second sign-in, through its own app registration,
for the audit commands. Its refresh token lives only in the data protection
keychain, item `entra:audit-token:<lowercase-email>` in access group
`2VLHJGU477.com.aberoham.entra`, with `biometryCurrentSet` and no password
fallback. Preserve these rules:

- An audit scope is any scope whose name after a resource prefix begins with
  `auditlogsquery`, in any case. Everyday `auth login` and `auth refresh`
  refuse one in `--scope` before any network call. An everyday token response
  carrying one is neither stored nor used, and neither is a stored everyday
  credential carrying one. Check the background-refresh response before its
  fallback to the current token, so the fallback cannot swallow the refusal.
- The audit client never comes from `--client-id`, `ENTRA_CLIENT_ID` or
  `clients`; everyday login refuses a saved audit client and audit login
  refuses any everyday client in `clients` or an account file. Clap reports
  an environment value like a typed one, and its conflicts fire on both, so
  `record_flag_sources` reads `ValueSource` to refuse only a typed flag.
- The audit tenant must equal the everyday sign-in's directory id, from
  `clients` or the account file. An everyday sign-in through a generic
  authority is refused, because the match cannot be checked.
- `config.json` `audit_clients[email]` holds the audit client and tenant.
  `clients`, `default_account`, the account files and `entra:token:<email>`
  do not change. `auth list` and `auth status` read `audit_clients` only and
  never the protected item.
- Every refusal of `auth login --audit` (account, registration, tenant,
  entitlements, Touch ID availability) comes before the sign-in starts. An
  everyday token response with an audit scope is refused before the profile
  request, so the token is never sent anywhere. The
  audit account is a stored address matched exactly, with no network call.
- The stored record holds no access token. A login deletes and adds; a
  rotation updates in place and never creates an item, and a failed update
  warns and continues. Store, read, redeem, update and delete run under the
  per-account lock, and login and logout hold it across their `config.json`
  update. `store_audit_sign_in` and `remove_audit_credential` expect the
  caller to hold it; the lock is a file lock, so taking it twice in one
  process would block.
- `auth logout` removes both credentials, the audit one first;
  `auth logout --audit` only the audit one. A build without the release
  entitlements warns and signs out the everyday account, but refuses
  `--audit` before changing anything.
- The audit sign-in warns when its granted scopes lack
  `AuditLogsQuery.Read.All` or are not reported: every narrower audit
  permission returns empty results without an error.
- Tests use `MemoryProtectedStore`. They never touch the real keychain or
  create a real lock file.

## The directory writes

The commands that change the directory are `group create`, `update`,
`add-member`, `add-owner`, `remove-member`, `remove-owner`, `delete` and
`restore`; the `user` commands in `src/user_write.rs`; `role assign` and
`remove`; `mfa remove-method`; and the `app` commands in
`src/app_write.rs`. Each sends one request through a method
of `GraphClient` that calls `change`, the only caller of `send_once`.
Preserve these rules:

- Each kind of change has its own permission and its own sign-in flag on
  `auth login` and `auth refresh`: `--groups-write` (`Group.ReadWrite.All`),
  `--users-write` (`SCOPES_USERS_WRITE` in `auth.rs`), `--roles-write`
  (`RoleManagement.ReadWrite.Directory`), `--sign-in-methods-write`
  (`UserAuthenticationMethod.ReadWrite.All`), `--apps-write`
  (`Application.ReadWrite.All`) and `--apps-consent` (`SCOPES_APPS_CONSENT`
  in `auth.rs`, kept apart because it can grant any application any
  permission). No other flag requests one of
  them, `--scope` refuses any permission that is not a known read of the
  kinds of object these commands change when the flag is absent, and always
  refuses `Directory` writes and `.default` (`refuse_write_scopes`),
  `auth login --audit` refuses all of the flags, and
  `contrib/create-entra-app.sh` grants none unless `SCOPES` names it.
- Check order: arguments, then `--no-write`, then `--no-input` (refused
  unless `--yes` or `--dry-run`), then the account, then the network.
- They run under one identity, the default or `--account`, and never
  through `run_directory_with_fallback`: a write must not happen under an
  account nobody chose. `chosen_account_for_change`, called by `pass_gate`,
  therefore refuses a configured default that is not stored, several
  accounts with no default, and an `--account` that is not the exact name
  of a stored account: an alias is resolved by asking each stored sign-in
  who it is, and one that cannot answer would leave the match unproven.
  It returns the account, and `change_client` builds the client from that
  account and nothing else, so no later look at the stored accounts can
  pick another. That client has no token refresher, so the reads and the
  one request use the token the command started with, and
  `signed_in_as_saved` refuses a token of another directory object than
  the account file records, because every `ENTRA_CONFIG_DIR` shares the
  credential store.
- A check that cannot be made refuses. `GraphClient::signed_in_id` is an
  error when `/me` has no object id; a read by object id (`person`,
  `get_group`, `get_deleted_group`, `get_directory_object`, a deleted
  person, and an application or enterprise application live or deleted;
  `only_this_app` does the same for a lookup by application id and picks
  none of two) refuses an answer whose id is not the one asked for, because the
  confirmation shows that answer and the request goes to the id; `confirm`
  refuses an empty confirmation word, which Enter or the end of input
  would match; `refusal` refuses a group whose kind Graph did not return,
  a `Guard` that is not of this group or lacks a property (`present` in
  `model.rs` tells an absent property from null, which is what Graph
  returns for a cloud object), and reads `DynamicMembership` in
  `groupTypes` as a rule; `cloud_only` refuses a person whose
  `onPremisesSyncEnabled` is absent; `role assign` and `remove` act only
  on a row that names the principal and the role, whatever the filter
  returned, and stop at a row without its scope.
- A group is named by address or object id, and a person, member, owner or
  principal by sign-in name, address or object id. An application is named
  by its application (client) id or an object id. A name is refused before
  sign-in.
- What is changed is read first, and a refusal is `NotWritable` before
  anything is sent. For a group, `refusal` in `group_write.rs` refuses one
  synchronised from on-premises, a distribution list or mail-enabled
  security group, a role-assignable group, and, for `add-member` and
  `remove-member`, a group with a membership rule. For a person,
  `cloud_only` refuses an account synchronised from on-premises wherever
  the property is mastered there (`user update` lets a synchronised person
  have `--usage-location` set, on its own), and `not_self` refuses the signed-in
  account for `disable`, `delete`, `reset-password` and `mfa remove-method`;
  `role remove` refuses it too. `mfa remove-method` refuses the password and
  any kind of method it does not know. `app delete` and `app disable`
  refuse the application the command is signed in through, which
  `GraphClient::is_own_application` knows from `with_client_id` and, when
  the access token is a readable JWT, from the application the token names
  (`token_application`): the credential store is shared, so the token may
  have come through another registration than this configuration names.
  `app revoke` refuses to take its last scope. A command that changes a
  registration refuses an enterprise application whose registration
  belongs to another organisation.
- `group restore` reads the group from the deleted items, by object id
  only, and refuses a deleted object that is not a group. Graph returns a
  deleted security group with `securityEnabled` false, so `group deleted`
  and `restore` show no kind. Graph returns a deleted person's sign-in name
  with the object id, without hyphens, in front; `without_deleted_prefix`
  removes it.
- A `POST` with no body carries `Content-Length: 0`; Graph answered one
  without it with 411.
- One `match` in `run_group_write` turns the command and what it names into
  a `Step`, and the plan, the request and the report all come from that
  `Step`. A command whose parts do not fit sends nothing; no arm falls
  through to a delete.
- Without `--yes` the command shows what it will do and asks a person:
  the group's object id for `group delete`, the person's sign-in name for
  `user delete`, the role's name for `role assign`, the application
  (client) id for `app delete`, `app grant` and `app grant-role`, and `yes`
  for everything else. `--dry-run` makes every read and check and sends nothing.
- A command sends nothing when the directory already is as asked, where one
  read can tell (`disable`, `enable`, `add-licence`, `remove-licence`,
  `role assign`, `role remove`, `group update` and every `app` change but `create`, `add-secret`,
  `delete` and `restore`), and reports `unchanged`.
- `held` in `user_write.rs` reads `licenseAssignmentStates`, where a null
  `assignedByGroup` means a direct assignment. An answer that lacks the list,
  or a row of the licence that lacks that property, refuses: it is not "not
  held". `assignedLicenses`, read with it, says whether the person has the
  licence at all. A tenant showed the two disagreeing both ways, so a licence
  held with no working row is never `unchanged`: a removal refuses, also
  beside a failed direct row, and an addition warns. A working row for a
  licence not listed refuses both. A licence held only through a group is never removed from
  the person.
- The request is sent once through its own HTTP client with no idle
  connections, and never goes through the retrying GET loop or the 401
  token replacement. Outcomes: a failed connection sent nothing; a 4xx, 429
  included, changed nothing and is reported without resending; no answer, a
  timeout or a 5xx is unknown.
- An unknown outcome is settled by one read where a read does not lag: an
  object read by id after a delete, a restore, an enable or disable or a
  `group update`, a new group looked up by the mail nickname
  the run generated, and an application read by id after `app delete`,
  `restore`, `enable`, `disable` or `require-assignment`. The read settles
  it only when it returns the object
  asked for, by id, with the property in question present in the answer.
  A new group is settled only as the one group whose own `mailNickname`
  is the one the run generated, never under one the operator chose. A new
  person is never settled: nothing in the account says who created it, so
  a lost `user create` is `WriteOutcomeUnknown`, which names the account
  that now has exactly that sign-in name, and no password is shown. A 2xx
  answer that lacks what the command must report (the new object's id,
  the invitation link, `value: true` from `revokeSignInSessions`) is
  unknown too, and `{"value": false}` there is an error. After
  an unknown add or removal of a member or owner
  nothing is read, because the member lists are advanced queries that lag.
  What is left is `WriteOutcomeUnknown`, whose advice says whether a second
  run is safe; a second `group create` is not.
- `WriteOutcomeUnknown` holds object ids only. Names appear in the
  confirmation, the report and `NotWritable`, which marks them for
  `--wrap-untrusted`.
- A temporary password comes from `temporary_password` (the operating
  system's randomness), is written to standard output once, as
  `temporaryPassword` in JSON, and never to `--verbose`, an error or a file.
  `without_password` replaces Graph's text in a refusal that repeats it.
  A client secret is Graph's own `secretText` and is handled the same way;
  an answer without it is an unknown outcome. `app add-certificate` takes
  PEM only and refuses, while checking arguments, a file that holds a
  private key.
- Graph replaces the whole list on a `PATCH` of `keyCredentials`,
  `requiredResourceAccess` or a platform's `redirectUris`, so those
  commands read the list and send it back changed. Certificates are read
  with `$select=keyCredentials` alone, the read that returns their keys.
  A held certificate that comes back without its key stops the command
  (`with_keys`). A list Graph left out of its answer is not an empty list:
  `Registration::was_read`, `certificates` and `GrantRecord::scopes` refuse
  (`not_read`) instead of sending back a list nobody read, and so does a
  missing `accountEnabled` or `appRoleAssignmentRequired`. A grant or a
  role assignment is changed only when its row names this application
  (`clientId`, `principalId` or `resourceId`), and `grant_of` picks none
  of two. `find_permission` takes an id first and never one of two names
  that differ in case. Because the confirmation can wait, `run_app_change`
  plans again after an interactive confirmation and sends only when the
  `Request`, the plan shown and its note equal the ones confirmed, since
  deleting a grant is the same request whatever scopes it holds by then;
  the window left is the one between
  that second read and the request. `--yes` has no such wait and plans
  once.
- `app assign` and `unassign` take a person or a group and refuse an
  application: an application assigned to an API's role holds an
  application permission, which only `grant-role` gives, with its own
  confirmation. A role is found by id, then value, then a display name
  only one role has (`find_role`).
- The redirect addresses an application holds and the names of an API's
  permissions are text someone else chose, possibly another organisation.
  A report adds them with `ChangeReport::texts`, which `--wrap-untrusted`
  marks one by one, and `app get` marks them too.
- A confirmation and a `--dry-run` name what changes, not only how much:
  each redirect address, the role, whose consent, the certificate's
  SHA-256 fingerprint, and only the permissions that differ. What was
  asked for and is not there is reported (`notFound`, `notHeld`,
  `notDeclared`).
- Restoring a deleted registration leaves its enterprise application
  deleted, as a live tenant showed. `app restore` takes either object id
  and names the other, and `app deleted` lists both.
- An id of Graph's own making that is not a UUID, such as a role assignment
  or a sign-in method, goes through `opaque_id` before it reaches a route.
- The tool does not change Conditional Access, Security Defaults, consent
  settings or devices, and does not add sign-in methods.

## The audit query write

`src/audit.rs` holds the `audit query` commands. `audit query create` sends
`POST /security/auditLog/queries` through
`GraphClient::create_audit_query`, the only request that is not a GET
besides the directory changes.
Preserve these rules:

- The audit commands read the audit sign-in through `audit_access_token`,
  once per command, for the default account or `--account` matched exactly,
  with no network call and no fallback. Without `--account` they refuse a
  configured default that is not stored, and several accounts with no
  default, rather than pick one. Follow-up commands they print keep
  `--account`. They never load the
  everyday token.
- Check order for `create`: arguments, then `--no-write`, then `--no-input`
  (every audit command asks for Touch ID), then the account, then the
  keychain, then the network.
- A Clap parse error for `audit query create` is replaced by one that does
  not repeat the arguments, because Clap quotes the token it could not place.
- The body is built from checked arguments in `QueryRequest::build` and
  serialised once. The POST is sent once, through its own HTTP client with
  no idle connections, and never through the retrying GET loop. Outcomes:
  a failed connection sent nothing; a 4xx, 429 included, created nothing
  and is reported without resending; no answer, a timeout, a 5xx or an
  unreadable 2xx is unknown.
- After an unknown outcome the tool lists the queries once and looks for
  the exact `displayName` it generated, which ends in a random suffix. It
  never sends the POST again. A failed or fruitless search is
  `AuditQueryOutcomeUnknown`, naming the query.
- Filter values (users, IP addresses, object ids, operations, keywords) are
  directory data. No error, `--verbose` line or reconciliation message
  repeats one; `--verbose` logs each filter's name and count only. Graph's
  own error text is passed on as Graph sent it.
- `get --wait` never renews the access token, because a renewal would ask
  for Touch ID with nobody watching. Any error while waiting says how to
  resume. `status` stays a string; an unknown value fails the wait.
- `--preset ediscovery` adds the `Discovery` and `AeD` record types, which
  question 0 of issue #31 found to hold eDiscovery activity.
  `src/audit_record_types.rs` is generated from Graph's v1.0 metadata, and
  filters are sent in its spelling. Graph returns records in that spelling
  and accepted both spellings of these two types in a filter: the documented
  camelCase (`discovery`, `aeD`) in the question 0 probe, and the metadata
  spelling in the v0.7.0-rc.3 live check, which returned the same number of
  records.
- `tests/write_paths.rs` fails if any file under `src/` other than
  `graph.rs` and `auth.rs` holds an HTTP client, or if the calls in those two
  that send a body or a method other than GET differ from its reviewed list:
  the four verbs of `send_once`, the audit query POST and the
  identity-platform POSTs. It also fails if `send_once` gains a loop or a
  method beyond DELETE, POST, PATCH and PUT, if anything but `change` calls
  it, or if the methods that call `change` differ from `REVIEWED_CHANGES`,
  which gives each one's verb and the first word of its route. Change it
  only together with a reviewed write design.
- The tool never deletes or cancels a query; Graph offers no delete.

## Reading audit records

`src/audit_records.rs` holds `audit records`. Preserve these rules:

- Check order: the query id and the `--jsonl` conflicts with `--json`,
  `--plain`, `--select` and `--results-only` come before `--no-input`, the
  account, the keychain and the network. Those output flags are global, so
  `check_flags` checks them by hand; Clap refuses `--jsonl` with
  `--count-by`. `--no-write` does not refuse `records`.
- The query is read first. Any status but `succeeded` is an error and no
  record is read; `notStarted` and `running` are `AuditQueryNotFinished`,
  which names `query get --wait`.
- Records are read through `AuditRecordPages` in `graph.rs`, one page at a
  time, through `get_bytes_shown`, with the usual next-link, repeated-link and
  ceiling checks. Graph documents no page size, so no `$top` is sent. A
  live read got full pages of 1,000 records and a shorter last page, each
  2.3 to 2.9 MB, well inside the 8 MiB response bound. The ceiling of 20,000
  pages still covers 1,000,000 records at 50 a page.
  `--verbose` logs each page's record count and byte size.
- `--jsonl` writes each record as one whole line and flushes after each
  page, so stdout ends after a complete line when a later page fails. The
  table, `--plain`, `--json` and `--count-by` print nothing until the last
  page is in, and nothing but the error if a page fails.
- The buffered modes stop with `AuditRecordsTooLarge` past
  `MAX_BUFFERED_RECORDS` records, and `--json` also past `MAX_BUFFERED_MIB`
  of response bytes. The table and `--plain` keep only their five fields.
- A passed record limit is reported in every mode: `WARNING:` before a
  table, `notice:` on stderr for `--plain`, `--jsonl` and
  `--results-only`, and `recordCountLimitExceeded` in the JSON envelope.
- The access token is not renewed during a read. A failed page's error says
  how many records were read or written and to run the same command again.
- Records are directory data. Errors never quote a record or a page: a
  failed page keeps its status and Graph code, through
  `withhold_response_text`, but not Graph's message or the body, and
  `--verbose` logs a page's path without its query string.
  `--wrap-untrusted` wraps every non-empty string under `auditData`,
  `objectId` and `userPrincipalName`, and with `--jsonl` uses one marker per run and
  writes its notice to stderr.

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
  tests, and `assert_cmd` for process-level CLI contracts. Use `proptest` for
  functions that must hold for any directory text, such as `sanitize` and
  `odata_literal`. Never require live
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
`cargo deny check advisories bans sources`; `.github/workflows/audit.yml`
runs it weekly and whenever the dependencies change, against `deny.toml`,
where any accepted advisory must be listed with its reason; none is today. CI also reports line
coverage from `cargo llvm-cov`, publishes it to Codecov, and does not gate on
it. Mock tests need loopback access because
`wiremock` binds a local port. A passing suite is not evidence that the tenant
granted the advertised scopes; report live Graph validation separately and use
only a test account you are authorised to use.

Before finishing, inspect `git diff --check` and the complete diff, preserve
unrelated worktree changes, and ensure no credentials, tenant identifiers or
real directory data entered tests, docs, logs, or commits.
