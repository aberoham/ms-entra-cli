# Changelog

## Unreleased

- With `--wrap-untrusted`, mark the text a JSON error takes from the directory or from Graph: the people or groups an ambiguous key matched, the near match of an inexact name, and Graph's own message. An `untrustedNotice` beside `error` explains the markers. `error.code` and `error.status` are unchanged, and the instructions `entra` adds stay outside the markers. Someone who could choose a display name could until now put unmarked text into the error of a command that had asked for markers.
- With `--wrap-untrusted`, mark the person named in the `notice:` on standard error that a name was matched, for `--json` and `user get --jsonl`.
- Say in the help and documentation that `--wrap-untrusted` leaves addresses, sign-in names, aliases and object IDs unmarked outside audit output.

## v0.9.3 - 2026-12-28

- Warn on standard error when both JSON and plain output are requested, as when `ENTRA_JSON=true` is set and `--plain` is typed. JSON still wins, as before.
- **Breaking:** make `--plain` mean one thing. It is always tab-separated with no header row: one row per item for a list, and one `field<TAB>value` line per field, named as in `--json`, for a single record. This changes `user get` (was `Label: value` lines), `user get --all` and `--group` (were JSON), `group get` (was labelled lines and an `Addresses:` section), and `auth login`, `auth refresh`, `auth logout`, `auth status` and `version` (were sentences). Where the table prints a sentence, such as for a person with no manager or no sign-in activity, `--plain` now prints nothing. Lists are unchanged.
- Let `user list --all`, `--group`, `--sign-in-activity` and `--manager` write `--plain` as well as `--json`: one row per person and one column per attribute, with the object `id` first, selectable by attribute name with `--select`.
- **Breaking:** remove `--color` and `ENTRA_COLOR`, which were accepted and did nothing. A command line that passes `--color` now fails to parse. `--no-write` stays: it refuses `audit query create`.
- Put `id` first and keep one fixed attribute order in deep `user list` and `user get --group` requests, whatever order the groups are typed in and however often one is named.
- Retry a refused `user` or `group` command only under stored accounts that are signed in to the same directory as the default account. An account in another directory used to be tried too, and could answer about a different directory's people; it is now skipped with a `notice:` on standard error, as is one whose directory cannot be confirmed or whose stored sign-in cannot be opened. Pass `--account` to use one deliberately. When an account other than the default answers, the JSON envelope names it as `"account"`.
- When Microsoft Graph answers 401 for a token whose recorded expiry has not passed, redeem the refresh token once and repeat the read, instead of failing until `auth refresh` is run. `auth status` still reports on the stored token as it is, the audit commands never renew a token during a command, and the request that creates an audit query is still sent once. A 401 that names a missing permission stays a permission refusal.
- Report a busy or unavailable credential store as itself when `--account` is given as an alias, instead of saying that no account matches.
- Store a sign-in under its sign-in name when its primary email address already names a stored account for a different directory object. Signing in as a guest in a second tenant used to replace the home account's token and saved registration, because both carry the same mail address. A sign-in with no free name is refused, and so is one whose name is held by an account file that cannot be read. Account files and `auth list --json` now record `object_id`. An account signed in before this has none until it signs in again, and until then it is told apart only when both sign-ins went through specific, different tenant IDs. `auth login --audit` matches the person who signed in to the everyday account by directory object, or by address or sign-in name when either has no recorded object, so it works for an account stored under its sign-in name.
- On macOS and Linux, stop changing the permissions of a configuration directory that already exists, such as one named by `ENTRA_CONFIG_DIR`; only a directory `entra` creates is made private. A directory, or an `accounts` directory in it, that its group or other users can write to is now refused, and a command that saves metadata warns about one they can list.
- Make `auth login --browser` listen on both loopback addresses, `127.0.0.1` and `::1`, so the callback arrives whichever one the browser resolves `localhost` to; a machine with no IPv6 loopback listens on `127.0.0.1` alone. A connection that sends nothing, asks for another path or carries the wrong `state` is now answered and ignored, where it used to end the sign-in or hold it up, and each request is read up to the end of its headers before it is answered.
- Remove the stored token when a first sign-in fails to save its account file, so no credential is left without an account that `auth logout` can find. A token that was already stored under that name is not removed.
- Accept a `/me` profile whose `mail` is `null` at sign-in, and name the account by its sign-in name; it used to fail to decode.
- Replace the `chrono` time library, which RustSec lists as unmaintained, with `jiff`. Stored tokens keep working: an expiry written by an earlier release is still read. New timestamps in the token and account files end in `Z` where they used to end in `+00:00`; both are RFC 3339. The times an audit query sends are written as before.
- Update `serde_json`, `rustls-webpki`, `webpki-roots`, `tokio` and `url` to releases that fix published RustSec advisories, among them a stack overflow when parsing deeply nested JSON and two certificate-verification faults. A weekly `cargo deny` audit now checks the dependencies, and CI reports test coverage and publishes it to Codecov.
- The macOS release archives are built and signed on the maintainer's own Apple silicon runner, in a clean virtual machine per job, because GitHub's macOS runners were often unavailable. The Intel build is tested through Rosetta, no longer on an Intel Mac. The jobs fall back to GitHub's Intel image, where the Apple silicon archive is cross-compiled. The signed Apple silicon archive is still run on Apple silicon, but the release does not wait for that.

## v0.9.1 - 2026-12-20

- A name that matches several people now resolves when the choice is clear: an administrator account named after another match, such as "Alex Smith Admin" beside "Alex Smith", is set aside unless its surname is Admin, and then the one person left, or a single exact display name among those left, is chosen; a surname alone never chooses. A choice is made only when no more than 25 people matched, so every match was read. This applies wherever a name is resolved to one person: `user get` (including `--jsonl`), `manager`, `reports`, `chain`, `groups` and `mfa registration`. `user search` still lists every match. Other cases still fail with `AmbiguousUser`.
- The warning or notice for a chosen name names the other matches, which were set aside, and the JSON `lookup` record adds `setAside` with their count when there are any. JSON, plain and `--jsonl` output still refuse a match on the start of a name with `InexactNameMatch`, whose message now names the person the lookup would choose and the matches it would set aside.
- `mfa coverage` decides `registered` from the methods in `methodsRegistered` that can satisfy MFA, not from `isMfaRegistered`. A live tenant reported `isMfaRegistered` false for every member, including members with Authenticator, passkeys or Windows Hello, so all of them were classed as unregistered. A Temporary Access Pass does not count as an MFA method, and an empty list counts as unregistered. A user with no recognised MFA method but a method value `entra` does not recognise, or with no `methodsRegistered` list, is `coverage-unknown` (`guest-coverage-unknown` for guests), with the reason named.

## v0.9.0 - 2026-12-19

- Add `entra mfa registration`, which reads Microsoft's authentication methods registration report: per user, whether they registered a multifactor authentication (MFA) method in Entra ID, whether policy lets them use it, their methods and the system-preferred method. `--not-registered`, `--user-type member|guest` and `--admins` filter the tenant listing; a person's address, object id or name shows one row. It needs `AuditLog.Read.All` from `--directory`, a role such as Reports Reader and a Microsoft Entra ID P1 or P2 licence.
- Add `entra domains list` and `entra domains federation`. `federation` shows each federated domain's issuer, protocol, sign-in host, prompt-login behaviour and `federatedIdpMfaBehavior`, which decides whether Entra ID accepts MFA done by the identity provider.
- Add `entra policy conditional-access`, which summarises each Conditional Access policy's state, users, applications, client app types and grant controls, with `--state` and `--requires-mfa` filters, and `entra policy security-defaults`.
- Add `entra mfa coverage`, which gives each enabled user a class saying whether, and why, a user who has registered no MFA method may be able to sign in without MFA, joining the registration report, domain federation, Security Defaults and Conditional Access policies, with group and directory role targets resolved through their members. `--gaps-only` keeps users who can, or may be able to. It describes policies and is not a Conditional Access evaluation; the counting rules are in the command reference.
- Add `--domains` (`Domain.Read.All` and `Domain-InternalFederation.Read.All`) and `--policies` (`Policy.Read.All`) to `auth login` and `auth refresh`; the setup script now includes all three. A refusal from these routes names the permission and a role that may read it, keeping Graph's code and status.
- `entra user get --jsonl` looks up several people, given as arguments or one per line with `--stdin`, and writes one JSON line per input holding the record or the error, with the input string. An input that matches nobody or several people gets an error line and the batch goes on; a refusal or network error stops it after the complete lines already written. The exit code is 1 if any input failed.
- Report a failed address search in `user get` and the other user commands as that failure. Before, a 404 from the search itself was reported as no person matching; now only a search that returns no match is `UserNotFound`.
- The `--json` help and `user get --help` say that the summary record is under `.results`, and that `--results-only` drops the envelope.

## v0.8.0 - 2026-11-30

- Add `entra group get`, `members`, `owners` and `search`, which read groups and distribution lists. `user get` and `user search` cannot find a group, because they read only `/users`. `get` shows a group's kind, where it is managed, its description and every address it answers at. `members` marks each member direct, nested or unknown, and `--type` filters by kind. `owners` lists the owners Graph returns. `search` matches name, mail and alias prefixes and shows each group's object id.
- Refuse a group name in `group get`, `members` and `owners` before sign-in and point at `group search`, because group names are not unique. An address that two groups share fails with `AmbiguousGroup`.
- Run the `group` commands with the existing `--groups` sign-in (`GroupMember.Read.All`) and the user commands' account fallback. Naming people among the members also needs `User.Read.All`.
- Add a line to the `user get` table error naming `entra group get` when an address matches no person. JSON and plain errors are unchanged. A `user search` that finds no one in table output points at `entra group search` on stderr.
- Keep the error code and status Graph sent in permission errors, such as `Authentication_MSGraphPermissionMissing` with 401, instead of always reporting `Authorization_RequestDenied` with 403. A refusal `entra` detects itself, such as groups returned without names, still reports `Authorization_RequestDenied` with 403.
- Bring the README, `SKILL.md` and docs up to date with the audit and group commands, and name `group` and `audit` in the `--account` help and the top-level command list.

## v0.7.0 - 2026-11-30

- Ship the macOS release inside a signed and notarized app bundle, `Entra.app`, with `bin/entra` as a relative link to the executable inside it. The bundle carries a provisioning profile and keychain entitlements, which the audit sign-in needs to keep its credential behind Touch ID. Linux and Windows archives are unchanged.
- Add `entra auth keychain-selftest` to pre-release builds only. It checks on a Mac that the signed bundle can use the Touch ID protected keychain, through the same store that holds the audit sign-in, and reports whether Touch ID is available.
- Add `entra auth login --audit`, a second sign-in through its own app registration for the audit commands. It requests exactly `offline_access`, `User.Read` and `AuditLogsQuery.Read.All`, needs the signed macOS release build and an everyday sign-in for the same address, and keeps its refresh token in the data protection keychain behind Touch ID, with no password fallback. It warns when the granted scopes lack `AuditLogsQuery.Read.All`, because every narrower audit permission returns empty results without an error.
- Save the audit registration as `audit_clients` in `config.json`. `entra auth list` gains an `AUDIT` column and an `audit` field, and `entra auth status` reports whether an audit sign-in is configured; neither reads the protected item.
- Remove the audit sign-in with `entra auth logout`, together with the everyday one, or alone with `entra auth logout --audit`. The JSON result gains `auditSignedOut`.
- Refuse audit scopes on the everyday sign-in: in `--scope` for `entra auth login` and `entra auth refresh`, in a token response, and in a stored credential. Refuse the same app registration for both sign-ins.
- Add an audit mode to `contrib/create-entra-app.sh` (`AUDIT=1`). It creates or checks the audit registration, requires assignment, grants per-user consent only for the people in `AUDIT_USERS`, changes nothing without `APPLY=1`, and reads back what it set.
- Add `entra audit query create`, `list` and `get`, which create and read Microsoft 365 unified audit log queries with the audit sign-in, asking for Touch ID once per command. `create` is the first command that creates anything in the tenant: it sends one `POST /security/auditLog/queries`, never repeats it, and after a lost answer looks for the query by the random name it gave it. `--no-write` refuses it before sign-in. `--preset ediscovery` adds the `Discovery` and `AeD` record types. `get --wait` polls until the query finishes, with exit 1 on failure, cancellation, an unknown status or `--wait-timeout`.
- Add `entra audit records`, which reads the records of a succeeded audit query a page at a time. The table shows time, user, operation, record type and client IP address, taking the address from `auditData.ClientIP` when Graph leaves `clientIp` empty. `--jsonl` writes one record per line as pages arrive, with no size limit; `--count-by operation|user|record-type` prints counts only; the table, `--plain` and `--json` stop with `AuditRecordsTooLarge` past 100,000 records or, for `--json`, 256 MiB. A query that has not succeeded fails with `AuditQueryNotFinished` or its final status, and a query that passed its record limit is reported in every mode.
- Print `--account` in the audit sign-in command that `contrib/create-entra-app.sh` shows, and explain in the `AuditScopeInEverydayToken` error that a credential issued while audit consent existed keeps the scope after the consent is removed.

## v0.6.0 - 2026-11-14

- Name the next enabled manager on every row of `entra user disabled-manager` and `entra user list --disabled-manager`. It is the first enabled account above the disabled manager in the reporting line, offered as a suggestion for whom those people could report to instead. Table and `--plain` output add `NEXT ENABLED MANAGER` and `NEXT ENABLED SIGN-IN NAME` columns after the existing columns, and `--json` adds a `nextEnabledManager` object. `nextEnabledManager` is `null` when the reporting line ends with no manager, loops, reaches a manager whose `accountEnabled` state Microsoft Graph omits, leads back to the person on that row, or walks ten levels without finding an enabled account. Resolving suggestions makes extra manager reads after the directory listing, and the command exits with an error without printing rows if any of those reads fails or if Microsoft Graph returns a manager without an `id`.
- Filter `entra user disabled-manager` and `entra user list --disabled-manager` on the server to `accountEnabled eq true` unless `--include-disabled` is passed. Microsoft Graph returns at most 100 records per page when expanding `manager`, so skipping disabled accounts avoids fetching those pages. The default check no longer reads accounts for which Microsoft Graph holds no `accountEnabled` value.
- Show a running record count on standard error while a Microsoft Graph read spans more than one page, and clear the line when the read finishes. The counter runs only when standard error is a terminal and `--verbose` is not set.

## v0.5.0 - 2026-11-11

- Add `entra user disabled-manager`, and the same check as `entra user list --disabled-manager`, listing everyone whose manager's account is disabled, grouped by manager. People whose own account is disabled are left out unless `--include-disabled` is given. It needs `User.Read.All`, as `user list` does.
- Rewrite the help for every command and subcommand, with usage examples throughout. `user manager`, `user reports` and `user chain` now say which way each one looks: one level up, one level down, or the whole line upwards. Global options move under their own `Global Options` heading, and the rarely used ones appear only in `--help`, not `-h`.
- Report arguments that fail to parse as a JSON error on standard output when `--json` is given or `ENTRA_JSON=true`, as other argument errors already were.
- Refuse an empty `--group` name before signing in, instead of reading no attributes.
- Refuse a `--select` column name that the table or `--plain` output does not have, before signing in, listing the columns it does have. It used to print empty rows and succeed.
- When a lookup searches for an address, refuse one that two directory objects share, such as a guest whose mail matches a member's alias, with the error code `AmbiguousUser`, instead of using whichever Graph listed first. A sign-in name that Graph finds directly is still used as it is.
- Report a browser sign-in that Entra refused, such as a cancelled consent, in Entra's words instead of as a state mismatch.
- Move the default account to another stored account when it signs out, and make the next sign-in the default when the default names no stored account.
- Trim spaces around a person key, so a pasted object id or address is no longer searched for as a name.
- Retry a Graph response whose body is cut off part way, as a failed connection already was.
- Make `--wrap-untrusted` also mark `employeeType` and `employeeId`, which are free text set in the directory.

## v0.4.1 - 2026-11-07

- Make `auth login`, `auth logout`, `auth status` and `version` honour `--json`. `auth status` returns the signed-in profile with the account and the access token's expiry; `auth login` moves its `--directory` note to standard error in JSON mode.
- Serialise credential storage across `entra` processes on Windows with a per-user lock file, `%LOCALAPPDATA%\entra\credentials.lock`, so two processes refreshing one account at once can no longer interleave the pieces of its token, and a reader can no longer follow the header to pieces being deleted. An `entra` process started from an earlier version does not take the lock, so finish or close those before relying on it.

## v0.4.0 - 2026-11-07

- Add `entra reports copilot-usage`, listing each person's Microsoft 365 Copilot active days and prompts with their company; `--by-company` totals people, active people and prompts per company.
- Add `entra reports copilot-summary` (active users per Copilot app), `entra reports copilot-trend` (daily active users and prompts) and `entra reports settings` (whether usage reports conceal names). The three Copilot reports take `--period D7|D28|D90|D180`, defaulting to `D28`.
- Add `--reports` to `auth login` and `auth refresh`, requesting `Reports.Read.All` and `ReportSettings.Read.All`; the setup script now includes both. Because `auth refresh` now adds scopes, narrow a session's scopes by signing in again with `auth login`.
- Add `entra licences list`, showing each licence the tenant subscribes to with its SKU id and assigned and enabled counts.
- Add `entra licences holders --sku <name|sku-id>`, listing everyone who holds a licence; `--by-company` counts holders per company instead. A SKU id needs only `User.Read.All`. `licenses` is accepted as an alias.
- Add `--licences` to `auth login` and `auth refresh`, requesting `LicenseAssignment.Read.All`; the setup script now includes that permission.
- Make `auth refresh` with scope flags add those scopes to the ones already stored, instead of replacing them, so `auth refresh --licences` no longer drops `AuditLog.Read.All` or other permissions the session held.
- Accept a name as the key for `user get`, `manager`, `reports`, `chain` and `groups`. A key with no `@` that is not an object id is matched as a prefix of display name or surname, and exactly one person must match. Table output opens with a warning naming that person. `--json` and `--plain` accept only an exact display name or surname (error code `InexactNameMatch` otherwise) and add a `lookup` field to the JSON envelope. Several matches fail with the error code `AmbiguousUser` and a list of candidates.
- Remove invisible Unicode characters, such as zero-width spaces and bidirectional controls, from table, plain and detail output and from messages, so they can no longer hide characters or reorder what the terminal shows. Other non-ASCII text is kept. JSON output, including deep `--plain` records, keeps each value as Graph returned it.

## v0.3.0 - 2026-10-13

- Add `entra user groups`, listing every group a person belongs to with its kind, whether it is synchronised from on-premises Active Directory, and whether the membership is direct or nested; `--kind` keeps one kind.
- Add `--groups` to `auth login` and `auth refresh`, requesting `GroupMember.Read.All`; the setup script now includes that permission.

## v0.2.0 - 2026-09-29

- Add `entra user list`, a read-only export of every user in the directory, with optional full attributes, attribute groups, sign-in activity and each person's manager.
- Read the login app registration and tenant from `ENTRA_CLIENT_ID` and `ENTRA_TENANT_ID` when `--client-id` and `--tenant-id` are not given, and print which are in use.
- Reuse the app registration saved at an earlier login when neither flags nor environment variables supply one, so signing in again after a revoked token needs no IDs.
- Add `--lifecycle` to `auth login` and `auth refresh`, requesting `User-LifeCycleInfo.Read.All` so the employee leave date is populated; the setup script now includes that permission.
- Let `contrib/create-entra-app.sh` reuse the saved or environment tenant and client IDs, update a known registration in place, and skip the assignment requirement when the registration already enforces one.
- Refuse account addresses that are unsafe as file names instead of rewriting them, so two addresses can no longer share one account file.
- Publish a build provenance attestation for every release archive, verifiable with `gh attestation verify`.

## v0.1.1 - 2026-09-27

- Sign macOS release binaries with Developer ID, a stable identifier, hardened runtime, and a secure timestamp.
