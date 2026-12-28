# Troubleshooting

## Quick diagnostics

```bash
entra auth list      # who is signed in, and which account is default
entra auth status    # does the active token still work
entra whoami         # what the directory says you are
```

Run those three in order before anything else. Most reported faults here are
one of: wrong account active, missing scope, or an address that is not the one
the directory keys on.

## `Authorization_RequestDenied`

The token lacks the scope. It is **not** a statement about the person you
looked up, and no amount of correcting their address will fix it.

`entra` rewrites this error to name the missing permission, because the raw
Graph message reliably sends people hunting for a typo instead. If you see the
raw form, it came from something other than this tool.

Fix: make sure an administrator has consented to the permission named in the
error (`User.Read.All`, `AuditLog.Read.All`, `GroupMember.Read.All` or
`LicenseAssignment.Read.All`) for the
app registration, then refresh the current session or log in again:

```bash
entra auth refresh --directory
entra auth login --browser --directory \
  --client-id <application-client-id> \
  --tenant-id <tenant-id>
```

For `GroupMember.Read.All`, add `--groups` to either command. For
`LicenseAssignment.Read.All`, add `--licences`; if the token already holds it,
the signed-in account also needs a role such as Directory Readers or Global
Reader, or pass a stock-keeping unit (SKU) id to `licences holders --sku` instead of a name.
For the `reports` commands, add `--reports`; if the token already holds
`Reports.Read.All` (or `ReportSettings.Read.All` for `reports settings`), the
signed-in account also needs a role such as Reports
Reader or AI Administrator. Global Reader cannot read the per-person
`copilot-usage` report.
For `mfa registration`, the token needs `AuditLog.Read.All` from
`--directory`, the account a role such as Reports Reader, Security Reader or
Global Reader, and the tenant a Microsoft Entra ID P1 or P2 licence. For the
`domains` commands, add `--domains`, and for the `policy` commands,
`--policies`; each also needs a role such as Security Reader or Global Reader.
`mfa coverage` names every missing required permission (`MissingScopes`)
before it reads any report, domain or policy. Rows marked `coverage-unknown` say why in `NOTE`, usually a missing
`GroupMember.Read.All` (`--groups`) or `RoleManagement.Read.Directory`.

If login succeeds and the error persists, consent was never granted, except
for the licence, report, MFA registration, domain and policy reads, where a
missing role gives the same refusal. See
[auth.md](auth.md#check-that-consent-was-granted).

## Sign-in fails with an `AADSTS` code

Microsoft reports sign-in failures as `AADSTS` error codes. These are the
common ones for this tool:

| Code | Cause | Fix |
|---|---|---|
| `AADSTS65001` or `consent_required` | An administrator has not consented to a requested permission. | Grant admin consent on the app registration, then sign in or refresh again. See [auth.md](auth.md#create-the-app-registration). |
| `AADSTS50105` | The app requires assignment and the signed-in user is not assigned. | Add the user, or a group they belong to, under **Enterprise apps > \<app\> > Users and groups**, or run the setup script again with `ASSIGN_USERS`. |
| `AADSTS700016` | The client ID was not found in the directory you signed in to. | Check `--client-id`, and pass the `--tenant-id` of the directory where the app is registered. |
| `AADSTS50194` | A single-tenant app was used with the `common` endpoint. | Pass `--tenant-id <tenant-id>`. The tool uses `common` only when no tenant is given. |
| `AADSTS7000218` | Public client flows are turned off, so device code sign-in fails. | Set **Authentication > Allow public client flows** to **Yes**. |
| `AADSTS50011` | The redirect Uniform Resource Identifier (URI) does not match, so `--browser` sign-in fails. | Add the **Public client/native** redirect URI `http://localhost/callback`. |

## `"..." matches more than one directory user`

A key with no `@` that is not an object id is looked up as a name, and more
than one person's display name or surname starts with it. An administrator
twin such as "Alex Smith Admin" beside "Alex Smith" is set aside, and the one
person left, or a single exact display name among those left, is chosen, so this error
means several people remained, or more than 25 matched. The JSON error code
is `AmbiguousUser`. The message lists up to five of the matches. Run
`entra user search <key>`, adding `-n` for more than 25 results, then pass the
full address or object id of the person you mean.

## `"..." is not an exact display name or surname`

The JSON error code is `InexactNameMatch`. With `--json` or `--plain`, a name
key must equal someone's display name or surname, and this key only starts
the name of the person the message shows. Pass that person's full address or
object id if they are the one you meant. Table output accepts the same match
but opens with a warning.

## `no directory user matches "..."`

The address does not resolve. Three possibilities to check:

1. **You used the wrong one of the person's two addresses.** Sign-in name and
   email address differ frequently: one person signs in as
   `alex.smith@login.example.test` and receives mail at
   `alex.smith@example.test`. `entra` already retries a direct miss as a
   search over `mail`, `userPrincipalName` and `proxyAddresses`, so a genuine failure here usually
   means neither form is right. Try `entra user search <surname>`.
2. **The account no longer exists.** People who leave are removed from the
   directory, but can remain in other systems that were never updated. If you
   are comparing another system against the directory, treat this as a
   finding. Compare by address or object id, not by name: a leaver's
   name can match a current colleague whose name starts the same way.
3. **The address belongs to a group, not a person.** Distribution lists and
   other groups are not users, so the user commands never find them. For an
   address, `user get` in table output adds a line naming `entra group get`. Use `entra group get <address>`, or
   `entra group search <prefix>` when only part of the address is known.

The message means `entra` tried the value as a sign-in name/object id and also
searched primary mail and proxy addresses. For a key with no `@` that is not
an object id, it means no display name or surname starts with that text. Microsoft Graph's raw 404 adds “or
one of its queried reference-property objects are not present”; for `user get`
that wording is usually a distraction, because the direct `/users/{key}` route
simply does not accept an otherwise-valid mail alias. Deep `--all` and `--group`
lookups resolve address-shaped inputs to an immutable object id before reading
attributes, including when `signInActivity` is requested.

## `no group matches "..."`

No group holds the address as its primary mail or a Simple Mail Transfer
Protocol (SMTP) alias, or no group
has the object id. A group that exists only in Exchange, such as a dynamic
distribution group, has no Entra record, and an on-premises group outside the
synchronisation scope never reaches Entra. Check the address with
`entra group search <prefix>`.

## `Authentication_RequestFromUnsupportedUserRole`

The app and token can have `AuditLog.Read.All` while the signed-in person still
lacks the Entra role Microsoft requires for sign-in reporting. If that person
needs the data, assign **Reports Reader**, the least-privileged built-in role,
then refresh or sign in again. If they do not need it, omit
`--sign-in-activity`; ordinary directory reads do not require that role.

`entra` identifies this Graph code directly. A focused activity request returns
the role guidance, while `--all --sign-in-activity` warns and retries the full
record without the unavailable field.

## "X has no manager recorded in the directory"

Not an error. The person exists and their manager field is empty.

This is a real and reasonably common state. Any process that routes work to a
person's manager, such as an approval flow, has nowhere to go for that person.
The tool reports it rather than failing, so it can be counted: the table says
so in a sentence, `--json` returns an empty list and `--plain` prints nothing.

## `no authenticated accounts are available`

No stored credential is available. Sign in, then inspect the canonical account
names:

```bash
entra auth login --directory --client-id <application-client-id> --tenant-id <tenant-id>
entra auth list
```

## `no authenticated account matches "..."`

`--account` accepts a stored identity's primary email, sign-in name (user
principal name, UPN) or
proxy address, but does not guess based on display name. The error lists the
canonical stored accounts. Check the intended identity with `entra auth list`;
an address on somebody's normal employee account does not select a separate
admin account unless it is genuinely recorded as an alias of that admin
identity.

When `--account` is omitted, `user` and `group` commands try the default credential and then
other stored credentials only for typed authorization failures, and only
credentials signed in to the same directory. An account in another directory
is skipped with a `notice:` on standard error; name it with `--account` to use
it. Supplying `--account` intentionally disables that fallback, and `user get --jsonl`
never uses it.

## Login succeeded as the wrong person

`--browser` login forces Microsoft's account picker, so the wrong account was
selected in it.

```bash
entra auth list          # confirm who actually landed
entra auth logout <email>
```

Sign in again and select the intended account. The device-code flow also shows
an account picker.

## "could not be found in the keyring"

This reads like "not logged in" and usually means "wrong address".

Tokens are keyed by the account name `entra auth list` prints. That is
normally the **primary email address**, not the sign-in name; it is the
sign-in name only when the account has no mail address or the address already
named a different stored account.

On Linux, the same error usually means the token has gone from the kernel
keyring. `entra` stores Linux tokens in the kernel's key-retention service
(keyutils), which holds them in memory only. A reboot removes them, and the
kernel expires a user's persistent keyring after a period without use; the
default is a few days. Sign in again. There is no file fallback, and
`ENTRA_CONFIG_DIR` changes only where non-secret metadata is stored. The kernel
keyring needs no desktop session, so this works the same on a headless
machine.

## Token refresh fails

Normal commands refresh an access token shortly before expiry. A transient
failure during that early window does not discard a token that is still valid;
the command uses it until hard expiry. Once the access token has expired, a
failed or revoked refresh token requires a new login.

If Graph answers 401 for a token that still looks valid, the command redeems
the refresh token once and repeats the read. An error that says Graph
refused the access token "again after a refresh" means the session itself is
no longer accepted: run `entra auth login`. One that says it "could not be
refreshed" carries the reason after it. A network failure or a busy
credential store passes, so retry; a refusal from Microsoft Entra, such as a
revoked or expired refresh token, needs `entra auth login`. `auth status`
does not refresh after a 401 in its own check, so it shows the stored token as
it is, and the
audit commands never do either.

To pick up a newly consented permission deliberately, use `auth refresh`:

```bash
entra auth refresh --directory
```

If Microsoft returns `AADSTS65001` or `consent_required`, an administrator has
not granted every requested scope. Grant the permission to this app
registration, then repeat the refresh.

## Windows Credential Manager says the token is too large

`entra` splits a token bundle across 2560-byte raw credential entries on
Windows. The main `entra:token:<account>` entry holds a small header, and
numbered entries such as `entra:token:<account>:0` or
`entra:token:<account>:s1:0` hold the data. An update writes a complete new
set before switching the header, so an interrupted update keeps the previous
sign-in. `auth logout` removes every entry. If a size-limit error still appears, report it as a bug with the
output of `entra --verbose auth status`, after removing any tokens from it.

## `another entra process kept the credential lock ... busy`

The JSON error code is `CredentialLockBusy`. On Windows, `entra` takes a lock
on `%LOCALAPPDATA%\entra\credentials.lock` while it reads, writes or deletes
stored credentials, so two processes cannot interleave the pieces of one
token. The lock is held only for those storage operations, never during a
network request, and the operating system releases it when a process exits.
This error means other `entra` processes kept it busy for more than ten
seconds of retries, either one slow operation or several in a row. A related
code, `CredentialLockFailed`, means the lock file itself could not be found,
opened or locked; the message names the file and the operating-system error. Let them finish, or end a stuck one in Task Manager, then run the
command again.

## `user get` shows only a few fields

Your session lacks `User.Read.All`: you signed in with none of `--directory`,
`--lifecycle`, `--groups`, `--licences` or `--reports`. `User.ReadBasic.All`
returns only display name, given name, surname, mail, sign-in name and object
ID for other people. Job title, office, phone numbers, `department`, `employeeId`,
`accountEnabled`, `createdDateTime` and `proxyAddresses` all need
`User.Read.All`.

## `query is too long` or `query contains a control character`

A person key, group key or search text, as given to the `user` and `group`
commands and to `licences holders --sku`, is bounded at 256 bytes of UTF-8 (fewer characters
when it holds non-ASCII letters) and rejects control characters, so that malformed input fails locally with a clear message
rather than becoming an opaque Graph error. Shorten the query.

## macOS keychain prompts after every upgrade

macOS ties a keychain authorisation to the **identity of the program** that
asked for it. Releases from `v0.1.1` on are Developer ID signed with the stable
identifier `com.aberoham.entra`, so "Always Allow" persists from one signed
release to the next. Expect one more prompt on the first upgrade from an
earlier, ad-hoc-signed release or from a binary you re-signed yourself.

Check what is installed:

```bash
codesign -dv "$(realpath "$(brew --prefix)/bin/entra")"
```

A signed release shows `TeamIdentifier=2VLHJGU477`. **Do not run
`contrib/resign.sh` on it**: that replaces the Developer ID signature, and the
prompts return on every upgrade. It also removes the release entitlements, so
that copy can no longer use the Touch ID protected keychain.

`cargo build` still produces an ad-hoc-signed binary whose identity changes
with every build. For source builds, `contrib/resign.sh` explains how to create
a free self-signed code-signing certificate in Keychain Access, then signs
with it. It looks for a certificate named `entra-cli-signer`, or the name in
`SIGN_IDENTITY`, and then for `teams-cli-signer`. The installer builds, tests, signs and installs
`~/.local/bin/entra` in one step:

```bash
./contrib/install.sh
```

When `codesign` asks to use the certificate's key, click "Allow". When `entra`
then asks for its stored sign-in, click "Always Allow"; that prompt is the last
one. [macos-signing.md](macos-signing.md#local-builds-signed-with-your-own-certificate)
explains the difference.

Silent refresh updates the existing keychain item in place, preserving its
access-control list. It does not delete and recreate the item.

## The keychain prompt has an empty name

If the dialog reads `entra wants to use your confidential information stored
in "" in your keychain`, the stored item predates the account-specific label.
New and refreshed items are labelled `entra — <account>` and described as a
Microsoft Entra ID access token. A token refresh updates that metadata in place,
so it repairs the prompt without discarding an existing access-control list.

Refresh the current account to repair it:

```bash
entra auth refresh
```

If the refresh token is no longer valid, sign in again with `entra auth login`.

## `AuditScopeInEverydayToken`

The everyday sign-in received, or had stored, an audit scope such as
`AuditLogsQuery.Read.All`. `entra` never asks for one on the everyday sign-in,
so the audit permission was consented on the everyday app registration,
now or when the stored credential was issued. The identity platform can then
return it on any ordinary sign-in, and a credential issued while that consent
existed keeps the scope after the consent is removed. `entra` refuses to
store or use that token.

1. In the Microsoft Entra admin center, open the everyday app registration's
   **API permissions** and remove every `AuditLogsQuery` permission.
2. Under **Enterprise applications**, open the same application, then
   **Permissions**, and revoke the consent for those permissions, including
   any granted to one user only. With the Azure command-line interface (CLI),
   `az ad app permission list-grants --id <application-client-id>
   --show-resource-name -o table` shows the grants that remain.
3. Sign in again, even if the first two steps found nothing to remove: the
   stored credential still carries the scope. Signing out also removes the
   account's audit sign-in, so sign in to that again too:

```bash
entra auth logout <email>
entra auth login --account <email>
entra auth login --audit --account <email> --audit-client-id <audit-application-client-id>
```

Sign-out also forgets the saved audit registration, so the last command needs
its client ID again; `contrib/create-entra-app.sh` with `AUDIT=1` prints it.

The audit permission belongs on the separate audit registration; see
[auth.md](auth.md#the-audit-sign-in).

## `AuditQueryOutcomeUnknown`

`entra audit query create` sent its request, but the answer was lost: no
answer came, it timed out, Graph answered with a 5xx status, or the reply
could not be read. The query may or may not exist. `entra` listed the queries
once, did not find the name it gave this one, and did not send the request
again, because a second request could create a second query that cannot be
deleted.

Wait a few minutes, then run `entra audit query list` and look for the name
in the error. If it is there, use its id with `entra audit query get`. Create
another query only once you are sure the first does not exist.

## `AuditQueryNotFinished`

`entra audit records` read a query that is still `notStarted` or `running`,
and read none of its records. Run `entra audit query get <query-id> --wait`,
then `entra audit records` again.

## `AuditRecordsTooLarge`

The query has more records than a table, `--plain` or `--json` holds: more
than 100,000, or for `--json` more than 256 MiB of responses. Nothing was
printed. Use `--jsonl` to write every record, one per line, as it arrives,
or `--count-by` to count them. A narrower query also helps.

## `audit records` fails part way with status 401

The audit access token expired during a long read. `entra` does not renew it,
because renewing it asks for Touch ID again. With `--jsonl` the lines already
written are complete; the error says how many. Run the command again.

## `Graph response is too large` from `audit records`

One page of records was larger than the 8 MiB bound on every Graph response.
Graph documents no way to ask for smaller pages. Run with `--verbose` to see
the size of the pages before it, and report it.

## `ProtectedStoreUnavailable`

`auth login --audit`, `auth logout --audit` and the `audit` commands need the signed macOS release
build, because only it may keep a credential behind Touch ID. A `cargo build`,
a binary re-signed with `contrib/resign.sh` or `contrib/install.sh`, and the
Linux and Windows builds refuse. Check the installed copy:

```bash
codesign -d --entitlements - "$(realpath "$(command -v entra)")"
```

A release shows the `keychain-access-groups` entitlement. Install a release
from GitHub or Homebrew.

## The audit sign-in is refused by Touch ID or the keychain

| Error code | What to do |
|---|---|
| `ProtectedCredentialCancelled` | The Touch ID prompt was cancelled. Run the command again. |
| `ProtectedCredentialNotFound` | No audit sign-in is stored for this account. Run `entra auth login --audit`. |
| `ProtectedCredentialBiometryUnavailable` | The Mac has no Touch ID sensor in reach (for example, the lid is closed with no Magic Keyboard with Touch ID), no enrolled finger, or Touch ID is locked out after failed attempts. Unlock Touch ID with the login password, or use a Mac with a sensor. There is no password fallback. |
| `ProtectedCredentialMissingEntitlement` | The keychain refused this copy of `entra` (`OSStatus` -34018). It is not the signed release; see `ProtectedStoreUnavailable`. |
| `ProtectedCredentialRefused` | Any other refusal, with its `OSStatus`. The usual causes are a session with no desktop login, such as Secure Shell (SSH), or a change to the enrolled fingers, which makes the stored item unreadable. Run the command in a desktop session; after a fingerprint change, sign in again with `entra auth login --audit`. |

## Rate limiting

Graph throttles directory reads. `user chain` makes one request per level, so a
deep hierarchy across many people adds up. To sweep the whole directory, use
`user list` rather than a loop of lookups: it reads in pages and retries
throttled or failed requests a bounded number of times, honouring
`Retry-After`. A response cut off partway through is retried the same way.

## `user list --manager` and `user disabled-manager` are slower than `user list`

Graph serves up to 999 users per page for a plain list, but serves only 100
per page once the manager relationship is expanded, so the same directory
takes about ten times as many requests, made one after another. Selecting
sign-in activity caps pages at 500. Neither changes the result, only the time
taken. `user disabled-manager` asks Graph for enabled accounts only unless
`--include-disabled` is given, which saves the pages that would hold disabled
accounts. On a terminal, a running count on standard error shows the read is
still going. `--timeout` applies to each request, not the whole run.

## Nothing works and the tenant looks wrong

Confirm which directory you are actually in:

```bash
entra whoami --json
```

A single-tenant registration only works in the tenant it was created in.
Signing in without `--tenant-id`, or with `--tenant-id common`, fails for a
single-tenant app with `AADSTS50194`.
