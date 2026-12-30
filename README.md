# entra

**Look up managers, direct reports, reporting chains, group memberships and
email aliases in Microsoft Entra ID (formerly Azure Active Directory) from the
terminal, without opening the Microsoft Entra admin center or loading the
Microsoft Graph PowerShell modules.**

[![Latest release](https://img.shields.io/github/v/release/aberoham/ms-entra-cli)](https://github.com/aberoham/ms-entra-cli/releases/latest)
[![Continuous integration](https://img.shields.io/github/actions/workflow/status/aberoham/ms-entra-cli/ci.yml?branch=main&label=CI)](https://github.com/aberoham/ms-entra-cli/actions/workflows/ci.yml)
[![MIT licence](https://img.shields.io/github/license/aberoham/ms-entra-cli)](LICENSE)

Install on macOS and Linux with `brew install aberoham/tap/entra`. Windows
users can follow the [Windows](#windows) install instructions below. Setup
requires your own app registration with administrator consent
([docs/auth.md](docs/auth.md)).

It reads the directory, and with the permissions the setup script grants it
can do nothing else. The commands that change something are the exceptions.
Each kind needs a permission that no sign-in holds until you add it to the
app registration and sign in with its flag, and `--no-write` refuses all of
them:

- `entra audit query create` submits a unified audit log query.
- `entra group create`, `update`, `add-member`, `add-owner`,
  `remove-member`, `remove-owner`, `delete` and `restore` change groups
  managed in the cloud (`--groups-write`).
- `entra user create`, `update`, `disable`, `enable`, `delete`, `restore`,
  `invite`, `reset-password`, `revoke-sessions`, `set-manager`,
  `remove-manager`, `add-licence` and `remove-licence` change people
  (`--users-write`).
- `entra role assign` and `remove` change who holds a directory role
  (`--roles-write`), and `entra mfa remove-method` removes one of a person's
  sign-in methods (`--sign-in-methods-write`).
- `entra app create`, `update`, `add-secret`, `add-certificate`,
  `add-owner`, `add-permission`, `delete`, `restore`, `create-principal`,
  `enable`, `disable` and `require-assignment`, with their `remove-`
  counterparts, change app registrations and enterprise applications
  (`--apps-write`). `entra app grant`, `revoke`, `grant-role`,
  `revoke-role`, `assign` and `unassign` give and take consent and
  assignments (`--apps-consent`).

Each of them reads what it is about to change, shows what it will do, asks
for confirmation and sends one request that is never repeated; `--dry-run`
sends nothing. Where a human-resources system or on-premises Active
Directory feeds the directory, change people there: `entra` refuses
accounts and groups synchronised from on-premises.

## What it finds

- People whose manager's account is disabled ("orphaned users"), with the
  next enabled manager above as a suggested replacement:
  `entra user disabled-manager`
- The whole directory with managers as JSON for scripts:
  `entra user list --manager --json`
- A person's manager: `entra user manager jane.doe@example.com`
- A person's management line upwards: `entra user chain jane.doe@example.com`
- A manager's direct reports: `entra user reports jane.doe@example.com`
- Every email alias on a mailbox, with the primary address marked:
  `entra user get shared-inbox@example.com`
- Many people at once, one JSON line each with the record or the error:
  `entra user get --jsonl --stdin < addresses.txt`
- Direct and nested group memberships: `entra user groups jane.doe@example.com`
- A distribution list or other group, its addresses, members and owners:
  `entra group get sales-team@example.com`, `entra group members sales-team@example.com`
- Cloud groups that may be candidates for pruning, because they have no owner,
  no member, or only disabled ones: `entra group list --source cloud --flagged`
- Prune one, after `entra auth refresh --groups-write`:
  `entra group remove-member <id> alex@example.com --dry-run`, then without
  `--dry-run`; `entra group delete <id>`
- Give an ownerless group an owner, or undo a delete:
  `entra group add-owner <id> alex@example.com`; `entra group deleted`, then
  `entra group restore <id>`
- Create a group, or rename one:
  `entra group create --name "Project Falcon" --owner alex@example.com`
- A leaver, after `entra auth refresh --users-write`:
  `entra user disable alex@example.com`, then
  `entra user revoke-sessions alex@example.com`
- A new starter, a forgotten password, a guest:
  `entra user create --upn alex@example.com --display-name "Alex Example"`,
  `entra user reset-password alex@example.com`,
  `entra user invite alex@partner.example`
- Who holds which directory role: `entra role assignments`, and
  `entra role assignments "Global Administrator"`
- What one person can sign in with, and a lost phone removed:
  `entra mfa methods alex@example.com`, `entra mfa remove-method`
- Client secrets and certificates about to expire, and what applications
  were consented to: `entra app credentials --within 30`, `entra app grants`
- One application in full, and a secret rotated: `entra app get <app>`,
  `entra app add-secret <app> --days 90`, `entra app remove-secret`
- Devices that have gone quiet: `entra device list --stale-days 90`
- Who changed what in the directory: `entra log audit --days 7`
- Guests who never accepted, and deleted people who can still be restored:
  `entra user guests --pending`, `entra user deleted`
- Every user who holds a licence, by stock-keeping unit (SKU) name or ID:
  `entra licences holders --sku SPE_E5`
- Microsoft 365 Copilot use per person or per company:
  `entra reports copilot-usage --by-company`
- Who has not registered a multifactor authentication (MFA) method in Entra
  ID, which domains are federated and whether Entra ID accepts their MFA, and
  which Conditional Access policies include MFA in their grant controls:
  `entra mfa registration --not-registered`, `entra domains federation`,
  `entra policy conditional-access --requires-mfa`
- Which users with no MFA method registered may be able to sign in without
  MFA, and why, joining all three:
  `entra mfa coverage --gaps-only`
- Microsoft 365 unified audit log queries and records (signed macOS release,
  behind Touch ID): `entra audit query create --days 7 --preset ediscovery`,
  `entra audit records <query-id>`

```text
NAME          SIGN-IN NAME           ENABLED  DEPARTMENT   MANAGER     MANAGER SIGN-IN NAME  NEXT ENABLED MANAGER  NEXT ENABLED SIGN-IN NAME
Priya Nair    priya@example.com      yes      Finance      Robin Hall  robin@example.com     Morgan Chen           morgan@example.com
Alice Carter  alice@example.com      yes      Engineering  Sam Taylor  sam@example.com       Dana Lee              dana@example.com
Ben Ortiz     ben.ortiz@example.com  yes      Engineering  Sam Taylor  sam@example.com       Dana Lee              dana@example.com
```

## Platforms

Release builds cover macOS (Apple silicon and Intel, Developer ID signed and
notarized), Linux (x86-64 and Arm64, statically linked) and Windows (x86-64).
Every pull request that changes more than documentation runs the continuous
integration (CI) test suite on Linux, macOS and Windows. Every archive is smoke-tested before a release is published, except that the Apple silicon one is run on Apple silicon without the release waiting for it. The Windows binary
is not code-signed. The maintainer uses macOS, so Windows is tested only by
CI; Windows reports are welcome as
[issues](https://github.com/aberoham/ms-entra-cli/issues).

## Why it exists

Reading another person's **manager** through Microsoft Graph needs the
delegated `User.Read.All` permission. It covers the whole directory and needs
administrator consent. Chat and mail tools usually hold only
`User.ReadBasic.All`, which stops at name, address and sign-in name.

Rather than widen the permissions of a chat client or a mail client, `entra`
holds the broad grant on a small tool that is read-only unless you add a write
permission to its registration. It can be reviewed, assigned and revoked on
its own.

## Install

### macOS and Linux (Homebrew)

```bash
brew install aberoham/tap/entra
```

From `v0.1.1`, the macOS binaries are signed with a Developer ID
(`TeamIdentifier=2VLHJGU477`, identifier `com.aberoham.entra`). Keychain access
granted once therefore carries over to later releases. Upgrading from `v0.1.0`
or earlier asks one more time; choose **Always Allow**. See
[troubleshooting](docs/troubleshooting.md#macos-keychain-prompts-after-every-upgrade).

### Windows

1. Download `entra-<version>-x86_64-pc-windows-msvc.zip` and
   `checksums-sha256.txt` from the
   [latest release](https://github.com/aberoham/ms-entra-cli/releases/latest).
2. Check the download against the published checksum. In PowerShell:

   ```powershell
   (Get-FileHash .\entra-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
   Select-String x86_64-pc-windows-msvc .\checksums-sha256.txt
   ```

   The two hashes must be identical.
3. Extract the archive. It holds one folder,
   `entra-<version>-x86_64-pc-windows-msvc`; copy `bin\entra.exe` from inside
   it to a folder on your `PATH`.
4. Run `entra --help`.

The Windows binary is not code-signed. Microsoft Defender SmartScreen may warn
on the first run. Select **More info**, then **Run anyway**, once you have
checked the hash.

### Other platforms, or from source

Release archives for macOS (Apple silicon and Intel), Linux (x86-64 and Arm64,
statically linked) and Windows are on the
[releases page](https://github.com/aberoham/ms-entra-cli/releases). Each
Unix archive contains `bin/entra` and the documentation under
`share/doc/entra/` (Windows archives contain `bin/entra.exe`). On macOS,
`bin/entra` is a relative link into `Entra.app` in the same archive, so keep
them together; see [docs/macos-signing.md](docs/macos-signing.md).
From `v0.1.1`, the macOS binaries are Developer ID signed and notarized by
Apple. Gatekeeper accepts a browser-downloaded copy after an online check the
first time it runs. Check the archive against `checksums-sha256.txt` as usual.

From `v0.2.0`, every release archive also carries a build provenance
attestation, which proves it was built by this repository's release workflow
from the tagged commit. With the GitHub command-line interface (CLI):

```bash
gh attestation verify entra-<version>-<target>.tar.gz --repo aberoham/ms-entra-cli
```

To build from source you need Rust 1.100 or later. Under rustup, `rust-toolchain.toml` selects the release CI uses:

```bash
cargo build --release --locked
./target/release/entra --help
```

`cargo build` produces an ad-hoc-signed binary, whose identity changes with
every build. On macOS, `./contrib/install.sh` runs the tests, builds, signs the
binary with your own stable local certificate, and installs it as
`~/.local/bin/entra`. That stops the Keychain from asking again after every
rebuild. A source build and a Homebrew release have different identities, so
switching between them asks once; see
[troubleshooting](docs/troubleshooting.md#macos-keychain-prompts-after-every-upgrade).

## Set up

`entra` does not ship with an app registration. You create one in your own
Microsoft Entra ID directory, grant it admin consent, then sign in with its
IDs. [docs/auth.md](docs/auth.md) walks through every step, both with the
included script and in the Microsoft Entra admin center.

With the [Azure command-line interface](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli)
and a role that can grant admin consent, the script does it in one pass:

```bash
export TENANT_ID=<tenant-id>
az login --tenant "$TENANT_ID"
ASSIGN_USERS="you@example.com" ./contrib/create-entra-app.sh
```

The script **refuses to run without a user or group assignment** unless you
set `ALLOW_ALL_TENANT_USERS=1` deliberately. Admin consent applies to the whole
organisation, so an app that holds `User.Read.All` with nobody assigned is a
directory-wide read that any user in the tenant can use.

Then sign in with the application (client) ID the script prints:

```bash
entra auth login --browser --directory \
  --client-id <application-client-id> \
  --tenant-id <tenant-id>
entra user get you@example.com
```

`--directory` requests `User.Read.All` and `AuditLog.Read.All`. Both need
administrator consent. Sign-in activity (`--sign-in-activity`) also needs a
Microsoft Entra ID P1 or P2 licence and a supported role, such as Reports
Reader, on the signed-in account. `user groups` and the `group` commands need
`GroupMember.Read.All`, which `--groups` requests; it also needs administrator consent. `licences list`
and a licence name in `licences holders --sku` need
`LicenseAssignment.Read.All`, which `--licences` requests, and a role such as
Directory Readers on the signed-in account; a SKU id needs only
`User.Read.All`. The `reports copilot-*` commands need `Reports.Read.All`
(`copilot-usage` also needs `User.Read.All` to match people to the directory),
and `reports settings` needs `ReportSettings.Read.All`. `--reports` requests
all three. Each also needs a role such as Reports Reader on the signed-in
account. `mfa registration` needs `AuditLog.Read.All` from `--directory`, a
role such as Reports Reader and a P1 or P2 licence. The `domains` commands
need `Domain.Read.All` and `Domain-InternalFederation.Read.All`, which
`--domains` requests, and the `policy` commands need `Policy.Read.All`, which
`--policies` requests; each needs a role such as Security Reader or Global
Reader.

When `--account` is omitted, the `user` and `group` commands that read try
the default signed-in account first. If Graph returns a typed permission or role refusal,
`entra` tries the other stored accounts that are signed in to the same
directory, in a fixed order, and reports the switch on standard error. An
account in another directory is never tried, because it would answer about
different people. Network failures and ordinary lookup errors never cause a
change of identity. `licences`, `reports`, `mfa`, `domains`, `policy`,
`role`, `app`, `device`, `log` and `audit` commands, and `user get --jsonl`,
`user deleted` and `user guests`, use one account and do not switch. A
command that changes the directory uses one account too, refuses when the
default account is no longer signed in, and takes `--account` only as the
account's name exactly as `entra auth list` shows it.
An explicit `--account` is strict:

```bash
entra --account alex.smith@login.example.test user get someone@example.com
```

The audit commands, `entra audit query create`, `list` and `get`, and
`entra audit records`, query the Microsoft 365 unified audit log, for example for who opened an eDiscovery case
or requested an export. They need a second sign-in,
`entra auth login --audit`, through its own app registration with
`AuditLogsQuery.Read.All`. That permission reads audit records from every
service, so it never reaches the everyday sign-in, and the macOS release keeps
its refresh token behind Touch ID, asking for a fingerprint once per audit
command. See [docs/auth.md](docs/auth.md#the-audit-sign-in) and
[docs/command-reference.md](docs/command-reference.md#audit-log-queries).

## Documentation

- [docs/auth.md](docs/auth.md): app registration, permissions, admin consent, sign-in, token storage
- [docs/command-reference.md](docs/command-reference.md): commands, the permission each needs, flags
- [docs/troubleshooting.md](docs/troubleshooting.md): error, cause and fix
- [docs/macos-signing.md](docs/macos-signing.md): macOS release app bundle, signing, notarization and verification builds

## Two addresses, one person

A person's sign-in name and email address often differ: one person signs in
as `alex.smith@login.example.test` and receives mail at
`alex.smith@example.test`. Either works. Where Graph reads reliably only by
object ID, `entra` resolves an address-shaped key over `mail`,
`userPrincipalName` and `proxyAddresses`, and uses the object ID internally.
A bare name such as `entra user get Smith` also works when one person's
display name or surname starts with it, or when the rule below chooses one. Table output opens with a
warning naming that person; `--json` and `--plain` accept only an exact name.
When several people match, an administrator account named after another
match ("Alex Smith Admin" beside "Alex Smith") is set aside unless its surname
is Admin, then the one person left, or a single exact display name among those left,
is chosen, provided no more than 25 people matched; otherwise the command
refuses with a list of candidates.

`entra user get` prints the full alias list and marks the primary. That is how
to settle whether two addresses are one mailbox or two.

For a focused last-sign-in view, with Graph's raw timestamps, the exact age in
seconds and a readable age:

```bash
entra user get someone@example.com --sign-in-activity
```

## Implementation

The tool sends handwritten Microsoft Graph Representational State Transfer
(REST) calls with `reqwest`: reads share one client, each change to the
directory and the one audit query `POST` are sent once through a client of
their own, and sign-in has another. Transport, retries, pagination,
URL construction and error classification sit in one module, without a generated software development kit
for a tool with few endpoints. Stable summary output is typed; `--all`
records stay as unmapped JSON, so directory attributes added later are not
silently dropped.

Every request passes through the same client. Redirects are disabled so the
bearer token is never forwarded, response sizes and page counts are bounded,
user-controlled path segments are encoded, and HTTP mocks exercise the Graph
behaviour the commands rely on.

## Licence

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
