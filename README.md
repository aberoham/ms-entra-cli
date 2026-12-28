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

It never changes the directory: changing a person's manager belongs in the
systems of record that feed the directory, not in a lookup tool. The one
command that creates anything is `entra audit query create`, which submits a
unified audit log query; `--no-write` refuses it.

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
holds the broad grant on a small read-only tool that does nothing else. It can
be reviewed, assigned and revoked on its own.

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

When `--account` is omitted, `user` and `group` commands try the default
signed-in account first. If Graph returns a typed permission or role refusal,
`entra` tries the other stored accounts that are signed in to the same
directory, in a fixed order, and reports the switch on standard error. An
account in another directory is never tried, because it would answer about
different people. Network failures and ordinary lookup errors never cause a
change of identity. `licences`, `reports`, `mfa`, `domains`, `policy` and
`audit` commands, and `user get --jsonl`, use one account and do not switch.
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
(REST) calls with `reqwest`: reads share one client, the one audit query
`POST` uses its own, and sign-in has another. Transport, retries, pagination,
URL construction and error classification sit in one module, without a generated software development kit
for a read-only tool with few endpoints. Stable summary output is typed; `--all`
records stay as unmapped JSON, so directory attributes added later are not
silently dropped.

Every request passes through the same client. Redirects are disabled so the
bearer token is never forwarded, response sizes and page counts are bounded,
user-controlled path segments are encoded, and HTTP mocks exercise the Graph
behaviour the commands rely on.

## Licence

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
