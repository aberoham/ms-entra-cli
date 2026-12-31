# entra

**A single-binary Rust CLI for Microsoft Entra ID (formerly Azure Active
Directory) through Microsoft Graph: directory lookups, MFA and Conditional
Access posture, audit logs, and opt-in routine administration — read-only by
default.**

[![Latest release](https://img.shields.io/github/v/release/aberoham/ms-entra-cli)](https://github.com/aberoham/ms-entra-cli/releases/latest)
[![Continuous integration](https://img.shields.io/github/actions/workflow/status/aberoham/ms-entra-cli/ci.yml?branch=main&label=CI)](https://github.com/aberoham/ms-entra-cli/actions/workflows/ci.yml)
[![Dependency audit](https://img.shields.io/github/actions/workflow/status/aberoham/ms-entra-cli/audit.yml?branch=main&label=audit)](https://github.com/aberoham/ms-entra-cli/actions/workflows/audit.yml)
[![MIT licence](https://img.shields.io/github/license/aberoham/ms-entra-cli)](LICENSE)

`entra` replaces slow Microsoft Graph PowerShell sessions and trips into the
Microsoft Entra admin center with a fast, predictable terminal tool built for
administrators, shell scripts and AI agents.

Install on macOS and Linux with `brew install aberoham/tap/entra`, or download
a release archive for macOS, Linux or Windows on the
[releases page](https://github.com/aberoham/ms-entra-cli/releases). Setup
uses your own Microsoft Entra app registration with administrator consent
([docs/auth.md](docs/auth.md)).

## Why `entra`?

- **One native binary, no runtime overhead.** Written in Rust with handwritten
  Microsoft Graph REST requests over `reqwest`. No PowerShell modules, no .NET
  or Node runtime, statically linked on Linux, Developer ID signed and
  notarized on macOS, standalone `.exe` on Windows.
- **Read-only by default, with isolated permissions.** Reading another
  person's manager needs delegated `User.Read.All`. Instead of widening chat
  or mail tools, `entra` keeps that grant on its own app registration. The
  setup script refuses to consent without explicit user or group assignment
  unless `ALLOW_ALL_TENANT_USERS=1` is set deliberately.
- **Explicit, guarded directory writes.** Commands that change the directory
  live behind separate opt-in sign-in flags (`--groups-write`,
  `--users-write`, `--roles-write`, `--sign-in-methods-write`, `--apps-write`,
  `--apps-consent`; `--scope` does not take their permissions). Each
  existing target is read first, synchronised objects are refused where the
  directory masters them on-premises (as are self-lockout risks), changes
  preview with `--dry-run`, interactive runs ask for confirmation, one
  non-retried request is sent, and `--no-write` blocks every write before
  sign-in.
- **Built for automation and AI agents.** Uniform `--json`, `--results-only`,
  `--plain` (tab-separated values), `--select`, streaming `--jsonl`,
  `--no-input`, `--no-write`, prompt-injection boundary markers via
  `--wrap-untrusted` (in results and JSON errors), and a ready-to-use
  [SKILL.md](https://github.com/aberoham/ms-entra-cli/blob/main/SKILL.md) for
  Claude Code, Codex, Antigravity and other skill-aware agents.
- **Hardware-isolated Microsoft 365 audit queries.** `entra audit` uses a
  separate app registration with per-user consent and keeps its refresh token
  in the macOS data protection keychain behind Touch ID
  (`biometryCurrentSet`, with no password fallback).

## Capabilities at a glance

### Directory lookups and reporting lines

- **People, aliases and attributes:** `entra user get <upn|email|id|name>`
  prints the full summary, separating mailbox aliases (`proxyAddresses`) from
  other addresses (`otherMails`) and marking the primary SMTP address. Add
  `--all` or `--group <name>` for unmapped Graph JSON, `--sign-in-activity`
  for last sign-in timestamps and ages, or `--jsonl --stdin < addresses.txt` for
  batch lookups.
- **Reporting lines:** `entra user manager`, `entra user reports`,
  `entra user chain [--depth N]`, and `entra user list --manager --json` for a
  full directory export with managers attached.
- **Orphaned reporting lines:** `entra user disabled-manager` lists active
  people whose manager's account is disabled, grouped by manager, together with
  the next enabled manager up the chain as a suggested replacement:

```text
NAME          SIGN-IN NAME           ENABLED  DEPARTMENT   MANAGER     MANAGER SIGN-IN NAME  NEXT ENABLED MANAGER  NEXT ENABLED SIGN-IN NAME
Priya Nair    priya@example.com      yes      Finance      Robin Hall  robin@example.com     Morgan Chen           morgan@example.com
Alice Carter  alice@example.com      yes      Engineering  Sam Taylor  sam@example.com       Dana Lee              dana@example.com
Ben Ortiz     ben.ortiz@example.com  yes      Engineering  Sam Taylor  sam@example.com       Dana Lee              dana@example.com
```

- **Groups and pruning candidates:** `entra user groups`, `entra group get`,
  `entra group members`, `entra group owners`, `entra group search`,
  `entra group list --source cloud --flagged` (flags cloud groups with no
  owner, no member, or only disabled owners/members; `--activity` adds when
  each Microsoft 365 group was last active), and `entra group deleted`.
- **Onboarding and offboarding lists:** `entra user search`,
  `entra user guests --pending`, and `entra user deleted`.

### Security posture, MFA and directory audit

- **MFA registration and coverage:**
  `entra mfa registration --not-registered` checks the authentication methods
  registration report; `entra domains list` and `entra domains federation`
  inspect `federatedIdpMfaBehavior`; `entra policy conditional-access` and
  `entra policy security-defaults` summarise sign-in policy; and
  `entra mfa coverage --gaps-only` joins all three per enabled user (resolving
  group and role targets) without claiming to replace What If evaluation.
- **Per-user sign-in methods:** `entra mfa methods <user>` (no P1/P2 licence
  required).
- **Directory roles:** `entra role list [--all]` and
  `entra role assignments [ROLE] [--user USER]`.
- **Applications and expiring credentials:** `entra app list`,
  `entra app get <app>`, `entra app credentials --within 30`,
  `entra app grants`, `entra app assignments <app>`, and `entra app deleted`.
- **Devices and directory audit log:** `entra device list --stale-days 90` and
  `entra log audit --days 7`.

### Licences, Copilot reports and unified audit logs

- **Tenant licences:** `entra licences list` and
  `entra licences holders --sku SPE_E5 [--by-company]`.
- **Microsoft 365 Copilot reports:** `entra reports copilot-usage [--by-company]`,
  `entra reports copilot-summary`, `entra reports copilot-trend`, and
  `entra reports settings`.
- **Microsoft 365 unified audit log** (signed macOS release build, Touch ID
  protected):
  `entra audit query create --days 7 --preset ediscovery`,
  `entra audit query list`, `entra audit query get <query-id> --wait`, and
  `entra audit records <query-id> [--jsonl | --count-by operation|user|record-type]`.

### Opt-in directory administration

Every directory write is off by default and requires its own sign-in flag.
Where on-premises Active Directory feeds Entra ID, `entra` refuses
synchronised groups and synchronised user mutations (`update`, `disable`,
`enable`, `delete`, `reset-password`, `set-manager`, `remove-manager`) with
`NotWritable` so changes stay at the source of truth; session revocation,
licence assignments and `update` with `--usage-location` alone still work on
synchronised users. Where an HR system feeds
Entra ID, change people there rather than in Entra.

| Area | Commands | Sign-in flag |
|---|---|---|
| Cloud groups | `group create`, `update`, `add-member`, `add-owner`, `remove-member`, `remove-owner`, `delete`, `restore` | `--groups-write` |
| People | `user create`, `update`, `disable`, `enable`, `delete`, `restore`, `invite`, `reset-password`, `revoke-sessions`, `set-manager`, `remove-manager`, `add-licence`, `remove-licence` | `--users-write` |
| Directory roles | `role assign`, `remove` | `--roles-write` |
| Sign-in methods | `mfa remove-method` | `--sign-in-methods-write` |
| Applications | `app create`, `update`, `add-secret`, `remove-secret`, `add-certificate`, `remove-certificate`, `add-owner`, `remove-owner`, `delete`, `restore`, `create-principal`, `enable`, `disable`, `require-assignment`, `add-permission`, `remove-permission` | `--apps-write` |
| Consent and assignment | `app grant`, `revoke`, `grant-role`, `revoke-role`, `assign`, `unassign` | `--apps-consent` |

Each write command previews what it will change (`--dry-run` stops before
sending), prompts for confirmation (asking for the group ID on `group delete`,
the sign-in name on `user delete`, the role name on `role assign`, the
application ID on `app delete`, `app grant` and `app grant-role`, and `yes`
elsewhere, or `--yes` for non-interactive runs), sends one HTTP request
without automatic retries, settles lost responses by reading back when safe,
and never switches accounts silently.

## Quick start

### 1. Install

#### macOS and Linux (Homebrew)

```bash
brew install aberoham/tap/entra
```

From `v0.1.1`, the macOS binaries are Developer ID signed
(`TeamIdentifier=2VLHJGU477`, identifier `com.aberoham.entra`), and from
`v0.7.0` ship inside a notarized `Entra.app` bundle, so Keychain **Always
Allow** grants carry over across upgrades. Upgrading from `v0.1.0` or earlier
asks once more; choose **Always Allow**. See
[docs/troubleshooting.md](docs/troubleshooting.md#macos-keychain-prompts-after-every-upgrade).

#### Windows

Install via [Scoop](https://scoop.sh/) from the manifest in this repository:

```powershell
scoop install https://raw.githubusercontent.com/aberoham/ms-entra-cli/main/contrib/scoop/entra.json
```

(Winget manifests ready for submission to `microsoft/winget-pkgs` are also
included under
[contrib/winget/](https://github.com/aberoham/ms-entra-cli/tree/main/contrib/winget).)

Or install manually from the release archive:

1. Download `entra-<version>-x86_64-pc-windows-msvc.zip` and
   `checksums-sha256.txt` from the
   [latest release](https://github.com/aberoham/ms-entra-cli/releases/latest).
2. Verify the SHA-256 checksum in PowerShell:

   ```powershell
   (Get-FileHash .\entra-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
   Select-String x86_64-pc-windows-msvc .\checksums-sha256.txt
   ```

3. Extract the archive and copy `bin\entra.exe` from inside
   `entra-<version>-x86_64-pc-windows-msvc` to a folder on your `PATH`.
4. Run `entra --help`.

The Windows binary is not code-signed, so Microsoft Defender SmartScreen may
warn on first run. Select **More info**, then **Run anyway**, once you have
verified the hash.

#### Release archives, provenance attestation and building from source

Archives for macOS (Apple silicon and Intel), Linux (x86-64 and Arm64,
statically linked musl binaries) and Windows are published on the
[releases page](https://github.com/aberoham/ms-entra-cli/releases). On macOS,
`bin/entra` is a relative symbolic link into `Entra.app` in the same archive,
so keep them together ([docs/macos-signing.md](docs/macos-signing.md)).

From `v0.2.0`, every release archive carries a GitHub build provenance
attestation verifiable with the GitHub CLI:

```bash
gh attestation verify entra-<version>-<target>.tar.gz --repo aberoham/ms-entra-cli
```

To build from source, install Rust 1.100 or later (under `rustup`,
`rust-toolchain.toml` selects the exact CI toolchain):

```bash
cargo build --release --locked
./target/release/entra --help
```

`Cargo.toml` also includes `[package.metadata.binstall]` for `cargo-binstall`
on Linux and Windows (`cargo binstall --git https://github.com/aberoham/ms-entra-cli ms-entra-cli`);
macOS users should install via Homebrew so `Entra.app` and its signing bundle
stay intact.

On macOS, `./contrib/install.sh` runs the tests, builds, signs with a local
code-signing certificate (`entra-cli-signer`) so keychain prompts survive
rebuilds better than ad-hoc signatures, and installs to `~/.local/bin/entra`.
Do not re-sign an official Homebrew or GitHub release binary: doing so removes
its Developer ID signature and entitlements.

### 2. Create an app registration

`entra` does not ship with a shared multi-tenant app registration. You create
one in your own directory and grant administrator consent. With the
[Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli)
and a role that can register apps and grant consent:

```bash
export TENANT_ID=<tenant-id>
az login --tenant "$TENANT_ID"
ASSIGN_USERS="you@example.com" ./contrib/create-entra-app.sh
```

The setup script **refuses to run without `ASSIGN_USERS` or `GROUP_OBJECT_ID`**
unless updating an existing registration that already requires assignment or
`ALLOW_ALL_TENANT_USERS=1` is set deliberately, and grants none of the write
permissions unless `SCOPES` names them. For manual setup in the Microsoft
Entra admin center, or for the separate `--audit` registration, see
[docs/auth.md](docs/auth.md).

### 3. Sign in and run

Sign in with the application (client) ID printed by the script (reused from
config on subsequent logins):

```bash
entra auth login --browser --directory \
  --client-id <application-client-id> \
  --tenant-id <tenant-id>
entra user get you@example.com
```

Add scope flags to `entra auth login` or `entra auth refresh` as needed:

| Flag | Adds | Used for |
|---|---|---|
| *(none on `auth login`)* | `User.Read`, `User.ReadBasic.All`, `offline_access` | `whoami`, `user search`, basic `user get` (flagless `auth refresh` keeps stored scopes) |
| `--directory` | `User.Read.All`, `AuditLog.Read.All` | Managers, chains, full `user get`, `user list`, `log audit`, `mfa registration` |
| `--groups` | `GroupMember.Read.All` (+ `User.Read.All`) | `user groups`, `group get/members/owners/search/list/deleted` |
| `--lifecycle` | `User-LifeCycleInfo.Read.All` (+ `User.Read.All`) | `employeeLeaveDateTime` in `--all` / `--group organisation` |
| `--licences` | `LicenseAssignment.Read.All` (+ `User.Read.All`) | `licences list`, SKU names in `licences holders` |
| `--reports` | `Reports.Read.All`, `ReportSettings.Read.All` (+ `User.Read.All`) | `reports copilot-*`, `reports settings`, `group list --activity` |
| `--domains` | `Domain.Read.All`, `Domain-InternalFederation.Read.All` | `domains list`, `domains federation` |
| `--policies` | `Policy.Read.All` | `policy conditional-access`, `policy security-defaults` |
| `--roles` | `RoleManagement.Read.Directory` (+ `User.Read.All`) | `role list`, `role assignments` |
| `--sign-in-methods` | `UserAuthenticationMethod.Read.All` (+ `User.Read.All`) | `mfa methods` |
| `--apps` | `Application.Read.All`, `DelegatedPermissionGrant.Read.All` | `app list`, `get`, `credentials`, `grants`, `assignments`, `deleted` |
| `--devices` | `Device.Read.All` | `device list` |

Without `--account`, read-only `user` and `group` commands (except
`user get --jsonl`, `user deleted` and `user guests`) try the default account
first and fall back to other stored accounts in the **same directory** on
typed permission or role refusals. All other commands, and every command that
changes the directory, run strictly under one account (`--account` or the
default) with no fallback.

## Using with scripts and AI agents

`entra` ships a skill at `.agents/skills/entra-cli/SKILL.md` (mirrored at
[SKILL.md](https://github.com/aberoham/ms-entra-cli/blob/main/SKILL.md))
following the Agent Skills format for Claude Code, Codex, Antigravity (`agy`)
and similar terminal agents:

```bash
npx skills add aberoham/ms-entra-cli
```

Recommended flags for automated read-only lookups fed to an LLM:

```bash
entra --no-write --no-input --json --wrap-untrusted user get jane.doe@example.com
```

- `--no-write` refuses `audit query create` and every directory-changing
  command before account lookup or network activity.
- `--no-input` prevents interactive login prompts, Touch ID prompts, and write
  confirmations without `--yes` or `--dry-run`.
- `--wrap-untrusted` wraps directory-controlled free text (such as display
  names, job titles and audit record data) in
  `[UNTRUSTED:<id>]...[/UNTRUSTED:<id>]` markers in both typed JSON results
  and JSON error messages. Outside audit output, addresses and object IDs are
  left unmarked so follow-up commands can use them (`audit records` also wraps
  `objectId` and `userPrincipalName`).
- **Two addresses, one person:** Sign-in name (`userPrincipalName`) and email
  (`mail` / `proxyAddresses`) often differ; `entra` resolves address-shaped
  keys across all three automatically. Bare names match display names and
  surnames in tables with a `WARNING:`, require an exact display name or
  surname under `--json` or `--plain` (`InexactNameMatch` otherwise), and set
  aside matching administrator twin accounts (such as `"Alex Smith Admin"`
  beside `"Alex Smith"`) when up to 25 people match.

## Platforms and verification

| Platform | Distribution | Credential store |
|---|---|---|
| macOS (Apple silicon & Intel) | Signed & notarized `Entra.app` bundle + `bin/entra` symlink (Homebrew & `.tar.gz`) | Login Keychain (`entra — <account>`); Data Protection Keychain behind Touch ID for `--audit` |
| Linux (x86-64 & Arm64) | Static musl binary (Homebrew & `.tar.gz`) | Kernel key-retention service (`keyutils`, in-memory only; cleared on reboot or keyring expiry) |
| Windows (x86-64) | Standalone `.exe` (`.zip`, unsigned) | Credential Manager, chunked across 2560-byte entries with cross-process locking (`%LOCALAPPDATA%\entra\credentials.lock`) |

CI checks formatting, `clippy -D warnings`, ShellCheck and signing-script tests
on Linux, runs the full offline test suite and release builds across Linux,
macOS and Windows, and runs weekly `cargo deny` dependency audits. Because the
maintainer uses macOS, Windows is verified by CI; Windows and Linux bug
reports are welcome as
[issues](https://github.com/aberoham/ms-entra-cli/issues), and setup,
permission or platform questions can use
[GitHub Discussions](https://github.com/aberoham/ms-entra-cli/discussions).

## Documentation

- [docs/auth.md](docs/auth.md): app registration, delegated permissions, admin consent, token storage and `--audit`
- [docs/command-reference.md](docs/command-reference.md): full command surface, permissions, output formats and flags
- [docs/troubleshooting.md](docs/troubleshooting.md): error codes, causes and fixes
- [docs/macos-signing.md](docs/macos-signing.md): macOS `Entra.app` bundle, Developer ID signing, notarization and verification builds
- [SKILL.md](https://github.com/aberoham/ms-entra-cli/blob/main/SKILL.md): agent skill instructions for AI coding assistants (in the repository)
- [CHANGELOG.md](https://github.com/aberoham/ms-entra-cli/blob/main/CHANGELOG.md): release history (in the repository)

## Implementation and contributing

Command Graph requests pass through `GraphClient` in `src/graph.rs` with HTTP
redirects disabled, encoded path segments, bounded response sizes and page
counts, and typed error classification (sign-in's `/me` profile lookup in
`src/auth.rs` uses its own client). A source audit test (`tests/write_paths.rs`
in the repository) verifies that no module outside `src/graph.rs` and
`src/auth.rs` holds an HTTP client or sends mutating requests, and all
automated tests run completely offline using `wiremock`, `assert_cmd`,
`proptest` and in-memory credential stores.

Contributions are welcome — see
[CONTRIBUTING.md](https://github.com/aberoham/ms-entra-cli/blob/main/CONTRIBUTING.md)
for the local toolchain, verification checks and write-path design rules, and
[SECURITY.md](https://github.com/aberoham/ms-entra-cli/blob/main/SECURITY.md)
for reporting vulnerabilities privately.

## Licence

MIT. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
