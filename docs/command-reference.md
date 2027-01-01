# Command reference

A practical map of the current surface. Run `entra <command> --help` for the
exact generated help on the installed binary.

Most commands read the directory, and with the permissions the setup script
grants, the tool can do nothing else. Some commands create or change
something in the tenant, each kind with a permission of its own that no
sign-in holds until you add it, and `--no-write` refuses all of them:
`entra audit query create` adds an audit log query (see
[Audit log queries](#audit-log-queries)), and the commands under
[Changing the directory](#changing-the-directory) change groups, people,
directory roles, sign-in methods and applications. Where a human-resources system or
on-premises Active Directory feeds the directory, a person's manager and
attributes are changed there, not here.

## Permissions per command

| Command | Needs |
|---|---|
| `entra whoami` | `User.Read` |
| `entra user search` | `User.ReadBasic.All` |
| `entra user get` | `User.ReadBasic.All` for the basic fields, `User.Read.All` for the full record |
| `entra user get --sign-in-activity` | `User.Read.All`, `AuditLog.Read.All`, P1/P2 licence, and a supported role such as Reports Reader |
| `entra user manager` | `User.Read.All` |
| `entra user reports` | `User.Read.All` |
| `entra user chain` | `User.Read.All` |
| `entra user groups` | `User.Read.All` and `GroupMember.Read.All` |
| `entra group get`, `owners`, `search` | `GroupMember.Read.All` |
| `entra group members` | `GroupMember.Read.All`, and `User.Read.All` to name people |
| `entra group list` | `GroupMember.Read.All`, and `User.Read.All` to tell enabled people from disabled ones; `--activity` also needs `Reports.Read.All` and a role such as Reports Reader |
| `entra group deleted` | `GroupMember.Read.All` |
| `entra group create`, `update`, `add-member`, `add-owner`, `remove-member`, `remove-owner`, `delete`, `restore` | `Group.ReadWrite.All` from `--groups-write`, and ownership of the group or a role such as Groups Administrator |
| `entra user guests`, `deleted` | `User.Read.All` |
| `entra user create`, `update`, `disable`, `enable`, `delete`, `restore`, `reset-password`, `revoke-sessions`, `set-manager`, `remove-manager` | The `--users-write` permissions, and a role such as User Administrator; for an administrator's account, Privileged Authentication Administrator or Global Administrator |
| `entra user add-licence`, `remove-licence` | `LicenseAssignment.ReadWrite.All` from `--users-write`, and a role such as License Administrator |
| `entra user invite` | `User.Invite.All` from `--users-write`, and the tenant's external collaboration settings must let the account invite |
| `entra mfa methods` | `UserAuthenticationMethod.Read.All` from `--sign-in-methods`, and a role such as Authentication Administrator or Global Reader |
| `entra mfa remove-method` | `UserAuthenticationMethod.ReadWrite.All` from `--sign-in-methods-write`, and a role such as Authentication Administrator |
| `entra role list`, `assignments` | `RoleManagement.Read.Directory` from `--roles` |
| `entra role assign`, `remove` | `RoleManagement.ReadWrite.Directory` from `--roles-write`, and the Privileged Role Administrator or Global Administrator role |
| `entra app list`, `get`, `credentials`, `assignments`, `deleted` | `Application.Read.All` from `--apps` |
| `entra app grants` | `DelegatedPermissionGrant.Read.All` and `Application.Read.All` from `--apps` |
| `entra app create`, `update`, `add-secret`, `remove-secret`, `add-certificate`, `remove-certificate`, `add-owner`, `remove-owner`, `delete`, `restore`, `create-principal`, `enable`, `disable`, `require-assignment`, `add-permission`, `remove-permission` | `Application.ReadWrite.All` from `--apps-write`, and ownership of the application or a role such as Application Administrator or Cloud Application Administrator |
| `entra app grant`, `revoke` | `DelegatedPermissionGrant.ReadWrite.All` from `--apps-consent`, and a role such as Cloud Application Administrator |
| `entra app grant-role`, `revoke-role`, `assign`, `unassign` | `AppRoleAssignment.ReadWrite.All` from `--apps-consent`, and a role such as Cloud Application Administrator; Privileged Role Administrator for an application permission of Microsoft Graph |
| `entra device list` | `Device.Read.All` from `--devices` |
| `entra log audit` | `AuditLog.Read.All` from `--directory`, and a role such as Reports Reader or Security Reader |
| `entra user list` | `User.Read.All`; with `--sign-in-activity`, as for `user get --sign-in-activity` |
| `entra user disabled-manager` | `User.Read.All` |
| `entra licences list` | `LicenseAssignment.Read.All`, and a role such as Directory Readers or Global Reader |
| `entra licences holders` | `User.Read.All`; a licence name in `--sku` also needs what `licences list` needs |
| `entra reports copilot-*` | `Reports.Read.All`, and a role such as Reports Reader or AI Administrator (Global Reader cannot read per-person rows); `copilot-usage` also needs `User.Read.All` |
| `entra reports settings` | `ReportSettings.Read.All`, and a role as for `copilot-*` |
| `entra mfa registration` | `AuditLog.Read.All`, a role such as Reports Reader, Security Reader or Global Reader, and a Microsoft Entra ID P1 or P2 licence; naming one person by address also reads their profile |
| `entra mfa coverage` | What `mfa registration`, `domains federation` and `policy conditional-access` need. To resolve policies that target groups, `GroupMember.Read.All`; directory roles, `RoleManagement.Read.Directory`; without them those users are `coverage-unknown` |
| `entra domains list` | `Domain.Read.All`, and a role such as Directory Readers or Global Reader |
| `entra domains federation` | `Domain.Read.All` and `Domain-InternalFederation.Read.All`, and a role such as Security Reader or Global Reader |
| `entra policy conditional-access`, `security-defaults` | `Policy.Read.All`, and a role such as Security Reader or Global Reader |
| `entra audit query *`, `entra audit records` | The audit sign-in (`entra auth login --audit`) with `AuditLogsQuery.Read.All`; the account may also need the Audit Logs or View-Only Audit Logs role in Microsoft Purview |
| `entra auth *` | none beyond sign-in |
| `entra version` | none |

See [auth.md](auth.md) for which fields fall on each side of that line.

## Auth

```text
entra auth login [--client-id ID] [--browser] [--directory] [--lifecycle] [--groups] [--licences] [--reports] [--domains] [--policies] [--roles] [--sign-in-methods] [--apps] [--devices] [--groups-write] [--users-write] [--roles-write] [--sign-in-methods-write] [--apps-write] [--apps-consent] [--tenant-id ID] [--scope SCOPE]...
entra auth login --audit [--audit-client-id ID] [--tenant-id ID] [--browser]
entra auth refresh [--directory] [--lifecycle] [--groups] [--licences] [--reports] [--domains] [--policies] [--roles] [--sign-in-methods] [--apps] [--devices] [--groups-write] [--users-write] [--roles-write] [--sign-in-methods-write] [--apps-write] [--apps-consent] [--scope SCOPE]...
entra auth logout [ACCOUNT] [--audit]
entra auth list
entra auth status
entra version
```

Login takes the client ID from `--client-id` or `ENTRA_CLIENT_ID`, and the
tenant ID from `--tenant-id` or `ENTRA_TENANT_ID`. Without them it reuses the
registration saved at an earlier login (see
[auth.md](auth.md#sign-in)), so only the first sign-in needs them. `--directory` requests
`User.Read.All` and `AuditLog.Read.All`. With no scope flags, manager,
reporting-line and sign-in-activity lookups will not work; `--lifecycle`,
`--groups`, `--licences` and `--reports` also bring `User.Read.All`, enough for
manager and reporting-line lookups but not for sign-in activity, which needs
`AuditLog.Read.All` from `--directory`. Sign-in activity additionally requires
an eligible licence and a supported role on the signed-in account.
`--lifecycle` requests `User-LifeCycleInfo.Read.All`, without which Graph
returns every employee leave date as `null`; the signed-in account also needs
Lifecycle Workflows Administrator, Global Reader or Global Administrator.
`--groups` requests `GroupMember.Read.All`, which `user groups` and the
`group` commands need.
`--licences` requests `LicenseAssignment.Read.All`, which `licences list` and a
licence name in `licences holders --sku` need.
`--reports` requests `Reports.Read.All` and `ReportSettings.Read.All`, which the
`reports` commands and `group list --activity` need.
Each of `--lifecycle`, `--groups`, `--licences` and `--reports` also requests
`User.Read.All`.
`--domains` requests `Domain.Read.All` and `Domain-InternalFederation.Read.All`,
which the `domains` commands need, and `--policies` requests `Policy.Read.All`,
which the `policy` commands need. Neither requests `User.Read.All`.
`auth refresh` silently redeems the selected account's stored refresh token.
It only ever adds scopes: with no flags it keeps the stored scope set, and
flags add their scopes to that set once the matching consent has been granted.
To narrow a session, sign in again with `auth login`.

`auth login --audit` makes a second, separate sign-in for the account, through
its own app registration, for the [audit commands](#audit-log-queries). It
requests exactly `offline_access`, `User.Read` and `AuditLogsQuery.Read.All`,
and keeps the refresh token in the macOS keychain behind Touch ID; see
[auth.md](auth.md#the-audit-sign-in). It needs the signed macOS release build
and an everyday sign-in for the same address: `--account` must name a stored
account exactly, else the default account is used. The client ID comes from
`--audit-client-id` or `ENTRA_AUDIT_CLIENT_ID`, else the audit registration
saved at an earlier audit sign-in, never from `--client-id` or
`ENTRA_CLIENT_ID`; `--client-id` on the command line is refused with
`--audit`, and so are the scope flags. The tenant comes from `--tenant-id`,
else the saved audit tenant, else the everyday sign-in's tenant, and must be a
directory ID that matches the everyday sign-in's; an everyday sign-in made
through `common` must first be repeated with `--tenant-id`. A sign-in whose granted
scopes lack `AuditLogsQuery.Read.All` is stored with a warning, because every
narrower audit permission returns empty results without an error.

No everyday `auth login` or `auth refresh` requests an audit scope (any scope
whose name begins with `AuditLogsQuery`), and none uses the audit
registration. An everyday token that arrives with an audit scope anyway, or
is stored with one, is refused with `AuditScopeInEverydayToken`; see
[troubleshooting.md](troubleshooting.md#auditscopeineverydaytoken).

`auth logout` removes both sign-ins of an account; `auth logout --audit`
removes only the audit sign-in. Removing the audit sign-in needs no Touch ID.
A build that cannot reach the protected keychain, such as a source build,
still signs out the everyday account and warns that an audit sign-in it cannot
remove stays in the keychain, to be removed in Keychain Access; with `--audit` it refuses before changing
anything. `auth list` and `auth status` report whether an audit sign-in is
configured from `config.json` alone, so they never raise a Touch ID prompt.

Every `auth` command (except the macOS verification-build `auth keychain-selftest`) and `version` honour `--json`, returning the usual
`{"results": ..., "count": ...}` envelope; `count` is the number of stored
accounts for `auth list` and 1 for the others. With `--wrap-untrusted`, the
display name in `auth login` and `auth status` is marked as untrusted. With
`--plain`, `auth list` prints one row per account and the others print one
`field<TAB>value` line per field of `results`; `auth status` prints
`account`, `displayName`, `expiresAt` and `audit`.

| Command | `results` |
|---|---|
| `auth login` | `{"account", "displayName", "tenantId", "clientId"}`. Sign-in prompts and the `--directory` note go to standard error. |
| `auth login --audit` | `{"account", "audit": true, "scope"}`, where `scope` is the granted scope string, empty when the identity platform reported none. |
| `auth refresh` | `{"account", "expiresAt", "scope"}` |
| `auth logout` | `{"account", "signedOut", "auditSignedOut"}`; `signedOut` is `false` with `--audit`, and `auditSignedOut` says whether an audit sign-in was removed. |
| `auth list` | One `{"email", "display_name", "tenant_id", "client_id", "login_time", "audit"}` per stored account; `audit` says whether an audit sign-in is configured, and `object_id` is added for an account signed in since it was recorded. The table adds an `AUDIT` column. |
| `auth status` | The signed-in account's profile, as `whoami --json` returns it. The envelope adds `"account"`, `"audit"` (whether an audit sign-in is configured) and `"expiresAt"`, the expiry of the access token the check actually used, including a refreshed token that could not be stored; `--results-only` returns the profile alone. |
| `version` | `{"version", "commit", "built"}`; `commit` and `built` are `null` in a local build. |

Account files are keyed by the primary email shown by `entra auth list`, or by
the sign-in name when that email already belongs to a different stored
account, but
`--account` also accepts that identity's sign-in name (user principal name,
UPN) or a proxy address.
Alternate forms are resolved against `/me`; an explicit account pins the
operation to that identity and never enables privilege fallback.

## Licences

```text
entra licences list
entra licences holders --sku <name|sku-id> [--by-company]
```

`licenses` is accepted in place of `licences`.

`licences list` shows each licence the tenant subscribes to: its name
(`skuPartNumber`), its stock-keeping unit (SKU) id, how many are assigned (`consumedUnits`) and how
many are enabled (`prepaidUnits.enabled`), sorted by name. Its rows are
Microsoft's licence catalogue, not text anyone in the directory can edit, so
`--wrap-untrusted` leaves them as they are.

`licences holders` lists every user who holds the licence, with name, sign-in
name, company and department; `--json` gives the same records as `user list`.
Disabled accounts and guests who hold the licence are included, because they
still hold an assignment. `--sku` takes the name shown by `licences list`, in
any case and ignoring any character outside printable ASCII, or the SKU id.
An id is used as given, without reading the tenant's licences, so it needs
only `User.Read.All`; an id the tenant does not use returns no holders rather
than an error. A name shared by two different SKU
ids is refused; pass the id instead.

`--by-company` replaces the list with one row per `companyName` and the number
of holders, largest first. Holders with no company are counted together, shown
as `(not set)` in a table and `null` in JSON
(`{"company": null, "holders": N}`). With `--json`, `count` is the number of
rows. A holder count is an assignment count, not a measure of use.

`licences` commands run as one account: the default, or the one named with
`--account`. Unlike `user` and `group` commands, a refusal does not move on to another
signed-in account; the error for the default account says to pass
`--account`.

## Reports

```text
entra reports copilot-usage [--period D7|D28|D90|D180] [--by-company]
entra reports copilot-summary [--period D7|D28|D90|D180]
entra reports copilot-trend [--period D7|D28|D90|D180]
entra reports settings
```

These read Microsoft 365 Copilot usage reports. `--period` is the number of
days the report covers, ending on the report date, and defaults to `D28`.
Microsoft refreshes the reports about once a day, a day or two behind.

`copilot-usage` lists one row per person in the report, with name, sign-in
name, company, last active date, active days and prompts in the period, most
prompts first. The report covers people who hold, or recently held, a
Microsoft 365 Copilot licence; unlicensed Copilot Chat use is not in it.
Company comes from the directory, matched by sign-in name, so the command also
reads every user's `companyName` and `department`. `--json` adds department,
prompts in Copilot Chat (work and web) and each app's last active date
(`lastActivityByApp`, keyed as Graph names the app).

`--by-company` replaces the list with one row per company: people in the
report, how many were active on at least one day, their prompts, and prompts
per active person. People with no company are counted together as `(not set)`
in a table and `null` in JSON. Counts of people are not licence counts: the
report can include someone whose licence was removed during the period.

`copilot-summary` shows active and enabled users per Copilot app, with the
total and average prompts in table output. `copilot-trend` shows each day's
active and enabled users and prompts, oldest first. With `--json`,
`copilot-summary` passes Graph's record through unchanged, and `copilot-trend`
gives Graph's daily records, oldest first.

`settings` shows whether the tenant conceals names in usage reports (Microsoft
365 admin center: Settings > Org settings > Services > Reports). When it does,
the report carries opaque codes instead of names and addresses, so rows cannot
be matched to the directory: `copilot-usage` leaves company empty and
`--by-company` is refused.

The report routes are read from Graph's beta endpoint, because v1.0 serves
them only as comma-separated values (CSV). Like `licences`, `reports` commands
run as one account and
do not move to another on a refusal.

## MFA registration

```text
entra mfa registration [--not-registered] [--user-type member|guest] [--admins]
entra mfa registration <upn|email|id|name>
```

This reads Microsoft's authentication methods registration report: one row
per enabled user, with name, sign-in name, user type, whether they hold an
administrator role, whether they registered a multifactor authentication
(MFA) method in Entra ID (`REGISTERED`), whether policy lets them use it
(`CAPABLE`), the methods they registered, the method the system prefers and
when Microsoft last updated the row. Rows are ordered by sign-in name.

Not registered does not mean a person signs in without MFA. Users on a domain
federated to another identity provider can complete MFA there and never
register a method in Entra ID; `entra domains federation` shows whether Entra
ID accepts that MFA.

`--not-registered` is sent to Graph as a filter. `--user-type` and `--admins`
are applied after the report is read, because Graph does not document them as
filters. The filters cannot be combined with one person. The report leaves out
disabled accounts, and Microsoft updates it within about 36 hours, so a person
it has no row for gets an error saying so.

A name is resolved as in `user get`. `--json` keeps Graph's whole object for
each row under `raw`.

## MFA coverage

```text
entra mfa coverage [--gaps-only]
```

This joins the registration report, the tenant's domains and their federation
settings, Security Defaults and Conditional Access policies into one row per
enabled user, with a `CLASS` saying whether and why the user can sign in
without MFA:

| Class | Meaning |
|---|---|
| `registered` | The registration report's `methodsRegistered` holds one of these MFA methods: Microsoft Authenticator, a software or hardware one-time passcode, a passkey or FIDO2 key, Windows Hello for Business, Platform Credential for macOS, or a phone. Email, security questions and app passwords cannot satisfy MFA and do not count. A Temporary Access Pass can, but it is a time-limited credential for getting a user registered, so it is left out. A user whose only other methods are ones `entra` does not recognise, such as one Microsoft adds later, is `coverage-unknown`, and `NOTE` names the method. `isMfaRegistered` is not used, because a live tenant reported it false for every member, including members with these methods. Policies are not checked for these users, so a registered user may still sign in without MFA where no policy asks for it |
| `federated-idp-mfa` | Not registered; Security Defaults or a counted policy requires MFA, and the user's domain, or its nearest parent, is federated with `federatedIdpMfaBehavior` `acceptIfMfaDoneByFederatedIdp` (Entra ID accepts MFA the provider did, and asks for its own otherwise) or `enforceMfaByFederatedIdp` (Entra ID sends the sign-in back to the provider for MFA) |
| `federated-entra-mfa-unregistered` | Not registered; Security Defaults or a counted policy requires MFA, but the federated domain's `federatedIdpMfaBehavior` is `rejectMfaByFederatedIdp`, so Entra ID asks for a method the user does not have |
| `managed-security-defaults` | Not registered; Security Defaults is on |
| `managed-policy-covered` | Not registered; an enabled policy that counts requires MFA for the user |
| `managed-uncovered` | Not registered; neither Security Defaults nor a counted policy requires MFA for the user. A federated user lands here too, whatever `federatedIdpMfaBehavior` says; `NOTE` says partial policies and the provider's own policy may still require MFA, and `MFA BEHAVIOUR` still shows the setting |
| `coverage-unknown` | Could not be decided, and `NOTE` says why: a federated domain with no settings or an unset `federatedIdpMfaBehavior` (Entra ID then follows the legacy `SupportsMfa` setting, which Graph does not show), group or role members that could not be read, a guest selection, a report row without a `methodsRegistered` list or with only methods `entra` does not recognise, or Security Defaults not reported |
| `guest-security-defaults`, `guest-policy-covered`, `guest-uncovered`, `guest-coverage-unknown` | The same split for guests, whose home tenant may satisfy MFA |

`federatedIdpMfaBehavior` decides who performs MFA once Entra ID requires it,
not whether it does, so a federated user is first checked against Security
Defaults and the policies like anyone else; the federated classes apply only
when that check finds a requirement.

This is not a Conditional Access evaluation. A policy counts only when it is
enabled, cannot be met without MFA (an `OR` with another control can be, and
a grant with no operator is read as `OR`), targets all or Office 365
applications with no excluded application and no application filter, targets
`all` client app types or
lists every one (browser, mobile and desktop, Exchange ActiveSync and other
clients), and has no
location, platform, risk, device or authentication flow condition. Other
enabled MFA policies that apply to the user are counted as partial in the
`POLICIES` column. A guest or external user type selection makes the coverage
of an external user, or of a user whose type the report does not give as
member, unknown. A member without `#EXT#` in its sign-in name is treated as
internal. An internal account converted to B2B collaboration keeps both, and
the report cannot tell it apart, so when a counted policy selects external
types that members can have, such as B2B collaboration members, the summary
says so once.
Report-only policies never count. Use the Conditional Access What If tool for
a definitive answer on one user.

An exclusion wins over an inclusion. Groups are resolved through their
transitive members, and directory roles through active assignments scoped to
the whole tenant, including role-assignable groups; Conditional Access ignores
roles scoped to an administrative unit. Eligible Privileged Identity
Management assignments are not read. Without `GroupMember.Read.All` or
`RoleManagement.Read.Directory` a `notice:` names the missing permission, and
users who depend on that membership are `coverage-unknown`. When the sign-in
lacks the group permission, a refused group read is not repeated for later
groups or roles. When the sign-in holds it, or another group read has
succeeded, a refusal concerns that group alone, such as hidden membership,
which needs `Member.Read.Hidden`; entra does not request it. When some of a
role's groups cannot be read, users known to hold the role still count. A role
holder that Graph reports only as a directory object is read as a possible
group.

After choosing the account, and before reading any report, domain or policy,
the command checks the token's granted scopes and names every missing
required permission, with the error code `MissingScopes`. A sign-in whose
stored scope list is empty is not checked. The suggested `auth refresh`
commands need the same `--account` if one was passed. It runs under one account and does not
move to another on a refusal. `--gaps-only` keeps `managed-uncovered`,
`guest-uncovered` and the unknown classes. An unregistered user whom Entra ID
requires MFA for, whether `managed-policy-covered` or
`federated-entra-mfa-unregistered`, is sent to register a method at sign-in,
so whoever signs in first with the password registers it; neither class is a
gap here, but both are listed. Counts per
class, the counted and report-only policy ids, and the caveats above go to
stderr in table and plain output; `--json` puts them under `summary` beside
`results` and `count`, and `--results-only` leaves them out.

## Domains and federation

```text
entra domains list
entra domains federation [DOMAIN]
```

`domains list` shows each domain, whether it is verified, whether it is the
default, and its authentication type: `Managed` domains sign in to Entra ID
directly, `Federated` ones through another identity provider.

`domains federation` reads the federation settings of every federated domain,
or of the one named. Each row shows the identity provider's issuer, the
preferred protocol, the host of the passive sign-in address, the prompt-login
behaviour and `federatedIdpMfaBehavior`:

| Value | Entra ID's handling of the provider's MFA |
|---|---|
| `acceptIfMfaDoneByFederatedIdp` | Accepted; if the provider did none, Entra ID asks for its own |
| `enforceMfaByFederatedIdp` | Accepted; if the provider did none, the user is sent back to the provider |
| `rejectMfaByFederatedIdp` | Never accepted; Entra ID always asks for its own MFA |
| `(unset)` | Entra ID follows the older `SupportsMfa` setting, which Graph does not show; with neither set it accepts the provider's MFA |

A federated domain for which Graph returns no settings, such as a subdomain
federated through its root domain, is listed with empty fields; naming such a
domain is an error. `--json` keeps Graph's whole object under `raw`, which is
`null` when Graph returned none.

## Conditional Access and Security Defaults

```text
entra policy conditional-access [--state enabled|disabled|report-only] [--requires-mfa]
entra policy security-defaults
```

`policy conditional-access` lists every Conditional Access policy by name,
with its state, whom it includes and excludes, the applications it targets,
the client app types and its grant controls. `INCLUDES` and `EXCLUDES` show
`All`, `None` or `GuestsOrExternalUsers` as Graph stores them, then counts of
named users, groups and roles; a policy for workload identities also shows
`ServicePrincipalsInMyTenant`, a count of service principals or a service
principal filter. `APPLICATIONS` names application groups such
as `All`, `Office365` or `MicrosoftAdminPortals`, counts application ids and
authentication contexts, lists user actions and notes an application filter,
with exclusions in brackets. `GRANT` joins the controls with the policy's
`AND` or `OR`, naming an authentication strength by its display name.
`CONDITIONS` names any locations, platforms, sign-in, user, service principal
or insider risk, devices or authentication flows condition that limits when
the policy applies; such a policy requires its grant controls only when they
match.

`--requires-mfa` keeps policies whose grant controls include `mfa`, or an
authentication strength whose `requirementsSatisfied` is `mfa`. A policy that
joins MFA to another control with `OR` can be met without MFA, and one with
`CONDITIONS` requires MFA only when they match. The listing
describes policies; it does not evaluate them for a person, which the
Conditional Access What If tool in the Entra admin center does. `--json` keeps
each policy's whole Graph object under `raw`.

`policy security-defaults` shows whether Security Defaults is enabled.

Like `licences`, the `mfa`, `domains` and `policy` commands run as one account
and do not move to another on a refusal.

## Audit log queries

```text
entra audit query create (--from TIME --to TIME | --days N)
                         [--operation NAME]... [--record-type TYPE]...
                         [--user SIGN-IN-NAME]... [--ip ADDRESS]... [--object-id ID]...
                         [--keyword TEXT] [--preset ediscovery] [--name TEXT]
entra audit query list
entra audit query get QUERY-ID [--wait] [--wait-timeout MINUTES]
entra audit records QUERY-ID [--jsonl | --count-by operation|user|record-type]
```

These query the Microsoft 365 unified audit log through Microsoft Graph. They
need the audit sign-in from `entra auth login --audit`
([auth.md](auth.md#the-audit-sign-in)), so they run only from the signed
macOS release build, and each command asks for Touch ID once, so
`--no-input` refuses them. They use the default account, or the one named by
`--account` matched exactly against the stored accounts, and never move to
another account. Without `--account` they refuse to choose when the
configured default has no stored sign-in, or when several accounts are
stored and none is the default.

A query runs in the background, often for half an hour or more, so the work
takes three steps: `create` submits a query and prints its id, `get --wait`
waits for it, and `records` reads its records. A stopped session
resumes from the id.

**`create`** sends one request that adds a query object to the tenant. It
counts against the tenant's limit on submissions in a rolling 24 hours, is
itself audited, and cannot be deleted. `--no-write` refuses it before
sign-in. Arguments are checked first:

- The range is `--from` and `--to`, each an RFC 3339 time with an offset
  (`2026-11-01T09:00:00Z`, `2026-11-01T10:00:00+01:00`) or a date read as
  midnight UTC (`2026-11-01`), with `--from` before `--to`. Or it is
  `--days N`, the N days ending now, from 1 to 365.
- `--record-type` is one of the 506 audit record types in Graph's v1.0
  service metadata, typed in any case and sent in the metadata's spelling,
  such as `Discovery` or `ExchangeAdmin`. Microsoft's
  [request documentation](https://learn.microsoft.com/en-us/graph/api/security-auditcoreroot-post-auditlogqueries?view=graph-rest-1.0#request-body)
  lists 248 of them in camelCase (`discovery`); both spellings name the same
  type. A query filtered on `Discovery` and `AeD` returned the same number
  of records as an earlier one filtered on `discovery` and `aeD`.
- `--user` is a sign-in name, `--ip` an IPv4 or IPv6 address. `--operation`
  (up to 128 characters), `--object-id` (up to 400), `--keyword` and `--name`
  are printable text.
- Each flag becomes one of Graph's query filters, and Graph decides how they
  combine; Microsoft's documentation does not say.
- An error about a filter value names the flag and the value's position,
  never the value, because filter values are directory data. An argument
  error from the parser does not repeat the arguments either; write a value
  that begins with `-` as `--keyword=-value`. `--verbose` logs each filter's
  name and number of values only.
- Times keep fractional seconds, to the nanosecond.

`--preset ediscovery` adds the `Discovery` and `AeD` record types, which hold
the activity of Microsoft Purview eDiscovery: cases, searches, statistics,
samples and exports. Further `--record-type` values are added to them, and
`--operation` values are sent as an operation filter beside them. The audit log
records who requested an export and who opened its status, not who fetched
the file.

The query's name is `--name`, or `entra` and the UTC time, followed by a
random suffix. The request is sent once. If its answer is lost (no answer, a
timeout, a 5xx status or an unreadable reply), `create` lists the queries once
and looks for that exact name. Found, it prints the query; not found, it fails
with `AuditQueryOutcomeUnknown` and the name to look for later. It never sends
the request again. A 429 means the tenant reached its limit on submissions or
on queries running at once; nothing was created, and the error gives any wait
Graph asked for.

**`list`** shows every query in the tenant, with id, name, status and range.
Graph records neither who created a query nor when.

**`get`** shows one query's status and filters, the approximate number of
records once it has run, and whether it passed its record limit. Without
`--wait` it succeeds whatever the status. With `--wait` it reads the status
every 30 seconds and prints each change on stderr. It succeeds on
`succeeded`, and fails with `AuditQueryFailed`, `AuditQueryCancelled`,
`AuditQueryStatusUnknown` or, after `--wait-timeout` minutes (default 60, at
most 240), `AuditQueryWaitTimeout`. The access token is not renewed while
waiting, because that would ask for Touch ID again; if it expires, the error
says to run `get --wait` again.

Names and filters of queries are text that other administrators typed. Tables
sanitise them, and `--json --wrap-untrusted` wraps every one except the id,
status, times and record types.

**`records`** reads the records of a query that has succeeded. It reads the
query first: `notStarted` or `running` fails with `AuditQueryNotFinished`,
which names `get --wait`, and `failed`, `cancelled` or an unknown status
fails as `get --wait` does. No record is read in either case. The records
arrive in pages. Graph documents no page size; in one live read, full pages
held 1,000 records and the last page fewer, each 2.3 to 2.9 MB. `--verbose` logs each page's record
count and size.

- The **table** shows each record's time, user, operation, record type and
  client IP address. The user is the sign-in name, or Graph's user id when a
  record has none. The client IP address comes from `auditData.ClientIP`
  when the top-level `clientIp` is empty, as it is on eDiscovery records.
  `--plain` prints the same columns as tab-separated rows, and `--select`
  picks among them.
- **`--json`** prints Graph's records whole, in the `{results, count}`
  envelope, with `recordCountLimitExceeded` beside them.
- The table, `--plain` and `--json` hold every record until the last page is
  read, so if a page fails they print only the error, and they stop with
  `AuditRecordsTooLarge` past 100,000 records, or for `--json` past 256 MiB of
  responses. Parsed JSON takes a few times its raw size in memory, so 256 MiB
  keeps a large read near 1 GiB.
- **`--jsonl`** writes one Graph record per line as each page arrives, with
  no size limit. If a later page fails, the lines already written are
  complete, the error on stderr says how many, and the command exits 1. It
  cannot be combined with `--json`, `--plain`, `--select` or
  `--results-only`, including when they come from their environment
  variables.
- **`--count-by operation|user|record-type`** reads every record and prints
  only how many records have each value, largest first. It prints nothing
  if a page fails, and cannot be combined with `--jsonl`.

When the query passed its record limit, so its records are not all that
match, every mode says so: a `WARNING:` line before a table, a `notice:` on
stderr for `--plain`, `--jsonl` and `--results-only`, and
`recordCountLimitExceeded: true` in the JSON envelope.

The access token is read once and not renewed, because renewing it would ask
for Touch ID again. A read that outlasts it fails with the HTTP 401 status
and says to run `records` again.

Records hold text other people typed, such as case names, search queries and
file names. Tables and `--plain` remove control and invisible characters from
it. With `--wrap-untrusted`, `--json` and `--jsonl` wrap every non-empty
string under `auditData`, and `objectId` and `userPrincipalName`; `--jsonl`
writes the notice that explains the markers to stderr, because it has no envelope.
`--count-by user` wraps each user. Errors never quote a record: a failed
page keeps its HTTP status and Graph code but not Graph's message, and
`--verbose` logs each page's path without its paging state.

| Command | JSON result |
|---|---|
| `audit query create` | The created query, as `get` returns it |
| `audit query list` | One query object per query |
| `audit query get` | `{"id", "displayName", "status", "filterStartDateTime", "filterEndDateTime", "recordTypeFilters", "operationFilters", "userPrincipalNameFilters", "ipAddressFilters", "objectIdFilters", "serviceFilters", "administrativeUnitIdFilters", "keywordFilter", "approximateReturnedRecordCount", "isRecordCountLimitExceeded", "recordCountLimit"}` |
| `audit records` | Graph's audit records unchanged: `id`, `createdDateTime`, `userPrincipalName`, `userId`, `userType`, `operation`, `auditLogRecordType`, `service`, `clientIp`, `objectId`, `organizationId`, `administrativeUnits` and `auditData` |
| `audit records --count-by` | `{"operation" \| "user" \| "recordType", "records"}` per value |

## User lookups

```text
entra whoami
entra user get <upn|email|id|name> [--all] [--group GROUP]... [--sign-in-activity]
entra user get --jsonl [<upn|email|id|name>...] [--stdin]
entra user manager <upn|email|id|name>
entra user reports <upn|email|id|name>
entra user chain <upn|email|id|name> [--depth 10]
entra user groups <upn|email|id|name> [--kind KIND]
entra user search <query> [-n 25]
```

Any of a person's sign-in name, primary email address or object id is accepted.
A direct lookup that misses is retried as a search over `mail`,
`userPrincipalName` and `proxyAddresses`, so either address form works. Deep reads recognise an
address-shaped key and resolve it before requesting attributes, because Graph
requires an immutable object id for some projections such as
`signInActivity`. Callers never need to resolve or paste that id themselves.

A key with no `@` that is not an object id can only be a name, because every
sign-in name contains `@`. `entra` looks for people whose display name or
surname starts with it. Unlike `user search`, it does not match mail or sign-in
name prefixes, so a short key cannot single out someone by an address such as
`announcements@`. The rules depend on the output format:

- **Table output** (the default) uses the one person found and opens with a
  `WARNING:` line naming them. The warning is stronger when the key only starts
  that person's name: `"Sam"` can find Samantha Jones when the Sam you meant
  has left.
  When the command is retried with another account, the warning is printed
  again only if that account finds someone else, or matches the same person
  differently.
- **`--json` and `--plain`** accept only an exact display name or surname,
  ignoring case, because scripts do not read warnings. A key that only starts
  someone's name fails with the error code `InexactNameMatch`, which names the
  person it would have matched. An exact match adds
  `"lookup": {"key": ..., "matchedBy": "exactName", "id": ...}` to the
  `{results, count}` envelope and writes a `notice:` line to standard error.
  Plain output, `--results-only` and deep `user get --all/--group` output have
  no envelope, so there the notice on standard error is the only sign.

A guest is marked `(guest)` wherever a name lookup names the people it found,
and an account that cannot sign in `(disabled)`. An exact name chooses a
disabled account over a colleague with a longer name, so look for the mark.

If the name matches more than one person, an administrator account named
after another match, such as "Alex Smith Admin" beside "Alex Smith", is set
aside first, unless its surname is Admin. A choice is made only when no more
than 25 people matched, so that every match was read. If one person is left, or exactly one of those left has the exact
display name, that person is chosen (a surname alone never chooses); the warning or notice names
the matches set aside, and `lookup` adds `"setAside"` with their count.
Otherwise the command fails with the code `AmbiguousUser` and lists up to five
of them. For
an audit or a leaver check, pass full addresses or object ids, not names.

The summary record's `--json` output is wrapped in the `{results, count}`
envelope, so read a field as `.results.mail`, or add `--results-only` to get
the record alone:

```bash
entra user get jane.doe@example.com --json | jq -r .results.mail
entra user get jane.doe@example.com --json --results-only | jq -r .mail
```

### Several people at once

```bash
entra user get --jsonl a@example.com b@example.com
entra user get --jsonl --stdin < addresses.txt
```

`--jsonl` looks up each key given as an argument and, with `--stdin`, each
non-blank line of standard input, in order, and writes one JSON line per
input:

```json
{"input":"a@example.com","result":{"id":"...","displayName":"...","mail":"..."}}
{"input":"b@example.com","error":{"code":"ResourceNotFound","status":404,"message":"..."}}
```

`result` is the summary record that `user get --json --results-only` prints.
With `--wrap-untrusted`, an error line's `message` is wrapped whole, because
it can quote the names of the people a key matched.
A name follows the `--json` rules: it must match a display name or surname
exactly, writes a `notice:` to standard error, and adds `lookup` to its line.
Several matches follow the same choice as a single name lookup. An input that
matches nobody (`ResourceNotFound`), several people with no clear choice
(`AmbiguousUser`) or only a name prefix (`InexactNameMatch`), or that is not a
valid key (`InvalidKey`), or that Graph rejects with HTTP 400 (such as a
sign-in name starting with `$`), gets an error line that keeps Graph's code
and status, and the batch goes on. Any other
failure, such as a refusal or a network error, stops the batch: the lines
already written are complete, and the error on standard error says which input
it stopped at. Each line is flushed as it is written.

The exit code is 0 when every input succeeded and 1 when any failed. Several
keys and `--stdin` need `--jsonl`, and `--jsonl` cannot be combined with
`--json`, `--plain`, `--select`, `--results-only`, `--all`, `--group` or
`--sign-in-activity`; `ENTRA_JSON` counts as `--json`. A batch runs under one
account, the default or `--account`, and does not move to another on a
refusal. It takes at most 10,000 inputs and refuses a standard input line
longer than 4,096 bytes before signing in. A batch in which every input is
empty, too long or holds a control character writes its `InvalidKey` lines
without signing in. `--wrap-untrusted` wraps each
record's free text with one marker for the run and writes its notice to
standard error.

`user get` prints every alias and marks which is primary, which is how to establish
whether two addresses are one mailbox or two. Mailbox addresses
(`proxyAddresses`) and other addresses (`otherMails`) are listed separately,
because the second kind usually delivers somewhere else entirely. Entra has no
`primaryEmail`/`secondaryEmail` pair; see [auth.md](auth.md#there-is-no-primaryemail-or-secondaryemail).

`user manager` goes one level up and `user reports` one level down: it lists
direct reports only. `user chain` walks upwards from the named person, stopping
at the top of the line, at `--depth`, or on a cycle. `--depth` counts the
starting person, who is the first entry, so `--depth 1` shows only them;
`--depth 0` means the default of 10. No command walks the tree downwards; to
build one, export everyone with `entra user list --manager --json`. Directories do contain cycles: somebody
recorded as their own manager, or a pair pointing at each other.

`user search` matches a prefix of display name, mail, sign-in name or surname.
`-n` sets the most results to show; more than 999 are read in pages.

A distribution list or other group is not a user, so `user get` and
`user search` never find one. When `user get` finds no one for an
address in table output, a second line on standard error names
`entra group get`; JSON and plain errors are unchanged. When `user search` finds no one in table output, a line on
standard error names `entra group search`.

### Group memberships

`user groups` lists every group the person belongs to, including those they
reach only through another group. Each row gives the group's name, mail
address, kind, source and membership:

| Column | Values |
|---|---|
| `KIND` | `distribution` (a distribution list), `mail-security` (a mail-enabled security group), `m365` (a Microsoft 365 group), `security`, or `other` |
| `SOURCE` | `on-premises` when the group is synchronised from on-premises Active Directory, otherwise `cloud` |
| `MEMBERSHIP` | `direct`, or `nested` when the person belongs through another group |

Direct memberships come first. `--kind` keeps one kind, so
`--kind distribution` lists only distribution lists.

The source column says where the group is administered. A group synchronised
from on-premises Active Directory is read-only in Entra and Exchange Online,
so its membership has to change in the on-premises directory. Removing a
nested membership means removing the group that carries it, or the person
from that group.

Two kinds of group never appear. Exchange dynamic distribution groups are
Exchange objects with no Entra record, and an on-premises group outside the
synchronisation scope never reaches Entra at all.

Without `GroupMember.Read.All`, Graph returns each group stripped to its id
instead of refusing. `user groups` reports that as a permission error rather
than printing a list of nameless groups.

### Deep inspection

`user get` has two modes. By default it prints a curated summary. With
`--all` it requests the attributes of every attribute group below except
`signinactivity`. With `--json` it returns them as unmapped Graph JSON:

```bash
entra user get someone@example.com --all --json
```

Returning Graph's record unmapped is deliberate. Flattening it into a struct
would silently drop any attribute this tool has no field for, and would lose
the nested shape of `employeeOrgData`, `onPremisesExtensionAttributes` and
`signInActivity`.

Graph's `/users/{key}` route accepts a sign-in name or object id, not every
deliverable email address, and some attribute combinations work only with an
object id. For a deep read, `entra` resolves any email/UPN-shaped input first
and fetches attributes by object id. A real miss is reported in those terms
instead of repeating Graph's ambiguous “reference-property objects are not
present” message.

Attributes are organised into groups, and `--group` fetches only what you need:

| Group | Contains |
|---|---|
| `identity` | Names, sign-in name, object id, user type, security identifier |
| `addresses` | `mail`, `otherMails`, `proxyAddresses`, `imAddresses`, phone numbers |
| `organisation` | Job title, department, company, employee id and type, hire and leave dates (the leave date needs `--lifecycle`, see [auth.md](auth.md)) |
| `location` | Street address through to usage and data-residency location |
| `account` | Enabled state, created and deleted timestamps, creation type, guest state |
| `credentials` | Last password change, password policies, token validity cut-offs |
| `onpremises` | Everything synchronised from on-premises Active Directory |
| `signinactivity` | Last sign-in (needs `AuditLog.Read.All`, see [auth.md](auth.md)) |

```bash
entra user get someone@example.com --group addresses --group onpremises --json
entra user get someone@example.com --all --sign-in-activity
```

Used without `--all` or `--group`, `--sign-in-activity` is a focused view:

```bash
entra user get someone@example.com --sign-in-activity
```

It reports the last successful authentication, last interactive attempt and
last non-interactive authentication. Each row retains Entra's raw RFC 3339
timestamp and request id and adds both an exact age in seconds and a compact
human-readable age. The interactive value is an **attempt**, not proof of a
successful login; use `lastSuccessfulSignInDateTime` for that claim. JSON keeps
the original `signInActivity` object and adds `observedAt` and
`signInActivityAge` alongside it.

An unknown group name is rejected before the tool authenticates, and the error
lists the valid ones.

Navigation properties (`manager`, `directReports`, `memberOf` and the like)
are relationships rather than attributes and are not part of these groups.
Graph rejects a `$select` mixing the two. They have their own commands.

## Groups

```text
entra group get <email|id>
entra group members <email|id> [--type user|group|contact|device|service-principal|other]
entra group owners <email|id>
entra group search <text> [-n 25]
entra group list [--kind distribution|mail-security|m365|security|other]
                 [--source cloud|on-premises] [--flagged] [--finding <finding>]...
                 [--activity]
```

These commands read groups of every kind: distribution lists, mail-enabled
security groups, Microsoft 365 groups and security groups. They use the
`--groups` sign-in (`GroupMember.Read.All`) and, like the user commands, retry
a refused command with each other account signed in to the same directory
unless `--account` is given.

`get`, `members` and `owners` take the group's primary email address, any of
its aliases, or its object id. An address is matched against `mail` and every
Simple Mail Transfer Protocol (SMTP) proxy address, so `list@example.com` finds a list whose primary address
is `List@example.net`. Group names are not unique, so a name is refused before
sign-in; find the group with `group search "<start of name>"` and pass its
address or id. An
address held by two groups fails with `AmbiguousGroup`; no match fails with
`ResourceNotFound`.

`group get` prints the name, primary address, object id, `KIND` and managed
location (the same values as `user groups`), on-premises account name, creation
time, description, and every address the group answers at, each labelled
`primary`, `alias` or by its other address type.

`group members` lists the members Graph returns, including those that belong
only through a nested group:

| Column | Values |
|---|---|
| `NAME` | Display name |
| `EMAIL` | Primary mail, or the sign-in name when there is none |
| `TYPE` | `user`, `group`, `contact`, `device`, `service-principal` or `other` |
| `MEMBERSHIP` | `direct`, `nested` through another group, or `unknown` (see below) |
| `ID` | Object id |

Direct members come first, then nested ones, each ordered by name. `--type`
keeps one type. When Graph returns none, a table prints
`Graph returned no members for <name>.`, or
`Graph returned no members of type <type> for <name>.` when `--type` removed
every row; JSON gives an empty list with `count` 0.

The member and owner lists are read as advanced queries (`$count=true` with
`ConsistencyLevel: eventual`). Graph's default lists leave out service
principals: a group whose 25 members were all service principals came back
empty that way, and complete as an advanced query. Graph answers an advanced
query from an index that can lag a recent change by a few minutes. `unknown`
remains for a member found only among the transitive members whose path
Graph did not show.

Graph returns contacts, devices and service principals with only their type
and object id unless the sign-in may read that kind of object. Those rows have
an empty `NAME`, and a `notice:` on standard error counts them and names
`OrgContact.Read.All`, `Device.Read.All` and `Application.Read.All`, which
would let Graph return their names. The sign-in flags for `group` commands
do not request those; `--devices` and `--apps` request the last two for
their own commands. A person or
group without a name means the token lacks `User.Read.All` or
`GroupMember.Read.All`, and is reported as a permission error.

`group owners` lists the owners Graph returns for the group, with the columns
above except `MEMBERSHIP`. An empty list prints
`Graph returned no owners for <name>.`, which is not proof that the group has
no owner. Microsoft documents that owner data is not available for some
groups, including distribution lists and groups synchronised from on-premises,
whose owner is Active Directory's `managedBy` attribute, which Entra does not
hold. A service principal that owns a group is listed, without a name unless
the sign-in has `Application.Read.All`.

`group search` matches a prefix of the display name, primary mail or any SMTP
alias, case ignored, and lists up to `-n` groups with `NAME`, `EMAIL`, `KIND`,
`SOURCE` and `ID`. A security group with no mail address can be passed to the
other commands by its `ID`.

In JSON, a member or owner who is a person also carries `accountEnabled` and
`userType` (`Member` or `Guest`). Other objects have neither field.

`group list` lists every group in the directory with `NAME`, `EMAIL`, `KIND`,
`SOURCE`, `OWNERS`, `MEMBERS`, `CREATED`, `FINDINGS` and `ID`, ordered by
name. A finding marks a group managed in the cloud as a candidate for
pruning:

| Finding | Meaning |
|---|---|
| `no-owner` | Graph returned no owner |
| `no-enabled-owner` | Every owner is a person whose account is disabled |
| `no-members` | The group has no direct member |
| `no-enabled-member` | Every direct member is a person whose account is disabled |

A finding is a fact about the directory, not proof that the group is unused:
it may still grant access to an application, a site or a licence. Groups
synchronised from on-premises Active Directory are listed without findings,
because they are changed there. Distribution lists and mail-enabled security
groups get no owner finding, because Exchange keeps their owners. A service
principal that owns a group is counted as an owner.

`--flagged` keeps the groups with any finding, and `--finding`, which
repeats, those with any of the findings named. `--kind` and `--source` narrow
the list as well.

After listing the groups, the command reads the owners and the direct
members of each cloud group, up to two requests a group and eight groups at a
time, and prints no row until the last one is read. Allow roughly ten minutes
for 10,000 cloud groups. `--kind` is applied before those reads and shortens
the run. So does `--finding` when it names only owner findings, or only member
findings: the other is then not read, its count shows `-` (`null` in JSON), and
`FINDINGS` leaves out what was not looked at. `--finding no-owner` also reads
nothing of a distribution list or mail-enabled security group. `--source cloud`
and `--flagged` save nothing: groups managed on premises are never read one by
one, and `--flagged` needs both. Owners are read only for security and Microsoft 365
groups, and nothing more is read of a group managed on premises; a count that
was not read shows `-`. When Graph refuses to show the owners or members of
some groups, as for a group with hidden membership, those groups keep their
row with `-` and a `notice:` on standard error names them. When it shows none,
the command fails.

The counts are Graph's own and exact. The reads are advanced queries
(`$count=true` with `ConsistencyLevel: eventual`), because only those count
and return the service principals among a group's members. Graph answers
them from an index that can lag a recent change by a few minutes. Enabled and
disabled people are told apart among the first 100 owners and the first 100
members, so a larger group never gets a `no-enabled-owner` or
`no-enabled-member` finding. `MEMBERS` counts direct members only, and a
nested group counts as one member.

`--activity` adds a `LAST ACTIVITY` column after `CREATED`: the day each
Microsoft 365 group was last active, from Microsoft's usage report for the last
180 days. `none` means that the report has the group and gives no date; `-`
means that the report does not have it, as for every other kind of group.
Microsoft counts mail to the group, files and pages in its SharePoint site, and
Yammer messages. It does not say that Teams messages count towards the date, so
an old one is not proof that a team is unused. The report lags by some days.
The activity is not a finding and changes none. `--activity` needs
`Reports.Read.All`, from `entra auth refresh --reports`, and a role such as
Reports Reader. The report is read first, so a refusal comes before the other
reads. When the directory has Microsoft 365 groups and the report has rows but
none for them, the command reads the setting that `entra reports settings` shows,
which needs `ReportSettings.Read.All`, also from `--reports`. It fails when
names are concealed or the setting cannot be read. When names are shown, or the
report holds no groups at all, as in a new tenant, a `notice:` on standard error
says so and no activity is shown. `--activity` is refused with a `--kind` other than `m365`.

In JSON each row holds `id`, `displayName`, `mail`, `kind`, `source`,
`createdDateTime`, `renewedDateTime`, `expirationDateTime`, `dynamic` (the
membership follows a rule), `roleAssignable`, `team` (a Microsoft Teams team
is attached), `licences` (how many licences the group assigns), `owners`,
`members` and `findings`. `owners` and `members` are objects with `count`,
`listed` (how many of them the other numbers describe), `enabledUsers`,
`disabledUsers`, `guests`, `groups` and `other` (service principals, devices
and contacts), or `null` when they were not read. With `--activity` each row
also holds `activity`: an object with `lastActivityDate` (`null` when the
report gives no date) and `reportRefreshDate`, the latest day the report
covers, or `null` when the report does not have the group. The rows are
derived and carry no `raw`.

`--wrap-untrusted` wraps group names, descriptions, member names and owner
names in JSON.

### Changing groups

```text
entra group create --name NAME [--description TEXT] [--mail-nickname ALIAS]
                   [--m365] [--owner USER] [--yes] [--dry-run]
entra group update <email|id> [--name NAME] [--description TEXT] [--yes] [--dry-run]
entra group add-member <email|id> <member> [--yes] [--dry-run]
entra group add-owner <email|id> <owner> [--yes] [--dry-run]
entra group remove-member <email|id> <member> [--yes] [--dry-run]
entra group remove-owner <email|id> <owner> [--yes] [--dry-run]
entra group delete <email|id> [--yes] [--dry-run]
entra group restore <id> [--yes] [--dry-run]
entra group deleted
```

Every command here but `deleted` changes the directory. They need
`Group.ReadWrite.All`, which a sign-in holds only after
`entra auth refresh --groups-write`; see
[auth.md](auth.md#permissions-that-change-the-directory). They run under one
account, the default or `--account`, and are never retried with another.
[Changing the directory](#changing-the-directory) describes what every
change command shares.

`create` makes a security group with assigned membership, or with `--m365` a
Microsoft 365 group, which also gets a mailbox and a SharePoint site.
`--owner` names its first owner; without one the group may start with no
owner, which `group list` reports as a finding. The mail nickname must be
unlike any other group's: one you give is looked up first and refused when
taken, and one left out is made from the name with a random ending. The
report gives `groupId`, `mailNickname` and `kind` (`security` or
`microsoft365`), and `description` when one was given; the confirmation
shows the description too. If the answer is lost, the group is looked for
once by its nickname, but only a nickname the run generated: a group found
under a nickname you chose could be somebody else's. A
`WriteOutcomeUnknown` after that means it was not found yet:
search for it before running `create` again, because a second run creates a
second group.

`update` changes the display name, the description or both, and sends only
what differs from the group as it is; when nothing differs the outcome is
`unchanged` and nothing is sent. An empty `--description` clears it. It
refuses the same groups as the other changes.

`add-member` puts one person, group, device or service principal into a
group as a direct member, and `add-owner` adds one owner. A member gets
whatever the group grants (applications, sites, licences) and an owner can
change the group's members and settings; `entra` does not look for what
that is. `remove-member` takes one direct member out of a group and
`remove-owner` one owner. None of the four changes the person.

`delete` deletes the group. Microsoft Entra keeps a deleted security group
or Microsoft 365 group for 30 days. Whatever the group granted stops when it
is deleted. `deleted` lists the groups still kept, newest first, with
`deletedDateTime`; it only reads. It shows no kind, because Graph does not
say whether a deleted group was a security group. Seen live: for a short
while after a restore, `group get` finds the group while `group members`,
`group owners` and `group list` do not yet. `restore` brings one back by object id,
with its members, owners and settings, and refuses a deleted group that
can be assigned to directory roles, as the other changes do.

The group is named as for the other group commands, except for `restore`,
which takes an object id. The member or owner is a
sign-in name, an email address or an object id; a group, device or service
principal is named by object id. A name is refused before sign-in.

Each command works in this order:

1. It checks its arguments. `--no-write` then refuses it, and `--no-input`
   refuses it unless `--yes` or `--dry-run` is given. All of this comes
   before any account lookup or network call.
2. It reads the group and refuses, with `NotWritable` and nothing sent,
   a group synchronised from on-premises Active Directory, a distribution
   list or mail-enabled security group (Exchange manages those), a group
   that can be assigned to directory roles, and, for `add-member` and
   `remove-member`, a group whose membership follows a rule. `restore` reads
   the group from the deleted items instead.
3. It resolves the member or owner and shows what it is about to do.
   `--dry-run` stops here, prints that, and sends nothing. It does not read
   whether the person already is a member or owner, and says so
   (`membershipChecked` is `false`), because those lists lag behind changes;
   Graph refuses an add or a removal that does not fit.
4. Without `--yes` it asks on standard error: type the group's object id
   for a delete, and `yes` for everything else. Anything else sends nothing.
   When standard input is not a terminal, `--yes` is required.
5. It sends one request and never repeats it.

| Answer | What it means |
|---|---|
| Success | Exit code 0. The table prints one sentence; JSON and `--plain` give `action`, `outcome` (`added`, `removed`, `deleted`, `restored`, `created`, `updated`, `unchanged` or `dry-run`), `groupId`, `groupDisplayName`, and for a member or owner `targetId`, `targetDisplayName` and `targetUserPrincipalName`. `create` and `update` name the group `displayName`, add `mailNickname` and `kind` (`create`) or `changed` and `values` (`update`), and `create --dry-run` has no `groupId` yet. `confirmedByReading` is present when a read settled a lost answer |
| A refusal (4xx) | Nothing changed, and the error keeps Graph's code and status. `404` on a removal means the object is not a direct member or owner. Graph answers `400` when the owner is the group's last one, and when someone added is already a member or owner. `403` names `Group.ReadWrite.All` |
| No connection | Nothing was sent |
| No answer, a timeout or a 5xx | Unknown. After a delete or a restore the group is read once more, and if that shows the change the command succeeds with `confirmedByReading`. Otherwise the error is `WriteOutcomeUnknown`. Running an add or a removal again is safe: `400` (already there) or `404` (not there) then means it had worked |

A typical pruning pass:

```bash
entra group list --source cloud --flagged
entra group members <id> --json
entra group remove-member <id> former.colleague@example.com --dry-run
entra group remove-member <id> former.colleague@example.com
entra group delete <id>
entra group deleted
entra group restore <id>
```

## Changing the directory

These commands change the directory. Every other command only reads, except
`audit query create`.

| Area | Commands | Sign-in flag |
|---|---|---|
| Groups | `group create`, `update`, `add-member`, `add-owner`, `remove-member`, `remove-owner`, `delete`, `restore` | `--groups-write` |
| People | `user create`, `update`, `disable`, `enable`, `delete`, `restore`, `invite`, `reset-password`, `revoke-sessions`, `set-manager`, `remove-manager`, `add-licence`, `remove-licence` | `--users-write` |
| Directory roles | `role assign`, `remove` | `--roles-write` |
| Sign-in methods | `mfa remove-method` | `--sign-in-methods-write` |
| Applications | `app create`, `update`, `add-secret`, `remove-secret`, `add-certificate`, `remove-certificate`, `add-owner`, `remove-owner`, `delete`, `restore`, `create-principal`, `enable`, `disable`, `require-assignment`, `add-permission`, `remove-permission` | `--apps-write` |
| Consent and assignment | `app grant`, `revoke`, `grant-role`, `revoke-role`, `assign`, `unassign` | `--apps-consent` |

In `entra <area> --help` each of them is marked "(changes the directory)".
They share these rules:

1. Arguments are checked first. `--no-write` then refuses the command, and
   `--no-input` refuses it unless `--yes` or `--dry-run` is given. All of
   this comes before any account lookup or network call.
2. The command runs under one account, the default or `--account`, and is
   never retried with another. The account must be one somebody chose: a
   default that is no longer signed in, or several accounts with no
   default, is refused rather than replaced by the next account, and
   `--account` must be the account's name as `entra auth list` shows it,
   not an alias. A token Graph refuses part-way is not replaced: run the
   command again.
3. It reads what it is about to change and refuses, with `NotWritable` and
   nothing sent, what it must not change: a person or group synchronised
   from on-premises Active Directory, the account it is signed in with
   where that could lock you out, the application it is signed in through
   (see [Changing applications](#changing-applications)), and the groups
   listed under [Changing groups](#changing-groups).
4. It shows what it is about to do. `--dry-run` stops here and sends
   nothing.
5. Without `--yes` it asks on standard error for `yes`, or for something
   nobody types by habit where the change is hard to undo: the group's
   object id for `group delete`, the person's sign-in name for
   `user delete`, the role's name for `role assign`, the application
   (client) id for `app delete`, `app grant` and `app grant-role`. Anything
   else sends
   nothing. When standard input is not a terminal, `--yes` is required.
   When Graph returned no value for the word to type, the command refuses
   to ask; `--yes` still confirms.
6. It sends one request and never repeats it. A refusal changed nothing and
   keeps Graph's code and status. A lost answer is settled by reading the
   object once where a read can tell; otherwise the error is
   `WriteOutcomeUnknown`, which says whether a second run is safe. An
   answer that Graph accepted but that lacks what the command must report,
   such as the new object's id, is treated as lost.

The table prints one sentence. JSON and `--plain` give a record with
`action`, `outcome` and the ids of what was changed; `outcome` is `dry-run`
when nothing was sent and `unchanged` when the directory already was as
asked.

A permission in the sign-in is half of what a change needs. Microsoft Graph
also checks what the signed-in account itself may do, so a person can do no
more through `entra` than in the Entra admin centre. When Graph refuses and
the sign-in already holds the permission, the error says so and names the
kind of role the account lacks, instead of asking for consent again.

## Changing people

```text
entra user create --upn SIGN-IN-NAME --display-name TEXT [properties]
                  [--mail-nickname ALIAS] [--disabled] [--yes] [--dry-run]
entra user update <user> [properties] [--yes] [--dry-run]
entra user disable <user> [--yes] [--dry-run]
entra user enable <user> [--yes] [--dry-run]
entra user revoke-sessions <user> [--yes] [--dry-run]
entra user reset-password <user> [--yes] [--dry-run]
entra user set-manager <user> <manager> [--yes] [--dry-run]
entra user remove-manager <user> [--yes] [--dry-run]
entra user add-licence <user> <licence> [--yes] [--dry-run]
entra user remove-licence <user> <licence> [--yes] [--dry-run]
entra user delete <user> [--yes] [--dry-run]
entra user restore <id> [--yes] [--dry-run]
entra user invite <email> [--display-name TEXT] [--redirect-url URL]
                  [--no-email] [--yes] [--dry-run]
entra user deleted
entra user guests [--pending]
```

`deleted` and `guests` only read. The rest change the directory and need
the `--users-write` sign-in; see
[auth.md](auth.md#permissions-that-change-the-directory) and
[Changing the directory](#changing-the-directory).

A person is named by sign-in name, email address or object id, never by
name. The properties are `--display-name`, `--given-name`, `--surname`,
`--job-title`, `--department`, `--company`, `--office`, `--employee-id` and
`--usage-location` (a two-letter country code); in `update` an empty value
clears the property (except `--display-name`, which cannot be empty), and
properties not named are left alone.

Where a human-resources system or on-premises Active Directory feeds the
directory, make these changes there. `entra` refuses a person synchronised
from on-premises for `update`, `disable`, `enable`, `reset-password`,
`set-manager`, `remove-manager` and `delete`, because those are changed in
Active Directory. The exception is `update` with `--usage-location` alone,
which a licence needs; if your organisation synchronises that property too,
the next synchronisation can replace it, and the report says so in `warning`. A change made here to a cloud account that another system
also writes is put back by that system's next run.

| Command | What it does | Notes |
|---|---|---|
| `create` | Makes a member account with a random temporary password | The sign-in name must be free and on a domain of the tenant. The password is printed once (`temporaryPassword`) and must be changed at first sign-in. The report and `--dry-run` show `mailNickname`, `accountEnabled` and the `properties` to be sent. A lost answer is never reported as a success, because nothing in a new account says who created it: the error is `WriteOutcomeUnknown`, says whether an account with exactly that sign-in name exists now, and no password is shown; set one with `reset-password` |
| `update` | Changes the named properties | `properties` in the report lists what was sent and `values` gives each value, `null` for a property that is cleared; the confirmation says the same |
| `disable`, `enable` | Stops, or again allows, sign-in | Nothing is sent when the account is already in that state. Sessions that exist last until their tokens expire: follow `disable` with `revoke-sessions`. `disable` refuses your own account |
| `revoke-sessions` | Makes every refresh token and session cookie invalid | Access tokens already issued last until they expire, usually within an hour. Fails when Graph answers that it did not end them, and is `WriteOutcomeUnknown` when the answer does not say |
| `reset-password` | Sets a random temporary password and prints it once | The person must change it at next sign-in. Refuses your own account |
| `set-manager`, `remove-manager` | Sets or clears who the person reports to | |
| `add-licence`, `remove-licence` | Assigns or removes one directly assigned licence | The licence is a name from `entra licences list` or a SKU id. A licence costs money. Assigning needs a usage location on the person; set one with `update`. The command reads how the person holds the licence now: `unchanged` when they already have it directly with every plan on, or, for a removal, do not have it. An answer from Graph that does not say is refused, and so is a removal when Graph lists the licence as theirs without saying whether directly or through a group. Both are refused when Graph reports a working assignment of a licence it does not list as theirs. A removal is also refused when only a group gives the licence, or tries to with an assignment that does not work. `warning` in the report, also with `--dry-run`, says when they hold it in part, through a group as well or in a way Graph does not explain, and before an assignment when no unit is free |
| `delete` | Deletes the account | Asks for the person's sign-in name. Microsoft Entra keeps it for 30 days. Refuses your own account |
| `restore` | Restores a deleted account by object id | With its group memberships and licences |
| `invite` | Invites a guest from another organisation | A guest account is created at once. The link that redeems the invitation is reported as `inviteRedeemUrl`. The confirmation and the report show the guest's name, where they are sent after accepting (`inviteRedirectUrl`) and whether an email goes out |

The temporary password is written to standard output and nowhere else: not
to `--verbose`, not to any file. Pass it to the person over a channel you
trust.

`deleted` lists the people deleted in the last 30 days, newest first. While
a person is deleted, Graph returns their sign-in name with the object id in
front; `entra` shows the name they had. `guests` lists every guest with its
invitation state, `PendingAcceptance` until the guest redeems the
invitation, and `--pending` keeps those, oldest first. Both listings run
under one account, the default or `--account`, and do not try another.

A typical leaver:

```bash
entra user disable alex@example.com --dry-run
entra user disable alex@example.com
entra user revoke-sessions alex@example.com
entra user groups alex@example.com
entra user remove-licence alex@example.com O365_BUSINESS_ESSENTIALS
```

## Sign-in methods

```text
entra mfa methods <user>
entra mfa remove-method <user> <method-id> [--yes] [--dry-run]
```

`methods` lists what one person can sign in with: `password`, `phone`,
`authenticator`, `passkey`, `softwareOath`, `email`, `windowsHello`,
`temporaryAccessPass`, `platformCredential`, or Graph's own name for a kind
`entra` does not know. `DETAIL` is the phone number, device name or address
that tells two methods of one kind apart, and `--json` keeps Graph's whole
object under `raw`. Unlike `mfa registration`, it needs no premium licence.

`remove-method` removes one method by the id `methods` shows, for a lost
phone or a retired passkey. It changes the directory; see
[Changing the directory](#changing-the-directory). It refuses the password
(use `user reset-password`), a kind it does not know, and the account it is
signed in with. A person manages their own methods at
<https://mysignins.microsoft.com/security-info>.

Graph refuses both commands with `accessDenied` when the sign-in lacks the
permission or the account lacks the role, and also for a short while after
the person's account is created.

`entra` does not add methods and does not create a Temporary Access Pass.

## Directory roles

```text
entra role list [--all]
entra role assignments [ROLE] [--user USER]
entra role assign <role> <principal> [--yes] [--dry-run]
entra role remove <role> <principal> [--yes] [--dry-run]
```

`list` shows the directory roles that someone holds, with how many
principals hold each; `--all` adds the roles nobody holds. `assignments`
lists one row for each principal that holds a role: name a role to see its
holders, and `--user` to see one person's roles. A role is named by its
display name in full, in any case, or by its id.

Only active assignments are read. An assignment a person can activate
through Privileged Identity Management needs a Microsoft Entra ID P2 licence
and is not shown. A person who holds a role through a role-assignable group
is not listed; the group is. Microsoft keeps some roles of its own services
out of the list of role definitions: an assignment of one is shown as
`(unlisted role)`, with the role's id in `--json`.

`role list` counts each principal once, however many scopes it holds the
role over; `builtIn` is `null` for an unlisted role, and its id works with
`role assignments`.

`assign` gives a person, a role-assignable group or a service principal a
role over the whole tenant, active at once; it asks for the role's name.
`remove` takes the tenant-wide assignment away and refuses the account it
is signed in with. An assignment over a narrower scope, such as an
administrative unit, is not removed: the sentence says so, and the report
counts them as `remainingScoped`, with `remainingTenantWide` for the case
that Graph listed the tenant-wide assignment more than once. An assignment
Graph returns without its scope stops both commands. Both
send nothing when the principal already is as asked (`unchanged`). They
change the directory; see [Changing the directory](#changing-the-directory).

```bash
entra role assignments "Global Administrator"
entra role assignments --user alex@example.com
entra role assign "Groups Administrator" alex@example.com --dry-run
```

## Applications

```text
entra app list
entra app get <app>
entra app credentials [--within DAYS]
entra app grants
entra app assignments <app>
entra app deleted
```

These only read. `list` shows the app registrations with how many client
secrets and certificates each holds and when the next one expires.
`credentials` lists every secret and certificate, soonest to expire first,
with `DAYS LEFT`; a negative number is how long ago it expired, and
`--within 30` keeps what has expired or expires within 30 days, to the
second. Graph never
returns a secret's value.

`grants` lists the delegated permissions that were consented to: which
application may act for whom on which API, with which scopes. `everyone` is
administrator consent for the whole tenant, and `one person` names that
person's object id. `assignments` lists who is assigned to an enterprise
application, named by its application (client) id or its service
principal's object id.

`get` shows one application in full, named by its application (client) id
or an object id: the registration's redirect addresses, secrets and
certificates with their key ids and days left, owners and declared
permissions, the application permissions its enterprise application holds
(`applicationPermissions`, what `grant-role` gave it), and whether it has
an enterprise application in this tenant, is enabled and requires
assignment. Declaring a permission grants nothing, so the two lists can
differ. An application registered in another
organisation shows its enterprise application only. `deleted` lists the
registrations and enterprise applications deleted within the last 30 days,
each with the object id `app restore` takes.

```bash
entra app credentials --within 30
entra app grants --json
entra app get <application-client-id>
```

### Changing applications

```text
entra app create --name NAME [--redirect-uri URI]... [--platform web|spa|public] [--multi-tenant]
entra app update <app> [--name NAME] [--add-redirect-uri URI]... [--remove-redirect-uri URI]... [--platform web|spa|public]
entra app add-secret <app> [--name NAME] [--days DAYS]
entra app remove-secret <app> <key-id>
entra app add-certificate <app> --file PATH [--name NAME]
entra app remove-certificate <app> <key-id>
entra app add-owner <app> <owner>
entra app remove-owner <app> <owner>
entra app add-permission <app> [--api API] [--scope NAME]... [--role NAME]...
entra app remove-permission <app> [--api API] [--scope NAME]... [--role NAME]...
entra app delete <app>
entra app restore <object-id>
entra app create-principal <application-client-id>
entra app enable <app>
entra app disable <app>
entra app require-assignment <app> --on|--off
```

Each takes `--yes` and `--dry-run` and follows the rules under
[Changing the directory](#changing-the-directory). They need
`Application.ReadWrite.All`, from `entra auth login --directory
--apps-write`, and an account that owns the application or holds a role
such as Application Administrator or Cloud Application Administrator.

An application has two objects. The **app registration** holds the name,
redirect addresses, secrets, certificates, owners and the permissions the
application declares; it exists only in the organisation that registered
it. The **enterprise application** (service principal) is what people sign
in to in one tenant: it is enabled or disabled, may require assignment, and
is what consent and assignments are given to. `<app>` is the application
(client) id or the object id of either; a name is refused before sign-in.
A command that changes a registration refuses, with `NotWritable`, an
application registered in another organisation.

- `create` makes a registration with no secret, permission or enterprise
  application; `create-principal` makes the enterprise application, also
  for an application registered elsewhere. `--platform` says what kind of
  client the redirect addresses are for and defaults to `web`.
- `update` sends only what differs. Microsoft Graph replaces a platform's
  whole list of redirect addresses, so the command reads the list and sends
  it back with the additions and removals. The confirmation names each
  address added and removed, and the report lists them as `added` and
  `removed`. An address to remove that the platform does not hold is
  reported as `notFound` and said in the sentence, so a mistyped address is
  not taken for one that was removed.
- `add-secret` asks Microsoft Graph for a new client secret, valid for
  `--days` (180 unless given, at most 730), and writes it to standard
  output once, as `secretText` in JSON. It never appears in `--verbose`, an
  error or a file, and Graph never returns it again. If the answer is lost,
  a secret may exist whose value nobody has: the error says so, `entra app
  get` shows it and `remove-secret` removes it.
- `add-certificate` takes a PEM file that holds the certificate only. A
  file with a private key in it is refused before sign-in, so the key never
  leaves the computer. The certificates already held are read and sent back
  with the new one, because Graph replaces the whole list; if Graph returns
  one of them without its public key, or without the list at all, nothing is
  sent; the same holds for declared permissions, redirect addresses and
  the scopes of a consent grant. The confirmation and
  the report give the new certificate's SHA-256 fingerprint
  (`sha256Fingerprint`), which `openssl x509 -noout -fingerprint -sha256`
  prints with colons. Sending the same certificate again reports
  `unchanged`.
- `add-permission` and `remove-permission` change the permissions the
  registration declares: `--scope` names a delegated permission and `--role`
  an application permission of `--api`, which is Microsoft Graph unless an
  application (client) id is given. Declaring grants nothing.
- `delete` asks for the application (client) id and deletes the
  registration with its enterprise application. Microsoft Entra keeps both
  for 30 days. `restore` takes either object id from `entra app deleted`.
  Restoring a registration leaves its enterprise application deleted: the
  command names its id, and a second `restore` brings it back.
- `disable` stops sign-ins and new tokens and keeps assignments and
  consent; `enable` undoes it. `require-assignment --on` lets only assigned
  people sign in.

`delete` and `disable` refuse the application `entra` is itself signed in
through, and `require-assignment --on` warns when it restricts that
application.

```bash
entra app create --name "Payroll export" --dry-run
entra app add-secret <application-client-id> --name "CI pipeline" --days 90 --json
entra app add-certificate <application-client-id> --file ./payroll-cert.pem
entra app update <application-client-id> --platform spa --add-redirect-uri https://app.example.com/callback
```

### Consent and assignment

```text
entra app grant <app> [--api API] --scope NAME... [--user USER]
entra app revoke <app> [--api API] (--scope NAME... | --all) [--user USER]
entra app grant-role <app> <permission> [--api API]
entra app revoke-role <app> <permission> [--api API]
entra app assign <app> <principal> [--role ROLE]
entra app unassign <app> <principal> [--role ROLE]
```

These need the permissions of `--apps-consent`:
`DelegatedPermissionGrant.ReadWrite.All` for `grant` and `revoke`, and
`AppRoleAssignment.ReadWrite.All` for the other four. The account needs a
role such as Cloud Application Administrator, and Privileged Role
Administrator or Global Administrator to grant an application permission
of Microsoft Graph. The application must have an enterprise application in
the tenant; `create-principal` makes one.

- `grant` gives delegated permissions of an API: administrator consent for
  everyone in the tenant, or for one person with `--user`. Nobody is asked
  to consent afterwards. The scopes are added to the ones already held, and
  a name the API does not offer is refused before anything is sent. The
  command asks for the application (client) id.
- `revoke` takes scopes away, or the whole grant with `--all`. Consent for
  everyone and consent for one person are two grants: without `--user` the
  one for everyone is changed, with it that person's, and the confirmation
  says which, what goes and what stays. A scope named that the grant does
  not hold is reported as `notHeld`. It refuses
  to take the last scope from the application `entra` is signed in through.
  Tokens already issued keep a revoked scope until they expire.
- `grant-role` gives one application permission, which the application
  uses as itself with no person signed in, and asks for the application
  (client) id. `revoke-role` takes it away.
- `assign` assigns a person or a group to the enterprise
  application, with one of the application's own roles when `--role` names
  it, and with default access otherwise. `unassign` removes the assignment;
  when the principal holds several roles, `--role` says which. The
  confirmation names the role given or taken away. `--role` takes the
  role's id or value, or a display name that only one role has. Both refuse
  an application as the principal, with `NotWritable`: assigning an
  application to an API's role gives it an application permission, which is
  what `grant-role` does and asks the application (client) id for.

Without `--yes`, each `app` command that changes something reads everything
again after the question is answered, and sends nothing if the request
would no longer be the one that was confirmed: several of them send a
whole list back as it was read, and the question may have waited.

Each sends nothing and reports `unchanged` when the tenant already is as
asked.

```bash
entra app grant <application-client-id> --scope User.Read --scope Mail.Send --dry-run
entra app assign <application-client-id> alex@example.com
entra app revoke <application-client-id> --scope Mail.Send
```

## Devices

```text
entra device list [--stale-days DAYS] [--disabled]
```

Lists the devices registered in or joined to the directory, with operating
system, how each is joined (`joined`, `hybrid` or `registered`), whether it
is enabled and when it last signed in, longest silent first. Microsoft Entra
updates that time only every few days. `--stale-days 90` keeps the devices
that last signed in more than 90 days ago, or never.

It only reads: Microsoft Graph offers no delegated permission narrow enough
for `entra` to disable or delete a device. Clean devices up in the Entra
admin centre or Intune.

## Directory audit log

```text
entra log audit [--days N] [--category NAME] [--activity TEXT]
                [--actor SIGN-IN-NAME] [--target ID] [-n|--top N]
```

Shows who changed what in Microsoft Entra ID, newest first: when, the
activity, whether it worked, who or what did it and what it was done to.
Changes made with `entra` appear here within a few minutes. `--days` reads
back up to 30 days (default 1); a tenant without a premium licence keeps 7.
`-n` is the most records to show (default 100, at most 5,000).

`--category` takes Graph's category, such as `GroupManagement`,
`UserManagement`, `RoleManagement` or `ApplicationManagement`; `--activity`
an activity's exact name, such as `"Add member to group"`; `--actor` a
sign-in name; `--target` the object id of what was changed.

`--json` keeps, for each target, the properties the change modified with
their old and new values, under `targets[].modified`. Graph often returns a
target without a name; the table then shows its sign-in name or its id.

This is the directory's own log, read with the everyday sign-in. The unified
audit log of Microsoft 365, which also covers SharePoint, Exchange and Teams
and has its own sign-in, is [Audit log queries](#audit-log-queries).

```bash
entra log audit --days 7 --category GroupManagement
entra log audit --actor admin@example.com --json
entra log audit --target 00000000-0000-4000-8000-000000000000
```

## Listing the whole directory

```text
entra user list [--all] [--group GROUP]... [--sign-in-activity] [--manager]
```

`user list` reads every user in the directory, one page after another, and
writes nothing until the last page has arrived. With no flags it prints the
same summary columns as `user search`, in any output format.

The flags turn it into an export of unmapped Graph records, which has too
many columns for a table: any of them without `--json` or `--plain` is
rejected before signing in.

| Flag | Adds |
|---|---|
| `--all` | Every attribute in the groups above except `signinactivity` |
| `--group GROUP` | Only these groups (repeatable; wins over `--all`) |
| `--sign-in-activity` | `signInActivity`, alongside the summary fields when used alone |
| `--manager` | A `manager` object on every record: `id`, `displayName`, `userPrincipalName` and `accountEnabled`, or `null` when none is recorded |

Every record carries its object `id`, whichever groups are chosen, so records
can be joined to each other. A manager's `id` matches the `id` of that
person's own record, which is how a script walks management lines without a
request per person. Every record also carries every property the flags
select, as `null` where Graph has no value; Graph itself leaves
`signInActivity` out for anyone who has never signed in. All records
therefore share one set of keys, which suits `jq`, data frames and CSV.

With `--plain` the export is one row per person and one tab-separated column
per attribute: the object `id` first, then the attributes of the chosen
groups, then `signInActivity` and `manager` when asked for. The order is
fixed for a given set of flags and does not depend on the order they are
typed in, or on a group being named twice. There is no header row, so list
the columns you need with `--select` rather than counting positions. A value
that is a list or an object, such as `proxyAddresses` or `manager`, is
compact JSON; a missing value is empty. `--select` picks columns by attribute
name:

```bash
entra user list --manager --plain --select userPrincipalName,manager
```

If any page fails, the command exits 1 and writes nothing to standard output,
so a script can never mistake a partial directory for a whole one.

```bash
entra user list --all --manager --json --results-only > directory.json
```

With `--sign-in-activity`, a refused request fails the whole command. It does
not drop the column and carry on, as `user get --all --sign-in-activity` does,
because an export missing data it was asked for would look complete to the
script reading it.

The export is not wrapped by `--wrap-untrusted`, the same as deep `user get`
output; the summary list is.

## People whose manager is disabled

```text
entra user disabled-manager [--include-disabled]
entra user list --disabled-manager [--include-disabled]
```

The two forms are the same check. It reads the directory once, with each
person's manager expanded, and lists the people whose manager's account
exists and is disabled (`accountEnabled` is `false`). These are the reporting
lines that need a new manager.

By default people whose own account is disabled are left out: a disabled
person under a disabled manager usually needs no action. Graph is asked only
for the accounts it matches as enabled (`$filter=accountEnabled eq true`), so
an account whose enabled state Graph holds no value for is not read.
`--include-disabled` reads every account and lists disabled people as well,
and the `ENABLED` column tells them apart. In either case a returned record
that leaves out `accountEnabled` is listed, so a gap in the response cannot
hide anyone. A manager whose enabled state is not returned is not counted as
disabled.

Graph returns at most 100 people per page when it expands managers, against
999 otherwise, and the pages arrive one after another, so this is the slowest
read `entra` makes. Asking for enabled accounts only saves the pages that would
hold disabled ones. `--include-disabled` reads more pages, but its listing
already holds the disabled managers' own records, so it needs fewer separate
manager lookups for the next enabled manager.

Each row also names the next enabled manager: the first account above the
disabled manager, following each manager's own manager, whose account is
enabled. It is worked out from the directory as a suggestion for whom the
people could report to instead. It is not stored anywhere and says nothing
about whether that person is the right manager. It is empty when the line
ends with no manager, loops, reaches a manager whose enabled state is not
returned, would name the person themself, or goes ten levels without an
enabled account. Links the listing already holds cost no request; each
missing one is read once, up to eight at a time.

Rows are ordered by manager, then by name, so each disabled manager's people
sit together. The table and `--plain` columns are `NAME`, `SIGN-IN NAME`,
`ENABLED`, `DEPARTMENT`, `MANAGER`, `MANAGER SIGN-IN NAME`,
`NEXT ENABLED MANAGER` and `NEXT ENABLED SIGN-IN NAME`. `--json` gives each
person's summary record with a `manager` object and a `nextEnabledManager`
object, each with `id`, `displayName`, `userPrincipalName` and
`accountEnabled`; `nextEnabledManager` is `null` when there is no suggestion.
`--json` honours `--wrap-untrusted` for both names.

`--disabled-manager` cannot be combined with `--all`, `--group`,
`--sign-in-activity` or `--manager`; for those, filter the export instead.

```bash
# People whose manager is disabled, leaving out disabled accounts.
entra user disabled-manager

# Each disabled manager once.
entra user disabled-manager --plain --select "MANAGER SIGN-IN NAME" | sort -u

# Each person and whom they could report to instead.
entra user disabled-manager --plain --select "SIGN-IN NAME,NEXT ENABLED SIGN-IN NAME"
```

## Global flags

| Flag | Effect |
|---|---|
| `--json` | Machine-readable output with an envelope |
| `--plain` | Tab-separated values, no header row. A list prints one row per item. A single record (`user get` and its `--all`/`--group` views, `group get`, `audit query create` and `get`, `policy security-defaults`, `reports settings`, `auth login`, `auth refresh`, `auth logout`, `auth status`, `version`) prints one `field<TAB>value` line per field, named as in `--json`. A list or object value is compact JSON, an empty value is empty, and tabs and line breaks inside a value become spaces. Where the table prints a sentence, such as for no manager, `--plain` prints nothing. `--json` or `ENTRA_JSON=true` wins over `--plain`: the output is JSON, and a `warning:` on standard error says so |
| `--select COLUMN,COLUMN` | Show only these table or `--plain` columns, by header name such as `NAME,EMAIL`, or by attribute name for a deep `user list --plain` export; a name with no matching column is an error; applies to `user get --sign-in-activity`, refused with `audit records --jsonl` and `user get --jsonl`, and has no effect on `--json`, the `user chain` tree, the `user get` record and its `--all`/`--group` views, `group get`, or any single record's `--plain` lines. It still picks columns in the tables of `audit query create` and `get`, `policy security-defaults` and `reports settings` |
| `--results-only` | Drop the JSON envelope, leaving the result value |
| `--account ADDRESS` | Pin execution to a stored identity, selected by primary email, UPN or proxy address. A command that changes the directory, and the `audit` commands, take only the account's name exactly as `entra auth list` shows it |
| `--timeout N` | Request timeout in seconds; 0 means 60, and values above 600 are clamped to 600 |
| `-v`, `--verbose` | Underlying request detail on stderr, with each read that is sent again, why and after what wait |
| `--no-write` | Refuse any command that creates or changes anything in the tenant, before sign-in: `audit query create`, and every command listed under [Changing the directory](#changing-the-directory) |
| `--no-input` | Fail rather than prompt; use in automation. Refuses `auth login` and the `audit` commands, which ask for Touch ID, and every command that changes the directory unless it carries `--yes` or `--dry-run` |
| `--wrap-untrusted` | With `--json`, or with `audit records --jsonl` or `user get --jsonl`, mark directory free text as untrusted content, in results and in error messages (see below) |

Each has an `ENTRA_`-prefixed environment variable; see
[auth.md](auth.md#environment-variables).

A read that spans several pages of Graph results, such as `user list` or
`user disabled-manager`, shows a running count on standard error, such as
`Reading from Microsoft Graph: 3000 records so far...`, and erases it when the
read ends. A command that sends requests for one item after another, such as
`group list`, `mfa coverage` or `user get --jsonl`, counts them in the same way:
`Reading from Microsoft Graph: 3200 of 10335 groups...`. With `--jsonl` the
count appears only when the lines are saved to a file, because a program they
are piped to may write to the same terminal. The count appears only when standard error is a terminal, so pipes,
logs and JSON output never contain it. `--verbose` turns it off, because the
request lines it prints would break the progress line.

For the `user` and `group` commands that read, without `--account`, the default stored account is tried
first. Only a typed Graph authorization failure causes `entra` to try another
authenticated account, and only one signed in to the same directory. This is
useful when a normal account handles ordinary lookups but a separately stored
admin identity is required for sign-in activity. An account in another
directory, or one whose directory cannot be confirmed, is skipped with a
`notice:`, because it could answer about different people; `--account`
selects it deliberately. Diagnostics naming the rejected identity go to
standard error, keeping JSON stdout valid, and when another account answered,
the `{results, count}` envelope names it as `"account"`. Explicit `--account`
disables this fallback, and
`user get --jsonl`, `user deleted` and `user guests` never use it. Neither
does any command that changes the directory: it uses the default account or
`--account` and no other.

`--wrap-untrusted` is worth setting whenever output feeds a language model.
Display names and job titles are free text that people control, and a directory
is not a trusted source of instructions.

It covers failures too. In a JSON error, the people or groups the message names
and the text Graph sent are marked, `entra`'s own instructions are not, and an
`untrustedNotice` beside `error` explains the markers:

```json
{
  "error": {
    "code": "AmbiguousUser",
    "status": 0,
    "message": "\"Smith\" matches more than one directory user: [UNTRUSTED:1a2b3c4d]Alex Smith <alex@example.com>[/UNTRUSTED:1a2b3c4d]; ..."
  },
  "untrustedNotice": "SECURITY NOTICE: ..."
}
```

Notices and warnings on standard error mark such text too, and with `--jsonl` so
does the error that stops a run. `--verbose` lines are not marked. One run uses
one identifier throughout. Text inside a marker can imitate a closing marker, so
only one with that identifier ends it.

Outside audit output, these fields are left unmarked even though the directory
supplies them, because the next command takes them as input: `mail`,
`userPrincipalName`, `proxyAddresses`, `otherMails`, `mailNickname`,
`onPremisesSamAccountName` and object ids. `otherMails` and X.500 entries in
`proxyAddresses` can hold fairly free text, so treat them as data as well.

## Examples

```bash
# Who does someone report to?
entra user manager jane.doe@example.com

# The management line upwards.
entra user chain jane.doe@example.com

# Is this address an alias of that one?
entra user get shared-inbox@example.com --group addresses --json

# Everyone reporting to a manager, tab-separated.
entra user reports manager@example.com --plain

# Which distribution lists is someone on, and where are they managed?
entra user groups jane.doe@example.com --kind distribution

# Who receives a distribution list's mail, including through nested lists?
entra group members sales-team@example.com

# Which lists start with a prefix?
entra group search dl-

# Resolve a half-remembered name.
entra user search "jane"

# Everyone, with their managers, for a script to analyse.
entra user list --manager --json --results-only
```
