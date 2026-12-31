# Authentication and permissions

`entra` requires an app registration in your own Microsoft Entra ID directory.
It uses delegated Microsoft Graph permissions for directory lookups, MFA and
security posture reporting, licence and Copilot usage reporting, audit log
queries and opt-in routine directory administration. With the permissions the
setup script grants, it is read-only by default.

Reading another person's manager requires delegated `User.Read.All`. That
permission needs administrator consent and covers the whole directory. Keeping
the grant on a separate read-only tool rather than on a chat or mail client
lets administrators review, assign and revoke it independently.

## Before you start

`entra` does not ship with a built-in app registration. Every organisation
creates its own registration in its own directory.

An **app registration** identifies the application during sign-in. It defines
an **application (client) ID**, the permissions the application may request,
and the redirect addresses Microsoft accepts. Registering the application in
the admin center also creates an **enterprise application** (service
principal) in the same directory; the setup script creates or reuses it
explicitly. The enterprise application records administrator consent and
controls which users or groups may sign in through the app.

`entra` is a **public client**. Because it runs on user workstations, it holds
no client secret and no certificate. Sign-in uses the Open Authorization
(OAuth) 2.0 device authorization grant ("device code") or the authorization
code flow with Proof Key for Code Exchange (PKCE). Both flows require only the
application (client) ID and the directory (tenant) ID. Neither identifier is a
secret.

Before setting up the registration, confirm you have:

- A Microsoft Entra ID directory and its **directory (tenant) ID** (a
  universally unique identifier, UUID).
- A role permitted to register applications. Microsoft Entra allows member
  users to register applications by default. If your organisation restricts
  registration, you need Application Developer or a higher role.
- A role permitted to grant tenant-wide administrator consent for delegated
  Microsoft Graph permissions, such as Cloud Application Administrator,
  Application Administrator or Privileged Role Administrator.
- The `entra` binary. See the [README](../README.md#1-install).

## Delegated permissions, and what each one allows

`entra` requests delegated permissions. Delegated access runs as the signed-in
user, within the limits of Microsoft Graph's permission and role checks for
that account.

| Permission | Admin consent | Requested by | Needed by | Microsoft Graph access |
|---|---|---|---|---|
| `User.Read` | No | Every sign-in | `entra whoami`; sign-in `/me` check | Read the signed-in user's profile |
| `offline_access` | No | Every sign-in | Token renewal and `entra auth refresh` | Issue refresh tokens so you do not sign in again when the access token needs renewal |
| `User.ReadBasic.All` | No | Every everyday sign-in | `entra user search`; basic `entra user get` | Read display name, given name, surname, mail, sign-in name, object ID and photo for all users |
| `User.Read.All` | Yes | `--directory`, `--lifecycle`, `--groups`, `--licences`, `--reports`, `--roles`, `--sign-in-methods`, `--groups-write`, `--users-write`, `--roles-write` and `--sign-in-methods-write` | `user manager`, `user reports`, `user chain`, `user groups`, `user list`, `user disabled-manager`, full `user get`, `--all`, `--group`, `group members` and `group owners` (to name people), `licences holders`, `reports copilot-usage` | Read all users' full profiles, manager relationships and direct reports |
| `AuditLog.Read.All` | Yes | `--directory` | `--sign-in-activity` and `--group signinactivity` on `user get` and `user list`; `entra log audit`, `entra mfa registration`, `entra mfa coverage` | Read directory audit and sign-in logs, including `signInActivity` and the authentication methods registration report |
| `User-LifeCycleInfo.Read.All` | Yes | `--lifecycle` | `employeeLeaveDateTime` in `--all` and `--group organisation` | Read users' lifecycle dates, including scheduled leave dates |
| `GroupMember.Read.All` | Yes | `--groups`, `--groups-write` | `entra user groups`, `entra group`, group targets in `entra mfa coverage` | Read all groups' basic properties and memberships |
| `LicenseAssignment.Read.All` | Yes | `--licences` | `entra licences list`; licence names in `licences holders --sku` | Read subscribed stock-keeping units (SKUs) and user licence assignments |
| `Reports.Read.All` | Yes | `--reports` | `entra reports copilot-usage`, `copilot-summary`, `copilot-trend`; `entra group list --activity` | Read Microsoft 365 usage reports, including per-user activity |
| `ReportSettings.Read.All` | Yes | `--reports` | `entra reports settings`; `entra group list --activity` when no group matches the report | Read tenant report settings, such as whether user names are concealed |
| `Domain.Read.All` | Yes | `--domains` | `entra domains list`, `entra domains federation`, `entra mfa coverage` | Read the tenant's domains and their properties |
| `Domain-InternalFederation.Read.All` | Yes | `--domains` | `entra domains federation`, `entra mfa coverage` | Read the federation settings of the tenant's federated domains |
| `Policy.Read.All` | Yes | `--policies` | `entra policy conditional-access`, `entra policy security-defaults`, `entra mfa coverage` | Read the tenant's policies, including Conditional Access and Security Defaults |

The setup script grants those thirteen. Five more read permissions are
requested only by their own flags, and the script leaves them out unless
`SCOPES` names them:

| Permission | Admin consent | Requested by | Needed by | Microsoft Graph access |
|---|---|---|---|---|
| `RoleManagement.Read.Directory` | Yes | `--roles`, `--roles-write` | `entra role list`, `entra role assignments`; `entra mfa coverage` for policies that target roles | Read directory roles and who holds them |
| `UserAuthenticationMethod.Read.All` | Yes | `--sign-in-methods`, `--sign-in-methods-write` | `entra mfa methods` | Read every user's registered sign-in methods, including phone numbers |
| `Application.Read.All` | Yes | `--apps`, `--apps-write`, `--apps-consent` | `entra app list`, `get`, `credentials`, `assignments`, `deleted` | Read app registrations and enterprise applications; never a secret's value |
| `DelegatedPermissionGrant.Read.All` | Yes | `--apps`, `--apps-write`, `--apps-consent` | `entra app grants` | Read which delegated permissions were consented to |
| `Device.Read.All` | Yes | `--devices` | `entra device list` | Read the devices in the directory |

For example, `SCOPES="Application.Read.All DelegatedPermissionGrant.Read.All"
./contrib/create-entra-app.sh` adds the two that `--apps` requests to an
existing registration and keeps what it already has; then run
`entra auth refresh --apps`. The permissions that can change the directory
are listed under
[Permissions that change the directory](#permissions-that-change-the-directory).

Note: Microsoft defines which permissions require administrator consent and
what each scope allows. Tenant policies can also restrict user consent.

With no scope flags, `entra auth login` requests `offline_access`, `User.Read`
and `User.ReadBasic.All`. Adding `--directory` also requests `User.Read.All`
and `AuditLog.Read.All`. The flags `--lifecycle`, `--groups`, `--licences` and
`--reports` each add `User.Read.All` plus their feature-specific scope or
scopes. `--domains` adds `Domain.Read.All` and
`Domain-InternalFederation.Read.All`, and `--policies` adds `Policy.Read.All`;
neither adds `User.Read.All`. `--roles` and `--sign-in-methods` each add
`User.Read.All` plus the permission the table gives for them, and so do
`--groups-write`, `--users-write`, `--roles-write` and
`--sign-in-methods-write`, to read what they change. `--apps` and `--devices`
add only the permissions the table gives for them, and `--apps-write` and
`--apps-consent` add the `--apps` read permissions (`Application.Read.All` and
`DelegatedPermissionGrant.Read.All`) rather than `User.Read.All`. All of them
combine with `--directory`.

The built-in scope flags do not request `Directory.Read.All`, `Group.Read.All`
or any write permission, except the six flags described below: the five
whose names end in `-write`, and `--apps-consent`. However,
`auth login` and `auth refresh` accept
`--scope` values without a read-only allowlist, with three exceptions that
are refused:

- audit scopes (`AuditLogsQuery*`);
- a permission that can change what one of those six flags covers, such as
  `Group.ReadWrite.All`, `GroupMember.ReadWrite.All` or `User.ReadWrite`,
  unless that flag is given;
- `Directory.ReadWrite.All`, `Directory.AccessAsUser.All` and `.default`,
  which cover every kind of change, whatever flags are given.

`--scope` still accepts a write permission for something `entra` cannot
change, such as `Mail.ReadWrite`. A sign-in made with an earlier version
keeps the permissions it has: if it holds one that is refused now, remove the
consent for it from the app registration and sign in again, or pass
`--no-write`. The setup script
likewise accepts custom `SCOPES`. Every Graph request that `entra` sends uses
HTTP `GET`, so its directory commands remain read-only, except two kinds:
`entra audit query create` sends a `POST` that creates an audit log query, and
only with the separate audit sign-in (see [The audit sign-in](#the-audit-sign-in));
and the commands that change the directory each send one `POST`, `PATCH`,
`PUT` or `DELETE`, once.

### Permissions that change the directory

Six sign-in flags ask for permissions that can change the directory. No
other flag requests any of them, and nothing grants them by default.

| Flag | Delegated permissions | Commands | The account also needs |
|---|---|---|---|
| `--groups-write` | `Group.ReadWrite.All` | `entra group create`, `update`, `add-member`, `add-owner`, `remove-member`, `remove-owner`, `delete`, `restore` | To own the group, or a role such as Groups Administrator |
| `--users-write` | `User.ReadWrite.All`, `User.EnableDisableAccount.All`, `User.RevokeSessions.All`, `User-PasswordProfile.ReadWrite.All`, `LicenseAssignment.ReadWrite.All`, `User.Invite.All` | `entra user create`, `update`, `disable`, `enable`, `delete`, `restore`, `invite`, `reset-password`, `revoke-sessions`, `set-manager`, `remove-manager`, `add-licence`, `remove-licence` | A role such as User Administrator; License Administrator for licences; for an administrator's account, Privileged Authentication Administrator or Global Administrator |
| `--roles-write` | `RoleManagement.ReadWrite.Directory` | `entra role assign`, `remove` | Privileged Role Administrator or Global Administrator |
| `--sign-in-methods-write` | `UserAuthenticationMethod.ReadWrite.All` | `entra mfa remove-method` | A role such as Authentication Administrator; Privileged Authentication Administrator for an administrator's methods |
| `--apps-write` | `Application.ReadWrite.All` | `entra app create`, `update`, `add-secret`, `remove-secret`, `add-certificate`, `remove-certificate`, `add-owner`, `remove-owner`, `delete`, `restore`, `create-principal`, `enable`, `disable`, `require-assignment`, `add-permission`, `remove-permission` | To own the application, or a role such as Application Administrator or Cloud Application Administrator |
| `--apps-consent` | `DelegatedPermissionGrant.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All` | `entra app grant`, `revoke`, `grant-role`, `revoke-role`, `assign`, `unassign` | A role such as Cloud Application Administrator; Privileged Role Administrator to grant an application permission of Microsoft Graph |

`--apps-write` and `--apps-consent` also ask for the two read permissions
of `--apps`.

These permissions are broad. `Group.ReadWrite.All` also lets the signed-in
person read and write the content of Microsoft 365 groups they can reach,
`User.ReadWrite.All` covers every property of every user, and
`RoleManagement.ReadWrite.Directory` can make anyone a Global Administrator.
`Application.ReadWrite.All` can add a secret to any application, and with
it act as that application with whatever the application was granted.
`AppRoleAssignment.ReadWrite.All` and
`DelegatedPermissionGrant.ReadWrite.All` can grant any application any
permission, which is why they have a flag of their own, apart from
`--apps-write`. Add only the ones you will use:

- The setup script leaves them out. Add one set to an existing registration
  by naming it in `SCOPES`, for example
  `SCOPES="Group.ReadWrite.All" ./contrib/create-entra-app.sh`, which adds
  the permission and extends the consent.
- Then run `entra auth refresh` with the flag, such as
  `entra auth refresh --groups-write`, or sign in with
  `entra auth login --directory --groups-write`.
- The signed-in account must also be allowed to make the change, as the last
  column says. A permission in the sign-in never lets a person do more than
  they may do in the Entra admin centre.

A sign-in made without one of these flags cannot make that kind of change,
whatever command is run, unless it dates from an earlier version and holds a broader permission.
`--no-write` refuses every one of these commands in
any case.

When Graph refuses a command and the sign-in already holds the permission
the command needs, `entra` says that the permission is in place and that the
account itself was refused, and names the kind of role it lacks. Consenting
again does not help then: an administrator gives the account the role, or
you choose another account with `--account`. `entra` tells the two cases
apart by the scopes stored with the token, so the wording falls back to the
consent advice when the token response did not report its scopes.

`AuditLog.Read.All` grants read access to all tenant sign-in and audit logs,
not only one user property. If you do not want that grant, omit
`AuditLog.Read.All` from `SCOPES` when running the setup script. Then sign in
without `--directory` by passing `--scope User.Read.All`.

`--lifecycle`, `--groups`, `--licences`, `--reports`, `--domains` and
`--policies` stay outside `--directory` because requesting an unconsented permission typically causes
sign-in or refresh to fail. Keeping them separate lets `--directory` work in
tenants that consented only to `User.Read.All` and `AuditLog.Read.All`.

### Sign-in activity requirements and fallback

Request sign-in activity with `--sign-in-activity` or `--group signinactivity`
on `user get` and `user list`. Both forms have the same permission
requirements. According to Microsoft documentation, reading `signInActivity`
requires `AuditLog.Read.All` plus:

- A **Microsoft Entra ID P1 or P2** licence in the tenant.
- A supported Microsoft Entra role on the **signed-in account**. **Reports
  Reader** is the least-privileged built-in role.

When Microsoft Graph rejects a request that includes `signInActivity` with a
typed permission or unsupported-role error, `entra` handles it as follows:

- Without `--account`, `user` commands first retry the full request across any
  other stored accounts in the same directory.
- If `user get` ran with `--sign-in-activity` together with `--all` or
  `--group`, and no tried account is permitted, `entra` warns on standard
  error and retries the read without `--sign-in-activity`.
- Standalone `user get --sign-in-activity` does not use that omission
  fallback. Neither does `user list`, or a request that selects sign-in
  activity only through `--group signinactivity`. Those commands fail so
  focused queries and directory exports never omit requested data.

`signInActivity` is absent for accounts with no recorded sign-ins. Microsoft
documents different start dates per timestamp. Interactive sign-in history
(`lastSignInDateTime`, which records interactive attempts including failures)
begins in April 2020. Non-interactive history
(`lastNonInteractiveSignInDateTime`) begins in May 2020.
`lastSuccessfulSignInDateTime` became available in December 2023 without
backfill for earlier sign-ins.

### Scheduled leave dates

`employeeLeaveDateTime` (included in `--all` and `--group organisation`)
requires delegated `User-LifeCycleInfo.Read.All` and a supported role on the
signed-in account. Supported roles include Lifecycle Workflows Administrator,
Global Reader and Global Administrator. Before reading a `null` leave date
as "no leave date scheduled", check that the permission was consented and
that the signed-in account holds one of those roles. Microsoft documents
those prerequisites but not what Graph returns without them.

After an administrator grants consent, add the scope to your session:

```bash
entra auth refresh --directory --lifecycle
```

### Group memberships

`entra user groups` reads `memberOf` and `transitiveMemberOf`. Microsoft
documents that with `User.Read.All` alone, Microsoft Graph returns limited
membership objects containing only object IDs and types, without group display
names. `entra` requires `GroupMember.Read.All` to read group properties. It
treats any returned group with an empty display name as a permission error
rather than printing nameless rows.

The `entra group` commands read `/groups`, a group's `members`,
`transitiveMembers` and `owners` with the same permission, which Microsoft
documents as sufficient for each of those reads. Members that are people are
named only with `User.Read.All` as well, which `--groups` also requests.

After an administrator grants consent, add the scope:

```bash
entra auth refresh --groups
```

### Tenant licences

`entra licences list` reads `/subscribedSkus`. `entra licences holders --sku
<name>` also reads `/subscribedSkus` when given a licence name rather than a
UUID SKU ID. Microsoft documents that delegated callers need
`LicenseAssignment.Read.All` and a supported directory role on the signed-in
account, such as Directory Readers or Global Reader. Passing a SKU ID (UUID)
to `licences holders --sku` skips `/subscribedSkus` and requires only
`User.Read.All`. Because a 403 refusal on `/subscribedSkus` can reflect either
a missing scope or a missing role, `entra` names both in its error message.

After an administrator grants consent, add the scope:

```bash
entra auth refresh --licences
```

### Copilot usage reports

The `entra reports` commands read Microsoft 365 Copilot usage reports from
Microsoft Graph's beta `/copilot/reports` routes and `/admin/reportSettings`
on v1.0. `copilot-usage`, `copilot-summary` and `copilot-trend` require
`Reports.Read.All`. `reports settings` requires `ReportSettings.Read.All`.
Microsoft's documentation for `/copilot/reports` lists AI Administrator and
Reports Reader as supported roles, and omits Global Reader for per-user
Copilot usage detail. Because report endpoints return HTTP 403 (with codes
such as `S2SUnauthorized`) for both missing scopes and missing roles, `entra`
reports both possibilities together.

`reports copilot-usage` also reads users' `companyName` and `department` from
`/users` (requiring `User.Read.All`) when at least one returned report row has
an unconcealed identity. Empty reports or reports where every row has a
concealed user name skip that directory read.

After an administrator grants consent, add the report scopes:

```bash
entra auth refresh --reports
```

### MFA registration, domains and Conditional Access

`entra mfa registration` reads
`/reports/authenticationMethods/userRegistrationDetails`. Microsoft documents
`AuditLog.Read.All`, which `--directory` requests, and a role such as Reports
Reader, Security Reader or Global Reader on the signed-in account. The report
also needs a Microsoft Entra ID P1 or P2 licence in the tenant. It leaves out
disabled accounts and is updated within about 36 hours.

`entra domains list` reads `/domains` and needs `Domain.Read.All` with a role
such as Directory Readers or Global Reader. `entra domains federation` also
reads `/domains/{domain}/federationConfiguration`, which needs
`Domain-InternalFederation.Read.All` and a role such as Security Reader,
Global Reader or Hybrid Identity Administrator.

`entra policy conditional-access` reads
`/identity/conditionalAccess/policies` and `entra policy security-defaults`
reads `/policies/identitySecurityDefaultsEnforcementPolicy`. Both need
`Policy.Read.All`; Microsoft lists Security Reader, Global Reader and
Conditional Access Administrator among the roles that may read policies.

`entra mfa coverage` needs all of the above. It also reads
`/groups/{id}/transitiveMembers` for groups that policies target, which needs
`GroupMember.Read.All` (`--groups`), and
`/roleManagement/directory/roleAssignments` for targeted directory roles,
which needs `RoleManagement.Read.Directory` and a role such as Directory
Readers or Global Reader. Neither is required: without them, the users those
policies target are reported as `coverage-unknown`. Add the second with
`entra auth refresh --roles`; it needs
administrator consent, and the setup script does not request it.

These routes refuse a missing permission and a missing role alike, with HTTP
403, so `entra` names both, keeping Graph's code and status in the error.
After an administrator grants consent, add the scopes:

```bash
entra auth refresh --domains --policies
```

### Which fields need `User.Read.All`

According to [Working with users in Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/resources/users),
`User.ReadBasic.All` limits reads of other users to `id`, `displayName`,
`givenName`, `surname`, `mail`, `userPrincipalName` and `photo` (Microsoft's
user profile documentation also notes `securityIdentifier` in basic contexts).

Other user properties that `entra user get` requests in summary mode or with
`--all` and `--group` require `User.Read.All`, including:

```text
jobTitle            officeLocation      businessPhones
mobilePhone         department          employeeId
employeeType        accountEnabled      createdDateTime
proxyAddresses      otherMails          mailNickname
onPremisesSamAccountName                usageLocation
```

`proxyAddresses` lists the email aliases configured on a user's directory
record. Inspecting it shows whether two addresses belong to one directory user
object or two.

### There is no primaryEmail or secondaryEmail

The Microsoft Graph `user` resource has neither `primaryEmail` nor
`secondaryEmail`, so looking for them in Graph output finds nothing even when
`User.Read.All` is granted. Microsoft
Graph stores user addresses across these properties:

| Property | Directory meaning | Permission |
|---|---|---|
| `mail` | Primary Simple Mail Transfer Protocol (SMTP) address recorded on the user | `User.ReadBasic.All` |
| `userPrincipalName` | User principal name (UPN), the sign-in name; often uses email syntax, though it need not receive mail | `User.ReadBasic.All` |
| `proxyAddresses` | Mailbox proxy addresses recorded in the directory; uppercase `SMTP:` marks the primary address and lowercase `smtp:` marks an alias | `User.Read.All` |
| `otherMails` | Additional email addresses recorded for the user | `User.Read.All` |
| `mailNickname` | Mail alias (local part) | `User.Read.All` |

`entra user get` prints `proxyAddresses` under `Mailbox addresses:` and
`otherMails` under `Other addresses:`, displaying the two directory
properties separately. Actual mail delivery depends on your mail
routing configuration.

## Create the app registration

Register the application with either the included setup script or the
Microsoft Entra admin center.

### Method 1: the setup script

`contrib/create-entra-app.sh` creates or updates the app registration, creates
or reuses its enterprise application (service principal), adds delegated
Microsoft Graph permissions, restricts assignment when requested, and grants
tenant-wide admin consent.

Prerequisites:

- Bash and the [Azure command-line interface (CLI)](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli) (`az`).
- An active `az login` session in the target tenant, signed in with the roles
  listed in [Before you start](#before-you-start). The script checks `az
  account show` and exits if the active Azure CLI tenant does not match
  `TENANT_ID`.
- `jq`, if you rely on automatic discovery of a saved `TENANT_ID` or
  `CLIENT_ID` from `entra`'s `config.json`. Saved-ID discovery matches
  `ENTRA_ACCOUNT` (or `default_account`) against canonical keys in
  `config.json`, ignoring case. It looks in macOS
  (`~/Library/Application Support/entra`) or X Desktop Group (XDG)
  (`${XDG_CONFIG_HOME:-$HOME/.config}/entra`) paths. On Windows Bash, set
  `ENTRA_CONFIG_DIR` explicitly or pass `TENANT_ID` and `CLIENT_ID`.

Run the script for a new registration:

```bash
export TENANT_ID=<tenant-id>
az login --tenant "$TENANT_ID"
ASSIGN_USERS="you@example.com" ./contrib/create-entra-app.sh
```

At completion, the script prints the application (client) ID, a verification
command and the `entra auth login` command to run next.

#### Assignment requirements and access control

Tenant-wide admin consent applies to the application across the directory. If
an enterprise application does not require user assignment, ordinary users in
the tenant can sign in through it and exercise consented delegated scopes such
as `User.Read.All`.

To prevent accidental tenant-wide exposure, the script refuses to run unless
at least one of these conditions holds:

- You set `ASSIGN_USERS` or `GROUP_OBJECT_ID`.
- You update an existing registration (`CLIENT_ID`) whose service principal
  already has `appRoleAssignmentRequired=true`.
- You set `ALLOW_ALL_TENANT_USERS=1`.

How assignment settings behave:

- When `ASSIGN_USERS` or `GROUP_OBJECT_ID` is set, the script sets
  `appRoleAssignmentRequired=true` on the service principal **before**
  granting admin consent. It then adds app-role assignments (using the default
  all-zero `appRoleId`) for the supplied principals. Existing user or group
  assignments on the service principal remain in place; the supplied variables
  add principals rather than replacing the current access list.
- If `az ad app permission admin-consent` keeps failing, which Security
  Defaults can cause with `AADSTS530035`, the script grants the same
  tenant-wide consent through Microsoft Graph instead, by creating the
  delegated permission grant or adding the requested scopes to the one that
  exists.
- `az ad app permission admin-consent` consents to everything the
  registration declares. When an existing registration declares a
  permission that `SCOPES` does not name, the script says so and grants
  consent through Microsoft Graph only, so a rerun consents to `SCOPES` and
  nothing else, and a permission somebody added and left unconsented stays
  that way.
- Unassigned regular users receive `AADSTS50105` when they try to sign in.
  Microsoft documents that the assignment requirement does not apply to
  Global Administrators; see Microsoft's
  guide on [restricting an app to a set of users](https://learn.microsoft.com/en-us/entra/identity-platform/howto-restrict-your-app-to-a-set-of-users).
- When `ALLOW_ALL_TENANT_USERS=1` is set without `ASSIGN_USERS` or
  `GROUP_OBJECT_ID`, the script leaves `appRoleAssignmentRequired` unchanged.
  On a newly created app, `appRoleAssignmentRequired` defaults to `false`, so
  any tenant user can sign in. On an app that already requires assignment,
  that restriction stays enabled.

#### Script environment variables

| Variable | Effect |
|---|---|
| `TENANT_ID` | Target directory (tenant) UUID. Falls back to `ENTRA_TENANT_ID`, then to the tenant saved in `config.json` (`common` is rejected). |
| `CLIENT_ID` | Existing application (client) ID to update. Falls back to `ENTRA_CLIENT_ID`, then to the client ID saved in `config.json`. When unset, the script creates a new app registration even if another registration already has `APP_NAME`. |
| `APP_NAME` | Display name for a newly created registration. Defaults to `Entra CLI (read-only directory lookups)`. |
| `SCOPES` | Space-separated Microsoft Graph delegated permission names to resolve and add. Defaults to the thirteen permissions in the first table above. Permissions the registration already has are kept. |
| `GROUP_OBJECT_ID` | Group object UUID to assign, and enable `appRoleAssignmentRequired=true`. |
| `ASSIGN_USERS` | Space-separated UPNs or user object IDs to assign, and enable `appRoleAssignmentRequired=true`. |
| `ALLOW_ALL_TENANT_USERS=1` | Permit running without `ASSIGN_USERS` or `GROUP_OBJECT_ID` when the app is not already restricted; leaves `appRoleAssignmentRequired` unchanged. |

#### Running the script again

After you sign in once with `entra auth login`, `config.json` holds the
account's `client_id` and `tenant_id`. On macOS and Linux with `jq` installed
(or with `ENTRA_CONFIG_DIR` set on Windows), re-running the script updates
that registration in place without needing `CLIENT_ID` or `TENANT_ID`. If the
service principal already requires assignment, you do not need to pass
assignment variables again:

```bash
./contrib/create-entra-app.sh
entra auth refresh --directory --lifecycle
```

Permission declarations and assignments are additive on a re-run: removing
an entry from an input variable does not delete it. The script grants admin
consent again on every run, and Microsoft warns that granting tenant-wide
consent can change existing tenant-wide grants, so check the grants afterwards
(see [Check that consent was granted](#check-that-consent-was-granted)).

- The script queries Microsoft Graph's service principal
  (`00000003-0000-0000-c000-000000000000`) dynamically for each scope name's
  permission UUID and adds missing delegated scopes. Removing a scope from
  `SCOPES` does not remove it from the app registration.
- Removing a user or group from `ASSIGN_USERS` or `GROUP_OBJECT_ID` does not
  delete their existing assignment. Already-assigned principals are skipped.
- When updating an existing `CLIENT_ID`, the script does not modify the
  registration's display name, sign-in audience, redirect Uniform Resource
  Identifiers (URIs) or
  `isFallbackPublicClient` setting.
- Each entry in `ASSIGN_USERS` is looked up with `az ad user show --id`, which
  accepts a UPN or object ID. Because a person's UPN can differ from their
  email address, check it with `az ad user show --id <upn-or-id> --query
  userPrincipalName -o tsv`. Unresolved users print a warning and are skipped
  without making the script exit non-zero. Other `az rest` assignment errors
  abort the script.

### Method 2: the Microsoft Entra admin center

1. Sign in to the [Microsoft Entra admin center](https://entra.microsoft.com)
   and open **Entra ID > App registrations > New registration**.
2. Enter a display name, such as `Entra CLI (read-only directory lookups)`.
3. Under **Supported account types**, select **Accounts in this organizational
   directory only** (single tenant).
4. Under **Redirect URI**, select **Public client/native (mobile & desktop)**
   and enter `http://localhost/callback`. Select **Register**.

   Browser sign-in binds a random loopback port on `127.0.0.1` and `::1` and sends
   `http://localhost:<port>/callback`. Microsoft Entra ignores the port when
   matching `http://localhost` redirect URIs on public clients, so one entry
   covers any port.
5. On **Overview**, copy **Application (client) ID** and **Directory (tenant)
   ID**.
6. Open **Authentication**. Under **Advanced settings**, set **Allow public
   client flows** to **Yes** and select **Save**. Device-code sign-in requires
   this setting.
7. Open **API permissions > Add a permission > Microsoft Graph > Delegated
   permissions**. Add `User.Read`, `offline_access`, `User.ReadBasic.All` and
   `User.Read.All`, plus any optional scopes your users need:
   `AuditLog.Read.All` (sign-in activity), `User-LifeCycleInfo.Read.All`
   (scheduled leave dates), `GroupMember.Read.All` (`user groups` and `group`),
   `LicenseAssignment.Read.All` (`licences list` and SKU names),
   `Reports.Read.All` with `ReportSettings.Read.All` (`reports`),
   `Domain.Read.All` with `Domain-InternalFederation.Read.All` (`domains`),
   and `Policy.Read.All` (`policy`).
8. To restrict who may use the app before granting tenant-wide consent, open
   **Entra ID > Enterprise applications** and select the application with the
   same name. Under **Properties**, set **Assignment required?** to **Yes**
   and select **Save**.
9. Under **Users and groups** on that enterprise application, select **Add
   user/group** and assign the users or groups permitted to run `entra`.
10. Return to the app registration's **API permissions** page, select **Grant
    admin consent for \<your organisation\>** and confirm. Every required
    permission should show granted status.

The admin-consent prompt states that consent applies to all users in the
organisation. Setting **Assignment required?** to **Yes** and assigning
specific users or groups restricts who can sign in (subject to Microsoft
Entra's Global Administrator exemption).

### Adding a permission to an existing registration

To add a single Microsoft Graph permission with Azure CLI, pass the published
Microsoft Graph application ID (`00000003-0000-0000-c000-000000000000`) and
the delegated scope ID (for example `e4c9e354-4dc5-45b8-9e7c-e1393b0b1a20` for
`AuditLog.Read.All`). Then grant admin consent and refresh:

```bash
az ad app permission add \
  --id <application-client-id> \
  --api 00000003-0000-0000-c000-000000000000 \
  --api-permissions e4c9e354-4dc5-45b8-9e7c-e1393b0b1a20=Scope
az ad app permission admin-consent --id <application-client-id>
entra auth refresh --directory
```

That `az` command consents to every permission the registration declares,
not only the one just added. Check the registration's API permissions first
when others may have added to them.

### Check that consent was granted

List the delegated permission grants recorded in Entra ID:

```bash
az ad app permission list-grants \
  --id <application-client-id> \
  --show-resource-name -o table
```

Then test with `entra`, pinning `--account` so `user manager` cannot switch to
another signed-in identity:

```bash
entra --account you@example.com auth status
entra --account you@example.com user manager someone-else@example.com
```

If `auth status` succeeds, the selected identity's token can read `/me`. A
failure on `user manager` does not automatically prove missing admin consent:
inspect the actual error code, the scopes requested at sign-in, the target
user and the account used. Without `--account`, `user` and `group` commands can
also switch to another stored identity in the same directory on authorization
refusals.

## Sign in

Sign in with `entra auth login` using your registration's client ID and tenant
ID.

### Registration resolution and ID validation

At `auth login`, `entra` resolves the client ID in this order:

1. `--client-id`, or `ENTRA_CLIENT_ID`.
2. The registration saved in `config.json` for `--account` (matched
   case-insensitively against canonical stored account emails only, without
   `/me` alias lookups), or else for `default_account`.
3. The single registration shared by every entry in `config.json`, when all
   saved entries have the same client ID and tenant ID. If saved accounts use
   different registrations, `entra` fails and asks for `--client-id` or
   `--account`.

The tenant ID resolves in this order:

1. `--tenant-id`, or `ENTRA_TENANT_ID`.
2. When `--client-id` was given explicitly: the tenant saved for `--account`
   (or `default_account`) if that entry used the same client ID, or else the
   single tenant shared by all saved entries for that client ID. If that
   client ID is saved against multiple tenants, `entra` fails and asks for
   `--tenant-id` or `--account`.
3. When reusing a saved client ID: that entry's saved tenant ID.
4. `common` (which single-tenant app registrations reject with `AADSTS50194`).

Validation rules:

- Client IDs must parse as UUIDs.
- Tenant IDs must parse as UUIDs or equal `common`, `organizations` or
  `consumers`. Tenant domain names such as `example.com` are rejected.
- `--no-input` (or `ENTRA_NO_INPUT=true`) rejects `auth login` before
  authentication starts because both login flows are interactive. It also
  rejects the `audit` commands before they read the audit sign-in, because
  that read asks for Touch ID.

`auth login` prints the chosen client ID and tenant ID (and the saved account
name when reusing one) to standard error before starting authentication. After
sign-in succeeds, both IDs are saved in `config.json` and in the account file.
Later logins, token refreshes and Graph commands do not need `--client-id`,
`--tenant-id` or the environment variables. Post-login commands read the IDs
saved for the selected account and ignore `ENTRA_CLIENT_ID` and
`ENTRA_TENANT_ID`. Administrators can distribute `ENTRA_CLIENT_ID` and
`ENTRA_TENANT_ID` to users through shell profiles or device management, so the
first sign-in needs no flags.

### Device-code and browser flows

Device-code sign-in is the default. It prints a verification URL and a user
code on standard error. Open that URL in a browser, on this or any other
device, enter the code and sign in. It suits headless or remote machines:

```bash
entra auth login --directory \
  --client-id <application-client-id> \
  --tenant-id <tenant-id>
```

Device polling clamps the server interval to 1-120 seconds and expiry to at
most 3600 seconds. It backs off on `slow_down` and suggests retrying with
`--browser` if Microsoft returns `access_denied` or `invalid_grant` (for
example when Conditional Access blocks device-code flows or requires a
compliant device).

Pass `--browser` to use the authorization code flow with PKCE and a loopback
listener on `127.0.0.1` and `::1`:

```bash
entra auth login --browser --directory \
  --client-id <application-client-id> \
  --tenant-id <tenant-id>
```

`--browser` sends `prompt=select_account` so Microsoft shows its account
picker rather than silently reusing an active browser session. It prints the
authorization URL on standard error if the system browser cannot open, waits
up to 15 minutes for the loopback callback, and validates the OAuth `state`
parameter before accepting a code or reporting a callback error. OAuth
requests, and the `/me` request that completes sign-in, use a fixed 30-second
timeout; `--timeout` and `ENTRA_TIMEOUT` apply to the Microsoft Graph requests
that commands make.

When sign-in finishes, `entra` reads `/me` and stores the account under
lowercase `mail`, falling back to lowercase `userPrincipalName` when `mail` is
empty or already names a different stored person (see
[Configuration and account metadata files](#configuration-and-account-metadata-files)). Confirm the stored account with:

```bash
entra auth list
entra whoami
```

If you sign in without `--directory`, `entra` prints a reminder that full
directory and sign-in-activity lookups need `--directory`. Add extra scopes
with repeatable `--scope <SCOPE>` flags; `entra` trims whitespace and removes
case-insensitive duplicates.

### Selecting among stored identities

You can store multiple signed-in accounts at once. Account selection and
fallback follow these rules:

- **Default account:** `auth login` sets `default_account` in `config.json`
  only when `default_account` is empty or does not match any stored account
  file. Subsequent logins preserve an existing valid default. When no valid
  default exists, selection starts with the first stored account in
  case-insensitive email order.
- **Privilege fallback (`user` and `group` commands that read):** When
  `--account` is omitted, the `entra user` and `entra group` commands that
  only read try the default account first. If Microsoft Graph
  returns a typed permission or sign-in-activity role refusal, `entra` writes
  a `notice:` line to standard error and tries the remaining stored accounts
  in case-insensitive email order. Only an account signed in to the same
  directory as the default one is tried; any other is skipped with a
  `notice:`, because it would answer about a different directory's people.
  Two accounts saved against the same tenant ID are in the same directory, and
  two saved against different tenant IDs are not. When either was saved
  against a name that fits any tenant (`common`, `organizations` or
  `consumers`), or `config.json` and its account file disagree about its
  tenant, `entra` reads each account's directory ID from Graph's
  `/organization` and compares those; an account whose directory cannot be
  read is skipped, and so is one whose stored sign-in cannot be opened. When
  another account answers, `--json` names it as `"account"` in the
  `{results, count}` envelope. Network, timeout and data errors never
  switch accounts. `user get --jsonl` is the exception: a batch uses one
  account and stops on a refusal. So are the listings `user deleted` and
  `user guests`.
- **Commands that change the directory:** They use one account, the default
  or `--account`, and never another. A default that is no longer signed in
  is refused, and so are several accounts with no default: the command will
  not pick one. `--account` must be the account's name exactly as
  `entra auth list` shows it; an alias is refused, because resolving one
  asks each stored sign-in who it is, and a sign-in that cannot answer
  would leave the match unproven. When the account file records which
  directory object signed in, the token must belong to that object, or
  nothing is sent: the credential store is shared by every
  `ENTRA_CONFIG_DIR`, and a sign-in elsewhere under the same name could
  have replaced the token. A token Graph refuses part-way is not replaced.
- **Single-account commands:** `licences`, `reports`, `mfa`, `domains`,
  `policy`, `role`, `app`, `device`, `log`, `audit`, `whoami`, `auth status`
  and `auth refresh` use one
  selected account (the default or `--account`) and never fall back. When a
  `licences`, `reports`, `mfa`, `domains`, `policy`, `role`, `app`, `device` or
  `log` command is refused under the default account, the error suggests
  `--account <email>`. `audit` commands
  match `--account` exactly against stored accounts with no `/me` alias lookup,
  and without `--account` refuse an unresolved default or several accounts with
  no default.
- **Explicit `--account`:** For commands that use stored credentials,
  `--account` (or `ENTRA_ACCOUNT`) pins execution to that selected identity
  and disables fallback. During everyday `auth login`, `--account` selects saved
  registration metadata in `config.json`; it does not constrain which identity
  authenticates in the browser or device-code prompt (during `auth login
  --audit`, signing in as a different account fails with
  `AuditAccountMismatch`).

How `--account` resolves an identifier against stored credentials:

1. If the identifier matches a stored account's canonical email
   case-insensitively, `entra` selects it locally without network calls.
2. Otherwise, `entra` reads `/me` for stored accounts and compares the
   identifier case-insensitively against `mail`, `userPrincipalName` and the
   address part of `proxyAddresses`. It never matches on display names.
3. A single `/me` match is selected even if another stored account could not
   be inspected. Multiple matches fail as ambiguous. If no match is found, the
   error lists the stored accounts and any accounts whose profiles were
   unavailable. Windows credential-lock errors (`CredentialLockBusy`,
   `CredentialLockFailed`) are returned directly rather than treated as an
   unmatched account.

```bash
entra --account alex.smith@login.example.test whoami
```

### Adding scopes without signing in again

After an administrator consents to a new permission, run `entra auth refresh`
to redeem the stored refresh token non-interactively (`auth refresh` remains
available when `--no-input` is set):

```bash
entra auth refresh --directory
```

`auth refresh` accepts every scope flag of `auth login` (`--directory`,
`--lifecycle`, `--groups`, `--licences`, `--reports`, `--domains`,
`--policies`, `--roles`, `--sign-in-methods`, `--apps`, `--devices`, the
five `-write` flags and `--apps-consent`) and repeatable `--scope <SCOPE>`:

```bash
entra auth refresh --scope User.Read.All
```

**Refresh is strictly additive.** With no scope flags, it requests the scopes
stored with the token. With flags, it strips any
`https://graph.microsoft.com/` prefix from stored scopes and merges the
requested scopes with every stored scope case-insensitively. Refresh never
narrows a session. To request fewer scopes, run `entra auth login` with only
the flags you want (note that Microsoft Entra may still return previously
consented scopes in issued tokens unless grants are revoked).

Microsoft Entra rejects the refresh if any requested or stored scope lacks
consent. If an administrator withdraws consent for a stored scope, run
`entra auth login` again without it.

### Signing out

Remove a stored account's local credential and account file with:

```bash
entra auth logout
entra auth logout jane.doe@example.com
```

`auth logout` chooses the account in this order: positional `ACCOUNT`, then
`--account` (or `ENTRA_ACCOUNT`), then the default account. Alias lookup works
the same way as `--account`.

Logout deletes the credential from the operating system (OS) store and removes
the account's file under `accounts/`. It also removes the account's audit
sign-in, if any; `auth logout --audit` removes only that (see
[Status, listing and sign-out](#status-listing-and-sign-out)). Removing the current `default_account`
moves `default_account` to the first remaining stored account in
case-insensitive email order, or clears it when none remain. Logout does not
revoke Microsoft sessions or remove saved registration entries from
`config.json`.

## Token storage

Tokens live only in the OS credential store under service name **`entra`** and
key `entra:token:<lowercase-email>`. Here `<lowercase-email>` is the account
name that `entra auth list` shows: the lowercase `mail` from `/me`, or the
lowercase `userPrincipalName` when `mail` is empty or already taken.
Tokens are never written to plain files, and the service name stays separate
from other Microsoft Graph tools.

| Platform | Credential store | Behaviour |
|---|---|---|
| macOS | Login Keychain | One generic-password item per account, carrying an account-specific `entra` label and description `Microsoft Entra ID access token`. Updates modify the item and metadata in place so Keychain access-control lists (ACLs) remain intact. |
| Windows | Credential Manager | Because Credential Manager limits a single blob to 2560 bytes, `entra` splits each token across several entries and serialises access with a per-user lock file (`%LOCALAPPDATA%\entra\credentials.lock`). |
| Linux | Kernel key-retention service (`keyutils`) | One entry per account in kernel memory only (not Secret Service). Entries need no desktop session, do not survive a reboot, and expire after kernel inactivity timeouts; see [troubleshooting](troubleshooting.md#could-not-be-found-in-the-keyring). |

Platform details:

- **macOS item label and code signing:** Keychain items carry an
  account-specific label, `entra — <lowercase-email>`, and the description
  "Microsoft Entra ID access token", so authorization prompts identify both
  the CLI and the account.
  Keychain "Always Allow" grants are tied to the binary's code-signing
  identity. Official releases from `v0.1.1` onward use a stable Developer ID
  signature (`com.aberoham.entra`, team `2VLHJGU477`), so grants can survive
  upgrades. Local `cargo build` binaries use ad-hoc signatures that change on
  every build and can trigger new prompts; use `./contrib/resign.sh` or
  `./contrib/install.sh` for source builds (see
  [troubleshooting](troubleshooting.md#macos-keychain-prompts-after-every-upgrade)).
  `--no-input` does not suppress OS credential-store authorization dialogs.
- **Windows lock and update guarantees:** The exclusive lock file is per OS
  user, covers Credential Manager reads, writes and deletes, and is released
  before network refresh calls. It stays under `%LOCALAPPDATA%\entra\` even
  when `ENTRA_CONFIG_DIR` moves config files. Contention times out after 10
  seconds with `CredentialLockBusy`; failures finding, creating, opening or
  locking the file return `CredentialLockFailed`. The lock covers one machine
  only and does not serialise roaming credentials across machines. The token
  is split into numbered chunks; the canonical entry holds a header pointing
  to the chunks in one of two alternating sets, and sign-out deletes the
  header before removing the chunks from both sets. During writes, failures before the header entry switches preserve the previous
  credential; after the header switches, the new credential is live, though a
  failure while deleting old entries still makes the operation return an
  error.

### Configuration and account metadata files

Non-secret metadata is stored under the platform configuration directory
(override with `ENTRA_CONFIG_DIR`):

| Platform | Default configuration directory |
|---|---|
| macOS | `~/Library/Application Support/entra/` |
| Linux | `$XDG_CONFIG_HOME/entra/` (usually `~/.config/entra/`) |
| Windows | `%APPDATA%\entra\` |

Metadata files:

- `config.json`: holds `default_account`, the `clients` map of `client_id`
  and `tenant_id` per account, and, for accounts with an audit sign-in, the
  `audit_clients` map of the audit registration's `client_id` and
  `tenant_id`. Loading `config.json` rejects symlinks and, on
  Unix-like systems, repairs file permissions broader than `0600`.
- `accounts/<account>.json`: holds `email`, `display_name`, `tenant_id`,
  `client_id`, `login_time` and `object_id` for each signed-in account. Files
  written before `object_id` was recorded do not have it.

An account is named by the lowercase primary email address of the person who
signed in, or by their sign-in name when they have no mail address. One
exception keeps two different people apart: when that email address already
names a stored account for a different directory object, the new sign-in is
stored under its sign-in name instead, and `auth login` says so on standard
error. This happens when you sign in as a guest in a second tenant, where
your mail address is normally your home address. Signing in again as the same
object replaces its token as before. For a stored account with no `object_id`,
the two are different only when both were signed in through a specific tenant
ID and the IDs differ. When the sign-in name is taken by a different object
too, or is the same address, there is no free name: `auth login` fails and
names the stored account to sign out first. It also fails when the account
file under that name is there but cannot be read, and names the file.

The check reads the account files of the configuration directory in use.
The credential store is shared by every `ENTRA_CONFIG_DIR`, so two
configuration directories that sign in under the same account name share one
token, and the later sign-in replaces it.

On Unix-like systems, a directory that `entra` creates has mode `0700`, and
metadata files are written atomically with mode `0600`. A directory that
already exists keeps its permissions, since `ENTRA_CONFIG_DIR` may name one
used for other things. If it or its `accounts` directory belongs to another
user (`root` excepted), or its group or other users can write to either, every command that reads the configuration or the
stored accounts refuses to run, because whoever can replace these files
chooses the app registration and tenant a sign-in goes through; remove that
access with `chmod go-w`, or choose a directory of your own. If they can only list one of them, a command that
saves metadata, such as `auth login`, warns that the names of the signed-in
accounts are visible and carries on. None of this applies on Windows, where
the directory inherits the profile's access control.

### Token renewal and fallback

Commands reuse the stored access token until 60 seconds before its recorded
expiry (`expires_at`). When background refresh runs:

- If background refresh fails, `entra` reuses the existing access token while
  its recorded expiry has not passed (logged in `--verbose` output), except
  when a refreshed token response carries an audit scope
  (`AuditScopeInEverydayToken`), which is refused immediately. Once
  hard-expired, the command fails.
- If refresh succeeds on the network but saving to the credential store fails,
  the current command uses the newly issued token and reports the persistence
  failure only in `--verbose` output.
- Explicit `entra auth refresh` requires both the network refresh and
  credential-store persistence to succeed.
- On read commands, if Microsoft Graph refuses the access token with HTTP 401
  although its recorded expiry has not passed, as after a revocation, with a
  wrong local clock, or for a stored token with no expiry, `entra` redeems the
  refresh token once and repeats the read. If that refresh fails, or Graph
  refuses the new token too, the command fails and names `entra auth login`. A
  401 that names a missing permission
  (`Authentication_MSGraphPermissionMissing`) is a permission refusal and is
  not retried this way. The check `auth status` makes does not do this: it
  reports on the stored token as it is. (Resolving an `--account` alias reads
  each stored account's profile first, as for any command, and that read can
  refresh.) Neither do directory-write commands (which keep the token they
  started with) or the audit commands, which never renew their token during a
  command, and the request that creates an audit query is never sent twice.

## The audit sign-in

The audit commands
([command reference](command-reference.md#audit-log-queries)) query the
Microsoft 365 unified audit log, for example to see who created an eDiscovery
case or requested an export. That
needs the delegated permission `AuditLogsQuery.Read.All`, which reads audit
records from every service on behalf of the signed-in user. `entra` keeps it
out of the everyday sign-in entirely: the audit sign-in has its own app
registration, its own credential, and a keychain item that macOS releases only
after Touch ID.

### Which permission

`AuditLogsQuery.Read.All` is the only permission that returns eDiscovery audit
records. Each single-service permission (`AuditLogsQuery-Exchange.Read.All`,
`-Entra`, `-SharePoint`, `-OneDrive`, `-CRM` and `-Endpoint`) creates audit
queries that succeed and return no records, so a narrower permission fails
silently. This was observed on 29 November 2026 in one tenant, with one
registration per permission and a token that carried that permission alone,
for the `discovery` and `aeD` record types; Microsoft does not document it. For
that reason `auth login --audit` warns when the granted scopes lack
`AuditLogsQuery.Read.All`, or when the identity platform reports no scopes.

### Why a second registration

The identity platform can return every scope a user has consented to on a
registration, whatever the sign-in asked for. If the audit permission were
consented on the everyday registration, the everyday token would carry it
after the next ordinary sign-in. So:

- The audit registration requests only `offline_access`, `User.Read` and
  `AuditLogsQuery.Read.All`, requires assignment, and has per-user consent for
  each assigned person, never tenant-wide consent.
- No everyday `auth login` or `auth refresh` requests an audit scope (any
  scope whose name, after a resource prefix, begins with `AuditLogsQuery`, in
  any case). `--scope` with one is refused with `AuditScopeRefused` before any
  network call.
- Everyday `auth login` refuses a client ID saved as an audit registration,
  and `auth login --audit` refuses one saved as an everyday registration, with
  `AuditClientConflict`.
- An everyday token response that carries an audit scope is not stored or
  used, and neither is an everyday credential stored with one. Both fail with
  `AuditScopeInEverydayToken`; see
  [troubleshooting](troubleshooting.md#auditscopeineverydaytoken) for the
  recovery.
- These checks read the scopes the identity platform reports. When a response
  reports none, `entra` cannot tell what the token grants, so two rules do not
  depend on that list: the audit routes are only ever called with a token
  redeemed from the audit credential, and the setup script's audit mode never
  grants anything on the everyday registration.

### Create the audit registration

Run the setup script in audit mode. It prints its plan and changes nothing
unless `APPLY=1` is set:

```bash
export TENANT_ID=<tenant-id>
az login --tenant "$TENANT_ID"
AUDIT=1 AUDIT_USERS="you@example.com" ./contrib/create-entra-app.sh
AUDIT=1 AUDIT_USERS="you@example.com" APPLY=1 ./contrib/create-entra-app.sh
```

| Variable | Effect |
|---|---|
| `AUDIT=1` | Run audit mode. The everyday variables (`CLIENT_ID`, `APP_NAME`, `SCOPES`, `GROUP_OBJECT_ID`, `ASSIGN_USERS`, `ALLOW_ALL_TENANT_USERS`) do not apply; the last three are refused. |
| `AUDIT_USERS` | Required. Space-separated UPNs or user object IDs to assign and consent for. A name that does not resolve stops the run before any change. |
| `AUDIT_CLIENT_ID` | The audit registration. Falls back to the audit registration saved in `config.json` (`audit_clients`), then to the one registration named `AUDIT_APP_NAME`; when none exists the script creates one, and when several do it stops. |
| `AUDIT_APP_NAME` | Display name to find or create. Defaults to `Entra CLI (audit log queries)`. |
| `APPLY=1` | Make the changes in the plan. |

Audit mode needs `jq`, and stops without it. Before any change the script
refuses a registration that is also an everyday one (`CLIENT_ID`,
`ENTRA_CLIENT_ID`, or the client of any account in `config.json` or the
account files), that is not a single-tenant public client with the redirect
URI `http://localhost/callback`, that requests any permission besides the
three above, or that has a tenant-wide (`AllPrincipals`) consent grant. With
`APPLY=1` it creates what is missing, requires assignment before any consent
exists, assigns each named user, and creates or corrects one per-user
(`Principal`) grant of exactly the three scopes for each. It never runs
`az ad app permission admin-consent`. It reads every page of each Microsoft
Graph list it checks, and stops if any read fails. It then reads back the
assignment requirement, each user's assignment and each grant, and fails if
any differs from the plan.

Granting consent on behalf of another person needs Privileged Role
Administrator, Application Administrator or Cloud Application Administrator;
see Microsoft's guide on
[granting consent on behalf of a single user](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-consent-single-user).

### Sign in

```bash
entra auth login --audit --account <email> --audit-client-id <audit-application-client-id> --tenant-id <tenant-id>
```

The setup script prints this command with the IDs filled in. Pass
`--account` unless the person signing in is the default account.

- It needs the signed macOS release build (from GitHub or Homebrew) on a Mac
  with Touch ID and at least one enrolled finger. A source build, a re-signed
  copy, Linux and Windows refuse with `ProtectedStoreUnavailable` before the
  sign-in starts.
- It needs an everyday sign-in for the same address. `--account` must name a
  stored account exactly, with no alias lookup; without it the default account
  is used. Signing in as anyone else stores nothing and fails with
  `AuditAccountMismatch`.
- The client ID comes from `--audit-client-id` or `ENTRA_AUDIT_CLIENT_ID`,
  else the audit registration saved at an earlier audit sign-in. `--client-id`
  and `ENTRA_CLIENT_ID` are never used; `--client-id` on the command line is
  refused with `--audit`.
- The tenant comes from `--tenant-id`, else the saved audit tenant, else the
  everyday sign-in's tenant. It must be a directory ID, not `common`,
  `organizations` or `consumers`, and must match the everyday sign-in's. An
  everyday sign-in made through `common` has no directory ID to compare, so
  the audit sign-in is refused until the everyday one is repeated with
  `entra auth login --tenant-id <tenant-id>`.
- The audit registration must differ from every everyday registration that
  `config.json` or an account file records, for any account.
- The sign-in raises no Touch ID prompt. Signing in again replaces the stored
  audit credential.
- `config.json` gains `audit_clients`, with the audit client ID and tenant ID
  for the account. `clients`, `default_account`, the account files and the
  everyday credential do not change.

### What Touch ID protects

The audit credential is a generic-password item in the macOS data protection
keychain: service `entra`, account `entra:audit-token:<lowercase-email>`,
label `entra — audit — <lowercase-email>`, in the access group
`2VLHJGU477.com.aberoham.entra`. It is readable only on this Mac while it is
unlocked (`WhenUnlockedThisDeviceOnly`), and only after Touch ID for the
fingers enrolled when it was stored (`biometryCurrentSet`), with no password
fallback. It holds a version, the address, the tenant and client IDs, the
granted scope and the refresh token; no access token is stored.

- Only a program signed with the release bundle's identity and provisioning
  profile can ask for the item. A locally built or re-signed copy of the same
  code is refused by the keychain.
- Adding or removing an enrolled finger makes the item unreadable; sign in
  again with `auth login --audit`.
- Each audit command reads the item once, with a Touch ID prompt that names
  the command, redeems the refresh token for an access token held in memory,
  and replaces the stored refresh token in place when the identity platform
  issues a new one. The in-place update passes on the read's Touch ID
  approval, which in the keychain self-test of `v0.7.0-rc.2` raised no prompt
  of its own, so a command should ask for one fingerprint. The prompt should
  read "Entra is trying to use the audit sign-in of <email> for
  'entra <command>'"; the self-test showed its own reason text in the same
  way. These steps run under a per-account lock file in the
  per-user local data directory, which `auth login --audit` and
  `auth logout` also hold while they change the item and `config.json`.
- A cancelled prompt, Touch ID being unavailable or locked out, a session with
  no desktop login such as Secure Shell (SSH), and any other keychain refusal end the command
  with an error. Nothing falls back to an unprotected copy.
- The protection covers the refresh token stored by this installation. It
  does not stop the same person signing in afresh through another program,
  and it does not shorten the life of an access token already issued.

### Status, listing and sign-out

`auth list` (an `AUDIT` column, `audit` in JSON) and `auth status`
(`Audit sign-in:`, `audit` in JSON) report whether an audit sign-in is
configured, from `config.json` alone. They never read the protected item, so
they never raise a prompt. `auth refresh` never touches the audit credential.

`auth logout` removes both sign-ins and the `audit_clients` entry;
`auth logout --audit` removes only the audit sign-in and its entry. Deleting
the item needs no Touch ID. A build that cannot reach the protected keychain
still signs out the everyday account, removes the `audit_clients` entry, and
warns that the item stays in the keychain. Remove it in Keychain Access, or
sign in again and run `auth logout --audit` with the release build; `auth logout --audit` on such a build refuses before
changing anything.

## Diagnostics

Check saved accounts, live token validity and request details with:

```bash
entra auth list            # list saved account metadata (* marks default)
entra auth status          # test the selected account's token against /me
entra whoami               # show the directory profile of the selected account
entra --verbose <command>  # print Graph URLs and OAuth steps on standard error
```

`auth list` enumerates saved `accounts/*.json` metadata only. It does not
check whether credentials still exist in the OS store or whether Microsoft
Entra still accepts them (important after a Linux reboot or keyring expiry).
Use `auth status` to perform a live Microsoft Graph `/me` call.

### JSON output and error codes

All `auth` commands honour `--json`, returning `{"results": ..., "count":
...}` (or the inner value alone with `--results-only`):

- `auth login --json`: `{"account", "displayName", "tenantId", "clientId"}`
  (`displayName` honours `--wrap-untrusted`).
- `auth refresh --json`: `{"account", "expiresAt", "scope"}`.
- `auth login --audit --json`: `{"account", "audit": true, "scope"}`.
- `auth logout --json`: `{"account", "signedOut", "auditSignedOut"}`.
- `auth list --json`: array of `{"email", "display_name", "tenant_id",
  "client_id", "login_time", "audit"}` objects, with `"object_id"` for an
  account signed in since it was recorded.
- `auth status --json`: the `whoami` user profile in `results`, with
  `"account"`, `"audit"` and `"expiresAt"` (the actual expiry of the token
  used, even if persistence failed) added to the envelope.

In `--json` mode, errors print `{"error": {"code": ..., "status": ...,
"message": ...}}` on standard output and exit `1`. With `--wrap-untrusted`, an
`untrustedNotice` beside `error` explains any markers in the message:

| Error code | Meaning |
|---|---|
| `ResourceNotFound` | No user or group matches the key (`status` 404), or Graph returned `Request_ResourceNotFound` (`status` as Graph sent it) |
| `AmbiguousUser` | A name or address matched more than one directory user (`status` 0) |
| `AmbiguousGroup` | An address matched more than one group (`status` 0) |
| `InexactNameMatch` | Under `--json` or `--plain`, a name key matched only as a prefix rather than an exact display name or surname (`status` 0) |
| `Authorization_RequestDenied` | Missing-permission error (or `AccountNotAllowed` when the stored token already holds the scope, in which case the message says the account itself lacks the required role); the message names the permission or role. `status` is the one Graph sent, or 403 when `entra` found the refusal itself, such as groups returned without names |
| `Authentication_MSGraphPermissionMissing` | Graph's other missing-permission code, kept with the status Graph sent; the message names the permission as for `Authorization_RequestDenied` |
| `Authentication_RequestFromUnsupportedUserRole` | HTTP 403 unsupported Entra role for `signInActivity` |
| `CredentialLockBusy` | Windows `credentials.lock` timed out after 10 seconds, or an audit credential's lock after 120 seconds (`status` 0) |
| `CredentialLockFailed` | Windows `credentials.lock`, or an audit credential's lock, could not be found, opened or locked (`status` 0) |
| `AuditScopeRefused` | An audit scope was passed to everyday `auth login` or `auth refresh` |
| `AuditClientConflict` | The everyday and audit sign-ins named the same registration |
| `AuditScopeInEverydayToken` | An everyday token was granted, or stored with, an audit scope; it was not stored or used |
| `AuditNeedsEverydaySignIn` | `auth login --audit --account` names an address with no everyday sign-in (with no stored account at all, the error is `CommandFailed`) |
| `AuditAccountMismatch` | The audit sign-in completed as a different account; nothing was stored |
| `ProtectedStoreUnavailable` | This build or platform cannot use the protected keychain |
| `ProtectedCredentialCancelled` | The Touch ID prompt was cancelled |
| `ProtectedCredentialNotFound` | No audit credential is stored for the account |
| `ProtectedCredentialMissingEntitlement` | The keychain refused this copy of `entra` (`OSStatus` -34018) |
| `ProtectedCredentialBiometryUnavailable` | Touch ID is unavailable, not enrolled or locked out |
| `ProtectedCredentialRefused` | Any other keychain refusal; the message keeps the `OSStatus` |
| `WriteRefused` | `--no-write` refused `audit query create` or a command that changes the directory (under `group`, `user`, `role`, `mfa` or `app`) before sign-in |
| `NotWritable` | A command that changes the directory refused what it was asked to change, before sending anything: a person or group synchronised from on-premises, a group managed by Exchange, a role-assignable group, a group with a membership rule (`add-member` and `remove-member`), the account the command is signed in with, the application it is signed in through, an application registered in another organisation, or a password named to `mfa remove-method` |
| `WriteOutcomeUnknown` | The answer to a change was lost and reading the object did not settle it; the change was not sent again |
| `AuditQueryOutcomeUnknown` | The answer to `audit query create` was lost and the query was not found by its name; it was not sent again |
| `AuditQueryFailed`, `AuditQueryCancelled` | `audit query get --wait` or `audit records` read that final status; the query has no records |
| `AuditQueryStatusUnknown` | `audit query get --wait` or `audit records` read a status this build does not know; the query may still be running, so read it again before creating another |
| `AuditQueryWaitTimeout` | `audit query get --wait` reached `--wait-timeout`; the query keeps running |
| `AuditQueryNotFinished` | `audit records` read a query that is still `notStarted` or `running`; wait with `audit query get --wait` |
| `AuditRecordsTooLarge` | `audit records` passed 100,000 records, or 256 MiB with `--json`; use `--jsonl` or `--count-by` |
| Preserved Graph or OAuth code | Server error code (such as `S2SUnauthorized`) with HTTP status. Exceptions return `CommandFailed` with `status` 0: device-code `access_denied` and `invalid_grant`, browser callback errors, and a failed profile request during sign-in |
| `CommandFailed` | Local validation, keyring or wrapped error (`status` 0); `consent_required` / `AADSTS65001` on `auth refresh` is converted to `CommandFailed` with remedial guidance |

## Environment variables

Every global flag and login ID flag has an environment variable equivalent:

| Variable | Equivalent flag | Notes |
|---|---|---|
| `ENTRA_CLIENT_ID` | `auth login --client-id` | Read by `auth login` and `create-entra-app.sh`; ignored by post-login commands |
| `ENTRA_TENANT_ID` | `auth login --tenant-id` | Read by `auth login` and `create-entra-app.sh`; ignored by post-login commands |
| `ENTRA_AUDIT_CLIENT_ID` | `auth login --audit-client-id` | Read by `auth login --audit` only; ignored by everyday sign-ins |
| `ENTRA_ACCOUNT` | `--account` | Selects stored identity (or saved registration at `auth login`); also read by `create-entra-app.sh` |
| `ENTRA_JSON` | `--json` | Boolean (`true` or `false`). It wins over `--plain` and `ENTRA_PLAIN`: the output is JSON, with a `warning:` on standard error |
| `ENTRA_PLAIN` | `--plain` | Tab-separated output with no header row: rows for a list, `field<TAB>value` lines for a single record |
| `ENTRA_SELECT` | `--select` | Comma-separated table or `--plain` list column names; no effect on a single record's `field<TAB>value` lines |
| `ENTRA_RESULTS_ONLY` | `--results-only` | Omit the `{results, count}` JSON envelope |
| `ENTRA_TIMEOUT` | `--timeout` | Per-request timeout in seconds for command Graph requests (`0` means `60`, max `600`); OAuth requests and the sign-in `/me` request use a fixed 30-second timeout |
| `ENTRA_VERBOSE` | `--verbose` | Print request and authentication steps on standard error |
| `ENTRA_NO_WRITE` | `--no-write` | Refuses `audit query create` and every command that changes the directory (under `group`, `user`, `role`, `mfa` and `app`), the commands that create or change anything in the tenant; does not stop `auth login`, `auth refresh` or `auth logout` from updating local credentials and metadata |
| `ENTRA_NO_INPUT` | `--no-input` | Rejects `auth login` and the `audit` commands, which ask for Touch ID, before they start; `auth refresh` stays available; does not suppress OS credential-store dialogs |
| `ENTRA_WRAP_UNTRUSTED` | `--wrap-untrusted` | Mark directory free text with `[UNTRUSTED:<id>]` wrappers in JSON output, `audit records --jsonl` and `user get --jsonl`; error messages mark the people they name and Graph's text; outside audit output (`objectId`, `userPrincipalName` and `auditData` strings), address fields and object IDs are left unmarked, and deep records, several `user list` exports and `auth list` are not wrapped, as `entra --help` lists under `--wrap-untrusted` |
| `ENTRA_CONFIG_DIR` | none | Override directory for `config.json` and `accounts/`; does not move OS keyring items or lock files (Windows `credentials.lock` and macOS audit lock files) |

## Microsoft references

- [Register an application](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)
- [Redirect URI restrictions, including localhost ports](https://learn.microsoft.com/en-us/entra/identity-platform/reply-url)
- [Grant tenant-wide admin consent](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent)
- [Restrict an application to a set of users](https://learn.microsoft.com/en-us/entra/identity-platform/howto-restrict-your-app-to-a-set-of-users)
- [Access tokens in the Microsoft identity platform](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)
- [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
- [User.Read.All in the permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference#userreadall)
- [AuditLog.Read.All in the permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference#auditlogreadall)
- [GroupMember.Read.All in the permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference#groupmemberreadall)
- [LicenseAssignment.Read.All in the permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference#licenseassignmentreadall)
- [Working with users in Microsoft Graph](https://learn.microsoft.com/en-us/graph/api/resources/users)
- [User resource type properties](https://learn.microsoft.com/en-us/graph/api/resources/user)
- [signInActivity resource type](https://learn.microsoft.com/en-us/graph/api/resources/signinactivity)
- [Roles allowed to read sign-in activity](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph#common-errors)
- [List subscribed licences, with the roles a delegated caller needs](https://learn.microsoft.com/en-us/graph/api/subscribedsku-list)
- [List a user's direct memberships](https://learn.microsoft.com/en-us/graph/api/user-list-memberof)
- [List a user's manager](https://learn.microsoft.com/en-us/graph/api/user-list-manager)
- [Get Microsoft 365 Copilot usage user detail](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/api/admin-settings/reports/copilotreportroot-getmicrosoft365copilotusageuserdetail)
