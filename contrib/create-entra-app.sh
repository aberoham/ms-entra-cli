#!/usr/bin/env bash
set -euo pipefail
# SCOPES and ASSIGN_USERS are split on spaces; a wildcard in either must stay
# a literal word, not expand to file names in the current directory.
set -f

# Creates a single-tenant public-client app registration for entra, named
# "Entra CLI (read-only directory lookups)" unless APP_NAME says otherwise,
# with its service principal. It adds the delegated Graph permissions, grants
# admin consent and restricts who may sign in through it.
#
# The permission that matters here is delegated User.Read.All. It is what makes
# a manager lookup possible and it covers the whole directory, so this script
# refuses to run without an assignment unless ALLOW_ALL_TENANT_USERS=1 is set
# deliberately. Consent granted for "all users in your organisation" on an app
# nobody is assigned to is a far wider grant than the task needs.
# See docs/auth.md for the walkthrough.
#
# Usage:
#   TENANT_ID=<tenant-guid> ./contrib/create-entra-app.sh
#
# TENANT_ID and CLIENT_ID fall back to ENTRA_TENANT_ID and ENTRA_CLIENT_ID,
# then to the registration saved by the last `entra auth login` (for
# ENTRA_ACCOUNT, else the default account; reading it needs jq). A known
# CLIENT_ID updates that registration in place rather than looking one up by
# display name, so re-running to add a permission never creates a second app.
# Re-running against an app that already requires assignment needs no new
# assignment variables.
#
# Optional environment overrides:
#   CLIENT_ID        application (client) ID of an existing registration to update
#   APP_NAME         display name             (default: "Entra CLI (read-only directory lookups)")
#   SCOPES           space-separated scopes   (default includes AuditLog.Read.All,
#                    User-LifeCycleInfo.Read.All, GroupMember.Read.All,
#                    LicenseAssignment.Read.All, Reports.Read.All,
#                    ReportSettings.Read.All, Domain.Read.All,
#                    Domain-InternalFederation.Read.All and Policy.Read.All.
#                    Name others to add them to a registration, such as
#                    Application.Read.All or the permissions that let
#                    entra change the directory, applications included;
#                    see docs/auth.md)
#   GROUP_OBJECT_ID  group object ID to assign
#   ASSIGN_USERS     space-separated user UPNs (or object IDs) to assign
#   ALLOW_ALL_TENANT_USERS=1 to intentionally allow any tenant user to sign in
# Providing either assignment variable also sets appRoleAssignmentRequired=true,
# so ONLY the assigned principals can sign in through the app. Without an
# assignment, ALLOW_ALL_TENANT_USERS=1 is required as an explicit opt-in.
#
# Audit mode (AUDIT=1) creates or checks a second, separate registration for
# `entra auth login --audit`, and none of the variables above apply to it:
#   AUDIT_USERS      required: space-separated UPNs (or object IDs) who may use it
#   AUDIT_CLIENT_ID  the audit registration (default: the one saved by
#                    `entra auth login --audit`, else the one registration
#                    named AUDIT_APP_NAME, else a new one)
#   AUDIT_APP_NAME   display name             (default: "Entra CLI (audit log queries)")
#   APPLY=1          make the changes; without it the script prints its plan
# It needs jq. It requests only offline_access, User.Read and
# AuditLogsQuery.Read.All, and refuses a registration that requests more, that
# has tenant-wide consent, that is an everyday registration, or that is not a
# single-tenant public client with the http://localhost/callback redirect. It requires assignment, assigns and
# consents for each named user only, never grants admin consent, and reads
# back what it set.
#   TENANT_ID=<tenant-guid> AUDIT=1 AUDIT_USERS="alex@example.com" ./contrib/create-entra-app.sh
#
# Finding IDs:
#   your own UPN:      az ad signed-in-user show --query userPrincipalName -o tsv
#   a group's ID:      az ad group show --group "<display name>" --query id -o tsv
#   browse groups:     az ad group list --query "[].{name:displayName,id:id}" -o table
#
# Requires: az CLI, logged in (az login --tenant $TENANT_ID) as a user who can
# create applications; admin consent additionally needs Cloud
# Application Administrator, Application Administrator or a higher role.

# entra_config_dir prints the directory that holds entra's config.json.
entra_config_dir() {
  if [ -n "${ENTRA_CONFIG_DIR:-}" ]; then
    printf '%s\n' "$ENTRA_CONFIG_DIR"
  elif [ "$(uname -s)" = Darwin ]; then
    printf '%s\n' "$HOME/Library/Application Support/entra"
  else
    printf '%s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/entra"
  fi
}

# saved_everyday_clients prints every everyday client_id entra saved, for any
# account, from config.json and the account files. It fails if a file cannot
# be read, so a check that depends on it cannot pass by default.
saved_everyday_clients() {
  local dir
  dir="$(entra_config_dir)"
  if [ -f "$dir/config.json" ]; then
    jq -r '(.clients // {})[] | .client_id // empty' "$dir/config.json" || return 1
  fi
  # The script runs with set -f; this one glob needs expansion.
  set +f
  local files=("$dir"/accounts/*.json)
  set -f
  local file
  for file in "${files[@]}"; do
    if [ -f "$file" ]; then
      jq -r '.client_id // empty' "$file" || return 1
    fi
  done
}

# saved_registration prints a client_id or tenant_id that entra saved for
# ENTRA_ACCOUNT, else for the default account, or nothing. The first argument
# is the section: clients for the everyday sign-in, audit_clients for the
# audit one.
saved_registration() {
  local file
  file="$(entra_config_dir)/config.json"
  [ -f "$file" ] && command -v jq >/dev/null 2>&1 || return 0
  jq -r --arg section "$1" --arg field "$2" --arg account "${ENTRA_ACCOUNT:-}" '
    (if $account != "" then $account else (.default_account // "") end) as $who
    # One entry, the lower-case one if there are two, as entra reads them.
    | [(.[$section] // {}) | to_entries
       | sort_by(.key != (.key | ascii_downcase)) | .[]
       | select((.key | ascii_downcase) == ($who | ascii_downcase))
       | .value][0][$field] // empty' "$file"
}

# assign_principal_to grants a user or group (the second argument) the default
# access role on a service principal (the first). An already-assigned
# principal is reported and skipped rather than treated as a failure, so the
# script stays safe to re-run.
assign_principal_to() {
  local out
  if out=$(az rest --method POST \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$1/appRoleAssignedTo" \
    --body "{\"principalId\":\"$2\",\"resourceId\":\"$1\",\"appRoleId\":\"00000000-0000-0000-0000-000000000000\"}" \
    --only-show-errors 2>&1); then
    return 0
  fi
  if printf '%s' "$out" | grep -qiE "already exists|Permission being assigned already exists"; then
    echo "      already assigned, skipping"
    return 0
  fi
  echo "$out" >&2
  return 1
}

# ---------------------------------------------------------------------------
# Audit mode (AUDIT=1): a second, separate registration for `entra auth login
# --audit`. It requests only offline_access, User.Read and
# AuditLogsQuery.Read.All, requires assignment, and consents per user, never
# for the whole tenant. Nothing changes without APPLY=1.
# ---------------------------------------------------------------------------
AUDIT_SCOPES="offline_access User.Read AuditLogsQuery.Read.All"

# same_scope_set succeeds when two space-separated scope lists hold the same
# scopes, in any order and any case.
same_scope_set() {
  # Word splitting is the point here; set -f keeps it from globbing.
  # shellcheck disable=SC2086
  [ "$(printf '%s\n' $1 | tr '[:upper:]' '[:lower:]' | sort -u)" = \
    "$(printf '%s\n' $2 | tr '[:upper:]' '[:lower:]' | sort -u)" ]
}

# same_id compares two ids without regard to case.
same_id() {
  [ -n "$1" ] && [ -n "$2" ] &&
    [ "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" ]
}

# with_retries runs a command up to five times, ten seconds apart. Directory
# writes replicate asynchronously, so a service principal created a moment ago
# can still be unknown to the next request.
with_retries() {
  local attempt
  for attempt in 1 2 3 4 5; do
    "$@" && return 0
    [ "$attempt" = 5 ] && return 1
    echo "    not ready yet (attempt $attempt), retrying in 10s..."
    sleep 10
  done
}

# require_guid stops the script unless a value read from the directory is a
# GUID, because it is placed into request bodies, filters and queries.
require_guid() {
  if ! [[ "$2" =~ $uuid_pattern ]]; then
    echo "error: $1 '$2' is not a GUID" >&2
    exit 1
  fi
}

# graph_scan prints, for every page of a Microsoft Graph list, what a jq
# filter returns for that page, following @odata.nextLink to the end. Each
# page is read once. Further arguments go to jq, such as --arg pairs. It
# returns non-zero if any read fails or a next link leaves graph.microsoft.com,
# so callers assign its output on a line of its own, where set -e stops the
# script.
graph_scan() {
  local url="$1" filter="$2" page
  shift 2
  while [ -n "$url" ]; do
    if ! page=$(az rest --method GET --url "$url" -o json --only-show-errors); then
      echo "error: could not read a Microsoft Graph list; nothing more was checked or changed" >&2
      return 1
    fi
    # jq accepts an empty body without complaint (and jq 1.6 even exits 0
    # under -e), so slurp the input and require exactly one page object.
    if ! jq -es 'length == 1 and (.[0] | type == "object" and (.value | type) == "array")' \
      <<<"$page" >/dev/null 2>&1; then
      echo "error: a Microsoft Graph list page had no value array; nothing more was checked or changed" >&2
      return 1
    fi
    jq -r "$@" "$filter" <<<"$page" || return 1
    url=$(jq -r '.["@odata.nextLink"] // empty' <<<"$page") || return 1
    if [ -n "$url" ] && [[ "$url" != https://graph.microsoft.com/* ]]; then
      echo "error: Graph returned a next link off graph.microsoft.com" >&2
      return 1
    fi
  done
}

# graph_count sums, over every page of a Graph list, the entries of `value`
# that a jq condition selects.
graph_count() {
  local url="$1" condition="$2"
  shift 2
  graph_scan "$url" "[.value[] | select($condition)] | length" "$@" |
    awk '{ total += $1 } END { print total + 0 }'
}

audit_grants_url() {
  printf '%s' "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?\$filter=clientId%20eq%20'$AUDIT_SP_ID'"
}

# principal_grant prints the id of the per-user consent grant that the audit
# service principal holds for one user, a space, and its scope; or nothing.
principal_grant() {
  # $user and $graph are jq variables, bound by --arg.
  # shellcheck disable=SC2016
  graph_scan "$(audit_grants_url)" \
    '.value[] | select(.consentType == "Principal" and .principalId == $user and .resourceId == $graph) | "\(.id) \(.scope)"' \
    --arg user "$1" --arg graph "$GRAPH_SP_ID" |
    sed -n 1p
}

audit_mode() {
  local app_name="${AUDIT_APP_NAME:-Entra CLI (audit log queries)}"
  local audit_client="${AUDIT_CLIENT_ID:-$(saved_registration audit_clients client_id)}"
  local everyday found count user_id app_exists=false

  if ! command -v jq >/dev/null 2>&1; then
    echo "error: audit mode needs jq, to read Graph pages and entra's saved registrations" >&2
    exit 1
  fi
  if [[ "$app_name" == *"'"* ]]; then
    echo "error: AUDIT_APP_NAME must not contain a single quote" >&2
    exit 1
  fi
  if [ -z "${AUDIT_USERS:-}" ]; then
    echo "error: AUDIT_USERS is required: the sign-in names (or object ids) of the people who" >&2
    echo "may use the audit sign-in. Audit mode has no group or all-users option." >&2
    exit 1
  fi
  if [ -n "${GROUP_OBJECT_ID:-}${ASSIGN_USERS:-}${ALLOW_ALL_TENANT_USERS:-}" ]; then
    echo "error: GROUP_OBJECT_ID, ASSIGN_USERS and ALLOW_ALL_TENANT_USERS do not apply to" >&2
    echo "audit mode; name each person in AUDIT_USERS." >&2
    exit 1
  fi

  if [ -z "$audit_client" ]; then
    found=$(az ad app list --filter "displayName eq '$app_name'" --query "[].appId" -o tsv --only-show-errors)
    count=$(printf '%s' "$found" | grep -c . || true)
    if [ "$count" -gt 1 ]; then
      echo "error: $count app registrations are named '$app_name'; set AUDIT_CLIENT_ID to choose one." >&2
      exit 1
    fi
    audit_client="$found"
  fi
  if [ -n "$audit_client" ]; then
    if ! [[ "$audit_client" =~ $uuid_pattern ]]; then
      echo "error: the audit client id '$audit_client' is not a GUID" >&2
      exit 1
    fi
    # The lookup also accepts an application object id; keep the canonical
    # application (client) id it returns, which is what entra saves.
    if ! found=$(az ad app show --id "$audit_client" --query appId -o tsv 2>/dev/null); then
      echo "error: no app registration '$audit_client' in tenant $TENANT_ID." >&2
      exit 1
    fi
    require_guid "application (client) id" "$found"
    audit_client="$found"
    app_exists=true
  fi

  # The audit registration must never be the everyday one, whichever way
  # either was chosen.
  local everyday_clients
  if ! everyday_clients=$(saved_everyday_clients); then
    echo "error: could not read entra's saved registrations in $(entra_config_dir)" >&2
    exit 1
  fi
  for everyday in "${CLIENT_ID:-}" "${ENTRA_CLIENT_ID:-}" $everyday_clients; do
    if same_id "$audit_client" "$everyday"; then
      echo "error: the audit registration $audit_client is also the everyday registration." >&2
      echo "The audit sign-in needs its own registration; unset AUDIT_CLIENT_ID to create one." >&2
      exit 1
    fi
  done

  GRAPH_SP_ID=$(az ad sp show --id "$GRAPH_SP" --query id -o tsv)
  require_guid "Microsoft Graph service principal id" "$GRAPH_SP_ID"
  local requested_scope_ids=() scope perm_id
  for scope in $AUDIT_SCOPES; do
    perm_id=$(az ad sp show --id "$GRAPH_SP" \
      --query "oauth2PermissionScopes[?value=='$scope'].id | [0]" -o tsv)
    if ! [[ "$perm_id" =~ $uuid_pattern ]]; then
      echo "error: could not resolve Graph delegated scope '$scope'" >&2
      exit 1
    fi
    requested_scope_ids+=("$perm_id")
  done

  AUDIT_SP_ID=""
  local missing_ids=()
  if [ "$app_exists" = true ]; then
    # A reused registration must be what the create path makes: a
    # single-tenant public client with the loopback callback that
    # `entra auth login --audit --browser` uses.
    local shape
    shape=$(az ad app show --id "$audit_client" -o json --only-show-errors |
      jq -r '[.signInAudience, (.isFallbackPublicClient // false),
        ((.publicClient.redirectUris // []) | index("http://localhost/callback") != null)] | @tsv')
    if [ "$shape" != $'AzureADMyOrg\ttrue\ttrue' ]; then
      echo "error: registration $audit_client is not a single-tenant public client with the" >&2
      echo "redirect URI http://localhost/callback (found: $shape). Fix the registration," >&2
      echo "or set AUDIT_CLIENT_ID to one that has those settings." >&2
      exit 1
    fi
    local other held
    other=$(az ad app show --id "$audit_client" \
      --query "length(requiredResourceAccess[?resourceAppId!='$GRAPH_SP'])" -o tsv)
    if [ "$other" != 0 ]; then
      echo "error: registration $audit_client requests permissions from another API; audit mode" >&2
      echo "refuses a registration that requests more than $AUDIT_SCOPES." >&2
      exit 1
    fi
    held=$(az ad app show --id "$audit_client" \
      --query "requiredResourceAccess[?resourceAppId=='$GRAPH_SP'].resourceAccess[] | [].[id, type]" -o tsv)
    while read -r perm_id kind; do
      [ -z "$perm_id" ] && continue
      if [ "$kind" != Scope ] || ! printf '%s\n' "${requested_scope_ids[@]}" | grep -qixF -- "$perm_id"; then
        echo "error: registration $audit_client requests Graph permission $perm_id ($kind), which is" >&2
        echo "not one of $AUDIT_SCOPES. Remove it, or use a new registration." >&2
        exit 1
      fi
    done <<<"$held"
    for perm_id in "${requested_scope_ids[@]}"; do
      printf '%s\n' "$held" | grep -qiF -- "$perm_id" || missing_ids+=("$perm_id")
    done
    # A failed lookup stops the script: treating it as "no service
    # principal" would skip the tenant-wide consent check below.
    if ! AUDIT_SP_ID=$(az ad sp list --filter "appId eq '$audit_client'" --query "[0].id" -o tsv); then
      echo "error: could not look up the service principal of $audit_client" >&2
      exit 1
    fi
    [ "$AUDIT_SP_ID" = None ] && AUDIT_SP_ID=""
    if [ -n "$AUDIT_SP_ID" ]; then
      require_guid "audit service principal id" "$AUDIT_SP_ID"
      local tenant_wide
      tenant_wide=$(graph_count "$(audit_grants_url)" '.consentType == "AllPrincipals"')
      if [ "$tenant_wide" != 0 ]; then
        echo "error: registration $audit_client has tenant-wide (AllPrincipals) consent. Audit mode" >&2
        echo "consents per user only; revoke that grant first, or use a new registration." >&2
        exit 1
      fi
    fi
  else
    missing_ids=("${requested_scope_ids[@]}")
  fi

  local user_ids=() user_names=() upn
  for upn in $AUDIT_USERS; do
    user_id=$(az ad user show --id "$upn" --query id -o tsv 2>/dev/null || true)
    if ! [[ "$user_id" =~ $uuid_pattern ]]; then
      echo "error: no directory user matches '$upn'; check the sign-in name, which may differ" >&2
      echo "from their email. Nothing was changed." >&2
      exit 1
    fi
    user_ids+=("$user_id")
    user_names+=("$upn")
  done

  echo "==> Audit registration plan"
  if [ "$app_exists" = true ]; then
    echo "    use registration $audit_client"
  else
    echo "    create registration '$app_name' (single-tenant public client)"
  fi
  echo "    delegated permissions: $AUDIT_SCOPES (${#missing_ids[@]} to add)"
  echo "    require assignment"
  local index
  for index in "${!user_ids[@]}"; do
    echo "    assign and consent for ${user_names[$index]} (${user_ids[$index]}), per user only"
  done
  if [ "${APPLY:-}" != 1 ]; then
    echo
    echo "Dry run: nothing was changed. Run again with APPLY=1 to apply this plan."
    exit 0
  fi

  if [ "$app_exists" != true ]; then
    echo "==> Creating app registration '$app_name'"
    audit_client=$(az ad app create \
      --display-name "$app_name" \
      --sign-in-audience AzureADMyOrg \
      --public-client-redirect-uris "http://localhost/callback" \
      --is-fallback-public-client true \
      --query appId -o tsv)
    require_guid "new application (client) id" "$audit_client"
    echo "    appId: $audit_client"
  fi
  if [ "${#missing_ids[@]}" -gt 0 ]; then
    local add=()
    for perm_id in "${missing_ids[@]}"; do add+=("$perm_id=Scope"); done
    echo "==> Adding ${#add[@]} API permission(s)"
    az ad app permission add --id "$audit_client" --api "$GRAPH_SP" --api-permissions "${add[@]}" \
      --only-show-errors
  fi
  if [ -z "$AUDIT_SP_ID" ]; then
    echo "==> Creating service principal"
    AUDIT_SP_ID=$(az ad sp create --id "$audit_client" --query id -o tsv)
    require_guid "new audit service principal id" "$AUDIT_SP_ID"
  fi
  # Assignment is required before any consent exists, so an interrupted run
  # cannot leave a consented app that anyone in the tenant may use.
  echo "==> Requiring assignment"
  with_retries az ad sp update --id "$audit_client" --set appRoleAssignmentRequired=true

  local grant grant_id
  for index in "${!user_ids[@]}"; do
    user_id="${user_ids[$index]}"
    echo "==> ${user_names[$index]}: assignment and per-user consent"
    with_retries assign_principal_to "$AUDIT_SP_ID" "$user_id"
    grant=$(principal_grant "$user_id")
    grant_id="${grant%% *}"
    if [ -z "$grant_id" ]; then
      with_retries az rest --method POST --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" \
        --body "{\"clientId\":\"$AUDIT_SP_ID\",\"consentType\":\"Principal\",\"principalId\":\"$user_id\",\"resourceId\":\"$GRAPH_SP_ID\",\"scope\":\"$AUDIT_SCOPES\"}" \
        --only-show-errors >/dev/null
    elif ! same_scope_set "${grant#* }" "$AUDIT_SCOPES"; then
      if [[ "$grant_id" =~ [^A-Za-z0-9_-] ]]; then
        echo "error: unexpected grant id '$grant_id'" >&2
        exit 1
      fi
      az rest --method PATCH --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$grant_id" \
        --body "{\"scope\":\"$AUDIT_SCOPES\"}" --only-show-errors >/dev/null
    fi
  done

  echo "==> Reading back what was set"
  local failed=0 required assigned
  required=$(az ad sp show --id "$audit_client" --query appRoleAssignmentRequired -o tsv)
  if [ "$required" != true ]; then
    echo "    FAILED: assignment is not required" >&2
    failed=1
  fi
  for index in "${!user_ids[@]}"; do
    user_id="${user_ids[$index]}"
    # $user is a jq variable, bound by --arg.
    # shellcheck disable=SC2016
    assigned=$(graph_count \
      "https://graph.microsoft.com/v1.0/servicePrincipals/$AUDIT_SP_ID/appRoleAssignedTo" \
      '.principalId == $user' --arg user "$user_id")
    grant=$(principal_grant "$user_id")
    if [ "$assigned" = 0 ]; then
      echo "    FAILED: ${user_names[$index]} is not assigned" >&2
      failed=1
    fi
    if [ -z "$grant" ] || ! same_scope_set "${grant#* }" "$AUDIT_SCOPES"; then
      echo "    FAILED: ${user_names[$index]} has no per-user grant of exactly $AUDIT_SCOPES" >&2
      failed=1
    fi
  done
  local tenant_wide_after
  tenant_wide_after=$(graph_count "$(audit_grants_url)" '.consentType == "AllPrincipals"')
  if [ "$tenant_wide_after" != 0 ]; then
    echo "    FAILED: the registration has tenant-wide consent" >&2
    failed=1
  fi
  if [ "$failed" != 0 ]; then
    echo "error: the audit registration does not match the plan; see above." >&2
    exit 1
  fi
  echo "    assignment required, ${#user_ids[@]} user(s) assigned, per-user grants exact"
  echo
  echo "==> Each assigned person signs in with their own address in place of <email>:"
  echo "    entra auth login --audit --account <email> --audit-client-id $audit_client --tenant-id $TENANT_ID"
  exit 0
}

TENANT_ID="${TENANT_ID:-${ENTRA_TENANT_ID:-$(saved_registration clients tenant_id)}}"
if [ -z "$TENANT_ID" ] || [ "$TENANT_ID" = common ]; then
  echo "error: no directory (tenant) ID." >&2
  echo "Set TENANT_ID or ENTRA_TENANT_ID, or sign in once with entra auth login --tenant-id." >&2
  exit 1
fi
CLIENT_ID="${CLIENT_ID:-${ENTRA_CLIENT_ID:-$(saved_registration clients client_id)}}"
APP_NAME="${APP_NAME:-Entra CLI (read-only directory lookups)}"
SCOPES="${SCOPES:-offline_access User.Read User.ReadBasic.All User.Read.All AuditLog.Read.All User-LifeCycleInfo.Read.All GroupMember.Read.All LicenseAssignment.Read.All Reports.Read.All ReportSettings.Read.All Domain.Read.All Domain-InternalFederation.Read.All Policy.Read.All}"
GRAPH_SP="00000003-0000-0000-c000-000000000000"
echo "==> Tenant: $TENANT_ID"

current_tenant=$(az account show --query tenantId -o tsv 2>/dev/null || true)
if [ "$current_tenant" != "$TENANT_ID" ]; then
  echo "error: az is logged into tenant '${current_tenant:-none}', expected '$TENANT_ID'." >&2
  echo "Run: az login --tenant $TENANT_ID" >&2
  exit 1
fi

# These values are placed into JSON bodies and JMESPath queries below, so
# they must be exactly what they claim to be.
uuid_pattern='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'

if [ "${AUDIT:-}" = 1 ]; then
  audit_mode
fi

# An existing registration that already requires assignment is restricted, so
# a re-run that only adds permissions needs no new assignment.
already_restricted=false
if [ -n "$CLIENT_ID" ]; then
  if ! az ad app show --id "$CLIENT_ID" --query appId -o tsv >/dev/null 2>&1; then
    echo "error: no app registration '$CLIENT_ID' in tenant $TENANT_ID." >&2
    echo "Check CLIENT_ID / ENTRA_CLIENT_ID, or unset both to create a new registration." >&2
    exit 1
  fi
  required=$(az ad sp show --id "$CLIENT_ID" --query appRoleAssignmentRequired -o tsv 2>/dev/null || true)
  [ "$required" = true ] && already_restricted=true
fi

if [ -n "${GROUP_OBJECT_ID:-}" ] && ! [[ "$GROUP_OBJECT_ID" =~ $uuid_pattern ]]; then
  echo "error: GROUP_OBJECT_ID must be a group object id (a GUID)" >&2
  exit 1
fi
for scope in $SCOPES; do
  if ! [[ "$scope" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "error: '$scope' in SCOPES is not a permission name" >&2
    exit 1
  fi
done

if [ -z "${GROUP_OBJECT_ID:-}" ] &&
  [ -z "${ASSIGN_USERS:-}" ] &&
  [ "$already_restricted" != true ] &&
  [ "${ALLOW_ALL_TENANT_USERS:-}" != "1" ]; then
  echo "error: no user or group assignment configured." >&2
  echo "Set GROUP_OBJECT_ID or ASSIGN_USERS to restrict access." >&2
  echo "To intentionally allow every tenant user, set ALLOW_ALL_TENANT_USERS=1." >&2
  exit 1
fi

if [ -n "$CLIENT_ID" ]; then
  echo "==> Updating existing app registration $CLIENT_ID"
  APP_ID="$CLIENT_ID"
else
  echo "==> Creating app registration '$APP_NAME' (single-tenant public client)"
  APP_ID=$(az ad app create \
    --display-name "$APP_NAME" \
    --sign-in-audience AzureADMyOrg \
    --public-client-redirect-uris "http://localhost/callback" \
    --is-fallback-public-client true \
    --query appId -o tsv)
fi
echo "    appId: $APP_ID"

# `az ad app permission add` appends without checking for duplicates, so a
# re-run adds only the delegated permissions the registration does not hold.
existing=$(az ad app show --id "$APP_ID" \
  --query "requiredResourceAccess[?resourceAppId=='$GRAPH_SP'].resourceAccess[] | [?type=='Scope'].id" \
  -o tsv 2>/dev/null || true)

echo "==> Resolving Graph delegated-permission IDs for: $SCOPES"
perms=()
scope_ids_asked=" "
for scope in $SCOPES; do
  perm_id=$(az ad sp show --id "$GRAPH_SP" \
    --query "oauth2PermissionScopes[?value=='$scope'].id | [0]" -o tsv)
  if [ -z "$perm_id" ] || [ "$perm_id" = "None" ]; then
    echo "error: could not resolve Graph delegated scope '$scope'" >&2
    exit 1
  fi
  scope_ids_asked="$scope_ids_asked$perm_id "
  if printf '%s\n' "$existing" | grep -qixF -- "$perm_id"; then
    echo "    $scope = $perm_id (already present)"
    continue
  fi
  echo "    $scope = $perm_id"
  perms+=("$perm_id=Scope")
done

if [ "${#perms[@]}" -gt 0 ]; then
  echo "==> Adding ${#perms[@]} API permission(s) to the app registration"
  az ad app permission add --id "$APP_ID" --api "$GRAPH_SP" --api-permissions "${perms[@]}" \
    --only-show-errors
else
  echo "==> Every requested API permission is already present"
fi

echo "==> Creating service principal (Enterprise application)"
# Re-running this script is a normal thing to do; adding a second person to
# the assignment list is the obvious reason. Every step here therefore has to
# tolerate the object already existing, and `az ad sp create` fails outright
# when the service principal is already there.
SP_ID=$(az ad sp list --filter "appId eq '$APP_ID'" --query "[0].id" -o tsv 2>/dev/null || true)
if [ -n "$SP_ID" ] && [ "$SP_ID" != "None" ]; then
  echo "    already exists, reusing"
else
  SP_ID=$(az ad sp create --id "$APP_ID" --query id -o tsv)
fi
echo "    servicePrincipal objectId: $SP_ID"

restrict=false
if [ -n "${GROUP_OBJECT_ID:-}" ] || [ -n "${ASSIGN_USERS:-}" ]; then
  restrict=true
fi

# Require assignment before granting consent, so that an interrupted run can
# never leave a consented app that every tenant user may sign in to.
if [ "$restrict" = true ]; then
  echo "==> Requiring assignment (only assigned principals may use the app)"
  az ad sp update --id "$APP_ID" --set appRoleAssignmentRequired=true
fi

# consent_through_graph grants tenant-wide consent for $SCOPES by writing the
# delegated permission grant itself, keeping any scope the grant already
# holds. `az ad app permission admin-consent` asks for a token for another
# service, and a tenant with Security Defaults can refuse that renewal with
# AADSTS530035 while az's Microsoft Graph token still works; seen live.
consent_through_graph() {
  local graph_sp_id grant held merged scope
  graph_sp_id=$(az ad sp show --id "$GRAPH_SP" --query id -o tsv --only-show-errors) || return 1
  # The filter names the one grant, so it is on the first page however many
  # grants the tenant holds.
  grant=$(az rest --method GET \
    --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?\$filter=clientId%20eq%20'$SP_ID'%20and%20resourceId%20eq%20'$graph_sp_id'%20and%20consentType%20eq%20'AllPrincipals'" \
    --query "value | [0].[id, scope]" \
    -o tsv --only-show-errors) || return 1
  if [ -z "$grant" ] || [ "$grant" = None ]; then
    az rest --method POST --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants" \
      --body "{\"clientId\":\"$SP_ID\",\"consentType\":\"AllPrincipals\",\"resourceId\":\"$graph_sp_id\",\"scope\":\"$SCOPES\"}" \
      --only-show-errors >/dev/null || return 1
    return 0
  fi
  # az prints the id on one line and the scope list on the next.
  held=$(sed -n 2p <<<"$grant")
  merged=$held
  for scope in $SCOPES; do
    case " $merged " in
      *" $scope "*) ;;
      *) merged="$merged $scope" ;;
    esac
  done
  az rest --method PATCH --url "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$(sed -n 1p <<<"$grant")" \
    --body "{\"scope\":\"$merged\"}" --only-show-errors >/dev/null
}

# `az ad app permission admin-consent` consents to everything the
# registration declares. On a registration that already declares a
# permission outside SCOPES, perhaps one somebody added and never consented
# to, that would grant more than this run was asked for. Then consent goes
# through Microsoft Graph, which grants SCOPES and nothing else.
declared=$(az ad app show --id "$APP_ID" \
  --query "requiredResourceAccess[].resourceAccess[].id" -o tsv --only-show-errors)
outside_scopes=false
while IFS= read -r declared_id; do
  [ -n "$declared_id" ] || continue
  case "$scope_ids_asked" in
    *" $declared_id "*) ;;
    *) outside_scopes=true ;;
  esac
done <<<"$declared"

echo "==> Granting admin consent (requires Cloud Application Administrator or higher)"
if [ "$outside_scopes" = true ]; then
  echo "    the registration declares permissions outside SCOPES; consenting to SCOPES only"
fi
# Directory writes propagate asynchronously; retry briefly before failing.
for attempt in 1 2 3 4 5; do
  if [ "$outside_scopes" = true ]; then
    if consent_through_graph; then
      break
    fi
    if [ "$attempt" = 5 ]; then
      echo "error: admin consent through Microsoft Graph failed." >&2
      echo "The registration declares permissions outside SCOPES, so az's own" >&2
      echo "consent command, which would grant those too, was not used." >&2
      exit 1
    fi
    echo "    not ready yet (attempt $attempt), retrying in 10s..."
    sleep 10
    continue
  fi
  if az ad app permission admin-consent --id "$APP_ID" --only-show-errors; then
    break
  fi
  if [ "$attempt" = 5 ]; then
    echo "    az could not grant consent after $attempt attempts; granting it through Microsoft Graph"
    if consent_through_graph; then
      break
    fi
    echo "error: admin consent failed, through az and through Microsoft Graph." >&2
    echo "Retry manually: az ad app permission admin-consent --id $APP_ID" >&2
    exit 1
  fi
  echo "    not ready yet (attempt $attempt), retrying in 10s..."
  sleep 10
done

assign_failures=0

if [ "$restrict" = true ]; then
  echo "==> Assigning principals"
  if [ -n "${GROUP_OBJECT_ID:-}" ]; then
    echo "    assigning group $GROUP_OBJECT_ID"
    assign_principal_to "$SP_ID" "$GROUP_OBJECT_ID"
  fi
  for upn in ${ASSIGN_USERS:-}; do
    # A mistyped address must not take the whole run down with it, and under
    # `set -e` an unresolvable user would. Many directories give people a
    # sign-in name on one domain and mail on another, so getting this wrong is
    # easy; say which name failed and carry on with the rest.
    user_id=$(az ad user show --id "$upn" --query id -o tsv 2>/dev/null || true)
    if [ -z "$user_id" ] || [ "$user_id" = "None" ]; then
      echo "    WARNING: no directory user matches '$upn'; not assigned" >&2
      echo "             check the sign-in name, which may differ from their email" >&2
      assign_failures=$((assign_failures + 1))
      continue
    fi
    echo "    assigning user $upn ($user_id)"
    assign_principal_to "$SP_ID" "$user_id"
  done
elif [ "$already_restricted" = true ]; then
  echo "==> No new assignment given; existing assignments are unchanged and still required."
else
  echo "==> No assignment given; 'Assignment required' was left unchanged."
  echo "    On a new app that means any tenant user may sign in through it."
  echo "    Restrict later with GROUP_OBJECT_ID=<guid> or ASSIGN_USERS=\"alex@example.com sam@example.com\","
  echo "    or in one line per user:"
  echo "    az ad sp update --id $APP_ID --set appRoleAssignmentRequired=true"
fi

if [ "$assign_failures" -gt 0 ]; then
  echo
  echo "WARNING: $assign_failures principal(s) could not be assigned; see above." >&2
  echo "         Re-run with a corrected ASSIGN_USERS; this script is safe to repeat." >&2
fi

echo
echo "==> Done. Verify consent:"
echo "    az ad app permission list-grants --id $APP_ID --show-resource-name -o table"
echo
echo "==> Log in with:"
echo "    entra auth login --browser --directory --client-id $APP_ID --tenant-id $TENANT_ID"
