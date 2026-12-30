//! The `entra mfa` commands: read the multifactor authentication (MFA)
//! registration report for one person or the whole tenant. Every read goes
//! through `GraphClient`; nothing here changes the directory.

use std::io::{self, Write};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value;

use crate::cli::resolve_person;
use crate::coverage::{run_coverage, CoverageArgs};
use crate::error::{EntraError, Result};
use crate::graph::{odata_literal, GraphClient};
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

#[derive(Debug, Clone, Args)]
pub struct MfaArgs {
    #[command(subcommand)]
    pub command: MfaCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum MfaCommand {
    #[command(
        about = "Show who has registered an MFA method in Entra ID",
        long_about = "\
Show the MFA registration report: for each enabled user, whether they have \
registered a multifactor authentication method in Entra ID, whether policy \
lets them use it, which methods they registered and which one the system \
prefers.

Not registered does not mean the person signs in without MFA. A user whose \
domain is federated to another identity provider can complete MFA there and \
never register a method in Entra ID. 'entra domains federation' shows which \
domains are federated and whether Entra ID accepts their MFA.

The report leaves out disabled accounts, and Microsoft updates it within \
about 36 hours. --not-registered is applied by Graph; --user-type and \
--admins are applied after the report is read.

Needs AuditLog.Read.All (sign in with 'entra auth login --directory'), a \
role such as Reports Reader, Security Reader or Global Reader, and a \
Microsoft Entra ID P1 or P2 licence in the tenant. It uses one account: the \
default, or the one named by --account.",
        after_help = "\
Examples:
  entra mfa registration --not-registered --user-type member
  entra mfa registration --admins
  entra mfa registration jane.doe@example.com
  entra mfa registration --not-registered --json"
    )]
    Registration(RegistrationArgs),
    #[command(flatten)]
    Method(crate::methods::MethodCommand),
    #[command(
        about = "Classify each enabled user: can they sign in without MFA, and why",
        long_about = "\
Join the MFA registration report, the tenant's domains and their federation \
settings, Security Defaults and Conditional Access policies into one row per \
enabled user, with a class saying whether and why the user can sign in \
without MFA:

  registered                        methodsRegistered holds a method that can \
satisfy MFA, such as Authenticator, a passkey, Windows Hello or a phone; \
policies are not checked for these users
  federated-idp-mfa                 Security Defaults or a policy requires \
MFA, and the federated domain's federatedIdpMfaBehavior accepts the \
provider's MFA (Entra ID asks for its own if the provider did none) or \
enforces it (Entra ID sends the sign-in back to the provider)
  federated-entra-mfa-unregistered  Security Defaults or a policy requires \
MFA, but the federated domain rejects the provider's MFA, so Entra ID asks for \
a method the user does not have
  managed-security-defaults         Security Defaults is on
  managed-policy-covered            an enabled policy requires MFA for the user
  managed-uncovered                 nothing requires MFA, federated users \
included: the likely real gap
  coverage-unknown                  could not be decided; NOTE says why, \
such as an unset federatedIdpMfaBehavior or members that could not be read
  guest-*                           the same split for guests, whose home \
tenant may satisfy MFA

This is not a Conditional Access evaluation. A policy counts only when it is \
enabled, cannot be met without MFA, targets all or Office 365 applications \
and all client app types (or lists every one, legacy clients included), and \
has no location, platform, risk, device or \
authentication flow condition. Other enabled MFA policies that apply to the \
user are counted as partial, as are policies that exclude or filter \
applications. Guest or external \
user type selections are not evaluated. Report-only policies never count. \
A federated user is checked against Security Defaults and the policies like \
anyone else; the federated classes say who performs MFA once one requires it. Use the Conditional Access What If tool for a definitive answer on one user.

Policies that target groups or directory roles are resolved through their \
members: groups need GroupMember.Read.All ('entra auth refresh --groups'), \
and roles need RoleManagement.Read.Directory ('entra auth refresh \
--roles'). Without them those users are \
coverage-unknown. Only active role assignments scoped to the whole tenant \
count, as in Conditional Access.

Needs AuditLog.Read.All ('--directory'), Domain.Read.All and \
Domain-InternalFederation.Read.All ('--domains') and Policy.Read.All \
('--policies'); a missing one is named before any report, domain or policy \
is read. The account needs a \
role such as Security Reader or Global Reader, and the registration report a \
Microsoft Entra ID P1 or P2 licence. Disabled accounts are left out. Counts \
per class go to stderr in table and plain output, and to 'summary' in JSON.",
        after_help = "\
Examples:
  entra mfa coverage --gaps-only
  entra mfa coverage --json > coverage.json
  entra mfa coverage --plain --select \"SIGN-IN NAME,CLASS,NOTE\""
    )]
    Coverage(CoverageArgs),
}

#[derive(Debug, Clone, Args)]
pub struct RegistrationArgs {
    #[arg(
        value_name = "UPN|EMAIL|ID|NAME",
        value_parser = crate::cli::person_key_arg,
        help = "One person to show instead of the whole tenant",
        long_help = crate::cli::PERSON_LONG_HELP
    )]
    pub key: Option<String>,
    #[arg(long, help = "Show only users with no MFA method registered")]
    pub not_registered: bool,
    #[arg(long, value_enum, help = "Show only members or only guests")]
    pub user_type: Option<UserType>,
    #[arg(long, help = "Show only users who hold an administrator role")]
    pub admins: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum UserType {
    Member,
    Guest,
}

impl UserType {
    fn graph_value(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Guest => "guest",
        }
    }
}

impl MfaCommand {
    /// Checks the arguments before sign-in. Filters narrow a tenant-wide
    /// listing, so they cannot be combined with one person.
    pub fn validate(&self) -> Result<()> {
        let args = match self {
            Self::Registration(args) => args,
            Self::Method(method) => return method.validate(),
            Self::Coverage(_) => return Ok(()),
        };
        if let Some(key) = &args.key {
            if key.trim().is_empty() {
                return Err(EntraError::message(
                    "the person to look up is empty; pass an address, object id or name",
                ));
            }
            odata_literal(key)?;
            if args.not_registered || args.user_type.is_some() || args.admins {
                return Err(EntraError::message(
                    "--not-registered, --user-type and --admins filter the whole tenant; leave them out when naming one person",
                ));
            }
        }
        Ok(())
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::Registration(_) => Some(columns::MFA_REGISTRATION),
            Self::Coverage(_) => Some(columns::MFA_COVERAGE),
            Self::Method(method) => method.columns(),
        }
    }
}

/// One user's row of the MFA registration report. The typed fields feed the
/// table; `raw` keeps Graph's whole object for scripts.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub id: String,
    pub user_display_name: String,
    pub user_principal_name: String,
    pub user_type: String,
    pub is_admin: Option<bool>,
    pub is_mfa_registered: Option<bool>,
    pub is_mfa_capable: Option<bool>,
    pub methods_registered: Vec<String>,
    pub system_preferred_authentication_methods: Vec<String>,
    pub last_updated_date_time: String,
    pub raw: Value,
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_owned()
}

fn texts(value: &Value, key: &str) -> Vec<String> {
    value[key]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

impl Registration {
    pub fn from_graph(raw: Value) -> Self {
        Self {
            id: text(&raw, "id"),
            user_display_name: text(&raw, "userDisplayName"),
            user_principal_name: text(&raw, "userPrincipalName"),
            user_type: text(&raw, "userType"),
            is_admin: raw["isAdmin"].as_bool(),
            is_mfa_registered: raw["isMfaRegistered"].as_bool(),
            is_mfa_capable: raw["isMfaCapable"].as_bool(),
            methods_registered: texts(&raw, "methodsRegistered"),
            system_preferred_authentication_methods: texts(
                &raw,
                "systemPreferredAuthenticationMethods",
            ),
            last_updated_date_time: text(&raw, "lastUpdatedDateTime"),
            raw,
        }
    }

    pub fn wrap_untrusted(&self, id: &str) -> Self {
        let mut out = self.clone();
        if !out.user_display_name.is_empty() {
            out.user_display_name =
                format!("[UNTRUSTED:{id}]{}[/UNTRUSTED:{id}]", out.user_display_name);
            out.raw["userDisplayName"] = Value::String(out.user_display_name.clone());
        }
        out
    }

    fn keep(&self, args: &RegistrationArgs) -> bool {
        args.user_type
            .is_none_or(|wanted| self.user_type.eq_ignore_ascii_case(wanted.graph_value()))
            && (!args.admins || self.is_admin == Some(true))
            && (!args.not_registered || self.is_mfa_registered == Some(false))
    }
}

pub async fn run_mfa(
    output: &OutputOptions,
    graph: &GraphClient,
    command: MfaCommand,
    granted_scope: &str,
) -> Result<()> {
    let args = match command {
        MfaCommand::Registration(args) => args,
        MfaCommand::Coverage(args) => {
            return run_coverage(output, graph, &args, granted_scope).await;
        }
        MfaCommand::Method(method) => {
            return crate::methods::run_method(
                std::io::stdout(),
                output,
                graph,
                &method,
                &mut crate::change::TerminalConfirm,
            )
            .await;
        }
    };
    match &args.key {
        Some(key) => {
            let person = resolve_person(graph, output, key).await?;
            let id = match &person.user {
                Some(user) => user.id.clone(),
                None => graph.get_user(&person.graph_key).await?.id,
            };
            if id.is_empty() {
                return Err(EntraError::UserNotFound { key: key.clone() });
            }
            let raw = graph
                .registration_detail(&id)
                .await
                .map_err(|error| missing_registration(error, key))?;
            write_registrations(
                io::stdout(),
                &person.output,
                &[Registration::from_graph(raw)],
            )
        }
        None => {
            let filter = args.not_registered.then_some("isMfaRegistered eq false");
            let mut rows: Vec<Registration> = graph
                .registration_details(filter)
                .await?
                .into_iter()
                .map(Registration::from_graph)
                .filter(|row| row.keep(&args))
                .collect();
            rows.sort_by_key(|row| row.user_principal_name.to_lowercase());
            write_registrations(io::stdout(), output, &rows)
        }
    }
}

/// Explains a 404 for one person's row, keeping Graph's code and status for
/// JSON errors.
fn missing_registration(error: EntraError, key: &str) -> EntraError {
    if error.is_not_found() {
        error.context(format!(
            "the MFA registration report has no row for {:?}; it leaves out disabled accounts, and a new account can take up to about 36 hours to appear",
            sanitize(key)
        ))
    } else {
        error
    }
}

fn yes_no(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "",
    }
}

fn write_registrations(
    mut writer: impl Write,
    output: &OutputOptions,
    rows: &[Registration],
) -> Result<()> {
    if output.format == OutputFormat::Json {
        let value = output.wrapped_rows_json_value(rows, Registration::wrap_untrusted)?;
        return write_pretty_json(writer, &value);
    }
    if rows.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No users match.")?;
        return Ok(());
    }
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            vec![
                sanitize(&row.user_display_name),
                sanitize(&row.user_principal_name),
                sanitize(&row.user_type),
                yes_no(row.is_admin).to_owned(),
                yes_no(row.is_mfa_registered).to_owned(),
                yes_no(row.is_mfa_capable).to_owned(),
                sanitize(&row.methods_registered.join(",")),
                sanitize(&row.system_preferred_authentication_methods.join(",")),
                sanitize(&row.last_updated_date_time),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::MFA_REGISTRATION, &table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn options(format: OutputFormat) -> OutputOptions {
        OutputOptions {
            format,
            select: String::new(),
            results_only: false,
            wrap_untrusted: false,
            lookup: None,
            account: None,
            announced: Default::default(),
        }
    }

    fn row(upn: &str, user_type: &str, admin: bool, registered: bool) -> Registration {
        Registration::from_graph(json!({
            "id": "00000000-0000-4000-8000-000000000001",
            "userDisplayName": "Alex",
            "userPrincipalName": upn,
            "userType": user_type,
            "isAdmin": admin,
            "isMfaRegistered": registered,
            "isMfaCapable": registered,
            "methodsRegistered": ["microsoftAuthenticatorPush", "softwareOneTimePasscode"],
            "systemPreferredAuthenticationMethods": ["push"],
            "lastUpdatedDateTime": "2026-12-01T00:00:00Z",
            "isSsprRegistered": false
        }))
    }

    fn args() -> RegistrationArgs {
        RegistrationArgs {
            key: None,
            not_registered: false,
            user_type: None,
            admins: false,
        }
    }

    #[test]
    fn filters_combine_and_unknown_values_are_not_kept() {
        let mut wanted = args();
        wanted.user_type = Some(UserType::Member);
        wanted.admins = true;
        assert!(row("a@example.test", "member", true, true).keep(&wanted));
        assert!(!row("a@example.test", "guest", true, true).keep(&wanted));
        assert!(!row("a@example.test", "member", false, true).keep(&wanted));
        let mut unregistered = args();
        unregistered.not_registered = true;
        assert!(!row("a@example.test", "member", false, true).keep(&unregistered));
        let mut unknown = row("a@example.test", "member", false, false);
        unknown.is_mfa_registered = None;
        assert!(!unknown.keep(&unregistered));
    }

    #[test]
    fn one_person_cannot_be_filtered() {
        let mut named = args();
        named.key = Some("jane@example.test".into());
        assert!(MfaCommand::Registration(named.clone()).validate().is_ok());
        named.admins = true;
        let message = MfaCommand::Registration(named)
            .validate()
            .unwrap_err()
            .to_string();
        assert!(message.contains("--admins"), "{message}");
        let mut empty = args();
        empty.key = Some(" ".into());
        assert!(MfaCommand::Registration(empty).validate().is_err());
    }

    #[test]
    fn plain_rows_join_methods_and_json_keeps_the_raw_object() {
        let rows = [row("a@example.test", "member", false, true)];
        let mut plain = Vec::new();
        write_registrations(&mut plain, &options(OutputFormat::Plain), &rows).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "Alex\ta@example.test\tmember\tno\tyes\tyes\tmicrosoftAuthenticatorPush,softwareOneTimePasscode\tpush\t2026-12-01T00:00:00Z\n"
        );
        let mut json_out = Vec::new();
        let mut wrapped = options(OutputFormat::Json);
        wrapped.wrap_untrusted = true;
        write_registrations(&mut json_out, &wrapped, &rows).unwrap();
        let value: Value = serde_json::from_slice(&json_out).unwrap();
        let result = &value["results"][0];
        assert_eq!(result["raw"]["isSsprRegistered"], false);
        assert!(result["userDisplayName"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert_eq!(result["raw"]["userDisplayName"], result["userDisplayName"]);
    }

    #[test]
    fn a_missing_row_keeps_graphs_code_and_status() {
        let error = missing_registration(
            EntraError::Graph {
                status: 404,
                code: "Request_ResourceNotFound".into(),
                message: "not found".into(),
            },
            "jane@example.test",
        );
        assert_eq!(error.metadata(), ("ResourceNotFound", 404));
        assert!(error.to_string().contains("leaves out disabled accounts"));
    }

    #[test]
    fn an_empty_table_says_so() {
        let mut table = Vec::new();
        write_registrations(&mut table, &options(OutputFormat::Table), &[]).unwrap();
        assert_eq!(String::from_utf8(table).unwrap(), "No users match.\n");
    }
}
