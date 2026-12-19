//! The `entra policy` commands: list Conditional Access policies and read
//! the Security Defaults switch. Every read goes through `GraphClient`;
//! nothing here changes a policy.

use std::io::{self, Write};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value;

use crate::error::Result;
use crate::graph::GraphClient;
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};

#[derive(Debug, Clone, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PolicyCommand {
    #[command(
        about = "List Conditional Access policies: who they cover and what they require",
        long_about = "\
List the tenant's Conditional Access policies. Each row shows the policy's \
state, whom it includes and excludes (All, or counts of users, groups and \
roles), the applications it targets, the client app types and the grant \
controls, joined by AND or OR as the policy requires.

--requires-mfa keeps policies whose grant controls include MFA or an \
authentication strength that satisfies MFA. A policy that joins MFA to \
another control with OR can be met without MFA; the GRANT column shows the \
operator.

The listing describes policies; it does not evaluate them for a person. Use \
the Conditional Access What If tool in the Entra admin center for that.

Needs Policy.Read.All (sign in with 'entra auth login --policies') and a role \
such as Security Reader, Global Reader or Conditional Access Administrator. \
It uses one account: the default, or the one named by --account.",
        after_help = "\
Examples:
  entra policy conditional-access
  entra policy conditional-access --state enabled --requires-mfa
  entra policy conditional-access --json"
    )]
    ConditionalAccess(ConditionalAccessArgs),
    #[command(
        about = "Show whether Security Defaults is enabled",
        long_about = "\
Show whether Security Defaults is enabled. Security Defaults and Conditional \
Access cannot both be in use, so a tenant that relies on Conditional Access \
has it off.

Needs Policy.Read.All (sign in with 'entra auth login --policies').",
        after_help = "\
Examples:
  entra policy security-defaults
  entra policy security-defaults --json"
    )]
    SecurityDefaults,
}

#[derive(Debug, Clone, Args)]
pub struct ConditionalAccessArgs {
    #[arg(long, value_enum, help = "Show only policies in this state")]
    pub state: Option<PolicyState>,
    #[arg(long, help = "Show only policies whose grant controls include MFA")]
    pub requires_mfa: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PolicyState {
    Enabled,
    Disabled,
    ReportOnly,
}

impl PolicyState {
    fn graph_value(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::ReportOnly => "enabledForReportingButNotEnforced",
        }
    }
}

impl PolicyCommand {
    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::ConditionalAccess(_) => Some(columns::CONDITIONAL_ACCESS),
            Self::SecurityDefaults => Some(columns::SECURITY_DEFAULTS),
        }
    }
}

/// One Conditional Access policy, summarised for the table, with Graph's
/// whole object in `raw`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConditionalAccessPolicy {
    pub id: String,
    pub display_name: String,
    pub state: String,
    pub includes: String,
    pub excludes: String,
    pub applications: String,
    pub client_app_types: Vec<String>,
    pub grant: String,
    pub requires_mfa: bool,
    pub raw: Value,
}

fn strings(value: &Value) -> Vec<String> {
    value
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

/// Summarises one side of a policy's user scope: the special values Graph
/// puts in the user list (`All`, `None`, `GuestsOrExternalUsers`), then
/// counts of named users, groups and roles, and the guest or external user
/// selection if there is one.
fn audience(users: &Value, side: &str) -> String {
    let mut parts = Vec::new();
    let mut named = 0;
    for user in strings(&users[format!("{side}Users")]) {
        match user.as_str() {
            "All" | "None" | "GuestsOrExternalUsers" => parts.push(user),
            _ => named += 1,
        }
    }
    let count = |key: &str| users[format!("{side}{key}")].as_array().map_or(0, Vec::len);
    for (number, label) in [
        (named, "users"),
        (count("Groups"), "groups"),
        (count("Roles"), "roles"),
    ] {
        if number > 0 {
            parts.push(format!("{number} {label}"));
        }
    }
    if users[format!("{side}GuestsOrExternalUsers")].is_object() {
        parts.push("guests or external users".to_owned());
    }
    parts.join(", ")
}

fn applications(conditions: &Value) -> String {
    let included = strings(&conditions["applications"]["includeApplications"]);
    let excluded = conditions["applications"]["excludeApplications"]
        .as_array()
        .map_or(0, Vec::len);
    let mut text = match included.as_slice() {
        [] => String::new(),
        [only] if matches!(only.as_str(), "All" | "None" | "Office365") => only.clone(),
        list => format!("{} apps", list.len()),
    };
    let actions = strings(&conditions["applications"]["includeUserActions"]);
    if !actions.is_empty() {
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&format!("user actions: {}", actions.join(",")));
    }
    if excluded > 0 {
        text.push_str(&format!(" (excluding {excluded})"));
    }
    text
}

/// The grant controls as one line, such as `mfa OR compliantDevice` or
/// `strength: Phishing-resistant MFA`, and whether any of them is MFA.
fn grant(controls: &Value) -> (String, bool) {
    let mut parts = strings(&controls["builtInControls"]);
    let strength = &controls["authenticationStrength"];
    let strength_is_mfa = strength["requirementsSatisfied"]
        .as_str()
        .is_some_and(|value| value.eq_ignore_ascii_case("mfa"));
    if strength.is_object() {
        let name = strength["displayName"].as_str().unwrap_or("unnamed");
        parts.push(format!("strength: {name}"));
    }
    parts.extend(
        strings(&controls["customAuthenticationFactors"])
            .into_iter()
            .map(|id| format!("custom: {id}")),
    );
    if controls["termsOfUse"]
        .as_array()
        .is_some_and(|terms| !terms.is_empty())
    {
        parts.push("terms of use".to_owned());
    }
    let operator = controls["operator"].as_str().unwrap_or("AND");
    let requires_mfa = strength_is_mfa
        || strings(&controls["builtInControls"])
            .iter()
            .any(|control| control.eq_ignore_ascii_case("mfa"));
    (parts.join(&format!(" {operator} ")), requires_mfa)
}

impl ConditionalAccessPolicy {
    pub fn from_graph(raw: Value) -> Self {
        let conditions = &raw["conditions"];
        let users = &conditions["users"];
        let (grant, requires_mfa) = grant(&raw["grantControls"]);
        Self {
            id: raw["id"].as_str().unwrap_or_default().to_owned(),
            display_name: raw["displayName"].as_str().unwrap_or_default().to_owned(),
            state: raw["state"].as_str().unwrap_or_default().to_owned(),
            includes: audience(users, "include"),
            excludes: audience(users, "exclude"),
            applications: applications(conditions),
            client_app_types: strings(&conditions["clientAppTypes"]),
            grant,
            requires_mfa,
            raw,
        }
    }

    pub fn wrap_untrusted(&self, id: &str) -> Self {
        let mut out = self.clone();
        if !out.display_name.is_empty() {
            out.display_name = format!("[UNTRUSTED:{id}]{}[/UNTRUSTED:{id}]", out.display_name);
            out.raw["displayName"] = Value::String(out.display_name.clone());
        }
        out
    }

    fn keep(&self, args: &ConditionalAccessArgs) -> bool {
        args.state
            .is_none_or(|state| self.state.eq_ignore_ascii_case(state.graph_value()))
            && (!args.requires_mfa || self.requires_mfa)
    }

    fn state_label(&self) -> &str {
        if self.state == "enabledForReportingButNotEnforced" {
            "report-only"
        } else {
            &self.state
        }
    }
}

/// The Security Defaults switch, with Graph's whole object in `raw`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityDefaults {
    pub is_enabled: Option<bool>,
    pub raw: Value,
}

pub async fn conditional_access_policies(
    graph: &GraphClient,
) -> Result<Vec<ConditionalAccessPolicy>> {
    let mut policies: Vec<ConditionalAccessPolicy> = graph
        .conditional_access_policies()
        .await?
        .into_iter()
        .map(ConditionalAccessPolicy::from_graph)
        .collect();
    policies.sort_by_key(|policy| policy.display_name.to_lowercase());
    Ok(policies)
}

pub async fn security_defaults(graph: &GraphClient) -> Result<SecurityDefaults> {
    let raw = graph.security_defaults().await?;
    Ok(SecurityDefaults {
        is_enabled: raw["isEnabled"].as_bool(),
        raw,
    })
}

pub async fn run_policy(
    output: &OutputOptions,
    graph: &GraphClient,
    command: PolicyCommand,
) -> Result<()> {
    match command {
        PolicyCommand::ConditionalAccess(args) => {
            let mut policies = conditional_access_policies(graph).await?;
            policies.retain(|policy| policy.keep(&args));
            write_policies(io::stdout(), output, &policies)
        }
        PolicyCommand::SecurityDefaults => {
            write_security_defaults(io::stdout(), output, &security_defaults(graph).await?)
        }
    }
}

fn write_policies(
    mut writer: impl Write,
    output: &OutputOptions,
    policies: &[ConditionalAccessPolicy],
) -> Result<()> {
    if output.format == OutputFormat::Json {
        let value =
            output.wrapped_rows_json_value(policies, ConditionalAccessPolicy::wrap_untrusted)?;
        return write_pretty_json(writer, &value);
    }
    if policies.is_empty() && output.format == OutputFormat::Table {
        writeln!(writer, "No Conditional Access policies match.")?;
        return Ok(());
    }
    let rows: Vec<Vec<String>> = policies
        .iter()
        .map(|policy| {
            vec![
                sanitize(&policy.display_name),
                sanitize(policy.state_label()),
                sanitize(&policy.includes),
                sanitize(&policy.excludes),
                sanitize(&policy.applications),
                sanitize(&policy.client_app_types.join(",")),
                sanitize(&policy.grant),
            ]
        })
        .collect();
    write_rows(&mut writer, output, columns::CONDITIONAL_ACCESS, &rows)
}

fn write_security_defaults(
    mut writer: impl Write,
    output: &OutputOptions,
    defaults: &SecurityDefaults,
) -> Result<()> {
    if output.format == OutputFormat::Json {
        let value = output.json_value(defaults, 1)?;
        return write_pretty_json(writer, &value);
    }
    let state = match defaults.is_enabled {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    };
    let rows = vec![vec!["Security Defaults".to_owned(), state.to_owned()]];
    write_rows(&mut writer, output, columns::SECURITY_DEFAULTS, &rows)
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
        }
    }

    fn policy() -> Value {
        json!({
            "id": "00000000-0000-4000-8000-000000000001",
            "displayName": "Require MFA for everyone",
            "state": "enabledForReportingButNotEnforced",
            "conditions": {
                "clientAppTypes": ["browser", "mobileAppsAndDesktopClients"],
                "applications": {
                    "includeApplications": ["All"],
                    "excludeApplications": ["00000000-0000-4000-8000-000000000002"]
                },
                "users": {
                    "includeUsers": ["All"],
                    "excludeUsers": ["00000000-0000-4000-8000-000000000003", "GuestsOrExternalUsers"],
                    "excludeGroups": ["00000000-0000-4000-8000-000000000004"],
                    "excludeRoles": [],
                    "includeGroups": [],
                    "includeRoles": []
                }
            },
            "grantControls": {
                "operator": "OR",
                "builtInControls": ["mfa", "compliantDevice"],
                "customAuthenticationFactors": [],
                "termsOfUse": []
            }
        })
    }

    #[test]
    fn a_policy_is_summarised_in_one_row() {
        let row = ConditionalAccessPolicy::from_graph(policy());
        assert!(row.requires_mfa);
        let mut plain = Vec::new();
        write_policies(&mut plain, &options(OutputFormat::Plain), &[row]).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "Require MFA for everyone\treport-only\tAll\tGuestsOrExternalUsers, 1 users, 1 groups\tAll (excluding 1)\tbrowser,mobileAppsAndDesktopClients\tmfa OR compliantDevice\n"
        );
    }

    #[test]
    fn an_mfa_strength_counts_and_a_block_does_not() {
        let mut strength = policy();
        strength["grantControls"] = json!({
            "operator": "AND",
            "builtInControls": [],
            "authenticationStrength": {
                "displayName": "Phishing-resistant MFA",
                "requirementsSatisfied": "mfa"
            }
        });
        let row = ConditionalAccessPolicy::from_graph(strength);
        assert!(row.requires_mfa);
        assert_eq!(row.grant, "strength: Phishing-resistant MFA");

        let mut block = policy();
        block["grantControls"] = json!({"operator": "OR", "builtInControls": ["block"]});
        assert!(!ConditionalAccessPolicy::from_graph(block).requires_mfa);
    }

    #[test]
    fn filters_match_the_graph_state_names() {
        let row = ConditionalAccessPolicy::from_graph(policy());
        let report_only = ConditionalAccessArgs {
            state: Some(PolicyState::ReportOnly),
            requires_mfa: true,
        };
        assert!(row.keep(&report_only));
        let enabled = ConditionalAccessArgs {
            state: Some(PolicyState::Enabled),
            requires_mfa: false,
        };
        assert!(!row.keep(&enabled));
    }

    #[test]
    fn wrapped_policies_mark_the_name_in_raw_too() {
        let wrapped = ConditionalAccessPolicy::from_graph(policy()).wrap_untrusted("abc");
        assert!(wrapped.display_name.starts_with("[UNTRUSTED:abc]"));
        assert_eq!(
            wrapped.raw["displayName"],
            Value::String(wrapped.display_name)
        );
    }

    #[test]
    fn security_defaults_read_as_one_setting() {
        let defaults = SecurityDefaults {
            is_enabled: Some(false),
            raw: json!({"isEnabled": false}),
        };
        let mut plain = Vec::new();
        write_security_defaults(&mut plain, &options(OutputFormat::Plain), &defaults).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "Security Defaults\tdisabled\n"
        );
    }
}
