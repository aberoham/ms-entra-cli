//! `entra mfa methods` and `entra mfa remove-method`: the sign-in methods
//! one person has registered, and the removal of one of them.

use std::io::Write;

use clap::Subcommand;
use serde::Serialize;
use serde_json::Value;

use crate::change::{confirm, sent, unknown, Confirm, Gate, Needs, Sent, WriteFlags};
use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, Access, GraphClient};
use crate::model::wrap_text;
use crate::output::{
    columns, sanitize, write_pretty_json, write_rows, OutputFormat, OutputOptions,
};
use crate::user_write::{not_self, person};

const READ: Access = Access {
    action: "read a person's sign-in methods",
    scope: "UserAuthenticationMethod.Read.All",
    remedy: "Have an administrator grant it, then run 'entra auth refresh --sign-in-methods' (or sign in again with 'entra auth login --directory --sign-in-methods')",
};

#[derive(Debug, Clone, Subcommand)]
pub enum MethodCommand {
    #[command(
        about = "List the sign-in methods one person has registered",
        long_about = "\
List what one person can sign in with: the password, the Authenticator app, \
phone numbers, passkeys, Windows Hello and the rest, each with its id. \
Unlike 'entra mfa registration', this needs no premium licence and shows \
each method, with the phone number or device name.

Needs UserAuthenticationMethod.Read.All: sign in with 'entra auth login \
--directory --sign-in-methods', as an Authentication Administrator, Global \
Reader or similar.",
        after_help = "\
Examples:
  entra mfa methods alex@example.com
  entra mfa methods alex@example.com --json"
    )]
    Methods {
        #[arg(
            value_name = "USER",
            help = "The person's sign-in name, email address or object id"
        )]
        user: String,
    },
    #[command(
        about = "Remove one of a person's sign-in methods (changes the directory)",
        long_about = "\
Remove one sign-in method from a person: a lost phone, a retired passkey, an \
Authenticator registration on a device they no longer have. Name the method \
by the id 'entra mfa methods' shows. The password is not a method this \
removes; see 'entra user reset-password'.

This changes the directory. The command reads the person and the method, \
shows what it is about to do and asks for yes; --yes skips the question and \
--dry-run sends nothing. The request is sent once and never repeated. \
--no-write refuses the command. It refuses to remove a method of the account \
it is signed in with.

Needs UserAuthenticationMethod.ReadWrite.All: sign in with 'entra auth login \
--directory --sign-in-methods-write', as an Authentication Administrator, or \
a Privileged Authentication Administrator for an administrator's methods.",
        after_help = "\
Examples:
  entra mfa remove-method alex@example.com <METHOD-ID> --dry-run"
    )]
    RemoveMethod {
        #[arg(
            value_name = "USER",
            help = "The person's sign-in name, email address or object id"
        )]
        user: String,
        #[arg(
            value_name = "METHOD-ID",
            help = "The method's id, from 'entra mfa methods'"
        )]
        method_id: String,
        #[command(flatten)]
        flags: WriteFlags,
    },
}

fn check_user(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        return Err(EntraError::message(
            "the person is empty; pass a sign-in name, email address or object id",
        ));
    }
    if is_name_key(key) {
        return Err(EntraError::message(format!(
            "{:?} is neither an address nor an object id. Sign-in methods are read and removed by sign-in name, email address or object id, never by name",
            sanitize(key)
        )));
    }
    odata_literal(key)?;
    Ok(())
}

impl MethodCommand {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Methods { user } => check_user(user),
            Self::RemoveMethod {
                user, method_id, ..
            } => {
                check_user(user)?;
                let id = method_id.trim();
                let plain = !id.is_empty()
                    && id.len() <= 256
                    && id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '='));
                if !plain {
                    return Err(EntraError::message(
                        "the method id is not one 'entra mfa methods' shows; copy it from the ID column",
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn gate(&self) -> Option<Gate> {
        match self {
            Self::RemoveMethod { flags, .. } => Some(Gate {
                command: "mfa remove-method",
                effect: "removes a person's sign-in method",
                flags: *flags,
            }),
            Self::Methods { .. } => None,
        }
    }

    pub fn columns(&self) -> Option<&'static [&'static str]> {
        match self {
            Self::Methods { .. } => Some(columns::SIGN_IN_METHODS),
            Self::RemoveMethod { .. } => None,
        }
    }
}

/// What this tool knows of a kind of method: the name it shows, and the
/// collection a removal is sent to, when the method can be removed here.
struct Kind {
    name: &'static str,
    collection: Option<&'static str>,
}

/// The kind for Graph's `@odata.type`. A type this tool does not know is
/// shown under Graph's own name and is not removed.
fn kind(odata_type: &str) -> Kind {
    let (name, collection) = match odata_type.trim_start_matches("#microsoft.graph.") {
        "passwordAuthenticationMethod" => ("password", None),
        "phoneAuthenticationMethod" => ("phone", Some("phoneMethods")),
        "microsoftAuthenticatorAuthenticationMethod" => {
            ("authenticator", Some("microsoftAuthenticatorMethods"))
        }
        "fido2AuthenticationMethod" => ("passkey", Some("fido2Methods")),
        "softwareOathAuthenticationMethod" => ("softwareOath", Some("softwareOathMethods")),
        "emailAuthenticationMethod" => ("email", Some("emailMethods")),
        "windowsHelloForBusinessAuthenticationMethod" => {
            ("windowsHello", Some("windowsHelloForBusinessMethods"))
        }
        "temporaryAccessPassAuthenticationMethod" => {
            ("temporaryAccessPass", Some("temporaryAccessPassMethods"))
        }
        "platformCredentialAuthenticationMethod" => {
            ("platformCredential", Some("platformCredentialMethods"))
        }
        _ => ("", None),
    };
    Kind { name, collection }
}

/// One sign-in method, with Graph's whole object in `raw`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MethodRow {
    pub id: String,
    /// `password`, `phone`, `authenticator`, `passkey` and so on; Graph's
    /// own type name for a kind this tool does not know.
    pub kind: String,
    /// The phone number, device name or address that tells two methods of
    /// one kind apart.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_date_time: String,
    pub raw: Value,
}

impl MethodRow {
    fn from_graph(raw: Value) -> Self {
        let text = |name: &str| raw[name].as_str().unwrap_or_default().to_owned();
        let odata_type = text("@odata.type");
        let known = kind(&odata_type);
        let detail = match known.name {
            "phone" => [text("phoneType"), text("phoneNumber")]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
            "email" => text("emailAddress"),
            "passkey" => [text("displayName"), text("model")]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(", "),
            _ => text("displayName"),
        };
        Self {
            id: text("id"),
            kind: if known.name.is_empty() {
                odata_type
                    .trim_start_matches("#microsoft.graph.")
                    .trim_end_matches("AuthenticationMethod")
                    .to_owned()
            } else {
                known.name.to_owned()
            },
            detail,
            created_date_time: text("createdDateTime"),
            raw,
        }
    }

    fn wrap_untrusted(&self, id: &str) -> Self {
        Self {
            detail: wrap_text(&self.detail, id),
            raw: wrap_strings(&self.raw, id),
            ..self.clone()
        }
    }
}

/// Wraps every string of Graph's object except its id, its type and its
/// times, which Graph and not a person wrote.
fn wrap_strings(value: &Value, id: &str) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(name, value)| {
                    let kept = name == "id" || name.starts_with('@') || name.ends_with("DateTime");
                    let value = match value {
                        Value::String(text) if !kept => Value::from(wrap_text(text, id)),
                        Value::String(_) => value.clone(),
                        other => wrap_strings(other, id),
                    };
                    (name.clone(), value)
                })
                .collect(),
        ),
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| wrap_strings(item, id)).collect())
        }
        other => other.clone(),
    }
}

async fn methods(graph: &GraphClient, user_id: &str) -> Result<Vec<MethodRow>> {
    let raw: Vec<Value> = graph
        .read_list(
            &["users", user_id, "authentication", "methods"],
            &[],
            None,
            READ,
        )
        .await?;
    Ok(raw.into_iter().map(MethodRow::from_graph).collect())
}

pub async fn run_method(
    mut writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    command: &MethodCommand,
    asker: &mut dyn Confirm,
) -> Result<()> {
    match command {
        MethodCommand::Methods { user } => {
            let who = person(graph, user).await?;
            let rows = methods(graph, &who.id).await?;
            if output.format == OutputFormat::Json {
                let value = output.wrapped_rows_json_value(&rows, MethodRow::wrap_untrusted)?;
                return write_pretty_json(writer, &value);
            }
            if rows.is_empty() && output.format == OutputFormat::Table {
                writeln!(writer, "{} has no sign-in method.", who.label())?;
                return Ok(());
            }
            let table: Vec<Vec<String>> = rows
                .iter()
                .map(|row| {
                    vec![
                        sanitize(&row.kind),
                        sanitize(&row.detail),
                        sanitize(&row.created_date_time),
                        sanitize(&row.id),
                    ]
                })
                .collect();
            write_rows(&mut writer, output, columns::SIGN_IN_METHODS, &table)
        }
        MethodCommand::RemoveMethod {
            user,
            method_id,
            flags,
        } => {
            let who = person(graph, user).await?;
            let rows = methods(graph, &who.id).await?;
            let method_id = method_id.trim();
            let Some(method) = rows.iter().find(|row| row.id == method_id) else {
                // The person's name is directory text, so it is quoted
                // and can be marked, and is not part of the message.
                return Err(EntraError::quoted(
                    "",
                    who.label(),
                    " has no sign-in method with that id; see them with 'entra mfa methods'",
                ));
            };
            let known = kind(method.raw["@odata.type"].as_str().unwrap_or_default());
            if known.name == "password" {
                return Err(who.refuse(
                    "a password is not removed. Set a new one with 'entra user reset-password'",
                ));
            }
            let Some(collection) = known.collection else {
                return Err(who.refuse(
                    "this tool does not remove that kind of sign-in method; use the Entra admin centre",
                ));
            };
            not_self(
                graph,
                &who,
                "it is the account this command is signed in with; manage your own sign-in methods at https://mysignins.microsoft.com/security-info",
            )
            .await?;
            let detail = sanitize(&method.detail);
            let what = if detail.is_empty() {
                format!("the {} sign-in method", known.name)
            } else {
                format!("the {} sign-in method ({detail})", known.name)
            };
            let mut report = who
                .report("remove-sign-in-method")
                .field("methodId", method.id.clone())
                .field("kind", known.name)
                .text("detail", &method.detail);
            let plan = format!("remove {what} from {}", who.label());
            if flags.dry_run {
                return report.write(writer, output, &format!("Would {plan}. Nothing was sent."));
            }
            confirm(
                asker,
                *flags,
                &plan,
                "They can no longer sign in with it, and register another one themselves.",
                "yes",
                "yes",
            )?;
            let outcome = graph
                .remove_sign_in_method(who.uuid()?, collection, &method.id)
                .await;
            let needs = Needs {
                attempt: "remove a sign-in method",
                scope: "UserAuthenticationMethod.ReadWrite.All",
                remedy: "Have an administrator grant it, then run 'entra auth refresh --sign-in-methods-write'",
            };
            if let Sent::Unknown(reason) = sent(outcome, needs)? {
                return Err(unknown(
                    format!("remove a sign-in method of user {}", who.id),
                    reason,
                    "See what is left with 'entra mfa methods'. Running the same command again is safe",
                ));
            }
            report.set("outcome", "removed");
            report.write(
                writer,
                output,
                &format!("Removed {what} from {}.", who.label()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::change::testing::{nobody, options, Typed};

    const PERSON: &str = "00000000-0000-4000-8000-0000000000b1";
    const ME: &str = "00000000-0000-4000-8000-0000000000b2";
    const PASSWORD: &str = "28c10230-6103-485e-b985-444c60001490";
    const PHONE: &str = "3179e48a-750b-4051-897c-87b9720928f7";

    fn graph_for(server: &MockServer) -> GraphClient {
        GraphClient::new("token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(format!("{}/v1.0/", server.uri()).parse().unwrap())
    }

    async fn mount(server: &MockServer, person: &str) {
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{person}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": person, "displayName": "Alex Example",
                "userPrincipalName": "alex@example.test", "accountEnabled": true
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": ME })))
            .mount(server)
            .await;
        // The two well-known method ids are Microsoft's, the same in every
        // tenant: the password and the mobile phone.
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{person}/authentication/methods")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": [
                { "@odata.type": "#microsoft.graph.passwordAuthenticationMethod",
                  "id": PASSWORD, "password": null, "createdDateTime": "2026-01-01T00:00:00Z" },
                { "@odata.type": "#microsoft.graph.phoneAuthenticationMethod",
                  "id": PHONE, "phoneNumber": "+1 5550100", "phoneType": "mobile",
                  "smsSignInState": "notAllowedByPolicy" },
                { "@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
                  "id": "AbC-_dEf=", "displayName": "Pixel\u{202e} 9", "deviceTag": "SoftwareTokenActivated",
                  "createdDateTime": null },
                { "@odata.type": "#microsoft.graph.hardwareOathAuthenticationMethod", "id": "hw-1" }
            ]})))
            .mount(server)
            .await;
    }

    async fn run(
        server: &MockServer,
        command: &MethodCommand,
        asker: &mut dyn Confirm,
        output: &OutputOptions,
    ) -> (Result<()>, String) {
        let mut written = Vec::new();
        let outcome = run_method(&mut written, output, &graph_for(server), command, asker).await;
        (outcome, String::from_utf8(written).unwrap())
    }

    async fn changes(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() != "GET")
            .count()
    }

    fn remove(method_id: &str, yes: bool, dry_run: bool) -> MethodCommand {
        MethodCommand::RemoveMethod {
            user: PERSON.into(),
            method_id: method_id.into(),
            flags: WriteFlags { yes, dry_run },
        }
    }

    #[tokio::test]
    async fn methods_are_listed_by_kind_with_what_tells_them_apart() {
        let server = MockServer::start().await;
        mount(&server, PERSON).await;
        let list = MethodCommand::Methods {
            user: PERSON.into(),
        };
        let (outcome, written) =
            run(&server, &list, &mut nobody(), &options(OutputFormat::Plain)).await;
        outcome.unwrap();
        assert_eq!(
            written,
            format!(
                "password\t\t2026-01-01T00:00:00Z\t{PASSWORD}\nphone\tmobile +1 5550100\t\t{PHONE}\nauthenticator\tPixel 9\t\tAbC-_dEf=\nhardwareOath\t\t\thw-1\n"
            )
        );
        let wrapped = OutputOptions {
            wrap_untrusted: true,
            ..options(OutputFormat::Json)
        };
        let (_, written) = run(&server, &list, &mut nobody(), &wrapped).await;
        let value: Value = serde_json::from_str(&written).unwrap();
        let phone = &value["results"][1];
        assert_eq!(phone["id"], PHONE);
        assert!(phone["detail"].as_str().unwrap().starts_with("[UNTRUSTED:"));
        assert!(phone["raw"]["phoneNumber"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert_eq!(
            phone["raw"]["@odata.type"],
            "#microsoft.graph.phoneAuthenticationMethod"
        );
    }

    #[tokio::test]
    async fn a_bare_access_denied_names_the_permission_or_the_role() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{PERSON}/authentication/methods")))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "accessDenied", "message": "Request Authorization failed"}
            })))
            .mount(&server)
            .await;
        let graph = graph_for(&server);
        let missing = graph.explain_refusal(methods(&graph, PERSON).await.unwrap_err());
        assert!(
            missing.to_string().contains("--sign-in-methods"),
            "{missing}"
        );
        let graph = graph_for(&server).with_granted_scopes(READ.scope);
        let held = graph.explain_refusal(methods(&graph, PERSON).await.unwrap_err());
        assert!(
            matches!(held, EntraError::AccountNotAllowed { .. }),
            "{held}"
        );
        assert_eq!(held.metadata(), ("accessDenied", 403));
    }

    #[tokio::test]
    async fn a_method_is_removed_once_from_its_own_collection_after_yes() {
        let server = MockServer::start().await;
        mount(&server, PERSON).await;
        Mock::given(method("DELETE"))
            .and(path(format!(
                "/v1.0/users/{PERSON}/authentication/microsoftAuthenticatorMethods/AbC-_dEf="
            )))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let json = options(OutputFormat::Json);
        let (outcome, written) = run(
            &server,
            &remove("AbC-_dEf=", false, true),
            &mut nobody(),
            &json,
        )
        .await;
        outcome.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&written).unwrap()["results"]["outcome"],
            "dry-run"
        );
        let mut no = Typed(vec!["no"], Vec::new());
        let (outcome, _) = run(&server, &remove("AbC-_dEf=", false, false), &mut no, &json).await;
        assert!(outcome.unwrap_err().to_string().contains("not confirmed"));
        assert_eq!(changes(&server).await, 0);
        let mut yes = Typed(vec!["yes"], Vec::new());
        let (outcome, written) =
            run(&server, &remove("AbC-_dEf=", false, false), &mut yes, &json).await;
        outcome.unwrap();
        assert!(
            yes.1[0].contains("authenticator sign-in method (Pixel 9)"),
            "{:?}",
            yes.1
        );
        let report = &serde_json::from_str::<Value>(&written).unwrap()["results"];
        assert_eq!(report["outcome"], "removed");
        assert_eq!(report["kind"], "authenticator");
    }

    #[tokio::test]
    async fn the_password_an_unknown_kind_an_unknown_id_and_ones_own_methods_are_refused() {
        let server = MockServer::start().await;
        mount(&server, PERSON).await;
        let table = options(OutputFormat::Table);
        for (id, expected) in [
            (PASSWORD, "entra user reset-password"),
            ("hw-1", "does not remove that kind"),
            ("nonesuch", "no sign-in method with that id"),
        ] {
            let (outcome, _) = run(&server, &remove(id, true, false), &mut nobody(), &table).await;
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains(expected), "{message}");
        }
        let own = MockServer::start().await;
        mount(&own, ME).await;
        let command = MethodCommand::RemoveMethod {
            user: ME.into(),
            method_id: PHONE.into(),
            flags: WriteFlags {
                yes: true,
                dry_run: false,
            },
        };
        let (outcome, _) = run(&own, &command, &mut nobody(), &table).await;
        assert!(outcome.unwrap_err().to_string().contains("mysignins"));
        assert_eq!(changes(&server).await + changes(&own).await, 0);
    }

    #[test]
    fn arguments_are_checked_before_sign_in() {
        assert!(remove("AbC-_dEf=", true, false).validate().is_ok());
        assert!(remove("a/b", true, false).validate().is_err());
        assert!(remove("", true, false).validate().is_err());
        let named = MethodCommand::Methods {
            user: "Alex Example".into(),
        };
        assert!(named
            .validate()
            .unwrap_err()
            .to_string()
            .contains("never by name"));
        assert_eq!(
            remove("x", false, false).gate().unwrap().command,
            "mfa remove-method"
        );
    }
}
