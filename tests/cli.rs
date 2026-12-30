use assert_cmd::Command;
use predicates::prelude::*;

#[test]
fn version_command_is_available_without_configuration() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .arg("version")
        .assert()
        .success()
        .stdout(predicate::str::starts_with(concat!(
            "entra ",
            env!("CARGO_PKG_VERSION"),
            " "
        )));
}

#[test]
fn group_validation_happens_before_authentication() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "get", "person@example.test", "--group", "identitty"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown attribute group"))
        .stderr(predicate::str::contains("no account configured").not());
}

#[test]
fn an_argument_clap_refuses_is_a_json_error_when_json_was_asked_for() {
    for (args, env) in [
        (
            &[
                "user",
                "groups",
                "a@example.test",
                "--kind",
                "nonsense",
                "--json",
            ][..],
            None,
        ),
        (
            &["reports", "copilot-trend", "--period", "D30"],
            Some("true"),
        ),
    ] {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        if let Some(value) = env {
            command.env("ENTRA_JSON", value);
        }
        let output = command.args(args).assert().failure().get_output().clone();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["error"]["code"], "CommandFailed", "{args:?}");
        assert!(output.stderr.is_empty(), "{args:?}");
    }
    let mut human = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    human
        .env_remove("ENTRA_JSON")
        .args(["user", "groups", "a@example.test", "--kind", "nonsense"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("nonsense"));
}

#[test]
fn an_unknown_select_column_fails_before_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-input",
            "user",
            "reports",
            "a@example.test",
            "--select",
            "NAME,MIAL",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--select names no column \"MIAL\"",
        ))
        .stderr(predicate::str::contains("NAME, EMAIL, SIGN-IN NAME"));
    // A column the table has passes the check and goes on to sign in.
    let mut valid = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    valid
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-input",
            "user",
            "reports",
            "a@example.test",
            "--select",
            "email",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--select").not());
}

#[test]
fn json_errors_stay_on_stdout() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "user",
            "get",
            "person@example.test",
            "--group",
            "identitty",
            "--json",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains(r#""code": "CommandFailed""#))
        .stderr(predicate::str::is_empty());
}

#[test]
fn no_input_refuses_interactive_login() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "auth",
            "login",
            "--client-id",
            "00000000-0000-4000-8000-000000000001",
            "--no-input",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "login is interactive and --no-input was given",
        ));
}

/// The one check that help text still names what the documentation tells
/// people to type. That each flag parses and does its work is tested where
/// the command is, not here.
#[test]
fn help_names_the_flags_and_permissions_the_documentation_refers_to() {
    let sign_in = [
        "--directory",
        "--lifecycle",
        "--scope",
        "--groups",
        "GroupMember.Read.All",
        "--licences",
        "LicenseAssignment.Read.All",
        "--reports",
        "Reports.Read.All",
    ];
    let pages: [(&[&str], &[&str]); 4] = [
        (&["auth", "login", "--help"], &sign_in),
        (&["auth", "refresh", "--help"], &sign_in),
        (
            &["user", "list", "--help"],
            &["--all", "--group", "--sign-in-activity", "--manager"],
        ),
        (
            &["user", "groups", "--help"],
            &["--kind", "distribution", "mail-security"],
        ),
    ];
    for (arguments, expected) in pages {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        let output = command.args(arguments).output().unwrap();
        assert!(output.status.success(), "{arguments:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        for text in expected {
            assert!(help.contains(text), "{arguments:?} does not mention {text}");
        }
    }
}

#[test]
fn user_help_states_the_direction_of_each_reporting_line_command() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .args(["user", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::is_match(r"(?m)^\s+manager\s+.*one level up").unwrap())
        .stdout(predicate::str::is_match(r"(?m)^\s+reports\s+.*one level down only").unwrap())
        .stdout(predicate::str::is_match(r"(?m)^\s+chain\s+.*upwards").unwrap())
        .stdout(predicate::str::contains("user list --manager --json"))
        .stdout(predicate::str::contains("Examples:"));
    // Each command's own help must say it too, since that is what a reader
    // of `entra user manager -h` sees.
    for (subcommand, direction) in [
        ("manager", "one level up"),
        ("reports", "one level down"),
        ("chain", "upwards"),
    ] {
        for flag in ["-h", "--help"] {
            let mut own = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
            let output = own.args(["user", subcommand, flag]).output().unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            let first = text.lines().next().unwrap_or_default();
            assert!(first.contains(direction), "{subcommand} {flag}: {first}");
        }
    }
}

#[test]
fn every_user_lookup_explains_the_keys_it_accepts() {
    for subcommand in ["get", "manager", "reports", "chain", "groups"] {
        let mut short = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        short
            .args(["user", subcommand, "-h"])
            .assert()
            .success()
            .stdout(predicate::str::is_match(
                r"(<UPN\|EMAIL\|ID\|NAME>|\[UPN\|EMAIL\|ID\|NAME\]\.\.\.)\s+Sign-in name, email address or alias, object id, or name",
            )
            .unwrap())
            .stdout(predicate::str::contains("--wrap-untrusted").not());
        let mut long = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        long.args(["user", subcommand, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "sign-in name, primary email address or any of their aliases",
            ))
            .stdout(predicate::str::contains(
                "display names and surnames that start with it",
            ))
            .stdout(predicate::str::contains(
                "--json and --plain accept only an exact display name or surname",
            ))
            .stdout(predicate::str::contains(
                "Otherwise the command fails instead of choosing",
            ))
            .stdout(predicate::str::contains("--wrap-untrusted"));
    }
}

#[test]
fn login_without_an_app_registration_says_how_to_supply_one() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .env_remove("ENTRA_CLIENT_ID")
        .args(["auth", "login"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--client-id"))
        .stderr(predicate::str::contains("ENTRA_CLIENT_ID"));
}

#[test]
fn login_reads_its_app_registration_from_the_environment() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CLIENT_ID", "00000000-0000-4000-8000-000000000003")
        .env("ENTRA_TENANT_ID", "00000000-0000-4000-8000-000000000004")
        .args(["auth", "login", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "ENTRA_CLIENT_ID=00000000-0000-4000-8000-000000000003",
        ))
        .stdout(predicate::str::contains(
            "ENTRA_TENANT_ID=00000000-0000-4000-8000-000000000004",
        ));
}

#[test]
fn deep_user_list_as_a_table_fails_before_authentication() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "list", "--manager"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("add --json or --plain"))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn deep_user_list_checks_plain_columns_before_authentication() {
    let temporary = tempfile::tempdir().unwrap();
    let run = |select: &str| {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        command
            .env("ENTRA_CONFIG_DIR", temporary.path())
            .args(["user", "list", "--manager", "--plain", "--select", select])
            .assert()
            .failure()
    };
    run("id,nonsense").stderr(predicate::str::contains("names no column \"nonsense\""));
    // A valid selection gets as far as needing an account.
    run("id,manager").stderr(predicate::str::contains("no authenticated accounts"));
}

#[test]
fn version_in_plain_is_tab_separated_fields() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .args(["--plain", "version"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with(concat!(
            "version\t",
            env!("CARGO_PKG_VERSION"),
            "\n"
        )));
}

#[test]
fn json_wins_over_plain_and_says_so_on_standard_error() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_JSON", "true")
        .args(["--plain", "version"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("{"))
        .stderr(predicate::str::contains(
            "JSON and plain output were both requested",
        ));
    // Plain alone says nothing.
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env_remove("ENTRA_JSON")
        .args(["--plain", "version"])
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
}

#[cfg(unix)]
#[test]
fn a_config_directory_others_can_write_to_is_refused_and_left_alone() {
    use std::os::unix::fs::PermissionsExt;
    let temporary = tempfile::tempdir().unwrap();
    let shared = temporary.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", &shared)
        .args(["auth", "status"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("other users can change the files"));
    let mode = std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o777);
}

#[cfg(unix)]
#[test]
fn an_accounts_directory_others_can_write_to_is_refused_before_it_is_read() {
    use std::os::unix::fs::PermissionsExt;
    let temporary = tempfile::tempdir().unwrap();
    let accounts = temporary.path().join("accounts");
    std::fs::create_dir(&accounts).unwrap();
    std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(0o777)).unwrap();
    for arguments in [
        &["auth", "list"][..],
        &["user", "get", "someone@example.test"],
    ] {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        command
            .env("ENTRA_CONFIG_DIR", temporary.path())
            .args(arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("other users can change the files"));
    }
}

#[test]
fn user_list_group_validation_reports_json_errors_on_stdout() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "list", "--group", "identitty", "--json"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("unknown attribute group"))
        .stderr(predicate::str::is_empty());
}

#[test]
fn auth_list_marks_a_default_saved_in_another_case() {
    let temporary = tempfile::tempdir().unwrap();
    let accounts = temporary.path().join("accounts");
    std::fs::create_dir(&accounts).unwrap();
    std::fs::write(
        temporary.path().join("config.json"),
        r#"{"default_account": "Jane@Example.test"}"#,
    )
    .unwrap();
    std::fs::write(
        accounts.join("jane@example.test.json"),
        r#"{"email": "jane@example.test", "display_name": "Jane", "tenant_id": "", "client_id": "", "login_time": ""}"#,
    )
    .unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["auth", "list", "--plain"])
        .assert()
        .success()
        .stdout(predicate::str::contains("*"));
}

#[test]
fn unknown_group_kind_fails_before_authentication() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "groups", "person@example.test", "--kind", "mailing"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("mailing"))
        .stderr(predicate::str::contains("no account configured").not());
}

#[test]
fn oversized_group_lookup_key_fails_before_authentication() {
    let temporary = tempfile::tempdir().unwrap();
    let key = format!("{}@example.test", "a".repeat(300));
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "groups", key.as_str()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("query is too long"))
        .stderr(predicate::str::contains("no authenticated accounts").not())
        .stderr(predicate::str::contains("no account configured").not());
}

#[test]
fn empty_licence_name_fails_before_authentication_with_json_on_stdout() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["licenses", "holders", "--sku", " ", "--json"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("--sku needs a licence name"))
        .stdout(predicate::str::contains("no authenticated accounts").not())
        .stderr(predicate::str::is_empty());
}

#[test]
fn licence_holders_requires_a_licence() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .args(["licences", "holders"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--sku"));
}

#[test]
fn version_honours_json() {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    let output = command.args(["--json", "version"]).assert().success();
    let value: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(value["results"]["version"], env!("CARGO_PKG_VERSION"));
}

fn config_with_account(email: &str, config: serde_json::Value) -> tempfile::TempDir {
    let temporary = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(temporary.path().join("accounts")).unwrap();
    std::fs::write(
        temporary
            .path()
            .join("accounts")
            .join(format!("{email}.json")),
        serde_json::json!({
            "email": email,
            "display_name": "Test Account",
            "tenant_id": "00000000-0000-4000-8000-000000000001",
            "client_id": "00000000-0000-4000-8000-000000000002",
            "login_time": "2026-11-29T00:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(temporary.path().join("config.json"), config.to_string()).unwrap();
    temporary
}

fn entra(config_dir: &std::path::Path) -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", config_dir)
        .env_remove("ENTRA_CLIENT_ID")
        .env_remove("ENTRA_TENANT_ID")
        .env_remove("ENTRA_AUDIT_CLIENT_ID");
    command
}

fn json_error_code(command: &mut Command) -> String {
    let output = command.assert().failure().get_output().clone();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    value["error"]["code"].as_str().unwrap().to_owned()
}

#[test]
fn everyday_login_and_refresh_refuse_an_audit_scope() {
    let temporary = tempfile::tempdir().unwrap();
    for args in [
        &[
            "auth",
            "login",
            "--scope",
            "AuditLogsQuery.Read.All",
            "--json",
        ][..],
        &[
            "auth",
            "refresh",
            "--scope",
            "https://graph.microsoft.com/auditlogsquery-exchange.read.all",
            "--json",
        ],
    ] {
        let code = json_error_code(entra(temporary.path()).args(args));
        assert_eq!(code, "AuditScopeRefused", "{args:?}");
    }
}

#[test]
fn everyday_login_refuses_the_saved_audit_registration() {
    let temporary = config_with_account(
        "amy@example.test",
        serde_json::json!({
            "default_account": "amy@example.test",
            "audit_clients": {"amy@example.test": {
                "client_id": "00000000-0000-4000-8000-000000000003",
                "tenant_id": "00000000-0000-4000-8000-000000000001"
            }}
        }),
    );
    let code = json_error_code(entra(temporary.path()).args([
        "auth",
        "login",
        "--client-id",
        "00000000-0000-4000-8000-000000000003",
        "--json",
    ]));
    assert_eq!(code, "AuditClientConflict");
}

#[test]
fn audit_login_refuses_the_everyday_client_flag_but_not_its_environment_variable() {
    let temporary = tempfile::tempdir().unwrap();
    entra(temporary.path())
        .args([
            "auth",
            "login",
            "--audit",
            "--client-id",
            "00000000-0000-4000-8000-000000000002",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--audit-client-id"));
    entra(temporary.path())
        .env("ENTRA_CLIENT_ID", "00000000-0000-4000-8000-000000000002")
        .args(["auth", "login", "--audit"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with --audit").not())
        .stderr(predicate::str::contains("'entra auth login' first"));
    entra(temporary.path())
        .env("ENTRA_CLIENT_ID", "00000000-0000-4000-8000-000000000002")
        .args([
            "auth",
            "login",
            "--audit",
            "--client-id",
            "00000000-0000-4000-8000-000000000002",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with --audit"));
}

#[test]
fn audit_client_id_without_audit_is_refused_unless_it_came_from_the_environment() {
    let temporary = tempfile::tempdir().unwrap();
    entra(temporary.path())
        .args([
            "auth",
            "login",
            "--audit-client-id",
            "00000000-0000-4000-8000-000000000003",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("needs --audit"));
    entra(temporary.path())
        .env(
            "ENTRA_AUDIT_CLIENT_ID",
            "00000000-0000-4000-8000-000000000003",
        )
        .args(["auth", "login"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("needs --audit").not());
}

#[test]
fn audit_login_conflicts_with_the_everyday_scope_flags() {
    let temporary = tempfile::tempdir().unwrap();
    for flag in [
        "--directory",
        "--groups",
        "--licences",
        "--reports",
        "--lifecycle",
    ] {
        entra(temporary.path())
            .args(["auth", "login", "--audit", flag])
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }
}

#[test]
fn audit_login_needs_an_everyday_sign_in_for_the_account() {
    let temporary = config_with_account(
        "amy@example.test",
        serde_json::json!({"default_account": "amy@example.test"}),
    );
    let code = json_error_code(entra(temporary.path()).args([
        "--account",
        "bob@example.test",
        "auth",
        "login",
        "--audit",
        "--json",
    ]));
    assert_eq!(code, "AuditNeedsEverydaySignIn");
}

#[test]
fn audit_login_from_a_build_without_the_keychain_is_refused_before_sign_in() {
    let temporary = config_with_account(
        "amy@example.test",
        serde_json::json!({
            "default_account": "amy@example.test",
            "clients": {"amy@example.test": {
                "client_id": "00000000-0000-4000-8000-000000000002",
                "tenant_id": "00000000-0000-4000-8000-000000000001"
            }}
        }),
    );
    let output = entra(temporary.path())
        .args([
            "auth",
            "login",
            "--audit",
            "--audit-client-id",
            "00000000-0000-4000-8000-000000000003",
            "--json",
        ])
        .assert()
        .failure()
        .get_output()
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["error"]["code"], "ProtectedStoreUnavailable");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("Signing in"), "{stderr}");
    let config = std::fs::read_to_string(temporary.path().join("config.json")).unwrap();
    assert!(!config.contains("audit_clients"), "{config}");
}

#[test]
fn auth_list_reports_the_audit_sign_in_from_config_alone() {
    let temporary = config_with_account(
        "amy@example.test",
        serde_json::json!({
            "default_account": "amy@example.test",
            "audit_clients": {"amy@example.test": {
                "client_id": "00000000-0000-4000-8000-000000000003",
                "tenant_id": "00000000-0000-4000-8000-000000000001"
            }}
        }),
    );
    let output = entra(temporary.path())
        .args(["auth", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["results"][0]["email"], "amy@example.test");
    assert_eq!(value["results"][0]["audit"], true);
    entra(temporary.path())
        .args(["auth", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("AUDIT"))
        .stdout(predicate::str::contains("yes"));
}

#[test]
fn no_write_refuses_an_audit_query_before_any_account_lookup() {
    let temporary = tempfile::tempdir().unwrap();
    let output = Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-write",
            "--json",
            "audit",
            "query",
            "create",
            "--days",
            "7",
            "--preset",
            "ediscovery",
        ])
        .assert()
        .failure()
        .get_output()
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["error"]["code"], "WriteRefused");
    assert!(output.stderr.is_empty());
}

#[test]
fn audit_arguments_are_checked_before_no_write_and_sign_in() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-write",
            "audit",
            "query",
            "create",
            "--from",
            "2026-11-02",
            "--to",
            "2026-11-01",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--from must be before --to"));
}

#[test]
fn audit_reads_still_run_under_no_write() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["--no-write", "audit", "query", "list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("WriteRefused").not())
        .stderr(predicate::str::contains("--no-write").not());
}

#[test]
fn audit_get_without_wait_passes_argument_parsing() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "audit",
            "query",
            "get",
            "00000000-0000-4000-8000-0000000000c3",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no authenticated accounts"))
        .stderr(predicate::str::contains("--wait").not());
}

#[test]
fn audit_wait_timeout_needs_wait() {
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .args([
            "audit",
            "query",
            "get",
            "00000000-0000-4000-8000-0000000000c3",
            "--wait-timeout",
            "5",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--wait"));
}

#[test]
fn no_input_refuses_audit_commands_before_any_account_lookup() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["--no-input", "audit", "query", "list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Touch ID"))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn a_parse_error_for_audit_query_create_does_not_repeat_the_arguments() {
    for json in [false, true] {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "audit",
                "query",
                "create",
                "--days",
                "1",
                "--keyword",
                "--private-search-term",
            ])
            .assert()
            .failure()
            .get_output()
            .clone();
        let all = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&all);
        assert!(!text.contains("private-search-term"), "{text}");
        assert!(text.contains("could not be read"), "{text}");
    }
}

#[test]
fn audit_records_refuses_conflicting_output_before_prompts_or_sign_in() {
    let temporary = tempfile::tempdir().unwrap();
    let output = Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-input",
            "--json",
            "audit",
            "records",
            "00000000-0000-4000-8000-0000000000c3",
            "--jsonl",
        ])
        .assert()
        .failure()
        .get_output()
        .clone();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let message = value["error"]["message"].as_str().unwrap();
    assert!(message.contains("--jsonl"), "{message}");
    assert!(!message.contains("Touch ID"), "{message}");
}

#[test]
fn audit_records_jsonl_and_count_by_cannot_be_combined() {
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .args([
            "audit",
            "records",
            "00000000-0000-4000-8000-0000000000c3",
            "--jsonl",
            "--count-by",
            "operation",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn audit_records_checks_select_against_its_columns_before_sign_in() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--select",
            "OPERATION,NAME",
            "audit",
            "records",
            "00000000-0000-4000-8000-0000000000c3",
            "--count-by",
            "operation",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("OPERATION, RECORDS"))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn audit_records_runs_under_no_write() {
    let temporary = tempfile::tempdir().unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args([
            "--no-write",
            "audit",
            "records",
            "00000000-0000-4000-8000-0000000000c3",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no authenticated accounts"))
        .stderr(predicate::str::contains("--no-write").not());
}

#[test]
fn wrap_untrusted_help_names_audit_records_jsonl() {
    Command::new(assert_cmd::cargo::cargo_bin!("entra"))
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("'audit records --jsonl'"));
}

#[test]
fn a_group_name_is_refused_before_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["group", "members", "Example List"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("entra group search"))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn group_select_columns_are_checked_before_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["group", "owners", "list@example.test", "--select", "KIND"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("NAME, EMAIL, TYPE, ID"))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn mfa_domain_and_policy_arguments_are_checked_before_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    for (args, expected) in [
        (
            &["mfa", "registration", "a@example.test", "--admins"][..],
            "--admins",
        ),
        (&["domains", "federation", " "][..], "domain is empty"),
        (&["domains", "federation", ".."][..], "not a name"),
        (
            &["policy", "conditional-access", "--select", "NAME,OWNER"][..],
            "OWNER",
        ),
        (
            &["mfa", "registration", "--select", "SIGN-IN NAME,PHONE"][..],
            "PHONE",
        ),
    ] {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        command
            .env("ENTRA_CONFIG_DIR", temporary.path())
            .args(args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(expected))
            .stderr(predicate::str::contains("no account configured").not())
            .stderr(predicate::str::contains("auth login").not());
    }
}

#[test]
fn user_get_batch_flags_are_checked_before_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    let cases: &[(&[&str], &str)] = &[
        (&["a@example.test", "b@example.test"], "add --jsonl"),
        (&["--stdin"], "add --jsonl"),
        (
            &["--jsonl", "a@example.test", "--plain"],
            "leave out --plain",
        ),
        (
            &["--jsonl", "a@example.test", "--select", "NAME"],
            "leave out --select",
        ),
        (
            &["--jsonl", "a@example.test", "--all"],
            "cannot be used with",
        ),
        (
            &["--jsonl", "a@example.test", "--select="],
            "leave out --select",
        ),
        (&["--jsonl", "--stdin"], "no people to look up"),
    ];
    for (args, expected) in cases {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        command
            .env("ENTRA_CONFIG_DIR", temporary.path())
            .env_remove("ENTRA_JSON")
            .env_remove("ENTRA_PLAIN")
            .env_remove("ENTRA_SELECT")
            .env_remove("ENTRA_RESULTS_ONLY")
            .args(["user", "get"])
            .args(*args)
            .write_stdin("\n  \n")
            .assert()
            .failure()
            .stderr(predicate::str::contains(*expected))
            .stderr(predicate::str::contains("no authenticated accounts").not());
    }
}

#[test]
fn audit_login_refuses_the_domain_and_policy_flags() {
    for flag in ["--domains", "--policies"] {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
        command
            .args(["auth", "login", "--audit", flag])
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }
}

#[test]
fn user_get_jsonl_with_json_is_a_json_error() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .args(["user", "get", "--jsonl", "a@example.test", "--json"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("leave out --json"))
        .stdout(predicate::str::contains("no authenticated accounts").not());
}

#[test]
fn user_get_jsonl_refuses_an_empty_entra_select_and_reports_invalid_keys_without_signing_in() {
    let temporary = tempfile::tempdir().unwrap();
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .env_remove("ENTRA_JSON")
        .env_remove("ENTRA_PLAIN")
        .env_remove("ENTRA_RESULTS_ONLY")
        .env("ENTRA_SELECT", "")
        .args(["user", "get", "--jsonl", "a@example.test"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("leave out --select"));

    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("entra"));
    command
        .env("ENTRA_CONFIG_DIR", temporary.path())
        .env_remove("ENTRA_JSON")
        .env_remove("ENTRA_SELECT")
        .env_remove("ENTRA_PLAIN")
        .env_remove("ENTRA_RESULTS_ONLY")
        .args(["user", "get", "--jsonl", " "])
        .assert()
        .failure()
        .stdout(predicate::str::contains("\"InvalidKey\""))
        .stderr(predicate::str::contains("no authenticated accounts").not());
}

const SOME_GROUP: &str = "00000000-0000-4000-8000-000000000001";

/// The commands that change a group, with valid arguments.
fn group_writes() -> [Vec<&'static str>; 6] {
    [
        vec!["group", "add-member", SOME_GROUP, "alex@example.test"],
        vec!["group", "add-owner", SOME_GROUP, "alex@example.test"],
        vec!["group", "restore", SOME_GROUP],
        vec!["group", "remove-member", SOME_GROUP, "alex@example.test"],
        vec!["group", "remove-owner", SOME_GROUP, "alex@example.test"],
        vec!["group", "delete", SOME_GROUP],
    ]
}

#[test]
fn no_write_refuses_every_group_change_before_any_account_lookup() {
    let temporary = tempfile::tempdir().unwrap();
    for arguments in group_writes() {
        // Neither --yes nor --dry-run gets a write past --no-write.
        for extra in [vec![], vec!["--yes"], vec!["--dry-run"]] {
            let output = entra(temporary.path())
                .args(["--no-write", "--json"])
                .args(&arguments)
                .args(&extra)
                .assert()
                .failure()
                .get_output()
                .clone();
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["error"]["code"], "WriteRefused", "{arguments:?}");
            let message = value["error"]["message"].as_str().unwrap();
            assert!(message.contains(arguments[1]), "{message}");
            assert!(output.stderr.is_empty());
        }
    }
    // The group commands that only read are not refused by it.
    entra(temporary.path())
        .args(["--no-write", "group", "list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--no-write").not());
    entra(temporary.path())
        .args(["--no-write", "group", "deleted"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--no-write").not());
}

#[test]
fn group_change_arguments_are_checked_before_no_write_and_sign_in() {
    let temporary = tempfile::tempdir().unwrap();
    entra(temporary.path())
        .args([
            "--no-write",
            "group",
            "remove-member",
            SOME_GROUP,
            "Alex Example",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("never by name"));
    entra(temporary.path())
        .args([
            "--no-write",
            "group",
            "add-owner",
            SOME_GROUP,
            "Alex Example",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("never by name"));
    entra(temporary.path())
        .args(["--no-write", "group", "restore", "old@example.test"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("entra group deleted"));
    entra(temporary.path())
        .args(["--no-write", "group", "delete", "Old Project"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("entra group search"));
}

const SOME_USER: &str = "alex@example.test";

/// Every command that changes the directory, with valid arguments.
fn directory_changes() -> Vec<Vec<&'static str>> {
    let mut changes: Vec<Vec<&'static str>> = group_writes().into();
    changes.extend([
        vec!["group", "create", "--name", "Project Falcon"],
        vec!["group", "update", SOME_GROUP, "--description", "Closed"],
        vec!["user", "disable", SOME_USER],
        vec!["user", "enable", SOME_USER],
        vec!["user", "revoke-sessions", SOME_USER],
        vec!["user", "reset-password", SOME_USER],
        vec!["user", "set-manager", SOME_USER, "sam@example.test"],
        vec!["user", "remove-manager", SOME_USER],
        vec!["user", "update", SOME_USER, "--job-title", "Engineer"],
        vec!["user", "add-licence", SOME_USER, SOME_GROUP],
        vec!["user", "remove-licence", SOME_USER, SOME_GROUP],
        vec![
            "user",
            "create",
            "--upn",
            "new.person@example.test",
            "--display-name",
            "New Person",
        ],
        vec!["user", "delete", SOME_USER],
        vec!["user", "restore", SOME_GROUP],
        vec!["user", "invite", "guest@example.com"],
        vec!["role", "assign", "Helpdesk Administrator", SOME_USER],
        vec!["role", "remove", "Helpdesk Administrator", SOME_USER],
        vec!["mfa", "remove-method", SOME_USER, "AbC-_dEf="],
        vec!["app", "create", "--name", "Payroll export"],
        vec!["app", "update", SOME_GROUP, "--name", "Payroll export"],
        vec!["app", "add-secret", SOME_GROUP],
        vec!["app", "remove-secret", SOME_GROUP, SOME_GROUP],
        vec!["app", "remove-certificate", SOME_GROUP, SOME_GROUP],
        vec!["app", "add-owner", SOME_GROUP, SOME_USER],
        vec!["app", "remove-owner", SOME_GROUP, SOME_USER],
        vec!["app", "delete", SOME_GROUP],
        vec!["app", "restore", SOME_GROUP],
        vec!["app", "create-principal", SOME_GROUP],
        vec!["app", "enable", SOME_GROUP],
        vec!["app", "disable", SOME_GROUP],
        vec!["app", "require-assignment", SOME_GROUP, "--on"],
        vec!["app", "add-permission", SOME_GROUP, "--scope", "User.Read"],
        vec![
            "app",
            "remove-permission",
            SOME_GROUP,
            "--role",
            "User.Read.All",
        ],
        vec!["app", "grant", SOME_GROUP, "--scope", "User.Read"],
        vec!["app", "revoke", SOME_GROUP, "--all"],
        vec!["app", "grant-role", SOME_GROUP, "User.Read.All"],
        vec!["app", "revoke-role", SOME_GROUP, "User.Read.All"],
        vec!["app", "assign", SOME_GROUP, SOME_USER],
        vec!["app", "unassign", SOME_GROUP, SOME_USER],
    ]);
    changes
}

/// The subcommands of `group` whose one-line help says the command changes
/// the directory.
fn commands_marked_as_changes(temporary: &std::path::Path, group: &str) -> Vec<String> {
    let output = entra(temporary)
        .args([group, "--help"])
        .assert()
        .success()
        .get_output()
        .clone();
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.contains("(changes the directory)"))
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn no_write_refuses_every_command_whose_help_says_it_changes_the_directory() {
    let temporary = tempfile::tempdir().unwrap();
    let changes = directory_changes();
    // The list above is every command the help marks, so a new change
    // cannot be added without being refused here.
    let mut marked = Vec::new();
    for group in [
        "user", "group", "role", "mfa", "app", "device", "log", "licences", "reports", "domains",
        "policy", "auth",
    ] {
        for command in commands_marked_as_changes(temporary.path(), group) {
            marked.push(format!("{group} {command}"));
        }
    }
    // `app add-certificate` reads its file while checking arguments, so
    // it joins the list once a certificate exists to name.
    let certificate = temporary.path().join("certificate.pem");
    std::fs::write(
        &certificate,
        "-----BEGIN CERTIFICATE-----\nMAoCAQECAQICAQM=\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let certificate = certificate.to_str().unwrap().to_owned();
    let mut changes = changes;
    changes.push(vec![
        "app",
        "add-certificate",
        SOME_GROUP,
        "--file",
        &certificate,
    ]);
    let mut listed: Vec<String> = changes
        .iter()
        .map(|arguments| format!("{} {}", arguments[0], arguments[1]))
        .collect();
    marked.sort();
    listed.sort();
    assert_eq!(marked, listed);
    assert_eq!(listed.len(), 46);

    for arguments in &changes {
        for extra in [vec![], vec!["--yes"], vec!["--dry-run"]] {
            let output = entra(temporary.path())
                .args(["--no-write", "--json"])
                .args(arguments)
                .args(&extra)
                .assert()
                .failure()
                .get_output()
                .clone();
            let value: serde_json::Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("{arguments:?} printed no JSON error"));
            assert_eq!(value["error"]["code"], "WriteRefused", "{arguments:?}");
            let message = value["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(&format!("{} {}", arguments[0], arguments[1])),
                "{message}"
            );
            assert!(output.stderr.is_empty());
        }
        // Under --no-input the command needs --yes or --dry-run, before
        // any sign-in; with --yes it stops at the missing sign-in instead.
        entra(temporary.path())
            .arg("--no-input")
            .args(arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("pass --yes to confirm"));
        entra(temporary.path())
            .arg("--no-input")
            .args(arguments)
            .arg("--yes")
            .assert()
            .failure()
            .stderr(predicate::str::contains("--no-input").not());
    }
}

#[test]
fn the_new_read_commands_are_not_refused_by_no_write_and_check_arguments_first() {
    let temporary = tempfile::tempdir().unwrap();
    for arguments in [
        vec!["role", "list"],
        vec!["role", "assignments"],
        vec!["app", "list"],
        vec!["app", "credentials", "--within", "30"],
        vec!["app", "grants"],
        vec!["app", "assignments", SOME_GROUP],
        vec!["app", "get", SOME_GROUP],
        vec!["app", "deleted"],
        vec!["device", "list", "--stale-days", "90"],
        vec!["log", "audit", "--days", "7"],
        vec!["mfa", "methods", SOME_USER],
        vec!["user", "guests"],
        vec!["user", "deleted"],
    ] {
        entra(temporary.path())
            .arg("--no-write")
            .args(&arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("--no-write").not())
            .stderr(predicate::str::contains("auth login"));
    }
    // A bad argument is reported before the missing sign-in, and before
    // --no-write for a change.
    for (arguments, expected) in [
        (
            vec!["app", "assignments", "Payroll"],
            "application (client) id",
        ),
        (vec!["app", "get", "Payroll"], "never by name"),
        (
            vec!["--no-write", "app", "delete", "Payroll"],
            "never by name",
        ),
        (
            vec![
                "--no-write",
                "app",
                "add-certificate",
                SOME_GROUP,
                "--file",
                "/nonexistent/certificate.pem",
            ],
            "could not read the certificate file",
        ),
        (vec!["device", "list", "--stale-days", "0"], "--stale-days"),
        (vec!["log", "audit", "--days", "0"], "--days takes 1 to 30"),
        (vec!["log", "audit", "--target", "a group"], "object id"),
        (vec!["mfa", "methods", "Alex Example"], "never by name"),
        (
            vec![
                "--no-write",
                "role",
                "assign",
                "Helpdesk Administrator",
                "Alex Example",
            ],
            "never a name",
        ),
        (
            vec!["--no-write", "mfa", "remove-method", SOME_USER, "a/b"],
            "method id",
        ),
        (
            vec!["--no-write", "group", "create", "--name", " "],
            "--name is empty",
        ),
        (
            vec!["--no-write", "group", "update", SOME_GROUP],
            "nothing to change",
        ),
    ] {
        entra(temporary.path())
            .args(&arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains(expected))
            .stderr(predicate::str::contains("auth login").not());
    }
}

#[test]
fn a_group_change_under_no_input_needs_yes_or_dry_run_before_sign_in() {
    let temporary = tempfile::tempdir().unwrap();
    for arguments in group_writes() {
        entra(temporary.path())
            .arg("--no-input")
            .args(&arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("pass --yes to confirm"));
        // With --yes the refusal is gone, and the command stops at the
        // missing sign-in instead.
        entra(temporary.path())
            .args(["--no-input"])
            .args(&arguments)
            .arg("--yes")
            .assert()
            .failure()
            .stderr(predicate::str::contains("--no-input").not());
    }
}

#[test]
fn a_change_never_runs_under_an_account_nobody_chose() {
    // The default names an account that is no longer stored. A read would
    // go on to the next account; a change must not.
    let stale = config_with_account(
        "amy@example.test",
        serde_json::json!({"default_account": "gone@example.test"}),
    );
    for arguments in [
        vec!["user", "disable", SOME_USER, "--yes"],
        vec!["group", "delete", SOME_GROUP, "--dry-run"],
        vec!["role", "assign", "Global Reader", SOME_USER, "--yes"],
        vec!["mfa", "remove-method", SOME_USER, "method-1", "--yes"],
        vec!["group", "create", "--name", "Project Falcon", "--yes"],
    ] {
        entra(stale.path())
            .args(&arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains("will not choose another"))
            .stderr(predicate::str::contains("--account"));
    }

    // --account must be the stored name for a change: an alias would be
    // resolved by asking each stored sign-in who it is.
    let stored = config_with_account(
        "amy@example.test",
        serde_json::json!({"default_account": "amy@example.test"}),
    );
    entra(stored.path())
        .args(["--account", "amy.alias@example.test"])
        .args(["user", "disable", SOME_USER, "--yes"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "exactly as 'entra auth list' shows it",
        ));
    // An empty --account names nobody, for a read as well.
    entra(stored.path())
        .args(["--account", "", "user", "get", SOME_USER])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--account is empty"));
}

#[test]
fn a_write_permission_is_requested_only_through_its_own_flag() {
    let temporary = tempfile::tempdir().unwrap();
    for arguments in [
        vec!["auth", "login", "--scope", "Group.ReadWrite.All"],
        vec![
            "auth",
            "refresh",
            "--scope",
            "RoleManagement.ReadWrite.Directory",
        ],
        vec![
            "auth",
            "login",
            "--groups-write",
            "--scope",
            "User.ReadWrite.All",
        ],
    ] {
        entra(temporary.path())
            .args(&arguments)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "--scope does not take a permission that changes the directory",
            ));
    }
    // The audit sign-in takes none of the everyday flags.
    entra(temporary.path())
        .args(["auth", "login", "--audit", "--roles-write"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "takes no everyday permission flag",
        ));
}

#[test]
fn agent_skill_matches_root_skill_md() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let primary = std::fs::read_to_string(root.join("SKILL.md"))
        .unwrap()
        .replace("\r\n", "\n");
    let published = std::fs::read_to_string(root.join(".agents/skills/entra-cli/SKILL.md"))
        .unwrap()
        .replace("\r\n", "\n");
    assert_eq!(
        primary, published,
        ".agents/skills/entra-cli/SKILL.md must stay identical to SKILL.md"
    );
}
