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
                r"<UPN\|EMAIL\|ID\|NAME>\s+Sign-in name, email address or alias, object id, or name",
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
                "display name or surname starts with it",
            ))
            .stdout(predicate::str::contains(
                "--json and --plain accept only an exact display name or surname",
            ))
            .stdout(predicate::str::contains(
                "When several people match, the command fails instead of choosing",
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
