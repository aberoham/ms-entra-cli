//! Batch `user get`: several people in one command, written as JSON Lines,
//! one line per input holding either the person's record or the error.
//!
//! An input that names nobody, several people with no clear choice, or a
//! person only by a prefix of their name gets an error line and the batch goes on. Any other failure,
//! such as a refusal, a network error or a Graph server error, stops the
//! batch, because every later input would fail the same way; the lines
//! already written stay complete.

use std::io::{BufRead, Read, Write};

use serde_json::{json, Value};

use crate::error::{EntraError, Result};
use crate::graph::{is_name_key, odata_literal, person_label, GraphClient, NameMatch};
use crate::model::User;
use crate::output::{mark_untrusted, sanitize, untrusted_id, untrusted_notice};

/// The most inputs one batch accepts, so a runaway pipe cannot send an
/// unbounded number of Graph requests.
pub const MAX_INPUTS: usize = 10_000;

/// The longest standard input line read, in bytes. Longer lines are refused
/// before sign-in rather than truncated.
const MAX_LINE_BYTES: usize = 4096;

/// Collects the inputs: the keys given as arguments, then one key per line
/// of `stdin` when it is given. Lines are trimmed and blank lines skipped.
/// Runs before sign-in, so a batch that is too large fails without a
/// request.
pub fn collect_inputs(keys: &[String], stdin: Option<impl BufRead>) -> Result<Vec<String>> {
    let mut inputs: Vec<String> = keys.to_vec();
    if inputs.len() > MAX_INPUTS {
        return Err(too_many());
    }
    if let Some(mut reader) = stdin {
        let mut number = 0;
        while let Some(line) = read_bounded_line(&mut reader, number + 1)? {
            number += 1;
            if !line.is_empty() {
                inputs.push(line);
            }
            if inputs.len() > MAX_INPUTS {
                return Err(too_many());
            }
        }
    }
    if inputs.is_empty() {
        return Err(EntraError::message(
            "no people to look up; pass addresses, object ids or names as arguments or one per line on standard input",
        ));
    }
    Ok(inputs)
}

fn too_many() -> EntraError {
    EntraError::message(format!(
        "a batch takes at most {MAX_INPUTS} inputs; split the list"
    ))
}

/// Reads one line, trimmed, without ever holding more than the line limit
/// plus a line ending, so an endless line cannot exhaust memory. `None` at
/// the end of input.
fn read_bounded_line(reader: &mut impl BufRead, number: usize) -> Result<Option<String>> {
    let limit = MAX_LINE_BYTES + 2;
    let mut bytes = Vec::new();
    let read = reader
        .by_ref()
        .take(limit as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|error| {
            EntraError::message(format!(
                "reading line {number} of standard input failed: {error}"
            ))
        })?;
    if read == 0 {
        return Ok(None);
    }
    let ended = bytes.last() == Some(&b'\n');
    if ended {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.len() > MAX_LINE_BYTES || (!ended && read == limit) {
        return Err(EntraError::message(format!(
            "line {number} of standard input is longer than {MAX_LINE_BYTES} bytes; pass one address, object id or name per line"
        )));
    }
    let line = String::from_utf8(bytes).map_err(|_| {
        EntraError::message(format!("line {number} of standard input is not UTF-8"))
    })?;
    // Windows editors often start a UTF-8 file with a byte order mark.
    let line = if number == 1 {
        line.strip_prefix('\u{FEFF}').unwrap_or(&line)
    } else {
        &line
    };
    Ok(Some(line.trim().to_owned()))
}

/// Whether a failed lookup belongs to its input alone, so the batch writes
/// an error line and goes on.
/// Only entra's own lookup outcomes and a Graph 400, which Graph returns
/// for a key it cannot route, such as a sign-in name starting with `$`,
/// qualify. A refusal, a failed search or a server error does not.
fn is_input_error(error: &EntraError) -> bool {
    match error {
        EntraError::UserNotFound { .. }
        | EntraError::AmbiguousUser { .. }
        | EntraError::InexactName { .. }
        | EntraError::InvalidKey { .. } => true,
        EntraError::Graph { status: 400, .. } => true,
        EntraError::Context { source, .. } => is_input_error(source),
        _ => false,
    }
}

/// The outcome of one lookup.
struct Found {
    user: User,
    lookup: Option<Value>,
}

/// Looks up one input the way `user get --json` does: an address or object
/// id directly, with the address fallback, and a name only when it matches
/// one person's display name or surname exactly.
async fn look_up(
    graph: Option<&GraphClient>,
    key: &str,
    marker: Option<&str>,
    notices: &mut impl Write,
) -> Result<Found> {
    if let Some(error) = local_error(key) {
        return Err(error);
    }
    let Some(graph) = graph else {
        return Err(EntraError::message(
            "internal error: a valid input reached a batch run without a sign-in",
        ));
    };
    if !is_name_key(key) {
        let user = graph.get_user(key).await?;
        return Ok(Found { user, lookup: None });
    }
    let named = graph.resolve_by_name(key).await?;
    if named.matched == NameMatch::Prefix {
        return Err(EntraError::InexactName {
            key: key.to_owned(),
            candidate: format!(
                "{}{}",
                person_label(&named.user),
                crate::graph::set_aside_clause(&named.set_aside)
            ),
        });
    }
    let mut person = person_label(&named.user);
    let mut set_aside = crate::graph::set_aside_clause(&named.set_aside);
    if let Some(id) = marker {
        person = mark_untrusted(&person, id);
        set_aside = mark_untrusted(&set_aside, id);
    }
    writeln!(
        notices,
        "notice: {:?} matched {person} by exact name{set_aside}",
        sanitize(key)
    )?;
    let mut lookup = json!({
        "key": key,
        "matchedBy": "exactName",
        "id": named.user.id,
    });
    if !named.set_aside.is_empty() {
        lookup["setAside"] = json!(named.set_aside.len());
    }
    Ok(Found {
        user: named.user,
        lookup: Some(lookup),
    })
}

/// The error for an input that can be refused without asking Graph: empty,
/// too long for a query, or holding a control character.
pub fn local_error(key: &str) -> Option<EntraError> {
    if key.trim().is_empty() {
        return Some(invalid_key("the input is empty"));
    }
    odata_literal(key)
        .err()
        .map(|error| invalid_key(&error.to_string()))
}

/// Whether any input needs Graph. When none does, the batch reports every
/// input as invalid without signing in.
pub fn needs_sign_in(inputs: &[String]) -> bool {
    inputs.iter().any(|key| local_error(key).is_none())
}

fn invalid_key(reason: &str) -> EntraError {
    EntraError::InvalidKey {
        reason: reason.to_owned(),
    }
}

/// An error line. With a marker, the message is wrapped whole, because it
/// can quote directory text such as the names of the people a key matched.
fn error_line(input: &str, error: &EntraError, marker: Option<&str>) -> Value {
    let (code, status) = error.metadata();
    let message = match marker {
        Some(id) => mark_untrusted(&error.to_string(), id),
        None => error.to_string(),
    };
    json!({
        "input": input,
        "error": {"code": code, "status": status, "message": message},
    })
}

/// Writes one line per input and flushes after each. Returns an error when
/// any input failed, after the last line, so the exit code is 1; a failure
/// that stops the batch is returned at once, saying how many inputs were
/// written.
pub async fn run_batch(
    graph: Option<&GraphClient>,
    inputs: &[String],
    wrap_untrusted: bool,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<()> {
    let marker = if wrap_untrusted {
        let id = untrusted_id()?;
        writeln!(stderr, "notice: {}", untrusted_notice(&id))?;
        Some(id)
    } else {
        None
    };
    let mut progress = graph.map(|graph| graph.item_progress(inputs.len(), "people"));
    let quiet = graph.map(GraphClient::without_progress);
    let mut failed = 0;
    for (index, input) in inputs.iter().enumerate() {
        // Held back so that a notice never lands on the progress line.
        let mut notices = Vec::new();
        let found = look_up(quiet.as_ref(), input, marker.as_deref(), &mut notices).await;
        if !notices.is_empty() {
            if let Some(progress) = &progress {
                progress.hide();
            }
            stderr.write_all(&notices)?;
        }
        let line = match found {
            Ok(found) => {
                let user = match &marker {
                    Some(id) => found.user.wrap_untrusted(id),
                    None => found.user,
                };
                let mut line = json!({"input": input, "result": user});
                if let Some(lookup) = found.lookup {
                    line["lookup"] = lookup;
                }
                line
            }
            Err(error) if is_input_error(&error) => {
                failed += 1;
                error_line(input, &error, marker.as_deref())
            }
            Err(error) => {
                return Err(error.context(format!(
                    "the batch stopped at input {} of {}; {index} lines were written. Run the remaining inputs again",
                    index + 1,
                    inputs.len()
                )));
            }
        };
        serde_json::to_writer(&mut *stdout, &line)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
        if let Some(progress) = &mut progress {
            progress.advance();
        }
    }
    if failed > 0 {
        return Err(EntraError::message(format!(
            "{failed} of {} inputs failed; their lines hold the errors",
            inputs.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::Duration;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    fn graph(server: &MockServer) -> GraphClient {
        GraphClient::new("test-token", Duration::from_secs(5), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap())
    }

    #[test]
    fn inputs_join_arguments_and_trimmed_stdin_lines() {
        let stdin = Cursor::new(" b@example.test \n\n\tc@example.test\n");
        let inputs = collect_inputs(&["a@example.test".into()], Some(stdin)).unwrap();
        assert_eq!(
            inputs,
            ["a@example.test", "b@example.test", "c@example.test"]
        );
        let bom = Cursor::new("\u{FEFF}a@example.test\r\nb@example.test\n");
        assert_eq!(
            collect_inputs(&[], Some(bom)).unwrap(),
            ["a@example.test", "b@example.test"]
        );
    }

    #[test]
    fn empty_oversized_and_long_line_batches_are_refused() {
        let none: Option<Cursor<&str>> = None;
        assert!(collect_inputs(&[], none).is_err());
        assert!(collect_inputs(&[], Some(Cursor::new("\n  \n"))).is_err());
        let positional = vec!["x@example.test".to_owned(); MAX_INPUTS + 1];
        let none: Option<Cursor<&str>> = None;
        assert!(collect_inputs(&positional, none).is_err());
        let endless = std::io::repeat(b'a');
        let error = collect_inputs(&[], Some(std::io::BufReader::new(endless))).unwrap_err();
        assert!(error.to_string().contains("longer than"), "{error}");
        let crlf = format!("{}\r\n", "a".repeat(MAX_LINE_BYTES));
        assert_eq!(
            collect_inputs(&[], Some(Cursor::new(crlf))).unwrap().len(),
            1
        );
        let many = "x@example.test\n".repeat(MAX_INPUTS + 1);
        let error = collect_inputs(&[], Some(Cursor::new(many))).unwrap_err();
        assert!(error.to_string().contains("at most"), "{error}");
        let long = format!("{}\n", "a".repeat(MAX_LINE_BYTES + 1));
        let error = collect_inputs(&[], Some(Cursor::new(long))).unwrap_err();
        assert!(error.to_string().contains("line 1"), "{error}");
    }

    #[tokio::test]
    async fn each_input_gets_a_record_or_an_error_line() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ID, "displayName": "Alice", "mail": "a@example.test",
                "userPrincipalName": "a@example.test"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/missing@example.test"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "gone"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
            .mount(&server)
            .await;
        let inputs = vec![
            ID.to_owned(),
            "missing@example.test".to_owned(),
            "bad'\u{7}".to_owned(),
        ];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(
            Some(&graph(&server)),
            &inputs,
            true,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("2 of 3"), "{error}");
        let lines: Vec<Value> = String::from_utf8(stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["input"], ID);
        assert_eq!(lines[0]["result"]["mail"], "a@example.test");
        assert!(lines[0]["result"]["displayName"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert_eq!(lines[1]["error"]["code"], "ResourceNotFound");
        assert_eq!(lines[1]["error"]["status"], 404);
        assert_eq!(lines[2]["error"]["code"], "InvalidKey");
        assert!(lines[1]["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("[UNTRUSTED:"));
        assert!(String::from_utf8(stderr).unwrap().contains("UNTRUSTED"));
    }

    #[tokio::test]
    async fn a_refusal_stops_the_batch_after_complete_lines() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ID, "displayName": "Alice"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/b@example.test"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "Authorization_RequestDenied", "message": "no"}
            })))
            .mount(&server)
            .await;
        let inputs = vec![ID.to_owned(), "b@example.test".to_owned(), ID.to_owned()];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(
            Some(&graph(&server)),
            &inputs,
            false,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert!(error.is_authorization_failure());
        assert!(error.to_string().contains("input 2 of 3"), "{error}");
        let stdout = String::from_utf8(stdout).unwrap();
        assert_eq!(stdout.lines().count(), 1);
        assert!(stdout.ends_with('\n'));
    }

    #[tokio::test]
    async fn a_key_graph_rejects_does_not_stop_the_batch_but_a_failed_search_does() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/$odd@example.test"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {"code": "Request_BadRequest", "message": "bad key"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1.0/users/{ID}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": ID, "displayName": "Alice"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users/gone@example.test"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "Request_ResourceNotFound", "message": "gone"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": "ResourceNotFound", "message": "search route missing"}
            })))
            .mount(&server)
            .await;
        let inputs = vec![
            "$odd@example.test".to_owned(),
            ID.to_owned(),
            "gone@example.test".to_owned(),
        ];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(
            Some(&graph(&server)),
            &inputs,
            false,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("input 3 of 3"), "{error}");
        let lines: Vec<Value> = String::from_utf8(stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], "Request_BadRequest");
        assert_eq!(lines[0]["error"]["status"], 400);
        assert_eq!(lines[1]["result"]["id"], ID);
    }

    #[tokio::test]
    async fn an_all_invalid_batch_needs_no_sign_in() {
        let inputs = vec![" ".to_owned(), "bad\u{7}".to_owned()];
        assert!(!needs_sign_in(&inputs));
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(None, &inputs, false, &mut stdout, &mut stderr)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("2 of 2"), "{error}");
        let stdout = String::from_utf8(stdout).unwrap();
        assert_eq!(stdout.matches("InvalidKey").count(), 2);
        assert!(needs_sign_in(&["a@example.test".to_owned()]));
    }

    #[tokio::test]
    async fn names_match_exactly_or_get_an_error_line() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(wiremock::matchers::query_param_contains(
                "$filter",
                "'Alice Example'",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": ID, "displayName": "Alice Example", "userPrincipalName": "a@example.test"}
            ]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(wiremock::matchers::query_param_contains("$filter", "'Ali'"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": ID, "displayName": "Alice Example", "userPrincipalName": "a@example.test"}
            ]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .and(wiremock::matchers::query_param_contains("$filter", "'Sam'"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": ID, "displayName": "Sam One", "userPrincipalName": "s1@example.test"},
                {"id": "00000000-0000-4000-8000-000000000002", "displayName": "Sam Two",
                 "userPrincipalName": "s2@example.test"}
            ]})))
            .mount(&server)
            .await;
        let inputs = vec![
            "Alice Example".to_owned(),
            "Ali".to_owned(),
            "Sam".to_owned(),
        ];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(
            Some(&graph(&server)),
            &inputs,
            true,
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("2 of 3"), "{error}");
        let lines: Vec<Value> = String::from_utf8(stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["lookup"]["matchedBy"], "exactName");
        assert_eq!(lines[0]["result"]["id"], ID);
        assert_eq!(lines[1]["error"]["code"], "InexactNameMatch");
        assert_eq!(lines[2]["error"]["code"], "AmbiguousUser");
        let message = lines[2]["error"]["message"].as_str().unwrap();
        assert!(
            message.starts_with("[UNTRUSTED:") && message.ends_with(']'),
            "{message}"
        );
        let stderr = String::from_utf8(stderr).unwrap();
        let notice = stderr
            .lines()
            .find(|line| line.contains("by exact name"))
            .unwrap();
        assert!(notice.contains(" matched [UNTRUSTED:"), "{notice}");
    }

    #[tokio::test]
    async fn a_chosen_name_counts_and_names_the_matches_set_aside() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": ID, "displayName": "Alex Smith", "userPrincipalName": "a@example.test"},
                {"id": "00000000-0000-4000-8000-000000000003",
                 "displayName": "Alex Smith\u{202e} Admin\u{7}",
                 "userPrincipalName": "a.admin@example.test"},
                {"id": "00000000-0000-4000-8000-000000000004",
                 "displayName": "Alex Smith Admin", "userPrincipalName": "b.admin@example.test"}
            ]})))
            .mount(&server)
            .await;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let error = run_batch(
            Some(&graph(&server)),
            &["Alex Smith".to_owned()],
            false,
            &mut stdout,
            &mut stderr,
        )
        .await;
        let stdout = String::from_utf8(stdout).unwrap();
        let line: Value = serde_json::from_str(stdout.trim()).unwrap();
        // The bidirectional override makes the first twin's name differ from
        // "alex smith admin", so it is not set aside, and the exact name decides.
        assert!(error.is_ok(), "{error:?}");
        assert_eq!(line["result"]["id"], ID);
        assert_eq!(line["lookup"]["setAside"], 2);
        let stderr = String::from_utf8(stderr).unwrap();
        // Marked, the people set aside are inside a marker too.
        let (mut lines, mut marked) = (Vec::new(), Vec::new());
        let inputs = ["Alex Smith".to_owned()];
        run_batch(
            Some(&graph(&server)),
            &inputs,
            true,
            &mut lines,
            &mut marked,
        )
        .await
        .unwrap();
        let marked = String::from_utf8(marked).unwrap();
        assert!(
            marked.contains("by exact name[UNTRUSTED:") && marked.contains("b.admin@example.test"),
            "{marked}"
        );
        assert!(stderr.contains("setting aside"), "{stderr}");
        assert!(stderr.contains("b.admin@example.test"), "{stderr}");
        assert!(
            !stderr.contains('\u{202e}') && !stderr.contains('\u{7}'),
            "{stderr:?}"
        );
    }

    #[tokio::test]
    async fn a_notice_takes_the_count_away_before_it_is_written() {
        use crate::graph::{Progress, ProgressSink};
        use std::sync::{Arc, Mutex};

        /// Writes into the log the progress sink also writes to.
        struct Shared(Arc<Mutex<Vec<String>>>);
        impl Write for Shared {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let text = String::from_utf8_lossy(bytes).into_owned();
                self.0.lock().unwrap().push(text);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1.0/users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [
                {"id": ID, "displayName": "Alex Smith", "userPrincipalName": "alex@example.test"}
            ]})))
            .mount(&server)
            .await;
        let log = Arc::new(Mutex::new(Vec::new()));
        let recorded = log.clone();
        let sink: ProgressSink = Arc::new(move |progress| {
            recorded.lock().unwrap().push(match progress {
                Some(Progress::Items { done, total, .. }) => format!("{done}/{total}"),
                Some(Progress::Records(_)) => "records".to_owned(),
                None => "erased".to_owned(),
            })
        });
        run_batch(
            Some(&graph(&server).with_progress(sink)),
            &["Alex Smith".to_owned(), "Alex Smith".to_owned()],
            false,
            &mut Vec::new(),
            &mut Shared(log.clone()),
        )
        .await
        .unwrap();
        let log = log.lock().unwrap();
        let shape: Vec<&str> = log
            .iter()
            .map(|entry| {
                if entry.starts_with("notice:") {
                    "notice"
                } else {
                    entry
                }
            })
            .collect();
        assert_eq!(
            shape,
            ["0/2", "erased", "notice", "1/2", "erased", "notice", "2/2", "erased"]
        );
    }
}
