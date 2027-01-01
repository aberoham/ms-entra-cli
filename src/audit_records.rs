//! `entra audit records`: read a finished audit log query's records.
//!
//! Records are read one page at a time through `GraphClient::audit_records`.
//! `--jsonl` writes each page as it arrives, `--count-by` keeps only counts,
//! and the table, `--plain` and `--json` hold every record until the last
//! page is in, so they are bounded. Records stay Graph's unmapped JSON.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};

use clap::{Args, ValueEnum};
use serde_json::{Map, Value};

use crate::error::{EntraError, Result};
use crate::graph::{AuditRecordPages, GraphClient};
use crate::output::{
    columns, untrusted_id, untrusted_notice, write_pretty_json, write_rows, OutputFormat,
    OutputOptions,
};

/// The most records a table, `--plain` or `--json` holds. A terminal table
/// of more is not read by anyone, and `--jsonl` serves a larger export.
pub const MAX_BUFFERED_RECORDS: usize = 100_000;
/// The most response bytes `--json` holds. Parsed JSON takes a few times
/// its raw size in memory, so this keeps a large read near 1 GiB.
pub const MAX_BUFFERED_MIB: usize = 256;

#[derive(Debug, Clone, Args)]
pub struct RecordsArgs {
    #[arg(value_name = "QUERY_ID", help = "The id 'audit query create' printed")]
    pub id: String,
    #[arg(
        long,
        conflicts_with = "count_by",
        help = "Write one Graph record per line as each page arrives; no size limit"
    )]
    pub jsonl: bool,
    #[arg(
        long,
        value_enum,
        value_name = "FIELD",
        help = "Read every record and print only how many there are of each value"
    )]
    pub count_by: Option<CountBy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CountBy {
    Operation,
    User,
    RecordType,
}

impl CountBy {
    pub fn columns(self) -> &'static [&'static str] {
        match self {
            Self::Operation => columns::AUDIT_COUNT_OPERATION,
            Self::User => columns::AUDIT_COUNT_USER,
            Self::RecordType => columns::AUDIT_COUNT_RECORD_TYPE,
        }
    }

    fn json_field(self) -> &'static str {
        match self {
            Self::Operation => "operation",
            Self::User => "user",
            Self::RecordType => "recordType",
        }
    }

    fn key(self, record: &Value) -> String {
        match self {
            Self::Operation => text(record, "operation"),
            Self::User => user(record),
            Self::RecordType => text(record, "auditLogRecordType"),
        }
    }
}

/// The output flags `--jsonl` replaces. They are global flags, which Clap
/// cannot declare in conflict with a subcommand flag, so they are checked
/// here, before sign-in.
pub fn check_flags(args: &RecordsArgs, output: &OutputOptions) -> Result<()> {
    if !args.jsonl {
        return Ok(());
    }
    let conflict = match output.format {
        OutputFormat::Json => Some("--json"),
        OutputFormat::Plain => Some("--plain"),
        OutputFormat::Table if !output.select.is_empty() => Some("--select"),
        OutputFormat::Table if output.results_only => Some("--results-only"),
        OutputFormat::Table => None,
    };
    match conflict {
        Some(flag) => Err(EntraError::message(format!(
            "--jsonl writes one record per line and cannot be combined with {flag}"
        ))),
        None => Ok(()),
    }
}

/// Reads the query, refuses one that has not succeeded, then reads and
/// writes its records in the mode `args` asks for.
pub async fn records(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    args: &RecordsArgs,
    entra: &str,
) -> Result<()> {
    read_records(writer, output, graph, args, entra, Limits::DEFAULT).await
}

async fn read_records(
    writer: impl Write,
    output: &OutputOptions,
    graph: &GraphClient,
    args: &RecordsArgs,
    entra: &str,
    limits: Limits,
) -> Result<()> {
    let query = graph.get_audit_query(&args.id).await?;
    match query.status.as_str() {
        "succeeded" => {}
        "notStarted" | "running" => {
            return Err(EntraError::AuditQueryNotFinished {
                id: args.id.clone(),
                status: query.status,
                entra: entra.to_owned(),
            })
        }
        _ => {
            return Err(EntraError::AuditQueryEnded {
                id: args.id.clone(),
                status: query.status,
                entra: entra.to_owned(),
            })
        }
    }
    let read = Read {
        id: &args.id,
        entra,
        capped: query.is_record_count_limit_exceeded == Some(true),
        limits,
    };
    // Records arriving on a terminal are their own progress.
    let progress = !args.jsonl || !io::stdout().is_terminal();
    let mut pages = graph.audit_records(&args.id, progress)?;
    if args.jsonl {
        write_jsonl(writer, output, &mut pages, &read).await
    } else if let Some(by) = args.count_by {
        write_counts(writer, output, &mut pages, &read, by).await
    } else {
        write_buffered(writer, output, &mut pages, &read).await
    }
}

/// What every output mode needs to know about the query being read.
struct Read<'a> {
    id: &'a str,
    entra: &'a str,
    capped: bool,
    limits: Limits,
}

/// How much the buffered modes hold, which tests set lower.
#[derive(Debug, Clone, Copy)]
struct Limits {
    records: usize,
    bytes: usize,
}

impl Limits {
    const DEFAULT: Self = Self {
        records: MAX_BUFFERED_RECORDS,
        bytes: MAX_BUFFERED_MIB * 1024 * 1024,
    };
}

impl Read<'_> {
    fn cap_message(&self) -> String {
        format!(
            "audit query {} passed its record limit, so these are not all the records that match it; narrow the query and create it again",
            self.id
        )
    }

    /// Adds what was read so far, and how to carry on, to a failed page.
    fn page_error(&self, error: EntraError, read: usize, written: bool) -> EntraError {
        let done = if written {
            format!("{read} records were written, each on a complete line")
        } else {
            format!("{read} records were read and nothing was printed")
        };
        let again = if error.metadata().1 == 401 {
            "The audit access token expired during the read, and entra does not renew it without asking for Touch ID. "
        } else {
            ""
        };
        error.context(format!(
            "reading the records of audit query {}; {done}. {again}Run the same command again to read them all",
            self.id
        ))
    }

    fn too_large(&self) -> EntraError {
        EntraError::AuditRecordsTooLarge {
            id: self.id.to_owned(),
            max_records: self.limits.records,
            max_mib: self.limits.bytes / (1024 * 1024),
            entra: self.entra.to_owned(),
        }
    }
}

async fn write_jsonl(
    mut writer: impl Write,
    output: &OutputOptions,
    pages: &mut AuditRecordPages<'_>,
    read: &Read<'_>,
) -> Result<()> {
    let marker = if output.wrap_untrusted {
        let id = untrusted_id()?;
        eprintln!("notice: {}", untrusted_notice(&id));
        Some(id)
    } else {
        None
    };
    if read.capped {
        eprintln!("notice: {}", read.cap_message());
    }
    let mut written = 0;
    loop {
        let page = match pages.next_page().await {
            Ok(Some(page)) => page,
            Ok(None) => return Ok(()),
            Err(error) => return Err(read.page_error(error, written, true)),
        };
        // Each line is built whole before it is written, so stdout only
        // ever ends after a complete record.
        let mut lines = Vec::new();
        for record in &page.records {
            match &marker {
                Some(id) => serde_json::to_writer(&mut lines, &wrap_record(record, id))?,
                None => serde_json::to_writer(&mut lines, record)?,
            }
            lines.push(b'\n');
        }
        writer.write_all(&lines)?;
        writer.flush()?;
        written += page.records.len();
    }
}

async fn write_counts(
    writer: impl Write,
    output: &OutputOptions,
    pages: &mut AuditRecordPages<'_>,
    read: &Read<'_>,
    by: CountBy,
) -> Result<()> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0;
    loop {
        let page = match pages.next_page().await {
            Ok(Some(page)) => page,
            Ok(None) => break,
            Err(error) => return Err(read.page_error(error, total, false)),
        };
        total += page.records.len();
        for record in &page.records {
            *counts.entry(by.key(record)).or_default() += 1;
        }
    }
    let mut rows: Vec<(String, usize)> = counts.into_iter().collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    if output.format == OutputFormat::Json {
        let marker = wrap_marker(output, by == CountBy::User)?;
        let results: Vec<Value> = rows
            .iter()
            .map(|(key, count)| {
                let key = match &marker {
                    Some(id) if !key.is_empty() => wrap(key, id),
                    _ => key.clone(),
                };
                let mut row = Map::new();
                row.insert(by.json_field().into(), Value::String(key));
                row.insert("records".into(), Value::from(*count));
                Value::Object(row)
            })
            .collect();
        return write_json(writer, output, results, read, marker.as_deref());
    }
    let rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|(key, count)| vec![key, count.to_string()])
        .collect();
    write_table(writer, output, by.columns(), &rows, read)
}

async fn write_buffered(
    writer: impl Write,
    output: &OutputOptions,
    pages: &mut AuditRecordPages<'_>,
    read: &Read<'_>,
) -> Result<()> {
    let json = output.format == OutputFormat::Json;
    let mut records = Vec::new();
    let mut rows = Vec::new();
    let (mut count, mut bytes) = (0, 0);
    loop {
        let page = match pages.next_page().await {
            Ok(Some(page)) => page,
            Ok(None) => break,
            Err(error) => return Err(read.page_error(error, count, false)),
        };
        count += page.records.len();
        bytes += page.bytes;
        if count > read.limits.records || (json && bytes > read.limits.bytes) {
            return Err(read.too_large());
        }
        // A table needs five short fields per record, so only those are
        // kept; --json keeps the records.
        if json {
            records.extend(page.records);
        } else {
            rows.extend(page.records.iter().map(record_row));
        }
    }
    if json {
        let marker = wrap_marker(output, true)?;
        if let Some(id) = &marker {
            records = records
                .iter()
                .map(|record| wrap_record(record, id))
                .collect();
        }
        return write_json(writer, output, records, read, marker.as_deref());
    }
    write_table(writer, output, columns::AUDIT_RECORDS, &rows, read)
}

/// A fresh marker id when `--wrap-untrusted` asks for one and the output
/// holds text it wraps.
fn wrap_marker(output: &OutputOptions, wraps: bool) -> Result<Option<String>> {
    if output.wrap_untrusted && wraps {
        untrusted_id().map(Some)
    } else {
        Ok(None)
    }
}

/// Exactly one JSON document: the envelope, or with `--results-only` the
/// results alone, in which case a passed record limit goes to stderr.
fn write_json(
    mut writer: impl Write,
    output: &OutputOptions,
    results: Vec<Value>,
    read: &Read<'_>,
    marker: Option<&str>,
) -> Result<()> {
    if output.results_only {
        if read.capped {
            eprintln!("notice: {}", read.cap_message());
        }
        return write_pretty_json(&mut writer, &Value::Array(results));
    }
    let mut envelope = Map::new();
    if let Some(id) = marker {
        envelope.insert(
            "untrustedNotice".into(),
            Value::String(untrusted_notice(id)),
        );
    }
    envelope.insert("recordCountLimitExceeded".into(), Value::Bool(read.capped));
    envelope.insert("count".into(), Value::from(results.len()));
    envelope.insert("results".into(), Value::Array(results));
    write_pretty_json(&mut writer, &Value::Object(envelope))
}

/// A table opens with a `WARNING:` line when the query passed its record
/// limit; `--plain` keeps stdout to rows and says so on stderr.
fn write_table(
    mut writer: impl Write,
    output: &OutputOptions,
    headers: &[&str],
    rows: &[Vec<String>],
    read: &Read<'_>,
) -> Result<()> {
    if read.capped {
        if output.format == OutputFormat::Plain {
            eprintln!("notice: {}", read.cap_message());
        } else {
            writeln!(writer, "WARNING: {}", read.cap_message())?;
        }
    }
    write_rows(writer, output, headers, rows)
}

/// The table row of one record. `write_rows` sanitises each field.
fn record_row(record: &Value) -> Vec<String> {
    vec![
        text(record, "createdDateTime"),
        user(record),
        text(record, "operation"),
        text(record, "auditLogRecordType"),
        client_ip(record),
    ]
}

fn text(record: &Value, field: &str) -> String {
    record
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// The sign-in name, or Graph's user id when a record has none, as for
/// records written by a service.
fn user(record: &Value) -> String {
    let name = text(record, "userPrincipalName");
    if name.is_empty() {
        text(record, "userId")
    } else {
        name
    }
}

/// Graph leaves the top-level `clientIp` empty on some records, such as
/// eDiscovery ones, that carry the address in `auditData.ClientIP`.
fn client_ip(record: &Value) -> String {
    let address = text(record, "clientIp");
    if address.is_empty() {
        record
            .get("auditData")
            .map(|data| text(data, "ClientIP"))
            .unwrap_or_default()
    } else {
        address
    }
}

fn wrap(value: &str, id: &str) -> String {
    format!("[UNTRUSTED:{id}]{value}[/UNTRUSTED:{id}]")
}

/// Wraps the text other people typed or chose: every string under
/// `auditData`, such as search names, queries and file names, and the
/// `objectId` and `userPrincipalName` fields.
fn wrap_record(record: &Value, id: &str) -> Value {
    let mut record = record.clone();
    if let Value::Object(fields) = &mut record {
        if let Some(data) = fields.get_mut("auditData") {
            wrap_strings(data, id);
        }
        for field in ["objectId", "userPrincipalName"] {
            if let Some(Value::String(value)) = fields.get_mut(field) {
                if !value.is_empty() {
                    *value = wrap(value, id);
                }
            }
        }
    }
    record
}

fn wrap_strings(value: &mut Value, id: &str) {
    match value {
        Value::String(text) if !text.is_empty() => *text = wrap(text, id),
        Value::Array(items) => items.iter_mut().for_each(|item| wrap_strings(item, id)),
        Value::Object(fields) => fields
            .values_mut()
            .for_each(|field| wrap_strings(field, id)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const QUERY_ID: &str = "00000000-0000-4000-8000-0000000000c3";
    const QUERY_PATH: &str = "/v1.0/security/auditLog/queries/00000000-0000-4000-8000-0000000000c3";
    /// Text from a record that no error message may repeat.
    const SECRET_SEARCH: &str = "secret search about a colleague";

    fn client(server: &MockServer) -> GraphClient {
        GraphClient::new("test-token", Duration::from_secs(2), false)
            .unwrap()
            .with_base_url(Url::parse(&format!("{}/v1.0/", server.uri())).unwrap())
    }

    fn output(format: OutputFormat) -> OutputOptions {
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

    fn args(jsonl: bool, count_by: Option<CountBy>) -> RecordsArgs {
        RecordsArgs {
            id: QUERY_ID.into(),
            jsonl,
            count_by,
        }
    }

    fn record(user: &str, operation: &str, ip: &str) -> Value {
        json!({
            "id": "00000000-0000-4000-8000-0000000000d1",
            "createdDateTime": "2026-11-29T10:00:00Z",
            "userPrincipalName": user,
            "userId": "fallback@example.test",
            "operation": operation,
            "auditLogRecordType": "Discovery",
            "clientIp": ip,
            "objectId": "case-1",
            "auditData": {"ClientIP": "198.51.100.7", "QueryText": SECRET_SEARCH, "Size": 3}
        })
    }

    async fn mount_query(server: &MockServer, status: &str, capped: bool) {
        Mock::given(method("GET"))
            .and(path(QUERY_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": QUERY_ID,
                "displayName": "q",
                "status": status,
                "isRecordCountLimitExceeded": capped
            })))
            .mount(server)
            .await;
    }

    /// Two pages: the first links to the second on the same host.
    async fn mount_pages(server: &MockServer, second: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(format!("{QUERY_PATH}/records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [
                    record("jane.doe@example.test", "CaseViewed", ""),
                    record("", "CaseViewed", "192.0.2.1"),
                ],
                "@odata.nextLink": format!("{}/v1.0/records-page-2", server.uri())
            })))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/records-page-2"))
            .respond_with(second)
            .mount(server)
            .await;
    }

    fn last_page() -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "value": [record("john.roe@example.test", "PurviewSearchAdded\u{202E}", "")]
        }))
    }

    async fn run(
        server: &MockServer,
        output: &OutputOptions,
        args: &RecordsArgs,
        limits: Limits,
    ) -> (String, Result<()>) {
        let mut written = Vec::new();
        let graph = client(server);
        let result = read_records(&mut written, output, &graph, args, "entra", limits).await;
        (String::from_utf8(written).unwrap(), result)
    }

    #[tokio::test]
    async fn a_table_reads_every_page_and_takes_the_ip_address_from_audit_data() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(&server, last_page()).await;
        let (text, result) = run(
            &server,
            &output(OutputFormat::Table),
            &args(false, None),
            Limits::DEFAULT,
        )
        .await;
        result.unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(lines[0].starts_with("TIME"));
        assert!(lines[1].contains("jane.doe@example.test") && lines[1].contains("198.51.100.7"));
        assert!(lines[2].contains("fallback@example.test") && lines[2].contains("192.0.2.1"));
        // The bidirectional override is removed before it reaches the terminal.
        assert!(lines[3].contains("PurviewSearchAdded") && !lines[3].contains('\u{202E}'));
        assert!(!text.contains("WARNING"));
    }

    #[tokio::test]
    async fn a_query_that_has_not_succeeded_reads_no_records() {
        for (status, code) in [
            ("running", "AuditQueryNotFinished"),
            ("notStarted", "AuditQueryNotFinished"),
            ("failed", "AuditQueryFailed"),
            ("unknownFutureValue", "AuditQueryStatusUnknown"),
        ] {
            let server = MockServer::start().await;
            mount_query(&server, status, false).await;
            Mock::given(method("GET"))
                .and(path(format!("{QUERY_PATH}/records")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": []})))
                .expect(0)
                .mount(&server)
                .await;
            let (text, result) = run(
                &server,
                &output(OutputFormat::Json),
                &args(false, None),
                Limits::DEFAULT,
            )
            .await;
            let error = result.unwrap_err();
            assert_eq!(error.metadata().0, code);
            assert!(text.is_empty());
            if code == "AuditQueryNotFinished" {
                assert!(error
                    .to_string()
                    .contains(&format!("entra audit query get {QUERY_ID} --wait")));
            }
        }
    }

    #[tokio::test]
    async fn jsonl_keeps_complete_lines_when_a_later_page_fails() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(
            &server,
            ResponseTemplate::new(401).set_body_json(json!({
                "error": {"code": "InvalidAuthenticationToken", "message": SECRET_SEARCH}
            })),
        )
        .await;
        let (text, result) = run(
            &server,
            &output(OutputFormat::Table),
            &args(true, None),
            Limits::DEFAULT,
        )
        .await;
        assert!(text.ends_with('\n'));
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["auditData"]["QueryText"], SECRET_SEARCH);
        let error = result.unwrap_err();
        assert_eq!(error.metadata(), ("InvalidAuthenticationToken", 401));
        let message = error.to_string();
        assert!(message.contains("2 records were written"), "{message}");
        assert!(message.contains("does not renew it"), "{message}");
        assert!(message.contains("Run the same command again"), "{message}");
        assert!(!message.contains(SECRET_SEARCH));
    }

    #[tokio::test]
    async fn buffered_modes_print_nothing_when_a_later_page_fails() {
        for (format, count_by) in [
            (OutputFormat::Table, None),
            (OutputFormat::Plain, None),
            (OutputFormat::Json, None),
            (OutputFormat::Table, Some(CountBy::Operation)),
        ] {
            let server = MockServer::start().await;
            mount_query(&server, "succeeded", false).await;
            mount_pages(
                &server,
                ResponseTemplate::new(403).set_body_string(format!("<html>{SECRET_SEARCH}</html>")),
            )
            .await;
            let (text, result) = run(
                &server,
                &output(format),
                &args(false, count_by),
                Limits::DEFAULT,
            )
            .await;
            let error = result.unwrap_err();
            assert_eq!(error.metadata(), ("HTTP_403", 403));
            let message = error.to_string();
            assert!(!message.contains(SECRET_SEARCH), "{message}");
            assert!(text.is_empty(), "{format:?} printed {text:?}");
            assert!(message.contains("nothing was printed"), "{message}");
            assert!(message.contains("AuditLogsQuery.Read.All"), "{message}");
        }
    }

    #[tokio::test]
    async fn buffered_modes_stop_past_either_bound_and_name_jsonl() {
        let tight = [
            Limits {
                records: 2,
                bytes: usize::MAX,
            },
            Limits {
                records: usize::MAX,
                bytes: 10,
            },
        ];
        for limits in tight {
            let server = MockServer::start().await;
            mount_query(&server, "succeeded", false).await;
            mount_pages(&server, last_page()).await;
            let (text, result) = run(
                &server,
                &output(OutputFormat::Json),
                &args(false, None),
                limits,
            )
            .await;
            let error = result.unwrap_err();
            assert_eq!(error.metadata().0, "AuditRecordsTooLarge");
            assert!(error.to_string().contains("--jsonl"));
            assert!(text.is_empty());
        }
    }

    #[tokio::test]
    async fn the_byte_bound_applies_only_to_json() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(&server, last_page()).await;
        let limits = Limits {
            records: usize::MAX,
            bytes: 10,
        };
        let (text, result) = run(
            &server,
            &output(OutputFormat::Plain),
            &args(false, None),
            limits,
        )
        .await;
        result.unwrap();
        assert_eq!(text.lines().count(), 3);
    }

    #[tokio::test]
    async fn counts_are_sorted_by_size_then_value() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(&server, last_page()).await;
        let (text, result) = run(
            &server,
            &output(OutputFormat::Json),
            &args(false, Some(CountBy::Operation)),
            Limits::DEFAULT,
        )
        .await;
        result.unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["count"], 2);
        assert_eq!(
            value["results"][0],
            json!({"operation": "CaseViewed", "records": 2})
        );
        assert_eq!(value["results"][1]["records"], 1);
        assert_eq!(value["recordCountLimitExceeded"], false);
    }

    #[tokio::test]
    async fn a_passed_record_limit_is_reported_in_every_mode() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", true).await;
        Mock::given(method("GET"))
            .and(path(format!("{QUERY_PATH}/records")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [record("jane.doe@example.test", "CaseViewed", "")]
            })))
            .mount(&server)
            .await;
        let (table, result) = run(
            &server,
            &output(OutputFormat::Table),
            &args(false, Some(CountBy::User)),
            Limits::DEFAULT,
        )
        .await;
        result.unwrap();
        assert!(table.starts_with("WARNING: audit query"), "{table}");
        let (json, result) = run(
            &server,
            &output(OutputFormat::Json),
            &args(false, None),
            Limits::DEFAULT,
        )
        .await;
        result.unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["recordCountLimitExceeded"], true);
        // --plain and --jsonl say so on stderr, so stdout stays data.
        for (format, jsonl) in [(OutputFormat::Plain, false), (OutputFormat::Table, true)] {
            let (text, result) = run(
                &server,
                &output(format),
                &args(jsonl, None),
                Limits::DEFAULT,
            )
            .await;
            result.unwrap();
            assert!(!text.contains("WARNING") && !text.contains("record limit"));
        }
    }

    #[tokio::test]
    async fn wrapping_marks_audit_data_and_the_typed_fields_only() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(&server, last_page()).await;
        let mut options = output(OutputFormat::Json);
        options.wrap_untrusted = true;
        let (text, result) = run(&server, &options, &args(false, None), Limits::DEFAULT).await;
        result.unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert!(value["untrustedNotice"]
            .as_str()
            .unwrap()
            .contains("UNTRUSTED"));
        let first = &value["results"][0];
        let wrapped = |field: &Value| field.as_str().unwrap().starts_with("[UNTRUSTED:");
        assert!(wrapped(&first["auditData"]["QueryText"]));
        assert!(wrapped(&first["auditData"]["ClientIP"]));
        assert!(wrapped(&first["userPrincipalName"]));
        assert!(wrapped(&first["objectId"]));
        assert_eq!(first["auditData"]["Size"], 3);
        assert_eq!(first["operation"], "CaseViewed");
        // An empty name stays empty rather than becoming an empty marker.
        assert_eq!(value["results"][1]["userPrincipalName"], "");

        let (lines, result) = run(&server, &options, &args(true, None), Limits::DEFAULT).await;
        result.unwrap();
        let first: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
        assert!(wrapped(&first["auditData"]["QueryText"]));
    }

    #[tokio::test]
    async fn the_count_ends_with_the_last_page_so_output_never_lands_on_it() {
        use crate::graph::Progress;
        let server = MockServer::start().await;
        let route = format!("/v1.0/security/auditLog/queries/{QUERY_ID}/records");
        Mock::given(method("GET"))
            .and(path(route.clone()))
            .and(wiremock::matchers::query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": [{}]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(route.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "value": [{}],
                "@odata.nextLink": format!("{}{route}?page=2", server.uri()),
            })))
            .with_priority(9)
            .mount(&server)
            .await;
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = events.clone();
        let graph = client(&server).with_progress(std::sync::Arc::new(move |progress| {
            recorded.lock().unwrap().push(progress)
        }));
        let mut pages = graph.audit_records(QUERY_ID, true).unwrap();
        assert!(pages.next_page().await.unwrap().is_some());
        assert!(pages.next_page().await.unwrap().is_some());
        // `pages` is still held here, as it is while the table is written.
        assert_eq!(
            *events.lock().unwrap(),
            vec![Some(Progress::Records(1)), None]
        );
        drop(pages);
        assert_eq!(events.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn results_only_prints_the_records_alone() {
        let server = MockServer::start().await;
        mount_query(&server, "succeeded", false).await;
        mount_pages(&server, last_page()).await;
        let mut options = output(OutputFormat::Json);
        options.results_only = true;
        let (text, result) = run(&server, &options, &args(false, None), Limits::DEFAULT).await;
        result.unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn unsafe_or_repeated_next_links_and_malformed_pages_fail_without_quoting_records() {
        let cases = [
            (
                json!({"value": [], "@odata.nextLink": "https://example.test/v1.0/next"}),
                "cross-origin",
            ),
            (
                json!({"value": [record("a@example.test", "x", "")], "@odata.nextLink": "SELF"}),
                "repeated a URL",
            ),
            (json!({"value": SECRET_SEARCH}), "expected shape"),
        ];
        for (body, expected) in cases {
            let server = MockServer::start().await;
            mount_query(&server, "succeeded", false).await;
            let body = if body["@odata.nextLink"] == "SELF" {
                let mut body = body;
                body["@odata.nextLink"] =
                    Value::String(format!("{}{QUERY_PATH}/records", server.uri()));
                body
            } else {
                body
            };
            Mock::given(method("GET"))
                .and(path(format!("{QUERY_PATH}/records")))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            let (text, result) = run(
                &server,
                &output(OutputFormat::Table),
                &args(false, None),
                Limits::DEFAULT,
            )
            .await;
            let message = result.unwrap_err().to_string();
            assert!(text.is_empty());
            assert!(message.contains(expected), "{message}");
            assert!(!message.contains(SECRET_SEARCH), "{message}");
        }
    }

    #[test]
    fn jsonl_refuses_the_output_flags_it_replaces() {
        let jsonl = args(true, None);
        let mut select = output(OutputFormat::Table);
        select.select = "USER".into();
        let mut results_only = output(OutputFormat::Table);
        results_only.results_only = true;
        for (options, flag) in [
            (output(OutputFormat::Json), "--json"),
            (output(OutputFormat::Plain), "--plain"),
            (select, "--select"),
            (results_only, "--results-only"),
        ] {
            let message = check_flags(&jsonl, &options).unwrap_err().to_string();
            assert!(message.contains(flag), "{message}");
        }
        check_flags(&jsonl, &output(OutputFormat::Table)).unwrap();
        check_flags(&args(false, None), &output(OutputFormat::Json)).unwrap();
    }
}
