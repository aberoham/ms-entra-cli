//! Keeps the tool's write paths where they are reviewed. Every Graph request
//! is a GET except one: the POST in `GraphClient::create_audit_query`. The
//! identity platform requests in `src/auth.rs` are POSTs by design. Any other
//! request that sends a body or another method fails this test, so a new
//! write path cannot arrive without changing it.

use std::fs;
use std::path::Path;

/// Calls that send a body or a method other than GET.
const SENDING: &[&str] = &[
    ".post(",
    ".put(",
    ".patch(",
    ".body(",
    ".form(",
    ".json(&",
    ".multipart(",
    ".request(",
    "http.delete(",
    "Method::POST",
    "Method::PUT",
    "Method::PATCH",
    "Method::DELETE",
];

fn occurrences(source: &str) -> Vec<(usize, String)> {
    source
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .filter(|(_, line)| SENDING.iter().any(|pattern| line.contains(pattern)))
        .map(|(number, line)| (number + 1, line.trim().to_owned()))
        .collect()
}

#[test]
fn only_the_reviewed_requests_send_a_body_or_another_method() {
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut unexpected = Vec::new();
    let mut graph_writes = Vec::new();
    for entry in fs::read_dir(&source_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).unwrap();
        for (line, code) in occurrences(&text) {
            match name.as_str() {
                "auth.rs"
                    if code.starts_with(".post(self.endpoint(") || code.starts_with(".form(") => {}
                "graph.rs" => graph_writes.push(code),
                _ => unexpected.push(format!("src/{name}:{line}: {code}")),
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "unreviewed write path:\n{}",
        unexpected.join("\n")
    );
    assert_eq!(
        graph_writes,
        [".post(url)", ".body(bytes)"],
        "graph.rs may send only the audit query POST"
    );
}

#[test]
fn the_audit_query_post_lives_in_its_own_method() {
    let source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/graph.rs")).unwrap();
    let start = source
        .find("pub async fn create_audit_query(")
        .expect("create_audit_query exists");
    let end = start + source[start..].find("\n    }\n").expect("method ends");
    let method = &source[start..end];
    assert!(method.contains(".post(url)"));
    assert!(method.contains(".body(bytes)"));
    assert!(method.contains(".pool_max_idle_per_host(0)"));
}
