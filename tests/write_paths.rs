//! Keeps the tool's write paths where they are reviewed. Every Graph request
//! is a GET except one: the POST in `GraphClient::create_audit_query`. The
//! identity platform requests in `src/auth.rs` are POSTs by design. Only
//! `src/graph.rs` and `src/auth.rs` may build or send an HTTP request, and
//! inside them any request with a body or another method fails this test,
//! so a new write path cannot arrive without changing it.

use std::fs;
use std::path::Path;

/// The files allowed to hold an HTTP client.
const TRANSPORTS: &[&str] = &["graph.rs", "auth.rs"];

/// Signs of an HTTP client or a raw connection, allowed only in `TRANSPORTS`.
const CLIENTS: &[&str] = &[
    "reqwest::Client",
    "reqwest::blocking",
    "reqwest::Request",
    "Client::builder(",
    "ClientBuilder",
    ".send()",
    "TcpStream",
    "hyper::",
    "ureq::",
    "RequestBuilder",
    "reqwest::Method",
];

/// Calls that send a body or a method other than GET.
const SENDING: &[&str] = &[
    ".post(",
    ".put(",
    ".patch(",
    ".delete(",
    ".head(",
    ".request(",
    ".body(",
    ".form(",
    ".json(",
    ".multipart(",
    "Method::",
];

/// The lines of `text` that contain one of `patterns`, outside comments.
fn matching(text: &str, patterns: &[&str]) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .filter(|(_, line)| patterns.iter().any(|pattern| line.contains(pattern)))
        .map(|(number, line)| (number + 1, line.trim().to_owned()))
        .collect()
}

/// Checks one source file. Returns the lines that break the rule, and for
/// `graph.rs` the sending calls it holds, which the caller compares with the
/// one reviewed POST.
fn check(name: &str, text: &str) -> (Vec<String>, Vec<String>) {
    let mut unexpected = Vec::new();
    let mut graph_writes = Vec::new();
    // Elsewhere a request needs a client, so a client is what is refused;
    // method names alone would also match the keychain's `store.delete`.
    if !TRANSPORTS.contains(&name) {
        for (line, code) in matching(text, CLIENTS) {
            unexpected.push(format!("src/{name}:{line}: {code}"));
        }
        return (unexpected, graph_writes);
    }
    for (line, code) in matching(text, SENDING) {
        match name {
            "auth.rs" if code.starts_with(".post(self.endpoint(") || code.starts_with(".form(") => {
            }
            "graph.rs" => graph_writes.push(code),
            _ => unexpected.push(format!("src/{name}:{line}: {code}")),
        }
    }
    (unexpected, graph_writes)
}

/// Every Rust file under `directory`, in subdirectories too, as paths
/// relative to `root`.
fn rust_files(root: &Path, directory: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(root, &path, found);
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            let relative = path.strip_prefix(root).unwrap();
            found.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

#[test]
fn only_the_reviewed_requests_send_a_body_or_another_method() {
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&source_dir, &source_dir, &mut files);
    assert!(files.iter().any(|name| name == "graph.rs"), "{files:?}");
    let mut unexpected = Vec::new();
    let mut graph_writes = Vec::new();
    for name in files {
        let text = fs::read_to_string(source_dir.join(&name)).unwrap();
        let (found, writes) = check(&name, &text);
        unexpected.extend(found);
        graph_writes.extend(writes);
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
fn the_scan_catches_other_shapes_of_a_write() {
    for (name, snippet) in [
        ("config.rs", "let _ = client.delete(url).send().await;"),
        ("config.rs", "let http = reqwest::Client::new();"),
        (
            "config.rs",
            "let stream = std::net::TcpStream::connect(address);",
        ),
        (
            "sub/module.rs",
            "fn add(request: reqwest::RequestBuilder) { request.json(payload); }",
        ),
        ("auth.rs", "self.http.delete(url)"),
        ("auth.rs", ".put(self.endpoint(\"token\")?)"),
        ("auth.rs", ".json(&payload)"),
    ] {
        let (unexpected, _) = check(name, snippet);
        assert!(!unexpected.is_empty(), "{name}: {snippet}");
    }
    for snippet in [".head(url)", ".patch(url)", ".request(Method::GET, url)"] {
        let (_, writes) = check("graph.rs", snippet);
        assert!(!writes.is_empty(), "{snippet}");
    }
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
