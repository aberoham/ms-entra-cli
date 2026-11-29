//! Keeps the tool's write paths where they are reviewed. Every Graph request
//! is a GET except one: the POST in `GraphClient::create_audit_query`. The
//! identity platform requests in `src/auth.rs` are POSTs by design. Only
//! `src/graph.rs` and `src/auth.rs` may hold an HTTP client, and each must
//! hold exactly its reviewed calls that send a body or another method, so a
//! new write path cannot arrive without changing this test.

use std::fs;
use std::path::Path;

/// The calls in `src/graph.rs` that send a body or a method other than GET,
/// in file order: the audit query POST.
const REVIEWED_GRAPH: &[&str] = &[".post(url)", ".body(bytes)"];

/// The same for `src/auth.rs`: the device-code request and three token
/// requests to the identity platform.
const REVIEWED_AUTH: &[&str] = &[
    ".post(self.endpoint(\"devicecode\")?)",
    ".form(&[",
    ".post(self.endpoint(\"token\")?)",
    ".form(&[",
    ".post(self.endpoint(\"token\")?)",
    ".form(&[",
    ".post(self.endpoint(\"token\")?)",
    ".form(&form)",
];

/// Signs of an HTTP client or a raw connection, allowed only in the two
/// transports. Any mention of `reqwest` counts, except the names in
/// `ALLOWED_NAMES`.
const CLIENTS: &[&str] = &[
    "reqwest",
    "Client::builder(",
    "Client::new(",
    "ClientBuilder",
    "RequestBuilder",
    ".send()",
    ".execute(",
    "TcpStream",
    "hyper::",
    "ureq::",
];
/// Names that contain a client pattern but are allowed everywhere: `reqwest`'s
/// error and URL types, and the tool's own `GraphClient`, whose requests this
/// test checks in `graph.rs`.
const ALLOWED_NAMES: &[&str] = &["reqwest::Error", "reqwest::Url", "GraphClient::new("];

/// Calls that send a body or a method other than GET.
const SENDING: &[&str] = &[
    ".post(",
    ".put(",
    ".patch(",
    ".delete(",
    ".head(",
    ".request(",
    ".execute(",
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

/// Whether a line names a client, ignoring the allowed `reqwest` types.
fn names_client(line: &str) -> bool {
    let mut rest = line.to_owned();
    for allowed in ALLOWED_NAMES {
        rest = rest.replace(allowed, "");
    }
    CLIENTS.iter().any(|pattern| rest.contains(pattern))
}

/// The ways one source file breaks the rule, as messages.
fn violations(name: &str, text: &str) -> Vec<String> {
    let reviewed = match name {
        "graph.rs" => Some(REVIEWED_GRAPH),
        "auth.rs" => Some(REVIEWED_AUTH),
        _ => None,
    };
    if let Some(reviewed) = reviewed {
        let sends: Vec<String> = matching(text, SENDING)
            .into_iter()
            .map(|(_, code)| code)
            .collect();
        return if sends == reviewed {
            Vec::new()
        } else {
            vec![format!(
                "src/{name} sends {sends:?}; the reviewed calls are {reviewed:?}"
            )]
        };
    }
    // Elsewhere any client, and any sending call other than `.delete(`,
    // which the keychain stores also use, is refused.
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .filter(|(_, line)| {
            names_client(line)
                || SENDING
                    .iter()
                    .filter(|pattern| **pattern != ".delete(")
                    .any(|pattern| line.contains(pattern))
        })
        .map(|(number, line)| format!("src/{name}:{}: {}", number + 1, line.trim()))
        .collect()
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

/// A source file with line feeds only: a Windows checkout may have CRLF.
fn source(name: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(name))
        .unwrap()
        .replace("\r\n", "\n")
}

#[test]
fn only_the_reviewed_requests_send_a_body_or_another_method() {
    let source_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&source_dir, &source_dir, &mut files);
    for transport in ["graph.rs", "auth.rs"] {
        assert!(files.iter().any(|name| name == transport), "{files:?}");
    }
    let found: Vec<String> = files
        .iter()
        .flat_map(|name| violations(name, &source(name)))
        .collect();
    assert!(
        found.is_empty(),
        "unreviewed write path:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_catches_other_shapes_of_a_write() {
    for (name, snippet) in [
        ("config.rs", "let _ = client.delete(url).send().await;"),
        ("config.rs", "let http = reqwest::Client::new();"),
        ("config.rs", "use reqwest::{Client, Url};"),
        (
            "config.rs",
            "let request = Client::new().post(url).build()?;",
        ),
        ("config.rs", "client.execute(request).await?;"),
        (
            "config.rs",
            "let stream = std::net::TcpStream::connect(address);",
        ),
        ("sub/module.rs", "request.json(payload);"),
    ] {
        assert!(!violations(name, snippet).is_empty(), "{name}: {snippet}");
    }
    for (name, snippet) in [
        (
            "auth.rs",
            ".post(self.endpoint(\"another-route\")?)\n.form(&fields)",
        ),
        ("auth.rs", "self.http.delete(url)"),
        ("auth.rs", ".json(&payload)"),
        ("graph.rs", ".head(url)"),
        ("graph.rs", ".patch(url)"),
        ("graph.rs", ".request(Method::GET, url)"),
    ] {
        let text = format!("{}\n{snippet}\n", source(name));
        assert!(!violations(name, &text).is_empty(), "{name}: {snippet}");
    }
    for (name, snippet) in [
        ("error.rs", "Http(#[from] reqwest::Error),"),
        ("secrets.rs", "store.delete(key)?;"),
    ] {
        assert!(violations(name, snippet).is_empty(), "{name}: {snippet}");
    }
}

#[test]
fn the_audit_query_post_lives_in_its_own_method() {
    let source = source("graph.rs");
    let start = source
        .find("pub async fn create_audit_query(")
        .expect("create_audit_query exists");
    let end = start + source[start..].find("\n    }\n").expect("method ends");
    let method = &source[start..end];
    assert!(method.contains(".post(url)"));
    assert!(method.contains(".body(bytes)"));
    assert!(method.contains(".pool_max_idle_per_host(0)"));
}
