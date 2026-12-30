//! Keeps the tool's write paths where they are reviewed. Every Graph request
//! is a GET except those sent by two methods: `GraphClient::send_once`,
//! which sends every change to the directory for the reviewed callers
//! listed below, and the POST in `GraphClient::create_audit_query`. The
//! identity platform requests in
//! `src/auth.rs` are POSTs by design. Only
//! `src/graph.rs` and `src/auth.rs` may hold an HTTP client, and each must
//! hold exactly its reviewed calls that send a body or another method, so a
//! new write path cannot arrive without changing this test.

use std::fs;
use std::path::Path;

/// The calls in `src/graph.rs` that send a body or a method other than GET,
/// in file order: the four methods of a directory change with their
/// optional body, then the audit query POST.
const REVIEWED_GRAPH: &[&str] = &[
    "Verb::Delete => http.delete(url),",
    "Verb::Post => http.post(url),",
    "Verb::Patch => http.patch(url),",
    "Verb::Put => http.put(url),",
    ".body(bytes),",
    ".post(url)",
    ".body(bytes)",
];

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

/// The methods of `GraphClient` that change the directory, each with the
/// method it sends and the first word of its route. Each builds its route
/// from fixed words and object ids and hands it to `change`, the only
/// caller of `send_once`. Adding a change means adding a line here.
const REVIEWED_CHANGES: &[(&str, &str, &str)] = &[
    ("remove_group_reference", "Delete", "groups"),
    ("add_group_reference", "Post", "groups"),
    ("delete_group", "Delete", "groups"),
    ("restore_deleted", "Post", "directory"),
    ("set_account_enabled", "Patch", "users"),
    ("revoke_sign_in_sessions", "Post", "users"),
    ("set_temporary_password", "Patch", "users"),
    ("update_user", "Patch", "users"),
    ("set_manager", "Put", "users"),
    ("remove_manager", "Delete", "users"),
    ("delete_user", "Delete", "users"),
    ("create_user", "Post", "users"),
    ("assign_licences", "Post", "users"),
    ("invite_guest", "Post", "invitations"),
    ("assign_role", "Post", "roleManagement"),
    ("remove_role_assignment", "Delete", "roleManagement"),
    ("remove_sign_in_method", "Delete", "users"),
    ("create_group", "Post", "groups"),
    ("update_group", "Patch", "groups"),
    ("create_application", "Post", "applications"),
    ("update_application", "Patch", "applications"),
    ("add_application_secret", "Post", "applications"),
    ("remove_application_secret", "Post", "applications"),
    ("add_application_owner", "Post", "applications"),
    ("remove_application_owner", "Delete", "applications"),
    ("delete_application", "Delete", "applications"),
    ("create_service_principal", "Post", "servicePrincipals"),
    ("update_service_principal", "Patch", "servicePrincipals"),
    ("add_app_role_assignment", "Post", "servicePrincipals"),
    ("remove_app_role_assignment", "Delete", "servicePrincipals"),
    ("create_permission_grant", "Post", "oauth2PermissionGrants"),
    ("update_permission_grant", "Patch", "oauth2PermissionGrants"),
    (
        "delete_permission_grant",
        "Delete",
        "oauth2PermissionGrants",
    ),
];

/// One method of `GraphClient`, from its `fn` line to its closing brace.
fn method_text<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .find(signature)
        .unwrap_or_else(|| panic!("{signature} exists"));
    let end = start + source[start..].find("\n    }\n").expect("method ends");
    &source[start..end]
}

/// Every change to the directory is sent by one method, once, and only for
/// the reviewed callers. Nothing else in the transport may call it.
#[test]
fn directory_changes_are_sent_once_by_one_method_with_reviewed_callers() {
    let source = source("graph.rs");
    let send = method_text(&source, "async fn send_once(");
    for verb in ["delete", "post", "patch", "put"] {
        assert!(send.contains(&format!("http.{verb}(url)")), "{verb}");
    }
    assert!(send.contains(".pool_max_idle_per_host(0)"));
    // Sent once: no loop, no retry and no token replacement inside it.
    for repeat in [
        "for ",
        "loop",
        "while ",
        "sleep(",
        "replacement_token",
        "get_bytes",
    ] {
        assert!(!send.contains(repeat), "send_once holds {repeat:?}");
    }
    assert_eq!(send.matches(".send()").count(), 1);

    let calls = |name: &str| {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .filter(|line| line.contains(&format!("{name}(")))
            .filter(|line| !line.contains(&format!("async fn {name}(")))
            .count()
    };
    // `change` is the only caller of `send_once`, and builds the route
    // with `route_url`, which refuses a segment that is not one segment.
    assert_eq!(calls("self.send_once"), 1);
    let change = method_text(&source, "async fn change(");
    assert!(change.contains("self.send_once(verb, request)"));
    assert!(change.contains("self.route_url(route)"));
    assert!(change.contains("route: &[&str]"));
    // Nor does `change` repeat the one call it makes, and every reviewed
    // method calls `change` exactly once. What this cannot show is a
    // command calling such a method twice: the unit tests of each command
    // count the requests a mock server received.
    for repeat in ["for ", "loop", "while ", "sleep("] {
        assert!(!change.contains(repeat), "change holds {repeat:?}");
    }
    for (name, _, _) in REVIEWED_CHANGES {
        let method = method_text(&source, &format!("pub async fn {name}("));
        assert_eq!(method.matches("self.change(").count(), 1, "{name}");
        for repeat in ["for ", "loop", "while "] {
            assert!(!method.contains(repeat), "{name} holds {repeat:?}");
        }
    }

    assert_eq!(calls("self.change"), REVIEWED_CHANGES.len());
    for (name, verb, route) in REVIEWED_CHANGES {
        // Without white space, so that line breaks do not matter.
        let method: String = method_text(&source, &format!("pub async fn {name}("))
            .split_whitespace()
            .collect();
        assert_eq!(method.matches("self.change(").count(), 1, "{name}");
        assert!(
            method.contains(&format!("self.change(Verb::{verb},")),
            "{name} sends {verb}"
        );
        assert!(
            method.contains(&format!("[\"{route}\"")),
            "{name} starts at {route}"
        );
        // Whatever names an object in the route is an object id, or an id
        // of Graph's own making that `opaque_id` has checked.
        assert!(
            method.contains("_id:Uuid")
                || method.contains("body:&Value")
                || method.contains("opaque_id("),
            "{name}"
        );
        // An id that is not a UUID is checked before it reaches the route.
        if method.contains("_id:&str") {
            assert!(method.contains("opaque_id("), "{name} checks its id");
        }
    }
    // The methods a change may be sent with.
    let start = source.find("enum Verb {").expect("Verb exists");
    let end = start + source[start..].find("\n}\n").expect("enum ends");
    assert_eq!(
        source[start..end].split_whitespace().collect::<Vec<_>>(),
        ["enum", "Verb", "{", "Delete,", "Post,", "Patch,", "Put,"]
    );
}
