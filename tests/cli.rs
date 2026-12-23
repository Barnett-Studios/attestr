//! The envelope and exit code a caller of `attestr verify` sees.
#![cfg(feature = "cli")]

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

fn verify(request: &str) -> (Option<i32>, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attestr"))
        .arg("verify")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn attestr");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(request.as_bytes())
        .expect("write request");
    let out = child.wait_with_output().expect("wait for attestr");
    let envelope = serde_json::from_slice(&out.stdout).expect("JSON envelope on stdout");
    (out.status.code(), envelope)
}

#[test]
fn a_misspelled_request_key_is_refused_by_name() {
    for (request, key) in [
        (
            r#"{"trace":[],"changed-files":["src/foo.rs"]}"#,
            "changed-files",
        ),
        (
            r#"{"changed_files":["src/foo.rs"],"docs-currency":{}}"#,
            "docs-currency",
        ),
        (
            r#"{"changed_files":["src/foo.rs"],"docs_currency":{"surface-paths":["src/"]}}"#,
            "surface-paths",
        ),
    ] {
        let (code, envelope) = verify(request);
        assert_eq!(envelope["status"], "error", "{request}: {envelope}");
        assert_eq!(code, Some(1), "{request}");
        let message = envelope["body"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(&format!("`{key}`")), "{message}");
    }
}

#[test]
fn every_documented_key_is_accepted() {
    let (code, envelope) = verify(
        r#"{"trace":[],"changed_files":["src/foo.rs"],"blast_radius":{},
            "docs_currency":{"surface_paths":["src/"],"doc_paths":["README.md"]}}"#,
    );
    assert_eq!(envelope["status"], "ok", "{envelope}");
    assert_eq!(code, Some(0));
}

#[test]
fn a_json_array_is_refused_where_an_object_is_expected() {
    for request in ["[]", r#"[[],["src/foo.rs"]]"#, r#"{"docs_currency":[]}"#] {
        let (code, envelope) = verify(request);
        assert_eq!(envelope["status"], "error", "{request}: {envelope}");
        assert_eq!(code, Some(1), "{request}");
        let message = envelope["body"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("not arrays"), "{message}");
    }
}
