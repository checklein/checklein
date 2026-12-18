//! `checklein sign-test-request` output verifies with `checklein verify` against
//! the example trust list, and is refused once tampered with.

use std::path::PathBuf;
use std::process::{Command, Output};

fn checklein(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_checklein"))
        .args(args)
        .output()
        .expect("run checklein")
}

fn repo_file(rel: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
        .to_string_lossy()
        .into_owned()
}

fn verify(host: &str, headers: &str) -> serde_json::Value {
    let dir = std::env::temp_dir().join(format!(
        "checklein-sign-test-{}-{}",
        std::process::id(),
        host.replace([':', '.'], "_")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let req = dir.join("request.txt");
    std::fs::write(
        &req,
        format!("GET / HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n"),
    )
    .unwrap();
    let out = checklein(&[
        "verify",
        "--scheme",
        "http",
        "--trust-list",
        &repo_file("examples/trust-list.json"),
        req.to_str().unwrap(),
    ]);
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn signed(host: &str) -> String {
    let out = checklein(&["sign-test-request", host]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let names: Vec<&str> = text
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names, ["Signature-Agent", "Signature-Input", "Signature"]);
    text.lines().map(|l| format!("{l}\r\n")).collect()
}

#[test]
fn signed_request_verifies_at_l2() {
    let v = verify("demo.test:8080", &signed("demo.test:8080"));
    assert_eq!(v["decision"], "allow", "{v:#}");
    assert_eq!(v["context"]["assurance"], 2, "{v:#}");
    assert_eq!(
        v["context"]["agent"]["operator"], "https://signature-agent.test",
        "{v:#}"
    );
}

#[test]
fn signature_is_bound_to_the_host() {
    let v = verify("other.test:8080", &signed("demo.test:8080"));
    assert_ne!(v["decision"], "allow", "{v:#}");
    assert_eq!(v["context"]["assurance"], 0, "{v:#}");
}

#[test]
fn refuses_a_malformed_host() {
    for bad in ["", "demo.test/path", "demo.test\r\nX-Evil: 1"] {
        let out = checklein(&["sign-test-request", bad]);
        assert!(!out.status.success(), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
    }
}
