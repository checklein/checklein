//! Inspect mode end to end: what an agent builder gets back from `serve --inspect`.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;

use checklein_core::keys::Jwks;
use checklein_core::{Checklein, FixedClock, RequestView, StaticResolver};
use checklein_mcp::{McpConfig, McpOAuth};
use checklein_serve::{Running, ServeConfig, start};
use checklein_webbotauth::WebBotAuth;
use checklein_webbotauth::vectors::Vector;
use serde_json::{Value, json};

fn vector(name: &str) -> Vector {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../vectors/web-bot-auth/{name}.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn server(v: &Vector, mcp: bool) -> Running {
    let mut r = StaticResolver::new();
    if let Some(tl) = &v.trust_list {
        r.load_trust_list(tl).unwrap();
    }
    for d in &v.directories {
        let jwks = Jwks {
            keys: d.keys.clone(),
        };
        r.add_directory(&d.operator, &jwks).unwrap();
    }
    let mut ck = Checklein::new(r)
        .adapter(WebBotAuth::default())
        .clock(FixedClock(v.now));
    if mcp {
        let cfg: McpConfig = serde_json::from_value(json!({
            "resource": ["https://mcp.example/mcp"],
            "issuers": [{ "issuer": "https://auth.example", "jwks": { "keys": [] } }]
        }))
        .unwrap();
        ck = ck.adapter(McpOAuth::new(cfg).unwrap());
    }
    start(
        Arc::new(ck),
        ServeConfig {
            listen: "127.0.0.1:0".into(),
            workers: 1,
            access_log: false,
            inspect: true,
            ..ServeConfig::default()
        },
    )
    .unwrap()
}

/// Sends the request itself (not a description of it), plus `extra` headers.
fn send(srv: &Running, req: &RequestView, extra: &[(&str, &str)]) -> (u16, String, String) {
    let mut raw = format!("{} {} HTTP/1.1\r\n", req.method, req.request_target());
    raw.push_str("Connection: close\r\n");
    for (n, v) in req.headers() {
        raw.push_str(&format!("{n}: {v}\r\n"));
    }
    for (n, v) in extra {
        raw.push_str(&format!("{n}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    let mut s = TcpStream::connect(srv.addr).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_string())
}

fn diagnose(srv: &Running, req: &RequestView, extra: &[(&str, &str)]) -> Value {
    let (status, head, body) = send(srv, req, extra);
    assert_eq!(status, 200, "{body}");
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(
        !head.contains("checklein-"),
        "nothing a proxy could copy: {head}"
    );
    serde_json::from_str(&body).unwrap()
}

fn request_of(v: &Vector) -> RequestView {
    RequestView::parse_http1(&v.request, "https").unwrap()
}

const HTTPS: (&str, &str) = ("X-Forwarded-Proto", "https");

fn has_note(d: &Value, part: &str) -> bool {
    d["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap().contains(part))
}

#[test]
fn signed_agent_sees_what_verified_then_the_replay() {
    let v = vector("valid-trusted-dictionary-form");
    let srv = server(&v, false);
    let req = request_of(&v);
    let d = diagnose(&srv, &req, &[HTTPS]);
    assert_eq!(d["decision"], "allow", "{d:#}");
    assert_eq!(d["assurance"], 2);
    assert_eq!(d["operator"], "https://signature-agent.test");
    assert_eq!(d["credentials"][0]["result"], "valid");
    assert_eq!(d["signatures"][0]["tag"], "web-bot-auth");
    assert!(
        d["signatures"][0]["covers"]
            .as_array()
            .unwrap()
            .contains(&json!("\"@authority\""))
    );
    assert_eq!(d["request"]["target_uri"], req.target_uri());
    assert_eq!(d["notes"], json!([]));

    let again = diagnose(&srv, &req, &[HTTPS]);
    assert_eq!(again["decision"], "challenge");
    assert!(
        again["summary"]
            .as_str()
            .unwrap()
            .contains("replayed signature"),
        "{again:#}"
    );
    srv.shutdown();
}

#[test]
fn failures_say_why() {
    for (name, reason) in [
        ("invalid-expired", "signature expired"),
        ("invalid-unknown-key", "unknown or revoked key"),
    ] {
        let v = vector(name);
        let srv = server(&v, false);
        let d = diagnose(&srv, &request_of(&v), &[HTTPS]);
        assert_eq!(d["assurance"], 0, "{name}: {d:#}");
        assert_eq!(d["credentials"][0]["reason"], reason, "{name}: {d:#}");
        assert!(d["summary"].as_str().unwrap().contains(reason), "{name}");
        srv.shutdown();
    }
}

#[test]
fn in_band_key_explains_the_assurance_ceiling() {
    let v = vector("valid-in-band-key-only");
    let srv = server(&v, false);
    let d = diagnose(&srv, &request_of(&v), &[HTTPS]);
    assert_eq!(d["assurance"], 1, "{d:#}");
    assert!(has_note(&d, "assurance stops at 1"), "{d:#}");
    srv.shutdown();
}

#[test]
fn credentials_no_scheme_checked_are_still_reported() {
    let v = vector("ignored-other-tag");
    let srv = server(&v, false);
    let d = diagnose(&srv, &request_of(&v), &[HTTPS]);
    assert_eq!(d["credentials"], json!([]));
    assert_eq!(d["signatures"].as_array().unwrap().len(), 1);
    assert!(has_note(&d, "was not checked: its tag is"), "{d:#}");

    let plain = RequestView::new("POST", "https", "site.example", "/any/path?q=1")
        .with_header("Host", "site.example");
    for (header, value, note) in [
        ("Signature", "sig1=:AAAA:", "without Signature-Input"),
        ("Signature-Input", "sig1=()", "without Signature;"),
        ("Signature-Agent", "\"https://a.example\"", "not signed"),
        ("Authorization", "Bearer a.b.c", "Authorization was not"),
    ] {
        let d = diagnose(&srv, &plain, &[(header, value)]);
        assert!(has_note(&d, note), "{header}: {d:#}");
        assert_eq!(d["assurance"], 0);
        // No X-Forwarded-Proto: the request came over plain http.
        assert_eq!(
            d["request"]["target_uri"],
            "http://site.example/any/path?q=1"
        );
    }
    srv.shutdown();
}

#[test]
fn spoofed_user_agent_is_told_so() {
    let v = vector("spoofed-user-agent");
    let srv = server(&v, false);
    let d = diagnose(&srv, &request_of(&v), &[("Checklein-Assurance", "4")]);
    assert_eq!(d["decision"], "pass");
    assert_eq!(d["assurance"], 0);
    assert_eq!(d["flags"], json!(["unverified_agent_claim"]));
    assert!(d["summary"].as_str().unwrap().contains("User-Agent"));
    srv.shutdown();
}

#[test]
fn tokens_are_never_repeated() {
    let v = vector("spoofed-user-agent");
    let srv = server(&v, true);
    let secret = "Bearer c2VjcmV0.c2VjcmV0.c2VjcmV0";
    let (status, _, body) = send(&srv, &request_of(&v), &[("Authorization", secret)]);
    assert_eq!(status, 200);
    assert!(!body.contains("c2VjcmV0"), "{body}");
    assert!(body.contains("malformed token header"), "{body}");
    srv.shutdown();
}

#[test]
fn forward_auth_calls_are_refused() {
    let v = vector("valid-trusted-dictionary-form");
    let srv = server(&v, false);
    for h in [
        "X-Forwarded-Method",
        "X-Forwarded-Uri",
        "X-Original-Method",
        "X-Original-URI",
        "X-Original-URL",
    ] {
        // Refused even when empty: a 2xx would let the proxied request through.
        for value in ["/", ""] {
            let (status, head, _) = send(&srv, &request_of(&v), &[HTTPS, (h, value)]);
            assert_eq!(status, 403, "{h}: {value:?}");
            assert!(!head.contains("checklein-"), "{head}");
        }
    }
    // None of those calls used up the signature.
    let d = diagnose(&srv, &request_of(&v), &[HTTPS]);
    assert_eq!(d["decision"], "allow", "{d:#}");
    srv.shutdown();
}

#[test]
fn bad_requests_and_health() {
    let v = vector("spoofed-user-agent");
    let srv = server(&v, false);
    let req = request_of(&v);
    assert_eq!(send(&srv, &req, &[("X-Forwarded-Proto", "ftp")]).0, 400);
    let absolute = "GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n";
    let mut s = TcpStream::connect(srv.addr).unwrap();
    s.write_all(absolute.as_bytes()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    let health = RequestView::new("GET", "http", "x", "/healthz").with_header("Host", "x");
    assert_eq!(send(&srv, &health, &[]).2, "ok");
    srv.shutdown();
}
