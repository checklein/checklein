//! Inspect mode (`checklein serve --inspect`): tells whoever sends a request what
//! Checklein found on it, what verified, and why not, as JSON.
//!
//! For agent builders: point the agent here to see what a site would see. The request
//! itself is inspected, not one described by a proxy, and every path is answered.
//!
//! **Never use it for forward-auth.** It answers 200 whatever the verdict, and a proxy
//! would read that as "let it through". Requests carrying the headers forward-auth
//! proxies add are therefore refused with 403, so that mistake blocks traffic instead
//! of opening the site. No `Checklein-*` headers are sent either.
//!
//! The answer never repeats an `Authorization` value or signature bytes.

use checklein_core::finding::KeyTrust;
use checklein_core::{Checklein, Finding, RequestView, Verdict};
use checklein_httpsig::parse_signatures;
use serde_json::{Value, json};

use crate::{Outcome, first_value, is_forwarding_header};

const WEB_BOT_AUTH_TAG: &str = "web-bot-auth";

/// Sent by proxies asking about another request (forward-auth), not by plain reverse
/// proxies passing on the request itself.
const FORWARD_AUTH_HEADERS: [&str; 5] = [
    "x-forwarded-method",
    "x-forwarded-uri",
    "x-original-method",
    "x-original-uri",
    "x-original-url",
];

fn error(status: u16, message: &str) -> Outcome {
    Outcome {
        status,
        headers: vec![],
        body: json!({ "error": message }).to_string(),
    }
}

/// The request as it arrived. Behind a TLS-terminating reverse proxy, `X-Forwarded-Proto`
/// and `X-Forwarded-Host` give the scheme and host the agent used; otherwise it is plain
/// `http` to `Host`.
fn view(method: &str, target: &str, headers: &[(String, String)]) -> Result<RequestView, String> {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| first_value(v))
            .filter(|v| !v.is_empty())
    };
    let scheme = get("x-forwarded-proto")
        .unwrap_or("http")
        .to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("X-Forwarded-Proto must be http or https".into());
    }
    let authority = get("x-forwarded-host")
        .or_else(|| get("host"))
        .ok_or("no Host header")?;
    if !target.starts_with('/') {
        return Err("the request target must be a path".into());
    }
    let mut req = RequestView::new(method, &scheme, authority, target);
    for (n, v) in headers {
        if !is_forwarding_header(&n.to_ascii_lowercase()) {
            req.push_header(n, v);
        }
    }
    Ok(req)
}

/// Answers one request with its diagnosis. If `ck` keeps receipts, inspections are
/// recorded there too; the CLI refuses that combination.
pub fn inspect(
    ck: &Checklein,
    method: &str,
    target: &str,
    headers: &[(String, String)],
) -> Outcome {
    if headers.iter().any(|(n, _)| {
        FORWARD_AUTH_HEADERS
            .iter()
            .any(|f| n.eq_ignore_ascii_case(f))
    }) {
        return error(
            403,
            "this server only inspects requests (--inspect); it cannot answer a proxy's forward-auth calls",
        );
    }
    let req = match view(method, target, headers) {
        Ok(r) => r,
        Err(e) => return error(400, &e),
    };
    let verdict = match ck.verify(&req) {
        Ok(v) => v,
        Err(e) => return error(500, &e.to_string()),
    };
    let body = serde_json::to_string_pretty(&diagnosis(&req, &verdict))
        .expect("a JSON value serializes")
        + "\n";
    Outcome {
        status: 200,
        headers: vec![
            ("cache-control".into(), "no-store".into()),
            ("x-content-type-options".into(), "nosniff".into()),
        ],
        body,
    }
}

fn diagnosis(req: &RequestView, v: &Verdict) -> Value {
    let (signatures, notes) = found(req, v);
    json!({
        "summary": summary(v),
        "decision": v.decision,
        "assurance": v.context.assurance,
        "operator": v.context.agent.operator,
        "flags": v.context.flags,
        "verdict": v.context.verdict_id,
        "evaluated_at": v.context.evaluated_at,
        // What signatures are checked against: a mismatch here explains many failures.
        "request": {
            "method": req.method,
            "target_uri": req.target_uri(),
            "user_agent": v.context.agent.software,
        },
        "signatures": signatures,
        "credentials": v.findings,
        "notes": notes,
    })
}

fn summary(v: &Verdict) -> String {
    if let Some(c) = v.context.conflicts.first() {
        return format!("Credentials contradict each other: {c}.");
    }
    if let Some(f) = v.findings.iter().find(|f| !f.is_valid()) {
        return format!(
            "A {} credential was found but not accepted: {}.",
            f.scheme,
            f.reason().unwrap_or("no reason given")
        );
    }
    let valid: Vec<&Finding> = v.findings.iter().filter(|f| f.is_valid()).collect();
    if !valid.is_empty() {
        let operator = v.context.agent.operator.as_deref();
        let level = v.context.assurance.level();
        return format!(
            "Verified: {}, at assurance {level}.",
            operator.unwrap_or("the operator is not named")
        );
    }
    if v.context.flags.is_empty() {
        "No agent credential was verified on this request.".into()
    } else {
        "The User-Agent names a known AI agent, but no credential on the request proves it.".into()
    }
}

/// What is on the request, including what no scheme looked at: those cases produce no
/// finding, so without a note they would look like "nothing was sent".
fn found(req: &RequestView, v: &Verdict) -> (Vec<Value>, Vec<String>) {
    let mut signatures = Vec::new();
    let mut notes = Vec::new();
    match (
        req.has_header("signature-input"),
        req.has_header("signature"),
    ) {
        (true, true) => match parse_signatures(req) {
            Ok(entries) => {
                for e in entries {
                    let p = &e.params;
                    if p.tag.as_deref() != Some(WEB_BOT_AUTH_TAG) {
                        notes.push(format!(
                            "Signature {:?} was not checked: its tag is {}, and only {WEB_BOT_AUTH_TAG:?} is supported.",
                            e.label,
                            p.tag.as_ref().map_or("missing".into(), |t| format!("{t:?}")),
                        ));
                    }
                    signatures.push(json!({
                        "label": e.label,
                        "tag": p.tag,
                        "keyid": p.keyid,
                        "alg": p.alg,
                        "created": p.created,
                        "expires": p.expires,
                        "covers": e.components.iter().map(|c| c.identifier()).collect::<Vec<_>>(),
                    }));
                }
            }
            Err(e) => notes.push(format!("The signature headers could not be read: {e}.")),
        },
        (true, false) => {
            notes.push("Signature-Input was sent without Signature; both are needed.".into())
        }
        (false, true) => {
            notes.push("Signature was sent without Signature-Input; both are needed.".into())
        }
        (false, false) if req.has_header("signature-agent") => {
            notes.push("Signature-Agent was sent, but the request is not signed.".into())
        }
        (false, false) => {}
    }
    if req.has_header("authorization")
        && !v
            .findings
            .iter()
            .any(|f| f.scheme.starts_with("mcp-oauth@"))
    {
        notes.push(
            "Authorization was not checked: only bearer tokens are, and only when this server has an MCP OAuth configuration.".into(),
        );
    }
    if v.findings
        .iter()
        .any(|f| f.is_valid() && f.key_trust == Some(KeyTrust::InBand))
    {
        notes.push(
            "The key was found only in the operator's own directory, not pinned or on a trust list, so assurance stops at 1.".into(),
        );
    }
    (signatures, notes)
}
