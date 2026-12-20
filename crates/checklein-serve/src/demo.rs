//! `checklein demo`: the whole forward-auth path in one process, with nothing to install.
//!
//! Starts three pieces on ephemeral loopback ports and in memory:
//!
//! - the real forward-auth server ([`crate::start`]), trusting only the published
//!   RFC 9421 test key;
//! - a tiny app that answers with the request headers it received;
//! - a proxy, played in-process the way nginx `auth_request` is configured in
//!   `deploy/`: ask `/check`, stop on a non-2xx answer, otherwise replace any
//!   `Checklein-*` headers from the client with Checklein's and forward to the app.
//!
//! Then it sends the four demo cases (spoofed, signed, replayed, forged) and reports
//! what the app received for each. Demo only: the test key's private half is public.

use std::io;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use checklein_core::keys::{EntryStatus, Jwk, TrustEntry, TrustList};
use checklein_core::{Checklein, StaticResolver};

use crate::selftest::{TEST_OPERATOR, agent, get, signed_test_headers};
use crate::{Running, ServeConfig, start};

/// Public half of the RFC 9421 Appendix B.1.4 test key.
const TEST_KEY_X: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
/// Header name/value pairs, in order.
type Headers = Vec<(String, String)>;

/// The host the demo requests are for (never resolved: the proxy is in-process).
pub const DEMO_HOST: &str = "demo.example";

/// One demo request and what came of it.
#[derive(Debug, Clone)]
pub struct Step {
    pub title: &'static str,
    /// What should happen, in words.
    pub expect: &'static str,
    /// Status the proxy answered the client with.
    pub status: u16,
    /// `Checklein-*` headers the app received; `None` when the proxy blocked the request.
    pub app_saw: Option<Headers>,
    /// Whether the outcome matched `expect`.
    pub ok: bool,
}

impl Step {
    fn values(&self, name: &str) -> Vec<&str> {
        self.app_saw
            .iter()
            .flatten()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Trust list with one entry: the test operator and the test key.
fn test_trust_list() -> TrustList {
    TrustList {
        list: "checklein-demo".into(),
        version: "1".into(),
        previous: None,
        issued_at: None,
        expires_at: None,
        entries: vec![TrustEntry {
            operator: TEST_OPERATOR.into(),
            display_name: Some("Demo agent (public RFC 9421 test key)".into()),
            schemes: vec!["web-bot-auth".into()],
            keys: vec![Jwk {
                kty: "OKP".into(),
                crv: "Ed25519".into(),
                x: TEST_KEY_X.into(),
                kid: None,
            }],
            status: EntryStatus::Active,
        }],
    }
}

/// Echo app: answers every request with its headers, one `name: value` per line.
struct EchoApp {
    addr: std::net::SocketAddr,
    server: Arc<tiny_http::Server>,
    thread: JoinHandle<()>,
}

impl EchoApp {
    fn start() -> io::Result<Self> {
        let server = tiny_http::Server::http("127.0.0.1:0").map_err(io::Error::other)?;
        let addr = server
            .server_addr()
            .to_ip()
            .ok_or_else(|| io::Error::other("not an IP listener"))?;
        let server = Arc::new(server);
        let srv = server.clone();
        let thread = thread::spawn(move || {
            while let Ok(req) = srv.recv() {
                let body: String = req
                    .headers()
                    .iter()
                    .map(|h| format!("{}: {}\n", h.field.as_str().as_str(), h.value.as_str()))
                    .collect();
                let _ = req.respond(tiny_http::Response::from_string(body));
            }
        });
        Ok(EchoApp {
            addr,
            server,
            thread,
        })
    }

    fn shutdown(self) {
        self.server.unblock();
        let _ = self.thread.join();
    }
}

fn is_checklein(name: &str) -> bool {
    name.len() > 10 && name.is_char_boundary(10) && name[..10].eq_ignore_ascii_case("checklein-")
}

/// `checklein-decision` -> `Checklein-Decision`, for display.
fn canonical(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(c) => {
                    c.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Plays the proxy for one client request: forward-auth first, then the app.
fn through_proxy(
    auth: &str,
    app: &str,
    client: &[(String, String)],
) -> Result<(u16, Option<Headers>), String> {
    let agent = agent();
    let mut to_auth = client.to_vec();
    to_auth.extend([
        ("X-Forwarded-Method".to_string(), "GET".to_string()),
        ("X-Forwarded-Proto".to_string(), "https".to_string()),
        ("X-Forwarded-Host".to_string(), DEMO_HOST.to_string()),
        ("X-Forwarded-Uri".to_string(), "/".to_string()),
    ]);
    let verdict = get(&agent, &format!("{auth}/check"), &to_auth)?;
    if !(200..300).contains(&verdict.status) {
        return Ok((verdict.status, None));
    }
    // Never pass a client's Checklein-* headers upstream: only Checklein's own.
    let mut upstream: Headers = client
        .iter()
        .filter(|(n, _)| !is_checklein(n))
        .cloned()
        .collect();
    upstream.extend(
        verdict
            .headers
            .iter()
            .filter(|(n, _)| is_checklein(n))
            .cloned(),
    );
    let reply = get(&agent, &format!("{app}/"), &upstream)?;
    let saw = reply
        .body
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| is_checklein(n.trim()))
        .map(|(n, v)| (canonical(n.trim()), v.trim().to_string()))
        .collect();
    Ok((reply.status, Some(saw)))
}

/// Key resolver for the demo: trusts the test operator and nothing else.
pub fn resolver() -> Result<StaticResolver, String> {
    let mut resolver = StaticResolver::new();
    resolver
        .load_trust_list(&test_trust_list())
        .map_err(|e| e.to_string())?;
    Ok(resolver)
}

/// Runs the four demo cases end to end against `ck`, a verifier built on
/// [`resolver`] with the Web Bot Auth adapter. Fails only if the pieces can't
/// start or talk to each other.
pub fn run(ck: Checklein) -> Result<Vec<Step>, String> {
    let serve: Running = start(
        Arc::new(ck),
        ServeConfig {
            listen: "127.0.0.1:0".into(),
            workers: 2,
            access_log: false,
            ..ServeConfig::default()
        },
    )
    .map_err(|e| format!("starting forward-auth server: {e}"))?;
    let app = match EchoApp::start() {
        Ok(app) => app,
        Err(e) => {
            serve.shutdown();
            return Err(format!("starting echo app: {e}"));
        }
    };
    let (auth_url, app_url) = (
        format!("http://{}", serve.addr),
        format!("http://{}", app.addr),
    );
    let result = steps(&auth_url, &app_url);
    app.shutdown();
    serve.shutdown();
    result
}

fn steps(auth: &str, app: &str) -> Result<Vec<Step>, String> {
    let h = |pairs: &[(&str, &str)]| -> Headers {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    };
    let signed = signed_test_headers(DEMO_HOST);
    let cases: [(&str, &str, Headers); 4] = [
        (
            "Claims to be ChatGPT, no signature",
            "reaches the app at assurance 0, flagged unverified_agent_claim",
            h(&[("User-Agent", "Mozilla/5.0 (compatible; ChatGPT-User/1.0)")]),
        ),
        (
            "Signed by a trusted agent operator",
            "allowed at assurance 2, with the operator named",
            signed.clone(),
        ),
        (
            "The same signed request, replayed",
            "not allowed: challenged or blocked",
            signed,
        ),
        (
            "Client forges Checklein headers",
            "the app sees Checklein's values (assurance 0), never the forged ones",
            h(&[
                ("Checklein-Assurance", "4"),
                ("Checklein-Operator", "https://forged.example"),
                ("Checklein-Decision", "allow"),
            ]),
        ),
    ];
    let mut out = Vec::new();
    for (i, (title, expect, headers)) in cases.into_iter().enumerate() {
        let (status, app_saw) = through_proxy(auth, app, &headers)?;
        let mut step = Step {
            title,
            expect,
            status,
            app_saw,
            ok: false,
        };
        step.ok = match i {
            0 => {
                step.values("checklein-assurance") == ["0"]
                    && step
                        .values("checklein-flags")
                        .iter()
                        .any(|f| f.contains("unverified_agent_claim"))
            }
            1 => {
                step.values("checklein-decision") == ["allow"]
                    && step.values("checklein-assurance") == ["2"]
                    && step.values("checklein-operator") == [TEST_OPERATOR]
            }
            2 => step.app_saw.is_none() || step.values("checklein-decision") == ["challenge"],
            _ => {
                step.values("checklein-assurance") == ["0"]
                    && step.values("checklein-decision") != ["allow"]
                    && !step
                        .values("checklein-operator")
                        .iter()
                        .any(|o| o.contains("forged.example"))
            }
        };
        out.push(step);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checklein_header_names() {
        assert!(is_checklein("Checklein-Decision"));
        assert!(is_checklein("checklein-flags"));
        assert!(!is_checklein("checklein-"));
        assert!(!is_checklein("X-Checklein-Decision"));
        assert!(!is_checklein("checkleiñ-x"));
        assert!(!is_checklein("é"));
    }

    #[test]
    fn canonical_names() {
        assert_eq!(canonical("checklein-decision"), "Checklein-Decision");
        assert_eq!(canonical("CHECKLEIN-FLAGS"), "Checklein-Flags");
    }
}
