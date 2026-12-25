//! Forward-auth server: lets an existing reverse proxy ask Checklein about each request.
//!
//! Works with nginx `auth_request`, Traefik `ForwardAuth` and Caddy `forward_auth`.
//! The proxy sends the original request's headers plus forwarding headers describing
//! its method, host and URI; Checklein answers:
//!
//! - **200** to let the request through, with `Checklein-*` headers the proxy can
//!   copy upstream (decision, assurance, operator, flags, verdict id)
//! - **403** when the decision is `deny`, or is listed in `deny_on`
//!
//! `rate_limit`, `challenge` and `pass` answer 200 by default: Checklein reports, the
//! proxy and your existing bot defenses act on `Checklein-Decision`. Checklein never
//! makes a site less protected than it was.
//!
//! **Security:** forwarding headers are trusted. Listen only where the proxy, and
//! nothing else, can reach (the default is 127.0.0.1), and set [`Forwarded`] to the
//! header set your proxy writes: proxies pass the client's other headers through.

pub mod demo;
pub mod inspect;
pub mod selftest;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use checklein_core::{Checklein, Decision, RequestView};

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub listen: String,
    pub workers: usize,
    /// Decisions answered with 403 in addition to `deny`.
    pub deny_on: Vec<Decision>,
    /// Print one access-log line per request to stderr.
    pub access_log: bool,
    /// OAuth Protected Resource Metadata URL (RFC 9728). When set, `step_up` and
    /// invalid bearer tokens answer `401` with a `WWW-Authenticate` header pointing
    /// OAuth/MCP clients to it.
    pub resource_metadata: Option<String>,
    /// Diagnose requests sent here instead of answering a proxy (see [`inspect`]).
    /// Such a server must never be used for forward-auth.
    pub inspect: bool,
    /// Which headers the proxy writes to describe the original request.
    pub forwarded: Forwarded,
}

impl Default for ServeConfig {
    fn default() -> Self {
        ServeConfig {
            listen: "127.0.0.1:8787".into(),
            workers: 4,
            deny_on: Vec::new(),
            access_log: true,
            resource_metadata: None,
            inspect: false,
            forwarded: Forwarded::default(),
        }
    }
}

/// Headers describing the hop to Checklein, never part of the original request.
fn is_forwarding_header(name: &str) -> bool {
    name.starts_with("x-forwarded-")
        || name.starts_with("x-original-")
        || name.starts_with("proxy-")
        || matches!(
            name,
            "host"
                | "x-real-ip"
                // ingress-nginx, on the auth subrequest
                | "x-sent-from"
                | "x-auth-request-redirect"
                | "forwarded"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "te"
                | "trailer"
                | "upgrade"
                | "content-length"
        )
}

fn first_value(v: &str) -> &str {
    v.split(',').next().unwrap_or("").trim()
}

/// Rebuilds the original request from what the proxy forwarded.
///
/// Which headers describe the original request.
///
/// Each proxy writes one set and passes every other header through from the client
/// untouched. Reading a header the proxy does not write would let the client choose
/// the method, host or path a signature is checked against (for example to replay a
/// signature made for another site), so exactly one set is read and the others are
/// ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Forwarded {
    /// `X-Forwarded-Method`, `-Proto`, `-Host` and `-Uri`, all required: Traefik
    /// `ForwardAuth`, Caddy `forward_auth`, and nginx `auth_request` set up as in
    /// `deploy/nginx` (which sets all four).
    #[default]
    XForwarded,
    /// `X-Original-URL` (absolute) and `X-Original-Method`: Kubernetes ingress-nginx
    /// with the `auth-url` annotation.
    XOriginalUrl,
    /// No extra headers: the auth call itself has the original method and `Host`, and
    /// the original path after [`EXT_AUTHZ_PREFIX`]. Gateway API `ExternalAuth` filter
    /// with `protocol: HTTP`. The scheme is never sent and the query may be dropped, so
    /// signatures covering them are refused.
    ExtAuthz,
}

/// The path prefix an `ext-authz` gateway puts before the original path. Requiring it
/// also keeps a client's own `/healthz` from being answered as Checklein's.
pub const EXT_AUTHZ_PREFIX: &str = "/check";

impl Forwarded {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "x-forwarded" => Some(Forwarded::XForwarded),
            "x-original-url" => Some(Forwarded::XOriginalUrl),
            "ext-authz" => Some(Forwarded::ExtAuthz),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Forwarded::XForwarded => "x-forwarded",
            Forwarded::XOriginalUrl => "x-original-url",
            Forwarded::ExtAuthz => "ext-authz",
        }
    }
}

/// Rebuilds the request the proxy received from what `mode` names: headers, or for
/// `ExtAuthz` the `method` and `target` of the auth call itself. Fails if anything is
/// missing or malformed, so a proxy set up for another mode is refused rather than
/// verified against client-supplied values.
pub fn reconstruct(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    mode: Forwarded,
) -> Result<RequestView, String> {
    let get = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| first_value(v).to_string())
            .filter(|v| !v.is_empty())
    };
    let need = |name: &str| {
        get(name).ok_or_else(|| {
            format!(
                "missing {name} (serve reads {} headers; see --forwarded)",
                mode.as_str()
            )
        })
    };
    let (method, scheme, authority, target) = match mode {
        Forwarded::XForwarded => (
            need("X-Forwarded-Method")?,
            need("X-Forwarded-Proto")?,
            need("X-Forwarded-Host")?,
            need("X-Forwarded-Uri")?,
        ),
        Forwarded::XOriginalUrl => {
            let url = need("X-Original-URL")?;
            let (scheme, rest) = url
                .split_once("://")
                .ok_or_else(|| format!("X-Original-URL must be absolute, got {url:?}"))?;
            let split = rest.find(['/', '?']).unwrap_or(rest.len());
            let (authority, target) = rest.split_at(split);
            let target = match target {
                "" => "/".to_string(),
                t if t.starts_with('?') => format!("/{t}"),
                t => t.to_string(),
            };
            (
                need("X-Original-Method")?,
                scheme.to_string(),
                authority.to_string(),
                target,
            )
        }
        Forwarded::ExtAuthz => {
            let original = match target.strip_prefix(EXT_AUTHZ_PREFIX) {
                Some("") => "/",
                Some(p) if p.starts_with('/') => p,
                _ => {
                    return Err(format!(
                        "path is not {EXT_AUTHZ_PREFIX}<original path>, got {target:?} (serve reads ext-authz calls; see --forwarded)"
                    ));
                }
            };
            let mut hosts = headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("host"));
            let (Some((_, host)), None) = (hosts.next(), hosts.next()) else {
                return Err("expected exactly one Host header".into());
            };
            (
                method.to_string(),
                String::new(),
                host.trim().to_string(),
                original.to_string(),
            )
        }
    };
    let ext_authz = mode == Forwarded::ExtAuthz;
    let scheme = scheme.to_ascii_lowercase();
    if !ext_authz && scheme != "http" && scheme != "https" {
        return Err(format!(
            "forwarded scheme must be http or https, got {scheme:?}"
        ));
    }
    if authority.is_empty() || authority.contains(['@', '/', '\\', ' ', '#', ',']) {
        return Err(format!(
            "forwarded host is not a host[:port]: {authority:?}"
        ));
    }
    if !target.starts_with('/') || target.contains('#') {
        return Err(format!("forwarded URI must be origin-form, got {target:?}"));
    }
    let mut req = RequestView::new(&method, &scheme, &authority, &target);
    if ext_authz {
        req = req.with_incomplete_target();
    }
    if req.authority.is_empty() || req.authority.starts_with(':') {
        return Err(format!(
            "forwarded host is not a host[:port]: {authority:?}"
        ));
    }
    for (n, v) in headers {
        let lower = n.to_ascii_lowercase();
        if !is_forwarding_header(&lower) {
            req.push_header(&lower, v);
        }
    }
    Ok(req)
}

/// What to send back to the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub fn decide(ck: &Checklein, req: &RequestView, deny_on: &[Decision]) -> Outcome {
    decide_with(ck, req, deny_on, None)
}

/// Like [`decide`], with OAuth-aware answers when `resource_metadata` is set.
pub fn decide_with(
    ck: &Checklein,
    req: &RequestView,
    deny_on: &[Decision],
    resource_metadata: Option<&str>,
) -> Outcome {
    let verdict = match ck.verify(req) {
        Ok(v) => v,
        Err(e) => {
            return Outcome {
                status: 500,
                headers: vec![],
                body: format!("{{\"error\":{}}}", serde_json::Value::String(e.to_string())),
            };
        }
    };
    let mut headers: Vec<(String, String)> = verdict
        .downstream_headers()
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect();

    let bad_bearer = verdict
        .context
        .flags
        .iter()
        .any(|f| f.starts_with("invalid_credential:mcp-oauth"));
    let body = |decision: Decision| {
        serde_json::json!({
            "decision": decision.as_str(),
            "verdict": verdict.context.verdict_id,
            "flags": verdict.context.flags,
        })
        .to_string()
    };
    let challenge = |error: Option<&str>| {
        let mut parts = Vec::new();
        if let Some(e) = error {
            parts.push(format!("error=\"{e}\""));
        }
        if let Some(url) = resource_metadata {
            parts.push(format!("resource_metadata=\"{url}\""));
        }
        if parts.is_empty() {
            "Bearer".to_string()
        } else {
            format!("Bearer {}", parts.join(", "))
        }
    };

    let d = verdict.decision;
    let (status, out_body) = if d == Decision::Deny {
        (403, body(d))
    } else if d == Decision::StepUp {
        headers.push(("www-authenticate".into(), challenge(None)));
        (401, body(d))
    } else if d == Decision::Challenge && bad_bearer && resource_metadata.is_some() {
        headers.push(("www-authenticate".into(), challenge(Some("invalid_token"))));
        (401, body(d))
    } else if deny_on.contains(&d) {
        (403, body(d))
    } else {
        (200, String::new())
    };
    Outcome {
        status,
        headers,
        body: out_body,
    }
}

fn header_pairs(req: &tiny_http::Request) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .map(|h| {
            (
                h.field.as_str().as_str().to_string(),
                h.value.as_str().to_string(),
            )
        })
        .collect()
}

fn respond(req: tiny_http::Request, out: &Outcome) {
    let mut resp = tiny_http::Response::from_string(out.body.clone()).with_status_code(out.status);
    for (n, v) in &out.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(n.as_bytes(), v.as_bytes()) {
            resp = resp.with_header(h);
        }
    }
    if !out.body.is_empty()
        && let Ok(h) = tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..])
    {
        resp = resp.with_header(h);
    }
    let _ = req.respond(resp);
}

fn handle(ck: &Checklein, cfg: &ServeConfig, req: tiny_http::Request) {
    let path = req.url().split('?').next().unwrap_or("/");
    if path == "/healthz" {
        let _ = req.respond(tiny_http::Response::from_string("ok"));
        return;
    }
    if cfg.inspect {
        let out = inspect::inspect(ck, req.method().as_str(), req.url(), &header_pairs(&req));
        if cfg.access_log {
            // Path only: agents under test may put anything in a query string.
            eprintln!("inspect {} {path} -> {}", req.method(), out.status);
        }
        respond(req, &out);
        return;
    }
    let view = reconstruct(
        req.method().as_str(),
        req.url(),
        &header_pairs(&req),
        cfg.forwarded,
    );
    let out = match view {
        Ok(view) => {
            let out = decide_with(ck, &view, &cfg.deny_on, cfg.resource_metadata.as_deref());
            if cfg.access_log {
                let h = |name: &str| {
                    out.headers
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("-")
                };
                eprintln!(
                    "{} {} {}{} -> {} decision={} assurance={} operator={} flags={}",
                    h("checklein-verdict"),
                    view.method,
                    view.authority,
                    view.request_target(),
                    out.status,
                    h("checklein-decision"),
                    h("checklein-assurance"),
                    h("checklein-operator"),
                    h("checklein-flags"),
                );
            }
            out
        }
        Err(e) => {
            if cfg.access_log {
                eprintln!("- {} {path} -> 400 {e}", req.method());
            }
            Outcome {
                status: 400,
                headers: vec![],
                body: format!("{{\"error\":{}}}", serde_json::Value::String(e)),
            }
        }
    };
    respond(req, &out);
}

/// A running server: its bound address and worker threads.
pub struct Running {
    pub addr: SocketAddr,
    server: Arc<tiny_http::Server>,
    workers: Vec<JoinHandle<()>>,
}

impl Running {
    /// Blocks until the server stops.
    pub fn join(self) {
        for w in self.workers {
            let _ = w.join();
        }
    }

    /// Stops accepting requests and waits for workers to finish.
    pub fn shutdown(self) {
        for _ in &self.workers {
            self.server.unblock();
        }
        self.join();
    }
}

/// Binds and starts worker threads. Use `listen = "127.0.0.1:0"` for an ephemeral port.
pub fn start(ck: Arc<Checklein>, cfg: ServeConfig) -> io::Result<Running> {
    let server = tiny_http::Server::http(&cfg.listen).map_err(io::Error::other)?;
    let addr = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| io::Error::other("not an IP listener"))?;
    let server = Arc::new(server);
    let cfg = Arc::new(cfg);
    let workers = (0..cfg.workers.max(1))
        .map(|_| {
            let (server, ck, cfg) = (server.clone(), ck.clone(), cfg.clone());
            thread::spawn(move || {
                while let Ok(req) = server.recv() {
                    // A bug in one request must never take a worker down: isolate panics.
                    // The connection of a panicking request is dropped; the worker lives on.
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle(&ck, &cfg, req);
                    }));
                    if outcome.is_err() && cfg.access_log {
                        eprintln!("checklein: request handler panicked; request dropped");
                    }
                }
            })
        })
        .collect();
    Ok(Running {
        addr,
        server,
        workers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    const XF: Forwarded = Forwarded::XForwarded;
    const XO: Forwarded = Forwarded::XOriginalUrl;
    const EA: Forwarded = Forwarded::ExtAuthz;

    /// The header modes ignore the auth call's own method and path.
    fn reconstruct(headers: &[(String, String)], mode: Forwarded) -> Result<RequestView, String> {
        super::reconstruct("GET", "/check", headers, mode)
    }

    #[test]
    fn reconstructs_ext_authz_style() {
        let headers = h(&[
            ("Host", "Shop.Example:8443"),
            ("User-Agent", "x"),
            // Never written by the gateway in this mode, so never read.
            ("X-Forwarded-Host", "victim.example"),
            ("X-Original-URL", "https://victim.example/"),
        ]);
        let r = super::reconstruct("POST", "/check/cart/1", &headers, EA).unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.authority, "shop.example:8443");
        assert_eq!(r.path, "/cart/1");
        assert!(r.target_incomplete());
        assert_eq!(r.headers().len(), 1, "{:?}", r.headers());
        for (target, path) in [
            ("/check", "/"),
            ("/check/", "/"),
            ("/check/check", "/check"),
        ] {
            let r = super::reconstruct("GET", target, &headers, EA).unwrap();
            assert_eq!(r.path, path);
        }
    }

    #[test]
    fn ext_authz_refuses_other_paths_and_ambiguous_hosts() {
        let host = h(&[("Host", "a.example")]);
        for target in ["/", "/cart", "/checkout", "*", "", "http://a.example/check"] {
            assert!(
                super::reconstruct("GET", target, &host, EA).is_err(),
                "{target}"
            );
        }
        for headers in [
            h(&[]),
            h(&[("Host", "")]),
            h(&[("Host", "a.example, b.example")]),
            h(&[("Host", "a.example"), ("Host", "b.example")]),
        ] {
            assert!(super::reconstruct("GET", "/check/", &headers, EA).is_err());
        }
    }

    #[test]
    fn reconstructs_traefik_style() {
        let r = reconstruct(
            &h(&[
                ("Host", "checklein:8787"),
                ("X-Forwarded-Method", "POST"),
                ("X-Forwarded-Proto", "https"),
                ("X-Forwarded-Host", "Shop.Example"),
                ("X-Forwarded-Uri", "/cart?id=1"),
                ("X-Forwarded-For", "203.0.113.9"),
                ("Signature-Agent", "agent1=\"https://op.example\""),
            ]),
            XF,
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.authority, "shop.example");
        assert_eq!(r.target_uri(), "https://shop.example/cart?id=1");
        assert_eq!(
            r.headers().len(),
            1,
            "only the original request's headers survive"
        );
    }

    /// What Kubernetes ingress-nginx sends for `auth-url` (observed on 1.15): Host is
    /// the auth service, the original request is in X-Original-URL / -Method.
    #[test]
    fn reconstructs_ingress_nginx_style() {
        let r = reconstruct(
            &h(&[
                ("Host", "checklein.checklein.svc.cluster.local"),
                ("X-Original-URL", "https://Shop.Example:8443/articles/1?x=2"),
                ("X-Original-Method", "GET"),
                ("X-Sent-From", "nginx-ingress-controller"),
                ("X-Forwarded-For", "203.0.113.9"),
            ]),
            XO,
        )
        .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.authority, "shop.example:8443");
        assert_eq!(r.target_uri(), "https://shop.example:8443/articles/1?x=2");
        assert!(r.headers().is_empty(), "{:?}", r.headers());
        let bare = reconstruct(
            &h(&[
                ("X-Original-URL", "http://shop.example"),
                ("X-Original-Method", "HEAD"),
            ]),
            XO,
        )
        .unwrap();
        assert_eq!(bare.target_uri(), "http://shop.example/");
    }

    /// The headers of the mode not in use come from the client: never read them.
    #[test]
    fn ignores_the_other_modes_headers() {
        let forged = [
            ("X-Forwarded-Method", "DELETE"),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "victim.example"),
            ("X-Forwarded-Uri", "/forged"),
        ];
        let mut ingress = h(&[
            ("Host", "checklein:8787"),
            ("X-Original-URL", "http://shop.example/real"),
            ("X-Original-Method", "GET"),
        ]);
        ingress.extend(h(&forged));
        let r = reconstruct(&ingress, XO).unwrap();
        assert_eq!(r.target_uri(), "http://shop.example/real");
        assert_eq!(r.method, "GET");

        let mut traefik = h(&forged);
        traefik.extend(h(&[
            ("X-Original-URL", "https://evil.example/x"),
            ("X-Original-Method", "PUT"),
        ]));
        let r = reconstruct(&traefik, XF).unwrap();
        assert_eq!(r.target_uri(), "https://victim.example/forged");
        assert_eq!(r.method, "DELETE");
    }

    #[test]
    fn missing_headers_are_refused_not_guessed() {
        // The old nginx example: Host plus X-Original-URI. Host may be the auth
        // service or client-chosen, so it is never used.
        let nginx_old = h(&[
            ("Host", "site.example"),
            ("X-Original-Method", "GET"),
            ("X-Original-URI", "/articles/1"),
        ]);
        let e = reconstruct(&nginx_old, XF).unwrap_err();
        assert!(e.contains("X-Forwarded-Method"), "{e}");
        assert!(reconstruct(&nginx_old, XO).is_err());
        let no_proto = h(&[
            ("X-Forwarded-Method", "GET"),
            ("X-Forwarded-Host", "a"),
            ("X-Forwarded-Uri", "/"),
        ]);
        assert!(reconstruct(&no_proto, XF).is_err());
    }

    #[test]
    fn rejects_malformed_values() {
        let xf = |proto: &str, host: &str, uri: &str| {
            reconstruct(
                &h(&[
                    ("X-Forwarded-Method", "GET"),
                    ("X-Forwarded-Proto", proto),
                    ("X-Forwarded-Host", host),
                    ("X-Forwarded-Uri", uri),
                ]),
                XF,
            )
        };
        assert!(xf("https", "a", "/").is_ok());
        assert!(xf("https", "a", "http://evil/").is_err());
        assert!(xf("ftp", "a", "/").is_err());
        assert!(xf("https", "user@a", "/").is_err());
        assert!(xf("https", "a/b", "/").is_err());
        assert!(xf("https", "a", "/x#frag").is_err());
        assert!(
            xf("https", ":443", "/").is_err(),
            "empty once the port is dropped"
        );
        assert!(xf("http", ":8080", "/").is_err());
        let xo = |url: &str| {
            reconstruct(
                &h(&[("X-Original-URL", url), ("X-Original-Method", "GET")]),
                XO,
            )
        };
        assert!(xo("/relative").is_err());
        assert!(xo("javascript://a/").is_err());
        assert!(xo("https:///no-host").is_err());
        assert!(xo("https://u:p@a/").is_err());
    }

    #[test]
    fn forwarded_mode_names_round_trip() {
        for m in [XF, XO, EA] {
            assert_eq!(Forwarded::parse(m.as_str()), Some(m));
        }
        assert_eq!(Forwarded::parse("auto"), None);
    }
}
