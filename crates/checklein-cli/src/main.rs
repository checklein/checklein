//! `checklein`: verify agent requests, serve forward-auth, run conformance vectors,
//! manage receipts.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use checklein_core::ThresholdPolicy;
use checklein_core::encoding::{b64url_decode, hex, hex_decode, sha256_label};
use checklein_core::keys::{Jwk, Jwks, TrustList};
use checklein_core::receipt::{ReceiptChain, verify_chain, verify_checkpoints};
use checklein_core::{Checklein, Decision, FixedClock, RequestView, StaticResolver};
use checklein_fetch::{DirectoryFetcher, FetchConfig, FetchingResolver};
use checklein_mcp::{JsonFetcher, McpConfig, McpOAuth};
use checklein_serve::ServeConfig;
use checklein_webbotauth::WebBotAuth;
use checklein_webbotauth::vectors::{Vector, run};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "checklein",
    version,
    about = "Open-source verifier for AI agent traffic"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Options shared by `verify` and `serve`: where keys come from and where receipts go.
#[derive(Args)]
struct VerifierArgs {
    /// Trust list: a signed list (`.jws`, verified against --trust-list-key) or an
    /// unsigned JSON file. Repeatable; earlier lists take precedence.
    #[arg(long = "trust-list")]
    trust_lists: Vec<PathBuf>,
    /// Publisher key (base64url Ed25519) that signed trust lists must verify against. Repeatable.
    #[arg(long = "trust-list-key")]
    trust_list_keys: Vec<String>,
    /// Refuse unsigned trust lists.
    #[arg(long)]
    require_signed_trust_lists: bool,
    /// Pre-fetched operator key directory: OPERATOR=jwks.json. Keys found only here stay at L1.
    #[arg(long = "directory")]
    directories: Vec<String>,
    /// Pinned key: OPERATOR=jwk.json.
    #[arg(long = "pin")]
    pins: Vec<String>,
    /// Fetch unknown operators' key directories live (HTTPS, public addresses only).
    /// Keys found this way stay at L1.
    #[arg(long)]
    fetch: bool,
    /// Append a signed receipt to this log (one JWS per line). Needs --receipt-key.
    #[arg(long, requires = "receipt_key")]
    receipts: Option<PathBuf>,
    /// File holding the 32-byte receipt-signing seed as hex (see `keygen`).
    #[arg(long)]
    receipt_key: Option<PathBuf>,
    /// Append signed checkpoints here (keep it on other storage than the receipt log),
    /// so a log cut short can be detected. Needs --receipts.
    #[arg(long, requires = "receipts")]
    checkpoints: Option<PathBuf>,
    /// Write a checkpoint every N receipts.
    #[arg(long, default_value_t = 100)]
    checkpoint_every: u64,
    /// Relying-party identifier recorded in receipts.
    #[arg(long, default_value = "urn:checklein:local")]
    rp: String,
    /// MCP OAuth config (JSON): resource identifiers, trusted issuers, subject key.
    /// Enables verification of `Authorization: Bearer` access tokens.
    #[arg(long = "mcp-config")]
    mcp_config: Option<PathBuf>,
    /// Require a user-delegated token (assurance 3); weaker requests get step_up (401 in serve).
    #[arg(long)]
    require_delegation: bool,
}

#[derive(Subcommand)]
enum TrustListCmd {
    /// Sign a trust list JSON file with a publisher key; prints the signed list (JWS).
    Sign {
        list: PathBuf,
        /// Publisher seed file (hex), as written by `keygen`.
        #[arg(long)]
        key: PathBuf,
        /// Validity from now, in days (sets issued_at and expires_at).
        #[arg(long, default_value_t = 7)]
        valid_days: i64,
    },
    /// Verify a signed trust list and print a summary.
    Verify {
        list: PathBuf,
        /// Publisher public key (base64url), repeatable.
        #[arg(long = "publisher-key", required = true)]
        publisher_keys: Vec<String>,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify a raw HTTP/1.1 request (file path, or - for stdin) and print the verdict as JSON.
    Verify {
        request: String,
        /// Verification time (Unix seconds). Defaults to now.
        #[arg(long)]
        now: Option<i64>,
        /// Scheme the request arrived over.
        #[arg(long, default_value = "https")]
        scheme: String,
        #[command(flatten)]
        verifier: VerifierArgs,
    },
    /// Run a forward-auth server for nginx auth_request, Traefik ForwardAuth or Caddy forward_auth.
    ///
    /// Answers 200 (with Checklein-* headers) or 403. Forwarding headers are trusted:
    /// listen only where your proxy, and nothing else, can reach.
    Serve {
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,
        /// Worker threads.
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Also answer 403 for these decisions (repeatable): challenge, rate-limit, pass, step-up.
        #[arg(long = "deny-on")]
        deny_on: Vec<String>,
        /// Disable the per-request access log on stderr.
        #[arg(long)]
        quiet: bool,
        /// OAuth Protected Resource Metadata URL (RFC 9728) advertised in 401 responses.
        #[arg(long)]
        resource_metadata: Option<String>,
        /// Which headers your proxy writes to describe the original request; all
        /// others are ignored, because proxies pass the client's headers through.
        /// `x-forwarded`: X-Forwarded-Method, -Proto, -Host and -Uri (Traefik, Caddy,
        /// nginx as in deploy/nginx). `x-original-url`: X-Original-URL and
        /// X-Original-Method (Kubernetes ingress-nginx `auth-url`). `ext-authz`: the
        /// auth call's own method, Host and path after /check (Gateway API
        /// `ExternalAuth` filter over HTTP).
        #[arg(long, default_value = "x-forwarded", value_parser = ["x-forwarded", "x-original-url", "ext-authz"])]
        forwarded: String,
        /// Diagnose requests instead: answer each one with JSON saying which agent
        /// credentials it carries, what verified and why not. Always answers 200, so
        /// never point a proxy's forward-auth at it (such calls are refused with 403).
        #[arg(
            long,
            conflicts_with_all = ["deny_on", "resource_metadata", "receipts", "receipt_key"]
        )]
        inspect: bool,
        #[command(flatten)]
        verifier: VerifierArgs,
    },
    /// Check a deployment: the `serve` endpoint directly, and/or the full path through
    /// your proxy to an endpoint that echoes request headers (for example traefik/whoami).
    ///
    /// Sends a spoofed agent, a request signed with the public RFC 9421 test key, a replay
    /// and forged Checklein-* headers. Exits non-zero if any check fails.
    Selftest {
        /// The `checklein serve` base URL. Default: http://127.0.0.1:8787 (when --via is absent).
        #[arg(long)]
        serve: Option<String>,
        /// A URL behind your proxy whose response echoes the request headers.
        #[arg(long)]
        via: Option<String>,
        /// Host the serve checks pretend the request was for.
        #[arg(long, default_value = "selftest.example")]
        host: String,
    },
    /// Print Web Bot Auth headers for a request to <HOST[:PORT]>, signed now with the
    /// published RFC 9421 test key (operator https://signature-agent.test).
    ///
    /// Demo and testing only: that private key is public, so never trust it in production.
    /// The output is one `Name: value` line per header, for `curl -H @file`. Valid for
    /// 60 seconds, and only once where replay protection is on.
    SignTestRequest {
        /// Host (and port) the request goes to, as the server sees it in `Host`.
        host: String,
    },
    /// See it work with nothing else installed: starts a forward-auth server, a tiny
    /// echo app and an in-process proxy on loopback, sends a spoofed agent, a signed
    /// request, a replay and forged Checklein-* headers, and prints what the app received.
    ///
    /// Trusts only the public RFC 9421 test key. Exits non-zero if any case misbehaves.
    Demo,
    /// Run every *.json conformance vector in a directory.
    Conformance { dir: PathBuf },
    /// Verify signatures and hash links of a receipt log, and its checkpoints if given.
    VerifyChain {
        log: PathBuf,
        /// Receipt-signing public key, base64url (printed by `keygen`).
        #[arg(long)]
        public_key: String,
        /// Checkpoint file written by --checkpoints: detects a log cut short.
        #[arg(long)]
        checkpoints: Option<PathBuf>,
    },
    /// Sign or verify trust lists.
    #[command(subcommand)]
    TrustList(TrustListCmd),
    /// Generate a receipt-signing key. Writes the secret seed (hex) to --out and prints the public JWK.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> ExitCode {
    match real_main(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

type Res<T> = Result<T, String>;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn public_keys(b64: &[String]) -> Res<Vec<ed25519_dalek::VerifyingKey>> {
    b64.iter()
        .map(|k| {
            let bytes: [u8; 32] = b64url_decode(k)
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| format!("key {k:?} must be 32 bytes, base64url"))?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|e| format!("key {k:?}: {e}"))
        })
        .collect()
}

/// Issuer key fetching for the MCP adapter, through the SSRF-guarded fetcher.
struct GuardedJson(DirectoryFetcher);

impl JsonFetcher for GuardedJson {
    fn get(&self, url: &str) -> Result<(Vec<u8>, std::time::Duration), String> {
        self.0.get_json(url).map_err(|e| e.to_string())
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Res<T> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn split_pair(s: &str) -> Res<(&str, PathBuf)> {
    let (op, path) = s
        .split_once('=')
        .ok_or_else(|| format!("expected OPERATOR=path, got {s:?}"))?;
    Ok((op, PathBuf::from(path)))
}

fn read_seed(path: &Path) -> Res<[u8; 32]> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    hex_decode(&text)
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| format!("{}: expected 64 hex characters", path.display()))
}

/// Accepts only what an HTTP authority can hold (`host`, `host:port`, `[v6]:port`),
/// so nothing unexpected ends up in the signature base or the printed headers.
fn check_authority(host: &str) -> Res<&str> {
    let ok = !host.is_empty()
        && host.len() <= 255
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    if ok {
        Ok(host)
    } else {
        Err(format!(
            "{host:?} is not a host[:port] (letters, digits, '.', '-', ':', '[', ']')"
        ))
    }
}

fn build(args: &VerifierArgs, now: Option<i64>) -> Res<Checklein> {
    let mut resolver = StaticResolver::new();
    for p in &args.pins {
        let (op, path) = split_pair(p)?;
        let jwk: Jwk = read_json(&path)?;
        resolver.pin(&jwk, Some(op)).map_err(|e| e.to_string())?;
    }
    let publishers = public_keys(&args.trust_list_keys)?;
    let clock_now = now.unwrap_or_else(unix_now);
    for path in &args.trust_lists {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let list: TrustList = if text.trim_start().starts_with('{') {
            if args.require_signed_trust_lists {
                return Err(format!(
                    "{}: unsigned trust list refused (--require-signed-trust-lists)",
                    path.display()
                ));
            }
            eprintln!(
                "warning: {} is an unsigned trust list; sign it with `checklein trust-list sign`",
                path.display()
            );
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
        } else {
            if publishers.is_empty() {
                return Err(format!(
                    "{}: signed trust list needs --trust-list-key",
                    path.display()
                ));
            }
            TrustList::verify_signed(&text, &publishers, clock_now, 60)
                .map_err(|e| format!("{}: {e}", path.display()))?
        };
        resolver.load_trust_list(&list).map_err(|e| e.to_string())?;
    }
    for d in &args.directories {
        let (op, path) = split_pair(d)?;
        let jwks: Jwks = read_json(&path)?;
        resolver
            .add_directory(op, &jwks)
            .map_err(|e| e.to_string())?;
    }

    let ck = if args.fetch {
        Checklein::new(FetchingResolver::new(resolver, FetchConfig::default()))
    } else {
        Checklein::new(resolver)
    };
    let mut ck = ck.adapter(WebBotAuth::default());
    if let Some(path) = &args.mcp_config {
        let cfg: McpConfig = read_json(path)?;
        let needs_fetch = cfg.issuers.iter().any(|i| i.jwks_uri.is_some());
        let mut mcp = McpOAuth::new(cfg).map_err(|e| format!("{}: {e}", path.display()))?;
        if needs_fetch {
            mcp = mcp.with_fetcher(Arc::new(GuardedJson(DirectoryFetcher::new(
                FetchConfig::default(),
            ))));
        }
        ck = ck.adapter(mcp);
    }
    if args.require_delegation {
        ck = ck.policy(ThresholdPolicy {
            require_delegation: true,
            ..ThresholdPolicy::default()
        });
    }
    if let Some(t) = now {
        ck = ck.clock(FixedClock(t));
    }
    if let (Some(log), Some(key)) = (&args.receipts, &args.receipt_key) {
        let mut chain = ReceiptChain::new(read_seed(key)?);
        if let Some(last) = fs::read_to_string(log)
            .ok()
            .and_then(|s| s.lines().last().map(str::to_string))
        {
            let count = fs::read_to_string(log)
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count() as u64)
                .unwrap_or(0);
            chain = chain.resume(sha256_label(last.trim().as_bytes()), count);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .map_err(|e| format!("{}: {e}", log.display()))?;
        chain = chain.with_sink(Box::new(file));
        if let Some(cp) = &args.checkpoints {
            let cp_file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(cp)
                .map_err(|e| format!("{}: {e}", cp.display()))?;
            chain = chain.with_checkpoints(args.checkpoint_every, Box::new(cp_file));
        }
        ck = ck.receipts(&args.rp, chain);
    }
    Ok(ck)
}

fn real_main(cli: Cli) -> Res<ExitCode> {
    match cli.cmd {
        Cmd::Verify {
            request,
            now,
            scheme,
            verifier,
        } => {
            let raw = if request == "-" {
                let mut s = String::new();
                std::io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| e.to_string())?;
                s
            } else {
                fs::read_to_string(&request).map_err(|e| format!("{request}: {e}"))?
            };
            let req = RequestView::parse_http1(&raw, &scheme).map_err(|e| e.to_string())?;
            let verdict = build(&verifier, now)?
                .verify(&req)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&verdict).map_err(|e| e.to_string())?
            );
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Serve {
            listen,
            workers,
            deny_on,
            quiet,
            resource_metadata,
            forwarded,
            inspect,
            verifier,
        } => {
            let forwarded = checklein_serve::Forwarded::parse(&forwarded)
                .ok_or_else(|| format!("unknown --forwarded {forwarded:?}"))?;
            if let Some(url) = &resource_metadata
                && (!url.starts_with("https://") || url.contains(['"', ' ', ',', '\\']))
            {
                return Err(format!(
                    "--resource-metadata must be an https URL without quotes, spaces or commas: {url:?}"
                ));
            }
            let deny_on = deny_on
                .iter()
                .map(|d| Decision::parse(d).ok_or_else(|| format!("unknown decision {d:?}")))
                .collect::<Res<Vec<_>>>()?;
            let ck = Arc::new(build(&verifier, None)?);
            let cfg = ServeConfig {
                listen,
                workers,
                deny_on,
                access_log: !quiet,
                resource_metadata,
                inspect,
                forwarded,
            };
            let running = checklein_serve::start(ck, cfg).map_err(|e| e.to_string())?;
            eprintln!(
                "checklein {} listening on http://{}",
                if inspect { "inspect" } else { "forward-auth" },
                running.addr
            );
            running.join();
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Selftest { serve, via, host } => {
            use checklein_serve::selftest::{Outcome, check_serve, check_via};
            let serve = match (&serve, &via) {
                (None, None) => Some("http://127.0.0.1:8787".to_string()),
                _ => serve,
            };
            let mut checks = Vec::new();
            if let Some(url) = &serve {
                checks.extend(check_serve(url, &host));
            }
            if let Some(url) = &via {
                checks.extend(check_via(url));
            }
            let (mut pass, mut fail, mut skip) = (0, 0, 0);
            for c in &checks {
                let tag = match c.outcome {
                    Outcome::Pass => {
                        pass += 1;
                        "PASS"
                    }
                    Outcome::Fail => {
                        fail += 1;
                        "FAIL"
                    }
                    Outcome::Skip => {
                        skip += 1;
                        "SKIP"
                    }
                };
                println!("{tag}  {}  ({})", c.name, c.detail);
            }
            println!("\n{pass} passed, {fail} failed, {skip} skipped");
            Ok(if fail == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Cmd::SignTestRequest { host } => {
            let headers = checklein_serve::selftest::signed_test_headers(check_authority(&host)?);
            for (name, value) in headers {
                println!("{name}: {value}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Demo => {
            let ck =
                Checklein::new(checklein_serve::demo::resolver()?).adapter(WebBotAuth::default());
            let steps = checklein_serve::demo::run(ck)?;
            println!(
                "Forward-auth server, echo app and proxy running in-process for {}.",
                checklein_serve::demo::DEMO_HOST
            );
            println!("Only the public RFC 9421 test key is trusted (demo only).");
            let mut failed = 0;
            for (i, step) in steps.iter().enumerate() {
                println!("\n== {}. {}", i + 1, step.title);
                match &step.app_saw {
                    None => println!("   proxy answered {}: blocked before the app", step.status),
                    Some(saw) => {
                        println!("   the app received:");
                        for (name, value) in saw {
                            println!("     {name}: {value}");
                        }
                    }
                }
                if step.ok {
                    println!("   ok: {}", step.expect);
                } else {
                    failed += 1;
                    println!("   UNEXPECTED: wanted {}", step.expect);
                }
            }
            println!(
                "\n{} of {} cases behaved as expected.",
                steps.len() - failed,
                steps.len()
            );
            Ok(if failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Cmd::Conformance { dir } => {
            let mut paths: Vec<_> = fs::read_dir(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .collect();
            paths.sort();
            let mut failed = 0;
            for path in &paths {
                // Two vector families: MCP OAuth (has `mcp_config`) and Web Bot Auth.
                let raw: serde_json::Value = read_json(path)?;
                let (name, result) = if raw.get("mcp_config").is_some() {
                    let v: checklein_mcp::vectors::Vector = serde_json::from_value(raw)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (v.name.clone(), checklein_mcp::vectors::run(&v).map(|_| ()))
                } else {
                    let v: Vector = serde_json::from_value(raw)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (v.name.clone(), run(&v).map(|_| ()))
                };
                match result {
                    Ok(()) => println!("ok    {name}"),
                    Err(e) => {
                        failed += 1;
                        println!("FAIL  {name}: {e}");
                    }
                }
            }
            println!("\n{} passed, {failed} failed", paths.len() - failed);
            Ok(if failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Cmd::TrustList(TrustListCmd::Sign {
            list,
            key,
            valid_days,
        }) => {
            let mut tl: TrustList = read_json(&list)?;
            let now = unix_now();
            tl.issued_at = Some(now);
            tl.expires_at = Some(now + valid_days.max(1) * 86_400);
            let signer = ed25519_dalek::SigningKey::from_bytes(&read_seed(&key)?);
            println!("{}", tl.sign(&signer).map_err(|e| e.to_string())?);
            Ok(ExitCode::SUCCESS)
        }

        Cmd::TrustList(TrustListCmd::Verify {
            list,
            publisher_keys,
        }) => {
            let text = fs::read_to_string(&list).map_err(|e| format!("{}: {e}", list.display()))?;
            match TrustList::verify_signed(&text, &public_keys(&publisher_keys)?, unix_now(), 60) {
                Ok(tl) => {
                    println!(
                        "ok: list {} version {}, {} entries, expires_at {}",
                        tl.list,
                        tl.version,
                        tl.entries.len(),
                        tl.expires_at.unwrap_or_default()
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("FAIL: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }

        Cmd::VerifyChain {
            log,
            public_key,
            checkpoints,
        } => {
            let pk: [u8; 32] = b64url_decode(&public_key)
                .and_then(|v| v.try_into().ok())
                .ok_or("public key must be 32 bytes, base64url")?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|e| e.to_string())?;
            let text = fs::read_to_string(&log).map_err(|e| format!("{}: {e}", log.display()))?;
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
            let result = match &checkpoints {
                None => verify_chain(&lines, &vk).map(|r| {
                    format!("ok: {} receipts, chain intact (no checkpoints given: a log cut short would not be detected)", r.len())
                }),
                Some(cp) => {
                    let cp_text = fs::read_to_string(cp).map_err(|e| format!("{}: {e}", cp.display()))?;
                    let cp_lines: Vec<&str> = cp_text.lines().filter(|l| !l.trim().is_empty()).collect();
                    verify_checkpoints(&lines, &cp_lines, &vk).map(|r| {
                        format!(
                            "ok: {} receipts, chain intact; {} checkpoints, latest covers {} receipts",
                            r.receipts, r.checkpoints, r.covered
                        )
                    })
                }
            };
            match result {
                Ok(msg) => {
                    println!("{msg}");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("FAIL: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }

        Cmd::Keygen { out } => {
            if out.exists() {
                return Err(format!(
                    "{} already exists; refusing to overwrite a key",
                    out.display()
                ));
            }
            let mut seed = [0u8; 32];
            fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut seed))
                .map_err(|e| format!("reading /dev/urandom: {e}"))?;
            fs::write(&out, hex(&seed) + "\n").map_err(|e| format!("{}: {e}", out.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(0o600));
            }
            let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            println!(
                "{}",
                serde_json::to_string_pretty(&Jwk::from_ed25519(&vk.to_bytes()))
                    .map_err(|e| e.to_string())?
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::check_authority;

    #[test]
    fn authority_accepts_hosts_and_ports() {
        for ok in [
            "localhost:8080",
            "example.com",
            "127.0.0.1:80",
            "[::1]:8443",
        ] {
            assert_eq!(check_authority(ok), Ok(ok));
        }
    }

    #[test]
    fn authority_refuses_anything_else() {
        for bad in [
            "",
            "example.com/path",
            "user@example.com",
            "example.com\r\nX-Evil: 1",
            "exa mple.com",
            "http://example.com",
            "\u{0430}.example",
        ] {
            assert!(check_authority(bad).is_err(), "{bad:?}");
        }
        assert!(check_authority(&"a".repeat(256)).is_err());
    }
}
