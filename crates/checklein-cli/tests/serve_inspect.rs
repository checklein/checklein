//! `checklein serve --inspect` refuses flags that only make sense for a proxy's
//! forward-auth or that would record inspections as real traffic.

use std::process::Command;

#[test]
fn inspect_refuses_forward_auth_and_receipt_flags() {
    for extra in [
        &["--deny-on", "challenge"][..],
        &["--resource-metadata", "https://mcp.example/prm"],
        &["--receipts", "r.jwsl", "--receipt-key", "k.hex"],
        &["--receipt-key", "k.hex"],
    ] {
        // An unusable address: if the flags were accepted, this would still not serve.
        let out = Command::new(env!("CARGO_BIN_EXE_checklein"))
            .args(["serve", "--inspect", "--listen", "invalid"])
            .args(extra)
            .output()
            .expect("run checklein");
        assert!(!out.status.success(), "{extra:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("cannot be used with"), "{extra:?}: {err}");
    }
}
