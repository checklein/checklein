//! `checklein demo` end to end: all four cases behave, and the checks are not vacuous.

use checklein_core::{Checklein, StaticResolver};
use checklein_serve::demo::{resolver, run};
use checklein_webbotauth::WebBotAuth;

fn report(steps: &[checklein_serve::demo::Step]) -> String {
    steps
        .iter()
        .map(|s| {
            format!(
                "{} ok={} status={} saw={:?}",
                s.title, s.ok, s.status, s.app_saw
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn all_four_cases_behave() {
    let ck = Checklein::new(resolver().unwrap()).adapter(WebBotAuth::default());
    let steps = run(ck).unwrap();
    assert_eq!(steps.len(), 4, "{}", report(&steps));
    assert!(steps.iter().all(|s| s.ok), "{}", report(&steps));

    let saw = |i: usize, name: &str| -> Vec<String> {
        steps[i]
            .app_saw
            .iter()
            .flatten()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    };
    assert_eq!(saw(1, "checklein-decision"), ["allow"]);
    // The forged values never reach the app; exactly one Checklein value per header does.
    assert_eq!(saw(3, "checklein-assurance"), ["0"]);
    assert!(
        !saw(3, "checklein-operator")
            .iter()
            .any(|o| o.contains("forged"))
    );
}

#[test]
fn signed_case_fails_when_the_test_key_is_not_trusted() {
    // Same pieces, empty trust: the signed request must not reach assurance 2.
    let ck = Checklein::new(StaticResolver::new()).adapter(WebBotAuth::default());
    let steps = run(ck).unwrap();
    assert!(!steps[1].ok, "{}", report(&steps));
    assert!(steps[0].ok && steps[3].ok, "{}", report(&steps));
}
