// SPDX-License-Identifier: Apache-2.0
//! Output contract of `trust-ops` (design 12.1): a result goes to stdout, every
//! other line to stderr in the shared `[LEVEL]` format.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_trust-ops"))
        .args(args)
        .output()
        .unwrap()
}

/// Every stderr line starts with a level tag or is a continuation line.
fn assert_tagged(stderr: &str) {
    for line in stderr.lines() {
        assert!(
            ["[ERROR] ", "[WARN ] ", "[INFO ] ", "        "]
                .iter()
                .any(|p| line.starts_with(p)),
            "untagged stderr line: {line:?}"
        );
    }
}

#[test]
fn a_failure_is_a_tagged_line_on_stderr_and_stdout_stays_empty() {
    let o = run(&["roster", "validate", "/nonexistent/site.json"]);
    assert!(!o.status.success());
    assert!(
        o.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("[ERROR] cannot read"), "{err}");
    assert_tagged(&err);
}

#[test]
fn an_audit_failure_is_tagged_too() {
    let o = run(&["audit", "verify", "/nonexistent/log.jsonl"]);
    assert!(!o.status.success());
    assert!(o.stdout.is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("[ERROR] audit verify failed"), "{err}");
    assert_tagged(&err);
}

#[test]
fn a_verdict_is_a_result_on_stdout_not_a_log_line() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("site.json");
    // One operator, below any quorum: parses, fails validation.
    std::fs::write(
        &p,
        r#"{"root_of_trust":"x","site":"s","env":"dev","threshold":2,"operators":[]}"#,
    )
    .unwrap();
    let o = run(&["roster", "validate", p.to_str().unwrap(), "--no-custodians"]);
    assert!(!o.status.success());
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("roster INVALID"), "{out}");
    assert_tagged(&String::from_utf8_lossy(&o.stderr));
}

const ROSTER: &str = r#"{"root_of_trust":"x","site":"s","env":"dev","threshold":2,
  "operators":[],"nodes":[{"name":"node-01","ip":"10.0.0.1","api_url":"https://10.0.0.1:8200"}]}"#;

/// A site directory holding `roster.json`, and the sha256 of it.
fn site_dir() -> (tempfile::TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("roster.json"), ROSTER).unwrap();
    let pin = trust_ops_core::audit::Sha256Hex::of(ROSTER.as_bytes())
        .as_str()
        .to_owned();
    (d, pin)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn the_site_directory_supplies_the_roster() {
    let (d, pin) = site_dir();
    let o = run(&[
        "roster",
        "validate",
        "--site-dir",
        d.path().to_str().unwrap(),
        "--roster-sha256",
        &pin,
        "--no-custodians",
    ]);
    assert!(o.stdout.starts_with(b"warning"), "{}", stderr(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("roster INVALID"),
        "an empty roster is invalid, but it was read from the site directory"
    );
}

#[test]
fn a_wrong_pin_is_refused_before_the_roster_is_used() {
    let (d, _) = site_dir();
    let o = run(&[
        "node",
        "seal-status",
        "--site-dir",
        d.path().to_str().unwrap(),
        "--node",
        "node-01",
        "--roster-sha256",
        &"0".repeat(64),
    ]);
    assert!(!o.status.success());
    assert!(o.stdout.is_empty());
    assert!(stderr(&o).contains("roster pin:"), "{}", stderr(&o));
    assert_tagged(&stderr(&o));
}

#[test]
fn an_unpinned_roster_warns_with_the_digest_to_compare() {
    let (d, pin) = site_dir();
    let o = run(&[
        "node",
        "seal-status",
        "--site-dir",
        d.path().to_str().unwrap(),
        "--node",
        "node-09",
    ]);
    let err = stderr(&o);
    assert!(err.contains("[WARN ] roster not pinned"), "{err}");
    assert!(err.contains(&pin), "{err}");
    assert!(err.contains("[ERROR]"), "{err}");
    assert_tagged(&err);
}

#[test]
fn the_environment_stands_in_for_the_options() {
    let (d, pin) = site_dir();
    let o = Command::new(env!("CARGO_BIN_EXE_trust-ops"))
        .args(["node", "seal-status"])
        .env("TRUST_OPS_SITE_DIR", d.path())
        .env("TRUST_OPS_ROSTER_SHA256", &pin)
        .env("TRUST_OPS_NODE", "node-09")
        .output()
        .unwrap();
    let err = stderr(&o);
    assert!(err.contains("`node-09` is not in the manifest"), "{err}");
    assert!(!err.contains("not pinned"), "{err}");
}

#[test]
fn without_a_site_directory_or_roster_the_command_says_what_to_give() {
    let o = run(&["roster", "validate"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--site-dir"), "{}", stderr(&o));
}

#[test]
fn a_card_and_a_software_identity_are_exclusive() {
    let (d, _) = site_dir();
    let o = run(&[
        "node",
        "seal-status",
        "--site-dir",
        d.path().to_str().unwrap(),
        "--node",
        "node-01",
        "--card-serial",
        "1",
        "--client-cert",
        "a.pem",
        "--client-key",
        "a.key",
    ]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("cannot be used with"), "{}", stderr(&o));
}

#[test]
fn a_card_that_is_not_there_is_a_tagged_refusal_before_any_prompt() {
    let (d, pin) = site_dir();
    let o = Command::new(env!("CARGO_BIN_EXE_trust-ops"))
        .args(["node", "seal-status", "--node", "node-01"])
        .env("TRUST_OPS_SITE_DIR", d.path())
        .env("TRUST_OPS_ROSTER_SHA256", pin)
        .env("TRUST_OPS_CARD_SERIAL", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(o.stdout.is_empty());
    let err = stderr(&o);
    assert!(err.contains("[ERROR] seal-status failed:"), "{err}");
    assert_tagged(&err);
}
