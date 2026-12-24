// SPDX-License-Identifier: Apache-2.0
//! Functional tests of the `trust-ops-tier0` binary (design 12.1, 12.5, 12.6).
//!
//! They run the built binary, so argument parsing, exit codes, the refusals
//! that happen before anything is written, the audit file and its modes are
//! covered, not just the library functions behind them. Every run that gets
//! as far as the host check passes `--degraded`: a test host is not a ceremony
//! host. The refusals that come first (pin, exports, audit options) are tested
//! without it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
#[cfg(feature = "dev")]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use trust_ops_core::audit::Sha256Hex;
#[cfg(feature = "dev")]
use trust_ops_core::audit::{self};
use trust_ops_core::roster::Env;
use trust_ops_core::roster::cross::{EXPORT_VERSION, ExportedOperator, Tier1Export};

const ARMOR: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

fn holders(obj: &str) -> Value {
    (1..=8)
        .map(|i| json!({"name": format!("t0-{i}"), "piv_object": obj}))
        .collect()
}

fn document() -> Value {
    json!({
        "root_of_trust": "example",
        "custodians": (1..=8).map(|i| json!({
            "name": format!("t0-{i}"), "fingerprint": format!("{:040X}", 0x1000 + i),
            "public_key_armor": ARMOR, "card_serial": format!("T0-{i}")
        })).collect::<Vec<_>>(),
        "root": {"threshold": 5, "holders": holders("5f0001"),
                 "card_policy": {"touch": "on", "min_pin_retries": 3}},
        "envs": {
            "dev": {"sites": {"site-a": {
                "trust_domain": "site-a.dev.test", "piv_object": "5f0002",
                "transport": {"threshold": 3, "passphrase_layer": true,
                              "holders": holders("5f0002")}}}},
            "prod": {"card_policy": {"touch": "on", "min_pin_retries": 3},
                     "sites": {"site-a": {
                         "trust_domain": "site-a.prod.test", "piv_object": "5f0003",
                         "transport": {"threshold": 3, "passphrase_layer": true,
                                       "holders": holders("5f0003")}}}}
        }
    })
}

fn export(first_name: &str, first_serial: &str) -> Tier1Export {
    Tier1Export {
        version: EXPORT_VERSION,
        env: Env::Dev,
        site: "loc".into(),
        operators: (1..=3)
            .map(|i| ExportedOperator {
                name: if i == 1 {
                    first_name.into()
                } else {
                    format!("op{i}")
                },
                fingerprint: format!("{:040X}", 0x2000 + i),
                card_serial: if i == 1 {
                    first_serial.into()
                } else {
                    format!("T1-{i}")
                },
            })
            .collect(),
    }
}

/// A scratch directory with the manifest and one export in it.
struct Bench {
    dir: tempfile::TempDir,
    export: PathBuf,
    pin: String,
}

impl Bench {
    fn new() -> Self {
        Self::with(&document(), &export("op1", "T1-1"))
    }

    fn with(doc: &Value, export: &Tier1Export) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("tier0.json");
        let text = serde_json::to_string_pretty(doc).unwrap();
        fs::write(&manifest, &text).unwrap();
        fs::create_dir(dir.path().join("tier1")).unwrap();
        let export_path = dir.path().join("tier1").join("export.json");
        fs::write(&export_path, serde_json::to_string(export).unwrap()).unwrap();
        Self {
            pin: Sha256Hex::of(text.as_bytes()).as_str().to_owned(),
            dir,
            export: export_path,
        }
    }

    fn audit_dir(&self) -> PathBuf {
        self.dir.path().join("audit")
    }

    /// `roster validate` with every input, as a ceremony would give them.
    fn validate(&self, env: &str, extra: &[&str]) -> Output {
        let mut c = tier0();
        c.args(["roster", "validate", "--ceremony-dir"])
            .arg(self.dir.path())
            .args(["--env", env, "--manifest-sha256", &self.pin])
            .args(["--actor", "ci"])
            .args(extra);
        c.output().unwrap()
    }
}

fn tier0() -> Command {
    Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn stdout(o: &Output) -> String {
    text(&o.stdout)
}

fn stderr(o: &Output) -> String {
    text(&o.stderr)
}

#[cfg(feature = "dev")]
fn only_log(dir: &Path) -> PathBuf {
    let mut it = fs::read_dir(dir).unwrap();
    let f = it.next().expect("an audit file").unwrap().path();
    assert!(it.next().is_none(), "one file per ceremony");
    f
}

#[cfg(feature = "dev")]
fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[cfg(feature = "dev")]
#[test]
fn a_pinned_document_validates_and_the_run_is_audited() {
    let b = Bench::new();
    let o = b.validate("dev", &["--degraded"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("tier 0 roster ok"));

    let dir = b.audit_dir();
    let log = only_log(&dir);
    audit::verify(&log, None).unwrap();
    assert_eq!((mode(&dir), mode(&log)), (0o700, 0o600));

    let body = fs::read_to_string(&log).unwrap();
    for want in [
        "tier0_sha256",
        "tier1_export_0_sha256",
        r#""degraded":true"#,
        r#""host_check""#,
        r#""iso":"unchecked""#,
        r#""action":"roster_validate""#,
        r#""action":"file_transfer""#,
        &b.pin,
    ] {
        assert!(body.contains(want), "audit log lacks {want}:\n{body}");
    }
    assert!(!body.contains("PGP"), "key material in the audit log");
}

#[test]
fn the_pin_the_exports_the_actor_and_the_directory_are_required() {
    let run = |b: &Bench, args: &[&str]| {
        let mut c = tier0();
        c.args(["roster", "validate", "--ceremony-dir"])
            .arg(b.dir.path())
            .args(["--env", "dev"])
            .args(args);
        c.output().unwrap()
    };

    let b = Bench::new();
    let o = run(&b, &["--actor", "ci"]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("--manifest-sha256 <MANIFEST_SHA256>"),
        "{}",
        stderr(&o)
    );

    let o = run(&b, &["--manifest-sha256", &b.pin]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--actor <ACTOR>"), "{}", stderr(&o));

    let b = Bench::new();
    fs::remove_file(&b.export).unwrap();
    let o = run(&b, &["--manifest-sha256", &b.pin, "--actor", "ci"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no Tier 1 exports"), "{}", stderr(&o));
    assert!(!b.audit_dir().exists(), "a refused run writes nothing");

    let mut c = tier0();
    c.args([
        "roster",
        "validate",
        "--ceremony-dir",
        "/nonexistent/ceremony",
    ])
    .args(["--env", "dev", "--manifest-sha256", &b.pin, "--actor", "ci"]);
    let o = c.output().unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("is not a directory"), "{}", stderr(&o));
}

#[test]
fn a_stray_file_among_the_tier1_exports_is_refused() {
    let b = Bench::new();
    fs::write(b.dir.path().join("tier1").join("notes.txt"), "x").unwrap();
    let o = b.validate("dev", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("holds exports only"), "{}", stderr(&o));
    assert!(!b.audit_dir().exists(), "a refused run writes nothing");
}

#[cfg(feature = "dev")]
#[test]
fn a_wrong_pin_refuses_before_any_file_is_written() {
    let mut b = Bench::new();
    b.pin = "0".repeat(64);
    let o = b.validate("dev", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("hashes to"), "{}", stderr(&o));
    assert!(!b.audit_dir().exists());
}

#[cfg(feature = "dev")]
#[test]
fn a_dev_build_refuses_prod_and_degraded_is_refused_for_prod_and_a_missing_env() {
    let b = Bench::new();
    // a dev build refuses prod before anything else, with or without --degraded
    for extra in [&["--degraded"][..], &[]] {
        let o = b.validate("prod", extra);
        assert!(!o.status.success());
        assert!(
            stderr(&o).contains("a dev build refuses prod"),
            "{}",
            stderr(&o)
        );
    }

    let o = b.validate("stage", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no stage env"), "{}", stderr(&o));

    assert!(!b.audit_dir().exists() && !b.audit_dir().exists());

    let o = tier0()
        .args(["env", "check", "--env", "prod", "--degraded"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("refused for the prod env"));
}

#[cfg(feature = "dev")]
#[test]
fn env_check_reports_every_check_and_degraded_passes_any_host() {
    let o = tier0()
        .args(["env", "check", "--degraded"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    for name in ["network", "swap", "core_dumps", "ptrace", "iso: unchecked"] {
        assert!(out.contains(name), "{out}");
    }
}

#[cfg(feature = "dev")]
#[test]
fn an_unknown_holder_fails_the_run_and_the_verdict_is_audited() {
    let mut doc = document();
    doc["root"]["holders"][0]["name"] = "ghost".into();
    let b = Bench::with(&doc, &export("op1", "T1-1"));
    let o = b.validate("dev", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_UNKNOWN_HOLDER"), "{}", stdout(&o));
    let log = only_log(&b.audit_dir());
    audit::verify(&log, None).unwrap();
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains(r#""outcome":"failed""#)
    );
}

#[cfg(feature = "dev")]
#[test]
fn a_root_or_prod_without_a_card_policy_fails_the_run_for_any_env() {
    // the whole document is validated, so a weak prod fails a dev run too
    let mut no_prod = document();
    no_prod["envs"]["prod"]
        .as_object_mut()
        .unwrap()
        .remove("card_policy");
    let mut no_root = document();
    no_root["root"]
        .as_object_mut()
        .unwrap()
        .remove("card_policy");
    let mut touch_off = document();
    touch_off["root"]["card_policy"]["touch"] = "off".into();
    for (what, doc) in [
        ("prod without a policy", no_prod),
        ("root without a policy", no_root),
        ("root with touch off", touch_off),
    ] {
        let b = Bench::with(&doc, &export("op1", "T1-1"));
        let o = b.validate("dev", &["--degraded"]);
        assert!(!o.status.success(), "{what}");
        assert!(
            stdout(&o).contains("E_CARD_POLICY"),
            "{what}: {}",
            stdout(&o)
        );
    }
    // dev and stage need none
    let b = Bench::with(&document(), &export("op1", "T1-1"));
    assert!(b.validate("dev", &["--degraded"]).status.success());
}

#[cfg(feature = "dev")]
#[test]
fn a_tier1_overlap_fails_and_an_exception_only_warns() {
    // By name: the Tier 1 operator is also a Tier 0 custodian.
    let b = Bench::with(&document(), &export("t0-1", "T1-1"));
    let o = b.validate("dev", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_OVERLAP"), "{}", stdout(&o));
    let log = only_log(&b.audit_dir());
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains(r#""outcome":"failed""#)
    );

    // An exception allows the name, with two cards.
    let mut doc = document();
    doc["overlap_exceptions"] = json!([{"name": "t0-1", "reason": "team of nine"}]);
    let b = Bench::with(&doc, &export("t0-1", "T1-1"));
    let o = b.validate("dev", &["--degraded"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("W_OVERLAP_EXCEPTION"));

    // Never a shared card, exception or not.
    let b = Bench::with(&doc, &export("t0-1", "T0-1"));
    let o = b.validate("dev", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_OVERLAP_CARD"), "{}", stdout(&o));
}

#[cfg(feature = "dev")]
#[test]
fn a_foreign_export_is_refused() {
    let b = Bench::new();
    let mut e: Value = serde_json::from_str(&fs::read_to_string(&b.export).unwrap()).unwrap();
    e["version"] = 2.into();
    fs::write(&b.export, e.to_string()).unwrap();
    let o = b.validate("dev", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("does not parse"), "{}", stderr(&o));
    assert!(!b.audit_dir().exists());
}

/// The shipped binary is the build without the `dev` feature: the bypass is not
/// an option of it at all, and no argument, file or environment variable can
/// turn it on.
#[cfg(not(feature = "dev"))]
mod shipped_build {
    use super::*;

    fn rejects(args: &[&str], option: &str) {
        let o = tier0().args(args).output().unwrap();
        assert!(!o.status.success(), "{args:?}");
        let err = stderr(&o);
        assert!(
            err.contains("unexpected argument") && err.contains(option),
            "{args:?}: {err}"
        );
    }

    #[test]
    fn degraded_is_not_an_option_of_any_command() {
        let b = Bench::new();
        let m = b.dir.path().to_str().unwrap();
        rejects(
            &[
                "roster",
                "validate",
                "--ceremony-dir",
                m,
                "--env",
                "dev",
                "--degraded",
            ],
            "--degraded",
        );
        rejects(&["env", "check", "--degraded"], "--degraded");
        rejects(
            &[
                "ca",
                "init",
                "--ceremony-dir",
                m,
                "--env",
                "dev",
                "--ca",
                "transport",
                "--degraded",
            ],
            "--degraded",
        );
    }

    #[test]
    fn software_cards_are_not_an_option_of_any_command() {
        let b = Bench::new();
        let m = b.dir.path().to_str().unwrap();
        rejects(
            &[
                "ca",
                "init",
                "--ceremony-dir",
                m,
                "--env",
                "dev",
                "--ca",
                "transport",
                "--cards",
                "c",
            ],
            "--cards",
        );
        rejects(
            &[
                "card",
                "read",
                "--ceremony-dir",
                m,
                "--env",
                "dev",
                "--serial",
                "1",
                "--object",
                "5fc10d",
                "--out",
                "o",
                "--cards",
                "c",
            ],
            "--cards",
        );
    }

    #[test]
    fn the_host_check_cannot_be_skipped_by_the_environment() {
        // the dev build's root hatch is a variable; here it does nothing
        let b = Bench::new();
        let o = b.validate("dev", &[]);
        let o2 = tier0()
            .env("TRUST_OPS_SIMULATED_ROOT_OK", "1")
            .args(["env", "check", "--env", "dev"])
            .output()
            .unwrap();
        // a failing test host is refused; a passing one is fine; either way
        // the variable changes nothing about the verdict
        let plain = tier0()
            .args(["env", "check", "--env", "dev"])
            .output()
            .unwrap();
        assert_eq!(o2.status.success(), plain.status.success());
        assert_eq!(stdout(&o2), stdout(&plain));
        let _ = o;
    }
}

/// Logging goes to stderr in one tagged format and stdout stays for results:
/// a refused run prints nothing on stdout.
#[test]
fn a_refusal_is_a_tagged_line_on_stderr_and_stdout_stays_empty() {
    let o = tier0()
        .args(["verify", "--ceremony-dir", "/nonexistent/ceremony"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stdout(&o).is_empty(), "{}", stdout(&o));
    assert!(stderr(&o).contains("[ERROR]"), "{}", stderr(&o));
    assert!(
        stderr(&o)
            .lines()
            .all(|l| ["[ERROR]", "[WARN ]", "[INFO ]", "       "]
                .iter()
                .any(|t| l.starts_with(t))),
        "{}",
        stderr(&o)
    );
}

#[test]
fn a_first_ceremony_needs_no_export_only_when_told() {
    let b = Bench::new();
    fs::remove_file(&b.export).unwrap();
    let args = [
        "roster",
        "validate",
        "--env",
        "dev",
        "--manifest-sha256",
        &b.pin,
        "--actor",
        "ci",
    ];
    let run = |extra: &[&str]| {
        let mut c = tier0();
        c.args(args)
            .arg("--ceremony-dir")
            .arg(b.dir.path())
            .args(extra);
        c.output().unwrap()
    };

    let o = run(&[]);
    assert!(
        stderr(&o).contains("--no-tier1-exports"),
        "names the way out: {}",
        stderr(&o)
    );

    // past the inputs: whatever the host check says, the exports are not asked for
    let o = run(&["--no-tier1-exports"]);
    assert!(!stderr(&o).contains("no Tier 1 exports"), "{}", stderr(&o));
    assert!(
        !stderr(&o).contains("unexpected argument"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn skipping_exports_that_are_there_is_refused() {
    let b = Bench::new();
    let o = b.validate("dev", &["--no-tier1-exports"]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("tier1/ holds exports"),
        "{}",
        stderr(&o)
    );
    assert!(!b.audit_dir().exists(), "a refused run writes nothing");
}

#[cfg(feature = "dev")]
#[test]
fn a_run_without_exports_says_so_in_the_audit_log() {
    let b = Bench::new();
    fs::remove_file(&b.export).unwrap();
    let o = b.validate("dev", &["--degraded", "--no-tier1-exports"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let body = fs::read_to_string(only_log(&b.audit_dir())).unwrap();
    assert!(body.contains(r#""no_tier1_exports":true"#), "{body}");
}

#[test]
fn export_custodians_writes_identities_from_the_pinned_document_only() {
    let b = Bench::new();
    let out = b.dir.path().join("custodians.json");
    let run = |pin: &str, out: &Path| {
        let mut c = tier0();
        c.args(["roster", "export-custodians", "--manifest-sha256", pin])
            .arg("--ceremony-dir")
            .arg(b.dir.path())
            .arg("--out")
            .arg(out);
        c.output().unwrap()
    };

    let o = run(&"0".repeat(64), &out);
    assert!(!o.status.success() && !out.exists(), "{}", stderr(&o));

    let o = run(&b.pin, &out);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let body = fs::read_to_string(&out).unwrap();
    assert!(!body.contains("PGP"), "{body}");
    let export = trust_ops_core::roster::cross::parse_custodians(&body).unwrap();
    assert!(!export.custodians.is_empty());
    assert!(
        stdout(&o).contains(Sha256Hex::of(body.as_bytes()).as_str()),
        "{}",
        stdout(&o)
    );

    let o = run(&b.pin, &out);
    assert!(!o.status.success(), "never overwrites");
    assert_eq!(fs::read_to_string(&out).unwrap(), body);
}

#[test]
fn verify_accepts_a_tree_without_exports_only_when_told() {
    let b = Bench::new();
    let run = |extra: &[&str]| {
        let mut c = tier0();
        c.args(["verify", "--manifest-sha256", &b.pin, "--ceremony-dir"])
            .arg(b.dir.path())
            .args(extra);
        c.output().unwrap()
    };
    let o = run(&["--no-tier1-exports"]);
    assert!(
        stderr(&o).contains("tier1/ holds exports"),
        "{}",
        stderr(&o)
    );

    fs::remove_file(&b.export).unwrap();
    let o = run(&[]);
    assert!(stderr(&o).contains("holds no export"), "{}", stderr(&o));
    let o = run(&["--no-tier1-exports"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(
        stderr(&o).contains("disjointness was not checked"),
        "{}",
        stderr(&o)
    );
}
