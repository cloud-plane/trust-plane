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
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use trust_ops_core::audit::{self, Sha256Hex};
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
            "dev": {"transport": {"threshold": 3, "passphrase_layer": true,
                                  "holders": holders("5f0002")}},
            "prod": {"card_policy": {"touch": "on", "min_pin_retries": 3},
                     "transport": {"threshold": 3, "passphrase_layer": true,
                                   "holders": holders("5f0003")}}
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
    manifest: PathBuf,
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
        let export_path = dir.path().join("export.json");
        fs::write(&export_path, serde_json::to_string(export).unwrap()).unwrap();
        Self {
            pin: Sha256Hex::of(text.as_bytes()).as_str().to_owned(),
            dir,
            manifest,
            export: export_path,
        }
    }

    fn audit_dir(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// `roster validate` with every input, as a ceremony would give them.
    fn validate(&self, env: &str, audit: &str, extra: &[&str]) -> Output {
        let mut c = tier0();
        c.args(["roster", "validate", "--manifest"])
            .arg(&self.manifest)
            .args(["--env", env, "--tier1-operators"])
            .arg(&self.export)
            .args(["--manifest-sha256", &self.pin, "--audit-dir"])
            .arg(self.audit_dir(audit))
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

fn only_log(dir: &Path) -> PathBuf {
    let mut it = fs::read_dir(dir).unwrap();
    let f = it.next().expect("an audit file").unwrap().path();
    assert!(it.next().is_none(), "one file per ceremony");
    f
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_pinned_document_validates_and_the_run_is_audited() {
    let b = Bench::new();
    let o = b.validate("dev", "audit", &["--degraded"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("tier 0 roster ok"));

    let dir = b.audit_dir("audit");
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
fn the_pin_exports_and_audit_options_are_required_outside_degraded() {
    let b = Bench::new();
    let run = |args: &[&str]| {
        let mut c = tier0();
        c.args(["roster", "validate", "--manifest"])
            .arg(&b.manifest)
            .args(["--env", "dev"])
            .args(args);
        c.output().unwrap()
    };
    let export = b.export.to_str().unwrap();
    let audit = b.audit_dir("a");
    let audit = audit.to_str().unwrap();

    let o = run(&[
        "--tier1-operators",
        export,
        "--audit-dir",
        audit,
        "--actor",
        "ci",
    ]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("manifest-sha256 is required"),
        "{}",
        stderr(&o)
    );

    let o = run(&[
        "--manifest-sha256",
        &b.pin,
        "--audit-dir",
        audit,
        "--actor",
        "ci",
    ]);
    assert!(
        stderr(&o).contains("tier1-operators is required"),
        "{}",
        stderr(&o)
    );

    let o = run(&["--manifest-sha256", &b.pin, "--tier1-operators", export]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("audit-dir"), "{}", stderr(&o));

    assert!(!b.audit_dir("a").exists(), "a refused run writes nothing");
}

#[test]
fn a_wrong_pin_refuses_before_any_file_is_written() {
    let mut b = Bench::new();
    b.pin = "0".repeat(64);
    let o = b.validate("dev", "a", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("hashes to"), "{}", stderr(&o));
    assert!(!b.audit_dir("a").exists());
}

// the one-card test build refuses prod before this rule is reached
#[cfg(not(feature = "one-card-test"))]
#[test]
fn degraded_is_refused_for_prod_and_for_a_missing_env() {
    let b = Bench::new();
    let o = b.validate("prod", "a", &["--degraded"]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("refused for the prod env"),
        "{}",
        stderr(&o)
    );

    let o = b.validate("stage", "b", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("no Stage env"), "{}", stderr(&o));

    assert!(!b.audit_dir("a").exists() && !b.audit_dir("b").exists());

    let o = tier0()
        .args(["env", "check", "--env", "prod", "--degraded"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(stderr(&o).contains("refused for the prod env"));
}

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

#[test]
fn an_unknown_holder_fails_the_run_and_the_verdict_is_audited() {
    let mut doc = document();
    doc["root"]["holders"][0]["name"] = "ghost".into();
    let b = Bench::with(&doc, &export("op1", "T1-1"));
    let o = b.validate("dev", "audit", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_UNKNOWN_HOLDER"), "{}", stdout(&o));
    let log = only_log(&b.audit_dir("audit"));
    audit::verify(&log, None).unwrap();
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains(r#""outcome":"failed""#)
    );
}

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
        let o = b.validate("dev", "audit", &["--degraded"]);
        assert!(!o.status.success(), "{what}");
        assert!(
            stdout(&o).contains("E_CARD_POLICY"),
            "{what}: {}",
            stdout(&o)
        );
    }
    // dev and stage need none
    let b = Bench::with(&document(), &export("op1", "T1-1"));
    assert!(b.validate("dev", "audit", &["--degraded"]).status.success());
}

#[test]
fn a_tier1_overlap_fails_and_an_exception_only_warns() {
    // By name: the Tier 1 operator is also a Tier 0 custodian.
    let b = Bench::with(&document(), &export("t0-1", "T1-1"));
    let o = b.validate("dev", "audit", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_OVERLAP"), "{}", stdout(&o));
    let log = only_log(&b.audit_dir("audit"));
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains(r#""outcome":"failed""#)
    );

    // An exception allows the name, with two cards.
    let mut doc = document();
    doc["overlap_exceptions"] = json!([{"name": "t0-1", "reason": "team of nine"}]);
    let b = Bench::with(&doc, &export("t0-1", "T1-1"));
    let o = b.validate("dev", "audit", &["--degraded"]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("W_OVERLAP_EXCEPTION"));

    // Never a shared card, exception or not.
    let b = Bench::with(&doc, &export("t0-1", "T0-1"));
    let o = b.validate("dev", "audit", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stdout(&o).contains("E_OVERLAP_CARD"), "{}", stdout(&o));
}

#[test]
fn a_foreign_export_is_refused() {
    let b = Bench::new();
    let mut e: Value = serde_json::from_str(&fs::read_to_string(&b.export).unwrap()).unwrap();
    e["version"] = 2.into();
    fs::write(&b.export, e.to_string()).unwrap();
    let o = b.validate("dev", "a", &["--degraded"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("does not parse"), "{}", stderr(&o));
    assert!(!b.audit_dir("a").exists());
}
