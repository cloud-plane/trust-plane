// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;
use crate::hostcheck::testing::Fake;
use std::fs;
use std::path::PathBuf;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::Env;

const ARMOR: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

fn doc() -> String {
    let custodians: Vec<_> = (1..=8)
        .map(|i| {
            format!(
                r#"{{"name":"t0-{i}","fingerprint":"{:040X}","public_key_armor":"{}","card_serial":"T0-{i}"}}"#,
                0x1000 + i,
                ARMOR.replace('\n', "\\n")
            )
        })
        .collect();
    let holders = |obj: &str| {
        (1..=8)
            .map(|i| format!(r#"{{"name":"t0-{i}","piv_object":"{obj}"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        r#"{{"root_of_trust":"example","custodians":[{}],
        "root":{{"threshold":5,"holders":[{}],"card_policy":{{"touch":"on","min_pin_retries":3}}}},
        "envs":{{"dev":{{"sites":{{"site-a":{{"trust_domain":"site-a.dev.test","piv_object":"5f0002",
                 "transport":{{"threshold":3,"passphrase_layer":true,"holders":[{}]}}}}}}}},
                 "prod":{{"card_policy":{{"touch":"on","min_pin_retries":3}},
                          "sites":{{"site-a":{{"trust_domain":"site-a.prod.test","piv_object":"5f0003",
                 "transport":{{"threshold":3,"passphrase_layer":true,"holders":[{}]}}}}}}}}}}}}"#,
        custodians.join(","),
        holders("5f0001"),
        holders("5f0002"),
        holders("5f0003")
    )
}

fn export(op_fp: u32, serial: &str) -> String {
    format!(
        r#"{{"version":1,"env":"dev","site":"loc","operators":[{{"name":"op-1","fingerprint":"{op_fp:040X}","card_serial":"{serial}"}}]}}"#
    )
}

struct Setup {
    _dir: tempfile::TempDir,
    args: Args,
    audit: PathBuf,
}

fn setup(manifest: &str, export_text: &str, env: Env, degraded: bool, pin: bool) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let m = dir.path().join("tier0.json");
    fs::create_dir(dir.path().join("tier1")).unwrap();
    let e = dir.path().join("tier1").join("dus.json");
    fs::write(&m, manifest).unwrap();
    fs::write(&e, export_text).unwrap();
    let audit = dir.path().join("audit");
    let args = Args {
        session: SessionArgs {
            ceremony_dir: dir.path().to_path_buf(),
            env: Some(env),
            manifest_sha256: if pin {
                Sha256Hex::of(manifest.as_bytes()).as_str().to_owned()
            } else {
                "0".repeat(64)
            },
            degraded,
            actor: "tester".into(),
            no_tier1_exports: false,
            accept_clock_step: false,
            simulated_root: false,
        },
    };
    Setup {
        _dir: dir,
        args,
        audit,
    }
}

fn log_text(s: &Setup) -> String {
    let f = fs::read_dir(&s.audit).unwrap().next().unwrap().unwrap();
    fs::read_to_string(f.path()).unwrap()
}

#[test]
fn a_valid_roster_passes_and_the_audit_chain_verifies() {
    let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
    assert_eq!(execute(&s.args, &Fake::good()), Ok(true));
    let f = fs::read_dir(&s.audit).unwrap().next().unwrap().unwrap();
    trust_ops_core::audit::verify(&f.path(), None).unwrap();
    let text = log_text(&s);
    assert!(text.contains("tier0_sha256"), "{text}");
    assert!(text.contains("roster_validate"), "{text}");
    assert!(text.contains(r#""iso":"unchecked""#), "{text}");
    assert!(!text.contains("PGP"), "no key material in the log");
}

#[test]
fn an_overlap_fails_the_run_and_is_audited() {
    let s = setup(&doc(), &export(0x1001, "T1-1"), Env::Dev, false, true);
    assert_eq!(execute(&s.args, &Fake::good()), Ok(false));
    assert!(log_text(&s).contains(r#""outcome":"failed""#));
}

#[test]
fn a_wrong_pin_refuses_before_anything_is_written() {
    let mut s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
    s.args.session.manifest_sha256 = "0".repeat(64);
    assert!(execute(&s.args, &Fake::good()).is_err());
    assert!(!s.audit.exists());
}

#[test]
fn the_pin_and_exports_are_required_outside_degraded() {
    let mut s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, false);
    assert!(execute(&s.args, &Fake::good()).is_err(), "wrong pin");
    s.args.session.manifest_sha256 = Sha256Hex::of(doc().as_bytes()).as_str().to_owned();
    fs::remove_file(s._dir.path().join("tier1").join("dus.json")).unwrap();
    assert!(execute(&s.args, &Fake::good()).is_err(), "no exports");
}

#[test]
fn a_failing_host_refuses_the_run() {
    let mut bad = Fake::good();
    bad.swap = true;
    let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
    assert!(execute(&s.args, &bad).is_err());
    assert!(!s.audit.exists());
}

#[cfg(feature = "dev")]
#[test]
fn a_dev_build_may_run_degraded_and_stamps_the_log() {
    let mut bad = Fake::good();
    bad.swap = true;
    let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, true, true);
    assert_eq!(execute(&s.args, &bad), Ok(true));
    let text = log_text(&s);
    assert!(text.contains(r#""degraded":true"#), "{text}");
    assert!(text.contains(r#""host_check":"fail""#), "{text}");
    assert!(text.contains(r#""action":"degraded""#), "{text}");
}

#[cfg(feature = "dev")]
#[test]
fn degraded_is_refused_for_prod() {
    let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Prod, true, true);
    assert!(execute(&s.args, &Fake::good()).is_err());
}

#[test]
fn an_env_missing_from_the_document_is_refused() {
    let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Stage, false, true);
    let err = execute(&s.args, &Fake::good()).unwrap_err();
    assert!(err.contains("no stage env"), "{err}");
}
