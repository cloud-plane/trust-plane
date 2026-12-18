// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops-tier0 card write|read|attest` over the
//! software card simulator (design 12.7). The binary is run as an operator
//! would run it: files in, files and hashes out, every action audited by hash
//! and never by content.
#![cfg(feature = "simulate")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;

use std::fs;

use trust_ops_core::audit::Sha256Hex;

fn object_on_card(b: &Bench, serial: &str, object: &str) -> std::path::PathBuf {
    b.cards().join(serial).join("objects").join(object)
}

/// Every audit log of the run (each command writes its own).
fn audit_text(b: &Bench) -> String {
    fs::read_dir(b.audit())
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect()
}

#[test]
fn a_file_is_written_attested_and_read_back() {
    let b = Bench::new();
    let payload = b"wrapped share bytes \x00\x01\x02".to_vec();
    let file = b.dir.path().join("share.pgp");
    fs::write(&file, &payload).unwrap();
    let digest = Sha256Hex::of(&payload);

    let w = b.card(
        "write",
        "T0-1",
        "5f0001",
        &["--file", file.to_str().unwrap()],
    );
    assert!(w.status.success(), "{}", stderr(&w));
    assert!(String::from_utf8_lossy(&w.stdout).contains(digest.as_str()));
    assert_eq!(
        fs::read(object_on_card(&b, "T0-1", "5f0001")).unwrap(),
        payload
    );

    let a = b.card(
        "attest",
        "T0-1",
        "5f0001",
        &["--expect-sha256", digest.as_str()],
    );
    assert!(a.status.success(), "{}", stderr(&a));
    assert!(String::from_utf8_lossy(&a.stdout).contains(digest.as_str()));

    let out = b.dir.path().join("read.bin");
    let r = b.card("read", "T0-1", "5f0001", &["--out", out.to_str().unwrap()]);
    assert!(r.status.success(), "{}", stderr(&r));
    assert_eq!(fs::read(&out).unwrap(), payload);

    let log = audit_text(&b);
    assert!(
        log.contains("card_write") && log.contains("card_read"),
        "{log}"
    );
    assert!(log.contains(digest.as_str()), "the hash is in the log");
    assert!(!log.contains("wrapped share"), "the content never is");
}

#[test]
fn attest_refuses_a_hash_that_is_not_the_objects() {
    let b = Bench::new();
    let file = b.dir.path().join("share.pgp");
    fs::write(&file, b"one").unwrap();
    assert!(
        b.card(
            "write",
            "T0-1",
            "5f0001",
            &["--file", file.to_str().unwrap()]
        )
        .status
        .success()
    );
    let wrong = Sha256Hex::of(b"two");
    let a = b.card(
        "attest",
        "T0-1",
        "5f0001",
        &["--expect-sha256", wrong.as_str()],
    );
    assert!(!a.status.success());
    assert!(
        stderr(&a).contains("not the expected value"),
        "{}",
        stderr(&a)
    );
    assert!(audit_text(&b).contains("failed"), "the refusal is audited");
}

#[test]
fn a_card_that_is_not_a_custodians_is_refused() {
    let b = Bench::new();
    let file = b.dir.path().join("x");
    fs::write(&file, b"x").unwrap();
    fs::create_dir_all(b.cards().join("STRANGER")).unwrap();
    let w = b.card(
        "write",
        "STRANGER",
        "5f0001",
        &["--file", file.to_str().unwrap()],
    );
    assert!(!w.status.success());
    assert!(
        stderr(&w).contains("not a custodian's card"),
        "{}",
        stderr(&w)
    );
    assert!(!object_on_card(&b, "STRANGER", "5f0001").exists());
}

#[test]
fn bad_objects_and_existing_outputs_are_refused() {
    let b = Bench::new();
    let file = b.dir.path().join("x");
    fs::write(&file, b"x").unwrap();
    for bad in ["../x", "", "7e0001", "5f00"] {
        let w = b.card("write", "T0-1", bad, &["--file", file.to_str().unwrap()]);
        assert!(!w.status.success(), "{bad:?}");
    }
    assert!(
        b.card(
            "write",
            "T0-1",
            "5f0001",
            &["--file", file.to_str().unwrap()]
        )
        .status
        .success()
    );
    let r = b.card("read", "T0-1", "5f0001", &["--out", file.to_str().unwrap()]);
    assert!(!r.status.success(), "an existing output is not overwritten");
    assert_eq!(fs::read(&file).unwrap(), b"x");
    let missing = b.card(
        "read",
        "T0-1",
        "5f0009",
        &["--out", b.dir.path().join("o").to_str().unwrap()],
    );
    assert!(!missing.status.success());
}

#[test]
fn a_missing_input_stops_before_the_card() {
    let b = Bench::new();
    let w = b.card("write", "T0-1", "5f0001", &["--file", "/nonexistent/file"]);
    assert!(!w.status.success());
    assert!(!object_on_card(&b, "T0-1", "5f0001").exists());
}

#[test]
fn an_object_that_holds_data_is_left_alone_unless_replace_is_given() {
    let b = Bench::new();
    let (one, two) = (b.dir.path().join("one.pgp"), b.dir.path().join("two.pgp"));
    fs::write(&one, b"first").unwrap();
    fs::write(&two, b"second").unwrap();
    let write = |f: &std::path::Path, extra: &[&str]| {
        let mut args = vec!["--file", f.to_str().unwrap()];
        args.extend_from_slice(extra);
        b.card("write", "T0-1", "5f0001", &args)
    };
    assert!(write(&one, &[]).status.success());

    let refused = write(&two, &[]);
    assert!(!refused.status.success());
    let err = stderr(&refused);
    assert!(
        err.contains("not a trust-ops share") && err.contains("--replace-foreign"),
        "{err}"
    );
    assert_eq!(
        fs::read(object_on_card(&b, "T0-1", "5f0001")).unwrap(),
        b"first"
    );
    // the flag for shares does not cover data that is not one
    assert!(!write(&two, &["--replace"]).status.success());
    assert_eq!(
        fs::read(object_on_card(&b, "T0-1", "5f0001")).unwrap(),
        b"first"
    );

    assert!(write(&two, &["--replace-foreign"]).status.success());
    assert_eq!(
        fs::read(object_on_card(&b, "T0-1", "5f0001")).unwrap(),
        b"second"
    );
    let log = audit_text(&b);
    assert!(
        log.contains(&format!(
            r#""replaced_sha256":"{}""#,
            Sha256Hex::of(b"first").as_str()
        )),
        "{log}"
    );
}

#[test]
fn a_share_on_the_card_is_replaced_with_replace_alone() {
    let b = Bench::new();
    let (one, two) = (b.dir.path().join("one.pgp"), b.dir.path().join("two.pgp"));
    fs::write(&one, b"trust-ops share v1 ca=root set=00ff\nfirst").unwrap();
    fs::write(&two, b"trust-ops share v1 ca=root set=00ee\nsecond").unwrap();
    let write = |f: &std::path::Path, extra: &[&str]| {
        let mut args = vec!["--file", f.to_str().unwrap()];
        args.extend_from_slice(extra);
        b.card("write", "T0-1", "5f0111", &args)
    };
    assert!(write(&one, &[]).status.success());
    let refused = write(&two, &[]);
    assert!(!refused.status.success());
    let err = stderr(&refused);
    assert!(
        err.contains("trust-ops share of root (generation 00ff)") && err.contains("--replace"),
        "{err}"
    );
    assert!(!err.contains("--replace-foreign"), "{err}");
    assert!(write(&two, &["--replace"]).status.success());
}

/// A refusal after the session opened is in the log: the file does not end with
/// inputs and no verdict.
#[test]
fn a_card_that_is_not_in_the_manifest_is_refused_and_the_refusal_is_audited() {
    let b = Bench::new();
    let file = b.dir.path().join("share.pgp");
    fs::write(&file, b"x").unwrap();
    let o = b.card(
        "write",
        "STRANGER",
        "5f0001",
        &["--file", file.to_str().unwrap()],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("not a custodian"), "{}", stderr(&o));
    let log = audit_text(&b);
    assert!(
        log.contains(r#""outcome":"failed""#) && log.contains("not a custodian"),
        "{log}"
    );
    assert!(!b.cards().join("STRANGER").exists());
}
