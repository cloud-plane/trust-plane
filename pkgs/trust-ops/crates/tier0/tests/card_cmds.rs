// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops-tier0 card write|read|attest|list|clear` over the
//! software card simulator (design 12.7). The binary is run as an operator
//! would run it: files in, files and hashes out, every action audited by hash
//! and never by content.
#![cfg(feature = "dev")]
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

fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn write_file(b: &Bench, name: &str, bytes: &[u8]) -> String {
    let p = b.dir.path().join(name);
    fs::write(&p, bytes).unwrap();
    p.to_str().unwrap().to_owned()
}

#[test]
fn list_shows_the_objects_the_manifest_names_and_the_cards_state() {
    let b = Bench::new();
    let o = b.card_list("T0-1", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(
        out.starts_with("card T0-1 (t0-1): touch on, 3 PIN tries left"),
        "{out}"
    );
    // one line per CA the holder serves, derived from the CA
    for (object, label) in [
        ("5f0100", "root"),
        ("5f0111", "dev-transport"),
        ("5f0121", "dev-admin"),
        ("5f0112", "stage-transport"),
    ] {
        let line = out
            .lines()
            .find(|l| l.starts_with(object))
            .unwrap_or_else(|| panic!("{object} not listed: {out}"));
        assert!(line.contains(label) && line.ends_with("empty"), "{line}");
    }
    let log = audit_text(&b);
    assert!(log.contains("card_list"), "{log}");
    assert!(
        log.contains(r#""objects":4"#) && log.contains(r#""empty":4"#),
        "{log}"
    );
}

#[test]
fn list_tells_a_share_from_foreign_data_and_flags_a_share_in_the_wrong_object() {
    let b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    assert!(b.init("transport", "dev", &[]).status.success());
    // a foreign object, one outside the manifest
    let foreign = write_file(&b, "foreign.bin", b"someone else's data");
    assert!(
        b.card("write", "T0-1", "5f0001", &["--file", &foreign])
            .status
            .success()
    );
    // the dev transport's share put where the root's belongs
    let out = b.dir.path().join("t.bin");
    assert!(
        b.card("read", "T0-1", "5f0111", &["--out", out.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        b.card(
            "write",
            "T0-1",
            "5f0100",
            &["--file", out.to_str().unwrap(), "--replace"]
        )
        .status
        .success()
    );

    let o = b.card_list("T0-1", &["--also", "5f0001", "--also", "5F0001"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    let line = |obj: &str| out.lines().find(|l| l.starts_with(obj)).unwrap().to_owned();
    assert!(
        line("5f0111").contains("trust-ops share of dev-transport, generation"),
        "{out}"
    );
    assert!(
        line("5f0100").contains("WRONG CA: this object is for root"),
        "{out}"
    );
    assert!(
        line("5f0001").contains("data that is not a trust-ops share, 19 bytes"),
        "{out}"
    );
    assert_eq!(
        out.matches("5f0001").count(),
        1,
        "named twice, listed once: {out}"
    );
    // listing exports nothing and logs no content
    let log = audit_text(&b);
    assert!(!log.contains("someone else"), "{log}");
    assert!(log.contains(r#""foreign":1"#), "{log}");
}

#[test]
fn list_reports_a_card_weaker_than_the_policy_without_refusing() {
    let b = Bench::new();
    fs::write(b.cards().join("T0-1").join("touch"), "off\n").unwrap();
    let o = b.card_list("T0-1", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("touch off"), "{out}");
    assert!(
        out.lines()
            .find(|l| l.starts_with("5f0100"))
            .unwrap()
            .contains("POLICY: card T0-1: touch policy is off"),
        "{out}"
    );
}

#[test]
fn list_refuses_a_stranger_and_a_bad_object_name() {
    let b = Bench::new();
    fs::create_dir_all(b.cards().join("STRANGER")).unwrap();
    let o = b.card_list("STRANGER", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("not a custodian"), "{}", stderr(&o));
    let o = b.card_list("T0-1", &["--also", "7e0001"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--also 7e0001"), "{}", stderr(&o));
}

#[test]
fn clear_removes_foreign_data_only_when_told_to_and_audits_what_it_removed() {
    let b = Bench::new();
    let file = write_file(&b, "x.bin", b"data nobody should keep");
    let digest = Sha256Hex::of(b"data nobody should keep");
    assert!(
        b.card("write", "T0-1", "5f0001", &["--file", &file])
            .status
            .success()
    );

    let o = b.card("clear", "T0-1", "5f0001", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--replace-foreign"), "{}", stderr(&o));
    assert_eq!(
        fs::read(object_on_card(&b, "T0-1", "5f0001")).unwrap(),
        b"data nobody should keep",
        "a refusal leaves the object alone"
    );

    let o = b.card("clear", "T0-1", "5f0001", &["--replace-foreign"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains(digest.as_str()), "{}", stdout(&o));
    // a card reports an emptied object as absent, and so do the software cards
    assert!(!object_on_card(&b, "T0-1", "5f0001").exists());

    let log = audit_text(&b);
    assert!(log.contains("card_clear"), "{log}");
    assert!(
        log.contains(&format!(r#""replaced_sha256":"{}""#, digest.as_str())),
        "{log}"
    );
    assert!(!log.contains("nobody should keep"), "{log}");

    // and again: nothing to do, said so, still audited
    let o = b.card("clear", "T0-1", "5f0001", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("already empty"), "{}", stdout(&o));
}

#[test]
fn clear_retires_a_share_with_replace_and_list_then_shows_it_empty() {
    let b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    let o = b.card("clear", "T0-2", "5f0100", &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("--replace"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("--replace-foreign"), "{}", stderr(&o));
    let o = b.card("clear", "T0-2", "5f0100", &["--replace"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&b.card_list("T0-2", &[]));
    assert!(
        out.lines()
            .find(|l| l.starts_with("5f0100"))
            .unwrap()
            .ends_with("empty"),
        "{out}"
    );
    // the other holders' shares are untouched
    let other = stdout(&b.card_list("T0-1", &[]));
    assert!(other.contains("trust-ops share of root"), "{other}");
}

#[test]
fn clear_of_the_roots_object_is_refused_in_a_dev_build() {
    let mut b = Bench::new();
    b.hook = false;
    let o = b.card("clear", "T0-1", "5f0100", &["--replace"]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("root CA"), "{}", stderr(&o));
    let file = write_file(&b, "x.bin", b"x");
    let o = b.card("write", "T0-1", "5f0100", &["--file", &file]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("root CA"), "{}", stderr(&o));
    let out = b.dir.path().join("r.bin");
    let o = b.card("read", "T0-1", "5f0100", &["--out", out.to_str().unwrap()]);
    assert!(!o.status.success(), "an export is not an inspection");
    assert!(stderr(&o).contains("root CA"), "{}", stderr(&o));
}

#[test]
fn list_and_attest_may_inspect_a_root_holders_card_in_a_dev_build() {
    let mut b = Bench::new();
    assert!(b.init("root", "dev", &[]).status.success());
    b.hook = false;
    let o = b.card_list("T0-1", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stdout(&o).contains("5f0100  root"), "{}", stdout(&o));
    let o = b.card("attest", "T0-1", "5f0100", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(audit_text(&b).contains("card_list"));
}
