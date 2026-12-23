// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops roster ...` (design 12.5): the Tier 1
//! manifest carries no Tier 0 section, and `export-operators` writes the
//! identity-only export the offline tool checks disjointness against.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use trust_ops_core::roster::cross;

const ARMOR: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

fn manifest() -> Value {
    json!({
        "root_of_trust": "example", "site": "loc", "env": "dev", "threshold": 2,
        "operators": (1..=3).map(|i| json!({
            "name": format!("op{i}"), "role": "custodian",
            "fingerprint": format!("{:040X}", 0x2000 + i),
            "public_key_armor": ARMOR, "card_serial": format!("T1-{i}")
        })).collect::<Vec<_>>()
    })
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_trust-ops"))
}

fn write(dir: &tempfile::TempDir, name: &str, v: &Value) -> PathBuf {
    let p = dir.path().join(name);
    fs::write(&p, v.to_string()).unwrap();
    p
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn run(args: &[&std::ffi::OsStr]) -> Output {
    bin().args(args).output().unwrap()
}

#[test]
fn a_tier1_manifest_validates_and_a_leftover_tier0_section_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let ok = write(&d, "site.json", &manifest());
    custodians(&d, "t0-1", 0x1001);
    let o = run(&["roster".as_ref(), "validate".as_ref(), ok.as_os_str()]);
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));

    let mut m = manifest();
    m["tier0"] = json!({"cas": []});
    let bad = write(&d, "leftover.json", &m);
    let o = run(&["roster".as_ref(), "validate".as_ref(), bad.as_os_str()]);
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("does not parse"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn export_operators_writes_identities_only_and_never_overwrites() {
    let d = tempfile::tempdir().unwrap();
    let site = write(&d, "site.json", &manifest());
    custodians(&d, "t0-1", 0x1001);
    let out = d.path().join("export.json");
    let args = |site: &PathBuf, out: &PathBuf| {
        run(&[
            "roster".as_ref(),
            "export-operators".as_ref(),
            "--manifest".as_ref(),
            site.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ])
    };

    let o = args(&site, &out);
    assert!(o.status.success(), "{}{}", text(&o.stdout), text(&o.stderr));
    let body = fs::read_to_string(&out).unwrap();
    assert!(!body.contains("PGP") && !body.contains("role"), "{body}");
    let e = cross::parse_export(&body).unwrap();
    assert_eq!(e.operators.len(), 3);
    assert_eq!(e.site, "loc");
    // The printed digest is the file's, which the audit header will record.
    let want = trust_ops_core::audit::Sha256Hex::of(body.as_bytes());
    assert!(
        text(&o.stdout).contains(want.as_str()),
        "{}",
        text(&o.stdout)
    );

    let again = args(&site, &out);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("cannot create"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        body,
        "the export is untouched"
    );
}

#[test]
fn an_invalid_roster_exports_nothing() {
    let d = tempfile::tempdir().unwrap();
    let mut m = manifest();
    m["operators"][0]["fingerprint"] = "PLACEHOLDER-1".into();
    let site = write(&d, "site.json", &m);
    custodians(&d, "t0-1", 0x1001);
    let out = d.path().join("export.json");
    let o = run(&[
        "roster".as_ref(),
        "export-operators".as_ref(),
        "--manifest".as_ref(),
        site.as_os_str(),
        "--out".as_ref(),
        out.as_os_str(),
    ]);
    assert!(!o.status.success());
    assert!(
        text(&o.stderr).contains("E_FINGERPRINT"),
        "{}",
        text(&o.stderr)
    );
    assert!(!out.exists(), "an invalid roster must not yield an export");
}

/// `custodians.json` beside the rosters of `dir`, with one custodian.
fn custodians(dir: &tempfile::TempDir, name: &str, fingerprint: u32) {
    write(
        dir,
        "custodians.json",
        &json!({"version": 1, "overlap_exceptions": [], "custodians": [{
            "name": name, "fingerprint": format!("{fingerprint:040X}"), "card_serial": "T0-1"
        }]}),
    );
}

/// The three commands that compare the roster with the custodians.
fn checking(dir: &tempfile::TempDir, extra: &[&str]) -> Vec<(&'static str, Output)> {
    let site = write(dir, "roster.json", &manifest());
    let out = dir.path().join("export.json");
    let _ = fs::remove_file(&out);
    let site_dir = dir.path().to_str().unwrap();
    let with = |args: &[&str]| {
        let mut c = bin();
        c.args(args).args(["--site-dir", site_dir]).args(extra);
        c.env_remove("TRUST_OPS_MANIFEST")
            .env_remove("TRUST_OPS_ROSTER_SHA256");
        c.output().unwrap()
    };
    assert!(site.exists());
    vec![
        ("validate", with(&["roster", "validate"])),
        (
            "export-operators",
            with(&["roster", "export-operators", "--out", out.to_str().unwrap()]),
        ),
        (
            "ceremony init",
            with(&[
                "ceremony",
                "init",
                "--node",
                "nowhere",
                "--actor",
                "a",
                "--out-dir",
                dir.path().join("artifacts").to_str().unwrap(),
            ]),
        ),
    ]
}

fn said(o: &Output) -> String {
    text(&o.stdout) + &text(&o.stderr)
}

#[test]
fn a_roster_is_refused_without_the_custodians_unless_told_there_are_none() {
    let d = tempfile::tempdir().unwrap();
    for (cmd, o) in checking(&d, &[]) {
        assert!(!o.status.success(), "{cmd}");
        assert!(said(&o).contains("--no-custodians"), "{cmd}: {}", said(&o));
    }
    assert!(!d.path().join("export.json").exists());
    assert!(
        !d.path().join("audit").exists(),
        "a refused run writes nothing"
    );

    for (cmd, o) in checking(&d, &["--no-custodians"]) {
        // init goes on to the unknown node
        if cmd == "ceremony init" {
            assert!(said(&o).contains("is not in the manifest"), "{}", said(&o));
        } else {
            assert!(o.status.success(), "{cmd}: {}", said(&o));
        }
        assert!(
            said(&o).contains("disjointness was not checked"),
            "{cmd}: {}",
            said(&o)
        );
    }
}

#[test]
fn a_custodian_in_the_roster_is_refused() {
    let d = tempfile::tempdir().unwrap();
    custodians(&d, "op2", 0x1001);
    for (cmd, o) in checking(&d, &[]) {
        assert!(!o.status.success(), "{cmd}");
        assert!(said(&o).contains("E_OVERLAP"), "{cmd}: {}", said(&o));
    }
    assert!(!d.path().join("export.json").exists());

    custodians(&d, "t0-1", 0x1001);
    let ran = checking(&d, &[]);
    assert!(
        ran[0].1.status.success() && ran[1].1.status.success(),
        "{}",
        said(&ran[0].1)
    );
}

#[test]
fn skipping_custodians_that_are_there_is_refused() {
    let d = tempfile::tempdir().unwrap();
    custodians(&d, "t0-1", 0x1001);
    for (cmd, o) in checking(&d, &["--no-custodians"]) {
        assert!(!o.status.success(), "{cmd}");
        assert!(said(&o).contains("is refused"), "{cmd}: {}", said(&o));
    }
}
