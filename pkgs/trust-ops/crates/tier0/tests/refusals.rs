// SPDX-License-Identifier: Apache-2.0
//! Refusals `trust-ops-tier0 ca init` and `card` make before they touch a
//! card, run as an operator would run them (design 4.1, 12.7). Everything that
//! needs a card is tested on virtual cards, in `tests/virtual-cards`.
//! Hosts are not ceremony hosts, so runs pass `--degraded`.
#![cfg(feature = "dev")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use trust_ops_core::audit::Sha256Hex;

/// The dev build's test hook that lets a test run the root with `--degraded`.
/// A run without it is gated as prod.
const ROOT_HOOK: &str = "TRUST_OPS_SIMULATED_ROOT_OK";

fn gpg(home: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("gpg")
        .env("GNUPGHOME", home)
        .args(["--batch", "--no-tty", "--pinentry-mode", "loopback"])
        .args(["--passphrase", "", "--disable-dirmngr"])
        .args(args)
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(String::from_utf8(out.stdout).unwrap())
}

/// Five custodians with real public keys; card serials `T0-1` to `T0-5`.
fn custodians() -> (Vec<Value>, Vec<String>) {
    // `gpg-agent` now and then cannot read back a key file it wrote itself:
    // start again from a new home.
    for _ in 1..3 {
        match try_custodians() {
            Err(e) if e.contains("Corrupted protection") => {}
            done => return done.expect("gpg"),
        }
    }
    try_custodians().expect("gpg")
}

fn try_custodians() -> Result<(Vec<Value>, Vec<String>), String> {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let mut fingerprints = Vec::new();
    let custodians = (1..=5)
        .map(|i| {
            let uid = format!("t0-{i} <t0-{i}@example.test>");
            gpg(h, &["--quick-generate-key", &uid, "ed25519", "cert", "0"])?;
            let listing = gpg(h, &["--with-colons", "--list-keys", &uid])?;
            let fingerprint = listing
                .lines()
                .find(|l| l.starts_with("fpr:"))
                .and_then(|l| l.split(':').nth(9))
                .unwrap()
                .to_owned();
            gpg(
                h,
                &["--quick-add-key", &fingerprint, "cv25519", "encr", "0"],
            )?;
            let public = gpg(h, &["--armor", "--export", &fingerprint])?;
            fingerprints.push(fingerprint.clone());
            Ok(
                json!({"name": format!("t0-{i}"), "fingerprint": fingerprint,
                      "public_key_armor": public, "card_serial": format!("T0-{i}")}),
            )
        })
        .collect::<Result<Vec<Value>, String>>()?;
    let _ = Command::new("gpgconf")
        .env("GNUPGHOME", h)
        .args(["--kill", "all"])
        .stdout(Stdio::null())
        .status();
    Ok((custodians, fingerprints))
}

/// A ceremony directory: the manifest and a Tier 1 export whose first
/// operator has `operator` as fingerprint.
struct Ceremony {
    dir: tempfile::TempDir,
    pin: String,
    hook: bool,
}

impl Ceremony {
    fn new(passphrase_layer: bool) -> Self {
        Self::with_operator(passphrase_layer, None)
    }

    fn with_operator(passphrase_layer: bool, overlap: Option<usize>) -> Self {
        let (custodians, fingerprints) = custodians();
        let holders: Value = (1..=5)
            .map(|i| json!({"name": format!("t0-{i}")}))
            .collect();
        let document = json!({
            "root_of_trust": "example",
            "custodians": custodians,
            "root": {"threshold": 3, "holders": holders,
                     "card_policy": {"touch": "on", "min_pin_retries": 3}},
            "envs": {"dev": {"sites": {"site-a": {
                "trust_domain": "site-a.dev.test", "piv_object": "5fc10e",
                "transport": {"threshold": 3, "passphrase_layer": passphrase_layer,
                              "holders": holders}}}}}
        });
        let operator =
            overlap.map_or_else(|| format!("{:040X}", 0x2001), |i| fingerprints[i].clone());
        let export = json!({"version": 1, "env": "dev", "site": "loc", "operators": [
            {"name": "op1", "fingerprint": operator, "card_serial": "T1-1"}]});
        let dir = tempfile::tempdir().unwrap();
        let text = document.to_string();
        fs::write(dir.path().join("tier0.json"), &text).unwrap();
        fs::create_dir(dir.path().join("tier1")).unwrap();
        fs::write(dir.path().join("tier1/export.json"), export.to_string()).unwrap();
        Self {
            pin: Sha256Hex::of(text.as_bytes()).as_str().to_owned(),
            dir,
            hook: true,
        }
    }

    /// The tool with the session inputs, but no actor.
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_trust-ops-tier0"));
        c.env_remove(ROOT_HOOK)
            .envs(self.hook.then_some((ROOT_HOOK, "1")))
            .stdin(Stdio::null())
            .args(args)
            .arg("--ceremony-dir")
            .arg(self.dir.path())
            .args(["--manifest-sha256", &self.pin, "--degraded"]);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).args(["--actor", "ci"]).output().unwrap()
    }

    /// `card <sub> --env dev --serial <serial> <rest>`.
    fn card(&self, sub: &str, serial: &str, rest: &[&str]) -> Output {
        let mut args = vec!["card", sub, "--env", "dev", "--serial", serial];
        args.extend_from_slice(rest);
        self.run(&args)
    }

    fn audit(&self) -> PathBuf {
        self.dir.path().join("audit")
    }

    fn audit_text(&self) -> String {
        fs::read_dir(self.audit())
            .unwrap()
            .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
            .collect()
    }

    fn assert_nothing_written(&self) {
        assert!(!self.dir.path().join("ca").exists(), "no CA files");
    }
}

fn refused(output: &Output, says: &str) {
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{err}");
    assert!(err.contains(says), "no {says:?} in: {err}");
}

const INIT: [&str; 4] = ["ca", "init", "--ca", "root"];

#[test]
fn a_ca_with_a_passphrase_layer_is_refused_not_created_without_it() {
    let c = Ceremony::new(true);
    let o = c.run(&[
        "ca",
        "init",
        "--ca",
        "transport",
        "--env",
        "dev",
        "--site",
        "site-a",
    ]);
    refused(&o, "passphrase_layer");
    c.assert_nothing_written();
}

#[test]
fn a_wrong_pin_or_an_overlap_stops_before_the_cards_are_touched() {
    let mut c = Ceremony::new(false);
    c.pin = "0".repeat(64);
    let o = c.run(&INIT);
    refused(&o, "");
    assert!(
        !c.audit().exists(),
        "nothing audited for an unpinned document"
    );
    c.assert_nothing_written();

    // A Tier 1 operator that is also a Tier 0 custodian fails the roster.
    let c = Ceremony::with_operator(false, Some(0));
    refused(&c.run(&INIT), "E_OVERLAP");
    c.assert_nothing_written();
}

#[test]
fn the_audit_options_are_required_and_prod_is_refused_in_a_dev_build() {
    let c = Ceremony::new(false);
    refused(&c.command(&INIT).output().unwrap(), "--actor <ACTOR>");
    let o = c.run(&["ca", "init", "--ca", "root", "--env", "prod"]);
    refused(&o, "a dev build refuses prod");
    c.assert_nothing_written();
}

#[test]
fn a_card_that_is_not_in_the_manifest_is_refused_and_the_refusal_is_audited() {
    let c = Ceremony::new(false);
    let file = c.dir.path().join("x");
    fs::write(&file, b"x").unwrap();
    let file = file.to_str().unwrap();
    let o = c.card("write", "STRANGER", &["--object", "5f0001", "--file", file]);
    refused(&o, "not a custodian's card");
    let log = c.audit_text();
    assert!(
        log.contains(r#""outcome":"failed""#) && log.contains("not a custodian"),
        "{log}"
    );
}

#[test]
fn a_missing_input_stops_before_the_card() {
    let c = Ceremony::new(false);
    let o = c.card(
        "write",
        "T0-1",
        &["--object", "5f0001", "--file", "/nonexistent/file"],
    );
    refused(&o, "/nonexistent/file");
}

#[test]
fn list_refuses_a_stranger_and_a_bad_object_name() {
    let c = Ceremony::new(false);
    refused(&c.card("list", "STRANGER", &[]), "not a custodian");
    refused(
        &c.card("list", "T0-1", &["--also", "7e0001"]),
        "--also 7e0001",
    );
}

#[test]
fn clear_of_the_roots_object_is_refused_in_a_dev_build() {
    let mut c = Ceremony::new(false);
    c.hook = false;
    let out = c.dir.path().join("r.bin");
    let file = c.dir.path().join("x.bin");
    fs::write(&file, b"x").unwrap();
    for (sub, rest) in [
        ("clear", vec!["--replace"]),
        ("write", vec!["--file", file.to_str().unwrap()]),
        // an export is not an inspection
        ("read", vec!["--out", out.to_str().unwrap()]),
    ] {
        let mut args = vec!["--object", "5fc10d"];
        args.extend(rest);
        refused(&c.card(sub, "T0-1", &args), "root CA");
    }
    assert!(!out.exists());
}
