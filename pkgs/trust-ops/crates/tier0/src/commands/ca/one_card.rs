// SPDX-License-Identifier: Apache-2.0
//! The whole tier 0 flow on one real YubiKey, through the same code the
//! commands run: threshold 1, one holder, the card found by serial over PC/SC.
//!
//! In order: `ca init` for the root and for the dev transport CA (two PIV
//! objects of the same card), the root signing the transport CA's request
//! (`for_ca`), the transport CA signing a node, `verify` on the tree, `card
//! list`, and `card clear` of both objects. The card decrypts each share on the
//! card, so the PIN is asked for and, with the root's policy (touch `on`), the
//! card is touched for the root's signature.
//!
//! The card must have its OpenPGP decryption key set to touch `on` or
//! stricter (the root's policy). Both PIV objects below are replaced, and their
//! previous content is put back at the end, however the test ends. It changes
//! no key, PIN or touch setting.
//!
//! Only built with `--features dev`, which lowers the threshold floor, lets the
//! root be made and makes the binary refuse prod. Run it by hand:
//!
//! ```text
//! TRUST_OPS_HW_SERIAL=... TRUST_OPS_HW_GPG=... TRUST_OPS_HW_PUBKEY=... \
//! TRUST_OPS_HW_FPR=... TRUST_OPS_HW_PIN=... TRUST_OPS_HW_MGMT_KEY=... \
//! cargo test -p trust-ops-tier0 --features dev -- --ignored --test-threads=1 one_card
//! ```
//!
//! `TRUST_OPS_HW_ROOT_OBJECT` (default `5fc11f`) and `TRUST_OPS_HW_OBJECT`
//! (default `5fc120`) are the PIV objects of the root's share and of the
//! transport CA's. `TRUST_OPS_HW_KEEP=<dir>` also saves the roster the test
//! builds (`tier0.json`, `tier1/export.json`, `tier0.sha256`: public material)
//! there for manual runs.

use std::path::Path;
use std::rc::Rc;

use clap::Parser;
use serde_json::json;
use trust_ops_card::ManagementKey;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::secret::Secret;

use super::{init, sign};
use crate::ca::record::CaRecordFile;
use crate::card::hw::{HwCards, Prompt};
use crate::card::{CardError, CardSet};
use crate::commands::card::{clear, list};
use crate::commands::verify;
use crate::gpg::Gpg;
use crate::hostcheck::testing::Fake;

/// Answers from the environment, so the test needs no terminal.
struct EnvPrompt {
    key: String,
    pin: String,
}

impl Prompt for EnvPrompt {
    fn management_key(&self, _: &str, _: &str) -> Result<ManagementKey, String> {
        ManagementKey::from_hex(&self.key).map_err(|e| e.to_string())
    }
    fn pin(&self, _: &str, _: &str) -> Result<Secret, String> {
        Ok(Secret::new(self.pin.clone().into_bytes()))
    }
    fn notice(&self, message: &str) {
        eprintln!("{message}");
    }
}

#[derive(Parser)]
struct InitCli {
    #[command(flatten)]
    args: init::Args,
}

#[derive(Parser)]
struct SignCli {
    #[command(flatten)]
    args: sign::Args,
}

#[derive(Parser)]
struct ListCli {
    #[command(flatten)]
    args: list::Args,
}

#[derive(Parser)]
struct ClearCli {
    #[command(flatten)]
    args: clear::Args,
}

/// Puts the object's old content back on drop, so a failed run leaves the card
/// as it was.
struct Restore<'a> {
    cards: &'a dyn Fn() -> HwCards,
    serial: &'a str,
    object: &'a str,
    before: Option<Vec<u8>>,
}

impl<'a> Restore<'a> {
    /// Remember what `object` holds now.
    fn of(cards: &'a dyn Fn() -> HwCards, serial: &'a str, object: &'a str) -> Self {
        let before = match cards().open(serial).unwrap().read_object(object) {
            Ok(bytes) => Some(bytes),
            Err(CardError::NoObject { .. }) => None,
            Err(e) => {
                panic!("cannot read {object} before the test, so it could not be restored: {e}")
            }
        };
        Self {
            cards,
            serial,
            object,
            before,
        }
    }
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        match (self.cards)().open(self.serial) {
            Ok(mut card) => {
                let old = self.before.as_deref().unwrap_or(&[]);
                if let Err(e) = card.write_object(self.object, old) {
                    eprintln!("COULD NOT RESTORE {}: {e}", self.object);
                }
            }
            Err(e) => eprintln!("COULD NOT RESTORE {}: {e}", self.object),
        }
    }
}

fn var(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("set {k}"))
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
#[ignore = "needs a YubiKey with the holder key on it; see the module docs"]
fn one_real_card_runs_the_whole_flow_with_threshold_one() {
    let serial = var("TRUST_OPS_HW_SERIAL");
    let gpg = var("TRUST_OPS_HW_GPG");
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fingerprint = var("TRUST_OPS_HW_FPR");
    let root_object = std::env::var("TRUST_OPS_HW_ROOT_OBJECT").unwrap_or_else(|_| "5fc11f".into());
    let object = std::env::var("TRUST_OPS_HW_OBJECT").unwrap_or_else(|_| "5fc120".into());
    assert_ne!(root_object, object, "the two shares need two objects");
    let prompt: Rc<dyn Prompt> = Rc::new(EnvPrompt {
        key: var("TRUST_OPS_HW_MGMT_KEY"),
        pin: var("TRUST_OPS_HW_PIN"),
    });
    let cards = || HwCards::new(Gpg::new(&gpg), Rc::clone(&prompt));

    // what the objects hold now, put back when the test ends however it ends
    let _restore_root = Restore::of(&cards, &serial, &root_object);
    let _restore_transport = Restore::of(&cards, &serial, &object);

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let doc = json!({
        "root_of_trust": "example",
        "ca_names": {"organization": "Example Corp", "unit": "Platform Security", "country": "DE"},
        "custodians": [{
            "name": "holder-1", "fingerprint": fingerprint,
            "public_key_armor": armor, "card_serial": serial
        }],
        "root": {"threshold": 1, "holders": [{"name": "holder-1", "piv_object": root_object}],
                 "card_policy": {"touch": "on", "min_pin_retries": 3}},
        "envs": {"dev": {"sites": {"site-a": {
            "trust_domain": "site-a.dev.test", "piv_object": object,
            "transport": {
                "threshold": 1, "holders": [{"name": "holder-1", "piv_object": object}]},
            "transport_names": {"dns_names": ["bao-1.example.test"]}}}}}
    });
    let text = serde_json::to_string(&doc).unwrap();
    let manifest = d.join("tier0.json");
    std::fs::write(&manifest, &text).unwrap();
    std::fs::create_dir(d.join("tier1")).unwrap();
    let export = d.join("tier1").join("export.json");
    std::fs::write(
        &export,
        r#"{"version":1,"env":"dev","site":"loc","operators":[
            {"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}"#,
    )
    .unwrap();
    let sha = Sha256Hex::of(text.as_bytes());
    // keep the roster for manual runs: `TRUST_OPS_HW_KEEP=<dir>` is then the
    // `--ceremony-dir`
    if let Ok(keep) = std::env::var("TRUST_OPS_HW_KEEP") {
        let keep = Path::new(&keep);
        std::fs::create_dir_all(keep.join("tier1")).unwrap();
        std::fs::copy(&manifest, keep.join("tier0.json")).unwrap();
        std::fs::copy(&export, keep.join("tier1").join("export.json")).unwrap();
        std::fs::write(keep.join("tier0.sha256"), format!("{}\n", sha.as_str())).unwrap();
    }
    // the arguments every command takes; `env` is left out for the root's
    let argv = |name: &str, env: Option<&str>, rest: &[&str]| -> Vec<String> {
        let mut v = vec![
            name.to_owned(),
            "--ceremony-dir".into(),
            s(d).into(),
            "--manifest-sha256".into(),
            sha.as_str().into(),
            "--actor".into(),
            "one-card-test".into(),
        ];
        if let Some(env) = env {
            v.extend(["--env".into(), env.into()]);
        }
        v.extend(rest.iter().map(|a| (*a).to_owned()));
        v
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let read = |rel: &str| std::fs::read_to_string(d.join(rel)).unwrap();

    // ca init: the root, then the transport CA; each key is made, split 1 of 1,
    // wrapped to the holder and written to its own object of the card (an
    // object that holds something is replaced; it was saved above)
    for (ca, env) in [("root", None), ("transport", Some("dev"))] {
        let mut args = vec!["--ca", ca, "--replace"];
        if ca == "transport" {
            args.extend(["--site", "site-a"]);
        }
        let a = argv("ca-init", env, &args);
        let cli = InitCli::try_parse_from(a).unwrap();
        init::execute(&cli.args, &Fake::good(), &mut cards(), now).unwrap();
    }
    let record = |rel: &str| CaRecordFile::parse(&read(rel)).unwrap();
    let (root_rec, transport_rec) = (
        record("ca/root/ca-record.json"),
        record("ca/dev-site-a-transport/ca-record.json"),
    );
    assert_eq!((root_rec.threshold, transport_rec.threshold), (1, 1));
    for (rec, obj) in [(&root_rec, &root_object), (&transport_rec, &object)] {
        let on_card = cards().open(&serial).unwrap().read_object(obj).unwrap();
        assert_eq!(
            Sha256Hex::of(&on_card).as_str(),
            rec.holders[0].artifact_sha256,
            "{obj} holds what the record names"
        );
    }

    // what the witnesses would record after each command
    let head = || {
        verify::verify(d, Some(sha.as_str()), false, None)
            .head
            .unwrap()
    };

    // ca sign: the root's card decrypts its share (a touch) and signs the
    // transport CA's request; the ticket says which CA it is for
    let t_csr = d.join("ca/dev-site-a-transport/ca.csr.pem");
    let t_csr_text = std::fs::read_to_string(&t_csr).unwrap();
    let t_ticket = d.join("transport.ticket.json");
    std::fs::write(
        &t_ticket,
        json!({
            "id": "transport-ca", "ca": "root", "env": "dev",
            "csr_sha256": Sha256Hex::of(t_csr_text.as_bytes()).as_str(),
            "profile": "sub-ca", "subject_cn": "example dev-site-a-transport CA",
            "for_ca": "dev-site-a-transport", "san": [], "ttl_days": 30
        })
        .to_string(),
    )
    .unwrap();
    // what a custodian would have brought apart from the tree
    let approved = |p: &Path| {
        Sha256Hex::of(&std::fs::read(p).unwrap())
            .as_str()
            .to_owned()
    };
    let a = argv(
        "ca-sign",
        None,
        &[
            "--ca",
            "root",
            "--csr",
            s(&t_csr),
            "--ticket",
            s(&t_ticket),
            "--ticket-sha256",
            &approved(&t_ticket),
            "--audit-head",
            &head(),
        ],
    );
    let cli = SignCli::try_parse_from(a).unwrap();
    sign::execute(&cli.args, &Fake::good(), &mut cards(), now).unwrap();
    assert!(
        d.join("ca/dev-site-a-transport/ca.crt.pem").exists(),
        "the transport CA's certificate is installed"
    );

    // ca sign: the transport CA's card decrypts its share and the key signs a
    // node certificate, with the tree's defaults for every path
    let node = crate::ca::key::CaKey::generate().unwrap();
    let node_csr = crate::ca::x509::pem(
        "CERTIFICATE REQUEST",
        &crate::ca::x509::csr(&node, &trust_ops_core::roster::tier0::NO_CA_NAMES, "bao-1").unwrap(),
    );
    let csr_path = d.join("node.csr.pem");
    std::fs::write(&csr_path, &node_csr).unwrap();
    let ticket = d.join("node.ticket.json");
    std::fs::write(
        &ticket,
        json!({
            "id": "node-bao-1", "ca": "dev-site-a-transport", "env": "dev",
            "csr_sha256": Sha256Hex::of(node_csr.as_bytes()).as_str(),
            "profile": "node", "subject_cn": "bao-1",
            "san": ["bao-1.example.test"], "ttl_days": 30
        })
        .to_string(),
    )
    .unwrap();
    let a = argv(
        "ca-sign",
        Some("dev"),
        &[
            "--ca",
            "transport",
            "--site",
            "site-a",
            "--csr",
            s(&csr_path),
            "--ticket",
            s(&ticket),
            "--ticket-sha256",
            &approved(&ticket),
            "--audit-head",
            &head(),
        ],
    );
    let cli = SignCli::try_parse_from(a).unwrap();
    sign::execute(&cli.args, &Fake::good(), &mut cards(), now).unwrap();
    let der = crate::ca::x509::pem_decode("CERTIFICATE", &read("issued/node-bao-1/cert.crt.pem"))
        .unwrap();
    let point = node.public_point();
    assert!(
        der.windows(point.len()).any(|w| w == point),
        "the certificate carries the node's key"
    );
    assert_eq!(
        read("issued/node-bao-1/chain.pem")
            .matches("BEGIN CERTIFICATE")
            .count(),
        3,
        "the chain is the certificate, the transport CA and the root"
    );

    // the tree, with no card
    let found = verify::verify(d, Some(sha.as_str()), false, None);
    assert!(found.errors.is_empty(), "{:?}", found.errors);

    // card list: both shares are where the manifest says
    let a = argv("card-list", Some("dev"), &["--serial", &serial]);
    let cli = ListCli::try_parse_from(a).unwrap();
    let lines = list::execute(&cli.args, &Fake::good(), &mut cards()).unwrap();
    let listing = lines.join("\n");
    for (label, obj) in [("root", &root_object), ("dev-site-a-transport", &object)] {
        assert!(
            listing.contains(label) && listing.contains(obj.as_str()),
            "{label} on {obj}: {listing}"
        );
    }

    // card clear: both objects, each of which says what it removed
    for obj in [&root_object, &object] {
        let a = argv(
            "card-clear",
            Some("dev"),
            &["--serial", &serial, "--object", obj, "--replace"],
        );
        let cli = ClearCli::try_parse_from(a).unwrap();
        let out = clear::execute(&cli.args, &Fake::good(), &mut cards()).unwrap();
        assert!(matches!(out, clear::Cleared::Removed(_)), "{obj}");
        let now_held = cards().open(&serial).unwrap().read_object(obj);
        assert!(
            matches!(&now_held, Ok(b) if b.is_empty())
                || matches!(now_held, Err(CardError::NoObject { .. })),
            "{obj} is empty"
        );
    }
}
