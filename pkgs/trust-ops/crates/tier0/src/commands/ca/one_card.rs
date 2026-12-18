// SPDX-License-Identifier: Apache-2.0
//! A whole ceremony on one real YubiKey, through the same code `ca init` and
//! `ca sign` run: threshold 1, one holder, the card found by serial over PC/SC,
//! the share written to a PIV object, read back and decrypted on the card.
//!
//! Only built with `--features one-card-test`, which lowers the threshold
//! floor and makes the binary refuse prod. Run it by hand:
//!
//! ```text
//! TRUST_OPS_HW_SERIAL=... TRUST_OPS_HW_GPG=... TRUST_OPS_HW_PUBKEY=... \
//! TRUST_OPS_HW_FPR=... TRUST_OPS_HW_PIN=... TRUST_OPS_HW_MGMT_KEY=... \
//! cargo test -p trust-ops-tier0 --features one-card-test -- --ignored --test-threads=1 one_card
//! ```
//!
//! `TRUST_OPS_HW_KEEP=<dir>` also saves the roster the test builds (`tier0.json`,
//! `export.json`, `tier0.sha256`: public material) there for manual runs.
//!
//! The CA is the dev transport CA (default card policy), so no touch setting
//! of the card has to change. The root is a software key made in the test: it
//! only signs the transport CA's certificate, which a real ceremony would get
//! from the root cards. `TRUST_OPS_HW_OBJECT` (default `5f00fe`) is the PIV
//! object the share goes to; its previous content is put back at the end.

use std::path::Path;
use std::rc::Rc;

use clap::Parser;
use serde_json::json;
use trust_ops_card::ManagementKey;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::secret::Secret;

use super::{init, sign};
use crate::ca::card::{CardError, CardSet};
use crate::ca::gpg::Gpg;
use crate::ca::hw::{HwCards, Prompt};
use crate::ca::key::CaKey;
use crate::ca::record::CaRecordFile;
use crate::ca::x509::{self, CaCertParams, IssueParams, Profile};
use crate::hostcheck::testing::Fake;

/// Answers from the environment, so the test needs no terminal.
struct EnvPrompt {
    key: String,
    pin: String,
}

impl Prompt for EnvPrompt {
    fn management_key(&self, _: &str) -> Result<ManagementKey, String> {
        ManagementKey::from_hex(&self.key).map_err(|e| e.to_string())
    }
    fn pin(&self, _: &str) -> Result<Secret, String> {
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

/// Puts the object's old content back on drop, so a failed run leaves the card
/// as it was.
struct Restore<'a> {
    cards: &'a dyn Fn() -> HwCards,
    serial: &'a str,
    object: &'a str,
    before: Option<Vec<u8>>,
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
fn one_real_card_runs_init_and_sign_with_threshold_one() {
    let serial = var("TRUST_OPS_HW_SERIAL");
    let gpg = var("TRUST_OPS_HW_GPG");
    let armor = std::fs::read_to_string(var("TRUST_OPS_HW_PUBKEY")).unwrap();
    let fingerprint = var("TRUST_OPS_HW_FPR");
    let object = std::env::var("TRUST_OPS_HW_OBJECT").unwrap_or_else(|_| "5f00fe".into());
    let prompt: Rc<dyn Prompt> = Rc::new(EnvPrompt {
        key: var("TRUST_OPS_HW_MGMT_KEY"),
        pin: var("TRUST_OPS_HW_PIN"),
    });
    let cards = || HwCards::new(Gpg::new(&gpg), Rc::clone(&prompt));

    // what the object holds now, put back when the test ends however it ends
    let before = match cards().open(&serial).unwrap().read_object(&object) {
        Ok(bytes) => Some(bytes),
        Err(CardError::NoObject { .. }) => None,
        Err(e) => panic!("cannot read {object} before the test, so it could not be restored: {e}"),
    };
    let _restore = Restore {
        cards: &cards,
        serial: &serial,
        object: &object,
        before,
    };

    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let doc = json!({
        "root_of_trust": "example",
        "custodians": [{
            "name": "holder-1", "fingerprint": fingerprint,
            "public_key_armor": armor, "card_serial": serial
        }],
        "root": {"threshold": 1, "holders": [{"name": "holder-1", "piv_object": "5f00fd"}],
                 "card_policy": {"touch": "on", "min_pin_retries": 3}},
        "envs": {"dev": {"transport": {
            "threshold": 1, "holders": [{"name": "holder-1", "piv_object": object}]}}}
    });
    let text = serde_json::to_string(&doc).unwrap();
    let manifest = d.join("tier0.json");
    std::fs::write(&manifest, &text).unwrap();
    let export = d.join("export.json");
    std::fs::write(
        &export,
        r#"{"version":1,"env":"dev","site":"loc","operators":[
            {"name":"op1","fingerprint":"0000000000000000000000000000000000002001","card_serial":"T1-1"}]}"#,
    )
    .unwrap();
    let sha = Sha256Hex::of(text.as_bytes());
    // keep the roster for manual runs: `TRUST_OPS_HW_KEEP=<dir>`
    if let Ok(keep) = std::env::var("TRUST_OPS_HW_KEEP") {
        let keep = Path::new(&keep);
        std::fs::create_dir_all(keep).unwrap();
        std::fs::copy(&manifest, keep.join("tier0.json")).unwrap();
        std::fs::copy(&export, keep.join("export.json")).unwrap();
        std::fs::write(keep.join("tier0.sha256"), format!("{}\n", sha.as_str())).unwrap();
    }
    let session = |extra: &mut Vec<String>| {
        for a in [
            "--manifest",
            s(&manifest),
            "--env",
            "dev",
            "--tier1-operators",
            s(&export),
            "--manifest-sha256",
            sha.as_str(),
            "--degraded",
            "--audit-dir",
            s(&d.join("audit")),
            "--actor",
            "one-card-test",
        ] {
            extra.push(a.to_owned());
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // ca init: key, 1-of-1 split, wrapped to the holder, written to the card
    let out = d.join("out");
    let mut argv = vec!["ca-init".to_owned()];
    session(&mut argv);
    // the object may hold something (it is backed up above), so replace it
    for a in [
        "--ca",
        "transport",
        "--out",
        s(&out),
        "--gpg",
        &gpg,
        "--replace",
    ] {
        argv.push(a.to_owned());
    }
    let cli = InitCli::try_parse_from(argv).unwrap();
    init::execute(&cli.args, &Fake::good(), &mut cards(), now).unwrap();
    let ca_dir = out.join("dev-transport");
    let record =
        CaRecordFile::parse(&std::fs::read_to_string(ca_dir.join("ca-record.json")).unwrap())
            .unwrap();
    assert_eq!(record.threshold, 1);
    let on_card = cards().open(&serial).unwrap().read_object(&object).unwrap();
    assert_eq!(
        Sha256Hex::of(&on_card).as_str(),
        record.holders[0].artifact_sha256
    );

    // a software root signs the transport CA's request, as the root cards would
    let root = CaKey::generate().unwrap();
    let root_der = x509::self_signed_root(
        &root,
        &CaCertParams {
            cn: "example Root CA",
            serial: [1; 20],
            not_before: now,
            days: 30,
            path_len: 1,
        },
    )
    .unwrap();
    let issuer = x509::parse_issuer_cert(&root_der).unwrap();
    let t_csr = x509::pem_decode(
        "CERTIFICATE REQUEST",
        &std::fs::read_to_string(ca_dir.join("ca.csr.pem")).unwrap(),
    )
    .unwrap();
    let t_point = x509::parse_csr(&t_csr).unwrap().point;
    let t_cert = x509::issue(
        &root,
        &issuer,
        &IssueParams {
            profile: Profile::SubCa,
            subject_cn: "example dev-transport CA",
            subject_point: &t_point,
            sans: &[],
            serial: [2; 20],
            not_before: now,
            days: 30,
        },
    )
    .unwrap();
    let t_cert_path = d.join("transport.crt.pem");
    std::fs::write(&t_cert_path, x509::pem("CERTIFICATE", &t_cert)).unwrap();

    // ca sign: the one card is asked for its PIN, decrypts the share on the
    // card, and the reconstructed key signs a node certificate
    let node = CaKey::generate().unwrap();
    let node_csr = x509::pem("CERTIFICATE REQUEST", &x509::csr(&node, "bao-1").unwrap());
    let csr_path = d.join("node.csr.pem");
    std::fs::write(&csr_path, &node_csr).unwrap();
    let ticket = d.join("node.ticket.json");
    std::fs::write(
        &ticket,
        json!({
            "id": "node-bao-1", "ca": "dev-transport", "env": "dev",
            "csr_sha256": Sha256Hex::of(node_csr.as_bytes()).as_str(),
            "profile": "node", "subject_cn": "bao-1",
            "san": ["bao-1.example.test"], "ttl_days": 30
        })
        .to_string(),
    )
    .unwrap();
    let issued = d.join("issued");
    let mut argv = vec!["ca-sign".to_owned()];
    session(&mut argv);
    for a in [
        "--ca",
        "transport",
        "--record",
        s(&ca_dir.join("ca-record.json")),
        "--ca-cert",
        s(&t_cert_path),
        "--csr",
        s(&csr_path),
        "--ticket",
        s(&ticket),
        "--out",
        s(&issued),
        "--gpg",
        &gpg,
    ] {
        argv.push(a.to_owned());
    }
    let cli = SignCli::try_parse_from(argv).unwrap();
    sign::execute(&cli.args, &Fake::good(), &mut cards(), now).unwrap();

    let der = x509::pem_decode(
        "CERTIFICATE",
        &std::fs::read_to_string(issued.join("node-bao-1.crt.pem")).unwrap(),
    )
    .unwrap();
    let point = node.public_point();
    assert!(
        der.windows(point.len()).any(|w| w == point),
        "the certificate carries the node's key"
    );
}
