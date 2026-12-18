// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops-tier0 ca sign` over the software card
//! simulator (design 4.1, 12.7, 12.10). They run the built binary against CAs
//! made by the built `ca init`, with real `gpg` holder keys. The round trip is
//! checked from the outside (the chain verifies, the extensions are the
//! profile's), and every refusal must leave no certificate behind.
//! Hosts are not ceremony hosts, so runs pass `--degraded`.
#![cfg(feature = "simulate")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
use common::*;
use der::{Decode, Encode};
use serde_json::{Value, json};
use trust_ops_core::audit::{self, Sha256Hex};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, SubjectAltName};

/// A bench with the root and the dev transport CA initialised.
struct Pki {
    b: Bench,
}

impl Pki {
    fn new() -> Self {
        let b = Bench::new();
        assert!(b.init("root", "dev", &[]).status.success());
        assert!(b.init("transport", "dev", &[]).status.success());
        Self { b }
    }

    fn root_dir(&self) -> PathBuf {
        self.b.out().join("root")
    }

    fn transport_dir(&self) -> PathBuf {
        self.b.out().join("dev-transport")
    }

    /// A ticket file; `csr_file` is hashed as given to `--csr`.
    fn ticket(&self, name: &str, csr_file: &Path, patch: impl FnOnce(&mut Value)) -> PathBuf {
        let mut t = json!({
            "id": name, "ca": "root", "env": "dev",
            "csr_sha256": Sha256Hex::of(&fs::read(csr_file).unwrap()).as_str(),
            "profile": "sub-ca", "subject_cn": "example dev-transport CA",
            "san": [], "ttl_days": 365
        });
        patch(&mut t);
        let path = self.b.dir.path().join(format!("{name}.ticket.json"));
        fs::write(&path, serde_json::to_string_pretty(&t).unwrap()).unwrap();
        path
    }

    /// The inputs for signing the transport CA's request with the root.
    fn root_signs_transport(&self, patch: impl FnOnce(&mut Value)) -> SignInputs {
        let csr = self.transport_dir().join("ca.csr.pem");
        SignInputs {
            record: self.root_dir().join("ca-record.json"),
            ca_cert: self.root_dir().join("root.crt.pem"),
            ticket: self.ticket("transport-ca", &csr, patch),
            csr,
        }
    }

    /// Sign the transport CA's request with the root, for the tests that go on
    /// to use the transport CA.
    fn issue_transport_cert(&self) -> PathBuf {
        let o = self
            .b
            .sign("root", "dev", &self.root_signs_transport(|_| {}), &[]);
        assert!(o.status.success(), "{}", stderr(&o));
        self.b.issued().join("transport-ca.crt.pem")
    }

    /// A node request and the inputs for the transport CA to sign it.
    fn transport_signs_node(
        &self,
        transport_cert: &Path,
        patch: impl FnOnce(&mut Value),
    ) -> (SignInputs, Vec<u8>) {
        let (der, point) = make_csr("bao-1");
        let csr = self.b.dir.path().join("node.csr.pem");
        fs::write(&csr, pem("CERTIFICATE REQUEST", &der)).unwrap();
        let ticket = self.ticket("node-bao-1", &csr, |t| {
            t["ca"] = "dev-transport".into();
            t["profile"] = "node".into();
            t["subject_cn"] = "bao-1".into();
            t["san"] = json!(["bao-1.example.test", "10.0.0.1"]);
            t["ttl_days"] = 90.into();
            patch(t);
        });
        (
            SignInputs {
                record: self.transport_dir().join("ca-record.json"),
                ca_cert: transport_cert.to_owned(),
                csr,
                ticket,
            },
            point,
        )
    }
}

fn cert(path: &Path) -> Certificate {
    Certificate::from_der(&pem_der(&fs::read_to_string(path).unwrap())).unwrap()
}

fn point_of(c: &Certificate) -> Vec<u8> {
    c.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap()
        .to_vec()
}

fn assert_signed_by(child: &Certificate, parent: &Certificate) {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, point_of(parent))
        .verify(
            &child.tbs_certificate().to_der().unwrap(),
            child.signature().as_bytes().unwrap(),
        )
        .unwrap();
    assert_eq!(
        child.tbs_certificate().issuer(),
        parent.tbs_certificate().subject()
    );
}

fn ext<'a>(c: &'a Certificate, oid: &str) -> &'a x509_cert::ext::Extension {
    c.tbs_certificate()
        .extensions()
        .unwrap()
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .unwrap()
}

/// What `ca sign` must not have left behind.
fn assert_no_certificate(b: &Bench) {
    let issued = b.issued();
    assert!(
        !issued.exists() || fs::read_dir(&issued).unwrap().next().is_none(),
        "no certificate written"
    );
}

#[test]
fn the_chain_root_to_transport_to_node_verifies_with_each_profile() {
    let p = Pki::new();
    let transport_pem = p.issue_transport_cert();
    let root = cert(&p.root_dir().join("root.crt.pem"));
    let transport = cert(&transport_pem);
    assert_signed_by(&transport, &root);
    let bc =
        BasicConstraints::from_der(ext(&transport, "2.5.29.19").extn_value.as_bytes()).unwrap();
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0), "no further CAs below it");
    // the certificate is for the key that `ca init` generated for the transport CA
    let record: Value = serde_json::from_str(
        &fs::read_to_string(p.transport_dir().join("ca-record.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        record["public_key_sha256"],
        Sha256Hex::of(&point_of(&transport)).as_str()
    );

    let (inputs, node_point) = p.transport_signs_node(&transport_pem, |_| {});
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let node = cert(&p.b.issued().join("node-bao-1.crt.pem"));
    assert_signed_by(&node, &transport);
    assert_eq!(
        point_of(&node),
        node_point,
        "the requester's key, not another"
    );
    assert_eq!(node.tbs_certificate().subject().to_string(), "CN=bao-1");
    let bc = BasicConstraints::from_der(ext(&node, "2.5.29.19").extn_value.as_bytes()).unwrap();
    assert!(!bc.ca);
    let eku = ExtendedKeyUsage::from_der(ext(&node, "2.5.29.37").extn_value.as_bytes()).unwrap();
    assert_eq!(eku.0.len(), 2, "serverAuth and clientAuth");
    let san = SubjectAltName::from_der(ext(&node, "2.5.29.17").extn_value.as_bytes()).unwrap();
    assert_eq!(san.0.len(), 2);
    let v = node.tbs_certificate().validity();
    assert_eq!(
        (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs(),
        90 * 86_400
    );
    assert_eq!(mode(&p.b.issued().join("node-bao-1.crt.pem")), 0o644);
}

#[test]
fn the_audit_log_records_each_signing_and_the_cards_read_without_any_share() {
    let p = Pki::new();
    let _ = p.issue_transport_cert();
    let mut logs: Vec<PathBuf> = fs::read_dir(p.b.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    logs.sort();
    let sign_log = logs
        .iter()
        .find(|l| {
            fs::read_to_string(l)
                .unwrap()
                .contains(r#""action":"ca_sign""#)
        })
        .unwrap();
    audit::verify(sign_log, None).unwrap();
    let text = fs::read_to_string(sign_log).unwrap();
    assert_eq!(
        text.matches(r#""action":"card_read""#).count(),
        3,
        "the quorum"
    );
    assert!(text.contains(r#""profile":"sub-ca""#), "{text}");
    assert!(text.contains("certificate_sha256"));
    assert!(text.contains(r#""role":"ticket""#));
    assert!(text.contains(r#""role":"certificate""#));
    for needle in ["PGP", "TPS1", "BEGIN"] {
        assert!(!text.contains(needle), "{needle} must not be logged");
    }
}

#[test]
fn a_stale_card_from_an_earlier_generation_is_refused() {
    let p = Pki::new();
    let obj = p.b.cards().join("T0-1/objects/5f0100");
    let old = fs::read(&obj).unwrap();
    // Re-generate the root (a new record, new shares), then put the old share back.
    fs::remove_dir_all(p.root_dir()).unwrap();
    let again = p.b.init("root", "dev", &["--replace"]);
    assert!(again.status.success(), "{}", stderr(&again));
    fs::write(&obj, old).unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(e.contains("t0-1") && e.contains("stale"), "{e}");
    assert_no_certificate(&p.b);
}

#[test]
fn a_tampered_card_object_is_refused() {
    let p = Pki::new();
    let obj = p.b.cards().join("T0-2/objects/5f0100");
    let mut bytes = fs::read(&obj).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&obj, bytes).unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(
        e.contains("t0-2") && e.contains("not the one the record names"),
        "{e}"
    );
    assert_no_certificate(&p.b);
}

#[test]
fn a_wrong_pin_stops_the_signing() {
    let p = Pki::new();
    fs::write(p.b.cards().join("T0-1/pin"), "not-the-pin\n").unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("decryption failed"), "{}", stderr(&o));
    assert_no_certificate(&p.b);
}

#[test]
fn fewer_cards_than_the_quorum_are_refused() {
    let p = Pki::new();
    for i in [3, 4, 5] {
        fs::remove_dir_all(p.b.cards().join(format!("T0-{i}"))).unwrap();
    }
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("2 of 5 cards present, the quorum is 3"),
        "{}",
        stderr(&o)
    );
    assert_no_certificate(&p.b);
}

#[test]
fn a_record_that_names_another_generation_than_the_cards_is_refused() {
    let p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    let mut r: Value = serde_json::from_str(&fs::read_to_string(&inputs.record).unwrap()).unwrap();
    r["set_id"] = "11".repeat(16).into(); // artifact hashes still match
    let forged = p.b.dir.path().join("forged-record.json");
    fs::write(&forged, serde_json::to_string(&r).unwrap()).unwrap();
    let o = p.b.sign(
        "root",
        "dev",
        &SignInputs {
            record: forged,
            ..inputs
        },
        &[],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("another generation"), "{}", stderr(&o));
    assert_no_certificate(&p.b);
}

#[test]
fn a_record_that_disagrees_with_the_pinned_roster_is_refused() {
    let p = Pki::new();
    for (field, value, expect) in [
        ("threshold", json!(2), "threshold"),
        ("ca", json!("dev-transport"), "not root"),
    ] {
        let inputs = p.root_signs_transport(|_| {});
        let mut r: Value =
            serde_json::from_str(&fs::read_to_string(&inputs.record).unwrap()).unwrap();
        r[field] = value;
        let forged = p.b.dir.path().join("forged-record.json");
        fs::write(&forged, serde_json::to_string(&r).unwrap()).unwrap();
        let o = p.b.sign(
            "root",
            "dev",
            &SignInputs {
                record: forged,
                ..inputs
            },
            &[],
        );
        assert!(!o.status.success(), "{field}");
        assert!(stderr(&o).contains(expect), "{field}: {}", stderr(&o));
    }
    // a holder swapped for another custodian
    let inputs = p.root_signs_transport(|_| {});
    let mut r: Value = serde_json::from_str(&fs::read_to_string(&inputs.record).unwrap()).unwrap();
    r["holders"][0]["name"] = "t0-2".into();
    let forged = p.b.dir.path().join("forged-record.json");
    fs::write(&forged, serde_json::to_string(&r).unwrap()).unwrap();
    let o = p.b.sign(
        "root",
        "dev",
        &SignInputs {
            record: forged,
            ..inputs
        },
        &[],
    );
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("differs from the roster"),
        "{}",
        stderr(&o)
    );
    assert_no_certificate(&p.b);
}

#[test]
fn a_ticket_that_does_not_match_the_request_or_the_signer_is_refused() {
    let p = Pki::new();
    type Patch = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Patch, &str)> = vec![
        (
            "wrong csr hash",
            Box::new(|t| t["csr_sha256"] = "0".repeat(64).into()),
            "csr_sha256",
        ),
        (
            "other subject",
            Box::new(|t| t["subject_cn"] = "someone else".into()),
            "ticket's CN=someone else",
        ),
        (
            "wrong profile for the root",
            Box::new(|t| t["profile"] = "node".into()),
            "signs sub-ca",
        ),
        (
            "unknown profile",
            Box::new(|t| t["profile"] = "god".into()),
            "unknown profile",
        ),
        (
            "ttl too long",
            Box::new(|t| t["ttl_days"] = 366.into()),
            "ttl_days",
        ),
        (
            "ttl zero",
            Box::new(|t| t["ttl_days"] = 0.into()),
            "ttl_days",
        ),
        (
            "sans on a sub-ca",
            Box::new(|t| t["san"] = json!(["a.example.test"])),
            "no subject alternative names",
        ),
        (
            "other ca",
            Box::new(|t| t["ca"] = "dev-transport".into()),
            "not root",
        ),
        (
            "other env",
            Box::new(|t| t["env"] = "stage".into()),
            "not root in dev",
        ),
        (
            "id as a path",
            Box::new(|t| t["id"] = "../escape".into()),
            "file name",
        ),
        (
            "unknown field",
            Box::new(|t| t["extra"] = true.into()),
            "does not parse",
        ),
    ];
    for (name, patch, expect) in cases {
        let o =
            p.b.sign("root", "dev", &p.root_signs_transport(|t| patch(t)), &[]);
        assert!(!o.status.success(), "{name} was accepted");
        assert!(stderr(&o).contains(expect), "{name}: {}", stderr(&o));
    }
    assert_no_certificate(&p.b);
    assert!(!p.b.dir.path().join("escape.crt.pem").exists());
}

#[test]
fn a_request_without_proof_of_possession_or_with_the_wrong_subject_is_refused() {
    let p = Pki::new();
    let transport_pem = p.issue_transport_cert();
    // wrong subject for the node ticket
    let (inputs, _) = p.transport_signs_node(&transport_pem, |t| t["subject_cn"] = "bao-9".into());
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("not the ticket's"), "{}", stderr(&o));

    // a request whose signature was damaged after signing
    let (mut der, _) = make_csr("bao-1");
    let last = der.len() - 1;
    der[last] ^= 1;
    let csr = p.b.dir.path().join("broken.csr.pem");
    fs::write(&csr, pem("CERTIFICATE REQUEST", &der)).unwrap();
    let (mut inputs, _) = p.transport_signs_node(&transport_pem, |_| {});
    inputs.ticket = p.ticket("broken", &csr, |t| {
        t["ca"] = "dev-transport".into();
        t["profile"] = "node".into();
        t["subject_cn"] = "bao-1".into();
        t["san"] = json!(["bao-1.example.test"]);
        t["ttl_days"] = 30.into();
    });
    inputs.csr = csr;
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("signature"), "{}", stderr(&o));

    // a node ticket without names
    let (inputs, _) = p.transport_signs_node(&transport_pem, |t| t["san"] = json!([]));
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("subject alternative names"),
        "{}",
        stderr(&o)
    );
    // a name that is not a plain DNS name
    let (inputs, _) =
        p.transport_signs_node(&transport_pem, |t| t["san"] = json!(["*.example.test"]));
    assert!(!p.b.sign("transport", "dev", &inputs, &[]).status.success());
    assert!(!p.b.issued().join("node-bao-1.crt.pem").exists());
}

#[test]
fn the_certificate_must_be_the_signing_cas_own() {
    let p = Pki::new();
    let transport_pem = p.issue_transport_cert();
    // the transport CA's certificate offered for a root signing: wrong name
    let mut inputs = p.root_signs_transport(|t| t["id"] = "again".into());
    inputs.ca_cert = transport_pem;
    let o = p.b.sign("root", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("not CN=example Root CA"),
        "{}",
        stderr(&o)
    );
    assert!(!p.b.issued().join("again.crt.pem").exists());

    // a root certificate with the right name and signature but another key:
    // the root of a different ceremony
    let other = Pki::new();
    let mut inputs = p.root_signs_transport(|t| t["id"] = "again".into());
    inputs.ca_cert = other.root_dir().join("root.crt.pem");
    let o = p.b.sign("root", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("not for the recorded CA key"),
        "{}",
        stderr(&o)
    );
    assert!(!p.b.issued().join("again.crt.pem").exists());
}

#[test]
fn a_ticket_signs_once() {
    let p = Pki::new();
    let _ = p.issue_transport_cert();
    let before = fs::read(p.b.issued().join("transport-ca.crt.pem")).unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    assert_eq!(
        fs::read(p.b.issued().join("transport-ca.crt.pem")).unwrap(),
        before
    );
}

#[test]
fn a_transport_record_is_only_valid_in_its_own_env() {
    let p = Pki::new();
    let transport_pem = p.issue_transport_cert();
    let (inputs, _) = p.transport_signs_node(&transport_pem, |t| t["env"] = "stage".into());
    let o = p.b.sign("transport", "stage", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("the record is for dev-transport, not stage-transport"),
        "{}",
        stderr(&o)
    );
    assert_no_certificate_for(&p, "node-bao-1");

    // a record whose label is right but whose env was edited
    let (mut inputs, _) = p.transport_signs_node(&transport_pem, |_| {});
    let mut r: Value = serde_json::from_str(&fs::read_to_string(&inputs.record).unwrap()).unwrap();
    r["env"] = "stage".into();
    inputs.record = p.b.dir.path().join("forged-record.json");
    fs::write(&inputs.record, serde_json::to_string(&r).unwrap()).unwrap();
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("the record is for env stage, not dev"),
        "{}",
        stderr(&o)
    );
    assert_no_certificate_for(&p, "node-bao-1");
}

fn assert_no_certificate_for(p: &Pki, id: &str) {
    assert!(!p.b.issued().join(format!("{id}.crt.pem")).exists());
}

#[test]
fn a_roster_overlap_stops_the_signing_before_any_card_is_read() {
    let p = Pki::new();
    let mut ex = export();
    ex.operators[0].fingerprint = holder_keys()[0].fingerprint.clone();
    fs::write(&p.b.export, serde_json::to_string(&ex).unwrap()).unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("E_OVERLAP"), "{}", stderr(&o));
    assert_no_certificate(&p.b);
}

#[test]
fn prod_the_missing_audit_options_and_a_wrong_pin_are_refused_first() {
    let p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    let o = p.b.sign("root", "prod", &inputs, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("simulator"), "{}", stderr(&o));
    let o = p.b.sign(
        "root",
        "dev",
        &inputs,
        &["--manifest-sha256", &"0".repeat(64)],
    );
    assert!(!o.status.success());
    assert_no_certificate(&p.b);
}

#[test]
fn a_weak_card_stops_the_signing_when_it_is_one_of_the_cards_used() {
    // cards are taken in roster order: the first three holders are the quorum
    for (file, value, expect) in [
        ("touch", "off", "touch policy is off"),
        ("pinretry", "2", "2 PIN tries left"),
        ("pinretry", "0", "blocked"),
    ] {
        let p = Pki::new();
        fs::write(p.b.cards().join("T0-2").join(file), format!("{value}\n")).unwrap();
        let o =
            p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
        assert!(!o.status.success(), "{file}={value}");
        let err = stderr(&o);
        assert!(
            err.contains("T0-2") && err.contains(expect),
            "{file}={value}: {err}"
        );
        assert_no_certificate(&p.b);
    }
}

/// Cards are used one at a time until the quorum is met; one that is never
/// asked for is never read, so it cannot stop the signing.
#[test]
fn a_weak_card_outside_the_quorum_is_never_touched() {
    let p = Pki::new();
    fs::write(p.b.cards().join("T0-5/touch"), "off\n").unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let log: String = fs::read_dir(p.b.audit())
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .filter(|t| t.contains("tier0-ca-sign"))
        .collect();
    assert_eq!(log.matches(r#""action":"card_read""#).count(), 3, "{log}");
    assert!(!log.contains("T0-5"), "{log}");
}

#[test]
fn the_signing_log_shows_the_touch_setting_and_pin_tries_each_card_reported() {
    let p = Pki::new();
    fs::write(p.b.cards().join("T0-1/touch"), "fixed\n").unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let log: String = fs::read_dir(p.b.audit())
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .filter(|t| t.contains("tier0-ca-sign"))
        .collect();
    assert!(log.contains(r#""card_touch":"fixed""#), "{log}");
    assert!(log.contains(r#""card_pin_retries":3"#), "{log}");
}

/// The output place is checked before any card is touched, so an unwritable
/// one costs no PIN tries: the log gains no `card_read`.
#[test]
fn an_unwritable_output_directory_is_refused_before_any_card_is_read() {
    use std::os::unix::fs::PermissionsExt;
    let t = Pki::new();
    let cert = t.issue_transport_cert();
    let (inputs, _) = t.transport_signs_node(&cert, |_| {});
    let locked = t.b.dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(locked.join("probe"), b"").is_ok() {
        return; // running as root: the permission stops nobody
    }
    let reads = |t: &Pki| -> usize {
        fs::read_dir(t.b.audit())
            .unwrap()
            .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
            .collect::<String>()
            .matches("\"action\":\"card_read\"")
            .count()
    };
    let before = reads(&t);
    let out = locked.join("issued");
    let o = t.b.sign(
        "transport",
        "dev",
        &inputs,
        &["--out", out.to_str().unwrap()],
    );
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!o.status.success());
    assert_eq!(reads(&t), before, "no card was read");
}

#[test]
fn signing_with_the_root_is_gated_as_prod_whatever_env_says() {
    let mut p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    p.b.hook = false;
    let o = p.b.sign("root", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("root CA"), "{}", stderr(&o));
}
