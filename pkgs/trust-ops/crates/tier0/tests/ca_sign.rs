// SPDX-License-Identifier: Apache-2.0
//! Functional tests of `trust-ops-tier0 ca sign` over the software card
//! simulator (design 4.1, 12.7, 12.10). They run the built binary against CAs
//! made by the built `ca init`, with real `gpg` holder keys. The round trip is
//! checked from the outside (the chain verifies, the extensions are the
//! profile's), and every refusal must leave no certificate behind.
//! Hosts are not ceremony hosts, so runs pass `--degraded`.
#![cfg(feature = "dev")]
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
        Self::with(Bench::new())
    }

    fn with(b: Bench) -> Self {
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
            "for_ca": "dev-transport",
            "san": [], "ttl_days": 365
        });
        patch(&mut t);
        // only a CA certificate is for a CA of the manifest
        if t["profile"] != "sub-ca" {
            t["for_ca"] = Value::Null;
        }
        let path = self.b.dir.path().join(format!("{name}.ticket.json"));
        fs::write(&path, serde_json::to_string_pretty(&t).unwrap()).unwrap();
        path
    }

    /// The inputs for signing the transport CA's request with the root.
    fn root_signs_transport(&self, patch: impl FnOnce(&mut Value)) -> SignInputs {
        let csr = self.transport_dir().join("ca.csr.pem");
        SignInputs {
            record: self.root_dir().join("ca-record.json"),
            ca_cert: self.root_dir().join("ca.crt.pem"),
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
        self.b.issued().join("transport-ca/cert.crt.pem")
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
    let root = cert(&p.root_dir().join("ca.crt.pem"));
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
    let node = cert(&p.b.issued().join("node-bao-1/cert.crt.pem"));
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
    assert_eq!(mode(&p.b.issued().join("node-bao-1/cert.crt.pem")), 0o644);
}

#[test]
fn ca_names_reach_the_root_and_the_transport_ca_and_the_chain_still_verifies() {
    let mut doc = document(false);
    doc["ca_names"] = json!({
        "organization": "Example Corp", "unit": "Platform Security", "country": "DE"
    });
    let p = Pki::with(Bench::with(&doc));
    let root = cert(&p.root_dir().join("ca.crt.pem"));
    let want_root = "CN=example Root CA (DEV),OU=Platform Security,O=Example Corp,C=DE";
    assert_eq!(root.tbs_certificate().subject().to_string(), want_root);
    assert_eq!(root.tbs_certificate().issuer().to_string(), want_root);

    // the request for the transport CA already carries the parts, and the
    // root signs it only under the same name
    let transport_pem = p.issue_transport_cert();
    let transport = cert(&transport_pem);
    assert_eq!(
        transport.tbs_certificate().subject().to_string(),
        "CN=example dev-transport CA,OU=Platform Security,O=Example Corp,C=DE"
    );
    assert_eq!(
        transport.tbs_certificate().issuer().to_string(),
        want_root,
        "issued by the root under its full name"
    );
    assert_signed_by(&transport, &root);

    // a node's subject stays the common name alone; its issuer is the CA's name
    let (inputs, _) = p.transport_signs_node(&transport_pem, |_| {});
    let o = p.b.sign("transport", "dev", &inputs, &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let node = cert(&p.b.issued().join("node-bao-1/cert.crt.pem"));
    assert_eq!(node.tbs_certificate().subject().to_string(), "CN=bao-1");
    assert_eq!(
        node.tbs_certificate().issuer(),
        transport.tbs_certificate().subject()
    );
    assert_signed_by(&node, &transport);
}

#[test]
fn a_ca_whose_certificate_predates_the_ca_names_is_refused_not_resigned() {
    // the root was made without names; the roster then gains them
    let p = Pki::new();
    let mut doc = document(false);
    doc["ca_names"] = json!({ "organization": "Example Corp" });
    let b = Bench::with(&doc);
    // a second bench has its own cards, so reuse the first one's output and
    // ask the new roster to sign with it
    let csr = p.transport_dir().join("ca.csr.pem");
    let inputs = SignInputs {
        record: p.root_dir().join("ca-record.json"),
        ca_cert: p.root_dir().join("ca.crt.pem"),
        ticket: p.ticket("transport-ca", &csr, |_| {}),
        csr,
    };
    let o = b.sign("root", "dev", &inputs, &[]);
    assert!(!o.status.success());
    let err = stderr(&o);
    assert!(
        err.contains("is not the ticket's") && err.contains("ca_names"),
        "refused before any card: {err}"
    );
    assert_no_certificate(&b);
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
    fs::remove_dir_all(p.b.shares.path().join("root")).unwrap();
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
            "the subject of a CA for dev-transport",
        ),
        (
            "a CA certificate for no CA",
            Box::new(|t| t["for_ca"] = Value::Null),
            "names the CA it is for",
        ),
        (
            "a CA the manifest does not have",
            Box::new(|t| t["for_ca"] = "dev-nowhere".into()),
            "not a transport or admin CA",
        ),
        (
            "for_ca on a node ticket",
            Box::new(|t| {
                t["profile"] = "node".into();
                t["for_ca"] = "dev-transport".into();
            }),
            "signs sub-ca and bao-intermediate certificates",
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
    assert!(!p.b.issued().join("node-bao-1/cert.crt.pem").exists());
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
        stderr(&o).contains("not CN=example Root CA (DEV)"),
        "{}",
        stderr(&o)
    );
    assert!(!p.b.issued().join("again/cert.crt.pem").exists());

    // a root certificate with the right name and signature but another key:
    // the root of a different ceremony
    let other = Pki::new();
    let mut inputs = p.root_signs_transport(|t| t["id"] = "again".into());
    inputs.ca_cert = other.root_dir().join("ca.crt.pem");
    let o = p.b.sign("root", "dev", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("not for the recorded CA key"),
        "{}",
        stderr(&o)
    );
    assert!(!p.b.issued().join("again/cert.crt.pem").exists());
}

#[test]
fn a_ticket_signs_once() {
    let p = Pki::new();
    let _ = p.issue_transport_cert();
    let before = fs::read(p.b.issued().join("transport-ca/cert.crt.pem")).unwrap();
    let o =
        p.b.sign("root", "dev", &p.root_signs_transport(|_| {}), &[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    assert_eq!(
        fs::read(p.b.issued().join("transport-ca/cert.crt.pem")).unwrap(),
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
    assert!(!p.b.issued().join(format!("{id}/cert.crt.pem")).exists());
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
fn prod_is_refused_in_a_dev_build_and_a_wrong_pin_is_refused_first() {
    let p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    let o = p.b.sign("root", "prod", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("a dev build refuses prod"),
        "{}",
        stderr(&o)
    );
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
    let locked = t.b.issued();
    fs::create_dir_all(&locked).unwrap();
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
    let o = t.b.sign("transport", "dev", &inputs, &[]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!o.status.success());
    assert_eq!(reads(&t), before, "no card was read");
}

/// The root counts as prod, so a dev build refuses its cards (see `ca_init`),
/// but it may run the root's own signing: the root certificate it made carries
/// the "(DEV)" mark, and a shipped `ca sign` refuses that name.
#[test]
fn a_dev_build_may_sign_with_the_root_it_marked() {
    let mut p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    p.b.hook = false;
    let o = p.b.sign("root", "dev", &inputs, &[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

/// The root belongs to no env: without `--env` the ticket names the env of the
/// CA it signs, and the manifest must define it.
#[test]
fn the_root_signs_without_an_env_and_the_ticket_names_it() {
    let p = Pki::new();
    let inputs = p.root_signs_transport(|_| {});
    let o = p.b.sign("root", "", &inputs, &[]);
    assert!(o.status.success(), "{}", stderr(&o));

    let p = Pki::new();
    let inputs = p.root_signs_transport(|t| t["env"] = "nowhere".into());
    let o = p.b.sign("root", "", &inputs, &[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("which the manifest does not define"),
        "{}",
        stderr(&o)
    );
}

/// The ceremony directory is meant to be committed, so what a run leaves in it
/// is public, complete and findable by name: the CA's record and certificate
/// are where `ca sign` looks for them, each issuance keeps its evidence, and the
/// audit log carries no host path.
#[test]
fn the_tree_keeps_each_issuance_with_its_evidence_and_the_log_names_no_host_path() {
    let p = Pki::new();
    // the root signs the transport CA, with nothing but the request and the ticket
    let csr = p.transport_dir().join("ca.csr.pem");
    let ticket = p.ticket("transport-ca", &csr, |_| {});
    let o = p.b.sign_in_tree("root", "", &csr, &ticket);
    assert!(o.status.success(), "{}", stderr(&o));
    let issued = p.b.issued().join("transport-ca");
    for name in [
        "cert.crt.pem",
        "ticket.json",
        "request.csr.pem",
        "chain.pem",
    ] {
        assert!(issued.join(name).is_file(), "{name}");
    }
    // the certificate is the transport CA's own, in the CA's directory
    assert_eq!(
        fs::read(issued.join("cert.crt.pem")).unwrap(),
        fs::read(p.transport_dir().join("ca.crt.pem")).unwrap()
    );
    // the chain is the certificate, then the root
    let chain = fs::read_to_string(issued.join("chain.pem")).unwrap();
    assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
    // a second certificate for the same CA is refused, nothing is replaced
    let again = p.ticket("transport-ca-2", &csr, |_| {});
    let o = p.b.sign_in_tree("root", "", &csr, &again);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("already exists"), "{}", stderr(&o));
    assert!(!p.b.issued().join("transport-ca-2").exists());

    // the transport CA now signs a node, again from the tree alone
    let (inputs, _) = p.transport_signs_node(&issued.join("cert.crt.pem"), |_| {});
    let o =
        p.b.sign_in_tree("transport", "dev", &inputs.csr, &inputs.ticket);
    assert!(o.status.success(), "{}", stderr(&o));
    let chain = fs::read_to_string(p.b.issued().join("node-bao-1/chain.pem")).unwrap();
    assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 3);

    // every file is public, and the log names files relative to the directory
    let mut logs = String::new();
    for e in fs::read_dir(p.b.audit()).unwrap() {
        logs += &fs::read_to_string(e.unwrap().path()).unwrap();
    }
    let host = p.b.dir.path().to_str().unwrap();
    assert!(
        !logs.contains(host),
        "the audit log names a host path: {}",
        logs.lines().find(|l| l.contains(host)).unwrap()
    );
    assert!(logs.contains(r#""target":"issued/node-bao-1/cert.crt.pem""#));
    assert!(logs.contains(r#""target":"ca/dev-transport/ca.crt.pem""#));
}

/// Each run's header names the run before it and that run's last hash, so the
/// files form one chain and a removed run shows.
#[test]
fn each_runs_audit_file_names_the_run_before_it() {
    let p = Pki::new();
    let mut runs: Vec<(u64, String, String)> = Vec::new();
    for e in fs::read_dir(p.b.audit()).unwrap() {
        let text = fs::read_to_string(e.unwrap().path()).unwrap();
        let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        runs.push((
            first["ts"].as_u64().unwrap(),
            first["detail"].to_string(),
            last["line_hash"].as_str().unwrap().to_owned(),
        ));
    }
    runs.sort();
    assert_eq!(runs.len(), 2);
    assert!(runs[0].1.contains(r#""prev_run":"none""#), "{}", runs[0].1);
    assert!(
        runs[1]
            .1
            .contains(&format!(r#""prev_run_head":"{}""#, runs[0].2)),
        "{}",
        runs[1].1
    );
}

/// A tree made by the commands, as a member finds it in a clone: root, transport
/// CA signed by the root, a node certificate signed by the transport CA.
fn full_tree() -> Pki {
    let p = Pki::new();
    let csr = p.transport_dir().join("ca.csr.pem");
    let ticket = p.ticket("transport-ca", &csr, |_| {});
    let o = p.b.sign_in_tree("root", "", &csr, &ticket);
    assert!(o.status.success(), "{}", stderr(&o));
    let cert = p.b.issued().join("transport-ca/cert.crt.pem");
    let (inputs, _) = p.transport_signs_node(&cert, |_| {});
    let o =
        p.b.sign_in_tree("transport", "dev", &inputs.csr, &inputs.ticket);
    assert!(o.status.success(), "{}", stderr(&o));
    p
}

/// A node certificate's chain ends in the root: with no root certificate in
/// the tree there is nothing to end it, and nothing is signed.
#[test]
fn a_sub_ca_signs_nothing_when_the_tree_has_no_root_certificate() {
    let p = Pki::new();
    let csr = p.transport_dir().join("ca.csr.pem");
    let ticket = p.ticket("transport-ca", &csr, |_| {});
    let o = p.b.sign_in_tree("root", "", &csr, &ticket);
    assert!(o.status.success(), "{}", stderr(&o));
    let cert = p.b.issued().join("transport-ca/cert.crt.pem");
    let (inputs, _) = p.transport_signs_node(&cert, |_| {});
    fs::remove_file(p.root_dir().join("ca.crt.pem")).unwrap();
    let o =
        p.b.sign_in_tree("transport", "dev", &inputs.csr, &inputs.ticket);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("ca/root/ca.crt.pem"), "{}", stderr(&o));
    assert!(!p.b.issued().join("node-bao-1").exists());
}

#[test]
fn verify_accepts_the_tree_the_commands_made_and_needs_no_card_or_host_gate() {
    let p = full_tree();
    // no cards, no environment: only the files
    fs::remove_dir_all(p.b.cards()).unwrap();
    let o = p.b.verify(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        out.contains("2 CA records, 2 CA certificates, 2 issued, 4 audit runs"),
        "{out}"
    );
    // the wrong pin is refused
    let o = p.b.verify(&["--manifest-sha256", &"0".repeat(64)]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("tier0.json"), "{}", stderr(&o));
}

#[test]
fn verify_finds_what_was_changed_or_removed() {
    // a certificate altered: the chain, the key and the signature no longer agree
    let p = full_tree();
    let node = p.b.issued().join("node-bao-1/cert.crt.pem");
    let text = fs::read_to_string(&node).unwrap();
    let mut der = pem_der(&text);
    let n = der.len() - 3;
    der[n] ^= 1;
    fs::write(&node, pem("CERTIFICATE", &der)).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("issued/node-bao-1"), "{}", stderr(&o));

    // a request swapped after the ticket named its hash
    let p = full_tree();
    let csr = p.b.issued().join("node-bao-1/request.csr.pem");
    let mut text = fs::read_to_string(&csr).unwrap();
    text.push('\n');
    fs::write(&csr, text).unwrap();
    let o = p.b.verify(&[]);
    assert!(
        stderr(&o).contains("not the request the ticket names"),
        "{}",
        stderr(&o)
    );

    // a record altered
    let p = full_tree();
    let rec = p.root_dir().join("ca-record.json");
    let text = fs::read_to_string(&rec)
        .unwrap()
        .replace("\"threshold\": 3", "\"threshold\": 2");
    fs::write(&rec, text).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("threshold"), "{}", stderr(&o));

    // a ceremony removed from the log: the runs no longer chain
    let p = full_tree();
    let mut runs: Vec<_> = fs::read_dir(p.b.audit())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    runs.sort_by_key(|r| {
        let t = fs::read_to_string(r).unwrap();
        let first: Value = serde_json::from_str(t.lines().next().unwrap()).unwrap();
        first["ts"].as_u64().unwrap()
    });
    fs::remove_file(&runs[1]).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("removed or altered"), "{}", stderr(&o));

    // an audit line edited
    let p = full_tree();
    let run = fs::read_dir(p.b.audit())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text =
        fs::read_to_string(&run)
            .unwrap()
            .replacen("\"actor\":\"ci\"", "\"actor\":\"eve\"", 1);
    fs::write(&run, text).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("audit/"), "{}", stderr(&o));

    // a ticket naming its signer as a path, or as a CA that is not in the tree
    for signer in ["../ca/dev-transport", "dev-nowhere"] {
        let p = full_tree();
        let t = p.b.issued().join("node-bao-1/ticket.json");
        let text = fs::read_to_string(&t).unwrap().replace(
            "\"ca\": \"dev-transport\"",
            &format!("\"ca\": \"{signer}\""),
        );
        fs::write(&t, text).unwrap();
        let o = p.b.verify(&[]);
        assert!(!o.status.success(), "{signer}");
        assert!(
            stderr(&o).contains("not a CA of this tree that verified"),
            "{signer}: {}",
            stderr(&o)
        );
    }

    // a ticket edited after issuance: its names, lifetime or profile no longer
    // describe the certificate
    for (field, value) in [
        ("ttl_days", json!(30)),
        ("san", json!(["evil.example.test"])),
        ("profile", json!("operator")),
    ] {
        let p = full_tree();
        let t = p.b.issued().join("node-bao-1/ticket.json");
        let mut ticket: Value = serde_json::from_str(&fs::read_to_string(&t).unwrap()).unwrap();
        ticket[field] = value;
        fs::write(&t, ticket.to_string()).unwrap();
        let o = p.b.verify(&[]);
        assert!(!o.status.success(), "{field}");
        assert!(
            stderr(&o).contains("issued/node-bao-1"),
            "{field}: {}",
            stderr(&o)
        );
    }

    // a chain that stops short of the root
    let p = full_tree();
    let chain = p.b.issued().join("node-bao-1/chain.pem");
    let text = fs::read_to_string(&chain).unwrap();
    let two: String = text
        .split_inclusive("-----END CERTIFICATE-----\n")
        .take(2)
        .collect();
    fs::write(&chain, two).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("the root is not third"),
        "{}",
        stderr(&o)
    );

    // the root's certificate missing
    let p = full_tree();
    fs::remove_file(p.root_dir().join("ca.crt.pem")).unwrap();
    let o = p.b.verify(&[]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("ca/root/ca.crt.pem is missing"),
        "{}",
        stderr(&o)
    );
}
