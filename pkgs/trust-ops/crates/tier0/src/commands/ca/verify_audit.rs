// SPDX-License-Identifier: Apache-2.0
//! What `verify` promises about the audit: a tree and its log tell the same
//! story (design 12.3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use serde_json::json;
use trust_ops_core::audit::Sha256Hex;

use super::common::Which;
use super::init::tests::{Setup, keys, setup_with};
use super::{init, sign};
use crate::card::testing::MemCards;
use crate::commands::verify::{self, Findings};
use crate::gpg::testing::TestKey;
use crate::hostcheck::testing::Fake;

const NOW: u64 = 1_800_000_000;

#[derive(Parser)]
struct SignCli {
    #[command(flatten)]
    args: sign::Args,
}

/// A ceremony directory and the cards that made it.
struct Ceremony {
    s: Setup,
    cards: MemCards,
    /// Further options of the next `ca sign`; a `--ticket-sha256` here
    /// replaces the hash of the ticket as written.
    extra: Vec<String>,
    /// Leave `--audit-head` out of the next `ca sign`.
    no_head: bool,
}

impl Ceremony {
    /// The root and the dev transport CA made, nothing signed.
    fn new(keys: &[TestKey]) -> Self {
        let s = setup_with(keys, |doc| {
            doc["envs"]["dev"]["sites"]["site-a"]["transport_names"] =
                json!({"dns_names": ["bao-1.example.test"]});
        });
        let serials: Vec<String> = (1..=4).map(|i| format!("T0-{i}")).collect();
        let mut cards = MemCards::with(&serials);
        cards.secrets = serials
            .into_iter()
            .zip(keys.iter().map(|k| k.secret_armor.clone()))
            .collect();
        let mut c = Self {
            s,
            cards,
            extra: Vec::new(),
            no_head: false,
        };
        c.init(Which::Root);
        c.init(Which::Transport);
        c
    }

    fn dir(&self) -> PathBuf {
        self.s.dir.path().to_path_buf()
    }

    fn init(&mut self, ca: Which) {
        // runs are ordered by their millisecond clock
        std::thread::sleep(std::time::Duration::from_millis(2));
        self.s.args.ca = ca;
        self.s.args.site = (ca == Which::Transport).then(|| "site-a".parse().unwrap());
        init::execute(&self.s.args, &Fake::good(), &mut self.cards, NOW).unwrap();
    }

    /// Sign `csr` (a path in the tree) under `ticket`.
    fn sign(&mut self, ca: &str, csr: &Path, ticket: serde_json::Value) {
        self.try_sign(ca, csr, ticket).unwrap();
    }

    fn try_sign(&mut self, ca: &str, csr: &Path, ticket: serde_json::Value) -> Result<(), String> {
        std::thread::sleep(std::time::Duration::from_millis(2));
        // what the witnesses recorded after the last command
        let head = self.head();
        let dir = self.dir();
        let file = dir.join(format!("{}.ticket.json", ticket["id"].as_str().unwrap()));
        fs::write(&file, ticket.to_string()).unwrap();
        let pin = self.s.args.session.manifest_sha256.clone();
        let approved = Sha256Hex::of(&fs::read(&file).unwrap());
        let mut argv = vec![
            "ca-sign",
            "--ceremony-dir",
            dir.to_str().unwrap(),
            "--manifest-sha256",
            &pin,
            "--actor",
            "tester",
            "--ca",
            ca,
            "--csr",
            csr.to_str().unwrap(),
            "--ticket",
            file.to_str().unwrap(),
        ];
        if !self.extra.iter().any(|a| a == "--ticket-sha256") {
            argv.extend(["--ticket-sha256", approved.as_str()]);
        }
        if !self.no_head && !self.extra.iter().any(|a| a == "--audit-head") {
            argv.extend(["--audit-head", &head]);
        }
        argv.extend(self.extra.iter().map(String::as_str));
        if ca != "root" {
            argv.extend(["--env", "dev"]);
        }
        if ca == "transport" {
            argv.extend(["--site", "site-a"]);
        }
        let cli = SignCli::try_parse_from(argv).unwrap();
        sign::execute(&cli.args, &Fake::good(), &mut self.cards, NOW)
    }

    fn sign_transport_ca(&mut self, id: &str) {
        let csr = self.dir().join("ca/dev-site-a-transport/ca.csr.pem");
        let hash = Sha256Hex::of(&fs::read(&csr).unwrap());
        self.sign(
            "root",
            &csr,
            json!({"id": id, "ca": "root", "env": "dev", "csr_sha256": hash.as_str(),
                   "profile": "sub-ca", "subject_cn": "example dev-site-a-transport CA",
                   "for_ca": "dev-site-a-transport", "san": [], "ttl_days": 30}),
        );
    }

    fn sign_node(&mut self, id: &str) {
        self.try_sign_node(id, "bao-1.example.test").unwrap();
    }

    /// Change what the manifest lets the transport CA certify, and pin it anew.
    fn set_transport_names(&mut self, names: &[&str]) {
        let path = self.dir().join("tier0.json");
        let mut doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        doc["envs"]["dev"]["sites"]["site-a"]["transport_names"] = json!({"dns_names": names});
        let text = doc.to_string();
        fs::write(&path, &text).unwrap();
        self.s.args.session.manifest_sha256 = Sha256Hex::of(text.as_bytes()).as_str().to_owned();
    }

    fn try_sign_node(&mut self, id: &str, san: &str) -> Result<(), String> {
        let key = crate::ca::key::CaKey::generate().unwrap();
        let pem = crate::ca::x509::pem(
            "CERTIFICATE REQUEST",
            &crate::ca::x509::csr(&key, &trust_ops_core::roster::tier0::NO_CA_NAMES, "bao-1")
                .unwrap(),
        );
        let csr = self.dir().join(format!("{id}.csr.pem"));
        fs::write(&csr, &pem).unwrap();
        self.try_sign(
            "transport",
            &csr,
            json!({"id": id, "ca": "dev-site-a-transport", "env": "dev",
                   "csr_sha256": Sha256Hex::of(pem.as_bytes()).as_str(),
                   "profile": "node", "subject_cn": "bao-1",
                   "san": [san], "ttl_days": 30}),
        )
    }

    fn verify(&self, head: Option<&str>) -> Findings {
        let pin = self.s.args.session.manifest_sha256.clone();
        verify::verify(&self.dir(), Some(&pin), false, head)
    }

    /// The audit files, oldest first.
    fn runs(&self) -> Vec<PathBuf> {
        let mut runs: Vec<(u64, PathBuf)> = fs::read_dir(self.dir().join("audit"))
            .unwrap()
            .map(|e| {
                let path = e.unwrap().path();
                let first = first_line(&path);
                (first["ts"].as_u64().unwrap(), path)
            })
            .collect();
        runs.sort();
        runs.into_iter().map(|(_, p)| p).collect()
    }

    /// The hash of the last entry of the newest run.
    fn head(&self) -> String {
        let text = fs::read_to_string(self.runs().pop().unwrap()).unwrap();
        let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        last["line_hash"].as_str().unwrap().to_owned()
    }
}

fn first_line(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).unwrap();
    serde_json::from_str(text.lines().next().unwrap()).unwrap()
}

/// The errors, which must mention `what`.
fn refused(f: &Findings, what: &str) {
    assert!(
        f.errors.iter().any(|e| e.contains(what)),
        "no error mentions {what:?}: {:?}",
        f.errors
    );
}

fn accepted(f: &Findings) {
    assert!(f.errors.is_empty(), "{:?}", f.errors);
}

fn signed(keys: &[TestKey]) -> Ceremony {
    let mut c = Ceremony::new(keys);
    c.sign_transport_ca("transport-ca");
    c.sign_node("node-1");
    c
}

#[test]
fn a_whole_ceremony_verifies_with_its_head() {
    let c = signed(&keys());
    accepted(&c.verify(Some(&c.head())));
}

/// A ticket is not signed, so a copy under another id passes every check of the
/// tree itself. Only the log knows it was never issued.
#[test]
fn an_issuance_the_audit_does_not_hold_is_refused() {
    let c = signed(&keys());
    let issued = c.dir().join("issued");
    fs::create_dir(issued.join("node-2")).unwrap();
    for name in [
        "cert.crt.pem",
        "request.csr.pem",
        "chain.pem",
        "ticket.json",
    ] {
        let text = fs::read_to_string(issued.join("node-1").join(name)).unwrap();
        let text = text.replace("\"node-1\"", "\"node-2\"");
        fs::write(issued.join("node-2").join(name), text).unwrap();
    }
    refused(&c.verify(None), "issued/node-2/: no successful ca sign");
}

#[test]
fn a_logged_issuance_missing_from_the_tree_is_refused() {
    let c = signed(&keys());
    fs::remove_dir_all(c.dir().join("issued/node-1")).unwrap();
    refused(&c.verify(None), "issued/node-1/ is missing");
}

#[test]
fn a_sub_ca_certificate_the_audit_does_not_hold_is_refused() {
    let c = {
        let mut c = Ceremony::new(&keys());
        c.sign_transport_ca("transport-ca");
        c
    };
    fs::remove_file(c.runs().pop().unwrap()).unwrap();
    fs::remove_dir_all(c.dir().join("issued")).unwrap();
    refused(
        &c.verify(None),
        "ca/dev-site-a-transport/ca.crt.pem: no successful ca sign",
    );
}

#[test]
fn a_ca_the_audit_made_and_the_tree_lacks_is_refused() {
    for label in ["dev-site-a-transport", "root"] {
        let c = Ceremony::new(&keys());
        fs::remove_dir_all(c.dir().join("ca").join(label)).unwrap();
        refused(&c.verify(None), &format!("ca/{label}/ is missing"));
    }
}

#[test]
fn a_record_the_audit_did_not_make_is_refused() {
    let c = Ceremony::new(&keys());
    fs::remove_file(c.runs().pop().unwrap()).unwrap();
    refused(
        &c.verify(None),
        "ca/dev-site-a-transport/: no successful ca init",
    );
}

#[test]
fn a_ca_not_made_yet_is_a_note() {
    let keys = keys();
    let s = setup_with(&keys, |_| {});
    let serials: Vec<String> = (1..=4).map(|i| format!("T0-{i}")).collect();
    let mut c = Ceremony {
        s,
        cards: MemCards::with(&serials),
        extra: Vec::new(),
        no_head: false,
    };
    c.init(Which::Root);
    let f = c.verify(None);
    accepted(&f);
    assert!(
        f.notes
            .iter()
            .any(|n| n.contains("dev-site-a-transport is not made")),
        "{:?}",
        f.notes
    );
}

#[test]
fn a_newest_run_cut_short_or_removed_shows_against_the_head() {
    let c = signed(&keys());
    let head = c.head();
    let newest = c.runs().pop().unwrap();
    let text = fs::read_to_string(&newest).unwrap();
    // cut the last entry: the chain that is left is intact
    let kept: Vec<&str> = text.lines().collect();
    let cut = kept[..kept.len() - 1].join("\n") + "\n";
    fs::write(&newest, cut).unwrap();
    refused(&c.verify(Some(&head)), "is not the recorded head");
    // the run and what it made, both gone: a consistent rollback
    fs::remove_file(&newest).unwrap();
    fs::remove_dir_all(c.dir().join("issued/node-1")).unwrap();
    let f = c.verify(None);
    accepted(&f);
    assert!(
        f.notes.iter().any(|n| n.contains("--audit-head")),
        "{:?}",
        f.notes
    );
    refused(&c.verify(Some(&head)), "is not the recorded head");
}

/// Replacing a CA means removing what the old key signed: a later `ca init`
/// accounts for that.
#[test]
fn a_replaced_ca_takes_its_old_issuances_with_it() {
    let mut c = signed(&keys());
    for gone in [
        "ca/dev-site-a-transport",
        "issued/node-1",
        "issued/transport-ca",
    ] {
        fs::remove_dir_all(c.dir().join(gone)).unwrap();
    }
    c.s.args.replace = super::ReplaceArgs {
        replace: true,
        replace_foreign: false,
    };
    c.init(Which::Transport);
    accepted(&c.verify(Some(&c.head())));
}

// path validation

/// Each certificate is what its ticket says, and the transport CA now in the
/// tree does not permit one of them: a TLS peer would refuse it.
#[test]
fn a_node_outside_its_cas_name_constraints_is_refused() {
    let mut c = Ceremony::new(&keys());
    c.set_transport_names(&["bao-1.example.test", "other.example.test"]);
    c.sign_transport_ca("transport-wide");
    c.try_sign_node("node-1", "other.example.test").unwrap();
    c.set_transport_names(&["bao-1.example.test"]);
    fs::remove_file(c.dir().join("ca/dev-site-a-transport/ca.crt.pem")).unwrap();
    c.sign_transport_ca("transport-narrow");
    refused(&c.verify(None), "NameConstraint");
}

#[test]
fn ca_sign_refuses_a_name_its_ca_does_not_permit() {
    let mut c = Ceremony::new(&keys());
    c.sign_transport_ca("transport-ca");
    let e = c.try_sign_node("node-1", "evil.example.test").unwrap_err();
    assert!(e.contains("does not permit the name"), "{e}");
    assert!(!c.dir().join("issued/node-1").exists());
    let run = fs::read_to_string(c.runs().pop().unwrap()).unwrap();
    assert!(run.contains(r#""outcome":"failed""#), "{run}");
}

#[test]
fn a_chain_file_with_more_than_its_chain_is_refused() {
    let c = signed(&keys());
    let path = c.dir().join("issued/node-1/chain.pem");
    let chain = fs::read_to_string(&path).unwrap();
    let leaf = fs::read_to_string(c.dir().join("issued/node-1/cert.crt.pem")).unwrap();
    fs::write(&path, format!("{chain}{leaf}")).unwrap();
    refused(&c.verify(None), "issued/node-1/chain.pem");
}

/// A certificate the CA has been re-signed away from is logged, but no longer
/// the CA's.
#[test]
fn an_earlier_sub_ca_certificate_put_back_is_refused() {
    let mut c = Ceremony::new(&keys());
    c.sign_transport_ca("transport-first");
    let path = c.dir().join("ca/dev-site-a-transport/ca.crt.pem");
    let first = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    // the narrowing: what was issued under the broader names goes too
    fs::remove_dir_all(c.dir().join("issued/transport-first")).unwrap();
    c.set_transport_names(&["bao-1.example.test", "bao-2.example.test"]);
    c.sign_transport_ca("transport-second");
    accepted(&c.verify(None));
    fs::write(&path, first).unwrap();
    refused(&c.verify(None), "ca/dev-site-a-transport/ca.crt.pem");
    let before = fetched(&c);
    let err = c.try_sign_node("node-1", "bao-1.example.test").unwrap_err();
    assert!(err.contains("ca/dev-site-a-transport/ca.crt.pem"), "{err}");
    assert_eq!(fetched(&c), before, "no card was asked for");
}

/// A machine id is a name, however much it looks like key material.
#[test]
fn a_subject_name_of_hex_digits_is_signed_and_logged() {
    let mut c = Ceremony::new(&keys());
    c.sign_transport_ca("transport-ca");
    let cn = "0123456789abcdef0123456789abcdef";
    let key = crate::ca::key::CaKey::generate().unwrap();
    let pem = crate::ca::x509::pem(
        "CERTIFICATE REQUEST",
        &crate::ca::x509::csr(&key, &trust_ops_core::roster::tier0::NO_CA_NAMES, cn).unwrap(),
    );
    let csr = c.dir().join("machine.csr.pem");
    fs::write(&csr, &pem).unwrap();
    c.try_sign(
        "transport",
        &csr,
        json!({"id": "machine", "ca": "dev-site-a-transport", "env": "dev",
               "csr_sha256": Sha256Hex::of(pem.as_bytes()).as_str(),
               "profile": "node", "subject_cn": cn,
               "san": ["bao-1.example.test"], "ttl_days": 30}),
    )
    .unwrap();
    accepted(&c.verify(Some(&c.head())));
}

// what `ca sign` asks before any card is touched

/// The cards fetched so far.
fn fetched(c: &Ceremony) -> usize {
    c.cards.fetched.len()
}

/// Someone who can write the tree swaps in a key of their own, with a record
/// and a request to match, and waits for the root to sign it.
#[test]
fn ca_sign_refuses_a_request_swapped_into_the_tree() {
    let mut c = Ceremony::new(&keys());
    let home = c.dir().join("ca/dev-site-a-transport");
    let key = crate::ca::key::CaKey::generate().unwrap();
    let pem = crate::ca::x509::pem(
        "CERTIFICATE REQUEST",
        &crate::ca::x509::csr(
            &key,
            &trust_ops_core::roster::tier0::NO_CA_NAMES,
            "example dev-site-a-transport CA",
        )
        .unwrap(),
    );
    fs::write(home.join("ca.csr.pem"), pem).unwrap();
    let record = home.join("ca-record.json");
    let mut doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&record).unwrap()).unwrap();
    doc["public_key_sha256"] = json!(Sha256Hex::of(key.public_point()).as_str());
    fs::write(&record, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    let before = fetched(&c);
    let csr = home.join("ca.csr.pem");
    let hash = Sha256Hex::of(&fs::read(&csr).unwrap());
    let err = c
        .try_sign(
            "root",
            &csr,
            json!({"id": "swapped", "ca": "root", "env": "dev", "csr_sha256": hash.as_str(),
                   "profile": "sub-ca", "subject_cn": "example dev-site-a-transport CA",
                   "for_ca": "dev-site-a-transport", "san": [], "ttl_days": 30}),
        )
        .unwrap_err();
    assert!(err.contains("made this key"), "{err}");
    assert_eq!(fetched(&c), before, "no card was asked for");
}

#[test]
fn a_ticket_signs_once_even_after_its_output_is_removed() {
    let mut c = signed(&keys());
    fs::remove_dir_all(c.dir().join("issued/node-1")).unwrap();
    let before = fetched(&c);
    let err = c.try_sign_node("node-1", "bao-1.example.test").unwrap_err();
    assert!(err.contains("already signed"), "{err}");
    assert_eq!(fetched(&c), before);
}

#[test]
fn ca_sign_takes_only_the_approved_ticket_and_the_recorded_head() {
    let mut c = signed(&keys());
    let before = fetched(&c);
    c.extra = vec!["--ticket-sha256".into(), "0".repeat(64)];
    let err = c.try_sign_node("node-2", "bao-1.example.test").unwrap_err();
    assert!(err.contains("not the approved"), "{err}");
    c.extra = vec!["--audit-head".into(), "0".repeat(64)];
    let err = c.try_sign_node("node-3", "bao-1.example.test").unwrap_err();
    assert!(err.contains("not the recorded head"), "{err}");
    assert_eq!(fetched(&c), before);
}

#[test]
fn ca_sign_is_refused_without_the_recorded_head() {
    let mut c = signed(&keys());
    let before = fetched(&c);
    c.no_head = true;
    let err = c.try_sign_node("node-2", "bao-1.example.test").unwrap_err();
    assert!(err.contains("--audit-head is required"), "{err}");
    assert_eq!(fetched(&c), before, "no card was asked for");
}

#[test]
fn a_fork_is_repaired_by_discarding_one_side() {
    let mut c = signed(&keys());
    let before = c.runs();
    // one clone signs, and its run and output are set aside
    c.sign_node("node-2");
    let side = c.runs().pop().unwrap();
    let text = fs::read(&side).unwrap();
    fs::remove_file(&side).unwrap();
    fs::rename(c.dir().join("issued/node-2"), c.dir().join("set-aside")).unwrap();
    // another clone signs from the same head
    c.sign_node("node-3");
    assert_eq!(c.runs().len(), before.len() + 1);
    // the merge
    fs::write(&side, &text).unwrap();
    fs::rename(c.dir().join("set-aside"), c.dir().join("issued/node-2")).unwrap();
    refused(&c.verify(None), "two ran at once");
    // the discard
    fs::remove_file(&side).unwrap();
    fs::remove_dir_all(c.dir().join("issued/node-2")).unwrap();
    accepted(&c.verify(None));
    c.sign_node("node-4");
}
