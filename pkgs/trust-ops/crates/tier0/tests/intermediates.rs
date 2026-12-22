// SPDX-License-Identifier: Apache-2.0
//! The OpenBao intermediates (`pki-infra`, `pki-spire`) signed by the root
//! (design 4.1, 4.4). What their name constraints allow is checked with
//! `openssl verify`, not with our own parser: a constraint nobody enforces is
//! worth nothing.
//! Hosts are not ceremony hosts, so runs pass `--degraded`.
#![cfg(feature = "dev")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;
use serde_json::{Value, json};
use trust_ops_core::audit::Sha256Hex;

fn doc() -> Value {
    let mut doc = document(false);
    doc["envs"]["dev"]["intermediates"] = json!({
        "pki-infra": {"dns_names": ["trust-node-01", "spire-server"]},
        "pki-spire": {"trust_domain": "example.test"}
    });
    doc
}

fn openssl(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("openssl runs")
}

fn openssl_ok(dir: &Path, args: &[&str]) {
    let o = openssl(dir, args);
    assert!(o.status.success(), "openssl {args:?}: {}", stderr(&o));
}

/// A P-384 key `<name>.key` and its request `<name>.csr`, as OpenBao's
/// `intermediate/generate/internal` hands one out.
fn request(dir: &Path, name: &str, cn: &str) -> PathBuf {
    openssl_ok(
        dir,
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-nodes",
            "-sha384",
            "-subj",
            &format!("/CN={cn}"),
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.csr"),
        ],
    );
    dir.join(format!("{name}.csr"))
}

/// A certificate `<name>.crt` signed by `<issuer>`, with `extensions`.
fn issue(dir: &Path, name: &str, issuer: &str, extensions: &str) {
    request(dir, name, "leaf");
    fs::write(dir.join(format!("{name}.ext")), extensions).unwrap();
    openssl_ok(
        dir,
        &[
            "x509",
            "-req",
            "-sha384",
            "-days",
            "1",
            "-in",
            &format!("{name}.csr"),
            "-CA",
            &format!("{issuer}.crt"),
            "-CAkey",
            &format!("{issuer}.key"),
            "-set_serial",
            "7",
            "-extfile",
            &format!("{name}.ext"),
            "-out",
            &format!("{name}.crt"),
        ],
    );
}

/// Whether `openssl verify` accepts `leaf` under the root through `via`.
fn verifies(dir: &Path, leaf: &str, via: &[&str]) -> bool {
    let untrusted: String = via
        .iter()
        .map(|c| fs::read_to_string(dir.join(format!("{c}.crt"))).unwrap())
        .collect();
    fs::write(dir.join("untrusted.pem"), untrusted).unwrap();
    openssl(
        dir,
        &[
            "verify",
            "-CAfile",
            "root.crt",
            "-untrusted",
            "untrusted.pem",
            &format!("{leaf}.crt"),
        ],
    )
    .status
    .success()
}

struct Pki {
    b: Bench,
}

impl Pki {
    fn new(doc: &Value) -> Self {
        let b = Bench::with(doc);
        let o = b.init("root", "dev", &[]);
        assert!(o.status.success(), "{}", stderr(&o));
        Self { b }
    }

    fn work(&self) -> &Path {
        self.b.dir.path()
    }

    /// Ask the root to sign the intermediate of `mount`.
    fn sign(&self, mount: &str, patch: impl FnOnce(&mut Value)) -> std::process::Output {
        let cn = format!("example dev-{mount} CA");
        let csr = request(self.work(), mount, &cn);
        let mut ticket = json!({
            "id": format!("int-{mount}"), "ca": "root", "env": "dev",
            "csr_sha256": Sha256Hex::of(&fs::read(&csr).unwrap()).as_str(),
            "profile": "bao-intermediate", "mount": mount, "subject_cn": cn,
            "ttl_days": 365
        });
        patch(&mut ticket);
        let path = self.work().join(format!("{mount}.ticket.json"));
        fs::write(&path, ticket.to_string()).unwrap();
        self.b.sign_in_tree("root", "dev", &csr, &path)
    }

    /// Sign it, and put root and intermediate where `openssl` calls them.
    fn intermediate(&self, mount: &str) {
        let o = self.sign(mount, |_| {});
        assert!(o.status.success(), "{}", stderr(&o));
        fs::copy(
            self.b.out().join("root/ca.crt.pem"),
            self.work().join("root.crt"),
        )
        .unwrap();
        fs::copy(
            self.b.issued().join(format!("int-{mount}/cert.crt.pem")),
            self.work().join(format!("{mount}.crt")),
        )
        .unwrap();
    }
}

const CA: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n";

#[test]
fn pki_infra_certifies_the_listed_names_and_nothing_else() {
    let p = Pki::new(&doc());
    p.intermediate("pki-infra");
    let w = p.work();
    let text = openssl(w, &["x509", "-in", "pki-infra.crt", "-noout", "-text"]);
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(text.contains("CA:TRUE, pathlen:0"), "{text}");
    assert!(text.contains("Name Constraints: critical"), "{text}");

    for (name, san, allowed) in [
        ("listed", "DNS:trust-node-01", true),
        ("listed2", "DNS:spire-server", true),
        ("unlisted", "DNS:trust-node-09", false),
        ("address", "DNS:trust-node-01,IP:10.0.0.1", false),
        ("address6", "DNS:trust-node-01,IP:::1", false),
        (
            "spiffe",
            "DNS:trust-node-01,URI:spiffe://example.test/x",
            false,
        ),
    ] {
        issue(w, name, "pki-infra", &format!("subjectAltName={san}\n"));
        assert_eq!(verifies(w, name, &["pki-infra"]), allowed, "{san}");
    }

    // and no CA below it
    issue(w, "below", "pki-infra", CA);
    issue(
        w,
        "under-below",
        "below",
        "subjectAltName=DNS:trust-node-01\n",
    );
    assert!(!verifies(w, "under-below", &["below", "pki-infra"]));
}

#[test]
fn pki_spire_certifies_the_trust_domain_through_one_spire_ca() {
    let p = Pki::new(&doc());
    p.intermediate("pki-spire");
    let w = p.work();
    issue(w, "spire-ca", "pki-spire", CA);
    for (name, san, allowed) in [
        ("svid", "URI:spiffe://example.test/node", true),
        (
            "named",
            "URI:spiffe://example.test/db,DNS:db.example.test",
            true,
        ),
        ("foreign", "URI:spiffe://other.test/node", false),
        ("node-name", "DNS:trust-node-01", false),
        ("address", "IP:10.0.0.1", false),
    ] {
        issue(w, name, "spire-ca", &format!("subjectAltName={san}\n"));
        assert_eq!(
            verifies(w, name, &["spire-ca", "pki-spire"]),
            allowed,
            "{san}"
        );
    }
}

#[test]
fn verify_accepts_issued_intermediates_and_the_manifest_that_limits_them() {
    let p = Pki::new(&doc());
    p.intermediate("pki-infra");
    p.intermediate("pki-spire");
    let chain = fs::read_to_string(p.b.issued().join("int-pki-infra/chain.pem")).unwrap();
    assert_eq!(chain.matches("BEGIN CERTIFICATE").count(), 2);
    let o = p.b.verify(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn a_ticket_outside_what_the_manifest_allows_signs_nothing() {
    let p = Pki::new(&doc());
    type Patch = fn(&mut Value);
    let cases: [(&str, Patch, &str); 6] = [
        ("no mount", |t| t["mount"] = Value::Null, "names the mount"),
        ("unknown", |t| t["mount"] = "pki-x".into(), "pki-x"),
        (
            "own names",
            |t| t["san"] = json!(["a.example.test"]),
            "no subject alternative names",
        ),
        (
            "other subject",
            |t| t["subject_cn"] = "example dev-transport CA".into(),
            "example dev-pki-infra CA",
        ),
        ("for_ca", |t| t["for_ca"] = "dev-transport".into(), "for_ca"),
        (
            "mount elsewhere",
            |t| {
                t["profile"] = "sub-ca".into();
                t["for_ca"] = "dev-transport".into();
                t["subject_cn"] = "example dev-transport CA".into();
            },
            "mount",
        ),
    ];
    for (case, patch, want) in cases {
        let o = p.sign("pki-infra", patch);
        assert!(!o.status.success(), "{case}");
        assert!(stderr(&o).contains(want), "{case}: {}", stderr(&o));
    }
    assert!(!p.b.issued().join("int-pki-infra").exists());

    // a manifest that says nothing about the mount permits no such CA
    let p = Pki::new(&document(false));
    let o = p.sign("pki-infra", |_| {});
    assert!(!o.status.success());
    assert!(stderr(&o).contains("intermediates"), "{}", stderr(&o));
}

/// The root signs the request of the env's `which` CA; its certificate is left
/// as `<which>.crt`, with `root.crt` beside it.
fn sub_ca(p: &Pki, which: &str) {
    let o = p.b.init(which, "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let label = format!("dev-{which}");
    let csr = p.b.out().join(&label).join("ca.csr.pem");
    let ticket = json!({
        "id": label, "ca": "root", "env": "dev",
        "csr_sha256": Sha256Hex::of(&fs::read(&csr).unwrap()).as_str(),
        "profile": "sub-ca", "for_ca": label,
        "subject_cn": format!("example {label} CA"), "san": [], "ttl_days": 365
    });
    let path = p.work().join(format!("{label}.ticket.json"));
    fs::write(&path, ticket.to_string()).unwrap();
    let o = p.b.sign_in_tree("root", "dev", &csr, &path);
    assert!(o.status.success(), "{}", stderr(&o));
    for (from, to) in [("root", "root".to_owned()), (&*label, which.to_owned())] {
        fs::copy(
            p.b.out().join(from).join("ca.crt.pem"),
            p.work().join(format!("{to}.crt")),
        )
        .unwrap();
    }
}

/// The `which` CA signs a certificate, left as `<name>.crt`.
fn signed_by(p: &Pki, which: &str, name: &str, profile: &str, cn: &str, san: &[&str]) {
    let csr = request(p.work(), name, cn);
    let ticket = json!({
        "id": name, "ca": format!("dev-{which}"), "env": "dev",
        "csr_sha256": Sha256Hex::of(&fs::read(&csr).unwrap()).as_str(),
        "profile": profile, "subject_cn": cn, "san": san, "ttl_days": 90
    });
    let path = p.work().join(format!("{name}.ticket.json"));
    fs::write(&path, ticket.to_string()).unwrap();
    let o = p.b.sign_in_tree(which, "dev", &csr, &path);
    assert!(o.status.success(), "{}", stderr(&o));
    fs::copy(
        p.b.issued().join(name).join("cert.crt.pem"),
        p.work().join(format!("{name}.crt")),
    )
    .unwrap();
}

#[test]
fn the_transport_ca_certifies_the_nodes_and_nothing_else() {
    let p = Pki::new(&document(false));
    sub_ca(&p, "transport");
    for (name, san, allowed) in [
        ("listed", ["bao-1.example.test", "10.0.0.7"], true),
        ("other-name", ["bao-9.example.test", "10.0.0.7"], false),
        ("other-address", ["bao-1.example.test", "10.0.1.7"], false),
        ("ipv6", ["bao-1.example.test", "::1"], false),
    ] {
        signed_by(&p, "transport", name, "node", "bao-1", &san);
        assert_eq!(verifies(p.work(), name, &["transport"]), allowed, "{san:?}");
    }
    let o = p.b.verify(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn the_admin_ca_certifies_no_network_name() {
    let p = Pki::new(&document(false));
    sub_ca(&p, "admin");
    let w = p.work();
    let text = openssl(w, &["x509", "-in", "admin.crt", "-noout", "-text"]);
    let text = String::from_utf8_lossy(&text.stdout).into_owned();
    assert!(text.contains("Name Constraints: critical"), "{text}");
    assert!(text.contains("DNS:invalid"), "{text}");
    signed_by(&p, "admin", "operator", "operator", "jsmith", &[]);
    assert!(verifies(w, "operator", &["admin"]));
    // a dotted name would read as a host name, which this CA may not certify
    let csr = request(w, "dotted", "j.smith");
    let ticket = json!({
        "id": "dotted", "ca": "dev-admin", "env": "dev",
        "csr_sha256": Sha256Hex::of(&fs::read(&csr).unwrap()).as_str(),
        "profile": "operator", "subject_cn": "j.smith", "san": [], "ttl_days": 90
    });
    let path = w.join("dotted.ticket.json");
    fs::write(&path, ticket.to_string()).unwrap();
    let o = p.b.sign_in_tree("admin", "dev", &csr, &path);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("has no '.'"), "{}", stderr(&o));
    let o = p.b.verify(&[]);
    assert!(o.status.success(), "{}", stderr(&o));
}

#[test]
fn a_manifest_without_transport_names_gets_no_transport_ca() {
    let mut doc = document(false);
    doc["envs"]["dev"]
        .as_object_mut()
        .unwrap()
        .remove("transport_names");
    let p = Pki::new(&doc);
    let o = p.b.init("transport", "dev", &[]);
    assert!(o.status.success(), "{}", stderr(&o));
    let csr = p.b.out().join("dev-transport/ca.csr.pem");
    let ticket = json!({
        "id": "transport-ca", "ca": "root", "env": "dev",
        "csr_sha256": Sha256Hex::of(&fs::read(&csr).unwrap()).as_str(),
        "profile": "sub-ca", "for_ca": "dev-transport",
        "subject_cn": "example dev-transport CA", "san": [], "ttl_days": 365
    });
    let path = p.work().join("t.ticket.json");
    fs::write(&path, ticket.to_string()).unwrap();
    let o = p.b.sign_in_tree("root", "dev", &csr, &path);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("transport_names"), "{}", stderr(&o));
}
