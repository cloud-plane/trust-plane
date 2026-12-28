// SPDX-License-Identifier: Apache-2.0
//! CA certificates the policy accepts.

use super::*;
use crate::ca::key::CaKey;
use trust_ops_core::roster::SiteName;
use trust_ops_core::roster::tier0::{self, NO_CA_NAMES};

fn root_cert(key: &CaKey, cn: &str) -> Vec<u8> {
    x509::self_signed_root(
        key,
        &x509::CaCertParams {
            names: &NO_CA_NAMES,
            cn,
            serial: [1; 20],
            not_before: 1_800_000_000,
            days: 30,
            path_len: 1,
        },
    )
    .unwrap()
}

#[test]
fn the_ca_certificate_must_carry_the_manifests_name_parts() {
    let key = CaKey::generate().unwrap();
    let names = CaNames {
        organization: Some("Example Corp".into()),
        country: Some("DE".into()),
        ..CaNames::default()
    };
    let der = x509::self_signed_root(
        &key,
        &x509::CaCertParams {
            names: &names,
            cn: &root_cn("example"),
            serial: [1; 20],
            not_before: 1_800_000_000,
            days: 30,
            path_len: 1,
        },
    )
    .unwrap();
    assert!(check_ca_cert(&der, &names, "example", CaKind::Root).is_ok());
    // a certificate made before the section existed, or with other parts
    let err = check_ca_cert(&der, &NO_CA_NAMES, "example", CaKind::Root)
        .err()
        .unwrap();
    assert!(err.contains("ca_names"), "{err}");
    let other = CaNames {
        organization: Some("Other Corp".into()),
        ..names.clone()
    };
    assert!(check_ca_cert(&der, &other, "example", CaKind::Root).is_err());
    let plain = root_cert(&key, &root_cn("example"));
    assert!(
        check_ca_cert(&plain, &names, "example", CaKind::Root).is_err(),
        "adding ca_names after the fact breaks the existing certificate"
    );
}

/// A root a dev build marked "(DEV)" is not the shipped build's root.
#[test]
fn the_two_builds_refuse_each_others_roots() {
    let key = CaKey::generate().unwrap();
    let dev = root_cert(&key, "example Root CA (DEV)");
    let prod = root_cert(&key, "example Root CA");
    let (mine, other) = if cfg!(feature = "dev") {
        (&dev, &prod)
    } else {
        (&prod, &dev)
    };
    assert!(check_ca_cert(mine, &NO_CA_NAMES, "example", CaKind::Root).is_ok());
    assert!(check_ca_cert(other, &NO_CA_NAMES, "example", CaKind::Root).is_err());
}

#[test]
fn the_root_certificate_must_carry_the_name_and_sign_itself() {
    let key = CaKey::generate().unwrap();
    let der = root_cert(&key, &root_cn("example"));
    assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", CaKind::Root).is_ok());
    // another organisation's name, or a CA label that is not the root's
    let err = check_ca_cert(&der, &NO_CA_NAMES, "other", CaKind::Root)
        .err()
        .unwrap();
    assert!(err.contains("not CN=other Root CA"), "{err}");
    assert!(
        check_ca_cert(
            &der,
            &NO_CA_NAMES,
            "example",
            CaKind::Transport(Env::Dev, name("a"))
        )
        .is_err()
    );
    // a root whose signature does not verify: flip the last signature byte
    let mut bad = der.clone();
    *bad.last_mut().unwrap() ^= 1;
    let err = check_ca_cert(&bad, &NO_CA_NAMES, "example", CaKind::Root)
        .err()
        .unwrap();
    assert!(err.contains("not signed by its own key"), "{err}");
    // a certificate signed by another key claiming to be the root
    let other = CaKey::generate().unwrap();
    let issuer = x509::parse_issuer_cert(&root_cert(&other, &root_cn("example"))).unwrap();
    let forged = x509::issue(
        &other,
        &issuer,
        &x509::IssueParams {
            names: &NO_CA_NAMES,
            spec: &Spec::SubCa(x509::Constraints::Admin),
            subject_cn: &root_cn("example"),
            subject_point: key.public_point(),
            serial: [2; 20],
            not_before: 1_800_000_000,
            days: 30,
        },
    )
    .unwrap();
    let err = check_ca_cert(&forged, &NO_CA_NAMES, "example", CaKind::Root)
        .err()
        .unwrap();
    assert!(err.contains("not signed by its own key"), "{err}");
}

#[test]
fn a_sub_ca_certificate_must_carry_its_own_name() {
    let root = CaKey::generate().unwrap();
    let issuer = x509::parse_issuer_cert(&root_cert(&root, &root_cn("example"))).unwrap();
    let sub = CaKey::generate().unwrap();
    let issue = |cn: &str| {
        x509::issue(
            &root,
            &issuer,
            &x509::IssueParams {
                names: &NO_CA_NAMES,
                spec: &Spec::SubCa(x509::Constraints::Admin),
                subject_cn: cn,
                subject_point: sub.public_point(),
                serial: [3; 20],
                not_before: 1_800_000_000,
                days: 30,
            },
        )
        .unwrap()
    };
    let der = issue("example dev-a-transport CA");
    assert!(
        check_ca_cert(
            &der,
            &NO_CA_NAMES,
            "example",
            CaKind::Transport(Env::Dev, name("a"))
        )
        .is_ok()
    );
    let err = check_ca_cert(
        &der,
        &NO_CA_NAMES,
        "example",
        CaKind::Transport(Env::Stage, name("a")),
    )
    .err()
    .unwrap();
    assert!(err.contains("not CN=example stage-a-transport CA"), "{err}");
    let err = check_ca_cert(
        &issue("someone else"),
        &NO_CA_NAMES,
        "example",
        CaKind::Transport(Env::Dev, name("a")),
    )
    .err()
    .unwrap();
    assert!(err.contains("subject"), "{err}");
}

/// Two sites in one env, each with its own transport CA and trust domain.
fn two_sites() -> Tier0Manifest {
    let custodians = serde_json::json!([{ "name": "h1", "card_serial": "T1-1",
        "fingerprint": "0000000000000000000000000000000000000001", "public_key_armor": "armor" }]);
    let ca = serde_json::json!({ "threshold": 1, "holders": [{ "name": "h1" }] });
    let site = |domain: &str, object: &str, node: &str| {
        serde_json::json!({ "trust_domain": domain, "piv_object": object, "transport": ca,
                            "transport_names": { "dns_names": [node] } })
    };
    tier0::parse(
        &serde_json::json!({
            "root_of_trust": "example", "custodians": custodians, "root": ca,
            "envs": { "dev": { "sites": {
                "site-a": site("site-a.dev.test", "5fc10e", "bao.site-a.test"),
                "site-b": site("site-b.dev.test", "5fc10f", "bao.site-b.test"),
            } } }
        })
        .to_string(),
    )
    .unwrap()
}

fn name(s: &str) -> SiteName {
    s.parse().unwrap()
}

/// A root ticket for `cn`, with the fields in `more`, and its request.
fn root_ticket(t0: &Tier0Manifest, cn: &str, more: serde_json::Value) -> (Ticket, String) {
    let key = CaKey::generate().unwrap();
    let csr = x509::pem(
        "CERTIFICATE REQUEST",
        &x509::csr(&key, &t0.ca_names, cn).unwrap(),
    );
    let mut ticket = serde_json::json!({
        "id": "t-1", "ca": "root", "env": "dev", "subject_cn": cn, "ttl_days": 30,
        "csr_sha256": Sha256Hex::of(csr.as_bytes()).as_str(),
    });
    for (k, v) in more.as_object().unwrap() {
        ticket[k] = v.clone();
    }
    (Ticket::parse(&ticket.to_string()).unwrap(), csr)
}

fn root_plan(cn: &str, more: serde_json::Value) -> Result<Plan, String> {
    let t0 = two_sites();
    let (ticket, csr) = root_ticket(&t0, cn, more);
    plan(&t0, CaKind::Root, None, &ticket, &csr)
}

#[test]
fn an_intermediate_is_for_one_site_and_limited_to_its_trust_domain() {
    let more = serde_json::json!({ "profile": "bao-intermediate", "site": "site-b" });
    let plan = root_plan("example dev-site-b-pki-spire CA", more.clone()).unwrap();
    assert_eq!(
        plan.spec,
        Spec::BaoIntermediate(Constraints::Spire("site-b.dev.test".into()))
    );
    // the name of one site with the limits of another
    let err = root_plan("example dev-site-a-pki-spire CA", more).unwrap_err();
    assert!(err.contains("dev-site-b-pki-spire CA"), "{err}");
}

#[test]
fn an_intermediate_ticket_names_a_site_of_the_manifest() {
    for more in [
        serde_json::json!({ "profile": "bao-intermediate" }),
        serde_json::json!({ "profile": "bao-intermediate", "site": "site-c" }),
    ] {
        let err = root_plan("example dev-site-a-pki-spire CA", more).unwrap_err();
        assert!(err.contains("site"), "{err}");
    }
    // nothing else takes one: the CA a sub-CA ticket is for names its site
    let more = serde_json::json!({
        "profile": "sub-ca", "for_ca": "dev-site-a-transport", "site": "site-a"
    });
    let err = root_plan("example dev-site-a-transport CA", more).unwrap_err();
    assert!(err.contains("does not take site"), "{err}");
}

#[test]
fn a_transport_ca_gets_the_names_of_its_own_site() {
    let more = serde_json::json!({ "profile": "sub-ca", "for_ca": "dev-site-b-transport" });
    let plan = root_plan("example dev-site-b-transport CA", more).unwrap();
    assert_eq!(
        plan.for_ca,
        Some(CaKind::Transport(Env::Dev, name("site-b")))
    );
    assert_eq!(
        plan.spec,
        Spec::SubCa(Constraints::Transport(
            vec!["bao.site-b.test".into()],
            vec![]
        ))
    );
}
