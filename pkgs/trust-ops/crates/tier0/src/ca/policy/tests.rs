// SPDX-License-Identifier: Apache-2.0
//! CA certificates the policy accepts.

use super::*;
use crate::ca::key::CaKey;
use trust_ops_core::roster::tier0::NO_CA_NAMES;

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
    assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", CaKind::Transport(Env::Dev)).is_err());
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
    let der = issue("example dev-transport CA");
    assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", CaKind::Transport(Env::Dev)).is_ok());
    let err = check_ca_cert(&der, &NO_CA_NAMES, "example", CaKind::Transport(Env::Stage))
        .err()
        .unwrap();
    assert!(err.contains("not CN=example stage-transport CA"), "{err}");
    let err = check_ca_cert(
        &issue("someone else"),
        &NO_CA_NAMES,
        "example",
        CaKind::Transport(Env::Dev),
    )
    .err()
    .unwrap();
    assert!(err.contains("subject"), "{err}");
}
