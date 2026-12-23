// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

#![allow(clippy::unwrap_used)]

use trust_ops_core::roster::tier0::NO_CA_NAMES;

use super::*;
use crate::ca::key::CaKey;
use crate::ca::x509::{
    CaCertParams, Constraints, IssueParams, Spec, issue, parse_issuer_cert, self_signed_root,
};

const NOW: u64 = 1_800_000_000;

/// A root, a sub-CA under `constraints`, and a leaf of `profile`.
fn chain(
    constraints: &Constraints,
    profile: Profile,
    sans: &[&str],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (root_key, sub_key, leaf_key) = (
        CaKey::generate().unwrap(),
        CaKey::generate().unwrap(),
        CaKey::generate().unwrap(),
    );
    let root = self_signed_root(
        &root_key,
        &CaCertParams {
            names: &NO_CA_NAMES,
            cn: "example Root CA",
            serial: [0x11; 20],
            not_before: NOW,
            days: 3650,
            path_len: 1,
        },
    )
    .unwrap();
    let sans: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
    let params = |spec, cn, point| IssueParams {
        spec,
        subject_cn: cn,
        names: &NO_CA_NAMES,
        subject_point: point,
        serial: [0x22; 20],
        not_before: NOW,
        days: 30,
    };
    let limits = Spec::SubCa(constraints.clone());
    let sub = issue(
        &root_key,
        &parse_issuer_cert(&root).unwrap(),
        &params(&limits, "sub", sub_key.public_point()),
    )
    .unwrap();
    let spec = match profile {
        Profile::Node => Spec::Node(sans),
        _ => Spec::Operator,
    };
    let leaf = issue(
        &sub_key,
        &parse_issuer_cert(&sub).unwrap(),
        &params(&spec, "leaf", leaf_key.public_point()),
    )
    .unwrap();
    (leaf, sub, root)
}

fn transport() -> Constraints {
    Constraints::Transport(
        vec!["bao-1.example.test".into()],
        vec![("192.0.2.0".parse().unwrap(), 24)],
    )
}

fn validate(constraints: &Constraints, profile: Profile, sans: &[&str]) -> Result<(), String> {
    let (leaf, sub, root) = chain(constraints, profile, sans);
    validate_leaf(&leaf, &sub, &root, profile)
}

#[test]
fn a_node_inside_its_cas_names_and_ranges_validates() {
    let sans = ["bao-1.example.test", "192.0.2.7"];
    validate(&transport(), Profile::Node, &sans).unwrap();
}

/// The admin CA's constraints permit no name; operators carry none.
#[test]
fn an_operator_under_the_admin_ca_validates() {
    validate(&Constraints::Admin, Profile::Operator, &[]).unwrap();
}

#[test]
fn a_name_or_address_the_ca_does_not_permit_is_refused() {
    for san in ["evil.example.test", "198.51.100.1", "2001:db8::1"] {
        let e = validate(&transport(), Profile::Node, &[san]).unwrap_err();
        assert!(e.contains("NameConstraint"), "{san}: {e}");
    }
}

#[test]
fn a_leaf_of_another_chain_is_refused() {
    let (leaf, _, _) = chain(&transport(), Profile::Node, &["bao-1.example.test"]);
    let (_, sub, root) = chain(&transport(), Profile::Node, &["bao-1.example.test"]);
    assert!(validate_leaf(&leaf, &sub, &root, Profile::Node).is_err());
}
