// SPDX-License-Identifier: Apache-2.0
//! Path validation of a leaf certificate, by `rustls-webpki` (design 12.7).
//!
//! The other checks compare a certificate with its ticket and profile. This one
//! asks what a TLS peer asks: does it validate against its chain, within every
//! CA's name constraints and path length? Only a node's and an operator's
//! certificate can be asked: `rustls-webpki` validates no CA certificate.

use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::x509::{Profile, parse_validity};

/// Validate `leaf`, signed by `signer`, up to `root`, as of the start of its
/// own validity: a tree is checked for what it was when it was made.
pub fn validate_leaf(
    leaf: &[u8],
    signer: &[u8],
    root: &[u8],
    profile: Profile,
) -> Result<(), String> {
    let refused = |e: &dyn std::fmt::Display| {
        format!("it does not validate against its chain (RFC 5280): {e}")
    };
    let usages: &[KeyUsage] = match profile {
        Profile::Node => &[KeyUsage::server_auth(), KeyUsage::client_auth()],
        Profile::Operator => &[KeyUsage::client_auth()],
        Profile::SubCa | Profile::BaoIntermediate => return Ok(()),
    };
    let (not_before, _) = parse_validity(leaf).map_err(|e| refused(&e))?;
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(not_before));
    let leaf = CertificateDer::from(leaf);
    let root = CertificateDer::from(root);
    let anchors = [anchor_from_trusted_cert(&root).map_err(|e| refused(&e))?];
    let intermediates = [CertificateDer::from(signer)];
    let intermediates: &[_] = if signer == root.as_ref() {
        &[]
    } else {
        &intermediates
    };
    let end_entity = EndEntityCert::try_from(&leaf).map_err(|e| refused(&e))?;
    for usage in usages {
        end_entity
            .verify_for_usage(
                &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
                &anchors,
                intermediates,
                at,
                usage,
                None,
                None,
            )
            .map_err(|e| refused(&e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use trust_ops_core::roster::tier0::NO_CA_NAMES;

    use super::*;
    use crate::ca::key::CaKey;
    use crate::ca::x509::{
        CaCertParams, Constraints, IssueParams, issue, parse_issuer_cert, self_signed_root,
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
        let params = |profile, cn, point, sans, constraints| IssueParams {
            profile,
            subject_cn: cn,
            names: &NO_CA_NAMES,
            subject_point: point,
            sans,
            constraints,
            serial: [0x22; 20],
            not_before: NOW,
            days: 30,
        };
        let sub = issue(
            &root_key,
            &parse_issuer_cert(&root).unwrap(),
            &params(
                Profile::SubCa,
                "sub",
                sub_key.public_point(),
                &[],
                Some(constraints),
            ),
        )
        .unwrap();
        let leaf = issue(
            &sub_key,
            &parse_issuer_cert(&sub).unwrap(),
            &params(profile, "leaf", leaf_key.public_point(), &sans, None),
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
}
