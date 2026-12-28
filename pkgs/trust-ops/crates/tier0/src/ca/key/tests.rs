// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

use super::*;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};

#[test]
fn a_scalar_round_trips_to_the_same_public_key() {
    let k = CaKey::generate().unwrap();
    let s = k.scalar().unwrap();
    assert_eq!(s.len(), SCALAR_LEN);
    let again = CaKey::from_scalar(s.expose()).unwrap();
    assert_eq!(k.public_point(), again.public_point());
    assert_eq!(k.public_point().len(), 97);
}

#[test]
fn a_rebuilt_key_signs_what_the_original_verifies() {
    let k = CaKey::generate().unwrap();
    let s = k.scalar().unwrap();
    let rebuilt = CaKey::from_scalar(s.expose()).unwrap();
    let sig = rebuilt.sign(b"tbs").unwrap();
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, k.public_point())
        .verify(b"tbs", &sig)
        .unwrap();
    assert!(
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, k.public_point())
            .verify(b"other", &sig)
            .is_err()
    );
}

#[test]
fn bad_scalars_are_rejected() {
    assert_eq!(CaKey::from_scalar(&[1; 47]).err(), Some(KeyError::Scalar));
    assert_eq!(CaKey::from_scalar(&[0; 48]).err(), Some(KeyError::Scalar));
    // larger than the group order
    assert_eq!(
        CaKey::from_scalar(&[0xff; 48]).err(),
        Some(KeyError::Scalar)
    );
}
