// SPDX-License-Identifier: Apache-2.0
//! The CA signing key: ECDSA P-384 in AWS-LC (design 4.1, 12.7).
//!
//! The rest of the tool sees the key as its 48-byte big-endian scalar (the
//! Shamir secret) and a public key; all arithmetic stays inside AWS-LC. A key
//! rebuilt from a scalar is checked against the recorded public key by the
//! caller before it signs anything.

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use trust_ops_core::secret::Secret;

/// Length of a P-384 scalar.
pub const SCALAR_LEN: usize = 48;

/// OID 1.3.132.0.34 (secp384r1), DER encoded with tag and length.
const SECP384R1_OID: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Errors from key handling.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    /// The key generator failed.
    #[error("key generation failed")]
    Generate,
    /// A scalar of the wrong length or one AWS-LC rejects.
    #[error("not a valid P-384 scalar")]
    Scalar,
    /// Signing failed.
    #[error("signing failed")]
    Sign,
}

/// A CA key pair.
pub struct CaKey {
    /// The signing key pair; the private scalar never leaves this type except through [`CaKey::scalar`].
    pair: EcdsaKeyPair,
}

impl CaKey {
    /// Generate a fresh key.
    pub fn generate() -> Result<Self, KeyError> {
        let pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
            .map_err(|_| KeyError::Generate)?;
        Ok(Self { pair })
    }

    /// Rebuild a key from its 48-byte scalar (the public point is derived).
    pub fn from_scalar(scalar: &[u8]) -> Result<Self, KeyError> {
        if scalar.len() != SCALAR_LEN {
            return Err(KeyError::Scalar);
        }
        let der = ec_private_key_der(scalar);
        let pair =
            EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der.expose())
                .map_err(|_| KeyError::Scalar)?;
        Ok(Self { pair })
    }

    /// The scalar, for splitting. Wiped on drop.
    pub fn scalar(&self) -> Result<Secret, KeyError> {
        let bin = self
            .pair
            .private_key()
            .as_be_bytes()
            .map_err(|_| KeyError::Scalar)?;
        Ok(Secret::new(bin.as_ref().to_vec()))
    }

    /// The uncompressed public point (`04 || X || Y`, 97 bytes).
    #[must_use]
    pub fn public_point(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// Sign `message` (SHA-384, ASN.1 DER signature).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        self.pair
            .sign(&rng, message)
            .map(|s| s.as_ref().to_vec())
            .map_err(|_| KeyError::Sign)
    }
}

/// RFC 5915 `ECPrivateKey` with the scalar and the curve, no public key (it is
/// derived): `SEQUENCE { INTEGER 1, OCTET STRING scalar, [0] OID }`.
///
/// The buffer holds the CA private key, so it is allocated once at its final
/// size (a growing `Vec` would leave copies in freed memory) and is wiped on
/// drop as a [`Secret`].
fn ec_private_key_der(scalar: &[u8]) -> Secret {
    // INTEGER 1 (3), OCTET STRING header (2), [0] header (2)
    let body = 3 + 2 + scalar.len() + 2 + SECP384R1_OID.len();
    let mut der = Vec::with_capacity(2 + body);
    der.extend_from_slice(&[0x30, body as u8, 0x02, 0x01, 0x01, 0x04, scalar.len() as u8]);
    der.extend_from_slice(scalar);
    der.extend_from_slice(&[0xa0, SECP384R1_OID.len() as u8]);
    der.extend_from_slice(&SECP384R1_OID);
    Secret::new(der)
}

#[cfg(test)]
mod tests {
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
}
