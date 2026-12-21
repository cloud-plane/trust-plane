// SPDX-License-Identifier: Apache-2.0
//! The operator's card as the mTLS client identity (design 12.9).
//!
//! PIV slot 9a holds a P-384 key generated on the card, with PIN and touch
//! policies `ALWAYS`, and the operator's certificate. The key never leaves the
//! card: the handshake signature is made by the PIV applet over PC/SC, so each
//! signature needs the PIN again and a touch. The PIN is held in memory only for
//! the length of the run and wiped on drop. One connection is made per request
//! (see `client`), so each request is one PIN verification and one touch.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::SignatureScheme;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use sha2::{Digest, Sha256, Sha384};
use trust_ops_card::{Piv, Slot, Transport};
use zeroize::Zeroizing;

use crate::BaoError;
use crate::tls::ClientIdentity;

/// Called before each signature: the card is about to want a touch.
pub type OnSign = Arc<dyn Fn() + Send + Sync>;

/// The selected PIV applet, the PIN and the touch notice, shared by the
/// signers the handshake creates.
struct Card {
    piv: Mutex<Piv<Box<dyn Transport>>>,
    pin: Zeroizing<Vec<u8>>,
    on_sign: OnSign,
}

impl Card {
    /// Sign a handshake message: hash it, give the card the PIN and the digest.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let digest = Sha384::digest(message);
        let mut piv = self.piv.lock().unwrap_or_else(PoisonError::into_inner);
        let general = |e: trust_ops_card::Error| rustls::Error::General(format!("card: {e}"));
        piv.verify_pin(&self.pin).map_err(general)?;
        (self.on_sign)();
        piv.sign_p384(Slot::Authentication, &digest)
            .map_err(general)
    }
}

/// The card's key as a rustls signing key.
struct CardKey(Arc<Card>);

impl fmt::Debug for CardKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CardKey(PIV 9a)")
    }
}

impl SigningKey for CardKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| Box::new(CardSigner(self.0.clone())) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

/// One handshake's signer.
struct CardSigner(Arc<Card>);

impl fmt::Debug for CardSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CardSigner(PIV 9a)")
    }
}

impl Signer for CardSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

/// The card-backed [`ClientIdentity`].
pub struct PivIdentity {
    key: Arc<CertifiedKey>,
    leaf_sha256: String,
}

impl fmt::Debug for PivIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PivIdentity({})", self.leaf_sha256)
    }
}

impl PivIdentity {
    /// Read the certificate of slot 9a and check the PIN, so a wrong PIN or a
    /// card with no certificate is found before any connection is made.
    ///
    /// `on_sign` runs before every signature, to tell the operator to touch the
    /// card.
    ///
    /// # Errors
    /// If the slot has no certificate or the PIN is refused (the message says
    /// how many tries are left).
    pub fn open(
        mut piv: Piv<Box<dyn Transport>>,
        pin: Zeroizing<Vec<u8>>,
        on_sign: OnSign,
    ) -> Result<Self, BaoError> {
        let cert = piv
            .certificate(Slot::Authentication)
            .map_err(|e| BaoError::Tls(format!("card certificate (slot 9a): {e}")))?;
        piv.verify_pin(&pin)
            .map_err(|e| BaoError::Tls(format!("card PIN: {e}")))?;
        let leaf_sha256 = hex::encode(Sha256::digest(&cert));
        let card = Arc::new(Card {
            piv: Mutex::new(piv),
            pin,
            on_sign,
        });
        Ok(Self {
            key: Arc::new(CertifiedKey::new(
                vec![CertificateDer::from(cert)],
                Arc::new(CardKey(card)),
            )),
            leaf_sha256,
        })
    }
}

impl ClientIdentity for PivIdentity {
    fn certified_key(&self) -> Arc<CertifiedKey> {
        self.key.clone()
    }

    fn leaf_sha256(&self) -> String {
        self.leaf_sha256.clone()
    }

    fn kind(&self) -> &'static str {
        "piv"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
    use trust_ops_card::fake::FakePiv;

    use super::*;

    const CERT: &[u8] = b"not a real certificate: the card holds bytes";

    fn card(pin: &str) -> (Piv<Box<dyn Transport>>, Vec<u8>) {
        let mut fake = FakePiv::new(1, &[7u8; 24]);
        let public = fake.set_authentication_key(pin, CERT);
        (
            Piv::select(Box::new(fake) as Box<dyn Transport>).unwrap(),
            public,
        )
    }

    fn pin(s: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(s.as_bytes().to_vec())
    }

    fn counter() -> (OnSign, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        (
            Arc::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            }),
            n,
        )
    }

    #[test]
    fn the_identity_is_the_cards_certificate_and_signs_a_handshake() {
        let (piv, public) = card("123456");
        let (notice, touched) = counter();
        let id = PivIdentity::open(piv, pin("123456"), notice).unwrap();
        assert_eq!(id.kind(), "piv");
        assert_eq!(id.leaf_sha256(), hex::encode(Sha256::digest(CERT)));
        let key = id.certified_key();
        assert_eq!(key.cert[0].as_ref(), CERT);

        let message = b"TLS 1.3, client CertificateVerify";
        for round in 1..=2 {
            let signer = key
                .key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .unwrap();
            assert_eq!(signer.scheme(), SignatureScheme::ECDSA_NISTP384_SHA384);
            let sig = signer.sign(message).unwrap();
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &public)
                .verify(message, &sig)
                .unwrap();
            assert_eq!(
                touched.load(Ordering::SeqCst),
                round,
                "one notice per signature"
            );
        }
    }

    #[test]
    fn only_the_p384_scheme_is_offered_to_the_peer() {
        let (piv, _) = card("123456");
        let id = PivIdentity::open(piv, pin("123456"), counter().0).unwrap();
        let key = id.certified_key();
        assert!(
            key.key
                .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519])
                .is_none()
        );
        assert_eq!(key.key.algorithm(), rustls::SignatureAlgorithm::ECDSA);
    }

    #[test]
    fn a_wrong_pin_is_refused_up_front_with_the_tries_left() {
        let (piv, _) = card("123456");
        let err = PivIdentity::open(piv, pin("000000"), counter().0).unwrap_err();
        assert!(err.to_string().contains("2 tries left"), "{err}");
    }

    #[test]
    fn a_card_without_a_certificate_is_refused() {
        let fake = FakePiv::new(1, &[7u8; 24]);
        let piv = Piv::select(Box::new(fake) as Box<dyn Transport>).unwrap();
        let err = PivIdentity::open(piv, pin("123456"), counter().0).unwrap_err();
        assert!(err.to_string().contains("slot 9a"), "{err}");
    }

    #[test]
    fn the_tls_configuration_accepts_the_card_identity() {
        let (piv, _) = card("123456");
        let id: Arc<dyn ClientIdentity> =
            Arc::new(PivIdentity::open(piv, pin("123456"), counter().0).unwrap());
        // a CA PEM is needed for the configuration, not for the identity
        let ca = include_str!("../testdata/ca.pem");
        assert!(crate::tls::client_config(ca, Some(&id)).is_ok());
    }

    #[test]
    fn debug_never_shows_the_pin() {
        let (piv, _) = card("123456");
        let id = PivIdentity::open(piv, pin("123456"), counter().0).unwrap();
        assert!(!format!("{id:?}").contains("123456"));
        assert!(!format!("{:?}", id.certified_key().key).contains("123456"));
    }
}
