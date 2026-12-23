// SPDX-License-Identifier: Apache-2.0
//! The PIV applet as far as the share cards need it (NIST SP 800-73-4,
//! Yubico's PIV extensions): select, serial, management-key authentication and
//! data objects, and the operator's authentication key: PIN, certificate and
//! signature of slot 9a (design 12.9).

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, UnboundCipherKey,
};
use zeroize::Zeroizing;

use crate::apdu::{ber_len, send, tlv};
use crate::{Error, Transport};

/// A YubiKey data object holds at most this much (3052 bytes of content).
pub const MAX_OBJECT_LEN: usize = 3052;

/// The PIV application identifier without its version (SP 800-73-4). A YubiKey
/// also takes the five byte registered id alone; other applets do not.
const AID: [u8; 9] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00];
/// AES block length: the management-key challenge is one block.
const BLOCK: usize = 16;
/// The management key's key reference.
const KEY_9B: u8 = 0x9B;

/// A PIV key slot whose certificate sits in a data object of the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// 9a: PIV authentication, the operator's mTLS identity (design 12.9).
    Authentication,
}

impl Slot {
    /// The key reference.
    fn reference(self) -> u8 {
        match self {
            Self::Authentication => 0x9A,
        }
    }

    /// The data object that holds the slot's certificate.
    fn certificate_object(self) -> ObjectId {
        match self {
            Self::Authentication => ObjectId([0x5F, 0xC1, 0x05]),
        }
    }
}

/// `GENERAL AUTHENTICATE` algorithm id of ECDSA P-384.
const ALG_P384: u8 = 0x14;
/// Length of a SHA-384 digest, which the card signs as it is.
const P384_DIGEST: usize = 48;

/// A PIV data object id: `5F` and two more bytes, written as six hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectId([u8; 3]);

impl ObjectId {
    /// Parse `5fxxxx` (any case), refusing the ids the card itself uses.
    ///
    /// The retired certificate objects `5fc10d`..`5fc120` are accepted: some
    /// applets store no other free object (design 12.1). A YubiKey uses them
    /// only for retired key management certificates, so name one there only if
    /// the card has none.
    ///
    /// # Errors
    /// [`Error::Invalid`] unless it is six hex digits starting `5f`, outside
    /// `5fc1xx` (the NIST PIV objects: CHUID, the certificates, keys history),
    /// the retired certificates excepted, and `5fffxx` (Yubico's: attestation,
    /// admin data, printed info).
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bad = || {
            Error::Invalid(format!(
                "PIV object {text:?} is not 5fxxxx (six hex digits) outside 5fffxx and 5fc1xx \
                 (5fc10d..5fc120 excepted), which the card uses itself"
            ))
        };
        let bytes = hex::decode(text).map_err(|_| bad())?;
        match <[u8; 3]>::try_from(bytes.as_slice()) {
            Ok(id) if id[0] == 0x5F && !matches!(id[1], 0xC1 | 0xFF) => Ok(Self(id)),
            Ok(id @ [0x5F, 0xC1, 0x0D..=0x20]) => Ok(Self(id)),
            _ => Err(bad()),
        }
    }

    /// The three bytes of the tag.
    #[must_use]
    pub fn bytes(&self) -> [u8; 3] {
        self.0
    }
}

/// The PIV management key (card administration), zeroized on drop. AES only:
/// 3DES keys, the default of cards before YubiKey 5.4.2, are refused.
pub struct ManagementKey(Zeroizing<Vec<u8>>);

impl ManagementKey {
    /// From hex: 32, 48 or 64 digits for AES-128, -192 or -256.
    ///
    /// # Errors
    /// [`Error::BadKey`] when it is not hex or not an AES key length.
    pub fn from_hex(text: &str) -> Result<Self, Error> {
        let bytes =
            Zeroizing::new(hex::decode(text.trim()).map_err(|_| Error::BadKey("not hex".into()))?);
        match bytes.len() {
            16 | 24 | 32 => Ok(Self(bytes)),
            n => Err(Error::BadKey(format!(
                "{n} bytes: an AES management key is 16, 24 or 32 bytes"
            ))),
        }
    }

    /// The PIV algorithm id for this key's length.
    fn algorithm(&self) -> u8 {
        match self.0.len() {
            16 => 0x08,
            24 => 0x0A,
            _ => 0x0C,
        }
    }
}

/// One block through AES-ECB. The management-key handshake is one block each
/// way, so ECB is the whole protocol, not a mode choice.
pub(crate) fn aes_ecb(key: &[u8], block: &[u8], encrypt: bool) -> Result<Vec<u8>, Error> {
    let alg = match key.len() {
        16 => &AES_128,
        24 => &AES_192,
        32 => &AES_256,
        n => return Err(Error::BadKey(format!("{n} bytes"))),
    };
    let unbound = UnboundCipherKey::new(alg, key).map_err(|_| Error::BadKey("rejected".into()))?;
    let mut buf = block.to_vec();
    if encrypt {
        EncryptingKey::ecb(unbound)
            .and_then(|k| k.encrypt(&mut buf).map(|_| ()))
            .map_err(|_| Error::Protocol("AES encrypt failed".into()))?;
    } else {
        DecryptingKey::ecb(unbound)
            .and_then(|k| k.decrypt(&mut buf, DecryptionContext::None).map(|_| ()))
            .map_err(|_| Error::Protocol("AES decrypt failed".into()))?;
    }
    Ok(buf)
}

/// A selected PIV applet.
pub struct Piv<T: Transport> {
    t: T,
}

impl<T: Transport> Piv<T> {
    /// Select the PIV applet on this card.
    ///
    /// # Errors
    /// The card has no PIV applet or the pipe fails.
    pub fn select(mut t: T) -> Result<Self, Error> {
        send(&mut t, 0xA4, 0x04, 0x00, &AID)?;
        Ok(Self { t })
    }

    /// Give the connection back, to select another applet on the same card.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.t
    }

    /// The card's serial number (Yubico's PIV extension, which other makers
    /// implement too), in decimal as the roster gives it.
    ///
    /// # Errors
    /// The card has no serial or the pipe fails.
    pub fn serial(&mut self) -> Result<String, Error> {
        let reply = send(&mut self.t, 0xF8, 0x00, 0x00, &[])?;
        let bytes = <[u8; 4]>::try_from(reply.as_slice())
            .map_err(|_| Error::Protocol("serial is not 4 bytes".into()))?;
        Ok(u32::from_be_bytes(bytes).to_string())
    }

    /// Authenticate with the management key (mutual: the card proves it has
    /// the key too, so a wrong or cloned card is noticed).
    ///
    /// # Errors
    /// [`Error::AuthFailed`] when either side's proof does not check out.
    pub fn authenticate(&mut self, key: &ManagementKey) -> Result<(), Error> {
        let alg = key.algorithm();
        let step1 = send(&mut self.t, 0x87, alg, KEY_9B, &[0x7C, 0x02, 0x80, 0x00]).map_err(
            |e| match e {
                Error::Status(0x6A86 | 0x6A80 | 0x6A81) => Error::BadKey(
                    "the card does not accept an AES management key of this length \
                     (a 3DES card needs the key changed first)"
                        .into(),
                ),
                other => other,
            },
        )?;
        let witness = dynamic(&step1, 0x80)?;
        if witness.len() != BLOCK {
            return Err(Error::Protocol("witness is not one block".into()));
        }
        let decrypted = aes_ecb(&key.0, witness, false)?;
        let mut challenge = [0u8; BLOCK];
        getrandom::fill(&mut challenge)
            .map_err(|e| Error::Protocol(format!("no randomness: {e}")))?;

        let mut body = vec![0x80, BLOCK as u8];
        body.extend(&decrypted);
        body.extend([0x81, BLOCK as u8]);
        body.extend(challenge);
        let mut data = vec![0x7C];
        data.extend(ber_len(body.len()));
        data.extend(body);
        let step2 = send(&mut self.t, 0x87, alg, KEY_9B, &data).map_err(|e| match e {
            Error::Status(0x6982) => Error::AuthFailed("the card refused the key".into()),
            other => other,
        })?;
        let proof = dynamic(&step2, 0x82)?;
        if proof != aes_ecb(&key.0, &challenge, true)? {
            return Err(Error::AuthFailed(
                "the card did not prove it holds the management key".into(),
            ));
        }
        Ok(())
    }

    /// Read a data object.
    ///
    /// # Errors
    /// [`Error::ObjectNotFound`] when the card has nothing there.
    pub fn get_object(&mut self, id: &ObjectId) -> Result<Vec<u8>, Error> {
        let mut data = vec![0x5C, 0x03];
        data.extend(id.bytes());
        let reply = send(&mut self.t, 0xCB, 0x3F, 0xFF, &data).map_err(|e| match e {
            Error::Status(0x6A82 | 0x6A88) => Error::ObjectNotFound,
            other => other,
        })?;
        let (tag, value, rest) = tlv(&reply)?;
        if tag != 0x53 || !rest.is_empty() {
            return Err(Error::Protocol("object is not one 0x53 TLV".into()));
        }
        Ok(value.to_vec())
    }

    /// Verify the PIN. A policy of `ALWAYS` on the key means the card wants it
    /// again before every signature.
    ///
    /// # Errors
    /// [`Error::PinWrong`] with the tries left, [`Error::PinBlocked`] with none;
    /// [`Error::Invalid`] unless it is 6 to 8 bytes.
    pub fn verify_pin(&mut self, pin: &[u8]) -> Result<(), Error> {
        if !(6..=8).contains(&pin.len()) {
            return Err(Error::Invalid("a PIV PIN is 6 to 8 characters".into()));
        }
        let mut padded = Zeroizing::new([0xFFu8; 8]);
        padded[..pin.len()].copy_from_slice(pin);
        send(&mut self.t, 0x20, 0x00, 0x80, &padded[..]).map_err(|e| match e {
            Error::Status(0x6983) => Error::PinBlocked,
            Error::Status(sw) if sw & 0xFFF0 == 0x63C0 => Error::PinWrong((sw & 0x0F) as u8),
            other => other,
        })?;
        Ok(())
    }

    /// The DER certificate of a slot.
    ///
    /// # Errors
    /// [`Error::ObjectNotFound`] when the slot has none.
    pub fn certificate(&mut self, slot: Slot) -> Result<Vec<u8>, Error> {
        let object = self.get_object(&slot.certificate_object())?;
        let (tag, cert, _) = tlv(&object)?;
        if tag != 0x70 {
            return Err(Error::Protocol("certificate object has no 0x70 TLV".into()));
        }
        Ok(cert.to_vec())
    }

    /// Sign a SHA-384 digest with the P-384 key of a slot: the card signs the
    /// digest as it is and answers a DER `ECDSA-Sig-Value`. Needs the PIN
    /// ([`verify_pin`](Self::verify_pin)) and, per the key's policy, a touch:
    /// the call returns when the operator has touched the card.
    ///
    /// # Errors
    /// [`Error::AuthRequired`] without the PIN; [`Error::Invalid`] unless the
    /// digest is 48 bytes.
    pub fn sign_p384(&mut self, slot: Slot, digest: &[u8]) -> Result<Vec<u8>, Error> {
        if digest.len() != P384_DIGEST {
            return Err(Error::Invalid("a P-384 digest is 48 bytes".into()));
        }
        let mut body = vec![0x82, 0x00, 0x81, P384_DIGEST as u8];
        body.extend(digest);
        let mut data = vec![0x7C];
        data.extend(ber_len(body.len()));
        data.extend(body);
        let reply =
            send(&mut self.t, 0x87, ALG_P384, slot.reference(), &data).map_err(|e| match e {
                Error::Status(0x6982) => Error::AuthRequired,
                other => other,
            })?;
        Ok(dynamic(&reply, 0x82)?.to_vec())
    }

    /// Write a data object. Needs [`authenticate`](Self::authenticate) first.
    ///
    /// # Errors
    /// [`Error::AuthRequired`] before authentication; [`Error::Invalid`] over
    /// [`MAX_OBJECT_LEN`].
    pub fn put_object(&mut self, id: &ObjectId, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_OBJECT_LEN {
            return Err(Error::Invalid(format!(
                "{} bytes does not fit a data object (at most {MAX_OBJECT_LEN})",
                bytes.len()
            )));
        }
        let mut data = vec![0x5C, 0x03];
        data.extend(id.bytes());
        data.push(0x53);
        data.extend(ber_len(bytes.len()));
        data.extend(bytes);
        send(&mut self.t, 0xDB, 0x3F, 0xFF, &data).map_err(|e| match e {
            Error::Status(0x6982) => Error::AuthRequired,
            other => other,
        })?;
        Ok(())
    }
}

/// The value of `want` inside a `7C` dynamic authentication template.
fn dynamic(reply: &[u8], want: u8) -> Result<&[u8], Error> {
    let (tag, inner, _) = tlv(reply)?;
    if tag != 0x7C {
        return Err(Error::Protocol("not a 7C template".into()));
    }
    let (tag, value, _) = tlv(inner)?;
    if tag != want {
        return Err(Error::Protocol(format!(
            "expected tag {want:02x}, got {tag:02x}"
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::fake::FakePiv;

    fn key(hex24: &str) -> ManagementKey {
        ManagementKey::from_hex(hex24).unwrap()
    }
    fn k24() -> String {
        "010203040506070801020304050607080102030405060708".to_owned()
    }

    #[test]
    fn the_retired_certificate_objects_hold_data() {
        for retired in ["5fc10d", "5FC10D", "5fc120"] {
            assert!(ObjectId::parse(retired).is_ok(), "{retired}");
        }
    }

    #[test]
    fn object_ids() {
        assert_eq!(ObjectId::parse("5F0001").unwrap().bytes(), [0x5F, 0, 1]);
        assert!(ObjectId::parse("5f00").is_err());
        assert!(ObjectId::parse("5f0001ff").is_err());
        assert!(ObjectId::parse("7e0001").is_err());
        assert!(ObjectId::parse("zz0001").is_err());
        // the card's own objects: certificates, CHUID, attestation, admin data
        for reserved in ["5fc101", "5fc105", "5FC10C", "5fc121", "5fff01", "5fffff"] {
            assert!(ObjectId::parse(reserved).is_err(), "{reserved}");
        }
    }

    #[test]
    fn management_keys() {
        assert!(ManagementKey::from_hex(&k24()).is_ok());
        assert!(ManagementKey::from_hex(&"ab".repeat(16)).is_ok());
        assert!(ManagementKey::from_hex(&"ab".repeat(32)).is_ok());
        assert!(ManagementKey::from_hex(&"ab".repeat(8)).is_err()); // a 3DES-sized key
        assert!(ManagementKey::from_hex("xyz").is_err());
    }

    #[test]
    fn aes_matches_the_fips_197_vector() {
        // FIPS 197 appendix C.2, AES-192
        let k = hex::decode("000102030405060708090a0b0c0d0e0f1011121314151617").unwrap();
        let pt = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let ct = aes_ecb(&k, &pt, true).unwrap();
        assert_eq!(hex::encode(&ct), "dda97ca4864cdfe06eaf70a0ec0d7191");
        assert_eq!(aes_ecb(&k, &ct, false).unwrap(), pt);
    }

    #[test]
    fn serial_and_objects_round_trip() {
        let mut piv = Piv::select(FakePiv::new(40_121_570, &hex::decode(k24()).unwrap())).unwrap();
        assert_eq!(piv.serial().unwrap(), "40121570");
        let id = ObjectId::parse("5f0001").unwrap();
        assert_eq!(piv.get_object(&id), Err(Error::ObjectNotFound));
        piv.authenticate(&key(&k24())).unwrap();
        for len in [0usize, 1, 200, 255, 256, 700, MAX_OBJECT_LEN] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            piv.put_object(&id, &data).unwrap();
            assert_eq!(piv.get_object(&id).unwrap(), data, "{len} bytes");
        }
    }

    #[test]
    fn writing_needs_authentication() {
        let mut piv = Piv::select(FakePiv::new(1, &hex::decode(k24()).unwrap())).unwrap();
        let id = ObjectId::parse("5f0001").unwrap();
        assert_eq!(piv.put_object(&id, b"x"), Err(Error::AuthRequired));
    }

    #[test]
    fn a_wrong_management_key_is_refused() {
        let mut piv = Piv::select(FakePiv::new(1, &hex::decode(k24()).unwrap())).unwrap();
        let wrong = key(&"11".repeat(24));
        assert!(matches!(
            piv.authenticate(&wrong),
            Err(Error::AuthFailed(_))
        ));
        let id = ObjectId::parse("5f0001").unwrap();
        assert_eq!(piv.put_object(&id, b"x"), Err(Error::AuthRequired));
    }

    #[test]
    fn a_card_that_cannot_prove_the_key_is_refused() {
        let mut fake = FakePiv::new(1, &hex::decode(k24()).unwrap());
        fake.lie_in_mutual_auth();
        let mut piv = Piv::select(fake).unwrap();
        let err = piv.authenticate(&key(&k24())).unwrap_err();
        assert!(matches!(err, Error::AuthFailed(m) if m.contains("did not prove")));
    }

    #[test]
    fn a_key_of_another_length_is_not_accepted_by_the_card() {
        let mut piv = Piv::select(FakePiv::new(1, &hex::decode(k24()).unwrap())).unwrap();
        let err = piv.authenticate(&key(&"ab".repeat(16))).unwrap_err();
        assert!(matches!(err, Error::BadKey(_)));
    }

    #[test]
    fn oversize_objects_are_refused_before_the_card() {
        let mut piv = Piv::select(FakePiv::new(1, &hex::decode(k24()).unwrap())).unwrap();
        piv.authenticate(&key(&k24())).unwrap();
        let id = ObjectId::parse("5f0001").unwrap();
        let err = piv
            .put_object(&id, &vec![0; MAX_OBJECT_LEN + 1])
            .unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
    }

    fn authentication_card(pin: &str) -> (Piv<FakePiv>, Vec<u8>) {
        let mut fake = FakePiv::new(7, &hex::decode(k24()).unwrap());
        let public = fake.set_authentication_key(pin, b"the certificate");
        (Piv::select(fake).unwrap(), public)
    }

    #[test]
    fn the_authentication_certificate_is_read_from_its_slot() {
        let (mut piv, _) = authentication_card("123456");
        assert_eq!(
            piv.certificate(Slot::Authentication).unwrap(),
            b"the certificate"
        );
        let mut bare = Piv::select(FakePiv::new(1, &hex::decode(k24()).unwrap())).unwrap();
        assert_eq!(
            bare.certificate(Slot::Authentication),
            Err(Error::ObjectNotFound)
        );
    }

    #[test]
    fn a_signature_needs_the_pin_each_time_and_verifies_against_the_key() {
        use aws_lc_rs::digest::{SHA384, digest};
        use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1, UnparsedPublicKey};
        let (mut piv, public) = authentication_card("123456");
        let message = b"the handshake transcript";
        let d = digest(&SHA384, message);
        assert_eq!(
            piv.sign_p384(Slot::Authentication, d.as_ref()),
            Err(Error::AuthRequired),
            "no PIN yet"
        );
        for _ in 0..2 {
            piv.verify_pin(b"123456").unwrap();
            let sig = piv.sign_p384(Slot::Authentication, d.as_ref()).unwrap();
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &public)
                .verify(message, &sig)
                .unwrap();
            assert_eq!(
                piv.sign_p384(Slot::Authentication, d.as_ref()),
                Err(Error::AuthRequired),
                "the PIN policy is ALWAYS: one PIN, one signature"
            );
        }
    }

    #[test]
    fn a_wrong_pin_counts_down_and_blocks() {
        let (mut piv, _) = authentication_card("123456");
        assert_eq!(piv.verify_pin(b"000000"), Err(Error::PinWrong(2)));
        assert_eq!(piv.verify_pin(b"000000"), Err(Error::PinWrong(1)));
        assert_eq!(piv.verify_pin(b"000000"), Err(Error::PinWrong(0)));
        assert_eq!(piv.verify_pin(b"123456"), Err(Error::PinBlocked));
    }

    #[test]
    fn a_good_pin_restores_the_tries_and_a_bad_length_never_reaches_the_card() {
        let (mut piv, _) = authentication_card("123456");
        assert_eq!(piv.verify_pin(b"000000"), Err(Error::PinWrong(2)));
        piv.verify_pin(b"123456").unwrap();
        assert!(matches!(piv.verify_pin(b"12345"), Err(Error::Invalid(_))));
        assert!(matches!(
            piv.verify_pin(b"123456789"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            piv.sign_p384(Slot::Authentication, &[0; 32]),
            Err(Error::Invalid(_))
        ));
    }
}
