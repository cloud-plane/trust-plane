// SPDX-License-Identifier: Apache-2.0
//! An in-memory PIV card that speaks the same APDUs as a YubiKey for the
//! commands this crate sends. It checks the framing a real card checks
//! (command chaining, TLV, the mutual management-key handshake, write
//! authentication) so code above [`Transport`] is tested without hardware. It
//! gives none of a real card's guarantees.

use std::collections::HashMap;

use p384::ecdsa::SigningKey;
use p384::ecdsa::signature::hazmat::PrehashSigner;

use crate::apdu::{ber_len, tlv};
use crate::piv::aes_ecb;
use crate::{Error, MAX_OBJECT_LEN, Transport};

/// The in-memory card.
pub struct FakePiv {
    serial: u32,
    key: Vec<u8>,
    authenticated: bool,
    witness: Option<[u8; 16]>,
    objects: HashMap<[u8; 3], Vec<u8>>,
    chain: Vec<u8>,
    pending: Vec<u8>,
    lie: bool,
    /// The selected applet: the OpenPGP one answers `GET DATA` on its own objects.
    openpgp: bool,
    uif: Option<u8>,
    pw_status: Vec<u8>,
    /// The decryption key's fingerprint, all zero for no key.
    decryption_fpr: [u8; 20],
    /// The slot 9a key, its PIN and the PIN state.
    auth: Option<AuthKey>,
}

/// The operator's authentication key of a [`FakePiv`].
struct AuthKey {
    key: SigningKey,
    pin: Vec<u8>,
    retries: u8,
    /// Set by a good PIN, cleared by a signature: the policy is `ALWAYS`.
    verified: bool,
}

impl FakePiv {
    /// A YubiKey with `serial` and AES management key `key`.
    #[must_use]
    pub fn new(serial: u32, key: &[u8]) -> Self {
        Self {
            serial,
            key: key.to_vec(),
            authenticated: false,
            witness: None,
            objects: HashMap::new(),
            chain: Vec::new(),
            pending: Vec::new(),
            lie: false,
            openpgp: false,
            uif: Some(0),
            pw_status: vec![1, 127, 127, 127, 3, 0, 3],
            decryption_fpr: [0; 20],
            auth: None,
        }
    }

    /// Give the card a P-384 key in slot 9a, protected by `pin` with three
    /// tries and a PIN policy of `ALWAYS`, and `certificate` as its certificate
    /// (object 5FC105). Returns the key's public point, to verify signatures.
    ///
    /// # Panics
    /// If the platform has no randomness.
    pub fn set_authentication_key(&mut self, pin: &str, certificate: &[u8]) -> Vec<u8> {
        #![allow(clippy::unwrap_used, clippy::expect_used)]
        let key = loop {
            let mut scalar = [0u8; 48];
            getrandom::fill(&mut scalar).expect("randomness");
            if let Ok(key) = SigningKey::from_slice(&scalar) {
                break key;
            }
        };
        let public = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        self.auth = Some(AuthKey {
            key,
            pin: pin.as_bytes().to_vec(),
            retries: 3,
            verified: false,
        });
        let mut object = vec![0x70];
        object.extend(ber_len(certificate.len()));
        object.extend(certificate);
        object.extend([0x71, 0x01, 0x00, 0xFE, 0x00]);
        self.objects.insert([0x5F, 0xC1, 0x05], object);
        public
    }

    /// The PIN tries left on the slot 9a key.
    #[must_use]
    pub fn pin_retries(&self) -> Option<u8> {
        self.auth.as_ref().map(|a| a.retries)
    }

    /// The OpenPGP applet's decryption-key touch mode and PIN tries.
    pub fn set_openpgp(&mut self, uif: u8, pin_retries: u8) {
        self.uif = Some(uif);
        self.pw_status[4] = pin_retries;
    }

    /// The fingerprint the applet reports for its decryption key.
    pub fn set_decryption_fingerprint(&mut self, fingerprint: [u8; 20]) {
        self.decryption_fpr = fingerprint;
    }

    /// An applet that has no user-interaction flag object.
    pub fn set_openpgp_without_uif(&mut self, pin_retries: u8) {
        self.uif = None;
        self.pw_status[4] = pin_retries;
    }

    /// Make the PW status object the wrong size.
    pub fn corrupt_pw_status(&mut self) {
        self.pw_status.pop();
    }

    /// Make the card answer the mutual handshake with a wrong proof.
    pub fn lie_in_mutual_auth(&mut self) {
        self.lie = true;
    }

    /// The stored bytes of an object (what a reader of the card would see).
    #[must_use]
    pub fn object(&self, id: [u8; 3]) -> Option<&[u8]> {
        self.objects.get(&id).map(Vec::as_slice)
    }

    /// Replace an object behind the tool's back (a tampered card).
    pub fn tamper(&mut self, id: [u8; 3], bytes: &[u8]) {
        self.objects.insert(id, bytes.to_vec());
    }

    fn alg(&self) -> u8 {
        match self.key.len() {
            16 => 0x08,
            24 => 0x0A,
            _ => 0x0C,
        }
    }

    /// Answer up to 256 bytes, the rest behind `61xx`.
    fn reply(&mut self, data: Vec<u8>) -> Vec<u8> {
        let take = data.len().min(256);
        let mut out = data[..take].to_vec();
        self.pending = data[take..].to_vec();
        if self.pending.is_empty() {
            out.extend([0x90, 0x00]);
        } else {
            out.extend([0x61, self.pending.len().min(256) as u8]);
        }
        out
    }

    fn handle(&mut self, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        match ins {
            0xA4 => {
                if data.starts_with(&[0xA0, 0x00, 0x00, 0x03, 0x08]) {
                    self.openpgp = false;
                    vec![0x90, 0x00]
                } else if data == [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01] {
                    self.openpgp = true;
                    vec![0x90, 0x00]
                } else {
                    vec![0x6A, 0x82]
                }
            }
            0xCA if self.openpgp => match (p1, p2) {
                (0x00, 0xD7) => match self.uif {
                    Some(mode) => self.reply(vec![mode, 0x20]),
                    None => vec![0x6A, 0x88],
                },
                (0x00, 0xC4) => self.reply(self.pw_status.clone()),
                (0x00, 0x6E) => {
                    let mut fingerprints = vec![0u8; 60];
                    fingerprints[20..40].copy_from_slice(&self.decryption_fpr);
                    // 6E { 73 { C5 <60 bytes> } }
                    let mut data = vec![0x6E, 0x40, 0x73, 0x3E, 0xC5, 0x3C];
                    data.extend(fingerprints);
                    self.reply(data)
                }
                _ => vec![0x6A, 0x88],
            },
            0xF8 => self.reply(self.serial.to_be_bytes().to_vec()),
            0xC0 => {
                let rest = std::mem::take(&mut self.pending);
                self.reply(rest)
            }
            0x20 => self.verify_pin(p1, p2, data),
            0x87 if p2 == 0x9A => self.sign(p1, data),
            0x87 => self.authenticate(p1, p2, data),
            0xDB => {
                if !self.authenticated {
                    return vec![0x69, 0x82];
                }
                let Some((id, value)) = parse_object(data) else {
                    return vec![0x6A, 0x80];
                };
                if value.len() > MAX_OBJECT_LEN {
                    return vec![0x6A, 0x80];
                }
                self.objects.insert(id, value.to_vec());
                vec![0x90, 0x00]
            }
            0xCB => {
                let id = match data {
                    [0x5C, 0x03, a, b, c] => [*a, *b, *c],
                    _ => return vec![0x6A, 0x80],
                };
                let Some(value) = self.objects.get(&id) else {
                    return vec![0x6A, 0x82];
                };
                let mut out = vec![0x53];
                out.extend(ber_len(value.len()));
                out.extend(value);
                self.reply(out)
            }
            _ => vec![0x6D, 0x00],
        }
    }

    fn verify_pin(&mut self, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
        let Some(auth) = self.auth.as_mut() else {
            return vec![0x6A, 0x88];
        };
        if p1 != 0x00 || p2 != 0x80 || data.len() != 8 {
            return vec![0x6A, 0x80];
        }
        if auth.retries == 0 {
            return vec![0x69, 0x83];
        }
        let given = data.split(|b| *b == 0xFF).next().unwrap_or_default();
        if given == auth.pin.as_slice() {
            auth.retries = 3;
            auth.verified = true;
            vec![0x90, 0x00]
        } else {
            auth.retries -= 1;
            vec![0x63, 0xC0 | auth.retries]
        }
    }

    fn sign(&mut self, alg: u8, data: &[u8]) -> Vec<u8> {
        let Some(auth) = self.auth.as_mut() else {
            return vec![0x6A, 0x88];
        };
        if alg != 0x14 {
            return vec![0x6A, 0x86];
        }
        if !auth.verified {
            return vec![0x69, 0x82];
        }
        auth.verified = false;
        let digest = tlv(data).ok().and_then(|(_, inner, _)| {
            let (0x82, _, rest) = tlv(inner).ok()? else {
                return None;
            };
            let (0x81, digest, _) = tlv(rest).ok()? else {
                return None;
            };
            Some(digest.to_vec())
        });
        let Some(digest) = digest.filter(|d| d.len() == 48) else {
            return vec![0x6A, 0x80];
        };
        let Ok(sig) = PrehashSigner::<p384::ecdsa::Signature>::sign_prehash(&auth.key, &digest)
        else {
            return vec![0x6F, 0x00];
        };
        let sig = sig.to_der();
        let sig = sig.as_bytes();
        let mut out = vec![0x7C];
        out.extend(ber_len(sig.len() + 1 + ber_len(sig.len()).len()));
        out.push(0x82);
        out.extend(ber_len(sig.len()));
        out.extend(sig);
        self.reply(out)
    }

    fn authenticate(&mut self, alg: u8, slot: u8, data: &[u8]) -> Vec<u8> {
        if slot != 0x9B || alg != self.alg() {
            return vec![0x6A, 0x86];
        }
        if data == [0x7C, 0x02, 0x80, 0x00] {
            let witness = [0x42u8; 16];
            self.witness = Some(witness);
            let Ok(enc) = aes_ecb(&self.key, &witness, true) else {
                return vec![0x6F, 0x00];
            };
            let mut out = vec![0x7C, 0x12, 0x80, 0x10];
            out.extend(enc);
            return self.reply(out);
        }
        let parsed = tlv(data)
            .ok()
            .and_then(|(t, inner, _)| (t == 0x7C).then_some(inner));
        let Some(inner) = parsed else {
            return vec![0x6A, 0x80];
        };
        let (Ok((0x80, decrypted, rest)), Some(witness)) = (tlv(inner), self.witness.take()) else {
            return vec![0x6A, 0x80];
        };
        let Ok((0x81, challenge, _)) = tlv(rest) else {
            return vec![0x6A, 0x80];
        };
        if decrypted != witness {
            return vec![0x69, 0x82];
        }
        self.authenticated = true;
        let mut proof = aes_ecb(&self.key, challenge, true).unwrap_or_default();
        if self.lie {
            proof = vec![0u8; 16];
        }
        let mut out = vec![0x7C, 0x12, 0x82, 0x10];
        out.extend(proof);
        self.reply(out)
    }
}

/// `5C 03 id 53 len value` → (id, value).
fn parse_object(data: &[u8]) -> Option<([u8; 3], &[u8])> {
    let (0x5C, id, rest) = tlv(data).ok()? else {
        return None;
    };
    let (0x53, value, tail) = tlv(rest).ok()? else {
        return None;
    };
    (tail.is_empty()).then_some((<[u8; 3]>::try_from(id).ok()?, value))
}

impl Transport for FakePiv {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
        let [cla, ins, p1, p2, rest @ ..] = apdu else {
            return Err(Error::Pcsc("short APDU".into()));
        };
        // body is `Lc data [Le]` or `[Le]`
        let data = match rest {
            [] | [_] => &[][..],
            [lc, body @ ..] => body.get(..usize::from(*lc)).unwrap_or(&[]),
        };
        if cla & 0x10 != 0 {
            self.chain.extend_from_slice(data);
            return Ok(vec![0x90, 0x00]);
        }
        let full = if self.chain.is_empty() {
            data.to_vec()
        } else {
            let mut all = std::mem::take(&mut self.chain);
            all.extend_from_slice(data);
            all
        };
        Ok(self.handle(*ins, *p1, *p2, &full))
    }
}
