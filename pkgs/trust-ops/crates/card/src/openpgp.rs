// SPDX-License-Identifier: Apache-2.0
//! The OpenPGP applet's status data objects, read without a PIN.
//!
//! Decrypting is `gpg`'s business (design 12.7). What the tool needs from this
//! applet is only what the manifest's card policy checks: the touch setting of
//! the decryption key and how many PIN tries are left. `gpg --card-status`
//! cannot say: its `uif` line is a yes/no flag that folds `fixed` and `cached`
//! into `on`, so these are read straight from the card.

use crate::apdu::send;
use crate::{Error, Transport};

/// The OpenPGP application identifier.
const AID: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];
/// User-interaction flag of the decryption key.
const UIF_DECRYPTION: u16 = 0x00D7;
/// Application related data, which carries the key fingerprints.
const APPLICATION_DATA: u16 = 0x006E;
/// The constructed object inside it that holds them.
const DISCRETIONARY: u16 = 0x0073;
/// 20-byte fingerprints: signature, decryption, authentication, and on some
/// cards more (a `YubiKey` adds its attestation key).
const FINGERPRINTS: u16 = 0x00C5;
/// PW status bytes: validity, three maximum lengths, three retry counters.
const PW_STATUS: u16 = 0x00C4;

/// A selected OpenPGP applet.
pub struct OpenPgp<T: Transport> {
    t: T,
}

impl<T: Transport> OpenPgp<T> {
    /// Select the OpenPGP applet on this card.
    ///
    /// # Errors
    /// The card has no OpenPGP applet or the pipe fails.
    pub fn select(mut t: T) -> Result<Self, Error> {
        send(&mut t, 0xA4, 0x04, 0x00, &AID)?;
        Ok(Self { t })
    }

    fn data(&mut self, tag: u16) -> Result<Vec<u8>, Error> {
        let [hi, lo] = tag.to_be_bytes();
        send(&mut self.t, 0xCA, hi, lo, &[])
    }

    /// The decryption key's user-interaction mode: 0 off, 1 on, 2 fixed,
    /// 3 cached, 4 cached-fixed. A card whose applet predates the flag has no
    /// such object, which means it cannot require a touch.
    ///
    /// # Errors
    /// [`Error::Protocol`] for an object that is not at least one byte.
    pub fn decryption_touch_mode(&mut self) -> Result<u8, Error> {
        match self.data(UIF_DECRYPTION) {
            Ok(v) => v
                .first()
                .copied()
                .ok_or_else(|| Error::Protocol("empty UIF object".into())),
            Err(Error::Status(0x6A88 | 0x6A82)) => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// The fingerprint of the decryption key, in upper-case hex, or `None`
    /// when the card has none.
    ///
    /// # Errors
    /// [`Error::Protocol`] for application data without the fingerprints.
    pub fn decryption_fingerprint(&mut self) -> Result<Option<String>, Error> {
        let data = self.data(APPLICATION_DATA)?;
        let all = find(&data, FINGERPRINTS, 0)
            .filter(|v| v.len() >= 60 && v.len() % 20 == 0)
            .ok_or_else(|| Error::Protocol("no key fingerprints on the card".into()))?;
        let key = &all[20..40];
        Ok(key
            .iter()
            .any(|&b| b != 0)
            .then(|| key.iter().map(|b| format!("{b:02X}")).collect()))
    }

    /// PIN tries left for the user PIN; 0 means it is blocked.
    ///
    /// # Errors
    /// [`Error::Protocol`] for a status object of the wrong size.
    pub fn pin_retries(&mut self) -> Result<u8, Error> {
        let v = self.data(PW_STATUS)?;
        if v.len() != 7 {
            return Err(Error::Protocol(format!(
                "PW status is {} bytes, not 7",
                v.len()
            )));
        }
        Ok(v[4])
    }
}

/// The value of `tag` in the BER-TLV list `data`, also inside the
/// application data and discretionary templates.
fn find(data: &[u8], tag: u16, depth: u8) -> Option<&[u8]> {
    let mut rest = data;
    while let Some((&first, after)) = rest.split_first() {
        let (this, after) = if first & 0x1F == 0x1F {
            let (&second, after) = after.split_first()?;
            (u16::from_be_bytes([first, second]), after)
        } else {
            (u16::from(first), after)
        };
        let (&len, after) = after.split_first()?;
        let (len, after) = match len {
            0..=127 => (usize::from(len), after),
            0x81 => (usize::from(*after.first()?), after.get(1..)?),
            0x82 => (
                usize::from(u16::from_be_bytes([*after.first()?, *after.get(1)?])),
                after.get(2..)?,
            ),
            _ => return None,
        };
        let value = after.get(..len)?;
        if this == tag {
            return Some(value);
        }
        if depth < 2 && (this == APPLICATION_DATA || this == DISCRETIONARY) {
            if let Some(found) = find(value, tag, depth + 1) {
                return Some(found);
            }
        }
        rest = after.get(len..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::fake::FakePiv;

    fn card(uif: u8, retries: u8) -> OpenPgp<FakePiv> {
        let mut fake = FakePiv::new(1, &[0; 24]);
        fake.set_openpgp(uif, retries);
        OpenPgp::select(fake).unwrap()
    }

    #[test]
    fn every_touch_mode_and_the_pin_tries_are_read_exactly() {
        for mode in 0..=4u8 {
            let mut pgp = card(mode, 3 - (mode % 3));
            assert_eq!(pgp.decryption_touch_mode().unwrap(), mode);
            assert_eq!(pgp.pin_retries().unwrap(), 3 - (mode % 3));
        }
        assert_eq!(card(0, 0).pin_retries().unwrap(), 0, "blocked");
    }

    #[test]
    fn the_decryption_fingerprint_is_found_in_the_application_data() {
        let mut fake = FakePiv::new(1, &[0; 24]);
        fake.set_openpgp(1, 3);
        let mut pgp = OpenPgp::select(fake).unwrap();
        assert_eq!(pgp.decryption_fingerprint().unwrap(), None, "no key");
        let mut fake = FakePiv::new(1, &[0; 24]);
        fake.set_openpgp(1, 3);
        fake.set_decryption_fingerprint([0xAB; 20]);
        let mut pgp = OpenPgp::select(fake).unwrap();
        assert_eq!(pgp.decryption_fingerprint().unwrap(), Some("AB".repeat(20)));
    }

    /// Answers `GET DATA` with application data whose fingerprint object
    /// holds `keys` slots, slot `n` filled with the byte `n`.
    struct Fingerprints(u8);

    impl Transport for Fingerprints {
        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
            let mut reply = Vec::new();
            if apdu[1] == 0xCA {
                let len = 20 * self.0;
                reply = vec![0x6E, 0x81, len + 5, 0x73, 0x81, len + 2, 0xC5, len];
                reply.extend((1..=self.0).flat_map(|slot| [slot; 20]));
            }
            reply.extend([0x90, 0x00]);
            Ok(reply)
        }
    }

    /// A `YubiKey` lists a fourth fingerprint, that of its attestation key.
    #[test]
    fn the_decryption_fingerprint_is_the_second_of_three_or_more() {
        for keys in [3, 4] {
            let mut pgp = OpenPgp::select(Fingerprints(keys)).unwrap();
            assert_eq!(
                pgp.decryption_fingerprint().unwrap(),
                Some("02".repeat(20)),
                "{keys} keys"
            );
        }
        for keys in [0, 1, 2] {
            let mut pgp = OpenPgp::select(Fingerprints(keys)).unwrap();
            assert!(pgp.decryption_fingerprint().is_err(), "{keys} keys");
        }
    }

    #[test]
    fn a_card_without_the_flag_counts_as_touch_off() {
        let mut fake = FakePiv::new(1, &[0; 24]);
        fake.set_openpgp_without_uif(3);
        let mut pgp = OpenPgp::select(fake).unwrap();
        assert_eq!(pgp.decryption_touch_mode().unwrap(), 0);
    }

    #[test]
    fn a_status_object_of_the_wrong_size_is_refused() {
        let mut fake = FakePiv::new(1, &[0; 24]);
        fake.set_openpgp(0, 3);
        fake.corrupt_pw_status();
        let mut pgp = OpenPgp::select(fake).unwrap();
        assert!(matches!(pgp.pin_retries(), Err(Error::Protocol(_))));
    }
}
