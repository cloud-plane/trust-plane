// SPDX-License-Identifier: Apache-2.0
//! The traits the ceremony code talks to: never a device.

use trust_ops_core::secret::Secret;

use super::{CardError, CardState};

/// One inserted card, as the ceremony uses it. It is the three capabilities
/// below and nothing else; code that needs one should ask for that one.
///
/// A [`Card`] never holds the reader between calls on the hardware backend:
/// PC/SC access is exclusive and `scdaemon` needs the reader free.
pub trait Card: CardInfo + ObjectStore + ShareDecryptor {}

impl<T: CardInfo + ObjectStore + ShareDecryptor + ?Sized> Card for T {}

/// What a card says about itself, without any PIN.
pub trait CardInfo {
    /// The card's serial number, as printed on the YubiKey and used in the
    /// roster.
    fn serial(&self) -> &str;
    /// The touch setting of the decryption key and the PIN tries left. The
    /// ceremony checks it against the manifest's card policy
    /// ([`super::enforce`]) before any PIN is spent.
    ///
    /// # Errors
    /// [`CardError::Io`] when the card cannot be asked.
    fn state(&self) -> Result<CardState, CardError>;
}

/// The PIV data objects that hold the wrapped shares.
pub trait ObjectStore {
    /// Write a PIV data object. The hardware backend asks the operator for the
    /// management key, once per card per run.
    ///
    /// # Errors
    /// [`CardError::Io`] when the write or the authentication fails.
    fn write_object(&mut self, piv_object: &str, bytes: &[u8]) -> Result<(), CardError>;
    /// Read a PIV data object back.
    ///
    /// # Errors
    /// [`CardError::NoObject`] when it was never written or is empty.
    fn read_object(&self, piv_object: &str) -> Result<Vec<u8>, CardError>;
}

/// Decryption with the card's own OpenPGP key. The key never leaves the card.
pub trait ShareDecryptor {
    /// Check, without any PIN, that the card's decryption key is the one the
    /// holder's `key` is wrapped to: a share written for another key could
    /// never be read back.
    ///
    /// # Errors
    /// [`CardError::Decrypt`] when the card holds another key or none.
    fn check_key(&self, key: HolderKey<'_>) -> Result<(), CardError>;

    /// Decrypt an OpenPGP message with the card's on-card key. The PIN is the
    /// card backend's business: the hardware backend asks for it.
    ///
    /// # Errors
    /// [`CardError::Decrypt`] for a wrong PIN, a wrong key or a bad message.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Secret, CardError>;
}

/// The OpenPGP key a holder's share is wrapped to. A card that decrypts on the
/// card needs it to find the key.
#[derive(Debug, Clone, Copy)]
pub struct HolderKey<'a> {
    /// Primary-key fingerprint, as pinned in the roster.
    pub fingerprint: &'a str,
    /// The armored public key.
    pub armor: &'a str,
}

/// A card a step needs, and whose it is (for the operator's prompt).
#[derive(Debug, Clone, Copy)]
pub struct Wanted<'a> {
    /// The holder's name.
    pub holder: &'a str,
    /// The card's serial.
    pub serial: &'a str,
    /// The holder's key from the roster, if this step decrypts on the card.
    pub key: Option<HolderKey<'a>>,
}

/// The cards available to this run, found by serial.
pub trait CardSet {
    /// The inserted card with `serial`; never waits.
    fn open(&mut self, serial: &str) -> Result<Box<dyn Card>, CardError>;

    /// One of the `wanted` cards, and its index. Cards already inserted come
    /// first, in the order given. The hardware backend can instead ask the
    /// operator to insert one and wait (a fleet of cards is not plugged in at
    /// once); the default never waits.
    fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
        for (i, w) in wanted.iter().enumerate() {
            match self.open(w.serial) {
                Ok(card) => return Ok((i, card)),
                Err(CardError::NotPresent(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Err(CardError::NotPresent(
            wanted
                .first()
                .map_or_else(String::new, |w| w.serial.to_owned()),
        ))
    }

    /// Done with `card`. The hardware backend asks the operator to remove one
    /// it asked them to insert, so two cards are never in readers by the time
    /// the next is asked for.
    fn release(&mut self, card: Box<dyn Card>) -> Result<(), CardError> {
        drop(card);
        Ok(())
    }
}
