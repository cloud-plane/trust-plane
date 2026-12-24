// SPDX-License-Identifier: Apache-2.0
//! PC/SC access to the Tier 0 share cards (design 12.1, 12.7).
//!
//! The card holds each custodian's wrapped CA share in a PIV data object. This
//! crate speaks the PIV applet over PC/SC in-process, so no `ykman` is found
//! through `PATH`: it selects the applet, identifies a YubiKey by serial,
//! authenticates with the management key and reads and writes `5Fxxxx` data
//! objects. Decrypting the share is not here: that is the OpenPGP applet, and
//! it goes through `gpg` (design 12.7).
//!
//! Everything above the wire sits behind [`Transport`], so the protocol is
//! tested against an in-memory card ([`fake`]) and only the last step needs
//! hardware.

mod apdu;
#[cfg(any(test, feature = "fake"))]
pub mod fake;
mod openpgp;
mod piv;
mod reader;

pub use openpgp::OpenPgp;
pub use piv::{MAX_OBJECT_LEN, ManagementKey, ObjectId, Piv, Slot};
pub use reader::{PcscTransport, Reader, find_by_serial, list_readers};

/// Errors from the card layer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// PC/SC failed (no service, no reader, the card was removed).
    #[error("pc/sc: {0}")]
    Pcsc(String),
    /// Another program holds the card (a running `scdaemon`, a second tool).
    #[error("pc/sc: the card is held by another program")]
    Busy,
    /// The card looked for is not in any free reader, and some readers are
    /// held by another program.
    #[error(
        "pc/sc: card {serial} not found, and another program holds {} (stop \
         gpg-agent/scdaemon or any other card user, then retry)",
        readers.join(", ")
    )]
    Held {
        /// The serial looked for.
        serial: String,
        /// The held readers' names.
        readers: Vec<String>,
    },
    /// No inserted card has this serial.
    #[error("no inserted card has serial {0}")]
    NoSuchCard(String),
    /// The card answered with an error status word.
    #[error("card status {0:04x}")]
    Status(u16),
    /// The object is not on the card.
    #[error("data object not found")]
    ObjectNotFound,
    /// The card wants the management key first.
    #[error("management key authentication required")]
    AuthRequired,
    /// The management key was refused, or the card failed to prove it has it.
    #[error("management key authentication failed: {0}")]
    AuthFailed(String),
    /// The management key is not usable (length, algorithm).
    #[error("bad management key: {0}")]
    BadKey(String),
    /// A caller's value is out of range (object id, size).
    #[error("{0}")]
    Invalid(String),
    /// The PIN was wrong; this many tries are left.
    #[error("wrong PIN, {0} tries left")]
    PinWrong(u8),
    /// The PIN is blocked: no tries are left.
    #[error("the PIN is blocked")]
    PinBlocked,
    /// The card sent something that is not PIV.
    #[error("protocol: {0}")]
    Protocol(String),
}

/// A byte pipe to a card: one command APDU out, one response (data and status
/// word) back.
pub trait Transport: Send {
    /// Send `apdu` and return the raw response, status word included.
    ///
    /// # Errors
    /// [`Error::Pcsc`] when the pipe fails.
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error>;
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).transmit(apdu)
    }
}
