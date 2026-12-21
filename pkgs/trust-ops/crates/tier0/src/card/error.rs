// SPDX-License-Identifier: Apache-2.0
//! What can go wrong with a card.

/// Errors from a card.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CardError {
    /// The card with this serial is not inserted.
    #[error("card {0} is not present")]
    NotPresent(String),
    /// Nobody inserted the card in time.
    #[error("timed out waiting for {0}")]
    Timeout(String),
    /// Decrypting on the card failed (the PIN, the key or the message).
    #[error("card {serial}: decryption failed: {message}")]
    Decrypt {
        /// Card serial.
        serial: String,
        /// What gpg or the card said.
        message: String,
    },
    /// The card holds no such object (never written, or empty).
    #[error("card {serial}: no object {object}")]
    NoObject {
        /// Card serial.
        serial: String,
        /// The PIV object.
        object: String,
    },
    /// Reading or writing an object failed.
    #[error("card {serial}: {message}")]
    Io {
        /// Card serial.
        serial: String,
        /// What failed.
        message: String,
    },
}
