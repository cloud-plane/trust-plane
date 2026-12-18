// SPDX-License-Identifier: Apache-2.0
//! Cards as the ceremony sees them (design 4.1, 12.1, 12.7).
//!
//! The ceremony code talks to a [`Card`] and never to a device. Three things
//! sit behind that trait, and each backend implements all three:
//!
//! - PIV data objects, which hold each custodian's wrapped share
//!   ([`Card::read_object`], [`Card::write_object`]);
//! - the OpenPGP applet's touch setting and PIN counter, read without a PIN
//!   ([`Card::state`], checked against the manifest by [`enforce`]);
//! - decryption of the share on the card ([`Card::decrypt`]).
//!
//! Backends:
//!
//! - [`hw`]: YubiKeys over PC/SC, in-process for the PIV and OpenPGP applets
//!   and through `gpg` for the decryption. This is the only code that talks to
//!   hardware.
//! - `sim` (`--features dev`): a directory per card. It gives none of a
//!   real card's non-exportability, so a binary that has it refuses prod.
//! - `testing` (unit tests): an in-memory card set.
//!
//! This module must not depend on `commands/`. The tier boundary is files
//! only: nothing here opens a network socket.

mod error;
pub mod hw;
mod policy;
#[cfg(feature = "dev")]
mod sim;
#[cfg(test)]
pub mod testing;
pub mod trace;
mod traits;

pub use error::CardError;
pub use policy::{CardState, CardTouch, enforce};
#[cfg(feature = "dev")]
pub use sim::SimCards;
pub use traits::{Card, CardInfo, CardSet, HolderKey, ObjectStore, ShareDecryptor, Wanted};
