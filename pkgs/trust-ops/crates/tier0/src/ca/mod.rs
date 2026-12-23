// SPDX-License-Identifier: Apache-2.0
//! CA ceremony building blocks (design 4.1, 12.7): the signing key, the share
//! format and its card-object tag, the CA record and X.509. They know nothing
//! of cards or `gpg`; see [`crate::card`] and [`crate::gpg`]. Commands in
//! `commands/ca/` compose them.

pub mod key;
pub mod object;
pub mod path;
pub mod policy;
pub mod record;
pub mod share;
pub mod x509;
