// SPDX-License-Identifier: Apache-2.0
//! CA ceremony building blocks (design 4.1, 12.7): the signing key, the share
//! format, the `gpg` boundary, X.509 and the card trait. Commands in
//! `commands/ca/` compose them.

pub mod card;
pub mod gpg;
pub mod hw;
pub mod key;
pub mod object;
pub mod record;
pub mod share;
pub mod x509;
