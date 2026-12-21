// SPDX-License-Identifier: Apache-2.0
//! Frontend-agnostic domain core of the trust-plane operator tooling
//! (design 12.1).
//!
//! No argv parsing, no terminal assumptions, no network client: those live in
//! the frontends and in the online-only bao crate. This crate holds the pieces
//! both the offline Tier 0 binary and the online Tier 1 binary share: the
//! roster and its validation (design 12.5), the hash-chained audit log
//! (design 12.3), secret handling (design 12.4) and Shamir splitting
//! (design 4.1), and the operator's log (`log`).
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod armor;
pub mod audit;
pub mod log;
pub mod roster;
pub mod secret;
pub mod shamir;
