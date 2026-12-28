// SPDX-License-Identifier: Apache-2.0
//! OpenBao client and ceremony drivers (design 12.1, 12.7, 12.9).
//!
//! Online-only: this crate is linked into the Tier 1 binary and never into the
//! offline Tier 0 binary. The transport is HTTPS to the operator listener with
//! a pinned CA and an mTLS client identity behind the [`tls::ClientIdentity`]
//! trait: the software identity for development, and the operator's card
//! ([`piv::PivIdentity`]) for production.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod ceremony;
pub mod client;
pub mod config;
pub mod error;
pub mod http;
pub mod piv;
pub mod status;
pub mod tls;

pub use error::BaoError;
