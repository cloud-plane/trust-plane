// SPDX-License-Identifier: Apache-2.0
//! OpenBao client and ceremony drivers (design 12.1, 12.7, 12.9).
//!
//! Online-only: this crate is linked into the Tier 1 binary and never into the
//! offline Tier 0 binary. The transport is HTTPS to the operator listener with
//! a pinned CA and an mTLS client identity behind the [`tls::ClientIdentity`]
//! trait, so a card-backed PIV signer can replace the software identity without
//! touching the callers.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod api;
pub mod ceremony;
pub mod client;
pub mod error;
pub mod http;
pub mod tls;

pub use error::BaoError;
