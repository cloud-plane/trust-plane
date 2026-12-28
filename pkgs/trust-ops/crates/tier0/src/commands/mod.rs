// SPDX-License-Identifier: Apache-2.0
//! One module per command group; one submodule per command (as in the Tier 1
//! CLI). A command module defines `Args` and `run`; the group module declares
//! the subcommand enum and dispatches. Commands render results, the domain
//! logic lives in `trust-ops-core`.

pub mod audit_log;
pub mod ca;
pub mod card;
pub mod entries;
pub mod env;
pub mod roster;
pub mod session;
pub mod verify;
