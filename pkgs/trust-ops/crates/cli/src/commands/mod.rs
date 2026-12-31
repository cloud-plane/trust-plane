// SPDX-License-Identifier: Apache-2.0
//! One module per command group; one submodule per command.
//!
//! Convention: a command module defines `Args` (the clap arguments) and
//! `run(args) -> ExitCode`; the group module defines the subcommand enum and
//! dispatches. Commands render results, they hold no domain logic (that lives
//! in `trust-ops-core` and `trust-ops-bao`). `connect` holds the argument set
//! and setup shared by the commands that talk to OpenBao.

pub mod audit;
pub mod bao;
pub mod ceremony;
pub mod cluster;
pub mod connect;
pub mod custodians;
pub mod node;
pub mod roster;
pub mod spire;
pub mod unseal;
