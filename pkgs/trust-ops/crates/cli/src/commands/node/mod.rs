// SPDX-License-Identifier: Apache-2.0
//! `trust-ops node ...`

mod seal_status;

use std::process::ExitCode;

use clap::Subcommand;

/// Node commands.
#[derive(Subcommand)]
pub enum Node {
    /// Read `sys/seal-status` (unauthenticated, read-only, not audited).
    SealStatus(seal_status::Args),
}

impl Node {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::SealStatus(args) => seal_status::run(&args),
        }
    }
}
