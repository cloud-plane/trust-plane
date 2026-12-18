// SPDX-License-Identifier: Apache-2.0
//! `trust-ops roster ...`

mod export_operators;
mod validate;

use std::process::ExitCode;

use clap::Subcommand;

/// Roster commands.
#[derive(Subcommand)]
pub enum Roster {
    /// Validate a manifest; exits non-zero on any error.
    Validate(validate::Args),
    /// Export the operators' identities for the offline Tier 0 check.
    ExportOperators(export_operators::Args),
}

impl Roster {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Validate(args) => validate::run(&args),
            Self::ExportOperators(args) => export_operators::run(&args),
        }
    }
}
