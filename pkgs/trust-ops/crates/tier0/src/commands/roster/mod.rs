// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 roster ...`

mod export_custodians;
mod validate;

use std::process::ExitCode;

use clap::Subcommand;

/// Roster commands.
#[derive(Subcommand)]
pub enum Roster {
    /// Validate the Tier 0 custody document and its disjointness from Tier 1.
    Validate(Box<validate::Args>),
    /// Write the custodians' identities for the online tool to check a site's
    /// operators against. Needs no card.
    ExportCustodians(Box<export_custodians::Args>),
}

impl Roster {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Validate(args) => validate::run(&args),
            Self::ExportCustodians(args) => export_custodians::run(&args),
        }
    }
}
