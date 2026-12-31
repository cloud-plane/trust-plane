// SPDX-License-Identifier: Apache-2.0
//! `trust-ops spire ...`

mod run;

use std::process::ExitCode;

use clap::Subcommand;

/// Commands on the declared SPIRE entries (design 14). They run on the node
/// that reconciles them.
#[derive(Subcommand)]
pub enum Spire {
    /// Compare SPIRE with the declaration and write nothing; exits 2 when they
    /// differ or something is wrong.
    Verify(run::VerifyArgs),
    /// Write the declaration to SPIRE.
    Apply(run::ApplyArgs),
}

impl Spire {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Verify(args) => run::verify(&args),
            Self::Apply(args) => run::apply(args),
        }
    }
}
