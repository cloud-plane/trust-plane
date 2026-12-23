// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 ca ...`

mod common;
mod init;
#[cfg(all(test, feature = "dev"))]
mod one_card;
mod sign;
#[cfg(test)]
mod verify_audit;

use std::process::ExitCode;

use clap::Subcommand;

pub(crate) use common::{ReplaceArgs, create_file, hardware, occupied, policy_for};

/// CA ceremony commands.
#[derive(Subcommand)]
pub enum Ca {
    /// Generate a CA key, split it and stage the shares on the holders' cards.
    Init(Box<init::Args>),
    /// Reconstruct one CA from a quorum of cards and sign one certificate.
    Sign(Box<sign::Args>),
}

impl Ca {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        match self {
            Self::Init(args) => init::run(&args),
            Self::Sign(args) => sign::run(&args),
        }
    }
}
