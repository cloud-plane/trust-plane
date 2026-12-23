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

pub(crate) use common::{
    ReplaceArgs, Which, create_file, env_name, file_safe, hardware, kind_of, occupied, select,
};
pub(crate) use sign::{Ticket, check_ca_cert, check_record, profiles_of, ticket_constraints};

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
