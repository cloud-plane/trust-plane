// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao ...`: the configuration of the root OpenBao (design 4.5
//! step 7, 7.5). Every command takes the token on **stdin only**, for example
//! `gpg --decrypt root-token.pgp | trust-ops bao verify ...`.

mod apply;
mod csr;
mod import_signed;
mod session;
mod verify;

use std::process::ExitCode;

use clap::Subcommand;

/// Exit status when OpenBao is not as declared.
const DRIFT: u8 = 2;

/// OpenBao configuration commands.
#[derive(Subcommand)]
pub enum Bao {
    /// Compare OpenBao with the declared configuration (changes nothing).
    /// Exits 2 when they differ.
    Verify(verify::Args),
    /// Write what is declared; delete only what `--prune` names.
    Apply(apply::Args),
    /// Generate an intermediate's key in OpenBao; its request goes to Tier 0.
    Csr(csr::Args),
    /// Give a mount the intermediate Tier 0 signed.
    ImportSigned(import_signed::Args),
}

impl Bao {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        let (name, result) = match self {
            Self::Verify(args) => ("verify", verify::execute(&args)),
            Self::Apply(args) => ("apply", apply::execute(&args)),
            Self::Csr(args) => ("csr", csr::execute(&args).map(|()| true)),
            Self::ImportSigned(args) => (
                "import-signed",
                import_signed::execute(&args).map(|()| true),
            ),
        };
        match result {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(DRIFT),
            Err(e) => {
                error!("bao {name} failed: {e}");
                ExitCode::FAILURE
            }
        }
    }
}
