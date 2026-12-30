// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao ...`: the configuration of the root OpenBao (design 4.5
//! steps 7 and 8, 7.5). Commands take tokens on **stdin only**, for example
//! `gpg --decrypt root-token.pgp | trust-ops bao verify ...`.

mod apply;
mod csr;
mod generate_ca;
mod import_signed;
mod login;
mod retire_root;
mod session;

pub(crate) use session::{read_token, shown};
mod verify;

use std::process::ExitCode;

use clap::Subcommand;

/// Exit status when OpenBao is not as declared.
const DRIFT: u8 = 2;

/// OpenBao configuration commands.
#[derive(Subcommand)]
pub enum Bao {
    /// Log in with a certificate and print the token, to be piped on.
    Login(login::Args),
    /// Revoke the root token, once another writer is proven to work. Reads the
    /// root token and the writer's token from stdin, one per line.
    RetireRoot(retire_root::Args),
    /// Compare OpenBao with the declared configuration (changes nothing).
    /// Exits 2 when they differ.
    Verify(verify::Args),
    /// Write what is declared; delete only what `--prune` names.
    Apply(apply::Args),
    /// Generate a self-signed datastore CA in OpenBao, with `--next` the one
    /// that replaces it; print its certificate.
    GenerateCa(generate_ca::Args),
    /// Generate an intermediate's key in OpenBao; its request goes to Tier 0.
    Csr(csr::Args),
    /// Give a mount the intermediate Tier 0 signed.
    ImportSigned(import_signed::Args),
}

impl Bao {
    /// Dispatch to the command module.
    pub fn run(self) -> ExitCode {
        let (name, result) = match self {
            Self::Login(args) => ("login", login::execute(&args).map(|()| true)),
            Self::RetireRoot(args) => ("retire-root", retire_root::execute(&args).map(|()| true)),
            Self::Verify(args) => ("verify", verify::execute(&args)),
            Self::Apply(args) => ("apply", apply::execute(&args)),
            Self::Csr(args) => ("csr", csr::execute(&args).map(|()| true)),
            Self::GenerateCa(args) => ("generate-ca", generate_ca::execute(&args).map(|()| true)),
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
