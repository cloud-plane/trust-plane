// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao verify`

use clap::Args as ClapArgs;
use trust_ops_bao::config::{Authed, verify};

use super::session::{Declaration, read_token, report};
use crate::commands::connect::{ConnectArgs, build_client, load_manifest};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
    /// What OpenBao should hold.
    #[command(flatten)]
    declaration: Declaration,
    /// Also list, and explain, what is as declared.
    #[arg(long)]
    all: bool,
}

/// Read and compare; write nothing, so there is nothing to audit. `Ok(false)`
/// is drift.
pub fn execute(args: &Args) -> Result<bool, String> {
    let (declared, sha256) = args.declaration.load(&args.connect.site)?;
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let token = read_token()?;
    let api = Authed {
        client: &client,
        token: &token,
    };
    let findings = verify(&api, &declared).map_err(|e| e.to_string())?;
    let drift = report(&findings, args.all);
    println!("{drift} findings; configuration sha256 {}", sha256.as_str());
    Ok(drift == 0)
}
