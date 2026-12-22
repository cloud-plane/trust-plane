// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao login`

use std::io::{IsTerminal, Write};

use clap::Args as ClapArgs;

use crate::commands::connect::{ConnectArgs, build_client, load_manifest};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
    /// The certificate login to use: an identity of `lib.mkBaoConfig`.
    #[arg(long = "as", value_name = "NAME")]
    name: String,
}

/// Print a short-lived token on stdout, for the next command of a pipe.
/// OpenBao's audit devices record the login.
pub fn execute(args: &Args) -> Result<(), String> {
    let mut out = std::io::stdout();
    if out.is_terminal() {
        return Err("the token goes to stdout: pipe it into the command that needs it".into());
    }
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let token = client.cert_login(&args.name).map_err(|e| e.to_string())?;
    out.write_all(token.expose())
        .and_then(|()| out.write_all(b"\n"))
        .map_err(|e| format!("cannot write the token: {e}"))
}
