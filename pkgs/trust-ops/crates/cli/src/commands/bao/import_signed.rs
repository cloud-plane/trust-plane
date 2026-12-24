// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao import-signed`

use std::path::PathBuf;

use clap::Args as ClapArgs;
use trust_ops_bao::config::{Authed, PKI_MOUNTS, import_signed};
use trust_ops_core::audit::Outcome;

use super::session::{read_token, record, text_detail};
use crate::commands::connect::{AuditArgs, ConnectArgs, build_client, load_manifest, start_audit};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Where to connect and who is connecting.
    #[command(flatten)]
    connect: ConnectArgs,
    /// The audit directory and the actor.
    #[command(flatten)]
    audit: AuditArgs,
    /// The mount the intermediate belongs to.
    #[arg(long, value_parser = PKI_MOUNTS)]
    mount: String,
    /// `issued/<ticket id>/cert.crt.pem` of the signing: the root's
    /// certificate is not imported (design 13.2).
    #[arg(value_hint = clap::ValueHint::FilePath)]
    certificate: PathBuf,
}

/// Import the certificate.
pub fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let certificate = std::fs::read_to_string(&args.certificate)
        .map_err(|e| format!("cannot read {}: {e}", args.certificate.display()))?;
    let mut log = start_audit(
        &args.audit,
        &args.connect.site,
        &loaded,
        &client,
        "bao-import-signed",
    )?;
    let actor = args.audit.actor.as_str();
    let token = read_token()?;
    let api = Authed {
        client: &client,
        token: &token,
    };
    record(&mut log, actor, &args.mount, Outcome::Started, None)?;
    match import_signed(&api, &args.mount, &certificate) {
        Ok(()) => {
            record(&mut log, actor, &args.mount, Outcome::Ok, None)?;
            println!("{}: intermediate imported", args.mount);
            Ok(())
        }
        Err(e) => {
            let message = e.to_string();
            let _ = record(
                &mut log,
                actor,
                &args.mount,
                Outcome::Failed,
                text_detail("error", &message).ok(),
            );
            Err(message)
        }
    }
}
