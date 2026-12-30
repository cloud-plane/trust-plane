// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao generate-ca`

use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args as ClapArgs;
use trust_ops_bao::config::{Authed, CA_MOUNTS, generate_ca, next_ca};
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
    /// The mount whose CA is wanted.
    #[arg(long, value_parser = CA_MOUNTS)]
    mount: String,
    /// Make the CA that replaces the mount's one; the old one goes on signing
    /// until the declaration puts the new one first (design 13.5).
    #[arg(long)]
    next: bool,
}

/// Generate the CA in OpenBao and print its certificate.
pub fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(
        &args.audit,
        &args.connect.site,
        &loaded,
        &client,
        "bao-generate-ca",
    )?;
    let actor = args.audit.actor.as_str();
    let token = read_token()?;
    let api = Authed {
        client: &client,
        token: &token,
    };
    let env = format!("{:?}", loaded.manifest.env).to_ascii_lowercase();
    let mut common_name = format!("{} {env}-{} CA", loaded.manifest.root_of_trust, args.mount);
    if args.next {
        // two CAs of one mount must not share a subject
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        common_name = format!("{common_name} {seconds}");
    }
    let generate = if args.next { next_ca } else { generate_ca };
    record(&mut log, actor, &args.mount, Outcome::Started, None)?;
    match generate(&api, &args.mount, &common_name) {
        Ok(certificate) => {
            record(&mut log, actor, &args.mount, Outcome::Ok, None)?;
            info!("pin this certificate in the site repository");
            println!("{}", certificate.trim());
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
