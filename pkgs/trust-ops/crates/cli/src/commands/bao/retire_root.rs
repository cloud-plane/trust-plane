// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao retire-root`

use clap::Args as ClapArgs;
use trust_ops_bao::config::{Authed, retire_root};
use trust_ops_core::audit::{Detail, Outcome};

use super::session::{Declaration, read_two_tokens, record, text_detail};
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
    /// What OpenBao should hold.
    #[command(flatten)]
    declaration: Declaration,
}

/// Revoke the root token, with the root token on the first line of stdin and a
/// writer's token on the second.
pub fn execute(args: &Args) -> Result<(), String> {
    let (declared, sha256) = args.declaration.load(&args.connect.site)?;
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(
        &args.audit,
        &args.connect.site,
        &loaded,
        &client,
        "bao-retire-root",
    )?;
    let actor = args.audit.actor.as_str();
    let (root, writer) = read_two_tokens()?;
    let note = Detail::new()
        .sha256("config_sha256", &sha256)
        .map_err(|e| e.to_string())?;
    let target = "root-token";
    record(
        &mut log,
        actor,
        target,
        Outcome::Started,
        Some(note.clone()),
    )?;
    let authed = |token| Authed {
        client: &client,
        token,
    };
    match retire_root(&authed(&root), &authed(&writer), &declared) {
        Ok(()) => {
            record(&mut log, actor, target, Outcome::Ok, Some(note))?;
            println!("the root token is revoked");
            Ok(())
        }
        Err(e) => {
            let message = e.to_string();
            let failed = text_detail("error", &message).ok();
            let _ = record(&mut log, actor, target, Outcome::Failed, failed);
            Err(message)
        }
    }
}
