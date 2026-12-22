// SPDX-License-Identifier: Apache-2.0
//! `trust-ops bao apply`

use clap::Args as ClapArgs;
use trust_ops_bao::BaoError;
use trust_ops_bao::config::{Api, Authed, Declared, apply, prune, verify};
use trust_ops_core::audit::{AuditLog, Detail, Outcome};

use super::session::{Declaration, read_token, record, report, text_detail};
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
    /// Delete this undeclared object, named as `verify` prints it. Repeatable.
    #[arg(long, value_name = "PATH")]
    prune: Vec<String>,
}

/// Write what is declared and delete what is named, auditing each. `Ok(false)`
/// is drift that remains.
pub fn execute(args: &Args) -> Result<bool, String> {
    let (declared, sha256) = args.declaration.load(&args.connect.site)?;
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(
        &args.audit,
        &args.connect.site,
        &loaded,
        &client,
        "bao-apply",
    )?;
    let actor = args.audit.actor.as_str();
    let node = args.connect.node.as_str();
    let token = read_token()?;
    let api = Authed {
        client: &client,
        token: &token,
    };
    let note = Detail::new()
        .sha256("config_sha256", &sha256)
        .map_err(|e| e.to_string())?;
    record(&mut log, actor, node, Outcome::Started, Some(note.clone()))?;
    match write(&api, &declared, &args.prune, &mut log, actor) {
        Ok(in_order) => {
            record(&mut log, actor, node, Outcome::Ok, Some(note))?;
            Ok(in_order)
        }
        Err(message) => {
            let failed = text_detail("error", &message).ok();
            let _ = record(&mut log, actor, node, Outcome::Failed, failed);
            Err(message)
        }
    }
}

/// Prune, apply, and look again.
fn write(
    api: &dyn Api,
    declared: &Declared,
    ids: &[String],
    log: &mut AuditLog,
    actor: &str,
) -> Result<bool, String> {
    let text = |e: BaoError| e.to_string();
    let findings = verify(api, declared).map_err(text)?;
    let mut done = |what: &str, id: &str| {
        println!("{what:<8}{id}");
        text_detail("change", what)
            .and_then(|detail| record(log, actor, id, Outcome::Ok, Some(detail)))
            .map_err(BaoError::Ceremony)
    };
    prune(api, &findings, ids, |id| done("deleted", id)).map_err(text)?;
    apply(api, declared, &findings, |id| done("wrote", id)).map_err(text)?;
    let after = verify(api, declared).map_err(text)?;
    let drift = report(&after, false);
    println!("{drift} findings remain");
    Ok(drift == 0)
}
