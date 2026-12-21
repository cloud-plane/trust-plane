// SPDX-License-Identifier: Apache-2.0
//! `trust-ops unseal submit`
//!
//! The decrypted share arrives on **stdin only** (never argv or shell history),
//! for example `gpg --decrypt <artifact> | trust-ops unseal submit ...`.

use std::io::Read;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome};
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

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
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("unseal submit failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Read the decrypted share from stdin, at most 4096 bytes.
fn read_share() -> Result<Secret, String> {
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(4096)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read the share from stdin: {e}"))?;
    let text = std::str::from_utf8(&raw).map_err(|_| "the share on stdin is not text")?;
    Ok(Secret::new(text.trim().as_bytes().to_vec()))
}

/// Submit the share, auditing the attempt and its outcome.
fn execute(args: &Args) -> Result<(), String> {
    let loaded = load_manifest(&args.connect.site)?;
    let client = build_client(&args.connect, &loaded.manifest)?;
    let mut log = start_audit(&args.audit, &args.connect.site, &loaded, &client, "unseal")?;
    let actor = args.audit.actor.as_str();
    let target = args.connect.node.as_str();
    let share = read_share()?;
    log.append(
        actor,
        Action::UnsealSubmit,
        target,
        Outcome::Started,
        None,
        None,
    )
    .map_err(|e| e.to_string())?;
    match client.unseal(&share) {
        Ok(status) => {
            let progress = format!("{}/{}", status.progress, status.threshold);
            let detail = Detail::new()
                .flag("sealed", status.sealed)
                .map_err(|e| e.to_string())?;
            log.append(
                actor,
                Action::UnsealSubmit,
                target,
                Outcome::Ok,
                Some(&progress),
                Some(detail),
            )
            .map_err(|e| e.to_string())?;
            if status.sealed {
                println!("accepted: {progress} shares, still sealed");
            } else {
                println!("accepted: unsealed");
            }
            Ok(())
        }
        Err(e) => {
            let msg: String = e.to_string().chars().take(200).collect();
            let detail = Detail::new().text("error", &msg).ok();
            let _ = log.append(
                actor,
                Action::UnsealSubmit,
                target,
                Outcome::Failed,
                None,
                detail,
            );
            Err(e.to_string())
        }
    }
}
