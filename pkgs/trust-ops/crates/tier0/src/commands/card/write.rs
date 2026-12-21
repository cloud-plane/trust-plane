// SPDX-License-Identifier: Apache-2.0
//! `card write`: stage a file on a card (design 12.7, 4.1).
//!
//! The same step `ca init` performs for a fresh share, for a card that must be
//! written on its own (a replacement, or a repair after a failed ceremony).
//! The object is read back and compared before the command reports success.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Outcome, Sha256Hex};

use super::common::{Target, audit, card_set, open};
use crate::card::CardSet;
use crate::commands::ca::{ReplaceArgs, occupied};
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments of `card write`.
#[derive(ClapArgs)]
pub struct Args {
    /// Which card and object.
    #[command(flatten)]
    target: Target,
    /// The file to write (a wrapped share, for instance).
    #[arg(long)]
    file: PathBuf,
    /// What this run may overwrite on the card.
    #[command(flatten)]
    replace: ReplaceArgs,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards = card_set(&args.target.card);
    match execute(args, &LinuxProbe::host(), cards.as_mut()) {
        Ok(digest) => {
            println!("{} {}", digest.as_str(), args.target.object);
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("card write refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Write the object and audit the hash.
fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<Sha256Hex, String> {
    let bytes = std::fs::read(&args.file).map_err(|e| format!("{}: {e}", args.file.display()))?;
    let digest = Sha256Hex::of(&bytes);
    let (mut session, mut card) = open(
        &args.target,
        "tier0-card-write",
        Action::CardWrite,
        probe,
        cards,
    )?;
    let old = occupied(card.as_ref(), &args.target.object)?;
    if let Some(reason) =
        args.replace
            .refusal(&args.target.serial, &args.target.object, old.as_ref())
    {
        audit(
            &mut session,
            Action::CardWrite,
            &args.target,
            &digest,
            bytes.len(),
            Outcome::Failed,
            None,
        )?;
        return Err(reason);
    }
    let result = (|| {
        card.write_object(&args.target.object, &bytes)
            .map_err(|e| e.to_string())?;
        let back = card
            .read_object(&args.target.object)
            .map_err(|e| format!("read-back failed: {e}"))?;
        if back != bytes {
            return Err("the card returned different bytes than were written".to_owned());
        }
        Ok(())
    })();
    let outcome = if result.is_ok() {
        Outcome::Ok
    } else {
        Outcome::Failed
    };
    audit(
        &mut session,
        Action::CardWrite,
        &args.target,
        &digest,
        bytes.len(),
        outcome,
        old.as_ref().map(|h| &h.digest),
    )?;
    result.map(|()| digest)
}
