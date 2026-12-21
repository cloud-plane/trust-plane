// SPDX-License-Identifier: Apache-2.0
//! `card read`: export a PIV data object to a file.
//!
//! The object is the holder's wrapped share, encrypted to a key that never
//! leaves the card, so exporting it gives nothing without the card and its PIN
//! (design 12.7). Decrypting is `ca sign`'s business.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Outcome, Sha256Hex};

use super::common::{Target, audit, card_set, open};
use crate::card::CardSet;
use crate::commands::ca::create_file;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments of `card read`.
#[derive(ClapArgs)]
pub struct Args {
    /// Which card and object.
    #[command(flatten)]
    target: Target,
    /// Output file; it must not exist.
    #[arg(long)]
    out: PathBuf,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards = card_set(&args.target.card);
    match execute(args, &LinuxProbe::host(), cards.as_mut()) {
        Ok(digest) => {
            println!("{} {}", digest.as_str(), args.out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("card read refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Read the object into the output file and print its hash.
fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<Sha256Hex, String> {
    let (mut session, card) = open(
        &args.target,
        "tier0-card-read",
        Action::CardRead,
        probe,
        cards,
    )?;
    let result = card
        .read_object(&args.target.object)
        .map_err(|e| e.to_string())
        .and_then(|bytes| {
            create_file(&args.out, &bytes, 0o644)?;
            Ok(bytes)
        });
    match result {
        Ok(bytes) => {
            let digest = Sha256Hex::of(&bytes);
            audit(
                &mut session,
                Action::CardRead,
                &args.target,
                &digest,
                bytes.len(),
                Outcome::Ok,
                None,
            )?;
            Ok(digest)
        }
        Err(e) => {
            audit(
                &mut session,
                Action::CardRead,
                &args.target,
                &Sha256Hex::of(b""),
                0,
                Outcome::Failed,
                None,
            )?;
            Err(e)
        }
    }
}
