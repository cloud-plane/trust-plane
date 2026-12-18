// SPDX-License-Identifier: Apache-2.0
//! `card attest`: the sha256 of a PIV data object, checked against what the
//! ceremony recorded. Nothing is exported, so a dev `--degraded` run may attest
//! a root holder's card (it is gated by `--env` alone); only `card write`,
//! `read`, `clear` and the CA commands treat the root as prod.

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Outcome, Sha256Hex};

use super::common::{Target, audit, card_set, open_inspect};
use crate::card::CardSet;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments of `card attest`.
#[derive(ClapArgs)]
pub struct Args {
    /// Which card and object.
    #[command(flatten)]
    target: Target,
    /// The hash the object must have (a holder's `artifact_sha256` in
    /// `ca-record.json`). Without it the hash is only printed.
    #[arg(long)]
    expect_sha256: Option<String>,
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
            error!("card attest refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Read the object and print its hash.
fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<Sha256Hex, String> {
    let (mut session, card) = open_inspect(
        &args.target,
        "tier0-card-attest",
        Action::CardRead,
        probe,
        cards,
    )?;
    let bytes = card
        .read_object(&args.target.object)
        .map_err(|e| e.to_string())?;
    let digest = Sha256Hex::of(&bytes);
    let matches = args
        .expect_sha256
        .as_deref()
        .is_none_or(|want| want.eq_ignore_ascii_case(digest.as_str()));
    let outcome = if matches {
        Outcome::Ok
    } else {
        Outcome::Failed
    };
    audit(
        &mut session,
        Action::CardRead,
        &args.target,
        &digest,
        bytes.len(),
        outcome,
        None,
    )?;
    if matches {
        Ok(digest)
    } else {
        Err(format!(
            "the object hashes to {}, not the expected value",
            digest.as_str()
        ))
    }
}
