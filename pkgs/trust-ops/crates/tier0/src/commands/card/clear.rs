// SPDX-License-Identifier: Apache-2.0
//! `card clear`: empty a PIV data object (design 12.7, 4.1).
//!
//! PIV has no delete for a data object, and neither does `ykman`; the only way
//! to remove what a card holds is to overwrite it. This writes an empty object
//! and reads it back. It is the retirement step for a share that must stop
//! being on the card (a replaced generation, a custodian who leaves), with the
//! same rules as `card write`: only a custodian's card, a share of this tool
//! needs `--replace`, anything else `--replace-foreign`, and the hash of what
//! was removed is audited. It does not touch the card's keys, PINs or other
//! objects. Retiring the whole card is `ykman piv reset`, which this tool does
//! not do.

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Outcome, Sha256Hex};

use super::common::{Target, audit, card_set, open};
use crate::card::{CardError, CardSet};
use crate::commands::ca::{ReplaceArgs, occupied};
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments of `card clear`.
#[derive(ClapArgs)]
pub struct Args {
    /// Which card and object.
    #[command(flatten)]
    target: Target,
    /// What this run may remove from the card.
    #[command(flatten)]
    replace: ReplaceArgs,
}

/// What a clear did.
#[derive(Debug, PartialEq, Eq)]
pub enum Cleared {
    /// There was nothing to remove.
    AlreadyEmpty,
    /// The object held something, now removed; its hash.
    Removed(Sha256Hex),
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards = card_set(&args.target.card);
    match execute(args, &LinuxProbe::host(), cards.as_mut()) {
        Ok(Cleared::AlreadyEmpty) => {
            println!("{} was already empty", args.target.object);
            ExitCode::SUCCESS
        }
        Ok(Cleared::Removed(digest)) => {
            println!(
                "{} cleared (was sha256 {})",
                args.target.object,
                digest.as_str()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("card clear refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Empty the object and audit what it held.
pub(crate) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<Cleared, String> {
    let (mut session, mut card) = open(
        &args.target,
        "tier0-card-clear",
        Action::CardClear,
        probe,
        cards,
    )?;
    let nothing = Sha256Hex::of(b"");
    let old = occupied(card.as_ref(), &args.target.object)?;
    if let Some(reason) =
        args.replace
            .refusal(&args.target.serial, &args.target.object, old.as_ref())
    {
        audit(
            &mut session,
            Action::CardClear,
            &args.target,
            &nothing,
            0,
            Outcome::Failed,
            None,
        )?;
        return Err(reason);
    }
    let Some(old) = old else {
        audit(
            &mut session,
            Action::CardClear,
            &args.target,
            &nothing,
            0,
            Outcome::Ok,
            None,
        )?;
        return Ok(Cleared::AlreadyEmpty);
    };
    let result = (|| {
        card.write_object(&args.target.object, &[])
            .map_err(|e| e.to_string())?;
        // a card reports an emptied object as absent, so absent is as good as empty
        let back = match card.read_object(&args.target.object) {
            Ok(bytes) => bytes,
            Err(CardError::NoObject { .. }) => Vec::new(),
            Err(e) => return Err(format!("read-back failed: {e}")),
        };
        if back.is_empty() {
            Ok(())
        } else {
            Err("the card still holds data after the clear".to_owned())
        }
    })();
    let outcome = if result.is_ok() {
        Outcome::Ok
    } else {
        Outcome::Failed
    };
    audit(
        &mut session,
        Action::CardClear,
        &args.target,
        &nothing,
        0,
        outcome,
        Some(&old.digest),
    )?;
    result.map(|()| Cleared::Removed(old.digest))
}
