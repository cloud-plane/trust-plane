// SPDX-License-Identifier: Apache-2.0
//! What the `card` commands share: the session, the card and the audit entry.

#[cfg(feature = "simulate")]
use std::path::PathBuf;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};

use crate::ca::card::{Card, CardSet, Wanted};
use crate::commands::ca::{WaitArgs, hardware, holder_keys};
use crate::commands::session::{Session, SessionArgs};
use crate::hostcheck::HostProbe;

/// Which card and which object, plus where the cards come from.
#[derive(ClapArgs)]
pub struct Target {
    #[command(flatten)]
    pub session: SessionArgs,
    /// The card's YubiKey serial (a custodian's `card_serial` in the manifest).
    #[arg(long)]
    pub serial: String,
    /// The PIV data object, `5fxxxx`.
    #[arg(long)]
    pub object: String,
    /// Directory of simulated cards (one subdirectory per serial). Without
    /// it, the YubiKeys on this machine are used.
    #[cfg(feature = "simulate")]
    #[arg(long)]
    pub cards: Option<PathBuf>,
    #[command(flatten)]
    pub wait: WaitArgs,
}

/// The card set for this build and these arguments.
pub fn card_set(target: &Target) -> Box<dyn CardSet> {
    #[cfg(feature = "simulate")]
    if let Some(dir) = &target.cards {
        return Box::new(crate::ca::card::SimCards::new(
            dir,
            crate::ca::gpg::Gpg::new("gpg"),
        ));
    }
    let _ = target;
    Box::new(hardware(std::path::Path::new("gpg"), &target.wait))
}

/// Open the session and the card. The card must belong to a custodian in the
/// pinned manifest: the tool never writes to a card it was not told about.
pub fn open(
    target: &Target,
    operation: &str,
    action: Action,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<(Session, Box<dyn Card>), String> {
    if cfg!(feature = "simulate") && target.session.env == trust_ops_core::roster::Env::Prod {
        return Err("a binary built with the software card simulator refuses prod".into());
    }
    // the same rule on every backend: a PIV data object is `5fxxxx`
    trust_ops_card::ObjectId::parse(&target.object).map_err(|e| e.to_string())?;
    let mut session = target.session.open(operation, probe)?;
    if session.log.is_none() {
        return Err("--audit-dir and --actor are required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            eprintln!("error {}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            action,
            &target.serial,
            "the roster is invalid; run `roster validate`",
        ));
    }
    if !session
        .t0
        .custodians
        .iter()
        .any(|c| c.card_serial == target.serial)
    {
        let reason = format!(
            "card {} is not a custodian's card in the manifest",
            target.serial
        );
        return Err(session.refuse(action, &target.serial, &reason));
    }
    cards.provide_holder_keys(holder_keys(&session.t0));
    let holder = session
        .t0
        .custodians
        .iter()
        .find(|c| c.card_serial == target.serial)
        .map_or("the holder", |c| c.name.as_str())
        .to_owned();
    let wanted = Wanted {
        holder: &holder,
        serial: &target.serial,
    };
    let card = match cards.fetch(&[wanted]) {
        Ok((_, c)) => c,
        Err(e) => return Err(session.refuse(action, &target.serial, &e.to_string())),
    };
    Ok((session, card))
}

/// Record what happened to an object, by serial and hash.
pub fn audit(
    session: &mut Session,
    action: Action,
    target: &Target,
    digest: &Sha256Hex,
    bytes: usize,
    outcome: Outcome,
    replaced: Option<&Sha256Hex>,
) -> Result<(), String> {
    let mut detail = Detail::new()
        .text("piv_object", &target.object)
        .and_then(|d| d.sha256("object_sha256", digest))
        .and_then(|d| d.number("bytes", bytes as u64))
        .map_err(|e| e.to_string())?;
    if let Some(old) = replaced {
        detail = detail
            .sha256("replaced_sha256", old)
            .map_err(|e| e.to_string())?;
    }
    session.record(action, &target.serial, outcome, detail)
}
