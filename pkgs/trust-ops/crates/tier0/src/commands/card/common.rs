// SPDX-License-Identifier: Apache-2.0
//! What the `card` commands share: the session, the card and the audit entry.

#[cfg(feature = "dev")]
use std::path::PathBuf;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};

use crate::card::{Card, CardSet, Wanted};
use crate::commands::ca::hardware;
use crate::commands::session::{Scope, Session, SessionArgs};
use crate::hostcheck::HostProbe;

/// Which card, and where the cards come from.
#[derive(ClapArgs)]
pub struct CardArgs {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    pub session: SessionArgs,
    /// The card's YubiKey serial (a custodian's `card_serial` in the manifest).
    #[arg(long)]
    pub serial: String,
    /// Directory of software cards (one subdirectory per serial). Without it,
    /// the YubiKeys on this machine are used. Dev builds only.
    #[cfg(feature = "dev")]
    #[arg(long)]
    pub cards: Option<PathBuf>,
}

/// Which card and which object.
#[derive(ClapArgs)]
pub struct Target {
    /// The card.
    #[command(flatten)]
    pub card: CardArgs,
    /// The PIV data object, `5fxxxx`.
    #[arg(long)]
    pub object: String,
}

impl std::ops::Deref for Target {
    type Target = CardArgs;

    fn deref(&self) -> &CardArgs {
        &self.card
    }
}

/// The card set for this build and these arguments.
pub fn card_set(card: &CardArgs) -> Box<dyn CardSet> {
    #[cfg(feature = "dev")]
    if let Some(dir) = &card.cards {
        return Box::new(crate::card::SimCards::new(dir, crate::gpg::Gpg::new("gpg")));
    }
    let _ = card;
    Box::new(hardware())
}

/// Open the session and the card for one object. The card must belong to a
/// custodian in the pinned manifest: the tool never writes to a card it was
/// not told about.
pub fn open(
    target: &Target,
    operation: &str,
    action: Action,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<(Session, Box<dyn Card>), String> {
    // the same rule on every backend: a PIV data object is `5fxxxx`
    trust_ops_card::ObjectId::parse(&target.object).map_err(|e| e.to_string())?;
    let scope = Scope::Object {
        serial: &target.serial,
        object: &target.object,
    };
    open_card(&target.card, scope, operation, action, probe, cards)
}

/// [`open`] for a command that only inspects (tags and hashes, nothing secret
/// leaves the card): the root's objects are not gated as prod for it.
pub fn open_inspect(
    target: &Target,
    operation: &str,
    action: Action,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<(Session, Box<dyn Card>), String> {
    trust_ops_card::ObjectId::parse(&target.object).map_err(|e| e.to_string())?;
    open_card(
        &target.card,
        Scope::Inspect,
        operation,
        action,
        probe,
        cards,
    )
}

/// Open the session and the card, for a command that acts on `scope`.
pub fn open_card(
    target: &CardArgs,
    scope: Scope<'_>,
    operation: &str,
    action: Action,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<(Session, Box<dyn Card>), String> {
    let mut session = target.session.open_scoped(operation, probe, scope)?;
    if session.log.is_none() {
        return Err("--actor is required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            error!("{}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            action,
            &target.serial,
            "the roster is invalid; run `roster validate`",
        ));
    }
    let Some(holder) = session
        .t0
        .custodians
        .iter()
        .find(|c| c.card_serial == target.serial)
        .map(|c| c.name.clone())
    else {
        let reason = format!(
            "card {} is not a custodian's card in the manifest",
            target.serial
        );
        return Err(session.refuse(action, &target.serial, &reason));
    };
    let wanted = Wanted {
        holder: &holder,
        serial: &target.serial,
        key: None,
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
