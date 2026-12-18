// SPDX-License-Identifier: Apache-2.0
//! `card list`: what a card holds (design 12.7, 4.1).
//!
//! PIV cannot enumerate its data objects, so this looks where the manifest says
//! the card should hold a share (one object per CA the holder serves, derived
//! from the CA or overridden in the roster) and at any `--also` object the
//! operator names. Each object is reported by its tag and hash, never exported:
//! an empty one, a share of this tool (and of which CA and generation), or data
//! that is not the tool's. The card's touch setting and PIN tries come with it,
//! checked against the policy of each CA it serves.
//!
//! Like `card attest` it exports nothing, so it is gated by `--env` alone: a dev
//! `--degraded` run may list a root holder's card.
//!
//! It is the same read `ykman piv objects export` does, one object at a time.

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Detail, Outcome};
use trust_ops_core::roster::tier0::{CaKind, CardPolicy, Tier0Manifest};

use super::common::{CardArgs, card_set, open_card};
use crate::ca::object::Held;
use crate::card::{Card, CardError, CardSet, CardState, enforce};
use crate::commands::ca::env_name;
use crate::commands::session::Scope;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments of `card list`.
#[derive(ClapArgs)]
pub struct Args {
    /// Which card.
    #[command(flatten)]
    card: CardArgs,
    /// Also look at this PIV object (`5fxxxx`), which the manifest does not
    /// name for this card. Repeatable.
    #[arg(long = "also", value_name = "OBJECT")]
    also: Vec<String>,
}

/// A place the manifest says this card holds a share.
struct Expected {
    /// The CA's label (`root`, `dev-transport`, ...).
    label: String,
    /// The PIV object.
    object: String,
    /// The policy the manifest sets for this CA's cards.
    policy: CardPolicy,
}

/// The objects the manifest expects on the card of `holder`: one per CA the
/// holder serves.
fn expected(t0: &Tier0Manifest, holder: &str) -> Vec<Expected> {
    let mut found = Vec::new();
    let mut add = |label: String,
                   kind: CaKind,
                   rec: &trust_ops_core::roster::tier0::CaRecord,
                   policy: CardPolicy| {
        if let Some(h) = rec.holders.iter().find(|h| h.name == holder) {
            found.push(Expected {
                label,
                object: h.piv_object_for(kind).to_owned(),
                policy,
            });
        }
    };
    add("root".into(), CaKind::Root, &t0.root, t0.root_policy());
    for (env, cas) in &t0.envs {
        let Some(policy) = t0.env_policy(*env) else {
            continue;
        };
        if let Some(rec) = &cas.transport {
            add(
                format!("{}-transport", env_name(*env)),
                CaKind::Transport(*env),
                rec,
                policy,
            );
        }
        if let Some(rec) = &cas.admin {
            add(
                format!("{}-admin", env_name(*env)),
                CaKind::Admin(*env),
                rec,
                policy,
            );
        }
    }
    found
}

/// What an object holds, for one line.
enum Content {
    /// Never written, or written empty.
    Empty,
    /// Something is there.
    Held(Held, usize),
}

/// Read one object by its state, not its bytes.
fn look(card: &dyn Card, object: &str) -> Result<Content, String> {
    match card.read_object(object) {
        Ok(b) if b.is_empty() => Ok(Content::Empty),
        Ok(b) => Ok(Content::Held(Held::of(&b), b.len())),
        Err(CardError::NoObject { .. }) => Ok(Content::Empty),
        Err(e) => Err(e.to_string()),
    }
}

/// One output line for an object.
fn describe(
    object: &str,
    expect: Option<&Expected>,
    content: &Content,
    state: &CardState,
    serial: &str,
) -> String {
    let label = expect.map_or("-", |e| e.label.as_str());
    let what = match content {
        Content::Empty => "empty".to_owned(),
        Content::Held(h, len) => {
            let hash = &h.digest.as_str()[..16];
            match &h.tag {
                Some(t) => {
                    let wrong = match expect {
                        Some(e) if e.label != t.ca => {
                            format!("  WRONG CA: this object is for {}", e.label)
                        }
                        _ => String::new(),
                    };
                    format!(
                        "trust-ops share of {}, generation {}, {len} bytes, sha256 {hash}{wrong}",
                        t.ca,
                        &t.set[..t.set.len().min(8)]
                    )
                }
                None => format!("data that is not a trust-ops share, {len} bytes, sha256 {hash}"),
            }
        }
    };
    let policy = expect
        .and_then(|e| enforce(serial, state, &e.policy).err())
        .map_or_else(String::new, |why| format!("  POLICY: {why}"));
    format!("{object}  {label:<16} {what}{policy}")
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards = card_set(&args.card);
    match execute(args, &LinuxProbe::host(), cards.as_mut()) {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("card list refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Look at every object and return the lines to print. One audit entry
/// records how many of each kind were found.
pub(crate) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
) -> Result<Vec<String>, String> {
    for o in &args.also {
        trust_ops_card::ObjectId::parse(o).map_err(|e| format!("--also {o}: {e}"))?;
    }
    let scope = Scope::Inspect;
    let (mut session, card) = open_card(
        &args.card,
        scope,
        "tier0-card-list",
        Action::CardList,
        probe,
        cards,
    )?;
    let serial = args.card.serial.as_str();
    let holder = session
        .t0
        .custodians
        .iter()
        .find(|c| c.card_serial == serial)
        .map(|c| c.name.clone())
        .unwrap_or_default();
    let state = card.state().map_err(|e| e.to_string())?;
    let expects = expected(&session.t0, &holder);

    let mut lines = vec![format!(
        "card {serial} ({holder}): touch {}, {} PIN tries left",
        state.touch.name(),
        state.pin_retries
    )];
    let (mut empty, mut shares, mut foreign) = (0u64, 0u64, 0u64);
    let mut seen: Vec<String> = Vec::new();
    let named = expects
        .iter()
        .map(|e| (e.object.as_str(), Some(e)))
        .chain(args.also.iter().map(|o| (o.as_str(), None)));
    for (object, expect) in named {
        if seen.iter().any(|s| s.eq_ignore_ascii_case(object)) {
            continue;
        }
        seen.push(object.to_owned());
        let content = look(card.as_ref(), object)?;
        match &content {
            Content::Empty => empty += 1,
            Content::Held(h, _) if h.tag.is_some() => shares += 1,
            Content::Held(..) => foreign += 1,
        }
        lines.push(describe(object, expect, &content, &state, serial));
    }
    if expects.is_empty() && args.also.is_empty() {
        lines.push("the manifest names no object for this card; use --also <object>".into());
    }
    let detail = Detail::new()
        .number("objects", seen.len() as u64)
        .and_then(|d| d.number("empty", empty))
        .and_then(|d| d.number("tool_objects", shares))
        .and_then(|d| d.number("foreign", foreign))
        .and_then(|d| d.text("card_touch", state.touch.name()))
        .and_then(|d| d.number("card_pin_retries", u64::from(state.pin_retries)))
        .map_err(|e| e.to_string())?;
    session.record(Action::CardList, serial, Outcome::Ok, detail)?;
    Ok(lines)
}
