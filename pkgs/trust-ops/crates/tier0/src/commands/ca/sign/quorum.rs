// SPDX-License-Identifier: Apache-2.0
//! The quorum of one CA: shares off cards, one at a time, and the key they
//! make.

use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::tier0::CardPolicy;
use trust_ops_core::shamir::{self, Share};

use super::super::common::check_card;
use crate::ca::key::CaKey;
use crate::ca::object;
use crate::ca::policy::Holder;
use crate::ca::record::CaRecordFile;
use crate::ca::share;
use crate::card::{Card, CardError, CardSet, Wanted};
use crate::commands::session::Session;

/// The generation of one CA a quorum must come from.
pub(super) struct Generation<'a> {
    /// The CA record.
    pub record: &'a CaRecordFile,
    /// The CA's label (`root`, `dev-transport`, ...).
    pub label: &'a str,
    /// Id of the share set that must match every share.
    pub set_id: &'a [u8],
}

impl Generation<'_> {
    /// A card of the quorum: the share it holds, decrypted on the card.
    ///
    /// The card is held to the policy, and what it holds must be what the
    /// record names, before it is sent a PIN.
    fn collect(
        &self,
        holder: usize,
        card: &dyn Card,
        policy: &CardPolicy,
        have: &[Share],
        session: &mut Session,
    ) -> Result<Share, String> {
        let h = &self.record.holders[holder];
        // a card weaker than the policy is refused, not skipped: the manifest
        // says what every share card must be, and a quorum must not depend on
        // a card that is not
        let state = check_card(card, policy).map_err(|e| format!("{}: {e}", h.name))?;
        let artifact = card
            .read_object(&h.piv_object)
            .map_err(|e| format!("{}: {e}", h.name))?;
        let digest = Sha256Hex::of(&artifact);
        if digest.as_str() != h.artifact_sha256 {
            return Err(format!(
                "{}: the card's share is not the one the record names (a stale generation \
                 or a tampered object)",
                h.name
            ));
        }
        let detail = Detail::new()
            .text("piv_object", &h.piv_object)
            .and_then(|d| d.sha256("artifact_sha256", &digest))
            .and_then(|d| d.text("card_touch", state.touch.name()))
            .and_then(|d| d.number("card_pin_retries", u64::from(state.pin_retries)))
            .map_err(|e| e.to_string())?;
        session.record(Action::CardRead, card.serial(), Outcome::Ok, detail)?;
        // the hash matched, so this is what `ca init` wrote; the tag is still
        // read, not assumed, because only the wrapped share goes to the card
        let (tag, wrapped) = object::parse(&artifact).ok_or_else(|| {
            format!(
                "{}: the object carries no trust-ops share tag; the record names another \
                 layout (re-stage the card with `ca init`)",
                h.name
            )
        })?;
        if tag.ca != self.label || tag.set != self.record.set_id.to_ascii_lowercase() {
            return Err(format!(
                "{}: the object is {tag}, which is another generation or CA than the record's \
                 {} {}",
                h.name, self.label, self.record.set_id
            ));
        }
        self.take_share(holder, card, wrapped, have)
    }

    /// Decrypt one card's share and check it belongs to this generation of
    /// this CA and is not one already in hand.
    fn take_share(
        &self,
        holder: usize,
        card: &dyn Card,
        artifact: &[u8],
        have: &[Share],
    ) -> Result<Share, String> {
        let name = &self.record.holders[holder].name;
        let plain = card.decrypt(artifact).map_err(|e| format!("{name}: {e}"))?;
        let (header, share) = share::decode(plain.expose()).map_err(|e| format!("{name}: {e}"))?;
        if header.set_id.as_slice() != self.set_id {
            return Err(format!(
                "{name}: the share belongs to another generation of {}",
                self.label
            ));
        }
        if header.ca != self.label || header.threshold != self.record.threshold {
            return Err(format!(
                "{name}: the share's header does not match the record"
            ));
        }
        if have.iter().any(|s| s.x == share.x) {
            return Err(format!("{name}: the same share point appears twice"));
        }
        Ok(share)
    }

    /// Combine the shares and check the key is the recorded one.
    pub fn combine(&self, shares: Vec<Share>) -> Result<CaKey, String> {
        let scalar = shamir::combine(&shares).map_err(|e| e.to_string())?;
        drop(shares);
        let key = CaKey::from_scalar(scalar.expose()).map_err(|e| e.to_string())?;
        if Sha256Hex::of(key.public_point()).as_str() != self.record.public_key_sha256 {
            return Err("the reconstructed key does not match the recorded public key".into());
        }
        Ok(key)
    }
}

/// Collect a quorum, one card at a time. Each is read, held to the policy and
/// decrypted while it is in a reader, then handed back. The holders need not
/// be present together, nor in any order. `shown`, what is about to be signed,
/// is printed before each card, for its holder to read before the PIN.
pub(super) fn gather(
    cards: &mut dyn CardSet,
    session: &mut Session,
    generation: &Generation<'_>,
    holders: &[Holder<'_>],
    policy: &CardPolicy,
    shown: &[String],
) -> Result<Vec<Share>, String> {
    let k = usize::from(generation.record.threshold);
    let mut shares: Vec<Share> = Vec::new();
    let mut used = vec![false; holders.len()];
    while shares.len() < k {
        let left: Vec<usize> = (0..holders.len()).filter(|i| !used[*i]).collect();
        let wanted: Vec<Wanted<'_>> = left.iter().map(|&i| holders[i].wanted()).collect();
        println!("\nYou are about to authorise:");
        for line in shown {
            println!("  {line}");
        }
        println!("Enter your PIN only if this is what you approved.\n");
        let (at, card) = match cards.fetch(&wanted) {
            Ok(found) => found,
            Err(CardError::NotPresent(_)) => {
                return Err(format!(
                    "{} of {} cards present, the quorum is {k}",
                    shares.len(),
                    holders.len()
                ));
            }
            Err(e) => return Err(e.to_string()),
        };
        let holder = left[at];
        used[holder] = true;
        let share = generation.collect(holder, card.as_ref(), policy, &shares, session)?;
        shares.push(share);
        cards
            .release(card)
            .map_err(|e| format!("{}: {e}", generation.record.holders[holder].name))?;
    }
    Ok(shares)
}

#[cfg(test)]
mod tests;
