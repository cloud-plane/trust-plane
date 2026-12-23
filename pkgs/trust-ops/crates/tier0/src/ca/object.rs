// SPDX-License-Identifier: Apache-2.0
//! What a card's PIV object holds for a share (design 4.1, 12.7).
//!
//! A card's data objects cannot be listed, and another program may have used
//! the same id. So the object starts with one line of plain text that says
//! what it is, the CA and the generation, followed by the wrapped share:
//!
//! ```text
//! trust-ops share v1 ca=<label> set=<hex>\n<OpenPGP message>
//! ```
//!
//! The tag is not secret (the CA label and the generation id are in the public
//! record) and is not trusted either: `ca sign` still checks the object's hash
//! against the record and the decrypted header against the record. It lets a
//! tool tell its own share from foreign data, and say which share, before it
//! overwrites or reads one.

use trust_ops_core::audit::Sha256Hex;

/// First line of an object tag: the marker that this tool wrote the object.
const PREFIX: &str = "trust-ops share v1 ";

/// The longest tag line accepted.
const MAX_LINE: usize = 256;

/// What the tag line says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// The CA label, for example `root` or `prod-transport`.
    pub ca: String,
    /// The generation, hex.
    pub set: String,
}

impl std::fmt::Display for Tag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a trust-ops share of {} (generation {})",
            self.ca, self.set
        )
    }
}

/// The object for `share` (the wrapped OpenPGP message) of CA `ca`,
/// generation `set_id`.
#[must_use]
pub fn wrap(ca: &str, set_id: &[u8], share: &[u8]) -> Vec<u8> {
    let mut out = format!("{PREFIX}ca={ca} set={}\n", hex::encode(set_id)).into_bytes();
    out.extend_from_slice(share);
    out
}

/// The tag and the wrapped share, or `None` when the bytes are not a share
/// object of this tool.
#[must_use]
pub fn parse(object: &[u8]) -> Option<(Tag, &[u8])> {
    let end = object.iter().take(MAX_LINE).position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&object[..end]).ok()?;
    let rest = line.strip_prefix(PREFIX)?;
    let (ca, set) = rest.strip_prefix("ca=")?.split_once(" set=")?;
    let label_ok = !ca.is_empty()
        && ca
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    let set_ok = !set.is_empty() && set.chars().all(|c| c.is_ascii_hexdigit());
    if !(label_ok && set_ok) {
        return None;
    }
    Some((
        Tag {
            ca: ca.to_owned(),
            set: set.to_ascii_lowercase(),
        },
        &object[end + 1..],
    ))
}

/// What an object holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// sha256 of the whole object.
    pub digest: Sha256Hex,
    /// Its tag, when it is a share object of this tool.
    pub tag: Option<Tag>,
}

impl Held {
    /// Describe `object`'s content.
    #[must_use]
    pub fn of(object: &[u8]) -> Self {
        Self {
            digest: Sha256Hex::of(object),
            tag: parse(object).map(|(t, _)| t),
        }
    }

    /// In words, for a refusal.
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.tag {
            Some(t) => t.to_string(),
            None => "data that is not a trust-ops share".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests;
