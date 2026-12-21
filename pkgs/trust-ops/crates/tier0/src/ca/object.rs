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
mod tests {
    use super::*;

    #[test]
    fn a_share_object_round_trips_and_the_share_stays_byte_exact() {
        let share = [0u8, 1, 2, b'\n', 255, 7];
        let object = wrap("prod-transport", &[0xAB, 0xCD], &share);
        assert!(object.starts_with(b"trust-ops share v1 ca=prod-transport set=abcd\n"));
        let (tag, rest) = parse(&object).unwrap();
        assert_eq!(
            tag,
            Tag {
                ca: "prod-transport".into(),
                set: "abcd".into()
            }
        );
        assert_eq!(
            rest, share,
            "a newline inside the share is not a second line"
        );
    }

    #[test]
    fn anything_else_is_not_ours() {
        let line = |s: &str| format!("{s}\nrest").into_bytes();
        for bad in [
            Vec::new(),
            b"just some data".to_vec(),
            b"-----BEGIN PGP MESSAGE-----\n".to_vec(),
            line("trust-ops share v2 ca=root set=00"),
            line("trust-ops share v1 ca= set=00"),
            line("trust-ops share v1 ca=root set="),
            line("trust-ops share v1 ca=root set=zz"),
            line("trust-ops share v1 ca=a b set=00"),
            line("trust-ops share v1 ca=../x set=00"),
            line("trust-ops share v1 root"),
            [vec![0xFF; 20], b"\nrest".to_vec()].concat(),
            // no end of line within reach
            [
                b"trust-ops share v1 ca=root set=00 ".to_vec(),
                vec![b'a'; 400],
            ]
            .concat(),
        ] {
            assert!(parse(&bad).is_none(), "{:?}", String::from_utf8_lossy(&bad));
        }
    }

    #[test]
    fn held_says_what_the_object_is() {
        let ours = Held::of(&wrap("root", &[1], b"x"));
        assert!(ours.describe().contains("share of root"));
        let theirs = Held::of(b"someone else's data");
        assert!(theirs.tag.is_none());
        assert!(theirs.describe().contains("not a trust-ops share"));
        assert_ne!(ours.digest, theirs.digest);
    }
}
