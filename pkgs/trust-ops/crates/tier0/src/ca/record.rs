// SPDX-License-Identifier: Apache-2.0
//! The public record of a CA split (design 4.1, 12.7).
//!
//! `ca init` writes it, `ca sign` takes it as its trust anchor for the artifact
//! hashes and the CA's public key. It holds no key material, only hashes and
//! names; it is checked against the pinned Tier 0 document, so a record naming
//! other holders is refused.

use serde::{Deserialize, Serialize};

/// Which build made a record: `dev` or `prod`. A dev build has a lowered
/// threshold floor and software or degraded cards, so a tree made by one is
/// never accepted by the other.
pub const BUILD: &str = if cfg!(feature = "dev") { "dev" } else { "prod" };

/// One holder's entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordHolder {
    /// Custodian name.
    pub name: String,
    /// OpenPGP fingerprint of the custodian's key.
    pub fingerprint: String,
    /// PIV object the share is stored in.
    pub piv_object: String,
    /// sha256 of the object on the card: the tag line and the wrapped share
    /// (`ca::object`).
    pub artifact_sha256: String,
}

/// The record file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaRecordFile {
    /// CA label, for example `root` or `prod-transport`.
    pub ca: String,
    /// Environment of the run that made it; `root` for the root CA, which
    /// belongs to none.
    pub env: String,
    /// The build that made it (`dev` or `prod`, see [`BUILD`]).
    pub build: String,
    /// Generation identifier (hex), shared by every share.
    pub set_id: String,
    /// Curve of the CA key.
    pub curve: String,
    /// sha256 of the uncompressed public point.
    pub public_key_sha256: String,
    /// Shares needed to reconstruct.
    pub threshold: u8,
    /// One entry per share.
    pub holders: Vec<RecordHolder>,
    /// sha256 of the certificate DER, for a CA that self-signs (the root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

impl CaRecordFile {
    /// Parse the JSON.
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }

    /// Serialize as pretty JSON with a trailing newline.
    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self)
            .map(|s| s + "\n")
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> CaRecordFile {
        CaRecordFile {
            ca: "root".into(),
            env: "dev".into(),
            build: BUILD.into(),
            set_id: "00".repeat(16),
            curve: "P-384".into(),
            public_key_sha256: "ab".repeat(32),
            threshold: 5,
            holders: vec![RecordHolder {
                name: "t0-1".into(),
                fingerprint: "A".repeat(40),
                piv_object: "5f0001".into(),
                artifact_sha256: "cd".repeat(32),
            }],
            certificate_sha256: None,
        }
    }

    #[test]
    fn a_record_round_trips() {
        let r = record();
        assert_eq!(CaRecordFile::parse(&r.to_json().unwrap()).unwrap(), r);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let mut v: serde_json::Value = serde_json::to_value(record()).unwrap();
        v["extra"] = true.into();
        assert!(CaRecordFile::parse(&v.to_string()).is_err());
    }
}
