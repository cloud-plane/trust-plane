// SPDX-License-Identifier: Apache-2.0
//! The Tier 0 / Tier 1 disjointness check (design 12.5).
//!
//! The two documents are separate, so the offline tool cannot see the Tier 1
//! operators. A per-site export carries just enough identity (name,
//! fingerprint, card serial) to check disjointness, and no keys, certificates
//! or URLs.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::tier0::Tier0Manifest;
use super::tier1::Manifest;
use super::{Env, Report, normalise_fingerprint};

/// The export format version this build reads and writes.
pub const EXPORT_VERSION: u8 = 1;

/// One operator's identity, as exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedOperator {
    /// Person name.
    pub name: String,
    /// OpenPGP fingerprint (hex).
    pub fingerprint: String,
    /// Serial of the operator's Tier 1 card.
    pub card_serial: String,
}

/// A per-site export of the Tier 1 operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier1Export {
    /// Format version.
    pub version: u8,
    /// Environment of the manifest.
    pub env: Env,
    /// Site of the manifest.
    pub site: String,
    /// The operators.
    pub operators: Vec<ExportedOperator>,
}

/// Export the identities of a manifest's operators.
#[must_use]
pub fn export(m: &Manifest) -> Tier1Export {
    Tier1Export {
        version: EXPORT_VERSION,
        env: m.env,
        site: m.site.clone(),
        operators: m
            .operators
            .iter()
            .map(|o| ExportedOperator {
                name: o.name.clone(),
                fingerprint: o.fingerprint.clone(),
                card_serial: o.card_serial.clone(),
            })
            .collect(),
    }
}

/// Parse an export, refusing an unknown version.
///
/// # Errors
/// On malformed JSON, unknown fields or a version other than
/// [`EXPORT_VERSION`].
pub fn parse_export(json: &str) -> Result<Tier1Export, String> {
    let e: Tier1Export = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if e.version == EXPORT_VERSION {
        Ok(e)
    } else {
        Err(format!(
            "export version {} is not supported (expected {EXPORT_VERSION})",
            e.version
        ))
    }
}

/// Check every export against the Tier 0 pool.
///
/// A shared name is allowed only through an `overlap_exceptions` entry (and
/// warns); a shared key or card is never allowed, exception or not.
#[must_use]
pub fn check(t0: &Tier0Manifest, exports: &[Tier1Export]) -> Report {
    let mut r = Report::default();
    let mut names = BTreeSet::new();
    let mut fps = BTreeSet::new();
    let mut serials = BTreeSet::new();
    for c in &t0.custodians {
        names.insert(c.name.as_str());
        if let Some(fp) = normalise_fingerprint(&c.fingerprint) {
            fps.insert(fp);
        }
        serials.insert(c.card_serial.as_str());
    }
    let mut exceptions: BTreeMap<&str, bool> = t0
        .overlap_exceptions
        .iter()
        .map(|e| (e.name.as_str(), false))
        .collect();
    for ex in exports {
        let site = format!("{:?}/{}", ex.env, ex.site).to_ascii_lowercase();
        for o in &ex.operators {
            if names.contains(o.name.as_str()) {
                if let Some(used) = exceptions.get_mut(o.name.as_str()) {
                    *used = true;
                    r.warn(
                        "W_OVERLAP_EXCEPTION",
                        format!(
                            "{} is in both tiers by exception ({site}; two cards required)",
                            o.name
                        ),
                    );
                } else {
                    r.err(
                        "E_OVERLAP",
                        format!("{} is in both the Tier 0 and Tier 1 sets ({site})", o.name),
                    );
                }
            }
            if let Some(fp) = normalise_fingerprint(&o.fingerprint) {
                if fps.contains(&fp) {
                    r.err(
                        "E_OVERLAP_KEY",
                        format!("{} ({site}): one OpenPGP key serves both tiers", o.name),
                    );
                }
            }
            if serials.contains(o.card_serial.as_str()) {
                r.err(
                    "E_OVERLAP_CARD",
                    format!("{} ({site}): one physical card serves both tiers", o.name),
                );
            }
        }
    }
    for (name, used) in exceptions {
        if !used {
            r.warn(
                "W_EXCEPTION_UNUSED",
                format!("overlap exception for {name} matches nobody in both sets"),
            );
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::{tier0, tier1};

    const ARMOR: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

    fn t0() -> Tier0Manifest {
        let custodians: Vec<_> = (1..=8)
            .map(|i| {
                serde_json::json!({
                    "name": format!("t0-{i}"), "fingerprint": format!("{:040X}", 0x1000 + i),
                    "public_key_armor": ARMOR, "card_serial": format!("T0-{i}")
                })
            })
            .collect();
        let holders: Vec<_> = (1..=8)
            .map(|i| serde_json::json!({"name": format!("t0-{i}"), "piv_object": "5f0001"}))
            .collect();
        let v = serde_json::json!({
            "root_of_trust": "x", "custodians": custodians,
            "root": {"threshold": 5, "holders": holders},
            "envs": {"dev": {"transport": {"threshold": 3, "passphrase_layer": true,
                                           "holders": holders.iter().map(|h| {
                                               let mut h = h.clone();
                                               h["piv_object"] = "5f0002".into();
                                               h
                                           }).collect::<Vec<_>>()}}},
            "overlap_exceptions": []
        });
        tier0::parse(&v.to_string()).unwrap()
    }

    fn export_of(ops: &[(&str, u32, &str)]) -> Tier1Export {
        Tier1Export {
            version: EXPORT_VERSION,
            env: Env::Prod,
            site: "dus".into(),
            operators: ops
                .iter()
                .map(|(n, fp, serial)| ExportedOperator {
                    name: (*n).into(),
                    fingerprint: format!("{fp:040X}"),
                    card_serial: (*serial).into(),
                })
                .collect(),
        }
    }

    #[test]
    fn disjoint_sets_pass() {
        let e = export_of(&[("op-1", 0x2001, "T1-1"), ("op-2", 0x2002, "T1-2")]);
        let r = check(&t0(), &[e]);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn overlap_by_name_key_and_card_across_sites() {
        let ok = export_of(&[("op-1", 0x2001, "T1-1")]);
        let by_name = export_of(&[("t0-1", 0x2002, "T1-2")]);
        let by_key = export_of(&[("op-3", 0x1002, "T1-3")]);
        let by_card = export_of(&[("op-4", 0x2004, "T0-3")]);
        let r = check(&t0(), &[ok, by_name, by_key, by_card]);
        assert!(r.has_error("E_OVERLAP"));
        assert!(r.has_error("E_OVERLAP_KEY"));
        assert!(r.has_error("E_OVERLAP_CARD"));
    }

    #[test]
    fn an_exception_allows_a_name_but_never_a_shared_key_or_card() {
        let mut t = t0();
        t.overlap_exceptions = vec![tier0::OverlapException {
            name: "t0-1".into(),
            reason: "team of nine".into(),
        }];
        let two_cards = export_of(&[("t0-1", 0x2001, "T1-1")]);
        let r = check(&t, &[two_cards]);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.has_warning("W_OVERLAP_EXCEPTION"));

        let shared_card = export_of(&[("t0-1", 0x2001, "T0-1")]);
        assert!(check(&t, &[shared_card]).has_error("E_OVERLAP_CARD"));
        let shared_key = export_of(&[("t0-1", 0x1001, "T1-1")]);
        assert!(check(&t, &[shared_key]).has_error("E_OVERLAP_KEY"));
    }

    #[test]
    fn an_unused_exception_warns() {
        let mut t = t0();
        t.overlap_exceptions = vec![tier0::OverlapException {
            name: "nobody".into(),
            reason: "x".into(),
        }];
        let r = check(&t, &[export_of(&[("op-1", 0x2001, "T1-1")])]);
        assert!(r.has_warning("W_EXCEPTION_UNUSED"));
    }

    #[test]
    fn export_round_trips_and_carries_no_keys() {
        let v = serde_json::json!({
            "root_of_trust": "dus", "site": "dus", "env": "prod", "threshold": 2,
            "operators": [{"name": "op-1", "role": "custodian",
                           "fingerprint": format!("{:040X}", 0x2001),
                           "public_key_armor": ARMOR, "card_serial": "T1-1"}]
        });
        let m = tier1::parse(&v.to_string()).unwrap();
        let e = export(&m);
        let text = serde_json::to_string(&e).unwrap();
        assert!(!text.contains("PGP"), "{text}");
        assert_eq!(parse_export(&text).unwrap(), e);
    }

    #[test]
    fn a_foreign_version_or_field_is_refused() {
        let mut e = serde_json::to_value(export_of(&[])).unwrap();
        e["version"] = 2.into();
        assert!(parse_export(&e.to_string()).is_err());
        let mut e = serde_json::to_value(export_of(&[])).unwrap();
        e["extra"] = 1.into();
        assert!(parse_export(&e.to_string()).is_err());
    }
}
