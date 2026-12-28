// SPDX-License-Identifier: Apache-2.0
//! The per-site Tier 1 inventory manifest (design 12.5): operators, nodes and
//! the API CA. The offline CA custody lives in [`super::tier0`].

use std::collections::BTreeSet;

use serde::Deserialize;

use super::{
    Env, MIN_UNSEAL_THRESHOLD, Report, SiteName, check_fingerprint, looks_armored_public_key,
};

/// A Tier 1 operator (unseal custodian or admin).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Operator {
    /// Person name.
    pub name: String,
    /// `custodian`, `admin`, ...
    pub role: String,
    /// OpenPGP fingerprint (hex).
    pub fingerprint: String,
    /// Armored OpenPGP encryption-subkey public key.
    pub public_key_armor: String,
    /// sha256 of the operator's PIV certificate (self-signed on the card, or
    /// admin-CA signed under that hardening), once enrolled.
    #[serde(default)]
    pub operator_cert_sha256: Option<String>,
    /// SSH public key (FIDO2 `sk`).
    #[serde(default)]
    pub ssh_pub: Option<String>,
    /// Serial of the operator's Tier 1 card.
    pub card_serial: String,
}

/// A Tier 1 node.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Node name.
    pub name: String,
    /// Management IP.
    pub ip: String,
    /// API URL of the ordinary listener (baseline: `init` and `unseal` go here).
    #[serde(default)]
    pub api_url: Option<String>,
    /// URL of the optional operator listener (design 12.9), which requires a
    /// pinned operator certificate. When set, the tool uses it instead of
    /// `api_url` and refuses to connect without a client identity.
    #[serde(default)]
    pub operator_url: Option<String>,
}

/// Health targets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    /// Health URL.
    pub health: String,
}

/// The manifest the inventory derivation produces for one env and site
/// (design 12.5). It carries no Tier 0 data.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Name of the root of trust (site-level).
    pub root_of_trust: String,
    /// Site.
    pub site: String,
    /// Environment.
    pub env: Env,
    /// OpenBao unseal threshold (M of the custodians).
    pub threshold: u8,
    /// Tier 1 operators.
    pub operators: Vec<Operator>,
    /// Nodes.
    #[serde(default)]
    pub nodes: Vec<Node>,
    /// PEM of the CA clients pin for the API listener.
    #[serde(default)]
    pub api_ca_pem: Option<String>,
    /// Targets.
    #[serde(default)]
    pub targets: Option<Targets>,
}

/// Parse a manifest from JSON.
///
/// # Errors
/// On malformed JSON or unknown fields (a leftover `tier0` section included).
pub fn parse(json: &str) -> Result<Manifest, serde_json::Error> {
    serde_json::from_str(json)
}

/// Validate a Tier 1 manifest (design 12.5).
#[must_use]
pub fn validate(m: &Manifest) -> Report {
    let mut r = Report::default();
    if let Err(e) = m.site.parse::<SiteName>() {
        r.err("E_SITE_NAME", e);
    }
    validate_operators(m, &mut r);
    validate_nodes(m, &mut r);
    r
}

fn validate_operators(m: &Manifest, r: &mut Report) {
    let mut names = BTreeSet::new();
    let mut fps = BTreeSet::new();
    let mut serials = BTreeSet::new();
    for o in &m.operators {
        if o.name.trim().is_empty() {
            r.err("E_NAME", "tier 1: an operator has an empty name".into());
        }
        if !names.insert(o.name.clone()) {
            r.err("E_DUPLICATE", format!("tier 1: duplicate name {}", o.name));
        }
        if let Some(fp) = check_fingerprint(r, &format!("tier 1 {}", o.name), &o.fingerprint) {
            if !fps.insert(fp) {
                r.err(
                    "E_DUPLICATE",
                    format!("tier 1: duplicate fingerprint ({})", o.name),
                );
            }
        }
        if o.card_serial.trim().is_empty() {
            r.err(
                "E_CARD_SERIAL",
                format!("tier 1 {}: empty card serial", o.name),
            );
        } else if !serials.insert(o.card_serial.clone()) {
            r.err(
                "E_DUPLICATE",
                format!("tier 1: card serial {} used twice", o.card_serial),
            );
        }
        if !looks_armored_public_key(&o.public_key_armor) {
            r.err(
                "E_PUBKEY",
                format!(
                    "tier 1 {}: public key is not an armored OpenPGP key",
                    o.name
                ),
            );
        }
    }
    let custodians = m.operators.iter().filter(|o| o.role == "custodian").count();
    if m.threshold < MIN_UNSEAL_THRESHOLD {
        r.err(
            "E_UNSEAL_THRESHOLD",
            format!(
                "unseal threshold {} is below {MIN_UNSEAL_THRESHOLD}",
                m.threshold
            ),
        );
    }
    if usize::from(m.threshold) > custodians {
        r.err(
            "E_UNSEAL_THRESHOLD",
            format!(
                "unseal threshold {} exceeds the {custodians} custodians",
                m.threshold
            ),
        );
    }
}

fn validate_nodes(m: &Manifest, r: &mut Report) {
    let mut seen = BTreeSet::new();
    for n in &m.nodes {
        if !seen.insert(n.name.clone()) {
            r.err("E_DUPLICATE", format!("duplicate node {}", n.name));
        }
        for (code, what, url) in [
            ("E_API_URL", "API URL", &n.api_url),
            ("E_OPERATOR_URL", "operator URL", &n.operator_url),
        ] {
            if let Some(u) = url {
                if !u.starts_with("https://") {
                    r.err(code, format!("node {}: {what} must be https", n.name));
                }
            }
        }
    }
    if m.api_ca_pem.is_none() {
        r.warn(
            "W_NO_API_CA",
            "no api_ca_pem: clients cannot pin the listener CA".into(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARMOR: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

    fn fp(n: u32) -> String {
        format!("{n:040X}")
    }

    fn operator(i: u32) -> serde_json::Value {
        serde_json::json!({
            "name": format!("op-{i}"), "role": "custodian", "fingerprint": fp(0x2000 + i),
            "public_key_armor": ARMOR, "card_serial": format!("T1-{i}")
        })
    }

    fn good() -> serde_json::Value {
        serde_json::json!({
            "root_of_trust": "dus", "site": "dus", "env": "prod", "threshold": 2,
            "operators": [operator(1), operator(2), operator(3)],
            "nodes": [{"name": "node-01", "ip": "10.0.0.1", "api_url": "https://10.0.0.1:8210"}],
            "api_ca_pem": "pem"
        })
    }

    fn check(v: &serde_json::Value) -> Report {
        validate(&parse(&v.to_string()).unwrap())
    }

    #[test]
    fn good_manifest_has_no_errors() {
        let r = check(&good());
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let mut v = good();
        v["surprise"] = true.into();
        assert!(parse(&v.to_string()).is_err());
    }

    #[test]
    fn a_leftover_tier0_section_is_rejected() {
        let mut v = good();
        v["tier0"] = serde_json::json!({"cas": []});
        assert!(parse(&v.to_string()).is_err());
        let mut v = good();
        v["overlap_exceptions"] = serde_json::json!([]);
        assert!(parse(&v.to_string()).is_err());
    }

    #[test]
    fn placeholder_fingerprints_fail_closed() {
        let mut v = good();
        v["operators"][0]["fingerprint"] = "PLACEHOLDER-1".into();
        assert!(check(&v).has_error("E_FINGERPRINT"));
    }

    #[test]
    fn duplicate_fingerprint_and_serial() {
        let mut v = good();
        v["operators"][1]["fingerprint"] = v["operators"][0]["fingerprint"].clone();
        v["operators"][2]["card_serial"] = v["operators"][0]["card_serial"].clone();
        let r = check(&v);
        assert!(r.has_error("E_DUPLICATE"));
        assert_eq!(
            r.errors.iter().filter(|f| f.code == "E_DUPLICATE").count(),
            2
        );
    }

    #[test]
    fn unseal_threshold_bounds() {
        let mut v = good();
        v["threshold"] = 1.into();
        assert!(check(&v).has_error("E_UNSEAL_THRESHOLD"));
        v["threshold"] = 4.into();
        assert!(check(&v).has_error("E_UNSEAL_THRESHOLD"));
    }

    #[test]
    fn node_and_url_checks() {
        let mut v = good();
        v["nodes"][0]["api_url"] = "http://10.0.0.1:8200".into();
        assert!(check(&v).has_error("E_API_URL"));
        let mut v = good();
        v["nodes"][0]["operator_url"] = "http://10.0.0.1:8210".into();
        assert!(check(&v).has_error("E_OPERATOR_URL"));
        let mut v = good();
        v["nodes"][0]["operator_url"] = "https://10.0.0.1:8210".into();
        assert!(check(&v).ok());
        let mut v = good();
        v.as_object_mut().unwrap().remove("api_ca_pem");
        assert!(check(&v).has_warning("W_NO_API_CA"));
    }

    /// Tier 0 names a site's CAs after it (design 13.6).
    #[test]
    fn the_site_is_a_name_tier_0_can_use() {
        for bad in ["", "Dus", "dus.eu", "../dus"] {
            let mut v = good();
            v["site"] = bad.into();
            assert!(check(&v).has_error("E_SITE_NAME"), "{bad:?}");
        }
    }
}
