// SPDX-License-Identifier: Apache-2.0
//! The inventory manifest and roster validation (design 12.5).
//!
//! Public data only. Two disjoint sets: the Tier 0 custodians per offline CA
//! and the Tier 1 operators (unseal custodians and admins). `validate` collects
//! every finding instead of stopping at the first, and the tool fails closed
//! when any error remains.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

/// Deployment environment (design 12.6: degraded mode is refused in prod).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Env {
    /// Production.
    Prod,
    /// Staging.
    Stage,
    /// Development.
    Dev,
}

/// The offline CAs (design 12.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaName {
    /// 10-year root.
    Root,
    /// Bao transport CA.
    Transport,
    /// Admin CA.
    Admin,
}

/// Minimum threshold for any offline CA (no pair collusion).
pub const MIN_CA_THRESHOLD: u8 = 3;
/// Minimum unseal threshold for the OpenBao seal custodians.
pub const MIN_UNSEAL_THRESHOLD: u8 = 2;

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

/// A Tier 0 custodian for one CA.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    /// Person name.
    pub name: String,
    /// OpenPGP fingerprint (hex) of the Tier 0 key.
    pub fingerprint: String,
    /// Armored OpenPGP encryption-subkey public key.
    pub public_key_armor: String,
    /// PIV data object id on the card, `5f0000`..`5fffff`.
    pub piv_object: String,
    /// Serial of the custodian's Tier 0 card.
    pub card_serial: String,
}

/// One offline CA's split.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaRecord {
    /// Which CA.
    pub ca: CaName,
    /// Shares needed to reconstruct.
    pub threshold: u8,
    /// Optional ceremony passphrase layer (design 4.1).
    #[serde(default)]
    pub passphrase_layer: bool,
    /// Holders, one share each.
    pub holders: Vec<Holder>,
}

/// Tier 0 section.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier0 {
    /// One record per offline CA.
    pub cas: Vec<CaRecord>,
}

/// A person allowed in both tiers, with a reason.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlapException {
    /// Person name.
    pub name: String,
    /// Why (design 10 item 7).
    pub reason: String,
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

/// The manifest the inventory derivation produces (design 12.5).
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
    /// Tier 0 custody.
    pub tier0: Tier0,
    /// Allowed overlaps.
    #[serde(default)]
    pub overlap_exceptions: Vec<OverlapException>,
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

/// A validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable code, e.g. `E_FINGERPRINT`.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
}

/// All findings of one validation.
#[derive(Debug, Default)]
pub struct Report {
    /// Fail-closed findings.
    pub errors: Vec<Finding>,
    /// Advisory findings.
    pub warnings: Vec<Finding>,
}

impl Report {
    fn err(&mut self, code: &'static str, message: String) {
        self.errors.push(Finding { code, message });
    }

    fn warn(&mut self, code: &'static str, message: String) {
        self.warnings.push(Finding { code, message });
    }

    /// True when no error was found.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// True when an error with `code` exists.
    #[must_use]
    pub fn has_error(&self, code: &str) -> bool {
        self.errors.iter().any(|f| f.code == code)
    }

    /// True when a warning with `code` exists.
    #[must_use]
    pub fn has_warning(&self, code: &str) -> bool {
        self.warnings.iter().any(|f| f.code == code)
    }
}

/// Parse a manifest from JSON.
///
/// # Errors
/// On malformed JSON or unknown fields.
pub fn parse(json: &str) -> Result<Manifest, serde_json::Error> {
    serde_json::from_str(json)
}

/// Normalise an OpenPGP fingerprint: 40 hex (v4) or 64 hex (v6), upper-case.
fn normalise_fingerprint(s: &str) -> Option<String> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if (t.len() == 40 || t.len() == 64) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(t.to_ascii_uppercase())
    } else {
        None
    }
}

fn valid_piv_object(s: &str) -> bool {
    s.len() == 6 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s[..2].eq_ignore_ascii_case("5f")
}

fn looks_armored_public_key(s: &str) -> bool {
    s.trim_start()
        .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
}

/// Validate a manifest against the roster rules (design 12.5, 12.10).
#[must_use]
pub fn validate(m: &Manifest) -> Report {
    let mut r = Report::default();
    validate_tier1(m, &mut r);
    validate_tier0(m, &mut r);
    validate_disjoint(m, &mut r);
    validate_misc(m, &mut r);
    r
}

fn check_fingerprint(r: &mut Report, who: &str, fp: &str) -> Option<String> {
    let n = normalise_fingerprint(fp);
    if n.is_none() {
        r.err(
            "E_FINGERPRINT",
            format!("{who}: `{fp}` is not a 40 or 64 hex-digit fingerprint (placeholder?)"),
        );
    }
    n
}

fn validate_tier1(m: &Manifest, r: &mut Report) {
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

fn validate_tier0(m: &Manifest, r: &mut Report) {
    let mut seen = BTreeMap::new();
    for c in &m.tier0.cas {
        if seen.insert(c.ca, c.threshold).is_some() {
            r.err("E_CA_SET", format!("tier 0: CA {:?} listed twice", c.ca));
        }
    }
    // The admin CA is the optional next hardening (design 12.9): the baseline
    // pins self-signed operator certificates and holds no such key.
    for want in [CaName::Root, CaName::Transport] {
        if !seen.contains_key(&want) {
            r.err("E_CA_SET", format!("tier 0: CA {want:?} is missing"));
        }
    }
    let root_threshold = seen.get(&CaName::Root).copied();

    // Per-person consistency across CA records.
    let mut by_name: BTreeMap<&str, (String, String)> = BTreeMap::new();
    let mut objects: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for c in &m.tier0.cas {
        let label = format!("tier 0 {:?}", c.ca);
        if c.threshold < MIN_CA_THRESHOLD {
            r.err(
                "E_THRESHOLD_LOW",
                format!(
                    "{label}: threshold {} is below {MIN_CA_THRESHOLD}",
                    c.threshold
                ),
            );
        }
        if usize::from(c.threshold) > c.holders.len() {
            r.err(
                "E_THRESHOLD_HIGH",
                format!(
                    "{label}: threshold {} exceeds {} holders",
                    c.threshold,
                    c.holders.len()
                ),
            );
        } else if usize::from(c.threshold) == c.holders.len() {
            r.warn(
                "W_NO_SPARE",
                format!("{label}: no spare holder; the first lost card loses the CA"),
            );
        }
        if c.ca != CaName::Root {
            if let Some(rt) = root_threshold {
                if rt < c.threshold {
                    r.err(
                        "E_ROOT_BELOW_SUB",
                        format!(
                            "root threshold {rt} is below {label} threshold {}",
                            c.threshold
                        ),
                    );
                }
            }
            if !c.passphrase_layer {
                r.warn(
                    "W_NO_PASSPHRASE_LAYER",
                    format!("{label}: low-threshold CA without the passphrase layer (recommended)"),
                );
            }
        }
        let mut names = BTreeSet::new();
        let mut fps = BTreeSet::new();
        let mut serials = BTreeSet::new();
        for h in &c.holders {
            if !names.insert(h.name.clone()) {
                r.err(
                    "E_DUPLICATE",
                    format!("{label}: duplicate holder {}", h.name),
                );
            }
            let fp = check_fingerprint(r, &format!("{label} {}", h.name), &h.fingerprint);
            if let Some(fp) = &fp {
                if !fps.insert(fp.clone()) {
                    r.err(
                        "E_DUPLICATE",
                        format!("{label}: duplicate fingerprint ({})", h.name),
                    );
                }
            }
            if h.card_serial.trim().is_empty() {
                r.err(
                    "E_CARD_SERIAL",
                    format!("{label} {}: empty card serial", h.name),
                );
            } else if !serials.insert(h.card_serial.clone()) {
                r.err(
                    "E_DUPLICATE",
                    format!("{label}: card serial {} used twice", h.card_serial),
                );
            }
            if !valid_piv_object(&h.piv_object) {
                r.err(
                    "E_PIV_OBJECT",
                    format!(
                        "{label} {}: `{}` is not an id in 5f0000..5fffff",
                        h.name, h.piv_object
                    ),
                );
            } else if !objects
                .entry(h.name.clone())
                .or_default()
                .insert(h.piv_object.to_ascii_lowercase())
            {
                r.err(
                    "E_PIV_OBJECT",
                    format!(
                        "{}: PIV object {} reused for another CA on the same card",
                        h.name, h.piv_object
                    ),
                );
            }
            if !looks_armored_public_key(&h.public_key_armor) {
                r.err(
                    "E_PUBKEY",
                    format!(
                        "{label} {}: public key is not an armored OpenPGP key",
                        h.name
                    ),
                );
            }
            if let Some(fp) = fp {
                match by_name.get(h.name.as_str()) {
                    Some((pf, ps)) if *pf != fp || *ps != h.card_serial => r.err(
                        "E_INCONSISTENT",
                        format!(
                            "{}: fingerprint or card serial differs between CA records",
                            h.name
                        ),
                    ),
                    Some(_) => {}
                    None => {
                        by_name.insert(h.name.as_str(), (fp, h.card_serial.clone()));
                    }
                }
            }
        }
    }
}

fn validate_disjoint(m: &Manifest, r: &mut Report) {
    // Tier 0 identities (consistent across CAs, see validate_tier0).
    let mut t0_names = BTreeSet::new();
    let mut t0_fps = BTreeSet::new();
    let mut t0_serials = BTreeSet::new();
    for h in m.tier0.cas.iter().flat_map(|c| c.holders.iter()) {
        t0_names.insert(h.name.clone());
        if let Some(fp) = normalise_fingerprint(&h.fingerprint) {
            t0_fps.insert(fp);
        }
        t0_serials.insert(h.card_serial.clone());
    }
    let mut exceptions: BTreeMap<&str, bool> = BTreeMap::new();
    for e in &m.overlap_exceptions {
        if e.reason.trim().is_empty() {
            r.err(
                "E_EXCEPTION_REASON",
                format!("overlap exception for {} has no reason", e.name),
            );
        }
        exceptions.insert(e.name.as_str(), false);
    }
    for o in &m.operators {
        if t0_names.contains(&o.name) {
            if let Some(used) = exceptions.get_mut(o.name.as_str()) {
                *used = true;
                r.warn(
                    "W_OVERLAP_EXCEPTION",
                    format!(
                        "{} is in both tiers by exception (two cards required)",
                        o.name
                    ),
                );
            } else {
                r.err(
                    "E_OVERLAP",
                    format!("{} is in both the Tier 0 and Tier 1 sets", o.name),
                );
            }
        }
        // A shared key or card is never allowed, exception or not.
        if let Some(fp) = normalise_fingerprint(&o.fingerprint) {
            if t0_fps.contains(&fp) {
                r.err(
                    "E_OVERLAP_KEY",
                    format!("{}: one OpenPGP key serves both tiers", o.name),
                );
            }
        }
        if t0_serials.contains(&o.card_serial) {
            r.err(
                "E_OVERLAP_CARD",
                format!("{}: one physical card serves both tiers", o.name),
            );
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
}

fn validate_misc(m: &Manifest, r: &mut Report) {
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

    fn holder(i: u32, obj: &str) -> serde_json::Value {
        serde_json::json!({
            "name": format!("t0-{i}"), "fingerprint": fp(0x1000 + i),
            "public_key_armor": ARMOR, "piv_object": obj,
            "card_serial": format!("T0-{i}")
        })
    }

    fn ca(name: &str, threshold: u8, n: u32, obj: &str, passphrase: bool) -> serde_json::Value {
        serde_json::json!({
            "ca": name, "threshold": threshold, "passphrase_layer": passphrase,
            "holders": (1..=n).map(|i| holder(i, obj)).collect::<Vec<_>>()
        })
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
            "tier0": { "cas": [
                ca("root", 5, 8, "5f0001", false),
                ca("transport", 3, 8, "5f0002", true),
                ca("admin", 3, 8, "5f0003", true)
            ]},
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
    fn thresholds() {
        let mut v = good();
        v["tier0"]["cas"][1]["threshold"] = 2.into();
        assert!(check(&v).has_error("E_THRESHOLD_LOW"));

        let mut v = good();
        v["tier0"]["cas"][0]["threshold"] = 9.into();
        assert!(check(&v).has_error("E_THRESHOLD_HIGH"));

        let mut v = good();
        v["tier0"]["cas"][0]["threshold"] = 3.into();
        v["tier0"]["cas"][1]["threshold"] = 4.into();
        assert!(check(&v).has_error("E_ROOT_BELOW_SUB"));

        let mut v = good();
        v["threshold"] = 1.into();
        assert!(check(&v).has_error("E_UNSEAL_THRESHOLD"));
        v["threshold"] = 4.into();
        assert!(check(&v).has_error("E_UNSEAL_THRESHOLD"));
    }

    #[test]
    fn spare_and_passphrase_warnings() {
        let mut v = good();
        v["tier0"]["cas"][0] = ca("root", 8, 8, "5f0001", false);
        v["tier0"]["cas"][1]["passphrase_layer"] = false.into();
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.has_warning("W_NO_SPARE"));
        assert!(r.has_warning("W_NO_PASSPHRASE_LAYER"));
    }

    #[test]
    fn ca_set_must_be_complete() {
        let mut v = good();
        v["tier0"]["cas"].as_array_mut().unwrap().remove(1);
        assert!(check(&v).has_error("E_CA_SET"));
    }

    #[test]
    fn the_admin_ca_is_optional() {
        let mut v = good();
        v["tier0"]["cas"].as_array_mut().unwrap().pop();
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
    }

    #[test]
    fn tiers_must_be_disjoint() {
        let mut v = good();
        v["operators"][0]["name"] = "t0-1".into();
        assert!(check(&v).has_error("E_OVERLAP"));

        let mut v = good();
        v["operators"][0]["fingerprint"] = fp(0x1001).into();
        assert!(check(&v).has_error("E_OVERLAP_KEY"));

        let mut v = good();
        v["operators"][0]["card_serial"] = "T0-1".into();
        assert!(check(&v).has_error("E_OVERLAP_CARD"));
    }

    #[test]
    fn exception_allows_a_person_but_never_a_shared_card_or_key() {
        let mut v = good();
        v["operators"][0]["name"] = "t0-1".into();
        v["overlap_exceptions"] = serde_json::json!([{"name": "t0-1", "reason": "team of 9"}]);
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.has_warning("W_OVERLAP_EXCEPTION"));

        v["operators"][0]["card_serial"] = "T0-1".into();
        assert!(check(&v).has_error("E_OVERLAP_CARD"));

        let mut v = good();
        v["overlap_exceptions"] = serde_json::json!([{"name": "nobody", "reason": "x"}]);
        assert!(check(&v).has_warning("W_EXCEPTION_UNUSED"));

        v["overlap_exceptions"] = serde_json::json!([{"name": "nobody", "reason": " "}]);
        assert!(check(&v).has_error("E_EXCEPTION_REASON"));
    }

    #[test]
    fn piv_objects_must_be_in_range_and_not_reused_across_cas() {
        let mut v = good();
        v["tier0"]["cas"][0]["holders"][0]["piv_object"] = "5e0001".into();
        assert!(check(&v).has_error("E_PIV_OBJECT"));

        let mut v = good();
        v["tier0"]["cas"][1] = ca("transport", 3, 8, "5f0001", true);
        assert!(check(&v).has_error("E_PIV_OBJECT"));
    }

    #[test]
    fn a_person_must_be_consistent_across_ca_records() {
        let mut v = good();
        v["tier0"]["cas"][1]["holders"][0]["fingerprint"] = fp(0x9999).into();
        assert!(check(&v).has_error("E_INCONSISTENT"));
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
}
