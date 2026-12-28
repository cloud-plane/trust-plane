// SPDX-License-Identifier: Apache-2.0
//! The global Tier 0 custody document (design 4.1.3, 4.1.1): who holds a share
//! of which offline CA. One document for the whole root of trust, because the
//! root is global, the optional admin CA is per env and the transport CA per site.
//!
//! Each person is defined once in the `custodians` pool; CA records reference
//! them by name with their own PIV object, threshold and holder subset, so the
//! same people can serve several CAs without the definitions drifting.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    Env, MAX_COMMON_NAME, MIN_CA_THRESHOLD, Report, SiteName, check_fingerprint,
    looks_armored_public_key, pki_spire_cn, valid_piv_object,
};

/// A person in the Tier 0 pool.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Custodian {
    /// Person name.
    pub name: String,
    /// OpenPGP fingerprint (hex) of the Tier 0 key.
    pub fingerprint: String,
    /// Armored OpenPGP encryption-subkey public key.
    pub public_key_armor: String,
    /// Serial of the custodian's Tier 0 card.
    pub card_serial: String,
}

/// Which CA a share belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaKind {
    /// The global root.
    Root,
    /// A site's transport CA.
    Transport(Env, SiteName),
    /// An env's optional admin CA.
    Admin(Env),
}

impl CaKind {
    /// The CA's label: `root`, `prod-site-a-transport`, `prod-admin`, ... It
    /// names the CA's directory, its share's tag, its audit entries and its
    /// certificate's common name.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Root => "root".to_owned(),
            Self::Transport(env, site) => format!("{}-{site}-transport", env.name()),
            Self::Admin(env) => format!("{}-admin", env.name()),
        }
    }

    /// The CA with `label`, the inverse of [`Self::label`].
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        if label == "root" {
            return Some(Self::Root);
        }
        let (env, rest) = label.split_once('-')?;
        let env = env.parse().ok()?;
        if rest == "admin" {
            return Some(Self::Admin(env));
        }
        let site = rest.strip_suffix("-transport")?.parse().ok()?;
        Some(Self::Transport(env, site))
    }

    /// The env the CA belongs to; the root belongs to none.
    #[must_use]
    pub fn env(self) -> Option<Env> {
        match self {
            Self::Root => None,
            Self::Transport(env, _) | Self::Admin(env) => Some(env),
        }
    }
}

/// One holder of one CA: a pool member. Their card carries this CA's share in
/// the object [`Tier0Manifest::ca_object`] names, unless the entry overrides it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Holder {
    /// Name of a `custodians` entry.
    pub name: String,
    /// Use this PIV data object instead of the derived one, for a card that
    /// already holds something there: `5f0000`..`5fffff` without `5fc1xx` and
    /// `5fffxx`, the ids the card itself uses.
    #[serde(default)]
    pub piv_object: Option<String>,
}

/// How hard the holder's decryption key makes a physical touch (the OpenPGP
/// applet's user-interaction flag, design assumption A18).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Touch {
    /// No touch needed.
    #[default]
    Off,
    /// A touch for every decryption.
    On,
    /// Like `on`, and the setting cannot be changed on the card.
    Fixed,
}

/// What a share card must be set to before the tool sends it a PIN or a share.
///
/// The OpenPGP applet always asks for the PIN to decrypt, so there is no
/// switch for it; the PIN part of the policy is how many tries must be left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardPolicy {
    /// Minimum touch setting of the decryption key.
    #[serde(default)]
    pub touch: Touch,
    /// PIN tries that must remain (1 to 3; a card at 0 is blocked).
    #[serde(default = "default_min_pin_retries")]
    pub min_pin_retries: u8,
}

fn default_min_pin_retries() -> u8 {
    1
}

impl Default for CardPolicy {
    /// What `dev` and `stage` get when the document says nothing.
    fn default() -> Self {
        Self {
            touch: Touch::Off,
            min_pin_retries: default_min_pin_retries(),
        }
    }
}

/// One offline CA's split.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaRecord {
    /// Shares needed to reconstruct.
    pub threshold: u8,
    /// Optional ceremony passphrase layer (design 4.1).
    #[serde(default)]
    pub passphrase_layer: bool,
    /// Holders, one share each.
    pub holders: Vec<Holder>,
    /// Card policy of the **root** (required there). The transport and admin
    /// CAs take theirs from their env; setting it on them is an error.
    #[serde(default)]
    pub card_policy: Option<CardPolicy>,
}

/// The CAs of one environment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvCas {
    /// Admin CA: the optional next hardening (design 12.9). The baseline pins
    /// self-signed operator certificates and holds no such key.
    #[serde(default)]
    pub admin: Option<CaRecord>,
    /// Card policy for this env's CAs. Required for `prod`; `dev` and `stage`
    /// default to [`CardPolicy::default`].
    #[serde(default)]
    pub card_policy: Option<CardPolicy>,
    /// The env's sites, each a SPIFFE trust domain (design 13.1).
    #[serde(default)]
    pub sites: BTreeMap<SiteName, SiteCas>,
}

/// What Tier 0 keeps for one site.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCas {
    /// The SPIFFE trust domain: what the site's `pki-spire` intermediate may
    /// certify, pinned with the document, never taken from a signing ticket.
    pub trust_domain: String,
    /// The PIV data object each holder's card carries the transport CA's share
    /// in. Sites are open-ended, so it cannot be derived from the CA.
    #[serde(default)]
    pub piv_object: Option<String>,
    /// Bao transport CA (required; its absence is a validation error so the
    /// finding is reported with the others).
    #[serde(default)]
    pub transport: Option<CaRecord>,
    /// Every name the transport CA may certify. Absent, the root signs no
    /// transport CA of that site.
    #[serde(default)]
    pub transport_names: Option<TransportNames>,
}

/// The names and addresses of the Tier 1 nodes: the limits of the transport CA.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportNames {
    /// Every DNS name it may certify (each with its subdomains).
    pub dns_names: Vec<String>,
    /// Every address it may certify, as `address/prefix`. None: no address.
    #[serde(default)]
    pub ip_ranges: Vec<String>,
}

/// `address/prefix` with no bit set below the prefix.
pub fn parse_ip_range(range: &str) -> Option<(std::net::IpAddr, u8)> {
    let (address, prefix) = range.split_once('/')?;
    let address: std::net::IpAddr = address.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let (bits, width): (u128, u32) = match address {
        std::net::IpAddr::V4(a) => (u128::from(a.to_bits()), 32),
        std::net::IpAddr::V6(a) => (a.to_bits(), 128),
    };
    let host = width.checked_sub(u32::from(prefix))?;
    let low = 1u128.checked_shl(host).map_or(u128::MAX, |b| b - 1);
    (bits & low == 0).then_some((address, prefix))
}

/// A person allowed in both tiers, with a reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlapException {
    /// Person name.
    pub name: String,
    /// Why (design 10 item 7).
    pub reason: String,
}

/// The Tier 0 document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier0Manifest {
    /// Name of the root of trust.
    pub root_of_trust: String,
    /// The pool of Tier 0 people.
    pub custodians: Vec<Custodian>,
    /// The global 10-year root.
    pub root: CaRecord,
    /// Per-env CAs.
    pub envs: BTreeMap<Env, EnvCas>,
    /// Allowed overlaps with Tier 1.
    #[serde(default)]
    pub overlap_exceptions: Vec<OverlapException>,
    /// Extra name parts of the CA certificates' subjects (the root and the
    /// env CAs). Absent, a subject is the common name alone.
    #[serde(default)]
    pub ca_names: CaNames,
}

/// The name parts, besides the common name, of a CA certificate's subject:
/// `C=<country>, O=<organization>, OU=<unit>, CN=<root_of_trust> <label> CA`.
/// The common name stays derived from `root_of_trust` and the CA's label.
/// Changing these after a CA exists makes `ca sign` refuse that CA's
/// certificate (its subject no longer matches), so they are fixed at the root
/// ceremony and pinned with the document's hash like the rest of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaNames {
    /// `O`: the organization the CAs belong to.
    #[serde(default)]
    pub organization: Option<String>,
    /// `OU`: the unit that runs them. Needs an organization.
    #[serde(default)]
    pub unit: Option<String>,
    /// `C`: the ISO 3166 alpha-2 country code, two upper-case letters.
    #[serde(default)]
    pub country: Option<String>,
}

/// No name parts: the common name alone.
pub static NO_CA_NAMES: CaNames = CaNames {
    organization: None,
    unit: None,
    country: None,
};

/// The longest value of `O` and `OU` (X.520 `ub-organization-name`).
pub const MAX_NAME_PART: usize = 64;

/// Why a name part cannot go into a subject, or `None` when it can. Characters
/// that would need escaping in a distinguished name are refused, not escaped.
#[must_use]
pub fn name_part_problem(value: &str) -> Option<&'static str> {
    if value.trim().is_empty() {
        Some("is empty")
    } else if value != value.trim() {
        Some("has leading or trailing space")
    } else if value.chars().count() > MAX_NAME_PART {
        Some("is longer than 64 characters")
    } else if value
        .chars()
        .any(|c| c.is_control() || ",+=\"\\<>;#".contains(c))
    {
        Some("has a control character or one of , + = \" \\ < > ; #")
    } else {
        None
    }
}

impl CaNames {
    /// The country as a code, when it is one: two upper-case ASCII letters.
    #[must_use]
    pub fn country_is_valid(value: &str) -> bool {
        value.len() == 2 && value.bytes().all(|b| b.is_ascii_uppercase())
    }
}

impl Tier0Manifest {
    /// The CAs of `env`, if the document has that env.
    #[must_use]
    pub fn env(&self, env: Env) -> Option<&EnvCas> {
        self.envs.get(&env)
    }

    /// The card policy of the root CA.
    #[must_use]
    pub fn root_policy(&self) -> CardPolicy {
        self.root.card_policy.unwrap_or_default()
    }

    /// The card policy of `env`'s CAs, or `None` if the document has no such env.
    #[must_use]
    pub fn env_policy(&self, env: Env) -> Option<CardPolicy> {
        self.envs
            .get(&env)
            .map(|cas| cas.card_policy.unwrap_or_default())
    }

    /// The site `name` of `env`, if the document has it.
    #[must_use]
    pub fn site(&self, env: Env, name: SiteName) -> Option<&SiteCas> {
        self.env(env)?.sites.get(&name)
    }

    /// The roster entry of `ca`, if the document defines that CA.
    #[must_use]
    pub fn ca(&self, ca: CaKind) -> Option<&CaRecord> {
        match ca {
            CaKind::Root => Some(&self.root),
            CaKind::Transport(env, site) => self.site(env, site)?.transport.as_ref(),
            CaKind::Admin(env) => self.env(env)?.admin.as_ref(),
        }
    }

    /// The PIV data object that carries `ca`'s share on **every** holder's
    /// card. It depends on the CA alone, so a card holds one object per CA the
    /// holder serves, two CAs never meet in one object, and `ca sign` knows
    /// where to look without asking the roster per holder. These are PIV's
    /// retired key management certificate objects, which `YubiKeys` and other
    /// cards both store. The root's (`5fc10d`) and the admin CAs' (`5fc111`
    /// dev, `5fc112` stage, `5fc113` prod) are fixed; a site declares its
    /// transport CA's.
    #[must_use]
    pub fn ca_object(&self, ca: CaKind) -> Option<&str> {
        match ca {
            CaKind::Root => Some("5fc10d"),
            CaKind::Admin(Env::Dev) => Some("5fc111"),
            CaKind::Admin(Env::Stage) => Some("5fc112"),
            CaKind::Admin(Env::Prod) => Some("5fc113"),
            CaKind::Transport(env, site) => self.site(env, site)?.piv_object.as_deref(),
        }
    }

    /// The PIV data object `holder`'s card carries `ca`'s share in.
    #[must_use]
    pub fn holder_object<'a>(&'a self, holder: &'a Holder, ca: CaKind) -> Option<&'a str> {
        holder.piv_object.as_deref().or_else(|| self.ca_object(ca))
    }

    /// Every CA the document defines, root first.
    #[must_use]
    pub fn cas(&self) -> Vec<(CaKind, &CaRecord)> {
        let mut out = vec![(CaKind::Root, &self.root)];
        for (&env, cas) in &self.envs {
            let transports = cas.sites.keys().map(|&s| CaKind::Transport(env, s));
            out.extend(
                transports
                    .chain([CaKind::Admin(env)])
                    .filter_map(|ca| Some((ca, self.ca(ca)?))),
            );
        }
        out
    }

    /// Every CA record with its label, root first.
    fn records(&self) -> Vec<(String, CaKind, &CaRecord)> {
        self.cas()
            .into_iter()
            .map(|(ca, record)| (ca.label(), ca, record))
            .collect()
    }
}

/// Parse the Tier 0 document from JSON.
///
/// # Errors
/// On malformed JSON or unknown fields.
pub fn parse(json: &str) -> Result<Tier0Manifest, serde_json::Error> {
    serde_json::from_str(json)
}

/// Validate the whole document (every env, not only the one a run selects).
#[must_use]
pub fn validate(m: &Tier0Manifest) -> Report {
    let mut r = Report::default();
    if !is_root_name(&m.root_of_trust) {
        r.err(
            "E_NAME",
            format!(
                "tier 0 root_of_trust {:?}: 1 to {MAX_ROOT_NAME} of A-Z a-z 0-9 . _ -, not \
                 starting with '.' (it names files and certificates)",
                m.root_of_trust
            ),
        );
    }
    validate_pool(m, &mut r);
    validate_envs(m, &mut r);
    validate_policies(m, &mut r);
    validate_records(m, &mut r);
    validate_exceptions(m, &mut r);
    validate_ca_names(&m.ca_names, &mut r);
    validate_sites(m, &mut r);
    r
}

/// The longest `root_of_trust` accepted.
pub const MAX_ROOT_NAME: usize = 40;

/// Whether `name` can be a `root_of_trust`: it becomes part of audit file
/// names and of every CA's common name (at most 64 characters).
#[must_use]
pub fn is_root_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ROOT_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A lower-case DNS name: no wildcard, no empty label, not an address.
#[must_use]
pub fn is_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Each site's trust domain is a DNS name used by no other site, its share
/// object is declared, and its transport limits name something: an empty or odd
/// constraint would limit less than it reads.
fn validate_sites(m: &Tier0Manifest, r: &mut Report) {
    let mut domains = BTreeSet::new();
    for (env, cas) in &m.envs {
        for (site, s) in &cas.sites {
            let at = format!("tier 0 envs.{}.sites.{site}", env.name());
            // the longest name made from the site
            let cn = pki_spire_cn(&m.root_of_trust, *env, site.as_str());
            if cn.len() > MAX_COMMON_NAME {
                r.err(
                    "E_SITE_NAME",
                    format!("{at}: {cn:?} is over {MAX_COMMON_NAME} characters; shorten root_of_trust or the site"),
                );
            }
            if !is_dns_name(&s.trust_domain) {
                r.err(
                    "E_TRUST_DOMAIN",
                    format!(
                        "{at}.trust_domain: {:?} is not a lower-case DNS name",
                        s.trust_domain
                    ),
                );
            } else if !domains.insert(s.trust_domain.as_str()) {
                r.err(
                    "E_TRUST_DOMAIN",
                    format!("{at}: trust domain {} is used twice", s.trust_domain),
                );
            }
            if s.piv_object.is_none() {
                r.err("E_PIV_OBJECT", format!("{at}.piv_object is missing"));
            }
            if let Some(t) = &s.transport_names {
                validate_transport_names(&format!("{at}.transport_names"), t, r);
            }
        }
    }
}

fn validate_transport_names(at: &str, t: &TransportNames, r: &mut Report) {
    if t.dns_names.is_empty() {
        r.err("E_TRANSPORT_NAMES", format!("{at}.dns_names is empty"));
    }
    for name in t.dns_names.iter().filter(|n| !is_dns_name(n)) {
        r.err(
            "E_TRANSPORT_NAMES",
            format!("{at}: {name:?} is not a lower-case DNS name"),
        );
    }
    for range in t.ip_ranges.iter().filter(|s| parse_ip_range(s).is_none()) {
        r.err(
            "E_TRANSPORT_NAMES",
            format!("{at}: {range:?} is not an address/prefix range"),
        );
    }
}

/// The name parts: each fits a distinguished name, the country is a code, a
/// unit has an organization to belong to.
fn validate_ca_names(n: &CaNames, r: &mut Report) {
    for (field, value) in [("organization", &n.organization), ("unit", &n.unit)] {
        if let Some(why) = value.as_deref().and_then(name_part_problem) {
            r.err("E_CA_NAMES", format!("tier 0 ca_names.{field} {why}"));
        }
    }
    if let Some(c) = &n.country {
        if !CaNames::country_is_valid(c) {
            r.err(
                "E_CA_NAMES",
                format!("tier 0 ca_names.country {c:?} is not two upper-case letters (ISO 3166)"),
            );
        }
    }
    if n.unit.is_some() && n.organization.is_none() {
        r.err(
            "E_CA_NAMES",
            "tier 0 ca_names.unit needs ca_names.organization".into(),
        );
    }
}

fn validate_pool(m: &Tier0Manifest, r: &mut Report) {
    let mut names = BTreeSet::new();
    let mut fps = BTreeSet::new();
    let mut serials = BTreeSet::new();
    for c in &m.custodians {
        if c.name.trim().is_empty() {
            r.err("E_NAME", "tier 0: a custodian has an empty name".into());
        } else if !names.insert(c.name.clone()) {
            r.err(
                "E_DUP_CUSTODIAN",
                format!("tier 0: custodian {} defined twice", c.name),
            );
        }
        // written without spaces: it is compared as written with what gpg prints
        if c.fingerprint.contains(char::is_whitespace) {
            r.err(
                "E_FINGERPRINT",
                format!("tier 0 {}: the fingerprint has spaces in it", c.name),
            );
        }
        if let Some(fp) = check_fingerprint(r, &format!("tier 0 {}", c.name), &c.fingerprint) {
            if !fps.insert(fp) {
                r.err(
                    "E_DUP_CUSTODIAN",
                    format!("tier 0: duplicate fingerprint ({})", c.name),
                );
            }
        }
        if c.card_serial.trim().is_empty() {
            r.err(
                "E_CARD_SERIAL",
                format!("tier 0 {}: empty card serial", c.name),
            );
        } else if !serials.insert(c.card_serial.clone()) {
            r.err(
                "E_DUP_CUSTODIAN",
                format!("tier 0: card serial {} used twice", c.card_serial),
            );
        }
        if !looks_armored_public_key(&c.public_key_armor) {
            r.err(
                "E_PUBKEY",
                format!(
                    "tier 0 {}: public key is not an armored OpenPGP key",
                    c.name
                ),
            );
        }
    }
}

fn validate_envs(m: &Tier0Manifest, r: &mut Report) {
    if m.envs.is_empty() {
        r.err("E_ENV_SET", "tier 0: no env is defined".into());
    }
    for (env, cas) in &m.envs {
        if cas.sites.is_empty() {
            r.err("E_SITE_SET", format!("tier 0 {env:?}: no site is defined"));
        }
        for (site, s) in &cas.sites {
            if s.transport.is_none() {
                r.err(
                    "E_SITE_TRANSPORT",
                    format!("tier 0 {env:?} {site}: the transport CA is missing"),
                );
            }
        }
    }
}

/// The card policies: the root and prod must declare one with a touch
/// requirement, every value is in range, and env CAs do not carry their own.
fn validate_policies(m: &Tier0Manifest, r: &mut Report) {
    fn range(r: &mut Report, label: &str, p: &CardPolicy) {
        if !(1..=3).contains(&p.min_pin_retries) {
            r.err(
                "E_CARD_POLICY",
                format!(
                    "{label}: min_pin_retries {} is not between 1 and 3",
                    p.min_pin_retries
                ),
            );
        }
    }
    fn demand_touch(r: &mut Report, label: &str, p: Option<&CardPolicy>) {
        match p {
            None => r.err(
                "E_CARD_POLICY",
                format!("{label}: card_policy is required (touch `on` or `fixed`)"),
            ),
            Some(p) if p.touch == Touch::Off => r.err(
                "E_CARD_POLICY",
                format!("{label}: touch `off` is not allowed here, use `on` or `fixed`"),
            ),
            Some(_) => {}
        }
    }
    demand_touch(r, "tier 0 root", m.root.card_policy.as_ref());
    if let Some(p) = &m.root.card_policy {
        range(r, "tier 0 root", p);
    }
    for (env, cas) in &m.envs {
        let label = format!("tier 0 {env:?}").to_ascii_lowercase();
        if *env == Env::Prod {
            demand_touch(r, &label, cas.card_policy.as_ref());
        }
        if let Some(p) = &cas.card_policy {
            range(r, &label, p);
        }
        let transports = cas.sites.values().map(|s| ("transport", &s.transport));
        for (kind, rec) in transports.chain([("admin", &cas.admin)]) {
            if rec.as_ref().is_some_and(|rec| rec.card_policy.is_some()) {
                r.err(
                    "E_CARD_POLICY",
                    format!("{label} {kind}: set card_policy on the env, not on the CA"),
                );
            }
        }
    }
}

fn validate_records(m: &Tier0Manifest, r: &mut Report) {
    let pool: BTreeSet<&str> = m.custodians.iter().map(|c| c.name.as_str()).collect();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    // PIV objects per custodian: one object holds one CA's share.
    let mut objects: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (label, kind, rec) in m.records() {
        let label = format!("tier 0 {label}");
        if rec.threshold < MIN_CA_THRESHOLD {
            r.err(
                "E_THRESHOLD_LOW",
                format!(
                    "{label}: threshold {} is below {MIN_CA_THRESHOLD}",
                    rec.threshold
                ),
            );
        }
        if usize::from(rec.threshold) > rec.holders.len() {
            r.err(
                "E_THRESHOLD_HIGH",
                format!(
                    "{label}: threshold {} exceeds {} holders",
                    rec.threshold,
                    rec.holders.len()
                ),
            );
        } else if usize::from(rec.threshold) == rec.holders.len() {
            r.warn(
                "W_NO_SPARE",
                format!("{label}: no spare holder; the first lost card loses the CA"),
            );
        }
        if label != "tier 0 root" {
            if m.root.threshold < rec.threshold {
                r.err(
                    "E_ROOT_BELOW_SUB",
                    format!(
                        "root threshold {} is below {label} threshold {}",
                        m.root.threshold, rec.threshold
                    ),
                );
            }
            if !rec.passphrase_layer {
                r.warn(
                    "W_NO_PASSPHRASE_LAYER",
                    format!("{label}: low-threshold CA without the passphrase layer (recommended)"),
                );
            }
        }
        let mut seen = BTreeSet::new();
        for h in &rec.holders {
            if !pool.contains(h.name.as_str()) {
                r.err(
                    "E_UNKNOWN_HOLDER",
                    format!("{label}: holder {} is not in the custodians pool", h.name),
                );
                continue;
            }
            used.insert(h.name.as_str());
            if !seen.insert(h.name.as_str()) {
                r.err(
                    "E_DUP_HOLDER",
                    format!("{label}: holder {} listed twice", h.name),
                );
            }
            // a site without one has its own finding
            let Some(object) = m.holder_object(h, kind) else {
                continue;
            };
            if !valid_piv_object(object) {
                r.err(
                    "E_PIV_OBJECT",
                    format!(
                        "{label} {}: `{object}` is not an id in 5f0000..5fffff outside 5fffxx and 5fc1xx (5fc10d..5fc120 excepted)",
                        h.name
                    ),
                );
            } else if !objects
                .entry(h.name.as_str())
                .or_default()
                .insert(object.to_ascii_lowercase())
            {
                r.err(
                    "E_PIV_OBJECT",
                    format!(
                        "{}: PIV object {object} reused for another CA on the same card",
                        h.name
                    ),
                );
            }
        }
    }
    for c in &m.custodians {
        if !used.contains(c.name.as_str()) {
            r.warn(
                "W_UNUSED_CUSTODIAN",
                format!("tier 0: custodian {} holds no CA share", c.name),
            );
        }
    }
}

fn validate_exceptions(m: &Tier0Manifest, r: &mut Report) {
    for e in &m.overlap_exceptions {
        if e.reason.trim().is_empty() {
            r.err(
                "E_EXCEPTION_REASON",
                format!("overlap exception for {} has no reason", e.name),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARMOR: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

    fn custodian(i: u32) -> serde_json::Value {
        serde_json::json!({
            "name": format!("t0-{i}"), "fingerprint": format!("{:040X}", 0x1000 + i),
            "public_key_armor": ARMOR, "card_serial": format!("T0-{i}")
        })
    }

    fn ca(threshold: u8, n: u32, passphrase: bool) -> serde_json::Value {
        serde_json::json!({
            "threshold": threshold, "passphrase_layer": passphrase,
            "holders": (1..=n).map(|i| serde_json::json!({
                "name": format!("t0-{i}")
            })).collect::<Vec<_>>()
        })
    }

    /// A root record carries the policy the root is required to declare.
    fn root(mut record: serde_json::Value) -> serde_json::Value {
        record["card_policy"] = serde_json::json!({ "touch": "fixed", "min_pin_retries": 3 });
        record
    }

    fn site(domain: &str, object: &str) -> serde_json::Value {
        serde_json::json!({
            "trust_domain": domain, "piv_object": object, "transport": ca(3, 8, true)
        })
    }

    pub(crate) fn good() -> serde_json::Value {
        serde_json::json!({
            "root_of_trust": "example",
            "custodians": (1..=8).map(custodian).collect::<Vec<_>>(),
            "root": root(ca(5, 8, false)),
            "envs": {
                "prod": {
                    "card_policy": { "touch": "on", "min_pin_retries": 3 },
                    "admin": ca(3, 8, true),
                    "sites": {
                        "site-a": site("site-a.prod.test", "5fc10e"),
                        "site-b": site("site-b.prod.test", "5fc10f")
                    }
                },
                "stage": { "sites": { "site-a": site("site-a.stage.test", "5fc110") } }
            }
        })
    }

    fn name(s: &str) -> SiteName {
        s.parse().unwrap()
    }

    fn check(v: &serde_json::Value) -> Report {
        validate(&parse(&v.to_string()).unwrap())
    }

    #[test]
    fn good_document_has_no_findings() {
        let r = check(&good());
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let mut v = good();
        v["surprise"] = true.into();
        assert!(parse(&v.to_string()).is_err());
        let mut v = good();
        v["custodians"][0]["piv_object"] = "5f0001".into();
        assert!(parse(&v.to_string()).is_err(), "the object is per CA");
    }

    #[test]
    fn the_admin_ca_is_optional_but_a_site_and_its_transport_are_not() {
        let mut v = good();
        v["envs"]["prod"].as_object_mut().unwrap().remove("admin");
        assert!(check(&v).ok());
        let mut v = good();
        v["envs"]["stage"]["sites"]["site-a"]
            .as_object_mut()
            .unwrap()
            .remove("transport");
        assert!(check(&v).has_error("E_SITE_TRANSPORT"));
        let mut v = good();
        v["envs"]["stage"]["sites"] = serde_json::json!({});
        assert!(check(&v).has_error("E_SITE_SET"));
        let mut v = good();
        v["envs"] = serde_json::json!({});
        assert!(check(&v).has_error("E_ENV_SET"));
    }

    #[test]
    fn a_site_name_is_a_short_dns_label() {
        for good in ["a", "site-a", "eu1", "abcdefghijklmnopqrstuvwx"] {
            assert_eq!(name(good).as_str(), good);
        }
        for bad in [
            "",
            "-a",
            "a-",
            "A",
            "a.b",
            "a_b",
            "a/b",
            "abcdefghijklmnopqrstuvwxy",
        ] {
            assert!(bad.parse::<SiteName>().is_err(), "{bad:?}");
        }
        let mut v = good();
        v["envs"]["stage"]["sites"] = serde_json::json!({ "../x": site("x.test", "5fc110") });
        assert!(parse(&v.to_string()).is_err());
    }

    #[test]
    fn a_trust_domain_is_a_dns_name_used_once() {
        for bad in [
            "",
            "*.prod.test",
            "spiffe://prod.test",
            "10.0.0.1",
            "a_b.test",
        ] {
            let mut v = good();
            v["envs"]["prod"]["sites"]["site-a"]["trust_domain"] = bad.into();
            assert!(check(&v).has_error("E_TRUST_DOMAIN"), "{bad:?}");
        }
        // also across envs
        let mut v = good();
        v["envs"]["stage"]["sites"]["site-a"]["trust_domain"] = "site-a.prod.test".into();
        assert!(check(&v).has_error("E_TRUST_DOMAIN"));
    }

    #[test]
    fn a_site_declares_the_object_its_transport_shares_go_in() {
        let mut v = good();
        v["envs"]["stage"]["sites"]["site-a"]
            .as_object_mut()
            .unwrap()
            .remove("piv_object");
        assert!(check(&v).has_error("E_PIV_OBJECT"));
        // two sites on one card must not meet in one object
        let mut v = good();
        v["envs"]["prod"]["sites"]["site-b"]["piv_object"] = "5fc10e".into();
        assert!(check(&v).has_error("E_PIV_OBJECT"));
    }

    #[test]
    fn every_certificate_name_of_a_site_fits_a_common_name() {
        // `<root> <env>-<site>-pki-spire CA` is the longest
        let mut v = good();
        v["root_of_trust"] = "r".repeat(40).into();
        assert!(check(&v).has_error("E_SITE_NAME"));
        v["root_of_trust"] = "r".repeat(30).into();
        assert!(!check(&v).has_error("E_SITE_NAME"));
    }

    #[test]
    fn a_ca_label_names_its_env_and_site() {
        let ca = CaKind::Transport(Env::Prod, name("site-a"));
        assert_eq!(ca.label(), "prod-site-a-transport");
        assert_eq!(CaKind::from_label("prod-site-a-transport"), Some(ca));
        // a site may be called what a kind is called
        for label in ["dev-admin-transport", "dev-transport-transport"] {
            assert_eq!(CaKind::from_label(label).unwrap().label(), label);
        }
        assert_eq!(
            CaKind::from_label("dev-admin"),
            Some(CaKind::Admin(Env::Dev))
        );
        for bad in [
            "prod-transport",
            "prod--transport",
            "prod-site-a-admin",
            "qa-a-transport",
        ] {
            assert_eq!(CaKind::from_label(bad), None, "{bad}");
        }
    }

    #[test]
    fn pool_identities_are_unique_and_well_formed() {
        let mut v = good();
        v["custodians"][1]["name"] = "t0-1".into();
        assert!(check(&v).has_error("E_DUP_CUSTODIAN"));
        let mut v = good();
        v["custodians"][1]["fingerprint"] = v["custodians"][0]["fingerprint"].clone();
        assert!(check(&v).has_error("E_DUP_CUSTODIAN"));
        let mut v = good();
        v["custodians"][1]["card_serial"] = "T0-1".into();
        assert!(check(&v).has_error("E_DUP_CUSTODIAN"));
        let mut v = good();
        v["custodians"][0]["fingerprint"] = "PLACEHOLDER-1".into();
        assert!(check(&v).has_error("E_FINGERPRINT"));
        let mut v = good();
        v["custodians"][0]["public_key_armor"] = "nope".into();
        assert!(check(&v).has_error("E_PUBKEY"));
        let mut v = good();
        v["custodians"][0]["card_serial"] = " ".into();
        assert!(check(&v).has_error("E_CARD_SERIAL"));
    }

    #[test]
    fn holders_must_come_from_the_pool_once() {
        let mut v = good();
        v["root"]["holders"][0]["name"] = "ghost".into();
        assert!(check(&v).has_error("E_UNKNOWN_HOLDER"));
        let mut v = good();
        v["root"]["holders"][1]["name"] = "t0-1".into();
        assert!(check(&v).has_error("E_DUP_HOLDER"));
    }

    #[test]
    fn an_unused_custodian_is_a_warning() {
        let mut v = good();
        v["custodians"].as_array_mut().unwrap().push(custodian(9));
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.has_warning("W_UNUSED_CUSTODIAN"));
    }

    #[test]
    fn thresholds() {
        let mut v = good();
        v["envs"]["prod"]["sites"]["site-a"]["transport"]["threshold"] = 2.into();
        #[cfg(not(feature = "dev"))]
        assert!(check(&v).has_error("E_THRESHOLD_LOW"));
        let mut v = good();
        v["root"]["threshold"] = 9.into();
        assert!(check(&v).has_error("E_THRESHOLD_HIGH"));
        let mut v = good();
        v["root"]["threshold"] = 3.into();
        v["envs"]["stage"]["sites"]["site-a"]["transport"]["threshold"] = 4.into();
        assert!(check(&v).has_error("E_ROOT_BELOW_SUB"));
    }

    #[test]
    fn spare_and_passphrase_warnings() {
        let mut v = good();
        v["root"] = root(ca(8, 8, false));
        v["envs"]["stage"]["sites"]["site-a"]["transport"]["passphrase_layer"] = false.into();
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
        assert!(r.has_warning("W_NO_SPARE"));
        assert!(r.has_warning("W_NO_PASSPHRASE_LAYER"));
    }

    #[test]
    fn the_root_and_admin_objects_are_fixed() {
        let m = parse(&good().to_string()).unwrap();
        // PIV's retired certificate objects, which every supported card stores
        assert_eq!(m.ca_object(CaKind::Root), Some("5fc10d"));
        for (env, object) in [
            (Env::Dev, "5fc111"),
            (Env::Stage, "5fc112"),
            (Env::Prod, "5fc113"),
        ] {
            assert_eq!(m.ca_object(CaKind::Admin(env)), Some(object));
        }
        assert_eq!(
            m.ca_object(CaKind::Transport(Env::Prod, name("site-b"))),
            Some("5fc10f")
        );
        assert_eq!(
            m.ca_object(CaKind::Transport(Env::Prod, name("nowhere"))),
            None
        );
    }

    #[test]
    fn an_override_must_be_in_range_and_not_meet_another_ca() {
        for reserved in [
            "5fc105", "5FC102", "5fc10c", "5fc121", "5fff01", "5fffff", "5e0001",
        ] {
            let mut r = good();
            r["root"]["holders"][0]["piv_object"] = reserved.into();
            assert!(check(&r).has_error("E_PIV_OBJECT"), "{reserved}");
        }
        // t0-1 holds the root and prod's transport: the root moved onto the
        // transport's derived object collides on that card
        let mut v = good();
        v["root"]["holders"][0]["piv_object"] = "5fc10e".into();
        assert!(check(&v).has_error("E_PIV_OBJECT"));
        // the retired certificate objects, the only free ones on some cards
        for retired in ["5fc10d", "5FC120"] {
            let mut v = good();
            v["root"]["holders"][0]["piv_object"] = retired.into();
            assert!(check(&v).ok(), "{retired}");
        }
        // an override elsewhere is allowed
        let mut v = good();
        v["root"]["holders"][0]["piv_object"] = "5f0001".into();
        assert!(check(&v).ok());
    }

    #[test]
    fn a_broken_env_fails_a_run_for_another_env() {
        // The whole document is judged, not the selected env alone.
        let mut v = good();
        v["envs"]["stage"]["sites"]["site-a"]["transport"]["threshold"] = 9.into();
        let m = parse(&v.to_string()).unwrap();
        assert!(m.env(Env::Prod).is_some());
        assert!(validate(&m).has_error("E_THRESHOLD_HIGH"));
    }

    #[test]
    fn an_exception_needs_a_reason() {
        let mut v = good();
        v["overlap_exceptions"] = serde_json::json!([{"name": "t0-1", "reason": " "}]);
        assert!(check(&v).has_error("E_EXCEPTION_REASON"));
    }

    #[test]
    fn the_root_and_prod_must_declare_a_card_policy_with_touch() {
        let mut v = good();
        v["root"].as_object_mut().unwrap().remove("card_policy");
        assert!(check(&v).has_error("E_CARD_POLICY"), "root without one");
        let mut v = good();
        v["root"]["card_policy"]["touch"] = "off".into();
        assert!(check(&v).has_error("E_CARD_POLICY"), "root with touch off");
        let mut v = good();
        v["envs"]["prod"]
            .as_object_mut()
            .unwrap()
            .remove("card_policy");
        assert!(check(&v).has_error("E_CARD_POLICY"), "prod without one");
        let mut v = good();
        v["envs"]["prod"]["card_policy"]["touch"] = "off".into();
        assert!(check(&v).has_error("E_CARD_POLICY"), "prod with touch off");
        // `on` and `fixed` both satisfy the requirement
        for touch in ["on", "fixed"] {
            let mut v = good();
            v["envs"]["prod"]["card_policy"]["touch"] = touch.into();
            assert!(check(&v).ok(), "{touch}");
        }
    }

    #[test]
    fn stage_and_dev_may_say_nothing_and_get_the_default() {
        let m = parse(&good().to_string()).unwrap();
        assert!(m.envs[&Env::Stage].card_policy.is_none());
        let p = m.env_policy(Env::Stage).unwrap();
        assert_eq!(p, CardPolicy::default());
        assert_eq!((p.touch, p.min_pin_retries), (Touch::Off, 1));
        assert_eq!(m.env_policy(Env::Dev), None, "no such env");
        assert_eq!(m.root_policy().touch, Touch::Fixed);
        assert_eq!(m.env_policy(Env::Prod).unwrap().min_pin_retries, 3);
        // an explicit weaker setting is fine outside prod
        let mut v = good();
        v["envs"]["stage"]["card_policy"] = serde_json::json!({ "touch": "off" });
        assert!(check(&v).ok());
    }

    #[test]
    fn pin_retries_are_between_one_and_three() {
        for bad in [0u8, 4, 255] {
            let mut v = good();
            v["envs"]["prod"]["card_policy"]["min_pin_retries"] = bad.into();
            assert!(check(&v).has_error("E_CARD_POLICY"), "prod {bad}");
            let mut v = good();
            v["root"]["card_policy"]["min_pin_retries"] = bad.into();
            assert!(check(&v).has_error("E_CARD_POLICY"), "root {bad}");
            let mut v = good();
            v["envs"]["stage"]["card_policy"] = serde_json::json!({ "min_pin_retries": bad });
            assert!(check(&v).has_error("E_CARD_POLICY"), "stage {bad}");
        }
        for ok in [1u8, 2, 3] {
            let mut v = good();
            v["envs"]["prod"]["card_policy"]["min_pin_retries"] = ok.into();
            assert!(check(&v).ok(), "{ok}");
        }
    }

    #[test]
    fn a_ca_record_in_an_env_cannot_carry_its_own_policy() {
        let mut v = good();
        v["envs"]["prod"]["sites"]["site-a"]["transport"]["card_policy"] =
            serde_json::json!({ "touch": "off" });
        let r = check(&v);
        assert!(r.has_error("E_CARD_POLICY"), "{:?}", r.errors);
        let mut v = good();
        v["envs"]["prod"]["admin"]["card_policy"] = serde_json::json!({ "touch": "fixed" });
        assert!(check(&v).has_error("E_CARD_POLICY"));
    }

    #[test]
    fn policy_values_are_strict() {
        for bad in [
            serde_json::json!({ "touch": "cached" }),
            serde_json::json!({ "touch": "ON" }),
            serde_json::json!({ "touch": true }),
            serde_json::json!({ "pin": "off" }),
            serde_json::json!({ "min_pin_retries": "3" }),
        ] {
            let mut v = good();
            v["envs"]["stage"]["card_policy"] = bad.clone();
            assert!(parse(&v.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn ca_names_are_optional_and_good_ones_pass() {
        assert!(check(&good()).ok());
        let mut v = good();
        v["ca_names"] = serde_json::json!({
            "organization": "Example Corp", "unit": "Platform Security", "country": "DE"
        });
        let r = check(&v);
        assert!(r.ok(), "{:?}", r.errors);
        let mut v = good();
        v["ca_names"] = serde_json::json!({ "organization": "Example Corp" });
        assert!(check(&v).ok(), "organization alone");
        v["ca_names"] = serde_json::json!({ "country": "DE" });
        assert!(check(&v).ok(), "country alone");
    }

    #[test]
    fn bad_ca_names_are_refused() {
        for bad in [
            serde_json::json!({ "organization": "" }),
            serde_json::json!({ "organization": " Example" }),
            serde_json::json!({ "organization": "Example, Inc" }),
            serde_json::json!({ "organization": "Ex=ample" }),
            serde_json::json!({ "organization": "Ex\u{0}ample" }),
            serde_json::json!({ "organization": "x".repeat(65) }),
            serde_json::json!({ "organization": "Example", "unit": "a;b" }),
            serde_json::json!({ "organization": "Example", "country": "de" }),
            serde_json::json!({ "organization": "Example", "country": "DEU" }),
            serde_json::json!({ "organization": "Example", "country": "D" }),
            serde_json::json!({ "unit": "Platform" }),
        ] {
            let mut v = good();
            v["ca_names"] = bad.clone();
            assert!(check(&v).has_error("E_CA_NAMES"), "{bad}");
        }
        let mut v = good();
        v["ca_names"] = serde_json::json!({ "organisation": "Example" });
        assert!(parse(&v.to_string()).is_err(), "a misspelt key is refused");
    }

    #[test]
    fn touch_levels_are_ordered() {
        assert!(Touch::Off < Touch::On && Touch::On < Touch::Fixed);
    }
}
