// SPDX-License-Identifier: Apache-2.0
//! What may be signed (design 4.1, 4.3, 12.7, 12.10): the whole policy of a
//! ticket, a CA certificate and a CA record, as pure functions of the pinned
//! document.
//!
//! `ca sign` asks before any card is touched and `verify` asks again of what
//! it finds in the tree, through the same functions, so the two cannot drift.
//! Nothing here touches a file, a card or a key.

use std::net::IpAddr;

use der::DateTime;
use serde::Deserialize;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::Env;
use trust_ops_core::roster::tier0::{CaKind, CaNames, Tier0Manifest, parse_ip_range};

use super::record::{BUILD, CaRecordFile};
use super::x509::{self, Constraints, CsrInfo, Profile, Spec};

/// Placeholder ceiling for every profile until the certificate TTL decision
/// (design 10, open item 10) is made.
pub const MAX_TTL_DAYS: u32 = 365;

/// Most subject alternative names one node certificate may carry.
pub const MAX_SANS: usize = 16;

/// The longest ticket id accepted.
const MAX_ID: usize = 64;

/// The ticket that authorises one certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    /// Names the output and the audit entry.
    pub id: String,
    /// The CA that signs, by label (`root`, `dev-transport`, ...).
    pub ca: String,
    /// Environment of the run.
    pub env: String,
    /// sha256 of the request file as given to `--csr`.
    pub csr_sha256: String,
    /// `sub-ca`, `node`, `operator` or `bao-intermediate`.
    pub profile: String,
    /// Subject common name; the request must carry exactly this.
    pub subject_cn: String,
    /// Subject alternative names (node profile only).
    #[serde(default)]
    pub san: Vec<String>,
    /// Validity in days.
    pub ttl_days: u32,
    /// For a `sub-ca` ticket: the label of the CA the certificate is for
    /// (`<env>-transport`, `<env>-admin`). Its request is in `ca/<for_ca>/`
    /// and the certificate is installed there. Not allowed otherwise.
    #[serde(default)]
    pub for_ca: Option<String>,
    /// For a `bao-intermediate` ticket: `pki-infra` or `pki-spire`. What the
    /// certificate may certify comes from the manifest. Not allowed otherwise.
    #[serde(default)]
    pub mount: Option<String>,
}

impl Ticket {
    /// Parse the JSON.
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| e.to_string())
    }
}

/// A certificate that may be issued: everything about it, settled.
#[derive(Debug)]
pub struct Plan {
    /// The CA that signs.
    pub signer: CaKind,
    /// What the certificate is for, with its constraints or names.
    pub spec: Spec,
    /// The CA this certificate is installed as, for a sub-CA's.
    pub for_ca: Option<CaKind>,
    /// Days of validity.
    pub ttl_days: u32,
    /// The request: subject and key, its signature verified.
    pub csr: CsrInfo,
}

/// A holder of one CA's share, resolved against the custodian pool.
#[derive(Debug, Clone, Copy)]
pub struct Holder<'a> {
    /// Custodian name.
    pub name: &'a str,
    /// OpenPGP fingerprint.
    pub fingerprint: &'a str,
    /// Armored public key.
    pub armor: &'a str,
    /// Card serial.
    pub serial: &'a str,
    /// PIV object holding this CA's share (derived from the CA, unless the
    /// roster overrides it).
    pub piv_object: &'a str,
}

/// Whether `name` can be a file or directory name.
#[must_use]
pub fn file_safe(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The holders of `ca`, in roster order.
pub fn holders(t0: &Tier0Manifest, ca: CaKind) -> Result<Vec<Holder<'_>>, String> {
    let record = t0
        .ca(ca)
        .ok_or_else(|| format!("the manifest defines no {} CA", ca.label()))?;
    record
        .holders
        .iter()
        .map(|h| {
            let c = t0
                .custodians
                .iter()
                .find(|c| c.name == h.name)
                .ok_or_else(|| format!("holder {} is not a custodian", h.name))?;
            if !file_safe(&h.name) {
                return Err(format!(
                    "holder name {:?} cannot be used as a file name",
                    h.name
                ));
            }
            Ok(Holder {
                name: &h.name,
                fingerprint: &c.fingerprint,
                armor: &c.public_key_armor,
                serial: &c.card_serial,
                piv_object: h.piv_object_for(ca),
            })
        })
        .collect()
}

/// The common name of the root CA certificate. A dev build marks it "(DEV)",
/// and each build accepts exactly the name it makes, so a root made by a dev
/// build, with its lowered floor and software or degraded cards, is refused by
/// the shipped binary and cannot pass as a prod root.
#[must_use]
pub fn root_cn(root_of_trust: &str) -> String {
    if cfg!(feature = "dev") {
        format!("{root_of_trust} Root CA (DEV)")
    } else {
        format!("{root_of_trust} Root CA")
    }
}

/// The common name of the certificate of `ca`.
#[must_use]
pub fn ca_cn(root_of_trust: &str, ca: CaKind) -> String {
    match ca {
        CaKind::Root => root_cn(root_of_trust),
        other => format!("{root_of_trust} {} CA", other.label()),
    }
}

/// The CA certificate must be a CA that can sign, carry the name `ca init`
/// gave this CA, and, for the root, be signed by its own key. Whether a
/// transport or admin CA's is signed by the root is
/// [`x509::verify_signed_by`], with the root's certificate.
pub fn check_ca_cert(
    der: &[u8],
    names: &CaNames,
    root_of_trust: &str,
    ca: CaKind,
) -> Result<x509::IssuerCert, String> {
    let issuer = x509::parse_issuer_cert(der).map_err(|e| e.to_string())?;
    let expected = x509::ca_subject(names, &ca_cn(root_of_trust, ca)).map_err(|e| e.to_string())?;
    if issuer.subject != expected {
        return Err(format!(
            "the certificate's subject is {}, not {expected} (the manifest's name and ca_names)",
            issuer.subject
        ));
    }
    if ca == CaKind::Root {
        x509::verify_self_signed(der).map_err(|e| e.to_string())?;
    }
    Ok(issuer)
}

/// The record must be the one the pinned document describes.
pub fn check_record(record: &CaRecordFile, t0: &Tier0Manifest, ca: CaKind) -> Result<(), String> {
    let label = ca.label();
    if record.ca != label {
        return Err(format!("the record is for {}, not {label}", record.ca));
    }
    // the root belongs to no env
    let env = ca.env().map_or("root", Env::name);
    if record.env != env {
        return Err(format!("the record is for env {}, not {env}", record.env));
    }
    if record.build != BUILD {
        return Err(format!(
            "the record was made by a {} build; this is a {BUILD} build",
            record.build
        ));
    }
    if record.curve != "P-384" {
        return Err(format!("unsupported curve {}", record.curve));
    }
    let threshold = t0.ca(ca).map(|r| r.threshold);
    if Some(record.threshold) != threshold {
        return Err(format!(
            "the record's threshold {} differs from the roster's {}",
            record.threshold,
            threshold.unwrap_or_default()
        ));
    }
    let holders = holders(t0, ca)?;
    if record.holders.len() != holders.len() {
        return Err("the record's holders differ from the roster's".into());
    }
    for (r, h) in record.holders.iter().zip(&holders) {
        if r.name != h.name
            || r.piv_object != h.piv_object
            || !r.fingerprint.eq_ignore_ascii_case(h.fingerprint)
        {
            return Err(format!(
                "the record's holder {} differs from the roster's",
                r.name
            ));
        }
    }
    Ok(())
}

/// The profiles a CA signs, and no other.
#[must_use]
pub fn profiles_of(ca: CaKind) -> &'static [Profile] {
    match ca {
        CaKind::Root => &[Profile::SubCa, Profile::BaoIntermediate],
        CaKind::Transport(_) => &[Profile::Node],
        CaKind::Admin(_) => &[Profile::Operator],
    }
}

/// The names of `profiles`, for a message.
fn names_of(profiles: &[Profile]) -> String {
    profiles
        .iter()
        .map(|p| p.name())
        .collect::<Vec<_>>()
        .join(" and ")
}

/// Decide what `ticket` has `signer` issue for the request `csr_pem`.
///
/// `run_env` is the env the run was told (`--env`); a root ceremony may give
/// none, and then the ticket names the env of the CA it signs.
pub fn plan(
    t0: &Tier0Manifest,
    signer: CaKind,
    run_env: Option<Env>,
    ticket: &Ticket,
    csr_pem: &str,
) -> Result<Plan, String> {
    let label = signer.label();
    let env = match run_env.or_else(|| signer.env()) {
        Some(env) => env,
        None => ticket
            .env
            .parse()
            .ok()
            .filter(|e| t0.env(*e).is_some())
            .ok_or_else(|| {
                format!(
                    "the ticket names env {:?}, which the manifest does not define",
                    ticket.env
                )
            })?,
    };
    if ticket.ca != label || ticket.env != env.name() || signer.env().is_some_and(|e| e != env) {
        return Err(format!(
            "the ticket is for {} in {}, not {label} in {}",
            ticket.ca,
            ticket.env,
            env.name()
        ));
    }
    if !file_safe(&ticket.id) || ticket.id.len() > MAX_ID {
        return Err(format!(
            "ticket id {:?} cannot be used as a file name (at most {MAX_ID} of A-Z a-z 0-9 . _ -)",
            ticket.id
        ));
    }
    let profile = Profile::parse(&ticket.profile)
        .ok_or_else(|| format!("unknown profile {:?}", ticket.profile))?;
    let signs = profiles_of(signer);
    if !signs.contains(&profile) {
        return Err(format!(
            "{label} signs {} certificates, the ticket asks for {}",
            names_of(signs),
            profile.name()
        ));
    }
    if !ticket
        .csr_sha256
        .eq_ignore_ascii_case(Sha256Hex::of(csr_pem.as_bytes()).as_str())
    {
        return Err("the request is not the one the ticket names (csr_sha256)".into());
    }
    if ticket.ttl_days == 0 || ticket.ttl_days > MAX_TTL_DAYS {
        return Err(format!(
            "ttl_days must be 1..={MAX_TTL_DAYS}, the ticket asks for {}",
            ticket.ttl_days
        ));
    }
    x509::common_name(&ticket.subject_cn).map_err(|e| e.to_string())?;
    let for_ca = for_ca(t0, ticket, profile, env)?;
    if profile != Profile::BaoIntermediate && ticket.mount.is_some() {
        return Err(format!("a {} ticket does not take mount", profile.name()));
    }
    if profile != Profile::Node && !ticket.san.is_empty() {
        return Err(format!(
            "a {} ticket carries no subject alternative names",
            profile.name()
        ));
    }
    let spec = match (profile, for_ca) {
        (Profile::SubCa, Some(for_ca)) => Spec::SubCa(sub_ca_constraints(t0, for_ca)?),
        (Profile::SubCa, None) => return Err("a sub-ca ticket names the CA it is for".into()),
        (Profile::BaoIntermediate, _) => Spec::BaoIntermediate(intermediate(t0, ticket, env)?),
        (Profile::Node, _) => Spec::Node(node_names(ticket)?),
        (Profile::Operator, _) => {
            // OpenSSL holds a dotted CN without a DNS name against the admin
            // CA's DNS constraint, and would refuse the certificate
            if ticket.subject_cn.contains('.') {
                return Err(format!(
                    "an operator's subject_cn has no '.', the ticket says {:?}",
                    ticket.subject_cn
                ));
            }
            Spec::Operator
        }
    };
    let csr_der = x509::pem_decode("CERTIFICATE REQUEST", csr_pem).map_err(|e| e.to_string())?;
    let csr = x509::parse_csr(&csr_der).map_err(|e| e.to_string())?;
    let wanted =
        x509::subject_for(profile, &t0.ca_names, &ticket.subject_cn).map_err(|e| e.to_string())?;
    if csr.subject != wanted.to_string() {
        let hint = match profile {
            Profile::SubCa | Profile::BaoIntermediate => {
                " (a CA's subject carries the manifest's ca_names)"
            }
            Profile::Node | Profile::Operator => "",
        };
        return Err(format!(
            "the request's subject {} is not the ticket's {wanted}{hint}",
            csr.subject
        ));
    }
    Ok(Plan {
        signer,
        spec,
        for_ca,
        ttl_days: ticket.ttl_days,
        csr,
    })
}

/// A sub-CA ticket says which CA of the manifest the certificate is for, and
/// that CA's name is the subject; any other ticket says none.
fn for_ca(
    t0: &Tier0Manifest,
    ticket: &Ticket,
    profile: Profile,
    env: Env,
) -> Result<Option<CaKind>, String> {
    let Some(named) = &ticket.for_ca else {
        return if profile == Profile::SubCa {
            Err("a sub-ca ticket names the CA it is for (for_ca)".into())
        } else {
            Ok(None)
        };
    };
    if profile != Profile::SubCa {
        return Err(format!("a {} ticket does not take for_ca", profile.name()));
    }
    let ca = [CaKind::Transport(env), CaKind::Admin(env)]
        .into_iter()
        .find(|ca| ca.label() == *named && t0.ca(*ca).is_some())
        .ok_or_else(|| {
            format!(
                "for_ca {named:?} is not a transport or admin CA of {} in the manifest",
                env.name()
            )
        })?;
    let cn = ca_cn(&t0.root_of_trust, ca);
    if ticket.subject_cn != cn {
        return Err(format!(
            "the subject of a CA for {named} is {cn:?}, the ticket says {:?}",
            ticket.subject_cn
        ));
    }
    Ok(Some(ca))
}

/// The transport CA takes its limits from the manifest, the admin CA has one.
fn sub_ca_constraints(t0: &Tier0Manifest, ca: CaKind) -> Result<Constraints, String> {
    let CaKind::Transport(env) = ca else {
        return Ok(Constraints::Admin);
    };
    let names = t0
        .env(env)
        .and_then(|cas| cas.transport_names.as_ref())
        .ok_or_else(|| format!("the manifest has no envs.{}.transport_names", env.name()))?;
    let ranges = names
        .ip_ranges
        .iter()
        .map(|r| parse_ip_range(r).ok_or_else(|| format!("{r:?} is not an address range")))
        .collect::<Result<_, _>>()?;
    Ok(Constraints::Transport(names.dns_names.clone(), ranges))
}

/// What the manifest lets the intermediate the ticket names certify; its
/// subject follows from the mount.
fn intermediate(t0: &Tier0Manifest, ticket: &Ticket, env: Env) -> Result<Constraints, String> {
    let mount = ticket
        .mount
        .as_deref()
        .ok_or("a bao-intermediate ticket names the mount it is for")?;
    let limits = t0.env(env).and_then(|cas| cas.intermediates.as_ref());
    let found = match mount {
        "pki-infra" => limits
            .and_then(|i| i.pki_infra.as_ref())
            .map(|i| Constraints::Infra(i.dns_names.clone())),
        "pki-spire" => limits
            .and_then(|i| i.pki_spire.as_ref())
            .map(|i| Constraints::Spire(i.trust_domain.clone())),
        _ => {
            return Err(format!(
                "{mount:?} is not an intermediate: pki-infra or pki-spire"
            ));
        }
    };
    let env = env.name();
    let found =
        found.ok_or_else(|| format!("the manifest has no envs.{env}.intermediates.{mount}"))?;
    let cn = format!("{} {env}-{mount} CA", t0.root_of_trust);
    if ticket.subject_cn != cn {
        return Err(format!(
            "the subject of this intermediate is {cn:?}, the ticket says {:?}",
            ticket.subject_cn
        ));
    }
    Ok(found)
}

/// A node ticket's subject alternative names.
fn node_names(ticket: &Ticket) -> Result<Vec<String>, String> {
    if ticket.san.is_empty() || ticket.san.len() > MAX_SANS {
        return Err(format!(
            "a node ticket needs 1..={MAX_SANS} subject alternative names"
        ));
    }
    for s in &ticket.san {
        x509::general_name(s).map_err(|e| e.to_string())?;
    }
    Ok(ticket.san.clone())
}

/// `unix` seconds as `2027-01-15T12:00:00Z`.
fn date(unix: u64) -> String {
    DateTime::from_unix_duration(std::time::Duration::from_secs(unix))
        .map_or_else(|_| format!("{unix} s"), |d: DateTime| d.to_string())
}

/// The address range, as `address/prefix`.
fn range(r: &(IpAddr, u8)) -> String {
    format!("{}/{}", r.0, r.1)
}

/// What the quorum is asked to authorise, one fact per line, for the screen
/// before the first PIN.
#[must_use]
pub fn describe(plan: &Plan, ticket: &Ticket, not_before: u64) -> Vec<String> {
    let mut lines = vec![
        format!("signer       {}", plan.signer.label()),
        format!("ticket       {}", ticket.id),
        format!("profile      {}", plan.spec.profile().name()),
        format!("subject      {}", plan.csr.subject),
        format!(
            "request key  sha256 {}",
            Sha256Hex::of(&plan.csr.point).as_str()
        ),
        format!(
            "valid        {} to {} ({} days)",
            date(not_before),
            date(not_before + u64::from(plan.ttl_days) * 86_400),
            plan.ttl_days
        ),
    ];
    match &plan.spec {
        Spec::Node(names) => lines.push(format!("names        {}", names.join(", "))),
        Spec::Operator => lines.push("usage        client authentication only".into()),
        Spec::SubCa(c) | Spec::BaoIntermediate(c) => {
            let may = match c {
                Constraints::Infra(dns) => format!("DNS {}", dns.join(", ")),
                Constraints::Spire(domain) => format!("SPIFFE trust domain {domain}"),
                Constraints::Transport(dns, ranges) => format!(
                    "DNS {}; addresses {}",
                    dns.join(", "),
                    if ranges.is_empty() {
                        "none".to_owned()
                    } else {
                        ranges.iter().map(range).collect::<Vec<_>>().join(", ")
                    }
                ),
                Constraints::Admin => "client names only, no network name".to_owned(),
            };
            lines.push("kind         a CA certificate".into());
            lines.push(format!("may certify  {may}"));
        }
    }
    if let Some(ca) = plan.for_ca {
        lines.push(format!("installed as ca/{}/ca.crt.pem", ca.label()));
    }
    lines
}

#[cfg(test)]
mod tests;
