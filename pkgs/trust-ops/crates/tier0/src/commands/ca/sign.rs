// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 ca sign` (design 4.1, 12.7, 12.10).
//!
//! Reconstruct one CA's key from a quorum of cards and sign one certificate
//! for one ticket. Everything that can be checked without the key is checked
//! first: the record against the pinned document, the ticket against the
//! request, the request's proof of possession, the CA certificate against the
//! recorded key, and every present card's artifact against the record. Only
//! then are shares decrypted, and the reconstructed key is compared with the
//! recorded public key before it signs anything. The certificate is built from
//! the ticket and the profile; what the request asks for is ignored.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use serde::Deserialize;
use trust_ops_core::audit::{Action, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::Env;
use trust_ops_core::roster::tier0::{
    CaKind, CaNames, CaRecord, CardPolicy, Tier0Manifest, parse_ip_range,
};
use trust_ops_core::shamir::{self, Share};

use super::super::audit_log::now_ms;
use super::super::session::{Input, Session, SessionArgs, load};
use super::common::{
    Resolved, Which, check_card, create_file, env_name, file_safe, hardware, kind_of, policy_for,
    progress, resolve, scope_of, select,
};
use crate::ca::key::CaKey;
use crate::ca::object;
use crate::ca::path;
use crate::ca::record::CaRecordFile;
use crate::ca::share;
use crate::ca::x509::{self, IssueParams, Profile};
use crate::card::{Card, CardError, CardSet, Wanted};
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Placeholder ceiling for every profile until the certificate TTL decision
/// (design 10, open item 10) is made.
const MAX_TTL_DAYS: u32 = 365;

/// Most subject alternative names one node certificate may carry.
const MAX_SANS: usize = 16;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    session: SessionArgs,
    /// The CA that signs.
    #[arg(long)]
    ca: Which,
    /// The CA's record. Default: `ca/<ca>/ca-record.json` in the ceremony
    /// directory, where `ca init` wrote it.
    #[arg(long)]
    record: Option<PathBuf>,
    /// The CA's own certificate (the root's self-signed one, or the
    /// root-signed one of a transport or admin CA). Default:
    /// `ca/<ca>/ca.crt.pem` in the ceremony directory.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// The PKCS#10 request (PEM) to sign.
    #[arg(long)]
    csr: PathBuf,
    /// The signing ticket (JSON) that authorises this one certificate. The
    /// certificate and its evidence go to `issued/<ticket id>/` in the
    /// ceremony directory, which must not exist.
    #[arg(long)]
    ticket: PathBuf,
}

/// The ticket that authorises one certificate.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    /// Names the output and the audit entry.
    pub(crate) id: String,
    /// The CA that signs, by label (`root`, `dev-transport`, ...).
    pub(crate) ca: String,
    /// Environment of the run.
    pub(crate) env: String,
    /// sha256 of the request file as given to `--csr`.
    pub(crate) csr_sha256: String,
    /// `sub-ca`, `node`, `operator` or `bao-intermediate`.
    pub(crate) profile: String,
    /// Subject common name; the request must carry exactly this.
    pub(crate) subject_cn: String,
    /// Subject alternative names (node profile only).
    #[serde(default)]
    pub(crate) san: Vec<String>,
    /// Validity in days.
    pub(crate) ttl_days: u32,
    /// For a `sub-ca` ticket: the label of the CA the certificate is for
    /// (`<env>-transport`, `<env>-admin`). Its request is in `ca/<for_ca>/`
    /// and the certificate is installed there. Not allowed otherwise.
    #[serde(default)]
    pub(crate) for_ca: Option<String>,
    /// For a `bao-intermediate` ticket: `pki-infra` or `pki-spire`. What the
    /// certificate may certify comes from the manifest. Not allowed otherwise.
    #[serde(default)]
    pub(crate) mount: Option<String>,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let mut cards: Box<dyn CardSet> = Box::new(hardware());
    match execute(args, &LinuxProbe::host(), cards.as_mut(), now_ms() / 1000) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("ca sign refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The profiles a CA signs, and no other.
pub(crate) fn profiles_of(which: Which) -> &'static [Profile] {
    match which {
        Which::Root => &[Profile::SubCa, Profile::BaoIntermediate],
        Which::Transport => &[Profile::Node],
        Which::Admin => &[Profile::Operator],
    }
}

/// The name constraints of what `ticket` asks for: a CA carries some, any
/// other certificate none.
pub(crate) fn ticket_constraints(
    t0: &Tier0Manifest,
    env: &str,
    profile: Profile,
    ticket: &Ticket,
) -> Result<Option<x509::Constraints>, String> {
    match profile {
        Profile::BaoIntermediate => constraints_of(t0, env, ticket.mount.as_deref()).map(Some),
        Profile::SubCa => {
            sub_ca_constraints(t0, env, ticket.for_ca.as_deref().unwrap_or_default()).map(Some)
        }
        Profile::Node | Profile::Operator => Ok(None),
    }
}

/// The transport CA takes its limits from the manifest, the admin CA has one.
fn sub_ca_constraints(
    t0: &Tier0Manifest,
    env: &str,
    for_ca: &str,
) -> Result<x509::Constraints, String> {
    if for_ca.ends_with("-admin") {
        return Ok(x509::Constraints::Admin);
    }
    let names = env
        .parse::<Env>()
        .ok()
        .and_then(|e| t0.env(e))
        .and_then(|cas| cas.transport_names.as_ref())
        .ok_or_else(|| format!("the manifest has no envs.{env}.transport_names"))?;
    let ranges = names
        .ip_ranges
        .iter()
        .map(|r| parse_ip_range(r).ok_or_else(|| format!("{r:?} is not an address range")))
        .collect::<Result<_, _>>()?;
    Ok(x509::Constraints::Transport(
        names.dns_names.clone(),
        ranges,
    ))
}

/// What the manifest lets the intermediate of `mount` in `env` certify.
pub(crate) fn constraints_of(
    t0: &Tier0Manifest,
    env: &str,
    mount: Option<&str>,
) -> Result<x509::Constraints, String> {
    let mount = mount.ok_or("a bao-intermediate ticket names the mount it is for")?;
    let limits = env
        .parse::<Env>()
        .ok()
        .and_then(|e| t0.env(e))
        .and_then(|cas| cas.intermediates.as_ref());
    let found = match mount {
        "pki-infra" => limits
            .and_then(|i| i.pki_infra.as_ref())
            .map(|i| x509::Constraints::Infra(i.dns_names.clone())),
        "pki-spire" => limits
            .and_then(|i| i.pki_spire.as_ref())
            .map(|i| x509::Constraints::Spire(i.trust_domain.clone())),
        _ => {
            return Err(format!(
                "{mount:?} is not an intermediate: pki-infra or pki-spire"
            ));
        }
    };
    found.ok_or_else(|| format!("the manifest has no envs.{env}.intermediates.{mount}"))
}

/// Run `ca sign` against `cards`; the real entry point wraps it with the host probe and the clock.
pub(super) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    let mut session = args
        .session
        .open_scoped("tier0-ca-sign", probe, scope_of(args.ca))?;
    if session.log.is_none() {
        return Err("--actor is required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            error!("{}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            Action::CaSign,
            "roster",
            "the roster is invalid; run `roster validate`",
        ));
    }
    let t0 = session.t0.clone();
    let (label, rec) = select(&t0, args.session.env(), args.ca)?;
    let outcome = sign(args, &t0, &mut session, &label, &rec, cards, now_secs);
    if let Err(e) = &outcome {
        let detail = Detail::new()
            .text("ca", &label)
            .and_then(|d| d.text("reason", &e.replace('\n', " ")))
            .map_err(|x| x.to_string())?;
        session.record(Action::CaSign, &label, Outcome::Failed, detail)?;
    }
    outcome
}

/// An input that was loaded and logged.
struct Loaded {
    /// The signing ticket.
    ticket: Ticket,
    /// The ticket file as read, kept with the certificate.
    ticket_text: String,
    /// The CA record written by `ca init`.
    record: CaRecordFile,
    /// The certificate request, as loaded and hashed.
    csr: Input,
    /// The CA's own certificate, as loaded and hashed.
    cert: Input,
    /// Where the CA's certificate was read from, for messages.
    cert_path: PathBuf,
}

/// Read and hash every input, and record the hashes in the audit log.
fn load_inputs(args: &Args, session: &mut Session, label: &str) -> Result<Loaded, String> {
    let in_tree = |name: &str| session.dir.join("ca").join(label).join(name);
    let record_path = args
        .record
        .clone()
        .unwrap_or_else(|| in_tree("ca-record.json"));
    let cert_path = args
        .ca_cert
        .clone()
        .unwrap_or_else(|| in_tree("ca.crt.pem"));
    let ticket = load(&args.ticket)?;
    let record = load(&record_path)?;
    let csr = load(&args.csr)?;
    let cert = load(&cert_path).map_err(|e| {
        if args.ca_cert.is_none() && !cert_path.exists() && label != "root" {
            format!(
                "{e}\n{label} has no certificate yet: have the root sign its request \
                 (`ca/{label}/ca.csr.pem`) first, with a sub-ca ticket whose for_ca is {label}"
            )
        } else {
            e
        }
    })?;
    for (role, input) in [
        ("ticket", &ticket),
        ("ca-record", &record),
        ("csr", &csr),
        ("ca-certificate", &cert),
    ] {
        let detail = Detail::new()
            .text("role", role)
            .and_then(|d| d.sha256("sha256", &input.sha256))
            .map_err(|e| e.to_string())?;
        session.record(
            Action::FileTransfer,
            &session.target(&input.path),
            Outcome::Ok,
            detail,
        )?;
    }
    Ok(Loaded {
        ticket: serde_json::from_str(&ticket.text)
            .map_err(|e| format!("{} does not parse: {e}", args.ticket.display()))?,
        ticket_text: ticket.text.clone(),
        record: CaRecordFile::parse(&record.text)
            .map_err(|e| format!("{} does not parse: {e}", record_path.display()))?,
        csr,
        cert,
        cert_path,
    })
}

/// The record must be the one the pinned document describes.
pub(crate) fn check_record(
    record: &CaRecordFile,
    t0: &Tier0Manifest,
    rec: &CaRecord,
    label: &str,
    env: &str,
    kind: CaKind,
) -> Result<(), String> {
    if record.ca != label {
        return Err(format!("the record is for {}, not {label}", record.ca));
    }
    if label != "root" && record.env != env {
        return Err(format!("the record is for env {}, not {env}", record.env));
    }
    if record.build != crate::ca::record::BUILD {
        return Err(format!(
            "the record was made by a {} build; this is a {} build",
            record.build,
            crate::ca::record::BUILD
        ));
    }
    if record.curve != "P-384" {
        return Err(format!("unsupported curve {}", record.curve));
    }
    if record.threshold != rec.threshold {
        return Err(format!(
            "the record's threshold {} differs from the roster's {}",
            record.threshold, rec.threshold
        ));
    }
    let holders = resolve(t0, rec, kind)?;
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

/// The CA certificate must be a CA that can sign, carry the name `ca init`
/// gave this CA, and, for the root, be signed by its own key. A transport or
/// admin CA's certificate comes from the root; checking that signature needs
/// the root certificate, which `ca sign` is not given yet (ROADMAP).
pub(crate) fn check_ca_cert(
    der: &[u8],
    names: &CaNames,
    root_of_trust: &str,
    label: &str,
) -> Result<x509::IssuerCert, String> {
    let issuer = x509::parse_issuer_cert(der).map_err(|e| e.to_string())?;
    let cn = if label == "root" {
        super::common::root_cn(root_of_trust)
    } else {
        format!("{root_of_trust} {label} CA")
    };
    let expected = x509::ca_subject(names, &cn).map_err(|e| e.to_string())?;
    if issuer.subject != expected {
        return Err(format!(
            "the certificate's subject is {}, not {expected} (the manifest's name and ca_names)",
            issuer.subject
        ));
    }
    if label == "root" {
        x509::verify_self_signed(der).map_err(|e| e.to_string())?;
    }
    Ok(issuer)
}

/// The ticket must authorise exactly what is asked and what this CA may sign.
fn check_ticket(
    t0: &Tier0Manifest,
    t: &Ticket,
    csr: &Input,
    label: &str,
    env: &str,
    signs: &[Profile],
) -> Result<Profile, String> {
    if t.ca != label || t.env != env {
        return Err(format!(
            "the ticket is for {} in {}, not {label} in {env}",
            t.ca, t.env
        ));
    }
    if !file_safe(&t.id) {
        return Err(format!(
            "ticket id {:?} cannot be used as a file name",
            t.id
        ));
    }
    let profile =
        Profile::parse(&t.profile).ok_or_else(|| format!("unknown profile {:?}", t.profile))?;
    if !signs.contains(&profile) {
        return Err(format!(
            "{label} signs {} certificates, the ticket asks for {}",
            signs
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(" and "),
            profile.name()
        ));
    }
    if !t.csr_sha256.eq_ignore_ascii_case(csr.sha256.as_str()) {
        return Err("the request is not the one the ticket names (csr_sha256)".into());
    }
    if t.ttl_days == 0 || t.ttl_days > MAX_TTL_DAYS {
        return Err(format!(
            "ttl_days must be 1..={MAX_TTL_DAYS}, the ticket asks for {}",
            t.ttl_days
        ));
    }
    x509::common_name(&t.subject_cn).map_err(|e| e.to_string())?;
    check_for_ca(t0, t, profile, env)?;
    check_mount(t0, t, profile, env)?;
    // OpenSSL holds a dotted CN without a DNS name against the admin CA's DNS
    // constraint, and would refuse the certificate
    if profile == Profile::Operator && t.subject_cn.contains('.') {
        return Err(format!(
            "an operator's subject_cn has no '.', the ticket says {:?}",
            t.subject_cn
        ));
    }
    match profile {
        Profile::Node if t.san.is_empty() || t.san.len() > MAX_SANS => Err(format!(
            "a node ticket needs 1..={MAX_SANS} subject alternative names"
        )),
        Profile::SubCa | Profile::Operator | Profile::BaoIntermediate if !t.san.is_empty() => {
            Err(format!(
                "a {} ticket carries no subject alternative names",
                profile.name()
            ))
        }
        _ => Ok(profile),
    }?;
    for s in &t.san {
        x509::general_name(s).map_err(|e| e.to_string())?;
    }
    Ok(profile)
}

/// A sub-CA ticket says which CA of the manifest the certificate is for, and
/// that CA's name is the subject; any other ticket says none.
fn check_for_ca(t0: &Tier0Manifest, t: &Ticket, profile: Profile, env: &str) -> Result<(), String> {
    let Some(for_ca) = &t.for_ca else {
        return if profile == Profile::SubCa {
            Err("a sub-ca ticket names the CA it is for (for_ca)".into())
        } else {
            Ok(())
        };
    };
    if profile != Profile::SubCa {
        return Err(format!("a {} ticket does not take for_ca", profile.name()));
    }
    let env = env
        .parse::<Env>()
        .map_err(|_| format!("{env:?} is not an env"))?;
    let known = [Which::Transport, Which::Admin]
        .into_iter()
        .any(|w| select(t0, env, w).is_ok_and(|(label, _)| label == *for_ca));
    if !known {
        return Err(format!(
            "for_ca {for_ca:?} is not a transport or admin CA of {} in the manifest",
            env_name(env)
        ));
    }
    let cn = format!("{} {for_ca} CA", t0.root_of_trust);
    if t.subject_cn != cn {
        return Err(format!(
            "the subject of a CA for {for_ca} is {cn:?}, the ticket says {:?}",
            t.subject_cn
        ));
    }
    Ok(())
}

/// An intermediate ticket names a mount the manifest has limits for, and the
/// subject follows from it; any other ticket names none.
fn check_mount(t0: &Tier0Manifest, t: &Ticket, profile: Profile, env: &str) -> Result<(), String> {
    if profile != Profile::BaoIntermediate {
        return match t.mount {
            Some(_) => Err(format!("a {} ticket does not take mount", profile.name())),
            None => Ok(()),
        };
    }
    let mount = t.mount.as_deref();
    constraints_of(t0, env, mount)?;
    let cn = format!(
        "{} {env}-{} CA",
        t0.root_of_trust,
        mount.unwrap_or_default()
    );
    if t.subject_cn != cn {
        return Err(format!(
            "the subject of this intermediate is {cn:?}, the ticket says {:?}",
            t.subject_cn
        ));
    }
    Ok(())
}

/// The generation of one CA a quorum must come from.
struct Generation<'a> {
    /// The CA record.
    record: &'a CaRecordFile,
    /// The CA's label (`root`, `dev-transport`, ...).
    label: &'a str,
    /// Id of the share set that must match every share.
    set_id: &'a [u8],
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
    fn combine(&self, shares: Vec<Share>) -> Result<CaKey, String> {
        let scalar = shamir::combine(&shares).map_err(|e| e.to_string())?;
        drop(shares);
        let key = CaKey::from_scalar(scalar.expose()).map_err(|e| e.to_string())?;
        if Sha256Hex::of(key.public_point()).as_str() != self.record.public_key_sha256 {
            return Err("the reconstructed key does not match the recorded public key".into());
        }
        Ok(key)
    }
}

/// What the request, the ticket and the CA certificate add up to, all checked
/// without the key.
struct Vetted {
    /// What the ticket has the CA sign.
    profile: Profile,
    /// An intermediate's name constraints, from the manifest.
    constraints: Option<x509::Constraints>,
    /// The request: subject and key, its signature already verified.
    csr: x509::CsrInfo,
    /// The CA certificate, as far as issuing needs it.
    issuer: x509::IssuerCert,
    /// Id of the share set (decoded from the record).
    set_id: Vec<u8>,
    /// `issued/<ticket id>/`, which does not exist yet.
    dir: PathBuf,
    /// For a CA certificate: `ca/<for_ca>/ca.crt.pem`, which does not exist yet.
    install: Option<PathBuf>,
    /// The root's certificate as PEM, which closes the chain of what a CA below
    /// the root signs; `None` when the root itself signs.
    root_pem: Option<String>,
}

/// Phase 2: everything checkable without the key. The record against the
/// roster, the ticket against the request and this CA, the CA certificate
/// against the record and the clock, and the output file being new.
fn vet(
    args: &Args,
    session_dir: &Path,
    t0: &Tier0Manifest,
    rec: &CaRecord,
    label: &str,
    loaded: &Loaded,
    now_secs: u64,
) -> Result<Vetted, String> {
    // the root belongs to no env: without `--env` the ticket names the env of
    // the CA it signs, which the manifest must define; with it, they must agree
    let env = if label == "root" && args.session.env.is_none() {
        let named = loaded.ticket.env.parse::<Env>().ok();
        if !named.is_some_and(|e| t0.env(e).is_some()) {
            return Err(format!(
                "the ticket names env {:?}, which the manifest does not define",
                loaded.ticket.env
            ));
        }
        loaded.ticket.env.clone()
    } else {
        env_name(args.session.env())
    };
    let signs = profiles_of(args.ca);
    let kind = kind_of(args.session.env(), args.ca);
    check_record(&loaded.record, t0, rec, label, &env, kind)?;
    let profile = check_ticket(t0, &loaded.ticket, &loaded.csr, label, &env, signs)?;
    let constraints = ticket_constraints(t0, &env, profile, &loaded.ticket)?;
    let csr_der = x509::pem_decode("CERTIFICATE REQUEST", &loaded.csr.text)
        .map_err(|e| format!("{}: {e}", args.csr.display()))?;
    let csr = x509::parse_csr(&csr_der).map_err(|e| format!("{}: {e}", args.csr.display()))?;
    let wanted = x509::subject_for(profile, &t0.ca_names, &loaded.ticket.subject_cn)
        .map_err(|e| e.to_string())?;
    if csr.subject != wanted.to_string() {
        return Err(format!(
            "the request's subject {} is not the ticket's {wanted}{}",
            csr.subject,
            if matches!(profile, Profile::SubCa | Profile::BaoIntermediate) {
                " (a CA's subject carries the manifest's ca_names)"
            } else {
                ""
            }
        ));
    }
    let cert_der = x509::pem_decode("CERTIFICATE", &loaded.cert.text)
        .map_err(|e| format!("{}: {e}", loaded.cert_path.display()))?;
    let issuer = check_ca_cert(&cert_der, &t0.ca_names, &t0.root_of_trust, label)
        .map_err(|e| format!("{}: {e}", loaded.cert_path.display()))?;
    if Sha256Hex::of(&issuer.point).as_str() != loaded.record.public_key_sha256 {
        return Err("the CA certificate is not for the recorded CA key".into());
    }
    if let Some(expected) = &loaded.record.certificate_sha256 {
        if Sha256Hex::of(&cert_der).as_str() != expected {
            return Err("the CA certificate is not the one the record names".into());
        }
    }
    if now_secs < issuer.not_before || now_secs >= issuer.not_after {
        return Err("the CA certificate is not valid now".into());
    }
    let dir = session_dir.join("issued").join(&loaded.ticket.id);
    if dir.exists() {
        return Err(format!(
            "issued/{} already exists; a ticket signs once",
            loaded.ticket.id
        ));
    }
    let install = match &loaded.ticket.for_ca {
        Some(for_ca) => Some(check_install(session_dir, for_ca, &csr)?),
        None => None,
    };
    // a chain that stops short of the root is no chain: refuse before any PIN
    let root_pem = if label == "root" {
        None
    } else {
        let path = session_dir.join("ca").join("root").join("ca.crt.pem");
        let pem = std::fs::read_to_string(&path).map_err(|e| {
            format!("ca/root/ca.crt.pem: {e} (the chain of what {label} signs ends in the root)")
        })?;
        x509::pem_decode("CERTIFICATE", &pem).map_err(|e| format!("ca/root/ca.crt.pem: {e}"))?;
        Some(pem)
    };
    let set_id = hex::decode(&loaded.record.set_id)
        .map_err(|_| "the record's set_id is not hex".to_owned())?;
    Ok(Vetted {
        profile,
        constraints,
        csr,
        issuer,
        set_id,
        dir,
        install,
        root_pem,
    })
}

/// The CA a sub-CA certificate is for must exist in the tree (its record
/// and request are there), the request must carry the key the record names,
/// and it must have no certificate yet. Returns where the certificate goes.
fn check_install(dir: &Path, for_ca: &str, csr: &x509::CsrInfo) -> Result<PathBuf, String> {
    if !file_safe(for_ca) {
        return Err(format!("{for_ca:?} cannot be used as a directory name"));
    }
    let home = dir.join("ca").join(for_ca);
    let record = std::fs::read_to_string(home.join("ca-record.json")).map_err(|e| {
        format!("ca/{for_ca}/ca-record.json: {e} (run `ca init` for {for_ca} first)")
    })?;
    let record =
        CaRecordFile::parse(&record).map_err(|e| format!("ca/{for_ca}/ca-record.json: {e}"))?;
    if record.ca != for_ca {
        return Err(format!("the record in ca/{for_ca}/ is for {}", record.ca));
    }
    if Sha256Hex::of(&csr.point).as_str() != record.public_key_sha256 {
        return Err(format!(
            "the request is not for the key of {for_ca} (public_key_sha256 in its record)"
        ));
    }
    let cert = home.join("ca.crt.pem");
    if cert.exists() {
        return Err(format!(
            "ca/{for_ca}/ca.crt.pem already exists; remove it deliberately to replace a CA's \
             certificate"
        ));
    }
    Ok(cert)
}

/// Phase 3: the quorum, one card at a time. Each is read, held to the policy
/// and decrypted while it is in a reader, then handed back. The holders need
/// not be present together, nor in any order.
fn gather_quorum(
    cards: &mut dyn CardSet,
    session: &mut Session,
    generation: &Generation<'_>,
    holders: &[Resolved<'_>],
    policy: &CardPolicy,
) -> Result<Vec<Share>, String> {
    let k = usize::from(generation.record.threshold);
    let mut shares: Vec<Share> = Vec::new();
    let mut used = vec![false; holders.len()];
    while shares.len() < k {
        let left: Vec<usize> = (0..holders.len()).filter(|i| !used[*i]).collect();
        let wanted: Vec<Wanted<'_>> = left.iter().map(|&i| holders[i].wanted()).collect();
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

/// Phase 5: sign the request with the reconstructed key.
fn issue_certificate(
    key: &CaKey,
    vetted: &Vetted,
    ticket: &Ticket,
    names: &CaNames,
    now_secs: u64,
) -> Result<Vec<u8>, String> {
    let mut serial = [0u8; 20];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    serial[0] &= 0x7f;
    x509::issue(
        key,
        &vetted.issuer,
        &IssueParams {
            profile: vetted.profile,
            subject_cn: &ticket.subject_cn,
            names,
            subject_point: &vetted.csr.point,
            sans: &ticket.san,
            constraints: vetted.constraints.as_ref(),
            serial,
            not_before: now_secs,
            days: ticket.ttl_days,
        },
    )
    .map_err(|e| e.to_string())
}

/// The files of one issuance, as written: what each is, where, its hash.
type Issued = Vec<(&'static str, PathBuf, Sha256Hex)>;

/// Write `issued/<ticket id>/`: the certificate, the ticket and the request it
/// answers, and the chain a consumer needs (the certificate, then its issuers).
/// A CA certificate is also installed as `ca/<for_ca>/ca.crt.pem`. Every file
/// is public.
fn write_issued(loaded: &Loaded, vetted: &Vetted, der: &[u8]) -> Result<Issued, String> {
    let cert_pem = x509::pem("CERTIFICATE", der);
    let mut chain = cert_pem.clone();
    for pem in std::iter::once(loaded.cert.text.clone()).chain(vetted.root_pem.clone()) {
        chain.push_str(&pem);
        if !pem.ends_with('\n') {
            chain.push('\n');
        }
    }
    let mut written: Issued = Vec::new();
    for (role, name, text) in [
        ("certificate", "cert.crt.pem", cert_pem.as_str()),
        ("ticket", "ticket.json", loaded.ticket_text.as_str()),
        ("csr", "request.csr.pem", loaded.csr.text.as_str()),
        ("chain", "chain.pem", chain.as_str()),
    ] {
        let path = vetted.dir.join(name);
        create_file(&path, text.as_bytes(), 0o644)?;
        written.push((role, path, Sha256Hex::of(text.as_bytes())));
    }
    if let Some(path) = &vetted.install {
        create_file(path, cert_pem.as_bytes(), 0o644)?;
        written.push((
            "ca-certificate",
            path.clone(),
            Sha256Hex::of(cert_pem.as_bytes()),
        ));
    }
    Ok(written)
}

/// Phase 6: write the certificate with its evidence and audit it. A
/// certificate nobody can find in the log is not kept.
fn publish(
    session: &mut Session,
    label: &str,
    loaded: &Loaded,
    vetted: &Vetted,
    der: &[u8],
) -> Result<(), String> {
    let certificate_sha256 = Sha256Hex::of(der);
    let signed = Detail::new()
        .text("ca", label)
        .and_then(|d| d.text("ticket", &loaded.ticket.id))
        .and_then(|d| d.text("profile", vetted.profile.name()))
        .and_then(|d| d.text("subject_cn", &loaded.ticket.subject_cn))
        .and_then(|d| d.sha256("csr_sha256", &loaded.csr.sha256))
        .and_then(|d| d.sha256("certificate_sha256", &certificate_sha256))
        .and_then(|d| d.number("ttl_days", u64::from(loaded.ticket.ttl_days)))
        .and_then(|d| d.flag("degraded", session.degraded))
        .and_then(|d| match &loaded.ticket.for_ca {
            Some(for_ca) => d.text("for_ca", for_ca),
            None => Ok(d),
        })
        .map_err(|e| e.to_string())?;

    let written = write_issued(loaded, vetted, der);
    let discard = || {
        let _ = std::fs::remove_dir_all(&vetted.dir);
        if let Some(path) = &vetted.install {
            let _ = std::fs::remove_file(path);
        }
    };
    let written = match written {
        Ok(w) => w,
        Err(e) => {
            discard();
            return Err(e);
        }
    };
    let mut logged = Ok(());
    for (role, path, digest) in &written {
        let transfer = Detail::new()
            .text("role", role)
            .and_then(|d| d.sha256("sha256", digest))
            .map_err(|e| e.to_string())?;
        logged = logged.and_then(|()| {
            session.record(
                Action::FileTransfer,
                &session.target(path),
                Outcome::Ok,
                transfer,
            )
        });
    }
    let logged = logged.and_then(|()| session.record(Action::CaSign, label, Outcome::Ok, signed));
    if let Err(e) = logged {
        discard();
        return Err(format!("{e} (the certificate was not kept)"));
    }

    println!(
        "{label}: signed {} certificate {} for {} (sha256 {})",
        vetted.profile.name(),
        loaded.ticket.id,
        loaded.ticket.subject_cn,
        certificate_sha256.as_str()
    );
    println!("certificate: {}", vetted.dir.join("cert.crt.pem").display());
    if let Some(path) = &vetted.install {
        println!("installed as the CA certificate: {}", path.display());
    }
    if let Some((_, p)) = &session.log {
        info!("audit log: {}", p.display());
    }
    Ok(())
}

/// The ceremony: load and vet everything without the key, gather the quorum,
/// reconstruct the key, issue the certificate, publish it. The order is the
/// security property: no PIN is asked before the inputs have passed.
fn sign(
    args: &Args,
    t0: &Tier0Manifest,
    session: &mut Session,
    label: &str,
    rec: &CaRecord,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    if rec.passphrase_layer {
        return Err(format!(
            "{label} sets passphrase_layer, which is not implemented; refusing"
        ));
    }
    progress(&format!("ca sign {label}: loading and checking the inputs"));
    let loaded = load_inputs(args, session, label)?;
    let vetted = vet(args, &session.dir, t0, rec, label, &loaded, now_secs)?;
    // the place is made before any PIN or touch is spent, so a directory that
    // cannot be written stops the ceremony first
    reserve(&vetted.dir)?;
    let outcome = quorum_and_issue(
        args, t0, session, label, rec, cards, now_secs, &loaded, &vetted,
    );
    if outcome.is_err() {
        let _ = std::fs::remove_dir_all(&vetted.dir);
    }
    outcome
}

/// Make `issued/<ticket id>/`, which is new. It is public: 0755.
fn reserve(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir.parent().unwrap_or(dir))
        .and_then(|()| std::fs::DirBuilder::new().mode(0o755).create(dir))
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Phase 3 to 6: the quorum, the key, the certificate, published.
#[allow(clippy::too_many_arguments)]
fn quorum_and_issue(
    args: &Args,
    t0: &Tier0Manifest,
    session: &mut Session,
    label: &str,
    rec: &CaRecord,
    cards: &mut dyn CardSet,
    now_secs: u64,
    loaded: &Loaded,
    vetted: &Vetted,
) -> Result<(), String> {
    let holders = resolve(t0, rec, kind_of(args.session.env(), args.ca))?;
    let policy = policy_for(t0, args.session.env(), args.ca)?;
    progress(&format!(
        "collecting {} of {} shares, one card at a time",
        loaded.record.threshold,
        holders.len()
    ));
    let generation = Generation {
        record: &loaded.record,
        label,
        set_id: &vetted.set_id,
    };
    let shares = gather_quorum(cards, session, &generation, &holders, &policy)?;
    progress("combining the shares and issuing the certificate");
    let key = generation.combine(shares)?;
    if key.public_point() != vetted.issuer.point.as_slice() {
        return Err("the reconstructed key is not the CA certificate's key".into());
    }
    let der = issue_certificate(&key, vetted, &loaded.ticket, &session.t0.ca_names, now_secs)?;
    drop(key);
    // nothing is written that a TLS peer would refuse
    if let Some(root) = &vetted.root_pem {
        let root = x509::pem_decode("CERTIFICATE", root).map_err(|e| e.to_string())?;
        let signer =
            x509::pem_decode("CERTIFICATE", &loaded.cert.text).map_err(|e| e.to_string())?;
        path::validate_leaf(&der, &signer, &root, vetted.profile)?;
    }
    publish(session, label, loaded, vetted, &der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::record::RecordHolder;
    use crate::ca::share::{Header, SET_ID_LEN};
    use crate::card::{CardInfo, CardState, CardTouch, ObjectStore, ShareDecryptor, Wanted};
    use crate::commands::ca::init::tests::{keys, setup};
    use crate::hostcheck::testing::Fake;
    use trust_ops_core::roster::tier0::NO_CA_NAMES;
    use trust_ops_core::secret::Secret;

    /// A card whose decryption yields a fixed plaintext.
    struct Stub(Vec<u8>);

    impl CardInfo for Stub {
        fn serial(&self) -> &str {
            "STUB"
        }
        fn state(&self) -> Result<CardState, CardError> {
            Ok(CardState {
                touch: CardTouch::On,
                pin_retries: 3,
            })
        }
    }

    impl ObjectStore for Stub {
        fn write_object(&mut self, _: &str, _: &[u8]) -> Result<(), CardError> {
            unreachable!()
        }
        fn read_object(&self, _: &str) -> Result<Vec<u8>, CardError> {
            Ok(tag_line())
        }
    }

    impl ShareDecryptor for Stub {
        fn decrypt(&self, _: &[u8]) -> Result<Secret, CardError> {
            Ok(Secret::new(self.0.clone()))
        }
    }

    const SET: [u8; SET_ID_LEN] = [7; SET_ID_LEN];

    /// What a `Stub`'s object holds: the tag of the root's generation `SET`.
    fn tag_line() -> Vec<u8> {
        format!("trust-ops share v1 ca=root set={}\n", hex::encode(SET)).into_bytes()
    }

    /// A card of the quorum, as the tests hand it over.
    struct Present {
        holder: usize,
        card: Box<dyn Card>,
        artifact: Vec<u8>,
    }

    /// What `sign` does per card and then once: every share, then the key.
    fn reconstruct(
        record: &CaRecordFile,
        label: &str,
        set_id: &[u8],
        present: &[Present],
    ) -> Result<CaKey, String> {
        let generation = Generation {
            record,
            label,
            set_id,
        };
        let mut shares = Vec::new();
        for p in present {
            let share = generation.take_share(p.holder, p.card.as_ref(), &p.artifact, &shares)?;
            shares.push(share);
        }
        generation.combine(shares)
    }

    /// A 3-of-4 split of a fresh key, as the cards would hold it after
    /// decryption; `tweak` can alter one share's header.
    fn quorum(tweak: impl Fn(usize, &mut Header)) -> (CaKey, CaRecordFile, Vec<Present>) {
        let key = CaKey::generate().unwrap();
        let shares = shamir::split(&key.scalar().unwrap(), 4, 3).expect("split");
        let record = CaRecordFile {
            ca: "root".into(),
            env: "dev".into(),
            build: crate::ca::record::BUILD.into(),
            set_id: hex::encode(SET),
            curve: "P-384".into(),
            public_key_sha256: Sha256Hex::of(key.public_point()).as_str().to_owned(),
            threshold: 3,
            holders: (1..=4)
                .map(|i| RecordHolder {
                    name: format!("t0-{i}"),
                    fingerprint: "A".repeat(40),
                    piv_object: "5f0001".into(),
                    artifact_sha256: "0".repeat(64),
                })
                .collect(),
            certificate_sha256: None,
        };
        let present = shares
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, s)| {
                let mut h = Header {
                    set_id: SET,
                    ca: "root".into(),
                    threshold: 3,
                    x: s.x,
                };
                tweak(i, &mut h);
                let plain = share::encode(&h, s).unwrap();
                Present {
                    holder: i,
                    card: Box::new(Stub(plain.expose().to_vec())),
                    artifact: Vec::new(),
                }
            })
            .collect();
        (key, record, present)
    }

    #[test]
    fn a_quorum_of_one_generation_rebuilds_the_recorded_key() {
        let (key, record, present) = quorum(|_, _| {});
        let rebuilt = reconstruct(&record, "root", &SET, &present).unwrap();
        assert_eq!(rebuilt.public_point(), key.public_point());
    }

    #[test]
    fn a_share_of_another_generation_is_refused_before_combining() {
        let (_, record, present) = quorum(|i, h| {
            if i == 1 {
                h.set_id = [8; SET_ID_LEN];
            }
        });
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(
            err.contains("t0-2") && err.contains("another generation"),
            "{err}"
        );
    }

    #[test]
    fn a_header_for_another_ca_or_threshold_is_refused() {
        let (_, record, present) = quorum(|i, h| {
            if i == 0 {
                h.ca = "dev-transport".into();
            }
        });
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(err.contains("header does not match"), "{err}");
        let (_, record, present) = quorum(|i, h| {
            if i == 2 {
                h.threshold = 2;
            }
        });
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(err.contains("header does not match"), "{err}");
    }

    #[test]
    fn a_share_presented_twice_is_refused() {
        let (_, record, mut present) = quorum(|_, _| {});
        // card 2 hands over card 1's share
        let first = present[0].card.decrypt(&[]).unwrap();
        present[1].card = Box::new(Stub(first.expose().to_vec()));
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn a_key_that_is_not_the_recorded_one_is_never_returned() {
        let (_, mut record, present) = quorum(|_, _| {});
        record.public_key_sha256 = Sha256Hex::of(b"another key").as_str().to_owned();
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(
            err.contains("does not match the recorded public key"),
            "{err}"
        );
    }

    /// Hands over the cards it was given, one per request, then has no more.
    struct Arriving(Vec<Box<dyn Card>>);

    impl CardSet for Arriving {
        fn open(&mut self, _: &str) -> Result<Box<dyn Card>, CardError> {
            unreachable!()
        }
        fn fetch(&mut self, wanted: &[Wanted<'_>]) -> Result<(usize, Box<dyn Card>), CardError> {
            match self.0.pop() {
                Some(card) => Ok((0, card)),
                None => Err(CardError::NotPresent(wanted[0].serial.to_owned())),
            }
        }
        fn release(&mut self, _: Box<dyn Card>) -> Result<(), CardError> {
            Ok(())
        }
    }

    #[test]
    fn fewer_cards_than_the_quorum_is_refused_with_the_count() {
        let (_, mut record, present) = quorum(|_, _| {});
        for holder in &mut record.holders {
            holder.artifact_sha256 = Sha256Hex::of(&tag_line()).as_str().to_owned();
        }
        let ceremony = setup(&keys());
        let mut session = ceremony
            .args
            .session
            .open_scoped(
                "tier0-ca-sign",
                &Fake::good(),
                crate::commands::ca::common::scope_of(Which::Root),
            )
            .unwrap();
        let t0 = session.t0.clone();
        let policy = policy_for(&t0, ceremony.args.session.env(), Which::Root).unwrap();
        let holders: Vec<Resolved<'_>> = record
            .holders
            .iter()
            .map(|h| Resolved {
                name: &h.name,
                fingerprint: &h.fingerprint,
                armor: "",
                serial: &h.name,
                piv_object: &h.piv_object,
            })
            .collect();
        let generation = Generation {
            record: &record,
            label: "root",
            set_id: &SET,
        };
        // two of the three the quorum needs
        let mut cards = Arriving(present.into_iter().take(2).rev().map(|p| p.card).collect());
        let err = gather_quorum(&mut cards, &mut session, &generation, &holders, &policy)
            .err()
            .unwrap();
        assert_eq!(err, "2 of 4 cards present, the quorum is 3");
    }

    fn root_cert(key: &CaKey, cn: &str) -> Vec<u8> {
        x509::self_signed_root(
            key,
            &x509::CaCertParams {
                names: &NO_CA_NAMES,
                cn,
                serial: [1; 20],
                not_before: 1_800_000_000,
                days: 30,
                path_len: 1,
            },
        )
        .unwrap()
    }

    #[test]
    fn the_ca_certificate_must_carry_the_manifests_name_parts() {
        let key = CaKey::generate().unwrap();
        let names = CaNames {
            organization: Some("Example Corp".into()),
            country: Some("DE".into()),
            ..CaNames::default()
        };
        let der = x509::self_signed_root(
            &key,
            &x509::CaCertParams {
                names: &names,
                cn: &crate::commands::ca::common::root_cn("example"),
                serial: [1; 20],
                not_before: 1_800_000_000,
                days: 30,
                path_len: 1,
            },
        )
        .unwrap();
        assert!(check_ca_cert(&der, &names, "example", "root").is_ok());
        // a certificate made before the section existed, or with other parts
        let err = check_ca_cert(&der, &NO_CA_NAMES, "example", "root")
            .err()
            .unwrap();
        assert!(err.contains("ca_names"), "{err}");
        let other = CaNames {
            organization: Some("Other Corp".into()),
            ..names.clone()
        };
        assert!(check_ca_cert(&der, &other, "example", "root").is_err());
        let plain = root_cert(&key, &crate::commands::ca::common::root_cn("example"));
        assert!(
            check_ca_cert(&plain, &names, "example", "root").is_err(),
            "adding ca_names after the fact breaks the existing certificate"
        );
    }

    /// A root a dev build marked "(DEV)" is not the shipped build's root.
    #[test]
    fn the_two_builds_refuse_each_others_roots() {
        let key = CaKey::generate().unwrap();
        let dev = root_cert(&key, "example Root CA (DEV)");
        let prod = root_cert(&key, "example Root CA");
        let (mine, other) = if cfg!(feature = "dev") {
            (&dev, &prod)
        } else {
            (&prod, &dev)
        };
        assert!(check_ca_cert(mine, &NO_CA_NAMES, "example", "root").is_ok());
        assert!(check_ca_cert(other, &NO_CA_NAMES, "example", "root").is_err());
    }

    #[test]
    fn the_root_certificate_must_carry_the_name_and_sign_itself() {
        let key = CaKey::generate().unwrap();
        let der = root_cert(&key, &crate::commands::ca::common::root_cn("example"));
        assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", "root").is_ok());
        // another organisation's name, or a CA label that is not the root's
        let err = check_ca_cert(&der, &NO_CA_NAMES, "other", "root")
            .err()
            .unwrap();
        assert!(err.contains("not CN=other Root CA"), "{err}");
        assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", "dev-transport").is_err());
        // a root whose signature does not verify: flip the last signature byte
        let mut bad = der.clone();
        *bad.last_mut().unwrap() ^= 1;
        let err = check_ca_cert(&bad, &NO_CA_NAMES, "example", "root")
            .err()
            .unwrap();
        assert!(err.contains("not signed by its own key"), "{err}");
        // a certificate signed by another key claiming to be the root
        let other = CaKey::generate().unwrap();
        let issuer = x509::parse_issuer_cert(&root_cert(
            &other,
            &crate::commands::ca::common::root_cn("example"),
        ))
        .unwrap();
        let forged = x509::issue(
            &other,
            &issuer,
            &x509::IssueParams {
                names: &NO_CA_NAMES,
                profile: Profile::SubCa,
                subject_cn: &crate::commands::ca::common::root_cn("example"),
                subject_point: key.public_point(),
                sans: &[],
                constraints: Some(&x509::Constraints::Admin),
                serial: [2; 20],
                not_before: 1_800_000_000,
                days: 30,
            },
        )
        .unwrap();
        let err = check_ca_cert(&forged, &NO_CA_NAMES, "example", "root")
            .err()
            .unwrap();
        assert!(err.contains("not signed by its own key"), "{err}");
    }

    #[test]
    fn a_sub_ca_certificate_must_carry_its_own_name() {
        let root = CaKey::generate().unwrap();
        let issuer = x509::parse_issuer_cert(&root_cert(
            &root,
            &crate::commands::ca::common::root_cn("example"),
        ))
        .unwrap();
        let sub = CaKey::generate().unwrap();
        let issue = |cn: &str| {
            x509::issue(
                &root,
                &issuer,
                &x509::IssueParams {
                    names: &NO_CA_NAMES,
                    profile: Profile::SubCa,
                    subject_cn: cn,
                    subject_point: sub.public_point(),
                    sans: &[],
                    constraints: Some(&x509::Constraints::Admin),
                    serial: [3; 20],
                    not_before: 1_800_000_000,
                    days: 30,
                },
            )
            .unwrap()
        };
        let der = issue("example dev-transport CA");
        assert!(check_ca_cert(&der, &NO_CA_NAMES, "example", "dev-transport").is_ok());
        let err = check_ca_cert(&der, &NO_CA_NAMES, "example", "stage-transport")
            .err()
            .unwrap();
        assert!(err.contains("not CN=example stage-transport CA"), "{err}");
        let err = check_ca_cert(
            &issue("someone else"),
            &NO_CA_NAMES,
            "example",
            "dev-transport",
        )
        .err()
        .unwrap();
        assert!(err.contains("subject"), "{err}");
    }

    #[test]
    fn a_garbled_plaintext_is_refused() {
        let (_, record, mut present) = quorum(|_, _| {});
        present[0].card = Box::new(Stub(vec![1, 2, 3]));
        let err = reconstruct(&record, "root", &SET, &present).err().unwrap();
        assert!(err.contains("t0-1"), "{err}");
    }
}
