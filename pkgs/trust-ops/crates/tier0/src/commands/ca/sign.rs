// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 ca sign` (design 4.1, 12.7, 12.10).
//!
//! Reconstruct one CA's key from a quorum of cards and sign one certificate
//! for one ticket. Everything that can be checked without the key is checked
//! first: that a logged run made what the signature rests on
//! ([`vouch`]), the record against the pinned document, the
//! ticket against the request ([`policy::plan`]), the CA certificate against
//! the recorded key and the root, and every present card's artifact against
//! the record. What is about to be signed is shown before each PIN. Only then
//! are shares decrypted, and the reconstructed key is compared with the
//! recorded public key before it signs anything. The certificate is built from
//! the ticket and the profile; what the request asks for is ignored.

mod publish;
mod quorum;

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, Sha256Hex};
use trust_ops_core::roster::SiteName;
use trust_ops_core::roster::tier0::CaKind;

use super::super::audit_log::now_ms;
use super::super::session::{Input, Session, SessionArgs, load};
use super::super::verify::vouch;
use super::common::{Which, hardware, policy_for, progress};
use crate::ca::key::CaKey;
use crate::ca::path;
use crate::ca::policy::{self, Holder, Plan, Ticket, check_ca_cert, check_record};
use crate::ca::record::CaRecordFile;
use crate::ca::x509::{self, IssueParams, Spec};
use crate::card::CardSet;
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Provenance, host gate, audit and the roster, shared by every ceremony command.
    #[command(flatten)]
    session: SessionArgs,
    /// The CA that signs.
    #[arg(long)]
    ca: Which,
    /// The site, for `--ca transport`.
    #[arg(long)]
    site: Option<SiteName>,
    /// The PKCS#10 request (PEM) to sign.
    #[arg(long)]
    csr: PathBuf,
    /// The signing ticket (JSON) that authorises this one certificate. The
    /// certificate and its evidence go to `issued/<ticket id>/` in the
    /// ceremony directory, which must not exist.
    #[arg(long)]
    ticket: PathBuf,
    /// sha256 of the ticket the custodians approved, obtained apart from the
    /// ceremony directory. Only a `--degraded` run of a dev build may leave
    /// it out.
    #[arg(long)]
    ticket_sha256: Option<String>,
    /// The newest audit run's last hash as the witnesses recorded it: refuses
    /// a tree whose runs were cut short, removed or rewritten since, and a
    /// clone that is behind. Only a `--degraded` run of a dev build may leave
    /// it out.
    #[arg(long)]
    audit_head: Option<String>,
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

/// Run `ca sign` against `cards`; the real entry point wraps it with the host probe and the clock.
pub(super) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    let signer = args.ca.ca(args.session.env(), args.site)?;
    let mut session = args
        .session
        .open_scoped("tier0-ca-sign", probe, args.ca.scope())
        .map_err(|e| e.to_string())?;
    session.audited(Action::CaSign, &signer.label(), |session| {
        sign(args, session, signer, probe, cards, now_secs)
    })
}

/// The inputs as loaded, hashed and logged.
struct Loaded {
    /// The signing ticket.
    ticket: Ticket,
    /// The ticket file as read, kept with the certificate.
    ticket_input: Input,
    /// The CA record written by `ca init`.
    record: CaRecordFile,
    /// The certificate request.
    csr: Input,
    /// The CA's own certificate.
    cert: Input,
}

/// Read and hash every input, and record the hashes in the audit log. The CA's
/// record and certificate are the ones in the tree, where the audit accounts
/// for them.
fn load_inputs(args: &Args, session: &mut Session, signer: CaKind) -> Result<Loaded, String> {
    let label = signer.label();
    let home = session.dir.join("ca").join(&label);
    let cert_path = home.join("ca.crt.pem");
    let ticket_input = load(&args.ticket)?;
    let record = load(&home.join("ca-record.json"))?;
    let csr = load(&args.csr)?;
    let cert = load(&cert_path).map_err(|e| {
        if !cert_path.exists() && signer != CaKind::Root {
            format!(
                "{e}\n{label} has no certificate yet: have the root sign its request \
                 (`ca/{label}/ca.csr.pem`) first, with a sub-ca ticket whose for_ca is {label}"
            )
        } else {
            e
        }
    })?;
    for (role, input) in [
        ("ticket", &ticket_input),
        ("ca-record", &record),
        ("csr", &csr),
        ("ca-certificate", &cert),
    ] {
        session.record_file(role, &input.path, &input.sha256)?;
    }
    Ok(Loaded {
        ticket: Ticket::parse(&ticket_input.text)
            .map_err(|e| format!("{} does not parse: {e}", args.ticket.display()))?,
        ticket_input,
        record: CaRecordFile::parse(&record.text)
            .map_err(|e| format!("{} does not parse: {e}", record.path.display()))?,
        csr,
        cert,
    })
}

/// Without the recorded head a clone that is behind would sign, and fork the
/// audit chain.
fn require_audit_head(args: &Args, degraded: bool) -> Result<(), String> {
    if args.audit_head.is_some() || degraded {
        return Ok(());
    }
    Err(
        "--audit-head is required: the head the witnesses recorded after the last \
         command, which `verify` prints as `audit head`"
            .into(),
    )
}

/// The ticket must be the one whose hash the custodians were given.
fn check_ticket_pin(args: &Args, ticket: &Input, degraded: bool) -> Result<(), String> {
    match &args.ticket_sha256 {
        Some(pin) if pin.eq_ignore_ascii_case(ticket.sha256.as_str()) => Ok(()),
        Some(pin) => Err(format!(
            "the ticket's sha256 is {}, not the approved {pin}",
            ticket.sha256.as_str()
        )),
        None if degraded => Ok(()),
        None => Err(format!(
            "--ticket-sha256 is required: the hash of the ticket the custodians approved \
             (this file is {})",
            ticket.sha256.as_str()
        )),
    }
}

/// What the request, the ticket and the tree add up to, all checked without
/// the key.
struct Vetted {
    /// What the ticket has the CA sign.
    plan: Plan,
    /// The CA certificate, as far as issuing needs it.
    issuer: x509::IssuerCert,
    /// The CA certificate (DER).
    issuer_der: Vec<u8>,
    /// Id of the share set (decoded from the record).
    set_id: Vec<u8>,
    /// `issued/<ticket id>/`, which does not exist yet.
    dir: PathBuf,
    /// For a CA certificate: `ca/<for_ca>/ca.crt.pem`, which does not exist yet.
    install: Option<PathBuf>,
    /// The root's certificate, which closes the chain of what a CA below the
    /// root signs, as PEM and DER; `None` when the root itself signs.
    root: Option<(String, Vec<u8>)>,
}

/// Everything checkable without the key. The record against the roster, the
/// ticket against the request and this CA, the CA certificate against the
/// record, the root and the clock, the names against the CA's constraints,
/// and the output being new.
fn vet(
    args: &Args,
    session: &Session,
    signer: CaKind,
    loaded: &Loaded,
    now_secs: u64,
) -> Result<Vetted, String> {
    let t0 = &session.t0;
    let label = signer.label();
    check_record(&loaded.record, t0, signer)?;
    let plan = policy::plan(
        t0,
        signer,
        args.session.env,
        &loaded.ticket,
        &loaded.csr.text,
    )?;

    let at = |e: String| format!("ca/{label}/ca.crt.pem: {e}");
    let issuer_der =
        x509::pem_decode("CERTIFICATE", &loaded.cert.text).map_err(|e| at(e.to_string()))?;
    let issuer = check_ca_cert(&issuer_der, &t0.ca_names, &t0.root_of_trust, signer).map_err(at)?;
    if Sha256Hex::of(&issuer.point).as_str() != loaded.record.public_key_sha256 {
        return Err("the CA certificate is not for the recorded CA key".into());
    }
    if let Some(expected) = &loaded.record.certificate_sha256 {
        if Sha256Hex::of(&issuer_der).as_str() != expected {
            return Err("the CA certificate is not the one the record names".into());
        }
    }
    if now_secs < issuer.not_before || now_secs >= issuer.not_after {
        return Err("the CA certificate is not valid now".into());
    }
    if now_secs + u64::from(plan.ttl_days) * 86_400 > issuer.not_after {
        return Err(format!(
            "ttl_days {} goes past the end of the CA certificate",
            plan.ttl_days
        ));
    }
    if let Spec::Node(names) = &plan.spec {
        x509::check_permitted(&issuer_der, names).map_err(|e| e.to_string())?;
    }
    // a chain that stops short of the root is no chain: refuse before any PIN
    let root = if signer == CaKind::Root {
        None
    } else {
        let at = |e: String| {
            format!("ca/root/ca.crt.pem: {e} (the chain of what {label} signs ends in the root)")
        };
        let pem = std::fs::read_to_string(session.dir.join("ca/root/ca.crt.pem"))
            .map_err(|e| at(e.to_string()))?;
        let der = x509::pem_decode("CERTIFICATE", &pem).map_err(|e| at(e.to_string()))?;
        let info = x509::parse_cert_info(&der).map_err(|e| at(e.to_string()))?;
        x509::verify_signed_by(&issuer_der, &info.point)
            .map_err(|e| format!("ca/{label}/ca.crt.pem is not signed by the root: {e}"))?;
        Some((pem, der))
    };
    let dir = session.dir.join("issued").join(&loaded.ticket.id);
    if dir.exists() {
        return Err(format!(
            "issued/{} already exists; a ticket signs once",
            loaded.ticket.id
        ));
    }
    let install = match plan.for_ca {
        Some(for_ca) => Some(check_install(&session.dir, for_ca, &plan.csr)?),
        None => None,
    };
    let set_id = hex::decode(&loaded.record.set_id)
        .map_err(|_| "the record's set_id is not hex".to_owned())?;
    Ok(Vetted {
        plan,
        issuer,
        issuer_der,
        set_id,
        dir,
        install,
        root,
    })
}

/// The CA a sub-CA certificate is for must exist in the tree (its record
/// and request are there), the request must carry the key the record names,
/// and it must have no certificate yet. Returns where the certificate goes.
fn check_install(dir: &Path, for_ca: CaKind, csr: &x509::CsrInfo) -> Result<PathBuf, String> {
    let label = for_ca.label();
    let home = dir.join("ca").join(&label);
    let record = std::fs::read_to_string(home.join("ca-record.json"))
        .map_err(|e| format!("ca/{label}/ca-record.json: {e} (run `ca init` for {label} first)"))?;
    let record =
        CaRecordFile::parse(&record).map_err(|e| format!("ca/{label}/ca-record.json: {e}"))?;
    if record.ca != label {
        return Err(format!("the record in ca/{label}/ is for {}", record.ca));
    }
    if Sha256Hex::of(&csr.point).as_str() != record.public_key_sha256 {
        return Err(format!(
            "the request is not for the key of {label} (public_key_sha256 in its record)"
        ));
    }
    let cert = home.join("ca.crt.pem");
    if cert.exists() {
        return Err(format!(
            "ca/{label}/ca.crt.pem already exists; remove it deliberately to replace a CA's \
             certificate"
        ));
    }
    Ok(cert)
}

/// The CAs this signature rests on: the signer, the root its certificate
/// hangs from, and the CA the certificate is for.
fn rests_on(signer: CaKind, ticket: &Ticket) -> Vec<CaKind> {
    let mut cas = vec![signer];
    if signer != CaKind::Root {
        cas.push(CaKind::Root);
    }
    cas.extend(ticket.for_ca.as_deref().and_then(CaKind::from_label));
    cas
}

/// The ceremony: load and vet everything without the key, gather the quorum,
/// reconstruct the key, issue the certificate, publish it. The order is the
/// security property: no PIN is asked before the inputs have passed.
fn sign(
    args: &Args,
    session: &mut Session,
    signer: CaKind,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    let label = signer.label();
    let record = session
        .t0
        .ca(signer)
        .ok_or_else(|| format!("the manifest defines no {label} CA"))?;
    if record.passphrase_layer {
        return Err(format!(
            "{label} sets passphrase_layer, which is not implemented; refusing"
        ));
    }
    progress(&format!("ca sign {label}: loading and checking the inputs"));
    let loaded = load_inputs(args, session, signer)?;
    check_ticket_pin(args, &loaded.ticket_input, session.degraded)?;
    require_audit_head(args, session.degraded)?;
    vouch(
        &session.dir,
        &rests_on(signer, &loaded.ticket),
        &loaded.ticket.id,
        args.audit_head.as_deref(),
    )?;
    let vetted = vet(args, session, signer, &loaded, now_secs)?;
    // the place is made before any PIN or touch is spent, so a directory that
    // cannot be written stops the ceremony first
    reserve(&vetted.dir)?;
    let outcome = quorum_and_issue(session, signer, probe, cards, now_secs, &loaded, &vetted);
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

/// The quorum, the key, the certificate, published.
fn quorum_and_issue(
    session: &mut Session,
    signer: CaKind,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
    loaded: &Loaded,
    vetted: &Vetted,
) -> Result<(), String> {
    let t0 = session.t0.clone();
    let label = signer.label();
    let holders: Vec<Holder<'_>> = policy::holders(&t0, signer)?;
    let policy = policy_for(&t0, signer)?;
    let mut shown = policy::describe(&vetted.plan, &loaded.ticket, now_secs);
    shown.push(format!(
        "ticket file  sha256 {}",
        loaded.ticket_input.sha256.as_str()
    ));
    progress(&format!(
        "collecting {} of {} shares, one card at a time",
        loaded.record.threshold,
        holders.len()
    ));
    let generation = quorum::Generation {
        record: &loaded.record,
        label: &label,
        set_id: &vetted.set_id,
    };
    let shares = quorum::gather(cards, session, &generation, &holders, &policy, &shown)?;
    progress("combining the shares and issuing the certificate");
    // collecting cards takes time; the host is asked again before the key
    // exists
    session.recheck_host(probe)?;
    let key = generation.combine(shares)?;
    if key.public_point() != vetted.issuer.point.as_slice() {
        return Err("the reconstructed key is not the CA certificate's key".into());
    }
    let der = issue(&key, vetted, &loaded.ticket, &t0, now_secs)?;
    drop(key);
    // nothing is written that a TLS peer would refuse
    if let Some((_, root)) = &vetted.root {
        path::validate_leaf(&der, &vetted.issuer_der, root, vetted.plan.spec.profile())?;
    }
    publish::publish(session, signer, loaded, vetted, &der)
}

/// Sign the request with the reconstructed key.
fn issue(
    key: &CaKey,
    vetted: &Vetted,
    ticket: &Ticket,
    t0: &trust_ops_core::roster::tier0::Tier0Manifest,
    now_secs: u64,
) -> Result<Vec<u8>, String> {
    x509::issue(
        key,
        &vetted.issuer,
        &IssueParams {
            spec: &vetted.plan.spec,
            subject_cn: &ticket.subject_cn,
            names: &t0.ca_names,
            subject_point: &vetted.plan.csr.point,
            serial: x509::random_serial().map_err(|e| e.to_string())?,
            not_before: now_secs,
            days: vetted.plan.ttl_days,
        },
    )
    .map_err(|e| e.to_string())
}
