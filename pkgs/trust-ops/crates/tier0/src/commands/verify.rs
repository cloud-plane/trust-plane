// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 verify` (design 12.2).
//!
//! Checks a ceremony directory as a member of the project would find it in a
//! clone of the repository: no card, no PIN, no host gate, no audit file of its
//! own. It reads the tree and checks that the pieces agree.
//!
//! - the manifest against its pin, and its own validation;
//! - every CA record against the manifest, and against the CA's certificate
//!   and request;
//! - every CA certificate against the name the manifest gives it, and against
//!   the root's signature;
//! - every issuance (`issued/<id>/`): the request against the ticket, the
//!   certificate against the request, the ticket and its signer, and the chain
//!   file against both;
//! - the audit files: each hash chain intact, and the files forming one chain
//!   through the runs' headers, so a removed run shows;
//! - the audit against the tree, both ways: every CA and certificate was made
//!   by a logged run, and everything a run made is still there unless a later
//!   one replaced it;
//! - with `--audit-head`, the end of the newest run, which the chain alone
//!   cannot show was not cut off.
//!
//! It proves the tree agrees with itself and with its log. It does not prove
//! the ceremony happened as the log says: that is what the witnesses are for.

mod ledger;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::cross;
use trust_ops_core::roster::tier0::{self, Tier0Manifest};
use trust_ops_core::roster::{self, Env};

use super::ca::{Ticket, env_name, file_safe};
use super::ca::{Which, check_ca_cert, check_record, kind_of, select};
use super::ca::{profiles_of, ticket_constraints};
use super::session::{MANIFEST_FILE, SKIPPED_EXPORTS_THERE, TIER1_DIR};
use crate::ca::path;
use crate::ca::record::{BUILD, CaRecordFile};
use crate::ca::x509::{self, Profile};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// The ceremony directory: `tier0.json`, `tier1/*.json`, `ca/`, `issued/`
    /// and `audit/`.
    #[arg(long, value_hint = clap::ValueHint::DirPath)]
    ceremony_dir: PathBuf,
    /// sha256 the operators pinned for `tier0.json`. Without it the manifest
    /// is checked against itself only, and the verdict says so.
    #[arg(long)]
    manifest_sha256: Option<String>,
    /// Accept a tree with no Tier 1 exports, as a first ceremony leaves it.
    /// Refused when `tier1/` holds some.
    #[arg(long)]
    no_tier1_exports: bool,
    /// Head of the newest audit run, as the witnesses recorded it. Without it a
    /// run cut short or removed at the end of `audit/` would not show.
    #[arg(long)]
    audit_head: Option<String>,
}

/// What was found: errors fail the verdict, notes do not.
#[derive(Default)]
pub(crate) struct Findings {
    /// Inconsistencies.
    pub(crate) errors: Vec<String>,
    /// Things worth knowing.
    pub(crate) notes: Vec<String>,
    /// How many of each thing were checked.
    records: usize,
    /// CA certificates checked.
    cert_count: usize,
    /// Issuances checked.
    issued: usize,
    /// Audit files checked.
    runs: usize,
    /// Hash of the last entry of the newest run.
    head: Option<String>,
}

impl Findings {
    /// Record an inconsistency.
    fn error(&mut self, what: impl Into<String>) {
        self.errors.push(what.into());
    }
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    let found = verify(
        &args.ceremony_dir,
        args.manifest_sha256.as_deref(),
        args.no_tier1_exports,
        args.audit_head.as_deref(),
    );
    for n in &found.notes {
        info!("{n}");
    }
    for e in &found.errors {
        error!("{e}");
    }
    if found.errors.is_empty() {
        println!(
            "verify ok: {} CA records, {} CA certificates, {} issued, {} audit runs ({} build)",
            found.records, found.cert_count, found.issued, found.runs, BUILD
        );
        if let Some(head) = &found.head {
            println!("audit head {head}");
        }
        ExitCode::SUCCESS
    } else {
        error!("verify refused: {} problems", found.errors.len());
        ExitCode::FAILURE
    }
}

/// Check the tree.
pub(crate) fn verify(
    dir: &Path,
    pin: Option<&str>,
    no_exports: bool,
    head: Option<&str>,
) -> Findings {
    let mut f = Findings::default();
    let Some(t0) = manifest(dir, pin, no_exports, &mut f) else {
        return f;
    };
    let verified = cas(dir, &t0, &mut f);
    issued(dir, &t0, &verified, &mut f);
    let ledger = ledger::audit_runs(dir, head, &mut f);
    let (made, ids) = (subdirs(dir, "ca"), subdirs(dir, "issued"));
    ledger.cross_check(dir, &made, &ids, &mut f);
    for label in labels(&t0) {
        if !made.contains(&label) && !ledger.made(&label) {
            f.notes.push(format!("{label} is not made yet"));
        }
    }
    f
}

/// The labels of every CA the manifest defines.
fn labels(t0: &Tier0Manifest) -> Vec<String> {
    let mut out = vec!["root".to_owned()];
    for (env, cas) in &t0.envs {
        for (rec, which) in [
            (&cas.transport, Which::Transport),
            (&cas.admin, Which::Admin),
        ] {
            if rec.is_some() {
                out.extend(select(t0, *env, which).ok().map(|(l, _)| l));
            }
        }
    }
    out
}

/// Read a text file of the tree, naming it relative to the tree on failure.
fn read(dir: &Path, rel: &str) -> Result<String, String> {
    std::fs::read_to_string(dir.join(rel)).map_err(|e| format!("{rel}: {e}"))
}

/// The sub-directories of `dir/<name>`, by name, files and hidden entries
/// left out.
fn subdirs(dir: &Path, name: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir.join(name))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

/// The manifest: its pin, its parse, its own validation and the Tier 1 exports.
fn manifest(
    dir: &Path,
    pin: Option<&str>,
    no_exports: bool,
    f: &mut Findings,
) -> Option<Tier0Manifest> {
    let text = match read(dir, MANIFEST_FILE) {
        Ok(t) => t,
        Err(e) => {
            f.error(e);
            return None;
        }
    };
    match pin {
        Some(pin) => {
            if let Err(e) = roster::verify_pin(text.as_bytes(), pin) {
                f.error(format!("{MANIFEST_FILE}: {e}"));
            }
        }
        None => f.notes.push(format!(
            "no --manifest-sha256: {MANIFEST_FILE} is checked against itself, not against the signed pin"
        )),
    }
    let t0 = match tier0::parse(&text) {
        Ok(t) => t,
        Err(e) => {
            f.error(format!("{MANIFEST_FILE} does not parse: {e}"));
            return None;
        }
    };
    let mut report = tier0::validate(&t0);
    let mut exports = Vec::new();
    let names = files(dir, TIER1_DIR);
    if no_exports && !names.is_empty() {
        f.error(SKIPPED_EXPORTS_THERE);
    }
    for name in names {
        match read(dir, &format!("{TIER1_DIR}/{name}"))
            .and_then(|t| cross::parse_export(&t).map_err(|e| format!("{TIER1_DIR}/{name}: {e}")))
        {
            Ok(e) => exports.push(e),
            Err(e) => f.error(e),
        }
    }
    if exports.is_empty() && no_exports {
        f.notes.push(format!(
            "no {TIER1_DIR}/ export: disjointness was not checked"
        ));
    } else if exports.is_empty() {
        f.error(format!(
            "{TIER1_DIR}/ holds no export: the disjointness check needs them \
             (--no-tier1-exports for a ceremony before any operator)"
        ));
    } else {
        let crossed = cross::check(&t0, &exports);
        report.errors.extend(crossed.errors);
    }
    for e in &report.errors {
        f.error(format!("{MANIFEST_FILE}: {}: {}", e.code, e.message));
    }
    Some(t0)
}

/// The names of the files of `dir/<name>`, sorted.
fn files(dir: &Path, name: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir.join(name))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

/// A PEM file's DER, or an error naming the file.
fn der(dir: &Path, rel: &str, label: &str) -> Result<Vec<u8>, String> {
    let text = read(dir, rel)?;
    x509::pem_decode(label, &text).map_err(|e| format!("{rel}: {e}"))
}

/// The certificates of the CAs that passed, by label. A ticket's signer is
/// looked up here and nowhere else: its name is data from the tree, and never
/// becomes a path.
type Verified = std::collections::HashMap<String, Vec<u8>>;

/// Every CA of `ca/`: its record, its certificate or its pending request.
fn cas(dir: &Path, t0: &Tier0Manifest, f: &mut Findings) -> Verified {
    let root_der = der(dir, "ca/root/ca.crt.pem", "CERTIFICATE").ok();
    let mut verified = Verified::new();
    for label in subdirs(dir, "ca") {
        match ca(dir, t0, &label, root_der.as_deref(), f) {
            Ok(Some(cert)) => {
                verified.insert(label, cert);
            }
            Ok(None) => {}
            Err(e) => f.error(e),
        }
    }
    verified
}

/// One CA's directory.
fn ca(
    dir: &Path,
    t0: &Tier0Manifest,
    label: &str,
    root_der: Option<&[u8]>,
    f: &mut Findings,
) -> Result<Option<Vec<u8>>, String> {
    let rel = |name: &str| format!("ca/{label}/{name}");
    let record = CaRecordFile::parse(&read(dir, &rel("ca-record.json"))?)
        .map_err(|e| format!("{}: {e}", rel("ca-record.json")))?;
    f.records += 1;
    // which CA of the manifest it is
    let (which, env) = if label == "root" {
        (Which::Root, Env::Dev)
    } else {
        let env = record.env.parse::<Env>().map_err(|_| {
            format!(
                "{}: env {:?} is not an env",
                rel("ca-record.json"),
                record.env
            )
        })?;
        let which = [Which::Transport, Which::Admin]
            .into_iter()
            .find(|w| select(t0, env, *w).is_ok_and(|(l, _)| l == label))
            .ok_or_else(|| format!("ca/{label}/ is not a CA of the manifest"))?;
        (which, env)
    };
    let (_, rec) = select(t0, env, which)?;
    let env_str = if label == "root" {
        "root".to_owned()
    } else {
        env_name(env)
    };
    check_record(&record, t0, &rec, label, &env_str, kind_of(env, which))
        .map_err(|e| format!("{}: {e}", rel("ca-record.json")))?;

    // the certificate, if the CA has one, and the request, if it is still pending
    let cert_rel = rel("ca.crt.pem");
    let mut passed = None;
    if dir.join(&cert_rel).exists() {
        let cert = der(dir, &cert_rel, "CERTIFICATE")?;
        let issuer = check_ca_cert(&cert, &t0.ca_names, &t0.root_of_trust, label)
            .map_err(|e| format!("{cert_rel}: {e}"))?;
        if Sha256Hex::of(&issuer.point).as_str() != record.public_key_sha256 {
            return Err(format!("{cert_rel}: not for the key the record names"));
        }
        if let Some(want) = &record.certificate_sha256 {
            if Sha256Hex::of(&cert).as_str() != want {
                return Err(format!("{cert_rel}: not the certificate the record names"));
            }
        }
        if label != "root" {
            let root = root_der.ok_or("ca/root/ca.crt.pem is missing: nothing to chain to")?;
            let root = x509::parse_cert_info(root).map_err(|e| e.to_string())?;
            x509::verify_signed_by(&cert, &root.point)
                .map_err(|e| format!("{cert_rel}: not signed by the root: {e}"))?;
            let info = x509::parse_cert_info(&cert).map_err(|e| e.to_string())?;
            if info.issuer != root.subject {
                return Err(format!("{cert_rel}: its issuer is not the root's name"));
            }
        }
        f.cert_count += 1;
        passed = Some(cert);
    } else if label == "root" {
        return Err(format!("{cert_rel} is missing"));
    } else {
        f.notes.push(format!(
            "{label} has no certificate yet: its request is waiting for the root"
        ));
    }
    let csr_rel = rel("ca.csr.pem");
    if label != "root" && dir.join(&csr_rel).exists() {
        let csr = x509::parse_csr(&der(dir, &csr_rel, "CERTIFICATE REQUEST")?)
            .map_err(|e| format!("{csr_rel}: {e}"))?;
        if Sha256Hex::of(&csr.point).as_str() != record.public_key_sha256 {
            return Err(format!("{csr_rel}: not for the key the record names"));
        }
    }
    Ok(passed)
}

/// Every issuance of `issued/`.
fn issued(dir: &Path, t0: &Tier0Manifest, verified: &Verified, f: &mut Findings) {
    for id in subdirs(dir, "issued") {
        if let Err(e) = one_issued(dir, t0, verified, &id) {
            f.error(e);
        } else {
            f.issued += 1;
        }
    }
}

/// One `issued/<id>/`: ticket, request, certificate and chain agree.
fn one_issued(dir: &Path, t0: &Tier0Manifest, verified: &Verified, id: &str) -> Result<(), String> {
    let rel = |name: &str| format!("issued/{id}/{name}");
    if !file_safe(id) {
        return Err(format!("issued/{id}/ is not a ticket id"));
    }
    let ticket_text = read(dir, &rel("ticket.json"))?;
    let ticket: Ticket =
        serde_json::from_str(&ticket_text).map_err(|e| format!("{}: {e}", rel("ticket.json")))?;
    if ticket.id != id {
        return Err(format!(
            "{}: names ticket {:?}, not {id}",
            rel("ticket.json"),
            ticket.id
        ));
    }
    let profile = Profile::parse(&ticket.profile)
        .ok_or_else(|| format!("{}: unknown profile", rel("ticket.json")))?;

    // the request is the one the ticket names, as given
    let csr_text = read(dir, &rel("request.csr.pem"))?;
    if !ticket
        .csr_sha256
        .eq_ignore_ascii_case(Sha256Hex::of(csr_text.as_bytes()).as_str())
    {
        return Err(format!(
            "{}: not the request the ticket names (csr_sha256)",
            rel("request.csr.pem")
        ));
    }
    let csr = x509::parse_csr(&der(dir, &rel("request.csr.pem"), "CERTIFICATE REQUEST")?)
        .map_err(|e| format!("{}: {e}", rel("request.csr.pem")))?;

    // the certificate: for that key, with that subject, signed by the signer
    let cert = der(dir, &rel("cert.crt.pem"), "CERTIFICATE")?;
    let info = x509::parse_cert_info(&cert).map_err(|e| format!("{}: {e}", rel("cert.crt.pem")))?;
    if info.point != csr.point {
        return Err(format!(
            "{}: not for the key of the request",
            rel("cert.crt.pem")
        ));
    }
    let subject =
        x509::subject_for(profile, &t0.ca_names, &ticket.subject_cn).map_err(|e| e.to_string())?;
    if info.subject != subject {
        return Err(format!(
            "{}: its subject is {}, the ticket's is {subject}",
            rel("cert.crt.pem"),
            info.subject
        ));
    }
    // the signer is a CA this run verified, found by label in that set, so a
    // ticket cannot name a path or a CA that did not pass
    let signer_der = verified.get(&ticket.ca).ok_or_else(|| {
        format!(
            "{}: signed by {:?}, which is not a CA of this tree that verified",
            rel("ticket.json"),
            ticket.ca
        )
    })?;
    let signer = x509::parse_cert_info(signer_der)
        .map_err(|e| format!("ca/{}/ca.crt.pem: {e}", ticket.ca))?;
    x509::verify_signed_by(&cert, &signer.point)
        .map_err(|e| format!("{}: not signed by {}: {e}", rel("cert.crt.pem"), ticket.ca))?;
    if info.issuer != signer.subject {
        return Err(format!(
            "{}: its issuer is not {}'s name",
            rel("cert.crt.pem"),
            ticket.ca
        ));
    }

    // what the ticket authorised is what the certificate is: the signer's own
    // profile, the ticket's names and lifetime, the profile's extensions
    let allowed = match ticket.ca.as_str() {
        "root" => Which::Root,
        l if l.ends_with("-transport") => Which::Transport,
        l if l.ends_with("-admin") => Which::Admin,
        _ => {
            return Err(format!(
                "{}: {:?} is not a CA",
                rel("ticket.json"),
                ticket.ca
            ));
        }
    };
    let allowed = profiles_of(allowed);
    if !allowed.contains(&profile) {
        return Err(format!(
            "{}: a {} ticket, but {} signs {} certificates only",
            rel("ticket.json"),
            profile.name(),
            ticket.ca,
            allowed
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(" and ")
        ));
    }
    let constraints = ticket_constraints(t0, &ticket.env, profile, &ticket)
        .map_err(|e| format!("{}: {e}", rel("ticket.json")))?;
    x509::check_issued(
        &cert,
        profile,
        &ticket.san,
        constraints.as_ref(),
        ticket.ttl_days,
    )
    .map_err(|e| format!("{}: {e}", rel("cert.crt.pem")))?;

    let root = if ticket.ca == "root" {
        None
    } else {
        Some(verified.get("root").ok_or_else(|| {
            format!(
                "{}: the root did not verify, so nothing closes it",
                rel("chain.pem")
            )
        })?)
    };
    // what a TLS peer would ask of it
    if let Some(root) = root {
        path::validate_leaf(&cert, signer_der, root, profile)
            .map_err(|e| format!("{}: {e}", rel("cert.crt.pem")))?;
    }

    // the chain file: the certificate, then the signer, then the root
    let chain = std::fs::read_to_string(dir.join(rel("chain.pem")))
        .map_err(|e| format!("{}: {e}", rel("chain.pem")))?;
    let parts = x509::pem_blocks("CERTIFICATE", &chain)
        .map_err(|e| format!("{}: {e}", rel("chain.pem")))?;
    if parts.first() != Some(&cert) {
        return Err(format!(
            "{}: does not start with the certificate",
            rel("chain.pem")
        ));
    }
    if parts.get(1) != Some(signer_der) {
        return Err(format!(
            "{}: the signer's certificate is not second",
            rel("chain.pem")
        ));
    }
    if let Some(root) = root {
        if parts.get(2) != Some(root) {
            return Err(format!("{}: the root is not third", rel("chain.pem")));
        }
    }
    if parts.len() != 2 + usize::from(root.is_some()) {
        return Err(format!("{}: holds more than its chain", rel("chain.pem")));
    }

    // a CA certificate is also the CA's own
    if let Some(for_ca) = &ticket.for_ca {
        if verified.get(for_ca) != Some(&cert) {
            return Err(format!(
                "ca/{for_ca}/ca.crt.pem is not the certificate issued/{id}/ made for it"
            ));
        }
    }
    Ok(())
}
