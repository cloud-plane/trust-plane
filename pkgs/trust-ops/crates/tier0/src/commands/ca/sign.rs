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
use trust_ops_core::roster::tier0::{CaKind, CaRecord, CardPolicy, Tier0Manifest};
use trust_ops_core::shamir::{self, Share};

use super::super::audit_log::now_ms;
use super::super::session::{Input, Session, SessionArgs, load};
use super::common::{
    WaitArgs, Which, check_card, create_file, env_name, file_safe, hardware, holder_keys, kind_of,
    policy_for, resolve, select,
};
use crate::ca::card::{Card, CardError, CardSet, Wanted};
#[cfg(feature = "simulate")]
use crate::ca::gpg::Gpg;
use crate::ca::key::CaKey;
use crate::ca::object;
use crate::ca::record::CaRecordFile;
use crate::ca::share;
use crate::ca::x509::{self, IssueParams, Profile};
use crate::hostcheck::{HostProbe, LinuxProbe};

/// Placeholder ceiling for every profile until the certificate TTL decision
/// (design 10, open item 10) is made.
const MAX_TTL_DAYS: u32 = 365;

/// Most subject alternative names one node certificate may carry.
const MAX_SANS: usize = 16;

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    #[command(flatten)]
    session: SessionArgs,
    /// The CA that signs.
    #[arg(long)]
    ca: Which,
    /// The CA's `ca-record.json` from `ca init`.
    #[arg(long)]
    record: PathBuf,
    /// The CA's own certificate (the root's self-signed one, or the
    /// root-signed one of a transport or admin CA).
    #[arg(long)]
    ca_cert: PathBuf,
    /// The PKCS#10 request (PEM) to sign.
    #[arg(long)]
    csr: PathBuf,
    /// The signing ticket (JSON) that authorises this one certificate.
    #[arg(long)]
    ticket: PathBuf,
    /// Output directory; the certificate is `<out>/<ticket id>.crt.pem` and
    /// must not exist.
    #[arg(long)]
    out: PathBuf,
    /// The `gpg` executable (decrypts on the card, through `scdaemon`).
    #[arg(long, default_value = "gpg")]
    gpg: PathBuf,
    /// Directory of simulated cards (one subdirectory per serial). Without
    /// it, the YubiKeys on this machine are used.
    #[cfg(feature = "simulate")]
    #[arg(long)]
    cards: Option<PathBuf>,
    #[command(flatten)]
    wait: WaitArgs,
}

/// The ticket that authorises one certificate.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    /// Names the output and the audit entry.
    id: String,
    /// The CA that signs, by label (`root`, `dev-transport`, ...).
    ca: String,
    /// Environment of the run.
    env: String,
    /// sha256 of the request file as given to `--csr`.
    csr_sha256: String,
    /// `sub-ca`, `node` or `operator`.
    profile: String,
    /// Subject common name; the request must carry exactly this.
    subject_cn: String,
    /// Subject alternative names (node profile only).
    #[serde(default)]
    san: Vec<String>,
    /// Validity in days.
    ttl_days: u32,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    #[cfg(feature = "simulate")]
    let mut cards: Box<dyn CardSet> = match &args.cards {
        Some(dir) => Box::new(crate::ca::card::SimCards::new(dir, Gpg::new(&args.gpg))),
        None => Box::new(hardware(&args.gpg, &args.wait)),
    };
    #[cfg(not(feature = "simulate"))]
    let mut cards: Box<dyn CardSet> = Box::new(hardware(&args.gpg, &args.wait));
    match execute(args, &LinuxProbe::host(), cards.as_mut(), now_ms() / 1000) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ca sign refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The profile a CA signs, and no other.
fn profile_of(which: Which) -> Profile {
    match which {
        Which::Root => Profile::SubCa,
        Which::Transport => Profile::Node,
        Which::Admin => Profile::Operator,
    }
}

pub(super) fn execute(
    args: &Args,
    probe: &dyn HostProbe,
    cards: &mut dyn CardSet,
    now_secs: u64,
) -> Result<(), String> {
    if cfg!(feature = "simulate") && args.session.env == trust_ops_core::roster::Env::Prod {
        return Err("a binary built with the software card simulator refuses prod".into());
    }
    let mut session = args.session.open("tier0-ca-sign", probe)?;
    if session.log.is_none() {
        return Err("--audit-dir and --actor are required (every ceremony is audited)".into());
    }
    if !session.report.ok() {
        for e in &session.report.errors {
            eprintln!("error {}: {}", e.code, e.message);
        }
        return Err(session.refuse(
            Action::CaSign,
            "roster",
            "the roster is invalid; run `roster validate`",
        ));
    }
    let t0 = session.t0.clone();
    cards.provide_holder_keys(holder_keys(&t0));
    let (label, rec) = select(&t0, args.session.env, args.ca)?;
    // the output place is made and checked before any PIN or touch is spent
    let existed = args.out.exists();
    if let Err(e) = make_out_dir(&args.out) {
        return Err(session.refuse(Action::CaSign, &label, &e));
    }
    let outcome = sign(args, &t0, &mut session, &label, &rec, cards, now_secs);
    if outcome.is_err() && !existed {
        // only removes it if the refusal left it empty
        let _ = std::fs::remove_dir(&args.out);
    }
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
    ticket: Ticket,
    record: CaRecordFile,
    csr: Input,
    cert: Input,
}

fn load_inputs(args: &Args, session: &mut Session) -> Result<Loaded, String> {
    let ticket = load(&args.ticket)?;
    let record = load(&args.record)?;
    let csr = load(&args.csr)?;
    let cert = load(&args.ca_cert)?;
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
            &input.path.display().to_string(),
            Outcome::Ok,
            detail,
        )?;
    }
    Ok(Loaded {
        ticket: serde_json::from_str(&ticket.text)
            .map_err(|e| format!("{} does not parse: {e}", args.ticket.display()))?,
        record: CaRecordFile::parse(&record.text)
            .map_err(|e| format!("{} does not parse: {e}", args.record.display()))?,
        csr,
        cert,
    })
}

/// The record must be the one the pinned document describes.
fn check_record(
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
fn check_ca_cert(der: &[u8], root_of_trust: &str, label: &str) -> Result<x509::IssuerCert, String> {
    let issuer = x509::parse_issuer_cert(der).map_err(|e| e.to_string())?;
    let cn = if label == "root" {
        format!("{root_of_trust} Root CA")
    } else {
        format!("{root_of_trust} {label} CA")
    };
    let expected = x509::common_name(&cn).map_err(|e| e.to_string())?;
    if issuer.subject != expected {
        return Err(format!(
            "the certificate's subject is {}, not CN={cn}",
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
    t: &Ticket,
    csr: &Input,
    label: &str,
    env: &str,
    signer: Profile,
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
    if profile != signer {
        return Err(format!(
            "{label} signs {} certificates, the ticket asks for {}",
            signer.name(),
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
    match profile {
        Profile::Node if t.san.is_empty() || t.san.len() > MAX_SANS => Err(format!(
            "a node ticket needs 1..={MAX_SANS} subject alternative names"
        )),
        Profile::SubCa | Profile::Operator if !t.san.is_empty() => Err(format!(
            "a {} ticket carries no subject alternative names",
            profile.name()
        )),
        _ => Ok(profile),
    }?;
    for s in &t.san {
        x509::general_name(s).map_err(|e| e.to_string())?;
    }
    Ok(profile)
}

/// The generation of one CA a quorum must come from.
struct Generation<'a> {
    record: &'a CaRecordFile,
    label: &'a str,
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
    let env = env_name(args.session.env);
    let loaded = load_inputs(args, session)?;
    let signer = profile_of(args.ca);

    // Everything checkable without the key.
    let kind = kind_of(args.session.env, args.ca);
    check_record(&loaded.record, t0, rec, label, &env, kind)?;
    let profile = check_ticket(&loaded.ticket, &loaded.csr, label, &env, signer)?;
    let csr_der = x509::pem_decode("CERTIFICATE REQUEST", &loaded.csr.text)
        .map_err(|e| format!("{}: {e}", args.csr.display()))?;
    let csr = x509::parse_csr(&csr_der).map_err(|e| format!("{}: {e}", args.csr.display()))?;
    if csr.subject != format!("CN={}", loaded.ticket.subject_cn) {
        return Err(format!(
            "the request's subject {} is not the ticket's CN={}",
            csr.subject, loaded.ticket.subject_cn
        ));
    }
    let cert_der = x509::pem_decode("CERTIFICATE", &loaded.cert.text)
        .map_err(|e| format!("{}: {e}", args.ca_cert.display()))?;
    let issuer = check_ca_cert(&cert_der, &t0.root_of_trust, label)
        .map_err(|e| format!("{}: {e}", args.ca_cert.display()))?;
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
    let out_path = args.out.join(format!("{}.crt.pem", loaded.ticket.id));
    if out_path.exists() {
        return Err(format!(
            "{} already exists; a ticket signs once",
            out_path.display()
        ));
    }
    let set_id = hex::decode(&loaded.record.set_id)
        .map_err(|_| "the record's set_id is not hex".to_owned())?;

    let holders = resolve(t0, rec, kind)?;
    let serials: Vec<&str> = holders.iter().map(|h| h.serial).collect();
    let policy = policy_for(t0, args.session.env, args.ca)?;
    // The quorum, one card at a time: each is read, held to the policy and
    // decrypted while it is in a reader, then handed back. The holders need
    // not be present together, nor in any order.
    let k = usize::from(loaded.record.threshold);
    let generation = Generation {
        record: &loaded.record,
        label,
        set_id: &set_id,
    };
    let mut shares: Vec<Share> = Vec::new();
    let mut used = vec![false; serials.len()];
    while shares.len() < k {
        let left: Vec<usize> = (0..serials.len()).filter(|i| !used[*i]).collect();
        let wanted: Vec<Wanted<'_>> = left
            .iter()
            .map(|&i| Wanted {
                holder: &loaded.record.holders[i].name,
                serial: serials[i],
            })
            .collect();
        let (at, card) = match cards.fetch(&wanted) {
            Ok(found) => found,
            Err(CardError::NotPresent(_)) => {
                return Err(format!(
                    "{} of {} cards present, the quorum is {k}",
                    shares.len(),
                    serials.len()
                ));
            }
            Err(e) => return Err(e.to_string()),
        };
        let holder = left[at];
        used[holder] = true;
        let share = generation.collect(holder, card.as_ref(), &policy, &shares, session)?;
        shares.push(share);
        cards
            .release(card)
            .map_err(|e| format!("{}: {e}", loaded.record.holders[holder].name))?;
    }
    let key = generation.combine(shares)?;
    if key.public_point() != issuer.point.as_slice() {
        return Err("the reconstructed key is not the CA certificate's key".into());
    }

    let mut serial = [0u8; 20];
    getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
    serial[0] &= 0x7f;
    let der = x509::issue(
        &key,
        &issuer,
        &IssueParams {
            profile,
            subject_cn: &loaded.ticket.subject_cn,
            subject_point: &csr.point,
            sans: &loaded.ticket.san,
            serial,
            not_before: now_secs,
            days: loaded.ticket.ttl_days,
        },
    )
    .map_err(|e| e.to_string())?;
    drop(key);

    let certificate_sha256 = Sha256Hex::of(&der);
    let signed = Detail::new()
        .text("ca", label)
        .and_then(|d| d.text("ticket", &loaded.ticket.id))
        .and_then(|d| d.text("profile", profile.name()))
        .and_then(|d| d.text("subject_cn", &loaded.ticket.subject_cn))
        .and_then(|d| d.sha256("csr_sha256", &loaded.csr.sha256))
        .and_then(|d| d.sha256("certificate_sha256", &certificate_sha256))
        .and_then(|d| d.number("ttl_days", u64::from(loaded.ticket.ttl_days)))
        .and_then(|d| d.flag("degraded", session.degraded))
        .map_err(|e| e.to_string())?;
    let transfer = Detail::new()
        .text("role", "certificate")
        .and_then(|d| d.sha256("sha256", &certificate_sha256))
        .map_err(|e| e.to_string())?;

    create_file(&out_path, x509::pem("CERTIFICATE", &der).as_bytes(), 0o644)?;
    // a certificate nobody can find in the log must not be left behind
    let logged = session
        .record(
            Action::FileTransfer,
            &out_path.display().to_string(),
            Outcome::Ok,
            transfer,
        )
        .and_then(|()| session.record(Action::CaSign, label, Outcome::Ok, signed));
    if let Err(e) = logged {
        let _ = std::fs::remove_file(&out_path);
        return Err(format!("{e} (the certificate was not kept)"));
    }

    println!(
        "{label}: signed {} certificate {} for {} (sha256 {})",
        profile.name(),
        loaded.ticket.id,
        loaded.ticket.subject_cn,
        certificate_sha256.as_str()
    );
    println!("certificate: {}", out_path.display());
    if let Some((_, p)) = &session.log {
        eprintln!("audit log: {}", p.display());
    }
    Ok(())
}

fn make_out_dir(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Decrypt the quorum's shares, check they are one generation of this CA, and
/// combine them into the key. The key is checked against the recorded public
/// key here, so a wrong set or a wrong quorum is an error, never a wrong key.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::card::CardState;
    use crate::ca::record::RecordHolder;
    use crate::ca::share::{Header, SET_ID_LEN};
    use trust_ops_core::secret::Secret;

    /// A card whose decryption yields a fixed plaintext.
    struct Stub(Vec<u8>);

    impl Card for Stub {
        fn serial(&self) -> &str {
            "STUB"
        }
        fn write_object(&mut self, _: &str, _: &[u8]) -> Result<(), CardError> {
            unreachable!()
        }
        fn read_object(&self, _: &str) -> Result<Vec<u8>, CardError> {
            unreachable!()
        }
        fn state(&self) -> Result<CardState, CardError> {
            unreachable!()
        }
        fn decrypt(&self, _: &[u8]) -> Result<Secret, CardError> {
            Ok(Secret::new(self.0.clone()))
        }
    }

    const SET: [u8; SET_ID_LEN] = [7; SET_ID_LEN];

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

    fn root_cert(key: &CaKey, cn: &str) -> Vec<u8> {
        x509::self_signed_root(
            key,
            &x509::CaCertParams {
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
    fn the_root_certificate_must_carry_the_name_and_sign_itself() {
        let key = CaKey::generate().unwrap();
        let der = root_cert(&key, "example Root CA");
        assert!(check_ca_cert(&der, "example", "root").is_ok());
        // another organisation's name, or a CA label that is not the root's
        let err = check_ca_cert(&der, "other", "root").err().unwrap();
        assert!(err.contains("not CN=other Root CA"), "{err}");
        assert!(check_ca_cert(&der, "example", "dev-transport").is_err());
        // a root whose signature does not verify: flip the last signature byte
        let mut bad = der.clone();
        *bad.last_mut().unwrap() ^= 1;
        let err = check_ca_cert(&bad, "example", "root").err().unwrap();
        assert!(err.contains("not signed by its own key"), "{err}");
        // a certificate signed by another key claiming to be the root
        let other = CaKey::generate().unwrap();
        let issuer = x509::parse_issuer_cert(&root_cert(&other, "example Root CA")).unwrap();
        let forged = x509::issue(
            &other,
            &issuer,
            &x509::IssueParams {
                profile: Profile::SubCa,
                subject_cn: "example Root CA",
                subject_point: key.public_point(),
                sans: &[],
                serial: [2; 20],
                not_before: 1_800_000_000,
                days: 30,
            },
        )
        .unwrap();
        let err = check_ca_cert(&forged, "example", "root").err().unwrap();
        assert!(err.contains("not signed by its own key"), "{err}");
    }

    #[test]
    fn a_sub_ca_certificate_must_carry_its_own_name() {
        let root = CaKey::generate().unwrap();
        let issuer = x509::parse_issuer_cert(&root_cert(&root, "example Root CA")).unwrap();
        let sub = CaKey::generate().unwrap();
        let issue = |cn: &str| {
            x509::issue(
                &root,
                &issuer,
                &x509::IssueParams {
                    profile: Profile::SubCa,
                    subject_cn: cn,
                    subject_point: sub.public_point(),
                    sans: &[],
                    serial: [3; 20],
                    not_before: 1_800_000_000,
                    days: 30,
                },
            )
            .unwrap()
        };
        let der = issue("example dev-transport CA");
        assert!(check_ca_cert(&der, "example", "dev-transport").is_ok());
        let err = check_ca_cert(&der, "example", "stage-transport")
            .err()
            .unwrap();
        assert!(err.contains("not CN=example stage-transport CA"), "{err}");
        let err = check_ca_cert(&issue("someone else"), "example", "dev-transport")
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
