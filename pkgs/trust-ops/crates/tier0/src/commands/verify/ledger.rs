// SPDX-License-Identifier: Apache-2.0
//! What the audit says was made (design 12.3), matched against what the tree
//! holds, both ways; and the part of that which `ca sign` asks before it uses
//! anything of the tree ([`vouch`]).
//!
//! A chain cannot show that its own end was cut off, so the head of the newest
//! run is compared with the one the witnesses recorded (`--audit-head`). Nor
//! is the chain signed: whoever can rewrite every file can rewrite it, and
//! only that recorded head tells them apart.

use std::collections::BTreeMap;
use std::path::Path;

use trust_ops_core::audit::Sha256Hex;
use trust_ops_core::roster::tier0::CaKind;

use super::{Findings, der, read};
use crate::ca::record::{BUILD, CaRecordFile};
use crate::commands::audit_log::{Runs, read_runs};
use crate::commands::entries::{CaMade, CaSigned};
use crate::commands::session::{AUDIT_DIR, MANIFEST_FILE};

/// What the runs say was made, in order. Positions count all entries of all
/// runs.
#[derive(Default)]
pub(super) struct Ledger {
    /// The newest `ca init` of each CA, by label.
    made: BTreeMap<String, (usize, CaMade)>,
    /// Every issuance, with the label of its signer.
    signed: Vec<(usize, String, CaSigned)>,
}

impl Ledger {
    /// Read every successful `ca init` and `ca sign` of `runs`.
    fn of(runs: &Runs, problems: &mut Vec<String>) -> Self {
        let mut ledger = Self::default();
        let entries = runs
            .runs
            .iter()
            .flat_map(|r| r.entries.iter().map(move |e| (r, e)));
        for (at, (run, entry)) in entries.enumerate() {
            if entry["outcome"] != "ok" {
                continue;
            }
            let label = entry["target"].as_str().unwrap_or("").to_owned();
            let read = match entry["action"].as_str() {
                Some("ca_init") => CaMade::read(entry).map(|made| {
                    ledger.made.insert(label, (at, made));
                }),
                Some("ca_sign") => CaSigned::read(entry).map(|signed| {
                    ledger.signed.push((at, label, signed));
                }),
                _ => continue,
            };
            if read.is_none() {
                problems.push(format!(
                    "{}.jsonl: a ca entry lacks what it should say",
                    run.stem
                ));
            }
        }
        ledger
    }

    /// Whether the log says the CA was made.
    pub(super) fn made(&self, label: &str) -> bool {
        self.made.contains_key(label)
    }

    /// Whether the log says `ticket` signed something.
    fn used(&self, ticket: &str) -> bool {
        self.signed.iter().any(|(_, _, s)| s.ticket == ticket)
    }

    /// Whether something later in the log accounts for an issuance no longer in
    /// the tree: its signer or its subject made anew, or the subject's
    /// certificate signed again.
    fn superseded(&self, at: usize, by: &str, signed: &CaSigned) -> bool {
        let remade = |label: &str| self.made.get(label).is_some_and(|(m, _)| *m > at);
        remade(by)
            || signed.for_ca.as_deref().is_some_and(remade)
            || (signed.for_ca.is_some()
                && self
                    .signed
                    .iter()
                    .any(|(later, _, s)| *later > at && s.for_ca == signed.for_ca))
    }

    /// One ticket, one certificate: a second use of an id would hide the first.
    fn reused_tickets(&self) -> Vec<String> {
        let mut first: BTreeMap<&str, &str> = BTreeMap::new();
        let mut out = Vec::new();
        for (_, _, s) in &self.signed {
            let before = first
                .entry(&s.ticket)
                .or_insert(s.certificate_sha256.as_str());
            if *before != s.certificate_sha256 {
                out.push(format!(
                    "ticket {} signed two certificates: {AUDIT_DIR}/ records both",
                    s.ticket
                ));
            }
        }
        out
    }

    /// The tree holds what the log made, and nothing else.
    pub(super) fn cross_check(
        &self,
        dir: &Path,
        cas: &[String],
        issued: &[String],
        f: &mut Findings,
    ) {
        for (label, (_, made)) in &self.made {
            if !cas.contains(label) {
                f.error(format!(
                    "ca/{label}/ is missing: {AUDIT_DIR}/ says it was made (key sha256 {})",
                    made.public_key_sha256
                ));
            }
        }
        for label in cas {
            for problem in self.check_ca(dir, label) {
                f.error(problem);
            }
        }
        for id in issued {
            // an unreadable certificate is already reported
            let Ok(cert) = der(dir, &format!("issued/{id}/cert.crt.pem"), "CERTIFICATE") else {
                continue;
            };
            let digest = Sha256Hex::of(&cert);
            if !self
                .signed
                .iter()
                .any(|(_, _, s)| &s.ticket == id && s.certificate_sha256 == digest.as_str())
            {
                f.error(format!(
                    "issued/{id}/: no successful ca sign in {AUDIT_DIR}/ made this certificate"
                ));
            }
        }
        for (at, by, s) in &self.signed {
            if !issued.contains(&s.ticket) && !self.superseded(*at, by, s) {
                f.error(format!(
                    "issued/{}/ is missing: {AUDIT_DIR}/ says {by} signed it",
                    s.ticket
                ));
            }
        }
    }

    /// One CA of the tree: its record, its key and its certificate are what a
    /// run made.
    fn check_ca(&self, dir: &Path, label: &str) -> Vec<String> {
        let rel = format!("ca/{label}/ca-record.json");
        let Ok(text) = read(dir, &rel) else {
            return vec![format!("{rel}: missing or unreadable")];
        };
        let Some((made_at, made)) = self.made.get(label).filter(|(_, m)| {
            CaRecordFile::parse(&text).is_ok_and(|r| r.public_key_sha256 == m.public_key_sha256)
        }) else {
            return vec![format!(
                "ca/{label}/: no successful ca init in {AUDIT_DIR}/ made this key"
            )];
        };
        let mut out = Vec::new();
        if Sha256Hex::of(text.as_bytes()).as_str() != made.record_sha256 {
            out.push(format!("{rel}: not the record ca init wrote"));
        }
        let rel = format!("ca/{label}/ca.crt.pem");
        let Ok(cert) = der(dir, &rel, "CERTIFICATE") else {
            return out;
        };
        let digest = Sha256Hex::of(&cert);
        // the root signs its own certificate, in `ca init`
        if label == "root" {
            if made.certificate_sha256.as_deref() != Some(digest.as_str()) {
                out.push(format!(
                    "{rel}: no successful ca init in {AUDIT_DIR}/ made it"
                ));
            }
            return out;
        }
        // only the newest: an earlier one is what a later signature replaced
        let newest = self
            .signed
            .iter()
            .rev()
            .find(|(at, _, s)| at > made_at && s.for_ca.as_deref() == Some(label));
        if !newest.is_some_and(|(_, _, s)| s.certificate_sha256 == digest.as_str()) {
            out.push(format!(
                "{rel}: no successful ca sign in {AUDIT_DIR}/ made it, or a later one replaced it"
            ));
        }
        out
    }
}

/// What is wrong with the runs themselves: their chains, and their build.
fn run_problems(runs: &Runs) -> Vec<String> {
    let mut out: Vec<String> = runs
        .problems
        .iter()
        .map(|p| format!("{AUDIT_DIR}/{p}"))
        .collect();
    for run in &runs.runs {
        let dev = run
            .entries
            .first()
            .and_then(|e| e["detail"]["dev_build"].as_bool())
            .unwrap_or(false);
        if dev != (BUILD == "dev") {
            out.push(format!(
                "{AUDIT_DIR}/{}.jsonl was written by a {} build",
                run.stem,
                if dev { "dev" } else { "prod" }
            ));
        }
    }
    out
}

/// Before `ca sign` uses the tree: the audit is one unbroken chain, a logged
/// run made each of `cas` (the record, the key and the certificate as they
/// are now), and `ticket` has signed nothing.
///
/// It asks about the CAs this signature rests on, not the whole tree, so that
/// an old issuance the manifest no longer allows cannot stop the signature
/// that would replace it.
pub(crate) fn vouch(
    dir: &Path,
    cas: &[CaKind],
    ticket: &str,
    head: Option<&str>,
) -> Result<(), String> {
    let runs = read_runs(&dir.join(AUDIT_DIR));
    let mut problems = run_problems(&runs);
    // the newest run is the one asking; its header names the run before it
    if let Some(want) = head {
        let have = runs
            .tip()
            .and_then(|r| r.header("prev_run_head"))
            .unwrap_or("nothing");
        if !have.eq_ignore_ascii_case(want) {
            problems.push(format!(
                "the run before this one ends in {have}, not the recorded head {want}"
            ));
        }
    }
    let ledger = Ledger::of(&runs, &mut problems);
    for ca in cas {
        problems.extend(ledger.check_ca(dir, &ca.label()));
    }
    if ledger.used(ticket) {
        problems.push(format!(
            "ticket {ticket} already signed a certificate; a ticket signs once"
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the ceremony directory does not agree with its audit: {}",
            problems.join("; ")
        ))
    }
}

/// Each chain intact, the runs linked, and the newest ending in `head`.
/// Returns what the runs say was made.
pub(super) fn audit_runs(dir: &Path, head: Option<&str>, f: &mut Findings) -> Ledger {
    let runs = read_runs(&dir.join(AUDIT_DIR));
    f.runs = runs.runs.len();
    for problem in run_problems(&runs) {
        f.error(problem);
    }
    for run in runs.runs.iter().filter(|r| r.unfinished) {
        f.notes.push(format!(
            "{AUDIT_DIR}/{}.jsonl ends in an unfinished line: a run was interrupted",
            run.stem
        ));
    }
    newest(dir, &runs, head, f);
    let mut problems = Vec::new();
    let ledger = Ledger::of(&runs, &mut problems);
    problems.extend(ledger.reused_tickets());
    for problem in problems {
        f.error(problem);
    }
    ledger
}

/// The newest run: its end against the recorded head, and its manifest against
/// the one in the tree.
fn newest(dir: &Path, runs: &Runs, head: Option<&str>, f: &mut Findings) {
    let run = runs.tip();
    f.head = run.map(|r| r.head.clone());
    match head {
        Some(want)
            if !f
                .head
                .as_ref()
                .is_some_and(|h| h.eq_ignore_ascii_case(want)) =>
        {
            f.error(format!(
                "the newest audit run ({}) ends in {}, which is not the recorded head {want}: \
                 a run was cut short, removed or added after the head was recorded",
                run.map_or("none", |r| r.stem.as_str()),
                f.head.as_deref().unwrap_or("nothing")
            ));
        }
        Some(_) => {}
        None => f.notes.push(format!(
            "no --audit-head: a run cut short or removed at the end of {AUDIT_DIR}/ would not show"
        )),
    }
    let Some(run) = run else { return };
    let want = run.header("tier0_sha256").unwrap_or("");
    let have = std::fs::read_to_string(dir.join(MANIFEST_FILE))
        .map(|t| Sha256Hex::of(t.as_bytes()))
        .ok();
    if have.as_ref().map(Sha256Hex::as_str) != Some(want) {
        f.notes.push(format!(
            "{MANIFEST_FILE} changed since the last run ({}): the CAs were made under another roster",
            run.stem
        ));
    }
}
