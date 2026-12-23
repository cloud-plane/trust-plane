// SPDX-License-Identifier: Apache-2.0
//! The audit files of a ceremony directory (design 12.3): each hash chain
//! intact, the files forming one chain, and what they say was made matching
//! what the tree holds, both ways.
//!
//! A chain cannot show that its own end was cut off, so the head of the newest
//! run is compared with the one the witnesses recorded (`--audit-head`).

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;
use trust_ops_core::audit::{self, Sha256Hex};

use super::{Findings, der, files, read};
use crate::ca::record::BUILD;
use crate::commands::session::{AUDIT_DIR, MANIFEST_FILE};

/// A `ca init` that succeeded.
struct Made {
    /// Its place among all entries of all runs.
    at: usize,
    /// sha256 of the CA's public key.
    public_key_sha256: String,
}

/// A `ca sign` that succeeded.
struct Signed {
    /// Its place among all entries of all runs.
    at: usize,
    /// The CA that signed.
    by: String,
    /// The ticket id, which names `issued/<id>/`.
    ticket: String,
    /// sha256 of the certificate.
    certificate_sha256: String,
    /// The CA whose certificate this is, for a sub-CA's.
    for_ca: Option<String>,
}

/// What the runs say was made, in order.
#[derive(Default)]
pub(super) struct Ledger {
    /// The newest `ca init` of each CA, by label.
    made: BTreeMap<String, Made>,
    /// Every issuance.
    signed: Vec<Signed>,
}

impl Ledger {
    /// Take one audit entry.
    fn take(&mut self, at: usize, entry: &Value) {
        if entry["outcome"] != "ok" {
            return;
        }
        let text = |key: &str| entry["detail"][key].as_str().map(str::to_owned);
        let target = entry["target"].as_str().unwrap_or("").to_owned();
        match entry["action"].as_str() {
            Some("ca_init") => {
                let public_key_sha256 = text("public_key_sha256").unwrap_or_default();
                self.made.insert(
                    target,
                    Made {
                        at,
                        public_key_sha256,
                    },
                );
            }
            Some("ca_sign") => self.signed.push(Signed {
                at,
                by: target,
                ticket: text("ticket").unwrap_or_default(),
                certificate_sha256: text("certificate_sha256").unwrap_or_default(),
                for_ca: text("for_ca"),
            }),
            _ => {}
        }
    }

    /// Whether the log says the CA was made.
    pub(super) fn made(&self, label: &str) -> bool {
        self.made.contains_key(label)
    }

    /// Whether something later in the log accounts for an issuance no longer in
    /// the tree: its signer or its subject made anew, the subject's certificate
    /// signed again, or the ticket used again.
    fn superseded(&self, s: &Signed) -> bool {
        let remade = |label: &str| self.made.get(label).is_some_and(|m| m.at > s.at);
        remade(&s.by)
            || s.for_ca.as_deref().is_some_and(remade)
            || self.signed.iter().any(|later| {
                later.at > s.at
                    && (later.ticket == s.ticket
                        || (s.for_ca.is_some() && later.for_ca == s.for_ca))
            })
    }

    /// The tree holds what the log made, and nothing else.
    pub(super) fn cross_check(
        &self,
        dir: &Path,
        cas: &[String],
        issued: &[String],
        f: &mut Findings,
    ) {
        for (label, made) in &self.made {
            if !cas.contains(label) {
                f.error(format!(
                    "ca/{label}/ is missing: {AUDIT_DIR}/ says it was made (key sha256 {})",
                    made.public_key_sha256
                ));
            }
        }
        for label in cas {
            self.check_ca(dir, label, f);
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
                .any(|s| &s.ticket == id && s.certificate_sha256 == digest.as_str())
            {
                f.error(format!(
                    "issued/{id}/: no successful ca sign in {AUDIT_DIR}/ made this certificate"
                ));
            }
        }
        for s in &self.signed {
            if !issued.contains(&s.ticket) && !self.superseded(s) {
                f.error(format!(
                    "issued/{}/ is missing: {AUDIT_DIR}/ says {} signed it",
                    s.ticket, s.by
                ));
            }
        }
    }

    /// One CA of the tree: its key, and a sub-CA's certificate.
    fn check_ca(&self, dir: &Path, label: &str, f: &mut Findings) {
        let Some(record) = read(dir, &format!("ca/{label}/ca-record.json"))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            return;
        };
        let made = self.made.get(label).is_some_and(|m| {
            record["public_key_sha256"].as_str() == Some(m.public_key_sha256.as_str())
        });
        if !made {
            f.error(format!(
                "ca/{label}/: no successful ca init in {AUDIT_DIR}/ made this key"
            ));
        }
        // the root signs its own certificate, in `ca init`
        if label == "root" {
            return;
        }
        let rel = format!("ca/{label}/ca.crt.pem");
        let Ok(cert) = der(dir, &rel, "CERTIFICATE") else {
            return;
        };
        let digest = Sha256Hex::of(&cert);
        if !self
            .signed
            .iter()
            .any(|s| s.for_ca.as_deref() == Some(label) && s.certificate_sha256 == digest.as_str())
        {
            f.error(format!(
                "{rel}: no successful ca sign in {AUDIT_DIR}/ made it"
            ));
        }
    }
}

/// One run's file, verified.
struct Run {
    /// Time of its header.
    ts: u64,
    /// File name without `.jsonl`.
    stem: String,
    /// Hash of its last entry.
    head: String,
    /// Its entries, the header first.
    entries: Vec<Value>,
}

/// Each chain intact, the runs linked in time order, and the newest ending in
/// `head`. Returns what the runs say was made.
pub(super) fn audit_runs(dir: &Path, head: Option<&str>, f: &mut Findings) -> Ledger {
    let mut runs: Vec<Run> = Vec::new();
    for name in files(dir, AUDIT_DIR) {
        let Some(stem) = name.strip_suffix(".jsonl") else {
            continue;
        };
        let rel = format!("{AUDIT_DIR}/{name}");
        let report = match audit::verify(&dir.join(&rel), None) {
            Ok(r) => r,
            Err(e) => {
                f.error(format!("{rel}: {e}"));
                continue;
            }
        };
        let Ok(text) = read(dir, &rel) else { continue };
        let entries: Vec<Value> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        runs.push(Run {
            ts: entries.first().and_then(|e| e["ts"].as_u64()).unwrap_or(0),
            stem: stem.to_owned(),
            head: report.head,
            entries,
        });
    }
    runs.sort_by(|a, b| (a.ts, &a.stem).cmp(&(b.ts, &b.stem)));
    f.runs = runs.len();
    links(&runs, f);
    newest(dir, runs.last(), head, f);

    let mut ledger = Ledger::default();
    for (at, entry) in runs.iter().flat_map(|r| &r.entries).enumerate() {
        ledger.take(at, entry);
    }
    ledger
}

/// Each run names the one before it, and every run is of this build.
fn links(runs: &[Run], f: &mut Findings) {
    let mut before: Option<&Run> = None;
    for run in runs {
        let detail = run.entries.first().map_or(&Value::Null, |e| &e["detail"]);
        let prev = detail["prev_run"].as_str().unwrap_or("");
        let prev_head = detail["prev_run_head"].as_str().unwrap_or("");
        let stem = &run.stem;
        match before {
            None if prev != "none" => f.error(format!(
                "{AUDIT_DIR}/{stem}.jsonl follows {prev}, which is not in the tree: an earlier run was removed"
            )),
            Some(b) if prev != b.stem || prev_head != b.head => f.error(format!(
                "{AUDIT_DIR}/{stem}.jsonl does not follow {}: a run between them was removed or altered",
                b.stem
            )),
            _ => {}
        }
        let dev = detail["dev_build"].as_bool().unwrap_or(false);
        if dev != (BUILD == "dev") {
            f.error(format!(
                "{AUDIT_DIR}/{stem}.jsonl was written by a {} build",
                if dev { "dev" } else { "prod" }
            ));
        }
        before = Some(run);
    }
}

/// The newest run: its end against the recorded head, and its manifest against
/// the one in the tree.
fn newest(dir: &Path, run: Option<&Run>, head: Option<&str>, f: &mut Findings) {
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
    let want = run
        .entries
        .first()
        .and_then(|e| e["detail"]["tier0_sha256"].as_str())
        .unwrap_or("");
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
