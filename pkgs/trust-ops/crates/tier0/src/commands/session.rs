// SPDX-License-Identifier: Apache-2.0
//! The start of every Tier 0 ceremony command (design 12.5, 12.6).
//!
//! Order matters: the provenance checks and the host gate come before anything
//! is trusted, the audit header records exactly what was loaded, and the
//! validation verdict is computed from the pinned document and the exports.
//! `roster validate` and the `ca` commands share it, so they cannot drift.

use std::path::{Path, PathBuf};

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::cross::{self, Tier1Export};
use trust_ops_core::roster::tier0::{self, Tier0Manifest};
use trust_ops_core::roster::{self, Env, Report};

use super::audit_log;
use crate::hostcheck::{self, HostProbe};

/// The options every ceremony command takes.
#[derive(ClapArgs)]
pub struct SessionArgs {
    /// The Tier 0 custody document (JSON).
    #[arg(long)]
    pub manifest: PathBuf,
    /// Environment of this run (selects the CAs; `--degraded` is refused for
    /// prod). The whole document is validated regardless.
    #[arg(long)]
    pub env: Env,
    /// Tier 1 operator exports (`trust-ops roster export-operators`), one per
    /// site, for the disjointness check. Required outside `--degraded`.
    #[arg(long = "tier1-operators", num_args = 1.., value_name = "FILE")]
    pub tier1_operators: Vec<PathBuf>,
    /// sha256 the operators pinned for the manifest (compare it with the signed
    /// commit). Required outside `--degraded`.
    #[arg(long)]
    pub manifest_sha256: Option<String>,
    /// Bypass a failing host check, for tests only. Refused for prod.
    #[arg(long)]
    pub degraded: bool,
    /// Directory for the per-ceremony audit file. Required outside
    /// `--degraded`.
    #[arg(long, requires = "actor")]
    pub audit_dir: Option<PathBuf>,
    /// Name recorded as the actor.
    #[arg(long)]
    pub actor: Option<String>,
}

/// An input file as loaded.
pub struct Input {
    /// Where it came from.
    pub path: PathBuf,
    /// Its text.
    pub text: String,
    /// Its hash.
    pub sha256: Sha256Hex,
}

/// Read a text input and hash it.
pub fn load(path: &Path) -> Result<Input, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let sha256 = Sha256Hex::of(text.as_bytes());
    Ok(Input {
        path: path.to_path_buf(),
        text,
        sha256,
    })
}

/// A running ceremony: the trusted inputs and the open audit log.
pub struct Session {
    /// The pinned Tier 0 document.
    pub t0: Tier0Manifest,
    /// Whether the host gate was bypassed.
    pub degraded: bool,
    /// The audit log and its path, if one was requested.
    pub log: Option<(AuditLog, PathBuf)>,
    /// Name recorded as the actor.
    pub actor: String,
    /// The validation verdict of the document and the exports.
    pub report: Report,
}

impl SessionArgs {
    fn require_outside_degraded(&self) -> Result<(), String> {
        if self.degraded {
            return Ok(());
        }
        if self.manifest_sha256.is_none() {
            return Err(
                "--manifest-sha256 is required (compare the hash with the signed commit)".into(),
            );
        }
        if self.tier1_operators.is_empty() {
            return Err("--tier1-operators is required for the disjointness check".into());
        }
        if self.audit_dir.is_none() {
            return Err("--audit-dir and --actor are required (every ceremony is audited)".into());
        }
        Ok(())
    }

    /// Open the session: provenance, host gate, parsing, audit header and the
    /// validation verdict. `operation` names the audit file.
    pub fn open(&self, operation: &str, probe: &dyn HostProbe) -> Result<Session, String> {
        // every command opens a session, so none of them can run prod with the
        // test-only threshold floor
        if cfg!(feature = "one-card-test") && self.env == Env::Prod {
            return Err("a binary built with the one-card test threshold refuses prod".into());
        }
        self.require_outside_degraded()?;

        let manifest = load(&self.manifest)?;
        if let Some(pin) = &self.manifest_sha256 {
            roster::verify_pin(manifest.text.as_bytes(), pin)
                .map_err(|e| format!("{}: {e}", self.manifest.display()))?;
        }
        let host = hostcheck::run(probe);
        let admission = hostcheck::admit(&host, Some(self.env), self.degraded)?;
        for c in host.failures() {
            eprintln!("warning host {}: {}", c.name, c.detail);
        }

        let t0: Tier0Manifest = tier0::parse(&manifest.text)
            .map_err(|e| format!("{} does not parse: {e}", self.manifest.display()))?;
        if t0.env(self.env).is_none() {
            return Err(format!("the manifest defines no {:?} env", self.env));
        }
        let mut exports: Vec<(Input, Tier1Export)> = Vec::new();
        for path in &self.tier1_operators {
            let input = load(path)?;
            let export = cross::parse_export(&input.text)
                .map_err(|e| format!("{} does not parse: {e}", path.display()))?;
            exports.push((input, export));
        }

        let actor = self.actor.clone().unwrap_or_else(|| "unknown".into());
        let mut log = match &self.audit_dir {
            Some(dir) => Some(self.start_log(
                &t0,
                &manifest,
                &exports,
                &host,
                admission.degraded,
                dir,
                &actor,
                operation,
            )?),
            None => None,
        };
        if let Some((log, _)) = log.as_mut() {
            record_inputs(log, &actor, &manifest, &exports, admission.degraded)?;
        }

        let mut report = tier0::validate(&t0);
        let only: Vec<Tier1Export> = exports.into_iter().map(|(_, e)| e).collect();
        let crossed = cross::check(&t0, &only);
        report.errors.extend(crossed.errors);
        report.warnings.extend(crossed.warnings);

        Ok(Session {
            t0,
            degraded: admission.degraded,
            log,
            actor,
            report,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn start_log(
        &self,
        t0: &Tier0Manifest,
        manifest: &Input,
        exports: &[(Input, Tier1Export)],
        host: &hostcheck::HostReport,
        degraded: bool,
        dir: &Path,
        actor: &str,
        operation: &str,
    ) -> Result<(AuditLog, PathBuf), String> {
        let failed: Vec<&str> = host.failures().map(|c| c.name).collect();
        let mut header = Detail::new()
            .text("tool_version", env!("CARGO_PKG_VERSION"))
            .and_then(|d| d.text("tier", "0"))
            .and_then(|d| d.text("env", &format!("{:?}", self.env).to_ascii_lowercase()))
            .and_then(|d| d.flag("degraded", degraded))
            .and_then(|d| d.flag("simulated", cfg!(feature = "simulate")))
            .and_then(|d| d.flag("one_card_test", cfg!(feature = "one-card-test")))
            .and_then(|d| {
                d.text(
                    "host_check",
                    if failed.is_empty() { "pass" } else { "fail" },
                )
            })
            .and_then(|d| d.text("host_check_failed", &failed.join(",")))
            .and_then(|d| d.text("iso", "unchecked"))
            .and_then(|d| d.sha256("tier0_sha256", &manifest.sha256))
            .and_then(|d| d.number("tier1_exports", exports.len() as u64))
            .map_err(|e| e.to_string())?;
        for (i, (input, _)) in exports.iter().enumerate() {
            header = header
                .sha256(&format!("tier1_export_{i}_sha256"), &input.sha256)
                .map_err(|e| e.to_string())?;
        }
        audit_log::start(dir, actor, &t0.root_of_trust, operation, header)
    }
}

impl Session {
    /// Append an entry to the audit log, if there is one.
    pub fn record(
        &mut self,
        action: Action,
        target: &str,
        outcome: Outcome,
        detail: Detail,
    ) -> Result<(), String> {
        if let Some((log, _)) = self.log.as_mut() {
            log.append(&self.actor, action, target, outcome, None, Some(detail))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Log a refusal that happened after the session opened, so the audit file
    /// ends with a verdict and not just its inputs. Returns `reason` for the
    /// caller to pass on; a failing log write is added to it, not hidden.
    pub fn refuse(&mut self, action: Action, target: &str, reason: &str) -> String {
        let logged = Detail::new()
            .text("reason", &reason.replace('\n', " "))
            .map_err(|e| e.to_string())
            .and_then(|d| self.record(action, target, Outcome::Failed, d));
        match logged {
            Ok(()) => reason.to_owned(),
            Err(e) => format!("{reason} (and the refusal could not be logged: {e})"),
        }
    }
}

fn record_inputs(
    log: &mut AuditLog,
    actor: &str,
    manifest: &Input,
    exports: &[(Input, Tier1Export)],
    degraded: bool,
) -> Result<(), String> {
    let mut files = vec![("tier0-manifest", manifest)];
    files.extend(exports.iter().map(|(i, _)| ("tier1-operators", i)));
    for (role, input) in files {
        let detail = Detail::new()
            .text("role", role)
            .and_then(|d| d.sha256("sha256", &input.sha256))
            .map_err(|e| e.to_string())?;
        log.append(
            actor,
            Action::FileTransfer,
            &input.path.display().to_string(),
            Outcome::Ok,
            None,
            Some(detail),
        )
        .map_err(|e| e.to_string())?;
    }
    if degraded {
        log.append(
            actor,
            Action::Degraded,
            "host-check",
            Outcome::Ok,
            None,
            Some(
                Detail::new()
                    .flag("degraded", true)
                    .map_err(|e| e.to_string())?,
            ),
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(all(test, feature = "one-card-test"))]
mod one_card_tests {
    use super::*;
    use crate::hostcheck::testing::Fake;

    /// Every command opens a session, so the refusal here covers them all.
    #[test]
    fn the_one_card_build_refuses_prod_in_every_command() {
        let args = SessionArgs {
            manifest: "/nonexistent".into(),
            env: Env::Prod,
            tier1_operators: Vec::new(),
            manifest_sha256: None,
            degraded: true,
            audit_dir: None,
            actor: None,
        };
        let err = args.open("test", &Fake::good()).err().unwrap();
        assert!(err.contains("refuses prod"), "{err}");
    }
}
