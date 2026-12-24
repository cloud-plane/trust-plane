// SPDX-License-Identifier: Apache-2.0
//! The start of every Tier 0 ceremony command (design 4.1.4, 4.1.5).
//!
//! Order matters: the provenance checks and the host gate come before anything
//! is trusted, the audit header records exactly what was loaded, and the
//! validation verdict is computed from the pinned document and the exports.
//! `roster validate` and the `ca` and `card` commands share it, so they cannot
//! drift. Which build may act on what is [`gate`]'s table.

pub mod gate;

use std::path::{Path, PathBuf};

use clap::{Args as ClapArgs, ValueHint};
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::cross::{self, Tier1Export};
use trust_ops_core::roster::tier0::{self, Tier0Manifest};
use trust_ops_core::roster::{self, Env, Report};

pub use gate::Scope;

use super::audit_log;
use crate::hostcheck::{self, HostProbe};

/// The Tier 0 custody document inside the ceremony directory.
pub const MANIFEST_FILE: &str = "tier0.json";
/// The directory of Tier 1 operator exports inside the ceremony directory.
pub const TIER1_DIR: &str = "tier1";
/// Why `--no-tier1-exports` is refused beside exports: it must not skip a check.
pub const SKIPPED_EXPORTS_THERE: &str =
    "--no-tier1-exports is refused: tier1/ holds exports, and they are checked";
/// The directory the per-ceremony audit files go to, inside the ceremony
/// directory.
pub const AUDIT_DIR: &str = "audit";

/// The options every ceremony command takes.
///
/// A ceremony reads its inputs from one directory, laid out the same way
/// every time, so a run cannot name the wrong file for one of them:
///
/// ```text
/// <ceremony-dir>/tier0.json    the Tier 0 custody document (pinned by hash)
/// <ceremony-dir>/tier1/*.json  the Tier 1 operator exports, one per site
/// <ceremony-dir>/audit/        the audit file of this run is written here
/// ```
#[derive(ClapArgs)]
pub struct SessionArgs {
    /// The ceremony directory: `tier0.json`, `tier1/*.json` (nothing else in
    /// it) and `audit/`.
    #[arg(long, value_hint = ValueHint::DirPath)]
    pub ceremony_dir: PathBuf,
    /// Environment of this run (selects the CAs). The whole document is
    /// validated regardless. Every command needs it except a root CA ceremony:
    /// the root belongs to no env, it signs them all.
    #[arg(long)]
    pub env: Option<Env>,
    /// sha256 the operators pinned for `tier0.json` (compare it with the signed
    /// commit).
    #[arg(long)]
    pub manifest_sha256: String,
    /// Bypass a failing host check. Only a dev build has the option; the
    /// shipped binary cannot be told to.
    #[cfg_attr(feature = "dev", arg(long))]
    #[cfg_attr(not(feature = "dev"), arg(skip))]
    pub degraded: bool,
    /// Name recorded as the actor of this run's audit file.
    #[arg(long)]
    pub actor: String,
    /// Run without Tier 1 operator exports: for a ceremony before any operator
    /// exists. Recorded in the audit log, and refused when `tier1/` holds some.
    #[arg(long)]
    pub no_tier1_exports: bool,
    /// Go on although this host's clock is behind the newest audit run. Check
    /// the date first; the choice is recorded.
    #[arg(long)]
    pub accept_clock_step: bool,
    /// The test hook of [`gate`], for tests that call commands in-process.
    #[arg(skip)]
    pub simulated_root: bool,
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

/// Why a session could not be opened.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// A command other than a root ceremony ran without `--env`.
    #[error("--env is required (only a root CA ceremony runs without one: it signs every env)")]
    EnvRequired,
    /// The build or a flag may not act on what was asked ([`gate`]).
    #[error("{0}")]
    Gate(String),
    /// The ceremony directory or an input in it is wrong.
    #[error("{0}")]
    Input(String),
    /// The host check refused.
    #[error("{0}")]
    Host(String),
    /// The audit file could not be written.
    #[error("{0}")]
    Audit(String),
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

/// Read `tier0.json` of `dir`, check it against `pin` when there is one, and
/// parse it. Every command reads the manifest through this.
pub fn load_manifest(dir: &Path, pin: Option<&str>) -> Result<(Input, Tier0Manifest), String> {
    let manifest = load(&dir.join(MANIFEST_FILE))?;
    if let Some(pin) = pin {
        roster::verify_pin(manifest.text.as_bytes(), pin)
            .map_err(|e| format!("{}: {e}", manifest.path.display()))?;
    }
    let t0 = tier0::parse(&manifest.text)
        .map_err(|e| format!("{} does not parse: {e}", manifest.path.display()))?;
    Ok((manifest, t0))
}

/// A running ceremony: the trusted inputs and the open audit log.
pub struct Session {
    /// The pinned Tier 0 document.
    pub t0: Tier0Manifest,
    /// Whether the host gate was bypassed.
    pub degraded: bool,
    /// The audit file of this run.
    pub log: AuditLog,
    /// Where that file is.
    pub log_path: PathBuf,
    /// Name recorded as the actor.
    pub actor: String,
    /// The validation verdict of the document and the exports.
    pub report: Report,
    /// The ceremony directory, which audit targets are relative to.
    pub dir: PathBuf,
    /// The env whose rules the host check applies ([`gate`]).
    gate: Env,
    /// Keeps the audit directory this run's alone until the session ends.
    _lock: audit_log::RunLock,
}

impl SessionArgs {
    /// The env of the run. A root CA ceremony may give none; it then runs as
    /// `dev`, which only the build's own checks see: the root counts as prod
    /// for every gate whatever this says, and no root code reads the env.
    #[must_use]
    pub fn env(&self) -> Env {
        self.env.unwrap_or(Env::Dev)
    }

    /// Whether this run bypasses the host check. Only a dev build can: the
    /// field is not an option in the shipped binary, and this ignores it
    /// there whatever a caller put in it.
    pub fn degraded(&self) -> bool {
        cfg!(feature = "dev") && self.degraded
    }

    /// The Tier 0 document.
    pub fn manifest_path(&self) -> PathBuf {
        self.ceremony_dir.join(MANIFEST_FILE)
    }

    /// The Tier 1 exports, in name order. The directory holds exports and
    /// nothing else: a stray file is refused, because the disjointness check
    /// is only as good as the set of exports it was given.
    fn tier1_paths(&self) -> Result<Vec<PathBuf>, String> {
        let dir = self.ceremony_dir.join(TIER1_DIR);
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.extension().is_none_or(|x| x != "json") || !path.is_file() {
                return Err(format!(
                    "{} is not a Tier 1 export (*.json); {} holds exports only",
                    path.display(),
                    dir.display()
                ));
            }
            paths.push(path);
        }
        paths.sort();
        Ok(paths)
    }

    /// The refusal for a ceremony directory without Tier 1 exports: what was
    /// looked for, where, and any other `*.json` in the directory that looks
    /// like an export left outside `tier1/`.
    fn missing_exports(&self) -> String {
        let dir = &self.ceremony_dir;
        let mut msg = format!(
            "no Tier 1 exports (needed for the disjointness check): put each site's \
             `roster export-operators` file in {}/\n\
             the ceremony directory holds {MANIFEST_FILE}, {TIER1_DIR}/*.json and \
             {AUDIT_DIR}/ (written by the run)\n\
             for a ceremony before any operator exists, pass --no-tier1-exports",
            dir.join(TIER1_DIR).display()
        );
        let stray: Vec<String> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension().is_some_and(|x| x == "json")
                    && p.file_name().is_some_and(|n| n != MANIFEST_FILE)
            })
            .map(|p| p.display().to_string())
            .collect();
        if !stray.is_empty() {
            msg.push_str(&format!(
                "\nfound outside {TIER1_DIR}/ (move it there if it is an export): {}",
                stray.join(", ")
            ));
        }
        msg
    }

    /// Refuse a run that leaves out what a ceremony needs. A dev build's
    /// `--degraded` run may leave the Tier 1 exports out.
    fn require_inputs(&self) -> Result<(), String> {
        if !self.ceremony_dir.is_dir() {
            return Err(format!(
                "--ceremony-dir {} is not a directory",
                self.ceremony_dir.display()
            ));
        }
        if self.no_tier1_exports && !self.tier1_paths()?.is_empty() {
            return Err(SKIPPED_EXPORTS_THERE.into());
        }
        if !self.degraded() && !self.no_tier1_exports && self.tier1_paths()?.is_empty() {
            return Err(self.missing_exports());
        }
        Ok(())
    }

    /// Open the session: provenance, host gate, parsing, audit header and the
    /// validation verdict. `operation` names the audit file.
    pub fn open(&self, operation: &str, probe: &dyn HostProbe) -> Result<Session, SessionError> {
        self.open_scoped(operation, probe, Scope::Env)
    }

    /// [`Self::open`] for a command that acts on `scope`.
    pub fn open_scoped(
        &self,
        operation: &str,
        probe: &dyn HostProbe,
        scope: Scope<'_>,
    ) -> Result<Session, SessionError> {
        if self.env.is_none() && scope != Scope::Root {
            return Err(SessionError::EnvRequired);
        }
        // the dev build refuses prod before anything is read
        if cfg!(feature = "dev") && self.env == Some(Env::Prod) {
            return Err(SessionError::Gate("a dev build refuses prod".into()));
        }
        self.require_inputs().map_err(SessionError::Input)?;

        let (manifest, t0) = load_manifest(&self.ceremony_dir, Some(&self.manifest_sha256))
            .map_err(SessionError::Input)?;
        let run = gate::Run {
            dev_build: cfg!(feature = "dev"),
            degraded: self.degraded(),
            env: self.env,
            simulated_root: self.simulated_root
                || std::env::var_os("TRUST_OPS_SIMULATED_ROOT_OK").is_some(),
        };
        let gate = gate::admit_scope(run, &t0, scope).map_err(SessionError::Gate)?;
        let host = hostcheck::run(probe);
        let admission =
            hostcheck::admit(&host, Some(gate), self.degraded()).map_err(SessionError::Host)?;
        for c in host.failures() {
            warn!("host {}: {}", c.name, c.detail);
        }
        if let Some(env) = self.env {
            if t0.env(env).is_none() {
                return Err(SessionError::Input(format!(
                    "the manifest defines no {} env",
                    env.name()
                )));
            }
        }
        let exports = self.load_exports().map_err(SessionError::Input)?;

        let header = self
            .header(&manifest, &exports, &host, admission.degraded)
            .map_err(SessionError::Audit)?;
        let (log, log_path, lock) = audit_log::start(
            &self.ceremony_dir.join(AUDIT_DIR),
            &self.actor,
            &t0.root_of_trust,
            operation,
            header,
            self.accept_clock_step,
        )
        .map_err(SessionError::Audit)?;
        let report = validate_all(&t0, exports.iter().map(|(_, e)| e.clone()).collect());
        let mut session = Session {
            t0,
            degraded: admission.degraded,
            log,
            log_path,
            actor: self.actor.clone(),
            report,
            dir: self.ceremony_dir.clone(),
            gate,
            _lock: lock,
        };
        session
            .record_inputs(&manifest, &exports)
            .map_err(SessionError::Audit)?;
        Ok(session)
    }

    /// Load and parse the Tier 1 operator exports.
    fn load_exports(&self) -> Result<Vec<(Input, Tier1Export)>, String> {
        let mut exports = Vec::new();
        for path in &self.tier1_paths()? {
            let input = load(path)?;
            let export = cross::parse_export(&input.text)
                .map_err(|e| format!("{} does not parse: {e}", path.display()))?;
            exports.push((input, export));
        }
        Ok(exports)
    }

    /// The facts of this run that head its audit file.
    fn header(
        &self,
        manifest: &Input,
        exports: &[(Input, Tier1Export)],
        host: &hostcheck::HostReport,
        degraded: bool,
    ) -> Result<Detail, String> {
        let failed: Vec<&str> = host.failures().map(|c| c.name).collect();
        let mut header = Detail::new()
            .text("tool_version", env!("CARGO_PKG_VERSION"))
            .and_then(|d| d.text("tier", "0"))
            .and_then(|d| d.text("env", self.env.map_or("none", Env::name)))
            .and_then(|d| d.flag("degraded", degraded))
            .and_then(|d| d.flag("dev_build", cfg!(feature = "dev")))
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
            .and_then(|d| d.flag("no_tier1_exports", self.no_tier1_exports))
            .map_err(|e| e.to_string())?;
        for (i, (input, _)) in exports.iter().enumerate() {
            header = header
                .sha256(&format!("tier1_export_{i}_sha256"), &input.sha256)
                .map_err(|e| e.to_string())?;
        }
        Ok(header)
    }
}

/// How a file is named in the audit log: relative to the ceremony directory
/// when it is inside, so the log carries no host paths and checks out on
/// another machine; a file from elsewhere is named by its file name alone.
pub fn audit_target(dir: &Path, path: &Path) -> String {
    match path.strip_prefix(dir) {
        Ok(rel) => rel.display().to_string(),
        Err(_) => format!(
            "<outside>/{}",
            path.file_name()
                .map_or_else(|| "?".to_owned(), |n| n.to_string_lossy().into_owned())
        ),
    }
}

impl Session {
    /// The audit name of `path` (see [`audit_target`]).
    pub fn target(&self, path: &Path) -> String {
        audit_target(&self.dir, path)
    }

    /// Append an entry to the audit log.
    pub fn record(
        &mut self,
        action: Action,
        target: &str,
        outcome: Outcome,
        detail: Detail,
    ) -> Result<(), String> {
        self.log
            .append(&self.actor, action, target, outcome, None, Some(detail))
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Record that the file at `path`, of `role`, was read or written.
    pub fn record_file(
        &mut self,
        role: &str,
        path: &Path,
        sha256: &Sha256Hex,
    ) -> Result<(), String> {
        let detail = Detail::new()
            .text("role", role)
            .and_then(|d| d.sha256("sha256", sha256))
            .map_err(|e| e.to_string())?;
        let target = self.target(path);
        self.record(Action::FileTransfer, &target, Outcome::Ok, detail)
    }

    /// Log a refusal that happened after the session opened, so the audit file
    /// ends with a verdict and not just its inputs. Returns `reason` for the
    /// caller to pass on; a failing log write is added to it, not hidden.
    pub fn refuse(&mut self, action: Action, target: &str, reason: &str) -> String {
        let logged = Detail::new()
            .text("reason", &reason.replace('\n', " "))
            .or_else(|_| Detail::new().text("reason", "see the screen"))
            .map_err(|e| e.to_string())
            .and_then(|d| self.record(action, target, Outcome::Failed, d));
        match logged {
            Ok(()) => reason.to_owned(),
            Err(e) => format!("{reason} (and the refusal could not be logged: {e})"),
        }
    }

    /// Refuse a run whose roster did not validate.
    pub fn require_valid_roster(&mut self, action: Action, target: &str) -> Result<(), String> {
        if self.report.ok() {
            return Ok(());
        }
        for e in &self.report.errors {
            error!("{}: {}", e.code, e.message);
        }
        Err(self.refuse(
            action,
            target,
            "the roster is invalid; run `roster validate`",
        ))
    }

    /// Run `work` for the CA `target`, and record why it was refused.
    pub fn audited<T>(
        &mut self,
        action: Action,
        target: &str,
        work: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        self.require_valid_roster(action, target)?;
        work(self).map_err(|e| self.refuse(action, target, &e))
    }

    /// Run the host check again, just before a CA key comes to exist in
    /// memory: collecting cards can take long enough for the host to change.
    pub fn recheck_host(&self, probe: &dyn HostProbe) -> Result<(), String> {
        let host = hostcheck::run(probe);
        hostcheck::admit(&host, Some(self.gate), self.degraded).map(drop)
    }

    /// Record what was loaded (the manifest, the exports) in the audit log.
    fn record_inputs(
        &mut self,
        manifest: &Input,
        exports: &[(Input, Tier1Export)],
    ) -> Result<(), String> {
        self.record_file("tier0-manifest", &manifest.path, &manifest.sha256)?;
        for (input, _) in exports {
            self.record_file("tier1-operators", &input.path, &input.sha256)?;
        }
        if self.degraded {
            let detail = Detail::new()
                .flag("degraded", true)
                .map_err(|e| e.to_string())?;
            self.record(Action::Degraded, "host-check", Outcome::Ok, detail)?;
        }
        Ok(())
    }
}

/// The verdict on the document alone, plus the cross-check against the Tier 1
/// exports (disjointness of the operators).
fn validate_all(t0: &Tier0Manifest, exports: Vec<Tier1Export>) -> Report {
    let mut report = tier0::validate(t0);
    let crossed = cross::check(t0, &exports);
    report.errors.extend(crossed.errors);
    report.warnings.extend(crossed.warnings);
    report
}

#[cfg(test)]
mod tests;
