// SPDX-License-Identifier: Apache-2.0
//! The start of every Tier 0 ceremony command (design 12.5, 12.6).
//!
//! Order matters: the provenance checks and the host gate come before anything
//! is trusted, the audit header records exactly what was loaded, and the
//! validation verdict is computed from the pinned document and the exports.
//! `roster validate` and the `ca` commands share it, so they cannot drift.

use std::path::{Path, PathBuf};

use clap::{Args as ClapArgs, ValueHint};
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::cross::{self, Tier1Export};
use trust_ops_core::roster::tier0::{self, CaKind, Tier0Manifest};
use trust_ops_core::roster::{self, Env, Report};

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
    /// commit). Required.
    #[arg(long)]
    pub manifest_sha256: Option<String>,
    /// Bypass a failing host check, and the inputs a ceremony needs. Only a
    /// dev build has the option; the shipped binary cannot be told to.
    #[cfg_attr(feature = "dev", arg(long))]
    #[cfg_attr(not(feature = "dev"), arg(skip))]
    pub degraded: bool,
    /// Name recorded as the actor. A run that has one writes its audit file;
    /// required.
    #[arg(long)]
    pub actor: Option<String>,
    /// Run without Tier 1 operator exports: for a ceremony before any operator
    /// exists. Recorded in the audit log, and refused when `tier1/` holds some.
    #[arg(long)]
    pub no_tier1_exports: bool,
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

/// What a command acts on, which decides how strict its gates are.
///
/// `--env` selects the CAs of a run, but the root is global: it signs every
/// env's transport CA, prod included. So a run that touches the root counts as
/// prod for every gate (a dev build and `--degraded` are refused), whatever `--env` says.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    /// Nothing beyond `--env`.
    Env,
    /// The root CA.
    Root,
    /// A read that exports nothing secret (`card list`, `card attest`: tags and
    /// hashes). Gated by `--env` alone, so a dev `--degraded` run may inspect a
    /// root holder's card; anything that writes, clears, exports or decrypts is
    /// an [`Self::Object`] scope and stays gated as prod.
    Inspect,
    /// One PIV object of one card: the root's if it is where a root holder's
    /// share lives.
    Object {
        /// The card's serial.
        serial: &'a str,
        /// The PIV object.
        object: &'a str,
    },
}

impl Scope<'_> {
    /// The env the gates are applied for.
    #[must_use]
    pub fn effective_env(self, t0: &Tier0Manifest, env: Env) -> Env {
        let root = match self {
            Self::Env => false,
            Self::Root => true,
            Self::Inspect => false,
            Self::Object { serial, object } => t0.root.holders.iter().any(|h| {
                h.piv_object_for(CaKind::Root).eq_ignore_ascii_case(object)
                    && t0
                        .custodians
                        .iter()
                        .any(|c| c.name == h.name && c.card_serial == serial)
            }),
        };
        if root { Env::Prod } else { env }
    }
}

/// The dev build's own test hook: with this set, a run on the root is gated as
/// its `--env` says, so the tests and the lab can run root ceremonies on
/// virtual cards. It exists only in a dev build, which is never shipped; the
/// shipped binary has no such path. The unit tests, which call the commands
/// in-process with a stub host, run the root as their `--env` says; the
/// refusal itself is tested through the binary.
#[must_use]
pub fn root_hatch() -> bool {
    cfg!(test)
        || (cfg!(feature = "dev") && std::env::var_os("TRUST_OPS_SIMULATED_ROOT_OK").is_some())
}

impl SessionArgs {
    /// The env of the run. A root CA ceremony may give none; it then runs as
    /// `dev`, which only the build's own checks see: the root counts as prod
    /// for every gate whatever this says, and no root code reads the env.
    #[must_use]
    pub fn env(&self) -> Env {
        self.env.unwrap_or(Env::Dev)
    }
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
    /// The ceremony directory, which audit targets are relative to.
    pub dir: PathBuf,
}

impl SessionArgs {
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

    /// Where this run's audit file goes: only a run with an actor is audited.
    fn audit_dir(&self) -> Option<PathBuf> {
        self.actor
            .as_ref()
            .map(|_| self.ceremony_dir.join(AUDIT_DIR))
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
    /// `--degraded` run may leave them out.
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
        if self.degraded() {
            return Ok(());
        }
        if self.manifest_sha256.is_none() {
            return Err(
                "--manifest-sha256 is required (compare the hash with the signed commit)".into(),
            );
        }
        if !self.no_tier1_exports && self.tier1_paths()?.is_empty() {
            return Err(self.missing_exports());
        }
        if self.actor.is_none() {
            return Err("--actor is required (every ceremony is audited)".into());
        }
        Ok(())
    }

    /// Open the session: provenance, host gate, parsing, audit header and the
    /// validation verdict. `operation` names the audit file.
    pub fn open(&self, operation: &str, probe: &dyn HostProbe) -> Result<Session, String> {
        self.open_scoped(operation, probe, Scope::Env)
    }

    /// [`Self::open`] for a command that acts on `scope`.
    pub fn open_scoped(
        &self,
        operation: &str,
        probe: &dyn HostProbe,
        scope: Scope<'_>,
    ) -> Result<Session, String> {
        if self.env.is_none() && !matches!(scope, Scope::Root) {
            return Err(
                "--env is required (only a root CA ceremony runs without one: it signs every env)"
                    .into(),
            );
        }
        self.refuse_unfit_build()?;
        self.require_inputs()?;

        let manifest = load(&self.manifest_path())?;
        if let Some(pin) = &self.manifest_sha256 {
            roster::verify_pin(manifest.text.as_bytes(), pin)
                .map_err(|e| format!("{}: {e}", manifest.path.display()))?;
        }
        let t0: Tier0Manifest = tier0::parse(&manifest.text)
            .map_err(|e| format!("{} does not parse: {e}", manifest.path.display()))?;
        let (gate, hatch) = self.gate_for(&t0, scope)?;
        let host = hostcheck::run(probe);
        let admission = hostcheck::admit(
            &host,
            Some(if hatch { self.env() } else { gate }),
            self.degraded(),
        )?;
        for c in host.failures() {
            warn!("host {}: {}", c.name, c.detail);
        }
        if let Some(env) = self.env {
            if t0.env(env).is_none() {
                return Err(format!("the manifest defines no {env:?} env"));
            }
        }
        let exports = self.load_exports()?;

        let actor = self.actor.clone().unwrap_or_else(|| "unknown".into());
        let mut log = match self.audit_dir() {
            Some(dir) => Some(self.start_log(
                &t0,
                &manifest,
                &exports,
                &host,
                admission.degraded,
                &dir,
                &actor,
                operation,
            )?),
            None => None,
        };
        if let Some((log, _)) = log.as_mut() {
            record_inputs(
                log,
                &actor,
                &self.ceremony_dir,
                &manifest,
                &exports,
                admission.degraded,
            )?;
        }

        let report = validate_all(&t0, exports);
        Ok(Session {
            t0,
            degraded: admission.degraded,
            log,
            actor,
            report,
            dir: self.ceremony_dir.clone(),
        })
    }

    /// Refuse prod in a dev build. A dev build has a lowered threshold floor,
    /// the `--degraded` bypass, so it must not produce a
    /// verdict, a share or a certificate for prod, on any command.
    fn refuse_unfit_build(&self) -> Result<(), String> {
        if cfg!(feature = "dev") && self.env == Some(Env::Prod) {
            return Err("a dev build refuses prod".into());
        }
        Ok(())
    }

    /// The env the gates run for, and whether the test hatch lifts the root's
    /// extra refusals. The gates run for the env the scope counts as: the root
    /// signs every env, so it counts as prod whatever `--env` says, and a dev
    /// build (or `--degraded`) cannot act on its cards; a dev build may run
    /// the root's ceremonies, whose certificate is marked "(DEV)".
    fn gate_for(&self, t0: &Tier0Manifest, scope: Scope<'_>) -> Result<(Env, bool), String> {
        let gate = scope.effective_env(t0, self.env());
        let rooted = gate != self.env();
        // A dev build may run the root's own ceremonies (`ca init`, `ca sign`):
        // its root certificate carries a "(DEV)" mark in the name, which the
        // shipped `ca sign` refuses, so it cannot pass as a prod root. Cards
        // and shares of the root stay behind the prod gate.
        let dev_root = cfg!(feature = "dev") && matches!(scope, Scope::Root);
        let hatch = rooted && (root_hatch() || dev_root);
        if rooted && !hatch {
            let why = "it signs every env, so it always counts as prod";
            if self.degraded() {
                return Err(format!("--degraded is refused for the root CA: {why}"));
            }
            if cfg!(feature = "dev") {
                return Err(format!("a dev build refuses the root CA: {why}"));
            }
        }
        Ok((gate, hatch))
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

    /// Open the audit file and write its header, if an audit directory was given.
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
            .and_then(|d| {
                d.text(
                    "env",
                    &self.env.map_or_else(
                        || "none".to_owned(),
                        |e| format!("{e:?}").to_ascii_lowercase(),
                    ),
                )
            })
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
        audit_log::start(dir, actor, &t0.root_of_trust, operation, header)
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

/// The verdict on the document alone, plus the cross-check against the Tier 1
/// exports (disjointness of the operators).
fn validate_all(t0: &Tier0Manifest, exports: Vec<(Input, Tier1Export)>) -> Report {
    let mut report = tier0::validate(t0);
    let only: Vec<Tier1Export> = exports.into_iter().map(|(_, e)| e).collect();
    let crossed = cross::check(t0, &only);
    report.errors.extend(crossed.errors);
    report.warnings.extend(crossed.warnings);
    report
}

/// Record what was loaded (the manifest, the exports) in the audit log.
fn record_inputs(
    log: &mut AuditLog,
    actor: &str,
    dir: &Path,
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
            &audit_target(dir, &input.path),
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

#[cfg(all(test, feature = "dev"))]
mod dev_build_tests {
    use super::*;
    use crate::hostcheck::testing::Fake;

    /// Every command opens a session, so the refusal here covers them all.
    #[test]
    fn the_dev_build_refuses_prod_in_every_command() {
        let args = SessionArgs {
            ceremony_dir: "/nonexistent".into(),
            env: Some(Env::Prod),
            manifest_sha256: None,
            degraded: true,
            actor: None,
            no_tier1_exports: false,
        };
        let err = args.open("test", &Fake::good()).err().unwrap();
        assert!(err.contains("refuses prod"), "{err}");
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn t0() -> Tier0Manifest {
        let person = |i: u32| {
            serde_json::json!({
                "name": format!("t0-{i}"), "fingerprint": format!("{:040X}", i),
                "public_key_armor": "x", "card_serial": format!("T0-{i}")
            })
        };
        let holders = |names: &[&str]| -> Vec<serde_json::Value> {
            names
                .iter()
                .map(|n| serde_json::json!({"name": n}))
                .collect()
        };
        let mut moved = holders(&["t0-2"]);
        moved[0]["piv_object"] = "5f0042".into();
        let doc = serde_json::json!({
            "root_of_trust": "x", "custodians": [person(1), person(2), person(3)],
            "root": {"threshold": 1, "holders": [holders(&["t0-1"])[0].clone(), moved[0].clone()]},
            "envs": {"dev": {"transport": {"threshold": 1, "holders": holders(&["t0-3"])}}}
        });
        tier0::parse(&doc.to_string()).unwrap()
    }

    #[test]
    fn the_root_and_only_the_roots_objects_count_as_prod() {
        let t0 = t0();
        assert_eq!(Scope::Env.effective_env(&t0, Env::Dev), Env::Dev);
        assert_eq!(Scope::Root.effective_env(&t0, Env::Dev), Env::Prod);
        let at = |serial, object| Scope::Object { serial, object }.effective_env(&t0, Env::Dev);
        assert_eq!(at("T0-1", "5fc10d"), Env::Prod, "the derived root object");
        assert_eq!(at("T0-1", "5FC10D"), Env::Prod, "case does not matter");
        assert_eq!(at("T0-2", "5f0042"), Env::Prod, "an override");
        assert_eq!(at("T0-2", "5fc10d"), Env::Dev, "the override moved it");
        assert_eq!(at("T0-3", "5fc10d"), Env::Dev, "not a root holder");
        assert_eq!(at("T0-1", "5fc10e"), Env::Dev, "another CA's object");
        assert_eq!(at("OTHER", "5fc10d"), Env::Dev, "another card");
        assert_eq!(
            Scope::Inspect.effective_env(&t0, Env::Dev),
            Env::Dev,
            "an inspection of a root holder's card follows --env"
        );
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    fn args(dir: &Path) -> SessionArgs {
        SessionArgs {
            ceremony_dir: dir.to_path_buf(),
            env: Some(Env::Dev),
            manifest_sha256: Some("0".repeat(64)),
            degraded: false,
            actor: Some("tester".into()),
            no_tier1_exports: false,
        }
    }

    #[test]
    fn the_inputs_are_found_by_their_place_in_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(TIER1_DIR)).unwrap();
        for n in ["b.json", "a.json"] {
            std::fs::write(dir.path().join(TIER1_DIR).join(n), "{}").unwrap();
        }
        let a = args(dir.path());
        assert_eq!(a.manifest_path(), dir.path().join("tier0.json"));
        assert_eq!(a.audit_dir(), Some(dir.path().join("audit")));
        let names: Vec<_> = a
            .tier1_paths()
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["a.json", "b.json"], "in name order");
        let mut no_actor = args(dir.path());
        no_actor.actor = None;
        assert_eq!(no_actor.audit_dir(), None, "no actor, no audit file");
    }

    #[test]
    fn a_stray_entry_among_the_exports_is_refused() {
        for stray in ["notes.txt", "sub", "export.json.bak"] {
            let dir = tempfile::tempdir().unwrap();
            let t1 = dir.path().join(TIER1_DIR);
            std::fs::create_dir(&t1).unwrap();
            std::fs::write(t1.join("a.json"), "{}").unwrap();
            if stray == "sub" {
                std::fs::create_dir(t1.join(stray)).unwrap();
            } else {
                std::fs::write(t1.join(stray), "x").unwrap();
            }
            let err = args(dir.path()).tier1_paths().unwrap_err();
            assert!(err.contains("holds exports only"), "{stray}: {err}");
        }
    }

    #[test]
    fn an_export_left_beside_the_manifest_is_named_in_the_refusal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(MANIFEST_FILE), "{}").unwrap();
        std::fs::write(dir.path().join("export.json"), "{}").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "x").unwrap();
        let err = args(dir.path()).require_inputs().unwrap_err();
        assert!(err.contains("no Tier 1 exports"), "{err}");
        assert!(err.contains("tier1/"), "says where they go: {err}");
        assert!(err.contains("export.json"), "names the stray file: {err}");
        assert!(!err.contains("notes.txt"), "only *.json is named: {err}");
    }

    #[test]
    fn a_missing_directory_or_missing_exports_are_refused() {
        let err = args(Path::new("/nonexistent/ceremony"))
            .require_inputs()
            .unwrap_err();
        assert!(err.contains("is not a directory"), "{err}");
        let dir = tempfile::tempdir().unwrap();
        let err = args(dir.path()).require_inputs().unwrap_err();
        assert!(err.contains("no Tier 1 exports"), "{err}");
        std::fs::create_dir(dir.path().join(TIER1_DIR)).unwrap();
        std::fs::write(dir.path().join(TIER1_DIR).join("a.json"), "{}").unwrap();
        assert!(args(dir.path()).require_inputs().is_ok());
        let mut a = args(dir.path());
        a.actor = None;
        assert!(a.require_inputs().unwrap_err().contains("--actor"));
        a.manifest_sha256 = None;
        assert!(
            a.require_inputs()
                .unwrap_err()
                .contains("--manifest-sha256")
        );
    }
}
