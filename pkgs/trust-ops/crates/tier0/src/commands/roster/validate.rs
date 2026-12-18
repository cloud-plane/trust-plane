// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 roster validate` (design 12.5, 12.6).
//!
//! Order matters: the host gate and the provenance checks come before anything
//! is trusted, the audit header records exactly what was loaded, and the
//! verdict is appended after the validation.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::audit::{Action, AuditLog, Detail, Outcome, Sha256Hex};
use trust_ops_core::roster::cross::{self, Tier1Export};
use trust_ops_core::roster::tier0::{self, Tier0Manifest};
use trust_ops_core::roster::{self, Env, Report};

use super::super::audit_log;
use crate::hostcheck::{self, HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// The Tier 0 custody document (JSON).
    #[arg(long)]
    manifest: PathBuf,
    /// Environment of this run (selects the CAs; `--degraded` is refused for
    /// prod). The whole document is validated regardless.
    #[arg(long)]
    env: Env,
    /// Tier 1 operator exports (`trust-ops roster export-operators`), one per
    /// site, for the disjointness check. Required outside `--degraded`.
    #[arg(long = "tier1-operators", num_args = 1.., value_name = "FILE")]
    tier1_operators: Vec<PathBuf>,
    /// sha256 the operators pinned for the manifest (compare it with the signed
    /// commit). Required outside `--degraded`.
    #[arg(long)]
    manifest_sha256: Option<String>,
    /// Bypass a failing host check, for tests only. Refused for prod.
    #[arg(long)]
    degraded: bool,
    /// Directory for the per-ceremony audit file. Required outside
    /// `--degraded`.
    #[arg(long, requires = "actor")]
    audit_dir: Option<PathBuf>,
    /// Name recorded as the actor.
    #[arg(long)]
    actor: Option<String>,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    match execute(args, &LinuxProbe::host()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("roster validate refused: {e}");
            ExitCode::FAILURE
        }
    }
}

/// An input file as loaded.
struct Input {
    path: PathBuf,
    text: String,
    sha256: Sha256Hex,
}

fn load(path: &Path) -> Result<Input, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let sha256 = Sha256Hex::of(text.as_bytes());
    Ok(Input {
        path: path.to_path_buf(),
        text,
        sha256,
    })
}

fn require_outside_degraded(args: &Args) -> Result<(), String> {
    if args.degraded {
        return Ok(());
    }
    if args.manifest_sha256.is_none() {
        return Err(
            "--manifest-sha256 is required (compare the hash with the signed commit)".into(),
        );
    }
    if args.tier1_operators.is_empty() {
        return Err("--tier1-operators is required for the disjointness check".into());
    }
    if args.audit_dir.is_none() {
        return Err("--audit-dir and --actor are required (every ceremony is audited)".into());
    }
    Ok(())
}

/// Returns whether the roster is valid; `Err` means the tool refused to run.
fn execute(args: &Args, probe: &dyn HostProbe) -> Result<bool, String> {
    require_outside_degraded(args)?;

    let manifest = load(&args.manifest)?;
    if let Some(pin) = &args.manifest_sha256 {
        roster::verify_pin(manifest.text.as_bytes(), pin)
            .map_err(|e| format!("{}: {e}", args.manifest.display()))?;
    }
    let host = hostcheck::run(probe);
    let admission = hostcheck::admit(&host, Some(args.env), args.degraded)?;
    for c in host.failures() {
        eprintln!("warning host {}: {}", c.name, c.detail);
    }

    let t0: Tier0Manifest = tier0::parse(&manifest.text)
        .map_err(|e| format!("{} does not parse: {e}", args.manifest.display()))?;
    if t0.env(args.env).is_none() {
        return Err(format!("the manifest defines no {:?} env", args.env));
    }
    let mut exports: Vec<(Input, Tier1Export)> = Vec::new();
    for path in &args.tier1_operators {
        let input = load(path)?;
        let export = cross::parse_export(&input.text)
            .map_err(|e| format!("{} does not parse: {e}", path.display()))?;
        exports.push((input, export));
    }

    let mut log = match (&args.audit_dir, &args.actor) {
        (Some(dir), Some(actor)) => Some(start_log(
            args,
            &t0,
            &manifest,
            &exports,
            &host,
            admission.degraded,
            dir,
            actor,
        )?),
        _ => None,
    };
    if let Some((log, _)) = log.as_mut() {
        record_inputs(log, &args.actor, &manifest, &exports, admission.degraded)?;
    }

    let mut report = tier0::validate(&t0);
    let only: Vec<Tier1Export> = exports.into_iter().map(|(_, e)| e).collect();
    let crossed = cross::check(&t0, &only);
    report.errors.extend(crossed.errors);
    report.warnings.extend(crossed.warnings);
    render(&report);

    if let Some((log, path)) = log.as_mut() {
        let verdict = if report.ok() {
            Outcome::Ok
        } else {
            Outcome::Failed
        };
        let detail = Detail::new()
            .number("errors", report.errors.len() as u64)
            .and_then(|d| d.number("warnings", report.warnings.len() as u64))
            .map_err(|e| e.to_string())?;
        log.append(
            actor_name(&args.actor),
            Action::RosterValidate,
            &args.manifest.display().to_string(),
            verdict,
            None,
            Some(detail),
        )
        .map_err(|e| e.to_string())?;
        eprintln!("audit log: {}", path.display());
    }
    Ok(report.ok())
}

fn actor_name(actor: &Option<String>) -> &str {
    actor.as_deref().unwrap_or("unknown")
}

#[allow(clippy::too_many_arguments)]
fn start_log(
    args: &Args,
    t0: &Tier0Manifest,
    manifest: &Input,
    exports: &[(Input, Tier1Export)],
    host: &hostcheck::HostReport,
    degraded: bool,
    dir: &Path,
    actor: &str,
) -> Result<(AuditLog, PathBuf), String> {
    let failed: Vec<&str> = host.failures().map(|c| c.name).collect();
    let mut header = Detail::new()
        .text("tool_version", env!("CARGO_PKG_VERSION"))
        .and_then(|d| d.text("tier", "0"))
        .and_then(|d| d.text("env", &format!("{:?}", args.env).to_ascii_lowercase()))
        .and_then(|d| d.flag("degraded", degraded))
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
    audit_log::start(dir, actor, &t0.root_of_trust, "tier0-validate", header)
}

fn record_inputs(
    log: &mut AuditLog,
    actor: &Option<String>,
    manifest: &Input,
    exports: &[(Input, Tier1Export)],
    degraded: bool,
) -> Result<(), String> {
    let actor = actor_name(actor);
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

fn render(report: &Report) {
    for w in &report.warnings {
        println!("warning {}: {}", w.code, w.message);
    }
    for e in &report.errors {
        println!("error {}: {}", e.code, e.message);
    }
    if report.ok() {
        println!("tier 0 roster ok ({} warnings)", report.warnings.len());
    } else {
        println!("tier 0 roster INVALID ({} errors)", report.errors.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostcheck::testing::Fake;
    use std::fs;

    const ARMOR: &str =
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----";

    fn doc() -> String {
        let custodians: Vec<_> = (1..=8)
            .map(|i| {
                format!(
                    r#"{{"name":"t0-{i}","fingerprint":"{:040X}","public_key_armor":"{}","card_serial":"T0-{i}"}}"#,
                    0x1000 + i,
                    ARMOR.replace('\n', "\\n")
                )
            })
            .collect();
        let holders = |obj: &str| {
            (1..=8)
                .map(|i| format!(r#"{{"name":"t0-{i}","piv_object":"{obj}"}}"#))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            r#"{{"root_of_trust":"example","custodians":[{}],
            "root":{{"threshold":5,"holders":[{}]}},
            "envs":{{"dev":{{"transport":{{"threshold":3,"passphrase_layer":true,"holders":[{}]}}}},
                     "prod":{{"transport":{{"threshold":3,"passphrase_layer":true,"holders":[{}]}}}}}}}}"#,
            custodians.join(","),
            holders("5f0001"),
            holders("5f0002"),
            holders("5f0003")
        )
    }

    fn export(op_fp: u32, serial: &str) -> String {
        format!(
            r#"{{"version":1,"env":"dev","site":"loc","operators":[{{"name":"op-1","fingerprint":"{op_fp:040X}","card_serial":"{serial}"}}]}}"#
        )
    }

    struct Setup {
        _dir: tempfile::TempDir,
        args: Args,
        audit: PathBuf,
    }

    fn setup(manifest: &str, export_text: &str, env: Env, degraded: bool, pin: bool) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("tier0.json");
        let e = dir.path().join("dus.json");
        fs::write(&m, manifest).unwrap();
        fs::write(&e, export_text).unwrap();
        let audit = dir.path().join("audit");
        let args = Args {
            manifest: m,
            env,
            tier1_operators: vec![e],
            manifest_sha256: pin.then(|| Sha256Hex::of(manifest.as_bytes()).as_str().to_owned()),
            degraded,
            audit_dir: Some(audit.clone()),
            actor: Some("tester".into()),
        };
        Setup {
            _dir: dir,
            args,
            audit,
        }
    }

    fn log_text(s: &Setup) -> String {
        let f = fs::read_dir(&s.audit).unwrap().next().unwrap().unwrap();
        fs::read_to_string(f.path()).unwrap()
    }

    #[test]
    fn a_valid_roster_passes_and_the_audit_chain_verifies() {
        let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
        assert_eq!(execute(&s.args, &Fake::good()), Ok(true));
        let f = fs::read_dir(&s.audit).unwrap().next().unwrap().unwrap();
        trust_ops_core::audit::verify(&f.path(), None).unwrap();
        let text = log_text(&s);
        assert!(text.contains("tier0_sha256"), "{text}");
        assert!(text.contains("roster_validate"), "{text}");
        assert!(text.contains(r#""iso":"unchecked""#), "{text}");
        assert!(!text.contains("PGP"), "no key material in the log");
    }

    #[test]
    fn an_overlap_fails_the_run_and_is_audited() {
        let s = setup(&doc(), &export(0x1001, "T1-1"), Env::Dev, false, true);
        assert_eq!(execute(&s.args, &Fake::good()), Ok(false));
        assert!(log_text(&s).contains(r#""outcome":"failed""#));
    }

    #[test]
    fn a_wrong_pin_refuses_before_anything_is_written() {
        let mut s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
        s.args.manifest_sha256 = Some("0".repeat(64));
        assert!(execute(&s.args, &Fake::good()).is_err());
        assert!(!s.audit.exists());
    }

    #[test]
    fn the_pin_exports_and_audit_are_required_outside_degraded() {
        let mut s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, false);
        assert!(execute(&s.args, &Fake::good()).is_err(), "no pin");
        s.args.manifest_sha256 = Some(Sha256Hex::of(doc().as_bytes()).as_str().to_owned());
        s.args.tier1_operators.clear();
        assert!(execute(&s.args, &Fake::good()).is_err(), "no exports");
        let mut s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
        s.args.audit_dir = None;
        s.args.actor = None;
        assert!(execute(&s.args, &Fake::good()).is_err(), "no audit");
    }

    #[test]
    fn a_failing_host_refuses_unless_degraded_and_stamps_the_log() {
        let mut bad = Fake::good();
        bad.swap = true;
        let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, false, true);
        assert!(execute(&s.args, &bad).is_err());
        assert!(!s.audit.exists());

        let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Dev, true, true);
        assert_eq!(execute(&s.args, &bad), Ok(true));
        let text = log_text(&s);
        assert!(text.contains(r#""degraded":true"#), "{text}");
        assert!(text.contains(r#""host_check":"fail""#), "{text}");
        assert!(text.contains(r#""action":"degraded""#), "{text}");
    }

    #[test]
    fn degraded_is_refused_for_prod() {
        let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Prod, true, true);
        assert!(execute(&s.args, &Fake::good()).is_err());
    }

    #[test]
    fn an_env_missing_from_the_document_is_refused() {
        let s = setup(&doc(), &export(0x2001, "T1-1"), Env::Stage, false, true);
        let err = execute(&s.args, &Fake::good()).unwrap_err();
        assert!(err.contains("no Stage env"), "{err}");
    }
}
