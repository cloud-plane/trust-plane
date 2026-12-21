// SPDX-License-Identifier: Apache-2.0
//! The host environment check (design 12.1, 12.6).
//!
//! Tier 0 refuses to start on a host that could leak a CA key: a network
//! interface up, active swap, core dumps enabled or ptrace not restricted.
//! Probes fail closed: a fact that cannot be determined counts as a failure.
//! The ceremony ISO hash check is not implemented yet and is reported as
//! `unchecked` (ROADMAP).

use std::fs;
use std::path::PathBuf;

use trust_ops_core::roster::Env;

/// How the host is inspected; the tests use a fake.
pub trait HostProbe {
    /// Names of the network interfaces that are up, loopback excluded.
    ///
    /// # Errors
    /// If they cannot be determined.
    fn interfaces_up(&self) -> Result<Vec<String>, String>;
    /// Whether any swap is active.
    ///
    /// # Errors
    /// If it cannot be determined.
    fn swap_active(&self) -> Result<bool, String>;
    /// Whether the soft core-dump limit is zero.
    ///
    /// # Errors
    /// If it cannot be determined.
    fn core_dumps_disabled(&self) -> Result<bool, String>;
    /// The Yama `ptrace_scope` value.
    ///
    /// # Errors
    /// If it cannot be determined (Yama absent, not Linux).
    fn ptrace_scope(&self) -> Result<u8, String>;
}

/// The lowest `ptrace_scope` accepted: 2 is admin-only attach, 3 no attach.
const MIN_PTRACE_SCOPE: u8 = 2;

/// One check and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Stable name.
    pub name: &'static str,
    /// Whether it passed.
    pub ok: bool,
    /// Why, for the transcript.
    pub detail: String,
}

/// All checks of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReport {
    /// The individual checks.
    pub checks: Vec<Check>,
}

impl HostReport {
    /// True when every check passed.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }

    /// The checks that failed.
    pub fn failures(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| !c.ok)
    }
}

/// A check from the result of looking: `Err` means it could not be determined.
fn check(name: &'static str, result: Result<(bool, String), String>) -> Check {
    match result {
        Ok((ok, detail)) => Check { name, ok, detail },
        Err(e) => Check {
            name,
            ok: false,
            detail: format!("cannot determine: {e}"),
        },
    }
}

/// Run every check.
#[must_use]
pub fn run(probe: &dyn HostProbe) -> HostReport {
    HostReport {
        checks: vec![
            check(
                "network",
                probe.interfaces_up().map(|up| {
                    if up.is_empty() {
                        (true, "no interface up".to_owned())
                    } else {
                        (false, format!("interface up: {}", up.join(", ")))
                    }
                }),
            ),
            check(
                "swap",
                probe
                    .swap_active()
                    .map(|a| (!a, if a { "swap is active" } else { "no swap" }.to_owned())),
            ),
            check(
                "core_dumps",
                probe.core_dumps_disabled().map(|d| {
                    (
                        d,
                        if d {
                            "core limit is 0"
                        } else {
                            "core dumps are enabled"
                        }
                        .to_owned(),
                    )
                }),
            ),
            check(
                "ptrace",
                probe.ptrace_scope().map(|s| {
                    (
                        s >= MIN_PTRACE_SCOPE,
                        format!("ptrace_scope {s} (need at least {MIN_PTRACE_SCOPE})"),
                    )
                }),
            ),
        ],
    }
}

/// The outcome of the start gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    /// The run bypassed a failing environment check.
    pub degraded: bool,
}

/// Decide whether the tool may start (design 12.6).
///
/// `--degraded` (a dev build's option) is refused when the selected env is
/// prod, even if every check passes: a prod ceremony never runs flagged as a
/// test.
///
/// # Errors
/// On a failing check without `--degraded`, or `--degraded` for prod.
pub fn admit(report: &HostReport, env: Option<Env>, degraded: bool) -> Result<Admission, String> {
    if degraded && env == Some(Env::Prod) {
        return Err("--degraded is refused for the prod env".into());
    }
    if !degraded && !report.ok() {
        let why: Vec<String> = report
            .failures()
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect();
        return Err(format!(
            "the host is not a ceremony host ({}); fix it (a dev build has --degraded for tests)",
            why.join("; ")
        ));
    }
    Ok(Admission { degraded })
}

/// The Linux probe, over a configurable filesystem root so tests can lay out
/// a fake `/proc` and `/sys`.
pub struct LinuxProbe {
    /// The root of the file tree the checks read (`/`, or a fixture in tests).
    root: PathBuf,
}

impl LinuxProbe {
    /// Probe the real host.
    #[must_use]
    pub fn host() -> Self {
        Self::at("/")
    }

    /// Probe a tree rooted at `root`.
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Read `rel` under the root.
    fn read(&self, rel: &str) -> Result<String, String> {
        let p = self.root.join(rel);
        fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    }
}

impl HostProbe for LinuxProbe {
    fn interfaces_up(&self) -> Result<Vec<String>, String> {
        let dir = self.root.join("sys/class/net");
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut up = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "lo" {
                continue;
            }
            let flags = self.read(&format!("sys/class/net/{name}/flags"))?;
            let bits = u64::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                .map_err(|e| format!("{name}: bad flags `{}`: {e}", flags.trim()))?;
            // IFF_UP
            if bits & 1 == 1 {
                up.push(name);
            }
        }
        up.sort();
        Ok(up)
    }

    fn swap_active(&self) -> Result<bool, String> {
        // First line is the header; any further line is an active swap area.
        Ok(self
            .read("proc/swaps")?
            .lines()
            .skip(1)
            .any(|l| !l.trim().is_empty()))
    }

    fn core_dumps_disabled(&self) -> Result<bool, String> {
        let limits = self.read("proc/self/limits")?;
        let line = limits
            .lines()
            .find(|l| l.starts_with("Max core file size"))
            .ok_or("no core file size line")?;
        let soft = line
            .trim_start_matches("Max core file size")
            .split_whitespace()
            .next()
            .ok_or("no soft limit")?;
        Ok(soft == "0")
    }

    fn ptrace_scope(&self) -> Result<u8, String> {
        let text = self.read("proc/sys/kernel/yama/ptrace_scope")?;
        text.trim()
            .parse()
            .map_err(|e| format!("bad ptrace_scope `{}`: {e}", text.trim()))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::HostProbe;

    pub struct Fake {
        pub up: Vec<&'static str>,
        pub swap: bool,
        pub core0: bool,
        pub scope: Result<u8, &'static str>,
    }

    impl Fake {
        pub fn good() -> Self {
            Self {
                up: vec![],
                swap: false,
                core0: true,
                scope: Ok(3),
            }
        }
    }

    impl HostProbe for Fake {
        fn interfaces_up(&self) -> Result<Vec<String>, String> {
            Ok(self.up.iter().map(|s| (*s).to_owned()).collect())
        }
        fn swap_active(&self) -> Result<bool, String> {
            Ok(self.swap)
        }
        fn core_dumps_disabled(&self) -> Result<bool, String> {
            Ok(self.core0)
        }
        fn ptrace_scope(&self) -> Result<u8, String> {
            self.scope.map_err(str::to_owned)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::testing::Fake;

    fn failing(f: &Fake) -> Vec<&'static str> {
        run(f).failures().map(|c| c.name).collect()
    }

    #[test]
    fn a_clean_host_passes() {
        assert!(run(&Fake::good()).ok());
    }

    #[test]
    fn each_check_fails_on_its_own() {
        let mut f = Fake::good();
        f.up = vec!["eth0"];
        assert_eq!(failing(&f), ["network"]);
        let mut f = Fake::good();
        f.swap = true;
        assert_eq!(failing(&f), ["swap"]);
        let mut f = Fake::good();
        f.core0 = false;
        assert_eq!(failing(&f), ["core_dumps"]);
        let mut f = Fake::good();
        f.scope = Ok(1);
        assert_eq!(failing(&f), ["ptrace"]);
    }

    #[test]
    fn an_undeterminable_fact_fails_closed() {
        let mut f = Fake::good();
        f.scope = Err("no yama");
        let r = run(&f);
        assert_eq!(failing(&f), ["ptrace"]);
        assert!(r.failures().all(|c| c.detail.contains("cannot determine")));
    }

    #[test]
    fn admission_rules() {
        let good = run(&Fake::good());
        let mut bad = Fake::good();
        bad.swap = true;
        let bad = run(&bad);

        assert_eq!(
            admit(&good, Some(Env::Prod), false),
            Ok(Admission { degraded: false })
        );
        assert!(admit(&bad, Some(Env::Dev), false).is_err());
        assert_eq!(
            admit(&bad, Some(Env::Dev), true),
            Ok(Admission { degraded: true })
        );
        // Degraded is refused for prod even on a clean host.
        assert!(admit(&good, Some(Env::Prod), true).is_err());
        assert!(admit(&bad, Some(Env::Prod), true).is_err());
    }

    fn tree(
        ifaces: &[(&str, &str)],
        swaps: &str,
        limits: &str,
        scope: Option<&str>,
    ) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let w = |rel: &str, text: &str| {
            let p = d.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        };
        for (n, flags) in ifaces {
            w(&format!("sys/class/net/{n}/flags"), flags);
        }
        w("proc/swaps", swaps);
        w("proc/self/limits", limits);
        if let Some(s) = scope {
            w("proc/sys/kernel/yama/ptrace_scope", s);
        }
        d
    }

    const HEADER: &str = "Filename\tType\tSize\tUsed\tPriority\n";
    const CORE0: &str = "Limit  Soft Limit  Hard Limit  Units\nMax core file size        0                    unlimited            bytes\n";

    #[test]
    fn the_linux_probe_reads_the_proc_and_sys_files() {
        let d = tree(
            &[("lo", "0x9\n"), ("eth0", "0x1002\n")],
            HEADER,
            CORE0,
            Some("3\n"),
        );
        let p = LinuxProbe::at(d.path());
        assert_eq!(p.interfaces_up(), Ok(vec![]));
        assert_eq!(p.swap_active(), Ok(false));
        assert_eq!(p.core_dumps_disabled(), Ok(true));
        assert_eq!(p.ptrace_scope(), Ok(3));
        assert!(run(&p).ok());
    }

    #[test]
    fn the_linux_probe_flags_each_leak() {
        let d = tree(
            &[("lo", "0x9\n"), ("eth0", "0x1003\n")],
            &format!("{HEADER}/swapfile\tfile\t1\t0\t-2\n"),
            "Max core file size        unlimited            unlimited            bytes\n",
            Some("0\n"),
        );
        let p = LinuxProbe::at(d.path());
        assert_eq!(p.interfaces_up(), Ok(vec!["eth0".to_owned()]));
        assert_eq!(p.swap_active(), Ok(true));
        assert_eq!(p.core_dumps_disabled(), Ok(false));
        assert_eq!(p.ptrace_scope(), Ok(0));
    }

    #[test]
    fn a_missing_yama_fails_closed() {
        let d = tree(&[], HEADER, CORE0, None);
        let p = LinuxProbe::at(d.path());
        assert!(p.ptrace_scope().is_err());
        assert!(!run(&p).ok());
    }
}
