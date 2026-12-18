// SPDX-License-Identifier: Apache-2.0
//! `trust-ops-tier0 env check`

use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_core::roster::Env;

use crate::hostcheck::{self, HostProbe, LinuxProbe};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// Environment the host is meant for.
    #[arg(long)]
    env: Option<Env>,
    /// Report a failing check without failing. Only a dev build has the
    /// option, and it is refused for prod.
    #[cfg_attr(feature = "dev", arg(long))]
    #[cfg_attr(not(feature = "dev"), arg(skip))]
    degraded: bool,
}

/// Run the command.
pub fn run(args: &Args) -> ExitCode {
    execute(args, &LinuxProbe::host())
}

/// Probe the host and print the verdict; `probe` is the host or a test double.
fn execute(args: &Args, probe: &dyn HostProbe) -> ExitCode {
    let report = hostcheck::run(probe);
    for c in &report.checks {
        println!(
            "{} {}: {}",
            if c.ok { "ok  " } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    println!("iso: unchecked (the ceremony ISO hash check is not implemented)");
    match hostcheck::admit(&report, args.env, cfg!(feature = "dev") && args.degraded) {
        Ok(a) if a.degraded && !report.ok() => {
            println!("DEGRADED: the host would be refused");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            println!("host ok");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostcheck::testing::Fake;

    fn args(env: Option<Env>, degraded: bool) -> Args {
        Args { env, degraded }
    }

    #[test]
    fn exit_codes_follow_the_admission_rules() {
        let good = Fake::good();
        let mut bad = Fake::good();
        bad.swap = true;
        assert_eq!(
            execute(&args(Some(Env::Prod), false), &good),
            ExitCode::SUCCESS
        );
        assert_eq!(
            execute(&args(Some(Env::Dev), false), &bad),
            ExitCode::FAILURE
        );
    }

    #[cfg(feature = "dev")]
    #[test]
    fn a_dev_build_may_report_a_failing_host_but_never_for_prod() {
        let good = Fake::good();
        let mut bad = Fake::good();
        bad.swap = true;
        assert_eq!(
            execute(&args(Some(Env::Dev), true), &bad),
            ExitCode::SUCCESS
        );
        assert_eq!(
            execute(&args(Some(Env::Prod), true), &good),
            ExitCode::FAILURE
        );
    }

    #[cfg(not(feature = "dev"))]
    #[test]
    fn the_shipped_build_ignores_degraded_even_if_a_caller_sets_it() {
        let mut bad = Fake::good();
        bad.swap = true;
        assert_eq!(
            execute(&args(Some(Env::Dev), true), &bad),
            ExitCode::FAILURE
        );
    }
}
