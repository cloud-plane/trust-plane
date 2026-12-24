// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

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
