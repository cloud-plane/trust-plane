// SPDX-License-Identifier: Apache-2.0
//! Tests of the parent module.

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
    w("proc/sys/kernel/core_pattern", "core\n");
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
fn a_piped_core_handler_is_a_leak_whatever_the_limit() {
    let d = tree(&[], HEADER, CORE0, Some("3\n"));
    std::fs::write(
        d.path().join("proc/sys/kernel/core_pattern"),
        "|/usr/lib/systemd/systemd-coredump %P\n",
    )
    .unwrap();
    assert_eq!(LinuxProbe::at(d.path()).core_dumps_disabled(), Ok(false));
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
