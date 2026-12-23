// SPDX-License-Identifier: Apache-2.0
//! The session: the ceremony directory's layout and what it refuses.

use super::*;

fn args(dir: &Path) -> SessionArgs {
    SessionArgs {
        ceremony_dir: dir.to_path_buf(),
        env: Some(Env::Dev),
        manifest_sha256: "0".repeat(64),
        degraded: false,
        actor: "tester".into(),
        no_tier1_exports: false,
        accept_clock_step: false,
        simulated_root: false,
    }
}

/// Every command opens a session, so the refusal here covers them all.
#[cfg(feature = "dev")]
#[test]
fn the_dev_build_refuses_prod_in_every_command() {
    let mut a = args(Path::new("/nonexistent"));
    a.env = Some(Env::Prod);
    a.degraded = true;
    let err = a
        .open("test", &crate::hostcheck::testing::Fake::good())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("refuses prod"), "{err}");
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
    let names: Vec<_> = a
        .tier1_paths()
        .unwrap()
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["a.json", "b.json"], "in name order");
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
}
