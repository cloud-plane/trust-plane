// SPDX-License-Identifier: Apache-2.0
//! Output of `trust-ops spire`, with a real repository and no SPIRE server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

fn run(dir: &Path, program: &str, args: &[&str]) {
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The refused head is found before `spire-server` turns out to be missing.
#[test]
fn a_run_that_cannot_go_on_still_prints_its_alerts() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name);
    run(
        dir.path(),
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "signer"],
    );
    run(dir.path(), "git", &["init", "-q", "-b", "main", "repo"]);
    fs::create_dir(at("repo/spire")).unwrap();
    fs::write(
        at("repo/spire/site-a.test.json"),
        r#"{"trust_domain": "site-a.test", "entries": [{"name": "node-iam",
            "spiffe_id": "spiffe://site-a.test/node/iam",
            "parent_id": "spiffe://site-a.test/spire/server",
            "selectors": ["unix:uid:1"]}]}"#,
    )
    .unwrap();
    let commit = |extra: &[&str]| {
        let mut args = vec!["-c", "user.name=t", "-c", "user.email=t@test"];
        args.extend(extra);
        args.extend(["commit", "-q", "--allow-empty", "-m", "c"]);
        run(&at("repo"), "git", &args);
    };
    run(&at("repo"), "git", &["add", "spire"]);
    let key = format!("user.signingkey={}", at("signer").display());
    commit(&[
        "-c",
        "gpg.format=ssh",
        "-c",
        &key,
        "-c",
        "commit.gpgsign=true",
    ]);
    // as if a run had accepted the signed commit
    run(dir.path(), "git", &["init", "-q", "--bare", "state/clone"]);
    run(
        &at("state/clone"),
        "git",
        &["fetch", "-q", "../../repo", "main:refs/trust/accepted"],
    );
    commit(&[]);

    let public = fs::read_to_string(at("signer.pub")).unwrap();
    let settings = serde_json::json!({
        "url": at("repo"), "branch": "main", "state_dir": at("state"),
        "ssh_keys": [public.trim()], "gpg_key_files": [],
        "trust_domain": "site-a.test", "peers": [],
        "delete_limit": 1, "stale_after_seconds": 3600,
        "socket": at("api.sock"), "spire_server": at("no-spire-server"),
    });
    fs::write(at("settings.json"), settings.to_string()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_trust-ops"))
        .args(["spire", "apply", "--config"])
        .arg(at("settings.json"))
        .env_remove("JOURNAL_STREAM")
        .output()
        .unwrap();
    let printed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{printed}");
    let alerts: Vec<&str> = printed
        .lines()
        .filter(|l| l.starts_with("ALERT: "))
        .collect();
    assert_eq!(alerts.len(), 2, "{printed}");
    assert!(alerts[0].contains("no signature"), "{printed}");
    assert!(alerts[1].contains("No such file"), "{printed}");
}
