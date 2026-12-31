// SPDX-License-Identifier: Apache-2.0
//! A whole run (design 14.3): real repository, real `spire-server`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use serde_json::{Value, json};
use trust_ops_spire::{Mode, Report, Settings, reconcile};

use common::{Server, Site};

const APPLY: Mode = Mode::Apply {
    prune: Vec::new(),
    max_deletions: None,
};

struct Node {
    site: Site,
    server: Server,
    settings: Settings,
}

fn entry(name: &str, uid: u32) -> Value {
    json!({"name": name, "spiffe_id": format!("spiffe://site-a.test/ns/{name}"),
           "parent_id": "spiffe://site-a.test/node/iam", "selectors": [format!("unix:uid:{uid}")]})
}

/// The declaration with the node entry and the named workloads.
fn file(workloads: &[&str]) -> Value {
    let mut entries = vec![json!({
        "name": "node-iam", "spiffe_id": "spiffe://site-a.test/node/iam",
        "parent_id": "spiffe://site-a.test/spire/server", "selectors": ["unix:uid:1"]
    })];
    entries.extend(
        workloads
            .iter()
            .zip(10..)
            .map(|(name, uid)| entry(name, uid)),
    );
    json!({"trust_domain": "site-a.test", "entries": entries})
}

impl Node {
    fn new() -> Option<Self> {
        let server = common::server()?;
        let site = Site::new();
        fs::create_dir(site.path("repo/spire")).unwrap();
        let public = fs::read_to_string(site.path("signer.pub")).unwrap();
        let settings: Settings = serde_json::from_value(json!({
            "url": site.path("repo"), "branch": "main", "state_dir": site.path("state"),
            "ssh_keys": [public.trim()], "gpg_key_files": [],
            "trust_domain": "site-a.test", "peers": ["site-b.test"],
            "delete_limit": 1, "stale_after_seconds": 3600,
            "socket": server.dir.path().join("api.sock"),
            "spire_server": server.binary,
        }))
        .unwrap();
        Some(Self {
            site,
            server,
            settings,
        })
    }

    fn declare(&self, file: &Value) -> String {
        fs::write(
            self.site.path("repo/spire/site-a.test.json"),
            file.to_string(),
        )
        .unwrap();
        self.site.git(&["add", "spire"]);
        self.site.commit("declare", "signer")
    }

    fn run(&self, mode: &Mode) -> Report {
        reconcile(&self.settings, mode).unwrap()
    }

    /// IDs SPIRE holds, sorted.
    fn held(&self) -> Vec<String> {
        let shown = self.server.run(&["entry", "show", "-output", "json"]);
        let shown: Value = serde_json::from_slice(&shown).unwrap();
        let mut ids: Vec<_> = shown["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    }

    fn remove(&self, id: &str) {
        self.server.run(&["entry", "delete", "-entryID", id]);
    }
}

#[test]
fn the_declaration_is_applied_and_kept() {
    let Some(node) = Node::new() else { return };
    let commit = node.declare(&file(&["a"]));
    let report = node.run(&APPLY);
    assert_eq!(report.changes, ["create git.node-iam", "create git.a"]);
    assert_eq!(report.applied.as_deref(), Some(commit.as_str()));
    assert!(
        !report.failed && report.alerts.is_empty(),
        "{:?}",
        report.alerts
    );
    assert_eq!(node.held(), ["git.a", "git.node-iam"]);
    assert!(node.run(&APPLY).changes.is_empty());

    node.remove("git.a");
    assert_eq!(node.run(&APPLY).changes, ["create git.a"]);

    node.declare(&file(&["b"]));
    assert_eq!(node.run(&APPLY).changes, ["delete git.a", "create git.b"]);
    assert_eq!(node.held(), ["git.b", "git.node-iam"]);
}

#[test]
fn verify_reports_and_writes_nothing() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    let report = node.run(&Mode::Verify);
    assert_eq!(report.changes, ["create git.node-iam", "create git.a"]);
    assert_eq!(report.applied, None);
    assert!(node.held().is_empty());
}

#[test]
fn a_refused_file_leaves_the_accepted_one_in_force() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    node.run(&APPLY);
    let mut bad = file(&["b"]);
    bad["entries"][1]["admin"] = json!(true);
    node.declare(&bad);
    node.remove("git.a");
    let report = node.run(&APPLY);
    assert!(report.failed);
    assert!(
        report.alerts.iter().any(|a| a.contains("admin")),
        "{:?}",
        report.alerts
    );
    assert_eq!(node.held(), ["git.a", "git.node-iam"]);
}

#[test]
fn a_foreign_entry_stays_until_it_is_named() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    node.run(&APPLY);
    node.server.run(&[
        "entry",
        "create",
        "-entryID",
        "manual",
        "-spiffeID",
        "spiffe://site-a.test/manual",
        "-parentID",
        "spiffe://site-a.test/node/iam",
        "-selector",
        "unix:uid:99",
    ]);
    let report = node.run(&APPLY);
    assert!(!report.failed);
    assert!(
        report.alerts.iter().any(|a| a.contains("manual")),
        "{:?}",
        report.alerts
    );
    assert!(node.held().contains(&"manual".to_string()));
    let pruned = node.run(&Mode::Apply {
        prune: vec!["manual".into()],
        max_deletions: None,
    });
    assert_eq!(pruned.changes, ["delete manual"]);
    assert!(!node.held().contains(&"manual".to_string()));
}

#[test]
fn many_deletions_wait_for_an_operator() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a", "b"]));
    node.run(&APPLY);
    node.declare(&file(&["c"]));
    let report = node.run(&APPLY);
    assert!(
        report.failed && report.changes.is_empty(),
        "{:?}",
        report.changes
    );
    assert_eq!(node.held(), ["git.a", "git.b", "git.node-iam"]);
    let allowed = node.run(&Mode::Apply {
        prune: Vec::new(),
        max_deletions: Some(2),
    });
    assert!(!allowed.failed);
    assert_eq!(node.held(), ["git.c", "git.node-iam"]);
}

#[test]
fn a_peer_without_a_bundle_writes_nothing() {
    let Some(node) = Node::new() else { return };
    let mut federated = file(&["a"]);
    federated["entries"][1]["federates_with"] = json!(["site-b.test"]);
    node.declare(&federated);
    let report = node.run(&APPLY);
    assert!(report.failed);
    assert!(
        report.alerts.iter().any(|a| a.contains("site-b.test")),
        "{:?}",
        report.alerts
    );
    assert!(node.held().is_empty());
}

#[test]
fn a_repository_that_stays_away_is_alerted_on() {
    let Some(mut node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    node.run(&APPLY);
    fs::rename(node.site.path("repo"), node.site.path("away")).unwrap();
    let report = node.run(&APPLY);
    assert!(
        !report.failed && report.alerts.is_empty(),
        "{:?}",
        report.alerts
    );
    node.settings.stale_after_seconds = 0;
    std::thread::sleep(std::time::Duration::from_secs(1));
    let report = node.run(&APPLY);
    assert!(
        report.alerts.iter().any(|a| a.contains("behind")),
        "{:?}",
        report.alerts
    );
}

/// `spire-server` exits 0 for a refused entry: here SPIRE already holds one
/// with the same IDs and selectors.
#[test]
fn a_refused_write_fails_the_run() {
    let Some(node) = Node::new() else { return };
    node.server.run(&[
        "entry",
        "create",
        "-entryID",
        "manual",
        "-spiffeID",
        "spiffe://site-a.test/ns/a",
        "-parentID",
        "spiffe://site-a.test/node/iam",
        "-selector",
        "unix:uid:10",
    ]);
    let commit = node.declare(&file(&["a"]));
    let report = node.run(&APPLY);
    assert!(report.failed);
    assert_eq!(report.accepted.as_deref(), Some(commit.as_str()));
    assert_eq!(report.applied, None);
    assert!(
        report.alerts.iter().any(|a| a.contains("similar entry")),
        "{:?}",
        report.alerts
    );
    assert_eq!(node.held(), ["git.node-iam", "manual"]);
}

/// A write SPIRE refuses on every run must not keep the others from being made
/// (design 14.3), and only what was written is listed.
#[test]
fn a_refused_write_leaves_the_others_made() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    node.run(&APPLY);
    let mut next = file(&["a", "b"]);
    next["entries"][1]["dns_names"] = json!([""]);
    node.declare(&next);
    let report = node.run(&APPLY);
    assert!(report.failed);
    assert_eq!(report.changes, ["create git.b"]);
    assert!(
        report
            .alerts
            .iter()
            .any(|a| a.starts_with("update git.a (dns_names): ")),
        "{:?}",
        report.alerts
    );
    assert_eq!(node.held(), ["git.a", "git.b", "git.node-iam"]);
}

#[test]
fn a_run_that_cannot_go_on_keeps_its_alerts() {
    let Some(node) = Node::new() else { return };
    node.declare(&file(&["a"]));
    node.run(&APPLY);
    node.site.commit("unlisted", "stranger");
    let error = reconcile(
        &node.settings,
        &Mode::Apply {
            prune: vec!["mistyped".into()],
            max_deletions: None,
        },
    )
    .unwrap_err();
    assert!(error.why.contains("mistyped"), "{}", error.why);
    assert!(
        error.alerts.iter().any(|a| a.contains("signature")),
        "{:?}",
        error.alerts
    );
}
