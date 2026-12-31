// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use trust_ops_spire::{Declaration, Site, data_json, parse, parse_show, plan};

fn declaration() -> Declaration {
    let file = json!({
        "trust_domain": "site-a.test",
        "entries": [
            {"name": "keystone", "spiffe_id": "spiffe://site-a.test/ns/keystone",
             "parent_id": "spiffe://site-a.test/node/iam",
             "selectors": ["unix:user:b", "k8s:ns:x:y"], "x509_svid_ttl": 3600},
            {"name": "node-iam", "spiffe_id": "spiffe://site-a.test/node/iam",
             "parent_id": "spiffe://site-a.test/spire/server", "selectors": ["unix:uid:1"]}
        ]
    });
    let site = Site {
        trust_domain: "site-a.test",
        peers: &[],
    };
    parse(file.to_string().as_bytes(), &site).unwrap()
}

/// An entry as `spire-server` 1.16.0 prints it.
fn printed(id: &str, path: &str, parent: &str, selectors: &[(&str, &str)], ttl: u32) -> Value {
    let selectors: Vec<_> = selectors
        .iter()
        .map(|(t, v)| json!({"type": t, "value": v}))
        .collect();
    json!({
        "admin": false, "created_at": "1798722169", "dns_names": [], "downstream": false,
        "expires_at": "0", "federates_with": [], "hint": "", "id": id, "jwt_svid_ttl": 0,
        "parent_id": {"path": parent, "trust_domain": "site-a.test"}, "revision_number": "1",
        "selectors": selectors, "spiffe_id": {"path": path, "trust_domain": "site-a.test"},
        "store_svid": false, "wit_svid_ttl": 0, "x509_svid_ttl": ttl
    })
}

fn node() -> Value {
    printed(
        "git.node-iam",
        "/node/iam",
        "/spire/server",
        &[("unix", "uid:1")],
        0,
    )
}

fn keystone() -> Value {
    printed(
        "git.keystone",
        "/ns/keystone",
        "/node/iam",
        &[("k8s", "ns:x:y"), ("unix", "user:b")],
        3600,
    )
}

fn run(entries: &[Value], limit: usize) -> Result<trust_ops_spire::Plan, String> {
    let show = json!({"entries": entries, "next_page_token": ""}).to_string();
    let live = parse_show(show.as_bytes()).unwrap();
    plan(&declaration(), &live, limit).map_err(|e| e.to_string())
}

fn names(entries: &[trust_ops_spire::Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

#[test]
fn an_empty_server_gets_node_entries_first() {
    let plan = run(&[], 5).unwrap();
    assert_eq!(names(&plan.create), ["node-iam", "keystone"]);
    assert!(plan.delete.is_empty() && plan.update.is_empty() && plan.foreign.is_empty());
}

#[test]
fn what_is_as_declared_is_left_alone() {
    let plan = run(&[node(), keystone()], 5).unwrap();
    assert!(plan.create.is_empty() && plan.delete.is_empty() && plan.update.is_empty());
}

#[test]
fn every_field_is_compared() {
    for (field, value) in [
        ("admin", json!(true)),
        ("downstream", json!(true)),
        ("store_svid", json!(true)),
        ("expires_at", json!("1798722999")),
        ("hint", json!("h")),
        ("x509_svid_ttl", json!(60)),
        ("dns_names", json!(["a.example"])),
        ("selectors", json!([{"type": "unix", "value": "user:b"}])),
        ("a_field_of_a_later_spire", json!("set")),
    ] {
        let mut changed = keystone();
        changed[field] = value;
        let plan = run(&[node(), changed], 5).unwrap();
        assert_eq!(plan.update.len(), 1, "{field}");
        assert_eq!(plan.update[0].fields, [field]);
    }
}

#[test]
fn a_managed_entry_that_is_not_declared_goes_and_others_are_reported() {
    let old = printed("git.old", "/ns/old", "/node/gone", &[("unix", "uid:2")], 0);
    let old_node = printed(
        "git.gone",
        "/node/gone",
        "/spire/server",
        &[("unix", "uid:3")],
        0,
    );
    let manual = printed("18cfeb8e", "/manual", "/node/iam", &[("unix", "user:m")], 0);
    let plan = run(&[node(), keystone(), old_node, manual, old], 5).unwrap();
    assert_eq!(
        plan.delete,
        ["git.old", "git.gone"],
        "workload entries go first"
    );
    assert_eq!(plan.foreign, ["18cfeb8e"]);
}

#[test]
fn too_many_deletions_write_nothing() {
    let old: Vec<_> = (0..3)
        .map(|i| {
            let id = format!("git.old-{i}");
            printed(&id, "/ns/old", "/node/iam", &[("unix", "uid:9")], 0)
        })
        .collect();
    assert!(run(&old, 3).is_ok());
    assert!(run(&old, 2).unwrap_err().contains("limit is 2"));
}

#[test]
fn a_listing_that_is_not_whole_or_readable_is_refused() {
    for show in [
        r#"{"entries": [], "next_page_token": "more"}"#,
        r#"{"next_page_token": ""}"#,
        r#"{"entries": [{"hint": ""}]}"#,
        "Error: connection refused",
    ] {
        assert!(parse_show(show.as_bytes()).is_err(), "{show}");
    }
}

#[test]
fn entries_are_written_with_their_git_id_and_string_ids() {
    let entries = declaration().entries;
    let data: Value = serde_json::from_str(&data_json(&entries)).unwrap();
    assert_eq!(
        data["entries"][0],
        json!({
            "entry_id": "git.keystone",
            "spiffe_id": "spiffe://site-a.test/ns/keystone",
            "parent_id": "spiffe://site-a.test/node/iam",
            "selectors": [{"type": "k8s", "value": "ns:x:y"}, {"type": "unix", "value": "user:b"}],
            "federates_with": [], "dns_names": [], "hint": "",
            "x509_svid_ttl": 3600, "jwt_svid_ttl": 0
        })
    );
}
