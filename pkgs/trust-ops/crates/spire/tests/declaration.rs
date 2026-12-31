// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use trust_ops_spire::{Site, parse};

const TD: &str = "site-a.test";

fn good() -> Value {
    json!({
        "trust_domain": TD,
        "entries": [
            {"name": "node-iam", "spiffe_id": "spiffe://site-a.test/node/iam",
             "parent_id": "spiffe://site-a.test/spire/server", "selectors": ["unix:uid:1"]},
            {"name": "keystone", "spiffe_id": "spiffe://site-a.test/ns/keystone",
             "parent_id": "spiffe://site-a.test/node/iam",
             "selectors": ["k8s:ns:keystone", "k8s:sa:keystone"],
             "federates_with": ["site-b.test"], "x509_svid_ttl": 3600}
        ]
    })
}

fn read(bytes: &[u8]) -> Result<usize, String> {
    let peers = ["site-b.test".to_string()];
    let site = Site {
        trust_domain: TD,
        peers: &peers,
    };
    parse(bytes, &site)
        .map(|d| d.entries.len())
        .map_err(|e| e.0)
}

/// The good file after `change` is refused, and the reason names `why`.
fn refused(why: &str, change: impl FnOnce(&mut Value)) {
    let mut file = good();
    change(&mut file);
    let err = read(file.to_string().as_bytes()).expect_err(why);
    assert!(err.contains(why), "{why:?} not in {err:?}");
}

#[test]
fn a_node_and_a_workload_entry_are_read() {
    assert_eq!(read(good().to_string().as_bytes()), Ok(2));
}

#[test]
fn another_trust_domain_is_refused() {
    refused("trust_domain", |f| f["trust_domain"] = json!("site-b.test"));
}

#[test]
fn unlisted_fields_are_refused() {
    refused("admin", |f| f["entries"][1]["admin"] = json!(true));
    refused("downstream", |f| {
        f["entries"][1]["downstream"] = json!(true)
    });
    refused("version", |f| f["version"] = json!(1));
}

#[test]
fn a_key_twice_or_a_second_document_is_refused() {
    let file = good().to_string();
    let twice = file.replacen(r#""name":"keystone""#, r#""name":"keystone","name":"k""#, 1);
    assert_ne!(twice, file);
    assert!(read(twice.as_bytes()).unwrap_err().contains("duplicate"));
    assert!(read(format!("{file}{file}").as_bytes()).is_err());
}

#[test]
fn names_are_short_lower_case_and_unique() {
    refused("name", |f| f["entries"][1]["name"] = json!("Keystone"));
    refused("name", |f| f["entries"][1]["name"] = json!("a".repeat(64)));
    refused("twice", |f| f["entries"][1]["name"] = json!("node-iam"));
}

#[test]
fn ids_are_well_formed_and_of_the_site() {
    for id in [
        "spiffe://site-b.test/ns/x",
        "spiffe://site-a.test",
        "spiffe://site-a.test/ns//x",
        "spiffe://site-a.test/ns/..",
        "spiffe://site-a.test/ns/x/",
        "spiffe://site-a.test/ns/x y",
        "https://site-a.test/ns/x",
    ] {
        refused("spiffe_id", |f| f["entries"][1]["spiffe_id"] = json!(id));
    }
}

#[test]
fn selectors_are_required_and_shaped() {
    refused("selector", |f| f["entries"][1]["selectors"] = json!([]));
    refused("selector", |f| {
        f["entries"][1]["selectors"] = json!(["unix"])
    });
    refused("selector", |f| {
        f["entries"][1]["selectors"] = json!(["unix:"])
    });
}

#[test]
fn two_entries_spire_would_hold_once_are_refused() {
    refused("same", |f| {
        let mut copy = f["entries"][1].clone();
        copy["name"] = json!("again");
        copy["selectors"] = json!(["k8s:sa:keystone", "k8s:ns:keystone"]);
        f["entries"].as_array_mut().unwrap().push(copy);
    });
}

#[test]
fn only_declared_peers_are_federated_with() {
    refused("peer", |f| {
        f["entries"][1]["federates_with"] = json!(["site-c.test"])
    });
}

#[test]
fn an_empty_list_is_refused() {
    refused("empty", |f| f["entries"] = json!([]));
}

#[test]
fn node_entries_and_only_they_live_under_node() {
    refused("/node/", |f| {
        f["entries"][0]["spiffe_id"] = json!("spiffe://site-a.test/host/iam")
    });
    refused("/node/", |f| {
        f["entries"][1]["spiffe_id"] = json!("spiffe://site-a.test/node/k")
    });
    refused("/spire/", |f| {
        f["entries"][1]["spiffe_id"] = json!("spiffe://site-a.test/spire/server");
    });
}

#[test]
fn a_workload_parent_is_a_node_entry_of_the_file() {
    for parent in [
        "spiffe://site-a.test/node/other",
        "spiffe://site-a.test/spire/agent/join_token/x",
    ] {
        refused("parent_id", |f| {
            f["entries"][1]["parent_id"] = json!(parent)
        });
    }
}

#[test]
fn a_node_entry_takes_no_svid_fields() {
    refused("node entry", |f| {
        f["entries"][0]["x509_svid_ttl"] = json!(60)
    });
    refused("node entry", |f| {
        f["entries"][0]["dns_names"] = json!(["a.example"])
    });
    refused("node entry", |f| {
        f["entries"][0]["federates_with"] = json!(["site-b.test"])
    });
}
