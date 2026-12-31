// SPDX-License-Identifier: Apache-2.0
//! The plan and the `-data` file against a real `spire-server` on SQLite. The
//! package check names the binary; without it the test does nothing.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use serde_json::json;
use trust_ops_spire::{Declaration, Plan, Site, data_json, parse, parse_show, plan};

use common::Server;

fn current(server: &Server, declaration: &Declaration) -> Plan {
    let shown = server.run(&["entry", "show", "-output", "json"]);
    plan(declaration, &parse_show(&shown).unwrap(), 5).unwrap()
}

fn declaration(ttl: u32) -> Declaration {
    let file = json!({
        "trust_domain": "site-a.test",
        "entries": [
            {"name": "node-iam", "spiffe_id": "spiffe://site-a.test/node/iam",
             "parent_id": "spiffe://site-a.test/spire/server",
             "selectors": ["unix:uid:2", "unix:uid:1"]},
            {"name": "keystone", "spiffe_id": "spiffe://site-a.test/ns/keystone",
             "parent_id": "spiffe://site-a.test/node/iam",
             "selectors": ["unix:user:b", "k8s:ns:x:y", "unix:user:a"],
             "federates_with": ["site-c.test", "site-b.test"],
             "dns_names": ["z.example", "a.example"], "hint": "h",
             "x509_svid_ttl": ttl, "jwt_svid_ttl": 60}
        ]
    });
    let peers = ["site-b.test".to_string(), "site-c.test".to_string()];
    let site = Site {
        trust_domain: "site-a.test",
        peers: &peers,
    };
    parse(file.to_string().as_bytes(), &site).unwrap()
}

#[test]
fn what_is_written_is_found_as_declared() {
    let Some(server) = common::server() else {
        return;
    };
    // SPIRE federates only with a trust domain whose bundle it holds.
    let bundle = server.file("bundle.pem", &server.run(&["bundle", "show"]));
    for peer in ["spiffe://site-b.test", "spiffe://site-c.test"] {
        server.run(&["bundle", "set", "-id", peer, "-path", &bundle]);
    }

    let wanted = declaration(3600);
    let missing = current(&server, &wanted);
    assert_eq!(missing.create.len(), 2);
    server.write("create", &data_json(&missing.create));

    let after = current(&server, &wanted);
    let differing: Vec<_> = after.update.iter().map(|u| &u.fields).collect();
    assert!(differing.is_empty(), "{differing:?}");
    assert!(after.create.is_empty() && after.delete.is_empty() && after.foreign.is_empty());

    let changed = declaration(1200);
    let update = current(&server, &changed).update;
    assert_eq!(update.len(), 1);
    assert_eq!(update[0].fields, ["x509_svid_ttl"]);
    server.write("update", &data_json(update.iter().map(|u| &u.entry)));
    assert!(current(&server, &changed).update.is_empty());
}
