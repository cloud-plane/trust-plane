// SPDX-License-Identifier: Apache-2.0
//! The gate's table.

use super::*;
use trust_ops_core::roster::tier0;

fn t0() -> Tier0Manifest {
    let person = |i: u32| {
        serde_json::json!({
            "name": format!("t0-{i}"), "fingerprint": format!("{:040X}", i),
            "public_key_armor": "x", "card_serial": format!("T0-{i}")
        })
    };
    let holders = |names: &[&str]| -> Vec<serde_json::Value> {
        names
            .iter()
            .map(|n| serde_json::json!({"name": n}))
            .collect()
    };
    let mut moved = holders(&["t0-2"]);
    moved[0]["piv_object"] = "5f0042".into();
    let ca = |names: &[&str]| serde_json::json!({"threshold": 1, "holders": holders(names)});
    let site = |domain: &str, object: &str| {
        serde_json::json!({"sites": {"site-a": {
            "trust_domain": domain, "piv_object": object, "transport": ca(&["t0-3"])}}})
    };
    let doc = serde_json::json!({
        "root_of_trust": "x", "custodians": [person(1), person(2), person(3)],
        "root": {"threshold": 1, "holders": [holders(&["t0-1"])[0].clone(), moved[0].clone()]},
        "envs": {
            "dev": site("site-a.dev.test", "5fc10e"),
            "prod": site("site-a.prod.test", "5fc110")
        }
    });
    tier0::parse(&doc.to_string()).unwrap()
}

fn object<'a>(serial: &'a str, object: &'a str) -> Scope<'a> {
    Scope::Object { serial, object }
}

#[test]
fn root_and_prod_objects_count_as_prod() {
    let t0 = t0();
    let shipped = Run {
        dev_build: false,
        degraded: false,
        env: Some(Env::Dev),
        simulated_root: false,
    };
    let gate = |scope| admit_scope(shipped, &t0, scope).unwrap();
    assert_eq!(gate(Scope::Env), Env::Dev);
    assert_eq!(gate(Scope::Root), Env::Prod);
    assert_eq!(gate(object("T0-1", "5fc10d")), Env::Prod, "the root object");
    assert_eq!(
        gate(object("T0-1", "5FC10D")),
        Env::Prod,
        "case does not matter"
    );
    assert_eq!(gate(object("T0-2", "5f0042")), Env::Prod, "an override");
    assert_eq!(gate(object("T0-3", "5fc110")), Env::Prod, "prod transport");
    assert_eq!(
        gate(object("T0-2", "5fc10d")),
        Env::Dev,
        "the override moved it"
    );
    assert_eq!(
        gate(object("T0-3", "5fc10d")),
        Env::Dev,
        "not a root holder"
    );
    assert_eq!(gate(object("T0-3", "5fc10e")), Env::Dev, "dev transport");
    assert_eq!(gate(object("OTHER", "5fc10d")), Env::Dev, "another card");
    assert_eq!(
        gate(Scope::Inspect),
        Env::Dev,
        "an inspection follows --env"
    );
}

#[test]
fn the_dev_build_stays_away_from_prod_and_the_roots_cards() {
    let t0 = t0();
    let dev = Run {
        dev_build: true,
        degraded: true,
        env: Some(Env::Dev),
        simulated_root: false,
    };
    let prod = Run {
        env: Some(Env::Prod),
        ..dev
    };
    let err = admit_scope(prod, &t0, Scope::Env).unwrap_err();
    assert!(err.contains("refuses prod"), "{err}");
    for scope in [object("T0-1", "5fc10d"), object("T0-3", "5fc110")] {
        let err = admit_scope(dev, &t0, scope).unwrap_err();
        assert!(err.contains("--degraded is refused"), "{err}");
        let calm = Run {
            degraded: false,
            ..dev
        };
        let err = admit_scope(calm, &t0, scope).unwrap_err();
        assert!(err.contains("a dev build refuses"), "{err}");
        let hooked = Run {
            simulated_root: true,
            ..dev
        };
        assert_eq!(admit_scope(hooked, &t0, scope), Ok(Env::Dev));
    }
    assert_eq!(
        admit_scope(dev, &t0, Scope::Root),
        Ok(Env::Dev),
        "a dev build's own root ceremony, marked (DEV)"
    );
}
