// SPDX-License-Identifier: Apache-2.0
//! Against an OpenBao that keeps what is written and hands it back.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::*;

/// The fake: what was written, by path.
#[derive(Default)]
struct Fake {
    stored: RefCell<BTreeMap<String, Value>>,
    writes: RefCell<Vec<String>>,
}

impl Fake {
    fn put(&self, path: &str, value: Value) {
        self.stored.borrow_mut().insert(path.to_owned(), value);
    }
}

impl Api for Fake {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, BaoError> {
        match method {
            "DELETE" => {
                self.stored.borrow_mut().remove(path);
                self.writes.borrow_mut().push(format!("delete {path}"));
            }
            "POST" => {
                self.writes.borrow_mut().push(path.to_owned());
                self.put(path, body.cloned().unwrap_or_default());
            }
            _ => {
                let stored = self.stored.borrow();
                if let Some(base) = path.strip_suffix(LIST) {
                    let prefix = format!("{base}/");
                    // issuers and keys are listed under one path, read under another
                    let keys: Vec<&str> = stored
                        .keys()
                        .filter_map(|k| k.strip_prefix(&prefix))
                        .filter(|k| !k.contains('/'))
                        .collect();
                    if keys.is_empty() {
                        return Ok(stored.get(path).cloned());
                    }
                    return Ok(Some(json!({ "keys": keys })));
                }
                if ["sys/mounts", "sys/auth", "sys/audit"].contains(&path) {
                    let prefix = format!("{path}/");
                    let table: Map<String, Value> = stored
                        .iter()
                        .filter_map(|(k, v)| {
                            let name = k.strip_prefix(&prefix)?;
                            Some((format!("{name}/"), v.clone()))
                        })
                        .collect();
                    return Ok(Some(table.into()));
                }
                return Ok(stored.get(path).cloned());
            }
        }
        Ok(Some(json!({})))
    }
}

fn declared() -> Declared {
    Declared::parse(
        br#"{
          "version": 1,
          "mounts": {"pki-infra": {"type": "pki", "max_lease_ttl": 3600}},
          "auth": {"cert": {"type": "cert"}},
          "policies": {"node-a": "path \"pki-infra/sign/node-a\" { capabilities = [\"update\"] }"},
          "objects": {
            "auth/cert/certs/node-a": {"certificate": "PEM", "allowed_common_names": ["a"]},
            "pki-infra/roles/node-a": {"allowed_domains": ["a"], "allow_any_name": false}
          }
        }"#,
    )
    .unwrap()
}

/// What is not as declared, as `(id, state)`.
fn drift(api: &Fake, declared: &Declared) -> Vec<(String, State)> {
    verify(api, declared)
        .unwrap()
        .into_iter()
        .filter(|f| f.state != State::Same)
        .map(|f| (f.id, f.state))
        .collect()
}

fn applied() -> Fake {
    let api = Fake::default();
    let findings = verify(&api, &declared()).unwrap();
    apply(&api, &declared(), &findings, |_| Ok(())).unwrap();
    api
}

fn unknown(found: &[(String, State)]) -> Vec<&str> {
    found
        .iter()
        .filter(|(_, s)| matches!(s, State::Unknown(_)))
        .map(|(id, _)| id.as_str())
        .collect()
}

#[test]
fn apply_leaves_nothing_to_report() {
    let api = applied();
    assert_eq!(drift(&api, &declared()), []);
}

#[test]
fn whatever_nobody_declared_is_reported() {
    let api = applied();
    api.put("sys/policies/acl/backdoor", json!({"policy": "x"}));
    api.put(
        "sys/policies/acl/default",
        json!({"policy": "path \"*\" {}"}),
    );
    api.put("auth/cert/certs/backdoor", json!({}));
    api.put("sys/mounts/kv", json!({"type": "kv"}));
    api.put("sys/quotas/rate-limit/q", json!({}));
    api.put("sys/namespaces/hidden", json!({}));
    api.put("identity/entity/id/e1", json!({"policies": ["node-a"]}));
    api.put("identity/entity/id/e2", json!({"policies": []}));
    api.put("auth/cert/config", json!({"disable_binding": true}));
    let found = drift(&api, &declared());
    let mut ids = unknown(&found);
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "auth/cert/certs/backdoor",
            "auth/cert/config",
            "identity/entity/id/e1",
            "sys/mounts/kv",
            "sys/namespaces/hidden",
            "sys/policies/acl/backdoor",
            "sys/policies/acl/default",
            "sys/quotas/rate-limit/q",
        ]
    );
}

#[test]
fn a_setting_nobody_declared_is_reported_and_put_back() {
    let api = applied();
    let mut role = api.stored.borrow()["pki-infra/roles/node-a"].clone();
    role["allow_subdomains"] = true.into();
    role["enforce_hostnames"] = false.into();
    api.put("pki-infra/roles/node-a", role);
    let State::Differs(mut keys) = drift(&api, &declared())[0].1.clone() else {
        panic!("not reported");
    };
    keys.sort_unstable();
    assert_eq!(keys, ["allow_subdomains", "enforce_hostnames"]);
    let findings = verify(&api, &declared()).unwrap();
    apply(&api, &declared(), &findings, |_| Ok(())).unwrap();
    let role = api.stored.borrow()["pki-infra/roles/node-a"].clone();
    assert_eq!(role["enforce_hostnames"], true);
}

#[test]
fn prune_deletes_what_is_named_or_nothing() {
    let api = applied();
    api.put("sys/policies/acl/old", json!({"policy": "x"}));
    api.put("sys/policies/acl/kept", json!({"policy": "x"}));
    api.put("sys/mounts/kv", json!({"type": "kv"}));
    let findings = verify(&api, &declared()).unwrap();
    for bad in [
        "sys/mounts/kv",
        "sys/policies/acl/node-a",
        "sys/policies/acl/nothing",
    ] {
        let ids = ["sys/policies/acl/old".to_owned(), bad.to_owned()];
        assert!(prune(&api, &findings, &ids, |_| Ok(())).is_err(), "{bad}");
    }
    assert!(api.stored.borrow().contains_key("sys/policies/acl/old"));
    let ids = ["sys/policies/acl/old".to_owned()];
    prune(&api, &findings, &ids, |_| Ok(())).unwrap();
    assert!(!api.stored.borrow().contains_key("sys/policies/acl/old"));
    assert!(api.stored.borrow().contains_key("sys/policies/acl/kept"));
}

#[test]
fn another_engine_at_the_path_is_not_replaced() {
    let api = Fake::default();
    api.put("sys/mounts/pki-infra", json!({"type": "kv"}));
    let findings = verify(&api, &declared()).unwrap();
    let e = apply(&api, &declared(), &findings, |_| Ok(())).unwrap_err();
    assert!(e.to_string().contains("not replaced"), "{e}");
    assert!(api.writes.borrow().is_empty());
}

#[test]
fn only_the_declared_intermediate_passes() {
    let cert =
        |body: &str| format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
    let mut declared = declared();
    declared
        .issuers
        .insert("pki-infra".into(), cert("INT") + &cert("ROOT"));
    let api = applied();
    assert_eq!(
        drift(&api, &declared),
        [("pki-infra/issuers".to_owned(), State::Missing)]
    );
    api.put("pki-infra/issuers?list=true", json!({"keys": ["i", "r"]}));
    api.put(
        "pki-infra/issuer/i",
        json!({"certificate": cert("INT"), "key_id": "k"}),
    );
    api.put(
        "pki-infra/issuer/r",
        json!({"certificate": cert("ROOT"), "key_id": ""}),
    );
    api.put("pki-infra/keys?list=true", json!({"keys": ["k"]}));
    assert_eq!(drift(&api, &declared), []);
    api.put("pki-infra/config/issuers", json!({"default": "i"}));
    assert_eq!(drift(&api, &declared), []);
    api.put("pki-infra/config/issuers", json!({"default": "r"}));
    assert_eq!(
        unknown(&drift(&api, &declared)),
        ["pki-infra/config/issuers"]
    );
    api.put("pki-infra/config/issuers", json!({"default": "i"}));
    api.put(
        "pki-infra/issuer/i",
        json!({"certificate": cert("EVIL"), "key_id": "k"}),
    );
    assert_eq!(unknown(&drift(&api, &declared)), ["pki-infra/issuer/i"]);
}

#[test]
fn what_verify_cannot_see_cannot_be_declared() {
    for bad in [
        r#"{"version": 1, "objects": {"sys/config/cors": {}}}"#,
        r#"{"version": 1, "objects": {"kv/data/x": {}}}"#,
        r#"{"version": 1, "mounts": {"a/b": {"type": "pki"}}}"#,
        r#"{"version": 1, "issuers": {"pki-infra": "PEM"}}"#,
        r#"{"version": 2}"#,
        r#"{"version": 1, "polices": {}}"#,
    ] {
        assert!(Declared::parse(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn names_cannot_leave_their_path() {
    assert_eq!(
        url("a/b c?x\r\n?list=true"),
        "/v1/a/b%20c%3Fx%0D%0A?list=true"
    );
}

#[test]
fn a_second_key_is_not_generated_over_a_waiting_one() {
    let api = Fake::default();
    api.put("pki-infra/keys?list=true", json!({"keys": ["k1"]}));
    let e = csr(&api, "pki-infra", &Subject::default()).unwrap_err();
    assert!(e.to_string().contains("bao delete pki-infra/key/k1"), "{e}");
    assert!(api.writes.borrow().is_empty());
}

#[test]
fn only_the_intermediate_itself_is_imported() {
    let api = Fake::default();
    let one = "-----BEGIN CERTIFICATE-----\n";
    assert!(import_signed(&api, "pki-spire", "no certificate").is_err());
    // with the root, the site's trust bundle would end at the root (design 13.2)
    let e = import_signed(&api, "pki-spire", &one.repeat(2)).unwrap_err();
    assert!(e.to_string().contains("without the root"), "{e}");
    assert!(api.writes.borrow().is_empty());
    import_signed(&api, "pki-spire", one).unwrap();
    assert_eq!(*api.writes.borrow(), ["pki-spire/intermediate/set-signed"]);
}

#[test]
fn a_tuned_built_in_engine_is_reported() {
    let api = applied();
    api.put(
        "sys/auth/token",
        json!({"type": "token", "config": {"token_type": "default-service", "max_lease_ttl": 0}}),
    );
    assert_eq!(unknown(&drift(&api, &declared())), Vec::<&str>::new());
    api.put(
        "sys/auth/token",
        json!({"type": "token", "config": {"max_lease_ttl": 999_999}}),
    );
    assert_eq!(unknown(&drift(&api, &declared())), ["sys/auth/token"]);
}

#[test]
fn undeclared_pki_maintenance_settings_are_reported() {
    let api = applied();
    api.put(
        "pki-infra/config/auto-tidy",
        json!({"enabled": false, "safety_buffer": 259_200}),
    );
    api.put(
        "pki-infra/config/crl",
        json!({"disable": false, "expiry": "72h"}),
    );
    assert_eq!(unknown(&drift(&api, &declared())), Vec::<&str>::new());
    api.put("pki-infra/config/auto-tidy", json!({"enabled": true}));
    api.put("pki-infra/config/crl", json!({"disable": true}));
    let found = drift(&api, &declared());
    let mut ids = unknown(&found);
    ids.sort_unstable();
    assert_eq!(ids, ["pki-infra/config/auto-tidy", "pki-infra/config/crl"]);
}

/// Tokens over the fake: what each is, and what it may do.
struct Holder<'a> {
    api: &'a Fake,
    policies: &'a str,
    may_write: bool,
}

impl Api for Holder<'_> {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, BaoError> {
        let revoked = self.policies == "root"
            && self
                .api
                .writes
                .borrow()
                .iter()
                .any(|w| w.ends_with("revoke-self"));
        match path {
            "auth/token/lookup-self" if revoked => Err(BaoError::Status {
                status: 403,
                message: "permission denied".into(),
            }),
            "auth/token/lookup-self" => Ok(Some(
                json!({"policies": [self.policies], "accessor": self.policies}),
            )),
            "sys/capabilities-self" => {
                let c = if self.may_write { "update" } else { "read" };
                Ok(Some(json!({"sys/policies/acl/bao-ci": [c]})))
            }
            "auth/token/lookup-accessor" => {
                let accessor = body
                    .and_then(|b| b["accessor"].as_str())
                    .unwrap_or_default();
                Ok(Some(
                    json!({"policies": [accessor.trim_start_matches("second-")]}),
                ))
            }
            _ => self.api.call(method, path, body),
        }
    }
}

#[test]
fn root_is_retired_only_with_another_writer_and_no_drift() {
    let fake = applied();
    fake.put(
        "auth/token/accessors?list=true",
        json!({"keys": ["root", "ci"]}),
    );
    let declared = declared();
    let token = |policies, may_write| Holder {
        api: &fake,
        policies,
        may_write,
    };
    let root = token("root", true);
    let revoked = || {
        fake.writes
            .borrow()
            .iter()
            .any(|w| w.ends_with("revoke-self"))
    };
    let refused = |writer: &Holder<'_>, why: &str| {
        let e = retire_root(&root, writer, &declared)
            .unwrap_err()
            .to_string();
        assert!(e.contains(why), "{e}");
        assert!(!revoked());
    };
    refused(&token("bao-verify", false), "cannot write");
    refused(&token("root", true), "root token too");
    fake.put(
        "auth/token/accessors?list=true",
        json!({"keys": ["root", "second-root"]}),
    );
    refused(&token("bao-ci", true), "another root token");
    fake.put(
        "auth/token/accessors?list=true",
        json!({"keys": ["root", "ci"]}),
    );
    fake.put("sys/policies/acl/backdoor", json!({"policy": ""}));
    refused(&token("bao-ci", true), "not as declared");
    fake.stored.borrow_mut().remove("sys/policies/acl/backdoor");
    retire_root(&root, &token("bao-ci", true), &declared).unwrap();
    assert!(revoked());
}

#[test]
fn a_self_signed_ca_is_made_once() {
    let api = Fake::default();
    // the fake hands nothing back from a write, as for an unmounted path
    let e = generate_ca(&api, "pki-db", "example dev-pki-db CA").unwrap_err();
    assert!(e.to_string().contains("is it mounted?"), "{e}");
    assert_eq!(*api.writes.borrow(), ["pki-db/root/generate/internal"]);
    let body = api.stored.borrow()["pki-db/root/generate/internal"].clone();
    assert_eq!(body["common_name"], "example dev-pki-db CA");
    assert_eq!(body["max_path_length"], 0);
    assert_eq!(body["ttl"], "8760h");

    let api = Fake::default();
    api.put("pki-db/issuers?list=true", json!({"keys": ["i"]}));
    let e = generate_ca(&api, "pki-db", "x").unwrap_err();
    assert!(e.to_string().contains("already has"), "{e}");
    assert!(api.writes.borrow().is_empty());
}

fn pem(body: &str) -> String {
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

/// `pki-db` with the CAs `old` (signing) and `new`, and `chain` declared.
fn two_cas(chain: &[&str]) -> (Fake, Declared) {
    let mut declared = Declared::parse(
        br#"{"version": 1, "mounts": {"pki-db": {"type": "pki", "max_lease_ttl": 3600}}}"#,
    )
    .unwrap();
    declared
        .issuers
        .insert("pki-db".into(), chain.iter().map(|c| pem(c)).collect());
    let api = Fake::default();
    api.put(
        "sys/mounts/pki-db",
        json!({"type": "pki", "config": {"max_lease_ttl": 3600}}),
    );
    api.put("pki-db/issuers?list=true", json!({"keys": ["old", "new"]}));
    for name in ["old", "new"] {
        api.put(
            &format!("pki-db/issuer/{name}"),
            json!({"certificate": pem(name), "key_id": format!("k-{name}")}),
        );
    }
    api.put("pki-db/keys?list=true", json!({"keys": ["k-old", "k-new"]}));
    api.put("pki-db/config/issuers", json!({"default": "old"}));
    (api, declared)
}

fn apply_all(api: &Fake, declared: &Declared) {
    let findings = verify(api, declared).unwrap();
    apply(api, declared, &findings, |_| Ok(())).unwrap();
}

#[test]
fn a_second_ca_is_made_beside_one_and_no_more() {
    let api = Fake::default();
    let e = next_ca(&api, "pki-db", "x").unwrap_err();
    assert!(e.to_string().contains("no CA yet"), "{e}");
    api.put("pki-db/issuers?list=true", json!({"keys": ["i"]}));
    // the fake hands nothing back from a write
    next_ca(&api, "pki-db", "x").unwrap_err();
    assert_eq!(*api.writes.borrow(), ["pki-db/root/generate/internal"]);
    api.writes.borrow_mut().clear();
    api.put("pki-db/issuers?list=true", json!({"keys": ["i", "j"]}));
    let e = next_ca(&api, "pki-db", "x").unwrap_err();
    assert!(e.to_string().contains("retire"), "{e}");
    assert!(api.writes.borrow().is_empty());
}

#[test]
fn the_first_declared_ca_signs_after_apply() {
    let (api, declared) = two_cas(&["old", "new"]);
    assert_eq!(drift(&api, &declared), []);

    let (api, declared) = two_cas(&["new", "old"]);
    assert_eq!(
        drift(&api, &declared),
        [(
            "pki-db/config/issuers".to_owned(),
            State::Differs(vec!["default".into()])
        )]
    );
    apply_all(&api, &declared);
    assert_eq!(
        api.stored.borrow()["pki-db/config/issuers"]["default"],
        "new"
    );
    assert_eq!(drift(&api, &declared), []);
}

#[test]
fn the_signer_is_not_switched_away_from_an_undeclared_ca() {
    let (api, declared) = two_cas(&["new"]);
    apply_all(&api, &declared);
    assert!(api.writes.borrow().is_empty());
    let findings = verify(&api, &declared).unwrap();
    // the signer is not deleted either
    for id in ["pki-db/issuer/old", "pki-db/key/k-old"] {
        prune(&api, &findings, &[id.to_owned()], |_| Ok(())).unwrap_err();
    }
}

#[test]
fn a_retired_ca_is_pruned_with_its_key() {
    let (api, declared) = two_cas(&["new"]);
    api.put("pki-db/config/issuers", json!({"default": "new"}));
    let findings = verify(&api, &declared).unwrap();
    let ids = ["pki-db/issuer/old", "pki-db/key/k-old"].map(str::to_owned);
    prune(&api, &findings, &ids, |_| Ok(())).unwrap();
    assert_eq!(
        *api.writes.borrow(),
        ["delete pki-db/issuer/old", "delete pki-db/key/k-old"]
    );
}
