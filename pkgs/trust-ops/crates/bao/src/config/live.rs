// SPDX-License-Identifier: Apache-2.0
//! What OpenBao holds, against the declaration: first everything declared, then
//! everything there, so that nothing escapes by not being mentioned.

use serde_json::{Map, Value, json};

use super::compare::differences;
use super::{Api, CA_MOUNTS, Declared, Finding, State, list};
use crate::BaoError;

/// The `default` policy as OpenBao ships it.
const DEFAULT_POLICY: &str = include_str!("default.hcl");
/// Engines every OpenBao has, at their paths.
const BUILTIN_MOUNTS: [(&str, &str); 3] = [
    ("cubbyhole", "cubbyhole"),
    ("identity", "identity"),
    ("sys", "system"),
];

/// Whether the object at `path` is of a kind [`verify`] enumerates.
pub(super) fn inspects(d: &Declared, path: &str) -> bool {
    let part: Vec<&str> = path.split('/').collect();
    match part.as_slice() {
        ["auth", "token", "roles", _] => true,
        ["auth", m, "certs", _] => d.auth_type(m) == Some("cert"),
        ["auth", m, "role", _] => matches!(d.auth_type(m), Some("approle" | "jwt" | "oidc")),
        ["auth", m, "config"] => matches!(d.auth_type(m), Some("cert" | "jwt" | "oidc")),
        ["identity", "group", "name", _] | ["sys", "quotas", "rate-limit", _] => true,
        [m, "roles", _] => d.mount_type(m) == Some("pki"),
        [
            m,
            "config",
            "urls" | "cluster" | "acme" | "crl" | "auto-tidy" | "issuers",
        ] => d.mount_type(m) == Some("pki"),
        [m, "keys", _] => d.mount_type(m) == Some("transit"),
        _ => false,
    }
}

/// Compare OpenBao with the declaration. Reads only.
///
/// # Errors
/// On a failed read: a comparison with holes is no comparison.
pub fn verify(api: &dyn Api, declared: &Declared) -> Result<Vec<Finding>, BaoError> {
    let mut run = Run {
        api,
        declared,
        out: Vec::new(),
    };
    run.engines()?;
    run.policies()?;
    run.objects()?;
    run.globals()?;
    Ok(run.out)
}

/// One verification.
struct Run<'a> {
    /// Where to read.
    api: &'a dyn Api,
    /// What is expected.
    declared: &'a Declared,
    /// What was found.
    out: Vec<Finding>,
}

impl Run<'_> {
    /// Record a declared thing.
    fn declared(&mut self, id: String, state: State, command: String) {
        self.out.push(Finding {
            why: self.declared.why.get(&id).cloned(),
            id,
            state,
            command: Some(command),
            prunable: false,
        });
    }

    /// Record something nobody declared.
    fn unknown(&mut self, id: String, reason: &str, prunable: bool) {
        self.out.push(Finding {
            id,
            state: State::Unknown(reason.to_owned()),
            why: None,
            command: None,
            prunable,
        });
    }

    /// Mounts, auth methods, audit devices, and what each mount holds.
    fn engines(&mut self) -> Result<(), BaoError> {
        let d = self.declared;
        for (table, declared) in [
            ("sys/mounts", &d.mounts),
            ("sys/auth", &d.auth),
            ("sys/audit", &d.audit),
        ] {
            let live = self.api.call("GET", table, None)?.unwrap_or_default();
            let mut live: Map<String, Value> = live
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.strip_suffix('/')?.to_owned(), v.clone())))
                .collect();
            for (name, want) in declared {
                let id = format!("{table}/{name}");
                let state = match live.remove(name) {
                    None => State::Missing,
                    Some(found) => compared(&id, want, &flatten(table, &found)),
                };
                let command = engine_command(table, name, want);
                self.declared(id, state, command);
            }
            for (name, found) in live {
                let kind = found
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let builtin = match table {
                    "sys/mounts" => BUILTIN_MOUNTS.contains(&(name.as_str(), kind)),
                    "sys/auth" => name == "token" && kind == "token",
                    _ => false,
                };
                let id = format!("{table}/{name}");
                if !builtin {
                    self.unknown(id, &format!("type {kind}"), false);
                    continue;
                }
                // there without being declared, but not free to be changed
                let want = Map::from_iter([("type".to_owned(), json!(kind))]);
                let set = differences(&id, &want, &flatten(table, &found));
                if !set.is_empty() {
                    let reason = format!("built in, but set: {}", set.join(", "));
                    self.unknown(id, &reason, false);
                }
            }
        }
        for (name, want) in &d.mounts {
            match want.get("type").and_then(Value::as_str) {
                Some("pki") => self.pki(name)?,
                Some("transit") => self.collection(&format!("{name}/keys"))?,
                _ => self.unknown(
                    format!("sys/mounts/{name}"),
                    "verify cannot inspect this type",
                    false,
                ),
            }
        }
        self.collection("auth/token/roles")?;
        for (name, want) in &d.auth {
            let base = format!("auth/{name}");
            match want.get("type").and_then(Value::as_str) {
                Some("cert") => {
                    self.collection(&format!("{base}/certs"))?;
                    self.collection(&format!("{base}/crls"))?;
                    self.singleton(&format!("{base}/config"))?;
                }
                Some("approle") => self.collection(&format!("{base}/role"))?,
                Some("jwt" | "oidc") => {
                    self.collection(&format!("{base}/role"))?;
                    self.singleton(&format!("{base}/config"))?;
                }
                _ => self.unknown(
                    format!("sys/auth/{name}"),
                    "verify cannot inspect this type",
                    false,
                ),
            }
        }
        Ok(())
    }

    /// Everything listed under `base` that is not declared.
    fn collection(&mut self, base: &str) -> Result<(), BaoError> {
        for name in list(self.api, base)? {
            let id = format!("{base}/{name}");
            if !self.declared.objects.contains_key(&id) {
                self.unknown(id, "not declared", true);
            }
        }
        Ok(())
    }

    /// A configuration that exists once: undeclared, it must be at rest.
    fn singleton(&mut self, path: &str) -> Result<(), BaoError> {
        if self.declared.objects.contains_key(path) {
            return Ok(());
        }
        let Some(found) = self.api.call("GET", path, None)? else {
            return Ok(());
        };
        let set = differences(path, &Map::new(), found.as_object().unwrap_or(&Map::new()));
        if !set.is_empty() {
            let reason = format!("not declared, but set: {}", set.join(", "));
            self.unknown(path.to_owned(), &reason, false);
        }
        Ok(())
    }

    /// Roles, configuration, issuers and keys of a PKI mount.
    fn pki(&mut self, mount: &str) -> Result<(), BaoError> {
        self.collection(&format!("{mount}/roles"))?;
        for config in ["urls", "cluster", "acme", "crl", "auto-tidy"] {
            self.singleton(&format!("{mount}/config/{config}"))?;
        }
        let pinned: Vec<String> = self
            .declared
            .issuers
            .get(mount)
            .map(|chain| certificates(chain))
            .unwrap_or_default();
        // A self-signed CA may be replaced, which is two issuers at once.
        let own_ca = CA_MOUNTS.contains(&mount) && !pinned.is_empty();
        let signing = if own_ca {
            default_issuer(self.api, mount)?
        } else {
            None
        };
        let mut used = Vec::new();
        let mut intermediate = None;
        let mut trusted = Vec::new();
        for issuer in list(self.api, &format!("{mount}/issuers"))? {
            let id = format!("{mount}/issuer/{issuer}");
            let found = self.api.call("GET", &id, None)?.unwrap_or_default();
            let text = |key: &str| found.get(key).and_then(Value::as_str).unwrap_or_default();
            let key = text("key_id").to_owned();
            let cert = certificates(text("certificate")).into_iter().next();
            let position = cert.and_then(|c| pinned.iter().position(|p| *p == c));
            // The key of a CA that is to go is named too, so both can be pruned.
            let signs = signing.as_deref() == Some(issuer.as_str());
            if position.is_some() || signs || !own_ca {
                used.push(key);
            }
            match position {
                Some(0) => {
                    trusted.push(issuer.clone());
                    intermediate = Some(issuer);
                }
                Some(_) => trusted.push(issuer),
                // never delete what signs
                None => {
                    self.unknown(id, "its certificate is not in the declared chain", !signs);
                }
            }
        }
        if !pinned.is_empty() {
            let state = if intermediate.is_some() {
                State::Same
            } else {
                State::Missing
            };
            let command = if CA_MOUNTS.contains(&mount) {
                let next = if used.is_empty() && trusted.is_empty() {
                    ""
                } else {
                    " --next"
                };
                format!("trust-ops bao generate-ca --mount {mount}{next}")
            } else {
                format!("trust-ops bao import-signed --mount {mount} cert.crt.pem")
            };
            self.declared(format!("{mount}/issuers"), state, command);
        }
        self.issuer_config(mount, intermediate.as_deref(), &trusted)?;
        for key in list(self.api, &format!("{mount}/keys"))? {
            if !used.contains(&key) {
                self.unknown(
                    format!("{mount}/key/{key}"),
                    "a key with no certificate",
                    true,
                );
            }
        }
        Ok(())
    }

    /// Which issuer signs: the declared intermediate and no other, once it is
    /// there.
    fn issuer_config(
        &mut self,
        mount: &str,
        intermediate: Option<&str>,
        trusted: &[String],
    ) -> Result<(), BaoError> {
        let path = format!("{mount}/config/issuers");
        if self.declared.objects.contains_key(&path) {
            return Ok(());
        }
        let Some(Value::Object(mut found)) = self.api.call("GET", &path, None)? else {
            return Ok(());
        };
        let default = found.remove("default");
        let mut set = differences(&path, &Map::new(), &found);
        let default = default.as_ref().and_then(Value::as_str);
        if let Some(id) = intermediate.filter(|id| default != Some(*id)) {
            // Between two declared CAs of the site's own, `apply` switches.
            let switch =
                CA_MOUNTS.contains(&mount) && trusted.iter().any(|t| default == Some(t.as_str()));
            if switch && set.is_empty() {
                let command = format!("bao write {path} default={id}");
                self.declared(path, State::Differs(vec!["default".into()]), command);
                return Ok(());
            }
            set.push("default".into());
        }
        if !set.is_empty() {
            let reason = format!("not declared, but set: {}", set.join(", "));
            self.unknown(path, &reason, false);
        }
        Ok(())
    }

    /// Declared policies, and every other one.
    fn policies(&mut self) -> Result<(), BaoError> {
        for (name, want) in &self.declared.policies {
            let id = format!("sys/policies/acl/{name}");
            let state = match self.api.call("GET", &id, None)? {
                None => State::Missing,
                Some(found) if text_is(&found, want) => State::Same,
                Some(_) => State::Differs(vec!["policy".into()]),
            };
            let command = format!(
                "bao policy write {name} - <<'EOF'\n{}\nEOF",
                want.trim_end()
            );
            self.declared(id, state, command);
        }
        for name in list(self.api, "sys/policies/acl")? {
            if self.declared.policies.contains_key(&name) || name == "root" {
                continue;
            }
            let id = format!("sys/policies/acl/{name}");
            if name != "default" {
                self.unknown(id, "not declared", true);
            } else if let Some(found) = self.api.call("GET", &id, None)?
                && !text_is(&found, DEFAULT_POLICY)
            {
                self.unknown(id, "not the built-in text, and not declared", false);
            }
        }
        Ok(())
    }

    /// Declared objects.
    fn objects(&mut self) -> Result<(), BaoError> {
        for (path, want) in &self.declared.objects {
            let state = match self.api.call("GET", path, None)? {
                None => State::Missing,
                Some(found) => {
                    let mut found = found.as_object().cloned().unwrap_or_default();
                    for key in bookkeeping(path) {
                        found.remove(*key);
                    }
                    compared(path, want, &found)
                }
            };
            self.declared(path.clone(), state, object_command(path, want));
        }
        Ok(())
    }

    /// What hangs on no mount: quotas, groups, entities, namespaces.
    fn globals(&mut self) -> Result<(), BaoError> {
        self.collection("sys/quotas/rate-limit")?;
        for id in list(self.api, "identity/group/id")? {
            let found = self
                .api
                .call("GET", &format!("identity/group/id/{id}"), None)?
                .unwrap_or_default();
            let name = found.get("name").and_then(Value::as_str).unwrap_or(&id);
            let path = format!("identity/group/name/{name}");
            if !self.declared.objects.contains_key(&path) {
                self.unknown(path, "not declared", true);
            }
        }
        // logins make entities by themselves; one with policies of its own
        // was given them by hand
        for id in list(self.api, "identity/entity/id")? {
            let path = format!("identity/entity/id/{id}");
            let found = self.api.call("GET", &path, None)?.unwrap_or_default();
            let policies = found.get("policies").and_then(Value::as_array);
            if policies.is_some_and(|p| !p.is_empty()) {
                self.unknown(path, "an entity with policies of its own", true);
            }
        }
        for name in list(self.api, "sys/namespaces")? {
            let name = name.trim_end_matches('/');
            let id = format!("sys/namespaces/{name}");
            self.unknown(id, "verify does not look inside namespaces", false);
        }
        Ok(())
    }
}

/// Same, or which settings are not.
fn compared(id: &str, want: &Map<String, Value>, found: &Map<String, Value>) -> State {
    let differs = differences(id, want, found);
    if differs.is_empty() {
        State::Same
    } else {
        State::Differs(differs)
    }
}

/// Whether a policy read back has this text.
fn text_is(found: &Value, want: &str) -> bool {
    found.get("policy").and_then(Value::as_str).map(str::trim) == Some(want.trim())
}

/// An entry of `sys/mounts`, `sys/auth` or `sys/audit` as one level of
/// settings, without what OpenBao makes up itself.
fn flatten(table: &str, entry: &Value) -> Map<String, Value> {
    let mut out = entry.as_object().cloned().unwrap_or_default();
    let nested = if table == "sys/audit" {
        "options"
    } else {
        "config"
    };
    if let Some(Value::Object(inner)) = out.remove(nested) {
        out.extend(inner);
    }
    for key in [
        "accessor",
        "uuid",
        "description",
        "deprecation_status",
        "running_plugin_version",
        "running_sha256",
        "path",
    ] {
        out.remove(key);
    }
    out
}

/// What an object reports that is not a setting.
fn bookkeeping(path: &str) -> &'static [&'static str] {
    match path.split('/').collect::<Vec<_>>().as_slice() {
        ["auth", _, "certs", _] => &["display_name"],
        ["identity", "group", ..] => &[
            "id",
            "name",
            "creation_time",
            "last_update_time",
            "modify_index",
            "namespace_id",
        ],
        ["sys", "quotas", ..] => &["name"],
        [_, "keys", _] => &[
            "name",
            "keys",
            "latest_version",
            "min_available_version",
            "supports_decryption",
            "supports_derivation",
            "supports_encryption",
            "supports_signing",
        ],
        _ => &[],
    }
}

/// The PEM certificates of a text, without whitespace.
fn certificates(pem: &str) -> Vec<String> {
    pem.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|block| block.split_once("-----END CERTIFICATE-----"))
        .map(|(body, _)| body.split_whitespace().collect())
        .collect()
}

/// The issuer of `mount` that signs.
fn default_issuer(api: &dyn Api, mount: &str) -> Result<Option<String>, BaoError> {
    let found = api.call("GET", &format!("{mount}/config/issuers"), None)?;
    Ok(found.and_then(|f| {
        f.get("default")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    }))
}

/// The issuer of `mount` holding the first declared certificate.
pub(super) fn signer(
    api: &dyn Api,
    declared: &Declared,
    mount: &str,
) -> Result<Option<String>, BaoError> {
    let chain = declared.issuers.get(mount).map(|c| certificates(c));
    let Some(first) = chain.and_then(|c| c.into_iter().next()) else {
        return Ok(None);
    };
    for issuer in list(api, &format!("{mount}/issuers"))? {
        let found = api.call("GET", &format!("{mount}/issuer/{issuer}"), None)?;
        let text = found.as_ref().and_then(|f| f.get("certificate")?.as_str());
        if text.and_then(|t| certificates(t).into_iter().next()) == Some(first.clone()) {
            return Ok(Some(issuer));
        }
    }
    Ok(None)
}

/// The `bao` command for a mount, auth method or audit device.
fn engine_command(table: &str, name: &str, want: &Map<String, Value>) -> String {
    let kind = want.get("type").and_then(Value::as_str).unwrap_or_default();
    let ttl = want
        .get("max_lease_ttl")
        .map(|t| format!(" -max-lease-ttl={}", value(&json!("ttl"), t)))
        .unwrap_or_default();
    match table {
        "sys/mounts" => format!("bao secrets enable -path={name}{ttl} {kind}"),
        "sys/auth" => format!("bao auth enable -path={name}{ttl} {kind}"),
        _ => format!("# declare the audit device {name} in OpenBao's server configuration"),
    }
}

/// The `bao write` of an object, one argument per line.
fn object_command(path: &str, want: &Map<String, Value>) -> String {
    let arguments: String = want
        .iter()
        .map(|(key, v)| {
            let v = if key == "certificate" {
                "@certificate.pem".to_owned()
            } else {
                value(&json!(key), v)
            };
            format!(" \\\n  {key}={v}")
        })
        .collect();
    format!("bao write {path}{arguments}")
}

/// A value as `bao write` takes it.
fn value(key: &Value, v: &Value) -> String {
    let ttl = key.as_str().is_some_and(|k| k.ends_with("ttl"));
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(","),
        Value::Number(n) if ttl => match n.as_u64().unwrap_or_default() {
            s if s % 3600 == 0 => format!("{}h", s / 3600),
            s => format!("{}m", s / 60),
        },
        v => v.to_string(),
    }
}
