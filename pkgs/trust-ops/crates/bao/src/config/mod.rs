// SPDX-License-Identifier: Apache-2.0
//! The configuration of the root OpenBao as data (design 4.5 step 7, 7.5): the
//! site declares it, [`verify`] compares it with what OpenBao holds, [`apply`]
//! writes what is declared and [`prune`] removes what was named.
//!
//! The comparison is a **closed world**: whatever OpenBao holds that the
//! declaration does not, and every setting of a declared object that is neither
//! declared nor the default, is a finding. What it cannot inspect is a finding
//! too. Nothing is removed unless it is named.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use trust_ops_core::secret::Secret;

use crate::BaoError;
use crate::client::Client;

mod ceremony;
mod compare;
mod live;
mod retire;
#[cfg(test)]
mod tests;

pub use ceremony::{Subject, csr, generate_ca, has_issuer, import_signed, next_ca};
pub use live::verify;
pub use retire::retire_root;

/// The mounts whose intermediates Tier 0 signs.
pub const PKI_MOUNTS: [&str; 1] = ["pki-spire"];

/// The mounts with a self-signed CA of their own: etcd's and PostgreSQL's
/// (design 13.5).
pub const CA_MOUNTS: [&str; 2] = ["pki-etcd", "pki-db"];

/// The declaration: the file `lib.mkBaoConfig` renders.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declared {
    /// Format version, 1.
    pub version: u32,
    /// Secrets engines by path: `type` and tunable settings.
    #[serde(default)]
    pub mounts: BTreeMap<String, Map<String, Value>>,
    /// Auth methods by path.
    #[serde(default)]
    pub auth: BTreeMap<String, Map<String, Value>>,
    /// Audit devices by path. OpenBao takes them from its server
    /// configuration, so they are only verified.
    #[serde(default)]
    pub audit: BTreeMap<String, Map<String, Value>>,
    /// ACL policies by name.
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
    /// Roles, logins, groups, quotas and keys, by API path.
    #[serde(default)]
    pub objects: BTreeMap<String, Map<String, Value>>,
    /// The certificate chain each PKI mount's intermediate was imported with.
    #[serde(default)]
    pub issuers: BTreeMap<String, String>,
    /// What needs an entry, by the id findings carry.
    #[serde(default)]
    pub why: BTreeMap<String, String>,
}

impl Declared {
    /// Parse and check a declaration.
    ///
    /// # Errors
    /// On another format version, a name that is no path, or an object of a
    /// kind [`verify`] does not inspect.
    pub fn parse(bytes: &[u8]) -> Result<Self, BaoError> {
        let d: Self = serde_json::from_slice(bytes)?;
        let fail = |m: String| Err(BaoError::Ceremony(m));
        if d.version != 1 {
            return fail(format!("configuration version {} is not 1", d.version));
        }
        let plain = |n: &str| !n.is_empty() && !n.contains('/') && n != "." && n != "..";
        for (section, names) in [
            ("mounts", d.mounts.keys().collect::<Vec<_>>()),
            ("auth", d.auth.keys().collect()),
            ("audit", d.audit.keys().collect()),
            ("policies", d.policies.keys().collect()),
        ] {
            if let Some(bad) = names.into_iter().find(|n| !plain(n)) {
                return fail(format!("{section}: '{bad}' is not a name"));
            }
        }
        for (path, settings) in d.mounts.iter().chain(&d.auth).chain(&d.audit) {
            if !settings.get("type").is_some_and(Value::is_string) {
                return fail(format!("{path}: no type"));
            }
        }
        for path in d.objects.keys() {
            if !path.split('/').all(plain) || !live::inspects(&d, path) {
                return fail(format!(
                    "objects: '{path}' is not something verify inspects; it cannot be declared"
                ));
            }
        }
        if let Some(mount) = d.issuers.keys().find(|m| d.mount_type(m) != Some("pki")) {
            return fail(format!("issuers: {mount} is not a declared pki mount"));
        }
        Ok(d)
    }

    /// The type of a declared secrets engine.
    fn mount_type(&self, name: &str) -> Option<&str> {
        self.mounts.get(name)?.get("type")?.as_str()
    }

    /// The type of a declared auth method.
    fn auth_type(&self, name: &str) -> Option<&str> {
        self.auth.get(name)?.get("type")?.as_str()
    }
}

/// The sha256 of a declaration, for the audit log.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// How something compares with the declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// As declared.
    Same,
    /// Declared and not there.
    Missing,
    /// Declared, with these settings different or set without being declared.
    Differs(Vec<String>),
    /// There and not declared, or not inspectable: why.
    Unknown(String),
}

/// One thing [`verify`] looked at.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Its API path: what [`prune`] is told.
    pub id: String,
    /// The comparison.
    pub state: State,
    /// What needs it, if the declaration says.
    pub why: Option<String>,
    /// The `bao` command that makes a declared object by hand.
    pub command: Option<String>,
    /// Whether [`prune`] may delete it.
    pub prunable: bool,
}

/// The HTTP API with a token: what the configuration is read and written with.
/// `Ok(None)` is "there is no such thing".
pub trait Api {
    /// Send one request and return the response's `data`.
    ///
    /// # Errors
    /// On transport errors, or a status other than success and 404.
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, BaoError>;
}

/// A [`Client`] acting with a token.
pub struct Authed<'a> {
    /// The connection.
    pub client: &'a Client,
    /// The token; held by the caller, wiped with it.
    pub token: &'a Secret,
}

impl Api for Authed<'_> {
    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>, BaoError> {
        let body = body.map(serde_json::to_vec).transpose()?;
        self.client
            .authed(method, &url(path), body.as_deref(), self.token)
    }
}

/// The request target of a path. Names come from OpenBao, so everything that
/// could end the request line or start a query is encoded.
fn url(path: &str) -> String {
    let (path, query) = match path.strip_suffix(LIST) {
        Some(p) => (p, LIST),
        None => (path, ""),
    };
    let mut out = String::from("/v1/");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out + query
}

/// The query that lists.
const LIST: &str = "?list=true";

/// The names under `path`, none if there is nothing.
fn list(api: &dyn Api, path: &str) -> Result<Vec<String>, BaoError> {
    let found = api.call("GET", &format!("{path}{LIST}"), None)?;
    Ok(found
        .as_ref()
        .and_then(|d| d.get("keys"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|k| k.as_str().map(ToOwned::to_owned))
        .collect())
}

/// Write every declared thing that is missing or differs: mounts and auth
/// methods first, then policies, then objects. Audit devices and intermediates
/// are not written; they stay findings. `done` is told each id, so a failure
/// half way leaves a record of what was written.
///
/// # Errors
/// On the first failed write, or a mount or auth method of another type at a
/// declared path: replacing it would destroy what it holds.
pub fn apply(
    api: &dyn Api,
    declared: &Declared,
    findings: &[Finding],
    mut done: impl FnMut(&str) -> Result<(), BaoError>,
) -> Result<(), BaoError> {
    let state = |id: &str| {
        findings
            .iter()
            .find(|f| f.id == id)
            .map(|f| &f.state)
            .filter(|s| matches!(s, State::Missing | State::Differs(_)))
    };
    let engines = [
        ("sys/mounts", &declared.mounts),
        ("sys/auth", &declared.auth),
    ];
    for (table, entries) in engines {
        for (name, want) in entries {
            let id = format!("{table}/{name}");
            let Some(state) = state(&id) else { continue };
            let mut config = want.clone();
            config.remove("type");
            match state {
                State::Differs(keys) => {
                    if keys.iter().any(|k| k == "type") {
                        return Err(BaoError::Ceremony(format!(
                            "{name}/ is taken by another type; it is not replaced"
                        )));
                    }
                    for key in keys {
                        config
                            .entry(key.clone())
                            .or_insert_with(|| compare::default_of(&id, key));
                    }
                    api.call("POST", &format!("{id}/tune"), Some(&config.into()))?;
                }
                _ => {
                    let body = json!({"type": want.get("type"), "config": config});
                    api.call("POST", &id, Some(&body))?;
                }
            }
            done(&id)?;
        }
    }
    for (name, policy) in &declared.policies {
        let id = format!("sys/policies/acl/{name}");
        if state(&id).is_some() {
            api.call("POST", &id, Some(&json!({"policy": policy})))?;
            done(&id)?;
        }
    }
    for (path, want) in &declared.objects {
        let Some(state) = state(path) else { continue };
        let mut body = want.clone();
        // settings somebody added are put back to their default
        if let State::Differs(keys) = state {
            for key in keys {
                body.entry(key.clone())
                    .or_insert_with(|| compare::default_of(path, key));
            }
        }
        api.call("POST", path, Some(&body.into()))?;
        done(path)?;
    }
    // Last: the mounts and their CAs are there by now.
    for mount in CA_MOUNTS {
        let path = format!("{mount}/config/issuers");
        if !matches!(state(&path), Some(State::Differs(_))) {
            continue;
        }
        let signer = live::signer(api, declared, mount)?
            .ok_or_else(|| BaoError::Ceremony(format!("{mount}: the declared CA is not there")))?;
        api.call("POST", &path, Some(&json!({"default": signer})))?;
        done(&path)?;
    }
    Ok(())
}

/// Delete the undeclared things `ids` names. All are checked before the first
/// is deleted.
///
/// # Errors
/// If an id is not an undeclared, deletable finding, or a delete fails.
pub fn prune(
    api: &dyn Api,
    findings: &[Finding],
    ids: &[String],
    mut done: impl FnMut(&str) -> Result<(), BaoError>,
) -> Result<(), BaoError> {
    if let Some(bad) = ids
        .iter()
        .find(|id| !findings.iter().any(|f| f.id == **id && f.prunable))
    {
        return Err(BaoError::Ceremony(format!(
            "{bad} is not an undeclared object that can be pruned; nothing was deleted. \
             Mounts, auth methods, audit devices and settings are removed by hand"
        )));
    }
    for id in ids {
        api.call("DELETE", id, None)?;
        done(id)?;
    }
    Ok(())
}
