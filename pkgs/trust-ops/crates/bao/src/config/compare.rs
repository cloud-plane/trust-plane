// SPDX-License-Identifier: Apache-2.0
//! Declared settings against found ones, strictly: a setting nobody declared
//! must be empty or OpenBao's default. The defaults are those of the OpenBao
//! the flake pins; the end-to-end check fails if they move.

use serde_json::{Map, Value, json};

/// The settings that differ: declared ones that are not so, and undeclared ones
/// that are neither empty nor the default. `id` selects the defaults.
pub(super) fn differences(
    id: &str,
    want: &Map<String, Value>,
    found: &Map<String, Value>,
) -> Vec<String> {
    let mut out: Vec<String> = want
        .iter()
        .filter(|(key, value)| !same(value, found.get(*key)))
        .map(|(key, _)| key.clone())
        .collect();
    out.extend(
        found
            .iter()
            .filter(|(key, value)| !want.contains_key(*key) && !quiet(id, key, value))
            .map(|(key, _)| key.clone()),
    );
    out
}

/// Whether OpenBao's value is the wanted one. It trims policies and PEM, may
/// list names in another order, and writes "nothing" in several ways.
pub(super) fn same(want: &Value, found: Option<&Value>) -> bool {
    match (want, found) {
        (w, None) => empty(w),
        (Value::String(w), Some(Value::String(f))) => w.trim() == f.trim(),
        (Value::Array(w), Some(Value::Array(f))) => {
            w.len() == f.len() && w.iter().all(|x| f.contains(x))
        }
        (w, Some(f)) => w == f || (empty(w) && empty(f)),
    }
}

/// Null, false, zero or nothing in it.
fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// Whether an undeclared setting is harmless: the default where there is one
/// (being empty may then be the weaker choice), else empty.
fn quiet(id: &str, key: &str, value: &Value) -> bool {
    match defaults(id).get(key) {
        Some(default) => same(default, Some(value)),
        None => empty(value),
    }
}

/// What to write to put an undeclared setting back.
pub(super) fn default_of(id: &str, key: &str) -> Value {
    defaults(id).get(key).cloned().unwrap_or_else(|| {
        // an empty string is what OpenBao takes for "none" of any type
        Value::String(String::new())
    })
}

/// The non-empty defaults of the kind of object at `id`.
fn defaults(id: &str) -> Value {
    let part: Vec<&str> = id.split('/').collect();
    match part.as_slice() {
        // the built-in engines
        ["sys", "mounts", "cubbyhole"] => json!({"local": true}),
        ["sys", "mounts", "identity"] => json!({"passthrough_request_headers": ["Authorization"]}),
        ["sys", "mounts", "sys"] => {
            json!({"seal_wrap": true, "passthrough_request_headers": ["Accept"]})
        }
        ["sys", "mounts" | "auth", ..] => json!({"token_type": "default-service"}),
        [_, "config", "crl"] => json!({
            "auto_rebuild_grace_period": "12h",
            "delta_rebuild_interval": "15m",
            "expiry": "72h",
            "ocsp_expiry": "12h",
        }),
        [_, "config", "auto-tidy"] => json!({
            "acme_account_safety_buffer": 2_592_000,
            "interval_duration": 43200,
            "issuer_safety_buffer": 31_536_000,
            "page_size": 1000,
            "pause_duration": "0s",
            "revoked_safety_buffer": 259_200,
            "safety_buffer": 259_200,
        }),
        ["auth", _, "certs", _] => json!({"token_type": "default"}),
        ["auth", _, "role", _] => json!({"token_type": "default", "bind_secret_id": true}),
        ["identity", "group", ..] => json!({"type": "internal"}),
        [_, "config", "acme"] => json!({
            "allowed_issuers": ["*"],
            "allowed_roles": ["*"],
            "default_directory_policy": "sign-verbatim",
            "eab_policy": "not-required",
        }),
        [_, "keys", _] => json!({"type": "aes256-gcm96", "min_decryption_version": 1}),
        [_, "roles", _] if part[0] != "auth" => json!({
            "allow_ip_sans": true,
            "allow_localhost": true,
            "allow_wildcard_certificates": true,
            "client_flag": true,
            "server_flag": true,
            "cn_validations": ["email", "hostname"],
            "enforce_hostnames": true,
            "issuer_ref": "default",
            "key_bits": 2048,
            "key_type": "rsa",
            "key_usage": ["DigitalSignature", "KeyAgreement", "KeyEncipherment"],
            "not_after_bound": "permit",
            "not_before_bound": "permit",
            "not_before_duration": 30,
            "require_cn": true,
            "use_csr_common_name": true,
            "use_csr_sans": true,
        }),
        _ => json!({}),
    }
}
