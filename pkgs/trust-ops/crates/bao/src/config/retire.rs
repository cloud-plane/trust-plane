// SPDX-License-Identifier: Apache-2.0
//! Revoking the root token (design 4.5 step 8, 7.4): only once there is a
//! proven way to change OpenBao without it.

use serde_json::{Value, json};

use super::{Api, Declared, State, list, verify};
use crate::BaoError;

/// A policy path only a writer of the configuration may write.
const WRITER_PATH: &str = "sys/policies/acl/bao-ci";

/// Revoke the token of `root`, after checking that OpenBao is as declared, that
/// the token of `writer` is not root and can write policies, and that no other
/// root token exists.
///
/// # Errors
/// When a check fails, and then nothing is revoked; or when the revoked token
/// is still accepted.
pub fn retire_root(root: &dyn Api, writer: &dyn Api, declared: &Declared) -> Result<(), BaoError> {
    let fail = |m: &str| Err(BaoError::Ceremony(format!("{m}; the root token is kept")));
    let own = lookup_self(root)?;
    if !is_root(&own) {
        return fail("the first token is not a root token");
    }
    if let Some(finding) = verify(root, declared)?
        .iter()
        .find(|f| f.state != State::Same)
    {
        return fail(&format!(
            "OpenBao is not as declared ({}): run `bao verify`",
            finding.id
        ));
    }
    if is_root(&lookup_self(writer)?) {
        return fail("the second token is a root token too");
    }
    let capabilities = writer
        .call(
            "POST",
            "sys/capabilities-self",
            Some(&json!({"paths": [WRITER_PATH]})),
        )?
        .unwrap_or_default();
    let may_write = capabilities
        .get(WRITER_PATH)
        .and_then(Value::as_array)
        .is_some_and(|c| c.iter().any(|c| c == "update"));
    if !may_write {
        return fail("the second token cannot write policies, so nothing could be changed");
    }
    let mine = own.get("accessor").and_then(Value::as_str);
    for accessor in list(root, "auth/token/accessors")? {
        if Some(accessor.as_str()) == mine {
            continue;
        }
        let other = root
            .call(
                "POST",
                "auth/token/lookup-accessor",
                Some(&json!({"accessor": accessor})),
            )?
            .unwrap_or_default();
        if is_root(&other) {
            return fail(&format!(
                "another root token exists (accessor {accessor}): revoke it first"
            ));
        }
    }
    root.call("POST", "auth/token/revoke-self", None)?;
    match lookup_self(root) {
        Err(BaoError::Status { status: 403, .. }) => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(BaoError::Ceremony(
            "the root token is still accepted after its revocation".into(),
        )),
    }
}

/// What OpenBao says about a token.
fn lookup_self(api: &dyn Api) -> Result<Value, BaoError> {
    api.call("GET", "auth/token/lookup-self", None)?
        .ok_or_else(|| BaoError::Ceremony("cannot look the token up".into()))
}

/// Whether a looked up token has the `root` policy.
fn is_root(token: &Value) -> bool {
    token
        .get("policies")
        .and_then(Value::as_array)
        .is_some_and(|p| p.iter().any(|p| p == "root"))
}
