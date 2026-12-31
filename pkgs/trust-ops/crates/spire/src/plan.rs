// SPDX-License-Identifier: Apache-2.0
//! What to write so that SPIRE holds what is declared (design 14.3).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::{Declaration, Entry, Live};

/// Entry IDs of declared entries, and of what may be deleted unattended.
const MANAGED: &str = "git.";

/// A declared entry that SPIRE holds differently.
#[derive(Debug)]
pub struct Update {
    /// As declared.
    pub entry: Entry,
    /// Names of the fields that differ.
    pub fields: Vec<String>,
}

/// The differences. Apply `delete`, then `update`, then `create`.
#[derive(Debug, Default)]
pub struct Plan {
    /// IDs of managed entries that are not declared, workload entries first.
    pub delete: Vec<String>,
    /// Declared entries that differ.
    pub update: Vec<Update>,
    /// Declared entries that are missing, node entries first.
    pub create: Vec<Entry>,
    /// IDs of unmanaged entries: reported, never deleted unattended.
    pub foreign: Vec<String>,
}

/// The deletion limit (design 14.3).
#[derive(Debug, thiserror::Error)]
#[error("{found} managed entries would be deleted, the limit is {limit}: nothing is written")]
pub struct TooManyDeletions {
    /// Deletions the run would make.
    pub found: usize,
    /// Deletions the node allows.
    pub limit: usize,
}

fn id(spiffe_id: &str) -> Value {
    let rest = spiffe_id.trim_start_matches("spiffe://");
    let (trust_domain, path) = rest.split_once('/').unwrap_or((rest, ""));
    json!({"trust_domain": trust_domain, "path": format!("/{path}")})
}

fn selectors(entry: &Entry) -> Vec<Value> {
    let mut pairs: Vec<(&str, &str)> = entry
        .selectors
        .iter()
        .filter_map(|s| s.split_once(':'))
        .collect();
    pairs.sort_unstable();
    pairs
        .into_iter()
        .map(|(kind, value)| json!({"type": kind, "value": value}))
        .collect()
}

/// The fields of `entry` as SPIRE prints them, the defaults included.
fn expected(entry: &Entry) -> Value {
    json!({
        "spiffe_id": id(&entry.spiffe_id),
        "parent_id": id(&entry.parent_id),
        "selectors": selectors(entry),
        "federates_with": entry.federates_with,
        "dns_names": entry.dns_names,
        "hint": entry.hint,
        "x509_svid_ttl": entry.x509_svid_ttl,
        "jwt_svid_ttl": entry.jwt_svid_ttl,
        "admin": false,
        "downstream": false,
        "store_svid": false,
        "expires_at": "0",
    })
}

/// The value a field SPIRE adds by itself has when nobody set it.
fn unset(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(set) => !set,
        Value::Number(n) => n.as_u64() == Some(0),
        Value::String(s) => s.is_empty() || s == "0",
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

/// SPIRE does not keep the order of these.
fn unordered(field: &str, value: &Value) -> Value {
    let mut value = value.clone();
    if matches!(field, "selectors" | "federates_with")
        && let Value::Array(items) = &mut value
    {
        items.sort_by_key(|item| {
            (
                item["type"].to_string(),
                item["value"].to_string(),
                item.to_string(),
            )
        });
    }
    value
}

fn differing(entry: &Entry, found: &Map<String, Value>) -> Vec<String> {
    let want = expected(entry);
    let bookkeeping = ["id", "created_at", "revision_number"];
    let fields: BTreeSet<&String> = found
        .keys()
        .chain(want.as_object().into_iter().flat_map(Map::keys))
        .filter(|field| !bookkeeping.contains(&field.as_str()))
        .collect();
    fields
        .into_iter()
        .filter(|field| {
            let have = found.get(*field);
            match (want.get(field.as_str()), have) {
                (Some(want), Some(have)) => unordered(field, want) != unordered(field, have),
                (Some(_), None) => true,
                (None, have) => !have.is_none_or(unset),
            }
        })
        .cloned()
        .collect()
}

/// Compares the whole of SPIRE with the whole declaration.
pub fn plan(
    declaration: &Declaration,
    live: &[Live],
    delete_limit: usize,
) -> Result<Plan, TooManyDeletions> {
    let held: BTreeMap<&str, &Live> = live.iter().map(|l| (l.id.as_str(), l)).collect();
    let mut plan = Plan::default();
    let mut declared = BTreeSet::new();
    let mut entries: Vec<&Entry> = declaration.entries.iter().collect();
    entries.sort_by_key(|e| !e.is_node());
    for entry in entries {
        let entry_id = format!("{MANAGED}{}", entry.name);
        match held.get(entry_id.as_str()) {
            None => plan.create.push(entry.clone()),
            Some(live) => {
                let fields = differing(entry, &live.fields);
                if !fields.is_empty() {
                    plan.update.push(Update {
                        entry: entry.clone(),
                        fields,
                    });
                }
            }
        }
        declared.insert(entry_id);
    }

    let mut gone = Vec::new();
    for live in live.iter().filter(|l| !declared.contains(&l.id)) {
        if live.id.starts_with(MANAGED) {
            let node = live
                .fields
                .get("parent_id")
                .is_some_and(|p| p["path"] == "/spire/server");
            gone.push((node, live.id.clone()));
        } else {
            plan.foreign.push(live.id.clone());
        }
    }
    if gone.len() > delete_limit {
        return Err(TooManyDeletions {
            found: gone.len(),
            limit: delete_limit,
        });
    }
    gone.sort_by_key(|(node, _)| *node);
    plan.delete = gone.into_iter().map(|(_, id)| id).collect();
    Ok(plan)
}

/// The `-data` file of `spire-server entry create` and `update`.
pub fn data_json<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> String {
    let entries: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "entry_id": format!("{MANAGED}{}", entry.name),
                "spiffe_id": entry.spiffe_id,
                "parent_id": entry.parent_id,
                "selectors": selectors(entry),
                "federates_with": entry.federates_with,
                "dns_names": entry.dns_names,
                "hint": entry.hint,
                "x509_svid_ttl": entry.x509_svid_ttl,
                "jwt_svid_ttl": entry.jwt_svid_ttl,
            })
        })
        .collect();
    json!({ "entries": entries }).to_string()
}
