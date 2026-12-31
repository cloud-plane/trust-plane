// SPDX-License-Identifier: Apache-2.0
//! The declaration file of one site (design 14.1), validated as a whole.

use std::collections::BTreeSet;

use serde::Deserialize;

/// What the node's own configuration says, never the file.
pub struct Site<'a> {
    /// Trust domain of the site.
    pub trust_domain: &'a str,
    /// Declared federation peers (design 13.3).
    pub peers: &'a [String],
}

/// One declared registration entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Name in the file; the entry ID is `git.<name>`.
    pub name: String,
    /// Identity the entry gives.
    pub spiffe_id: String,
    /// The server for a node entry, a node entry's ID for a workload entry.
    pub parent_id: String,
    /// `type:value` selectors.
    pub selectors: BTreeSet<String>,
    /// Peers whose bundles the workload receives.
    pub federates_with: BTreeSet<String>,
    /// DNS names; the order matters to SPIRE.
    pub dns_names: Vec<String>,
    /// Hint for the workload.
    pub hint: String,
    /// X.509 SVID lifetime in seconds, 0 for the server's default.
    pub x509_svid_ttl: u32,
    /// JWT SVID lifetime in seconds, 0 for the server's default.
    pub jwt_svid_ttl: u32,
}

impl Entry {
    /// Whether it groups agents, rather than naming a workload.
    pub fn is_node(&self) -> bool {
        is_server(&self.parent_id)
    }
}

/// A validated declaration.
#[derive(Debug)]
pub struct Declaration {
    /// Entries in the order of the file.
    pub entries: Vec<Entry>,
}

/// Why a file is refused. Nothing is written from a refused file.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(pub String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    trust_domain: String,
    entries: Vec<Line>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    name: String,
    spiffe_id: String,
    parent_id: String,
    selectors: Vec<String>,
    federates_with: Option<Vec<String>>,
    dns_names: Option<Vec<String>>,
    hint: Option<String>,
    x509_svid_ttl: Option<u32>,
    jwt_svid_ttl: Option<u32>,
}

/// Path of an ID that is well formed and of `trust_domain`.
fn path<'a>(id: &'a str, trust_domain: &str) -> Option<&'a str> {
    let path = id
        .strip_prefix("spiffe://")?
        .strip_prefix(trust_domain)?
        .strip_prefix('/')?;
    let segment = |s: &str| {
        !matches!(s, "" | "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    path.split('/').all(segment).then_some(path)
}

fn is_server(id: &str) -> bool {
    id.strip_prefix("spiffe://")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, path)| path == "spire/server")
}

fn refuse<T>(why: String) -> Result<T, Refused> {
    Err(Refused(why))
}

fn entry(line: Line, site: &Site<'_>) -> Result<Entry, Refused> {
    let name = line.name;
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if name.is_empty() || name.len() > 63 || !name.bytes().all(allowed) {
        return refuse(format!("name {name:?} does not match [a-z0-9-]{{1,63}}"));
    }
    let Some(own) = path(&line.spiffe_id, site.trust_domain) else {
        return refuse(format!("{name}: spiffe_id is not an ID of the site"));
    };
    if path(&line.parent_id, site.trust_domain).is_none() {
        return refuse(format!("{name}: parent_id is not an ID of the site"));
    }
    if own == "spire" || own.starts_with("spire/") {
        return refuse(format!("{name}: /spire/ belongs to SPIRE"));
    }
    let node = is_server(&line.parent_id);
    if node != own.starts_with("node/") {
        return refuse(format!(
            "{name}: node entries, and only they, have a spiffe_id under /node/"
        ));
    }
    let shaped = |s: &String| {
        s.split_once(':')
            .is_some_and(|(kind, value)| !kind.is_empty() && !value.is_empty())
    };
    if line.selectors.is_empty() || !line.selectors.iter().all(shaped) {
        return refuse(format!("{name}: a selector list of type:value is required"));
    }
    if node
        && (line.federates_with.is_some()
            || line.dns_names.is_some()
            || line.hint.is_some()
            || line.x509_svid_ttl.is_some()
            || line.jwt_svid_ttl.is_some())
    {
        return refuse(format!(
            "{name}: a node entry has only name, spiffe_id, parent_id and selectors"
        ));
    }
    let federates_with: BTreeSet<String> = line
        .federates_with
        .unwrap_or_default()
        .into_iter()
        .collect();
    if let Some(other) = federates_with.iter().find(|p| !site.peers.contains(p)) {
        return refuse(format!("{name}: {other:?} is not a declared peer"));
    }
    Ok(Entry {
        name,
        spiffe_id: line.spiffe_id,
        parent_id: line.parent_id,
        selectors: line.selectors.into_iter().collect(),
        federates_with,
        dns_names: line.dns_names.unwrap_or_default(),
        hint: line.hint.unwrap_or_default(),
        x509_svid_ttl: line.x509_svid_ttl.unwrap_or_default(),
        jwt_svid_ttl: line.jwt_svid_ttl.unwrap_or_default(),
    })
}

/// Reads and validates the file of the site.
pub fn parse(json: &[u8], site: &Site<'_>) -> Result<Declaration, Refused> {
    let file: File = serde_json::from_slice(json).map_err(|e| Refused(e.to_string()))?;
    if file.trust_domain != site.trust_domain {
        return refuse(format!(
            "trust_domain is {:?}, the site's is {:?}",
            file.trust_domain, site.trust_domain
        ));
    }
    if file.entries.is_empty() {
        return refuse("entries is empty".into());
    }
    let entries: Vec<Entry> = file
        .entries
        .into_iter()
        .map(|line| entry(line, site))
        .collect::<Result<_, _>>()?;

    let mut names = BTreeSet::new();
    let mut held = BTreeSet::new();
    let nodes: BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.is_node())
        .map(|e| e.spiffe_id.as_str())
        .collect();
    for e in &entries {
        if !names.insert(&e.name) {
            return refuse(format!("{}: the name is used twice", e.name));
        }
        if !held.insert((&e.spiffe_id, &e.parent_id, &e.selectors)) {
            return refuse(format!(
                "{}: another entry has the same spiffe_id, parent_id and selectors",
                e.name
            ));
        }
        if !e.is_node() && !nodes.contains(e.parent_id.as_str()) {
            return refuse(format!(
                "{}: parent_id is not the spiffe_id of a node entry of the file",
                e.name
            ));
        }
    }
    Ok(Declaration { entries })
}
