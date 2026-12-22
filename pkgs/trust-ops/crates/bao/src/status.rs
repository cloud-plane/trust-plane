// SPDX-License-Identifier: Apache-2.0
//! What a cluster says about itself, and what of that is wrong (design 4.5,
//! 7.7). Read-only.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use trust_ops_core::secret::Secret;

use crate::BaoError;
use crate::client::Client;

/// Audit devices a node needs, so that one failing sink does not stop it
/// (design 7.7).
const AUDIT_DEVICES: usize = 2;

/// One node, as far as it can be read without a token.
#[derive(Debug, Clone, Default)]
pub struct NodeState {
    /// Name in the roster.
    pub name: String,
    /// Why it could not be read.
    pub error: Option<String>,
    /// Whether it is sealed.
    pub sealed: bool,
    /// Whether it is the active node.
    pub leader: bool,
    /// Whether it knows of an active node.
    pub sees_leader: bool,
    /// OpenBao's version.
    pub version: String,
}

/// Read one node.
pub fn node_state(name: &str, client: &Client) -> NodeState {
    let mut state = NodeState {
        name: name.to_owned(),
        ..NodeState::default()
    };
    let read = client.seal_status().and_then(|seal| {
        state.sealed = seal.sealed || !seal.initialized;
        state.version = seal.version;
        if !state.sealed {
            let leader = client.leader()?;
            state.leader = leader.is_self;
            state.sees_leader = leader.is_self || !leader.leader_address.is_empty();
        }
        Ok(())
    });
    state.error = read.err().map(|e| e.to_string());
    state
}

/// A member of the Raft cluster.
#[derive(Debug, Clone, Deserialize)]
pub struct Peer {
    /// Raft node id.
    pub node_id: String,
    /// Whether it counts towards the quorum.
    #[serde(default)]
    pub voter: bool,
}

/// What needs a token to read.
#[derive(Debug, Clone, Default)]
pub struct ClusterState {
    /// Raft members.
    pub peers: Vec<Peer>,
    /// Autopilot's verdict.
    pub healthy: bool,
    /// How many voters may fail before the quorum is lost.
    pub failure_tolerance: u64,
    /// Paths of the audit devices.
    pub audit_devices: Vec<String>,
}

/// Read the cluster through one of its nodes.
///
/// # Errors
/// On a refused token, a failed read or an answer that does not parse.
pub fn cluster_state(client: &Client, token: &Secret) -> Result<ClusterState, BaoError> {
    #[derive(Deserialize)]
    struct Configuration {
        config: Servers,
    }
    #[derive(Deserialize)]
    struct Servers {
        servers: Vec<Peer>,
    }
    #[derive(Deserialize)]
    struct Autopilot {
        healthy: bool,
        #[serde(default)]
        failure_tolerance: u64,
    }
    let configuration: Configuration = read(client, "/v1/sys/storage/raft/configuration", token)?;
    let autopilot: Autopilot = read(client, "/v1/sys/storage/raft/autopilot/state", token)?;
    let audit: serde_json::Map<String, serde_json::Value> = read(client, "/v1/sys/audit", token)?;
    Ok(ClusterState {
        peers: configuration.config.servers,
        healthy: autopilot.healthy,
        failure_tolerance: autopilot.failure_tolerance,
        audit_devices: audit
            .keys()
            .map(|k| k.trim_end_matches('/').to_owned())
            .collect(),
    })
}

/// `data` of one authenticated read.
fn read<T: DeserializeOwned>(client: &Client, path: &str, token: &Secret) -> Result<T, BaoError> {
    let data = client
        .authed("GET", path, None, token)?
        .ok_or_else(|| BaoError::Status {
            status: 404,
            message: format!("{path}: not there"),
        })?;
    Ok(serde_json::from_value(data)?)
}

/// What is wrong, one line each. `cluster` is `None` when it was not read, and
/// then only the nodes are judged. The names of `nodes` are the expected voters.
pub fn problems(nodes: &[NodeState], cluster: Option<&ClusterState>) -> Vec<String> {
    let mut found = Vec::new();
    for node in nodes {
        if let Some(error) = &node.error {
            found.push(format!("{}: cannot be read: {error}", node.name));
        } else if node.sealed {
            found.push(format!("{}: sealed", node.name));
        } else if !node.sees_leader {
            found.push(format!("{}: knows of no active node", node.name));
        }
    }
    let leaders = nodes.iter().filter(|n| n.leader).count();
    if leaders != 1 {
        found.push(format!("{leaders} active nodes, expected 1"));
    }
    let Some(cluster) = cluster else {
        return found;
    };
    let expected: BTreeSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let voters: BTreeSet<&str> = cluster
        .peers
        .iter()
        .filter(|p| p.voter)
        .map(|p| p.node_id.as_str())
        .collect();
    for name in expected.difference(&voters) {
        found.push(format!("{name}: not a Raft voter"));
    }
    for peer in &cluster.peers {
        if !expected.contains(peer.node_id.as_str()) {
            found.push(format!("{}: a Raft member not in the roster", peer.node_id));
        }
    }
    if !cluster.healthy {
        found.push("autopilot reports the cluster unhealthy".to_owned());
    }
    if cluster.audit_devices.len() < AUDIT_DEVICES {
        found.push(format!(
            "{} audit devices, expected at least {AUDIT_DEVICES}",
            cluster.audit_devices.len()
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, leader: bool) -> NodeState {
        NodeState {
            name: name.to_owned(),
            leader,
            sees_leader: true,
            ..NodeState::default()
        }
    }

    fn peer(node_id: &str, voter: bool) -> Peer {
        Peer {
            node_id: node_id.to_owned(),
            voter,
        }
    }

    #[test]
    fn a_healthy_cluster_has_no_problems() {
        let nodes = [node("a", true), node("b", false)];
        let cluster = ClusterState {
            peers: vec![peer("a", true), peer("b", true)],
            healthy: true,
            failure_tolerance: 0,
            audit_devices: vec!["x".into(), "y".into()],
        };
        assert!(problems(&nodes, Some(&cluster)).is_empty());
        assert!(problems(&nodes, None).is_empty());
    }

    #[test]
    fn every_fault_is_named() {
        let mut down = node("b", false);
        down.error = Some("refused".into());
        let mut sealed = node("c", false);
        sealed.sealed = true;
        let nodes = [node("a", false), down, sealed];
        let cluster = ClusterState {
            peers: vec![peer("a", true), peer("b", false), peer("z", true)],
            healthy: false,
            failure_tolerance: 0,
            audit_devices: vec!["x".into()],
        };
        assert_eq!(
            problems(&nodes, Some(&cluster)),
            [
                "b: cannot be read: refused",
                "c: sealed",
                "0 active nodes, expected 1",
                "b: not a Raft voter",
                "c: not a Raft voter",
                "z: a Raft member not in the roster",
                "autopilot reports the cluster unhealthy",
                "1 audit devices, expected at least 2",
            ]
        );
    }
}
