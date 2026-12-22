// SPDX-License-Identifier: Apache-2.0
//! `trust-ops cluster status`

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args as ClapArgs;
use trust_ops_bao::status::{ClusterState, NodeState, cluster_state, node_state, problems};

use crate::commands::bao::read_token;
use crate::commands::connect::{SiteArgs, client_for, load_identity, load_manifest};

/// Arguments.
#[derive(ClapArgs)]
pub struct Args {
    /// The roster and the site directory.
    #[command(flatten)]
    site: SiteArgs,
    /// Read only what needs no token: for a sealed or broken cluster.
    #[arg(long)]
    unauthenticated: bool,
    /// YubiKey serial, for nodes reached on the operator listener.
    #[arg(
        long,
        env = "TRUST_OPS_CARD_SERIAL",
        conflicts_with_all = ["client_cert", "client_key"]
    )]
    card_serial: Option<String>,
    /// mTLS client certificate (PEM), for the operator listener.
    #[arg(long, env = "TRUST_OPS_CLIENT_CERT", requires = "client_key")]
    client_cert: Option<PathBuf>,
    /// mTLS client private key (PEM).
    #[arg(long, env = "TRUST_OPS_CLIENT_KEY", requires = "client_cert")]
    client_key: Option<PathBuf>,
}

/// Run the command: 0 healthy, 2 something is wrong, 1 could not check.
pub fn run(args: &Args) -> ExitCode {
    match status(args) {
        Ok(found) if found.is_empty() => ExitCode::SUCCESS,
        Ok(found) => {
            for problem in &found {
                println!("PROBLEM {problem}");
            }
            ExitCode::from(2)
        }
        Err(e) => {
            error!("cluster status failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Read, print and judge.
fn status(args: &Args) -> Result<Vec<String>, String> {
    let token = if args.unauthenticated {
        None
    } else if std::io::stdin().is_terminal() {
        return Err("pipe an operator's token in (`bao login`), or give --unauthenticated".into());
    } else {
        Some(read_token()?)
    };
    let manifest = load_manifest(&args.site)?.manifest;
    if manifest.nodes.is_empty() {
        return Err("the roster has no nodes".into());
    }
    // Only the operator listener needs it, and a card asks for a PIN.
    let identity = if manifest.nodes.iter().any(|n| n.operator_url.is_some()) {
        load_identity(
            args.card_serial.as_deref(),
            args.client_cert.as_deref(),
            args.client_key.as_deref(),
            &manifest,
        )?
    } else {
        None
    };
    let mut nodes = Vec::new();
    let mut clients = Vec::new();
    for node in &manifest.nodes {
        let client = client_for(node, identity.clone(), &manifest)?;
        nodes.push(node_state(&node.name, &client));
        clients.push(client);
    }
    let usable = nodes.iter().position(|n| n.error.is_none() && !n.sealed);
    let cluster = match (&token, usable) {
        (Some(token), Some(i)) => Some(cluster_state(&clients[i], token).map_err(|e| {
            print(&nodes, None);
            format!("cannot read the cluster: {e}")
        })?),
        _ => None,
    };
    print(&nodes, cluster.as_ref());
    Ok(problems(&nodes, cluster.as_ref()))
}

/// The node table, and the cluster below it.
fn print(nodes: &[NodeState], cluster: Option<&ClusterState>) {
    println!(
        "{:<20} {:<7} {:<8} {:<8} raft",
        "node", "sealed", "role", "version"
    );
    for node in nodes {
        let (sealed, role) = match (&node.error, node.sealed) {
            (Some(_), _) => ("?", "?"),
            (None, true) => ("yes", "-"),
            (None, false) if node.leader => ("no", "leader"),
            (None, false) => ("no", "standby"),
        };
        let raft = cluster.map_or("?", |c| {
            match c.peers.iter().find(|p| p.node_id == node.name) {
                Some(p) if p.voter => "voter",
                Some(_) => "non-voter",
                None => "absent",
            }
        });
        println!(
            "{:<20} {sealed:<7} {role:<8} {:<8} {raft}",
            node.name, node.version
        );
    }
    if let Some(c) = cluster {
        println!(
            "autopilot: {}, tolerates {} failure(s)",
            if c.healthy { "healthy" } else { "unhealthy" },
            c.failure_tolerance
        );
        println!("audit devices: {}", c.audit_devices.join(", "));
    }
}
