// SPDX-License-Identifier: Apache-2.0
//! Arguments and setup shared by every command that talks to OpenBao.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use trust_ops_bao::client::{Client, Endpoint};
use trust_ops_bao::tls::{ClientIdentity, FileIdentity};
use trust_ops_core::audit::{AuditLog, Detail, FileSink, Sha256Hex};
use trust_ops_core::roster::{self, Manifest};

/// Where to connect and who is connecting.
#[derive(Args)]
pub struct ConnectArgs {
    /// Inventory manifest JSON (design 12.5).
    #[arg(long)]
    pub manifest: PathBuf,
    /// Node name in the manifest to talk to.
    #[arg(long)]
    pub node: String,
    /// mTLS client certificate (PEM). Software identity: development and tests
    /// only; production identities live on the card (design 12.9).
    #[arg(long, requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// mTLS client private key (PEM).
    #[arg(long, requires = "client_cert")]
    pub client_key: Option<PathBuf>,
}

/// Arguments of the commands that write an audit log.
#[derive(Args)]
pub struct AuditArgs {
    /// Directory for the per-ceremony audit file.
    #[arg(long)]
    pub audit_dir: PathBuf,
    /// Name recorded as the actor.
    #[arg(long)]
    pub actor: String,
}

/// A loaded manifest with the text it came from.
pub struct Loaded {
    pub manifest: Manifest,
    pub sha256: Sha256Hex,
}

/// Read and parse the manifest.
pub fn load_manifest(path: &Path) -> Result<Loaded, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest = roster::parse(&text).map_err(|e| format!("manifest does not parse: {e}"))?;
    Ok(Loaded {
        manifest,
        sha256: Sha256Hex::of(text.as_bytes()),
    })
}

/// Which listener a node is reached on: the optional operator listener when the
/// manifest has one (it needs a client identity), the ordinary API listener
/// otherwise (design 12.9).
fn select_endpoint(
    node: &trust_ops_core::roster::Node,
    identity_given: bool,
) -> Result<&str, String> {
    if let Some(url) = node.operator_url.as_deref() {
        if !identity_given {
            return Err(format!(
                "node `{}` has an operator listener, which requires a client \
                 identity (--client-cert/--client-key)",
                node.name
            ));
        }
        return Ok(url);
    }
    node.api_url
        .as_deref()
        .ok_or_else(|| format!("node `{}` has no api_url or operator_url", node.name))
}

/// Build the client for the named node.
pub fn build_client(args: &ConnectArgs, manifest: &Manifest) -> Result<Client, String> {
    let node = manifest
        .nodes
        .iter()
        .find(|n| n.name == args.node)
        .ok_or_else(|| format!("node `{}` is not in the manifest", args.node))?;
    let identity_given = args.client_cert.is_some();
    let url = select_endpoint(node, identity_given)?;
    let ca = manifest
        .api_ca_pem
        .as_deref()
        .ok_or("the manifest has no api_ca_pem: refusing to connect without a pinned CA")?;
    let identity: Option<Arc<dyn ClientIdentity>> = match (&args.client_cert, &args.client_key) {
        (Some(c), Some(k)) => Some(Arc::new(
            FileIdentity::load(c, k).map_err(|e| e.to_string())?,
        )),
        _ => None,
    };
    let endpoint = Endpoint::from_url(url).map_err(|e| e.to_string())?;
    Client::new(endpoint, ca, identity).map_err(|e| e.to_string())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Start the per-ceremony audit file `<site>-<unix>-<operation>.jsonl`.
pub fn start_audit(
    audit: &AuditArgs,
    loaded: &Loaded,
    client: &Client,
    operation: &str,
) -> Result<AuditLog, String> {
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&audit.audit_dir)
            .map_err(|e| format!("{}: {e}", audit.audit_dir.display()))?;
    }
    // Millisecond resolution plus the process id: two ceremonies started in
    // the same second must not share a file (one file per ceremony).
    let ceremony_id = format!(
        "{}-{}-{}-{operation}",
        loaded.manifest.site,
        now_ms(),
        std::process::id()
    );
    let path = audit.audit_dir.join(format!("{ceremony_id}.jsonl"));
    let sink = FileSink::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (kind, cert) = client
        .identity()
        .map_or(("none", String::new()), |i| (i.kind(), i.leaf_sha256()));
    let build = |d: Detail| -> Result<Detail, trust_ops_core::audit::DetailError> {
        let d = d
            .text("tool_version", env!("CARGO_PKG_VERSION"))?
            .text("site", &loaded.manifest.site)?
            .text("transport", "vpn-direct")?
            .text("node", &client.endpoint().host)?
            .text("identity_kind", kind)?
            .flag("degraded", false)?
            .sha256("roster_sha256", &loaded.sha256)?;
        if cert.is_empty() {
            Ok(d)
        } else {
            d.fingerprint("client_cert_sha256", &cert)
        }
    };
    let header = build(Detail::new()).map_err(|e| e.to_string())?;
    let log = AuditLog::start(
        Box::new(sink),
        Box::new(now_ms),
        &audit.actor,
        &ceremony_id,
        header,
    )
    .map_err(|e| e.to_string())?;
    eprintln!("audit log: {}", path.display());
    Ok(log)
}

#[cfg(test)]
mod tests {
    use super::select_endpoint;
    use trust_ops_core::roster::Node;

    fn node(api: Option<&str>, operator: Option<&str>) -> Node {
        Node {
            name: "node-01".into(),
            ip: "10.0.0.1".into(),
            api_url: api.map(Into::into),
            operator_url: operator.map(Into::into),
        }
    }

    #[test]
    fn baseline_uses_the_api_listener_without_an_identity() {
        let n = node(Some("https://a:8200"), None);
        assert_eq!(select_endpoint(&n, false), Ok("https://a:8200"));
        assert_eq!(select_endpoint(&n, true), Ok("https://a:8200"));
    }

    #[test]
    fn the_operator_listener_is_preferred_and_needs_an_identity() {
        let n = node(Some("https://a:8200"), Some("https://a:8210"));
        assert_eq!(select_endpoint(&n, true), Ok("https://a:8210"));
        match select_endpoint(&n, false) {
            Err(e) => assert!(e.contains("requires a client identity"), "{e}"),
            Ok(u) => panic!("connected to {u} without an identity"),
        }
    }

    #[test]
    fn a_node_with_no_url_is_refused() {
        match select_endpoint(&node(None, None), true) {
            Err(e) => assert!(e.contains("no api_url or operator_url"), "{e}"),
            Ok(u) => panic!("selected {u} from a node with no URL"),
        }
    }
}
