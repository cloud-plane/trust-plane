// SPDX-License-Identifier: Apache-2.0
//! Test probe: one mutual TLS exchange between two SPIFFE workloads.
//!
//! `spiffe-probe serve ADDR CLIENT_ID` answers every client with that ID.
//! `spiffe-probe call HOST:PORT SERVER_ID` calls such a server.
//! Both take their SVID and bundles from `SPIFFE_ENDPOINT_SOCKET`.

use anyhow::{bail, Context as _, Result};
use spiffe::X509Source;
use spiffe_rustls::{authorizer, mtls_client, mtls_server};
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [mode, addr, peer] = args.as_slice() else {
        bail!("usage: spiffe-probe serve|call ADDR PEER_SPIFFE_ID");
    };
    let source = X509Source::new().await?;
    match mode.as_str() {
        "serve" => serve(source, addr, peer).await,
        "call" => call(source, addr, peer).await,
        other => bail!("unknown mode {other}"),
    }
}

async fn serve(source: X509Source, addr: &str, peer: &str) -> Result<()> {
    let config = mtls_server(source, authorizer::exact([peer])?).build()?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (tcp, from) = listener.accept().await?;
        match acceptor.accept(tcp).await {
            Ok(mut tls) => {
                // The authorizer admits `peer` only.
                println!("accepted {peer}");
                tls.write_all(format!("hello {peer}\n").as_bytes()).await?;
                tls.shutdown().await.ok();
            }
            Err(e) => eprintln!("rejected {from}: {e}"),
        }
    }
}

async fn call(source: X509Source, addr: &str, peer: &str) -> Result<()> {
    let config = mtls_client(source, authorizer::exact([peer])?).build()?;
    let connector = TlsConnector::from(Arc::new(config));
    let (host, _) = addr.rsplit_once(':').context("ADDR is HOST:PORT")?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = connector.connect(name, tcp).await?;
    // TLS 1.3 ends the client's handshake before the server has judged the
    // client certificate: only a reply shows that the server accepted it.
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await?;
    if reply.is_empty() {
        bail!("no reply");
    }
    print!("{reply}");
    Ok(())
}
