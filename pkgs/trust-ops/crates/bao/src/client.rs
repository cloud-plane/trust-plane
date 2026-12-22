// SPDX-License-Identifier: Apache-2.0
//! HTTPS transport to one OpenBao API endpoint (design 12.9).
//!
//! VPN-direct only: no SSH tunnelling and no relay. TLS 1.3 with the pinned CA
//! and an optional mTLS identity; one connection per request.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde_json::Value;
use trust_ops_core::secret::Secret;
use zeroize::Zeroizing;

use crate::BaoError;
use crate::api::api_error;
use crate::http::{MAX_RESPONSE, Response, parse_response};
use crate::tls::{ClientIdentity, client_config};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// `sys/init` generates keys and wraps every share; the node has committed by
/// the time the response is slow, so do not give up early.
pub const INIT_TIMEOUT: Duration = Duration::from_secs(120);

/// `host:port` of an `https://` API URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// Host name or IP literal (also the TLS server name).
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Endpoint {
    /// Parse `https://host[:port][/]`.
    ///
    /// # Errors
    /// If the URL is not https or has no host.
    pub fn from_url(url: &str) -> Result<Self, BaoError> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| BaoError::Tls(format!("{url}: only https:// API URLs are accepted")))?;
        let authority = rest.trim_end_matches('/');
        if authority.is_empty() || authority.contains('/') {
            return Err(BaoError::Tls(format!(
                "{url}: expected https://host[:port]"
            )));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| BaoError::Tls(format!("{url}: bad port")))?,
            ),
            _ => (authority, 8200),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(BaoError::Tls(format!("{url}: empty host")));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

impl Endpoint {
    /// `host[:port]` for the `Host` header, bracketing IPv6 literals.
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// A client for one endpoint.
pub struct Client {
    endpoint: Endpoint,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    identity: Option<Arc<dyn ClientIdentity>>,
}

impl Client {
    /// Build a client pinned to `ca_pem`, optionally presenting `identity`.
    ///
    /// # Errors
    /// On a bad CA PEM, an unusable server name or a TLS configuration error.
    pub fn new(
        endpoint: Endpoint,
        ca_pem: &str,
        identity: Option<Arc<dyn ClientIdentity>>,
    ) -> Result<Self, BaoError> {
        let config = client_config(ca_pem, identity.as_ref())?;
        let server_name = ServerName::try_from(endpoint.host.clone())
            .map_err(|e| BaoError::Tls(format!("server name {}: {e}", endpoint.host)))?;
        Ok(Self {
            endpoint,
            config,
            server_name,
            identity,
        })
    }

    /// The endpoint this client talks to.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The identity presented, if any.
    #[must_use]
    pub fn identity(&self) -> Option<&Arc<dyn ClientIdentity>> {
        self.identity.as_ref()
    }

    /// Send one request and read the whole response.
    ///
    /// # Errors
    /// On connection, TLS or HTTP failures.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, BaoError> {
        self.request_with_timeout(method, path, body, IO_TIMEOUT)
    }

    /// [`Client::request`] with an explicit read/write timeout.
    ///
    /// # Errors
    /// On connection, TLS or HTTP failures.
    pub fn request_with_timeout(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Response, BaoError> {
        self.send(method, path, body, None, timeout)
    }

    /// One request with a token, and the `data` of its answer. `Ok(None)` is a
    /// 404: there is no such thing.
    ///
    /// # Errors
    /// On a token that is not one line of text, on connection, TLS or HTTP
    /// failures, and on any other status.
    pub fn authed(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        token: &Secret,
    ) -> Result<Option<Value>, BaoError> {
        let token = std::str::from_utf8(token.expose())
            .ok()
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| BaoError::Ceremony("that is not an OpenBao token".into()))?;
        let response = self.send(method, path, body, Some(token), IO_TIMEOUT)?;
        match response.status {
            404 => Ok(None),
            204 => Ok(Some(Value::Null)),
            200 => {
                let mut value: Value = serde_json::from_slice(&response.body)?;
                Ok(Some(value.get_mut("data").map_or(Value::Null, Value::take)))
            }
            _ => Err(api_error(&response)),
        }
    }

    /// Log in with the client identity against the certificate role `name`
    /// and return the token.
    ///
    /// # Errors
    /// Without an identity, on transport failures, or when OpenBao refuses.
    pub fn cert_login(&self, name: &str) -> Result<Secret, BaoError> {
        #[derive(serde::Deserialize)]
        struct Reply {
            auth: Auth,
        }
        #[derive(serde::Deserialize)]
        struct Auth {
            client_token: String,
        }
        if self.identity.is_none() {
            return Err(BaoError::Tls(
                "a certificate login needs a client identity (--card-serial, or \
                 --client-cert and --client-key)"
                    .into(),
            ));
        }
        let body = serde_json::to_vec(&serde_json::json!({"name": name}))?;
        let response = self.request("POST", "/v1/auth/cert/login", Some(&body))?;
        if response.status != 200 {
            return Err(api_error(&response));
        }
        let reply: Reply = serde_json::from_slice(&response.body)?;
        Ok(Secret::new(reply.auth.client_token.into_bytes()))
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        token: Option<&str>,
        timeout: Duration,
    ) -> Result<Response, BaoError> {
        let addr = (self.endpoint.host.as_str(), self.endpoint.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| BaoError::Http(format!("{}: no address", self.endpoint.host)))?;
        let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
        tcp.set_read_timeout(Some(timeout))?;
        tcp.set_write_timeout(Some(timeout))?;
        let conn = ClientConnection::new(self.config.clone(), self.server_name.clone())
            .map_err(|e| BaoError::Tls(e.to_string()))?;
        let mut tls = StreamOwned::new(conn, tcp);

        // The body can be a secret (an unseal share): keep every copy wiped.
        let mut req: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        req.extend_from_slice(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: trust-ops\r\n\
                 Accept: application/json\r\nConnection: close\r\n",
                self.endpoint.host_header()
            )
            .as_bytes(),
        );
        if let Some(t) = token {
            req.extend_from_slice(b"X-Vault-Token: ");
            req.extend_from_slice(t.as_bytes());
            req.extend_from_slice(b"\r\n");
        }
        if let Some(b) = body {
            req.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    b.len()
                )
                .as_bytes(),
            );
        }
        req.extend_from_slice(b"\r\n");
        if let Some(b) = body {
            req.extend_from_slice(b);
        }
        tls.write_all(&req).map_err(map_tls_io)?;
        tls.flush().map_err(map_tls_io)?;

        let mut raw = Vec::new();
        let mut unclean_eof = false;
        let mut buf = [0u8; 8192];
        loop {
            match tls.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > MAX_RESPONSE {
                        return Err(BaoError::Http("response too large".into()));
                    }
                }
                // A peer that closes without close_notify: acceptable only
                // when the body length was framed, checked below.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    unclean_eof = true;
                    break;
                }
                Err(e) => return Err(map_tls_io(e)),
            }
        }
        let resp = parse_response(&raw)?;
        if unclean_eof && !resp.delimited {
            return Err(BaoError::Http(
                "connection ended without close_notify and the body is not length-framed".into(),
            ));
        }
        Ok(resp)
    }
}

fn map_tls_io(e: std::io::Error) -> BaoError {
    // rustls surfaces handshake and certificate failures as I/O errors; keep
    // the text, it names the failed check (unknown CA, no client certificate).
    BaoError::Tls(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parsing() {
        let e = Endpoint::from_url("https://10.0.0.1:8210").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("10.0.0.1", 8210));
        let e = Endpoint::from_url("https://node-01/").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("node-01", 8200));
        let e = Endpoint::from_url("https://[::1]:8210").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("::1", 8210));
        assert!(Endpoint::from_url("http://node:8200").is_err());
        assert!(Endpoint::from_url("https://").is_err());
        assert!(Endpoint::from_url("https://node:8200/v1/x").is_err());
        assert_eq!(
            Endpoint::from_url("https://[fd00::1]:8210")
                .unwrap()
                .host_header(),
            "[fd00::1]:8210"
        );
        assert_eq!(
            Endpoint::from_url("https://node:8210")
                .unwrap()
                .host_header(),
            "node:8210"
        );
    }
}
