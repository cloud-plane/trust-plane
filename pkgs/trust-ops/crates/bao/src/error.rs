// SPDX-License-Identifier: Apache-2.0
//! Errors of the OpenBao client and ceremony drivers.

use std::io;

/// Any failure talking to OpenBao or driving a ceremony step.
#[derive(Debug, thiserror::Error)]
pub enum BaoError {
    /// TLS configuration or certificate material.
    #[error("tls: {0}")]
    Tls(String),
    /// Network or file I/O.
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    /// Malformed HTTP.
    #[error("http: {0}")]
    Http(String),
    /// OpenBao answered with an error status.
    #[error("openbao returned {status}: {message}")]
    Status {
        /// HTTP status.
        status: u16,
        /// Server-provided error text (never the request body).
        message: String,
    },
    /// Unexpected JSON.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// A ceremony invariant failed; the step stops (fail closed).
    #[error("ceremony: {0}")]
    Ceremony(String),
    /// Audit log failure.
    #[error(transparent)]
    Audit(#[from] trust_ops_core::audit::AuditError),
}
