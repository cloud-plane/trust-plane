// SPDX-License-Identifier: Apache-2.0
//! Secret byte buffers (design 12.4).
//!
//! The type deliberately implements neither `Clone`, `Display`, `Serialize`
//! nor a revealing `Debug`, so a secret cannot reach a log line, an audit
//! detail or a JSON document by accident. Memory is zeroized on drop. (Page
//! locking belongs to the host-hardening module, which lands with the
//! frontends.)

use zeroize::Zeroizing;

/// A secret value, wiped on drop.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the secret. The only way to read it, so uses are greppable.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(<redacted, {} bytes>)", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_reveals_content() {
        let s = Secret::new(b"hunter2".to_vec());
        let shown = format!("{s:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("redacted"));
        assert_eq!(s.expose(), b"hunter2");
    }
}
