// SPDX-License-Identifier: Apache-2.0
//! Minimal HTTP/1.1 response parsing for the OpenBao JSON API.
//!
//! Requests are sent with `Connection: close`, so the response is everything up
//! to EOF; a `Content-Length` or chunked body is decoded and checked.

use crate::BaoError;

/// Largest response accepted.
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;

/// A parsed response.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Decoded body.
    pub body: Vec<u8>,
    /// Whether the body length was framed (content-length or chunked) rather
    /// than delimited by the connection closing.
    pub delimited: bool,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, BaoError> {
    let bad = || BaoError::Http("malformed chunked body".into());
    let mut out = Vec::new();
    loop {
        let eol = find(data, b"\r\n").ok_or_else(bad)?;
        let size_text = std::str::from_utf8(&data[..eol]).map_err(|_| bad())?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| bad())?;
        data = &data[eol + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            return Err(bad());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Parse a complete raw HTTP/1.1 response.
///
/// # Errors
/// On a malformed status line, header block or body.
pub fn parse_response(raw: &[u8]) -> Result<Response, BaoError> {
    let split = find(raw, b"\r\n\r\n").ok_or_else(|| BaoError::Http("no end of headers".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| BaoError::Http("non-UTF-8 headers".into()))?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| BaoError::Http("empty response".into()))?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(BaoError::Http("not an HTTP/1.x response".into()));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| BaoError::Http("bad status code".into()))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(BaoError::Http("malformed header".into()));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                content_length = Some(
                    value
                        .parse()
                        .map_err(|_| BaoError::Http("bad content-length".into()))?,
                );
            }
            "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => chunked = true,
            _ => {}
        }
    }
    let body = if chunked {
        decode_chunked(body)?
    } else if let Some(n) = content_length {
        if body.len() < n {
            return Err(BaoError::Http("truncated body".into()));
        }
        body[..n].to_vec()
    } else {
        body.to_vec()
    };
    Ok(Response {
        status,
        body,
        delimited: chunked || content_length.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_body() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{}");
    }

    #[test]
    fn framing_is_reported() {
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap()
                .delimited
        );
        assert!(
            !parse_response(b"HTTP/1.1 200 OK\r\n\r\n{}")
                .unwrap()
                .delimited
        );
    }

    #[test]
    fn chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=y\r\npedia\r\n0\r\n\r\n";
        assert_eq!(parse_response(raw).unwrap().body, b"Wikipedia");
    }

    #[test]
    fn close_delimited_body_and_errors() {
        let r = parse_response(b"HTTP/1.1 503 Service Unavailable\r\n\r\nsealed").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (503, &b"sealed"[..]));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab").is_err());
        assert!(parse_response(b"garbage").is_err());
        assert!(parse_response(b"SMTP 200 OK\r\n\r\n").is_err());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err()
        );
    }
}
