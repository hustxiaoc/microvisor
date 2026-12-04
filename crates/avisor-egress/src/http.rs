//! Bounded HTTP/1.1 head parsing and rewriting for the egress proxy.
//!
//! The gateway rewrites only request heads (route validation plus credential
//! injection); bodies stream verbatim according to their framing, so this
//! parser never touches payload bytes. Everything is bounded: a head larger
//! than [`MAX_HEAD`] is rejected, header continuation lines (obs-fold) are
//! rejected as a request-smuggling vector, and a request carrying both
//! `Content-Length` and `Transfer-Encoding` is refused per RFC 9112 §6.1.
//!
//! This is intentionally not a general HTTP stack: no pipelining, no
//! upgrades, no trailers parsing beyond skipping them, no HTTP/2. Those are
//! out of scope for Milestone 1 (see the design doc's limits).

use std::io::{self, BufRead, Read, Write};

/// Maximum accepted head size (request line + headers + terminating CRLF).
pub const MAX_HEAD: usize = 16 * 1024;

/// A parsed request head; headers keep their original order and duplicates.
pub struct RequestHead {
    /// The method token (`GET`, `POST`, ...).
    pub method: String,
    /// The request target (origin-form for proxied requests, authority-form
    /// for CONNECT).
    pub target: String,
    /// The protocol version (`HTTP/1.1`).
    pub version: String,
    /// Headers in wire order; duplicates preserved.
    pub headers: Vec<(String, String)>,
}

/// A parsed response head.
pub struct ResponseHead {
    /// The protocol version.
    pub version: String,
    /// The status code.
    pub status: u16,
    /// The reason phrase (may be empty).
    pub reason: String,
    /// Headers in wire order; duplicates preserved.
    pub headers: Vec<(String, String)>,
}

/// How a message body is delimited, per RFC 9112 §6.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyFraming {
    /// No body (requests without length headers; 1xx/204/304 responses).
    None,
    /// Exactly N bytes follow (`Content-Length`).
    Length(u64),
    /// Chunked transfer coding; stream until the terminal chunk.
    Chunked,
    /// The body runs until the connection closes (responses only).
    CloseDelimited,
}

/// Read one head (first line + headers + empty line) with a hard size cap.
///
/// Returns `Ok(None)` on a clean EOF before any byte — the keep-alive peer
/// simply went away. Errors cover EOF mid-head, oversize heads, and syntax
/// violations; all are connection-fatal.
fn read_head_lines<R: BufRead>(reader: &mut R) -> io::Result<Option<Vec<String>>> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    let mut first = true;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            if first {
                return Ok(None);
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF mid-head"));
        }
        first = false;
        total += n;
        if total > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
        if !line.ends_with('\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unterminated line"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Ok(Some(lines));
        }
        lines.push(trimmed.to_string());
    }
}

/// Parse one header line into a name/value pair, rejecting obs-fold and
/// empty names. The value is trimmed of optional whitespace only.
fn parse_header_line(line: &str) -> io::Result<(String, String)> {
    if line.starts_with(' ') || line.starts_with('\t') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obs-fold header continuation is refused",
        ));
    }
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header without colon"))?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid header name",
        ));
    }
    Ok((name.to_string(), value.trim().to_string()))
}

impl RequestHead {
    /// Read and parse a request head from `reader`.
    pub fn read<R: BufRead>(reader: &mut R) -> io::Result<Option<Self>> {
        let Some(lines) = read_head_lines(reader)? else {
            return Ok(None);
        };
        let (first, rest) = lines
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty head"))?;
        let mut parts = first.splitn(3, ' ');
        let (method, target, version) = match (parts.next(), parts.next(), parts.next()) {
            (Some(m), Some(t), Some(v)) if v.starts_with("HTTP/") => {
                (m.to_string(), t.to_string(), v.to_string())
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed request line",
                ));
            }
        };
        let mut headers = Vec::with_capacity(rest.len());
        for line in rest {
            headers.push(parse_header_line(line)?);
        }
        Ok(Some(Self {
            method,
            target,
            version,
            headers,
        }))
    }

    /// Serialize the head back to wire form (headers in order).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.method, self.target, self.version).into_bytes();
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    /// The request's body framing; conflicting length headers are refused
    /// (RFC 9112 §6.1 request-smuggling guard).
    pub fn framing(&self) -> io::Result<BodyFraming> {
        let lengths = header_values(&self.headers, "content-length");
        let chunked = header_values(&self.headers, "transfer-encoding")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("chunked"));
        if !lengths.is_empty() && chunked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Content-Length with Transfer-Encoding is refused",
            ));
        }
        if chunked {
            return Ok(BodyFraming::Chunked);
        }
        match lengths.as_slice() {
            [] => Ok(BodyFraming::None),
            [one] => one
                .parse::<u64>()
                .map(BodyFraming::Length)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length")),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate Content-Length is refused",
            )),
        }
    }
}

impl ResponseHead {
    /// Read and parse a response head from `reader`.
    pub fn read<R: BufRead>(reader: &mut R) -> io::Result<Option<Self>> {
        let Some(lines) = read_head_lines(reader)? else {
            return Ok(None);
        };
        let (first, rest) = lines
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty head"))?;
        let mut parts = first.splitn(3, ' ');
        let (version, status, reason) = match (parts.next(), parts.next(), parts.next()) {
            (Some(v), Some(s), r) if v.starts_with("HTTP/") => (
                v.to_string(),
                s.parse::<u16>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "bad status code")
                })?,
                r.unwrap_or("").to_string(),
            ),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed status line",
                ));
            }
        };
        let mut headers = Vec::with_capacity(rest.len());
        for line in rest {
            headers.push(parse_header_line(line)?);
        }
        Ok(Some(Self {
            version,
            status,
            reason,
            headers,
        }))
    }

    /// Serialize the head back to wire form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.version, self.status, self.reason).into_bytes();
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    /// The response's body framing. Statuses that forbid a body (1xx, 204,
    /// 304) report `None`; otherwise Content-Length, chunked, or — when
    /// neither is present — close-delimited (RFC 9112 §6.3).
    pub fn framing(&self) -> io::Result<BodyFraming> {
        if self.status < 200 || self.status == 204 || self.status == 304 {
            return Ok(BodyFraming::None);
        }
        let lengths = header_values(&self.headers, "content-length");
        let chunked = header_values(&self.headers, "transfer-encoding")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("chunked"));
        if chunked {
            return Ok(BodyFraming::Chunked);
        }
        match lengths.as_slice() {
            [] => Ok(BodyFraming::CloseDelimited),
            [one] => one
                .parse::<u64>()
                .map(BodyFraming::Length)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad Content-Length")),
            _ => Ok(BodyFraming::CloseDelimited),
        }
    }
}

/// All values of `name` (case-insensitive), in wire order.
pub fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .collect()
}

/// Remove every occurrence of `name` (case-insensitive).
pub fn remove_header(headers: &mut Vec<(String, String)>, name: &str) {
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
}

/// Does a comma-separated header (e.g. `Connection`) carry `token`?
pub fn header_has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    header_values(headers, name)
        .iter()
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// Parse an authority-form target (`host:port`, `[v6]:port`) into a host and
/// port. CONNECT requests use this form (RFC 9112 §3.2.3).
pub fn parse_authority(target: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (v6, port) = rest.split_once(']')?;
        (v6.to_string(), port.strip_prefix(':')?)
    } else {
        let (h, p) = target.rsplit_once(':')?;
        (h.to_string(), p)
    };
    let port: u16 = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host, port))
}

/// Does a `Host` header value match the tunnel authority `host:port`?
/// A bare host matches only when the port is the HTTPS default (443).
pub fn host_header_matches(value: &str, host: &str, port: u16) -> bool {
    let value = value.trim();
    if let Some((h, p)) = parse_authority(value) {
        return h.eq_ignore_ascii_case(host) && p == port;
    }
    port == 443 && value.eq_ignore_ascii_case(host)
}

/// Copy exactly `n` bytes from `reader` to `writer`.
pub fn copy_exact<R: Read, W: Write>(reader: &mut R, writer: &mut W, mut n: u64) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    while n > 0 {
        let want = usize::try_from(n.min(buf.len() as u64)).unwrap();
        let got = reader.read(&mut buf[..want])?;
        if got == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "body truncated"));
        }
        writer.write_all(&buf[..got])?;
        n -= got as u64;
    }
    Ok(())
}

/// Copy a chunked body verbatim, parsing only enough to find its end: each
/// chunk-size line is forwarded, then the chunk data and CRLF, until the
/// zero-size chunk and its trailers are consumed.
pub fn copy_chunked<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk size"));
        }
        writer.write_all(size_line.as_bytes())?;
        let size_text = size_line.trim_end_matches(['\r', '\n']);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            // Trailer section: forward lines until the empty terminator.
            loop {
                let mut trailer = String::new();
                let n = reader.read_line(&mut trailer)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk trailer",
                    ));
                }
                writer.write_all(trailer.as_bytes())?;
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    return Ok(());
                }
            }
        }
        copy_exact(reader, writer, size)?;
        // The CRLF that closes the chunk data.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        writer.write_all(&crlf)?;
    }
}

/// Copy a close-delimited body until EOF (response side only).
pub fn copy_until_eof<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let got = reader.read(&mut buf)?;
        if got == 0 {
            return Ok(());
        }
        writer.write_all(&buf[..got])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    fn parse_request(text: &str) -> io::Result<RequestHead> {
        let mut reader = BufReader::new(text.as_bytes());
        RequestHead::read(&mut reader)?.ok_or_else(|| io::Error::other("eof"))
    }

    #[test]
    fn parses_a_request_head_preserving_duplicates() {
        let head = parse_request(
            "GET /v1/data HTTP/1.1\r\nHost: api.test:8443\r\nX-K: a\r\nX-K: b\r\n\r\n",
        )
        .unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/v1/data");
        assert_eq!(header_values(&head.headers, "x-k"), vec!["a", "b"]);
        assert_eq!(header_values(&head.headers, "HOST"), vec!["api.test:8443"]);
    }

    #[test]
    fn rejects_obs_fold_and_oversize() {
        assert!(parse_request("GET / HTTP/1.1\r\n X: folded\r\n\r\n").is_err());
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert!(parse_request(&big).is_err());
    }

    #[test]
    fn clean_eof_means_no_more_requests() {
        let mut reader = BufReader::new(&b""[..]);
        assert!(RequestHead::read(&mut reader).unwrap().is_none());
    }

    #[test]
    fn framing_refuses_length_plus_chunked() {
        let head = parse_request(
            "POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        assert!(head.framing().is_err());
        let head = parse_request("POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\n").unwrap();
        assert_eq!(head.framing().unwrap(), BodyFraming::Length(3));
        let head = parse_request("GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(head.framing().unwrap(), BodyFraming::None);
    }

    #[test]
    fn response_framing_rules() {
        let mut reader = BufReader::new(&b"HTTP/1.1 204 No Content\r\n\r\n"[..]);
        let head = ResponseHead::read(&mut reader).unwrap().unwrap();
        assert_eq!(head.framing().unwrap(), BodyFraming::None);
        let mut reader = BufReader::new(&b"HTTP/1.1 200 OK\r\n\r\n"[..]);
        let head = ResponseHead::read(&mut reader).unwrap().unwrap();
        assert_eq!(head.framing().unwrap(), BodyFraming::CloseDelimited);
    }

    #[test]
    fn authority_parsing_and_host_matching() {
        assert_eq!(
            parse_authority("api.test:8443"),
            Some(("api.test".to_string(), 8443))
        );
        assert_eq!(parse_authority("[fd00::1]:443"), Some(("fd00::1".to_string(), 443)));
        assert_eq!(parse_authority("api.test"), None);
        assert!(host_header_matches("api.test:8443", "api.test", 8443));
        assert!(host_header_matches("api.test", "api.test", 443));
        assert!(!host_header_matches("api.test", "api.test", 8443));
        assert!(!host_header_matches("evil.test:8443", "api.test", 8443));
    }

    #[test]
    fn chunked_copy_forwards_verbatim_and_stops_at_terminal() {
        let wire = b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
        let mut reader = BufReader::new(&wire[..]);
        let mut out = Vec::new();
        copy_chunked(&mut reader, &mut out).unwrap();
        assert_eq!(out, b"3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n");
        // The next request's bytes are untouched.
        let mut rest = String::new();
        reader.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "GET /next HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn rewritten_head_round_trips() {
        let mut head = parse_request("GET / HTTP/1.1\r\nX-K: a\r\n\r\n").unwrap();
        remove_header(&mut head.headers, "x-k");
        head.headers.push(("X-K".to_string(), "one".to_string()));
        let bytes = head.to_bytes();
        let reparsed = parse_request(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(header_values(&reparsed.headers, "x-k"), vec!["one"]);
    }
}
