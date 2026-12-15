//! Minimal HTTP/1.1 GET for connectivity tests (NCSI, captive portals).
//!
//! Plain `http://` only, one request per connection, no redirects (a
//! redirect is itself the diagnosis), body capped at `BODY_CAP` bytes.
//! The host name goes through the system resolver.

use std::net::SocketAddr;
use std::time::Duration;

use pcdiag_core::probe::HttpResponse;
use pcdiag_core::{ProbeError, ProbeResult, VERSION};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Bytes of body kept; enough to recognise "Microsoft Connect Test" or a
/// portal page title.
pub(crate) const BODY_CAP: usize = 4096;
/// Status line plus headers larger than this are not a sane answer.
const HEAD_CAP: usize = 16 * 1024;

pub(crate) async fn get(url: &str, timeout: Duration) -> ProbeResult<HttpResponse> {
    let target = Url::parse(url)?;
    tokio::time::timeout(timeout, fetch(&target))
        .await
        .unwrap_or(Err(ProbeError::Timeout))
}

async fn fetch(url: &Url) -> ProbeResult<HttpResponse> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|e| ProbeError::Unavailable(format!("resolve {}: {e}", url.host)))?
        .collect();
    let mut stream = connect_any(&addresses, &url.host).await?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: pcdiag/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path,
        url.host_header()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| ProbeError::Unavailable(format!("send to {}: {e}", url.host)))?;

    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| ProbeError::Unavailable(format!("read from {}: {e}", url.host)))?;
        if n == 0 {
            return parse_response(&data);
        }
        data.extend_from_slice(&chunk[..n]);
        if is_complete(&data)? {
            return parse_response(&data);
        }
    }
}

async fn connect_any(addresses: &[SocketAddr], host: &str) -> ProbeResult<TcpStream> {
    let mut last = None;
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(ProbeError::Unavailable(match last {
        Some(e) => format!("connect {host}: {e}"),
        None => format!("resolve {host}: no addresses"),
    }))
}

#[derive(Debug, PartialEq, Eq)]
struct Url {
    host: String,
    port: u16,
    /// Path and query, at least "/".
    path: String,
    /// Host as written in the URL (with brackets for IPv6, port if given).
    authority: String,
}

impl Url {
    fn parse(url: &str) -> ProbeResult<Self> {
        let bad = |why: &str| ProbeError::Other(format!("bad URL {url:?}: {why}"));
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| bad("only http:// is supported"))?;
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'?' => (&rest[..i], format!("/{}", &rest[i..])),
            Some(i) => (&rest[..i], rest[i..].to_owned()),
            None => (rest, "/".to_owned()),
        };
        if authority.contains('@') {
            return Err(bad("user info is not supported"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(|| bad("unclosed ["))?;
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(bad("junk after ]")),
            };
            (host, port)
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return Err(bad("no host"));
        }
        let port = match port {
            Some(p) => p.parse().map_err(|_| bad("bad port"))?,
            None => 80,
        };
        Ok(Self {
            host: host.to_owned(),
            port,
            path,
            authority: authority.to_owned(),
        })
    }

    fn host_header(&self) -> &str {
        &self.authority
    }
}

/// Status line and headers.
struct Head {
    status: u16,
    location: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    /// Offset of the body in the data.
    body_start: usize,
}

/// `None` while the headers are not complete yet.
fn parse_head(data: &[u8]) -> ProbeResult<Option<Head>> {
    let Some(end) = find(data, b"\r\n\r\n") else {
        return if data.len() > HEAD_CAP {
            Err(malformed("headers too long"))
        } else {
            Ok(None)
        };
    };
    let text = String::from_utf8_lossy(&data[..end]);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(malformed(&format!("status line {status_line:?}")));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=999).contains(s))
        .ok_or_else(|| malformed(&format!("status line {status_line:?}")))?;

    let mut head = Head {
        status,
        location: None,
        content_length: None,
        chunked: false,
        body_start: end + 4,
    };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => head.location = Some(value.to_owned()),
            "content-length" => head.content_length = value.parse().ok(),
            "transfer-encoding" => {
                head.chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    Ok(Some(head))
}

/// Enough data to answer, without waiting for the server to close?
fn is_complete(data: &[u8]) -> ProbeResult<bool> {
    let Some(head) = parse_head(data)? else {
        return Ok(false);
    };
    let body = &data[head.body_start..];
    Ok(if head.chunked {
        dechunk(body).1 || dechunk(body).0.len() >= BODY_CAP
    } else if let Some(length) = head.content_length {
        body.len() >= length.min(BODY_CAP)
    } else {
        // No length: the body ends when the server closes, unless we
        // already have all we keep.
        body.len() >= BODY_CAP
    })
}

fn parse_response(data: &[u8]) -> ProbeResult<HttpResponse> {
    let head = parse_head(data)?.ok_or_else(|| {
        if data.is_empty() {
            ProbeError::Unavailable("server closed the connection without answering".into())
        } else {
            malformed("connection closed inside the headers")
        }
    })?;
    let raw = &data[head.body_start..];
    let body = if head.chunked {
        dechunk(raw).0
    } else {
        let len = head.content_length.unwrap_or(raw.len()).min(raw.len());
        raw[..len].to_vec()
    };
    let body = &body[..body.len().min(BODY_CAP)];
    Ok(HttpResponse {
        status: head.status,
        location: head.location,
        body: String::from_utf8_lossy(body).into_owned(),
    })
}

/// Decodes a chunked body as far as the data goes. Returns the bytes and
/// whether the final zero-size chunk was seen.
fn dechunk(mut data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find(data, b"\r\n") else {
            return (out, false);
        };
        let size_text = String::from_utf8_lossy(&data[..line_end]);
        // Chunk extensions after ';' are ignored.
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return (out, false);
        };
        if size == 0 {
            return (out, true);
        }
        let start = line_end + 2;
        let available = data.len().saturating_sub(start).min(size);
        out.extend_from_slice(&data[start..start + available]);
        if available < size || data.len() < start + size + 2 {
            return (out, false);
        }
        data = &data[start + size + 2..];
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn malformed(what: &str) -> ProbeError {
    ProbeError::Other(format!("malformed HTTP response: {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn parses_urls() {
        let u = url("http://www.msftconnecttest.com/connecttest.txt");
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("www.msftconnecttest.com", 80, "/connecttest.txt")
        );
        assert_eq!(url("http://example.com").path, "/");
        assert_eq!(url("http://example.com?a=1").path, "/?a=1");
        let u = url("http://127.0.0.1:8080/x?y");
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("127.0.0.1", 8080, "/x?y")
        );
        let u = url("http://[::1]:8080/");
        assert_eq!(
            (u.host.as_str(), u.port, u.host_header()),
            ("::1", 8080, "[::1]:8080")
        );
        assert_eq!(url("http://[fe80::1]/").port, 80);
    }

    #[test]
    fn rejects_unsupported_urls() {
        for bad in [
            "https://example.com/",
            "ftp://x/",
            "example.com",
            "http:///path",
            "http://user@host/",
            "http://host:port/",
            "http://host:99999/",
            "http://[::1/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plain_response() {
        let r = parse_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 22\r\n\r\nMicrosoft Connect Test",
        )
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.location, None);
        assert_eq!(r.body, "Microsoft Connect Test");
    }

    #[test]
    fn redirect_keeps_location() {
        let r = parse_response(
            b"HTTP/1.1 302 Found\r\nlocation: http://portal.example/login\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(r.location.as_deref(), Some("http://portal.example/login"));
        assert_eq!(r.body, "");
    }

    #[test]
    fn chunked_body() {
        let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n6;ext=1\r\npedia \r\n0\r\n\r\n";
        assert!(is_complete(data).unwrap());
        assert_eq!(parse_response(data).unwrap().body, "Wikipedia ");
        // Cut right after the first byte of the second chunk: not
        // complete, partial body.
        let cut = &data[..data.len() - "edia \r\n0\r\n\r\n".len()];
        assert!(!is_complete(cut).unwrap());
        assert_eq!(parse_response(cut).unwrap().body, "Wikip");
    }

    #[test]
    fn completeness() {
        assert!(!is_complete(b"HTTP/1.1 200 OK\r\nContent-Le").unwrap());
        assert!(!is_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab").unwrap());
        assert!(is_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde").unwrap());
        // Without a length only the cap ends reading early.
        assert!(!is_complete(b"HTTP/1.1 200 OK\r\n\r\nabc").unwrap());
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        big.extend(std::iter::repeat_n(b'x', BODY_CAP));
        assert!(is_complete(&big).unwrap());
    }

    #[test]
    fn body_is_capped() {
        let mut data = b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', 10_000));
        assert_eq!(parse_response(&data).unwrap().body.len(), BODY_CAP);
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse_response(b"SSH-2.0-OpenSSH_9.6\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
        assert!(matches!(
            parse_response(b""),
            Err(ProbeError::Unavailable(_))
        ));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nX: y").is_err());
        assert!(parse_head(&vec![b'a'; HEAD_CAP + 1]).is_err());
    }
}
