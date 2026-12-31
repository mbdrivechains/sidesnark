//! A plain HTTP/1.1 client: one request per connection, no redirects, no keep-alive. Used for the miner's own enforcer (Connect's JSON
//! form) and for mirrors (http:// only, with Range requests for a file that came in parts).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const MAX_HEAD: usize = 64 << 10;

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    body: Body,
    stream: TcpStream,
    pending: Vec<u8>, // read past the head, not yet handed out
    done: bool,
}

enum Body {
    Length(u64),           // bytes still to come
    Chunked(Option<u64>),  // bytes left in the current chunk; None: at a chunk-size line
    Close,                 // until the connection closes
}

pub fn connect(addrs: &[SocketAddr], timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::Other, "no address");
    for a in addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// tests only: a stand-in name server, for a mirror whose own name server is hostile
#[cfg(test)]
pub type ResolveHook = std::sync::Arc<dyn Fn(&str) -> Option<io::Result<Vec<SocketAddr>>> + Send + Sync>;
#[cfg(test)]
pub static RESOLVE_HOOK: std::sync::Mutex<Option<ResolveHook>> = std::sync::Mutex::new(None);

pub fn resolve(hostport: &str) -> io::Result<Vec<SocketAddr>> {
    #[cfg(test)]
    {
        // taken out first: a slow stand-in must not hold up other lookups
        let h = RESOLVE_HOOK.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(r) = h.and_then(|f| f(hostport)) {
            return r;
        }
    }
    Ok(hostport.to_socket_addrs()?.collect())
}

/// Send one request on a connected stream and read the head of the answer.
pub fn request(mut stream: TcpStream, method: &str, host: &str, path: &str, headers: &[(&str, String)], body: &[u8]) -> io::Result<Response> {
    let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n", method, path, host);
    for (k, v) in headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    if method == "POST" || !body.is_empty() {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    stream.write_all(&out)?;
    let mut buf = Vec::new();
    loop {
        // the head, up to its first empty line: CRLF or a bare LF ends a line (RFC 9112 lets a recipient take a bare LF)
        let (end, start) = loop {
            if let Some(e) = head_end(&buf) {
                break e;
            }
            if buf.len() > MAX_HEAD {
                return Err(bad("the answer's head is too long"));
            }
            let mut b = [0u8; 4096];
            let n = stream.read(&mut b)?;
            if n == 0 {
                return Err(bad("connection closed before the answer's head"));
            }
            buf.extend_from_slice(&b[..n]);
        };
        // ISO-8859-1: every byte is a character, so a header with a byte past ASCII still reads
        let text: String = buf[..end].iter().map(|&b| b as char).collect();
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let ver = parts.next().unwrap_or("");
        if !ver.starts_with("HTTP/1.") {
            return Err(bad("not an HTTP/1 answer"));
        }
        let status: u16 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| bad("no status"))?;
        if status == 100 {
            buf.drain(..start); // "go on": the real answer follows (RFC 9110: a client reads past a 1xx answer)
            continue;
        }
        return finish(method, status, lines, stream, buf[start..].to_vec());
    }
}

/// where the head ends: (the end of its last line, where the body starts)
fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while let Some(p) = b[i..].iter().position(|&c| c == b'\n') {
        let at = i + p;
        match &b[at + 1..] {
            [b'\n', ..] => return Some((at, at + 2)),
            [b'\r', b'\n', ..] => return Some((at, at + 3)),
            _ => i = at + 1,
        }
    }
    None
}

fn finish<'a>(method: &str, status: u16, lines: impl Iterator<Item = &'a str>, stream: TcpStream, pending: Vec<u8>) -> io::Result<Response> {
    let mut hs = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(':').ok_or_else(|| bad("a header line without ':'"))?;
        hs.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let get = |k: &str| hs.iter().find(|x| x.0 == k).map(|x| x.1.clone());
    let body = if method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status) {
        Body::Length(0)
    } else if get("transfer-encoding").map(|t| t.to_ascii_lowercase().contains("chunked")).unwrap_or(false) {
        Body::Chunked(None)
    } else if let Some(l) = get("content-length") {
        Body::Length(l.parse().map_err(|_| bad("a wrong Content-Length"))?)
    } else {
        Body::Close
    };
    Ok(Response { status, headers: hs, body, stream, pending, done: false })
}
fn bad(w: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, w.to_string())
}

impl Response {
    pub fn header(&self, k: &str) -> Option<&str> {
        let k = k.to_ascii_lowercase();
        self.headers.iter().find(|x| x.0 == k).map(|x| x.1.as_str())
    }
    fn raw_read(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if !self.pending.is_empty() {
            let n = max.min(self.pending.len());
            return Ok(self.pending.drain(..n).collect());
        }
        let mut b = vec![0u8; max.min(1 << 16)];
        let n = self.stream.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }
    fn line(&mut self) -> io::Result<String> {
        let mut l = Vec::new();
        loop {
            let b = self.raw_read(1)?;
            if b.is_empty() {
                return Err(bad("connection closed inside a chunk header"));
            }
            l.push(b[0]);
            if l.ends_with(b"\n") {
                // CRLF, or a bare LF (RFC 9112 lets a recipient take one)
                l.pop();
                if l.ends_with(b"\r") {
                    l.pop();
                }
                return Ok(String::from_utf8_lossy(&l).into_owned());
            }
            if l.len() > 4096 {
                return Err(bad("a chunk header is too long"));
            }
        }
    }
    /// What has come so far, up to max bytes: empty means the body is complete. An error or a connection
    /// closed early (Length or Chunked) is an error: the body was cut short.
    pub fn read_some(&mut self, max: usize) -> io::Result<Vec<u8>> {
        if self.done || max == 0 {
            return Ok(Vec::new());
        }
        match self.body {
            Body::Length(0) => {
                self.done = true;
                Ok(Vec::new())
            }
            Body::Length(left) => {
                let b = self.raw_read(max.min(left.min(usize::MAX as u64) as usize))?;
                if b.is_empty() {
                    return Err(bad("cut short before its promised length"));
                }
                self.body = Body::Length(left - b.len() as u64);
                Ok(b)
            }
            Body::Close => {
                let b = self.raw_read(max)?;
                if b.is_empty() {
                    self.done = true;
                }
                Ok(b)
            }
            Body::Chunked(None) => {
                let l = self.line()?;
                let size = u64::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16).map_err(|_| bad("a wrong chunk size"))?;
                if size == 0 {
                    loop {
                        // trailers, then the empty line
                        if self.line()?.is_empty() {
                            break;
                        }
                    }
                    self.done = true;
                    return Ok(Vec::new());
                }
                self.body = Body::Chunked(Some(size));
                self.read_some(max)
            }
            Body::Chunked(Some(left)) => {
                let b = self.raw_read(max.min(left.min(usize::MAX as u64) as usize))?;
                if b.is_empty() {
                    return Err(bad("cut short inside a chunk"));
                }
                let left = left - b.len() as u64;
                if left == 0 {
                    let crlf = self.line()?;
                    if !crlf.is_empty() {
                        return Err(bad("no line end after a chunk"));
                    }
                    self.body = Body::Chunked(None);
                } else {
                    self.body = Body::Chunked(Some(left));
                }
                Ok(b)
            }
        }
    }
    /// The whole body, refused if it is longer than cap.
    pub fn read_all(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let b = self.read_some(1 << 16)?;
            if b.is_empty() {
                return Ok(out);
            }
            out.extend_from_slice(&b);
            if out.len() > cap {
                return Err(bad("the answer is too long"));
            }
        }
    }
    /// True if the body's end is known to have been reached.
    pub fn complete(&self) -> bool {
        self.done
    }
}

/// Split http://host:port/path into (host:port, host for the Host header, path without a trailing slash).
pub fn split_url(u: &str) -> Option<(String, String, String)> {
    let rest = u.strip_prefix("http://")?;
    let (hp, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if hp.is_empty() || hp.contains('@') {
        return None;
    }
    let with_port = if hp.starts_with('[') {
        if hp.contains("]:") { hp.to_string() } else { format!("{}:80", hp) }
    } else if hp.contains(':') {
        hp.to_string()
    } else {
        format!("{}:80", hp)
    };
    Some((with_port, hp.to_string(), path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn serve(answer: &'static [u8]) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(answer);
        });
        a
    }
    fn get(a: &str) -> io::Result<Response> {
        let s = connect(&resolve(a).unwrap(), Duration::from_secs(2))?;
        request(s, "GET", a, "/x", &[], b"")
    }
    #[test]
    fn length_chunked_and_close() {
        let mut r = get(&serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")).unwrap();
        assert_eq!((r.status, r.read_all(100).unwrap()), (200, b"hello".to_vec()));
        assert!(r.complete());
        let mut r = get(&serve(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x=1\r\nlo\r\n0\r\n\r\n")).unwrap();
        assert_eq!(r.read_all(100).unwrap(), b"hello".to_vec());
        let mut r = get(&serve(b"HTTP/1.0 200 OK\r\n\r\nuntil close")).unwrap();
        assert_eq!(r.read_all(100).unwrap(), b"until close".to_vec());
        assert!(r.complete());
    }
    #[test]
    fn cut_short_is_an_error_and_too_long_is_refused() {
        let mut r = get(&serve(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhello")).unwrap();
        assert!(r.read_all(100).is_err());
        let mut r = get(&serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")).unwrap();
        assert!(r.read_all(3).is_err());
        assert!(get(&serve(b"garbage\r\n\r\n")).is_err());
        assert!(get(&serve(b"HTTP/1.1 200 OK\r\nno colon here\r\n\r\n")).is_err());
    }
    #[test]
    fn urls() {
        assert_eq!(split_url("http://127.0.0.1:8080/feed"), Some(("127.0.0.1:8080".into(), "127.0.0.1:8080".into(), "/feed".into())));
        assert_eq!(split_url("http://mirror.example"), Some(("mirror.example:80".into(), "mirror.example".into(), "".into())));
        assert_eq!(split_url("https://x"), None);
        assert_eq!(split_url("http://user@x/"), None);
    }
}
