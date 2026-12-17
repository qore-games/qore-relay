//! Guests' HTTP downloads (docs/protocol.md §1.3).

use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use qore_relay_proto::{self as proto, Kind, Message};
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tracing::{debug, warn};

use crate::{
    cache::{Cache, Flight, Follower, Lead, Progress, Stage, is_sha1},
    limits::{Gate, Pass},
    shares::{GuestEvents, Link, Share, Shares},
    write_guest,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// A host that sends nothing for this long while answering a guest has given up.
const HOST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUEST_HEAD: usize = 16 * 1024;
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const CACHED_TYPE: &str = "application/octet-stream";

/// Request headers never passed on: hop-by-hop ones, and those telling where a request came from (the relay says it
/// itself in `Forwarded` and `X-Forwarded-For`).
const DROPPED: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "expect",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-real-ip",
];
/// Request headers dropped when the response is cached by content, so the host answers with the whole file.
const CONDITIONAL: &[&str] =
    &["range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "accept-encoding"];

pub(crate) async fn serve(listener: TcpListener, shares: Arc<Shares>, cache: Arc<Cache>, gate: Arc<Gate>) {
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                // Past the caps: closed at once.
                if let Some(pass) = gate.enter(peer.ip()) {
                    tokio::spawn(guest(tcp, peer, shares.clone(), cache.clone(), pass));
                }
            }
            Err(e) => {
                warn!(%e, "http listener");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

struct Request {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
}

struct Route {
    share: Arc<Share>,
    link: Link,
    target: String,
    /// The path past the target, from its `/`.
    rest: String,
}

async fn guest(mut tcp: TcpStream, peer: SocketAddr, shares: Arc<Shares>, cache: Arc<Cache>, _pass: Pass) {
    let Ok(Some(request)) = timeout(REQUEST_TIMEOUT, read_request(&mut tcp)).await else { return };
    let _ = tcp.set_nodelay(true);
    let Some(route) = route(&request, &shares) else {
        return respond(&mut tcp, NOT_FOUND).await;
    };
    let head_only = request.method == "HEAD";
    let sha1 = request.query.as_deref().and_then(sha1_param);
    if let Some(sha1) = &sha1
        && cache.enabled()
    {
        if from_cache(&mut tcp, &cache, sha1, CACHED_TYPE, head_only).await {
            return;
        }
        if !head_only {
            // Guests read along only a download of the same file of the same share: its SHA-1 is checked once it's
            // whole, too late for those reading it as it comes.
            let key = format!("{} {}{} {sha1}", route.share.code, route.target, route.rest);
            match cache.flight(&key, &route.share.code, sha1) {
                Flight::Lead(lead) => return fetch_into_cache(tcp, peer, &route, &request, lead, &cache, sha1).await,
                Flight::Follow(follower) => {
                    if follow(&mut tcp, follower, &cache, sha1).await {
                        return;
                    }
                }
                Flight::Busy => {}
            }
        }
    }
    forward(tcp, peer, &route, &request).await;
}

fn route(request: &Request, shares: &Shares) -> Option<Route> {
    if request.method != "GET" && request.method != "HEAD" {
        return None;
    }
    let host = header(request, "host")?;
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let code = crate::share_code(host, &shares.settings.domain)?;
    let (share, link) = shares.live(&code)?;
    let path = request.path.strip_prefix('/')?;
    let (target, rest) = match path.find('/') {
        Some(i) => (&path[..i], &path[i..]),
        None => (path, "/"),
    };
    if !share.has_http(target) {
        return None;
    }
    Some(Route { share, link, target: target.to_string(), rest: rest.to_string() })
}

/// Serves a cached file; false when it isn't there.
async fn from_cache(tcp: &mut TcpStream, cache: &Cache, sha1: &str, content_type: &str, head_only: bool) -> bool {
    let Some((path, len)) = cache.get(sha1) else { return false };
    let Ok(file) = tokio::fs::File::open(&path).await else { return false };
    debug!(sha1, "served from the cache");
    if write_guest(tcp, ok_head(len, content_type).as_bytes()).await && !head_only {
        let mut body = file.take(len);
        let mut buf = vec![0u8; crate::BUF];
        while let Ok(n @ 1..) = body.read(&mut buf).await {
            if !write_guest(tcp, &buf[..n]).await {
                break;
            }
        }
    }
    let _ = tcp.shutdown().await;
    true
}

fn ok_head(len: u64, content_type: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n")
}

/// Opens a guest stream to the host and sends it the request.
async fn open(
    route: &Route,
    peer: SocketAddr,
    request: &Request,
    for_cache: bool,
) -> Option<(GuestEvents, quinn::SendStream, quinn::RecvStream)> {
    let id = route.share.next_id();
    let (mut send, recv) = timeout(crate::OPEN_TIMEOUT, route.link.conn.open_bi()).await.ok()?.ok()?;
    let open = Message::Open { id, kind: Kind::Http, target: Some(route.target.clone()), peer };
    proto::write_frame(&mut send, &open).await.ok()?;
    send.write_all(&upstream(request, &route.rest, for_cache, peer.ip())).await.ok()?;
    Some((GuestEvents::open(&route.link, id, Kind::Http, peer), send, recv))
}

fn upstream(request: &Request, rest: &str, for_cache: bool, guest: IpAddr) -> Vec<u8> {
    let mut s = format!("{} {rest}", request.method);
    if let Some(query) = &request.query {
        s.push('?');
        s.push_str(query);
    }
    s.push_str(" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if DROPPED.contains(&lower.as_str()) || (for_cache && CONDITIONAL.contains(&lower.as_str())) {
            continue;
        }
        s.push_str(name);
        s.push_str(": ");
        s.push_str(value);
        s.push_str("\r\n");
    }
    // Everything reaches the host's server from its loopback: these say who the guest is.
    s.push_str(&match guest.to_canonical() {
        IpAddr::V4(ip) => format!("Forwarded: for={ip}\r\nX-Forwarded-For: {ip}\r\n"),
        IpAddr::V6(ip) => format!("Forwarded: for=\"[{ip}]\"\r\nX-Forwarded-For: {ip}\r\n"),
    });
    s.push_str("\r\n");
    s.into_bytes()
}

/// Pipes the host's response back as it is.
async fn forward(mut tcp: TcpStream, peer: SocketAddr, route: &Route, request: &Request) {
    let Some((_events, _send, recv)) = open(route, peer, request, false).await else {
        return respond(&mut tcp, BAD_GATEWAY).await;
    };
    pipe(tcp, recv, false).await;
}

/// Pipes what the host sends to the guest until it's done; `502` when it breaks before anything was `answered`.
async fn pipe(mut tcp: TcpStream, mut recv: quinn::RecvStream, mut answered: bool) {
    let mut buf = vec![0u8; crate::BUF];
    loop {
        match timeout(HOST_TIMEOUT, recv.read(&mut buf)).await {
            Ok(Ok(Some(n))) => {
                answered = true;
                if !write_guest(&mut tcp, &buf[..n]).await {
                    let _ = recv.stop(0u32.into());
                    return;
                }
            }
            Ok(Ok(None)) => break,
            _ if !answered => return respond(&mut tcp, BAD_GATEWAY).await,
            _ => return,
        }
    }
    let _ = tcp.shutdown().await;
}

/// Fetches a file through the host into the cache. The download fills a temporary file at the host's pace and every
/// guest reading it, this one too, takes it from there at its own: a guest that stops reading holds nobody up, and the
/// download stops once no guest reads it.
async fn fetch_into_cache(
    mut tcp: TcpStream,
    peer: SocketAddr,
    route: &Route,
    request: &Request,
    mut lead: Lead,
    cache: &Cache,
    sha1: &str,
) {
    let Some((_events, _send, mut recv)) = open(route, peer, request, true).await else {
        drop(lead);
        return respond(&mut tcp, BAD_GATEWAY).await;
    };
    let Ok(Some((buf, body_at))) = timeout(HOST_TIMEOUT, read_response_head(&mut recv)).await else {
        drop(lead);
        return respond(&mut tcp, BAD_GATEWAY).await;
    };
    let response = parse_response(&buf[..body_at]);
    let len = response
        .as_ref()
        .filter(|r| r.status == 200 && !r.chunked && !r.encoded)
        .and_then(|r| r.content_length)
        .filter(|len| *len <= lead.max());
    let content_type = response.and_then(|r| r.content_type);
    let file = match len {
        Some(len) => match lead.stream(len, content_type).await {
            Ok(file) => Some(file),
            Err(e) => {
                debug!(%e, "not cached");
                None
            }
        },
        None => None,
    };
    let (Some(len), Some((path, file))) = (len, file) else {
        // Not cacheable: this guest gets the host's response as it is, those asking after fetch on their own.
        lead.plain();
        drop(lead);
        if write_guest(&mut tcp, &buf).await {
            pipe(tcp, recv, true).await;
        }
        return;
    };
    let progress = lead.watch();
    let reader = lead.reader();
    tokio::join!(fill(lead, path, file, len, buf, body_at, recv), async {
        let _reader = reader;
        stream_to(&mut tcp, progress, cache, sha1).await;
    });
}

/// Writes the host's response body to the download's file, which is kept when whole and of the SHA-1 asked for.
async fn fill(
    mut lead: Lead,
    path: PathBuf,
    mut file: tokio::fs::File,
    len: u64,
    mut buf: Vec<u8>,
    body_at: usize,
    mut recv: quinn::RecvStream,
) {
    let mut hasher = Sha1::new();
    let mut written = 0u64;
    // The body's first bytes came with the head.
    let (mut start, mut end) = (body_at, buf.len());
    buf.resize(buf.len().max(crate::BUF), 0);
    loop {
        if end > start {
            let body = &buf[start..end];
            let keep = &body[..(body.len() as u64).min(len - written) as usize];
            if file.write_all(keep).await.is_err() || file.flush().await.is_err() {
                break;
            }
            hasher.update(keep);
            written += keep.len() as u64;
            lead.progress(written);
        }
        // Whole, or nobody reads it any more: the host isn't asked for the rest.
        if written == len || !lead.has_readers() {
            break;
        }
        (start, end) = tokio::select! {
            read = timeout(HOST_TIMEOUT, recv.read(&mut buf)) => match read {
                Ok(Ok(Some(n))) => (0, n),
                _ => break,
            },
            () = lead.unread() => break,
        };
    }
    drop(file);
    if written < len {
        // Dropping the lead marks it failed and removes the file.
        debug!(written, len, "download stopped, not cached");
        let _ = recv.stop(0u32.into());
        return;
    }
    let sha1 = proto::hex(hasher.finalize().as_slice());
    if lead.finish(&path, len, &sha1) {
        debug!(sha1, len, "cached");
    } else {
        debug!(sha1, "download not cached: not the SHA-1 asked for");
    }
}

/// Serves a guest from a download under way; false when that download can't be cached (this guest then fetches on
/// its own).
async fn follow(tcp: &mut TcpStream, follower: Follower, cache: &Cache, sha1: &str) -> bool {
    let Follower { mut progress, reader: _reader } = follower;
    loop {
        let now = progress.borrow_and_update().stage;
        match now {
            Stage::Streaming | Stage::Done => break,
            Stage::Failed | Stage::Plain => return false,
            Stage::Waiting => {
                if progress.changed().await.is_err() {
                    return false;
                }
            }
        }
    }
    stream_to(tcp, progress, cache, sha1).await;
    true
}

/// Streams a download to a guest from its file as it fills.
async fn stream_to(tcp: &mut TcpStream, mut progress: watch::Receiver<Progress>, cache: &Cache, sha1: &str) {
    let started = progress.borrow_and_update().clone();
    let content_type = started.content_type.clone().unwrap_or_else(|| CACHED_TYPE.to_string());
    let Ok(mut file) = tokio::fs::File::open(&started.path).await else {
        // Already moved into the cache.
        from_cache(tcp, cache, sha1, &content_type, false).await;
        return;
    };
    if !write_guest(tcp, ok_head(started.len, &content_type).as_bytes()).await {
        return;
    }
    let mut buf = vec![0u8; crate::BUF];
    let mut sent = 0u64;
    let mut ended = false;
    loop {
        let now = progress.borrow_and_update().clone();
        while sent < now.written {
            let want = (now.written - sent).min(buf.len() as u64) as usize;
            let n = match file.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if !write_guest(tcp, &buf[..n]).await {
                return;
            }
            sent += n as u64;
        }
        if sent == now.len {
            let _ = tcp.shutdown().await;
            return;
        }
        // A failed download leaves this guest with a short body: it gives up and retries.
        if now.stage == Stage::Failed || ended {
            return;
        }
        tokio::select! {
            changed = progress.changed() => ended = changed.is_err(),
            () = gone(tcp) => return,
        }
    }
}

/// Resolves when the guest closes its connection (what it sends meanwhile is dropped).
async fn gone(tcp: &mut TcpStream) {
    let mut buf = [0u8; 512];
    while matches!(tcp.read(&mut buf).await, Ok(1..)) {}
}

async fn respond(tcp: &mut TcpStream, response: &[u8]) {
    let _ = write_guest(tcp, response).await;
    let _ = tcp.shutdown().await;
}

async fn read_request(tcp: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(i) = head_end(&buf) {
            break i;
        }
        if buf.len() > MAX_REQUEST_HEAD {
            return None;
        }
        let n = tcp.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    parse_request(std::str::from_utf8(&buf[..end]).ok()?)
}

fn parse_request(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    if lines.clone().any(|line| line.contains(['\r', '\n'])) {
        return None;
    }
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !is_token(method) || !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return None;
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query.to_string())),
        None => (target, None),
    };
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        if !is_token(name) || value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return None;
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Some(Request { method: method.to_string(), path: path.to_string(), query, headers })
}

/// An HTTP token (RFC 9110 §5.6.2): what methods and header names are made of.
fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn sha1_param(query: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let value = pair.strip_prefix("sha1=")?.to_ascii_lowercase();
        is_sha1(&value).then_some(value)
    })
}

/// Index just past the blank line ending a head.
fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Reads the response's head: everything read so far, and where the body starts in it.
async fn read_response_head(recv: &mut quinn::RecvStream) -> Option<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        if let Some(i) = head_end(&buf) {
            return Some((buf, i));
        }
        if buf.len() > MAX_RESPONSE_HEAD {
            return None;
        }
        let n = recv.read(&mut chunk).await.ok()??;
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct Response {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
    encoded: bool,
    content_type: Option<String>,
}

fn parse_response(head: &[u8]) -> Option<Response> {
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next()?.splitn(3, ' ');
    if !status.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let mut response = Response {
        status: status.next()?.parse().ok()?,
        content_length: None,
        chunked: false,
        encoded: false,
        content_type: None,
    };
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => response.content_length = value.parse().ok(),
            "transfer-encoding" => response.chunked = true,
            "content-encoding" => response.encoded = !value.eq_ignore_ascii_case("identity"),
            // Copied into the heads of cached files: nothing that could end its line.
            "content-type" if !value.bytes().any(|b| b.is_ascii_control()) => {
                response.content_type = Some(value.to_string())
            }
            _ => {}
        }
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_go_upstream_rewritten() {
        let request = parse_request(
            "GET /7270/packs/a.zip?sha1=AB&x=1 HTTP/1.1\r\nHost: k7f3q9x2mp.dev.example.com\r\nConnection: keep-alive\r\nRange: bytes=0-1\r\nX-Forwarded-For: 127.0.0.1\r\nX-Minecraft-Version: 26.3",
        )
        .unwrap();
        assert_eq!(request.path, "/7270/packs/a.zip");
        let guest: IpAddr = "203.0.113.5".parse().unwrap();
        let up = String::from_utf8(upstream(&request, "/packs/a.zip", true, guest)).unwrap();
        assert_eq!(
            up,
            "GET /packs/a.zip?sha1=AB&x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Minecraft-Version: 26.3\r\nForwarded: for=203.0.113.5\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n"
        );
        let plain = String::from_utf8(upstream(&request, "/packs/a.zip", false, "2001:db8::1".parse().unwrap())).unwrap();
        assert!(plain.contains("Range: bytes=0-1\r\n"));
        assert!(plain.contains("\r\nForwarded: for=\"[2001:db8::1]\"\r\nX-Forwarded-For: 2001:db8::1\r\n"), "{plain}");
        assert!(parse_request("GET /7270/a HTTP/1.1\r\nX: a\nHost: b").is_none());
        assert!(parse_request("GET /7270/a HTTP/1.1\r\nHost : b").is_none());
        assert!(parse_request("GET /7270/a HTTP/1.1\r\nX: a\0b").is_none());
    }

    #[test]
    fn sha1_params() {
        let sha1 = "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12";
        assert_eq!(sha1_param(&format!("v=2&sha1={}", sha1.to_uppercase())).as_deref(), Some(sha1));
        assert_eq!(sha1_param("sha1=xyz"), None);
    }

    #[test]
    fn responses() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Type: application/zip\r\n\r\n").unwrap();
        assert_eq!((r.status, r.content_length, r.chunked), (200, Some(12), false));
        assert_eq!(r.content_type.as_deref(), Some("application/zip"));
        let r = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert!(r.chunked);
        let r = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: a/b\nSet-Cookie: x=1\r\n\r\n").unwrap();
        assert_eq!(r.content_type, None);
    }
}
