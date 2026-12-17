//! A relay and a share on loopback, with fake local servers behind the share.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use qore_relay::{Config, Relay};
use qore_relay_client::{GuestKind, Share, ShareConfig, ShareInfo, ShareStatus};
use sha1::{Digest, Sha1};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};

const DOMAIN: &str = "dev.example.com";
const TOKEN: &str = "test-token-0123456789abcdef0123456789abcdef";
const WAIT: Duration = Duration::from_secs(10);

struct TestRelay {
    relay: Relay,
    dir: PathBuf,
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn relay(name: &str) -> TestRelay {
    let dir = std::env::temp_dir().join(format!("qore-relay-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // The relay skips ports something else holds.
    let base = 40_000 + (std::process::id() % 1000) as u16 * 20 + (name.len() as u16 % 10) * 2;
    let config = Config::parse(&format!(
        r#"
        domain = "{DOMAIN}"
        tunnel = "127.0.0.1:0"
        minecraft = "127.0.0.1:0"
        http = "127.0.0.1:0"
        udp_ports = "{base}-{}"
        data_dir = "{}"
        cache_max_mb = 16
        [[tokens]]
        name = "test"
        token = "{TOKEN}"
        "#,
        base + 400,
        dir.display()
    ))
    .unwrap();
    TestRelay { relay: qore_relay::start(config).await.unwrap(), dir }
}

fn share_config(relay: &Relay, minecraft: SocketAddr) -> ShareConfig {
    ShareConfig {
        relay: relay.tunnel.to_string(),
        fingerprint: Some(relay.fingerprint.clone()),
        token: TOKEN.into(),
        minecraft,
        udp: BTreeMap::new(),
        http: BTreeMap::new(),
        resume: None,
    }
}

async fn ready(share: &Share) -> ShareInfo {
    let mut status = share.status();
    timeout(WAIT, async {
        loop {
            let now = status.borrow_and_update().clone();
            match now {
                ShareStatus::Ready(info) => return info,
                ShareStatus::Failed(e) => panic!("share failed: {e}"),
                _ => status.changed().await.unwrap(),
            }
        }
    })
    .await
    .expect("share never ready")
}

async fn failed(share: &Share) -> String {
    let mut status = share.status();
    timeout(WAIT, async {
        loop {
            let now = status.borrow_and_update().clone();
            match now {
                ShareStatus::Failed(e) => return e,
                ShareStatus::Ready(_) => panic!("share accepted"),
                _ => status.changed().await.unwrap(),
            }
        }
    })
    .await
    .expect("share never failed")
}

/// A Minecraft server that reports what it received once the guest is done sending, answers `pong` and closes.
async fn fake_minecraft() -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                tcp.read_to_end(&mut got).await.unwrap();
                tx.send(got).unwrap();
                tcp.write_all(b"pong").await.unwrap();
            });
        }
    });
    (addr, rx)
}

fn put_varint(out: &mut Vec<u8>, mut v: u32) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
}

fn handshake(address: &str) -> Vec<u8> {
    let mut body = vec![0];
    put_varint(&mut body, 773);
    put_varint(&mut body, address.len() as u32);
    body.extend_from_slice(address.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    put_varint(&mut body, 2);
    let mut packet = Vec::new();
    put_varint(&mut packet, body.len() as u32);
    packet.extend(body);
    packet
}

/// Sends `bytes`, closes its side, and returns what came back before the relay closed.
async fn exchange(relay: &Relay, bytes: &[u8]) -> Vec<u8> {
    let mut tcp = TcpStream::connect(relay.minecraft).await.unwrap();
    tcp.write_all(bytes).await.unwrap();
    let _ = tcp.shutdown().await;
    let mut got = Vec::new();
    timeout(WAIT, tcp.read_to_end(&mut got)).await.expect("relay never closed").ok();
    got
}

#[tokio::test]
async fn minecraft_through_a_share() {
    let t = relay("minecraft").await;
    let (minecraft, mut received) = fake_minecraft().await;
    let share = Share::start(share_config(&t.relay, minecraft));
    let info = ready(&share).await;
    assert_eq!(info.host, format!("{}.{DOMAIN}", info.code));
    assert_eq!(info.minecraft_port, t.relay.minecraft.port());
    assert_eq!(info.http_base, format!("http://{}.{DOMAIN}:{}", info.code, t.relay.http.port()));

    // The handshake and what follows it arrive byte for byte; the guest shows while it's connected.
    let mut sent = handshake(&info.host);
    sent.extend_from_slice(b"\x05\x00login start");
    let mut tcp = TcpStream::connect(t.relay.minecraft).await.unwrap();
    tcp.write_all(&sent).await.unwrap();
    timeout(WAIT, async {
        while !share.guests().iter().any(|g| g.kind == GuestKind::Minecraft) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("guest never listed");
    tcp.shutdown().await.unwrap();
    let mut answer = Vec::new();
    timeout(WAIT, tcp.read_to_end(&mut answer)).await.unwrap().unwrap();
    assert_eq!(answer, b"pong");
    assert_eq!(received.recv().await.unwrap(), sent);

    // A prefixed, uppercase, Forge-style address reaches it too, passed on untouched.
    let prefixed = handshake(&format!("Lobby-{}.Dev.Example.Com.\0FML3\0", info.code.to_uppercase()));
    assert_eq!(exchange(&t.relay, &prefixed).await, b"pong");
    assert_eq!(received.recv().await.unwrap(), prefixed);

    // Anything else: closed without a byte, and nothing reaches the host.
    assert!(exchange(&t.relay, &handshake(&format!("zzzzzzzzzz.{DOMAIN}"))).await.is_empty());
    assert!(exchange(&t.relay, &handshake(&format!("{}.example.org", info.code))).await.is_empty());
    assert!(exchange(&t.relay, &[0xFE, 0x01, 0xFA]).await.is_empty());
    assert!(exchange(&t.relay, b"GET / HTTP/1.1\r\n\r\n").await.is_empty());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(received.try_recv().is_err());

    share.stop().await;
}

#[tokio::test]
async fn udp_flows() {
    let t = relay("udp").await;
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            echo.send_to(&reply, from).await.unwrap();
        }
    });
    let mut config = share_config(&t.relay, "127.0.0.1:1".parse().unwrap());
    config.udp.insert("voice".into(), echo_addr);
    let share = Share::start(config);
    let info = ready(&share).await;
    let port = info.udp["voice"];
    let public: SocketAddr = (t.relay.minecraft.ip(), port).into();

    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (socket, payload) in [(&a, &b"from a"[..]), (&b, &b"from b"[..]), (&a, &b"again a"[..])] {
        socket.send_to(payload, public).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, from) = timeout(WAIT, socket.recv_from(&mut buf)).await.expect("no echo").unwrap();
        assert_eq!(from, public);
        assert_eq!(&buf[..n], [&b"echo:"[..], payload].concat());
    }
    let flows = share.guests().into_iter().filter(|g| g.kind == GuestKind::Udp).count();
    assert_eq!(flows, 2);
    share.stop().await;
}

/// An HTTP server that counts requests and serves `body` in two halves, `pause` apart.
struct FakeHttp {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

async fn fake_http(body: Vec<u8>, pause: Duration) -> FakeHttp {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let (h, r) = (hits.clone(), heads.clone());
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let (hits, heads, body) = (h.clone(), r.clone(), body.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if tcp.read(&mut byte).await.unwrap() == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                hits.fetch_add(1, Ordering::SeqCst);
                heads.lock().unwrap().push(String::from_utf8(head).unwrap());
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                // The relay may stop reading (nobody wants the rest).
                let half = body.len() / 2;
                if tcp.write_all(response.as_bytes()).await.is_ok() && tcp.write_all(&body[..half]).await.is_ok() {
                    tokio::time::sleep(pause).await;
                    let _ = tcp.write_all(&body[half..]).await;
                }
            });
        }
    });
    FakeHttp { addr, hits, heads }
}

/// Status, head and body of one request to the relay's HTTP listener.
async fn get(http: SocketAddr, method: &str, host: &str, path: &str) -> (u16, String, Vec<u8>) {
    let mut tcp = TcpStream::connect(http).await.unwrap();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: test\r\n\r\n");
    tcp.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(WAIT, tcp.read_to_end(&mut response)).await.unwrap().unwrap();
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").expect("no head") + 4;
    let head = String::from_utf8(response[..end].to_vec()).unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head, response[end..].to_vec())
}

fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes).as_slice().iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn http_and_cache() {
    let t = relay("http").await;
    let body: Vec<u8> = (0..300_000u32).map(|i| (i * 7 + i / 255) as u8).collect();
    let server = fake_http(body.clone(), Duration::from_millis(1)).await;
    let mut config = share_config(&t.relay, "127.0.0.1:1".parse().unwrap());
    config.http.insert("7270".into(), server.addr);
    let share = Share::start(config);
    let info = ready(&share).await;
    let host = format!("{}:{}", info.host, t.relay.http.port());
    let hits = || server.hits.load(Ordering::SeqCst);

    let (status, _, got) = get(t.relay.http, "GET", &host, "/7270/packs/plain.zip?v=1").await;
    assert_eq!((status, got.len(), hits()), (200, body.len(), 1));
    assert!(got == body);
    let first = server.heads.lock().unwrap()[0].clone();
    assert!(first.starts_with("GET /packs/plain.zip?v=1 HTTP/1.1\r\n"), "{first}");
    assert!(first.contains("\r\nHost: localhost\r\n") && first.contains("\r\nConnection: close\r\n"), "{first}");
    assert!(first.contains("\r\nUser-Agent: test\r\n"), "{first}");
    assert!(first.contains("\r\nForwarded: for=127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\n"), "{first}");

    // By content: the second fetch never reaches the host, whatever the prefix.
    let sha1 = sha1_hex(&body);
    let path = format!("/7270/pack.zip?sha1={sha1}");
    let (status, _, got) = get(t.relay.http, "GET", &host, &path).await;
    assert_eq!((status, hits()), (200, 2));
    assert!(got == body);
    let (status, head, got) = get(t.relay.http, "GET", &format!("packs-{host}"), &path).await;
    assert_eq!((status, hits()), (200, 2));
    assert!(got == body);
    assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())), "{head}");
    let (status, _, got) = get(t.relay.http, "HEAD", &host, &path).await;
    assert_eq!((status, got.len(), hits()), (200, 0, 2));

    // A wrong hash: served as the host sent it, never kept.
    let wrong = format!("/7270/pack.zip?sha1={}", "0".repeat(40));
    for expected_hits in [3, 4] {
        let (status, _, got) = get(t.relay.http, "GET", &host, &wrong).await;
        assert_eq!((status, hits()), (200, expected_hits));
        assert!(got == body);
    }

    // Unknown target, share or method: 404, nothing sent on.
    assert_eq!(get(t.relay.http, "GET", &host, "/7269/pack.zip").await.0, 404);
    assert_eq!(get(t.relay.http, "GET", &format!("zzzzzzzzzz.{DOMAIN}"), "/7270/pack.zip").await.0, 404);
    assert_eq!(get(t.relay.http, "POST", &host, "/7270/pack.zip").await.0, 404);
    assert_eq!(hits(), 4);
    share.stop().await;
}

#[tokio::test]
async fn concurrent_downloads_fetch_once() {
    let t = relay("concurrent").await;
    let body: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let server = fake_http(body.clone(), Duration::from_millis(300)).await;
    let mut config = share_config(&t.relay, "127.0.0.1:1".parse().unwrap());
    config.http.insert("7270".into(), server.addr);
    let share = Share::start(config);
    let info = ready(&share).await;
    let path = format!("/7270/pack.zip?sha1={}", sha1_hex(&body));
    let mut fetches = Vec::new();
    for _ in 0..4 {
        let (http, host, path) = (t.relay.http, info.host.clone(), path.clone());
        fetches.push(tokio::spawn(async move { get(http, "GET", &host, &path).await }));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for fetch in fetches {
        let (status, _, got) = fetch.await.unwrap();
        assert_eq!(status, 200);
        assert!(got == body);
    }
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    share.stop().await;
}

#[tokio::test]
async fn a_guest_that_stops_reading_holds_nobody_up() {
    let t = relay("stalled").await;
    // Bigger than what the sockets' buffers take in for a guest that reads nothing.
    let body: Vec<u8> = (0..12_000_000u32).map(|i| (i % 253) as u8).collect();
    let server = fake_http(body.clone(), Duration::from_millis(100)).await;
    let mut config = share_config(&t.relay, "127.0.0.1:1".parse().unwrap());
    config.http.insert("7270".into(), server.addr);
    let share = Share::start(config);
    let info = ready(&share).await;
    let path = format!("/7270/pack.zip?sha1={}", sha1_hex(&body));

    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut stalled = socket.connect(t.relay.http).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", info.host);
    stalled.write_all(request.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (status, _, got) = get(t.relay.http, "GET", &info.host, &path).await;
    assert_eq!(status, 200);
    assert!(got == body);
    assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    drop(stalled);
    share.stop().await;
}

#[tokio::test]
async fn a_download_nobody_reads_stops() {
    let t = relay("unread").await;
    let body: Vec<u8> = (0..4_000_000u32).map(|i| (i % 241) as u8).collect();
    // The host sends half, then waits: long enough to see the download stop before the rest would come.
    let server = fake_http(body.clone(), Duration::from_secs(3)).await;
    let mut config = share_config(&t.relay, "127.0.0.1:1".parse().unwrap());
    config.http.insert("7270".into(), server.addr);
    let share = Share::start(config);
    let info = ready(&share).await;

    // Any SHA-1 starts a download through the host; the guest leaves once it's under way.
    let mut tcp = TcpStream::connect(t.relay.http).await.unwrap();
    let request = format!("GET /7270/pack.zip?sha1={} HTTP/1.1\r\nHost: {}\r\n\r\n", "1".repeat(40), info.host);
    tcp.write_all(request.as_bytes()).await.unwrap();
    let tmp = t.dir.join("cache").join("tmp");
    let empty = || std::fs::read_dir(&tmp).map(|d| d.count() == 0).unwrap_or(true);
    timeout(WAIT, async {
        while empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no download started");
    drop(tcp);

    timeout(Duration::from_millis(1500), async {
        while !empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the download went on with nobody reading it");
    share.stop().await;
}

#[tokio::test]
async fn stop_releases_the_code() {
    let t = relay("stop").await;
    let (minecraft, _received) = fake_minecraft().await;
    let share = Share::start(share_config(&t.relay, minecraft));
    let info = ready(&share).await;
    let mut status = share.status();
    share.stop().await;
    assert_eq!(*status.borrow_and_update(), ShareStatus::Stopped);
    assert!(exchange(&t.relay, &handshake(&info.host)).await.is_empty());

    let mut config = share_config(&t.relay, minecraft);
    config.resume = Some(info.code.clone());
    let again = Share::start(config);
    assert_ne!(ready(&again).await.code, info.code);
    again.stop().await;
}

#[tokio::test]
async fn resume_after_a_drop() {
    let t = relay("resume").await;
    let (minecraft, mut received) = fake_minecraft().await;
    let share = Share::start(share_config(&t.relay, minecraft));
    let info = ready(&share).await;
    let mut status = share.status();
    status.borrow_and_update();
    assert!(t.relay.drop_host(&info.code));
    timeout(WAIT, async {
        loop {
            status.changed().await.unwrap();
            let now = status.borrow_and_update().clone();
            if let ShareStatus::Reconnecting { info: Some(before), .. } = now {
                assert_eq!(before.code, info.code);
                return;
            }
        }
    })
    .await
    .expect("never reconnecting");
    let back = ready(&share).await;
    assert_eq!(back.code, info.code);
    let sent = handshake(&info.host);
    assert_eq!(exchange(&t.relay, &sent).await, b"pong");
    assert_eq!(received.recv().await.unwrap(), sent);
    share.stop().await;
}

#[tokio::test]
async fn refusals() {
    let t = relay("refused").await;
    let mut config = share_config(&t.relay, "127.0.0.1:25565".parse().unwrap());
    config.token = "not-the-token-0123456789".into();
    let share = Share::start(config);
    assert!(failed(&share).await.starts_with("bad_token"));

    let mut config = share_config(&t.relay, "127.0.0.1:25565".parse().unwrap());
    config.http.insert("7270".into(), "192.0.2.1:7270".parse().unwrap());
    assert!(failed(&Share::start(config)).await.contains("loopback"));

    let mut config = share_config(&t.relay, "127.0.0.1:25565".parse().unwrap());
    config.fingerprint = Some("00".repeat(32));
    let share = Share::start(config);
    let mut status = share.status();
    let error = timeout(WAIT, async {
        loop {
            status.changed().await.unwrap();
            if let ShareStatus::Reconnecting { error, .. } = status.borrow_and_update().clone() {
                return error;
            }
        }
    })
    .await
    .unwrap();
    assert!(error.contains("pinned"), "{error}");
}
