//! Client side of a Qore Relay share (docs/protocol.md): connects out to a relay and hands the guests it sends to
//! local targets.

use std::{
    collections::{BTreeMap, HashMap, hash_map},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use qore_relay_proto::{self as proto, ErrorCode, GuestState, Kind, Message, close};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::watch,
    task::{AbortHandle, JoinHandle, JoinSet},
    time::timeout,
};
use tracing::{debug, info, warn};

#[derive(Clone, Debug)]
pub struct ShareConfig {
    /// The relay's tunnel endpoint, `host:port` (QUIC).
    pub relay: String,
    /// SHA-256 of the relay's certificate (hex, `:` allowed), pinned instead of the system's roots when set.
    pub fingerprint: Option<String>,
    pub token: String,
    /// Where guests' Minecraft connections go (the server or its proxy). Loopback only.
    pub minecraft: SocketAddr,
    /// UDP targets by name (`voice` → 127.0.0.1:24454): the relay gives each a public port. Loopback only.
    pub udp: BTreeMap<String, SocketAddr>,
    /// HTTP targets by name (`packs` → 127.0.0.1:8080), served at `<http_base>/<name>/…`. Loopback only.
    pub http: BTreeMap<String, SocketAddr>,
    /// The code of a share to take back (the relay keeps a dropped one for a few minutes), else a new one.
    pub resume: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareInfo {
    pub code: String,
    /// `<code>.<domain>`: what guests type (`<prefix>-<code>.<domain>` reaches it too).
    pub host: String,
    pub domain: String,
    pub minecraft_port: u16,
    /// The public UDP port of each UDP target.
    pub udp: BTreeMap<String, u16>,
    /// `http://<code>.<domain>`, with the port when it isn't 80.
    pub http_base: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareStatus {
    Connecting,
    Ready(ShareInfo),
    /// Lost the relay: retrying with the same code.
    Reconnecting { info: Option<ShareInfo>, error: String },
    /// Refused or broken for good (bad token, too many shares, a target that isn't loopback): no retry.
    Failed(String),
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestKind {
    Minecraft,
    Http,
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guest {
    pub id: u64,
    pub kind: GuestKind,
    pub peer: SocketAddr,
    pub since: SystemTime,
}

/// A share kept up in the background. Dropping it stops it too, without waiting.
pub struct Share {
    status: watch::Receiver<ShareStatus>,
    status_tx: watch::Sender<ShareStatus>,
    guests: Guests,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

type Guests = Arc<Mutex<BTreeMap<u64, Guest>>>;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const FLOW_IDLE: Duration = Duration::from_secs(60);
const FLOW_SWEEP: Duration = Duration::from_secs(10);
const DEFAULT_PORT: u16 = 4433;
const BUF: usize = 64 * 1024;

impl Share {
    /// Starts sharing: connects to the relay in the background (needs a Tokio runtime) and keeps the share up,
    /// reconnecting with the same code after a drop, until `stop`.
    pub fn start(config: ShareConfig) -> Share {
        let (status_tx, status) = watch::channel(ShareStatus::Connecting);
        let (stop, stop_rx) = watch::channel(false);
        let guests = Guests::default();
        let task = match check(&config) {
            Ok(pin) => Some(tokio::spawn(run(config, pin, status_tx.clone(), guests.clone(), stop_rx))),
            Err(error) => {
                status_tx.send_replace(ShareStatus::Failed(error));
                None
            }
        };
        Share { status, status_tx, guests, stop, task }
    }

    pub fn status(&self) -> watch::Receiver<ShareStatus> {
        self.status.clone()
    }

    /// The guest connections open right now.
    pub fn guests(&self) -> Vec<Guest> {
        self.guests.lock().unwrap().values().cloned().collect()
    }

    /// Ends the share: tells the relay (its code isn't kept), closes every guest connection and the tunnel.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.guests.lock().unwrap().clear();
        self.status_tx.send_replace(ShareStatus::Stopped);
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// Refuses what can't work (no retry would help): the pinned fingerprint, if any.
fn check(config: &ShareConfig) -> Result<Option<[u8; 32]>, String> {
    relay_address(&config.relay).ok_or_else(|| format!("bad relay address `{}`", config.relay))?;
    if config.token.is_empty() {
        return Err("no token".into());
    }
    let targets = std::iter::once(("minecraft", &config.minecraft))
        .chain(config.udp.iter().map(|(name, addr)| (name.as_str(), addr)))
        .chain(config.http.iter().map(|(name, addr)| (name.as_str(), addr)));
    for (name, addr) in targets {
        if !addr.ip().to_canonical().is_loopback() {
            return Err(format!("target {name} ({addr}) isn't a loopback address"));
        }
    }
    for (what, names) in [("udp", &config.udp), ("http", &config.http)] {
        if names.len() > proto::MAX_TARGETS {
            return Err(format!("more than {} {what} targets", proto::MAX_TARGETS));
        }
        if let Some(name) = names.keys().find(|name| !proto::valid_name(name)) {
            return Err(format!("bad {what} target name `{name}` (a-z, 0-9 and -, up to 32)"));
        }
    }
    match &config.fingerprint {
        Some(f) => proto::parse_fingerprint(f).map(Some).ok_or_else(|| format!("bad fingerprint `{f}`")),
        None => Ok(None),
    }
}

/// `host:port`, `[v6]:port`, or a host alone (port 4433).
fn relay_address(relay: &str) -> Option<(String, u16)> {
    if let Ok(addr) = relay.parse::<SocketAddr>() {
        return Some((addr.ip().to_string(), addr.port()));
    }
    let (host, port) = match relay.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (relay, DEFAULT_PORT),
    };
    (!host.is_empty() && !host.contains(':')).then(|| (host.to_string(), port))
}

struct Ctx {
    config: ShareConfig,
    quic: quinn::ClientConfig,
    targets: Arc<Targets>,
}

struct Targets {
    minecraft: SocketAddr,
    http: BTreeMap<String, SocketAddr>,
    /// In `hello.udp` order: a datagram's target is its index here.
    udp: Vec<SocketAddr>,
}

enum End {
    Stopped,
    Refused(String),
    Lost { ready: bool, error: String },
}

async fn run(
    config: ShareConfig,
    pin: Option<[u8; 32]>,
    status: watch::Sender<ShareStatus>,
    guests: Guests,
    mut stop: watch::Receiver<bool>,
) {
    let quic = match quic_config(pin).await {
        Ok(quic) => quic,
        Err(error) => {
            status.send_replace(ShareStatus::Failed(error));
            return;
        }
    };
    let targets = Arc::new(Targets {
        minecraft: config.minecraft,
        http: config.http.clone(),
        udp: config.udp.values().copied().collect(),
    });
    let mut code = config.resume.clone();
    let ctx = Ctx { config, quic, targets };
    let mut info: Option<ShareInfo> = None;
    let mut backoff = MIN_BACKOFF;
    loop {
        let end = session(&ctx, &mut code, &mut info, &status, &guests, &mut stop).await;
        guests.lock().unwrap().clear();
        match end {
            End::Stopped => {
                status.send_replace(ShareStatus::Stopped);
                return;
            }
            End::Refused(error) => {
                warn!(error, "relay share refused");
                status.send_replace(ShareStatus::Failed(error));
                return;
            }
            End::Lost { ready, error } => {
                if ready {
                    backoff = MIN_BACKOFF;
                }
                debug!(error, retry_in = ?backoff, "relay lost");
                status.send_replace(ShareStatus::Reconnecting { info: info.clone(), error });
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = stopped(&mut stop) => {
                        status.send_replace(ShareStatus::Stopped);
                        return;
                    }
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

async fn session(
    ctx: &Ctx,
    code: &mut Option<String>,
    info: &mut Option<ShareInfo>,
    status: &watch::Sender<ShareStatus>,
    guests: &Guests,
    stop: &mut watch::Receiver<bool>,
) -> End {
    let connected = tokio::select! {
        connected = connect(ctx, code.clone()) => connected,
        _ = stopped(stop) => return End::Stopped,
    };
    let Connected { endpoint, conn, mut send, recv, ready } = match connected {
        Ok(connected) => connected,
        Err(end) => return end,
    };
    *code = Some(ready.code.clone());
    *info = Some(ready.clone());
    info!(host = %ready.host, "relay share ready");
    status.send_replace(ShareStatus::Ready(ready));

    let mut tasks = JoinSet::new();
    tasks.spawn(control(recv, guests.clone()));
    tasks.spawn(streams(conn.clone(), ctx.targets.clone()));
    tasks.spawn(datagrams(conn.clone(), ctx.targets.clone()));
    let end = tokio::select! {
        _ = stopped(stop) => {
            let _ = timeout(STOP_TIMEOUT, async {
                let _ = proto::write_frame(&mut send, &Message::Stop).await;
                let _ = send.finish();
                conn.closed().await
            })
            .await;
            End::Stopped
        }
        error = conn.closed() => lost(error),
    };
    conn.close(close::STOPPED.into(), b"");
    drop(tasks);
    let _ = timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
    end
}

fn lost(error: quinn::ConnectionError) -> End {
    if let quinn::ConnectionError::ApplicationClosed(closed) = &error
        && closed.error_code == close::REPLACED.into()
    {
        return End::Refused("another connection took this share over".into());
    }
    End::Lost { ready: true, error: error.to_string() }
}

struct Connected {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    ready: ShareInfo,
}

async fn connect(ctx: &Ctx, resume: Option<String>) -> Result<Connected, End> {
    let failed = |error: String| End::Lost { ready: false, error };
    let (host, port) = relay_address(&ctx.config.relay).ok_or_else(|| failed("bad relay address".into()))?;
    let addr = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| failed(format!("can't resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| failed(format!("can't resolve {host}")))?;
    let bind: SocketAddr =
        if addr.is_ipv6() { (Ipv6Addr::UNSPECIFIED, 0).into() } else { (Ipv4Addr::UNSPECIFIED, 0).into() };
    let endpoint = quinn::Endpoint::client(bind).map_err(|e| failed(e.to_string()))?;
    let connecting = endpoint.connect_with(ctx.quic.clone(), addr, &host).map_err(|e| failed(e.to_string()))?;
    let conn = match timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(failed(e.to_string())),
        Err(_) => return Err(failed(format!("no answer from {addr}"))),
    };
    let hello = Message::Hello {
        version: proto::VERSION,
        token: ctx.config.token.clone(),
        resume,
        udp: ctx.config.udp.keys().cloned().collect(),
        http: ctx.config.http.keys().cloned().collect(),
    };
    let reply = timeout(HELLO_TIMEOUT, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        proto::write_frame(&mut send, &hello).await?;
        let reply = proto::read_frame(&mut recv).await?;
        Ok::<_, std::io::Error>((send, recv, reply))
    })
    .await;
    match reply {
        Ok(Ok((send, recv, Some(Message::Ready { code, host, domain, minecraft_port, udp, http_base })))) => {
            let ready = ShareInfo { code, host, domain, minecraft_port, udp, http_base };
            Ok(Connected { endpoint, conn, send, recv, ready })
        }
        Ok(Ok((_, _, Some(Message::Error { code, message })))) => Err(refused(code, &message)),
        Ok(Err(e)) => Err(match conn.close_reason() {
            Some(quinn::ConnectionError::ApplicationClosed(closed)) if closed.error_code == close::ERROR.into() => {
                let code = String::from_utf8_lossy(&closed.reason);
                End::Refused(format!("refused by the relay ({code})"))
            }
            _ => failed(e.to_string()),
        }),
        Ok(Ok(_)) => Err(failed("unexpected answer to hello".into())),
        Err(_) => Err(failed("no answer to hello".into())),
    }
}

fn refused(code: ErrorCode, message: &str) -> End {
    let error = format!("{}: {message}", code.as_str());
    match code {
        ErrorCode::Other => End::Lost { ready: false, error },
        _ => End::Refused(error),
    }
}

/// Relay → host events: who is connected.
async fn control(mut recv: quinn::RecvStream, guests: Guests) {
    while let Ok(Some(message)) = proto::read_frame(&mut recv).await {
        let Message::Guest { id, kind, peer, state } = message else { continue };
        let mut guests = guests.lock().unwrap();
        match state {
            GuestState::Open => {
                let kind = match kind {
                    Kind::Minecraft => GuestKind::Minecraft,
                    Kind::Http => GuestKind::Http,
                    Kind::Udp => GuestKind::Udp,
                };
                guests.insert(id, Guest { id, kind, peer, since: SystemTime::now() });
            }
            GuestState::Closed => {
                guests.remove(&id);
            }
        }
    }
}

/// Guest streams, each piped to its local target.
async fn streams(conn: quinn::Connection, targets: Arc<Targets>) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        tokio::spawn(guest(send, recv, targets.clone()));
    }
}

async fn guest(mut send: quinn::SendStream, mut recv: quinn::RecvStream, targets: Arc<Targets>) {
    let local = match timeout(OPEN_TIMEOUT, proto::read_frame(&mut recv)).await {
        Ok(Ok(Some(Message::Open { kind: Kind::Minecraft, .. }))) => Some(targets.minecraft),
        Ok(Ok(Some(Message::Open { kind: Kind::Http, target: Some(target), .. }))) => targets.http.get(&target).copied(),
        _ => None,
    };
    let tcp = match local {
        Some(addr) => timeout(LOCAL_CONNECT_TIMEOUT, TcpStream::connect(addr)).await.ok().and_then(Result::ok),
        None => None,
    };
    let Some(mut tcp) = tcp else {
        let _ = send.reset(proto::REFUSED.into());
        let _ = recv.stop(proto::REFUSED.into());
        return;
    };
    let _ = tcp.set_nodelay(true);
    let mut quic = tokio::io::join(recv, send);
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut tcp, &mut quic, BUF, BUF).await;
}

struct Flow {
    socket: Arc<UdpSocket>,
    last: Arc<AtomicU64>,
    task: AbortHandle,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// UDP flows: one local socket each, connected to its target.
async fn datagrams(conn: quinn::Connection, targets: Arc<Targets>) {
    let epoch = Instant::now();
    let now = move || epoch.elapsed().as_millis() as u64;
    let mut flows: HashMap<(u8, u32), Flow> = HashMap::new();
    let mut sweep = tokio::time::interval(FLOW_SWEEP);
    loop {
        tokio::select! {
            d = conn.read_datagram() => {
                let Ok(d) = d else { return };
                let Some((index, id, payload)) = proto::parse_datagram(&d) else { continue };
                let Some(&target) = targets.udp.get(index as usize) else { continue };
                let new = !flows.contains_key(&(index, id));
                if new && flows.keys().filter(|(i, _)| *i == index).count() >= proto::MAX_FLOWS {
                    continue;
                }
                let flow = match flows.entry((index, id)) {
                    hash_map::Entry::Occupied(flow) => flow.into_mut(),
                    hash_map::Entry::Vacant(slot) => {
                        let bind: SocketAddr = if target.is_ipv6() {
                            (Ipv6Addr::LOCALHOST, 0).into()
                        } else {
                            (Ipv4Addr::LOCALHOST, 0).into()
                        };
                        let Ok(socket) = UdpSocket::bind(bind).await else { continue };
                        if socket.connect(target).await.is_err() {
                            continue;
                        }
                        let socket = Arc::new(socket);
                        let last = Arc::new(AtomicU64::new(now()));
                        let task = tokio::spawn(replies(conn.clone(), socket.clone(), index, id, last.clone(), now));
                        slot.insert(Flow { socket, last, task: task.abort_handle() })
                    }
                };
                flow.last.store(now(), Ordering::Relaxed);
                let _ = flow.socket.send(payload).await;
            }
            _ = sweep.tick() => {
                let idle = FLOW_IDLE.as_millis() as u64;
                flows.retain(|_, flow| now().saturating_sub(flow.last.load(Ordering::Relaxed)) < idle);
            }
        }
    }
}

async fn replies(
    conn: quinn::Connection,
    socket: Arc<UdpSocket>,
    index: u8,
    id: u32,
    last: Arc<AtomicU64>,
    now: impl Fn() -> u64,
) {
    let mut buf = vec![0u8; 65_535];
    loop {
        let n = match socket.recv(&mut buf).await {
            Ok(n) => n,
            // The target isn't listening (yet): an ICMP error, not the end of the flow.
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        last.store(now(), Ordering::Relaxed);
        let _ = conn.send_datagram(proto::datagram(index, id, &buf[..n]).into());
    }
}

async fn quic_config(pin: Option<[u8; 32]>) -> Result<quinn::ClientConfig, String> {
    let provider = Arc::new(crypto());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let mut tls = match pin {
        Some(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned { pin: proto::hex(&pin), provider }))
            .with_no_client_auth(),
        None => {
            let roots = tokio::task::spawn_blocking(system_roots).await.map_err(|e| e.to_string())??;
            builder.with_root_certificates(roots).with_no_client_auth()
        }
    };
    tls.alpn_protocols = vec![proto::ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().unwrap()))
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// rustls' *ring* provider (deprecated for its lack of post-quantum key exchange, which this doesn't need).
#[allow(deprecated)]
fn crypto() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn system_roots() -> Result<rustls::RootCertStore, String> {
    let found = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(found.certs);
    if added == 0 {
        return Err("no system root certificates: pin the relay's fingerprint".into());
    }
    Ok(roots)
}

/// Accepts the one certificate whose SHA-256 is pinned, whatever its names and dates; the handshake's signature is
/// still checked against it.
#[derive(Debug)]
struct Pinned {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if proto::fingerprint(end_entity) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("the relay's certificate isn't the pinned one".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ShareConfig {
        ShareConfig {
            relay: "relay.dev.example.com:4433".into(),
            fingerprint: None,
            token: "t".into(),
            minecraft: "127.0.0.1:25565".parse().unwrap(),
            udp: BTreeMap::new(),
            http: BTreeMap::new(),
            resume: None,
        }
    }

    #[test]
    fn targets_must_be_loopback() {
        assert!(check(&config()).is_ok());
        let mut far = config();
        far.http.insert("7270".into(), "192.0.2.1:7270".parse().unwrap());
        assert!(check(&far).unwrap_err().contains("loopback"));
        let mut mapped = config();
        mapped.minecraft = "[::ffff:127.0.0.1]:25565".parse().unwrap();
        assert!(check(&mapped).is_ok());
        let mut bad_name = config();
        bad_name.udp.insert("Voice".into(), "127.0.0.1:24454".parse().unwrap());
        assert!(check(&bad_name).is_err());
    }

    #[test]
    fn relay_addresses() {
        assert_eq!(relay_address("relay.dev.example.com:4433"), Some(("relay.dev.example.com".into(), 4433)));
        assert_eq!(relay_address("relay.dev.example.com"), Some(("relay.dev.example.com".into(), 4433)));
        assert_eq!(relay_address("[::1]:5000"), Some(("::1".into(), 5000)));
        assert_eq!(relay_address("relay:x"), None);
    }
}
