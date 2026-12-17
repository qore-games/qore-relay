//! Live and reserved shares: codes, tokens, UDP ports and flows (docs/protocol.md §1.2, §2.1, §2.2).

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use qore_relay_proto::{self as proto, ErrorCode, GuestState, Kind, Message, close};
use sha2::{Digest, Sha256};
use tokio::{net::UdpSocket, sync::mpsc, task::AbortHandle};
use tracing::info;

use crate::{
    config::{PortRange, Token},
    limits::network,
};

/// A flow is forgotten once its guest sent nothing for this long; the host's replies don't keep it.
const FLOW_IDLE: Duration = Duration::from_secs(60);
/// A flow the host never answered goes sooner (scans, spoofed addresses).
const UNANSWERED_IDLE: Duration = Duration::from_secs(10);
const FLOW_SWEEP: Duration = Duration::from_secs(5);
/// Most flows one address (an IPv6 /64) has to a target, so one machine can't take all of a target's.
const FLOWS_PER_IP: usize = 16;

pub(crate) struct Settings {
    pub domain: String,
    pub tokens: Vec<Token>,
    pub udp_ip: IpAddr,
    pub udp_ports: PortRange,
    pub minecraft_port: u16,
    pub http_port: u16,
    pub resume: Duration,
}

pub(crate) struct Hello {
    pub version: u32,
    pub token: String,
    pub resume: Option<String>,
    pub udp: Vec<String>,
    pub http: Vec<String>,
}

pub(crate) struct Admitted {
    pub share: Arc<Share>,
    pub generation: u64,
    pub ready: Message,
    pub resumed: bool,
}

pub(crate) struct Shares {
    pub settings: Settings,
    state: Mutex<State>,
    generations: AtomicU64,
}

#[derive(Default)]
struct State {
    shares: HashMap<String, Arc<Share>>,
    ports: HashSet<u16>,
}

pub(crate) struct Share {
    pub code: String,
    /// The name of the token it was shared with.
    pub token_name: String,
    ids: AtomicU32,
    inner: Mutex<Inner>,
}

struct Inner {
    /// None while the share is reserved for its host to take back.
    link: Option<Link>,
    generation: u64,
    http: Vec<String>,
    udp: Vec<Arc<UdpTarget>>,
    dropped_at: Option<Instant>,
}

/// The host connection a share runs on now.
#[derive(Clone)]
pub(crate) struct Link {
    pub conn: quinn::Connection,
    /// To the control stream's writer; a host that doesn't read its control stream misses events past its bound.
    pub events: mpsc::Sender<Message>,
}

impl Link {
    fn guest(&self, id: u64, kind: Kind, peer: SocketAddr, state: GuestState) {
        let _ = self.events.try_send(Message::Guest { id, kind, peer, state });
    }
}

/// Tells the host a guest is open, and closed once dropped.
pub(crate) struct GuestEvents {
    link: Link,
    id: u64,
    kind: Kind,
    peer: SocketAddr,
}

impl GuestEvents {
    pub fn open(link: &Link, id: u64, kind: Kind, peer: SocketAddr) -> GuestEvents {
        link.guest(id, kind, peer, GuestState::Open);
        GuestEvents { link: link.clone(), id, kind, peer }
    }
}

impl Drop for GuestEvents {
    fn drop(&mut self) {
        self.link.guest(self.id, self.kind, self.peer, GuestState::Closed);
    }
}

pub(crate) struct UdpTarget {
    name: String,
    index: u8,
    port: u16,
    socket: Arc<UdpSocket>,
    flows: Mutex<Flows>,
    task: Mutex<Option<AbortHandle>>,
}

#[derive(Default)]
struct Flows {
    by_peer: HashMap<SocketAddr, Flow>,
    by_id: HashMap<u32, SocketAddr>,
    per_ip: HashMap<IpAddr, usize>,
}

struct Flow {
    id: u32,
    /// The guest's last datagram.
    last: Instant,
    answered: bool,
}

impl Shares {
    pub fn new(settings: Settings) -> Shares {
        Shares { settings, state: Mutex::default(), generations: AtomicU64::new(0) }
    }

    pub fn admit(&self, hello: Hello, link: Link) -> Result<Admitted, (ErrorCode, String)> {
        if hello.version != proto::VERSION {
            return Err((ErrorCode::Version, format!("this relay speaks version {}", proto::VERSION)));
        }
        let mut found = None;
        for token in &self.settings.tokens {
            if same(&token.token, &hello.token) {
                found = Some(token);
            }
        }
        let Some(token) = found else {
            return Err((ErrorCode::BadToken, "unknown token".into()));
        };
        check_names("udp", &hello.udp).map_err(|e| (ErrorCode::BadRequest, e))?;
        check_names("http", &hello.http).map_err(|e| (ErrorCode::BadRequest, e))?;
        let no_port = || (ErrorCode::TooManyShares, "the relay has no free UDP port".to_string());
        let generation = self.generations.fetch_add(1, Ordering::Relaxed) + 1;

        let mut st = self.state.lock().unwrap();
        let taken = hello
            .resume
            .as_deref()
            .and_then(|code| st.shares.get(code).cloned())
            .filter(|share| share.token_name == token.name);
        let resumed = taken.is_some();
        let share = match taken {
            Some(share) => {
                let mut inner = share.inner.lock().unwrap();
                let mut old: HashMap<String, Arc<UdpTarget>> =
                    inner.udp.iter().map(|t| (t.name.clone(), t.clone())).collect();
                let needed = hello.udp.iter().filter(|name| !old.contains_key(*name)).count();
                let mut fresh = self.bind_ports(&mut st, needed).ok_or_else(no_port)?;
                let mut targets = Vec::new();
                for (index, name) in hello.udp.iter().enumerate() {
                    let (port, socket) = match old.remove(name) {
                        Some(t) => (t.port, t.socket.clone()),
                        None => fresh.pop().unwrap(),
                    };
                    targets.push(Arc::new(UdpTarget::new(name, index as u8, port, socket)));
                }
                for target in old.values() {
                    st.ports.remove(&target.port);
                }
                for target in &inner.udp {
                    target.abort();
                }
                if let Some(previous) = inner.link.take() {
                    previous.conn.close(close::REPLACED.into(), b"replaced");
                }
                for target in &targets {
                    target.spawn(Arc::downgrade(&share));
                }
                *inner = Inner { link: Some(link), generation, http: hello.http, udp: targets, dropped_at: None };
                drop(inner);
                share
            }
            None => {
                let mine = |s: &&Arc<Share>| s.token_name == token.name;
                let live = st.shares.values().filter(mine).filter(|s| s.link().is_some()).count();
                if live >= token.max_shares {
                    return Err((ErrorCode::TooManyShares, format!("this token already shares {live} times")));
                }
                // A new share takes the place of the oldest one waiting for its host.
                loop {
                    let reserved: Vec<(Instant, String)> = st
                        .shares
                        .values()
                        .filter(mine)
                        .filter_map(|s| Some((s.inner.lock().unwrap().dropped_at?, s.code.clone())))
                        .collect();
                    if live + reserved.len() < token.max_shares {
                        break;
                    }
                    let oldest = reserved.into_iter().min().unwrap().1;
                    remove(&mut st, &oldest);
                }
                let ports = self.bind_ports(&mut st, hello.udp.len()).ok_or_else(no_port)?;
                let code = loop {
                    let code = new_code();
                    if !st.shares.contains_key(&code) {
                        break code;
                    }
                };
                let targets: Vec<Arc<UdpTarget>> = hello
                    .udp
                    .iter()
                    .zip(ports)
                    .enumerate()
                    .map(|(index, (name, (port, socket)))| Arc::new(UdpTarget::new(name, index as u8, port, socket)))
                    .collect();
                let share = Arc::new(Share {
                    code: code.clone(),
                    token_name: token.name.clone(),
                    ids: AtomicU32::new(1),
                    inner: Mutex::new(Inner {
                        link: Some(link),
                        generation,
                        http: hello.http,
                        udp: targets,
                        dropped_at: None,
                    }),
                });
                for target in share.inner.lock().unwrap().udp.iter() {
                    target.spawn(Arc::downgrade(&share));
                }
                st.shares.insert(code, share.clone());
                share
            }
        };
        drop(st);
        let ready = self.ready(&share);
        Ok(Admitted { share, generation, ready, resumed })
    }

    fn ready(&self, share: &Share) -> Message {
        let s = &self.settings;
        let host = format!("{}.{}", share.code, s.domain);
        let http_base =
            if s.http_port == 80 { format!("http://{host}") } else { format!("http://{host}:{}", s.http_port) };
        let udp = share.inner.lock().unwrap().udp.iter().map(|t| (t.name.clone(), t.port)).collect();
        Message::Ready {
            code: share.code.clone(),
            host,
            domain: s.domain.clone(),
            minecraft_port: s.minecraft_port,
            udp,
            http_base,
        }
    }

    /// Binds `n` free ports of the range, or none.
    fn bind_ports(&self, st: &mut State, n: usize) -> Option<Vec<(u16, Arc<UdpSocket>)>> {
        let range = self.settings.udp_ports;
        let count = (range.last - range.first) as u32 + 1;
        let mut random = [0u8; 4];
        crate::random(&mut random);
        let start = u32::from_le_bytes(random) % count;
        let mut bound = Vec::new();
        for i in 0..count {
            if bound.len() == n {
                break;
            }
            let port = range.first + ((start + i) % count) as u16;
            if st.ports.contains(&port) {
                continue;
            }
            if let Ok(socket) = bind_udp(SocketAddr::new(self.settings.udp_ip, port)) {
                st.ports.insert(port);
                bound.push((port, Arc::new(socket)));
            }
        }
        if bound.len() < n {
            for (port, _) in &bound {
                st.ports.remove(port);
            }
            return None;
        }
        Some(bound)
    }

    /// A share that has a host now.
    pub fn live(&self, code: &str) -> Option<(Arc<Share>, Link)> {
        let share = self.state.lock().unwrap().shares.get(code).cloned()?;
        let link = share.link()?;
        Some((share, link))
    }

    /// The host's connection is gone without a `stop`: the code stays reserved for `resume_s`. False when another
    /// connection has taken the share over since.
    pub fn lost(self: &Arc<Self>, share: &Arc<Share>, generation: u64) -> bool {
        {
            let mut inner = share.inner.lock().unwrap();
            if inner.generation != generation || inner.link.is_none() {
                return false;
            }
            inner.link = None;
            inner.dropped_at = Some(Instant::now());
            for target in &inner.udp {
                target.flows.lock().unwrap().clear();
            }
        }
        let shares = self.clone();
        let code = share.code.clone();
        tokio::spawn(async move {
            tokio::time::sleep(shares.settings.resume).await;
            let mut st = shares.state.lock().unwrap();
            let expired = st.shares.get(&code).is_some_and(|share| {
                let inner = share.inner.lock().unwrap();
                inner.generation == generation && inner.link.is_none()
            });
            if expired {
                remove(&mut st, &code);
                info!(code, "reserved share expired");
            }
        });
        true
    }

    /// The host stopped the share: its code isn't kept.
    pub fn end(&self, share: &Share, generation: u64) -> bool {
        let mut st = self.state.lock().unwrap();
        let current = share.inner.lock().unwrap().generation == generation;
        if current {
            remove(&mut st, &share.code);
        }
        current
    }

    /// Closes a share's host connection as if it was lost (the host reconnects and takes it back).
    pub fn kick(&self, code: &str) -> bool {
        let Some((_, link)) = self.live(code) else { return false };
        link.conn.close(close::SHUTDOWN.into(), b"dropped");
        true
    }

    pub fn close_all(&self) {
        let st = self.state.lock().unwrap();
        for share in st.shares.values() {
            if let Some(link) = share.link() {
                link.conn.close(close::SHUTDOWN.into(), b"shutdown");
            }
        }
    }
}

fn remove(st: &mut State, code: &str) {
    let Some(share) = st.shares.remove(code) else { return };
    let mut inner = share.inner.lock().unwrap();
    for target in inner.udp.drain(..) {
        st.ports.remove(&target.port);
        target.abort();
    }
    inner.link = None;
}

impl Share {
    pub fn next_id(&self) -> u64 {
        self.ids.fetch_add(1, Ordering::Relaxed) as u64
    }

    pub fn link(&self) -> Option<Link> {
        self.inner.lock().unwrap().link.clone()
    }

    pub fn has_http(&self, target: &str) -> bool {
        self.inner.lock().unwrap().http.iter().any(|t| t == target)
    }

    pub fn udp_target(&self, index: u8) -> Option<Arc<UdpTarget>> {
        self.inner.lock().unwrap().udp.get(index as usize).cloned()
    }
}

impl UdpTarget {
    fn new(name: &str, index: u8, port: u16, socket: Arc<UdpSocket>) -> UdpTarget {
        UdpTarget {
            name: name.to_string(),
            index,
            port,
            socket,
            flows: Mutex::default(),
            task: Mutex::default(),
        }
    }

    fn spawn(self: &Arc<Self>, share: Weak<Share>) {
        let task = tokio::spawn(guests(share, self.clone()));
        *self.task.lock().unwrap() = Some(task.abort_handle());
    }

    fn abort(&self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    /// A datagram from the host back to a flow's guest.
    pub async fn reply(&self, flow: u32, payload: &[u8]) {
        let Some(peer) = self.flows.lock().unwrap().peer(flow) else { return };
        let _ = self.socket.send_to(payload, peer).await;
    }
}

/// Guests' datagrams to one UDP target, to the host.
async fn guests(share: Weak<Share>, target: Arc<UdpTarget>) {
    let mut buf = vec![0u8; 65_535];
    let mut sweep = tokio::time::interval(FLOW_SWEEP);
    loop {
        tokio::select! {
            received = target.socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = received else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let Some(share) = share.upgrade() else { return };
                let Some(link) = share.link() else { continue };
                let Some((flow, new)) = target.flows.lock().unwrap().flow(peer, || share.next_id() as u32) else {
                    continue;
                };
                if new {
                    link.guest(flow as u64, Kind::Udp, peer, GuestState::Open);
                }
                let _ = link.conn.send_datagram(proto::datagram(target.index, flow, &buf[..n]).into());
            }
            _ = sweep.tick() => {
                let idle = target.flows.lock().unwrap().sweep();
                let Some(link) = share.upgrade().and_then(|s| s.link()) else { continue };
                for (flow, peer) in idle {
                    link.guest(flow as u64, Kind::Udp, peer, GuestState::Closed);
                }
            }
        }
    }
}

impl Flows {
    /// The peer's flow and whether it's new; none past the caps.
    fn flow(&mut self, peer: SocketAddr, next: impl FnOnce() -> u32) -> Option<(u32, bool)> {
        let now = Instant::now();
        if let Some(flow) = self.by_peer.get_mut(&peer) {
            flow.last = now;
            return Some((flow.id, false));
        }
        let ip = network(peer.ip());
        if self.by_peer.len() >= proto::MAX_FLOWS || self.per_ip.get(&ip).is_some_and(|n| *n >= FLOWS_PER_IP) {
            return None;
        }
        let id = next();
        self.by_peer.insert(peer, Flow { id, last: now, answered: false });
        self.by_id.insert(id, peer);
        *self.per_ip.entry(ip).or_default() += 1;
        Some((id, true))
    }

    /// The guest a host's reply goes to.
    fn peer(&mut self, id: u32) -> Option<SocketAddr> {
        let peer = *self.by_id.get(&id)?;
        if let Some(flow) = self.by_peer.get_mut(&peer) {
            flow.answered = true;
        }
        Some(peer)
    }

    fn sweep(&mut self) -> Vec<(u32, SocketAddr)> {
        let mut gone = Vec::new();
        self.by_peer.retain(|peer, flow| {
            let keep = flow.last.elapsed() < if flow.answered { FLOW_IDLE } else { UNANSWERED_IDLE };
            if !keep {
                gone.push((flow.id, *peer));
            }
            keep
        });
        for (id, peer) in &gone {
            self.by_id.remove(id);
            let ip = network(peer.ip());
            if let Some(n) = self.per_ip.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    self.per_ip.remove(&ip);
                }
            }
        }
        gone
    }

    fn clear(&mut self) {
        self.by_peer.clear();
        self.by_id.clear();
        self.per_ip.clear();
    }
}

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

fn check_names(what: &str, names: &[String]) -> Result<(), String> {
    if names.len() > proto::MAX_TARGETS {
        return Err(format!("more than {} {what} targets", proto::MAX_TARGETS));
    }
    for (i, name) in names.iter().enumerate() {
        if !proto::valid_name(name) {
            return Err(format!("bad {what} target name `{name}`"));
        }
        if names[..i].contains(name) {
            return Err(format!("{what} target `{name}` listed twice"));
        }
    }
    Ok(())
}

/// Compares tokens by their SHA-256, so how long it takes says nothing of either.
fn same(a: &str, b: &str) -> bool {
    Sha256::digest(a.as_bytes()) == Sha256::digest(b.as_bytes())
}

pub(crate) fn new_code() -> String {
    let alphabet = proto::CODE_ALPHABET;
    let limit = 256 - 256 % alphabet.len();
    let mut code = String::with_capacity(proto::CODE_LEN);
    let mut buf = [0u8; 32];
    while code.len() < proto::CODE_LEN {
        crate::random(&mut buf);
        for b in buf {
            if code.len() < proto::CODE_LEN && (b as usize) < limit {
                code.push(alphabet[b as usize % alphabet.len()] as char);
            }
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_use_the_alphabet() {
        for _ in 0..100 {
            assert!(proto::valid_code(&new_code()));
        }
    }

    #[test]
    fn flows_are_capped_per_address_and_forgotten() {
        let mut flows = Flows::default();
        let mut ids = 0;
        let mut next = || {
            ids += 1;
            ids
        };
        let from = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
        for port in 0..FLOWS_PER_IP as u16 {
            assert_eq!(flows.flow(from("203.0.113.5", port), &mut next).map(|(_, new)| new), Some(true));
        }
        assert!(flows.flow(from("203.0.113.5", 9999), &mut next).is_none());
        assert!(flows.flow(from("203.0.113.6", 1), &mut next).is_some());
        assert_eq!(flows.flow(from("203.0.113.5", 0), &mut next), Some((1, false)));

        // A flow the host answered lasts a minute without its guest; one it never answered, seconds.
        assert_eq!(flows.peer(1), Some(from("203.0.113.5", 0)));
        let ago = Instant::now() - UNANSWERED_IDLE - Duration::from_secs(1);
        for flow in flows.by_peer.values_mut() {
            flow.last = ago;
        }
        let gone = flows.sweep();
        assert_eq!(gone.len(), FLOWS_PER_IP);
        assert_eq!(flows.by_peer.len(), 1);
        assert!(flows.flow(from("203.0.113.5", 9999), &mut next).is_some());
    }

    #[test]
    fn tokens_compare() {
        assert!(same("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"));
        assert!(!same("0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdee"));
        assert!(!same("short", "0123456789abcdef0123456789abcdef"));
    }

    #[test]
    fn names_are_checked() {
        assert!(check_names("http", &["7270".into(), "packs-2".into()]).is_ok());
        assert!(check_names("http", &["Packs".into()]).is_err());
        assert!(check_names("udp", &["voice".into(), "voice".into()]).is_err());
    }
}
