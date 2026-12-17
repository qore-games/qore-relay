//! The Qore Relay (docs/protocol.md): hosts connect out to it over QUIC and share their game servers; guests
//! connect to it at a share's address.

mod cache;
mod cert;
pub mod config;
mod http;
mod limits;
mod minecraft;
mod shares;
mod tunnel;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qore_relay_proto as proto;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tracing::info;

pub use config::{Config, Error};

use crate::{
    cache::Cache,
    limits::Gate,
    shares::{Settings, Shares},
};

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// A guest that takes no bytes for this long while the relay writes to it is gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const BUF: usize = 64 * 1024;

/// A running relay.
pub struct Relay {
    /// Where the listeners are bound (their ports when the config asked for port 0).
    pub tunnel: SocketAddr,
    pub minecraft: SocketAddr,
    pub http: SocketAddr,
    /// SHA-256 of the tunnel's certificate, for hosts to pin.
    pub fingerprint: String,
    shares: Arc<Shares>,
    endpoint: quinn::Endpoint,
    tasks: Vec<JoinHandle<()>>,
}

pub async fn start(config: Config) -> Result<Relay, Error> {
    let cert = cert::load_or_create(&config)?;
    let cache_dir = config.data_dir.join("cache");
    let cache = Cache::open(cache_dir.clone(), config.cache_max_mb * 1024 * 1024)
        .map_err(|e| format!("{}: {e}", cache_dir.display()))?;
    let endpoint = tunnel::endpoint(config.tunnel, &cert).map_err(|e| format!("tunnel {}: {e}", config.tunnel))?;
    let minecraft = TcpListener::bind(config.minecraft).await.map_err(|e| format!("minecraft {}: {e}", config.minecraft))?;
    let http = TcpListener::bind(config.http).await.map_err(|e| format!("http {}: {e}", config.http))?;
    let (tunnel_addr, minecraft_addr, http_addr) = (endpoint.local_addr()?, minecraft.local_addr()?, http.local_addr()?);
    let shares = Arc::new(Shares::new(Settings {
        domain: config.domain.clone(),
        tokens: config.tokens.clone(),
        udp_ip: config.minecraft.ip(),
        udp_ports: config.udp_ports,
        minecraft_port: config.public_minecraft_port.unwrap_or(minecraft_addr.port()),
        http_port: config.public_http_port.unwrap_or(http_addr.port()),
        resume: Duration::from_secs(config.resume_s),
    }));
    let gate = Gate::new(config.max_connections, config.max_connections_per_ip);
    let tasks = vec![
        tokio::spawn(tunnel::serve(endpoint.clone(), shares.clone())),
        tokio::spawn(minecraft::serve(minecraft, shares.clone(), gate.clone())),
        tokio::spawn(http::serve(http, shares.clone(), Arc::new(cache), gate)),
    ];
    info!(
        domain = %config.domain,
        tunnel = %tunnel_addr,
        minecraft = %minecraft_addr,
        http = %http_addr,
        udp = %format!("{}-{}", config.udp_ports.first, config.udp_ports.last),
        "relay up"
    );
    info!(fingerprint = %cert.fingerprint, "tunnel certificate SHA-256 (hosts pin it)");
    Ok(Relay {
        tunnel: tunnel_addr,
        minecraft: minecraft_addr,
        http: http_addr,
        fingerprint: cert.fingerprint,
        shares,
        endpoint,
        tasks,
    })
}

impl Relay {
    /// Tells every host the relay is going away (they reconnect) and stops listening.
    pub async fn shutdown(&self) {
        self.shares.close_all();
        for task in &self.tasks {
            task.abort();
        }
        self.endpoint.close(proto::close::SHUTDOWN.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }

    /// Closes a share's host connection as if the network had dropped it (tests).
    #[doc(hidden)]
    pub fn drop_host(&self, code: &str) -> bool {
        self.shares.kick(code)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.endpoint.close(proto::close::SHUTDOWN.into(), b"shutdown");
    }
}

/// Writes to a guest; false when it's gone or hasn't taken the bytes within `WRITE_TIMEOUT`.
async fn write_guest<W: AsyncWrite + Unpin>(guest: &mut W, bytes: &[u8]) -> bool {
    matches!(tokio::time::timeout(WRITE_TIMEOUT, guest.write_all(bytes)).await, Ok(Ok(())))
}

/// The tunnel certificate's SHA-256, made first when there isn't one yet.
pub fn fingerprint(config: &Config) -> Result<String, Error> {
    Ok(cert::load_or_create(config)?.fingerprint)
}

/// A new random token for `tokens` (48 hex digits).
pub fn new_token() -> String {
    let mut bytes = [0u8; 24];
    random(&mut bytes);
    proto::hex(&bytes)
}

fn random(buf: &mut [u8]) {
    crypto().secure_random.fill(buf).expect("no secure random source");
}

/// rustls' *ring* provider (deprecated for its lack of post-quantum key exchange, which this doesn't need).
#[allow(deprecated)]
fn crypto() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The code of the share an address names (a handshake's, or a `Host` without its port): `<label>.<domain>`, the
/// code being what follows the label's last `-`.
fn share_code(address: &str, domain: &str) -> Option<String> {
    let address = address.split('\0').next().unwrap_or_default();
    let address = address.strip_suffix('.').unwrap_or(address).to_ascii_lowercase();
    let label = address.strip_suffix(domain)?.strip_suffix('.')?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    let code = label.rsplit('-').next()?;
    proto::valid_code(code).then(|| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::share_code;

    #[test]
    fn addresses_name_shares() {
        let d = "dev.example.com";
        assert_eq!(share_code("k7f3q9x2mp.dev.example.com", d).as_deref(), Some("k7f3q9x2mp"));
        assert_eq!(share_code("Lobby-K7F3Q9X2MP.Dev.Example.Com.\0FML3\0", d).as_deref(), Some("k7f3q9x2mp"));
        assert_eq!(share_code("a-b-k7f3q9x2mp.dev.example.com", d).as_deref(), Some("k7f3q9x2mp"));
        assert_eq!(share_code("x.k7f3q9x2mp.dev.example.com", d), None);
        assert_eq!(share_code("k7f3q9x2mp.example.com", d), None);
        assert_eq!(share_code("k7f3q9x2mpdev.example.com", d), None);
        assert_eq!(share_code("dev.example.com", d), None);
        assert_eq!(share_code("k7f3q9x2m1.dev.example.com", d), None);
    }
}
