//! Hosts' QUIC connections: hello, the control stream, datagrams (docs/protocol.md §2).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qore_relay_proto::{self as proto, ErrorCode, Message, close};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use tracing::{debug, info};

use crate::{
    Error,
    cert::TunnelCert,
    shares::{Admitted, Hello, Link, Share, Shares},
};

/// From a host's first packet to its `hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections waiting for their `hello` at once; further ones are refused.
const MAX_PENDING: usize = 256;
/// Guest events waiting for the host to read them.
const MAX_EVENTS: usize = 4096;

pub(crate) fn endpoint(addr: SocketAddr, cert: &TunnelCert) -> Result<quinn::Endpoint, Error> {
    let provider = Arc::new(crate::crypto());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert.chain.clone(), cert.key.clone_key())?;
    tls.alpn_protocols = vec![proto::ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
        .keep_alive_interval(Some(Duration::from_secs(10)))
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into());
    server.transport_config(Arc::new(transport));
    Ok(quinn::Endpoint::server(server, addr)?)
}

pub(crate) async fn serve(endpoint: quinn::Endpoint, shares: Arc<Shares>) {
    let pending = Arc::new(Semaphore::new(MAX_PENDING));
    while let Some(incoming) = endpoint.accept().await {
        // A client proves its address first (a QUIC retry): a spoofed one gets no connection.
        if !incoming.remote_address_validated() && incoming.may_retry() {
            let _ = incoming.retry();
            continue;
        }
        let Ok(waiting) = pending.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        tokio::spawn(host(shares.clone(), incoming, waiting));
    }
}

async fn host(shares: Arc<Shares>, incoming: quinn::Incoming, waiting: OwnedSemaphorePermit) {
    let peer = incoming.remote_address();
    let deadline = Instant::now() + HELLO_TIMEOUT;
    let Ok(Ok(conn)) = timeout_at(deadline, incoming).await else { return };
    let Ok(Ok((mut send, mut recv))) = timeout_at(deadline, conn.accept_bi()).await else {
        conn.close(close::ERROR.into(), b"no hello");
        return;
    };
    let hello = match timeout_at(deadline, proto::read_frame(&mut recv)).await {
        Ok(Ok(Some(Message::Hello { version, token, resume, udp, http }))) => Hello { version, token, resume, udp, http },
        _ => {
            debug!(%peer, "host refused: no hello");
            return refuse(&conn, send, ErrorCode::BadRequest, "expected hello").await;
        }
    };
    let (events, mut queue) = mpsc::channel(MAX_EVENTS);
    let Admitted { share, generation, ready, resumed } = match shares.admit(hello, Link { conn: conn.clone(), events }) {
        Ok(admitted) => admitted,
        Err((code, message)) => {
            // The host's address (never a guest's), for whoever watches for token guessing.
            info!(%peer, code = code.as_str(), message, "host refused");
            return refuse(&conn, send, code, &message).await;
        }
    };
    drop(waiting);
    info!(code = %share.code, token_name = %share.token_name, resumed, "share up");
    if proto::write_frame(&mut send, &ready).await.is_err() {
        shares.lost(&share, generation);
        return;
    }
    let writer = tokio::spawn(async move {
        while let Some(message) = queue.recv().await {
            if proto::write_frame(&mut send, &message).await.is_err() {
                break;
            }
        }
    });
    let datagrams = tokio::spawn(datagrams(share.clone(), conn.clone()));
    let stopped = loop {
        match proto::read_frame(&mut recv).await {
            Ok(Some(Message::Stop)) => break true,
            Ok(Some(_)) => {}
            _ => break false,
        }
    };
    writer.abort();
    datagrams.abort();
    if stopped {
        shares.end(&share, generation);
        conn.close(close::STOPPED.into(), b"stopped");
        info!(code = %share.code, "share stopped");
    } else if shares.lost(&share, generation) {
        conn.close(close::ERROR.into(), b"control stream closed");
        info!(code = %share.code, resume_s = shares.settings.resume.as_secs(), "share dropped, kept for its host");
    }
}

async fn refuse(conn: &quinn::Connection, mut send: quinn::SendStream, code: ErrorCode, message: &str) {
    let _ = proto::write_frame(&mut send, &Message::Error { code, message: message.to_string() }).await;
    let _ = send.finish();
    let _ = timeout(Duration::from_secs(3), send.stopped()).await;
    conn.close(close::ERROR.into(), code.as_str().as_bytes());
}

/// The host's replies to UDP flows.
async fn datagrams(share: Arc<Share>, conn: quinn::Connection) {
    while let Ok(d) = conn.read_datagram().await {
        let Some((index, flow, payload)) = proto::parse_datagram(&d) else { continue };
        if let Some(target) = share.udp_target(index) {
            target.reply(flow, payload).await;
        }
    }
}
