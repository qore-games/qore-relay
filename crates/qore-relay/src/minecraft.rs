//! Guests' Minecraft connections (docs/protocol.md §1.1).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use qore_relay_proto::{self as proto, Kind, Message};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tracing::{debug, warn};

use crate::{
    limits::{Gate, Pass},
    shares::{GuestEvents, Shares},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_ADDRESS: usize = 255;
/// id, protocol, address, port, intent.
const MAX_PACKET: usize = 1 + 5 + 2 + MAX_ADDRESS + 2 + 5;

pub(crate) async fn serve(listener: TcpListener, shares: Arc<Shares>, gate: Arc<Gate>) {
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                // Past the caps: closed at once, like anything else that isn't a guest of a live share.
                if let Some(pass) = gate.enter(peer.ip()) {
                    tokio::spawn(guest(tcp, peer, shares.clone(), pass));
                }
            }
            Err(e) => {
                warn!(%e, "minecraft listener");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn guest(mut tcp: TcpStream, peer: SocketAddr, shares: Arc<Shares>, _pass: Pass) {
    // Anything but a handshake to a live share is dropped without a byte.
    let Ok(Some((read, address))) = timeout(HANDSHAKE_TIMEOUT, read_handshake(&mut tcp)).await else { return };
    let Some(code) = crate::share_code(&address, &shares.settings.domain) else { return };
    let Some((share, link)) = shares.live(&code) else { return };
    let id = share.next_id();
    let Ok(Ok((mut send, recv))) = timeout(crate::OPEN_TIMEOUT, link.conn.open_bi()).await else { return };
    let open = Message::Open { id, kind: Kind::Minecraft, target: None, peer };
    if proto::write_frame(&mut send, &open).await.is_err() || send.write_all(&read).await.is_err() {
        return;
    }
    let _ = tcp.set_nodelay(true);
    let _events = GuestEvents::open(&link, id, Kind::Minecraft, peer);
    debug!(code, id, "minecraft guest");
    pipe(tcp, send, recv).await;
}

/// Pipes a guest and its stream both ways. A guest that closes its side still gets what the host sends until the host
/// closes; one that stops taking bytes for `WRITE_TIMEOUT`, or the host closing, ends it all.
async fn pipe(mut tcp: TcpStream, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let (mut from_guest, mut to_guest) = tcp.split();
    let up = async {
        let mut buf = vec![0u8; crate::BUF];
        loop {
            match from_guest.read(&mut buf).await {
                Ok(0) => return send.finish().is_ok(),
                Ok(n) if send.write_all(&buf[..n]).await.is_ok() => {}
                _ => return false,
            }
        }
    };
    let down = async {
        let mut buf = vec![0u8; crate::BUF];
        while let Ok(Some(n)) = recv.read(&mut buf).await {
            if !crate::write_guest(&mut to_guest, &buf[..n]).await {
                return;
            }
        }
        let _ = to_guest.shutdown().await;
    };
    tokio::pin!(up, down);
    tokio::select! {
        closed_cleanly = &mut up => if closed_cleanly { down.await },
        () = &mut down => {}
    }
}

/// Reads until the first packet, the handshake, is complete: everything read so far (the handshake and whatever
/// followed it) and the handshake's address.
async fn read_handshake(tcp: &mut TcpStream) -> Option<(Vec<u8>, String)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        match parse_handshake(&buf) {
            Parsed::Done(address) => return Some((buf, address)),
            Parsed::Bad => return None,
            Parsed::Need => {}
        }
        let n = tcp.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[derive(Debug, PartialEq)]
enum Parsed {
    Need,
    Bad,
    Done(String),
}

fn parse_handshake(buf: &[u8]) -> Parsed {
    if buf.first() == Some(&0xFE) {
        return Parsed::Bad;
    }
    let (len, start) = match varint(buf, 0) {
        Err(()) => return Parsed::Bad,
        Ok(None) => return Parsed::Need,
        Ok(Some(v)) => v,
    };
    if len < 1 || len as usize > MAX_PACKET {
        return Parsed::Bad;
    }
    let end = start + len as usize;
    if buf.len() < end {
        return Parsed::Need;
    }
    match handshake_address(&buf[start..end]) {
        Some(address) => Parsed::Done(address),
        None => Parsed::Bad,
    }
}

/// A whole handshake packet (without its length): its address.
fn handshake_address(p: &[u8]) -> Option<String> {
    let (id, at) = varint(p, 0).ok()??;
    if id != 0 {
        return None;
    }
    let (_protocol, at) = varint(p, at).ok()??;
    let (len, at) = varint(p, at).ok()??;
    let len = usize::try_from(len).ok().filter(|len| *len <= MAX_ADDRESS)?;
    let address = std::str::from_utf8(p.get(at..at + len)?).ok()?;
    let at = at + len + 2;
    if at > p.len() {
        return None;
    }
    let (_intent, at) = varint(p, at).ok()??;
    (at == p.len()).then(|| address.to_string())
}

/// A VarInt at `pos`: its value and where it ends; `Ok(None)` when it isn't all there yet.
fn varint(buf: &[u8], mut pos: usize) -> Result<Option<(i32, usize)>, ()> {
    let mut value = 0u32;
    for i in 0..5 {
        let Some(&b) = buf.get(pos) else { return Ok(None) };
        pos += 1;
        value |= ((b & 0x7f) as u32) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((value as i32, pos)));
        }
    }
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn handshakes() {
        let h = handshake("k7f3q9x2mp.dev.example.com");
        assert_eq!(parse_handshake(&h), Parsed::Done("k7f3q9x2mp.dev.example.com".into()));
        assert_eq!(parse_handshake(&h[..h.len() - 1]), Parsed::Need);
        let mut more = h.clone();
        more.extend_from_slice(b"login start");
        assert!(matches!(parse_handshake(&more), Parsed::Done(_)));
        assert_eq!(parse_handshake(&[0xFE, 0x01]), Parsed::Bad);
        assert_eq!(parse_handshake(&handshake(&"a".repeat(256))), Parsed::Bad);
        assert_eq!(parse_handshake(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x01]), Parsed::Bad);
        let mut wrong_id = h.clone();
        wrong_id[1] = 1;
        assert_eq!(parse_handshake(&wrong_id), Parsed::Bad);
    }
}
