//! Wire format shared by the relay and its client (docs/protocol.md §2): control messages, frames, datagrams.

use std::{collections::BTreeMap, io, net::SocketAddr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ALPN: &[u8] = b"qore-relay/1";
pub const VERSION: u32 = 1;
pub const MAX_FRAME: usize = 64 * 1024;
pub const CODE_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
pub const CODE_LEN: usize = 10;
/// Most UDP or HTTP targets one share declares.
pub const MAX_TARGETS: usize = 16;
/// Most UDP flows (guest addresses) one target has at once.
pub const MAX_FLOWS: usize = 256;
/// `u8 target` + `u32 flow`.
pub const DATAGRAM_HEADER: usize = 5;

/// Application codes the relay closes a host's connection with.
pub mod close {
    /// After the host's `stop`.
    pub const STOPPED: u32 = 0;
    /// After an `error` message.
    pub const ERROR: u32 = 1;
    /// Another connection with the same token took the share back.
    pub const REPLACED: u32 = 2;
    /// The relay is going away: reconnect.
    pub const SHUTDOWN: u32 = 3;
}

/// Reset code of a guest stream the host refuses (unknown target, local server down).
pub const REFUSED: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Minecraft,
    Http,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestState {
    Open,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadToken,
    TooManyShares,
    BadRequest,
    Version,
    #[serde(other)]
    Other,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadToken => "bad_token",
            ErrorCode::TooManyShares => "too_many_shares",
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::Version => "version",
            ErrorCode::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Hello {
        version: u32,
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<String>,
        #[serde(default)]
        udp: Vec<String>,
        #[serde(default)]
        http: Vec<String>,
    },
    Ready {
        code: String,
        host: String,
        domain: String,
        minecraft_port: u16,
        udp: BTreeMap<String, u16>,
        http_base: String,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    Guest {
        id: u64,
        kind: Kind,
        peer: SocketAddr,
        state: GuestState,
    },
    Stop,
    /// First frame of a guest stream.
    Open {
        id: u64,
        kind: Kind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        peer: SocketAddr,
    },
    #[serde(other)]
    Unknown,
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, message: &Message) -> io::Result<()> {
    let body = serde_json::to_vec(message)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf).await
}

/// The next frame, or `None` when the stream ends cleanly between frames. Not cancel safe.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Message>> {
    let mut len = [0u8; 4];
    if r.read(&mut len[..1]).await? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[1..]).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(serde_json::from_slice(&body)?))
}

pub fn datagram(target: u8, flow: u32, payload: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(DATAGRAM_HEADER + payload.len());
    d.push(target);
    d.extend_from_slice(&flow.to_be_bytes());
    d.extend_from_slice(payload);
    d
}

pub fn parse_datagram(d: &[u8]) -> Option<(u8, u32, &[u8])> {
    if d.len() < DATAGRAM_HEADER {
        return None;
    }
    Some((d[0], u32::from_be_bytes([d[1], d[2], d[3], d[4]]), &d[DATAGRAM_HEADER..]))
}

/// `[a-z0-9-]{1,32}`
pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_code(code: &str) -> bool {
    code.len() == CODE_LEN && code.bytes().all(|b| CODE_ALPHABET.contains(&b))
}

/// SHA-256 of a certificate (DER), as lowercase hex.
pub fn fingerprint(der: &[u8]) -> String {
    hex(Sha256::digest(der).as_slice())
}

/// A fingerprint as hosts write it: hex, any case, `:` or spaces allowed.
pub fn parse_fingerprint(s: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = s.bytes().filter(|b| *b != b':' && !b.is_ascii_whitespace()).collect();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in digits.chunks(2).enumerate() {
        let pair = std::str::from_utf8(pair).ok()?;
        out[i] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_match_the_doc() {
        let hello: Message = serde_json::from_str(
            r#"{"type": "hello", "version": 1, "token": "t", "resume": "k7f3q9x2mp", "udp": ["voice"], "http": ["7269", "7270"]}"#,
        )
        .unwrap();
        assert!(matches!(hello, Message::Hello { ref resume, .. } if resume.as_deref() == Some("k7f3q9x2mp")));
        let guest = Message::Guest {
            id: 12,
            kind: Kind::Udp,
            peer: "203.0.113.5:51234".parse().unwrap(),
            state: GuestState::Open,
        };
        assert_eq!(
            serde_json::to_string(&guest).unwrap(),
            r#"{"type":"guest","id":12,"kind":"udp","peer":"203.0.113.5:51234","state":"open"}"#
        );
        let unknown: Message = serde_json::from_str(r#"{"type": "later", "x": 1}"#).unwrap();
        assert_eq!(unknown, Message::Unknown);
        let error: Message = serde_json::from_str(r#"{"type": "error", "code": "new_one", "message": ""}"#).unwrap();
        assert!(matches!(error, Message::Error { code: ErrorCode::Other, .. }));
    }

    #[test]
    fn fingerprints_parse() {
        let f = fingerprint(b"cert");
        assert_eq!(parse_fingerprint(&f).map(|b| hex(&b)), Some(f.clone()));
        let colons: Vec<String> = f.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).to_uppercase()).collect();
        assert_eq!(parse_fingerprint(&colons.join(":")).map(|b| hex(&b)), Some(f));
        assert!(parse_fingerprint("abc").is_none());
    }

    #[test]
    fn datagrams_round_trip() {
        let d = datagram(2, 0x01020304, b"hi");
        assert_eq!(parse_datagram(&d), Some((2, 0x01020304, &b"hi"[..])));
        assert_eq!(parse_datagram(&d[..4]), None);
    }
}
