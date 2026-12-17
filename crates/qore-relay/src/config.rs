//! `relay.toml` and its `QORE_RELAY_<KEY>` overrides (docs/protocol.md §1).

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::Deserialize;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub domain: String,
    #[serde(default = "default_tunnel")]
    pub tunnel: SocketAddr,
    #[serde(default = "default_minecraft")]
    pub minecraft: SocketAddr,
    #[serde(default = "default_http")]
    pub http: SocketAddr,
    #[serde(default = "default_udp_ports")]
    pub udp_ports: PortRange,
    pub public_minecraft_port: Option<u16>,
    pub public_http_port: Option<u16>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_cache_max_mb")]
    pub cache_max_mb: u64,
    #[serde(default)]
    pub tokens: Vec<Token>,
    #[serde(default = "default_resume_s")]
    pub resume_s: u64,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_max_connections_per_ip")]
    pub max_connections_per_ip: usize,
}

/// Tokens are this long at least (`qore-relay token` makes 48 hex digits).
const MIN_TOKEN_LEN: usize = 32;
/// relay.example.toml's token, refused when it's left in.
const PLACEHOLDER_TOKEN: &str = "replace-with-the-output-of-qore-relay-token";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub name: String,
    pub token: String,
    #[serde(default = "default_max_shares")]
    pub max_shares: usize,
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token").field("name", &self.name).field("max_shares", &self.max_shares).finish()
    }
}

/// `24500-24599`, or one port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "PortsValue")]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortsValue {
    Text(String),
    Port(u16),
}

impl TryFrom<PortsValue> for PortRange {
    type Error = String;

    fn try_from(value: PortsValue) -> Result<Self, String> {
        match value {
            PortsValue::Text(text) => text.parse(),
            PortsValue::Port(port) => Ok(PortRange { first: port, last: port }),
        }
    }
}

impl FromStr for PortRange {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("bad port range `{s}` (expected first-last)");
        let (first, last) = s.split_once('-').unwrap_or((s, s));
        let first: u16 = first.trim().parse().map_err(|_| bad())?;
        let last: u16 = last.trim().parse().map_err(|_| bad())?;
        if first == 0 || first > last {
            return Err(bad());
        }
        Ok(PortRange { first, last })
    }
}

fn default_tunnel() -> SocketAddr {
    "0.0.0.0:4433".parse().unwrap()
}

fn default_minecraft() -> SocketAddr {
    "0.0.0.0:25565".parse().unwrap()
}

fn default_http() -> SocketAddr {
    "0.0.0.0:80".parse().unwrap()
}

fn default_udp_ports() -> PortRange {
    PortRange { first: 24500, last: 24599 }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

fn default_cache_max_mb() -> u64 {
    4096
}

fn default_resume_s() -> u64 {
    300
}

fn default_max_shares() -> usize {
    2
}

fn default_max_connections() -> usize {
    4096
}

fn default_max_connections_per_ip() -> usize {
    64
}

enum KeyKind {
    Text,
    Number,
    Tokens,
}

const KEYS: &[(&str, KeyKind)] = &[
    ("domain", KeyKind::Text),
    ("tunnel", KeyKind::Text),
    ("minecraft", KeyKind::Text),
    ("http", KeyKind::Text),
    ("udp_ports", KeyKind::Text),
    ("public_minecraft_port", KeyKind::Number),
    ("public_http_port", KeyKind::Number),
    ("cert", KeyKind::Text),
    ("key", KeyKind::Text),
    ("data_dir", KeyKind::Text),
    ("cache_max_mb", KeyKind::Number),
    ("tokens", KeyKind::Tokens),
    ("resume_s", KeyKind::Number),
    ("max_connections", KeyKind::Number),
    ("max_connections_per_ip", KeyKind::Number),
];

impl Config {
    /// The file at `path` (it must exist), else `./relay.toml` when there is one, then the environment over it.
    pub fn load(path: Option<&Path>) -> Result<Config, Error> {
        let mut table = match path {
            Some(path) => read(path)?,
            None if Path::new("relay.toml").exists() => read(Path::new("relay.toml"))?,
            None => toml::Table::new(),
        };
        for (key, kind) in KEYS {
            let var = format!("QORE_RELAY_{}", key.to_uppercase());
            if let Ok(value) = std::env::var(&var) {
                table.insert(key.to_string(), env_value(kind, &value).map_err(|e| format!("{var}: {e}"))?);
            }
        }
        Config::from_table(table)
    }

    /// A `relay.toml`'s text, without the environment.
    pub fn parse(text: &str) -> Result<Config, Error> {
        Config::from_table(toml::from_str(text)?)
    }

    fn from_table(table: toml::Table) -> Result<Config, Error> {
        let mut config: Config = toml::Value::Table(table).try_into()?;
        config.check()?;
        Ok(config)
    }

    fn check(&mut self) -> Result<(), Error> {
        let domain = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || domain.contains(['/', ':', '*', ' ']) || domain.starts_with('.') {
            return Err(format!("bad domain `{}`", self.domain).into());
        }
        self.domain = domain;
        if self.tokens.is_empty() {
            return Err("no tokens: nobody could share (see README, Tokens)".into());
        }
        for (i, token) in self.tokens.iter().enumerate() {
            if token.name.is_empty() {
                return Err("a token has no name".into());
            }
            if token.token == PLACEHOLDER_TOKEN {
                return Err(format!("token `{}` is the example's placeholder: `qore-relay token` makes one", token.name).into());
            }
            if token.token.len() < MIN_TOKEN_LEN {
                return Err(format!("token `{}` is shorter than {MIN_TOKEN_LEN} characters", token.name).into());
            }
            if self.tokens[..i].iter().any(|t| t.name == token.name || t.token == token.token) {
                return Err(format!("token `{}` is listed twice", token.name).into());
            }
        }
        if self.cert.is_some() != self.key.is_some() {
            return Err("`cert` and `key` go together".into());
        }
        if self.max_connections == 0 || self.max_connections_per_ip == 0 {
            return Err("`max_connections` and `max_connections_per_ip` must be above 0".into());
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<toml::Table, Error> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn env_value(kind: &KeyKind, value: &str) -> Result<toml::Value, Error> {
    Ok(match kind {
        KeyKind::Text => toml::Value::String(value.to_string()),
        KeyKind::Number => toml::Value::Integer(value.trim().parse()?),
        // TOML (`[{name = "a", token = "…"}]`) or `name:token[:max_shares]`, comma separated.
        KeyKind::Tokens if value.trim_start().starts_with('[') => {
            let mut table: toml::Table = toml::from_str(&format!("tokens = {value}"))?;
            table.remove("tokens").unwrap()
        }
        KeyKind::Tokens => {
            let mut tokens = Vec::new();
            for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let mut parts = item.splitn(3, ':');
                let (Some(name), Some(token)) = (parts.next(), parts.next()) else {
                    return Err("expected name:token[:max_shares]".into());
                };
                let mut entry = toml::Table::new();
                entry.insert("name".into(), toml::Value::String(name.into()));
                entry.insert("token".into(), toml::Value::String(token.into()));
                if let Some(max) = parts.next() {
                    entry.insert("max_shares".into(), toml::Value::Integer(max.parse()?));
                }
                tokens.push(toml::Value::Table(entry));
            }
            toml::Value::Array(tokens)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_needs_a_real_token() {
        let example = include_str!("../../../relay.example.toml");
        assert!(Config::parse(example).unwrap_err().to_string().contains("no tokens"));
        let with = |token: &str| Config::parse(&format!("{example}\n[[tokens]]\nname = \"dev\"\ntoken = \"{token}\"\n"));
        assert!(with(PLACEHOLDER_TOKEN).unwrap_err().to_string().contains("placeholder"));
        assert!(with(&"a".repeat(MIN_TOKEN_LEN - 1)).unwrap_err().to_string().contains("shorter"));
        let config = with(&"a".repeat(48)).unwrap();
        assert_eq!(config.domain, "relay.example.com");
        assert_eq!(config.udp_ports, PortRange { first: 24500, last: 24599 });
        assert_eq!((config.max_connections, config.max_connections_per_ip), (4096, 64));
        assert_eq!(config.tokens[0].max_shares, 2);
    }

    #[test]
    fn tokens_from_the_environment() {
        let short = env_value(
            &KeyKind::Tokens,
            "dev:0123456789abcdef0123456789abcdef:3, ci:fedcba9876543210fedcba9876543210",
        )
        .unwrap();
        let toml = env_value(&KeyKind::Tokens, r#"[{name = "dev", token = "0123456789abcdef0123456789abcdef", max_shares = 3}]"#);
        let mut table = toml::Table::new();
        table.insert("domain".into(), "dev.example.com.".into());
        table.insert("tokens".into(), short);
        let config = Config::from_table(table).unwrap();
        assert_eq!(config.domain, "dev.example.com");
        assert_eq!(config.tokens.len(), 2);
        assert_eq!(config.tokens[0].max_shares, 3);
        assert!(toml.unwrap().as_array().is_some());
    }
}
