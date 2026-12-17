# Qore Relay

Let players join Minecraft servers running on a machine that can't accept incoming connections (behind NAT, CGNAT or a
VPN).

The machine running the servers (the **host**) connects out to a relay you run on a server with a public IP address.
Each time the host starts sharing, it gets a random address such as `k7f3q9x2mp.relay.example.com`. Players
(**guests**) join that address and the relay passes their connections to the host. Guests never see the host's address.

The relay carries:

- **Minecraft** (TCP). The host's server sees the address the guest typed. A prefix reaches the same share:
  `lobby-k7f3q9x2mp.relay.example.com` lands on the same server, which can read `lobby` and act on it or ignore it.
- **UDP**, for voice chat. Each UDP target of a share gets its own port on the relay.
- **HTTP**, for resource pack downloads: `http://k7f3q9x2mp.relay.example.com/<target>/…`. A request with
  `?sha1=<hash>` is cached on the relay, so the host uploads each file once however many guests download it.

Stopping a share and starting it again gives it a new address; the old one stops working.

This repository has the relay and a Rust library for hosts, `qore-relay-client` ([below](#using-the-client-library)),
but no ready-made host program. [docs/protocol.md](docs/protocol.md) describes the protocol in full.

## Running a relay

You need a machine with a public IP address, and a domain or subdomain for the relay. The examples use
`relay.example.com`.

### DNS

Point the domain and every name under it at the relay (A records, and AAAA records if it has IPv6):

```
relay.example.com.     A  203.0.113.10
*.relay.example.com.   A  203.0.113.10
```

Don't put an HTTP proxy or CDN in front of it (on Cloudflare, turn the proxy off). Minecraft and UDP traffic must reach
the relay directly.

### Ports

| Port | Protocol | Used by |
|---|---|---|
| 4433 | UDP | Hosts (QUIC) |
| 25565 | TCP | Guests joining a server |
| 80 | TCP | Guests downloading resource packs |
| 24500-24599 | UDP | Shares' UDP targets, one port per target |

Open them in the firewall. Each one can be changed in the config.

### Build and run

```sh
cargo build --release -p qore-relay
cp relay.example.toml relay.toml   # set `domain` and add a token (see Tokens)
./target/release/qore-relay        # reads ./relay.toml
```

`qore-relay --help` lists the commands: `run` (the default), `fingerprint` and `token`.

Logs go to stderr. `RUST_LOG` sets how much is logged (`info` by default, `qore_relay=debug` for more). The relay
doesn't log or store guests' IP addresses, though it passes them to the host (see [Security](#security)). It logs the
address of every host it refuses, so you can spot someone guessing tokens.

### Docker

```sh
docker build -t qore-relay .
docker run --rm qore-relay token   # prints a new token
docker run -d --name qore-relay --restart unless-stopped \
  -v qore-relay:/data \
  -e QORE_RELAY_DOMAIN=relay.example.com \
  -e QORE_RELAY_TOKENS=alice:<token> \
  -p 4433:4433/udp -p 25565:25565 -p 80:80 -p 24500-24599:24500-24599/udp \
  qore-relay
docker exec qore-relay /usr/local/bin/qore-relay fingerprint   # prints the fingerprint hosts pin
```

The container runs as a non-root user (uid 65532). It keeps its certificate and cache in `/data`, and reads
`/data/relay.toml` if there is one. If you mount a host directory on `/data`, uid 65532 must be able to write to it.

With Docker Compose, put this `compose.yaml` next to your clone of this repository, and the tokens in a `.env` file
beside it (`QORE_RELAY_TOKENS=alice:<token>`). Keep `.env` out of version control.

```yaml
services:
  relay:
    build: ./qore-relay
    restart: unless-stopped
    environment:
      QORE_RELAY_DOMAIN: relay.example.com
      QORE_RELAY_TOKENS: ${QORE_RELAY_TOKENS:?}
    volumes:
      - relay-data:/data
    ports:
      - "4433:4433/udp"
      - "25565:25565"
      - "80:80"
      - "24500-24599:24500-24599/udp"
volumes:
  relay-data:
```

On Linux, `--network host` (`network_mode: host` in Compose) saves Docker from starting a proxy for each port of the
UDP range. The container can't bind port 80 on the host's network, since it doesn't run as root: set another HTTP port
(`QORE_RELAY_HTTP=0.0.0.0:8080`). Hosts are told the port, and their download links include it.

## Configuration

The relay reads `relay.toml` in the current directory, or the file given with `--config <file>` or
`QORE_RELAY_CONFIG`. [relay.example.toml](relay.example.toml) has every key with a comment. Any key can also be set
as an environment variable, `QORE_RELAY_<KEY>`, which overrides the file.

| Key | Default | |
|---|---|---|
| `domain` | required | The relay's domain |
| `tunnel` | `0.0.0.0:4433` | Address hosts connect to (QUIC, UDP) |
| `minecraft` | `0.0.0.0:25565` | Address guests join (TCP). Shares' UDP ports open on the same IP |
| `http` | `0.0.0.0:80` | Address guests download from (TCP) |
| `udp_ports` | `24500-24599` | Range shares' UDP ports are taken from |
| `public_minecraft_port`, `public_http_port` | the ports above | Ports to give hosts when the relay is behind a port mapping |
| `cert`, `key` | self-signed | The tunnel's certificate and key (PEM files) |
| `data_dir` | `./data` | Where the certificate and the cache are kept |
| `cache_max_mb` | `4096` | Size of the download cache in MiB. The least recently used files go first; `0` turns it off |
| `tokens` | required | Who may share: `[[tokens]]` entries with `name`, `token` and `max_shares` (default 2) |
| `resume_s` | `300` | Seconds a dropped share keeps its address, waiting for its host to reconnect |
| `max_connections` | `4096` | Guest connections (Minecraft and HTTP) open at once. More are closed right away |
| `max_connections_per_ip` | `64` | The same, per guest IP address (an IPv6 /64 counts as one address) |

`QORE_RELAY_TOKENS` takes comma-separated `name:token[:max_shares]` items, or a TOML array
(`[{name = "alice", token = "…"}]`).

The default addresses are IPv4 only. On Linux, `[::]:<port>` listens on IPv4 and IPv6.

### Tokens

A token lets a host share through your relay. Make one for each person or machine:

```sh
qore-relay token
```

Add it to `tokens` with a name. The name shows in the logs; the token never does. The relay won't start without a
token, and refuses tokens shorter than 32 characters and the placeholder from `relay.example.toml`.

`max_shares` is how many shares a token can have running at once. Shares waiting for their host to reconnect don't
count: a new share takes their place when it needs to.

Hosts with the same token can take over each other's shares (that's how a host whose network changed gets its share
back), so don't give one token to several people.

### Certificate and fingerprint

Without `cert` and `key`, the relay makes a self-signed certificate the first time it starts, saves it in `data_dir`
(`cert.pem`, `key.pem`) and logs its SHA-256 fingerprint:

```
INFO qore_relay: tunnel certificate SHA-256 (hosts pin it) fingerprint=3f1c…
```

`qore-relay fingerprint` prints it too (making the certificate if there isn't one yet), and so does
`openssl x509 -in data/cert.pem -noout -fingerprint -sha256`. Give it to hosts: the client then accepts this
certificate and no other (hex, with or without colons). Keep `data_dir` when you upgrade or move the relay: a new
certificate has a new fingerprint, and every host would need it.

With a certificate from a public CA instead (`cert` and `key`, for example from Let's Encrypt for a name pointing at
the relay), hosts leave the fingerprint out and connect to that name. The client checks the certificate against the
system's trusted roots.

## Security

- **Guests aren't authenticated.** Anyone who knows a share's address reaches the host's server, as if it were open
  on the internet, so keep the server's own checks on (online mode, a whitelist). Addresses are random (10
  characters, about 49 bits) and change with every share, but once given out, an address isn't a secret.
- **Guests reach the host's servers from `127.0.0.1`.** Anything on them that trusts local connections (no login for
  localhost, an admin page, RCON on a shared port) trusts every guest. HTTP requests carry the guest's IP address in
  `Forwarded` and `X-Forwarded-For`, set by the relay; any the guest sent are removed.
- **The host sees guests' IP addresses**, in `guests()` and in HTTP requests, as a server on the internet would.
- **UDP ports don't need the share's address.** Anyone scanning the relay's UDP range reaches shares' UDP targets, so
  those must check who talks to them. One IP address (or IPv6 /64) can have at most 16 flows to a target, and a flow
  the host never answers is dropped after 10 s.
- Hosts need a token, so nobody else can share under your relay's domain.
- The client only lets guests reach the targets its host declared, and only on loopback addresses: a share can't be
  used to get into the host's network. The relay only sends UDP to addresses that sent to a share's port first.
- Connections to an address that isn't a live share, malformed handshakes and legacy pings are closed without a
  reply, so scanners learn nothing.
- Guest connections are capped (`max_connections`, `max_connections_per_ip`), and a guest that stops reading for 60 s
  is disconnected. At most 4 downloads per share (32 in all) are cached at once, the cache reserves room for each
  before it starts, and a download stops when no guest is reading it any more.
- The download cache is shared by every share and keyed by content: someone who knows a cached file's SHA-1 can
  download it through any live share's HTTP target.

## Using the client library

```rust
use qore_relay_client::{Share, ShareConfig, ShareStatus};

let share = Share::start(ShareConfig {
    relay: "relay.example.com:4433".into(),
    fingerprint: Some("3f1c…".into()),
    token: "…".into(),
    minecraft: "127.0.0.1:25565".parse()?,
    udp: [("voice".into(), "127.0.0.1:24454".parse()?)].into(),
    http: [("packs".into(), "127.0.0.1:8080".parse()?)].into(),
    resume: None,
});
let mut status = share.status();
while status.changed().await.is_ok() {
    if let ShareStatus::Ready(info) = &*status.borrow() {
        println!("join {}:{}", info.host, info.minecraft_port);
    }
}
```

The share reconnects with the same address after a drop. `guests()` lists the connected guests, and `stop()` ends the
share.

## Tests

```sh
cargo test --workspace
```

## License

Qore Relay is licensed under the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), whichever you
prefer. Anything you contribute is licensed under both.
