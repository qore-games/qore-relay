# Qore Relay: protocol and behaviour

A relay lets a machine that can't take incoming connections (behind a VPN, NAT or CGNAT) share its local game servers
for a while. The sharing machine (the **host**) connects out to a public **relay**; players (**guests**) connect to the
relay with an address made for that share, and the relay hands their connections to the host through that one
outgoing connection. Guests only ever see the relay's address, never the host's.

A share lives while the host keeps it on. Each share gets a new random **code**: `k7f3q9x2mp.<domain>` reaches it,
and so does `<prefix>-k7f3q9x2mp.<domain>` (the prefix is passed on to the host's server untouched: what it means is the
server's business, e.g. which game to join). Turning a share off and on again gives a new code, so old addresses die.

Nothing here authenticates guests: whoever knows a share's address reaches the host's server. The relay only
authenticates hosts (a token), so strangers can't share their own servers under its domain.

## 1. Relay

One process, one public IP, a domain `D` whose wildcard record `*.D` points at it (DNS only: no HTTP proxy in front,
Minecraft and UDP must reach the relay as they are).

Config (`relay.toml`, every key also from the environment as `QORE_RELAY_<KEY>`):

| Key | Default | What |
|---|---|---|
| `domain` | (required) | `D` |
| `tunnel` | `0.0.0.0:4433` | QUIC (UDP) listener hosts connect to |
| `minecraft` | `0.0.0.0:25565` | TCP listener for guests' Minecraft connections |
| `http` | `0.0.0.0:80` | TCP listener for guests' HTTP downloads (resource packs) |
| `udp_ports` | `24500-24599` | Range the relay gives shares their UDP ports from (bound on the `minecraft` listener's address) |
| `public_minecraft_port` / `public_http_port` | the listeners' ports | What hosts are told (behind a port mapping) |
| `cert`, `key` | (self-signed) | The tunnel's TLS certificate. Without them the relay makes a self-signed one at first start, keeps it in `data_dir`, and logs its SHA-256 fingerprint for hosts to pin |
| `data_dir` | `./data` | Certificate, cache |
| `cache_max_mb` | `4096` | HTTP cache size (least recently used files go first; `0` turns it off) |
| `tokens` | (required) | `[{name, token, max_shares = 2}]`: who may share. Tokens are 32 characters or more (relay.example.toml's placeholder is refused). From the environment: a TOML array, or `name:token[:max_shares]` items separated by commas |
| `resume_s` | `300` | How long a dropped share's code stays reserved for its host to take back |
| `max_connections` / `max_connections_per_ip` | `4096` / `64` | Guests' TCP connections (Minecraft and HTTP together) open at once, in all and per address (an IPv6 /64 counting as one address): further ones are closed at once, without a byte |

A guest that takes no bytes for 60 s while the relay writes to it (Minecraft or HTTP) is dropped.

### 1.1 Minecraft (TCP)

The relay reads the guest's first packet, the handshake: `VarInt length`, `VarInt id = 0x00`, `VarInt protocol`,
`String address` (VarInt length + UTF-8, ≤ 255 bytes), `u16 port`, `VarInt intent`. It takes `address` up to its first
`\0` (Forge-style suffixes), drops a trailing `.`, lowercases it, and matches `<label>.D`: the share's code is the part
of `<label>` after its last `-` (or the whole label). A legacy ping (first byte `0xFE`), a malformed handshake, a
handshake not complete within 5 s, or an address that is no live share: the relay closes the connection at once,
without answering anything (scanners learn nothing). Otherwise it opens a guest stream to the host (§2.3) of kind
`minecraft` and writes everything it has read so far into it unchanged (the handshake with the address the guest typed),
then pipes both ways. A guest closing its side still gets what the host sends until the host closes; the host closing
its side ends the connection.

### 1.2 UDP

A share declares named UDP targets (`voice`); the relay binds one free port from `udp_ports` per target for that share
and tells the host. Each guest address (`ip:port`) sending to that port is a **flow**: its datagrams go to the host as
QUIC datagrams (§2.4) and the host's replies come back from that port to that address. Only the guest's datagrams keep
a flow: one whose guest sent nothing for 60 s is forgotten, 10 s while the host has never answered it (scans, spoofed
addresses). A target has at most 256 flows at once, and 16 from one address (`ip`, an IPv6 /64): datagrams starting
further flows are dropped (a flood from spoofed addresses can't make the host open a socket per address, nor one
machine take every flow of a target). While a dropped share waits for its host, datagrams are dropped and its flows
forgotten. The ports are released when the share ends (after `resume_s` for a dropped one). The ports don't depend on
the share's code: anyone scanning the range reaches its targets.

### 1.3 HTTP

HTTP/1.1 `GET` and `HEAD` on the `http` listener, `Host: <code>.D` (a prefixed label works too), path
`/<target>/<rest>`, where `<target>` is one of the share's HTTP target names. Anything else: `404`, no body. The
relay opens a guest stream of kind `http` naming the target and sends the request as
`<GET|HEAD> /<rest>[?query] HTTP/1.1` with `Host: localhost` and `Connection: close` (the guest's other headers
follow, but hop-by-hop ones: `Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`,
`Content-Length`, `Expect`, and those telling where a request came from: `Forwarded`, `X-Forwarded-*`, `X-Real-IP`),
then `Forwarded: for=<guest ip>` and `X-Forwarded-For: <guest ip>` (the host's server sees every guest come from its
loopback), then pipes the response back as is and closes. When the host can't be reached (no stream, nothing
answered, nothing for 30 s), the guest gets `502`, no body. A request head is 16 KiB at most, read within 10 s, with no
bare CR or LF in its lines, a method and header names that are HTTP tokens and no control characters in header values
but tabs; anything else is closed without an answer.

When the query has `sha1=<40 hex digits>`, the response is cacheable by content: the relay serves it from its cache
when it holds a file with that SHA-1, else downloads it through the host into a temporary file that the guest reads as
it fills, and keeps it only if its SHA-1 matches (a `200` response only). So a host uploads each version of a file
once, however many guests download it. In detail:

- The request to the host leaves out `Range`, `If-*` and `Accept-Encoding`, so the host answers with the whole file.
- Only a `200` with a `Content-Length`, no `Transfer-Encoding` and no `Content-Encoding` (or `identity`), no bigger
  than the cache, is written to the cache; anything else is piped back as is and not kept. The cache holds room for a
  download before it starts (evicting what it must); when downloads under way hold it all already, the response is
  piped and not kept.
- A download is one share's file: guests asking the same share for the same path and SHA-1 read the download under
  way (one fetch through the host), each at its own pace; if it turns out not cacheable they fetch on their own, if it
  fails they're cut short. The same SHA-1 asked of another share or path is another download: its bytes are only
  checked once whole, too late for guests reading along.
- A download stops (and isn't kept) once no guest reads it any more, or when the host sends nothing for 30 s.
- At most 4 downloads per share and 32 in all are under way; further guests are piped from the host without caching.
- Files come as `200` with their `Content-Length` and the host's `Content-Type` (`application/octet-stream` once in
  the cache); `HEAD` gets the head alone. A `HEAD` the cache can't answer goes to the host and isn't cached.

## 2. Tunnel (host ↔ relay)

QUIC, ALPN `qore-relay/1`, TLS 1.3, keep-alive every 10 s, idle timeout 30 s. The relay asks a client whose address
it hasn't validated to retry (a QUIC Retry, one more round trip), and holds at most 256 connections waiting for their
`hello`, refusing more. The relay accepts one bidirectional stream from the host (the control stream) and no
unidirectional ones; the host accepts up to 1024 concurrent guest streams. The host checks the relay's certificate against the pinned SHA-256 fingerprint when it has one (the
handshake's signature is still checked against that certificate's key), else against the system's roots for the
tunnel's host name.

Messages on the control stream are frames: `u32` big-endian length, then that many bytes of JSON (UTF-8), ≤ 64 KiB.

### 2.1 Control stream

The host opens the first bidirectional stream and sends `hello`:

```json
{"type": "hello", "version": 1, "token": "…", "resume": "k7f3q9x2mp",
 "udp": ["voice"], "http": ["packs", "maps"]}
```

`resume` (optional) asks for the code of a share this token dropped less than `resume_s` ago; a new code otherwise.
A share of this token still live under that code (its old connection not timed out yet, e.g. after the host's network
changed) is taken over too: its old connection is closed with `replaced` (below). The `udp` targets it had keep their
ports. Target names are `[a-z0-9-]{1,32}`, at most 16 of each kind, each listed once. `hello` must come within 10 s
of the connection. The relay answers `ready` or `error` (then closes the connection):

```json
{"type": "ready", "code": "k7f3q9x2mp", "host": "k7f3q9x2mp.relay.example.com", "domain": "relay.example.com",
 "minecraft_port": 25565, "udp": {"voice": 24517}, "http_base": "http://k7f3q9x2mp.relay.example.com"}
{"type": "error", "code": "bad_token" | "too_many_shares" | "bad_request" | "version", "message": "…"}
```

`http_base` carries the port when it isn't 80. `too_many_shares`: the token already has `max_shares` live shares, or
the relay has no free UDP port; a share of the token waiting for its host (dropped, reserved) gives way to a new one
instead of counting. Then, relay → host, at any time:

```json
{"type": "guest", "id": 12, "kind": "minecraft" | "http" | "udp", "peer": "203.0.113.5:51234", "state": "open" | "closed"}
```

Guest ids are per share, one counter for guest streams and flows: a `udp` guest's id is its flow id (§2.4). A
`minecraft` or `http` guest is open while its guest stream is (cache hits open none); a `udp` one until its flow is
forgotten. The relay keeps up to 4096 of these for a host that doesn't read its control stream, and drops the rest.
Messages of an unknown `type` are ignored, either way.

Host → relay `{"type": "stop"}` ends the share for good (its code is not kept); a lost connection keeps it for
`resume_s`. A host losing the relay reconnects with backoff (1 s doubling to 30 s, back to 1 s after a connection that
got `ready`) and `resume` set to its code.

The relay closes a host's connection with these application codes:

| Code | Reason | When | The host |
|---|---|---|---|
| 0 | `stopped` | After the host's `stop` | Done |
| 1 | the error's code | After an `error` (or a control stream closed without `stop`) | Gives up after an `error`, else reconnects |
| 2 | `replaced` | Another connection of the token took the share back | Gives up (no tug of war) |
| 3 | `shutdown` | The relay is going away | Reconnects |

### 2.2 Codes

10 characters from `abcdefghjkmnpqrstuvwxyz23456789` (no `0 o 1 l i`), from a secure random source; unique among live
and reserved shares.

### 2.3 Guest streams

For each guest TCP connection the relay opens a bidirectional stream to the host and writes one frame:

```json
{"type": "open", "id": 12, "kind": "minecraft" | "http", "target": "packs", "peer": "203.0.113.5:51234"}
```

(`target` for `http` only), then raw bytes both ways. The host connects to the local address it has for that kind and
target (refusing targets it didn't declare, and kinds other than `minecraft` and `http`, by resetting the stream with
code 1) and pipes; either side closing its end closes the other.

### 2.4 Datagrams

QUIC datagrams carry UDP: `u8 target` (index in `hello.udp`), `u32` big-endian flow id (the relay's, one per guest
address), then the payload. The host keeps one local UDP socket per flow, connected to the target's local address, and
sends what it receives on it back with the same header. The relay forgets flows as §1.2 says (and tells the host with
a `closed` guest); the host closes a flow idle both ways for 60 s. Each side keeps at most 256 flows per target. A
datagram too big for the path is dropped.

## 3. Client library (`qore-relay-client`)

What a host embeds: `Share::start(ShareConfig)` connects in the background,
reconnects with the same code after a drop, and reports through `status()` (a `watch` channel); `guests()` lists the
open guest connections; `stop()` ends the share (dropping the `Share` does too, without waiting). Its local targets must
be loopback addresses (it refuses others), so a share can't be turned into a way into the host's network. A refusal
(`error`, `replaced`) or a bad config ends in `Failed`; anything else (relay unreachable, a certificate that isn't the
pinned one, a lost connection) keeps retrying under `Reconnecting`.
