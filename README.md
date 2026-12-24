# CoreServer

CoreServer is the core server of a Tetronet network. Devices (modems, address machines) connect to it over
WebSocket and get an address, and it routes packets between them. Core servers also link to each other
over **ICSP** using authenticated I2P streams or encrypted TCP links, so packets can travel between networks.

Community: [t.me/TetronetCommunications](https://t.me/TetronetCommunications)

## Features

- **WebSocket server** (`ws://`, or `wss://` with its own TLS) on ASP.NET Core / Kestrel. TLS certificates
  reload on `SIGHUP` without dropping connections.
- **Address allocation**: the server has a fixed network address (for example `7`), and connected devices get
  addresses inside it (`7-850`).
- **Anti-spoofing**: a client can't send packets with someone else's source address, and packets arriving
  from other networks that claim to come from ours are dropped.
- **Links between core servers (ICSP)** with a routing table that updates itself. Routes appear and
  disappear as links go up and down (with split horizon), and the hop count (`max_hops`) is limited.
- **Encryption of the wires (CableEncryption v1.7)**: TCP links authenticate an ephemeral ECDH handshake
  with pre-shared keys. AES-256-GCM keys rotate independently in each direction. Small packets
  still get random padding and keep-alives go out at random intervals.
- **Overload protection**: each connection has a bounded send queue. When it's full, new packets are
  dropped (tail drop), packets that wait too long are dropped too, and connections that are stuck get
  disconnected. There's a hard limit on total queue memory and limits on clients, clients per IP, message
  size and registration time.
- **Built for a small VPS**: the code never blocks, buffers are pooled, small messages are sent in batches,
  and it runs comfortably on 1 CPU core. Native AOT is supported.
- **No logs by default**: debug logging is compiled out unless you turn it on yourself.

## Protocol in brief

Every WebSocket message is a JSON array: `["event", data]` or `["event"]`.

- On connect the server asks the device for its type and address (`get-device-type`, `get-addr`) and
  confirms the address with `addr-ok`, or refuses with `?invalid-addr`, `?invalid-device-type` or
  `?no-free-addr`.
- Data goes as `["data-transmission", { "package_info": {...}, "package_data": "<base64>", ... }]`.
  `package_info.from` must belong to the sender. If it's missing, the server fills it in.
- A packet without `max_hops` never leaves the local network. With `max_hops` it can go to other core servers
  over ICSP, and each hop decrements the value.

The ICSP specification is in `ICSP.odt`.

## Build and run

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download) to build. The server needs the
ASP.NET Core 10 runtime (`aspnetcore-runtime-10.0`), or nothing if you build it self-contained.

```bash
dotnet publish -c Release -o /opt/coreserver
/opt/coreserver/CoreServer
```

Self-contained (no runtime needed on the server):

```bash
dotnet publish -c Release -r linux-x64 --self-contained -o /opt/coreserver
```

Native AOT (smaller memory use and instant start; build on Linux with `clang` installed):

```bash
dotnet publish -c Release -r linux-x64 -p:PublishAot=true -o /opt/coreserver
```

Local test without TLS:

```bash
CORESERVER_TLS=0 dotnet run -c Release
```

### systemd

```ini
[Service]
Environment=DOTNET_SYSTEM_NET_SOCKETS_INLINE_COMPLETIONS=1
ExecStart=/opt/coreserver/CoreServer
Restart=always
```

`DOTNET_SYSTEM_NET_SOCKETS_INLINE_COMPLETIONS=1` keeps socket work on the epoll thread. On a 1-core VPS this
roughly halves CPU load.

After a certificate renewal, run `kill -HUP <pid>`.

## Configuration

All settings are in `config.json`. The server looks for it in this order:

1. `CoreServer --config /path/to/config.json`
2. the `CORESERVER_CONFIG` environment variable
3. next to the executable. If it isn't there, it's created with default values and comments.

Comments and trailing commas are allowed. A missing key keeps its default. An unknown key (a typo) stops the
server with an error.

The main settings:

| Key | Default | Meaning |
|---|---|---|
| `local_address` | | address of this network, digits only (a single block if you use ICSP) |
| `smla_length` | `3` | how many digits are generated for client addresses (1..7) |
| `rawws_enabled` | `true` | enable the RAWWS WebSocket listener |
| `port` | `3000` | WebSocket port |
| `use_tls`, `tls_key_path`, `tls_cert_path` | | `wss://` directly, or `false` behind a reverse proxy that handles TLS |
| `max_clients`, `max_clients_per_ip` | `2000`, `50` | connection limits (raise the per-IP limit behind a proxy) |
| `enforce_source_address` | `true` | anti-spoofing of `package_info.from` |
| `wires` | `[]` | other core servers to link with: `"host:port"` or `"host"` (port 6336), or a classic 52-character Base32 address ending in `.b32.i2p` |
| `i2p_enabled` | `false` | start bundled i2pd even with no I2P neighbors, to obtain your own address |
| `icsp_port` | `6336` | port where other core servers connect to us (`0` means only dial out) |
| `seckeys` | | pre-shared wire authentication keys, see below |

Every other setting (queues, timeouts, ICSP intervals) is described in the comments of the generated
`config.json`.

### RAWWS login and address reservations

Set `inspection_mode` to `off` (default), `optional` or `required`. Use WSS for remote logins and keep credentials out of logs. With `use_tls` enabled and a nonempty `tls_listen_addresses`, CoreServer listens for WSS on the listed interfaces and for plain WS on `127.0.0.1` on the same port. Without a list, WSS listens on all interfaces.

| Mode | First server frame | If the client stays silent |
| --- | --- | --- |
| `off` | `["get-addr"]` | Normal registration timeout |
| `optional` | `["inspection-recommended"]` | Guest registration after one second |
| `required` | `["inspection-required"]` | Connection aborted after ten seconds |

The server treats a TCP peer at `127.0.0.1`, including its IPv4-mapped form, as optional even in required mode. This also applies to a reverse proxy connecting from that address. IPv6 loopback follows the configured mode.

For either inspection prompt, send one text frame containing `{"inspected":{"login":"line-01","password":"example-only"}}`. A guest may send `["no-inspection"]` in optional mode. Successful login or an accepted refusal leads to `["get-addr"]`. Invalid credentials, an unexpected frame or a refusal in required mode close the WebSocket with code 1008. Wait for `get-addr` before sending `["self-addr","0"]` to request an SMLA or `["self-addr","7-042"]` to request a specific address. Continue with the device type exchange.

### Shared user database

When either RAWWS inspection or LL-auth is optional or required, place `users.json` next to the active `config.json` before startup. Use an array of unique, case-sensitive logins with nonempty passwords. An empty array is valid. Restrict access to the directory because this file stores plaintext passwords.

```json
[
  {"login":"line-01","password":"replace-with-a-secret"}
]
```

CoreServer rereads `users.json` every 15 seconds. Replace the file atomically. A successful reload affects future logins. An unreadable or invalid update leaves the last valid list in use. Existing sessions continue. Restart CoreServer to change the authentication modes.

An authenticated SMLA request reserves an address for the login across RAWWS and LL, including after restart. Guests receive temporary addresses. A login without a reservation can explicitly claim a free address for that connection. A reserved address remains assigned to its owner even after removal from `users.json`. A second connection cannot claim it while the first is active.

CoreServer creates `smla-bindings.json` next to the active configuration. Give the service permission to create and replace files there, keep a backup and use one process per bindings directory. Invalid bindings prevent startup.

## LL-CIoCIL-mini client lines over UDP

The UDP listener starts when `ll_ciocil_mini_enabled` is `true` (default) and `ll_udp_port` is nonzero.
It binds to `ll_udp_address` (default `127.0.0.1`). For LL-only access, set `rawws_enabled` to `false`.
Each datagram contains one packet from [LL-CIoCIL-mini.odt](LL-CIoCIL-mini.odt). UDP and RAWWS
share the SMLA address pool and client limits. LL keep-alives use `heartbeat_seconds` and the
server releases a silent endpoint after four intervals.

On glibc Linux (x64 or Arm64), `ll_udp_linux_batching` (default `true`) receives ready datagrams with
`recvmmsg` and sends LL-to-LL forwards with `sendmmsg`. Batches contain at most 32 datagrams
and are sent without waiting for more traffic. Set it to `false` to use the portable UDP path.

`ll_udp_receive_buffer_bytes` requests 16777216 bytes by default. Set it to 0 to keep the OS
default. The optional `ll_udp_send_buffer_bytes` keeps the OS default at 0. The startup log
shows both actual sizes after binding.

Windows has two optional single-threaded receive loops. Both require `ll_udp_workers = 0`
and `ll_udp_receives = 1`. Use only one at a time. Both are off by default.

- `ll_udp_windows_direct` uses nonblocking recvfrom and polls when idle.
- `ll_udp_windows_rio` uses Windows x64 Registered I/O. Set `ll_udp_rio_slots` from 128 to 8192.
  The default 4096 slots require 276.25 MiB and 8192 slots require 548.25 MiB of
  pinned memory in addition to the OS socket buffers. It polls completions during traffic
  and sleeps briefly after 10 ms of inactivity. Expect a busy CPU under load. Socket or
  memory registration failures stop startup. Confirm "Windows Registered I/O" in the log.

The RIO options below are local to Windows Registered I/O. They do not change the packet format.

| Setting | Default | Behavior |
|---|---|---|
| `ll_udp_rio_wait` | `"poll"` | `poll` keeps the original busy loop. `yield` gives other runnable threads a chance on a shared CPU. Both sleep briefly after 10 ms of inactivity. `event` waits for RX, TX, cancellation or maintenance. |
| `ll_udp_rio_spin_us` | `0` | Busy-poll for 0–10000 µs after a receive before yielding or waiting for events. Ignored by `poll`. |
| `ll_udp_rio_tx_batch` | `0` | Zero preserves the previous flush per RX group. 2, 4 and 8 cap a group of deferred forwards across RX reads. |
| `ll_udp_rio_tx_max_us` | `50` | Age threshold for a deferred group, 1–10000 µs. Checked by the I/O loop, not a hard scheduling deadline. |

An empty RX queue, low receive depth, control traffic, a bridge send, maintenance or shutdown
can commit a smaller group. CRC verification and in-place forwarding stay enabled.
For clients sharing the server CPU, try `ll_udp_rio_wait = "yield"` and `ll_udp_rio_spin_us = 20`.
Measure on your own host before changing dedicated CPU settings.

Large loopback packets are unsuitable for typical physical MTUs.

Portable I/O defaults to sequential forwarding (`ll_udp_workers = 0`, `ll_udp_receives = 1`).
Set 1–8 workers to enable bounded queues and select 1, 2, 4 or 8 pending receives.
Each worker has 64 queue slots and one active buffer, about 4 MiB per worker. Source endpoints
are assigned to workers by hash. A full queue pauses dispatch and may cause kernel drops.
Control traffic waits for earlier forwards before changing a session.

`ll_udp_diagnostics` (default `false`) enables shutdown totals for data frames, local forwards,
successful local sends, lock timing, queue depth and Linux batching. Send errors are counted
by socket error code even with diagnostics off.

`ll_udp_mtu` (default 1400) limits data and metadata individually in both directions. The
complete packet must also fit in a UDP datagram. Query type and metadata sent to LL clients must
be ASCII. When a RAWWS packet without `max_hops` goes to a local LL client, it gets the maximum
LL hop count.

`ll_auth_mode` controls LL clients independently of RAWWS `inspection_mode`. With `off` (default),
clients can send Connect immediately. `optional` also accepts LL-auth, and `required` requires
successful LL-auth before Connect. Both authentication methods share `users.json` and SMLA
reservations. The ordinary UDP listener carries LL-auth passwords in cleartext. Use it on a trusted
network or through an encrypted tunnel. For a protected LL listener, configure the separate DTLS port.

### LL-CIoCIL-mini over DTLS 1.3

Build or publish `CoreServer.sln` in Visual Studio as usual. NuGet restores the managed SharpDTLS
dependency, and CoreServer runs the optional listener in the server process.

This `config.json` example enables DTLS-only LL service for local testing. Replace the PSK placeholder
with 64 hexadecimal digits from a randomly generated 32-byte key. For remote clients, set
`ll_udp_address` to the server's listening interface address. To also serve ordinary UDP clients on
a trusted network, set `ll_udp_port` to a different nonzero port.

```json
{
  "local_address": "7",
  "rawws_enabled": false,
  "ll_ciocil_mini_enabled": true,
  "ll_udp_address": "127.0.0.1",
  "ll_udp_port": 0,
  "ll_dtls_port": 6443,
  "ll_udp_mtu": 60000,
  "ll_dtls_psks": {
    "device-01": "<64 hexadecimal digits>"
  },
  "ll_auth_mode": "required"
}
```

CoreServer rereads `ll_dtls_psks` every 15 seconds while the DTLS listener is enabled. New
handshakes use the updated keys once the reload succeeds. Established sessions continue with
their negotiated traffic keys.

For this example, use the `line-01` entry from [the shared user database](#shared-user-database).
Provision the LL-auth password separately from the transport PSK.

1. Point the client at `127.0.0.1:6443` for this example. Select DTLS 1.3 and
   `TLS_AES_128_GCM_SHA256`. Supply `device-01` as the external PSK identity and decode the server's
   64 hex digits into the 32-byte PSK. This setup can operate without certificates.
2. Wait for the DTLS handshake to succeed. Then send LL-auth with the `line-01` credentials inside
   a DTLS application datagram and wait for `AuthOk`.
3. Send the LL Connect packet over the same DTLS session and wait for its response. Send each client LL packet in one DTLS application datagram.

The client supplies its case-sensitive PSK identity in ClientHello. Use 1–128 printable ASCII characters without spaces. The PSK stays on both endpoints. To rotate a key, add a fresh identity and key, wait for the reload, reconnect the client, then remove the old entry. Keep at least one key while DTLS is enabled. Invalid updates preserve the previous set. Restart to change the listener address or port.

For orderly shutdown, send LL Disconnect, wait for the response and send DTLS `close_notify`. Reconnect with a fresh handshake and repeat any required LL-auth.

#### DTLS limits and failure behavior

- CoreServer expires a pending handshake after 10 seconds. An idle DTLS session expires after four times `heartbeat_seconds` without an application datagram from the client. Sessions are associated with the client's remote IP address and UDP port.
- For client uploads and legacy downloads, the secure listener advertises and applies `min(ll_udp_mtu, 15360)` separately to the data and metadata fields. The complete LL frame, including both fields and the header, must fit in 16,384 bytes and within the DTLS session's record limit. For Internet links, use smaller packets to avoid IP fragmentation along the path.
- The protected port discards plaintext LL packets. Initial DTLS handshake metadata remains visible on the network. Every LL packet, including passwords carried by LL-auth, is application data sent after the handshake.
- If a socket error stops the protected listener, the ordinary UDP listener continues serving when enabled. Restart CoreServer to restore the protected listener.

#### Server-to-client fragmentation

Offer the ALPN identifier `ll-ciocil-mini-frag-s2c/1` in the DTLS ClientHello only when the client can reassemble this format. The server enables fragmentation for the negotiated session if the peer's application record limit supports 1168 bytes. With no negotiated ALPN identifier, the legacy profile applies. The existing LL-auth, Connect, KeepAlive and Disconnect packets remain complete application datagrams. The Connect response still advertises the upstream LL MTU. Clients continue to send one complete LL frame per DTLS application datagram.

On a negotiated session, the server sends LL Data frames of up to 1168 bytes as ordinary LL datagrams and splits larger frames into authenticated DTLS application records. When forwarding from RAWWS, the server accepts Data and Metadata up to `min(ll_udp_mtu, 60000)` bytes each, subject to the entire LL frame fitting in 65,507 bytes. The server serializes the complete LL Data frame first, including its existing CRC and routing fields. The extension carries those bytes in slices and does not alter their contents. Fragments carry no separate LL messages.

All integers in a fragment header are unsigned and big-endian.

| Byte offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | ASCII `LLF1` |
| 4 | 8 | Frame ID, starting at 1 and increasing for each fragmented frame in this DTLS session |
| 12 | 2 | Total length of the complete LL frame |
| 14 | 2 | Zero-based fragment index |
| 16 | 1–1152 | Bytes of the LL frame at offset `index * 1152` |

For example, a 2500-byte LL frame produces indices 0, 1 and 2 with payloads of 1152, 1152 and 196 bytes. Every fragment repeats the same frame ID and total length. A fragment occupies one DTLS application record and is sent separately. The 1168-byte application record budget leaves space for transport headers on common paths. The protocol does not discover the path MTU, acknowledge fragments or retransmit them.

#### Reassembling fragments

The DTLS receive adapter must reconstruct the original frame before handing it to the LL parser. Enable this only after negotiating the extension. Keep state per session and discard it on close or reconnect.

1. Check the header and require `1168 < totalLength <= 65507`, `index < ceil(totalLength / 1152)` and exactly `min(1152, totalLength - index * 1152)` payload bytes.
2. Copy slices into a bounded buffer at the indicated offsets. Track received indices, accept out-of-order delivery and ignore identical duplicates. Discard conflicting fragments and expire incomplete frames. A two-second deadline from the first fragment is suitable for the ModemAPI receiver.
3. Once all slices arrive, verify the original LL prefix and CRC and deliver the frame once. Track recently completed IDs to suppress duplicates. A missing fragment prevents delivery of the entire frame.

## Linking two core servers

Both servers list each other in `wires`. Only hosts listed in `wires` may connect to `icsp_port`. If both
sides dial, one connection is kept. Example for servers `a.example.org` (network `7`) and `b.example.org`
(network `12`):

```jsonc
// on a.example.org
"local_address": "7",
"wires": ["b.example.org"],
"seckeys": { "b.example.org": "" }
```

```jsonc
// on b.example.org
"local_address": "12",
"wires": ["a.example.org"],
"seckeys": { "a.example.org": "<the same 64 hex digits as on a>" }
```

Each server stores the key under **its own name for the wire**, exactly as written in its `wires`.
The key must be the same on both sides. Upgrade both ends of a TCP wire together because v1.7 uses a
new handshake. The existing `seckeys` format is compatible. To rotate a key, exchange a fresh random
key over a trusted channel, update both configurations and restart both servers.

## CableEncryption v1.7 over TCP

The dialer opens the TCP connection and the acceptor receives it. Both use the wire PSK to authenticate fresh ephemeral ECDH shares. Each connection derives independent traffic keys for the two directions. The following format applies to TCP ICSP links.

### Handshake

All lengths in this document are in bytes. `||` denotes byte concatenation and `HMAC(key, message)` denotes HMAC-SHA256 with its full 32-byte output. Use the exact ASCII bytes of each quoted label, without quotation marks or a terminating zero byte.

Each peer generates a fresh ECDH key pair on NIST P-256 (`secp256r1`) for the connection. A public share is `X || Y`, where each coordinate is an unsigned, fixed-width, 32-byte big-endian integer. The share is exactly 64 bytes. Validate the peer's public point on P-256 before deriving the ECDH secret.

Let `C` be the dialer's share, `S` the acceptor's share, and `T = C || S`. The handshake messages have fixed sizes and follow one another directly on the TCP stream.

| Step | Direction | Bytes | Wire contents |
| --- | --- | ---: | --- |
| Client hello | Dialer → acceptor | 96 | `C || HMAC(PSK, "CableEncryption v1.7 client hello" || C)` |
| Server hello | Acceptor → dialer | 96 | `S || HMAC(PSK, "CableEncryption v1.7 server hello" || T)` |
| Client finish | Dialer → acceptor | 32 | `HMAC(K_confirm, T)` |

1. The acceptor verifies the client hello proof before initiating ECDH. CoreServer restricts incoming connections to the IP addresses of configured TCP wires. When multiple wires share the source IP, the acceptor selects the PSK whose proof matches.
2. The acceptor derives the session keys and sends the server hello. The dialer verifies the server hello proof using its configured PSK and derives the same session keys.
3. The dialer writes the client finish, then it can send encrypted records. The acceptor verifies the finish against the current transcript before sending or accepting ICSP records.

Compare proofs in constant time. CoreServer closes the connection on handshake failure or when the handshake exceeds `icsp_timeout_ms` (10 seconds by default).

#### Session key derivation

`Z` is the raw P-256 ECDH shared secret, encoded as the 32-byte unsigned big-endian x-coordinate of the shared point, including any leading zero bytes. Both peers derive the same 96 bytes as follows.

```text
salt = SHA256(C || S)
info = "CableEncryption v1.7 session keys"
OKM  = HKDF-SHA256(IKM=Z, salt=salt, info=info, L=96)
```

| Offset in `OKM` | Bytes | Use |
| ---: | ---: | --- |
| 0 | 32 | Initial secret for dialer → acceptor |
| 32 | 32 | Initial secret for acceptor → dialer |
| 64 | 32 | `K_confirm`, the client finish HMAC key |

The PSK is used for the hello proofs. CoreServer disposes of the ephemeral private key after deriving the session keys and clears its raw shared secret and temporary key material when it finishes using them.

### Encrypted records

Each record contains two AES-256-GCM outputs. Both use the traffic key for the direction of travel, a 16-byte authentication tag, and empty additional authenticated data.

```text
length ciphertext (4) || length tag (16) || body ciphertext (N) || body tag (16)
```

The length plaintext is an unsigned 32-bit big-endian integer. Bit 31 signals a key update after this record. The lower 31 bits encode `N`. `N` counts the body plaintext, including padding. The full wire record is `N + 36` bytes. The receiver authenticates the length before using it.

The body plaintext is one complete ICSP frame followed by optional padding. The frame starts with its own unsigned 32-bit big-endian length `M`, which counts the ICSP type byte and payload. A valid body has `N >= 5`, `M >= 1`, and `4 + M <= N`. CoreServer passes the first `4 + M` bytes to ICSP and discards the remaining bytes. The sender appends a uniformly random count of 0 to 255 zero bytes for frame sizes below 1,024 bytes, measured before padding. Larger frames get zero bytes of padding.

#### Traffic key updates

Each direction starts with its own 32-byte secret from the handshake. At initialization and each update, compute

```text
material = HKDF-Expand-SHA256(PRK=secret, info="CableEncryption v1.7 traffic update", L=64)
traffic_key = material[0:32]
next_secret = material[32:64]
```

The sender independently draws a uniform delay of 15,000 to 600,000 milliseconds inclusive for each key. The first outgoing record at or after the deadline sets the update bit. During idle periods this can be a keep-alive. Both sides use the old key for the entire marked record. The sender advances after sealing it and the receiver advances only after authenticating its body. Each replaces the secret with next_secret, disposes of the old cipher, clears temporary material and resets the nonce counter to zero for the new key. The receiver needs no timer.

Disclosure of a traffic key exposes records protected by that key in one direction. Disclosure of the retained next secret can expose later keys in that direction until a fresh handshake. A key update does not perform a new ECDH exchange.

#### Nonces and receive behavior

Each direction has its own unsigned 64-bit counter, initialized to zero for each traffic key. The 12-byte nonce is four zero bytes followed by the current counter encoded as a big-endian integer. Consume one counter value for the length and the next for the body. The first record uses counter values `0` and `1`, the second uses `2` and `3`, and so on. Nonces are implicit on the wire.

CoreServer closes the connection on an invalid length or body tag, a malformed ICSP frame boundary, or an authenticated length that exceeds the 4 MiB record limit including the 36-byte overhead. The sender drops oversized TCP data frames before queuing them.

### Security properties

Later disclosure of the PSK alone does not reveal the traffic keys of recorded v1.7 sessions, assuming the ephemeral private keys and derived secrets stayed private. A party that obtains the PSK can authenticate new connections until both peers rotate it. The client finish binds the handshake to the fresh acceptor share, so replaying a prior exchange cannot establish a new ICSP session.

An observer can see the handshake messages, endpoint addresses, connection timing, and traffic volumes. Record encryption hides the ICSP frame contents and the explicit record length fields. Padding varies the size of short records.

## I2P peering

Set `"i2p_enabled": true` and start CoreServer. The server prints its public I2P address as soon as it loads or creates its identity. Exchange these public addresses over a
trusted channel, add the other server's address to `wires` on each side and restart.
An I2P address in `wires` enables the router automatically. TCP and I2P neighbors
can share the same list. I2P connections use SAM Streaming with destination authentication.
The receiver checks the peer's Destination against its allowlist before handling ICSP frames.
Only TCP neighbors use `seckeys` and `icsp_port`.

Keep the directory `<config-file>.i2p` private to the service account. Back up
`destination.key` there to preserve the peer address across reinstalls. Each running
instance needs its own config and state directory. The SAM interface runs on loopback
on a dynamically allocated port. Run on a trusted host. Router diagnostics are in
`router.log` inside the state directory.

Keep the published `vendor/i2pd` directory beside the executable. It contains i2pd
3.0.0 from the upstream Windows x64 or Debian 12 x64 release, reseed certificates,
and license notices. The Linux bundle includes Boost 1.81 and MiniUPnPc and uses
system OpenSSL 3, zlib, libstdc++, libgcc and glibc. Windows and Linux x64 builds
should be published for the target RID when cross-compiling.

## Exchanging TCP encryption keys

A wire key is 32 bytes written as 64 hex digits. Anyone who has it can impersonate a peer in a new
handshake, so treat it like a password.

### Getting a key

- Leave the key empty (`""`) and start the server. It generates a random key and writes it into
  `config.json`. It's never printed to the console or the log.
- Or generate one yourself: `openssl rand -hex 32`.

Only **one** side creates the key and sends it to the other.

### How to send it

Use only end-to-end encrypted channels, where nobody in between (including the service itself) can read the
message:

- **Signal**: the best option. Turn on disappearing messages in the chat before you send.
- **Telegram Secret Chat** (a "secret chat", not a regular one): set a self-destruct timer.
  Regular Telegram chats, groups and Saved Messages are stored on Telegram's servers and **are not** end-to-end
  encrypted, so don't use them.
- **In person**: on paper, or as a QR code shown from screen to screen (`qrencode -t ANSI <key>`).
- **Other E2E options**: Matrix/Element in an encrypted room, a PGP/age-encrypted file, SimpleX, Session.

Don't send keys by email, in regular chats (Telegram, Discord, VK, WhatsApp groups), in the Telegram group of
the project, or as screenshots that end up in a cloud photo gallery.

### Check that it arrived intact

Compare a SHA-256 fingerprint of the same 32 raw key bytes over a separate authenticated channel.

### After the exchange

- Delete the message with the key from both devices, if the timer hasn't done it already.
- Make `config.json` readable only by the server's user: `chmod 600 config.json`. The server warns if
  other users can read it.
- If a key may have leaked, replace it with a new one on both sides right away. A leaked PSK allows new connections until rotation. The ephemeral keys protect past v1.7 sessions if their secrets remained private.

## Debug logging

Uncomment the `DEBUG_LOG` line in `CoreServer.csproj`. When it's off, debug logging is compiled away
entirely.

**Be fair.** Debug mode logs are for debugging only. Don't keep them running in production, and don't collect
or store users' data with them.

## License

BSD 3-Clause with the Commons Clause, see [`LICENSE`](LICENSE).

You may use CoreServer for free, including inside a commercial company (for example, so the staff of a pickup
point can stay in touch with their families), and you may give anyone free access to Tetronet through it.
You may **not** sell access to Tetronet or anything else whose value comes mainly from CoreServer, make money
from it through ads or user data, or inspect, store or sell the data it relays.
