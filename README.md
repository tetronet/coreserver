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
- **Encryption of the wires (CableEncryption v1.6)**: TCP links authenticate an ephemeral ECDH handshake
  with pre-shared keys. Each connection gets fresh AES-256-GCM keys, one per direction. Small packets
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

RAWWS login is disabled by default. For `inspection_mode`, `users.json`, and persistent SMLA reservations, see [the inspection protocol](INSPECTION_TO_CONNECT.MD).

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
Measure on your own host before changing dedicated CPU settings. See [profiling notes](LL_UDP_PROFILE.md).

See [the single-core benchmark](../LlUdpBench/README.md) for CPU affinity, packet sizes
and test settings. Large loopback packets are unsuitable for typical physical MTUs.

Portable I/O defaults to sequential forwarding (`ll_udp_workers = 0`, `ll_udp_receives = 1`).
Set 1–8 workers to enable bounded queues and select 1, 2, 4 or 8 pending receives.
Each worker has 64 queue slots and one active buffer, about 4 MiB per worker. Source endpoints
are assigned to workers by hash. A full queue pauses dispatch and may cause kernel drops.
Control traffic waits for earlier forwards before changing a session.

`ll_udp_diagnostics` (default `false`) enables shutdown totals for data frames, local forwards,
successful local sends, lock timing, queue depth and Linux batching. Send errors are counted
by socket error code even with diagnostics off. See the [loopback benchmark](../LlUdpBench/README.md).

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
  "ll_dtls_psks": {
    "device-01": "<64 hexadecimal digits>"
  },
  "ll_auth_mode": "required"
}
```

CoreServer rereads `ll_dtls_psks` every 15 seconds while the DTLS listener is enabled. New
handshakes use the updated keys once the reload succeeds. Established sessions continue with
their negotiated traffic keys.

With `ll_auth_mode` set to `required`, create `users.json` beside `config.json`. Replace the password
placeholder and provision that password separately from the transport PSK.

```json
[
  { "login": "line-01", "password": "<client LL-auth password>" }
]
```

1. Point the client at `127.0.0.1:6443` for this example. Select DTLS 1.3 and
   `TLS_AES_128_GCM_SHA256`. Supply `device-01` as the external PSK identity and decode the server's
   64 hex digits into the 32-byte PSK. This setup can operate without certificates.
2. Wait for the DTLS handshake to succeed. Then send LL-auth with the `line-01` credentials inside
   a DTLS application datagram and wait for `AuthOk`.
3. Send the LL Connect packet over the same DTLS session and wait for its response. Carry each
   subsequent LL packet, including keep-alives and Disconnect, in one DTLS application datagram.

See the [LL DTLS transport profile](LL_DTLS.md) for limits, key rotation, and shutdown behavior.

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
The key must be the same on both sides. Upgrade both ends of a TCP wire together because v1.6 uses a
new handshake. The existing `seckeys` format is compatible. To rotate a key, exchange a fresh random
key over a trusted channel, update both configurations and restart both servers.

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

A wire key is 32 bytes written as 64 hex digits. Anyone who has it can read and forge everything on that wire,
so treat it like a password.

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

After sending, compare part of the key over a **different** channel. For example, read the first and last 8
digits to each other on a voice call. If they match, nobody swapped the key on the way.

### After the exchange

- Delete the message with the key from both devices, if the timer hasn't done it already.
- Make `config.json` readable only by the server's user: `chmod 600 config.json`. The server warns if
  other users can read it.
- If a key may have leaked, replace it with a new one on both sides right away. There is no forward secrecy:
  with the key, someone who recorded old traffic on the wire can decrypt it too.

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
