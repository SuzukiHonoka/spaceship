# Spaceship

Spaceship is a tool designed to create secure tunnels to remote networks.

# Technologies Used

- gRPC
- Protocol Buffers (protobuf)

## Build

Building Spaceship requires Go 1.27.0 or later. Go 1.27 Darwin binaries target
macOS 13 Ventura or later.

```shell
go build ./cmd/spaceship
```

## Usage

```shell
# spaceship -h
Usage of spaceship:
  -c string
        config path (default "./config.json")
  -interval duration
        show stats interval in seconds (default 1s)
  -mgmt string
        management HTTP server address (loopback only, e.g. 127.0.0.1:19999); empty = disabled
  -mgmt-token-file string
        file holding a bearer token required on state-changing management requests; overrides the SPACESHIP_MANAGEMENT_TOKEN environment variable
  -s    show stats
  -v    show spaceship version
```

`config-client-example.json` and `config-server-example.json` are minimal
configs that `pkg/config` unmarshals in tests. The sections below describe the
optional fields those files leave at their defaults.

## SOCKS Resource Limits

SOCKS listeners bound both pending handshakes and established sessions. Defaults
are 4096 connections per listener and a 15-second deadline covering the greeting,
authentication, and request. Excess connections are closed immediately; shutdown
closes and drains accepted connections, including clients that sent no bytes.
The handshake deadline is cleared before tunneling, so it is not a session TTL.

```json
"socks": {"max_connections": 4096, "handshake_timeout": 15}
```

Both settings use their defaults when zero; `handshake_timeout` is in seconds.
The maximum accepted connection limit is 65536. TCP and Unix SOCKS listeners
each have their own limit.

Embedded callers reapplying configuration retain live UDP association/NAT
reservations. Lowering global or per-client UDP limits blocks new admissions until
usage drains; existing sessions are not evicted. Per-association NAT limits apply
to newly created associations. Rejected configurations do not install UDP policy.
Packet setup on built-in transports is canceled when its relay closes; custom
transports should implement the context-aware packet-dial interfaces too.

The local DNS listener caches an older server's missing `DnsExchange` capability
for one minute, avoiding a failed RPC before every legacy query while periodically
discovering server upgrades. Its fallback remains tunnel-only.

## Linux TCP Transparent Redirect

On Linux, a client can accept TCP connections sent to it by the `REDIRECT`
target in the `iptables` or `ip6tables` `nat` table. Enable the listener with
`listen_redirect`:

```json
{
  "role": "client",
  "server_addr": "tunnel.example.com:443",
  "tls": true,
  "uuid": "00000000-0000-0000-0000-000000000001",
  "listen_redirect": "0.0.0.0:12345",
  "redirect": {
    "max_connections": 1024,
    "bypass_mark": 21328
  }
}
```

The listener reads `SO_ORIGINAL_DST` from each accepted socket, routes the
recovered destination IP through the configured Spaceship routes, and carries
the TCP stream through the selected egress. It is Linux-only and TCP-only.
REDIRECT, like a SOCKS client that resolved the name itself and a TUN flow,
supplies an IP rather than a hostname. When the IP already matches a direct,
blackhole, or block rule that no earlier name rule can outrank, the connection
is not peeked and is dialed or refused immediately. Otherwise Spaceship peeks
the first client flight and, for HTTP/1, reads the Host header; for TLS 1.0–1.3,
it reads a cleartext Server Name Indication. Cleartext SNI is used even when
encrypted_client_hello is present, because browsers send it as GREASE and it
cannot be distinguished from a real outer hello. A real Encrypted Client Hello
outer name is only the public placeholder. The earlier encrypted_server_name
extension still hides the origin. That recovered name is what `domain`,
`exact`, and `regex` rules match.
`cidr` rules still match the original IP, and the first matching rule wins,
with one exception: the recovered name comes from the client, so a name rule
that selects `direct` cannot reach an address that a `cidr` or `exact` address
rule blocks, because direct dials that address. A `default` block is not an
address rule, so a list of direct names ahead of `default` block keeps working.
Anything other than HTTP/1 or TLS keeps the IP as its only route key. Direct
and blackhole dial the IP the client supplied. Every other egress receives the
recovered name and resolves it there, so a proxy route uses the Spaceship
server's DNS. The peeked bytes are replayed on that connection.

`redirect.max_connections` bounds accepted sessions and their proxy goroutines.
Omit it or set it to `0` to use the default of 1024; the accepted maximum is
65536, because each admitted session owns a socket, a goroutine, and an egress
stream. When the limit is reached, new connections remain in the kernel listen
backlog until capacity is available; size the limit together with the service
file-descriptor limit and expected tunnel capacity. The `redirect` section
configures that listener, so it is rejected without `listen_redirect` rather
than silently ignored.

For traffic forwarded from a LAN, put rules in a dedicated chain and scope the
jump to the intended ingress interface. Adapt the interface, exclusions, and
port to the host:

```shell
iptables -t nat -N SPACESHIP_REDIRECT
iptables -t nat -A SPACESHIP_REDIRECT -d 127.0.0.0/8 -j RETURN
iptables -t nat -A SPACESHIP_REDIRECT -m addrtype --dst-type LOCAL -j RETURN
iptables -t nat -A SPACESHIP_REDIRECT -p tcp -j REDIRECT --to-ports 12345
iptables -t nat -A PREROUTING -i lan0 -p tcp -j SPACESHIP_REDIRECT
```

For traffic originating on the Spaceship host, exempting Spaceship's own egress
is mandatory. The listener cannot distinguish a newly redirected application
flow from Spaceship's own outbound gRPC or direct egress by destination alone.
Without an exemption the listener captures its own egress, routes it, captures
the result, and repeats: a single connection exhausts `max_connections` in
well under a second and the frontend stops accepting traffic.

Spaceship marks its own egress for you: enabling `listen_redirect` applies
`redirect.bypass_mark` — decimal `21328` (`0x5350`) by default — with `SO_MARK`
to its gRPC control connection, direct TCP/UDP egress, forward-proxy
connection, and pure-Go resolver sockets. Exempt that mark. Prefer it over
`-m owner`, which silently fails to match when Spaceship runs as root. Keep the
owner rule too, as defense in depth, along with the tunnel server address and
local control-plane networks:

```shell
iptables -t nat -N SPACESHIP_LOCAL
iptables -t nat -A SPACESHIP_LOCAL -m mark --mark 0x5350/0xffffffff -j RETURN
iptables -t nat -A SPACESHIP_LOCAL -m owner --uid-owner spaceship -j RETURN
iptables -t nat -A SPACESHIP_LOCAL -d 127.0.0.0/8 -j RETURN
iptables -t nat -A SPACESHIP_LOCAL -m addrtype --dst-type LOCAL -j RETURN
iptables -t nat -A SPACESHIP_LOCAL -d 192.0.2.10/32 -j RETURN
iptables -t nat -A SPACESHIP_LOCAL -p tcp -j REDIRECT --to-ports 12345
iptables -t nat -A OUTPUT -p tcp -j SPACESHIP_LOCAL
```

`SO_MARK` needs network-administration capability (normally `CAP_NET_ADMIN`),
which a LAN-only `PREROUTING` deployment does not otherwise require — nothing
there captures locally-originated traffic. So when the mark is only the default
and the process cannot apply it, Spaceship warns at startup and continues
unmarked rather than refusing to run. Setting `bypass_mark` explicitly makes it
a requirement instead: startup then fails with one clear error if it cannot be
applied. Set it to `0` to disable marking deliberately and silence the warning.
When TUN is also enabled its `bypass_mark` is inherited automatically, because a
process has exactly one outbound socket mark. Stating a value here that TUN
contradicts is rejected rather than silently resolved. On Linux that includes
`0`, since that TUN cannot run unmarked. An Android TUN may omit the mark;
that explicit 0 is authoritative, and a defaulted redirect mark does not turn
marking back on.

Replace `192.0.2.10` with every IP used by `server_addr`; do not use the
documentation address literally. Add explicit exclusions for management and
other networks that must stay local.

For IPv6 interception, set `"ipv6": true`, listen on `[::]:12345`, and install
equivalent `ip6tables` rules. Without `"ipv6": true`, Spaceship intentionally
installs an IPv6 block route. Exclude `::1/128`, multicast, and link-local
destinations unless they deliberately use a direct route; a link-local scope
identifier is meaningful only in the local network namespace.

`SO_ORIGINAL_DST` depends on a conntrack entry. The REDIRECT rule and Spaceship
listener must run in the same network namespace, with IPv4/IPv6 conntrack and
NAT support available. In production, persist rules with the host's firewall
manager or `iptables-restore`, restrict the listener to trusted ingress, and
remove the jump before deleting or changing its chain. Verify the dedicated UID
exemption and tunnel-server exclusions before enabling the `OUTPUT` jump.

On a Linux build host with `unshare`, `ip`, and `iptables`, the opt-in test below
creates a disposable network namespace and validates the real conntrack,
`SO_ORIGINAL_DST`, routing, and TCP stream path. Add the second environment
variable to cover IPv6 with `ip6tables`:

```shell
SPACESHIP_REDIRECT_INTEGRATION=1 \
SPACESHIP_REDIRECT_INTEGRATION_IPV6=1 \
go test -count=1 -run '^TestNetfilterRedirectIntegration$' ./internal/redirect
```

## Linux Transparent Proxy (TPROXY)

On Linux, a client can transparently intercept both **TCP and UDP** traffic
without NAT rewriting using the netfilter `TPROXY` target (`IP_TRANSPARENT` /
`IPV6_TRANSPARENT` and `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`). Enable
the listener with `listen_tproxy`:

```json
{
  "role": "client",
  "server_addr": "tunnel.example.com:443",
  "tls": true,
  "uuid": "00000000-0000-0000-0000-000000000001",
  "listen_tproxy": "0.0.0.0:12346",
  "tproxy": {
    "network": "both",
    "max_connections": 1024,
    "max_udp_sessions": 1024,
    "udp_idle_timeout_seconds": 60,
    "udp_mapping": "eim",
    "udp_filtering": "eif",
    "bypass_mark": 21328
  }
}
```

- **TCP**: The listener binds with `IP_TRANSPARENT` (and `IPV6_TRANSPARENT` on
  IPv6 / dual-stack sockets). Because `TPROXY` does not rewrite the packet
  destination, each accepted socket's local address is already the original
  destination. Spaceship peeks HTTP/1 `Host` and TLS 1.0–1.3 SNI using the same
  routing and replay rules as `listen_redirect` and TUN.
- **UDP**: The listener binds with `IP_TRANSPARENT` and `IP_RECVORIGDSTADDR`
  (and `IPV6_RECVORIGDSTADDR` on IPv6 / dual-stack sockets) to recover the
  original destination from ancillary control messages. The first datagram of a
  flow is sniffed for QUIC v1/v2 Initial SNI and pinned so subsequent
  short-header packets stay on the same egress. Replies are sent back to the
  client from connected `IP_TRANSPARENT` sockets bound to the remote peer's
  non-local address (`SO_REUSEADDR` + `SO_REUSEPORT` + `bypass_mark`), supporting
  RFC 4787 `eim` (Full Cone, default), `ad`, and `apd` NAT mapping/filtering as
  well as automatic legacy 4-tuple fallback.
- `tproxy.network` selects `"both"` (default, TCP + UDP on the same port),
  `"tcp"`, or `"udp"`.
- `tproxy.max_connections` (default `1024`, max `65536`) bounds concurrent TCP
  sessions; `tproxy.max_udp_sessions` (default `1024`, max `65536`) bounds
  concurrent UDP sessions with LRU eviction when full. Hitting either limit
  emits a rate-limited warning and increments the `tproxy` counters in
  `GET /api/stats` (`tcp_limit_reached`, `udp_sessions_evicted`). The `tproxy`
  section is rejected without `listen_tproxy`.
- `tproxy.bypass_mark` defaults to decimal `21328` (`0x5350`) and is applied
  with `SO_MARK` to Spaceship's outbound sockets and transparent UDP reply
  sockets so `OUTPUT` mangle rules can exempt them. Setting `0` disables marking
  explicitly; conflicting explicit marks across `tun`, `redirect`, and `tproxy`
  are rejected.

Binding `IP_TRANSPARENT` requires `CAP_NET_ADMIN` (or `CAP_NET_RAW`; setting
`SO_MARK` requires `CAP_NET_ADMIN`). Sending transparent UDP replies from
remote privileged ports below `net.ipv4.ip_unprivileged_port_start` (default
`1024` — including QUIC on UDP/443, DNS on UDP/53, and NTP on UDP/123) also
requires `CAP_NET_BIND_SERVICE` (or lowering `ip_unprivileged_port_start`).
When UDP TPROXY starts without that permission, Spaceship logs a startup
warning because listeners still bind cleanly on high ports while replies from
privileged remote ports fail with `EACCES`. TPROXY requires a policy routing
rule and local delivery route so marked packets enter `PREROUTING` for local
socket delivery:

```shell
# Policy routing for TPROXY mark 1
ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100

# LAN gateway (PREROUTING) example: adapt interface, exclusions, and port
iptables -t mangle -N SPACESHIP_TPROXY
iptables -t mangle -A SPACESHIP_TPROXY -d 127.0.0.0/8 -j RETURN
iptables -t mangle -A SPACESHIP_TPROXY -m addrtype --dst-type LOCAL -j RETURN
iptables -t mangle -A SPACESHIP_TPROXY -p tcp -j TPROXY --on-port 12346 --tproxy-mark 1
iptables -t mangle -A SPACESHIP_TPROXY -p udp -j TPROXY --on-port 12346 --tproxy-mark 1
iptables -t mangle -A PREROUTING -i lan0 -j SPACESHIP_TPROXY
```

For locally originated traffic, add an `OUTPUT` mangle chain that exempts
`bypass_mark` (`0x5350/0xffffffff`), local destinations, and the tunnel server
IPs, then marks remaining TCP/UDP traffic with `--set-mark 1` so the kernel
reroutes it over `lo` into `PREROUTING`:

```shell
iptables -t mangle -N SPACESHIP_LOCAL_TPROXY
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -m mark --mark 0x5350/0xffffffff -j RETURN
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -d 127.0.0.0/8 -j RETURN
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -m addrtype --dst-type LOCAL -j RETURN
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -d 192.0.2.10/32 -j RETURN
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -p tcp -j MARK --set-mark 1
iptables -t mangle -A SPACESHIP_LOCAL_TPROXY -p udp -j MARK --set-mark 1
iptables -t mangle -A OUTPUT -j SPACESHIP_LOCAL_TPROXY

iptables -t mangle -A PREROUTING -i lo -p tcp -m mark --mark 1 -j TPROXY --on-port 12346 --tproxy-mark 1
iptables -t mangle -A PREROUTING -i lo -p udp -m mark --mark 1 -j TPROXY --on-port 12346 --tproxy-mark 1
```

For IPv6, set `"ipv6": true`, listen on `[::]:12346`, and add equivalent
`ip -6 rule`, `ip -6 route add local ::/0 dev lo table 100`, and `ip6tables`
rules.

On a Linux host with `unshare`, `ip`, and `iptables`, run the opt-in isolated
network-namespace test to validate real `IP_TRANSPARENT`,
`IP_RECVORIGDSTADDR`/`IPV6_RECVORIGDSTADDR`, TCP, UDP, and Full Cone reply
delivery:

```shell
SPACESHIP_TPROXY_INTEGRATION=1 \
SPACESHIP_TPROXY_INTEGRATION_IPV6=1 \
go test -count=1 -run '^TestNetfilterTPROXYIntegration$' ./internal/tproxy
```

## TUN Frontend

The client can terminate IP packets from a TUN interface in its own gVisor
network stack. Spaceship implements this frontend directly; it does not embed
or invoke `tun2socks`. The same config runs on Linux (`/dev/net/tun`), macOS
(`utun`), Windows (Wintun; `wintun_path` overrides the DLL search), and Android
(the `VpnService` fd passed as `file_descriptor` or adopted later with
`api.Launcher.ServeTUN`). Android and iOS never install routes themselves: the
OS VPN service owns them, and `route_mode: "auto"` is rejected there.

General TUN traffic is TCP and UDP. Each UDP flow is one session. `udp_mapping`
selects RFC 4787 mapping: `eim` (default, endpoint-independent / full cone),
`ad` (address-dependent), or `apd` (address-and-port-dependent). `udp_filtering`
selects filtering the same way, with `eif` as the default. `udp_idle_timeout_seconds`
closes a flow after silence in both directions; zero selects 60 seconds.
UDP sessions count against `max_connections` but may hold at most
`max_udp_sessions` of it, so TCP always keeps the rest. At that cap a new
4-tuple replaces the least recently active UDP session instead of being
refused. An idle session holds no datagram buffer; one is borrowed only while
a datagram is being forwarded. When `dns_hijack` is enabled, TCP and
UDP destination port 53 stay on the authenticated DNS RPC. When it is
disabled, port 53 is an ordinary UDP flow.

```json
{
  "role": "client",
  "server_addr": "tunnel.example.com:443",
  "tls": true,
  "uuid": "00000000-0000-0000-0000-000000000001",
  "ipv6": true,
  "mux": 2,
  "block_ipv6_dns": false,
  "tun": {
    "name": "spaceship0",
    "mtu": 1500,
    "route_mode": "manual",
    "bypass_mark": 21328,
    "max_connections": 4096,
    "max_pending_connections": 1024,
    "max_udp_sessions": 1024,
    "dns_hijack": {
      "enabled": true,
      "query_timeout_seconds": 5,
      "tcp_idle_timeout_seconds": 10,
      "max_in_flight": 256,
      "max_in_flight_per_connection": 192
    }
  }
}
```

Zero-valued limits select the values shown above; an omitted
`max_udp_sessions` is a quarter of `max_connections`, and at least one.
`dns_hijack.max_in_flight`
has a hard maximum of 1024 because every active UDP DNS flow owns a receive
buffer of up to 64 KiB for its idle lifetime; the ceiling bounds those buffers
to about 64 MiB. On Linux, `bypass_mark` defaults to decimal `21328`
(`0x5350`) when the field is omitted or set to 0, and that mark is required.
On Android, omitting it or setting it to 0 installs no mark. An explicit
non-zero value is installed on both and startup fails if it cannot be set.
With TUN enabled, an omitted or zero `mux` selects the minimum persistent gRPC
pool needed for the configured TCP and DNS concurrency; the defaults above
require two connections. An explicit smaller value is rejected during config
validation. A non-zero `mux` is a warm minimum: the shared pool grows when all
current connections reach Spaceship's native per-connection stream limit, up
to 255 persistent connections. This lets TUN, SOCKS, HTTP, REDIRECT, and DNS
share capacity without silently overloading the initial TUN-sized pool.
Concurrent growth requests share one connection-creation path. Surplus wrappers
with no reservations are retired after a one-minute idle grace period (within two
minutes), even with `idle_timeout: 0`. The configured warm minimum and active
streams are never retired by this policy.
New sessions go to ready connections first; one that is reconnecting, or whose
last health samples were bad, is used only when no healthy ready connection has
stream capacity. A pooled connection whose
transport is lost (a TCP reset, or a keepalive timeout) is reconnected in the
background instead of on the next session, with exponential backoff when new
connections keep dropping. A connection idled by `idle_timeout` stays idle
until it is next needed.
Outside TUN mode, `mux: 0` retains the legacy unpooled behavior.

The growth threshold matches the native Spaceship server's HTTP/2 limit. If an
intermediary advertises a lower concurrent-stream limit, configure enough
initial `mux` connections to cover the expected peak at that lower value;
otherwise the intermediary can queue streams before the local pool reaches its
growth threshold. Server-wide Proxy admission still applies across every
connection, so adding transports cannot bypass the server resource boundary.
Spaceship applies that mark with `SO_MARK` to its gRPC control connection,
direct TCP/UDP egress, forward-proxy connection, and pure-Go resolver sockets.
The policy-routing rules must exempt that mark from the TUN or the tunnel will
recursively capture its own control traffic.

`route_mode` accepts `manual` (default) or `auto`.

`manual` creates the interface, sets its MTU, and brings it up, but does not
change host addresses, routes, or policy rules. This keeps a bad config from
replacing a production host's default route. On Linux the device is
`IFF_TUN|IFF_NO_PI`. One local-host pattern is:

```shell
# Run after Spaceship has created spaceship0.
ip addr add 198.18.0.1/30 dev spaceship0
ip route add default dev spaceship0 table 100

# Spaceship egress must use the ordinary routing table.
ip rule add pref 100 fwmark 0x5350/0xffffffff lookup main

# Example: capture other unmarked, non-local IPv4 traffic.
# The kernel's priority-0 local-table rule remains ahead of this rule.
ip rule add pref 110 not fwmark 0x5350/0xffffffff lookup 100
```

Treat that as a starting point, not a copy-paste policy for every host. Prefer
scoping the capture rule to an application UID, cgroup-applied mark, source
subnet, or dedicated network namespace. Add explicit higher-priority rules for
the Spaceship server IPs and management networks as defense in depth. If IPv6
is required, assign an appropriate IPv6 address and install equivalent `ip -6
route` and `ip -6 rule` entries. Remove the capture rule before stopping
Spaceship; otherwise new connections will be black-holed by a route whose TUN
reader no longer exists.

`auto` configures the interface addresses, routes, and DNS on Linux, macOS, and
Windows. Omit `address` and Spaceship assigns `198.18.0.1/30` and
`fdfe:dcba:9876::1/126`. `route_exclude_address` lists CIDRs that stay on the
physical network, such as a LAN. `outbound_interface` pins the physical egress
used to keep Spaceship's own sockets out of the tunnel (`IP_BOUND_IF` on macOS,
`IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` on Linux). Empty auto-detects the
default physical interface on macOS and Windows. `auto` cannot be combined with
an external `file_descriptor`.

```json
"tun": {
  "route_mode": "auto",
  "route_exclude_address": ["10.0.0.0/8", "192.168.0.0/16"],
  "auto_redirect": true
}
```

`auto_redirect` is Linux-only and requires `route_mode: "auto"`. It installs
nftables rules that send TCP to Spaceship's redirect listener and leave UDP on
the TUN. `auto_redirect_include_forward` also captures forwarded LAN traffic in
the `PREROUTING` chains, for a Linux router. Both flags are rejected on every
other OS.

Creating the interface and setting `SO_MARK` require Linux network
administration capability (normally `CAP_NET_ADMIN`) and access to
`/dev/net/tun`. The process also needs enough file descriptors for the
configured connection limit. An externally provisioned descriptor may be
passed as `tun.file_descriptor`; Spaceship duplicates it and closes only the
duplicate. On Linux it must be a single-queue `IFF_TUN|IFF_NO_PI` device
without a virtio-net header, and Spaceship uses the interface's actual MTU.
On Android the descriptor is the raw IP fd from `VpnService`. Spaceship does
not create `/dev/net/tun` and does not call `TUNGETIFF` or `SIOCGIFMTU`; it
uses the configured MTU. An empty name becomes the placeholder `tun`. A client
that is already running can adopt the fd later with `api.Launcher.ServeTUN`
and release it with `StopTUN` without stopping its other listeners. The
outbound mark is process-wide and set only at launch, so `ServeTUN` refuses a
TUN that needs a mark the client did not install: every Linux TUN, and an
Android TUN with an explicit `bypass_mark`. Declare `tun` in the launch config
for those. The
descriptor's shared file status is made nonblocking as required by the gVisor
endpoint.

Android apps that do not exclude their own UID should call
`api.SetSocketProtector` before startup. The hook receives each outbound
socket fd, including when the bypass mark is 0, and should call
`VpnService.protect`. A protector error fails that dial. Spaceship does not
import Android APIs; the embedder supplies the function.

With `dns_hijack.enabled`, every TCP or UDP flow whose original destination
port is 53 is intercepted before normal route selection. Spaceship preserves
the DNS wire message, including flags, response codes, EDNS, DNSSEC records,
and authority/additional sections, and sends it over the authenticated gRPC
connection. The server queries only its configured `dns` resolver (or the
server's existing default of `8.8.8.8:53`). An RPC or upstream failure becomes
DNS `SERVFAIL`; the client never falls back to the original destination or a
local resolver. DNS-over-TCP length framing, multiple queries per connection,
and bounded pipelining are supported.

Pipelining is bounded twice. `dns_hijack.max_in_flight` caps concurrent DNS
RPCs across all clients, and `max_in_flight_per_connection` caps those held by
any single DNS-over-TCP connection. Without the second bound, one client that
pipelines aggressively holds every slot and every other client behind the TUN
receives `SERVFAIL` until its queries drain.

Zero sets the per-connection ceiling to roughly three quarters of
`max_in_flight` — 192 of the default 256, far more headroom than a stub
resolver pipelines — and leaves pools of four or fewer unrestricted, where
capping would cost more pipelining than it buys. It may not exceed
`max_in_flight`.

The ceiling is an upper bound, not the whole story: Spaceship also divides the
pool by the number of DNS-over-TCP connections currently using it, so each is
held to whichever is smaller. Two connections get half the pool each, four get
a quarter each, and no connection is squeezed to nothing while there are no
more connections than slots. Sharing bounds what a connection may acquire
rather than revoking what it holds, so a connection that arrives while the pool
is busy gains its share as in-flight queries drain — bounded by
`query_timeout_seconds` — instead of instantly.

Reaching the per-connection ceiling applies backpressure instead of failing.
Spaceship stops reading that socket until one of the connection's own queries
completes, letting TCP flow control slow the client, so a deep pipeline is
delayed rather than answered `SERVFAIL` while the shared pool still has room.
Exhausting the global bound still returns `SERVFAIL`, because waiting there
would stall one client on another's work. UDP needs no equivalent: each UDP
flow answers one query at a time.

The server applies non-blocking global and per-user concurrency and token-bucket
rate limits before starting an upstream exchange. The following shows the
built-in defaults explicitly:

```json
{
  "role": "server",
  "users": [{"uuid": "00000000-0000-0000-0000-000000000001"}],
  "dns_exchange": {
    "max_concurrent": 1024,
    "max_concurrent_per_user": 256,
    "queries_per_second": 4096,
    "queries_per_second_per_user": 1024,
    "burst": 1024,
    "burst_per_user": 256
  },
  "proxy_sessions": {
    "max_concurrent": 8192,
    "max_concurrent_per_user": 4096,
    "new_sessions_per_second": 8192,
    "new_sessions_per_second_per_user": 4096,
    "burst": 8192,
    "burst_per_user": 4096,
    "handshake_timeout_seconds": 10
  }
}
```

Zero selects the shown default for each field. When a rate is explicitly
lowered and its burst remains zero, the implicit burst is capped at that rate;
an explicitly configured larger burst is preserved. A per-user value cannot
exceed its global counterpart. DNS admission covers both the wire exchange and
the legacy record-oriented RPC; legacy batches are limited to 16 items.
Saturated wire RPCs return gRPC `ResourceExhausted`, which the local DNS and TUN
frontends convert to DNS `SERVFAIL` without fallback. Proxy admission is
enforced across all HTTP/2 connections, and an authenticated stream that does
not send its first routing header within the configured timeout is closed. This
avoids hidden queues and idle-stream resource retention.

Monotonic request, forwarding, upstream-failure, timeout, and rejection
counters are exposed in the `dns_exchange` and `proxy_sessions` objects
returned by the loopback management `/api/stats` endpoint.

For a rolling upgrade, deploy servers with the wire DNS RPC before enabling
`dns_hijack` on clients. A new client connected to an older server receives
gRPC `Unimplemented`, returns DNS `SERVFAIL`, and deliberately does not bypass
the tunnel through a local or destination resolver. The `listen_dns` resolver
instead falls back to the older `DnsResolve` RPC, which still resolves through
the tunnel but drops EDNS and non-answer sections, so existing deployments keep
working when clients are upgraded first.

`listen_dns` answers over UDP and TCP on the same address, so both ports must be
free: the client does not start if another program, or another listener in the
same config, already holds the TCP port. It serves up to 256 TCP connections at
once and drops a client that stops reading its replies.

General UDP is forwarded. QUIC, WebRTC, and other non-DNS flows are sessions;
they are not answered with ICMP unreachable. With `dns_hijack` disabled, port
53 is an ordinary UDP flow rather than the Spaceship resolver. Enable
`dns_hijack` when those queries should stay on the authenticated DNS RPC.
Spaceship logs a warning at startup when TUN is enabled without DNS hijacking.

TUN destinations arrive as IP literals. Spaceship peeks the first TCP flight
for an HTTP/1 Host or a TLS 1.0–1.3 Server Name Indication, and the first UDP
datagram for a QUIC Initial SNI. `domain`, `exact`, and `regex` rules match
that recovered name. `cidr` and exact-IP rules still match the original
address, and the first matching rule wins. A client-supplied name cannot
bypass a `cidr` or `exact` rule that blocks the address: a direct dial uses
that address, so a name rule selecting `direct` loses to the block. Direct and
blackhole dial the original IP. Every other egress receives the recovered name
and resolves it there. Flows that are not HTTP, TLS, or QUIC keep the IP as
their only route key. The same peek applies to the Linux redirect listener.

The opt-in Linux integration test creates an isolated network namespace and
checks the real TUN device, kernel route, gVisor TCP handshake/stream, and
TCP/UDP DNS interception:

```shell
SPACESHIP_TUN_INTEGRATION=1 \
go test -count=1 -run '^TestKernelTUNIntegration$' ./internal/tun
```

## Rule sets

`rule_sets` names a list of match entries that a route selects with
`rule_set`. `path` reads a local file. `url` must be `https` and is checked
against the optional `sha256`. A failed refresh keeps the last good copy in
`cache_path`. `format` is `text` (one entry per line, `#` comments) or
`bundle` (a JSON object with `exact`, `domain`, `cidr`, and `regex` arrays).
Files default to a 16 MiB cap and cannot exceed 64 MiB. A set holds at most
500,000 entries. `download_outbound` defaults to `direct` and must name
`direct`, `proxy`, or a declared outbound. A tunnel download waits until that
pool is up, and uses `cache_path` when a copy is already there. A cached copy
is replaced from the origin within a minute of startup, whatever the update
interval, and an origin that is down is tried again every 5 minutes. A download is
written to the cache only after it parses. `POST /api/routes/test`
with `{"target":"example.com"}` reports the rule that would match, without
changing the route cache.

`tun.fake_ip.enabled` answers eligible hijacked A and AAAA queries from a
bounded virtual pool (`198.18.0.0/15` and, when IPv6 is on, `fc00::/18`) so a
flow that cannot be sniffed is still routed by its domain. Direct names, local
names, and the tunnel's own server name keep real answers. An address from
that pool with no live mapping is rejected, and it is never dialed out the
direct interface. HTTPS and SVCB answers for a virtual name carry no address
hints. The pool defaults to 16384 entries and a 1 second TTL.
Names that a rule sends to `block` or `blackhole` keep the resolver's refusal.
FakeIP requires `tun.dns_hijack.enabled`, and it cannot be combined with
`tun.auto_redirect`. UDP to a virtual address uses a per-flow session, so
replies come back from the address the application sent to.

## Named Outbounds

`server_addr` and `uuid` are still the outbound tagged `proxy`, and existing
configs keep using that pool. Additional endpoints live under `outbounds`.
`outbound_groups` can `selector` (manual), `failover` (ordered, with a probe
back to the higher-priority member only after repeated successes), or `urltest`
(lowest RTT, ignoring gaps inside `tolerance_ms`, default 30). Tags `direct`,
`block`, `blackhole`, and `forward` are reserved. A route `dst` must name one
of those or a declared tag. `proxy` is a valid destination only when
`server_addr` or an outbound named `proxy` exists. With no route list, the
catch-all is `default_outbound` when outbounds are set, and `proxy` otherwise.
Tunnel DNS (`listen_dns`, `tun.dns_hijack`, and the tunnel side of `dns_split`)
uses that same default, including failover. Rule mode is the default. Global
and direct mode also apply to split DNS and to TUN/REDIRECT sniffing. Global
mode still sends LAN and blocked addresses direct or blocked, and direct mode
still refuses a blocked address.

```json
"outbounds": {
  "tokyo": {"server_addr": "203.0.113.10:443", "uuid": "00000000-0000-0000-0000-000000000001", "tls": true}
},
"outbound_groups": {
  "auto": {"type": "failover", "members": ["proxy", "tokyo"], "fail_threshold": 3, "probe_interval_seconds": 60}
},
"default_outbound": "auto"
```

## QUIC Transport

QUIC is an optional second carrier for the same tunnel. It is off unless the
server sets `quic.enabled` and a client selects `"transport": "quic"`. The
gRPC listener keeps running, so gRPC and QUIC clients can share one server and
one port number (TCP for gRPC, UDP for QUIC). Both carriers run the same
handlers, so users, `proxy_sessions`, `dns_exchange` limits, and statistics
are shared: a user holding a QUIC session counts against the same per-user
limit as a gRPC one.

The server needs `ssl`. QUIC always uses TLS 1.3 with 0-RTT disabled.
`listen` defaults to the server's `listen` address. `max_idle_timeout_seconds`
defaults to 60 (maximum 600), `max_incoming_streams` (per connection) to 1024
(maximum 65536), `max_connections` to 4096 (maximum 65536), `enable_datagrams`
to true, and `alpn` to `h3`. Users must be UUIDs to use QUIC, because the
stream header carries the user id in binary. A peer that does not present a
known user within 10 seconds is disconnected before any proxy session exists.

```json
"quic": {"enabled": true, "listen": ":443", "max_idle_timeout_seconds": 60, "max_incoming_streams": 1024, "enable_datagrams": true}
```

On the client, `transport` applies to `server_addr`, and each named outbound
has its own `transport` and optional `quic` section. A named QUIC outbound with
no `quic` section uses the top-level one. QUIC needs `"tls": true`. It ignores
`mux` and rejects a uTLS `tls_fingerprint` and a per-outbound `pool`.
`keepalive_seconds` defaults to 15 and must be less than
`max_idle_timeout_seconds` (default 60). `alpn` must match the server.
The client keeps one QUIC connection per outbound and opens a stream per TCP
session, UDP session, or DNS exchange. UDP payloads travel as RFC 9221
datagrams when both sides enable them. A payload too large for a datagram
falls back to the session's stream. The QUIC socket uses the same protected
dialer as other egress, and a TUN network change moves new streams to a fresh
connection while open ones finish on the old one. To fall back to gRPC when
UDP is blocked, put a QUIC outbound and a gRPC outbound in a `failover` group.

```json
"transport": "quic",
"tls": true,
"quic": {"enable_datagrams": true, "keepalive_seconds": 15, "max_idle_timeout_seconds": 60}
```

quic-go may log that it could not raise the UDP receive buffer. Raise
`net.core.rmem_max` and `net.core.wmem_max` (about 7.5 MB) for full throughput.

## Split DNS

`dns_split` is off unless `"enabled": true`. While it is off, `listen_dns` and
`tun.dns_hijack` send every query through the tunnel. When it is on, the QNAME
is matched against `exact`, `domain`, `regex`, and `default` rules. `cidr`
rules are skipped, because a query has no address yet.

A `direct` name is resolved at `direct_server`, which must be an IP or
`ip:port` (a hostname would have to be resolved to learn where to resolve).
That socket uses the same protected dialer as the rest of Spaceship's egress
(`SO_MARK`, `IP_BOUND_IF` / `IP_UNICAST_IF`, and `api.SetSocketProtector`). A
UDP answer with `TC=1` is retried over TCP. `block` and `blackhole` names get
a synthetic `NXDOMAIN`, or `REFUSED` when `block_rcode` is `"refused"`.
`proxy` and `forward` names stay on the tunnel `DnsExchange` RPC.

A failure stays on the path that was selected. Direct does not fall back to
the tunnel, and the tunnel does not fall back to `direct_server`. Either
failure is `SERVFAIL`. `block_ipv6_dns` suppresses `AAAA` on both paths.
`cache_size` is an optional TTL cache of direct answers (`0` disables it, the
maximum is 65536). `Flush` drops that cache. `timeout_seconds` defaults to 3
and `max_in_flight` defaults to 256.

```json
"dns_split": {
  "enabled": true,
  "direct_server": "223.5.5.5:53",
  "block_rcode": "nxdomain",
  "timeout_seconds": 3,
  "max_in_flight": 256,
  "cache_size": 4096
}
```

## Management API

`-mgmt 127.0.0.1:19999` starts a JSON API on a loopback address. Every request
must come from a loopback peer with a loopback or `localhost` `Host` header,
which blocks DNS rebinding. `POST`, `PUT`, `PATCH`, and `DELETE` also refuse a
browser request from another origin, identified by `Origin` or by
`Sec-Fetch-Site`. If `SPACESHIP_MANAGEMENT_TOKEN` is set, or
`-mgmt-token-file` names a file holding a token, those methods also need
`Authorization: Bearer <token>`. Reads do not need the token. Without a
token, existing `POST /api/routes/test` callers keep working.

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Liveness |
| `GET /api/ready` | Readiness: verifies listeners are bound and performs an authenticated round trip (`Ping`) to the active tunnel server (`200` when ready, `503` otherwise). Optional query: `outbound=<tag>` |
| `GET /api/stats` | Totals, speeds, pool summary, per-outbound `outbounds`, `mode`, `active_flows`, `tproxy` limit counters |
| `GET /api/connections` | Active and recently closed flows. Query: `state` (`active`, `closed`, `all`), `egress`, `host`, `inbound`, `network`, `limit` |
| `DELETE /api/connections/{id}` | Cancel a flow and close its client connection |
| `GET /api/mode`, `PUT /api/mode` | Read or set `{"mode":"rule"}` (`rule`, `global`, `direct`) |
| `POST /api/routes/test` | Dry run: `{"target":"example.com"}` or `{"ip":"1.2.3.4","name":"example.com"}` |
| `POST /api/routes/reload` | Re-read every rule set now and swap them in together; a failure keeps the old sets |
| `POST /api/dns/flush` | Drop split-DNS cached answers and every FakeIP mapping |
| `GET /api/outbounds` | Pool summaries and outbound groups with their active member |
| `PUT /api/outbounds/{group}` | Switch a selector group: `{"member":"tag"}` |
| `POST /api/outbounds/probe` | Dial every pool until ready and report the time taken |
| `GET /api/events` | Server-Sent Events: `stats` every second, `activity` (opened and closed flows) at most every 500 ms |

The connection list, kill, and `activity` events need `flow_tracker`, which is
off by default. While it is off no per-flow state is kept and the data path is
unchanged.

```json
"flow_tracker": {
  "enabled": true,
  "max_active": 4096,
  "recent": 512
}
```

`max_active` (default 4096, at most 65536) caps tracked active flows; flows
beyond it are proxied but not listed. `recent` (default 512, at most 4096)
is the ring of closed flows. A record holds the inbound (`socks5`, `http`,
`redirect`, `tproxy`, `tun`), network, source, target, sniffed host and protocol,
matched rule, egress, pooled tunnel connection id, start and end times, and
bytes sent and received. A SOCKS UDP association and a TUN UDP NAT mapping are
one flow each, with target `*`. A kernel-spliced copy publishes its byte
counts every 64 KiB and at close. At most 8 event streams run at once.
Flushing DNS makes applications that cached a FakeIP address re-resolve: the
stale address is refused until DNS assigns it again.

Embedders can call the same operations on `api.Launcher`: `SetOutboundMode`,
`TestRoute`, `SnapshotConnections`, `CloseConnection`, `FlushDNS`,
`ReloadRoutes`, `ProbeOutbounds`, `OutboundGroups`, `SelectOutbound`, and
`CheckReady`.

## systemd Integration

When `NOTIFY_SOCKET` is set, Spaceship supports `systemd` readiness and runtime
watchdog notifications without external dependencies:

- `READY=1` is sent only after all configured listeners (and the `-mgmt` HTTP
  server, if enabled) are bound. Units can use `Type=notify` instead of polling
  listening ports.
- `STOPPING=1` is sent as soon as `SIGTERM` or `SIGINT` arrives.
- When `WatchdogSec=` is configured (`WATCHDOG_USEC`), Spaceship runs a local
  liveness check (launcher/listener locks and local `/api/health` when `-mgmt`
  is enabled — never remote network reachability) at half the watchdog interval
  and sends `WATCHDOG=1` only when healthy, allowing systemd to restart a hung
  process.

Example capabilities for a non-root Linux TPROXY gateway unit:

```ini
[Service]
Type=notify
WatchdogSec=30s
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
```

## Benchmarks

Measured in a Linux container (`go1.27.4`, `linux/arm64`, 12 vCPU on Apple M6, `-benchtime=200ms`) over loopback. All throughput numbers reflect end-to-end client-to-server-to-target traffic through Spaceship's transport stack.

### Bulk TCP Streaming (Continuous 1 MiB Transfer)

| Transport | Throughput | Per-1MiB Time |
|---|---:|---:|
| Direct TCP (Linux `splice`) | **14,493 MB/s** | 144.7 µs |
| gRPC Tunnel (`h2c`) | **7,126 MB/s** | 294.3 µs |
| gRPC Tunnel (`TLS 1.3 / h2`) | **3,500 MB/s** | 599.2 µs |

### Bidirectional TCP Tunnel Speed & Latency by Payload Size

Single long-lived session echoing chunks of the given size (round-trip wire volume = `2 × payload size`):

| Payload Size | Direct TCP | gRPC Tunnel (`h2c`) | gRPC Tunnel (`TLS 1.3 / h2`) |
|---|---:|---:|---:|
| **16 B** | 3.65 MB/s (8.8 µs) | 1.47 MB/s (21.8 µs) | 1.25 MB/s (25.6 µs) |
| **64 B** | 15.59 MB/s (8.2 µs) | 5.66 MB/s (22.6 µs) | 5.33 MB/s (24.0 µs) |
| **256 B** | 53.03 MB/s (9.7 µs) | 23.57 MB/s (21.7 µs) | 21.23 MB/s (24.1 µs) |
| **1 KiB** | 181.8 MB/s (11.3 µs) | 91.1 MB/s (22.5 µs) | 91.3 MB/s (22.4 µs) |
| **8 KiB** | 1,047 MB/s (15.6 µs) | 622.0 MB/s (26.3 µs) | 416.0 MB/s (39.4 µs) |
| **16 KiB** | 1,130 MB/s (29.0 µs) | 855.1 MB/s (38.3 µs) | 600.6 MB/s (54.6 µs) |
| **1 MiB** | 6,620 MB/s (316.8 µs) | **4,572 MB/s** (458.6 µs) | **2,895 MB/s** (724.4 µs) |

- **TCP session setup** (open stream + target dial + accept): **121.8 µs** avg (p50 101.3 µs).

### Concurrent TCP Scaling (`h2c`, 32 KiB Chunks)

| Concurrent Sessions | Aggregate Throughput | Per-Op Latency |
|---:|---:|---:|
| 1 | 2,021 MB/s | 32.4 µs |
| 8 | 3,368 MB/s | 19.5 µs |
| 32 | **5,672 MB/s** | 11.6 µs |

### Buffer Size Tuning (`"buffer"` Config in KiB, `h2c`)

| Buffer Size | 1-Session Bulk (1 MiB) | 8-Session Concurrent (32 KiB) | Bulk Allocs / MiB |
|---:|---:|---:|---:|
| 16 KiB | 3,732 MB/s | 3,266 MB/s | 928 |
| 64 KiB | 5,019 MB/s | 3,599 MB/s | 253 |
| **256 KiB (default)** | **4,707 MB/s** | **3,642 MB/s** | **78** |
| 1024 KiB | 4,940 MB/s | 3,689 MB/s | 36 |
| 4095 KiB | 4,917 MB/s | 3,184 MB/s | 37 |

### UDP Tunnel & DNS over gRPC (`h2c`)

| Workload | Throughput | Latency (avg / p50) | Allocs / op |
|---|---:|---:|---:|
| UDP Tunnel — **64 B** | 5.0 MB/s | 25.6 µs / 23.7 µs | 25 |
| UDP Tunnel — **512 B** | 43.6 MB/s | 23.5 µs / 23.8 µs | 25 |
| UDP Tunnel — **1,400 B** (MTU) | 118.9 MB/s | 23.6 µs / 24.4 µs | 15 |
| UDP Tunnel — **8 KiB** | 468.9 MB/s | 34.9 µs / 32.2 µs | 15 |
| DNS Exchange — serial | — | 62.7 µs | 242 |
| DNS Exchange — parallel | — | 25.8 µs | 242 |

### Internal Hot-Path Microbenchmarks

| Component | Operation | Time / op | Alloc / op |
|---|---|---:|---:|
| Codec | `ProxyCodec` marshal (16 B – 256 KiB) | 57.5 – 94.0 ns | 16 B / 1 alloc |
| Codec | `ProxyCodec` unmarshal (16 B – 256 KiB) | 13.3 – 15.7 ns | **0 B / 0 allocs** |
| Pool | `ConnQueue` checkout (busy / parallel) | 35.7 ns / 188.6 ns | 28 B / 2 allocs |
| Sniffer | Non-HTTP (1,400 B) / TLS SNI / HTTP Host | 94.9 ns / 108.5 ns / 184.1 ns | 2 / 4 / 5 allocs |
| Router | CIDR match (2,048 prefixes, 2 lookups/op) | 38.3 ns | **0 B / 0 allocs** |

Reproduce locally:

```shell
go test -run='^$' -bench='^BenchmarkDirect_(TCPStream|Proxy)$' -benchtime=200ms ./internal/transport/direct
go test -run='^$' -bench='^Benchmark(ProxyCodec_(MarshalPayload|UnmarshalPayload)|EndToEnd_(TCPStream|TCPStreamTLS|TCPTunnel|TCPTunnelTLS|TCPTunnelParallel|TCPTunnelBufferSize|TCPSessionSetup|UDPTunnel|DNSExchange))$' -benchtime=200ms ./internal/transport/rpc
go test -run='^$' -bench='^BenchmarkConnQueueGetConn(Parallel|Busy)?$' -benchtime=200ms ./internal/transport/rpc/client
go test -run='^$' -bench='^BenchmarkClassify$' -benchtime=200ms ./internal/sniff
go test -run='^$' -bench='^BenchmarkRouteMatchCIDR$' -benchtime=200ms ./internal/router
```

## Nginx Reserve Proxy Configuration

```nginx
...
    location /proxy. {
        grpc_intercept_errors on;
        grpc_socket_keepalive on;
        grpc_send_timeout 3600s;
        grpc_read_timeout 3600s;
        grpc_pass grpc://127.0.0.1:12345;
    }
...
```

Note that `proxy` is the current proto source package name

## Safety

Spaceship speaks gRPC. Without `ssl`, the server uses insecure credentials
(`h2c`) and should sit behind a TLS reverse proxy such as the Nginx snippet
above. With `ssl.cert` and `ssl.key`, the server terminates TLS 1.3 itself
(`h2`) and can be reached directly. Optional `fallback` keeps that certificate
but advertises `h2` and `http/1.1`. Ordinary HTTP, and gRPC requests that do
not present a configured user id, are reverse-proxied to `fallback.addr`
(a local decoy) with no `grpc-status` header. A request that does present one
is still Spaceship gRPC. Leave `fallback` unset to keep `grpc.Server.Serve`,
which is the path measured in the benchmarks above. The decoy path uses
`ServeHTTP` after one TLS handshake and advertises the same
`MaxConcurrentStreams` (4096) as that native server. It does not add an HTTP
idle timeout, so a mux pool is reaped by the same keepalive as `grpc.Serve`.
The published throughput numbers are the native path; this change does not
re-measure them. The decoy keeps the caller's `Host` header. Use `fallback`
when a probe must see a normal site. Clients set `"tls": true` and may select a
uTLS ClientHello with `tls_fingerprint`: `chrome` (default when TLS is on and
the field is omitted), `firefox`, `safari`, `edge`, `ios`, `randomized`, or
`none` / `golang` for Go's standard `crypto/tls`.

The client `pool` section watches the gRPC connections for TCP degradation and
can rotate them. Omit the section to keep reactive detection on and proactive
rotation off. `max_conn_age` (seconds) and `max_conn_bytes_mib` turn on jittered
drain-and-replace. `drain_timeout` (seconds) bounds how long a draining
connection waits for active streams; zero waits until those streams finish.
`disable_degradation_detection` turns the reactive path off. A pooled
connection that loses its transport reconnects in the background.

## Development Status

The program is still under development. Contributions via pull requests are greatly appreciated.

## Legal Disclaimer

This program is provided "as is," with no warranties or guarantees. It is available only to repository members, and
sharing it with others is strictly prohibited. Users must adhere to the laws of their respective countries. **Any
illegal use of this program is strictly prohibited.**
