# 03 — `sfw.ko` Event-Driven `AF_UNIX` Capability Broker, 5-Chain Firewall & Stateful NAT

`sfw` (**Socket Firewall**) replaces Netfilter (`CONFIG_NETFILTER is not set`) across both **IPv4 (`AF_INET`)** and **IPv6 (`AF_INET6`)**, separating socket binding/connect capability enforcement from binary/file access so network-facing processes can never directly manipulate the host routing/NAT stack:

1. **Event-Driven Root-Owned `AF_UNIX` Socket Capability Broker (`sfwd`)** ([modules/sfw/sfw_main.c](../modules/sfw/sfw_main.c)) — Converts all userspace localhost (`127.0.0.1` / `::1`) and external TCP/UDP socket operations into kernel-authenticated local `AF_UNIX` streams and datagram pipes via `/run/pressure/sfw/mux.sock`.
2. **Live Dual-Stack 5-Chain Packet Filter & Stateful NAT44/NAT66 Engine** ([modules/sfw/sfw_nat_fwd.c](../modules/sfw/sfw_nat_fwd.c)) — Inspects, filters, state-tracks (`16,384` flows), and NAT-rewrites routed and local IPv4/IPv6 packets at runtime via `/proc/pressure_sfw/*` (preserving Pariwall `inner0`/`lan0` gateway forwarding, `sfw-dhcp`, and QuadTap compatibility).

---

## 1. Event-Driven `AF_UNIX` Capability Broker (`sfw_main.c`)

### 1.1 Zero-Kthread-Per-Socket Event Engine (`sfw_wq`)
Earlier revisions spawned a dedicated kernel thread per socket. `sfw_main.c` now uses a scalable, non-blocking event-driven architecture:
- A single accept listener kthread (`sfwd`) accepts control connections on `/run/pressure/sfw/mux.sock` (`0666`, root-owned) while all socket pumping and RPC dispatch run asynchronously on `sfw_wq` (`alloc_workqueue("sfw_wq", WQ_UNBOUND | WQ_MEM_RECLAIM, 0)`).
- Both the `AF_UNIX` socket and kernel `AF_INET`/`AF_INET6` socket hook `sk_data_ready`, `sk_write_space`, and `sk_state_change` callbacks (`sfw_ip_data_ready`, `sfw_unix_data_ready`, etc.), waking `sfw_pump_work` only when data or TCP state transitions arrive—supporting thousands of concurrent sockets with zero idle kernel threads and full backpressure propagation.

### 1.2 Native Stream & Datagram Pipe Modes (`poll`/`epoll`/`read`/`write` Ready)
When opening or accepting a brokered socket, clients negotiate high-throughput data-plane pipes via `SFW_PROTO_MAGIC` (`'SFW2'`):
- **`SFW_FLAG_STREAM_PIPE` (`TCP` / `SOCK_STREAM`)**: After `SFW_OP_CONNECT` or `SFW_OP_ACCEPT` succeeds, the `AF_UNIX` FD transitions into a **pure unframed byte stream** relayed bidirectionally (`64 KiB` bounce buffer per work slice) to the kernel TCP socket. Standard `read()`, `write()`, `readv()`, `writev()`, `send()`, `recv()`, `poll()`, `select()`, and `epoll()` work **natively on the returned FD** with zero per-call RPC framing overhead!
- **`SFW_FLAG_DGRAM_PIPE` (`UDP` / `SOCK_DGRAM`)**: Transitions the `AF_UNIX` FD into a non-blocking framed datagram pipe exchanging `struct sfw_dgram_frame` headers (`addr_family`, `port`, `flags`, `payload_len`, `addr`) + payload, giving UDP sockets native `EPOLLIN`/`EPOLLOUT` readiness and zero-RPC `sendto`/`recvfrom`.
- **`SFW_FLAG_NOTIFY_READY` (Non-Blocking `listen` / `epoll` Accept)**: Causes `sfwd` to emit a 1-byte readiness pulse on the listener `AF_UNIX` FD whenever the kernel TCP accept queue becomes non-empty, allowing event loops (`nginx`, `haproxy`, `node`, `asyncio`, `php-fpm`) to `epoll_wait()` directly on listening sockets!
- **`SFW_FLAG_CTRL_BY_TOKEN` (Out-of-Band Control Channel)**: Allows post-transition `getsockname`, `getpeername`, `setsockopt`, `getsockopt` (`SO_ERROR`), and `shutdown` operations over a lightweight shared control socket keyed by the 64-bit `handle_token` and verified against the owner's cryptographic principal.

### 1.3 Broker Hardening & Subject-Scoped Authorization
- **Unforgeable Kernel Credentials**: Extracts caller PID and credentials via `SO_PASSCRED` + `SCM_CREDENTIALS` (`kernel_recvmsg`) and binds every handle to `struct pressure_sfw_principal` (`kpriv_uid`, `session_priv_id`, `pub_uid`, `subj_label[32]`). Cross-principal or expired-session token reuse is rejected (`-EPERM`).
- **Anti-Spoofing & Socket Type Hard-Stops**:
  - Blocks `SOCK_RAW` (`-EPROTONOSUPPORT`); only `SOCK_STREAM` (`TCP`) and `SOCK_DGRAM` (`UDP`) are permitted (`sfw-dhcp` uses `SOCK_DGRAM` port `67`/`68` with `SO_BINDTODEVICE` + `SO_BROADCAST`).
  - Blocks `ifname="lo"` spoofing on non-loopback destination IPs (`-EINVAL`).
  - Enforces `CAP_NET_BIND_SERVICE` (`inet_port_requires_bind_service`) on privileged ports `< 1024`.
- **Automatic `REMOTE` Provenance Taint**: Accepting or receiving packets from any non-loopback peer (`!127.0.0.0/8` and `!::1`) atomically taints the task (`pressure_taint_task_remote`) and its `AF_UNIX` socket (`pressure_taint_unix_sock_remote`) as `PRESSURE_PROV_REMOTE`.
- **Subject-Scoped `sfw_socket` Rules**: `sfw_firewall_rule` includes `subj_label[32]` (`*`, `subj:prefix*`, or exact `subj:...`), allowing fine-grained rules such as letting only `subj:daemon_nginx` bind `80-443` or explicitly denying `subj:rt_java` outbound JNDI ports `389/636/1099/1389`.

### 1.4 `SFW2` Wire Operations (`1..16`)
| Opcode | Purpose |
| :--- | :--- |
| `SFW_OP_OPEN` (`1`) | Creates kernel `AF_INET`/`AF_INET6` `SOCK_STREAM` or `SOCK_DGRAM` socket (`sock_create_kern`), binds principal, returns 64-bit `handle_token`. |
| `SFW_OP_BIND` (`2`) | Enforces `CAP_NET_BIND_SERVICE`, `"lo"` anti-spoofing, and `pressure_sfw_authorize[6](SFW_DIR_BIND)`, then `kernel_bind()`. |
| `SFW_OP_LISTEN` (`3`) | `kernel_listen()` + optional `SFW_FLAG_NOTIFY_READY` accept-queue readiness pulse. |
| `SFW_OP_ACCEPT` (`4`) | Validates listener principal, accepts inbound TCP peer, authorizes `SFW_DIR_RECV`, taints `REMOTE` if external, and optionally activates `SFW_FLAG_STREAM_PIPE`. |
| `SFW_OP_CONNECT` (`5`) | Applies local broker `DNAT`, authorizes `SFW_DIR_CONNECT`, supports non-blocking `SFW_FLAG_NONBLOCK` (`-EINPROGRESS`), and activates `SFW_FLAG_STREAM_PIPE` / `SFW_FLAG_DGRAM_PIPE`. |
| `SFW_OP_SEND` / `RECV` (`6`, `7`) | Legacy framed stream send/recv (retained for backward compatibility alongside `STREAM_PIPE`). |
| `SFW_OP_CLOSE` (`8`) | Closes handle and schedules asynchronous RCU/workqueue teardown. |
| `SFW_OP_SENDTO` / `RECVFROM` (`9`, `10`) | Per-datagram authorized UDP transmit/receive (also supported natively over `DGRAM_PIPE`). |
| `SFW_OP_POLL` (`11`) | Queries underlying `ip_sock->ops->poll()` readiness mask. |
| `SFW_OP_GETSOCKNAME` / `GETPEERNAME` (`12`, `13`) | Queries bound local or connected peer `sockaddr` (directly or via `SFW_FLAG_CTRL_BY_TOKEN`). |
| `SFW_OP_SETSOCKOPT` / `GETSOCKOPT` (`14`, `16`) | Whitelisted socket options (`SO_REUSEADDR`, `SO_REUSEPORT`, `SO_KEEPALIVE`, `SO_BROADCAST`, `TCP_NODELAY`, `IPV6_V6ONLY`) and `SO_ERROR` inspection for non-blocking `connect()`. |
| `SFW_OP_SHUTDOWN` (`15`) | Clean TCP half-close (`SHUT_RD`, `SHUT_WR`, `SHUT_RDWR`). |

---

## 2. Live Dual-Stack 5-Chain Firewall & Stateful NAT44/NAT66 (`sfw_nat_fwd.c`)

- **5-Chain Pipeline**: `PREROUTING` (reverse-`MASQUERADE`/`SNAT` + inbound `DNAT` + filter) $\rightarrow$ routing $\rightarrow$ `INPUT` or `FORWARD` $\rightarrow$ `OUTPUT` (local filter + local `DNAT` + reroute) $\rightarrow$ `POSTROUTING` (reverse-`DNAT` + outbound `SNAT`/`MASQUERADE` + filter).
- **16,384-Flow Stateful `conntrack` & `conntrack6`**: Dual IPv4/IPv6 hash tables (`MAX_CONNTRACK = 16384`) with proactive expired-flow eviction when `>= 75%` full, ICMPv6 Neighbor/Router Discovery (`130..136`, `143`) L2 permit, and stateful `IPPROTO_ICMPV6` echo request/reply tracking (`128`/`129`).
- **Checksum-Accurate NAT44 & NAT66**: Uses `csum_replace4` / `inet_proto_csum_replace4` for IPv4 and `csum_ipv6_magic` / `inet_proto_csum_replace16` for IPv6 across TCP, UDP, and ICMPv6.
- **`/proc/pressure_sfw/{chains,nat,conntrack,stats,txn}`**: Supports atomic two-phase reload (`begin` $\rightarrow$ `prepare` $\rightarrow$ `commit` / `abort` / `mark_degraded`) coordinated with `sure load`.

---

## 3. Userspace Client Libraries, `LD_PRELOAD` Shim & Helpers

- **`libpressuresock`** ([libpressuresock.h](../userspace/libpressure/libpressuresock.h), [libpressuresock.c](../userspace/libpressure/libpressuresock.c)): Negotiates `SFW_FLAG_STREAM_PIPE`, `SFW_FLAG_DGRAM_PIPE`, `SFW_FLAG_NOTIFY_READY`, and `SFW_FLAG_CTRL_BY_TOKEN` automatically (with per-thread cached control channel for out-of-band `getsockopt`/`getsockname`/`shutdown` calls) and exposes `pg_getsockopt_error()`, `pg_set_nonblock()`, `pg_socket`, `pg_connect_sa`, `pg_bind_sa`, `pg_listen`, `pg_accept_sa`, `pg_sendto_sa`, `pg_recvfrom_sa`, etc.
- **`libpressureshim.so`** ([libpressureshim.c](../userspace/libpressure/libpressureshim.c)): Full POSIX `LD_PRELOAD` interposer covering `socket`, `bind`, `listen`, `accept`, `accept4`, `connect` (including non-blocking `EINPROGRESS` + `getsockopt(SO_ERROR)`), `send`, `recv`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `read`, `write`, `readv`, `writev`, `poll`, `ppoll`, `fcntl`, `setsockopt`, `getsockopt`, `getsockname`, `getpeername`, `shutdown`, `dup`/`dup2`/`dup3`, and `close`—plus native `epoll_ctl`/`epoll_wait` compatibility via `STREAM_PIPE` / `DGRAM_PIPE` / `NOTIFY_READY`!
- **`sfw` Helpers**: `sfw` CLI ([sfw_cli.c](../userspace/sfw/sfw_cli.c)), `sfw-dhcp` ([sfw_dhcp.c](../userspace/sfw/sfw_dhcp.c)), `sfw-resolve` ([sfw_resolve.c](../userspace/sfw/sfw_resolve.c)), and (on `PRESSURE_PROFILE=desktop`) `sfw-curl` ([sfw_curl.c](../userspace/sfw/sfw_curl.c)) and `sfw-connect` ([sfw_connect.c](../userspace/sfw/sfw_connect.c)).
