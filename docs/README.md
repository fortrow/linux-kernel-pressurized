# Pressure Security Architecture & `sfw` — Technical Documentation

This directory documents every kernel patch, Linux Security Module (LSM) component, loadable kernel module (`sfw.ko`), authentication daemon (`pressure-authd`), PAM module (`pam_pressure.so`), library, policy language, binary/runtime policy generator, and verification harness implemented atop **Linux 7.3.5** on branch `custom-kernel` (baseline tag `v7.3.5`).

---

## Documentation Index

| Document | Scope |
| :--- | :--- |
| **[01-kernel-core-patches.md](01-kernel-core-patches.md)** | Upstream Linux 7.3.5 patches across VFS (`fs/file.c`, `fdtable.h`, `pressure_vfs.h` shell FD `3..63` reservation & interpreter close-loop compatibility), `/proc/<pid>/fd`, LSM framework hooks, UAPI v1/v2 xattrs & `SFW2` pipe flags (`sfw.h`), Netfilter removal, and dual-stack IPv4/IPv6 5-chain hooks. |
| **[02-pressure-lsm.md](02-pressure-lsm.md)** | The `pressure` LSM (`security/pressure/`): `server` vs. `desktop` Kconfig split, 30-bit SipHash Feistel FD cipher, 3-strike `SIGKILL` engine, O(1) RCU policy packs (`16,384` rules + per-open-FD cache), `execve` domain transitions, `BOOT_SEALED` stage, SHA-256 v2 xattr integrity, Boot Access Manifest, `minimum`/`targeted`/`strict`/`mls` modes, 64-bit Bell-LaPadula MLS, and 17-node `securityfs` API. |
| **[03-sfw-firewall-and-nat.md](03-sfw-firewall-and-nat.md)** | `sfw.ko` (`modules/sfw/`), `libpressuresock`, `libpressureshim.so`, `sfw-connect`, `sfw-dhcp`, and `sfw` CLI: event-driven `sfw_wq` `AF_UNIX` capability broker (`SFW_FLAG_STREAM_PIPE` / `SFW_FLAG_DGRAM_PIPE`), native `poll`/`epoll`/`read`/`write`, subject-scoped `sfw_socket` rules, `16,384`-flow `conntrack`/`conntrack6`, and live `NAT44`/`NAT66` (Pariwall & QuadTap compatible). |
| **[04-authd-pam-and-press.md](04-authd-pam-and-press.md)** | `pressure-authd`, `pressure-authctl`, `pam_pressure.so`, `pressure-authd.service`, and `press`: `HKDF-SHA256` + `AES-256-GCM` / `PBKDF2` vault (with FIPS mode), random non-sequential UIDs/GIDs, atomic POSIX `/etc` sync, one-time kernel UID tickets, and monotonic `self_confine`. |
| **[05-sure-and-policy-language.md](05-sure-and-policy-language.md)** | `sure` CLI, complete declarative `.pr` grammar (`transition`, `set mode`, `set stage boot_sealed`, v2 `sha256`/`mls` labels, `boot_manifest`, `anon_jit`, `posix_fd`, subject-scoped `sfw_socket`), production generators (`analyze-elf`, `scan-runtime` for PHP/Java/Python/JS/Ruby/Perl/Lua/.NET/Shell, `import-fc`, `boot-dump`), and `server.pr` / `interpreters.pr` / `developer.pr` / `desktop.pr`. |
| **[06-build-qemu-and-testing.md](06-build-qemu-and-testing.md)** | `PRESSURE_PROFILE=server|desktop` build workflow (`dev/Makefile`, `configs/`), kernel attack-surface hardening, initramfs builder, QEMU/KVM runner, GDB debugging, and end-to-end automated verification. |

---

## Architectural Pillars

1. **Non-Monotonic Encrypted Descriptors with Seamless Interpreter Compatibility**:
   Confined tasks receive 31-bit SipHash Feistel public descriptors (`0x40000000 | cipher30`) backed by random private `fdtable` slots (`>= 64`). Private slots `3..63` are reserved for verified non-`REMOTE` shell redirections (`exec 3>&1`, `9>/var/lock/...`), and unflagged small-integer `close(3..max_fd)` subprocess cleanup loops in Python, PHP, Java, Node, Ruby, Perl, and Bash return `-EBADF` quietly without burning 3-strike tokens—while forged `0x40xxxxxx` guesses, `/proc/<pid>/fd` enumeration, and `REMOTE` `dup2(> 2)` trigger immediate audit strikes (`force_sig(SIGKILL)` on strike #3).
2. **Lockless O(1) RCU Policy Engine, `execve` Transitions & `BOOT_SEALED`**:
   Policies compile into RCU-swapped `struct pressure_policy_pack` snapshots (`16,384` general rules indexed by a 1024-bucket `(subj, obj)` hash table, `1,024` `execve` transition rules, `2,048` `sfw_socket` rules, and `2,048` `unix_socket` rules) plus an O(1) per-open-FD permission cache in `pressure_file_blob`. System daemons transition automatically on `execve()` without human login, and headless cloud servers lock out post-boot tampering via `set stage boot_sealed;`.
3. **SHA-256 Binary/Script Integrity, Boot Manifest, Modes & 64-Bit MLS**:
   `security.pressure` v2 xattrs (`PRS2`) pin expected SHA-256 digests verified by the kernel on `execve()`, `open(FMODE_READ)`, `mmap(PROT_EXEC)`, and `mprotect(PROT_EXEC)` (cached per `(i_version, mtime_sec)` and invalidated on write). Administrators can select `minimum`, `targeted`, `strict`, or `mls` enforcement modes (with 64-bit Bell-LaPadula `no-read-up` / `no-write-down` dominance) and enforce a cryptographic golden Boot Access Manifest (`boot_manifest`).
4. **Multi-Language Runtime Hardening & Local-Developer Workflow (`sure` Generators)**:
   Managed runtimes (PHP/PHP-FPM, Java/JVM, Python, Node/Deno/Bun, Ruby, Perl, Lua/LuaJIT, .NET, Bash/sh) receive scoped `anon_jit` and `posix_fd` grants while `REMOTE`-tainted processes are hard-stopped from `execve()`, `mknod()`, `setuid()`, `ptrace()`, module loading, and JNDI LDAP/RMI callbacks (`389/636/1099/1389` — neutralizing **Log4Shell / Java4Shell**). Local developers use `developer.pr` (`targeted` mode) for friction-free coding, while production images enforce binary-by-binary policies synthesized by `sure analyze-elf` and `sure scan-runtime`.
5. **Event-Driven `sfw` (`sfw.ko`) Capability Broker Replacing Netfilter (IPv4 + IPv6)**:
   `CONFIG_NETFILTER` is disabled. Userspace cannot create raw `AF_INET`, `AF_INET6`, or `AF_PACKET` sockets; all IPv4/IPv6 operations traverse `/run/pressure/sfw/mux.sock` managed by `sfwd`'s event-driven `sfw_wq` engine (`SFW_FLAG_STREAM_PIPE` / `SFW_FLAG_DGRAM_PIPE` with zero-kthread-per-socket overhead and native `epoll`/`poll`/`read`/`write`), paired with 5-chain stateful filtering (`conntrack`/`conntrack6`, `16,384` flows) and `NAT44`/`NAT66` (preserving Pariwall and QuadTap).

```mermaid
flowchart TD
    subgraph Userspace["Userspace Applications, Runtimes & Tooling"]
        App["Confined Binary / Managed Runtime<br/>(31-bit Feistel FDs + Scoped JIT + SHA-256 Pin)"]
        Press["press CLI<br/>(enforce / login / start-daemon / exec / auto)"]
        Sure["sure CLI + .pr Compiler & Generators<br/>(check / load / analyze-elf / scan-runtime / import-fc)"]
        SfwCli["sfw CLI + sfw-dhcp / sfw-resolve<br/>(+ sfw-connect / sfw-curl on desktop)"]
        Authd["pressure-authd + pam_pressure.so<br/>(AES-256-GCM + PBKDF2 Vault)"]
    end

    subgraph Kernel["Patched Linux 7.3.5 Kernel (server | desktop)"]
        VFS["Patched VFS & /proc/pid/fd<br/>(Slots 3..63 Shell Reserve + Slots >=64 Random Cipher)"]
        LSM["Pressure LSM (O(1) RCU Pack)<br/>(Transitions, Modes, 64-bit MLS, SHA-256, Boot Manifest)"]
        SecFS["/sys/kernel/security/pressure/* (17 Nodes)"]
        SfwMux["sfw.ko: Event-Driven sfwd Broker<br/>(sfw_wq + Native AF_UNIX Stream/Dgram Pipes)"]
        SfwNat["sfw.ko: Dual-Stack 5-Chain & NAT44/NAT66<br/>(/proc/pressure_sfw/* — 16k Conntrack)"]
        NetStack["IPv4 & IPv6 Stack Hooks<br/>(net/ipv4/*, net/ipv6/* — Zero Netfilter)"]
    end

    Press -->|PAM RPC| Authd
    Authd -->|authd_register / users / auth_grant| SecFS
    Sure -->|Two-Phase Commit .pr + seal-boot| SecFS
    Sure -->|chains & nat| SfwNat
    SfwCli --> SecFS
    SfwCli --> SfwNat
    App -->|Encrypted pub_fd + Per-FD Cache| VFS
    VFS -->|Decode & O(1) Lookup| LSM
    App -->|libpressuresock / libpressureshim.so| SfwMux
    SfwMux -->|Subject + Principal + CIDR/Port Auth| LSM
    SfwMux -->|Event-Driven TCP/UDP Relay| NetStack
    NetStack <-->|5-Chain Hooks| SfwNat
```

---

## Key Repository Layout

### A. Patched & Added Core Kernel Files
| File | Summary |
| :--- | :--- |
| [include/uapi/linux/lsm.h](../include/uapi/linux/lsm.h), [include/linux/lsm_count.h](../include/linux/lsm_count.h) | Registers `LSM_ID_PRESSURE` (`114`) and `PRESSURE_ENABLED`. |
| [include/linux/lsm_hook_defs.h](../include/linux/lsm_hook_defs.h), [include/linux/security.h](../include/linux/security.h), [security/security.c](../security/security.c) | Declares and exports `security_file_fd_lookup()` and `security_proc_fd_access()`. |
| [include/linux/pressure_vfs.h](../include/linux/pressure_vfs.h), [include/linux/fdtable.h](../include/linux/fdtable.h), [fs/file.c](../fs/file.c), [fs/proc/fd.c](../fs/proc/fd.c) | 30-bit Feistel FD hooks, `PRESSURE_SHELL_DUP_MAX` (`3..63`) shell redirection support, `PRESSURE_MIN_RAND_PRIV_FD` (`64`), quiet small-int `close()` cleanup, and `/proc/<pid>/fd` lockdown. |
| [include/uapi/linux/sfw.h](../include/uapi/linux/sfw.h) | Shared UAPI: `BOOT_SEALED`, `PRESSURE_MODE_*`, `PRESSURE_BOOT_MANIFEST_*`, `PEV_ANON_JIT`, `PEV_POSIX_FD`, `pressure_xattr_disk_v2` (`PRS2`), `SFW2` pipe flags (`STREAM_PIPE`, `DGRAM_PIPE`, `NOTIFY_READY`, `CTRL_BY_TOKEN`), `sfw_dgram_frame`, and subject-scoped `sfw_firewall_rule`. |
| [include/linux/sfw_pkt.h](../include/linux/sfw_pkt.h), `net/ipv4/*`, `net/ipv6/*` | Dual-stack 5-chain packet hooks (`PREROUTING`, `INPUT`, `FORWARD`, `OUTPUT`, `POSTROUTING`) without Netfilter. |

### B. `pressure` Linux Security Module (`security/pressure/`)
| File | Summary |
| :--- | :--- |
| [Kconfig](../security/pressure/Kconfig), [Makefile](../security/pressure/Makefile) | `CONFIG_SECURITY_PRESSURE` (selects `CRYPTO_LIB_SHA256`) and `CONFIG_SECURITY_PRESSURE_DESKTOP` build split. |
| [pressure.h](../security/pressure/pressure.h) | Security blobs (with MLS, SHA-256 verification cache, and per-FD policy cache), `16,384`-rule limits, transition structs, and violation codes (`1..24`). |
| [fd_crypto.c](../security/pressure/fd_crypto.c) | 6-round 30-bit SipHash Feistel FD bijection, 256-entry audit ring, and 3-strike `SIGKILL` engine. |
| [ident_policy.c](../security/pressure/ident_policy.c) | Lockless RCU `pressure_policy_pack`, O(1) `exact_ht[1024]` & `trans_ht[256]`, secret `kpriv_uid` registry, UID tickets, `/dev` & `net_device` confinement, v1/v2 xattr loader, and subject-scoped `sfw` authorization. |
| [integrity_mls.c](../security/pressure/integrity_mls.c) | Streaming kernel SHA-256 file integrity verifier, 64-bit Bell-LaPadula MLS dominance checks, and Boot Access Manifest recorder/enforcer (`boot_graph_sha256`). |
| [lsm_hooks.c](../security/pressure/lsm_hooks.c) | LSM hooks covering `execve` transitions, per-FD cached `file_permission`, `mmap`/`mprotect` (`anon_jit` & `.so` relocations), `REMOTE_WRITTEN` taint, `ptrace`, `task_kill`, `kernel_read_file`/`module_request`, `setuid`, and `AF_UNIX` / `sfw` socket checks. |
| [securityfs.c](../security/pressure/securityfs.c) | 17-node `/sys/kernel/security/pressure/` control plane (`status`, `enforce`, `mode`, `stage`, `transitions`, `boot_manifest`, `label_path` v2, `policy`, `sfw_rules`, `unix_rules`, `txn`, etc.). |

### C. `sfw.ko` Loadable Kernel Module (`modules/sfw/`)
| File | Summary |
| :--- | :--- |
| [sfw_main.c](../modules/sfw/sfw_main.c) | Event-driven `sfw_wq` `AF_UNIX` capability broker (`STREAM_PIPE`, `DGRAM_PIPE`, `NOTIFY_READY`, `CTRL_BY_TOKEN`, `GETSOCKOPT`, `SOCK_RAW` & `"lo"` spoofing blocks, cryptographic principal validation). |
| [sfw_nat_fwd.c](../modules/sfw/sfw_nat_fwd.c) | Dual-stack 5-chain packet filter, `16,384`-entry `conntrack`/`conntrack6` with early eviction & ICMPv6 stateful echo tracking, and `NAT44`/`NAT66` (`csum_ipv6_magic`). |

### D. Userspace Daemons, Libraries, Generators & Policies (`userspace/`)
| File | Summary |
| :--- | :--- |
| [Makefile](../userspace/Makefile) | Hardened `PRESSURE_PROFILE=server\|desktop` build (`-fPIE -pie`, full RELRO, `-fcf-protection=full`, `-D_FORTIFY_SOURCE=3`). |
| [sure/sure.c](../userspace/sure/sure.c), [sure/policy_parser.c](../userspace/sure/policy_parser.c), [sure/sure_generate.c](../userspace/sure/sure_generate.c), [sure/sure_sha256.h](../userspace/sure/sure_sha256.h) | `.pr` compiler/two-phase loader + `analyze-elf`, `scan-runtime` (PHP, Java, Python, JS/TS, Ruby, Perl, Lua, .NET, Shell), `import-fc`, `boot-dump`, `mode`, and `seal-boot`. |
| [policies/server.pr](../userspace/policies/server.pr), [policies/interpreters.pr](../userspace/policies/interpreters.pr), [policies/developer.pr](../userspace/policies/developer.pr), [policies/desktop.pr](../userspace/policies/desktop.pr) | Production server, managed-runtime, local-developer, and interactive desktop policies. |
| [libpressure/libpressuresock.c](../userspace/libpressure/libpressuresock.c), [libpressure/libpressureshim.c](../userspace/libpressure/libpressureshim.c), [sfw/sfw_connect.c](../userspace/sfw/sfw_connect.c) | Zero-copy stream/datagram pipe client library, native-`poll`/`epoll` `LD_PRELOAD` interposer (`readv`/`writev`/`sendmsg`/`recvmsg`/`getsockopt`), and `sfw-connect` relay. |
