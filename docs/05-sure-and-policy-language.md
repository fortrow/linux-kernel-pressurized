# 05 — `sure` Administration CLI, Policy Generators & Declarative `.pr` Language

**`sure`** ([sure.c](../userspace/sure/sure.c), [policy_parser.c](../userspace/sure/policy_parser.c), [sure_generate.c](../userspace/sure/sure_generate.c), [sure_sha256.h](../userspace/sure/sure_sha256.h)) is the reporting, audit search, two-phase policy compiler/loader, and automated binary/runtime policy generator for Pressure and `sfw`.

---

## 1. `sure` CLI Reference

```bash
# Status (enforce, mode, stage, boot_manifest, policy_gen), readiness, and audit
sure status
sure ready [--require-sfw]
sure report
sure audit
sure search [--comm NAME] [--pid PID] [--ppid PID] [--tid TID] [--pub_uid UID] \
            [--subject LABEL] [--device LABEL] [--prov STAGE] [--reason REASON] \
            [--action ACTION] [--file PATH|-]

# Policy mode & headless boot sealing
sure mode <minimum | targeted | strict | mls>
sure seal-boot

# Validate (dry-run), transactionally load (two-phase commit), or rollback .pr policies
sure check <policy.pr>
sure load  <policy.pr>
sure rollback

# Automated production policy generators (Phase 4)
sure analyze-elf  <binary>        [--subject subj:...] [--pin-sha256] [--out app.pr]
sure scan-runtime <path_or_dir>   [--subject subj:...] [--pin-sha256] [--out app.pr]
sure import-fc    <file_contexts> [--root /]           [--pin-sha256] [--out fc.pr]
sure boot-dump    [--input /sys/kernel/security/pressure/boot_manifest] [--out golden_boot.pr]

# Imperative labeling & rule inspection
sure devices
sure dev-label <dev_path_or_netif> <label> <class_id> <local|remote> <max_sessions>
sure file-label <path> <label> [--local-only] [--user-private <uid>] [--vault] \
                [--sha256 <auto|64-hex>] [--mls <sN[-sM][:cats]>]
sure policy list | sure policy flush
sure policy add <allow|deny> <subj_lbl> <obj_lbl> <dev_lbl> <ev_hex> <max_prov>
```

---

## 2. Production Policy Generation Suite (`sure_generate.c`)

Local developers run [`developer.pr`](../userspace/policies/developer.pr) (`targeted` mode) so local builds, compilers, and interpreters run without manual labeling. For production TrimOS deployments, `sure` synthesizes binary-by-binary and runtime-by-runtime `.pr` policies:

### 2.1 `sure analyze-elf` — ELF64 Library Closure & Symbol Capability Inference
Parses native ELF64 binaries directly via `<elf.h>` (including static C/Rust and Go binaries via `.gopclntab` / `.go.buildinfo`):
- Extracts `PT_INTERP`, `DT_RPATH` / `DT_RUNPATH` (including `$ORIGIN`), and transitive `DT_NEEDED` shared libraries across system library directories.
- Inspects `.dynsym`, `.symtab`, and Go function tables to infer whether the binary legitimately imports `execve`/`posix_spawn`/`os/exec`, `socket`/`connect`/`bind`, `socketpair`/`pipe`, `dlopen`, JIT/FFI (`ffi_prep_closure`, `JNI_CreateJavaVM`, `v8::Isolate`), or `setuid`.
- Emits a self-contained `.pr` policy with optional SHA-256 pinning (`--pin-sha256`), an `execve` `transition` rule, exact `.so` `open, read, mmap_exec` grants, `mux.sock` access only if networking symbols exist, and `deny ... events { exec } max_prov auth_local` when no process-spawning symbols exist.

### 2.2 `sure scan-runtime` — Multi-Language Script & Archive Hardening
Scans single files, `.jar`/`.war`/`.phar` archives, `.class` bytecode (`0xCAFEBABE`), or entire application directories across nine runtime ecosystems. Interpreter binaries receive `{ open, read, mmap_exec[, anon_jit] }` at `max_prov remote` (for runtime execution) while `exec` (`PEV_EXEC`) is **never** granted at `max_prov remote`—preventing "living-off-the-interpreter" (`php -r`, `python3 -c`, `node -e`, `bash -c`) RCE re-execution once a worker is tainted with `REMOTE` provenance:

| Language / Runtime | Extensions / Formats | Inferred Capabilities & Automatic Hard-Stops |
| :--- | :--- | :--- |
| **PHP (`php`, `php-fpm`)** | `.php`, `.phtml`, `.phar`, `.inc`, `<?php` | Scans `exec`/`shell_exec`/`system`/`passthru`/`popen`/`proc_open`/`pcntl_exec`, `eval`/`unserialize`/`phar://`, `FFI::cdef`/`opcache_compile_file` (`anon_jit`), and `PDO`/`mysqli`/`curl_init`/`fsockopen`/`stream_socket_*`. Blocks `exec` even at `auth_local` if shell functions are unused, always blocks `REMOTE` `exec`, scopes FastCGI `/run/php-fpm/*.sock`, and pins script SHA-256. |
| **Java / JVM (`java`)** | `.jar`, `.war`, `.class` | Inspects archive entries & `.class` constant pools for `ProcessBuilder`/`Runtime.exec`, `javax/naming/*` (**Log4Shell / Java4Shell** JNDI lookups), `ObjectInputStream`, `URLClassLoader`, `loadLibrary`/Panama FFI, and `Socket`/`HttpClient`/`io.netty`. Grants `anon_jit` + `posix_fd`, blocks `REMOTE` `exec`, and **automatically emits IPv4 + IPv6 `sfw_socket deny connect` rules on LDAP/LDAPS/RMI ports `389`, `636`, `1099`, and `1389`**. |
| **Python (`python3`)** | `.py`, `.pyw`, `#!.*python` | Scans `subprocess`/`os.system`/`os.exec*`/`pty.spawn`, `ctypes`/`cffi` (`anon_jit`), `asyncio`/`socket`/`urllib`/`requests`/`fastapi`/`django`, and `pickle.loads`/`yaml.load`. |
| **JS / TS (`node`, `deno`, `bun`)** | `.js`, `.mjs`, `.cjs`, `.ts` | Scans `child_process`/`Deno.Command`/`Bun.spawn`, `net`/`http`/`https`/`fetch`/`dgram`, `.node` addons/`process.dlopen`, and `eval`/`vm.runIn`; grants V8/JSC `anon_jit` + `socketpair` while blocking `REMOTE` `exec`. |
| **Ruby (`ruby`)** | `.rb`, `.ru` | Scans `Open3`/`IO.popen`/`Kernel.system`, `Fiddle`/`FFI` (`anon_jit`), `TCPSocket`/`net/http`/`puma`/`rails`, and `Marshal.load`. |
| **Perl (`perl`)** | `.pl`, `.pm` | Scans `system`/`IPC::Open*`/`qx`, `XSLoader`/`DynaLoader`, and `IO::Socket`/`LWP`. |
| **Lua / LuaJIT (`lua`, `luajit`)** | `.lua` | Scans `os.execute`/`io.popen`, `ffi.cdef`/`ffi.load`, and `socket`/`ngx.`; grants `anon_jit` for LuaJIT. |
| **.NET (`dotnet`)** | `.dll` (PE/CIL) | Scans `System.Diagnostics.Process` and `System.Net.Sockets`/`Http`; grants CoreCLR `anon_jit` + `posix_fd`. |
| **POSIX Shell / Bash / Zsh** | `.sh`, `.bash`, `.zsh`, `#!/bin/sh` | Parses pipelines/command invocations, resolves external binaries in `/bin`, `/usr/bin`, `/sbin`, `/usr/sbin`, labels each discovered command (`obj:cmd_*`), allows `exec` only on that explicit command set at `auth_local`, and blocks `REMOTE` `exec`. |

### 2.3 `sure import-fc` & `sure boot-dump`
- **`sure import-fc`**: Reads standard SELinux `file_contexts` regex entries (`user:role:type:mls`), walks matching paths under `--root`, maps types to `obj:se_<type>` and SELinux MLS ranges (`s1:c0,c2`, `s0-s2:c0.c7`) to Pressure v2 `mls` attributes, and optionally pins SHA-256 hashes.
- **`sure boot-dump`**: Exports recorded `/sys/kernel/security/pressure/boot_manifest` access edges (`boot_allow exe ... target ... events 0x...;` + `boot_graph_sha256`) into an enforceable golden boot `.pr` file (`set boot_manifest enforce;`).

---

## 3. Declarative `.pr` Policy Language Specification

Implemented in [policy_parser.c](../userspace/sure/policy_parser.c) (`MAX_STMTS = 16384`, `MAX_VARS = 256`), `.pr` policies compile in memory (`sure check`) and apply via a two-phase kernel transaction (`sure load`: `txn begin` $\rightarrow$ staging writes $\rightarrow$ `txn prepare` $\rightarrow$ `txn commit` $\rightarrow$ deferred `stage boot_sealed`, with full v1/v2 xattr backup and rollback on failure).

### 3.1 Global Settings, Modes & Boot Sealing
```text
set enforce <on | off | 1 | 0>;
set mode <minimum | targeted | strict | mls>;
set boot_manifest <off | record | enforce>;
set stage boot_sealed;   # Applied atomically AFTER txn commit!
policy flush;
```

### 3.2 Devices & Network Interfaces
```text
device <path_or_maj:min>
    label <dev_label>
    class <pseudo_safe | seat_tty | seat_input | storage_blk | pty | net_lo | net_ext | other_chr>
    [origin <local | remote>]
    [max_sessions <0..65535>]
    [optional];

netdev <ifname>
    label <dev_label>
    class <net_lo | net_ext>
    [origin <local | remote>]
    [max_sessions <0..65535>]
    [optional];
```

### 3.3 v1 & v2 File Labeling (SHA-256 Integrity & 64-Bit MLS)
```text
file <path>
    label <obj_label>
    [flags { local_only, user_private, vault, protected, hash_pinned, mls_tagged }]
    [owner <pub_uid>]
    [sha256 <64-char-hex | auto>]
    [mls <sMin[-sMax][:cats_hex_or_c0,c2_or_c0.c7]>]
    [optional];
```
- `sha256 auto` hashes the file during `sure load` and writes `struct pressure_xattr_disk_v2` (`PRS2`) plus immediate in-memory kernel inode pinning via `/sys/kernel/security/pressure/label_path`.
- `mls` supports both hex compartment masks (`s2:0x5`, `s1-s3:0xff`) and SELinux category syntax (`"s1:c0,c2"`, `"s2:c0.c7"`).

### 3.4 Declarative `execve` Domain Transitions
```text
transition flush;

transition [subject <from_subj | prefix* | *>]
    exec <exact_obj_label> -> <target_subj_label>
    [type <daemon | system | human>]
    [fd_crypto <on | posix | inherit>]
    [mls <sLevel[:cats]>];
```

### 3.5 Boot Access Manifest Rules
```text
boot_manifest flush;
boot_manifest mode <off | record | enforce>;

boot_allow exe <exe_obj_label | *>
    target <obj_or_dev_or_sock_label | *>
    events <0xHEX | { open, read, exec, ... }>;
```

### 3.6 6-Tuple Event Rules (Including `anon_jit` & `posix_fd`)
```text
<allow | deny>
    subject <subj_label | prefix* | *>
    object <obj_label | *>
    [device <dev_label | *>]
    events { open, read, write, ioctl, mknod, exec, mmap_exec, mmap_write,
             setuid, sock_bind, sock_connect, sock_send, sock_recv, login,
             anon_jit, posix_fd, all }
    max_prov <prelogin_local | auth_local | remote>;
```
*(Note: Wildcard `events { all }` intentionally excludes `anon_jit`, `posix_fd`, and desktop-only proxy/userns bits so JIT memory and POSIX FD mode are never granted accidentally.)*

### 3.7 `AF_UNIX`, Subject-Scoped `sfw_socket`, 5-Chain & NAT Rules
```text
# AF_UNIX IPC & socketpair rules (pair:subj:* matches anonymous socketpairs)
unix_socket flush;
unix_socket <allow | deny>
    [subject <subj_label | prefix* | *>]
    [executable <exact_obj_label>]
    [type <stream | dgram | seqpacket | any | *>]
    ops { create, socketpair, bind, connect, send, recv, pass_fd, all }
    [endpoint <- | /abs/path | /prefix/* | @abstract | pair:* | *>]
    [peer <peer_label | prefix* | *>]
    [device <dev_label | *>]
    max_prov <prelogin_local | auth_local | remote>;

# Dual-stack subject-scoped sfw capability-broker rules
sfw_socket flush;
sfw_socket <allow | deny> <any | bind | connect | send | recv>
    [subject <subj_label | prefix* | *>]
    [uid <pub_uid | 0 | *>]
    dst <ipv4_cidr | ipv6_cidr | *>
    [ports <port | pmin-pmax | *>]
    [dev <dev_label_or_ifname | *>]
    max_prov <prelogin_local | auth_local | remote>;

# Dual-stack 5-chain stateful packet & NAT44/NAT66 rules
sfw_chain flush;
sfw_chain policy <prerouting | input | forward | output | postrouting> <accept | drop>;
sfw_chain <allow | drop> <chain> [proto <tcp|udp|icmp|icmpv6|all>] [in <dev|*>] [out <dev|*>] \
    [src <cidr|*>] [dst <cidr|*>] [dports <pmin-pmax|*>] [state <any|new|established>];

sfw_nat flush;
sfw_nat masquerade out <out_dev> src <ipv4_or_ipv6_cidr>;
sfw_nat snat [proto <tcp|udp|all>] out <out_dev> src <cidr> to <snat_ip>;
sfw_nat dnat [proto <tcp|udp|all>] [in <dev|*>] [dst <cidr|*>] dport <port> to <ip4:port | [ip6]:port>;
```

---

## 4. Bundled Policy Profiles (`userspace/policies/`)

| Policy File | Target Environment | Summary |
| :--- | :--- | :--- |
| **[interpreters.pr](../userspace/policies/interpreters.pr)** | Base runtime include | Unblocks TrimOS UEFI/package install scripts and confines `sh`/`bash`/`zsh`, **PHP** (`php`, `php-fpm`, OPcache JIT), **Java/JVM**, **Python 3**, **Node/Deno/Bun**, **Ruby**, **Perl**, **Lua/LuaJIT**, and **.NET**, blocking `REMOTE` `exec`/`mknod`/`setuid`. |
| **[server.pr](../userspace/policies/server.pr)** | Production / Cloud Server (`PRESSURE_PROFILE=server`) | Includes `interpreters.pr`, configures automatic post-boot `transition` rules for `sshd`, `nginx`, and `php-fpm`, blocks Java4Shell JNDI ports (`389/636/1099/1389`), sets `forward` default-drop, and supports headless `set stage boot_sealed;`. |
| **[developer.pr](../userspace/policies/developer.pr)** | Local Developer Workstation / VM | Runs `set mode targeted;` + `interpreters.pr`; grants `AUTH_LOCAL` `subj:user_*` sessions smooth `posix_fd`, `anon_jit`, local `AF_UNIX` sockets (`/tmp/*`, `/run/user/*`, `pair:*`), and dev ports while keeping `REMOTE`-tainted processes hard-stopped. |
| **[desktop.pr](../userspace/policies/desktop.pr)** | Interactive Physical Desktop (`PRESSURE_PROFILE=desktop`) | Configures verified `/dev/tty1` (`dev:console_tty1`) desktop login with POSIX FD ABI, local JIT, and `interpreters.pr`. |
