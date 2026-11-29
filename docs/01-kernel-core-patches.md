# 01 — Upstream Linux 7.3.5 Core Patches

This document details every modification made to core upstream Linux 7.3.5 subsystems outside `security/pressure/` and `modules/sfw/`. Together, these patches provide three foundational mechanisms:

1. **Randomized Non-Monotonic Public/Private File Descriptors with Interpreter Redirection Support** in `fs/file.c`, `include/linux/fdtable.h`, and `include/linux/pressure_vfs.h`.
2. **Per-Lookup FD Verification & `/proc/<pid>/fd` Confinement Hooks** in the LSM framework and `fs/proc/fd.c`.
3. **Zero-Netfilter Dual-Stack (IPv4 + IPv6) 5-Chain Packet Hooks** in `net/ipv4/` and `net/ipv6/`.

---

## 1. LSM Framework Registration & New Hooks

Standard Linux LSM hooks (`file_open`, `file_permission`) run at `open()` or `read()`/`write()`, but do **not** run on every raw descriptor resolution (`__fget` / `__fget_light` / socket operations) or gate `/proc/<pid>/fd` directory walks cleanly by task confinement state. Pressure adds a dedicated LSM ID and two targeted hooks:

### 1.1 `include/uapi/linux/lsm.h` & `include/linux/lsm_count.h`
- Assigns `LSM_ID_PRESSURE` (`114`) in [lsm.h](../include/uapi/linux/lsm.h#L68).
- Updates [lsm_count.h](../include/linux/lsm_count.h#L105-L135) to define `PRESSURE_ENABLED` when `CONFIG_SECURITY_PRESSURE` is set and append `PRESSURE_ENABLED` to `MAX_LSM_COUNT` so static LSM hook tables size accurately at compile time.

### 1.2 `include/linux/lsm_hook_defs.h`, `include/linux/security.h`, `security/security.c`
- Declares in [lsm_hook_defs.h](../include/linux/lsm_hook_defs.h#L190-L192):
  ```c
  LSM_HOOK(int, 0, file_fd_lookup, struct file *file, unsigned int priv_fd,
           unsigned int pub_fd)
  LSM_HOOK(int, 0, proc_fd_access, struct task_struct *target)
  ```
- Declares prototypes and `!CONFIG_SECURITY` inline `return 0;` stubs in [security.h](../include/linux/security.h#L472-L474), implements/exports (`EXPORT_SYMBOL_GPL`) both dispatchers in [security.c](../security/security.c#L2395-L2406), and wires `security/pressure/` into [security/Kconfig](../security/Kconfig#L231) and [security/Makefile](../security/Makefile#L29).

---

## 2. VFS Public/Private Descriptor Table & Interpreter Compatibility

### 2.1 `include/linux/pressure_vfs.h`
Defines the boundary between `fs/file.c` and `security/pressure/fd_crypto.c` ([pressure_vfs.h](../include/linux/pressure_vfs.h)):
- **`PRESSURE_PUB_FD_BIT` (`0x40000000U`)**: Bit 30 marks an encrypted positive `int` public descriptor (`>= 1,073,741,824`, fitting cleanly inside signed 32-bit POSIX `int` return values).
- **`PRESSURE_PUB_FD_MASK` (`0x3fffffffU`)**: Lower 30 bits carry the SipHash Feistel ciphertext of `(nonce16 << 14) | priv_fd14`.
- **`PRESSURE_SHELL_DUP_MAX` (`63U`) & `PRESSURE_MIN_RAND_PRIV_FD` (`64U`)**: Private slots `3..63` are reserved exclusively for explicit POSIX shell/installer redirections (`exec 3>&1`, `9>/var/lock/...`, `debconf` FD `3`) via `dup2()` when authorized by `pressure_vfs_allow_fixed_dup2()`. All randomly allocated private slots are selected at `>= 64` so they never collide with fixed redirection descriptors.
- **`PRESSURE_FDSLOT_PREOPENED` (`1U << 0`)**: Marks pre-opened inherited descriptors (including QuadTap device FDs and authorized `3..63` shell redirection slots) so legitimate integer FDs resolve cleanly while unallocated slots reject integer guesses.
- **`PRESSURE_MAX_PRIV_FD` (`16384U`)**: Maximum private `fdtable` index (`2^14`) addressable inside the 14-bit slot field.
- **`struct pressure_fd_slot`**:
  ```c
  struct pressure_fd_slot {
      u16 nonce;        /* Active 16-bit non-zero random slot nonce (0 = closed) */
      u16 last_nonce;   /* Previous nonce on this slot to prevent immediate reuse */
      u32 flags;        /* PRESSURE_FDSLOT_PREOPENED */
      u64 file_pub_id;  /* File object ID bound at fd_install() */
  };
  ```

### 2.2 `include/linux/fdtable.h`
Extends per-process descriptor tables ([fdtable.h](../include/linux/fdtable.h)):
- **`struct fdtable`**: Adds `struct pressure_fd_slot *pg_slots;` parallel to `struct file __rcu **fd`.
- **`struct files_struct`**:
  - `siphash_key_t pressure_fd_key;` — 128-bit per-`files_struct` CSPRNG key used by the Feistel cipher.
  - `u8 pressure_fd_mode;` — `0` for POSIX FD mode (early boot, `PEV_POSIX_FD` domains, or verified desktop `tty1` login); `1` for encrypted 31-bit FD mode.
  - `struct pressure_fd_slot pg_slots_init[NR_OPEN_DEFAULT];` — Embedded initial 64-slot array avoiding heap allocation on `fork()`.

### 2.3 `fs/file.c` — Patched VFS Operations

| Function | Behavior |
| :--- | :--- |
| `__free_fdtable`, `copy_fdtable`, `alloc_fdtable`, `dup_fd`, `init_files` | Allocates, expands, copies, and frees `fdt->pg_slots`; preserves per-slot nonces and `PRESSURE_FDSLOT_PREOPENED` flags across `fork()`. |
| `alloc_fd` | When `pressure_fd_mode != 0`: clamps `min_slot = max(start, PRESSURE_MIN_RAND_PRIV_FD)` (`>= 64`, expanding `fdtable` to at least 128 slots and proactively expanding when `>= 75%` full), picks a uniform random starting bit via `get_random_u32_below()`, and returns the encrypted 31-bit public FD from `pressure_vfs_encode_new_fd()`. |
| `put_unused_fd`, `fd_install`, `fd_install_slowpath` | Verifies the minted token via `pressure_vfs_decode_fd_install()`, binds `file_pub_id` into `pg_slots[priv_fd]`, and publishes `file` into `fdt->fd[priv_fd]`. |
| `file_close_fd_locked` & `close_fd` | Decodes `pub_fd -> priv_fd` and rotates `last_nonce` on close. Forged `0x40xxxxxx` tokens (`fd & PRESSURE_PUB_FD_BIT`) record a `PVIO_BAD_FD_TOKEN` strike, whereas unflagged small integers (`3..max_fd`) from standard interpreter subprocess `close()` loops (Python, PHP, Java, Node, Ruby, Perl, Bash) return `-EBADF` quietly without burning strikes. |
| `__fget` & `__fget_light` | RCU-decodes `pub_fd -> priv_fd` (recording `PVIO_BAD_FD_TOKEN` on forged/replayed tokens), resolves `struct file *`, and invokes `security_file_fd_lookup(file, priv_fd, fd)`. |
| `set_close_on_exec` & `get_close_on_exec` | Decodes `pub_fd -> priv_fd` so `fcntl(pub_fd, F_SETFD/F_GETFD, FD_CLOEXEC)` operates transparently on encrypted tokens. |
| `do_dup2` & `ksys_dup3` | Allows `newfd` in `0..2` always, and allows `newfd` in `3..63` (`PRESSURE_SHELL_DUP_MAX`, marked `PRESSURE_FDSLOT_PREOPENED`) for non-`REMOTE` callers holding a valid source descriptor (`pressure_vfs_allow_fixed_dup2()`). Blocks `REMOTE` `dup2` onto `> 2` and any fixed target `> 63` (`PVIO_FORBIDDEN_DUP2`, `-EPERM`). |

---

## 3. `/proc/<pid>/fd` & `/proc/<pid>/fdinfo` Enumeration Lockdown

Both `proc_fdinfo_permission` and `proc_fd_permission` in [fs/proc/fd.c](../fs/proc/fd.c) invoke `security_proc_fd_access()`.
- Confined tasks with tokenized FD tables (`pressure_fd_mode != 0`), cross-process probes, and `REMOTE`-tainted tasks are denied (`-EACCES`, `PVIO_PROC_FD_ENUM`).
- Authenticated local processes running under POSIX FD mode (`pressure_fd_mode == 0`)—or detached `tty1` helpers on `CONFIG_SECURITY_PRESSURE_DESKTOP=y` with an exact `proc_self_fd` rule—may enumerate their own thread-group descriptor table.

---

## 4. Netfilter Replacement: Dual-Stack 5-Chain `sfw` Packet Hooks

`CONFIG_NETFILTER` is disabled. Lightweight RCU hooks (`pressure_sfw_pkt_run` / `pressure_sfw_pkt6_run` in [sfw_pkt.h](../include/linux/sfw_pkt.h)) invoke `sfw.ko` at all five packet-processing stages (compiling to no-ops when `sfw.ko` is unloaded):

| Chain Enum | IPv4 Hook Site | IPv6 Hook Site | Drop Behavior |
| :--- | :--- | :--- | :--- |
| `SFW_CHAIN_PREROUTING` (`0`) | [net/ipv4/ip_input.c](../net/ipv4/ip_input.c) (`ip_rcv`, `ip_sublist_rcv`) | [net/ipv6/ip6_input.c](../net/ipv6/ip6_input.c) (`ipv6_rcv`, `ip6_sublist_rcv`) | `kfree_skb(skb)` + `NET_RX_DROP` before routing lookup (enabling inbound `DNAT` and reverse-`MASQUERADE`). |
| `SFW_CHAIN_INPUT` (`1`) | [net/ipv4/ip_input.c](../net/ipv4/ip_input.c) (`ip_local_deliver`) | [net/ipv6/ip6_input.c](../net/ipv6/ip6_input.c) (`ip6_input`) | `kfree_skb(skb)` before local socket delivery. |
| `SFW_CHAIN_FORWARD` (`2`) | [net/ipv4/ip_forward.c](../net/ipv4/ip_forward.c) (`ip_forward`) | [net/ipv6/ip6_output.c](../net/ipv6/ip6_output.c) (`ip6_forward`) | `kfree_skb(skb)` with both `in_dev` and routed `out_dev` known. |
| `SFW_CHAIN_OUTPUT` (`3`) | [net/ipv4/ip_output.c](../net/ipv4/ip_output.c) (`__ip_local_out`) | [net/ipv6/output_core.c](../net/ipv6/output_core.c) (`__ip6_local_out`) | `kfree_skb(skb)` + `-EPERM` (supports local `OUTPUT` `DNAT` + rerouting). |
| `SFW_CHAIN_POSTROUTING` (`4`) | [net/ipv4/ip_output.c](../net/ipv4/ip_output.c) (`ip_output`) | [net/ipv6/ip6_output.c](../net/ipv6/ip6_output.c) (`ip6_output`) | `kfree_skb(skb)` + `-EPERM` after routing (`SNAT`, `MASQUERADE`, reverse-`DNAT`). |

---

## 5. Shared Kernel/Userspace UAPI Header (`include/uapi/linux/sfw.h`)

[include/uapi/linux/sfw.h](../include/uapi/linux/sfw.h) defines all shared constants and wire structures:
- **Boot Stages**: `PRESSURE_STAGE_PRELOGIN` (`0`), `PRESSURE_STAGE_POSTLOGIN` (`1`), `PRESSURE_STAGE_BOOT_SEALED` (`2`, irreversible headless cloud seal).
- **Policy Enforcement Modes**: `PRESSURE_MODE_TARGETED` (`0`), `PRESSURE_MODE_MINIMUM` (`1`), `PRESSURE_MODE_STRICT` (`2`), `PRESSURE_MODE_MLS` (`3`).
- **Boot Access Manifest Modes**: `PRESSURE_BOOT_MANIFEST_OFF` (`0`), `PRESSURE_BOOT_MANIFEST_RECORD` (`1`), `PRESSURE_BOOT_MANIFEST_ENFORCE` (`2`).
- **Provenance & Account Types**: `PRESSURE_PROV_{PRELOGIN_LOCAL,AUTH_LOCAL,REMOTE}` (`0..2`) and `PRESSURE_ACCT_{SYSTEM,HUMAN,DAEMON,AUTHD}` (`0..3`).
- **Event Confinement Bitmask (`PEV_*`, `PEV_ALL = 0x3fffffU`)**: Includes standard file/exec/mmap/socket/login operations, desktop-only local proxy/userns bits (`13..19`), `PEV_ANON_JIT` (`1U << 20`, anonymous JIT `RWX`), and `PEV_POSIX_FD` (`1U << 21`, interpreter/developer POSIX FD ABI).
- **Persistent Extended Attributes (`security.pressure`)**:
  - **v1 (`PRESSURE_XATTR_MAGIC = 'PRSR'`)**: `struct pressure_xattr_disk` (`flags`, `file_pub_id`, `owner_pub_uid`, `label[32]`).
  - **v2 (`PRESSURE_XATTR_MAGIC_V2 = 'PRS2'`)**: `struct pressure_xattr_disk_v2` adding `mls_min_level`, `mls_max_level`, `mls_cats` (`64`-bit), and `sha256[32]` (`PRESSURE_FILE_HASH_PINNED`, `PRESSURE_FILE_MLS_TAGGED`).
- **`SFW2` Broker Wire Protocol (`0x53465732U`)**: `SFW_OP_OPEN` (`1`) .. `SFW_OP_GETSOCKOPT` (`16`), event-driven pipe flags (`SFW_FLAG_NONBLOCK`, `SFW_FLAG_STREAM_PIPE`, `SFW_FLAG_DGRAM_PIPE`, `SFW_FLAG_NOTIFY_READY`, `SFW_FLAG_CTRL_BY_TOKEN`), `struct sfw_dgram_frame`, and subject-scoped `struct sfw_firewall_rule` (`subj_label[32]`).
