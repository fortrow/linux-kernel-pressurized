# 02 — The `pressure` Linux Security Module (`security/pressure/`)

The `pressure` LSM (`CONFIG_SECURITY_PRESSURE=y`, `LSM_ID_PRESSURE = 114`) is implemented in [security/pressure/](../security/pressure/):

- [Kconfig](../security/pressure/Kconfig) & [Makefile](../security/pressure/Makefile) — Base server LSM (`select CRYPTO_LIB_SHA256`) and optional `CONFIG_SECURITY_PRESSURE_DESKTOP` interactive desktop extensions.
- [pressure.h](../security/pressure/pressure.h) — Security blobs, capacity constants (`16,384` policy rules), transition/audit structs, and internal prototypes.
- [fd_crypto.c](../security/pressure/fd_crypto.c) — 30-bit SipHash Feistel FD cipher, 256-slot audit ring, and 3-strike `SIGKILL` engine.
- [ident_policy.c](../security/pressure/ident_policy.c) — Lockless RCU `pressure_policy_pack`, O(1) hash indices (`exact_ht`, `trans_ht`), secret `kpriv_uid` registry, UID tickets, `/dev` & `net_device` confinement, v1/v2 xattr loader, and dual-stack `sfw` authorization.
- [integrity_mls.c](../security/pressure/integrity_mls.c) — Streaming SHA-256 binary/script integrity verification, 64-bit Bell-LaPadula MLS dominance checks, and Boot Access Manifest recorder/enforcer.
- [lsm_hooks.c](../security/pressure/lsm_hooks.c) — Registered LSM hooks covering `execve` transitions, per-open-FD cached `file_permission`, `mmap`/`mprotect` (`anon_jit` & `.so` relocations), `REMOTE_WRITTEN` taint, `ptrace`, `task_kill`, module/firmware load blocks, `setuid`, and `AF_UNIX`/`sfw` sockets.
- [securityfs.c](../security/pressure/securityfs.c) — 17-node `/sys/kernel/security/pressure/` control and reporting filesystem.

---

## 1. Server vs. Desktop Build Separation (`Kconfig`)

- **`CONFIG_SECURITY_PRESSURE=y` (Default Server Profile)**: Compiles only headless server enforcement—omitting interactive desktop loopback proxy relays (`127.0.0.1:18443` / `1455`), `dev:tty1_helper`, `/sys/kernel/security/pressure/session` ioctl, and unprivileged user-namespace grants (`PEV_USERNS*`).
- **`CONFIG_SECURITY_PRESSURE_DESKTOP=y` (Interactive Desktop Profile)**: Enabled via [configs/pressure-desktop.config.fragment](../configs/pressure-desktop.config.fragment) or `PRESSURE_PROFILE=desktop` when physical `tty1` desktop helpers and sandboxed desktop apps are required.

---

## 2. LSM Security Blobs

| Kernel Object | Struct in `pressure.h` | Key Fields & Purpose |
| :--- | :--- | :--- |
| `struct cred` | `pressure_cred_blob` | `pub_uid`, `pub_gid`, secret `kpriv_uid`, `session_priv_id`, `seat_kpriv_id`, `bound_ctty_dev`, `bound_sid`, `account_type`, sticky `provenance`, `confined`, `pending_fd_mode`, `posix_fd_granted`, `mls_level`, `mls_cats`, `label[32]`. |
| `struct task_struct` | `pressure_task_blob` | `atomic_t strikes` (0..3 violation counter), `atomic_t remote_tainted` (lockless sticky `REMOTE` taint). |
| `struct inode` | `pressure_inode_blob` | `flags` (`PRESSURE_FILE_*` + runtime `PRESSURE_INODE_REMOTE_WRITTEN`), `owner_pub_uid` / secret `owner_kpriv_uid`, `hash_verified`, `verified_iversion`, `verified_mtime_sec`, `expected_sha256[32]`, `mls_min_level`, `mls_max_level`, `mls_cats`, `rdev`, `dev_class`, `label[32]`. |
| `struct file` | `pressure_file_blob` | `file_pub_id`, `opener_kpriv_uid`, `opener_provenance`, and **O(1) lockless per-open-FD decision cache** (`cached_policy_gen`, `cached_allow_mask`, `cached_prov`). |
| `struct sock` | `pressure_sock_blob` | `sock_pub_id`, `is_sfw_worker`, `remote_tainted`, `unix_type`, `owner_mls_level`, `owner_mls_cats`, `owner_kpriv_uid`, `owner_session_priv_id`, `owner_label`, `bound_addr`, `peer_addr`. |

---

## 3. Lockless O(1) RCU Policy Engine & Per-FD Caching (`ident_policy.c`)

To scale to full-OS binary-by-binary policies without spinlock contention on hot VFS/socket paths:
1. **Immutable RCU Policy Packs (`struct pressure_policy_pack`)**:
   - Holds up to `16,384` general policy rules, `2,048` `sfw_socket` rules, `2,048` `unix_socket` rules, and `1,024` `execve` transition rules.
   - `sure load` builds a shadow `g_staging_pack` under `txn_lock` (`txn begin` $\rightarrow$ rule writes $\rightarrow$ `txn prepare` $\rightarrow$ `txn commit`) and swaps `g_active_pack` atomically via `rcu_assign_pointer()` + `kvfree_rcu()`.
2. **O(1) Hash Indexing**:
   - Exact `(subj_label, obj_label)` rules are indexed in a 1024-bucket hash table (`exact_ht[1024]`), while prefix/wildcard rules sit in sequence-ordered `wild_list` with early exit by rule sequence number (`seq`).
   - `execve` domain transitions are indexed by `exe_obj` in `trans_ht[256]`.
3. **O(1) Per-Open-FD Decision Cache (`pressure_file_permission`)**:
   - Regular file `read()` / `write()` calls check `fb->cached_policy_gen == atomic64_read(&policy_gen)` and `fb->cached_prov == cur_prov`, turning steady-state I/O checks into a single lockless integer comparison. Any policy reload or `REMOTE` taint invalidates stale cache entries immediately.

---

## 4. `execve` Domain Transitions & `BOOT_SEALED` Headless Server Stage

- **Declarative `execve` Transitions (`transition`)**:
  - Evaluated in `pressure_bprm_creds_for_exec()` and committed in `pressure_bprm_committing_creds()`.
  - Automatically transitions `subj:boot` (or any matching parent domain) into a confined daemon/runtime label (e.g., `/usr/sbin/sshd` $\rightarrow$ `subj:daemon_sshd`, `/usr/sbin/php-fpm` $\rightarrow$ `subj:daemon_phpfpm`) with deterministic `kpriv_uid`, optional MLS clearance, and automatic encrypted or POSIX FD mode—**requiring zero interactive human login on cloud/headless servers**.
- **`PRESSURE_STAGE_BOOT_SEALED` (`/sys/kernel/security/pressure/stage`)**:
  - Writing `boot_sealed` (or `set stage boot_sealed;` at the end of `server.pr`) monotonically seals boot completion on headless servers. Once `BOOT_SEALED`, stray unconfined root processes cannot flush/modify policies, disable `enforce`, or weaken `mode` without `pressure-authd` or a verified physical local `dev:console_tty1` admin seat.

---

## 5. Policy Modes, 64-Bit MLS, SHA-256 Integrity & Boot Manifest (`integrity_mls.c`)

### 5.1 SELinux-Style Enforcement Modes (`/sys/kernel/security/pressure/mode`)
| Mode | Semantics |
| :--- | :--- |
| **`minimum`** | Enforces rules only on `REMOTE`-tainted processes and hard-stop inodes (`vault`, `user_private`, `protected`); local daemons/users stay agile. |
| **`targeted`** *(Default)* | Confined subjects (`cb->confined == 1` or non-`subj:boot`) enforce full policy; unlabeled non-protected files (`obj:unlabeled`) default-allow for local workflows (ideal with `developer.pr`). |
| **`strict`** | Default-deny across **all** non-boot subjects and **all** objects—unlabeled files (`obj:unlabeled`) are denied (`POLICY_RULE_DENY`) unless explicitly labeled and permitted. |
| **`mls`** | Full `targeted`/`strict` enforcement **plus** Bell-LaPadula Multi-Level Security dominance across files, directories, and `AF_UNIX` IPC (`MLS_DOMINANCE_DENY`). |

### 5.2 64-Bit Bell-LaPadula Confidentiality (`mls` Mode)
- Orthogonal to Pressure's Biba integrity provenance (`LOCAL` vs. `REMOTE`), `mls` mode enforces:
  - **Simple Security (`no-read-up`)**: Reading/executing requires `subj.mls_level >= inode.mls_min_level` and `(subj.mls_cats & inode.mls_cats) == inode.mls_cats`.
  - **`*-Property` (`no-write-down` / range containment)**: Writing/appending requires `inode.mls_min_level <= subj.mls_level <= inode.mls_max_level` and `(subj.mls_cats & inode.mls_cats) == subj.mls_cats` (trusted range objects with `mls_min < mls_max` act as controlled multi-level conduits).

### 5.3 SHA-256 `security.pressure` v2 Integrity Pinning (`PRS2`)
- Files labeled with `PRESSURE_FILE_HASH_PINNED` carry an expected 256-bit SHA-256 digest in `struct pressure_xattr_disk_v2`.
- `pressure_verify_file_integrity()` streams the file in 16 KiB chunks through `<crypto/sha2.h>` on `execve()`, `open(FMODE_READ)`, `mmap(PROT_EXEC)`, and `mprotect(PROT_EXEC)`, caching verification against `(inode_peek_iversion_raw, i_mtime_sec)` and invalidating on any write/truncate/rename. Any mismatch blocks access (`-EACCES`) and records `SHA256_INTEGRITY_MISMATCH`.

### 5.4 Boot Access Manifest (`/sys/kernel/security/pressure/boot_manifest`)
- **`record` mode**: Records every `(exe_label, target_label, ev_mask)` edge performed by `subj:boot` during boot while computing a running SHA-256 `boot_graph_sha256` digest (exportable via `sure boot-dump`).
- **`enforce` mode**: Hard-stops (`-EACCES`, `BOOT_MANIFEST_HARDSTOP`) any `subj:boot` file, device, or socket operation absent from the loaded golden boot manifest.

---

## 6. Anti-RCE Hard-Stops & Violation Reason Codes (`1..24`)

In addition to 30-bit Feistel FD encryption and sticky `REMOTE` provenance, `lsm_hooks.c` enforces:
- **`PRESSURE_INODE_REMOTE_WRITTEN`**: Any file created or written by a `REMOTE` process is tainted in memory so a two-stage write-then-`execve`/`mmap(PROT_EXEC)` payload drop is blocked even for local processes.
- **Anonymous Executable Memory (`mmap` / `mprotect` / `memfd`)**: `PROT_WRITE | PROT_EXEC` and anonymous/`memfd` `PROT_EXEC` mappings are blocked unless the domain explicitly holds `PEV_ANON_JIT`, while root-owned `.so` shared libraries can still complete `mprotect(PROT_READ | PROT_EXEC)` RELRO/loader transitions during `dlopen()`.
- **Process Hijack & Kernel Module Lockdown**: `ptrace_access_check`, `ptrace_traceme`, cross-domain `SIGKILL`/`SIGSTOP` against `pressure-authd` (`task_kill`), and unauthorized `kernel_read_file` / `kernel_module_request` are hard-stopped.

| Code | Audit Name | Trigger Condition |
| :---: | :--- | :--- |
| 1 | `BAD_FD_TOKEN` | Forged `0x40xxxxxx` 31-bit FD token or use-after-close replay. |
| 2 | `FORBIDDEN_DUP2` | `REMOTE` `dup2(> 2)` or fixed `dup2(> 63)` outside shell redirection slots. |
| 3 | `UNAUTHORIZED_SETUID` | `setuid`/`setreuid`/`setresuid`/`setgid` without a one-time `pressure-authd` ticket. |
| 4 | `AUTHD_VAULT_HARDSTOP` | Any non-`authd` process (including `uid=0`) accessing `/etc/pressure/{auth.vault,master.key,posix.manifest}`. |
| 5 | `USER_PRIVATE_DATA_HARDSTOP` | Accessing `PRESSURE_FILE_USER_PRIVATE` data without matching secret `kpriv_uid`. |
| 6 | `REMOTE_PROVENANCE_FD_BLOCK` | `REMOTE` task accessing a `LOCAL_ONLY` file or local `seat_tty`. |
| 7 | `DEV_PROVENANCE_HARDSTOP` | Unauthorized `/dev` open on `seat_input`, `storage_blk`, or `net_ext`. |
| 8 | `SEAT_MAX_SESSIONS_LOCKED` | Exceeding `max_sessions` on `/dev/tty*` or crossing `session_priv_id`. |
| 9 | `UNAUTHORIZED_MKNOD` | Confined or `REMOTE` task attempting `mknod()` device creation. |
| 10 | `DIRECT_IP_SOCKET_BLOCKED` | Direct `socket(AF_INET \| AF_INET6 \| AF_PACKET)` instead of `sfw` broker. |
| 11 | `REMOTE_EXEC_BLOCKED` | `REMOTE` task calling `execve()` or executing a `REMOTE_WRITTEN` file. |
| 12 | `REMOTE_WX_MMAP_BLOCKED` | Unauthorized `W+X` or anonymous/`memfd` `PROT_EXEC` without `PEV_ANON_JIT`. |
| 13 | `PROC_FD_ENUM_BLOCKED` | Unauthorized `/proc/<pid>/fd` or `/proc/<pid>/fdinfo` enumeration. |
| 14 | `SFW_FIREWALL_DROP` | `sfw` broker request denied by subject, provenance, device, UID, CIDR, or port rule. |
| 15 | `POLICY_RULE_DENY` | Explicit `deny` rule or `strict`-mode unlabeled object access. |
| 16 | `UNIX_SOCKET_POLICY_DENY` | Unmatched `AF_UNIX` create/socketpair/bind/connect/send/recv/`pass_fd` operation. |
| 17 | `TTY_SPOOF_BLOCKED` | Attempting to spoof controlling TTY provenance. |
| 18 | `SESSION_REVOKED_OR_DETACHED` | Accessing session-bound resources after logout, expiry, or TTY hangup. |
| 19 | `USER_NAMESPACE_POLICY_DENY` | Unauthorized `CLONE_NEWUSER` creation (`userns` / `userns_nested`). |
| 20 | `PTRACE_OR_VM_HIJACK_BLOCKED` | Confined/`REMOTE` `ptrace` or protected daemon signal hijack attempt. |
| 21 | `UNAUTHORIZED_MODULE_LOAD` | Confined/`REMOTE` kernel module or firmware load attempt. |
| 22 | `SHA256_INTEGRITY_MISMATCH` | File content diverged from pinned `security.pressure` v2 SHA-256 digest. |
| 23 | `BOOT_MANIFEST_HARDSTOP` | `subj:boot` accessed a file/device/socket outside the enforced golden boot manifest. |
| 24 | `MLS_DOMINANCE_DENY` | Bell-LaPadula `no-read-up` or `no-write-down` violation in `mls` mode. |

---

## 7. `/sys/kernel/security/pressure/` Control & Reporting Files (17 Nodes)

| Node | Mode | Access | Purpose & Format |
| :--- | :---: | :--- | :--- |
| `status` | `0444` | All | Reports `enforce`, `mode`, `stage` (`PRELOGIN`/`POSTLOGIN`/`BOOT_SEALED`), `boot_manifest`, `authd_pid`, `sfw_worker`, `policy_gen`, `txn_active`, `txn_degraded`, `total_violations`, `total_sigkills`. |
| `enforce` | `0644` | Write: Admin / `authd` | Write `0` or `1` (locked against headless tampering once `BOOT_SEALED`). |
| `mode` | `0644` | Write: Local Admin | Read/write `minimum`, `targeted`, `strict`, or `mls`. |
| `stage` | `0644` | Write: Admin / `authd` | Read stage; write `boot_sealed` to monotonically seal headless boot. |
| `transitions` | `0600` | Local Admin | Read active transitions; write `flush` or `<from> <exe_obj> <to_subj> <acct> <fd_mode> <set_mls> <mls_lvl> <mls_cats_hex>`. |
| `boot_manifest` | `0600` | Local Admin / `authd` | Read recorded manifest & `boot_graph_sha256`; write `flush`, `mode <off\|record\|enforce>`, or `allow <exe> <target> <ev_hex>`. |
| `label_path` | `0200` | Admin / `authd` | Classic `<flags_hex> <uid> <label> <path>` or v2 `v2 <flags_hex> <uid> <mls_min> <mls_max> <cats_hex> <sha256_or_-> <label> <path>`. |
| `policy` | `0600` | Local Admin | Read rules; write `flush` or `<allow\|deny> <subj> <obj> <dev> <ev_hex> <max_prov>`. |
| `sfw_rules` | `0600` | Local Admin | Read rules; write `flush` or IPv4/IPv6 rule with optional trailing `<subj_label>`. |
| `unix_rules` | `0600` | Local Admin | Read rules; write `flush` or `<allow\|deny>[_exe] <subj> <type> <ops_hex> <ep> <peer> <dev> <max_prov> [exe]`. |
| `devices` | `0644` | Write: Admin / `authd` | Read/configure cryptographic `/dev` and `net_device` entries. |
| `authd_register` | `0200` | Local Admin | One-time exclusive claim of `PRESSURE_ACCT_AUTHD`. |
| `users` | `0600` | Write: `authd` | Account registry (`kpriv_uid=<SECRET>` redacted on read). |
| `auth_grant` | `0200` | `authd` only | One-time UID transition tickets and session revocation. |
| `self_confine` | `0222` | Monotonic only | Monotonically enters confinement (`confine <local\|remote> <0\|1> <subj:...>` or `fd_crypto_init`); blocks relabeling or provenance/FD downgrade. |
| `txn` | `0200` | Local Admin | Two-phase atomic reload: `begin`, `prepare`, `commit`, `abort`, `mark_degraded`. |
| `audit` | `0400` | Admin / `authd` | 256-entry violation & `SIGKILL` ring buffer (`session` `0400` also present when `CONFIG_SECURITY_PRESSURE_DESKTOP=y`). |
