# 04 — `pressure-authd`, `pam_pressure.so` & `press`

Pressure replaces the legacy Unix password/shadow authentication stack with a dedicated `systemd` authentication daemon (**`pressure-authd`**) and custom PAM module (**`pam_pressure.so`**), while maintaining full compatibility with POSIX tools that resolve usernames in `/etc/passwd` and `/etc/group` and supporting headless cloud daemons via kernel `execve` transitions.

---

## 1. `pressure-authd` (`userspace/authd/pressure_authd.c`)

Implemented in [pressure_authd.c](../userspace/authd/pressure_authd.c) with RPC definitions in [authd_proto.h](../userspace/authd/authd_proto.h) and `systemd` unit [pressure-authd.service](../userspace/systemd/pressure-authd.service).

### 1.1 Exclusive Kernel Credential & Signal Protection (`PRESSURE_ACCT_AUTHD`)
On startup, `pressure-authd` writes `"register\n"` to `/sys/kernel/security/pressure/authd_register`.
- The kernel verifies no other live process holds `pressure_authd_pid`, sets `ncb->account_type = PRESSURE_ACCT_AUTHD` and `ncb->label = "subj:pressure_authd"`, locks `/sys/kernel/security/pressure/users` and `auth_grant` exclusively to `pressure-authd`, and protects `pressure-authd` in `pressure_task_kill` / `pressure_ptrace_access_check` against cross-domain `SIGKILL`, `SIGSTOP`, or `ptrace` tampering.

### 1.2 Cryptographic Vault (`/etc/pressure/auth.vault`) & FIPS Mode
Instead of storing password hashes in `/etc/shadow`:
1. **Master Key (`/etc/pressure/master.key`)**: Generated once from OpenSSL CSPRNG (`RAND_bytes`, 256 bits) and immediately kernel-locked with `PRESSURE_FILE_AUTHD_VAULT`.
2. **HKDF-SHA-256** derives a 256-bit vault key using the `pressure-vault-v2` salt and `aes-256-gcm` context.
3. **AES-256-GCM** encrypts the account table with a 96-bit nonce and 128-bit authentication tag covering format version and record count.
4. **PBKDF2-HMAC-SHA-256** derives password verifiers with 600,000 iterations and a fresh 256-bit salt (compared in constant time).
5. **Strict FIPS Mode (`--require-fips` / `--check-fips` / `/etc/pressure/require-fips`)**: Verifies OpenSSL FIPS provider activation, self-tests RNG + KDF paths before daemon startup, and refuses legacy ChaCha20/scrypt records.
6. **Kernel Vault Hard-Stop**: `/etc/pressure/master.key`, `/etc/pressure/auth.vault`, and `/etc/pressure/posix.manifest` carry `PRESSURE_FILE_AUTHD_VAULT` (applied to temporary inodes *before* write/rename). Even `uid=0` outside `pressure-authd` receives `-EACCES` (`AUTHD_VAULT_HARDSTOP`).

### 1.3 Non-Sequential Random Public UIDs & Atomic Distro-Safe POSIX Sync
- **Random 31-Bit IDs**: Draws collision-free CSPRNG values in `[100,000 .. 2,147,000,000)` for both human users and daemons, paired with kernel-only 64-bit `kpriv_uid` secrets.
- **Private Directories**: `/home/<user>` (`USER_PRIVATE | LOCAL_ONLY`) and `/var/lib/<daemon>` (`USER_PRIVATE`) automatically propagate ownership to newly created files via `pressure_d_instantiate()`.
- **Crash-Safe 4-Phase `/etc/{passwd,group,shadow}` Sync**: Tracks Pressure-owned accounts via `/etc/pressure/posix.manifest`, preserves distro entries and supplementary groups verbatim, stages updates via `mkstemp` + `fsync` + hardlink backups, and auto-recovers interrupted swaps on boot.

---

## 2. `pressure-authctl` CLI (`userspace/authd/pressure_authctl.c`)

```bash
# Provision human users (random pub_uid + /home/<user> locked to secret kpriv_uid)
pressure-authctl useradd alice --password-stdin --label subj:user_dev

# Provision confined system daemons (/var/lib/<daemon> locked to secret kpriv_uid)
pressure-authctl useradd --daemon webd -

# Rotate password, update label, or inspect accounts
pressure-authctl passwd --password-stdin alice
pressure-authctl set-label webd subj:web_php
pressure-authctl info alice
pressure-authctl list
```

---

## 3. `pam_pressure.so` (`userspace/pam/pam_pressure.c`)

Installed at `/lib/x86_64-linux-gnu/security/pam_pressure.so` (`auth`, `account`, `session`):
1. `pam_authenticate()` verifies credentials via `AUTHD_REQ_LOGIN`.
2. `pam_acct_mgmt()` rejects daemon accounts from interactive login.
3. `pam_open_session()` requests a one-time `auth_grant` ticket bound to `(pid, pub_uid, tty_dev, provenance)`, claims the TTY seat (`max_sessions` enforced), and on `setresuid(pub_uid)` binds `kpriv_uid`, sets `POSTLOGIN`, and enables 31-bit Feistel FD encryption (unless granted `posix_fd` / `obj:posix_fd_abi`).

---

## 4. `press` Session, Confinement & Policy-Drafting CLI (`userspace/press/press.c`)

Implemented in [press.c](../userspace/press/press.c):

| Subcommand | Description |
| :--- | :--- |
| `press boot-init` | Initializes `/run/pressure` and `/run/pressure/sfw` during early boot before `insmod sfw.ko` and `pressure-authd`. |
| `press enforce <on\|off>` | Toggles enforcement via `/sys/kernel/security/pressure/enforce` (blocked on headless servers once `BOOT_SEALED`). |
| `press login <user> <tty> [--rhost <ip>] -- <cmd...>` | Authenticates `<user>` interactively through PAM (`pressure-login`), claims `<tty>`, transitions into `pub_uid` + `kpriv_uid`, runs `<cmd...>`, and revokes the session on exit. |
| `press start-daemon <name> [--remote] -- <cmd...>` | Mints a one-time daemon UID ticket from `pressure-authd`, transitions into `<name>`'s `pub_uid` + `kpriv_uid`, and executes `<cmd...>`. *(Note: Headless services spawned directly by `init`/`systemd` can also transition automatically via `transition` rules in `.pr` policies without `press start-daemon`.)* |
| `press exec [--origin local\|remote] [--label <subj:...>] [--no-fd-enc] -- <cmd...>` | Enters **monotonic** confinement via `/sys/kernel/security/pressure/self_confine`: unconfined admins can drop into a non-reserved `subj:*` label, while already-confined processes can only tighten provenance (`LOCAL` $\rightarrow$ `REMOTE`) or enable FD encryption—never relabel or downgrade. |
| `press auto [--seq N] [--file path]` | Interactively drafts `.pr` candidate rules from `AUTH_LOCAL` object, `AF_UNIX`, device, or `sfw_socket` audit records for human review and `sure check` validation. |
