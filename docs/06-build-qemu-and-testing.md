# 06 — Build Profiles (`server` vs. `desktop`), Hardening, QEMU & Verification

All kernel compilation, module building, userspace builds, policy generation, initramfs packing, and QEMU verification run out-of-tree without requiring root privileges on the build host.

---

## 1. Build Profiles & Kernel Hardening

### 1.1 `server` vs. `desktop` Profile Split (`PRESSURE_PROFILE`)
Both [dev/Makefile](../dev/Makefile) and [userspace/Makefile](../userspace/Makefile) accept `PRESSURE_PROFILE=server` *(default)* or `PRESSURE_PROFILE=desktop`:

| Aspect | `PRESSURE_PROFILE=server` *(Default)* | `PRESSURE_PROFILE=desktop` |
| :--- | :--- | :--- |
| **Kernel Kconfig** | `CONFIG_SECURITY_PRESSURE=y`, `# CONFIG_SECURITY_PRESSURE_DESKTOP is not set` ([configs/trimos-server-x86_64.config](../configs/trimos-server-x86_64.config)) | Merges [configs/pressure-desktop.config.fragment](../configs/pressure-desktop.config.fragment) (`CONFIG_SECURITY_PRESSURE_DESKTOP=y`) |
| **Desktop Helpers** | `session` ioctl, `127.0.0.1:18443/1455` loopback proxy, `dev:tty1_helper`, and `PEV_USERNS*` compiled out | Compiled in for verified physical `tty1` desktop sessions |
| **Userspace Binaries** | `pressure-authd`, `pressure-authctl`, `press`, `sure`, `sfw`, `sfw-dhcp`, `sfw-resolve`, `pam_pressure.so`, `libpressureshim.so`, `pressure_e2e_test` | All server binaries **plus** `sfw-curl` and `sfw-connect` |
| **Bundled Policies** | `server.pr`, `interpreters.pr`, `developer.pr` | All server policies **plus** `desktop.pr` |

### 1.2 Kernel & Userspace Attack-Surface Hardening
- **Kernel ([configs/trimos-server-x86_64.config](../configs/trimos-server-x86_64.config), [dev/kernel.config.fragment](../dev/kernel.config.fragment))**:
  - Selects `CONFIG_CRYPTO_LIB_SHA256=y` for v2 xattr integrity verification and boot manifests.
  - Enables `CONFIG_SLAB_FREELIST_RANDOM=y`, `CONFIG_SLAB_FREELIST_HARDENED=y`, `CONFIG_SHUFFLE_PAGE_ALLOCATOR=y`, `CONFIG_RANDOM_KMALLOC_CACHES=y`, `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`, and `CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT=y`.
  - Disables high-risk RCE/LPE kernel surfaces: `CONFIG_NETFILTER=n`, `CONFIG_SECURITY_SELINUX=n`, `CONFIG_IO_URING=n`, `CONFIG_BPF_SYSCALL=n`, `CONFIG_USERFAULTFD=n`, `CONFIG_X86_VSYSCALL_EMULATION=n`, `CONFIG_MODIFY_LDT_SYSCALL=n`, `CONFIG_LEGACY_TIOCSTI=n`, `CONFIG_KEXEC=n`, `CONFIG_KEXEC_FILE=n`, `CONFIG_HIBERNATION=n`, `CONFIG_DEVMEM=n`, and `CONFIG_PROC_KCORE=n`.
  - **Pariwall & QuadTap Compatibility Preserved**: Retains `CONFIG_MODULES=y` (`sfw.ko`, `quadtap.ko`), `sfw-dhcp` (`SOCK_DGRAM` broadcast/device-bound DHCP), `inner0`/`lan0` IPv4/IPv6 forwarding & NAT, and `PRESSURE_FDSLOT_PREOPENED` pre-opened device descriptor compatibility.
- **Userspace ([userspace/Makefile](../userspace/Makefile))**:
  - Compiled with `-fPIE -pie`, `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full`, `-D_FORTIFY_SOURCE=3`, `-Wl,-z,relro,-z,now`, and `-Wl,-z,noexecstack`.

---

## 2. Step-by-Step Build Commands

Run from the repository root:

```bash
# 1. Generate out-of-tree build/.config (default: PRESSURE_PROFILE=server)
make -f dev/Makefile config
# Or for desktop profile:
# make -f dev/Makefile PRESSURE_PROFILE=desktop config

# 2. Compile patched Linux 7.3.5 bzImage and in-tree modules
make -f dev/Makefile kernel

# 3. Compile event-driven dual-stack sfw.ko loadable module
make -C modules/sfw
cp -f modules/sfw/sfw.ko dev/shared/sfw.ko

# 4. Build hardened userspace binaries, libraries, generators & policies
make -C userspace PRESSURE_PROFILE=server

# 5. Pack build/initramfs.cpio.gz
make -f dev/Makefile initramfs
```

---

## 3. Policy Validation & Generator Verification (Host & Guest)

```bash
# Validate all shipped policy profiles
./dev/shared/sure check dev/shared/policies/interpreters.pr
./dev/shared/sure check dev/shared/policies/developer.pr
./dev/shared/sure check dev/shared/policies/server.pr

# Test ELF closure & multi-language runtime policy synthesis + SHA-256 pinning
./dev/shared/sure analyze-elf ./dev/shared/pressure-authd --pin-sha256 --out /tmp/authd.pr
./dev/shared/sure check /tmp/authd.pr

./dev/shared/sure scan-runtime /path/to/php_or_java_or_python_app --pin-sha256 --out /tmp/app.pr
./dev/shared/sure check /tmp/app.pr
```

---

## 4. Running QEMU, GDB & End-to-End Verification

```bash
# Run full automated Pressure + Event-Driven sfw + NAT44/NAT66 + 3-Strike E2E test suite
./dev/run-qemu.sh --pressure-test

# Boot interactive VM console (Ctrl-A X to exit)
make -f dev/Makefile boot

# Debug kernel / Pressure LSM / sfw.ko with GDB:
./dev/run-qemu.sh --gdb --freeze   # Terminal 1
make -f dev/Makefile gdb           # Terminal 2
```

Inside QEMU, [run_pressure_tests.sh](../userspace/tests/run_pressure_tests.sh) and [pressure_e2e_test.c](../userspace/tests/pressure_e2e_test.c) verify:
1. Pressure LSM registration, absence of Netfilter, `sfw.ko` `/run/pressure/sfw/mux.sock` readiness, and `pressure-authd` vault registration.
2. Event-driven `SFW_FLAG_STREAM_PIPE` / `SFW_FLAG_DGRAM_PIPE` IPv4 & IPv6 socket operations via both `libpressuresock` and `LD_PRELOAD=libpressureshim.so`, raw IP socket blocking (`DIRECT_IP_SOCKET_BLOCKED`), and unapproved WAN drops (`SFW_FIREWALL_DROP`).
3. Live dual-stack 5-chain `FORWARD` filtering, stateful `conntrack`/`conntrack6`, and `NAT44`/`NAT66` (`MASQUERADE` + `DNAT`) applied via `sfw` CLI and `sure load`.
4. AES-256-GCM vault hard-stops against `uid=0`, PAM login seat exclusivity (`max_sessions=1`), non-monotonic `0x40000000+` Feistel FD allocation, close/reopen anti-replay, shell redirection (`3..63`) compatibility, and `/proc/self/fd` lockdown.
5. `REMOTE` provenance containment (blocking localhost sockets, unauthorized `W+X` / anonymous `PROT_EXEC`, `REMOTE_WRITTEN` execution, and `execve("/bin/sh")`) and 3-strike uncatchable `SIGKILL` delivery.

---

## 5. Exporting a Standalone Kernel Patch

```bash
# Kernel-only patch against upstream v7.3.5 (excludes dev/ harness)
make -f dev/Makefile patch > ../pressure-linux-7.3.5.patch

# Full patch including configs/, dev/, modules/sfw/, userspace/, and docs/
git diff v7.3.5..HEAD > ../pressure-full-suite-7.3.5.patch
```
