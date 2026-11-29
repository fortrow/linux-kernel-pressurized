# Linux 7.3.5 Pressurized Kernel, Module, LSM & Userspace Harness

## Directory Layout
- `/` — Kernel source tree tracked on branch `custom-kernel` against tag `v7.3.5` (pristine upstream baseline).
- `build/` — Out-of-tree Kbuild output (`bzImage`, `vmlinux`, modules, `initramfs.cpio.gz`). Ignored via `.git/info/exclude`.
- `configs/` — Production kernel configurations:
  - `trimos-server-x86_64.config` — Hardened TrimOS Server baseline (`CONFIG_SECURITY_PRESSURE=y`, `CONFIG_SECURITY_PRESSURE_DESKTOP` unset, attack-surface syscalls disabled, Pariwall & QuadTap compatible).
  - `pressure-desktop.config.fragment` — Kconfig overlay enabling `CONFIG_SECURITY_PRESSURE_DESKTOP=y` for interactive `tty1` desktop builds.
- `dev/` — Build & QEMU/KVM development harness:
  - `Makefile` — One-command build, profile selection (`PRESSURE_PROFILE=server|desktop`), initramfs, boot, smoke-test, GDB, and patch export targets.
  - `kernel.config.fragment` — Hardened QEMU Kconfig fragment enabling `Pressure` (`SHA-256` crypto lib, `securityfs`, xattrs), heap/stack randomization, BTF, DWARF5, GDB scripts, and VirtIO-9p while disabling `io_uring`, unprivileged `bpf()`, `userfaultfd`, `kexec`, `/dev/mem`, SELinux, and Netfilter.
  - `mkinitramfs.sh` — Builds a self-contained `busybox` + `glibc` + OpenSSL/PAM initramfs for the selected `PRESSURE_PROFILE`.
  - `run-qemu.sh` — Boots the kernel in QEMU (KVM hardware acceleration with automatic TCG fallback), mounting `dev/shared/` at `/mnt/host`.
  - `shared/` — Host-shared folder mounted at `/mnt/host` inside the VM containing compiled binaries (`pressure-authd`, `press`, `sure`, `sfw`, `sfw-dhcp`, `sfw-resolve`, plus `sfw-curl`/`sfw-connect` on `desktop`), `sfw.ko`, and `policies/*.pr`.

## Quick Commands
```bash
# Configure, compile kernel + modules + userspace (default: PRESSURE_PROFILE=server)
make -f dev/Makefile all

# Build interactive desktop profile instead (enables CONFIG_SECURITY_PRESSURE_DESKTOP=y)
make -f dev/Makefile PRESSURE_PROFILE=desktop config all

# Validate policies & generate binary/runtime policies from host
./dev/shared/sure check dev/shared/policies/server.pr
./dev/shared/sure check dev/shared/policies/developer.pr
./dev/shared/sure analyze-elf ./dev/shared/pressure-authd --pin-sha256
./dev/shared/sure scan-runtime /path/to/app --pin-sha256

# Run automated headless QEMU boot + LSM/9p smoke test or full Pressure E2E suite
make -f dev/Makefile smoke-test
./dev/run-qemu.sh --pressure-test

# Boot interactive VM shell (Ctrl-A X to exit QEMU, or run 'poweroff -f')
make -f dev/Makefile boot

# Debug kernel with GDB (Terminal 1: start paused VM, Terminal 2: attach GDB)
./dev/run-qemu.sh --gdb
make -f dev/Makefile gdb

# Export pure kernel patch against upstream v7.3.5
make -f dev/Makefile patch > ../custom-kernel.patch
```
