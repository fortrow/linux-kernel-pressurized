// SPDX-License-Identifier: GPL-2.0
/*
 * sure_generate.c: Future-Proof Binary & Multi-Language Runtime Policy Generators
 *
 * Implements:
 *   1. `sure analyze-elf`  - ELF64 DT_NEEDED library closure + .dynsym/.symtab/Go capability inference
 *   2. `sure scan-runtime` - Static & archive capability scanner for PHP (.php/.phtml/.phar),
 *                            Java/JVM (.jar/.war/.class w/ Log4Shell/Java4Shell JNDI mitigation),
 *                            Python (.py), JS/TS Node/Deno/Bun (.js/.mjs/.cjs/.ts),
 *                            Ruby (.rb), Perl (.pl/.pm), Lua/LuaJIT (.lua), .NET (.dll),
 *                            and POSIX Shell/Bash/Zsh (.sh/.bash/.zsh)
 *   3. `sure import-fc`    - SELinux file_contexts -> TrimOS .pr label & MLS converter
 *   4. `sure boot-dump`    - Securityfs boot_manifest -> Golden Boot .pr converter
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#include <elf.h>
#include <dlfcn.h>
#include <regex.h>
#include <zlib.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "../../include/uapi/linux/sfw.h"
#include "policy_parser.h"
#include "sure_sha256.h"

/* Sanitize an arbitrary name into a valid <=31-char Pressure label "<prefix><slug>" */
static void make_safe_label(const char *prefix, const char *raw,
			    char out[32])
{
	size_t plen = strlen(prefix);
	size_t oi = 0;
	const char *base = strrchr(raw, '/');

	base = base ? base + 1 : raw;
	while (*base == '.' || *base == '-')
		base++;
	if (!*base)
		base = "item";

	memcpy(out, prefix, plen);
	oi = plen;

	for (const char *p = base; *p && oi < 31; p++) {
		unsigned char c = (unsigned char)*p;
		if (isalnum(c)) {
			out[oi++] = (char)tolower(c);
		} else if (oi > plen && out[oi - 1] != '_') {
			out[oi++] = '_';
		}
	}
	while (oi > plen && out[oi - 1] == '_')
		oi--;
	if (oi == plen) {
		snprintf(out + plen, 32 - plen, "anon");
		return;
	}
	out[oi] = '\0';
}

static uint16_t fnv1a_path16(const char *s)
{
	uint32_t h = 2166136261U;

	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		h ^= *p;
		h *= 16777619U;
	}
	return (uint16_t)((h >> 16) ^ (h & 0xffffU));
}

static void make_unique_label(const char *prefix, const char *full_path,
			      char seen_lbls[][32], char seen_paths[][256],
			      int *seen_cnt, int max_seen, char out[32])
{
	make_safe_label(prefix, full_path, out);
	for (int i = 0; i < *seen_cnt; i++) {
		if (strcmp(seen_lbls[i], out) == 0) {
			if (strcmp(seen_paths[i], full_path) == 0)
				return;
			/* Disambiguate colliding basenames with 4-hex path hash */
			uint16_t h = fnv1a_path16(full_path);
			size_t cur = strlen(out);
			if (cur > 26)
				cur = 26;
			snprintf(out + cur, 32 - cur, "_%04x", (unsigned int)h);
			break;
		}
	}
	if (*seen_cnt < max_seen) {
		snprintf(seen_lbls[*seen_cnt], 32, "%s", out);
		snprintf(seen_paths[*seen_cnt], 256, "%.255s", full_path);
		(*seen_cnt)++;
	}
}

static bool valid_subj_arg(const char *s)
{
	static const char allowed[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
	size_t len;

	if (!s || strncmp(s, "subj:", 5) != 0 || !s[5])
		return false;
	len = strlen(s);
	return len < 32 && strspn(s + 5, allowed) == len - 5;
}

static bool safe_pr_path(const char *path)
{
	if (!path || path[0] != '/')
		return false;
	for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
		if (*p < 0x20 || *p == 0x7f || *p == '"')
			return false;
	}
	return true;
}

static bool emit_file_stmt(FILE *out, const char *path, const char *label,
			   bool pin_sha256, const char *mls_spec)
{
	char hex[65];
	uint8_t raw[32];

	if (!safe_pr_path(path)) {
		fprintf(stderr, "sure: skipping path with unsafe characters: %s\n",
			path ? path : "(null)");
		return false;
	}

	fprintf(out, "file \"%s\" label %s", path, label);
	if (pin_sha256 && sure_sha256_file(path, raw, hex) == 0)
		fprintf(out, " sha256 %s", hex);
	if (mls_spec && mls_spec[0])
		fprintf(out, " mls \"%s\"", mls_spec);
	fprintf(out, " optional;\n");
	return true;
}

/* =========================================================================
 * 1. ELF64 Dependency Closure & Symbol Capability Analyzer
 * ========================================================================= */

#define MAX_SO_CLOSURE 256

struct elf_caps {
	bool is_elf;
	bool is_static_or_go;
	bool has_exec;
	bool has_net;
	bool has_socketpair;
	bool has_dlopen;
	bool has_jit;
	bool has_setuid;
	bool has_pty;
	char interp[256];
	char libs[MAX_SO_CLOSURE][256];
	int lib_cnt;
};

static bool closure_has_lib(const struct elf_caps *ec, const char *resolved)
{
	for (int i = 0; i < ec->lib_cnt; i++) {
		if (strcmp(ec->libs[i], resolved) == 0)
			return true;
	}
	return false;
}

static void closure_add_lib(struct elf_caps *ec, const char *path)
{
	char realp[PATH_MAX];
	const char *use = path;

	if (realpath(path, realp))
		use = realp;
	if (ec->lib_cnt >= MAX_SO_CLOSURE || closure_has_lib(ec, use))
		return;
	snprintf(ec->libs[ec->lib_cnt++], sizeof(ec->libs[0]), "%.255s", use);
}

static bool resolve_soname(const char *soname, const char *rpath,
			   const char *bin_dir, char out[256])
{
	static const char * const std_dirs[] = {
		"/lib/x86_64-linux-gnu",
		"/usr/lib/x86_64-linux-gnu",
		"/lib64",
		"/usr/lib64",
		"/lib",
		"/usr/lib",
		"/usr/local/lib",
		NULL
	};
	char cand[512];

	if (soname[0] == '/') {
		if (access(soname, R_OK) == 0) {
			snprintf(out, 256, "%.255s", soname);
			return true;
		}
		return false;
	}

	if (rpath && rpath[0]) {
		char rcopy[512];
		snprintf(rcopy, sizeof(rcopy), "%.511s", rpath);
		char *save = NULL;
		for (char *tok = strtok_r(rcopy, ":", &save); tok;
		     tok = strtok_r(NULL, ":", &save)) {
			if (strncmp(tok, "$ORIGIN", 7) == 0 && bin_dir)
				snprintf(cand, sizeof(cand), "%.180s%.180s/%.127s",
					 bin_dir, tok + 7, soname);
			else
				snprintf(cand, sizeof(cand), "%.360s/%.127s", tok, soname);
			if (access(cand, R_OK) == 0) {
				snprintf(out, 256, "%.255s", cand);
				return true;
			}
		}
	}

	for (int i = 0; std_dirs[i]; i++) {
		snprintf(cand, sizeof(cand), "%s/%.127s", std_dirs[i], soname);
		if (access(cand, R_OK) == 0) {
			snprintf(out, 256, "%.255s", cand);
			return true;
		}
	}
	return false;
}

static void inspect_symbol_name(struct elf_caps *ec, const char *sym)
{
	if (!sym || !*sym)
		return;

	if (!strcmp(sym, "execve") || !strcmp(sym, "execv") ||
	    !strcmp(sym, "execvp") || !strcmp(sym, "execvpe") ||
	    !strcmp(sym, "execl") || !strcmp(sym, "execlp") ||
	    !strcmp(sym, "execle") || !strcmp(sym, "fexecve") ||
	    !strcmp(sym, "posix_spawn") || !strcmp(sym, "posix_spawnp") ||
	    !strcmp(sym, "system") || !strcmp(sym, "popen") ||
	    strstr(sym, "os/exec.") || strstr(sym, "syscall.ForkExec"))
		ec->has_exec = true;

	if (!strcmp(sym, "socket") || !strcmp(sym, "connect") ||
	    !strcmp(sym, "bind") || !strcmp(sym, "listen") ||
	    !strcmp(sym, "accept") || !strcmp(sym, "accept4") ||
	    !strcmp(sym, "sendto") || !strcmp(sym, "recvfrom") ||
	    !strcmp(sym, "getaddrinfo") ||
	    strstr(sym, "net.(*netFD)") || strstr(sym, "net.Dial"))
		ec->has_net = true;

	if (!strcmp(sym, "socketpair") || !strcmp(sym, "pipe") ||
	    !strcmp(sym, "pipe2"))
		ec->has_socketpair = true;

	if (!strcmp(sym, "dlopen") || !strcmp(sym, "dlmopen"))
		ec->has_dlopen = true;

	if (!strcmp(sym, "ffi_prep_closure") || !strcmp(sym, "ffi_prep_closure_loc") ||
	    !strcmp(sym, "ffi_closure_alloc") || !strcmp(sym, "JNI_CreateJavaVM") ||
	    !strcmp(sym, "luaL_newstate") || strstr(sym, "v8::Isolate") ||
	    strstr(sym, "zend_jit"))
		ec->has_jit = true;

	if (!strcmp(sym, "setuid") || !strcmp(sym, "setgid") ||
	    !strcmp(sym, "setresuid") || !strcmp(sym, "setresgid") ||
	    !strcmp(sym, "setreuid") || !strcmp(sym, "initgroups"))
		ec->has_setuid = true;

	if (!strcmp(sym, "openpty") || !strcmp(sym, "forkpty") ||
	    !strcmp(sym, "posix_openpt") || !strcmp(sym, "ptsname"))
		ec->has_pty = true;
}

static inline bool elf_region_ok(uint64_t off, uint64_t len, size_t total)
{
	return off <= total && len <= total - off;
}

static uint64_t vaddr_to_offset(const Elf64_Ehdr *eh, const uint8_t *map,
				size_t sz, uint64_t vaddr)
{
	if (eh->e_phoff == 0 ||
	    !elf_region_ok(eh->e_phoff,
			   (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr), sz))
		return 0;
	const Elf64_Phdr *ph = (const Elf64_Phdr *)(map + eh->e_phoff);
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD &&
		    vaddr >= ph[i].p_vaddr &&
		    (vaddr - ph[i].p_vaddr) < ph[i].p_filesz) {
			uint64_t rel = vaddr - ph[i].p_vaddr;
			if (!elf_region_ok(ph[i].p_offset, rel + 1, sz))
				return 0;
			return ph[i].p_offset + rel;
		}
	}
	return 0;
}

static int parse_elf_single(const char *path, struct elf_caps *ec,
			    bool inspect_syms, int depth)
{
	if (depth > 8)
		return 0;

	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	struct stat st;
	if (fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
		close(fd);
		return -1;
	}

	size_t sz = (size_t)st.st_size;
	const uint8_t *map = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (map == MAP_FAILED)
		return -1;

	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)map;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64) {
		munmap((void *)map, sz);
		return -1;
	}
	if (depth == 0)
		ec->is_elf = true;

	char bin_dir[256] = "";
	const char *slash = strrchr(path, '/');
	if (slash && (size_t)(slash - path) < sizeof(bin_dir)) {
		memcpy(bin_dir, path, (size_t)(slash - path));
		bin_dir[slash - path] = '\0';
	}

	bool has_pt_dynamic = false;
	const Elf64_Dyn *dyn = NULL;
	size_t dyn_cnt = 0;

	if (eh->e_phoff &&
	    elf_region_ok(eh->e_phoff,
			  (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr), sz)) {
		const Elf64_Phdr *ph = (const Elf64_Phdr *)(map + eh->e_phoff);
		for (uint16_t i = 0; i < eh->e_phnum; i++) {
			if (ph[i].p_type == PT_INTERP && depth == 0 &&
			    ph[i].p_filesz >= 1 &&
			    ph[i].p_filesz < sizeof(ec->interp) &&
			    elf_region_ok(ph[i].p_offset, ph[i].p_filesz, sz)) {
				memcpy(ec->interp, map + ph[i].p_offset,
				       (size_t)ph[i].p_filesz);
				ec->interp[ph[i].p_filesz - 1] = '\0';
			} else if (ph[i].p_type == PT_DYNAMIC &&
				   elf_region_ok(ph[i].p_offset,
						 ph[i].p_filesz, sz)) {
				has_pt_dynamic = true;
				dyn = (const Elf64_Dyn *)(map + ph[i].p_offset);
				dyn_cnt = (size_t)(ph[i].p_filesz / sizeof(Elf64_Dyn));
			}
		}
	}

	if (depth == 0 && !has_pt_dynamic)
		ec->is_static_or_go = true;

	/* Parse section headers for symbol tables and Go build/pcln tables */
	if (eh->e_shoff &&
	    elf_region_ok(eh->e_shoff,
			  (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr), sz)) {
		const Elf64_Shdr *sh = (const Elf64_Shdr *)(map + eh->e_shoff);
		const char *shstr = NULL;
		size_t shstr_sz = 0;

		if (eh->e_shstrndx < eh->e_shnum &&
		    elf_region_ok(sh[eh->e_shstrndx].sh_offset,
				  sh[eh->e_shstrndx].sh_size, sz)) {
			shstr = (const char *)(map + sh[eh->e_shstrndx].sh_offset);
			shstr_sz = (size_t)sh[eh->e_shstrndx].sh_size;
		}

		for (uint16_t i = 0; i < eh->e_shnum; i++) {
			if (shstr && sh[i].sh_name < shstr_sz) {
				size_t rem = shstr_sz - sh[i].sh_name;
				const char *sname = shstr + sh[i].sh_name;
				if (strnlen(sname, rem) < rem &&
				    (!strcmp(sname, ".gopclntab") ||
				     !strcmp(sname, ".go.buildinfo"))) {
					ec->is_static_or_go = true;
					if (inspect_syms &&
					    elf_region_ok(sh[i].sh_offset,
							  sh[i].sh_size, sz)) {
						const uint8_t *gb = map + sh[i].sh_offset;
						size_t gsz = (size_t)sh[i].sh_size;
						if (memmem(gb, gsz, "os/exec.", 8) ||
						    memmem(gb, gsz, "syscall.ForkExec", 16))
							ec->has_exec = true;
						if (memmem(gb, gsz, "net.(*netFD)", 12) ||
						    memmem(gb, gsz, "net.Dial", 8))
							ec->has_net = true;
					}
				}
			}

			if (!inspect_syms)
				continue;
			if ((sh[i].sh_type == SHT_DYNSYM || sh[i].sh_type == SHT_SYMTAB) &&
			    sh[i].sh_link < eh->e_shnum &&
			    elf_region_ok(sh[i].sh_offset, sh[i].sh_size, sz)) {
				const Elf64_Shdr *str_sh = &sh[sh[i].sh_link];
				if (!elf_region_ok(str_sh->sh_offset,
						   str_sh->sh_size, sz))
					continue;
				const char *strs = (const char *)(map + str_sh->sh_offset);
				size_t strs_sz = (size_t)str_sh->sh_size;
				const Elf64_Sym *syms =
					(const Elf64_Sym *)(map + sh[i].sh_offset);
				size_t nsyms = (size_t)(sh[i].sh_size / sizeof(Elf64_Sym));

				for (size_t k = 0; k < nsyms; k++) {
					if (syms[k].st_name == 0 ||
					    syms[k].st_name >= strs_sz)
						continue;
					size_t srem = strs_sz - syms[k].st_name;
					const char *sym_s = strs + syms[k].st_name;
					if (strnlen(sym_s, srem) >= srem)
						continue;
					/* Imported symbols (SHN_UNDEF) or Go static funcs */
					if (syms[k].st_shndx == SHN_UNDEF ||
					    ec->is_static_or_go)
						inspect_symbol_name(ec, sym_s);
				}
			}
		}
	}

	/* Walk PT_DYNAMIC for DT_NEEDED + DT_RPATH / DT_RUNPATH */
	char needed[64][128];
	int needed_cnt = 0;
	char rpath[512] = "";

	if (dyn && dyn_cnt > 0) {
		uint64_t strtab_va = 0, strsz = 0;
		for (size_t i = 0; i < dyn_cnt && dyn[i].d_tag != DT_NULL; i++) {
			if (dyn[i].d_tag == DT_STRTAB)
				strtab_va = dyn[i].d_un.d_ptr;
			else if (dyn[i].d_tag == DT_STRSZ)
				strsz = dyn[i].d_un.d_val;
		}
		uint64_t stroff = strtab_va ? vaddr_to_offset(eh, map, sz, strtab_va) : 0;
		if (stroff && strsz > 0 && elf_region_ok(stroff, strsz, sz)) {
			const char *dstr = (const char *)(map + stroff);
			for (size_t i = 0; i < dyn_cnt && dyn[i].d_tag != DT_NULL; i++) {
				uint64_t v = dyn[i].d_un.d_val;
				if (v >= strsz)
					continue;
				size_t drem = (size_t)(strsz - v);
				if (strnlen(dstr + v, drem) >= drem)
					continue;
				if (dyn[i].d_tag == DT_RPATH ||
				    dyn[i].d_tag == DT_RUNPATH) {
					snprintf(rpath, sizeof(rpath), "%s",
						 dstr + v);
				} else if (dyn[i].d_tag == DT_NEEDED &&
					   needed_cnt < 64) {
					snprintf(needed[needed_cnt++],
						 sizeof(needed[0]), "%s",
						 dstr + v);
				}
			}
		}
	}

	munmap((void *)map, sz);

	for (int i = 0; i < needed_cnt; i++) {
		char resolved[256];
		if (resolve_soname(needed[i], rpath, bin_dir, resolved)) {
			bool already = closure_has_lib(ec, resolved);
			closure_add_lib(ec, resolved);
			if (!already)
				(void)parse_elf_single(resolved, ec, false, depth + 1);
		}
	}
	return 0;
}

int sure_cmd_analyze_elf(int argc, char **argv)
{
	const char *bin_path = NULL;
	const char *subj_arg = NULL;
	const char *out_path = NULL;
	bool pin_sha = false;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--subject") == 0 && i + 1 < argc)
			subj_arg = argv[++i];
		else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
			out_path = argv[++i];
		else if (strcmp(argv[i], "--pin-sha256") == 0)
			pin_sha = true;
		else if (argv[i][0] != '-' && !bin_path)
			bin_path = argv[i];
		else {
			fprintf(stderr, "Usage: sure analyze-elf <binary> [--subject subj:...] [--pin-sha256] [--out file.pr]\n");
			return 1;
		}
	}
	if (!bin_path) {
		fprintf(stderr, "Usage: sure analyze-elf <binary> [--subject subj:...] [--pin-sha256] [--out file.pr]\n");
		return 1;
	}
	if (subj_arg && !valid_subj_arg(subj_arg)) {
		fprintf(stderr, "sure analyze-elf: invalid --subject '%s' (expected subj:<A-Za-z0-9_->)\n",
			subj_arg);
		return 1;
	}

	char real_bin[PATH_MAX];
	const char *target_bin = realpath(bin_path, real_bin) ? real_bin : bin_path;
	if (!safe_pr_path(target_bin)) {
		fprintf(stderr, "sure analyze-elf: binary path '%s' contains unsafe characters\n",
			target_bin);
		return 1;
	}

	struct elf_caps ec;
	memset(&ec, 0, sizeof(ec));
	if (parse_elf_single(target_bin, &ec, true, 0) < 0 || !ec.is_elf) {
		fprintf(stderr, "sure analyze-elf: '%s' is not a readable 64-bit ELF binary\n",
			bin_path);
		return 1;
	}

	char exe_lbl[32], subj_lbl[32];
	make_safe_label("obj:bin_", target_bin, exe_lbl);
	if (subj_arg)
		snprintf(subj_lbl, sizeof(subj_lbl), "%.31s", subj_arg);
	else
		make_safe_label("subj:app_", target_bin, subj_lbl);

	FILE *out = out_path ? fopen(out_path, "w") : stdout;
	if (!out) {
		fprintf(stderr, "sure analyze-elf: cannot open '%s': %s\n",
			out_path, strerror(errno));
		return 1;
	}

	fprintf(out, "# Auto-generated by `sure analyze-elf` for %s\n", target_bin);
	fprintf(out, "# Capabilities inferred: exec=%d net=%d socketpair=%d dlopen=%d jit=%d setuid=%d static/go=%d libs=%d\n\n",
		ec.has_exec ? 1 : 0, ec.has_net ? 1 : 0, ec.has_socketpair ? 1 : 0,
		ec.has_dlopen ? 1 : 0, ec.has_jit ? 1 : 0, ec.has_setuid ? 1 : 0,
		ec.is_static_or_go ? 1 : 0, ec.lib_cnt);

	emit_file_stmt(out, target_bin, exe_lbl, pin_sha, NULL);
	fprintf(out, "transition subject * exec %s -> %s type daemon fd_crypto on;\n",
		exe_lbl, subj_lbl);
	fprintf(out, "allow subject subj:boot object %s events { open, read, exec, mmap_exec } max_prov auth_local;\n",
		exe_lbl);
	fprintf(out, "allow subject %s object %s events { open, read, mmap_exec } max_prov remote;\n",
		subj_lbl, exe_lbl);
	if (ec.has_exec) {
		fprintf(out, "allow subject %s object %s events { exec } max_prov auth_local;\n",
			subj_lbl, exe_lbl);
	}

	char real_interp[PATH_MAX] = "";
	if (ec.interp[0]) {
		char ilbl[32];
		if (!realpath(ec.interp, real_interp))
			snprintf(real_interp, sizeof(real_interp), "%.4095s", ec.interp);
		make_safe_label("obj:ld_", real_interp, ilbl);
		emit_file_stmt(out, real_interp, ilbl, pin_sha, NULL);
		fprintf(out, "allow subject %s object %s events { open, read, mmap_exec } max_prov remote;\n",
			subj_lbl, ilbl);
	}

	char seen_so_lbls[MAX_SO_CLOSURE][32];
	char seen_so_paths[MAX_SO_CLOSURE][256];
	int seen_so_cnt = 0;

	for (int i = 0; i < ec.lib_cnt; i++) {
		char llbl[32];
		if (real_interp[0] && strcmp(ec.libs[i], real_interp) == 0)
			continue;
		make_unique_label("obj:so_", ec.libs[i], seen_so_lbls,
				  seen_so_paths, &seen_so_cnt, MAX_SO_CLOSURE,
				  llbl);
		emit_file_stmt(out, ec.libs[i], llbl, pin_sha, NULL);
		fprintf(out, "allow subject %s object %s events { open, read, mmap_exec } max_prov remote;\n",
			subj_lbl, llbl);
	}

	if (ec.has_jit) {
		fprintf(out, "allow subject %s object %s events { anon_jit } max_prov remote;\n",
			subj_lbl, exe_lbl);
	}

	/* Hard-stop RCE drop-to-shell invariants */
	fprintf(out, "deny subject %s object * events { mknod } max_prov remote;\n", subj_lbl);
	fprintf(out, "deny subject %s object * events { setuid } max_prov %s;\n",
		subj_lbl, ec.has_setuid ? "remote" : "auth_local");
	fprintf(out, "deny subject %s object * events { exec } max_prov %s;\n",
		subj_lbl, ec.has_exec ? "remote" : "auth_local");

	if (ec.has_socketpair || ec.has_net) {
		fprintf(out, "unix_socket allow subject %s type any ops { create, socketpair, send, recv } endpoint pair:%s peer %s max_prov remote;\n",
			subj_lbl, subj_lbl, subj_lbl);
	}
	if (ec.has_net) {
		fprintf(out, "unix_socket allow subject %s type stream ops { create, connect, send, recv } endpoint %s peer subj:sfw_worker max_prov remote;\n",
			subj_lbl, SFW_MUX_SOCK_PATH);
	}

	if (out != stdout)
		fclose(out);
	return 0;
}

/* =========================================================================
 * 2. Multi-Language Runtime & Archive Capability Scanner (`sure scan-runtime`)
 * ========================================================================= */

enum runtime_lang {
	LANG_UNKNOWN = 0,
	LANG_PHP,
	LANG_JAVA,
	LANG_PYTHON,
	LANG_JS,
	LANG_RUBY,
	LANG_PERL,
	LANG_LUA,
	LANG_SHELL,
	LANG_DOTNET,
};

struct runtime_scan {
	enum runtime_lang primary_lang;
	uint32_t lang_mask;
	bool needs_exec;
	bool needs_net;
	bool needs_jit;
	bool needs_ffi_dlopen;
	bool needs_socketpair;
	bool warn_deser_eval;
	bool warn_java_jndi;
	char files[256][256];
	int file_cnt;
	char shell_cmds[64][256];
	int shell_cmd_cnt;
};

static const char *lang_name(enum runtime_lang l)
{
	switch (l) {
	case LANG_PHP:    return "php";
	case LANG_JAVA:   return "java";
	case LANG_PYTHON: return "python";
	case LANG_JS:     return "js_node";
	case LANG_RUBY:   return "ruby";
	case LANG_PERL:   return "perl";
	case LANG_LUA:    return "lua";
	case LANG_SHELL:  return "shell";
	case LANG_DOTNET: return "dotnet";
	default:          return "app";
	}
}

static enum runtime_lang detect_lang_by_ext_or_shebang(const char *path,
						       const uint8_t *buf,
						       size_t sz)
{
	const char *ext = strrchr(path, '.');
	if (ext) {
		if (!strcasecmp(ext, ".php") || !strcasecmp(ext, ".phtml") ||
		    !strcasecmp(ext, ".phar") || !strcasecmp(ext, ".inc"))
			return LANG_PHP;
		if (!strcasecmp(ext, ".jar") || !strcasecmp(ext, ".war") ||
		    !strcasecmp(ext, ".class"))
			return LANG_JAVA;
		if (!strcasecmp(ext, ".py") || !strcasecmp(ext, ".pyw"))
			return LANG_PYTHON;
		if (!strcasecmp(ext, ".js") || !strcasecmp(ext, ".mjs") ||
		    !strcasecmp(ext, ".cjs") || !strcasecmp(ext, ".ts"))
			return LANG_JS;
		if (!strcasecmp(ext, ".rb") || !strcasecmp(ext, ".ru"))
			return LANG_RUBY;
		if (!strcasecmp(ext, ".pl") || !strcasecmp(ext, ".pm"))
			return LANG_PERL;
		if (!strcasecmp(ext, ".lua"))
			return LANG_LUA;
		if (!strcasecmp(ext, ".sh") || !strcasecmp(ext, ".bash") ||
		    !strcasecmp(ext, ".zsh"))
			return LANG_SHELL;
		if (!strcasecmp(ext, ".dll") && sz > 64 && buf[0] == 'M' && buf[1] == 'Z')
			return LANG_DOTNET;
	}
	if (sz >= 4 && buf[0] == 0xCA && buf[1] == 0xFE &&
	    buf[2] == 0xBA && buf[3] == 0xBE)
		return LANG_JAVA;
	if (sz >= 5 && memcmp(buf, "<?php", 5) == 0)
		return LANG_PHP;
	if (sz >= 2 && buf[0] == '#' && buf[1] == '!') {
		char line1[128] = { 0 };
		size_t l = sz < sizeof(line1) - 1 ? sz : sizeof(line1) - 1;
		for (size_t i = 0; i < l && buf[i] != '\n'; i++)
			line1[i] = (char)buf[i];
		if (strstr(line1, "php"))
			return LANG_PHP;
		if (strstr(line1, "python"))
			return LANG_PYTHON;
		if (strstr(line1, "node") || strstr(line1, "deno") || strstr(line1, "bun"))
			return LANG_JS;
		if (strstr(line1, "ruby"))
			return LANG_RUBY;
		if (strstr(line1, "perl"))
			return LANG_PERL;
		if (strstr(line1, "lua"))
			return LANG_LUA;
		if (strstr(line1, "sh") || strstr(line1, "bash") || strstr(line1, "zsh"))
			return LANG_SHELL;
	}
	return LANG_UNKNOWN;
}

static bool buf_has(const uint8_t *buf, size_t sz, const char *needle)
{
	if (!buf || !sz || !needle)
		return false;
	return memmem(buf, sz, needle, strlen(needle)) != NULL;
}

static bool buf_has_backtick_exec(const uint8_t *buf, size_t sz)
{
	bool in_sq = false, in_dq = false, in_bt = false;

	if (!buf || !sz)
		return false;

	for (size_t i = 0; i < sz; i++) {
		unsigned char c = buf[i];
		if (!in_sq && !in_dq && !in_bt) {
			if (c == '#' || (c == '/' && i + 1 < sz && buf[i + 1] == '/')) {
				while (i < sz && buf[i] != '\n')
					i++;
				continue;
			}
			if (c == '/' && i + 1 < sz && buf[i + 1] == '*') {
				i += 2;
				while (i + 1 < sz && !(buf[i] == '*' && buf[i + 1] == '/'))
					i++;
				i++;
				continue;
			}
		}
		if (c == '\\' && (in_sq || in_dq || in_bt)) {
			i++;
			continue;
		}
		if (c == '\'' && !in_dq && !in_bt)
			in_sq = !in_sq;
		else if (c == '"' && !in_sq && !in_bt)
			in_dq = !in_dq;
		else if (c == '`' && !in_sq && !in_dq) {
			if (in_bt)
				return true;
			in_bt = true;
		}
	}
	return false;
}

static void add_shell_cmd(struct runtime_scan *rs, const char *tok)
{
	static const char * const builtins[] = {
		"if", "then", "else", "elif", "fi", "for", "in", "do", "done",
		"while", "until", "case", "esac", "function", "return", "exit",
		"export", "local", "readonly", "set", "unset", "shift", "echo",
		"printf", "cd", "pwd", "test", "[", "[[", "true", "false",
		"eval", "exec", "trap", "wait", "read", "source", ".", ":", NULL
	};
	static const char * const bin_dirs[] = {
		"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", NULL
	};

	if (!tok || !*tok || strchr(tok, '=') || tok[0] == '-' || tok[0] == '$')
		return;
	for (int i = 0; builtins[i]; i++) {
		if (strcmp(tok, builtins[i]) == 0)
			return;
	}

	char resolved[256] = "";
	if (tok[0] == '/') {
		if (access(tok, X_OK) == 0)
			snprintf(resolved, sizeof(resolved), "%s", tok);
	} else {
		for (int i = 0; bin_dirs[i]; i++) {
			char cand[256];
			snprintf(cand, sizeof(cand), "%s/%s", bin_dirs[i], tok);
			if (access(cand, X_OK) == 0) {
				char rp[PATH_MAX];
				snprintf(resolved, sizeof(resolved), "%.255s",
					 realpath(cand, rp) ? rp : cand);
				break;
			}
		}
	}
	if (!resolved[0])
		return;
	for (int i = 0; i < rs->shell_cmd_cnt; i++) {
		if (strcmp(rs->shell_cmds[i], resolved) == 0)
			return;
	}
	if (rs->shell_cmd_cnt < 64)
		snprintf(rs->shell_cmds[rs->shell_cmd_cnt++],
			 sizeof(rs->shell_cmds[0]), "%s", resolved);
}

static void scan_shell_commands(struct runtime_scan *rs,
				const uint8_t *buf, size_t sz)
{
	bool at_cmd_start = true;
	size_t i = 0;

	while (i < sz) {
		unsigned char c = buf[i];
		if (c == '#') {
			while (i < sz && buf[i] != '\n')
				i++;
			at_cmd_start = true;
			continue;
		}
		if (c == '\n' || c == ';' || c == '|' || c == '&' ||
		    c == '(' || c == '{' || c == '`') {
			at_cmd_start = true;
			i++;
			continue;
		}
		if (isspace(c)) {
			i++;
			continue;
		}
		if (c == '\'' || c == '"') {
			unsigned char q = c;
			i++;
			while (i < sz && buf[i] != q) {
				if (buf[i] == '\\' && i + 1 < sz)
					i++;
				i++;
			}
			if (i < sz)
				i++;
			at_cmd_start = false;
			continue;
		}
		char tok[96];
		size_t ti = 0;
		while (i < sz && !isspace(buf[i]) &&
		       !strchr(";|&(){}`#<>\"'", buf[i])) {
			if (ti + 1 < sizeof(tok))
				tok[ti++] = (char)buf[i];
			i++;
		}
		tok[ti] = '\0';
		if (at_cmd_start && ti > 0) {
			if (strchr(tok, '=') == NULL) {
				add_shell_cmd(rs, tok);
				at_cmd_start = false;
				if (!strcmp(tok, "sudo") || !strcmp(tok, "env") ||
				    !strcmp(tok, "nohup") || !strcmp(tok, "then") ||
				    !strcmp(tok, "do") || !strcmp(tok, "else"))
					at_cmd_start = true;
			}
		}
	}
}

static void scan_java_bytes(struct runtime_scan *rs, const uint8_t *buf, size_t sz)
{
	rs->needs_jit = true;
	rs->needs_socketpair = true;

	if (buf_has(buf, sz, "java/lang/ProcessBuilder") ||
	    buf_has(buf, sz, "java/lang/Runtime") ||
	    buf_has(buf, sz, "getRuntime"))
		rs->needs_exec = true;

	if (buf_has(buf, sz, "javax/naming/InitialContext") ||
	    buf_has(buf, sz, "javax/naming/Context") ||
	    buf_has(buf, sz, "JndiLookup") ||
	    buf_has(buf, sz, "JndiManager") ||
	    buf_has(buf, sz, "ldap://") ||
	    buf_has(buf, sz, "rmi://")) {
		rs->warn_java_jndi = true;
		rs->warn_deser_eval = true;
	}

	if (buf_has(buf, sz, "java/io/ObjectInputStream") ||
	    buf_has(buf, sz, "java/net/URLClassLoader") ||
	    buf_has(buf, sz, "javax/script/ScriptEngine"))
		rs->warn_deser_eval = true;

	if (buf_has(buf, sz, "java/net/Socket") ||
	    buf_has(buf, sz, "java/net/ServerSocket") ||
	    buf_has(buf, sz, "java/net/http/HttpClient") ||
	    buf_has(buf, sz, "java/nio/channels/SocketChannel") ||
	    buf_has(buf, sz, "org/apache/http") ||
	    buf_has(buf, sz, "io/netty/"))
		rs->needs_net = true;

	if (buf_has(buf, sz, "loadLibrary") ||
	    buf_has(buf, sz, "java/lang/foreign") ||
	    buf_has(buf, sz, "com/sun/jna"))
		rs->needs_ffi_dlopen = true;
}

static inline uint16_t zip_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t zip_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void scan_php_bytes(struct runtime_scan *rs, const uint8_t *buf, size_t sz)
{
	rs->needs_socketpair = true;
	if (buf_has(buf, sz, "shell_exec") || buf_has(buf, sz, "passthru") ||
	    buf_has(buf, sz, "proc_open") || buf_has(buf, sz, "pcntl_exec") ||
	    buf_has(buf, sz, "popen(") || buf_has(buf, sz, "system(") ||
	    buf_has(buf, sz, "exec(") || buf_has_backtick_exec(buf, sz))
		rs->needs_exec = true;
	if (buf_has(buf, sz, "eval(") || buf_has(buf, sz, "unserialize(") ||
	    buf_has(buf, sz, "create_function") || buf_has(buf, sz, "phar://"))
		rs->warn_deser_eval = true;
	if (buf_has(buf, sz, "FFI::cdef") || buf_has(buf, sz, "FFI::load") ||
	    buf_has(buf, sz, "opcache_compile_file")) {
		rs->needs_jit = true;
		rs->needs_ffi_dlopen = true;
	}
	if (buf_has(buf, sz, "fsockopen") || buf_has(buf, sz, "pfsockopen") ||
	    buf_has(buf, sz, "stream_socket_client") ||
	    buf_has(buf, sz, "stream_socket_server") ||
	    buf_has(buf, sz, "curl_init") || buf_has(buf, sz, "socket_create") ||
	    buf_has(buf, sz, "new PDO") || buf_has(buf, sz, "mysqli"))
		rs->needs_net = true;
}

static void scan_archive_payload(struct runtime_scan *rs, enum runtime_lang lang,
				 const uint8_t *data, size_t len)
{
	if (lang == LANG_JAVA)
		scan_java_bytes(rs, data, len);
	else if (lang == LANG_PHP)
		scan_php_bytes(rs, data, len);
}

/* Inspect ZIP/JAR/WAR/PHAR Central Directory + DEFLATE/STORED entries safely */
static void scan_zip_archive(struct runtime_scan *rs, enum runtime_lang lang,
			     const uint8_t *buf, size_t sz)
{
	typedef int (*pfn_inflateInit2_)(z_streamp, int, const char *, int);
	typedef int (*pfn_inflate)(z_streamp, int);
	typedef int (*pfn_inflateEnd)(z_streamp);
	static bool zlib_probed;
	static pfn_inflateInit2_ fn_init2;
	static pfn_inflate fn_inflate;
	static pfn_inflateEnd fn_end;

	if (sz < 22 || memcmp(buf, "PK\x03\x04", 4) != 0)
		return;

	if (!zlib_probed) {
		void *zh = dlopen("libz.so.1", RTLD_LAZY);
		if (zh) {
			fn_init2 = (pfn_inflateInit2_)dlsym(zh, "inflateInit2_");
			fn_inflate = (pfn_inflate)dlsym(zh, "inflate");
			fn_end = (pfn_inflateEnd)dlsym(zh, "inflateEnd");
		}
		zlib_probed = true;
	}

	/* Locate End of Central Directory (0x06054b50) near end of archive */
	size_t min_eocd = sz > 65557U ? sz - 65557U : 0;
	size_t eocd_pos = SIZE_MAX;
	for (size_t p = sz - 22; ; p--) {
		if (zip_le32(buf + p) == 0x06054b50U) {
			eocd_pos = p;
			break;
		}
		if (p == min_eocd)
			break;
	}
	if (eocd_pos == SIZE_MAX)
		return;

	uint16_t cd_entries = zip_le16(buf + eocd_pos + 10);
	uint32_t cd_size = zip_le32(buf + eocd_pos + 12);
	uint32_t cd_off = zip_le32(buf + eocd_pos + 16);
	if ((uint64_t)cd_off + (uint64_t)cd_size > sz)
		return;

	size_t pos = cd_off;
	size_t total_inflated = 0;
	uint16_t max_entries = cd_entries > 4096 ? 4096 : cd_entries;

	for (uint16_t e = 0; e < max_entries && pos + 46 <= cd_off + cd_size; e++) {
		if (zip_le32(buf + pos) != 0x02014b50U)
			break;
		uint16_t method = zip_le16(buf + pos + 10);
		uint32_t comp_sz = zip_le32(buf + pos + 20);
		uint32_t uncomp_sz = zip_le32(buf + pos + 24);
		uint16_t name_len = zip_le16(buf + pos + 28);
		uint16_t extra_len = zip_le16(buf + pos + 30);
		uint16_t comm_len = zip_le16(buf + pos + 32);
		uint32_t lhdr_off = zip_le32(buf + pos + 42);
		size_t next_cd = pos + 46U + name_len + extra_len + comm_len;

		if (next_cd > cd_off + cd_size)
			break;
		/* Scan uncompressed entry path directly */
		scan_archive_payload(rs, lang, buf + pos + 46U, name_len);

		if (lhdr_off + 30U <= sz && zip_le32(buf + lhdr_off) == 0x04034b50U) {
			uint16_t ln_len = zip_le16(buf + lhdr_off + 26);
			uint16_t le_len = zip_le16(buf + lhdr_off + 28);
			size_t data_off = (size_t)lhdr_off + 30U + ln_len + le_len;

			if (comp_sz > 0 && data_off <= sz && comp_sz <= sz - data_off) {
				if (method == 0) {
					scan_archive_payload(rs, lang,
							     buf + data_off, comp_sz);
				} else if (method == 8 && fn_init2 && fn_inflate && fn_end &&
					   uncomp_sz > 0 &&
					   uncomp_sz <= (4U * 1024U * 1024U) &&
					   total_inflated + uncomp_sz <= (32U * 1024U * 1024U)) {
					uint8_t *out = malloc(uncomp_sz);
					if (out) {
						z_stream zs;
						memset(&zs, 0, sizeof(zs));
						zs.next_in = (Bytef *)(uintptr_t)(buf + data_off);
						zs.avail_in = comp_sz;
						zs.next_out = out;
						zs.avail_out = uncomp_sz;
						if (fn_init2(&zs, -MAX_WBITS, ZLIB_VERSION,
							     (int)sizeof(z_stream)) == Z_OK) {
							int zrc = fn_inflate(&zs, Z_FINISH);
							size_t got = uncomp_sz - zs.avail_out;
							fn_end(&zs);
							if ((zrc == Z_STREAM_END || zrc == Z_OK) &&
							    got > 0) {
								total_inflated += got;
								scan_archive_payload(rs, lang,
										     out, got);
							}
						}
						free(out);
					}
				}
			}
		}
		pos = next_cd;
	}
}

static void scan_single_file(struct runtime_scan *rs, const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;

	struct stat st;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    st.st_size > (64L * 1024L * 1024L)) {
		close(fd);
		return;
	}

	size_t sz = (size_t)st.st_size;
	const uint8_t *buf = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (buf == MAP_FAILED || !buf)
		return;

	enum runtime_lang lang = detect_lang_by_ext_or_shebang(path, buf, sz);
	if (lang == LANG_UNKNOWN || !safe_pr_path(path)) {
		if (lang != LANG_UNKNOWN)
			fprintf(stderr, "sure scan-runtime: skipping file with unsafe characters: %s\n",
				path);
		munmap((void *)buf, sz);
		return;
	}

	if (rs->primary_lang == LANG_UNKNOWN)
		rs->primary_lang = lang;
	rs->lang_mask |= (1U << lang);
	if (rs->file_cnt < 256)
		snprintf(rs->files[rs->file_cnt++], sizeof(rs->files[0]), "%s", path);

	switch (lang) {
	case LANG_PHP:
		scan_php_bytes(rs, buf, sz);
		if (sz >= 4 && memcmp(buf, "PK\x03\x04", 4) == 0)
			scan_zip_archive(rs, LANG_PHP, buf, sz);
		break;

	case LANG_JAVA:
		scan_java_bytes(rs, buf, sz);
		if (sz >= 4 && memcmp(buf, "PK\x03\x04", 4) == 0)
			scan_zip_archive(rs, LANG_JAVA, buf, sz);
		break;

	case LANG_PYTHON:
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "subprocess") || buf_has(buf, sz, "os.system") ||
		    buf_has(buf, sz, "os.popen") || buf_has(buf, sz, "os.exec") ||
		    buf_has(buf, sz, "os.spawn") || buf_has(buf, sz, "pty.spawn"))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "ctypes") || buf_has(buf, sz, "cffi")) {
			rs->needs_jit = true;
			rs->needs_ffi_dlopen = true;
		}
		if (buf_has(buf, sz, "socket") || buf_has(buf, sz, "urllib") ||
		    buf_has(buf, sz, "http.client") || buf_has(buf, sz, "requests") ||
		    buf_has(buf, sz, "aiohttp") || buf_has(buf, sz, "httpx") ||
		    buf_has(buf, sz, "fastapi") || buf_has(buf, sz, "flask") ||
		    buf_has(buf, sz, "django"))
			rs->needs_net = true;
		if (buf_has(buf, sz, "pickle.loads") || buf_has(buf, sz, "yaml.load(") ||
		    buf_has(buf, sz, "eval("))
			rs->warn_deser_eval = true;
		break;

	case LANG_JS:
		rs->needs_jit = true;
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "child_process") || buf_has(buf, sz, "Deno.Command") ||
		    buf_has(buf, sz, "Bun.spawn"))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "require('net')") || buf_has(buf, sz, "require(\"net\")") ||
		    buf_has(buf, sz, "from 'net'") || buf_has(buf, sz, "from \"net\"") ||
		    buf_has(buf, sz, "http") || buf_has(buf, sz, "https") ||
		    buf_has(buf, sz, "fetch(") || buf_has(buf, sz, "dgram") ||
		    buf_has(buf, sz, "express"))
			rs->needs_net = true;
		if (buf_has(buf, sz, "process.dlopen") || buf_has(buf, sz, ".node"))
			rs->needs_ffi_dlopen = true;
		if (buf_has(buf, sz, "eval(") || buf_has(buf, sz, "vm.runIn"))
			rs->warn_deser_eval = true;
		break;

	case LANG_RUBY:
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "Open3") || buf_has(buf, sz, "IO.popen") ||
		    buf_has(buf, sz, "Kernel.system") || buf_has(buf, sz, "system(") ||
		    buf_has(buf, sz, "Process.spawn") || buf_has_backtick_exec(buf, sz))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "Fiddle") || buf_has(buf, sz, "FFI")) {
			rs->needs_jit = true;
			rs->needs_ffi_dlopen = true;
		}
		if (buf_has(buf, sz, "socket") || buf_has(buf, sz, "net/http") ||
		    buf_has(buf, sz, "TCPSocket") || buf_has(buf, sz, "puma") ||
		    buf_has(buf, sz, "rails"))
			rs->needs_net = true;
		if (buf_has(buf, sz, "Marshal.load") || buf_has(buf, sz, "YAML.load("))
			rs->warn_deser_eval = true;
		break;

	case LANG_PERL:
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "system(") || buf_has(buf, sz, "IPC::Open") ||
		    buf_has(buf, sz, "qx/") || buf_has(buf, sz, "exec(") ||
		    buf_has_backtick_exec(buf, sz))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "IO::Socket") || buf_has(buf, sz, "LWP::") ||
		    buf_has(buf, sz, "HTTP::Tiny") || buf_has(buf, sz, "Socket"))
			rs->needs_net = true;
		if (buf_has(buf, sz, "XSLoader") || buf_has(buf, sz, "DynaLoader"))
			rs->needs_ffi_dlopen = true;
		break;

	case LANG_LUA:
		rs->needs_jit = true; /* LuaJIT compatibility */
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "os.execute") || buf_has(buf, sz, "io.popen"))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "ffi.cdef") || buf_has(buf, sz, "ffi.load"))
			rs->needs_ffi_dlopen = true;
		if (buf_has(buf, sz, "socket") || buf_has(buf, sz, "ngx."))
			rs->needs_net = true;
		break;

	case LANG_DOTNET:
		rs->needs_jit = true;
		rs->needs_socketpair = true;
		if (buf_has(buf, sz, "System.Diagnostics.Process"))
			rs->needs_exec = true;
		if (buf_has(buf, sz, "System.Net.Sockets") ||
		    buf_has(buf, sz, "System.Net.Http"))
			rs->needs_net = true;
		break;

	case LANG_SHELL:
		rs->needs_exec = true;
		rs->needs_socketpair = true;
		scan_shell_commands(rs, buf, sz);
		break;

	default:
		break;
	}

	munmap((void *)buf, sz);
}

static void walk_runtime_dir(struct runtime_scan *rs, const char *dir_path,
			     int depth)
{
	if (depth > 6 || rs->file_cnt >= 256)
		return;
	DIR *d = opendir(dir_path);
	if (!d)
		return;

	struct dirent *de;
	while ((de = readdir(d)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
		    !strcmp(de->d_name, ".git") || !strcmp(de->d_name, "node_modules"))
			continue;
		char child[512];
		snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
		struct stat st;
		if (lstat(child, &st) < 0)
			continue;
		if (S_ISDIR(st.st_mode))
			walk_runtime_dir(rs, child, depth + 1);
		else if (S_ISREG(st.st_mode))
			scan_single_file(rs, child);
	}
	closedir(d);
}

static void emit_runtime_interpreter_bins(FILE *out, enum runtime_lang lang,
					  const char *subj_lbl, bool pin_sha,
					  bool allow_jit, bool allow_local_exec)
{
	struct interp_cand {
		enum runtime_lang lang;
		const char *path;
		const char *lbl;
	};
	static const struct interp_cand cands[] = {
		{ LANG_PHP,    "/usr/bin/php",       "obj:rt_php_cli" },
		{ LANG_PHP,    "/usr/sbin/php-fpm",  "obj:rt_php_fpm" },
		{ LANG_JAVA,   "/usr/bin/java",      "obj:rt_java" },
		{ LANG_PYTHON, "/usr/bin/python3",   "obj:rt_python3" },
		{ LANG_JS,     "/usr/bin/node",      "obj:rt_node" },
		{ LANG_JS,     "/usr/bin/deno",      "obj:rt_deno" },
		{ LANG_JS,     "/usr/bin/bun",       "obj:rt_bun" },
		{ LANG_RUBY,   "/usr/bin/ruby",      "obj:rt_ruby" },
		{ LANG_PERL,   "/usr/bin/perl",      "obj:rt_perl" },
		{ LANG_LUA,    "/usr/bin/lua",       "obj:rt_lua" },
		{ LANG_LUA,    "/usr/bin/luajit",    "obj:rt_luajit" },
		{ LANG_DOTNET, "/usr/bin/dotnet",    "obj:rt_dotnet" },
		{ LANG_SHELL,  "/bin/sh",            "obj:rt_sh" },
		{ LANG_SHELL,  "/bin/bash",          "obj:rt_bash" },
		{ LANG_UNKNOWN, NULL, NULL }
	};

	for (int i = 0; cands[i].path; i++) {
		if (cands[i].lang != lang)
			continue;
		char realp[PATH_MAX];
		const char *use = (access(cands[i].path, R_OK) == 0 &&
				   realpath(cands[i].path, realp)) ?
				  realp : cands[i].path;
		emit_file_stmt(out, use, cands[i].lbl, pin_sha, NULL);
		/*
		 * Runtime mapping/JIT is allowed while serving REMOTE traffic,
		 * NEVER `exec` -- preventing "living-off-the-interpreter"
		 * (`php -r`, `python3 -c`, `node -e`) RCE re-exec from REMOTE!
		 */
		fprintf(out, "allow subject subj:boot object %s events { open, read, exec, mmap_exec } max_prov auth_local;\n",
			cands[i].lbl);
		fprintf(out, "allow subject %s object %s events { open, read, mmap_exec%s } max_prov remote;\n",
			subj_lbl, cands[i].lbl, allow_jit ? ", anon_jit" : "");
		if (allow_local_exec) {
			fprintf(out, "allow subject %s object %s events { exec } max_prov auth_local;\n",
				subj_lbl, cands[i].lbl);
		}
	}
}

int sure_cmd_scan_runtime(int argc, char **argv)
{
	const char *target_path = NULL;
	const char *subj_arg = NULL;
	const char *out_path = NULL;
	bool pin_sha = false;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--subject") == 0 && i + 1 < argc)
			subj_arg = argv[++i];
		else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
			out_path = argv[++i];
		else if (strcmp(argv[i], "--pin-sha256") == 0)
			pin_sha = true;
		else if (argv[i][0] != '-' && !target_path)
			target_path = argv[i];
		else {
			fprintf(stderr, "Usage: sure scan-runtime <path> [--subject subj:...] [--pin-sha256] [--out file.pr]\n");
			return 1;
		}
	}
	if (!target_path) {
		fprintf(stderr, "Usage: sure scan-runtime <path> [--subject subj:...] [--pin-sha256] [--out file.pr]\n");
		return 1;
	}
	if (subj_arg && !valid_subj_arg(subj_arg)) {
		fprintf(stderr, "sure scan-runtime: invalid --subject '%s' (expected subj:<A-Za-z0-9_->)\n",
			subj_arg);
		return 1;
	}

	struct stat st;
	if (stat(target_path, &st) < 0) {
		fprintf(stderr, "sure scan-runtime: cannot stat '%s': %s\n",
			target_path, strerror(errno));
		return 1;
	}

	struct runtime_scan *rs = calloc(1, sizeof(*rs));
	if (!rs)
		return 1;

	char real_tgt[PATH_MAX];
	const char *canon = realpath(target_path, real_tgt) ? real_tgt : target_path;

	if (S_ISDIR(st.st_mode))
		walk_runtime_dir(rs, canon, 0);
	else
		scan_single_file(rs, canon);

	if (rs->file_cnt == 0 || rs->primary_lang == LANG_UNKNOWN) {
		fprintf(stderr, "sure scan-runtime: no supported runtime files (.php/.phar/.jar/.class/.py/.js/.ts/.rb/.pl/.lua/.sh/.dll) found in '%s'\n",
			target_path);
		free(rs);
		return 1;
	}

	char subj_lbl[32], pfx[16];
	snprintf(pfx, sizeof(pfx), "subj:%s_", lang_name(rs->primary_lang));
	if (subj_arg)
		snprintf(subj_lbl, sizeof(subj_lbl), "%.31s", subj_arg);
	else
		make_safe_label(pfx, canon, subj_lbl);

	FILE *out = out_path ? fopen(out_path, "w") : stdout;
	if (!out) {
		fprintf(stderr, "sure scan-runtime: cannot open '%s': %s\n",
			out_path, strerror(errno));
		free(rs);
		return 1;
	}

	fprintf(out, "# Auto-generated by `sure scan-runtime` for %s (language=%s, files=%d)\n",
		canon, lang_name(rs->primary_lang), rs->file_cnt);
	fprintf(out, "# Capabilities inferred: exec=%d net=%d jit=%d ffi_dlopen=%d socketpair=%d\n",
		rs->needs_exec ? 1 : 0, rs->needs_net ? 1 : 0, rs->needs_jit ? 1 : 0,
		rs->needs_ffi_dlopen ? 1 : 0, rs->needs_socketpair ? 1 : 0);
	if (rs->warn_java_jndi)
		fprintf(out, "# SECURITY ALERT: JNDI lookup APIs detected (Log4Shell/Java4Shell vector) -- LDAP/RMI outbound ports & REMOTE exec hard-blocked below!\n");
	if (rs->warn_deser_eval)
		fprintf(out, "# SECURITY NOTE: Dynamic eval/deserialization APIs detected -- SHA-256 script pinning & REMOTE exec hard-stops engaged!\n");
	fprintf(out, "\n");

	/* Grant standard POSIX FD ABI (redirections 3..63 & subprocess cleanup) to interpreter domain */
	fprintf(out, "allow subject %s object obj:posix_fd_abi events { posix_fd } max_prov remote;\n",
		subj_lbl);
	if (rs->needs_jit) {
		fprintf(out, "allow subject %s object * events { anon_jit } max_prov remote;\n",
			subj_lbl);
	}

	emit_runtime_interpreter_bins(out, rs->primary_lang, subj_lbl, pin_sha,
				      rs->needs_jit, rs->needs_exec);

	/* Label & pin every scanned application script / archive / class */
	char seen_code_lbls[256][32];
	char seen_code_paths[256][256];
	int seen_code_cnt = 0;

	for (int i = 0; i < rs->file_cnt; i++) {
		char flbl[32];
		make_unique_label("obj:code_", rs->files[i], seen_code_lbls,
				  seen_code_paths, &seen_code_cnt, 256, flbl);
		emit_file_stmt(out, rs->files[i], flbl, pin_sha, NULL);
		fprintf(out, "allow subject %s object %s events { open, read } max_prov remote;\n",
			subj_lbl, flbl);
		if (rs->primary_lang == LANG_SHELL) {
			fprintf(out, "allow subject %s object %s events { exec } max_prov auth_local;\n",
				subj_lbl, flbl);
		}
	}

	/* For shell scripts, emit explicit allowlist of discovered external commands */
	if (rs->primary_lang == LANG_SHELL) {
		char seen_cmd_lbls[64][32];
		char seen_cmd_paths[64][256];
		int seen_cmd_cnt = 0;

		for (int i = 0; i < rs->shell_cmd_cnt; i++) {
			char clbl[32];
			make_unique_label("obj:cmd_", rs->shell_cmds[i],
					  seen_cmd_lbls, seen_cmd_paths,
					  &seen_cmd_cnt, 64, clbl);
			emit_file_stmt(out, rs->shell_cmds[i], clbl, pin_sha, NULL);
			fprintf(out, "allow subject %s object %s events { open, read, exec, mmap_exec } max_prov auth_local;\n",
				subj_lbl, clbl);
		}
	}

	/* Hard-stop RCE drop-to-shell invariants: NEVER allow REMOTE exec! */
	fprintf(out, "deny subject %s object * events { mknod, setuid } max_prov remote;\n",
		subj_lbl);
	fprintf(out, "deny subject %s object * events { exec } max_prov %s;\n",
		subj_lbl, rs->needs_exec ? "remote" : "auth_local");

	/* AF_UNIX socketpair (event loops: asyncio, libuv, php-fpm, JVM) & sfw mux */
	if (rs->needs_socketpair) {
		fprintf(out, "unix_socket allow subject %s type any ops { create, socketpair, send, recv } endpoint pair:%s peer %s max_prov remote;\n",
			subj_lbl, subj_lbl, subj_lbl);
	}
	if (rs->primary_lang == LANG_PHP) {
		fprintf(out, "unix_socket allow subject %s type stream ops { create, bind, send, recv } endpoint /run/php-fpm/* peer * max_prov remote;\n",
			subj_lbl);
	}
	if (rs->needs_net) {
		fprintf(out, "unix_socket allow subject %s type stream ops { create, connect, send, recv } endpoint %s peer subj:sfw_worker max_prov remote;\n",
			subj_lbl, SFW_MUX_SOCK_PATH);
	}

	/* Java / JVM: Log4Shell & Java4Shell JNDI outbound LDAP/LDAPS/RMI hard-blocks */
	if (rs->primary_lang == LANG_JAVA) {
		static const unsigned int jndi_ports[] = { 389, 636, 1099, 1389 };
		for (size_t p = 0; p < sizeof(jndi_ports) / sizeof(jndi_ports[0]); p++) {
			fprintf(out, "sfw_socket deny connect subject %s uid * dst 0.0.0.0/0 ports %u dev * max_prov remote;\n",
				subj_lbl, jndi_ports[p]);
			fprintf(out, "sfw_socket deny connect subject %s uid * dst ::/0 ports %u dev * max_prov remote;\n",
				subj_lbl, jndi_ports[p]);
		}
	}

	if (out != stdout)
		fclose(out);
	free(rs);
	return 0;
}

/* =========================================================================
 * 3. SELinux file_contexts Importer (`sure import-fc`)
 * ========================================================================= */

struct fc_rule {
	regex_t rx;
	char prefix[128];
	char obj_lbl[32];
	char mls_spec[32];
};

static void extract_regex_prefix(const char *pat, char out[128])
{
	const char *p = pat;
	size_t oi = 0;

	if (*p == '^')
		p++;
	while (*p && oi + 1 < 128) {
		if (*p == '\\' && p[1] && !isalnum((unsigned char)p[1])) {
			p++;
			out[oi++] = *p++;
			continue;
		}
		if (strchr(".*+?[](){}|^$", *p))
			break;
		out[oi++] = *p++;
	}
	/* Trim back to directory boundary if incomplete basename */
	if (*p != '\0' && oi > 1 && out[oi - 1] != '/') {
		while (oi > 1 && out[oi - 1] != '/')
			oi--;
	}
	if (oi > 1 && out[oi - 1] == '/')
		oi--;
	out[oi] = '\0';
}

static void walk_fc_prefix(FILE *out, const char *root, const char *rel_dir,
			   const struct fc_rule *rules, int rule_cnt,
			   bool pin_sha, int depth, int *emitted)
{
	if (depth > 4 || *emitted >= 4096)
		return;

	char full_dir[512];
	if (strcmp(root, "/") == 0)
		snprintf(full_dir, sizeof(full_dir), "%s", rel_dir[0] ? rel_dir : "/");
	else
		snprintf(full_dir, sizeof(full_dir), "%s%s", root, rel_dir);

	struct stat st;
	if (lstat(full_dir, &st) < 0)
		return;

	if (S_ISREG(st.st_mode)) {
		const char *match_path = rel_dir[0] ? rel_dir : "/";
		for (int r = rule_cnt - 1; r >= 0; r--) {
			if (regexec(&rules[r].rx, match_path, 0, NULL, 0) == 0) {
				emit_file_stmt(out, full_dir, rules[r].obj_lbl,
					       pin_sha, rules[r].mls_spec);
				(*emitted)++;
				break;
			}
		}
		return;
	}

	if (!S_ISDIR(st.st_mode))
		return;

	DIR *d = opendir(full_dir);
	if (!d)
		return;

	struct dirent *de;
	while ((de = readdir(d)) != NULL && *emitted < 4096) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
		    !strcmp(de->d_name, "proc") || !strcmp(de->d_name, "sys") ||
		    !strcmp(de->d_name, "dev") || !strcmp(de->d_name, "run"))
			continue;
		char child_rel[512];
		if (!rel_dir[0] || !strcmp(rel_dir, "/"))
			snprintf(child_rel, sizeof(child_rel), "/%s", de->d_name);
		else
			snprintf(child_rel, sizeof(child_rel), "%s/%s",
				 rel_dir, de->d_name);
		walk_fc_prefix(out, root, child_rel, rules, rule_cnt,
			       pin_sha, depth + 1, emitted);
	}
	closedir(d);
}

int sure_cmd_import_fc(int argc, char **argv)
{
	const char *fc_path = NULL;
	const char *root_dir = "/";
	const char *out_path = NULL;
	bool pin_sha = false;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--root") == 0 && i + 1 < argc)
			root_dir = argv[++i];
		else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
			out_path = argv[++i];
		else if (strcmp(argv[i], "--pin-sha256") == 0)
			pin_sha = true;
		else if (argv[i][0] != '-' && !fc_path)
			fc_path = argv[i];
		else {
			fprintf(stderr, "Usage: sure import-fc <file_contexts> [--root /] [--pin-sha256] [--out file.pr]\n");
			return 1;
		}
	}
	if (!fc_path) {
		fprintf(stderr, "Usage: sure import-fc <file_contexts> [--root /] [--pin-sha256] [--out file.pr]\n");
		return 1;
	}

	FILE *f = fopen(fc_path, "r");
	if (!f) {
		fprintf(stderr, "sure import-fc: cannot open '%s': %s\n",
			fc_path, strerror(errno));
		return 1;
	}

	struct fc_rule *rules = calloc(2048, sizeof(*rules));
	if (!rules) {
		fclose(f);
		return 1;
	}

	int rcnt = 0;
	char line[512];
	while (fgets(line, sizeof(line), f) && rcnt < 2048) {
		char *p = line;
		while (isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;

		char pat[256] = "", tok2[128] = "", tok3[128] = "";
		int n = sscanf(p, "%255s %127s %127s", pat, tok2, tok3);
		if (n < 2)
			continue;

		const char *ctx_s = (n == 3 && tok2[0] == '-') ? tok3 : tok2;
		if (strcmp(ctx_s, "<<none>>") == 0)
			continue;

		/* Parse user:role:type[:mls] */
		char ccopy[128];
		snprintf(ccopy, sizeof(ccopy), "%s", ctx_s);
		char *save = NULL;
		(void)strtok_r(ccopy, ":", &save); /* user */
		(void)strtok_r(NULL, ":", &save);  /* role */
		char *se_type = strtok_r(NULL, ":", &save);
		char *se_mls = save; /* remainder may contain s0:c0,c1 */
		if (!se_type || !*se_type)
			continue;

		char full_rx[280];
		snprintf(full_rx, sizeof(full_rx), "^(%s)$", pat);
		if (regcomp(&rules[rcnt].rx, full_rx, REG_EXTENDED | REG_NOSUB) != 0)
			continue;

		extract_regex_prefix(pat, rules[rcnt].prefix);
		make_safe_label("obj:se_", se_type, rules[rcnt].obj_lbl);

		uint16_t mn = 0, mx = 0;
		uint64_t cats = 0;
		if (se_mls && *se_mls && sure_parse_mls_spec(se_mls, &mn, &mx, &cats) &&
		    (mn > 0 || mx > 0 || cats > 0)) {
			snprintf(rules[rcnt].mls_spec, sizeof(rules[rcnt].mls_spec),
				 "%.31s", se_mls);
		}
		rcnt++;
	}
	fclose(f);

	FILE *out = out_path ? fopen(out_path, "w") : stdout;
	if (!out) {
		fprintf(stderr, "sure import-fc: cannot open '%s': %s\n",
			out_path, strerror(errno));
		for (int i = 0; i < rcnt; i++)
			regfree(&rules[i].rx);
		free(rules);
		return 1;
	}

	fprintf(out, "# Auto-generated by `sure import-fc` from %s (rules=%d, root=%s)\n\n",
		fc_path, rcnt, root_dir);

	/* Collect unique non-root prefixes so we scan only relevant directories */
	char prefixes[256][128];
	int pcnt = 0;
	for (int i = 0; i < rcnt && pcnt < 256; i++) {
		const char *px = rules[i].prefix;
		if (!px[0] || strcmp(px, "/") == 0)
			continue;
		bool dup = false;
		for (int j = 0; j < pcnt; j++) {
			size_t jl = strlen(prefixes[j]);
			if (strcmp(prefixes[j], px) == 0 ||
			    (strncmp(px, prefixes[j], jl) == 0 && px[jl] == '/')) {
				dup = true;
				break;
			}
		}
		if (!dup)
			snprintf(prefixes[pcnt++], sizeof(prefixes[0]), "%s", px);
	}

	int emitted = 0;
	for (int i = 0; i < pcnt; i++) {
		walk_fc_prefix(out, root_dir, prefixes[i], rules, rcnt,
			       pin_sha, 0, &emitted);
	}

	fprintf(out, "\n# Matched and labeled %d existing files.\n", emitted);
	if (out != stdout)
		fclose(out);
	for (int i = 0; i < rcnt; i++)
		regfree(&rules[i].rx);
	free(rules);
	return 0;
}

/* =========================================================================
 * 4. Boot Access Manifest Dumper (`sure boot-dump`)
 * ========================================================================= */

int sure_cmd_boot_dump(int argc, char **argv)
{
	const char *in_path = "/sys/kernel/security/pressure/boot_manifest";
	const char *out_path = NULL;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--input") == 0 && i + 1 < argc)
			in_path = argv[++i];
		else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
			out_path = argv[++i];
		else {
			fprintf(stderr, "Usage: sure boot-dump [--input path] [--out file.pr]\n");
			return 1;
		}
	}

	FILE *in = fopen(in_path, "r");
	if (!in) {
		fprintf(stderr, "sure boot-dump: cannot read '%s': %s\n",
			in_path, strerror(errno));
		return 1;
	}

	FILE *out = out_path ? fopen(out_path, "w") : stdout;
	if (!out) {
		fclose(in);
		fprintf(stderr, "sure boot-dump: cannot open '%s': %s\n",
			out_path, strerror(errno));
		return 1;
	}

	fprintf(out, "# Golden Boot Access Manifest generated by `sure boot-dump`\n");
	fprintf(out, "boot_manifest flush;\n");

	char line[256];
	while (fgets(line, sizeof(line), in)) {
		if (strncmp(line, "# boot_graph_sha256:", 20) == 0 ||
		    strncmp(line, "boot_allow ", 11) == 0)
			fputs(line, out);
	}
	fprintf(out, "set boot_manifest enforce;\n");

	if (out != stdout)
		fclose(out);
	fclose(in);
	return 0;
}
