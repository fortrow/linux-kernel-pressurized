// SPDX-License-Identifier: GPL-2.0
/*
 * sure: Pressure Reporting, Audit Analysis & Policy Administration CLI
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/sysmacros.h>
#include <sys/xattr.h>
#include <sys/random.h>
#include <time.h>

#include "../../include/uapi/linux/sfw.h"
#include "policy_parser.h"
#include "sure_sha256.h"

static uint64_t sure_csprng_pub_id(void)
{
	uint64_t v = 0;

	if (getrandom(&v, sizeof(v), 0) != (ssize_t)sizeof(v))
		v = ((uint64_t)getpid() << 32) ^ (uint64_t)time(NULL);
	return v | 1ULL;
}

static bool sure_valid_abs_path(const char *s)
{
	if (!s || s[0] != '/')
		return false;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p < 0x20 || *p == 0x7f)
			return false;
	}
	return true;
}

static bool sure_valid_token_label(const char *s)
{
	size_t len = s ? strlen(s) : 0;

	if (len == 0 || len >= 32)
		return false;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c <= 0x20 || c >= 0x7f)
			return false;
	}
	return true;
}

static void dump_secfs(const char *node, const char *header)
{
	char path[128], line[256];
	FILE *f;

	snprintf(path, sizeof(path), "/sys/kernel/security/pressure/%s", node);
	f = fopen(path, "r");
	if (!f) {
		fprintf(stderr, "sure: cannot read %s: %s\n", path, strerror(errno));
		return;
	}
	if (header)
		printf("=== %s ===\n", header);
	while (fgets(line, sizeof(line), f))
		fputs(line, stdout);
	fclose(f);
}

static int write_secfs(const char *node, const char *line)
{
	char path[128];
	int fd, r;

	snprintf(path, sizeof(path), "/sys/kernel/security/pressure/%s", node);
	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	r = (int)write(fd, line, strlen(line));
	close(fd);
	return r < 0 ? -errno : 0;
}

static int probe_sfw_mux_rpc(void)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	struct sfw_req_hdr req = {
		.magic = SFW_PROTO_MAGIC,
		.op = SFW_OP_CLOSE,
	};
	struct sfw_resp_hdr resp = {};
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", SFW_MUX_SOCK_PATH);
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
		close(fd);
		return -1;
	}
	if (write(fd, &req, sizeof(req)) != (ssize_t)sizeof(req) ||
	    read(fd, &resp, sizeof(resp)) != (ssize_t)sizeof(resp) ||
	    resp.magic != SFW_PROTO_MAGIC || resp.status != 0) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static int check_readiness(bool require_sfw)
{
	FILE *f = fopen("/sys/kernel/security/pressure/status", "r");
	char line[256];
	int enforce = -1, txn_active = -1, txn_degraded = 0;
	unsigned long long pgen = 0;

	if (!f) {
		fprintf(stderr, "sure ready: /sys/kernel/security/pressure/status unavailable\n");
		return 1;
	}
	while (fgets(line, sizeof(line), f)) {
		sscanf(line, "enforce: %d", &enforce);
		sscanf(line, "policy_gen: %llu", &pgen);
		sscanf(line, "txn_active: %d", &txn_active);
		sscanf(line, "txn_degraded: %d", &txn_degraded);
	}
	fclose(f);

	if (enforce != 1 || txn_active != 0 || txn_degraded != 0 || pgen < 1) {
		fprintf(stderr,
			"sure ready: NOT READY (enforce=%d policy_gen=%llu txn_active=%d txn_degraded=%d)\n",
			enforce, pgen, txn_active, txn_degraded);
		return 1;
	}

	if (require_sfw) {
		struct stat st;
		if (stat(SFW_MUX_SOCK_PATH, &st) != 0 || !S_ISSOCK(st.st_mode) ||
		    probe_sfw_mux_rpc() < 0) {
			fprintf(stderr, "sure ready: NOT READY (%s broker RPC probe failed)\n",
				SFW_MUX_SOCK_PATH);
			return 1;
		}
		FILE *sf = fopen("/proc/pressure_sfw/stats", "r");
		if (!sf) {
			fprintf(stderr, "sure ready: NOT READY (/proc/pressure_sfw/stats missing)\n");
			return 1;
		}
		int sfw_rdy = 0, sfw_txn = -1, sfw_deg = 0;
		unsigned long long sgen = 0;
		while (fgets(line, sizeof(line), sf)) {
			sscanf(line, "sfw_ready: %d", &sfw_rdy);
			sscanf(line, "sfw_policy_gen: %llu", &sgen);
			sscanf(line, "sfw_txn_active: %d", &sfw_txn);
			sscanf(line, "sfw_txn_degraded: %d", &sfw_deg);
		}
		fclose(sf);
		if (sfw_rdy != 1 || sfw_txn != 0 || sfw_deg != 0 || sgen < 1) {
			fprintf(stderr,
				"sure ready: NOT READY (sfw_ready=%d sfw_policy_gen=%llu sfw_txn_active=%d sfw_txn_degraded=%d)\n",
				sfw_rdy, sgen, sfw_txn, sfw_deg);
			return 1;
		}
		printf("sure ready: OK (enforce=1 policy_gen=%llu sfw_policy_gen=%llu mux=LIVE)\n",
		       pgen, sgen);
		return 0;
	}

	printf("sure ready: OK (enforce=1 policy_gen=%llu)\n", pgen);
	return 0;
}

static bool audit_field_matches(const char *line, const char *key,
				const char *value)
{
	size_t key_len = strlen(key);
	const char *field = line;

	while (*field) {
		const char *end;

		if (strncmp(field, "detail=", 7) == 0)
			break;
		if (strncmp(field, "comm=", 5) == 0) {
			/* Kernel task names can contain spaces. */
			end = strstr(field + 5, " pub_uid=");
			while (end) {
				size_t digits = strspn(end + 9, "0123456789");

				if (digits && strncmp(end + 9 + digits, " prov=", 6) == 0)
					break;
				end = strstr(end + 1, " pub_uid=");
			}
			if (!end)
				break;
		} else {
			end = field + strcspn(field, " \t\r\n");
		}
		if ((size_t)(end - field) > key_len &&
		    strncmp(field, key, key_len) == 0 && field[key_len] == '=') {
			const char *start = field + key_len + 1;
			size_t len = end - start;

			return strlen(value) == len && memcmp(start, value, len) == 0;
		}
		if (*end != ' ')
			break;
		field = end + 1;
	}
	return false;
}

static int search_audit(int argc, char **argv)
{
	const char *path = "/sys/kernel/security/pressure/audit";
	const char *fields[] = { "comm", "pid", "ppid", "tid", "pub_uid", "reason", "action", "subject", "device", "prov" };
	const char *values[sizeof(fields) / sizeof(fields[0])] = { 0 };
	char *line = NULL;
	size_t capacity = 0;
	bool matched = false;
	FILE *input;
	int rc = 0;

	for (int arg = 0; arg < argc; arg += 2) {
		size_t index;

		if (arg + 1 == argc || !argv[arg + 1][0])
			goto usage;
		if (strcmp(argv[arg], "--file") == 0) {
			path = argv[arg + 1];
			continue;
		}
		for (index = 0; index < sizeof(fields) / sizeof(fields[0]); index++)
			if (strncmp(argv[arg], "--", 2) == 0 &&
			    strcmp(argv[arg] + 2, fields[index]) == 0)
				break;
		if (index == sizeof(fields) / sizeof(fields[0]) || values[index])
			goto usage;
		values[index] = argv[arg + 1];
	}
	input = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
	if (!input) {
		fprintf(stderr, "sure search: cannot read %s: %s\n", path, strerror(errno));
		return 2;
	}
	while (getline(&line, &capacity, input) >= 0) {
		bool include = strncmp(line, "seq=", 4) == 0;

		for (size_t i = 0; include && i < sizeof(fields) / sizeof(fields[0]); i++)
			if (values[i] && !audit_field_matches(line, fields[i], values[i]))
				include = false;
		if (include) {
			matched = true;
			if (fputs(line, stdout) == EOF) {
				rc = 2;
				break;
			}
		}
	}
	if (ferror(input) || fflush(stdout) == EOF)
		rc = 2;
	if (rc)
		fprintf(stderr, "sure search: audit I/O failed\n");
	free(line);
	if (input != stdin)
		fclose(input);
	return rc ? rc : (matched ? 0 : 1);

usage:
	fprintf(stderr, "Usage: sure search [--comm NAME] [--pid PID] [--ppid PID] [--tid TID] "
		"[--pub_uid UID] [--subject LABEL] [--device LABEL] [--prov STAGE] [--reason REASON] [--action ACTION] [--file PATH|-]\n");
	return 2;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage:\n"
		"  %s status\n"
		"  %s ready [--require-sfw]\n"
		"  %s report\n"
		"  %s audit\n"
		"  %s search [filters]\n"
		"  %s devices\n"
		"  %s check <policy.pr>\n"
		"  %s load <policy.pr>\n"
		"  %s mode <minimum|targeted|strict|mls>\n"
		"  %s seal-boot\n"
		"  %s analyze-elf <binary> [--subject subj:...] [--pin-sha256] [--out file.pr]\n"
		"  %s scan-runtime <path> [--subject subj:...] [--pin-sha256] [--out file.pr]\n"
		"  %s import-fc <file_contexts> [--root /] [--out file.pr]\n"
		"  %s boot-dump [--out file.pr]\n"
		"  %s dev-label <dev_path_or_netif> <label> <class_id> <local|remote> <max_sessions>\n"
		"  %s file-label <path> <label> [--local-only] [--user-private <pub_uid>] [--vault] [--sha256 <auto|hex>] [--mls <spec>]\n"
		"  %s policy list | policy flush\n"
		"  %s policy add <allow|deny> <subj_lbl> <obj_lbl> <dev_lbl> <ev_hex> <max_prov>\n",
		prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
		prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}

	if (strcmp(argv[1], "status") == 0) {
		dump_secfs("status", "Pressure Kernel Status");
		dump_secfs("users", "Registered Users & Daemons (Secret Kernel UIDs Redacted)");
		return 0;
	}

	if (strcmp(argv[1], "ready") == 0) {
		bool req_sfw = (argc >= 3 && strcmp(argv[2], "--require-sfw") == 0);
		return check_readiness(req_sfw);
	}

	if (strcmp(argv[1], "report") == 0 || strcmp(argv[1], "audit") == 0) {
		dump_secfs("status", "Pressure Security Summary");
		dump_secfs("audit", "Violation & 3-Strike SIGKILL Audit Log");
		return 0;
	}

	if (strcmp(argv[1], "search") == 0)
		return search_audit(argc - 2, argv + 2);

	if (strcmp(argv[1], "devices") == 0) {
		dump_secfs("devices", "Cryptographic /dev & Network Device Registry");
		return 0;
	}

	if (strcmp(argv[1], "check") == 0 && argc >= 3) {
		return sure_policy_run_file(argv[2], false);
	}

	if (strcmp(argv[1], "load") == 0 && argc >= 3) {
		return sure_policy_run_file(argv[2], true);
	}

	if (strcmp(argv[1], "mode") == 0 && argc >= 3) {
		char cmd[32];
		snprintf(cmd, sizeof(cmd), "%s\n", argv[2]);
		int rc = write_secfs("mode", cmd);
		if (rc < 0) {
			fprintf(stderr, "sure mode failed: %s\n", strerror(-rc));
			return 1;
		}
		printf("sure: policy mode set to '%s'\n", argv[2]);
		return 0;
	}

	if (strcmp(argv[1], "seal-boot") == 0) {
		int rc = write_secfs("stage", "boot_sealed\n");
		if (rc < 0) {
			fprintf(stderr, "sure seal-boot failed: %s\n", strerror(-rc));
			return 1;
		}
		printf("sure: boot stage sealed (BOOT_SEALED)\n");
		return 0;
	}

	if (strcmp(argv[1], "analyze-elf") == 0)
		return sure_cmd_analyze_elf(argc - 2, argv + 2);

	if (strcmp(argv[1], "scan-runtime") == 0)
		return sure_cmd_scan_runtime(argc - 2, argv + 2);

	if (strcmp(argv[1], "import-fc") == 0)
		return sure_cmd_import_fc(argc - 2, argv + 2);

	if (strcmp(argv[1], "boot-dump") == 0)
		return sure_cmd_boot_dump(argc - 2, argv + 2);

	if (strcmp(argv[1], "rollback") == 0) {
		int r1 = write_secfs("txn", "abort\n");
		int sfd = open("/proc/pressure_sfw/txn", O_WRONLY);
		int r2 = 0;
		if (sfd >= 0) {
			if (write(sfd, "abort\n", 6) < 0)
				r2 = -errno;
			close(sfd);
		}
		printf("sure rollback: pressure=%d sfw=%d\n", r1, r2);
		return (r1 == 0 || r2 == 0) ? 0 : 1;
	}

	if (strcmp(argv[1], "dev-label") == 0 && argc >= 7) {
		const char *target = argv[2];
		const char *label = argv[3];
		unsigned int dcls = (unsigned int)strtoul(argv[4], NULL, 0);
		const char *prov = argv[5];
		unsigned int maxs = (unsigned int)strtoul(argv[6], NULL, 0);
		struct stat st;
		char cmd[192];

		if (stat(target, &st) == 0 &&
		    (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))) {
			snprintf(cmd, sizeof(cmd), "dev %u:%u %s %u %s %u\n",
				 major(st.st_rdev), minor(st.st_rdev),
				 label, dcls, prov, maxs);
		} else {
			snprintf(cmd, sizeof(cmd), "net %s %s %u %s %u\n",
				 target, label, dcls, prov, maxs);
		}
		int rc = write_secfs("devices", cmd);
		if (rc < 0) {
			fprintf(stderr, "sure dev-label failed: %s\n", strerror(-rc));
			return 1;
		}
		printf("sure: updated device '%s' -> label=%s prov=%s max_sessions=%u\n",
		       target, label, prov, maxs);
		return 0;
	}

	if (strcmp(argv[1], "file-label") == 0 && argc >= 4) {
		const char *path = argv[2];
		const char *label = argv[3];
		uint32_t flags = 0;
		uint32_t owner_uid = 0;
		bool v2 = false, has_sha = false;
		uint16_t mls_min = 0, mls_max = 0;
		uint64_t mls_cats = 0;
		uint8_t sha_raw[32] = { 0 };
		char sha_hex[68] = "-";

		if (!sure_valid_abs_path(path) || !sure_valid_token_label(label)) {
			fprintf(stderr, "sure file-label: invalid path or label\n");
			return 1;
		}

		int tfd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		struct stat tst;
		if (tfd < 0 || fstat(tfd, &tst) != 0 ||
		    (!S_ISREG(tst.st_mode) && !S_ISDIR(tst.st_mode))) {
			if (tfd >= 0)
				close(tfd);
			fprintf(stderr, "sure file-label: cannot open non-symlink file/dir '%s'\n",
				path);
			return 1;
		}

		for (int i = 4; i < argc; i++) {
			if (strcmp(argv[i], "--local-only") == 0)
				flags |= PRESSURE_FILE_LOCAL_ONLY;
			else if (strcmp(argv[i], "--vault") == 0)
				flags |= PRESSURE_FILE_AUTHD_VAULT;
			else if (strcmp(argv[i], "--user-private") == 0 &&
				 i + 1 < argc) {
				flags |= PRESSURE_FILE_USER_PRIVATE;
				owner_uid = (uint32_t)strtoul(argv[++i], NULL, 10);
			} else if (strcmp(argv[i], "--sha256") == 0 && i + 1 < argc) {
				const char *hs = argv[++i];
				v2 = true;
				has_sha = true;
				flags |= PRESSURE_FILE_HASH_PINNED;
				if (strcmp(hs, "auto") == 0) {
					if (sure_sha256_fd(tfd, sha_raw, sha_hex) < 0) {
						close(tfd);
						fprintf(stderr, "sure file-label: cannot hash '%s'\n", path);
						return 1;
					}
				} else {
					if (!sure_hex_to_bytes32(hs, sha_raw)) {
						close(tfd);
						fprintf(stderr, "sure file-label: invalid sha256 '%s'\n", hs);
						return 1;
					}
					sure_bytes32_to_hex(sha_raw, sha_hex);
				}
			} else if (strcmp(argv[i], "--mls") == 0 && i + 1 < argc) {
				const char *ms = argv[++i];
				if (!sure_parse_mls_spec(ms, &mls_min, &mls_max, &mls_cats)) {
					close(tfd);
					fprintf(stderr, "sure file-label: invalid mls '%s'\n", ms);
					return 1;
				}
				v2 = true;
				flags |= PRESSURE_FILE_MLS_TAGGED;
			}
		}

		char cmd[480];
		if (v2) {
			struct pressure_xattr_disk_v2 xd2 = {
				.magic = PRESSURE_XATTR_MAGIC_V2,
				.flags = flags,
				.file_pub_id = sure_csprng_pub_id(),
				.owner_pub_uid = owner_uid,
				.mls_min_level = mls_min,
				.mls_max_level = mls_max ? mls_max : mls_min,
				.mls_cats = mls_cats,
			};
			if (has_sha)
				memcpy(xd2.sha256, sha_raw, 32);
			snprintf(xd2.label, sizeof(xd2.label), "%s", label);
			(void)fsetxattr(tfd, XATTR_NAME_PRESSURE, &xd2, sizeof(xd2), 0);

			snprintf(cmd, sizeof(cmd),
				 "v2 %x %u %u %u %llx %s %s /proc/self/fd/%d\n",
				 flags, owner_uid,
				 (unsigned int)xd2.mls_min_level,
				 (unsigned int)xd2.mls_max_level,
				 (unsigned long long)xd2.mls_cats,
				 sha_hex, label, tfd);
		} else {
			struct pressure_xattr_disk xd = {
				.magic = PRESSURE_XATTR_MAGIC,
				.flags = flags,
				.file_pub_id = sure_csprng_pub_id(),
				.owner_pub_uid = owner_uid,
			};
			snprintf(xd.label, sizeof(xd.label), "%s", label);
			(void)fsetxattr(tfd, XATTR_NAME_PRESSURE, &xd, sizeof(xd), 0);

			snprintf(cmd, sizeof(cmd), "%x %u %s /proc/self/fd/%d\n",
				 flags, owner_uid, label, tfd);
		}

		int rc = write_secfs("label_path", cmd);
		close(tfd);
		if (rc < 0) {
			fprintf(stderr, "sure file-label failed: %s\n", strerror(-rc));
			return 1;
		}
		printf("sure: labeled '%s' -> label=%s flags=0x%x owner_pub_uid=%u%s\n",
		       path, label, flags, owner_uid, v2 ? " (v2)" : "");
		return 0;
	}

	if (strcmp(argv[1], "policy") == 0 && argc >= 3) {
		if (strcmp(argv[2], "list") == 0) {
			dump_secfs("policy", "Active Event & Descriptor Policy Rules");
			dump_secfs("transitions", "Active Exec Domain Transition Rules");
			dump_secfs("unix_rules", "Active AF_UNIX Socket Policy Rules");
			return 0;
		}
		if (strcmp(argv[2], "flush") == 0) {
			int rc = write_secfs("policy", "flush\n");
			if (rc < 0) {
				fprintf(stderr, "sure policy flush failed: %s\n",
					strerror(-rc));
				return 1;
			}
			printf("sure: flushed active policy rules\n");
			return 0;
		}
		if (strcmp(argv[2], "add") == 0 && argc >= 9) {
			char cmd[192];
			snprintf(cmd, sizeof(cmd), "%s %s %s %s %s %s\n",
				 argv[3], argv[4], argv[5], argv[6], argv[7], argv[8]);
			int rc = write_secfs("policy", cmd);
			if (rc < 0) {
				fprintf(stderr, "sure policy add failed: %s\n",
					strerror(-rc));
				return 1;
			}
			printf("sure: added policy rule (%s %s -> %s)\n",
			       argv[3], argv[4], argv[5]);
			return 0;
		}
	}

	usage(argv[0]);
	return 1;
}
