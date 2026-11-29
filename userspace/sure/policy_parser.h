/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _SURE_POLICY_PARSER_H
#define _SURE_POLICY_PARSER_H

#include <stdbool.h>
#include <stdint.h>

int sure_policy_run_file(const char *filepath, bool apply_to_kernel);
bool sure_parse_mls_spec(const char *spec, uint16_t *min_lvl,
			 uint16_t *max_lvl, uint64_t *cats);

/* sure_generate.c: ELF closure, multi-language runtime scanner, SELinux FC & boot dump */
int sure_cmd_analyze_elf(int argc, char **argv);
int sure_cmd_scan_runtime(int argc, char **argv);
int sure_cmd_import_fc(int argc, char **argv);
int sure_cmd_boot_dump(int argc, char **argv);

#endif
