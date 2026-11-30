// SPDX-License-Identifier: GPL-2.0
/* Resolve HTTPS targets and run curl through the Pressure SFW socket shim. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sfw_dns.h"

static bool is_public_ipv4(struct in_addr address)
{
	uint32_t ip = ntohl(address.s_addr);

	if ((ip & 0xff000000U) == 0x00000000U) return false; /* 0.0.0.0/8 */
	if ((ip & 0xff000000U) == 0x0a000000U) return false; /* 10.0.0.0/8 */
	if ((ip & 0xffc00000U) == 0x64400000U) return false; /* 100.64.0.0/10 */
	if ((ip & 0xff000000U) == 0x7f000000U) return false; /* 127.0.0.0/8 */
	if ((ip & 0xffff0000U) == 0xa9fe0000U) return false; /* 169.254.0.0/16 */
	if ((ip & 0xfff00000U) == 0xac100000U) return false; /* 172.16.0.0/12 */
	if ((ip & 0xffffff00U) == 0xc0000000U) return false; /* 192.0.0.0/24 */
	if ((ip & 0xffffff00U) == 0xc0000200U) return false; /* 192.0.2.0/24 */
	if ((ip & 0xffff0000U) == 0xc0a80000U) return false; /* 192.168.0.0/16 */
	if ((ip & 0xfffe0000U) == 0xc6120000U) return false; /* 198.18.0.0/15 */
	if ((ip & 0xffffff00U) == 0xc6336400U) return false; /* 198.51.100.0/24 */
	if ((ip & 0xffffff00U) == 0xcb007100U) return false; /* 203.0.113.0/24 */
	if (ip >= 0xe0000000U)                 return false; /* 224.0.0.0/4 + reserved */
	return true;
}

static int run_curl(const char *url, const char *mapping)
{
	char buffer[4096];
	int output[2], status = 0, result = 0;
	ssize_t count;
	pid_t child;

	if (pipe(output) < 0)
		return 1;
	child = fork();
	if (child < 0) {
		close(output[0]);
		close(output[1]);
		return 1;
	}
	if (!child) {
		int input = open("/dev/null", O_RDONLY);
		char preload_env[128];

		close(output[0]);
		if (input < 0 || dup2(input, STDIN_FILENO) < 0 ||
		    dup2(output[1], STDOUT_FILENO) < 0 ||
		    dup2(output[1], STDERR_FILENO) < 0)
			_exit(1);
		close(input);
		close(output[1]);
		{
			const char *shim =
				access("/usr/lib/libpressureshim.so", R_OK) == 0 ?
				"/usr/lib/libpressureshim.so" :
				"/lib/x86_64-linux-gnu/libpressureshim.so";
			snprintf(preload_env, sizeof(preload_env), "LD_PRELOAD=%s", shim);
		}
		{
			char *const clean_env[] = {
				"PATH=/usr/bin:/bin",
				preload_env,
				NULL
			};
			execle("/usr/libexec/pressure-curl", "curl", "-q", "--ipv4",
			       "--silent", "--show-error", "--globoff", "--noproxy", "*",
			       "--proto", "=https", "--connect-timeout", "10",
			       "--max-time", "120", "--fail", "--cacert",
			       "/etc/ssl/certs/ca-certificates.crt", "--resolve",
			       mapping, "--url", url, (char *)NULL, clean_env);
		}
		perror("sfw-curl");
		_exit(1);
	}
	close(output[1]);
	/* Keep control characters from remote content out of the desktop PTY. */
	while ((count = read(output[0], buffer, sizeof(buffer))) > 0) {
		for (ssize_t i = 0; i < count; i++) {
			unsigned char byte = buffer[i];

			if (byte >= 0x20 && byte <= 0x7e)
				fputc(byte, stdout);
			else if (byte == '\n' || byte == '\t')
				fputc(byte, stdout);
			else
				fprintf(stdout, "\\x%02x", byte);
		}
		if (fflush(stdout) == EOF) {
			result = 1;
			break;
		}
	}
	close(output[0]);
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    count < 0 || result)
		return 1;
	return WEXITSTATUS(status);
}

int main(int argc, char **argv)
{
	char host[254], text[INET_ADDRSTRLEN], mapping[300];
	struct in_addr address;
	const char *authority;
	size_t length;
	int pipefd[2], status;
	pid_t resolver;

	if (argc != 2 || strncmp(argv[1], "https://", 8))
		goto usage;
	authority = argv[1] + 8;
	length = strcspn(authority, "/?#");
	if (!length || length >= sizeof(host) ||
	    strspn(authority, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-") != length)
		goto usage;
	memcpy(host, authority, length);
	host[length] = '\0';
	if (inet_pton(AF_INET, host, &address) != 1) {
		if (pipe(pipefd) < 0)
			goto dns_error;
		resolver = fork();
		if (resolver < 0)
			goto dns_error;
		if (!resolver) {
			close(pipefd[0]);
			alarm(10);
			if (sfw_resolve_ipv4(host, &address) < 0 ||
			    write(pipefd[1], &address, sizeof(address)) != sizeof(address))
				_exit(1);
			_exit(0);
		}
		close(pipefd[1]);
		/* DNS response provenance stays in the disposable resolver process. */
		ssize_t size = read(pipefd[0], &address, sizeof(address));
		close(pipefd[0]);
		if (waitpid(resolver, &status, 0) != resolver || size != sizeof(address) ||
		    !WIFEXITED(status) || WEXITSTATUS(status))
			goto dns_error;
	}
	if (!is_public_ipv4(address) ||
	    !inet_ntop(AF_INET, &address, text, sizeof(text)))
		goto dns_error;
	snprintf(mapping, sizeof(mapping), "%s:443:%s", host, text);
	return run_curl(argv[1], mapping);

dns_error:
	fputs("sfw-curl: SFW IPv4 DNS resolution failed\n", stderr);
	return 1;
usage:
	fputs("Usage: sfw-curl https://HOST/PATH\n", stderr);
	return 2;
}
