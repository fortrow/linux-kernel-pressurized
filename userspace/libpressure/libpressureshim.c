// SPDX-License-Identifier: GPL-2.0
/*
 * libpressureshim.so: High-Performance LD_PRELOAD Dual-Stack (AF_INET &
 * AF_INET6, SOCK_STREAM & SOCK_DGRAM) -> AF_UNIX sfw Capability-Broker Shim
 *
 * Performance & Hardening Architecture:
 * - Connected TCP streams (SFW_FLAG_STREAM_PIPE) run as native framing-free
 *   AF_UNIX byte streams: read, write, readv, writev, send, recv, sendmsg,
 *   recvmsg, poll, select, epoll_ctl, and epoll_wait execute natively in the
 *   kernel with zero RPC headers, zero heap flattening, and 0us wakeup latency.
 * - TCP listeners (SFW_FLAG_NOTIFY_READY) and UDP sockets (SFW_FLAG_DGRAM_PIPE)
 *   receive kernel-driven AF_UNIX readiness frames, enabling native blocking
 *   poll(), select(), and epoll_wait() without userspace sleep-polling.
 * - 2048-slot O(1) open-addressed rwlock hash table with CSPRNG XOR-masked FD
 *   and capability tokens in .bss, plus fork-safe out-of-band control channel.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <pthread.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif

#include "../../include/uapi/linux/sfw.h"
#include "libpressuresock.h"

#define SHIM_TABLE_BITS 11
#define SHIM_TABLE_SIZE (1U << SHIM_TABLE_BITS) /* 2048 slots */
#define SHIM_TABLE_MASK (SHIM_TABLE_SIZE - 1U)

enum shim_slot_state {
	SLOT_EMPTY     = 0,
	SLOT_ACTIVE    = 1,
	SLOT_TOMBSTONE = 2,
};

enum shim_sock_mode {
	SHIM_MODE_RPC           = 0,
	SHIM_MODE_STREAM_PIPE   = 1,
	SHIM_MODE_DGRAM_PIPE    = 2,
	SHIM_MODE_LISTEN_NOTIFY = 3,
};

struct shim_entry {
	uint8_t state;
	uint8_t mode;
	bool nonblock;
	uint16_t domain;
	int sock_type;
	uint32_t masked_fd;
	uint64_t masked_token;
};

static struct shim_entry g_table[SHIM_TABLE_SIZE];
static struct shim_entry g_compact_scratch[SHIM_TABLE_SIZE];
static uint32_t g_active_cnt;
static uint32_t g_tombstone_cnt;
static uint32_t g_fd_mask;
static uint64_t g_tok_mask;
static pthread_rwlock_t g_rwlock = PTHREAD_RWLOCK_INITIALIZER;

static pthread_mutex_t g_ctrl_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_ctrl_fd = -1;
static pid_t g_ctrl_pid = -1;

static __thread int g_in_shim;

static void shim_atfork_prepare(void)
{
	pthread_mutex_lock(&g_ctrl_lock);
	pthread_rwlock_wrlock(&g_rwlock);
}

static void shim_atfork_parent(void)
{
	pthread_rwlock_unlock(&g_rwlock);
	pthread_mutex_unlock(&g_ctrl_lock);
}

static void shim_atfork_child(void)
{
	pthread_rwlock_unlock(&g_rwlock);
	pthread_mutex_unlock(&g_ctrl_lock);
}

__attribute__((constructor))
static void init_shim_masks(void)
{
	if (getrandom(&g_fd_mask, sizeof(g_fd_mask), 0) != sizeof(g_fd_mask))
		g_fd_mask = 0xa5a55a5aU ^ (uint32_t)getpid();
	if (getrandom(&g_tok_mask, sizeof(g_tok_mask), 0) != sizeof(g_tok_mask))
		g_tok_mask = 0x9e3779b97f4a7c15ULL ^ (uint64_t)getpid();
	(void)pthread_atfork(shim_atfork_prepare, shim_atfork_parent,
			     shim_atfork_child);
}

static inline uint32_t hash_masked_fd(uint32_t mfd)
{
	return (mfd * 2654435761U) >> (32 - SHIM_TABLE_BITS);
}

static void compact_table_locked(void)
{
	uint32_t saved = 0;

	for (uint32_t i = 0; i < SHIM_TABLE_SIZE; i++) {
		if (g_table[i].state == SLOT_ACTIVE)
			g_compact_scratch[saved++] = g_table[i];
	}
	memset(g_table, 0, sizeof(g_table));
	g_active_cnt = 0;
	g_tombstone_cnt = 0;

	for (uint32_t i = 0; i < saved; i++) {
		uint32_t idx = hash_masked_fd(g_compact_scratch[i].masked_fd);

		for (uint32_t n = 0; n < SHIM_TABLE_SIZE; n++) {
			struct shim_entry *e = &g_table[(idx + n) & SHIM_TABLE_MASK];

			if (e->state == SLOT_EMPTY) {
				*e = g_compact_scratch[i];
				g_active_cnt++;
				break;
			}
		}
	}
	memset(g_compact_scratch, 0, saved * sizeof(g_compact_scratch[0]));
}

static struct shim_entry *find_entry_locked(int fd)
{
	uint32_t target = (uint32_t)fd ^ g_fd_mask;
	uint32_t idx = hash_masked_fd(target);

	for (uint32_t n = 0; n < SHIM_TABLE_SIZE; n++) {
		struct shim_entry *e = &g_table[(idx + n) & SHIM_TABLE_MASK];

		if (e->state == SLOT_EMPTY)
			return NULL;
		if (e->state == SLOT_ACTIVE && e->masked_fd == target)
			return e;
	}
	return NULL;
}

static bool upsert_entry(int fd, uint16_t domain, int sock_type,
			 uint8_t mode, bool nonblock, uint64_t token)
{
	uint32_t target = (uint32_t)fd ^ g_fd_mask;
	uint32_t idx;
	struct shim_entry *first_free = NULL;
	bool ok = false;

	pthread_rwlock_wrlock(&g_rwlock);
	if (g_tombstone_cnt > 0 &&
	    g_active_cnt + g_tombstone_cnt >= (SHIM_TABLE_SIZE * 3U) / 4U)
		compact_table_locked();

	idx = hash_masked_fd(target);
	for (uint32_t n = 0; n < SHIM_TABLE_SIZE; n++) {
		struct shim_entry *e = &g_table[(idx + n) & SHIM_TABLE_MASK];

		if (e->state == SLOT_ACTIVE && e->masked_fd == target) {
			first_free = e;
			break;
		}
		if (e->state != SLOT_ACTIVE && !first_free)
			first_free = e;
		if (e->state == SLOT_EMPTY)
			break;
	}
	if (first_free) {
		if (first_free->state == SLOT_EMPTY)
			g_active_cnt++;
		else if (first_free->state == SLOT_TOMBSTONE) {
			g_tombstone_cnt--;
			g_active_cnt++;
		}
		first_free->state = SLOT_ACTIVE;
		first_free->mode = mode;
		first_free->nonblock = nonblock;
		first_free->domain = domain;
		first_free->sock_type = sock_type;
		first_free->masked_fd = target;
		first_free->masked_token = token ^ g_tok_mask;
		ok = true;
	}
	pthread_rwlock_unlock(&g_rwlock);
	return ok;
}

static bool lookup_shim_full(int fd, uint8_t *mode_out, bool *nb_out,
			     uint16_t *dom_out, int *stype_out,
			     uint64_t *tok_out)
{
	bool ok = false;

	pthread_rwlock_rdlock(&g_rwlock);
	struct shim_entry *e = find_entry_locked(fd);

	if (e) {
		ok = true;
		if (mode_out)
			*mode_out = e->mode;
		if (nb_out)
			*nb_out = e->nonblock;
		if (dom_out)
			*dom_out = e->domain;
		if (stype_out)
			*stype_out = e->sock_type;
		if (tok_out)
			*tok_out = e->masked_token ^ g_tok_mask;
	}
	pthread_rwlock_unlock(&g_rwlock);
	return ok;
}

static bool remove_entry(int fd, uint8_t *mode_out, bool *shared_tok_out)
{
	bool ok = false;
	bool shared = false;

	pthread_rwlock_wrlock(&g_rwlock);
	struct shim_entry *e = find_entry_locked(fd);

	if (e) {
		uint64_t mtok = e->masked_token;

		if (mode_out)
			*mode_out = e->mode;
		e->state = SLOT_TOMBSTONE;
		e->masked_fd = 0;
		e->masked_token = 0;
		if (g_active_cnt > 0)
			g_active_cnt--;
		g_tombstone_cnt++;
		if ((mtok ^ g_tok_mask) != 0) {
			for (uint32_t i = 0; i < SHIM_TABLE_SIZE; i++) {
				if (g_table[i].state == SLOT_ACTIVE &&
				    g_table[i].masked_token == mtok) {
					shared = true;
					break;
				}
			}
		}
		if (g_tombstone_cnt >= SHIM_TABLE_SIZE / 2U)
			compact_table_locked();
		ok = true;
	}
	pthread_rwlock_unlock(&g_rwlock);
	if (shared_tok_out)
		*shared_tok_out = shared;
	return ok;
}

static int ensure_ctrl_fd_locked(int (*real_close_fn)(int))
{
	static int (*real_fcntl)(int, int, ...);
	pid_t cur = getpid();

	if (!real_fcntl)
		real_fcntl = dlsym(RTLD_NEXT, "fcntl");

	if (g_ctrl_fd >= 0 && g_ctrl_pid != cur) {
		/* Inherited across fork(): drop parent's FD without RPC close */
		real_close_fn(g_ctrl_fd);
		g_ctrl_fd = -1;
	}
	if (g_ctrl_fd < 0) {
		int raw_cfd;

		g_in_shim++;
		raw_cfd = pg_open_ctrl_channel();
		g_in_shim--;
		if (raw_cfd >= 0) {
			int hi_cfd = real_fcntl ?
				     real_fcntl(raw_cfd, F_DUPFD_CLOEXEC, 512) : -1;
			if (hi_cfd >= 0) {
				real_close_fn(raw_cfd);
				g_ctrl_fd = hi_cfd;
			} else {
				g_ctrl_fd = raw_cfd;
			}
			g_ctrl_pid = cur;
		}
	}
	return g_ctrl_fd;
}

static void drop_ctrl_if_matching(int fd)
{
	pthread_mutex_lock(&g_ctrl_lock);
	if (g_ctrl_fd >= 0 && g_ctrl_fd == fd)
		g_ctrl_fd = -1;
	pthread_mutex_unlock(&g_ctrl_lock);
}

static void reset_ctrl_fd_locked(int (*real_close_fn)(int))
{
	if (g_ctrl_fd >= 0) {
		real_close_fn(g_ctrl_fd);
		g_ctrl_fd = -1;
	}
}

static int get_real_close(int fd)
{
	static int (*real_close)(int);

	if (!real_close)
		real_close = dlsym(RTLD_NEXT, "close");
	return real_close(fd);
}

static void set_native_nonblock(int fd, bool nb)
{
	static int (*real_fcntl)(int, int, ...);

	if (!real_fcntl)
		real_fcntl = dlsym(RTLD_NEXT, "fcntl");
	int fl = real_fcntl(fd, F_GETFL, 0);

	if (fl >= 0) {
		if (nb)
			fl |= O_NONBLOCK;
		else
			fl &= ~O_NONBLOCK;
		(void)real_fcntl(fd, F_SETFL, fl);
	}
}

static bool use_sfw_resolver(void)
{
	const char *enabled = getenv("PRESSURE_SFW_RESOLVE_IPV4");

	return enabled && strcmp(enabled, "1") == 0;
}

static int resolve_in_helper(const char *node, char address[INET_ADDRSTRLEN])
{
	static const char helper[] = "/usr/libexec/pressure-sfw-resolve";
	char *const argv[] = { (char *)helper, (char *)node, NULL };
	char *const env[] = { NULL };
	posix_spawn_file_actions_t actions;
	struct in_addr parsed;
	char reply[INET_ADDRSTRLEN + 1];
	int fds[2], rc, status;
	size_t used = 0;
	pid_t child, waited;

	if (pipe2(fds, O_CLOEXEC) < 0)
		return EAI_SYSTEM;
	rc = posix_spawn_file_actions_init(&actions);
	if (rc)
		goto close_pipe;
	rc = posix_spawn_file_actions_addclose(&actions, fds[0]);
	if (!rc)
		rc = posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
	if (!rc)
		rc = posix_spawn(&child, helper, &actions, NULL, argv, env);
	posix_spawn_file_actions_destroy(&actions);
	if (rc)
		goto close_pipe;
	get_real_close(fds[1]);
	while (used < sizeof(reply)) {
		ssize_t n = read(fds[0], reply + used, sizeof(reply) - used);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		used += (size_t)n;
	}
	get_real_close(fds[0]);
	do {
		waited = waitpid(child, &status, 0);
	} while (waited < 0 && errno == EINTR);
	if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) ||
	    !used || used >= sizeof(reply) || reply[used - 1] != '\n')
		return EAI_AGAIN;
	reply[used - 1] = '\0';
	if (inet_pton(AF_INET, reply, &parsed) != 1)
		return EAI_AGAIN;
	memcpy(address, reply, used);
	return 0;

close_pipe:
	get_real_close(fds[0]);
	get_real_close(fds[1]);
	errno = rc;
	return EAI_SYSTEM;
}

int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **result)
{
	int (*real_getaddrinfo)(const char *, const char *,
			       const struct addrinfo *, struct addrinfo **);
	struct addrinfo requested = { .ai_family = AF_INET };
	char address[INET_ADDRSTRLEN];
	struct in_addr numeric;
	int rc;

	real_getaddrinfo = dlsym(RTLD_NEXT, "getaddrinfo");
	if (!use_sfw_resolver() || !node || (hints && hints->ai_flags & AI_NUMERICHOST))
		return real_getaddrinfo(node, service, hints, result);
	if (hints) {
		if (hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET)
			return EAI_FAMILY;
		requested = *hints;
		requested.ai_family = AF_INET;
	}
	requested.ai_flags |= AI_NUMERICHOST;
	if (inet_pton(AF_INET, node, &numeric) == 1)
		return real_getaddrinfo(node, service, &requested, result);
	rc = resolve_in_helper(node, address);
	if (rc)
		return rc;
	return real_getaddrinfo(address, service, &requested, result);
}

int socket(int domain, int type, int protocol)
{
	static int (*real_socket)(int, int, int);

	if (!real_socket)
		real_socket = dlsym(RTLD_NEXT, "socket");

	if (!g_in_shim && domain == AF_INET6 && use_sfw_resolver()) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	if (!g_in_shim && (domain == AF_INET || domain == AF_INET6)) {
		bool nb = (type & SOCK_NONBLOCK) != 0;
		int base_type = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
		uint16_t sfw_fl = (base_type == SOCK_DGRAM) ?
				  SFW_FLAG_DGRAM_PIPE : 0;
		uint8_t smode = (base_type == SOCK_DGRAM) ?
				SHIM_MODE_DGRAM_PIPE : SHIM_MODE_RPC;
		uint64_t tok = 0;
		int ufd;

		g_in_shim++;
		ufd = pg_socket_ex(domain, type & ~SOCK_NONBLOCK, protocol,
				   sfw_fl, &tok);
		g_in_shim--;
		if (ufd >= 0) {
			if (!upsert_entry(ufd, (uint16_t)domain, base_type,
					  smode, nb, tok)) {
				g_in_shim++;
				if (smode == SHIM_MODE_RPC)
					(void)pg_close(ufd);
				else
					get_real_close(ufd);
				g_in_shim--;
				errno = EMFILE;
				return -1;
			}
			if (nb && smode == SHIM_MODE_DGRAM_PIPE)
				set_native_nonblock(ufd, true);
		}
		return ufd;
	}
	return real_socket(domain, type, protocol);
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
{
	static int (*real_bind)(int, const struct sockaddr *, socklen_t);
	uint8_t mode;
	uint64_t tok;

	if (!real_bind)
		real_bind = dlsym(RTLD_NEXT, "bind");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, &tok) && addr &&
	    (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
		int rc;

		if (mode == SHIM_MODE_RPC) {
			g_in_shim++;
			rc = pg_bind_sa(sockfd, addr, addrlen, NULL);
			g_in_shim--;
			return rc;
		}
		pthread_mutex_lock(&g_ctrl_lock);
		int cfd = ensure_ctrl_fd_locked(get_real_close);

		if (cfd < 0) {
			pthread_mutex_unlock(&g_ctrl_lock);
			return -1;
		}
		g_in_shim++;
		rc = pg_ctrl_bind_sa(cfd, tok, addr, addrlen, NULL);
		g_in_shim--;
		if (rc < 0 && errno == EIO)
			reset_ctrl_fd_locked(get_real_close);
		pthread_mutex_unlock(&g_ctrl_lock);
		return rc;
	}
	return real_bind(sockfd, addr, addrlen);
}

int listen(int sockfd, int backlog)
{
	static int (*real_listen)(int, int);
	uint8_t mode;
	bool nb = false;

	(void)backlog;
	if (!real_listen)
		real_listen = dlsym(RTLD_NEXT, "listen");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, &nb, NULL, NULL, NULL)) {
		uint64_t tok = 0;
		int rc;

		if (mode != SHIM_MODE_RPC) {
			errno = EINVAL;
			return -1;
		}
		g_in_shim++;
		rc = pg_listen_flags(sockfd, SFW_FLAG_NOTIFY_READY, &tok);
		g_in_shim--;
		if (rc == 0) {
			pthread_rwlock_wrlock(&g_rwlock);
			struct shim_entry *e = find_entry_locked(sockfd);

			if (e) {
				e->mode = SHIM_MODE_LISTEN_NOTIFY;
				e->masked_token = tok ^ g_tok_mask;
			}
			pthread_rwlock_unlock(&g_rwlock);
			if (nb)
				set_native_nonblock(sockfd, true);
		}
		return rc;
	}
	return real_listen(sockfd, backlog);
}

int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	static int (*real_accept4)(int, struct sockaddr *, socklen_t *, int);
	static ssize_t (*real_recv)(int, void *, size_t, int);
	bool listen_nb = false;
	uint16_t dom = AF_INET;
	uint64_t tok = 0;

	if (!real_accept4)
		real_accept4 = dlsym(RTLD_NEXT, "accept4");
	if (!real_recv)
		real_recv = dlsym(RTLD_NEXT, "recv");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, NULL, &listen_nb, &dom, NULL, &tok)) {
		struct sockaddr_storage peer = {};
		socklen_t plen = 0;
		uint16_t sfw_fl = (listen_nb ? SFW_FLAG_NONBLOCK : 0) |
				  SFW_FLAG_STREAM_PIPE;
		uint64_t child_tok = 0;
		char drain[16];
		int nfd;

		/* Drain readiness beacon; kernel re-arms if more SYNs remain */
		while (real_recv(sockfd, drain, sizeof(drain), MSG_DONTWAIT) > 0) {
		}

		g_in_shim++;
		nfd = pg_accept_sa_ex(sockfd, tok, &peer, &plen, sfw_fl,
				      flags & SOCK_CLOEXEC, &child_tok);
		g_in_shim--;
		if (nfd >= 0) {
			bool child_nb = (flags & SOCK_NONBLOCK) != 0;

			if (!upsert_entry(nfd, peer.ss_family ? peer.ss_family : dom,
					  SOCK_STREAM, SHIM_MODE_STREAM_PIPE,
					  child_nb, child_tok)) {
				get_real_close(nfd);
				errno = EMFILE;
				return -1;
			}
			if (child_nb)
				set_native_nonblock(nfd, true);
			if (addr && addrlen && plen > 0) {
				socklen_t cp = *addrlen < plen ? *addrlen : plen;

				memcpy(addr, &peer, cp);
				*addrlen = plen;
			}
		}
		return nfd;
	}
	return real_accept4(sockfd, addr, addrlen, flags);
}

int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
	static int (*real_accept)(int, struct sockaddr *, socklen_t *);

	if (!real_accept)
		real_accept = dlsym(RTLD_NEXT, "accept");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, NULL, NULL, NULL, NULL, NULL))
		return accept4(sockfd, addr, addrlen, 0);
	return real_accept(sockfd, addr, addrlen);
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen)
{
	static int (*real_connect)(int, const struct sockaddr *, socklen_t);
	uint8_t mode;
	bool nb = false;
	int stype = SOCK_STREAM;
	uint64_t tok = 0;

	if (!real_connect)
		real_connect = dlsym(RTLD_NEXT, "connect");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, &nb, NULL, &stype, &tok) && addr &&
	    (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
		int rc;

		if (mode == SHIM_MODE_DGRAM_PIPE || stype == SOCK_DGRAM) {
			pthread_mutex_lock(&g_ctrl_lock);
			int cfd = ensure_ctrl_fd_locked(get_real_close);

			if (cfd < 0) {
				pthread_mutex_unlock(&g_ctrl_lock);
				return -1;
			}
			g_in_shim++;
			rc = pg_ctrl_connect_sa(cfd, tok, addr, addrlen, NULL);
			g_in_shim--;
			pthread_mutex_unlock(&g_ctrl_lock);
			return rc;
		}

		if (mode != SHIM_MODE_RPC) {
			errno = EISCONN;
			return -1;
		}
		g_in_shim++;
		rc = pg_connect_sa_flags(sockfd, addr, addrlen, NULL,
					 SFW_FLAG_STREAM_PIPE, &tok);
		g_in_shim--;
		if (rc == 0) {
			pthread_rwlock_wrlock(&g_rwlock);
			struct shim_entry *e = find_entry_locked(sockfd);

			if (e) {
				e->mode = SHIM_MODE_STREAM_PIPE;
				e->masked_token = tok ^ g_tok_mask;
			}
			pthread_rwlock_unlock(&g_rwlock);
			if (nb)
				set_native_nonblock(sockfd, true);
		}
		return rc;
	}
	return real_connect(sockfd, addr, addrlen);
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
	       const struct sockaddr *dest_addr, socklen_t addrlen)
{
	static ssize_t (*real_sendto)(int, const void *, size_t, int,
				      const struct sockaddr *, socklen_t);
	static ssize_t (*real_send)(int, const void *, size_t, int);
	uint8_t mode;
	bool nb = false;
	uint64_t tok = 0;

	if (!real_sendto)
		real_sendto = dlsym(RTLD_NEXT, "sendto");
	if (!real_send)
		real_send = dlsym(RTLD_NEXT, "send");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, &nb, NULL, NULL, &tok)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_send(sockfd, buf, len, flags | MSG_NOSIGNAL);

		uint16_t sfw_fl = (nb || (flags & MSG_DONTWAIT)) ?
				  SFW_FLAG_NONBLOCK : 0;
		ssize_t r;

		if (mode == SHIM_MODE_DGRAM_PIPE) {
			pthread_mutex_lock(&g_ctrl_lock);
			int cfd = ensure_ctrl_fd_locked(get_real_close);

			if (cfd < 0) {
				pthread_mutex_unlock(&g_ctrl_lock);
				return -1;
			}
			g_in_shim++;
			r = pg_ctrl_sendto_sa(cfd, tok, buf, len, sfw_fl,
					      dest_addr, addrlen, NULL);
			g_in_shim--;
			pthread_mutex_unlock(&g_ctrl_lock);
			return r;
		}

		g_in_shim++;
		r = pg_sendto_sa(sockfd, buf, len, sfw_fl, dest_addr, addrlen,
				 NULL);
		g_in_shim--;
		return r;
	}
	return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

ssize_t send(int sockfd, const void *buf, size_t len, int flags)
{
	static ssize_t (*real_send)(int, const void *, size_t, int);
	uint8_t mode;

	if (!real_send)
		real_send = dlsym(RTLD_NEXT, "send");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, NULL)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_send(sockfd, buf, len, flags | MSG_NOSIGNAL);
		return sendto(sockfd, buf, len, flags, NULL, 0);
	}
	return real_send(sockfd, buf, len, flags);
}

static ssize_t recv_dgram_framed(int sockfd, void *buf, size_t len, int flags,
				 bool nb, struct sockaddr *src_addr,
				 socklen_t *addrlen,
				 ssize_t (*real_recv)(int, void *, size_t, int))
{
	struct sfw_dgram_hdr dhdr;
	int first_fl = (nb || (flags & MSG_DONTWAIT)) ? MSG_DONTWAIT : 0;
	ssize_t r = real_recv(sockfd, &dhdr, sizeof(dhdr), first_fl);

	if (r < 0)
		return -1;
	if (r == 0) {
		errno = ECONNRESET;
		return -1;
	}
	size_t hoff = (size_t)r;

	while (hoff < sizeof(dhdr)) {
		r = real_recv(sockfd, (char *)&dhdr + hoff,
			      sizeof(dhdr) - hoff, 0);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			errno = EIO;
			return -1;
		}
		hoff += (size_t)r;
	}
	if (dhdr.magic != SFW_DGRAM_MAGIC || dhdr.payload_len > 65536) {
		errno = EPROTO;
		return -1;
	}

	size_t copy_len = len < dhdr.payload_len ? len : dhdr.payload_len;
	size_t poff = 0;

	while (poff < copy_len) {
		r = real_recv(sockfd, (char *)buf + poff, copy_len - poff, 0);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			errno = EIO;
			return -1;
		}
		poff += (size_t)r;
	}

	size_t rem = dhdr.payload_len - copy_len;
	char discard[512];

	while (rem > 0) {
		size_t chunk = rem < sizeof(discard) ? rem : sizeof(discard);

		r = real_recv(sockfd, discard, chunk, 0);
		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			errno = EIO;
			return -1;
		}
		rem -= (size_t)r;
	}

	if (src_addr && addrlen) {
		struct sockaddr_storage ss = {};
		socklen_t sl = 0;

		if (dhdr.family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

			s6->sin6_family = AF_INET6;
			memcpy(&s6->sin6_addr, dhdr.peer_addr6, 16);
			s6->sin6_port = dhdr.peer_port;
			sl = sizeof(*s6);
		} else {
			struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

			s4->sin_family = AF_INET;
			s4->sin_addr.s_addr = dhdr.peer_addr;
			s4->sin_port = dhdr.peer_port;
			sl = sizeof(*s4);
		}
		socklen_t cp = *addrlen < sl ? *addrlen : sl;

		memcpy(src_addr, &ss, cp);
		*addrlen = sl;
	}

	return (flags & MSG_TRUNC) ? (ssize_t)dhdr.payload_len :
				     (ssize_t)copy_len;
}

ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,
		 struct sockaddr *src_addr, socklen_t *addrlen)
{
	static ssize_t (*real_recvfrom)(int, void *, size_t, int,
					struct sockaddr *, socklen_t *);
	static ssize_t (*real_recv)(int, void *, size_t, int);
	uint8_t mode;
	bool nb = false;

	if (!real_recvfrom)
		real_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
	if (!real_recv)
		real_recv = dlsym(RTLD_NEXT, "recv");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, &nb, NULL, NULL, NULL)) {
		if (mode == SHIM_MODE_STREAM_PIPE) {
			if (src_addr && addrlen)
				(void)getpeername(sockfd, src_addr, addrlen);
			return real_recv(sockfd, buf, len, flags);
		}
		if (mode == SHIM_MODE_DGRAM_PIPE)
			return recv_dgram_framed(sockfd, buf, len, flags, nb,
						 src_addr, addrlen, real_recv);

		uint16_t sfw_fl = (nb || (flags & MSG_DONTWAIT)) ?
				  SFW_FLAG_NONBLOCK : 0;
		struct sockaddr_storage ss = {};
		socklen_t sl = 0;
		ssize_t r;

		g_in_shim++;
		if (src_addr != NULL) {
			r = pg_recvfrom_sa(sockfd, buf, len, sfw_fl, &ss, &sl);
			if (r >= 0 && addrlen && sl > 0) {
				socklen_t cp = *addrlen < sl ? *addrlen : sl;

				memcpy(src_addr, &ss, cp);
				*addrlen = sl;
			}
		} else {
			r = pg_recv(sockfd, buf, len, sfw_fl);
		}
		g_in_shim--;
		return r;
	}
	return real_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
}

ssize_t recv(int sockfd, void *buf, size_t len, int flags)
{
	static ssize_t (*real_recv)(int, void *, size_t, int);
	uint8_t mode;

	if (!real_recv)
		real_recv = dlsym(RTLD_NEXT, "recv");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, NULL)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_recv(sockfd, buf, len, flags);
		return recvfrom(sockfd, buf, len, flags, NULL, NULL);
	}
	return real_recv(sockfd, buf, len, flags);
}

ssize_t read(int fd, void *buf, size_t count)
{
	static ssize_t (*real_read)(int, void *, size_t);
	uint8_t mode;

	if (!real_read)
		real_read = dlsym(RTLD_NEXT, "read");

	if (!g_in_shim &&
	    lookup_shim_full(fd, &mode, NULL, NULL, NULL, NULL)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_read(fd, buf, count);
		return recvfrom(fd, buf, count, 0, NULL, NULL);
	}
	return real_read(fd, buf, count);
}

ssize_t write(int fd, const void *buf, size_t count)
{
	static ssize_t (*real_write)(int, const void *, size_t);
	static ssize_t (*real_send)(int, const void *, size_t, int);
	uint8_t mode;

	if (!real_write)
		real_write = dlsym(RTLD_NEXT, "write");
	if (!real_send)
		real_send = dlsym(RTLD_NEXT, "send");

	if (!g_in_shim &&
	    lookup_shim_full(fd, &mode, NULL, NULL, NULL, NULL)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_send(fd, buf, count, MSG_NOSIGNAL);
		return sendto(fd, buf, count, 0, NULL, 0);
	}
	return real_write(fd, buf, count);
}

static size_t clamp_iov_total(const struct iovec *iov, size_t cnt)
{
	size_t total = 0;

	for (size_t i = 0; i < cnt; i++) {
		size_t chunk = iov[i].iov_len > 65536U ? 65536U : iov[i].iov_len;

		if (total + chunk >= 65536U)
			return 65536U;
		total += chunk;
	}
	return total;
}

ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
	static ssize_t (*real_writev)(int, const struct iovec *, int);
	uint8_t mode;

	if (!real_writev)
		real_writev = dlsym(RTLD_NEXT, "writev");

	if (!g_in_shim &&
	    lookup_shim_full(fd, &mode, NULL, NULL, NULL, NULL) &&
	    iov && iovcnt > 0) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_writev(fd, iov, iovcnt);

		size_t total = clamp_iov_total(iov, (size_t)iovcnt);
		char *flat = malloc(total ? total : 1);
		if (!flat)
			return -1;
		size_t off = 0;
		for (int i = 0; i < iovcnt && off < total; i++) {
			size_t n = iov[i].iov_len;
			if (n > total - off)
				n = total - off;
			memcpy(flat + off, iov[i].iov_base, n);
			off += n;
		}
		ssize_t r = sendto(fd, flat, off, 0, NULL, 0);
		free(flat);
		return r;
	}
	return real_writev(fd, iov, iovcnt);
}

ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
	static ssize_t (*real_readv)(int, const struct iovec *, int);
	uint8_t mode;

	if (!real_readv)
		real_readv = dlsym(RTLD_NEXT, "readv");

	if (!g_in_shim &&
	    lookup_shim_full(fd, &mode, NULL, NULL, NULL, NULL) &&
	    iov && iovcnt > 0) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_readv(fd, iov, iovcnt);

		size_t total = clamp_iov_total(iov, (size_t)iovcnt);
		char *flat = malloc(total ? total : 1);
		if (!flat)
			return -1;
		ssize_t r = recvfrom(fd, flat, total, 0, NULL, NULL);
		if (r > 0) {
			size_t rem = (size_t)r, off = 0;
			for (int i = 0; i < iovcnt && rem > 0; i++) {
				size_t n = iov[i].iov_len < rem ? iov[i].iov_len : rem;
				memcpy(iov[i].iov_base, flat + off, n);
				off += n;
				rem -= n;
			}
		}
		free(flat);
		return r;
	}
	return real_readv(fd, iov, iovcnt);
}

ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags)
{
	static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
	uint8_t mode;

	if (!real_sendmsg)
		real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, NULL) && msg) {
		if (mode == SHIM_MODE_STREAM_PIPE && !msg->msg_control) {
			struct msghdr smsg = *msg;

			smsg.msg_name = NULL;
			smsg.msg_namelen = 0;
			return real_sendmsg(sockfd, &smsg, flags | MSG_NOSIGNAL);
		}
		size_t total = msg->msg_iov ?
			       clamp_iov_total(msg->msg_iov, msg->msg_iovlen) : 0;
		char *flat = malloc(total ? total : 1);
		if (!flat)
			return -1;
		size_t off = 0;
		for (size_t i = 0; i < msg->msg_iovlen && off < total; i++) {
			size_t n = msg->msg_iov[i].iov_len;
			if (n > total - off)
				n = total - off;
			memcpy(flat + off, msg->msg_iov[i].iov_base, n);
			off += n;
		}
		ssize_t r = sendto(sockfd, flat, off, flags,
				   (const struct sockaddr *)msg->msg_name,
				   msg->msg_namelen);
		free(flat);
		return r;
	}
	return real_sendmsg(sockfd, msg, flags);
}

ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)
{
	static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
	uint8_t mode;

	if (!real_recvmsg)
		real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, NULL) && msg) {
		if (mode == SHIM_MODE_STREAM_PIPE && !msg->msg_name)
			return real_recvmsg(sockfd, msg, flags);

		size_t total = msg->msg_iov ?
			       clamp_iov_total(msg->msg_iov, msg->msg_iovlen) : 0;
		char *flat = malloc(total ? total : 1);
		if (!flat)
			return -1;
		socklen_t namelen = msg->msg_namelen;
		ssize_t r = recvfrom(sockfd, flat, total, flags,
				     (struct sockaddr *)msg->msg_name,
				     msg->msg_name ? &namelen : NULL);
		if (r >= 0 && msg->msg_name)
			msg->msg_namelen = namelen;
		if (r > 0) {
			size_t rem = (size_t)r, off = 0;
			for (size_t i = 0; i < msg->msg_iovlen && rem > 0; i++) {
				size_t n = msg->msg_iov[i].iov_len < rem ?
					   msg->msg_iov[i].iov_len : rem;
				memcpy(msg->msg_iov[i].iov_base, flat + off, n);
				off += n;
				rem -= n;
			}
		}
		free(flat);
		return r;
	}
	return real_recvmsg(sockfd, msg, flags);
}

int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
	static int (*real_getsockname)(int, struct sockaddr *, socklen_t *);
	uint8_t mode;
	uint64_t tok = 0;

	if (!real_getsockname)
		real_getsockname = dlsym(RTLD_NEXT, "getsockname");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, &tok)) {
		struct sockaddr_storage ss = {};
		socklen_t sl = 0;
		int rc;

		if (mode == SHIM_MODE_RPC) {
			g_in_shim++;
			rc = pg_getsockname_sa(sockfd, &ss, &sl);
			g_in_shim--;
		} else {
			pthread_mutex_lock(&g_ctrl_lock);
			int cfd = ensure_ctrl_fd_locked(get_real_close);

			if (cfd < 0) {
				pthread_mutex_unlock(&g_ctrl_lock);
				return -1;
			}
			g_in_shim++;
			rc = pg_ctrl_getsockname_sa(cfd, tok, &ss, &sl);
			g_in_shim--;
			pthread_mutex_unlock(&g_ctrl_lock);
		}
		if (rc == 0 && addr && addrlen && sl > 0) {
			socklen_t cp = *addrlen < sl ? *addrlen : sl;

			memcpy(addr, &ss, cp);
			*addrlen = sl;
		}
		return rc;
	}
	return real_getsockname(sockfd, addr, addrlen);
}

int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen)
{
	static int (*real_getpeername)(int, struct sockaddr *, socklen_t *);
	uint8_t mode;
	uint64_t tok = 0;

	if (!real_getpeername)
		real_getpeername = dlsym(RTLD_NEXT, "getpeername");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, &tok)) {
		struct sockaddr_storage ss = {};
		socklen_t sl = 0;
		int rc;

		if (mode == SHIM_MODE_RPC) {
			g_in_shim++;
			rc = pg_getpeername_sa(sockfd, &ss, &sl);
			g_in_shim--;
		} else {
			pthread_mutex_lock(&g_ctrl_lock);
			int cfd = ensure_ctrl_fd_locked(get_real_close);

			if (cfd < 0) {
				pthread_mutex_unlock(&g_ctrl_lock);
				return -1;
			}
			g_in_shim++;
			rc = pg_ctrl_getpeername_sa(cfd, tok, &ss, &sl);
			g_in_shim--;
			pthread_mutex_unlock(&g_ctrl_lock);
		}
		if (rc == 0 && addr && addrlen && sl > 0) {
			socklen_t cp = *addrlen < sl ? *addrlen : sl;

			memcpy(addr, &ss, cp);
			*addrlen = sl;
		}
		return rc;
	}
	return real_getpeername(sockfd, addr, addrlen);
}

int setsockopt(int sockfd, int level, int optname, const void *optval,
	       socklen_t optlen)
{
	static int (*real_setsockopt)(int, int, int, const void *, socklen_t);
	uint8_t mode;
	uint64_t tok = 0;

	if (!real_setsockopt)
		real_setsockopt = dlsym(RTLD_NEXT, "setsockopt");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, &tok)) {
		int val = (optval && optlen >= (socklen_t)sizeof(int)) ?
			  *(const int *)optval : 1;
		uint16_t oid = 0;

		if (level == SOL_SOCKET && optname == SO_REUSEADDR)
			oid = SFW_SOCKOPT_REUSEADDR;
		else if (level == SOL_SOCKET && optname == SO_REUSEPORT)
			oid = SFW_SOCKOPT_REUSEPORT;
		else if (level == SOL_SOCKET && optname == SO_KEEPALIVE)
			oid = SFW_SOCKOPT_KEEPALIVE;
		else if (level == SOL_SOCKET && optname == SO_BROADCAST)
			oid = SFW_SOCKOPT_BROADCAST;
		else if (level == IPPROTO_TCP && optname == TCP_NODELAY)
			oid = SFW_SOCKOPT_TCP_NODELAY;
		else if (level == IPPROTO_IPV6 && optname == IPV6_V6ONLY)
			oid = SFW_SOCKOPT_IPV6_V6ONLY;
		else
			return 0;

		if (mode == SHIM_MODE_RPC) {
			g_in_shim++;
			int rc = pg_setsockopt_int(sockfd, oid, val);
			g_in_shim--;
			return rc;
		}

		pthread_mutex_lock(&g_ctrl_lock);
		int cfd = ensure_ctrl_fd_locked(get_real_close);

		if (cfd < 0) {
			pthread_mutex_unlock(&g_ctrl_lock);
			return -1;
		}
		g_in_shim++;
		int rc = pg_ctrl_setsockopt_int(cfd, tok, oid, val);
		g_in_shim--;
		pthread_mutex_unlock(&g_ctrl_lock);
		return rc;
	}
	return real_setsockopt(sockfd, level, optname, optval, optlen);
}

int getsockopt(int sockfd, int level, int optname, void *optval,
	       socklen_t *optlen)
{
	static int (*real_getsockopt)(int, int, int, void *, socklen_t *);
	uint16_t dom = AF_INET;
	int stype = SOCK_STREAM;

	if (!real_getsockopt)
		real_getsockopt = dlsym(RTLD_NEXT, "getsockopt");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, NULL, NULL, &dom, &stype, NULL)) {
		if (level == SOL_SOCKET && optval && optlen &&
		    *optlen >= (socklen_t)sizeof(int)) {
			if (optname == SO_TYPE) {
				*(int *)optval = stype;
				*optlen = sizeof(int);
				return 0;
			}
			if (optname == SO_DOMAIN) {
				*(int *)optval = (int)dom;
				*optlen = sizeof(int);
				return 0;
			}
			if (optname == SO_ERROR || optname == SO_SNDBUF ||
			    optname == SO_RCVBUF)
				return real_getsockopt(sockfd, SOL_SOCKET,
						       optname, optval,
						       optlen);
		}
		errno = ENOPROTOOPT;
		return -1;
	}
	return real_getsockopt(sockfd, level, optname, optval, optlen);
}

int shutdown(int sockfd, int how)
{
	static int (*real_shutdown)(int, int);
	uint8_t mode;
	uint64_t tok = 0;

	if (!real_shutdown)
		real_shutdown = dlsym(RTLD_NEXT, "shutdown");

	if (!g_in_shim &&
	    lookup_shim_full(sockfd, &mode, NULL, NULL, NULL, &tok)) {
		if (mode == SHIM_MODE_STREAM_PIPE)
			return real_shutdown(sockfd, how);
		if (mode == SHIM_MODE_RPC) {
			g_in_shim++;
			int rc = pg_shutdown(sockfd, how);
			g_in_shim--;
			return rc;
		}
		pthread_mutex_lock(&g_ctrl_lock);
		int cfd = ensure_ctrl_fd_locked(get_real_close);

		if (cfd < 0) {
			pthread_mutex_unlock(&g_ctrl_lock);
			return -1;
		}
		g_in_shim++;
		int rc = pg_ctrl_shutdown(cfd, tok, how);
		g_in_shim--;
		pthread_mutex_unlock(&g_ctrl_lock);
		return rc;
	}
	return real_shutdown(sockfd, how);
}

int fcntl(int fd, int cmd, ...)
{
	static int (*real_fcntl)(int, int, ...);
	va_list ap;
	unsigned long arg = 0;

	if (!real_fcntl)
		real_fcntl = dlsym(RTLD_NEXT, "fcntl");

	va_start(ap, cmd);
	arg = va_arg(ap, unsigned long);
	va_end(ap);

	if (!g_in_shim && (cmd == F_SETFL || cmd == F_GETFL)) {
		uint8_t mode = SHIM_MODE_RPC;
		bool found = false;
		bool nb = false;

		pthread_rwlock_wrlock(&g_rwlock);
		struct shim_entry *e = find_entry_locked(fd);

		if (e) {
			found = true;
			mode = e->mode;
			if (cmd == F_SETFL)
				e->nonblock = (arg & O_NONBLOCK) != 0;
			nb = e->nonblock;
		}
		pthread_rwlock_unlock(&g_rwlock);

		if (found) {
			if (cmd == F_SETFL) {
				if (mode != SHIM_MODE_RPC)
					return real_fcntl(fd, F_SETFL, arg);
				return 0;
			}
			return O_RDWR | (nb ? O_NONBLOCK : 0);
		}
	}

	if (!g_in_shim && (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)) {
		uint8_t mode;
		bool nb;
		uint16_t dom;
		int stype;
		uint64_t tok;
		int nfd = real_fcntl(fd, cmd, arg);

		if (nfd >= 0 &&
		    lookup_shim_full(fd, &mode, &nb, &dom, &stype, &tok)) {
			if (!upsert_entry(nfd, dom, stype, mode, nb, tok)) {
				get_real_close(nfd);
				errno = EMFILE;
				return -1;
			}
		}
		return nfd;
	}

	return real_fcntl(fd, cmd, arg);
}

int dup(int oldfd)
{
	static int (*real_dup)(int);
	uint8_t mode;
	bool nb;
	uint16_t dom;
	int stype;
	uint64_t tok;

	if (!real_dup)
		real_dup = dlsym(RTLD_NEXT, "dup");
	int nfd = real_dup(oldfd);

	if (nfd >= 0 && !g_in_shim &&
	    lookup_shim_full(oldfd, &mode, &nb, &dom, &stype, &tok)) {
		if (!upsert_entry(nfd, dom, stype, mode, nb, tok)) {
			get_real_close(nfd);
			errno = EMFILE;
			return -1;
		}
	}
	return nfd;
}

int dup2(int oldfd, int newfd)
{
	static int (*real_dup2)(int, int);
	uint8_t mode;
	bool nb;
	uint16_t dom;
	int stype;
	uint64_t tok;

	if (!real_dup2)
		real_dup2 = dlsym(RTLD_NEXT, "dup2");
	if (oldfd == newfd)
		return real_dup2(oldfd, newfd);
	if (!g_in_shim) {
		drop_ctrl_if_matching(newfd);
		(void)remove_entry(newfd, NULL, NULL);
	}
	int nfd = real_dup2(oldfd, newfd);

	if (nfd >= 0 && !g_in_shim &&
	    lookup_shim_full(oldfd, &mode, &nb, &dom, &stype, &tok)) {
		if (!upsert_entry(nfd, dom, stype, mode, nb, tok)) {
			get_real_close(nfd);
			errno = EMFILE;
			return -1;
		}
	}
	return nfd;
}

int dup3(int oldfd, int newfd, int flags)
{
	static int (*real_dup3)(int, int, int);
	uint8_t mode;
	bool nb;
	uint16_t dom;
	int stype;
	uint64_t tok;

	if (!real_dup3)
		real_dup3 = dlsym(RTLD_NEXT, "dup3");
	if (oldfd != newfd && !g_in_shim) {
		drop_ctrl_if_matching(newfd);
		(void)remove_entry(newfd, NULL, NULL);
	}
	int nfd = real_dup3(oldfd, newfd, flags);

	if (nfd >= 0 && !g_in_shim &&
	    lookup_shim_full(oldfd, &mode, &nb, &dom, &stype, &tok)) {
		if (!upsert_entry(nfd, dom, stype, mode, nb, tok)) {
			get_real_close(nfd);
			errno = EMFILE;
			return -1;
		}
	}
	return nfd;
}

int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
	static int (*real_epoll_ctl)(int, int, int, struct epoll_event *);
	uint8_t mode;

	if (!real_epoll_ctl)
		real_epoll_ctl = dlsym(RTLD_NEXT, "epoll_ctl");

	if (!g_in_shim && event && (op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) &&
	    lookup_shim_full(fd, &mode, NULL, NULL, NULL, NULL) &&
	    mode == SHIM_MODE_LISTEN_NOTIFY) {
		struct epoll_event ev = *event;

		ev.events &= ~EPOLLOUT;
		return real_epoll_ctl(epfd, op, fd, &ev);
	}
	return real_epoll_ctl(epfd, op, fd, event);
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	static int (*real_poll)(struct pollfd *, nfds_t, int);
	short stack_saved[32];
	short *saved = NULL;
	bool patched_listener = false;
	int rc;

	if (!real_poll)
		real_poll = dlsym(RTLD_NEXT, "poll");

	if (g_in_shim || !fds || nfds == 0)
		return real_poll(fds, nfds, timeout);

	for (nfds_t i = 0; i < nfds; i++) {
		uint8_t mode;

		if (fds[i].fd >= 0 && (fds[i].events & POLLOUT) &&
		    lookup_shim_full(fds[i].fd, &mode, NULL, NULL, NULL, NULL) &&
		    mode == SHIM_MODE_LISTEN_NOTIFY) {
			if (!saved) {
				saved = (nfds <= 32) ? stack_saved :
					malloc(nfds * sizeof(short));
				if (!saved)
					break;
				for (nfds_t j = 0; j < nfds; j++)
					saved[j] = fds[j].events;
			}
			fds[i].events &= ~POLLOUT;
			patched_listener = true;
		}
	}

	rc = real_poll(fds, nfds, timeout);

	if (patched_listener && saved) {
		for (nfds_t i = 0; i < nfds; i++)
			fds[i].events = saved[i];
		if (saved != stack_saved)
			free(saved);
	}
	return rc;
}

int close(int fd)
{
	uint8_t mode = SHIM_MODE_RPC;
	bool shared_tok = false;

	if (!g_in_shim)
		drop_ctrl_if_matching(fd);

	if (!g_in_shim && remove_entry(fd, &mode, &shared_tok)) {
		if (mode == SHIM_MODE_RPC && !shared_tok) {
			int rc;

			g_in_shim++;
			rc = pg_close(fd);
			g_in_shim--;
			return rc;
		}
		return get_real_close(fd);
	}
	return get_real_close(fd);
}

int close_range(unsigned int first, unsigned int last, int flags)
{
	static int (*real_close_range)(unsigned int, unsigned int, int);
	int rc;

	if (!real_close_range)
		real_close_range = dlsym(RTLD_NEXT, "close_range");

	if (real_close_range)
		rc = real_close_range(first, last, flags);
	else
		rc = (int)syscall(SYS_close_range, first, last, flags);

	if (rc == 0 && !g_in_shim && !(flags & CLOSE_RANGE_CLOEXEC)) {
		pthread_mutex_lock(&g_ctrl_lock);
		if (g_ctrl_fd >= 0 &&
		    (unsigned int)g_ctrl_fd >= first &&
		    (unsigned int)g_ctrl_fd <= last)
			g_ctrl_fd = -1;
		pthread_mutex_unlock(&g_ctrl_lock);

		pthread_rwlock_wrlock(&g_rwlock);
		for (uint32_t i = 0; i < SHIM_TABLE_SIZE; i++) {
			if (g_table[i].state != SLOT_ACTIVE)
				continue;
			uint32_t raw_fd = g_table[i].masked_fd ^ g_fd_mask;

			if (raw_fd >= first && raw_fd <= last) {
				g_table[i].state = SLOT_TOMBSTONE;
				g_table[i].masked_fd = 0;
				g_table[i].masked_token = 0;
				if (g_active_cnt > 0)
					g_active_cnt--;
				g_tombstone_cnt++;
			}
		}
		if (g_tombstone_cnt >= SHIM_TABLE_SIZE / 2U)
			compact_table_locked();
		pthread_rwlock_unlock(&g_rwlock);
	}
	return rc;
}
