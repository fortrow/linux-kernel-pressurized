// SPDX-License-Identifier: GPL-2.0
/*
 * sfw (Socket Firewall) & Event-Driven AF_UNIX Capability-Broker
 *
 * Replaces Netfilter and raw userspace AF_INET/AF_INET6 sockets by mediating
 * all bind/listen/accept/connect/send/recv socket capabilities through a
 * root-owned local AF_UNIX endpoint at /run/pressure/sfw/mux.sock.
 *
 * Architecture:
 * - Zero per-connection kthreads: an unbound kernel workqueue ("sfw_wq")
 *   driven by non-intrusive socket readiness callbacks (sk_data_ready,
 *   sk_write_space, sk_state_change) services thousands of concurrent sockets
 *   with < 1 KiB per-connection state overhead.
 * - Four non-blocking connection modes:
 *     1. SFW_MODE_RPC: Framing-safe async RPC state machine (Slowloris-proof,
 *        supports blocking & non-blocking pg_* clients without sleeping
 *        workqueue threads).
 *     2. SFW_MODE_STREAM_PIPE: Zero-RPC bidirectional AF_UNIX byte-stream pump
 *        with TCP/UNIX backpressure, enabling native read/write/readv/writev,
 *        poll, select, and epoll_wait in userspace.
 *     3. SFW_MODE_DGRAM_PIPE: Framed UDP inbound datagram pipe enabling native
 *        kernel poll/epoll readiness wakeups with synchronous token-authenticated
 *        outbound control/sendto operations.
 *     4. SFW_MODE_LISTEN_NOTIFY: Level- and edge-safe 1-byte readiness beacon
 *        for shimmed TCP listeners under poll/select/epoll.
 * - Capability-broker hardening:
 *     * Strict family/type/proto allowlist (blocks SOCK_RAW privilege escalation).
 *     * Cryptographic Pressure principal binding (kpriv_uid + active session +
 *       subject label + 64-bit random token) for listener & control tokens.
 *     * Privileged port (< 1024) CAP_NET_BIND_SERVICE check on caller creds.
 *     * Strict interface <-> address validation & mandatory SENDTO device bind.
 *     * Per-UID and global connection quotas + partial-header Slowloris reaper.
 *     * Live policy-generation & provenance re-verification on active streams.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/kthread.h>
#include <linux/workqueue.h>
#include <linux/kref.h>
#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/capability.h>
#include <linux/sched/signal.h>
#include <linux/fs_struct.h>
#include <linux/namei.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/un.h>
#include <linux/poll.h>
#include <linux/tcp.h>
#include <linux/netdevice.h>
#include <linux/random.h>
#include <linux/delay.h>
#include <linux/sockptr.h>
#include <linux/pid.h>
#include <net/sock.h>
#include <net/scm.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/route.h>
#include <net/af_unix.h>
#include <uapi/linux/sfw.h>
#include "sfw_internal.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Pressure Security Project");
MODULE_DESCRIPTION("sfw: Event-Driven AF_UNIX Capability-Broker & Provenance Firewall");

struct pressure_sfw_principal {
	u64 kpriv_uid;
	u64 session_priv_id;
	u32 pub_uid;
	char subj_label[32];
};

/* Symbols exported by security/pressure/ident_policy.c */
extern int pressure_register_sfw_worker(struct task_struct *worker);
extern u64 pressure_get_policy_gen(void);
extern void pressure_sfw_get_principal(struct task_struct *peer_task,
				       const struct cred *peer_cred,
				       struct pressure_sfw_principal *out);
extern bool pressure_sfw_principal_valid_match(
	const struct pressure_sfw_principal *owner,
	struct task_struct *peer_task, const struct cred *peer_cred);
extern int pressure_sfw_authorize(struct task_struct *peer_task,
				  const struct cred *peer_cred, u32 dir,
				  __be32 ipv4_addr, u16 host_port,
				  const char *ifname, u64 sock_pub_id);
extern int pressure_sfw_authorize6(struct task_struct *peer_task,
				   const struct cred *peer_cred, u32 dir,
				   const struct in6_addr *ipv6_addr,
				   u16 host_port, const char *ifname,
				   u64 sock_pub_id);
extern u8 pressure_sfw_effective_prov(struct task_struct *peer_task,
				      const struct cred *peer_cred);
extern void pressure_taint_task_remote(struct task_struct *peer_task);
extern void pressure_taint_unix_sock_remote(struct socket *sock);

#define SFW_MAX_PAYLOAD			(64 * 1024)
#define SFW_PIPE_CHUNK			(16 * 1024)
#define SFW_MAX_ACTIVE_CONNS		2048
#define SFW_MAX_PER_UID_CONNS		512
#define SFW_PARTIAL_REQ_TIMEOUT		(10 * HZ)
#define SFW_IDLE_UNBOUND_TIMEOUT	(60 * HZ)
#define SFW_REAPER_INTERVAL		(5 * HZ)

enum sfw_conn_mode {
	SFW_MODE_RPC           = 0,
	SFW_MODE_STREAM_PIPE   = 1,
	SFW_MODE_DGRAM_PIPE    = 2,
	SFW_MODE_LISTEN_NOTIFY = 3,
};

struct sfw_conn_ctx;

struct sfw_sk_hook {
	struct sfw_conn_ctx *ctx;
	void (*orig_data_ready)(struct sock *sk);
	void (*orig_write_space)(struct sock *sk);
	void (*orig_state_change)(struct sock *sk);
	bool installed;
};

struct sfw_uid_quota {
	struct hlist_node node;
	u32 pub_uid;
	u32 count;
};

struct sfw_conn_ctx {
	struct kref ref;
	struct rcu_head rcu;
	struct mutex io_lock;
	struct work_struct io_work;

	struct list_head all_node;
	struct hlist_node token_node;
	struct list_head accept_waiters;
	struct list_head wait_node;
	struct sfw_conn_ctx *waiting_on_listener;

	struct socket *unix_sock;
	struct socket *ip_sock;
	struct sfw_sk_hook unix_hook;
	struct sfw_sk_hook ip_hook;

	const struct cred *peer_cred;
	struct pid *peer_pid;
	struct pressure_sfw_principal principal;

	u64 token;
	u64 auth_policy_gen;
	pid_t last_sender_pid;
	u8 auth_prov;
	unsigned long last_active_jiffies;

	enum sfw_conn_mode mode;
	u16 family;
	u16 sock_type;
	__be32 bound_or_peer_ip;
	struct in6_addr bound_or_peer_ip6;
	u16 bound_or_peer_port;
	char ifname[16];

	bool in_table;
	bool in_token_ht;
	bool is_listener;
	bool is_ctrl_only;
	bool remote_peer;
	bool remote_tainted_done;
	bool in_eof;
	bool out_eof;
	bool dead;

	/* Async RPC framing & pending blocking operation state */
	u8 rx_hdr_buf[sizeof(struct sfw_req_hdr)];
	u32 rx_hdr_off;
	struct pid *rx_sender_pid;
	void *rx_payload;
	u32 rx_payload_len;
	u32 rx_payload_off;

	bool has_pending_req;
	bool waiting_connect;
	struct sfw_req_hdr pending_req;
	struct pid *pending_sender_pid;

	u8 tx_hdr_buf[sizeof(struct sfw_resp_hdr)];
	u32 tx_hdr_len;
	u32 tx_hdr_off;
	void *tx_payload;
	u32 tx_payload_len;
	u32 tx_payload_off;
	enum sfw_conn_mode next_mode_after_tx;

	/* Stream / datagram pipe buffers (allocated on demand) */
	u8 *pipe_buf; /* 2 * SFW_PIPE_CHUNK when mode == SFW_MODE_STREAM_PIPE */
	u32 in_len;
	u32 in_off;
	u32 out_len;
	u32 out_off;

	u8 *dgram_tx_buf;
	u32 dgram_tx_len;
	u32 dgram_tx_off;
};

static DEFINE_SPINLOCK(conn_table_lock);
static LIST_HEAD(conn_list);
static DEFINE_HASHTABLE(conn_token_ht, 9);
static DEFINE_HASHTABLE(uid_quota_ht, 6);

static struct socket *sfw_mux_sock;
static struct task_struct *sfw_accept_task;
static struct workqueue_struct *sfw_wq;
static struct delayed_work sfw_reaper_dwork;
static atomic_t sfw_stopping = ATOMIC_INIT(0);
static atomic_t sfw_active_conns = ATOMIC_INIT(0);

static void sfw_conn_work(struct work_struct *work);

static void sfw_ctx_free_rcu(struct rcu_head *rcu)
{
	struct sfw_conn_ctx *ctx = container_of(rcu, struct sfw_conn_ctx, rcu);

	if (ctx->rx_sender_pid)
		put_pid(ctx->rx_sender_pid);
	if (ctx->pending_sender_pid)
		put_pid(ctx->pending_sender_pid);
	if (ctx->peer_cred)
		put_cred(ctx->peer_cred);
	if (ctx->peer_pid)
		put_pid(ctx->peer_pid);
	kvfree(ctx->rx_payload);
	kvfree(ctx->tx_payload);
	kvfree(ctx->pipe_buf);
	kvfree(ctx->dgram_tx_buf);
	kfree(ctx);
}

static void sfw_ctx_release(struct kref *ref)
{
	struct sfw_conn_ctx *ctx = container_of(ref, struct sfw_conn_ctx, ref);

	call_rcu(&ctx->rcu, sfw_ctx_free_rcu);
}

static void sfw_schedule_ctx(struct sfw_conn_ctx *ctx)
{
	if (!ctx || !sfw_wq)
		return;
	if (kref_get_unless_zero(&ctx->ref)) {
		if (!queue_work(sfw_wq, &ctx->io_work))
			kref_put(&ctx->ref, sfw_ctx_release);
	}
}

static void (*sfw_def_tcp_data_ready)(struct sock *sk);
static void (*sfw_def_tcp_write_space)(struct sock *sk);
static void (*sfw_def_tcp_state_change)(struct sock *sk);

static void sfw_sk_data_ready(struct sock *sk)
{
	struct sfw_sk_hook *hook;
	void (*orig)(struct sock *) = NULL;

	rcu_read_lock();
	hook = rcu_dereference_sk_user_data(sk);
	if (hook) {
		orig = hook->orig_data_ready;
		sfw_schedule_ctx(hook->ctx);
	} else {
		orig = READ_ONCE(sfw_def_tcp_data_ready);
	}
	rcu_read_unlock();
	if (orig && orig != sfw_sk_data_ready)
		orig(sk);
}

static void sfw_sk_write_space(struct sock *sk)
{
	struct sfw_sk_hook *hook;
	void (*orig)(struct sock *) = NULL;

	rcu_read_lock();
	hook = rcu_dereference_sk_user_data(sk);
	if (hook) {
		orig = hook->orig_write_space;
		sfw_schedule_ctx(hook->ctx);
	} else {
		orig = READ_ONCE(sfw_def_tcp_write_space);
	}
	rcu_read_unlock();
	if (orig && orig != sfw_sk_write_space)
		orig(sk);
}

static void sfw_sk_state_change(struct sock *sk)
{
	struct sfw_sk_hook *hook;
	void (*orig)(struct sock *) = NULL;

	rcu_read_lock();
	hook = rcu_dereference_sk_user_data(sk);
	if (hook) {
		orig = hook->orig_state_change;
		sfw_schedule_ctx(hook->ctx);
	} else {
		orig = READ_ONCE(sfw_def_tcp_state_change);
	}
	rcu_read_unlock();
	if (orig && orig != sfw_sk_state_change)
		orig(sk);
}

static void sfw_install_sk_hook(struct sfw_conn_ctx *ctx, struct socket *sock,
				struct sfw_sk_hook *hook)
{
	struct sock *sk;

	if (!sock || !sock->sk || hook->installed)
		return;
	sk = sock->sk;
	write_lock_bh(&sk->sk_callback_lock);
	if (sk_is_tcp(sk)) {
		if (!READ_ONCE(sfw_def_tcp_data_ready) &&
		    sk->sk_data_ready != sfw_sk_data_ready)
			WRITE_ONCE(sfw_def_tcp_data_ready, sk->sk_data_ready);
		if (!READ_ONCE(sfw_def_tcp_write_space) &&
		    sk->sk_write_space != sfw_sk_write_space)
			WRITE_ONCE(sfw_def_tcp_write_space, sk->sk_write_space);
		if (!READ_ONCE(sfw_def_tcp_state_change) &&
		    sk->sk_state_change != sfw_sk_state_change)
			WRITE_ONCE(sfw_def_tcp_state_change, sk->sk_state_change);
	}
	hook->ctx = ctx;
	hook->orig_data_ready = (sk->sk_data_ready == sfw_sk_data_ready) ?
				READ_ONCE(sfw_def_tcp_data_ready) :
				sk->sk_data_ready;
	hook->orig_write_space = (sk->sk_write_space == sfw_sk_write_space) ?
				 READ_ONCE(sfw_def_tcp_write_space) :
				 sk->sk_write_space;
	hook->orig_state_change = (sk->sk_state_change == sfw_sk_state_change) ?
				  READ_ONCE(sfw_def_tcp_state_change) :
				  sk->sk_state_change;
	__rcu_assign_sk_user_data_with_flags(sk, hook, SK_USER_DATA_NOCOPY);
	sk->sk_data_ready = sfw_sk_data_ready;
	sk->sk_write_space = sfw_sk_write_space;
	sk->sk_state_change = sfw_sk_state_change;
	hook->installed = true;
	write_unlock_bh(&sk->sk_callback_lock);
}

static void sfw_remove_sk_hook(struct socket *sock, struct sfw_sk_hook *hook)
{
	struct sock *sk;

	if (!sock || !sock->sk)
		return;
	sk = sock->sk;
	write_lock_bh(&sk->sk_callback_lock);
	if (hook->installed) {
		if (hook->orig_data_ready)
			sk->sk_data_ready = hook->orig_data_ready;
		if (hook->orig_write_space)
			sk->sk_write_space = hook->orig_write_space;
		if (hook->orig_state_change)
			sk->sk_state_change = hook->orig_state_change;
		rcu_assign_pointer(__sk_user_data(sk), NULL);
		hook->installed = false;
	}
	write_unlock_bh(&sk->sk_callback_lock);
}

static bool sfw_uid_quota_acquire_locked(u32 pub_uid)
{
	struct sfw_uid_quota *q;

	if (pub_uid == 0)
		return true;
	hash_for_each_possible(uid_quota_ht, q, node, pub_uid) {
		if (q->pub_uid == pub_uid) {
			if (q->count >= SFW_MAX_PER_UID_CONNS)
				return false;
			q->count++;
			return true;
		}
	}
	q = kzalloc(sizeof(*q), GFP_ATOMIC);
	if (!q)
		return false;
	q->pub_uid = pub_uid;
	q->count = 1;
	hash_add(uid_quota_ht, &q->node, pub_uid);
	return true;
}

static void sfw_uid_quota_release_locked(u32 pub_uid)
{
	struct sfw_uid_quota *q;
	struct hlist_node *tmp;

	if (pub_uid == 0)
		return;
	hash_for_each_possible_safe(uid_quota_ht, q, tmp, node, pub_uid) {
		if (q->pub_uid == pub_uid) {
			if (q->count > 1) {
				q->count--;
			} else {
				hash_del(&q->node);
				kfree(q);
			}
			return;
		}
	}
}

static void sfw_wake_accept_waiters_locked(struct sfw_conn_ctx *lctx)
{
	struct sfw_conn_ctx *w, *tmp;

	list_for_each_entry_safe(w, tmp, &lctx->accept_waiters, wait_node) {
		list_del_init(&w->wait_node);
		w->waiting_on_listener = NULL;
		sfw_schedule_ctx(w);
	}
}

static void sfw_register_token(struct sfw_conn_ctx *ctx)
{
	spin_lock_bh(&conn_table_lock);
	if (!ctx->dead && !ctx->in_token_ht && !ctx->is_ctrl_only) {
		hash_add(conn_token_ht, &ctx->token_node, ctx->token);
		ctx->in_token_ht = true;
	}
	spin_unlock_bh(&conn_table_lock);
}

static struct sfw_conn_ctx *sfw_lookup_by_token(
	u64 token, bool require_listener, struct task_struct *peer_task,
	const struct cred *req_cred)
{
	struct sfw_conn_ctx *iter, *found = NULL;

	if (token == 0)
		return NULL;
	spin_lock_bh(&conn_table_lock);
	hash_for_each_possible(conn_token_ht, iter, token_node, token) {
		if (iter->token == token && !iter->dead &&
		    (!require_listener || iter->is_listener)) {
			if (kref_get_unless_zero(&iter->ref))
				found = iter;
			break;
		}
	}
	spin_unlock_bh(&conn_table_lock);

	if (found && !pressure_sfw_principal_valid_match(&found->principal,
							 peer_task, req_cred)) {
		kref_put(&found->ref, sfw_ctx_release);
		return NULL;
	}
	return found;
}

static void sfw_teardown_ctx_locked(struct sfw_conn_ctx *ctx)
{
	bool drop_table_ref = false;

	lockdep_assert_held(&ctx->io_lock);
	ctx->dead = true;

	if (ctx->ip_sock) {
		sfw_remove_sk_hook(ctx->ip_sock, &ctx->ip_hook);
		sock_release(ctx->ip_sock);
		ctx->ip_sock = NULL;
	}
	if (ctx->unix_sock) {
		sfw_remove_sk_hook(ctx->unix_sock, &ctx->unix_hook);
		sock_release(ctx->unix_sock);
		ctx->unix_sock = NULL;
	}

	spin_lock_bh(&conn_table_lock);
	if (!list_empty(&ctx->wait_node)) {
		list_del_init(&ctx->wait_node);
		ctx->waiting_on_listener = NULL;
	}
	if (ctx->is_listener) {
		sfw_wake_accept_waiters_locked(ctx);
		ctx->is_listener = false;
	}
	if (ctx->in_token_ht) {
		hash_del(&ctx->token_node);
		ctx->in_token_ht = false;
	}
	if (ctx->in_table) {
		list_del_init(&ctx->all_node);
		ctx->in_table = false;
		sfw_uid_quota_release_locked(ctx->principal.pub_uid);
		atomic_dec(&sfw_active_conns);
		drop_table_ref = true;
	}
	spin_unlock_bh(&conn_table_lock);

	if (drop_table_ref)
		kref_put(&ctx->ref, sfw_ctx_release);
}

static bool sfw_unix_peer_dead(struct socket *sock)
{
	struct sock *sk, *peer;
	bool dead = true;

	if (!sock || !sock->sk)
		return true;
	sk = sock->sk;
	unix_state_lock(sk);
	peer = unix_peer(sk);
	if (peer && !sock_flag(peer, SOCK_DEAD))
		dead = false;
	unix_state_unlock(sk);
	return dead;
}

static void taint_client_remote(struct sfw_conn_ctx *ctx,
				struct task_struct *peer_task)
{
	pressure_taint_unix_sock_remote(ctx->unix_sock);
	if (peer_task)
		pressure_taint_task_remote(peer_task);
	else if (ctx->peer_pid) {
		struct task_struct *ot;

		rcu_read_lock();
		ot = pid_task(ctx->peer_pid, PIDTYPE_PID);
		if (ot && pressure_sfw_principal_valid_match(&ctx->principal,
							     ot,
							     __task_cred(ot)))
			pressure_taint_task_remote(ot);
		rcu_read_unlock();
	}
	ctx->auth_prov = PRESSURE_PROV_REMOTE;
	ctx->remote_tainted_done = true;
}

static void canonicalize_dst_v4(__be32 *addr)
{
	if (*addr == htonl(INADDR_ANY))
		*addr = htonl(INADDR_LOOPBACK);
}

static void canonicalize_dst_v6(struct in6_addr *addr6)
{
	if (ipv6_addr_any(addr6)) {
		memset(addr6, 0, sizeof(*addr6));
		addr6->s6_addr[15] = 1;
	} else if (ipv6_addr_v4mapped(addr6) &&
		   addr6->s6_addr32[3] == htonl(INADDR_ANY)) {
		addr6->s6_addr32[3] = htonl(INADDR_LOOPBACK);
	}
}

static bool ipv4_dst_is_local(__be32 addr)
{
	return ipv4_is_loopback(addr) ||
	       inet_addr_type(&init_net, addr) == RTN_LOCAL;
}

static int authorize_sfw_v4(struct task_struct *peer_task,
			    const struct cred *req_cred, u32 dir,
			    __be32 addr, u16 hport, const char *ifname,
			    u64 token)
{
	const char *eff_if = ifname;

	if (!req_cred)
		return -EACCES;
	if ((dir == SFW_DIR_CONNECT || dir == SFW_DIR_SEND) &&
	    !ipv4_is_loopback(addr) && ipv4_dst_is_local(addr) &&
	    pressure_sfw_effective_prov(peer_task, req_cred) ==
	    PRESSURE_PROV_REMOTE)
		addr = htonl(INADDR_LOOPBACK);
	return pressure_sfw_authorize(peer_task, req_cred, dir, addr, hport,
				      eff_if, token);
}

static int authorize_sfw_v6(struct task_struct *peer_task,
			    const struct cred *req_cred, u32 dir,
			    const struct in6_addr *addr6, u16 hport,
			    const char *ifname, u64 token)
{
	if (!req_cred)
		return -EACCES;
	if (ipv6_addr_v4mapped(addr6))
		return authorize_sfw_v4(peer_task, req_cred, dir,
					addr6->s6_addr32[3], hport, ifname,
					token);
	return pressure_sfw_authorize6(peer_task, req_cred, dir, addr6, hport,
				       ifname, token);
}

static int validate_and_bind_dev(struct socket *ip_sock, u16 family,
				 __be32 ipv4_addr,
				 const struct in6_addr *ipv6_addr,
				 const char *ifname, bool is_bind)
{
	const char *want = NULL;
	struct net_device *ndev;
	bool addr_lo = false;
	bool addr_any = false;
	int err;

	if (family == AF_INET6) {
		if (ipv6_addr) {
			addr_lo = ipv6_addr_loopback(ipv6_addr) ||
				  ipv6_addr_v4mapped_loopback(ipv6_addr);
			addr_any = ipv6_addr_any(ipv6_addr);
		}
	} else {
		addr_lo = ipv4_is_loopback(ipv4_addr);
		addr_any = (ipv4_addr == htonl(INADDR_ANY));
	}

	if (ifname && ifname[0]) {
		if (strcmp(ifname, "lo") == 0) {
			if (!addr_lo && !(is_bind && addr_any))
				return -EINVAL;
			want = "lo";
		} else {
			if (addr_lo)
				return -EINVAL;
			want = ifname;
		}
	} else if (addr_lo) {
		want = "lo";
	}

	if (!want)
		return 0;

	ndev = dev_get_by_name(&init_net, want);
	if (!ndev)
		return -ENODEV;

	err = sock_bindtoindex(ip_sock->sk, ndev->ifindex, true);
	dev_put(ndev);
	return err;
}

static void resolve_sender_task_cred(struct sfw_conn_ctx *ctx,
				     struct pid *sender_pid,
				     struct task_struct **task_out,
				     const struct cred **cred_out)
{
	struct task_struct *t = NULL;
	const struct cred *c = NULL;
	bool mismatch = false;

	rcu_read_lock();
	if (sender_pid) {
		struct task_struct *st = pid_task(sender_pid, PIDTYPE_PID);

		if (st) {
			if (pressure_sfw_principal_valid_match(&ctx->principal,
							       st,
							       __task_cred(st)))
				t = st;
			else
				mismatch = true;
		}
	}
	if (!t && !mismatch && ctx->peer_pid) {
		struct task_struct *pt = pid_task(ctx->peer_pid, PIDTYPE_PID);

		if (pt) {
			if (pressure_sfw_principal_valid_match(&ctx->principal,
							       pt,
							       __task_cred(pt)))
				t = pt;
			else
				mismatch = true;
		}
	}
	if (t) {
		get_task_struct(t);
		c = get_task_cred(t);
	} else if (!mismatch && ctx->peer_cred &&
		   pressure_sfw_principal_valid_match(&ctx->principal, NULL,
						      ctx->peer_cred)) {
		c = get_cred(ctx->peer_cred);
	}
	rcu_read_unlock();

	*task_out = t;
	*cred_out = c;
}

static int ksock_recv_nonblock_cred(struct socket *sock, void *buf, size_t len,
				    struct pid **sender_pid_out)
{
	char cbuf[CMSG_SPACE(sizeof(struct ucred))] __aligned(sizeof(long));
	struct msghdr msg = {
		.msg_control = cbuf,
		.msg_controllen = sizeof(cbuf),
	};
	struct kvec iov = { .iov_base = buf, .iov_len = len };
	int r;

	if (sender_pid_out)
		*sender_pid_out = NULL;
	if (!sock || !sock->sk)
		return -EBADF;

	memset(cbuf, 0, sizeof(cbuf));
	/*
	 * msg.msg_control_is_user is false: scm_recv_unix() writes kernel
	 * SCM_CREDENTIALS into cbuf while rejecting & freeing any SCM_RIGHTS
	 * file list with MSG_CTRUNC (zero init_files FD leak).
	 */
	r = kernel_recvmsg(sock, &msg, &iov, 1, len, MSG_DONTWAIT);
	if (msg.msg_flags & MSG_CTRUNC)
		return -EPERM;
	if (r > 0 && sender_pid_out) {
		size_t recvd_clen = sizeof(cbuf) - msg.msg_controllen;

		if (recvd_clen >= CMSG_LEN(sizeof(struct ucred))) {
			struct cmsghdr *cmsg = (struct cmsghdr *)cbuf;

			if (cmsg->cmsg_level == SOL_SOCKET &&
			    cmsg->cmsg_type == SCM_CREDENTIALS &&
			    cmsg->cmsg_len >= CMSG_LEN(sizeof(struct ucred))) {
				struct ucred uc;

				memcpy(&uc, CMSG_DATA(cmsg), sizeof(uc));
				if (uc.pid > 0) {
					rcu_read_lock();
					*sender_pid_out = get_pid(find_pid_ns(uc.pid, &init_pid_ns));
					rcu_read_unlock();
				}
			}
		}
	}
	return r;
}

static int ksock_send_nonblock(struct socket *sock, const void *buf, size_t len)
{
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
	struct kvec iov = { .iov_base = (void *)buf, .iov_len = len };

	return kernel_sendmsg(sock, &msg, &iov, 1, len);
}

/*
 * Emit a 1-byte readiness beacon on a LISTEN_NOTIFY AF_UNIX socket iff the
 * kernel listener has at least one connection ready to accept AND the client's
 * AF_UNIX receive queue does not already hold a beacon byte.
 */
static void sfw_refresh_listener_beacon(struct sfw_conn_ctx *lctx)
{
	struct file dummy_file = { .f_flags = O_NONBLOCK };
	__poll_t pmask;
	struct sock *usk, *peer;
	bool need_write = false;
	u8 beacon = 0x01;

	if (!lctx || lctx->mode != SFW_MODE_LISTEN_NOTIFY ||
	    !lctx->ip_sock || !lctx->ip_sock->ops ||
	    !lctx->ip_sock->ops->poll || !lctx->unix_sock ||
	    !lctx->unix_sock->sk)
		return;

	pmask = lctx->ip_sock->ops->poll(&dummy_file, lctx->ip_sock, NULL);
	if (!(pmask & (EPOLLIN | EPOLLRDNORM)))
		return;

	usk = lctx->unix_sock->sk;
	unix_state_lock(usk);
	peer = unix_peer(usk);
	if (peer && !sock_flag(peer, SOCK_DEAD) &&
	    skb_queue_empty(&peer->sk_receive_queue))
		need_write = true;
	unix_state_unlock(usk);

	if (need_write)
		(void)ksock_send_nonblock(lctx->unix_sock, &beacon, 1);
}

static void sfw_queue_resp(struct sfw_conn_ctx *ctx,
			   const struct sfw_resp_hdr *resp,
			   const void *payload, u32 payload_len,
			   enum sfw_conn_mode next_mode)
{
	memcpy(ctx->tx_hdr_buf, resp, sizeof(*resp));
	ctx->tx_hdr_len = sizeof(*resp);
	ctx->tx_hdr_off = 0;
	kvfree(ctx->tx_payload);
	ctx->tx_payload = NULL;
	ctx->tx_payload_len = 0;
	ctx->tx_payload_off = 0;
	ctx->next_mode_after_tx = next_mode;

	if (payload && payload_len > 0) {
		ctx->tx_payload = kvmalloc(payload_len, GFP_KERNEL);
		if (ctx->tx_payload) {
			memcpy(ctx->tx_payload, payload, payload_len);
			ctx->tx_payload_len = payload_len;
		} else {
			struct sfw_resp_hdr *er =
				(struct sfw_resp_hdr *)ctx->tx_hdr_buf;
			er->status = -ENOMEM;
			er->payload_len = 0;
			ctx->next_mode_after_tx = SFW_MODE_RPC;
		}
	}
}

static int sfw_flush_tx_resp(struct sfw_conn_ctx *ctx)
{
	while (ctx->tx_hdr_off < ctx->tx_hdr_len) {
		int r = ksock_send_nonblock(
			ctx->unix_sock, ctx->tx_hdr_buf + ctx->tx_hdr_off,
			ctx->tx_hdr_len - ctx->tx_hdr_off);
		if (r < 0)
			return r;
		if (r == 0)
			return -EPIPE;
		ctx->tx_hdr_off += (u32)r;
	}
	while (ctx->tx_payload_off < ctx->tx_payload_len) {
		int r = ksock_send_nonblock(
			ctx->unix_sock,
			(u8 *)ctx->tx_payload + ctx->tx_payload_off,
			ctx->tx_payload_len - ctx->tx_payload_off);
		if (r < 0)
			return r;
		if (r == 0)
			return -EPIPE;
		ctx->tx_payload_off += (u32)r;
	}

	kvfree(ctx->tx_payload);
	ctx->tx_payload = NULL;
	ctx->tx_hdr_len = 0;
	ctx->tx_hdr_off = 0;
	ctx->tx_payload_len = 0;
	ctx->tx_payload_off = 0;

	if (ctx->next_mode_after_tx != SFW_MODE_RPC) {
		ctx->mode = ctx->next_mode_after_tx;
		ctx->next_mode_after_tx = SFW_MODE_RPC;
	}
	return 0;
}

static u8 peek_sender_live_prov(struct sfw_conn_ctx *ctx,
				struct pid *sender_pid)
{
	struct task_struct *t = NULL;
	const struct cred *c = NULL;
	u8 prov;

	if (ctx->auth_prov == PRESSURE_PROV_REMOTE)
		return PRESSURE_PROV_REMOTE;

	rcu_read_lock();
	if (sender_pid)
		t = pid_task(sender_pid, PIDTYPE_PID);
	if (!t && ctx->peer_pid)
		t = pid_task(ctx->peer_pid, PIDTYPE_PID);
	c = t ? __task_cred(t) : ctx->peer_cred;
	prov = pressure_sfw_effective_prov(t, c);
	rcu_read_unlock();
	return prov;
}

static int sfw_enter_stream_pipe_prep(struct sfw_conn_ctx *ctx,
				      struct task_struct *peer_task)
{
	if (!ctx->pipe_buf) {
		ctx->pipe_buf = kvmalloc(2 * SFW_PIPE_CHUNK, GFP_KERNEL);
		if (!ctx->pipe_buf)
			return -ENOMEM;
	}
	if (ctx->remote_peer)
		taint_client_remote(ctx, peer_task);
	ctx->auth_policy_gen = pressure_get_policy_gen();
	ctx->auth_prov = peek_sender_live_prov(ctx, NULL);
	sfw_register_token(ctx);
	return 0;
}

static int sfw_reverify_stream_dir(struct sfw_conn_ctx *ctx, u32 dir,
				   struct pid *sender_pid)
{
	u64 cur_gen = pressure_get_policy_gen();
	pid_t spid = sender_pid ? pid_vnr(sender_pid) : 0;
	u8 live_prov = peek_sender_live_prov(ctx, sender_pid);
	struct task_struct *peer_task = NULL;
	const struct cred *req_cred = NULL;
	int err;

	if (cur_gen == ctx->auth_policy_gen &&
	    live_prov == ctx->auth_prov &&
	    (dir == SFW_DIR_RECV || (spid > 0 && spid == ctx->last_sender_pid)) &&
	    ctx->principal.session_priv_id == 0)
		return 0;

	resolve_sender_task_cred(ctx, sender_pid, &peer_task, &req_cred);
	if (ctx->family == AF_INET6)
		err = authorize_sfw_v6(peer_task, req_cred, dir,
				       &ctx->bound_or_peer_ip6,
				       ctx->bound_or_peer_port,
				       ctx->ifname, ctx->token);
	else
		err = authorize_sfw_v4(peer_task, req_cred, dir,
				       ctx->bound_or_peer_ip,
				       ctx->bound_or_peer_port,
				       ctx->ifname, ctx->token);
	if (req_cred)
		put_cred(req_cred);
	if (peer_task)
		put_task_struct(peer_task);

	if (err == 0) {
		ctx->auth_policy_gen = cur_gen;
		ctx->auth_prov = live_prov;
		if (spid > 0)
			ctx->last_sender_pid = spid;
	}
	return err;
}

static int apply_sfw_setsockopt(struct sock *sk, u16 opt, int val)
{
	int err = 0;

	if (!sk)
		return -EBADF;
	lock_sock(sk);
	switch (opt) {
	case SFW_SOCKOPT_REUSEADDR:
		if (inet_sk(sk)->inet_num != 0)
			err = -EINVAL;
		else if (val)
			sock_set_reuseaddr(sk);
		break;
	case SFW_SOCKOPT_REUSEPORT:
		if (inet_sk(sk)->inet_num != 0)
			err = -EINVAL;
		else if (val)
			sock_set_reuseport(sk);
		break;
	case SFW_SOCKOPT_KEEPALIVE:
		if (val)
			sock_set_keepalive(sk);
		break;
	case SFW_SOCKOPT_BROADCAST:
		sock_valbool_flag(sk, SOCK_BROADCAST, val != 0);
		break;
	case SFW_SOCKOPT_TCP_NODELAY:
		if (sk_is_tcp(sk) && val)
			tcp_sock_set_nodelay(sk);
		break;
	case SFW_SOCKOPT_IPV6_V6ONLY:
		if (sk->sk_family != AF_INET6 || inet_sk(sk)->inet_num != 0)
			err = -EINVAL;
		else
			sk->sk_ipv6only = val ? 1 : 0;
		break;
	default:
		err = -ENOPROTOOPT;
		break;
	}
	release_sock(sk);
	return err;
}

/*
 * Execute a control / datagram operation on target context @tctx when invoked
 * via SFW_FLAG_CTRL_BY_TOKEN over a control channel.
 */
static void sfw_exec_ctrl_op(struct sfw_conn_ctx *tctx,
			     struct sfw_req_hdr *req,
			     const void *req_payload,
			     struct task_struct *peer_task,
			     const struct cred *req_cred,
			     struct sfw_resp_hdr *resp)
{
	int err = 0;

	mutex_lock_nested(&tctx->io_lock, SINGLE_DEPTH_NESTING);
	if (tctx->dead || !tctx->ip_sock) {
		resp->status = -EBADF;
		goto out_unlock;
	}

	if (!req_cred) {
		resp->status = -EACCES;
		goto out_unlock;
	}

	switch (req->op) {
	case SFW_OP_BIND: {
		u16 fam = tctx->family ? tctx->family :
			  ((req->family == AF_INET6) ? AF_INET6 : AF_INET);
		u16 hport = ntohs(req->port);

		if (hport > 0 && inet_port_requires_bind_service(&init_net, hport) &&
		    (!req_cred || req_cred->user_ns != &init_user_ns ||
		     !cap_raised(req_cred->cap_effective, CAP_NET_BIND_SERVICE))) {
			resp->status = -EACCES;
			break;
		}
		if (fam == AF_INET6) {
			struct in6_addr addr6;
			struct sockaddr_in6 sin6 = {
				.sin6_family = AF_INET6,
				.sin6_port = req->port,
			};

			memcpy(&addr6, req->ipv6_addr, 16);
			sin6.sin6_addr = addr6;
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_BIND, &addr6,
					       hport, req->ifname,
					       tctx->token);
			if (err == 0 && ipv6_addr_any(&addr6) &&
			    tctx->ip_sock->sk &&
			    !ipv6_only_sock(tctx->ip_sock->sk))
				err = authorize_sfw_v4(peer_task, req_cred,
						       SFW_DIR_BIND,
						       htonl(INADDR_ANY),
						       hport, req->ifname,
						       tctx->token);
			if (err == 0)
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET6, 0, &addr6,
							    req->ifname, true);
			if (err == 0)
				err = kernel_bind(tctx->ip_sock,
						  (struct sockaddr_unsized *)&sin6,
						  sizeof(sin6));
			if (err == 0) {
				tctx->family = AF_INET6;
				tctx->bound_or_peer_ip6 = addr6;
				tctx->bound_or_peer_port = hport;
				strscpy(tctx->ifname, req->ifname,
					sizeof(tctx->ifname));
				resp->family = AF_INET6;
				resp->handle_token = tctx->token;
			}
		} else {
			struct sockaddr_in sin = {
				.sin_family = AF_INET,
				.sin_addr.s_addr = req->ipv4_addr,
				.sin_port = req->port,
			};

			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_BIND,
					       req->ipv4_addr, hport,
					       req->ifname, tctx->token);
			if (err == 0)
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET,
							    req->ipv4_addr,
							    NULL, req->ifname,
							    true);
			if (err == 0)
				err = kernel_bind(tctx->ip_sock,
						  (struct sockaddr_unsized *)&sin,
						  sizeof(sin));
			if (err == 0) {
				tctx->family = AF_INET;
				tctx->bound_or_peer_ip = req->ipv4_addr;
				tctx->bound_or_peer_port = hport;
				strscpy(tctx->ifname, req->ifname,
					sizeof(tctx->ifname));
				resp->family = AF_INET;
				resp->handle_token = tctx->token;
			}
		}
		resp->status = err;
		break;
	}
	case SFW_OP_CONNECT: {
		if (tctx->sock_type != SOCK_DGRAM) {
			resp->status = -EOPNOTSUPP;
			break;
		}
		if (tctx->family == AF_INET6 || req->family == AF_INET6) {
			struct in6_addr dst6;
			struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };

			memcpy(&dst6, req->ipv6_addr, 16);
			canonicalize_dst_v6(&dst6);
			sfw_apply_broker_dnat6(&dst6, &req->port, req->ifname);
			canonicalize_dst_v6(&dst6);
			sin6.sin6_addr = dst6;
			sin6.sin6_port = req->port;
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_CONNECT, &dst6,
					       ntohs(req->port),
					       req->ifname, tctx->token);
			if (err == 0)
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET6, 0, &dst6,
							    req->ifname, false);
			if (err == 0)
				err = kernel_connect(tctx->ip_sock,
						     (struct sockaddr_unsized *)&sin6,
						     sizeof(sin6), O_NONBLOCK);
			if (err == 0) {
				bool rem = !(ipv6_addr_loopback(&dst6) ||
					     ipv6_addr_v4mapped_loopback(&dst6));

				tctx->bound_or_peer_ip6 = dst6;
				tctx->bound_or_peer_port = ntohs(req->port);
				strscpy(tctx->ifname, req->ifname,
					sizeof(tctx->ifname));
				tctx->remote_peer = tctx->remote_peer || rem;
			}
		} else {
			struct sockaddr_in sin = { .sin_family = AF_INET };

			canonicalize_dst_v4(&req->ipv4_addr);
			sfw_apply_broker_dnat(&req->ipv4_addr, &req->port,
					      req->ifname);
			canonicalize_dst_v4(&req->ipv4_addr);
			sin.sin_addr.s_addr = req->ipv4_addr;
			sin.sin_port = req->port;
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_CONNECT,
					       req->ipv4_addr,
					       ntohs(req->port),
					       req->ifname, tctx->token);
			if (err == 0)
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET,
							    req->ipv4_addr,
							    NULL, req->ifname,
							    false);
			if (err == 0)
				err = kernel_connect(tctx->ip_sock,
						     (struct sockaddr_unsized *)&sin,
						     sizeof(sin), O_NONBLOCK);
			if (err == 0) {
				bool rem = !ipv4_is_loopback(req->ipv4_addr);

				tctx->bound_or_peer_ip = req->ipv4_addr;
				tctx->bound_or_peer_port = ntohs(req->port);
				strscpy(tctx->ifname, req->ifname,
					sizeof(tctx->ifname));
				tctx->remote_peer = tctx->remote_peer || rem;
			}
		}
		resp->status = err;
		break;
	}
	case SFW_OP_SEND: {
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT,
		};
		struct kvec iov = {
			.iov_base = (void *)req_payload,
			.iov_len  = req->payload_len,
		};

		if (tctx->family == AF_INET6)
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_SEND,
					       &tctx->bound_or_peer_ip6,
					       tctx->bound_or_peer_port,
					       tctx->ifname, tctx->token);
		else
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_SEND,
					       tctx->bound_or_peer_ip,
					       tctx->bound_or_peer_port,
					       tctx->ifname, tctx->token);
		if (err < 0) {
			resp->status = err;
			break;
		}
		resp->status = kernel_sendmsg(tctx->ip_sock, &msg, &iov, 1,
					      req->payload_len);
		break;
	}
	case SFW_OP_SENDTO: {
		struct sockaddr_in sin = { .sin_family = AF_INET };
		struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT,
		};
		struct kvec iov = {
			.iov_base = (void *)req_payload,
			.iov_len  = req->payload_len,
		};
		u16 fam = (req->family == AF_INET6 ||
			   tctx->family == AF_INET6) ? AF_INET6 : AF_INET;
		const char *eff_if = req->ifname[0] ? req->ifname : tctx->ifname;

		if (fam == AF_INET6) {
			struct in6_addr dst6;

			memcpy(&dst6, req->ipv6_addr, 16);
			canonicalize_dst_v6(&dst6);
			sfw_apply_broker_dnat6(&dst6, &req->port, eff_if);
			canonicalize_dst_v6(&dst6);
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_SEND, &dst6,
					       ntohs(req->port),
					       eff_if, tctx->token);
			if (err == 0 && req->ifname[0])
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET6, 0, &dst6,
							    req->ifname, false);
			if (err < 0) {
				resp->status = err;
				break;
			}
			sin6.sin6_addr = dst6;
			sin6.sin6_port = req->port;
			msg.msg_name = &sin6;
			msg.msg_namelen = sizeof(sin6);
		} else {
			canonicalize_dst_v4(&req->ipv4_addr);
			sfw_apply_broker_dnat(&req->ipv4_addr, &req->port,
					      eff_if);
			canonicalize_dst_v4(&req->ipv4_addr);
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_SEND,
					       req->ipv4_addr,
					       ntohs(req->port),
					       eff_if, tctx->token);
			if (err == 0 && req->ifname[0])
				err = validate_and_bind_dev(tctx->ip_sock,
							    AF_INET,
							    req->ipv4_addr,
							    NULL, req->ifname,
							    false);
			if (err < 0) {
				resp->status = err;
				break;
			}
			sin.sin_addr.s_addr = req->ipv4_addr;
			sin.sin_port = req->port;
			msg.msg_name = &sin;
			msg.msg_namelen = sizeof(sin);
		}
		resp->status = kernel_sendmsg(tctx->ip_sock, &msg, &iov, 1,
					      req->payload_len);
		break;
	}
	case SFW_OP_GETSOCKNAME:
	case SFW_OP_GETPEERNAME: {
		struct sockaddr_storage ss = {};

		err = (req->op == SFW_OP_GETSOCKNAME) ?
		      kernel_getsockname(tctx->ip_sock, (struct sockaddr *)&ss) :
		      kernel_getpeername(tctx->ip_sock, (struct sockaddr *)&ss);
		if (err < 0) {
			resp->status = err;
			break;
		}
		if (ss.ss_family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

			resp->family = AF_INET6;
			memcpy(resp->peer_addr6, &s6->sin6_addr, 16);
			resp->peer_port = s6->sin6_port;
		} else {
			struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

			resp->family = AF_INET;
			resp->peer_addr = s4->sin_addr.s_addr;
			resp->peer_port = s4->sin_port;
		}
		resp->status = 0;
		break;
	}
	case SFW_OP_SETSOCKOPT:
		resp->status = apply_sfw_setsockopt(tctx->ip_sock->sk,
						    req->proto,
						    (int)req->payload_len);
		break;
	case SFW_OP_GETSOCKOPT: {
		struct sock *sk = tctx->ip_sock->sk;

		if (!sk) {
			resp->status = -EBADF;
			break;
		}
		switch (req->proto) {
		case SFW_SOCKOPT_ERROR:
			resp->status = 0;
			resp->payload_len = (u32)sock_error(sk);
			break;
		case SFW_SOCKOPT_TYPE:
			resp->status = 0;
			resp->payload_len = (u32)sk->sk_type;
			break;
		default:
			resp->status = -ENOPROTOOPT;
			break;
		}
		break;
	}
	case SFW_OP_SHUTDOWN: {
		if (req->payload_len > SHUT_RDWR) {
			resp->status = -EINVAL;
			break;
		}
		resp->status = kernel_sock_shutdown(
			tctx->ip_sock, (enum sock_shutdown_cmd)req->payload_len);
		if (resp->status == 0 && tctx->unix_sock) {
			if (req->payload_len == SHUT_RD ||
			    req->payload_len == SHUT_RDWR)
				kernel_sock_shutdown(tctx->unix_sock, SHUT_WR);
			if (req->payload_len == SHUT_WR ||
			    req->payload_len == SHUT_RDWR)
				tctx->out_eof = true;
		}
		break;
	}
	default:
		resp->status = -EOPNOTSUPP;
		break;
	}

out_unlock:
	mutex_unlock(&tctx->io_lock);
}

/*
 * Process one complete RPC request on @ctx (either newly read or resumed from
 * ctx->pending_req when an async socket event arrives).
 * Returns true if the request stayed pending (waiting on async socket I/O).
 */
static bool sfw_dispatch_rpc(struct sfw_conn_ctx *ctx, struct sfw_req_hdr *req,
			     const void *req_payload, struct pid *sender_pid,
			     void *scratch_buf)
{
	struct sfw_resp_hdr resp = { .magic = SFW_PROTO_MAGIC };
	enum sfw_conn_mode next_mode = SFW_MODE_RPC;
	struct task_struct *peer_task = NULL;
	const struct cred *req_cred = NULL;
	void *resp_payload = NULL;
	u32 resp_payload_len = 0;
	bool stayed_pending = false;
	int err;

	req->ifname[sizeof(req->ifname) - 1] = '\0';
	resolve_sender_task_cred(ctx, sender_pid, &peer_task, &req_cred);
	if (!req_cred && req->op != SFW_OP_CLOSE) {
		resp.status = -EACCES;
		goto send_resp;
	}

	if (req->flags & SFW_FLAG_CTRL_BY_TOKEN) {
		struct sfw_conn_ctx *tctx;

		if (ctx->ip_sock) {
			resp.status = -EINVAL;
			goto send_resp;
		}
		ctx->is_ctrl_only = true;
		tctx = sfw_lookup_by_token(req->listener_token, false,
					   peer_task, req_cred);
		if (!tctx || tctx == ctx) {
			if (tctx)
				kref_put(&tctx->ref, sfw_ctx_release);
			resp.status = -EACCES;
			goto send_resp;
		}
		sfw_exec_ctrl_op(tctx, req, req_payload, peer_task, req_cred,
				 &resp);
		kref_put(&tctx->ref, sfw_ctx_release);
		goto send_resp;
	}

	if (ctx->is_ctrl_only && req->op != SFW_OP_CLOSE) {
		resp.status = -EINVAL;
		goto send_resp;
	}

	switch (req->op) {
	case SFW_OP_OPEN: {
		int stype = req->sock_type ? req->sock_type : SOCK_STREAM;
		int proto = req->proto;
		u16 fam = req->family ? req->family : AF_INET;

		if (ctx->ip_sock) {
			resp.status = -EALREADY;
			break;
		}
		if (fam != AF_INET && fam != AF_INET6) {
			resp.status = -EAFNOSUPPORT;
			break;
		}
		if (stype != SOCK_STREAM && stype != SOCK_DGRAM) {
			resp.status = -ESOCKTNOSUPPORT;
			break;
		}
		if (stype == SOCK_STREAM && proto != 0 && proto != IPPROTO_TCP) {
			resp.status = -EPROTONOSUPPORT;
			break;
		}
		if (stype == SOCK_DGRAM && proto != 0 && proto != IPPROTO_UDP) {
			resp.status = -EPROTONOSUPPORT;
			break;
		}
		err = sock_create_kern(&init_net, fam, stype, proto,
				       &ctx->ip_sock);
		if (err == 0) {
			ctx->family = fam;
			ctx->sock_type = (u16)stype;
			ctx->ip_sock->file = NULL;
			sock_set_reuseaddr(ctx->ip_sock->sk);
			sfw_install_sk_hook(ctx, ctx->ip_sock, &ctx->ip_hook);
			sfw_register_token(ctx);
			resp.family = fam;
			resp.handle_token = ctx->token;
			if ((req->flags & SFW_FLAG_DGRAM_PIPE) &&
			    stype == SOCK_DGRAM)
				next_mode = SFW_MODE_DGRAM_PIPE;
		}
		resp.status = err;
		break;
	}
	case SFW_OP_BIND: {
		u16 fam = ctx->family ? ctx->family :
			  ((req->family == AF_INET6) ? AF_INET6 : AF_INET);
		u16 hport = ntohs(req->port);

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		if (hport > 0 && inet_port_requires_bind_service(&init_net, hport) &&
		    (!req_cred || req_cred->user_ns != &init_user_ns ||
		     !cap_raised(req_cred->cap_effective, CAP_NET_BIND_SERVICE))) {
			resp.status = -EACCES;
			break;
		}
		if (fam == AF_INET6) {
			struct in6_addr addr6;
			struct sockaddr_in6 sin6 = {
				.sin6_family = AF_INET6,
				.sin6_port = req->port,
			};

			memcpy(&addr6, req->ipv6_addr, 16);
			sin6.sin6_addr = addr6;
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_BIND, &addr6,
					       hport, req->ifname,
					       ctx->token);
			if (err == 0 && ipv6_addr_any(&addr6) &&
			    ctx->ip_sock->sk &&
			    !ipv6_only_sock(ctx->ip_sock->sk))
				err = authorize_sfw_v4(peer_task, req_cred,
						       SFW_DIR_BIND,
						       htonl(INADDR_ANY),
						       hport, req->ifname,
						       ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			err = validate_and_bind_dev(ctx->ip_sock, AF_INET6,
						    0, &addr6, req->ifname,
						    true);
			if (err == 0)
				err = kernel_bind(ctx->ip_sock,
						  (struct sockaddr_unsized *)&sin6,
						  sizeof(sin6));
			if (err == 0) {
				ctx->family = AF_INET6;
				ctx->bound_or_peer_ip6 = addr6;
				ctx->bound_or_peer_port = hport;
				strscpy(ctx->ifname, req->ifname,
					sizeof(ctx->ifname));
				resp.family = AF_INET6;
				resp.handle_token = ctx->token;
			}
			resp.status = err;
		} else {
			struct sockaddr_in sin = {
				.sin_family = AF_INET,
				.sin_addr.s_addr = req->ipv4_addr,
				.sin_port = req->port,
			};

			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_BIND,
					       req->ipv4_addr, hport,
					       req->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			err = validate_and_bind_dev(ctx->ip_sock, AF_INET,
						    req->ipv4_addr, NULL,
						    req->ifname, true);
			if (err == 0)
				err = kernel_bind(ctx->ip_sock,
						  (struct sockaddr_unsized *)&sin,
						  sizeof(sin));
			if (err == 0) {
				ctx->family = AF_INET;
				ctx->bound_or_peer_ip = req->ipv4_addr;
				ctx->bound_or_peer_port = hport;
				strscpy(ctx->ifname, req->ifname,
					sizeof(ctx->ifname));
				resp.family = AF_INET;
				resp.handle_token = ctx->token;
			}
			resp.status = err;
		}
		break;
	}
	case SFW_OP_LISTEN: {
		if (!ctx->ip_sock || ctx->sock_type != SOCK_STREAM) {
			resp.status = -EBADF;
			break;
		}
		err = kernel_listen(ctx->ip_sock, 128);
		if (err == 0) {
			spin_lock_bh(&conn_table_lock);
			ctx->is_listener = true;
			spin_unlock_bh(&conn_table_lock);
			sfw_register_token(ctx);
			resp.handle_token = ctx->token;
			if (req->flags & SFW_FLAG_NOTIFY_READY)
				next_mode = SFW_MODE_LISTEN_NOTIFY;
		}
		resp.status = err;
		break;
	}
	case SFW_OP_ACCEPT: {
		struct sfw_conn_ctx *lctx;
		struct socket *newsock = NULL;

		if (ctx->ip_sock) {
			resp.status = -EALREADY;
			break;
		}
		lctx = sfw_lookup_by_token(req->listener_token, true,
					   peer_task, req_cred);
		if (!lctx || !lctx->ip_sock) {
			if (lctx)
				kref_put(&lctx->ref, sfw_ctx_release);
			resp.status = -EACCES;
			break;
		}

		err = kernel_accept(lctx->ip_sock, &newsock, SOCK_NONBLOCK);
		if (err == -EAGAIN && !(req->flags & SFW_FLAG_NONBLOCK)) {
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				kref_put(&lctx->ref, sfw_ctx_release);
				ctx->dead = true;
				break;
			}
			spin_lock_bh(&conn_table_lock);
			if (!lctx->dead && !ctx->dead &&
			    list_empty(&ctx->wait_node)) {
				list_add_tail(&ctx->wait_node,
					      &lctx->accept_waiters);
				ctx->waiting_on_listener = lctx;
				stayed_pending = true;
			}
			spin_unlock_bh(&conn_table_lock);
			/* Re-check once after arming wait_node to avoid lost wakeup */
			if (stayed_pending) {
				struct file df = { .f_flags = O_NONBLOCK };
				__poll_t pm = lctx->ip_sock->ops->poll(
					&df, lctx->ip_sock, NULL);
				if (pm & (EPOLLIN | EPOLLRDNORM | EPOLLERR))
					sfw_schedule_ctx(ctx);
			}
			kref_put(&lctx->ref, sfw_ctx_release);
			if (stayed_pending)
				goto out_pending;
			resp.status = -ECONNABORTED;
			break;
		}

		sfw_refresh_listener_beacon(lctx);
		if (err < 0) {
			kref_put(&lctx->ref, sfw_ctx_release);
			resp.status = err;
			break;
		}
		newsock->file = NULL;
		if (lctx->family == AF_INET6) {
			struct sockaddr_in6 psin6 = {};

			kernel_getpeername(newsock, (struct sockaddr *)&psin6);
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_RECV,
					       &psin6.sin6_addr,
					       ntohs(psin6.sin6_port),
					       lctx->ifname, ctx->token);
			if (err < 0) {
				sock_release(newsock);
				kref_put(&lctx->ref, sfw_ctx_release);
				resp.status = err;
				break;
			}
			ctx->ip_sock = newsock;
			ctx->family = AF_INET6;
			ctx->sock_type = SOCK_STREAM;
			ctx->bound_or_peer_ip6 = psin6.sin6_addr;
			ctx->bound_or_peer_port = ntohs(psin6.sin6_port);
			strscpy(ctx->ifname, lctx->ifname, sizeof(ctx->ifname));
			ctx->remote_peer = !(ipv6_addr_loopback(&psin6.sin6_addr) ||
					     ipv6_addr_v4mapped_loopback(&psin6.sin6_addr));
			if (ctx->remote_peer)
				taint_client_remote(ctx, peer_task);

			resp.status = 0;
			resp.family = AF_INET6;
			memcpy(resp.peer_addr6, &psin6.sin6_addr, 16);
			resp.peer_port = psin6.sin6_port;
			resp.handle_token = ctx->token;
		} else {
			struct sockaddr_in psin = {};

			kernel_getpeername(newsock, (struct sockaddr *)&psin);
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_RECV,
					       psin.sin_addr.s_addr,
					       ntohs(psin.sin_port),
					       lctx->ifname, ctx->token);
			if (err < 0) {
				sock_release(newsock);
				kref_put(&lctx->ref, sfw_ctx_release);
				resp.status = err;
				break;
			}
			ctx->ip_sock = newsock;
			ctx->family = AF_INET;
			ctx->sock_type = SOCK_STREAM;
			ctx->bound_or_peer_ip = psin.sin_addr.s_addr;
			ctx->bound_or_peer_port = ntohs(psin.sin_port);
			strscpy(ctx->ifname, lctx->ifname, sizeof(ctx->ifname));
			ctx->remote_peer = !ipv4_is_loopback(psin.sin_addr.s_addr);
			if (ctx->remote_peer)
				taint_client_remote(ctx, peer_task);

			resp.status = 0;
			resp.family = AF_INET;
			resp.peer_addr = psin.sin_addr.s_addr;
			resp.peer_port = psin.sin_port;
			resp.handle_token = ctx->token;
		}
		kref_put(&lctx->ref, sfw_ctx_release);

		sfw_install_sk_hook(ctx, ctx->ip_sock, &ctx->ip_hook);
		sfw_register_token(ctx);
		if (req->flags & SFW_FLAG_STREAM_PIPE) {
			err = sfw_enter_stream_pipe_prep(ctx, peer_task);
			if (err < 0) {
				resp.status = err;
				break;
			}
			next_mode = SFW_MODE_STREAM_PIPE;
		}
		break;
	}
	case SFW_OP_CONNECT: {
		u16 fam = (req->family == AF_INET6 ||
			   ctx->family == AF_INET6) ? AF_INET6 : AF_INET;

		if (ctx->waiting_connect) {
			struct sock *sk = ctx->ip_sock ? ctx->ip_sock->sk : NULL;

			if (!sk) {
				ctx->waiting_connect = false;
				resp.status = -EBADF;
				break;
			}
			err = sock_error(sk);
			if (err) {
				ctx->waiting_connect = false;
				resp.status = err;
				break;
			}
			if (sk->sk_state == TCP_ESTABLISHED) {
				ctx->waiting_connect = false;
				resp.status = 0;
				resp.family = ctx->family;
				resp.handle_token = ctx->token;
				if ((req->flags & SFW_FLAG_STREAM_PIPE) &&
				    ctx->sock_type == SOCK_STREAM) {
					err = sfw_enter_stream_pipe_prep(
						ctx, peer_task);
					if (err < 0)
						resp.status = err;
					else
						next_mode = SFW_MODE_STREAM_PIPE;
				}
				break;
			}
			if (sk->sk_state == TCP_CLOSE) {
				ctx->waiting_connect = false;
				resp.status = -ECONNREFUSED;
				break;
			}
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				ctx->waiting_connect = false;
				ctx->dead = true;
				break;
			}
			stayed_pending = true;
			goto out_pending;
		}

		if (fam == AF_INET6) {
			struct in6_addr dst6;
			struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };

			memcpy(&dst6, req->ipv6_addr, 16);
			canonicalize_dst_v6(&dst6);
			sfw_apply_broker_dnat6(&dst6, &req->port, req->ifname);
			canonicalize_dst_v6(&dst6);
			sin6.sin6_addr = dst6;
			sin6.sin6_port = req->port;
			if (!ctx->ip_sock) {
				err = sock_create_kern(&init_net, AF_INET6,
						       SOCK_STREAM, 0,
						       &ctx->ip_sock);
				if (err < 0) {
					resp.status = err;
					break;
				}
				ctx->ip_sock->file = NULL;
				ctx->family = AF_INET6;
				ctx->sock_type = SOCK_STREAM;
				sfw_install_sk_hook(ctx, ctx->ip_sock,
						    &ctx->ip_hook);
				sfw_register_token(ctx);
			}
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_CONNECT, &dst6,
					       ntohs(req->port),
					       req->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			err = validate_and_bind_dev(ctx->ip_sock, AF_INET6, 0,
						    &dst6, req->ifname, false);
			if (err == 0)
				err = kernel_connect(ctx->ip_sock,
						     (struct sockaddr_unsized *)&sin6,
						     sizeof(sin6), O_NONBLOCK);
			if (err == 0 || err == -EINPROGRESS) {
				bool rem = !(ipv6_addr_loopback(&dst6) ||
					     ipv6_addr_v4mapped_loopback(&dst6));

				ctx->family = AF_INET6;
				ctx->bound_or_peer_ip6 = dst6;
				ctx->bound_or_peer_port = ntohs(req->port);
				strscpy(ctx->ifname, req->ifname,
					sizeof(ctx->ifname));
				ctx->remote_peer = ctx->remote_peer || rem;
			}
			if (err == -EINPROGRESS &&
			    !(req->flags & SFW_FLAG_NONBLOCK)) {
				ctx->waiting_connect = true;
				stayed_pending = true;
				goto out_pending;
			}
			if (err == 0) {
				resp.family = AF_INET6;
				resp.handle_token = ctx->token;
				if ((req->flags & SFW_FLAG_STREAM_PIPE) &&
				    ctx->sock_type == SOCK_STREAM) {
					err = sfw_enter_stream_pipe_prep(
						ctx, peer_task);
					if (err == 0)
						next_mode = SFW_MODE_STREAM_PIPE;
				}
			}
			resp.status = err;
		} else {
			struct sockaddr_in sin = { .sin_family = AF_INET };

			canonicalize_dst_v4(&req->ipv4_addr);
			sfw_apply_broker_dnat(&req->ipv4_addr, &req->port,
					      req->ifname);
			canonicalize_dst_v4(&req->ipv4_addr);
			sin.sin_addr.s_addr = req->ipv4_addr;
			sin.sin_port = req->port;
			if (!ctx->ip_sock) {
				err = sock_create_kern(&init_net, AF_INET,
						       SOCK_STREAM, 0,
						       &ctx->ip_sock);
				if (err < 0) {
					resp.status = err;
					break;
				}
				ctx->ip_sock->file = NULL;
				ctx->family = AF_INET;
				ctx->sock_type = SOCK_STREAM;
				sfw_install_sk_hook(ctx, ctx->ip_sock,
						    &ctx->ip_hook);
				sfw_register_token(ctx);
			}
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_CONNECT,
					       req->ipv4_addr,
					       ntohs(req->port),
					       req->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			err = validate_and_bind_dev(ctx->ip_sock, AF_INET,
						    req->ipv4_addr, NULL,
						    req->ifname, false);
			if (err == 0)
				err = kernel_connect(ctx->ip_sock,
						     (struct sockaddr_unsized *)&sin,
						     sizeof(sin), O_NONBLOCK);
			if (err == 0 || err == -EINPROGRESS) {
				bool rem = !ipv4_is_loopback(req->ipv4_addr);

				ctx->family = AF_INET;
				ctx->bound_or_peer_ip = req->ipv4_addr;
				ctx->bound_or_peer_port = ntohs(req->port);
				strscpy(ctx->ifname, req->ifname,
					sizeof(ctx->ifname));
				ctx->remote_peer = ctx->remote_peer || rem;
			}
			if (err == -EINPROGRESS &&
			    !(req->flags & SFW_FLAG_NONBLOCK)) {
				ctx->waiting_connect = true;
				stayed_pending = true;
				goto out_pending;
			}
			if (err == 0) {
				resp.family = AF_INET;
				resp.handle_token = ctx->token;
				if ((req->flags & SFW_FLAG_STREAM_PIPE) &&
				    ctx->sock_type == SOCK_STREAM) {
					err = sfw_enter_stream_pipe_prep(
						ctx, peer_task);
					if (err == 0)
						next_mode = SFW_MODE_STREAM_PIPE;
				}
			}
			resp.status = err;
		}
		break;
	}
	case SFW_OP_SEND: {
		struct msghdr msg = { .msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT };
		struct kvec iov = {
			.iov_base = (void *)req_payload,
			.iov_len  = req->payload_len,
		};
		int rlen;

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		if (ctx->family == AF_INET6)
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_SEND,
					       &ctx->bound_or_peer_ip6,
					       ctx->bound_or_peer_port,
					       ctx->ifname, ctx->token);
		else
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_SEND,
					       ctx->bound_or_peer_ip,
					       ctx->bound_or_peer_port,
					       ctx->ifname, ctx->token);
		if (err < 0) {
			resp.status = err;
			break;
		}
		rlen = kernel_sendmsg(ctx->ip_sock, &msg, &iov, 1,
				      req->payload_len);
		if (rlen == -EAGAIN && !(req->flags & SFW_FLAG_NONBLOCK)) {
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				ctx->dead = true;
				break;
			}
			stayed_pending = true;
			goto out_pending;
		}
		resp.status = rlen;
		break;
	}
	case SFW_OP_RECV: {
		struct sockaddr_storage pss = {};
		struct msghdr msg = {};
		u32 cap = min_t(u32, req->payload_len, SFW_MAX_PAYLOAD);
		struct kvec iov = { .iov_base = scratch_buf, .iov_len = cap };
		int rlen;

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		if (ctx->sock_type == SOCK_DGRAM) {
			msg.msg_name = &pss;
			msg.msg_namelen = sizeof(pss);
		} else {
			if (ctx->family == AF_INET6)
				err = authorize_sfw_v6(peer_task, req_cred,
						       SFW_DIR_RECV,
						       &ctx->bound_or_peer_ip6,
						       ctx->bound_or_peer_port,
						       ctx->ifname, ctx->token);
			else
				err = authorize_sfw_v4(peer_task, req_cred,
						       SFW_DIR_RECV,
						       ctx->bound_or_peer_ip,
						       ctx->bound_or_peer_port,
						       ctx->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
		}
		rlen = kernel_recvmsg(ctx->ip_sock, &msg, &iov, 1, cap,
				      MSG_DONTWAIT);
		if (rlen == -EAGAIN && !(req->flags & SFW_FLAG_NONBLOCK)) {
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				ctx->dead = true;
				break;
			}
			stayed_pending = true;
			goto out_pending;
		}
		if (rlen >= 0 && ctx->sock_type == SOCK_DGRAM) {
			if (pss.ss_family == AF_INET6) {
				struct sockaddr_in6 *s6 =
					(struct sockaddr_in6 *)&pss;

				err = authorize_sfw_v6(peer_task, req_cred,
						       SFW_DIR_RECV,
						       &s6->sin6_addr,
						       ntohs(s6->sin6_port),
						       ctx->ifname, ctx->token);
				if (err < 0) {
					resp.status = err;
					break;
				}
				if (!(ipv6_addr_loopback(&s6->sin6_addr) ||
				      ipv6_addr_v4mapped_loopback(&s6->sin6_addr))) {
					ctx->remote_peer = true;
					taint_client_remote(ctx, peer_task);
				}
			} else {
				struct sockaddr_in *s4 =
					(struct sockaddr_in *)&pss;

				err = authorize_sfw_v4(peer_task, req_cred,
						       SFW_DIR_RECV,
						       s4->sin_addr.s_addr,
						       ntohs(s4->sin_port),
						       ctx->ifname, ctx->token);
				if (err < 0) {
					resp.status = err;
					break;
				}
				if (!ipv4_is_loopback(s4->sin_addr.s_addr)) {
					ctx->remote_peer = true;
					taint_client_remote(ctx, peer_task);
				}
			}
		}
		if (rlen > 0) {
			if (ctx->remote_peer)
				taint_client_remote(ctx, peer_task);
			resp.status = rlen;
			resp.payload_len = (u32)rlen;
			resp_payload = scratch_buf;
			resp_payload_len = (u32)rlen;
		} else {
			resp.status = rlen;
		}
		break;
	}
	case SFW_OP_SENDTO: {
		struct sockaddr_in sin = { .sin_family = AF_INET };
		struct sockaddr_in6 sin6 = { .sin6_family = AF_INET6 };
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT,
		};
		struct kvec iov = {
			.iov_base = (void *)req_payload,
			.iov_len  = req->payload_len,
		};
		u16 fam = (req->family == AF_INET6 ||
			   ctx->family == AF_INET6) ? AF_INET6 : AF_INET;
		const char *eff_if = req->ifname[0] ? req->ifname : ctx->ifname;
		int rlen;

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		if (fam == AF_INET6) {
			struct in6_addr dst6;

			memcpy(&dst6, req->ipv6_addr, 16);
			canonicalize_dst_v6(&dst6);
			sfw_apply_broker_dnat6(&dst6, &req->port, eff_if);
			canonicalize_dst_v6(&dst6);
			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_SEND, &dst6,
					       ntohs(req->port),
					       eff_if, ctx->token);
			if (err == 0 && req->ifname[0])
				err = validate_and_bind_dev(ctx->ip_sock,
							    AF_INET6, 0, &dst6,
							    req->ifname, false);
			if (err < 0) {
				resp.status = err;
				break;
			}
			sin6.sin6_addr = dst6;
			sin6.sin6_port = req->port;
			msg.msg_name = &sin6;
			msg.msg_namelen = sizeof(sin6);
		} else {
			canonicalize_dst_v4(&req->ipv4_addr);
			sfw_apply_broker_dnat(&req->ipv4_addr, &req->port,
					      eff_if);
			canonicalize_dst_v4(&req->ipv4_addr);
			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_SEND,
					       req->ipv4_addr,
					       ntohs(req->port),
					       eff_if, ctx->token);
			if (err == 0 && req->ifname[0])
				err = validate_and_bind_dev(ctx->ip_sock,
							    AF_INET,
							    req->ipv4_addr,
							    NULL, req->ifname,
							    false);
			if (err < 0) {
				resp.status = err;
				break;
			}
			sin.sin_addr.s_addr = req->ipv4_addr;
			sin.sin_port = req->port;
			msg.msg_name = &sin;
			msg.msg_namelen = sizeof(sin);
		}
		rlen = kernel_sendmsg(ctx->ip_sock, &msg, &iov, 1,
				      req->payload_len);
		if (rlen == -EAGAIN && !(req->flags & SFW_FLAG_NONBLOCK)) {
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				ctx->dead = true;
				break;
			}
			stayed_pending = true;
			goto out_pending;
		}
		resp.status = rlen;
		break;
	}
	case SFW_OP_RECVFROM: {
		struct sockaddr_storage pss = {};
		struct msghdr msg = {
			.msg_name = &pss,
			.msg_namelen = sizeof(pss),
		};
		u32 cap = min_t(u32, req->payload_len, SFW_MAX_PAYLOAD);
		struct kvec iov = { .iov_base = scratch_buf, .iov_len = cap };
		int rlen;

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		rlen = kernel_recvmsg(ctx->ip_sock, &msg, &iov, 1, cap,
				      MSG_DONTWAIT);
		if (rlen == -EAGAIN && !(req->flags & SFW_FLAG_NONBLOCK)) {
			if (sfw_unix_peer_dead(ctx->unix_sock)) {
				ctx->dead = true;
				break;
			}
			stayed_pending = true;
			goto out_pending;
		}
		if (rlen < 0) {
			resp.status = rlen;
			break;
		}
		if (pss.ss_family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&pss;

			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_RECV,
					       &s6->sin6_addr,
					       ntohs(s6->sin6_port),
					       ctx->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			if (!(ipv6_addr_loopback(&s6->sin6_addr) ||
			      ipv6_addr_v4mapped_loopback(&s6->sin6_addr))) {
				ctx->remote_peer = true;
				taint_client_remote(ctx, peer_task);
			}
			resp.family = AF_INET6;
			memcpy(resp.peer_addr6, &s6->sin6_addr, 16);
			resp.peer_port = s6->sin6_port;
		} else {
			struct sockaddr_in *s4 = (struct sockaddr_in *)&pss;

			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_RECV,
					       s4->sin_addr.s_addr,
					       ntohs(s4->sin_port),
					       ctx->ifname, ctx->token);
			if (err < 0) {
				resp.status = err;
				break;
			}
			if (!ipv4_is_loopback(s4->sin_addr.s_addr)) {
				ctx->remote_peer = true;
				taint_client_remote(ctx, peer_task);
			}
			resp.family = AF_INET;
			resp.peer_addr = s4->sin_addr.s_addr;
			resp.peer_port = s4->sin_port;
		}
		resp.status = rlen;
		resp.payload_len = (u32)rlen;
		resp_payload = scratch_buf;
		resp_payload_len = (u32)rlen;
		break;
	}
	case SFW_OP_POLL: {
		struct file dummy_file = { .f_flags = O_NONBLOCK };
		__poll_t pmask;

		if (!ctx->ip_sock || !ctx->ip_sock->ops ||
		    !ctx->ip_sock->ops->poll) {
			resp.status = -EBADF;
			break;
		}
		pmask = ctx->ip_sock->ops->poll(&dummy_file, ctx->ip_sock, NULL);
		resp.status = (s32)((__force u32)pmask & 0x7fffffffU);
		break;
	}
	case SFW_OP_GETSOCKNAME:
	case SFW_OP_GETPEERNAME: {
		struct sockaddr_storage ss = {};

		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		err = (req->op == SFW_OP_GETSOCKNAME) ?
		      kernel_getsockname(ctx->ip_sock, (struct sockaddr *)&ss) :
		      kernel_getpeername(ctx->ip_sock, (struct sockaddr *)&ss);
		if (err < 0) {
			resp.status = err;
			break;
		}
		if (ss.ss_family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;

			resp.family = AF_INET6;
			memcpy(resp.peer_addr6, &s6->sin6_addr, 16);
			resp.peer_port = s6->sin6_port;
		} else {
			struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;

			resp.family = AF_INET;
			resp.peer_addr = s4->sin_addr.s_addr;
			resp.peer_port = s4->sin_port;
		}
		resp.status = 0;
		break;
	}
	case SFW_OP_SETSOCKOPT:
		if (!ctx->ip_sock || !ctx->ip_sock->sk) {
			resp.status = -EBADF;
			break;
		}
		resp.status = apply_sfw_setsockopt(ctx->ip_sock->sk,
						   req->proto,
						   (int)req->payload_len);
		break;
	case SFW_OP_GETSOCKOPT: {
		struct sock *sk;

		if (!ctx->ip_sock || !ctx->ip_sock->sk) {
			resp.status = -EBADF;
			break;
		}
		sk = ctx->ip_sock->sk;
		switch (req->proto) {
		case SFW_SOCKOPT_ERROR:
			resp.status = 0;
			resp.payload_len = (u32)sock_error(sk);
			break;
		case SFW_SOCKOPT_TYPE:
			resp.status = 0;
			resp.payload_len = (u32)sk->sk_type;
			break;
		default:
			resp.status = -ENOPROTOOPT;
			break;
		}
		break;
	}
	case SFW_OP_SHUTDOWN: {
		if (!ctx->ip_sock) {
			resp.status = -EBADF;
			break;
		}
		if (req->payload_len > SHUT_RDWR) {
			resp.status = -EINVAL;
			break;
		}
		resp.status = kernel_sock_shutdown(
			ctx->ip_sock, (enum sock_shutdown_cmd)req->payload_len);
		break;
	}
	case SFW_OP_CLOSE:
		resp.status = 0;
		sfw_queue_resp(ctx, &resp, NULL, 0, SFW_MODE_RPC);
		(void)sfw_flush_tx_resp(ctx);
		ctx->dead = true;
		goto out_put;
	default:
		resp.status = -EOPNOTSUPP;
		break;
	}

send_resp:
	sfw_queue_resp(ctx, &resp, resp_payload, resp_payload_len, next_mode);

out_pending:
out_put:
	if (req_cred)
		put_cred(req_cred);
	if (peer_task)
		put_task_struct(peer_task);
	return stayed_pending;
}

static void sfw_pump_rpc(struct sfw_conn_ctx *ctx)
{
	void *scratch = NULL;
	int budget = 16;

	while (!ctx->dead && !atomic_read(&sfw_stopping) && budget-- > 0) {
		int err;

		if (ctx->tx_hdr_len > 0) {
			err = sfw_flush_tx_resp(ctx);
			if (err < 0) {
				if (err != -EAGAIN && err != -EINTR)
					ctx->dead = true;
				break;
			}
			if (ctx->mode != SFW_MODE_RPC)
				break;
		}

		if (ctx->has_pending_req) {
			bool need_scratch = (ctx->pending_req.op == SFW_OP_RECV ||
					     ctx->pending_req.op == SFW_OP_RECVFROM);
			if (need_scratch && !scratch) {
				scratch = kvmalloc(SFW_MAX_PAYLOAD, GFP_KERNEL);
				if (!scratch) {
					ctx->dead = true;
					break;
				}
			}
			if (sfw_dispatch_rpc(ctx, &ctx->pending_req,
					     ctx->rx_payload,
					     ctx->pending_sender_pid, scratch))
				break;

			ctx->has_pending_req = false;
			if (ctx->pending_sender_pid) {
				put_pid(ctx->pending_sender_pid);
				ctx->pending_sender_pid = NULL;
			}
			kvfree(ctx->rx_payload);
			ctx->rx_payload = NULL;
			ctx->rx_payload_len = 0;
			ctx->rx_payload_off = 0;
			ctx->last_active_jiffies = jiffies;
			continue;
		}

		while (ctx->rx_hdr_off < sizeof(struct sfw_req_hdr)) {
			struct pid *spid = NULL;
			int r = ksock_recv_nonblock_cred(
				ctx->unix_sock,
				ctx->rx_hdr_buf + ctx->rx_hdr_off,
				sizeof(struct sfw_req_hdr) - ctx->rx_hdr_off,
				ctx->rx_hdr_off == 0 ? &spid : NULL);
			if (r > 0) {
				if (ctx->rx_hdr_off == 0)
					ctx->rx_sender_pid = spid;
				else if (spid)
					put_pid(spid);
				ctx->rx_hdr_off += (u32)r;
				ctx->last_active_jiffies = jiffies;
			} else if (r == 0) {
				if (spid)
					put_pid(spid);
				ctx->dead = true;
				goto out;
			} else {
				if (spid)
					put_pid(spid);
				if (r != -EAGAIN && r != -EINTR)
					ctx->dead = true;
				goto out;
			}
		}

		{
			struct sfw_req_hdr *hdr =
				(struct sfw_req_hdr *)ctx->rx_hdr_buf;
			bool has_body = (hdr->op == SFW_OP_SEND ||
					 hdr->op == SFW_OP_SENDTO);

			if (hdr->magic != SFW_PROTO_MAGIC ||
			    hdr->payload_len > SFW_MAX_PAYLOAD) {
				struct sfw_resp_hdr er = {
					.magic = SFW_PROTO_MAGIC,
					.status = -EINVAL,
				};
				sfw_queue_resp(ctx, &er, NULL, 0, SFW_MODE_RPC);
				(void)sfw_flush_tx_resp(ctx);
				ctx->dead = true;
				break;
			}

			if (has_body && hdr->payload_len > 0) {
				if (!ctx->rx_payload) {
					ctx->rx_payload = kvmalloc(
						hdr->payload_len, GFP_KERNEL);
					if (!ctx->rx_payload) {
						ctx->dead = true;
						break;
					}
					ctx->rx_payload_len = hdr->payload_len;
					ctx->rx_payload_off = 0;
				}
				while (ctx->rx_payload_off < ctx->rx_payload_len) {
					int r = ksock_recv_nonblock_cred(
						ctx->unix_sock,
						(u8 *)ctx->rx_payload + ctx->rx_payload_off,
						ctx->rx_payload_len - ctx->rx_payload_off,
						NULL);
					if (r > 0) {
						ctx->rx_payload_off += (u32)r;
						ctx->last_active_jiffies = jiffies;
					} else if (r == 0) {
						ctx->dead = true;
						goto out;
					} else {
						if (r != -EAGAIN && r != -EINTR)
							ctx->dead = true;
						goto out;
					}
				}
			}

			if ((hdr->op == SFW_OP_RECV ||
			     hdr->op == SFW_OP_RECVFROM) && !scratch) {
				scratch = kvmalloc(SFW_MAX_PAYLOAD, GFP_KERNEL);
				if (!scratch) {
					ctx->dead = true;
					break;
				}
			}

			ctx->pending_req = *hdr;
			ctx->rx_hdr_off = 0;
			ctx->pending_sender_pid = ctx->rx_sender_pid;
			ctx->rx_sender_pid = NULL;

			if (sfw_dispatch_rpc(ctx, &ctx->pending_req,
					     ctx->rx_payload,
					     ctx->pending_sender_pid,
					     scratch)) {
				ctx->has_pending_req = true;
				break;
			}

			if (ctx->pending_sender_pid) {
				put_pid(ctx->pending_sender_pid);
				ctx->pending_sender_pid = NULL;
			}
			kvfree(ctx->rx_payload);
			ctx->rx_payload = NULL;
			ctx->rx_payload_len = 0;
			ctx->rx_payload_off = 0;
		}
	}

out:
	kvfree(scratch);
}

static void sfw_pump_stream_pipe(struct sfw_conn_ctx *ctx)
{
	u8 *in_buf, *out_buf;
	int budget = 64;
	bool made_progress;

	if (!ctx->ip_sock || !ctx->unix_sock || !ctx->pipe_buf) {
		ctx->dead = true;
		return;
	}
	if (ctx->tx_hdr_len > 0) {
		int err = sfw_flush_tx_resp(ctx);

		if (err < 0) {
			if (err != -EAGAIN && err != -EINTR)
				ctx->dead = true;
			return;
		}
	}

	in_buf = ctx->pipe_buf;
	out_buf = ctx->pipe_buf + SFW_PIPE_CHUNK;

	while (!ctx->dead && !atomic_read(&sfw_stopping) && budget-- > 0) {
		made_progress = false;

		/* 1. Inbound: ip_sock -> unix_sock */
		while (ctx->in_off < ctx->in_len) {
			int w = ksock_send_nonblock(ctx->unix_sock,
						    in_buf + ctx->in_off,
						    ctx->in_len - ctx->in_off);
			if (w > 0) {
				ctx->in_off += (u32)w;
				made_progress = true;
				if (ctx->in_off >= ctx->in_len) {
					ctx->in_off = 0;
					ctx->in_len = 0;
				}
			} else {
				if (w != -EAGAIN && w != -EINTR)
					ctx->in_eof = true;
				break;
			}
		}

		if (ctx->in_len == 0 && !ctx->in_eof) {
			struct msghdr msg = {};
			struct kvec iov = {
				.iov_base = in_buf,
				.iov_len  = SFW_PIPE_CHUNK,
			};
			int r = kernel_recvmsg(ctx->ip_sock, &msg, &iov, 1,
					       SFW_PIPE_CHUNK, MSG_DONTWAIT);
			if (r > 0) {
				int aerr = sfw_reverify_stream_dir(
					ctx, SFW_DIR_RECV, NULL);
				if (aerr < 0) {
					ctx->unix_sock->sk->sk_err = -aerr;
					sk_error_report(ctx->unix_sock->sk);
					kernel_sock_shutdown(ctx->unix_sock,
							     SHUT_RDWR);
					ctx->dead = true;
					return;
				}
				if (ctx->remote_peer && !ctx->remote_tainted_done)
					taint_client_remote(ctx, NULL);
				ctx->in_len = (u32)r;
				ctx->in_off = 0;
				made_progress = true;
			} else if (r == 0) {
				ctx->in_eof = true;
				kernel_sock_shutdown(ctx->unix_sock, SHUT_WR);
			} else if (r != -EAGAIN && r != -EINTR) {
				ctx->unix_sock->sk->sk_err = -r;
				sk_error_report(ctx->unix_sock->sk);
				kernel_sock_shutdown(ctx->unix_sock, SHUT_RDWR);
				ctx->dead = true;
				return;
			}
		}

		/* 2. Outbound: unix_sock -> ip_sock */
		while (ctx->out_off < ctx->out_len) {
			int w = ksock_send_nonblock(ctx->ip_sock,
						    out_buf + ctx->out_off,
						    ctx->out_len - ctx->out_off);
			if (w > 0) {
				ctx->out_off += (u32)w;
				made_progress = true;
				if (ctx->out_off >= ctx->out_len) {
					ctx->out_off = 0;
					ctx->out_len = 0;
				}
			} else {
				if (w != -EAGAIN && w != -EINTR)
					ctx->dead = true;
				break;
			}
		}

		if (ctx->out_len == 0 && !ctx->out_eof) {
			struct pid *spid = NULL;
			int r = ksock_recv_nonblock_cred(ctx->unix_sock,
							 out_buf,
							 SFW_PIPE_CHUNK,
							 &spid);
			if (r > 0) {
				int aerr = sfw_reverify_stream_dir(
					ctx, SFW_DIR_SEND, spid);
				if (spid)
					put_pid(spid);
				if (aerr < 0) {
					ctx->unix_sock->sk->sk_err = -aerr;
					sk_error_report(ctx->unix_sock->sk);
					kernel_sock_shutdown(ctx->unix_sock,
							     SHUT_RDWR);
					ctx->dead = true;
					return;
				}
				ctx->out_len = (u32)r;
				ctx->out_off = 0;
				made_progress = true;
			} else {
				if (spid)
					put_pid(spid);
				if (r == 0) {
					ctx->out_eof = true;
					kernel_sock_shutdown(ctx->ip_sock,
							     SHUT_WR);
				} else if (r != -EAGAIN && r != -EINTR) {
					ctx->dead = true;
					return;
				}
			}
		}

		if ((ctx->in_eof && ctx->out_eof &&
		     ctx->in_len == 0 && ctx->out_len == 0) ||
		    (sfw_unix_peer_dead(ctx->unix_sock) && ctx->out_len == 0)) {
			ctx->dead = true;
			return;
		}

		if (!made_progress)
			break;
	}

	if (!ctx->dead && budget < 0)
		sfw_schedule_ctx(ctx);
}

static void sfw_pump_dgram_pipe(struct sfw_conn_ctx *ctx)
{
	void *pkt = NULL;
	int budget = 32;

	if (!ctx->ip_sock || !ctx->unix_sock) {
		ctx->dead = true;
		return;
	}
	if (ctx->tx_hdr_len > 0) {
		int err = sfw_flush_tx_resp(ctx);

		if (err < 0) {
			if (err != -EAGAIN && err != -EINTR)
				ctx->dead = true;
			return;
		}
	}
	if (sfw_unix_peer_dead(ctx->unix_sock)) {
		ctx->dead = true;
		return;
	}

	while (!ctx->dead && !atomic_read(&sfw_stopping) && budget-- > 0) {
		struct sockaddr_storage pss = {};
		struct msghdr msg = {
			.msg_name = &pss,
			.msg_namelen = sizeof(pss),
		};
		struct sfw_dgram_hdr dhdr = { .magic = SFW_DGRAM_MAGIC };
		struct task_struct *peer_task = NULL;
		const struct cred *req_cred = NULL;
		struct kvec iov;
		int rlen, err;

		while (ctx->dgram_tx_off < ctx->dgram_tx_len) {
			int w = ksock_send_nonblock(
				ctx->unix_sock,
				ctx->dgram_tx_buf + ctx->dgram_tx_off,
				ctx->dgram_tx_len - ctx->dgram_tx_off);
			if (w > 0) {
				ctx->dgram_tx_off += (u32)w;
				if (ctx->dgram_tx_off >= ctx->dgram_tx_len) {
					kvfree(ctx->dgram_tx_buf);
					ctx->dgram_tx_buf = NULL;
					ctx->dgram_tx_len = 0;
					ctx->dgram_tx_off = 0;
				}
			} else {
				if (w != -EAGAIN && w != -EINTR)
					ctx->dead = true;
				goto out;
			}
		}

		if (!pkt) {
			pkt = kvmalloc(SFW_MAX_PAYLOAD, GFP_KERNEL);
			if (!pkt)
				break;
		}
		iov.iov_base = pkt;
		iov.iov_len = SFW_MAX_PAYLOAD;
		rlen = kernel_recvmsg(ctx->ip_sock, &msg, &iov, 1,
				      SFW_MAX_PAYLOAD, MSG_DONTWAIT);
		if (rlen < 0) {
			if (rlen != -EAGAIN && rlen != -EINTR)
				ctx->dead = true;
			break;
		}

		resolve_sender_task_cred(ctx, NULL, &peer_task, &req_cred);
		if (pss.ss_family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&pss;

			err = authorize_sfw_v6(peer_task, req_cred,
					       SFW_DIR_RECV,
					       &s6->sin6_addr,
					       ntohs(s6->sin6_port),
					       ctx->ifname, ctx->token);
			if (err == 0) {
				if (!(ipv6_addr_loopback(&s6->sin6_addr) ||
				      ipv6_addr_v4mapped_loopback(&s6->sin6_addr))) {
					ctx->remote_peer = true;
					taint_client_remote(ctx, peer_task);
				}
				dhdr.family = AF_INET6;
				memcpy(dhdr.peer_addr6, &s6->sin6_addr, 16);
				dhdr.peer_port = s6->sin6_port;
			}
		} else {
			struct sockaddr_in *s4 = (struct sockaddr_in *)&pss;

			err = authorize_sfw_v4(peer_task, req_cred,
					       SFW_DIR_RECV,
					       s4->sin_addr.s_addr,
					       ntohs(s4->sin_port),
					       ctx->ifname, ctx->token);
			if (err == 0) {
				if (!ipv4_is_loopback(s4->sin_addr.s_addr)) {
					ctx->remote_peer = true;
					taint_client_remote(ctx, peer_task);
				}
				dhdr.family = AF_INET;
				dhdr.peer_addr = s4->sin_addr.s_addr;
				dhdr.peer_port = s4->sin_port;
			}
		}
		if (req_cred)
			put_cred(req_cred);
		if (peer_task)
			put_task_struct(peer_task);

		/* Unauthorized inbound datagrams are dropped before reaching AF_UNIX */
		if (err < 0)
			continue;

		dhdr.payload_len = (u32)rlen;
		{
			struct msghdr smsg = {
				.msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL,
			};
			struct kvec siov[2] = {
				{ .iov_base = &dhdr, .iov_len = sizeof(dhdr) },
				{ .iov_base = pkt,   .iov_len = (size_t)rlen },
			};
			size_t tot = sizeof(dhdr) + (size_t)rlen;
			int w = kernel_sendmsg(ctx->unix_sock, &smsg, siov,
					       rlen > 0 ? 2 : 1, tot);
			if (w < 0) {
				if (w != -EAGAIN && w != -EINTR) {
					ctx->dead = true;
					break;
				}
				w = 0;
			}
			if ((size_t)w < tot) {
				size_t rem = tot - (size_t)w;

				ctx->dgram_tx_buf = kvmalloc(rem, GFP_KERNEL);
				if (!ctx->dgram_tx_buf) {
					ctx->dead = true;
					break;
				}
				if ((size_t)w < sizeof(dhdr)) {
					size_t hrem = sizeof(dhdr) - (size_t)w;

					memcpy(ctx->dgram_tx_buf,
					       (u8 *)&dhdr + w, hrem);
					if (rlen > 0)
						memcpy(ctx->dgram_tx_buf + hrem,
						       pkt, (size_t)rlen);
				} else {
					size_t poff = (size_t)w - sizeof(dhdr);

					memcpy(ctx->dgram_tx_buf,
					       (u8 *)pkt + poff, rem);
				}
				ctx->dgram_tx_len = (u32)rem;
				ctx->dgram_tx_off = 0;
				break;
			}
		}
	}

out:
	kvfree(pkt);
}

static void sfw_pump_listen_notify(struct sfw_conn_ctx *ctx)
{
	if (!ctx->ip_sock || !ctx->unix_sock) {
		ctx->dead = true;
		return;
	}
	if (ctx->tx_hdr_len > 0) {
		int err = sfw_flush_tx_resp(ctx);

		if (err < 0) {
			if (err != -EAGAIN && err != -EINTR)
				ctx->dead = true;
			return;
		}
	}
	if (sfw_unix_peer_dead(ctx->unix_sock)) {
		ctx->dead = true;
		return;
	}

	spin_lock_bh(&conn_table_lock);
	sfw_wake_accept_waiters_locked(ctx);
	spin_unlock_bh(&conn_table_lock);

	sfw_refresh_listener_beacon(ctx);
}

static void sfw_conn_work(struct work_struct *work)
{
	struct sfw_conn_ctx *ctx =
		container_of(work, struct sfw_conn_ctx, io_work);

	mutex_lock(&ctx->io_lock);
	if (atomic_read(&sfw_stopping))
		ctx->dead = true;

	if (!ctx->dead) {
		if (ctx->is_listener && ctx->mode == SFW_MODE_RPC) {
			spin_lock_bh(&conn_table_lock);
			sfw_wake_accept_waiters_locked(ctx);
			spin_unlock_bh(&conn_table_lock);
		}

		switch (ctx->mode) {
		case SFW_MODE_RPC:
			sfw_pump_rpc(ctx);
			if (!ctx->dead && ctx->mode != SFW_MODE_RPC)
				sfw_schedule_ctx(ctx);
			break;
		case SFW_MODE_STREAM_PIPE:
			sfw_pump_stream_pipe(ctx);
			break;
		case SFW_MODE_DGRAM_PIPE:
			sfw_pump_dgram_pipe(ctx);
			break;
		case SFW_MODE_LISTEN_NOTIFY:
			sfw_pump_listen_notify(ctx);
			break;
		}
	}

	if (ctx->dead)
		sfw_teardown_ctx_locked(ctx);
	mutex_unlock(&ctx->io_lock);

	kref_put(&ctx->ref, sfw_ctx_release);
}

static void sfw_reaper_work_fn(struct work_struct *work)
{
	struct sfw_conn_ctx *ctx;
	unsigned long now = jiffies;

	(void)work;
	if (atomic_read(&sfw_stopping))
		return;

	spin_lock_bh(&conn_table_lock);
	list_for_each_entry(ctx, &conn_list, all_node) {
		bool reap = false;

		if (ctx->dead)
			continue;
		if (ctx->mode == SFW_MODE_RPC) {
			if ((ctx->rx_hdr_off > 0 || ctx->rx_payload_off > 0) &&
			    time_after(now, ctx->last_active_jiffies +
					    SFW_PARTIAL_REQ_TIMEOUT))
				reap = true;
			else if (!ctx->ip_sock && !ctx->is_ctrl_only &&
				 !ctx->has_pending_req &&
				 time_after(now, ctx->last_active_jiffies +
						 SFW_IDLE_UNBOUND_TIMEOUT))
				reap = true;
		}
		if (reap) {
			ctx->dead = true;
			sfw_schedule_ctx(ctx);
		} else if (ctx->has_pending_req) {
			/* Wake pending RPCs periodically to detect dead peers */
			sfw_schedule_ctx(ctx);
		}
	}
	spin_unlock_bh(&conn_table_lock);

	if (!atomic_read(&sfw_stopping) && sfw_wq)
		queue_delayed_work(sfw_wq, &sfw_reaper_dwork,
				   SFW_REAPER_INTERVAL);
}

static void unlink_old_mux_sock(void)
{
	struct path p;
	struct dentry *parent;

	if (kern_path(SFW_MUX_SOCK_PATH, 0, &p) == 0) {
		parent = dget_parent(p.dentry);
		inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
		vfs_unlink(&nop_mnt_idmap, d_inode(parent), p.dentry, NULL);
		inode_unlock(d_inode(parent));
		dput(parent);
		path_put(&p);
	}
}

static int sfwd_accept_loop(void *unused)
{
	int err;

	(void)unused;
	allow_signal(SIGTERM);

	while (!kthread_should_stop() && !atomic_read(&sfw_stopping)) {
		struct socket *client = NULL;
		struct sfw_conn_ctx *ctx;
		struct sock *usk;
		const struct cred *pcred = NULL;
		struct pid *ppid = NULL;
		struct task_struct *ptask = NULL;
		int passcred = 1;

		err = kernel_accept(sfw_mux_sock, &client, 0);
		if (err < 0) {
			if (kthread_should_stop() ||
			    atomic_read(&sfw_stopping) ||
			    signal_pending(current))
				break;
			msleep_interruptible(20);
			continue;
		}

		if (atomic_inc_return(&sfw_active_conns) > SFW_MAX_ACTIVE_CONNS) {
			atomic_dec(&sfw_active_conns);
			sock_release(client);
			continue;
		}

		client->file = NULL;
		sock_setsockopt(client, SOL_SOCKET, SO_PASSCRED,
				KERNEL_SOCKPTR(&passcred), sizeof(passcred));

		ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
		if (!ctx) {
			atomic_dec(&sfw_active_conns);
			sock_release(client);
			continue;
		}

		kref_init(&ctx->ref);
		mutex_init(&ctx->io_lock);
		INIT_WORK(&ctx->io_work, sfw_conn_work);
		INIT_LIST_HEAD(&ctx->all_node);
		INIT_HLIST_NODE(&ctx->token_node);
		INIT_LIST_HEAD(&ctx->accept_waiters);
		INIT_LIST_HEAD(&ctx->wait_node);

		usk = client->sk;
		spin_lock(&usk->sk_peer_lock);
		if (usk->sk_peer_cred)
			pcred = get_cred(usk->sk_peer_cred);
		if (usk->sk_peer_pid)
			ppid = get_pid(usk->sk_peer_pid);
		spin_unlock(&usk->sk_peer_lock);

		rcu_read_lock();
		if (ppid)
			ptask = pid_task(ppid, PIDTYPE_PID);
		pressure_sfw_get_principal(ptask, pcred, &ctx->principal);
		rcu_read_unlock();

		ctx->peer_cred = pcred;
		ctx->peer_pid = ppid;
		ctx->last_sender_pid = ppid ? pid_vnr(ppid) : 0;
		ctx->unix_sock = client;
		ctx->token = get_random_u64() | 1ULL;
		ctx->last_active_jiffies = jiffies;
		ctx->mode = SFW_MODE_RPC;

		spin_lock_bh(&conn_table_lock);
		if (atomic_read(&sfw_stopping) ||
		    !sfw_uid_quota_acquire_locked(ctx->principal.pub_uid)) {
			spin_unlock_bh(&conn_table_lock);
			atomic_dec(&sfw_active_conns);
			sock_release(client);
			ctx->unix_sock = NULL;
			kref_put(&ctx->ref, sfw_ctx_release);
			continue;
		}
		ctx->in_table = true;
		list_add_tail(&ctx->all_node, &conn_list);
		spin_unlock_bh(&conn_table_lock);

		sfw_install_sk_hook(ctx, client, &ctx->unix_hook);
		sfw_schedule_ctx(ctx);
	}
	return 0;
}

static int __init sfw_init(void)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	int passcred = 1;
	int old_umask;
	int err;

	atomic_set(&sfw_stopping, 0);
	err = sfw_nat_fwd_init();
	if (err < 0)
		return err;

	sfw_wq = alloc_workqueue("sfw_wq", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!sfw_wq) {
		sfw_nat_fwd_exit();
		return -ENOMEM;
	}
	INIT_DELAYED_WORK(&sfw_reaper_dwork, sfw_reaper_work_fn);

	unlink_old_mux_sock();

	err = sock_create_kern(&init_net, AF_UNIX, SOCK_STREAM, 0, &sfw_mux_sock);
	if (err < 0) {
		destroy_workqueue(sfw_wq);
		sfw_wq = NULL;
		sfw_nat_fwd_exit();
		return err;
	}
	sock_setsockopt(sfw_mux_sock, SOL_SOCKET, SO_PASSCRED,
			KERNEL_SOCKPTR(&passcred), sizeof(passcred));

	old_umask = current->fs->umask;
	current->fs->umask = 0;
	strscpy(sun.sun_path, SFW_MUX_SOCK_PATH, sizeof(sun.sun_path));
	err = kernel_bind(sfw_mux_sock, (struct sockaddr_unsized *)&sun,
			  sizeof(sun));
	current->fs->umask = old_umask;
	if (err < 0) {
		pr_err("sfw: failed to bind %s: %d\n", SFW_MUX_SOCK_PATH, err);
		sock_release(sfw_mux_sock);
		sfw_mux_sock = NULL;
		destroy_workqueue(sfw_wq);
		sfw_wq = NULL;
		sfw_nat_fwd_exit();
		return err;
	}

	err = kernel_listen(sfw_mux_sock, 512);
	if (err < 0) {
		sock_release(sfw_mux_sock);
		sfw_mux_sock = NULL;
		unlink_old_mux_sock();
		destroy_workqueue(sfw_wq);
		sfw_wq = NULL;
		sfw_nat_fwd_exit();
		return err;
	}

	sfw_accept_task = kthread_run(sfwd_accept_loop, NULL, "sfwd");
	if (IS_ERR(sfw_accept_task)) {
		err = PTR_ERR(sfw_accept_task);
		sfw_accept_task = NULL;
		sock_release(sfw_mux_sock);
		sfw_mux_sock = NULL;
		unlink_old_mux_sock();
		destroy_workqueue(sfw_wq);
		sfw_wq = NULL;
		sfw_nat_fwd_exit();
		return err;
	}

	queue_delayed_work(sfw_wq, &sfw_reaper_dwork, SFW_REAPER_INTERVAL);
	pressure_register_sfw_worker(sfw_accept_task);
	pr_info("sfw: event-driven AF_UNIX capability-broker listening at %s (max_conns=%u)\n",
		SFW_MUX_SOCK_PATH, SFW_MAX_ACTIVE_CONNS);
	return 0;
}

static void __exit sfw_exit(void)
{
	struct sfw_conn_ctx *ctx;

	atomic_set(&sfw_stopping, 1);
	pressure_register_sfw_worker(NULL);
	sfw_nat_fwd_exit();

	if (sfw_mux_sock)
		kernel_sock_shutdown(sfw_mux_sock, SHUT_RDWR);
	if (sfw_accept_task) {
		send_sig(SIGTERM, sfw_accept_task, 1);
		kthread_stop(sfw_accept_task);
		sfw_accept_task = NULL;
	}

	cancel_delayed_work_sync(&sfw_reaper_dwork);

	spin_lock_bh(&conn_table_lock);
	list_for_each_entry(ctx, &conn_list, all_node) {
		ctx->dead = true;
		sfw_schedule_ctx(ctx);
	}
	spin_unlock_bh(&conn_table_lock);

	if (sfw_wq) {
		flush_workqueue(sfw_wq);
		synchronize_net();
		synchronize_rcu();
		flush_workqueue(sfw_wq);
		destroy_workqueue(sfw_wq);
		sfw_wq = NULL;
	}

	if (sfw_mux_sock) {
		sock_release(sfw_mux_sock);
		sfw_mux_sock = NULL;
	}
	unlink_old_mux_sock();
	rcu_barrier();
	pr_info("sfw: capability-broker unloaded cleanly\n");
}

module_init(sfw_init);
module_exit(sfw_exit);
