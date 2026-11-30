// SPDX-License-Identifier: GPL-2.0
/*
 * Pressure LSM - Secret Kernel UIDs, Universal /dev & net_device IDs,
 * Seat Exclusivity, Event Policy, and sfw Firewall Engine
 */

#include <linux/kernel.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/pid_namespace.h>
#include <linux/slab.h>
#include <linux/random.h>
#include <linux/jiffies.h>
#include <linux/netdevice.h>
#include <linux/inet.h>
#include <linux/xattr.h>
#include <linux/dcache.h>
#include <linux/kdev_t.h>
#include <uapi/linux/major.h>
#include <uapi/linux/magic.h>
#include <linux/seq_file.h>
#include <linux/export.h>
#include <linux/tty.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/jhash.h>
#include <linux/sfw_pkt.h>
#include <net/af_unix.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include "pressure.h"

static sfw_pkt_hook_t __rcu g_sfw_pkt_hook;
static sfw_pkt_hook_t __rcu g_sfw_pkt6_hook;

static DEFINE_SPINLOCK(ident_lock);
static DEFINE_HASHTABLE(user_table, 8);
static DEFINE_HASHTABLE(subj_kpriv_table, 8);
static DEFINE_HASHTABLE(dev_table, 8);
static DEFINE_HASHTABLE(session_table, 8);
static LIST_HEAD(ticket_list);

struct pressure_subj_kpriv_entry {
	struct hlist_node node;
	uid_t pub_uid;
	u64 kpriv_uid;
	char label[32];
};

#define POLICY_EXACT_HT_BITS 10
#define POLICY_EXACT_HT_SIZE (1U << POLICY_EXACT_HT_BITS)
#define TRANS_EXE_HT_BITS    8
#define TRANS_EXE_HT_SIZE    (1U << TRANS_EXE_HT_BITS)

struct pressure_policy_node {
	struct hlist_node exact_node;
	struct list_head wild_node;
	struct list_head order_node;
	bool is_exact;
	struct pressure_policy_rule r;
};

struct pressure_trans_node {
	struct hlist_node exe_node;
	struct list_head order_node;
	struct pressure_transition_rule r;
};

struct pressure_unix_node {
	struct list_head order_node;
	struct pressure_unix_rule r;
};

struct pressure_sfw_node {
	struct list_head order_node;
	struct sfw_firewall_rule r;
};

struct pressure_policy_pack {
	struct rcu_head rcu;
	unsigned int policy_cnt;
	unsigned int trans_cnt;
	unsigned int unix_cnt;
	unsigned int sfw_cnt;
	struct hlist_head exact_ht[POLICY_EXACT_HT_SIZE];
	struct list_head wild_list;
	struct list_head policy_order;
	struct hlist_head trans_ht[TRANS_EXE_HT_SIZE];
	struct list_head trans_order;
	struct list_head unix_order;
	struct list_head sfw_order;
};

static struct pressure_policy_pack __rcu *g_active_pack;
static struct pressure_policy_pack *g_staging_pack;

static atomic64_t g_policy_gen = ATOMIC64_INIT(1);
static DEFINE_MUTEX(txn_lock);
static bool g_txn_active;
static bool g_txn_prepared;
static bool g_txn_degraded;
static pid_t g_txn_owner_pid;

#define PRESSURE_MAX_DEV_SNAP 256
struct pressure_dev_snap_item {
	bool is_netdev;
	dev_t rdev;
	int ifindex;
	u64 dev_pub_id;
	char label[32];
	u8 dev_class;
	u8 provenance;
	u32 max_sessions;
};

struct pressure_txn_snapshot {
	int enforce_bak;
	int mode_bak;
	unsigned int dev_cnt;
	struct pressure_dev_snap_item dev_bak[PRESSURE_MAX_DEV_SNAP];
};

static struct pressure_txn_snapshot *g_txn_snap;

static inline u32 hash_subj_obj(const char *subj, const char *obj)
{
	u32 h = jhash(subj, strlen(subj), 0x50525352U);

	return jhash(obj, strlen(obj), h) & (POLICY_EXACT_HT_SIZE - 1U);
}

static inline u32 hash_exe_obj(const char *exe)
{
	return jhash(exe, strlen(exe), 0x54524e53U) & (TRANS_EXE_HT_SIZE - 1U);
}

static struct pressure_policy_pack *alloc_empty_pack(void)
{
	struct pressure_policy_pack *p;
	unsigned int i;

	p = kvzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return NULL;
	for (i = 0; i < POLICY_EXACT_HT_SIZE; i++)
		INIT_HLIST_HEAD(&p->exact_ht[i]);
	for (i = 0; i < TRANS_EXE_HT_SIZE; i++)
		INIT_HLIST_HEAD(&p->trans_ht[i]);
	INIT_LIST_HEAD(&p->wild_list);
	INIT_LIST_HEAD(&p->policy_order);
	INIT_LIST_HEAD(&p->trans_order);
	INIT_LIST_HEAD(&p->unix_order);
	INIT_LIST_HEAD(&p->sfw_order);
	return p;
}

static void clear_pack_policy(struct pressure_policy_pack *p)
{
	struct pressure_policy_node *n, *tmp;
	unsigned int i;

	list_for_each_entry_safe(n, tmp, &p->policy_order, order_node) {
		list_del(&n->order_node);
		kfree(n);
	}
	for (i = 0; i < POLICY_EXACT_HT_SIZE; i++)
		INIT_HLIST_HEAD(&p->exact_ht[i]);
	INIT_LIST_HEAD(&p->wild_list);
	p->policy_cnt = 0;
}

static void clear_pack_trans(struct pressure_policy_pack *p)
{
	struct pressure_trans_node *n, *tmp;
	unsigned int i;

	list_for_each_entry_safe(n, tmp, &p->trans_order, order_node) {
		list_del(&n->order_node);
		kfree(n);
	}
	for (i = 0; i < TRANS_EXE_HT_SIZE; i++)
		INIT_HLIST_HEAD(&p->trans_ht[i]);
	p->trans_cnt = 0;
}

static void clear_pack_unix(struct pressure_policy_pack *p)
{
	struct pressure_unix_node *n, *tmp;

	list_for_each_entry_safe(n, tmp, &p->unix_order, order_node) {
		list_del(&n->order_node);
		kfree(n);
	}
	p->unix_cnt = 0;
}

static void clear_pack_sfw(struct pressure_policy_pack *p)
{
	struct pressure_sfw_node *n, *tmp;

	list_for_each_entry_safe(n, tmp, &p->sfw_order, order_node) {
		list_del(&n->order_node);
		kfree(n);
	}
	p->sfw_cnt = 0;
}

static void free_pack_direct(struct pressure_policy_pack *p)
{
	if (!p)
		return;
	clear_pack_policy(p);
	clear_pack_trans(p);
	clear_pack_unix(p);
	clear_pack_sfw(p);
	kvfree(p);
}

static void free_pack_rcu(struct rcu_head *rcu)
{
	struct pressure_policy_pack *p =
		container_of(rcu, struct pressure_policy_pack, rcu);

	free_pack_direct(p);
}

static int pack_append_policy_rule(struct pressure_policy_pack *p,
				   const struct pressure_policy_rule *r)
{
	struct pressure_policy_node *n;

	if (p->policy_cnt >= PRESSURE_MAX_POLICY_RULES)
		return -ENOSPC;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->r = *r;
	n->r.seq = p->policy_cnt++;
	n->is_exact = !strchr(n->r.subj_label, '*') &&
		      !strchr(n->r.obj_label, '*');
	if (n->is_exact) {
		u32 b = hash_subj_obj(n->r.subj_label, n->r.obj_label);

		hlist_add_head(&n->exact_node, &p->exact_ht[b]);
	} else {
		list_add_tail(&n->wild_node, &p->wild_list);
	}
	list_add_tail(&n->order_node, &p->policy_order);
	return 0;
}

static int pack_append_trans_rule(struct pressure_policy_pack *p,
				  const struct pressure_transition_rule *r)
{
	struct pressure_trans_node *n;
	u32 b;

	if (p->trans_cnt >= PRESSURE_MAX_TRANS_RULES)
		return -ENOSPC;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->r = *r;
	p->trans_cnt++;
	b = hash_exe_obj(n->r.exe_obj);
	hlist_add_head(&n->exe_node, &p->trans_ht[b]);
	list_add_tail(&n->order_node, &p->trans_order);
	return 0;
}

static int pack_append_unix_rule(struct pressure_policy_pack *p,
				 const struct pressure_unix_rule *r)
{
	struct pressure_unix_node *n;

	if (p->unix_cnt >= PRESSURE_MAX_UNIX_RULES)
		return -ENOSPC;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->r = *r;
	p->unix_cnt++;
	list_add_tail(&n->order_node, &p->unix_order);
	return 0;
}

static int pack_append_sfw_rule(struct pressure_policy_pack *p,
				const struct sfw_firewall_rule *r)
{
	struct pressure_sfw_node *n;

	if (p->sfw_cnt >= PRESSURE_MAX_SFW_RULES)
		return -ENOSPC;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->r = *r;
	p->sfw_cnt++;
	list_add_tail(&n->order_node, &p->sfw_order);
	return 0;
}

static struct pressure_policy_pack *clone_pack_locked(
	const struct pressure_policy_pack *src)
{
	struct pressure_policy_pack *dst = alloc_empty_pack();
	const struct pressure_policy_node *pn;
	const struct pressure_trans_node *tn;
	const struct pressure_unix_node *un;
	const struct pressure_sfw_node *sn;

	if (!dst)
		return NULL;
	if (!src)
		return dst;

	list_for_each_entry(pn, &src->policy_order, order_node) {
		if (pack_append_policy_rule(dst, &pn->r) < 0)
			goto fail;
	}
	list_for_each_entry(tn, &src->trans_order, order_node) {
		if (pack_append_trans_rule(dst, &tn->r) < 0)
			goto fail;
	}
	list_for_each_entry(un, &src->unix_order, order_node) {
		if (pack_append_unix_rule(dst, &un->r) < 0)
			goto fail;
	}
	list_for_each_entry(sn, &src->sfw_order, order_node) {
		if (pack_append_sfw_rule(dst, &sn->r) < 0)
			goto fail;
	}
	return dst;

fail:
	free_pack_direct(dst);
	return NULL;
}

static struct pressure_policy_pack *begin_pack_edit_locked(void)
{
	struct pressure_policy_pack *cur;

	lockdep_assert_held(&txn_lock);
	if (g_txn_active)
		return g_staging_pack;
	cur = rcu_dereference_protected(g_active_pack,
					lockdep_is_held(&txn_lock));
	return clone_pack_locked(cur);
}

static void finish_pack_edit_locked(struct pressure_policy_pack *edited,
				    int err)
{
	struct pressure_policy_pack *old;

	lockdep_assert_held(&txn_lock);
	if (g_txn_active)
		return;
	if (err < 0) {
		free_pack_direct(edited);
		return;
	}
	old = rcu_dereference_protected(g_active_pack,
					lockdep_is_held(&txn_lock));
	rcu_assign_pointer(g_active_pack, edited);
	atomic64_inc(&g_policy_gen);
	if (old)
		call_rcu(&old->rcu, free_pack_rcu);
}

static u64 local_seat_kpriv_id;
struct task_struct *pressure_sfw_kthread;

static u64 gen_secret_id(void)
{
	u64 v = get_random_u64();
	return v ? v : 1ULL;
}

/* Classify /dev character and block devices automatically by major:minor */
static u8 classify_default_dev(dev_t rdev, umode_t mode, u8 *prov_out,
			       u32 *max_sess_out, char *label_buf)
{
	unsigned int maj = MAJOR(rdev);
	unsigned int min = MINOR(rdev);

	*prov_out = PRESSURE_PROV_PRELOGIN_LOCAL;
	*max_sess_out = 0; /* 0 = unlimited unless seat-locked */

	if (S_ISBLK(mode)) {
		strscpy(label_buf, "dev:storage_blk", 32);
		return PDEV_STORAGE_BLK;
	}

	/* Memory & safe pseudo devices (major 1) */
	if (maj == 1) {
		if (min == 3 || min == 5 || min == 7 || min == 8 || min == 9 ||
		    min == 11) {
			strscpy(label_buf, "dev:pseudo_safe", 32);
			return PDEV_PSEUDO_SAFE;
		}
		strscpy(label_buf, "dev:raw_mem", 32);
		return PDEV_STORAGE_BLK;
	}

	/* Keyboards, mice, evdev (major 13), uinput (10:223), hidraw (240+) */
	if (maj == 13 || (maj == 10 && min == 223) || maj >= 240) {
		*max_sess_out = 1;
		strscpy(label_buf, "dev:seat_input", 32);
		return PDEV_SEAT_INPUT;
	}

	/* Raw SCSI generic (21), MSR (202), mapper/loop/kvm control */
	if (maj == 21 || maj == 202 ||
	    (maj == 10 && (min == 232 || min == 236 || min == 237))) {
		strscpy(label_buf, "dev:storage_blk", 32);
		return PDEV_STORAGE_BLK;
	}

	/* Virtual console screen memory /dev/vcs*, /dev/vcsa*, /dev/vcsu* (major 7) */
	if (maj == 7) {
		*max_sess_out = 1;
		strscpy(label_buf, "dev:seat_tty", 32);
		return PDEV_SEAT_TTY;
	}

	/* /dev/net/tun (10:200) */
	if (maj == 10 && min == 200) {
		*prov_out = PRESSURE_PROV_REMOTE;
		strscpy(label_buf, "dev:net_tun", 32);
		return PDEV_NET_EXT;
	}

	/* Primary physical console /dev/tty1 (major 4, minor 1) */
	if (maj == 4 && min == 1) {
		*max_sess_out = 1;
		strscpy(label_buf, "dev:console_tty1", 32);
		return PDEV_SEAT_TTY;
	}

	/* Other virtual terminals /dev/tty2..63 */
	if (maj == 4 && min >= 2 && min <= 63) {
		*max_sess_out = 1;
		strscpy(label_buf, "dev:seat_tty", 32);
		return PDEV_SEAT_TTY;
	}

	/* Serial consoles /dev/ttyS*, /dev/console (5:1), ttyAMA*, hvc* */
	if ((maj == 4 && min >= 64) || (maj == 5 && min == 1) ||
	    maj == 204 || maj == 229) {
		*max_sess_out = 1;
		strscpy(label_buf, "dev:serial_tty", 32);
		return PDEV_SEAT_TTY;
	}

	/* /dev/tty (5:0), /dev/ptmx (5:2), /dev/pts/N (136..143), BSD ptys (3) */
	if ((maj == 5 && (min == 0 || min == 2)) ||
	    (maj >= 136 && maj <= 143) || maj == 3) {
		strscpy(label_buf, "dev:pty", 32);
		return PDEV_PTY_SLAVE;
	}

	strscpy(label_buf, "dev:chr_generic", 32);
	return PDEV_OTHER_CHR;
}

struct pressure_dev_entry *pressure_get_or_create_chrblk_dev(dev_t rdev,
							     umode_t mode)
{
	struct pressure_dev_entry *d;
	unsigned long flags;
	u8 def_prov;
	u32 def_max;
	char def_label[32];
	u8 dclass;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(dev_table, d, node, (u32)rdev) {
		if (!d->is_netdev && d->rdev == rdev) {
			spin_unlock_irqrestore(&ident_lock, flags);
			return d;
		}
	}

	d = kzalloc(sizeof(*d), GFP_ATOMIC);
	if (!d) {
		spin_unlock_irqrestore(&ident_lock, flags);
		return NULL;
	}
	dclass = classify_default_dev(rdev, mode, &def_prov, &def_max,
				      def_label);
	d->is_netdev = false;
	d->rdev = rdev;
	snprintf(d->name, sizeof(d->name), "%s_%u:%u",
		 S_ISBLK(mode) ? "blk" : "chr", MAJOR(rdev), MINOR(rdev));
	strscpy(d->label, def_label, sizeof(d->label));
	d->dev_pub_id = gen_secret_id();
	d->dev_kpriv_id = gen_secret_id();
	d->dev_class = dclass;
	d->provenance = def_prov;
	d->max_sessions = def_max;
	hash_add(dev_table, &d->node, (u32)rdev);
	spin_unlock_irqrestore(&ident_lock, flags);
	return d;
}

static int pressure_netdev_event(struct notifier_block *this,
				 unsigned long event, void *ptr)
{
	struct net_device *ndev = netdev_notifier_info_to_dev(ptr);
	struct pressure_dev_entry *d;
	unsigned long flags;
	bool is_lo;

	if (!ndev || !net_eq(dev_net(ndev), &init_net) ||
	    (event != NETDEV_REGISTER && event != NETDEV_CHANGENAME &&
	     event != NETDEV_UNREGISTER))
		return NOTIFY_DONE;

	is_lo = (ndev->flags & IFF_LOOPBACK) || strcmp(ndev->name, "lo") == 0;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(dev_table, d, node, (u32)ndev->ifindex + 0x10000U) {
		if (d->is_netdev && d->ifindex == ndev->ifindex) {
			if (event == NETDEV_CHANGENAME)
				strscpy(d->name, ndev->name, sizeof(d->name));
			else if (event == NETDEV_UNREGISTER) {
				hash_del(&d->node);
				kfree(d);
			}
			spin_unlock_irqrestore(&ident_lock, flags);
			return NOTIFY_DONE;
		}
	}
	if (event != NETDEV_REGISTER) {
		spin_unlock_irqrestore(&ident_lock, flags);
		return NOTIFY_DONE;
	}

	d = kzalloc(sizeof(*d), GFP_ATOMIC);
	if (d) {
		d->is_netdev = true;
		d->ifindex = ndev->ifindex;
		strscpy(d->name, ndev->name, sizeof(d->name));
		strscpy(d->label, is_lo ? "dev:net_lo" : "dev:net_ext",
			sizeof(d->label));
		d->dev_pub_id = gen_secret_id();
		d->dev_kpriv_id = gen_secret_id();
		d->dev_class = is_lo ? PDEV_NET_LO : PDEV_NET_EXT;
		d->provenance = is_lo ? PRESSURE_PROV_PRELOGIN_LOCAL :
					PRESSURE_PROV_REMOTE;
		d->max_sessions = 0;
		hash_add(dev_table, &d->node, (u32)ndev->ifindex + 0x10000U);
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return NOTIFY_DONE;
}

static struct notifier_block pressure_netdev_notifier = {
	.notifier_call = pressure_netdev_event,
};

int pressure_configure_dev_label(bool is_netdev, dev_t rdev,
				 const char *ifname, const char *label,
				 u8 dev_class, u8 prov, u32 max_sessions)
{
	struct pressure_dev_entry *d;
	unsigned long flags;

	spin_lock_irqsave(&ident_lock, flags);
	if (is_netdev) {
		int bkt;
		hash_for_each(dev_table, bkt, d, node) {
			if (d->is_netdev && strcmp(d->name, ifname) == 0) {
				strscpy(d->label, label, sizeof(d->label));
				d->dev_class = dev_class;
				d->provenance = prov;
				d->max_sessions = max_sessions;
				spin_unlock_irqrestore(&ident_lock, flags);
				return 0;
			}
		}
		spin_unlock_irqrestore(&ident_lock, flags);
		return -ENOENT;
	}

	hash_for_each_possible(dev_table, d, node, (u32)rdev) {
		if (!d->is_netdev && d->rdev == rdev) {
			strscpy(d->label, label, sizeof(d->label));
			d->dev_class = dev_class;
			d->provenance = prov;
			d->max_sessions = max_sessions;
			spin_unlock_irqrestore(&ident_lock, flags);
			return 0;
		}
	}

	d = kzalloc(sizeof(*d), GFP_ATOMIC);
	if (!d) {
		spin_unlock_irqrestore(&ident_lock, flags);
		return -ENOMEM;
	}
	d->is_netdev = false;
	d->rdev = rdev;
	snprintf(d->name, sizeof(d->name), "dev_%u:%u", MAJOR(rdev), MINOR(rdev));
	strscpy(d->label, label, sizeof(d->label));
	d->dev_pub_id = gen_secret_id();
	d->dev_kpriv_id = gen_secret_id();
	d->dev_class = dev_class;
	d->provenance = prov;
	d->max_sessions = max_sessions;
	hash_add(dev_table, &d->node, (u32)rdev);
	spin_unlock_irqrestore(&ident_lock, flags);
	return 0;
}

int pressure_register_user(uid_t pub_uid, gid_t pub_gid, u8 acct_type,
			   const char *label)
{
	struct pressure_user_entry *u;
	unsigned long flags;

	if (pub_uid == 0 || pub_uid == (uid_t)-1)
		return -EINVAL;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(user_table, u, node, pub_uid) {
		if (u->pub_uid == pub_uid) {
			u->pub_gid = pub_gid;
			u->account_type = acct_type;
			if (label && label[0])
				strscpy(u->label, label, sizeof(u->label));
			spin_unlock_irqrestore(&ident_lock, flags);
			return 0;
		}
	}

	u = kzalloc(sizeof(*u), GFP_ATOMIC);
	if (!u) {
		spin_unlock_irqrestore(&ident_lock, flags);
		return -ENOMEM;
	}
	u->pub_uid = pub_uid;
	u->pub_gid = pub_gid;
	u->kpriv_uid = gen_secret_id();
	u->account_type = acct_type;
	strscpy(u->label, (label && label[0]) ? label : "subj:user",
		sizeof(u->label));
	hash_add(user_table, &u->node, pub_uid);
	spin_unlock_irqrestore(&ident_lock, flags);
	return 0;
}

bool pressure_lookup_user_kpriv(uid_t pub_uid, u64 *kpriv_uid_out,
				u8 *acct_type_out, char *label_out)
{
	struct pressure_user_entry *u;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(user_table, u, node, pub_uid) {
		if (u->pub_uid == pub_uid) {
			if (kpriv_uid_out)
				*kpriv_uid_out = u->kpriv_uid;
			if (acct_type_out)
				*acct_type_out = u->account_type;
			if (label_out)
				strscpy(label_out, u->label, 32);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return found;
}

u64 pressure_get_or_mint_subj_kpriv(uid_t pub_uid, gid_t pub_gid, u8 acct_type,
				    const char *label)
{
	struct pressure_user_entry *u;
	struct pressure_subj_kpriv_entry *se;
	unsigned long flags;
	const char *lbl = (label && label[0]) ? label : "subj:daemon";
	u32 h;
	u64 kpriv;

	(void)pub_gid;
	(void)acct_type;
	h = jhash(lbl, strlen(lbl), pub_uid);

	spin_lock_irqsave(&ident_lock, flags);
	if (pub_uid != 0) {
		hash_for_each_possible(user_table, u, node, pub_uid) {
			if (u->pub_uid == pub_uid && !strcmp(u->label, lbl)) {
				kpriv = u->kpriv_uid;
				spin_unlock_irqrestore(&ident_lock, flags);
				return kpriv;
			}
		}
	}
	hash_for_each_possible(subj_kpriv_table, se, node, h) {
		if (se->pub_uid == pub_uid && !strcmp(se->label, lbl)) {
			kpriv = se->kpriv_uid;
			spin_unlock_irqrestore(&ident_lock, flags);
			return kpriv;
		}
	}
	kpriv = gen_secret_id();
	se = kzalloc(sizeof(*se), GFP_ATOMIC);
	if (se) {
		se->pub_uid = pub_uid;
		se->kpriv_uid = kpriv;
		strscpy(se->label, lbl, sizeof(se->label));
		hash_add(subj_kpriv_table, &se->node, h);
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return kpriv;
}

static dev_t task_real_ctty_dev(struct task_struct *tsk, pid_t *sid_out)
{
	unsigned long flags;
	struct tty_struct *tty;
	dev_t rdev = 0;

	if (sid_out)
		*sid_out = 0;
	if (!tsk)
		return 0;

	/*
	 * siglock pins tsk->signal->tty (proc_clear_tty() acquires siglock
	 * before dropping the tty kref), so reading tty->flags and
	 * tty_devnum(tty) under siglock is race-free and safe in atomic context.
	 */
	rcu_read_lock();
	/* Use the initial PID namespace for the lifetime of the ticket. */
	if (sid_out)
		*sid_out = pid_nr(task_session(tsk));
	if (lock_task_sighand(tsk, &flags)) {
		tty = tsk->signal ? tsk->signal->tty : NULL;
		if (tty &&
		    !test_bit(TTY_HUPPED, &tty->flags) &&
		    !test_bit(TTY_HUPPING, &tty->flags))
			rdev = tty_devnum(tty);
		unlock_task_sighand(tsk, &flags);
	}
	rcu_read_unlock();

	return rdev;
}

static void prune_revoked_sessions_locked(void)
{
	struct pressure_session_entry *s;
	struct hlist_node *tmp;
	int bkt;
	u64 now = get_jiffies_64();

	hash_for_each_safe(session_table, bkt, tmp, s, node) {
		if (s->revoked &&
		    (s->expires_jiffies == 0 ||
		     time_after64(now, s->expires_jiffies + 60 * HZ))) {
			hash_del(&s->node);
			kfree(s);
		}
	}
}

int pressure_issue_uid_ticket(pid_t target_pid, uid_t pub_uid, u8 provenance,
			      dev_t claimed_tty_dev, const char *override_label,
			      u32 ttl_sec)
{
	struct pressure_user_entry *u = NULL, *iter;
	struct pressure_dev_entry *d = NULL;
	struct pressure_uid_ticket *tk;
	struct pressure_session_entry *sess = NULL;
	struct task_struct *target_tsk = NULL;
	unsigned long flags;
	u64 sess_priv = gen_secret_id();
	u64 bound_dev_priv = 0;
	u64 seat_priv = 0;
	dev_t real_ctty = 0;
	pid_t real_sid = 0;
	u64 sess_expires;

	/* Inspect the target task's REAL kernel controlling TTY and POSIX session */
	rcu_read_lock();
	target_tsk = pid_task(find_pid_ns(target_pid, &init_pid_ns), PIDTYPE_PID);
	if (target_tsk)
		get_task_struct(target_tsk);
	rcu_read_unlock();

	if (!target_tsk)
		return -ESRCH;

	real_ctty = task_real_ctty_dev(target_tsk, &real_sid);

	if (ttl_sec == 0)
		ttl_sec = 43200U; /* 12-hour default grant TTL */
	sess_expires = get_jiffies_64() + (u64)ttl_sec * HZ;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(user_table, iter, node, pub_uid) {
		if (iter->pub_uid == pub_uid) {
			u = iter;
			break;
		}
	}
	if (!u) {
		spin_unlock_irqrestore(&ident_lock, flags);
		put_task_struct(target_tsk);
		return -ENOENT;
	}

	/*
	 * Anti-spoofing gate for interactive human sessions:
	 * Never trust a userspace-claimed tty pathname (e.g. "/dev/tty1") unless
	 * the target task's real kernel controlling terminal matches!
	 */
	if (u->account_type == PRESSURE_ACCT_HUMAN) {
		if (claimed_tty_dev != 0 && real_ctty != claimed_tty_dev) {
			spin_unlock_irqrestore(&ident_lock, flags);
			pressure_record_violation(target_tsk,
						  PVIO_TTY_SPOOF_BLOCKED,
						  (u32)claimed_tty_dev,
						  "ctty_spoof_mismatch");
			put_task_struct(target_tsk);
			return -EACCES;
		}
	}

	if (u->account_type == PRESSURE_ACCT_HUMAN && real_ctty != 0) {
		hash_for_each_possible(dev_table, d, node, (u32)real_ctty) {
			if (!d->is_netdev && d->rdev == real_ctty)
				break;
			d = NULL;
		}
		if (!d) {
			u8 dprov;
			u32 dmax;
			char dlab[32];
			u8 dcls = classify_default_dev(real_ctty, S_IFCHR, &dprov,
						       &dmax, dlab);
			d = kzalloc(sizeof(*d), GFP_ATOMIC);
			if (!d) {
				spin_unlock_irqrestore(&ident_lock, flags);
				put_task_struct(target_tsk);
				return -ENOMEM;
			}
			d->rdev = real_ctty;
			snprintf(d->name, sizeof(d->name), "chr_%u:%u",
				 MAJOR(real_ctty), MINOR(real_ctty));
			strscpy(d->label, dlab, sizeof(d->label));
			d->dev_pub_id = gen_secret_id();
			d->dev_kpriv_id = gen_secret_id();
			d->dev_class = dcls;
			d->provenance = dprov;
			d->max_sessions = dmax;
			hash_add(dev_table, &d->node, (u32)real_ctty);
		}

		if (d->provenance == PRESSURE_PROV_REMOTE)
			provenance = PRESSURE_PROV_REMOTE;

		if (d->max_sessions > 0 &&
		    d->active_sessions >= d->max_sessions) {
			spin_unlock_irqrestore(&ident_lock, flags);
			pressure_record_violation(target_tsk,
						  PVIO_SEAT_MAX_SESSIONS,
						  (u32)real_ctty, d->label);
			put_task_struct(target_tsk);
			return -EBUSY;
		}

		d->active_sessions++;
		d->owner_leader_pid = target_pid;
		d->owner_session_priv_id = sess_priv;
		/*
		 * Only true physical virtual terminals (tty1..tty63, major 4
		 * minor 1..63) with AUTH_LOCAL provenance receive physical seat
		 * input authority; serial consoles and PTYs do not.
		 */
		if (provenance == PRESSURE_PROV_AUTH_LOCAL &&
		    MAJOR(real_ctty) == 4 &&
		    MINOR(real_ctty) >= 1 && MINOR(real_ctty) <= 63) {
			seat_priv = local_seat_kpriv_id;
			d->owner_seat_kpriv_id = seat_priv;
		}
		bound_dev_priv = d->dev_kpriv_id;
	}

	tk = kzalloc(sizeof(*tk), GFP_ATOMIC);
	if (!tk) {
		if (d && d->active_sessions > 0) {
			d->active_sessions--;
			if (d->active_sessions == 0)
				d->owner_session_priv_id = 0;
		}
		spin_unlock_irqrestore(&ident_lock, flags);
		put_task_struct(target_tsk);
		return -ENOMEM;
	}

	if (u->account_type == PRESSURE_ACCT_HUMAN) {
		sess = kzalloc(sizeof(*sess), GFP_ATOMIC);
		if (!sess) {
			kfree(tk);
			if (d && d->active_sessions > 0) {
				d->active_sessions--;
				if (d->active_sessions == 0)
					d->owner_session_priv_id = 0;
			}
			spin_unlock_irqrestore(&ident_lock, flags);
			put_task_struct(target_tsk);
			return -ENOMEM;
		}
		sess->session_priv_id = sess_priv;
		sess->bound_dev_kpriv_id = bound_dev_priv;
		sess->bound_ctty_dev = real_ctty;
		sess->leader_pid = target_pid;
		sess->bound_sid = real_sid;
		sess->expires_jiffies = sess_expires;
		sess->revoked = false;
		prune_revoked_sessions_locked();
		hash_add(session_table, &sess->node, (u32)sess_priv);
	}

	tk->target_pid = target_pid;
	tk->bound_sid = real_sid;
	tk->bound_ctty_dev = (u->account_type == PRESSURE_ACCT_HUMAN) ? real_ctty : 0;
	tk->pub_uid = pub_uid;
	tk->kpriv_uid = u->kpriv_uid;
	tk->session_priv_id = sess_priv;
	tk->seat_kpriv_id = seat_priv;
	tk->bound_dev_kpriv_id = bound_dev_priv;
	tk->account_type = u->account_type;
	tk->provenance = provenance;
	strscpy(tk->label, (override_label && override_label[0]) ?
		override_label : u->label, sizeof(tk->label));
	tk->expires_jiffies = get_jiffies_64() + 30 * HZ;
	list_add_tail(&tk->list, &ticket_list);
	spin_unlock_irqrestore(&ident_lock, flags);
	put_task_struct(target_tsk);
	return 0;
}

bool pressure_consume_uid_ticket(pid_t pid, uid_t target_pub_uid,
				 struct pressure_uid_ticket *out)
{
	struct pressure_uid_ticket *tk, *tmp;
	unsigned long flags;
	u64 now = get_jiffies_64();
	pid_t cur_sid = 0;
	dev_t cur_ctty = task_real_ctty_dev(current, &cur_sid);
	bool matched = false;

	spin_lock_irqsave(&ident_lock, flags);
	list_for_each_entry_safe(tk, tmp, &ticket_list, list) {
		if (time_after64(now, tk->expires_jiffies)) {
			list_del(&tk->list);
			kfree(tk);
			continue;
		}
		if (!matched && tk->target_pid == pid &&
		    tk->pub_uid == target_pub_uid) {
			/* Re-verify real controlling TTY & session at setuid time */
			if (tk->account_type == PRESSURE_ACCT_HUMAN &&
			    (cur_sid != tk->bound_sid ||
			     cur_ctty != tk->bound_ctty_dev)) {
				list_del(&tk->list);
				kfree(tk);
				continue;
			}
			*out = *tk;
			list_del(&tk->list);
			kfree(tk);
			matched = true;
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return matched;
}

void pressure_release_session_devices(u64 session_priv_id)
{
	struct pressure_dev_entry *d;
	struct pressure_session_entry *s;
	unsigned long flags;
	int bkt;

	if (!session_priv_id)
		return;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(session_table, s, node, (u32)session_priv_id) {
		if (s->session_priv_id == session_priv_id)
			s->revoked = true;
	}
	hash_for_each(dev_table, bkt, d, node) {
		if (d->owner_session_priv_id == session_priv_id) {
			if (d->active_sessions > 0)
				d->active_sessions--;
			if (d->active_sessions == 0) {
				d->owner_leader_pid = 0;
				d->owner_session_priv_id = 0;
				d->owner_seat_kpriv_id = 0;
			}
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
}

void pressure_release_leader_devices(pid_t leader_pid)
{
	struct pressure_dev_entry *d;
	struct pressure_session_entry *s;
	unsigned long flags;
	int bkt;

	if (leader_pid <= 0)
		return;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each(session_table, bkt, s, node) {
		if (s->leader_pid == leader_pid)
			s->revoked = true;
	}
	hash_for_each(dev_table, bkt, d, node) {
		if (d->owner_leader_pid == leader_pid) {
			if (d->active_sessions > 0)
				d->active_sessions--;
			if (d->active_sessions == 0) {
				d->owner_leader_pid = 0;
				d->owner_session_priv_id = 0;
				d->owner_seat_kpriv_id = 0;
			}
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
}

bool pressure_session_is_active(u64 session_priv_id)
{
	struct pressure_session_entry *s;
	unsigned long flags;
	u64 now = get_jiffies_64();
	bool active = false;

	if (!session_priv_id)
		return false;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(session_table, s, node, (u32)session_priv_id) {
		if (s->session_priv_id == session_priv_id) {
			if (!s->revoked &&
			    (s->expires_jiffies == 0 ||
			     !time_after64(now, s->expires_jiffies)))
				active = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return active;
}

/*
 * Resolve a task's live, kernel-verified controlling device/session label:
 * - Interactive human accounts: verified ONLY when the session exists, is not
 *   revoked or expired, provenance == AUTH_LOCAL, AND current's real kernel
 *   controlling TTY and POSIX SID still match the session grant! Otherwise
 *   returns "dev:none".
 * - Daemons: "dev:service" (independent of interactive login, never tty1).
 * - authd:   "dev:authd".
 * - Boot/unauthenticated system tasks: "dev:none".
 */
static bool verified_session_dev(struct task_struct *tsk,
				       const struct cred *cred,
				       char *dev_lbl_out, size_t sz, bool unix_ipc, bool allow_remote)
{
	const struct pressure_cred_blob *cb = pressure_cred(cred);
	struct pressure_session_entry *s = NULL, *iter;
	struct pressure_dev_entry *d = NULL;
	unsigned long flags;
	u8 prov;
	pid_t cur_sid = 0;
	dev_t cur_ctty = 0;
	u64 now;
	bool verified = false, delegated_pty, detached;
	pid_t leader_pid = 0;

	strscpy(dev_lbl_out, "dev:none", sz);
	if (!cb || !tsk)
		return false;
	if (tsk->flags & PF_KTHREAD) {
		strscpy(dev_lbl_out, "dev:kernel", sz);
		return true;
	}

	if (cb->account_type == PRESSURE_ACCT_DAEMON) {
		strscpy(dev_lbl_out, "dev:service", sz);
		return true;
	}
	if (cb->account_type == PRESSURE_ACCT_AUTHD) {
		strscpy(dev_lbl_out, "dev:authd", sz);
		return true;
	}
	if (cb->account_type != PRESSURE_ACCT_HUMAN)
		return false;

	prov = pressure_effective_prov(tsk, cred);
	if ((prov != PRESSURE_PROV_AUTH_LOCAL &&
	     !(allow_remote && prov == PRESSURE_PROV_REMOTE)) || !cb->session_priv_id ||
	    !cb->bound_ctty_dev)
		return false;

	cur_ctty = task_real_ctty_dev(tsk, &cur_sid);
	/*
	 * A graphical terminal starts a new POSIX session on a Unix98 PTY.
	 * Keep that context separate from the physical console's authority.
	 * The inherited Pressure credential still names the original ticket.
	 */
	delegated_pty = MAJOR(cb->bound_ctty_dev) == 4 &&
			MINOR(cb->bound_ctty_dev) == 1 &&
			MAJOR(cur_ctty) >= UNIX98_PTY_SLAVE_MAJOR &&
			MAJOR(cur_ctty) < UNIX98_PTY_SLAVE_MAJOR + UNIX98_PTY_MAJOR_COUNT &&
			cur_sid && cur_sid != cb->bound_sid;
#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
	detached = unix_ipc && MAJOR(cb->bound_ctty_dev) == 4 &&
		   MINOR(cb->bound_ctty_dev) == 1 && !cur_ctty &&
		   cur_sid && cur_sid != cb->bound_sid;
#else
	(void)unix_ipc;
	detached = false;
#endif
	if (!delegated_pty && !detached &&
	    (!cur_ctty || cur_ctty != cb->bound_ctty_dev ||
	     cur_sid != cb->bound_sid))
		return false;

	now = get_jiffies_64();
	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(session_table, iter, node, (u32)cb->session_priv_id) {
		if (iter->session_priv_id == cb->session_priv_id) {
			s = iter;
			break;
		}
	}
	if (s && !s->revoked &&
	    (s->expires_jiffies == 0 || !time_after64(now, s->expires_jiffies)) &&
	    s->bound_ctty_dev == cb->bound_ctty_dev &&
	    s->bound_sid == cb->bound_sid &&
	    s->bound_dev_kpriv_id == cb->bound_dev_kpriv_id) {
		if (detached) {
			leader_pid = s->leader_pid;
			goto out;
		}
		if (delegated_pty) {
			strscpy(dev_lbl_out, "dev:delegated_pty", sz);
			verified = true;
			goto out;
		}
		hash_for_each_possible(dev_table, d, node, (u32)cur_ctty) {
			if (!d->is_netdev && d->rdev == cur_ctty) {
				strscpy(dev_lbl_out, d->label, sz);
				verified = true;
				break;
			}
		}
	}
out:
	spin_unlock_irqrestore(&ident_lock, flags);
	if (leader_pid) {
		struct task_struct *leader;
		pid_t leader_sid;
		dev_t leader_tty;

		rcu_read_lock();
		leader = find_task_by_pid_ns(leader_pid, &init_pid_ns);
		leader_tty = task_real_ctty_dev(leader, &leader_sid);
		rcu_read_unlock();
		if (leader_tty == cb->bound_ctty_dev && leader_sid == cb->bound_sid) {
			strscpy(dev_lbl_out, "dev:tty1_helper", sz);
			verified = true;
		}
	}
	return verified;
}

bool pressure_get_verified_session_dev(struct task_struct *tsk,
				       const struct cred *cred,
				       char *dev_lbl_out, size_t sz)
{
	return verified_session_dev(tsk, cred, dev_lbl_out, sz, false, false);
}

void pressure_get_unix_session_dev(const struct cred *cred, char *out, size_t sz)
{
	verified_session_dev(current, cred, out, sz, true, false);
}

#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
bool pressure_get_proxy_session_dev(const struct cred *cred, char *out,
				    size_t sz, bool established)
{
	return verified_session_dev(current, cred, out, sz, true, established);
}
#endif

static bool label_match(const char *rule_lbl, const char *actual)
{
	size_t rlen;

	if (!rule_lbl || !rule_lbl[0] || strcmp(rule_lbl, "*") == 0)
		return true;
	if (!actual || !actual[0])
		return false;
	rlen = strlen(rule_lbl);
	if (rlen >= 2 && rule_lbl[rlen - 1] == '*')
		return strncmp(rule_lbl, actual, rlen - 1) == 0;
	return strcmp(rule_lbl, actual) == 0;
}

int pressure_add_policy_rule(u32 action, const char *subj, const char *obj,
			     const char *dev, u32 ev_mask, u8 max_prov)
{
#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
	if ((ev_mask & (PEV_LOCAL_PROXY | PEV_PROC_SELF_FD | PEV_LOCAL_CALLBACK |
			PEV_LOCAL_CALLBACK_RELAY)) &&
	    ((ev_mask != PEV_LOCAL_PROXY && ev_mask != PEV_PROC_SELF_FD &&
	      ev_mask != PEV_LOCAL_CALLBACK && ev_mask != PEV_LOCAL_CALLBACK_RELAY) ||
	     max_prov != PRESSURE_PROV_AUTH_LOCAL ||
	     strncmp(subj, "subj:", 5) || !subj[5] || strchr(subj, '*') ||
	     strncmp(obj, "obj:", 4) || !obj[4] || strchr(obj, '*') ||
	     (strcmp(dev, "dev:console_tty1") && strcmp(dev, "dev:tty1_helper"))))
		return -EINVAL;
#else
	if ((ev_mask & (PEV_LOCAL_PROXY | PEV_PROC_SELF_FD | PEV_LOCAL_CALLBACK |
			PEV_LOCAL_CALLBACK_RELAY | PEV_USERNS | PEV_USERNS_NESTED)) ||
	    (obj && strcmp(obj, "obj:posix_fd_abi") == 0 && !(ev_mask & PEV_POSIX_FD)) ||
	    (dev && strcmp(dev, "dev:tty1_helper") == 0))
		return -EINVAL;
#endif

	mutex_lock(&txn_lock);
	{
		struct pressure_policy_pack *p = begin_pack_edit_locked();
		struct pressure_policy_rule nr = {};
		int err;

		if (!p) {
			mutex_unlock(&txn_lock);
			return -ENOMEM;
		}
		nr.active = true;
		nr.action = action;
		strscpy(nr.subj_label, subj ? subj : "*", sizeof(nr.subj_label));
		strscpy(nr.obj_label, obj ? obj : "*", sizeof(nr.obj_label));
		strscpy(nr.dev_label, dev ? dev : "*", sizeof(nr.dev_label));
		nr.event_mask = ev_mask ? ev_mask : PEV_ALL;
		nr.max_provenance = max_prov;
		err = pack_append_policy_rule(p, &nr);
		finish_pack_edit_locked(p, err);
		mutex_unlock(&txn_lock);
		return err;
	}
}

void pressure_flush_policy_rules(void)
{
	struct pressure_policy_pack *p;

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (p) {
		clear_pack_policy(p);
		finish_pack_edit_locked(p, 0);
	}
	mutex_unlock(&txn_lock);
}

static inline bool policy_rule_matches_cond(const struct pressure_policy_rule *r,
					    const char *dev, u32 ev_bit, u8 prov,
					    bool *out_decision)
{
	if (!r->active)
		return false;
	if (r->action == 0) {
		if (!(r->event_mask & ev_bit))
			return false;
	} else {
		if ((r->event_mask & ev_bit) != ev_bit)
			return false;
	}
	if (!label_match(r->dev_label, dev))
		return false;
	if (r->action == 0) {
		*out_decision = false;
		return true;
	}
	if (prov <= r->max_provenance) {
		*out_decision = true;
		return true;
	}
	return false;
}

bool pressure_eval_policy_rule(const char *subj, const char *obj,
			       const char *dev, u32 ev_bit, u8 prov,
			       bool *matched)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_policy_node *n;
	const char *s = (subj && subj[0]) ? subj : "*";
	const char *o = (obj && obj[0]) ? obj : "obj:unlabeled";
	u32 best_seq = UINT_MAX;
	bool decision = true;
	u32 b;

	*matched = false;
	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (!pack) {
		rcu_read_unlock();
		return true;
	}

	/* 1. O(1) exact (subj, obj) hash bucket probe */
	b = hash_subj_obj(s, o);
	hlist_for_each_entry_rcu(n, &pack->exact_ht[b], exact_node) {
		bool d;

		if (n->r.seq >= best_seq)
			continue;
		if (strcmp(n->r.subj_label, s) != 0 ||
		    strcmp(n->r.obj_label, o) != 0)
			continue;
		if (policy_rule_matches_cond(&n->r, dev, ev_bit, prov, &d)) {
			best_seq = n->r.seq;
			decision = d;
			*matched = true;
		}
	}

	/* 2. Ordered wildcard/prefix scan (stops early as soon as seq >= best_seq) */
	list_for_each_entry(n, &pack->wild_list, wild_node) {
		bool d;

		if (n->r.seq >= best_seq)
			break;
		if (!label_match(n->r.subj_label, s) ||
		    !label_match(n->r.obj_label, o))
			continue;
		if (policy_rule_matches_cond(&n->r, dev, ev_bit, prov, &d)) {
			best_seq = n->r.seq;
			decision = d;
			*matched = true;
			break;
		}
	}

	rcu_read_unlock();
	return decision;
}

bool pressure_posix_fd_allowed(const struct cred *cred)
{
	const struct pressure_cred_blob *cb = pressure_cred(cred);
	u8 prov;
	char dev_lbl[32] = "";
	bool matched = false;

	if (!cb)
		return false;
	if (cb->posix_fd_granted)
		return true;
	prov = pressure_effective_prov(current, cred);
	if (prov == PRESSURE_PROV_REMOTE)
		return false;

	pressure_get_verified_session_dev(current, cred, dev_lbl,
					  sizeof(dev_lbl));

	/* Policy-granted PEV_POSIX_FD for local interpreters & developer sessions */
	if (pressure_eval_policy_rule(cb->label, "obj:posix_fd_abi", dev_lbl,
				      PEV_POSIX_FD, prov, &matched) &&
	    matched)
		return true;

#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
	if (cb->account_type == PRESSURE_ACCT_HUMAN && dev_lbl[0])
		return pressure_eval_exact_local_rule(
			cb->label, "obj:posix_fd_abi", dev_lbl, PEV_LOGIN);
#endif
	return false;
}

bool pressure_eval_exact_local_rule(const char *subject, const char *object,
			       const char *device, u32 event)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_policy_node *n;
	u32 best_seq = UINT_MAX;
	bool allowed = false;
	u32 b;

	if (!subject || !object || !device)
		return false;

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		b = hash_subj_obj(subject, object);
		hlist_for_each_entry_rcu(n, &pack->exact_ht[b], exact_node) {
			const struct pressure_policy_rule *rule = &n->r;

			if (rule->seq >= best_seq)
				continue;
			if (!rule->active || rule->event_mask != event ||
			    rule->max_provenance != PRESSURE_PROV_AUTH_LOCAL ||
			    strcmp(rule->subj_label, subject) ||
			    strcmp(rule->obj_label, object) ||
			    strcmp(rule->dev_label, device))
				continue;
			best_seq = rule->seq;
			allowed = rule->action != 0;
		}
	}
	rcu_read_unlock();
	return allowed;
}

int pressure_add_transition_rule(const char *from_subj, const char *exe_obj,
				 const char *to_subj, u8 acct_type, u8 fd_mode,
				 bool set_mls, u16 mls_level, u64 mls_cats)
{
	struct pressure_policy_pack *p;
	struct pressure_transition_rule tr = {};
	int err;

	if (!from_subj || !exe_obj || !to_subj)
		return -EINVAL;
	if ((acct_type != PRESSURE_ACCT_HUMAN &&
	     acct_type != PRESSURE_ACCT_DAEMON) ||
	    fd_mode > PRESSURE_TRANS_FD_POSIX)
		return -EINVAL;
	if (strncmp(exe_obj, "obj:", 4) != 0 || !exe_obj[4] ||
	    strchr(exe_obj, '*'))
		return -EINVAL;
	if (strncmp(to_subj, "subj:", 5) != 0 || !to_subj[5] ||
	    strchr(to_subj, '*') ||
	    !strcmp(to_subj, "subj:boot") ||
	    !strcmp(to_subj, "subj:kernel") ||
	    !strcmp(to_subj, "subj:pressure_authd") ||
	    !strcmp(to_subj, "subj:sfw_worker"))
		return -EINVAL;

	tr.active = true;
	tr.acct_type = acct_type;
	tr.fd_mode = fd_mode;
	tr.set_mls = set_mls;
	tr.mls_level = mls_level;
	tr.mls_cats = mls_cats;
	strscpy(tr.from_subj, from_subj[0] ? from_subj : "*",
		sizeof(tr.from_subj));
	strscpy(tr.exe_obj, exe_obj, sizeof(tr.exe_obj));
	strscpy(tr.to_subj, to_subj, sizeof(tr.to_subj));

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (!p) {
		mutex_unlock(&txn_lock);
		return -ENOMEM;
	}
	err = pack_append_trans_rule(p, &tr);
	finish_pack_edit_locked(p, err);
	mutex_unlock(&txn_lock);
	return err;
}

void pressure_flush_transition_rules(void)
{
	struct pressure_policy_pack *p;

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (p) {
		clear_pack_trans(p);
		finish_pack_edit_locked(p, 0);
	}
	mutex_unlock(&txn_lock);
}

bool pressure_lookup_transition(const char *from_subj, const char *exe_obj,
				struct pressure_transition_rule *out)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_trans_node *n, *best = NULL;
	u32 b;

	if (!from_subj || !exe_obj || !exe_obj[0])
		return false;

	b = hash_exe_obj(exe_obj);
	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		/* Prefer exact from_subj match over wildcard from_subj */
		hlist_for_each_entry_rcu(n, &pack->trans_ht[b], exe_node) {
			if (!n->r.active || strcmp(n->r.exe_obj, exe_obj) != 0)
				continue;
			if (strcmp(n->r.from_subj, from_subj) == 0) {
				best = n;
				break;
			}
			if (!best && label_match(n->r.from_subj, from_subj))
				best = n;
		}
		if (best && out)
			*out = best->r;
	}
	rcu_read_unlock();
	return best != NULL;
}

int pressure_format_transitions(struct seq_file *m, void *v)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_trans_node *n;
	unsigned int i = 0;

	(void)v;
	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(n, &pack->trans_order, order_node) {
			const char *fstr =
				(n->r.fd_mode == PRESSURE_TRANS_FD_CRYPTO) ? "crypto" :
				(n->r.fd_mode == PRESSURE_TRANS_FD_POSIX) ? "posix" :
				"inherit";
			seq_printf(m, "idx=%u from=%s exe=%s to=%s type=%u fd=%s mls=s%u:0x%llx\n",
				   i++, n->r.from_subj, n->r.exe_obj,
				   n->r.to_subj, n->r.acct_type, fstr,
				   n->r.mls_level, n->r.mls_cats);
		}
	}
	rcu_read_unlock();
	return 0;
}

int pressure_unix_add_rule(u32 action, const char *subj, u16 sock_type,
			   u32 op_mask, const char *endpoint, const char *peer,
			   const char *dev_lbl, u8 max_prov, const char *exe)
{
	struct pressure_policy_pack *p;
	struct pressure_unix_rule ur = {};
	int err;

	if (sock_type != 0 && sock_type != SOCK_STREAM &&
	    sock_type != SOCK_DGRAM && sock_type != SOCK_SEQPACKET)
		return -EINVAL;

	if (exe[0] && (strncmp(exe, "obj:", 4) || !exe[4] || strchr(exe, '*')))
		return -EINVAL;

	if (!strcmp(dev_lbl, "dev:tty1_helper")) {
#ifndef CONFIG_SECURITY_PRESSURE_DESKTOP
		return -EINVAL;
#else
		u32 pair_ops = PUNIX_OP_SOCKETPAIR | PUNIX_OP_SEND | PUNIX_OP_RECV;
		bool local_pair = op_mask && !(op_mask & ~pair_ops) &&
				  !strncmp(endpoint, "pair:", 5) &&
				  !strcmp(endpoint + 5, subj) && !strcmp(peer, subj);
		bool chatgpt_adapter =
			!strcmp(endpoint, "/run/trimos/chatgpt-auth.sock") &&
			!strcmp(peer, "subj:boot") && !strcmp(subj, "subj:user_desktop") &&
			((!strcmp(exe, "obj:chatgpt_connector") && op_mask == PUNIX_OP_CONNECT) ||
			 (!strcmp(exe, "obj:chatgpt_adapter") &&
			  op_mask && !(op_mask & ~(PUNIX_OP_SEND | PUNIX_OP_RECV))));

		if (!exe[0] || strncmp(subj, "subj:", 5) || !subj[5] ||
		    strchr(subj, '*') || max_prov != PRESSURE_PROV_AUTH_LOCAL ||
		    sock_type != SOCK_STREAM ||
		    (!local_pair && !chatgpt_adapter &&
		     (op_mask != PUNIX_OP_CREATE || strcmp(endpoint, "-"))))
			return -EINVAL;
#endif
	}

	ur.active = true;
	ur.action = action ? 1U : 0U;
	ur.sock_type = sock_type;
	ur.op_mask = op_mask ? (op_mask & PUNIX_OP_ALL) : PUNIX_OP_ALL;
	ur.max_provenance = max_prov;
	strscpy(ur.exe_label, exe, sizeof(ur.exe_label));
	strscpy(ur.subj_label, (subj && subj[0]) ? subj : "*",
		sizeof(ur.subj_label));
	strscpy(ur.endpoint, (endpoint && endpoint[0]) ? endpoint : "-",
		sizeof(ur.endpoint));
	strscpy(ur.peer_label, (peer && peer[0]) ? peer : "*",
		sizeof(ur.peer_label));
	strscpy(ur.dev_label, (dev_lbl && dev_lbl[0]) ? dev_lbl : "*",
		sizeof(ur.dev_label));

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (!p) {
		mutex_unlock(&txn_lock);
		return -ENOMEM;
	}
	err = pack_append_unix_rule(p, &ur);
	finish_pack_edit_locked(p, err);
	mutex_unlock(&txn_lock);
	return err;
}

void pressure_unix_flush_rules(void)
{
	struct pressure_policy_pack *p;

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (p) {
		clear_pack_unix(p);
		finish_pack_edit_locked(p, 0);
	}
	mutex_unlock(&txn_lock);
}

bool pressure_unix_eval_rule(const char *subj, u16 sock_type, u32 op_bit,
			     const char *endpoint, const char *peer,
			     const char *dev_lbl, u8 prov, bool *matched)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_unix_node *un;
	bool decision = false, exe_checked = false;
	struct file *executable = NULL;
	const struct pressure_inode_blob *exe_inode = NULL;

	if (matched)
		*matched = false;

	if (endpoint && endpoint[0] &&
	    pressure_boot_manifest_check(current_cred(), endpoint, op_bit) < 0)
		return false;

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (!pack) {
		rcu_read_unlock();
		return false;
	}

	list_for_each_entry_rcu(un, &pack->unix_order, order_node) {
		const struct pressure_unix_rule *r = &un->r;

		if (!r->active)
			continue;
		if (!(r->op_mask & op_bit))
			continue;
		if (r->sock_type != 0 && sock_type != 0 &&
		    r->sock_type != sock_type)
			continue;
		if (!label_match(r->subj_label, subj))
			continue;
		if (dev_lbl && !strcmp(dev_lbl, "dev:tty1_helper") &&
		    strcmp(r->dev_label, "dev:tty1_helper"))
			continue;
		if (!label_match(r->dev_label,
				 (dev_lbl && dev_lbl[0]) ? dev_lbl : "dev:none"))
			continue;

		if (op_bit == PUNIX_OP_CREATE) {
			if (r->action == 0 &&
			    strcmp(r->endpoint, "-") != 0 &&
			    strcmp(r->endpoint, "*") != 0)
				continue;
		} else if (op_bit == PUNIX_OP_SOCKETPAIR) {
			if (strcmp(r->endpoint, "-") != 0 &&
			    !label_match(r->endpoint, endpoint))
				continue;
			if (peer && !label_match(r->peer_label, peer))
				continue;
		} else {
			if (strcmp(r->endpoint, "-") == 0)
				continue;
			if (!label_match(r->endpoint, endpoint))
				continue;
			if (peer && !label_match(r->peer_label, peer))
				continue;
		}

		if (r->exe_label[0]) {
			if (!exe_checked) {
				exe_checked = true;
				if (current->mm)
					executable = get_mm_exe_file(current->mm);
				if (executable)
					exe_inode = pressure_inode(file_inode(executable));
			}
			if (!exe_inode || strcmp(r->exe_label, exe_inode->label))
				continue;
		}

		if (r->action == 0) {
			if (matched)
				*matched = true;
			decision = false;
			break;
		}

		if (prov <= r->max_provenance) {
			if (matched)
				*matched = true;
			decision = true;
			break;
		}
	}
	rcu_read_unlock();
	if (executable)
		fput(executable);
	return decision;
}

void pressure_refresh_inode_xattr(struct dentry *dentry, struct inode *inode)
{
	struct pressure_inode_blob *ib = pressure_inode(inode);
	struct pressure_xattr_disk_v2 xdisk = {};
	ssize_t sz;

	if (!ib || !inode)
		return;

	if (!ib->obj_pub_id)
		ib->obj_pub_id = gen_secret_id();

	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode)) {
		struct pressure_dev_entry *d =
			pressure_get_or_create_chrblk_dev(inode->i_rdev,
							  inode->i_mode);
		ib->is_device = true;
		ib->rdev = inode->i_rdev;
		if (d) {
			ib->obj_pub_id = d->dev_pub_id;
			ib->dev_class = d->dev_class;
			strscpy(ib->label, d->label, sizeof(ib->label));
		}
		ib->initialized = true;
		return;
	}

	if (!dentry || !(inode->i_sb->s_flags & SB_ACTIVE))
		return;
	if (!(inode->i_opflags & IOP_XATTR)) {
		smp_store_release(&ib->initialized, true);
		return;
	}

	sz = __vfs_getxattr(dentry, inode, XATTR_NAME_PRESSURE, &xdisk,
			    sizeof(xdisk));
	if (sz < 0 && sz != -ENODATA && sz != -EOPNOTSUPP && sz != -ERANGE)
		return;

	if ((sz == sizeof(struct pressure_xattr_disk) &&
	     xdisk.magic == PRESSURE_XATTR_MAGIC) ||
	    (sz == sizeof(struct pressure_xattr_disk_v2) &&
	     xdisk.magic == PRESSURE_XATTR_MAGIC_V2)) {
		unsigned long irqflags;
		u64 owner_kpriv = 0;

		if (xdisk.owner_pub_uid)
			pressure_lookup_user_kpriv(xdisk.owner_pub_uid,
						   &owner_kpriv, NULL, NULL);
		xdisk.label[sizeof(xdisk.label) - 1] = '\0';

		spin_lock_irqsave(&ib->lock, irqflags);
		ib->flags = (ib->flags & ~PRESSURE_XATTR_FLAG_MASK) |
			    (xdisk.flags & PRESSURE_XATTR_FLAG_MASK);
		if (xdisk.file_pub_id)
			ib->obj_pub_id = xdisk.file_pub_id;
		ib->owner_pub_uid = xdisk.owner_pub_uid;
		if (owner_kpriv)
			ib->owner_kpriv_uid = owner_kpriv;
		strscpy(ib->label, xdisk.label, sizeof(ib->label));
		smp_store_release(&ib->hash_verified, false);
		if (sz == sizeof(struct pressure_xattr_disk_v2) &&
		    xdisk.magic == PRESSURE_XATTR_MAGIC_V2) {
			ib->mls_min_level = xdisk.mls_min_level;
			ib->mls_max_level = xdisk.mls_max_level;
			ib->mls_cats = xdisk.mls_cats;
			memcpy(ib->expected_sha256, xdisk.sha256, 32);
		} else {
			ib->mls_min_level = 0;
			ib->mls_max_level = 0;
			ib->mls_cats = 0;
			memset(ib->expected_sha256, 0, 32);
		}
		spin_unlock_irqrestore(&ib->lock, irqflags);
	}
	smp_store_release(&ib->initialized, true);
}

/*
 * Core hard-stop enforcement across:
 * 1) /etc/pressure/auth.vault (PRESSURE_FILE_AUTHD_VAULT -> authd ONLY)
 * 2) Per-user / per-daemon private files (PRESSURE_FILE_USER_PRIVATE -> secret kpriv_uid ONLY)
 * 3) Universal /dev cryptographic IDs, storage disks, keyboards/mice, TTY seat exclusivity
 * 4) Universal LOCAL vs. REMOTE provenance on every file & socket descriptor
 * 5) Explicit 6-tuple event policy rules
 */
int pressure_check_inode_access(const struct cred *cred, struct inode *inode,
				u32 ev_bit)
{
	const struct pressure_cred_blob *cb = pressure_cred(cred);
	struct pressure_inode_blob *ib = pressure_inode(inode);
	u8 prov;

	if (!cb || !ib || !inode)
		return 0;

	/* Kernel threads (e.g. sfwd) are trusted internal workers */
	if (current->flags & PF_KTHREAD)
		return 0;

	prov = pressure_effective_prov(current, cred);

	/* 1. Auth vault hard-stop: ONLY pressure-authd may touch the vault! */
	if (unlikely(ib->flags & PRESSURE_FILE_AUTHD_VAULT)) {
		if (cb->account_type != PRESSURE_ACCT_AUTHD) {
			pressure_record_violation(current, PVIO_VAULT_ACCESS,
						  (u32)inode->i_ino, ib->label);
			return READ_ONCE(pressure_enforce) ? -EACCES : 0;
		}
		return 0;
	}

	/* 2. Per-user & per-daemon private data hard-stop (matches secret kpriv_uid!) */
	if (ib->flags & PRESSURE_FILE_USER_PRIVATE) {
		u64 req_kpriv = ib->owner_kpriv_uid;

		if (!req_kpriv && ib->owner_pub_uid) {
			if (pressure_lookup_user_kpriv(ib->owner_pub_uid,
						       &req_kpriv, NULL, NULL))
				ib->owner_kpriv_uid = req_kpriv;
		}

		/* Allow pressure-authd only to provision initial home/state dirs */
		if (cb->account_type == PRESSURE_ACCT_AUTHD)
			return 0;

		if (!req_kpriv || cb->kpriv_uid != req_kpriv ||
		    prov == PRESSURE_PROV_REMOTE) {
			pressure_record_violation(current,
						  PVIO_USER_PRIVATE_DATA,
						  ib->owner_pub_uid, ib->label);
			return READ_ONCE(pressure_enforce) ? -EACCES : 0;
		}
	}

	/* 3. Universal /dev device node hard-stops & seat anti-impersonation */
	if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode)) {
		struct pressure_dev_entry *d =
			pressure_get_or_create_chrblk_dev(inode->i_rdev,
							  inode->i_mode);
		if (d && (cb->confined || prov == PRESSURE_PROV_REMOTE ||
			  cb->account_type == PRESSURE_ACCT_DAEMON ||
			  READ_ONCE(pressure_enforce))) {
			bool matched_rule = false;
			bool rule_ok = pressure_eval_policy_rule(
				cb->label, d->label, d->label, ev_bit, prov,
				&matched_rule);

			if (matched_rule && !rule_ok) {
				pressure_record_violation(current,
							  PVIO_DEV_ACCESS_DENIED,
							  (u32)d->rdev, d->label);
				return READ_ONCE(pressure_enforce) ? -EACCES : 0;
			}

			switch (d->dev_class) {
			case PDEV_PSEUDO_SAFE:
				break;
			case PDEV_STORAGE_BLK:
			case PDEV_NET_EXT:
				/* Raw storage disks, /dev/mem, /dev/net/tun locked unless unconfined boot root or explicit rule */
				if (!matched_rule &&
				    (cb->confined || prov == PRESSURE_PROV_REMOTE ||
				     cb->account_type == PRESSURE_ACCT_DAEMON)) {
					pressure_record_violation(
						current, PVIO_DEV_ACCESS_DENIED,
						(u32)d->rdev, d->name);
					return READ_ONCE(pressure_enforce) ?
					       -EACCES : 0;
				}
				break;
			case PDEV_SEAT_INPUT:
				/* Keyboards, mice, uinput: MUST hold active local seat_kpriv_id! */
				if (prov == PRESSURE_PROV_REMOTE ||
				    cb->account_type == PRESSURE_ACCT_DAEMON ||
				    (cb->confined &&
				     cb->seat_kpriv_id != local_seat_kpriv_id)) {
					pressure_record_violation(
						current, PVIO_DEV_ACCESS_DENIED,
						(u32)d->rdev, d->name);
					return READ_ONCE(pressure_enforce) ?
					       -EACCES : 0;
				}
				break;
			case PDEV_SEAT_TTY:
				/* TTY exclusivity: REMOTE blocked; if claimed by a session, ONLY that session may access! */
				if (prov == PRESSURE_PROV_REMOTE) {
					pressure_record_violation(
						current, PVIO_REMOTE_TO_LOCAL_FD,
						(u32)d->rdev, d->name);
					return READ_ONCE(pressure_enforce) ?
					       -EACCES : 0;
				}
				if (d->owner_session_priv_id != 0 &&
				    cb->account_type != PRESSURE_ACCT_AUTHD &&
				    cb->session_priv_id != d->owner_session_priv_id) {
					/* Permit inherited stdio fd 0..2 only for non-remote boot console messages if unconfined */
					if (cb->confined ||
					    cb->account_type == PRESSURE_ACCT_DAEMON ||
					    cb->account_type == PRESSURE_ACCT_HUMAN) {
						pressure_record_violation(
							current,
							PVIO_SEAT_MAX_SESSIONS,
							(u32)d->rdev, d->name);
						return READ_ONCE(pressure_enforce) ?
						       -EACCES : 0;
					}
				}
				break;
			default:
				if (!matched_rule &&
				    (prov == PRESSURE_PROV_REMOTE ||
				     cb->confined ||
				     cb->account_type == PRESSURE_ACCT_DAEMON)) {
					pressure_record_violation(
						current, PVIO_DEV_ACCESS_DENIED,
						(u32)d->rdev, d->name);
					return READ_ONCE(pressure_enforce) ?
					       -EACCES : 0;
				}
				break;
			}
		}
	}

	/* 4. Universal LOCAL vs. REMOTE check on LOCAL_ONLY files & sockets */
	if ((ib->flags & PRESSURE_FILE_LOCAL_ONLY) &&
	    prov == PRESSURE_PROV_REMOTE) {
		pressure_record_violation(current, PVIO_REMOTE_TO_LOCAL_FD,
					  (u32)inode->i_ino, ib->label);
		return READ_ONCE(pressure_enforce) ? -EACCES : 0;
	}

	/* 5. Boot Manifest, MLS Bell-LaPadula & 6-tuple Mode-Aware Policy Rules */
	{
		const char *olbl = ib->label[0] ? ib->label : "obj:unlabeled";
		char caller_dev_lbl[32];
		bool matched = false;
		bool ok;
		int mrc, pmode = READ_ONCE(pressure_policy_mode);

		mrc = pressure_boot_manifest_check(cred, olbl, ev_bit);
		if (mrc < 0)
			return mrc;

		mrc = pressure_check_mls_inode(cred, ib, ev_bit);
		if (mrc < 0)
			return mrc;

		pressure_get_verified_session_dev(current, cred,
						  caller_dev_lbl,
						  sizeof(caller_dev_lbl));
		ok = pressure_eval_policy_rule(cb->label, olbl,
					       caller_dev_lbl, ev_bit, prov,
					       &matched);

		/*
		 * Mode enforcement semantics:
		 * - minimum:  enforces explicit deny rules, PROTECTED files, and REMOTE containment
		 * - targeted: confines daemons + explicit deny rules + PROTECTED files; local developers stay agile
		 * - strict:   default-deny (!matched -> deny) for all confined subjects on non-pseudo files
		 * - mls:      targeted/strict + mandatory Bell-LaPadula level/compartment dominance
		 */
		if ((matched && !ok) ||
		    (!matched && (ib->flags & PRESSURE_FILE_PROTECTED)) ||
		    (!matched && pmode == PRESSURE_MODE_STRICT &&
		     cb->confined && cb->account_type != PRESSURE_ACCT_AUTHD &&
		     !ib->is_device && !S_ISSOCK(inode->i_mode) &&
		     !IS_PRIVATE(inode) &&
		     !(inode->i_sb &&
		       (inode->i_sb->s_magic == PIPEFS_MAGIC ||
			inode->i_sb->s_magic == ANON_INODE_FS_MAGIC)))) {
			if (pmode == PRESSURE_MODE_MINIMUM &&
			    prov != PRESSURE_PROV_REMOTE &&
			    !(ib->flags & PRESSURE_FILE_PROTECTED) &&
			    !(matched && !ok))
				return 0;
			pressure_record_object_denial(ev_bit, olbl, cb->label,
						      caller_dev_lbl);
			return READ_ONCE(pressure_enforce) ? -EACCES : 0;
		}
	}

	return 0;
}

int pressure_claim_dev_file(struct inode *inode, struct pressure_file_blob *fb)
{
	struct pressure_dev_entry *d;
	unsigned long flags;

	if (!inode || !fb || (current->flags & PF_KTHREAD))
		return 0;
	if (!S_ISCHR(inode->i_mode) && !S_ISBLK(inode->i_mode))
		return 0;

	d = pressure_get_or_create_chrblk_dev(inode->i_rdev, inode->i_mode);
	if (!d)
		return 0;
	/* Seat TTYs & input devices track session ownership via PAM auth_grant */
	if (d->dev_class == PDEV_SEAT_TTY || d->dev_class == PDEV_SEAT_INPUT)
		return 0;

	spin_lock_irqsave(&ident_lock, flags);
	if (d->max_sessions > 0) {
		if (d->active_sessions >= d->max_sessions) {
			spin_unlock_irqrestore(&ident_lock, flags);
			pressure_record_violation(current,
						  PVIO_SEAT_MAX_SESSIONS,
						  (u32)d->rdev, d->label);
			return READ_ONCE(pressure_enforce) ? -EBUSY : 0;
		}
		d->active_sessions++;
		fb->claimed_rdev = d->rdev;
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return 0;
}

void pressure_release_dev_file(struct pressure_file_blob *fb)
{
	struct pressure_dev_entry *d;
	unsigned long flags;
	dev_t rdev;

	if (!fb || !fb->claimed_rdev)
		return;
	rdev = fb->claimed_rdev;
	fb->claimed_rdev = 0;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(dev_table, d, node, (u32)rdev) {
		if (!d->is_netdev && d->rdev == rdev) {
			if (d->active_sessions > 0)
				d->active_sessions--;
			break;
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
}

bool pressure_txn_is_active(void)
{
	return READ_ONCE(g_txn_active);
}

bool pressure_txn_is_degraded(void)
{
	return READ_ONCE(g_txn_degraded);
}

void pressure_txn_mark_degraded(void)
{
	WRITE_ONCE(g_txn_degraded, true);
}

u64 pressure_get_policy_gen(void)
{
	return (u64)atomic64_read(&g_policy_gen);
}
EXPORT_SYMBOL_GPL(pressure_get_policy_gen);

void pressure_bump_policy_gen_if_not_txn(void)
{
	if (!READ_ONCE(g_txn_active))
		atomic64_inc(&g_policy_gen);
}

static void restore_txn_snapshot_locked(const struct pressure_txn_snapshot *snap)
{
	struct pressure_dev_entry *d;
	unsigned int i;
	int bkt;

	WRITE_ONCE(pressure_enforce, snap->enforce_bak);
	WRITE_ONCE(pressure_policy_mode, snap->mode_bak);

	hash_for_each(dev_table, bkt, d, node) {
		for (i = 0; i < snap->dev_cnt; i++) {
			const struct pressure_dev_snap_item *it = &snap->dev_bak[i];
			if (d->is_netdev == it->is_netdev &&
			    (d->is_netdev ? (d->ifindex == it->ifindex &&
					     d->dev_pub_id == it->dev_pub_id) :
					    (d->rdev == it->rdev))) {
				strscpy(d->label, it->label, sizeof(d->label));
				d->dev_class = it->dev_class;
				d->provenance = it->provenance;
				d->max_sessions = it->max_sessions;
				break;
			}
		}
	}
}

static bool txn_owner_alive(pid_t pid)
{
	struct task_struct *t;
	bool alive = false;

	if (pid <= 0)
		return false;
	rcu_read_lock();
	t = pid_task(find_pid_ns(pid, &init_pid_ns), PIDTYPE_PID);
	if (t && t->exit_state == 0 && !(t->flags & PF_EXITING))
		alive = true;
	rcu_read_unlock();
	return alive;
}

int pressure_txn_begin(void)
{
	struct pressure_txn_snapshot *snap;
	struct pressure_policy_pack *cur, *stg;
	struct pressure_dev_entry *d;
	unsigned long flags;
	int bkt;

	mutex_lock(&txn_lock);
	if (g_txn_active) {
		if (txn_owner_alive(g_txn_owner_pid)) {
			mutex_unlock(&txn_lock);
			return -EBUSY;
		}
		if (g_staging_pack) {
			free_pack_direct(g_staging_pack);
			g_staging_pack = NULL;
		}
		if (g_txn_snap) {
			spin_lock_irqsave(&ident_lock, flags);
			restore_txn_snapshot_locked(g_txn_snap);
			spin_unlock_irqrestore(&ident_lock, flags);
			kvfree(g_txn_snap);
			g_txn_snap = NULL;
		}
		WRITE_ONCE(g_txn_active, false);
		g_txn_prepared = false;
		g_txn_owner_pid = 0;
	}
	snap = kvzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap) {
		mutex_unlock(&txn_lock);
		return -ENOMEM;
	}
	cur = rcu_dereference_protected(g_active_pack,
					lockdep_is_held(&txn_lock));
	stg = clone_pack_locked(cur);
	if (!stg) {
		kvfree(snap);
		mutex_unlock(&txn_lock);
		return -ENOMEM;
	}

	spin_lock_irqsave(&ident_lock, flags);
	snap->enforce_bak = READ_ONCE(pressure_enforce);
	snap->mode_bak = READ_ONCE(pressure_policy_mode);
	hash_for_each(dev_table, bkt, d, node) {
		if (snap->dev_cnt < PRESSURE_MAX_DEV_SNAP) {
			struct pressure_dev_snap_item *it =
				&snap->dev_bak[snap->dev_cnt++];
			it->is_netdev = d->is_netdev;
			it->rdev = d->rdev;
			it->ifindex = d->ifindex;
			it->dev_pub_id = d->dev_pub_id;
			strscpy(it->label, d->label, sizeof(it->label));
			it->dev_class = d->dev_class;
			it->provenance = d->provenance;
			it->max_sessions = d->max_sessions;
		}
	}
	g_txn_snap = snap;
	g_staging_pack = stg;
	g_txn_prepared = false;
	g_txn_owner_pid = task_tgid_nr(current);
	WRITE_ONCE(g_txn_active, true);
	spin_unlock_irqrestore(&ident_lock, flags);
	mutex_unlock(&txn_lock);
	return 0;
}

int pressure_txn_prepare(void)
{
	mutex_lock(&txn_lock);
	if (!g_txn_active || !g_txn_snap || !g_staging_pack) {
		mutex_unlock(&txn_lock);
		return -EINVAL;
	}
	g_txn_prepared = true;
	mutex_unlock(&txn_lock);
	return 0;
}

int pressure_txn_commit(void)
{
	struct pressure_txn_snapshot *snap;
	struct pressure_policy_pack *old;

	mutex_lock(&txn_lock);
	if (!g_txn_active || !g_txn_snap || !g_staging_pack) {
		mutex_unlock(&txn_lock);
		return -EINVAL;
	}
	snap = g_txn_snap;
	g_txn_snap = NULL;
	old = rcu_dereference_protected(g_active_pack,
					lockdep_is_held(&txn_lock));
	rcu_assign_pointer(g_active_pack, g_staging_pack);
	g_staging_pack = NULL;
	g_txn_prepared = false;
	g_txn_owner_pid = 0;
	WRITE_ONCE(g_txn_active, false);
	WRITE_ONCE(g_txn_degraded, false);
	atomic64_inc(&g_policy_gen);
	mutex_unlock(&txn_lock);
	if (old)
		call_rcu(&old->rcu, free_pack_rcu);
	kvfree(snap);
	return 0;
}

int pressure_txn_abort(void)
{
	struct pressure_txn_snapshot *snap;
	struct pressure_policy_pack *stg;
	unsigned long flags;

	mutex_lock(&txn_lock);
	if (!g_txn_active || !g_txn_snap) {
		mutex_unlock(&txn_lock);
		return -EINVAL;
	}
	snap = g_txn_snap;
	stg = g_staging_pack;
	g_staging_pack = NULL;

	spin_lock_irqsave(&ident_lock, flags);
	restore_txn_snapshot_locked(snap);
	g_txn_snap = NULL;
	g_txn_prepared = false;
	g_txn_owner_pid = 0;
	WRITE_ONCE(g_txn_active, false);
	spin_unlock_irqrestore(&ident_lock, flags);
	mutex_unlock(&txn_lock);
	free_pack_direct(stg);
	kvfree(snap);
	return 0;
}

/*
 * sfw (Socket Firewall) Rule Management & Kernel Broker Hooks
 */
int pressure_sfw_add_rule(const struct sfw_firewall_rule *rule)
{
	struct pressure_policy_pack *p;
	int err;

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (!p) {
		mutex_unlock(&txn_lock);
		return -ENOMEM;
	}
	err = pack_append_sfw_rule(p, rule);
	finish_pack_edit_locked(p, err);
	mutex_unlock(&txn_lock);
	return err;
}

void pressure_sfw_flush_rules(void)
{
	struct pressure_policy_pack *p;

	mutex_lock(&txn_lock);
	p = begin_pack_edit_locked();
	if (p) {
		clear_pack_sfw(p);
		finish_pack_edit_locked(p, 0);
	}
	mutex_unlock(&txn_lock);
}

int pressure_register_sfw_worker(struct task_struct *worker)
{
	WRITE_ONCE(pressure_sfw_kthread, worker);
	return 0;
}
EXPORT_SYMBOL_GPL(pressure_register_sfw_worker);

int pressure_register_sfw_pkt_hook(sfw_pkt_hook_t fn)
{
	rcu_assign_pointer(g_sfw_pkt_hook, fn);
	if (!fn)
		synchronize_rcu();
	return 0;
}
EXPORT_SYMBOL_GPL(pressure_register_sfw_pkt_hook);

int pressure_sfw_pkt_run(unsigned int chain, struct net *net, struct sock *sk,
			 struct sk_buff *skb, struct net_device *in_dev,
			 struct net_device *out_dev)
{
	sfw_pkt_hook_t fn;
	int ret = 0;

	rcu_read_lock();
	fn = rcu_dereference(g_sfw_pkt_hook);
	if (fn)
		ret = fn(chain, net, sk, skb, in_dev, out_dev);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(pressure_sfw_pkt_run);

int pressure_register_sfw_pkt6_hook(sfw_pkt_hook_t fn)
{
	rcu_assign_pointer(g_sfw_pkt6_hook, fn);
	if (!fn)
		synchronize_rcu();
	return 0;
}
EXPORT_SYMBOL_GPL(pressure_register_sfw_pkt6_hook);

int pressure_sfw_pkt6_run(unsigned int chain, struct net *net, struct sock *sk,
			  struct sk_buff *skb, struct net_device *in_dev,
			  struct net_device *out_dev)
{
	sfw_pkt_hook_t fn;
	int ret = 0;

	rcu_read_lock();
	fn = rcu_dereference(g_sfw_pkt6_hook);
	if (fn)
		ret = fn(chain, net, sk, skb, in_dev, out_dev);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(pressure_sfw_pkt6_run);

bool pressure_lookup_netdev_label(int ifindex, char *label_out)
{
	struct pressure_dev_entry *d;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each_possible(dev_table, d, node, (u32)ifindex + 0x10000U) {
		if (d->is_netdev && d->ifindex == ifindex) {
			strscpy(label_out, d->label, 32);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return found;
}
EXPORT_SYMBOL_GPL(pressure_lookup_netdev_label);

void pressure_taint_task_remote(struct task_struct *peer_task)
{
	struct pressure_task_blob *tb;
	struct task_struct *t;

	if (!peer_task)
		return;
	rcu_read_lock();
	tb = pressure_task(peer_task);
	if (tb)
		atomic_set(&tb->remote_tainted, 1);
	for_each_thread(peer_task, t) {
		tb = pressure_task(t);
		if (tb)
			atomic_set(&tb->remote_tainted, 1);
	}
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(pressure_taint_task_remote);

void pressure_taint_unix_sock_remote(struct socket *sock)
{
	struct pressure_sock_blob *sb;
	struct sock *sk, *peer = NULL;

	if (!sock || !sock->sk)
		return;
	sk = sock->sk;
	sb = pressure_sock(sk);
	if (sb)
		WRITE_ONCE(sb->remote_tainted, true);

	if (sk->sk_family == AF_UNIX) {
		unix_state_lock(sk);
		peer = unix_peer(sk);
		if (peer)
			sock_hold(peer);
		unix_state_unlock(sk);
		if (peer) {
			sb = pressure_sock(peer);
			if (sb)
				WRITE_ONCE(sb->remote_tainted, true);
			sock_put(peer);
		}
	}
}
EXPORT_SYMBOL_GPL(pressure_taint_unix_sock_remote);

void pressure_sfw_get_principal(struct task_struct *peer_task,
				const struct cred *peer_cred,
				struct pressure_sfw_principal *out)
{
	const struct pressure_cred_blob *cb =
		peer_cred ? pressure_cred(peer_cred) : NULL;

	(void)peer_task;
	memset(out, 0, sizeof(*out));
	if (peer_cred)
		out->pub_uid = from_kuid_munged(&init_user_ns, peer_cred->uid);
	if (cb) {
		out->kpriv_uid = cb->kpriv_uid;
		out->session_priv_id = cb->session_priv_id;
		strscpy(out->subj_label,
			cb->label[0] ? cb->label : "subj:boot",
			sizeof(out->subj_label));
	} else {
		strscpy(out->subj_label, "subj:boot", sizeof(out->subj_label));
	}
}
EXPORT_SYMBOL_GPL(pressure_sfw_get_principal);

bool pressure_sfw_principal_valid_match(const struct pressure_sfw_principal *owner,
					struct task_struct *peer_task,
					const struct cred *peer_cred)
{
	struct pressure_sfw_principal cur;

	if (!owner || !peer_cred)
		return false;
	pressure_sfw_get_principal(peer_task, peer_cred, &cur);
	if (cur.pub_uid != owner->pub_uid ||
	    cur.kpriv_uid != owner->kpriv_uid ||
	    cur.session_priv_id != owner->session_priv_id ||
	    strcmp(cur.subj_label, owner->subj_label) != 0)
		return false;
	if (cur.session_priv_id != 0 &&
	    !pressure_session_is_active(cur.session_priv_id))
		return false;
	return true;
}
EXPORT_SYMBOL_GPL(pressure_sfw_principal_valid_match);

u8 pressure_sfw_effective_prov(struct task_struct *peer_task,
			       const struct cred *peer_cred)
{
	return pressure_effective_prov(peer_task, peer_cred);
}
EXPORT_SYMBOL_GPL(pressure_sfw_effective_prov);

static const char *sfw_configured_netdev_label(const char *ifname)
{
	struct pressure_dev_entry *entry;
	int bucket;

	lockdep_assert_held(&ident_lock);
	if (ifname && ifname[0]) {
		hash_for_each(dev_table, bucket, entry, node) {
			if (entry->is_netdev && !strcmp(entry->name, ifname))
				return entry->label;
		}
	}
	return NULL;
}

int pressure_sfw_authorize(struct task_struct *peer_task,
			   const struct cred *peer_cred, u32 dir,
			   __be32 ipv4_addr, u16 host_port,
			   const char *ifname, u64 sock_pub_id)
{
	const struct pressure_cred_blob *cb =
		peer_cred ? pressure_cred(peer_cred) : NULL;
	const char *subj_lbl = (cb && cb->label[0]) ? cb->label : "subj:boot";
	u8 prov = pressure_effective_prov(peer_task, peer_cred);
	uid_t pub_uid = peer_cred ?
		from_kuid_munged(&init_user_ns, peer_cred->uid) : 0;
	bool is_loopback = ipv4_is_loopback(ipv4_addr);
	const char *dev_lbl = is_loopback ? "dev:net_lo" : "dev:net_ext";
	char configured_buf[32] = {};
	const char *configured_label = NULL;
	const struct pressure_policy_pack *pack;
	const struct pressure_sfw_node *sn;
	unsigned long flags;
	bool explicit_match = false;
	bool allowed = false;

	if (cb && cb->session_priv_id != 0 &&
	    !pressure_session_is_active(cb->session_priv_id)) {
		pressure_record_violation(peer_task ? peer_task : current,
					  PVIO_SFW_FIREWALL_DROP,
					  ntohl(ipv4_addr), "sfw_revoked_session");
		if (READ_ONCE(pressure_enforce))
			return -EACCES;
	}

	spin_lock_irqsave(&ident_lock, flags);
	configured_label = sfw_configured_netdev_label(is_loopback ? "lo" : ifname);
	if (configured_label) {
		strscpy(configured_buf, configured_label, sizeof(configured_buf));
		configured_label = configured_buf;
	}
	spin_unlock_irqrestore(&ident_lock, flags);

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(sn, &pack->sfw_order, order_node) {
			const struct sfw_firewall_rule *r = &sn->r;

			if (r->family != 0 && r->family != AF_INET)
				continue;
			if (r->direction != SFW_DIR_ANY && r->direction != dir)
				continue;
			if (r->pub_uid != 0 && r->pub_uid != pub_uid)
				continue;
			if (r->subj_label[0] && !label_match(r->subj_label, subj_lbl))
				continue;
			if (r->sock_pub_id != 0 && r->sock_pub_id != sock_pub_id)
				continue;
			if (!label_match(r->dev_label, dev_lbl) &&
			    !label_match(r->dev_label, configured_label) &&
			    !(ifname && ifname[0] && label_match(r->dev_label, ifname)))
				continue;
			if ((ipv4_addr & r->ipv4_mask) != (r->ipv4_net & r->ipv4_mask))
				continue;
			if (r->port_max != 0 &&
			    (host_port < r->port_min || host_port > r->port_max))
				continue;

			explicit_match = true;
			allowed = (prov <= r->max_prov &&
				   r->action == SFW_RULE_ALLOW);
			break;
		}
	}
	rcu_read_unlock();

	if (!explicit_match) {
		/*
		 * Default sfw invariance:
		 * - Loopback (127.0.0.0/8 on dev:net_lo) is permitted both
		 *   PRELOGIN_LOCAL and AUTH_LOCAL, and DENIED to REMOTE tasks!
		 * - External non-loopback IPs/interfaces are default-DENY
		 *   unless explicitly permitted by an sfw rule!
		 */
		if (is_loopback && prov != PRESSURE_PROV_REMOTE)
			allowed = true;
		else
			allowed = false;
	}

	if (!allowed) {
		char det[48];
		snprintf(det, sizeof(det), "sfw_dir=%u port=%u dev=%s",
			 dir, host_port, (ifname && ifname[0]) ? ifname : dev_lbl);
		if (dir == SFW_DIR_RECV)
			pressure_record_audit_nostrike(peer_task ? peer_task : current,
						       PVIO_SFW_FIREWALL_DROP,
						       ntohl(ipv4_addr), det);
		else
			pressure_record_violation(peer_task ? peer_task : current,
						  PVIO_SFW_FIREWALL_DROP,
						  ntohl(ipv4_addr), det);
		if (READ_ONCE(pressure_enforce))
			return -EACCES;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(pressure_sfw_authorize);

static bool ipv6_rule_prefix_match(const struct in6_addr *addr,
				   const u8 raw_net[16], u16 plen)
{
	struct in6_addr net6;

	if (plen == 0)
		return true;
	if (plen > 128)
		plen = 128;
	memcpy(&net6, raw_net, 16);
	return ipv6_addr_diff(addr, &net6) >= (int)plen;
}

int pressure_sfw_authorize6(struct task_struct *peer_task,
			    const struct cred *peer_cred, u32 dir,
			    const struct in6_addr *ipv6_addr, u16 host_port,
			    const char *ifname, u64 sock_pub_id)
{
	const struct pressure_cred_blob *cb =
		peer_cred ? pressure_cred(peer_cred) : NULL;
	const char *subj_lbl = (cb && cb->label[0]) ? cb->label : "subj:boot";
	u8 prov;
	uid_t pub_uid;
	bool is_any;
	bool is_loopback;
	const char *dev_lbl;
	char configured_buf[32] = {};
	const char *configured_label = NULL;
	const struct pressure_policy_pack *pack;
	const struct pressure_sfw_node *sn;
	unsigned long flags;
	bool explicit_match = false;
	bool allowed = false;

	if (!ipv6_addr)
		return -EINVAL;
	if (ipv6_addr_v4mapped(ipv6_addr))
		return pressure_sfw_authorize(peer_task, peer_cred, dir,
					      ipv6_addr->s6_addr32[3],
					      host_port, ifname, sock_pub_id);

	if (cb && cb->session_priv_id != 0 &&
	    !pressure_session_is_active(cb->session_priv_id)) {
		pressure_record_violation(peer_task ? peer_task : current,
					  PVIO_SFW_FIREWALL_DROP,
					  ntohl(ipv6_addr->s6_addr32[3]),
					  "sfw6_revoked_session");
		if (READ_ONCE(pressure_enforce))
			return -EACCES;
	}

	prov = pressure_effective_prov(peer_task, peer_cred);
	pub_uid = peer_cred ?
		from_kuid_munged(&init_user_ns, peer_cred->uid) : 0;
	is_any = ipv6_addr_any(ipv6_addr);
	is_loopback = ipv6_addr_loopback(ipv6_addr);
	dev_lbl = is_loopback ? "dev:net_lo" : "dev:net_ext";

	spin_lock_irqsave(&ident_lock, flags);
	configured_label = sfw_configured_netdev_label(is_loopback ? "lo" : ifname);
	if (configured_label) {
		strscpy(configured_buf, configured_label, sizeof(configured_buf));
		configured_label = configured_buf;
	}
	spin_unlock_irqrestore(&ident_lock, flags);

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(sn, &pack->sfw_order, order_node) {
			const struct sfw_firewall_rule *r = &sn->r;

			if (r->family != AF_INET6)
				continue;
			if (r->direction != SFW_DIR_ANY && r->direction != dir)
				continue;
			if (r->pub_uid != 0 && r->pub_uid != pub_uid)
				continue;
			if (r->subj_label[0] && !label_match(r->subj_label, subj_lbl))
				continue;
			if (r->sock_pub_id != 0 && r->sock_pub_id != sock_pub_id)
				continue;
			if (!label_match(r->dev_label, dev_lbl) &&
			    !label_match(r->dev_label, configured_label) &&
			    !(ifname && ifname[0] && label_match(r->dev_label, ifname)))
				continue;
			if (!ipv6_rule_prefix_match(ipv6_addr, r->ipv6_net, r->prefixlen))
				continue;
			if (r->port_max != 0 &&
			    (host_port < r->port_min || host_port > r->port_max))
				continue;

			explicit_match = true;
			allowed = (prov <= r->max_prov &&
				   r->action == SFW_RULE_ALLOW);
			break;
		}
	}
	rcu_read_unlock();

	if (!explicit_match) {
		/*
		 * Default IPv6 sfw invariance:
		 * - Loopback (::1 on dev:net_lo) is permitted for PRELOGIN_LOCAL
		 *   and AUTH_LOCAL, and DENIED to REMOTE tasks!
		 * - External IPv6 addresses/interfaces (including :: wildcard bind
		 *   without lo) are default-DENY unless matched by an inet6 rule!
		 */
		if (is_loopback && !is_any && prov != PRESSURE_PROV_REMOTE)
			allowed = true;
		else
			allowed = false;
	}

	if (!allowed) {
		char det[48];
		snprintf(det, sizeof(det), "sfw6_dir=%u port=%u dev=%s",
			 dir, host_port, (ifname && ifname[0]) ? ifname : dev_lbl);
		if (dir == SFW_DIR_RECV)
			pressure_record_audit_nostrike(peer_task ? peer_task : current,
						       PVIO_SFW_FIREWALL_DROP,
						       ntohl(ipv6_addr->s6_addr32[3]),
						       det);
		else
			pressure_record_violation(peer_task ? peer_task : current,
						  PVIO_SFW_FIREWALL_DROP,
						  ntohl(ipv6_addr->s6_addr32[3]),
						  det);
		if (READ_ONCE(pressure_enforce))
			return -EACCES;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(pressure_sfw_authorize6);

int pressure_format_users(struct seq_file *m, void *v)
{
	struct pressure_user_entry *u;
	unsigned long flags;
	int bkt;

	(void)v;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each(user_table, bkt, u, node) {
		const char *tstr = (u->account_type == PRESSURE_ACCT_HUMAN) ? "human" :
				   (u->account_type == PRESSURE_ACCT_DAEMON) ? "daemon" :
				   "system";
		seq_printf(m, "pub_uid=%u pub_gid=%u type=%s label=%s kpriv_uid=<SECRET>\n",
			   u->pub_uid, u->pub_gid, tstr, u->label);
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return 0;
}

int pressure_format_devices(struct seq_file *m, void *v)
{
	struct pressure_dev_entry *d;
	unsigned long flags;
	int bkt;

	(void)v;

	spin_lock_irqsave(&ident_lock, flags);
	hash_for_each(dev_table, bkt, d, node) {
		const char *pstr = (d->provenance == PRESSURE_PROV_REMOTE) ?
				   "REMOTE" : "LOCAL";
		if (d->is_netdev) {
			seq_printf(m, "netdev=%s ifindex=%d label=%s class=%u prov=%s pub_id=0x%llx kpriv_id=<SECRET>\n",
				   d->name, d->ifindex, d->label, d->dev_class,
				   pstr, d->dev_pub_id);
		} else {
			seq_printf(m, "dev=%s major=%u minor=%u label=%s class=%u prov=%s sessions=%u/%u pub_id=0x%llx kpriv_id=<SECRET>\n",
				   d->name, MAJOR(d->rdev), MINOR(d->rdev),
				   d->label, d->dev_class, pstr,
				   d->active_sessions, d->max_sessions,
				   d->dev_pub_id);
		}
	}
	spin_unlock_irqrestore(&ident_lock, flags);
	return 0;
}

int pressure_format_policy(struct seq_file *m, void *v)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_policy_node *n;
	unsigned int i = 0;

	(void)v;

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(n, &pack->policy_order, order_node) {
			const struct pressure_policy_rule *r = &n->r;

			seq_printf(m, "idx=%u action=%s subj=%s obj=%s dev=%s events=0x%x max_prov=%u\n",
				   i++, r->action ? "allow" : "deny",
				   r->subj_label, r->obj_label, r->dev_label,
				   r->event_mask, r->max_provenance);
		}
	}
	rcu_read_unlock();
	return 0;
}

int pressure_format_sfw_rules(struct seq_file *m, void *v)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_sfw_node *sn;
	unsigned int i = 0;

	(void)v;

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(sn, &pack->sfw_order, order_node) {
			const struct sfw_firewall_rule *r = &sn->r;
			const char *sl = r->subj_label[0] ? r->subj_label : "*";

			if (r->family == AF_INET6) {
				seq_printf(m, "idx=%u family=inet6 action=%s dir=%u pub_uid=%u subj=%s net=%pI6c/%u ports=%u-%u dev=%s max_prov=%u\n",
					   i++, r->action == SFW_RULE_ALLOW ? "allow" : "deny",
					   r->direction, r->pub_uid, sl, r->ipv6_net,
					   r->prefixlen, r->port_min, r->port_max,
					   r->dev_label, r->max_prov);
			} else {
				seq_printf(m, "idx=%u family=inet4 action=%s dir=%u pub_uid=%u subj=%s net=%pI4 mask=%pI4 ports=%u-%u dev=%s max_prov=%u\n",
					   i++, r->action == SFW_RULE_ALLOW ? "allow" : "deny",
					   r->direction, r->pub_uid, sl, &r->ipv4_net,
					   &r->ipv4_mask, r->port_min, r->port_max,
					   r->dev_label, r->max_prov);
			}
		}
	}
	rcu_read_unlock();
	return 0;
}

int pressure_format_unix_rules(struct seq_file *m, void *v)
{
	const struct pressure_policy_pack *pack;
	const struct pressure_unix_node *un;
	unsigned int i = 0;

	(void)v;

	rcu_read_lock();
	pack = rcu_dereference(g_active_pack);
	if (pack) {
		list_for_each_entry_rcu(un, &pack->unix_order, order_node) {
			const struct pressure_unix_rule *r = &un->r;
			const char *tstr = (r->sock_type == SOCK_STREAM) ? "stream" :
					   (r->sock_type == SOCK_DGRAM) ? "dgram" :
					   (r->sock_type == SOCK_SEQPACKET) ? "seqpacket" :
					   "any";
			seq_printf(m, "idx=%u action=%s subj=%s type=%s ops=0x%x ep=%s peer=%s dev=%s max_prov=%u exe=%s\n",
				   i++, r->action ? "allow" : "deny",
				   r->subj_label, tstr, r->op_mask, r->endpoint,
				   r->peer_label, r->dev_label,
				   r->max_provenance,
				   r->exe_label[0] ? r->exe_label : "-");
		}
	}
	rcu_read_unlock();
	return 0;
}

void __init pressure_ident_policy_init(void)
{
	local_seat_kpriv_id = gen_secret_id();
	rcu_assign_pointer(g_active_pack, alloc_empty_pack());
	register_netdevice_notifier(&pressure_netdev_notifier);
}
