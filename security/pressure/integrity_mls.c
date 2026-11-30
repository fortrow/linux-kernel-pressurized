// SPDX-License-Identifier: GPL-2.0
/*
 * Pressure LSM - SHA-256 Binary/Runtime Integrity, Boot Access Manifest,
 * Policy Modes (minimum / targeted / strict), and 64-bit Bell-LaPadula MLS
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/iversion.h>
#include <linux/seq_file.h>
#include <linux/jhash.h>
#include <crypto/sha2.h>
#include <crypto/utils.h>
#include "pressure.h"

int pressure_policy_mode = PRESSURE_MODE_TARGETED;

static int boot_manifest_mode = PRESSURE_BOOT_MANIFEST_OFF;
static DEFINE_SPINLOCK(boot_manifest_lock);
static DEFINE_HASHTABLE(boot_manifest_ht, 10);

struct pressure_boot_edge {
	struct hlist_node node;
	struct list_head order_node;
	char exe_label[32];
	char target_label[112];
	u32 event_mask;
	bool recorded;
};

static LIST_HEAD(boot_manifest_list);
static unsigned int boot_manifest_count;
static u8 boot_graph_digest[SHA256_DIGEST_SIZE];

const char *pressure_mode_str(int mode)
{
	switch (mode) {
	case PRESSURE_MODE_MINIMUM:	return "minimum";
	case PRESSURE_MODE_STRICT:	return "strict";
	case PRESSURE_MODE_MLS:		return "mls";
	case PRESSURE_MODE_TARGETED:
	default:			return "targeted";
	}
}

void pressure_invalidate_inode_integrity(struct inode *inode)
{
	struct pressure_inode_blob *ib;

	if (!inode)
		return;
	ib = pressure_inode(inode);
	if (ib)
		WRITE_ONCE(ib->hash_verified, false);
}

/*
 * Verify SHA-256 integrity of a pinned file (binaries, .so libraries,
 * .py/.jar/.js/.sh runtime artifacts, or critical boot configs) and cache
 * verification per (i_version, mtime_sec) until any write invalidates it.
 */
int pressure_verify_file_integrity(struct file *file)
{
	struct inode *inode;
	struct pressure_inode_blob *ib;
	struct sha256_ctx sctx;
	u8 digest[SHA256_DIGEST_SIZE];
	u64 cur_iver;
	struct timespec64 cur_mtime;
	u8 expected_snap[SHA256_DIGEST_SIZE];
	unsigned long irqflags;
	loff_t pos = 0;
	void *buf;

	if (!file || (current->flags & PF_KTHREAD))
		return 0;
	inode = file_inode(file);
	if (!inode || !S_ISREG(inode->i_mode))
		return 0;
	ib = pressure_inode(inode);
	if (!ib || !(READ_ONCE(ib->flags) & PRESSURE_FILE_HASH_PINNED))
		return 0;

	cur_iver = inode_query_iversion(inode);
	cur_mtime = inode_get_mtime(inode);

	if (smp_load_acquire(&ib->hash_verified) &&
	    READ_ONCE(ib->verified_iversion) == cur_iver &&
	    READ_ONCE(ib->verified_mtime_sec) == cur_mtime.tv_sec &&
	    READ_ONCE(ib->verified_mtime_nsec) == cur_mtime.tv_nsec)
		return 0;

	if (!(file->f_mode & FMODE_READ)) {
		pressure_record_violation(current, PVIO_INTEGRITY_MISMATCH,
					  (u32)inode->i_ino,
					  "pinned_file_unreadable");
		return READ_ONCE(pressure_enforce) ? -EACCES : 0;
	}

	spin_lock_irqsave(&ib->lock, irqflags);
	memcpy(expected_snap, ib->expected_sha256, SHA256_DIGEST_SIZE);
	spin_unlock_irqrestore(&ib->lock, irqflags);

	buf = kvmalloc(16384, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	sha256_init(&sctx);
	for (;;) {
		ssize_t n = kernel_read(file, buf, 16384, &pos);

		if (n < 0) {
			kvfree(buf);
			return (int)n;
		}
		if (n == 0)
			break;
		sha256_update(&sctx, buf, (size_t)n);
	}
	sha256_final(&sctx, digest);
	kvfree(buf);

	if (crypto_memneq(digest, expected_snap, SHA256_DIGEST_SIZE)) {
		smp_store_release(&ib->hash_verified, false);
		pressure_record_violation(current, PVIO_INTEGRITY_MISMATCH,
					  (u32)inode->i_ino,
					  ib->label[0] ? ib->label :
					  "pinned_file");
		if (READ_ONCE(pressure_enforce))
			return -EACCES;
		return 0;
	}

	spin_lock_irqsave(&ib->lock, irqflags);
	if (!memcmp(expected_snap, ib->expected_sha256, SHA256_DIGEST_SIZE) &&
	    inode_query_iversion(inode) == cur_iver) {
		WRITE_ONCE(ib->verified_iversion, cur_iver);
		WRITE_ONCE(ib->verified_mtime_sec, cur_mtime.tv_sec);
		WRITE_ONCE(ib->verified_mtime_nsec, cur_mtime.tv_nsec);
		smp_store_release(&ib->hash_verified, true);
	}
	spin_unlock_irqrestore(&ib->lock, irqflags);
	return 0;
}

/*
 * 64-bit Multi-Level Security (Bell-LaPadula Confidentiality Lattice):
 * - Simple Security (No Read Up): clearance >= min_level && (cats & obj_cats) == obj_cats
 * - *-Property (No Write Down):   min_level <= clearance <= max_level && (obj_cats & cats) == cats
 */
int pressure_check_mls_inode(const struct cred *cred,
			     const struct pressure_inode_blob *ib, u32 ev_bit)
{
	const struct pressure_cred_blob *cb;
	u16 s_lvl, o_min, o_max;
	u64 s_cats, o_cats;
	bool active_mls;

	if (!cred || !ib || (current->flags & PF_KTHREAD))
		return 0;

	active_mls = (READ_ONCE(pressure_policy_mode) == PRESSURE_MODE_MLS) ||
		     ((ib->flags & PRESSURE_FILE_MLS_TAGGED) != 0);
	if (!active_mls)
		return 0;

	cb = pressure_cred(cred);
	if (!cb || cb->account_type == PRESSURE_ACCT_AUTHD ||
	    (!cb->confined && strcmp(cb->label, "subj:boot") == 0 &&
	     READ_ONCE(pressure_stage) != PRESSURE_STAGE_BOOT_SEALED))
		return 0;

	s_lvl = cb->mls_level;
	s_cats = cb->mls_cats;
	o_min = ib->mls_min_level;
	o_max = ib->mls_max_level >= o_min ? ib->mls_max_level : o_min;
	o_cats = ib->mls_cats;

	if (ev_bit & (PEV_READ | PEV_EXEC | PEV_MMAP_EXEC)) {
		if (s_lvl < o_min || (s_cats & o_cats) != o_cats) {
			pressure_record_violation(current, PVIO_MLS_DENY,
						  ((u32)s_lvl << 16) | o_min,
						  ib->label[0] ? ib->label :
						  "mls_no_read_up");
			if (READ_ONCE(pressure_enforce))
				return -EACCES;
		}
	}

	if (ev_bit & (PEV_WRITE | PEV_MMAP_WRITE)) {
		if (s_lvl > o_max || s_lvl < o_min ||
		    (o_cats & s_cats) != s_cats) {
			pressure_record_violation(current, PVIO_MLS_DENY,
						  ((u32)s_lvl << 16) | o_max,
						  ib->label[0] ? ib->label :
						  "mls_no_write_down");
			if (READ_ONCE(pressure_enforce))
				return -EACCES;
		}
	}
	return 0;
}

int pressure_check_mls_unix(const struct cred *cred,
			    const struct pressure_sock_blob *peer_sb,
			    u32 op_bit)
{
	const struct pressure_cred_blob *cb;

	if (READ_ONCE(pressure_policy_mode) != PRESSURE_MODE_MLS ||
	    !cred || !peer_sb || (current->flags & PF_KTHREAD))
		return 0;

	if (!strcmp(peer_sb->owner_label, "subj:sfw_worker") ||
	    !strcmp(peer_sb->owner_label, "subj:pressure_authd") ||
	    !strcmp(peer_sb->owner_label, "subj:boot"))
		return 0;

	cb = pressure_cred(cred);
	if (!cb || !cb->confined)
		return 0;

	if (op_bit & (PUNIX_OP_CONNECT | PUNIX_OP_SEND | PUNIX_OP_PASS_FD)) {
		/* Writing to peer: no write down */
		if (cb->mls_level > peer_sb->owner_mls_level ||
		    (peer_sb->owner_mls_cats & cb->mls_cats) != cb->mls_cats) {
			pressure_record_violation(current, PVIO_MLS_DENY,
						  op_bit, "mls_unix_write_down");
			if (READ_ONCE(pressure_enforce))
				return -EACCES;
		}
	}
	if (op_bit & PUNIX_OP_RECV) {
		/* Reading from peer: no read up */
		if (cb->mls_level < peer_sb->owner_mls_level ||
		    (cb->mls_cats & peer_sb->owner_mls_cats) !=
		    peer_sb->owner_mls_cats) {
			pressure_record_violation(current, PVIO_MLS_DENY,
						  op_bit, "mls_unix_read_up");
			if (READ_ONCE(pressure_enforce))
				return -EACCES;
		}
	}
	return 0;
}

/*
 * Boot Access Manifest Recorder & Enforcer (for unconfined subj:boot prior to
 * PRESSURE_STAGE_BOOT_SEALED).
 */
static u32 boot_edge_hash(const char *exe_lbl, const char *target_lbl)
{
	u32 h = jhash(exe_lbl, strlen(exe_lbl), 0x50525352U);

	return jhash(target_lbl, strlen(target_lbl), h);
}

static bool boot_pattern_match(const char *pat, const char *val)
{
	size_t plen;

	if (!pat || !pat[0] || strcmp(pat, "*") == 0)
		return true;
	if (!val || !val[0])
		return false;
	plen = strlen(pat);
	if (plen >= 2 && pat[plen - 1] == '*')
		return strncmp(pat, val, plen - 1) == 0;
	return strcmp(pat, val) == 0;
}

static void current_boot_exe_label(char *out, size_t sz, bool *trusted_sure_out)
{
	struct file *exe = NULL;

	if (trusted_sure_out)
		*trusted_sure_out = false;
	if (current->mm)
		exe = get_mm_exe_file(current->mm);
	if (exe) {
		struct inode *einode = file_inode(exe);
		struct pressure_inode_blob *ib = pressure_inode(einode);
		bool root_clean = einode && S_ISREG(einode->i_mode) &&
				  uid_eq(einode->i_uid, GLOBAL_ROOT_UID) &&
				  !(einode->i_mode & (S_IWGRP | S_IWOTH)) &&
				  !(ib && (READ_ONCE(ib->flags) &
					   PRESSURE_INODE_REMOTE_WRITTEN));

		if (ib && ib->label[0]) {
			strscpy(out, ib->label, sz);
			if (trusted_sure_out && root_clean &&
			    !strcmp(ib->label, "obj:bin_sure"))
				*trusted_sure_out = true;
			fput(exe);
			return;
		}
		if (exe->f_path.dentry) {
			struct dentry *de = exe->f_path.dentry;
			struct name_snapshot nm;
			bool in_sys_bin = false;

			rcu_read_lock();
			if (de->d_parent && de->d_parent->d_parent) {
				const struct dentry *par = de->d_parent;
				const struct dentry *gpar = par->d_parent;

				if ((!strcmp(par->d_name.name, "sbin") ||
				     !strcmp(par->d_name.name, "bin")) &&
				    (IS_ROOT(gpar) ||
				     (!strcmp(gpar->d_name.name, "usr") &&
				      IS_ROOT(gpar->d_parent))))
					in_sys_bin = true;
			}
			rcu_read_unlock();

			take_dentry_name_snapshot(&nm, de);
			snprintf(out, sz, "exe:%s", nm.name.name);
			if (trusted_sure_out && root_clean && in_sys_bin &&
			    !strcmp(nm.name.name, "sure"))
				*trusted_sure_out = true;
			release_dentry_name_snapshot(&nm);
			fput(exe);
			return;
		}
		fput(exe);
	}
	snprintf(out, sz, "exe:%s", current->comm);
}

static void fold_boot_digest_locked(const char *exe_lbl,
				    const char *target_lbl, u32 ev)
{
	struct sha256_ctx sctx;

	sha256_init(&sctx);
	sha256_update(&sctx, boot_graph_digest, SHA256_DIGEST_SIZE);
	sha256_update(&sctx, (const u8 *)exe_lbl, strlen(exe_lbl) + 1);
	sha256_update(&sctx, (const u8 *)target_lbl, strlen(target_lbl) + 1);
	sha256_update(&sctx, (const u8 *)&ev, sizeof(ev));
	sha256_final(&sctx, boot_graph_digest);
}

int pressure_boot_manifest_set_mode(int mode)
{
	if (mode < PRESSURE_BOOT_MANIFEST_OFF ||
	    mode > PRESSURE_BOOT_MANIFEST_ENFORCE)
		return -EINVAL;
	WRITE_ONCE(boot_manifest_mode, mode);
	return 0;
}

int pressure_boot_manifest_get_mode(void)
{
	return READ_ONCE(boot_manifest_mode);
}

void pressure_boot_manifest_flush(void)
{
	struct pressure_boot_edge *e, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&boot_manifest_lock, flags);
	list_for_each_entry_safe(e, tmp, &boot_manifest_list, order_node) {
		hash_del(&e->node);
		list_del(&e->order_node);
		kfree(e);
	}
	boot_manifest_count = 0;
	memset(boot_graph_digest, 0, sizeof(boot_graph_digest));
	spin_unlock_irqrestore(&boot_manifest_lock, flags);
}

int pressure_boot_manifest_add_rule(const char *exe_lbl,
				    const char *target_lbl, u32 ev_mask)
{
	struct pressure_boot_edge *e;
	unsigned long flags;
	u32 h;

	if (!exe_lbl || !exe_lbl[0] || !target_lbl || !target_lbl[0] || !ev_mask)
		return -EINVAL;

	h = boot_edge_hash(exe_lbl, target_lbl);
	spin_lock_irqsave(&boot_manifest_lock, flags);
	hash_for_each_possible(boot_manifest_ht, e, node, h) {
		if (!strcmp(e->exe_label, exe_lbl) &&
		    !strcmp(e->target_label, target_lbl)) {
			e->event_mask |= ev_mask;
			spin_unlock_irqrestore(&boot_manifest_lock, flags);
			return 0;
		}
	}
	if (boot_manifest_count >= PRESSURE_MAX_BOOT_MANIFEST) {
		spin_unlock_irqrestore(&boot_manifest_lock, flags);
		return -ENOSPC;
	}
	e = kzalloc(sizeof(*e), GFP_ATOMIC);
	if (!e) {
		spin_unlock_irqrestore(&boot_manifest_lock, flags);
		return -ENOMEM;
	}
	strscpy(e->exe_label, exe_lbl, sizeof(e->exe_label));
	strscpy(e->target_label, target_lbl, sizeof(e->target_label));
	e->event_mask = ev_mask;
	e->recorded = false;
	hash_add(boot_manifest_ht, &e->node, h);
	list_add_tail(&e->order_node, &boot_manifest_list);
	boot_manifest_count++;
	fold_boot_digest_locked(exe_lbl, target_lbl, ev_mask);
	spin_unlock_irqrestore(&boot_manifest_lock, flags);
	return 0;
}

int pressure_boot_manifest_check(const struct cred *cred,
				 const char *target_label, u32 ev_bit)
{
	const struct pressure_cred_blob *cb;
	struct pressure_boot_edge *e;
	char exe_lbl[32];
	unsigned long flags;
	int mode = READ_ONCE(boot_manifest_mode);
	u32 h;

	if (mode == PRESSURE_BOOT_MANIFEST_OFF || !cred || !target_label ||
	    !target_label[0] || (current->flags & PF_KTHREAD))
		return 0;

	cb = pressure_cred(cred);
	if (!cb || cb->confined || strcmp(cb->label, "subj:boot") != 0)
		return 0;

	bool trusted_sure = false;

	current_boot_exe_label(exe_lbl, sizeof(exe_lbl), &trusted_sure);
	/* Only permit a root-owned, untampered /sbin/sure (obj:bin_sure) loader */
	if (trusted_sure)
		return 0;

	h = boot_edge_hash(exe_lbl, target_label);

	if (mode == PRESSURE_BOOT_MANIFEST_RECORD) {
		spin_lock_irqsave(&boot_manifest_lock, flags);
		hash_for_each_possible(boot_manifest_ht, e, node, h) {
			if (!strcmp(e->exe_label, exe_lbl) &&
			    !strcmp(e->target_label, target_label)) {
				u32 prev = e->event_mask;

				e->event_mask |= ev_bit;
				if (e->event_mask != prev)
					fold_boot_digest_locked(exe_lbl,
								target_label,
								ev_bit);
				spin_unlock_irqrestore(&boot_manifest_lock, flags);
				return 0;
			}
		}
		if (boot_manifest_count < PRESSURE_MAX_BOOT_MANIFEST) {
			e = kzalloc(sizeof(*e), GFP_ATOMIC);
			if (e) {
				strscpy(e->exe_label, exe_lbl,
					sizeof(e->exe_label));
				strscpy(e->target_label, target_label,
					sizeof(e->target_label));
				e->event_mask = ev_bit;
				e->recorded = true;
				hash_add(boot_manifest_ht, &e->node, h);
				list_add_tail(&e->order_node,
					      &boot_manifest_list);
				boot_manifest_count++;
				fold_boot_digest_locked(exe_lbl, target_label,
							ev_bit);
			}
		}
		spin_unlock_irqrestore(&boot_manifest_lock, flags);
		return 0;
	}

	/* PRESSURE_BOOT_MANIFEST_ENFORCE */
	spin_lock_irqsave(&boot_manifest_lock, flags);
	hash_for_each_possible(boot_manifest_ht, e, node, h) {
		if (!strcmp(e->exe_label, exe_lbl) &&
		    !strcmp(e->target_label, target_label) &&
		    (e->event_mask & ev_bit) == ev_bit) {
			spin_unlock_irqrestore(&boot_manifest_lock, flags);
			return 0;
		}
	}
	list_for_each_entry(e, &boot_manifest_list, order_node) {
		if ((e->event_mask & ev_bit) == ev_bit &&
		    boot_pattern_match(e->exe_label, exe_lbl) &&
		    boot_pattern_match(e->target_label, target_label)) {
			spin_unlock_irqrestore(&boot_manifest_lock, flags);
			return 0;
		}
	}
	spin_unlock_irqrestore(&boot_manifest_lock, flags);

	pressure_record_violation(current, PVIO_BOOT_MANIFEST_DENY, ev_bit,
				  target_label);
	return READ_ONCE(pressure_enforce) ? -EACCES : 0;
}

int pressure_format_boot_manifest(struct seq_file *m, void *v)
{
	struct pressure_boot_edge *e;
	unsigned long flags;
	const char *mstr;
	int mode = READ_ONCE(boot_manifest_mode);

	(void)v;
	mstr = (mode == PRESSURE_BOOT_MANIFEST_RECORD) ? "record" :
	       (mode == PRESSURE_BOOT_MANIFEST_ENFORCE) ? "enforce" : "off";

	spin_lock_irqsave(&boot_manifest_lock, flags);
	seq_printf(m, "# boot_manifest mode=%s entries=%u digest=%*phN\n",
		   mstr, boot_manifest_count, SHA256_DIGEST_SIZE,
		   boot_graph_digest);
	list_for_each_entry(e, &boot_manifest_list, order_node) {
		seq_printf(m, "boot_allow exe %s target %s events 0x%x;\n",
			   e->exe_label, e->target_label, e->event_mask);
	}
	spin_unlock_irqrestore(&boot_manifest_lock, flags);
	return 0;
}
