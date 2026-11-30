// SPDX-License-Identifier: GPL-2.0
/*
 * Pressure LSM - securityfs Control & Reporting Interface
 * Mounted at /sys/kernel/security/pressure/
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/fdtable.h>
#include <linux/init.h>
#include <linux/security.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/namei.h>
#include <linux/inet.h>
#include <linux/kdev_t.h>
#include <linux/hex.h>
#include "pressure.h"

static DEFINE_MUTEX(secfs_lock);

static bool caller_is_authd(void)
{
	const struct pressure_cred_blob *cb = pressure_cred(current_cred());
	return cb && cb->account_type == PRESSURE_ACCT_AUTHD;
}

static bool caller_has_verified_console_seat(const struct cred *cred)
{
	char dev_lbl[32];

	return pressure_get_verified_session_dev(current, cred, dev_lbl,
						 sizeof(dev_lbl)) &&
	       !strcmp(dev_lbl, "dev:console_tty1");
}

static bool caller_can_enter_confinement(void)
{
	return pressure_caller_is_local_admin();
}

bool pressure_caller_is_local_admin(void)
{
	const struct cred *cred = current_cred();
	const struct pressure_cred_blob *cb = pressure_cred(cred);

	if (pressure_effective_prov(current, cred) == PRESSURE_PROV_REMOTE)
		return false;
	if (cb && cb->confined && cb->account_type != PRESSURE_ACCT_AUTHD)
		return false;
	/*
	 * Once BOOT_SEALED is engaged on a headless server, stray unconfined
	 * root processes cannot flush or weaken policies without a verified
	 * physical local console admin seat (dev:console_tty1) or authd.
	 */
	if (READ_ONCE(pressure_stage) == PRESSURE_STAGE_BOOT_SEALED &&
	    (!cb || cb->account_type != PRESSURE_ACCT_AUTHD) &&
	    !caller_has_verified_console_seat(cred))
		return false;
	return capable(CAP_MAC_ADMIN) || capable(CAP_SYS_ADMIN);
}
EXPORT_SYMBOL_GPL(pressure_caller_is_local_admin);

static bool caller_is_local_admin(void)
{
	return pressure_caller_is_local_admin();
}

static const char *stage_to_str(int stg)
{
	switch (stg) {
	case PRESSURE_STAGE_POSTLOGIN:   return "POSTLOGIN";
	case PRESSURE_STAGE_BOOT_SEALED: return "BOOT_SEALED";
	default:                         return "PRELOGIN";
	}
}

static const char *boot_manifest_mode_str(int bm)
{
	switch (bm) {
	case PRESSURE_BOOT_MANIFEST_RECORD:  return "record";
	case PRESSURE_BOOT_MANIFEST_ENFORCE: return "enforce";
	default:                             return "off";
	}
}

/* 1. status */
static int status_show(struct seq_file *m, void *v)
{
	seq_printf(m, "project:          pressure\n");
	seq_printf(m, "enforce:          %d\n", READ_ONCE(pressure_enforce));
	seq_printf(m, "mode:             %s\n",
		   pressure_mode_str(READ_ONCE(pressure_policy_mode)));
	seq_printf(m, "stage:            %s\n",
		   stage_to_str(READ_ONCE(pressure_stage)));
	seq_printf(m, "boot_manifest:    %s\n",
		   boot_manifest_mode_str(pressure_boot_manifest_get_mode()));
	seq_printf(m, "authd_pid:        %d\n", READ_ONCE(pressure_authd_pid));
	seq_printf(m, "sfw_worker:       %s\n",
		   READ_ONCE(pressure_sfw_kthread) ? "ACTIVE" : "UNLOADED");
	seq_printf(m, "policy_gen:       %llu\n", pressure_get_policy_gen());
	seq_printf(m, "txn_active:       %d\n", pressure_txn_is_active() ? 1 : 0);
	seq_printf(m, "txn_degraded:     %d\n", pressure_txn_is_degraded() ? 1 : 0);
	seq_printf(m, "max_strikes:      %d\n", PRESSURE_MAX_STRIKES);
	seq_printf(m, "total_violations: %llu\n", pressure_get_total_violations());
	seq_printf(m, "total_sigkills:   %llu\n", pressure_get_total_sigkills());
	return 0;
}
static int status_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, status_show, NULL);
}

static const struct file_operations status_fops = {
	.open    = status_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
static long session_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct pressure_session_query query;
	struct task_struct *task;
	const struct cred *cred;
	unsigned int flags;
	char device[32];
	long ret = -EACCES;

	if (cmd != PRESSURE_SESSION_CHECK)
		return -ENOTTY;
	if (!caller_is_local_admin())
		return -EPERM;
	if (copy_from_user(&query, (void __user *)arg, sizeof(query)))
		return -EFAULT;
	if (!READ_ONCE(pressure_enforce) || !query.uid)
		return -EACCES;

	task = pidfd_get_task(query.pidfd, &flags);
	if (IS_ERR(task))
		return PTR_ERR(task);
	cred = get_task_cred(task);
	if (uid_eq(cred->euid, make_kuid(&init_user_ns, query.uid)) &&
	    pressure_get_verified_session_dev(task, cred, device, sizeof(device)) &&
	    !strcmp(device, "dev:console_tty1"))
		ret = 0;
	put_cred(cred);
	put_task_struct(task);
	return ret;
}

static const struct file_operations session_fops = {
	.unlocked_ioctl = session_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};
#endif /* CONFIG_SECURITY_PRESSURE_DESKTOP */

/* 2. enforce (written by 'press') */
static ssize_t enforce_read(struct file *file, char __user *buf, size_t count,
			    loff_t *ppos)
{
	char tmp[8];
	int len;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	len = snprintf(tmp, sizeof(tmp), "%d\n", READ_ONCE(pressure_enforce));
	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t enforce_write(struct file *file, const char __user *buf,
			     size_t count, loff_t *ppos)
{
	char kbuf[16];
	int val;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	if (kstrtoint(strim(kbuf), 10, &val) < 0 || (val != 0 && val != 1))
		return -EINVAL;
	WRITE_ONCE(pressure_enforce, val);
	pr_info("pressure: enforcement set to %d by pid=%d (%s)\n",
		val, task_tgid_nr(current), current->comm);
	return count;
}

static const struct file_operations enforce_fops = {
	.read  = enforce_read,
	.write = enforce_write,
	.llseek = default_llseek,
};

/* 3. authd_register (one-time exclusive claim by pressure-authd) */
static ssize_t authd_reg_write(struct file *file, const char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct cred *new_cred;
	struct pressure_cred_blob *ncb;
	bool busy = false;

	if (!caller_is_local_admin())
		return -EPERM;
	if (task_active_pid_ns(current) != &init_pid_ns)
		return -EPERM;

	mutex_lock(&secfs_lock);
	if (pressure_authd_pid > 0) {
		struct task_struct *existing;

		rcu_read_lock();
		existing = pid_task(find_pid_ns(pressure_authd_pid,
						&init_pid_ns),
				    PIDTYPE_PID);
		if (existing && existing->exit_state == 0 &&
		    task_tgid_nr(existing) != task_tgid_nr(current))
			busy = true;
		rcu_read_unlock();
	}
	if (busy) {
		mutex_unlock(&secfs_lock);
		return -EBUSY;
	}

	new_cred = prepare_creds();
	if (!new_cred) {
		mutex_unlock(&secfs_lock);
		return -ENOMEM;
	}
	ncb = pressure_cred(new_cred);
	ncb->account_type = PRESSURE_ACCT_AUTHD;
	ncb->kpriv_uid = get_random_u64() | 1ULL;
	ncb->provenance = PRESSURE_PROV_PRELOGIN_LOCAL;
	strscpy(ncb->label, "subj:pressure_authd", sizeof(ncb->label));
	commit_creds(new_cred);

	WRITE_ONCE(pressure_authd_pid, task_tgid_nr(current));
	mutex_unlock(&secfs_lock);
	pr_info("pressure: pressure-authd registered (pid=%d)\n",
		task_tgid_nr(current));
	return count;
}

static const struct file_operations authd_reg_fops = {
	.write = authd_reg_write,
	.llseek = noop_llseek,
};

/* 4. users ("add <pub_uid> <pub_gid> <human|daemon> <label>") */
static int users_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_users, NULL);
}

static ssize_t users_write(struct file *file, const char __user *buf,
			   size_t count, loff_t *ppos)
{
	char kbuf[128], cmd[16], type_s[16], label[32];
	unsigned int pub_uid, pub_gid;
	u8 acct_type;
	int ret;

	if (!caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (sscanf(kbuf, "%15s %u %u %15s %31s", cmd, &pub_uid, &pub_gid,
		   type_s, label) != 5 || strcmp(cmd, "add") != 0)
		return -EINVAL;

	acct_type = (strcmp(type_s, "human") == 0) ? PRESSURE_ACCT_HUMAN :
						     PRESSURE_ACCT_DAEMON;
	ret = pressure_register_user((uid_t)pub_uid, (gid_t)pub_gid, acct_type,
				     label);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations users_fops = {
	.open    = users_open,
	.read    = seq_read,
	.write   = users_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/*
 * 5. auth_grant ("grant <pid> <pub_uid> <local|remote> <maj>:<min> <label>"
 *    or "close_session <session_priv_or_pid>")
 */
static bool valid_confine_subj_label(const char *label);

static ssize_t auth_grant_write(struct file *file, const char __user *buf,
				size_t count, loff_t *ppos)
{
	char kbuf[160], cmd[20], prov_s[16], label[32];
	int target_pid, nfields;
	unsigned int pub_uid, maj = 0, min = 0, ttl_sec = 0;
	u8 prov;
	int ret;

	if (!caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (sscanf(kbuf, "release_pid %d", &target_pid) == 1 ||
	    sscanf(kbuf, "revoke_session %d", &target_pid) == 1) {
		struct task_struct *t;
		u64 spriv = 0;

		if (target_pid <= 0)
			return -EINVAL;
		pressure_release_leader_devices((pid_t)target_pid);
		rcu_read_lock();
		t = pid_task(find_pid_ns(target_pid, &init_pid_ns),
			     PIDTYPE_PID);
		if (t) {
			const struct pressure_cred_blob *cb =
				pressure_cred(__task_cred(t));
			if (cb)
				spriv = cb->session_priv_id;
		}
		rcu_read_unlock();
		if (spriv)
			pressure_release_session_devices(spriv);
		return count;
	}

	nfields = sscanf(kbuf, "%19s %d %u %15s %u:%u %31s %u", cmd, &target_pid,
			 &pub_uid, prov_s, &maj, &min, label, &ttl_sec);
	if ((nfields != 7 && nfields != 8) || strcmp(cmd, "grant") != 0 ||
	    target_pid <= 0)
		return -EINVAL;
	if ((strcmp(prov_s, "local") != 0 && strcmp(prov_s, "remote") != 0) ||
	    (strcmp(label, "-") != 0 && !valid_confine_subj_label(label)))
		return -EINVAL;

	prov = (strcmp(prov_s, "remote") == 0) ? PRESSURE_PROV_REMOTE :
						 PRESSURE_PROV_AUTH_LOCAL;
	ret = pressure_issue_uid_ticket((pid_t)target_pid, (uid_t)pub_uid, prov,
					(maj || min) ? MKDEV(maj, min) : 0,
					label, ttl_sec);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations auth_grant_fops = {
	.write  = auth_grant_write,
	.llseek = noop_llseek,
};

static bool valid_confine_subj_label(const char *label)
{
	static const char allowed[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
	size_t len;

	if (!label || strncmp(label, "subj:", 5) != 0 || !label[5])
		return false;
	len = strlen(label);
	if (len >= 32 || strspn(label + 5, allowed) != len - 5)
		return false;
	if (!strcmp(label, "subj:boot") ||
	    !strcmp(label, "subj:kernel") ||
	    !strcmp(label, "subj:pressure_authd") ||
	    !strcmp(label, "subj:sfw_worker"))
		return false;
	return true;
}

/*
 * 6. self_confine (monotonic confinement ONLY:
 *    - Unconfined local admin ('press exec') may enter confinement with a
 *      valid non-reserved subject label.
 *    - Already-confined tasks may ONLY tighten provenance (LOCAL -> REMOTE) or
 *      enable FD encryption while keeping their existing subject label intact.)
 *    Format: "confine <local|remote> <fd_crypto:0|1> <label>"
 */
static ssize_t self_confine_write(struct file *file, const char __user *buf,
				  size_t count, loff_t *ppos)
{
	char kbuf[128], prov_s[16], label[32];
	int fd_enc = 1;
	const struct cred *cur_cred = current_cred();
	const struct pressure_cred_blob *ocb = pressure_cred(cur_cred);
	u8 cur_prov = pressure_effective_prov(current, cur_cred);
	struct cred *new_cred;
	struct pressure_cred_blob *ncb;
	bool want_remote;

	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (strncmp(strim(kbuf), "fd_crypto_init", 14) == 0) {
		pressure_enable_task_fd_crypto(current);
		return count;
	}

	if (sscanf(kbuf, "confine %15s %d %31s", prov_s, &fd_enc, label) != 3)
		return -EINVAL;
	if ((strcmp(prov_s, "local") != 0 && strcmp(prov_s, "remote") != 0) ||
	    (fd_enc != 0 && fd_enc != 1) ||
	    !valid_confine_subj_label(label))
		return -EINVAL;

	want_remote = (strcmp(prov_s, "remote") == 0);

	if (ocb && ocb->confined) {
		if (strcmp(label, ocb->label) != 0) {
			pressure_record_violation(current, PVIO_POLICY_DENY, 0,
						  "self_confine_relabel_denied");
			return -EPERM;
		}
		if (cur_prov == PRESSURE_PROV_REMOTE && !want_remote) {
			pressure_record_violation(current, PVIO_POLICY_DENY, 0,
						  "self_confine_prov_escalate");
			return -EPERM;
		}
		if (current->files &&
		    READ_ONCE(current->files->pressure_fd_mode) && !fd_enc) {
			pressure_record_violation(current, PVIO_POLICY_DENY, 0,
						  "self_confine_fd_downgrade");
			return -EPERM;
		}
	} else {
		if (!caller_can_enter_confinement()) {
			pressure_record_violation(current, PVIO_POLICY_DENY, 0,
						  "self_confine_unauth");
			return -EPERM;
		}
	}

	new_cred = prepare_creds();
	if (!new_cred)
		return -ENOMEM;

	ncb = pressure_cred(new_cred);
	if (ocb)
		*ncb = *ocb;
	ncb->confined = 1;
	if (want_remote || cur_prov == PRESSURE_PROV_REMOTE) {
		ncb->provenance = PRESSURE_PROV_REMOTE;
		pressure_taint_task_remote(current);
	}
	strscpy(ncb->label, label, sizeof(ncb->label));
	commit_creds(new_cred);

	if (fd_enc)
		pressure_enable_task_fd_crypto(current);
	return count;
}

static const struct file_operations self_confine_fops = {
	.write  = self_confine_write,
	.llseek = noop_llseek,
};

/*
 * 7. label_path (direct kernel inode tagging by 'sure' or 'pressure-authd'
 *    so even ramfs/initramfs paths without xattr backing get full hard-stops,
 *    SHA-256 pinning, and MLS sensitivity ranges immediately!)
 *    Formats:
 *      Classic: "<flags_hex> <owner_pub_uid> <label> <path>"
 *      V2:      "v2 <flags_hex> <owner_pub_uid> <mls_min> <mls_max> <mls_cats_hex> <sha256_64hex_or_-> <label> <path>"
 */
static ssize_t label_path_write(struct file *file, const char __user *buf,
				size_t count, loff_t *ppos)
{
	char kbuf[512], label[32], path_s[256], sha_s[68] = "-";
	unsigned int flags_val = 0, owner_pub_uid = 0, mls_min = 0, mls_max = 0;
	unsigned long long mls_cats = 0;
	u8 sha_bytes[32] = {};
	bool has_v2 = false, has_sha = false;
	struct path p;
	struct inode *inode;
	struct pressure_inode_blob *ib;
	int err;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (strncmp(kbuf, "v2 ", 3) == 0) {
		int pos = 0;

		if (sscanf(kbuf + 3, "%x %u %u %u %llx %67s %31s %n",
			   &flags_val, &owner_pub_uid, &mls_min, &mls_max,
			   &mls_cats, sha_s, label, &pos) != 7 || pos <= 0)
			return -EINVAL;
		strscpy(path_s, strim(kbuf + 3 + pos), sizeof(path_s));
		if (path_s[0] != '/')
			return -EINVAL;
		if (mls_min > 0xffffU || mls_max > 0xffffU ||
		    (mls_max && mls_max < mls_min))
			return -EINVAL;
		if (strcmp(sha_s, "-") != 0) {
			if (strlen(sha_s) != 64 ||
			    hex2bin(sha_bytes, sha_s, 32) < 0)
				return -EINVAL;
			has_sha = true;
			flags_val |= PRESSURE_FILE_HASH_PINNED;
		}
		has_v2 = true;
	} else {
		int pos = 0;

		if (sscanf(kbuf, "%x %u %31s %n", &flags_val, &owner_pub_uid,
			   label, &pos) != 3 || pos <= 0)
			return -EINVAL;
		strscpy(path_s, strim(kbuf + pos), sizeof(path_s));
		if (path_s[0] != '/')
			return -EINVAL;
	}

	err = kern_path(path_s, LOOKUP_FOLLOW, &p);
	if (err)
		return err;

	inode = d_inode(p.dentry);
	ib = pressure_inode(inode);
	if (ib) {
		unsigned long irqflags;
		u64 kpriv = 0;
		bool found_kpriv = false;

		if (owner_pub_uid &&
		    pressure_lookup_user_kpriv((uid_t)owner_pub_uid, &kpriv,
					       NULL, NULL))
			found_kpriv = true;

		spin_lock_irqsave(&ib->lock, irqflags);
		ib->flags = (ib->flags & ~PRESSURE_XATTR_FLAG_MASK) |
			    (flags_val & PRESSURE_XATTR_FLAG_MASK);
		ib->owner_pub_uid = (uid_t)owner_pub_uid;
		ib->owner_kpriv_uid = found_kpriv ? kpriv : 0;
		if (has_v2) {
			ib->mls_min_level = (u16)mls_min;
			ib->mls_max_level = (u16)(mls_max ? mls_max : mls_min);
			ib->mls_cats = (u64)mls_cats;
			if (has_sha)
				memcpy(ib->expected_sha256, sha_bytes, 32);
			else
				memset(ib->expected_sha256, 0, 32);
			WRITE_ONCE(ib->hash_verified, false);
		}
		strscpy(ib->label, label, sizeof(ib->label));
		smp_store_release(&ib->initialized, true);
		spin_unlock_irqrestore(&ib->lock, irqflags);
		pressure_bump_policy_gen_if_not_txn();
	}
	path_put(&p);
	return count;
}

static const struct file_operations label_path_fops = {
	.write  = label_path_write,
	.llseek = noop_llseek,
};

/* 8. devices */
static int devices_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_devices, NULL);
}

static ssize_t devices_write(struct file *file, const char __user *buf,
			     size_t count, loff_t *ppos)
{
	char kbuf[128], kind[16], target[32], label[32], prov_s[16];
	unsigned int dclass, max_sess, maj, min;
	u8 prov;
	int ret;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	/* Format: "dev <maj:min|ifname> <label> <class> <local|remote> <max_sessions>" */
	if (sscanf(kbuf, "%15s %31s %31s %u %15s %u", kind, target, label,
		   &dclass, prov_s, &max_sess) != 6)
		return -EINVAL;
	if (dclass > PDEV_OTHER_CHR ||
	    (strcmp(prov_s, "local") != 0 && strcmp(prov_s, "remote") != 0))
		return -EINVAL;

	prov = (strcmp(prov_s, "remote") == 0) ? PRESSURE_PROV_REMOTE :
						 PRESSURE_PROV_PRELOGIN_LOCAL;
	if (strcmp(kind, "net") == 0) {
		ret = pressure_configure_dev_label(true, 0, target, label,
						   (u8)dclass, prov, max_sess);
	} else if (sscanf(target, "%u:%u", &maj, &min) == 2) {
		ret = pressure_configure_dev_label(false, MKDEV(maj, min), NULL,
						   label, (u8)dclass, prov,
						   max_sess);
	} else {
		return -EINVAL;
	}
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations devices_fops = {
	.open    = devices_open,
	.read    = seq_read,
	.write   = devices_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* 9. policy ("<allow|deny> <subj> <obj> <dev> <ev_hex> <max_prov>") */
static int policy_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_policy, NULL);
}

static ssize_t policy_write(struct file *file, const char __user *buf,
			    size_t count, loff_t *ppos)
{
	char kbuf[160], act_s[16], subj[32], obj[32], dev[32];
	unsigned int ev_mask, max_prov;
	int ret;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';

	if (strcmp(strim(kbuf), "flush") == 0) {
		pressure_flush_policy_rules();
		return count;
	}

	if (sscanf(kbuf, "%15s %31s %31s %31s %x %u", act_s, subj, obj, dev,
		   &ev_mask, &max_prov) != 6)
		return -EINVAL;
	if ((strcmp(act_s, "allow") != 0 && strcmp(act_s, "deny") != 0) ||
	    max_prov > PRESSURE_PROV_REMOTE)
		return -EINVAL;

	ret = pressure_add_policy_rule(strcmp(act_s, "allow") == 0 ? 1 : 0,
				       subj, obj, dev, ev_mask, (u8)max_prov);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations policy_fops = {
	.open    = policy_open,
	.read    = seq_read,
	.write   = policy_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/*
 * 10. sfw_rules ("flush" or
 *     "<allow|deny> <dir> <pub_uid> <ip> <mask> <pmin> <pmax> <dev_lbl> <max_prov>")
 */
static int sfw_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_sfw_rules, NULL);
}

static ssize_t sfw_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	char kbuf[256], act_s[16], ip_s[64], mask_s[32], dev_lbl[32];
	char subj_lbl[32] = "*";
	unsigned int dir, pub_uid, pmin, pmax, max_prov, plen;
	struct sfw_firewall_rule r = {};
	char *trimmed;
	int n, ret;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	trimmed = strim(kbuf);

	if (strcmp(trimmed, "flush") == 0) {
		pressure_sfw_flush_rules();
		return count;
	}

	if (strncmp(trimmed, "inet6 ", 6) == 0) {
		n = sscanf(trimmed + 6, "%15s %u %u %63s %u %u %u %31s %u %31s",
			   act_s, &dir, &pub_uid, ip_s, &plen, &pmin, &pmax,
			   dev_lbl, &max_prov, subj_lbl);
		if (n != 9 && n != 10)
			return -EINVAL;
		if (plen > 128 || !in6_pton(ip_s, -1, r.ipv6_net, -1, NULL))
			return -EINVAL;
		r.family = AF_INET6;
		r.prefixlen = (u16)plen;
	} else {
		n = sscanf(trimmed, "%15s %u %u %63s %31s %u %u %31s %u %31s",
			   act_s, &dir, &pub_uid, ip_s, mask_s, &pmin, &pmax,
			   dev_lbl, &max_prov, subj_lbl);
		if (n != 9 && n != 10)
			return -EINVAL;
		if (!in4_pton(ip_s, -1, (u8 *)&r.ipv4_net, -1, NULL) ||
		    !in4_pton(mask_s, -1, (u8 *)&r.ipv4_mask, -1, NULL))
			return -EINVAL;
		r.family = AF_INET;
	}

	if ((strcmp(act_s, "allow") != 0 && strcmp(act_s, "deny") != 0) ||
	    dir > SFW_DIR_RECV ||
	    pmin > 65535 || pmax > 65535 ||
	    (pmax == 0 ? pmin != 0 : pmin > pmax) ||
	    max_prov > PRESSURE_PROV_REMOTE)
		return -EINVAL;
	if (strcmp(subj_lbl, "*") != 0 && strncmp(subj_lbl, "subj:", 5) != 0)
		return -EINVAL;

	r.action = (strcmp(act_s, "allow") == 0) ? SFW_RULE_ALLOW : SFW_RULE_DENY;
	r.direction = dir;
	r.pub_uid = pub_uid;
	r.port_min = (u16)pmin;
	r.port_max = (u16)pmax;
	r.max_prov = max_prov;
	strscpy(r.dev_label, dev_lbl, sizeof(r.dev_label));
	strscpy(r.subj_label, subj_lbl, sizeof(r.subj_label));

	ret = pressure_sfw_add_rule(&r);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations sfw_fops = {
	.open    = sfw_open,
	.read    = seq_read,
	.write   = sfw_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* 11. audit */
static int audit_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_audit, NULL);
}

static const struct file_operations audit_fops = {
	.open    = audit_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* 12. txn ("begin" | "commit" | "abort" for atomic sure load rollback) */
static ssize_t txn_write(struct file *file, const char __user *buf,
			 size_t count, loff_t *ppos)
{
	char kbuf[32], *cmd;
	int ret;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	cmd = strim(kbuf);

	if (strcmp(cmd, "begin") == 0)
		ret = pressure_txn_begin();
	else if (strcmp(cmd, "prepare") == 0)
		ret = pressure_txn_prepare();
	else if (strcmp(cmd, "commit") == 0)
		ret = pressure_txn_commit();
	else if (strcmp(cmd, "abort") == 0)
		ret = pressure_txn_abort();
	else if (strcmp(cmd, "mark_degraded") == 0) {
		pressure_txn_mark_degraded();
		ret = 0;
	} else
		return -EINVAL;

	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations txn_fops = {
	.write  = txn_write,
	.llseek = noop_llseek,
};

/*
 * 13. unix_rules ("flush" or
 *     "<allow|deny> <subj> <type_num> <ops_hex> <endpoint> <peer> <max_prov>")
 */
static int unix_rules_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_unix_rules, NULL);
}

static ssize_t unix_rules_write(struct file *file, const char __user *buf,
				size_t count, loff_t *ppos)
{
	char kbuf[320], act_s[16], subj[32], ep[112], peer[32], dev_lbl[32] = "*";
	char exe[32] = "";
	unsigned int sock_type, op_mask, max_prov;
	char *trimmed;
	bool allow, scoped;
	int ret, nfields;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	trimmed = strim(kbuf);

	if (strcmp(trimmed, "flush") == 0) {
		pressure_unix_flush_rules();
		return count;
	}

	nfields = sscanf(trimmed, "%15s %31s %u %x %111s %31s %31s %u %31s",
			 act_s, subj, &sock_type, &op_mask, ep, peer,
			 dev_lbl, &max_prov, exe);
	if (nfields < 8) {
		strscpy(dev_lbl, "*", sizeof(dev_lbl));
		if (sscanf(trimmed, "%15s %31s %u %x %111s %31s %u",
			   act_s, subj, &sock_type, &op_mask, ep, peer,
			   &max_prov) != 7)
			return -EINVAL;
	}

	scoped = !strcmp(act_s, "allow_exe") || !strcmp(act_s, "deny_exe");
	allow = !strcmp(act_s, "allow") || !strcmp(act_s, "allow_exe");
	if (!allow && strcmp(act_s, "deny") && strcmp(act_s, "deny_exe"))
		return -EINVAL;
	if (scoped != (nfields == 9) || max_prov > PRESSURE_PROV_REMOTE)
		return -EINVAL;

	ret = pressure_unix_add_rule(allow,
				     subj, (u16)sock_type, op_mask, ep, peer,
				     dev_lbl, (u8)max_prov, exe);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations unix_rules_fops = {
	.open    = unix_rules_open,
	.read    = seq_read,
	.write   = unix_rules_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/*
 * 14. mode ("minimum" | "targeted" | "strict" | "mls")
 */
static ssize_t mode_read(struct file *file, char __user *buf, size_t count,
			 loff_t *ppos)
{
	char tmp[32];
	int len;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	len = snprintf(tmp, sizeof(tmp), "%s\n",
		       pressure_mode_str(READ_ONCE(pressure_policy_mode)));

	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t mode_write(struct file *file, const char __user *buf,
			  size_t count, loff_t *ppos)
{
	char kbuf[32], *s;
	int new_mode;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	s = strim(kbuf);

	if (!strcmp(s, "minimum"))
		new_mode = PRESSURE_MODE_MINIMUM;
	else if (!strcmp(s, "targeted"))
		new_mode = PRESSURE_MODE_TARGETED;
	else if (!strcmp(s, "strict"))
		new_mode = PRESSURE_MODE_STRICT;
	else if (!strcmp(s, "mls"))
		new_mode = PRESSURE_MODE_MLS;
	else
		return -EINVAL;

	WRITE_ONCE(pressure_policy_mode, new_mode);
	pressure_bump_policy_gen_if_not_txn();
	pr_info("pressure: policy mode set to '%s' by pid=%d (%s)\n",
		pressure_mode_str(new_mode), task_tgid_nr(current),
		current->comm);
	return count;
}

static const struct file_operations mode_fops = {
	.read   = mode_read,
	.write  = mode_write,
	.llseek = default_llseek,
};

/*
 * 15. stage ("boot_sealed" — monotonic seal for headless/cloud boot completion)
 */
static ssize_t stage_read(struct file *file, char __user *buf, size_t count,
			  loff_t *ppos)
{
	char tmp[32];
	int len;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	len = snprintf(tmp, sizeof(tmp), "%s\n",
		       stage_to_str(READ_ONCE(pressure_stage)));

	return simple_read_from_buffer(buf, count, ppos, tmp, len);
}

static ssize_t stage_write(struct file *file, const char __user *buf,
			   size_t count, loff_t *ppos)
{
	char kbuf[32], *s;

	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	s = strim(kbuf);

	if (!strcmp(s, "boot_sealed") || !strcmp(s, "BOOT_SEALED")) {
		WRITE_ONCE(pressure_stage, PRESSURE_STAGE_BOOT_SEALED);
		pressure_bump_policy_gen_if_not_txn();
		pr_info("pressure: boot stage sealed (BOOT_SEALED) by pid=%d (%s)\n",
			task_tgid_nr(current), current->comm);
		return count;
	}
	return -EINVAL;
}

static const struct file_operations stage_fops = {
	.read   = stage_read,
	.write  = stage_write,
	.llseek = default_llseek,
};

/*
 * 16. transitions ("flush" or
 *     "<from_subj> <exe_obj> <to_subj> <acct_type> <fd_mode> <set_mls> <mls_lvl> <mls_cats_hex>")
 */
static int transitions_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_transitions, NULL);
}

static ssize_t transitions_write(struct file *file, const char __user *buf,
				 size_t count, loff_t *ppos)
{
	char kbuf[256], from_s[32], exe_s[32], to_s[32];
	unsigned int acct_t = PRESSURE_ACCT_DAEMON, fd_m = PRESSURE_TRANS_FD_CRYPTO;
	unsigned int set_mls = 0, mls_lvl = 0;
	unsigned long long mls_cats = 0;
	char *trimmed;
	int ret;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	trimmed = strim(kbuf);

	if (!strcmp(trimmed, "flush")) {
		pressure_flush_transition_rules();
		return count;
	}

	if (sscanf(trimmed, "%31s %31s %31s %u %u %u %u %llx",
		   from_s, exe_s, to_s, &acct_t, &fd_m,
		   &set_mls, &mls_lvl, &mls_cats) != 8)
		return -EINVAL;
	if (mls_lvl > 0xffffU)
		return -EINVAL;

	ret = pressure_add_transition_rule(from_s, exe_s, to_s,
					   (u8)acct_t, (u8)fd_m,
					   set_mls != 0, (u16)mls_lvl,
					   (u64)mls_cats);
	return ret < 0 ? ret : (ssize_t)count;
}

static const struct file_operations transitions_fops = {
	.open    = transitions_open,
	.read    = seq_read,
	.write   = transitions_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/*
 * 17. boot_manifest ("flush", "mode <off|record|enforce>", or
 *     "allow <exe_lbl> <target_lbl> <ev_hex>")
 */
static int boot_manifest_open(struct inode *inode, struct file *file)
{
	if (!caller_is_local_admin() && !caller_is_authd())
		return -EPERM;
	return single_open(file, pressure_format_boot_manifest, NULL);
}

static ssize_t boot_manifest_write(struct file *file, const char __user *buf,
				   size_t count, loff_t *ppos)
{
	char kbuf[256], mode_s[24], exe_s[32], tgt_s[64];
	unsigned int ev_mask;
	char *trimmed;
	int ret;

	if (!caller_is_local_admin())
		return -EPERM;
	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	trimmed = strim(kbuf);

	if (!strcmp(trimmed, "flush")) {
		pressure_boot_manifest_flush();
		return count;
	}
	if (sscanf(trimmed, "mode %23s", mode_s) == 1) {
		int m;

		if (!strcmp(mode_s, "off"))
			m = PRESSURE_BOOT_MANIFEST_OFF;
		else if (!strcmp(mode_s, "record"))
			m = PRESSURE_BOOT_MANIFEST_RECORD;
		else if (!strcmp(mode_s, "enforce"))
			m = PRESSURE_BOOT_MANIFEST_ENFORCE;
		else
			return -EINVAL;
		ret = pressure_boot_manifest_set_mode(m);
		return ret < 0 ? ret : (ssize_t)count;
	}
	if (sscanf(trimmed, "allow %31s %63s %x", exe_s, tgt_s, &ev_mask) == 3) {
		ret = pressure_boot_manifest_add_rule(exe_s, tgt_s, ev_mask);
		return ret < 0 ? ret : (ssize_t)count;
	}
	return -EINVAL;
}

static const struct file_operations boot_manifest_fops = {
	.open    = boot_manifest_open,
	.read    = seq_read,
	.write   = boot_manifest_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

int __init pressure_securityfs_init(void)
{
	struct dentry *dir;

	dir = securityfs_create_dir("pressure", NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);

	securityfs_create_file("status", 0400, dir, NULL, &status_fops);
#ifdef CONFIG_SECURITY_PRESSURE_DESKTOP
	securityfs_create_file("session", 0400, dir, NULL, &session_fops);
#endif
	securityfs_create_file("enforce", 0600, dir, NULL, &enforce_fops);
	securityfs_create_file("mode", 0600, dir, NULL, &mode_fops);
	securityfs_create_file("stage", 0600, dir, NULL, &stage_fops);
	securityfs_create_file("authd_register", 0200, dir, NULL, &authd_reg_fops);
	securityfs_create_file("users", 0600, dir, NULL, &users_fops);
	securityfs_create_file("auth_grant", 0200, dir, NULL, &auth_grant_fops);
	securityfs_create_file("self_confine", 0222, dir, NULL, &self_confine_fops);
	securityfs_create_file("label_path", 0200, dir, NULL, &label_path_fops);
	securityfs_create_file("devices", 0600, dir, NULL, &devices_fops);
	securityfs_create_file("policy", 0600, dir, NULL, &policy_fops);
	securityfs_create_file("transitions", 0600, dir, NULL, &transitions_fops);
	securityfs_create_file("boot_manifest", 0600, dir, NULL, &boot_manifest_fops);
	securityfs_create_file("sfw_rules", 0600, dir, NULL, &sfw_fops);
	securityfs_create_file("unix_rules", 0600, dir, NULL, &unix_rules_fops);
	securityfs_create_file("audit", 0400, dir, NULL, &audit_fops);
	securityfs_create_file("txn", 0200, dir, NULL, &txn_fops);
	return 0;
}
fs_initcall(pressure_securityfs_init);
