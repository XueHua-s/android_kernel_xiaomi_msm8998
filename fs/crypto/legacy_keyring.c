/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * F2FS ioctl interface adapted from the LineageOS 4.4 v1 backport by
 * Nanhumly (0761ac51588fa073c3cd41227ea82f27031369b1).
 *
 * Descriptor-based fscrypt v1 ioctls for F2FS. The master keys belong to
 * the mounted filesystem. They are never installed into a task keyring.
 */

#include <crypto/algapi.h>
#include <crypto/sha.h>
#include <linux/capability.h>
#include <linux/dcache.h>
#include <linux/export.h>
#include <linux/fscrypt_legacy_keyring.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "fscrypt_private.h"

struct fscrypt_legacy_key {
	struct fscrypt_legacy_key *next;
	u8 descriptor[FSCRYPT_KEY_DESCRIPTOR_SIZE];
	u8 raw[FS_MAX_KEY_SIZE];
	/* Only needed to reject a different key while old inodes are busy. */
	u8 digest[SHA256_DIGEST_SIZE];
	bool present;
	bool detached;
	bool removing;
	struct list_head inodes;
};

/*
 * Serialize the ADD/REMOVE operations across the eviction pass. The shorter
 * keys_lock protects key payloads and inode lists. Never hold keys_lock over
 * crypto setup, writeback, dcache pruning or iput (which may call put_key).
 */
static DEFINE_MUTEX(change_lock);
static DEFINE_MUTEX(keys_lock);

static struct fscrypt_legacy_key **key_slot(struct super_block *sb,
					   const u8 *descriptor)
{
	struct fscrypt_legacy_key **slot = &sb->s_fscrypt_legacy_keys;

	while (*slot && memcmp((*slot)->descriptor, descriptor,
			       FSCRYPT_KEY_DESCRIPTOR_SIZE))
		slot = &(*slot)->next;
	return slot;
}

static int validate_spec(const struct fscrypt_key_specifier *spec)
{
	if (spec->type != FSCRYPT_KEY_SPEC_TYPE_DESCRIPTOR)
		return -EOPNOTSUPP;
	if (spec->__reserved ||
	    memchr_inv(spec->u.__reserved + FSCRYPT_KEY_DESCRIPTOR_SIZE, 0,
		       sizeof(spec->u.__reserved) - FSCRYPT_KEY_DESCRIPTOR_SIZE))
		return -EINVAL;
	return 0;
}

int fscrypt_legacy_get_key(struct inode *inode, struct fscrypt_info *ci, u8 *raw)
{
	struct fscrypt_legacy_key *key;
	int err = -ENOKEY;

	mutex_lock(&keys_lock);
	key = *key_slot(inode->i_sb, ci->ci_master_key);
	if (key && key->present) {
		ci->ci_legacy_key = key;
		ci->ci_inode = inode;
		list_add(&ci->ci_legacy_node, &key->inodes);
		memcpy(raw, key->raw, sizeof(key->raw));
		err = 0;
	}
	mutex_unlock(&keys_lock);
	return err;
}

/* Recheck after key derivation. A concurrent removal must win. */
bool fscrypt_legacy_publish(struct inode *inode, struct fscrypt_info *ci)
{
	bool installed = false;

	mutex_lock(&keys_lock);
	if (ci->ci_legacy_key ? ci->ci_legacy_key->present :
	    !inode->i_sb->s_fscrypt_managed)
		installed = cmpxchg(&inode->i_crypt_info, NULL, ci) == NULL;
	mutex_unlock(&keys_lock);
	return installed;
}

void fscrypt_legacy_put_key(struct fscrypt_info *ci)
{
	struct fscrypt_legacy_key *key = ci->ci_legacy_key;

	if (!key)
		return;
	mutex_lock(&keys_lock);
	list_del(&ci->ci_legacy_node);
	if (!key->present && !key->removing && list_empty(&key->inodes)) {
		memzero_explicit(key->digest, sizeof(key->digest));
		if (key->detached)
			kzfree(key);
	}
	mutex_unlock(&keys_lock);
}

/* The caller holds an inode reference or i_lock in ->drop_inode(). */
bool fscrypt_legacy_revoked(const struct inode *inode)
{
	const struct fscrypt_info *ci = READ_ONCE(inode->i_crypt_info);

	return ci && ci->ci_legacy_key && !READ_ONCE(ci->ci_legacy_key->present);
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_revoked);

int fscrypt_legacy_ioctl_add_key(struct file *filp, void __user *_uarg)
{
	struct fscrypt_add_key_arg __user *uarg = _uarg;
	struct fscrypt_add_key_arg arg;
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_legacy_key *new, *key, **slot;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = validate_spec(&arg.key_spec);
	if (err)
		return err;
	if (arg.key_id || arg.flags || arg.__flags)
		return -EOPNOTSUPP;
	if (arg.raw_size != FS_MAX_KEY_SIZE ||
	    memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;

	new = kzalloc(sizeof(*new), GFP_NOFS);
	if (!new)
		return -ENOMEM;
	if (copy_from_user(new->raw, uarg->raw, sizeof(new->raw))) {
		err = -EFAULT;
		goto out;
	}
	err = fscrypt_sha256(new->raw, sizeof(new->raw), new->digest);
	if (err)
		goto out;
	memcpy(new->descriptor, arg.key_spec.u.descriptor, sizeof(new->descriptor));
	INIT_LIST_HEAD(&new->inodes);
	new->present = true;

	mutex_lock(&change_lock);
	mutex_lock(&keys_lock);
	slot = key_slot(sb, new->descriptor);
	key = *slot;
	if (!key) {
		*slot = new;
		new = NULL;
		WRITE_ONCE(sb->s_fscrypt_managed, true);
	} else if ((key->present || !list_empty(&key->inodes)) &&
		   crypto_memneq(key->digest, new->digest, sizeof(key->digest))) {
		/* Never mix two different masters on the same cached inodes. */
		err = -EEXIST;
	} else if (!key->present) {
		memcpy(key->raw, new->raw, sizeof(key->raw));
		memcpy(key->digest, new->digest, sizeof(key->digest));
		WRITE_ONCE(key->present, true);
	}
	mutex_unlock(&keys_lock);
	mutex_unlock(&change_lock);
out:
	kzfree(new);
	return err;
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_ioctl_add_key);

/*
 * Visit each inode at most once, taking an inode reference before dropping
 * keys_lock. Any ci freed while the lock is dropped is unlinked from either
 * list by put_key. In-flight opens cannot add entries once present is false.
 */
static void evict_unlocked_inodes(struct fscrypt_legacy_key *key)
{
	LIST_HEAD(visited);

	mutex_lock(&keys_lock);
	while (!list_empty(&key->inodes)) {
		struct fscrypt_info *ci = list_first_entry(&key->inodes,
					struct fscrypt_info, ci_legacy_node);
		struct inode *inode = ci->ci_inode;

		list_move_tail(&ci->ci_legacy_node, &visited);
		/* I_NEW can only clear after ci is linked. igrab rechecks
		 * I_FREEING and I_WILL_FREE while taking the reference.
		 */
		if ((READ_ONCE(inode->i_state) & I_NEW) || !igrab(inode))
			continue;
		mutex_unlock(&keys_lock);
		if (S_ISDIR(inode->i_mode)) {
			struct dentry *dir = d_find_any_alias(inode);

			if (dir) {
				shrink_dcache_parent(dir);
				dput(dir);
			}
		}
		d_prune_aliases(inode);
		iput(inode);
		cond_resched();
		mutex_lock(&keys_lock);
	}
	list_splice(&visited, &key->inodes);
	mutex_unlock(&keys_lock);
}

int fscrypt_legacy_ioctl_remove_key(struct file *filp, void __user *_uarg)
{
	struct fscrypt_remove_key_arg __user *uarg = _uarg;
	struct fscrypt_remove_key_arg arg;
	struct super_block *sb = file_inode(filp)->i_sb;
	struct fscrypt_legacy_key *key, **slot;
	u32 flags = 0;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EACCES;
	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = validate_spec(&arg.key_spec);
	if (err)
		return err;
	if (memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;

	down_read(&sb->s_umount);
	mutex_lock(&change_lock);
	mutex_lock(&keys_lock);
	slot = key_slot(sb, arg.key_spec.u.descriptor);
	key = *slot;
	if (!key) {
		err = -ENOKEY;
		goto unlock;
	}
	key->removing = true;
	WRITE_ONCE(key->present, false);
	memzero_explicit(key->raw, sizeof(key->raw));
	mutex_unlock(&keys_lock);

	err = sync_filesystem(sb);
	evict_unlocked_inodes(key);
	mutex_lock(&keys_lock);
	if (list_empty(&key->inodes)) {
		*slot = key->next;
		kzfree(key);
	} else {
		key->removing = false;
		flags = FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY;
	}
unlock:
	mutex_unlock(&keys_lock);
	mutex_unlock(&change_lock);
	up_read(&sb->s_umount);
	if (err)
		return err;
	return put_user(flags, &uarg->removal_status_flags);
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_ioctl_remove_key);

int fscrypt_legacy_ioctl_remove_key_all_users(struct file *filp,
					      void __user *uarg)
{
	/* v1 descriptors have a single privileged owner. */
	return fscrypt_legacy_ioctl_remove_key(filp, uarg);
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_ioctl_remove_key_all_users);

int fscrypt_legacy_ioctl_get_key_status(struct file *filp, void __user *_uarg)
{
	struct fscrypt_get_key_status_arg __user *uarg = _uarg;
	struct fscrypt_get_key_status_arg arg;
	struct fscrypt_legacy_key *key, **slot;
	int err;

	if (copy_from_user(&arg, uarg, sizeof(arg)))
		return -EFAULT;
	err = validate_spec(&arg.key_spec);
	if (err)
		return err;
	if (memchr_inv(arg.__reserved, 0, sizeof(arg.__reserved)))
		return -EINVAL;

	mutex_lock(&change_lock);
	mutex_lock(&keys_lock);
	slot = key_slot(file_inode(filp)->i_sb, arg.key_spec.u.descriptor);
	key = *slot;
	arg.status = FSCRYPT_KEY_STATUS_ABSENT;
	if (key && key->present) {
		arg.status = FSCRYPT_KEY_STATUS_PRESENT;
	} else if (key && !list_empty(&key->inodes)) {
		arg.status = FSCRYPT_KEY_STATUS_INCOMPLETELY_REMOVED;
	} else if (key) {
		/* The last busy inode went away after REMOVE returned. */
		*slot = key->next;
		kzfree(key);
	}
	mutex_unlock(&keys_lock);
	mutex_unlock(&change_lock);

	arg.status_flags = 0;
	arg.user_count = 0;
	memset(arg.__out_reserved, 0, sizeof(arg.__out_reserved));
	return copy_to_user(uarg, &arg, sizeof(arg)) ? -EFAULT : 0;
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_ioctl_get_key_status);

void fscrypt_legacy_destroy_keys(struct super_block *sb)
{
	struct fscrypt_legacy_key *key;

	mutex_lock(&keys_lock);
	while ((key = sb->s_fscrypt_legacy_keys)) {
		sb->s_fscrypt_legacy_keys = key->next;
		WRITE_ONCE(key->present, false);
		memzero_explicit(key->raw, sizeof(key->raw));
		key->detached = true;
		if (list_empty(&key->inodes))
			kzfree(key);
	}
	mutex_unlock(&keys_lock);
}
EXPORT_SYMBOL_GPL(fscrypt_legacy_destroy_keys);
