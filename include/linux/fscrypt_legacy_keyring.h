/*
 * Original ioctl declarations copyright (C) 2026 The LineageOS Project.
 * Adapted from Nanhumly's 0761ac51588fa073c3cd41227ea82f27031369b1.
 * Per-superblock lifetime management is specific to this port.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _LINUX_FSCRYPT_LEGACY_KEYRING_H
#define _LINUX_FSCRYPT_LEGACY_KEYRING_H

#include <linux/fs.h>

bool fscrypt_legacy_revoked(const struct inode *inode);
void fscrypt_legacy_destroy_keys(struct super_block *sb);

int fscrypt_legacy_ioctl_add_key(struct file *filp, void __user *uarg);
int fscrypt_legacy_ioctl_remove_key(struct file *filp, void __user *uarg);
int fscrypt_legacy_ioctl_remove_key_all_users(struct file *filp,
					      void __user *uarg);
int fscrypt_legacy_ioctl_get_key_status(struct file *filp,
					void __user *uarg);

#endif /* _LINUX_FSCRYPT_LEGACY_KEYRING_H */
