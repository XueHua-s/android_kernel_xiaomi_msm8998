// SPDX-License-Identifier: GPL-2.0
/*
 * Boeffla-style wakeup source filter for sagit. Only these named network
 * sources may be blocked. Never release an active hold or touch an IRQ.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/string.h>

#include "boeffla_wl_blocker.h"

static const char * const source_names[] = {
	"qcom_rx_wakelock",
	"wlan_rx_wake",
	"wlan_ctrl_wake",
	"IPA_WS",
	"netmgr_wl",
};

#define DEFAULT_MASK (BIT(ARRAY_SIZE(source_names)) - 1)
static atomic64_t blocked[ARRAY_SIZE(source_names)];
static unsigned int mask = DEFAULT_MASK;
static bool enabled = true;

static int set_enabled(const char *val, const struct kernel_param *kp)
{
	bool enable;
	int ret;

	ret = kstrtobool(val, &enable);
	if (!ret)
		WRITE_ONCE(enabled, enable);
	return ret;
}

static int set_mask(const char *val, const struct kernel_param *kp)
{
	unsigned int new_mask;
	int ret;

	ret = kstrtouint(val, 0, &new_mask);
	if (ret)
		return ret;
	if (new_mask & ~DEFAULT_MASK)
		return -ERANGE;
	WRITE_ONCE(mask, new_mask);
	return 0;
}

static int get_blocked(char *buf, const struct kernel_param *kp)
{
	unsigned int i;
	int len = 0;

	for (i = 0; i < ARRAY_SIZE(source_names); i++)
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%u %s %lld",
				 i ? "\n" : "", i, source_names[i],
				 (long long)atomic64_read(&blocked[i]));
	return len;
}

/* 4.4 parse_one() invokes .set unconditionally on the command line. */
static int reject_write(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}

static const struct kernel_param_ops enabled_ops = {
	.set = set_enabled,
	.get = param_get_bool,
};
static const struct kernel_param_ops mask_ops = {
	.set = set_mask,
	.get = param_get_uint,
};
static const struct kernel_param_ops blocked_ops = {
	.set = reject_write,
	.get = get_blocked,
};

module_param_cb(enabled, &enabled_ops, &enabled, 0600);
MODULE_PARM_DESC(enabled, "Filter wakeup source holds (default Y)");
module_param_cb(mask, &mask_ops, &mask, 0600);
MODULE_PARM_DESC(mask, "Bitmap of filtered sources (default 31)");
module_param_cb(blocked_sources, &blocked_ops, NULL, 0400);
MODULE_PARM_DESC(blocked_sources, "Bit number, source name and skipped holds");

/* Called from both process and IRQ context. No allocation or sleeping. */
bool boeffla_wl_blocked(const char *name)
{
	unsigned int i, selected;

	if (!name || !READ_ONCE(enabled))
		return false;

	selected = READ_ONCE(mask);
	for (i = 0; i < ARRAY_SIZE(source_names); i++) {
		if ((selected & BIT(i)) && !strcmp(name, source_names[i])) {
			atomic64_inc(&blocked[i]);
			return true;
		}
	}
	return false;
}
