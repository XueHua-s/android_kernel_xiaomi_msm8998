// SPDX-License-Identifier: GPL-2.0
/* Low activity policy inside the MSM Adreno TZ governor. */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/msm_adreno_devfreq.h>

#define ADRENO_IDLE_WINDOW_US 100000U
#define ADRENO_MAX_SAMPLE_US 50000U

static bool adreno_idler_active = true;
module_param(adreno_idler_active, bool, 0600);
MODULE_PARM_DESC(adreno_idler_active, "Prefer the lowest active GPU level on sustained idle");

/*
 * The governor serializes samples with devfreq->lock. KGSL provides usec
 * deltas and a descending list of active frequencies excluding the off level.
 */
bool adreno_idler_target(struct devfreq_msm_adreno_tz_data *priv,
			 const struct devfreq_dev_status *stats,
			 const struct devfreq_dev_profile *profile,
			 unsigned long *freq)
{
	if (!READ_ONCE(adreno_idler_active) || !stats->total_time ||
	    stats->total_time > ADRENO_MAX_SAMPLE_US ||
	    stats->busy_time > stats->total_time / 20 ||
	    !stats->current_frequency || profile->max_state < 2 ||
	    !profile->freq_table) {
		priv->idler_low_us = 0;
		return false;
	}

	priv->idler_low_us = min_t(u32, ADRENO_IDLE_WINDOW_US,
				   priv->idler_low_us + stats->total_time);
	if (priv->idler_low_us < ADRENO_IDLE_WINDOW_US)
		return false;

	/* The normal KGSL target still applies thermal and power constraints. */
	*freq = min_t(unsigned long, stats->current_frequency,
		      profile->freq_table[profile->max_state - 1]);
	return true;
}
