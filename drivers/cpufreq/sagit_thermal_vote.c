// SPDX-License-Identifier: GPL-2.0
/*
 * An extra ceiling on the big cluster. This cannot change a thermal trip,
 * online a CPU, raise a policy ceiling, or alter the user's requested range.
 */
#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/kernel.h>
#include <linux/module.h>

#define FIRST_BIG_CPU 4

static unsigned int big_max_khz;
static bool vote_ready;

static bool sagit_big_policy(const struct cpufreq_policy *policy)
{
	return cpumask_first(policy->related_cpus) == FIRST_BIG_CPU;
}

static int sagit_limit(struct notifier_block *nb, unsigned long event,
		       void *data)
{
	struct cpufreq_policy *policy = data;
	unsigned int cap = READ_ONCE(big_max_khz);

	if (event == CPUFREQ_ADJUST && cap && sagit_big_policy(policy))
		cpufreq_verify_within_limits(policy, 0, min(policy->max, cap));
	return NOTIFY_DONE;
}

static struct notifier_block sagit_limit_notifier = {
	.notifier_call = sagit_limit,
	.priority = INT_MIN,
};

/* Each hardware revision has a different table. Never round a cap up. */
static unsigned int sagit_floor_khz(const struct cpufreq_policy *policy,
				    unsigned int requested)
{
	struct cpufreq_frequency_table *pos;
	unsigned int floor = 0;

	if (!policy->freq_table)
		return 0;

	cpufreq_for_each_valid_entry(pos, policy->freq_table) {
		if (pos->frequency >= policy->cpuinfo.min_freq &&
		    pos->frequency <= policy->cpuinfo.max_freq &&
		    pos->frequency <= requested)
			floor = max(floor, pos->frequency);
	}
	return floor;
}

/* Parameter writes are serialized by kernel_param_lock(). */
static int sagit_set_vote(const char *val, const struct kernel_param *kp)
{
	unsigned int requested, cap = 0, previous, cpu;
	int ret;

	if (!READ_ONCE(vote_ready))
		return -ENODEV;

	ret = kstrtouint(val, 10, &requested);
	if (ret)
		return ret;

	get_online_cpus();
	for_each_online_cpu(cpu) {
		struct cpufreq_policy *policy;

		if (cpu < FIRST_BIG_CPU)
			continue;
		policy = cpufreq_cpu_get(cpu);
		if (!policy)
			continue;
		down_read(&policy->rwsem);
		if (!sagit_big_policy(policy)) {
			up_read(&policy->rwsem);
			cpufreq_cpu_put(policy);
			continue;
		}
		if (requested)
			cap = sagit_floor_khz(policy, requested);
		up_read(&policy->rwsem);
		cpufreq_cpu_put(policy);
		break;
	}

	if (cpu >= nr_cpu_ids) {
		/* No online policy to refresh. Allow withdrawal while offline. */
		if (requested)
			ret = -ENODEV;
		else
			WRITE_ONCE(big_max_khz, 0);
	} else if (requested && !cap) {
		ret = -ERANGE;
	} else {
		previous = READ_ONCE(big_max_khz);
		WRITE_ONCE(big_max_khz, cap);
		ret = cpufreq_update_policy(cpu);
		if (ret) {
			WRITE_ONCE(big_max_khz, previous);
			cpufreq_update_policy(cpu);
		}
	}
	put_online_cpus();
	return ret;
}

static const struct kernel_param_ops vote_ops = {
	.set = sagit_set_vote,
	.get = param_get_uint,
};
module_param_cb(big_max_khz, &vote_ops, &big_max_khz, 0600);
MODULE_PARM_DESC(big_max_khz, "Extra big-cluster ceiling in kHz (0 withdraws)");

static int __init sagit_vote_init(void)
{
	int ret;

	ret = cpufreq_register_notifier(&sagit_limit_notifier,
					CPUFREQ_POLICY_NOTIFIER);
	if (!ret)
		WRITE_ONCE(vote_ready, true);
	return ret;
}
late_initcall(sagit_vote_init);
