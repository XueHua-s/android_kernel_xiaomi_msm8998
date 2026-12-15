// SPDX-License-Identifier: GPL-2.0
/* A temporary minimum for online sagit policies, below existing ceilings. */
#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/workqueue.h>

#define SAGIT_LOADING_MAX_MS	5000U
#define SAGIT_LITTLE_KHZ	1248000U
#define SAGIT_BIG_KHZ		1804800U
#define SAGIT_FIRST_BIG		4

static DEFINE_MUTEX(loading_lock);
static struct hrtimer loading_timer;
static u64 loading_until_ns;
static unsigned int retries;
static bool vote_ready;

static unsigned int sagit_remaining_ms(u64 until, u64 now)
{
	if (until <= now)
		return 0;
	return DIV_ROUND_UP_ULL(until - now, NSEC_PER_MSEC);
}

/* Never round a floor past an existing limit, even for a non-table cap. */
static unsigned int sagit_game_floor(const struct cpufreq_policy *policy)
{
	struct cpufreq_frequency_table *pos;
	unsigned int limit, floor = 0;

	if (!policy->freq_table)
		return 0;
	switch (cpumask_first(policy->related_cpus)) {
	case 0:
		limit = SAGIT_LITTLE_KHZ;
		break;
	case SAGIT_FIRST_BIG:
		limit = SAGIT_BIG_KHZ;
		break;
	default:
		return 0;
	}
	limit = min(limit, policy->max);
	cpufreq_for_each_valid_entry(pos, policy->freq_table) {
		if (pos->frequency >= policy->cpuinfo.min_freq &&
		    pos->frequency <= policy->cpuinfo.max_freq &&
		    pos->frequency <= limit)
			floor = max(floor, pos->frequency);
	}
	return floor;
}

static int sagit_game_adjust(struct notifier_block *nb, unsigned long event,
			     void *data)
{
	struct cpufreq_policy *policy = data;
	u64 until = READ_ONCE(loading_until_ns);
	unsigned int floor;

	if (event != CPUFREQ_ADJUST || !until || ktime_get_boot_ns() >= until)
		return NOTIFY_DONE;
	floor = sagit_game_floor(policy);
	if (floor > policy->min)
		cpufreq_verify_within_limits(policy, floor, policy->max);
	return NOTIFY_DONE;
}

static struct notifier_block sagit_game_notifier = {
	.notifier_call = sagit_game_adjust,
	/* Run after normal policy limits, before sagit's final thermal cap. */
	.priority = INT_MIN + 1,
};

/* Re-evaluate one online representative per shared policy. */
static int sagit_game_refresh(void)
{
	cpumask_t seen;
	unsigned int cpu;
	int ret = 0;

	cpumask_clear(&seen);
	get_online_cpus();
	for_each_online_cpu(cpu) {
		struct cpufreq_policy *policy;
		int err;

		if (cpumask_test_cpu(cpu, &seen))
			continue;
		policy = cpufreq_cpu_get(cpu);
		if (!policy) {
			ret = -ENODEV;
			continue;
		}
		cpumask_or(&seen, &seen, policy->related_cpus);
		cpufreq_cpu_put(policy);
		err = cpufreq_update_policy(cpu);
		if (err)
			ret = err;
	}
	put_online_cpus();
	return ret;
}

static void sagit_expire_loading(struct work_struct *work);
static DECLARE_DELAYED_WORK(loading_work, sagit_expire_loading);

/* The timer only queues work. Updating CPUFreq may sleep. */
static enum hrtimer_restart sagit_loading_timeout(struct hrtimer *timer)
{
	mod_delayed_work(system_highpri_wq, &loading_work, 0);
	return HRTIMER_NORESTART;
}

static int sagit_clear_loading(void)
{
	int ret;

	WRITE_ONCE(loading_until_ns, 0);
	ret = sagit_game_refresh();
	if (ret && retries) {
		retries--;
		mod_delayed_work(system_highpri_wq, &loading_work,
				 msecs_to_jiffies(100));
	}
	return ret;
}

static void sagit_expire_loading(struct work_struct *work)
{
	mutex_lock(&loading_lock);
	/* An old expiration or retry must not cancel a newer request. */
	if (loading_until_ns <= ktime_get_boot_ns())
		sagit_clear_loading();
	mutex_unlock(&loading_lock);
}

static int sagit_set_loading(const char *val, const struct kernel_param *kp)
{
	unsigned int ms;
	u64 now, until;
	int ret;

	if (!READ_ONCE(vote_ready))
		return -ENODEV;
	ret = kstrtouint(val, 10, &ms);
	if (ret)
		return ret;
	if (ms > SAGIT_LOADING_MAX_MS)
		return -ERANGE;

	mutex_lock(&loading_lock);
	now = ktime_get_boot_ns();
	if (ms && loading_until_ns > now) {
		ret = -EBUSY;
		goto out;
	}

	hrtimer_cancel(&loading_timer);
	retries = 3;
	if (!ms) {
		ret = sagit_clear_loading();
		goto out;
	}

	until = now + (u64)ms * NSEC_PER_MSEC;
	WRITE_ONCE(loading_until_ns, until);
	hrtimer_start(&loading_timer, ns_to_ktime(until), HRTIMER_MODE_ABS);
	ret = sagit_game_refresh();
	if (ret) {
		hrtimer_cancel(&loading_timer);
		sagit_clear_loading();
	}
out:
	mutex_unlock(&loading_lock);
	return ret;
}

static int sagit_get_loading(char *buf, const struct kernel_param *kp)
{
	u64 until = READ_ONCE(loading_until_ns);

	return scnprintf(buf, PAGE_SIZE, "%u\n",
			 sagit_remaining_ms(until, ktime_get_boot_ns()));
}

static const struct kernel_param_ops loading_ops = {
	.set = sagit_set_loading,
	.get = sagit_get_loading,
};
module_param_cb(loading_ms, &loading_ops, NULL, 0600);
MODULE_PARM_DESC(loading_ms, "Remaining loading vote in ms (1-5000, 0 cancels)");

static int __init sagit_game_init(void)
{
	int ret;

	hrtimer_init(&loading_timer, CLOCK_BOOTTIME, HRTIMER_MODE_ABS);
	loading_timer.function = sagit_loading_timeout;
	ret = cpufreq_register_notifier(&sagit_game_notifier,
					CPUFREQ_POLICY_NOTIFIER);
	if (!ret)
		WRITE_ONCE(vote_ready, true);
	return ret;
}
late_initcall(sagit_game_init);
