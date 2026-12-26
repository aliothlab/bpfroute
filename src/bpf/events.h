/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef BPF_EVENTS_H
#define BPF_EVENTS_H

#include "policy.h"

extern __u64 seen_woke;

/* Nothing is told while nobody watches. */
static __always_inline struct seen *see(__u8 what)
{
	struct seen *s;

	if (!cfg.monitor)
		return NULL;
	s = bpf_ringbuf_reserve(&seen, sizeof(*s), 0);
	if (!s) {
		count(STAT_EVENT_LOST);
		return NULL;
	}
	__builtin_memset(s, 0, sizeof(*s));
	s->what = what;
	return s;
}

/*
 * The monitor comes for these on its own clock; a wakeup per connection costs
 * more than everything else done for that connection. It is called early when
 * a quarter of the ring is waiting, and then once in SEEN_WAKE_NS, not once
 * per event.
 */
static __always_inline void tell(struct seen *s)
{
	__u64 flags = BPF_RB_NO_WAKEUP, now;

	if (bpf_ringbuf_query(&seen, BPF_RB_AVAIL_DATA) > SEEN_RING / 4) {
		now = bpf_ktime_get_ns();
		if (now - seen_woke > SEEN_WAKE_NS) {
			seen_woke = now;
			flags = BPF_RB_FORCE_WAKEUP;
		}
	}
	bpf_ringbuf_submit(s, flags);
}

static __always_inline void seen_by(struct seen *s, struct sock_info *info,
				    __u64 bits)
{
	s->bits = bits;
	s->cgroup = info->cgroup;
	s->pid = info->pid;
	s->uid = info->uid;
	s->flags = (info->forced ? SEEN_FORCED : 0) |
		   (is_proxy(info->uid) ? SEEN_PROXY : 0);
	__builtin_memcpy(s->proc, info->proc, sizeof(s->proc));
	info->watched = 1;
}

#endif
