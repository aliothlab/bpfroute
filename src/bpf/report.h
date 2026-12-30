/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Events for the monitor, see event.h. */
#ifndef REPORT_H
#define REPORT_H

#include "kernel.h"
#include "abi.h"
#include "count.h"
#include "event.h"
#include "maps.h"
#include "policy.h"

extern __u64 event_woken;

/* No events are generated while no page is open. */
static __always_inline struct flow_event *event_reserve(__u8 what)
{
	struct flow_event *event;

	if (!cfg.monitor)
		return NULL;
	event = bpf_ringbuf_reserve(&flow_events, sizeof(*event), 0);
	if (!event) {
		count(STAT_EVENT_LOST);
		return NULL;
	}
	__builtin_memset(event, 0, sizeof(*event));
	event->what = what;
	return event;
}

/* The monitor polls the ring buffer, since a wakeup for each connection would
 * cost more than all other processing. It is only woken early when a quarter of
 * the buffer is used, at most once every EVENT_WAKE_NS.
 */
static __always_inline void event_submit(struct flow_event *event)
{
	__u64 flags = BPF_RB_NO_WAKEUP, now;

	if (bpf_ringbuf_query(&flow_events, BPF_RB_AVAIL_DATA) >
	    EVENT_RING / 4) {
		now = bpf_ktime_get_ns();
		if (now - event_woken > EVENT_WAKE_NS) {
			event_woken = now;
			flags = BPF_RB_FORCE_WAKEUP;
		}
	}
	bpf_ringbuf_submit(event, flags);
}

static __always_inline void event_set_sock(struct flow_event *event,
					   struct sock_info *info, __u64 bits)
{
	event->bits = bits;
	event->process = info->process;
	event->program = info->program;
	event->pid = info->pid;
	event->uid = info->uid;
	event->flags = (info->forced ? EVENT_FORCED : 0) |
		       (is_proxy(info->uid) ? EVENT_PROXY : 0) |
		       (info->device ? EVENT_DEVICE : 0);
	info->watched = 1;
}

static __always_inline void event_set_interface(struct flow_event *event,
						__u32 ifindex)
{
	event->ifindex = ifindex;
	if (bpf_map_lookup_elem(&by_iif, &ifindex))
		event->flags |= EVENT_FROM_LAN;
}

#endif
