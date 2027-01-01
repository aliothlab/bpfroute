/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Events shown by the pages, as described in doc/monitor.md. */
#ifndef HISTORY_H
#define HISTORY_H

#include <stdbool.h>
#include "answers.h"
#include "bpf/abi.h"

struct page;
/* an event that has been shown */
struct event;

enum shown_type { SHOWN_BEGIN, SHOWN_END, SHOWN_QUERY };
enum direction { DIR_OUT, DIR_IN, DIR_LAN };

enum shown_text {
	TEXT_PROC,
	TEXT_UNIT,
	TEXT_IF,
	TEXT_INBOUND,
	TEXT_MACHINE,
	TEXT_NAME,
	TEXTS,
};

/* What is known of a flow or query. dst: the destination of a flow, or the
 * addresses in the response to a query.
 */
struct facts {
	struct ip src;
	__u64 device;
	__u32 pid;
	__be16 sport, dport;
	__u8 dir, out, ndst;
	/* EVENT_* in bpf/event.h */
	__u16 flags;
	/* of a flow */
	__u16 rule;
	__u8 proto;
	bool resolver;
	/* of a query */
	__u16 qtype;
	__u8 rcode;
	bool cached;
};

/* texts: NULL or empty if unknown */
struct shown {
	struct facts facts;
	struct ip dst[DNS_NOTE_IPS];
	const char *texts[TEXTS];
};

/* Show an event on the open pages and keep it for those opened later. The caller
 * becomes a user of it.
 */
struct event *event_show(enum shown_type type, __u32 id, const struct shown *s);
void event_show_end(__u32 id);
/* Show an event again, with a new number. */
struct event *event_show_again(const struct event *e, __u32 id);
void event_put(struct event *e);
__u32 event_id(const struct event *e);

/* Whether history_send() includes the event. */
bool event_in_history(const struct event *e);
void event_send(struct page *p, const struct event *e);
void history_send(struct page *p);

double time_of_day(void);

#endif
