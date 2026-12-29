/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What becomes of an answer besides that it is given: see answers.c. */
#ifndef ANSWERS_H
#define ANSWERS_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

#define ANSWER_IPS 64
#define DNS_NOTE_IPS 6

/* what is needed of an answer */
struct answer {
	struct ip ips[ANSWER_IPS];
	int n;
	char name[DNS_NAME];
	__u16 qtype;
	__u8 rcode;
	__u8 out;
	bool cached;
};

/* an answer that the relay gave, for the monitor */
struct dns_note {
	struct ip client;
	struct dns_query_src query;
	__u16 qtype;
	__u8 out;
	__u8 rcode;
	__u8 nips;
	__u8 cached;
	__u8 pad[2];
	struct ip ips[DNS_NOTE_IPS];
	char name[DNS_NAME];
};

void answers_init(void);
/* False if the message does not have one question. out: who answered it. */
bool answer_read(const __u8 *m, size_t n, __u8 out, bool cached,
		 struct answer *a);
/* Before who asked has the answer, its addresses stand for the name asked. The
 * monitor hears of every answer, the refusals too.
 */
void answer_record(const struct ip *client, const struct dns_query_src *query,
		   const struct answer *a);
/* where the monitor hears of each answer; a negative number is nowhere */
void answers_notes(int fd);

#endif
