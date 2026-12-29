/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Processing of DNS responses, see answers.c. */
#ifndef ANSWERS_H
#define ANSWERS_H

#include <stdbool.h>
#include <stddef.h>
#include "bpf/abi.h"

#define ANSWER_IPS 64
#define DNS_NOTE_IPS 6

/* parsed response */
struct answer {
	struct ip ips[ANSWER_IPS];
	int n;
	char name[DNS_NAME];
	__u16 qtype;
	__u8 rcode;
	__u8 out;
	bool cached;
};

/* response reported to the monitor */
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
/* Returns false if the message does not contain exactly one question. out is
 * the outbound whose resolver responded.
 */
bool answer_read(const __u8 *m, size_t n, __u8 out, bool cached,
		 struct answer *a);
/* Record the addresses before the response is sent to the client, and report it
 * to the monitor, including refused queries.
 */
void answer_record(const struct ip *client, const struct dns_query_src *query,
		   const struct answer *a);
/* descriptor for reports to the monitor, negative to disable them */
void answers_notes(int fd);

#endif
