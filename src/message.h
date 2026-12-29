/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What a DNS message says, RFC 1035 4.1. It comes from the network: whatever it
 * holds, nothing beyond its n bytes is read.
 */
#ifndef MESSAGE_H
#define MESSAGE_H

#include <stddef.h>
#include <linux/types.h>
#include "bpf/abi.h"

#define MESSAGE_HEAD 12

/* The name of the one question, in lower case and without the final dot, and
 * where the question ends, with its type and class right before that; 0 when the
 * message does not ask one question.
 */
size_t message_question(const __u8 *m, size_t n, char name[DNS_NAME]);
/* where the name at this place ends; more than n if it does not */
size_t message_skip_name(const __u8 *m, size_t n, size_t at);
/* The addresses that a good answer holds, at most max. RFC 9460 4.2: one to a
 * question for SVCB or HTTPS has those of the servers it names beside it.
 */
int message_addresses(const __u8 *m, size_t n, struct ip *ips, int max);
/* Turns the query whose question ends there into the answer that it is refused,
 * and returns how long that is.
 */
size_t message_refuse(__u8 *m, size_t end);

#endif
