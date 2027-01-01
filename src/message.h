/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parsing of DNS messages, RFC 1035 4.1. All functions accept untrusted input
 * and never read beyond n bytes.
 */
#ifndef MESSAGE_H
#define MESSAGE_H

#include <stddef.h>
#include <linux/types.h>
#include "bpf/abi.h"

#define MESSAGE_HEAD 12

/* Get the name of the question in lower case, without the trailing dot. Returns
 * the end of the question, which is preceded by the type and class, or 0 if the
 * message does not contain exactly one question.
 */
size_t message_question(const __u8 *m, size_t n, char name[DNS_NAME]);
/* end of the name at this offset, greater than n on error */
size_t message_skip_name(const __u8 *m, size_t n, size_t at);
/* Get up to max addresses from a successful response. Responses to SVCB and
 * HTTPS queries may include the addresses of the target, RFC 9460 4.2.
 */
int message_addresses(const __u8 *m, size_t n, struct ip *ips, int max);
/* Turn a query whose question ends at end into a REFUSED response. Returns its
 * length.
 */
size_t message_refuse(__u8 *m, size_t end);
/* Reduce a response to its question and mark it as truncated. */
size_t message_truncate(__u8 *m, size_t end);

#endif
