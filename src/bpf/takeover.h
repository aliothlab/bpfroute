/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef BPF_TAKEOVER_H
#define BPF_TAKEOVER_H

#include "policy.h"

/* What the dns section says of a flow: whether the relay answers it. */
static __noinline bool hijacks(__u64 truth)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.ndns)
			break;
		if ((truth & dns_rules[i].need) == dns_rules[i].need)
			return dns_rules[i].out == DNS_HIJACK;
	}
	return false;
}

#endif
