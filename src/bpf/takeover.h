/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BPF_TAKEOVER_H
#define BPF_TAKEOVER_H

#include "kernel.h"
#include "config.h"
#include "maps.h"

/* What the dns section says of a flow: whether the relay answers it. */
__weak __noinline bool hijacks(__u64 matched)
{
	__u32 i;

	for (i = 0; i < RULE_MAX; i++) {
		if (i >= cfg.ndns)
			break;
		if ((matched & dns_rules[i].match) == dns_rules[i].match)
			return dns_rules[i].out == DNS_HIJACK;
	}
	return false;
}

#endif
