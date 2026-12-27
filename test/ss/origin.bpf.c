// SPDX-License-Identifier: GPL-2.0-or-later
/* The other end of src/bpf/origin.h, as short as it can be: takes what is declared
 * and keeps the last ones in a map for the test to read.
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include "../../src/bpf/origin.h"

#define KEPT 256

struct entry {
	__u32 family, protocol;
	struct origin origin;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, KEPT);
	__type(key, __u32);
	__type(value, struct entry);
} entries SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} count SEC(".maps");

SEC("cgroup/setsockopt")
int take(struct bpf_sockopt *ctx)
{
	struct origin *o = ctx->optval;
	__u32 zero = 0, at, *n;
	struct entry *e;

	if (ctx->level != SOL_BPFROUTE)
		return 1;
	if (ctx->optname != BPFROUTE_ORIGIN || ctx->optlen != sizeof(*o) ||
	    (void *)(o + 1) > ctx->optval_end)
		return 0;
	n = bpf_map_lookup_elem(&count, &zero);
	if (!n)
		return 0;
	at = __sync_fetch_and_add(n, 1) % KEPT;
	e = bpf_map_lookup_elem(&entries, &at);
	if (!e || !ctx->sk)
		return 0;
	e->family = ctx->sk->family;
	e->protocol = ctx->sk->protocol;
	__builtin_memcpy(&e->origin, o, sizeof(*o));
	ctx->optlen = -1; /* the kernel itself does not know it */
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
