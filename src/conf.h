/* SPDX-License-Identifier: GPL-2.0-only */
/* The configuration as conf.c read it. */
#ifndef CONF_H
#define CONF_H

#include <stdbool.h>
#include <stddef.h>
#include <net/if.h>
#include <linux/types.h>
#include "bpf/abi.h"

#define CONF_PATH "/etc/bpfroute/bpfroute.conf"
#define DATA_DIR "/var/lib/bpfroute"
#define DNS_MAX 4
#define SET_NAME 32
#define LAN_MAX 16

struct conf_out {
	char name[OUT_NAME];
	bool tproxy;
	bool owned;
	bool used;
	__u16 port;
	__u32 owner;
	int ndns;
	struct endpoint dns[DNS_MAX];
};

struct id_bits {
	__u32 id;
	__u64 bits;
};

struct proc_bits {
	struct proc_name name;
	__u64 bits;
};

struct unit_bits {
	struct unit_name name;
	__u64 bits;
};

struct if_bits {
	char name[IF_NAMESIZE];
	__u64 bits;
};

struct mac_bits {
	struct mac mac;
	__u64 bits;
};

struct net {
	struct ip ip;
	__u8 len;
	bool v4;
};

struct net_bits {
	struct net net;
	__u64 bits;
};

struct port_bits {
	__u16 lo;
	__u16 hi;
	__u64 bits;
};

struct unix_bits {
	struct unix_path path;
	__u64 bits;
};

/* What a rule asks of a name, when that is more than one domain() or when the
 * rule has must: bit holds for a name that meets all of need.
 */
struct joined {
	__u64 need;
	__u64 bit;
};

struct conf {
	bool not_ready_reject;
	bool hijacks;
	__u32 mark_tproxy;
	__u32 mark_direct;
	__u32 mark_hijack;
	__u32 rule_priority;
	__u32 rule_table;
	__u32 dns_cache;
	struct endpoint monitor;
	char geoip[256];
	char (*lans)[IF_NAMESIZE];
	size_t nlans;

	struct conf_out outs[OUT_MAX];
	int nouts;

	struct id_bits *uids;
	size_t nuids;
	struct id_bits *gids;
	size_t ngids;
	struct proc_bits *procs;
	size_t nprocs;
	struct unit_bits *units;
	size_t nunits;
	struct if_bits *ifs;
	size_t nifs;
	struct mac_bits *macs;
	size_t nmacs;
	struct net_bits *nets;
	size_t nnets;
	struct port_bits *ports;
	size_t nports;
	struct unix_bits *unixes;
	size_t nunixes;

	/* The names from their last letter to their first, sorted, so that one
	 * begins as the one before it does. Each is the number of its class, how
	 * many letters it has in common with the one before, and the others.
	 * domain_index has the place of every 16th, which stands whole.
	 */
	char *domains;
	size_t ndomains;
	__u32 *domain_index;
	__u64 domain_class[256];
	int ndomain_classes;
	struct joined joined[MATCH_MAX];
	int njoined;
	/* the conditions that stay with an address */
	__u64 must;
	/* of every line that was read, here and in the lists */
	__u64 digest;

	__u64 tcp_bits;
	__u64 udp_bits;
	__u64 saddr_mask;
	__u64 daddr_mask;

	struct rule routes[RULE_MAX];
	/* as the file has them, for people */
	char *route_text[RULE_MAX];
	int nroutes;
	struct rule dns[RULE_MAX];
	int ndns;
};

bool conf_not_ready_reject(const char *path);
void conf_read(const char *path, struct conf *c);
__u64 conf_domain_bits(const struct conf *c, const char *name);
bool conf_parse_ip(const char *s, struct ip *ip);

#endif
