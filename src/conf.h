/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The configuration as parse.c read it. */
#ifndef CONF_H
#define CONF_H

#include <stdbool.h>
#include <stddef.h>
#include <net/if.h>
#include <linux/types.h>
#include "bpf/config.h"
#include "lib/log.h" /* IWYU pragma: keep: for outbound_log() */

#define CONF_DIR "/etc/bpfroute"
#define CONF_PATH CONF_DIR "/bpfroute.conf"
#define DATA_DIR "/var/lib/bpfroute"
/* of the children: see systemd/bpfroute.sysusers */
#define MONITOR_USER "bpfroute-monitor"
#define SERVER_USER "bpfroute-server"
#define CLIENT_USER "bpfroute-client"
/* 32 bytes in base64 */
#define KEY_TEXT 44
#define DNS_MAX 4
#define SET_NAME 32
#define LAN_MAX 16
#define LISTEN_MAX 8

/* key: the path of the file. An outbound of type shadowsocks is an outbound whose
 * proxy is this program's own. host: the name of its server, if that is not an
 * address; what it stands for can change while the daemon runs. server: zeros if
 * only the client can find it out. resolver: the outbound whose dns it asks then,
 * and through which, or empty. url: who is asked in the place of dns, by a program
 * of the platform; only for a server_resolver. resolver is then for the name in it.
 */
struct conf_out {
	char name[OUT_NAME];
	bool tproxy;
	bool shadowsocks;
	bool owned;
	bool used;
	__u16 port;
	__u32 owner;
	/* the interface it leaves by, and what makes the kernel choose that */
	char oifname[IF_NAMESIZE];
	__u32 mark;
	__u32 table;
	struct endpoint server;
	char *host;
	char resolver[OUT_NAME];
	char *key;
	int ndns;
	struct endpoint dns[DNS_MAX];
	char *url;
	/* a query goes to the resolver that it was sent to */
	bool original;
};

/* Listens on every address if it has none. 0.0.0.0 is every one of IPv4 and ::
 * every one of IPv6.
 */
struct conf_in {
	struct inbound_name name;
	__u16 port;
	int naddrs;
	struct ip addrs[LISTEN_MAX];
	char *key;
	__u64 bits;
};

struct id_bits {
	__u32 id;
	__u64 bits;
};

/* the users from this one to that */
struct range_bits {
	__u32 from;
	__u32 to;
	__u64 bits;
};

/* user: of the numbers that Android gives to people, or -1 for all of them */
struct app_bits {
	char *name;
	int user;
	__u64 bits;
};

/* Apps that a file names, a line each: it may change while the configuration is in
 * use.
 */
struct app_set {
	char *name;
	char *file;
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
	int log_level;
	bool hijacks;
	__u32 mark_tproxy;
	__u32 mark_direct;
	__u32 mark_hijack;
	__u32 rule_priority;
	__u32 rule_table;
	__u32 dns_cache;
	struct endpoint monitor;
	__u32 monitor_uid;
	char geoip[256];
	/* these, and the names of ifs, may end in a * */
	char (*lans)[IF_NAMESIZE];
	size_t nlans;
	char (*uplinks)[IF_NAMESIZE];
	size_t nuplinks;

	struct conf_out outs[OUT_MAX];
	bool key_missing; /* of one of them, and it may come */
	int nouts;
	struct conf_in *ins;
	size_t nins;
	/* who runs the servers and the clients, if there are any */
	__u32 server_uid;
	__u32 client_uid;
	/* whether a client asks for the address of its server */
	bool resolves;

	struct id_bits *uids;
	size_t nuids;
	struct id_bits *gids;
	size_t ngids;
	struct range_bits *ranges;
	size_t nranges;
	struct app_bits *apps;
	size_t napps;
	struct app_set *app_sets;
	size_t napp_sets;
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
	__u64 essential; /* the bit of system(essential) */
	__u64 private_dns; /* the bit of private-dns(automatic) */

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
	__u64 stun_bits;
	__u64 saddr_mask;
	__u64 daddr_mask;

	struct rule routes[RULE_MAX];
	/* as the file has them, for people */
	char *route_text[RULE_MAX];
	int nroutes;
	struct rule dns[RULE_MAX];
	int ndns;
};

/* The one in use, which nobody changes: whoever reads it points here once it is
 * read. What is yet to be done to it until the kernel has it is done by those
 * who are given it as an argument, see load.h.
 */
extern const struct conf *conf;

/* A line about an outbound, like netdev_info() in the kernel. */
#define outbound_log(level, name, ...) \
	log_object(level, pr_fmt("outbound "), name, __VA_ARGS__)

/* Whether a name that lan or iifname() has stands for this interface. Between
 * two such names: whether the first stands for all that the other one does.
 */
bool conf_ifname_matches(const char *pattern, const char *ifname);
bool conf_in_lan(const struct conf *c, const char *ifname);
/* the conditions iifname() that an interface of this name meets */
__u64 conf_ifname_bits(const struct conf *c, const char *ifname);
/* NULL, or a negative number, if there is none of this name */
struct conf_in *conf_find_in(const struct conf *c, const char *name);
int conf_find_out(const struct conf *c, const char *name);
/* The outbound of the first rule of route that these conditions meet, as the
 * programs choose it.
 */
__u8 conf_route(const struct conf *c, __u64 bits);
/* The digest goes over this text as well. */
void conf_note_text(struct conf *c, const char *s, size_t n);

#endif
