/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Parsed configuration, see parse.c. */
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
/* users of the child processes, created by systemd/bpfroute.sysusers */
#define MONITOR_USER "bpfroute-monitor"
#define SERVER_USER "bpfroute-server"
#define CLIENT_USER "bpfroute-client"
/* length of a 32-byte key in Base64 */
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
	/* interface of the outbound, and the mark and table that select it */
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

/* An inbound. Without addresses it listens on all of them. 0.0.0.0 covers all
 * IPv4 addresses and :: all IPv6 addresses.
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

/* Combined domain conditions of a rule that has several domain() or must. bit
 * is set for a name that matches all conditions in need.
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
	/* these and the names in ifs may end with * */
	char (*lans)[IF_NAMESIZE];
	size_t nlans;
	char (*uplinks)[IF_NAMESIZE];
	size_t nuplinks;

	struct conf_out outs[OUT_MAX];
	bool key_missing; /* of one of them, and it may come */
	int nouts;
	struct conf_in *ins;
	size_t nins;
	/* users of the servers and clients, 0 if there are none */
	__u32 server_uid;
	__u32 client_uid;
	/* whether a client has to resolve the name of its server */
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

	/* Domain names, reversed and sorted, so that common suffixes become
	 * common prefixes. Each entry consists of its class, the length of the
	 * prefix shared with the previous entry, and the remaining characters.
	 * domain_index holds the offset of every 16th entry, which is stored in
	 * full.
	 */
	char *domains;
	size_t ndomains;
	__u32 *domain_index;
	__u64 domain_class[256];
	int ndomain_classes;
	struct joined joined[MATCH_MAX];
	int njoined;
	/* conditions that belong to rules with must */
	__u64 must;
	/* hash of all configuration lines and list files */
	__u64 digest;

	__u64 tcp_bits;
	__u64 udp_bits;
	__u64 stun_bits;
	__u64 saddr_mask;
	__u64 daddr_mask;

	struct rule routes[RULE_MAX];
	/* original text of the rules, for display */
	char *route_text[RULE_MAX];
	int nroutes;
	struct rule dns[RULE_MAX];
	int ndns;
};

/* Current configuration, set after parsing and read-only from then on. The
 * functions that modify it before it is loaded take it as an argument, see
 * load.h.
 */
extern const struct conf *conf;

/* Log a message about an outbound, like netdev_info() in the kernel. */
#define outbound_log(level, name, ...) \
	log_object(level, pr_fmt("outbound "), name, __VA_ARGS__)

/* Whether an interface name matches a pattern of lan or iifname(). If ifname is
 * itself a pattern, whether pattern covers it completely.
 */
bool conf_ifname_matches(const char *pattern, const char *ifname);
bool conf_in_lan(const struct conf *c, const char *ifname);
/* iifname() conditions that match an interface name */
__u64 conf_ifname_bits(const struct conf *c, const char *ifname);
/* returns NULL or a negative number if not found */
struct conf_in *conf_find_in(const struct conf *c, const char *name);
int conf_find_out(const struct conf *c, const char *name);
/* Outbound of the first matching rule of route, as selected by the programs. */
__u8 conf_route(const struct conf *c, __u64 bits);
/* Add a text to the digest. */
void conf_note_text(struct conf *c, const char *s, size_t n);

#endif
