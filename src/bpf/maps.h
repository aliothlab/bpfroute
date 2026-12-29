/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the programs share. Every file that is linked into the object defines
 * the maps; the linker keeps one of each and refuses two that differ.
 *
 * What is pinned by name is shared with the programs of the configuration
 * before, which go on running until each is exchanged: what stands in it means
 * the same to both. Everything else belongs to one configuration.
 */
#ifndef BPF_MAPS_H
#define BPF_MAPS_H

#include "kernel.h"
#include "abi.h"
#include "config.h"
#include "stats.h"

extern struct config cfg;
extern struct rule routes[RULE_MAX];
extern struct rule dns_rules[RULE_MAX];
extern __u64 class_bits[256];
extern __u16 lpm4_top[1 << 16];
extern __u64 full_told;
extern __u32 wanted;

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, int);
	__type(value, struct sock_info);
} sock_info __weak SEC(".maps");

/* the number of the last query over UDP, see struct dns_query_key */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u32);
} last_query __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct flow_key);
	__type(value, struct flow);
} host_flows __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct flow_key);
	__type(value, struct flow);
} lan_flows __weak SEC(".maps");

/* What was answered to whom. The daemon alone writes these, and it decides what
 * makes room when they are full, so that nobody pushes out what others rely on.
 * The records are what it works the domains out from: they stay when the
 * configuration changes, and the programs do not read them.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, DOMAINS_MAX);
	__type(key, struct domain_key);
	__type(value, PUBLISHED(struct known_domain));
} domains __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, DOMAINS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, PUBLISHED(struct record));
} records __weak SEC(".maps");

/* the names and the programs in the records, by string_key() */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, STRINGS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u64);
	__type(value, struct string_part);
} strings __weak SEC(".maps");

/* the numbers of the programs in the records */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, DOMAINS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct program);
	__type(value, __u64);
} programs __weak SEC(".maps");

/* where the next daemon goes on numbering */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u64);
} numbered __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__type(key, struct dns_query_key);
	__type(value, struct dns_query_src);
} dns_query_src __weak SEC(".maps");

/* Counted up by `bpfroute flush`. What was recorded or kept at another count is
 * from before.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u32);
} flushes __weak SEC(".maps");

/* the daemon's own counters, which it maps into its memory */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, STAT_SLOTS);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u64);
} relay_stats __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__uint(max_entries, OUT_MAX * 2);
	__type(key, __u32);
	__type(value, __u64);
} proxy_socks __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OUT_MAX);
	__type(key, __u32);
	__type(value, char[OUT_NAME]);
} outbound_names __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct redirect_key);
	__type(value, struct redirect);
} tcp_redirects __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__type(key, struct frag_key);
	__type(value, struct verdict);
} frag_verdicts __weak SEC(".maps");

/* a LAN host's hijacked query as it looks after the redirection: where its
 * answers must seem to come from
 */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct flow_key);
	__type(value, struct flow);
} dns_nat __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} by_uid __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} by_gid __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct proc_name);
	__type(value, __u64);
} by_proc __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct unit_name);
	__type(value, __u64);
} by_unit __weak SEC(".maps");

/* every cgroup with a unit that unit() names on its path */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u64);
	__type(value, __u64);
} by_cgroup __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} by_iif __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct mac);
	__type(value, __u64);
} by_mac __weak SEC(".maps");

/* every inbound, with conditions or without */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct inbound_name);
	__type(value, __u64);
} by_inbound __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u16);
	__type(value, __u64);
} by_port __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct unix_path);
	__type(value, __u64);
} by_unix __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} proxy_uids __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, OUT_MAX);
	__type(key, __u32);
	__type(value, struct outbound);
} outbounds __weak SEC(".maps");

/* the interfaces that outbounds leave by, by their places; none if none does */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, PUBLISHED(struct exit));
} exits __weak SEC(".maps");

/* the outbound that a mark stands for */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} exit_marks __weak SEC(".maps");

/* the first outbound that leaves by an interface */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} exit_links __weak SEC(".maps");

/* the outbound that leaves by the interface with an address, if no other
 * interface of one has it as well
 */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct ip);
	__type(value, __u8);
} exit_addrs __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, OUT_MAX);
	__type(key, __u16);
	__type(value, __u8);
} proxy_ports __weak SEC(".maps");

/* what the inbounds listen on */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u16);
	__type(value, __u8);
} server_ports __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, ADDRS_MAX);
	__type(key, struct ip);
	__type(value, __u8);
} local_addrs __weak SEC(".maps");

/* The address of this host a LAN host sent a datagram to. The kernel answers a
 * TCP connection from there by itself; for a datagram it takes the address of
 * the interface the answer leaves by, unless the sender names one.
 */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, NOTED_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct udp_local_key);
	__type(value, struct udp_local_addr);
} udp_local_addrs __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u32);
} uplinks __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, PUBLISHED(struct dev_addrs));
} dev_addrs __weak SEC(".maps");

/* the class of every /24 of a /16; lpm4_top says which page a /16 has */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct lpm4_page);
} lpm4_pages __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct lpm4);
	__type(value, __u64);
} lpm4 __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, struct lpm6);
	__type(value, __u64);
} lpm6 __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 12);
} wakeups __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 12);
} flow_events __weak SEC(".maps");

#endif
