/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Maps shared by the programs. Each object file defines all of them; the linker
 * merges the definitions and rejects mismatches.
 *
 * Maps pinned by name are also used by the programs of the previous
 * configuration, which keep running until they are replaced. Their contents
 * must have the same meaning for both. All other maps belong to one
 * configuration.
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

/* number of the last UDP query, see struct dns_query_key */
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

/* Resolved addresses, written only by the daemon. It also chooses the entries
 * to evict, so that one client cannot displace the records of others. domains
 * is derived from records, which are kept when the configuration changes and
 * are not read by the programs.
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

/* names and programs of the records, keyed by string_key() */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, STRINGS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u64);
	__type(value, struct string_part);
} strings __weak SEC(".maps");

/* numbers of the programs in the records */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, DOMAINS_MAX);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct program);
	__type(value, __u64);
} programs __weak SEC(".maps");

/* next number to assign, for the next daemon */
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

/* Incremented by `bpfroute flush`. Entries with a different value are stale. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, __u32);
} flushes __weak SEC(".maps");

/* counters of the daemon, mapped into its memory */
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

/* For a hijacked query of a LAN host, keyed by the redirected addresses: the
 * original destination, used as the source of the response.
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

/* cgroups inside a unit named by unit() */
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

/* all inbounds, including those without conditions */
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

/* interfaces of the outbounds, by index */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, PUBLISHED(struct exit));
} exits __weak SEC(".maps");

/* outbound of each mark */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} exit_marks __weak SEC(".maps");

/* first outbound that uses an interface */
struct {
	__uint(type, BPF_MAP_TYPE_RHASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u8);
} exit_links __weak SEC(".maps");

/* Outbound whose interface has an address, unless another outbound's interface
 * has the same address.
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

/* ports of the inbounds */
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

/* Local address that a LAN host sent a datagram to. The kernel would otherwise
 * reply from the address of the outgoing interface, unless the program
 * specifies one. TCP does not need this.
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

/* class of each /24 within a /16; lpm4_top holds the page of each /16 */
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

/* flows whose connection tracking entry the daemon should delete */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 12);
} moved_flows __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} syns __weak SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 12);
} flow_events __weak SEC(".maps");

#endif
