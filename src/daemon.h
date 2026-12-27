/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the files of the daemon offer each other. */
#ifndef DAEMON_H
#define DAEMON_H

#include <stddef.h>
#include <sys/types.h>
#include <time.h>
#include <arpa/inet.h>
#include "conf.h"
#include "lib/log.h"

/* an IPv4 address is kept as an IPv4-mapped IPv6 one */
#define MAPPED htonl(0xffff)

#define RUN_DIR "/run/bpfroute"
/* leads to where the daemon that runs pins what it has in the kernel */
#define PIN_DIR RUN_DIR "/bpf"
/* what belongs to the configuration in use alone */
#define CONFIG_DIR PIN_DIR "/config"
#define CGROUP "/sys/fs/cgroup"

#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

struct source {
	void (*ready)(struct source *src);
	int fd;
};

void loop_add(struct source *src);
void loop_del(struct source *src);
time_t now(void);

void loop_init(void);
void loop_wait(int timeout);

bool is_v4(const struct ip *ip);
bool is_zero(const struct ip *ip);
const char *ip_str(const struct ip *ip);
/* what the number of a device stands for, see abi.h */
const char *device_str(__u64 number);

/* The file that this process runs, as the programs in the kernel name it. It is
 * known by that name from the first call on, even if it is replaced.
 */
const char *own_proc(void);

extern struct conf conf;

/* the descriptor of what is pinned under this name */
int pin_open(const char *name);

void show_stat(void);
void show_flush(void);
void show_route(char *arg);

/* not of this host: from a LAN host, or a device that came through an inbound */
static inline bool from_device(const struct dns_query_src *query)
{
	return query->ifindex || query->device;
}

#define DNS_NOTE_IPS 6

/* an answer that the relay gave */
struct dns_note {
	struct ip client;
	struct dns_query_src query;
	__u16 qtype;
	__u8 out;
	__u8 rcode;
	__u8 nips;
	__u8 cached;
	__u8 pad[2];
	struct ip ips[DNS_NOTE_IPS];
	char name[DNS_NAME];
};

__u16 dns_start(__u16 before, int sock_info, int dns_query_src, int flushes);
void dns_share_port(void);
bool dns_waiting(void);
void dns_expire(void);
void dns_child_exited(pid_t pid, int status);
void dns_in_child(void (*release)(void));
void dns_notes(int fd);

/* the two processes beside this one, see shadowsocks.c */
void shadowsocks_init(void);
void shadowsocks_run(void);
bool shadowsocks_waiting(void);
bool shadowsocks_exited(pid_t pid, int status);

pid_t monitor_start(int seen, void (*release)(void));

#endif
