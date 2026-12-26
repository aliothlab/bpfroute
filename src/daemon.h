/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DAEMON_H
#define DAEMON_H

#include <stddef.h>
#include <sys/types.h>
#include <time.h>
#include <arpa/inet.h>
#include "conf.h"
#include "log.h"

/* an IPv4 address is kept as an IPv4-mapped IPv6 one */
#define MAPPED htonl(0xffff)

#define PIN_DIR "/sys/fs/bpf/bpfroute"
/* what belongs to the configuration in use alone */
#define CONFIG_DIR PIN_DIR "/config"

#define container_of(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

struct source {
	void (*ready)(struct source *src);
	int fd;
};

void watch(struct source *src);
void unwatch(struct source *src);
time_t now(void);

void watch_init(void);
void wait_for_events(int timeout);

bool is_v4(const struct ip *ip);
bool is_zero(const struct ip *ip);
const char *ip_str(const struct ip *ip);

extern struct conf conf;

/* What a run of this program, of any version, left in the system. */
struct about about(__u32 which);

/* the descriptor of what is pinned under this name */
int pinned(const char *name);

void show_stat(void);
void show_forget(void);
void forget_domains(int host, int lan);
void show_route(char *arg);

#define DNS_NAME 256
#define DNS_NOTE_IPS 6

/* an answer that the relay gave */
struct dns_note {
	struct asker who;
	__u16 qtype;
	__u8 out;
	__u8 rcode;
	__u8 nips;
	__u8 cached;
	__u8 pad[2];
	struct ip ips[DNS_NOTE_IPS];
	char name[DNS_NAME];
};

__u16 dns_start(__u16 before, int socks, int asks, int host_domains,
		int lan_domains, int forgets);
void dns_share_port(void);
bool dns_waiting(void);
void dns_expire(void);
void dns_child_exited(pid_t pid, int status);
void dns_in_child(void (*release)(void));
void dns_notes(int fd);

pid_t monitor_start(const char *config, int seen, void (*release)(void));

#endif
