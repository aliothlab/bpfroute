// SPDX-License-Identifier: GPL-2.0-or-later
#include <arpa/inet.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/address.h"
#include "../../src/parse.h"
#include "../../src/domain.h"
#include "../../src/hosts.h"
#include "../../src/lib/log.h"

/* Replaces the libc function: the users of the child processes may not exist on
 * the build machine.
 */
struct passwd *getpwnam(const char *name)
{
	static struct passwd pw;

	pw.pw_uid = !strcmp(name, SERVER_USER)	? 901 :
		    !strcmp(name, CLIENT_USER)	? 902 :
		    !strcmp(name, MONITOR_USER) ? 903 :
		    !strcmp(name, "nobody")	? 65534 :
						  0;
	return pw.pw_uid || !strcmp(name, "root") ? &pw : NULL;
}

/* Replaces the lookup in /etc/hosts, whose contents are unknown here. */
bool hosts_find(const char *path, const char *name, struct ip *ip)
{
	return !strcmp(path, HOSTS_PATH) && !strcmp(name, "vps-main") &&
	       ip_parse("2001:db8::7", ip);
}

/* The rule for a connection to an address and port, after these names were
 * resolved to the address in the given order.
 */
static const char *rule_of(const struct conf *c, char *names, int port)
{
	char *name, *next = names;
	__u64 bits = 0, stay = 0;
	size_t n;
	int i;

	while ((name = strsep(&next, ","))) {
		bits = domain_bits(c, name);
		stay |= bits & c->must;
	}
	bits |= stay;
	for (n = 0; n < c->nports; n++)
		if (c->ports[n].lo <= port && port <= c->ports[n].hi)
			bits |= c->ports[n].bits;
	for (i = 0; (c->routes[i].match & bits) != c->routes[i].match; i++)
		;
	return c->route_text[i];
}

int main(int argc, char **argv)
{
	static struct conf c;
	int i;

	if (argc < 2)
		return 2;
	log_init("bpfroute", false, LOG_WARNING);
	/* the daemon reads these before parsing the file, regardless of errors
	 * in it
	 */
	printf("ahead %d %d\n", conf_log_level(argv[1]),
	       conf_not_ready_reject(argv[1]));
	conf_read(argv[1], &c);
	printf("log-level %d not-ready %d\n", c.log_level, c.not_ready_reject);
	printf("outbounds %d routes %d dns %d nets %zu domains %zu\n", c.nouts,
	       c.nroutes, c.ndns, c.nnets, c.ndomains);
	for (i = 0; i < c.nouts; i++)
		if (c.outs[i].shadowsocks)
			printf("server %08x%08x%08x%08x port %u %s %s\n",
			       ntohl(c.outs[i].server.ip.a[0]),
			       ntohl(c.outs[i].server.ip.a[1]),
			       ntohl(c.outs[i].server.ip.a[2]),
			       ntohl(c.outs[i].server.ip.a[3]),
			       ntohs(c.outs[i].server.port),
			       c.outs[i].host ? c.outs[i].host : "-",
			       c.outs[i].resolver[0] ? c.outs[i].resolver :
						       "-");
	for (i = 0; i < c.nroutes; i++)
		printf("route %016llx -> %u  %s\n",
		       (unsigned long long)c.routes[i].match, c.routes[i].out,
		       c.route_text[i]);
	for (i = 0; i < c.ndns; i++)
		printf("dns %016llx -> %u\n",
		       (unsigned long long)c.dns[i].match, c.dns[i].out);
	for (i = 0; i < c.njoined; i++)
		printf("joined %016llx -> %016llx\n",
		       (unsigned long long)c.joined[i].need,
		       (unsigned long long)c.joined[i].bit);
	for (i = 2; i + 1 < argc; i += 2)
		printf("rule %s\n", rule_of(&c, argv[i], atoi(argv[i + 1])));
	return 0;
}
