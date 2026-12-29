// SPDX-License-Identifier: GPL-2.0-or-later
/* Two programs of this module do it, as the user of the client, whose packets
 * are not judged: resolve asks the network for the address, and probe.c makes
 * one connection. What comes from outside is not read here but for an address
 * and a number.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "trial: " __VA_ARGS__
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include "address.h"
#include "local.h"
#include "managed.h"
#include "trial.h"
#include "value.h"
#include "lib/log.h"

/* android_filesystem_config.h: who may ask netd */
#define AID_INET 3003
/* seconds: netd asks the second resolver of a network 5 after the first,
 * RES_TIMEOUT of resolv_private.h. With what probe.c takes, 17 is the most.
 */
#define RESOLVE_WITHIN 8

/* The first line of its answer. Returns its status,
 * or -1.
 */
static int run(char *const argv[], const char *input, unsigned int seconds,
	       char *answer, size_t size)
{
	const __u32 uid = user_id(CLIENT_USER);
	const gid_t inet = AID_INET;
	int in[2], out[2], status;
	size_t len = 0;
	ssize_t n;
	pid_t pid;

	if (pipe2(in, O_CLOEXEC) || pipe2(out, O_CLOEXEC))
		die("pipe: %s", strerror(errno));
	pid = fork();
	if (!pid) {
		alarm(seconds);
		if (dup2(in[0], STDIN_FILENO) < 0 ||
		    dup2(out[1], STDOUT_FILENO) < 0 || setgroups(1, &inet) ||
		    setresgid(uid, uid, uid) || setresuid(uid, uid, uid) ||
		    prctl(PR_SET_PDEATHSIG, SIGKILL))
			_exit(127);
		execv(argv[0], argv);
		_exit(127);
	}
	close(in[0]);
	close(out[1]);
	/* a pipe holds it all */
	if (pid < 0 || write(in[1], input, strlen(input)) < 0)
		die("%s: %s", argv[0], strerror(errno));
	close(in[1]);
	/* all of it: who writes to a pipe that nobody reads ends */
	while ((n = read(out[0], answer + len, size - 1 - len)) > 0)
		len += n;
	answer[len] = '\0';
	answer[strcspn(answer, "\n")] = '\0';
	close(out[0]);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

enum trial trial(const struct server *server, const char *key, int *ms,
		 char reason[REASON_MAX])
{
	/* a line for each address, as long as a name can be */
	char address[INET6_ADDRSTRLEN], input[512], answer[8192];
	char *resolve[] = {
		(char *)"./resolve", (char *)server->host,	   (char *)"",
		(char *)server->dns, (char *)server->dns_resolver, NULL
	};
	char *probe[] = { (char *)"./shadowsocks", (char *)"probe", NULL };
	struct ip ip;
	int status;

	local_allow(user_id(CLIENT_USER));
	*reason = '\0';
	if (!ip_parse(server->host, &ip)) {
		status = run(resolve, "", RESOLVE_WITHIN, answer,
			     sizeof(answer));
		if (status)
			names_reason(answer, reason);
		answer[strcspn(answer, " ")] = '\0';
		if (status || !ip_parse(answer, &ip))
			return TRIAL_UNRESOLVED;
	}
	snprintf(address, sizeof(address), "%s", ip_str(&ip));
	snprintf(input, sizeof(input), "%s %s %s\n", address, server->port,
		 key);
	status = run(probe, input, 0, answer, sizeof(answer));
	explicit_bzero(input, sizeof(input));
	if (status < TRIAL_OK || status > TRIAL_SILENT)
		die("probe: ended with %d", status);
	*ms = atoi(answer);
	return status;
}
