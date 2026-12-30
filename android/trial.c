// SPDX-License-Identifier: GPL-2.0-or-later
/* Runs two programs of the module as the user of the client, whose traffic is
 * not routed: resolve resolves the server name, and shadowsocks probe sends a
 * request, see probe.c. Only an address and a number are parsed from their
 * output.
 */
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

/* android_filesystem_config.h: group required to use netd */
#define AID_INET 3003
/* Timeout in seconds. netd queries the second resolver of a network after 5
 * seconds, see RES_TIMEOUT in resolv_private.h. Together with probe.c, the
 * maximum is 17 seconds.
 */
#define RESOLVE_WITHIN 8

/* Run a program and return the first line of its output. Returns its exit
 * status, or -1.
 */
static int run(const char *const argv[], const char *input,
	       unsigned int seconds, char *answer, size_t size)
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
		execv(argv[0], (char *const *)argv);
		_exit(127);
	}
	close(in[0]);
	close(out[1]);
	/* fits into the pipe */
	if (pid < 0 || write(in[1], input, strlen(input)) < 0)
		die("%s: %s", argv[0], strerror(errno));
	close(in[1]);
	/* read all output, otherwise the process would be terminated by SIGPIPE
	 */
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
	/* one line per address, with the maximum length of a name */
	char address[INET6_ADDRSTRLEN], input[512], answer[8192];
	const char *const resolve[] = {
		"./resolve", server->host,	   "",
		server->dns, server->dns_resolver, NULL
	};
	const char *const probe[] = { "./shadowsocks", "probe", NULL };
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
		die("probe: exited with status %d", status);
	*ms = atoi(answer);
	return status;
}
