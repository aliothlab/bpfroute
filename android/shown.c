// SPDX-License-Identifier: GPL-2.0-or-later
/* override.description, in what KernelSU keeps of a module until the phone starts
 * again: module-config.md of its guide.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "paths.h"
#include "shown.h"
#include "lib/log.h"

#define SWITCH " 开关只表示模块已启用；停止或启动用“操作”。"

static const char *const texts[] = {
	[SHOWN_STARTING] =
		"○ 正在启动。一直这样就是配置有错，用 bpfroute check 看是哪一行。" SWITCH,
	[SHOWN_ON] = "● 正在运行。" SWITCH,
	[SHOWN_HOLD] = "◐ 仅拦截：走代理的应用不能联网，其余照常。" SWITCH,
	[SHOWN_NO_KEY] =
		"◐ 正在运行，但密钥现在读不到，走代理的应用不能联网。" SWITCH,
	[SHOWN_OFF] = "○ 已停止，所有应用直连。" SWITCH,
};

/* Seconds that it may take, and those who call wait for it: it is one file. */
#define WITHIN 5

void shown_set(enum shown what)
{
	char *argv[] = { (char *)"ksud",      (char *)"module",
			 (char *)"config",    (char *)"set",
			 (char *)"--temp",    (char *)"override.description",
			 (char *)texts[what], NULL };
	int status = 0, none;
	sigset_t unblocked;
	pid_t pid;

	if (access(KSUD, X_OK))
		return;
	pid = fork();
	if (!pid) {
		sigemptyset(&unblocked);
		sigprocmask(SIG_SETMASK, &unblocked, NULL);
		none = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (none < 0 || dup2(none, STDIN_FILENO) < 0 ||
		    dup2(none, STDOUT_FILENO) < 0 ||
		    dup2(none, STDERR_FILENO) < 0 ||
		    setenv("KSU_MODULE", MODULE_ID, 1))
			_exit(1);
		alarm(WITHIN);
		execv(KSUD, argv);
		_exit(1);
	}
	while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (pid < 0 || status)
		pr_warn("KernelSU does not show the state: %s",
			pid < 0 ? strerror(errno) :
				  "ksud module config failed");
}
