// SPDX-License-Identifier: GPL-2.0-or-later
/* override.description, in what KernelSU keeps of a module until the phone starts
 * again: module-config.md of its guide. The words are those of the app's design, see
 * develop.md.
 */
#define _GNU_SOURCE
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/wait.h>
#include "language.h"
#include "paths.h"
#include "shown.h"
#include "lib/compiler.h"
#include "lib/log.h"

/* Which of texts there is now. Held while that is changed, so that the last one who
 * wants to is the last one who does.
 */
#define SHOWN RUN_DIR "/shown"

struct now {
	unsigned char what, language;
};

static const char *const texts[][2] = {
	[SHOWN_STARTING] = { "Turning on…", "正在开启…" },
	[SHOWN_ON] = { "On · Routes connections by app, domain, and address in the kernel",
		       "已开启 · 在系统内核中按应用、域名和地址分流" },
	[SHOWN_HOLD] = { "Internet access is paused for proxied apps",
			 "使用代理的应用已暂停联网" },
	[SHOWN_NO_KEY] = { "On · Can’t read the server password, so proxied apps can’t access the internet",
			   "已开启 · 无法读取服务器密码，使用代理的应用无法访问互联网" },
	[SHOWN_OFF] = { "Off · All apps are connecting directly",
			"已关闭 · 所有应用均为直接连接" },
};

/* Seconds that it may take, and those who call wait for it. */
#define WITHIN 5

/* what: NULL for what there is */
static void __noreturn put(const enum shown *what)
{
	char *argv[] = { "ksud", "module", "config",
			 "set",	 "--temp", "override.description",
			 NULL,	 NULL };
	/* ksud keeps it open, and with that the lock */
	int fd = open(SHOWN, O_RDWR | O_CREAT, 0600);
	struct now was, now;
	bool any;

	if (fd < 0 || flock(fd, LOCK_EX))
		_exit(1);
	any = pread(fd, &was, sizeof(was), 0) == sizeof(was) &&
	      was.what < ARRAY_SIZE(texts);
	now.language = language_now();
	now.what = what ? *what : was.what;
	if (!what && (!any || now.language == was.language))
		_exit(0);
	if (pwrite(fd, &now, sizeof(now), 0) != sizeof(now))
		_exit(1);
	argv[6] = (char *)texts[now.what][now.language];
	execv(KSUD, argv);
	_exit(1);
}

static void change(const enum shown *what)
{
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
		put(what);
	}
	while (pid > 0 && waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (pid < 0 || status)
		pr_warn("KernelSU does not show the state: %s",
			pid < 0 ? strerror(errno) :
				  "ksud module config failed");
}

void shown_set(enum shown what)
{
	change(&what);
}

void shown_language(void)
{
	change(NULL);
}
