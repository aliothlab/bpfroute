// SPDX-License-Identifier: GPL-2.0-or-later
/* cmd passes its output descriptor to system_server and exits when the command
 * is complete. The output must be a pipe, for the reason described in
 * settings.c. As system_server may never close its end, this waits for cmd to
 * exit instead of the end of the output.
 */
#define pr_fmt(...) "cmd: " __VA_ARGS__
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "cmd.h"
#include "paths.h"
#include "lib/compiler.h"
#include "lib/log.h"

struct said {
	char *text;
	size_t n, size;
};

/* Read the available data. */
static void drain(int fd, struct said *said)
{
	ssize_t n;

	do {
		if (said->n + 1 >= said->size) {
			said->size = said->size ? 2 * said->size : 4096;
			said->text = realloc(said->text, said->size);
			if (!said->text)
				die("out of memory");
		}
		n = read(fd, said->text + said->n, said->size - said->n - 1);
		if (n > 0)
			said->n += n;
	} while (n > 0);
	said->text[said->n] = '\0';
}

static long long now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}

static void __noreturn child(int to, const char *const argv[])
{
	int none = open("/dev/null", O_RDWR | O_CLOEXEC);

	if (none >= 0 && dup2(none, STDIN_FILENO) >= 0 &&
	    dup2(to, STDOUT_FILENO) >= 0 && dup2(none, STDERR_FILENO) >= 0)
		execv(CMD, (char *const *)argv);
	_exit(1);
}

char *cmd_says(const char *const argv[], int within)
{
	const long long end = now_ms() + within;
	struct said said = {};
	int fds[2], left;
	struct pollfd p[2];
	bool over = false;
	pid_t pid;

	if (access(CMD, X_OK) || pipe2(fds, O_CLOEXEC))
		return NULL;
	pid = fork();
	if (!pid)
		child(fds[1], argv);
	close(fds[1]);
	fcntl(fds[0], F_SETFL, O_NONBLOCK);
	p[0] = (struct pollfd){ .fd = fds[0], .events = POLLIN };
	p[1] = (struct pollfd){ .fd = pid < 0 ? -1 :
						syscall(SYS_pidfd_open, pid, 0),
				.events = POLLIN };
	while (!over && p[1].fd >= 0 && (left = end - now_ms()) > 0) {
		if (poll(p, 2, left) < 0 && errno != EINTR)
			break;
		over = p[1].revents;
		drain(fds[0], &said);
		if (p[0].revents & POLLHUP)
			p[0].fd = -1;
	}
	close(fds[0]);
	if (p[1].fd >= 0)
		close(p[1].fd);
	if (pid > 0) {
		kill(pid, SIGKILL);
		while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
			;
	}
	if (!over) {
		free(said.text);
		return NULL;
	}
	return said.text;
}
