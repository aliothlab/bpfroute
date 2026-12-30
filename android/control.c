// SPDX-License-Identifier: GPL-2.0-or-later
/* Requests through a Unix socket in a directory that is only accessible by
 * root. Each request and response is a single message. The response is "ok" or
 * an error message.
 */
#define pr_fmt(...) "control: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "apps.h"
#include "control.h"
#include "doubt.h"
#include "service.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

#define APPS "apps"
#define DOUBT "doubt"
#define TIMEOUT 10

static const struct sockaddr_un address = { .sun_family = AF_UNIX,
					    .sun_path = RUN_DIR "/control" };

struct asking {
	struct watch w;
	struct garbage garbage;
};

static void on_request(struct watch *w, uint32_t events)
{
	struct asking *a = container_of(w, struct asking, w);
	const char *answer = "unknown request";
	char request[32];
	ssize_t n = recv(w->fd, request, sizeof(request) - 1, 0);

	(void)events;
	if (n > 0) {
		request[n] = '\0';
		if (!strcmp(request, APPS))
			answer = apps_changed() ? "ok" :
						  "failed to read the lists";
		if (!strcmp(request, DOUBT)) {
			server_try();
			answer = "ok";
		}
		if (send(w->fd, answer, strlen(answer), 0) < 0)
			pr_debug("%s", strerror(errno));
	}
	watch_close(w);
	loop_free(&a->garbage, a);
}

static void on_asking(struct watch *w, uint32_t events)
{
	struct asking *a;
	int fd;

	(void)events;
	fd = accept4(w->fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (fd < 0)
		return;
	a = calloc(1, sizeof(*a));
	if (!a)
		die("out of memory");
	a->w = (struct watch){ .fd = fd, .ready = on_request };
	if (!watch_set(&a->w, EPOLLIN)) {
		watch_close(&a->w);
		loop_free(&a->garbage, a);
	}
}

void control_start(void)
{
	static struct watch asking = { .ready = on_asking };

	/* left by a previous daemon */
	unlink(address.sun_path);
	asking.fd = socket(AF_UNIX,
			   SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (asking.fd < 0 ||
	    bind(asking.fd, (const void *)&address, sizeof(address)) ||
	    listen(asking.fd, 16) || !watch_set(&asking, EPOLLIN))
		die("%s: %s", address.sun_path, strerror(errno));
}

/* Returns the length of the response, or 0 if the daemon has exited or is not
 * ready yet.
 */
static size_t ask(const char *request, char *answer, size_t size)
{
	struct timeval most = { .tv_sec = TIMEOUT };
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	ssize_t n = -1;

	if (fd < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof(most)))
		die("%s", strerror(errno));
	if (!connect(fd, (const void *)&address, sizeof(address)) &&
	    send(fd, request, strlen(request), MSG_NOSIGNAL) > 0)
		n = recv(fd, answer, size - 1, 0);
	close(fd);
	n = n < 0 ? 0 : n;
	answer[n] = '\0';
	return n;
}

bool control_apps_changed(void)
{
	const struct timespec pause = { .tv_nsec = 100000000 };
	time_t end = time(NULL) + TIMEOUT;
	char answer[128];

	/* a daemon that is starting may already have read the old lists */
	while (!ask(APPS, answer, sizeof(answer))) {
		if (!service_pid())
			return false;
		if (time(NULL) >= end)
			die("no response from the daemon: " LOG_FILE);
		nanosleep(&pause, NULL);
	}
	if (strcmp(answer, "ok"))
		die("%s: " LOG_FILE, answer);
	return true;
}

void control_doubt(void)
{
	char answer[128];

	ask(DOUBT, answer, sizeof(answer));
}
