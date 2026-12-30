// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include "conf.h"
#include "expect.h"
#include "lib/log.h"
#include "lib/loop.h"
#include "net.h"

/* maximum number of messages before other events are processed */
#define BATCH 64

static void expect_ready(struct watch *w, uint32_t events);
static struct watch daemon_end = { .fd = -1, .ready = expect_ready };

static void expect_ready(struct watch *w, uint32_t events)
{
	struct expected e;
	int i, j;

	(void)events;
	for (i = 0; i < BATCH; i++) {
		if (recv(w->fd, &e, sizeof(e), MSG_DONTWAIT) != sizeof(e))
			return;
		for (j = 0; j < conf.nclients; j++)
			if (conf.clients[j].port == e.port)
				tcp_expect(&conf.clients[j], &e);
	}
}

/* If the message is lost, the next SYN of the app causes another one. */
void expect_reply(const struct expected *e)
{
	send(daemon_end.fd, e, sizeof(*e), MSG_DONTWAIT | MSG_NOSIGNAL);
}

void expect_init(int fd)
{
	daemon_end.fd = fd;
	if (!watch_set(&daemon_end, EPOLLIN))
		die("-e: %s", strerror(errno));
}
