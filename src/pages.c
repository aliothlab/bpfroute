// SPDX-License-Identifier: GPL-2.0-or-later
/* HTTP server for the page and its events, see pages.h. */
#define _GNU_SOURCE
#define pr_fmt(...) "monitor: " __VA_ARGS__
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "address.h"
#include "pages.h"
#include "lib/container_of.h"
#include "lib/log.h"
#include "lib/loop.h"

/* Protects the memory of the monitor from a page that does not read. */
#define OUT_BYTES (12u << 20)
#define PAGES_MAX 16

/* A connection. events: the page receives events. closing: close it once
 * everything is sent.
 */
struct page {
	struct watch watch;
	struct timer timer;
	bool events, closing;
	char in[2048];
	size_t inlen;
	char *out;
	size_t outlen, outcap;
};

static const char monitor_page[] = {
#embed "monitor.html"
};

static void on_slow(struct timer *t);
static struct timers slow = { .ms = 10000, .fire = on_slow };
static struct page pages[PAGES_MAX] = { [0 ... PAGES_MAX -
					 1] = { .watch.fd = -1 } };
static struct watch listening;
static char address[ENDPOINT_TEXT], localhost[32];
static void (*begin)(struct page *p);

static void page_close(struct page *p)
{
	timer_stop(&slow, &p->timer);
	watch_close(&p->watch);
	free(p->out);
	*p = (struct page){ .watch.fd = -1 };
}

/* without an event or a complete request */
static void on_slow(struct timer *t)
{
	page_close(container_of(t, struct page, timer));
}

void page_send(struct page *p, const char *s, size_t n)
{
	if (p->watch.fd < 0)
		return;
	if (p->outlen + n > OUT_BYTES) {
		page_close(p);
		return;
	}
	if (p->outlen + n > p->outcap) {
		p->outcap = (p->outlen + n) * 2;
		if (p->outcap > OUT_BYTES)
			p->outcap = OUT_BYTES;
		p->out = realloc(p->out, p->outcap);
		if (!p->out)
			die("out of memory");
	}
	memcpy(p->out + p->outlen, s, n);
	p->outlen += n;
	watch_set(&p->watch, EPOLLIN | EPOLLOUT);
}

void pages_send(const char *s, size_t n)
{
	int i;

	for (i = 0; i < PAGES_MAX; i++)
		if (pages[i].events)
			page_send(&pages[i], s, n);
}

bool pages_open(void)
{
	int i;

	for (i = 0; i < PAGES_MAX; i++)
		if (pages[i].events)
			return true;
	return false;
}

static void http_reply(struct page *p, const char *status, const char *type,
		       const char *body, size_t n)
{
	static const char policy[] =
		"Content-Security-Policy: default-src 'none'; "
		"script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
		"font-src data:; img-src data:; connect-src 'self'; "
		"base-uri 'none'; form-action 'none'; "
		"frame-ancestors 'none'\r\n"
		"X-Content-Type-Options: nosniff\r\n"
		"Referrer-Policy: no-referrer\r\n";
	char h[640];
	int hl;

	hl = snprintf(h, sizeof(h),
		      "HTTP/1.1 %s\r\n"
		      "Content-Type: %s\r\n"
		      "Content-Length: %zu\r\n"
		      "Cache-Control: no-store\r\n"
		      "Connection: close\r\n"
		      "%s\r\n",
		      status, type, n, policy);
	if (hl < 0 || hl >= (int)sizeof(h)) {
		page_close(p);
		return;
	}
	page_send(p, h, (size_t)hl);
	page_send(p, body, n);
	p->closing = true;
}

static const char *header(const char *request, const char *name)
{
	const char *v = strcasestr(request, name);

	if (!v)
		return NULL;
	v += strlen(name);
	while (*v == ' ')
		v++;
	return v;
}

static bool same_site(const char *request)
{
	const char *site = header(request, "\r\nSec-Fetch-Site:");

	return !site || !strncasecmp(site, "same-origin", 11) ||
	       !strncasecmp(site, "none", 4);
}

/* Protects against DNS rebinding. */
static bool host_allowed(const char *request)
{
	const char *host = header(request, "\r\nHost:");
	size_t len;

	if (!host)
		return false;
	len = strcspn(host, "\r\n");
	return (len == strlen(address) && !strncmp(host, address, len)) ||
	       (len == strlen(localhost) && !strncmp(host, localhost, len));
}

static void send_events(struct page *p)
{
	static const char head[] = "HTTP/1.1 200 OK\r\n"
				   "Content-Type: text/event-stream\r\n"
				   "Cache-Control: no-store\r\n"
				   "Connection: close\r\n\r\n";

	timer_stop(&slow, &p->timer);
	page_send(p, head, sizeof(head) - 1);
	begin(p);
	p->events = p->watch.fd >= 0;
}

static void on_request(struct page *p)
{
	if (!host_allowed(p->in) || !same_site(p->in))
		http_reply(p, "403 Forbidden", "text/plain", "", 0);
	else if (!strncmp(p->in, "GET / ", 6))
		http_reply(p, "200 OK", "text/html; charset=utf-8",
			   monitor_page, sizeof(monitor_page));
	else if (!strncmp(p->in, "GET /events ", 12))
		send_events(p);
	else
		http_reply(p, "404 Not Found", "text/plain", "", 0);
}

/* Returns false if the connection is closed or the request is too long. */
static bool page_read(struct page *p)
{
	size_t room = sizeof(p->in) - 1 - p->inlen;
	ssize_t n = recv(p->watch.fd, p->in + p->inlen, room, 0);

	if (n <= 0)
		return n < 0 && errno == EAGAIN;
	if (p->events || p->closing)
		return true;
	p->inlen += n;
	p->in[p->inlen] = '\0';
	if (strstr(p->in, "\r\n\r\n"))
		on_request(p);
	return p->inlen < sizeof(p->in) - 1;
}

static bool page_write(struct page *p)
{
	ssize_t n = send(p->watch.fd, p->out, p->outlen, MSG_NOSIGNAL);

	if (n < 0)
		return errno == EAGAIN;
	p->outlen -= n;
	memmove(p->out, p->out + n, p->outlen);
	if (p->outlen)
		return true;
	free(p->out);
	p->out = NULL;
	p->outcap = 0;
	watch_set(&p->watch, EPOLLIN);
	return !p->closing;
}

static void on_page(struct watch *w, uint32_t events)
{
	struct page *p = container_of(w, struct page, watch);

	if (events & ~EPOLLOUT && !page_read(p))
		page_close(p);
	else if (p->watch.fd >= 0 && p->outlen && !page_write(p))
		page_close(p);
}

static void on_connection(struct watch *w, uint32_t events)
{
	int fd = accept4(w->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
	struct page *p = pages;

	(void)events;
	if (fd < 0)
		return;
	while (p < &pages[PAGES_MAX] && p->watch.fd >= 0)
		p++;
	if (p == &pages[PAGES_MAX]) {
		close(fd);
		return;
	}
	p->watch = (struct watch){ .fd = fd, .ready = on_page };
	timer_set(&slow, &p->timer);
	if (!watch_set(&p->watch, EPOLLIN))
		page_close(p);
}

void pages_start(const struct ip *ip, __be16 port, void (*fn)(struct page *p))
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = port };
	int fd =
		socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	const int on = 1, off = 0;

	memcpy(&a.sin6_addr, ip, sizeof(a.sin6_addr));
	listening = (struct watch){ .fd = fd, .ready = on_connection };
	if (fd < 0 ||
	    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) ||
	    bind(fd, (struct sockaddr *)&a, sizeof(a)) || listen(fd, 16) ||
	    !watch_set(&listening, EPOLLIN))
		die("%s", strerror(errno));
	begin = fn;
	timers_add(&slow);
	endpoint_text(address, ip, port);
	snprintf(localhost, sizeof(localhost), "localhost:%u", ntohs(port));
}
