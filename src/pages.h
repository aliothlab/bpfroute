/* SPDX-License-Identifier: GPL-2.0-or-later */
/* HTTP server for the page and its events, as described in doc/monitor.md. */
#ifndef PAGES_H
#define PAGES_H

#include <stdbool.h>
#include <stddef.h>
#include <linux/types.h>

struct ip;
/* a browser that is connected */
struct page;

/* fn sends the previous events to a page that was just opened. */
void pages_start(const struct ip *ip, __be16 port, void (*fn)(struct page *p));
/* whether any page receives events */
bool pages_open(void);
/* Does nothing if the page has been closed. */
void page_send(struct page *p, const char *s, size_t n);
/* Send to all pages that receive events. */
void pages_send(const char *s, size_t n);

#endif
