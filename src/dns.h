/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Sockets and process of the DNS relay, see dns.c. */
#ifndef DNS_H
#define DNS_H

/* Open the sockets, and start the process. notes: descriptor for reports to the
 * monitor, or -1. release() is called in the process to drop what belongs to
 * the daemon.
 */
void dns_start(int notes, void (*release)(void));

#endif
