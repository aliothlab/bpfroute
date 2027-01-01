/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS messages over TCP, which are preceded by their length, RFC 1035 4.2.2.
 * The sockets are not blocking.
 */
#ifndef FRAME_H
#define FRAME_H

#include <stddef.h>
#include <linux/types.h>

#define FRAME_MAX 65535

/* done: number of bytes sent or received */
struct frame {
	size_t done;
	__u8 length[2];
	__u8 m[FRAME_MAX];
};

/* FRAME_FAILED: errno is set, to ECONNRESET if the other side has closed the
 * connection.
 */
enum frame_result { FRAME_FAILED, FRAME_PARTIAL, FRAME_WHOLE };

size_t frame_length(const struct frame *f);
/* Set the length of the message in m, and prepare to send it. */
void frame_set(struct frame *f, size_t n);
/* Continue. To receive the next message, set done to 0. */
enum frame_result frame_send(int fd, struct frame *f);
enum frame_result frame_receive(int fd, struct frame *f);

#endif
