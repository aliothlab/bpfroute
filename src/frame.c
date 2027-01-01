// SPDX-License-Identifier: GPL-2.0-or-later
/* DNS messages over TCP, see frame.h. */
#include <errno.h>
#include <sys/socket.h>
#include "frame.h"

static_assert(offsetof(struct frame, m) ==
	      offsetof(struct frame, length) + sizeof(__u8[2]));

size_t frame_length(const struct frame *f)
{
	return f->length[0] << 8 | f->length[1];
}

void frame_set(struct frame *f, size_t n)
{
	f->length[0] = n >> 8;
	f->length[1] = n;
	f->done = 0;
}

static enum frame_result stopped(ssize_t n)
{
	if (!n)
		errno = ECONNRESET;
	return n && errno == EAGAIN ? FRAME_PARTIAL : FRAME_FAILED;
}

enum frame_result frame_send(int fd, struct frame *f)
{
	const size_t size = sizeof(f->length) + frame_length(f);
	ssize_t n;

	for (; f->done < size; f->done += n) {
		n = send(fd, f->length + f->done, size - f->done,
			 MSG_DONTWAIT | MSG_NOSIGNAL);
		if (n <= 0)
			return stopped(n);
	}
	return FRAME_WHOLE;
}

/* number of bytes known to belong to the message */
static size_t expected(const struct frame *f)
{
	return sizeof(f->length) +
	       (f->done < sizeof(f->length) ? 0 : frame_length(f));
}

enum frame_result frame_receive(int fd, struct frame *f)
{
	ssize_t n;

	for (; f->done < expected(f); f->done += n) {
		n = recv(fd, f->length + f->done, expected(f) - f->done,
			 MSG_DONTWAIT);
		if (n <= 0)
			return stopped(n);
	}
	return FRAME_WHOLE;
}
