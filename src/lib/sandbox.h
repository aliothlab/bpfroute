/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Restrictions that a process applies to itself before it reads untrusted data.
 * All functions exit on failure.
 */
#ifndef SANDBOX_H
#define SANDBOX_H

#include <stddef.h>
#include <linux/errno.h>
#include <linux/landlock.h>
#include <linux/types.h>

/* Allowed access to a file or directory, LANDLOCK_ACCESS_FS_*. */
struct sandbox_path {
	const char *path;
	__u64 access;
};

/* Prevent this process from gaining privileges with execve(2). Required by the
 * functions below.
 */
void sandbox_no_new_privs(void);
/* Deny access to all files except these, to abstract UNIX sockets and processes
 * outside, and the types of network access in net, LANDLOCK_ACCESS_NET_*. Paths
 * that do not exist are ignored.
 */
void sandbox_files(const struct sandbox_path *paths, size_t n, __u64 net);
void sandbox_no_capabilities(void);

/* Other system calls fail as if not implemented, which libraries can handle. */
#define NOT_ON_LIST ENOSYS
#define SANDBOX_CALLS 64

/* Only allow these system calls, at most SANDBOX_CALLS, and socket() only for
 * AF_INET6, which also covers IPv4.
 */
void sandbox_calls(const int *calls, size_t n);

#endif
