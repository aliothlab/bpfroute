/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Users and capabilities of the daemon and its child processes. Capabilities
 * are passed as a bit mask.
 */
#ifndef PRIVILEGES_H
#define PRIVILEGES_H

#include <sys/types.h>
#include <linux/capability.h>
#include <linux/types.h>

#define CAP(cap) (1u << (cap))
/* required by privileges_user() */
#define CAPS_USER (CAP(CAP_SETUID) | CAP(CAP_SETGID))

/* Drop all capabilities of the daemon that are only needed by some
 * configurations, except these.
 */
void privileges_keep(__u32 caps);
/* Change to another user, who has only these capabilities, also after
 * execve(2). Exits on failure.
 */
void privileges_user(uid_t uid, __u32 caps);

#endif
