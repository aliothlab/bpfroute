// SPDX-License-Identifier: GPL-2.0-or-later
/* Users and capabilities, see privileges.h. */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include "privileges.h"
#include "lib/log.h"

/* see bpfroute.service */
#define CAPS_OPTIONAL (CAPS_USER | CAP(CAP_NET_RAW) | CAP(CAP_NET_BIND_SERVICE))

void privileges_keep(__u32 caps)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	struct __user_cap_data_struct now[2];
	const __u32 kept = ~CAPS_OPTIONAL | caps;

	if (syscall(SYS_capget, &head, now))
		die("capget: %s", strerror(errno));
	now[0].effective &= kept;
	now[0].permitted &= kept;
	now[0].inheritable &= kept;
	if (syscall(SYS_capset, &head, now))
		die("capset: %s", strerror(errno));
}

void privileges_user(const char *name, __u32 caps)
{
	struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3,
						 0 };
	struct __user_cap_data_struct own[2] = {
		{ .effective = caps, .permitted = caps, .inheritable = caps }
	};
	const struct passwd *pw = getpwnam(name);
	__u32 cap;

	if (!pw)
		die("unknown user %s", name);
	if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) || setgroups(0, NULL) ||
	    setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
	    setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) ||
	    syscall(SYS_capset, &head, own) ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		die("failed to change user to %s: %s", name, strerror(errno));
	for (cap = 0; cap < 32; cap++)
		if (caps & CAP(cap) &&
		    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0))
			die("capability %u: %s", cap, strerror(errno));
	endpwent();
}
