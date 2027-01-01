// SPDX-License-Identifier: GPL-2.0-or-later
#include <pwd.h>
#include <string.h>
#include "../../src/conf.h"

/* Replaces the libc function: the users of the child processes may not exist on
 * the build machine.
 */
struct passwd *getpwnam(const char *name)
{
	static struct passwd pw;

	pw.pw_uid = !strcmp(name, SERVER_USER)	? 901 :
		    !strcmp(name, CLIENT_USER)	? 902 :
		    !strcmp(name, MONITOR_USER) ? 903 :
		    !strcmp(name, DNS_USER)	? 904 :
		    !strcmp(name, "nobody")	? 65534 :
						  0;
	return pw.pw_uid || !strcmp(name, "root") ? &pw : NULL;
}
