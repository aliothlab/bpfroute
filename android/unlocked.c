// SPDX-License-Identifier: GPL-2.0-or-later
/* After boot, the files of apps are encrypted until the user has unlocked the
 * phone for the first time. This is indicated by a property. The C library
 * cannot wait for a property together with other events, so a separate process
 * is used. It does not wake the phone.
 */
#define pr_fmt(...) "service: " __VA_ARGS__
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/system_properties.h>
#include "child.h"
#include "service.h"
#include "unlocked.h"
#include "lib/log.h"

bool unlocked(void)
{
	char value[PROP_VALUE_MAX];

	return __system_property_get(UNLOCKED, value) > 0 &&
	       !strcmp(value, "true");
}

static void ended(struct child *c, int status)
{
	(void)c;
	if (status)
		return;
	pr_info("the phone is unlocked, reading the key");
	service_reload();
}

void unlocked_wait(void)
{
	static struct child child = { .exited = ended };
	const char *const argv[] = { "bpfroute", "unlocked", NULL };
	sigset_t none;

	if (unlocked())
		return;
	switch (child_fork(&child)) {
	case -1:
		pr_warn("fork: %s", strerror(errno));
		break;
	case 0:
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		execv("/proc/self/exe", (char *const *)argv);
		die("/proc/self/exe: %s", strerror(errno));
	default:
		break;
	}
}

void unlocked_wait_here(void)
{
	__u32 serial = 0;

	/* wait for a change of any property, as this one may not exist yet */
	while (!unlocked())
		__system_property_wait(NULL, serial, &serial, NULL);
}
