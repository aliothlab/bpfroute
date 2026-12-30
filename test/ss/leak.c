// SPDX-License-Identifier: GPL-2.0-or-later
/* Only in shadowsocks-san: report memory leaks on SIGUSR1. */
#include <signal.h>
#include <unistd.h>
#include <sanitizer/lsan_interface.h>

static void look(int signal)
{
	(void)signal;
	if (!__lsan_do_recoverable_leak_check())
		(void)!write(STDERR_FILENO, "no leak\n", 8);
}

static void __attribute__((constructor)) leak_init(void)
{
	signal(SIGUSR1, look);
}
