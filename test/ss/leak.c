// SPDX-License-Identifier: GPL-2.0-or-later
/* Built into shadowsocks-san only: on SIGUSR1 it says whether memory was lost. */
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
