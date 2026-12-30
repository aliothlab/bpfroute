/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Service process: starts and restarts the daemon, writes the log and cleans up
 * on stop. See service.c.
 */
#ifndef SERVICE_H
#define SERVICE_H

#include <stdbool.h>
#include <sys/types.h>

#define LOG_FILE RUN_DIR "/bpfroute.log"
#define LOG_OLD LOG_FILE ".old"

/* Run the service in the current process. background: started by init, with the
 * log in LOG_FILE. If it is terminated, the daemon keeps running. In the
 * foreground, everything is reverted when it exits.
 */
void service_run(const char *config, bool background);
/* Start the service through init with the default configuration. Returns false
 * if init has not started it before the timeout, although it will keep trying,
 * or if it was stopped in the meantime.
 */
bool service_start(void);
/* Restart the service through init, and replace the daemon with the current
 * version of the module. The previous programs stay attached until they are
 * replaced. Returns false as above.
 */
bool service_renew(void);
/* Restart the daemon to apply the configuration. The programs stay attached. */
void service_reload(void);
/* Register the current process as guard or daemon. It exits if the service was
 * stopped in the meantime. background: see service_run().
 */
void service_guard(bool background);
void service_daemon(bool background);
/* Called in the daemon: ask init to start the service if it is not running. */
void service_look_after(void);
/* 0 if it is not running */
pid_t service_pid(void);
/* Called in the daemon when the configuration is in use. */
void service_is_ready(void);
bool service_ready(void);
/* Wait for it. Returns false as above. */
bool service_wait(void);
/* service_reload(), and wait for the new daemon. Returns false as above. */
bool service_exchange(void);
/* State requested by the user, kept across reboots. HOLD: the client does not
 * run, and traffic for proxies is rejected.
 */
enum wanted { WANT_ON, WANT_HOLD, WANT_OFF };
enum wanted service_wanted(void);
void service_want(enum wanted what);
/* Reset to the default. */
void service_unwant(void);
/* Whether the service cannot run, because the module is disabled in KernelSU or
 * was installed after init has started.
 */
bool service_down(void);
/* State of the module after the next boot, or a problem with it. */
enum module_state {
	MODULE_OK,
	MODULE_RESTART, /* usable after a reboot */
	MODULE_DISABLED,
	MODULE_REMOVED,
	MODULE_CORRUPT, /* checksum mismatch, see service.sh */
};

enum module_state service_module(void);
/* returns true after stopping it, or false if it was not running */
bool service_stop(void);

#endif
