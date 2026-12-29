/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The process that stays: it starts the daemon, starts it again, keeps the log
 * and cleans up at the end. See service.c.
 */
#ifndef SERVICE_H
#define SERVICE_H

#include <stdbool.h>
#include <sys/types.h>

#define LOG_FILE RUN_DIR "/bpfroute.log"
#define LOG_OLD LOG_FILE ".old"

/* It is this process until that is ended. background: as init starts it, its
 * lines go to LOG_FILE, and what it started goes on if something else ends it.
 * Else all is as it was before once this ends.
 */
void service_run(const char *config, bool background);
/* Has init do so, with the configuration in its place. false if init has not
 * come to it within a while, but will; or at once if it is told to stop
 * meanwhile, which holds.
 */
bool service_start(void);
/* Has init start the service anew and that replace the daemon, by the programs
 * that are in the module now. What is attached stays until it is replaced.
 * false as above.
 */
bool service_renew(void);
/* The daemon is started anew with the configuration as it is now. What is
 * attached stays until it is replaced.
 */
void service_reload(void);
/* In the guard and in the daemon: this is it from now on. It ends here if it
 * was stopped meanwhile. background: as in service_run().
 */
void service_guard(bool background);
void service_daemon(bool background);
/* In the daemon: init is asked for the service if that is gone and does not
 * come back.
 */
void service_look_after(void);
/* 0 if none runs */
pid_t service_pid(void);
/* In the daemon: the configuration is in use. */
void service_is_ready(void);
bool service_ready(void);
/* Until it is. false as above. */
bool service_wait(void);
/* service_reload(), and until the next daemon is ready. false as above. */
bool service_exchange(void);
/* What the user wants, which holds when the phone starts again, too. HOLD: what
 * is for a proxy goes nowhere, without its client.
 */
enum wanted { WANT_ON, WANT_HOLD, WANT_OFF };
enum wanted service_wanted(void);
void service_want(enum wanted what);
/* Nobody has said so. */
void service_unwant(void);
/* KernelSU has the module switched off, or init does not know the service since
 * the phone started.
 */
bool service_down(void);
/* What becomes of the module when the phone starts again, or what is wrong with
 * it.
 */
enum module_state {
	MODULE_OK,
	MODULE_RESTART, /* only then is it in use */
	MODULE_DISABLED,
	MODULE_REMOVED,
	MODULE_CORRUPT, /* files are not as they were packed: service.sh */
};

enum module_state service_module(void);
/* false if none ran; true once it has ended */
bool service_stop(void);

#endif
