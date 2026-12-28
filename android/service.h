/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The process that stays: it starts the daemon, starts it again, keeps the log and
 * cleans up at the end. See service.c.
 */
#ifndef SERVICE_H
#define SERVICE_H

#include <stdbool.h>
#include <sys/types.h>

#define LOG_FILE RUN_DIR "/bpfroute.log"

/* Returns when it has been stopped and all is as it was. background: it goes on
 * without who started it, and its lines go to LOG_FILE.
 */
void service_run(const char *config, bool background);
/* In the place of one that something else has ended, with the daemon that it had. */
void service_go_on(const char *config, pid_t daemon);
/* In the daemon: it is started again if it ends. now: is told its number then. */
void service_look_after(const char *config, void (*now)(pid_t pid));
/* 0 if none runs */
pid_t service_pid(void);
/* false if none ran; true once it has ended */
bool service_stop(void);

#endif
