/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Logs which process has killed a process of the service, see ended_by() in
 * bpf/android.bpf.c.
 */
#ifndef ENDINGS_H
#define ENDINGS_H

/* Start monitoring. Call in the daemon after the programs are loaded. */
void endings_start(void);
/* Monitor the current process as ENDING_*. Logs the entries recorded before. */
void endings_note(int of);
/* Log new entries. */
void endings_say(void);

#endif
