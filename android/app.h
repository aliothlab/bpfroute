/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Commands for the app: bpfroute app COMMAND. The output is one JSON object per
 * line, the input is read from stdin. See interface.md.
 */
#ifndef APP_H
#define APP_H

#include <stdbool.h>
#include <linux/types.h>
#include "records.h"

/* argv: arguments after "app" */
void app_command(char **argv);
/* Run after an update, before anything is started: upgrade a configuration
 * written for the app to the current format.
 */
void app_renew(void);

/* Print a JSON string, or null for NULL. */
void app_string(const char *s);
/* Flush the output and wait until the next iteration. Returns false if the
 * output has no reader any more or stdin was closed.
 */
bool app_goes_on(void);

/* Convert seconds since boot to wall-clock time. */
long long app_clock(__u32 seconds);
/* Domain name that this app last resolved to the address, as a JSON string. */
struct record_maps app_names_open(void);
void app_names_close(struct record_maps *names);
void app_name_of(const struct record_maps *names, __u32 uid,
		 const struct ip *ip);

/* bpfroute app state */
void show_state(bool follow);
/* bpfroute app packages */
void show_packages(void);
/* bpfroute app flows */
void show_app_flows(void);
void app_refusals_clear(void);

#endif
