/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the app of the phone does with this program: bpfroute app WHAT. It
 * answers in JSON, an object each line, and reads from the standard input. See
 * interface.md.
 */
#ifndef APP_H
#define APP_H

#include <stdbool.h>
#include <linux/types.h>
#include "records.h"

/* argv: what comes after "app" */
void app_command(char **argv);
/* Before anything starts after an update: a configuration that this program
 * wrote for the app is written as this version does.
 */
void app_renew(void);

/* A string of JSON, or null for NULL, to the standard output. */
void app_string(const char *s);
/* Hands on what was printed and waits a while. False once nobody reads any
 * more, or the other end has closed the standard input.
 */
bool app_goes_on(void);

/* The time by the clock of what was so many seconds since the phone started. */
long long app_clock(__u32 seconds);
/* Under which name this app has asked for that address last, as a string of
 * JSON.
 */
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
