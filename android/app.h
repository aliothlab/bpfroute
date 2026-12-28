/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What the app of the phone does with this program: bpfroute app WHAT. It answers in
 * JSON, an object each line, and reads from the standard input. See interface.md.
 */
#ifndef APP_H
#define APP_H

#include <stdbool.h>
#include <linux/types.h>

/* argv: what comes after "app" */
void app_command(char **argv);
/* Before anything starts after an update: a configuration that this program wrote for
 * the app is written as this version does.
 */
void app_renew(void);

/* A string of JSON, or null for NULL, to the standard output. */
void app_string(const char *s);
/* Hands on what was printed and waits a while. False once nobody reads any more, or
 * the other end has closed the standard input.
 */
bool app_goes_on(void);

/* bpfroute app state */
void show_state(bool follow);
/* bpfroute app flows */
void show_app_flows(void);

#endif
