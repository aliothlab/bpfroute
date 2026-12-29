/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The apps whose connections by a proxy have had no answer, several in a row
 * and to several places, while the server answered others: what they connect to
 * may not want the address of the server. It is for the user to say whether
 * they go another way.
 */
#ifndef TROUBLES_H
#define TROUBLES_H

#include <stdbool.h>
#include <stddef.h>
#include "connections.h"

/* A line of bpfroute app state, if it says something else than the last one. */
void troubles_show(bool running);
/* These may go another way from now on. */
void troubles_forget(const struct changed_app *apps, size_t n);

#endif
