/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Apps whose proxied connections repeatedly receive no response from several
 * destinations, while the server responds to other connections. The
 * destinations may block the address of the server. The user can then select
 * another outbound for the app.
 */
#ifndef TROUBLES_H
#define TROUBLES_H

#include <stdbool.h>
#include <stddef.h>
#include "connections.h"

/* Print the entry for bpfroute app state if it has changed. */
void troubles_show(bool running);
/* Remove apps whose outbound may have changed. */
void troubles_forget(const struct changed_app *apps, size_t n);

#endif
