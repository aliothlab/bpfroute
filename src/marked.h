/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MARKED_H
#define MARKED_H

#include "state.h"

/* Close the sockets that use the mark of a path. Their connections cannot
 * continue once its rules and routes are gone.
 */
void marked_close(const struct path *p);

#endif
