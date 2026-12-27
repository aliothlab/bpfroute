/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CHILD_H
#define CHILD_H

#define CHILD_STATUS 64

/* How a child has ended, of a status by waitpid(2). */
const char *child_status_str(int status, char text[CHILD_STATUS]);

#endif
