/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef SERVICES_H
#define SERVICES_H

#include <stdint.h>

/* Name of the systemd service that contains this cgroup, "" or NULL if there is
 * none.
 */
const char *service_of(uint64_t cgroup);

#endif
