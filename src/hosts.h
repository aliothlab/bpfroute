/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HOSTS_H
#define HOSTS_H

#include <stdbool.h>
#include "bpf/abi.h"

#define HOSTS_DIR "/etc"
#define HOSTS_FILE "hosts"
#define HOSTS_PATH HOSTS_DIR "/" HOSTS_FILE

/* The address on the first line of a file as hosts(5) has it that has the name,
 * which is in lower case; upper and lower are the same there. Without such a line
 * ip stays as it is.
 */
bool hosts_find(const char *path, const char *name, struct ip *ip);

#endif
