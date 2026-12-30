/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HOSTS_H
#define HOSTS_H

#include <stdbool.h>
#include "bpf/abi.h"

#define HOSTS_DIR "/etc"
#define HOSTS_FILE "hosts"
#define HOSTS_PATH HOSTS_DIR "/" HOSTS_FILE

/* Look up a name in a file in hosts(5) format and store the address of the
 * first match in ip. The comparison ignores case; name must be in lower case.
 * If there is no match, ip is not modified.
 */
bool hosts_find(const char *path, const char *name, struct ip *ip);

#endif
