/* SPDX-License-Identifier: GPL-2.0-or-later */
/* unit(): the cgroups that are there when the programs are loaded. */
#ifndef UNITS_H
#define UNITS_H

#define CGROUP "/sys/fs/cgroup"

/* and from then on the programs learn of those that come; cgroup: the root */
void units_find(int cgroup);

#endif
