/* SPDX-License-Identifier: GPL-2.0-or-later */
/* unit(): cgroups that exist when the programs are loaded. */
#ifndef UNITS_H
#define UNITS_H

#define CGROUP "/sys/fs/cgroup"

/* Later cgroups are handled by the programs. cgroup is the root. */
void units_find(int cgroup);

#endif
