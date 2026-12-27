/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Where the programs are attached. Each place is a link that is pinned under a
 * name of its own: the next configuration puts its program into the same link,
 * so that there is always one of the two.
 */
#ifndef LINK_H
#define LINK_H

#include <stdbool.h>
#include <bpf/libbpf.h>

enum { AT_CGROUP, AT_NETNS, AT_TCX, AT_LSM, AT_TRACE };

/* false, with errno, only at AT_TCX: the interface may be gone */
bool link_attach(struct bpf_program *prog, int how, int target, const char *fmt,
		 ...) __attribute__((format(printf, 4, 5)));
void link_detach(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* by its path; the program is detached at once */
void link_unpin(const char *path);
/* Every place has its program: those of the configuration before that this one
 * does not have are detached.
 */
void link_finish(void);

#endif
