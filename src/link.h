/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Attachment of the programs. Each attachment is a pinned link with a fixed
 * name. A new configuration replaces the program of the existing link, so there
 * is no moment without a program.
 */
#ifndef LINK_H
#define LINK_H

#include <stdbool.h>
#include <bpf/libbpf.h>
#include "lib/compiler.h"

enum { AT_CGROUP, AT_NETNS, AT_TCX, AT_LSM, AT_TRACE };

/* returns false with errno only for AT_TCX, where the interface may be gone */
bool __printf(4, 5) link_attach(struct bpf_program *prog, int how, int target,
				const char *fmt, ...);
void __printf(1, 2) link_detach(const char *fmt, ...);
/* detach the program of a link immediately */
void link_unpin(const char *path);
/* All programs are attached. Detaches those of the previous configuration that
 * are no longer used.
 */
void link_finish(void);

#endif
