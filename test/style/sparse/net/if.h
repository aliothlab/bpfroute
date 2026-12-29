/* SPDX-License-Identifier: GPL-2.0-or-later */
/* <net/if.h> for sparse. That of glibc conflicts with the kernel headers used by
 * the replacement of <netinet/in.h>.
 */
#ifndef SPARSE_NET_IF_H
#define SPARSE_NET_IF_H
#ifdef __CHECKER__

#include <sys/socket.h>
#include <linux/if.h>

#define IF_NAMESIZE IFNAMSIZ

struct if_nameindex {
	unsigned int if_index;
	char *if_name;
};

struct if_nameindex *if_nameindex(void);
void if_freenameindex(struct if_nameindex *names);
unsigned int if_nametoindex(const char *name);
char *if_indextoname(unsigned int index, char *name);

#endif
#endif
