/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS_ERROR(name, text): why there is no address.
 *
 * No include guard: whoever includes this file defines what a line becomes, as
 * with include/linux/cgroup_subsys.h of the kernel, and it is undefined again at
 * the end.
 */
#ifndef DNS_ERROR
#define DNS_ERROR(name, text)
#endif

DNS_ERROR(NO_ANSWER, "no answer")
DNS_ERROR(NO_NAME, "no such name")
DNS_ERROR(NO_ADDRESS, "no address record")
DNS_ERROR(RESOLVER, "resolver reported an error")
DNS_ERROR(NOT_USABLE, "no usable address")
DNS_ERROR(UNREACHABLE, "no resolver reachable")

#undef DNS_ERROR
