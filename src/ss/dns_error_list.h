/* SPDX-License-Identifier: GPL-2.0-or-later */
/* DNS_ERROR(name, text): reasons for a failed lookup.
 *
 * There is no include guard: like include/linux/cgroup_subsys.h in the kernel,
 * the including file defines the macro, and it is undefined at the end.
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
