// SPDX-License-Identifier: GPL-2.0-or-later
/* Passes the DNS lookups of all apps to the program blocked_lookup, which
 * records those of apps without network. Their lookups fail in the resolver of
 * Android before a query is sent, so there is no packet to see.
 *
 * The resolver reports each completed lookup to its listeners, also if it has
 * failed. They are registered with registerEventListener() of IDnsResolver, and
 * unregistered when their process exits. Several can be registered, and the one
 * of the system is not affected. Both interfaces are stable AIDL, so their
 * transactions do not change.
 *
 * This is a separate program, because the binder library of the phone can only
 * be used by dynamically linked programs. argv[1]: descriptor of the program
 */
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include "lib/compiler.h"
#include "lib/log.h"
#include "bpf/abi.h"
#include "bpf/android.h"

/* first method of INetdEventListener, second one of IDnsResolver */
#define ON_DNS_EVENT FIRST_CALL_TRANSACTION
#define REGISTER_EVENT_LISTENER (FIRST_CALL_TRANSACTION + 1)

static int program;

/* Functions of the library that are stable, but not part of the NDK. */
static void *system_function(const char *name)
{
	void *function = dlsym(RTLD_DEFAULT, name);

	if (!function)
		die("%s: %s", name, dlerror());
	return function;
}

/* The length includes the terminating null byte, -1 for null. */
static bool name_allocator(void *data, int32_t len, char **buffer)
{
	struct lookup *lookup = data;

	*buffer = lookup->name;
	return len > 0 && len <= (int32_t)sizeof(lookup->name);
}

/* The addresses are not used. */
static bool list_allocator(void *data, int32_t len)
{
	(void)data;
	(void)len;
	return true;
}

static bool address_allocator(void *data, size_t i, int32_t len, char **buffer)
{
	static char unused[128];

	(void)data;
	(void)i;
	*buffer = unused;
	return len <= (int32_t)sizeof(unused);
}

static binder_status_t on_dns_event(const AParcel *in)
{
	struct lookup lookup = {};
	union bpf_attr attr = {
		.test.prog_fd = program,
		.test.ctx_in = (uintptr_t)&lookup,
		.test.ctx_size_in = sizeof(lookup),
	};
	int skipped, uid, i;

	/* netId, eventType, returnCode, latencyMs */
	for (i = 0; i < 4; i++)
		if (AParcel_readInt32(in, &skipped))
			return STATUS_BAD_VALUE;
	if (AParcel_readString(in, &lookup, name_allocator) ||
	    AParcel_readStringArray(in, NULL, list_allocator,
				    address_allocator) ||
	    AParcel_readInt32(in, &skipped) || AParcel_readInt32(in, &uid))
		return STATUS_BAD_VALUE;
	lookup.uid = uid;
	if (syscall(SYS_bpf, BPF_PROG_RUN, &attr, sizeof(attr)))
		pr_ratelimited(LOG_WARNING, "BPF_PROG_RUN: %s",
			       strerror(errno));
	return STATUS_OK;
}

static binder_status_t on_transact(AIBinder *binder, transaction_code_t code,
				   const AParcel *in, AParcel *out)
{
	(void)binder;
	(void)out;
	return code == ON_DNS_EVENT ? on_dns_event(in) :
				      STATUS_UNKNOWN_TRANSACTION;
}

static void *on_create(void *args)
{
	return args;
}

static void on_destroy(void *data)
{
	(void)data;
}

static void on_death(void *cookie)
{
	(void)cookie;
	die("the resolver of the system has exited");
}

static void check(binder_status_t status, const char *what)
{
	if (status)
		die("%s: error %d", what, status);
}

static void listen_to(AIBinder *resolver)
{
	AIBinder_Class *remote = AIBinder_Class_define(
		"android.net.IDnsResolver", on_create, on_destroy, on_transact);
	AIBinder_Class *local =
		AIBinder_Class_define("android.net.metrics.INetdEventListener",
				      on_create, on_destroy, on_transact);
	AParcel *in = NULL, *out = NULL;
	AStatus *status = NULL;

	if (!AIBinder_associateClass(resolver, remote))
		die("not an IDnsResolver");
	check(AIBinder_linkToDeath(resolver,
				   AIBinder_DeathRecipient_new(on_death), NULL),
	      "linkToDeath");
	check(AIBinder_prepareTransaction(resolver, &in), "prepareTransaction");
	check(AParcel_writeStrongBinder(in, AIBinder_new(local, NULL)),
	      "writeStrongBinder");
	check(AIBinder_transact(resolver, REGISTER_EVENT_LISTENER, &in, &out,
				0),
	      "registerEventListener");
	check(AParcel_readStatusHeader(out, &status), "readStatusHeader");
	if (!AStatus_isOk(status))
		die("registerEventListener: %s",
		    AStatus_getDescription(status));
	AStatus_delete(status);
	AParcel_delete(out);
}

int main(int argc, char **argv)
{
	AIBinder *(*wait_for_service)(const char *name) =
		system_function("AServiceManager_waitForService");
	bool (*set_threads)(uint32_t n) =
		system_function("ABinderProcess_setThreadPoolMaxThreadCount");
	void (*join_threads)(void) =
		system_function("ABinderProcess_joinThreadPool");
	AIBinder *resolver;

	log_init("lookups", false, LOG_INFO);
	if (argc != 2)
		die("usage: lookups DESCRIPTOR");
	program = atoi(argv[1]);
	resolver = wait_for_service("dnsresolver");
	if (!resolver)
		die("dnsresolver: not found");
	/* one thread is sufficient */
	set_threads(0);
	listen_to(resolver);
	join_threads();
	die("the binder thread has exited");
}
