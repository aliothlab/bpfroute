// SPDX-License-Identifier: GPL-2.0-or-later
/* Names of containers, from systemd-machined. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <systemd/sd-bus.h>
#include "address.h"
#include "machines.h"
#include "lib/loop.h"

struct machine {
	struct ip ip;
	char name[64];
};

static struct machine machines[64];
static int nmachines;
static int64_t last_machines;

static int machined_call(sd_bus *bus, sd_bus_message **reply,
			 const char *method, const char *name)
{
	sd_bus_message *m = NULL;
	int r;

	r = sd_bus_message_new_method_call(bus, &m, "org.freedesktop.machine1",
					   "/org/freedesktop/machine1",
					   "org.freedesktop.machine1.Manager",
					   method);
	if (r >= 0)
		r = sd_bus_message_set_auto_start(m, 0);
	if (r >= 0 && name)
		r = sd_bus_message_append(m, "s", name);
	if (r >= 0)
		r = sd_bus_call(bus, m, 2000000, NULL, reply);
	sd_bus_message_unref(m);
	return r;
}

static void add_machine(const char *name, int fam, const void *b, size_t sz)
{
	struct machine *m = &machines[nmachines];

	if (nmachines >= 64)
		return;
	if (fam == AF_INET && sz == 4)
		m->ip = (struct ip){ { 0, 0, MAPPED, 0 } };
	else if (fam != AF_INET6 || sz != 16)
		return;
	memcpy((char *)&m->ip + sizeof(m->ip) - sz, b, sz);
	snprintf(m->name, sizeof(m->name), "%s", name);
	nmachines++;
}

static void machine_addresses(sd_bus *bus, const char *name)
{
	sd_bus_message *m = NULL;
	const void *b;
	size_t sz;
	int fam;

	if (machined_call(bus, &m, "GetMachineAddresses", name) < 0 ||
	    sd_bus_message_enter_container(m, 'a', "(iay)") < 0)
		goto out;
	while (sd_bus_message_enter_container(m, 'r', "iay") > 0) {
		if (sd_bus_message_read(m, "i", &fam) < 0 ||
		    sd_bus_message_read_array(m, 'y', &b, &sz) < 0 ||
		    sd_bus_message_exit_container(m) < 0)
			break;
		add_machine(name, fam, b, sz);
	}
out:
	sd_bus_message_unref(m);
}

static void machines_refresh(void)
{
	const char *name, *class, *service, *path;
	sd_bus_message *list = NULL;
	sd_bus *bus = NULL;

	last_machines = loop_now();
	if (sd_bus_open_system(&bus) < 0)
		return;
	nmachines = 0;
	if (machined_call(bus, &list, "ListMachines", NULL) < 0 ||
	    sd_bus_message_enter_container(list, 'a', "(ssso)") < 0)
		goto out;
	while (sd_bus_message_read(list, "(ssso)", &name, &class, &service,
				   &path) > 0)
		machine_addresses(bus, name);
out:
	sd_bus_message_unref(list);
	sd_bus_flush_close_unref(bus);
}

static const char *find_machine(const struct ip *ip)
{
	int i;

	for (i = 0; i < nmachines; i++)
		if (!memcmp(&machines[i].ip, ip, sizeof(*ip)))
			return machines[i].name;
	return NULL;
}

/* If a container is unknown, query again later, as it may just have started. */
const char *machine_of(const struct ip *ip)
{
	const char *name = find_machine(ip);

	if (last_machines &&
	    loop_now() - last_machines <= (name ? 20000 : 5000))
		return name;
	machines_refresh();
	return find_machine(ip);
}
