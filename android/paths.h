/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Where things are on Android, and who runs what. The headers of src/ say where they
 * are on Arch: they are read here, before any file is, and then corrected.
 */
#ifndef PATHS_H
#define PATHS_H

#include "conf.h"
#include "hosts.h"
#include "pin.h"

#undef CONF_DIR
#undef DATA_DIR
#undef RUN_DIR
#undef PIN_DIR
/* what KernelSU leaves alone when a module is replaced */
#define CONF_DIR "/data/adb/bpfroute"
#define DATA_DIR CONF_DIR
#define RUN_DIR CONF_DIR "/run"
#define PIN_DIR "/sys/fs/bpf/bpfroute"

/* Android's own has nothing but localhost. In this one are the servers, as the
 * resolvers of the network have them: see names.c.
 */
#undef HOSTS_DIR
#define HOSTS_DIR RUN_DIR

/* A number of its own below 10000, which the firewall for apps in the background
 * leaves alone: android_filesystem_config.h has these for whoever builds the
 * system. The others are not there on Android, their sections are missing.
 */
#undef CLIENT_USER
#undef SERVER_USER
#undef MONITOR_USER
#define CLIENT_USER "oem_2990"
#define SERVER_USER CLIENT_USER
#define MONITOR_USER CLIENT_USER

#endif
