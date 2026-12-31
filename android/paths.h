/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Paths and users on Android. The headers in src/ define them for Arch Linux.
 * They are included here first, before any other file, and then overridden.
 */
#ifndef PATHS_H
#define PATHS_H

#include "conf.h" /* IWYU pragma: keep */
#include "hosts.h" /* IWYU pragma: keep */
#include "pin.h" /* IWYU pragma: keep */

#undef CONF_DIR
#undef DATA_DIR
#undef RUN_DIR
#undef PIN_DIR
/* KernelSU keeps this directory when the module is updated */
#define CONF_DIR "/data/adb/bpfroute"
#define DATA_DIR CONF_DIR
#define RUN_DIR CONF_DIR "/run"
#define PIN_DIR "/sys/fs/bpf/bpfroute"

/* Used instead of the hosts file of Android. It contains the resolved addresses
 * of the servers, see names.c.
 */
#undef HOSTS_DIR
#define HOSTS_DIR RUN_DIR

/* reason why a server name cannot be resolved, as printed by resolver/ */
#define REASON_PATH RUN_DIR "/unresolved"

/* A UID below 10000 that is not subject to the firewall for background apps.
 * This range is reserved for vendors in android_filesystem_config.h. The other
 * users are not needed, because the platform does not support their sections.
 */
#undef CLIENT_USER
#undef SERVER_USER
#undef MONITOR_USER
#define CLIENT_USER "oem_2990"
#define SERVER_USER CLIENT_USER
#define MONITOR_USER CLIENT_USER

/* The app. Its key is stored in credential-encrypted storage, which is
 * available once the user has unlocked the phone. The app creates the directory
 * itself.
 */
#define APP_NAME "io.github.aliothlab.approuting"
#define APP_DIR "/data/user/0/" APP_NAME "/no_backup"
#define APP_KEY APP_DIR "/server.key"
/* "true" after the first unlock: StorageManagerService.java */
#define UNLOCKED "sys.user.0.ce_available"

/* directory of the module in KernelSU */
#define MODULE_ID "bpfroute"
/* Device-encrypted data of each user, which is readable before the first
 * unlock, see Environment.getDataUserDeDirectory().
 */
#define USERS "/data/user_de"
#define MODULE_DIR "/data/adb/modules/" MODULE_ID
/* the program of KernelSU, see defs.rs */
#define KSUD "/data/adb/ksud"
/* changes with every boot */
#define BOOT_ID "/proc/sys/kernel/random/boot_id"
/* cgroup of all processes */
#define CGROUP "/sys/fs/cgroup"
/* command line interface of system services */
#define CMD "/system/bin/cmd"

#endif
