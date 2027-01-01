/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Location of the pinned programs and maps, which outlive the daemon. */
#ifndef PIN_H
#define PIN_H

#define RUN_DIR "/run/bpfroute"
/* symbolic link to the bpffs of the running daemon */
#define PIN_DIR RUN_DIR "/bpf"
/* maps that belong to the current configuration only */
#define CONFIG_DIR PIN_DIR "/config"
#define LINK_DIR PIN_DIR "/links"

/* Open a pinned object, for the commands. Exits if the daemon is not running.
 */
int pin_open(const char *name);
/* Open a pinned map that can only be read through this descriptor. */
int pin_open_readonly(const char *name);
/* Unpin the objects directly inside a directory. Returns how many there were.
 */
int pin_clear(const char *dir);
/* and remove the directory, if it exists */
void pin_remove_dir(const char *dir);

#endif
