/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Where the programs and tables are that outlive the daemon. */
#ifndef PIN_H
#define PIN_H

#define RUN_DIR "/run/bpfroute"
/* leads to where the daemon that runs pins what it has in the kernel */
#define PIN_DIR RUN_DIR "/bpf"
/* what belongs to the configuration in use alone */
#define CONFIG_DIR PIN_DIR "/config"
#define LINK_DIR PIN_DIR "/links"

/* The descriptor of what is pinned under this name, for the commands: without a
 * daemon that ends the program.
 */
int pin_open(const char *name);
/* Unpins what stands in the directory itself; how many there were. */
int pin_clear(const char *dir);
/* the directory too, if there is one */
void pin_remove_dir(const char *dir);

#endif
