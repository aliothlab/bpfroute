/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Removing the module together with the app. */
#ifndef REMOVE_H
#define REMOVE_H

/* Stop the service, delete files written for the app, and mark the module for
 * removal by KernelSU on the next boot. Files written by the user are kept.
 */
void remove_module(void);
/* Delete the files written for the app. The service must be stopped. */
void remove_files(void);
/* Call remove_module() if the app was uninstalled and the configuration depends
 * on it.
 */
void remove_orphan(void);
/* Check for this in a child process. Called by the daemon when the packages
 * have changed.
 */
void remove_look(void);

#endif
