/* SPDX-License-Identifier: GPL-2.0-or-later */
/* State shown in the description of the module in KernelSU. The switch in
 * KernelSU only shows whether the module is enabled, not whether it is running.
 */
#ifndef SHOWN_H
#define SHOWN_H

enum shown { SHOWN_STARTING, SHOWN_ON, SHOWN_HOLD, SHOWN_NO_KEY, SHOWN_OFF };
void shown_set(enum shown what);
/* Update the description if the language has changed. */
void shown_language(void);

#endif
