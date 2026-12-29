/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What stands with the module in the app of KernelSU. Its switch there says
 * that the module is used, not that this runs.
 */
#ifndef SHOWN_H
#define SHOWN_H

enum shown { SHOWN_STARTING, SHOWN_ON, SHOWN_HOLD, SHOWN_NO_KEY, SHOWN_OFF };
void shown_set(enum shown what);
/* The same as before, if the language is another one now. */
void shown_language(void);

#endif
