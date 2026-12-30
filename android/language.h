/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Language of the module description in KernelSU: that of the app if the user
 * has selected one, or the system language. Simplified Chinese and English are
 * supported.
 */
#ifndef LANGUAGE_H
#define LANGUAGE_H

enum language { ENGLISH, CHINESE };
enum language language_now(void);
/* BCP 47 language tag */
const char *language_tag(enum language language);

#endif
