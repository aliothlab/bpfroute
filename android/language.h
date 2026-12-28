/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The language of what the module shows: the one that the user has chosen for the app,
 * or that of the phone. There are texts in Chinese as written on the mainland, and in
 * English for everybody else.
 */
#ifndef LANGUAGE_H
#define LANGUAGE_H

enum language { ENGLISH, CHINESE };
enum language language_now(void);
/* as a BCP 47 tag */
const char *language_tag(enum language language);

#endif
