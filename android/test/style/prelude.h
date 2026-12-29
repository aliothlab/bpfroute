/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What gcc and sparse read before each file, see ../style.py: the headers of the NDK
 * are for clang alone.
 */
/* as older.h has it, which comes too late for <sys/cdefs.h> */
#define _GNU_SOURCE
#define __ANDROID_API__ 37
#define __ANDROID_MIN_SDK_VERSION__ 37
#define __BIONIC__ 1
#define _Nonnull
#define _Nullable
#define _Null_unspecified
#define BIONIC_IOCTL_NO_SIGNEDNESS_OVERLOAD

/* what libbpf notes of a field for the kernel that loads the program */
#ifdef __CHECKER__
#define __builtin_preserve_access_index(x) (x)
#define __builtin_preserve_enum_value(...) 0
#endif

#include <sys/cdefs.h>
#include <android/versioning.h>
#undef __BIONIC_AVAILABILITY
#define __BIONIC_AVAILABILITY(...)
#undef __strftimelike
#define __strftimelike(x)
