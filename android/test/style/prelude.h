/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Included by gcc and sparse before each file, see ../style.py. The headers of
 * the NDK only support clang.
 */
/* as in older.h, which is included after <sys/cdefs.h> */
#define _GNU_SOURCE
#define __ANDROID_API__ 37
#define __ANDROID_MIN_SDK_VERSION__ 37
#define __BIONIC__ 1
#define _Nonnull
#define _Nullable
#define _Null_unspecified
#define BIONIC_IOCTL_NO_SIGNEDNESS_OVERLOAD

/* CO-RE relocations of libbpf */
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
