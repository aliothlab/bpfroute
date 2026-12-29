# SPDX-License-Identifier: GPL-2.0-or-later
# Prints the warnings that the kernel in $(KERNEL) is built with by $(CC), those of
# W=1 and W=2 included, and those that its tools/scripts/Makefile.include has.
KBUILD_CFLAGS :=
KBUILD_CPPFLAGS :=
srctree := $(KERNEL)
export KBUILD_EXTRA_WARN := 12
# 2048 is for a stack of 16 KiB; tools/ has no limit for programs
CONFIG_FRAME_WARN := 65536
ifneq ($(findstring clang,$(CC)),)
CONFIG_CC_IS_CLANG := y
CONFIG_CC_IMPLICIT_FALLTHROUGH := -Wimplicit-fallthrough
else
CONFIG_CC_IS_GCC := y
CONFIG_CC_IMPLICIT_FALLTHROUGH := -Wimplicit-fallthrough=5
CONFIG_CC_STRINGOP_OVERFLOW := y
CONFIG_GCC_VERSION := $(shell $(CC) -dumpversion | cut -d. -f1)0000
endif
include $(srctree)/scripts/Kbuild.include
include $(srctree)/scripts/Makefile.compiler
include $(srctree)/scripts/Makefile.warn
# not in the package linux-headers
TOOLS := -Wbad-function-cast -Wdeclaration-after-statement -Wformat-security \
	 -Wformat-y2k -Winit-self -Wmissing-declarations -Wmissing-prototypes \
	 -Wnested-externs -Wold-style-definition -Wpacked -Wredundant-decls \
	 -Wstrict-prototypes -Wswitch-default -Wswitch-enum -Wundef \
	 -Wwrite-strings -Wformat -Wshadow
$(info $(KBUILD_CPPFLAGS) $(KBUILD_CFLAGS) $(TOOLS))
all: ;@:
