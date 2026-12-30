# SPDX-License-Identifier: GPL-2.0-or-later
# Print the warning flags of the kernel in $(KERNEL) for $(CC), including W=1, W=2
# and those of tools/scripts/Makefile.include.
KBUILD_CFLAGS :=
KBUILD_CPPFLAGS :=
srctree := $(KERNEL)
export KBUILD_EXTRA_WARN := 12
# the limit of 2048 is for kernel stacks, tools/ has none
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
# tools/scripts/Makefile.include is not part of linux-headers
TOOLS := -Wbad-function-cast -Wdeclaration-after-statement -Wformat-security \
	 -Wformat-y2k -Winit-self -Wmissing-declarations -Wmissing-prototypes \
	 -Wnested-externs -Wold-style-definition -Wpacked -Wredundant-decls \
	 -Wstrict-prototypes -Wswitch-default -Wswitch-enum -Wundef \
	 -Wwrite-strings -Wformat -Wshadow
$(info $(KBUILD_CPPFLAGS) $(KBUILD_CFLAGS) $(TOOLS))
all: ;@:
