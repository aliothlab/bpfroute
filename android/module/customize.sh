# SPDX-License-Identifier: GPL-2.0-or-later
# Read by the installer of KernelSU after the files are in $MODPATH. An update is
# used from the next start of the phone on, the one before runs until then.
[ "$KSU" = true ] || abort "needs KernelSU"
# from this one on a module can give init a service: 3.2.5
[ "$KSU_VER_CODE" -ge 32506 ] && [ "$KSU_KERNEL_VER_CODE" -ge 32506 ] ||
	abort "needs KernelSU 3.2.5 or later, update its app and the kernel's part"
[ "$ARCH" = arm64 ] || abort "built for arm64, this is $ARCH"

set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
ln -sf /data/adb/modules/bpfroute/bin/bpfroute /data/adb/ksu/bin/bpfroute

if [ -f /data/adb/bpfroute/bpfroute.conf ]; then
	"$MODPATH/bin/bpfroute" check >&2 ||
		ui_print "correct the configuration before the phone starts again"
else
	ui_print "nothing is routed until there is /data/adb/bpfroute/bpfroute.conf"
fi
