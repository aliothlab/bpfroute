# SPDX-License-Identifier: GPL-2.0-or-later
# Read by the installer of KernelSU after the files are in $MODPATH.
[ "$KSU" = true ] || abort "needs KernelSU"
# 3.3.2: its number is 30000 and that of its commits
[ "$KSU_VER_CODE" -ge 32767 ] && [ "$KSU_KERNEL_VER_CODE" -ge 32767 ] ||
	abort "needs KernelSU 3.3.2 or later, update its app and the kernel's part"
[ -z "$KSU_LATE_LOAD" ] ||
	abort "needs a KernelSU that is there when the phone starts, init knows no service of a module otherwise"
[ "$ARCH" = arm64 ] || abort "built for arm64, this is $ARCH"

set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
ln -sf /data/adb/modules/bpfroute/bin/bpfroute /data/adb/ksu/bin/bpfroute

if [ -f /data/adb/bpfroute/bpfroute.conf ]; then
	"$MODPATH/bin/bpfroute" check >&2 ||
		ui_print "correct the configuration before the phone starts again"
else
	ui_print "nothing is routed until there is /data/adb/bpfroute/bpfroute.conf"
fi

# An update is used at once. But init reads what a module tells it when the phone
# starts, so not if this is the first one or if it tells it something else.
if [ -n "$(getprop init.svc.bpfroute)" ] &&
	cmp -s "$MODPATH/initrc/bpfroute.rc" /data/adb/modules/bpfroute/initrc/bpfroute.rc; then
	export MODULE_HOT_INSTALL_REQUEST=true
	export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
else
	ui_print "used from the next start of the phone on"
fi
