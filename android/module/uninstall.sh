#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run by KernelSU when the module is removed. A configuration written by the user and its
# keys are not deleted.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
$bpfroute stop 2>/dev/null
$bpfroute forget
rm -rf /data/adb/bpfroute/run
rmdir /data/adb/bpfroute 2>/dev/null
rm -f /data/adb/ksu/bin/bpfroute
