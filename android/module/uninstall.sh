#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# When KernelSU removes the module. A configuration that the user has written stays, with
# its keys.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
$bpfroute stop 2>/dev/null
$bpfroute forget
rm -rf /data/adb/bpfroute/run
rmdir /data/adb/bpfroute 2>/dev/null
rm -f /data/adb/ksu/bin/bpfroute
