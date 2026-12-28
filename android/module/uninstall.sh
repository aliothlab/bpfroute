#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# When the module is removed. What the user has written stays: the configuration
# and the keys in /data/adb/bpfroute.
/data/adb/modules/bpfroute/bin/bpfroute stop 2>/dev/null
rm -rf /data/adb/bpfroute/run /data/adb/bpfroute/wanted
rm -f /data/adb/ksu/bin/bpfroute
