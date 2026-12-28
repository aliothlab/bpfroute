#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# When the phone starts. Without a configuration there is nothing to do.
[ ! -f /data/adb/bpfroute/bpfroute.conf ] ||
	/data/adb/modules/bpfroute/bin/bpfroute start
