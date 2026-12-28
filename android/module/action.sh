#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# The button of the module in the app: a way back to the network as it was that
# needs no computer. It turns off what is on and on what is off.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
if $bpfroute stop 2>/dev/null; then
	echo "stopped: everything goes as without bpfroute"
else
	$bpfroute start && echo "started"
fi
