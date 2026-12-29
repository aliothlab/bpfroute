#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run by KernelSU when the module is in its place. What the one before has attached
# stays until this one replaces it; without one before there is nothing to do.
rm -f /data/adb/bpfroute/run/corrupt
/data/adb/modules/bpfroute/bin/bpfroute renew
