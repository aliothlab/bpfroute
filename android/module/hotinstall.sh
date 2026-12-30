#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run by KernelSU after the module was replaced without a reboot. The programs of the
# previous version remain attached until they are replaced. If the service is not running,
# this has no effect.
rm -f /data/adb/bpfroute/run/corrupt
/data/adb/modules/bpfroute/bin/bpfroute renew
