#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# The language of the app is only available now. The service may also have been stopped
# while the app was uninstalled.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
$bpfroute app language >/dev/null
$bpfroute orphan
