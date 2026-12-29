#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Which language the user has chosen for the app is only known now, and whether the app
# has been removed while nothing of this ran.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
$bpfroute app language >/dev/null
$bpfroute orphan
