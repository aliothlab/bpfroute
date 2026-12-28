#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run by KernelSU when an update has taken the place of the module that runs. What it
# has attached stays until the new one replaces it.
/data/adb/modules/bpfroute/bin/bpfroute renew
