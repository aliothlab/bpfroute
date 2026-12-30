#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run during boot. After a power failure during an update, the files may be incomplete. The
# app then installs the module again.
cd /data/adb/modules/bpfroute || exit 1
home=/data/adb/bpfroute
if sha256sum -c sha256sums >/dev/null 2>&1; then
	rm -f $home/run/corrupt
else
	mkdir -p $home/run
	touch $home/run/corrupt
	log -p e -t bpfroute "the files of the module are corrupt"
fi
# not configured yet
[ -f $home/bpfroute.conf ] || exit 0
said=$(bin/bpfroute boot 2>&1) || log -p e -t bpfroute "$said"
