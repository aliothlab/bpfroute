#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# When the phone starts. If it had lost its power while a module was being unpacked,
# KernelSU has put in place what there was of it: the app installs it again.
cd /data/adb/modules/bpfroute || exit 1
home=/data/adb/bpfroute
if sha256sum -c sha256sums >/dev/null 2>&1; then
	rm -f $home/run/corrupt
else
	mkdir -p $home/run
	touch $home/run/corrupt
	log -p e -t bpfroute "the files of the module are not as they were packed"
fi
# Without a configuration there is nothing to do.
[ -f $home/bpfroute.conf ] || exit 0
said=$(bin/bpfroute boot 2>&1) || log -p e -t bpfroute "$said"
