# SPDX-License-Identifier: GPL-2.0-or-later
# Sourced by the installer of KernelSU after the files were extracted to $MODPATH. Errors
# are printed in the format of bpfroute app, and the app displays them. After an error, the
# installed module keeps running.
live=/data/adb/modules/bpfroute
home=/data/adb/bpfroute

refuse() {
	abort "{\"t\":\"error\",\"code\":\"$1\"}"
}

# 3.3.2, 30000 plus the number of commits
[ "$KSU" = true ] && [ "$KSU_VER_CODE" -ge 32767 ] && [ "$KSU_KERNEL_VER_CODE" -ge 32767 ] ||
	refuse kernelsu
# init only reads the service definition if KernelSU was loaded during boot
[ -z "$KSU_LATE_LOAD" ] || refuse late-load
[ "$ARCH" = arm64 ] || refuse arch
# the installer does not check whether the files were extracted completely
(cd "$MODPATH" && sha256sum -c sha256sums) >/dev/null 2>&1 || refuse corrupt
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
"$MODPATH/bin/bpfroute" try >&2 || refuse kernel
# If the configuration is also invalid for the installed version, continue: the new version
# may be able to read it.
if [ -f $home/bpfroute.conf ] && ! "$MODPATH/bin/bpfroute" check >&2; then
	[ ! -x $live/bin/bpfroute ] || ! $live/bin/bpfroute check >/dev/null 2>&1 || refuse config
fi

# description until the service is started
case $("$MODPATH/bin/bpfroute" app language 2>/dev/null) in
*'"zh-CN"'*)
	sed -i 's/^description=.*/description=在内核中按应用、域名和地址分流/' "$MODPATH/module.prop"
	;;
esac
ln -sf $live/bin/bpfroute /data/adb/ksu/bin/bpfroute

# the service definition without the comments, which init ignores
definition() {
	grep -v '^#' "$1"
}

# Activate the module without a reboot, unless its service definition is new or has
# changed, as init only reads it during boot.
if [ ! -e $live/initrc/bpfroute.rc ]; then
	cat /proc/sys/kernel/random/boot_id >$home/run/unknown
	hot=true
elif [ "$(definition "$MODPATH/initrc/bpfroute.rc")" = "$(definition $live/initrc/bpfroute.rc)" ]; then
	hot=true
fi
if [ "$hot" ]; then
	export MODULE_HOT_INSTALL_REQUEST=true
	export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
fi
# before the installed module is replaced
sync
