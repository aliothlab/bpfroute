# SPDX-License-Identifier: GPL-2.0-or-later
# Read by the installer of KernelSU after the files are in $MODPATH. What is wrong is
# said as bpfroute app says it, for the app, which has the words for it. Whatever it is,
# the module that is there goes on.
live=/data/adb/modules/bpfroute
home=/data/adb/bpfroute

refuse() {
	abort "{\"t\":\"error\",\"code\":\"$1\"}"
}

# 3.3.2: its number is 30000 and that of its commits
[ "$KSU" = true ] && [ "$KSU_VER_CODE" -ge 32767 ] && [ "$KSU_KERNEL_VER_CODE" -ge 32767 ] ||
	refuse kernelsu
# init knows no service of a module otherwise
[ -z "$KSU_LATE_LOAD" ] || refuse late-load
[ "$ARCH" = arm64 ] || refuse arch
# nobody has looked whether all could be unpacked
(cd "$MODPATH" && sha256sum -c sha256sums) >/dev/null 2>&1 || refuse corrupt
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
"$MODPATH/bin/bpfroute" try >&2 || refuse kernel
# One that was wrong before is no reason: this may be the version that can read it.
if [ -f $home/bpfroute.conf ] && ! "$MODPATH/bin/bpfroute" check >&2; then
	[ ! -x $live/bin/bpfroute ] || ! $live/bin/bpfroute check >/dev/null 2>&1 || refuse config
fi

# until it runs there is no state to show
case $("$MODPATH/bin/bpfroute" app language 2>/dev/null) in
*'"zh-CN"'*)
	sed -i 's/^description=.*/description=在内核中按应用、域名和地址分流/' "$MODPATH/module.prop"
	;;
esac
ln -sf $live/bin/bpfroute /data/adb/ksu/bin/bpfroute

# The service definition without the comments, which init ignores.
definition() {
	grep -v '^#' "$1"
}

# It is there at once. But init reads what a module tells it when the phone starts: one
# that is the first waits for that, and so does one that tells it something else.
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
# before it takes the place of the other one
sync
