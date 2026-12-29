# SPDX-License-Identifier: GPL-2.0-or-later
# Read by the installer of KernelSU after the files are in $MODPATH. The words are those
# of the app's design, see develop.md.
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
case $("$MODPATH/bin/bpfroute" app language 2>/dev/null) in
*'"zh-CN"'*) chinese=true ;;
*) chinese= ;;
esac

# in English and in Chinese
text() {
	if [ "$chinese" ]; then echo "$2"; else echo "$1"; fi
}

[ "$KSU" = true ] || abort "$(text \
	"This module requires KernelSU" \
	"此模块仅支持 KernelSU")"
# 3.3.2: its number is 30000 and that of its commits
[ "$KSU_VER_CODE" -ge 32767 ] && [ "$KSU_KERNEL_VER_CODE" -ge 32767 ] || abort "$(text \
	"Requires KernelSU 3.3.2 or later. Update the KernelSU app and kernel, then try again." \
	"需要 KernelSU 3.3.2 或更高版本。请更新 KernelSU 应用和内核，然后重试。")"
# init knows no service of a module otherwise
[ -z "$KSU_LATE_LOAD" ] || abort "$(text \
	"KernelSU must load at startup. Late-load mode isn’t supported." \
	"KernelSU 必须随系统启动加载，不支持延迟加载模式。")"
[ "$ARCH" = arm64 ] || abort "$(text \
	"This module requires an arm64 device" \
	"此模块仅支持 arm64 设备")"

# until it runs there is no state to show
[ "$chinese" ] &&
	sed -i 's/^description=.*/description=在内核中按应用、域名和地址分流/' "$MODPATH/module.prop"
ln -sf /data/adb/modules/bpfroute/bin/bpfroute /data/adb/ksu/bin/bpfroute

if [ ! -f /data/adb/bpfroute/bpfroute.conf ]; then
	ui_print "$(text \
		"To get started, add a server in App Routing" \
		"首次使用前，请在“分流”应用中添加服务器")"
elif ! "$MODPATH/bin/bpfroute" check >&2; then
	ui_print "$(text \
		"Invalid configuration file. Correct it before you restart your device." \
		"配置文件有误，请在重启设备前修改。")"
fi

# An update is used at once. But init reads what a module tells it when the phone
# starts, so not if this is the first one or if the service is another one.
if [ -n "$(getprop init.svc.bpfroute)" ] &&
	cmp -s "$MODPATH/initrc/bpfroute.rc" /data/adb/modules/bpfroute/initrc/bpfroute.rc; then
	export MODULE_HOT_INSTALL_REQUEST=true
	export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
	ui_print "$(text \
		"The update takes effect now. No restart needed." \
		"更新立即生效，无需重启设备。")"
else
	ui_print "$(text \
		"Restart your device to finish installing" \
		"重启设备后生效")"
fi
