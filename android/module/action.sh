#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# The button of the module in the app: a way back to the network as it was that needs
# no computer. What runs is only stopped if it is pressed twice.
bpfroute=/data/adb/modules/bpfroute/bin/bpfroute
pressed=/data/adb/bpfroute/run/pressed
within=30

now=$(date +%s)
before=$(cat $pressed 2>/dev/null || echo 0)
rm -f $pressed
case $($bpfroute app state) in
*'"run":"off"'* | *'"run":"down"'*)
	$bpfroute start && echo "已启动。"
	;;
*)
	if [ $((now - before)) -ge 0 ] && [ $((now - before)) -le $within ]; then
		$bpfroute stop && echo "已停止，所有应用直连。再按一次“操作”就启动。"
	else
		echo "$now" >$pressed
		echo "正在运行，没有停止。"
		echo "真的要停止：返回，$within 秒内再按一次“操作”。"
	fi
	;;
esac
