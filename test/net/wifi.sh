#!/bin/bash
# Runs inside the test VM, after `env.sh up` and `env.sh bpfroute`. Replaces the
# two cables that matter with 802.11 on simulated radios (mac80211_hwsim):
#   the hotspot: hostapd on this host's wlan0, device g joins it with iwd;
#   the uplink:  iwd on this host, with the laptop's main.conf, joins an access
#                point the world runs; the interface is named eth0 here.
# Both WPA2; `up open` leaves the uplink unencrypted. run.py then runs unchanged.
#   wifi.sh up [open] | down
T=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RUN=/run/bpfroute-wifi
KEY=bpfroute-test-passphrase

radio() { # index -> "phy interface"
	local phy
	phy=$(ls /sys/class/ieee80211 | sort -V | sed -n "$1p")
	echo "$phy $(ls /sys/class/ieee80211/$phy/device/net)"
}

ap() { # netns-or-"" interface ssid channel [open]
	cat > $RUN/hostapd-$3.conf <<-E
	interface=$2
	driver=nl80211
	ssid=$3
	hw_mode=g
	channel=$4
	E
	[ -n "$5" ] || cat >> $RUN/hostapd-$3.conf <<-E
	wpa=2
	wpa_key_mgmt=WPA-PSK
	rsn_pairwise=CCMP
	wpa_passphrase=$KEY
	E
	${1:+ip netns exec $1} hostapd -B -P $RUN/hostapd-$3.pid $RUN/hostapd-$3.conf > $RUN/hostapd-$3.log 2>&1
}

joined() { # netns-or-"" interface
	local i
	for i in $(seq 150); do
		${1:+ip netns exec $1} iw dev $2 link 2>/dev/null | grep -q '^Connected' && return 0
		sleep 0.2
	done
	echo "wifi.sh: $2${1:+ in $1} did not join" >&2
	return 1
}

up() {
	set -e
	mkdir -p $RUN
	modprobe mac80211_hwsim radios=4
	read -r _ hot_ap <<< "$(radio 1)"
	read -r hot_phy hot_sta <<< "$(radio 2)"
	read -r up_phy up_ap <<< "$(radio 3)"
	read -r sta_phy _ <<< "$(radio 4)"

	ip link del wlan0
	ip link set $hot_ap name wlan0
	ap "" wlan0 bpfroute-hotspot 1
	networkctl reconfigure wlan0

	cat > $RUN/bus.conf <<-E
	<busconfig><type>system</type><listen>unix:path=$RUN/bus</listen>
	<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>
	<allow receive_sender="*"/></policy></busconfig>
	E
	dbus-daemon --config-file=$RUN/bus.conf --fork
	mkdir -p $RUN/iwd-g
	printf '[Security]\nPassphrase=%s\n' $KEY > $RUN/iwd-g/bpfroute-hotspot.psk
	iw phy $hot_phy set netns name g
	ip -n g link set $hot_sta name wlan0
	DBUS_SYSTEM_BUS_ADDRESS=unix:path=$RUN/bus STATE_DIRECTORY=$RUN/iwd-g \
		setsid ip netns exec g /usr/lib/iwd/iwd -i wlan0 > $RUN/iwd-g.log 2>&1 &
	joined g wlan0
	ip -n g addr add 192.168.66.10/24 dev wlan0
	ip -n g route add default via 192.168.66.1

	ip link del eth0
	iw phy $up_phy set netns name w
	ip -n w link set $up_ap name eth0
	ip -n w addr add 10.99.0.1/24 dev eth0
	ip -n w addr add fd99::1/64 dev eth0 nodad
	ap w eth0 bpfroute-uplink 11 "$1"
	mkdir -p /var/lib/iwd /etc/iwd
	cp $T/host/etc/iwd/main.conf /etc/iwd/main.conf
	if [ -n "$1" ]; then
		: > /var/lib/iwd/bpfroute-uplink.open
	else
		printf '[Security]\nPassphrase=%s\n' $KEY > /var/lib/iwd/bpfroute-uplink.psk
	fi
	setsid /usr/lib/iwd/iwd -p $sta_phy > $RUN/iwd-host.log 2>&1 &
	sleep 3
	ip link set "$(ls /sys/class/ieee80211/$sta_phy/device/net)" name eth0
	joined "" eth0

	for i in $(seq 150); do
		ping -c1 -W1 10.99.0.1 > /dev/null 2>&1 && ! ip -6 addr show dev eth0 | grep -q tentative &&
			ip -6 route show default | grep -q fd99 && ip -n g -6 route show default | grep -q . && break
		sleep 0.2
	done
	bash $T/env.sh world
	iw dev wlan0 info | grep -E 'type|ssid'
	iw dev eth0 link | grep -E 'Connected|SSID'
	ip netns exec g iw dev wlan0 link | grep -E 'Connected|SSID'
}

down() {
	pkill -f "$RUN/" || true
	pkill -f /usr/lib/iwd/iwd || true
	modprobe -r mac80211_hwsim
	rm -rf $RUN /var/lib/iwd/bpfroute-uplink.* /etc/iwd/main.conf
}

case $1 in
up) up "$2" ;;
down) down ;;
*) echo "usage: wifi.sh up [open] | down" >&2; exit 2 ;;
esac
