#!/bin/bash
# Runs inside the test VM, as root. Builds a host with a hotspot and containers
# from the files in host/, and the world around it.
#   env.sh up | down | world | bpfroute [OUTBOUND OF THE HOTSPOT | like-host]
# With OWN=1 bpfroute has inbounds and outbounds of type shadowsocks, in place of
# the servers and of all but one client of shadowsocks-rust.
T=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
U=$T/host
RUN=/run/bpfroute-test
KEY=$(printf 'bpfroute-test-key-0123456789abcdef' | head -c 32 | base64)
W4="8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 151.101.1.140 151.101.65.140 151.101.129.140 114.114.114.114 220.181.38.148 5.154.155.54 5.154.155.1 10.2.0.1 9.9.9.9 149.112.112.112"
W6="2001:4860:4860::8888 2606:4700:4700::1111 2a04:4e42::140 2a04:4e42:200::140 2a04:4e42:400::140 240e::148 2a07:b944::2:1 2620:fe::fe 2620:fe::9"
NS="w xm xh xp p c1 c2 g"
OWN=${OWN:-}
UNITS="shadowsocks-rust-local@main shadowsocks-rust-local@hk shadowsocks-rust-local@proton shadowsocks-rust-server@main shadowsocks-rust-server@proton"

ss_json() { # port
	printf '{"server":"::","server_port":%s,"method":"2022-blake3-aes-256-gcm","password":"%s","mode":"tcp_and_udp","no_delay":true}\n' "$1" "$KEY"
}

down() {
	# each by itself: with one among them that does not exist none is stopped
	for u in $UNITS bpfroute-kept bpfroute; do systemctl stop $u 2>/dev/null; done
	pkill -f "$T/world.py" || true; pkill -f "$T/dns.py" || true; pkill -f "$T/phone.py" || true; pkill -f "$RUN/" || true
	nft destroy table inet KILLSWITCH
	for n in $NS; do ip netns del $n 2>/dev/null; done
	for l in eth0 eth1 wlan0 vz-nspawn vb-c1 vb-c2; do ip link del $l 2>/dev/null; done
	rm -rf $RUN /etc/systemd/network/*
	true
}

# the users, groups and units that the packages of the real machines bring
accounts() {
	local k

	for k in ss-local ss-server; do
		id $k > /dev/null 2>&1 || useradd -r -M -s /usr/bin/nologin -U $k
	done
	id b > /dev/null 2>&1 || useradd -m b
	for k in tproxy-direct tproxy-hk tproxy-proton; do groupadd -rf $k; done
	for k in local server; do
		cat > /etc/systemd/system/shadowsocks-rust-$k@.service <<-E
		[Unit]
		After=network.target
		[Service]
		User=ss-$k
		Group=ss-$k
		NoNewPrivileges=yes
		AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
		ExecStart=/usr/bin/ss$k --log-without-time -c /etc/shadowsocks-rust/$k/%i.json
		E
	done
	mkdir -p /etc/systemd/system/shadowsocks-rust-server@proton.service.d
	printf '[Service]\nGroup=tproxy-proton\nSupplementaryGroups=ss-server\n' \
		> /etc/systemd/system/shadowsocks-rust-server@proton.service.d/group.conf
	systemctl daemon-reload
}

links() {
	for n in $NS; do ip netns add $n; ip -n $n link set lo up; done
	ip netns exec w sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

	ip link add eth0 type veth peer name eth0 netns w
	ip -n w addr add 10.99.0.1/24 dev eth0; ip -n w addr add fd99::1/64 dev eth0 nodad; ip -n w link set eth0 up
	for a in $W4; do ip -n w addr add $a/32 dev lo; done
	for a in $W6; do ip -n w addr add $a/128 dev lo nodad; done

	i=0
	for x in xm xh xp; do
		i=$((i + 1))
		ip -n w link add $x type veth peer name eth0 netns $x
		ip -n w addr add 45.76.$i.1/24 dev $x; ip -n w addr add 2001:19f0:$i::1/64 dev $x nodad; ip -n w link set $x up
		ip -n $x addr add 45.76.$i.2/24 dev eth0; ip -n $x addr add 2001:19f0:$i::2/64 dev eth0 nodad; ip -n $x link set eth0 up
		ip -n $x route add default via 45.76.$i.1; ip -n $x -6 route add default via 2001:19f0:$i::1
	done

	ip -n w link add p type veth peer name eth0 netns p
	ip -n w addr add 99.99.99.1/24 dev p; ip -n w addr add 2a00:99::1/64 dev p nodad; ip -n w link set p up
	ip -n p addr add 99.99.99.2/24 dev eth0; ip -n p addr add 2a00:99::2/64 dev eth0 nodad; ip -n p link set eth0 up
	ip -n p route add default via 99.99.99.1; ip -n p -6 route add default via 2a00:99::1

	ip link add vz-nspawn type bridge
	for c in c1 c2; do
		ip link add vb-$c type veth peer name host0 netns $c
		ip link set vb-$c master vz-nspawn up
		ip -n $c link set host0 up
	done
	ip link add wlan0 type veth peer name wlan0 netns g
	ip -n g link set wlan0 up
}

host() {
	rm -f /etc/systemd/system/systemd-networkd.service; systemctl daemon-reload
	mkdir -p /etc/systemd/network/80-container-vz.network.d
	cp $U/etc/systemd/network/10-hostapd.network /etc/systemd/network/
	cp $U/etc/systemd/network/80-container-vz.network.d/override.conf /etc/systemd/network/80-container-vz.network.d/
	cat > /etc/systemd/network/20-wired.network <<-E
	[Match]
	Name=eth0
	[Network]
	Address=10.99.0.2/24
	Address=fd99::2/64
	Gateway=10.99.0.1
	Gateway=fd99::1
	DNS=114.114.114.114
	IPv6AcceptRA=no
	E
	systemctl restart systemd-networkd

	sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=2
	for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
		case $f in */all/*) ;; *) echo 2 > $f ;; esac
	done
	ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
	sed -i "s/^hosts:.*/$(grep ^hosts: /usr/share/factory/etc/nsswitch.conf)/" /etc/nsswitch.conf
	systemctl restart systemd-resolved

	for i in $(seq 150); do
		ip -4 -o addr show vz-nspawn | grep -q 'inet 192' && ip -6 route show default | grep -q fd99 &&
			! ip -6 addr show dev eth0 | grep -q tentative && ip -n c1 -6 route show default | grep -q . &&
			ip -n g -6 route show default | grep -q . && break
		sleep 0.2
	done
	VZ4=$(ip -4 -o addr show vz-nspawn | awk '$4 ~ /^192/ {print $4}' | cut -d/ -f1)
	ip -n c1 addr add ${VZ4%.*}.10/24 dev host0; ip -n c2 addr add ${VZ4%.*}.20/24 dev host0
	ip -n g addr add 192.168.66.10/24 dev wlan0
	for c in c1 c2; do ip -n $c route add default via $VZ4; done
	ip -n g route add default via 192.168.66.1

	mkdir -p /etc/shadowsocks-rust/local /etc/shadowsocks-rust/server
	i=0
	for o in main hk proton; do
		i=$((i + 1))
		printf '{"locals":[{"protocol":"redir","local_address":"::","local_port":%s,"mode":"tcp_and_udp","tcp_redir":"tproxy","udp_redir":"tproxy"}],"server":"45.76.%s.2","server_port":8388,"method":"2022-blake3-aes-256-gcm","password":"%s","mode":"tcp_and_udp","no_delay":true}\n' \
			$((34683 + i)) $i "$KEY" > /etc/shadowsocks-rust/local/$o.json
	done
	ss_json 10000 > /etc/shadowsocks-rust/server/main.json
	ss_json 10001 > /etc/shadowsocks-rust/server/proton.json
	chgrp ss-local /etc/shadowsocks-rust/local/*.json; chgrp ss-server /etc/shadowsocks-rust/server/*.json
	chmod 640 /etc/shadowsocks-rust/*/*.json

	cp $U/etc/nftables.conf /etc/nftables.conf
}

world() {
	mkdir -p $RUN; : > $RUN/world.log; : > $RUN/dns.log
	pkill -f "$T/world.py" || true; pkill -f "$T/dns.py" || true; pkill -f "$T/phone.py" || true; pkill -f "$RUN/" || true
	ip netns exec w python3 $T/world.py $RUN/world.log 10.99.0.1 fd99::1 $W4 $W6 > $RUN/world.out 2>&1 &
	ip netns exec w python3 $T/dns.py $RUN/dns.log 1.1.1.1 1.0.0.1 8.8.8.8 114.114.114.114 10.2.0.1 2606:4700:4700::1111 2001:4860:4860::8888 2a07:b944::2:1 > $RUN/dns.out 2>&1 &
	i=0
	for x in xm xh xp; do
		i=$((i + 1))
		ss_json 8388 > $RUN/exit-$x.json
		ip netns exec $x ssserver --log-without-time -c $RUN/exit-$x.json > $RUN/exit-$x.log 2>&1 &
	done
	ip netns exec xm python3 $T/world.py $RUN/world.log 45.76.1.2 2001:19f0:1::2 > $RUN/world-xm.out 2>&1 &

	phone() { # name server_port socks_port port,address,port...
		local name=$1 port=$2 socks=$3; shift 3
		printf '{"locals":[{"local_address":"127.0.0.1","local_port":%s,"mode":"tcp_and_udp"}],"server":"10.99.0.2","server_port":%s,"method":"2022-blake3-aes-256-gcm","password":"%s","mode":"tcp_and_udp","no_delay":true}\n' \
			$socks $port "$KEY" > $RUN/phone-$name.json
		ip netns exec p sslocal --log-without-time -c $RUN/phone-$name.json > $RUN/phone-$name.log 2>&1 &
		ip netns exec p python3 $T/phone.py $socks "$@" > $RUN/phone-$name.out 2>&1 &
	}
	phone main 10000 1080 7001,8.8.8.8,80 7002,220.181.38.148,80 7003,8.8.8.8,853 7004,8.8.8.8,53 \
		7005,tun.example.com,80 7006,tun.reddit.com,80 7007,2001:4860:4860::8888,80 7008,8.8.8.8,3478
	phone proton 10001 1081 7101,8.8.8.8,80 7102,220.181.38.148,80
	sleep 2
}

# What the configuration has for the servers and for the clients.
proxy() { # name number dns
	if [ "$OWN" ]; then
		printf '%s {\n\t\ttype = shadowsocks\n\t\tserver = %s\n\t\tserver_port = 8388\n\t\tkey = test.key\n\t\tport = %s\n\t\tdns = %s\n\t}\n' \
			$1 $([ $2 = 2 ] && echo 2001:19f0:2::2 || echo 45.76.$2.2) $((34683 + $2)) "$3"
	else
		printf '%s {\n\t\ttype = tproxy\n\t\tport = %s\n\t\tdns = %s\n\t\towner = ss-local\n\t}\n' \
			$1 $((34683 + $2)) "$3"
	fi
}

inbounds() {
	[ "$OWN" ] || return
	printf 'inbound {\n'
	printf '\t%s {\n\t\ttype = shadowsocks\n\t\tport = %s\n\t\tkey = test.key\n\t}\n' main 10000 proton 10001
	printf '}\n'
}

setup() { # [outbound of the hotspot, or like-host]
	local hotspot="iifname(wlan0) -> ${1:-direct}"

	[ "${1:-}" = like-host ] && hotspot=
	make -s -C $T/../.. install || exit 1
	systemctl daemon-reload
	cat $T/cn-v4.txt $T/cn-v6.txt > /var/lib/bpfroute/cn.ip
	printf 'baidu.com\n' > /var/lib/bpfroute/cn.domain
	cp /usr/bin/python3 $RUN/probe-proc
	(umask 077; echo $KEY > /etc/bpfroute/test.key)
	if [ "$OWN" ]; then
		servers='inbound(main, proton)' of_proton='inbound(proton)'
		systemctl stop $UNITS
		UNITS=shadowsocks-rust-local@proton
	else
		servers='skgid(ss-server)' of_proton=
	fi
	cat > /etc/bpfroute/bpfroute.conf <<EOF
global {
	not-ready = reject
	lan       = ${LAN-wlan0, vz-nspawn}
	dns-cache = 4096
	mark {
		tproxy = 1
		direct = 2
		hijack = 4
	}
	rule {
		priority = 900
		table    = 100
	}
	monitor {
		address = 127.0.0.1
		port    = 7799
	}
}

$(inbounds)

outbound {
	direct {
		type = direct
		dns  = 127.0.0.53
	}
	$(proxy main 1 "1.1.1.1, 1.0.0.1")
	$(proxy hk 2 "1.1.1.1, 2606:4700:4700::1111")
	proton {
		type = tproxy
		port = 34686
		dns  = 10.2.0.1, 2a07:b944::2:1
	}
}

set {
	ipset private {
		0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
		172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24
		192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24
		224.0.0.0/3
		::/3 4000::/2 8000::/1
	}
	ipset vps {
		45.76.1.2 45.76.2.2 45.76.3.2
		2001:19f0:1::2 2001:19f0:2::2 2001:19f0:3::2
	}
	ipset cn {
		file(cn.ip)
	}
	domain cn {
		file(cn.domain)
	}
	domain reddit {
		reddit.com redd.it redditmedia.com redditstatic.com
	}
}

dns {
${UNIX-	proc(resolvectl)                              -> pass
	unix(/run/systemd/resolve/io.systemd.Resolve) -> reject}
	skuid(systemd-resolve)                        -> pass
	dport(53)                                     -> hijack
}

# a line longer than any buffer somebody might read it into: $(printf 'x%.0s' $(seq 600))
route {
	skuid(systemd-resolve) -> direct
	iifname(vz-nspawn) {
		smac($(ip -n c2 -br link show host0 | awk '{print $3}')) -> proton
		dport(853)               -> reject
	}
	$hotspot
	skgid(tproxy-direct, ss-local) -> direct
	skgid(tproxy-hk)               -> hk
	skgid(tproxy-proton)           -> proton
	$([ -z "$OWN" ] || echo "$of_proton -> proton")
	$servers {
		dport(853) -> reject
	}
	proc(probe-proc) && dport(443) -> hk
	dport(3478, 5349, 19302)   -> reject
	domain(refused.example)    -> reject
	domain(hltv.org, @reddit)  -> proton
	domain(@cn)                -> direct
	daddr(@private, @vps, @cn) -> direct
	final                      -> main
}
EOF
	nft -f /etc/nftables.conf
	systemctl restart bpfroute && systemctl restart $UNITS
}

case $1 in
up) down 2>/dev/null; set -e; accounts; links; host; world ;;
down) down 2>/dev/null ;;
world) world ;;
bpfroute) setup "${@:2}" ;;
esac
