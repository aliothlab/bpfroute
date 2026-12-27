#!/bin/bash
# ifname.sh COMMAND...: what the command says of the names of interfaces. Each
# line below is one good configuration with these names in it: lan, oifname, the
# condition iifname() of a rule and of a block; then the message that it is
# refused with, or nothing if it is accepted.
T=$(mktemp -d)
trap 'rm -rf $T' EXIT
bad=0

config() { # LAN OIFNAME IIFNAME
	cat <<-C
	global {
		lan = $1
		rule {
			priority = 900
		}
	}
	outbound {
		direct {
			type = direct
			dns  = 192.0.2.1
		}
		vpn {
			type    = direct
			oifname = $2
			mark    = 8
			table   = 101
			dns     = 192.0.2.2
		}
	}
	dns {
		iifname($3) && dport(53) -> hijack
	}
	route {
		iifname($3) -> vpn
		iifname($3) {
			dport(80) -> direct
		}
		final       -> direct
	}
	C
}

cases() { # [ID] COMMAND..., the lines on standard input
	local id=$1 pass=0 fail=0 lan oifname iifname want out rc

	shift
	while IFS='|' read -r lan oifname iifname want; do
		[ "$lan" ] || continue
		config "$(printf %b "$lan")" "$(printf %b "$oifname")" "$(printf %b "$iifname")" > "$T/one.conf"
		out=$("$@" "$T/one.conf" 2>&1); rc=$?
		if [ "$want" ]; then
			[ $rc = 1 ] && grep -qF -- "$want" <<< "$out" && grep -qE '^bpfroute: config: /[^ ]*:[0-9]+: ' <<< "$out"
		else
			[ $rc = 0 ]
		fi && pass=$((pass + 1)) || { fail=$((fail + 1)); echo "# FAIL $lan|$oifname|$iifname: rc=$rc $out"; }
	done
	[ $fail = 0 ] && [ $pass -gt 0 ] && out=ok || { out="not ok"; bad=1; }
	echo "$out $id $pass passed, $fail failed"
}

cases "[CONF-15]" "$@" <<'L'
br0|wg0|br0|
abcdefghijklmno|wg0|abcdefghijklmno|
br0|abcdefghijklmno|br0|
eth0.100, br-1_2+3@4, ...|wg0|...|
\0347\0275\0221|wg0|\0347\0275\0221|
abcdefghijklmnop|wg0|br0|abcdefghijklmnop: not an interface name
br0|abcdefghijklmnop|br0|abcdefghijklmnop: not an interface name
br0|wg0|abcdefghijklmnop|abcdefghijklmnop: not an interface name
.|wg0|br0|.: not an interface name
br0|.|br0|.: not an interface name
br0|wg0|.|.: not an interface name
..|wg0|br0|..: not an interface name
br0|..|br0|..: not an interface name
br0|wg0|..|..: not an interface name
a/b|wg0|br0|a/b: not an interface name
br0|a/b|br0|a/b: not an interface name
br0|wg0|a/b|a/b: not an interface name
br0:1|wg0|br0|br0:1: not an interface name
br0|wg0:1|br0|wg0:1: not an interface name
br0|wg0|br0:1|br0:1: not an interface name
br%d|wg0|br0|br%d: not an interface name
br0|wg%d|br0|wg%d: not an interface name
br0|wg0|br%d|br%d: not an interface name
a\vb|wg0|br0|not an interface name
a\fb|wg0|br0|not an interface name
\0303\0240|wg0|br0|not an interface name
L

exit $bad
