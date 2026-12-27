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

cases "[CONF-16]" "$@" <<'L'
ve-*|wg0|ve-*|
ve-*|wg0|ve-a|
ve-*|wg0|ve-a*|
ve-*|wg0|ve-|
v*|wg0|ve-*|
ve-*, vz-*, wlan0|wg0|vz-nspawn|
ve-a, ve-b*|wg0|ve-b*|
ve-*|v|ve-*|
ve-*|ve|ve-*|
abcdefghijklmn*|wg0|abcdefghijklmno|
abcdefghijklmn*|wg0|abcdefghijklmn*|
\0347\0275*|wg0|\0347\0275\0221|
abcdefghijklmno*|wg0|br0|abcdefghijklmno*: not an interface name
br0|wg0|abcdefghijklmno*|abcdefghijklmno*: not an interface name
*|wg0|br0|*: expected the beginning of the names before it
br0|wg0|*|*: expected the beginning of the names before it
v*e|wg0|br0|v*e: the only wildcard is a * at the end
*-ve|wg0|br0|*-ve: the only wildcard is a * at the end
ve-**|wg0|br0|ve-**: the only wildcard is a * at the end
**|wg0|br0|**: the only wildcard is a * at the end
ve-?|wg0|br0|ve-?: the only wildcard is a * at the end
ve-?*|wg0|br0|ve-?*: the only wildcard is a * at the end
ve-[ab]|wg0|br0|ve-[ab]: the only wildcard is a * at the end
ve-[a]*|wg0|br0|ve-[a]*: the only wildcard is a * at the end
"ve-*"|wg0|br0|"ve-*": the only wildcard is a * at the end
ve-*|wg0|v*a|v*a: the only wildcard is a * at the end
ve-*|wg0|ve-?|ve-?: the only wildcard is a * at the end
ve-*|wg0|ve-[ab]|ve-[ab]: the only wildcard is a * at the end
ve/*|wg0|br0|ve/*: not an interface name
ve:*|wg0|br0|ve:*: not an interface name
l*|wg0|br0|l*: lo cannot be specified in lan
lo*|wg0|br0|lo*: lo cannot be specified in lan
lo|wg0|br0|lo: lo cannot be specified in lan
lon*, lo-*|wg0|lon*|
ve-*, ve-*|wg0|ve-*|duplicate ve-*
ve-*, ve-a|wg0|ve-*|ve-* and ve-a in lan overlap
ve-a, ve-*|wg0|ve-*|ve-a and ve-* in lan overlap
ve-*, ve-a*|wg0|ve-*|ve-* and ve-a* in lan overlap
ve-a*, br0, v*|wg0|ve-*|ve-a* and v* in lan overlap
ve-*|wg0|v*|iifname(v*): v* is not in lan
ve-*|wg0|ve|iifname(ve): ve is not in lan
ve-*|wg0|Ve-a|iifname(Ve-a): Ve-a is not in lan
ve-a, ve-b|wg0|ve-*|iifname(ve-*): ve-* is not in lan
ve-a*, ve-b*|wg0|ve-*|iifname(ve-*): ve-* is not in lan
br0|wg*|br0|wg*: expected the name of one interface, without wildcards
br0|*|br0|*: expected the name of one interface, without wildcards
br0|w?0|br0|w?0: expected the name of one interface, without wildcards
w*|wg0|w*|wg0 cannot be specified in oifname, it is in lan
a1*, a2*, a3*, a4*, a5*, a6*, a7*, a8*, a9*, b1*, b2*, b3*, b4*, b5*, b6*, b7*|wg0|b7*|
a1*, a2*, a3*, a4*, a5*, a6*, a7*, a8*, a9*, b1*, b2*, b3*, b4*, b5*, b6*, b7*, b8|wg0|b7*|more than 16 interfaces in lan
L

exit $bad
