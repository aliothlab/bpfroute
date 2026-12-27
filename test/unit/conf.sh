#!/bin/bash
# conf.sh COMMAND...: the command accepts every ok-*.conf and refuses every
# bad-*.conf with the message its first line names, at a line of the file.
# Their names say to which case of the plan they belong.
D=$(cd "$(dirname "$0")/conf" && pwd)
T=$(mktemp -d)
trap 'rm -rf $T' EXIT
key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
umask 077
echo $key > "$T/good"; printf %s $key > "$T/no-newline"
cp "$T/good" "$T/open"; chmod 640 "$T/open"
printf '%s\n\n' $key > "$T/two-lines"; echo $key:$key > "$T/two-keys"; : > "$T/empty"
echo ${key%8=}9= > "$T/more-bits"; echo AAECAwQFBgcICQoLDA0ODw== > "$T/short"
declare -A passed failed
for f in "$D"/*.conf; do
	n=$(basename "$f")
	sed "s|DIR/|$D/|g; s|KEYS/|$T/|g" "$f" > "$T/$n"
	out=$("$@" "$T/$n" 2>&1); rc=$?
	case $n in
	ok-*) [ $rc = 0 ] && ok=1 || ok=0 ;;
	bad-*) want=$(sed -n '1s/^# error: //p' "$f")
		[ $rc = 1 ] && grep -qF -- "$want" <<<"$out" && grep -qE '^bpfroute: config: /[^ ]*:[0-9]+: ' <<<"$out" && ok=1 || ok=0 ;;
	esac
	case $n in
	*-oifname*) id="[CONF-14]" ;;
	*-listen.conf) id="[CONF-09]" ;;
	bad-inbound-port-* | bad-inbound-address-* | bad-inbound-no-port.conf) id="[CONF-08]" ;;
	*-monitor*) id="[CONF-10]" ;;
	bad-inbound-covered-*) id="[CONF-11]" ;;
	bad-inbound-conflict-*) id="[CONF-12]" ;;
	ok-inbound-*) id="[CONF-13]" ;;
	*) id="[CONF-01]" ;;
	esac
	grep -qF AAECAw <<<"$out" && ok=0 && echo "# FAIL $n: says a key"
	if [ $ok = 1 ]; then passed[$id]=$((passed[$id] + 1)); else failed[$id]=$((failed[$id] + 1)); printf '# FAIL %s: rc=%s %s\n' "$n" "$rc" "$out"; fi
	[ "$V" ] && printf '%-34s %s\n' "$n" "$out"
done
{ printf 'outbound {\n\tdirect {\n\t\ttype = direct\n\t\tdns = none\n\t}\n}\nroute {\n'
  for i in $(seq 65); do printf '\tdport(%s) -> direct\n' $i; done
  printf '\tfinal -> direct\n}\n'; } > "$T/many.conf"
out=$("$@" "$T/many.conf" 2>&1)
rc=$? id="[CONF-01]"
if [ $rc = 1 ] && grep -q "more than 64" <<<"$out"; then passed[$id]=$((passed[$id] + 1)); else failed[$id]=$((failed[$id] + 1)); echo "# FAIL 65 conditions: $out"; fi
bad=0
for id in "[CONF-01]" "[CONF-08]" "[CONF-09]" "[CONF-10]" "[CONF-11]" "[CONF-12]" "[CONF-13]" "[CONF-14]"; do
	[ "${passed[$id]:-0}" -gt 0 ] && [ -z "${failed[$id]}" ] && ok=ok || ok="not ok"
	echo "$ok $id ${passed[$id]:-0} passed, ${failed[$id]:-0} failed"
	[ "$ok" = ok ] || bad=$((bad + 1))
done
pass=0; fail=0
rest='outbound {
	direct {
		type = direct
		dns  = none
	}
}
route {
	final -> direct
}'
# ahead LEVEL NOT-READY READ TEXT: what holds before the file is read; then it is
# read and says the same, or it has a mistake
ahead() {
	printf '%b\n%s\n' "$4" "$rest" > "$T/ahead.conf"
	got=$("${check[@]}" "$T/ahead.conf" 2>/dev/null | grep -E '^(ahead|log-level) ')
	want="ahead $1 $2"
	[ "$3" = good ] && want="$want
log-level $1 not-ready $2"
	if [ "$got" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "# FAIL ahead of ${4//$long/0...}: $got"; fi
}
check=("$@")
long=$(printf '%0600d' 0)
ahead 6 0 good ''
ahead 6 0 good 'global {\n}'
n=3
for level in err warning notice info debug; do
	ahead $n 0 good "global {\n\tlog-level = $level\n}"
	n=$((n + 1))
done
ahead 7 1 good '# x\n\nglobal { # {\n\tnot-ready=reject\n\tmonitor {\n\t\taddress = 127.0.0.1\n\t\tport = 7799\n\t}\n  log-level=debug# }\n}'
ahead 4 1 good "global {\n# $long } \n\tlog-level = warning\n# $long }\n\tnot-ready = reject\n}"
ahead 4 1 bad 'global {\n\tnonsense\n\tlog-level = warning\n\tnot-ready = reject\n}'
ahead 4 0 bad 'global {\n\tlog-level = warning\n}\nnonsense'
ahead 6 0 bad 'global {\n\tlog-level = 7\n}'
ahead 6 0 bad 'global {\n\tlog-level = DEBUG\n}'
ahead 6 0 bad 'global {\n\tmonitor {\n\t\tlog-level = debug\n\t}\n}'
ahead 6 0 bad 'log-level = debug'
[ $fail = 0 ] && ok=ok || ok="not ok"
echo "$ok [CONF-07] $pass passed, $fail failed"
bad=$((bad + fail))
pass=0; fail=0
while read -r _ _ names port want; do
	got=$("$@" "$D/ok-must.conf" "$names" "${port%:}" | sed -n 's/^rule //p')
	if [ "$got" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "# FAIL asked $names, port $port $got"; fi
done < <(grep '^# asked ' "$D/ok-must.conf")
[ $fail = 0 ] && [ $pass -gt 0 ] && ok=ok || ok="not ok"
echo "$ok [CONF-04] $pass passed, $fail failed"
bad=$((bad + fail))
got=$(for n in ok-shadowsocks ok-shadowsocks-name ok-server-resolver; do "$@" "$T/$n.conf" | sed -n 's/^server //p'; done)
if [ "$got" = '00000000000000000000ffffc0000201 port 8443 - -
20010db8000000000000000000000001 port 8443 - -
20010db8000000000000000000000007 port 8443 vps-main -
20010db8000000000000000000000007 port 8443 vps-main -
00000000000000000000000000000000 port 8443 vps.example.com other
20010db8000000000000000000000007 port 8443 vps-main other
20010db8000000000000000000000001 port 8443 - other' ]; then echo "ok [CONF-06] an address, a name, who is asked for it"; else bad=$((bad + 1)); echo "not ok [CONF-06] $got"; fi
[ $bad = 0 ]
