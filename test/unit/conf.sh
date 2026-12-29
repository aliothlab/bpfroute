#!/bin/bash
# conf.sh COMMAND...: check that COMMAND accepts every conf/ok-*.conf, and rejects
# every case in bad.conf with the message and line given there. With V=1, print the
# output for each.
D=$(cd "$(dirname "$0")/conf" && pwd)
T=$(mktemp -d)
trap 'rm -rf $T' EXIT
key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
umask 077
echo $key > "$T/good"; printf %s $key > "$T/no-newline"
cp "$T/good" "$T/open"; chmod 640 "$T/open"
printf '%s\n\n' $key > "$T/two-lines"; echo $key:$key > "$T/two-keys"; : > "$T/empty"
echo ${key%8=}9= > "$T/more-bits"; echo AAECAwQFBgcICQoLDA0ODw== > "$T/short"

# split bad.conf into bad/N, and list them in bad.list: N PLAN NAME LINE MESSAGE
mkdir "$T/bad"
awk -v T="$T" '
function begin() { file = T "/bad/" ++n; line = 0; outbound = route = 0; want = "" }
function end() {
	if (!alone && !outbound) printf "outbound {\n\tdirect {\n\t\ttype = direct\n\t\tdns = none\n\t}\n}\n" > file
	if (!alone && !route) printf "route {\n\tfinal -> direct\n}\n" > file
	close(file)
	print n, plan, name, at, want
}
/^### / { if (n) end(); begin(); plan = $2; name = $3; alone = $4; next }
!n || !length { next }
{ line++ }
i = index($0, "\t#! ") { want = substr($0, i + 4); at = line; $0 = substr($0, 1, i - 1) }
!length { next }
/^outbound \{/ { outbound = 1 }
/^route \{/ { route = 1 }
{ print > file }
END { end() }' "$D/../bad.conf" | sed "s|DIR/|$D/|g; s|KEYS/|$T/|g" > "$T/bad.list"
sed -i "s|DIR/|$D/|g; s|KEYS/|$T/|g" "$T"/bad/*

declare -A passed failed
# judge PLAN NAME OK OUT
judge() {
	local ok=$3
	grep -qF AAECAw <<<"$4" && ok=0 && echo "# FAIL $2: message contains a key"
	if [ "$ok" = 1 ]; then passed[$1]=$((passed[$1] + 1)); else failed[$1]=$((failed[$1] + 1)); printf '# FAIL %s: %s\n' "$2" "$4"; fi
	[ "$V" ] && printf '%-34s %s\n' "$2" "$4"
}
while read -r n plan name line want; do
	out=$("$@" "$T/bad/$n" 2>&1) && ok=0 || ok=$(($? == 1))
	case $want in "$D"/*) ;; *) want="$T/bad/$n:$line: $want" ;; esac
	grep -qxF -- "bpfroute: config: $want" <<<"$out" || ok=0
	judge "$plan" "$name" $ok "$out"
done < "$T/bad.list"
for f in "$D"/ok-*.conf; do
	n=$(basename "$f")
	sed "s|DIR/|$D/|g; s|KEYS/|$T/|g" "$f" > "$T/$n"
	out=$("$@" "$T/$n" 2>&1) && ok=1 || ok=0
	case $n in
	*-oifname*) plan="[CONF-14]" ;;
	*-stun.conf) plan="[CONF-18]" ;;
	*-or.conf) plan="[CONF-19]" ;;
	*-listen.conf) plan="[CONF-09]" ;;
	*-monitor*) plan="[CONF-10]" ;;
	ok-inbound-*) plan="[CONF-13]" ;;
	*) plan="[CONF-01]" ;;
	esac
	judge "$plan" "$n" $ok "$out"
done
{ printf 'outbound {\n\tdirect {\n\t\ttype = direct\n\t\tdns = none\n\t}\n}\nroute {\n'
  for i in $(seq 65); do printf '\tdport(%s) -> direct\n' $i; done
  printf '\tfinal -> direct\n}\n'; } > "$T/many.conf"
out=$("$@" "$T/many.conf" 2>&1)
[ $? = 1 ] && grep -q "more than 64" <<<"$out" && ok=1 || ok=0
judge "[CONF-01]" "65 conditions" $ok "$out"
# or-by-line.conf is equivalent, without || and without final in blocks
rules() { "$@" | sed -nE 's/^((route|dns|joined) [^ ]+ -> [^ ]+).*/\1/p'; }
want=$(rules "$@" "$D/or-by-line.conf") got=$(rules "$@" "$D/ok-or.conf")
[ "$want" ] && [ "$got" = "$want" ] && ok=1 || ok=0
judge "[CONF-19]" "same rules without ||" $ok "$(diff <(echo "$want") <(echo "$got"))"
want=$(sed -n 's/^# told: //p' "$D/ok-or.conf") got=$("$@" "$D/ok-or.conf" | sed -nE 's/^route [^ ]+ -> [^ ]+  //p')
[ "$got" = "$want" ] && ok=1 || ok=0
judge "[CONF-19]" "rules shown to the user" $ok "$(diff <(echo "$want") <(echo "$got"))"
bad=0
for id in "[CONF-01]" "[CONF-08]" "[CONF-09]" "[CONF-10]" "[CONF-11]" "[CONF-12]" "[CONF-13]" "[CONF-14]" "[CONF-18]" "[CONF-19]"; do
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
# ahead LEVEL NOT-READY RESULT TEXT: the settings read before parsing the file, and
# whether parsing gives the same ones or fails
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
	if [ "$got" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "# FAIL $names, port $port: $got"; fi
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
20010db8000000000000000000000001 port 8443 - other' ]; then echo "ok [CONF-06] server address, name and resolver"; else bad=$((bad + 1)); echo "not ok [CONF-06] $got"; fi
[ $bad = 0 ]
