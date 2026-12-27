#!/bin/bash
# conf.sh COMMAND...: the command accepts every ok-*.conf and refuses every
# bad-*.conf with the message its first line names, at a line of the file.
D=$(cd "$(dirname "$0")/conf" && pwd)
T=$(mktemp -d)
trap 'rm -rf $T' EXIT
key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
umask 077
echo $key > "$T/good"; printf %s $key > "$T/no-newline"
cp "$T/good" "$T/open"; chmod 640 "$T/open"
printf '%s\n\n' $key > "$T/two-lines"; echo $key:$key > "$T/two-keys"; : > "$T/empty"
echo ${key%8=}9= > "$T/more-bits"; echo AAECAwQFBgcICQoLDA0ODw== > "$T/short"
pass=0; fail=0
for f in "$D"/*.conf; do
	n=$(basename "$f")
	sed "s|DIR/|$D/|g; s|KEYS/|$T/|g" "$f" > "$T/$n"
	out=$("$@" "$T/$n" 2>&1); rc=$?
	case $n in
	ok-*) [ $rc = 0 ] && ok=1 || ok=0 ;;
	bad-*) want=$(sed -n '1s/^# error: //p' "$f")
		[ $rc = 1 ] && grep -qF -- "$want" <<<"$out" && grep -qE '^bpfroute: config: /[^ ]*:[0-9]+: ' <<<"$out" && ok=1 || ok=0 ;;
	esac
	if [ $ok = 1 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf '# FAIL %s: rc=%s %s\n' "$n" "$rc" "$out"; fi
	grep -qF AAECAw <<<"$out" && { fail=$((fail + 1)); echo "# FAIL $n: says a key"; }
	[ "$V" ] && printf '%-34s %s\n' "$n" "$out"
done
{ printf 'outbound {\n\tdirect {\n\t\ttype = direct\n\t\tdns = none\n\t}\n}\nroute {\n'
  for i in $(seq 65); do printf '\tdport(%s) -> direct\n' $i; done
  printf '\tfinal -> direct\n}\n'; } > "$T/many.conf"
out=$("$@" "$T/many.conf" 2>&1)
if [ $? = 1 ] && grep -q "more than 64" <<<"$out"; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "# FAIL 65 conditions: $out"; fi
[ $fail = 0 ] && ok=ok || ok="not ok"
echo "$ok [CONF-01] $pass passed, $fail failed"
bad=$fail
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
