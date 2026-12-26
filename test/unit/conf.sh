#!/bin/bash
# conf.sh COMMAND...: the command accepts every ok-*.conf and refuses every
# bad-*.conf with the message its first line names, at a line of the file.
D=$(cd "$(dirname "$0")/conf" && pwd)
T=$(mktemp -d)
trap 'rm -rf $T' EXIT
pass=0; fail=0
for f in "$D"/*.conf; do
	n=$(basename "$f")
	sed "s|DIR/|$D/|g" "$f" > "$T/$n"
	out=$("$@" "$T/$n" 2>&1); rc=$?
	case $n in
	ok-*) [ $rc = 0 ] && ok=1 || ok=0 ;;
	bad-*) want=$(sed -n '1s/^# error: //p' "$f")
		[ $rc = 1 ] && grep -qF -- "$want" <<<"$out" && grep -qE '^bpfroute: config: /[^ ]*:[0-9]+: ' <<<"$out" && ok=1 || ok=0 ;;
	esac
	if [ $ok = 1 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf '# FAIL %s: rc=%s %s\n' "$n" "$rc" "$out"; fi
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
	n=$("$@" "$D/ok-must.conf" "$names" "${port%:}" | sed -n 's/^line //p')
	got=$(sed -n "${n:-0}{s/^\t*//;p}" "$D/ok-must.conf")
	if [ "$got" = "$want" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "# FAIL asked $names, port $port $got"; fi
done < <(grep '^# asked ' "$D/ok-must.conf")
[ $fail = 0 ] && [ $pass -gt 0 ] && ok=ok || ok="not ok"
echo "$ok [CONF-04] $pass passed, $fail failed"
[ $((bad + fail)) = 0 ]
