#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# conf.sh PROGRAM: CF, errors in the configuration are reported with line and reason
key='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='
dir=$(mktemp -d); trap 'rm -r "$dir"' EXIT
n=0; failed=0
echo "KTAP version 1"

# try DESCRIPTION ERROR < CONFIG, with an empty ERROR for a valid configuration
try() {
	n=$((n + 1))
	cat > "$dir/c"
	out=$("$program" -t -c "$dir/c" 2>&1)
	status=$?
	if [ -z "$2" ]; then
		[ $status = 0 ] && [ -z "$out" ]
	else
		[ $status = 1 ] && case $out in
		*"$2"*) ;;
		*) false ;;
		esac
	fi && case $out in *AAEC*) false ;; esac
	if [ $? = 0 ]; then
		echo "ok $n [CF] $1"
	else
		echo "not ok $n [CF] $1: $status: $out"
		failed=$((failed + 1))
	fi
}

program=$1
server="server a {
listen = 10000
key = $key
}"
try "one server" "" <<< "$server"
try "all settings, comments, blank lines, tabs" "" << END
# comment
	origin = yes # another
	log-level = debug

server 手机:"1"/a {
	listen=192.0.2.1:1
	key = $key
}
server b {
	listen = [2001:db8::1]:65535
	key    = $key
}
client a {
	port   = 34684
	server = 198.51.100.1:8443
	key    = $key
}
END
try "client that resolves the name of its server" "" << END
client a {
	port     = 34684
	server   = [::]:8443
	name     = vps.example.com
	resolver = 127.0.0.53:53
	resolver = 9.9.9.9:53
	resolver = [2620:fe::fe]:53
	resolver = 192.0.2.1:5353
	outbound = direct
	key      = $key
}
END
# client DESCRIPTION ERROR LINES: a client section with additional lines
client() {
	try "$1" "$2" <<< "client a {
port = 34684
key = $key
$3
}"
}
client "name, resolver and address" "" "server = 192.0.2.1:8443
name = a
resolver = 192.0.2.2:53"
client "name without a resolver" "c:6: client 'a' requires both name and resolver" "server = [::]:8443
name = a.example"
client "resolver without a name" "c:6: client 'a' requires both name and resolver" "server = 192.0.2.1:8443
resolver = 192.0.2.2:53"
client "neither address nor name" "c:5: client 'a' requires the address" "server = [::]:8443"
client "five resolvers" "c:8: more than 4 resolvers" "$(printf 'resolver = 192.0.2.2:53\n%.0s' 1 2 3 4 5)
server = [::]:8443"
client "resolver given by name" "c:4: not an address" "resolver = dns.example:53"
client "two names" "c:5: duplicate 'name'" "name = a.example
name = a.example"
client "invalid name" "c:4: not a domain name" "name = a..example"
client "label of 64" "c:4: not a domain name" "name = $(printf '%064d' 0).example"
client "name of 254" "c:4: not a domain name" "name = $(printf 'a.%.0s' $(seq 126))bb"
client "name of 253" "" "server = [::]:8443
resolver = 192.0.2.2:53
name = $(printf 'a.%.0s' $(seq 126))b"
client "two outbounds" "c:5: duplicate 'outbound'" "outbound = a
outbound = b"
client "outbound name too long" "c:4: name too long" "outbound = $(printf '%032d' 0)"
try "empty file" "neither server nor client" <<< ""
try "unknown global key" "c:1: unknown 'x'" <<< "x = 1"
try "missing value" "c:1: missing value for 'origin'" <<< "origin ="
try "missing =" "c:1: expected KEY = VALUE" <<< "origin yes"
try "origin maybe" "c:1: origin must be yes or no" <<< "origin = maybe"
for v in err warning notice info debug; do
	try "log-level $v" "" <<< "log-level = $v
$server"
done
try "log-level 7" "c:1: log-level must be err, warning" <<< "log-level = 7"
try "unknown block" "c:1: expected server NAME" <<< "relay a {"
try "missing name" "c:1: names must have 1 to 31" <<< "server {"
try "name of 32" "c:1: names must have 1 to 31" <<< "server aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa {"
try "name with a space" "c:1: names must not contain spaces" <<< "server a b {"
try "block not closed" "c:3: missing '}'" <<< "$(echo "$server" | head -3)"
try "extra closing brace" "c:5: expected KEY" <<< "$server
}"
try "nested block" "c:2: expected KEY" <<< "server a {
server b {"
try "missing key" "c:3: server 'a' requires" <<< "server a {
listen = 1
}"
try "missing listen" "c:3: server 'a' requires" <<< "server a {
key = $key
}"
try "client without server" "c:4: client 'a' requires" <<< "client a {
port = 1
key = $key
}"
try "duplicate name" "c:8: duplicate server 'a'" <<< "$server
$server"
try "server and client with the same name" "" <<< "$server
client a {
port = 1
server = 192.0.2.1:1
key = $key
}"
for v in 0 65536 -1 +1 1x 99999999999999999999; do
	try "port $v" "c:2: '$v' is not a port" <<< "server a {
listen = $v"
done
for v in x:1 192.0.2:1 [192.0.2.1]:1 2001:db8::1:1 []:1 [::1:1 :1; do
	try "address $v" "c:2: not an address" <<< "server a {
listen = $v"
done
try "server given by name" "c:2: not an address" <<< "client a {
server = example.com:8443"
try "server without port" "c:2: expected ADDRESS:PORT" <<< "client a {
server = 192.0.2.1"
try "several listening addresses" "" <<< "server a {
listen = 0.0.0.0:1
listen = [::]:1
listen = 192.0.2.1:2
key = $key
}"
try "duplicate key setting" "c:3: duplicate 'key'" <<< "server a {
key = $key
key = $key"
try "key too short" "c:2: not a key" <<< "server a {
key = AAECAwQFBgcICQoLDA0ODw=="
try "two keys, SIP023" "c:2: not a key" <<< "server a {
key = $key:$key"
try "unknown key in server" "c:2: unknown 'port'" <<< "server a {
port = 1"
try "unknown key in client" "c:2: unknown 'listen'" <<< "client a {
listen = 1"
try "line too long" "c:1: line too long" <<< "# $(printf '%01100d' 0)"
try "no newline at the end of the file" "" << END
$server
$(printf '# x')
END
n=$((n + 1))
if "$program" -t -c "$dir/none" 2>&1 | grep -q "No such file"; then
	echo "ok $n [CF] missing file"
else
	echo "not ok $n [CF] missing file"; failed=$((failed + 1))
fi
echo "1..$n
# Totals: pass:$((n - failed)) fail:$failed"
[ $failed = 0 ]
