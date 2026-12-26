#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# CF: each mistake is refused, with the line and the reason. conf.sh PROGRAM
key='AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='
dir=$(mktemp -d); trap 'rm -r "$dir"' EXIT
n=0; failed=0
echo "KTAP version 1"

# try WHAT EXPECTED < CONFIG; nothing expected: it is good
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
try "a server" "" <<< "$server"
try "all there is, comments, blank lines, tabs" "" << END
# comment
	file = 18446744073709551615
	origin = yes # another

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
try "nothing" "neither server nor client" <<< ""
try "unknown at the top" "c:1: unknown 'x'" <<< "x = 1"
try "no value" "c:1: 'origin' has no value" <<< "origin ="
try "no =" "c:1: expected KEY = VALUE" <<< "origin yes"
try "origin maybe" "c:1: origin is yes or no" <<< "origin = maybe"
try "unknown block" "c:1: expected server NAME" <<< "relay a {"
try "no name" "c:1: a name has 1 to 31" <<< "server {"
try "name of 32" "c:1: a name has 1 to 31" <<< "server aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa {"
try "name with a space" "c:1: a name is one word" <<< "server a b {"
try "not closed" "c:3: the last block" <<< "$(echo "$server" | head -3)"
try "closed twice" "c:5: expected KEY" <<< "$server
}"
try "block in a block" "c:2: expected KEY" <<< "server a {
server b {"
try "no key" "c:3: server 'a' needs" <<< "server a {
listen = 1
}"
try "no listen" "c:3: server 'a' needs" <<< "server a {
key = $key
}"
try "client without server" "c:4: client 'a' needs" <<< "client a {
port = 1
key = $key
}"
try "same name" "c:8: there is a server 'a' already" <<< "$server
$server"
try "server and client may have the same" "" <<< "$server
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
try "server by name" "c:2: not an address" <<< "client a {
server = example.com:8443"
try "server without port" "c:2: expected ADDRESS:PORT" <<< "client a {
server = 192.0.2.1"
try "twice" "c:3: 'listen' is there twice" <<< "server a {
listen = 1
listen = 2"
try "key too short" "c:2: a key is" <<< "server a {
key = AAECAwQFBgcICQoLDA0ODw=="
try "two keys, SIP023" "c:2: a key is" <<< "server a {
key = $key:$key"
try "unknown in server" "c:2: unknown 'port'" <<< "server a {
port = 1"
try "unknown in client" "c:2: unknown 'listen'" <<< "client a {
listen = 1"
try "line too long" "c:1: line too long" <<< "# $(printf '%01100d' 0)"
try "last line without its end" "" << END
$server
$(printf '# x')
END
n=$((n + 1))
if "$program" -t -c "$dir/none" 2>&1 | grep -q "No such file"; then
	echo "ok $n [CF] no file"
else
	echo "not ok $n [CF] no file"; failed=$((failed + 1))
fi
echo "1..$n
# Totals: pass:$((n - failed)) fail:$failed"
[ $failed = 0 ]
