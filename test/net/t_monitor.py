"""What bpfroute route and the monitor tell."""
import contextlib, itertools, pathlib, sys

from lib import *

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import events


class Row(dict):
    """an event, and when it came"""
    came = 0


class Stream:
    """the monitor's event stream; every event on it is held against doc/monitor.md"""
    wrong, count = [], 0
    marks = itertools.count(61000)

    def __init__(self, host="127.0.0.1:7799"):
        self.s = socket.create_connection(("127.0.0.1", 7799), timeout=3)
        self.s.sendall(f"GET /events HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
        self.buf = b""
        self.head = None
        self.book = events.Book()
        self.mine = set()

    def read(self, seconds=0.7, until=lambda rows: True):
        """What comes in this time, and what has been recorded by its end, however long the monitor takes: until it has
        told of a connection that is made for that. If it is not enough then, what comes until it is, unless nothing
        comes for fifteen seconds."""
        rows = self.take(seconds); end = time.time() + 15
        mark = next(self.marks); burst(CN[4], mark, 1)
        marked = lambda: {e["id"] for e in rows if e["t"] == "begin" and e["dport"] == mark}
        while not (marked() and until(rows)) and time.time() < end:
            more = self.take(0.1); rows += more
            if more:
                end = time.time() + 15
        self.mine |= marked()
        if not marked():
            check("the monitor tells of a connection, and is not silent for fifteen seconds before that", False, len(rows))
        return [e for e in rows if e.get("id") not in self.mine]

    def take(self, seconds):
        end = time.time() + seconds; out = []
        self.s.settimeout(0.1)
        while time.time() < end:
            try:
                d = self.s.recv(1 << 16)
            except (socket.timeout, TimeoutError):
                continue
            if not d:
                break
            came = time.time(); self.buf += d
            if self.head is None and b"\r\n\r\n" in self.buf:
                self.head, self.buf = self.buf.split(b"\r\n\r\n", 1)
            *lines, self.buf = self.buf.split(b"\n\n")
            for line in lines:
                if line.startswith(b"data: "):
                    out.append(Row(json.loads(line[6:]))); out[-1].came = came
                    self.book.add(out[-1])
        Stream.wrong += self.book.wrong; Stream.count += len(out)
        self.book.wrong = []
        return out


def over(rows, row):
    return bool(row) and any(e["t"] == "end" and e["id"] == row["id"] for e in rows)


@contextlib.contextmanager
def server_on(address, port, binary="/usr/bin/python3"):
    """A server like serve() of lib.py on one address, as a program of its own."""
    code = f"import sys; sys.path.insert(0, {str(pathlib.Path(__file__).resolve().parent)!r}); import lib; lib.serve({port}, {address!r})"
    p = subprocess.Popen([binary, "-c", code])
    for _ in range(100):
        if f"pid={p.pid}," in sh(f"ss -Hltnp 'sport = :{port}'"):
            break
        time.sleep(0.1)
    try:
        yield
    finally:
        p.kill(); p.wait()


def page(path, host="127.0.0.1:7799"):
    try:
        s = socket.create_connection(("127.0.0.1", 7799), timeout=3)
    except OSError as e:
        return "ERR " + name(e)
    got = b""
    try:
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()); s.settimeout(3)
        while True:
            d = s.recv(1 << 16)
            if not d:
                break
            got += d
    except (socket.timeout, TimeoutError):
        pass
    except OSError as e:
        return "ERR " + name(e)
    s.close()
    return got.decode(errors="replace")


def tests_listing():
    section("13  bpfroute route: the outbound of an address and the connections to it that still exist")
    case("SHOW-01")
    def listed(dst, held):
        return [l.strip() for l in sh(f"{rig.daemon} route {dst}").splitlines() if f":{held.port} -> " in l]

    for v in (4, 6):
        h = Held(HOST_HK, FOREIGN[v])
        got = listed(FOREIGN[v], h)
        check(f"hk-group tcp {FOREIGN[v]}: listed while it is open", len(got) == 1 and "tcp" in got[0] and got[0].split()[-1] == "hk", (h.got, got))
        h.end(); got = listed(FOREIGN[v], h)
        check(f"hk-group tcp {FOREIGN[v]}: gone once it is closed", not got, got)
        for src, name, dst, out in ((C1, "c1", FOREIGN[v], "main"), (C1, "c1", CN[v], "direct"), (G, "hotspot", FOREIGN[v], rig.hotspot)):
            for how, word in ((b"c", "closed"), (b"r", "reset")):
                h = Held(src, dst)
                got = listed(dst, h)
                check(f"{name} tcp {dst}: listed while it is open, with its interface", len(got) == 1 and out in got[0] and " host " not in got[0], (h.got, got))
                h.end(how); got = listed(dst, h)
                check(f"{name} tcp {dst}: gone once it is {word}", not got, got)
        h = Held(C1, FOREIGN[v], 80)
        time.sleep(0.6); got = listed(FOREIGN[v], h)
        check(f"c1 tcp {FOREIGN[v]}: still listed after only the other end has finished", len(got) == 1, (h.got, got))
        h.end(); got = listed(FOREIGN[v], h)
        check(f"c1 tcp {FOREIGN[v]}: gone once both ends have", not got, got)
    case("SHOW-02")
    at(C1, udp, FOREIGN[4], 80); at(HOST_DEFAULT, udp, FOREIGN[4], 80)
    got = [l.strip() for l in sh(f"{rig.daemon} route {FOREIGN[4]}").splitlines() if l.strip().startswith("udp") and "idle" in l]
    check("udp flows of a LAN host and of the host: listed with how long they have been idle",
          any("vz-nspawn" in l for l in got) and any(" host " in l for l in got) and all(int(l.split()[-2]) <= 120 for l in got), got[:4])
    case("SHOW-03")
    for suffix, out, resolvers, addresses in (("reddit.com", "proton", "10.2.0.1, 2a07:b944::2:1", LEARNED),
                                              ("example.com", "main", "1.1.1.1, 1.0.0.1", SITE)):
        host = unique(suffix)
        for what, arg in (("a name", host), ("a URL: its host is what is asked", f"https://{host}/path?x=1")):
            got = sh(f"{rig.daemon} route {arg}").split("\n\n")
            check(f"{what}: its outbound and who resolves it", got[0].splitlines() == [f"{host} -> {out}", f"  dns  {resolvers}"], got[0])
            check(f"{what}: a block for each address, with its outbound",
                  sorted(b.splitlines()[0] for b in got[1:]) == sorted(f"  {ip} -> {out}" for ip in addresses.values()), got[1:])
    got = sh(f"{rig.daemon} route refused.example")
    check("a name whose outbound is reject", got.splitlines() == ["refused.example -> reject", "  dns  refused"], got)
    got = sh(f"{rig.daemon} route {(host := unique('invalid'))}").splitlines()
    check("a name that does not exist: that there is no address, and why",
          got[0] == f"{host} -> main" and len(got) == 3 and got[2].startswith("  no address: ") and len(got[2]) > 14, got)
    got = sh(f"{rig.daemon} route 127.0.0.1 ::1")
    check("two of this host's own addresses: a block for each", got == "127.0.0.1 -> local\n\n::1 -> local", got)
    case("SHOW-05")
    ask = lambda: sh(f"{rig.daemon} route {FOREIGN[4]}; {rig.daemon} route {LEARNED[4]}; {rig.daemon} route {LEARNED[6]}")
    sh(rig.flush); before = ask(); sh(f"{rig.daemon} route {unique('reddit.com')}"); after = ask()
    first = lambda got: [l for l in got.splitlines() if not l.startswith(" ")]
    check("an address after its name, from the same shell: as before, the name was not asked for by a program",
          first(after) == first(before) == [f"{ip} -> main" for ip in (FOREIGN[4], LEARNED[4], LEARNED[6])], (before, after))
    check("nor is this command among those that asked", "names" not in after, after)
    noted = lambda: (sh("bpftool -j map dump pinned /run/bpfroute/bpf/records"), re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1))
    was = noted()
    for host in ("twitter.com", "reddit.com", "twitter.com"):
        sh(f"{rig.daemon} route {host}")
    check("nothing is noted of what it asks for, and no address is taken from one name to another", (now := noted()) == was, (was[1], now[1]))
    case("SHOW-06")
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"; kept = open(path).read()
    try:
        open(path, "w").write(kept + "\n# another line\n")
        got = sh(f"{rig.daemon} route {FOREIGN[4]}").splitlines()[:1]
        check("the configuration is another one than the daemon goes by: what an address gets is asked of the kernel", got == [f"{FOREIGN[4]} -> main"], got)
        got = sh(f"{rig.daemon} route reddit.com 2>&1; echo $?")
        check("what a name gets cannot be: route says so instead of guessing",
              "has changed, restart bpfroute first" in got and got.endswith("\n1"), got)
        got = sh(f"{rig.daemon} stat >/dev/null 2>&1; echo $?")
        check("stat does not need it", got == "0", got)
    finally:
        open(path, "w").write(kept)
    got = sh(f"{rig.daemon} route reddit.com").splitlines()[:1]
    check("as it was: route answers again", got == ["reddit.com -> proton"], got)
    case("SHOW-07")
    for command in ("stat", "flush", f"route {FOREIGN[4]}", "route reddit.com"):
        got = sh(f"{NOT_ROOT} {rig.daemon} {command} 2>&1; echo $?")
        check(f"{command} by somebody who is not root: that is what it says", got == "bpfroute: /run/bpfroute/bpf: Permission denied (you must be root)\n1", got)

class Gone:
    """The hotspot's device is out of reach: nothing gets to it and nothing it sends is heard. On a radio of wifi.sh it is out of range."""
    def __init__(self):
        phy = sh("ip netns exec g iw dev wlan0 info 2>/dev/null | awk '/wiphy/ {print $2}'")
        self.group = f"/sys/kernel/debug/ieee80211/phy{phy}/hwsim/group" if phy else None
        if self.group:
            open(self.group, "w").write("2")
            return
        rules = "".join(f"chain {hook} {{ type filter hook {hook} device wlan0 priority 0; policy drop; }}; " for hook in ("ingress", "egress"))
        sh(f"ip netns exec g nft 'table netdev gone {{ {rules}}}'")

    def back(self):
        if self.group:
            open(self.group, "w").write("1")
        else:
            sh("ip netns exec g nft delete table netdev gone")
        # iwd looks for its network ever more seldom
        scan = "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/bpfroute-wifi/bus iwctl station wlan0 scan; " if self.group else ""
        got = until(lambda: "1 received" in sh(f"{scan}ip netns exec g ping -c1 -W1 192.168.66.1"), True, 60)
        check("the device is back", got, got)


def tests_away():
    section("away: a LAN host leaves without a word, and comes back")
    st = Stream(); st.read(1)
    def listed(dst):
        return sh(f"{rig.daemon} route {dst}").split("connections")[-1]

    case("MON-17")
    flows = {(who, dst): Flow(src, "tcp", dst) for who, src in (("hotspot", G), ("c1", C1)) for dst in (*FOREIGN.values(), *CN.values())}
    was = {k: f.read() for k, f in flows.items()}
    half = Held(C1, FOREIGN[4], 80)
    rows = [e for e in st.read(1.5) if e["t"] == "begin" and e["dir"] == "lan" and e["proto"] == "tcp"]
    of = lambda rows, iface, port=7: {e["dst"]: e for e in rows if e["if"] == iface and e["dport"] == port}
    phone, box, one = of(rows, "wlan0"), of(rows, "vz-nspawn"), of(rows, "vz-nspawn", 80)
    check("open: four connections of the device, four of the container, one that one end has finished",
          (len(phone), len(box), len(one)) == (4, 4, 1), rows)
    away = Gone(); began = time.time(); got = sh("ip netns exec g ping -c1 -W1 192.168.66.1")
    check("the device has gone", "0 received" in got, got)
    rows = st.read(110); gone = {e["id"] for e in rows if e["t"] == "end"}; ids = lambda of: {e["id"] for e in of.values()}
    check("less than two minutes ago: all are there", not gone & (ids(phone) | ids(box) | ids(one)), gone)
    while time.time() < began + 215 and not ids(phone) | ids(one) <= gone:
        gone |= {e["id"] for e in st.read(5) if e["t"] == "end"}
    took = round(time.time() - began)
    check("before four are over, those of the device have ended", ids(phone) <= gone, (took, gone))
    check("and the one that one end has finished", ids(one) <= gone, (took, gone))
    time.sleep(max(0, began + 200 - time.time())); gone |= {e["id"] for e in st.read(1) if e["t"] == "end"}
    check("those of the container, as silent but there, have not", not gone & ids(box), gone)
    for dst in phone:
        got = listed(dst)
        check(f"route {dst}: the container's connection, not the device's", "vz-nspawn" in got and "wlan0" not in got, got)
    check("nothing was taken out of the kernel", noted("lan_flows") == 8, noted("lan_flows"))
    late = Stream(); rows = late.read(2); late.s.close()
    begun, over = ({e["id"]: e for e in rows if e["t"] == t} for t in ("begin", "end"))
    left = {e["dst"] for i, e in begun.items() if i not in over and e["dir"] == "lan" and e["if"] == "wlan0" and e["proto"] == "tcp"}
    check("a page that is opened now is told the same", not left and ids(box) <= begun.keys() - over.keys(), left)

    away.back(); st.read(5)
    rows = [e for e in st.read(5) if e["t"] == "begin" and e["if"] == "wlan0" and e["dport"] == 7]
    check("it has said nothing on them: they stay ended", not rows, rows)
    for dst, before in phone.items():
        got = flows["hotspot", dst].again()
        check(f"the connection to {dst} goes on as it was", got.split(" ")[0] == was["hotspot", dst].split(" ")[0] and "src=" in got, (was["hotspot", dst], got))
    now = of([e for e in st.read(4) if e["t"] == "begin"], "wlan0")
    less = lambda e: {k: v for k, v in e.items() if k != "id"}
    check("and begins again, as it began then, by another number",
          now.keys() == phone.keys() and all(less(now[d]) == less(phone[d]) and now[d]["id"] != phone[d]["id"] for d in now), now)
    for dst in phone:
        got = listed(dst)
        check(f"route {dst}: both again", "vz-nspawn" in got and "wlan0" in got, got)
    for f in flows.values():
        f.close()
    half.end(); gone = {e["id"] for e in st.read(4) if e["t"] == "end"}
    check("closed: each ends once more, and only what is told as open", ids(now) | ids(box) <= gone and not gone & (ids(phone) | ids(one)), gone)
    check("every event is as doc/monitor.md has it", not Stream.wrong, Stream.wrong[:5])


def serve_early(port, w):
    """A TCP service that takes data with the SYN (TCP Fast Open)."""
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 16); s.bind(("::", port)); s.listen(16); os.write(w, b"-")
    while True:
        c, _ = s.accept(); c.sendall(b"pong"); c.close()


def serve_multipath(port, w):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, 262); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", port)); s.listen(16); os.write(w, b"-")
    while True:
        c, _ = s.accept(); c.sendall(b"pong"); c.close()


def speaks_early(dst, port):
    # a timeout of Python's would make it one that does not wait for the connection
    s = socket.socket(fam(dst)); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", T, 0))
    try:
        s.sendto(b"q", socket.MSG_FASTOPEN, (dst, port)); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def tests_interface():
    section("interface: where what comes in for this host came in")
    st = Stream(); st.read(1)
    came = lambda e: e["t"] == "begin" and e["dir"] == "in" and e["dport"] == 5203
    def shown(what, src, ask, dst, want, *args):
        """The client is told of once, with this interface."""
        got = at(src, ask, dst, 5203, *args); rows = [e for e in st.read(1, lambda rows: any(map(came, rows))) if came(e)]
        check(what, got.startswith("pong") and len(rows) == 1 and all(rows[0][k] == v for k, v in want.items()) and rows[0]["src"], (got, rows[:3]))
        return rows[0] if rows else {}

    vz = sh("ip -4 -o addr show vz-nspawn | awk '$4 ~ /^192/ {print $4}' | cut -d/ -f1")
    link = sh("ip -6 -o addr show dev vz-nspawn scope link | awk '{print $4}' | cut -d/ -f1")
    uplink = {"if": "eth0", "if_lan": False, "machine": None}; vz_nspawn, wlan0 = ({"if": i, "if_lan": True} for i in ("vz-nspawn", "wlan0"))
    # the firewall lets a container go beyond this host, not to it
    rule = re.search(r"handle (\d+)", sh('nft -ae insert rule inet KILLSWITCH input iifname { vz-nspawn, new0, other0 } meta l4proto { tcp, udp } th dport 5203 accept')).group(1)
    case("MON-18")
    with server_on("::", 5203):
        for proto, ask in (("tcp", tcp), ("udp", udp)):
            for v in (4, 6):
                for who, src, want in (("a machine beyond the uplink", PHONE, uplink), ("a container", C1, vz_nspawn), ("the hotspot's device", G, wlan0)):
                    shown(f"{who}, {proto} to {HOST[v]}", src, ask, HOST[v], want)
            shown(f"a container, {proto} to the address of its own network", C1, ask, vz, vz_nspawn)
            shown(f"a container, {proto} to a link-local address", C1, ask, f"{link}%host0", vz_nspawn)
        for v in (4, 6):
            at(HOST_DEFAULT, tcp, HOST[v], 5203); at(HOST_DEFAULT, udp, HOST[v], 5203)
        for dst in ("127.0.0.1", "127.0.0.2", "::1", f"{link}%vz-nspawn"):
            at(HOST_DEFAULT, tcp, dst, 5203); at(HOST_DEFAULT, udp, dst, 5203)
        rows = [e for e in st.read(1) if came(e)]
        check("this host itself, by each of its addresses and those of the loopback: not told", not rows, rows[:3])

    case("MON-19")
    leader = subprocess.Popen(["systemd-run", "--scope", "--quiet", "--unit=bpfroute-test-c1in", "ip", "netns", "exec", "c1", "sleep", "300"])
    until(lambda: sh("systemctl is-active bpfroute-test-c1in.scope"), "active", 20)
    sh(f"busctl call org.freedesktop.machine1 /org/freedesktop/machine1 org.freedesktop.machine1.Manager RegisterMachine "
       f"sayssus c1in 0 bpfroute-test container {leader.pid} /")
    time.sleep(6)       # what the monitor knows of an address that it does not know is at most 5 seconds old
    with server_on("::", 5203):
        for proto, ask in (("tcp", tcp), ("udp", udp)):
            for v in (4, 6):
                shown(f"a registered container, {proto} over IPv{v}: by its name", C1, ask, HOST[v], {**vz_nspawn, "machine": "c1in"})
        shown("another one, that is not: none", C2, tcp, HOST[4], {**vz_nspawn, "machine": None})
    sh("machinectl terminate c1in"); leader.kill(); leader.wait()

    case("MON-20")
    pid, r = forked(HOST_DEFAULT, serve_early, 5203)
    kept = {k: sh(f"sysctl -n net.ipv4.{k}") for k in ("tcp_syncookies", "tcp_fastopen")}
    counted = lambda name_: int((re.search(rf"^{name_}\s+(\d+)", sh("nstat -asz " + name_), re.M) or [0, 0])[1])
    sh("sysctl -qw net.ipv4.tcp_syncookies=2"); was = counted("TcpExtSyncookiesRecv")
    for v in (4, 6):
        shown(f"a SYN cookie, IPv{v}: there was no request to remember it", PHONE, tcp, HOST[v], uplink)
    check("cookies were what it went by", counted("TcpExtSyncookiesRecv") >= was + 2, (was, counted("TcpExtSyncookiesRecv")))
    sh(f"sysctl -qw net.ipv4.tcp_syncookies={kept['tcp_syncookies']} net.ipv4.tcp_fastopen=3"); was = counted("TcpExtTCPFastOpenPassive")
    for v in (4, 6):
        for n in ("asks for its cookie", "sends data with the SYN"):
            shown(f"TCP Fast Open, IPv{v}: the client {n}", PHONE, speaks_early, HOST[v], uplink)
    check("connections began with the SYN", counted("TcpExtTCPFastOpenPassive") >= was + 2, (was, counted("TcpExtTCPFastOpenPassive")))
    sh(f"sysctl -qw net.ipv4.tcp_fastopen={kept['tcp_fastopen']}")
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)
    pid, r = forked(HOST_DEFAULT, serve_multipath, 5203)
    for v in (4, 6):
        shown(f"MPTCP, IPv{v}", PHONE, tcp_other, HOST[v], uplink, fam(HOST[v]), 262)
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)

    case("MON-21")
    sh("ip netns add gone; ip link add new0 type veth peer name new0 netns gone; ip addr add 10.98.0.1/24 dev new0; ip link set new0 up; "
       "ip -n gone addr add 10.98.0.2/24 dev new0; ip -n gone link set new0 up")
    try:
        until(lambda: "1 received" in sh("ip netns exec gone ping -c1 -W1 10.98.0.1"), True, 20); time.sleep(1)
        with server_on("::", 5203):
            shown("an interface that has come since", ("gone", None), tcp, "10.98.0.1", {"if": "new0", "if_lan": False})
            sh("ip link set new0 name other0")
            shown("it has another name now", ("gone", None), udp, "10.98.0.1", {"if": "other0", "if_lan": False})
            child = int(monitors()[0]); os.kill(child, signal.SIGSTOP)
            got = [at(("gone", None), ask, "10.98.0.1", 5203) for ask in (tcp, udp)]
            sh("ip link del other0"); os.kill(child, signal.SIGCONT)
            rows = [e for e in st.read(1, lambda rows: sum(map(came, rows)) >= 2) if came(e)]
            check("it had gone before the monitor came to look: told all the same, without a name",
                  got == ["pong", "pong"] and [(e["if"], e["if_lan"], e["src"]) for e in rows] == [(None, None, "10.98.0.2")] * 2, (got, rows))
    finally:
        sh("ip link del new0; ip link del other0; ip netns del gone")
        sh(f"nft delete rule inet KILLSWITCH input handle {rule}")
    check("every event is as doc/monitor.md has it", not Stream.wrong, Stream.wrong[:5])
    st.s.close()


PROXIES = *map(client_of, ("main", "hk", "proton")), *map(server_of, ("main", "proton"))


def geoip(path, bits, networks):
    """A MaxMind DB, as the format's description of version 2.0 has it: networks: {prefix: (asn, name, country)}"""
    def text(s):
        b = s.encode(); return bytes([2 << 5 | min(len(b), 29)]) + (bytes([len(b) - 29]) if len(b) > 28 else b"") + b
    def number(n): return bytes([6 << 5 | 4]) + struct.pack("!I", n)
    tree, data = [[None, None]], b""
    for prefix, (asn, who, country) in networks.items():
        a, _, n = prefix.partition("/"); n = int(n) + (96 if ver(a) == 4 else 0)
        raw = int.from_bytes(b"" .join((bytes(12 if ver(a) == 4 else 0), socket.inet_pton(fam(a), a)))); at_ = 0
        for i in range(n):
            side = raw >> 127 - i & 1
            if i == n - 1:
                tree[at_][side] = ("data", len(data))
            else:
                if tree[at_][side] is None:
                    tree.append([None, None]); tree[at_][side] = len(tree) - 1
                at_ = tree[at_][side]
        data += bytes([7 << 5 | 3]) + text("asn") + text(f"AS{asn}") + text("as_name") + text(who) + text("country_code") + text(country)
    out = b""
    for l, r in ([len(tree) if x is None else len(tree) + 16 + x[1] if isinstance(x, tuple) else x for x in node] for node in tree):
        out += {24: lambda: l.to_bytes(3) + r.to_bytes(3), 32: lambda: l.to_bytes(4) + r.to_bytes(4),
                28: lambda: (l & 0xffffff).to_bytes(3) + bytes([l >> 24 << 4 | r >> 24]) + (r & 0xffffff).to_bytes(3)}[bits]()
    out += bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + bytes([7 << 5 | 3]) + text("node_count") + number(len(tree)) + text("record_size") + number(bits) + text("ip_version") + number(6)
    open(path + ".new", "wb").write(out); os.rename(path + ".new", path)


def tests_monitor():
    section("12  the monitor: what the page is told, and what the process that tells it may do")
    sh("bpfroute flush")
    main_pid = sh("systemctl show -p MainPID --value bpfroute")
    case("MON-01")
    got = page("/")
    check("the page is served", got.startswith("HTTP/1.1 200") and "<title>bpfroute</title>" in got and "Content-Security-Policy" in got, got[:80])
    got = page("/", "evil.example")
    check("a request that names another host is refused", got.startswith("HTTP/1.1 403"), got[:40])
    got = page("/", "evil.example:7799")
    check("a request that names another host with this port is refused", got.startswith("HTTP/1.1 403"), got[:40])
    got = page("/etc/passwd")
    check("no other path is served", got.startswith("HTTP/1.1 404"), got[:40])

    st = Stream()
    ev = st.read(1.5)
    hello = ev[0] if ev else {}
    ids = {o["name"]: int(i) for i, o in hello.get("outs", {}).items()}
    check("the stream opens with the version of the interface and the outbounds of the configuration",
          hello.get("t") == "hello" and hello.get("v") == 1 and
          {n: hello["outs"][str(i)]["type"] for n, i in ids.items()} ==
          {"direct": "direct", "main": "proxy", "hk": "proxy", "proton": "proxy", "reject": "reject"}, hello)
    said = re.findall(r"^bpfroute (\S+) running on Linux", sh("journalctl --sync; journalctl -u bpfroute -o cat --no-pager"), re.M)
    check("and with the version of the program that runs, as the log has it", said and hello.get("version") == said[-1], (hello.get("version"), said[-1:]))

    acted = [0]

    def seen(what, act, want, wait=1.0, most=1):
        fits = lambda rows: [e for e in rows if all(e.get(k) == v or (callable(v) and v(e.get(k))) for k, v in want.items())]
        act(); acted[0] = time.time(); rows = st.read(wait, fits); hit = fits(rows)
        check(what, bool(hit), [e for e in rows if e.get("t") == want.get("t")][:3])
        if hit:
            in_time(f"{what}: in time", hit[0].came - acted[0], most)
        return hit[0] if hit else None, rows

    def begun(port, n):
        return lambda rows: sum(e["t"] == "begin" and e.get("dport") == port for e in rows) >= n

    def ends(what, row, rows, since=None):
        """The rows have the end of this one, or those that still come; in time since it was closed."""
        if row and not over(rows, row):
            rows = st.read(0, lambda more: over(more, row))
        check(what, over(rows, row), row)
        if over(rows, row):
            in_time(f"{what}: in time", next(e.came for e in rows if e["t"] == "end" and e["id"] == row["id"]) - (since or acted[0]), 1)

    case("MON-02")
    py = lambda w: bool(w) and w.startswith(("python", "probe"))
    number = lambda n: isinstance(n, int) and n > 0
    for v in (4, 6):
        row, rows = seen(f"host tcp {FOREIGN[v]}: who, where, the outbound and the rule",
                         lambda: at(HOST_DEFAULT, tcp, FOREIGN[v], 80),
                         {"t": "begin", "dir": "out", "src": None, "dst": FOREIGN[v], "dport": 80, "proto": "tcp", "out": ids.get("main"),
                          "proc": py, "pid": number, "rule": "final -> main", "proxy": False, "relay": False, "resolver": False})
        ends(f"host tcp {FOREIGN[v]}: it ends when the socket is closed", row, rows)
        row, rows = seen(f"host udp {FOREIGN[v]}: both ends", lambda: at(HOST_DEFAULT, udp, FOREIGN[v], 80),
                         {"t": "begin", "dir": "out", "src": bool, "sport": number, "dst": FOREIGN[v], "dport": 80, "proto": "udp",
                          "out": ids.get("main"), "proc": py})
        ends(f"host udp {FOREIGN[v]}: it ends when the socket is closed", row, rows)
    seen("hk-group tcp: the rule that names the group", lambda: at(HOST_HK, tcp, FOREIGN[4], 80),
         {"t": "begin", "dir": "out", "out": ids.get("hk"), "rule": lambda r: bool(r) and r.startswith("skgid(tproxy-hk)")})
    seen("host tcp to a CN address: direct by the address rule", lambda: at(HOST_DEFAULT, tcp, CN[4], 80),
         {"t": "begin", "dir": "out", "dst": CN[4], "out": ids.get("direct"), "rule": lambda r: bool(r) and r.startswith("daddr(")})
    row, rows = seen("host tcp to a rejected port: shown as rejected", lambda: at(HOST_DEFAULT, tcp, FOREIGN[4], 3478),
                     {"t": "begin", "dir": "out", "dport": 3478, "out": ids.get("reject")})
    check("and over at once: the next line is its end", bool(row) and over(rows[rows.index(row) + 1:][:1], row), rows[:3])
    seen("what the proxy itself sends is marked as the proxy's", lambda: at(HOST_DEFAULT, tcp, FOREIGN[4], 80),
         {"t": "begin", "dir": "out", "proxy": True})
    case("MON-03")
    macs = {}
    for v in (4, 6):
        row, rows = seen(f"c1 tcp {FOREIGN[v]}: a LAN host by its interface and its card", lambda: at(C1, tcp, FOREIGN[v], 80),
                         {"t": "begin", "dir": "lan", "if": "vz-nspawn", "mac": bool, "src": bool, "sport": number, "dst": FOREIGN[v],
                          "dport": 80, "proto": "tcp", "proc": None, "out": ids.get("main"), "rule": "final -> main"})
        macs[v] = row and row["mac"]
        ends(f"c1 tcp {FOREIGN[v]}: it ends when the LAN host closes it", row, rows)
    check("c1 is one device over both families", macs[4] and macs[4] == macs[6] and macs[4] in sh("ip netns exec c1 ip link"), macs)
    for how, word in ((b"c", "closes"), (b"r", "resets")):
        h = [None]
        row, rows = seen(f"c1 tcp held open: shown", lambda: h.__setitem__(0, Held(C1, FOREIGN[4])),
                         {"t": "begin", "dir": "lan", "dst": FOREIGN[4], "dport": 7})
        rows += st.read(2.5)
        check("c1 tcp held open: it stays", bool(row) and not over(rows, row), row)
        h[0].end(how); rows = st.read(0.8)
        ends(f"c1 tcp held open: it ends when the LAN host {word} it", row, rows, h[0].ended)
    h = [None]
    row, rows = seen("c1 tcp that only the other end has finished: shown", lambda: h.__setitem__(0, Held(C1, FOREIGN[4], 80)),
                     {"t": "begin", "dir": "lan", "dst": FOREIGN[4], "dport": 80})
    rows += st.read(2.5)
    check("c1 tcp that only the other end has finished: it stays", bool(row) and not over(rows, row), row)
    h[0].end(); rows = st.read(0.8)
    ends("c1 tcp that only the other end has finished: it ends when the LAN host finishes too", row, rows, h[0].ended)
    leader = subprocess.Popen(["systemd-run", "--scope", "--quiet", "--unit=bpfroute-test-c1box",
                               "ip", "netns", "exec", "c1", "sleep", "300"])
    until(lambda: sh("systemctl is-active bpfroute-test-c1box.scope"), "active", 20)
    time.sleep(20); at(C1, tcp, FOREIGN[4], 80); st.read()      # what it knows is never older: it has just asked, in vain
    sh(f"busctl call org.freedesktop.machine1 /org/freedesktop/machine1 org.freedesktop.machine1.Manager RegisterMachine "
       f"sayssus c1box 0 bpfroute-test container {leader.pid} /")
    time.sleep(5)       # so old may be what it knows of those that it does not know
    for v in (4, 6):
        seen(f"c1 tcp {FOREIGN[v]}: a registered container goes by its name", lambda: at(C1, tcp, FOREIGN[v], 80),
             {"t": "begin", "dir": "lan", "machine": "c1box", "mac": macs[4], "dst": FOREIGN[v]})
    sh("machinectl terminate c1box"); leader.kill(); leader.wait()
    seen("c2 tcp: the rule inside the block", lambda: at(C2, tcp, FOREIGN[4], 80),
         {"t": "begin", "dir": "lan", "machine": None, "out": ids.get("proton"), "rule": lambda r: bool(r) and r.startswith("smac(")})
    row, rows = seen("hotspot udp", lambda: at(G, udp, FOREIGN[4], 80), {"t": "begin", "dir": "lan", "if": "wlan0", "proto": "udp"})

    case("MON-04")
    qname = unique("example.com")
    row, rows = seen("host dns query: the name, who asked, the outbound that answered", lambda: at(HOST_DEFAULT, dns, "8.8.8.8", qname),
                     {"t": "dns", "dir": "out", "name": qname, "proc": py, "rcode": 0, "out": ids.get("main"), "cached": False}, 1.5)
    check("host dns query: the answer's addresses", bool(row and row["ips"]), row)
    check("the relay's own query is marked as the relay's", any(e["t"] == "begin" and e["relay"] for e in rows), rows[:3])
    if row and row["ips"]:
        seen("a connection to an address that was resolved carries the name", lambda: at(HOST_DEFAULT, tcp, row["ips"][0], 80),
             {"t": "begin", "dir": "out", "dst": row["ips"][0], "name": qname})
    seen("the same query again: from the cache", lambda: at(HOST_DEFAULT, dns, "8.8.8.8", qname), {"t": "dns", "name": qname, "cached": True}, 1.5)
    qname = unique("baidu.com")
    for when in ("a query", "the same again"):
        seen(f"{when} through a resolver of this host: not from the cache of this program", lambda: at(HOST_DEFAULT, dns, "8.8.8.8", qname),
             {"t": "dns", "name": qname, "out": ids.get("direct"), "cached": False}, 1.5)
    qname = unique("example.com")
    row, rows = seen("c1 dns query", lambda: at(C1, dns, "8.8.8.8", qname),
                     {"t": "dns", "dir": "lan", "if": "vz-nspawn", "mac": macs[4], "name": qname}, 1.5)
    at(C1, dns, "8.8.8.8", unique("example.com"), 1, "tcp"); rows += st.read(1)
    check("a hijacked query is not also shown as a client of this program", not [e for e in rows if e.get("dir") == "in"],
          [e for e in rows if e.get("dir") == "in"][:2])
    seen("host dns over tcp", lambda: at(HOST_DEFAULT, dns, "8.8.8.8", unique("example.com"), 1, "tcp"),
         {"t": "dns", "dir": "out", "proc": py}, 1.5)
    seen("a refused name", lambda: at(HOST_DEFAULT, dns, "8.8.8.8", "x.refused.example"),
         {"t": "dns", "name": "x.refused.example", "rcode": lambda r: r != 0, "out": ids.get("reject")}, 1.5)
    case("MON-12")
    a, b, c = (in_cgroup(name) for name in "abc")
    names = {}
    for src, server, suffix in ((a, "8.8.8.8", "reddit.com"), (C1, "8.8.8.8", "shared.example.com"), (b, "8.8.8.8", "shared.example.com")):
        names[src] = unique(suffix); at(src, dns, server, names[src])
    names[c] = names[G] = None
    for who, src, out in (("the first cgroup", a, "proton"), ("the second", b, "main"), ("one that never asked", c, "main"), ("c1", C1, "main"), ("a LAN host that never asked", G, None)):
        seen(f"one address, two names: {who} is shown its own", lambda: at(src, tcp, LEARNED[4], 80),
             {"t": "begin", "dst": LEARNED[4], "name": names[src], "out": ids[out] if out else (lambda o: o is not None)})
    for _, path in (a, b, c):
        os.rmdir(path)

    case("MON-05")
    with server_on("::", 5201):
        st.read(0.3)
        for v in (4, 6):
            row, rows = seen(f"a client of a tcp server on this host at {HOST[v]}", lambda: at(PHONE, tcp, HOST[v], 5201),
                             {"t": "begin", "dir": "in", "src": bool, "sport": number, "dst": HOST[v], "dport": 5201, "proto": "tcp",
                              "proc": py, "pid": number, "out": None, "rule": None})
            ends(f"a client of a tcp server at {HOST[v]}: it ends", row, rows)
            seen(f"a client of a udp server on this host at {HOST[v]}", lambda: at(PHONE, udp, HOST[v], 5201),
                 {"t": "begin", "dir": "in", "dport": 5201, "proto": "udp", "proc": py, "pid": number})
    st.read(0.5)
    renew(server_of("main")); st.read(0.3)
    whose = {"dir": "lan", "proc": None, "inbound": "main", "src": "99.99.99.2"} if OWN else {"dir": "out", "proc": SERVER}
    row, rows = seen("what a server fetches for a client is the client's, or that of a server that says nothing of it",
                     lambda: at(PHONE, tcp, "127.0.0.1", 7001, b"\n"),
                     {"t": "begin", "dst": FOREIGN[4], "dport": 80, "out": ids.get("main"), **whose}, 1.5)
    check("and its client is shown as having come in",
          any(e["t"] == "begin" and e["dir"] == "in" and e["proc"] == SERVER for e in rows), rows[:3])
    at(HOST_DEFAULT, tcp, "127.0.0.1", 9); at(C1, tcp, sh("ip -4 -o addr show vz-nspawn | awk '$4 ~ /^192/ {print $4}' | cut -d/ -f1"), 9)
    rows = st.read(0.7)
    check("what stays on this host is not shown", not [e for e in rows if e["t"] == "begin" and e["dport"] == 9], rows[:2])
    if os.environ.get("RECORD"):
        late = Stream(); rows = late.read(3); late.s.close()
        open(os.environ["RECORD"], "w").write("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in rows))

    case("MON-10")
    other = "/run/bpfroute-test-other"
    sh(f"cp -L /usr/bin/python3 {other}")
    with server_on("::", 5202), server_on(HOST[4], 5202, other):
        seen("two services on one port, one on its own address: the one on the address", lambda: at(PHONE, tcp, HOST[4], 5202),
             {"t": "begin", "dir": "in", "dst": HOST[4], "dport": 5202, "proc": "bpfroute-test-other"})
        seen("and the other one everywhere else", lambda: at(PHONE, tcp, HOST[6], 5202),
             {"t": "begin", "dir": "in", "dst": HOST[6], "dport": 5202, "proc": py})
    with server_on("::", 5202):
        seen("the one on the address has gone: the other one there too", lambda: at(PHONE, tcp, HOST[4], 5202),
             {"t": "begin", "dir": "in", "dst": HOST[4], "dport": 5202, "proc": py})
    with server_on("::", 5203):
        st.read(0.3)
        for v in (4, 6):
            at(PHONE, udp_clients, HOST[v], 5203, 200)
        rows = [e for e in st.read(3, begun(5203, 400)) if e["t"] == "begin" and e.get("dport") == 5203]
        check("a udp service with 400 clients: each is one beginning, all of one process",
              len(rows) == 400 and len({(e["src"], e["sport"]) for e in rows}) == 400 and len({(e["dir"], e["proto"], e["proc"], e["pid"]) for e in rows}) == 1,
              len(rows))
        gone = {e["id"] for e in st.read(100) if e["t"] == "end"}
        check("they stay while they may still be there", not gone & {e["id"] for e in rows}, len(gone))
        gone = {e["id"] for e in st.read(30) if e["t"] == "end"}
        check("silent for 120 seconds: all have ended", {e["id"] for e in rows} <= gone, len(gone))
        at(PHONE, udp_clients, HOST[4], 5203, 50)
        rows = [e for e in st.read(2, begun(5203, 50)) if e["t"] == "begin" and e.get("dport") == 5203]
        check("some of them speak again from the same ports: each begins anew", len(rows) == 50, len(rows))
    began, left = time.time(), {e["id"] for e in rows}
    while left and time.time() < began + 15:
        left -= {e["id"] for e in st.take(0.1) if e["t"] == "end"}
    check("the service has gone: so have its clients", len(rows) == 50 and not left, (len(rows), len(left)))
    in_time("and at once", time.time() - began, 1.5)

    case("MON-15")
    for unit, tunnel, port in (("main", 7001, 10000), ("proton", 7101, 10001)):
        for proto in ("tcp", "udp"):
            seen(f"a client by {proto} of the server @{unit}: which of the two services it is",
                 lambda: at(PHONE, tcp, "127.0.0.1", tunnel, b"\n") if proto == "tcp" else at(PHONE, udp, "127.0.0.1", tunnel),
                 {"t": "begin", "dir": "in", "proto": proto, "dport": port, "proc": SERVER, "unit": unit_of(server_of(unit))}, 1.5)
    inside = lambda what: ["python3", "-c", f"import sys; sys.path.insert(0, {str(pathlib.Path(__file__).resolve().parent)!r}); from lib import *; {what}"]
    run = lambda how, what: subprocess.run(["systemd-run", "--quiet", "--collect", *how, *inside(what)], check=True)
    asked = unique("example.com")
    run(["--wait", "--unit=mon-client"], f"dns('8.8.8.8', {asked!r}); tcp({FOREIGN[4]!r}, 80); time.sleep(2)")
    rows = st.read(1, lambda rows: any(e["t"] == "dns" and e["name"] == asked for e in rows))
    check("what a service here begins and asks for: the service",
          {(e["t"], e["unit"]) for e in rows if e["t"] == "begin" and e["dst"] == FOREIGN[4] and e["dport"] == 80 or e["t"] == "dns" and e["name"] == asked}
          == {("begin", "mon-client.service"), ("dns", "mon-client.service")}, rows[:4])
    run(["--scope", "--unit=mon-scope"], f"tcp({FOREIGN[4]!r}, 80); time.sleep(2)")
    rows = [e for e in st.read(1) if e["t"] == "begin" and py(e["proc"])]
    check("a program that is in no service: none", len(rows) == 1 and rows[0]["unit"] is None, rows[:2])
    run(["--unit=mon-outer", "--property=Delegate=yes", "--property=DelegateSubgroup=mon-inner.service"], "serve(5202)")
    run(["--unit=mon-plain", "--property=Delegate=yes", "--property=DelegateSubgroup=below"], "serve(5203)")
    until(lambda: {(proto, port) for proto in ("tcp", "udp") for port in ("5202", "5203")} <= heard_in(), True, 60)
    for what, port, unit in (("one service inside another: the inner one", 5202, "mon-inner.service"), ("a cgroup that a service made in its own: the service", 5203, "mon-plain.service")):
        for proto, ask in (("tcp", tcp), ("udp", udp)):
            seen(f"{what}, {proto}", lambda: at(PHONE, ask, HOST[4], port), {"t": "begin", "dir": "in", "proto": proto, "dport": port, "unit": unit})
    sh("systemctl stop mon-outer mon-plain")
    bottom = "/sys/fs/cgroup/mon-hostile"
    os.makedirs(bottom + "/deep" * 60)
    for n in range(10000):
        os.mkdir(f"{bottom}/wide-{n}")
    pid = os.fork()
    if pid == 0:
        open(f"{bottom}{'/deep' * 60}/cgroup.procs", "w").write("0"); serve(5202)
    until(lambda: ("tcp", "5202") in heard_in(), True, 60)
    seen("the server is 60 cgroups down, next to 10000 others: its client is told all the same, without a service",
         lambda: at(PHONE, tcp, HOST[4], 5202), {"t": "begin", "dir": "in", "dport": 5202, "proc": py, "unit": None}, 3, 3)
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); time.sleep(0.3)
    sh(f"find {bottom} -depth -type d -exec rmdir {{}} +")

    case("MON-06")
    st.s.close(); time.sleep(0.3)
    port = 20000 + os.getpid() % 20000
    at(HOST_DEFAULT, burst, CN[4], port, 1)
    late = Stream()
    rows = [e for e in late.read(1.5, begun(port, 1)) if e.get("t") == "begin" and e.get("dport") == port]
    check("no page open: a connection made meanwhile is in what the next page is told", len(rows) == 1, rows[:2])
    late.s.close(); time.sleep(0.3)
    at(HOST_DEFAULT, burst, CN[4], port + 1, 2500)
    late = Stream()
    rows = [e for e in late.read(3, begun(port + 1, 2500)) if e.get("t") == "begin" and e.get("dport") == port + 1]
    check("no page open: of 2500 connections in one burst, more than the ring holds, none is missed", len(rows) == 2500, len(rows))
    late.s.close(); time.sleep(0.3)
    h = Held(HOST_DEFAULT, FOREIGN[4]); time.sleep(1.2)
    for i in range(4):
        at(HOST_DEFAULT, burst, CN[4], port + 2, 2100); time.sleep(1.2)
    late = Stream(); rows = late.read(3, lambda rows: len(rows) > 8000)
    mine = [e for e in rows if e["t"] == "begin" and e["dst"] == FOREIGN[4] and e["dport"] == 7]
    check("open for longer than the records reach back: a new page is told of it, once, before the records",
          len(mine) == 1 and len(rows) > 8000 and port + 2 not in [e.get("dport") for e in rows[:rows.index(mine[0])]], (len(mine), len(rows), rows[1:3]))
    h.end(); check("and when it ends", bool(mine) and any(e["t"] == "end" and e["id"] == mine[0]["id"] for e in late.read(1, lambda rows: any(e["t"] == "end" and e["id"] == mine[0]["id"] for e in rows))), mine)
    late.s.close()

    case("MON-07")
    kids = monitors()
    check("the monitor is one child of the daemon", len(kids) == 1, kids)
    if kids:
        status = open(f"/proc/{kids[0]}/status").read()
        field = lambda k: re.search(rf"^{k}:\s*(\S+)", status, re.M).group(1)
        check("the child holds no capability", int(field("CapEff"), 16) == 0 and int(field("CapPrm"), 16) == 0 and int(field("CapInh"), 16) == 0,
              [field("CapEff"), field("CapPrm")])
        check("the child can gain none", field("NoNewPrivs") == "1", field("NoNewPrivs"))
        fds = [os.readlink(f"/proc/{kids[0]}/fd/{f}") for f in os.listdir(f"/proc/{kids[0]}/fd")]
        bpf = sorted(f for f in fds if "bpf" in f)
        check("of the kernel programs the child holds the event stream and nine tables to read",
              bpf == ["anon_inode:bpf-map"] * 10, bpf)
        check("the child holds no file", not [f for f in fds if f.startswith("/") and not f.startswith("/dev/null")], fds)
        uid, gid = field("Uid"), field("Gid")
        got = sh(f"setpriv --reuid {uid} --regid {gid} --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs "
                 "systemd-run --no-ask-password --wait touch /run/bpfroute-test-owned 2>&1; test -e /run/bpfroute-test-owned && echo done; rm -f /run/bpfroute-test-owned")
        check("whoever is the user of the child, without capabilities, gets nothing run by systemd", "Access denied" in got and "done" not in got, (uid, got))
        check("the child is a user of its own, in no other group", uid == sh("id -u bpfroute-monitor 2>&1") and not re.search(r"^Groups:\s*\d", status, re.M), status)
        time.sleep(max(0, 11 - int(sh(f"ps -o etimes= -p {kids[0]}") or 0)))
        trace = subprocess.Popen(["strace", "-f", "-qq", "-p", main_pid, "-o", "/run/bpfroute-test.strace",
                                  "-e", "trace=landlock_create_ruleset,landlock_add_rule,landlock_restrict_self,capset,prctl"])
        until(lambda: bool(re.search(r"^TracerPid:\t[1-9]", open(f"/proc/{main_pid}/status").read(), re.M)), True, 10)
        conf = open("/etc/bpfroute/bpfroute.conf").read()
        open("/etc/bpfroute/bpfroute.conf", "w").write("# not read before the next start\n" + conf)
        os.kill(int(kids[0]), signal.SIGKILL)
        got = wait_for(lambda: (lambda p: p if p.startswith("HTTP/1.1 200") else "ERR " + p[:30])(page("/")), 15)
        check("a monitor that died is started again", got.startswith("HTTP/1.1 200"), got[:60])
        trace.send_signal(signal.SIGINT); trace.wait()
        calls = open("/run/bpfroute-test.strace").read()
        check("the new child confined itself: what it may read, then the restriction, then no capability",
              len(re.findall(r"landlock_add_rule\(.*\) = 0", calls)) == 2 and
              re.search(r"PR_SET_NO_NEW_PRIVS.* = 0\n(.*\n)*.*landlock_restrict_self\(\d+, 0\)\s+= 0\n(.*\n)*.*capset\(.* = 0", calls) is not None,
              calls[-600:])
        got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
        check("the monitor died: traffic was not touched", via(got, "main", FOREIGN[4], 80), got)
        st = Stream(); st.read(1.5)
        seen("the new monitor knows the services that were there before it", lambda: at(PHONE, tcp, "127.0.0.1", 7001, b"\n"),
             {"t": "begin", "dir": "in", "proto": "tcp", "proc": SERVER, "unit": unit_of(server_of("main"))}, 1.5)
        seen("the file was changed since the daemon read it: the rule is still the one that decided", lambda: at(HOST_DEFAULT, tcp, FOREIGN[4], 80),
             {"t": "begin", "dir": "out", "dst": FOREIGN[4], "out": ids.get("main"), "rule": "final -> main"})
        open("/etc/bpfroute/bpfroute.conf", "w").write(conf)
        st.s.close()

    case("MON-08")
    conf = open("/etc/bpfroute/bpfroute.conf").read()
    off = re.sub(r"\tmonitor \{.*?\n\t\}\n", "", conf, flags=re.S)
    open("/etc/bpfroute/bpfroute.conf", "w").write(off)
    restart()
    got = page("/")
    check("no monitor in the configuration: nothing listens", got.startswith("ERR"), got[:40])
    check("no monitor in the configuration: no child", not monitors(), monitors())
    check("no monitor in the configuration: no program at the closing of sockets",
          not os.path.exists("/run/bpfroute/bpf/links/sock_release"), os.listdir("/run/bpfroute/bpf/links"))
    got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
    check("no monitor in the configuration: host tcp -> main", via(got, "main", FOREIGN[4], 80), got)
    open("/etc/bpfroute/bpfroute.conf", "w").write(conf)
    restart()
    got = wait_for(lambda: (lambda p: p if p.startswith("HTTP/1.1 200") else "ERR " + p[:30])(page("/")), 10)
    check("the monitor is back with the configuration", got.startswith("HTTP/1.1 200"), got[:60])

    case("MON-16")
    path = "/var/lib/bpfroute/test.mmdb"
    whose = {f"{FOREIGN[4]}/24": (15169, "Example Networks of thirty and more letters", "US"), f"{FOREIGN[6]}/32": (15169, "Six", "NL"), f"{CN[4]}/16": (4134, "Four", "CN")}
    def described(dst):
        st = Stream(); st.read(1); at(HOST_DEFAULT, tcp, dst, 80)
        return next((e["dst_geo"] for e in st.read(1.5, begun(80, 1)) if e["t"] == "begin" and e["dst"] == dst and e["dport"] == 80), "nothing")
    def expected(asn, who, country): return {"asn": f"AS{asn}", "org": who, "cc": country}
    geoip(path, 24, whose); kept = reconfigured(lambda t: t.replace("port    = 7799", "port    = 7799\n\t\tgeoip   = test.mmdb"))
    for prefix, who in whose.items():
        got = described(prefix.split("/")[0]); check(f"whose {prefix} is, by the database", got == expected(*who), got)
    for dst in (PRIVATE[4], CN[6]):
        got = described(dst); check(f"{dst} is not in it", got is None, got)
    flags = sh("sed -n '/test.mmdb/,/VmFlags/p' $(sed 's|.*|/proc/&/smaps|' /sys/fs/cgroup/system.slice/bpfroute.service/cgroup.procs) | grep VmFlags")
    check("the kernel is told not to read ahead in it", " rr" in flags, flags)
    for bits, name_ in ((28, "Other"), (32, "Another")):
        geoip(path, bits, {f"{FOREIGN[4]}/24": (1, name_, "DE")})
        got = until(lambda: described(FOREIGN[4]) == expected(1, name_, "DE"), True, 70)
        check(f"another database of {bits} bits takes its place: seen within a minute", got, described(FOREIGN[4]))
    open(path + ".new", "wb").write(os.urandom(5000)); os.rename(path + ".new", path)
    got = until(lambda: described(FOREIGN[4]) is None, True, 70)
    check("one that is none: nothing is said, and the monitor goes on", got, described(FOREIGN[4]))
    reconfigured(kept)

    case("MON-09")
    stop(); start()
    st = Stream(); st.read(1.5)
    seen("loaded afresh: a client of a server that was listening before is shown, with the server's process",
         lambda: at(PHONE, tcp, "127.0.0.1", 7001, b"\n"), {"t": "begin", "dir": "in", "dport": 10000, "proto": "tcp", "proc": SERVER, "pid": number}, 1.5)
    at(C1, dns, "8.8.8.8", unique("example.com")); at(C1, dns, "8.8.8.8", unique("example.com"), 1, "tcp")
    rows = st.read(1.5, lambda rows: any(e["t"] == "dns" for e in rows))
    check("loaded afresh: a hijacked query is shown as a query", any(e["t"] == "dns" and e["dir"] == "lan" for e in rows), rows[:2])
    check("loaded afresh: and not as a client of this program", not [e for e in rows if e.get("dir") == "in"],
          [e for e in rows if e.get("dir") == "in"][:2])
    renew(*PROXIES)
    st = Stream(); st.read(1.5)
    seen("the service was started again: its process is known", lambda: at(PHONE, tcp, "127.0.0.1", 7001, b"\n"),
         {"t": "begin", "dir": "in", "dport": 10000, "proc": SERVER}, 1.5)
    restart()
    st = Stream(); st.read(1.5)
    seen("this program was started again: it still is", lambda: at(PHONE, tcp, "127.0.0.1", 7001, b"\n"),
         {"t": "begin", "dir": "in", "dport": 10000, "proc": SERVER}, 1.5)

    case("MON-11")
    st.read(0.5)
    check("every event had exactly the fields of doc/monitor.md, and none began or ended twice", Stream.count > 10000 and not Stream.wrong,
          (Stream.count, Stream.wrong[:5]))
