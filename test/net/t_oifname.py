"""Outbounds of type direct with oifname: traffic leaves through that interface
or not at all."""
import ctypes

from lib import *
from t_shadowsocks import CLIENT_USER, Tunnels, renew, settled
from t_socket import fast_open, in_segments
from t_stat import raised, stat

WG = {4: "10.2.0.2", 6: "2a07:b944::2:2"}
PEER = {4: "45.76.4.2", 6: "2001:19f0:4::2"}        # the remote end of the tunnel, reached through eth0
BEYOND = {4: "45.76.4.1", 6: "2001:19f0:4::1"}      # hosts behind the tunnel
OUT = {4: "9.9.9.9", 6: "2620:fe::fe"}              # routed to the outbound by a rule, for all sources
OUT2 = {4: "149.112.112.112", 6: "2620:fe::9"}
IN_LAN = {4: "192.168.66.77", 6: "fd66::77"}
ETH = {4: "10.98.0.2", 6: "fd98::2"}
MARK, TABLE = 8, 101
SLOW_PROMPT = 0.5
GONE = "ERR ENETUNREACH"
EXIT["wg0"], EXIT["eth1"] = WG, ETH

LAN = ("c1", C1), ("g", G)
CONF = f"/etc/{rig.daemon}/{rig.daemon}.conf"


def count(ns, table):
    """The named counters of an nftables table."""
    text = sh(f"ip netns exec {ns} nft list table netdev {table}")
    return {n: int(c) for n, c in re.findall(r"counter (\w+) \{\s*packets (\d+)", text)}


class Vpn:
    """wg0 on this host with its peer in xv and the internet behind it, the
    firewall rules required by the outbound, and a configuration with the
    outbound. leaked() returns packets that left through eth0 by mistake."""
    dev, more, dns = "wg0", "", "10.2.0.1, 2a07:b944::2:1"

    def __init__(self, begin=True):
        self.kept = open(CONF).read()
        sh(f"""ip netns add xv; ip -n xv link set lo up; ip netns exec xv sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
            ip -n w link add xv type veth peer name eth0 netns xv
            ip -n w addr add {BEYOND[4]}/24 dev xv; ip -n w addr add {BEYOND[6]}/64 dev xv nodad; ip -n w link set xv up
            ip -n xv addr add {PEER[4]}/24 dev eth0; ip -n xv addr add {PEER[6]}/64 dev eth0 nodad; ip -n xv link set eth0 up
            ip -n xv route add default via {BEYOND[4]}; ip -n xv -6 route add default via {BEYOND[6]}
            (umask 077; wg genkey > {RUN}/wg-here; wg genkey > {RUN}/wg-there)
            ip -n xv link add wg type wireguard
            ip netns exec xv wg set wg private-key {RUN}/wg-there listen-port 51820 peer $(wg pubkey < {RUN}/wg-here) allowed-ips {WG[4]}/32,{WG[6]}/128
            ip -n xv link set wg up; ip -n xv route add {WG[4]} dev wg; ip -n xv -6 route add {WG[6]} dev wg
            ip -n w route add {WG[4]} via {PEER[4]}; ip -n w -6 route add {WG[6]} via {PEER[6]}""")
        mine = "{ %s }"
        v4, v6 = (", ".join((OUT[v], OUT2[v], IN_LAN[v], PROTON_DNS[v])) for v in (4, 6))
        watched = "".join(f"counter {name} {{ }}\n" for name in ("to4", "to6", "from4", "from6")) + f"""
            chain c {{ type filter hook ingress device "%s" priority 0;
                ip daddr {mine % v4} counter name to4
                ip6 daddr {mine % v6} counter name to6
                ip saddr {WG[4]} counter name from4
                ip6 saddr {WG[6]} counter name from6
            }}"""
        for ns, dev in (("w", "eth0"), ("xv", "wg"), ("g", "wlan0")):
            subprocess.run(["ip", "netns", "exec", ns, "nft", "-f", "-"], input=f"table netdev seen {{\n{watched % dev}\n}}\n", text=True, check=True)
        sh(f"""nft insert rule inet KILLSWITCH input iifname wg0 accept
            nft add rule inet KILLSWITCH forward iifname '{{ "wlan0", "vz-nspawn" }}' meta mark {MARK} accept
            nft 'table inet masquerade {{ chain out {{ type nat hook postrouting priority srcnat; oifname {{ "wg0", "eth1" }} masquerade; }}; }}'""")
        if begin:
            self.up()
        self.config = self.with_outbound(self.kept)
        reconfigured(self.config)
        self.before = self.passed("w")

    def with_outbound(self, text, dev=None, mark=MARK, table=TABLE):
        new = f"type    = direct\n\t\toifname = {dev or self.dev}\n\t\tmark    = {mark}\n\t\ttable   = {table}\n\t\tdns     = {self.dns}"
        text, n = re.subn(r"type = tproxy\n\t\tport = 34686\n\t\tdns  = 10\.2\.0\.1, 2a07:b944::2:1", new, text)
        assert n == 1
        places = ", ".join(a for them in (OUT, OUT2, IN_LAN) for a in them.values())
        return text.replace("\nroute {\n", f"\nroute {{\n\tdaddr({places}) -> proton\n", 1)

    def up(self, v6=True, state="up"):
        sh(f"""ip link add wg0 type wireguard
            wg set wg0 private-key {RUN}/wg-here peer $(ip netns exec xv wg show wg public-key) endpoint {PEER[4]}:51820 allowed-ips 0.0.0.0/0,::/0
            ip addr add {WG[4]}/32 dev wg0{f'; ip addr add {WG[6]}/128 dev wg0 nodad' if v6 else ''}; ip link set wg0 {state}""")

    def down(self):
        sh("ip link del wg0")

    @staticmethod
    def passed(ns):
        return count(ns, "seen")

    def leaked(self):
        now = self.passed("w"); return {k: now[k] - self.before[k] for k in now if now[k] != self.before[k]}

    def kept_in(self, what):
        got = self.leaked(); check(f"{what}: nothing leaves through eth0", not got, got)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        reconfigured(self.kept)
        sh("ip link del wg0 2>/dev/null; nft destroy table inet masquerade; nft -f /etc/nftables.conf;"
           "ip netns exec w nft destroy table netdev seen; ip netns exec g nft destroy table netdev seen;"
           f"ip netns del xv; ip -n w link del xv 2>/dev/null; ip -n w route del {WG[4]} 2>/dev/null; ip -n w -6 route del {WG[6]} 2>/dev/null")
        time.sleep(0.5)


def as_user(fn, *args):
    os.setgroups([]); os.setgid(65534); os.setuid(65534)
    return fn(*args)


def timed(fn, *args):
    began = time.monotonic(); got = fn(*args)
    return f"{got} after {time.monotonic() - began:.2f} s"


def at_once(what, src, fn, *args, want=GONE):
    """The call fails immediately with this error."""
    got = at(src, timed, fn, *args); m = re.fullmatch(r"(.*) after ([0-9.]+) s", got, re.S)
    check(f"{what}: {want}", m and m[1] == want, got)
    if m:
        in_time(f"{what}: immediately", float(m[2]), SLOW_PROMPT)


def works(what, src, v, protos=("tcp", "udp"), out="wg0"):
    reach(what, src, OUT[v], 80, out, protos)


def back_on(what, src, v, since=None, out="wg0", most=1):
    """The connection works again within `most` seconds."""
    for proto, fn in (("tcp", tcp), ("udp", udp)):
        within(f"{what} {proto} {OUT[v]}: again", most, lambda: via(at(src, fn, OUT[v], 80), out, OUT[v], 80), True, since)


def fails_everywhere(what, vpn, t=None):
    """All kinds of senders fail for both families, and nothing leaves through
    eth0."""
    for v in (4, 6):
        for who, fn in (("host tcp", tcp), ("host udp", udp)):
            at_once(f"{what}: {who} {OUT[v]}", HOST_DEFAULT, as_user, fn, OUT[v], 80)
        at_once(f"{what}: host unconnected udp {OUT[v]}", HOST_DEFAULT, udp_unconnected, [(OUT[v], 80)])
        for who, src in LAN:
            got = at(src, tcp, OUT[v], 80); check(f"{what}: {who} tcp {OUT[v]} fails", got.startswith("ERR"), got)
        got = at(C1, udp, OUT[v], 80); check(f"{what}: c1 udp {OUT[v]} fails", got.startswith("ERR"), got)
        if t:
            got = t.ask((OUT[v], 80)); check(f"{what}: a device {OUT[v]} fails", "src=" not in got, got)
    reach(f"{what}: another outbound", HOST_DEFAULT, CN[4], 80, "direct")
    vpn.kept_in(what)


def outer_rules(prio=900, networks=False):
    """The rules and routes of the outbound, sorted. With networks, LAN
    networks are replaced by their interface name, since networkd may choose
    others on start."""
    text = sh(f"for f in -4 -6; do ip -d $f rule show prio {prio}; ip -d $f rule show prio {prio + 1}; ip $f route show table {TABLE} 2>/dev/null; done")
    for net, dev in re.findall(r"^(192\.168\.\S+/24) dev (vz-nspawn|wlan0)", sh("ip route show table main") if networks else "", re.M):
        text = text.replace(f" to {net} ", f" to {dev} ")
    return sorted(l.strip() for l in text.splitlines() if "lookup 100 " not in l + " ")


def sendmmsg_to(targets, data=b"q"):
    """Send one datagram to each address in a single call. Returns the
    responses by source."""
    class iovec(ctypes.Structure): _fields_ = [("base", ctypes.c_char_p), ("len", ctypes.c_size_t)]
    class msghdr(ctypes.Structure):
        _fields_ = [("name", ctypes.c_char_p), ("namelen", ctypes.c_uint), ("iov", ctypes.POINTER(iovec)), ("iovlen", ctypes.c_size_t),
                    ("control", ctypes.c_void_p), ("controllen", ctypes.c_size_t), ("flags", ctypes.c_int)]
    class mmsghdr(ctypes.Structure): _fields_ = [("hdr", msghdr), ("len", ctypes.c_uint)]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(T)
    names = [struct.pack("=H", socket.AF_INET) + struct.pack("!H4s8x", p, socket.inet_aton(a)) for a, p in targets]
    iovs = [iovec(data, len(data)) for _ in targets]
    all_ = (mmsghdr * len(targets))(*[mmsghdr(msghdr(n, 16, ctypes.pointer(i), 1, None, 0, 0), 0) for n, i in zip(names, iovs)])
    sent = ctypes.CDLL(None, use_errno=True).sendmmsg(s.fileno(), all_, len(targets), 0)
    got = {}
    try:
        for _ in range(sent):
            data, peer = s.recvfrom(300); got[peer[0]] = data.decode()
    except OSError as e:
        got["ERR"] = name(e)
    return json.dumps(got)


def late_answer(addr, port, w):
    """Respond after one second and return what the service receives."""
    s = socket.socket(fam(addr), socket.SOCK_DGRAM); s.settimeout(T); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); os.write(w, b"B")
    try:
        _, peer = s.recvfrom(100); time.sleep(1); s.connect(peer); s.send(b"late"); os.write(w, s.recv(100))
    except OSError as e:
        os.write(w, f"{name(e)}".encode())


def ask_and_leave(dst, port):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.sendto(b"q", (dst, port)); s.close()
    return "sent"


def told(peer, port, n=1):
    """Query a service of this host over TCP and an unconnected UDP socket."""
    got = [tcp(peer, port)]
    s = socket.socket(fam(peer), socket.SOCK_DGRAM); s.settimeout(3)
    try:
        for _ in range(n):
            s.sendto(b"q", (peer, port)); data, who = s.recvfrom(100); got.append(f"{data.decode()} from {who[0]}")
    except OSError as e:
        got.append("ERR " + name(e))
    return " | ".join(got)


def tests_oifname():
    section("30  oifname: all kinds of sockets use the interface and its address")
    began = stat()
    with Vpn() as vpn:
        case("OIF-01")
        for v in (4, 6):
            works("root", HOST_DEFAULT, v)
            got = at(HOST_DEFAULT, as_user, tcp, OUT[v], 80); check(f"unprivileged user tcp {OUT[v]} -> wg0", via(got, "wg0", OUT[v], 80), got)
            got = at(HOST_DEFAULT, tcp_bulk, OUT[v]); check(f"2 MiB to {OUT[v]}", f"src={WG[v]}" in got and "sha=MATCH" in got, got)
            reach("another outbound", HOST_DEFAULT, CN[v], 80, "direct"); reach("and a proxy", HOST_DEFAULT, FOREIGN[v], 80, "main")
        got = at(HOST_DEFAULT, tcp_other, OUT[4], 80, socket.AF_INET6, 0); check("IPv4 address on an IPv6 socket, tcp", via(got, "wg0", OUT[4], 80), got)
        got = at(HOST_DEFAULT, udp_mapped, OUT[4], 80); check("and udp", via(got, "wg0", OUT[4], 80), got)
        got = at(HOST_DEFAULT, peer_of, OUT[4], 80); check("getpeername() returns the destination, getsockname() the address of wg0", got == f"{OUT[4]} {WG[4]}", got)

        case("OIF-02")
        for v in (4, 6):
            want = [(OUT[v], "wg0"), (CN[v], "direct"), (OUT2[v], "wg0"), (OUT[v], "wg0"), (CN[v], "direct"), (FOREIGN[v], "main")]
            got = at(HOST_DEFAULT, as_user, udp_unconnected, [(d, 80) for d, _ in want]).split(" | ")
            for (d, out), one in zip(want, got):
                check(f"one socket, several destinations: {d} -> {out}", via(one, out, d, 80) and one.startswith(f"from={d} "), one)

        case("OIF-38")
        for v in (4, 6):
            reach_from_others("host", HOST_DEFAULT, OUT[v], "wg0")

        case("OIF-03")
        for v in (4, 6):
            for who, src in LAN:
                works(who, src, v)
                got = at(src, tcp_bulk, OUT[v]); check(f"{who}: 2 MiB to {OUT[v]}", f"src={WG[v]}" in got and "sha=MATCH" in got, got)
                reach(f"{who}, another outbound", src, CN[v], 80, "direct")

        case("OIF-05")
        rig.dnslog.mark()
        for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
            for proto in ("udp", "tcp"):
                for _ in range(2):      # once for each resolver
                    resolved_by(who, src, server, "x.reddit.com", tuple(PROTON_DNS.values()), "wg0", proto)
        names = {e["src"] for e in rig.dnslog.new() if e["resolver"] in PROTON_DNS.values()}
        check("the resolvers of the outbound are queried from wg0", names and names <= set(WG.values()), names)

        case("OIF-06")
        for v in (4, 6):
            got = at(HOST_DEFAULT, tcp_other, OUT[v], 80, fam(OUT[v]), 262); check(f"MPTCP {OUT[v]}", via(got, "wg0", OUT[v], 80), got)
            got = at(HOST_DEFAULT, udp, OUT[v], 80, 4000); check(f"datagram of 4000 bytes, {OUT[v]}", via(got, "wg0", OUT[v], 80) and "len=4000" in got, got)
            got = at(C1, udp, OUT[v], 80, 4000); check(f"the same from c1", via(got, "wg0", OUT[v], 80) and "len=4000" in got, got)
        got = at(HOST_DEFAULT, fast_open, OUT[4]); check("TCP Fast Open", f"src={WG[4]}" in got, got)
        got = at(HOST_DEFAULT, in_segments, OUT[4]); check("UDP_SEGMENT", f"src={WG[4]}" in got, got)
        got = json.loads(at(HOST_DEFAULT, sendmmsg_to, [(OUT[4], 80), (CN[4], 80), (OUT2[4], 80)]))
        check("sendmmsg() to two outbounds", all(via(got.get(d, ""), out, d, 80) for d, out in ((OUT[4], "wg0"), (CN[4], "direct"), (OUT2[4], "wg0"))), got)
        vpn.kept_in("sockets of all kinds")

        case("OIF-04")
        targets = [(OUT[4], 80), (OUT[6], 80), (FOREIGN[4], 80), (FOREIGN[6], 80), ("a.reddit.com", 80)]
        with Tunnels("p", HOST[4], 10000, *targets) as main, Tunnels("p", HOST[6], 10001, *targets, socks=1091, first=7301) as proton:
            for v in (4, 6):
                main.reach("device on main", (OUT[v], 80), "wg0"); main.reach("device on main", (FOREIGN[v], 80), "main")
                proton.reach("device on proton", (FOREIGN[v], 80), "wg0")
            main.reach("device on main, by name", ("a.reddit.com", 80), "wg0", tuple(LEARNED.values()))
            case("OIF-38")
            for v in (4, 6):
                main.reach_from_others("device on main", (OUT[v], 80), "wg0")
        vpn.kept_in("devices")

        case("OIF-08")
        for v, f in (4, "-4"), (6, "-6"):
            sh(f"ip -n xv {f} route add {OUT[v]} via {BEYOND[v]} mtu lock 1300")
            for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
                got = at(src, tcp_bulk, OUT[v]); check(f"lower path MTU behind the tunnel: {who}, 2 MiB to {OUT[v]}", f"src={WG[v]}" in got and "sha=MATCH" in got, got)
                sh(f"ip {f} route flush cache; ip -n c1 {f} route flush cache")
                # 1418 or 1438 bytes with headers, wg0 has an MTU of 1420 and
                # the path behind the tunnel 1300. Each loss reveals one of
                # them.
                for _ in range(3):
                    got = at(src, udp, OUT[v], 80, 1390)
                    if "len=" in got:
                        break
                check(f"{who}: datagram of 1390 bytes arrives, on the third attempt at the latest", via(got, "wg0", OUT[v], 80) and "len=1390" in got, got)
            sh(f"ip -n xv {f} route del {OUT[v]}; ip {f} route flush cache; ip -n c1 {f} route flush cache")

        case("OIF-26")
        for v in (4, 6):
            for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
                p = forked(("w", None), late_answer, OUT[v], 5300); at(src, ask_and_leave, OUT[v], 5300); got = result(*p)
                check(f"response to a closed port of {who}: error is sent to {OUT[v]}", got == "ECONNREFUSED", got)
        vpn.kept_in("ICMP errors")

        case("OIF-27")
        pid = os.fork()
        if not pid:
            serve(5201)
        until(lambda: ("tcp", "5201") in heard_in(), True, 10)
        for v in (4, 6):
            for who, src in (("a host behind the tunnel", ("w", None)), ("g", G)):     # the firewall only allows DHCP and DNS from containers
                got = at(src, told, WG[v], 5201, 2); check(f"{who} queries {WG[v]}: responses from that address", got == f"pong | pong from {WG[v]} | pong from {WG[v]}", got)
            got = at(PHONE, told, HOST[v], 5201); check(f"{HOST[v]} still responds", got == f"pong | pong from {HOST[v]}", got)
        os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0)
        vpn.kept_in("services")

        case("OIF-28")
        for v in (4, 6):
            was, lan = vpn.passed("xv"), vpn.passed("g")
            for fn in (tcp, udp):
                at(HOST_DEFAULT, fn, IN_LAN[v], 80)
            now = vpn.passed("xv"); check(f"{IN_LAN[v]} belongs to a LAN network but is routed to wg0 by a rule: leaves through wg0", now[f"to{v}"] > was[f"to{v}"], (was, now))
            got = at(HOST_DEFAULT, udp_unconnected, [(IN_LAN[v], 80)]); check("datagram on an unconnected socket is refused", got.startswith("ERR"), got)
            now = vpn.passed("g"); check("nothing was sent to the LAN", now == lan, (lan, now))
        vpn.kept_in("addresses of a LAN")
        got = {k: n for k, n in raised(began).items() if k == "oif_down"}
        check("no traffic outside the interface", not got, got)

        case("OIF-29")
        for v in (4, 6):
            qname = unique("reddit.com"); unlearned()
            learned = lambda: dns("127.0.0.1", qname, 1 if v == 4 else 28)
            got = at(HOST_DEFAULT, connected_before, LEARNED[v], 80, learned); check(f"connected to {LEARNED[v]}, whose name is then routed to wg0 before sending: keeps its outbound", via(got, "main", LEARNED[v], 80), got)
            reach("new socket", HOST_DEFAULT, LEARNED[v], 80, "wg0", ("udp",))
            got = at(HOST_DEFAULT, connected_before, LEARNED[v], 80, unlearned); check("and vice versa", via(got, "wg0", LEARNED[v], 80), got)
            reach("new socket", HOST_DEFAULT, LEARNED[v], 80, "main", ("udp",))
        vpn.kept_in("decision made before")

        if OWN:
            case("OIF-37")
            server_asked_by(vpn)


def server_asked_by(vpn):
    """The server of main is given by a name, and server_resolver is this
    outbound."""
    zone, qname = f"{RUN}/zone", "vps9.example.net"
    questions = lambda: sorted((e["resolver"], e["src"], e["type"]) for e in rig.dnslog.new() if e["name"] == qname)
    with open(zone, "w") as f:
        json.dump({qname: [300, VPS[4], VPS[6]]}, f)
    try:
        rig.dnslog.mark()
        reconfigured(vpn.config.replace(f"server = {VPS[4]}\n", f"server = {qname}\n\t\tserver_resolver = proton\n")); check("both proxies are running", *settled())
        for v in (4, 6):
            reach("host", HOST_DEFAULT, FOREIGN[v], 80, "main"); reach("c1", C1, FOREIGN[v], 80, "main")
        got = questions(); check("the name of the server is resolved only by the resolver of the outbound, from the address of wg0", got == [(PROTON_DNS[4], WG[4], 1), (PROTON_DNS[4], WG[4], 28)], got)
        vpn.kept_in("query for the server")
        rig.dnslog.mark(); sh("ip link set wg0 down"); renew(CLIENT_USER)
        got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80); check("new client while wg0 is down: main fails", got.startswith("ERR"), got)
        got = questions(); check("and no other resolver is queried", not got, got)
        vpn.kept_in("wg0 down")
        sh(f"ip link set wg0 up; ip addr replace {WG[6]}/128 dev wg0 nodad"); since = time.time()
        within("up again: main", 32, lambda: via(at(HOST_DEFAULT, tcp, FOREIGN[4], 80), "main", FOREIGN[4], 80), True, since)
    finally:
        os.unlink(zone); reconfigured(vpn.config)


def faults(dst):
    """The problems reported by bpfroute route for this address."""
    return [l.strip() for l in sh(f"bpfroute route {dst}").splitlines() if "unreachable" in l]


def unlearned():
    """Clear all names recorded for addresses."""
    table = "/run/bpfroute/bpf/config/domains"
    for e in json.loads(sh(f"bpftool -j map dump pinned {table}")):
        sh(f"bpftool map delete pinned {table} key hex {' '.join(b[2:] for b in e['key'])}")


def connected_before(dst, port, change):
    """Connect a UDP socket, make a change, then send."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    s.connect((dst, port)); change()
    try:
        s.send(b"x"); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def peer_of(dst, port):
    s = socket.create_connection((dst, port), T)
    return f"{s.getpeername()[0]} {s.getsockname()[0]}"


class Eth1:
    """A second uplink with its own router. It is connected to the far side of
    the world, so its default route has a higher metric."""
    def __init__(self, made_of="ip link add {} type veth peer name eth1 netns w", dev="eth1", far="eth1"):
        self.dev = dev
        sh(f"""{made_of.format(dev)}
            ip -n w addr add 10.98.0.1/24 dev {far}; ip -n w addr add 10.98.0.3/24 dev {far}; ip -n w addr add fd98::1/64 dev {far} nodad; ip -n w addr add fd98::3/64 dev {far} nodad
            ip -n w link set {far} up; ip addr add {ETH[4]}/24 dev {dev}; ip addr add {ETH[6]}/64 dev {dev} nodad; ip link set {dev} up""")
        self.route("add", 1)

    def route(self, how, n):
        sh(f"ip route {how} default via 10.98.0.{n} dev {self.dev} metric 5000; ip -6 route {how} default via fd98::{n} dev {self.dev} metric 5000")

    def close(self):
        sh(f"ip link del {self.dev}")


def tests_oif_eth():
    section("31  oifname: Ethernet interface with its own router")
    vpn, eth = None, Eth1()
    try:
        case("OIF-07")
        Vpn.dev = "eth1"; vpn = Vpn()
        everyone = (("host", HOST_DEFAULT), ("c1", C1))
        for v in (4, 6):
            for who, src in everyone:
                works(who, src, v, out="eth1")
            reach("the default route in main is still through eth0", HOST_DEFAULT, CN[v], 80, "direct")
        vpn.kept_in("through the router of eth1")
        log = Journal()
        eth.route("del", 1); since = time.time()
        within("default routes removed: removed from the table of the outbound", 1, lambda: sh(f"ip route show table {TABLE} default; ip -6 route show table {TABLE} default").count(" via "), 0, since)
        for v in (4, 6):
            for fn in (tcp, udp):
                # the errors for a route of type unreachable: fib_props in
                # net/ipv4/fib_semantics.c, ip6_rt_type_to_error()
                at_once(f"no router: {fn.__name__} {OUT[v]}", HOST_DEFAULT, fn, OUT[v], 80, want="ERR EHOSTUNREACH")
            got = at(C1, tcp, OUT[v], 80); check(f"no router: c1 {OUT[v]}", got.startswith("ERR"), got)
        want = [("warning", f"net: outbound proton: no {f} default route through eth1") for f in ("IPv4", "IPv6")]
        check("logged", log.until(lambda l: all(l.count(w) == 1 for w in want)), log.lines)
        eth.route("add", 3); since = time.time()
        for v in (4, 6):
            back_on("new router: host", HOST_DEFAULT, v, since, "eth1")
        got = sh(f"ip route show table {TABLE} default; ip -6 route show table {TABLE} default")
        check("it is used", "10.98.0.3" in got and "fd98::3" in got and "10.98.0.1 " not in got, got)
        vpn.kept_in("without a router")
        sh("ip link set eth1 down"); fails_everywhere("eth1 is down", vpn)
    finally:
        Vpn.dev = "wg0"
        if vpn:
            vpn.__exit__()
        eth.close()


def tests_oif_stacked():
    section("37  oifname: interfaces on top of another one")
    pair = "ip link add below type veth peer name eth1 netns w; ip link set below up; ip -n w link set eth1 up;"
    for what, dev, far, made_of in (
            ("a VLAN", "vlan9", "vlan9", pair + "ip link add {} link below type vlan id 9; ip -n w link add vlan9 link eth1 type vlan id 9"),
            ("a bridge", "br9", "eth1", pair + "ip link add {} type bridge; ip link set below master br9"),
            ("a bond", "bond9", "eth1", pair + "ip link add {} type bond mode active-backup miimon 100; ip link set below down; ip link set below master bond9")):
        vpn, eth = None, Eth1(made_of, dev, far)
        EXIT[dev] = ETH
        try:
            case("OIF-09")
            sh(f"nft 'table inet stacked {{ chain out {{ type nat hook postrouting priority srcnat; oifname {dev} masquerade; }}; }}'")
            Vpn.dev = dev; vpn = Vpn()
            until(lambda: sh(f"ip -6 route show default dev {dev}") != "" and "LOWER_UP" in sh(f"ip link show {dev}"), True, 10)
            for v in (4, 6):
                back_on(f"{what}: host", HOST_DEFAULT, v, time.time(), dev, 5)
                for who, src in LAN:
                    works(f"{what}: {who}", src, v, out=dev)
                got = at(G, told, ETH[v], 5209); check(f"{what}: a LAN device gets an error for a closed port of {ETH[v]}", got == "ERR ECONNREFUSED | ERR timeout", got)
            vpn.kept_in(what)
        finally:
            Vpn.dev = "wg0"
            if vpn:
                vpn.__exit__()
            sh("nft destroy table inet stacked"); eth.close()
            sh("ip link del below 2>/dev/null")


def using(v6=True, dev="wg0"):
    return ("info", f"net: outbound proton: using {dev}, {WG[4]}, {WG[6] if v6 else 'no IPv6 address'}")


def tests_oif_link():
    section("32  oifname: the interface is added, removed and changed")
    case("OIF-10")
    log = Journal()
    with Vpn(begin=False) as vpn, Tunnels("p", HOST[4], 10000, (OUT[4], 80), (OUT[6], 80)) as t:
        lines = log.read()
        check("wg0 does not exist: logged once", lines.count(("info", "net: wg0: not present, waiting for it")) == 1 and ("info", "ready") in lines, lines)
        fails_everywhere("wg0 missing", vpn, t)
        vpn.up(); since = time.time()
        for v in (4, 6):
            back_on("wg0 added: host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)
            t.reach("a device", (OUT[v], 80), "wg0")
        check("logged as in use", log.until(lambda l: l.count(using()) == 1), log.new())

        case("OIF-11")
        sh("ip link set wg0 down")
        check("down: warning logged", log.until(lambda l: ("warning", "net: outbound proton: wg0 is down, rejecting connections") in l), log.new())
        fails_everywhere("down", vpn, t)
        case("SHOW-08")
        for v in (4, 6):
            got = faults(OUT[v]); check(f"down: reported by bpfroute route {OUT[v]}", got == ["unreachable: wg0 is down"], got)
        case("OIF-11")
        sh(f"ip link set wg0 up; ip addr replace {WG[6]}/128 dev wg0 nodad"); since = time.time()
        for v in (4, 6):
            back_on("up again: host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)
        log.new()

        case("OIF-12")
        flows = {f"{who} {proto} {v}": Flow(src, proto, OUT[v]) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for proto in ("tcp", "udp") for v in (4, 6)}
        for what, f in flows.items():
            got = f.read(); check(f"open: {what}", f"src={WG[int(what[-1])]}" in got, got)
        was = socket.if_nametoindex("wg0"); vpn.down()
        for what, f in flows.items():
            if "host tcp" in what:
                os.write(f.cmd_w, b"g")
        time.sleep(1.5); vpn.up(); since = time.time()
        check("wg0 was replaced by another interface", socket.if_nametoindex("wg0") != was, was)
        for v in (4, 6):
            got = flows[f"host tcp {v}"].read(); check(f"existing connection of the host: continues without data loss, {OUT[v]}", f"src={WG[v]} n=1" in got, got)
            back_on("again: host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)
            f = flows[f"host udp {v}"]; f.again(); got = f.again(); check(f"existing UDP socket: continues, {OUT[v]}", f"src={WG[v]}" in got, got)
        for f in flows.values():
            f.close()
        vpn.kept_in("while it was missing")

        case("OIF-13")
        sh("ip link set wg0 down; ip link set wg0 name wgx; ip link set wgx up"); fails_everywhere("renamed", vpn)
        sh(f"ip link set wgx down; ip link set wgx name wg0; ip link set wg0 up; ip addr replace {WG[6]}/128 dev wg0 nodad"); since = time.time()
        for v in (4, 6):
            back_on("another interface is renamed to wg0: host", HOST_DEFAULT, v, since)

        case("OIF-14")
        log.new(); sh(f"ip addr del {WG[6]}/128 dev wg0")
        check("IPv6 address removed: logged", log.until(lambda l: using(False) in l), log.new())
        for fn in (tcp, udp):
            at_once(f"{fn.__name__} {OUT[6]}", HOST_DEFAULT, fn, OUT[6], 80)
        at_once("unconnected udp", HOST_DEFAULT, udp_unconnected, [(OUT[6], 80)])
        case("SHOW-08")
        got = faults(OUT[6]); check(f"no IPv6 address: reported by bpfroute route {OUT[6]}", got == ["unreachable: wg0 has no IPv6 address"], got)
        got = faults(OUT[4]); check(f"bpfroute route {OUT[4]} reports no error", not got, got)
        case("OIF-14")
        got = at(C1, tcp, OUT[6], 80); check(f"c1 {OUT[6]}", got.startswith("ERR"), got)
        works("IPv4 not affected: host", HOST_DEFAULT, 4); works("c1", C1, 4)
        was = vpn.passed("xv")["to6"]; vpn.kept_in("IPv6"); got = vpn.passed("xv")["to6"]; check("nothing leaves through wg0 with the address of eth0", got == was, got)
        sh(f"ip addr add {WG[6]}/128 dev wg0 nodad"); since = time.time()
        back_on("IPv6 address added: host", HOST_DEFAULT, 6, since)
        case("SHOW-08")
        got = faults(OUT[6]); check("still nothing", not got, got)

        case("OIF-15")
        flow = Flow(HOST_DEFAULT, "tcp", OUT[4]); flow.read()
        sh("ip netns exec xv wg set wg peer $(wg show wg0 public-key) allowed-ips 10.2.0.2/32,10.2.0.9/32,2a07:b944::2:2/128;"
           f"ip -n xv route add 10.2.0.9 dev wg; ip -n w route add 10.2.0.9 via {PEER[4]}; ip addr add 10.2.0.9/32 dev wg0; ip addr del {WG[4]}/32 dev wg0")
        since = time.time()
        for fn in (tcp, udp, lambda *a: udp_unconnected([a])):
            within("address changed: new connections use it", 1, lambda: "src=10.2.0.9 " in at(HOST_DEFAULT, fn, OUT[4], 80), True, since)
        got = flow.again(); check("existing connections are closed and use no other interface", got.startswith("ERR"), got); flow.close()
        sh(f"ip addr add {WG[4]}/32 dev wg0; ip addr del 10.2.0.9/32 dev wg0; ip -n w route del 10.2.0.9")
        since = time.time(); back_on("address restored: host", HOST_DEFAULT, 4, since)

        case("OIF-17")
        sh("ip -n xv link set wg down")
        got = at(HOST_DEFAULT, tcp, OUT[4], 80); check("peer down: no response", got == "ERR timeout", got)
        sh(f"ip -n xv link set wg up; ip -n xv route replace {WG[4]} dev wg; ip -n xv -6 route replace {WG[6]} dev wg")
        since = time.time()     # WireGuard starts a new handshake 15 s after unanswered data: KEEPALIVE_TIMEOUT + REKEY_TIMEOUT
        for v in (4, 6):
            back_on("peer back: host", HOST_DEFAULT, v, since, most=16)
        vpn.kept_in("changed addresses and peer")


def tests_oif_networkd():
    section("33  oifname: interface managed by systemd-networkd")
    case("OIF-16")
    with Vpn(begin=False) as vpn:
        there = sh("ip netns exec xv wg show wg public-key")
        base = "/etc/systemd/network/30-wg0"
        try:
            open(f"{base}.netdev", "w").write(f"[NetDev]\nName=wg0\nKind=wireguard\n[WireGuard]\nPrivateKey={open(f'{RUN}/wg-here').read()}"
                                              f"[WireGuardPeer]\nPublicKey={there}\nEndpoint={PEER[4]}:51820\nAllowedIPs=0.0.0.0/0,::/0\n")
            open(f"{base}.network", "w").write(f"[Match]\nName=wg0\n[Network]\nAddress={WG[4]}/32\nAddress={WG[6]}/128\n")
            sh(f"chown root:systemd-network {base}.netdev; chmod 640 {base}.netdev; networkctl reload"); since = time.time()
            for v in (4, 6):
                back_on("created by networkd: host", HOST_DEFAULT, v, since, most=10)
            want = outer_rules(networks=True)
            for how in ("networkctl reconfigure wg0", "networkctl reload", "systemctl restart systemd-networkd", "networkctl down wg0; sleep 0.5; networkctl up wg0"):
                gone = longest_without_rules(how); readdress()
                check(f"{how}: the fwmark rules are never missing", gone == 0, gone)
                within(f"{how}: rules and routes unchanged", 5, lambda: outer_rules(networks=True), want)
                for v in (4, 6):
                    works(f"{how}: host", HOST_DEFAULT, v); works(f"{how}: c1", C1, v)
            vpn.kept_in("networkd")
        finally:
            sh(f"rm -f {base}.netdev {base}.network; networkctl reload; ip link del wg0")


def longest_without_rules(command):
    """Number of times a fwmark rule was missing while the command ran, and for
    two seconds after."""
    p = subprocess.Popen(command, shell=True); end = time.time() + 2; missed = 0
    while p.poll() is None or time.time() < end:
        missed += sh(f"ip rule show fwmark {MARK}; ip -6 rule show fwmark {MARK}").count(f"lookup {TABLE}") != 2
    return missed


def sends_on(proto, dst, seconds):
    """Open connections or send datagrams continuously, ignoring errors."""
    end, n = time.time() + seconds, 0
    u = socket.socket(fam(dst), socket.SOCK_DGRAM)
    while time.time() < end:
        try:
            if proto == "udp":
                u.sendto(b"q", (dst, 80))
            elif proto == "connected":
                with socket.socket(fam(dst), socket.SOCK_DGRAM) as s:
                    s.connect((dst, 80)); s.send(b"q"); time.sleep(0.01); s.send(b"q")
            else:
                with socket.socket(fam(dst)) as s:
                    s.settimeout(0.3); s.connect((dst, 7)); s.recv(100); s.sendall(b"q\n"); s.recv(100)
        except OSError:
            pass
        n += 1; time.sleep(0.005)
    return str(n)


def tests_oif_churn(seconds=60):
    section("34  oifname: continuous traffic while the interface goes down, up, and is removed and added")
    case("OIF-18")
    with Vpn() as vpn:
        got, threads = [], []
        for who, src in (("host", HOST_DEFAULT), *LAN):
            for proto in ("tcp", "udp", "connected"):
                for v in (4, 6):
                    threads.append(threading.Thread(target=lambda *a: got.append(at(a[0], sends_on, a[1], OUT[a[2]], seconds)), args=(src, proto, v)))
        for t in threads:
            t.start()
        # A child forked while sh() is running inherits its pipe, and sh()
        # would wait until that child exits.
        until(lambda: all(open(f"/proc/self/task/{t.native_id}/children").read() for t in threads), True, 10)
        end, n = time.time() + seconds - 2, 0
        while time.time() < end:
            sh("ip link set wg0 down"); time.sleep(0.2); sh(f"ip link set wg0 up; ip addr replace {WG[6]}/128 dev wg0 nodad"); time.sleep(0.3)
            vpn.down(); time.sleep(0.2); vpn.up(); time.sleep(0.3); n += 1
        for t in threads:
            t.join()
        check(f"{n} rounds", n > 3 and len(got) == len(threads) and all(g.isdigit() for g in got), got)
        vpn.kept_in(f"{sum(int(g) for g in got if g.isdigit())} attempts")
        for ns in ("", "ip netns exec c1", "ip netns exec g"):      # close remaining connections, they would disturb other tests
            sh(f"{ns} ss -K dst {OUT[4]}; {ns} ss -K dst '[{OUT[6]}]'")
        # also at the remote end, which would otherwise retransmit and be
        # answered with a reset
        sh(f"ip netns exec w ss -K dst {WG[4]}; ip netns exec w ss -K dst '[{WG[6]}]'")
        since = time.time()
        for v in (4, 6):
            back_on("afterwards: host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)


class Stopped:
    """The daemon is stopped with SIGSTOP, only the programs in the kernel run.
    """
    def __enter__(self):
        self.pid = int(sh(f"systemctl show -P MainPID {rig.daemon}")); os.kill(self.pid, signal.SIGSTOP)
        until(lambda: "T" in sh(f"ps -o stat= -p {self.pid}"), True, 5)

    def __exit__(self, *_):
        os.kill(self.pid, signal.SIGCONT)


def from_source(src, dst, port):
    """Send a datagram with a source address set by IP_PKTINFO."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    level, kind, info = (socket.IPPROTO_IPV6, 50, socket.inet_pton(socket.AF_INET6, src) + bytes(4)) if ":" in src else \
                        (socket.IPPROTO_IP, 8, bytes(4) + socket.inet_aton(src) + bytes(4))
    try:
        s.sendmsg([b"q"], [(level, kind, info)], 0, (dst, port)); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def unspec(s):
    if ctypes.CDLL(None, use_errno=True).connect(s.fileno(), struct.pack("H14x", socket.AF_UNSPEC), 16):
        raise OSError(ctypes.get_errno(), "disconnect")


def moves(first, second, how):
    """Use one UDP socket for the first address and then the second, in several
    ways.

    An IPv6 socket still only receives from its first peer after a disconnect:
    __udp_disconnect() in net/ipv4/udp.c does not clear sk_v6_daddr, which is
    checked by compute_score() in net/ipv6/udp.c. The result then only shows
    whether the datagram was sent.
    """
    s = socket.socket(fam(first), socket.SOCK_DGRAM); s.settimeout(2); out = []

    def say(fn):
        try:
            fn(); out.append(s.recv(300).decode())
        except OSError as e:
            out.append("ERR " + name(e))
    say(lambda: (s.connect((first, 80)), s.send(b"q")))
    if how == "connect":
        say(lambda: (s.connect((second, 80)), s.send(b"q")))
    elif how == "unspec, connect":
        unspec(s); say(lambda: (s.connect((second, 80)), s.send(b"q")))
    elif how == "unspec, sendto":
        unspec(s)
        for _ in range(2):
            say(lambda: s.sendto(b"q", (second, 80)))
            if ":" in second and out[-1] == "ERR timeout":
                out[-1] = "sent"
    elif how == "sendto":
        say(lambda: s.sendto(b"q", (second, 80))); say(lambda: s.send(b"q"))
    return " | ".join(out)


def tcp_moves(first, second):
    """Connect one TCP socket to the first address, disconnect it and connect
    to the second."""
    s = socket.socket(fam(first)); s.settimeout(T); s.connect((first, 80)); out = [s.recv(300).decode()]
    unspec(s)
    try:
        s.connect((second, 80)); out.append(s.recv(300).decode())
    except OSError as e:
        out.append("ERR " + name(e))
    return " | ".join(out)


def marked(first, second):
    """A socket with a mark set by the program. Returns the responses and the
    final mark."""
    s = socket.socket(fam(first)); s.settimeout(T); s.setsockopt(socket.SOL_SOCKET, 36, 77)
    s.connect((first, 80)); out = [s.recv(300).decode()]; unspec(s); s.connect((second, 80)); out.append(s.recv(300).decode())
    return " | ".join([*out, str(s.getsockopt(socket.SOL_SOCKET, 36))])


def marked_later(proto, dst):
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(2); s.connect((dst, 7))
    if proto == "tcp":
        s.recv(300)
    s.setsockopt(socket.SOL_SOCKET, 36, 0)
    try:
        for _ in range(3):
            s.send(b"q\n")
        return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def tests_oif_leak():
    section("35  oifname: no traffic through other interfaces in unusual conditions")
    with Vpn() as vpn:
        case("OIF-20")
        flows = {f"{who} {proto}": Flow(src, proto, OUT[4]) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for proto in ("tcp", "udp")}
        for f in flows.values():
            f.read()
        want, was = outer_rules(), stat()
        with Stopped():
            sh(f"for f in -4 -6; do while ip $f rule del prio 900 fwmark {MARK} 2>/dev/null; do :; done; while ip $f rule del prio 901 2>/dev/null; do :; done;"
               f"ip $f route flush table {TABLE}; done; ip -6 route del unreachable default table {TABLE} metric 4294967295")     # not removed by ip route flush
            check("daemon stopped with SIGSTOP, rules and routes deleted", not outer_rules(), outer_rules())
            for what, f in flows.items():
                got = f.again(); check(f"existing connection fails: {what}", got.startswith("ERR"), got)
            for v in (4, 6):
                for who, src, fn in (("host tcp", HOST_DEFAULT, tcp), ("host udp", HOST_DEFAULT, udp), ("host unconnected", HOST_DEFAULT, lambda d, p: udp_unconnected([(d, p)])),
                                     ("c1 tcp", C1, tcp), ("c1 udp", C1, udp)):
                    got = at(src, fn, OUT[v], 80); check(f"new connection fails: {who} {OUT[v]}", got.startswith("ERR"), got)
                got = at(("w", None), told, WG[v], 5209); check(f"kernel errors for a closed port of {WG[v]} are not sent", got == "ERR timeout | ERR timeout", got)
            vpn.kept_in("without rules")
            got = raised(was); check("rejected by the last check and counted", got.get("oif_wrong", 0) > 0, got)
            check("no other counter increased", set(got) <= {"oif_wrong"}, got)
            check("other outbounds are not affected", via(at(HOST_DEFAULT, tcp, CN[4], 80), "direct", CN[4], 80), "")
        since = time.time()
        within("daemon resumed: everything restored", 1, outer_rules, want, since)
        for v in (4, 6):
            back_on("host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)
        for f in flows.values():
            f.close()

        case("OIF-21")
        with Stopped():
            vpn.down()
            for v in (4, 6):
                for who, src, fn in (("host tcp", HOST_DEFAULT, tcp), ("host udp", HOST_DEFAULT, udp), ("c1 tcp", C1, tcp)):
                    got = at(src, fn, OUT[v], 80); check(f"stopped, wg0 removed: {who} {OUT[v]}", got.startswith("ERR"), got)
            vpn.up()
            for v in (4, 6):
                for who, src, fn in (("host tcp", HOST_DEFAULT, tcp), ("host udp", HOST_DEFAULT, udp), ("c1 tcp", C1, tcp)):
                    got = at(src, fn, OUT[v], 80); check(f"stopped, wg0 added again: {who} {OUT[v]}", got.startswith("ERR"), got)
            vpn.kept_in("removed and added while stopped")
        since = time.time()
        for v in (4, 6):
            back_on("resumed: host", HOST_DEFAULT, v, since); back_on("c1", C1, v, since)
        vpn.down(); until(lambda: "901:" in sh("ip rule; ip -6 rule"), False, 5)
        with Stopped():
            vpn.up()
            sh("wg set wg0 peer $(ip netns exec xv wg show wg public-key) persistent-keepalive 1")      # otherwise the peer keeps using the previous keys
            until(lambda: sh("wg show wg0 latest-handshakes").split()[-1] != "0", True, 5)
            for v in (4, 6):
                got = at(("w", None), told, WG[v], 5209); check(f"removed and added while stopped: no error is sent for a closed port of {WG[v]}", got == "ERR timeout | ERR timeout", got)
            vpn.kept_in("added again while stopped")
        since = time.time()
        for v in (4, 6):
            back_on("resumed: host", HOST_DEFAULT, v, since)
        sh(f"ip addr del {WG[4]}/32 dev wg0; ip addr add {WG[4]}/32 dev eth0; ip -n w route replace {WG[4]} via {HOST[4]}")
        within("address moved to eth0: traffic from it uses eth0", 1, lambda: at(("w", None), told, WG[4], 5203), "ERR ECONNREFUSED | ERR timeout")
        sh(f"ip addr del {WG[4]}/32 dev eth0; ip addr add {WG[4]}/32 dev wg0; ip -n w route replace {WG[4]} via {PEER[4]}"); since = time.time()
        vpn.before = vpn.passed("w")
        back_on("address moved back to wg0: host", HOST_DEFAULT, 4, since)

        case("OIF-22")
        for v in (4, 6):
            for proto in ("tcp", "udp"):
                at_once(f"socket bound to eth0, {proto} {OUT[v]}", HOST_DEFAULT, bound_to, "eth0", proto, OUT[v], 80)
                at_once(f"bound to the address of eth0, {proto} {OUT[v]}", HOST_DEFAULT, bound_from, (HOST[v], 0), proto, OUT[v], 443)
                got = at(HOST_DEFAULT, bound_to, "wg0", proto, OUT[v], 80); check(f"bound to wg0, {proto}", via(got, "wg0", OUT[v], 80), got)
                got = at(HOST_DEFAULT, bound_from, (WG[v], 0), proto, OUT[v], 443 if proto == "udp" else 80); check(f"bound to the address of wg0, {proto}", f"src={WG[v]} " in got, got)
            at_once(f"IP_PKTINFO with the address of eth0, {OUT[v]}", HOST_DEFAULT, from_source, HOST[v], OUT[v], 80)
            got = at(HOST_DEFAULT, from_source, WG[v], OUT[v], 80); check("IP_PKTINFO with the address of wg0", via(got, "wg0", OUT[v], 80), got)
        vpn.kept_in("sockets bound to a device or address")

        case("OIF-23")
        for v in (4, 6):
            for a, b, x, y in ((OUT[v], CN[v], "wg0", "direct"), (CN[v], OUT[v], "direct", "wg0")):
                ok = lambda got, d, out: via(got, out, d, 80)
                got = at(HOST_DEFAULT, moves, a, b, "connect").split(" | "); check(f"{a}, then connect() to {b}: refused, as the source address would be kept", ok(got[0], a, x) and got[1].startswith("ERR"), got)
                got = at(HOST_DEFAULT, moves, a, b, "unspec, connect").split(" | "); check("disconnected first: correct outbound", ok(got[0], a, x) and ok(got[1], b, y), got)
                was = vpn.passed("xv")[f"to{v}"]; got = at(HOST_DEFAULT, moves, a, b, "unspec, sendto").split(" | "); by_wg0 = vpn.passed("xv")[f"to{v}"] - was
                check("disconnected, then sendto(): refused at most once, then correct outbound",
                      (ok(got[1], b, y) or got[1] == "sent" or got[1].startswith("ERR ECONN")) and (ok(got[2], b, y) or v == 6 and got[2] == "sent"), got)
                sent = sum(not g.startswith("ERR") for g in got[1:]); check("wg0 carries exactly the traffic of its outbound", by_wg0 == 1 if x == "wg0" else by_wg0 >= sent, (got, by_wg0))      # errors about responses use the outbound as well
                got = at(HOST_DEFAULT, moves, a, b, "sendto").split(" | ")
                check("connected, sendto() to another address: correct outbound or refused, the connection is kept", (ok(got[1], b, y) or got[1].startswith("ERR ")) and ok(got[2], a, x), got)
        vpn.kept_in("sockets that change their destination")

        case("OIF-24")
        for v in (4, 6):
            for a, b, x, y in ((OUT[v], CN[v], "wg0", "direct"), (CN[v], OUT[v], "direct", "wg0"), (OUT[v], FOREIGN[v], "wg0", "main")):
                got = at(HOST_DEFAULT, tcp_moves, a, b).split(" | "); check(f"one TCP socket, {a} and then {b}", via(got[0], x, a, 80) and via(got[1], y, b, 80), got)

        case("OIF-25")
        got = at(HOST_DEFAULT, marked, OUT[4], CN[4]).split(" | ")
        check("socket with SO_MARK: uses wg0, and the mark is restored for other outbounds", via(got[0], "wg0", OUT[4], 80) and via(got[1], "direct", CN[4], 80) and got[2] == "77", got)
        for proto in ("tcp", "udp"):
            got = at(HOST_DEFAULT, marked_later, proto, OUT[4]); check(f"SO_MARK cleared on an open {proto} socket: keeps the address of wg0 and leaves through it", got.startswith(f"src={WG[4]} "), got)
        vpn.kept_in("sockets with SO_MARK")


def aborted(got):
    """The error a program gets on a socket closed by sock_diag. A UDP socket
    is disconnected first, so send() reports that instead: udp_sendmsg() in
    net/ipv4/udp.c."""
    return got in ("ERR ECONNABORTED", "ERR EDESTADDRREQ") or "ConnectionAbortedError" in got


def tests_oif_change():
    section("36  oifname: changed configuration, restart and stop")
    with Vpn() as vpn:
        def flows():
            all_ = {f"{who} {proto}": Flow(src, proto, OUT[4]) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for proto in ("tcp", "udp")}
            all_["other"] = Flow(HOST_DEFAULT, "tcp", CN[4])
            for f in all_.values():
                f.read()
            return all_

        def as_before(when, all_):
            for what, f in all_.items():
                got = f.again(); check(f"{when}: existing flow continues: {what}", f"src={HOST[4] if what == 'other' else WG[4]}" in got, got)

        case("OIF-30")
        all_ = flows(); want = outer_rules()
        reconfigured(lambda t: t.replace("domain(refused.example)    -> reject", "domain(refused.example)    -> direct"))
        as_before("changed rule", all_); check("rules and routes unchanged", outer_rules() == want, outer_rules())
        case("OIF-33")
        def never_gone():
            missed, over = [], threading.Event()
            def watch():
                while not over.wait(0.02):
                    missed.extend(set(want) - set(outer_rules()))
            t = threading.Thread(target=watch); t.start(); return missed, lambda: (over.set(), t.join())
        missed, done = never_gone()
        restart(); restart(); sh(f"systemctl kill -s KILL --kill-whom=main {rig.daemon}"); time.sleep(6)
        wait_for(lambda: "ERR" * (sh(f"systemctl is-active {rig.daemon}") != "active") or "active", 60); done(); start()
        as_before("two restarts and one SIGKILL", all_); check("rules and routes were never missing", not missed, missed[:4])
        for f in all_.values():
            f.close()

        case("OIF-31")
        for what, change in (("outbound changed to a proxy", lambda t: vpn.kept),
                             ("other interface", lambda t: vpn.with_outbound(vpn.kept, dev="eth9")),
                             ("other mark", lambda t: vpn.with_outbound(vpn.kept, mark=9)),
                             ("other table", lambda t: vpn.with_outbound(vpn.kept, table=102))):
            all_ = flows(); log = Journal(); reconfigured(change)
            for one in ("host tcp", "host udp"):
                got = all_[one].again(); check(f"{what}: {one}: closed immediately", aborted(got), got)
            got = all_["c1 tcp"].again(); check(f"{what}: c1 tcp: reset", got == "ERR ECONNRESET", got)
            got = all_["other"].again(); check(f"{what}: other outbounds not affected", f"src={HOST[4]}" in got, got)
            lines = log.read(); check("the number of closed connections is logged", ("info", "net: outbound proton: closed 2 connections") in lines, lines)
            for f in all_.values():
                f.close()
            left = [l for l in outer_rules() if what != "other interface"]
            mark, table = {"other mark": (9, 101), "other table": (8, 102)}.get(what, (MARK, TABLE))
            rules_ = sh("ip rule; ip -6 rule")
            if what == "outbound changed to a proxy":
                check("its rules and routes are removed", not left, left)
            elif what != "other interface":
                check("only rules with the new mark or table", rules_.count(f"fwmark {mark:#x} lookup {table}") == 2 and rules_.count(f"fwmark {MARK:#x} lookup {TABLE}") == 0, rules_)
                check("the old table is empty", bool(sh("ip route show table 101 2>/dev/null")) == (table == 101), sh("ip route show table all"))
                works("it works: host", HOST_DEFAULT, 4) if mark == MARK else at(HOST_DEFAULT, tcp, OUT[4], 80)
            vpn.kept_in(what); reconfigured(vpn.config)
            works("restored: host", HOST_DEFAULT, 4); works("c1", C1, 6)

        case("OIF-32")
        # Without systemd, so that a daemon with another configuration takes
        # over the pinned objects. It blocks on the last file read before
        # attaching the programs, when its rules and routes are already
        # installed.
        def by_hand(config, hold=None):
            hold = f"mount --bind {hold} /proc/sys/net/ipv4/conf/all/rp_filter && " if hold else ""
            return subprocess.Popen(["unshare", "-m", "sh", "-c", f"{hold}exec {rig.daemon} run {config}"], stderr=subprocess.PIPE, text=True)

        def ready(p):
            return any("bpfroute: ready" in line for line in p.stderr)
        fifo, other = f"{RUN}/rp_filter", f"{RUN}/swapped.conf"; sh(f"rm -f {fifo}; mkfifo {fifo}")
        open(other, "w").write(vpn.with_outbound(vpn.kept, mark=9, table=102))
        stop(); d = by_hand(CONF); check("a daemon started without systemd", ready(d), ""); rig.relay = find_relay(); all_ = flows(); want = outer_rules()
        d.kill(); d.wait(); p = by_hand(other, fifo)
        held = lambda: "held" if "wait_for_partner" in sh(f"cat /proc/{p.pid}/stack") else "ERR not yet"
        check("the other configuration is loaded but not attached yet", wait_for(held, 120) == "held", sh(f"cat /proc/{p.pid}/stack"))
        new = sh("ip rule; ip -6 rule; ip route show table 102; ip -6 route show table 102")
        check("its rules and routes are installed", new.count("fwmark 0x9 lookup 102") == 2 and new.count("default dev wg0") == 2, new)
        for when in ("meanwhile", "killed at that point"):
            as_before(when, all_)
            for v in (4, 6):
                works(f"{when}: host", HOST_DEFAULT, v); works(f"{when}: c1", C1, v)
            check(f"{when}: the rules and routes of the first one are present", set(want) <= set(outer_rules()), outer_rules())
            p.kill(); p.wait()
        d = by_hand(CONF); check("first configuration again", ready(d), ""); rig.relay = find_relay()
        # the outbound was replaced in between, so its connections are closed
        # as for any type
        for one in ("host tcp", "host udp"):
            got = all_[one].again(); check(f"first configuration again: {one}: closed immediately", aborted(got), got)
        got = all_["c1 tcp"].again(); check("c1 tcp: reset", got == "ERR ECONNRESET", got)
        got = all_["other"].again(); check("other outbounds not affected", f"src={HOST[4]}" in got, got)
        within("its rules and routes are present", 1, outer_rules, want)
        within("those of the other one are removed", 1, lambda: sh("ip rule show fwmark 9; ip -6 rule show fwmark 9; ip route show table 102 2>/dev/null; ip -6 route show table 102 2>/dev/null"), "")
        for v in (4, 6):
            works("host", HOST_DEFAULT, v); works("c1", C1, v)
        for f in all_.values():
            f.close()
        d.send_signal(signal.SIGINT); d.wait(); start(); vpn.kept_in("during the whole test")

        case("OIF-34")
        all_ = flows(); stop()
        for one in ("host tcp", "host udp"):
            got = all_[one].again(); check(f"stopped: {one}: closed immediately", aborted(got), got)
        got = all_["other"].again(); check("other outbounds not affected", f"src={HOST[4]}" in got, got)
        got = all_["c1 tcp"].again(); check("c1 tcp is closed", got.startswith("ERR"), got)
        for f in all_.values():
            f.close()
        vpn.kept_in("stopping"); check("no rules or routes left", not outer_rules(), outer_rules())
        got = at(HOST_DEFAULT, tcp, OUT[4], 80); check("this host connects directly", via(got, "direct", OUT[4], 80), got)
        start(); vpn.before = vpn.passed("w")
        for v in (4, 6):
            works("started: host", HOST_DEFAULT, v)

    case("OIF-36")
    got = outer_rules(); check("without oifname: no rules or routes", not got, got)
    maps = {m["name"]: m for m in json.loads(sh("bpftool -j map show"))}
    check("and no program refers to one", json.loads(sh("bpftool -j map dump name exits") or "[]") == [] or "exits" in maps, list(maps))
