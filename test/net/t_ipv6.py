"""IPv6 as a network gives it: addresses from router advertisements, prefixes and
routers that come and go, link-local addresses, headers between IP and transport,
errors that routers report, an uplink with nothing but IPv6."""
from lib import *

FIRST, SECOND = "2a02:db1:1", "2a02:db1:2"
ROUTER, OTHER = "fe80::1", "fe80::2"
NETWORK = "/etc/systemd/network/20-wired.network"
HOPOPTS, DSTOPTS, RTHDR = 54, 59, 57
PADDING = bytes([0, 0, 1, 4, 0, 0, 0, 0])


def advertise(prefixes, router=ROUTER, lifetime=60, rdnss=True, extra=""):
    """What the network says of itself from now on; prefixes: [(prefix, valid, preferred)]"""
    silent()
    text = f"interface eth0 {{\nAdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 4; AdvDefaultLifetime {lifetime};\n{extra}\n"
    text += f"AdvRASrcAddress {{ {router}; }};\n"
    if rdnss:
        text += f"RDNSS {router} {{ AdvRDNSSLifetime 60; }};\n"
    for prefix, valid, preferred in prefixes:
        text += f"prefix {prefix}::/64 {{ AdvOnLink on; AdvAutonomous on; AdvValidLifetime {valid}; AdvPreferredLifetime {preferred}; }};\n"
    open(f"{RUN}/radvd.conf", "w").write(text + "};\n")
    sh(f"ip netns exec w radvd -C {RUN}/radvd.conf -p {RUN}/radvd.pid -m logfile -l {RUN}/radvd.log")


def silent():
    """The router says no more, not even good-bye."""
    if os.path.exists(f"{RUN}/radvd.pid"):
        sh(f"kill -9 $(cat {RUN}/radvd.pid); rm -f {RUN}/radvd.pid")
        time.sleep(0.3)


def own(prefix="", flags=""):
    """This host's global addresses on the uplink, without those that are still being checked."""
    lines = sh(f"ip -6 -o addr show dev eth0 scope global {flags}").splitlines()
    return [l.split()[3].split("/")[0] for l in lines if "tentative" not in l and l.split()[3].startswith(prefix)]


def known():
    """The addresses that the programs take for this host's."""
    return {socket.inet_ntop(socket.AF_INET6, bytes(int(b, 16) for b in e["key"]))
            for e in json.loads(sh("bpftool -j map dump name local_addrs") or "[]")}


def out_of(got):
    return m.group(1) if (m := re.search(r"src=(\S+)", got)) else got


def near(who, src, dst, port, prefix, protos=("tcp", "udp"), wanted=None):
    """Direct, from an address of the prefix."""
    for proto in protos:
        got = at(src, tcp if proto == "tcp" else udp, dst, port)
        ok = f"dst={dst}:{port}" in got and out_of(got).startswith(prefix) and (not wanted or out_of(got) in wanted)
        check(f"{who} {proto} {dst}:{port} direct, from {prefix}", ok, got)


def with_header(dst, port, proto, option, value, v=6):
    """A socket that puts a header of its own between IP and transport."""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.setsockopt(socket.IPPROTO_IPV6, option, value)
        s.connect((dst, port)); s.send(b"q"); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def in_fragments(dst, port, size):
    """A datagram cut into packets of 1280 bytes."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(T)
    s.setsockopt(socket.IPPROTO_IPV6, 24, 1280)
    try:
        s.connect((dst, port)); s.send(b"q" * size); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def by_way_of(first, last):
    """A segment routing header, RFC 8754 2: to first, then to last."""
    return bytes([0, 4, 4, 1, 1, 0, 0, 0]) + bytes(16) + socket.inet_pton(socket.AF_INET6, first)


def ask_from(server, qname, connected):
    """A query by a socket that is connected or not, and who the answer seems to come from."""
    to = place(server, 53)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(T); q = asking(qname)
    try:
        if connected:
            s.connect(to); s.send(q)
        else:
            s.sendto(q, to)
        r, peer = s.recvfrom(1500)
        return f"rcode={r[3] & 15} answers={r[7]} " + ("the one asked" if (peer[0].split("%")[0], *peer[1:]) == to else f"from {peer}, asked {to}")
    except OSError as e:
        return "ERR " + name(e)


def too_far(dst, port, hops):
    """A datagram that a router on the way gives up: what the socket is told, and by whom."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(T)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, hops); s.setsockopt(socket.IPPROTO_IPV6, 25, 1)
    s.connect((dst, port)); s.send(b"q")
    try:
        return s.recv(300).decode()
    except OSError as e:
        _, anc, _, _ = s.recvmsg(1, 512, socket.MSG_ERRQUEUE)
        data = anc[0][2]
        return f"{name(e)} origin={data[4]} type={data[5]} by {socket.inet_ntop(socket.AF_INET6, data[24:40])}"


def twice(dst, port, size):
    """The first datagram may be too big for a link on the way; the next is cut to fit."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(1.5); s.connect((dst, port)); got = "ERR nothing"
    for _ in range(3):
        try:
            s.send(b"q" * size); return s.recv(300).decode()
        except OSError as e:
            got = "ERR " + name(e)
    return got


def spoofed6(src, sport, dst, dport):
    payload = struct.pack("!HHHH", sport, dport, 9, 0) + b"q"
    s_, d_ = (socket.inet_pton(socket.AF_INET6, a) for a in (src, dst))
    payload = payload[:6] + struct.pack("!H", 0xffff - csum(pseudo(s_, d_, 17, 9) + payload)) + payload[8:]
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        s.sendto(struct.pack("!IHBB", 6 << 28, len(payload), 17, 64) + s_ + d_ + payload, (dst, 0)); return "sent"
    except OSError as e:
        return "ERR " + name(e)


def joins(group, dev):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("I", socket.if_nametoindex(dev)))
    time.sleep(1.2)
    return "joined"


def heard(where, dev, wanted, fn):
    """The frames that wanted says yes to, of those that cross dev while fn runs: what from, where to."""
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        enter(where, None); p = watch(dev); os.write(w, b"-")
        seen = [l3(f) for f, out, _ in frames(p, 3) if not out and wanted(f)]
        os.write(w, " ".join(f"{proto}:{'>'.join(socket.inet_ntop(socket.AF_INET if len(a) == 4 else socket.AF_INET6, a) for a in (s, d))}"
                             for _, proto, s, d, _ in seen).encode()[:60000]); os._exit(0)
    os.close(w); os.read(r, 1); fn()
    got = b""
    while more := os.read(r, 65536):
        got += more
    os.close(r); os.waitpid(pid, 0)
    return got.decode().split()


def pushing(port, seconds, w):
    """Somebody outside who goes on speaking, clearly, to whoever came."""
    here = (*FOREIGN.values(), *CN.values())
    tcps = [socket.create_server((a, port), family=fam(a)) for a in here]
    udps = [socket.socket(fam(a), socket.SOCK_DGRAM) for a in here]
    for a, s in zip(here, udps):
        s.bind((a, port))
    os.write(w, b"-"); peers = []; end = time.time() + seconds
    while time.time() < end:
        for s in select.select(tcps + udps, [], [], 0.1)[0]:
            if s in tcps:
                c, _ = s.accept(); c.setblocking(False); peers.append(c.send)
            else:
                _, who = s.recvfrom(100); peers.append(lambda data, s=s, who=who: s.sendto(data, who))
        for say in peers:
            try:
                say(b"SECRET-SECRET-SECRET")
            except OSError:
                pass


def listening_to(proto, dst, port, w):
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    s.connect((dst, port)); s.send(b"q"); os.write(w, b"-" if b"SECRET" in s.recv(100) else b"x")
    s.settimeout(60)
    while s.recv(1000):
        pass


def tests_gone():
    """The one who asked is not there any more, and the proxy goes on answering."""
    section("gone: answers of the proxy for addresses that are not here any more")
    said = lambda f, *whom: b"SECRET" in f and {socket.inet_pton(fam(a), a) for a in whom} & set(l3(f)[2:4])
    clear = lambda f: said(f, *FOREIGN.values())
    server = forked(("w", None), pushing, 8088, 150)
    case("ERR-02")
    for who, src in (("c1", C1), ("host", HOST_DEFAULT)):
        for v in (4, 6):
            for what, dst in (("through the proxy", FOREIGN[v]), ("direct", CN[v])):
                def closes():
                    pid, r = forked(src, listening_to, "udp", dst, 8088); os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)
                got = heard("w", "eth0", lambda f: said(f, dst), closes)
                check(f"v{v} {who} hangs up, {what}: the other end is {'told' if dst == CN[v] else 'not told past the proxy'}", bool(got) == (dst == CN[v]), got[:5])
    case("ERR-03")
    kids = [forked(C1, listening_to, proto, FOREIGN[v], 8088) for v in (4, 6) for proto in ("tcp", "udp")]
    got = heard("w", "eth0", clear, lambda: sh("ip -n c1 link set host0 down; ip neigh flush dev vz-nspawn; ip -6 neigh flush dev vz-nspawn")) + heard("w", "eth0", clear, lambda: time.sleep(3))
    check("c1 does not answer any more: this host does not tell the other end past the proxy", not got, got[:5])
    sh("ip -n c1 link set host0 up"); readdress()
    for pid, r in kids:
        os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)
    until(lambda: bool(sh("ip -n c1 -6 route show default")), True, 20)
    case("ADDR-02")
    for who, src, go, come in (
            ("c1", C1, "ip link set vz-nspawn down; ip addr flush dev vz-nspawn", "ip link set vz-nspawn up; networkctl reconfigure vz-nspawn"),
            ("host", HOST_DEFAULT, "ip addr add 10.99.0.3/24 dev eth0; ip -6 addr add fd99::3/64 dev eth0 nodad; ip addr del 10.99.0.2/24 dev eth0; ip -6 addr del fd99::2/64 dev eth0;"
             "ip route replace default via 10.99.0.1; ip -6 route replace default via fd99::1", "ip addr flush dev eth0 scope global; networkctl reconfigure eth0")):
        kids = [forked(src, listening_to, proto, FOREIGN[v], 8088) for v in (4, 6) for proto in ("tcp", "udp")]
        got = heard("w", "eth0", clear, lambda: None)
        check(f"{who} listens to somebody outside, and all of it goes through the proxy", not got, got[:5])
        got = heard("w", "eth0", clear, lambda: sh(go))
        check(f"{who} is gone: nothing the proxy still has for it goes out in the clear", not got, got[:5])
        sh(come); time.sleep(4)
        for pid, r in kids:
            os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)
    os.kill(server[0], signal.SIGKILL); os.waitpid(server[0], 0); os.close(server[1])
    until(lambda: bool(sh("ip -n c1 -6 route show default")) and "192.168" in sh("ip -4 addr show dev vz-nspawn"), True, 20)
    readdress(); rig.gateway = gateways()


def uplink(text):
    open(NETWORK, "w").write(f"[Match]\nName=eth0\n[Network]\n{text}")
    sh("networkctl reload; networkctl reconfigure eth0")


V4 = "Address=10.99.0.2/24\nGateway=10.99.0.1\nDNS=114.114.114.114\n"


def tests_ipv6():
    section("ipv6: addresses and routers that are advertised")
    kept = open(NETWORK).read(); started = []
    sh(f"ip -n w addr add {ROUTER}/64 dev eth0 nodad; ip -n w addr add {OTHER}/64 dev eth0 nodad;"
       f"ip -n w addr add {FIRST}::1/64 dev eth0 nodad; ip -n w addr add {SECOND}::1/64 dev eth0 nodad; ip -n w addr add {FIRST}::dead/64 dev eth0 nodad")
    for script, log, where in (("world.py", "world.log", (f"{ROUTER}%eth0", f"{FIRST}::dead")), ("dns.py", "dns.log", (f"{ROUTER}%eth0",))):
        started.append(subprocess.Popen(["ip", "netns", "exec", "w", "python3", f"{os.path.dirname(os.path.abspath(__file__))}/{script}", f"{RUN}/{log}", *where]))
    try:
        advertise([(FIRST, 60, 40)])
        uplink(V4 + "IPv6AcceptRA=yes\nIPv6PrivacyExtensions=yes\n")
        advertised(kept)
        link_local()
        headers()
        reported()
        lan()
        delegated()
        changes()
        alone()
    finally:
        silent()
        for p in started:
            p.kill(); p.wait()
        open(NETWORK, "w").write(kept); sh("networkctl reload; networkctl reconfigure eth0")
        for a in (f"{ROUTER}/64", f"{OTHER}/64", f"{FIRST}::1/64", f"{SECOND}::1/64", f"{FIRST}::dead/64"):
            sh(f"ip -n w addr del {a} dev eth0")
    got = wait_for(lambda: at(HOST_DEFAULT, tcp, CN[6], 80))
    check("with the addresses of before: host tcp direct", via(got, "direct", CN[6], 80), got)


def advertised(kept):
    case("IP6-01")
    got = until(lambda: len(own(FIRST)) >= 2 and ROUTER in sh("ip -6 route show default"), True, 30)
    check("a stable and a temporary address, and the router is a link-local one", got, (own(FIRST), sh("ip -6 route show default")))
    time.sleep(1)
    check("the programs know every one of them", set(own(FIRST)) <= known(), (own(FIRST), known()))
    temporary = own(FIRST, "temporary")
    near("host", HOST_DEFAULT, CN[6], 80, FIRST, wanted=temporary)
    near("host by group", HOST_DIRECT, FOREIGN[6], 80, FIRST, wanted=temporary)
    near("c1", C1, CN[6], 80, FIRST)
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        reach(who, src, FOREIGN[6], 443, "main")
        refused(who, src, FOREIGN[6], 3478)
    reach("c2", C2, FOREIGN[6], 80, "proton")

    case("IP6-02")
    child = [forked(HOST_DEFAULT, serving, 5201 + n, a) for n, a in enumerate(own(FIRST))]
    for n, a in enumerate(own(FIRST)):
        kind = "temporary" if a in temporary else "stable"
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(PHONE, fn, a, 5201 + n)
            check(f"somebody outside {proto} -> the {kind} address: answered from it", got == "pong", got)
    for pid, r in child:
        os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)

    case("IP6-03")
    sh(f"ip -6 addr add {FIRST}::dead/64 dev eth0"); time.sleep(2.5)
    state = sh(f"ip -6 addr show dev eth0 to {FIRST}::dead")
    check("an address that another machine has: the kernel does not use it", "dadfailed" in state, state)
    check("and the programs do not take it for this host's", f"{FIRST}::dead" not in known(), known())
    reach("host", HOST_DEFAULT, f"{FIRST}::dead", 80, "main", ("tcp",))
    reach("c1", C1, f"{FIRST}::dead", 80, "main")
    sh(f"ip -6 addr del {FIRST}::dead/64 dev eth0")


def serving(port, address, w):
    os.write(w, b"-"); serve(port, address)


def link_local():
    server = f"{ROUTER}%eth0"
    case("IP6-04")
    got = until(lambda: ROUTER in sh("resolvectl dns eth0"), True, 20)
    check("systemd-resolved has the resolver that the router advertised", got, sh("resolvectl dns eth0"))
    for proto in ("udp", "tcp"):
        resolved_by("host", HOST_DEFAULT, server, "example.com", PUBLIC_DNS, "main", proto, SITE[4])
        resolved_by("host by group", HOST_HK, server, "example.com", (CF_DNS[4], CF_DNS[6]), "hk", proto, SITE[4])
    for connected in (True, False):
        qname = unique("example.com"); got = at(HOST_DEFAULT, ask_from, server, qname, connected); seen = asked(qname)
        check(f"a query to a link-local resolver, {'connected' if connected else 'sendto()'}: answered by the outbound's, and seems to be from the one asked",
              got == "rcode=0 answers=1 the one asked" and seen and all(e["resolver"] in PUBLIC_DNS for e in seen), (got, seen))
    mine = {ns: sh(f"ip -6 -o addr show dev {dev} scope link | awk '{{print $4}}' | cut -d/ -f1") for ns, dev in (("c1", "vz-nspawn"), ("g", "wlan0"))}
    for who, src, dev, resolvers, out in (("c1", C1, "host0", PUBLIC_DNS, "main"), ("c2", C2, "host0", ("10.2.0.1", "2a07:b944::2:1"), "proton")):
        for proto in ("udp", "tcp"):
            resolved_by(who, src, f"{mine['c1']}%{dev}", "example.com", resolvers, out, proto, SITE[4])
        for connected in (True, False):
            got = at(src, ask_from, f"{mine['c1']}%{dev}", unique("example.com"), connected)
            check(f"{who} asks the bridge's link-local address, {'connected' if connected else 'sendto()'}", got == "rcode=0 answers=1 the one asked", got)

    case("IP6-05")
    near("host", HOST_DEFAULT, server, 80, "fe80")
    near("host by group", HOST_PROTON, server, 443, "fe80")
    child = forked(HOST_DEFAULT, serving, 5201, "::")
    here = sh("ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1")
    for proto, fn in (("tcp", tcp), ("udp", udp)):
        got = at(("w", None), fn, f"{here}%eth0", 5201)
        check(f"a neighbour {proto} -> this host's link-local address", got == "pong", got)
        sh(f"nft insert rule inet KILLSWITCH input iifname vz-nspawn {proto} dport 5201 accept")
        got = at(C1, fn, f"{mine['c1']}%host0", 5201)
        check(f"c1 {proto} -> the bridge's link-local address", got == "pong", got)
        got = at(C1, fn, f"{mine['c1']}%host0", 34684)
        check(f"c1 {proto} -> a proxy's port on the bridge's link-local address: nothing", got.startswith("ERR"), got)
    os.kill(child[0], signal.SIGKILL); os.waitpid(child[0], 0); os.close(child[1])

    case("IP6-06")
    report = lambda f: l3(f)[1] == 0 and f[54] == 58 and f[62] == 143 and socket.inet_pton(socket.AF_INET6, "ff02::1:2345") in f
    got = heard("w", "eth0", report, lambda: at(HOST_DEFAULT, joins, "ff02::1:2345", "eth0"))
    check("host joins a group: the listener report is on the link", got, got)
    solicited = lambda f: l3(f)[1] == 58 and f[54] == 135
    got = heard("w", "eth0", solicited, lambda: (sh("ip -6 neigh flush dev eth0"), at(HOST_DEFAULT, udp, CN[6], 80)))
    check("neighbours are still looked for", got, got)


def headers():
    case("IP6-07")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for what, option in (("destination options", DSTOPTS), ("hop-by-hop options", HOPOPTS)):
            for proto in ("tcp", "udp"):
                got = at(src, with_header, CN[6], 80, proto, option, PADDING)
                check(f"{who} {proto} with {what} direct", f"dst={CN[6]}:80" in got and out_of(got).startswith(FIRST), got)
                got = at(src, with_header, FOREIGN[6], 80, proto, option, PADDING)
                check(f"{who} {proto} with {what} -> main", via(got, "main", FOREIGN[6], 80), got)
                rig.world.mark(); got = at(src, with_header, FOREIGN[6], 3478, proto, option, PADDING)
                check(f"{who} {proto} with {what} refused", got in ("ERR ECONNREFUSED", "ERR EPERM") and not rig.world.new(), got)
    case("IP6-08")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for proto in ("tcp", "udp"):
            for what, dst, first in (("a direct one, by way of one that is not", CN[6], FOREIGN[6]), ("one that is not, by way of a direct one", FOREIGN[6], CN[6])):
                to = socket.inet_pton(socket.AF_INET6, first)
                got = heard("w", "eth0", lambda f: l3(f)[1] in (6, 17, 43) and l3(f)[3] == socket.inet_pton(socket.AF_INET6, FOREIGN[6]),
                            lambda: at(src, with_header, dst, 443, proto, RTHDR, by_way_of(first, dst)))
                check(f"{who} {proto} to {what}: nothing goes direct to the one that is not", not got, got)

    case("IP6-09")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for size in (1300, 3000, 9000):
            got = at(src, in_fragments, CN[6], 80, size)
            check(f"{who} udp of {size} bytes, in fragments, direct", f"len={size}" in got and out_of(got).startswith(FIRST), got)
            rig.world.mark(); got = at(src, in_fragments, FOREIGN[6], 3478, size)
            check(f"{who} udp of {size} bytes, in fragments, refused", got in ("ERR ECONNREFUSED", "ERR EPERM") and not rig.world.new(), got)
        got = at(src, in_fragments, FOREIGN[6], 80, 1300)
        check(f"{who} udp of 1300 bytes, in fragments, -> main", via(got, "main", FOREIGN[6], 80) and "len=1300" in got, got)


def reported():
    case("IP6-10")
    sh("ip -n w link set xm mtu 1280")
    try:
        for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
            got = at(src, tcp_bulk, VPS[6])
            check(f"{who} tcp 2 MiB over a link of 1280 behind the router", "sha=MATCH" in got and out_of(got).startswith(FIRST), got[:90])
            sh("ip -6 route flush cache; ip -n c1 -6 route flush cache")
            got = at(src, twice, VPS[6], 80, 1400)
            check(f"{who} udp of 1400 bytes over it: too big, then in fragments", "len=1400" in got, got)
            sh("ip -6 route flush cache; ip -n c1 -6 route flush cache")
    finally:
        sh("ip -n w link set xm mtu 1500")
    case("IP6-11")
    got = at(HOST_DEFAULT, too_far, VPS[6], 80, 1)
    check("host udp with one hop left: the router's word reaches the socket", got.startswith("EHOSTUNREACH origin=3 type=3 by 2a02:db1:"), got)
    got = at(C1, too_far, VPS[6], 80, 1)
    check("c1 udp with one hop left: this host says so", got.startswith("EHOSTUNREACH origin=3 type=3 by") and rig.gateway["c1"][6] in got, got)
    got = at(C1, too_far, VPS[6], 80, 2)
    check("c1 udp with two hops left: the next router says so", got.startswith("EHOSTUNREACH origin=3 type=3 by 2a02:db1:"), got)
    got = at(HOST_DEFAULT, too_far, FOREIGN[6], 80, 1)
    check("host udp with one hop left -> main: the proxy is here", via(got, "main", FOREIGN[6], 80), got)


def lan():
    case("IP6-12")
    net = rig.gateway["c2"][6].rsplit(":", 1)[0].split("::")[0]
    more = [f"{':'.join(net.split(':')[:4])}::{n}" for n in ("aaaa", "bbbb")]
    for a in more:
        sh(f"ip -n c2 -6 addr add {a}/64 dev host0 nodad")
    for a in more + [""]:
        for proto in ("tcp", "udp"):
            got = at(C2, bound_from, (a, 0), proto, FOREIGN[6], 80)
            check(f"c2, known by its MAC, {proto} from {a or 'the address it picks'} -> proton", via(got, "proton", FOREIGN[6], 80), got)
    case("IP6-13")
    victim = sh("ip -n c2 -6 -o addr show host0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1")
    mine = sh("ip -n c1 -6 -o addr show host0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1"); rig.world.mark()
    at(C1, spoofed6, mine, 20223, FOREIGN[6], 80); at(C1, spoofed6, mine, 20223, CN[6], 80); time.sleep(0.4); seen = rig.world.new()
    check("what c1 builds itself, from its own address, arrives", len(seen) == 2, seen)
    for what, claimed in (("an address outside", CN[6]), ("this host's", own(FIRST)[0]), ("one on no interface", "fd77::7")):
        rig.world.mark()
        got = at(C1, spoofed6, claimed, 20223, FOREIGN[6], 80) + " " + at(C1, spoofed6, claimed, 20223, CN[6], 80)
        time.sleep(0.4); seen = [e for e in rig.world.new() if e.get("dst", "").startswith((FOREIGN[6], CN[6]))]
        check(f"c1 claims to be {what}: nothing arrives", got == "sent sent" and not seen, (got, seen))
    at(C1, spoofed6, victim, 20224, FOREIGN[6], 80); time.sleep(0.3)
    got = at(C2, bound_from, ("", 20224), "udp", FOREIGN[6], 80)
    check("c1 claims to be c2: c2's own go where they went", via(got, "proton", FOREIGN[6], 80), got)
    linked = sh("ip -n c1 -6 -o addr show host0 scope link | awk '{print $4}' | cut -d/ -f1")
    rig.world.mark(); at(C1, spoofed6, linked, 20225, CN[6], 80); time.sleep(0.4); seen = rig.world.new()
    check("a link-local source does not leave the link", not seen, seen)
    here = sh("ip -6 -o addr show vz-nspawn scope link | awk '{print $4}' | cut -d/ -f1")
    refusals = lambda: int(re.search(r"^rp_filter +(\d+)", sh("bpfroute stat"), re.M).group(1))
    before = refusals(); got = at(C1, spoofed6, here, 20226, own(FIRST)[0], find_relay()); time.sleep(0.4)
    check("c1 claims to be this host on the link: refused", got == "sent" and refusals() == before + 1, (got, before, refusals()))
    for v, dst in (("tcp", tcp), ("udp", udp)):
        got = at(C1, dst, victim, 20299)
        check(f"c1 {v} -> c2 on the same bridge", got == "ERR ECONNREFUSED", got)


def lends(prefix):
    """The network's DHCPv6 server from now on: whoever asks gets a /56 out of this."""
    sh("pkill kea-dhcp6; sleep 0.5; mkdir -p /run/kea")
    open(f"{RUN}/kea.json", "w").write(json.dumps({"Dhcp6": {
        "interfaces-config": {"interfaces": ["eth0"]}, "lease-database": {"type": "memfile", "persist": False},
        "renew-timer": 10, "rebind-timer": 20, "preferred-lifetime": 30, "valid-lifetime": 40,
        "subnet6": [{"id": 1, "subnet": f"{FIRST}::/64", "interface": "eth0", "pd-pools": [{"prefix": f"{prefix}::", "prefix-len": 48, "delegated-len": 56}]}]}}))
    sh(f"KEA_PIDFILE_DIR={RUN} KEA_LOCKFILE_DIR={RUN} setsid ip netns exec w kea-dhcp6 -X -c {RUN}/kea.json > {RUN}/kea.log 2>&1 < /dev/null &")
    here = sh("ip -6 -o addr show dev eth0 scope link | awk '{print $4}' | cut -d/ -f1")
    sh(f"ip -n w -6 route replace {prefix}::/48 via {here} dev eth0")


def delegated():
    case("IP6-18")
    drop = "/etc/systemd/network/80-container-vz.network.d/zz-delegated.conf"
    lent = ("2a02:db1:81", "2a02:db1:82")
    having = lambda prefix: [a for a in sh("ip -n c1 -6 -o addr show dev host0 scope global | grep -v deprecated | awk '{print $4}'").splitlines() if a.startswith(prefix)]
    try:
        lends(lent[0])
        advertise([(FIRST, 60, 40)], extra="AdvManagedFlag on; AdvOtherConfigFlag on;")
        open(drop, "w").write("[Network]\nDHCPPrefixDelegation=yes\nIPMasquerade=ipv4\n")
        uplink(V4 + "IPv6AcceptRA=yes\nIPv6PrivacyExtensions=yes\nDHCP=ipv6\n[DHCPv6]\nPrefixDelegationHint=::/56\nUseAddress=no\n")
        sh("networkctl reconfigure vz-nspawn")
        for n, prefix in enumerate(lent):
            if n:
                lends(prefix); sh("networkctl reconfigure eth0")
            got = until(lambda: bool(having(prefix)) and bool(own(FIRST)), True, 60)
            check(f"the network lends {'a' if not n else 'another'} prefix: c1 has an address of its own in it", got, (having(prefix), sh("ip -6 -o addr show dev vz-nspawn scope global"), sh(f"tail -3 {RUN}/kea.log")))
            time.sleep(1); readdress(); rig.gateway = gateways()
            near("c1, not translated,", C1, CN[6], 80, prefix)
            reach("c1", C1, FOREIGN[6], 80, "main"); refused("c1", C1, FOREIGN[6], 3478); reach("c2", C2, FOREIGN[6], 80, "proton")
            got = at(C1, twice, VPS[6], 80, 3000); check("c1 udp in fragments, direct", "len=3000" in got and out_of(got).startswith(prefix), got)
            for proto in ("udp", "tcp"):
                resolved_by("c1", C1, rig.gateway["c1"][6], "example.com", PUBLIC_DNS, "main", proto, SITE[4])
        check("the programs know this host's address in it", any(a.startswith(lent[1]) for a in known()), known())
    finally:
        sh(f"pkill kea-dhcp6; rm -f {drop}; networkctl reload; networkctl reconfigure vz-nspawn")
        for prefix in lent:
            sh(f"ip -n w -6 route del {prefix}::/48; for c in c1 c2; do ip -n $c -6 addr flush dev host0 to {prefix}::/48; done")
        advertise([(FIRST, 60, 40)]); uplink(V4 + "IPv6AcceptRA=yes\nIPv6PrivacyExtensions=yes\n")
        until(lambda: bool(own(FIRST)) and "192.168" in sh("ip -4 addr show dev vz-nspawn"), True, 30); time.sleep(3)
        readdress(); rig.gateway = gateways()


def changes():
    case("IP6-14")
    flows = {f"{who} {kind} {'direct' if dst == CN[6] else '-> main'}": (Flow(src, kind, dst), dst)
             for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for kind in ("tcp", "udp") for dst in (CN[6], FOREIGN[6])}
    begun = {what: out_of(f.read()) for what, (f, _) in flows.items()}
    old = own(FIRST)
    advertise([(FIRST, 40, 0), (SECOND, 60, 40)])
    got = until(lambda: len(own(SECOND)) >= 2 and not own(FIRST, "-deprecated"), True, 30)
    check("the network renumbers: new addresses, the old ones are deprecated", got, sh("ip -6 -o addr show dev eth0 scope global"))
    time.sleep(1)
    check("the programs know old and new", set(own()) <= known(), (own(), known()))
    for what, (f, _) in flows.items():
        got = out_of(f.again())
        check(f"open: {what}: goes on from where it was", got == begun[what], (begun[what], got))
    near("new: host", HOST_DEFAULT, CN[6], 80, SECOND); near("new: c1", C1, CN[6], 80, SECOND)
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        reach(f"new: {who}", src, FOREIGN[6], 80, "main")
        refused(who, src, own(SECOND)[0], 34684, prompt=who == "host")

    case("IP6-15")
    advertise([(SECOND, 60, 40)])
    direct = lambda f: l3(f)[1] in (6, 17) and socket.inet_pton(socket.AF_INET6, FOREIGN[6]) in l3(f)[2:4]
    leaked = heard("w", "eth0", direct, lambda: None)
    got = until(lambda: not own(FIRST), True, 60)
    check("the old addresses are gone", got, own()); time.sleep(1)
    check("and the programs have forgotten them", not known() & set(old), known())
    leaked += heard("w", "eth0", direct, lambda: [f.again() for f, dst in flows.values() if dst == FOREIGN[6]])
    check("what was open through a proxy: nothing of it is seen on the uplink", not leaked, leaked)
    for f, _ in flows.values():
        f.close()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        near(who, src, CN[6], 80, SECOND); reach(who, src, FOREIGN[6], 80, "main")

    case("IP6-16")
    advertise([(SECOND, 60, 40)], router=ROUTER, lifetime=0)
    until(lambda: "default" not in sh("ip -6 route show default"), True, 20)
    got = sh("ip -6 route show default"); check("the router resigns: no way out by IPv6", not got, got)
    refused("host", HOST_DEFAULT, CN[6], 80); refused("c1", C1, CN[6], 80, prompt=False)
    got = at(HOST_DEFAULT, tcp, FOREIGN[6], 80); check("host tcp -> main, whose server is reached by IPv4, all the same", via(got, "main", FOREIGN[6], 80), got)
    got = at(HOST_DEFAULT, udp, FOREIGN[6], 80); check("host udp: the kernel has no route and says so", got == "ERR ENETUNREACH", got)
    sh("nft insert rule inet KILLSWITCH input iifname vz-nspawn meta mark 1 accept")
    reach("c1, let in by the mark,", C1, FOREIGN[6], 80, "main")
    advertise([(SECOND, 60, 40)], router=OTHER)
    got = until(lambda: OTHER in sh("ip -6 route show default"), True, 20)
    check("another router takes over", got, sh("ip -6 route show default"))
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        near(who, src, CN[6], 80, SECOND); reach(who, src, FOREIGN[6], 80, "main")


def of_client(out):
    return "/etc/bpfroute/bpfroute.conf" if OWN else f"/etc/shadowsocks-rust/local/{out}.json"


def alone():
    """Nothing but IPv6 on the uplink, and the proxies' servers reached by it."""
    case("IP6-17")
    kept = {o: open(of_client(o)).read() for o in ("main", "hk")}
    try:
        uplink("IPv6AcceptRA=yes\nIPv6PrivacyExtensions=yes\n")
        for o in kept:
            text = open(of_client(o)).read()
            open(of_client(o), "w").write(text.replace(f"server = {EXIT[o][4]}:", f"server = [{EXIT[o][6]}]:") if OWN else text.replace(EXIT[o][4], EXIT[o][6]))
            sh(f"systemctl restart {'bpfroute' if OWN else local_unit(o)}")
        until(lambda: "10.99" not in sh("ip -4 addr show dev eth0") and bool(own(SECOND)), True, 20); time.sleep(2)
        check("the uplink has no IPv4", not sh("ip -4 route show default"), sh("ip -4 route show"))
        for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
            reach(who, src, FOREIGN[6], 80, "main"); near(who, src, CN[6], 80, SECOND)
            got = at(src, tcp, FOREIGN[4], 80)
            check(f"{who} tcp to an IPv4 address -> main, over IPv6", via(got, "main", FOREIGN[4], 80), got)
            refused(who, src, CN[4], 80, prompt=who == "host")
        reach("c1", C1, FOREIGN[4], 80, "main", ("udp",))
        got = at(HOST_DEFAULT, udp, FOREIGN[4], 80)
        check("host udp to an IPv4 address: the kernel has no route and says so", got == "ERR ENETUNREACH", got)
        for proto in ("udp", "tcp"):
            resolved_by("host by group", HOST_HK, "::1", "example.com", tuple(CF_DNS.values()), "hk", proto, SITE[4])
        resolved_by("c1", C1, rig.gateway["c1"][6], "example.com", PUBLIC_DNS, "main", "tcp", SITE[4])
    finally:
        for o, text in kept.items():
            open(of_client(o), "w").write(text); sh(f"systemctl restart {'bpfroute' if OWN else local_unit(o)}")
