"""Results of socket calls as seen by programs, and unusual packets."""
import threading

import uring
from lib import *
from t_monitor import Stream, over

MPTCP = 262
MSG_FASTOPEN = 0x20000000


def query(qname, ident=0x1234):
    return (struct.pack("!HHHHHH", ident, 0x100, 1, 0, 0, 0)
            + b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\0" + struct.pack("!HH", 1, 1))


def with_control(server, qname):
    """sendmsg() with a control message on a connected socket"""
    s = socket.socket(fam(server), socket.SOCK_DGRAM); s.settimeout(3); s.connect((server, 53))
    tos = [(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, struct.pack("i", 0))] if ver(server) == 6 else \
          [(socket.IPPROTO_IP, socket.IP_TOS, struct.pack("i", 0))]
    try:
        s.sendmsg([query(qname)], tos); return f"answer {len(s.recv(500))}"
    except OSError as e:
        return "ERR " + name(e)


def peer_after_query(dst, server, qname):
    """getpeername() of a connected socket after a query to another address"""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(3); s.connect((dst, 80))
    s.sendto(query(qname), (server, 53)); first = s.getpeername()[:2]
    s.send(b"q")
    return f"{first} {s.recv(300).decode()}"


def query_other_query(server, dst, qname):
    """a socket connected to a resolver sends a query, a datagram to another
    address, and another query"""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(3); s.connect((server, 53)); out = []
    for step in ("ask", "other", "ask"):
        try:
            if step == "ask":
                s.send(query(qname)); out.append(f"{len(s.recv(500))} from {s.getpeername()[0]}")
            else:
                s.sendto(b"q", (dst, 80)); out.append("sent")
        except OSError as e:
            out.append("ERR " + name(e))
    return ", ".join(out)


def two_threads(server, dst, qname, count=4000):
    """one socket shared by two threads, one sends queries and the other
    datagrams to another address"""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); failed = {}

    def send(data, to):
        for _ in range(count):
            try:
                s.sendto(data, to)
            except OSError as e:
                failed[to] = name(e)

    both = [threading.Thread(target=send, args=a) for a in ((query(qname), (server, 53)), (b"q", (dst, 80)))]
    for t in both: t.start()
    for t in both: t.join()
    return str(failed)


def names(dst, protocol):
    """getpeername() and the address seen by the remote end"""
    s = socket.socket(fam(dst), socket.SOCK_STREAM, protocol); s.settimeout(5); s.connect((dst, 80))
    return f"{s.getpeername()[:2]} {s.recv(300).decode()}"


def fast_open(dst):
    s = socket.socket(fam(dst))
    try:
        s.sendto(b"x\n", MSG_FASTOPEN, (dst, 7)); s.settimeout(5); return f"{s.getpeername()[:2]} {s.recv(300).decode()}"
    except OSError as e:
        return "ERR " + name(e)


def connected_twice(proto, dst, other):
    """connect() twice to different addresses, for TCP with AF_UNSPEC in
    between"""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T); out = []
    libc = ctypes.CDLL(None, use_errno=True)
    for to in (dst, other):
        try:
            if proto == "tcp" and to == other:
                libc.connect(s.fileno(), struct.pack("H14x", socket.AF_UNSPEC), 16)
            s.connect((to, 80)); peer = s.getpeername()[0]; s.send(b"q")
            out.append(f"{peer} {s.recv(300).decode()}")
        except OSError as e:
            out.append("ERR " + name(e))
    return " | ".join(out)


def without_waiting(dst):
    """a non-blocking connect() completed with poll()"""
    s = socket.socket(fam(dst)); s.setblocking(False); first = s.connect_ex((dst, 80))
    select.select([], [s], [], T); err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    s.settimeout(T)
    return f"{errno.errorcode.get(first, first)} {err} {s.recv(300).decode()}"


def tests_socket():
    section("socket: what a program of this host sees of its own sockets")
    for v in (4, 6):
        case("SOCK-01")
        got = at(HOST_DEFAULT, with_control, FOREIGN[v], unique("example.com"))
        check(f"v{v} a query by sendmsg() with a control message on a connected socket", got.startswith("answer"), got)
        case("SOCK-02")
        got = at(HOST_DEFAULT, peer_after_query, FOREIGN[v], FOREIGN[v], unique("example.com"))
        check(f"v{v} getpeername() after a query to somebody else", got.startswith(f"('{FOREIGN[v]}', 80)"), got)
        case("SOCK-03")
        got = at(HOST_DEFAULT, query_other_query, FOREIGN[v], FOREIGN[v], unique("example.com"))
        check(f"v{v} ask, speak to another address, ask again", "ERR" not in got and got.count(f"from {FOREIGN[v]}") == 2, got)
        case("SOCK-04")
        got = at(HOST_DEFAULT, two_threads, FOREIGN[v], CN[v], unique("example.com"))
        check(f"v{v} two threads on one socket: no call fails", got == "{}", got)
        case("SOCK-05")
        got = at(HOST_DEFAULT, names, FOREIGN[v], 0)
        check(f"v{v} getpeername() of a proxied connection", got.startswith(f"('{FOREIGN[v]}', 80)") and via(got, "main", FOREIGN[v], 80), got)
        got = at(HOST_DEFAULT, names, CN[v], 0)
        check(f"v{v} getpeername() of a direct connection", got.startswith(f"('{CN[v]}', 80)") and via(got, "direct", CN[v], 80), got)
        case("SOCK-06")
        got = at(HOST_DEFAULT, fast_open, FOREIGN[v])
        check(f"v{v} MSG_FASTOPEN is judged as connect() is", got.startswith(f"('{FOREIGN[v]}', 7)") and EXIT["main"][v] in got, got)
        case("SOCK-07")
        for proto in ("tcp", "udp"):
            got = at(HOST_DEFAULT, connected_twice, proto, FOREIGN[v], CN[v]).split(" | ")
            check(f"v{v} {proto} connected again elsewhere is judged again",
                  len(got) == 2 and via(got[0], "main", FOREIGN[v], 80) and via(got[1], "direct", CN[v], 80)
                  and got[0].startswith(FOREIGN[v]) and got[1].startswith(CN[v]), got)
        case("SOCK-08")
        got = at(HOST_DEFAULT, without_waiting, FOREIGN[v])
        check(f"v{v} connect() that does not wait", got.startswith("EINPROGRESS 0") and via(got, "main", FOREIGN[v], 80), got)


def tests_uring():
    section("uring: sockets that io_uring makes, connects and writes to")
    by = {uring.SENDMSG: "SENDMSG", uring.SEND: "SEND", uring.SEND_ZC: "SEND_ZC"}
    for mode in uring.MODES:
        for v in (4, 6):
            case("SOCK-11")
            for src, dst, out in ((HOST_DEFAULT, FOREIGN[v], "main"), (HOST_DEFAULT, CN[v], "direct"), (HOST_HK, FOREIGN[v], "hk")):
                for fn in (uring.tcp, uring.udp):
                    got = at(src, fn, mode, dst, 80)
                    check(f"{mode} {fn.__name__} {dst} -> {out}", via(got, out, dst, 80), got)
            for op, what in by.items():
                got = at(HOST_DEFAULT, uring.udp_to, mode, FOREIGN[v], 80, op)
                check(f"{mode} {what} to {FOREIGN[v]} -> main, and the answer is from it", via(got, "main", FOREIGN[v], 80) and got.startswith(f"from={FOREIGN[v]} "), got)
                rig.dnslog.mark(); name = unique("example.com")
                got = at(HOST_DEFAULT, uring.udp_to, mode, FOREIGN[v], 53, op, query(name))
                seen = {e["resolver"] for e in rig.dnslog.new() if e["name"] == name}
                check(f"{mode} {what} of a query to {FOREIGN[v]}: a resolver of main is asked", got.startswith(f"from={FOREIGN[v]} ") and seen and seen <= set(PUBLIC_DNS), (got, seen))
            case("SOCK-12")
            for port, out in ((443, "hk"), (80, "main")):
                got = sh(f"{RUN}/probe-proc {os.path.abspath(uring.__file__)} {mode} {FOREIGN[v]} {port}")
                check(f"{mode} probe-proc tcp {FOREIGN[v]}:{port} -> {out}", via(got, out, FOREIGN[v], port), got)
    case("SOCK-11")
    with unplugged_exit():
        rig.world.mark()
        for mode in uring.MODES:
            for fn in (uring.tcp, uring.udp):
                got = at(HOST_DEFAULT, fn, mode, FOREIGN[4], 80); check(f"{mode} {fn.__name__} and no proxy: it fails", got.startswith("ERR"), got)
        leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
        check("nothing of it came straight from this host", not leaked, leaked[:2])


@contextlib.contextmanager
def unplugged_exit():
    away(client_of("main"))
    try:
        yield
    finally:
        again(client_of("main"))


def in_segments(dst, sizes=5):
    """one call segmented by the kernel (UDP_SEGMENT)"""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T); s.connect((dst, 80))
    s.sendmsg([b"q" * 1000 * sizes], [(socket.IPPROTO_UDP, 103, struct.pack("H", 1000))])
    return " | ".join(s.recv(300).decode() for _ in range(sizes))


def made_then_joined(group, proto, dst):
    """a socket created before the process changes its group"""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    os.setgid(grp.getgrnam(group).gr_gid)
    s.connect((dst, 80)); s.send(b"q")
    return s.recv(300).decode()


def to_the_link(dst, dev):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.sendto(b"q", (dst, 5353, 0, socket.if_nametoindex(dev)) if ver(dst) == 6 else (dst, 5353))
    return "sent"


def tests_paths():
    section("paths: segments, shared sockets, errors and path MTU that routers report, addresses that change")
    for v in (4, 6):
        case("SOCK-09")
        for dst, out in ((FOREIGN[v], "main"), (CN[v], "direct")):
            got = at(HOST_DEFAULT, in_segments, dst).split(" | ")
            check(f"v{v} five datagrams in one call -> {out}",
                  len(got) == 5 and all(via(g, out, dst, 80) and "len=1000" in g for g in got), got)
        case("SOCK-10")
        for proto in ("tcp", "udp"):
            got = at(HOST_HK, made_then_joined, "tproxy-proton", proto, FOREIGN[v])
            check(f"v{v} {proto} socket made in one group, used in another -> as it was made", via(got, "hk", FOREIGN[v], 80), got)
        case("ERR-01")
        for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
            got = at(src, udp, CN[v], 81)
            check(f"v{v} {who} udp, direct, to a port nobody has: the error of the other end arrives", got == "ERR ECONNREFUSED", got)
            got = at(src, tcp, CN[v], 81)
            check(f"v{v} {who} tcp, direct, to a port nobody has", got == "ERR ECONNREFUSED", got)
        case("PMTU-01")
        sh(f"ip -{v} route add {CN[v]} via {PRIVATE[v]} mtu lock 1300")
        got = at(C1, tcp_bulk, CN[v])
        check(f"v{v} c1 tcp 2 MiB over a narrower path, direct: the router's word of it arrives",
              via(got, "direct", CN[v], 9) and "sha=MATCH" in got, got[:80])
        sh(f"ip -{v} route del {CN[v]}; ip -n c1 -{v} route flush cache")
    case("LINK-05")
    for dst in ("224.0.0.251", "255.255.255.255", "ff02::fb"):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            enter("w", None); p = watch("eth0"); os.write(w, b"-")
            d = socket.inet_pton(fam(dst), dst)
            os.write(w, str(sum(l3(f)[3] == d for f, out, _ in frames(p) if not out)).encode()); os._exit(0)
        os.close(w); os.read(r, 1); at(HOST_DEFAULT, to_the_link, dst, "eth0")
        got = os.read(r, 9).decode(); os.close(r); os.waitpid(pid, 0)
        check(f"host udp to {dst}: on the link, as it was sent", int(got) >= 1, got)
    case("ADDR-01")
    began = time.time()
    sh("ip addr add 192.168.177.1/24 dev vz-nspawn; ip addr add 10.99.0.77/24 dev eth0; ip -6 addr add fd99::77/64 dev eth0 nodad")
    added = {"::ffff:192.168.177.1", "::ffff:10.99.0.77", "fd99::77"}
    within("three addresses more: the programs know them", 1, lambda: added <= known(), True, began)
    try:
        for proto in ("udp", "tcp"):
            resolved_by("c1", C1, "192.168.177.1", "example.com", PUBLIC_DNS, "main", proto, SITE[4])
        for own in ("10.99.0.77", "fd99::77"):
            refused("c1", C1, own, 34684, prompt=False)
            refused("host", HOST_DEFAULT, own, 34684)
    finally:
        began = time.time()
        sh("ip addr del 192.168.177.1/24 dev vz-nspawn; ip addr del 10.99.0.77/24 dev eth0; ip -6 addr del fd99::77/64 dev eth0")
    within("the addresses gone again: the programs have forgotten them", 1, lambda: not added & known(), True, began)
    got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
    check("and with the addresses gone again: host tcp -> main", via(got, "main", FOREIGN[4], 80), got)


def held_mptcp(dst, r, w):
    s = socket.socket(fam(dst), socket.SOCK_STREAM, MPTCP); s.settimeout(T); s.connect((dst, 7))
    os.write(w, b"-"); os.read(r, 1); s.close()


def serve_mptcp(port, w):
    """An MPTCP service that closes the connection after the client."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, MPTCP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", port)); s.listen(16); os.write(w, b"-")
    while True:
        c, _ = s.accept(); c.sendall(b"pong"); c.recv(1); c.close()


def tests_mptcp():
    section("mptcp: a socket whose subflows are the kernel's")
    for v in (4, 6):
        case("MPTCP-01")
        got = at(HOST_DEFAULT, names, FOREIGN[v], MPTCP)
        check(f"v{v} through the proxy, with the peer it asked for", got.startswith(f"('{FOREIGN[v]}', 80)") and via(got, "main", FOREIGN[v], 80), got)
        got = at(HOST_DEFAULT, names, CN[v], MPTCP)
        check(f"v{v} direct", got.startswith(f"('{CN[v]}', 80)") and via(got, "direct", CN[v], 80), got)
        got = at(HOST_HK, names, FOREIGN[v], MPTCP)
        check(f"v{v} by the group of who made the socket", via(got, "hk", FOREIGN[v], 80), got)
        got = at(C1, names, FOREIGN[v], MPTCP)
        check(f"v{v} from a container", via(got, "main", FOREIGN[v], 80), got)
        rig.world.mark()
        got = at(HOST_DEFAULT, tcp_other, FOREIGN[v], 3478, fam(FOREIGN[v]), MPTCP)
        check(f"v{v} to a refused port", got.startswith("ERR") and not rig.world.new(), got)
        case("MPTCP-02")
        st = Stream(); st.read(1)
        r, w = os.pipe()
        child = forked(HOST_DEFAULT, held_mptcp, FOREIGN[v], r)
        rows = st.read(1)
        row = next((e for e in rows if e["t"] == "begin" and e["dst"] == FOREIGN[v] and e["dport"] == 7), None)
        check(f"v{v} the monitor shows it", bool(row) and not any(e["t"] == "end" and e["id"] == row["id"] for e in rows), rows[:3])
        os.write(w, b"-"); rows = st.read(1.5, lambda rows: over(rows, row))
        check(f"v{v} and that it is over once closed", over(rows, row), rows[:3])
        os.close(w); os.close(r); os.close(child[1]); os.waitpid(child[0], 0); st.s.close()
    case("MPTCP-03")
    st = Stream(); st.read(1)
    pid, r = forked(HOST_DEFAULT, serve_mptcp, 5201)
    for v in (4, 6):
        for how, protocol in (("tcp", 0), ("mptcp", MPTCP)):
            got = at(PHONE, tcp_other, HOST[v], 5201, fam(HOST[v]), protocol); come = lambda rows: next((e for e in rows if e["t"] == "begin" and e["dir"] == "in" and e["dport"] == 5201), None)
            rows = st.read(2, lambda rows: over(rows, come(rows))); row = come(rows)
            check(f"v{v} a client by {how} of a service that listens by MPTCP: the service is known",
                  got == "pong" and bool(row) and bool(row["proc"]) and row["pid"] == pid, (got, pid, rows[:3]))
            check(f"v{v} and it is over once closed", over(rows, row), rows[:3])
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r); st.s.close()


def world_at(port):
    """Respond on one more port on all foreign addresses, like world.py."""
    code = open(f"{os.path.dirname(os.path.abspath(__file__))}/world.py").read()
    code = re.sub(r"for p in \(80, 443, 853.*?\):", f"for p in ({port},):", code)
    code = re.sub(r"for p in \(80, 443, 3478.*?\):", f"for p in ({port},):", code)
    p = subprocess.Popen(["ip", "netns", "exec", "w", sys.executable, "-c", code, f"{RUN}/world.log", *FOREIGN.values(), *CN.values()])
    wait_for(lambda: "there" if sh(f"ip netns exec w ss -Hlun 'sport = :{port}' | wc -l") == str(len(FOREIGN) + len(CN)) else "ERR not yet")
    return p


def tests_ports():
    section("ports: a remote port with the number of the relay's or a proxy's")
    case("PORT-01")
    server = world_at(rig.relay)
    try:
        for who, src in (("host", HOST_DEFAULT), ("c1", C1), ("hk-group", HOST_HK)):
            for v in (4, 6):
                reach(who, src, FOREIGN[v], rig.relay, "hk" if src == HOST_HK else "main")
                if src != HOST_HK:
                    reach(who, src, CN[v], rig.relay, "direct")
    finally:
        server.kill(); server.wait()
    case("PORT-03")
    for proto in ("udp", "tcp", "mptcp"):
        got = at(HOST_DEFAULT, takes_port, proto, rig.relay)
        check(f"somebody who is not root binds the relay's port over {proto}: refused", got.startswith("ERR"), got)
    leave()
    for proto in ("udp", "tcp", "mptcp"):
        got = at(HOST_DEFAULT, takes_port, proto, rig.relay)
        check(f"nor while bpfroute is stopped, over {proto}", got.startswith("ERR"), got)
    was = rig.relay
    back()
    check("the relay comes back to its port", rig.relay == was, (was, rig.relay))
    case("PORT-02")
    server = world_at(34685)
    try:
        for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
            for v in (4, 6):
                reach(who, src, FOREIGN[v], 34685, "main")
                reach(who, src, CN[v], 34685, "direct")
    finally:
        server.kill(); server.wait()


# ---- raw frames from a LAN device

def udp_frame(src_mac, dst_mac, src, dst, dport, tags=b"", extension=b"", payload=b"frame", sport=20600):
    s, d = socket.inet_pton(fam(src), src), socket.inet_pton(fam(dst), dst)
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    seg = seg[:6] + struct.pack("!H", (0xffff - csum(pseudo(s, d, 17, len(seg)) + seg)) or 0xffff) + seg[8:]
    if ver(src) == 4:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(seg), 7, 0, 64, 17, 0) + s + d
        ip = ip[:10] + struct.pack("!H", 0xffff - csum(ip)) + ip[12:]
    else:
        ip = struct.pack("!IHBB", 6 << 28, len(extension) + len(seg), 60 if extension else 17, 64) + s + d + extension
    return dst_mac + src_mac + tags + (b"\x08\x00" if ver(src) == 4 else b"\x86\xdd") + ip + seg


def send_frames(dev, frames):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((dev, 0))
    for f in frames:
        s.send(f)
    return "sent"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def tests_frames():
    section("frames: packets a LAN host builds itself")
    own = mac(sh("ip -n c1 -br link show host0 | awk '{print $3}'")); bridge = mac(sh("ip -br link show vz-nspawn | awk '{print $3}'"))
    addr = {4: sh("ip -n c1 -4 -o addr show host0 | awk '{print $4}' | cut -d/ -f1 | head -1"),
            6: sh("ip -n c1 -6 -o addr show host0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1")}
    options = bytes([17, 0, 1, 4, 0, 0, 0, 0])

    def arrives(what, frames, wanted=0):
        """Source and destination of the first n packets. With n = 0, of all
        packets within most of a second."""
        there = lambda: sorted({(e["src"], e["dst"]) for e in rig.world.new() if e.get("len") == 5})
        rig.world.mark(); at(C1, send_frames, "host0", frames); time.sleep(0.6)
        until(lambda: len(there()) >= wanted, True, 5)
        return there()

    for v in (4, 6):
        plain = udp_frame(own, bridge, addr[v], CN[v], 80)
        case("FRAME-01")
        got = arrives("plain", [plain, udp_frame(own, bridge, addr[v], FOREIGN[v], 80, sport=20601)], 2)
        check(f"v{v} the frames are good: one goes direct, one through main",
              got == sorted([(EXIT["direct"][v], f"{CN[v]}:80"), (EXIT["main"][v], f"{FOREIGN[v]}:80")]), got)
        case("FRAME-02")
        for what, tags in (("802.1Q in 802.1Q", b"\x81\x00\0\0\x81\x00\0\0"), ("802.1Q in 802.1ad", b"\x88\xa8\0\0\x81\x00\0\0"),
                           ("a VLAN nobody has", b"\x81\x00\0\x05"), ("three tags", b"\x81\x00\0\0" * 3)):
            got = arrives(what, [udp_frame(own, bridge, addr[v], dst, port, tags, sport=20602)
                                 for dst, port in ((FOREIGN[v], 80), (FOREIGN[v], 3478), (CN[v], 80))])
            check(f"v{v} {what}: nothing gets out", got == [], got)
        got = arrives("priority tag", [udp_frame(own, bridge, addr[v], FOREIGN[v], 80, b"\x81\x00\xe0\0", sport=20603)])
        check(f"v{v} a priority tag alone is taken off and changes nothing",
              got in ([], [(EXIT["main"][v], f"{FOREIGN[v]}:80")]), got)
    case("FRAME-03")
    got = arrives("options", [udp_frame(own, bridge, addr[6], dst, port, extension=options, sport=20604)
                              for dst, port in ((FOREIGN[6], 80), (CN[6], 80), (FOREIGN[6], 3478))], 2)
    check("v6 behind a header of options: judged as without it",
          got == sorted([(EXIT["direct"][6], f"{CN[6]}:80"), (EXIT["main"][6], f"{FOREIGN[6]}:80")]), got)


# ---- uplinks other than Ethernet

def tests_uplinks():
    section("uplinks: interfaces without an Ethernet header")
    kinds = (
        ("LINK-01", "ipip", (4,), "ip link add up9 type ipip local 10.99.0.2 remote 10.99.0.1",
         "ip -n w link add up9 type ipip local 10.99.0.1 remote 10.99.0.2"),
        ("LINK-02", "sit", (6,), "ip link add up9 type sit local 10.99.0.2 remote 10.99.0.1",
         "ip -n w link add up9 type sit local 10.99.0.1 remote 10.99.0.2"),
        ("LINK-03", "ip6tnl", (4, 6), "ip link add up9 type ip6tnl mode any local fd99::2 remote fd99::1",
         "ip -n w link add up9 type ip6tnl mode any local fd99::1 remote fd99::2"),
        ("LINK-04", "wireguard", (4, 6),
         f"cd {RUN}; for k in a b; do wg genkey > $k.key; wg pubkey < $k.key > $k.pub; done; ip link add up9 type wireguard;"
         "wg set up9 private-key a.key peer $(cat b.pub) allowed-ips 0.0.0.0/0,::/0 endpoint 10.99.0.1:51820",
         f"cd {RUN}; ip -n w link add up9 type wireguard;"
         "ip netns exec w wg set up9 listen-port 51820 private-key b.key peer $(cat a.pub) allowed-ips 0.0.0.0/0,::/0"),
    )
    there, back = {4: "10.97.0.1", 6: "fd97::1"}, {4: "10.97.0.2", 6: "fd97::2"}
    foreign, cn = {4: "8.8.4.4", 6: FOREIGN[6]}, {4: CN_LONG[4], 6: CN[6]}
    for name_, kind, versions, here, world in kinds:
        case(name_)
        sh(f"{here}; {world}; ip link set up9 up; ip -n w link set up9 up")
        for v in versions:
            bits = 24 if v == 4 else 64
            sh(f"ip addr add {back[v]}/{bits} dev up9 {'nodad' if v == 6 else ''}; ip -n w addr add {there[v]}/{bits} dev up9 {'nodad' if v == 6 else ''};"
               f"ip -{v} route add {foreign[v]} dev up9 src {back[v]}; ip -{v} route add {cn[v]} dev up9 src {back[v]}")
        until(lambda: served("up9"), True, 10)
        for v in versions:
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                rig.world.mark()
                got = wait_for(lambda: at(HOST_DEFAULT, fn, foreign[v], 80), 5)
                leaked = [e for e in rig.world.new() if e.get("src") == back[v]]
                check(f"{kind}: host {proto} {foreign[v]} -> main", via(got, "main", foreign[v], 80) and not leaked, got)
                got = wait_for(lambda: at(HOST_DEFAULT, fn, cn[v], 80), 5)
                check(f"{kind}: host {proto} {cn[v]} leaves through it", f"src={back[v]} dst={cn[v]}:80" in got, got)
        sh("ip link del up9; ip -n w link del up9")
        time.sleep(0.5)
