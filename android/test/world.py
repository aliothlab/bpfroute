# SPDX-License-Identifier: GPL-2.0-or-later
"""A phone and its network in two network namespaces of a virtual machine that
runs a kernel for phones. The parts of Android are emulated according to its
source: marks and policy routing rules of netd (RouteController.cpp, Fwmark.h),
the owner of the socket of a query (resolv_private.h), and the responses of
netd to getaddrinfo() (DnsProxyListener.cpp)."""
import ctypes, fcntl, ipaddress, mmap, os, pwd, select, signal, socket, ssl, struct, subprocess, sys, threading, time

HOME = "/data/adb/bpfroute"
MODULE = "/data/adb/modules/bpfroute"
BPFROUTE = MODULE + "/bin/bpfroute"
PACKAGES = "/data/system/packages.list"
CLIENT_UID = 2990

AF = {4: socket.AF_INET, 6: socket.AF_INET6}
WEB = {4: "203.0.113.10", 6: "2001:db8:113::10"}     # proxied
NEAR = {4: "198.51.100.10", 6: "2001:db8:100::10"}   # in the set of direct addresses
SERVER = {4: "203.0.113.77", 6: "2001:db8:113::77"}  # Shadowsocks server
MOVED = {4: "203.0.113.78", 6: "2001:db8:113::78"}   # new address of the server
ROUTER = "fe80::1"                                   # link-local address used by all routers
PUBLIC = "1.1.1.1"                                   # resolver used through the proxy
OWN = {4: "203.0.113.53", 6: "2001:db8:113::53"}     # resolver that only the user has configured
MUTE = "203.0.113.54"                                # resolver that does not respond
NETS = {"wlan0": {"me": {4: "192.168.50.2", 6: "2001:db8:50::2"}, "gw": {4: "192.168.50.1", 6: "2001:db8:50::1"}, "netid": 100, "table": 1102},
        "rmnet_data0": {"me": {4: "10.64.0.2", 6: "2001:db8:64::2"}, "gw": {4: "10.64.0.1", 6: "2001:db8:64::1"}, "netid": 101, "table": 1103}}
libc = ctypes.CDLL(None, use_errno=True)


def sh(command, check=True):
    return subprocess.run(command, shell=True, check=check, capture_output=not check, text=True)


def enter(ns):
    fd = os.open(f"/run/netns/{ns}", os.O_RDONLY)
    if libc.setns(fd, 0x40000000):
        raise OSError(ctypes.get_errno(), "setns")
    os.close(fd)


def sysctl(name, value=None):
    with open("/proc/sys/net/" + name, "r" if value is None else "w") as f:
        return f.read().strip() if value is None else f.write(value)


def daemon(f, *args):
    """Run f in a separate process that is not terminated."""
    pid = os.fork()
    if not pid:
        try:
            f(*args)
        except BaseException as e:
            print("world:", f.__name__, repr(e), flush=True)
        os._exit(1)
    return pid


def tun(ns, name, kind, index=None):
    enter(ns)
    fd = os.open("/dev/net/tun", os.O_RDWR)
    if index:
        fcntl.ioctl(fd, 0x400454DA, struct.pack("I", index))
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x1001))
    fcntl.ioctl(fd, 0x400454CD, kind)
    enter("phone")
    return fd


def copy(a, b):
    while True:
        try:
            os.write(b, os.read(a, 65536))
        except OSError:
            time.sleep(0.01)


def cable(a, b):
    threading.Thread(target=copy, args=(a, b), daemon=True).start()
    copy(b, a)


def link_add(name):
    """Create an interface like Wi-Fi, or one without an Ethernet header, and
    its peer. The index is derived from the routing table number, see
    getRouteTableForInterface()."""
    net = NETS[name]
    if name.startswith("rmnet"):
        a, b = tun("phone", name, 519, net["table"] - 1000), tun("net", "to-" + name, 519)
        net["pid"] = daemon(cable, a, b)
        os.close(a)
        os.close(b)
        net["qos"] = attach("/test/qos.o", "egress", 0x51530000, value=socket.if_nametoindex(name))
    else:
        sh(f"ip2 -n phone link add {name} index {net['table'] - 1000} type veth peer name to-{name} netns net")
    sh(f"ip2 -n net addr add {net['gw'][4]}/24 dev to-{name}; ip2 -n net link set to-{name} up; ip2 -n net addr add {net['gw'][6]}/64 dev to-{name} nodad; ip2 -n net addr add {ROUTER}/64 dev to-{name} nodad")
    net["resolver"] = gateway(name)


def link_up(name, ipv6=True):
    net = NETS[name]
    sh(f"ip2 -n phone addr add {net['me'][4]}/24 dev {name}; ip2 -n phone link set {name} up")
    if ipv6:
        sh(f"ip2 -n phone addr add {net['me'][6]}/64 dev {name} nodad")
    for f in (4, 6) if ipv6 else (4,):
        sh(f"ip2 -{f} -n phone route add {'192.168.50.0/24' if f == 4 else '2001:db8:50::/64'} dev {name} table {net['table']}" if name == "wlan0" else
           f"ip2 -{f} -n phone route add {'10.64.0.0/24' if f == 4 else '2001:db8:64::/64'} dev {name} table {net['table']}")
        sh(f"ip2 -{f} -n phone route add default via {net['gw'][f]} dev {name} table {net['table']}")


def link_down(name):
    os.kill(NETS[name]["resolver"], signal.SIGKILL)
    os.waitpid(NETS[name]["resolver"], 0)
    if name.startswith("rmnet"):
        os.kill(NETS[name]["pid"], signal.SIGKILL)
        os.waitpid(NETS[name]["pid"], 0)
        os.close(NETS[name]["qos"])
    else:
        sh(f"ip2 -n phone link del {name}")


def sockets(address, destroy=False):
    """Number of open TCP connections with this address, see sock_diag(7). netd
    closes them when the address is removed, see NetlinkHandler.cpp."""
    want, n = ipaddress.ip_address(address), 0
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4)
    ask = lambda kind, flags, body: s.send(struct.pack("=IHHII", 16 + len(body), kind, flags, 0, 0) + body)
    for family in (socket.AF_INET, socket.AF_INET6):
        # ESTABLISHED, SYN_SENT and CLOSE_WAIT
        ask(20, 0x301, struct.pack("=BBBBI48x", family, 6, 0, 0, 1 << 1 | 1 << 2 | 1 << 8))
        found, more = [], True
        while more:
            m = s.recv(65536)
            while len(m) >= 16:
                length, kind = struct.unpack_from("=IH", m)
                if kind != 20:
                    more = False
                    break
                found.append(m[20:68])
                m = m[(length + 3) & ~3:]
        for sockid in found:
            at = ipaddress.ip_address(sockid[4:20] if family == socket.AF_INET6 else sockid[4:8])
            if (getattr(at, "ipv4_mapped", None) or at) != want:
                continue
            n += 1
            if destroy:
                ask(21, 5, struct.pack("=BBBBI", family, 6, 0, 0, 0xffffffff) + sockid)
                s.recv(4096)
    s.close()
    return n


def rules():
    """Policy routing rules that netd creates when it starts. All existing
    rules except the one with priority 0 are removed first."""
    for f in (4, 6):
        sh(f"ip2 -{f} -n phone rule flush; ip2 -{f} -n phone rule add pref 32000 unreachable", check=False)
        for net in NETS.values():
            sh(f"ip2 -{f} -n phone rule add pref 16000 fwmark {0x10000 | net['netid']:#x}/0x1ffff lookup {net['table']}")
        for name, net in NETS.items():
            sh(f"ip2 -{f} -n phone rule add pref 17000 oif {name} fwmark 0/0xffff lookup {net['table']}")


SYSTEM = 0xC0000


def only_for_system(name, on=True):
    """Restrict a network to sockets with the system permission, like the one
    for calls."""
    chosen, table = 0x10000 | NETS[name]["netid"], NETS[name]["table"]
    ways = [f"fwmark {chosen:#x}/0x1ffff", f"fwmark {chosen | SYSTEM:#x}/{0x1FFFF | SYSTEM:#x}"]
    for f in (4, 6):
        sh(f"ip2 -{f} -n phone rule add pref 16000 {ways[on]} lookup {table}")
        sh(f"ip2 -{f} -n phone rule del pref 16000 {ways[not on]} lookup {table}", check=False)


def default(name):
    """Set the default network, see RULE_PRIORITY_DEFAULT_NETWORK."""
    for f in (4, 6):
        sh(f"ip2 -{f} -n phone rule del pref 31000", check=False)
        if name:
            sh(f"ip2 -{f} -n phone rule add pref 31000 fwmark 0/0xffff lookup {NETS[name]['table']}")


# ---- the network ----

def question(m):
    at, name = 12, []
    while m[at]:
        name.append(m[at + 1:at + 1 + m[at]].decode().lower())
        at += 1 + m[at]
    return ".".join(name), struct.unpack("!H", m[at + 1:at + 3])[0], at + 5


# host name used by probe.c
PROBED = "connectivitycheck.gstatic.com"
ZONE = {PROBED: WEB, "web.example": WEB, "near.example": NEAR, "ss.example": SERVER, "cn.example": WEB, "www.cn.example": {4: "203.0.113.11", 6: "2001:db8:113::11"},
        "only4.example": {4: WEB[4]}, "portal.example": NEAR, "epdg.epc.pub.3gppnetwork.org": {4: "203.0.113.11"}}


# encrypted resolvers with a host name
NAMED = {"dns.example": OWN, "other.example": OWN, "nowhere.example": {4: "203.0.113.55"}}
ZONE |= NAMED

# names that only OWN resolves to the server. The last four have special
# behavior, see own_resolver().
PRIVATE = {n + ".example": SERVER for n in ("private", "forged", "cut", "lost", "alias")}


def respond(m, ttl=300, zone=ZONE):
    name, kind, end = question(m)
    f = {1: 4, 28: 6}.get(kind)
    known = MOVED if name == "ss.example" and os.path.exists("/run/moved") else zone.get(name)
    if known and f in known:
        data = socket.inet_pton(AF[f], known[f])
        return m[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + m[12:end] + b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, ttl, len(data)) + data
    soa = b"\0" + struct.pack("!HHIH", 6, 1, ttl, 22) + b"\0\0" + struct.pack("!5I", 1, 2, 3, 4, ttl)
    return m[:2] + (b"\x81\x80" if known else b"\x81\x83") + b"\0\1\0\0\0\1\0\0" + m[12:end] + soa


def said(line):
    fd = os.open("/run/said", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666)
    os.write(fd, line.encode() + b"\n")
    os.close(fd)


def heard():
    """Queries received by the resolver of the network since the last call."""
    try:
        with open("/run/said") as f:
            lines = f.read().split("\n")[:-1]
        os.unlink("/run/said")
    except FileNotFoundError:
        lines = []
    return lines


def resolver(f, address):
    u = socket.socket(AF[f], socket.SOCK_DGRAM)
    t = socket.socket(AF[f])
    for s in (u, t):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(socket.getaddrinfo(address, 53)[0][4])
    t.listen(16)
    while True:
        for s in select.select([u, t], [], [])[0]:
            if s is u:
                m, peer = u.recvfrom(4096)
                said(f"dns {address} udp {question(m)[0]} {question(m)[1]} from {peer[0]}")
                u.sendto(respond(m), peer)
            else:
                c, peer = t.accept()
                m = c.recv(4096)
                said(f"dns {address} tcp {question(m[2:])[0]} {question(m[2:])[1]} from {peer[0]}")
                a = respond(m[2:])
                c.sendall(struct.pack("!H", len(a)) + a)
                c.close()


def own_resolver(f):
    """forged: preceded by responses to another name and with another ID; cut:
    only complete over TCP; lost: the first query of each type is dropped;
    alias: CNAME."""
    u, t, had = socket.socket(AF[f], socket.SOCK_DGRAM), socket.socket(AF[f]), set()
    for s in (u, t):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((OWN[f], 53))
    t.listen(16)
    zone = {**ZONE, **PRIVATE}
    while True:
        for s in select.select([u, t], [], [])[0]:
            if s is u:
                m, peer = u.recvfrom(4096)
                name, kind, end = question(m)
                said(f"dns {OWN[f]} udp {name} {kind} from {peer[0]}")
                a = respond(m, zone=zone)
                if name == "lost.example" and kind not in had:
                    had.add(kind)
                    continue
                if name == "cut.example":
                    a = m[:2] + b"\x83\x80\0\1\0\0\0\0\0\0" + m[12:end]
                if name == "alias.example":
                    f2 = {1: 4, 28: 6}[kind]
                    a = m[:2] + b"\x81\x80\0\1\0\2\0\0\0\0" + m[12:end] + b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 5) + b"\2ss\xc0" + bytes([12 + 6]) + \
                        b"\2ss\xc0" + bytes([12 + 6]) + struct.pack("!HHIH", kind, 1, 60, 4 if f2 == 4 else 16) + socket.inet_pton(AF[f2], SERVER[f2])
                if name == "forged.example":
                    far = respond(m.replace(b"\6forged", b"\3web"), zone=ZONE)
                    u.sendto(far, peer)
                    u.sendto(bytes([m[0] ^ 1]) + a[1:].replace(socket.inet_pton(AF[4], SERVER[4]), socket.inet_pton(AF[4], WEB[4])), peer)
                    u.sendto(a[:7], peer)
                u.sendto(a, peer)
            else:
                c, peer = t.accept()
                with c:
                    try:  # RFC 7766 6.2.1.1: queries may be sent without waiting for the response
                        while True:
                            m = exactly(c, struct.unpack("!H", exactly(c, 2))[0])
                            said(f"dns {OWN[f]} tcp {question(m)[0]} {question(m)[1]} from {peer[0]}")
                            a = respond(m, zone=zone)
                            c.sendall(struct.pack("!H", len(a)) + a[:9])
                            time.sleep(0.05)
                            c.sendall(a[9:])
                    except OSError:
                        pass


def exactly(c, n):
    m = b""
    while len(m) < n:
        part = c.recv(n - len(m))
        if not part:
            raise ConnectionError
        m += part
    return m


def by_tls(c, peer, zone):
    """RFC 7858: same format as over TCP."""
    while True:
        m = exactly(c, struct.unpack("!H", exactly(c, 2))[0])
        said(f"dns {OWN[4]} tls {question(m)[0]} {question(m)[1]} from {peer[0]}")
        a = respond(m, zone=zone)
        c.sendall(struct.pack("!H", len(a)) + a)


def by_https(c, peer, zone):
    """RFC 8484 over RFC 9113: the query is the content of the DATA frames of a
    stream."""
    def frame(kind, flags, stream, data=b""):
        c.sendall(struct.pack("!I", len(data))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + data)
    assert exactly(c, 24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    frame(4, 0, 0)
    bodies = {}
    while True:
        head = exactly(c, 9)
        data = exactly(c, int.from_bytes(head[:3], "big"))
        kind, flags, stream = head[3], head[4], int.from_bytes(head[5:], "big")
        if kind == 4 and not flags & 1:
            frame(4, 1, 0)
        elif kind == 0:
            bodies[stream] = bodies.get(stream, b"") + data
            if flags & 1:
                m = bodies.pop(stream)
                said(f"dns {OWN[4]} https {question(m)[0]} {question(m)[1]} from {peer[0]}")
                # RFC 7541: :status 200, and content-type, index 31 of the
                # static table
                frame(1, 4, stream, b"\x88\x0f\x10\x17application/dns-message")
                frame(0, 1, stream, respond(m, zone=zone))


def resolver_by_tls(f, port, pem, answers):
    """answers: None to accept connections and never respond."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"/test/{pem}.pem")
    context.set_alpn_protocols(["h2"] if answers == by_https else ["dot"])
    s = socket.socket(AF[f])
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((OWN[f], port))
    s.listen(16)

    def serve(c, peer):
        try:
            with context.wrap_socket(c, server_side=True) as c:
                if answers:
                    answers(c, peer, {**ZONE, **PRIVATE})
                time.sleep(30)
        except OSError:
            pass
    while True:
        threading.Thread(target=serve, args=s.accept(), daemon=True).start()


def mute():
    u, t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket()
    for s in (u, t):
        s.bind((MUTE, 53))
    t.listen(16)
    while True:
        m, peer = u.recvfrom(4096)
        said(f"dns {MUTE} udp {question(m)[0]} {question(m)[1]} from {peer[0]}")


def web_tcp(c, peer):
    total, first = 0, b""
    try:
        while True:
            d = c.recv(1 << 20)
            if not d:
                break
            first = first or d[:5]
            total += len(d)
            if first == b"GET /":
                c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                break
            if first == b"none ":
                break
            if first == b"echo ":
                c.sendall(d)
            if first == b"late ":
                time.sleep(4)
                c.sendall(b"late")
                time.sleep(0.3)
                c.sendall(b"more")
        if first not in (b"GET /", b"none "):
            c.sendall(f"from {peer[0]} to {c.getsockname()[0]} {total}".encode())
    except OSError:
        pass
    c.close()


def ends(address, port, at_once):
    """Accept data and close the connection without a response, immediately or
    never."""
    def one(c):
        try:
            c.recv(1 << 16)
            if at_once:
                c.shutdown(socket.SHUT_WR)
            while c.recv(1 << 16):
                pass
        except OSError:
            pass
        c.close()
    s = socket.create_server((address, port))
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()


webs = {}  # UDP sockets of web() by address and port


def web(f, address, port):
    """Respond with the source, the destination and the length. A datagram "via
    ADDRESS PORT" is answered from that address and port instead."""
    t = socket.socket(AF[f])
    u = webs[address, port] = socket.socket(AF[f], socket.SOCK_DGRAM)
    for s in (t, u):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((address, port))
    t.listen(256)

    def datagrams():
        while True:
            d, peer = u.recvfrom(65535)
            other = d.decode().split()[1:] if d.startswith(b"via ") else (address, port)
            webs[other[0], int(other[1])].sendto(f"from {peer[0]} to {address} {len(d)}".encode(), peer)
    threading.Thread(target=datagrams, daemon=True).start()
    while True:
        c, peer = t.accept()
        threading.Thread(target=web_tcp, args=(c, peer), daemon=True).start()


def network():
    enter("net")
    todo = [(resolver, (4, PUBLIC)), (own_resolver, (4,)), (own_resolver, (6,)), (mute, ()), (ends, (WEB[4], 8446, True)), (ends, (WEB[4], 8447, False)), (ends, (NEAR[4], 8447, False))]
    for f in (4, 6):
        for a in (WEB[f], NEAR[f], ZONE["www.cn.example"][f]):
            todo += [(web, (f, a, port)) for port in (80, 123, 443, 500, 853, 4500)]
    for f in (4, 6):
        todo += [(resolver_by_tls, (f, 853, "tls", by_tls)), (resolver_by_tls, (f, 443, "tls", by_https)), (resolver_by_tls, (f, 8853, "other", by_tls)),
                 (resolver_by_tls, (f, 8854, "tls", None))]
    for target, args in todo:
        threading.Thread(target=target, args=args, daemon=True).start()
    while True:
        time.sleep(999)


def gateway(name):
    """The router: its resolver, and a server that would accept encrypted
    queries."""
    def all_of_it():
        enter("net")
        gw = NETS[name]["gw"]
        for f, args in ((resolver, (6, gw[6])), (resolver, (6, f"{ROUTER}%to-{name}")), (web, (4, gw[4], 853)), (web, (4, gw[4], 443))):
            threading.Thread(target=f, args=args, daemon=True).start()
        resolver(4, gw[4])
    return daemon(all_of_it)


# ---- netd ----

def netd_query(uid, netid, server, m, tcp=False, timeout=4):
    """A query as sent by netd: the socket belongs to the app, and the mark
    selects the network."""
    f = 6 if ":" in server else 4
    s = socket.socket(AF[f], socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x30000 | netid)
    os.fchown(s.fileno(), uid, -1)
    try:
        s.connect(socket.getaddrinfo(server, 53)[0][4])
        if tcp:
            s.sendall(struct.pack("!H", len(m)) + m)
            d = b""
            while len(d) < 2 or len(d) < 2 + struct.unpack("!H", d[:2])[0]:
                more = s.recv(4096)
                if not more:
                    return None
                d += more
            return d[2:]
        s.send(m)
        while True:
            d = s.recv(4096)
            if d[:2] == m[:2]:
                return d
    except OSError as e:
        return e
    finally:
        s.close()


number = 0


def query(uid, name, kind=1, net="wlan0", f=4, tcp=False, server=None, edns=False):
    global number
    number = number + 1 & 0xFFFF
    m = struct.pack("!H", number ^ 0x5A5A) + b"\1\0\0\1\0\0\0\0" + (b"\0\1" if edns else b"\0\0")
    m += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", kind, 1)
    if edns:
        m += b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return netd_query(uid, NETS[net]["netid"], server or NETS[net]["gw"][f], m, tcp)


def times(m):
    """Type and TTL of all records."""
    at, out = question(m)[2], []
    for _ in range(sum(struct.unpack("!3H", m[6:12]))):
        while m[at] and m[at] < 0xC0:
            at += 1 + m[at]
        at += 2 if m[at] else 1
        kind, _, ttl, n = struct.unpack("!HHIH", m[at:at + 10])
        out.append((kind, ttl))
        at += 10 + n
    return out


def addresses(m):
    at, out = question(m)[2], []
    for _ in range(struct.unpack("!H", m[6:8])[0]):
        at += 2
        kind, _, ttl, n = struct.unpack("!HHIH", m[at:at + 10])
        out.append(socket.inet_ntop(AF[4 if n == 4 else 6], m[at + 10:at + 10 + n]))
        at += 10 + n
    return out


def getaddrinfo(c):
    """A request of the C library to netd."""
    uid = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    words = c.recv(4096).rstrip(b"\0").decode().split(" ")
    if len(words) < 2:  # the client has been killed
        return c.close()
    said(f"netd {words[0]} {words[1]} for {uid}")
    found = []
    if os.path.exists("/run/first_mute"):  # res_send.cpp: RES_TIMEOUT, then the second resolver
        time.sleep(5)
    if os.path.exists("/run/slow_netd"):  # the second one does not respond either, two attempts
        time.sleep(20)
        return c.close()
    try:
        net = open("/run/default").read()
    except FileNotFoundError:
        net = ""
    if net:
        for kind, f in ((28, 6), (1, 4)):
            a = query(uid, words[1], kind, net)
            if isinstance(a, bytes):
                found += [(f, x) for x in addresses(a)]
    if not found:
        c.sendall(b"401\0" + struct.pack("!I", 4) + struct.pack("i", 7))
    else:
        out = b"222\0"
        for f, x in found:
            raw = socket.inet_pton(AF[f], x)
            sa = struct.pack("H", AF[f]) + (b"\0\0" + raw + b"\0" * 8 if f == 4 else b"\0" * 6 + raw + b"\0" * 4)
            out += struct.pack("!I", 1) + struct.pack("!4i", 0, AF[f], 1, 6) + struct.pack("!I", len(sa)) + sa + struct.pack("!I", 0)
        c.sendall(out + struct.pack("!I", 0))
    c.close()


def netd():
    """The socket used by getaddrinfo() of the C library."""
    path = "/dev/socket/dnsproxyd"
    os.makedirs("/dev/socket", exist_ok=True)
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    os.chown(path, 0, 3003)
    os.chmod(path, 0o660)
    s.listen(8)
    while True:
        threading.Thread(target=getaddrinfo, args=(s.accept()[0],), daemon=True).start()


TAGS = "/sys/fs/bpf/netd_shared/map_netd_cookie_tag_map"


def bpf(command, attr):
    """bpf(2) with an attr of 128 bytes."""
    r = libc.syscall({"x86_64": 321, "aarch64": 280}[os.uname().machine], command, attr, 128)
    if r < 0:
        raise OSError(ctypes.get_errno(), "bpf")
    return r


def table(kind, key, value, flags=0, path=None):
    fd = bpf(0, ctypes.create_string_buffer(struct.pack("5I", kind, key, value, 1000, flags), 128))
    if path:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        text = ctypes.create_string_buffer(path.encode())
        bpf(6, ctypes.create_string_buffer(struct.pack("QI", ctypes.addressof(text), fd), 128))
    return fd


def element(command, fd, key, value=b""):
    """2: update, 3: delete"""
    k, v = ctypes.create_string_buffer(key, len(key)), ctypes.create_string_buffer(value)
    bpf(command, ctypes.create_string_buffer(struct.pack("IIQQQ", fd, 0, ctypes.addressof(k), ctypes.addressof(v) if value else 0, 0), 128))


def tags():
    """The map created by netbpfload, see netd.h."""
    return table(1, 8, 8, path=TAGS)


def attach(path, way, number, tables=(), value=0):
    """Attach a program of this directory, selected by its section, to all
    sockets. Instructions that load a 64-bit number replaced by a map
    descriptor or a value are marked by the numbers in tables. It remains
    attached until the returned descriptor is closed."""
    with open(path, "rb") as f:
        o = f.read()
    shoff, = struct.unpack_from("<Q", o, 40)
    n, names = struct.unpack_from("<HH", o, 60)
    head = [struct.unpack_from("<IIQQQQ", o, shoff + 64 * i) for i in range(n)]
    text = lambda h: o[head[names][4] + h[0]:].split(b"\0")[0].decode()
    code = bytearray(next(o[h[4]:h[4] + h[5]] for h in head if text(h) == "cgroup_skb/" + way))
    at = 0
    while at < len(code):
        imm, = struct.unpack_from("<I", code, at + 4)
        wide = code[at] == 0x18
        if tables and wide and imm >> 16 == number >> 16:   # BPF_PSEUDO_MAP_FD
            code[at + 1] |= 0x10
            struct.pack_into("<I4xI", code, at + 4, tables[imm & 3], 0)
        elif imm == number and not tables:
            struct.pack_into("<I", code, at + 4, value)
        at += 16 if wide else 8
    kind = {"ingress": 0, "egress": 1}[way]
    insns, gpl, said = ctypes.create_string_buffer(bytes(code)), ctypes.create_string_buffer(b"GPL"), ctypes.create_string_buffer(1 << 16)
    attr = ctypes.create_string_buffer(struct.pack("IIQQIIQ", 8, len(code) // 8, ctypes.addressof(insns), ctypes.addressof(gpl), 1, len(said), ctypes.addressof(said)) + bytes(20) + struct.pack("I", kind), 128)
    try:
        prog = bpf(5, attr)
    except OSError as e:
        raise RuntimeError(said.value.decode()[-3000:]) from e
    cgroup = os.open("/sys/fs/cgroup", os.O_RDONLY)
    link = bpf(28, ctypes.create_string_buffer(struct.pack("4I", prog, cgroup, kind, 0), 128))
    os.close(prog)
    os.close(cgroup)
    return link


class LocalNetwork:
    """How Android 17 blocks packets of apps without the permission for the
    local network: the maps of netd.h with the entries of
    ConnectivityService.updateLocalNetworkAccess(), and local.bpf.c."""
    ALLOWED = "/sys/fs/bpf/netd_shared/map_netd_local_net_uid_host_allowlist_map"

    def __init__(self, name, *permitted):
        access, self.allowed, may = table(11, 28, 1, 1), table(11, 28, 1, 1, self.ALLOWED), table(1, 4, 1)
        index = struct.pack("I", socket.if_nametoindex(name))
        for f, bits in ((4, 24 + 96), (6, 64)):
            gw = socket.inet_pton(AF[6], ("::ffff:" if f == 4 else "") + NETS[name]["gw"][f])
            element(2, access, struct.pack("I", 32 + bits) + index + gw + bytes(4), b"\0")
            for proto in (6, 17):   # the resolver of the network remains accessible
                element(2, access, struct.pack("I", 32 + 128 + 32) + index + gw + struct.pack("=H", proto) + struct.pack("!H", 53), b"\1")
        for uid in permitted:
            element(2, may, struct.pack("I", uid), b"\1")
        self.links = [attach("/test/local.o", way, 0x51520000, (access, self.allowed, may)) for way in ("ingress", "egress")]

    def system_starts(self):
        """See BpfNetMaps.initBpfMaps(), which clears the map."""
        following = ctypes.create_string_buffer(28)
        while True:
            try:
                bpf(4, ctypes.create_string_buffer(struct.pack("IIQQ", self.allowed, 0, 0, ctypes.addressof(following)), 128))
            except OSError:
                return
            element(3, self.allowed, following.raw)

    def end(self):
        for fd in self.links:
            os.close(fd)
        os.unlink(self.ALLOWED)


def tag(s, uid):
    """Effect of TrafficStats.setThreadStatsUid() when a socket is created."""
    path = ctypes.create_string_buffer(TAGS.encode())
    fd = bpf(7, ctypes.create_string_buffer(struct.pack("Q", ctypes.addressof(path)), 128))
    element(2, fd, s.getsockopt(socket.SOL_SOCKET, 57, 8), struct.pack("II", uid, 0))
    os.close(fd)


# ---- init ----

PROPERTIES = "/dev/socket/property_service"
UNLOCKED = "sys.user.0.ce_available"
START_COUNT = "sys.system_server.start_count"


class Properties:
    """System properties as read by processes, see prop_area.h, prop_info.h and
    system_properties.cpp of bionic. A single file contains all of them. Each
    component of a name is a node. Nodes with the same parent form a binary tree,
    ordered by the length of the component, then by the component itself."""

    def __init__(self, *names):
        tree = {}
        for name in names:
            at = tree
            for part in name.split("."):
                at = at.setdefault(part, {})
        data, self.info, root = bytearray(20 + 92), {}, 128

        def put(b):
            data.extend(b + b"\0" * (-len(b) % 4))
            return len(data) - len(b) - (-len(b) % 4)

        def nodes(of, before):
            """Offset of the root node. This tree only has right children."""
            first = last = 0
            for part in sorted(of, key=lambda n: (len(n), n)):
                name = ".".join(before + [part])
                at = put(struct.pack("5I", len(part), 0, 0, 0, 0) + part.encode() + b"\0")
                if last:
                    struct.pack_into("I", data, last + 12, at)
                first, last = first or at, at
                if not of[part]:
                    info = put(struct.pack("I92s", 0, b"") + name.encode() + b"\0")
                    struct.pack_into("I", data, at + 4, info)
                    self.info[name] = root + info
                else:
                    struct.pack_into("I", data, at + 16, nodes(of[part], before + [part]))
            return first
        struct.pack_into("I", data, 16, nodes(tree, []))
        with open("/dev/__properties__", "w+b") as f:
            f.write((struct.pack("4I", len(data), 0, 0x504F5250, 0xFC6ED0AB) + b"\0" * 112 + data).ljust(8192, b"\0"))
            f.flush()
            os.chmod(f.name, 0o444)
            self.map = mmap.mmap(f.fileno(), 8192)

    def set(self, name, value):
        """Update the value, its serial number and the global one, and wake up
        waiting processes."""
        at = self.info[name]
        self.map[at + 4:at + 96] = value.encode().ljust(92, b"\0")
        serial = struct.unpack("I", self.map[at:at + 4])[0]
        self.map[at:at + 4] = struct.pack("I", len(value) << 24 | (serial + 2 & 0xFFFFFF))
        self.map[4:8] = struct.pack("I", struct.unpack("I", self.map[4:8])[0] + 1)
        word = ctypes.c_uint.from_buffer(self.map, 4)
        libc.syscall({"x86_64": 202, "aarch64": 98}[os.uname().machine], ctypes.byref(word), 1, 0x7FFFFFFF, None, None, 0)


class Service:
    """Emulates Service::Start(), StopOrReset() and Reap() in init/service.cpp.
    """

    def __init__(self, rc):
        with open(rc) as f:
            lines = [l.split() for l in f if l.strip() and l[0] != "#"]
        self.name, self.args = lines[0][1], lines[0][2:]
        self.options = {l[0]: l[1:] for l in lines[1:]}
        self.period = int(self.options.get("restart_period", ["5"])[0])
        self.pid, self.began, self.on = 0, 0, False

    def start(self):
        self.on = True
        if self.pid:
            return
        if not os.path.exists(self.args[0]):
            self.on = False
            return
        r, w = os.pipe()
        self.began, pid = time.monotonic(), os.fork()
        if not pid:
            os.read(r, 1)   # wait until the process group has been created
            write_now(f"/sys/fs/cgroup/uid_0/pid_{os.getpid()}/cgroup.procs", "0")
            os.setsid()
            none = os.open("/dev/null", os.O_RDWR)
            for fd in range(3):
                os.dup2(none, fd)
            os.execv(self.args[0], self.args)
        os.makedirs(f"/sys/fs/cgroup/uid_0/pid_{pid}")
        os.write(w, b"1")
        os.close(r)
        os.close(w)
        self.pid = pid

    def kill(self, sig):
        for kill in (os.kill, os.killpg):
            try:
                kill(self.pid, sig)
            except ProcessLookupError:
                pass

    def group_killed(self):
        try:
            write_now(f"/sys/fs/cgroup/uid_0/pid_{self.pid}/cgroup.kill", "1")
        except FileNotFoundError:
            pass

    def group_populated(self):
        with open(f"/sys/fs/cgroup/uid_0/pid_{self.pid}/cgroup.events") as f:
            return "populated 1" in f.read()

    def stop(self):
        self.on = False
        if self.pid:
            if "gentle_kill" in self.options:
                self.kill(signal.SIGTERM)
                if self.group_populated():
                    time.sleep(0.2)
            self.kill(signal.SIGKILL)
            self.group_killed()

    def restart(self):
        if self.pid:
            self.stop()
        self.on = True

    def look(self):
        """One iteration of the main loop of init: reap processes and restart
        services."""
        if self.pid and os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
            self.kill(signal.SIGKILL)
            self.group_killed()
            os.waitpid(self.pid, 0)
            self.pid = 0
        if self.on and not self.pid and time.monotonic() >= self.began + self.period:
            self.start()


def init():
    """Runs the service of the module and handles requests through properties.
    """
    service = Service(MODULE + "/initrc/bpfroute.rc")
    os.makedirs("/dev/socket", exist_ok=True)
    s = socket.socket(socket.AF_UNIX)
    s.bind(PROPERTIES)
    s.listen(8)
    s.settimeout(0.05)
    while True:
        try:
            c, _ = s.accept()
            m = c.recv(128, socket.MSG_WAITALL)
            what, name = (m[a:b].split(b"\0")[0].decode() for a, b in ((4, 36), (36, 128)))
            if name == service.name:
                if os.path.exists("/run/init-busy"):
                    time.sleep(8)
                {"ctl.start": service.start, "ctl.stop": service.stop, "ctl.restart": service.restart}[what]()
            c.close()
        except TimeoutError:
            pass
        service.look()


# ---- apps ----

def app(uid, f, *args):
    """Return value of f, called with this UID."""
    r, w = os.pipe()
    pid = os.fork()
    if not pid:
        try:
            os.setgroups([3003])
            os.setgid(uid)
            os.setuid(uid)
            d = f(*args)
        except OSError as e:
            d = f"error {e.errno and __import__('errno').errorcode.get(e.errno) or 'timeout'}"
        except Exception as e:
            d = repr(e)
        os.write(w, d.encode())
        os._exit(0)
    os.close(w)
    d = b""
    while True:
        more = os.read(r, 65536)
        if not more:
            break
        d += more
    os.close(r)
    os.waitpid(pid, 0)
    return d.decode()


def family(address):
    return AF[6 if ":" in address else 4]


def tcp(address, port=443, n=5, timeout=8):
    s = socket.socket(family(address))
    s.settimeout(timeout)
    s.connect((address, port))
    s.sendall(b"x" * n)
    s.shutdown(socket.SHUT_WR)
    d = b""
    while True:
        more = s.recv(4096)
        if not more:
            return d.decode()
        d += more


def udp(address, port=443, n=5, connected=False, timeout=5):
    s = socket.socket(family(address), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    if connected:
        s.connect((address, port))
        s.send(b"x" * n)
        return s.recv(4096).decode()
    s.sendto(b"x" * n, (address, port))
    d, peer = s.recvfrom(4096)
    return d.decode() + ("" if peer[:2] == (address, port) else f" WRONG SOURCE {peer}")


def udp_from_others(address, others):
    """Send to one address only, and return which of the others the responses
    come from."""
    s = socket.socket(family(address), socket.SOCK_DGRAM)
    s.settimeout(5)
    got = []
    for a, port in others:
        s.sendto(f"via {a} {port}".encode(), (address, 443))
        d, peer = s.recvfrom(999)
        got.append(f"{peer[0]} {peer[1]} {d.decode()}")
    return ", ".join(got)


def chosen(s, name, permission=0):
    """Select a network for the socket, like android_setsocknetwork()."""
    s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x10000 | NETS[name]["netid"] | permission)


def sent(uid, address, port=443, dgram=False, name=None, permission=0, device=None, timeout=5):
    """Send from a socket that has selected a network, or only an interface."""
    s = socket.socket(family(address), socket.SOCK_DGRAM if dgram else socket.SOCK_STREAM)
    s.settimeout(timeout)
    if name:
        chosen(s, name, permission)
    elif permission:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, permission)
    if device:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
    os.fchown(s.fileno(), uid, -1)
    try:
        s.connect((address, port))
        s.send(b"xxxxx")
        if not dgram:
            s.shutdown(socket.SHUT_WR)
        return s.recv(4096).decode()
    except OSError as e:
        return f"error {__import__('errno').errorcode.get(e.errno) or 'timeout'}"
    finally:
        s.close()


class Held:
    """A connection of this user that remains open."""

    def __init__(self, uid, address, port=443, whom=0, name=None, permission=0):
        self.s = socket.socket(family(address))
        self.s.settimeout(8)
        if name:
            chosen(self.s, name, permission)
        os.fchown(self.s.fileno(), uid, -1)
        if whom:
            tag(self.s, whom)
        self.s.connect((address, port))
        self.alive()

    def alive(self):
        try:
            self.s.sendall(b"echo ")
            got = b""
            while len(got) < 5:
                d = self.s.recv(5 - len(got))
                if not d:
                    return False
                got += d
            return got == b"echo "
        except OSError:
            return False


class Capture:
    """Capture of the packets at the peer of an interface."""

    def __init__(self, name):
        self.name = name
        enter("net")
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        self.s.bind(("to-" + name, 0))
        enter("phone")
        self.s.setsockopt(socket.SOL_SOCKET, 33, 1 << 24)
        self.s.settimeout(0.5)
        self.s.setblocking(False)

    def packets(self, *to, wait=0.4):
        """Packets sent by the phone to one of these addresses since the last
        call."""
        time.sleep(wait)
        me = [socket.inet_pton(AF[f], NETS[self.name]["me"][f]) for f in (4, 6)]
        to = [socket.inet_pton(family(a), a) for a in to]
        out = []
        while True:
            try:
                d = self.s.recv(65535)
            except OSError:
                return out
            if d[0] >> 4 == 4:
                a, b, proto, at = d[12:16], d[16:20], d[9], (d[0] & 15) * 4
            elif d[0] >> 4 == 6:
                a, b, proto, at = d[8:24], d[24:40], d[6], 40
            else:
                continue
            if (a in me or a[:2] == b"\xfe\x80") and b in to:
                out.append((proto, struct.unpack("!H", d[at + 2:at + 4])[0], d[at + 13] if proto == 6 else 0))


# ---- bpfroute ----

def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + "~", "w") as f:
        f.write(text)
    os.chmod(path + "~", mode)
    os.rename(path + "~", path)


def write_now(path, text):
    """Write to a file in procfs or sysfs."""
    with open(path, "w") as f:
        f.write(text)


def bpfroute(*args, timeout=60):
    p = subprocess.run((BPFROUTE,) + args, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def log():
    try:
        with open(HOME + "/run/bpfroute.log") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def wait_for(what, f, seconds=30):
    until = time.time() + seconds
    while time.time() < until:
        if f():
            return True
        time.sleep(0.05)
    print("# timeout waiting for", what, flush=True)
    return False


def pids(name):
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open(f"/proc/{p}/cmdline") as f:
                    if name in f.read().split("\0"):
                        out.append(int(p))
            except OSError:
                pass
    return out


def stat():
    return {l.split()[0]: int(l.split()[1]) for l in bpfroute("stat")[1].splitlines() if len(l.split()) > 1 and l.split()[1].isdigit()}


def begin():
    sh("ip2 netns add phone; ip2 netns add net; ip2 -n phone link set lo up; ip2 -n net link set lo up")
    for f, bits in ((4, 32), (6, 128)):
        for a in (WEB, NEAR, SERVER, MOVED, OWN, ZONE["www.cn.example"]):
            sh(f"ip2 -n net addr add {a[f]}/{bits} dev lo")
    sh(f"ip2 -n net addr add {PUBLIC}/32 dev lo; ip2 -n net addr add {MUTE}/32 dev lo")
    enter("phone")
    for name, value in (("ipv4/conf/all/rp_filter", "0"), ("ipv4/conf/default/rp_filter", "0"), ("ipv4/conf/lo/rp_filter", "0"), ("ipv4/tcp_fwmark_accept", "1"),
                        ("ipv4/ping_group_range", "0 2147483647"), ("ipv4/fwmark_reflect", "1"), ("ipv6/fwmark_reflect", "1")):
        sysctl(name, value)
    rules()
    write("/etc/resolv.conf", f"nameserver {PUBLIC}\n", 0o644)
    global phone
    phone = Properties(UNLOCKED, START_COUNT)
    phone.set(UNLOCKED, "true")
    phone.set(START_COUNT, "1")
    daemon(network)
    daemon(netd)
    tags()
    daemon(init)
    wait_for("init", lambda: os.path.exists(PROPERTIES))
