"""Common code of the network tests: clients that run as a source, checks of
the responses, and access to the log of the outside world."""
import argparse, contextlib, ctypes, errno, fcntl, glob, grp, hashlib, json, multiprocessing, os, re, select, signal, socket, struct, subprocess, sys, threading, time

RUN = "/run/bpfroute-test"
T = 6

HOST = {4: "10.99.0.2", 6: "fd99::2"}
EXIT = {
    "direct": HOST,
    "main": {4: "45.76.1.2", 6: "2001:19f0:1::2"},
    "hk": {4: "45.76.2.2", 6: "2001:19f0:2::2"},
    "proton": {4: "45.76.3.2", 6: "2001:19f0:3::2"},
}
FOREIGN = {4: "8.8.8.8", 6: "2001:4860:4860::8888"}
CN = {4: "220.181.38.148", 6: "240e::148"}
CN_LONG = {4: "5.154.155.54"}       # in a /31 of the CN list
CN_NEXT = {4: "5.154.155.1"}        # same /24, not in the list
VPS = {4: "45.76.1.2", 6: "2001:19f0:1::2"}
PRIVATE = {4: "10.99.0.1", 6: "fd99::1"}
SITE = {4: "151.101.1.140", 6: "2a04:4e42::140"}        # *.example.com
LEARNED = {4: "151.101.65.140", 6: "2a04:4e42:200::140"}  # *.reddit.com, *.shared.example.com
LATER = {4: "151.101.129.140", 6: "2a04:4e42:400::140"}   # x.reddit.com, resolved during the test
PUBLIC_DNS = ("1.1.1.1", "1.0.0.1")
NETWORK_DNS = "114.114.114.114"
PROTON_DNS = {4: "10.2.0.1", 6: "2a07:b944::2:1"}
CF_DNS = {4: "1.1.1.1", 6: "2606:4700:4700::1111"}


def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET
def ver(a): return 6 if ":" in a else 4
def place(a, port):
    """Convert an address for the socket calls. fe80::1%eth0 is an address on
    that link."""
    a, _, dev = a.partition("%")
    return (a, port, 0, socket.if_nametoindex(dev)) if dev else (a, port)
def name(e): return "timeout" if isinstance(e, TimeoutError) else errno.errorcode.get(e.errno, repr(e))


# ---- clients, run by at() in the namespace and group of the source

def tcp(dst, port, hello=b""):
    s = socket.socket(fam(dst)); s.settimeout(T)
    try:
        s.connect(place(dst, port)); s.sendall(hello); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def touch(dst, port):
    """Open a connection and close it."""
    socket.create_connection((dst, port), T).close()
    return "touched"


def burst(dst, port, n):
    """Start n connections and drop them immediately."""
    for _ in range(n):
        s = socket.socket(fam(dst)); s.setblocking(False); s.connect_ex((dst, port)); s.close()
    return "done"


def late_tcp(dst, port, seconds, w):
    """A connection attempt that continues for this time, while the rules may
    change."""
    s = socket.socket(fam(dst)); s.settimeout(seconds); os.write(w, b"-")
    try:
        s.connect((dst, port)); os.write(w, (s.recv(300).decode() or "closed").encode())
    except OSError as e:
        os.write(w, ("ERR " + name(e)).encode())


def tcp_other(dst, port, family, protocol):
    """An IPv4 destination through an AF_INET6 socket, or an MPTCP socket."""
    s = socket.socket(family, socket.SOCK_STREAM, protocol); s.settimeout(T)
    try:
        s.connect(("::ffff:" + dst if family == socket.AF_INET6 and ver(dst) == 4 else dst, port)); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def udp_mapped(dst, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.sendto(b"q", ("::ffff:" + dst, port)); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def udp_clients(dst, port, n):
    """n sockets on different ports that send one datagram each and are closed.
    """
    for i in range(n):
        with socket.socket(fam(dst), socket.SOCK_DGRAM) as s:
            s.bind(("", 20000 + i)); s.sendto(b"q", (dst, port))
        time.sleep(0.002)
    return "done"


def pong(s):
    """Receive a datagram and respond "pong" from the address that it was sent
    to, as services on all addresses must do."""
    _, got, _, peer = s.recvmsg(100, 100)
    info = [(level, kind, data[:16] + bytes(4) if level == socket.IPPROTO_IPV6 else bytes(4) + data[8:12] + bytes(4)) for level, kind, data in got]
    s.sendmsg([b"pong"], info, 0, peer)


def serve(port, address="::"):
    """Respond "pong" on TCP and UDP on this host, on all addresses or one."""
    t, u = socket.socket(fam(address)), socket.socket(fam(address), socket.SOCK_DGRAM)
    for s in (t, u):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((address, port))
    t.listen(16)
    u.setsockopt(*((socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO) if ":" in address else (socket.IPPROTO_IP, socket.IP_PKTINFO)), 1)
    while True:
        for s in select.select([t, u], [], [])[0]:
            if s is t:
                c, _ = t.accept(); c.sendall(b"pong"); c.close()
            else:
                pong(u)


def bound_to(dev, proto, dst, port):
    """A socket bound to a device before connecting."""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        s.connect((dst, port)); s.send(b"q"); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def bound_from(local, proto, dst, port):
    """A socket bound to a local address and port before connecting. Closed
    with a reset so that the port can be reused."""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.bind(local); s.connect((dst, port)); s.send(b"q"); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)
    finally:
        s.close()


def takes_port(proto, port, addr="127.0.0.1"):
    """An unprivileged user binds a port, on a loopback address by default."""
    os.setgroups([]); os.setgid(65534); os.setuid(65534)
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM, 262 if proto == "mptcp" else 0)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port)); return "bound"
    except OSError as e:
        return "ERR " + name(e)


def with_egid(group, fn, *args):
    """Change only the effective group, like a setgid program."""
    os.setegid(grp.getgrnam(group).gr_gid)
    return fn(*args)


def spoofed_udp(src, sport, dst, dport):
    """Send a UDP datagram with a forged source address."""
    payload = b"q"
    udp_len = 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        s.sendto(ip + struct.pack("!HHHH", sport, dport, udp_len, 0) + payload, (dst, 0)); return "sent"
    except OSError as e:
        return "ERR " + name(e)


def squat(port, seconds, out_w):
    """Listen on the port of the proxy as another program."""
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("::", port)); s.listen(8); s.settimeout(seconds); os.write(out_w, b"L")
        c, peer = s.accept(); os.write(out_w, f"GOT {peer[0]}".encode())
    except OSError as e:
        os.write(out_w, b"nothing " + name(e).encode())


def accepted_then(dst, port):
    """A socket returned by accept(), disconnected and connected again."""
    listener = socket.socket(fam(dst)); listener.bind(("", 0)); listener.listen(1)
    peer = socket.socket(fam(dst)); peer.connect(("::1" if ":" in dst else "127.0.0.1", listener.getsockname()[1]))
    s, _ = listener.accept(); s.settimeout(T)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.connect(s.fileno(), struct.pack("H14x", socket.AF_UNSPEC), 16):
        return "ERR disconnect " + errno.errorcode[ctypes.get_errno()]
    try:
        s.connect((dst, port)); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def posing_as(foreign, port, victim, victim_port, seconds, out_w):
    """Without privileges, bind to the address of another host and connect to
    its peer."""
    os.setgid(65534); os.setuid(65534)
    s = socket.socket(fam(foreign), socket.SOCK_DGRAM); s.settimeout(seconds)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, 15, 1)
        if ":" in foreign:
            s.setsockopt(socket.IPPROTO_IPV6, 78, 1)
        s.bind((foreign, port)); s.connect((victim, victim_port)); os.write(out_w, b"B")
        os.write(out_w, b"GOT " + s.recv(100))
    except OSError as e:
        os.write(out_w, b"B nothing " + name(e).encode())


def answering(port, wait, dst, dport, out_w):
    """A UDP socket that is bound first and sends later."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    s.bind(("", port)); os.write(out_w, b"B"); time.sleep(wait)
    try:
        s.sendto(b"q", (dst, dport)); os.write(out_w, s.recv(300))
    except OSError as e:
        os.write(out_w, b"ERR " + name(e).encode())


def forked(src, fn, *args):
    """Run fn(*args, write end of a pipe) as src in a child. Returns the read
    end once the child has written its first byte."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r); enter(*src); fn(*args, w); os._exit(0)
    os.close(w); os.read(r, 1)
    return pid, r


def result(pid, r):
    out = os.read(r, 400).decode() if select.select([r], [], [], T + 4)[0] else "ERR no answer"
    os.close(r); os.waitpid(pid, 0)
    return out.strip()


# the programs attached by bpfroute
OURS = {"connect4", "connect6", "sendmsg4", "sendmsg6", "recvmsg4", "recvmsg6", "getpeername4", "getpeername6", "getsockname4",
        "getsockname6", "post_bind4", "post_bind6", "sock_create", "sock_release", "tcp_sockops", "host_egress", "host_ingress",
        "uplink_egress", "lan_ingress", "lan_egress", "proxy_sk_lookup", "cgroup_mkdir", "cgroup_rmdir", "unix_connect", "not_ready"}


def verdict(program, packet):
    """Run a program on a packet leaving through eth0. 1 accepts the packet."""
    frame = bytes(12) + (b"\x08\x00" if packet[0] >> 4 == 4 else b"\x86\xdd") + packet
    ctx = bytearray(192); struct.pack_into("I", ctx, 40, socket.if_nametoindex("eth0"))
    open("/run/verdict.pkt", "wb").write(frame); open("/run/verdict.ctx", "wb").write(ctx)
    out = sh(f"bpftool -j prog run name {program} data_in /run/verdict.pkt ctx_in /run/verdict.ctx")
    return json.loads(out or "{}").get("retval", out)


def while_shut():
    """(description, IP packet of this host, whether it may leave) while only
    not_ready is attached."""
    def v4(proto, payload, frag=0):
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, frag, 64, proto, 0,
                           socket.inet_aton(HOST[4]), socket.inet_aton(FOREIGN[4])) + payload

    def v6(next, payload):
        return struct.pack("!IHBB16s16s", 6 << 28, len(payload), next, 64, socket.inet_pton(socket.AF_INET6, HOST[6]),
                           socket.inet_pton(socket.AF_INET6, FOREIGN[6])) + payload

    def tcp_(flags):
        return struct.pack("!HHIIBBHHH", 40000, 443, 1, 1, 5 << 4, flags, 1000, 0, 0)

    def udp_(dport, sport=40000):
        return struct.pack("!HHHH", sport, dport, 9, 0) + b"q"

    icmp, nd, mld = bytes([8, 0]) + bytes(6), bytes([135, 0]) + bytes(22), bytes([58, 0, 5, 2, 0, 0, 1, 0]) + bytes([143, 0]) + bytes(26)
    for name, wrap, n_tcp, n_udp in (("ipv4", v4, 6, 17), ("ipv6", v6, 6, 17)):
        yield f"{name} tcp syn", wrap(n_tcp, tcp_(0x02)), 0
        yield f"{name} tcp syn+ack to a client", wrap(n_tcp, tcp_(0x12)), 1
        yield f"{name} tcp ack on an accepted connection", wrap(n_tcp, tcp_(0x10)), 1
        yield f"{name} udp to a resolver", wrap(n_udp, udp_(53)), 0
        yield f"{name} udp to port 443", wrap(n_udp, udp_(443)), 0
        yield f"{name} gre", wrap(47, bytes(8)), 0
    yield "ipv4 dhcp", v4(17, udp_(67, 68)), 1
    yield "ipv4 udp to port 67 from any other port", v4(17, udp_(67)), 0
    yield "ipv4 ping", v4(1, icmp), 1
    yield "ipv4 later fragments of a udp datagram", v4(17, b"q" * 8, frag=185), 0
    yield "ipv6 dhcp", v6(17, udp_(547, 546)), 1
    yield "ipv6 udp to port 547 from any other port", v6(17, udp_(547)), 0
    yield "ipv6 neighbour solicitation", v6(58, nd), 1
    yield "ipv6 multicast listener report", v6(0, mld), 1
    yield "ipv6 udp after a hop-by-hop header", v6(0, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + udp_(443)), 0
    yield "ipv6 udp after a fragment header", v6(44, bytes([17, 0, 0, 0, 0, 0, 0, 1]) + udp_(443)), 0


def dns_big(server, qname):
    """Request a response larger than one packet with EDNS. Returns the number
    of addresses, or that it was truncated."""
    q = struct.pack("!HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 1)
    q += b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    q += b"\0" + struct.pack("!HHIH", 41, 4096, 0, 0)
    s = socket.socket(fam(server), socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.connect((server, 53)); s.send(q); r = s.recv(65535)
    except OSError as e:
        return "ERR " + name(e)
    return "truncated" if r[2] & 2 else f"answers={struct.unpack('!H', r[6:8])[0]}"


def udp(dst, port, size=1):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.connect(place(dst, port)); s.send(b"q" * size); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def to_group(group, dev):
    """Send to the group on dev and return what another socket on the same host
    receives."""
    v6 = ver(group) == 6; index = socket.if_nametoindex(dev)
    ear, s = (socket.socket(fam(group), socket.SOCK_DGRAM) for _ in range(2))
    ear.bind(("", 5399)); ear.settimeout(3)
    if v6:
        ear.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("I", index))
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    else:
        ear.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4si", socket.inet_aton(group), bytes(4), index))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", bytes(4), bytes(4), index))
    try:
        s.sendto(b"heard", (group, 5399)); return ear.recv(64).decode()
    except OSError as e:
        return "ERR " + name(e)


def udp_unconnected(targets):
    s = socket.socket(fam(targets[0][0]), socket.SOCK_DGRAM); s.settimeout(T)
    out = []
    for dst, port in targets:
        try:
            s.sendto(b"q", (dst, port)); data, peer = s.recvfrom(300)
            out.append(f"from={peer[0]} {data.decode()}")
        except OSError as e:
            out.append("ERR " + name(e))
    return " | ".join(out)


def udp_from_others(dst, port, others):
    """Send to one address only and request a response from each of the others.
    """
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    # allowed by the firewall, which does not know the other addresses
    s.bind(("", 5201))
    out = []
    for addr, p in others:
        try:
            s.sendto(f"from {addr} {p}".encode(), (dst, port)); data, peer = s.recvfrom(300)
            out.append(f"from={peer[0]}:{peer[1]} {data.decode()}")
        except OSError as e:
            out.append("ERR " + name(e))
    return " | ".join(out)


def tcp_bulk(dst, size=2 << 20):
    data = os.urandom(size)
    s = socket.socket(fam(dst)); s.settimeout(60)
    try:
        s.connect((dst, 9)); s.sendall(data); s.shutdown(socket.SHUT_WR)
        reply = s.recv(400).decode()
    except OSError as e:
        return "ERR " + name(e)
    return reply.replace(hashlib.sha256(data).hexdigest(), "MATCH")


def asking(qname):
    return (struct.pack("!HHHHHH", 7, 0x100, 1, 0, 0, 0)
            + b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\0" + struct.pack("!HH", 1, 1))


def dns(server, qname, qtype=1, proto="udp", port=53):
    q = struct.pack("!HHHHHH", os.getpid() & 0xffff, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(l)]) + l.encode() for l in qname.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    try:
        if proto == "udp":
            s = socket.socket(fam(server), socket.SOCK_DGRAM); s.settimeout(T)
            s.connect(place(server, port)); s.send(q); r = s.recv(1500)
        else:
            s = socket.socket(fam(server)); s.settimeout(T)
            s.connect(place(server, port)); s.sendall(struct.pack("!H", len(q)) + q)
            n = struct.unpack("!H", s.recv(2, socket.MSG_WAITALL))[0]; r = s.recv(n, socket.MSG_WAITALL)
    except (OSError, struct.error) as e:
        return "ERR " + (name(e) if isinstance(e, OSError) else "closed")
    out, i = [f"rcode={r[3] & 15}"], len(q)
    for _ in range(struct.unpack("!H", r[6:8])[0]):
        while r[i] and r[i] < 192:
            i += r[i] + 1
        i += 2 if r[i] >= 192 else 1
        rtype, _, _, rdlen = struct.unpack("!HHIH", r[i:i + 10]); i += 10
        if rtype in (1, 28):
            out.append(socket.inet_ntop(socket.AF_INET if rtype == 1 else socket.AF_INET6, r[i:i + rdlen]))
        i += rdlen
    return " ".join(out)


def ping(dst):
    v6 = ":" in dst
    s = socket.socket(fam(dst), socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
    s.settimeout(3)
    try:
        s.sendto(bytes.fromhex("8000000000010001" if v6 else "0800f7fd00010001"), (dst, 0))
        while True:
            r = s.recv(500)
            kind = r[0] if v6 else r[(r[0] & 15) * 4]
            if kind == (129 if v6 else 0):
                return "echo reply"
            if kind < 128 if v6 else kind in (3, 11, 12):
                return f"ERR icmp type {kind}"
    except OSError as e:
        return "ERR " + name(e)


def enter(ns, group):
    if ns:
        fd = os.open(f"/run/netns/{ns}", os.O_RDONLY); os.setns(fd, os.CLONE_NEWNET); os.close(fd)
    if group and group.startswith("/"):
        open(f"{group}/cgroup.procs", "w").write(str(os.getpid()))
    elif group:
        os.setgroups([]); os.setgid(grp.getgrnam(group).gr_gid)


def in_cgroup(name):
    """a source on this host in its own cgroup, like a unit"""
    path = f"/sys/fs/cgroup/asks-{name}"
    os.makedirs(path, exist_ok=True)
    return (None, path)


class Process:
    """A process that runs several calls, whereas at() uses a new process for
    each."""

    def __init__(self, src):
        self.calls, calls = multiprocessing.Pipe(); self.pid = os.fork()
        if self.pid == 0:
            enter(*src)
            while True:
                fn, args = calls.recv()
                try:
                    calls.send(fn(*args))
                except Exception as e:
                    calls.send(f"ERR {e!r}")
        calls.close()

    def run(self, fn, *args):
        self.calls.send((fn, args)); return self.calls.recv()

    def close(self):
        os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0); self.calls.close()


def at(src, fn, *args):
    """Run fn(*args) as source src = (netns, group or cgroup) and return its
    result."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(r); enter(*src); out = fn(*args)
        except Exception as e:
            out = f"ERR {e!r}"
        os.write(w, out.encode()); os._exit(0)
    os.close(w)
    data = b""
    while chunk := os.read(r, 65536):
        data += chunk
    os.close(r); os.waitpid(pid, 0)
    return data.decode()


class Flow:
    """A TCP connection or connected UDP socket to port 7, kept open in a
    child."""

    def __init__(self, src, kind, dst):
        self.cmd_r, self.cmd_w = os.pipe(); self.out_r, self.out_w = os.pipe()
        self.pid = os.fork()
        if self.pid:
            os.close(self.cmd_r); os.close(self.out_w); return
        os.close(self.cmd_w); os.close(self.out_r)
        try:
            enter(*src)
            s = socket.socket(fam(dst), socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
            s.settimeout(T); s.connect((dst, 7))
            f = s.makefile("rb") if kind == "tcp" else None
            while True:
                try:
                    if kind == "udp":
                        s.send(b"q\n"); out = s.recv(300).decode()
                    else:
                        out = f.readline().decode().strip() or "closed"
                except OSError as e:
                    out = "ERR " + name(e)
                os.write(self.out_w, out.encode() + b"\n")
                if not os.read(self.cmd_r, 1):
                    break
                if kind == "tcp":
                    s.sendall(b"q\n")
        except Exception as e:
            os.write(self.out_w, f"ERR {e!r}\n".encode())
        os._exit(0)

    def read(self):
        return os.read(self.out_r, 400).decode().strip() if select.select([self.out_r], [], [], T + 2)[0] else "ERR no answer"

    def again(self):
        try:
            os.write(self.cmd_w, b"g"); return self.read()
        except BrokenPipeError:
            return "ERR gone"

    def close(self):
        os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0)
        for fd in (self.cmd_w, self.out_r):
            os.close(fd)


# ---- responses to rejected packets of LAN devices

def tx_checksum(dev, on):
    """Whether the interface offloads transport checksums (ETHTOOL_STXCSUM)."""
    value = ctypes.create_string_buffer(struct.pack("II", 0x17, on))
    with socket.socket() as s:
        fcntl.ioctl(s, 0x8946, struct.pack("16sP", dev.encode(), ctypes.addressof(value)))
    return "set"


def csum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def pseudo(src, dst, proto, n):
    return src + dst + (struct.pack("!BBH", 0, proto, n) if len(src) == 4 else struct.pack("!I3xB", n, proto))


def l3(frame):
    """(header length, protocol, source, destination, packet) of an Ethernet
    frame."""
    if frame[12:14] == b"\x08\x00":
        return (frame[14] & 15) * 4, frame[23], frame[26:30], frame[30:34], frame[14:14 + struct.unpack("!H", frame[16:18])[0]]
    if frame[12:14] == b"\x86\xdd":
        return 40, frame[20], frame[22:38], frame[38:54], frame[14:54 + struct.unpack("!H", frame[18:20])[0]]
    return 0, 0, b"", b"", b""


def watch(dev):
    p = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); p.bind((dev, 0))
    p.setsockopt(263, 8, 1)     # PACKET_AUXDATA
    return p


def frames(p, seconds=1.5):
    """Capture on the interface: (frame, outgoing, transport checksum left to
    the device)."""
    out = []; end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and select.select([p], [], [], left)[0]:
        data, anc, _, addr = p.recvmsg(65535, 64)
        out.append((data, addr[2] == 4, bool(anc and struct.unpack_from("I", anc[0][2])[0] & 8)))
    return out


def ip_faults(frame, sent, src, n):
    """Check the Ethernet and IP headers of a response of n bytes from src to
    the sender."""
    hl, _, s, d, pkt = l3(frame); bad = []
    if (frame[:6], frame[6:12]) != (sent[6:12], sent[:6]): bad.append("mac")
    if s != src or d != l3(sent)[2]: bad.append(f"addresses={s.hex()}>{d.hex()}")
    if len(pkt) != n or len(frame) != 14 + n: bad.append(f"length={len(pkt)}/{len(frame) - 14}")
    if hl == 20:
        tos, _, ident, frag, ttl = struct.unpack("!xBHHHB", pkt[:9])
        if (tos, ident, frag, ttl) != (0, 0, 0x4000, 64): bad.append(f"tos={tos} id={ident} frag={frag:#x} ttl={ttl}")
        if csum(pkt[:20]) != 0xffff: bad.append("ip-sum")
    elif struct.unpack("!I", pkt[:4])[0] != 6 << 28 or pkt[7] != 64:
        bad.append("ip6-header")
    return bad


def judge_reset(frame, pending, sent):
    """Check a response to this TCP segment against RFC 9293, section 3.10.7.1.
    """
    hl, _, src, dst, pkt = l3(sent); seg = pkt[hl:]
    _, _, seq, ack, off, *_ = struct.unpack("!HHIIHHHH", seg[:20])
    span = len(seg) - (off >> 12) * 4 + (off >> 1 & 1) + (off & 1)
    want = (ack, 0, 0x04) if off & 0x10 else (0, (seq + span) & 0xffffffff, 0x14)
    _, _, _, _, got = l3(frame); th = got[hl:]
    sport, dport, seq, ack, off, win, check, urg = struct.unpack("!HHIIHHHH", th[:20])
    bad = ip_faults(frame, sent, dst, hl + 20)
    if (sport, dport) != struct.unpack("!HH", seg[:4])[::-1]: bad.append("ports")
    if (seq, ack, off & 0x1ff) != want: bad.append(f"seq={seq} ack={ack} flags={off & 0x1ff:#x} want {want}")
    if (off >> 12, win, urg) != (5, 0, 0): bad.append("header")
    if pending:
        if check != csum(pseudo(dst, src, 6, 20)): bad.append("pending-sum")
    elif csum(pseudo(dst, src, 6, 20) + th) != 0xffff:
        bad.append("sum")
    return ("rst+ack" if off & 0x10 else "rst") + (" pending" if pending else " full") + (" BAD " + " ".join(bad) if bad else "")


def judge_unreachable(frame, pending, sents, gw):
    """Check a port unreachable for one of these packets: sent by the gateway,
    quoting as much as RFC 1812 and RFC 4443 allow."""
    hl, proto, src, dst, pkt = l3(frame); icmp = pkt[hl:]; quote = icmp[8:]
    v6 = hl == 40; cap = 1232 if v6 else 548
    sent = next((f for f in sents if l3(f)[4][:cap] == quote), None)
    if not sent:
        return f"unreachable BAD quote of {len(quote)} matches no packet sent"
    bad = ip_faults(frame, sent, socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, gw), hl + 8 + len(quote))
    if icmp[:2] != (b"\x01\x04" if v6 else b"\x03\x03") or icmp[4:8] != bytes(4): bad.append(f"icmp={icmp[:8].hex()}")
    if pending or csum((pseudo(src, dst, 58, len(icmp)) if v6 else b"") + icmp) != 0xffff: bad.append("sum")
    return f"unreachable quote={len(quote)}" + (" BAD " + " ".join(bad) if bad else "")


def answers(seen, dst, gw):
    """Check every response to the packets sent to dst."""
    d = socket.inet_pton(fam(dst), dst)
    sents = [f for f, out, _ in seen if out and l3(f)[3] == d]
    got = []
    for f, out, pending in seen:
        hl, proto, src, _, pkt = l3(f)
        if out or not sents:
            continue
        if proto == 6 and src == d and pkt[hl + 13] & 0x04:
            got.append(judge_reset(f, pending, sents[0]))
        elif proto in (1, 58) and pkt[hl] in (1, 3):
            got.append(judge_unreachable(f, pending, sents, gw))
    return "; ".join(got) or ("no answer" if sents else "nothing sent")


def syn_answer(dev, dst, port, gw, options=b""):
    p = watch(dev); s = socket.socket(fam(dst)); s.setblocking(False)
    if options:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, options)
    s.connect_ex((dst, port)); seen = frames(p)
    return answers(seen, dst, gw) + ", " + errno.errorcode.get(s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), "no error")


def segment_answer(dev, dst, port, flags, payload=b""):
    """Send a TCP segment that does not belong to a connection."""
    p = watch(dev); u = socket.socket(fam(dst), socket.SOCK_DGRAM); u.connect((dst, port))
    src = socket.inet_pton(fam(dst), u.getsockname()[0]); d = socket.inet_pton(fam(dst), dst)
    seg = struct.pack("!HHIIHHHH", 40000 + os.getpid() % 20000, port, 0x01020304, 0x0a0b0c0d if flags & 0x10 else 0, 5 << 12 | flags, 1024, 0, 0) + payload
    seg = seg[:16] + struct.pack("!H", 0xffff - csum(pseudo(src, d, 6, len(seg)) + seg)) + seg[18:]
    socket.socket(fam(dst), socket.SOCK_RAW, socket.IPPROTO_TCP).sendto(seg, (dst, 0))
    return answers(frames(p), dst, None)


def datagram_answers(dev, dst, port, gw, size=1, count=1):
    p = watch(dev); s = socket.socket(fam(dst), socket.SOCK_DGRAM)
    while count > 1 and time.monotonic() % 1 > 0.2:
        time.sleep(0.02)
    for _ in range(count):
        s.sendto(b"q" * size, (dst, port))
    return answers(frames(p), dst, gw)


def again_answers(dev, dst, port, gw):
    """Send a datagram, the same frame again a second later, and once more as
    broadcast."""
    p = watch(dev); s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.sendto(b"q", (dst, port))
    seen = frames(p); d = socket.inet_pton(fam(dst), dst)
    sent = next(f for f, out, _ in seen if out and l3(f)[3] == d)
    got = [answers(seen, dst, gw)]
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); out.bind((dev, 0))
    for frame in (sent, b"\xff" * 6 + sent[6:]):
        out.send(frame); got.append(answers(frames(p), dst, gw))
    return " | ".join(got)


# ---- logs and results

class Log:
    """the log of world.py or dns.py, with one line of JSON for each request,
    written before the response"""
    def __init__(self, path):
        self.path = path; self.mark()

    def mark(self):
        self.pos = 0; self.pos = len(self.whole())

    def new(self):
        """everything since the mark"""
        return [json.loads(l) for l in self.whole().splitlines()]

    def whole(self):
        """complete lines only"""
        with open(self.path, "rb") as f:
            f.seek(self.pos); text = f.read()
        return text[:text.rfind(b"\n") + 1]


LEVEL = {"3": "err", "4": "warning", "5": "notice", "6": "info", "7": "debug"}


class Journal:
    """New messages of the daemon and its child processes as (level, text).
    Those of the Shadowsocks processes are kept separate, as they start in
    parallel. Continues after the last entry read instead of using timestamps.
    """
    def __init__(self):
        self.lines, self.proxies, self.when = [], [], {}
        self.cursor = json.loads(sh("journalctl --sync; journalctl -n 1 -o json"))["__CURSOR"]

    def read(self):
        for line in sh(f"journalctl --sync; journalctl -t bpfroute -u bpfroute -o json --after-cursor='{self.cursor}'").splitlines():
            e = json.loads(line); self.cursor = e["__CURSOR"]
            said = LEVEL[e["PRIORITY"]], e["MESSAGE"]; self.when[said] = int(e["__REALTIME_TIMESTAMP"]) / 1e6
            (self.proxies if e["MESSAGE"].startswith("shadowsocks: ") else self.lines).append(said)
        return self.lines

    def until(self, enough, seconds=30):
        """Read until the condition holds. A timeout is a failure."""
        return until(lambda: bool(enough(self.read())), True, seconds)

    def both(self):
        """all messages since the last call, of the daemon and of the
        Shadowsocks processes"""
        got = self.read(), self.proxies; self.lines, self.proxies = [], []
        return got

    def new(self):
        return self.both()[0]


class rig:
    """the test environment, set by run.py"""
    verbose = False
    hotspot = "direct"
    reload = "systemctl restart bpfroute"
    flush = "bpfroute flush"
    daemon = "bpfroute"
    world = dnslog = gateway = relay = None


results = []
now_testing = [""]
serial = [0]


class Held:
    """a TCP connection that stays open until told to close (c) or reset (r)"""
    def __init__(self, src, dst, port=7):
        self.up, w = os.pipe(); r, self.down = os.pipe()
        self.pid = os.fork()
        if self.pid == 0:
            try:
                os.close(self.up); os.close(self.down); enter(*src)
                c = socket.socket(fam(dst)); c.settimeout(T); c.connect((dst, port))
                os.write(w, f"{c.getsockname()[1]} {c.recv(300).decode().strip()}".encode())
                if os.read(r, 1) == b"r":
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.close()
            except Exception as e:
                os.write(w, f"0 ERR {e!r}".encode())
            os._exit(0)
        os.close(w); os.close(r)
        self.got = os.read(self.up, 400).decode()
        self.port = int(self.got.split()[0])

    def end(self, how=b"c"):
        self.ended = time.time()
        os.write(self.down, how); os.waitpid(self.pid, 0); os.close(self.down); os.close(self.up)
        time.sleep(0.6)


def section(title):
    print(f"\n# {title}", flush=True)


def case(name):
    """Start a case of doc/test-plan.md. The following checks belong to it."""
    now_testing[0] = name


def check(what, ok, got):
    results.append((now_testing[0], what, bool(ok)))
    if rig.verbose or not ok:
        print(f"#   {'ok  ' if ok else 'FAIL'}  [{now_testing[0]}] {what:<58} {got}", flush=True)


def report(seconds):
    """Print a line for every case and the totals. Returns the number of failed
    cases."""
    cases = {}
    for name, _, ok in results:
        cases.setdefault(name, []).append(ok)
    print()
    for n, (name, got) in enumerate(cases.items(), 1):
        print(f"{'ok' if all(got) else 'not ok'} {n} [{name}] # {len(got)} checks")
    failed = sum(not all(got) for got in cases.values())
    print(f"1..{len(cases)}\n# Totals: pass:{len(cases) - failed} fail:{failed}, "
          f"{sum(ok for _, _, ok in results)} of {len(results)} checks in {seconds:.0f} s")
    return failed


def unique(suffix):
    serial[0] += 1
    return f"t{serial[0]}-{os.getpid()}.{suffix}"


def via(reply, out, dst, port):
    return f"src={EXIT[out][ver(dst)]} dst={dst}:{port}" in reply


def reach(src_name, src, dst, port, out, protos=("tcp", "udp")):
    for proto in protos:
        got = at(src, tcp if proto == "tcp" else udp, dst, port)
        check(f"{src_name} {proto} {dst}:{port} -> {out}", via(got, out, dst, port), got)


def others_than(dst):
    """The same address with another port, and other addresses, for some of
    which the rules select another outbound."""
    v = ver(dst)
    return [(dst, 443), (CF_DNS[v], 443)] + [(a[v], 80) for a in (FOREIGN, CN, CF_DNS) if a[v] != dst]


def reach_from_others(src_name, src, dst, out):
    others = others_than(dst)
    for (a, p), got in zip(others, at(src, udp_from_others, dst, 80, others).split(" | ")):
        check(f"{src_name} udp {dst}:80 -> {out}, response from {a}:{p}", got.startswith(f"from={a}:{p} ") and via(got, out, a, p), got)


def refused(src_name, src, dst, port, protos=("tcp", "udp"), prompt=True):
    """The connection fails and nothing arrives. With prompt, it has to fail
    immediately."""
    rig.world.mark()
    for proto in protos:
        got = at(src, tcp if proto == "tcp" else udp, dst, port)
        leaked = [e for e in rig.world.new() if e.get("dst") == f"{dst}:{port}"]
        ok = got.startswith("ERR") and not leaked and not (prompt and got == "ERR timeout")
        check(f"{src_name} {proto} {dst}:{port} {'refused' if prompt else 'blocked'}", ok, got + (" LEAKED" if leaked else ""))


def resolved_by(src_name, src, server, suffix, resolvers, out, proto="udp", answer=None, port=53, qtype=1):
    """A query for a new name reaches one of `resolvers` through the outbound
    `out`."""
    qname = unique(suffix)
    got = at(src, dns, server, qname, qtype, proto, port)
    time.sleep(0.05)
    seen = [e for e in rig.dnslog.new() if e["name"] == qname]
    ok = bool(seen) and all(e["resolver"] in resolvers and e["src"] == EXIT[out][ver(e["resolver"])] for e in seen)
    if answer:
        ok = ok and answer in got
    where = ", ".join(sorted({f"{e['resolver']} from {e['src']}" for e in seen})) or "no resolver saw it"
    check(f"{src_name} dns/{proto} @{server}{'' if port == 53 else ':' + str(port)} {suffix} -> {out}", ok, f"{got} | {where}")
    return got


# with OWN=1 in env.sh, bpfroute runs the servers and the clients of main and
# hk itself
OWN = bool(os.environ.get("OWN"))
SERVER = "shadowsocks" if OWN else "ssserver"
PROGRAM = "/usr/lib/bpfroute/shadowsocks"
def client_of(out): return "bpfroute-client" if OWN and out != "proton" else f"shadowsocks-rust-local@{out}"
def server_of(which): return "bpfroute-server" if OWN else f"shadowsocks-rust-server@{which}"
def unit_of(proxy): return ("bpfroute" if proxy.startswith("bpfroute-") else proxy) + ".service"


def pid_of(proxy):
    """PID of a proxy, or 0. The oldest one is used, since the client also has
    a helper process."""
    if proxy.startswith("bpfroute-"):
        return int(sh(f"pgrep -o -f '^{proxy} '") or 0)
    return int(sh(f"systemctl show -P MainPID {proxy}"))


def away(proxy):
    """Stop a proxy permanently. For the built-in ones the program is renamed
    so that it cannot be restarted."""
    if not proxy.startswith("bpfroute-"):
        return sh(f"systemctl stop {proxy}")
    os.rename(PROGRAM, PROGRAM + ".away"); sh(f"pkill -f '^{proxy} '"); until(lambda: pid_of(proxy), 0, 10)


def again(proxy):
    if proxy.startswith("bpfroute-"):
        os.rename(PROGRAM + ".away", PROGRAM)
    else:
        sh(f"systemctl start {proxy}")
    listening(proxy)


def listening(proxy, was=0):
    """Wait until the proxy listens in a new process."""
    def there():
        pid = pid_of(proxy)
        return pid not in (0, was) and all(f"pid={pid}," in sh(f"ss -H{how}np") for how in ("lt", "lu"))
    until(there, True, 20)


def renew(*proxies):
    before = {p: pid_of(p) for p in proxies}
    for p in before:
        sh(f"pkill -f '^{p} '" if p.startswith("bpfroute-") else f"systemctl restart {p}")
    for p, was in before.items():
        listening(p, was)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def refused_or(who, src, dst, port, out):
    """The built-in client stops with the daemon, and both are back after five
    seconds."""
    for proto, fn in (("tcp", tcp), ("udp", udp)):
        got = at(src, fn, dst, port)
        check(f"{who} {proto} {dst}:{port} fails, or -> {out} once the client is back", got.startswith("ERR") or got == "closed" or via(got, out, dst, port), got)


def daemon():
    return int(sh(f"systemctl show -P MainPID {rig.daemon}"))


def monitors():
    """PIDs of the monitor: one or none."""
    return children_of("monitor")


def relay():
    """PID of the DNS relay, or 0"""
    return int(next(iter(children_of("dns")), 0))


CAPS = {"SETGID": 6, "SETUID": 7, "NET_BIND_SERVICE": 10, "NET_ADMIN": 12, "NET_RAW": 13, "PERFMON": 38, "BPF": 39}


def status(pid):
    """/proc/PID/status, and the names in each set of capabilities"""
    got = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
    may = {k: {n for n, bit in CAPS.items() if int(got[k], 16) >> bit & 1} | ({"others"} if int(got[k], 16) & ~sum(1 << b for b in CAPS.values()) else set())
           for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
    return got, may


def children_of(user):
    return sh(f"pgrep -P {daemon()} -u bpfroute-{user} -f '^/usr/bin/{rig.daemon}'").split()


def leave(sig="TERM"):
    """Stop the daemon as in a restart, but delay the start by an hour. The
    programs stay attached."""
    drop = f"/run/systemd/system/{rig.daemon}.service.d"
    sh(f"mkdir -p {drop}; printf '[Service]\\nRestartSec=1h\\n' > {drop}/away.conf; systemctl daemon-reload;"
       f"systemctl kill --kill-whom=main -s {sig} {rig.daemon}")
    return wait_for(lambda: (lambda s: s if s == "auto-restart" else "ERR " + s)(sh(f"systemctl show -P SubState {rig.daemon}")))


def soon():
    """After leave(): let systemd restart the daemon after the normal delay."""
    sh(f"rm -f /run/systemd/system/{rig.daemon}.service.d/away.conf; systemctl daemon-reload")


def back():
    """Start the daemon after leave()."""
    soon(); start()


def start(how="start"):
    """Start the daemon and wait for the monitor page and the Shadowsocks
    processes in its configuration. Returns whether it is ready."""
    if subprocess.run(["systemctl", how, rig.daemon], capture_output=True).returncode:
        return False
    text = open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read()
    ports = re.findall(r"^\s*monitor\s*\{[^}]*?\bport\s*=\s*(\d+)$", text, re.M)
    both = [p for block in re.findall(r"\{([^{}]*type\s*=\s*shadowsocks\b[^{}]*)\}", text) for p in re.findall(r"^\s*port\s*=\s*(\d+)$", block, re.M)]
    until(lambda: {("tcp", p) for p in ports + both} | {("udp", p) for p in both} <= heard_in(), True, 30)
    rig.relay = find_relay()
    return True


def restart():
    return start("restart")


def arrived(enough):
    """Return the requests logged by the world since the mark, once `enough`
    holds or after five seconds."""
    until(lambda: bool(enough(rig.world.new())), True, 5)
    return rig.world.new()


def heard_in(ns=None):
    """The listening ports."""
    return {(l.split()[0], l.split()[4].rsplit(":", 1)[1]) for l in sh(f"ip netns exec {ns} ss -Hltun" if ns else "ss -Hltun").splitlines()}


def known():
    """The local addresses known to the programs."""
    return {socket.inet_ntop(socket.AF_INET6, bytes(int(b, 16) for b in e["key"]))
            for e in json.loads(sh("bpftool -j map dump name local_addrs") or "[]")}


def served(dev):
    """Whether the daemon has attached its programs to this interface."""
    return "tcx/" in sh(f"bpftool net show dev {dev}")


def stop():
    sh(f"systemctl stop {rig.daemon}")
    return sh(f"systemctl show -P ActiveState {rig.daemon}")


def find_relay():
    return int(sh("ss -Hlun -p | sed -n '/bpfroute/s/.*:\\([0-9]*\\) .*:\\*.*/\\1/p' | head -1") or 0)


def gateways():
    """Current addresses of this host on the LAN interfaces. networkd may
    assign another network to the bridge."""
    return {ns: {4: sh(f"ip -4 -o addr show {dev} | awk '$4 ~ /^192/ {{print $4}}' | cut -d/ -f1"),
                 6: sh(f"ip -6 -o addr show {dev} scope global | awk '{{print $4}}' | cut -d/ -f1 | head -1")}
            for ns, dev in (("c1", "vz-nspawn"), ("c2", "vz-nspawn"), ("g", "wlan0"))}


def reconfigured(change):
    """Apply a change to the configuration and return the previous one."""
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read()
    open(path, "w").write(change(kept) if callable(change) else change)
    restart()
    return kept


def lookup(qname):
    """Resolve a name through the C library."""
    try:
        return " ".join(sorted({a[4][0] for a in socket.getaddrinfo(qname, 80, type=socket.SOCK_STREAM)}))
    except OSError as e:
        return f"ERR {e}"


def unix_connect(path, tail=b""):
    """connect() to a Unix socket. tail is the part of the address length after
    the path."""
    s = socket.socket(socket.AF_UNIX)
    raw = struct.pack("H", socket.AF_UNIX) + path.encode() + tail
    if ctypes.CDLL(None, use_errno=True).connect(s.fileno(), raw, len(raw)):
        return "ERR " + errno.errorcode[ctypes.get_errno()]
    return "connected"


def asked(qname):
    time.sleep(0.3)
    return [e for e in rig.dnslog.new() if e["name"] == qname.lower()]


def named_by(src_name, src, suffix, resolvers, out, answer):
    """getaddrinfo() for a new name is resolved by one of `resolvers` through
    `out`."""
    qname = unique(suffix)
    got = at(src, lookup, qname)
    seen = asked(qname)
    ok = bool(seen) and all(e["resolver"] in resolvers and e["src"] == EXIT[out][ver(e["resolver"])] for e in seen) and answer in got
    where = ", ".join(sorted({f"{e['resolver']} from {e['src']}" for e in seen})) or "no resolver saw it"
    check(f"{src_name} getaddrinfo {suffix} -> {out}", ok, f"{got} | {where}")
    return qname


# ---- sources

NOT_ROOT = "setpriv --reuid=b --regid=b --clear-groups"
HOST_DEFAULT = (None, None)
HOST_DIRECT = (None, "tproxy-direct")
HOST_HK = (None, "tproxy-hk")
HOST_PROTON = (None, "tproxy-proton")
C1 = ("c1", None)       # container, same rules as the host
C2 = ("c2", None)       # container pinned to proton
# These connections survive a restart of the daemon. With OWN=1 the clients of
# main and hk do not.
STAYS, STAYS_HOST, STAYS_LAN = ("proton", HOST_PROTON, C2) if OWN else ("main", HOST_DEFAULT, C1)
G = ("g", None)         # hotspot device
PHONE = ("p", None)     # a host on the internet, whose sslocal tunnels (127.0.0.1:70xx) use the ssserver of this host


def bridge():
    """The link-local address of this host used as gateway by the containers.
    """
    return sh("ip -6 -o addr show vz-nspawn scope link | awk '{print $4}' | cut -d/ -f1")


def readdress():
    """Renew the addresses of the containers after networkd has chosen a new
    network for the bridge. Also removes routes through its previous link-local
    address, which would remain for half an hour."""
    router = bridge()
    for c in ("c1", "c2"):
        for old in re.findall(r"via (\S+)", sh(f"ip -n {c} -6 route show default")):
            if router and old != router:
                sh(f"ip -n {c} -6 route del default via {old} dev host0")
    r = subprocess.run("ip -4 -o addr show vz-nspawn | awk '$4 ~ /^192/ {print $4}' | cut -d/ -f1",
                       shell=True, capture_output=True, text=True).stdout.split()
    if not r:
        return
    for c, n in (("c1", 10), ("c2", 20)):
        subprocess.run(f"ip -n {c} -4 addr flush dev host0 scope global; "
                       f"ip -n {c} addr add {r[0].rsplit('.', 1)[0]}.{n}/24 dev host0; "
                       f"ip -n {c} route replace default via {r[0]}", shell=True, capture_output=True)


def wait_for(fn, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        got = fn()
        if not got.startswith("ERR") and got != "closed":
            return got
        time.sleep(0.5)
    return got


def until(fn, want, seconds):
    """Poll until fn returns want. A timeout is a failure, regardless of how
    the result is used."""
    end = time.time() + seconds
    while (got := fn()) != want and time.time() < end:
        time.sleep(0.05)
    if got != want:
        by = sys._getframe(1)
        while by.f_back and by.f_code.co_filename == __file__:
            by = by.f_back
        check(f"timeout after {seconds} s, {os.path.basename(by.f_code.co_filename)}:{by.f_lineno}", False, got)
    return got


# As in the kernel selftests, a slow machine runs all tests but ignores time
# limits.
SLOW = os.environ.get("KSFT_MACHINE_SLOW") == "yes"


def in_time(what, took, most, least=0):
    late = took > most
    if late and SLOW:
        print(f"#   too late, ignored on a slow machine: {what}", flush=True)
    check(what, took >= least and (SLOW or not late), f"{took:.2f} s, limit {most} s")


# The relay waits 5 seconds for a resolver. Its clock has a resolution of one
# second, and it checks once a second.
WAITS = 5 + 1 + 1


def within(what, most, fn, want, since=None):
    """Check that fn returns want within `most` seconds from now or from since.
    """
    since, wrong = since or time.time(), 0
    while (at_ := time.time()) and (got := fn()) != want and wrong < most + 15:
        wrong = at_ - since; time.sleep(0.05)
    if got == want:
        in_time(what, wrong, most)
    else:
        check(what, False, got)


def longest_without(fn, want, seconds):
    """The longest period within the given time in which fn did not return
    want. None if it does not in the end."""
    end, gone, longest = time.time() + seconds, None, 0
    while (at_ := time.time()) < end:
        if (got := fn()) == want:
            gone = None
        else:
            gone = gone or at_; longest = max(longest, at_ - gone)
        time.sleep(0.02)
    return longest if got == want else None


def noted(table, port=7):
    """The number of entries for flows to this port."""
    entries = [e["formatted"] for e in json.loads(sh(f"bpftool -j map dump name {table}") or "[]")]
    return sum(socket.ntohs(e["key"]["dport"]) == port for e in entries)


def probe(dst, port):
    """Connect from a program whose file name is probe-proc."""
    code = f"import socket; s = socket.create_connection(('{dst}', {port}), {T}); print(s.recv(300).decode())"
    r = subprocess.run([f"{RUN}/probe-proc", "-c", code], capture_output=True, text=True)
    return r.stdout.strip() or "ERR " + (r.stderr.strip().splitlines() or ["closed"])[-1]


def rules():
    return sh("ip -d rule show prio 900; ip -d -6 rule show prio 900; ip route show table 100 dev lo; ip -6 route show table 100 dev lo")


def local_routes():
    """The other interfaces in the table of the proxies, with the source address
    of IPv4 routes"""
    return {(v, r["dev"], r.get("prefsrc")) for v in (4, 6) for r in json.loads(sh(f"ip -j -{v} route show table 100")) if r["dev"] != "lo"}


def local_routes_due():
    """The same according to the addresses"""
    first = {(4 if a["family"] == "inet" else 6, l["ifname"]): a["local"] for l in json.loads(sh("ip -j addr")) if "UP" in l["flags"] and l["ifname"] != "lo"
             for a in reversed(l["addr_info"]) if a["scope"] != "link"}
    return {(v, dev, ip if v == 4 else None) for (v, dev), ip in first.items()}


def cgroups_known():
    ids = [int.from_bytes(bytes(int(b, 16) for b in e["key"]), "little")
           for e in json.loads(sh("bpftool -j map dump name by_cgroup") or "[]")]
    return sorted(sh(f"find /sys/fs/cgroup -type d -inum {i}") or str(i) for i in ids)


def started(cmd):
    """output of a probe started by a command"""
    return sh(cmd)


def awaited(path):
    for _ in range(300):
        if os.path.exists(path) and os.path.getsize(path):
            return open(path).read()
        time.sleep(0.1)
    return "nothing"
