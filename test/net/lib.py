"""What the tests are written with: clients that run as a source, judges of what
comes back, and the record of what the outside world saw.
"""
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
CN_LONG = {4: "5.154.155.54"}       # inside a /31 of the CN list
CN_NEXT = {4: "5.154.155.1"}        # same /24, not in the list
VPS = {4: "45.76.1.2", 6: "2001:19f0:1::2"}
PRIVATE = {4: "10.99.0.1", 6: "fd99::1"}
SITE = {4: "151.101.1.140", 6: "2a04:4e42::140"}        # *.example.com
LEARNED = {4: "151.101.65.140", 6: "2a04:4e42:200::140"}  # *.reddit.com, *.shared.example.com
LATER = {4: "151.101.129.140", 6: "2a04:4e42:400::140"}   # x.reddit.com, resolved mid-test
PUBLIC_DNS = ("1.1.1.1", "1.0.0.1")
NETWORK_DNS = "114.114.114.114"
PROTON_DNS = {4: "10.2.0.1", 6: "2a07:b944::2:1"}
CF_DNS = {4: "1.1.1.1", 6: "2606:4700:4700::1111"}


def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET
def ver(a): return 6 if ":" in a else 4
def place(a, port):
    """The address as the socket calls take it; fe80::1%eth0 is one on that link."""
    a, _, dev = a.partition("%")
    return (a, port, 0, socket.if_nametoindex(dev)) if dev else (a, port)
def name(e): return "timeout" if isinstance(e, TimeoutError) else errno.errorcode.get(e.errno, repr(e))


# ---- what a client does (runs in a forked child, inside the source's netns and group)

def tcp(dst, port, hello=b""):
    s = socket.socket(fam(dst)); s.settimeout(T)
    try:
        s.connect(place(dst, port)); s.sendall(hello); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def touch(dst, port):
    """A connection that is made and closed."""
    socket.create_connection((dst, port), T).close()
    return "touched"


def burst(dst, port, n):
    """n connections begun and dropped at once."""
    for _ in range(n):
        s = socket.socket(fam(dst)); s.setblocking(False); s.connect_ex((dst, port)); s.close()
    return "done"


def late_tcp(dst, port, seconds, w):
    """A connection that keeps trying for a while, whatever happens to the rules meanwhile."""
    s = socket.socket(fam(dst)); s.settimeout(seconds); os.write(w, b"-")
    try:
        s.connect((dst, port)); os.write(w, (s.recv(300).decode() or "closed").encode())
    except OSError as e:
        os.write(w, ("ERR " + name(e)).encode())


def tcp_other(dst, port, family, protocol):
    """A v4 destination through an AF_INET6 socket, or an MPTCP socket."""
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
    """n sockets, each with a port of its own, that send one datagram and are gone."""
    for i in range(n):
        with socket.socket(fam(dst), socket.SOCK_DGRAM) as s:
            s.bind(("", 20000 + i)); s.sendto(b"q", (dst, port))
        time.sleep(0.002)
    return "done"


def serve(port, address="::"):
    """On this host: answers "pong" on TCP and UDP, on every address or on one."""
    t, u = socket.socket(fam(address)), socket.socket(fam(address), socket.SOCK_DGRAM)
    for s in (t, u):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((address, port))
    t.listen(16)
    while True:
        for s in select.select([t, u], [], [])[0]:
            if s is t:
                c, _ = t.accept(); c.sendall(b"pong"); c.close()
            else:
                _, peer = u.recvfrom(100); u.sendto(b"pong", peer)


def bound_to(dev, proto, dst, port):
    """A socket bound to a device before it connects."""
    s = socket.socket(fam(dst), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
        s.connect((dst, port)); s.send(b"q"); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


def bound_from(local, proto, dst, port):
    """A socket bound to a local address and port before it connects; closed with a reset, so the port is free again."""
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
    """Somebody who is not root binds a port, on a loopback address if no other is named."""
    os.setgroups([]); os.setgid(65534); os.setuid(65534)
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM, 262 if proto == "mptcp" else 0)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port)); return "bound"
    except OSError as e:
        return "ERR " + name(e)


def with_egid(group, fn, *args):
    """Only the effective group is changed, as a setgid program would have it."""
    os.setegid(grp.getgrnam(group).gr_gid)
    return fn(*args)


def spoofed_udp(src, sport, dst, dport):
    """One UDP datagram that claims to come from somebody else."""
    payload = b"q"
    udp_len = 8 + len(payload)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 1, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        s.sendto(ip + struct.pack("!HHHH", sport, dport, udp_len, 0) + payload, (dst, 0)); return "sent"
    except OSError as e:
        return "ERR " + name(e)


def squat(port, seconds, out_w):
    """Somebody who is not the proxy listens on the proxy's port."""
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("::", port)); s.listen(8); s.settimeout(seconds); os.write(out_w, b"L")
        c, peer = s.accept(); os.write(out_w, f"GOT {peer[0]}".encode())
    except OSError as e:
        os.write(out_w, b"nothing " + name(e).encode())


def accepted_then(dst, port):
    """A socket that came out of accept(), taken apart and connected again."""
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
    """Without any privilege: a socket bound to somebody else's address and connected to the one who talks to it."""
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
    """A UDP socket that is there before anything arrives for it, and speaks later."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    s.bind(("", port)); os.write(out_w, b"B"); time.sleep(wait)
    try:
        s.sendto(b"q", (dst, dport)); os.write(out_w, s.recv(300))
    except OSError as e:
        os.write(out_w, b"ERR " + name(e).encode())


def forked(src, fn, *args):
    """fn(*args, write end of a pipe) as src in a child; the read end, once the child wrote its first byte."""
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


# the programs that this one attaches
OURS = {"connect4", "connect6", "sendmsg4", "sendmsg6", "recvmsg4", "recvmsg6", "getpeername4", "getpeername6", "getsockname4",
        "getsockname6", "post_bind4", "post_bind6", "sock_create", "sock_release", "tcp_sockops", "host_egress", "host_ingress",
        "uplink_egress", "lan_ingress", "lan_egress", "proxy_sk_lookup", "cgroup_mkdir", "cgroup_rmdir", "unix_connect", "not_ready"}


def verdict(program, packet):
    """What a program says to one packet leaving through eth0: 1 lets it pass."""
    frame = bytes(12) + (b"\x08\x00" if packet[0] >> 4 == 4 else b"\x86\xdd") + packet
    ctx = bytearray(192); struct.pack_into("I", ctx, 40, socket.if_nametoindex("eth0"))
    open("/run/verdict.pkt", "wb").write(frame); open("/run/verdict.ctx", "wb").write(ctx)
    out = sh(f"bpftool -j prog run name {program} data_in /run/verdict.pkt ctx_in /run/verdict.ctx")
    return json.loads(out or "{}").get("retval", out)


def while_shut():
    """(what, an IP packet of this host, whether it may leave) while nothing but not_ready is attached."""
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
        yield f"{name} tcp syn+ack to a caller", wrap(n_tcp, tcp_(0x12)), 1
        yield f"{name} tcp ack on a connection it answered", wrap(n_tcp, tcp_(0x10)), 1
        yield f"{name} udp to a resolver", wrap(n_udp, udp_(53)), 0
        yield f"{name} udp to port 443", wrap(n_udp, udp_(443)), 0
        yield f"{name} gre", wrap(47, bytes(8)), 0
    yield "ipv4 dhcp", v4(17, udp_(67, 68)), 1
    yield "ipv4 udp to port 67 from any other port", v4(17, udp_(67)), 0
    yield "ipv4 ping", v4(1, icmp), 1
    yield "ipv4 the rest of a fragmented udp datagram", v4(17, b"q" * 8, frag=185), 0
    yield "ipv6 dhcp", v6(17, udp_(547, 546)), 1
    yield "ipv6 udp to port 547 from any other port", v6(17, udp_(547)), 0
    yield "ipv6 neighbour solicitation", v6(58, nd), 1
    yield "ipv6 multicast listener report", v6(0, mld), 1
    yield "ipv6 udp behind a hop-by-hop header", v6(0, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + udp_(443)), 0
    yield "ipv6 udp behind a fragment header", v6(44, bytes([17, 0, 0, 0, 0, 0, 0, 1]) + udp_(443)), 0


def dns_big(server, qname):
    """An answer larger than one packet, asked for with EDNS: how many addresses came, or that it was cut short."""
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
    """Sends to the group on dev; what another socket of the same host hears."""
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
    """a source of this host in a cgroup of its own, as a unit has one"""
    path = f"/sys/fs/cgroup/asks-{name}"
    os.makedirs(path, exist_ok=True)
    return (None, path)


class Process:
    """One process that runs what it is given, one call after another, as at() does each in a process of its own."""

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
    """Run fn(*args) as source src = (netns, group or cgroup) and return what it returned."""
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
    """One TCP connection or one connected UDP socket to port 7, kept open in a child."""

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


# ---- what a LAN host gets back for a packet that is rejected

def tx_checksum(dev, on):
    """Whether the interface leaves the transport checksum for the device to finish (ETHTOOL_STXCSUM)."""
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
    """(header length, protocol, source, destination, packet) of an Ethernet frame."""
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
    """What crosses the interface for a while: (frame, outgoing, its transport checksum is left to the device)."""
    out = []; end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and select.select([p], [], [], left)[0]:
        data, anc, _, addr = p.recvmsg(65535, 64)
        out.append((data, addr[2] == 4, bool(anc and struct.unpack_from("I", anc[0][2])[0] & 8)))
    return out


def ip_faults(frame, sent, src, n):
    """What is wrong in the IP and Ethernet headers of an answer of n bytes from src to who sent."""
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
    """An answer to the TCP segment sent, as RFC 9293 3.10.7.1 has it."""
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
    """A port unreachable for one of the packets sent: from the gateway, quoting as much as RFC 1812 and RFC 4443 allow."""
    hl, proto, src, dst, pkt = l3(frame); icmp = pkt[hl:]; quote = icmp[8:]
    v6 = hl == 40; cap = 1232 if v6 else 548
    sent = next((f for f in sents if l3(f)[4][:cap] == quote), None)
    if not sent:
        return f"unreachable BAD quote of {len(quote)} is none of what was sent"
    bad = ip_faults(frame, sent, socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, gw), hl + 8 + len(quote))
    if icmp[:2] != (b"\x01\x04" if v6 else b"\x03\x03") or icmp[4:8] != bytes(4): bad.append(f"icmp={icmp[:8].hex()}")
    if pending or csum((pseudo(src, dst, 58, len(icmp)) if v6 else b"") + icmp) != 0xffff: bad.append("sum")
    return f"unreachable quote={len(quote)}" + (" BAD " + " ".join(bad) if bad else "")


def answers(seen, dst, gw):
    """Each answer to what went out to dst, judged."""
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
    """A TCP segment that belongs to no connection, sent as it is."""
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
    """One datagram, then the same frame once more a second later, then once more to every station on the link."""
    p = watch(dev); s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.sendto(b"q", (dst, port))
    seen = frames(p); d = socket.inet_pton(fam(dst), dst)
    sent = next(f for f, out, _ in seen if out and l3(f)[3] == d)
    got = [answers(seen, dst, gw)]
    out = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); out.bind((dev, 0))
    for frame in (sent, b"\xff" * 6 + sent[6:]):
        out.send(frame); got.append(answers(frames(p), dst, gw))
    return " | ".join(got)


# ---- bookkeeping

class Log:
    """what world.py or dns.py has seen: a line of JSON each, written before it answers"""
    def __init__(self, path):
        self.path = path; self.mark()

    def mark(self):
        self.pos = 0; self.pos = len(self.whole())

    def new(self):
        """all since the mark"""
        return [json.loads(l) for l in self.whole().splitlines()]

    def whole(self):
        """without the end of a line that is still being written"""
        with open(self.path, "rb") as f:
            f.seek(self.pos); text = f.read()
        return text[:text.rfind(b"\n") + 1]


LEVEL = {"3": "err", "4": "warning", "5": "notice", "6": "info", "7": "debug"}


class Journal:
    """What the daemon and its children say from now on, (level, text) each; the servers and clients of shadowsocks
    apart, they start beside it. It is read on from the last entry that was read, never from a time."""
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
        """Reads until that is so; whether it is. That it is not is a failure."""
        return until(lambda: bool(enough(self.read())), True, seconds)

    def both(self):
        """all since the last time: what the daemon said, what those of shadowsocks said"""
        got = self.read(), self.proxies; self.lines, self.proxies = [], []
        return got

    def new(self):
        return self.both()[0]


class rig:
    """what the tests run on, filled in by run.py"""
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
    """a TCP connection from a source that stays as it is until it is told: c close, r reset"""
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
    """The case of doc/test-plan.md that the checks from here on belong to."""
    now_testing[0] = name


def check(what, ok, got):
    results.append((now_testing[0], what, bool(ok)))
    if rig.verbose or not ok:
        print(f"#   {'ok  ' if ok else 'FAIL'}  [{now_testing[0]}] {what:<58} {got}", flush=True)


def report(seconds):
    """A line for every case, then the totals; how many cases failed."""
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


def refused(src_name, src, dst, port, protos=("tcp", "udp"), prompt=True):
    """The connection fails and nothing arrives; with prompt, the client is told at once."""
    rig.world.mark()
    for proto in protos:
        got = at(src, tcp if proto == "tcp" else udp, dst, port)
        leaked = [e for e in rig.world.new() if e.get("dst") == f"{dst}:{port}"]
        ok = got.startswith("ERR") and not leaked and not (prompt and got == "ERR timeout")
        check(f"{src_name} {proto} {dst}:{port} {'refused' if prompt else 'blocked'}", ok, got + (" LEAKED" if leaked else ""))


def resolved_by(src_name, src, server, suffix, resolvers, out, proto="udp", answer=None, port=53, qtype=1):
    """A query for a fresh name reaches one of `resolvers`, coming out of `out`."""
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


# With OWN=1, as env.sh had it, bpfroute runs the servers and the clients of main and hk itself.
OWN = bool(os.environ.get("OWN"))
SERVER = "shadowsocks" if OWN else "ssserver"
PROGRAM = "/usr/lib/bpfroute/shadowsocks"
def client_of(out): return "bpfroute-client" if OWN and out != "proton" else f"shadowsocks-rust-local@{out}"
def server_of(which): return "bpfroute-server" if OWN else f"shadowsocks-rust-server@{which}"
def unit_of(proxy): return ("bpfroute" if proxy.startswith("bpfroute-") else proxy) + ".service"


def pid_of(proxy):
    """The process of a proxy, 0 if there is none. The helper of a client is younger."""
    if proxy.startswith("bpfroute-"):
        return int(sh(f"pgrep -o -f '^{proxy} '") or 0)
    return int(sh(f"systemctl show -P MainPID {proxy}"))


def away(proxy):
    """It ends and does not come back: the one of bpfroute, because it cannot be run."""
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
    """Until it runs, as another process than it was, and listens."""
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
    """While the daemon is away its own client is too; five seconds later both are back."""
    for proto, fn in (("tcp", tcp), ("udp", udp)):
        got = at(src, fn, dst, port)
        check(f"{who} {proto} {dst}:{port} fails, or -> {out} once that is back", got.startswith("ERR") or got == "closed" or via(got, out, dst, port), got)


def monitors():
    """The processes of the monitor: one, or none."""
    return sh(f"pgrep -P $(systemctl show -P MainPID {rig.daemon}) -f '^/usr/bin/{rig.daemon}'").split()


def leave(sig="TERM"):
    """The daemon goes, as in a restart, and is not back for an hour: what it attached stays."""
    drop = f"/run/systemd/system/{rig.daemon}.service.d"
    sh(f"mkdir -p {drop}; printf '[Service]\\nRestartSec=1h\\n' > {drop}/away.conf; systemctl daemon-reload;"
       f"systemctl kill --kill-whom=main -s {sig} {rig.daemon}")
    return wait_for(lambda: (lambda s: s if s == "auto-restart" else "ERR " + s)(sh(f"systemctl show -P SubState {rig.daemon}")))


def soon():
    """After leave(): systemd starts the daemon by itself when it always does."""
    sh(f"rm -f /run/systemd/system/{rig.daemon}.service.d/away.conf; systemctl daemon-reload")


def back():
    """The daemon again after leave()."""
    soon(); start()


def start(how="start"):
    """The daemon, and once it is ready what it starts after that: the page, the servers and the clients that its
    configuration has. Whether it is ready."""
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
    """What the world has seen since the mark, once that is enough, or after five seconds."""
    until(lambda: bool(enough(rig.world.new())), True, 5)
    return rig.world.new()


def heard_in(ns=None):
    """The ports that somebody listens on."""
    return {(l.split()[0], l.split()[4].rsplit(":", 1)[1]) for l in sh(f"ip netns exec {ns} ss -Hltun" if ns else "ss -Hltun").splitlines()}


def known():
    """The addresses that the programs take for this host's."""
    return {socket.inet_ntop(socket.AF_INET6, bytes(int(b, 16) for b in e["key"]))
            for e in json.loads(sh("bpftool -j map dump name local_addrs") or "[]")}


def served(dev):
    """Whether the daemon has seen this interface and attached its programs."""
    return "tcx/" in sh(f"bpftool net show dev {dev}")


def stop():
    sh(f"systemctl stop {rig.daemon}")
    return sh(f"systemctl show -P ActiveState {rig.daemon}")


def find_relay():
    return int(sh("ss -Hlun -p | sed -n '/bpfroute/s/.*:\\([0-9]*\\) .*:\\*.*/\\1/p' | head -1") or 0)


def gateways():
    """This host's addresses on the interfaces in lan, as they are now: networkd may give the bridge another."""
    return {ns: {4: sh(f"ip -4 -o addr show {dev} | awk '$4 ~ /^192/ {{print $4}}' | cut -d/ -f1"),
                 6: sh(f"ip -6 -o addr show {dev} scope global | awk '{{print $4}}' | cut -d/ -f1 | head -1")}
            for ns, dev in (("c1", "vz-nspawn"), ("c2", "vz-nspawn"), ("g", "wlan0"))}


def reconfigured(change):
    """The configuration with its text changed, loaded; what it was before."""
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read()
    open(path, "w").write(change(kept) if callable(change) else change)
    restart()
    return kept


def lookup(qname):
    """The addresses of a name as a program gets them from the C library."""
    try:
        return " ".join(sorted({a[4][0] for a in socket.getaddrinfo(qname, 80, type=socket.SOCK_STREAM)}))
    except OSError as e:
        return f"ERR {e}"


def unix_connect(path, tail=b""):
    """connect() to a socket in the file system; tail: what the address counts after the path."""
    s = socket.socket(socket.AF_UNIX)
    raw = struct.pack("H", socket.AF_UNIX) + path.encode() + tail
    if ctypes.CDLL(None, use_errno=True).connect(s.fileno(), raw, len(raw)):
        return "ERR " + errno.errorcode[ctypes.get_errno()]
    return "connected"


def asked(qname):
    time.sleep(0.3)
    return [e for e in rig.dnslog.new() if e["name"] == qname.lower()]


def named_by(src_name, src, suffix, resolvers, out, answer):
    """getaddrinfo() for a fresh name is answered by one of `resolvers`, asked from `out`."""
    qname = unique(suffix)
    got = at(src, lookup, qname)
    seen = asked(qname)
    ok = bool(seen) and all(e["resolver"] in resolvers and e["src"] == EXIT[out][ver(e["resolver"])] for e in seen) and answer in got
    where = ", ".join(sorted({f"{e['resolver']} from {e['src']}" for e in seen})) or "no resolver saw it"
    check(f"{src_name} getaddrinfo {suffix} -> {out}", ok, f"{got} | {where}")
    return qname


# ---- the sources

NOT_ROOT = "setpriv --reuid=b --regid=b --clear-groups"
HOST_DEFAULT = (None, None)
HOST_DIRECT = (None, "tproxy-direct")
HOST_HK = (None, "tproxy-hk")
HOST_PROTON = (None, "tproxy-proton")
C1 = ("c1", None)       # container, like the host
C2 = ("c2", None)       # container pinned to proton
# What goes on while the daemon is started again: with OWN=1 the clients of main and hk end with it.
STAYS, STAYS_HOST, STAYS_LAN = ("proton", HOST_PROTON, C2) if OWN else ("main", HOST_DEFAULT, C1)
G = ("g", None)         # hotspot device
PHONE = ("p", None)     # a machine on the internet; its sslocal tunnels (127.0.0.1:70xx) use this host's ssserver


def bridge():
    """The link-local address by which the containers have this host as their router."""
    return sh("ip -6 -o addr show vz-nspawn scope link | awk '{print $4}' | cut -d/ -f1")


def readdress():
    """networkd picks the bridge's network anew: the containers follow it. The bridge may have another link-local
    address too, and what is routed through the last one, until it runs out half an hour later, goes nowhere."""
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
    """What fn returns once it is that, or after this long; that is a failure, whatever becomes of what it returns."""
    end = time.time() + seconds
    while (got := fn()) != want and time.time() < end:
        time.sleep(0.05)
    if got != want:
        by = sys._getframe(1)
        while by.f_back and by.f_code.co_filename == __file__:
            by = by.f_back
        check(f"waited {seconds} s for nothing, {os.path.basename(by.f_code.co_filename)}:{by.f_lineno}", False, got)
    return got


# As for the tests of the kernel: on a machine that says that it is slow everything is done, but nothing is too late.
SLOW = os.environ.get("KSFT_MACHINE_SLOW") == "yes"


def in_time(what, took, most, least=0):
    late = took > most
    if late and SLOW:
        print(f"#   late, on a slow machine: {what}", flush=True)
    check(what, took >= least and (SLOW or not late), f"{took:.2f} s, {most} s at the most")


# For so long the relay waits for a resolver: five seconds, by a clock of whole ones, looked at every second.
WAITS = 5 + 1 + 1


def within(what, most, fn, want, since=None):
    """It becomes so, and no look at it that begins later than this, from now or since then, finds it otherwise."""
    since, wrong = since or time.time(), 0
    while (at_ := time.time()) and (got := fn()) != want and wrong < most + 15:
        wrong = at_ - since; time.sleep(0.05)
    if got == want:
        in_time(what, wrong, most)
    else:
        check(what, False, got)


def longest_without(fn, want, seconds):
    """The longest time on end, of the seconds to come, in which fn did not return that; None if it does not at last."""
    end, gone, longest = time.time() + seconds, None, 0
    while (at_ := time.time()) < end:
        if (got := fn()) == want:
            gone = None
        else:
            gone = gone or at_; longest = max(longest, at_ - gone)
        time.sleep(0.02)
    return longest if got == want else None


def noted(table, port=7):
    """How many entries there are of flows to this port."""
    entries = [e["formatted"] for e in json.loads(sh(f"bpftool -j map dump name {table}") or "[]")]
    return sum(socket.ntohs(e["key"]["dport"] if "dport" in e["key"] else e["value"]["to"]["port"]) == port for e in entries)


def probe(dst, port):
    """A connection made by a program whose file is called probe-proc."""
    code = f"import socket; s = socket.create_connection(('{dst}', {port}), {T}); print(s.recv(300).decode())"
    r = subprocess.run([f"{RUN}/probe-proc", "-c", code], capture_output=True, text=True)
    return r.stdout.strip() or "ERR " + (r.stderr.strip().splitlines() or ["closed"])[-1]


def rules():
    return sh("ip -d rule show prio 900; ip -d -6 rule show prio 900; ip route show table 100; ip -6 route show table 100")


def cgroups_known():
    ids = [int.from_bytes(bytes(int(b, 16) for b in e["key"]), "little")
           for e in json.loads(sh("bpftool -j map dump name by_cgroup") or "[]")]
    return sorted(sh(f"find /sys/fs/cgroup -type d -inum {i}") or str(i) for i in ids)


def started(cmd):
    """what a probe printed that a command started"""
    return sh(cmd)


def awaited(path):
    for _ in range(300):
        if os.path.exists(path) and os.path.getsize(path):
            return open(path).read()
        time.sleep(0.1)
    return "nothing"
