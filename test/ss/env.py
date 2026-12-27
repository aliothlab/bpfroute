# SPDX-License-Identifier: GPL-2.0-or-later
"""Five machines out of network namespaces, in a throwaway virtual machine:

	device -- home -- isp -- out
	           |
	          lan

A device uses the server at home. What lan sends through home is handed to the
clients there, by nftables in place of bpfroute. out is the internet: targets,
a DNS server and the far server that the clients use. isp only passes packets
on; its link to out can be made narrower."""
import os, socket, subprocess, threading, time, struct, contextlib, signal, atexit

NAMES = "home", "device", "lan", "isp", "out"
HOME4, HOME6, DEV4, DEV6 = "10.9.0.2", "fd09::2", "10.9.0.1", "fd09::1"
T4, T6, FAR, FAR6 = "203.0.113.1", "2001:db8:2::1", "198.51.100.1", "2001:db8:2::3"
# where the far server can be besides
ELSEWHERE = "203.0.113.9"
FARS, FARS6, FAR_INSIDE = ("198.51.100.2", "198.51.100.3"), ("2001:db8:2::4", "2001:db8:2::5"), "10.77.0.1"
DNS = "203.0.113.53"
MORE_DNS = "203.0.113.54", "203.0.113.55", "2001:db8:2::53"
RUN = "/run/ss-test"
_ns = {}


def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True).stdout


@contextlib.contextmanager
def inside(name):
    """For this thread."""
    os.setns(_ns[name], os.CLONE_NEWNET)
    try:
        yield
    finally:
        os.setns(_ns[None], os.CLONE_NEWNET)


def up():
    os.makedirs(RUN, exist_ok=True)
    for n in NAMES:
        sh(f"ip netns del {n}", check=False)
        sh(f"ip netns add {n}; ip -n {n} link set lo up; mkdir -p /etc/netns/{n}; echo nameserver {DNS} > /etc/netns/{n}/resolv.conf")
    def wire(a, a4, a6, b, b4, b6):
        sh(f"""set -e
        ip -n {a} link add {b} type veth peer name {a} netns {b}
        ip -n {a} link set {b} up; ip -n {b} link set {a} up
        ip -n {a} addr add {a4}/24 dev {b}; ip -n {b} addr add {b4}/24 dev {a}
        ip -n {a} addr add {a6}/64 dev {b} nodad; ip -n {b} addr add {b6}/64 dev {a} nodad""")
    wire("device", DEV4, DEV6, "home", HOME4, HOME6)
    wire("home", "192.0.2.2", "2001:db8:1::2", "isp", "192.0.2.1", "2001:db8:1::1")
    wire("isp", "100.64.0.2", "2001:db8:3::2", "out", "100.64.0.1", "2001:db8:3::1")
    wire("lan", "10.8.0.1", "fd08::1", "home", "10.8.0.2", "fd08::2")
    sh(f"""set -e
    ip -n device addr add 10.9.0.3/24 dev home
    for a in {T4} 203.0.113.2 {DNS} {FAR} {" ".join(FARS)} {FAR_INSIDE} {" ".join(MORE_DNS[:2])}; do ip -n out addr add $a/32 dev lo; done
    for a in {T6} 2001:db8:2::2 {FAR6} {" ".join(FARS6)} {MORE_DNS[2]}; do ip -n out addr add $a/128 dev lo; done
    ip -n isp addr add {ELSEWHERE}/32 dev lo
    ip -n home route add default via 192.0.2.1; ip -n home -6 route add default via 2001:db8:1::1
    ip -n lan route add default via 10.8.0.2; ip -n lan -6 route add default via fd08::2
    ip -n isp route add default via 100.64.0.1; ip -n isp -6 route add default via 2001:db8:3::1
    ip -n out route add 192.0.2.0/24 via 100.64.0.2; ip -n out -6 route add 2001:db8:1::/64 via 2001:db8:3::2
    for n in home isp; do ip netns exec $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done
    ip -n home rule add fwmark 1 lookup 100; ip -n home route add local default dev lo table 100
    ip -n home -6 rule add fwmark 1 lookup 100; ip -n home -6 route add local default dev lo table 100""")
    rules = """table inet t { chain c { type filter hook prerouting priority mangle
      iifname "lan" ip daddr 10.8.0.2 accept
      iifname "lan" ip6 daddr { fd08::2, fe80::/10, ff00::/8 } accept
      iifname "lan" ip daddr 203.0.113.2 meta l4proto { tcp, udp } mark set 1 tproxy ip to :34685 accept
      iifname "lan" meta l4proto { tcp, udp } mark set 1 tproxy to :34684 accept
      }
    }
    """
    subprocess.run("ip netns exec home nft -f -", shell=True, input=rules, text=True, check=True)
    _ns[None] = os.open("/proc/self/ns/net", os.O_RDONLY)
    for n in NAMES:
        _ns[n] = os.open(f"/run/netns/{n}", os.O_RDONLY)


def narrow(mtu):
    """Of the link between isp and out."""
    sh(f"""ip -n isp link set out mtu {mtu}; ip -n out link set isp mtu {mtu}
    for n in home out; do ip -n $n route flush cache; ip -n $n -6 route flush cache; done""")


def unredirect():
    """Takes back what hands the traffic of lan to the clients."""
    sh("""ip netns exec home nft flush ruleset
    ip -n home rule del fwmark 1; ip -n home route flush table 100
    ip -n home -6 rule del fwmark 1; ip -n home -6 route flush table 100""")


_procs = []


def start(ns, *argv, log, wait=None, prefix=(), pass_fds=()):
    """wait: ports that listen once it is up."""
    f = open(f"{RUN}/{log}.log", "w")
    p = subprocess.Popen(["ip", "netns", "exec", ns, *prefix, *argv], stdout=f, stderr=f, pass_fds=pass_fds)
    _procs.append(p)
    p.log, p.born = f"{RUN}/{log}.log", time.time()
    for port in wait or ():
        for _ in range(200):
            if p.poll() is not None:
                raise RuntimeError(f"{argv[0]}: " + open(p.log).read())
            if f":{port} " in sh(f"ip netns exec {ns} ss -Hltn"):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError(f"{argv[0]} does not listen on {port}")
    return p


def stop(p, sig=signal.SIGTERM):
    p.send_signal(sig)
    p.wait()
    _procs.remove(p)


@atexit.register
def _end():
    for p in _procs:
        p.kill()


def tcp(ns, to, timeout=10, bind=None):
    with inside(ns):
        s = socket.socket(socket.AF_INET6 if ":" in to[0] else socket.AF_INET)
    s.settimeout(timeout)
    if bind:
        s.bind((bind, 0))
    s.connect(to)
    return s


def udp(ns, v6=False, timeout=5, bind=None):
    with inside(ns):
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    if bind:
        s.bind(bind)
    return s


def serve(ns, addr, on_conn, backlog=512):
    """A TCP server, on_conn(sock) in a thread of its own for each."""
    with inside(ns):
        l = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET)
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(addr)
    l.listen(backlog)

    def one(s):
        try:
            on_conn(s)
        except OSError:
            pass
        finally:
            s.close()

    def loop():
        while True:
            try:
                s, _ = l.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(s,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return l


def serve_udp(ns, addr, on_packet, stamped=False):
    """stamped: on_packet is told when the packet came too. The kernel knows that, not
    a thread that has to wait for its turn."""
    with inside(ns):
        s = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)
    if stamped:
        s.setsockopt(socket.SOL_SOCKET, 35, 1)      # SO_TIMESTAMPNS
    s.bind(addr)

    def loop():
        while True:
            try:
                p, more, _, who = s.recvmsg(70000, 64)
                on_packet(s, p, who, *(sec + ns / 1e9 for sec, ns in [struct.unpack("ll", d) for _, _, d in more]))
            except ConnectionError:
                pass
            except OSError as e:
                if s.fileno() < 0:
                    return
    threading.Thread(target=loop, daemon=True).start()
    return s


class Names:
    """A DNS server. names: name -> list of addresses, or a word that says how
    it misbehaves, or both. ttls: what is not 60 seconds."""
    def __init__(self, ns, addr):
        self.names, self.ttls, self.asked, self.sources, self.when = {}, {}, [], [], []
        self.s = serve_udp(ns, addr, self.one, stamped=True)

    def times(self, name, kind=1):
        """When it was asked for that."""
        return [t for t, a in zip(self.when, self.asked) if a == (name, kind)]

    def one(self, s, q, who, when):
        at, labels = 12, []
        while q[at]:
            labels.append(q[at + 1:at + 1 + q[at]].decode())
            at += 1 + q[at]
        name, kind = ".".join(labels).lower(), struct.unpack(">H", q[at + 1:at + 3])[0]
        question = q[12:at + 5]
        self.when.append(when)
        self.sources.append(who)
        self.asked.append((name, kind))
        got, truth = self.names.get(name), [T4, T6]
        if isinstance(got, tuple):
            got, truth = got
        if got == "silent" or got == f"silent {kind}":
            return
        if isinstance(got, str) and got.startswith("late "):
            _, after, *got = got.split()
            threading.Timer(float(after), lambda: s.sendto(self.reply(q, question, got, kind, 60), who)).start()
            return
        if got == "forged":
            # another id, another question, not an answer, noise, then the truth
            good = [a for a in truth if ":" not in a]
            bad = self.reply(q, question, ["203.0.113.2"] if kind == 1 else [], kind, 60)
            s.sendto(bytes([bad[0] ^ 1]) + bad[1:], who)
            s.sendto(bad[:12] + bytes([bad[12]]) + b"\x01" + bad[14:], who)
            s.sendto(bad[:2] + bytes([bad[2] & 0x7f]) + bad[3:], who)
            s.sendto(os.urandom(40), who)
            s.sendto(b"", who)
            got = good
        if got in (None, "nothing", "failure"):
            s.sendto(q[:2] + {None: b"\x81\x83", "nothing": b"\x81\x80", "failure": b"\x81\x82"}[got] + q[4:6] + b"\0\0\0\0\0\0" + question, who)
            return
        if isinstance(got, str) and got.startswith("silent"):
            got = truth
        s.sendto(self.reply(q, question, got, kind, self.ttls.get(name, 60)), who)

    @staticmethod
    def reply(q, question, addrs, kind, ttl):
        out, n = b"", 0
        for a in addrs:
            v6 = ":" in a
            if (kind == 28) == v6:
                r = socket.inet_pton(socket.AF_INET6 if v6 else socket.AF_INET, a)
                out += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, ttl, len(r)) + r
                n += 1
        return q[:2] + b"\x81\x80" + q[4:6] + struct.pack(">H", n) + b"\0\0\0\0" + question + out
