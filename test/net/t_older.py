"""Sockets that were there before the programs: whose they are."""
import multiprocessing

from lib import *
from t_monitor import Stream

MPTCP = 262
FIRST, LAST = 5210, 5349


def listener(port, protocol=0):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM, protocol)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", port)); s.listen(64)
    return s


def datagrams(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", port))
    return s


def connected(dst, port):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T); s.connect((dst, port))
    return s


def said_to(s, dst=None, data=b"q"):
    """What comes back for a datagram: by send() on a connected socket, or by sendto()."""
    try:
        s.sendto(data, dst) if dst else s.send(data)
        return s.recv(300).decode(errors="replace")
    except OSError as e:
        return "ERR " + name(e)


def then_tcp(s, dst, port):
    try:
        s.settimeout(T); s.connect((dst, port)); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR " + name(e)


class Holder:
    """A process that keeps what make() returns, and does with it what it is told."""

    def __init__(self, src, make, *args):
        self.calls, calls = multiprocessing.Pipe(); self.pid = os.fork()
        if self.pid == 0:
            self.calls.close(); enter(*src)
            kept = make(*args)
            calls.send("ready")
            while True:
                try:
                    fn, args = calls.recv()
                except EOFError:
                    os._exit(0)
                try:
                    calls.send(fn(kept, *args))
                except Exception as e:
                    calls.send(f"ERR {e!r}")
        calls.close(); self.calls.recv()

    def run(self, fn, *args):
        self.calls.send((fn, args)); return self.calls.recv()

    def end(self):
        os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0); self.calls.close()


def share(kept, number=None):
    """In a holder: a child that has the same sockets, with this process number if one is asked for."""
    if number:
        open("/proc/sys/kernel/ns_last_pid", "w").write(str(number - 1))
    pid = os.fork()
    if pid == 0:
        signal.pause(); os._exit(0)
    time.sleep(0.05)
    return pid


def drop(kept):
    for s in kept:
        s.close()


def in_flight():
    """A listener and a connected socket that are in no process, only in a message that nobody has read."""
    a, b = socket.socketpair(); t, u = listener(5218), connected(FOREIGN[4], 80)
    socket.send_fds(a, [b"-"], [t.fileno(), u.fileno()]); drop((t, u))
    return a, b


def landed(kept):
    u = socket.socket(fileno=socket.recv_fds(kept[1], 1, 2)[1][1]); u.settimeout(T)
    return said_to(u)


def keep_opening(kept, first, last, pause):
    for port in range(first, last + 1):
        kept.append((listener(port), datagrams(port))); time.sleep(pause)
    return "opened"


def knock(dst, first, last):
    for port in range(first, last + 1):
        with socket.create_connection((dst, port), T), socket.socket(fam(dst), socket.SOCK_DGRAM) as u:
            u.sendto(b"q", (dst, port))
    return "knocked"


HERE = f"import sys; sys.path.insert(0, {os.path.dirname(os.path.abspath(__file__))!r}); import os, socket, time, lib, t_older as t"
NAMED = HERE + """
dst = sys.argv[1]
used, unused, stream = t.connected(dst, 443), socket.socket(lib.fam(dst), socket.SOCK_DGRAM), socket.socket(lib.fam(dst))
unused.settimeout(lib.T); print("ready", flush=True)
for do in (lambda: t.said_to(used), lambda: t.said_to(unused, (dst, 443)), lambda: t.then_tcp(stream, dst, 443)):
    input(); print(do(), flush=True)
"""
IN_UNIT = HERE + """
ready, go, out, asked = sys.argv[1:]
used, unused = t.connected(lib.FOREIGN[4], 80), socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
unused.settimeout(lib.T); open(ready, "w").close()
while not os.path.exists(go):
    time.sleep(0.1)
t.said_to(unused, (lib.FOREIGN[4], 53), lib.asking(asked)); open(out, "w").write(t.said_to(used))
"""


def tests_older():
    section("older: sockets that were there before the programs")
    conf = "/etc/bpfroute/bpfroute.conf"
    kept = open(conf).read()
    probe, ready, go, out = (f"{RUN}/older-{n}" for n in ("probe.py", "ready", "go", "out"))
    for f in (ready, go, out):
        if os.path.exists(f):
            os.unlink(f)
    open(probe, "w").write(IN_UNIT)
    sh(f"nft insert rule inet KILLSWITCH input iifname eth0 meta l4proto '{{ tcp, udp }}' th dport {FIRST}-{LAST} accept")
    asked = unique("example.com")
    both = [(proto, v) for proto in ("tcp", "udp") for v in (4, 6)]
    holders, probes = [], {}

    def held(*args):
        holders.append(Holder(*args)); return holders[-1]

    def service(port):
        return lambda: (listener(port), datagrams(port))

    try:
        server, multipath, creator = held(HOST_DEFAULT, service(5210)), held(HOST_DEFAULT, listener, 5211, MPTCP), held(HOST_DEFAULT, service(5212))
        creator.run(share)
        late = held(HOST_DEFAULT, service(5213))
        lower = late.run(share, next(n for n in range(400, late.pid) if not os.path.exists(f"/proc/{n}")))
        gone = held(HOST_DEFAULT, service(5214))
        heir = gone.run(share); gone.run(share); gone.run(drop)
        sh("systemd-run --quiet --collect --unit=older-activated --socket-property=ListenStream=5215 sleep 600")
        abroad = held(HOST_DEFAULT, lambda: (listener(5216), enter("c1", None)))
        held(C1, service(5217))
        flying = held(HOST_PROTON, in_flight)
        plain = held(HOST_DEFAULT, connected, FOREIGN[4], 443)
        for v in (4, 6):
            probes[v] = subprocess.Popen([f"{RUN}/probe-proc", "-c", NAMED, FOREIGN[v]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            probes[v].stdout.readline()
        sh(f"systemd-run --quiet --collect --unit=older-unit python3 {probe} {ready} {go} {out} {asked}")
        wait_for(lambda: "yes" if os.path.exists(ready) else "ERR")

        stop()
        open(conf, "w").write(kept.replace("\tproc(probe-proc)", "\tunit(older-unit.service) -> proton\n\tproc(probe-proc)")
                              .replace("dns {\n", "dns {\n\tunit(older-unit.service) -> pass\n"))
        sh("systemctl start bpfroute"); time.sleep(2)
        st = Stream(); st.read(1.5)

        def come_in(rows, port, proto):
            return [e for e in rows if e["t"] == "begin" and e["dir"] == "in" and e["dport"] == port and e["proto"] == proto]

        def client(what, port, proto, v, want):
            at(PHONE, touch, HOST[v], port) if proto == "tcp" else at(PHONE, udp_clients, HOST[v], port, 1)
            rows = come_in(st.read(1), port, proto)
            check(f"{what}: a client by {proto} over ipv{v}", len(rows) == 1 and (rows[0]["proc"], rows[0]["pid"]) == want, (want, rows[:2]))

        py = os.path.basename(os.path.realpath(sys.executable))
        case("OLD-01")
        for proto, v in both:
            client("a service from before", 5210, proto, v, (py, server.pid))
        for unit, tunnel, port in (("main", 7001, 10000), ("proton", 7101, 10001)):
            pid = int(sh(f"systemctl show -p MainPID --value shadowsocks-rust-server@{unit}"))
            for proto in ("tcp", "udp"):
                at(PHONE, tcp, "127.0.0.1", tunnel, b"\n") if proto == "tcp" else at(PHONE, udp, "127.0.0.1", tunnel)
                rows = come_in(st.read(1.5), port, proto)
                check(f"ssserver@{unit} from before: the phone by {proto}", bool(rows) and {(e["proc"], e["pid"]) for e in rows} == {("ssserver", pid)}, (pid, rows[:2]))
        case("OLD-02")
        for v in (4, 6):
            client("a service from before that listens by MPTCP", 5211, "tcp", v, (py, multipath.pid))
        case("OLD-03")
        check("a child with a lower number than its parent", lower < late.pid, (lower, late.pid))
        for what, port, pid in (("shared with a child: its maker's", 5212, creator.pid), ("shared with a child of a lower number: its maker's", 5213, late.pid),
                                ("closed by its maker, two children have it: the first one's", 5214, heir)):
            for proto, v in both:
                client(what, port, proto, v, (py, pid))
        client("made by systemd for a service: systemd's, as when it is made later", 5215, "tcp", 4, ("systemd", 1))
        case("OLD-04")
        client("its process has gone to another network namespace since", 5216, "tcp", 4, (py, abroad.pid))
        got = at(C2, touch, sh("ip -n c1 -4 -o addr show host0 | awk '$4 ~ /\\.10\\// {print $4}' | cut -d/ -f1"), 5217)
        rows = come_in(st.read(1), 5217, "tcp")
        check("a service in a container's network namespace is reached, and is not this host's", got == "touched" and not rows, (got, rows[:2]))
        case("OLD-05")
        for v, p in probes.items():
            for what in ("a udp socket connected before, by send()", "a udp socket not used before, by sendto()", "a tcp socket not used before"):
                p.stdin.write("\n"); p.stdin.flush(); got = p.stdout.readline().strip()
                check(f"proc() holds for {what}, ipv{v} -> hk", via(got, "hk", FOREIGN[v], 443), got)
        got = plain.run(said_to)
        check("another program's from before, to the same port -> main", via(got, "main", FOREIGN[4], 443), got)
        rig.dnslog.mark(); open(go, "w").close(); got = awaited(out)
        check("unit() holds for a udp socket connected before -> proton", via(got, "proton", FOREIGN[4], 80), got)
        seen = [e for e in rig.dnslog.new() if e["name"] == asked]
        check("and in the dns section: its query passes as it is, to where the unit goes",
              [(e["resolver"], e["src"]) for e in seen] == [(FOREIGN[4], EXIT["proton"][4])], seen)
        case("OLD-06")
        client("a listener in no process, on its way over a unix socket: nobody's", 5218, "tcp", 4, (None, None))
        got = flying.run(landed)
        check("a udp socket connected before that was on its way: by its group -> proton", via(got, "proton", FOREIGN[4], 80), got)
        st.s.close()

        case("OLD-07")
        for _ in range(3):
            stop()
            maker = held(HOST_DEFAULT, list)
            maker.calls.send((keep_opening, (5220, LAST, 0.02)))
            sh("systemctl start bpfroute")
            got = maker.calls.recv(); time.sleep(1.5)
            st = Stream(); st.read(1.5)
            at(PHONE, knock, HOST[4], 5220, LAST)
            rows = [e for e in st.read(4) if e["t"] == "begin" and e["dir"] == "in" and 5220 <= e["dport"] <= LAST]
            check("services begun one after another while the programs were being attached: each is known",
                  got == "opened" and len(rows) == 2 * (LAST - 5219) and {(e["proc"], e["pid"]) for e in rows} == {(py, maker.pid)},
                  (got, len(rows), {(e["proc"], e["pid"]) for e in rows}))
            maker.end(); holders.remove(maker); st.s.close()
    finally:
        for h in holders:
            h.end()
        for p in probes.values():
            p.kill(); p.wait()
        sh(f"kill {lower} {heir}; systemctl stop older-activated.socket older-activated older-unit")
        open(conf, "w").write(kept)
        sh(rig.reload); time.sleep(1)
