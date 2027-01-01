#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""run.py [SECTION...]: network tests of the Shadowsocks server and client.

Requires root and a disposable virtual machine. The names refer to
doc/shadowsocks-test-plan.md, the output is KTAP.
"""
import collections, fcntl, hashlib, json, os, random, re, resource, signal, socket, struct, subprocess, sys, termios, threading, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from env import *
import wire

REPO = os.path.realpath(os.path.dirname(os.path.abspath(__file__)) + "/../..")
BIN = os.environ.get("SHADOWSOCKS", REPO + "/shadowsocks")
SAN = BIN.endswith("-san")   # uses more memory
KEY, KEY2, FARKEY, FAKEKEY = (wire.new_key() for _ in range(4))
SERVER, SERVER6 = (HOME4, 10000), (HOME6, 10000)
FAKE = "2001:db8:2::2"
CONF = f"""
server main {{
	listen = 10000
	key    = {wire.b64(KEY)}
}}
server second {{
	listen = 10.9.0.2:10001
	key    = {wire.b64(KEY2)}
}}
client far {{
	port   = 34684
	server = {FAR}:8443
	key    = {wire.b64(FARKEY)}
}}
client fake {{
	port   = 34685
	server = [{FAKE}]:8444
	key    = {wire.b64(FAKEKEY)}
}}
"""
results, sections = [], []


def ok(name, good, what=""):
    results.append(bool(good))
    print(f"{'ok' if good else 'not ok'} {len(results)} [{name}] {what}", flush=True)


def section(f):
    sections.append(f)
    return f


def write(name, text):
    path = f"{RUN}/{name}"
    with open(path, "w") as f:
        f.write(text)
    return path


def run_ours(conf=CONF, log="ours", ports=(10000, 34684), ns="home", prefix=(), servers=None, keep=False):
    """servers: file descriptor from which the clients read the addresses of
    their servers. The record of the previous run is kept for "ours", and for
    others with keep."""
    record = os.open(f"{RUN}/{log}.record", os.O_RDWR | os.O_CREAT | (os.O_TRUNC if log != "ours" and not keep else 0), 0o600)
    os.truncate(record, 8)
    more = ("-r", str(record)) if servers is None else ("-r", str(record), "-s", str(servers))
    try:
        return start(ns, BIN, "-c", write(log + ".conf", conf), *more, log=log, wait=ports, prefix=prefix, pass_fds=map(int, more[1::2]))
    finally:
        os.close(record)


def read_all(s, limit=1 << 30):
    out = b""
    while len(out) < limit:
        p = s.recv(1 << 18)
        if not p:
            break
        out += p
    return out


def exactly(s, n):
    out = bytearray()
    while len(out) < n:
        p = s.recv(min(1 << 18, n - len(out)))
        if not p:
            raise EOFError(f"{len(out)} of {n}")
        out += p
    return bytes(out)


def how_it_ends(s, timeout=3):
    """Return the data received, and whether the connection was reset, closed
    or stays open."""
    s.settimeout(timeout)
    got = b""
    try:
        while True:
            p = s.recv(65536)
            if not p:
                return got, "closed"
            got += p
    except ConnectionResetError:
        return got, "reset"
    except TimeoutError:
        return got, "open"


class Client:
    """A minimal client for our server."""
    def __init__(self, to, payload=b"", server=SERVER, key=KEY, ns="device", **more):
        self.s = tcp(ns, server, bind=more.pop("bind", None))
        data, self.up, self.salt = wire.request(key, to, payload, **more)
        self.down = wire.Response(key, self.salt)
        self.s.sendall(data)

    def send(self, data):
        self.s.sendall(self.up.chunk(data))

    def want(self, n):
        while len(self.down.data) < n:
            p = self.s.recv(1 << 18)
            if not p:
                raise EOFError(f"{len(self.down.data)} of {n}")
            self.down.feed(p)
        out, self.down.data = self.down.data[:n], self.down.data[n:]
        return out

    def rest(self):
        while p := self.s.recv(1 << 18):
            self.down.feed(p)
        out, self.down.data = self.down.data, b""
        return out


def fails(f, *errors):
    try:
        f()
    except errors or (OSError, EOFError):
        return True
    return False


def echo(s):
    while p := s.recv(1 << 18):
        s.sendall(p)
    s.shutdown(socket.SHUT_WR)


seen = collections.defaultdict(list)   # data received by the targets, by port


def targets():
    def note(s):
        port = s.getsockname()[1]
        while p := s.recv(1 << 18):
            seen[port].append(p)
        seen[port].append(b"")

    def first(s):       # sends first, like SSH
        s.sendall(b"hello")
        echo(s)

    def late(s):        # reads until EOF, then responds
        data = read_all(s)
        s.sendall(hashlib.sha256(data).digest() * 1000)

    def early(s):       # sends FIN first and keeps receiving
        s.sendall(b"bye")
        s.shutdown(socket.SHUT_WR)
        seen[13].append(read_all(s))

    def abort(s):
        s.recv(100)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

    def slow(s):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        time.sleep(3)
        s.sendall(hashlib.sha256(exactly(s, 30_000_000)).digest())
    for a in (T4, T6):
        serve("out", (a, 7), echo)
        serve("out", (a, 9), note)
        serve("out", (a, 22), first)
        serve("out", (a, 11), late)
        serve("out", (a, 13), early)
        serve("out", (a, 15), abort)
        serve("out", (a, 17), slow)
        serve("out", (a, 19), lambda s: None)                    # sends nothing
        serve_udp("out", (a, 7), lambda s, p, w: s.sendto(p, w))
        serve_udp("out", (a, 9), lambda s, p, w: seen["udp"].append((p, w)))
        serve_udp("out", (a, 21), lambda s, p, w: [s.sendto(bytes([i]) + p, w) for i in range(3)])
    serve("home", ("127.0.0.1", 7), echo)


# ---- server, TCP ----

@section
def server_tcp():
    for what, to in ("IPv4", (T4, 7)), ("IPv6", (T6, 7)), ("name", (b"both.test", 7)):
        c = Client(to, b"abc")
        first = c.want(3)
        c.send(b"def")
        ok("TS-01", first == b"abc" and c.want(3) == b"def", f"{what}: first and later data are echoed, the response header contains the request salt")
    c = Client((T4, 7), b"x", server=SERVER6)
    ok("TS-01", c.want(1) == b"x", "server address IPv6")
    c = Client((T4, 7), b"x", server=(HOME4, 10001), key=KEY2)
    ok("TS-01", c.want(1) == b"x", "second server with its own key")
    ok("TS-01", how_it_ends(Client((T4, 7), b"x", key=KEY2).s) == (b"", "reset"), "key of the other server: rejected")
    seen.clear()
    c = Client((T4, 9), b"payload", pad=0)
    c.s.shutdown(socket.SHUT_WR)
    c.rest()
    ok("TS-02", b"".join(seen[9]) == b"payload", "payload without padding")
    seen.clear()
    c = Client((T4, 9), b"", pad=300)
    c.send(b"later")
    c.s.shutdown(socket.SHUT_WR)
    c.rest()
    ok("TS-03", b"".join(seen[9]) == b"later", "padding is discarded")
    seen.clear()
    c = Client((T4, 9), b"data", pad=300)
    c.s.shutdown(socket.SHUT_WR)
    c.rest()
    ok("TS-03", b"".join(seen[9]) == b"data", "padding with payload")
    good = wire.address(T4, 7)
    bad = {
        "TS-04": {"neither payload nor padding": good + b"\0\0"},
        "TS-05": {"padding longer than the header": good + b"\xff\xff" + b"x" * 50, "longer by one byte": good + b"\0\x33" + b"x" * 50,
                  "no padding length": good, "incomplete padding length": good + b"\0"},
        "TS-06": {"type 0": b"\0" + good[1:] + b"\0\1x", "type 2": b"\2" + good[1:] + b"\0\1x", "type 255": b"\xff" + good[1:] + b"\0\1x",
                  "empty name": b"\3\0\0\7\0\1x", "name longer than the header": b"\3\xffabc\0\7\0\1x", "port 0": good[:-2] + b"\0\0\0\1x",
                  "name with a NUL byte": b"\3\5a\0.tt\0\7\0\1x", "name with a space": b"\3\5a .tt\0\7\0\1x", "empty label": b"\3\4a..b\0\7\0\1x",
                  "two trailing dots": b"\3\3a..\0\7\0\1x", "single dot": b"\3\1.\0\7\0\1x",
                  "label of 64": b"\3\x42" + b"a" * 64 + b".b\0\7\0\1x", "name of 254": b"\3\xfe" + b"a." * 127 + b"\0\7\0\1x",
                  "nothing": b"", "one byte": b"\1", "truncated IPv6 address": b"\4" + bytes(10)},
    }
    for name, cases in bad.items():
        for what, var in cases.items():
            ok(name, how_it_ends(Client(None, var=var).s) == (b"", "reset"), what)
    blob = os.urandom(3_200_000)
    for size in 1, 2, 1000, 0xffff:
        c = Client((T4, 7), b"!")
        n = min(len(blob), size * 3000)

        def feed():
            for i in range(0, n, size):
                c.send(blob[i:i + size])
        t = threading.Thread(target=feed)
        t.start()
        c.want(1)
        ok("TS-07", c.want(n) == blob[:n], f"{n} bytes in chunks of {size}")
        t.join()
    data, s, salt = wire.request(KEY, (T4, 7), b"first")
    data += s.chunk(b"second") + s.chunk(b"") + s.chunk(b"third")
    good = True
    for cut in range(59, len(data)):
        c = tcp("device", SERVER)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # with a new salt each time, as this one has been used
        data, s, salt = wire.request(KEY, (T4, 7), b"first", pad=30)
        data += s.chunk(b"second") + s.chunk(b"") + s.chunk(b"third")
        r = wire.Response(KEY, salt)
        c.sendall(data[:cut])
        time.sleep(0.01)
        c.sendall(data[cut:])
        while len(r.data) < 16:
            r.feed(c.recv(4096) or exactly(c, 1))
        good &= r.data == b"firstsecondthird"
    ok("TS-08", good, "split at any position after the fixed-length header")
    good = True
    for cut in 1, 16, 31, 32, 33, 43, 58:
        data, _, _ = wire.request(KEY, (T4, 7), b"first")
        c = tcp("device", SERVER)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c.sendall(data[:cut])
        good &= how_it_ends(c) == (b"", "reset")
    ok("TS-08", good, "split within the fixed-length header: rejected immediately")
    c = Client((T4, 22))
    ok("TS-09", c.want(5) == b"hello", "target that sends first: data arrives")
    for what, to in ("refused", (T4, 4)), ("no route", ("240.0.0.1", 7)), ("reset by the target", (T4, 15)):
        got, end = how_it_ends(Client(to, b"x").s)
        ok("TS-10", not got and end == "reset", f"{what}: the client is reset")
    ok("TS-11", how_it_ends(Client((b"none.test", 7), b"x").s) == (b"", "reset"), "name without addresses")
    names.names["two.test"] = ["203.0.113.2", T4]
    t = time.time()
    c = Client((b"two.test", 7), b"x")
    ok("TS-12", c.want(1) == b"x", f"first address refuses, second is used, {time.time() - t:.1f}s")
    sh("ip netns exec out nft add table ip t; ip netns exec out nft 'add chain ip t c { type filter hook input priority 0; }';"
       "ip netns exec out nft add rule ip t c ip daddr 203.0.113.2 drop")
    t = time.time()
    c = Client((b"two.test", 7), b"x")
    ok("TS-12", c.want(1) == b"x" and 1.5 < time.time() - t < 4, f"first address does not respond, second is used, {time.time() - t:.1f}s")
    sh("ip netns exec out nft delete table ip t")
    c = Client((T4, 11), b"x" * 1000)
    c.s.shutdown(socket.SHUT_WR)
    ok("TS-13", c.rest() == hashlib.sha256(b"x" * 1000).digest() * 1000, "client half-closes first: the response is complete")
    seen.clear()
    c = Client((T4, 13), b"a")
    got = c.want(3)
    end = c.s.recv(10)
    c.send(b"still here")
    c.s.shutdown(socket.SHUT_WR)
    time.sleep(0.5)
    ok("TS-14", got == b"bye" and end == b"" and seen[13] == [b"astill here"], "target half-closes first: the client can still send")
    seen.clear()
    c = Client((T4, 9), b"a")
    time.sleep(0.3)
    c.s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.s.close()
    time.sleep(0.5)
    ok("TS-15", seen[9] == [b"a"], "client resets: the target gets a reset, not EOF")
    blob = os.urandom(30_000_000)
    c = Client((T4, 17), b"")

    def feed():
        for i in range(0, len(blob), 50000):
            c.send(blob[i:i + 50000])
    before = memory(ours)
    t = threading.Thread(target=feed, daemon=True)
    t.start()
    time.sleep(2)
    during = memory(ours)
    c.s.settimeout(60)
    ok("TS-16", c.want(32) == hashlib.sha256(blob).digest() and (SAN or during - before < 1500), f"slow target: no data lost, {during - before} KB more memory")
    t.join()
    c = Client((T4, 19), b"x")
    ok("TS-17", how_it_ends(c.s) in ((b"", "closed"), (b"", "reset")), "target closes without sending data")
    c = Client((T4, 7), b"x")
    c.want(1)
    data = bytearray(c.up.chunk(b"damaged"))
    data[25] ^= 1
    c.s.sendall(data)
    ok("CR-05", how_it_ends(c.s) == (b"", "reset"), "corrupted chunk")
    seen.clear()
    c = Client((T4, 9), b"x")
    time.sleep(0.3)
    c.s.sendall(c.up.chunk(b"cut short")[:-3])
    c.s.shutdown(socket.SHUT_WR)
    end = how_it_ends(c.s)
    ok("TS-15", end == (b"", "reset") and seen[9] == [b"x"], "EOF within a chunk is not forwarded as EOF")


def memory(p):
    """Private memory of the process in KB, without the helper."""
    pid = sh(f"pgrep -f '^{BIN}' -o").strip() if p.poll() is None else None
    pid = p.pid
    return sum(int(l.split()[1]) for l in open(f"/proc/{pid}/smaps_rollup") if l.startswith("Private_Dirty"))


# ---- replays and probes ----

@section
def replay():
    data, s, salt = wire.request(KEY, (T4, 7), b"x")
    a, b = tcp("device", SERVER), tcp("device", SERVER)
    a.sendall(data)
    r = wire.Response(KEY, salt)
    r.feed(a.recv(4096))
    b.sendall(data)
    ok("RP-01", r.data == b"x" and how_it_ends(b) == (b"", "reset"), "replayed request")
    # during the first minute, requests with a timestamp before the start are
    # rejected (RP-06)
    time.sleep(max(0, ours.born + 62 - time.time()))
    for ts, good in (-29, True), (29, True), (-32, False), (32, False), (-3600, False), (1 << 40, False):
        c = Client((T4, 7), b"x", ts=ts)
        ok("RP-03", (c.want(1) == b"x") if good else how_it_ends(c.s) == (b"", "reset"), f"timestamp off by {ts} s: {'accepted' if good else 'rejected'}")
    early, s, salt = wire.request(KEY, (T4, 7), b"x", ts=29)
    a, taken = tcp("device", SERVER), time.time()
    a.sendall(early)
    r = wire.Response(KEY, salt)
    r.feed(a.recv(4096))
    first = r.data
    salt = os.urandom(32)
    ends = [how_it_ends(Client((T4, 7), b"x", salt=salt, ts=99).s), Client((T4, 7), b"x", salt=salt).want(1)]
    ok("RP-04", ends == [(b"", "reset"), b"x"], "the salt of a rejected request is not added to the history")
    ends = collections.Counter()
    for n in [*range(1, 80), 100, 500, 1500, 5000, 70000]:
        s = tcp("device", SERVER)
        try:
            s.sendall(os.urandom(n))
        except ConnectionError:
            pass
        ends[how_it_ends(s)] += 1
    ok("RP-09", set(ends) == {(b"", "reset")}, f"random data of 84 lengths: {dict(ends)}")
    ends = {}
    full, _, _ = wire.request(KEY, (T4, 7), b"x")
    for what, data in {"salt": bytes([full[0] ^ 1]) + full[1:], "header": full[:40] + bytes([full[40] ^ 1]) + full[41:],
                       "variable-length header": full[:-1] + bytes([full[-1] ^ 1]), "type": wire.request(KEY, (T4, 7), b"x", kind=1)[0],
                       "type 7": wire.request(KEY, (T4, 7), b"x", kind=7)[0],
                       "time": wire.request(KEY, (T4, 7), b"x", ts=60)[0], "address": wire.request(KEY, None, var=b"\5" + bytes(30))[0]}.items():
        s = tcp("device", SERVER)
        s.sendall(data)
        ends[what] = how_it_ends(s)
    ok("RP-10", set(ends.values()) == {(b"", "reset")}, f"{ends}")
    s = tcp("device", SERVER)
    t = time.time()
    end = how_it_ends(s, 15)
    ok("RP-11", end == (b"", "reset") and 9 < time.time() - t < 12, f"no data: {end} after {time.time() - t:.0f}s")
    c = Client((T4, 7), b"x")
    raw = c.s.recv(4096)
    s = tcp("device", SERVER)
    s.sendall(raw)
    ok("RP-12", how_it_ends(s) == (b"", "reset"), "response of the server sent back to it")
    time.sleep(max(0, taken + 57 - time.time()))
    b, late = tcp("device", SERVER), time.time() - taken
    b.sendall(early)
    ok("RP-05", first == b"x" and how_it_ends(b) == (b"", "reset") and late < 59, f"request with a timestamp 29 s in the future, replayed after {late:.1f} s")
    # start of a second: maximum time during which the timestamp is valid
    time.sleep(1.02 - time.time() % 1)
    early, s, salt = wire.request(KEY, (T4, 7), b"x", ts=30)
    a, taken = tcp("device", SERVER), time.time()
    a.sendall(early)
    first = a.recv(4096)
    time.sleep(taken + 60.5 - time.time())
    b, late = tcp("device", SERVER), time.time() - taken
    b.sendall(early)
    ok("RP-14", first and how_it_ends(b) == (b"", "reset") and late < 60.9, f"request with a timestamp 30 s in the future, replayed after {late:.1f} s")


# ---- log messages ----

class Lines:
    """Read new lines from the log of a process."""
    def __init__(self, p):
        self.f = open(p.log)
        self.new()

    def new(self, want=0):
        got = []
        until(lambda: got.extend(l.rstrip("\n").removeprefix("shadowsocks: ") for l in self.f) or len(got) >= want, 5)
        time.sleep(0.2)
        return got + [l.rstrip("\n").removeprefix("shadowsocks: ") for l in self.f]


@section
def reasons():
    conf = f"server door {{\nlisten = 10010\nkey = {wire.b64(KEY)}\n}}\nserver next {{\nlisten = 10011\nkey = {wire.b64(KEY2)}\n}}\n"
    conf += f"client away {{\nport = 34690\nserver = [{FAKE}]:8450\nkey = {wire.b64(FAKEKEY)}\n}}\n"
    p = run_ours(conf, log="reasons", ports=(10010,))
    log, door = Lines(p), (HOME4, 10010)
    ok("RP-19", open(p.log).read() == "shadowsocks: server ready: door, next\nshadowsocks: client ready: away\n", "ready messages with names")

    # log the address of the device now, as only its first use is logged
    Client((T4, 7), b"x", server=door).want(1)
    log.new(1)

    def says(what, name, event, reason):
        got = log.new(1)
        ok(name, len(got) == 1 and re.fullmatch(rf"server door: {event} from 10\.9\.0\.\d+:\d+: {reason}", got[0]), f"{what}: {got}")
        return got
    good, now = wire.address(T4, 7), lambda: int(time.time())
    late, early = r"timestamp is behind local clock by 4[56] s", r"timestamp is ahead of local clock by 4[45] s"
    # details from TCP for a rejected timestamp: new connection, salt not seen
    # before
    fresh = r", salt not received in the last \d s, 0 SYN-ACK retransmissions"
    full = wire.request(KEY, (T4, 7), b"x")[0]
    for what, data, reason in (
            ("ten bytes", os.urandom(10), "truncated header"), ("random data", os.urandom(500), "authentication failed"),
            ("timestamp behind", wire.request(KEY, (T4, 7), b"x", ts=-45)[0], late + fresh), ("timestamp ahead", wire.request(KEY, (T4, 7), b"x", ts=45)[0], early + fresh),
            ("a response", wire.request(KEY, (T4, 7), b"x", kind=1)[0], "unexpected header type"),
            ("padding longer than the header", wire.request(KEY, None, var=good + b"\xff\xffx")[0], "invalid header length"),
            ("corrupted variable-length header", full[:-1] + bytes([full[-1] ^ 1]), "variable-length header authentication failed"),
            ("empty request", wire.request(KEY, None, var=good + b"\0\0")[0], "neither payload nor padding"),
            ("invalid address type", wire.request(KEY, None, var=b"\5" + bytes(30))[0], "invalid address"),
            ("address of this host", wire.request(KEY, ("127.0.0.1", 7), b"x")[0], "destination is an address of this host")):
        s = tcp("device", door)
        s.sendall(data)
        ok("RP-19", how_it_ends(s) == (b"", "reset"), f"tcp, {what}: reset")
        says(f"tcp, {what}", "RP-19", "refused connection", reason)
    kept = wire.request(KEY, (T4, 7), b"x")[0]
    for again in False, True:
        s = tcp("device", door)
        s.sendall(kept)
        end = s.recv(100) if not again else how_it_ends(s)
        if again:
            ok("RP-19", end == (b"", "reset"), "tcp, replayed: reset")
            says("tcp, replayed", "RP-19", "refused connection", "salt already used, first received [01] s ago")
        else:
            ok("RP-19", end and not log.new(), "valid request: not logged")
    stop(p)

    p = run_ours(conf, log="reasons", ports=(10010,))
    log = Lines(p)
    Client((T4, 7), b"x", server=door).want(1)
    log.new(1)
    body = lambda rest: dict(body=struct.pack(">BQH", 0, now(), 0) + rest)
    for what, more, reason in (
            ("timestamp behind", dict(ts=-45), late), ("timestamp ahead", dict(ts=45), early), ("a response", dict(kind=1), "unexpected header type"),
            ("empty body", dict(body=b""), "invalid header length"), ("invalid address type", body(b"\7abcdefgh"), "invalid address")):
        d = Packets(door)
        d.send((T4, 7), b"x", **more)
        ok("RP-19", d.get(0.3) is None, f"udp, {what}: no response")
        says(f"udp, {what}", "RP-19", "dropped packet", reason)
    d = Packets(door)
    for what, data, reason in ("ten bytes", os.urandom(10), "truncated header"), ("random data", os.urandom(500), "authentication failed"):
        d.s.sendto(data, door)
        says(f"udp, {what}", "RP-19", "dropped packet", reason)
    ok("RP-19", d.ask((T4, 7), b"x")[1] == b"x" and not log.new(), "valid packet: not logged")
    d.s.sendto(d.last, door)
    says("udp, replayed", "RP-19", "dropped packet", "packet ID already used or too old")

    # one client floods the log with one reason, others have different reasons
    for i in range(300):
        s = tcp("device", door)
        s.sendall(os.urandom(100))
        if i == 200:
            Client((T4, 7), b"x", server=door, ts=-45)
            how_it_ends(Client((T4, 7), b"x", server=(HOME4, 10011)).s)
    got = [re.sub(r"\d+(\.\d+){3}:\d+", "X", l) for l in log.new(4)]
    noise = [l for l in got if l == "server door: refused connection from X: authentication failed"]
    ok("RP-20", 1 <= len(noise) <= 3 and sorted(got) == sorted(noise + [
        "server next: refused connection from X: authentication failed",
        next((l for l in got if "behind" in l), "message for the timestamp")]), f"300 random requests, one with a wrong timestamp, one to another server: {got}")
    stop(p)

    # the record contains the time of a request accepted just now
    p = run_ours(conf, log="reasons", ports=(10010,))
    kept = wire.request(KEY, (T4, 7), b"x")[0]
    s = tcp("device", door)
    s.sendall(kept)
    taken = s.recv(100)
    stop(p)
    p = run_ours(conf, log="reasons", ports=(10010,), keep=True)
    log = Lines(p)
    s = tcp("device", door)
    s.sendall(kept)
    ok("RP-19", taken and how_it_ends(s) == (b"", "reset"), "after a restart, request sent before it: reset")
    says("after a restart, request sent before it", "RP-19", "refused connection", "timestamp predates replay history by 1 s" + fresh)
    time.sleep(1)
    ok("RP-19", Client((T4, 7), b"x", server=door).want(1) == b"x", "new request is accepted")
    says("after a restart, the address is logged again", "AD-06", "authenticated connection", r"address not seen in the last [0-4] s")
    stop(p)


@section
def users():
    """Logged addresses from which a key is used."""
    conf = "".join(f"server {name} {{\nlisten = {port}\nkey = {wire.b64(key)}\n}}\n" for name, port, key in (("door", 10010, KEY), ("next", 10011, KEY2)))
    p = run_ours(conf, log="users", ports=(10010, 10011))
    log, door, door6, other = Lines(p), (HOME4, 10010), (HOME6, 10010), (HOME4, 10011)
    addrs = [f"10.9.0.{n}" for n in range(20, 24)]
    for a in addrs:
        sh(f"ip -n device addr add {a}/24 dev home")

    def said(name, what, *want):
        got = log.new(len(want))
        found = [re.fullmatch(w, g) for w, g in zip(want, got)]
        ok(name, len(got) == len(want) and all(found), f"{what}: {got or 'no line'}")
        return [int(n) for m in found if m for n in m.groups()] or [-1]

    def new(what, addr, server="door"):
        return rf"server {server}: authenticated {what} from {re.escape(addr)}:\d+: address not seen in the last (\d+) s"

    def use(addr, server=door, to=(T4, 7), **more):
        return Client(to, b"x", server=server, bind=addr, **more)

    def packet(addr, session, n):
        s = udp("device", bind=(addr, 0))
        s.sendto(wire.packet(KEY, session, n, (T4, 7), b"x"), door)
        return s.recv(1000)

    time.sleep(max(0, p.born + 3 - time.time()))
    begun = time.time()
    ok("AD-01", use(DEV4).want(1) == b"x", "first connection is answered")
    known, = said("AD-01", "logged with the address", new("connection", DEV4))
    ok("AD-01", 0 <= time.time() - p.born - known < 3, f"history of {known} s, {time.time() - p.born:.1f} s after the start")
    use(DEV4).want(1)
    said("AD-01", "same address again")
    use(DEV4, other, key=KEY2).want(1)
    said("AD-01", "same address at another server", new("connection", DEV4, "next"))
    use(DEV6, door6).want(1)
    said("AD-01", "IPv6 address of the same device", new("connection", f"[{DEV6}]"))

    session = random.getrandbits(64)
    ok("AD-02", packet(DEV4, session, 0), "packet from an address that has connected before is answered")
    said("AD-02", "not logged")
    ok("AD-02", packet("10.9.0.3", session, 1), "the session continues from another address")
    said("AD-02", "logged", new("packet", "10.9.0.3"))
    use("10.9.0.3").want(1)
    said("AD-02", "connection from that address: not logged")

    # the limit of three lines is reached, so the next one is delayed but not
    # lost
    ok("AD-04", use(addrs[1]).want(1) == b"x" and use(addrs[2]).want(1) == b"x", "two more addresses within 30 seconds")
    said("AD-04", "not logged")

    # a client without the key
    kept = wire.request(KEY, (T4, 7), b"x")[0]
    first = tcp("device", door)
    first.sendall(kept)
    first.recv(100)
    unseen = r", salt not received in the last \d+ s, 0 SYN-ACK retransmissions"
    for what, data, reason in (
            ("random data", os.urandom(200), "authentication failed"),
            ("another key", wire.request(FAKEKEY, (T4, 7), b"x")[0], "authentication failed"),
            ("replay with a valid timestamp", kept, "salt already used, first received [01] s ago"),
            ("expired timestamp", wire.request(KEY, (T4, 7), b"x", ts=-45)[0], r"timestamp is behind local clock by 4[56] s" + unseen)):
        s = tcp("device", door, bind=addrs[0])
        s.sendall(data)
        how_it_ends(s)
        said("AD-03", f"{what}, from a new address", rf"server door: refused connection from {re.escape(addrs[0])}:\d+: {reason}")
    s = tcp("device", other, bind=addrs[0])
    s.sendall(wire.request(KEY2, ("127.0.0.1", 7), b"x")[0])
    how_it_ends(s)
    said("AD-03", "valid key, rejected destination", new("connection", addrs[0], "next"), rf"server next: refused connection from {re.escape(addrs[0])}:\d+: destination is an address of this host")

    time.sleep(max(0, begun + 31 - time.time()))
    late = time.time()
    use(addrs[1]).want(1)
    known, = said("AD-04", "30 seconds later, one of the two suppressed addresses", new("connection", addrs[1]) + ", 2 similar messages suppressed")
    ok("AD-04", known <= late - begun, f"the reported time is not too long: {known} s")
    use(addrs[1]).want(1)
    said("AD-04", "again: not logged")
    use(addrs[0]).want(1)
    said("AD-03", "address of rejected requests is logged on the first use of the key", new("connection", addrs[0]))
    stop(p)
    for a in addrs:
        sh(f"ip -n device addr del {a}/24 dev home")


@section
def late():
    """Requests with an old timestamp: replayed, or delayed in the network."""
    p = run_ours(f"server door {{\nlisten = 10010\nkey = {wire.b64(KEY)}\n}}\n", log="late", ports=(10010,))
    log, door = Lines(p), (HOME4, 10010)

    def send(data):
        s = tcp("device", door)
        s.sendall(data)
        return s

    def said(name, what, reason):
        got = log.new(1)
        m = len(got) == 1 and re.fullmatch(rf"server door: refused connection from 10\.9\.0\.\d+:\d+: {reason}", got[0])
        ok(name, m, f"{what}: {got}")
        return [int(n) for n in m.groups()] if m else [-1] * 4
    unseen = r"timestamp is behind local clock by (\d+) s, salt not received in the last (\d+) s, (\d+) SYN-ACK retransmissions"
    again = r"salt already used, first received (\d+) s ago"

    # accepted at first, expired later
    time.sleep(max(0, p.born + 3 - time.time()))
    kept, began = wire.request(KEY, (T4, 7), b"x", ts=-1)[0], time.time()
    time.sleep(1.1)
    first = send(kept)
    ok("RP-21", first.recv(100), "valid request is answered")
    log.new(1)
    taken = time.time()
    ok("RP-21", how_it_ends(send(kept)) == (b"", "reset"), "replayed immediately: reset")
    said("RP-21", "replayed immediately", again)
    refused, _, _ = wire.request(KEY, (T4, 7), b"x", ts=-45)
    ok("RP-22", how_it_ends(send(refused)) == (b"", "reset"), "expired timestamp: reset")
    by, known, times = said("RP-22", "salt not seen before, new connection", unseen)
    up = time.time() - p.born
    ok("RP-22", by in (45, 46) and up - 3 < known <= up and times == 0, f"history of {known} s, {up:.1f} s after the start")
    ok("RP-21", how_it_ends(send(refused)) == (b"", "reset"), "rejected request replayed: reset")
    said("RP-21", "logged as a replay as well", again)

    # clients without the key cannot add a salt to the history
    salt = os.urandom(32)
    how_it_ends(send(salt + os.urandom(100)))
    said("RP-25", "salt with an invalid tag", "authentication failed")
    how_it_ends(send(wire.request(KEY, (T4, 7), b"x", ts=-45, salt=salt)[0]))
    said("RP-25", "same salt with a valid tag: not seen before", unseen)

    # drop everything to the server except the SYN
    nft = lambda rules: subprocess.run(["ip", "netns", "exec", "home", "nft", "-f", "-"], input=rules, text=True, check=True)
    nft("table inet cut { chain c { type filter hook prerouting priority raw; tcp dport 10010 tcp flags & syn == 0 drop\n}\n}\n")
    try:
        s = send(wire.request(KEY, (T4, 7), b"x", ts=-45)[0])
        time.sleep(4)
    finally:
        nft("delete table inet cut\n")
    ok("RP-23", how_it_ends(s, 15) == (b"", "reset"), "request on a connection interrupted for 4 s: reset")
    by, known, times = said("RP-23", "salt not seen before, SYN-ACK was retransmitted", unseen)
    ok("RP-23", times in (2, 3), f"after 1, 3 and possibly 7 seconds: {times} retransmissions")

    # the accepted request, after its timestamp has expired
    time.sleep(max(0, began + 32.5 - time.time()))
    ok("RP-21", how_it_ends(send(kept)) == (b"", "reset"), "accepted request replayed after its timestamp has expired: reset")
    age, = said("RP-21", "logged as a replay, not as expired", again)[:1]
    ok("RP-21", abs(time.time() - taken - age) < 1.5, f"first received {age} s ago, sent {time.time() - taken:.1f} s ago")
    stop(p)


# ---- server, UDP ----

class Packets:
    def __init__(self, server=SERVER, key=KEY, **more):
        self.s, self.server, self.key = udp("device", ":" in server[0], **more), server, key
        self.id, self.n = random.getrandbits(64), 0

    def send(self, to, payload, n=None, **more):
        n = self.n if n is None else n
        self.n = max(self.n, n) + 1
        self.last = wire.packet(self.key, self.id, n, to, payload, **more)
        self.s.sendto(self.last, self.server)

    def get(self, timeout=3, s=None):
        s = s or self.s
        s.settimeout(timeout)
        try:
            session, n, client, frm, payload = wire.parse_packet(self.key, s.recv(70000), answer=True)
        except TimeoutError:
            return None
        assert client == self.id
        self.theirs, self.their_n = session, n
        return frm, payload

    def ask(self, to, payload, **more):
        self.send(to, payload, **more)
        return self.get()


@section
def server_udp():
    c = Packets()
    for size in 0, 1, 1200, 9000, 60000:
        p = os.urandom(size)
        ok("US-01", c.ask((T4, 7), p) == ((T4, 7), p), f"{size} bytes, IPv4")
    ok("US-01", c.ask((T6, 7), b"six") == ((T6, 7), b"six"), "IPv6")
    ok("US-01", c.ask((b"both.test", 7), b"name")[1] == b"name", "name")
    ok("US-01", c.ask((T4, 7), b"padded", pad=500) == ((T4, 7), b"padded"), "padding")
    ok("US-01", Packets(SERVER6).ask((T4, 7), b"x") == ((T4, 7), b"x"), "server address IPv6")
    ok("US-01", Packets((HOME4, 10001), KEY2).ask((T4, 7), b"x") == ((T4, 7), b"x"), "second server")
    seen.clear()
    c = Packets()
    c.send((T4, 9), b"1")
    c.send((T4, 9), b"2")
    d = Packets()
    d.send((T4, 9), b"3")
    time.sleep(0.5)
    ports = {p: w[1] for p, w in seen["udp"]}
    ok("US-02", ports[b"1"] == ports[b"2"] != ports[b"3"], "one session uses one source port")
    c.send((T4, 21), b"x")
    got = {c.get()[1] for _ in range(3)}
    ok("US-02", got == {b"\0x", b"\1x", b"\2x"}, "three responses to one packet")
    # query addresses other than the default source address
    for at, to in (("192.0.2.3", "203.0.113.2"), ("2001:db8:1::3", FAKE)):
        sh(f"ip -n home addr add {at}/{64 if ':' in at else 24} dev isp {'nodad' if ':' in at else ''}")
        s = udp("out", ":" in at, bind=(to, 0))
        s.connect((at, 10000))
        for i in range(3):
            s.send(wire.packet(KEY, 4000 + (":" in at), i, (T4, 7), b"where"))
        got = 0
        try:
            while got < 3:
                got += wire.parse_packet(KEY, s.recv(2000), answer=True)[4] == b"where"
        except OSError:
            pass
        ok("US-08", got == 3, f"response from the destination address of the request: {at}")
        sh(f"ip -n home addr del {at}/{64 if ':' in at else 24} dev isp")
    port, stranger = ports[b"1"], udp("out", bind=("203.0.113.2", 5555))
    stranger.sendto(b"from someone else", ("192.0.2.2", port))
    ok("US-02", c.get() == (("203.0.113.2", 5555), b"from someone else"), "responses of any host are forwarded with its address")
    moved = udp("device", bind=("10.9.0.3", 0))
    moved.sendto(wire.packet(KEY, c.id, 50, (T4, 7), b"moved"), SERVER)
    ok("US-03", c.get(s=moved) == ((T4, 7), b"moved"), "client with a changed address: responses are sent there")
    for v, new in (6, udp("device", True)), (4, udp("device")):
        new.sendto(wire.packet(KEY, c.id, 60 - v, (T6, 7), b"family"), SERVER6 if v == 6 else SERVER)
        ok("US-03", c.get(s=new) == ((T6, 7), b"family"), f"and to its IPv{v} address after a packet from there")
    moved.sendto(wire.packet(KEY, c.id, 57, (T4, 7), b"back"), SERVER)
    c.get(s=moved)
    thief = udp("device")
    raw = bytearray(wire.packet(KEY, c.id, 58, (T4, 7), b"theft"))
    raw[-1] ^= 1
    thief.sendto(raw, SERVER)
    stranger.sendto(b"where to", ("192.0.2.2", port))
    ok("US-04", c.get(s=moved)[1] == b"where to" and c.get(0.3, thief) is None, "a corrupted packet does not change the address")
    raw = c.last
    c = Packets()
    ok("US-05", c.ask((T4, 7), b"once")[1] == b"once", "first time")
    c.s.sendto(c.last, SERVER)
    ok("US-05", c.get(0.5) is None, "same packet again")
    ok("US-05", c.ask((T4, 7), b"far", n=5000)[1] == b"far", "higher packet ID")
    ok("US-05", [c.ask((T4, 7), b"old", n=n) and 1 for n in (5000 - 2047, 5000 - 2048)] == [1, None], "2047 below the highest ID is accepted, 2048 is not")
    order = list(range(6000, 6100))
    random.shuffle(order)
    got = [c.ask((T4, 7), str(n).encode(), n=n) for n in order]
    ok("US-06", all(g and g[1] == str(n).encode() for g, n in zip(got, order)), "100 packets out of order")
    raw = bytearray(wire.packet(KEY, c.id, 1 << 40, (T4, 7), b"x"))
    raw[-1] ^= 1
    c.s.sendto(raw, SERVER)
    c.send((T4, 7), b"x", n=1 << 41, ts=100)
    ok("US-07", c.get(0.3) is None and c.ask((T4, 7), b"on", n=6200)[1] == b"on", "rejected packets do not move the window")
    bad = {"late": dict(ts=-32), "early": dict(ts=32), "type": dict(kind=1), "empty body": dict(body=b""), "truncated body": dict(body=bytes(10)),
           "padding longer than the packet": dict(body=struct.pack(">BQH", 0, int(time.time()), 999) + wire.address(T4, 7)),
           "invalid address": dict(body=struct.pack(">BQH", 0, int(time.time()), 0) + b"\7abcdefgh")}
    for what, more in bad.items():
        d = Packets()
        ok("US-09", d.ask((T4, 7), b"x", **more) is None if False else (d.send((T4, 7), b"x", **more), d.get(0.3))[1] is None, f"{what}: silence")
    d = Packets()
    for n in [*range(0, 60), 1000]:
        d.s.sendto(os.urandom(n), SERVER)
    ok("US-09", d.get(0.3) is None and d.ask((T4, 7), b"x")[1] == b"x", "random data: no response")
    c = Packets()
    c.send((T4, 4), b"x")
    time.sleep(0.2)
    ok("US-11", c.ask((T4, 7), b"on")[1] == b"on", "an ICMP error does not end the session")
    names.names["late.test"] = f"late 0.5 {T4}"
    c = Packets()
    for i in range(12):
        c.send((b"late.test", 7), bytes([i]))
    got = []
    while g := c.get(2):
        got.append(g[1][0])
    ok("US-13", got == list(range(8)), "eight packets are queued while the name is resolved, further ones are dropped")
    ok("US-13", (b"late.test", 7) and c.ask((b"late.test", 7), b"known")[1] == b"known", "after that the name is resolved")
    for to in ("127.0.0.1", 7), ("::1", 7), ("0.0.0.0", 7), ("224.0.0.1", 7), ("255.255.255.255", 7), ("fe80::1", 7), (b"inside.test", 7):
        c = Packets()
        c.send(to, b"x")
        ok("PR-04", c.get(0.3) is None, f"udp to {to[0]}")


# ---- names ----

@section
def places():
    """Addresses on which a server listens, and the families that reach them.
    """
    def reached(port, at=(HOME4, HOME6), key=KEY):
        """For each address, whether TCP and UDP get a response. Connections to
        closed ports have to be refused immediately."""
        out = []
        for a in at:
            start_ = time.time()
            refused = fails(lambda: tcp("device", (a, port), timeout=3), ConnectionRefusedError) and time.time() - start_ < 0.5
            try:
                there = not refused and Client((T4, 7), b"x", server=(a, port), key=key).want(1) == b"x"
            except OSError:
                there = False
            c = Packets((a, port), key)
            c.send((T4, 7), b"x")
            answer = c.get(1)
            out.append((there, answer == ((T4, 7), b"x")) if refused or there else "neither refused nor answered")
        return out
    yes, no = (True, True), (False, False)
    def run(conf):
        p = run_ours(conf, log="places", ports=())
        for _ in range(100):
            if "ready" in open(p.log).read():
                break
            time.sleep(0.05)
        return p
    def server(places, name="places", key=KEY):
        return f"server {name} {{\n" + "".join(f"listen = {p}\n" for p in places) + f"key = {wire.b64(key)}\n}}\n"
    try:
        for only in 0, 1:
            sh(f"ip netns exec home sysctl -qw net.ipv6.bindv6only={only}")
            for name, places_, want in (("LA-01", ["10010"], [yes, yes]), ("LA-01", ["0.0.0.0:10010", "[::]:10010"], [yes, yes]),
                                        ("LA-02", ["0.0.0.0:10010"], [yes, no]), ("LA-02", ["[::]:10010"], [no, yes])):
                p = run(server(places_))
                got = reached(10010)
                ok(name, got == want, f"{' and '.join(places_)}, bindv6only is {only}: {got}")
                stop(p)
    finally:
        sh("ip netns exec home sysctl -qw net.ipv6.bindv6only=0")
    sh("ip -n home addr add 10.9.0.77/24 dev device; ip -n home addr add fd09::77/64 dev device nodad")
    p = run(server([f"{HOME4}:10010", f"[{HOME6}]:10010"]))
    got = reached(10010, (HOME4, HOME6, "10.9.0.77", "fd09::77"))
    ok("LA-03", got == [yes, yes, no, no], f"two of four addresses: {got}")
    stop(p)
    sh("ip -n home addr del 10.9.0.77/24 dev device; ip -n home addr del fd09::77/64 dev device")
    p = run(server(["0.0.0.0:10010"], "four") + server(["[::]:10010"], "six", KEY2))
    got = [reached(10010, (HOME4,)), reached(10010, (HOME6,), KEY2)]
    ok("LA-04", got == [[yes], [yes]], f"two servers with the same port, one for each address family: {got}")
    wrong = [Packets((HOME4, 10010), KEY2), Packets((HOME6, 10010), KEY)]
    for c in wrong:
        c.send((T4, 7), b"x")
    ok("LA-04", [c.get(0.5) for c in wrong] == [None, None], "each rejects the key of the other")
    stop(p)
    # one session from two addresses in turn
    p = run(server(["0.0.0.0:10010", "[::]:10010"]))
    seen.clear()
    four, six = udp("device"), udp("device", True)
    for both in ((six, HOME6), (four, HOME4)), ((four, HOME4), (six, HOME6)):
        c = Packets((HOME4, 10010))
        for n, (s, to) in enumerate(both * 2):
            s.sendto(wire.packet(KEY, c.id, n, (T4, 7), b"m%d" % n), (to, 10010))
            ok("LA-05", c.get(s=s) == ((T4, 7), b"m%d" % n), f"session started to {both[0][1]}, packet to {to}: response from that address")
    for n, s, to in (10, four, HOME4), (11, six, HOME6):
        s.sendto(wire.packet(KEY, c.id, n, (T4, 9), b"p%d" % n), (to, 10010))
        time.sleep(0.3)
    ports = {p: w[1] for p, w in seen["udp"]}
    ok("LA-05", ports.get(b"p10") and ports.get(b"p10") == ports.get(b"p11"), f"one source port: {ports}")
    stranger = udp("out", bind=("203.0.113.2", 5556))
    stranger.sendto(b"later", ("192.0.2.2", ports.get(b"p11", 1)))
    ok("LA-05", c.get(s=six) == (("203.0.113.2", 5556), b"later") and c.get(0.3, four) is None, "later responses are sent from the last address used")
    stop(p)
    p = run_ours(server([f"{HOME4}:10010", "10.9.0.88:10010"]), log="places", ports=())
    time.sleep(2.5)
    text = open(p.log).read()
    ok("LA-06", p.poll() is None and text.count("failed to listen on 10.9.0.88:10010: Cannot assign requested address, retrying every 1 s") == 1 and "ready" not in text, f"one of two addresses is missing: {text!r}")
    sh("ip -n home addr add 10.9.0.88/24 dev device")
    time.sleep(4)
    got = reached(10010, (HOME4, "10.9.0.88"))
    ok("LA-06", got == [yes, yes], f"address added: {got}")
    stop(p)
    sh("ip -n home addr del 10.9.0.88/24 dev device")


@section
def names_():
    n = names
    before = len(n.asked)
    ok("DN-01", Client((b"both.test", 7), b"x").want(1) == b"x" and {k for a, k in n.asked[before:]} == {1, 28}, "both record types are queried")
    n.names.update({"four.test": [T4], "six.test": [T6], "cut4.test": "silent 1", "cut6.test": "silent 28", "forged.test": "forged",
                    "dead.test": "silent", "empty.test": "nothing", "loop.test": ["127.0.0.1"], "mapped.test": ["::ffff:127.0.0.1"]})
    for name in b"four.test", b"six.test", b"FOUR.test", b"four.test.":
        ok("DN-01", Client((name, 7), b"x").want(1) == b"x", name.decode())
    for name in b"cut4.test", b"cut6.test":
        t = time.time()
        ok("DN-06", Client((name, 7), b"x").want(1) == b"x" and time.time() - t < 4, f"{name.decode()}: one record type gets no response, {time.time() - t:.1f}s")
    ok("DN-06", Client((b"forged.test", 7), b"x").want(1) == b"x", "forged responses are ignored")
    ok("DN-06", how_it_ends(Client((b"empty.test", 7), b"x").s) == (b"", "reset"), "name without addresses")
    c = Client((b"dead.test", 7), b"x")
    good = Client((T4, 7), b"x").want(1) == b"x"
    t = time.time()
    ok("DN-06", good and how_it_ends(c.s, 10) == (b"", "reset") and time.time() - t < 8, f"no response: timeout after {time.time() - t:.0f}s, others not affected")
    ok("DN-06", [a for a, k in n.asked].count("dead.test") == 6 and len({s for s in n.sources}) == len(n.sources) // 2 or
       len({w[1] for (a, k), w in zip(n.asked, n.sources) if a == "dead.test"}) == 3, "three attempts from different ports")
    before = len(n.asked)
    for a in b"203.0.113.1", b"2001:db8:2::1", b"::ffff:203.0.113.1":
        ok("DN-07", Client((a, 7), b"x").want(1) == b"x" and len(n.asked) == before, f"{a.decode()} given as a name is used as an address")
    for to in ("127.0.0.1", 7), ("127.9.9.9", 7), ("0.0.0.0", 7), ("::1", 7), ("::", 7), ("::ffff:127.0.0.1", 7), ("::127.0.0.1", 7), ("169.254.1.1", 7), ("fe80::1", 7):
        ok("PR-04", how_it_ends(Client(to, b"x").s) == (b"", "reset"), f"tcp to {to[0]}")
    for name in b"loop.test", b"mapped.test", b"127.0.0.1", b"::1":
        ok("DN-08", how_it_ends(Client((name, 7), b"x").s) == (b"", "reset"), f"tcp to {name.decode()}")


    # resolv.conf changes while the server runs, or is empty at the start
    path = "/etc/netns/home/resolv.conf"
    was = open(path).read()
    open(path, "w").write("nameserver 203.0.113.99\n")
    ok("DN-09", how_it_ends(Client((b"both.test", 7), b"x").s, 10) == (b"", "reset"), "resolv.conf changed to another resolver: it is queried and does not respond")
    open(path, "w").write("")
    p = run_ours(f"server early {{\nlisten = 10006\nkey = {wire.b64(KEY)}\n}}\n", log="early", ports=[10006])
    open(path, "w").write(was)
    for server in SERVER, (HOME4, 10006):
        ok("DN-09", Client((b"both.test", 7), b"x", server=server).want(1) == b"x", f"changed back: port {server[1]}")
    stop(p)


# ---- client, against a simulated server ----

class Fake:
    """Accepts one connection at a time and handles it with `how`."""
    def __init__(self):
        self.how, self.got = None, []
        serve("out", (FAKE, 8444), self.one)

    def one(self, s):
        data = s.recv(65536)
        try:
            to, payload, stream, rest, salt, pad = wire.parse_request(FAKEKEY, data)
        except Exception as e:
            self.got.append(e)
            return
        self.got.append((to, payload, pad, len(data)))
        self.how(s, salt, payload)


TO = ("203.0.113.2", 77)


@section
def client_tcp():
    fake = Fake()

    def plain(s, salt, payload):
        s.sendall(wire.answer(FAKEKEY, salt, b"<" + payload + b">")[0])
    fake.how = plain
    s = tcp("lan", TO)
    s.sendall(b"at once")
    got = exactly(s, 9)
    to, payload, pad, n = fake.got[-1]
    ok("TC-01", got == b"<at once>" and to == TO, f"request for {to}")
    ok("TC-02", payload == b"at once" and pad, "first data is sent with the header, short data is padded")
    s = tcp("lan", TO)
    s.sendall(b"y" * 5000)
    exactly(s, 5002)
    ok("TC-02", fake.got[-1][1:3] == (b"y" * 5000, 0), "long data is not padded")
    s = tcp("lan", TO)
    t = time.time()
    got = exactly(s, 2)
    ok("TC-03", got == b"<>" and fake.got[-1][2] and time.time() - t < 1, f"no data from the program: header with padding after {time.time() - t:.2f}s")
    pads = {fake.got[-1][2]}
    for _ in range(8):
        exactly(tcp("lan", TO), 2)
        pads.add(fake.got[-1][2])
    ok("TC-03", len(pads) > 5, f"random padding lengths: {sorted(pads)}")
    log = Lines(ours)
    hows = {
        "TC-04": {"response to another request": dict(to=bytes(32))},
        "TC-05": {"type 0": dict(kind=0), "late": dict(ts=-32), "early": dict(ts=32)},
    }
    for name, cases in hows.items():
        for what, more in cases.items():
            fake.how = lambda s, salt, p: (s.sendall(wire.answer(FAKEKEY, salt, b"evil", **more)[0]), time.sleep(1))
            s = tcp("lan", TO)
            s.sendall(b"x")
            ok(name, how_it_ends(s) == (b"", "reset"), what)
    fake.how = lambda s, salt, p: (s.sendall(wire.answer(FAKEKEY, salt, b"evil")[0][:60]), time.sleep(1))
    s = tcp("lan", TO)
    s.sendall(b"x")
    ok("TC-05", how_it_ends(s) == (b"", "reset"), "incomplete header")
    fake.how = lambda s, salt, p: (s.sendall(os.urandom(500)), time.sleep(1))
    s = tcp("lan", TO)
    s.sendall(b"x")
    ok("TC-05", how_it_ends(s) == (b"", "reset"), "random data")
    want = ("response to another request", "unexpected header type", "timestamp is behind local clock by 3[23] s",
            "timestamp is ahead of local clock by 3[12] s", "truncated header", "authentication failed")
    lines = log.new(len(want))
    ok("TC-10", len(lines) == len(want) and all(re.fullmatch(rf"client fake: rejected response from \[{FAKE}\]:8444: {w}", l) for w, l in zip(want, lines)),
       f"all are logged with address and reason: {lines}")

    def pieces(s, salt, p):
        data, a = wire.answer(FAKEKEY, salt, b"one")
        data += a.chunk(b"two") + a.chunk(b"") + a.chunk(b"three")
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(data[:91])
        for i in range(91, len(data)):
            s.sendall(data[i:i + 1])
            time.sleep(0.002)
    fake.how = pieces
    s = tcp("lan", TO)
    s.sendall(b"x")
    ok("TC-09", how_it_ends(s) == (b"onetwothree", "closed"), "response received byte by byte")

    def damaged(s, salt, p):
        data, a = wire.answer(FAKEKEY, salt, b"good")
        s.sendall(data + a.chunk(b"bad")[:-1] + b"!")
        time.sleep(1)
    fake.how = damaged
    s = tcp("lan", TO)
    s.sendall(b"x")
    got, end = how_it_ends(s)
    ok("CR-05", end == "reset" and b"bad" not in got, "corrupted chunk")
    fake.how = lambda s, salt, p: s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s = tcp("lan", TO)
    s.sendall(b"x")
    ok("TC-06", how_it_ends(s) == (b"", "reset"), "reset by the server")
    fake.how = plain
    s = tcp("lan", TO)
    s.sendall(b"x")
    ok("TC-06", exactly(s, 3) == b"<x>", "the next connection works")
    for a in "10.8.0.2", "fd08::2":
        try:
            end = how_it_ends(tcp("lan", (a, 34684)))
        except ConnectionResetError:    # before connect() returned
            end = b"", "reset"
        ok("TC-08", end == (b"", "reset"), f"connection to its own port, {a}")


@section
def client_server_gone():
    busy, idle = tcp("lan", (T4, 7)), tcp("lan", (T4, 7))
    for s in busy, idle:
        s.sendall(b"x")
        exactly(s, 1)
    sh(f"ip -n isp route add blackhole {FAR}/32")
    busy.sendall(b"1")
    time.sleep(40)
    sh(f"ip -n isp route del blackhole {FAR}/32")
    busy.settimeout(60)
    ok("TC-11", exactly(busy, 1) == b"1", "40 s without a response: no data is lost")
    sh(f"ip -n isp route add blackhole {FAR}/32")
    t = time.time()
    busy.sendall(b"2")
    end = how_it_ends(busy, 150)
    took = time.time() - t
    sh(f"ip -n isp route del blackhole {FAR}/32")
    ok("TC-11", end == (b"", "reset") and 99 < took < 110, f"100 s without an acknowledgement: closed after {took:.0f}s, {end}")
    idle.sendall(b"x")
    ok("TC-11", exactly(idle, 1) == b"x", "an idle connection stays open")


@section
def client_udp():
    got, how = [], {}

    def one(s, p, who):
        session, n, _, to, payload = wire.parse_packet(FAKEKEY, p)
        got.append((session, n, to, payload, who))
        for data in how["f"](session, n, to, payload):
            s.sendto(data, who)
    mine = [random.getrandbits(64), 0]

    def answer(session, to, payload, client=None, n=None, **more):
        mine[1] += 1
        return wire.packet(FAKEKEY, mine[0], mine[1] if n is None else n, to, payload, kind=more.pop("kind", 1), client=session if client is None else client, **more)
    how["f"] = lambda session, n, to, p: [answer(session, to, p)]
    serve_udp("out", (FAKE, 8444), one)
    s = udp("lan", timeout=2)

    def ask(p, to=TO, s=s):
        s.sendto(p, to)
        try:
            return s.recvfrom(70000)
        except TimeoutError:
            return None
    ok("UC-01", ask(b"x") == (b"x", TO) and got[-1][2] == TO, "sent to the original destination, response from that address")
    ok("UC-02", ask(b"y", ("203.0.113.2", 78)) == (b"y", ("203.0.113.2", 78)), "another port")
    t = udp("lan", timeout=2)
    ask(b"z", s=t)
    ok("UC-01", got[0][0] == got[1][0] != got[2][0] and [g[1] for g in got[:2]] == [0, 1], "one session per socket, increasing packet IDs")
    how["f"] = lambda session, n, to, p: [answer(session, to, b"a"), answer(session, to, b"b", n=mine[1])]
    a = ask(b"x")
    ok("UC-05", a and a[0] == b"a" and fails(lambda: s.recvfrom(100)), "a replayed response is forwarded once")
    top = mine[1] + 100
    how["f"] = lambda session, n, to, p: [answer(session, to, bytes([i]), n=top - i) for i in range(20)]
    s.sendto(b"x", TO)
    ok("UC-05", [s.recvfrom(100)[0][0] for _ in range(20)] == list(range(20)), "out of order")
    mine[1] += 200
    log = Lines(ours)
    for name, what, more in (("UC-04", "for another session", dict(client=1)), ("UC-05", "type 0", dict(kind=0)), ("UC-05", "late", dict(ts=-40))):
        how["f"] = lambda session, n, to, p: [answer(session, to, b"evil", **more)]
        ok(name, ask(b"x") is None, what)
    lines, want = log.new(3), ("unknown client session ID", "unexpected header type", "timestamp is behind local clock by 4[01] s")
    ok("UC-09", len(lines) == 3 and all(re.fullmatch(rf"client fake: dropped response from \[{FAKE}\]:8444: {w}", l) for w, l in zip(want, lines)),
       f"all are logged with address and reason: {lines}")
    old = list(mine)
    mine[:] = [random.getrandbits(64), 0]
    how["f"] = lambda session, n, to, p: [answer(session, to, b"new")]
    first = ask(b"x")
    new = list(mine)
    mine[:] = [old[0], old[1] + 50]
    second = ask(b"x")
    ok("UC-03", first and first[0] == b"new" and second, "after a restart of the server both sessions are accepted")
    mine[:] = [random.getrandbits(64), 0]
    ok("UC-03", ask(b"x") is None, "a third one within a minute is not")
    mine[:] = new
    how["f"] = lambda session, n, to, p: [answer(session, to, p)]
    good = True
    for port in range(1000, 1200):
        good &= ask(str(port).encode(), ("203.0.113.2", port)) == (str(port).encode(), ("203.0.113.2", port))
    ok("UC-06", good and len({g[0] for g in got[-200:]}) == 1, "200 destinations in one session")
    big = os.urandom(20000)
    ok("UC-01", (ask(big) or [0])[0] == big, "20000 bytes")
    to = ("203.0.113.2", 1300)
    with inside("home"):
        other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    other.setsockopt(socket.SOL_IP, socket.IP_TRANSPARENT, 1)
    other.bind(to)
    ok("UC-07", ask(b"both", to) == (b"both", to), "responses from the address of another proxy")
    other.close()
    for at in ("127.0.0.1", 53), ("10.8.0.2", 5353), ("fd08::2", 5353), ("::1", 53), ("224.0.0.251", 5353), ("fe80::1", 53):
        how["f"] = lambda session, n, to, p: [answer(session, at, b"evil"), answer(session, to, b"good")]
        a = ask(b"x")
        bound = sh(f"ip netns exec home ss -Hulna sport = {at[1]}")
        ok("UC-08", a and a[0] == b"good" and not bound, f"response from {at[0]} is dropped, no socket is bound to that address")
    how["f"] = lambda session, n, to, p: [answer(session, to, p)]
    before = len(got)
    x = udp("lan")
    x.sendto(b"x", ("10.8.0.2", 34684))
    time.sleep(0.3)
    ok("TC-08", len(got) == before, "udp to its own port is dropped")


def leads(proto, port, state=""):
    """Source port and destination address of each socket of the client."""
    lines = sh(f"ip netns exec home ss -H{proto}n {state} dport = {port}").splitlines()
    return {(l.split()[-2].rsplit(":", 1)[1], l.split()[-1].rsplit(":", 1)[0].strip("[]").removeprefix("::ffff:")) for l in lines}


def until(what, most=5):
    end = time.time() + most
    while not what() and time.time() < end:
        time.sleep(0.02)
    return bool(what())


def source(s):
    """The source address seen by the target."""
    seen.clear()
    s.sendto(b"who", (T4, 9))
    until(lambda: seen["udp"])
    return seen["udp"][-1][1] if seen["udp"] else None


def echo_udp(s, p):
    s.sendto(p, (T4, 7))
    try:
        return s.recvfrom(2000) == (p, (T4, 7))
    except TimeoutError:
        return False


def tell(pipe, *addresses):
    os.write(pipe, b"".join(socket.inet_pton(socket.AF_INET6, a if ":" in a else "::ffff:" + a) for a in addresses))


def tell_to_ask(theirs, mine, address=ELSEWHERE):
    """Send an address to the client, then the request to resolve the name.
    Only the last message in the pipe is used, so wait until the first one has
    been read and the client sleeps again."""
    tell(mine, address, FAKE)
    until(lambda: struct.unpack("i", fcntl.ioctl(theirs, termios.FIONREAD, bytes(4)))[0] == 0 and open(f"/proc/{ours.pid}/stat").read().rsplit(")", 1)[1].split()[0] == "S")
    tell(mine, "::", FAKE)


@section
def moving():
    """The remote server has two addresses. A server that uses a single socket
    for both identifies a session by its ID, regardless of the address. A
    server with one socket per address, like shadowsocks-rust with two
    addresses, treats it as a new session."""
    global far, ours
    stop(ours)
    stop(far)
    there = run_ours(f"server far {{\nlisten = 8443\nkey = {wire.b64(FARKEY)}\n}}\n", log="moving-far", ports=[8443], ns="out")
    theirs, mine = os.pipe2(os.O_NONBLOCK)

    def at(far, fake=FAKE):
        tell(mine, far, fake)

    def heard():
        """The client has read all messages."""
        return until(lambda: fcntl.ioctl(theirs, termios.FIONREAD, bytes(4)) == bytes(4))
    at("203.0.113.250", "203.0.113.250")
    at(FAR)
    ours = run_ours(CONF.replace(f"server = {FAR}:", "server = 203.0.113.251:"), log="moving", servers=theirs)
    fds = lambda: len(os.listdir(f"/proc/{ours.pid}/fd"))
    s = tcp("lan", (T4, 7))
    s.sendall(b"x")
    ok("MV-01", exactly(s, 1) == b"x" and leads("t", 8443) and {a for _, a in leads("t", 8443)} == {FAR}, "at start it uses the last address received, not the configured one")
    u = udp("lan", timeout=3)
    good, was, port = echo_udp(u, b"1"), source(u), leads("u", 8443)
    ok("MV-02", good and was and {a for _, a in port} == {FAR}, f"udp uses it, source at the target {was}")
    for name, to in ("MV-02", FAR6), ("MV-03", FAR):
        at(to)
        moved = until(lambda: {a for _, a in leads("u", 8443)} == {to})
        good, now = echo_udp(u, b"2"), source(u)
        ok(name, moved and good and now == was, f"server address changed to {to}: the socket still works, source at the target {now}")
        s.sendall(b"y")
        ok(name, exactly(s, 1) == b"y", "existing connection still works")
        t = tcp("lan", (T4, 7))
        t.sendall(b"z")
        ok(name, exactly(t, 1) == b"z" and to in {a for _, a in leads("t", 8443)}, "new connections use the new address")
        t.close()
    before = leads("u", 8443)
    at(FAR, "203.0.113.2")
    ok("MV-04", heard() and echo_udp(u, b"3") and before and leads("u", 8443) == before, "address of another client changed: no effect")
    others = [udp("lan", timeout=3) for _ in range(50)]
    good, open_, used = all(echo_udp(o, b"4") for o in others), fds(), memory(ours)
    for i in range(400):
        at(FAR6 if i % 2 else FAR)
        time.sleep(0.005)
    good &= heard() and until(lambda: {a for _, a in leads("u", 8443)} == {FAR6})
    now = memory(ours)
    ok("MV-05", good and all(echo_udp(o, b"5") for o in others) and fds() == open_ and (SAN or now - used < 64), f"400 changes with 51 sessions: all work, same number of descriptors, {used} KB before, {now} KB after")
    at("fe80::1")
    until(lambda: not leads("u", 8443) and open_ - fds() == 51)
    text = open(ours.log).read()
    gone = open_ - fds()
    ok("MV-06", not leads("u", 8443) and gone == 51 and "failed to connect to [fe80::1]:8443" in text and fails(lambda: u.sendto(b"x", (T4, 7)) and u.recvfrom(100)),
       f"address without a route: {gone} of 51 sessions closed, reason logged")
    ok("MV-06", fails(lambda: exactly(tcp("lan", (T4, 7), timeout=3), 1)) and ours.poll() is None, "new connections are reset")
    at(FAR)
    ok("MV-06", until(lambda: echo_udp(u, b"6")) and Client((T4, 7), b"x").want(1) == b"x", "address restored: works again")
    s.sendall(b"w")
    ok("MV-06", exactly(s, 1) == b"w", "the first connection still works")
    for x in (s, u, *others):
        x.close()
    stop(there)
    far = rust_server(8443, FARKEY)
    u = udp("lan", timeout=3)
    first, before = echo_udp(u, b"7"), source(u)
    at(FAR6)
    moved = until(lambda: {a for _, a in leads("u", 8443)} == {FAR6})
    good, now = echo_udp(u, b"9"), source(u)
    ok("MV-07", first and moved and good and before and now and now[0] == before[0] and now != before,
       f"shadowsocks-rust on two addresses: works, source at the target {before}, then {now}")
    u.close()
    stop(ours)
    os.close(theirs)
    os.close(mine)
    ours = run_ours()


HERE = "[::]"      # the client has not received the address of its server


def asks(name="vps.test", at=HERE, resolvers=(DNS,), conf=CONF):
    """The configuration with a name for the remote server."""
    return conf.replace(f"server = {FAR}:8443", f"server = {at}:8443\n\tname   = {name}\n" + "".join(f"\tresolver = {f'[{r}]' if ':' in r else r}:53\n" for r in resolvers))


def through(timeout=10, to=(T4, 7), ns="lan"):
    """The result of a new connection through the remote server."""
    try:
        with tcp(ns, to, timeout=timeout) as s:
            s.sendall(b"x")
            return "ok" if s.recv(1) == b"x" else "closed"
    except ConnectionResetError:
        return "reset"
    except TimeoutError:
        return "open"


def knock():
    try:
        tcp("lan", (T4, 7)).close()
    except ConnectionResetError:        # before connect() returned
        pass


def goes_to(proto="t"):
    return {a for _, a in leads(proto, 8443, "state established" if proto == "t" else "")}


def held_to():
    """The server address used by a new connection, or None if it fails."""
    before = leads("t", 8443, "state established")
    try:
        with tcp("lan", (T4, 7)) as s:
            s.sendall(b"x")
            if s.recv(1) != b"x":
                return None
            new = leads("t", 8443, "state established") - before
            return new.pop()[1] if len(new) == 1 else new
    except ConnectionResetError:
        return None


def in_steps(times, wanted, late=1.0):
    """Whether the intervals match, with a delay of up to `late` seconds. The
    interval after a delayed query is shorter."""
    gaps = [b - a for a, b in zip(times, times[1:])]
    return len(gaps) >= len(wanted) and all(w - 0.2 <= g <= w + late for g, w in zip(gaps, wanted)), [round(g, 1) for g in gaps]


SLOW = {"ttl40.test": ([FAR], 40, [40] * 6), "ttl1.test": ([FAR], 1, [30] * 8), "ttlday.test": ([FAR], 86400, [300]), "ttlsign.test": ([FAR], 1 << 31 | 86400, [30] * 8),
        "absent.test": (None, 60, [1, 2, 4, 8, 16, 30, 30]), "failure.test": ("failure", 60, [1, 2, 4, 8, 16, 30, 30]),
        "mute.test": ("silent", 60, [2, 2, 3, 2, 2, 4, 2, 2, 6, 2, 2, 10, 2, 2, 18, 2, 2, 32, 2, 2, 32])}


@section
def whereabouts():
    """The remote server is given by a name that the client resolves."""
    global far, ours
    n, more = names, [Names("out", (a, 53)) for a in MORE_DNS]
    stop(ours)
    stop(far)
    there = run_ours(f"server far {{\nlisten = 8443\nkey = {wire.b64(FARKEY)}\n}}\n", log="where-far", ports=[8443], ns="out")
    ask_udp("home", (DNS, 53), b"\1\2\1\0\0\1\0\0\0\0\0\0\3way\4test\0\0\1\0\1")      # resolve the neighbours first, so that the first query is not delayed
    # these clients only resolve their names, for five minutes in parallel to
    # the other tests
    for name, (what, ttl, _) in SLOW.items():
        n.names[name], n.ttls[name] = what, ttl
    slow = run_ours("".join(f"client {name.split('.')[0]} {{\nport = {34700 + i}\nserver = [::]:8443\nname = {name}\nresolver = {DNS}:53\nkey = {wire.b64(FARKEY)}\n}}\n"
                            for i, name in enumerate(SLOW)), log="where-slow", ports=[34700 + i for i in range(len(SLOW))])
    warned = {}

    def watch():
        """The time of the warning for each client."""
        while slow.poll() is None:
            for l in open(slow.log):
                if "failed to resolve" in l:
                    warned.setdefault(l.split("client ")[1].split(":")[0], time.time())
            time.sleep(0.1)
    threading.Thread(target=watch, daemon=True).start()

    def begin(conf, log, **more):
        global ours
        if ours.poll() is None:
            stop(ours)
        ours = run_ours(conf, log=log, **more)

    def says(text):
        return until(lambda: text in open(ours.log).read())

    n.names["vps.test"] = [FAR, FAR6]
    begin(asks(), "where")
    good = until(lambda: n.times("vps.test") and n.times("vps.test", 28))
    ok("WH-01", good and says(f"client far: server vps.test resolved to {FAR6}, {FAR}"), "no address given: resolved and logged")
    u = udp("lan")
    ok("WH-01", held_to() == FAR6 and echo_udp(u, b"1") and goes_to("u") == {FAR6}, "IPv6 is used, tcp and udp")
    ok("WH-01", len(n.times("vps.test")) == len(n.times("vps.test", 28)) == 1, "one query per record type")
    u.close()

    # no response at first, then a response
    n.names["vps4.test"] = "silent"
    begin(asks("vps4.test"), "where-4")
    until(lambda: n.times("vps4.test"))
    t = time.time()
    got = through(12)
    ok("WH-04", got == "reset" and time.time() - t < 8, f"resolver not responding: connection {got} after {time.time() - t:.1f}s")
    n.names["vps4.test"] = [FAR]
    time.sleep(1.1)
    t = time.time()
    got = through(12)
    ok("WH-04", got == "ok" and time.time() - t < 3, f"resolver responding: next connection {got} after {time.time() - t:.1f}s")

    begin(asks("no.test"), "where-6")
    until(lambda: n.times("no.test"))
    end, tried = time.time() + 6, 0
    while time.time() < end:
        knock()
        tried += 1
        time.sleep(0.02)
    gaps = [b - a for a, b in zip(n.times("no.test"), n.times("no.test")[1:])]
    ok("WH-06", 4 <= len(gaps) <= 6 and min(gaps) >= 0.95, f"{tried} connections in 6 s without an address: minimum interval {min(gaps):.2f}s, {len(gaps) + 1} queries")
    begun = n.times("no.test")[0]
    while "failed to resolve server no.test" not in open(ours.log).read() and time.time() < begun + 60:
        knock()
        time.sleep(0.1)
    took, gaps = time.time() - begun, [b - a for a, b in zip(n.times("no.test"), n.times("no.test")[1:])]
    ok("WH-06", 30 <= took <= 32 and min(gaps) >= 0.95, f"continuous connections: warning after {took:.1f}s")

    begin(asks("no2.test"), "where-7")
    until(lambda: n.times("no2.test"))
    begun = n.times("no2.test")[0]
    while time.time() < begun + 6:
        knock()
        time.sleep(0.02)
    while "failed to resolve server no2.test" not in open(ours.log).read() and time.time() < begun + 60:
        time.sleep(0.1)
    took = time.time() - begun
    ok("WH-06", 30 <= took <= 33, f"no connections after 6 s: warning after {took:.1f}s")

    # the first three of four resolvers do not respond
    first = [n, *more]
    for r, what in zip(first, ("silent", "silent", "silent", [FAR])):
        r.names["vps8.test"] = what
    theirs, mine = os.pipe2(os.O_NONBLOCK)
    tell(mine, "::", FAKE)
    begin(asks("vps8.test", resolvers=(DNS, *MORE_DNS)), "where-8", servers=theirs)
    got = through(12)
    times = [r.times("vps8.test") for r in first]
    good, gaps = in_steps(sorted(sum(times, [])), [2, 2, 2])
    ok("WH-08", got == "ok" and good and [len(t) for t in times] == [1, 1, 1, 1], f"three of four resolvers not responding: {got}, queried in turn, {gaps}")
    tell_to_ask(theirs, mine)
    good = until(lambda: len(first[3].times("vps8.test")) == 2)
    ok("WH-08", good and [len(r.times("vps8.test")) for r in first] == [1, 1, 1, 2], "the next query starts with the resolver that responded")
    for r, what in zip(first, ("failure", [FAR])):
        r.names["vps9.test"] = what
    begin(asks("vps9.test", resolvers=(DNS, MORE_DNS[0])), "where-9", servers=theirs)
    good = until(lambda: more[0].times("vps9.test"))
    good, gaps = in_steps(n.times("vps9.test") + more[0].times("vps9.test"), [1])
    ok("WH-08", good and len(n.times("vps9.test")) == 1 and through() == "ok", f"first resolver returns an error: the next is queried after a second, {gaps}")
    ports = {w[1] for (a, k), w in zip(n.asked, n.sources) if a == "vps4.test"}
    ok("WH-08", len(ports) >= 3, f"each attempt uses another port: {len(ports)}")

    # with and without an IPv6 route
    route = "ip -n home -6 route {} default via 2001:db8:1::1"
    n.names["vps.test"] = [FAR, FAR6]
    sh(route.format("del"))
    try:
        before = len(n.times("vps.test"))
        begin(asks(), "where-way")
        u = udp("lan")
        ok("WH-09", held_to() == FAR and echo_udp(u, b"1") and goes_to("u") == {FAR}, "no IPv6 route: IPv4 is used, tcp and udp")
        sh(route.format("add"))
        ok("WH-09", held_to() == FAR6 and echo_udp(u, b"2"), "IPv6 route added: used by new connections")
        u.close()
        u = udp("lan")
        ok("WH-09", echo_udp(u, b"3") and FAR6 in goes_to("u"), "and by new sessions")
        was = source(u)
        sh(route.format("del"))
        good = echo_udp(u, b"4")
        ok("WH-09", good and FAR6 not in goes_to("u") and source(u) == was, "IPv6 route removed: the session continues over IPv4 without losing a packet")
        ok("WH-09", held_to() == FAR, "new connections use IPv4 as well")
        ok("WH-09", len(n.times("vps.test")) == before + 1, "only one query during all this")
        u.close()
    finally:
        sh(route.format("replace"))

    # invalid responses
    n.names["vps11.test"] = ("forged", [FAR])
    begin(asks("vps11.test"), "where-11")
    ok("WH-11", held_to() == FAR and "203.0.113.2" not in open(ours.log).read(), "forged responses are ignored")
    for bad in ["127.0.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0"], ["::1", "fe80::1", "ff02::1", "::"], ["::ffff:127.0.0.1"]:
        n.names["vps11.test"] = bad
        begin(asks("vps11.test"), "where-11")
        ok("WH-11", through() == "reset" and "resolved to" not in open(ours.log).read(), f"only {', '.join(bad)}: not used")
    n.names["vps11.test"] = ["127.0.0.1", "fe80::1", "0.0.0.0", FAR_INSIDE]
    begin(asks("vps11.test"), "where-11")
    ok("WH-11", held_to() == FAR_INSIDE, "private address is used, invalid ones next to it are not")

    # another host on the path to the remote server
    how = [lambda s, p: s.sendall(os.urandom(300)), lambda s, p: s.sendall(p), lambda s, p: s.sendall(b"HTTP/1.1 200 OK\r\n\r\n" + bytes(200))]
    other = serve("isp", (ELSEWHERE, 8443), lambda s: how[0](s, s.recv(65536)))
    serve_udp("isp", (ELSEWHERE, 8443), lambda s, p, w: s.sendto(p, w))
    n.names["vps12.test"] = [ELSEWHERE]
    begin(asks("vps12.test"), "where-12", servers=theirs)
    for what in "random data", "the request", "an HTTP response":
        s = tcp("lan", (T4, 7))
        s.sendall(b"secret")
        got = how_it_ends(s, 5)
        ok("WH-12", got == (b"", "reset"), f"another host at the address responds with {what}: {got}")
        how.append(how.pop(0))
    u = udp("lan", timeout=1)
    ok("WH-12", not echo_udp(u, b"1"), "udp: no response")
    u.close()
    n.names["vps12.test"] = [FAR]
    tell_to_ask(theirs, mine)
    ok("WH-12", until(lambda: goes_to("u") <= {FAR} and "resolved to " + FAR + "\n" in open(ours.log).read()) and through() == "ok", "correct address again: works")
    other.close()

    # with and without a given address
    n.names["vps13.test"] = [FARS[0]]
    stop(ours)      # otherwise it would read the message for the next one
    tell(mine, FAR, FAKE)
    begin(asks("vps13.test", at="203.0.113.251"), "where-13", servers=theirs)
    u = udp("lan")
    ok("WH-13", held_to() == FAR and echo_udp(u, b"1") and not n.times("vps13.test"), "address given: no query")
    s = tcp("lan", (T4, 7))
    n.names["vps13.test"] = "silent"
    tell(mine, "::", FAKE)
    good = until(lambda: n.times("vps13.test"))
    ok("WH-13", good and held_to() == FAR and echo_udp(u, b"2") and goes_to("u") == {FAR}, "told to resolve: the previous address is used until there is a response")
    n.names["vps13.test"] = [FARS[0]]
    good = until(lambda: goes_to("u") == {FARS[0]})
    s.sendall(b"y")
    ok("WH-13", good and held_to() == FARS[0] and echo_udp(u, b"3") and exactly(s, 1) == b"y", "then the resolved one, existing connections still work")
    tell(mine, FAR, FAKE)
    until(lambda: goes_to("u") == {FAR})
    n.names["vps13.test"] = f"late 1.5 {FARS[0]}"
    before = len(n.times("vps13.test"))
    tell(mine, "::", FAKE)
    until(lambda: len(n.times("vps13.test")) > before)
    tell(mine, FARS[1], FAKE)
    time.sleep(2)
    ok("WH-13", held_to() == FARS[1] and echo_udp(u, b"4") and goes_to("u") == {FARS[1]}, "address given during a query: the later response is ignored")
    n.names["vps13.test"] = [FARS[1]]
    others = [udp("lan", timeout=3) for _ in range(20)]
    good, open_, used = all(echo_udp(o, b"5") for o in others), len(os.listdir(f"/proc/{ours.pid}/fd")), memory(ours)
    for i in range(400):
        tell(mine, "::" if i % 2 else FARS[1], FAKE)
        time.sleep(0.01)
    tell(mine, FARS[1], FAKE)
    good &= until(lambda: len(os.listdir(f"/proc/{ours.pid}/fd")) == open_)
    now, fds = memory(ours), len(os.listdir(f"/proc/{ours.pid}/fd"))
    ok("WH-15", good and all(echo_udp(o, b"6") for o in others) and (SAN or now - used < 64), f"400 changes: {open_} descriptors before, {fds} after; {used} KB before, {now} KB after")
    for x in (s, u, *others):
        x.close()

    # several connections wait for one response
    n.names["vps14.test"] = "silent"
    begin(asks("vps14.test"), "where-14")
    waiting = []
    for i in range(200):
        s = tcp("lan", (T4, 7))
        s.sendall(b"x")
        waiting.append(s)
    for s in waiting[1::4]:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
    rest = [s for i, s in enumerate(waiting) if i % 4 != 1]
    n.names["vps14.test"] = [FAR]
    good = 0
    for s in rest:
        try:
            good += s.recv(1) == b"x"
        except OSError:
            pass
    gaps = [round(b - a, 1) for a, b in zip(n.times("vps14.test"), n.times("vps14.test")[1:])]
    ok("WH-14", good == len(rest) and 1 <= len(gaps) <= 2 and min(gaps) >= 1.9, f"200 connections waiting, a quarter of them reset: {good} of {len(rest)} succeed, queries in sequence, {gaps}")
    for s in rest:
        s.close()

    # no response for one record type
    n.names["vps16.test"] = ("silent 28", [FAR])
    begin(asks("vps16.test"), "where-16")
    t = time.time()
    got = through()
    ok("WH-16", got == "ok" and time.time() - t < 3.5, f"no response for AAAA: IPv4 is used after two seconds, {time.time() - t:.1f}s")

    # another client with another name
    n.names["vps17.test"] = [FAR]
    both = asks("vps17.test").replace(f"server = [{FAKE}]:8444", f"server = [::]:8444\n\tname = no17.test\n\tresolver = {DNS}:53")
    begin(both, "where-17")
    ok("WH-17", through() == "ok" and through(to=("203.0.113.2", 77)) == "reset" and through() == "ok", "one name resolves, that of another client does not")

    # records expire, the minimum interval between queries is 30 seconds
    name = "vps3.test"
    n.names[name], n.ttls[name] = [FAR, FAR6], 1
    begin(asks(name), "where-3")
    s, u = tcp("lan", (T4, 7)), udp("lan")
    s.sendall(b"a")
    good = exactly(s, 1) == b"a" and echo_udp(u, b"1") and goes_to("u") == {FAR6}
    was = source(u)

    def next_answer(what):
        """Wait for the next query and for the result to take effect."""
        n.names[name] = what
        before = len(n.times(name))
        end = time.time() + 40
        while len(n.times(name)) == before and time.time() < end:
            time.sleep(0.05)
        time.sleep(0.5)
        return len(n.times(name)) == before + 1

    def goes_on(what):
        s.sendall(b"b")
        ok(what[0], exactly(s, 1) == b"b" and echo_udp(u, b"2") and source(u) == was, f"{what[1]}: existing connection and session still work")
    good &= next_answer([FARS[0], FARS6[0]])
    ok("WH-03", good and held_to() == FARS6[0] and goes_to("u") == {FARS6[0]}, "both addresses changed: udp and new connections use the new one")
    goes_on(("WH-03", "both addresses changed"))
    before = leads("u", 8443)
    good = next_answer([FARS[1], FARS6[0]])
    ok("WH-03", good and says(f"resolved to {FARS6[0]}, {FARS[1]}") and leads("u", 8443) == before and held_to() == FARS6[0], "only the unused address changed: no effect")
    good = next_answer([FARS[1], FARS6[1], FAR6, FARS6[0]])
    ok("WH-10", good and leads("u", 8443) == before and held_to() == FARS6[0], "current address is one of three, not the first: still used")
    good = next_answer([FARS[1], FAR6, FARS6[1]])
    ok("WH-10", good and goes_to("u") == {FAR6} and held_to() == FAR6, "current address is gone: the first one is used")
    goes_on(("WH-10", "another address of the same family"))
    good = next_answer(("silent 28", [FARS[0]]))
    time.sleep(2.2)
    ok("WH-16", good and held_to() == FAR6 and goes_to("u") == {FAR6}, "no response for AAAA: the previous addresses are kept")
    for what, text in (None, "NXDOMAIN"), ("nothing", "no records"), ("failure", "error from the resolver"):
        good = next_answer(what)
        ok("WH-07", good and held_to() == FAR6 and echo_udp(u, b"7"), f"{text}: the address is kept")
        # the interval is shorter after a failure
        n.names[name] = [FARS[0], FAR6]
        time.sleep(1.5)
    n.names[name] = "silent"
    time.sleep(37)
    ok("WH-07", held_to() == FAR6 and echo_udp(u, b"8"), "resolver no longer responding: the address is kept")
    s.close()
    u.close()

    end = slow.born + 312
    while time.time() < end:
        time.sleep(0.5)
    for name, (_, _, wanted) in SLOW.items():
        good, gaps = in_steps(n.times(name), wanted)
        ok("WH-02" if name.startswith("ttl") else "WH-05", good, f"{name}: queried again after {gaps} s")
    for name, why in ("absent", "no such name"), ("failure", "resolver reported an error"), ("mute", "no answer"):
        lines = [l for l in open(slow.log) if f"client {name}: failed to resolve" in l]
        after = warned.get(name, 0) - n.times(name + ".test")[0]
        ok("WH-05", len(lines) == 1 and why in lines[0] and 30 <= after < 55, f"{name}: one warning after {after:.0f}s: {''.join(lines).strip()}")
    for name in "absent.test", "failure.test", "mute.test":
        n.names[name] = [FAR]
    ok("WH-05", until(lambda: open(slow.log).read().count(f".test resolved to {FAR}\n") == 7, 45), "names added: logged")
    stop(slow)
    stop(there)
    os.close(theirs)
    os.close(mine)
    if ours.poll() is None:
        stop(ours)
    for r in more:
        r.s.close()
    far = rust_server(8443, FARKEY)
    ours = run_ours()


# ---- interoperability with shadowsocks-rust and sing-box ----

def rust_server(port, key, ns="out", at=(FAR, FAR6)):
    """Listens on specific addresses, since its UDP responses would otherwise
    use the default source address."""
    one = {"server_port": port, "method": "2022-blake3-aes-256-gcm", "password": wire.b64(key)}
    conf = {"servers": [{"server": a, **one} for a in at], "mode": "tcp_and_udp", "no_delay": True}
    return start(ns, "ssserver", "-c", write(f"rust-{port}.json", json.dumps(conf)), log=f"rust-{port}", wait=[port])


def exchange(name, what, connect, packet, half=True, big=9000):
    """half: supports half-closed connections. big: size of the largest
    datagram."""
    for n in 1, 1000, 65535, 65536, 3_000_000:
        blob = os.urandom(n)
        s = connect((T4, 7))
        t = threading.Thread(target=lambda: (s.sendall(blob), half and s.shutdown(socket.SHUT_WR)))
        t.start()
        try:
            good = exactly(s, n) == blob and (not half or s.recv(1) == b"")
        except (OSError, EOFError) as e:
            good = False
            what += f" ({e})"
        ok(name, good, f"{what}: tcp {n} echoed")
        t.join()
    s = connect((T4, 22))
    ok(name, exactly(s, 5) == b"hello", f"{what}: target sends first")
    s = connect((T6, 7))
    s.sendall(b"six")
    ok(name, exactly(s, 3) == b"six", f"{what}: IPv6 target")
    blob, bad = os.urandom(100_000), []

    def one():
        try:
            s = connect((T4, 7))
            threading.Thread(target=s.sendall, args=(blob,)).start()
            if exactly(s, len(blob)) != blob:
                bad.append("differs")
        except Exception as e:
            bad.append(e)
    many = [threading.Thread(target=one) for _ in range(50)]
    [t.start() for t in many]
    [t.join() for t in many]
    ok(name, not bad, f"{what}: 50 concurrent connections {bad[:2]}")
    for n in 1, 1200, big:
        p = os.urandom(n)
        ok(name, packet((T4, 7), p) == p, f"{what}: udp {n}")
    ok(name, packet((T6, 7), b"six") == b"six", f"{what}: udp to IPv6")


def socks(at, to, ns="device", name=False):
    s = tcp(ns, at, timeout=20)
    s.sendall(b"\5\1\0")
    exactly(s, 2)
    s.sendall(b"\5\1\0" + wire.address(b"four.test" if name else to[0], to[1]))
    r = exactly(s, 4)
    assert r[1] == 0, r
    exactly(s, {1: 6, 4: 18}[r[3]])
    return s


def socks_udp(at, to, payload, ns="device"):
    c = tcp(ns, at)
    c.sendall(b"\5\1\0")
    exactly(c, 2)
    c.sendall(b"\5\3\0\1" + bytes(6))
    r = exactly(c, 4)
    host, port, _ = wire.parse_address(r[3:] + exactly(c, {1: 6, 4: 18}[r[3]]))
    s = udp(ns, ":" in at[0])
    s.sendto(b"\0\0\0" + wire.address(*to) + payload, (at[0], port))
    try:
        return wire.parse_address(s.recv(70000)[3:])[2]
    except TimeoutError:
        return None


def with_server(at):
    """Restart our clients with another address of the remote server."""
    global ours
    stop(ours)
    ours = run_ours(CONF.replace(f"server = {FAR}:8443", f"server = {at}:8443"))


def by_socks(name, what, port, big=1400, **more):
    at = ("127.0.0.1", port)
    exchange(name, what, lambda to: socks(at, to), lambda to, p: socks_udp(at, to, p), big=big, **more)
    s = socks(at, (T4, 7), name=True)
    s.sendall(b"x")
    ok(name, exactly(s, 1) == b"x", f"{what}: target given by name")


def ours_as_client(name, what, **more):
    exchange(name, what, lambda to: tcp("lan", to, timeout=20), lambda to, p: ask_udp("lan", to, p), **more)


@section
def interop():
    names.names["four.test"] = [T4]
    for v, at, home in (4, FAR, HOME4), (6, f"[{FAR6}]", f"[{HOME6}]"):
        with_server(at)
        ours_as_client("IO-02", f"IPv{v}: our client, shadowsocks-rust server", big=1300)
        p = start("device", "sslocal", "-b", "127.0.0.1:1080", "-U", "-s", f"{home}:10000", "-m", "2022-blake3-aes-256-gcm", "-k", wire.b64(KEY), log="sslocal", wait=[1080])
        by_socks("IO-01", f"IPv{v}: shadowsocks-rust client, our server", 1080)
        stop(p)
        box = os.environ.get("SING_BOX", "/mnt/host/sing-box")
        if not os.path.exists(box):
            print("# IO-04 skipped: no sing-box")
            continue
        conf = write("box.json", """{"log":{"level":"warn"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":1081}],
          "outbounds":[{"type":"shadowsocks","server":"%s","server_port":10000,"method":"2022-blake3-aes-256-gcm","password":"%s"}]}""" % (home.strip("[]"), wire.b64(KEY)))
        p = start("device", box, "run", "-c", conf, log="box", wait=[1081])
        by_socks("IO-04", f"IPv{v}: sing-box client, our server", 1081, half=False)
        stop(p)


def ask_udp(ns, to, p):
    s = udp(ns, ":" in to[0])
    s.sendto(p, to)
    try:
        got, frm = s.recvfrom(70000)
        return got if frm[:2] == to else None
    except TimeoutError:
        return None


@section
def ourselves():
    """Our client with our server: traffic from lan to 203.0.113.2 passes
    through both. Our server replaces the remote one."""
    global far
    stop(far)
    p = run_ours(f"server far {{\nlisten = 8443\nkey = {wire.b64(FARKEY)}\n}}\n", log="ours-far", ports=[8443], ns="out")
    for v, at in (4, FAR), (6, f"[{FAR6}]"):
        with_server(at)
        ours_as_client("IO-03", f"IPv{v}: our client, our server")
    # the MTU of the path to the remote server is lower than on the links at
    # both ends
    narrow(1280)
    for v, at in (4, FAR), (6, f"[{FAR6}]"):
        with_server(at)
        for to in (T4, 7), (T6, 7):
            # the first datagrams are lost while the MTU is discovered
            for size in 1300, 9000:
                good = [ask_udp("lan", to, bytes(size)) == bytes(size) for _ in range(4)]
                ok("MTU-01", good[-1], f"IPv{v}, udp {size} to {to[0]}, attempts: {good}")
        ours_as_client("MTU-02", f"IPv{v}, path MTU 1280: our client, our server")
    narrow(1500)
    stop(p)
    far = rust_server(8443, FARKEY)
    with_server(FAR)


@section
def narrow_target():
    """The same between our server and a target."""
    narrow(1280)
    c4, c6 = Packets(), Packets(SERVER6)
    for v, c, to in (4, c4, (T4, 7)), (6, c6, (T6, 7)):
        for size in 1300, 9000:
            good = [(c.ask(to, bytes(size)) or [0, b""])[1] == bytes(size) for _ in range(4)]
            ok("MTU-01", good[-1], f"server: IPv{v}, udp {size}, attempts: {good}")
        blob = os.urandom(2_000_000)
        s = Client(to, b"!", server=SERVER if v == 4 else SERVER6)
        t = threading.Thread(target=lambda: [s.send(blob[i:i + 60000]) for i in range(0, len(blob), 60000)])
        t.start()
        s.want(1)
        ok("MTU-02", s.want(len(blob)) == blob, f"server: IPv{v}, tcp 2 MB in both directions")
        t.join()
    narrow(1500)


# ---- original destination and source, src/bpf/origin.h ----

class Origins:
    """The BPF program that receives the declarations, attached to the root
    cgroup."""
    def __enter__(self):
        sh(f"mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf; rm -rf /sys/fs/bpf/t; mkdir -p /sys/fs/bpf/t;"
           f"bpftool prog loadall {REPO}/test/ss/origin.bpf.o /sys/fs/bpf/t/p pinmaps /sys/fs/bpf/t/m;"
           f"bpftool cgroup attach /sys/fs/cgroup cgroup_setsockopt pinned /sys/fs/bpf/t/p/take multi")
        self.at = 0
        return self

    def __exit__(self, *_):
        sh("bpftool cgroup detach /sys/fs/cgroup cgroup_setsockopt pinned /sys/fs/bpf/t/p/take multi; rm -rf /sys/fs/bpf/t")

    @staticmethod
    def lookup(name, i):
        got = json.loads(sh(f"bpftool -j map lookup pinned /sys/fs/bpf/t/m/{name} key hex {' '.join(f'{b:02x}' for b in struct.pack('<I', i))}"))
        return bytes(int(b, 16) for b in got["value"])

    def new(self):
        """Declarations since the last call."""
        out, end = [], struct.unpack("<I", self.lookup("count", 0))[0]
        for i in range(self.at, end):
            family, protocol, addr, port, mac, inbound = struct.unpack("<II16s2s6s32s", self.lookup("entries", i % 256))
            out.append(("tcp" if protocol == 6 else "udp", socket.inet_ntop(socket.AF_INET6, addr).removeprefix("::ffff:"),
                        struct.unpack(">H", port)[0], mac.hex(":"), inbound.rstrip(b"\0").decode()))
        self.at = end
        return out


@section
def origin():
    global ours
    stop(ours)
    ours = run_ours("origin = yes\n" + CONF)
    c = Client((T4, 7), b"x")
    ok("ORG-08", how_it_ends(c.s) == (b"", "reset"), "device not accepted by the kernel: tcp is reset")
    ok("ORG-08", Packets().ask((T4, 7), b"x") is None, "device not accepted by the kernel: udp is dropped")
    mac = sh("ip -n device -br link show home").split()[-2]
    none = "00:00:00:00:00:00"
    with Origins() as o:
        c = Client((T4, 7), b"x")
        c.want(1)
        me = c.s.getsockname()
        got = o.new()
        ok("ORG-01", got == [("tcp", DEV4, me[1], mac, "main")], f"tcp to an address: {got}")
        c = Client((b"both.test", 7), b"x", server=(HOME4, 10001), key=KEY2)
        c.want(1)
        me, got = c.s.getsockname(), o.new()
        want = ("tcp", DEV4, me[1], mac, "second")
        ok("ORG-02", got == [("udp", *want[1:]), want], f"tcp to a name, including its query: {got}")
        c = Client((T4, 7), b"x", bind="10.9.0.3")
        c.want(1)
        got = o.new()
        ok("ORG-03", [(g[1], g[3]) for g in got] == [("10.9.0.3", mac)], "another address of the same device: same MAC address")
        c = Client((T4, 7), b"x", server=SERVER6)
        c.want(1)
        got = o.new()
        ok("ORG-03", [(g[1], g[3]) for g in got] == [(DEV6, mac)], "over IPv6: same MAC address")
        link = sh("ip -n home -6 -br addr show dev device scope link").split()[2].split("/")[0]
        with inside("device"):
            index = socket.if_nametoindex("home")
        s = udp("device", True)
        s.sendto(wire.packet(KEY, 77, 0, (T4, 7), b"link"), (link, 10000, 0, index))
        got = [s.recv(100) and 1, [g[3] for g in o.new()]]
        ok("ORG-03", got == [1, [mac]], "udp with link-local addresses: answered, same MAC address")
        c = Client((T4, 7), b"x", server=("192.0.2.2", 10000), ns="out", bind="203.0.113.2")
        c.want(1)
        got = o.new()
        ok("ORG-04", [(g[1], g[3]) for g in got] == [("203.0.113.2", none)], "device behind a router: no MAC address, not that of the router")
        c = Client((T4, 7), b"x", ns="home", server=("127.0.0.1", 10000))
        c.want(1)
        got = o.new()
        ok("ORG-04", [(g[1], g[3]) for g in got] == [("127.0.0.1", none)], "from this host: no MAC address")
        p = Packets()
        p.ask((T4, 7), b"x")
        p.ask((T6, 7), b"y")
        me, got = p.s.getsockname(), o.new()
        ok("ORG-05", [(*g[:2], *g[3:]) for g in got] == [("udp", DEV4, mac, "main")], f"udp: set once per session: {got}")
        p.ask((b"both.test", 7), b"y")
        got = o.new()
        ok("ORG-05", [(*g[:2], *g[3:]) for g in got] == [("udp", DEV4, mac, "main")], "udp to a name: set for the query")
        moved = udp("device", bind=("10.9.0.3", 0))
        moved.sendto(wire.packet(KEY, p.id, 50, (T4, 7), b"moved"), SERVER)
        good, got = p.get(s=moved), o.new()
        ok("ORG-05", good and [g[1] for g in got] == ["10.9.0.3"], "udp: set again when the address of the client changes")
        s = tcp("lan", (T4, 7))
        s.sendall(b"x")
        exactly(s, 1)
        ask_udp("lan", (T4, 7), b"x")
        ok("ORG-06", o.new() == [], "the client does not set a device")
        sh("ip -n home neigh flush all; ip -n device neigh flush all")
        ok("ORG-07", Client((T4, 7), b"x").want(1) == b"x" and o.new()[0][3] == mac, "tcp after flushing all neighbour tables")
        sh("ip -n home neigh flush all; ip -n device neigh flush all")
        ok("ORG-07", Packets().ask((T4, 7), b"x") and o.new()[0][3] == mac, "udp after flushing all neighbour tables")
        sh("ip -n home neigh flush all")
        good = bool(Packets().ask((T4, 7), b"x"))
        first = o.new()[0]
        ok("ORG-07", good and first[1] == DEV4 and first[3] in (mac, none), f"udp after flushing only the table of the server: address, MAC {first[3]}")
    stop(ours)
    ours = run_ours()


# ---- operation ----

@section
def life():
    global ours
    pid = ours.pid
    status = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
    ok("PR-01", all(int(status[c], 16) == 0 for c in ("CapInh", "CapPrm", "CapEff", "CapAmb")) and status["NoNewPrivs"].strip() == "1", "no capabilities, no_new_privs")
    ok("PR-01", SAN or status["Seccomp"].strip() == "2", "seccomp filter")
    kids = sh(f"pgrep -P {pid}").split()
    ok("PR-01", len(kids) == 1, "one child process")
    idle = memory(ours)
    fds = len(os.listdir(f"/proc/{pid}/fd"))
    many = [Client((T4, 7), b"x") for _ in range(500)]
    good = all(c.want(1) == b"x" for c in many)
    used = memory(ours)
    ok("PF-03", good and (SAN or (used - idle) / 500 < 20), f"500 open connections, {(used - idle) / 500:.1f} KB each, {idle} KB when idle")
    for c in many:
        c.s.close()
    time.sleep(1)
    ok("PF-04", len(os.listdir(f"/proc/{pid}/fd")) == fds, "all descriptors are closed")
    strangers = [tcp("device", SERVER) for _ in range(1100)]
    good = Client((T4, 7), b"x").want(1) == b"x"
    first = how_it_ends(strangers[0], 0.3)
    ok("LF-01", good and first == (b"", "reset") and how_it_ends(strangers[-1], 0.3)[1] == "open", "1100 connections without data: the oldest are closed, a valid client is accepted")
    for s in strangers:
        s.close()
    # out of file descriptors
    p = run_ours(f"server few {{\nlisten = 10005\nkey = {wire.b64(KEY)}\n}}\n", log="few", ports=[10005], prefix=("prlimit", "--nofile=40"))
    one = Client((T4, 7), b"x", server=(HOME4, 10005))
    one.want(1)
    more = [tcp("device", (HOME4, 10005)) for _ in range(60)]
    time.sleep(1)
    ticks = cpu(p)
    time.sleep(2)
    ticks = cpu(p) - ticks
    one.send(b"y")
    good = one.want(1) == b"y"
    for s in more:
        s.close()
    time.sleep(3)
    ok("LF-03", good and ticks < 40 and Client((T4, 7), b"x", server=(HOME4, 10005)).want(1) == b"x",
       f"out of descriptors: no busy loop ({ticks} ticks in 2s), open connections still work, later ones are accepted")
    stop(p)
    # replays are rejected after a restart, even if the clock of the client is
    # ahead
    ahead, _, _ = wire.request(KEY, (T4, 7), b"x", ts=2)
    s = tcp("device", SERVER)
    s.sendall(ahead)
    taken = s.recv(100)
    stop(ours)
    ours = run_ours()
    s = tcp("device", SERVER)
    s.sendall(ahead)
    ok("RP-15", taken and how_it_ends(s) == (b"", "reset"), "request with a timestamp ahead, replayed after a restart in the same second")
    # until the time is later than that of all requests accepted before
    time.sleep(max(0, int.from_bytes(open(f"{RUN}/ours.record", "rb").read(), sys.byteorder) + 1 - time.time()))
    data, _, _ = wire.request(KEY, (T4, 7), b"x")
    s = tcp("device", SERVER)
    s.sendall(data)
    s.recv(100)
    old = Packets()
    old.ask((T4, 7), b"x")
    time.sleep(1.1)
    stop(ours)
    t = time.time()
    ours = run_ours()
    s = tcp("device", SERVER)
    s.sendall(data)
    ok("RP-06", how_it_ends(s) == (b"", "reset"), "request from before the start is rejected")
    old.s.sendto(old.last, SERVER)
    ok("RP-08", old.get(0.5) is None, "packet as well")
    ok("RP-06", Client((T4, 7), b"x").want(1) == b"x", "new request is accepted")
    ok("LF-05", how_it_ends(Client((T4, 7), b"x").s, 0.5)[1] == "open", "and stays open")
    s = tcp("lan", (T4, 7), timeout=20)
    s.sendall(b"x")
    ok("LF-05", exactly(s, 1) == b"x", "the client works after a restart")
    for a, n in ("10.9.0.88", 24), ("fd09::88", 64):
        at = f"[{a}]:10007" if ":" in a else f"{a}:10007"
        p = run_ours(f"server late {{\nlisten = {at}\nkey = {wire.b64(KEY)}\n}}\n", log="late", ports=())
        time.sleep(2.5)
        text = open(p.log).read()
        ok("LF-08", p.poll() is None and text.count("retrying every 1 s") == 1 and "ready" not in text, f"{a} is not an address of this host yet: {text!r}")
        sh(f"ip -n home addr add {a}/{n} dev device")
        time.sleep(4)
        ok("LF-08", "ready" in open(p.log).read() and Client((T4, 7), b"x", server=(a, 10007)).want(1) == b"x", "address added")
        stop(p)
        sh(f"ip -n home addr del {a}/{n} dev device")
    pid = ours.pid
    kids = sh(f"pgrep -P {pid}").split()
    ours.kill()
    ours.wait()
    time.sleep(0.5)
    ok("LF-06", kids and not os.path.exists(f"/proc/{kids[0]}"), "killed: the child process exits as well")
    ours = run_ours()


def cpu(p):
    f = open(f"/proc/{p.pid}/stat").read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])


# ---- with bpfroute in place of the rules of env.py ----

ROUTES = f"""
global {{
	lan = lan
	mark {{
		tproxy = 1
		direct = 2
	}}
	rule {{
		priority = 900
		table = 100
	}}
}}
outbound {{
	direct {{
		type = direct
		dns = {DNS}
	}}
	main {{
		type = tproxy
		port = 34684
		dns = {DNS}
	}}
}}
dns {{
	dport(53) -> hijack
}}
route {{
	daddr({FAR}) -> direct
	final -> main
}}
"""


@section
def bpfroute():
    global ours
    program = os.environ.get("BPFROUTE")
    if not program:
        print("# BR skipped: no BPFROUTE")
        return
    sh(f"systemd-sysusers {REPO}/systemd/bpfroute.sysusers")
    unredirect()
    stop(ours)
    # ip netns exec would hide the cgroups and pinned objects
    log = open(f"{RUN}/bpfroute.log", "w+")
    p = subprocess.Popen(["nsenter", "--net=/run/netns/home", program, "run", write("bpfroute.conf", ROUTES)], stdout=log, stderr=log)
    try:
        for _ in range(300):
            if "bpfroute: ready" in open(log.name).read() or p.poll() is not None:
                break
            time.sleep(1)
        ours = run_ours()
        exchange("BR-01", "LAN device", lambda to: tcp("lan", to, timeout=20), lambda to, q: ask_udp("lan", to, q), big=1400)
        exchange("BR-02", "local process", lambda to: tcp("home", to, timeout=20), lambda to, q: ask_udp("home", to, q), big=1400)
        seen.clear()
        udp("home").sendto(b"who", (T4, 9))
        time.sleep(0.5)
        ok("BR-02", [w[0] for _, w in seen["udp"]] == [T4], "the target sees the address of the remote server, not of this host")
        stop(ours)
        ok("BR-03", fails(lambda: tcp("home", (T4, 7), timeout=3)), "client stopped: refused, not sent direct")
        ours = run_ours()
        time.sleep(1)
        for ns in "home", "lan":
            s = tcp(ns, (T4, 7))
            s.sendall(b"x")
            ok("BR-04", exactly(s, 1) == b"x" and ask_udp(ns, (T4, 7), b"x") == b"x", f"client running again: {ns}")
    finally:
        p.terminate()
        p.wait()
        sh(f"nsenter --net=/run/netns/home {program} unload", check=False)
        if ours.poll() is not None:
            ours = run_ours()


if __name__ == "__main__":
    print("KTAP version 1")
    resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
    up()
    names = Names("out", (DNS, 53))
    names.names.update({"both.test": [T4, T6], "inside.test": ["127.0.0.1"]})
    targets()
    far = rust_server(8443, FARKEY)
    # within 30 seconds after boot, requests with the current time are
    # rejected, see RP-06 in unit.c
    time.sleep(max(0, 32 - time.clock_gettime(time.CLOCK_BOOTTIME)))
    ours = run_ours()
    for f in sections:
        if len(sys.argv) > 1 and f.__name__.strip("_") not in sys.argv[1:]:
            continue
        print(f"# {f.__name__.strip('_')}", flush=True)
        try:
            f()
        except Exception:
            ok("KERNEL-00", False, f"{f.__name__}: " + traceback.format_exc().replace("\n", " | "))
        if ours.poll() is not None:
            ok("LF-00", False, f"exited: {ours.returncode} " + open(ours.log).read()[-500:])
            ours = run_ours()
    if SAN:
        for c in range(3):
            os.kill(ours.pid, signal.SIGUSR1)
            time.sleep(3)
        text = open(ours.log).read()
        ok("SEC-02", "no leak" in text and "LeakSanitizer" not in text, "no memory leaks")
    print("# --- log"), print("".join("# " + l for l in open(ours.log)))
    print(f"1..{len(results)}\n# Totals: pass:{sum(results)} fail:{len(results) - sum(results)}")
    sys.exit(not all(results))
