"""Shadowsocks servers and clients run by bpfroute, with OWN=1 in env.sh."""
import base64, pwd, sys

from lib import *

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../ss"))
import wire
from t_monitor import Stream
from t_socket import world_at

USERS = SERVER_USER, CLIENT_USER = "bpfroute-server", "bpfroute-client"     # also the process titles
KEY = "/etc/bpfroute/test.key"
HOTSPOT = "192.168.66.1"
DEVICE = "192.168.66.10"
OTHER, THIRD = {4: "8.8.4.4", 6: "2606:4700:4700::1111"}, "1.0.0.1"
SOL, ORIGIN, OUTBOUND = 0x62706672, 1, 2     # defined in src/bpf/origin.h


def settled(there=USERS, last=None):
    """Check that exactly these processes run, that they are not the previous
    ones, and that they keep running."""
    for _ in range(60):
        got = {u: pid_of(u) for u in USERS}
        if all(bool(p) == (u in there) and (not p or p != (last or {}).get(u)) for u, p in got.items()):
            time.sleep(1.5)
            return got == {u: pid_of(u) for u in USERS}, got
        time.sleep(0.25)
    return False, got


class Tunnels:
    """A device running shadowsocks-rust, with a local port for each target."""
    def __init__(self, ns, server, port, *targets, key=None, socks=1090, first=7201):
        name = f"{RUN}/tunnels-{ns}-{socks}"
        json.dump({"locals": [{"local_address": "127.0.0.1", "local_port": socks, "mode": "tcp_and_udp"}], "server": server, "server_port": port,
                   "method": "2022-blake3-aes-256-gcm", "password": key or open(KEY).read().strip(), "mode": "tcp_and_udp", "no_delay": True}, open(name, "w"))
        here = os.path.dirname(os.path.abspath(__file__))
        specs = [f"{first + i},{host},{to}" for i, (host, to) in enumerate(targets)]
        self.src, self.ports = (ns, None), {t: first + i for i, t in enumerate(targets)}
        log = open(name + ".log", "w")
        self.all = [subprocess.Popen(["ip", "netns", "exec", ns, *what], stdout=log, stderr=log) for what in
                    (["sslocal", "--log-without-time", "-c", name], ["python3", f"{here}/phone.py", str(socks), *specs])]
        until(lambda: {("tcp", str(p)) for p in (socks, *self.ports.values())} <= heard_in(ns), True, 20)

    def ask(self, target, proto="tcp"):
        port = self.ports[target]
        return at(self.src, tcp, "127.0.0.1", port, b"\n") if proto == "tcp" else at(self.src, udp, "127.0.0.1", port)

    def reach(self, who, target, out, dst=None, protos=("tcp", "udp")):
        """dst: addresses of a target given by name, of which the server may
        use any"""
        for proto in protos:
            got = self.ask(target, proto)
            check(f"{who} {proto} {target[0]}:{target[1]} -> {out}", any(via(got, out, a, target[1]) for a in dst or target[:1]), got)

    def reach_from_others(self, who, target, out):
        others = others_than(target[0])
        for (a, p), got in zip(others, at(self.src, udp_from_others, "127.0.0.1", self.ports[target], others).split(" | ")):
            check(f"{who} udp {target[0]}:{target[1]} -> {out}, response from {a}:{p}", via(got, out, a, p), got)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for p in self.all:
            p.kill(); p.wait()


def tests_inbound():
    section("20  inbounds: traffic of a device through the server follows the rules of that device")
    if not OWN:
        return print("# skipped: env.sh was run without OWN=1")
    ok, got = settled()
    if not check_own(ok, got):
        return
    mac = sh("ip -n g -br link show wlan0").split()[2]
    rules = (f"\tsmac({mac}) && daddr({OTHER[4]}, {OTHER[6]}) -> hk\n"
             f"\tsaddr(99.99.99.0/24) && daddr({OTHER[4]}) -> proton\n"
             f"\tsaddr(2a00:99::/64) && daddr({THIRD}) -> hk\n"
             "\tinbound(main) && saddr(99.99.99.2) && dport(7) -> reject\n"
             "\tskuid(bpfroute-server) && dport(7) -> proton\n")
    kept = reconfigured(lambda t: t.replace("\nroute {\n", "\nroute {\n" + rules))
    targets = [(FOREIGN[4], 80), (FOREIGN[6], 80), (FOREIGN[4], 7), (OTHER[4], 80), (OTHER[6], 80), (THIRD, 80), (CN[4], 80), (CN[6], 80),
               ("www.reddit.com", 80), ("shared.example.com", 80), (HOTSPOT, 22), ("127.0.0.1", 22)]
    try:
        with Tunnels("p", HOST[4], 10000, *targets) as far, Tunnels("g", HOTSPOT, 10000, *targets) as near:
            case("INB-01")
            for who, t in (("from the internet", far), ("from the hotspot", near)):
                t.reach(who, (FOREIGN[4], 80), "main"); t.reach(who, (FOREIGN[6], 80), "main")
                t.reach(who, (CN[4], 80), "direct"); t.reach(who, (CN[6], 80), "direct")
            case("INB-09")
            # the server sends from a port that the kernel chooses
            sh("nft insert rule inet KILLSWITCH input iifname eth0 udp dport 32768-60999 accept")
            for who, t in (("from the internet", far), ("from the hotspot", near)):
                for v in (4, 6):
                    t.reach_from_others(who, (FOREIGN[v], 80), "main"); t.reach_from_others(who, (CN[v], 80), "direct")
            sh("nft -f /etc/nftables.conf")
            case("INB-02")
            far.reach("by its address:", (OTHER[4], 80), "proton")
            near.reach("by its MAC address:", (OTHER[4], 80), "hk"); near.reach("by its MAC address:", (OTHER[6], 80), "hk")
            far.reach("by an IPv6 address other than its source:", (THIRD, 80), "main")
            near.reach("not by the address of another device, or by the user of the server:", (FOREIGN[4], 7), "main")
            for proto in "tcp", "udp":
                rig.world.mark(); got = far.ask((FOREIGN[4], 7), proto); leaked = [e for e in rig.world.new() if e.get("dst") == f"{FOREIGN[4]}:7"]
                check(f"by inbound and address, {proto}: rejected", "src=" not in got and not leaked, (got, leaked))
            case("INB-03")
            far.reach("a name:", ("www.reddit.com", 80), "proton", LEARNED.values())
            near.reach("other device, another name with the same address:", ("shared.example.com", 80), "main", LEARNED.values())
            far.reach("first device again:", ("www.reddit.com", 80), "proton", LEARNED.values())
            got = [e for e in rig.dnslog.new() if e["name"] in ("www.reddit.com", "shared.example.com")]
            check("the names were resolved through their outbounds",
                  {(e["name"], e["resolver"]) for e in got} == {("www.reddit.com", PROTON_DNS[4]), ("shared.example.com", PUBLIC_DNS[0])}, got)
            case("INB-04")
            monitored(far, near, mac)
            case("INB-05")
            for t in (HOTSPOT, 22), ("127.0.0.1", 22):
                got = near.ask(t); check(f"address of this host, {t[0]}: rejected", got in ("closed", "ERR ECONNRESET"), got)
        case("INB-01")
        with Tunnels("p", HOST[6], 10000, (THIRD, 80), (FOREIGN[4], 80), (FOREIGN[6], 80)) as far:
            far.reach("over IPv6, by its address:", (THIRD, 80), "hk")
            far.reach("over IPv6:", (FOREIGN[4], 80), "main"); far.reach("over IPv6:", (FOREIGN[6], 80), "main")
        with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), key=base64.b64encode(bytes(32)).decode()) as far:
            for proto in "tcp", "udp":
                got = far.ask((FOREIGN[4], 80), proto); check(f"with another key, {proto}: no response", "src=" not in got, got)
        case("INB-08")
        to_this_host()
        case("INB-06")
        declarations()
        case("INB-07")
        the_ports()
    finally:
        reconfigured(kept)


def check_own(ok, got):
    case("INB-01"); check("the server and the client are running", ok, got)
    return ok


def monitored(far, near, mac):
    stream = Stream(); stream.read()
    # another host sends to the socket that the server uses for the device
    sh("nft insert rule inet KILLSWITCH input iifname eth0 udp dport 32768-60999 accept")
    at(far.src, udp_from_others, "127.0.0.1", far.ports[CN[4], 80], [(CF_DNS[4], 7)])
    sh("nft -f /etc/nftables.conf")
    far.ask((FOREIGN[4], 80)); near.ask((FOREIGN[4], 80), "udp"); near.ask(("shared.example.com", 80))
    seen = stream.read(2, lambda rows: any(e["t"] == "dns" for e in rows))
    begun = [e for e in seen if e["t"] == "begin"]
    for who, proto, src, device in (("from the internet", "tcp", "99.99.99.2", None), ("from the hotspot", "udp", DEVICE, mac)):
        got = [e for e in begun if e["dst"] == FOREIGN[4] and e["proto"] == proto and e["src"] == src]
        e = got[0] if got else {}
        check(f"{who}: device with address and inbound, without a process",
              len(got) == 1 and e["dir"] == "lan" and e["inbound"] == "main" and e["mac"] == device and e["proc"] is e["if"] is None and e["sport"], got or begun)
    got = [e for e in begun if (e["src"], e["sport"]) == (CF_DNS[4], 7)]
    check("datagram from another host: incoming on the uplink, without the device or a process",
          len(got) == 1 and (got[0]["dir"], got[0]["dst"], got[0]["if"]) == ("in", HOST[4], "eth0") and
          got[0]["proc"] is got[0]["pid"] is got[0]["device"] is got[0]["out"] is None, got or begun)
    got = [e for e in seen if e["t"] == "dns" and e["name"] == "shared.example.com"]
    check("query for the name: attributed to the device", bool(got) and all((e["dir"], e["src"], e["inbound"], e["mac"]) == ("lan", DEVICE, "main", mac) for e in got), got)
    got = [e for e in begun if e["dst"] in LEARNED.values()]
    check("connection to the name: with the name", bool(got) and got[0]["name"] == "shared.example.com", got)
    ended = lambda rows: {e["id"] for e in rows if e["t"] == "end"}
    ends = ended(seen + stream.read(1, lambda rows: {e["id"] for e in begun if e["proto"] == "tcp" and e["dir"] == "lan"} <= ended(seen + rows)))
    check("TCP connections: end events", all(e["id"] in ends for e in begun if e["proto"] == "tcp" and e["dir"] == "lan"), (begun, ends))
    check("all events match doc/monitor.md", not Stream.wrong, Stream.wrong[:3])


def declare(uid, inbound=b"main", size=56, kind=socket.SOCK_STREAM, option=ORIGIN, connected=False, level=SOL, outbound=None):
    """Declare an inbound device or an outbound as this user, and return the
    result."""
    s = socket.socket(socket.AF_INET, kind)
    if connected:
        s.setblocking(False); s.connect_ex((FOREIGN[4], 80))
    os.setgroups([]); os.setgid(65534); os.setuid(uid)
    addr = bytes(10) + b"\xff\xff" + socket.inet_aton("99.99.99.2")
    value = (addr + struct.pack("!H", 5) + bytes(6) + inbound.ljust(32, b"\0")).ljust(size, b"\0")[:size]
    if outbound is not None:
        option, value = OUTBOUND, outbound.ljust(size if size != 56 else 32, b"\0")
    try:
        s.setsockopt(level, option, value); return "taken"
    except OSError as e:
        return name(e)


def declarations():
    server, client = (pwd.getpwnam(s).pw_uid for s in USERS)
    here = (None, None)
    for what, want, args in (
            ("the server", "taken", dict(uid=server)), ("the server, udp", "taken", dict(uid=server, kind=socket.SOCK_DGRAM)),
            ("the client", "EPERM", dict(uid=client)), ("anybody", "EPERM", dict(uid=65534)), ("root", "EPERM", dict(uid=0)),
            ("unknown inbound", "EINVAL", dict(uid=server, inbound=b"nothing")), ("no inbound", "EINVAL", dict(uid=server, inbound=b"")),
            ("name without a terminator", "EINVAL", dict(uid=server, inbound=b"main" * 8)),
            ("too short", "EINVAL", dict(uid=server, size=55)), ("too long", "EINVAL", dict(uid=server, size=57)), ("more than one page", "EINVAL", dict(uid=server, size=5000)),
            ("another option", "ENOPROTOOPT", dict(uid=server, option=3)), ("another level", "ENOPROTOOPT", dict(uid=server, level=SOL + 1)),
            ("a connecting socket", "EINVAL", dict(uid=server, connected=True))):
        got = at(here, lambda a: declare(**a), args)
        check(f"setsockopt(device): {what}: {want}", got == want, got)
    for what, want, args in (
            ("the client", "taken", dict(uid=client)), ("the client, udp", "taken", dict(uid=client, kind=socket.SOCK_DGRAM)),
            ("the server", "EPERM", dict(uid=server)), ("anybody", "EPERM", dict(uid=65534)), ("root", "EPERM", dict(uid=0)),
            ("outbound of type shadowsocks", "EINVAL", dict(uid=client, outbound=b"main")), ("outbound of type tproxy", "EINVAL", dict(uid=client, outbound=b"proton")),
            ("unknown outbound", "EINVAL", dict(uid=client, outbound=b"nothing")), ("none", "EINVAL", dict(uid=client, outbound=b"")),
            ("prefix of an outbound name", "EINVAL", dict(uid=client, outbound=b"dire")), *((f"name with a nonzero byte at {i}", "EINVAL", dict(uid=client, outbound=b"direct".ljust(i, b"\0") + b"x")) for i in (7, 8, 16, 24)),
            ("too short", "EINVAL", dict(uid=client, size=31)), ("too long", "EINVAL", dict(uid=client, size=33)), ("more than one page", "EINVAL", dict(uid=client, size=5000)),
            ("a connecting socket", "EINVAL", dict(uid=client, connected=True))):
        got = at(here, lambda a: declare(**a), {"outbound": b"direct", **args})
        check(f"setsockopt(outbound): {what}: {want}", got == want, got)


class Service:
    """A service on all addresses of this host that records its clients."""
    def __init__(self, port):
        self.seen, self.sockets = [], [socket.socket(socket.AF_INET6, kind) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        for s in self.sockets:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", port))
        self.sockets[0].listen(16)
        for s, answer in zip(self.sockets, (self.connection, self.datagram)):
            threading.Thread(target=self.run, args=(s, answer), daemon=True).start()

    def connection(self, s):
        c, peer = s.accept(); self.seen.append(("tcp", peer[0])); c.sendall(b"pong"); c.close()

    def datagram(self, s):
        _, peer = s.recvfrom(100); self.seen.append(("udp", peer[0])); s.sendto(b"pong", peer)

    def run(self, s, answer):
        while True:
            try:
                answer(s)
            except OSError as e:
                if e.errno == errno.EBADF:
                    return

    def close(self):
        for s in self.sockets:
            if s.type == socket.SOCK_STREAM:
                s.shutdown(socket.SHUT_RDWR)
            s.close()


def to_this_host():
    """Connections from devices to this host follow the rules as well: only
    those sent direct arrive."""
    by_rule = {7301: "direct", 7302: "reject", 7303: "main", 7304: "byeth"}
    rules = "".join(f"\tinbound(main) && dport({port}) -> {out}\n" for port, out in by_rule.items())
    kept = reconfigured(lambda t: t.replace("\nroute {\n", "\nroute {\n" + rules).replace(
        "\noutbound {\n", "\noutbound {\n\tbyeth {\n\t\ttype = direct\n\t\toifname = eth0\n\t\tmark = 5\n\t\ttable = 105\n\t\tdns = none\n\t}\n"))
    services = {port: Service(port) for port in (*by_rule, 7305)}
    own = HOST[4], HOST[6], HOTSPOT
    try:
        with Tunnels("p", HOST[4], 10000, *((a, port) for port in services for a in own)) as main, \
             Tunnels("p", HOST[4], 10001, *((a, 7305) for a in own), socks=1091, first=7281) as proton:
            for what, t, port, out in (*((f"a rule, {out}", main, port, out) for port, out in by_rule.items()),
                                       ("daddr(@private) -> direct", main, 7305, "direct"), ("inbound(proton) -> proton", proton, 7305, "proton")):
                for a in own:
                    for proto in "tcp", "udp":
                        services[port].seen.clear(); got = t.ask((a, port), proto); seen = list(services[port].seen)
                        if out == "direct":
                            check(f"{what}: {proto} to {a}: arrives", got == "pong" and [p for p, _ in seen] == [proto], (got, seen))
                        else:
                            check(f"{what}: {proto} to {a}: rejected, nothing arrives", got != "pong" and not seen, (got, seen))
        for a in HOST.values():
            for proto, ask in ("tcp", tcp), ("udp", udp):
                got = at(HOST_DEFAULT, ask, a, 7303); check(f"local program, {proto} to {a}: not affected", got == "pong", got)
    finally:
        for s in services.values():
            s.close()
        reconfigured(kept)


def the_ports():
    """Port numbers used by the server and client, on other hosts and by other
    programs."""
    for port in 10000, 34685:
        world = world_at(port)
        try:
            for v in (4, 6):
                for who, src in ("host", HOST_DEFAULT), ("c1", C1):
                    reach(who, src, FOREIGN[v], port, "main")
            with Tunnels("p", HOST[4], 10000, (FOREIGN[4], port), (FOREIGN[6], port)) as t:
                for v in (4, 6):
                    t.reach("a device", (FOREIGN[v], port), "main")
        finally:
            world.kill(); world.wait()
    for state in "running", "stopped":
        for proto in "udp", "tcp", "mptcp":
            got = at(HOST_DEFAULT, takes_port, proto, 10000)
            check(f"another user binds the port of the server over {proto}, server {state}: refused", got.startswith("ERR"), got)
        if state == "running":
            away(SERVER_USER)
    again(SERVER_USER)


def listening(port):
    """Listening sockets by port and protocol. IPv4-mapped addresses are
    reported as IPv4."""
    lines = [l.split() for l in sh("ss -Hltun").splitlines()]
    return sorted((l[0], re.sub(r"^\[::ffff:([0-9.]+)\]$", r"\1", l[4].rsplit(":", 1)[0])) for l in lines if l[4].endswith(f":{port}"))


def tests_listen():
    section("22  address and port: listening addresses of the servers and the monitor page")
    if not OWN:
        return print("# skipped: env.sh was run without OWN=1")
    kept = open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read()
    port = "port = 10000\n"
    target = (FOREIGN[4], 80)

    def listens(address, where, families, said):
        log = Journal()
        reconfigured(kept.replace(port, (f"address = {address}\n\t\t" if address else "") + port))
        what = f"address = {address}" if address else "address not set"
        want = sorted((proto, a) for proto in ("tcp", "udp") for a in where); got = until(lambda: listening(10000), want, 10)
        check(f"{what}: listens on exactly these addresses", got == want, got)
        lines = log.read()
        check(f"{what}: logged", ("info", f"config: inbound main: shadowsocks, {said}") in lines, [l for l in lines if "inbound" in l[1]])
        for v in (4, 6):
            with Tunnels("p", HOST[v], 10000, target) as t:
                if v in families:
                    t.reach(f"{what}: a device over IPv{v}", target, "main")
                else:
                    for proto in "tcp", "udp":
                        got = t.ask(target, proto); check(f"{what}: a device over IPv{v}, {proto}: no response", "src=" not in got, got)
        for addr in "127.0.0.1", "::1", "0.0.0.0", "::":
            for proto in "udp", "tcp":
                got = at(HOST_DEFAULT, takes_port, proto, 10000, addr)
                check(f"{what}: another user binds {addr} over {proto}: refused", got.startswith("ERR"), got)

    try:
        case("LST-01")
        listens("", ("*",), (4, 6), "port 10000")
        listens("0.0.0.0, ::", ("0.0.0.0", "[::]"), (4, 6), "0.0.0.0:10000, [::]:10000")
        case("LST-02")
        listens("0.0.0.0", ("0.0.0.0",), (4,), "0.0.0.0:10000")
        listens("::", ("[::]",), (6,), "[::]:10000")
        case("LST-03")
        listens(f"{HOTSPOT}, {HOST[6]}", (HOTSPOT, f"[{HOST[6]}]"), (6,), f"{HOTSPOT}:10000, [{HOST[6]}]:10000")
        case("LST-04")
        reconfigured(kept.replace(port, "address = 0.0.0.0\n\t\t" + port).replace("port = 10001\n", "address = ::\n\t\t" + port))
        for v, out in (4, "main"), (6, "proton"):
            with Tunnels("p", HOST[v], 10000, target) as t:
                t.reach(f"two inbounds with the same port: over IPv{v}", target, out)
        case("LST-05")
        for a in "127.0.0.1", "::1":
            reconfigured(kept.replace("address = 127.0.0.1", f"address = {a}"))
            want = [("tcp", f"[{a}]" if ":" in a else a)]; got = until(lambda: listening(7799), want, 10)
            check(f"monitor page: listens on {a} only", got == want, got)
            s = socket.create_connection((a, 7799), timeout=3)
            s.sendall(f"GET / HTTP/1.1\r\nHost: {'[::1]' if ':' in a else a}:7799\r\n\r\n".encode())
            got = s.recv(100).split(b"\r\n")[0].decode(); s.close()
            check(f"monitor page: served on {a}", got.startswith("HTTP/1.1 200"), got)
    finally:
        reconfigured(kept)


CAPS = {"SETGID": 6, "SETUID": 7, "NET_BIND_SERVICE": 10, "NET_ADMIN": 12, "NET_RAW": 13, "PERFMON": 38, "BPF": 39}


def status(pid):
    got = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
    may = {k: {n for n, bit in CAPS.items() if int(got[k], 16) >> bit & 1} | ({"others"} if int(got[k], 16) & ~sum(1 << b for b in CAPS.values()) else set())
           for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
    return got, may


def main_caps():
    return status(sh(f"systemctl show -P MainPID {rig.daemon}"))[1]["CapPrm"]


def remembers(pid, *secrets):
    """Mappings of the process that contain one of these secrets."""
    found = []
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in open(f"/proc/{pid}/maps"):
            first, last = (int(a, 16) for a in line.split()[0].split("-"))
            if line.split()[1].startswith("rw"):
                try:
                    found += [line.split()[-1] for s in secrets if s in os.pread(mem.fileno(), last - first, first)]
                except OSError:
                    pass
    return found


def shut_in(key):
    """Verify in /proc that the processes are sandboxed."""
    for user in USERS:
        pids = [int(p) for p in sh(f"pgrep -f '^{user} '").split()]
        who = pwd.getpwnam(user)
        check(f"{user}: {'it and its helper' if user == CLIENT_USER else 'one process'}", len(pids) == 1 + (user == CLIENT_USER), pids)
        for pid in pids:
            helper = pid != pid_of(user)
            name = f"{user}: {'the helper' if helper else 'the process'}:"
            got, may = status(pid)
            check(f"{name} runs as its user, without other groups", (got["Uid"].split(), got["Gid"].split(), got["Groups"].split()) == ([str(who.pw_uid)] * 4, [str(who.pw_gid)] * 4, []),
                  {k: got[k] for k in ("Uid", "Gid", "Groups")})
            want = {"NET_RAW", "NET_BIND_SERVICE"} if helper else set()
            check(f"{name} capabilities", all(may[k] == want for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")), may)
            check(f"{name} no_new_privs and a seccomp filter", (got["NoNewPrivs"], got["Seccomp"]) == ("1", "2"), (got["NoNewPrivs"], got["Seccomp"]))
            open_ = sorted({re.sub(r":\[.*", "", os.readlink(f"/proc/{pid}/fd/{f}")) for f in os.listdir(f"/proc/{pid}/fd")})
            check(f"{name} open files: only sockets and anonymous inodes", set(open_) <= {"socket", "anon_inode"} and
                  not re.search("bpf|btf", sh(f"cat /proc/{pid}/fdinfo/* | grep -E '^(prog|map|link|btf)_'")), open_)
            check(f"{name} only root can read its /proc files, no core dumps", os.stat(f"/proc/{pid}/environ").st_uid == 0 and
                  re.search(r"^Max core file size +0 +0 ", open(f"/proc/{pid}/limits").read(), re.M) is not None, os.stat(f"/proc/{pid}/environ").st_uid)
            env = open(f"/proc/{pid}/environ").read()
            check(f"{name} environment: only the journal, no key", re.fullmatch(r"JOURNAL_STREAM=\d+:\d+\0", env) is not None and key not in open(f"/proc/{pid}/cmdline").read(), env)
    got = {(who, f): at((None, None), read_as, pwd.getpwnam(who).pw_uid, f) for who in ("nobody", *USERS) for f in (KEY, "/sys/fs/bpf")}
    check("the key file is not readable by any of them", all(got[who, KEY] == "EACCES" for who in ("nobody", *USERS)), got)
    check("the key is not in any file written by bpfroute", not sh(f"grep -laF '{key}' /run/bpfroute/*"), sh("ls -l /run/bpfroute"))
    others = {p: open(f"/proc/{p}/comm").read().strip() for p in sh("cat /sys/fs/cgroup/system.slice/bpfroute.service/cgroup.procs").split()
              if not re.match("bpfroute-", open(f"/proc/{p}/cmdline").read())}
    check("the key is found in the memory of the server", remembers(pid_of(SERVER_USER), base64.b64decode(key)), "")
    found = {p: remembers(p, key.encode(), base64.b64decode(key)) for p in others}
    check("but not in that of the daemon or the monitor", len(others) == 2 and not any(found.values()), (others, found))
    check("the key is not in the journal", key not in sh("journalctl -o cat -u bpfroute"), "")
    got = main_caps()
    check("bpfroute has the four capabilities that they need and its own three", got == set(CAPS), got)
    got = sh("systemd-analyze security bpfroute | tail -1")
    check("systemd-analyze security: OK", float(re.search(r": ([\d.]+) ", got).group(1)) < 5, got)


def foreign(text):
    """A configuration that uses external clients instead of the built-in ones.
    """
    return re.sub(r"type = shadowsocks\n\t\tserver = .*\n\t\tserver_port = .*\n\t\tkey = .*\n", "type = tproxy\n\t\towner = ss-local\n", text)


def raw(dst, port, data):
    s = socket.socket(fam(dst)); s.settimeout(T)
    try:
        s.connect((dst, port)); s.sendall(data); return "answered" if s.recv(300) else "closed"
    except OSError as e:
        return name(e)


def replayed(ahead):
    """Send the same request before and after a restart, from a device whose
    clock is ahead by this many seconds."""
    key = base64.b64decode(open(KEY).read())
    first, _, _ = wire.request(key, (FOREIGN[4], 80), b"\n", ts=ahead)
    before = at(("p", None), raw, HOST[4], 10000, first)
    restart()
    until(lambda: bool(pid_of(SERVER_USER)), True, 20)
    after = at(("p", None), raw, HOST[4], 10000, first)
    wait = time.time() + ahead + 1
    while time.time() < wait:
        time.sleep(0.1)
    fresh, _, _ = wire.request(key, (FOREIGN[4], 80), b"\n")
    return before, after, at(("p", None), raw, HOST[4], 10000, fresh)


def tests_services():
    section("21  Shadowsocks processes: privileges and lifetime")
    if not OWN:
        return print("# skipped: env.sh was run without OWN=1")
    ok, pids = settled()
    if not check_own(ok, pids):
        return
    conf = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    before = open(conf).read()
    key = open(KEY).read().strip()
    case("SSS-01")
    shut_in(key)

    case("SSS-02")
    held = Held(HOST_DEFAULT, FOREIGN[4]), Held(HOST_DEFAULT, FOREIGN[6])
    direct = Held(HOST_DEFAULT, CN[4])
    restart()
    ok, pids = settled(last=pids)
    check("bpfroute restarted: both processes are replaced", ok, pids)
    got = [sh(f"ss -Hnt state established 'sport = :{h.port}'") for h in (*held, direct)]
    check("connections through a client are closed, others continue", not got[0] and not got[1] and got[2], got)
    [h.end() for h in (*held, direct)]
    for v in (4, 6):
        reach("host", HOST_DEFAULT, FOREIGN[v], 80, "main")

    case("SSS-17")
    mode = os.stat("/run/bpfroute/newest-request")
    check("the state kept for the next server is readable only by root", (mode.st_uid, mode.st_mode & 0o777, mode.st_size) == (0, 0o600, 8), mode)
    first, second, fresh = replayed(5)
    check("request from a device whose clock is ahead: answered", first == "answered", first)
    check("same request after a restart: refused", second == "ECONNRESET", second)
    check("newer request: answered", fresh == "answered", fresh)
    ok, pids = settled()

    case("SSS-03")
    kept = reconfigured(lambda t: t.replace("server = 45.76.1.2\n", "server = 45.76.3.2\n"))
    ok, pids = settled(last=pids)
    check("another server in an outbound: the client is running", ok, pids)
    for v in (4, 6):
        got = at(HOST_DEFAULT, tcp, FOREIGN[v], 80); check(f"and uses the new server, {FOREIGN[v]}", via(got, "proton", FOREIGN[v], 80), got)
    other = base64.b64encode(os.urandom(32)).decode()
    with open(KEY.replace("test", "other"), "w") as f:
        os.fchmod(f.fileno(), 0o600); f.write(other + "\n")
    reconfigured(kept.replace("key = test.key", "key = other.key", 1))
    ok, pids = settled(last=pids)
    check("another key in an inbound: the server is running", ok, pids)
    reach("client not affected: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), key=other) as t:
        t.reach("with the new key", (FOREIGN[4], 80), "main")
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80)) as t:
        got = t.ask((FOREIGN[4], 80)); check("with the old key: no response", "src=" not in got, got)

    case("SSS-04")
    without = re.sub(r"\ninbound \{.*?\n\}\n", "\n", kept, flags=re.S)
    without = re.sub(r"\n\tinbound\(proton\) -> proton\n", "\n", without)
    without = re.sub(r"\n\tinbound\(main, proton\) \{.*?\n\t\}\n", "\n", without, flags=re.S)
    reconfigured(without)
    ok, pids = settled([CLIENT_USER])
    check("no inbound: no server, the client is running", ok, pids)
    got = sh("bpftool prog show name take_option")
    check("and the setsockopt() program is not loaded", not got, got)
    reach("host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    reconfigured(foreign(kept))
    ok, pids = settled([SERVER_USER]); got = main_caps()
    check("external clients: only the server is running", ok, pids)
    check("and bpfroute has dropped the capability that only a client needs", got == set(CAPS) - {"NET_RAW"}, got)
    reconfigured(foreign(without))
    ok, pids = settled([]); got = main_caps()
    check("no inbound and external clients: no processes", ok, pids)
    check("bpfroute has its own capabilities and those for starting the monitor", got == {"BPF", "PERFMON", "NET_ADMIN", "SETUID", "SETGID"}, got)
    reconfigured(re.sub(r"\tmonitor \{.*?\n\t\}\n", "", foreign(without), flags=re.S))
    got = until(main_caps, {"BPF", "PERFMON", "NET_ADMIN"}, 20)
    check("no monitor either: only its own capabilities", got == {"BPF", "PERFMON", "NET_ADMIN"}, got)
    reconfigured(kept)
    ok, pids = settled()
    check("original configuration: both are running", ok, pids)

    case("SSS-05")
    time.sleep(10)
    log = Journal()
    for u in USERS:
        sh(f"kill -KILL {pids[u]}")
    ok, pids = settled(last=pids)
    check("killed: restarted", ok, pids)
    want = {("warning", f"shadowsocks: {w}: terminated by signal SIGKILL, restarting in 1 s") for w in ("server", "client")}
    check("logged", log.until(lambda _: want <= set(log.proxies)), log.proxies)
    reach("after that: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    away(CLIENT_USER)
    check("the client is stopped, the server is running", settled([SERVER_USER])[0], "")
    refused("client stopped: host", HOST_DEFAULT, FOREIGN[4], 80, ("tcp",))
    refused("client stopped: host", HOST_DEFAULT, FOREIGN[4], 80, ("udp",), prompt=False)
    reach("client stopped: host", HOST_DEFAULT, CN[4], 80, "direct")
    again(CLIENT_USER)
    reach("client running again: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    sh(f"kill -STOP {pid_of(SERVER_USER)}")
    got = leave("KILL")
    check(f"bpfroute killed ({got}): both exit, including one that is stopped by a signal", settled([])[0], "")
    refused("bpfroute killed: host", HOST_DEFAULT, FOREIGN[6], 80, ("tcp",))
    reach("bpfroute killed: host", HOST_DEFAULT, CN[6], 80, "direct")
    back()
    check("bpfroute restarted: both are running", settled()[0], "")
    reach("after that: host", HOST_DEFAULT, FOREIGN[6], 80, "main")

    case("SSS-06")
    stop()
    ok, got = settled([])
    check("bpfroute stopped: no processes", ok, got)
    p = subprocess.Popen([rig.daemon], stderr=subprocess.PIPE, text=True)
    next(l for l in p.stderr if "server ready: " in l)
    ok, got = settled()
    check("started manually: both are running", ok, got)
    p.kill(); p.wait(); p.stderr.close()
    got = until(lambda: sh("pgrep -a -f '^bpfroute-'"), "", 10)
    check("killed, without systemd to clean up: both exit", not got, got)
    p = subprocess.Popen([rig.daemon], stderr=subprocess.DEVNULL); settled()
    p.send_signal(signal.SIGINT); p.wait()
    got = until(lambda: sh("pgrep -a -f '^bpfroute-'"), "", 10)
    check("started manually and interrupted: both exit", not got, got)
    sh("systemctl start bpfroute")
    ok, got = settled()
    check("bpfroute started: both are running", ok, got)
    for _ in range(5):
        sh("systemctl stop bpfroute; systemctl start bpfroute")
    ok, got = settled()
    check("stopped and started immediately, five times: both are running", ok, got)
    sh("systemctl restart bpfroute; until pgrep -f '^bpfroute-client '; do sleep 0.02; done; systemctl restart bpfroute")
    ok, got = settled()
    check("restarted while they are starting: both are running", ok, got)
    reach("after that: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    rig.relay = find_relay()

    case("SSS-09")
    named(kept)

    case("SSS-10")
    by_domain(kept)

    case("SSS-07")
    text = kept.replace("key = test.key", "key = gone.key", 1)
    open(conf, "w").write(text)
    got = sh("bpfroute check 2>&1; echo $?")
    check("missing key file: reported by check", got.endswith("\n1") and "gone.key: No such file" in got, got)
    os.chmod(KEY, 0o644); open(conf, "w").write(kept)
    got = sh("bpfroute check 2>&1; echo $?")
    check("key file readable by others: reported by check", got.endswith("\n1") and "chmod 600" in got, got)
    os.chmod(KEY, 0o600)
    check("restored: both are running", open(conf).read() == before and sh("bpfroute check >/dev/null 2>&1; echo $?") == "0", "")
    rig.relay = find_relay()


HOSTS = "/etc/hosts"


def leads_of(client, kind):
    """Server addresses to which the client of main is connected."""
    return {l.split()[-2].rsplit(":", 1)[0].strip("[]").removeprefix("::ffff:") for l in sh(f"ss -H{kind}np 'dport = :8388' | grep pid={client},").splitlines()} - set(EXIT["hk"].values())


def named(kept):
    """The server of main is given by a name in /etc/hosts, with changing
    addresses."""
    before, name = open(HOSTS).read(), "vps-main"
    daemon = lambda: sh("systemctl show -P MainPID bpfroute")
    fds = lambda pid: [os.readlink(f"/proc/{pid}/fd/{f}") for f in os.listdir(f"/proc/{pid}/fd")]
    of_pipe = lambda pid: {l for l in fds(pid) if l.startswith("pipe:")}

    def lines(*addresses):
        return before + "".join(f"{a}\t{name}\n" for a in addresses)

    def in_place(text):
        with open(HOSTS, "w") as f:
            f.write(text)

    def renamed(text):
        with open(HOSTS + ".new", "w") as f:
            f.write(text)
        os.rename(HOSTS + ".new", HOSTS)

    leads = lambda kind: leads_of(pid_of(CLIENT_USER), kind)
    try:
        check("addresses only: /etc is not watched, the client has no pipe",
              "anon_inode:inotify" not in fds(daemon()) and not of_pipe(pid_of(CLIENT_USER)), (fds(daemon()), fds(pid_of(CLIENT_USER))))
        opened = lambda: sh(f"strace -f -e trace=openat bpfroute check 2>&1 | grep -c {HOSTS}")
        got = opened(); check(f"and check does not read {HOSTS}", got == "0", got)
        in_place(lines(VPS[4], VPS[6]))
        log = Journal()
        reconfigured(kept.replace(f"server = {VPS[4]}\n", f"server = {name}\n"))
        there = settled(); pids = daemon(), there[1]
        check("server given by name: both are running", *there)
        got = opened(); check(f"check reads {HOSTS}", got == "1", got)
        check("the address is logged", log.until(lambda _: ("info", f"shadowsocks: outbound main: server {name} resolved to {VPS[4]} by {HOSTS}") in log.proxies), log.proxies)
        check("the client has a pipe, the server does not", (len(of_pipe(pid_of(CLIENT_USER))), len(of_pipe(pid_of(SERVER_USER)))) == (1, 0), fds(pid_of(CLIENT_USER)))
        flows = {f"{who} {kind} ipv{v}": (Flow(src, kind, FOREIGN[v]), v) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for kind in ("tcp", "udp") for v in (4, 6)}
        for k, (f, v) in flows.items():
            got = f.read(); check(f"{k} to {FOREIGN[v]} through main", f"src={EXIT['main'][v]}" in got, got)
        check("the first of the two lines is used", leads("u") == leads("t") == {VPS[4]}, (leads("u"), leads("t")))
        for how, write, new in (("rewritten in place, IPv6 first", in_place, 6), ("replaced by rename as sed -i and editors do, IPv4 only", renamed, 4), ("replaced, IPv6 only", renamed, 6)):
            log = Journal()
            write(lines(VPS[6], VPS[4]) if "first" in how else lines(VPS[new]))
            check(f"{how}: logged", log.until(lambda _: ("info", f"shadowsocks: outbound main: server {name} changed to {VPS[new]} by {HOSTS}") in log.proxies), log.proxies)
            got = until(lambda: leads("u"), {VPS[new]}, 5); check("UDP uses the new address", got == {VPS[new]}, got)
            for k, (f, v) in flows.items():
                got = f.again(); check(f"existing flow continues: {k} to {FOREIGN[v]}", f"src={EXIT['main'][v]}" in got, got)
            for who, src in ("host", HOST_DEFAULT), ("c1", C1):
                for v in (4, 6):
                    reach(f"{who}, new:", src, FOREIGN[v], 80, "main")
            held = Held(HOST_DEFAULT, FOREIGN[4]); got = until(lambda: leads("t"), {VPS[4], VPS[new]}, 10); held.end()
            check("new connections use the new address, existing ones keep theirs", got == {VPS[4], VPS[new]}, got)
            reach("other outbound: host", HOST_HK, FOREIGN[4], 80, "hk")
        check("no process was restarted", (daemon(), settled()[1]) == pids, pids)
        log = Journal()
        gone = ("warning", f"shadowsocks: outbound main: server {name} no longer in {HOSTS}, keeping {VPS[6]}")
        in_place(before + f"# {VPS[4]} {name}\n")
        check("name removed: warning", log.until(lambda _: gone in log.proxies), log.proxies)
        renamed(before)
        reach("the address is kept: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
        got = leads("u"); check("for UDP as well", got == {VPS[6]}, got)
        got = sh("bpfroute check 2>&1; echo $?")
        check("check reports that the name is missing", got.endswith("\n1") and f"outbound main: {name} is not in {HOSTS} and server_resolver is not set" in got, got)
        in_place(lines(VPS[4]))
        check("name added again: logged", log.until(lambda _: ("info", f"shadowsocks: outbound main: server {name} changed to {VPS[4]} by {HOSTS}") in log.proxies), log.proxies)
        check("one warning for the two changes before that", log.proxies.count(gone) == 1, log.proxies)
        renamed(lines(VPS[6]))      # restore the address used when the daemon started
        check("after another change of the address", log.until(lambda _: log.proxies.count(("info", f"shadowsocks: outbound main: server {name} changed to {VPS[6]} by {HOSTS}")) == 1), log.proxies)
        away_and_back(name, lines, in_place, renamed)
        renew(CLIENT_USER)
        reach("client killed: host", HOST_DEFAULT, FOREIGN[6], 80, "main")
        held = Held(HOST_DEFAULT, FOREIGN[4]); got = until(lambda: leads("t"), {VPS[6]}, 10); held.end()
        check("the new one uses the current address, not the initial one", got == {VPS[6]}, got)
        many_changes(pid_of(CLIENT_USER), daemon(), lines, in_place, leads)
        case("SSS-18")
        text = open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read()
        block = lambda out: re.search(r"^\t%s \{\n.*?^\t\}\n" % out, text[text.index("\noutbound {"):], re.M | re.S).group(0)
        main, hk = block("main"), block("hk")
        renamed(lines(VPS[4])); reconfigured(text.replace(main, "\0").replace(hk, main).replace("\0", hk))
        check("outbounds listed in another order: both are running", *settled())
        for how, v in (("started", 4), ("file changed", 6)):
            log = Journal(); renamed(lines(VPS[v]))
            if v == 6:
                log.until(lambda _: ("info", f"shadowsocks: outbound main: server {name} changed to {VPS[v]} by {HOSTS}") in log.proxies)
            for who, src, out in ("host", HOST_DEFAULT, "main"), ("hk-group", HOST_HK, "hk"), ("proton-group", HOST_PROTON, "proton"):
                reach(f"{how}: {who}", src, FOREIGN[4], 80, out)
        for f, _ in flows.values():
            f.close()
    finally:
        in_place(before)
        reconfigured(kept)


def away_and_back(name, lines, in_place, renamed):
    """Delete or rename the file, then create it as a link to an existing file.
    The address stays an IPv6 one."""
    gone = ("warning", f"shadowsocks: outbound main: server {name} no longer in {HOSTS}, keeping")
    now_at = lambda v: ("info", f"shadowsocks: outbound main: server {name} changed to {VPS[v]} by {HOSTS}")
    other = HOSTS + ".other"
    v = 6
    for how, go, come in (("deleted, then replaced by a hard link", lambda: os.unlink(HOSTS), lambda: os.link(other, HOSTS)),
                          ("renamed, then replaced by a symbolic link", lambda: os.rename(HOSTS, HOSTS + ".old"), lambda: os.symlink(other, HOSTS))):
        warning = gone[0], f"{gone[1]} {VPS[v]}"; v = 10 - v
        with open(other, "w") as f:
            f.write(lines(VPS[v]))
        log = Journal(); began = time.time(); go()
        check(f"{how}: warning that the name is missing", log.until(lambda _: warning in log.proxies), log.proxies)
        in_time(f"{how}: within the limit", log.when.get(warning, 0) - began, 3)
        reach(f"{how}: the address is kept: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
        began = time.time(); come()
        check(f"{how}: added again with the other address", log.until(lambda _: now_at(v) in log.proxies), log.proxies)
        in_time(f"{how}: added again within the limit", log.when.get(now_at(v), 0) - began, 3)
        check(f"{how}: no other messages", log.proxies == [warning, now_at(v)], log.proxies)
        renamed(lines(VPS[v]))      # regular file again, nothing left to retry
    pid = int(sh("systemctl show -P MainPID bpfroute"))
    slept = lambda: re.search(r"^voluntary_ctxt_switches:\s+(\d+)", open(f"/proc/{pid}/status").read(), re.M).group(1)
    log = Journal(); v = 10 - v
    before = slept(); os.rename(HOSTS, HOSTS + "~")
    while slept() == before:            # wait until the daemon has processed the rename
        time.sleep(0.01)
    in_place(lines(VPS[v]))
    log.until(lambda _: now_at(v) in log.proxies); time.sleep(4); log.read()
    check("saved by an editor that renames the old file first: new address, no warning", log.proxies == [now_at(v)], log.proxies)
    most = int(open("/proc/sys/fs/inotify/max_queued_events").read())
    log = Journal(); v = 10 - v; os.kill(pid, signal.SIGSTOP)
    for n in range(most // 2 + 1):      # two events: create, close
        open(f"/etc/bpfroute-test{n % 2}", "w").close()
        os.unlink(f"/etc/bpfroute-test{n % 2}")
    in_place(lines(VPS[v])); os.kill(pid, signal.SIGCONT)
    check("inotify queue overflow while the daemon is stopped: the new address is still used", log.until(lambda _: now_at(v) in log.proxies), log.proxies)
    sh(f"rm -f {other} {HOSTS}.old {HOSTS}~")
    if v != 6:
        renamed(lines(VPS[6])); log.until(lambda _: now_at(6) in log.proxies)


def by_domain(kept):
    """The server of main is given by a domain name that is not in /etc/hosts:
    SSS-10 to SSS-16."""
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    before, zone, far = open(HOSTS).read(), f"{RUN}/zone", sh(f"pgrep -f 'ssserver.*exit-xm.json'")
    daemon = lambda: sh("systemctl show -P MainPID bpfroute")
    sockets = lambda: sum(os.readlink(f"/proc/{daemon()}/fd/{f}").startswith("socket:") for f in os.listdir(f"/proc/{daemon()}/fd"))
    leads = lambda kind="u": leads_of(pid_of(CLIENT_USER), kind)
    asks = lambda name, of: ("info", f"shadowsocks: outbound main: server {name} not in {HOSTS}, client resolves it through {of}")
    at_by_dns = lambda name, *v: ("info", f"shadowsocks: client main: server {name} resolved to {', '.join(VPS[x] for x in v)}")

    def known(**names):
        """Set the records of the name: v4, v6 and TTL, or NXDOMAIN with none.
        """
        with open(zone + ".new", "w") as f:
            json.dump({k.replace("_", ".") + ".example.net": v for k, v in names.items()}, f)
        os.rename(zone + ".new", zone)

    def conf(name, resolver="direct", dns=None, behind=False):
        t = kept.replace(f"server = {VPS[4]}\n", f"server = {name}\n\t\tserver_resolver = {resolver}\n")
        block = f"\t{resolver} {{\n\t\ttype = direct\n\t\tdns  = {dns}\n\t}}\n"
        if dns:
            t = t.replace("\n}\n\nset {", f"\n{block}}}\n\nset {{") if behind else t.replace("\noutbound {\n", f"\noutbound {{\n{block}")
        return t

    def questions(name, all=rig.dnslog.new):
        return sorted((e["resolver"], e["src"], e["type"]) for e in all() if e["name"] == name)

    def everywhere(what):
        for who, src in ("host", HOST_DEFAULT), ("c1", C1):
            for v in (4, 6):
                reach(f"{what}: {who}", src, FOREIGN[v], 80, "main")
    both, was = [30, VPS[4], VPS[6]], sockets()
    try:
        log = Journal(); rig.dnslog.mark(); known(vps1=both)
        reconfigured(conf("vps1.example.net")); check("server given by domain name: both are running", *settled())
        everywhere("resolved by systemd-resolved")
        check("the daemon logs the resolver", log.until(lambda _: asks("vps1.example.net", "direct") in log.proxies), log.proxies)
        check("the client logs the addresses, IPv6 first", log.until(lambda _: at_by_dns("vps1.example.net", 6, 4) in log.proxies), log.proxies)
        got = leads(); check("IPv6 is used", got == {VPS[6]}, got)
        got = questions("vps1.example.net")
        check("queried directly at the system resolver", {g[:2] for g in got} == {("114.114.114.114", HOST[4])} and {g[2] for g in got} == {1, 28}, got)
        got = sockets(); check("the daemon has no additional sockets", got == was, (was, got))

        for where, behind, dns in ("before", False, THIRD), ("after", True, PUBLIC_DNS[0]):
            name = "vps2.example.net" if behind else "vps3.example.net"
            known(vps2=both, vps3=both); rig.dnslog.mark(); log = Journal(); stream = Stream()
            sh(f"kill -STOP {far}")
            try:
                reconfigured(conf(name, "asking", dns, behind)); check(f"server_resolver of type direct, {where} main: both are running", *settled())
                check("main is not usable: the name of its server is still resolved", log.until(lambda _: {asks(name, "asking"), at_by_dns(name, 6, 4)} <= set(log.proxies)), log.proxies)
            finally:
                sh(f"kill -CONT {far}")
            got = questions(name)
            check("the resolver is queried directly, once per type, regardless of the dns rules", got == [(dns, HOST[4], 1), (dns, HOST[4], 28)], got)
            everywhere(where)
            if behind:
                stream.s.close(); stream = Stream(); stream.read(); renew(CLIENT_USER)
                rows = stream.read(2, lambda rows: any(e["t"] == "begin" and e["dst"] == dns and e["relay"] for e in rows))
                got = [e for e in rows if e["t"] == "begin" and e["dst"] == dns]
                check("the monitor reports the query as one of the proxy, without a rule", bool(got) and all(e["relay"] and e["proxy"] and e["rule"] is None and e["proc"] == "shadowsocks" for e in got), got)
            stream.s.close()

        case("SSS-11")
        known(vps4=[30, None, VPS[6]])
        reconfigured(conf("vps4.example.net", "asking", THIRD)); check("both are running", *settled())
        pids = daemon(), settled()[1]
        flows = {f"{who} {kind} ipv{v}": (Flow(src, kind, FOREIGN[v]), v) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for kind in ("tcp", "udp") for v in (4, 6)}

        def goes_on(what):
            for k, (f, v) in flows.items():
                got = f.again(); check(f"{what}: existing flow continues: {k} to {FOREIGN[v]}", f"src={EXIT['main'][v]}" in got, got)
        for f, _ in flows.values():
            f.read()
        got = leads(); check("only an IPv6 address", got == {VPS[6]}, got)
        log = Journal(); now = ("info", f"shadowsocks: outbound main: server vps4.example.net changed to {VPS[4]} by {HOSTS}"); began = time.time()
        with open(HOSTS, "a") as f:
            f.write(f"{VPS[4]} vps4.example.net\n")
        check(f"added to {HOSTS}: logged", log.until(lambda _: now in log.proxies), log.proxies)
        in_time("within the limit", log.when.get(now, 0) - began, 3)
        got = until(leads, {VPS[4]}, 5); check("UDP uses the new address", got == {VPS[4]}, got)
        goes_on("address added"); everywhere("address added"); rig.dnslog.mark()
        time.sleep(33)
        got = questions("vps4.example.net"); check("no more queries, even after the TTL has expired", not got, got)
        log = Journal(); began = time.time(); known(vps4=[30, None, VPS[6]])
        with open(HOSTS, "w") as f:
            f.write(before)
        gone = ("info", f"shadowsocks: outbound main: server vps4.example.net no longer in {HOSTS}, client resolves it through asking")
        check("removed: logged, with the resolved address", log.until(lambda _: [gone, at_by_dns("vps4.example.net", 6)] == log.proxies), log.proxies)
        in_time("within the limit", log.when.get(at_by_dns("vps4.example.net", 6), 0) - began, 3)
        got = until(leads, {VPS[6]}, 5); check("UDP uses the new address", got == {VPS[6]}, got)
        goes_on("removed"); everywhere("removed")

        case("SSS-12")
        log = Journal(); known(vps4=[30, VPS[4], None]); told = at_by_dns("vps4.example.net", 4)
        check("the DNS record changes: used after the TTL has expired", log.until(lambda _: told in log.proxies, 45), log.proxies)
        got = until(leads, {VPS[4]}, 5); check("UDP uses the new address", got == {VPS[4]}, got)
        goes_on("changed record"); everywhere("changed record")
        check("no process was restarted", (daemon(), settled()[1]) == pids, pids)

        case("SSS-16")
        log = Journal(); known(vps4=[30, None, VPS[6]]); rig.dnslog.mark(); renew(CLIENT_USER)
        everywhere("client killed")
        got = questions("vps4.example.net"); check("the new one sends its own queries", got == [(THIRD, HOST[4], 1), (THIRD, HOST[4], 28)] and leads() == {VPS[6]}, (got, leads()))
        for f, _ in flows.values():
            f.close()

        case("SSS-13")
        known(vps5=both); log = Journal(); routes = lambda: [bool(sh(f"ip -{v} route show default dev eth0")) for v in (4, 6)]
        sh("ip link set eth0 down"); until(routes, [False, False], 10)
        try:
            open(path, "w").write(conf("vps5.example.net", "asking", THIRD))
            got = sh("bpfroute check >/dev/null 2>&1; echo $?; systemctl restart bpfroute; echo $?")
            check("no network: check succeeds, and the service starts", got == "0\n0", got)
            check("both are running", *settled())
            got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80); check("main fails", got.startswith("ERR"), got)
        finally:
            sh("ip link set eth0 up"); until(routes, [True, True], 30)
        # the route exists before the address leaves the tentative state (RFC
        # 4862, section 5.4), and until then the kernel selects an address of
        # another interface
        until(lambda: sh("ip -6 -o addr show dev eth0 tentative"), "", 30)
        rig.relay = find_relay()
        everywhere("network available, first connection")
        silent = "silent.example.net"       # this name gets no response
        reconfigured(conf(silent, "asking", THIRD)); check("resolver not responding: both are running", *settled())
        refused("resolver not responding: host", HOST_DEFAULT, FOREIGN[4], 80, prompt=False); refused("resolver not responding: c1", C1, FOREIGN[6], 80, prompt=False)
        for v in (4, 6):
            reach("resolver not responding: host", HOST_DEFAULT, CN[v], 80, "direct")

        case("SSS-14")
        open(path, "w").write(conf("vps6.example.net", "asking", THIRD)); rig.dnslog.mark()
        got = sh("strace -f -qq -e trace=socket bpfroute check 2>&1; echo $?")
        check("check succeeds without opening an internet socket", got.endswith("0") and "AF_INET" not in got and not questions("vps6.example.net"), got)
        for what, text, want in (("no server_resolver", conf("vps6.example.net").replace("\t\tserver_resolver = direct\n", ""), f"vps6.example.net is not in {HOSTS} and server_resolver is not set"),
                                 ("an address", conf("vps6.example.net", THIRD), f"unknown outbound '{THIRD}'"), ("outbound of type tproxy", conf("vps6.example.net", "hk"), "outbound hk is not of type direct"),
                                 ("dns = none", conf("vps6.example.net", "asking", "none"), "outbound asking has dns = none")):
            open(path, "w").write(text)
            got = sh("bpfroute check 2>&1; echo $?"); check(f"check: {what}: reported", got.endswith("\n1") and want in got, got)

        case("SSS-15")
        log = Journal(); began = time.time(); reconfigured(conf("none.example.net", "asking", THIRD)); check("nonexistent name: both are running", *settled())
        refused("nonexistent name: host", HOST_DEFAULT, FOREIGN[4], 80, prompt=False)
        warning = ("warning", "shadowsocks: client main: failed to resolve server none.example.net: no such name")
        check("warning with the reason", log.until(lambda _: warning in log.proxies, 60), log.proxies)
        took = log.when.get(warning, 0) - began
        check("after 30 seconds, not immediately", 30 <= took <= 40, took)
        refused("nonexistent name: host", HOST_DEFAULT, FOREIGN[6], 80, prompt=False)
        known(none=both); everywhere("name added")
        log.read(); check("one warning in total", log.proxies.count(warning) == 1 and at_by_dns("none.example.net", 6, 4) in log.proxies, log.proxies)
    finally:
        with open(HOSTS, "w") as f:
            f.write(before)
        if os.path.exists(zone):
            os.unlink(zone)
        reconfigured(kept)


def many_changes(client, daemon, lines, write, leads):
    """Change the address while the client is stopped, until the pipe to it
    fills up."""
    end = next(f"/proc/{client}/fd/{f}" for f in os.listdir(f"/proc/{client}/fd") if os.readlink(f"/proc/{client}/fd/{f}").startswith("pipe:"))
    pipe = os.open(end, os.O_RDONLY | os.O_NONBLOCK)
    memory = lambda: int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{daemon}/status").read()).group(1))

    def waiting():
        n = bytearray(4); fcntl.ioctl(pipe, 0x541B, n)      # FIONREAD
        return struct.unpack("i", n)[0]
    flow = Flow(HOST_DEFAULT, "udp", FOREIGN[4]); flow.read()
    os.kill(client, signal.SIGSTOP)
    most, used, i = waiting(), memory(), 0
    while i < 20000:
        i += 1
        write(lines(VPS[4 if i % 2 else 6]))
        end = time.time() + 10
        while (now := waiting()) == most and time.time() < end:
            time.sleep(0.001)
        if now <= most:     # the pipe was drained, or nothing was written
            break
        most = now
        if i == 100:
            used = memory()
    now = until(waiting, 32, 5)     # the two addresses, once each
    more = memory() - used
    check("changes are written until the pipe is full, then the unread ones are replaced", (most, now) == (65536, 32), (i, most, now))
    check("the memory of the daemon does not grow", more < 100, f"{more} KB after {i} changes")
    write(lines("192.0.2.9")); until(waiting, 64, 10)
    write(lines(VPS[6])); got = until(waiting, 96, 10); check("two more changes are queued", got == 96, got)
    os.kill(client, signal.SIGCONT); os.close(pipe)
    got = flow.again(); check("client resumed: existing flow continues", f"src={EXIT['main'][4]}" in got, got)
    got = until(lambda: leads("u"), {VPS[6]}, 10)
    check("and uses the last address", got == {VPS[6]}, got); flow.close()


def read_as(uid, path):
    os.setgroups([]); os.setgid(65534); os.setuid(uid)
    try:
        open(path).close(); return "read"
    except OSError as e:
        return name(e)
