"""The servers and the clients of shadowsocks that bpfroute runs itself; env.sh with OWN=1."""
import base64, pwd, stat

from lib import *
from t_monitor import Stream
from t_socket import world_at

SERVICES = "bpfroute-server", "bpfroute-client"
FILES = {s: f"/run/bpfroute/{s.split('-')[1]}.conf" for s in SERVICES}
KEY = "/etc/bpfroute/test.key"
HOTSPOT = "192.168.66.1"
DEVICE = "192.168.66.10"
OTHER, THIRD = {4: "8.8.4.4", 6: "2606:4700:4700::1111"}, "1.0.0.1"
SOL, ORIGIN = 0x62706672, 1     # src/bpf/origin.h


def invocation(service):
    return sh(f"systemctl show -P InvocationID {service}")


def state(service):
    return sh(f"systemctl show -P ActiveState {service}")


def settled(want="active", services=SERVICES):
    """Whether these services are so, and stay so."""
    got = None
    for _ in range(60):
        got = {s: state(s) for s in services}
        if all(v == want for v in got.values()):
            time.sleep(1.5)
            again = {s: state(s) for s in services}
            return all(v == want for v in again.values()), again
        time.sleep(0.25)
    return False, got


class Tunnels:
    """A device with a client of shadowsocks-rust: a local port for each target, which apps on it use."""
    def __init__(self, ns, server, port, *targets, key=None, socks=1090):
        name = f"{RUN}/tunnels-{ns}-{socks}"
        json.dump({"locals": [{"local_address": "127.0.0.1", "local_port": socks, "mode": "tcp_and_udp"}], "server": server, "server_port": port,
                   "method": "2022-blake3-aes-256-gcm", "password": key or open(KEY).read().strip(), "mode": "tcp_and_udp", "no_delay": True}, open(name, "w"))
        here = os.path.dirname(os.path.abspath(__file__))
        specs = [f"{7201 + i},{host},{to}" for i, (host, to) in enumerate(targets)]
        self.src, self.ports = (ns, None), {t: 7201 + i for i, t in enumerate(targets)}
        log = open(name + ".log", "w")
        self.all = [subprocess.Popen(["ip", "netns", "exec", ns, *what], stdout=log, stderr=log) for what in
                    (["sslocal", "--log-without-time", "-c", name], ["python3", f"{here}/phone.py", str(socks), *specs])]
        time.sleep(2)

    def ask(self, target, proto="tcp"):
        port = self.ports[target]
        return at(self.src, tcp, "127.0.0.1", port, b"\n") if proto == "tcp" else at(self.src, udp, "127.0.0.1", port)

    def reach(self, who, target, out, dst=None, protos=("tcp", "udp")):
        """dst: the addresses of a target that is a name; the server takes any"""
        for proto in protos:
            got = self.ask(target, proto)
            check(f"{who} {proto} {target[0]}:{target[1]} -> {out}", any(via(got, out, a, target[1]) for a in dst or target[:1]), got)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for p in self.all:
            p.kill(); p.wait()


def tests_inbound():
    section("20  inbounds: what a device sends through the server is judged as the traffic of that device")
    if not OWN:
        return print("# left out: env.sh had no OWN=1")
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
            case("INB-02")
            far.reach("by its address:", (OTHER[4], 80), "proton")
            near.reach("by its MAC address:", (OTHER[4], 80), "hk"); near.reach("by its MAC address:", (OTHER[6], 80), "hk")
            far.reach("by an IPv6 address that it does not come from:", (THIRD, 80), "main")
            near.reach("not by the address of another device, nor by the user of the server:", (FOREIGN[4], 7), "main")
            for proto in "tcp", "udp":
                rig.world.mark(); got = far.ask((FOREIGN[4], 7), proto); leaked = [e for e in rig.world.new() if e.get("dst") == f"{FOREIGN[4]}:7"]
                check(f"by inbound and address, {proto}: rejected", "src=" not in got and not leaked, (got, leaked))
            case("INB-03")
            far.reach("a name:", ("www.reddit.com", 80), "proton", LEARNED.values())
            near.reach("the other device, another name of the same address:", ("shared.example.com", 80), "main", LEARNED.values())
            far.reach("the first one again:", ("www.reddit.com", 80), "proton", LEARNED.values())
            got = [e for e in rig.dnslog.new() if e["name"] in ("www.reddit.com", "shared.example.com")]
            check("the names were asked for at the resolvers of their outbounds",
                  {(e["name"], e["resolver"]) for e in got} == {("www.reddit.com", PROTON_DNS[4]), ("shared.example.com", PUBLIC_DNS[0])}, got)
            case("INB-04")
            monitored(far, near, mac)
            case("INB-05")
            for t in (HOTSPOT, 22), ("127.0.0.1", 22):
                got = near.ask(t); check(f"an address of this host, {t[0]}: refused", got in ("closed", "ERR ECONNRESET"), got)
        case("INB-01")
        with Tunnels("p", HOST[6], 10000, (THIRD, 80), (FOREIGN[4], 80), (FOREIGN[6], 80)) as far:
            far.reach("over IPv6, by its address:", (THIRD, 80), "hk")
            far.reach("over IPv6:", (FOREIGN[4], 80), "main"); far.reach("over IPv6:", (FOREIGN[6], 80), "main")
        with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), key=base64.b64encode(bytes(32)).decode()) as far:
            for proto in "tcp", "udp":
                got = far.ask((FOREIGN[4], 80), proto); check(f"with another key, {proto}: nothing", "src=" not in got, got)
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
    far.ask((FOREIGN[4], 80)); near.ask((FOREIGN[4], 80), "udp"); near.ask(("shared.example.com", 80))
    seen = stream.read(2)
    begun = [e for e in seen if e["t"] == "begin"]
    for who, proto, src, device in (("from the internet", "tcp", "99.99.99.2", None), ("from the hotspot", "udp", DEVICE, mac)):
        got = [e for e in begun if e["dst"] == FOREIGN[4] and e["proto"] == proto and e["src"] == src]
        e = got[0] if got else {}
        check(f"{who}: the device, its address, the inbound; no process",
              len(got) == 1 and e["dir"] == "lan" and e["inbound"] == "main" and e["mac"] == device and e["proc"] is e["if"] is None and e["sport"], got or begun)
    got = [e for e in seen if e["t"] == "dns" and e["name"] == "shared.example.com"]
    check("the query for the name: of the device too", bool(got) and all((e["dir"], e["src"], e["inbound"], e["mac"]) == ("lan", DEVICE, "main", mac) for e in got), got)
    got = [e for e in begun if e["dst"] in LEARNED.values()]
    check("the connection to the name: with the name", bool(got) and got[0]["name"] == "shared.example.com", got)
    ends = {e["id"] for e in seen + stream.read(1) if e["t"] == "end"}
    check("the TCP connections: their ends", all(e["id"] in ends for e in begun if e["proto"] == "tcp" and e["dir"] == "lan"), (begun, ends))
    check("every event as doc/monitor.md has it", not Stream.wrong, Stream.wrong[:3])


def declare(uid, inbound=b"main", size=56, kind=socket.SOCK_STREAM, option=ORIGIN, connected=False, level=SOL):
    """What the kernel says to somebody who names a device."""
    s = socket.socket(socket.AF_INET, kind)
    if connected:
        s.setblocking(False); s.connect_ex((FOREIGN[4], 80))
    os.setgroups([]); os.setgid(65534); os.setuid(uid)
    addr = bytes(10) + b"\xff\xff" + socket.inet_aton("99.99.99.2")
    value = (addr + struct.pack("!H", 5) + bytes(6) + inbound.ljust(32, b"\0")).ljust(size, b"\0")[:size]
    try:
        s.setsockopt(level, option, value); return "taken"
    except OSError as e:
        return name(e)


def declarations():
    server, client = (pwd.getpwnam(s).pw_uid for s in SERVICES)
    here = (None, None)
    for what, want, args in (
            ("the server", "taken", dict(uid=server)), ("the server, udp", "taken", dict(uid=server, kind=socket.SOCK_DGRAM)),
            ("the client", "EPERM", dict(uid=client)), ("anybody", "EPERM", dict(uid=65534)), ("root", "EPERM", dict(uid=0)),
            ("an inbound that there is not", "EINVAL", dict(uid=server, inbound=b"nothing")), ("no inbound", "EINVAL", dict(uid=server, inbound=b"")),
            ("a name without its end", "EINVAL", dict(uid=server, inbound=b"main" * 8)),
            ("too short", "EINVAL", dict(uid=server, size=55)), ("too long", "EINVAL", dict(uid=server, size=57)), ("a page and more", "EINVAL", dict(uid=server, size=5000)),
            ("another option", "ENOPROTOOPT", dict(uid=server, option=2)), ("another level", "ENOPROTOOPT", dict(uid=server, level=SOL + 1)),
            ("a connection that is begun", "EINVAL", dict(uid=server, connected=True))):
        got = at(here, lambda a: declare(**a), args)
        check(f"names a device: {what}: {want}", got == want, got)


def the_ports():
    """Numbers that a server and a client listen on, as ports of other hosts and for other programs."""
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
    for state in "there", "not there":
        for proto in "udp", "tcp", "mptcp":
            got = at(HOST_DEFAULT, takes_port, proto, 10000)
            check(f"somebody else binds the server's port over {proto}, the server is {state}: refused", got.startswith("ERR"), got)
        away("bpfroute-server")
    again("bpfroute-server")


def tests_services():
    section("21  the services of shadowsocks: what they may, when they start, end and stay")
    if not OWN:
        return print("# left out: env.sh had no OWN=1")
    ok, got = settled()
    if not check_own(ok, got):
        return
    conf = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    before = open(conf).read()
    key = open(KEY).read().strip()
    case("SSS-01")
    for s, path in FILES.items():
        st = os.stat(path)
        check(f"{s}: only root may read its configuration", (st.st_uid, stat.S_IMODE(st.st_mode)) == (0, 0o600), oct(st.st_mode))
        pids = sh(f"cat /sys/fs/cgroup/system.slice/{s}.service/cgroup.procs").split()
        user = pwd.getpwnam(s).pw_uid
        for pid in pids:
            status = dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)
            main = pid == sh(f"systemctl show -P MainPID {s}")
            check(f"{s}: {'the process' if main else 'its helper'}: user, privileges",
                  status["Uid"].split() == [str(user)] * 4 and status["NoNewPrivs"] == "1" and (not main or not int(status["CapPrm"], 16) | int(status["CapAmb"], 16))
                  and int(status["CapPrm"], 16) & ~(1 << 10 | 1 << 13) == 0, {k: status[k] for k in ("Uid", "CapPrm", "CapAmb", "NoNewPrivs")})
            told = open(f"/proc/{pid}/environ").read() + open(f"/proc/{pid}/cmdline").read()
            check(f"{s}: the key is not in what others can see of it", key not in told, "")
        got = {who: at((None, None), read_as, pwd.getpwnam(who).pw_uid, f) for who in ("nobody", *SERVICES) for f in (path, KEY)}
        check(f"{s}: neither its file nor the key can be read by others", set(got.values()) == {"EACCES"}, got)
    check("the journal has no key", key not in sh("journalctl -o cat -u bpfroute -u bpfroute-server -u bpfroute-client"), "")
    got = {s: sh(f"systemd-analyze security {s} | tail -1") for s in SERVICES}
    check("systemd-analyze security: OK", all(float(re.search(r": ([\d.]+) ", g).group(1)) < 2.5 for g in got.values()), got)

    case("SSS-02")
    ids = {s: invocation(s) for s in SERVICES}
    held = Held(HOST_DEFAULT, FOREIGN[4]), Held(HOST_DEFAULT, FOREIGN[6])
    sh("systemctl restart bpfroute"); time.sleep(2)
    check("bpfroute starts again: both go on", ids == {s: invocation(s) for s in SERVICES}, ids)
    got = [sh(f"ss -Hnt state established 'sport = :{h.port}'") for h in held]
    check("connections through a client go on", all(got), got)
    [h.end() for h in held]
    reach("host", HOST_DEFAULT, FOREIGN[4], 80, "main")

    case("SSS-03")
    kept = reconfigured(lambda t: t.replace("server = 45.76.1.2:8388", "server = 45.76.3.2:8388"))
    ok, got = settled()
    check("another server for an outbound: only the client is started again",
          ok and invocation(SERVICES[0]) == ids[SERVICES[0]] and invocation(SERVICES[1]) != ids[SERVICES[1]], got)
    for v in (4, 6):
        got = at(HOST_DEFAULT, tcp, FOREIGN[v], 80); check(f"it goes by the new one, {FOREIGN[v]}", via(got, "proton", FOREIGN[v], 80), got)
    reconfigured(kept); settled(); ids = {s: invocation(s) for s in SERVICES}
    reach("as before: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    other = base64.b64encode(os.urandom(32)).decode()
    with open(KEY.replace("test", "other"), "w") as f:
        os.fchmod(f.fileno(), 0o600); f.write(other + "\n")
    reconfigured(kept.replace("key = test.key", "key = other.key", 1))
    ok, got = settled()
    check("another key for an inbound: only the server is started again", ok and invocation(SERVICES[1]) == ids[SERVICES[1]] and invocation(SERVICES[0]) != ids[SERVICES[0]], got)
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), key=other) as t:
        t.reach("with the new key", (FOREIGN[4], 80), "main")
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80)) as t:
        got = t.ask((FOREIGN[4], 80)); check("with the old key: nothing", "src=" not in got, got)
    reconfigured(kept); settled(); ids = {s: invocation(s) for s in SERVICES}

    case("SSS-04")
    without = re.sub(r"\ninbound \{.*?\n\}\n", "\n", kept, flags=re.S)
    without = re.sub(r"\n\tinbound\(proton\) -> proton\n", "\n", without)
    without = re.sub(r"\n\tinbound\(main, proton\) \{.*?\n\t\}\n", "\n", without, flags=re.S)
    reconfigured(without)
    ok, got = settled("inactive", SERVICES[:1])
    check("no inbound any more: no server, no file", ok and not os.path.exists(FILES[SERVICES[0]]), got)
    check("the client goes on", invocation(SERVICES[1]) == ids[SERVICES[1]] and state(SERVICES[1]) == "active", state(SERVICES[1]))
    got = sh("bpftool prog show name take_origin")
    check("nor the program in the kernel that hears the server", not got, got)
    reconfigured(kept)
    ok, got = settled()
    check("an inbound again: the server too", ok, got)

    case("SSS-05")
    ids = {s: invocation(s) for s in SERVICES}
    for s in SERVICES:
        sh(f"systemctl kill -s KILL {s}")
    time.sleep(1)
    ok, got = settled()
    check("killed: started again", ok and all(invocation(s) != ids[s] for s in SERVICES), got)
    reach("then host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    away("bpfroute-client")
    refused("no client: host", HOST_DEFAULT, FOREIGN[4], 80, ("tcp",))
    refused("no client: host", HOST_DEFAULT, FOREIGN[4], 80, ("udp",), prompt=False)
    again("bpfroute-client")
    reach("a client again: host", HOST_DEFAULT, FOREIGN[4], 80, "main")
    ids = {s: invocation(s) for s in SERVICES}
    got = leave("KILL")
    reach(f"bpfroute killed ({got}): host", HOST_DEFAULT, FOREIGN[6], 80, "main")
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80)) as t:
        t.reach("bpfroute killed: a device", (FOREIGN[4], 80), "main")
    back(); time.sleep(2)
    check("bpfroute is back: both went on", ids == {s: invocation(s) for s in SERVICES}, ids)

    case("SSS-06")
    stop()
    ok, got = settled("inactive")
    check("bpfroute stops: both stop, no file is left", ok and not any(map(os.path.exists, FILES.values())), (got, sh("ls /run/bpfroute")))
    sh("systemctl start bpfroute-server bpfroute-client")
    check("by themselves they do not start", settled("inactive")[0], got)
    sh("systemctl start bpfroute")
    ok, got = settled()
    check("bpfroute starts: both start", ok, got)
    for _ in range(5):
        sh("systemctl stop bpfroute; systemctl start bpfroute")
    ok, got = settled()
    check("stopped and started again at once, five times: both are there", ok, got)
    sh("systemctl stop bpfroute; systemctl start bpfroute; until systemctl is-active -q bpfroute-client; do sleep 0.05; done; systemctl stop bpfroute; systemctl start bpfroute")
    ok, got = settled()
    check("stopped and started again when they had just begun: both are there", ok, got)
    reach("then host", HOST_DEFAULT, FOREIGN[4], 80, "main")

    case("SSS-07")
    text = kept.replace("key = test.key", "key = gone.key", 1)
    open(conf, "w").write(text)
    got = sh("bpfroute check 2>&1; echo $?")
    check("a key that is not there: check says so", got.endswith("\n1") and "gone.key: No such file" in got, got)
    os.chmod(KEY, 0o644); open(conf, "w").write(kept)
    got = sh("bpfroute check 2>&1; echo $?")
    check("a key that others can read: check says so", got.endswith("\n1") and "chmod 600" in got, got)
    os.chmod(KEY, 0o600)
    case("SSS-08")
    switched(conf, kept)
    check("everything as before", open(conf).read() == before and sh("bpfroute check >/dev/null 2>&1; echo $?") == "0", "")
    rig.relay = find_relay()


def switched(conf, own):
    """Back to shadowsocks-rust and here again, with the commands of doc/shadowsocks.md."""
    text = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../doc/shadowsocks.md")).read()
    there, home = re.findall(r"sudo (sh -c '[^']*systemctl [^']*')", text)
    home = home.replace("shadowsocks-rust-local@main shadowsocks-rust-server@main", "shadowsocks-rust-local@main shadowsocks-rust-local@hk "
                        "shadowsocks-rust-local@proton shadowsocks-rust-server@main shadowsocks-rust-server@proton").replace("enable --now", "start")
    rust = re.sub(r"\ninbound \{.*?\n\}\n", "\n", own, flags=re.S).replace("\n\tinbound(proton) -> proton\n", "\n").replace("inbound(main, proton)", "skgid(ss-server)")
    rust = re.sub(r"type = shadowsocks\n\t\tserver = .*\n\t\tkey = .*\n", "type = tproxy\n\t\towner = ss-local\n", rust)
    open(conf + ".rust", "w").write(rust)
    for what, command, proc in ("back with one command", home, "ssserver"), ("here again", there.replace("disable --now", "stop"), "shadowsocks"):
        if proc == "shadowsocks":
            open(conf, "w").write(own)
        sh(command); time.sleep(3)
        if proc == "shadowsocks":
            sh("systemctl start shadowsocks-rust-local@proton"); time.sleep(1)
        got = settled("active" if proc == "shadowsocks" else "inactive")
        check(f"{what}: who is there", got[0] and proc in sh("ss -Hltnp 'sport = :10000'"), (got[1], sh("ss -Hltnp 'sport = :10000'")))
        for v in (4, 6):
            reach(f"{what}: host", HOST_DEFAULT, FOREIGN[v], 80, "main"); reach(f"{what}: hk-group", HOST_HK, FOREIGN[v], 80, "hk")
        with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), (CN[4], 80)) as t:
            t.reach(f"{what}: a device", (FOREIGN[4], 80), "main"); t.reach(f"{what}: a device", (CN[4], 80), "direct")
    os.unlink(conf + ".rust")


def read_as(uid, path):
    os.setgroups([]); os.setgid(65534); os.setuid(uid)
    try:
        open(path).close(); return "read"
    except OSError as e:
        return name(e)
