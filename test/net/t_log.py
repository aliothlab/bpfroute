"""What the daemon says of itself in the journal; doc/log.md has every line."""
from lib import *

DROP = "/run/systemd/system/bpfroute.service.d"
CONF = "/etc/bpfroute/bpfroute.conf"
LINKS = "/sys/fs/bpf/bpfroute/links"
LEVEL = {"3": "err", "4": "warning", "5": "notice", "6": "info", "7": "debug"}
ENDS = "SIGTERM: stopping; what is attached stays and goes on routing"


class Journal:
    """what the daemon and its children said since the last look"""
    def __init__(self):
        self.cursor = None
        self.new()

    def new(self, least="debug"):
        sh("journalctl --sync")
        after = f"--after-cursor='{self.cursor}'" if self.cursor else "-n 1"
        out = []
        for line in sh(f"journalctl -t bpfroute -u bpfroute -o json -p {least} {after}").splitlines():
            e = json.loads(line)
            out.append((LEVEL[e["PRIORITY"]], e["MESSAGE"]))
        self.cursor = sh("journalctl -n 0 --show-cursor").split("cursor: ")[1]
        return out


def index(name):
    return int(open(f"/sys/class/net/{name}/ifindex").read())


def attached():
    """the lines about the interfaces that the test host has, in the order of their numbers"""
    names = sorted(os.listdir("/sys/class/net"), key=index)
    return [("info", f"net: {n} ({index(n)}): attached" + (", its guests are routed" if n in ("wlan0", "vz-nspawn") else "")
             + ("" if open(f"/sys/class/net/{n}/type").read() == "1\n" else ", without Ethernet header"))
            for n in names if n != "lo"]


def routing(what, level="info", families=("IPv4", "IPv6")):
    return [(level, f"net: {f} {r}: {what}") for f in families
            for r in ("rule priority 900 fwmark 0x1 lookup 100", "route local default dev lo table 100")]


def begins():
    return ("info", rf"version \S+ starts on Linux {re.escape(os.uname().release)} with {CONF}")


def config(outs):
    return [("info", "config: ipset cn: \\d+ lines from /var/lib/bpfroute/cn.ip"),
            ("info", "config: domain cn: 1 lines from /var/lib/bpfroute/cn.domain"),
            *[("info", f"config: outbound {re.escape(o)}") for o in outs],
            ("info", rf"config: {CONF}: {len(outs)} outbounds, \d+ rules for connections, \d+ for DNS, \d+ prefixes, 7 domains")]


OUTS = ["direct: direct, resolvers: 127.0.0.53:53", "main: tproxy, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53",
        "hk: tproxy, port 34685, resolvers: 1.1.1.1:53, [2606:4700:4700::1111]:53",
        "proton: tproxy, port 34686, resolvers: 10.2.0.1:53, [2a07:b944::2:1]:53"]
PAGE = ("info", "monitor: the page is at http://127.0.0.1:7799")


def taken():
    return ("info", "dns: relay on port \\d+, UDP and TCP, a cache of 4096 answers")


def said(what, got, want, exact=()):
    """got is want, line for line; want is made of patterns, exact of plain text put in where want has None."""
    plain = iter(exact)
    want = [w for part in want for w in ([(l, re.escape(m)) for l, m in next(plain)] if part is None else [part])]
    bad = next((f"line {n}: {g}, not {w}" for n, (g, w) in enumerate(zip(got, want), 1)
                if g[0] != w[0] or not re.fullmatch(w[1], g[1])), None)
    if not bad and len(got) != len(want):
        bad = f"{len(got)} lines, not {len(want)}: {(got[len(want):] or want[len(got):])[0]}"
    check(what, not bad, bad or f"{len(got)} lines")


def tests_log():
    section("log: what the daemon says of itself")
    log = Journal()
    kept = open(CONF).read()

    def restart(change=None):
        if change:
            text = change(open(CONF).read())
            open(CONF, "w").write(text)
        return sh("systemctl restart bpfroute 2>&1; echo $?").endswith("0")

    case("LOG-02")
    sh("systemctl stop bpfroute; bpfroute unload"); log.new()
    restart(); time.sleep(1)
    links = len(os.listdir(LINKS))
    said("the first start, line for line", log.new(),
         [begins(), ("info", "load: this host cannot start connections until everything is attached"), *config(OUTS),
          ("info", "load: \\d+ programs are in the kernel"), taken(),
          ("info", "load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 1"), None,
          ("info", "load: this host may start connections again"),
          ("info", f"load: attached in {links} places, 0 of them taken over from the run before"), ("info", "ready"), PAGE],
         [routing("added") + attached()])

    case("LOG-03")
    # the link of an LSM program takes no other program: that one is attached anew
    restart(); time.sleep(1)
    said("started again: nothing in the system is changed, nothing says so", log.new(),
         [("info", ENDS), begins(), ("info", "load: the programs of the run before go on routing until they are exchanged"),
          *config(OUTS), ("info", "load: \\d+ programs are in the kernel"), taken(), None,
          ("info", f"load: attached in {links} places, {links - 1} of them taken over from the run before"), ("info", "ready"), PAGE],
         [attached()])

    case("LOG-04")
    restart(lambda t: t.replace("34685", "34699").replace("table    = 100", "table    = 101").replace("not-ready = reject", "")
            .replace("wlan0, vz-nspawn", "wlan0, vz-nspawn, late0")
            .replace("proc(probe-proc)", "unit(systemd-journald.service) -> direct\n\tproc(probe-proc)")
            .replace("listen = 127.0.0.1:7799", "listen = 127.0.0.1:7799\n\t\tgeoip = none.mmdb")); time.sleep(1)
    got = log.new()
    for want in (("info", "load: outbound hk is no longer what it was: guests' connections through it are reset"),
                 ("info", "net: late0: in lan, not there yet: attached to when it appears"),
                 ("info", "units: 1 cgroups of the 1 units in the configuration are there already"),
                 ("warning", "monitor: /var/lib/bpfroute/none.mmdb cannot be read: no countries until it can"),
                 *routing("removed"), *[(l, m.replace("100: ", "101: ")) for l, m in routing("added")]):
        check(f"another configuration: {want[1]}", got.count(want) == 1, got)
    open(CONF, "w").write(kept)
    restart(lambda t: re.sub(r"\tmonitor \{.*?\n\t\}\n", "", t, flags=re.S)); time.sleep(1)
    got = log.new()
    want = [("info", f"load: {LINKS}/{n}: detached, no longer needed") for n in ("cgroup_gone", "cgroup_made", "sock_release")]
    check("and without unit() and monitor: what is no longer needed is named", sorted(g for g in got if "detached" in g[1]) == want, got)
    check("and no page", not [g for g in got if g[1].startswith("monitor")], got)
    sh("systemctl stop bpfroute; bpfroute unload"); log.new()
    restart(lambda t: t.replace("not-ready = reject", ""))
    got = log.new()
    check("nothing keeps the host shut: it says that", got[1] == ("info", "load: nothing is routed until everything is attached: not-ready is not set"), got[:3])
    open(CONF, "w").write(kept); restart(); time.sleep(1); log.new()

    case("LOG-05")
    sh("ip link add wg7 type wireguard; ip link add late7 type dummy"); time.sleep(0.7)
    wg, late = index("wg7"), index("late7")
    said("interfaces that appear", log.new(), [None],
         [[("info", f"net: wg7 ({wg}): attached, without Ethernet header"), ("info", f"net: late7 ({late}): attached")]])
    sh("ip link set late7 name late8; ip link set late8 up; ip link set late8 down"); time.sleep(0.7)
    said("one that is renamed; that it goes up and down is nothing to say", log.new(), [None],
         [[("info", f"net: late7 ({late}): is called late8 now"), ("info", f"net: late8 ({late}): attached")]])
    sh("ip link del late8; ip link del wg7"); time.sleep(0.7)
    said("and go", log.new(), [None], [[("info", f"net: late8 ({late}): gone"), ("info", f"net: wg7 ({wg}): gone")]])
    restart(lambda t: t.replace("wlan0, vz-nspawn", "wlan0, vz-nspawn, late7, wg7")); time.sleep(1); log.new()
    sh("ip link add late7 type dummy; ip link add wg7 type wireguard; ip link add vcan7 type vcan"); time.sleep(0.7)
    wg, late, can = index("wg7"), index("late7"), index("vcan7")
    said("in lan: one it can serve and one it cannot; and one of a type it does not know", log.new(), [None],
         [[("info", f"net: late7 ({late}): attached, its guests are routed"),
           ("warning", f"net: wg7 ({wg}): in lan, but not an Ethernet interface: its guests are not routed"),
           ("info", f"net: wg7 ({wg}): attached, without Ethernet header"),
           ("info", f"net: vcan7 ({can}): left alone, an interface of type 280")]])
    sh("for i in 1 2 3; do ip link set vcan7 up; ip link set vcan7 down; done"); time.sleep(0.7)
    said("which is said once", log.new(), [])
    sh("ip link del late7; ip link del wg7; ip link del vcan7")
    open(CONF, "w").write(kept); restart(); time.sleep(1); log.new()

    case("LOG-06")
    sh("ip rule del priority 900; ip -6 route flush table 100"); time.sleep(0.7)
    said("a rule and a route that somebody removed", log.new(), [None],
         [[routing("was gone, added again", "notice")[0], routing("was gone, added again", "notice")[3]]])
    sh("ip link set lo down"); time.sleep(0.5); sh("ip link set lo up"); time.sleep(6)
    got = log.new()
    check("lo goes down and comes back: what could not be put back is said once, and that it is there again",
          got and all(g in routing("was gone, added again", "notice") + routing("not added: Network is down", "warning") for g in got)
          and len(got) == len(set(got)), got)
    routes = [sh(f"ip {v} route show table 100") for v in ("-4", "-6")]
    check("and the routes are there", all("local default dev lo" in r for r in routes), routes)
    time.sleep(31)
    for _ in range(12):
        sh("ip rule del priority 900"); time.sleep(0.1)
    time.sleep(0.5)
    again = routing("was gone, added again", "notice")[0]
    said("somebody removes the rule all the time: three lines", log.new(), [None], [[again] * 3])
    check("and the rule is there", "lookup 100" in sh("ip rule show priority 900"), "")
    time.sleep(31); sh("ip rule del priority 900"); time.sleep(0.5)
    said("later: how many were left out", log.new(), [("notice", r"\d lines like the next left out"), None], [[again]])

    case("LOG-07")
    sh("ip link add full0 type dummy")
    held = fill_egress(index("full0")); time.sleep(12)
    full = index("full0")
    got = log.new()
    print(f"#   {len(held)} programs hold full0")
    first = ("info", f"net: full0 ({full}): attached")
    check("an interface with room for this program", first in got, got)
    sh("systemctl stop bpfroute; bpfroute unload"); held += fill_egress(full); log.new()
    restart(); time.sleep(12)
    got = [g for g in log.new() if "full0" in g[1]]
    failing = f"net: full0 ({full}): not attached to: Numerical result out of range; tried again every 5 s"
    check("one that is full: a warning, once, through two more tries", got == [("warning", failing)], got)
    for fd in held:
        os.close(fd)
    time.sleep(6)
    got = [g for g in log.new() if "full0" in g[1]]
    check("room again: attached", got == [first], got)
    sh("ip link del full0"); time.sleep(0.5); log.new()

    case("LOG-08")
    path = CONF
    ok = restart(lambda t: t.replace("type = direct", "type = x")); sh("systemctl stop bpfroute")
    number = open(path).read().splitlines().index("\t\ttype = x") + 1
    got = log.new()
    check("a mistake in the configuration: the last line is an error with its place",
          not ok and got[-1] == ("err", f"config: {CONF}:{number}: x: not a type: direct, tproxy"), got[-2:])
    got = sh("bpfroute check 2>&1; echo $?")
    check("and bpfroute check says the same", got == f"bpfroute: config: {CONF}:{number}: x: not a type: direct, tproxy\n1", got)
    open(CONF, "w").write(kept)
    sh(f"bpfroute unload; mkdir -p {DROP}; printf '[Service]\\nLimitNOFILE=64\\n' > {DROP}/few.conf; systemctl daemon-reload")
    log.new(); ok = restart(); sh("systemctl stop bpfroute"); got = log.new()
    check("the kernel refuses the programs: the last line is an error",
          not ok and got[-1][0] == "err" and got[-1][1].startswith("load: the kernel does not take the programs: "), got[-3:])
    sh(f"rm -r {DROP}; systemctl daemon-reload; systemctl reset-failed bpfroute"); restart(); time.sleep(1)
    got = log.new()
    check("started after that: this host is still shut, until it is ready",
          got[1] == ("info", "load: this host cannot start connections yet, as before") and
          ("info", "load: this host may start connections again") in got, got[:3])

    case("LOG-09")
    time.sleep(10); main = sh("systemctl show -P MainPID bpfroute")
    sh(f"pkill -9 -P {main}"); time.sleep(7)
    said("the monitor is killed", log.new(), [None], [[("warning", "monitor: killed by SIGKILL, started again in 5 s"), PAGE]])
    sh(f"pkill -9 -P {main}"); time.sleep(7)
    said("and again, soon after", log.new(), [None], [[("err", "monitor: killed by SIGKILL, not started again")]])
    restart(); time.sleep(1); log.new()

    case("LOG-10")
    sh(f"mkdir -p {DROP}; printf '[Service]\\nLogLevelMax=debug\\n' > {DROP}/debug.conf; systemctl daemon-reload")
    restart(); time.sleep(1); got = log.new()
    check("LogLevelMax=debug: every place it attaches to",
          len([g for g in got if g[0] == "debug" and g[1].startswith(f"load: {LINKS}/")]) == len(os.listdir(LINKS)), got)
    check("and what was there already", [g for g in got if "File exists" in g[1]] == routing("File exists", "debug"), got)

    case("LOG-11")
    rig.relay = find_relay()
    for src in (HOST_DEFAULT, HOST_HK, C1, C2, G):
        for v in (4, 6):
            for fn in (tcp, udp):
                for dst, port in ((FOREIGN[v], 80), (CN[v], 80), (FOREIGN[v], 853), (FOREIGN[v], 3478)):
                    at(src, fn, dst, port)
    for proto in ("udp", "tcp"):
        for qname in ("www.example.com", "refused.example", "www.baidu.com"):
            at(HOST_DEFAULT, dns, FOREIGN[4], qname, 1, proto)
    said("connections and queries of every kind, at debug level: not a word", log.new(), [])
    sh(f"rm -r {DROP}; systemctl daemon-reload"); restart(); time.sleep(1)

    case("LOG-12")
    for command in ("check", "stat", "forget", f"route {FOREIGN[4]}"):
        got = sh(f"bpfroute {command} 2>&1 >/dev/null; echo $?")
        check(f"bpfroute {command.split()[0]} that succeeds says nothing", got == "0", got)
    sh("systemctl stop bpfroute"); got = sh("bpfroute unload 2>&1; echo $?")
    check("nor does bpfroute unload", got == "0", got)
    got = sh("timeout -s INT 12 bpfroute run 2>&1 >/dev/null").splitlines()
    check("in a terminal the service says the same, without levels",
          all(l.startswith("bpfroute: ") for l in got) and "bpfroute: ready" in got
          and got[-1] == "bpfroute: SIGINT: stopping; what is attached stays and goes on routing", got[-3:])
    log.new(); restart(); time.sleep(1)
    rig.relay = find_relay()


def fill_egress(ifindex):
    """Programs that do nothing on the way out of an interface, until it takes no more; their links."""
    libc = ctypes.CDLL(None, use_errno=True)
    code = ctypes.create_string_buffer(struct.pack("<BBhiBBhi", 0xb7, 0, 0, -1, 0x95, 0, 0, 0))
    lic = ctypes.create_string_buffer(b"GPL")

    def bpf(cmd, attr):
        attr = ctypes.create_string_buffer(attr.ljust(128, b"\0"), 128)
        return libc.syscall(321, cmd, attr, 128)

    links = []
    while True:
        prog = bpf(5, struct.pack("<IIQQ", 3, 2, ctypes.addressof(code), ctypes.addressof(lic)))
        link = bpf(28, struct.pack("<IIII", prog, ifindex, 47, 0))
        os.close(prog)
        if link < 0:
            return links
        links.append(link)
