"""Messages of the daemon in the journal, as listed in doc/log.md."""
from lib import *

DROP = "/run/systemd/system/bpfroute.service.d"
CONF = "/etc/bpfroute/bpfroute.conf"
LINKS = "/run/bpfroute/bpf/links"
ENDS = "received SIGTERM, shutting down, programs still attached"


def index(name):
    return int(open(f"/sys/class/net/{name}/ifindex").read())


def attached():
    """the messages about the interfaces of the test host, ordered by index"""
    names = sorted(os.listdir("/sys/class/net"), key=index)
    return [("info", f"net: {n}: attached as " + ("LAN interface" if n in ("wlan0", "vz-nspawn") else
             "uplink" if open(f"/sys/class/net/{n}/type").read() == "1\n" else "layer 3 uplink"))
            for n in names if n != "lo"]


def routing(what, level="info", families=("IPv4", "IPv6")):
    return [(level, f"net: {f} {r}: {what}") for f in families
            for r in ("rule priority 900 fwmark 0x1 lookup 100", "route local default dev lo table 100")]


def begins():
    return ("info", rf"bpfroute \S+ running on Linux {re.escape(os.uname().release)} \({CONF}\)")


def config(outs):
    return [("info", "config: ipset cn: \\d+ lines from /var/lib/bpfroute/cn.ip"),
            ("info", "config: domain cn: 1 lines from /var/lib/bpfroute/cn.domain"),
            *[("info", f"config: inbound {n}: shadowsocks, port {p}") for n, p in (("main", 10000), ("proton", 10001)) if OWN],
            *[("info", f"config: outbound {re.escape(o)}") for o in outs],
            ("info", rf"config: {CONF}: {len(outs)} outbounds, \d+ route rules, \d+ dns rules, \d+ prefixes, 7 domains")]


TYPE = "shadowsocks" if OWN else "tproxy"
OUTS = ["direct: direct, resolvers: 127.0.0.53:53", f"main: {TYPE}, port 34684, resolvers: 1.1.1.1:53, 1.0.0.1:53",
        f"hk: {TYPE}, port 34685, resolvers: 1.1.1.1:53, [2606:4700:4700::1111]:53",
        "proton: tproxy, port 34686, resolvers: 10.2.0.1:53, [2a07:b944::2:1]:53"]
READY = ("info", "ready")
PAGE = ("info", "monitor: listening on http://127.0.0.1:7799")
BESIDE = [("info", "shadowsocks: client ready: main, hk"), ("info", "shadowsocks: server ready: main, proton")] if OWN else []


def taken():
    return ("info", "dns: listening on port \\d+, UDP and TCP, cache size 4096")


def said(what, log, want, exact=(), quiet=0.5, beside=()):
    """Check that the messages since the last call match want line by line, and
    that no others follow within `quiet` seconds. want contains regular
    expressions. None in want is replaced by the next list of literal messages
    from exact. beside contains the messages of the Shadowsocks processes, in
    any order."""
    plain = iter(exact)
    want = [w for part in want for w in ([(l, re.escape(m)) for l, m in next(plain)] if part is None else [part])]
    log.until(lambda got: len(got) >= len(want) and len(log.proxies) >= len(beside)); time.sleep(quiet); got, others = log.both()
    bad = next((f"line {n}: {g}, not {w}" for n, (g, w) in enumerate(zip(got, want), 1)
                if g[0] != w[0] or not re.fullmatch(w[1], g[1])), None)
    if not bad and len(got) != len(want):
        bad = f"{len(got)} lines, not {len(want)}: {(got[len(want):] or want[len(got):])[0]}"
    if not bad and sorted(others) != sorted(beside):
        bad = f"of shadowsocks: {others}"
    check(what, not bad, bad or f"{len(got)} lines")


def tests_log():
    section("log: what the daemon says of itself")
    log = Journal()
    kept = open(CONF).read()

    def changed(change):
        text = change(open(CONF).read())
        open(CONF, "w").write(text)
        return restart()

    def afresh():
        """Restart and discard the messages."""
        restart(); log.until(all_there); log.new()

    def all_there(got):
        return PAGE in got and len(log.proxies) >= len(BESIDE)

    case("LOG-02")
    stop(); log.new()
    restart()
    links = len(os.listdir(LINKS))
    said("the first start, line for line", log,
         [begins(), ("info", "load: rejecting outgoing connections until startup is finished"), *config(OUTS),
          ("info", "load: loaded \\d+ programs"), taken(),
          ("info", "load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 1"), None,
          ("info", "load: startup finished, accepting outgoing connections"),
          ("info", f"load: attached {links} links, 0 reused"), ("info", "ready"), PAGE],
         [routing("added") + attached()], beside=BESIDE)

    case("LOG-03")
    # an LSM link does not support BPF_LINK_UPDATE and is attached again
    restart()
    said("started again: nothing in the system is changed, nothing says so", log,
         [("info", ENDS), begins(), ("info", "load: recovered links from previous run, programs still attached"),
          *config(OUTS), ("info", "load: loaded \\d+ programs"), taken(), None,
          ("info", f"load: attached {links} links, {links - 1} reused"), ("info", "ready"), PAGE],
         [attached()], beside=BESIDE)

    case("LOG-13")
    stop()
    said("stopped: what is undone", log,
         [("info", "received SIGINT, shutting down"), ("info", f"load: detached {links} links"), None, ("info", "load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 0")],
         [routing("removed")])
    afresh()

    case("LOG-04")
    changed(lambda t: t.replace("34685", "34699").replace("table    = 100", "table    = 101").replace("not-ready = reject", "")
            .replace("wlan0, vz-nspawn", "wlan0, vz-nspawn, late0")
            .replace("proc(probe-proc)", "unit(systemd-journald.service) -> direct\n\tproc(probe-proc)")
            .replace("port    = 7799", "port    = 7799\n\t\tgeoip   = none.mmdb"))
    wants = (("info", "load: outbound hk: changed, resetting forwarded connections"),
                 ("info", "net: late0: not present, waiting for it"),
                 ("info", "units: found 1 cgroups of 1 units"),
                 ("warning", "monitor: failed to open /var/lib/bpfroute/none.mmdb: No such file or directory, GeoIP data unavailable"),
                 *routing("removed"), *[(l, m.replace("100: ", "101: ")) for l, m in routing("added")])
    log.until(lambda got: all(w in got for w in (*wants, PAGE))); got = log.new()
    for want in wants:
        check(f"another configuration: {want[1]}", got.count(want) == 1, got)
    open(CONF, "w").write(kept)
    changed(lambda t: re.sub(r"\tmonitor \{.*?\n\t\}\n", "", t, flags=re.S))
    log.until(lambda got: READY in got); time.sleep(1); got = log.new()
    want = [("info", f"load: {LINKS}/{n}: detached") for n in ("cgroup_mkdir", "cgroup_rmdir", "sock_release")]
    check("and without unit() and monitor: what is no longer needed is named", sorted(g for g in got if "detached" in g[1]) == want, got)
    check("and no page", not [g for g in got if g[1].startswith("monitor")], got)
    stop(); log.new()
    changed(lambda t: t.replace("not-ready = reject", "")); log.until(lambda got: READY in got); got = log.new()
    check("without not-ready: it says that", got[1] == ("info", "load: not-ready not configured, outgoing connections not routed until startup is finished"), got[:3])
    open(CONF, "w").write(kept); afresh()

    case("LOG-05")
    sh("ip link add wg7 type wireguard; ip link add late7 type dummy")
    said("interfaces that appear", log, [None],
         [[("info", f"net: wg7: attached as layer 3 uplink"), ("info", f"net: late7: attached as uplink")]])
    sh("ip link set late7 name late8; ip link set late8 up; ip link set late8 down")
    said("one that is renamed; that it goes up and down is nothing to say", log, [None],
         [[("info", f"net: late8: renamed from late7"), ("info", f"net: late8: attached as uplink")]])
    sh("ip link del late8; ip link del wg7")
    said("and go", log, [None], [[("info", f"net: late8: removed"), ("info", f"net: wg7: removed")]])
    changed(lambda t: t.replace("wlan0, vz-nspawn", "wlan0, vz-nspawn, late7, wg7")); log.until(all_there); log.new()
    sh("ip link add late7 type dummy; ip link add wg7 type wireguard; ip link add vcan7 type vcan")
    said("in lan: one it can serve and one it cannot; and one of a type it does not know", log, [None],
         [[("info", f"net: late7: attached as LAN interface"),
           ("warning", f"net: wg7: in lan but not an Ethernet device, not routing its traffic"),
           ("info", f"net: wg7: attached as layer 3 uplink"),
           ("info", f"net: vcan7: unsupported link type 280, ignoring")]])
    sh("for i in 1 2 3; do ip link set vcan7 up; ip link set vcan7 down; done")
    said("which is said once", log, [])
    sh("ip link del late7; ip link del wg7; ip link del vcan7")
    open(CONF, "w").write(kept); afresh()

    case("LOG-06")
    sh("ip rule del priority 900; ip -6 route del local default dev lo table 100")
    said("a rule and a route that somebody removed", log, [None],
         [[routing("was removed, restored", "notice")[0], routing("was removed, restored", "notice")[3]]])
    # wait for a failed attempt before bringing lo up, otherwise nothing is
    # logged. The daemon retries every five seconds.
    sh("ip link set lo down"); log.until(lambda got: any("failed to add" in m for _, m in got)); sh("ip link set lo up")
    until(lambda: all("local default dev lo" in sh(f"ip {v} route show table 100") for v in ("-4", "-6")), True, 20); time.sleep(1)
    got = log.new()
    check("lo goes down and comes back: what could not be put back is said once, and that it is there again",
          got and all(g in routing("was removed, restored", "notice") + routing("failed to add: Network is down, retrying every 5 s", "warning") for g in got)
          and len(got) == len(set(got)), got)
    routes = [sh(f"ip {v} route show table 100") for v in ("-4", "-6")]
    check("and the routes are there", all("local default dev lo" in r for r in routes), routes)
    time.sleep(31)
    for _ in range(12):
        sh("ip rule del priority 900"); until(lambda: "lookup 100" in sh("ip rule show priority 900"), True, 5)
    again = routing("was removed, restored", "notice")[0]
    said("somebody removes the rule all the time: three lines", log, [None], [[again] * 3])
    check("and the rule is there", "lookup 100" in sh("ip rule show priority 900"), "")
    time.sleep(31); sh("ip rule del priority 900")
    said("later: how many were left out", log, [("notice", re.escape(again[1]) + r", \d similar messages suppressed")])

    case("LOG-07")
    sh("ip link add full0 type dummy")
    full = index("full0"); first = ("info", f"net: full0: attached as uplink")
    log.until(lambda got: first in got); held = fill_egress(full); got = log.new()
    print(f"#   {len(held)} programs hold full0")
    check("an interface with room for this program", first in got, got)
    stop(); held += fill_egress(full); log.new()
    restart(); time.sleep(12)
    got = [g for g in log.new() if "full0" in g[1]]
    failing = f"net: full0: failed to attach: Numerical result out of range, retrying every 5 s"
    check("one that is full: a warning, once, through two more tries", got == [("warning", failing)], got)
    began = time.time()
    for fd in held:
        os.close(fd)
    log.until(lambda got: first in got); got = [g for g in log.new() if "full0" in g[1]]
    check("room again: attached", got == [first], got)
    in_time("at the next of its tries", log.when.get(first, 0) - began, 6)
    sh("ip link del full0"); log.until(lambda got: any(m.endswith("removed") for _, m in got)); log.new()

    case("LOG-08")
    path = CONF
    ok = changed(lambda t: t.replace("type = direct", "type = x")); leave()
    number = open(path).read().splitlines().index("\t\ttype = x") + 1
    got = log.new()
    check("a mistake in the configuration: the last line is an error with its place",
          not ok and got[-1] == ("err", f"config: {CONF}:{number}: unknown type 'x', expected direct, tproxy, shadowsocks"), got[-2:])
    got = sh("bpfroute check 2>&1; echo $?")
    check("and bpfroute check says the same", got == f"bpfroute: config: {CONF}:{number}: unknown type 'x', expected direct, tproxy, shadowsocks\n1", got)
    open(CONF, "w").write(kept)
    stop(); sh(f"mkdir -p {DROP}; printf '[Service]\\nLimitNOFILE=64\\n' > {DROP}/few.conf; systemctl daemon-reload")
    log.new(); ok = restart(); leave(); got = log.new()
    check("the kernel refuses the programs: the last line is an error",
          not ok and got[-1][0] == "err" and got[-1][1].startswith("load: BPF program load failed: "), got[-3:])
    sh(f"rm -r {DROP}; systemctl daemon-reload"); restart(); log.until(all_there); got = log.new()
    check("started after that: this host still starts nothing, until it is ready",
          got[1] == ("info", "load: still rejecting outgoing connections until startup is finished") and
          ("info", "load: startup finished, accepting outgoing connections") in got, got[:3])

    case("LOG-09")
    time.sleep(10); began = time.time()
    sh(f"kill -9 {monitors()[0]}")
    said("the monitor is killed", log, [None], [[("warning", "monitor: terminated by signal SIGKILL, restarting in 5 s"), PAGE]])
    in_time("and the page is there again after five seconds", log.when.get(PAGE, 0) - began, 7, least=4)
    sh(f"kill -9 {monitors()[0]}")
    said("and again, soon after", log, [None], [[("err", "monitor: terminated by signal SIGKILL, not restarting")]], quiet=7)
    afresh()

    case("LOG-10")
    NEW = re.compile(r"shadowsocks: server main: authenticated connection from [\d.]+:\d+: address not seen in the last \d+ s")
    level = lambda name: changed(lambda t: re.sub(r"(\tlog-level = .*\n)?\tnot-ready", f"\tlog-level = {name}\n\tnot-ready", t))
    unreachable = [("debug", f"shadowsocks: server main: failed to connect to {FOREIGN[4]}:853: Connection refused")] if OWN else []

    def refused_to_phone(want):
        got = at(PHONE, tcp, "127.0.0.1", 7003, b"\n"); check("a device asks the server for what is refused", "src=" not in got, got)
        log.until(lambda got: len(log.proxies) >= len(want) + OWN); time.sleep(0.5)
        got, others = log.both()
        first = [o for o in others if o[0] == "notice" and NEW.fullmatch(o[1])]
        check("the server was started again, so the address of the device is new to it: AD-01, AD-06", len(first) == OWN, others)
        return got, [o for o in others if o not in first]
    got = refused_to_phone([])
    check("without log-level: nothing is said of that", got == ([], []), got)
    level("debug"); log.until(all_there); got, others = log.both()
    check("log-level = debug: those of shadowsocks say no more when they start", sorted(others) == BESIDE, others)
    check("log-level = debug: every place it attaches to",
          len([g for g in got if g[0] == "debug" and g[1].startswith(f"load: {LINKS}/")]) == len(os.listdir(LINKS)), got)
    check("and what was there already", [g for g in got if "File exists" in g[1]] == routing("File exists", "debug"), got)

    got = refused_to_phone(unreachable)
    check("the server has the same level: what it cannot reach", got == ([], unreachable), got)
    got = sh("bpfroute check 2>&1; echo $?")
    check("and a command says no more than before", got == "0", got)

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
    said("connections and queries of every kind, at debug level: not a word", log, [])
    open(CONF, "w").write(kept); afresh()

    case("LOG-15")
    level("info"); log.until(all_there); info = log.both()
    restart(); log.until(all_there); again = log.both()
    check("log-level = info is what there is without it: no debug, all else",
          not [g for g in info[0] + again[0] if g[0] == "debug"] and again[0][:2] == [("info", ENDS), info[0][1]] and again[0][1][1].startswith("bpfroute "), again[0][:3])
    level("warning"); time.sleep(3); got = log.both()
    check("log-level = warning: only the daemon before it, that it ends", got == ([("info", ENDS)], []), got)
    restart()
    said("started again: not a word, not even before the configuration is read", log, [], quiet=3)
    time.sleep(8); sh(f"kill -9 {monitors()[0]}")
    said("the monitor is killed: that is said, and not that it is back", log, [None],
         [[("warning", "monitor: terminated by signal SIGKILL, restarting in 5 s")]], quiet=8)
    check("it is back", len(monitors()) == 1, monitors())
    stop(); said("stopped: not a word", log, [])
    level("err"); said("log-level = err, the first start: not a word", log, [], quiet=3)
    ok = changed(lambda t: t.replace("type = direct", "type = x")); leave(); got = log.new()
    number = open(CONF).read().splitlines().index("\t\ttype = x") + 1
    check("a mistake further down: that, and nothing else",
          not ok and set(got) == {("err", f"config: {CONF}:{number}: unknown type 'x', expected direct, tproxy, shadowsocks")}, got)
    open(CONF, "w").write(kept); ok = level("verbose"); leave(); got = log.new()
    number = open(CONF).read().splitlines().index("\tlog-level = verbose") + 1
    check("a level that there is not: that is said, and what is said without one",
          not ok and got[0][1].startswith("bpfroute ")
          and got[-1] == ("err", f"config: {CONF}:{number}: unknown level 'verbose', expected err, warning, notice, info, debug"), got)
    open(CONF, "w").write(kept); soon(); afresh()

    case("LOG-14")
    mac = sh("ip -n c1 link show host0 | awk '/ether/ {print $2}'")
    proc = os.path.basename(os.path.realpath(sys.executable))
    was = int(re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1))
    sh("bpfroute flush"); log.new()
    for src, server, who in ((HOST_DEFAULT, "127.0.0.1", proc), (C1, rig.gateway["c1"][4], mac)):
        ruled, plain = unique("reddit.com"), unique("shared.example.com")
        for qname in (ruled, plain):
            at(src, dns, server, qname)
        log.until(bool); got = log.new(); want = [("notice", f"dns: domain conflict: {plain} and {ruled} share {LEARNED[4]}, queried by {who}")]
        check(f"two names with one address: which, which address, asked by {who}", got == want, got)
    at(C1, dns, server, "a\n<3>b.reddit.com")
    log.until(bool); got = log.new(); want = [("notice", f"dns: domain conflict: a?<3>b.reddit.com and {plain} share {LEARNED[4]}, queried by {mac}")]
    check("a name that holds the end of a line begins no other", got == want, got)
    at(C1, dns, server, plain); time.sleep(0.5)
    got = log.new(), int(re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1)) - was
    check("the fourth within half a minute is counted and not told", got == ([], 4), got)

    case("LOG-12")
    for command in ("check", "stat", "flush", f"route {FOREIGN[4]}"):
        got = sh(f"bpfroute {command} 2>&1 >/dev/null; echo $?")
        check(f"bpfroute {command.split()[0]} that succeeds says nothing", got == "0", got)
    stop()
    got = sh("timeout -s INT 12 bpfroute run 2>&1 >/dev/null").splitlines()
    check("in a terminal the service says the same, without levels",
          all(l.startswith(("bpfroute: ", "shadowsocks: server ready: ", "shadowsocks: client ready: ")) for l in got) and "bpfroute: ready" in got
          and "bpfroute: received SIGINT, shutting down" in got and got[-1] == "bpfroute: load: /proc/sys/net/ipv4/conf/lo/accept_local: set to 0", got[-6:])
    afresh()
    rig.relay = find_relay()

    case("LOG-19")
    began = json.loads(sh("journalctl --sync; journalctl -n 1 -o json"))["__CURSOR"]
    sh(f"systemd-run --wait --collect --expand-environment=no --unit=last-words sh -c 'for i in $(seq 200); do echo \"wrong$i = 1\" | {PROGRAM} -c -; done'; journalctl --sync")
    got = [json.loads(line) for line in sh(f"journalctl -t last-words -t bpfroute -t shadowsocks -t sh -u last-words -o json --after-cursor='{began}'").splitlines()]
    lines = [e["MESSAGE"] for e in got if e["PRIORITY"] == "3"]
    check("200 times the last line before the end: each is there, in order",
          len(got) == len(lines) == 200 and all(re.search(rf"\bwrong{i}\b", l) for i, l in enumerate(lines, 1)), (len(got), lines[:2]))
    check("and says which process it was", len({e["_PID"] for e in got}) == 200, len({e["_PID"] for e in got}))


def fill_egress(ifindex):
    """Attach no-op programs to egress until the interface accepts no more.
    Returns their links."""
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


def tests_wildcard():
    section("log: names of lan that end in *")
    case("LOG-16")
    log, kept = Journal(), open(CONF).read()
    waits = lambda got: [m for l, m in got if l == "info" and "waiting" in m]

    def begun(change):
        """The messages from the start until the daemon is ready."""
        log.new(); reconfigured(change)
        log.until(lambda got: PAGE in got and len(log.proxies) >= len(BESIDE)); return log.new()

    got = waits(begun(lambda t: t.replace("wlan0, vz-nspawn", "wlan0, vz-nspawn, late*, wg7*, ve-*", 1)))
    check("none of them is there: each is said once, as it is written", got == [f"net: {n}: not present, waiting for it" for n in ("late*", "wg7*", "ve-*")], got)
    sh("ip link add late7 type dummy; ip link add wg71 type wireguard; ip link add late8 type dummy")
    said("they appear: what is said is said of the interface", log, [None],
         [[("info", f"net: late7: attached as LAN interface"),
           ("warning", f"net: wg71: in lan but not an Ethernet device, not routing its traffic"),
           ("info", f"net: wg71: attached as layer 3 uplink"), ("info", f"net: late8: attached as LAN interface")]])
    sh("for i in 1 2 3; do ip link set late7 up; ip link set wg71 up; ip link set late7 down; ip link set wg71 down; done; ip link property add dev late8 altname ve-late8")
    said("up and down, and another name beside its own: nothing", log, [])
    got = waits(begun(lambda t: t))
    check("started again: only the one is waited for that no interface has as its name", got == ["net: ve-*: not present, waiting for it"], got)
    sh("ip link del late8; ip link del wg71; ip link del late7")
    said("and go", log, [None], [[("info", f"net: {n}: removed") for n in ("late8", "wg71", "late7")]])
    reconfigured(kept)
