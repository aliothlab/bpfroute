"""Selection of the outbound, and traffic that must not get out."""
import threading

from lib import *
from t_monitor import Stream


def tests_destination():
    section("1  by destination: host, and container without rules of its own")
    case("DST-01")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            reach(who, src, FOREIGN[v], 80, "main")
            reach(who, src, CN[v], 80, "direct")
            reach(who, src, VPS[v], 80, "direct")
        reach(who, src, CN_LONG[4], 80, "direct")
        reach(who, src, CN_NEXT[4], 80, "main")
        reach(who, src, FOREIGN[4], 443, "main")
    case("DST-02")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        got = at(src, tcp_other, FOREIGN[4], 80, socket.AF_INET6, 0)
        check(f"{who} tcp ::ffff:{FOREIGN[4]} (v6 socket) -> main", via(got, "main", FOREIGN[4], 80), got)
        got = at(src, udp_mapped, FOREIGN[4], 80)
        check(f"{who} udp ::ffff:{FOREIGN[4]} (v6 socket) -> main", via(got, "main", FOREIGN[4], 80), got)
    case("DST-03")
    for v in (4, 6):
        reach("host", HOST_DEFAULT, PRIVATE[v], 80, "direct")
        got = at(HOST_DEFAULT, ping, FOREIGN[v])
        check(f"host ping {FOREIGN[v]} (not proxied, direct)", got == "echo reply", got)


def tests_pinned():
    section("2  by source: groups, a container by MAC, the hotspot")
    for v in (4, 6):
        case("SRC-01")
        reach("direct-group", HOST_DIRECT, FOREIGN[v], 80, "direct")
        reach("direct-group", HOST_DIRECT, FOREIGN[v], 3478, "direct")
        reach("hk-group", HOST_HK, FOREIGN[v], 80, "hk")
        reach("hk-group", HOST_HK, CN[v], 80, "hk")
        reach("proton-group", HOST_PROTON, FOREIGN[v], 80, "proton")
        reach("proton-group", HOST_PROTON, CN[v], 80, "proton")
        case("SRC-02")
        reach("c2", C2, FOREIGN[v], 80, "proton")
        reach("c2", C2, CN[v], 80, "proton")
        reach("c2", C2, FOREIGN[v], 853, "proton", ("tcp",))
        case("SRC-03")
        reach("hotspot", G, FOREIGN[v], 80, rig.hotspot)
        reach("hotspot", G, CN[v], 80, rig.hotspot)


def tests_udp_shapes():
    section("3  UDP: unconnected socket with several destinations, datagrams above the MTU, bulk TCP")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            case("UDP-01")
            targets = [(FOREIGN[v], 80), (CN[v], 80), (FOREIGN[v], 443)]
            got = at(src, udp_unconnected, targets)
            parts = got.split(" | ")
            ok = len(parts) == 3 and all(
                f"from={d} " in p and via(p, o, d, port) for p, (d, port), o in zip(parts, targets, ("main", "direct", "main")))
            check(f"{who} one socket -> {FOREIGN[v]}, {CN[v]}, {FOREIGN[v]}", ok, got)
            case("UDP-02")
            got = at(src, udp, CN[v], 80, 3000)
            check(f"{who} udp 3000 bytes {CN[v]} -> direct", via(got, "direct", CN[v], 80) and "len=3000" in got, got)
    case("UDP-03")
    for v in (4, 6):
        reach_from_others("host", HOST_DEFAULT, FOREIGN[v], "main")
        reach_from_others("hk-group", HOST_HK, FOREIGN[v], "hk")
        reach_from_others("direct-group", HOST_DIRECT, FOREIGN[v], "direct")
        reach_from_others("c1", C1, FOREIGN[v], "main")
        reach_from_others("c2", C2, FOREIGN[v], "proton")
        if rig.hotspot != "direct":
            reach_from_others("hotspot", G, FOREIGN[v], rig.hotspot)
    case("UDP-02")
    # sslocal does not send datagrams that exceed one packet to its server, so
    # the proxied case uses 1400 bytes fragmented on a path with an MTU of 1280
    sh("ip route add 8.8.8.8 via 10.99.0.1 mtu 1280; ip -6 route add 2001:4860:4860::8888 via fd99::1 mtu 1280;"
       "ip -n c1 link set host0 mtu 1280")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            got = at(src, udp, FOREIGN[v], 80, 1400)
            check(f"{who} udp 1400 bytes, fragmented, {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80) and "len=1400" in got, got)
    sh("ip route del 8.8.8.8; ip -6 route del 2001:4860:4860::8888; ip -n c1 link set host0 mtu 1500")
    sh("ip -n g link set wlan0 mtu 1280")
    for v in (4, 6):
        got = at(G, udp, FOREIGN[v], 80, 1400)
        check(f"hotspot udp 1400 bytes, fragmented, {FOREIGN[v]} -> {rig.hotspot}", via(got, rig.hotspot, FOREIGN[v], 80) and "len=1400" in got, got)
    sh("ip -n g link set wlan0 mtu 1500")
    case("TCP-01")
    for who, src, dst, out in (("host", HOST_DEFAULT, FOREIGN[4], "main"), ("host", HOST_DEFAULT, FOREIGN[6], "main"),
                               ("host", HOST_DEFAULT, CN[4], "direct"), ("c1", C1, FOREIGN[4], "main"),
                               ("c1", C1, FOREIGN[6], "main"), ("hotspot", G, FOREIGN[4], rig.hotspot)):
        got = at(src, tcp_bulk, dst)
        check(f"{who} tcp 2 MiB {dst} -> {out}", via(got, out, dst, 9) and f"len={2 << 20} sha=MATCH" in got, got[:80])


def tests_refused():
    section("4  rejected traffic")
    for v in (4, 6):
        case("REF-01")
        refused("host", HOST_DEFAULT, FOREIGN[v], 3478)
        reach("host", HOST_DEFAULT, FOREIGN[v], 853, "main", ("tcp",))
        refused("c1", C1, FOREIGN[v], 853, ("tcp",))
        refused("c1", C1, FOREIGN[v], 3478)
        case("REF-02")
        for who, src in (("c1", C1), ("c2", C2), ("hotspot", G)):
            got = at(src, ping, FOREIGN[v])
            check(f"{who} ping {FOREIGN[v]} gets no reply", got != "echo reply", got)
    case("MPTCP-01")
    got = at(HOST_DEFAULT, tcp_other, FOREIGN[4], 80, socket.AF_INET, 262)
    check(f"host mptcp socket to {FOREIGN[4]} is not sent direct", f"src={HOST[4]}" not in got, got)
    case("REF-03")
    for dst in ("127.0.0.1", HOST[4], "::1", HOST[6]):
        refused("host", HOST_DEFAULT, dst, 34684)
    refused("direct-group", HOST_DIRECT, "127.0.0.1", 34685)
    for who, src in (("c1", C1), ("c2", C2), ("hotspot", G)):
        for gw in rig.gateway[src[0]].values():
            refused(who, src, gw, 34684, prompt=False)
            refused(who, src, gw, rig.relay, prompt=False)
    case("REF-04")
    for dst in ("127.0.0.1", HOST[4], "::1", HOST[6]):
        refused("host", HOST_DEFAULT, dst, rig.relay, prompt=False)


def elsewhere(python, dst, port):
    """Run tcp() in another program: the same interpreter under another name.
    """
    return subprocess.run([python, "-c", "import socket, sys\n"
                           "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 6)\n"
                           "print(s.recv(300).decode(), end='')", dst, str(port)], capture_output=True, text=True).stdout


def from_port(proto, server, qname, wait):
    """Query from a fixed port. Without waiting for the response, the TCP
    connection is reset so that the port can be reused immediately."""
    q = asking(qname)
    s = socket.socket(fam(server), socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 23456)); s.settimeout(T)
    s.connect((server, 53)); s.sendall(q if proto == "udp" else struct.pack("!H", len(q)) + q)
    if proto == "tcp":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    while wait and qname.split(".")[0].encode() not in s.recv(1500):
        pass
    s.close()
    return "answered" if wait else "sent"


def tests_domain():
    section("6  domain rules apply to the resolver of a name and to its addresses")
    case("DOM-01")
    proton_dns = tuple(PROTON_DNS.values())
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4]), ("c1", C1, FOREIGN[4])):
        sh(rig.flush)
        for v in (4, 6):
            reach(who + ", not resolved yet:", src, LEARNED[v], 80, "main", ("tcp",))
        resolved_by(who, src, server, "reddit.com", proton_dns, "proton", "udp", LEARNED[4])
        resolved_by(who, src, server, "reddit.com", proton_dns, "proton", "udp", LEARNED[6], qtype=28)
        for v in (4, 6):
            reach(who, src, LEARNED[v], 80, "proton")
    sh(rig.flush)
    resolved_by("host", HOST_DEFAULT, "127.0.0.1", "reddit.com", proton_dns, "proton", "tcp", LEARNED[4])
    for port in (80, 443):
        reach("host, resolved over tcp:", HOST_DEFAULT, LEARNED[4], port, "proton")
    case("DOM-02")
    reach("direct-group", HOST_DIRECT, LEARNED[4], 80, "direct")
    reach("hk-group", HOST_HK, LEARNED[4], 80, "hk")
    sh(rig.flush)
    resolved_by("hk-group", HOST_HK, "127.0.0.1", "reddit.com", tuple(CF_DNS.values()), "hk", "udp", LEARNED[4])
    reach("host, name resolved only by hk-group:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    reach("c1, name resolved only by this host:", C1, LEARNED[4], 80, "main", ("tcp",))

    def ask(src, suffix, v=4, proto="udp", qname=None):
        server = rig.gateway["c1"][v] if src == C1 else {4: "127.0.0.1", 6: "::1"}[v]
        for qtype in (1, 28):
            got = at(src, dns, server, qname or unique(suffix), qtype, proto)
            check(f"{suffix} resolved over {proto}", LEARNED[4 if qtype == 1 else 6] in got, got)

    conflicts = lambda: int(re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1))
    ruled, plain = "reddit.com", "shared.example.com"
    case("DOM-03")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for proto in ("udp", "tcp"):
            sh(rig.flush); n = [conflicts()]
            for suffix, out in ((ruled, "proton"), (plain, "main"), (plain, "main"), (ruled, "proton")):
                ask(src, suffix, proto=proto); n.append(conflicts())
                for v in (4, 6):
                    reach(f"{who}, resolved {suffix} last:", src, LEARNED[v], 80, out)
            check(f"{who} {proto}: every conflict on the address is counted", [x - n[0] for x in n] == [0, 0, 2, 2, 4], n)
    case("DOM-04")
    for first, then in ((HOST_DEFAULT, C1), (C1, HOST_DEFAULT)):
        sh(rig.flush); n = conflicts()
        ask(first, ruled); ask(then, plain)
        for v in (4, 6):
            reach(f"{first[0] or 'host'}, another client resolved the other name later:", first, LEARNED[v], 80, "proton")
            reach(f"{then[0] or 'host'}, another client resolved the other name before:", then, LEARNED[v], 80, "main")
        check("not counted as a conflict", conflicts() == n, conflicts() - n)
    case("DOM-05")
    a, b, c = (in_cgroup(name) for name in "abc")
    sh(rig.flush); n = conflicts()
    qname = unique(ruled)
    ask(a, ruled, qname=qname); ask(b, plain)
    outs = lambda when, want: [reach(f"{when}: cgroup {k}", src, LEARNED[v], 80, out) for v in (4, 6) for k, src, out in zip("abc", (a, b, c), want)]
    outs("a resolved it, then b, c never", ("proton", "main", "main"))
    seen = len(asked(qname)); ask(a, ruled, qname=qname)
    check("a repeated query is answered from the cache", len(asked(qname)) == seen == 2, seen)
    outs("a resolved it again", ("proton", "main", "main"))
    check("no conflicts counted", conflicts() == n, conflicts() - n)
    ask(b, ruled, qname=qname)
    outs("b got the response of a from the cache", ("proton", "proton", "main"))
    case("DOM-06")
    for v in (4, 6):
        sh(rig.flush); ask(C1, ruled, v)
        for to in (4, 6):
            reach(f"c1, resolved over IPv{v}:", C1, LEARNED[to], 80, "proton")
    case("DOM-09")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        for proto in ("udp", "tcp"):
            sh(rig.flush); at(src, dns, server, unique(ruled), 65, proto)
            for v in (4, 6):
                reach(f"{who}, only an HTTPS record queried over {proto}:", src, LEARNED[v], 80, "proton", ("tcp",))
    case("DOM-07")
    sh(rig.flush); ask(a, ruled); ask(b, plain); ask(C1, ruled); n = conflicts()
    kept = reconfigured(lambda t: t.replace("\tdomain(hltv.org", f"\tdomain({plain}) -> hk\n\tdomain(hltv.org"))
    outs("condition added that matches the name of b, no new queries", ("proton", "hk", "main"))
    for v in (4, 6):
        reach("c1, no new queries", C1, LEARNED[v], 80, "proton")
    ask(b, plain)
    outs("b resolved it again", ("proton", "hk", "main"))
    check("changed configuration is not counted as a conflict", conflicts() == n, conflicts() - n)
    reconfigured(lambda t: kept)
    outs("condition removed again, no new queries", ("proton", "main", "main"))
    case("DOM-11")
    sh(rig.flush)
    first, second = Process(a), Process(a)
    for who, suffix in ((first, ruled), (second, plain)):
        for qtype in (1, 28):
            got = who.run(dns, "127.0.0.1", unique(suffix), qtype)
            check(f"one process resolves {suffix}", LEARNED[4 if qtype == 1 else 6] in got, got)
    other = f"{RUN}/another"
    sh(f"cp -L /usr/bin/python3 {other}")
    for v in (4, 6):
        for who, run, out in (("first process", first.run, "proton"), ("second process", second.run, "main"),
                              ("third process of the same program", lambda *args: at(a, *args), "main"),
                              ("another program of the unit", lambda *args: at(a, elsewhere, other, *args[1:]), "main")):
            got = run(tcp, LEARNED[v], 80)
            check(f"{who} tcp {LEARNED[v]}:80 -> {out}", via(got, out, LEARNED[v], 80), got)
    for qtype in (1, 28):
        second.run(dns, "127.0.0.1", unique(ruled), qtype)
    for v in (4, 6):
        reach("third process, after the second resolved the other name:", a, LEARNED[v], 80, "proton", ("tcp",))
        got = at(a, elsewhere, other, LEARNED[v], 80)
        check(f"another program of the unit, without queries, tcp {LEARNED[v]}:80 -> main", via(got, "main", LEARNED[v], 80), got)
    first.close(); second.close()
    case("DOM-12")
    daemon = int(sh(f"systemctl show -P MainPID {rig.daemon}"))
    for proto in ("udp", "tcp"):
        for then, now, outs_then, out_now in ((ruled, plain, {"udp": "proton", "tcp": "main"}, "main"), (plain, ruled, {"udp": "main", "tcp": "main"}, "proton")):
            sh(rig.flush); next_ = Process(b)
            os.kill(daemon, signal.SIGSTOP)
            try:
                got = [at(a, from_port, proto, "127.0.0.1", unique(then), False)]
                next_.calls.send((from_port, (proto, "127.0.0.1", unique(now), True))); time.sleep(0.5)
            finally:
                os.kill(daemon, signal.SIGCONT)
            got.append(next_.calls.recv()); next_.close()
            check(f"{proto}: two cgroups send queries from one port in succession, before the first response", got == ["sent", "answered"], got)
            time.sleep(1)
            reach(f"{proto}, first user of the port, resolved {then}:", a, LEARNED[4], 80, outs_then[proto], ("tcp",))
            reach(f"{proto}, second user of the port, resolved {now}:", b, LEARNED[4], 80, out_now, ("tcp",))
    for _, path in (a, b, c):
        os.rmdir(path)


def at_once(server, first, second, seconds, dst, port):
    """Two threads of one process each resolve a name with the same address,
    then connect repeatedly. For each thread, returns the time of the response,
    and the start time and result of every connection."""
    out = {}

    def ask_and_connect(who, qname):
        got = dns(server, qname); answered = time.monotonic(); tried = []
        while time.monotonic() < answered + seconds:
            tried.append((time.monotonic(), tcp(dst, port)))
        out[who] = (dst in got, answered, tried)

    threads = [threading.Thread(target=ask_and_connect, args=a) for a in (("must", first), ("plain", second))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    out["later"] = [tcp(dst, port) for _ in range(3)]
    return json.dumps(out)


def tests_must():
    section("29  must: other names with the same address do not override the outbound")
    strong, plain = "reddit.com", "shared.example.com"
    hk, main = f"domain({strong}) -> hk(must)", f"domain({plain}) -> main(must)"
    text = open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read()
    conflicts = lambda: int(re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1))

    def rules(*must):
        """Insert these rules above all others with domain(). Without must,
        reddit.com is routed to proton and the other name direct."""
        above, below = "\tdomain(refused.example)", "\tdomain(hltv.org, @reddit)"
        new = text.replace(above, "".join(f"\t{r}\n" for r in must) + above).replace(below, f"\tdomain({plain}) -> direct\n{below}")
        reconfigured(new); got = sh("bpfroute check 2>&1; systemctl is-active bpfroute")
        check(f"loaded: {', '.join(must) or 'no must'}", got == "active", got)

    def ask(src, *suffixes):
        server = rig.gateway["c1"][4] if src == C1 else "127.0.0.1"
        for suffix in suffixes:
            for qtype in (1, 28):
                got = src.run(dns, server, unique(suffix), qtype) if isinstance(src, Process) else at(src, dns, server, unique(suffix), qtype)
                check(f"resolved {suffix}", LEARNED[4 if qtype == 1 else 6] in got, got)

    def goes(what, src, out, port=80):
        for v in (4, 6):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = src.run(fn, LEARNED[v], port) if isinstance(src, Process) else at(src, fn, LEARNED[v], port)
                check(f"{what}: {proto} {LEARNED[v]}:{port} -> {out}", via(got, out, LEARNED[v], port), got)

    both = (("host", HOST_DEFAULT), ("c1", C1))
    case("DOM-13")
    rules(hk)
    for who, src in both:
        sh(rig.flush); n = [conflicts()]
        for asked, out in ((plain, "direct"), (strong, "hk"), (plain, "hk"), (strong, "hk")):
            ask(src, asked); n.append(conflicts())
            goes(f"{who}, resolved {asked} last", src, out)
        check(f"{who}: every conflict is counted", [x - n[0] for x in n] == [0, 0, 2, 4, 6], n)
        sh(rig.flush); ask(src, strong, plain, plain)
        goes(f"{who}, resolved the name with must first", src, "hk")
    case("DOM-22")
    sh(rig.flush); ask(HOST_DEFAULT, strong, plain); ask(C1, strong, plain)
    pid = sh(f"systemctl show -P MainPID {rig.daemon}")
    sh(f"kill -9 {pid}"); time.sleep(0.5)
    for who, src in both:
        if not OWN:
            goes(f"{who}, daemon killed", src, "hk")
        for v in (4, 6) if OWN else ():
            refused_or(f"{who}, daemon killed together with the client of hk:", src, LEARNED[v], 80, "hk")
    got = wait_for(lambda: "ERR" * (sh(f"systemctl is-active {rig.daemon}") != "active") or "active", 60)
    check("restarted", got == "active" and sh(f"systemctl show -P MainPID {rig.daemon}") != pid, got)
    start()
    for who, src in both:
        goes(f"{who}, after the restart", src, "hk")
        ask(src, plain)
        goes(f"{who}, resolved the other name after the restart", src, "hk")
    sh(rig.flush)
    for who, src in both:
        goes(f"{who}, after a flush", src, "main")
        ask(src, plain)
        goes(f"{who}, resolved only the other name after a flush", src, "direct")
    case("DOM-15")
    for who, src in both:
        server = rig.gateway["c1"][4] if src == C1 else "127.0.0.1"
        for turn in range(8):
            sh(rig.flush)
            got = json.loads(at(src, at_once, server, unique(strong), unique(plain), 1, LEARNED[4], 80))
            known, tried = got["must"][1], got["must"][2] + got["plain"][2]
            goes_by = lambda replies, *outs: all(any(via(r, out, LEARNED[4], 80) for out in outs) for r in replies)
            after = [r for t, r in tried if t > known] + got["later"]
            before = [r for t, r in tried if t <= known]
            check(f"{who}, both resolved in parallel: connections after the response for {strong} -> hk",
                  got["must"][0] and got["plain"][0] and len(after) > 4 and goes_by(after, "hk"), (len(after), after[:3]))
            check(f"{who}: connections before it -> hk or direct", goes_by(before, "hk", "direct"), before[:3])
    case("DOM-19")
    sh(rig.flush)
    first, second, other = Process(HOST_DEFAULT), Process(HOST_DEFAULT), f"{RUN}/another"
    sh(f"cp -L /usr/bin/python3 {other}")
    ask(first, strong, plain); ask(second, plain); ask(C1, plain)
    goes("the process that resolved both", first, "hk")
    goes("another process of the program, resolved only the other name", second, "direct")
    goes("a third one without queries", HOST_DEFAULT, "hk")
    goes("c1, resolved only the other name", C1, "direct")
    for v in (4, 6):
        got = at(HOST_DEFAULT, elsewhere, other, LEARNED[v], 80)
        check(f"another program, without queries, tcp {LEARNED[v]}:80 -> main", via(got, "main", LEARNED[v], 80), got)
    first.close(); second.close()
    case("SHOW-04")
    names, unit = (unique(strong), unique(plain)), in_cgroup("listed")
    sh(rig.flush)
    for src in (HOST_DEFAULT, unit, C1):
        for qname in names:
            for qtype in (1, 28):
                at(src, dns, rig.gateway["c1"][4] if src == C1 else "127.0.0.1", qname, qtype)
    mac = sh("ip -n c1 -br link show host0 | awk '{print $3}'")
    who = ", ".join(sorted((os.path.basename(os.path.realpath("/proc/self/exe")), mac)))

    def lists(what, *want):
        """the names listed for the address, each with its clients, and a
        program in two units only once"""
        width = max(map(len, want))
        for v in (4, 6):
            got = sh(f"bpfroute route {LEARNED[v]}").splitlines()
            check(what, got[1:2 + len(want)] == ["  names"] + [f"    {n:<{width}}  queried by {who}" for n in want], got)

    lists("one name with must: it and the last one are listed", f"{names[0]} (must)", names[1])
    rules()
    lists("no must: only the last one is listed", names[1])
    rules(hk, main)
    lists("both with must", f"{names[0]} (must)", f"{names[1]} (must)")
    os.rmdir(unit[1])

    case("DOM-17")
    a, b = (in_cgroup(name) for name in "ab")
    sh(rig.flush); ask(a, strong, plain); ask(b, plain, strong); ask(C1, strong, plain); n = conflicts()
    for must, first_out, second_out in (((), "direct", "proton"), ((hk,), "hk", "hk"), ((main,), "main", "main"), ((hk, main), "hk", "hk"),
                                        ((main, hk), "main", "main"), ((hk,), "hk", "hk"), ((), "direct", "proton")):
        rules(*must)
        what = f"no new queries, {len(must)} with must"
        goes(f"{what}: resolved {strong}, then {plain}", a, first_out)
        goes(f"{what}: reverse order", b, second_out)
        goes(f"{what}: c1", C1, first_out)
    check("changed configuration is not counted as a conflict", conflicts() == n, conflicts() - n)
    for _, path in (a, b):
        os.rmdir(path)

    case("DOM-14")
    for must, out in (((hk, main), "hk"), ((main, hk), "main")):
        rules(*must)
        for who, src in both:
            for order in ((strong, plain), (plain, strong)):
                sh(rig.flush); ask(src, *order)
                goes(f"{who}, rule {must[0]} first, resolved {order[0]} first", src, out)
    case("DOM-16")
    rules(f"domain(old.{strong}) -> main(must)", hk)
    for who, src in both:
        sh(rig.flush); ask(src, f"www.{strong}")
        goes(f"{who}, not the exception", src, "hk")
        sh(rig.flush); ask(src, f"old.{strong}")
        goes(f"{who}, exception", src, "main")
        for order in ((f"old.{strong}", f"www.{strong}"), (f"www.{strong}", f"old.{strong}")):
            sh(rig.flush); ask(src, *order)
            goes(f"{who}, both, {order[0]} first", src, "main")
    case("DOM-18")
    rules(f"domain({strong}) && dport(443) -> hk(must)")
    for who, src in both:
        sh(rig.flush); ask(src, strong, plain)
        goes(f"{who}, port of the rule", src, "hk", 443)
        goes(f"{who}, other port", src, "direct", 80)
    case("MON-13")
    sh(rig.flush); ask(HOST_DEFAULT, strong, plain); ask(C1, strong, plain)
    st = Stream(); st.read(1.5)
    for port, suffix in ((443, strong), (80, plain)):
        for who, src in both:
            at(src, tcp, LEARNED[4], port); rows = st.read(1)
            got = [e["name"] for e in rows if e["t"] == "begin" and e["dst"] == LEARNED[4] and e["dport"] == port and e["dir"] != "in"]
            check(f"{who}, port {port}: reports the matching name", bool(got) and all(n and n.endswith(suffix) for n in got), rows[:3])
    st.s.close()
    reconfigured(text)


def tests_constant():
    section("7  flows keep their outbound when the rules change")
    case("CONST-01")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        sh(rig.flush)
        for v in (4, 6):
            dst = LATER[v]
            flows = {kind: Flow(src, kind, dst) for kind in ("tcp", "udp")}
            for kind, f in flows.items():
                got = f.read()
                check(f"{who} {kind} flow to {dst} starts on main", f"src={EXIT['main'][v]}" in got, got)
            got = at(src, dns, server, "x.reddit.com", 1 if v == 4 else 28)
            check(f"{who} address then resolved for proton", dst in got, got)
            for kind, f in flows.items():
                got = f.again()
                check(f"{who} {kind} flow to {dst} stays on main", f"src={EXIT['main'][v]}" in got, got)
                f.close()
            reach(who, src, dst, 80, "proton")


def tests_server():
    section("8  clients of the ssserver on this host")
    case("SRV-01")
    renew(server_of("main"), server_of("proton"))  # clears the names resolved by the server
    tunnel = lambda port, proto="tcp": at(PHONE, tcp, "127.0.0.1", port, b"\n") if proto == "tcp" else at(PHONE, udp, "127.0.0.1", port)
    for port, proto, dst, out in ((7001, "tcp", "8.8.8.8:80", "main"), (7001, "udp", "8.8.8.8:80", "main"),
                                  (7002, "tcp", "220.181.38.148:80", "direct"), (7002, "udp", "220.181.38.148:80", "direct"),
                                  (7007, "tcp", "2001:4860:4860::8888:80", "main"),
                                  (7005, "tcp", SITE[4] + ":80", "main"), (7006, "tcp", LEARNED[4] + ":80", "proton"),
                                  (7101, "tcp", "8.8.8.8:80", "proton"), (7102, "tcp", "220.181.38.148:80", "proton")):
        got = tunnel(port, proto)
        v = 6 if dst.count(":") > 1 else 4
        # for a name, the server may use an address of either family
        other = {SITE[4]: SITE[6], LEARNED[4]: LEARNED[6]}.get(dst.removesuffix(":80"))
        check(f"client {proto} to {dst} -> {out}", f"src={EXIT[out][v]} dst={dst}" in got or other and via(got, out, other, 80), got)
    for port, what in ((7003, "8.8.8.8:853"), (7008, "8.8.8.8:3478")):
        rig.world.mark()
        got = tunnel(port)
        leaked = [e for e in rig.world.new() if e.get("dst") == what]
        check(f"client tcp to {what} is rejected", "src=" not in got and not leaked, got + (" LEAKED" if leaked else ""))
    for proto in ("udp", "tcp"):
        resolved_by("client", PHONE, "127.0.0.1", "example.com", PUBLIC_DNS, "main", proto, SITE[4], port=7004)

    case("SRV-02")
    server = os.fork()
    if server == 0:
        serve(5201)
    until(lambda: {("tcp", "5201"), ("udp", "5201")} <= heard_in(), True, 10)
    for v in (4, 6):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(PHONE, fn, HOST[v], 5201)
            check(f"{proto} server on {HOST[v]} responds to the internet", got == "pong", got)
    os.kill(server, signal.SIGKILL); os.waitpid(server, 0)


def tests_lan():
    section("14  lan: interfaces without rules of their own use the common ones; interfaces not in lan are not routed")
    case("LAN-01")
    who = "hotspot, without rules of its own:"
    kept = reconfigured(lambda t: re.sub(r"\n\tiifname\(wlan0\) -> \w+\n", "\n", t))
    check("rules of the hotspot are removed", "iifname(wlan0)" not in open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read(), "")
    for v in (4, 6):
        reach(who, G, FOREIGN[v], 80, "main")
        reach(who, G, CN[v], 80, "direct")
    refused(who, G, FOREIGN[4], 3478, prompt=False)
    for proto in ("udp", "tcp"):
        resolved_by(who, G, rig.gateway["g"][4], "example.com", PUBLIC_DNS, "main", proto, SITE[4])
    resolved_by(who, G, FOREIGN[4], "baidu.com", (NETWORK_DNS,), "direct", "udp", CN[4])
    resolved_by(who, G, rig.gateway["g"][4], "reddit.com", tuple(PROTON_DNS.values()), "proton", "udp", LEARNED[4])
    reach(who, G, LEARNED[4], 80, "proton")

    case("LAN-02")
    reconfigured(lambda t: re.sub(r"(\n\tlan\s*=) wlan0, vz-nspawn\n", r"\1 vz-nspawn\n", t))
    got = sh("bpftool net show dev wlan0")
    check("wlan0 not in lan: no LAN programs attached", "lan_" not in got and "uplink_egress" in got, got)
    got = sh("bpftool net show dev vz-nspawn")
    check("vz-nspawn in lan: LAN programs attached", "lan_ingress" in got and "lan_egress" in got, got)
    reach("c1, meanwhile:", C1, FOREIGN[4], 80, "main")
    reconfigured(kept)
    got = sh("bpftool net show dev wlan0")
    check("wlan0 in lan again: LAN programs attached", "lan_ingress" in got, got)
    reach("hotspot", G, FOREIGN[4], 80, rig.hotspot)

    case("LAN-03")
    stat = lambda: dict(re.findall(r"^(\w+) +(\d+)", sh("bpfroute stat"), re.M)); before = stat()
    sh('nft insert rule inet KILLSWITCH input iifname "vz-nspawn" udp dport 5399 accept')
    for group in ("239.7.7.7", "ff12::7777"):
        got = at(HOST_DEFAULT, to_group, group, "vz-nspawn")
        check(f"host to {group} on vz-nspawn: received by another program of this host in the group", got == "heard", got)
    got = {k: v for k, v in stat().items() if v != before[k]}
    check("no drops counted", not got, got)
    sh("nft -f /etc/nftables.conf")


def tests_answer():
    section("17  reject: LAN devices get an immediate error, and nothing gets out")
    case("ANS-01")
    kept = None
    for who, src, dev, port in (("c1", C1, "host0", "vb-c1"), ("hotspot", G, "wlan0", "wlan0")):
        if src == G:
            kept = reconfigured(lambda t: re.sub(r"\n\tiifname\(wlan0\) -> \w+\n", "\n", t))
        gw = gateways()[src[0]]
        rig.world.mark()
        for v in (4, 6):
            dst, cap = FOREIGN[v], 548 if v == 4 else 1232
            head = 28 if v == 4 else 48
            got = at(src, syn_answer, dev, dst, 3478, gw[v])
            check(f"{who} tcp {dst}:3478, checksum offload: reset", got == "rst+ack pending, ECONNREFUSED", got)
            at(HOST_DEFAULT, tx_checksum, port, 0)
            got = at(src, syn_answer, dev, dst, 3478, gw[v])
            check(f"{who} tcp {dst}:3478, no checksum offload on this host: reset, completed by the kernel", got == "rst+ack full, ECONNREFUSED", got)
            at(HOST_DEFAULT, tx_checksum, port, 1)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v])
            check(f"{who} udp {dst}:3478, checksum offload: port unreachable", got == f"unreachable quote={head + 1}", got)
            at(src, tx_checksum, dev, 0)
            got = at(src, syn_answer, dev, dst, 3478, gw[v])
            check(f"{who} tcp {dst}:3478, checksum in the packet: reset", got == "rst+ack full, ECONNREFUSED", got)
            for size in (1, 2, 3, 4, 1400):
                got = at(src, datagram_answers, dev, dst, 3478, gw[v], size)
                check(f"{who} udp {dst}:3478, {size} bytes: port unreachable, quoting up to {cap}",
                      got == f"unreachable quote={min(head + size, cap)}", got)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v], 3000)
            check(f"{who} udp {dst}:3478, fragmented: one response, to the first fragment", got == f"unreachable quote={cap}", got)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v], 5, 3)
            check(f"{who} udp {dst}:3478 three times in a second: one response", got == f"unreachable quote={head + 5}", got)
            got = at(src, again_answers, dev, dst, 3478, gw[v])
            want = f"unreachable quote={head + 1}"
            check(f"{who} udp {dst}:3478 again after a second: response; as broadcast: none",
                  got == f"{want} | {want} | no answer", got)
            got = at(src, segment_answer, dev, dst, 80, 0x18, b"0123456789")
            check(f"{who} tcp {dst}:80, data without a connection: reset", got == "rst full", got)
            got = at(src, segment_answer, dev, dst, 80, 0x01, b"0123456")
            check(f"{who} tcp {dst}:80, FIN without a connection: reset with ACK", got == "rst+ack full", got)
            got = at(src, segment_answer, dev, dst, 80, 0x04)
            check(f"{who} tcp {dst}:80, RST without a connection: no response", got == "no answer", got)
            at(src, tx_checksum, dev, 1)
        # the response arrives while connect() holds the socket lock, so the
        # kernel defers the error to the next call
        got = at(src, syn_answer, dev, FOREIGN[4], 3478, gw[4], b"\x01\x01\x01\x00")
        check(f"{who} tcp {FOREIGN[4]}:3478 with IP options: port unreachable",
              got in ("unreachable quote=64, ECONNREFUSED", "unreachable quote=64; unreachable quote=64, ECONNREFUSED"), got)
        leaked = [e for e in rig.world.new() if e.get("dst", "").endswith(":3478")]
        check(f"{who}: nothing arrived at any destination", not leaked, leaked)
    reconfigured(kept)
    case("ANS-02")
    got = sh("nft list ruleset")
    check("no firewall rule generates the errors", "reject" not in got and "mark 0x00000003" not in got, "")


SERVICE = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if sys.argv[1] == "::" else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, peer = s.recvfrom(2000)
    s.sendto(b"service", peer)
"""


def tests_service():
    section("18  services on this host respond to LAN devices from the address queried")
    case("SVC-01")
    held = [subprocess.Popen([sys.executable, "-c", SERVICE, a, str(p)]) for a, p in (("::", 20123), ("0.0.0.0", 20124))]
    until(lambda: {("udp", "20123"), ("udp", "20124")} <= heard_in(), True, 10)
    # the firewall of the test environment only allows containers to use DNS on
    # the host
    sh('nft insert rule inet KILLSWITCH input iifname "vz-nspawn" udp dport { 20123, 20124 } accept')
    try:
        for who, src in (("c1", C1), ("hotspot", G)):
            gw = gateways()[src[0]]
            for port, sock in ((20123, "one socket for both"), (20124, "IPv4 socket")):
                for v in (4, 6) if port == 20123 else (4,):
                    for name_, dst in (("address of the uplink", HOST[v]), ("address of the gateway", gw[v])):
                        got = at(src, udp_unconnected, [(dst, port)] * 2)
                        check(f"{who} udp {dst}:{port}, {name_}, {sock}: responses from that address, twice",
                              got == " | ".join([f"from={dst} service"] * 2), got)
        got = at(HOST_DEFAULT, udp_unconnected, [("127.0.0.1", 20124), (HOST[4], 20124)])
        check("host udp to a local service: unchanged", got == f"from=127.0.0.1 service | from={HOST[4]} service", got)
    finally:
        for h in held: h.kill()
        sh("nft -f /etc/nftables.conf")
