"""Which outbound a flow gets, and what must not get out."""
from lib import *


def tests_destination():
    section("1  by destination: host process, like-host container")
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
        check(f"host ping {FOREIGN[v]} (not proxied, leaves directly)", got == "echo reply", got)


def tests_pinned():
    section("2  pinned sources: groups, a container by MAC, the hotspot")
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
    section("3  UDP: one unconnected socket to several destinations, datagrams above the MTU, TCP bulk")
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
    case("UDP-02")
    # sslocal refuses to send what does not fit in one packet to its server, so the
    # proxied case is 1400 bytes arriving in fragments over a 1280-byte path
    sh("ip route add 8.8.8.8 via 10.99.0.1 mtu 1280; ip -6 route add 2001:4860:4860::8888 via fd99::1 mtu 1280;"
       "ip -n c1 link set host0 mtu 1280")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            got = at(src, udp, FOREIGN[v], 80, 1400)
            check(f"{who} udp 1400 bytes in fragments {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80) and "len=1400" in got, got)
    sh("ip route del 8.8.8.8; ip -6 route del 2001:4860:4860::8888; ip -n c1 link set host0 mtu 1500")
    sh("ip -n g link set wlan0 mtu 1280")
    for v in (4, 6):
        got = at(G, udp, FOREIGN[v], 80, 1400)
        check(f"hotspot udp 1400 bytes in fragments {FOREIGN[v]} -> {rig.hotspot}", via(got, rig.hotspot, FOREIGN[v], 80) and "len=1400" in got, got)
    sh("ip -n g link set wlan0 mtu 1500")
    case("TCP-01")
    for who, src, dst, out in (("host", HOST_DEFAULT, FOREIGN[4], "main"), ("host", HOST_DEFAULT, FOREIGN[6], "main"),
                               ("host", HOST_DEFAULT, CN[4], "direct"), ("c1", C1, FOREIGN[4], "main"),
                               ("c1", C1, FOREIGN[6], "main"), ("hotspot", G, FOREIGN[4], rig.hotspot)):
        got = at(src, tcp_bulk, dst)
        check(f"{who} tcp 2 MiB {dst} -> {out}", via(got, out, dst, 9) and f"len={2 << 20} sha=MATCH" in got, got[:80])


def tests_refused():
    section("4  what must not get out")
    for v in (4, 6):
        case("REF-01")
        refused("host", HOST_DEFAULT, FOREIGN[v], 3478)
        reach("host", HOST_DEFAULT, FOREIGN[v], 853, "main", ("tcp",))
        refused("c1", C1, FOREIGN[v], 853, ("tcp",))
        refused("c1", C1, FOREIGN[v], 3478)
        case("REF-02")
        for who, src in (("c1", C1), ("c2", C2), ("hotspot", G)):
            got = at(src, ping, FOREIGN[v])
            check(f"{who} ping {FOREIGN[v]} gets no echo", got != "echo reply", got)
    case("MPTCP-01")
    got = at(HOST_DEFAULT, tcp_other, FOREIGN[4], 80, socket.AF_INET, 262)
    check(f"host mptcp socket to {FOREIGN[4]} does not leave directly", f"src={HOST[4]}" not in got, got)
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
    """tcp() as another program: the same interpreter under another name."""
    return subprocess.run([python, "-c", "import socket, sys\n"
                           "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 6)\n"
                           "print(s.recv(300).decode(), end='')", dst, str(port)], capture_output=True, text=True).stdout


def from_port(proto, server, qname, wait):
    """A query from a port of its own. Without waiting for the answer the port is free at once: a connection is reset."""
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
    section("6  a domain rule decides the resolver of the name and the outbound of the addresses it resolves to")
    case("DOM-01")
    proton_dns = tuple(PROTON_DNS.values())
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4]), ("c1", C1, FOREIGN[4])):
        sh(rig.forget)
        for v in (4, 6):
            reach(who + ", not asked yet:", src, LEARNED[v], 80, "main", ("tcp",))
        resolved_by(who, src, server, "reddit.com", proton_dns, "proton", "udp", LEARNED[4])
        resolved_by(who, src, server, "reddit.com", proton_dns, "proton", "udp", LEARNED[6], qtype=28)
        for v in (4, 6):
            reach(who, src, LEARNED[v], 80, "proton")
    sh(rig.forget)
    resolved_by("host", HOST_DEFAULT, "127.0.0.1", "reddit.com", proton_dns, "proton", "tcp", LEARNED[4])
    for port in (80, 443):
        reach("host, asked over tcp:", HOST_DEFAULT, LEARNED[4], port, "proton")
    case("DOM-02")
    reach("direct-group", HOST_DIRECT, LEARNED[4], 80, "direct")
    reach("hk-group", HOST_HK, LEARNED[4], 80, "hk")
    sh(rig.forget)
    resolved_by("hk-group", HOST_HK, "127.0.0.1", "reddit.com", tuple(CF_DNS.values()), "hk", "udp", LEARNED[4])
    reach("host, the name asked only by hk-group:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    reach("c1, the name asked only by this host:", C1, LEARNED[4], 80, "main", ("tcp",))

    def ask(src, suffix, v=4, proto="udp", qname=None):
        server = rig.gateway["c1"][v] if src == C1 else {4: "127.0.0.1", 6: "::1"}[v]
        for qtype in (1, 28):
            got = at(src, dns, server, qname or unique(suffix), qtype, proto)
            check(f"{suffix} asked over {proto}", LEARNED[4 if qtype == 1 else 6] in got, got)

    conflicts = lambda: int(re.search(r"domain_conflict +(\d+)", sh("bpfroute stat")).group(1))
    ruled, plain = "reddit.com", "shared.example.com"
    case("DOM-03")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for proto in ("udp", "tcp"):
            sh(rig.forget); n = [conflicts()]
            for suffix, out in ((ruled, "proton"), (plain, "main"), (plain, "main"), (ruled, "proton")):
                ask(src, suffix, proto=proto); n.append(conflicts())
                for v in (4, 6):
                    reach(f"{who}, last asked for {suffix}:", src, LEARNED[v], 80, out)
            check(f"{who} {proto}: each change of what an address stands for is counted", [x - n[0] for x in n] == [0, 0, 2, 2, 4], n)
    case("DOM-04")
    for first, then in ((HOST_DEFAULT, C1), (C1, HOST_DEFAULT)):
        sh(rig.forget); n = conflicts()
        ask(first, ruled); ask(then, plain)
        for v in (4, 6):
            reach(f"{first[0] or 'host'}, another asked for the other name later:", first, LEARNED[v], 80, "proton")
            reach(f"{then[0] or 'host'}, another asked for the other name before:", then, LEARNED[v], 80, "main")
        check("that is no conflict", conflicts() == n, conflicts() - n)
    case("DOM-05")
    a, b, c = (in_cgroup(name) for name in "abc")
    sh(rig.forget); n = conflicts()
    qname = unique(ruled)
    ask(a, ruled, qname=qname); ask(b, plain)
    outs = lambda when, want: [reach(f"{when}: cgroup {k}", src, LEARNED[v], 80, out) for v in (4, 6) for k, src, out in zip("abc", (a, b, c), want)]
    outs("a asked, then b, c never", ("proton", "main", "main"))
    seen = len(asked(qname)); ask(a, ruled, qname=qname)
    check("the same question again is answered from the cache", len(asked(qname)) == seen == 2, seen)
    outs("a asked once more", ("proton", "main", "main"))
    check("none of it is a conflict", conflicts() == n, conflicts() - n)
    ask(b, ruled, qname=qname)
    outs("b got the answer of a from the cache", ("proton", "proton", "main"))
    case("DOM-06")
    for v in (4, 6):
        sh(rig.forget); ask(C1, ruled, v)
        for to in (4, 6):
            reach(f"c1, asked over IPv{v}:", C1, LEARNED[to], 80, "proton")
    case("DOM-09")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        for proto in ("udp", "tcp"):
            sh(rig.forget); at(src, dns, server, unique(ruled), 65, proto)
            for v in (4, 6):
                reach(f"{who}, only an HTTPS record asked for over {proto}:", src, LEARNED[v], 80, "proton", ("tcp",))
    case("DOM-07")
    sh(rig.forget); ask(a, ruled); ask(b, plain); ask(C1, ruled); n = conflicts()
    kept = reconfigured(lambda t: t.replace("\tdomain(hltv.org", f"\tdomain({plain}) -> hk\n\tdomain(hltv.org"))
    outs("a condition more that names what b asked for, nobody has asked since", ("proton", "hk", "main"))
    for v in (4, 6):
        reach("c1, nobody has asked since", C1, LEARNED[v], 80, "proton")
    ask(b, plain)
    outs("b asked again", ("proton", "hk", "main"))
    check("that is no conflict: it is the configuration that changed", conflicts() == n, conflicts() - n)
    reconfigured(lambda t: kept)
    outs("without the condition again, nobody has asked since", ("proton", "main", "main"))
    case("DOM-11")
    sh(rig.forget)
    first, second = Process(a), Process(a)
    for who, suffix in ((first, ruled), (second, plain)):
        for qtype in (1, 28):
            got = who.run(dns, "127.0.0.1", unique(suffix), qtype)
            check(f"one process asks for {suffix}", LEARNED[4 if qtype == 1 else 6] in got, got)
    other = f"{RUN}/another"
    sh(f"cp -L /usr/bin/python3 {other}")
    for v in (4, 6):
        for who, run, out in (("the first process", first.run, "proton"), ("the second", second.run, "main"),
                              ("a third of the same program", lambda *args: at(a, *args), "main"),
                              ("another program of the unit", lambda *args: at(a, elsewhere, other, *args[1:]), "main")):
            got = run(tcp, LEARNED[v], 80)
            check(f"{who} tcp {LEARNED[v]}:80 -> {out}", via(got, out, LEARNED[v], 80), got)
    for qtype in (1, 28):
        second.run(dns, "127.0.0.1", unique(ruled), qtype)
    for v in (4, 6):
        reach("a third, the second asked for the other name now:", a, LEARNED[v], 80, "proton", ("tcp",))
        got = at(a, elsewhere, other, LEARNED[v], 80)
        check(f"another program of the unit, still not asked, tcp {LEARNED[v]}:80 -> main", via(got, "main", LEARNED[v], 80), got)
    first.close(); second.close()
    case("DOM-12")
    daemon = int(sh(f"systemctl show -P MainPID {rig.daemon}"))
    for proto in ("udp", "tcp"):
        for then, now, outs_then, out_now in ((ruled, plain, {"udp": "proton", "tcp": "main"}, "main"), (plain, ruled, {"udp": "main", "tcp": "main"}, "proton")):
            sh(rig.forget); next_ = Process(b)
            os.kill(daemon, signal.SIGSTOP)
            try:
                got = [at(a, from_port, proto, "127.0.0.1", unique(then), False)]
                next_.calls.send((from_port, (proto, "127.0.0.1", unique(now), True))); time.sleep(0.5)
            finally:
                os.kill(daemon, signal.SIGCONT)
            got.append(next_.calls.recv()); next_.close()
            check(f"{proto}: two cgroups ask from one port, one after the other, before the first is heard", got == ["sent", "answered"], got)
            time.sleep(1)
            reach(f"{proto}, who had the port first and asked for {then}:", a, LEARNED[4], 80, outs_then[proto], ("tcp",))
            reach(f"{proto}, who had it next and asked for {now}:", b, LEARNED[4], 80, out_now, ("tcp",))
    for _, path in (a, b, c):
        os.rmdir(path)


def tests_constant():
    section("7  a flow keeps its outbound when the rules change under it")
    case("CONST-01")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        sh(rig.forget)
        for v in (4, 6):
            dst = LATER[v]
            flows = {kind: Flow(src, kind, dst) for kind in ("tcp", "udp")}
            for kind, f in flows.items():
                got = f.read()
                check(f"{who} {kind} flow to {dst} starts on main", f"src={EXIT['main'][v]}" in got, got)
            got = at(src, dns, server, "x.reddit.com", 1 if v == 4 else 28)
            check(f"{who} then the address is learned for proton", dst in got, got)
            for kind, f in flows.items():
                got = f.again()
                check(f"{who} {kind} flow to {dst} stays on main", f"src={EXIT['main'][v]}" in got, got)
                f.close()
            reach(who, src, dst, 80, "proton")


def tests_server():
    section("8  clients of this host's ssserver")
    case("SRV-01")
    sh("systemctl restart shadowsocks-rust-server@main shadowsocks-rust-server@proton"); time.sleep(2)  # forgets the names it resolved
    tunnel = lambda port, proto="tcp": at(PHONE, tcp, "127.0.0.1", port, b"\n") if proto == "tcp" else at(PHONE, udp, "127.0.0.1", port)
    for port, proto, dst, out in ((7001, "tcp", "8.8.8.8:80", "main"), (7001, "udp", "8.8.8.8:80", "main"),
                                  (7002, "tcp", "220.181.38.148:80", "direct"), (7002, "udp", "220.181.38.148:80", "direct"),
                                  (7007, "tcp", "2001:4860:4860::8888:80", "main"),
                                  (7005, "tcp", SITE[4] + ":80", "main"), (7006, "tcp", LEARNED[4] + ":80", "proton"),
                                  (7101, "tcp", "8.8.8.8:80", "proton"), (7102, "tcp", "220.181.38.148:80", "proton")):
        got = tunnel(port, proto)
        v = 6 if dst.count(":") > 1 else 4
        check(f"client {proto} to {dst} -> {out}", f"src={EXIT[out][v]} dst={dst}" in got, got)
    for port, what in ((7003, "8.8.8.8:853"), (7008, "8.8.8.8:3478")):
        rig.world.mark()
        got = tunnel(port)
        leaked = [e for e in rig.world.new() if e.get("dst") == what]
        check(f"client tcp to {what} does not get out", "src=" not in got and not leaked, got + (" LEAKED" if leaked else ""))
    for proto in ("udp", "tcp"):
        resolved_by("client", PHONE, "127.0.0.1", "example.com", PUBLIC_DNS, "main", proto, SITE[4], port=7004)

    case("SRV-02")
    server = os.fork()
    if server == 0:
        serve(5201)
    time.sleep(0.3)
    for v in (4, 6):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(PHONE, fn, HOST[v], 5201)
            check(f"a {proto} server on this host answers {HOST[v]} -> the internet", got == "pong", got)
    os.kill(server, signal.SIGKILL); os.waitpid(server, 0)


def tests_lan():
    section("14  lan: an interface without a line of its own follows the rules; one outside lan is left alone")
    case("LAN-01")
    who = "hotspot, without a line of its own:"
    kept = reconfigured(lambda t: re.sub(r"\n\tiifname\(wlan0\) -> \w+\n", "\n", t))
    check("the line of the hotspot is gone from route", "iifname(wlan0)" not in open(f"/etc/{rig.daemon}/{rig.daemon}.conf").read(), "")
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
    check("wlan0 outside lan: no program of the guests is on it", "guest_" not in got and "uplink_egress" in got, got)
    got = sh("bpftool net show dev vz-nspawn")
    check("vz-nspawn in lan: the programs of the guests are on it", "guest_ingress" in got and "guest_egress" in got, got)
    reach("c1, meanwhile:", C1, FOREIGN[4], 80, "main")
    reconfigured(kept)
    got = sh("bpftool net show dev wlan0")
    check("wlan0 in lan again: the programs are back", "guest_ingress" in got, got)
    reach("hotspot", G, FOREIGN[4], 80, rig.hotspot)


def tests_answer():
    section("17  reject: the guest is answered by the program, at once, and nothing gets out")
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
            check(f"{who} tcp {dst}:3478, checksum left to the device: reset", got == "rst+ack pending, ECONNREFUSED", got)
            at(HOST_DEFAULT, tx_checksum, port, 0)
            got = at(src, syn_answer, dev, dst, 3478, gw[v])
            check(f"{who} tcp {dst}:3478, and this host's device finishes none: reset, finished by the kernel", got == "rst+ack full, ECONNREFUSED", got)
            at(HOST_DEFAULT, tx_checksum, port, 1)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v])
            check(f"{who} udp {dst}:3478, checksum left to the device: port unreachable", got == f"unreachable quote={head + 1}", got)
            at(src, tx_checksum, dev, 0)
            got = at(src, syn_answer, dev, dst, 3478, gw[v])
            check(f"{who} tcp {dst}:3478, checksum in the packet: reset", got == "rst+ack full, ECONNREFUSED", got)
            for size in (1, 2, 3, 4, 1400):
                got = at(src, datagram_answers, dev, dst, 3478, gw[v], size)
                check(f"{who} udp {dst}:3478, {size} bytes: port unreachable, quoting up to {cap}",
                      got == f"unreachable quote={min(head + size, cap)}", got)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v], 3000)
            check(f"{who} udp {dst}:3478 in fragments: one answer, to the first", got == f"unreachable quote={cap}", got)
            got = at(src, datagram_answers, dev, dst, 3478, gw[v], 5, 3)
            check(f"{who} udp {dst}:3478 three times in a second: one answer", got == f"unreachable quote={head + 5}", got)
            got = at(src, again_answers, dev, dst, 3478, gw[v])
            want = f"unreachable quote={head + 1}"
            check(f"{who} udp {dst}:3478 again a second later: answered; sent to the whole link: not",
                  got == f"{want} | {want} | no answer", got)
            got = at(src, segment_answer, dev, dst, 80, 0x18, b"0123456789")
            check(f"{who} tcp {dst}:80, data of no connection: reset", got == "rst full", got)
            got = at(src, segment_answer, dev, dst, 80, 0x01, b"0123456")
            check(f"{who} tcp {dst}:80, a FIN of no connection: reset that acknowledges it", got == "rst+ack full", got)
            got = at(src, segment_answer, dev, dst, 80, 0x04)
            check(f"{who} tcp {dst}:80, a reset of no connection: no answer", got == "no answer", got)
            at(src, tx_checksum, dev, 1)
        # The answer comes back while connect() still holds the socket, so the kernel only notes it and acts on the next one.
        got = at(src, syn_answer, dev, FOREIGN[4], 3478, gw[4], b"\x01\x01\x01\x00")
        check(f"{who} tcp {FOREIGN[4]}:3478 with IP options: port unreachable",
              got in ("unreachable quote=64, ECONNREFUSED", "unreachable quote=64; unreachable quote=64, ECONNREFUSED"), got)
        leaked = [e for e in rig.world.new() if e.get("dst", "").endswith(":3478")]
        check(f"{who}: nothing of it arrived anywhere", not leaked, leaked)
    reconfigured(kept)
    case("ANS-02")
    got = sh("nft list ruleset")
    check("no rule of the firewall rejects for the program", "reject" not in got and "mark 0x00000003" not in got, "")


SERVICE = r"""
import socket, sys
s = socket.socket(socket.AF_INET6 if sys.argv[1] == "::" else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    data, peer = s.recvfrom(2000)
    s.sendto(b"service", peer)
"""


def tests_service():
    section("18  a service of this host answers a guest from the address the guest asked")
    case("SVC-01")
    held = [subprocess.Popen([sys.executable, "-c", SERVICE, a, str(p)]) for a, p in (("::", 40123), ("0.0.0.0", 40124))]
    time.sleep(0.5)
    # the firewall of this environment lets a container reach nothing on the host but the DNS
    sh('nft insert rule inet KILLSWITCH input iifname "vz-nspawn" udp dport { 40123, 40124 } accept')
    try:
        for who, src in (("c1", C1), ("hotspot", G)):
            gw = gateways()[src[0]]
            for port, sock in ((40123, "one socket for both"), (40124, "IPv4 socket")):
                for v in (4, 6) if port == 40123 else (4,):
                    for name_, dst in (("the uplink's address", HOST[v]), ("the gateway's address", gw[v])):
                        got = at(src, udp_unconnected, [(dst, port)] * 2)
                        check(f"{who} udp {dst}:{port}, {name_}, {sock}: answered from there, twice",
                              got == " | ".join([f"from={dst} service"] * 2), got)
        got = at(HOST_DEFAULT, udp_unconnected, [("127.0.0.1", 40124), (HOST[4], 40124)])
        check("host udp to its own service: as before", got == f"from=127.0.0.1 service | from={HOST[4]} service", got)
    finally:
        for h in held: h.kill()
        sh("nft -f /etc/nftables.conf")
