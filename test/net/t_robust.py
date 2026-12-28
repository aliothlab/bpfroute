"""Restarts, reloads, failures and those who try to get around it."""
from lib import *


def tests_robust():
    section("9  nothing leaks while parts restart")
    probes = (("host", HOST_DEFAULT), ("c1", C1))

    case("RST-01")
    away(client_of("main"))
    rig.world.mark()
    for who, src in probes:
        for v in (4, 6):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = at(src, fn, FOREIGN[v], 80)
                check(f"sslocal@main stopped: {who} {proto} {FOREIGN[v]} fails", got.startswith("ERR") or got == "closed", got)
    leaked = [e for e in rig.world.new() if e["dst"].startswith((FOREIGN[4] + ":", FOREIGN[6] + ":"))]
    check("sslocal@main stopped: nothing for it reached the world", not leaked, leaked[:2])
    again(client_of("main"))
    for who, src in probes:
        for v in (4, 6):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
                check(f"sslocal@main started again: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("RST-02")
    rig.world.mark()
    stop_r, stop_w = os.pipe()
    senders = []
    for who, src in probes:
        pid = os.fork()
        if pid == 0:
            os.close(stop_w); enter(*src)
            # each source of datagrams costs the proxy memory for minutes
            n = 0
            while not select.select([stop_r], [], [], 0.01)[0]:
                n += 1
                for v in (4, 6):
                    for kind in (socket.SOCK_STREAM,) if n % 4 else (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                        s = socket.socket(fam(FOREIGN[v]), kind); s.setblocking(False)
                        try:
                            s.connect((FOREIGN[v], 443))
                            if kind == socket.SOCK_DGRAM:
                                s.send(b"q")
                        except OSError:
                            pass
                        time.sleep(0.005); s.close()
            os._exit(0)
        senders.append(pid)
    time.sleep(1)
    for _ in range(3):
        restart()
    os.close(stop_w)
    for pid in senders:
        os.waitpid(pid, 0)
    time.sleep(0.5)
    seen = [e for e in rig.world.new() if e["dst"].endswith(":443")]
    leaked = [e for e in seen if e["src"] in HOST.values()]
    check(f"reload x3 under traffic: none of {len(seen)} arrivals came straight from this host", len(seen) > 20 and not leaked, leaked[:2])
    for who, src in probes:
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"after reload: {who} tcp {FOREIGN[4]} -> main", via(got, "main", FOREIGN[4], 80), got)

    case("RST-03")
    began = time.time()
    sh("ip link add eth1 type veth peer name eth1 netns w; ip addr add 10.98.0.2/24 dev eth1; ip link set eth1 up;"
       "ip -n w addr add 10.98.0.1/24 dev eth1; ip -n w link set eth1 up;"
       "ip route add 8.8.4.4 via 10.98.0.1; ip route add 5.154.155.54 via 10.98.0.1")
    within("new uplink: it is served at once", 1, lambda: served("eth1"), True, began)
    for who, src in probes:
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(src, fn, "8.8.4.4", 80)
            check(f"new uplink: {who} {proto} 8.8.4.4 -> main", via(got, "main", "8.8.4.4", 80), got)
            got = at(src, fn, CN_LONG[4], 80)
            check(f"new uplink: {who} {proto} {CN_LONG[4]} leaves through it", f"src=10.98.0.2 dst={CN_LONG[4]}:80" in got, got)
    for _ in range(30):
        began = time.time(); sh("ip link set eth1 name eth9; ip link set eth9 name eth1")
    within("new uplink renamed 60 times: it is served at once", 1, lambda: served("eth1"), True, began)
    for who, src in probes:
        got = at(src, udp, "8.8.4.4", 80)
        check(f"new uplink renamed 60 times: {who} udp 8.8.4.4 -> main", via(got, "main", "8.8.4.4", 80), got)
    sh("ip link del eth1")

    if not rig.daemon:
        return
    case("RST-04")
    both = [(who, src, v, proto, fn) for who, src in probes for v in (4, 6) for proto, fn in (("tcp", tcp), ("udp", udp))]
    leave()
    rig.world.mark()
    for who, src, v, proto, fn in both:
        got = at(src, fn, FOREIGN[v], 80)
        if OWN:
            check(f"{rig.daemon} stopped, and its client: {who} {proto} {FOREIGN[v]} fails", got.startswith("ERR") or got == "closed", got)
        else:
            check(f"{rig.daemon} stopped: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)
        got = at(src, fn, CN[v], 80)
        check(f"{rig.daemon} stopped: {who} {proto} {CN[v]} -> direct", via(got, "direct", CN[v], 80), got)
    leaked = [e for e in rig.world.new() if e["dst"].startswith((FOREIGN[4] + ":", FOREIGN[6] + ":")) and e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped: nothing for {FOREIGN[4]} came straight from this host", not leaked, leaked[:2])
    rig.world.mark()
    if not OWN:
        renew(client_of('main'))
    for who, src, v, proto, fn in both:
        got = at(src, fn, FOREIGN[v], 443)
        check(f"{rig.daemon} stopped, sslocal@main restarted: {who} {proto} {FOREIGN[v]} -> main or fails",
              got.startswith("ERR") or got == "closed" or via(got, "main", FOREIGN[v], 443), got)
    leaked = [e for e in rig.world.new() if e["dst"].endswith(":443") and e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped, sslocal@main restarted: nothing came straight from this host", not leaked, leaked[:2])
    back()
    for who, src, v, proto, fn in both:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"{rig.daemon} started again: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)
        if not via(got, "main", FOREIGN[v], 80):
            print(sh(f"bpfroute route {FOREIGN[v]}; ss -uanp | grep -c ss-local; ss -uanp | grep sslocal | head -8; "
                     "journalctl -u shadowsocks-rust-local@main -u bpfroute -n 12 --no-pager | cut -c1-200; "
                     "bpftool map dump pinned /run/bpfroute/bpf/config/outbounds 2>&1 | head -20"))


def tests_hard():
    section("10  nobody gets around it: bound sockets, effective group, forged packets, a false proxy")
    for v in (4, 6):
        case("HARD-01")
        for who, src, out in (("host", HOST_DEFAULT, "main"), ("proton-group", HOST_PROTON, "proton")):
            for proto in ("tcp", "udp"):
                got = at(src, bound_to, "eth0", proto, FOREIGN[v], 80)
                check(f"{who} {proto} bound to eth0, {FOREIGN[v]} -> {out}", via(got, out, FOREIGN[v], 80), got)
                got = at(src, bound_from, (HOST[v], 0), proto, FOREIGN[v], 80)
                check(f"{who} {proto} bound to {HOST[v]}, {FOREIGN[v]} -> {out}", via(got, out, FOREIGN[v], 80), got)
        if rig.daemon and v == 4:
            got = at(HOST_DEFAULT, bound_to, "lo", "udp", FOREIGN[v], 80)
            check(f"host udp bound to lo, {FOREIGN[v]} is refused", got == "ERR EPERM", got)
        for proto in ("tcp", "udp"):
            got = at(HOST_DEFAULT, bound_to, "eth0", proto, CN[v], 80)
            check(f"host {proto} bound to eth0, {CN[v]} -> direct", via(got, "direct", CN[v], 80), got)
            case("HARD-02")
            got = at(HOST_DEFAULT, with_egid, "tproxy-proton", tcp if proto == "tcp" else udp, FOREIGN[v], 80)
            check(f"effective group tproxy-proton {proto} {FOREIGN[v]} -> proton", via(got, "proton", FOREIGN[v], 80), got)

    case("HARD-03")
    c2 = sh("ip -n c2 -4 -o addr show host0 | awk '{print $4}' | cut -d/ -f1")
    got = at(C1, spoofed_udp, c2, 20123, FOREIGN[4], 80); time.sleep(0.3)
    got = at(C2, bound_from, ("", 20123), "udp", FOREIGN[4], 80)
    check("c1 forged c2's address first; c2 udp from that port -> proton", via(got, "proton", FOREIGN[4], 80), got)
    got = at(C1, spoofed_udp, HOST[4], 20124, FOREIGN[4], 80); time.sleep(0.3)
    got = at(HOST_PROTON, bound_from, ("", 20124), "udp", FOREIGN[4], 80)
    check("c1 forged this host's address first; proton-group udp from that port -> proton", via(got, "proton", FOREIGN[4], 80), got)
    got = at(G, spoofed_udp, HOST[4], 20125, FOREIGN[4], 80); time.sleep(0.3)
    got = at(HOST_HK, bound_from, ("", 20125), "udp", FOREIGN[4], 80)
    check("hotspot forged this host's address first; hk-group udp from that port -> hk", via(got, "hk", FOREIGN[4], 80), got)

    case("HARD-04")
    sh(rig.flush)
    got = at(C1, bound_from, ("", 20200), "tcp", LATER[4], 80)
    check(f"c1 tcp from port 20200 to {LATER[4]} -> main", via(got, "main", LATER[4], 80), got)
    at(C1, dns, rig.gateway["c1"][4], "x.reddit.com")
    got = at(C1, bound_from, ("", 20200), "tcp", LATER[4], 80)
    check(f"c1 a new connection from the same port, address learned meanwhile -> proton", via(got, "proton", LATER[4], 80), got)

    case("HARD-05")
    away(client_of("hk"))
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r); squat(34685, 5, w); os._exit(0)
    os.close(w); os.read(r, 1); rig.world.mark()
    got = at(HOST_HK, tcp, FOREIGN[4], 80)
    seen = os.read(r, 200).decode(); os.close(r); os.waitpid(pid, 0)
    leaked = [e for e in rig.world.new() if e.get("dst") == f"{FOREIGN[4]}:80"]
    check("sslocal@hk stopped, another listener on its port: hk-group tcp fails", got.startswith("ERR") and not leaked, got)
    check("sslocal@hk stopped, another listener on its port: it gets nothing", seen.startswith("nothing"), seen)
    again(client_of("hk"))
    got = wait_for(lambda: at(HOST_HK, tcp, FOREIGN[4], 80))
    check("sslocal@hk started again: hk-group tcp -> hk", via(got, "hk", FOREIGN[4], 80), got)

    for v in (4, 6):
        case("HARD-06")
        got = at(HOST_PROTON, accepted_then, FOREIGN[v], 80)
        check(f"proton-group, a socket from accept() connected again to {FOREIGN[v]} -> proton", via(got, "proton", FOREIGN[v], 80), got)
        case("HARD-07")
        child = forked(HOST_DEFAULT, posing_as, FOREIGN[v], 34684, HOST[v], 20300 + v, 4)
        got = at(HOST_HK, bound_from, (HOST[v], 20300 + v), "udp", FOREIGN[v], 34684)
        seen = result(*child)
        check(f"somebody poses as {FOREIGN[v]} towards hk-group's socket: udp -> hk", via(got, "hk", FOREIGN[v], 34684), got)
        check(f"somebody poses as {FOREIGN[v]} towards hk-group's socket: gets nothing", seen.startswith("nothing"), seen)
    for v in (4, 6):
        case("PORT-02")
        first = at(HOST_DEFAULT, udp, FOREIGN[v], 34684)
        got = at(HOST_DEFAULT, udp, FOREIGN[v], 80)
        check(f"host udp to {FOREIGN[v]} on the number of main's own port -> main", via(first, "main", FOREIGN[v], 34684), first)
        check(f"host udp after the proxy answered from that port -> main", via(got, "main", FOREIGN[v], 80), got)
    case("HARD-08")
    child = forked(HOST_PROTON, answering, 20310, 1.5, FOREIGN[4], 80)
    at(G, spoofed_udp, FOREIGN[4], 80, HOST[4], 20310)
    got = result(*child)
    check(f"hotspot forged a packet from {FOREIGN[4]} to proton-group's socket; its udp there -> proton", via(got, "proton", FOREIGN[4], 80), got)

    case("DNS-05")
    for who, src, server in (("c1", C1, FOREIGN[4]), ("hotspot", G, NETWORK_DNS))[:2 if rig.hotspot == "direct" else 1]:
        got = at(src, dns_big, server, "big.baidu.com")
        check(f"{who} an answer above the MTU asked from {server}", not got.startswith("ERR"), got)

    if not rig.daemon:
        return
    stop()
    case("HARD-09")
    old = {v: Flow(HOST_PROTON, "udp", FOREIGN[v]) for v in (4, 6)}
    for f in old.values():
        f.read()
    start()
    wait_for(lambda: at(HOST_DEFAULT, udp, FOREIGN[4], 80))
    for v, f in old.items():
        got = f.again()
        check(f"proton-group udp socket connected to {FOREIGN[v]} before {rig.daemon} was first loaded -> proton", f"src={EXIT['proton'][v]}" in got, got)
        f.close()

    case("RELOAD-04")
    conf = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(conf).read()
    block = lambda name: re.search(r"^\t%s \{\n.*?^\t\}\n" % name, kept[kept.index("\noutbound {"):], re.M | re.S).group(0)
    hk, proton = block("hk"), block("proton")
    moved = kept.replace(hk, "\0").replace(proton, hk).replace("\0", proton)
    assert moved != kept
    flows = {"hk-group udp": Flow(HOST_HK, "udp", FOREIGN[4]), "lan tcp": Flow(STAYS_LAN, "tcp", FOREIGN[4])}
    for f in flows.values():
        f.read()
    try:
        open(conf, "w").write(moved.replace("skgid(tproxy-hk)               -> hk", "skgid(tproxy-hk)               -> proton"))
        restart(); rig.world.mark()
        got = flows["hk-group udp"].again()
        check("group tproxy-hk now pinned to proton, outbounds listed in another order: its open udp flow stays on hk", f"src={EXIT['hk'][4]}" in got, got)
        got = at(HOST_HK, udp, FOREIGN[4], 80)
        check("and a new one of that group -> proton", via(got, "proton", FOREIGN[4], 80), got)
        got = flows["lan tcp"].again()
        leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
        check(f"outbounds listed in another order: a container's open tcp connection stays on {STAYS}, nothing leaves directly",
              f"src={EXIT[STAYS][4]}" in got and not leaked, got + (" LEAKED" if leaked else ""))
        open(conf, "w").write(moved)
        restart()
        for who, src, out in (("hk-group", HOST_HK, "hk"), ("proton-group", HOST_PROTON, "proton"), ("host", HOST_DEFAULT, "main"), ("c2", C2, "proton")):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = wait_for(lambda: at(src, fn, FOREIGN[4], 80))
                check(f"outbounds listed in another order: {who} {proto} -> {out}", via(got, out, FOREIGN[4], 80), got)
    finally:
        open(conf, "w").write(kept)
        restart()
        for f in flows.values():
            f.close()
    got = wait_for(lambda: at(HOST_HK, tcp, FOREIGN[4], 80))
    check("configuration restored: hk-group tcp -> hk", via(got, "hk", FOREIGN[4], 80), got)

    case("FAIL-06")
    stop()
    server = os.fork()
    if server == 0:
        serve(5201)
    try:
        open(conf, "w").write(kept + "outbound\n")
        sh(f"systemctl start {rig.daemon}"); rig.world.mark()
        for who, src, dst in (("host", HOST_DEFAULT, FOREIGN), ("host", HOST_DEFAULT, CN), ("proton-group", HOST_PROTON, FOREIGN),
                              ("direct-group", HOST_DIRECT, FOREIGN), ("c1", C1, FOREIGN), ("hotspot", G, FOREIGN)):
            for v in (4, 6):
                for proto, fn in (("tcp", tcp), ("udp", udp)):
                    got = at(src, fn, dst[v], 80)
                    check(f"{rig.daemon} never came up after boot: {who} {proto} {dst[v]} fails", got.startswith("ERR"), got)
        leaked = rig.world.new()
        check(f"{rig.daemon} never came up after boot: nothing left this host", not leaked, leaked[:2])
        for what, packet, passes in while_shut():
            got = verdict("not_ready", packet)
            check(f"{rig.daemon} never came up after boot: {what} {'passes' if passes else 'is dropped'}", got == passes, got)
        got = at(HOST_DEFAULT, tcp, "127.0.0.1", 5201)
        check(f"{rig.daemon} never came up after boot: loopback works", got == "pong", got)
        rig.world.mark()
        late = [(who, forked(src, late_tcp, FOREIGN[4], 80, 9)) for who, src in (("host", HOST_DEFAULT), ("proton-group", HOST_PROTON))]
    finally:
        os.kill(server, signal.SIGKILL); os.waitpid(server, 0)
        open(conf, "w").write(kept)
        restart()
    for who, child in late:
        got = result(*child)
        check(f"{who} tcp begun before {rig.daemon} came up does not get out afterwards", got.startswith("ERR"), got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
    check(f"connections begun before {rig.daemon} came up: nothing came straight from this host", not leaked, leaked[:2])
    for who, src, out in (("host", HOST_DEFAULT, "main"), ("proton-group", HOST_PROTON, "proton"), ("c1", C1, "main")):
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"configuration mended: {who} tcp -> {out}", via(got, out, FOREIGN[4], 80), got)


def tests_program():
    section("11  the program by its file name, conditions joined, the routing it installs itself")
    case("PROC-01")
    for v in (4, 6):
        got = probe(FOREIGN[v], 443)
        check(f"probe-proc tcp {FOREIGN[v]}:443 -> hk", via(got, "hk", FOREIGN[v], 443), got)
        got = probe(FOREIGN[v], 80)
        check(f"probe-proc tcp {FOREIGN[v]}:80 -> main", via(got, "main", FOREIGN[v], 80), got)
        reach("another program", HOST_DEFAULT, FOREIGN[v], 443, "main", ("tcp",))
    os.symlink(f"{RUN}/probe-proc", f"{RUN}/alias")
    code = f"import socket; s = socket.create_connection(('{FOREIGN[4]}', 443), {T}); print(s.recv(300).decode())"
    got = subprocess.run([f"{RUN}/alias", "-c", code], capture_output=True, text=True).stdout.strip()
    os.unlink(f"{RUN}/alias")
    check("probe-proc started through a link of another name -> hk", via(got, "hk", FOREIGN[4], 443), got)
    got = subprocess.run(["bash", "-c", f"exec -a probe-proc python3 -c \"{code}\""], capture_output=True, text=True).stdout.strip()
    check("another program that calls itself probe-proc -> main", via(got, "main", FOREIGN[4], 443), got)

    case("CONF-02")
    got = sh(f"{rig.daemon} check /etc/{rig.daemon}/{rig.daemon}.conf; echo $?")
    check(f"{rig.daemon} check: the configuration in use is accepted", got == "0", got)
    case("RULE-01")
    want = rules()
    check("the rule and the routes are there, protocol kernel",
          want.count("fwmark 0x1 lookup 100") == 2 and want.count("proto kernel") >= 4, want)
    for what, cmd in (("the rule is deleted", "ip rule del prio 900; ip -6 rule del prio 900"),
                      ("the routes are deleted", "ip route del local default dev lo table 100; ip -6 route del local default dev lo table 100"),
                      ("networkctl reconfigure", "networkctl reconfigure eth0 vz-nspawn wlan0"),
                      ("systemd-networkd restarts", "systemctl restart systemd-networkd")):
        doing = subprocess.Popen(["sh", "-c", cmd]); longest = longest_without(rules, want, 6); doing.wait(); readdress()
        check(f"{what}: rule and routes are there afterwards", longest is not None, rules())
        in_time(f"{what}: they are never away for long", longest or 0, 1)
    sh("ip link set lo down; sleep 0.5"); began = time.time(); sh("ip link set lo up")
    within("lo goes down and up: rule and routes are there again", 1, rules, want, began); readdress()
    for v in (4, 6):
        got = wait_for(lambda: at(HOST_DEFAULT, udp, FOREIGN[v], 80))
        check(f"after all that: host udp {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("RULE-02")
    leave(); sh("ip rule del prio 900; ip -6 rule del prio 900"); rig.world.mark()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            got = at(src, udp, FOREIGN[v], 80)
            check(f"{rig.daemon} stopped and the rule deleted: {who} udp {FOREIGN[v]} fails", got.startswith("ERR"), got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped and the rule deleted: nothing came straight from this host", not leaked, leaked[:2])
    start()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        got = wait_for(lambda: at(src, udp, FOREIGN[4], 80))
        check(f"{rig.daemon} started again: {who} udp {FOREIGN[4]} -> main", via(got, "main", FOREIGN[4], 80), got)


def bulk_through(dst, size, w):
    os.write(w, b"-"); os.write(w, tcp_bulk(dst, size).encode())


def tests_reload():
    section("reload: what is open goes on under another configuration")
    open_flows = {f"{who} {kind} {dst[4]}": (Flow(src, kind, dst[4]), out)
                  for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for kind in ("tcp", "udp")
                  for dst, out in ((FOREIGN, "main"), (CN, "direct")) if (kind, out) != ("tcp", "main")}
    open_flows |= {f"{who} tcp {FOREIGN[4]}": (Flow(src, "tcp", FOREIGN[4]), STAYS) for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN))}
    started = {k: f.read() for k, (f, _) in open_flows.items()}
    case("RELOAD-01")
    kept = reconfigured(lambda t: t.replace("route {\n", "route {\n\tskuid(systemd-timesync) -> direct\n\tiifname(vz-nspawn) {\n"
                                            "\t\tsmac(02:00:00:00:00:09) -> hk\n\t}\n", 1)
                        .replace("final                      -> main", "daddr(9.9.9.9) -> main\n\tfinal                      -> hk"))
    for k, (f, out) in open_flows.items():
        got = f.again()
        check(f"{k}: conditions renumbered, final changed: stays on {out}", f"src={EXIT[out][4]}" in got, (started[k], got))
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        reach(f"{who}, a new one:", src, FOREIGN[4], 80, "hk")
    reconfigured(kept)

    case("RELOAD-05")
    mine = sh("ip -n c1 link show host0 | awk '/ether/ {print $2}'")
    many = ", ".join(f"02:00:00:01:{n >> 8:02x}:{n & 255:02x}" for n in range(300))
    reconfigured(lambda t: t.replace("route {\n", f"route {{\n\tsmac({many}) -> proton\n\tsmac({mine}) -> hk\n", 1))
    # the kernel frees the table of the configuration before a moment after its programs
    tables = lambda: sorted(m["id"] for m in json.loads(sh("bpftool -j map show")) if m.get("name") == "by_mac")
    got = len(json.loads(sh(f"bpftool -j map dump id {tables()[-1]}")))
    check("three hundred MACs that differ in the last bytes: all are there", got >= 301, got)
    within("and the table of the configuration before is gone", 5, lambda: len(tables()), 1)
    reach("c1, after them all:", C1, FOREIGN[4], 80, "hk")
    reconfigured(kept)

    case("RELOAD-02")
    rig.world.mark()
    reconfigured(lambda t: re.sub(r"^\tmain \{\n.*?^\t\}\n", lambda m: m.group(0).replace("main {", "other {"), t, count=1, flags=re.M | re.S)
                 .replace("-> main", "-> other"))
    for k, (f, out) in open_flows.items():
        got = f.again()
        if out == "direct":
            check(f"{k}: main is gone from the configuration: stays direct", f"src={EXIT[out][4]}" in got, got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values() and FOREIGN[4] in e["dst"]]
    check("the outbound of an open flow is gone from the configuration: nothing of it leaves directly", not leaked, leaked[:2])
    reconfigured(kept)
    for f, _ in open_flows.values():
        f.close()

    case("RELOAD-03")
    going = [(who, dst, forked(src, bulk_through, dst, 24 << 20))
             for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)) for dst in (FOREIGN[4], CN[4])]
    for _ in range(4):
        restart()
    for who, dst, (pid, r) in going:
        got = os.read(r, 400).decode() if select.select([r], [], [], 90)[0] else "ERR no answer"
        os.close(r); os.waitpid(pid, 0)
        check(f"{who} 24 MiB to {dst} while the configuration is loaded four times: whole", "sha=MATCH" in got, got[:120])


def tests_exchange():
    section("exchange: what the old programs decide while another configuration is on its way")
    proton_dns = tuple(PROTON_DNS.values())
    path, fifo = f"/etc/{rig.daemon}/{rig.daemon}.conf", f"{RUN}/accept_local"
    kept = open(path).read()
    reddit, refused_ = [re.search(rf"^\tdomain\({re.escape(n)}.*\n", kept, re.M).group(0) for n in ("hltv.org", "refused.example")]
    open(f"{RUN}/swapped.conf", "w").write(kept.replace(reddit, "").replace(refused_, reddit + refused_))
    sources = (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4]))

    through = ("host", STAYS_HOST), ("lan", STAYS_LAN)

    def learnt():
        for who, src, server in sources:
            for v, qtype in ((4, 1), (6, 28)):
                resolved_by(who, src, server, "reddit.com", proton_dns, "proton", "udp", LEARNED[v], qtype=qtype)

    def decided(when):
        for who, src, _ in sources:
            for v in (4, 6):
                reach(f"{when}: {who}", src, LEARNED[v], 80, "proton")

    def run_by_hand():
        """The configuration as it is, by a daemon that keeps what is in the kernel where one of another configuration finds it."""
        p = subprocess.Popen([rig.daemon], stderr=subprocess.PIPE, text=True)
        for line in p.stderr:
            if "ready" in line:
                break
        rig.relay = find_relay()
        return p

    def start_with(instead, conf="swapped"):
        """Another configuration, begun in a mount namespace where the last step before the programs are attached is `instead`."""
        return subprocess.Popen(["unshare", "-m", "sh", "-c",
                                 f"mount --bind {instead} /proc/sys/net/ipv4/conf/lo/accept_local && exec {rig.daemon} run {RUN}/{conf}.conf"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    case("EXCH-01")
    stop(); d = run_by_hand()
    learnt(); decided("before")
    d.kill(); d.wait(); sh(f"mkfifo {fifo}")
    p = start_with(fifo)
    held = lambda: "held" if "wait_for_partner" in sh(f"cat /proc/{p.pid}/stack") else "ERR not yet"
    check("the domain conditions change places; all is loaded, nothing is attached yet", wait_for(held, 120) == "held", sh(f"cat /proc/{p.pid}/stack"))
    decided("meanwhile")
    case("EXCH-02")
    p.kill(); p.wait()
    decided("killed there")
    case("EXCH-03")
    p = start_with("/dev/null"); said = p.communicate()[0]
    check("it fails there and says so", p.returncode == 1 and "accept_local" in said.splitlines()[-1], said[-200:])
    decided("failed there")
    case("EXCH-04")
    p = start_with(fifo); wait_for(held); open(fifo, "w").write("1\n")
    for line in p.stdout:
        if "ready" in line:
            break
    decided("exchanged")
    p.kill(); p.wait()
    case("EXCH-05")
    d = run_by_hand(); d.kill(); d.wait()
    open(f"{RUN}/renamed.conf", "w").write(re.sub(rf"(^outbound \{{.*?^\t){STAYS} \{{", r"\1other {", kept, count=1, flags=re.M | re.S).replace(f"-> {STAYS}", "-> other"))
    flow = Flow(STAYS_HOST, "udp", FOREIGN[4]); flow.read()
    p = start_with(fifo, "renamed"); wait_for(held)
    for when in ("an outbound is on its way out", "killed there"):
        for who, src in through:
            reach(f"{when}: {who}", src, FOREIGN[4], 80, STAYS)
        got = flow.again()
        check(f"{when}: an open flow stays on it", f"src={EXIT[STAYS][4]}" in got, got)
        p.kill(); p.wait()
    flow.close()
    case("EXCH-06")
    open(f"{RUN}/rerouted.conf", "w").write(re.sub(r"(priority = )900(\n\t+table +=) 100", r"\g<1>901\2 101", kept, count=1))
    numbers = lambda: (sh("ip rule show prio 900; ip -6 rule show prio 900").count("lookup 100"),
                       sh("ip rule show prio 901; ip -6 rule show prio 901").count("lookup 101"),
                       sh("ip route show table 100; ip -6 route show table 100").count("local default"),
                       sh("ip route show table 101; ip -6 route show table 101").count("local default"))
    for _ in range(2):
        p = start_with(fifo, "rerouted"); wait_for(held)
        for who, src in through:
            reach(f"the routing rule is on its way out: {who}", src, FOREIGN[4], 80, STAYS, ("udp",))
        p.kill(); p.wait()
    p = start_with(fifo, "rerouted"); wait_for(held); open(fifo, "w").write("1\n")
    for line in p.stdout:
        if "ready" in line:
            break
    check("exchanged: the new rule and routes are there, the old ones are not", numbers() == (0, 2, 0, 2), numbers())
    for who, src, _ in sources:
        reach(f"exchanged: {who}", src, FOREIGN[4], 80, "main", ("udp",))
    p.kill(); p.wait(); os.unlink(fifo)
    for name in ("swapped", "renamed", "rerouted"):
        os.unlink(f"{RUN}/{name}.conf")
    d = run_by_hand()
    decided("and back again")
    check("and the rule and routes with them", numbers() == (2, 0, 2, 0), numbers())
    d.send_signal(signal.SIGINT); d.wait()
    got = (numbers(), os.path.exists("/sys/fs/bpf/bpfroute"), links())
    check("interrupted: nothing is left of it", got == ((0, 0, 0, 0), False, []), got)
    start()


def conf_error(text):
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read(); open(path, "w").write(text(kept)); return path, kept


def links():
    """The numbers of the links of every program that this one attaches, wherever they are pinned."""
    progs = {p["id"] for p in json.loads(sh("bpftool -j prog show")) if p.get("name") in OURS}
    return sorted(l["id"] for l in json.loads(sh("bpftool -j link show")) if l.get("prog_id") in progs)


def link_exists(id):
    BPF_LINK_GET_FD_BY_ID, NR_BPF = 30, 321
    attr = ctypes.create_string_buffer(struct.pack("I", id), 128)
    fd = ctypes.CDLL(None, use_errno=True).syscall(NR_BPF, BPF_LINK_GET_FD_BY_ID, attr, len(attr))
    if fd >= 0:
        os.close(fd)
    return fd >= 0


def attached():
    """Everything there is of it in the kernel, by the numbers that a new one would not have. What
    a server of shadowsocks left for the next one, SSS-17, stays until the machine goes down."""
    return "\n".join([str(links()), sh("ip rule show prio 900; ip -6 rule show prio 900; ip route show table 100; ip -6 route show table 100;"
                                       "ls /sys/fs/bpf | grep bpfroute; ls /run/bpfroute | grep -v ^newest-request; cat /proc/sys/net/ipv4/conf/lo/accept_local")])


def tests_stop():
    section("stop, and what is not a stop")
    unit = f"{rig.daemon}.service"
    everyone = [(who, src, v, proto, fn) for who, src in (("host", HOST_DEFAULT), ("c1", C1), ("proton-group", HOST_PROTON)) for v in (4, 6)
                for proto, fn in (("tcp", tcp), ("udp", udp))]
    path, kept = conf_error(lambda t: t)
    stop(); start()
    # the link of an LSM program takes no other program: that one is attached anew
    lsm = json.loads(sh("bpftool -j link show pinned /run/bpfroute/bpf/links/unix_connect"))["id"]
    was = [n for n in links() if n != lsm]
    kept_on = lambda: set(was) <= set(links()) and sh("cat /proc/sys/net/ipv4/conf/lo/accept_local") == "1"

    case("STOP-01")
    flows = {f"{who} {proto}": Flow(src, proto, FOREIGN[4]) for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)) for proto in ("tcp", "udp")}
    for f in flows.values():
        f.read()
    seen, over = set(), threading.Event()

    def watch():
        while not over.wait(0.02):
            seen.update(link_exists(n) for n in was)

    watcher = threading.Thread(target=watch); watcher.start()
    for _ in range(2):
        sh(f"systemctl restart {unit}")
    over.set(); watcher.join()
    check("systemctl restart: the same links and sysctl", kept_on(), f"{was}\n{attached()}")
    check("and not for a moment were they gone", seen == {True}, seen)
    for what, f in flows.items():
        got = f.again()
        check(f"and an open flow goes on: {what}", f"src={EXIT[STAYS][4]}" in got, got)

    case("STOP-02")
    for sig in ("KILL", "TERM"):
        got = leave(sig)
        check(f"somebody sends SIG{sig}: systemd is about to start it again", got == "auto-restart", got)
        check("and what is in the kernel is as it was", kept_on(), attached())
        for command in ("stat", "flush", f"route {FOREIGN[4]}", "route example.com"):
            got = sh(f"bpfroute {command} 2>&1; echo $?")
            check(f"meanwhile bpfroute {command} says that none runs", got == "bpfroute: bpfroute is not running\n1", got)
        got = sh(f"{NOT_ROOT} bpfroute stat 2>&1; echo $?")
        check("and so it does to somebody who is not root", got == "bpfroute: bpfroute is not running\n1", got)
        for who, src, v, proto, fn in everyone:
            if src == STAYS_HOST:
                got = at(src, fn, FOREIGN[v], 80)
                check(f"meanwhile {who} {proto} {FOREIGN[v]} -> {STAYS}", via(got, STAYS, FOREIGN[v], 80), got)
        soon()
        got = wait_for(lambda: "ERR" * (sh(f"systemctl is-active {unit}") != "active") or "active", 60)
        check("and it comes back by itself", got == "active", got)
        check("and has taken over what was there", kept_on(), attached())

    case("STOP-03")
    got = stop()
    check("systemctl stop: it has stopped, and not failed", got == "inactive", got)
    got = attached()
    check("links, maps, rules and routes are gone, accept_local is as it was", got == "[]\n0", got)
    got = sh("bpfroute stat 2>&1; echo $?")
    check("and bpfroute stat says that none runs", got == "bpfroute: bpfroute is not running\n1", got)
    rig.world.mark()
    for who, src, v, proto, fn in everyone:
        got = at(src, fn, FOREIGN[v], 80)
        if who == "c1":
            check(f"and {who} {proto} {FOREIGN[v]}, without a mark, is stopped by the firewall", got.startswith("ERR") and not rig.world.new(), got)
        else:
            check(f"and {who} {proto} {FOREIGN[v]} goes out directly", via(got, "direct", FOREIGN[v], 80), got)
        rig.world.mark()
    for f in flows.values():
        f.close()

    case("STOP-04")
    sh(f"systemctl start {unit}"); stop(); start()
    for who, src, v, proto, fn in everyone[:8]:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"stopped and started at once: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("STOP-05")
    try:
        for what in ("it ran", "it was stopped"):
            if what == "it was stopped":
                stop()
            open(path, "w").write(kept + "nonsense\n")
            sh(f"systemctl restart {unit}"); got = links()
            check(f"{what}, and cannot come up: something stays attached", got != [], got)
            sh(f"systemctl restart {unit}"); again = links()
            check("nor at the next try: the same does", again == got, (got, again))
            stop(); got = wait_for(lambda: "ERR" * bool(links()) or "none")
            check("systemctl stop: nothing does", got == "none", links())
            got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
            check("and this host connects directly", via(got, "direct", FOREIGN[4], 80), got)
            open(path, "w").write(kept); sh(f"systemctl start {unit}"); stop(); got = attached()
            check("started and stopped once more: nothing is left at all", got == "[]\n0", got)
        start()
        for n in range(8):
            sh(f"systemctl kill -s KILL {unit}; sleep 0.{n % 4}; systemctl stop {unit}")
            got = wait_for(lambda: "ERR" * bool(links()) or "none")
            check(f"killed, and stopped before it is back, {n % 4} tenths of a second later: nothing stays", got == "none", links())
            sh(f"systemctl start {unit}")
    finally:
        open(path, "w").write(kept); start()

    case("STOP-06")
    got = sh(f"systemctl show -P Conflicts -P Before {unit}")
    check("shutting down does not stop it", "shutdown.target" not in got, got)

    case("STOP-07")
    was = links()
    for command in ("daemon-reload", "daemon-reexec"):
        sh(f"systemctl {command}; sleep 1"); got = links()
        check(f"systemctl {command}: nothing changes", got == was, (was, got))
        sh(f"systemctl restart {unit}"); got = links()
        check("and a restart after it finds what was there", len(set(was) & set(got)) == len(was) - 1, (was, got))
        was = got
    leave("KILL"); sh("systemctl daemon-reexec; sleep 1"); got = links()
    check("daemon-reexec while it waits to be started again: it stays attached", got == was, (was, got))
    back(); got = links()
    check("and is found", len(set(was) & set(got)) == len(was) - 1, (was, got))

    case("STOP-08")
    sh(f"systemctl enable --runtime {unit}; mkdir /sys/fs/bpf/bpfroute"); was = links()
    got = sh(f"systemctl restart {unit} 2>/dev/null; echo $?; systemctl show -P SubState {unit}")
    check("another one has its programs where everybody's are: this one does not start, and tries again", got == "1\nauto-restart", got)
    got = links(); check("what is attached stays", got == was, (was, got))
    got = sh(f"systemctl stop {unit}; systemctl show -P ActiveState -P NFileDescriptorStore {unit}")
    # failed: that came while it tried, not between two tries; service_stop() in src/core/service.c of systemd
    check("it can be stopped", got in ("inactive\n0", "failed\n0"), got)
    got = wait_for(lambda: "ERR" * bool(links()) or "none")
    check("and nothing of it is attached", got == "none", links())
    got = sh(f"systemctl start {unit} 2>/dev/null; echo $?"); check("nor does it start from nothing", got == "1" and not links(), (got, links()))
    sh("rmdir /sys/fs/bpf/bpfroute"); got = wait_for(lambda: sh(f"systemctl is-active {unit}").replace("activating", "ERR"), 60)
    check("the other one gone, it starts by itself", got == "active" and links(), got)
    sh(f"systemctl disable --runtime {unit}")
    wait_for(lambda: at(HOST_DEFAULT, udp, FOREIGN[4], 80)); rig.relay = find_relay()


def tests_expire():
    section("expire: what is noted goes when it is of no use any more")
    case("EXP-04")
    stop(); start(); until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 0), 10)
    flows = {(who, proto): Flow(src, proto, FOREIGN[4]) for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)) for proto in ("tcp", "udp")}
    over = Flow(STAYS_LAN, "tcp", FOREIGN[4])
    for f in [*flows.values(), over]:
        f.read()
    over.close(); began = time.time()
    got = until(lambda: (noted("host_flows"), noted("lan_flows"), noted("tcp_redirects")), (1, 3, 1), 10)
    check("noted: this host's datagrams, a LAN host's and its connections, a connection that a proxy has", got == (1, 3, 1), got)
    flows.pop(("host", "tcp")).close(); within("a connection of this host that is closed: there is nothing left of it", 1, lambda: noted("tcp_redirects"), 0)
    time.sleep(max(0, began + 112 - time.time())); got = noted("host_flows"), noted("lan_flows")
    check("silent for less than two minutes: all is there", got == (1, 3), got)
    got = until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 1), 90)
    check("for longer: only the connection that is still open", got == (0, 1), got)
    got = flows["lan", "tcp"].again()
    check("and it goes on", f"src={EXIT[STAYS][4]}" in got, got)
    for who in ("host", "lan"):
        got = flows[who, "udp"].again()
        check(f"a datagram of {who} from the same socket is judged anew", f"src={EXIT[STAYS][4]}" in got, got)

    case("EXP-05")
    unit = f"{rig.daemon}.service"; path, kept = conf_error(lambda t: t + "nonsense\n")
    try:
        sh(f"systemctl restart {unit}"); got = noted("host_flows"), noted("lan_flows")
        check("the daemon cannot come up any more; what was noted is there", got == (1, 2), got)
        got = until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 1), 150)
        check("two minutes later the datagrams are forgotten all the same", got == (0, 1), got)
        got = sh(f"systemctl is-active {unit}")
        check("and it has not come up in the meantime", got == "activating", got)
    finally:
        open(path, "w").write(kept); restart()
    got = flows["lan", "tcp"].again()
    check("the connection has outlived that too", f"src={EXIT[STAYS][4]}" in got, got)
    for f in flows.values():
        f.close()


def many_flows(n):
    """This many flows, one datagram each, to where a rule refuses them."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(n):
            try:
                s.sendto(b"q", (f"8.{i >> 16}.{i >> 8 & 255}.{i & 255}", 3478))
            except OSError:
                pass
    return "sent"


def tests_full():
    section("full: a LAN host that begins flows without end")
    case("EXP-06")
    flows = {(who, proto): Flow(src, proto, FOREIGN[4]) for who, src in (("host", HOST_DEFAULT), ("c2", C2), ("hotspot", G)) for proto in ("tcp", "udp")}
    was = {what: f.read() for what, f in flows.items()}
    dropped = lambda: [int(n) for n in re.findall(r"map lan_flows: full, evicted (\d+) oldest", sh(f"journalctl -u {rig.daemon} -b --no-pager"))]
    before = len(dropped()); began = time.time(); at(C1, many_flows, 100000); took = time.time() - began
    size = len(json.loads(sh("bpftool -j map dump name lan_flows")))
    check(f"100000 flows of a container in {took:.0f} s: the table takes 65536 at the most", 0 < size <= 65536, size)
    # full is what has less than a sixteenth of room, and a half is what stays
    got = dropped()[before:]; check("it gave way, and the log says so", got and min(got) >= 65536 * 15 // 16 - 32768, got)
    for (who, proto), f in flows.items():
        got = f.again()
        check(f"who has little there keeps it: {who} {proto}", got.split(" ")[0] == was[who, proto].split(" ")[0] and "src=" in got, (was[who, proto], got))
        f.close()
    for who, src in (("hotspot", G), ("c1", C1)):
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"and {who} begins new ones", "src=" in got, got)
    left = until(lambda: len(json.loads(sh("bpftool -j map dump name lan_flows") or "[]")), 0, 185)
    check("three minutes later nothing is left of any of them", left == 0, left)
    case("MEM-01")
    policy = open("/sys/kernel/mm/transparent_hugepage/enabled").read().strip()
    huge = {pid: int(re.search(r"AnonHugePages: +(\d+)", open(f"/proc/{pid}/smaps_rollup").read()).group(1))
            for pid in sh(f"cat /sys/fs/cgroup/system.slice/{rig.daemon}.service/cgroup.procs").split()}
    check("no process of the service holds a huge page, on a kernel that gives them to all", "[always]" in policy and len(huge) == (5 if OWN else 2) and not any(huge.values()), (policy, huge))
    case("MEM-02")
    stop(); start(); time.sleep(5)
    now, most = (int(sh(f"systemctl show -P {what} {rig.daemon}")) / 2**20 for what in ("MemoryCurrent", "MemoryPeak"))
    check("the service, started with empty tables, holds 8 MiB at the most", now <= 8, f"{now:.1f}")
    check("and took 12 MiB at the most while the kernel checked its programs", most <= 12, f"{most:.1f}")


def tests_failure():
    section("failure: the program dies, or cannot come up")
    unit = f"{rig.daemon}.service"
    drop = f"/run/systemd/system/{unit}.d"
    probes = [(who, src, v, proto, fn) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for v in (4, 6)
              for proto, fn in (("tcp", tcp), ("udp", udp))]

    def fails(who, src, dst, port, _):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(src, fn, dst, port)
            check(f"{who} {proto} {dst}:{port} fails", got.startswith("ERR") or got == "closed", got)

    def goes_on(when, without):
        """With OWN=1 the client has gone with the daemon: without it a connection is refused, not direct."""
        rig.world.mark()
        for v in (4, 6):
            for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)):
                reach(f"{when}: {who}", src, FOREIGN[v], 80, STAYS)
            for who, src in (("host", HOST_DEFAULT), ("c1", C1)) if OWN else ():
                without(f"{when}: {who}", src, FOREIGN[v], 80, "main")
        leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
        check(f"{when}: nothing leaves directly", not leaked, leaked[:2])

    case("FAIL-01")
    path, kept = conf_error(lambda t: t + "nonsense\n")
    got = sh(f"systemctl restart {unit}; systemctl is-active {unit}")
    check("a configuration with a mistake is not taken", got != "active", got)
    goes_on("and the one before goes on", fails)
    time.sleep(6); goes_on("tried again in vain", fails)
    open(path, "w").write(kept); restart()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            reach(f"the mistake is gone: {who}", src, FOREIGN[v], 80, "main")

    case("FAIL-02")
    pid = sh(f"systemctl show -p MainPID --value {unit}")
    sh(f"kill -9 {pid}"); time.sleep(0.2)
    goes_on("killed", refused_or)
    got = wait_for(lambda: (lambda p: p if p not in ("0", pid) else "ERR")(sh(f"systemctl show -p MainPID --value {unit}")), 15)
    check("and it is started again", not got.startswith("ERR"), got)

    case("FAIL-03")
    rig.world.mark()
    for n in range(12):
        sh(f"systemctl kill -s KILL {unit}; systemctl start --no-block {unit}")
        time.sleep(0.05 + 0.12 * n)
        for src in (HOST_DEFAULT, C1):
            at(src, burst, FOREIGN[4], 443, 3)
    time.sleep(0.5)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values() and FOREIGN[4] in e["dst"]]
    check("killed at twelve moments of its start, under traffic: nothing leaves directly", not leaked, leaked[:2])
    restart()
    for who, src, v, proto, fn in probes:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"and started whole: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("FAIL-04")
    got = sh(f"{rig.daemon} 2>&1; echo $?")
    check("a second one beside it refuses to run", got.endswith("\n1"), got)
    got = at(HOST_DEFAULT, udp, FOREIGN[4], 80)
    check("and nothing changed", via(got, "main", FOREIGN[4], 80), got)

    case("FAIL-05")
    stop(); sh(f"mkdir -p {drop}; printf '[Service]\\nLimitNOFILE=24\\nLimitNOFILESoft=24\\n' > {drop}/few.conf;"
       "systemctl daemon-reload")
    sh(f"systemctl start {unit}"); rig.world.mark()
    got = sh(f"systemctl is-active {unit}; bpftool prog show name not_ready")
    check("the kernel refuses part of it: it does not come up, and says so", not got.startswith("active") and "not_ready" in got, got)
    for who, src, v, proto, fn in probes:
        got = at(src, fn, CN[v], 80)
        check(f"meanwhile {who} {proto} {CN[v]} fails", got.startswith("ERR"), got)
    leaked = rig.world.new()
    check("and nothing leaves this host", not leaked, leaked[:2])
    sh(f"rm -r {drop}; systemctl daemon-reload; systemctl reset-failed {unit}"); restart()
    got = wait_for(lambda: at(HOST_DEFAULT, tcp, FOREIGN[4], 80))
    check("the cause gone: it comes up, and lets go of what kept the host from connecting",
          via(got, "main", FOREIGN[4], 80) and not sh("bpftool prog show name not_ready"), got)
    rig.relay = find_relay()
