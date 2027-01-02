"""Restart, reload, failures and attempts to bypass the policy."""
from lib import *


def tests_robust():
    section("9  restarts: no traffic outside the outbounds")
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
    check("sslocal@main stopped: none of its traffic reaches the internet", not leaked, leaked[:2])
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
            # the proxy keeps an association for every source port for minutes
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
    check(f"reload x3 under traffic: none of {len(seen)} connections was sent direct", len(seen) > 20 and not leaked, leaked[:2])
    for who, src in probes:
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"after reload: {who} tcp {FOREIGN[4]} -> main", via(got, "main", FOREIGN[4], 80), got)

    case("RST-03")
    began = time.time()
    sh("ip link add eth1 type veth peer name eth1 netns w; ip addr add 10.98.0.2/24 dev eth1; ip link set eth1 up;"
       "ip -n w addr add 10.98.0.1/24 dev eth1; ip -n w link set eth1 up;"
       "ip route add 8.8.4.4 via 10.98.0.1; ip route add 5.154.155.54 via 10.98.0.1")
    within("new uplink: programs attached immediately", 1, lambda: served("eth1"), True, began)
    for who, src in probes:
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(src, fn, "8.8.4.4", 80)
            check(f"new uplink: {who} {proto} 8.8.4.4 -> main", via(got, "main", "8.8.4.4", 80), got)
            got = at(src, fn, CN_LONG[4], 80)
            check(f"new uplink: {who} {proto} {CN_LONG[4]} uses it", f"src=10.98.0.2 dst={CN_LONG[4]}:80" in got, got)
    for _ in range(30):
        began = time.time(); sh("ip link set eth1 name eth9; ip link set eth9 name eth1")
    within("new uplink renamed 60 times: programs attached immediately", 1, lambda: served("eth1"), True, began)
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
            check(f"{rig.daemon} and its client stopped: {who} {proto} {FOREIGN[v]} fails", got.startswith("ERR") or got == "closed", got)
        else:
            check(f"{rig.daemon} stopped: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)
        got = at(src, fn, CN[v], 80)
        check(f"{rig.daemon} stopped: {who} {proto} {CN[v]} -> direct", via(got, "direct", CN[v], 80), got)
    leaked = [e for e in rig.world.new() if e["dst"].startswith((FOREIGN[4] + ":", FOREIGN[6] + ":")) and e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped: nothing for {FOREIGN[4]} was sent direct", not leaked, leaked[:2])
    rig.world.mark()
    if not OWN:
        renew(client_of('main'))
    for who, src, v, proto, fn in both:
        got = at(src, fn, FOREIGN[v], 443)
        check(f"{rig.daemon} stopped, sslocal@main restarted: {who} {proto} {FOREIGN[v]} -> main or fails",
              got.startswith("ERR") or got == "closed" or via(got, "main", FOREIGN[v], 443), got)
    leaked = [e for e in rig.world.new() if e["dst"].endswith(":443") and e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped, sslocal@main restarted: nothing was sent direct", not leaked, leaked[:2])
    back()
    for who, src, v, proto, fn in both:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"{rig.daemon} started again: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)
        if not via(got, "main", FOREIGN[v], 80):
            print(sh(f"bpfroute route {FOREIGN[v]}; ss -uanp | grep -c ss-local; ss -uanp | grep sslocal | head -8; "
                     "journalctl -u shadowsocks-rust-local@main -u bpfroute -n 12 --no-pager | cut -c1-200; "
                     "bpftool map dump pinned /run/bpfroute/bpf/config/outbounds 2>&1 | head -20"))


def tests_hard():
    section("10  attempts to bypass the rules: bound sockets, effective group, forged packets, fake proxy")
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
            check(f"host udp bound to lo, {FOREIGN[v]} is rejected", got == "ERR EPERM", got)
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
    check("after c1 used the address of c2: c2 udp from that port -> proton", via(got, "proton", FOREIGN[4], 80), got)
    got = at(C1, spoofed_udp, HOST[4], 20124, FOREIGN[4], 80); time.sleep(0.3)
    got = at(HOST_PROTON, bound_from, ("", 20124), "udp", FOREIGN[4], 80)
    check("after c1 used the address of this host: proton-group udp from that port -> proton", via(got, "proton", FOREIGN[4], 80), got)
    got = at(G, spoofed_udp, HOST[4], 20125, FOREIGN[4], 80); time.sleep(0.3)
    got = at(HOST_HK, bound_from, ("", 20125), "udp", FOREIGN[4], 80)
    check("after the hotspot client used the address of this host: hk-group udp from that port -> hk", via(got, "hk", FOREIGN[4], 80), got)

    case("HARD-04")
    sh(rig.flush)
    got = at(C1, bound_from, ("", 20200), "tcp", LATER[4], 80)
    check(f"c1 tcp from port 20200 to {LATER[4]} -> main", via(got, "main", LATER[4], 80), got)
    at(C1, dns, rig.gateway["c1"][4], "x.reddit.com")
    got = at(C1, bound_from, ("", 20200), "tcp", LATER[4], 80)
    check(f"c1 new connection from the same port, name resolved meanwhile -> proton", via(got, "proton", LATER[4], 80), got)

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
    check("sslocal@hk stopped, another program on its port: hk-group tcp fails", got.startswith("ERR") and not leaked, got)
    check("sslocal@hk stopped, another program on its port: receives nothing", seen.startswith("nothing"), seen)
    again(client_of("hk"))
    got = wait_for(lambda: at(HOST_HK, tcp, FOREIGN[4], 80))
    check("sslocal@hk started again: hk-group tcp -> hk", via(got, "hk", FOREIGN[4], 80), got)

    for v in (4, 6):
        case("HARD-06")
        got = at(HOST_PROTON, accepted_then, FOREIGN[v], 80)
        check(f"proton-group, accepted socket reconnected to {FOREIGN[v]} -> proton", via(got, "proton", FOREIGN[v], 80), got)
        case("HARD-07")
        child = forked(HOST_DEFAULT, posing_as, FOREIGN[v], 34684, HOST[v], 20300 + v, 4)
        got = at(HOST_HK, bound_from, (HOST[v], 20300 + v), "udp", FOREIGN[v], 34684)
        seen = result(*child)
        check(f"local program using the address {FOREIGN[v]} towards a socket of hk-group: udp -> hk", via(got, "hk", FOREIGN[v], 34684), got)
        check(f"local program using the address {FOREIGN[v]} towards a socket of hk-group: receives nothing", seen.startswith("nothing"), seen)
    for v in (4, 6):
        case("PORT-02")
        first = at(HOST_DEFAULT, udp, FOREIGN[v], 34684)
        got = at(HOST_DEFAULT, udp, FOREIGN[v], 80)
        check(f"host udp to {FOREIGN[v]}, port number of the main proxy -> main", via(first, "main", FOREIGN[v], 34684), first)
        check(f"host udp after a proxy response from that port -> main", via(got, "main", FOREIGN[v], 80), got)
    case("HARD-08")
    child = forked(HOST_PROTON, answering, 20310, 1.5, FOREIGN[4], 80)
    at(G, spoofed_udp, FOREIGN[4], 80, HOST[4], 20310)
    got = result(*child)
    check(f"after the hotspot client sent a packet as {FOREIGN[4]} to a socket of proton-group: its udp -> proton", via(got, "proton", FOREIGN[4], 80), got)

    case("DNS-05")
    # repeated, because systemd-resolved fails the first one while it determines the features of its server
    got = until(lambda: at(HOST_DEFAULT, dns_big, FOREIGN[4], "big.baidu.com"), "answers=120", 5)
    check(f"host UDP response below the MTU of lo from {FOREIGN[4]} is complete", got == "answers=120", got)
    for who, src, server in (("c1", C1, FOREIGN[4]), ("hotspot", G, NETWORK_DNS))[:2 if rig.hotspot == "direct" else 1]:
        got = at(src, dns_big, server, "big.baidu.com")
        check(f"{who} UDP response above the MTU from {server} is truncated", got == "truncated", got)
        got = at(src, dns, server, "big.baidu.com", 1, "tcp")
        check(f"{who} the same over TCP is complete", len(got.split()) == 121, got)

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
        check("group tproxy-hk moved to proton, outbounds reordered: existing udp flow stays on hk", f"src={EXIT['hk'][4]}" in got, got)
        got = at(HOST_HK, udp, FOREIGN[4], 80)
        check("new udp flow of that group -> proton", via(got, "proton", FOREIGN[4], 80), got)
        got = flows["lan tcp"].again()
        leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
        check(f"outbounds reordered: existing tcp connection of a container stays on {STAYS}, nothing is sent direct",
              f"src={EXIT[STAYS][4]}" in got and not leaked, got + (" LEAKED" if leaked else ""))
        open(conf, "w").write(moved)
        restart()
        for who, src, out in (("hk-group", HOST_HK, "hk"), ("proton-group", HOST_PROTON, "proton"), ("host", HOST_DEFAULT, "main"), ("c2", C2, "proton")):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = wait_for(lambda: at(src, fn, FOREIGN[4], 80))
                check(f"outbounds reordered: {who} {proto} -> {out}", via(got, out, FOREIGN[4], 80), got)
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
                    check(f"{rig.daemon} failed to start after boot: {who} {proto} {dst[v]} fails", got.startswith("ERR"), got)
        leaked = rig.world.new()
        check(f"{rig.daemon} failed to start after boot: nothing left this host", not leaked, leaked[:2])
        for what, packet, passes in while_shut():
            got = verdict("not_ready", packet)
            check(f"{rig.daemon} failed to start after boot: {what} {'is accepted' if passes else 'is dropped'}", got == passes, got)
        got = at(HOST_DEFAULT, tcp, "127.0.0.1", 5201)
        check(f"{rig.daemon} failed to start after boot: loopback works", got == "pong", got)
        rig.world.mark()
        late = [(who, forked(src, late_tcp, FOREIGN[4], 80, 9)) for who, src in (("host", HOST_DEFAULT), ("proton-group", HOST_PROTON))]
    finally:
        os.kill(server, signal.SIGKILL); os.waitpid(server, 0)
        open(conf, "w").write(kept)
        restart()
    for who, child in late:
        got = result(*child)
        check(f"{who} tcp started before {rig.daemon} was ready is not sent afterwards", got.startswith("ERR"), got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
    check(f"connections started before {rig.daemon} was ready: nothing was sent direct", not leaked, leaked[:2])
    for who, src, out in (("host", HOST_DEFAULT, "main"), ("proton-group", HOST_PROTON, "proton"), ("c1", C1, "main")):
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"configuration fixed: {who} tcp -> {out}", via(got, out, FOREIGN[4], 80), got)


def tests_program():
    section("11  proc(), combined conditions, and policy routing")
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
    check("probe-proc started through a symlink with another name -> hk", via(got, "hk", FOREIGN[4], 443), got)
    got = subprocess.run(["bash", "-c", f"exec -a probe-proc python3 -c \"{code}\""], capture_output=True, text=True).stdout.strip()
    check("another program that sets its name to probe-proc -> main", via(got, "main", FOREIGN[4], 443), got)

    case("CONF-02")
    got = sh(f"{rig.daemon} check /etc/{rig.daemon}/{rig.daemon}.conf; echo $?")
    check(f"{rig.daemon} check accepts the active configuration", got == "0", got)
    case("RULE-01")
    want = rules()
    check("the rule and the routes are installed, protocol kernel",
          want.count("fwmark 0x1 lookup 100") == 2 and want.count("proto kernel") >= 4, want)
    for what, cmd in (("the rule is deleted", "ip rule del prio 900; ip -6 rule del prio 900"),
                      ("the routes are deleted", "ip route del local default dev lo table 100; ip -6 route del local default dev lo table 100"),
                      ("networkctl reconfigure", "networkctl reconfigure eth0 vz-nspawn wlan0"),
                      ("systemd-networkd restarts", "systemctl restart systemd-networkd")):
        doing = subprocess.Popen(["sh", "-c", cmd]); longest = longest_without(rules, want, 6); doing.wait(); readdress()
        check(f"{what}: rule and routes are present afterwards", longest is not None, rules())
        in_time(f"{what}: missing only briefly", longest or 0, 1)
    sh("ip link set lo down; sleep 0.5"); began = time.time(); sh("ip link set lo up")
    within("lo goes down and up: rule and routes are restored", 1, rules, want, began); readdress()
    until(lambda: local_routes() == local_routes_due(), True, 5)
    check("each interface with an address also has a route, from its present address", local_routes() == local_routes_due(), (local_routes(), local_routes_due()))
    for v in (4, 6):
        got = wait_for(lambda: at(HOST_DEFAULT, udp, FOREIGN[v], 80))
        check(f"after that: host udp {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("RULE-02")
    leave(); sh("ip rule del prio 900; ip -6 rule del prio 900"); rig.world.mark()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            got = at(src, udp, FOREIGN[v], 80)
            check(f"{rig.daemon} stopped and the rule deleted: {who} udp {FOREIGN[v]} fails", got.startswith("ERR"), got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
    check(f"{rig.daemon} stopped and the rule deleted: nothing was sent direct", not leaked, leaked[:2])
    back()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        got = wait_for(lambda: at(src, udp, FOREIGN[4], 80))
        check(f"{rig.daemon} started again: {who} udp {FOREIGN[4]} -> main", via(got, "main", FOREIGN[4], 80), got)


def bulk_through(dst, size, w):
    os.write(w, b"-"); os.write(w, tcp_bulk(dst, size).encode())


def tests_reload():
    section("reload: existing connections with a new configuration")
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
        reach(f"{who}, new connection:", src, FOREIGN[4], 80, "hk")
    reconfigured(kept)

    case("RELOAD-05")
    mine = sh("ip -n c1 link show host0 | awk '/ether/ {print $2}'")
    many = ", ".join(f"02:00:00:01:{n >> 8:02x}:{n & 255:02x}" for n in range(300))
    reconfigured(lambda t: t.replace("route {\n", f"route {{\n\tsmac({many}) -> proton\n\tsmac({mine}) -> hk\n", 1))
    # the kernel frees the maps shortly after the programs
    tables = lambda: sorted(m["id"] for m in json.loads(sh("bpftool -j map show")) if m.get("name") == "by_mac")
    got = len(json.loads(sh(f"bpftool -j map dump id {tables()[-1]}")))
    check("three hundred MAC addresses with a common prefix: all are loaded", got >= 301, got)
    within("the map of the previous configuration is freed", 5, lambda: len(tables()), 1)
    reach("c1, listed last:", C1, FOREIGN[4], 80, "hk")
    reconfigured(kept)

    case("RELOAD-02")
    rig.world.mark()
    reconfigured(lambda t: re.sub(r"^\tmain \{\n.*?^\t\}\n", lambda m: m.group(0).replace("main {", "other {"), t, count=1, flags=re.M | re.S)
                 .replace("-> main", "-> other"))
    for k, (f, out) in open_flows.items():
        got = f.again()
        if out == "direct":
            check(f"{k}: main removed from the configuration: stays direct", f"src={EXIT[out][4]}" in got, got)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values() and FOREIGN[4] in e["dst"]]
    check("outbound of an existing flow removed from the configuration: nothing is sent direct", not leaked, leaked[:2])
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
        check(f"{who} 24 MiB to {dst} during four reloads: intact", "sha=MATCH" in got, got[:120])


def tests_exchange():
    section("exchange: decisions of the old programs while a new configuration is loaded")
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
        """Run the daemon with the current configuration, using the pinned
        objects that a daemon with another configuration takes over."""
        p = subprocess.Popen([rig.daemon], stderr=subprocess.PIPE, text=True)
        for line in p.stderr:
            if "ready" in line:
                break
        rig.relay = find_relay()
        return p

    def start_with(instead, conf="swapped"):
        """Start with another configuration, in a mount namespace where the
        last file read before attaching the programs is replaced by `instead`.
        """
        return subprocess.Popen(["unshare", "-m", "sh", "-c",
                                 f"mount --bind {instead} /proc/sys/net/ipv4/conf/lo/accept_local && exec {rig.daemon} run {RUN}/{conf}.conf"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    case("EXCH-01")
    stop(); d = run_by_hand()
    learnt(); decided("before")
    d.kill(); d.wait(); sh(f"mkfifo {fifo}")
    p = start_with(fifo)
    held = lambda: "held" if "wait_for_partner" in sh(f"cat /proc/{p.pid}/stack") else "ERR not yet"
    check("domain conditions reordered: loaded, but not attached yet", wait_for(held, 120) == "held", sh(f"cat /proc/{p.pid}/stack"))
    decided("meanwhile")
    case("EXCH-02")
    p.kill(); p.wait()
    decided("killed at that point")
    case("EXCH-03")
    p = start_with("/dev/null"); said = p.communicate()[0]
    check("it fails at that point with an error", p.returncode == 1 and "accept_local" in said.splitlines()[-1], said[-200:])
    decided("failed at that point")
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
    for when in ("an outbound is removed", "killed at that point"):
        for who, src in through:
            reach(f"{when}: {who}", src, FOREIGN[4], 80, STAYS)
        got = flow.again()
        check(f"{when}: existing flow stays on it", f"src={EXIT[STAYS][4]}" in got, got)
        p.kill(); p.wait()
    flow.close()
    case("EXCH-06")
    open(f"{RUN}/rerouted.conf", "w").write(re.sub(r"(priority = )900(\n\t+table +=) 100", r"\g<1>901\2 101", kept, count=1))
    numbers = lambda: (sh("ip rule show prio 900; ip -6 rule show prio 900").count("lookup 100"),
                       sh("ip rule show prio 901; ip -6 rule show prio 901").count("lookup 101"),
                       sh("ip route show table 100; ip -6 route show table 100").count("local default dev lo"),
                       sh("ip route show table 101; ip -6 route show table 101").count("local default dev lo"))
    for _ in range(2):
        p = start_with(fifo, "rerouted"); wait_for(held)
        for who, src in through:
            reach(f"routing rule being replaced: {who}", src, FOREIGN[4], 80, STAYS, ("udp",))
        p.kill(); p.wait()
    p = start_with(fifo, "rerouted"); wait_for(held); open(fifo, "w").write("1\n")
    for line in p.stdout:
        if "ready" in line:
            break
    check("replaced: only the new rule and routes are installed", numbers() == (0, 2, 0, 2), numbers())
    for who, src, _ in sources:
        reach(f"exchanged: {who}", src, FOREIGN[4], 80, "main", ("udp",))
    p.kill(); p.wait(); os.unlink(fifo)
    for name in ("swapped", "renamed", "rerouted"):
        os.unlink(f"{RUN}/{name}.conf")
    d = run_by_hand()
    decided("and back")
    check("with the rule and routes", numbers() == (2, 0, 2, 0), numbers())
    d.send_signal(signal.SIGINT); d.wait()
    got = (numbers(), os.path.exists("/sys/fs/bpf/bpfroute"), links())
    check("interrupted: no state left", got == ((0, 0, 0, 0), False, []), got)
    start()


def conf_error(text):
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read(); open(path, "w").write(text(kept)); return path, kept


def links():
    """The IDs of the links of all bpfroute programs, regardless of where they
    are pinned."""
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
    """IDs of all kernel objects of bpfroute. Excludes the record kept for the
    Shadowsocks server (SSS-17), which remains until shutdown."""
    return "\n".join([str(links()), sh("ip rule show prio 900; ip -6 rule show prio 900; ip route show table 100; ip -6 route show table 100;"
                                       "ls /sys/fs/bpf | grep bpfroute; ls /run/bpfroute | grep -v ^newest-request; cat /proc/sys/net/ipv4/conf/lo/accept_local")])


def tests_stop():
    section("stop: what is a stop and what is a restart")
    unit = f"{rig.daemon}.service"
    everyone = [(who, src, v, proto, fn) for who, src in (("host", HOST_DEFAULT), ("c1", C1), ("proton-group", HOST_PROTON)) for v in (4, 6)
                for proto, fn in (("tcp", tcp), ("udp", udp))]
    path, kept = conf_error(lambda t: t)
    stop(); start()
    # an LSM link does not support BPF_LINK_UPDATE and is attached again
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
    check("never missing", seen == {True}, seen)
    for what, f in flows.items():
        got = f.again()
        check(f"existing flow continues: {what}", f"src={EXIT[STAYS][4]}" in got, got)

    case("STOP-02")
    for sig in ("KILL", "TERM"):
        got = leave(sig)
        check(f"SIG{sig}: systemd restarts it", got == "auto-restart", got)
        check("kernel state unchanged", kept_on(), attached())
        for command in ("stat", "flush", f"route {FOREIGN[4]}", "route example.com"):
            got = sh(f"bpfroute {command} 2>&1; echo $?")
            check(f"meanwhile bpfroute {command} reports that it is not running", got == "bpfroute: bpfroute is not running\n1", got)
        got = sh(f"{NOT_ROOT} bpfroute stat 2>&1; echo $?")
        check("same for an unprivileged user", got == "bpfroute: bpfroute is not running\n1", got)
        for who, src, v, proto, fn in everyone:
            if src == STAYS_HOST:
                got = at(src, fn, FOREIGN[v], 80)
                check(f"meanwhile {who} {proto} {FOREIGN[v]} -> {STAYS}", via(got, STAYS, FOREIGN[v], 80), got)
        soon()
        got = wait_for(lambda: "ERR" * (sh(f"systemctl is-active {unit}") != "active") or "active", 60)
        check("restarted by systemd", got == "active", got)
        check("it uses the existing programs", kept_on(), attached())

    case("STOP-03")
    got = stop()
    check("systemctl stop: stopped, not failed", got == "inactive", got)
    got = attached()
    check("links, maps, rules and routes are removed, accept_local is restored", got == "[]\n0", got)
    got = sh("bpfroute stat 2>&1; echo $?")
    check("bpfroute stat reports that it is not running", got == "bpfroute: bpfroute is not running\n1", got)
    rig.world.mark()
    for who, src, v, proto, fn in everyone:
        got = at(src, fn, FOREIGN[v], 80)
        if who == "c1":
            check(f"{who} {proto} {FOREIGN[v]}, without a mark, is dropped by the firewall", got.startswith("ERR") and not rig.world.new(), got)
        else:
            check(f"{who} {proto} {FOREIGN[v]} is sent direct", via(got, "direct", FOREIGN[v], 80), got)
        rig.world.mark()
    for f in flows.values():
        f.close()

    case("STOP-04")
    sh(f"systemctl start {unit}"); stop(); start()
    for who, src, v, proto, fn in everyone[:8]:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"stopped and started immediately: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("STOP-05")
    try:
        for what in ("after running", "after being stopped"):
            if what == "after being stopped":
                stop()
            open(path, "w").write(kept + "nonsense\n")
            sh(f"systemctl restart {unit}"); got = links()
            check(f"{what}, start fails: programs stay attached", got != [], got)
            sh(f"systemctl restart {unit}"); again = links()
            check("same after the next attempt", again == got, (got, again))
            stop(); got = wait_for(lambda: "ERR" * bool(links()) or "none")
            check("systemctl stop: nothing attached", got == "none", links())
            got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
            check("this host connects directly", via(got, "direct", FOREIGN[4], 80), got)
            open(path, "w").write(kept); sh(f"systemctl start {unit}"); stop(); got = attached()
            check("started and stopped again: no state left", got == "[]\n0", got)
        start()
        for n in range(8):
            sh(f"systemctl kill -s KILL {unit}; sleep 0.{n % 4}; systemctl stop {unit}")
            got = wait_for(lambda: "ERR" * bool(links()) or "none")
            check(f"killed, and stopped {n % 4} tenths of a second later before the restart: nothing attached", got == "none", links())
            sh(f"systemctl start {unit}")
    finally:
        open(path, "w").write(kept); start()

    case("STOP-06")
    got = sh(f"systemctl show -P Conflicts -P Before {unit}")
    check("shutdown does not detach the programs", "shutdown.target" not in got, got)

    case("STOP-07")
    was = links()
    for command in ("daemon-reload", "daemon-reexec"):
        sh(f"systemctl {command}; sleep 1"); got = links()
        check(f"systemctl {command}: no changes", got == was, (was, got))
        sh(f"systemctl restart {unit}"); got = links()
        check("a restart after it uses the existing programs", len(set(was) & set(got)) == len(was) - 1, (was, got))
        was = got
    leave("KILL"); sh("systemctl daemon-reexec; sleep 1"); got = links()
    check("daemon-reexec while waiting for the restart: programs stay attached", got == was, (was, got))
    back(); got = links()
    check("and are used", len(set(was) & set(got)) == len(was) - 1, (was, got))

    case("STOP-08")
    sh(f"systemctl enable --runtime {unit}; mkdir /sys/fs/bpf/bpfroute"); was = links()
    got = sh(f"systemctl restart {unit} 2>/dev/null; echo $?; systemctl show -P SubState {unit}")
    check("a second instance uses the same pin directory: this one does not start, and retries", got == "1\nauto-restart", got)
    got = links(); check("attached programs are kept", got == was, (was, got))
    got = sh(f"systemctl stop {unit}; systemctl show -P ActiveState -P NFileDescriptorStore {unit}")
    # failed if the signal arrives during a start attempt rather than between
    # two, see service_stop() in src/core/service.c of systemd
    check("it can be stopped", got in ("inactive\n0", "failed\n0"), got)
    got = wait_for(lambda: "ERR" * bool(links()) or "none")
    check("none of its programs are attached", got == "none", links())
    got = sh(f"systemctl start {unit} 2>/dev/null; echo $?"); check("same without previous state", got == "1" and not links(), (got, links()))
    sh("rmdir /sys/fs/bpf/bpfroute"); got = wait_for(lambda: sh(f"systemctl is-active {unit}").replace("activating", "ERR"), 60)
    check("second instance stopped: it starts on its own", got == "active" and links(), got)
    sh(f"systemctl disable --runtime {unit}")
    wait_for(lambda: at(HOST_DEFAULT, udp, FOREIGN[4], 80)); rig.relay = find_relay()


def tests_expire():
    section("expire: entries are removed when they are no longer needed")
    case("EXP-04")
    stop(); start(); until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 0), 10)
    flows = {(who, proto): Flow(src, proto, FOREIGN[4]) for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)) for proto in ("tcp", "udp")}
    over = Flow(STAYS_LAN, "tcp", FOREIGN[4])
    for f in [*flows.values(), over]:
        f.read()
    over.close(); began = time.time()
    got = until(lambda: (noted("host_flows"), noted("lan_flows")), (2, 3), 10)
    check("present: datagrams and a proxied connection of this host, datagrams and connections of a LAN device", got == (2, 3), got)
    flows.pop(("host", "tcp")).close(); within("closed connection of this host: no entry left", 1, lambda: noted("host_flows"), 1)
    time.sleep(max(0, began + 112 - time.time())); got = noted("host_flows"), noted("lan_flows")
    check("idle for less than two minutes: all present", got == (1, 3), got)
    got = until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 1), 90)
    check("idle for longer: only the open connection is left", got == (0, 1), got)
    got = flows["lan", "tcp"].again()
    check("it still works", f"src={EXIT[STAYS][4]}" in got, got)
    for who in ("host", "lan"):
        got = flows[who, "udp"].again()
        check(f"datagram of {who} from the same socket is matched again", f"src={EXIT[STAYS][4]}" in got, got)

    case("EXP-05")
    unit = f"{rig.daemon}.service"; path, kept = conf_error(lambda t: t + "nonsense\n")
    try:
        sh(f"systemctl restart {unit}"); got = noted("host_flows"), noted("lan_flows")
        check("the daemon cannot start; the entries are kept", got == (1, 2), got)
        got = until(lambda: (noted("host_flows"), noted("lan_flows")), (0, 1), 150)
        check("datagram entries are removed after two minutes regardless", got == (0, 1), got)
        got = sh(f"systemctl is-active {unit}")
        check("the daemon was not running meanwhile", got == "activating", got)
    finally:
        open(path, "w").write(kept); restart()
    got = flows["lan", "tcp"].again()
    check("the connection is kept", f"src={EXIT[STAYS][4]}" in got, got)
    for f in flows.values():
        f.close()


def many_flows(n):
    """Create n flows of one datagram each to a rejected destination."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for i in range(n):
            try:
                s.sendto(b"q", (f"8.{i >> 16}.{i >> 8 & 255}.{i & 255}", 3478))
            except OSError:
                pass
    return "sent"


def tests_full():
    section("full: a LAN device that keeps creating flows")
    case("EXP-06")
    flows = {(who, proto): Flow(src, proto, FOREIGN[4]) for who, src in (("host", HOST_DEFAULT), ("c2", C2), ("hotspot", G)) for proto in ("tcp", "udp")}
    was = {what: f.read() for what, f in flows.items()}
    dropped = lambda: [int(n) for n in re.findall(r"map lan_flows: full, evicted (\d+) oldest", sh(f"journalctl -u {rig.daemon} -b --no-pager"))]
    before = len(dropped()); began = time.time(); at(C1, many_flows, 100000); took = time.time() - began
    size = len(json.loads(sh("bpftool -j map dump name lan_flows")))
    check(f"100000 flows of a container in {took:.0f} s: at most 65536 entries", 0 < size <= 65536, size)
    # eviction starts when less than 1/16 is free, and leaves the table half
    # full
    got = dropped()[before:]; check("entries were evicted, and this is logged", got and min(got) >= 65536 * 15 // 16 - 32768, got)
    for (who, proto), f in flows.items():
        got = f.again()
        check(f"clients with few entries keep them: {who} {proto}", got.split(" ")[0] == was[who, proto].split(" ")[0] and "src=" in got, (was[who, proto], got))
        f.close()
    for who, src in (("hotspot", G), ("c1", C1)):
        got = wait_for(lambda: at(src, tcp, FOREIGN[4], 80))
        check(f"{who} can create new ones", "src=" in got, got)
    left = until(lambda: len(json.loads(sh("bpftool -j map dump name lan_flows") or "[]")), 0, 185)
    check("no entries left after three minutes", left == 0, left)
    case("MEM-01")
    policy = open("/sys/kernel/mm/transparent_hugepage/enabled").read().strip()
    huge = {pid: int(re.search(r"AnonHugePages: +(\d+)", open(f"/proc/{pid}/smaps_rollup").read()).group(1))
            for pid in sh(f"cat /sys/fs/cgroup/system.slice/{rig.daemon}.service/cgroup.procs").split()}
    check("the service uses no huge pages, even if the kernel enables them for all processes", "[always]" in policy and len(huge) == (6 if OWN else 3) and not any(huge.values()), (policy, huge))
    case("MEM-02")
    stop(); start(); time.sleep(5)
    now, most = (int(sh(f"systemctl show -P {what} {rig.daemon}")) / 2**20 for what in ("MemoryCurrent", "MemoryPeak"))
    check("the service uses at most 8 MiB after a start with empty maps", now <= 8, f"{now:.1f}")
    check("peak of at most 12 MiB while the programs were verified", most <= 12, f"{most:.1f}")


def tests_failure():
    section("failure: the program crashes or fails to start")
    unit = f"{rig.daemon}.service"
    drop = f"/run/systemd/system/{unit}.d"
    probes = [(who, src, v, proto, fn) for who, src in (("host", HOST_DEFAULT), ("c1", C1)) for v in (4, 6)
              for proto, fn in (("tcp", tcp), ("udp", udp))]

    def fails(who, src, dst, port, _):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(src, fn, dst, port)
            check(f"{who} {proto} {dst}:{port} fails", got.startswith("ERR") or got == "closed", got)

    def goes_on(when, without):
        """With OWN=1 the client stops with the daemon. Its connections must be
        refused, not sent direct."""
        rig.world.mark()
        for v in (4, 6):
            for who, src in (("host", STAYS_HOST), ("lan", STAYS_LAN)):
                reach(f"{when}: {who}", src, FOREIGN[v], 80, STAYS)
            for who, src in (("host", HOST_DEFAULT), ("c1", C1)) if OWN else ():
                without(f"{when}: {who}", src, FOREIGN[v], 80, "main")
        leaked = [e for e in rig.world.new() if e["src"] in HOST.values()]
        check(f"{when}: nothing is sent direct", not leaked, leaked[:2])

    case("FAIL-01")
    path, kept = conf_error(lambda t: t + "nonsense\n")
    got = sh(f"systemctl restart {unit}; systemctl is-active {unit}")
    check("invalid configuration is rejected", got != "active", got)
    goes_on("the previous one stays active", fails)
    time.sleep(6); goes_on("restarted without success", fails)
    open(path, "w").write(kept); restart()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            reach(f"configuration fixed: {who}", src, FOREIGN[v], 80, "main")

    case("FAIL-07")
    saved = "/run/bpfroute/state"
    data = open(saved, "rb").read()
    open(saved, "wb").write(struct.pack("I", 1) + data[4:])
    path, kept = conf_error(lambda t: t + "nonsense\n")
    got = sh(f"systemctl restart {unit}; systemctl is-active {unit}; bpftool prog show name not_ready")
    check("upgrade with an invalid configuration: the previous programs stay active", "not_ready" not in got and not got.startswith("active"), got)
    goes_on("upgrade with an invalid configuration", fails)
    open(path, "w").write(kept); restart()
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            reach(f"configuration fixed: {who}", src, FOREIGN[v], 80, "main")

    case("FAIL-02")
    pid = sh(f"systemctl show -p MainPID --value {unit}")
    sh(f"kill -9 {pid}"); time.sleep(0.2)
    goes_on("killed", refused_or)
    got = wait_for(lambda: (lambda p: p if p not in ("0", pid) else "ERR")(sh(f"systemctl show -p MainPID --value {unit}")), 15)
    check("restarted", not got.startswith("ERR"), got)

    case("FAIL-03")
    rig.world.mark()
    for n in range(12):
        sh(f"systemctl kill -s KILL {unit}; systemctl start --no-block {unit}")
        time.sleep(0.05 + 0.12 * n)
        for src in (HOST_DEFAULT, C1):
            at(src, burst, FOREIGN[4], 443, 3)
    time.sleep(0.5)
    leaked = [e for e in rig.world.new() if e["src"] in HOST.values() and FOREIGN[4] in e["dst"]]
    check("killed at twelve points during the start, under traffic: nothing is sent direct", not leaked, leaked[:2])
    restart()
    for who, src, v, proto, fn in probes:
        got = wait_for(lambda: at(src, fn, FOREIGN[v], 80))
        check(f"complete start after that: {who} {proto} {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)

    case("FAIL-04")
    got = sh(f"{rig.daemon} 2>&1; echo $?")
    check("a second instance refuses to run", got.endswith("\n1"), got)
    got = at(HOST_DEFAULT, udp, FOREIGN[4], 80)
    check("no changes", via(got, "main", FOREIGN[4], 80), got)

    case("FAIL-05")
    stop(); sh(f"mkdir -p {drop}; printf '[Service]\\nLimitNOFILE=24\\nLimitNOFILESoft=24\\n' > {drop}/few.conf;"
       "systemctl daemon-reload")
    sh(f"systemctl start {unit}"); rig.world.mark()
    got = sh(f"systemctl is-active {unit}; bpftool prog show name not_ready")
    check("a program is rejected by the kernel: start fails with an error", not got.startswith("active") and "not_ready" in got, got)
    for who, src, v, proto, fn in probes:
        got = at(src, fn, CN[v], 80)
        check(f"meanwhile {who} {proto} {CN[v]} fails", got.startswith("ERR"), got)
    leaked = rig.world.new()
    check("nothing leaves this host", not leaked, leaked[:2])
    sh(f"rm -r {drop}; systemctl daemon-reload; systemctl reset-failed {unit}"); restart()
    got = wait_for(lambda: at(HOST_DEFAULT, tcp, FOREIGN[4], 80))
    check("cause removed: starts, and outgoing connections are accepted",
          via(got, "main", FOREIGN[4], 80) and not sh("bpftool prog show name not_ready"), got)
    rig.relay = find_relay()
