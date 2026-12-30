"""LAN interfaces that change while the daemon runs."""
from lib import *

UNMANAGED = "/run/systemd/network/05-test.network"


class Devices:
    """LAN devices, each in its own network namespace behind its own interface.
    networkd does not manage the interfaces and the firewall accepts all their
    traffic, so anything that the daemon misses gets out."""

    def __init__(self, change):
        self.kept = reconfigured(change)
        os.makedirs(os.path.dirname(UNMANAGED), exist_ok=True)
        open(UNMANAGED, "w").write("[Match]\nName=!eth0 wlan0 vz-nspawn vb-*\n[Link]\nUnmanaged=yes\n")
        sh("networkctl reload")
        for ns, rules in ((None, """
                insert rule inet KILLSWITCH input ip saddr 10.77.0.0/16 accept
                insert rule inet KILLSWITCH input ip6 saddr fd77::/16 accept
                insert rule inet KILLSWITCH forward ip saddr 10.77.0.0/16 accept
                insert rule inet KILLSWITCH forward ip6 saddr fd77::/16 accept
                table inet lan_test {
                    chain c { type nat hook postrouting priority srcnat; oifname "eth0" masquerade; }
                }"""), ("w", f"""
                table netdev lan_test {{
                    counter strays4 {{ }}
                    counter strays6 {{ }}
                    chain c {{ type filter hook ingress device "eth0" priority 0;
                        ip daddr {FOREIGN[4]} counter name strays4
                        ip6 daddr {FOREIGN[6]} counter name strays6
                    }}
                }}""")):
            subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), "nft", "-f", "-"], input=rules, text=True, check=True)
        self.there = set()

    def add(self, n, name, kind="veth"):
        """Add device n and return it as a source. The interface has a fixed
        MAC address, as udev would otherwise change it shortly after creation
        and the device would keep using the old one."""
        ns = f"d{n}"
        if n not in self.there:
            sh(f"ip netns add {ns}; ip -n {ns} link set lo up"); self.there.add(n)
        made = {"veth": f"ip link add '{name}' address 02:77:00:00:00:0{n} type veth peer name host0 netns {ns}",
                "netkit": f"ip link add '{name}' type netkit mode l2 peer name host0 netns {ns}",
                "macvlan": f"""ip link add under{n} type dummy; ip link set under{n} up
                    ip link add '{name}' link under{n} type macvlan mode bridge
                    ip link add host0 link under{n} netns {ns} type macvlan mode bridge"""}[kind]
        sh(f"""{made}
            sysctl -qw 'net/ipv4/conf/{name}/forwarding=1' 'net/ipv6/conf/{name}/forwarding=1'
            ip addr add 10.77.{n}.1/24 dev '{name}'; ip addr add fd77:{n}::1/64 dev '{name}' nodad; ip link set '{name}' up
            ip -n {ns} addr add 10.77.{n}.2/24 dev host0; ip -n {ns} addr add fd77:{n}::2/64 dev host0 nodad; ip -n {ns} link set host0 up
            ip -n {ns} route add default via 10.77.{n}.1; ip -n {ns} -6 route add default via fd77:{n}::1""")
        return ns, None

    def configured(self, change):
        """Apply changes to the original configuration."""
        reconfigured(change(self.kept))
        assert sh(f"systemctl is-active {rig.daemon}") == "active"

    @staticmethod
    def rename(old, new):
        """Rename an interface and return the time."""
        since = time.time(); sh(f"ip link set '{old}' name '{new}'"); return since

    @staticmethod
    def strays():
        """Packets to the foreign address that left through eth0 instead of an
        outbound."""
        return sum(int(c) for c in re.findall(r"packets (\d+)", sh("ip netns exec w nft list counters table netdev lan_test")))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        sh("; ".join(f"ip netns del d{n}" for n in self.there) + f"""; rm -f {UNMANAGED}; networkctl reload
            nft destroy table inet lan_test; nft -f /etc/nftables.conf; ip netns exec w nft destroy table netdev lan_test""")
        reconfigured(self.kept)


def lan_programs(dev):
    """The LAN programs attached to the interface."""
    return " ".join(sorted(set(re.findall(r"lan_(?:in|e)gress", sh(f"bpftool net show dev {dev}")))))


BOTH = "lan_egress lan_ingress"


def index(name):
    return int(open(f"/sys/class/net/{name}/ifindex").read())


def lan_table():
    """Indexes of the interfaces that the programs treat as LAN."""
    return {int.from_bytes(bytes(int(b, 16) for b in e["key"]), "little") for e in json.loads(sh("bpftool -j map dump name by_iif") or "[]")}


def keeps_sending(dst, seconds):
    """Send a datagram every millisecond, ignoring errors. Returns the number
    sent."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.connect((dst, 7)); s.setblocking(False)
    n, end = 0, time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            s.send(b"q" * 200); n += 1
        except OSError:
            pass
        time.sleep(0.001)
    return f"{n} sent"


def transfer(dst, seconds):
    """Send continuously on one connection and verify the data received."""
    try:
        with socket.create_connection((dst, 9), 20) as s:
            sent, end = hashlib.sha256(), time.monotonic() + seconds
            while time.monotonic() < end:
                part = os.urandom(4000); s.sendall(part); sent.update(part); time.sleep(0.002)
            s.shutdown(socket.SHUT_WR); return s.recv(400).decode().replace(sent.hexdigest(), "MATCH")
    except OSError as e:
        return "ERR " + name(e)


def meanwhile(jobs, fn):
    """Run the calls (source, function, arguments) in parallel to fn() and
    return their results."""
    got = [None] * len(jobs)
    threads = [threading.Thread(target=lambda i, j: got.__setitem__(i, at(*j)), args=(i, j)) for i, j in enumerate(jobs)]
    for t in threads:
        t.start()
    time.sleep(1); fn()
    for t in threads:
        t.join()
    return got


def tests_rename():
    section("37  lan: renaming an interface")

    def two_names(text):
        text = text.replace("lan       = wlan0, vz-nspawn", "lan       = wlan0, vz-nspawn, late7, late8", 1)
        return text.replace("\nroute {\n", "\nroute {\n\tiifname(late7) && dport(80) -> hk\n", 1)

    with Devices(two_names) as devices:
        case("LAN-04")
        d = devices.add(1, "late7")
        within("late7 is created: programs attached", 1, lambda: lan_programs("late7"), BOTH)
        for v in (4, 6):
            reach("behind late7", d, FOREIGN[v], 80, "hk")

        def back_and_forth():
            for old, new in (("late7", "late8"), ("late8", "late7")) * 20:
                devices.rename(old, new); time.sleep(0.1)

        before = devices.strays()
        got = meanwhile([(d, f, FOREIGN[v], 14 if SLOW else 8) for f in (keeps_sending, transfer) for v in (4, 6)], back_and_forth)
        check("renamed 40 times between two names in lan while sending: the TCP stream is intact", all("MATCH" in g for g in got[2:]), got)
        check("data was sent", all(int(g.split()[0]) > 1000 for g in got[:2]), got)
        strays = devices.strays() - before
        check("no packet left outside the outbounds", strays == 0, strays)

        since = devices.rename("late7", "late8")
        within("now late8: new connections match the rules for that name", 1, lambda: via(at(d, tcp, FOREIGN[4], 80), "main", FOREIGN[4], 80), True, since)
        for v in (4, 6):
            reach("behind late8", d, FOREIGN[v], 80, "main")

        since = devices.rename("late8", "other7")
        within("renamed to a name not in lan: no LAN programs attached", 1, lambda: lan_programs("other7"), "", since)
        check("still attached as uplink", served("other7"), "")
        before = devices.strays()
        for v in (4, 6):
            reach("behind other7", d, FOREIGN[v], 80, "direct")
        strays = devices.strays() - before
        check("its traffic is now forwarded without bpfroute", strays > 0, strays)
        since = devices.rename("other7", "late7")
        within("late7 again: programs attached", 1, lambda: lan_programs("late7"), BOTH, since)
        for v in (4, 6):
            reach("behind late7 again", d, FOREIGN[v], 80, "hk")


def lan_is(names, rules="", queries=""):
    """Set the names in lan, and add these lines at the top of route and dns.
    """
    def change(text):
        text = re.sub(r"(\n\tlan\s*=) .*", lambda m: f"{m[1]} wlan0, vz-nspawn{names and ', ' + names}", text, count=1)
        return text.replace("\nroute {\n", f"\nroute {{\n{rules}", 1).replace("\ndns {\n", f"\ndns {{\n{queries}", 1)
    return change


def tests_wildcard():
    section("38  lan: names ending in *")
    with Devices(lan_is("ve-*", "\tiifname(ve-*) && dport(80) -> hk\n")) as devices:
        case("LAN-05")
        devs = {}
        for n, name in ((1, "ve-a"), (2, "ve-b")):
            since = time.time(); devs[name] = devices.add(n, name)
            within(f"{name} is created: programs attached", 1, lambda: lan_programs(name), BOTH, since)
            for who, d in devs.items():
                for v in (4, 6):
                    reach(f"behind {who}, rule for ve-*", d, FOREIGN[v], 80, "hk")
                    reach(f"behind {who}, last rule", d, FOREIGN[v], 443, "main")
                resolved_by(f"behind {who}", d, FOREIGN[4], "example.com", PUBLIC_DNS, "main", "udp", SITE[4])
        restart()
        for who, d in devs.items():
            check(f"after a restart: programs attached to {who}", lan_programs(who) == BOTH, lan_programs(who))
            for v in (4, 6):
                reach(f"behind {who}, after a restart", d, FOREIGN[v], 80, "hk")

        case("LAN-06")
        flows = [Flow(devs["ve-b"], proto, FOREIGN[v]) for proto in ("tcp", "udp") for v in (4, 6)]
        begun = [f.read() for f in flows]
        check("behind ve-b: open connections", all("src=" in g for g in begun), begun)
        for again in range(3):
            old = index("ve-a"); sh("ip link del ve-a")
            within("ve-a is removed: no state left", 1, lambda: old in lan_table(), False)
            since = time.time(); devices.add(1, "ve-a")
            within("ve-a is created again with another index: programs attached", 1, lambda: index("ve-a") != old and lan_programs("ve-a"), BOTH, since)
            for v in (4, 6):
                reach("behind ve-a, after that", devs["ve-a"], FOREIGN[v], 80, "hk")
        was, many = lan_table(), [f"ve-many{n}" for n in range(20)]
        since = time.time(); sh("; ".join(f"ip link add {m} type dummy" for m in many))
        within("20 interfaces at once: programs attached to all", 1, lambda: {index(m) for m in many} <= lan_table() and {lan_programs(m) for m in many}, {BOTH}, since)
        since = time.time(); sh("; ".join(f"ip link del {m}" for m in many))
        within("all removed at once: no state left", 1, lan_table, was, since)
        got = [f.again() for f in flows]
        check("behind ve-b: connections not interrupted", all("src=" in g for g in got), got)
        for f in flows:
            f.close()

        case("LAN-07")
        out, in_ = ("ve", "vex-a", "veth1", "Ve-a", "a-ve-b", "xve-"), ("ve-", "ve-*", "ve-456789012345")
        for name in out + in_:
            sh(f"ip link add '{name}' type dummy; ip link set '{name}' up")
        sh("ip link add other8 type dummy; ip link property add dev other8 altname ve-other")
        for name in out + ("other8",):
            within(f"{name}{' with the altname ve-other' if name == 'other8' else ''} is detected", 1, lambda: served(name), True)
            got = lan_programs(name); check(f"{name} is not in lan", not got and index(name) not in lan_table(), got)
        for name in in_:
            within(f"{name} is in lan", 1, lambda: lan_programs(f"'{name}'"), BOTH)
        sh("; ".join(f"ip link del '{name}'" for name in out + in_ + ("other8",)))

        case("LAN-08")
        since = devices.rename("ve-a", "other7")
        within("ve-a renamed to other7: no LAN programs attached", 1, lambda: (lan_programs("other7"), index("other7") in lan_table()), ("", False), since)
        before = devices.strays()
        reach("behind other7", devs["ve-a"], FOREIGN[4], 80, "direct")
        check("its traffic is forwarded without bpfroute", devices.strays() > before, "")
        since = devices.rename("other7", "ve-c")
        within("other7 renamed to ve-c: programs attached", 1, lambda: lan_programs("ve-c"), BOTH, since)
        for v in (4, 6):
            reach("behind ve-c", devs["ve-a"], FOREIGN[v], 80, "hk")

        def back_and_forth():
            for old, new in (("ve-c", "ve-d"), ("ve-d", "ve-c")) * 10:
                devices.rename(old, new); time.sleep(0.1)

        before = devices.strays()
        got = meanwhile([(devs["ve-a"], f, FOREIGN[v], 8 if SLOW else 5) for f in (keeps_sending, transfer) for v in (4, 6)], back_and_forth)
        check("renamed 20 times between two names matching ve-* while sending: the TCP stream is intact", all("MATCH" in g for g in got[2:]), got)
        strays = devices.strays() - before
        check("no packet left outside the outbounds", strays == 0, strays)
        since = devices.rename("ve-c", "ve-a")
        within("ve-a again: programs attached", 1, lambda: lan_programs("ve-a"), BOTH, since)

        case("LAN-09")
        one, all_ = "\tiifname(ve-a) && dport(80) -> hk\n", "\tiifname(ve-*) && dport(80) -> direct\n"
        ask, leave_it = "\tiifname(ve-a) && dport(53) -> hijack\n", "\tiifname(ve-*) && dport(53) -> pass\n"
        for what, rules, queries, port, asked in (("ve-a before ve-*", one + all_, ask + leave_it, "hk", PUBLIC_DNS),
                                                  ("ve-* before ve-a", all_ + one, leave_it + ask, "direct", (FOREIGN[4],))):
            devices.configured(lan_is("ve-*", rules, queries))
            for v in (4, 6):
                reach(f"{what}: behind ve-a", devs["ve-a"], FOREIGN[v], 80, port)
                reach(f"{what}: behind ve-b", devs["ve-b"], FOREIGN[v], 80, "direct")
                reach(f"{what}: behind ve-a, by neither rule", devs["ve-a"], FOREIGN[v], 443, "main")
            resolved_by(f"{what}: behind ve-a", devs["ve-a"], FOREIGN[4], "example.com", asked, "main", "udp", SITE[4])
            resolved_by(f"{what}: behind ve-b", devs["ve-b"], FOREIGN[4], "example.com", (FOREIGN[4],), "main", "udp", SITE[4])

        case("LAN-10")
        devices.configured(lan_is("ve-*"))
        # with OWN=1 the client of main stops with the daemon, and its
        # connections with it
        flow = Flow(devs["ve-a"], "tcp", (CN if OWN else FOREIGN)[4]); got = flow.read()
        check("behind ve-a: an open connection", "src=" in got, got)
        for names, a, b in (("ve-a", BOTH, ""), ("ve-a*, ve-b*", BOTH, BOTH), ("ve-a", BOTH, ""), ("ve-*", BOTH, BOTH)):
            devices.configured(lan_is(names))
            for name, want in (("ve-a", a), ("ve-b", b)):
                got = lan_programs(name), index(name) in lan_table()
                check(f"lan = {names}: {name} is {'attached' if want else 'not attached'}", got == (want, bool(want)), got)
            for v in (4, 6):
                reach(f"lan = {names}: behind ve-a", devs["ve-a"], FOREIGN[v], 80, "main")
            got = flow.again(); check(f"lan = {names}: connection not interrupted", "src=" in got, got)
        flow.close()
        reconfigured(devices.kept)
        for name in ("ve-a", "ve-b"):
            got = lan_programs(name); check(f"neither in lan: {name} is not attached", not got and index(name) not in lan_table(), got)

        case("LAN-11")
        devices.configured(lan_is("eth*"))
        got = lan_programs("eth0"); check("the uplink matches lan = eth*: attached as a LAN interface", got == BOTH, got)
        for v in (4, 6):
            for who, src in (("host", HOST_DEFAULT), ("c1", C1), ("hotspot", G)):
                reach(who, src, FOREIGN[v], 443, rig.hotspot if src == G else "main")
                reach(who, src, CN[v], 80, "direct")
        reconfigured(devices.kept)


def tests_kinds():
    section("lan: other interface types of containers, and one that shares the uplink")
    with Devices(lan_is("late1, late2")) as devices:
        for n, (kind, name) in enumerate((("netkit", "late1"), ("macvlan", "late2")), 1):
            case("LAN-13")
            d = devices.add(n, name, kind)
            within(f"{kind}: programs attached", 1, lambda: lan_programs(name), BOTH)
            before = devices.strays()
            for v in (4, 6):
                reach(f"behind {kind}", d, FOREIGN[v], 80, "main"); reach(f"behind {kind}", d, CN[v], 80, "direct")
                refused(f"behind {kind}", d, FOREIGN[v], 3478)
                for proto in ("udp", "tcp"):
                    resolved_by(f"behind {kind}", d, FOREIGN[v], "example.com", PUBLIC_DNS, "main", proto, SITE[4])
            got = at(d, tcp_bulk, FOREIGN[4]); check(f"{kind}: 2 MiB through the proxy, intact", "sha=MATCH" in got and EXIT["main"][4] in got, got[:80])
            strays = devices.strays() - before; check(f"{kind}: no packet left outside the outbounds", strays == 0, strays)
        case("LAN-14")
        sh("""ip netns add shared; ip -n shared link set lo up; ip link add host0 link eth0 netns shared type macvlan mode bridge
            ip -n shared addr add 10.99.0.66/24 dev host0; ip -n shared link set host0 up; ip -n shared route add default via 10.99.0.1""")
        try:
            before = known(); got = at(("shared", None), tcp, FOREIGN[4], 80)
            check("a macvlan on the uplink is a neighbour of this host: its packets are not changed", "src=10.99.0.66 " in got, got)
            reach("this host", HOST_DEFAULT, FOREIGN[4], 80, "main")
            check("its address is not treated as local", known() == before, "")
        finally:
            sh("ip netns del shared")


class Machine:
    """A systemd-nspawn container with its own network. The networkd
    configuration shipped with systemd serves the host side. Nothing runs in
    the container, so its address is assigned here."""

    def __init__(self, name):
        self.name, before = name, set(os.listdir("/sys/class/net"))
        sh(f"systemd-run --collect --unit=nspawn-{name} systemd-nspawn --quiet --keep-unit --machine={name} --network-veth "
           "--volatile=yes --directory=/ --link-journal=no --as-pid2 sleep infinity")
        until(lambda: any(i.startswith("ve-") for i in set(os.listdir("/sys/class/net")) - before), True, 30); self.since = time.time()
        self.dev = min(i for i in set(os.listdir("/sys/class/net")) - before if i.startswith("ve-"))

    def connect(self):
        """Bring the container up in the network chosen by networkd, and return
        it as a source."""
        until(lambda: sh(f"machinectl show {self.name} -P Leader").isdigit(), True, 30)
        sh(f"ip netns attach {self.name} $(machinectl show {self.name} -P Leader); ip -n {self.name} link set host0 up")
        until(lambda: "/28" in self.addresses(), True, 30)
        gw = re.search(r"([0-9.]+)/28", self.addresses())[1]; net, host = gw.rsplit(".", 1)
        sh(f"ip -n {self.name} addr add {net}.{int(host) + 1}/28 dev host0; ip -n {self.name} route add default via {gw}")
        return self.name, None

    def addresses(self):
        return sh(f"ip -4 -br addr show dev {self.dev}")

    def stop(self):
        sh(f"ip netns del {self.name}; machinectl terminate {self.name}")
        until(lambda: os.path.exists(f"/sys/class/net/{self.dev}"), False, 30)


def tests_nspawn():
    section("39  lan: systemd-nspawn containers with their own interfaces")
    case("LAN-12")
    kept = reconfigured(lan_is("ve-*", "\tiifname(ve-*) && dport(80) -> hk\n"))
    sh("""nft insert rule inet KILLSWITCH input iifname '"ve-*"' meta mark '{ 1, 4 }' accept
        nft insert rule inet KILLSWITCH forward iifname '"ve-*"' meta mark 2 accept""")
    there = {}
    for name in ("web", "bpfroute-test", "web"):
        if name in there:
            old = index(there[name][0].dev); there.pop(name)[0].stop()
            within(f"{name} stops: no state left of its interface", 1, lambda: old in lan_table(), False)
        m = Machine(name)
        within(f"{name} starts: programs attached to {m.dev}", 1, lambda: lan_programs(m.dev), BOTH, m.since)
        there[name] = m, m.connect()
        for who, (_, src) in there.items():
            reach(f"in {who}, rule for ve-*", src, FOREIGN[4], 80, "hk")
            reach(f"in {who}, last rule", src, FOREIGN[4], 443, "main")
            reach(f"in {who}, rule for all", src, CN[4], 443, "direct")
            resolved_by(f"in {who}", src, FOREIGN[4], "example.com", PUBLIC_DNS, "main", "udp", SITE[4])
    dev = there["bpfroute-test"][0].dev
    check("a container name that is too long is truncated and gets a hash suffix", len(dev) == 15 and dev.startswith("ve-bpfroute"), dev)
    for m, _ in there.values():
        m.stop()
    sh("nft -f /etc/nftables.conf")
    reconfigured(kept)
