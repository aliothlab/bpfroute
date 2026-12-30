"""LAN flows that change between direct and proxied while the kernel tracks
their connections."""
from lib import *

RULE = "\tiifname(wlan0) -> direct\n"
TRACKED = "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream"
KEEP = 7        # connection mark of tracked flows that must survive


class Steady:
    """A UDP socket of the hotspot device that sends to port 7 five times a
    second."""

    def __init__(self, dst):
        self.dst, self.log = dst, f"{RUN}/steady-{ver(dst)}"
        r, w = os.pipe(); self.pid = os.fork()
        if self.pid == 0:
            enter(*G); s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.connect((dst, 7)); s.settimeout(0.2)
            log = open(self.log, "w", buffering=1); os.write(w, str(s.getsockname()[1]).encode())
            while True:
                try:
                    s.send(b"q"); print(s.recv(300).decode(), file=log); time.sleep(0.2)
                except TimeoutError:
                    pass
                except OSError:
                    time.sleep(0.2)
        os.close(w); self.port = int(os.read(r, 10)); os.close(r)

    def answers(self):
        return open(self.log).read().splitlines()

    def mark(self):
        self.seen = len(self.answers())

    def last(self):
        """The source seen by the destination, from the latest answer since
        mark()."""
        new = self.answers()[self.seen:]
        return new[-1].split()[0].removeprefix("src=") if new else None

    def pause(self, on):
        os.kill(self.pid, signal.SIGSTOP if on else signal.SIGCONT)

    def tracked(self):
        """The connection tracking entry."""
        return sh(f"grep -E 'udp .*sport={self.port} dport=7 ' /proc/net/nf_conntrack")

    def close(self):
        os.kill(self.pid, signal.SIGKILL); os.waitpid(self.pid, 0)


def stays_open(dst, port, w):
    s = socket.socket(fam(dst)); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port)); s.connect((dst, 7)); os.write(w, b"-"); signal.pause()


def routed(out):
    """A change of the configuration: outbound of the hotspot device."""
    return lambda text: text.replace(RULE, RULE.replace("direct", out))


def tests_conntrack():
    section("conntrack: NAT of LAN flows whose path changes")
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read(); assert RULE in kept
    timeout = open(TRACKED).read()
    flows, held = [], []

    def begin(out):
        """Two flows that use this outbound."""
        while flows:
            flows.pop().close()
        flows.extend(Steady(FOREIGN[v]) for v in (4, 6))
        go(out, "a new flow")

    def go(out, what, most=3):
        for f in flows:
            f.mark()
        for f in flows:
            within(f"{what}: ipv{ver(f.dst)} -> {out}", most, f.last, EXIT[out][ver(f.dst)])

    def write(change):
        open(path, "w").write(change(kept))

    # without this rule the firewall drops flows without a mark, see CT-03
    allow = """nft insert rule inet KILLSWITCH forward iifname wlan0 accept"""
    sh(allow)
    try:
        case("CT-01")
        reconfigured(routed("direct")(kept)); begin("direct")
        stop(); go("direct", "stopped, the flow continues"); write(routed("main")); start()
        go("main", "started with a rule for a proxy, the flow is still sending")

        case("CT-02")
        begin("main"); held = [Flow(G, "tcp", FOREIGN[v]) for v in (4, 6)]
        for f in held:
            f.read()
        stop(); go("direct", "stopped, the proxied flow continues")
        for f in held:
            began = time.time(); got = f.again()
            check("a proxied connection is closed", got == "closed" or "ConnectionResetError" in got, got); in_time("without waiting for a timeout", time.time() - began, 3); f.close()
        write(routed("direct")); start(); go("direct", "started with a direct rule")

        case("CT-03")
        sh("nft -f /etc/nftables.conf"); reconfigured(routed("main")(kept)); begin("main")
        stop(); time.sleep(1); rig.world.mark(); time.sleep(2)
        got = [e for e in rig.world.new() if e.get("dst", "").endswith(":7")]
        check("stopped, the firewall requires a mark: no packet of the proxied flows gets out", not got, got[:2])
        sh(allow); start()

        case("CT-04")
        reconfigured(routed("direct")(kept)); begin("direct")
        sh(f"nft 'table inet marking {{ chain c {{ type filter hook forward priority 0; ct mark set {KEEP}; }}; }}'"); time.sleep(0.5)
        sh("nft destroy table inet marking")
        stop(); start(); restart(); time.sleep(1); go("direct", "stopped, started and restarted with the same rule")
        got = [f.tracked() for f in flows]
        check("the entries of flows that stay direct are kept", all(f"mark={KEEP} " in g for g in got), got)

        case("CT-05")
        reconfigured(routed("hk")(kept)); begin("hk")
        gone = lambda t: re.sub(r"^\thk \{\n.*?^\t\}\n", lambda m: m.group(0).replace("hk {", "other {"), t, count=1, flags=re.M | re.S).replace("-> hk", "-> other")
        write(lambda t: routed("direct")(gone(t))); restart(); go("direct", "the proxy was removed from the configuration, the rule is now direct")

        case("CT-06")
        reconfigured(routed("main")(kept)); begin("main")
        write(lambda t: t.replace(RULE, "").replace("lan       = wlan0, ", "lan       = ")); restart()
        check("the interface is no longer in lan", "lan_ingress" not in sh("bpftool net show dev wlan0"), "")
        go("direct", "its flows are forwarded without bpfroute")
        write(routed("main")); restart(); go("main", "in lan again")

        case("CT-07")
        port = 23456
        reconfigured(routed("direct")(kept)); first = [forked(G, stays_open, FOREIGN[v], port) for v in (4, 6)]
        stop(); write(routed("main")); start()
        for pid, r in first:
            os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); os.close(r)
        for v in (4, 6):
            got = wait_for(lambda: at(G, bound_from, ("", port), "tcp", FOREIGN[v], 7), 10)
            check(f"a new connection from the port of an old direct one, ipv{v} -> main", via(got, "main", FOREIGN[v], 7), got)

        case("CT-08")
        open(TRACKED, "w").write("600")
        for first, then in (("direct", "main"), ("main", "direct")):
            reconfigured(routed(first)(kept)); begin(first)
            write(routed(then)); restart(); go(first, "restarted with another rule: the flow keeps its outbound")
            for f in flows:
                f.pause(True)
            until(lambda: noted("lan_flows"), 0, 185)
            got = [f.tracked() for f in flows]
            for f in flows:
                f.pause(False)
            go(then, "silent for more than two minutes, still tracked by the kernel" if first == "direct" else "silent for more than two minutes")
            check("tracked by the kernel meanwhile" if first == "direct" else "no longer tracked", all(got) if first == "direct" else not any(got), got)
    finally:
        for f in flows:
            f.close()
        open(TRACKED, "w").write(timeout)
        sh("nft destroy table inet marking; nft -f /etc/nftables.conf")
        open(path, "w").write(kept); restart()
