"""Interfaces of lan that change while the daemon runs."""
from lib import *

UNMANAGED = "/run/systemd/network/05-test.network"


class Devices:
    """Devices of a LAN, each in a network namespace of its own and behind an interface of its own. networkd leaves the
    interfaces alone, and the firewall lets everything of theirs through, so that what the daemon misses gets out."""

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

    def add(self, n, name):
        """The interface name of this host, and device n behind it; the device, as a source."""
        ns = f"d{n}"
        if n not in self.there:
            sh(f"ip netns add {ns}; ip -n {ns} link set lo up"); self.there.add(n)
        sh(f"""ip link add '{name}' type veth peer name host0 netns {ns}
            sysctl -qw 'net/ipv4/conf/{name}/forwarding=1' 'net/ipv6/conf/{name}/forwarding=1'
            ip addr add 10.77.{n}.1/24 dev '{name}'; ip addr add fd77:{n}::1/64 dev '{name}' nodad; ip link set '{name}' up
            ip -n {ns} addr add 10.77.{n}.2/24 dev host0; ip -n {ns} addr add fd77:{n}::2/64 dev host0 nodad; ip -n {ns} link set host0 up
            ip -n {ns} route add default via 10.77.{n}.1; ip -n {ns} -6 route add default via fd77:{n}::1""")
        return ns, None

    @staticmethod
    def strays():
        """The packets for the address abroad that came to the world by eth0, not by an outbound."""
        return sum(int(c) for c in re.findall(r"packets (\d+)", sh("ip netns exec w nft list counters table netdev lan_test")))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        sh("; ".join(f"ip netns del d{n}" for n in self.there) + f"""; rm -f {UNMANAGED}; networkctl reload
            nft destroy table inet lan_test; nft -f /etc/nftables.conf; ip netns exec w nft destroy table netdev lan_test""")
        reconfigured(self.kept)


def lan_programs(dev):
    """The programs for LAN hosts that are on it."""
    return " ".join(sorted(set(re.findall(r"lan_(?:in|e)gress", sh(f"bpftool net show dev {dev}")))))


BOTH = "lan_egress lan_ingress"


def keeps_sending(dst, seconds):
    """A datagram every millisecond, whatever comes of it: how many."""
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
    """A connection that sends all the time: whether all of it arrived as it was."""
    try:
        with socket.create_connection((dst, 9), 20) as s:
            sent, end = hashlib.sha256(), time.monotonic() + seconds
            while time.monotonic() < end:
                part = os.urandom(4000); s.sendall(part); sent.update(part); time.sleep(0.002)
            s.shutdown(socket.SHUT_WR); return s.recv(400).decode().replace(sent.hexdigest(), "MATCH")
    except OSError as e:
        return "ERR " + name(e)


def meanwhile(jobs, fn):
    """What the calls (source, function, arguments) returned that ran while fn() did."""
    got = [None] * len(jobs)
    threads = [threading.Thread(target=lambda i, j: got.__setitem__(i, at(*j)), args=(i, j)) for i, j in enumerate(jobs)]
    for t in threads:
        t.start()
    time.sleep(1); fn()
    for t in threads:
        t.join()
    return got


def tests_rename():
    section("37  lan: an interface that is renamed")

    def two_names(text):
        text = text.replace("lan       = wlan0, vz-nspawn", "lan       = wlan0, vz-nspawn, late7, late8", 1)
        return text.replace("\nroute {\n", "\nroute {\n\tiifname(late7) && dport(80) -> hk\n", 1)

    with Devices(two_names) as devices:
        case("LAN-04")
        d = devices.add(1, "late7")
        within("late7 appears: it is served", 1, lambda: lan_programs("late7"), BOTH)
        for v in (4, 6):
            reach("behind late7", d, FOREIGN[v], 80, "hk")

        def back_and_forth():
            for old, new in (("late7", "late8"), ("late8", "late7")) * 20:
                sh(f"ip link set {old} name {new}"); time.sleep(0.1)

        before = devices.strays()
        got = meanwhile([(d, f, FOREIGN[v], 14 if SLOW else 8) for f in (keeps_sending, transfer) for v in (4, 6)], back_and_forth)
        check("40 times between two names of lan while it sends: all of what TCP carries arrives", all("MATCH" in g for g in got[2:]), got)
        check("it did send", all(int(g.split()[0]) > 1000 for g in got[:2]), got)
        strays = devices.strays() - before
        check("not one packet got out by itself", strays == 0, strays)

        since = time.time(); sh("ip link set late7 name late8")
        within("late8 now: what is new goes by the rules for that name", 1, lambda: via(at(d, tcp, FOREIGN[4], 80), "main", FOREIGN[4], 80), True, since)
        for v in (4, 6):
            reach("behind late8", d, FOREIGN[v], 80, "main")

        since = time.time(); sh("ip link set late8 name other7")
        within("a name that is not in lan: nothing for LAN hosts is on it", 1, lambda: lan_programs("other7"), "", since)
        check("still an uplink", served("other7"), "")
        before = devices.strays()
        for v in (4, 6):
            reach("behind other7", d, FOREIGN[v], 80, "direct")
        strays = devices.strays() - before
        check("what it sends now goes out by itself, and is seen there", strays > 0, strays)
        since = time.time(); sh("ip link set other7 name late7")
        within("late7 again: it is served", 1, lambda: lan_programs("late7"), BOTH, since)
        for v in (4, 6):
            reach("behind late7 again", d, FOREIGN[v], 80, "hk")
