"""Memory leaks: repeated traffic does not increase memory usage."""
from lib import *
from t_monitor import Stream, page
from t_shadowsocks import USERS, Tunnels

TABLES = ("host_flows", "lan_flows", "tcp_redirects", "dns_nat", "dns_query_src", "udp_local_addrs", "frag_verdicts")


def ask_many(server, first, n, suffix="baidu.com"):
    """Resolve n new names in batches. Returns the number of responses."""
    s = socket.socket(fam(server), socket.SOCK_DGRAM); s.connect((server, 53)); s.settimeout(0.5); got = 0
    for at_ in range(first, first + n, 32):
        for i in range(at_, min(at_ + 32, first + n)):
            q = b"".join(bytes([len(l)]) + l.encode() for l in f"leak{i}.{suffix}".split("."))
            s.send(struct.pack("!HHHHHH", i & 0xffff, 0x0100, 1, 0, 0, 0) + q + b"\0" + struct.pack("!HH", (1, 28, 65)[i % 3], 1))
        try:
            for i in range(at_, min(at_ + 32, first + n)):
                s.recv(4096); got += 1
        except OSError:
            pass
    return str(got)


def ask_tcp(server, first, n):
    return " ".join(dns(server, f"leaktcp{i}.example.com", 1, "tcp") for i in range(first, first + n))


def datagrams(first, n):
    """Send one datagram each from new sockets to new destinations."""
    for i in range(first, first + n):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.sendto(b"q", (f"9.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}", 3479))
            except OSError:
                pass
    return "sent"


def datagrams_by(port, n):
    """Send one datagram each from new sockets to a port of this device."""
    for _ in range(n):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"q", ("127.0.0.1", port))
    return "sent"


def anonymous(what):
    """Anonymous memory in kB of each process whose command line starts with
    this."""
    return [int(re.search(r"Anonymous: +(\d+)", open(f"/proc/{pid}/smaps_rollup").read()).group(1))
            for pid in map(int, sh(f"pgrep -f '^{what}'").split())]


def held():
    """Anonymous memory of the daemon and the monitor, and kernel memory of the
    service, in kB."""
    group = f"/sys/fs/cgroup/system.slice/{rig.daemon}.service"
    return *anonymous(f"/usr/bin/{rig.daemon}$"), int(re.search(r"^kernel (\d+)", open(f"{group}/memory.stat").read(), re.M).group(1)) >> 10


def sizes():
    return {t: len(json.loads(sh(f"bpftool -j map dump name {t}") or "[]")) for t in TABLES}


def one_round(askers, first):
    """Typical activity of a machine: queries, connections, opening and closing
    the page, interfaces and services that come and go."""
    for (src, server), asker in askers.items():
        asker.run(ask_many, server, 0, 1200); asker.run(ask_many, server, 0, 100, "example.com"); asker.run(ask_many, server, 0, 100, "soa.invalid"); asker.run(ask_tcp, server, 0, 20)
        at(src, burst, FOREIGN[4], 443, 300); at(src, burst, FOREIGN[6], 443, 100); at(src, burst, CN[4], 443, 300)
        at(src, tcp, FOREIGN[4], 80); at(src, udp, FOREIGN[4], 443); at(src, datagrams, first, 400)
    sh("ip link add leak0 type dummy; ip link set leak0 up; ip addr add 10.77.0.1/24 dev leak0; ip link del leak0")
    sh("systemd-run -q --wait true")
    late = Stream(); late.read(2); late.s.close(); page("/")


def tests_leak(fill=6000, warm=3, rounds=6):
    section("leak: the same traffic again and again")
    askers = {(src, server): Process(src) for src, server in ((C1, rig.gateway["c1"][4]), (HOST_DEFAULT, "127.0.0.1"))}
    watching = Stream(); watching.read(1); before = sizes(), held()
    for (src, server), asker in askers.items():
        got = int(asker.run(ask_many, server, 0, fill))
        check(f"{fill} names, more than are kept, are answered", got > fill * 0.95, got)
    got = sh(f"journalctl -u {rig.daemon} -o cat _PID=$(systemctl show -P MainPID {rig.daemon}) | grep -c failed")
    check("every answer is recorded", got == "0", got)
    # the pages of the connection table are allocated on first use, so fill it:
    # 8192 entries for this host and for other hosts each
    for _ in range(5):
        for src, _ in askers:
            at(src, burst, CN[4], 443, 2000); watching.read(0.5)
    seen = []
    for n in range(warm + rounds):
        one_round(askers, n * 800); watching.read(3); seen.append(held())
    case("LEAK-01")
    for who, kb in zip(("the daemon", "the monitor"), zip(*[s[:2] for s in seen])):
        first, last = max(kb[warm:warm + rounds // 2]), max(kb[-(rounds // 2):])
        check(f"{who} holds no more after {rounds} rounds than after {rounds // 2}", last <= first + 128, kb)
    case("LEAK-02")
    for asker in askers.values():
        asker.close()
    watching.s.close()
    left = until(lambda: all(n <= before[0][t] + 5 for t, n in sizes().items()), True, 200)
    check("three minutes later nothing is left of it in the kernel's tables", left, (before[0], sizes()))
    if OWN:
        case("LEAK-03"); tunnelled()


def tunnelled(rounds=5):
    """Forward traffic of a device through the server and the client.

    Both keep the state of every UDP socket for two minutes, so memory is
    compared after the associations have expired and freed memory has been
    returned.
    """
    left = []
    with Tunnels("p", HOST[4], 10000, (FOREIGN[4], 80), (CN[4], 80), ("www.reddit.com", 80)) as far:
        for n in range(2 * rounds):
            for port in far.ports.values():
                at(far.src, burst, "127.0.0.1", port, 200)
            at(far.src, datagrams_by, far.ports[FOREIGN[4], 80], 200)
            for t in far.ports:
                far.ask(t); far.ask(t, "udp")
            at(HOST_DEFAULT, burst, FOREIGN[4], 443, 300); at(HOST_DEFAULT, datagrams, n * 400, 400)
            if n % rounds == rounds - 1:
                time.sleep(200); left.append([sum(anonymous(u + " ")) for u in USERS])
    for who, (first, last) in zip(USERS, zip(*left)):
        check(f"{who}: what is left after {2 * rounds} rounds is no more than after {rounds}, and less than 4 MiB",
              last <= first + 128 and last < 4096, (first, last))
