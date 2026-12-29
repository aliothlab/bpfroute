"""Who answers a query, by which way, and what is kept of it."""
from lib import *


def tests_dns():
    section("5  DNS follows the outbound")
    case("DNS-01")
    proton_dns, cf_dns = tuple(PROTON_DNS.values()), tuple(CF_DNS.values())
    for server in ("127.0.0.53", "127.0.0.1", "::1", FOREIGN[4], FOREIGN[6], "::ffff:127.0.0.53", "::ffff:" + FOREIGN[4]):
        for proto in ("udp", "tcp"):
            resolved_by("host", HOST_DEFAULT, server, "example.com", PUBLIC_DNS, "main", proto, SITE[4])
        resolved_by("host", HOST_DEFAULT, server, "example.com", PUBLIC_DNS, "main", "udp", SITE[6], qtype=28)
        resolved_by("host", HOST_DEFAULT, server, "baidu.com", (NETWORK_DNS,), "direct", "udp", CN[4])
    got = sh("getent ahostsv4 " + unique("example.com"))
    check("host getent through /etc/resolv.conf", SITE[4] in got, got)

    case("DNS-02")
    for server in ("127.0.0.1", FOREIGN[4]):
        for proto in ("udp", "tcp"):
            resolved_by("direct-group", HOST_DIRECT, server, "example.com", (NETWORK_DNS,), "direct", proto, SITE[4])
            resolved_by("hk-group", HOST_HK, server, "example.com", cf_dns, "hk", proto, SITE[4])
            resolved_by("proton-group", HOST_PROTON, server, "example.com", proton_dns, "proton", proto, SITE[4])

    case("DNS-03")
    for v in (4, 6):
        for server in (rig.gateway["c1"][v], FOREIGN[v]):
            for proto in ("udp", "tcp"):
                resolved_by("c1", C1, server, "example.com", PUBLIC_DNS, "main", proto, SITE[4])
            resolved_by("c1", C1, server, "baidu.com", (NETWORK_DNS,), "direct", "udp", CN[4])
        for server in (rig.gateway["c2"][v], FOREIGN[v]):
            for proto in ("udp", "tcp"):
                resolved_by("c2", C2, server, "example.com", proton_dns, "proton", proto, SITE[4])
        for server in (rig.gateway["g"][v], FOREIGN[v]):
            for proto in ("udp", "tcp"):
                resolved_by("hotspot", G, server, "example.com", (NETWORK_DNS,) if rig.hotspot == "direct" else cf_dns,
                            rig.hotspot, proto, SITE[4])

    case("DNS-04")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        for proto in ("udp", "tcp"):
            rig.dnslog.mark()
            got = at(src, dns, server, "refused.example", 1, proto)
            seen = [e for e in rig.dnslog.new() if e["name"] == "refused.example"]
            check(f"{who} dns/{proto} a name whose outbound is reject: refused, asked nowhere", got == "rcode=5" and not seen, got)


RESOLVE = "/run/systemd/resolve/io.systemd.Resolve"
def tests_unix():
    section("15  unix(): the C library's way to systemd-resolved is refused, so names are asked on port 53 by whoever asks")
    case("UNIX-01")
    got = sh("grep ^hosts: /etc/nsswitch.conf")
    check("nsswitch.conf is as the package ships it", "resolve [!UNAVAIL=return]" in got, got)
    proton_dns, cf_dns = tuple(PROTON_DNS.values()), tuple(CF_DNS.values())
    named_by("host", HOST_DEFAULT, "example.com", PUBLIC_DNS, "main", SITE[4])
    named_by("host", HOST_DEFAULT, "baidu.com", (NETWORK_DNS,), "direct", CN[4])
    named_by("direct-group", HOST_DIRECT, "example.com", (NETWORK_DNS,), "direct", SITE[4])
    named_by("hk-group", HOST_HK, "example.com", cf_dns, "hk", SITE[4])
    named_by("hk-group", HOST_HK, "baidu.com", cf_dns, "hk", CN[4])
    named_by("proton-group", HOST_PROTON, "example.com", proton_dns, "proton", SITE[4])
    sh(rig.flush)
    named_by("host", HOST_DEFAULT, "reddit.com", proton_dns, "proton", LEARNED[4])
    reach("host, after getaddrinfo:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    got = at(HOST_DEFAULT, lookup, socket.gethostname())
    check("host getaddrinfo of its own name", HOST[4] in got, got)
    got = at(HOST_DEFAULT, lookup, unique("nowhere.invalid"))
    check("host getaddrinfo of a name that does not exist fails as such", "not known" in got, got)

    case("UNIX-02")
    for what, tail in (("the path alone", b""), ("the path and its zero", b"\0"), ("something after the zero", b"\0junk"),
                       ("the whole structure", bytes(108 - len(RESOLVE)))):
        got = at(HOST_DEFAULT, unix_connect, RESOLVE, tail)
        check(f"connect() to the socket, {what}: refused", got == "ERR ECONNREFUSED", got)
    case("UNIX-03")
    for path in (RESOLVE + ".Monitor", "/run/dbus/system_bus_socket", "/run/systemd/journal/stdout"):
        got = at(HOST_DEFAULT, unix_connect, path)
        check(f"connect() to {path}", got == "connected", got)
    got = at(C1, unix_connect, RESOLVE)
    check("connect() to the socket from another network namespace is not judged", got == "connected", got)
    got = sh("resolvectl query " + unique("example.com") + " 2>&1")
    check("resolvectl, which a rule lets pass, still asks systemd-resolved", SITE[4] in got, got)
    sh(f"cp /usr/bin/resolvectl {RUN}/other-name")
    got = sh(f"{RUN}/other-name query " + unique("example.com") + " 2>&1")
    check("the same program under another name is refused", "refused" in got, got)
    got = sh("systemctl restart systemd-resolved systemd-networkd; sleep 3; systemctl is-active systemd-resolved systemd-networkd; resolvectl dns eth0")
    readdress()
    check("systemd-resolved and systemd-networkd restart as before", got.split()[:2] == ["active", "active"] and NETWORK_DNS in got, got)
    got = sh("bpftool link show | grep -A2 -w lsm | head -3")
    check("the program is on the kernel's hook for connect()", "unix_connect" in sh("bpftool prog show name unix_connect"), got)

    case("UNIX-04")
    kept = reconfigured(lambda t: re.sub(r"\n\tproc\(resolvectl\)[^\n]*\n\tunix\([^\n]*\n", "\n", t))
    got = at(HOST_DEFAULT, unix_connect, RESOLVE)
    check("without the rule: connect() to the socket", got == "connected", got)
    got = sh("bpftool prog show name unix_connect")
    check("without the rule: the program is not loaded", got == "", got)
    named_by("hk-group, without the rule:", HOST_HK, "example.com", (NETWORK_DNS,), "direct", SITE[4])
    reconfigured(kept)
    got = at(HOST_DEFAULT, unix_connect, RESOLVE)
    check("with the rule again: refused", got == "ERR ECONNREFUSED", got)


def tests_cache():
    section("16  dns-cache: an answer is kept per outbound for as long as it says")
    case("CACHE-01")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        qname = unique("example.com")
        first = at(src, dns, server, qname); n1 = len(asked(qname))
        again = at(src, dns, server, qname); n2 = len(asked(qname))
        check(f"{who} the same question again: answered, asked nowhere", (n1, n2) == (1, 1) and first == again and SITE[4] in again, f"{again} | asked {n1}, {n2}")
        got = at(src, dns, server, qname.upper()); n = len(asked(qname))
        check(f"{who} the same name in capitals: answered, asked nowhere", n == 1 and SITE[4] in got, f"{got} | asked {n}")
        got = at(src, dns, server, qname, 28); n = len(asked(qname))
        check(f"{who} another type of the same name is asked", n == 2 and SITE[6] in got, f"{got} | asked {n}")
        at(src, dns, server, qname, 1, "tcp"); n = len(asked(qname))
        check(f"{who} over TCP the question is asked", n == 3, f"asked {n}")

    case("CACHE-02")
    qname = unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); at(HOST_HK, dns, "127.0.0.1", qname); at(HOST_DEFAULT, dns, "127.0.0.1", qname)
    at(HOST_HK, dns, "127.0.0.1", qname)
    seen = sorted(e["src"] for e in asked(qname))
    check("the same name through main and through hk: asked once through each", seen == sorted((EXIT["main"][4], EXIT["hk"][4])), seen)
    at(C1, dns, rig.gateway["c1"][4], qname); n = len(asked(qname))
    check("c1 after the host, both through main: asked nowhere", n == 2, f"asked {n}")

    case("CACHE-03")
    qname = "ttl2." + unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); at(HOST_DEFAULT, dns, "127.0.0.1", qname); n1 = len(asked(qname))
    time.sleep(2.5)
    got = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n2 = len(asked(qname))
    check("an answer good for 2 s: kept, and asked again after them", (n1, n2) == (1, 2) and SITE[4] in got, f"asked {n1}, {n2}")

    case("CACHE-04")
    qname = unique("soa.invalid")
    first = at(HOST_DEFAULT, dns, "127.0.0.1", qname); again = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n1 = len(asked(qname))
    time.sleep(2.5)
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); n2 = len(asked(qname))
    check("a name that does not exist, with the zone's SOA: kept for its minimum", (first, again, n1, n2) == ("rcode=3", "rcode=3", 1, 2), f"{first}, {again} | asked {n1}, {n2}")
    qname = unique("nowhere.invalid")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); got = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check("a name that does not exist, without SOA: asked every time", n == 2 and got == "rcode=3", f"{got} | asked {n}")

    case("CACHE-05")
    qname = unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); sh(rig.flush); at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check(f"after {rig.flush}: asked again", n == 2, f"asked {n}")

    case("CACHE-06")
    sh(rig.flush)
    qname = unique("reddit.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname)
    reach("host, the name just asked:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    table = "/run/bpfroute/bpf/config/domains"
    for e in json.loads(sh(f"bpftool -j map dump pinned {table}")):
        sh(f"bpftool map delete pinned {table} key hex {' '.join(b[2:] for b in e['key'])}")
    reach("host, the records of the address deleted:", HOST_DEFAULT, LEARNED[4], 80, "main", ("tcp",))
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check("the name asked again: answered from what was kept", n == 1, f"asked {n}")
    reach("host, and the address is recorded again:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))

    qname = unique("example.com")
    first = at(HOST_DEFAULT, lookup, qname); n1 = len(asked(qname))
    again = at(HOST_DEFAULT, lookup, qname); n2 = len(asked(qname))
    check("getaddrinfo twice: the second time asked nowhere", n1 == n2 and n1 >= 1 and first == again and SITE[4] in again, f"{again} | asked {n1}, {n2}")

    case("CACHE-09")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        qname = unique("baidu.com")
        for when, change, resolver in (("asked for the first time", "true", NETWORK_DNS), ("the same again: systemd-resolved kept it", "true", None),
                                       ("its cache emptied", "resolvectl flush-caches", NETWORK_DNS), ("the network has another resolver", "resolvectl dns eth0 8.8.8.8", "8.8.8.8"),
                                       ("and the first one again", "resolvectl revert eth0", NETWORK_DNS)):
            sh(change); before = len(asked(qname))
            got = at(src, dns, server, qname); seen = [e["resolver"] for e in asked(qname)[before:]]
            # what systemd-resolved has yet to learn of a resolver, it finds out by asking more than once
            check(f"{who} through 127.0.0.53, {when}", CN[4] in got and set(seen) == ({resolver} if resolver else set()), f"{got} | {seen}")
    sh(rig.flush)  # whoever asks here is the same program as in the tests after this one


def flood(server, count, make):
    """many datagrams to a resolver, none of whose answers is read"""
    s = socket.socket(fam(server), socket.SOCK_DGRAM)
    for n in range(count):
        try:
            s.sendto(make(n), (server, 53))
        except OSError:
            pass
        if n % 50 == 49:
            time.sleep(0.02)
    return "sent"


def held_streams(server, count, w):
    """connections to a resolver that never ask anything"""
    held = []
    for _ in range(count):
        s = socket.socket(fam(server)); s.settimeout(1)
        try:
            s.connect((server, 53)); held.append(s)
        except OSError:
            pass
    os.write(w, b"-"); time.sleep(8)


def ids(server, names):
    """The IDs of the answers to these names, all asked with the same one."""
    s = socket.socket(fam(server), socket.SOCK_DGRAM); s.settimeout(T); s.connect((server, 53))
    got = []
    for name in names:
        s.send(asking(name)); got.append(struct.unpack("!H", s.recv(1500)[:2])[0])
    return " ".join(map(str, got))


def tests_hostile():
    section("hostile: resolvers that lie, clients that flood")
    pid = sh("systemctl show -p MainPID --value bpfroute")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        case("DNS-20")
        got = at(src, dns, server, "forged." + unique("example.com"))
        check(f"{who} an answer with another ID, then one to another question, then the right one: the right one is passed on",
              got == f"rcode=0 {SITE[4]}", got)
        got = sh("bpfroute route 6.6.6.6")
        check(f"{who} nothing of a wrong answer is kept", "main" in got, got)
    case("DNS-24")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        names = [unique("example.com") for _ in range(40)]
        got = at(src, ids, server, names)
        check(f"{who} asks with one ID: it is the one of every answer", got == " ".join(["7"] * 40), got)
        time.sleep(0.3); seen = [e["id"] for e in rig.dnslog.new() if e["name"] in names]
        check(f"{who} asks with one ID: a resolver is asked with others, which do not repeat", len(seen) == 40 and len(set(seen)) >= 39 and seen.count(7) <= 1, seen)
    case("DNS-25")
    name = unique("example.com")
    at(C1, flood, FOREIGN[4], 60, lambda n: asking("silent." + "".join(c.upper() if n >> i & 1 else c for i, c in enumerate(name))))
    seen = asked("silent." + name)
    check("one question 60 times, each time spelled another way: a resolver is asked it four times at most at once", 1 <= len(seen) <= 4, len(seen))
    got = at(C1, dns, FOREIGN[4], unique("example.com"))
    check("another question at that time is answered", SITE[4] in got, got)
    case("DNS-21")
    at(C1, flood, FOREIGN[4], 400, lambda n: asking(f"silent.f{n}.example.com")); since = time.time()
    for proto in ("udp", "tcp"):
        got = at(HOST_DEFAULT, dns, "127.0.0.1", unique("example.com"), 1, proto)
        check(f"400 queries of a container wait for an answer: this host's over {proto} is answered", SITE[4] in got, got)
    got = at(C1, udp, FOREIGN[4], 80)
    check("and the container's other traffic goes on", via(got, "main", FOREIGN[4], 80), got)
    time.sleep(max(0, since + WAITS - time.time())); got = at(C1, dns, FOREIGN[4], unique("example.com"))
    check("the container's own queries are answered again once those have run out", SITE[4] in got, got)
    case("DNS-22")
    child = forked(C1, held_streams, FOREIGN[4], 40)
    got = at(HOST_DEFAULT, dns, "127.0.0.1", unique("example.com"), 1, "tcp")
    check("40 silent connections of a container: this host's query over tcp is answered", SITE[4] in got, got)
    os.close(child[1]); os.kill(child[0], signal.SIGKILL); os.waitpid(child[0], 0)
    case("DNS-23")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        at(src, flood, FOREIGN[4], 3000, lambda n: os.urandom(n % 300))
        at(src, flood, FOREIGN[4], 3000, lambda n: struct.pack("!HHHHHH", n, 0x100, 1, 0, 0, n % 3) + os.urandom(n % 300))
        got = wait_for(lambda: (lambda g: g if SITE[4] in g else "ERR " + g)(at(src, dns, FOREIGN[4], unique("example.com"))), 8)
        check(f"{who} 6000 datagrams of noise, then a query: answered", SITE[4] in got, got)
    got = sh("systemctl show -p MainPID --value bpfroute")
    check("the same process answers after all of this", got == pid, (pid, got))


@contextlib.contextmanager
def unplugged(resolver):
    """Whoever is at this address hears nothing from now on, and nobody is told."""
    sh(f"ip netns exec w nft 'add table inet unplugged; add chain inet unplugged in {{ type filter hook prerouting priority -300; }}; add rule inet unplugged in ip daddr {resolver} drop'")
    try:
        yield
    finally:
        sh("ip netns exec w nft destroy table inet unplugged")


def tests_resolvers():
    section("resolvers: one that is gone is left for the next, and the log says which")
    first, second = PUBLIC_DNS
    line = lambda what: ("info" if "again" in what else "warning", f"dns: outbound main: resolver {what}")
    dns_log = lambda log: [l for l in log.new() if l[1].startswith("dns: ")]

    def ask(proto="udp"):
        """The answer, and which of the resolvers saw the query."""
        qname = unique("example.com"); got = at(HOST_DEFAULT, dns, FOREIGN[4], qname, 1, proto)
        return got, {e["resolver"] for e in asked(qname)}

    def answered_by(resolver, *got):
        return all(SITE[4] in text and who == {resolver} for text, who in got)

    case("DNS-26")
    restart(); log = Journal(); rig.dnslog.mark()
    with unplugged(first):
        at(HOST_DEFAULT, flood, FOREIGN[4], 4, lambda n: asking(unique(f"q{n}.example.com"))); time.sleep(WAITS)
        got = dns_log(log)
        check("four queries at once to one that is gone: one line, that names the outbound and the resolver", got == [line(f"{first}:53 not responding")], got)
        got = ask()
        check("the next query goes to the other one", answered_by(second, got), got)
        got = [ask() for _ in range(5)]
        check("and so do all that follow", answered_by(second, *got), got)
    with unplugged(second):
        ask(); time.sleep(WAITS); got = ask()
        check("the other one is gone, the first is there again: it is asked", answered_by(first, got), got)
        got = dns_log(log)
        check("the log says both, once", got == [line(f"{second}:53 not responding"), line(f"{first}:53 responding again")], got)

    case("DNS-27")
    restart(); log.new(); rig.dnslog.mark()
    with unplugged(first):
        ask("tcp"); time.sleep(WAITS); got = ask("tcp")
        check("over TCP the next query goes to the other one as well", answered_by(second, got), got)
        got = ask()
        check("and one over UDP knows of that", answered_by(second, got), got)
        got = dns_log(log)
        check("one line", got == [line(f"{first}:53 not responding")], got)
    away(client_of("main"))
    try:
        log.new(); got = ask(); time.sleep(WAITS - T); said = dns_log(log)
        check("the proxy is gone: the line says that it cannot be reached, not that it does not respond",
              said == [("warning", f"dns: outbound main: failed to reach resolver {second}:53: no proxy is listening on TCP and UDP port 34684")], (got, said))
    finally:
        again(client_of("main"))
