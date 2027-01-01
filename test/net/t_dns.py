"""DNS: selection of the resolver and outbound, and the cache."""
import pwd

from lib import *


def tests_dns():
    section("5  DNS queries use the outbound of the name")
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
            check(f"{who} dns/{proto} name with outbound reject: refused, no query sent", got == "rcode=5" and not seen, got)


RESOLVE = "/run/systemd/resolve/io.systemd.Resolve"
def tests_unix():
    section("15  unix(): with systemd-resolved rejected, the C library sends queries from the process itself")
    case("UNIX-01")
    got = sh("grep ^hosts: /etc/nsswitch.conf")
    check("nsswitch.conf is the packaged one", "resolve [!UNAVAIL=return]" in got, got)
    proton_dns, cf_dns = tuple(PROTON_DNS.values()), tuple(CF_DNS.values())
    named_by("host", HOST_DEFAULT, "example.com", PUBLIC_DNS, "main", SITE[4])
    named_by("host", HOST_DEFAULT, "baidu.com", (NETWORK_DNS,), "direct", CN[4])
    named_by("direct-group", HOST_DIRECT, "example.com", (NETWORK_DNS,), "direct", SITE[4])
    named_by("hk-group", HOST_HK, "example.com", cf_dns, "hk", SITE[4])
    named_by("hk-group", HOST_HK, "baidu.com", cf_dns, "hk", CN[4])
    named_by("proton-group", HOST_PROTON, "example.com", proton_dns, "proton", SITE[4])
    sh(rig.flush)
    named_by("host", HOST_DEFAULT, "reddit.com", proton_dns, "proton", LEARNED[4])
    reach("host after getaddrinfo:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    got = at(HOST_DEFAULT, lookup, socket.gethostname())
    check("host getaddrinfo of its own host name", HOST[4] in got, got)
    got = at(HOST_DEFAULT, lookup, unique("nowhere.invalid"))
    check("host getaddrinfo of a nonexistent name returns that error", "not known" in got, got)

    case("UNIX-02")
    for what, tail in (("path only", b""), ("path with NUL", b"\0"), ("data after the NUL", b"\0junk"),
                       ("full structure", bytes(108 - len(RESOLVE)))):
        got = at(HOST_DEFAULT, unix_connect, RESOLVE, tail)
        check(f"connect() to the socket, {what}: refused", got == "ERR ECONNREFUSED", got)
    case("UNIX-03")
    for path in (RESOLVE + ".Monitor", "/run/dbus/system_bus_socket", "/run/systemd/journal/stdout"):
        got = at(HOST_DEFAULT, unix_connect, path)
        check(f"connect() to {path}", got == "connected", got)
    got = at(C1, unix_connect, RESOLVE)
    check("connect() to the socket from another network namespace is allowed", got == "connected", got)
    got = sh("resolvectl query " + unique("example.com") + " 2>&1")
    check("resolvectl is allowed by a rule and queries systemd-resolved", SITE[4] in got, got)
    sh(f"cp /usr/bin/resolvectl {RUN}/other-name")
    got = sh(f"{RUN}/other-name query " + unique("example.com") + " 2>&1")
    check("the same program with another file name is rejected", "refused" in got, got)
    got = sh("systemctl restart systemd-resolved systemd-networkd; sleep 3; systemctl is-active systemd-resolved systemd-networkd; resolvectl dns eth0")
    readdress()
    check("systemd-resolved and systemd-networkd can still be restarted", got.split()[:2] == ["active", "active"] and NETWORK_DNS in got, got)
    got = sh("bpftool link show | grep -A2 -w lsm | head -3")
    check("the program is attached to the LSM hook of connect()", "unix_connect" in sh("bpftool prog show name unix_connect"), got)

    case("UNIX-04")
    kept = reconfigured(lambda t: re.sub(r"\n\tproc\(resolvectl\)[^\n]*\n\tunix\([^\n]*\n", "\n", t))
    got = at(HOST_DEFAULT, unix_connect, RESOLVE)
    check("without the rule: connect() to the socket succeeds", got == "connected", got)
    got = sh("bpftool prog show name unix_connect")
    check("without the rule: the program is not loaded", got == "", got)
    named_by("hk-group, without the rule:", HOST_HK, "example.com", (NETWORK_DNS,), "direct", SITE[4])
    reconfigured(kept)
    got = at(HOST_DEFAULT, unix_connect, RESOLVE)
    check("with the rule again: rejected", got == "ERR ECONNREFUSED", got)


def tests_cache():
    section("16  DNS cache: responses are cached per outbound for their TTL")
    case("CACHE-01")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        qname = unique("example.com")
        first = at(src, dns, server, qname); n1 = len(asked(qname))
        again = at(src, dns, server, qname); n2 = len(asked(qname))
        check(f"{who} repeated query: response from the cache", (n1, n2) == (1, 1) and first == again and SITE[4] in again, f"{again} | asked {n1}, {n2}")
        got = at(src, dns, server, qname.upper()); n = len(asked(qname))
        check(f"{who} name in upper case: response from the cache", n == 1 and SITE[4] in got, f"{got} | asked {n}")
        got = at(src, dns, server, qname, 28); n = len(asked(qname))
        check(f"{who} other record type: queried", n == 2 and SITE[6] in got, f"{got} | asked {n}")
        got = at(src, dns, server, qname, 1, "tcp"); n = len(asked(qname))
        check(f"{who} query over TCP: response from the cache", n == 2 and SITE[4] in got, f"{got} | asked {n}")

    case("CACHE-02")
    qname = unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); at(HOST_HK, dns, "127.0.0.1", qname); at(HOST_DEFAULT, dns, "127.0.0.1", qname)
    at(HOST_HK, dns, "127.0.0.1", qname)
    seen = sorted(e["src"] for e in asked(qname))
    check("same name through main and hk: queried once through each", seen == sorted((EXIT["main"][4], EXIT["hk"][4])), seen)
    at(C1, dns, rig.gateway["c1"][4], qname); n = len(asked(qname))
    check("c1 after the host, both through main: response from the cache", n == 2, f"asked {n}")

    case("CACHE-03")
    qname = "ttl2." + unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); at(HOST_DEFAULT, dns, "127.0.0.1", qname); n1 = len(asked(qname))
    time.sleep(2.5)
    got = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n2 = len(asked(qname))
    check("TTL of 2 s: cached, then queried again", (n1, n2) == (1, 2) and SITE[4] in got, f"asked {n1}, {n2}")

    case("CACHE-04")
    qname = unique("soa.invalid")
    first = at(HOST_DEFAULT, dns, "127.0.0.1", qname); again = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n1 = len(asked(qname))
    time.sleep(2.5)
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); n2 = len(asked(qname))
    check("NXDOMAIN with SOA: cached for the minimum TTL", (first, again, n1, n2) == ("rcode=3", "rcode=3", 1, 2), f"{first}, {again} | asked {n1}, {n2}")
    qname = unique("nowhere.invalid")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); got = at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check("NXDOMAIN without SOA: not cached", n == 2 and got == "rcode=3", f"{got} | asked {n}")

    case("CACHE-05")
    qname = unique("example.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); sh(rig.flush); at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check(f"after {rig.flush}: queried again", n == 2, f"asked {n}")

    case("CACHE-06")
    sh(rig.flush)
    qname = unique("reddit.com")
    at(HOST_DEFAULT, dns, "127.0.0.1", qname)
    reach("host, name just resolved:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))
    table = "/run/bpfroute/bpf/config/domains"
    for e in json.loads(sh(f"bpftool -j map dump pinned {table}")):
        sh(f"bpftool map delete pinned {table} key hex {' '.join(b[2:] for b in e['key'])}")
    reach("host, record of the address deleted:", HOST_DEFAULT, LEARNED[4], 80, "main", ("tcp",))
    at(HOST_DEFAULT, dns, "127.0.0.1", qname); n = len(asked(qname))
    check("repeated query: response from the cache", n == 1, f"asked {n}")
    reach("host, address recorded again:", HOST_DEFAULT, LEARNED[4], 80, "proton", ("tcp",))

    qname = unique("example.com")
    first = at(HOST_DEFAULT, lookup, qname); n1 = len(asked(qname))
    again = at(HOST_DEFAULT, lookup, qname); n2 = len(asked(qname))
    check("getaddrinfo twice: the second one uses the cache", n1 == n2 and n1 >= 1 and first == again and SITE[4] in again, f"{again} | asked {n1}, {n2}")

    case("CACHE-09")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        qname = unique("baidu.com")
        for when, change, resolver in (("first query", "true", NETWORK_DNS), ("repeated query, cached by systemd-resolved", "true", None),
                                       ("after clearing its cache", "resolvectl flush-caches", NETWORK_DNS), ("after the network changes the resolver", "resolvectl dns eth0 8.8.8.8", "8.8.8.8"),
                                       ("after changing it back", "resolvectl revert eth0", NETWORK_DNS)):
            sh(change); before = len(asked(qname))
            got = at(src, dns, server, qname); seen = [e["resolver"] for e in asked(qname)[before:]]
            # systemd-resolved may repeat queries while it probes the features
            # of a resolver
            check(f"{who} through 127.0.0.53, {when}", CN[4] in got and set(seen) == ({resolver} if resolver else set()), f"{got} | {seen}")
    sh(rig.flush)  # clear the records, the following tests query from the same program


def flood(server, count, make):
    """send many datagrams to a resolver without reading the responses"""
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
    """open connections to a resolver without sending a query"""
    held = []
    for _ in range(count):
        s = socket.socket(fam(server)); s.settimeout(1)
        try:
            s.connect((server, 53)); held.append(s)
        except OSError:
            pass
    os.write(w, b"-"); time.sleep(8)


def ids(server, names):
    """The response IDs for these names, queried with the same ID."""
    s = socket.socket(fam(server), socket.SOCK_DGRAM); s.settimeout(T); s.connect((server, 53))
    got = []
    for name in names:
        s.send(asking(name)); got.append(struct.unpack("!H", s.recv(1500)[:2])[0])
    return " ".join(map(str, got))


def tests_hostile():
    section("hostile: forged responses and query floods")
    pid = relay()
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        case("DNS-20")
        got = at(src, dns, server, "forged." + unique("example.com"))
        check(f"{who} responses with a wrong ID and a wrong question are ignored, the correct one is returned",
              got == f"rcode=0 {SITE[4]}", got)
        got = sh("bpfroute route 6.6.6.6")
        check(f"{who} forged responses are not cached", "main" in got, got)
    case("DNS-24")
    for who, src, server in (("host", HOST_DEFAULT, "127.0.0.1"), ("c1", C1, rig.gateway["c1"][4])):
        names = [unique("example.com") for _ in range(40)]
        got = at(src, ids, server, names)
        check(f"{who} all responses have the ID of the query", got == " ".join(["7"] * 40), got)
        time.sleep(0.3); seen = [e["id"] for e in rig.dnslog.new() if e["name"] in names]
        check(f"{who} queries to the resolver use random IDs", len(seen) == 40 and len(set(seen)) >= 39 and seen.count(7) <= 1, seen)
    case("DNS-25")
    name = unique("example.com")
    at(C1, flood, FOREIGN[4], 60, lambda n: asking("silent." + "".join(c.upper() if n >> i & 1 else c for i, c in enumerate(name))))
    seen = asked("silent." + name)
    check("60 identical queries with different case: at most four sent to a resolver at a time", 1 <= len(seen) <= 4, len(seen))
    got = at(C1, dns, FOREIGN[4], unique("example.com"))
    check("another query meanwhile is answered", SITE[4] in got, got)
    case("DNS-21")
    at(C1, flood, FOREIGN[4], 400, lambda n: asking(f"silent.f{n}.example.com")); since = time.time()
    for proto in ("udp", "tcp"):
        got = at(HOST_DEFAULT, dns, "127.0.0.1", unique("example.com"), 1, proto)
        check(f"400 pending queries of a container: a query of this host over {proto} is answered", SITE[4] in got, got)
    got = at(C1, udp, FOREIGN[4], 80)
    check("other traffic of the container is not affected", via(got, "main", FOREIGN[4], 80), got)
    time.sleep(max(0, since + WAITS - time.time())); got = at(C1, dns, FOREIGN[4], unique("example.com"))
    check("queries of the container are answered again after the timeout", SITE[4] in got, got)
    case("DNS-22")
    child = forked(C1, held_streams, FOREIGN[4], 40)
    got = at(HOST_DEFAULT, dns, "127.0.0.1", unique("example.com"), 1, "tcp")
    check("40 idle connections of a container: a query of this host over tcp is answered", SITE[4] in got, got)
    os.close(child[1]); os.kill(child[0], signal.SIGKILL); os.waitpid(child[0], 0)
    case("DNS-23")
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        at(src, flood, FOREIGN[4], 3000, lambda n: os.urandom(n % 300))
        at(src, flood, FOREIGN[4], 3000, lambda n: struct.pack("!HHHHHH", n, 0x100, 1, 0, 0, n % 3) + os.urandom(n % 300))
        got = wait_for(lambda: (lambda g: g if SITE[4] in g else "ERR " + g)(at(src, dns, FOREIGN[4], unique("example.com"))), 8)
        check(f"{who} query after 6000 random datagrams: answered", SITE[4] in got, got)
    got = relay()
    check("the relay was not restarted", got == pid, (pid, got))


def tests_relay():
    section("relay: privileges and restart")
    case("DNS-31")
    pid = relay(); got, may = status(pid); who = pwd.getpwnam("bpfroute-dns")
    check("runs as its user, without other groups", (got["Uid"].split(), got["Gid"].split(), got["Groups"].split()) == ([str(who.pw_uid)] * 4, [str(who.pw_gid)] * 4, []),
          {k: got[k] for k in ("Uid", "Gid", "Groups")})
    check("no capabilities", not any(may[k] for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")), may)
    check("no_new_privs and a seccomp filter", (got["NoNewPrivs"], got["Seccomp"]) == ("1", "2"), (got["NoNewPrivs"], got["Seccomp"]))
    fds = {f: re.sub(r":\[.*", "", os.readlink(f"/proc/{pid}/fd/{f}")) for f in os.listdir(f"/proc/{pid}/fd")}
    check("open files: only sockets, maps and epoll", set(fds.values()) <= {"socket", "anon_inode", "anon_inode:bpf-map", "/dev/null"}, fds)
    flags = [int(re.search(r"^flags:\s+(\d+)", open(f"/proc/{pid}/fdinfo/{f}").read(), re.M).group(1), 8) & os.O_ACCMODE for f, what in fds.items() if "bpf" in what]
    check("seven maps are writable, four read-only", sorted(flags) == [os.O_RDONLY] * 4 + [os.O_RDWR] * 7, flags)
    case("DNS-32")
    ruled = unique("reddit.com")
    for src in (HOST_DEFAULT, C1):
        at(src, dns, FOREIGN[4], ruled)
    was, started, log = daemon(), pid, Journal()
    time.sleep(max(0, 11 - int(sh(f"ps -o etimes= -p {pid}"))))
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for proto in ("udp", "tcp"):
            os.kill(started, signal.SIGKILL); until(relay, 0, 2); began = time.time()
            got = at(src, dns, FOREIGN[4], unique("example.com"), 1, proto)
            check(f"{who} query over {proto} while the relay is down: answered", SITE[4] in got, got)
            in_time("within", time.time() - began, 3); started = relay(); time.sleep(11)
        reach(f"{who} names resolved before still apply:", src, LEARNED[4], 80, "proton", ("tcp",))
    got = [g for g in log.new() if "conflict" not in g[1]]
    check("each restart is logged", got == [("warning", "dns: terminated by signal SIGKILL, restarting in 1 s"), ("info", "dns: relay started, cache size 4096")] * 4, got)
    check("the daemon was not restarted", daemon() == was, (was, daemon()))


@contextlib.contextmanager
def unplugged(resolver):
    """Silently drop all packets to this resolver."""
    sh(f"ip netns exec w nft 'add table inet unplugged; add chain inet unplugged in {{ type filter hook prerouting priority -300; }}; add rule inet unplugged in ip daddr {resolver} drop'")
    try:
        yield
    finally:
        sh("ip netns exec w nft destroy table inet unplugged")


def tests_resolvers():
    section("resolvers: failover to the next one, and its log message")
    first, second = PUBLIC_DNS
    line = lambda what: ("info" if "again" in what else "warning", f"dns: outbound main: resolver {what}")
    dns_log = lambda log: [l for l in log.new() if l[1].startswith("dns: ")]

    def ask(proto="udp"):
        """Return the response and the resolver that received the query."""
        qname = unique("example.com"); got = at(HOST_DEFAULT, dns, FOREIGN[4], qname, 1, proto)
        return got, {e["resolver"] for e in asked(qname)}

    def answered_by(resolver, *got):
        return all(SITE[4] in text and who == {resolver} for text, who in got)

    case("DNS-26")
    restart(); log = Journal(); rig.dnslog.mark()
    with unplugged(first):
        at(HOST_DEFAULT, flood, FOREIGN[4], 4, lambda n: asking(unique(f"q{n}.example.com"))); time.sleep(WAITS)
        got = dns_log(log)
        check("four parallel queries to a failed resolver: one message with outbound and resolver", got == [line(f"{first}:53 not responding")], got)
        got = ask()
        check("the next query uses the other resolver", answered_by(second, got), got)
        got = [ask() for _ in range(5)]
        check("and all following ones", answered_by(second, *got), got)
    with unplugged(second):
        ask(); time.sleep(WAITS); got = ask()
        check("the other resolver fails, the first one is back: it is used", answered_by(first, got), got)
        got = dns_log(log)
        check("both are logged once", got == [line(f"{second}:53 not responding"), line(f"{first}:53 responding again")], got)

    case("DNS-27")
    restart(); log.new(); rig.dnslog.mark()
    with unplugged(first):
        ask("tcp"); time.sleep(WAITS); got = ask("tcp")
        check("over TCP, the next query also uses the other resolver", answered_by(second, got), got)
        got = ask()
        check("a query over UDP does as well", answered_by(second, got), got)
        got = dns_log(log)
        check("one message", got == [line(f"{first}:53 not responding")], got)
    away(client_of("main"))
    try:
        log.new(); got = ask(); time.sleep(WAITS - T); said = dns_log(log)
        check("proxy down: the message says that the resolver cannot be reached",
              said == [("warning", f"dns: outbound main: failed to reach resolver {second}:53: no proxy is listening on TCP and UDP port 34684")], (got, said))
    finally:
        again(client_of("main"))
