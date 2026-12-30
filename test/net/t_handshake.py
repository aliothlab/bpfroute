"""Connections to the built-in Shadowsocks client, which are only established
once the client has connected to its server."""
from lib import *

SERVER4 = EXIT["main"][4]
MAIN = tuple(f"src={a} " for a in EXIT["main"].values())        # answers through main
MANY = 500


def silent(on):
    """Let packets to the server of main disappear without a response."""
    sh(f"ip -n w route {'add' if on else 'del'} blackhole {SERVER4}/32")


def moves(dst, port, size):
    """Send data right after connecting, and return the response."""
    s = socket.create_connection((dst, port), T); s.sendall(b"x" * size); s.shutdown(socket.SHUT_WR)
    return s.recv(300).decode()


def many(dst, port, n):
    """Open n connections at once and return how many received data."""
    p = select.poll(); open_ = {}; got = 0; end = time.time() + 20
    for _ in range(n):
        s = socket.socket(fam(dst)); s.setblocking(False); s.connect_ex((dst, port)); open_[s.fileno()] = s; p.register(s, select.POLLIN)
    while open_ and time.time() < end:
        for fd, _ in p.poll(1000):
            p.unregister(fd); s = open_.pop(fd)
            try:
                got += s.recv(300).startswith(b"src=")
            except OSError:
                pass
            s.close()
    return str(got)


def fast_open(dst, port):
    """Send data in the SYN. The kernel only does so if it has a cookie."""
    s = socket.socket(fam(dst)); s.settimeout(T); s.setsockopt(socket.IPPROTO_TCP, 30, 1)
    try:
        s.connect((dst, port)); s.sendall(b"q\n"); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def refused_at_once(sources, what):
    for who, src in sources:
        for v in (4, 6):
            began = time.time(); got = at(src, tcp, FOREIGN[v], 443)
            check(f"{who} ipv{v}: {what}", got in ("ERR ECONNREFUSED", "ERR ConnectionRefusedError"), got); in_time("at once", time.time() - began, 2)


def tests_handshake():
    section("handshake: connections wait for the server of their proxy")
    path = f"/etc/{rig.daemon}/{rig.daemon}.conf"
    kept = open(path).read()
    sources = (("host", HOST_DEFAULT), ("hotspot", G), ("container", C1))
    reconfigured(lambda t: t.replace("iifname(wlan0) -> direct", "iifname(wlan0) -> main"))
    if not OWN:
        case("HS-09"); silent(True); pid, r = forked(HOST_DEFAULT, late_tcp, FOREIGN[4], 443, 3)
        time.sleep(1); n = sh("ss -Htn state established 'dport = :34684'"); check("external proxy: connected although its server does not respond", bool(n), n)
        result(pid, r); silent(False); reconfigured(kept)
        return

    case("HS-01")
    for who, src in sources:
        for v in (4, 6):
            reach(who, src, FOREIGN[v], 443, "main")
            got = at(src, moves, FOREIGN[v], 9, 300000); check(f"{who} ipv{v}: 300 KB arrive", "len=300000" in got and got.startswith(MAIN), got)

    case("HS-02")
    silent(True); trying = {}
    for who, src in sources:
        for v in (4, 6):
            trying[who, v] = forked(src, late_tcp, FOREIGN[v], 443, 40)
    time.sleep(4)
    for (who, v), (_, r) in trying.items():
        check(f"{who} ipv{v}: not connected while the server does not respond", not select.select([r], [], [], 0)[0], "waiting")
    check("nothing gets out directly", not [e for e in rig.world.new() if e["src"] in HOST.values() and e["dst"].startswith(tuple(FOREIGN.values()))], "")
    silent(False)
    for (who, v), (pid, r) in trying.items():
        began = time.time(); got = select.select([r], [], [], 36)[0] and result(pid, r) or "ERR no answer"
        check(f"{who} ipv{v}: the same connection continues once it responds", got.startswith(MAIN), f"{got} after {time.time() - began:.1f} s")

    case("HS-03")
    routed = reconfigured(lambda t: re.sub(r"(server = 45\.76\.1\.2\n\s*server_port = )8388", r"\g<1>8389", t))
    refused_at_once(sources, "refused by the server")
    reconfigured(routed)

    case("HS-04")
    reconfigured(lambda t: t.replace("server = 45.76.1.2\n", "server = soa.invalid\n\t\tserver_resolver = direct\n"))
    refused_at_once(sources, "the name of the server does not exist")
    reconfigured(routed)

    case("HS-05")
    for who, src in sources:
        for v in (4, 6):
            began = time.time(); got = at(src, many, FOREIGN[v], 443, MANY); check(f"{who} ipv{v}: {MANY} connections at once", got == str(MANY), f"{got} in {time.time() - began:.1f} s")

    case("HS-06")
    silent(True); trying = [forked(src, late_tcp, FOREIGN[4], 443, 60) for _, src in sources]
    time.sleep(1.5); silent(False); restart()
    for (who, _), (pid, r) in zip(sources, trying):
        got = result(pid, r); check(f"{who}: restarted while a connection waits: it is established or refused, never direct", got.startswith((*MAIN, "ERR")), got)
    reach("host", HOST_DEFAULT, FOREIGN[4], 443, "main")

    case("HS-07")
    for who, src in sources:
        at(src, burst, FOREIGN[4], 443, 20)
    time.sleep(13)
    left = sh(f"ss -Htn state established 'dst {SERVER4}:8388'").splitlines(); check("abandoned connections: the client closes those to the server", len(left) < 5, len(left))

    case("HS-08")
    for v in (4, 6):
        got = at(HOST_DEFAULT, bound_to, "eth0", "tcp", FOREIGN[v], 443); check(f"ipv{v}: socket bound to a device", got.startswith(MAIN), got)

    case("HS-10")
    mode = open("/proc/sys/net/ipv4/tcp_fastopen").read(); open("/proc/sys/net/ipv4/tcp_fastopen", "w").write("3")
    for who, src in sources:
        got = [at(src, fast_open, FOREIGN[4], 443) for _ in range(2)]; check(f"{who}: TCP Fast Open", all(g.startswith(MAIN) for g in got), got)
    open("/proc/sys/net/ipv4/tcp_fastopen", "w").write(mode)
    reconfigured(kept)
