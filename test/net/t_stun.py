"""WebRTC: proto(stun) matches UDP flows whose first datagram is STUN."""
import contextlib

from lib import *
from t_monitor import Stream
from t_oifname import OUT, OUT2, Vpn, sendmmsg_to
from t_shadowsocks import Service, Tunnels

BY_NAME = "\tproto(stun) && domain(@cn) -> reject\n"
BY_ADDRESS = "\tproto(stun) && daddr(@cn) -> reject\n"
ABOVE = "\tdomain(@cn)                -> direct\n"
BLOCK = "\tdomain(@cn) || daddr(@cn) {\n\t\tproto(stun) -> reject\n\t\tfinal       -> direct\n\t}\n"
REQUEST, SUCCESS = 0x0001, 0x0101
OTHER = b"\x80\x6f\0\1" + bytes(24)      # RTP
CN_NAME = "shared.example.com"          # added to @cn, although its address is a foreign one
SENDERS = ("host", HOST_DEFAULT), ("c1", C1), ("hotspot", G)
REFUSED = {None: "ERR EPERM", "c1": "ERR ECONNREFUSED", "g": "ERR ECONNREFUSED"}


def message(kind=REQUEST, size=28):
    return struct.pack("!HHI", kind, size - 20, 0x2112a442) + os.urandom(12) + bytes(size - 20)


@contextlib.contextmanager
def with_rules(*lines, below="", hotspot=False, instead=False):
    """Insert these lines above `domain(@cn) -> direct` or replace it, and add
    those of below after it. CN_NAME is in @cn. Without hotspot, the hotspot
    follows the same rules as this host."""
    def change(text):
        assert text.count(ABOVE) == 1 and text.count("file(cn.domain)") == 1
        text = text.replace(ABOVE, "".join(lines) + ("" if instead else ABOVE) + below).replace("file(cn.domain)", f"file(cn.domain) {CN_NAME}")
        return text if hotspot else re.sub(r"\n\tiifname\(wlan0\) -> \w+\n", "\n", text)
    kept = reconfigured(change)
    got = sh(f"bpfroute check 2>&1; systemctl is-active {rig.daemon}")
    check("the configuration is loaded", got == "active", got)
    try:
        yield kept
    finally:
        reconfigured(kept)


def ask(dst, port, data):
    """Send a datagram on a connected socket and return the response."""
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.connect((dst, port)); s.send(data); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def in_turn(port, steps):
    """Send datagrams to these addresses in turn on an unconnected socket."""
    s = socket.socket(fam(steps[0][0]), socket.SOCK_DGRAM); s.settimeout(T); out = []
    for dst, data in steps:
        try:
            s.sendto(data, (dst, port)); out.append(s.recv(300).decode())
        except OSError as e:
            out.append("ERR " + name(e))
    return " | ".join(out)


held = {}


def go_on(key, dst, port, data):
    """Send the next datagram on a socket held by a Process."""
    s = held.get(key)
    try:
        if not s:
            s = held[key] = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(T); s.connect((dst, port))
        s.send(data); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def arrived_at(dst, port=80):
    return [e for e in rig.world.new() if e.get("dst") == f"{dst}:{port}"]


def goes(what, src, dst, out, data=None, port=80):
    got = at(src, ask, dst, port, data or message()); check(f"{what}, {dst} -> {out}", via(got, out, dst, port), got)


def rejected(what, src, dst, data=None, port=80, want=None):
    rig.world.mark(); got = at(src, ask, dst, port, data or message()); leaked = arrived_at(dst, port)
    check(f"{what}, {dst}: refused", got == (want or REFUSED[src[0]]) and not leaked, (got, leaked))


def learn(src, suffix):
    server = rig.gateway[src[0]][4] if src[0] else "127.0.0.1"
    for qtype in (1, 28):
        got = at(src, dns, server, unique(suffix), qtype); check(f"asked for {suffix}", LEARNED[4 if qtype == 1 else 6] in got, got)


def more(fd, data):
    fd.send(data[:9], socket.MSG_MORE); fd.send(data[9:])


def zerocopy(fd, data):
    fd.setsockopt(socket.SOL_SOCKET, 60, 1); fd.send(data, 0x4000000)


def splice(fd, data):
    r, w = os.pipe(); os.write(w, data); os.close(w); os.splice(r, fd.fileno(), len(data)); os.close(r)


def segments(fd, data):
    fd.sendmsg([data + OTHER * 2], [(socket.IPPROTO_UDP, 103, struct.pack("H", len(data)))])


def large(fd, data):
    fd.send(data + bytes(2972) if data == OTHER else message(size=3000))


WAYS = {f.__name__: f for f in (more, zerocopy, splice, segments, large)}


def by_way(way, dst, data):
    s = socket.socket(fam(dst), socket.SOCK_DGRAM); s.settimeout(2)
    try:
        s.connect((dst, 80)); WAYS[way](s, data); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def mapped(dst, data):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(T)
    try:
        s.sendto(data, ("::ffff:" + dst, 80)); return s.recv(300).decode()
    except OSError as e:
        return "ERR " + name(e)


def called_by(port, first, peer, w):
    """A program receives a call from a peer, optionally after sending to that
    peer itself, and responds with STUN."""
    s = socket.socket(fam(peer), socket.SOCK_DGRAM); s.settimeout(T); s.bind(("", port)); out = []
    try:
        if first:
            s.sendto(message(), (peer, 4430))
    except OSError as e:
        out.append(name(e))
    os.write(w, b"B")
    try:
        data, who = s.recvfrom(300); out.append("called"); s.sendto(message(SUCCESS), who); out.append("answered")
    except OSError as e:
        out.append(name(e))
    os.write(w, " ".join(out).encode())


def calls(own, dst, port):
    """Call from one of the peer's addresses and return the response."""
    s = socket.socket(fam(own), socket.SOCK_DGRAM); s.settimeout(2)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        s.bind((own, 4430)); s.sendto(message(), (dst, port)); data, who = s.recvfrom(300)
        return f"{struct.unpack('!H', data[:2])[0]:#06x} from {who[0]}"
    except OSError as e:
        return "ERR " + name(e)


def everywhere():
    """STUN and other datagrams from every source to every kind of destination
    """
    for who, src in SENDERS:
        sh(rig.flush); learn(src, CN_NAME)
        for v in (4, 6):
            goes(f"{who} STUN elsewhere", src, FOREIGN[v], "main")
            rejected(f"{who} STUN to an address of @cn", src, CN[v])
            rejected(f"{who} STUN to a foreign address of a name in @cn", src, LEARNED[v])
            goes(f"{who} STUN to a VPS", src, VPS[v], "direct"); goes(f"{who} STUN to the network", src, PRIVATE[v], "direct")
            for dst, out in ((FOREIGN[v], "main"), (CN[v], "direct"), (LEARNED[v], "direct"), (VPS[v], "direct"), (PRIVATE[v], "direct")):
                goes(f"{who} other UDP", src, dst, out, OTHER)
                reach(who, src, dst, 80, out, ("tcp",))


def ruled(cases):
    """check the flows reported by the monitor: (who, src, dst, datagram,
    outbound, rule)"""
    st = Stream(); hello = next((e for e in st.read(1.5) if e["t"] == "hello"), {}); outs = {int(i): o["name"] for i, o in hello.get("outs", {}).items()}
    for who, src, dst, data, out, rule in cases:
        at(src, ask, dst, 80, data); rows = st.read(1)
        row = next((e for e in rows if e["t"] == "begin" and e["dst"] == dst and e["dport"] == 80), None)
        check(f"the monitor of {who} to {dst}: udp, {out}, by {rule}",
              bool(row) and (row["proto"], outs.get(row["out"]), row["rule"]) == ("udp", out, rule), row or rows[:3])
        if row and out == "reject":
            after = rows[rows.index(row) + 1:][:1]
            check("and it is over at once", bool(after) and after[0]["t"] == "end" and after[0]["id"] == row["id"], after)
    st.s.close(); check("every event as doc/monitor.md has it", not Stream.wrong, Stream.wrong[:3])


def tests_stun_block():
    section("39  the same as a block: domain(@cn) || daddr(@cn) { … }")
    case("STUN-21")
    with with_rules(BLOCK, instead=True):
        everywhere()
        sh(rig.flush); learn(HOST_DEFAULT, CN_NAME); final = "domain(@cn) || daddr(@cn) -> direct"
        ruled([(who, src, dst, data, out, rule) for who, src in SENDERS[:1] for v in (4, 6) for dst, data, out, rule in (
            (CN[v], message(), "reject", "proto(stun) -> reject"), (LEARNED[v], message(), "reject", "proto(stun) -> reject"),
            (CN[v], OTHER, "direct", final), (LEARNED[v], OTHER, "direct", final), (FOREIGN[v], message(), "main", "final -> main"))])


def tests_stun():
    section("36  WebRTC: refused to addresses and to domains of @cn, by the other rules elsewhere")
    case("STUN-11")
    with with_rules(BY_NAME, BY_ADDRESS):
        everywhere()
        case("STUN-14")
        for v in (4, 6):
            got = at(HOST_DEFAULT, in_turn, 80, [(CN[v], message()), (CN[v], message()), (FOREIGN[v], message()), (CN[v], OTHER), (FOREIGN[v], OTHER)]).split(" | ")
            check(f"one socket, not connected, {CN[v]} and {FOREIGN[v]}: each EPERM at once, the others go",
                  got[:2] + got[3:4] == ["ERR EPERM"] * 3 and all(via(g, "main", FOREIGN[v], 80) for g in got[2::2]), got)
        case("STUN-15")
        for v in (4, 6):
            for way in WAYS:
                rig.world.mark(); got = at(HOST_DEFAULT, by_way, way, CN[v], message()); leaked = arrived_at(CN[v])
                check(f"STUN by {way} to {CN[v]}: refused", got.startswith("ERR") and not leaked, (got, leaked))
                got = at(HOST_DEFAULT, by_way, way, CN[v], OTHER); check(f"other UDP by {way} to {CN[v]} -> direct", via(got, "direct", CN[v], 80), got)
                if way != "large":      # sslocal does not send datagrams that exceed one packet
                    got = at(HOST_DEFAULT, by_way, way, FOREIGN[v], message()); check(f"STUN by {way} to {FOREIGN[v]} -> main", via(got, "main", FOREIGN[v], 80), got)
        rig.world.mark(); got = json.loads(at(HOST_DEFAULT, sendmmsg_to, [(FOREIGN[4], 80), (CN[4], 80)], message()))
        check("STUN by sendmmsg(), the second to @cn: only the first goes", via(got.get(FOREIGN[4], ""), "main", FOREIGN[4], 80) and not arrived_at(CN[4]), got)
        rig.world.mark(); got = at(HOST_DEFAULT, mapped, CN[4], message()); check(f"STUN to ::ffff:{CN[4]}: refused", got == "ERR EPERM" and not arrived_at(CN[4]), got)
        got = at(HOST_DEFAULT, mapped, FOREIGN[4], message()); check(f"STUN to ::ffff:{FOREIGN[4]} -> main", via(got, "main", FOREIGN[4], 80), got)
        case("STUN-17")
        for v in (4, 6):
            for port, first in (5201, False), (5202, True):
                pid, r = forked(HOST_DEFAULT, called_by, port, first, CN[v])
                got = at(("w", None), calls, CN[v], HOST[v], port); said = result(pid, r)
                want = ("EPERM called EPERM", "ERR timeout") if first else ("called answered", f"0x0101 from {HOST[v]}")
                check(f"{CN[v]} calls: {'the flow was refused before, and so is the answer' if first else 'it is answered, directly'}", (said, got) == want, (said, got))
        case("STUN-19")
        for port, proto_dst, out in ((7001, "8.8.8.8:80", "main"), (7002, "220.181.38.148:80", None)):
            rig.world.mark(); got = at(PHONE, ask, "127.0.0.1", port, message()); seen = arrived_at(*proto_dst.split(":"))
            check(f"a device from the internet, STUN to {proto_dst}: {out or 'refused, it hears nothing'}",
                  f"src={EXIT[out][4]} dst={proto_dst}" in got if out else got == "ERR timeout" and not seen, (got, seen))
            got = at(PHONE, ask, "127.0.0.1", port, OTHER); check(f"other UDP to {proto_dst}", f"src={EXIT[out or 'direct'][4]} dst={proto_dst}" in got, got)
    if OWN:
        service = Service(7306)
        kept = reconfigured(lambda t: t.replace("\nroute {\n", "\nroute {\n\tinbound(main) && proto(stun) -> reject\n"))
        try:
            with Tunnels("p", HOST[4], 10000, (HOST[4], 7306), (FOREIGN[4], 443)) as t:
                got = at(t.src, ask, "127.0.0.1", t.ports[FOREIGN[4], 443], message()); check("a rule for STUN of an inbound: refused", got == "ERR timeout", got)
                got = at(t.src, ask, "127.0.0.1", t.ports[HOST[4], 7306], message()); check("to this host itself it is like any other UDP", got == "pong", got)
        finally:
            service.close(); reconfigured(kept)


def tests_stun_rules():
    section("37  proto(stun): the two rules one by one, fixed sources, flows that go on, what is told")
    case("STUN-12")
    for what, rules, by_address, by_name in (("only daddr()", {"lines": (BY_ADDRESS,)}, None, "direct"), ("only domain()", {"lines": (BY_NAME,)}, "direct", None),
                                             ("both below domain(@cn) -> direct", {"lines": (), "below": BY_NAME + BY_ADDRESS}, None, "direct")):
        with with_rules(*rules["lines"], below=rules.get("below", "")):
            for who, src in SENDERS[:2]:
                sh(rig.flush); learn(src, CN_NAME)
                for v in (4, 6):
                    for dst, out in ((CN[v], by_address), (LEARNED[v], by_name), (FOREIGN[v], "main")):
                        if out:
                            goes(f"{what}: {who} STUN", src, dst, out)
                        else:
                            rejected(f"{what}: {who} STUN", src, dst)
    case("STUN-13")
    with with_rules(BY_NAME, BY_ADDRESS, hotspot=True):
        for v in (4, 6):
            for who, src, out in (("direct-group", HOST_DIRECT, "direct"), ("hk-group", HOST_HK, "hk"), ("proton-group", HOST_PROTON, "proton"),
                                  ("c2", C2, "proton"), ("hotspot", G, rig.hotspot)):
                for dst in (CN[v], FOREIGN[v]):
                    goes(f"{who} STUN", src, dst, out)

        case("STUN-20")
        sh(rig.flush); learn(HOST_DEFAULT, CN_NAME)
        ruled([(f"{who} STUN", src, dst, message(), out, rule) for who, src in SENDERS[:2] for v in (4, 6) for dst, out, rule in (
            (CN[v], "reject", "proto(stun) && daddr(@cn) -> reject"), (FOREIGN[v], "main", "final -> main"))])
        for v in (4, 6):
            for dst, want in ((CN[v], ["direct", "  stun -> reject"]), (FOREIGN[v], ["main"])):
                got = sh(f"bpfroute route {dst}").splitlines()
                check(f"bpfroute route {dst}", got[:len(want)] == [f"{dst} -> {want[0]}"] + want[1:] and sum("stun" in l for l in got) == len(want) - 1, got[:4])
        got = sh(f"bpfroute route {CN_NAME}").splitlines()
        for v in (4, 6):
            at_ = got.index(f"  {LEARNED[v]} -> direct") if f"  {LEARNED[v]} -> direct" in got else -1
            check(f"bpfroute route {CN_NAME}: {LEARNED[v]}", at_ > 0 and got[at_ + 1:at_ + 2] == ["    stun -> reject"], got)
    for v in (4, 6):
        got = sh(f"bpfroute route {CN[v]}"); check(f"bpfroute route {CN[v]}, no rule with proto(stun)", got.startswith(f"{CN[v]} -> direct") and "stun" not in got, got)

    case("STUN-16")
    talks = {who: Process(src) for who, src in SENDERS[:2]}

    def says(what, who, key, dst, data, out):
        got = talks[who].run(go_on, key, dst, 80, data)
        check(f"{who}, {what}: {out or 'refused'}", via(got, out, dst, 80) if out else got.startswith("ERR"), got)

    for who in talks:
        for v in (4, 6):
            says("before there is a rule, media first", who, f"a{v}", CN[v], OTHER, "direct")
            says("STUN first", who, f"b{v}", CN[v], message(), "direct")
    with with_rules(BY_NAME, BY_ADDRESS):
        for who in talks:
            for v in (4, 6):
                says("with the rules, what was open: STUN", who, f"a{v}", CN[v], message(), "direct")
                says("and the other", who, f"b{v}", CN[v], message(), "direct")
                says("a new one, STUN first", who, f"c{v}", CN[v], message(), None)
                says("then media", who, f"c{v}", CN[v], OTHER, None)
                says("a new one, media first", who, f"d{v}", CN[v], OTHER, "direct")
                says("then STUN", who, f"d{v}", CN[v], message(), "direct")
                says("elsewhere, STUN first", who, f"e{v}", FOREIGN[v], message(), "main")
                says("then media", who, f"e{v}", FOREIGN[v], OTHER, "main")
    for who in talks:
        for v in (4, 6):
            says("without the rules again, the one that was refused", who, f"c{v}", CN[v], message(), None)
            says("the one that was not", who, f"d{v}", CN[v], message(), "direct")
            says("a new one", who, f"f{v}", CN[v], message(), "direct")
        talks[who].close()


def tests_stun_oifname():
    section("38  proto(stun) beside an outbound with oifname")
    case("STUN-18")
    both = lambda a: f"daddr({a[4]}, {a[6]})"
    rules = (f"\tproto(udp, stun) && {both(OUT)} && dport(443) -> proton\n"
             f"\tproto(stun) && {both(OUT)} -> reject\n\tproto(stun) && {both(OUT2)} -> main\n\tproto(stun) && {both(CN)} -> reject\n"
             f"\tproto(stun) && {both(SITE)} -> hk\n\tiifname(vz-nspawn) && proto(stun) && {both(FOREIGN)} -> proton\n")
    with Vpn() as vpn:
        reconfigured(vpn.config.replace("\nroute {\n", "\nroute {\n" + rules, 1)); vpn.before = vpn.passed("w")
        for v in (4, 6):
            loose = lambda dst, data: at(HOST_DEFAULT, in_turn, 80, [(dst, data)])
            for what, dst, stun, other in (("by wg0, STUN is refused", OUT[v], None, "wg0"), ("by wg0, STUN would go to a proxy", OUT2[v], None, "wg0"),
                                           ("directly, STUN is refused", CN[v], None, "direct"), ("by one proxy, STUN by another", SITE[v], "hk", "main"),
                                           ("by a proxy, a rule for LAN hosts", FOREIGN[v], "main", "main")):
                for how, run in (("connected", lambda dst, data: at(HOST_DEFAULT, ask, dst, 80, data)), ("not connected", loose)):
                    rig.world.mark(); got = run(dst, message())
                    check(f"{what}: host, {how}, STUN to {dst} -> {stun or 'refused'}", via(got, stun, dst, 80) if stun else got == "ERR EPERM" and not arrived_at(dst), got)
                    got = run(dst, OTHER); check(f"{what}: host, {how}, other UDP to {dst} -> {other}", via(got, other, dst, 80), got)
            goes("a rule for all of UDP, by wg0: host STUN", HOST_DEFAULT, OUT[v], "wg0", port=443)
            rejected("c1 STUN, else by wg0", C1, OUT[v]); goes("c1 STUN, else by wg0", C1, OUT2[v], "main"); rejected("c1 STUN", C1, CN[v])
            goes("c1 STUN, by wg0", C1, FOREIGN[v], "wg0"); goes("c1 STUN, by hk", C1, SITE[v], "hk")
            goes("c1 other UDP", C1, OUT[v], "wg0", OTHER); goes("c1 other UDP", C1, FOREIGN[v], "main", OTHER)
        vpn.kept_in("STUN and the rest")
