#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests of the phone version, by the numbers in android/test-plan.md, on the
kernel of a phone. The output is KTAP. Usage: run.py wlan0|rmnet_data0
[TEST...]. Requires module.zip and installer.sh of KernelSU
(userspace/ksud/src/) in the same directory."""
import concurrent.futures, errno, hashlib, itertools, json, os, re, shutil, signal, socket, struct, subprocess, sys, threading, time, traceback, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import world
from world import *

SETTINGS = "/data/system/users/0/settings_global.xml"

UP = sys.argv[1]
OTHER = "rmnet_data0" if UP == "wlan0" else "wlan0"
ONLY = sys.argv[2:]
PROXIED, WECHAT, SECOND = 10123, 10124, 10125
# UIDs of the connectivity check, the radio, and the system
NETWORK, RADIO, ITSELF = 1073, 1001, 1000
KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
CONF = """global {
	not-ready = reject
	uplink = wlan*, rmnet_data*, v4-*
	dns-cache = 4096
}
outbound {
	direct {
		type = direct
		dns = original
	}
	vps {
		type = shadowsocks
		server = ss.example
		server_port = 8443
		server_resolver = direct
		key = vps.key
		port = 34685
		dns = 1.1.1.1
	}
}
set {
	ipset near { 198.51.100.0/24 2001:db8:100::/48 }
	domain cn { cn.example }
}
dns {
	dport(53) -> hijack
}
route {
	private-dns(automatic) && dport(853, 443) -> reject
	system(essential) -> direct
	app(com.tencent.mm@0) -> direct
	app(com.example.refused) -> reject
	daddr(@near) || domain(@cn) {
		proto(stun) -> reject
		final -> direct
	}
	final -> vps
}
"""
LIST = """com.android.captiveportallogin 10090 0 /data/user/0/x default none 0 1
com.example.app 10123 0 /data/user/0/x default none 0 1
com.tencent.mm 10124 0 /data/user/0/x default none 0 1
com.example.second 10125 0 /data/user/0/x default none 0 1
com.example.refused 10126 0 /data/user/0/x default none 0 1
com.android.phone 1001 0 /data/user/0/x default:privapp none 0 1
io.github.aliothlab.approuting 10140 0 /data/user/0/x default none 0 1
"""
cases, results = [], []
me = lambda f, name=UP: NETS[name]["me"][f]


def case(*names):
    def add(f):
        cases.append((names, f))
        return f
    return add


def ok(name, what, good, got=""):
    results.append(bool(good))
    print(f"{'ok' if good else 'not ok'} {len(results)} [{name}] {what}{'' if good else f': {got}'}", flush=True)


def by_proxy(f, got, to=None):
    """The proxy server runs on the host of the destination, so connections
    come from its address."""
    to = (to or WEB)[f]
    return got.startswith(f"from {to} to {to} ") and "WRONG" not in got


def direct(f, got, to=None, name=UP):
    return got.startswith(f"from {me(f, name)} to {(to or WEB)[f]}") and "WRONG" not in got


def new_log():
    """Clear log(), so that it only contains messages of the next start."""
    if not service() and os.path.exists(HOME + "/run/bpfroute.log"):
        os.rename(HOME + "/run/bpfroute.log", HOME + "/run/bpfroute.log.old")


def start(conf=CONF, ready=True):
    write(HOME + "/bpfroute.conf", conf)
    new_log()
    r = bpfroute("start")
    return r, not ready or wait_for("ready", lambda: " ready\n" in log())


def usable(uid=PROXIED):
    """Wait until the proxy responds: the server has been resolved and the
    sockets of the client are known."""
    return wait_for("the proxy to work", lambda: by_proxy(4, app(uid, tcp, WEB[4], 80, 5, 2)), 40)


def serve():
    global server
    server = subprocess.Popen(["ip2", "netns", "exec", "net", MODULE + "/bin/shadowsocks", "-c", "/run/server.conf"], stderr=open("/run/server.log", "w"))
    wait_for("the server name to be resolved", lambda: "ready" in open("/run/server.log").read())


def reload(conf):
    write(HOME + "/bpfroute.conf", conf)
    before = log().count(" ready\n")
    r = bpfroute("reload")
    return r, r[0] == 0 and wait_for("the daemon to be ready", lambda: log().count(" ready\n") > before)


def left():
    """Processes, programs, rules and files that remain."""
    out = [p for p in ("/sys/fs/bpf/bpfroute",) if os.path.exists(p)]
    for f in (4, 6):
        out += sh(f"ip2 -{f} rule show pref 9000", check=False).stdout.split("\n")[:-1]
        out += sh(f"ip2 -{f} route show table 990", check=False).stdout.split("\n")[:-1]
    out += [str(p) for n in ("service", "daemon", "guard", "oem_2990") for p in pids(n)]
    return out


@case("S3")
def too_old():
    write(HOME + "/bpfroute.conf", CONF)
    p = subprocess.run((BPFROUTE, "start"), capture_output=True, text=True, preexec_fn=lambda: libc.personality(0x0020000))
    ok("S3", "an old kernel is rejected", p.returncode and "too old, 6.6 or later needed" in p.stderr, p.stderr)
    ok("S3", "nothing remains", not left(), left())


@case("S1")
def boot():
    r, up = start()
    ok("S1", "starts without a network", r[0] == 0 and up, (r, log()[-2000:]))
    link_add(UP)
    link_up(UP)
    open("/run/default", "w").write(UP)
    default(UP)
    global cap
    cap = Capture(UP)
    got = app(PROXIED, tcp, WEB[4], 443, 5, 15)
    ok("S1", "the first connection on a new interface is routed by the rules", not cap.packets(*WEB.values()), got)
    ok("S1", "the proxy works when the network is available", usable(), log()[-3000:])
    asked = heard()
    ok("S1", "the server name is resolved by the resolver of the network", any(f"dns {NETS[UP]['gw'][4]} udp ss.example 1" in l for l in asked), asked)


@case("S2")
def bad_configuration():
    bpfroute("stop")
    write(HOME + "/bpfroute.conf", CONF.replace("final -> vps", "final -> nowhere"))
    new_log()
    code, text = bpfroute("start")
    ok("S2", "the line of the error is reported", f":{CONF[:CONF.index('final -> vps')].count(chr(10)) + 1}:" in text and "nowhere" in text, text)
    wait_for("the guard", lambda: "rejecting new connections" in log())
    ok("S2", "apps are rejected", [app(PROXIED, tcp, WEB[f], 443) for f in (4, 6)] == ["error ECONNREFUSED"] * 2, log())
    ok("S2", "also direct ones", app(WECHAT, tcp, WEB[4], 443) == "error ECONNREFUSED")
    ok("S2", "the system is rejected", app(ITSELF, tcp, WEB[4], 443) == "error ECONNREFUSED")
    ok("S2", "the connectivity check is not", direct(4, app(NETWORK, tcp, WEB[4], 443)))
    link_add(OTHER)
    link_up(OTHER)
    only_for_system(OTHER)
    got = [sent(uid, WEB[f], name=OTHER, permission=SYSTEM, timeout=8) for uid in (RADIO, SECOND) for f in (4, 6)]
    ok("S2", "calls are not", all(direct(f, g, name=OTHER) for f, g in zip((4, 6, 4, 6), got)), got)
    only_for_system(OTHER, False)
    link_down(OTHER)
    r, up = reload(CONF)
    ok("S2", "reload works after the error is corrected", up and usable(), (r, log()[-2000:]))
    ok("S2", "and the rules apply", direct(4, app(WECHAT, tcp, WEB[4], 443)))


@case("S4")
def started_later():
    bpfroute("stop")
    old, stays = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    system, network = Held(ITSELF, WEB[6]), Held(NETWORK, WEB[6])
    link_add(OTHER)
    link_up(OTHER)
    only_for_system(OTHER)
    call = Held(RADIO, WEB[4], name=OTHER, permission=SYSTEM)
    ok("S4", "all connections are direct before the start", all(h.alive() for h in (old, stays, system, network, call)))
    # more than one read of the iterator
    many = [socket.socket(AF[f]) for f in (4, 6) for _ in range(350)]
    for s in many:
        os.fchown(s.fileno(), PROXIED, -1)
        s.connect((WEB[4 if s.family == AF[4] else 6], 443))
    state = lambda s: s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    ok("S4", "including many connections of one app", all(state(s) == 1 for s in many))
    start()
    left_open = sum(state(s) != 7 for s in many)
    ok("S4", "all of them are closed", not left_open, left_open)
    for s in many:
        s.close()
    ok("S4", "connections that are no longer direct are closed", not old.alive() and not system.alive())
    # on a slow machine, the peer is still busy with the closed connections and
    # acknowledges the data late
    for h in (stays, network, call):
        h.s.settimeout(60)
    ok("S4", "direct connections are not closed", stays.alive() and network.alive() and call.alive(), (stays.alive(), network.alive(), call.alive()))
    only_for_system(OTHER, False)
    link_down(OTHER)
    ok("S4", "new connections use the proxy", usable())


@case("S12")
def only_stable():
    """kfuncs are listed in a separate section of BTF, see
    bpf_object__collect_externs() in libbpf.c."""
    with open("/test/bpf.o", "rb") as f:
        ok("S12", "the programs do not call kfuncs", b".ksyms" not in f.read())


@case("S6")
def stopped():
    proxied, stays = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    ok("S6", "proxied and direct connections work", proxied.alive() and stays.alive())
    cap.packets()
    r = bpfroute("stop")
    ok("S6", "stops", r[0] == 0, r)
    ok("S6", "nothing remains", not left(), left())
    ok("S6", "accept_local is restored", sysctl("ipv4/conf/lo/accept_local") == "0")
    ok("S6", "proxied connections are closed", not proxied.alive())
    ok("S6", "without a packet to the destination", [p for p in cap.packets(WEB[4]) if p[2] & 2 == 0 and p[1] == 443 and p[2] & 4] == [], "")
    ok("S6", "direct connections are not closed", stays.alive())
    ok("S6", "all traffic is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S6", "a second stop reports that it is not running", "not running" in bpfroute("stop")[1])
    start()
    usable()


@case("S9")
def wrong_time():
    """The server uses the same clock, so it is changed while a request is in
    progress."""
    usable()
    stays, got = Held(WECHAT, WEB[4]), []
    set_by = lambda s: time.clock_settime(time.CLOCK_REALTIME, time.time() + s)
    cap.packets()
    for late in (3600, -3600):
        os.kill(server.pid, signal.SIGSTOP)
        t = threading.Thread(target=lambda: got.append(app(PROXIED, tcp, WEB[4], 443, 5, 4)))
        t.start()
        time.sleep(1)
        set_by(late)
        os.kill(server.pid, signal.SIGCONT)
        t.join()
        set_by(-late)
    ok("S9", "the server rejects a time difference of one hour", all(not g or g.startswith("error") for g in got) and "timestamp" in open("/run/server.log").read(), got)
    ok("S9", "no packets are sent directly instead", not cap.packets(WEB[4]))
    ok("S9", "direct traffic is not affected", stays.alive())
    old = parts()
    ok("S9", "the proxy works again with the correct time, without a restart", usable() and parts() == old, (old, parts()))


@case("S7")
def reloaded():
    stays, turns, proxied = Held(WECHAT, WEB[4]), Held(SECOND, NEAR[4]), Held(PROXIED, WEB[4])
    r, _ = reload(CONF.replace("final -> vps", "final -> nowhere"))
    ok("S7", "an invalid configuration is reported and changes nothing", r[0] and "still running" in r[1] and stays.alive() and turns.alive() and proxied.alive(), r)
    r, up = reload(CONF.replace("daddr(@near) || ", "").replace("	ipset near { 198.51.100.0/24 2001:db8:100::/48 }\n", ""))
    ok("S7", "reloads", up, (r, log()[-2000:]))
    ok("S7", "connections that remain direct are not closed", stays.alive())
    ok("S7", "connections that are no longer direct are closed", not turns.alive())
    ok("S7", "proxied connections are closed with the client", not proxied.alive())
    ok("S7", "the new rules apply", usable() and by_proxy(4, app(SECOND, tcp, NEAR[4]), NEAR))
    reload(CONF)
    usable()


@case("A1", "A2", "A3", "A4")
def apps():
    for f in (4, 6):
        cap.packets()
        got = app(PROXIED, tcp, WEB[f])
        out = cap.packets(WEB[f])
        ok("A1", f"IPv{f}: proxied, with the original destination", by_proxy(f, got), got)
        ok("A1", f"IPv{f}: no direct packets", not out, out)
        got = app(PROXIED, tcp, WEB[f], 443, 4 << 20, 60)
        ok("A1", f"IPv{f}: 4 MiB arrive", by_proxy(f, got) and got.endswith(" 4194304") and not cap.packets(WEB[f]), got)
        got = app(WECHAT, tcp, WEB[f])
        ok("A2", f"IPv{f}: direct, with the address of the phone", direct(f, got), got)
        got = app(WECHAT, tcp, WEB[f], 443, 4 << 20, 60)
        ok("A2", f"IPv{f}: 4 MiB arrive", direct(f, got) and got.endswith(" 4194304"), got)
        got = app(PROXIED, tcp, NEAR[f])
        ok("A2", f"IPv{f}: direct, by address", direct(f, got, NEAR), got)
        for name, connected in (("A3", False), ("A4", True)):
            cap.packets()
            got = app(PROXIED, udp, WEB[f], 443, 5, connected)
            out = cap.packets(WEB[f])
            ok(name, f"IPv{f}: proxied, and the source of the response is the original destination", by_proxy(f, got) and not out, (got, out))
            got = app(WECHAT, udp, WEB[f], 443, 5, connected)
            ok(name, f"IPv{f}: direct", direct(f, got), got)

        def several():
            s = socket.socket(AF[f], socket.SOCK_DGRAM)
            s.settimeout(5)
            out = []
            for a in (WEB[f], NEAR[f], WEB[f]):
                s.sendto(b"x", (a, 443))
                d, peer = s.recvfrom(999)
                out.append(d.decode().split()[1] + " " + peer[0])
            return ", ".join(out)
        got = app(PROXIED, several)
        ok("A3", f"IPv{f}: one socket, each destination is routed separately", got.split(", ")[1] == f"{me(f)} {NEAR[f]}" and got.split(", ")[0] == got.split(", ")[2]
           and got.split(", ")[0].endswith(WEB[f]) and not got.startswith(me(f)), got)
        others = (WEB[f], 80), (NEAR[f], 443), (ZONE["www.cn.example"][f], 853)
        for uid, how, source in ((PROXIED, "proxied", WEB[f]), (WECHAT, "direct", me(f))):
            cap.packets()
            got = app(uid, udp_from_others, WEB[f], others)
            out = cap.packets(WEB[f]) if uid == PROXIED else []
            ok("A3", f"IPv{f}: {how}, responses from other ports and addresses", [g.split()[:4] for g in got.split(", ")] == [[a, str(p), "from", source] for a, p in others] and not out, (got, out))
        cap.packets()
        got = app(PROXIED, udp, WEB[f], 443, 4000)
        out = cap.packets(WEB[f])
        ok("A3", f"IPv{f}: fragmented, proxied", by_proxy(f, got) and got.endswith(" 4000") and not out, (got, out))
        got = app(WECHAT, udp, WEB[f], 443, 4000)
        ok("A3", f"IPv{f}: fragmented, direct", direct(f, got) and got.endswith(" 4000"), got)


@case("A12")
def webrtc():
    """STUN binding request, sent at the start of a call, RFC 8489 5."""
    def stun(address):
        s = socket.socket(family(address), socket.SOCK_DGRAM)
        s.settimeout(5)
        s.connect((address, 443))
        s.send(struct.pack("!HHI", 1, 0, 0x2112A442) + b"0123456789ab")
        return s.recv(99).decode()
    for f in (4, 6):
        got = app(PROXIED, stun, NEAR[f])
        ok("A12", f"IPv{f}: rejected by a rule", got == "error ECONNREFUSED", got)
        got = app(PROXIED, udp, NEAR[f], 443, 20, True)
        ok("A12", f"IPv{f}: other traffic to the same address is not rejected", direct(f, got, NEAR), got)
        got = app(PROXIED, stun, WEB[f])
        ok("A12", f"IPv{f}: proxied by the final rule", by_proxy(f, got), got)


@case("A5")
def closed_early():
    def leave(address):
        s = socket.socket(family(address))
        s.settimeout(8)
        s.connect((address, 443))
        s.sendall(b"late ")
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 0, 0))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_LINGER2, -1)
        s.close()
        return ""
    cap.packets()
    for f in (4, 6):
        app(PROXIED, leave, WEB[f])
    out = cap.packets(WEB[4], WEB[6], wait=6)
    ok("A5", "data from the server for a closed connection does not cause packets on the uplink", not out, out)


@case("A6")
def users():
    ok("A6", "a name without a user matches the app of every user", app(1010126, tcp, WEB[4]) == "error ECONNREFUSED")
    got = app(1010124, tcp, WEB[4])
    ok("A6", "a name with a user only matches that user", by_proxy(4, got), got)
    got = app(20124, tcp, WEB[4])
    ok("A6", "the SDK sandbox of an app counts as the app", direct(4, got), got)
    got = app(1020126, tcp, WEB[4])
    ok("A6", "also for another user", got == "error ECONNREFUSED", got)


@case("A7", "A8")
def installed():
    got = app(10200, tcp, WEB[4])
    ok("A7", "routed by the final rule before the installation", by_proxy(4, got), got)
    write(PACKAGES, LIST.replace("com.example.refused 10126", "com.example.refused 10200"), 0o640)
    time.sleep(0.3)
    ok("A7", "routed by its own rule after the installation", app(10200, tcp, WEB[4]) == "error ECONNREFUSED")
    got = app(10126, tcp, WEB[4])
    ok("A8", "a UID that is no longer used by the app does not match", by_proxy(4, got), got)
    write(PACKAGES, LIST, 0o640)
    time.sleep(0.3)


@case("A15")
def its_address():
    """How Chromium gets the address for a host candidate, see
    P2PSocketManager::GetDefaultLocalAddress()."""
    def named(address, dgram=True, bound=None, send=False, again=False):
        s = socket.socket(family(address), socket.SOCK_DGRAM if dgram else socket.SOCK_STREAM)
        s.settimeout(5)
        if bound:
            s.bind((bound, 0))
        s.connect((address, 443))
        if send:
            s.send(b"xxxxx")
            if not dgram:
                s.shutdown(socket.SHUT_WR)
            s.recv(99)
        if again:   # like nICEr of Firefox in nr_ice_get_default_address()
            t = socket.socket(family(address), socket.SOCK_DGRAM)
            t.bind(s.getsockname()[:2])
            t.settimeout(5)
            t.sendto(b"xxxxx", (address, 443))
            return t.recv(99).decode()
        return s.getsockname()[0] + ("" if s.getsockname()[1] else ":0")
    mapped = lambda a: "::ffff:" + a
    cap.packets()
    got = [app(PROXIED, named, WEB[6], *how) for how in ((), (False,), (True, None, True), (False, None, True))]
    ok("A15", "proxied: the address of the phone is not visible, before and after the first packet", got == [":::0", "::"] * 2, got)
    ok("A15", "another socket can be bound to the result", all(by_proxy(f, app(PROXIED, named, WEB[f], True, None, False, True)) for f in (4, 6)))
    ok("A15", "nor for a rejected app", app(10126, named, WEB[6]) == ":::0")
    out = cap.packets(WEB[6], wait=1)
    ok("A15", "no packet left the phone directly", not out, out)
    got = [app(PROXIED, named, WEB[4], dgram) for dgram in (True, False)] + [app(PROXIED, named, mapped(WEB[4]))]
    ok("A15", "nor is the address in the local IPv4 network", got == ["0.0.0.0:0", "0.0.0.0", mapped("0.0.0.0:0")], got)
    for f in (4, 6):
        got = [app(uid, named, to[f], dgram) for uid, to in ((WECHAT, WEB), (PROXIED, NEAR), (ITSELF, WEB)) for dgram in (True, False)]
        ok("A15", f"IPv{f}: visible for direct apps, direct destinations and the system", got == [me(f)] * 6, got)
        ok("A15", f"IPv{f}: and for a peer within the phone", app(PROXIED, named, me(f)) == me(f))


@case("A13")
def shared():
    """Two packages with the same UID."""
    write(PACKAGES, LIST + "com.example.twin 10126 0 /data/user/0/x default none 0 1\n", 0o640)
    code, text = bpfroute("check")
    ok("A13", "check reports other apps with the same UID", code == 0 and "app(com.example.refused): has the same UID as com.example.twin," in text, text)
    write("/run/both.conf", CONF.replace("app(com.example.refused)", "app(com.example.refused, com.example.twin)"))
    code, text = bpfroute("check", "/run/both.conf")
    ok("A13", "unless the rule contains all of them", code == 0 and not text, text)
    write(PACKAGES, LIST, 0o640)
    time.sleep(0.3)


@case("A9")
def system():
    for f in (4, 6):
        got = [app(uid, *what) for uid in (ITSELF, RADIO, 0, 1013, 10125) for what in ((tcp, WEB[f]), (udp, WEB[f]))]
        ok("A9", f"IPv{f}: system traffic is proxied", all(by_proxy(f, g) for g in got), got)
    heard()
    a = query(ITSELF, "web.example", net=UP)
    asked = [l for l in heard() if "web.example" in l]
    ok("A9", "including DNS", isinstance(a, bytes) and asked == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], asked)
    ok("A9", "connections within the phone are not routed", "ECONNREFUSED" in app(PROXIED, tcp, "127.0.0.1", 9) and "ECONNREFUSED" in app(PROXIED, tcp, me(4), 9))


@case("E1", "E2")
def other_networks():
    """Another interface that is not the default network."""
    link_add(OTHER)
    link_up(OTHER)
    wait_for("the interface", lambda: f"{OTHER}: attached as" in log()[-3000:], 10)
    of = lambda f, got: direct(f, got, name=OTHER)
    for f in (4, 6):
        for dgram in (False, True):
            way = f"IPv{f}, {'UDP' if dgram else 'TCP'}"
            got = sent(RADIO, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN)
            ok("E1", f"{way}: the radio on a selected network", of(f, got), got)
            got = (sent(PROXIED, WEB[f], dgram=dgram, name=OTHER), sent(ITSELF, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN), sent(1021, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN),
                   sent(RADIO, WEB[f], dgram=dgram, name=UP, permission=PAST_VPN), sent(RADIO, WEB[f], dgram=dgram, device=OTHER))
            ok("E1", f"{way}: apps and other system traffic on that network, and the radio on the default network, are proxied", all(by_proxy(f, g) for g in got), got)
    heard()
    query(RADIO, "web.example", net=OTHER)
    asked = [l for l in heard() if "web.example" in l]
    ok("E1", "DNS queries use the resolver of that network", asked == [f"dns {NETS[OTHER]['gw'][4]} udp web.example 1 from {me(4, OTHER)}"], asked)
    held = Held(RADIO, WEB[4], name=OTHER)
    reload(CONF.replace("dns-cache = 4096", "dns-cache = 4097"))
    ok("E1", "a connection survives a reload", held.alive() and usable())

    default(OTHER)
    got = sent(RADIO, WEB[4], name=OTHER), sent(RADIO, WEB[4], name=UP)
    ok("E1", "after a change of the default network, its traffic is proxied, and the previous one is treated as another network", by_proxy(4, got[0]) and direct(4, got[1]), got)
    default(UP)
    got = sent(RADIO, WEB[4], name=OTHER), sent(RADIO, WEB[4], name=UP)
    ok("E1", "and after changing back", of(4, got[0]) and by_proxy(4, got[1]), got)

    only_for_system(OTHER)
    for f in (4, 6):
        got = [sent(uid, WEB[f], dgram=dgram, name=OTHER, permission=SYSTEM) for uid in (RADIO, SECOND) for dgram in (False, True)]
        ok("E2", f"IPv{f}: a network restricted to the system is direct for all system UIDs", all(of(f, g) for g in got), got)
    call = Held(SECOND, WEB[4], name=OTHER, permission=SYSTEM)
    reload(CONF)
    ok("E2", "including existing connections", call.alive() and usable())
    reload(CONF.replace("route {\n", "route {\n	app(com.android.phone) -> reject\n"))
    got = sent(RADIO, WEB[4], name=OTHER, permission=SYSTEM), sent(SECOND, WEB[4], name=OTHER, permission=SYSTEM)
    ok("E2", "LAN access is also blocked on that network", got[0] == "error ECONNREFUSED" and of(4, got[1]), got)
    reload(CONF)
    got = []
    for i in range(6):
        link_down(OTHER)
        only_for_system(OTHER, False)
        for f in (4, 6):
            sh(f"ip2 -{f} -n phone rule del pref 16000 lookup {NETS[OTHER]['table']}")
        link_add(OTHER)
        link_up(OTHER)
        chosen_ = 0x10000 | NETS[OTHER]["netid"] | SYSTEM
        sh(f"ip2 -4 -n phone rule add pref 16000 fwmark {chosen_:#x}/{0x1FFFF | SYSTEM:#x} lookup {NETS[OTHER]['table']}")
        got += [sent(RADIO, WEB[4], dgram=i % 2 == 1, name=OTHER, permission=SYSTEM, timeout=3)]
    ok("E2", "routed as soon as the network appears, never proxied", all(of(4, g) or (i % 2 and g == "error timeout") for i, g in enumerate(got)), got)
    link_down(OTHER)
    rules()
    default(UP)
    usable()


# marks of sockets that may bypass a VPN and have selected a network, see
# FwmarkServer.cpp
PAST_VPN = 0xE0000


@case("E3", "E4", "E5")
def before_a_proxy():
    for f in (4, 6):
        for port in (500, 4500):
            got = [sent(uid, WEB[f], port, True, name=UP, permission=PAST_VPN) for uid in (ITSELF, SECOND, WECHAT)]
            ok("E3", f"IPv{f}, UDP {port}: a Wi-Fi call is routed like its app", by_proxy(f, got[0]) and by_proxy(f, got[1]) and direct(f, got[2]), got)
        got = [sent(uid, WEB[f], 123, dgram, **more) for uid in (ITSELF, PROXIED) for dgram in (True, False) for more in ({}, {"name": UP, "permission": PAST_VPN})]
        ok("E4", f"IPv{f}: NTP is proxied, also for the system", all(by_proxy(f, g) for g in got), got)
        got = app(NETWORK, tcp, WEB[f], 80), app(NETWORK, udp, WEB[f]), app(10090, tcp, WEB[f], 80), app(1029, tcp, WEB[f])
        ok("E5", f"IPv{f}: the connectivity check and the login page are direct", all(direct(f, g) for g in got), got)
    heard()
    query(NETWORK, "web.example", net=UP)
    asked = heard()
    ok("E5", "their names are resolved by the network", any(f"dns {NETS[UP]['gw'][4]} udp web.example 1" in l for l in asked), asked)


def tunnel(owner, mark, bare=False):
    """Packets sent by the radio into an IPsec tunnel, see XfrmController.cpp
    and IpSecService.java. With UDP encapsulation, they are sent from the port
    of the IKE socket."""
    out = {}
    for f, inside, far in ((4, "10.99.0.1/32", "10.99.0.2"), (6, "fd99::1/128", "fd99::2")):
        ends, mine = f"src {me(f)} dst {WEB[f]}", inside.split("/")[0]
        s = socket.socket(AF[f], socket.SOCK_DGRAM)
        s.bind((me(f), 0))
        s.settimeout(3)
        chosen(s, UP, PAST_VPN)
        os.fchown(s.fileno(), owner, -1)
        encap = "" if bare else f"encap espinudp {s.getsockname()[1]} 4500 {'0.0.0.0' if f == 4 else '::'}"
        s.sendto(b"xxxxx", (WEB[f], 4500))
        keys = s.recv(99).decode()
        sh(f"ip2 -n phone addr add {inside} dev lo; ip2 -{f} -n phone rule add pref 8000 to {far} lookup {NETS[UP]['table']};"
           f"ip2 -n phone xfrm state add {ends} proto esp spi 0x99 mode tunnel aead 'rfc4106(gcm(aes))' 0x{'11' * 20} 128 {encap} output-mark {mark:#x};"
           f"ip2 -n phone xfrm policy add src {mine} dst {far} dir out tmpl {ends} proto esp mode tunnel")
        cap.packets()

        def says():
            i = socket.socket(AF[f], socket.SOCK_DGRAM)
            i.bind((mine, 0))
            i.sendto(b"x" * 40, (far, 9))
            return "sent"
        said = app(RADIO, says)
        try:
            answer = len(s.recv(999).decode().split(" to ")[0]) > 0
        except OSError as e:
            answer = f"{e}"
        out[f] = keys, said, answer, [p[0] for p in cap.packets(WEB[f]) if p[0] in (17, 50)]
        sh(f"ip2 -n phone xfrm policy flush; ip2 -n phone xfrm state flush; ip2 -n phone addr del {inside} dev lo; ip2 -{f} -n phone rule del pref 8000")
        s.close()
    return out


@case("E6")
def tunnels():
    chosen_ = 0x10000 | NETS[UP]["netid"] | PAST_VPN
    got = tunnel(SECOND, chosen_)
    ok("E6", "Wi-Fi calling is proxied, both IKE and ESP, and receives responses", all(by_proxy(f, g[0]) and g[2] is True and not g[3] for f, g in got.items()), got)
    got = tunnel(WECHAT, chosen_)
    ok("E6", "or direct, if the app is direct", all(direct(f, g[0]) and g[2] is True and g[3] == [17] for f, g in got.items()), got)
    got = tunnel(WECHAT, chosen_, True)
    out = [50] if UP == "wlan0" else []
    ok("E6", "ESP without UDP encapsulation is also direct with the mark", {f: g[3] for f, g in got.items()} == {4: out, 6: out}, got)
    got = tunnel(SECOND, 0, True)
    ok("E6", "ESP of other apps is not sent directly", {f: g[3] for f, g in got.items()} == {4: [], 6: []}, got)


ONE_LINK = "ff02::fb"


def everywhere(uid):
    """Traffic of an app other than connections to the internet, and the
    packets captured on the uplink."""
    gw = NETS[UP]["gw"]

    def to(address, port, broadcast=False):
        s = socket.socket(family(address), socket.SOCK_DGRAM)
        if broadcast:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, UP.encode())
        s.sendto(b"x", (address, port))
        return "sent"
    ways = {"multicast": (MDNS, lambda: to(MDNS, 5353)), "broadcast": ("255.255.255.255", lambda: to("255.255.255.255", 9999, True)), "IPv6 multicast": (ONE_LINK, lambda: to(ONE_LINK, 5353)),
            "ping": (WEB[4], lambda: ping(WEB[4])), "IPv6 ping": (WEB[6], lambda: ping(WEB[6])), "a large ping": (WEB[4], lambda: ping(WEB[4], 3000)),
            "ping in the LAN": (gw[4], lambda: ping(gw[4]))}
    if UP == "wlan0":
        ways["the address of the router"] = (ROUTER, lambda: to(ROUTER + "%" + UP, 9999))
    out = {}
    for what, (address, f) in ways.items():
        cap.packets(wait=0.1)
        app(uid, f)
        if cap.packets(address, wait=0.2):
            out[what] = True
    return set(out), set(ways)


def visits(uid, address=None):
    """Whether another device can connect to an app of this user."""
    pid, visit = listens(uid)
    got = app(0, visit)
    os.kill(pid, signal.SIGKILL)
    return got


@case("E7")
def closed_lan():
    """LAN access is only allowed for direct apps, like a VPN that cannot be
    bypassed."""
    LAN = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8"
    gw = NETS[UP]["gw"][4]
    usable()
    for uid, who in ((PROXIED, "a proxied app"), (ITSELF, "the system")):
        out, _ = everywhere(uid)
        ok("E7", f"{who} cannot access the LAN or send pings", not out, out)
    out, all_ = everywhere(WECHAT)
    ok("E7", "a direct app can", out == all_, all_ - out)
    out, _ = everywhere(NETWORK)
    ok("E7", "the network stack of the system can", out == all_, all_ - out)
    t = time.monotonic()
    got = app(PROXIED, ping, WEB[4]), app(PROXIED, ping, WEB[6])
    ok("E7", "ping fails immediately", all(g.startswith("error E") for g in got) and time.monotonic() - t < 2, got)
    ok("E7", "LAN access of a proxied app is routed by the rules", app(PROXIED, tcp, gw).startswith(f"from {gw} "), app(PROXIED, tcp, gw))
    got = visits(PROXIED)
    ok("E7", "other devices cannot connect to a proxied app", got.startswith("error"), got)
    got = visits(WECHAT), visits(2000)
    ok("E7", "but to a direct app, and to adb", got == ("echo ", "echo "), got)
    r, up = reload(CONF.replace("	domain cn {", f"	ipset lan {{ {LAN} }}\n	domain cn {{").replace("	app(com.tencent.mm@0)", "	daddr(@lan) -> direct\n	app(com.tencent.mm@0)"))
    usable()
    out, all_ = everywhere(PROXIED)
    ok("E7", "with LAN access allowed, a proxied app can access the LAN, but cannot ping other addresses", up and out == {w for w in all_ if "ping" not in w or "LAN" in w}, (out, r))
    got = app(PROXIED, tcp, gw), visits(PROXIED)
    ok("E7", "connections work in both directions", got[0].startswith(f"from {me(4)} ") and got[1] == "echo ", got)
    pid, _ = listens(PROXIED)
    enter("net")
    guest = socket.create_connection((me(4), 5555), 3)
    guest.settimeout(3)
    enter("phone")
    guest.sendall(b"echo ")
    before = guest.recv(9)
    reload(CONF)
    try:
        guest.sendall(b"echo ")
        after = guest.recv(9)
    except OSError as e:
        after = e
    ok("E7", "existing connections are closed when LAN access is blocked again", before == b"echo " and after != b"echo ", (before, after))
    guest.close()
    os.kill(pid, signal.SIGKILL)
    usable()


@case("D1", "D2", "D3", "D4")
def names():
    heard()
    bpfroute("flush")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "without a DNS query, the final rule applies", by_proxy(4, got), got)
    a = query(PROXIED, "cn.example", net=UP)
    ok("D1", "answered", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    ok("D1", "names of direct domains are resolved by the network", f"dns {NETS[UP]['gw'][4]} udp cn.example 1 from {me(4)}" in heard(), "")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "the app that sent the query connects directly", direct(4, got), got)
    got = app(SECOND, tcp, WEB[4])
    ok("D1", "other apps do not", by_proxy(4, got), got)
    ok("D2", "the TTL is 0, so netd does not cache the response", times(a) == [(1, 0)], times(a))
    b = query(SECOND, "cn.example", net=UP)
    ok("D2", "the next app receives the same response", isinstance(b, bytes) and addresses(b) == [WEB[4]] and times(b) == [(1, 0)], b)
    asked = [l for l in heard() if "cn.example" in l]
    ok("D2", "from the cache, without a query to the network", not asked, asked)
    got = app(SECOND, tcp, WEB[4])
    ok("D2", "and the record also applies to that app", direct(4, got), got)
    a = query(PROXIED, "web.example", net=UP)
    asked = heard()
    ok("D1", "names of proxied domains are resolved through the proxy", isinstance(a, bytes) and [l for l in asked if "web.example" in l] == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], asked)
    a = query(PROXIED, "cn.example", 28, UP, f=6, edns=True)
    ok("D1", "IPv6, with EDNS", isinstance(a, bytes) and addresses(a) == [WEB[6]] and (28, 0) in times(a), a)
    a = query(PROXIED, "www.cn.example", net=UP, tcp=True)
    ok("D1", "over TCP", isinstance(a, bytes) and addresses(a) == ["203.0.113.11"] and times(a) == [(1, 0)], a)
    got = app(PROXIED, tcp, "203.0.113.11")
    ok("D1", "and the record applies as well", got.startswith(f"from {me(4)} "), got)
    a = query(PROXIED, "web.example", net=UP, tcp=True)
    ok("D1", "over TCP through the proxy", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    for name in ("none.cn.example", "none.example"):
        a = query(PROXIED, name, net=UP)
        ok("D4", f"{name}: the TTL of the SOA record in a negative response is also 0", isinstance(a, bytes) and a[3] & 15 == 3 and times(a) == [(6, 0)], a)
    bpfroute("flush")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "after a flush, the domain is unknown", by_proxy(4, got), got)
    s = [query(u, "portal.example", net=UP) for u in (PROXIED, SECOND)]
    ok("D3", "a query that waits for another one is sent again and answered", all(isinstance(a, bytes) for a in s), s)


@case("D10")
def two_networks():
    """Use the resolver of a network that is not the default one, selected by
    the mark of the socket."""
    link_add(OTHER)
    link_up(OTHER)
    wait_for("the interface", lambda: f"{OTHER}: attached as" in log()[-3000:], 10)
    heard()
    for net in (OTHER, UP):
        for f in (4, 6):
            for t in (False, True):
                bpfroute("flush")
                a = query(WECHAT, "web.example", net=net, f=f, tcp=t)
                asked = [l for l in heard() if "web.example" in l]
                ok("D10", f"{net}, IPv{f}, {'TCP' if t else 'UDP'}: the resolver of the network is queried from its address", isinstance(a, bytes) and addresses(a) == [WEB[4]] and asked == [f"dns {NETS[net]['gw'][f]} {'tcp' if t else 'udp'} web.example 1 from {me(f, net)}"], (a, asked))
    ok("D10", "no query has failed", stat()["relay_failed"] == 0 and "failed to reach resolver" not in log(), stat()["relay_failed"])
    link_down(OTHER)
    usable()


@case("D9")
def link_local():
    """Link-local resolver from the router advertisement of a home network. The
    address is the same on every interface."""
    if UP != "wlan0":
        ok("D9", "Wi-Fi only # SKIP", True)
        return
    router = f"{ROUTER}%{UP}"
    bpfroute("flush")
    heard()
    a = query(PROXIED, "cn.example", net=UP, server=router)
    asked = heard()
    ok("D9", "answered", isinstance(a, bytes) and addresses(a) == [WEB[4]] and times(a) == [(1, 0)], a)
    ok("D9", "the link-local resolver is queried through its interface", any(f"dns {ROUTER}%to-{UP} udp cn.example 1" in l for l in asked), asked)
    got = app(PROXIED, tcp, WEB[4])
    ok("D9", "and the record applies to the app that sent the query", direct(4, got), got)
    got = app(SECOND, tcp, WEB[4])
    ok("D9", "not to others", by_proxy(4, got), got)
    a = query(PROXIED, "web.example", net=UP, server=router)
    asked = heard()
    ok("D9", "names of proxied domains are not sent to it", isinstance(a, bytes) and addresses(a) == [WEB[4]] and [l for l in asked if "web.example" in l] == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], (a, asked))
    a = query(PROXIED, "www.cn.example", net=UP, server=router, tcp=True)
    ok("D9", "over TCP", isinstance(a, bytes) and addresses(a) == ["203.0.113.11"] and times(a) == [(1, 0)], a)
    a = query(PROXIED, "web.example", net=UP, server=router, tcp=True)
    ok("D9", "over TCP through the proxy", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    ok("D9", "and no other queries reach the router", not [l for l in heard() if "web.example" in l and ROUTER in l], "")
    sh(f"ip2 addr flush dev {UP}; ip2 link set {UP} down")
    link_up(UP)
    time.sleep(1)
    heard()
    a = query(PROXIED, "none.cn.example", net=UP, server=router)
    ok("D9", "it works after the interface was set down and up", isinstance(a, bytes) and times(a) == [(6, 0)] and any("none.cn.example" in l for l in heard()), a)
    usable()


def private_dns(mode):
    """Change the setting like the user would. SettingsProvider responds
    immediately and writes its file later."""
    write("/run/private_dns_mode", mode + "\n")
    write("/system/bin/cmd", "#!/bin/busybox sh\n[ \"$*\" = \"settings get global private_dns_mode\" ] && [ -c /proc/self/fd/2 ] && exec busybox cat /run/private_dns_mode\n", 0o755)
    time.sleep(0.3)
    write(SETTINGS + ".new", mode)
    os.rename(SETTINGS + ".new", SETTINGS)


@case("D5")
def private():
    """Encrypted query of netd, sent by a separate thread, see
    DnsTlsTransport::validate()."""
    for port, least, most in ((853, 0.9, 2.5), (443, 0, 1)):
        t = time.time()
        got = app(1051, tcp, NETS[UP]["gw"][4], port)
        ok("D5", f"port {port}: rejected {'the second time, after a second' if least else 'immediately'}", got == "error ECONNREFUSED" and least <= time.time() - t < most, (got, time.time() - t))
    t = time.time()
    ok("D5", "other apps are only rejected by their own rules", by_proxy(4, app(PROXIED, tcp, WEB[4], 853)) and time.time() - t < 1)


@case("D7")
def portal():
    heard()
    a = query(10090, "portal.example", net=UP)
    ok("D7", "names are resolved by the network", isinstance(a, bytes) and addresses(a) == [NEAR[4]] and f"dns {NETS[UP]['gw'][4]} udp portal.example 1 from {me(4)}" in heard(), a)
    ok("D7", "the connection is direct", direct(4, app(10090, tcp, WEB[4], 80)))


@case("F1", "F2")
def refused():
    for f in (4, 6):
        cap.packets()
        t = time.time()
        got = app(10126, tcp, WEB[f])
        ok("F1", f"IPv{f}: rejected immediately", got == "error ECONNREFUSED" and time.time() - t < 2, got)
        got = app(10126, udp, WEB[f], 443, 5, True)
        ok("F2", f"IPv{f}: connected UDP socket, receives an error", got == "error ECONNREFUSED", got)
        got = app(10126, udp, WEB[f], 443, 5, False, 1)
        ok("F2", f"IPv{f}: unconnected UDP socket, no error", got == "error timeout", got)
        got = app(10126, udp, WEB[f], 443, 4000, True)
        ok("F2", f"IPv{f}: fragmented, rejected", got == "error ECONNREFUSED", got)
        ok("F1", f"IPv{f}: no packets on the uplink", not cap.packets(WEB[f]))


def reachable(yes):
    """Whether the network delivers packets to the server. Otherwise they are
    dropped without an error, as if the host had been switched off."""
    for f, bits in ((4, 32), (6, 128)):
        # only used without the address, because the local table comes first
        sh(f"ip2 -n net -{f} route replace blackhole {SERVER[f]}/{bits}")
        sh(f"ip2 -n net addr {'replace' if yes else 'del'} {SERVER[f]}/{bits} dev lo")


def connecting(address, timeout):
    """Return how long it takes to connect, and to receive a response."""
    began = time.time()
    s = socket.create_connection((address, 443), timeout)
    connected = time.time() - began
    s.sendall(b"echo ")
    return f"{connected:.3f} {time.time() - began:.3f} {s.recv(5).decode()}"


class Attempt(threading.Thread):
    """A connection attempt by an app in the background."""

    def __init__(self, address, timeout, uid=PROXIED):
        super().__init__()
        self.args = uid, connecting, address, timeout
        self.start()

    def run(self):
        self.got = app(*self.args)

    def result(self):
        self.join()
        return self.got

    def seconds(self):
        got = self.result()
        return -1 if got.startswith("error") else float(got.split()[0])


@case("F3")
def client_dies():
    held = Held(PROXIED, WEB[4])
    cap.packets()
    os.kill(pids("oem_2990")[0], signal.SIGKILL)
    got = app(PROXIED, udp, WEB[4], 443, 5, True, 0.5)
    ok("F3", "proxied traffic fails without the client", got.startswith("error") and not held.alive(), got)
    one = Attempt(WEB[4], 20)
    ok("F3", "a new connection is established after the client has restarted", one.seconds() > 0, one.got)
    ok("F3", "direct connections are not affected", direct(4, app(WECHAT, tcp, WEB[4])))
    ok("F3", "no direct packets of proxied apps", not cap.packets(WEB[6]))
    ok("F3", "the client is restarted", usable())


@case("F4", "D8")
def daemon_dies():
    stays = Held(WECHAT, WEB[4])
    os.kill(service(), signal.SIGSTOP)
    os.kill(pids("daemon")[0], signal.SIGKILL)
    wait_for("the client to exit", lambda: not pids("oem_2990"), 5)
    cap.packets()
    heard()
    ok("F4", "direct connections are not closed", stays.alive() and direct(4, app(WECHAT, tcp, WEB[4])))
    cap.packets()
    got = app(PROXIED, tcp, WEB[4], 443, 5, 1)
    ok("F4", "proxied connections fail, without direct packets", got.startswith("error") and not cap.packets(WEB[4]), got)
    ok("F4", "rejected connections are still rejected", app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    a = query(PROXIED, "www.cn.example", net=UP)
    ok("D8", "no response, and no other resolver is queried", not isinstance(a, bytes) and not [l for l in heard() if "www.cn" in l], a)
    os.kill(service(), signal.SIGCONT)
    ok("F4", "the daemon is restarted", usable())
    ok("F4", "without closing direct connections", stays.alive())


def service():
    """PID of the service process, or None."""
    return (pids("service") + [0])[0]


def parts():
    return [service()] + [(pids(n) + [0])[0] for n in ("daemon", "oem_2990")]


def killed(*which, sig=signal.SIGKILL):
    for pid in which:
        os.kill(pid, sig)


def by_whom(pid, name="bpfroute"):
    """Whether the log names this process as the one that killed it."""
    with open("/proc/self/comm") as f:
        me = f.read().strip()
    return wait_for("the process that killed it", lambda: f"process {pid} ({name}) ended by SIGKILL of process {os.getpid()} ({me}), user 0, a child of " in log(), 15)


@case("K1")
def service_killed():
    usable()
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    before = parts()
    for again in ("", " again", " a third time"):
        old = service()
        killed(old)
        ok("K1", "the service process is restarted" + again, wait_for("the service", lambda: service() not in (0, old), 12), parts())
        ok("K1", "the log continues and names the process that killed it" + again, by_whom(old) and f"continuing as process {service()}" in log(), log()[-1500:])
        ok("K1", "the daemon and the client are not affected" + again, parts()[1:] == before[1:], (before, parts()))
    with open(f"/proc/{service()}/stat") as f:
        init = f.read().split()[3]
    ok("K1", "init, which kills the remaining process group, is not reported", f" of process {init} (" not in log(), log()[-1500:])
    ok("K1", "existing connections are not closed", stays.alive() and proxied.alive())
    ok("K1", "new connections work", direct(4, app(WECHAT, tcp, WEB[4])) and by_proxy(4, app(PROXIED, tcp, WEB[4])))
    r = bpfroute("start")
    ok("K1", "only one instance can run", r[0] and "already running" in r[1] and len(pids("service")) == 1, (r, pids("service")))
    ok("K1", "output of child processes is still logged", reload(CONF)[1], log()[-1500:])


@case("K2")
def each_killed():
    """If K1 was run before, the service has already been restarted once."""
    usable()
    stays = Held(WECHAT, WEB[4])
    old = parts()
    cap.packets()
    killed(old[1])
    got = app(PROXIED, tcp, WEB[4], 443, 5, 0.5)
    ok("K2", "no direct packets while the daemon is not running", (not got or got.startswith("error") or by_proxy(4, got)) and not cap.packets(WEB[4]), got)
    ok("K2", "the daemon is restarted", usable(), parts())
    ok("K2", "the service process is not affected", service() == old[0], (old, parts()))
    ok("K2", "the log names the process that killed it", by_whom(old[1]), log()[-1500:])
    old = parts()
    killed(old[2])
    ok("K2", "the client is restarted", wait_for("the client", lambda: parts()[2] not in (0, old[2])) and usable())
    ok("K2", "and the process that killed it is logged", by_whom(old[2], "shadowsocks"), log()[-1500:])
    ok("K2", "direct connections are not closed", stays.alive())

@case("K3")
def all_killed():
    """All processes are stopped first, so that none of them can react."""
    usable()
    stays = Held(WECHAT, WEB[4])
    for again in ("", " again"):
        old = parts()
        cap.packets()
        killed(*old, sig=signal.SIGSTOP)
        killed(*old)
        got = [app(PROXIED, tcp, WEB[f], 443, 5, 0.3) for f in (4, 6)]
        there = parts()
        ok("K3", "no direct packets until all processes are running" + again, all(not g or g.startswith(("error", f"from {WEB[f]} to {WEB[f]} ")) for f, g in zip((4, 6), got)) and not cap.packets(WEB[4], WEB[6]), got)
        ok("K3", "all processes are restarted" + again, wait_for("all", lambda: 0 not in parts() and not set(parts()) & set(old)) and usable(), (there, parts(), log()[-1500:]))
        ok("K3", "the log names the process that killed them" + again, all(by_whom(p) for p in old[:2]) and "rejecting new" not in log().rsplit("killed by another program", 1)[1], log()[-1500:])
    ok("K3", "direct connections are not closed", stays.alive())


@case("K4")
def without_init():
    """First installation, or KernelSU does not add the service to init."""
    bpfroute("stop")
    os.rename(PROPERTIES, PROPERTIES + "-")
    r = bpfroute("start")
    ok("K4", "does not start if init does not know the service, and reports it", r[0] and "init does not know the service" in r[1] and not left(), (r, left()))
    os.rename(PROPERTIES + "-", PROPERTIES)
    write("/run/init-busy", "")
    r, _ = start()
    os.unlink("/run/init-busy")
    ok("K4", "starts when init is ready, even after a delay", r[0] == 0 and usable(), r)


@case("K14")
def stopped_meanwhile():
    def both(after, first="start"):
        """Output of app start, and its duration after app stop was run."""
        bpfroute("stop")
        p = subprocess.Popen([BPFROUTE, "app", first], stdout=subprocess.PIPE, text=True)
        time.sleep(after)
        r = asked("stop")
        began = time.monotonic()
        said = p.communicate(timeout=40)[0]
        return r, p.returncode, said, time.monotonic() - began
    write("/run/init-busy", "")
    r, code, said, took = both(1)
    os.unlink("/run/init-busy")
    ok("K14", "if init has not started it yet, the command returns immediately with the reason", r == (0, []) and code and '"code":"stopped"' in said and took < 2, (r, code, said, took))
    time.sleep(12)
    ok("K14", "and it does not start later", not left() and state()["run"] == "off", (left(), log()[-800:]))
    got = []
    for i in range(12):
        r, code, said, took = both(0.1 + i * 0.15)
        time.sleep(1.5)
        got.append((i, r[0], code, said, round(took, 1), left(), state()["run"]))
    ok("K14", "stop takes effect at any point of the startup", all(g[1] == 0 and (g[2] == 0 or '"code":"stopped"' in g[3]) and g[4] < 3 and not g[5] and g[6] == "off" for g in got), got)
    time.sleep(4)
    ok("K14", "and nothing is restarted", not left() and parts() == [0, 0, 0], (left(), parts()))
    text = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", text.replace("final -> vps", "final -> nowhere"))
    r = asked("start")
    ok("K14", "a failed command does not change the requested state", r[0] and open(HOME + "/wanted").read() == "off\n", r)
    write(HOME + "/bpfroute.conf", text)
    start()
    usable()


@case("K5")
def stopped_after():
    for what, how in (("the service", lambda old: killed(old[0])), ("all processes", lambda old: (killed(*old, sig=signal.SIGSTOP), killed(*old)))):
        for wait in (0, 0.3, 3):
            usable()
            how(parts())
            time.sleep(wait)
            r = bpfroute("stop")
            time.sleep(3)
            ok("K5", f"stop works {wait} s after {what} was killed, and nothing is restarted", r[0] == 0 and not left(), (r, left(), log()[-1500:]))
            ok("K5", "all traffic is direct", direct(4, app(PROXIED, tcp, WEB[4])))
            start()
    usable()


@case("K7")
def asked_to_end():
    """SIGTERM sent by another program."""
    usable()
    stays, proxied, old = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), parts()
    killed(old[0], sig=signal.SIGTERM)
    ok("K7", "the service process is restarted", wait_for("the service", lambda: service() not in (0, old[0]), 12), parts())
    ok("K7", "programs and rules are not removed", parts()[1:] == old[1:] and stays.alive() and proxied.alive(), (old, parts()))


def choose(tags, wait=0):
    """Set the language of the app as LocaleManagerShellCommand.java prints it.
    None: cmd does not exist."""
    if tags is None:
        return os.unlink("/system/bin/cmd")
    write("/system/bin/cmd", f"""#!/bin/busybox sh
[ "$*" = "locale get-app-locales io.github.aliothlab.approuting --user 0" ] && [ -p /proc/self/fd/1 ] || exit 1
sleep {wait}
echo "Locales for $3 for user $5 are [{tags}]"
""", 0o755)


def broken(f):
    """Call f while the configuration is invalid."""
    was = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", was + "nonsense\n")
    try:
        return f()
    finally:
        write(HOME + "/bpfroute.conf", was)


LIVE, STAGED, TRASH = MODULE, "/data/adb/modules_update/bpfroute", "/data/adb/ksu/hot_install_trash"
PACKED, INSTALLER = "/test/module.zip", "/test/installer.sh"


def packed(name, sums=True, **files):
    """Create a module package with some files replaced. sums: also update the
    checksums."""
    path = f"/run/{name}.zip"
    with zipfile.ZipFile(PACKED) as old, zipfile.ZipFile(path, "w") as new:
        texts = {n: old.read(n) for n in old.namelist() if not n.endswith("/")}
        texts.update({n.replace("bin_", "bin/"): v for n, v in files.items()})
        if sums:
            listed = [l.split("  ")[1] for l in texts["sha256sums"].decode().splitlines()]
            texts["sha256sums"] = "".join(f"{hashlib.sha256(texts[n]).hexdigest()}  {n}\n" for n in listed).encode()
        for n, v in texts.items():
            new.writestr(n, v)
    return path


def ksud_install(path=PACKED, ksud=32767, kernel=32767, abi="arm64-v8a", **env):
    """Emulates ksud module install, see module.rs and hot_install.rs of
    KernelSU 3.3.2, and uses its installer.sh. Returns whether it succeeded,
    the output of the module, and whether it was activated without a reboot."""
    write("/run/bb/getprop", f'#!/bin/busybox sh\n[ "$1" = ro.product.cpu.abi ] && echo {abi}\nexit 0\n', 0o755)
    shutil.rmtree(STAGED, ignore_errors=True)
    os.makedirs(STAGED)
    with zipfile.ZipFile(path) as z:
        z.extractall(STAGED)
    env = {**os.environ, "BOOTMODE": "true", "ASH_STANDALONE": "1", "KSU": "true", "KSU_KERNEL_VER_CODE": str(kernel), "KSU_VER_CODE": str(ksud), "KSU_MODULE": "bpfroute",
           "OUTFD": "1", "ZIPFILE": path, "PATH": "/run/bb:" + os.environ["PATH"], **env}
    p = subprocess.run(["busybox", "sh", "-c", open(INSTALLER).read() + "\ninstall_module\nexit 0\n"], capture_output=True, text=True, env=env, cwd="/")
    said = [json.loads(l)["code"] for l in p.stdout.splitlines() if l.startswith("{")]
    if p.returncode:
        return False, said, None
    marker = STAGED + "/.ksu_hot_install"
    if not os.path.exists(marker):
        os.makedirs(LIVE, exist_ok=True)
        shutil.copy(STAGED + "/module.prop", LIVE)
        write(LIVE + "/update", "")
        return True, said, False
    script = open(marker).read().strip()
    os.unlink(marker)
    os.makedirs(TRASH, exist_ok=True)
    if os.path.exists(LIVE):
        os.rename(LIVE, f"{TRASH}/bpfroute.{time.time_ns()}")
    os.rename(STAGED, LIVE)
    subprocess.run(["busybox", "sh", f"{LIVE}/{script}"], timeout=30, env=env)
    return True, said, True


def restarted():
    """The steps of KernelSU during boot that concern this module."""
    if os.path.exists(STAGED):
        shutil.rmtree(LIVE, ignore_errors=True)
        os.rename(STAGED, LIVE)
    shutil.rmtree(TRASH, ignore_errors=True)
    # the boot ID changes with every boot
    if os.path.exists(HOME + "/run/unknown"):
        write(HOME + "/run/unknown", "of the start before\n")
    return subprocess.run(["busybox", "sh", LIVE + "/service.sh"], capture_output=True, text=True)


def pins():
    return {os.path.join(d, n) for d, _, names in os.walk("/sys/fs/bpf") for n in names}


def tree(path):
    return {os.path.join(d, n): open(os.path.join(d, n), "rb").read() for d, _, names in os.walk(path) for n in names}


@case("K8")
def installed_by():
    """An installation that must be rejected without any changes."""
    usable()
    stays, proxied, old, files, pinned = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), parts(), tree(LIVE), pins()
    dies = lambda *words: b'#!/bin/busybox sh\ncase "$1" in ' + "|".join(words).encode() + b") exit 1;; esac\n"
    no_kernel, no_conf = packed("kernel", bin_bpfroute=dies("try")), packed("config", bin_bpfroute=dies("check"))
    broken_zip = packed("corrupt", bin_resolve=b"\0" * 4096, sums=False)
    for what, want, how in (("KernelSU is too old", "kernelsu", {"ksud": 32766}), ("the kernel part of KernelSU is too old", "kernelsu", {"kernel": 32766}),
                            ("KernelSU was loaded after boot", "late-load", {"KSU_LATE_LOAD": "1"}), ("unsupported architecture", "arch", {"abi": "x86_64"}),
                            ("a corrupt file", "corrupt", {"path": broken_zip}), ("the kernel does not accept the programs", "kernel", {"path": no_kernel}),
                            ("the new version does not accept the configuration", "config", {"path": no_conf})):
        r = ksud_install(**how)
        ok("K8", f"{what}: rejected with the correct code", r == (False, [want], None), r)
        ok("K8", f"{what}: nothing has changed", tree(LIVE) == files and parts() == old and stays.alive() and proxied.alive() and not os.path.exists(STAGED), (old, parts()))
    r = bpfroute("try")
    ok("K8", "no programs remain from the load test", r[0] == 0 and pins() == pinned, (r, pins()))
    r = broken(ksud_install)
    ok("K8", "a configuration that was already invalid does not prevent the installation", r == (True, [], True), r)
    # description until the first start
    for tags, want in (("zh-CN", "在内核中按应用、域名和地址分流"), ("en-US", "Routes by app, domain, and address in the kernel")):
        choose(tags)
        r = ksud_install()
        ok("K8", f"the description uses the language of the app: {tags}", r[0] and f"description={want}\n" in open(LIVE + "/module.prop").read(), r)
    choose(None)
    usable()
    old = parts()
    r = ksud_install(packed("init", **{"initrc/bpfroute.rc": open(LIVE + "/initrc/bpfroute.rc", "rb").read() + b"    oneshot\n"}))
    ok("K8", "a changed service definition requires a reboot", r == (True, [], False) and parts() == old and state()["module"] == "restart" and state()["run"] == "on", (r, state()))
    shutil.rmtree(STAGED)
    os.unlink(LIVE + "/update")
    r = ksud_install(packed("comment", **{"initrc/bpfroute.rc": b"# a comment\n" + open(LIVE + "/initrc/bpfroute.rc", "rb").read()}))
    ok("K8", "a changed comment in the service definition does not require a reboot", r == (True, [], True), r)


@case("K16")
def first_module():
    """First installation by the app. All settings can be made before the
    reboot."""
    clean()
    app_there()
    shutil.rmtree(LIVE)
    shutil.rmtree(HOME + "/run")
    r = ksud_install()
    s = state()
    ok("K16", "installed, requires a reboot", r == (True, [], True) and (s["module"], s["run"]) == ("restart", "down"), (r, s))
    r = asked("server", "set", input=server_is()), routes("direct com.tencent.mm@0", "lan com.example.app@0"), asked("options", "set", input=lines_of(f"proxy-dns {OWN[4]}"))
    ok("K16", "the server, apps and options can already be configured", r == ((0, []),) * 3, r)
    r = asked("start")
    ok("K16", "start is rejected, as init would not monitor the service", code(r) == "down" and not left() and state()["module"] == "restart", (r, left()))
    r = ksud_install()
    ok("K16", "a second installation before the reboot changes nothing", r == (True, [], True) and state()["module"] == "restart" and not left(), (r, state()))
    new_log()
    r = restarted()
    ok("K16", "it starts after the reboot", r.returncode == 0 and usable() and (state()["module"], state()["run"]) == ("ok", "on"), (r, state()))
    ok("K16", "with the configured settings", direct(4, app(WECHAT, tcp, WEB[4])) and asked("routes")[1][0]["lan"] == ["com.example.app@0"] and asked("options")[1][0]["proxy-dns"] == OWN[4])
    for mark, want in (("disable", "disabled"), ("remove", "removed")):
        write(f"{LIVE}/{mark}", "")
        s = state()
        os.unlink(f"{LIVE}/{mark}")
        ok("K16", f"when disabled or removed in KernelSU, it reports this and keeps running: {want}", (s["module"], s["run"]) == (want, "on"), s)
    # incomplete update after a power failure
    good = open(LIVE + "/bin/resolve", "rb").read()
    write(LIVE + "/bin/resolve", "")
    r = restarted()
    ok("K16", "a corrupt file is detected during boot", state()["module"] == "corrupt", (r, state()))
    r = ksud_install()
    ok("K16", "a new installation repairs it", r == (True, [], True) and open(LIVE + "/bin/resolve", "rb").read() == good and wait_for("ok", lambda: state()["module"] == "ok") and usable(), (r, state()))
    r = restarted()
    ok("K16", "permanently", state()["module"] == "ok", (r, state()))
    clean(CONF)
    start()


def count_failed(n):
    """Increase a counter by writing to the map, see bpf(2)."""
    number = {"x86_64": 321, "aarch64": 280}[os.uname().machine]
    path = ctypes.create_string_buffer(b"/sys/fs/bpf/bpfroute/relay_stats")
    fd = libc.syscall(number, 7, struct.pack("QII", ctypes.addressof(path), 0, 0), 16)
    key, value = ctypes.c_uint32(3), ctypes.c_uint64(n)
    if fd < 0 or libc.syscall(number, 2, struct.pack("I4xQQQ", fd, ctypes.addressof(key), ctypes.addressof(value), 0), 32):
        raise OSError(ctypes.get_errno(), "bpf")
    os.close(fd)


@case("K9")
def updated():
    """Emulates an update by ksud, see hot_install.rs."""
    usable()
    count_failed(528)
    stays, old, was = Held(WECHAT, WEB[4]), parts(), log()
    ok("K9", "a counter is not 0", stat()["relay_failed"] == 528, stat())
    cap.packets()
    got, over = [], threading.Event()

    def goes_on():
        while not over.is_set():
            got.append(app(PROXIED, tcp, WEB[4], 443, 5, 2))
    asking = threading.Thread(target=goes_on)
    asking.start()
    p = ksud_install()
    ok("K9", "all processes use the new version", p == (True, [], True) and wait_for("the new version", lambda: 0 not in parts() and not set(parts()) & set(old)) and
       all(os.readlink(f"/proc/{pid}/exe").startswith(MODULE) for pid in parts()), (p, old, parts(), log()[-1500:]))
    ok("K9", "and work", usable())
    over.set()
    asking.join()
    ok("K9", "no direct packets during the update", not cap.packets(WEB[4]) and any(by_proxy(4, g) for g in got), got)
    ok("K9", "direct connections are not closed", stays.alive())
    ok("K9", "the counters are reset, and their previous values are logged", stat()["relay_failed"] == 0 and re.search(r"counters of the previous version: .*relay_failed 528", log()[len(was):]), (stat(), log()[len(was):]))
    ok("K9", "the log continues, and the update is not reported as a killed process", log().startswith(was) and "updated, replacing the daemon" in log()[len(was):] and not [l for l in log()[len(was):].splitlines() if "ended by" in l], log()[len(was):])


def ctl(what):
    """Send a request to init like setprop, but not from bpfroute."""
    s = socket.socket(socket.AF_UNIX)
    s.connect(PROPERTIES)
    s.sendall(struct.pack("<I32s92s", 1, what.encode(), b"bpfroute"))
    s.recv(1)
    s.close()


@case("K10")
def given_up():
    """Cases in which init stops restarting the service: the executable is
    missing, see Start() in service.cpp, or ctl.stop was used."""
    usable()
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    old, there = parts(), MODULE + "/bin/bpfroute"
    os.rename(there, there + "-")
    killed(old[0])
    time.sleep(2.5)
    ok("K10", "init does not restart the service if the executable is missing", not service())
    os.rename(there + "-", there)
    ok("K10", "the daemon asks init to start it", wait_for("the service", service, 10) and "process is missing" in log(), log()[-1500:])
    was = service()
    ctl("ctl.stop")
    ok("K10", "also if another program has stopped the service", wait_for("the service", lambda: service() not in (0, was), 10), log()[-1500:])
    ok("K10", "nothing else has changed in the meantime", parts()[1:] == old[1:] and stays.alive() and proxied.alive(), (old, parts()))
    bpfroute("stop")
    time.sleep(5)
    ok("K10", "a service stopped by the user is not restarted", not left(), left())
    start()


@case("K11")
def from_a_shell():
    """Run a command like the app: in a root shell that exits afterwards."""
    def does(command):
        return subprocess.run(["busybox", "sh", "-c", f"{BPFROUTE} {command} </dev/null"], capture_output=True, text=True)
    usable()
    ok("K11", "KernelSU shows no page and no button, only the app does", not os.path.exists(MODULE + "/webroot") and not os.path.exists(MODULE + "/action.sh"))
    old, stays = parts(), Held(PROXIED, WEB[4])
    said = does("app state")
    ok("K11", "reading the state changes nothing", said.returncode == 0 and [json.loads(l)["t"] for l in said.stdout.splitlines()] == ["state", "troubles"] and json.loads(said.stdout.splitlines()[0])["run"] == "on" and parts() == old and stays.alive(), said)
    r = does("app stop")
    ok("K11", "stopped by a single command", r.returncode == 0 and not left() and state()["run"] == "off", (r, left()))
    r = does("app start")
    ok("K11", "started, and keeps running after the shell has exited", r.returncode == 0 and state()["run"] == "on" and usable(), r)
    r = broken(lambda: does("check"))
    ok("K11", "errors in the configuration are displayed", r.returncode and "nonsense" in r.stderr, r)


@case("K12")
def told_by():
    """Who stopped and started the service, according to the log."""
    bpfroute("stop")
    for name in ("", ".old"):
        if os.path.exists(HOME + "/run/bpfroute.log" + name):
            os.unlink(HOME + "/run/bpfroute.log" + name)
    # an app whose root shell runs the script of the module
    r, w = os.pipe()
    boss = os.fork()
    if not boss:
        script = f"{BPFROUTE} start; sleep 1; {BPFROUTE} stop; true"
        os.execvp("busybox", ["busybox", "sh", "-c", script])
    os.waitpid(boss, 0)
    lines = log().splitlines()
    for what in ("start", "stop"):
        ok("K12", f"{what}: process, command and user are logged", [l for l in lines if re.search(rf"service: command {what}, process \d+ of busybox {boss} \(user 0\), of \S+ {os.getpid()} \(user 0\)", l)], lines)
    ok("K12", "other parts of the command line are not logged", not [l for l in lines if "sleep" in l])
    ok("K12", "the end of the shutdown is the last line", lines[-1].endswith("service: stopped, all apps connect directly"), lines[-3:])
    start()
    r = bpfroute("log")[1]
    ok("K12", "previous messages remain after the next start", "command stop" in r and "command start" in r.split("command stop")[1], r[:1500])


@case("K13", "K15")
def shown():
    """State of the module as shown by the KernelSU app, see module-config.md.
    """
    ksud, said = "/data/adb/ksud", "/run/shown"
    write(ksud, f'#!/bin/busybox sh\n[ "$KSU_MODULE $1 $2 $3 $4 $5" = "bpfroute module config set --temp override.description" ] && echo "$6" >> {said}\n', 0o755)

    def says():
        with open(said) as f:
            return f.read().splitlines()
    english = ["Starting…", "Running · Routes by app, domain, and address in the kernel", "Stopped · All apps connect directly", "Proxied apps can’t access the network"]
    chinese = ["正在启动…", "运行中 · 在内核中按应用、域名和地址分流", "已停止 · 所有应用直连", "走代理的应用暂时无法联网"]
    start_mark, on, off, held = english
    bpfroute("stop")
    ok("K13", "stopped", says()[-1] == off, says())
    os.unlink(said)
    start()
    ok("K13", "starting, then running", wait_for("it", lambda: says() == [start_mark, on], 5), says())
    killed(parts()[1])
    ok("K13", "updated while the daemon is not running", wait_for("it", lambda: says()[2:] == [start_mark, on], 15), says())
    choose("zh-CN")
    start_mark, on, off, held = chinese
    follow = subprocess.Popen([BPFROUTE, "app", "state", "--follow"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    follow.stdout.readline()
    follow.stdin.close()
    ok("K15", "the language selected in the app is used after it is closed", follow.wait(10) == 0 and says()[-1] == on, says())
    n = len(says())
    ok("K15", "nothing is written if it has not changed", asked("language")[1] == [{"t": "language", "tag": "zh-CN"}] and len(says()) == n, says())
    got = managed()
    r = asked("hold")
    ok("K13", "hold", got and r[0] == 0 and wait_for("it", lambda: says()[-1] == held, 5), (got, r, says(), log()[-1500:]))
    asked("start")
    ok("K13", "running again", wait_for("it", lambda: says()[-1] == on, 5), says())
    asked("stop")
    ok("K13", "stopped", says()[-1] == off, says())
    for tags, want in (("en-US,zh-CN", "en"), ("zh-Hans-SG", "zh-CN"), ("zh-TW", "en"), ("zh-Hant-HK", "en"), ("zh", "zh-CN"), ("", "en"), ("de", "en")):
        choose(tags)
        got = asked("language")[1]
        ok("K15", f"[{tags}] is {want}", got == [{"t": "language", "tag": want}] and says()[-1] == (chinese if want == "zh-CN" else english)[2], (got, says()[-1]))
    choose("zh-CN", wait=20)
    began = time.monotonic()
    got = asked("language")[1]
    ok("K15", "does not wait for a system that does not respond", got == [{"t": "language", "tag": "en"}] and time.monotonic() - began < 8, (got, time.monotonic() - began))
    choose(None)
    os.unlink(ksud)
    clean(CONF)
    start()


@case("F5")
def netd_dies():
    cap.packets()
    rules()
    default(UP)
    got = app(PROXIED, tcp, WEB[4], 443, 5, 15)
    ok("F5", "the policy routing rule is restored", by_proxy(4, got), got)
    rule = [sh(f"ip2 -{f} rule show pref 9000", check=False).stdout for f in (4, 6)]
    ok("F5", "for IPv4 and IPv6, only matching its bit", all("fwmark 0x200000/0x200000 lookup 990" in r for r in rule), rule)
    ok("F5", "no direct packets", not cap.packets(WEB[4]))


@case("F6", "F7")
def another_network():
    stays = Held(WECHAT, WEB[4])
    link_add(OTHER)
    link_up(OTHER)
    other = Capture(OTHER)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    got = app(WECHAT, tcp, WEB[4])
    ok("F6", "direct on the new network", direct(4, got, name=OTHER), got)
    ok("F6", "the proxy works on the new network", usable())
    ok("F6", "only packets of the proxy are sent", not [p for p in other.packets(WEB[6], NEAR[4])])
    a = query(PROXIED, "www.cn.example", net=OTHER)
    ok("F6", "names are resolved by its resolver", isinstance(a, bytes) and any(f"dns {NETS[OTHER]['gw'][4]} udp www.cn.example" in l for l in heard()), a)
    ok("F6", "connections on the previous network remain while it exists", stays.alive())
    held = [Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])]
    ok("F6", "direct and proxied connections work on the new network", all(h.alive() for h in held))
    link_down(OTHER)
    ended = [sockets(me(f, OTHER), destroy=True) for f in (4, 6)]
    ok("F6", "apps receive an error immediately when it is removed", sum(ended) >= 3 and not any(h.alive() for h in held), ended)
    ok("F6", "and the client has no connections left on it", wait_for("the end of the connection", lambda: not sockets(WEB[4]), 5), sockets(WEB[4]))
    default(UP)
    open("/run/default", "w").write(UP)
    ok("F6", "and on the first network again", usable() and wait_for("removed", lambda: f"{OTHER}: removed" in log(), 5))
    # init delays the restart of a service that ran for less than 10 s
    time.sleep(10)
    os.kill(service(), signal.SIGSTOP)
    os.kill(pids("daemon")[0], signal.SIGKILL)
    link_add(OTHER)
    link_up(OTHER)
    default(OTHER)
    gap, near = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    ok("F7", "without the daemon, traffic on the new network is not routed", gap.alive())
    os.kill(service(), signal.SIGCONT)
    ok("F7", "connections established there are closed when it is running again", wait_for("the end of the connection", lambda: not gap.alive(), 20), log()[-1500:])
    ok("F7", "unless they are direct", near.alive())
    link_down(OTHER)
    default(UP)
    usable()


@case("F8")
def no_network():
    default(None)
    got = [app(u, tcp, WEB[f]) for u in (PROXIED, WECHAT) for f in (4, 6)]
    ok("F8", "without a network, connections fail immediately", got == ["error ENETUNREACH"] * 4, got)
    default(UP)


def went(cap, *to):
    """Whether any packet was sent to one of these addresses."""
    return bool(cap.packets(*to))


@case("F13")
def without_ipv6():
    app(PROXIED, tcp, WEB[4])
    ok("F13", "the server is reached over IPv6 if available", went(cap, SERVER[6]) and not went(cap, SERVER[4]))
    link_add(OTHER)
    link_up(OTHER, ipv6=False)
    other = Capture(OTHER)
    # netd checks connectivity first
    time.sleep(3)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    ok("F13", "over IPv4 otherwise", usable() and went(other, SERVER[4]), log()[-1500:])
    got = app(PROXIED, tcp, WEB[6])
    ok("F13", "apps receive an error immediately if the phone has no IPv6", got == "error ENETUNREACH", got)
    got = app(PROXIED, udp, WEB[4])
    ok("F13", "also with UDP", by_proxy(4, got), got)
    default(UP)
    open("/run/default", "w").write(UP)
    link_down(OTHER)
    ok("F13", "and over IPv6 again", usable())


@case("F14")
def server_moves():
    def news(*to):
        said = len(log())
        default(UP)
        return wait_for("the new address", lambda: any("changed to " + a in log()[said:] for a in to), 20)
    held = Held(PROXIED, WEB[4])
    open("/run/moved", "w").close()
    ok("F14", "the new address is resolved", news(*MOVED.values()), log()[-1500:])
    cap.packets()
    got = [app(PROXIED, f, WEB[4]) for f in (tcp, udp)]
    ok("F14", "new connections use it", all(by_proxy(4, g) for g in got) and went(cap, *MOVED.values()), got)
    ok("F14", "existing connections remain while the old address responds", held.alive())
    os.unlink("/run/moved")
    ok("F14", "and the previous address again", news(*SERVER.values()) and usable())


@case("F15")
def server_away():
    direct_one = Held(WECHAT, WEB[4])
    server.kill()
    server.wait()
    cap.packets()
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 4) for f in (4, 6)] + [app(PROXIED, udp, WEB[4], 443, 5, False, 2)]
    ok("F15", "proxied connections fail", not any(g.startswith("from ") for g in got), got)
    ok("F15", "and are never sent directly", not went(cap, *WEB.values()))
    ok("F15", "direct connections work", direct_one.alive() and direct(4, app(WECHAT, tcp, WEB[4])))
    serve()
    began = time.time()
    ok("F15", "the proxy works again without intervention when the server is available", usable() and time.time() - began < 10, time.time() - began)
    got = app(PROXIED, udp, WEB[4])
    ok("F15", "UDP too", by_proxy(4, got), got)


@case("F18", "F20")
def server_vanishes():
    held = [Held(PROXIED, WEB[f]) for f in (4, 6)]
    cap.packets()
    reachable(False)
    got = [Attempt(WEB[f], 5) for f in (4, 6)]
    ok("F18", "connections of apps are not established", [a.result() for a in got] == ["error timeout"] * 2, [a.got for a in got])
    ok("F18", "no direct packets", not cap.packets(*WEB.values()))
    short, long = Attempt(WEB[4], 60), Attempt(WEB[6], 60)
    time.sleep(2)
    reachable(True)
    ok("F18", "a connection attempt succeeds with the next SYN when the server is available again", 2 < short.seconds() < 4 and 2 < long.seconds() < 4, (short.got, long.got))
    reachable(False)
    long = [Attempt(WEB[f], 60) for f in (4, 6)]
    for h in held:
        h.s.sendall(b"echo ")
    time.sleep(20)
    reachable(True)
    took = [a.seconds() for a in long]
    ok("F18", "also after the client has given up its own attempt", all(20 < t < 37 for t in took), took)
    ok("F20", "established connections survive the interruptions, and no data is lost", all(h.s.recv(5) == b"echo " and h.alive() for h in held))


@case("F23")
def server_gone():
    busy, idle, straight = Held(PROXIED, WEB[4]), Held(PROXIED, WEB[6]), Held(WECHAT, WEB[4])
    reachable(False)
    began = time.time()
    busy.s.sendall(b"echo ")
    busy.s.settimeout(150)
    try:
        got = busy.s.recv(5)
    except OSError as e:
        got = errno.errorcode.get(e.errno, "timeout")
    took = time.time() - began
    ok("F23", "a connection with unacknowledged data is closed after 100 s", got == "ECONNRESET" and 99 < took < 110, (got, took))
    reachable(True)
    ok("F23", "an idle connection stays open", idle.alive())
    ok("F23", "direct connections are not affected", straight.alive())


@case("F19")
def server_refuses():
    server.kill()
    server.wait()
    cap.packets()
    for f in (4, 6):
        began = time.time()
        got = app(PROXIED, tcp, WEB[f])
        ok("F19", f"IPv{f}: refused immediately", got == "error ECONNREFUSED" and time.time() - began < 1, (got, time.time() - began))
    ok("F19", "no direct packets", not cap.packets(*WEB.values()))
    serve()
    usable()


def many(address, n):
    s = [socket.socket(family(address)) for _ in range(n)]
    for one in s:
        one.setblocking(False)
        one.connect_ex((address, 443))
    for one in s:
        one.settimeout(8)
        one.sendall(b"echo ") if select.select([], [one], [], 8)[1] else None
    return str(sum(one.recv(5) == b"echo " for one in s))


@case("F21")
def burst():
    got = app(PROXIED, many, WEB[4], 500)
    ok("F21", "500 connections at the same time are established", got == "500", got)


@case("F22")
def unfinished():
    reachable(False)
    cap.packets()
    one = Attempt(WEB[4], 60)
    time.sleep(1.5)
    os.kill(pids("daemon")[0], signal.SIGKILL)
    wait_for("the client to exit", lambda: not pids("oem_2990"), 5)
    reachable(True)
    ok("F22", "a connection attempt survives a restart of the daemon", 1.5 < one.seconds() < 17, one.got)
    reachable(False)
    one = Attempt(WEB[4], 60)
    time.sleep(1.5)
    bpfroute("stop")
    ok("F22", "it is aborted when bpfroute is stopped", one.result() == "error ECONNABORTED", one.got)
    ok("F22", "and does not continue without the proxy", not cap.packets(*WEB.values()))
    reachable(True)
    start()
    usable()


@case("F16")
def mute_network():
    link_add(OTHER)
    link_up(OTHER)
    os.kill(NETS[OTHER]["resolver"], signal.SIGSTOP)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    heard()
    wait_for("the query", lambda: any("ss.example" in l for l in heard()), 5)
    open("/run/moved", "w").close()
    said = len(log())
    open("/run/default", "w").write(UP)
    default(UP)
    began = time.time()
    ok("F16", "the name is resolved immediately on the next network", wait_for("the new address", lambda: any("changed to " + a in log()[said:] for a in MOVED.values()), 20) and time.time() - began < 4, time.time() - began)
    os.unlink("/run/moved")
    default(UP)
    link_down(OTHER)
    usable()


@case("F17", "A11")
def server_nearby():
    gw = NETS[UP]["gw"]
    bpfroute("stop")
    system = LocalNetwork(UP, WECHAT)
    without = [app(SECOND, tcp, gw[f], 443, 5, 2) for f in (4, 6)]
    ok("A11", "without the permission, an app cannot access the local network", not any(g.startswith("from") for g in without) and app(WECHAT, tcp, gw[4]).startswith("from"), without)
    got = app(CLIENT_UID, tcp, gw[4], 443, 5, 2)
    ok("F17", "this would also apply to the client", not got.startswith("from"), got)
    for f in (4, 6):
        system.system_starts()
        r = asked("server", "test", input=server_is(gw[f]))
        ok("F17", f"IPv{f}: a test of a server in the local network", r[0] == 0 and r[1][0]["ok"] is True, r)
        system.system_starts()
        bpfroute("stop")
        start(CONF.replace("ss.example", gw[f]).replace("\t\tserver_resolver = direct\n", ""))
        ok("F17", f"IPv{f}: the proxy is reachable", usable())
        cap.packets()
        got = [app(PROXIED, t, WEB[4]) for t in (tcp, udp)]
        ok("F17", f"IPv{f}: over TCP and UDP", all(by_proxy(4, g) for g in got) and not went(cap, WEB[4]), got)
        system.system_starts()
        got = app(PROXIED, tcp, WEB[4], 443, 5, 2)
        default(UP)
        ok("F17", f"IPv{f}: works after a restart of the system, when a network is available", not got.startswith("from") and usable(), got)
    got = [app(SECOND, tcp, gw[f], 443, 5, 2) for f in (4, 6)]
    ok("A11", "the app is not granted the access", got == without, got)
    ok("F17", "nothing is logged about it", "local network" not in log(), log()[-1500:])
    bpfroute("stop")
    system.end()
    start()
    usable()


@case("F10", "F12")
def not_ours():
    fd = tun("phone", "tun0", 65534)
    sh("ip2 -n phone addr add 10.8.0.2/24 dev tun0; ip2 -n phone link set tun0 up; ip2 -n phone route add default dev tun0 table 1010; ip2 -n phone rule add pref 13000 uidrange 10125-10125 lookup 1010")
    app(SECOND, tcp, WEB[4], 443, 5, 0.5)
    os.set_blocking(fd, False)
    got = []
    try:
        while True:
            got.append(os.read(fd, 2048))
    except OSError:
        pass
    ok("F10", "traffic of another VPN is not routed", any(d[0] >> 4 == 4 and d[16:20] == socket.inet_aton(WEB[4]) for d in got), got)
    ok("F10", "this is logged", wait_for("the message", lambda: "tun0: not in uplink, not routing its traffic" in log(), 5))
    sh("ip2 -n phone rule del pref 13000")
    os.close(fd)
    # a tethered device
    sh("ip2 netns add guest; ip2 -n phone link add ap0 type veth peer name eth0 netns guest; ip2 -n phone addr add 192.168.43.1/24 dev ap0; ip2 -n phone link set ap0 up;"
       "ip2 -n guest addr add 192.168.43.9/24 dev eth0; ip2 -n guest link set eth0 up; ip2 -n guest route add default via 192.168.43.1;"
       f"ip2 -n phone rule add pref 21000 iif ap0 lookup {NETS[UP]['table']}; ip2 -n phone rule add pref 20000 to 192.168.43.0/24 lookup main;"
       f"ip2 -n net route add 192.168.43.0/24 via {me(4)}")
    sysctl("ipv4/ip_forward", "1")

    def guest():
        return app(0, lambda: (enter("guest"), tcp(WEB[4]))[1])
    got = guest()
    ok("F12", "the system routes it as usual", got.startswith("from 192.168.43.9 "), got)
    sysctl("ipv4/ip_forward", "0")
    sh("ip2 -n phone link del ap0; ip2 -n phone rule del pref 21000; ip2 -n phone rule del pref 20000")


@case("F9")
def over_ipv6():
    """A mobile network without IPv4: IPv4 is sent through v4-NAME and leaves
    NAME translated to IPv6."""
    if not UP.startswith("rmnet"):
        return
    fd = tun("phone", "v4-" + UP, 65534)
    nat = lambda a: socket.inet_ntop(AF[6], bytes.fromhex("0064ff9b") + bytes(8) + socket.inet_aton(a))
    words = lambda b: sum(struct.unpack(f"!{len(b) // 2}H", b)) % 65535
    # local address, chosen so that the checksum of the pseudo header is the
    # same as for IPv4
    mine = bytearray(socket.inet_pton(AF[6], "2001:db8:64::1234:5678:9abc:0"))
    struct.pack_into("!H", mine, 14, (words(socket.inet_aton("192.0.0.4")) - words(mine) - words(bytes.fromhex("0064ff9b"))) % 65535)
    index = lambda name: socket.if_nametoindex(name)
    with open("/test/clat.o", "rb") as f:
        program = f.read()
    for n, value in ((1, struct.pack("<I", index(UP))), (2, struct.pack("<I", index("v4-" + UP))), (3, bytes(mine[8:12])), (4, bytes(mine[12:]))):
        program = program.replace(struct.pack("<I", 0x51510000 | n), value)
    with open("/tmp/clat.o", "wb") as f:
        f.write(program)
    mine = socket.inet_ntop(AF[6], bytes(mine))
    sh(f"ip2 -n phone addr add 192.0.0.4/32 dev v4-{UP}; ip2 -n phone link set v4-{UP} mtu 1472 up; ip2 -n phone route replace default dev v4-{UP} table {NETS[UP]['table']};"
       f"tc2 qdisc add dev v4-{UP} clsact; tc2 filter add dev v4-{UP} egress bpf da obj /tmp/clat.o sec tc/egress;"
       f"tc2 qdisc add dev {UP} clsact; tc2 filter add dev {UP} ingress bpf da obj /tmp/clat.o sec tc/ingress")
    for a in (WEB[4], NEAR[4]):
        sh(f"ip2 -n net addr add {nat(a)}/128 dev lo nodad")
        daemon(lambda: (enter("net"), web(6, nat(a), 443)))
    ok("F9", "the second interface is an uplink", wait_for("the interface", lambda: f"v4-{UP}: attached as layer 3 uplink" in log(), 5))
    time.sleep(0.5)
    cap.packets()
    for f in (tcp, udp):
        got = app(WECHAT, f, WEB[4])
        ok("F9", f"{f.__name__}: direct, translated", got.startswith(f"from {mine} to {nat(WEB[4])} "), got)
        got = app(PROXIED, f, NEAR[4])
        ok("F9", f"{f.__name__}: routed once, by its IPv4 address", got.startswith(f"from {mine} to {nat(NEAR[4])} "), got)
        got = app(PROXIED, f, WEB[4])
        ok("F9", f"{f.__name__}: proxied", by_proxy(4, got), got)
        got = app(10126, f, WEB[4], 443, 5, *((True,) if f is udp else ()))
        ok("F9", f"{f.__name__}: refused", got == "error ECONNREFUSED", got)
    got = app(WECHAT, tcp, WEB[4], 443, 1 << 20, 60)
    ok("F9", "1 MiB, direct", got.endswith(" 1048576"), got)
    os.close(fd)
    sh(f"ip2 -n phone route replace default via {NETS[UP]['gw'][4]} dev {UP} table {NETS[UP]['table']}; tc2 qdisc del dev {UP} clsact")
    usable()


@case("D6")
def private_name():
    """A host name in Private DNS. PrivateDnsConfiguration.cpp validates it
    immediately, and waits one minute after a failure."""
    dot = lambda uid=1051: app(uid, tcp, WEB[4], 853)
    private_dns("off")
    reload(CONF)
    ok("D6", "off: no message", usable() and "Private DNS" not in log(), log()[-800:])
    with concurrent.futures.ThreadPoolExecutor() as pool:
        first = pool.submit(dot)
        private_dns("hostname")
        ok("D6", "a host name: the first attempt succeeds, routed by the rules", by_proxy(4, first.result()), first.result())
    ok("D6", "this is logged", wait_for("the message", lambda: "Private DNS has a host name" in log(), 5), log()[-800:])
    ok("D6", "it remains in use", by_proxy(4, dot()) and by_proxy(6, app(1051, tcp, WEB[6], 853)) and by_proxy(4, app(1051, udp, WEB[4], 443)))
    ok("D6", "unencrypted queries are still answered", isinstance(query(PROXIED, "web.example", net=UP), bytes))
    stays, mine = Held(1051, WEB[4], 853), Held(PROXIED, WEB[4], 853)
    t = time.time()
    private_dns("opportunistic")
    ok("D6", "automatic again: encrypted connections are closed, others are not", wait_for("the end of the connection", lambda: not stays.alive(), 5) and mine.alive(), time.time() - t)
    ok("D6", "and new ones are rejected", dot() == "error ECONNREFUSED")
    ok("D6", "this is logged", "Private DNS no longer has a host name" in log(), log()[-800:])
    private_dns("hostname")
    reload(CONF)
    ok("D6", "also detected after a restart", wait_for("it", lambda: by_proxy(4, dot()), 8), log()[-800:])
    reload(CONF.replace("private-dns(automatic)", "uid(1051)"))
    ok("D6", "a rule that only contains the UID always applies, and the log explains what to do", wait_for("the message", lambda: "set it to Automatic or Off" in log(), 5) and dot() == "error ECONNREFUSED", log()[-800:])
    write("/run/private_dns_mode", "")
    reload(CONF)
    ok("D6", "if the setting cannot be read, automatic is assumed and logged", wait_for("the message", lambda: "failed to read Private DNS" in log(), 5) and dot() == "error ECONNREFUSED", log()[-800:])
    os.unlink("/system/bin/cmd")
    reload(CONF)
    usable()


@case("I1")
def inbound():
    """Connections to the phone: responses take the same way back."""
    def server():
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 5555))
        s.listen(4)
        while True:
            c, _ = s.accept()
            c.sendall(b"hello")
            c.close()
    pid = daemon(lambda: (os.setgid(WECHAT), os.setuid(WECHAT), server()))
    time.sleep(0.5)

    def visit():
        enter("net")
        s = socket.create_connection((me(4), 5555), 5)
        return s.recv(99).decode()
    got = app(0, visit)
    ok("I1", "a direct app that listens can be reached", got == "hello", got)
    os.kill(pid, signal.SIGKILL)


@case("P1", "P2", "P3")
def seen_by_apps():
    """What apps can detect, see the section of the test plan."""
    relay = int(re.findall(r"dns: listening on port (\d+)", log())[-1])
    ours, mine = (34685, relay), ("127.0.0.1", "::1", me(4), me(6))

    def knock(kind, address, port):
        s = socket.socket(family(address), kind)
        s.settimeout(3)
        s.connect((address, port))
        if kind == socket.SOCK_STREAM:
            return "open"
        s.send(b"hello")
        return s.recv(99).decode()
    nobody = next(p for p in range(40000, 41000) if p not in ours)
    for what, uid, inside in (("an app", PROXIED, True), ("the system", 1000, True), ("another device", 0, False)):
        got = {}
        for port in (nobody, *ours):
            got[port] = [app(uid, lambda: (inside or enter("net")) and "" or knock(kind, a, port)) for a in (mine if inside else mine[2:]) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        ok("P1", f"{what}: these ports look unused", set(got[nobody]) == {"error ECONNREFUSED"} and all(g == got[nobody] for g in got.values()), got)

    def scan(address):
        found = []
        for port in range(1, 65536):
            s = socket.socket(family(address))
            # the socket was assigned this port and has connected to itself,
            # RFC 9293 3.5
            if s.connect_ex((address, port)) == 0 and s.getsockname() != s.getpeername():
                found.append(port)
            s.close()
        return str(found)
    got = [app(PROXIED, scan, a) for a in ("127.0.0.1", "::1")]
    ok("P1", "scanning all ports does not reveal any other", got == ["[]", "[]"], got)

    def look():
        """Interfaces, addresses and socket options visible to an app."""
        out = [sorted(n for _, n in socket.if_nameindex())]
        for f in (4, 6):
            for a in (WEB[f], WEB[f]):
                s = socket.create_connection((a, 443), 5)
                out.append((s.getsockname()[0], s.getpeername()[:2], s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)))
        return repr(out)
    hidden = lambda seen: seen.replace(repr(me(4)), "'0.0.0.0'").replace(repr(me(6)), "'::'")   # A15
    got = app(PROXIED, look), app(WECHAT, look)
    ok("P2", "a proxied app sees the same as a direct one, except for its address", got[0] == hidden(got[1]) != got[1], got)
    bpfroute("stop")
    without = app(PROXIED, look)
    ok("P2", "and the same as without bpfroute", hidden(without) == got[0], (without, got[0]))
    start()
    usable()
    names = [socket.if_nameindex()]
    ok("P3", "there is no VPN interface", not [n for n in names[0] if n[1].startswith(("tun", "ppp", "wg", "utun")) and n[1] != "tunl0"], names)


LISTS = CONF.replace("""	domain cn { cn.example }
""", """	domain cn { cn.example }
	app straight { file(straight.list) }
	app tunneled { file(tunneled.list) }
""").replace("""	daddr(@near) ||""", """	app(@straight) -> direct
	app(@tunneled) && dport(443) -> vps
	daddr(@near) ||""")


def apps_set(*lines, end=True):
    p = subprocess.run((BPFROUTE, "apps", "set"), input="".join(l + "\n" for l in lines + (("end",) if end else ())), capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout + p.stderr


class HeldUdp:
    """A UDP socket of this user that remains open. connected: connected to its
    peer, like the sockets of QUIC."""

    def __init__(self, uid, address, connected=False):
        self.to = (address, 443)
        self.s = socket.socket(family(address), socket.SOCK_DGRAM)
        self.s.settimeout(5)
        os.fchown(self.s.fileno(), uid, -1)
        if connected:
            self.s.connect(self.to)

    def ask(self):
        self.s.sendto(b"x" * 5, self.to)
        return self.s.recv(4096).decode()

    def told(self):
        """The pending error of the socket, or None."""
        return self.s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) or None


@case("N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8")
def lists():
    at = [HOME + "/straight.list", HOME + "/tunneled.list"]
    shown = lambda: [l for l in subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout.splitlines() if l.startswith("app\t")]
    write(HOME + "/bpfroute.conf", LISTS)
    code, text = bpfroute("check")
    ok("N1", "a missing list is empty, and check reports it", code == 0 and all(f"{a}: no such file, the set is empty" in text for a in at), text)
    r, up = reload(LISTS)
    ok("N1", "it does not prevent the start", up and usable(), (r, log()[-2000:]))
    out = subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout.splitlines()
    ok("N1", "apps shows the sets, their files and rules", out == [
        f"set\tstraight\t{at[0]}", "rule\tstraight\tdirect\tapp(@straight) -> direct",
        f"set\ttunneled\t{at[1]}", "rule\ttunneled\tvps\tapp(@tunneled) && dport(443) -> vps"], out)

    r = apps_set("straight com.example.app", "tunneled com.example.second")
    ok("N2", "a list is accepted", r == (0, ""), r)
    ok("N1", "and shown", shown() == ["app\tstraight\tcom.example.app", "app\ttunneled\tcom.example.second"], shown())
    ok("N2", "the files are only accessible by root", [os.stat(a).st_mode & 0o777 for a in at] == [0o600] * 2)
    was, began = [pids(n) for n in ("daemon", "oem_2990")], log().count(" ready\n")
    turns, leaves = Held(PROXIED, WEB[4]), Held(SECOND, WEB[6])
    stays, by, other, system = Held(WECHAT, WEB[4]), Held(10130, WEB[4]), Held(10130, WEB[6]), Held(NETWORK, WEB[4])
    datagrams, back = HeldUdp(PROXIED, WEB[4]), HeldUdp(SECOND, WEB[6])
    ok("N2", "one app is direct", direct(4, app(PROXIED, tcp, WEB[4])) and direct(4, datagrams.ask()))
    ok("N2", "the other one is proxied", by_proxy(6, app(SECOND, tcp, WEB[6])) and by_proxy(6, back.ask()))
    r = apps_set("straight com.example.second", "tunneled com.example.app")
    # no waiting: the change is complete when the command returns
    got = app(PROXIED, tcp, WEB[4]), datagrams.ask(), app(SECOND, tcp, WEB[6]), back.ask()
    ok("N2", "the apps are swapped", r == (0, ""), r)
    ok("N2", "direct connections are closed, new ones are proxied", not turns.alive() and by_proxy(4, got[0]), got)
    ok("N2", "its UDP socket is proxied", by_proxy(4, got[1]), got)
    ok("N2", "proxied connections are closed, new ones are direct", not leaves.alive() and direct(6, got[2]), got)
    ok("N2", "its UDP socket is direct", direct(6, got[3]), got)
    ok("N3", "connections that remain direct are not closed", stays.alive() and system.alive())
    ok("N3", "connections that remain proxied are not closed", by.alive() and other.alive())
    ok("N3", "nothing was restarted", [pids(n) for n in ("daemon", "oem_2990")] == was and log().count(" ready\n") == began, log()[-1500:])

    near, web, same = Held(SECOND, NEAR[4]), Held(SECOND, WEB[4]), Held(PROXIED, WEB[4], 80)
    r = apps_set()
    ok("N4", "both lists are empty", r == (0, "") and not shown(), (r, shown()))
    ok("N4", "a connection that another rule routes the same way is not closed", near.alive() and same.alive(), (near.alive(), same.alive()))
    ok("N4", "others are closed", not web.alive())

    apps_set("straight com.example.app", "tunneled com.example.second")
    held, files = Held(PROXIED, WEB[4]), [open(a).read() for a in at]
    for what, lines, end, says in (
            ("an unknown set", ("straight com.example.second", "nowhere com.example.app"), True, "line 2: nowhere: unknown app set"),
            ("an invalid package name", ("straight com.example/x",), True, "line 1: com.example/x: invalid package name"),
            ("an invalid user", ("straight com.example.app@99999",), True, "line 1: com.example.app@99999: invalid package name"),
            ("a line without an app", ("straight",), True, "line 1: expected"),
            ("an incomplete list", ("straight com.example.second",), False, "missing end"),
            ("nothing", (), False, "missing end"),
            ("too many apps", tuple(f"straight com.example.n{i}" for i in range(4097)), True, "more than 4096")):
        r = apps_set(*lines, end=end)
        ok("N5", f"{what} is rejected", r[0] and says in r[1], r)
    ok("N5", "and nothing is changed", [open(a).read() for a in at] == files and held.alive() and direct(4, app(PROXIED, tcp, WEB[4])))

    before = Held(10131, WEB[4])
    r = apps_set("straight com.example.later", "straight com.example.second@10", "straight com.example.later")
    ok("N6", "apps that are not installed are accepted, without duplicates", r == (0, "") and shown() == ["app\tstraight\tcom.example.later", "app\tstraight\tcom.example.second@10"], (r, shown()))
    ok("N6", "an entry with a user only applies to that user", direct(4, app(1010125, tcp, WEB[4])) and by_proxy(4, app(SECOND, tcp, WEB[4])))
    ok("N6", "it has no effect before the installation", before.alive() and by_proxy(4, app(10131, tcp, WEB[4])))
    write(PACKAGES, LIST + "com.example.later 10131 0 /data/user/0/x default none 0 1\n", 0o640)
    ok("N6", "it applies after the installation", wait_for("the new app", lambda: direct(4, app(10131, tcp, WEB[4])), 5) and not before.alive())
    write(PACKAGES, LIST, 0o640)

    many = tuple(f"straight com.example.n{i}" for i in range(4095))
    began = time.monotonic()
    r = apps_set(*many, "straight com.example.app")
    ok("N6", "4096 apps are processed in less than a second", r[0] and "more than 4096" in r[1] or r == (0, "") and time.monotonic() - began < 1, (r, time.monotonic() - began))

    apps_set("straight com.example.app")
    held = Held(PROXIED, WEB[4])
    for i in range(2):
        write(at[i], open(at[i]).read() + "not/one\n")
        for command in ("check", "reload", "apps"):
            code, text = bpfroute(command)
            ok("N8", f"{command} reports the line of an error", code and f"{at[i]}:{2 - i}: not/one: not a package, or a package@user" in text, text)
        write(at[i], open(at[i]).read().replace("not/one\n", "# a remark\n\n"))
    ok("N8", "and nothing is changed", held.alive() and direct(4, app(PROXIED, tcp, WEB[4])))

    bpfroute("stop")
    r = apps_set("straight com.example.second")
    ok("N7", "if the service is not running, this is reported", r[0] == 0 and "not running" in r[1], r)
    start(LISTS)
    ok("N7", "and the list applies after the start", usable() and direct(4, app(SECOND, tcp, WEB[4])) and by_proxy(4, app(PROXIED, tcp, WEB[4])))

    for a in at:
        os.unlink(a)
    reload(CONF)
    usable()


CLOSED = CONF.replace("""	domain cn { cn.example }
""", """	domain cn { cn.example }
	app block { file(block.list) }
	app lan-only { file(lan-only.list) }
""").replace("""route {
""", """route {
	app(@block) -> reject
	app(@lan-only) -> lan-only
""").replace("""	domain cn {""", """	ipset lan { 10.0.0.0/8 192.168.0.0/16 224.0.0.0/4 }
	domain cn {""").replace("""	final -> vps""", """	daddr(@lan) -> direct
	final -> vps""")
MDNS = "224.0.0.251"


def ping(address, n=8):
    s = socket.socket(family(address), socket.SOCK_DGRAM, 58 if ":" in address else 1)
    s.settimeout(1)
    s.connect((address, 0))
    s.send(struct.pack("!BBHHH", 128 if ":" in address else 8, 0, 0, 0, 1) + b"x" * n)
    return "answered " + str(s.recv(9999)[0])


def asks(address):
    """Query from a connected socket, as only those receive ICMP errors, see
    udp(7)."""
    return udp(address, connected=True)


def multicast():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me(4)))
    s.sendto(b"x", (MDNS, 5353))
    return "sent"


def listens(uid):
    """An app that listens, and how another app can connect to it."""
    def server():
        os.setgid(uid)
        os.setuid(uid)
        s = socket.create_server((me(4), 5555))
        while True:
            c, _ = s.accept()
            try:
                while c.recv(5):
                    c.sendall(b"echo ")
            except OSError:
                pass
            c.close()
    pid = daemon(server)
    time.sleep(0.5)

    def visit():
        enter("net")
        s = socket.create_connection((me(4), 5555), 2)
        s.sendall(b"echo ")
        return s.recv(99).decode()
    return pid, visit


@case("B1", "B2", "B3", "B4", "B5", "B6")
def closed():
    r, up = reload(CLOSED)
    apps_set()
    ok("B1", "the start", up and usable(), (r, log()[-2000:]))
    gw = NETS[UP]["gw"][4]
    everything = [("TCP", tcp, WEB[4]), ("TCP over IPv6", tcp, WEB[6]), ("UDP", asks, WEB[4]), ("UDP over IPv6", asks, WEB[6]), ("TCP in the LAN", tcp, gw), ("ICMP", ping, gw)]
    before = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B1", "everything works before", not [g for g in before.values() if "error" in g or not g], before)
    lan, far, mine = Held(PROXIED, NEAR[4]), Held(PROXIED, WEB[4]), Held(SECOND, WEB[4])
    quic, others = [[HeldUdp(uid, WEB[f], connected=True) for f in (4, 6)] for uid in (PROXIED, SECOND)]
    ok("B4", "its UDP sockets work before", all(q.ask() for q in quic + others))
    pid, visit = listens(PROXIED)
    ok("B3", "other devices can connect to the app", app(0, visit) == "echo ")
    enter("net")
    guest = socket.create_connection((me(4), 5555), 3)
    enter("phone")
    r = apps_set("block com.example.app")
    ok("B4", "all connections of the app are closed immediately", r == (0, "") and not lan.alive() and not far.alive(), r)
    told = [q.told() for q in quic]
    ok("B4", "its UDP sockets receive the error before sending", told == [errno.ECONNABORTED] * 2, told)
    try:
        guest.sendall(b"echo ")
        heard_of = guest.recv(9)
    except OSError as e:
        heard_of = e
    ok("B4", "also those from other devices", heard_of != b"echo ", heard_of)
    guest.close()
    ok("B4", "those of another app are not", mine.alive() and not [q for q in others if q.told()] and all(q.ask() for q in others))
    cap.packets(), heard()
    began = time.monotonic()
    after = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B1", "each attempt of the app fails immediately", all(g.startswith("error E") for g in after.values()) and time.monotonic() - began < 4, (after, time.monotonic() - began))
    a = [query(PROXIED, "near.example", net=UP, f=f) for f in (4, 6)]
    ok("B1", "its DNS queries are rejected", all(isinstance(x, OSError) for x in a), a)
    if UP == "wlan0":
        a = query(PROXIED, "near.example", server=f"{ROUTER}%wlan0")
        ok("B1", "also those to a link-local resolver", isinstance(a, ConnectionRefusedError), a)
    app(PROXIED, multicast)
    ok("B1", "no packets are sent, not even multicast", not cap.packets(WEB[4], WEB[6], gw, NEAR[4], MDNS, ROUTER) and not heard())
    lo = lambda: (lambda s: (s.connect(s.getsockname()), s.send(b"x"), s.recv(9).decode())[2])((lambda s: (s.bind(("127.0.0.1", 0)), s.settimeout(2), s)[2])(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
    ok("B1", "communication within the phone still works", app(PROXIED, lo) == "x", app(PROXIED, lo))
    got = app(0, visit)
    ok("B3", "other devices cannot connect to it", got.startswith("error"), got)

    r = apps_set("lan-only com.example.app")
    got = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B2", "LAN access is direct", r == (0, "") and got.pop("TCP in the LAN").startswith(f"from {me(4)} "), (r, got))
    ok("B2", "including ping", got.pop("ICMP").startswith("answered"), got)
    ok("B2", "all other connections are rejected", all(g.startswith("error E") for g in got.values()), got)
    ok("B2", "all DNS queries are rejected", all(isinstance(query(PROXIED, "near.example", net=UP, f=f), OSError) for f in (4, 6)) and (UP != "wlan0" or isinstance(query(PROXIED, "near.example", server=f"{ROUTER}%wlan0"), OSError)))
    ok("B2", "no other packets are sent", not cap.packets(WEB[4], WEB[6]) and not heard())
    app(PROXIED, multicast)
    ok("B2", "discovery in the LAN works", cap.packets(MDNS))
    ok("B3", "devices in the LAN can connect to it", app(0, visit) == "echo ")
    os.kill(pid, signal.SIGKILL)
    out = subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout
    ok("B2", "apps shows the target", "rule\tlan-only\tlan-only\tapp(@lan-only) -> lan-only" in out and "rule\tblock\treject\tapp(@block) -> reject" in out, out)

    apps_set()
    held_for = Held(SECOND, WEB[4], whom=PROXIED)
    stays = Held(SECOND, WEB[4], whom=1051)
    apps_set("block com.example.app")
    ok("B5", "connections opened by another app on its behalf are closed", not held_for.alive() and stays.alive())
    ok("B5", "and new ones are rejected", attempt(SECOND, PROXIED) == "ECONNREFUSED", attempt(SECOND, PROXIED))
    ok("B5", "those on behalf of other apps are not affected", attempt(SECOND, WECHAT) == attempt(SECOND, 0) == attempt(SECOND, 1051) == "", (attempt(SECOND, WECHAT), attempt(SECOND, 0)))
    ok("B5", "connections of the system itself are not affected", attempt(1000, PROXIED) == "", attempt(1000, PROXIED))
    apps_set("block com.example.second")
    ok("B5", "the rules also apply to the app that opens the connection", attempt(SECOND, WECHAT) == "ECONNREFUSED", attempt(SECOND, WECHAT))
    apps_set()

    late = CLOSED.replace("	app(@lan-only) -> lan-only\n", "").replace("	daddr(@lan) ->", "	app(@lan-only) -> lan-only\n	daddr(@lan) ->")
    sends = lambda: (cap.packets(), app(PROXIED, multicast), cap.packets(MDNS))[2]
    got = lambda: [app(PROXIED, tcp, to) for to in (NEAR[4], gw, WEB[4])]
    a = reload(late), apps_set("lan-only com.example.app")
    ok("B6", "lan-only can follow a rule for addresses", a[0][1] and a[1] == (0, ""), (a, log()[-1500:]))
    r = got()
    ok("B6", "after a rule for addresses, lan-only applies to all others", usable(SECOND) and direct(4, r[0], NEAR) and r[1].startswith(f"from {me(4)} ") and r[2].startswith("error E"), r)
    ok("B6", "but not to multicast", sends())
    a = query(PROXIED, "other.example", net=UP)
    ok("B6", "the names are only resolved if another rule may allow the connection", a[3] & 15 == 5, a)
    reload(CLOSED.replace("	app(@block) -> reject\n", "	dport(81) -> reject\n	app(@block) -> reject\n"))
    apps_set("block com.example.app")
    r = got()
    ok("B6", "after a rule that only rejects, reject applies to all traffic", usable(SECOND) and all(g.startswith("error E") for g in r) and not sends(), r)
    reload(CLOSED.replace("app(@lan-only) ->", "app(@lan-only) && dport(443) ->"))
    apps_set("lan-only com.example.app")
    r = app(PROXIED, tcp, WEB[4], 443), app(PROXIED, tcp, WEB[4], 80)
    ok("B6", "with another condition, only to this traffic", usable(SECOND) and r[0].startswith("error E") and by_proxy(4, r[1]), r)
    reload(CONF)
    usable()


def attempt(uid, whom):
    try:
        Held(uid, WEB[4], whom=whom)
        return ""
    except OSError as e:
        return errno.errorcode.get(e.errno, "timeout")


# ---- interface for the app, see interface.md ----

PHONE = """global {
	not-ready = reject
	uplink = wlan*, rmnet_data*, v4-*
	dns-cache = 1024
}
outbound {
	direct {
		type = direct
		dns = original
	}
	vps {
		type = shadowsocks
		server = ss.example
		server_port = 8443
		server_resolver = direct
		key = vps.key
		port = 34685
		dns = 1.1.1.1
	}
}
set {
	app mine { file(mine.list) }
}
dns {
	dport(53) -> hijack
}
route {
	private-dns(automatic) && dport(853, 443) -> reject
	system(essential)                   -> direct
	app(com.android.captiveportallogin, com.example.absent) -> direct
	app(com.tencent.mm)                 -> direct
	app(com.example.refused@0)          -> reject
	app(@mine)                          -> vps
	app(com.tencent.mm@10)              -> vps
	final                               -> vps
}
"""
APP_UID = 10140
APP_DIR = "/data/user/0/io.github.aliothlab.approuting/no_backup"
APP_KEY = APP_DIR + "/server.key"
LABEL = b"u:object_r:app_data_file:s0:c140,c256,c512,c768\0"
FIXED = ["app(@no-network) -> reject", "app(@lan-only) -> lan-only", "private-dns(automatic) && dport(853, 443) -> reject", "system(essential) -> direct",
         "app(@lan) && daddr(@lan) -> direct", "app(@direct) -> direct", "app(@proxy) -> proxy"]
LAN_SET = "	ipset lan { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8 }\n"


def asked(*words, input=""):
    """Exit status and output of a bpfroute app command, one JSON object per
    line."""
    p = subprocess.run((BPFROUTE, "app") + words, input=input, capture_output=True, text=True, timeout=60)
    return p.returncode, [json.loads(l) for l in p.stdout.splitlines()]


def code(answer):
    """Error code of a result, or None on success."""
    status, lines = answer
    failed = bool(lines) and lines[-1]["t"] == "error"
    return lines[-1]["code"] if failed and status else None if not status and not failed else f"{answer}"


def state():
    return asked("state")[1][0]


def lines_of(*lines, end=True):
    return "".join(l + "\n" for l in lines + (("end",) if end else ()))


def trusted():
    """Install a CA certificate like the certificate module of Android. The
    file name is the hash of the subject."""
    roots = "/apex/com.android.conscrypt/cacerts"
    os.makedirs(roots, exist_ok=True)
    shutil.copy("/test/ca.pem", roots + "/00000000.0")


def server_is(host="ss.example", port=8443, key=KEY, *more, dns=None):
    return lines_of(f"host {host}", f"port {port}", *([] if dns is None else [f"dns {dns}"]), f"key {key}", *more)


def routes(*lines, default="proxy"):
    return asked("routes", "set", input=lines_of(f"default {default}", *lines))


class Follow:
    """A command that runs until its standard input is closed."""

    def __init__(self, *words):
        self.p = subprocess.Popen((BPFROUTE, "app") + words, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lines = []
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for l in self.p.stdout:
            self.lines.append(json.loads(l))

    def has(self, f, seconds=6):
        """First line for which f is true, or None."""
        until = time.time() + seconds
        while time.time() < until:
            for l in list(self.lines):
                if f(l):
                    return l
            time.sleep(0.05)

    def close(self):
        self.p.stdin.close()
        return self.p.wait(3)


def app_there():
    """Create the files of the package manager and of the app."""
    os.makedirs(APP_DIR, exist_ok=True)
    os.chown(APP_DIR, APP_UID, APP_UID)
    os.chmod(APP_DIR, 0o700)
    os.setxattr(APP_DIR, "security.selinux", LABEL)
    os.makedirs("/data/user_de/0", exist_ok=True)
    os.makedirs("/data/user_de/10/com.tencent.mm", exist_ok=True)


def clean(conf=None):
    """Remove all settings, or start with the given file."""
    bpfroute("stop")
    for name in os.listdir(HOME):
        if name not in ("run", "vps.key"):
            os.unlink(HOME + "/" + name)
    write(HOME + "/vps.key", KEY + "\n")
    shutil.rmtree("/data/user/0", ignore_errors=True)
    if conf:
        write(HOME + "/bpfroute.conf", conf)


def managed():
    """Configured by the app, starting without a configuration, and running."""
    clean()
    app_there()
    return asked("server", "set", input=server_is())[0] == 0 and asked("start")[0] == 0 and usable()


def port_in(text):
    return int(re.search(r"\tport = (\d+)\n", text).group(1))


@case("G1")
def first_time():
    clean()
    app_there()
    s = state()
    ok("G1", "without a server, the state is off and nothing else is known", [s[k] for k in ("t", "v", "module", "run", "net", "server", "key", "since")] == ["state", 1, "ok", "off", None, None, None, None], s)
    ok("G1", "no server, rules or apps are shown", asked("server") == (0, [{"t": "server", "host": None, "dns": None, "dns-resolver": None}]) and asked("rules") == (0, [{"t": "rules", "gen": None}])
       and asked("routes") == (0, [{"t": "routes", "default": "proxy", "apps": [], "lan": []}]))
    ok("G1", "it cannot be started", [code(asked(w)) for w in ("start", "hold")] == ["no-server"] * 2 and code(asked("server", "adopt")) == "no-server")
    ok("G1", "and no file is written", sorted(os.listdir(HOME)) == ["run", "vps.key"], os.listdir(HOME))
    for default_ in ("direct", "proxy"):
        r = routes("no-network com.example.refused@0", "direct com.tencent.mm@0", "proxy com.example.second@0", default=default_)
        got = asked("routes")[1][0]
        ok("G1", f"apps can be configured before a server, default: {default_}", r == (0, []) and got == {"t": "routes", "default": default_, "apps": [
            {"app": "com.example.refused@0", "route": "no-network"}, {"app": "com.tencent.mm@0", "route": "direct"}, {"app": "com.example.second@0", "route": "proxy"}], "lan": []}, (r, got))
    ok("G1", "incomplete input is rejected as a whole", code(asked("routes", "set", input=lines_of("default direct", end=False))) == "syntax" and asked("routes")[1][0] == got and state()["run"] == "off")
    r = asked("server", "set", input=server_is())
    ok("G1", "a server is accepted", r == (0, []), r)
    st = os.stat(APP_KEY)
    ok("G1", "the key is a file that only the app can access", open(APP_KEY).read() == KEY + "\n" and (st.st_uid, st.st_gid, st.st_mode & 0o777) == (APP_UID, APP_UID, 0o600) and os.getxattr(APP_KEY, "security.selinux") == LABEL, st)
    text = open(HOME + "/bpfroute.conf").read()
    ok("G1", "and is not stored anywhere else", KEY not in text and not [n for n in os.listdir(HOME) if n != "run" and n != "vps.key" and KEY in open(HOME + "/" + n).read()] and not os.path.exists(APP_KEY + ".new"), text)
    ok("G1", "it is shown", asked("server")[1] == [{"t": "server", "host": "ss.example", "port": 8443, "method": "2022-blake3-aes-256-gcm", "key": "app", "dns": None, "dns-resolver": None}], asked("server"))
    ok("G1", "the apps are unchanged, and no others were added", asked("routes")[1][0] == got and not os.path.exists(HOME + "/default"), asked("routes"))
    s = state()
    ok("G1", "it is off, and has a key", (s["run"], s["key"]) == ("off", "ok"), s)
    began = int(time.time())
    r = asked("start")
    s = state()
    ok("G1", "it is running when start returns", code(r) is None and s["run"] == "on" and s["net"] and began <= s["since"] <= time.time(), (r, s))
    ok("G1", "a second start changes nothing", asked("start") == (0, []) and state()["since"] == s["since"])
    ok("G1", "the settings of apps apply immediately", usable() and direct(4, app(WECHAT, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    ok("G1", "all other traffic is proxied", all(by_proxy(4, app(uid, tcp, WEB[4])) for uid in (ITSELF, 10130, SECOND)))
    clean()
    app_there()
    routes(default="direct")
    asked("server", "set", input=server_is())
    asked("start")
    ok("G1", "or direct, if this is the default", asked("routes")[1][0] == {"t": "routes", "default": "direct", "apps": [], "lan": []} and wait_for("it", lambda: direct(4, app(PROXIED, tcp, WEB[4])), 10), asked("routes"))


def told(address, port, what=b"hello", timeout=5):
    """Wait for a response like an app, without closing the connection."""
    s = socket.create_connection((address, port), timeout)
    s.sendall(what)
    return s.recv(99).decode()


@case("G11")
def troubles():
    ok("G11", "the service", managed())
    said = lambda: asked("state")[1][1]
    none = {"t": "troubles", "apps": []}
    ok("G11", "no app has a problem", said() == none, said())
    follow = Follow("state", "--follow")
    follow.has(lambda l: l["t"] == "troubles")
    seen = lambda uid: [a for a in said()["apps"] if a["uid"] == uid]
    query(SECOND, "near.example", net=UP)

    def fails(uid, address, port=444, *what):
        """The destination does not respond, which the server signals by
        closing the connection, while other destinations work."""
        got = app(uid, told, address, port, *what)
        app(PROXIED, tcp, WEB[4])
        time.sleep(1.1)
        return got

    got = [fails(SECOND, NEAR[4]) for _ in range(4)]
    ok("G11", "a single destination that does not respond is not reported", all(not g or g.startswith("error") for g in got) and not seen(SECOND), (got, said()))
    fails(SECOND, WEB[4])
    began = int(time.time())
    fails(SECOND, NEAR[4])
    now = seen(SECOND)
    ok("G11", "several are, with their number, the start time and the last name", len(now) == 1 and now[0]["count"] >= 5 and began - 60 < now[0]["since"] <= began and now[0]["name"] == "near.example", (now, said()))
    ok("G11", "other apps are not", [a["uid"] for a in said()["apps"]] == [SECOND], said())
    ok("G11", "app follow prints it", follow.has(lambda l: l["t"] == "troubles" and [a["uid"] for a in l["apps"]] == [SECOND]), follow.lines)
    app(SECOND, tcp, WEB[4])
    ok("G11", "it ends with a single response", wait_for("none", lambda: said() == none, 5) and follow.has(lambda l: l is follow.lines[-1] and l == none), (said(), follow.lines))
    for _ in range(2):
        fails(SECOND, NEAR[4])
        fails(SECOND, WEB[4])
    ok("G11", "again", wait_for("it", lambda: seen(SECOND), 5), said())
    routes("direct com.example.second@0")
    ok("G11", "or if the app is routed differently", said() == none, said())
    routes()
    got = [fails(SECOND, a, 443, b"none ") for a in (NEAR[4], WEB[4]) * 2]
    ok("G11", "a connection closed by the server without data does not count as a response", got == [""] * 4 and seen(SECOND), (got, said()))
    app(SECOND, tcp, WEB[4])
    ok("G11", "data does", wait_for("none", lambda: said() == none, 5), said())

    server.kill()
    server.wait()
    for _ in range(4):
        for a in (NEAR[4], WEB[4]):
            app(PROXIED, tcp, a, 443, 5, 2)
    ok("G11", "if the server fails, no apps are reported", said() == none, said())
    serve()
    ok("G11", "nor after it has recovered", usable() and said() == none, said())
    asked("stop")
    ok("G11", "nor when the service is stopped", said() == none and follow.has(lambda l: l["t"] == "state" and l["run"] == "off"))
    follow.close()


INITIAL = b"\xc3\0\0\0\1\x08" + b"\x11" * 1194   # RFC 9000 17.2.2, with the minimum size of 14.1


class Quic:
    """Initial packets of a QUIC client that receives no response. They are
    repeated after 1 and 3 seconds, RFC 9002."""

    def __init__(self, uid, address, port=444, what=INITIAL):
        self.s, self.what = socket.socket(family(address), socket.SOCK_DGRAM), what
        os.fchown(self.s.fileno(), uid, -1)
        self.s.connect((address, port))
        self.s.send(what)

    def answered(self, timeout=0):
        return bool(select.select([self.s], [], [], timeout)[0])


@case("G18")
def troubles_of_quic():
    ok("G18", "the service", managed())
    said = lambda: asked("state")[1][1]
    none = {"t": "troubles", "apps": []}
    seen = lambda: {a["uid"]: a["count"] for a in said()["apps"]}
    both = (NEAR[4], WEB[4]) * 2
    query(SECOND, "near.example", net=UP)
    one, other, once, back, tcp_not, mixed, down, late = range(10501, 10509)

    def told_to(uid, places):
        """TCP connection to a destination that does not respond, which the
        server signals by closing the connection."""
        for a in places:
            app(uid, told, a, 444)

    ok("G18", "QUIC receives responses", Quic(PROXIED, WEB[4], 443).answered(5))
    began = int(time.time())
    fails = [Quic(uid, a) for uid, places in ((SECOND, both), (one, (NEAR[4],) * 4), (back, both), (mixed, both[:2])) for a in places]
    fails += [Quic(SECOND, NEAR[6])]
    fails += [Quic(other, a, what=b"x" * 1200) for a in both]
    given_up = [Quic(once, a) for a in both]
    told_to(tcp_not, both)
    time.sleep(max(0, began + 1.5 - time.time()))
    for a in both[:2]:
        told_to(mixed, [a])
        app(PROXIED, tcp, WEB[4])
    ok("G18", "nothing is reported within 10 seconds", SECOND not in seen(), said())
    time.sleep(max(0, began + 3.5 - time.time()))
    for q in fails:
        q.s.send(q.what)
    ok("G18", "fallback to TCP, as recommended by RFC 9114", by_proxy(4, app(back, tcp, WEB[4])))
    ok("G18", "or QUIC works, but not TCP", Quic(tcp_not, WEB[4], 443).answered(5))
    ok("G18", "no response", not any(q.answered() for q in fails + given_up))
    time.sleep(max(0, began + 12 - time.time()))
    told_to(late, both[:2])
    app(PROXIED, tcp, WEB[4])
    now = said()["apps"]
    ok("G18", "apps without any response are reported, for QUIC only and for QUIC and TCP", {a["uid"]: a["count"] for a in now} == {SECOND: 5, mixed: 4}, now)
    ok("G18", "since the first connection, with the last name", began - 2 <= next(a for a in now if a["uid"] == SECOND)["since"] <= began + 2, (now, began))
    q = Quic(SECOND, WEB[4], 443)
    q.s.close()
    ok("G18", "it ends with a response, even if the app has been closed", wait_for("it", lambda: seen() == {mixed: 4}, 5), said())
    app(mixed, tcp, WEB[4])
    ok("G18", "or with a response over TCP", wait_for("it", lambda: said() == none, 5), said())
    Quic(late, WEB[4], 443).answered(5)
    told_to(late, both[:1])
    app(PROXIED, tcp, WEB[4])
    ok("G18", "a response over QUIC resets the count for TCP", said() == none, said())

    server.kill()
    server.wait()
    fails = [Quic(uid, a) for uid in (SECOND, down) for a in both]
    time.sleep(3)
    for q in fails:
        q.s.send(q.what)
    serve()
    ok("G18", "the server has recovered", usable())
    time.sleep(9)
    ok("G18", "if the server fails, no apps are reported", said() == none, said())

    began = time.time()
    fails = [Quic(SECOND, a) for a in both]
    time.sleep(1.5)
    app(PROXIED, tcp, WEB[4])
    time.sleep(2)
    for q in fails:
        q.s.send(q.what)
    time.sleep(max(0, began + 12 - time.time()))
    ok("G18", "again", seen() == {SECOND: 4}, said())
    routes("direct com.example.second@0")
    ok("G18", "it ends if the app is routed differently", said() == none, said())
    routes()


@case("G13")
def one_app_alone():
    """The server works, and a single app keeps connecting to a destination
    that does not respond."""
    ok("G13", "the service", managed() and state()["server"] == "ok", state())
    was, heard, over = log(), [], threading.Event()

    def look():
        while not over.is_set():
            heard.append(state()["server"])
            time.sleep(1)
    looking = threading.Thread(target=look)
    looking.start()
    time.sleep(2)
    cap.packets()
    for a in (NEAR[4], WEB[4]) * 2:
        threading.Thread(target=app, args=(SECOND, told, a, 8447, b"hello", 30), daemon=True).start()
    said_so = lambda: [l for l in log()[len(was):].splitlines() if " server: " in l]
    ok("G13", "if the server is suspected, the daemon tests it", wait_for("it", said_so, 20) and "server: responds, but" in said_so()[0], log()[len(was):])
    time.sleep(15)
    over.set()
    looking.join()
    ok("G13", "the server is never reported as failed", set(heard) == {"ok"}, heard)
    ok("G13", "it was tested once", len(said_so()) == 1, said_so())


@case("G2")
def adopted():
    clean(PHONE)
    app_there()
    write(HOME + "/mine.list", "com.example.second\ncom.example.app@0\n")
    start(PHONE)
    usable()
    before = asked("routes")[1][0]
    want = [("com.android.captiveportallogin@0", "direct"), ("com.example.absent@0", "direct"), ("com.tencent.mm@0", "direct"), ("com.tencent.mm@10", "direct"),
            ("com.example.refused@0", "no-network"), ("com.example.second@0", "proxy"), ("com.example.app@0", "proxy")]
    ok("G2", "a file written by the user is shown, each app with the first matching rule", before["default"] == "proxy" and [(a["app"], a["route"]) for a in before["apps"]] == want, before)
    ok("G2", "with its server, whose key is not managed by the app", asked("server")[1][0]["key"] == "module")
    ok("G2", "it can only be changed after it was adopted", code(routes("no-network com.example.app@0")) == "custom")
    shutil.rmtree("/data/user/0")
    r = asked("server", "adopt")
    ok("G2", "not without the directory of the app", code(r) == "no-app", r)
    app_there()
    world.phone.set(UNLOCKED, "false")
    r = asked("server", "adopt")
    ok("G2", "nor while the phone is locked", code(r) == "locked", r)
    world.phone.set(UNLOCKED, "true")
    ok("G2", "and nothing has changed", open(HOME + "/bpfroute.conf").read() == PHONE and os.path.exists(HOME + "/vps.key") and state()["run"] == "on")
    stays = Held(WECHAT, WEB[4])
    r = asked("server", "adopt")
    ok("G2", "adopted", code(r) is None, (r, log()[-1500:]))
    text = open(HOME + "/bpfroute.conf").read()
    at = [text.find("\t" + l + "\n") for l in FIXED]
    ok("G2", "the rules are in the required order", -1 not in at and at == sorted(at) and "\tfinal -> proxy\n" in text, text)
    ok("G2", "other settings are kept", all(l in text for l in ("uplink = wlan*, rmnet_data*, v4-*\n", "dns-cache = 1024", "dns = 1.1.1.1:53", "server = ss.example")), text)
    ok("G2", "except the port, which is random", 32768 <= port_in(text) <= 60999 and port_in(text) != 34685, text)
    ok("G2", "the apps are unchanged", asked("routes")[1][0]["default"] == "proxy" and sorted((a["app"], a["route"]) for a in asked("routes")[1][0]["apps"]) == sorted(want), asked("routes"))
    ok("G2", "the key was moved", asked("server")[1][0]["key"] == "app" and not os.path.exists(HOME + "/vps.key") and open(APP_KEY).read() == KEY + "\n")
    ok("G2", "the previous file is kept", open(HOME + "/bpfroute.conf.old").read() == PHONE)
    ok("G2", "it is in use when the command returns", usable() and direct(4, app(WECHAT, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    ok("G2", "direct connections are not closed", stays.alive())
    was = parts(), os.stat(HOME + "/bpfroute.conf").st_ino
    ok("G2", "a second time has no effect", asked("server", "adopt") == (0, []) and (parts(), os.stat(HOME + "/bpfroute.conf").st_ino) == was)
    for what, text in (("a rule with a domain", PHONE.replace("	final ", "	domain(cn.example) -> direct\n	final ")),
                       ("a rule with a port", PHONE.replace("	final ", "	dport(123) -> direct\n	final ")),
                       ("a rule with an address", PHONE.replace("	final ", "	daddr(192.168.0.0/16) -> direct\n	final ")),
                       ("two servers", PHONE.replace("	vps {", "	other {\n		type = shadowsocks\n		server = 192.0.2.1\n		server_port = 1\n		key = vps.key\n		port = 34686\n		dns = 1.1.1.1\n	}\n	vps {").replace("	app(@mine) ", "	app(com.example.other) -> other\n	app(@mine) "))):
        clean(text)
        app_there()
        ok("G2", f"{what} cannot be adopted", [code(asked("server", "adopt")), code(routes()), code(asked("server", "set", input=server_is()))] == ["custom"] * 3 and open(HOME + "/bpfroute.conf").read() == text and not os.path.exists(APP_KEY),
           [asked("server", "adopt"), routes(), asked("server", "set", input=server_is())])


@case("G3")
def routes_set():
    ok("G3", "the service", managed())
    old = parts()
    stays, turns, mine = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), Held(SECOND, WEB[4])
    r = routes("direct com.example.app@0", "no-network com.example.refused@0", "lan-only com.example.later@0", "proxy com.tencent.mm@0", "direct com.tencent.mm@10")
    ok("G3", "taken", r == (0, []), r)
    ok("G3", "it applies immediately", direct(4, app(PROXIED, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED" and direct(4, app(1010124, tcp, WEB[4])))
    ok("G3", "only connections that are routed differently are closed", stays.alive() and mine.alive() and not turns.alive() and parts() == old, (stays.alive(), mine.alive(), old, parts()))
    got = asked("routes")[1][0]
    ok("G3", "it is shown", got == {"t": "routes", "default": "proxy", "apps": [{"app": a, "route": r} for a, r in (("com.example.refused@0", "no-network"), ("com.example.later@0", "lan-only"), ("com.example.app@0", "direct"), ("com.tencent.mm@10", "direct"), ("com.tencent.mm@0", "proxy"))], "lan": []}, got)
    was = got, open(HOME + "/bpfroute.conf").read()
    for what, text, says in (("incomplete input", lines_of("default direct", end=False), "syntax"), ("nothing", "", "syntax"), ("no default", lines_of(), "syntax"),
                             ("two defaults", lines_of("default proxy", "default direct"), "syntax"), ("an unknown word", lines_of("default proxy", "allow com.example.app@0"), "syntax"),
                             ("an invalid package name", lines_of("default proxy", "no-network com/x@0"), "syntax"), ("an invalid user", lines_of("default proxy", "no-network com.example.app"), "syntax"),
                             ("a duplicate app", lines_of("default proxy", "no-network com.example.app@0", "direct com.example.app@0"), "syntax"),
                             ("too many apps", lines_of("default proxy", *(f"no-network com.example.n{i}@0" for i in range(4097))), "too-many")):
        r = asked("routes", "set", input=text)
        ok("G3", f"{what}: {says}", code(r) == says, r)
    ok("G3", "none of these has changed anything", (asked("routes")[1][0], open(HOME + "/bpfroute.conf").read()) == was and parts() == old)
    for route, holds in (("no-network", lambda g: g == "error ECONNREFUSED"), ("direct", lambda g: direct(4, g)), ("lan-only", lambda g: g == "error ECONNREFUSED"), ("proxy", lambda g: by_proxy(4, g))):
        r = routes("direct com.example.app@0", f"{route} com.android.phone@0")
        got = app(RADIO, tcp, WEB[4])
        ok("G3", f"also for system apps: {route}", r == (0, []) and holds(got), (r, got))
    direct_one = Held(PROXIED, WEB[4])
    r = routes("direct com.example.app@0", "proxy com.example.second@0", default="direct")
    ok("G3", "a change of the default restarts the daemon", r == (0, []) and parts()[1] != old[1] and parts()[0] == old[0], (r, old, parts()))
    ok("G3", "and applies when the command returns", direct(4, app(10130, tcp, WEB[4])) and direct_one.alive() and wait_for("the proxy", lambda: by_proxy(4, app(SECOND, tcp, WEB[4], 80, 5, 2))), log()[-1500:])
    ok("G3", "it is shown as well", asked("routes")[1][0]["default"] == "direct")
    asked("stop")
    ok("G3", "it can be changed while the service is stopped", routes("no-network com.example.app@0") == (0, []) and asked("start")[0] == 0 and usable(SECOND) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED")


@case("G4")
def another_server():
    ok("G4", "the service", managed())
    was = open(HOME + "/bpfroute.conf").read(), open(APP_KEY).read()
    other = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
    for what, text in (("no key", lines_of("host a.example", "port 1")), ("an invalid key", server_is(key="abc")), ("incomplete input", server_is()[:-4]), ("no port", server_is(port=0)), ("port 65536", server_is(port=65536)),
                       ("no name", server_is(host="a_b/c")), ("an invalid character in the name", server_is(host="a.example}")), ("an unknown line", server_is("ss.example", 8443, KEY, "method x"))):
        r = asked("server", "set", input=text)
        ok("G4", f"{what} is rejected", code(r) == "syntax", r)
    tests = [("the current server", server_is(), None), ("its address", server_is(SERVER[4]), None), ("its other address", server_is(SERVER[6]), None), ("a name that does not exist", server_is("none.example"), "unresolved"),
             ("no host at this address", server_is(port=8444), "unreachable"), ("another key", server_is(key=other), "silent"), ("a host that is not a server", server_is(WEB[4], 443), "silent"), ("a server that closes the connection without a response", server_is(WEB[4], 8446), "silent")]
    for what, text, says in tests:
        began = time.monotonic()
        r = asked("server", "test", input=text)
        ok("G4", f"a test of {what}: {says or 'ok'}", code(r) == says and (says or r[1][0]["ok"] is True and 0 <= r[1][0]["ms"] < 5000) and time.monotonic() - began < 10, (r, time.monotonic() - began))
    ok("G4", "none of these has changed anything", (open(HOME + "/bpfroute.conf").read(), open(APP_KEY).read()) == was and state()["run"] == "on")
    text = was[0].replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	# mine\n	dport(123) -> direct\n")
    write(HOME + "/bpfroute.conf", text)
    r = asked("server", "set", input=server_is(SERVER[4], 8443, other))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G4", "another server is accepted, and nothing else is changed in the file", r == (0, []) and now == text.replace("server = ss.example", f"server = {SERVER[4]}").replace(f"port = {port_in(text)}", f"port = {port_in(now)}") and open(APP_KEY).read() == other + "\n", (r, now))
    wait_for("the client", lambda: 0 not in parts())
    got = app(PROXIED, tcp, WEB[4], 443, 5, 2)
    s = wait_for("the state", lambda: state()["server"] == "silent", 20) and state()
    ok("G4", "it does not accept this key, and this is reported", got.startswith("error") or not got, got)
    ok("G4", "also in the state", s and s["server"] == "silent" and s["run"] == "on", state())
    r = asked("server", "set", input=server_is())
    ok("G4", "and the previous server again", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (r, state()))
    r = asked("server", "set", input=server_is(WEB[4], 8446))
    ok("G4", "a server that closes connections without a response is reported as failed", r == (0, []) and wait_for("the state", lambda: [app(PROXIED, told, WEB[4], 443)] and state()["server"] == "silent", 20), (r, state(), log()[-1500:]))
    r = asked("server", "set", input=server_is())
    ok("G4", "and the previous server again", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (r, state()))


@case("G5")
def on_and_off():
    ok("G5", "the service", managed())
    routes("direct com.tencent.mm@0")
    follow = Follow("state", "--follow")
    ok("G5", "app follow reports it immediately", follow.has(lambda l: l.get("run") == "on"), follow.lines)
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    cap.packets()
    r = asked("hold")
    ok("G5", "held", r == (0, []) and state()["run"] == "hold", (r, state()))
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 2) for f in (4, 6)] + [app(PROXIED, asks, WEB[4])]
    ok("G5", "proxied traffic is rejected", got == ["error ECONNREFUSED"] * 3 and not proxied.alive(), got)
    ok("G5", "no packets are sent, except those that close connections to the server", not cap.packets(WEB[4], WEB[6]) and not [p for p in cap.packets(SERVER[4], SERVER[6]) if p[0] != 6 or p[2] & 2])
    ok("G5", "other traffic is not affected", direct(4, app(NETWORK, tcp, WEB[4])) and direct(4, app(WECHAT, tcp, WEB[4])))
    ok("G5", "the client is not running", not pids("oem_2990"))
    killed(*[p for p in parts() if p])
    ok("G5", "if killed, it is restarted in block mode", wait_for("it", lambda: state()["run"] == "hold", 15) and app(PROXIED, tcp, WEB[4], 443, 5, 2) == "error ECONNREFUSED", state())
    since = state()["since"]
    r = asked("start")
    ok("G5", "and running again", r == (0, []) and state()["run"] == "on" and usable(), (r, state()))
    ok("G5", "the start time is still that of the start by the user", state()["since"] == since)
    wait_for("app follow to report it", lambda: [l["run"] for l in follow.lines if l["t"] == "state"][-1] == "on", 3)
    asked("stop")
    s = state()
    ok("G5", "after a stop, nothing remains", s["run"] == "off" and s["since"] is None and not left(), (s, left()))
    ok("G5", "app follow has reported all changes", follow.has(lambda l: l.get("run") == "off") and [k for k, _ in itertools.groupby(l["run"] for l in follow.lines if l.get("run") in ("on", "hold", "off"))] == ["on", "hold", "on", "off"], follow.lines)
    ok("G5", "and exits with its input", follow.close() == 0)
    boot = lambda: subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True, text=True)
    boot()
    ok("G5", "if stopped by the user, it is not started during boot", not left() and state()["run"] == "off", left())
    asked("hold")
    asked("stop")
    r = asked("start")
    ok("G5", "if started by the user, it is", r == (0, []) and usable())
    bpfroute("stop")
    os.unlink(HOME + "/wanted")
    boot()
    ok("G5", "also if the user has not selected anything", usable() and state()["run"] == "on")
    asked("stop")
    os.rename(PROPERTIES, PROPERTIES + "-")
    r = asked("start")
    ok("G5", "init does not know the service: down", code(r) == "down" and state()["run"] == "down" and code(asked("start")) == "down" and not left(), (r, state()))
    ok("G5", "the state of the network is unknown then", state()["net"] is None, state())
    os.rename(PROPERTIES + "-", PROPERTIES)
    os.unlink(HOME + "/run/unknown")
    write(MODULE + "/disable", "")
    ok("G5", "also if the module is disabled", state()["run"] == "down" and code(asked("start")) == "down")
    os.unlink(MODULE + "/disable")
    ok("G5", "and it can be started when the module is enabled", asked("start") == (0, []) and usable())
    text = open(HOME + "/bpfroute.conf").read()
    asked("stop")
    write(HOME + "/bpfroute.conf", text.replace("final -> proxy", "final -> nowhere"))
    ok("G5", "with an invalid configuration, an error is reported and it is not started", code(asked("start")) == "config" and not left(), left())
    bpfroute("start")
    ok("G5", "if it is started anyway, the state is bad", wait_for("bad", lambda: state()["run"] == "bad" and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED", 8), state())
    write(HOME + "/bpfroute.conf", text)
    bpfroute("reload")
    ok("G5", "and on after the correction", wait_for("on", lambda: state()["run"] == "on", 15) and usable())


@case("G6")
def locked():
    ok("G6", "the service", managed())
    asked("stop")
    write("/run/key", open(APP_KEY).read())
    os.unlink(APP_KEY)
    world.phone.set(UNLOCKED, "false")
    cap.packets()
    os.unlink(HOME + "/wanted")
    p = subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True, text=True)
    s = wait_for("it", lambda: state()["run"] == "on", 15) and state()
    ok("G6", "it runs without the key before the phone is unlocked", s and s["key"] == "locked", (p, s, log()[-1500:]))
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 2) for f in (4, 6)]
    ok("G6", "proxied traffic is rejected, without direct packets", got == ["error ECONNREFUSED"] * 2 and not cap.packets(WEB[4], WEB[6]), got)
    stays = Held(NETWORK, WEB[4])
    ok("G6", "other traffic works", direct(4, app(NETWORK, tcp, WEB[4])) and direct(4, app(10090, tcp, WEB[4], 80)))
    heard()
    got = query(ITSELF, "near.example", net=UP), app(ITSELF, udp, NEAR[4], 123, 5, True)
    asked_ = heard()
    ok("G6", "system traffic is treated like that of apps, and no names are resolved", not isinstance(got[0], bytes) and got[1] == "error ECONNREFUSED" and not asked_, (got, asked_))
    ok("G6", "a server cannot be configured yet", code(asked("server", "set", input=server_is())) == "locked")
    world.phone.set(UNLOCKED, "false")
    time.sleep(1)
    ok("G6", "changes of other properties have no effect", state()["key"] == "locked" and pids("unlocked"))
    shutil.copy("/run/key", APP_KEY)
    os.chown(APP_KEY, APP_UID, APP_UID)
    os.chmod(APP_KEY, 0o600)
    world.phone.set(UNLOCKED, "true")
    ok("G6", "after unlocking, the proxy works without intervention", usable() and state()["key"] == "ok", (state(), log()[-1500:]))
    ok("G6", "direct connections are not closed", stays.alive() and not pids("unlocked"))
    os.chmod(APP_KEY, 0o644)
    r = bpfroute("check")
    ok("G6", "a key that others can read is rejected", r[0] and "readable or writable by others" in r[1], r)
    os.unlink(APP_KEY)
    r = bpfroute("reload")
    ok("G6", "a key deleted by the app is reported as missing", wait_for("missing", lambda: (state()["run"], state()["key"]) == ("on", "missing"), 15) and wait_for("held", lambda: app(PROXIED, tcp, WEB[4], 443, 5, 2) == "error ECONNREFUSED", 5), (r, state()))
    r = asked("server", "set", input=server_is())
    ok("G6", "it can be configured again", r == (0, []) and usable(), r)


@case("G7")
def rules_shown():
    ok("G7", "the service", managed())
    routes("no-network com.example.refused@0", "direct com.tencent.mm@0", "direct com.tencent.mm@10")
    r, lines = asked("rules")
    texts = [(l["text"], l["kind"]) for l in lines[1:]]
    want = [("app(com.example.refused) -> reject", "app"), (FIXED[2], "dns"), (FIXED[3], "exempt"), ("app(com.tencent.mm) -> direct", "app"), ("app(com.tencent.mm@10) -> direct", "app"), ("final -> proxy", "final")]
    ok("G7", "all rules in order, with a separate entry for each app", r == 0 and texts == want and [l["n"] for l in lines[1:]] == list(range(1, 7)), lines)
    gen = lines[0]["gen"]
    ok("G7", "the ID only depends on the rules", asked("rules")[1][0]["gen"] == gen)
    routes("no-network com.example.refused@0", "direct com.tencent.mm@10", "direct com.tencent.mm@0")
    ok("G7", "it changes with their order", asked("rules")[1][0]["gen"] != gen)
    routes("no-network com.example.refused@0", "direct com.tencent.mm@0", "direct com.tencent.mm@10")
    ok("G7", "the same rules have the same ID", asked("rules")[1][0]["gen"] == gen)
    write(HOME + "/bpfroute.conf", open(HOME + "/bpfroute.conf").read().replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	dport(123) -> direct\n"))
    bpfroute("reload")
    ok("G7", "rules added by the user are marked", wait_for("it", lambda: [l for l in asked("rules")[1] if l.get("kind") == "conf"] == [{"t": "rule", "n": 4, "text": "dport(123) -> direct", "kind": "conf"}], 10), asked("rules"))


@case("G14")
def options():
    """The connectivity check is a setting of Android, represented by a file
    here."""
    clean()
    app_there()
    ok("G14", "without the system, the state of the connectivity check is unknown", asked("options") == (0, [{"t": "options", "network-check": None, "proxy-dns": "1.1.1.1"}]), asked("options"))
    write("/system/bin/cmd", """#!/bin/busybox sh
f=/run/captive_portal_mode
case "$*" in
"settings get global captive_portal_mode") cat $f 2>/dev/null || echo null ;;
"settings put global captive_portal_mode 0") echo 0 > $f ;;
"settings delete global captive_portal_mode") rm -f $f; echo "Deleted 1 rows" ;;
esac
""", 0o755)
    shown = lambda: asked("options")[1][0]["network-check"]
    put = lambda *lines: asked("options", "set", input=lines_of(*lines))
    ok("G14", "the check is enabled by default", shown() is True, shown())
    r = put("network-check off")
    ok("G14", "it can be disabled before a server is configured", r == (0, []) and shown() is False, (r, shown()))
    asked("server", "set", input=server_is()), asked("start")
    ok("G14", "the server does not change it", usable() and shown() is False)
    old = parts()
    r = put("network-check on")
    ok("G14", "the default of Android removes the setting", r == (0, []) and shown() is True and not os.path.exists("/run/captive_portal_mode") and parts() == old, (r, shown()))
    was = open(HOME + "/bpfroute.conf").read()
    for what, given in (("incomplete input", lines_of("network-check off", end=False)), ("an unknown word", lines_of("wan off")), ("an option of version 0.1.0", lines_of("lan on")), ("an invalid value", lines_of("network-check maybe")),
                        ("twice", lines_of("network-check off", "network-check off"))):
        r = asked("options", "set", input=given)
        ok("G14", f"{what}: syntax", code(r) == "syntax" and shown() is True, r)
    write("/system/bin/cmd", "#!/bin/busybox sh\n", 0o755)
    r = put("network-check off", f"proxy-dns {OWN[4]}")
    ok("G14", "a failure of the system is reported, and nothing is changed", code(r) == "failed" and open(HOME + "/bpfroute.conf").read() == was, r)
    os.unlink("/system/bin/cmd")


@case("G21")
def lan_of_an_app():
    gw = NETS[UP]["gw"][4]
    near = lambda uid=PROXIED: app(uid, tcp, gw).startswith(f"from {me(4)} ")
    lan = lambda: asked("routes")[1][0]["lan"]
    clean()
    app_there()
    r = routes("direct com.tencent.mm@0", "lan com.example.app@0")
    ok("G21", "it can be configured before a server", r == (0, []) and lan() == ["com.example.app@0"] and [a["app"] for a in asked("routes")[1][0]["apps"]] == ["com.tencent.mm@0"], (r, asked("routes")))
    r = asked("server", "set", input=server_is()), asked("start")
    ok("G21", "and applies with the server", r == ((0, []),) * 2 and usable() and near() and lan() == ["com.example.app@0"], r)
    old = parts()
    routes()
    ok("G21", "by default, the LAN is only reached through the proxy", app(PROXIED, tcp, gw).startswith(f"from {gw} ") and app(PROXIED, ping, gw).startswith("error"), app(PROXIED, tcp, gw))
    pid, visit = listens(PROXIED)
    ok("G21", "and its devices cannot connect to the app", app(0, visit).startswith("error"))
    far, other, there = Held(PROXIED, WEB[4]), Held(SECOND, WEB[4]), Held(PROXIED, gw)
    r = routes("lan com.example.app@0")
    ok("G21", "allowed for one app when the command returns", r == (0, []) and near() and app(PROXIED, ping, gw).startswith("answered"), r)
    cap.packets()
    app(PROXIED, multicast)
    ok("G21", "including discovery", cap.packets(MDNS))
    ok("G21", "and connections from its devices", app(0, visit) == "echo ")
    os.kill(pid, signal.SIGKILL)
    ok("G21", "its other traffic still uses the proxy", by_proxy(4, app(PROXIED, tcp, WEB[4])) and by_proxy(6, app(PROXIED, tcp, WEB[6])))
    ok("G21", "another app cannot access the LAN", app(SECOND, tcp, gw).startswith(f"from {gw} "))
    ok("G21", "only connections that are routed differently are closed", far.alive() and other.alive() and not there.alive() and parts() == old, (far.alive(), other.alive(), there.alive()))
    shown = asked("rules")[1]
    n = [l["n"] for l in shown if (l.get("text"), l.get("kind")) == ("app(com.example.app) && daddr(@lan) -> direct", "lan")]
    flow = [l for l in asked("flows", "--follow")[1] if l["t"] == "begin" and l["dst"] == gw and l["out"] == 0]
    ok("G21", "the rule is shown for the app, and referenced by its connections", len(n) == 1 and flow and {f["rule"] for f in flow} == set(n), (shown, flow))
    r = routes("proxy com.example.app@0", "lan com.example.app@0", "lan com.example.app@10", "lan com.android.phone@0", default="direct")
    ok("G21", "also if the app uses the proxy because of its own outbound", r == (0, []) and wait_for("the proxy", lambda: by_proxy(4, app(PROXIED, tcp, WEB[4], 80, 5, 2))) and near(), r)
    r = routes("lan com.example.app@10", "lan com.android.phone@0")
    ok("G21", "for another user and for system apps", r == (0, []) and usable(SECOND) and near(1010123) and near(RADIO) and not near(), r)
    for route, inside, outside in (("no-network", "error ECONNREFUSED", "error ECONNREFUSED"), ("lan-only", f"from {me(4)} ", "error ECONNREFUSED"), ("direct", f"from {me(4)} ", f"from {me(4)} ")):
        r = routes(f"{route} com.example.app@0", "lan com.example.app@0")
        got = app(PROXIED, tcp, gw), app(PROXIED, tcp, WEB[4])
        ok("G21", f"{route}: kept, but without effect", r == (0, []) and lan() == ["com.example.app@0"] and got[0].startswith(inside) and got[1].startswith(outside), (r, got))
    was = asked("routes")
    r = asked("routes", "set", input=lines_of("default proxy", "lan com.example.app@0", "lan com.example.app@0"))
    ok("G21", "the same app twice: syntax", code(r) == "syntax" and asked("routes") == was, r)


def of_version_0_1_0(text):
    """The same configuration as version 0.1.0 wrote it."""
    for new, old in (("# Format 3,", "# Format 2,"), (f"	{FIXED[0]}\n", "	app(@block) -> reject\n"), ("	app no-network { file(no-network.list) }\n", "	app block { file(block.list) }\n"),
                     (f"	{FIXED[4]}\n", ""), (LAN_SET, ""), ("	app lan { file(lan.list) }\n", "")):
        assert new in text, new
        text = text.replace(new, old)
    return text


@case("G22")
def update_from_0_1_0():
    every = "	daddr(@lan) -> direct\n"
    gw = NETS[UP]["gw"][4]
    ok("G22", "the service", managed())
    routes("direct com.tencent.mm@0", "lan-only com.example.second@0", "no-network com.example.app@0", "no-network com.example.refused@0")
    text = open(HOME + "/bpfroute.conf").read()
    old = of_version_0_1_0(text)
    lists = {name: open(HOME + "/" + name).read() for name in os.listdir(HOME) if name.endswith(".list") and name != "lan.list"}
    # rejected apps, and those that also see no network
    lists["block.list"] = lists["no-network.list"]
    lists["no-network.list"] = "com.example.refused@0\n"
    mine = "	# mine\n	daddr(@lan) && dport(9999) -> reject\n"
    more = LAN_SET.replace(" }", " 198.18.0.0/15 }")
    exempt = f"	{FIXED[3]}\n"
    into = lambda text, rules, set_="": text.replace(exempt, exempt + rules).replace("set {\n", "set {\n" + set_)

    def update(given, by="renew"):
        clean(given)
        for name, content in lists.items():
            write(HOME + "/" + name, content)
        app_there()
        write(APP_KEY, KEY + "\n")
        new_log()
        r = bpfroute(by)
        return r, open(HOME + "/bpfroute.conf").read()
    for what, given, want in (("without LAN access", old, text),
                              ("with LAN access for all apps, which is removed", into(old, every, LAN_SET), text),
                              ("with a rule and an address added by the user, which are kept", into(old, every + mine, more), text.replace(f"	{FIXED[4]}\n", f"	{FIXED[4]}\n" + mine).replace(LAN_SET, more))):
        r, now = update(given)
        ok("G22", f"a configuration {what}", r[0] == 0 and now == want and open(HOME + "/bpfroute.conf.old").read() == given, (r, now))
        got = asked("routes")[1][0]
        ok("G22", "with the same outbounds, rejected apps without network, and no app with LAN access", [(a["app"], a["route"]) for a in got["apps"]] == [("com.example.app@0", "no-network"), ("com.example.refused@0", "no-network"), ("com.example.second@0", "lan-only"), ("com.tencent.mm@0", "direct")] and got["lan"] == [], got)
    ok("G22", "the conversion is logged", "converted the configuration to the format of this version" in log(), log())
    was = open(HOME + "/bpfroute.conf").read(), os.stat(HOME + "/bpfroute.conf").st_ino
    r = bpfroute("renew")
    ok("G22", "it is only converted once", (open(HOME + "/bpfroute.conf").read(), os.stat(HOME + "/bpfroute.conf").st_ino) == was, r)
    broken = old.replace(f"	{FIXED[2]}\n", "")
    r, now = update(broken)
    ok("G22", "a file without the required rules is not changed, which is logged", now == broken and "was changed by hand and cannot be converted" in log() and not os.path.exists(HOME + "/bpfroute.conf.new") and code(routes()) == "custom" and os.path.exists(HOME + "/block.list"), (r, now, log()))
    r, now = update(PHONE)
    ok("G22", "a file written by the user is not changed", now == PHONE and "convert" not in log(), (r, log()))
    clean()
    write(HOME + "/default", "direct\nlan\n1.1.1.1\n")
    write(HOME + "/block.list", "com.example.app@0\n")
    r = bpfroute("renew")
    got = asked("routes")[1][0]
    ok("G22", "settings without a server are kept", (got["default"], got["apps"], got["lan"]) == ("direct", [{"app": "com.example.app@0", "route": "no-network"}], []) and asked("options")[1][0]["proxy-dns"] == PUBLIC, (r, got))
    r, now = update(old, by="boot")
    ok("G22", "it is also converted at boot, if the phone was restarted after the update", now == text and usable(10130) and app(10130, tcp, gw).startswith(f"from {gw} ") and direct(4, app(WECHAT, tcp, WEB[4])) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED", (r, now, log()[-1500:]))


@case("G16")
def who_knows_the_names():
    """Resolver used through the proxy for the names requested by proxied apps.
    """
    clean()
    app_there()
    shown = lambda: asked("options")[1][0]["proxy-dns"]
    put = lambda *lines: asked("options", "set", input=lines_of(*lines))
    ask = lambda: isinstance(query(PROXIED, "web.example", net=UP), bytes) and sorted({l.split()[1] for l in heard() if "web.example" in l})
    ok("G16", "the default is 1.1.1.1", shown() == PUBLIC, shown())
    r = put(f"proxy-dns {OWN[4]}")
    ok("G16", "it can be configured before a server", r == (0, []) and shown() == OWN[4], (r, shown()))
    routes("direct com.tencent.mm@0", default="direct")
    ok("G16", "it is kept when the outbounds are changed", shown() == OWN[4] and asked("routes")[1][0]["default"] == "direct", open(HOME + "/default").read())
    routes("direct com.tencent.mm@0")
    r = asked("server", "set", input=server_is()), asked("start")
    text = open(HOME + "/bpfroute.conf").read()
    ok("G16", "the configuration for the server contains it", r == ((0, []),) * 2 and f"		dns = {OWN[4]}\n" in text and shown() == OWN[4] and usable(), (r, text))
    heard()
    query(PROXIED, "web.example", net=UP)
    what = [l for l in heard() if "web.example" in l]
    ok("G16", "only this resolver is used, through the proxy", what and all(l.startswith(f"dns {OWN[4]} ") and not l.endswith((f" from {me(4)}", f" from {me(6)}")) for l in what), what)
    ok("G16", "its responses are cached", ask() == [])
    stays = Held(WECHAT, WEB[4])
    r = put(f"proxy-dns {OWN[6]}")
    now = open(HOME + "/bpfroute.conf").read()
    ok("G16", "another resolver: nothing else is changed in the file", r == (0, []) and shown() == OWN[6] and now == text.replace(f"		dns = {OWN[4]}\n", f"		dns = {OWN[6]}\n"), (r, now))
    usable()
    heard()
    r = query(PROXIED, "web.example", net=UP)
    what = [l for l in heard() if "web.example" in l]
    ok("G16", "it is used, and responses of the previous one are not cached", isinstance(r, bytes) and what and all(l.startswith(f"dns {OWN[6]} ") for l in what), (r, what, log()[-1500:]))
    ok("G16", "direct connections are not closed, and their names are resolved by the network", stays.alive() and isinstance(query(WECHAT, "web.example", net=UP), bytes) and not [l for l in heard() if OWN[6] in l])
    old = parts()
    ok("G16", "setting the same value has no effect", put(f"proxy-dns {OWN[6]}") == (0, []) and parts() == old)
    r = asked("server", "set", input=server_is(SERVER[4]))
    ok("G16", "it is kept with another server", r == (0, []) and shown() == OWN[6], (r, shown()))
    asked("server", "set", input=server_is())
    r = put(f"proxy-dns {MUTE}")
    ok("G16", "a resolver that does not respond", r == (0, []) and shown() == MUTE and usable(), (r, shown()))
    heard()
    r = query(PROXIED, "video.example", net=UP)
    what = [l for l in heard() if "video.example" in l]
    ok("G16", "if it does not respond, there is no response and no other resolver is used", not isinstance(r, bytes) and what and all(l.startswith(f"dns {MUTE} ") for l in what), (r, what))
    was = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", was.replace(f"dns = {MUTE}", f"dns = {OWN[4]}, [{OWN[6]}]:53  # mine"))
    ok("G16", "the first one of several is shown", shown() == OWN[4], shown())
    r = put(f"proxy-dns {PUBLIC}")
    ok("G16", "it replaces all of them, and the comment is kept", r == (0, []) and open(HOME + "/bpfroute.conf").read() == was.replace(f"dns = {MUTE}", f"dns = {PUBLIC}  # mine"), open(HOME + "/bpfroute.conf").read())
    was = open(HOME + "/bpfroute.conf").read()
    for what, dns in (("a name", "dns.example"), ("a port", OWN[4] + ":53"), ("an address of this phone", "127.0.0.1"), ("a group", "ff02::fb"), ("an invalid address", "::"), ("a link-local address", ROUTER)):
        r = put(f"proxy-dns {dns}")
        ok("G16", f"{what} is rejected", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)
    r = put(f"proxy-dns {OWN[4]}", f"proxy-dns {OWN[6]}")
    ok("G16", "two are rejected", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)


@case("G15")
def who_knows_the_server():
    """Resolver selected by the user for the server name. No other one may be
    used."""
    ok("G15", "the service", managed())
    was = open(HOME + "/bpfroute.conf").read()
    shown = lambda: asked("server")[1][0]
    by = lambda name, dns=None: server_is(name, dns=dns)
    for what, dns in (("a name", "dns.example"), ("a port", OWN[4] + ":53"), ("nothing", ""), ("an address of this phone", "127.0.0.1"), ("an IPv6 address of this phone", "::1"), ("a group", "224.0.0.251"), ("a group, IPv6", "ff02::fb"), ("all", "255.255.255.255"), ("an invalid address", "0.0.0.0"), ("a link-local address", ROUTER)):
        r = asked("server", "test", input=by("ss.example", dns))
        ok("G15", f"{what} is rejected", code(r) == "syntax", r)
    r = asked("server", "set", input=lines_of("host ss.example", "port 8443", f"dns {OWN[4]}", f"dns {OWN[6]}", f"key {KEY}"))
    ok("G15", "two are rejected, and nothing has changed", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)

    r = asked("server", "test", input=by("private.example"))
    ok("G15", "the network does not resolve this name", code(r) == "unresolved", r)
    open("/run/first_mute", "w").close()
    r = asked("server", "test", input=by("ss.example"))
    os.unlink("/run/first_mute")
    ok("G15", "if the first resolver of the network does not respond, the second one is used", code(r) is None, r)
    open("/run/slow_netd", "w").close()
    began = time.monotonic()
    r = asked("server", "test", input=by("ss.example"))
    os.unlink("/run/slow_netd")
    ok("G15", "if no resolver of the network responds, there is a timeout", code(r) == "unresolved" and time.monotonic() - began < 9, (r, time.monotonic() - began))
    for f in (4, 6):
        heard()
        r = asked("server", "test", input=by("private.example", OWN[f]))
        what = heard()
        ok("G15", f"IPv{f}: the configured resolver does, and is the only one used, directly", code(r) is None and sorted(l for l in what if "private" in l) == [f"dns {OWN[f]} udp private.example {k} from {me(f)}" for k in (1, 28)], (r, what))
    for name, holds in (("forged", lambda l: True), ("alias", lambda l: True), ("lost", lambda l: sum("udp lost" in x for x in l) == 4), ("cut", lambda l: sum("tcp cut" in x for x in l) == 2)):
        heard()
        r = asked("server", "test", input=by(name + ".example", OWN[4]))
        what = heard()
        ok("G15", {"forged": "invalid responses are ignored", "alias": "a CNAME", "lost": "a lost query is sent again", "cut": "a truncated response is requested again over TCP"}[name], code(r) is None and holds(what), (r, what))
    for what, dns in (("a resolver that does not respond", MUTE), ("no host at this address", MOVED[4]), ("a resolver that does not know the name", OWN[4])):
        heard()
        began = time.monotonic()
        r = asked("server", "test", input=by("none.example" if dns == OWN[4] else "ss.example", dns))
        ok("G15", f"{what}: unresolved, and no other resolver is used", code(r) == "unresolved" and time.monotonic() - began < 5 and not [l for l in heard() if "example" in l and f"dns {dns}" not in l], (r, time.monotonic() - began))
    ok("G15", "none of these has changed anything", open(HOME + "/bpfroute.conf").read() == was and shown()["dns"] is None)

    heard()
    r = asked("server", "set", input=by("private.example", OWN[4]))
    now = open(HOME + "/bpfroute.conf").read()
    block = f"	server-dns {{\n		type = direct\n		dns = {OWN[4]}\n	}}\n"
    want = was.replace("server = ss.example", "server = private.example").replace("server_resolver = direct", "server_resolver = server-dns").replace("	}\n}\n\nset {", "	}\n" + block + "}\n\nset {").replace(f"port = {port_in(was)}", f"port = {port_in(now)}")
    ok("G15", "it is accepted, and nothing else is changed in the file", r == (0, []) and now == want, (r, now))
    ok("G15", "it is shown", shown()["host"] == "private.example" and shown()["dns"] == OWN[4], shown())
    ok("G15", "the proxy works", usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (state(), log()[-1500:]))
    what = [l for l in heard() if "private" in l]
    ok("G15", "the server name is only resolved there", what and all(l.startswith(f"dns {OWN[4]} ") and l.endswith(f" from {me(4)}") for l in what), what)
    ok("G15", "names requested by apps are not", isinstance(query(PROXIED, "web.example", net=UP), bytes) and not [l for l in heard() if OWN[4] in l and "web.example" in l])
    r = routes("direct com.tencent.mm@0")
    ok("G15", "it is kept when another option is changed", r == (0, []) and shown()["dns"] == OWN[4] and usable() and asked("server", "adopt") == (0, []) and shown()["dns"] == OWN[4], (r, shown()))

    r = asked("server", "set", input=by("ss.example", OWN[6]))
    text = open(HOME + "/bpfroute.conf").read()
    ok("G15", "another resolver replaces it", r == (0, []) and shown()["dns"] == OWN[6] and text.count("server-dns {") == 1 and usable(), (r, text))
    said = len(log())
    heard()
    open("/run/moved", "w").close()
    default(UP)
    ok("G15", "the name is resolved again after a network change", wait_for("the new address", lambda: any("changed to " + a in log()[said:] for a in MOVED.values()), 20) and not [l for l in heard() if "ss.example" in l and f"dns {OWN[6]}" not in l], log()[-1500:])
    os.unlink("/run/moved")
    default(UP)

    r = asked("server", "set", input=by("private.example", MUTE))
    ok("G15", "if it does not respond, this is the state", r == (0, []) and wait_for("the state", lambda: state()["server"] == "unresolved", 10) and shown()["dns"] == MUTE, (r, state()))
    ok("G15", "and no other resolver is used", wait_for("the query", lambda: any("private" in l for l in heard()), 40) and not [l for l in heard() if "private" in l and MUTE not in l])
    r = asked("server", "set", input=by(SERVER[4], OWN[4]))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "a server address does not need a resolver", r == (0, []) and shown()["dns"] is None and "server-dns" not in now and usable(), (r, now))
    r = asked("server", "set", input=by("ss.example"))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "removing it restores the file", r == (0, []) and now.replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", ""), now)

    # lines added by the user
    own = PHONE.replace("	vps {", f"	names {{\n		type = direct\n		dns = {OWN[4]}, {MUTE}:5353\n	}}\n	vps {{").replace("server_resolver = direct", "server_resolver = names").replace("ss.example", "private.example")
    clean(own)
    app_there()
    start(own)
    ok("G15", "a file with its own resolver", usable() and shown()["dns"] == OWN[4], (shown(), log()[-1500:]))
    r = asked("server", "adopt")
    text = open(HOME + "/bpfroute.conf").read()
    ok("G15", "is adopted with it", r == (0, []) and block in text and shown()["dns"] == OWN[4] and usable(), (r, text))
    text = text.replace("		dns = original\n", f"		dns = {PUBLIC}\n")
    write(HOME + "/bpfroute.conf", text)
    r = asked("server", "set", input=by("ss.example"))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "with original, the resolver of the network is used, also if another one is configured for direct names", r == (0, []) and "	server-dns {\n		type = direct\n		dns = original\n	}\n" in now and shown()["dns"] is None and usable(), (r, now))


@case("G17")
def asked_by_tls():
    """Encrypted resolvers (DoT and DoH) for the server name, and another
    resolver for their host names."""
    ok("G17", "the service", managed())
    text = lambda: open(HOME + "/bpfroute.conf").read()
    was = text()
    shown = lambda: [asked("server")[1][0][k] for k in ("dns", "dns-resolver")]

    def by(dns, knows=None, name="private.example"):
        more = [f"dns-resolver {knows}"] if knows else []
        return lines_of(f"host {name}", "port 8443", f"dns {dns}", *more, f"key {KEY}")

    def blocks(dns, resolver=None, knows=None):
        b = f"	server-dns {{\n		type = direct\n		dns = {dns}\n" + (f"		server_resolver = {resolver}\n" if resolver else "") + "	}\n"
        return b + (f"	server-dns-resolver {{\n		type = direct\n		dns = {knows}\n	}}\n" if knows else "")

    for dns in ("tls://", "tls:///", "tls://dns.example/", "tls://dns.example/x", "tls://dns.example:0", "tls://dns.example:65536", "tls://dns.example:", "tls://dns.example:853x",
                "tls://127.0.0.1", "tls://[::1]", "tls://::1", "tls://[1.1.1.1]", "tls://[fe80::1]", "tls://a b", "tls://-.!", "https://dns.example", "https://dns.example:443", "https:///dns-query",
                "https://224.0.0.1/dns-query", "https://dns.example/a=b", "https://dns.example/{?dns}", "https://dns.example/a#b", "https://dns.example/a->b", "http://dns.example/dns-query",
                "quic://dns.example", "HTTPS://dns.example/dns-query", "https://me@dns.example/dns-query", "https://" + "a" * 60 + ".example/" + "a" * 200):
        r = asked("server", "set", input=by(dns))
        ok("G17", f"{dns[:40]} is rejected", code(r) == "syntax", r)
    for knows in ("dns.example", OWN[4] + ":53", "127.0.0.1", "tls://" + OWN[4]):
        r = asked("server", "set", input=by("tls://dns.example", knows))
        ok("G17", f"{knows} is rejected as a resolver for host names", code(r) == "syntax", r)
    ok("G17", "nothing has changed", text() == was)

    for dns, knows, want in (
            (f"tls://{OWN[4]}", None, blocks(f"tls://{OWN[4]}")),
            (f"https://[{OWN[6]}]:8443/dns-query", None, blocks(f"https://[{OWN[6]}]:8443/dns-query")),
            ("tls://dns.example:8853", None, blocks("tls://dns.example:8853", "direct")),
            ("https://dns.example/dns-query", OWN[4], blocks("https://dns.example/dns-query", "server-dns-resolver", OWN[4])),
            ("https://dns.example/dns-query", OWN[6], blocks("https://dns.example/dns-query", "server-dns-resolver", OWN[6]))):
        r = asked("server", "set", input=by(dns, knows))
        now = text()
        ok("G17", f"{dns}, {knows}: only written to this part of the file", r == (0, []) and now.count("server-dns {") == 1 and now.replace(want, "").replace("private.example", "ss.example").replace("server_resolver = server-dns", "server_resolver = direct").replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", ""), (r, now))
        ok("G17", "it is shown", shown() == [dns, knows], shown())
        ok("G17", "it is kept when another option is changed", routes("direct com.tencent.mm@0") == (0, []) and asked("server", "adopt") == (0, []) and shown() == [dns, knows] and want in text(), text())
        ok("G17", "it is removed from the displayed log", not any(l in bpfroute("log")[1] for l in ("dns.example", OWN[4], OWN[6])))
    r = asked("server", "set", input=by(f"tls://{OWN[4]}", OWN[6]))
    ok("G17", "an address does not need a resolver", r == (0, []) and shown() == [f"tls://{OWN[4]}", None], (r, shown()))
    r = asked("server", "set", input=by("https://dns.example/dns-query", OWN[4], name="ss.example"))
    text_direct = text().replace("		dns = original\n", f"		dns = {PUBLIC}\n")
    write(HOME + "/bpfroute.conf", text_direct)
    r = asked("server", "set", input=by("tls://dns.example"))
    ok("G17", "the name is resolved by the network, also if another resolver is configured for direct names", r == (0, []) and blocks("tls://dns.example", "server-dns-resolver", "original") in text() and shown() == ["tls://dns.example", None], (r, text()))
    write(HOME + "/bpfroute.conf", text().replace(f"		dns = {PUBLIC}\n", "		dns = original\n", 1))
    r = asked("server", "set", input=server_is("ss.example"))
    now = text()
    ok("G17", "removing it restores the file", r == (0, []) and now.replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", "") and shown() == [None, None] and usable(), now)

    # with certificate validation
    trusted()
    reason = lambda r: r[1][-1].get("reason") if r[1] else r
    for f in (4, 6):
        for how, dns in (("tls", f"tls://{OWN[f]}" if f == 4 else f"tls://[{OWN[f]}]"), ("https", f"https://{OWN[f]}/dns-query" if f == 4 else f"https://[{OWN[f]}]/dns-query")):
            heard()
            r = asked("server", "test", input=by(dns))
            what = [l for l in heard() if "private" in l]
            ok("G17", f"IPv{f}, {how}: only this resolver is used, directly, without unencrypted queries", code(r) is None and sorted(what) == [f"dns {OWN[4]} {how} private.example {k} from {me(f)}" for k in (1, 28)], (r, what))
    for dns, knows in (("tls://dns.example", OWN[4]), ("https://dns.example/dns-query", OWN[6]), ("tls://dns.example", None)):
        heard()
        r = asked("server", "test", input=by(dns, knows))
        what = heard()
        named = {l.split()[1] for l in what if "dns.example" in l and l.startswith("dns ")}
        ok("G17", f"{dns}: its host name is resolved by {knows or 'the network'}", code(r) is None and named <= ({knows} if knows else set(NETS[UP]["gw"].values())) and named and not [l for l in what if "private" in l and " udp " in l], (r, what))
    for what, dns, knows, name, why in (
            ("an untrusted certificate", f"tls://{OWN[4]}:8853", None, "private.example", "certificate"),
            ("a certificate for another name", "tls://other.example", OWN[4], "private.example", "certificate-name"),
            ("no response", f"tls://{OWN[4]}:8854", None, "private.example", "silent"),
            ("no host at this address", f"tls://{MOVED[4]}", None, "private.example", "unreachable"),
            ("no support for HTTP/2", f"https://{OWN[4]}:853/dns-query", None, "private.example", "http"),
            ("it does not know the name", f"https://{OWN[4]}/dns-query", None, "none.example", "no-name"),
            ("its host name does not exist", "tls://absent.example", OWN[4], "private.example", "bootstrap.no-name"),
            ("the resolver for its host name does not respond", "tls://dns.example", MUTE, "private.example", "bootstrap.silent")):
        heard()
        began = time.monotonic()
        r = asked("server", "test", input=by(dns, knows, name))
        ok("G17", f"{what}: {why}", code(r) == "unresolved" and reason(r) == why and time.monotonic() - began < 9, (r, time.monotonic() - began))
        ok("G17", "and no other resolver is used", not [l for l in heard() if name in l and " https " not in l])
    clock = time.clock_gettime(time.CLOCK_REALTIME)
    for years, why in ((20, "certificate-expired"), (-5, "certificate-early")):
        time.clock_settime(time.CLOCK_REALTIME, clock + years * 31556952)
        r = asked("server", "test", input=by(f"tls://{OWN[4]}"))
        time.clock_settime(time.CLOCK_REALTIME, clock)
        ok("G17", f"the clock is {abs(years)} years {'fast' if years > 0 else 'slow'}: {why}", code(r) == "unresolved" and reason(r) == why, r)

    heard()
    r = asked("server", "set", input=by("https://dns.example/dns-query", OWN[4]))
    ok("G17", "the proxy works with it", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok" and state()["reason"] is None, 5), (r, state(), log()[-1500:]))
    what = [l for l in heard() if "private" in l]
    ok("G17", "the server name is only resolved there", what and all(" https " in l and l.endswith((me(4), me(6))) for l in what), what)
    default(UP)
    ok("G17", "and again after a network change", wait_for("the query", lambda: any(" https private" in l for l in heard()), 20))
    r = asked("server", "set", input=by(f"tls://{OWN[4]}:8853", name="alias.example"))
    ok("G17", "if it fails, the state contains the reason", r == (0, []) and wait_for("the state", lambda: (state()["server"], state()["reason"]) == ("unresolved", "certificate"), 15), (r, state()))
    ok("G17", "and so does the log", "certificate" in bpfroute("log")[1] and "alias.example" not in bpfroute("log")[1], bpfroute("log")[1][-1500:])
    r = asked("server", "set", input=server_is("ss.example"))
    ok("G17", "it works again with another resolver", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok" and state()["reason"] is None, 5), state())

    def checked(text):
        write("/run/other.conf", text)
        return bpfroute("check", "/run/other.conf")

    names = lambda outs: checked(PHONE.replace("	vps {", outs + "	vps {").replace("server_resolver = direct", "server_resolver = names"))
    direct = "		type = direct\n"
    for what, outs, says in (
            ("a host name requires a server_resolver", "	names {\n" + direct + "		dns = tls://dns.example\n	}\n", "dns = tls://dns.example needs a server_resolver"),
            ("an address does not", "	names {\n" + direct + f"		dns = tls://{OWN[4]}\n		server_resolver = direct\n	}}\n", "takes no server_resolver"),
            ("two", "	names {\n" + direct + f"		dns = tls://{OWN[4]}, tls://[{OWN[6]}]\n	}}\n", "only one can be specified"),
            ("an encrypted resolver together with an address", "	names {\n" + direct + f"		dns = tls://{OWN[4]}, {OWN[4]}\n	}}\n", "cannot be specified with other values"),
            ("a server_resolver that needs one itself", "	other {\n" + direct + "		dns = tls://a.example\n		server_resolver = direct\n	}\n	names {\n" + direct + "		dns = tls://dns.example\n		server_resolver = other\n	}\n", "has a dns to resolve itself")):
        r = names(outs)
        ok("G17", f"in a file: {what}", r[0] and says in r[1], r)
    r = checked(PHONE.replace("	vps {", f"	names {{\n{direct}		dns = tls://{OWN[4]}\n	}}\n	vps {{").replace("app(@mine)                          -> vps", "app(@mine)                          -> names"))
    ok("G17", "in a file: for the names of apps", r[0] and "is for a server_resolver alone" in r[1], r)


@case("G8")
def activity():
    ok("G8", "the service", managed())
    routes("no-network com.example.refused@0", "direct com.tencent.mm@0")
    isinstance(query(PROXIED, "web.example", net=UP), bytes)
    app(PROXIED, tcp, WEB[4])
    app(WECHAT, asks, WEB[6])
    before = Held(PROXIED, WEB[6])
    time.sleep(1.1)
    began = time.time()
    follow = Follow("flows", "--follow")
    ok("G8", "the initial output is complete", follow.has(lambda l: l["t"] == "now"))
    first = follow.lines[:follow.lines.index({"t": "now"})]
    hello, gen = first[0], asked("rules")[1][0]["gen"]
    ok("G8", "the outbounds are printed first", hello["t"] == "hello" and hello["v"] == 1 and hello["outs"] == {"0": {"name": "direct", "type": "direct"}, "1": {"name": "proxy", "type": "shadowsocks"}, "254": {"name": "reject", "type": "reject"}}, hello)
    find = lambda lines, **want: [l for l in lines if l["t"] == "begin" and all(l[k] == v for k, v in want.items())]
    ended = lambda l: follow.has(lambda e: e["t"] == "end" and e["id"] == l["id"], 3)
    old = find(first, uid=PROXIED, proto="tcp", dst=WEB[4], dport=443)
    ok("G8", "followed by previous flows, with the domain from the DNS query", old and old[-1]["name"] == "web.example" and old[-1]["out"] == 1 and began - 30 < old[-1]["ts"] <= began and ended(old[-1])["ts"] is None, old)
    ok("G8", "with the matching rule", old and (old[-1]["rule"], old[-1]["gen"]) == (5, gen), (old, asked("rules")))
    live, dgram = find(first, dst=WEB[6], uid=PROXIED), find(first, dst=WEB[6], uid=WECHAT, proto="udp")
    ok("G8", "an open connection has no end", len(live) == 1 and live[0]["name"] is None and not ended(live[0]), live)
    ok("G8", "a datagram of an app, with its rule", dgram and dgram[0]["out"] == 0 and dgram[0]["rule"] == 4 and not ended(dgram[0]), dgram)
    ok("G8", "the oldest flow is printed first", [l["ts"] for l in first if l["t"] == "begin"] == sorted(l["ts"] for l in first if l["t"] == "begin"))
    ok("G8", "own flows and DNS queries are not printed", not find(first, uid=CLIENT_UID) and not find(first, dport=53) and not find(first, dst=SERVER[6]), first)

    new = lambda **want: follow.has(lambda l: bool(find([l], **want)) and l["id"] > max(x.get("id", 0) for x in first), 5)
    of_refused = lambda **want: follow.has(lambda l: l["t"] == "refused" and all(l[k] == v for k, v in want.items()), 5)
    app(10126, tcp, WEB[4])
    l = of_refused(uid=10126)
    ok("G8", "rejected flows are printed", l and l["out"] == 254 and l["rule"] == 1 and l["gen"] == gen and l["count"] == 1 and (l["proto"], l["dst"], l["dport"]) == ("tcp", WEB[4], 443) and abs(l["ts"] - time.time()) < 5 and l["last"] == l["ts"], l)
    for _ in range(300):
        app(10126, tcp, WEB[4])
    app(10126, asks, WEB[4])
    again = of_refused(uid=10126, count=301)
    ok("G8", "repeated attempts are one entry with a counter", again and again["id"] == l["id"] and again["ts"] == l["ts"] and again["last"] >= l["last"] and len([x for x in follow.lines if x["t"] == "refused" and x["dport"] == 443 and x["proto"] == "tcp"]) <= 2 * (again["last"] - again["ts"] + 2), (again, follow.lines[-3:]))
    ok("G8", "a datagram is a separate entry", of_refused(uid=10126, proto="udp", count=1), follow.lines[-3:])
    ok("G8", "rejected flows are not printed as connections", not new(uid=10126))
    before.s.close()
    l = ended(live[0])
    ok("G8", "the end of the open connection is printed", l and abs(l["ts"] - time.time()) < 5, l)

    def and_stays(f, *args):
        got = f(*args)
        time.sleep(2.5)
        return got
    whole = lambda: app(ITSELF, tcp, WEB[4], 80)
    with open("/proc/self/cmdline") as f:
        name = f.read().split("\0")[0]
    for uid, f, port in ((ITSELF, tcp, 80), (10130, tcp, 80), (10130, udp, 853)):
        app(uid, and_stays, f, WEB[4], port)
        l = new(uid=uid, dport=port)
        ok("G8", f"the process, for user {uid}, {f.__name__}", l and l["process"] == name and l["for_uid"] is None and l["out"] == 1, l)
    whole()
    l = new(uid=ITSELF, dport=80, process=None)
    ok("G8", "a process that has exited has no name", l, follow.lines[-3:])
    held = Held(SECOND, WEB[4], whom=PROXIED)
    l = new(uid=SECOND)
    ok("G8", "the app on whose behalf another app connects", l and l["for_uid"] == PROXIED and l["process"] is None and l["out"] == 1, l)
    routes("no-network com.example.second@0", "direct com.tencent.mm@0")
    ok("G8", "a connection closed by a change has ended", ended(l), l)
    app(SECOND, tcp, NEAR[4])
    l = of_refused(uid=SECOND, dst=NEAR[4])
    ok("G8", "the rules have another ID afterwards", l and l["gen"] == asked("rules")[1][0]["gen"] != gen and l["rule"] == 1, l)

    n = len(follow.lines)
    asked("flows", "clear")
    time.sleep(1.2)
    app(WECHAT, tcp, NEAR[4], 80)
    other = Follow("flows", "--follow")
    ok("G8", "after clearing, only new entries are printed", other.has(lambda l: l["t"] == "now") and {l["dst"] for l in other.lines if l["t"] == "begin"} == {NEAR[4]} and not [l for l in other.lines if l["t"] == "refused"], other.lines)
    ok("G8", "a running app follow continues", follow.has(lambda l: l.get("uid") == WECHAT and l["dst"] == NEAR[4]) and len([l for l in follow.lines if l["t"] == "hello"]) == 1, follow.lines[n:])
    ok("G8", "it exits with its input", other.close() == 0)

    routes("direct com.tencent.mm@0", default="direct")
    ok("G8", "a new configuration starts a new output", follow.has(lambda l: [x["t"] for x in follow.lines].count("hello") == 2 and [x["t"] for x in follow.lines].count("now") == 2), follow.lines[-5:])
    asked("stop")
    ok("G8", "also if the service is not running", follow.has(lambda l: l["t"] == "hello" and l["outs"] == {}) and follow.has(lambda l: [x["t"] for x in follow.lines].count("now") == 3), follow.lines[-5:])
    asked("start")
    ok("G8", "and later flows are printed", follow.has(lambda l: [x["t"] for x in follow.lines].count("hello") == 4, 10), follow.lines[-5:])
    ok("G8", "it exits as well", follow.close() == 0)


@case("G12")
def packages():
    """UID 10359 is not visible to the app itself."""
    at = "/data/app/~~yZ1==/me.weishu.kernelsu-x9Q==/base.apk"
    write(PACKAGES, """com.example.app 10123 0 /data/user/0/x default none 0 1
me.weishu.kernelsu 10359 0 /data/user/0/x default:targetSdkVersion=37 3003 0 32767 1 dev.imranr.obtainium
com.example.second 10125 0 /data/user/0/x default 3002,3003,1015 0 1
com.example.near 10126 0 /data/user/0/x default 30031,13003 0 1
com.example.uninstalled 10127 0 /data/user/0/x default 3003 0 1
com.example.cloned 10128 0 /data/user/0/x default 3003 0 1
""", 0o640)
    first = lambda path: {"app": "me.weishu.kernelsu", "uid": 10359, "path": path}
    second = lambda path: {"app": "com.example.second", "uid": 10125, "path": path}
    all_there = (0, [{"t": "packages", "apps": [first(None), second(None), *({"app": f"com.example.{n}", "uid": uid, "path": None} for n, uid in (("uninstalled", 10127), ("cloned", 10128)))]}])
    ok("G12", "if the system does not respond, all packages are printed, without paths", asked("packages") == all_there, asked("packages"))
    write("/system/bin/cmd", "#!/bin/busybox sh\nexit 1\n", 0o755)
    ok("G12", "also if its output is empty", asked("packages") == all_there, asked("packages"))
    write("/system/bin/cmd", f"#!/bin/busybox sh\necho 'package:{at}=me.weishu.kernelsu uid:10359'\nexec sleep 30\n", 0o755)
    r = asked("packages")
    ok("G12", "or incomplete", r == all_there, r)
    # system_server keeps the descriptor open for longer than the command runs
    write("/system/bin/cmd", f"""#!/bin/busybox sh
[ "$*" = "package list packages -f -U" ] && [ -p /proc/self/fd/1 ] || exit 1
echo "package:/data/app/other=me.weishu.kernelsu.more uid:10400"
i=0; while [ $i -lt 900 ]; do echo "package:/product/app/Example$i/Example$i.apk=com.example.of.the.system.n$i uid:1000"; i=$((i + 1)); done
echo "package:{at}=me.weishu.kernelsu uid:10359,1010359"
echo "package:/data/app/a=b/base.apk=com.example.second uid:10125"
echo "package:/data/app/c/base.apk=com.example.cloned uid:99910128"
sleep 20 &
""", 0o755)
    began = time.monotonic()
    r = asked("packages")
    ok("G12", "packages installed for the main user with network access, with their paths", r == (0, [{"t": "packages", "apps": [first(at), second("/data/app/a=b/base.apk")]}]) and time.monotonic() - began < 5, (r, time.monotonic() - began))
    os.unlink("/system/bin/cmd")
    write(PACKAGES, LIST, 0o640)


MARKED = "/run/marked"


def app_process(result="succeeds"):
    """Emulates NoNetwork.java. Records the checks, the requests and, on success,
    that they were applied. netd blocks the apps like RouteController's
    modifyRejectNonSecureNetworkRule()."""
    action = {"succeeds": "", "missing": "", "slow": "sleep 3", "times out": "kill -ALRM $$", "fails": "exit 1"}[result]
    write("/system/bin/app_process", f"""#!/bin/busybox sh
[ "$1 $2" = "/ NoNetwork" ] && [ -r "$CLASSPATH" ] || exit 2
shift 2
[ $# -gt 0 ] || {{ echo checked >> {MARKED}; exit {int(result == "missing")}; }}
echo "requested $*" >> {MARKED}
{action}
for change; do
	range=${{change#?}}
	uids=${{range%-*}}-${{range#*-}}
	for f in 4 6; do
		case $change in
		+*) ip2 -$f rule add pref 12000 fwmark 0/0x20000 iif lo uidrange $uids prohibit ;;
		*) ip2 -$f rule del pref 12000 uidrange $uids ;;
		esac
	done
done 2>/dev/null
echo "applied $*" >> {MARKED}
""", 0o755)


def marks(what="applied"):
    try:
        with open(MARKED) as f:
            return [l.split()[1:] for l in f if l.split()[0] == what]
    except FileNotFoundError:
        return []


def marked_uids():
    """Counts repeated requests, like ConnectivityService.handleSetRequireVpnForUids()."""
    ranges = marked_ranges()
    return sorted(uid for r in ranges for uid in range(int(r.split("-")[0]), int(r.split("-")[-1]) + 1))


def marked_ranges():
    ranges = []
    for change in (c for l in marks() for c in l):
        if change[0] == "+":
            ranges.append(change[1:])
        elif change[1:] in ranges:
            ranges.remove(change[1:])
    return ranges


def restart_system_server(count, text=LIST):
    """All marks are lost, and the list of packages is written again."""
    world.phone.set(START_COUNT, f"{count}")
    if os.path.exists(MARKED):
        os.unlink(MARKED)
    write(PACKAGES + ".new", text, 0o640)
    os.rename(PACKAGES + ".new", PACKAGES)


@case("G19", "G20")
def apps_without_network():
    ok("G19", "the service", managed())
    app_process()
    restart_system_server(0)
    old = parts()
    are = lambda *uids: lambda: marked_uids() == sorted(uids)
    ok("G19", "the interface is checked without changes", wait_for("the result", lambda: state()["no-network"] is True, 5) and len(marks("checked")) == 1 and not marks("requested"), (state(), marks("checked"), marks("requested")))
    held = Held(PROXIED, WEB[4])
    r = routes("no-network com.example.app@0", "no-network com.example.refused@10")
    ok("G19", "rejected when the command returns", r == (0, []) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED" and not held.alive() and app(1010126, tcp, WEB[4]) == "error ECONNREFUSED", r)
    ok("G19", "both apps are marked, with one request", wait_for("both", are(PROXIED, 1010126), 5) and len(marks()) == 1, marks())
    ok("G19", "listed with their outbound", [(a["app"], a["route"]) for a in asked("routes")[1][0]["apps"]] == [("com.example.app@0", "no-network"), ("com.example.refused@10", "no-network")], asked("routes"))
    ok("G19", "no process was restarted", parts() == old, (old, parts()))
    routes("no-network com.example.app@0", "proxy com.example.refused@10")
    ok("G19", "a changed app: only its mark is removed", wait_for("one", are(PROXIED), 5) and marks()[-1] == ["-1010126"], marks())
    ok("G19", "and it uses the proxy", by_proxy(4, app(1010126, tcp, WEB[4])))

    n = len(marks())
    routes("no-network com.example.app@0", default="direct")
    restarted = wait_for("the daemon", lambda: parts()[1] != old[1] and state()["run"] == "on")
    time.sleep(1)
    ok("G19", "a new daemon neither checks nor marks them again", restarted and len(marks("requested")) == n and len(marks("checked")) == 1, (marks("checked"), marks("requested")))
    restart_system_server(0, LIST.replace("com.example.app 10123", "com.example.app 10199"))
    ok("G19", "installed again with a different UID", wait_for("it", lambda: marks() == [["+10199", "-10123"]], 5), marks())
    restart_system_server(2)
    ok("G19", "after a restart of system_server, each app is marked once", wait_for("it", are(PROXIED), 5) and marks() == [["+10123"]], marks())
    restart_system_server("")
    time.sleep(1)
    ok("G19", "no request before system_server has started", not marks("requested") and not marks("checked") and state()["no-network"] is None, (marks("requested"), state()))
    restart_system_server(3)
    ok("G19", "but afterwards", wait_for("it", are(PROXIED), 5), marks())

    app_process("slow")
    routes("no-network com.example.app@0", "no-network com.example.second@0", default="direct")
    wait_for("the request", lambda: len(marks("requested")) == 2, 5)
    old = parts()
    killed(old[1])
    app_process()
    ok("G19", "the daemon is killed during a request: each app is marked once", wait_for("both", are(PROXIED, SECOND), 15) and wait_for("on", lambda: state()["run"] == "on"), (marks("requested"), marks()))
    app_process("slow")
    routes("no-network com.example.app@0", default="direct")
    wait_for("the request", lambda: marks("requested")[-1] == ["-10125"], 5)
    routes("no-network com.example.app@0", "no-network com.example.refused@0", default="direct")
    ok("G19", "changed during a request: another request follows", wait_for("it", are(PROXIED, 10126), 10), marks())

    app_process("times out")
    routes("no-network com.example.app@0", "no-network com.example.refused@0", "no-network com.example.second@0", default="direct")
    ok("G19", "a timeout is logged", wait_for("the message", lambda: "the apps are rejected, but still see a network" in log(), 5) and state()["no-network"] is True, log()[-800:])
    ok("G19", "the app is rejected nevertheless", app(SECOND, tcp, WEB[4]) == "error ECONNREFUSED")
    app_process()
    routes("no-network com.example.app@0", "no-network com.example.second@0", default="direct")
    ok("G19", "the next change corrects the marks", wait_for("it", are(PROXIED, SECOND), 5), marks())
    write(PACKAGES + ".x", "")
    os.rename(PACKAGES, PACKAGES + ".x")
    routes("no-network com.example.second@0", "no-network com.example.app@0", default="direct")
    time.sleep(1)
    ok("G19", "nothing changes if packages.list cannot be read", are(PROXIED, SECOND)(), marks())
    os.rename(PACKAGES + ".x", PACKAGES)

    asked("stop")
    ok("G19", "no marks remain when stop returns", are()() and direct(4, app(PROXIED, tcp, WEB[4])), marks())
    asked("start")
    ok("G19", "marked again after start", wait_for("both", are(PROXIED, SECOND), 15), marks())

    app_process("fails")
    routes("no-network com.example.app@0", default="direct")
    ok("G20", "an error is reported, and the marks are removed once", wait_for("the result", lambda: state()["no-network"] is False, 5) and wait_for("it", lambda: sorted(marks("requested")[-1]) == ["-10123", "-10125"], 5), (state(), marks("requested")))
    app_process()
    routes("no-network com.example.app@0", "no-network com.example.second@0", default="direct")
    ok("G20", "afterwards, marks are only removed", wait_for("it", are(), 5) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED", marks())
    app_process("missing")
    restart_system_server(4)
    ok("G20", "without the interface, no app is marked", wait_for("the check", lambda: marks("checked"), 5) and wait_for("the result", lambda: state()["no-network"] is False, 5) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED", state())
    routes("no-network com.example.app@0", default="direct")
    time.sleep(1)
    ok("G20", "and it is not checked again", len(marks("checked")) == 1 and not marks("requested"), (marks("checked"), marks("requested")))
    app_process()
    restart_system_server(5)
    ok("G20", "until system_server restarts", wait_for("it", are(PROXIED), 5) and state()["no-network"] is True, (state(), marks()))

    subprocess.run(["busybox", "sh", MODULE + "/uninstall.sh"], capture_output=True)
    ok("G19", "no marks remain when the module is removed", are()() and not os.path.exists(HOME + "/no-network.list"), marks())
    os.unlink("/system/bin/app_process")
    os.unlink(MARKED)
    world.phone.set(START_COUNT, "1")
    clean(CONF)
    start()


@case("G23")
def attempts_without_network():
    """The system blocks these apps before the programs at the uplinks see their
    traffic."""
    port = 4433
    gw = NETS[UP]["gw"][4]
    talks = lambda f, to, **options: lambda: f(to, port, timeout=2, **options)
    both = {("tcp", to): talks(tcp, to) for to in (WEB[4], WEB[6], gw)} | {("udp", to): talks(udp, to, connected=True) for to in (WEB[4], WEB[6], gw)}

    def links():
        """Programs that the daemon has attached to the route lookup."""
        r = subprocess.run(f"cat /proc/{parts()[1]}/fdinfo/*", shell=True, capture_output=True, text=True)
        return len(re.findall(r"tp_name:\tfib6?_table_lookup", r.stdout))

    def refused(uid=PROXIED):
        return {(l["proto"], l["dst"]): l for l in asked("flows", "--follow")[1] if l["t"] == "refused" and l["uid"] == uid}
    counts = lambda uid=PROXIED: {k: l["count"] for k, l in refused(uid).items()}
    ok("G23", "the service", managed())
    app_process()
    restart_system_server(0)
    wait_for("the check", lambda: state()["no-network"] is True, 5)
    ok("G23", "nothing is attached as long as there is no such app", links() == 0, links())
    routes("no-network com.example.app@0")
    ok("G23", "with the first one, the programs are attached", wait_for("them", lambda: links() == 2, 5), links())
    cap.packets()
    got = {k: app(PROXIED, f) for k, f in both.items()}
    ok("G23", "the system blocks all connections", set(got.values()) == {"error EACCES"}, got)
    seen = refused()
    ok("G23", "each of them is recorded once", {k: l["count"] for k, l in seen.items()} == {k: 1 for k in both}, seen)
    n = [l["n"] for l in asked("rules")[1] if l.get("text", "").startswith("app(com.example.app)")]
    ok("G23", "with the outbound and the rule", all((l["out"], l["rule"], l["dport"], l["for_uid"], l["name"]) == (254, n[0], port, None, None) for l in seen.values()), (n, seen))
    got = [app(PROXIED, talks(udp, WEB[f])) for f in (4, 6)], [app(PROXIED, tcp, WEB[4], port) for _ in range(20)]
    c = counts()
    ok("G23", "datagrams without a connection as well, and repeated attempts are counted", [c[k] for k in (("udp", WEB[4]), ("udp", WEB[6]), ("tcp", WEB[4]), ("tcp", WEB[6]))] == [2, 2, 21, 1], (got, c))

    def bound():
        s = socket.socket(socket.AF_INET6)
        s.bind((me(6), 0))
        s.connect((WEB[6], port))
    got = app(PROXIED, bound)
    ok("G23", "also once if the app has selected its address", got == "error EACCES" and counts()[("tcp", WEB[6])] == 2, (got, counts()))
    # the router also responds to DNS queries of the phone
    ok("G23", "no packets were sent", not cap.packets(WEB[4], WEB[6]))
    was = counts()
    here = socket.create_server(("", 0))
    inside = [app(PROXIED, lambda to=to: socket.create_connection((to, here.getsockname()[1]), 2) and "connected") for to in ("127.0.0.1", me(4))]
    got = app(PROXIED, ping, gw)
    ok("G23", "connections within the phone are possible and not recorded, nor is ping", inside == ["connected"] * 2 and got == "error EACCES" and counts() == was, (inside, got, counts()))
    got = [app(PROXIED, lambda to=WEB[f]: socket.socket(family(to), socket.SOCK_DGRAM).connect((to, 0))) for f in (4, 6)]
    ok("G23", "nor are UDP sockets connected to port 0, with which the system looks for addresses", got == ["error EACCES"] * 2 and counts() == was, (got, counts()))
    here.close()
    ok("G23", "nothing is recorded for other apps", by_proxy(4, app(SECOND, tcp, WEB[4])) and not refused(SECOND), refused(SECOND))
    asked("flows", "clear")
    ok("G23", "the records can be cleared", not refused(), refused())
    old = parts()
    routes("no-network com.example.app@0", "no-network com.example.second@10", default="direct")
    wait_for("the daemon", lambda: parts()[1] != old[1] and state()["run"] == "on")
    ok("G23", "attached again by a new daemon", wait_for("them", lambda: links() == 2, 5), links())
    got = wait_for("the marks", lambda: 1010125 in marked_uids(), 5) and app(1010125, tcp, WEB[4], port)
    ok("G23", "also for another user", got == "error EACCES" and counts(1010125) == {("tcp", WEB[4]): 1}, (got, counts(1010125)))
    routes()
    ok("G23", "detached with the last app", wait_for("it", lambda: links() == 0, 5), links())
    app_process("fails")
    routes("no-network com.example.app@0")
    ok("G23", "a system that cannot block apps", wait_for("it", lambda: state()["no-network"] is False, 5) and links() == 0, (state(), links()))
    got = app(PROXIED, tcp, WEB[4], port), app(PROXIED, talks(udp, WEB[6], connected=True))
    ok("G23", "the traffic is rejected, and recorded once as well", got == ("error ECONNREFUSED",) * 2 and counts() == {("tcp", WEB[4]): 1, ("udp", WEB[6]): 1}, (got, counts()))
    routes()
    os.unlink("/system/bin/app_process")
    os.unlink(MARKED)


def lookups_helper():
    """Emulates lookups.c, which needs the binder library and the resolver of
    Android. The program is called for each line UID NAME of a FIFO."""
    fifo, helper = "/run/looked-up", LIVE + "/bin/lookups"
    if os.path.exists(fifo):
        os.unlink(fifo)
    os.mkfifo(fifo)
    os.rename(helper, helper + ".real")
    write(helper, f"""#!{sys.executable}
import ctypes, os, platform, struct, sys
bpf = lambda *a: ctypes.CDLL(None).syscall({{"x86_64": 321, "aarch64": 280}}[platform.machine()], *a)
for line in os.fdopen(os.open("{fifo}", os.O_RDWR)):
    if line.strip() == "exit":
        sys.exit(3)
    uid, name = line.split()
    ctx = ctypes.create_string_buffer(struct.pack("<I256s", int(uid), name.encode()), 260)
    # BPF_PROG_RUN: prog_fd, 9 members that are not used, ctx_size_in, ctx_size_out, ctx_in
    attr = ctypes.create_string_buffer(struct.pack("<IIIIQQIIIIQQ", int(sys.argv[1]), 0, 0, 0, 0, 0, 0, 0, 260, 0, ctypes.addressof(ctx), 0), 80)
    if bpf(10, attr, 80):
        sys.exit("failed")
""", 0o755)

    def looked_up(uid, name):
        with open(fifo, "w") as f:
            f.write(f"{uid} {name}\n")
    return looked_up


@case("G24")
def lookups_without_network():
    runs = lambda: [p for p in pids("./lookups") if os.path.exists(f"/proc/{p}")]
    refused = lambda: {(l["uid"], l["name"]): l for l in asked("flows", "--follow")[1] if l["t"] == "refused" and l["dst"] is None}
    count = lambda uid, name: refused().get((uid, name), {"count": 0})["count"]
    ok("G24", "the service", managed())
    app_process()
    looked_up = lookups_helper()
    restart_system_server(7)
    wait_for("the check", lambda: state()["no-network"] is True, 5)
    ok("G24", "the helper is not running as long as there is no such app", not runs(), runs())
    routes("no-network com.example.app@0", "lan-only com.example.second@0")
    ok("G24", "it is started with the first one", wait_for("it", runs, 5))
    began = int(time.time())
    long = ".".join(["x" * 49] * 5)
    for uid, name in ((PROXIED, "web.example"), (PROXIED, "web.example"), (PROXIED, "near.example"), (PROXIED, long), (SECOND, "web.example"), (WECHAT, "web.example"), (1000, "web.example"), (PROXIED + 10000, "sandbox.example")):
        looked_up(uid, name)
    wait_for("the last one", lambda: count(PROXIED, long), 5)
    time.sleep(0.5)
    seen = refused()
    ok("G24", "only lookups of this app are recorded, with their number", {k: l["count"] for k, l in seen.items()} == {(PROXIED, "web.example"): 2, (PROXIED, "near.example"): 1, (PROXIED, long): 1}, seen)
    n = [l["n"] for l in asked("rules")[1] if l.get("text") == "app(com.example.app) -> reject"]
    ok("G24", "as rejected DNS queries without an address", all((l["proto"], l["dport"], l["out"], l["rule"], l["for_uid"], l["process"]) == ("udp", 53, 254, n[0], None, None) and began - 2 <= l["ts"] <= l["last"] <= time.time() + 1 for l in seen.values()), (n, seen))
    out = subprocess.run((BPFROUTE, "flows"), capture_output=True, text=True).stdout
    ok("G24", "also shown by bpfroute flows", re.search(r"com\.example\.app +DNS +web\.example +reject, 2 times", out), out)
    follow = Follow("flows", "--follow")
    first = follow.has(lambda l: l.get("name") == "web.example" and l["t"] == "refused")
    looked_up(PROXIED, "web.example")
    again = follow.has(lambda l: l.get("name") == "web.example" and l.get("count") == 3, 5)
    ok("G24", "a further one is the same entry", first and again and first["id"] == again["id"] and first["ts"] == again["ts"], (first, again))
    follow.close()
    asked("flows", "clear")
    ok("G24", "the records can be cleared", not refused(), refused())
    helper = runs()[0]
    os.kill(helper, signal.SIGKILL)
    ok("G24", "it is restarted if it is killed", wait_for("it", lambda: runs() and runs()[0] != helper, 5))
    looked_up(PROXIED, "web.example")
    ok("G24", "and continues", wait_for("it", lambda: count(PROXIED, "web.example") == 1, 5), refused())
    looked_up("exit", "")
    ok("G24", "if it cannot run, it is not restarted immediately, and this is logged", wait_for("the message", lambda: "lookups: exited with status 3, restarting in 60 s" in log(), 5) and not runs(), log()[-600:])
    old = parts()
    routes("no-network com.example.app@0", default="direct")
    wait_for("the daemon", lambda: parts()[1] != old[1] and state()["run"] == "on")
    ok("G24", "a new daemon starts it as well", wait_for("it", runs, 5))
    killed(parts()[1])
    ok("G24", "it ends with the daemon", wait_for("the new daemon", lambda: state()["run"] == "on" and len(runs()) == 1, 15), runs())
    routes()
    ok("G24", "and with the last app", wait_for("the end", lambda: not runs(), 5) and "not restarting" not in log(), runs())
    app_process("fails")
    routes("no-network com.example.app@0")
    ok("G24", "it is not used if the system cannot block apps", wait_for("it", lambda: state()["no-network"] is False, 5) and not runs())
    routes()
    os.rename(LIVE + "/bin/lookups.real", LIVE + "/bin/lookups")
    os.unlink("/system/bin/app_process")
    os.unlink(MARKED)


@case("G25")
def default_outbounds():
    gw = NETS[UP]["gw"][4]
    to = lambda uid, *where: [app(uid, tcp, w) for w in where or (WEB[4], WEB[6])]
    fails = lambda *got: all(g.startswith("error E") for g in got)
    clean()
    app_there()
    r = routes("proxy com.example.app@0", default="no-network")
    ok("G25", "it can be configured before a server", r == (0, []) and asked("routes")[1][0]["default"] == "no-network", (r, asked("routes")))
    r = asked("server", "set", input=server_is()), asked("start")
    ok("G25", "and applies with the server, whose name can be resolved", r == ((0, []),) * 2 and usable() and fails(*to(SECOND)), (r, log()[-2000:]))
    app_process()
    restart_system_server(8)
    mine = lambda *ranges: lambda: sorted(marked_ranges()) == sorted(ranges)
    ok("G25", "the system blocks all other apps, including those of other users and future ones", wait_for("them", mine("10000-10089", "10091-10122", "10124-19999", "1010000-1010089", "1010091-1019999"), 5), marks())
    pids_ = [listens(uid) for uid in (2000,)]
    ok("G25", "services of the system can be reached from the LAN", app(0, pids_[0][1]) == "echo ")
    os.kill(pids_[0][0], signal.SIGKILL)

    held = Held(PROXIED, WEB[4])
    r = routes("proxy com.example.app@0", "direct com.tencent.mm@0", "lan com.example.second@0", "lan com.example.app@0", default="no-network")
    ok("G25", "another app can be added", r == (0, []) and wait_for("the marks", mine("10000-10089", "10091-10122", "10125-19999", "1010000-1010089", "1010091-1019999"), 5), (r, marks()))
    ok("G25", "with one request that adds the new range first", marks()[-1] == ["+10125-19999", "-10124-19999"], marks())
    ok("G25", "without interrupting others", held.alive())
    cap.packets(), heard()
    others = {uid: to(uid, WEB[4], WEB[6], gw) + [query(uid, "near.example", net=UP)] for uid in (SECOND, 10150, 1010123, 20125, ITSELF, 2000, 0)}
    ok("G25", "all other apps, components of the system and UIDs without an app are rejected, also in the LAN", all(fails(*g[:3]) and isinstance(g[3], OSError) for g in others.values()), others)
    app(SECOND, multicast), app(ITSELF, multicast)
    left_ = [p for p in cap.packets(WEB[4], WEB[6], gw, MDNS, ROUTER) if p[:2] != (17, 53)], [l for l in heard() if "ss.example" not in l]
    ok("G25", "no packets are sent, except to resolve the name of the server", left_ == ([], []), left_)
    got = to(PROXIED), to(WECHAT)
    ok("G25", "apps with their own outbound work", by_proxy(4, got[0][0]) and by_proxy(6, got[0][1]) and direct(4, got[1][0]) and direct(6, got[1][1]), got)
    ok("G25", "with DNS", all(query(uid, "near.example", net=UP)[3] & 15 == 0 for uid in (PROXIED, WECHAT)))
    ok("G25", "access to the LAN only applies to them", to(PROXIED, gw)[0].startswith(f"from {me(4)} "), to(PROXIED, gw))
    got = to(NETWORK, WEB[4]) + to(10090, WEB[4])
    ok("G25", "the connectivity check and the login page work", all(direct(4, g) for g in got), got)
    n = [l["n"] for l in asked("rules")[1] if (l.get("text"), l.get("kind")) == ("final -> reject", "final")]
    seen = [(l["uid"], l["dst"], l["rule"]) for l in asked("flows", "--follow")[1] if l["t"] == "refused" and l["proto"] == "tcp" and l["dst"] == WEB[4]]
    ok("G25", "the attempts are recorded once with the default rule", sorted(seen) == sorted((uid, WEB[4], n[0]) for uid in (SECOND, 10150, 1010123, ITSELF, 2000, 0)), (n, seen))

    old = parts()
    killed(old[1])
    ok("G25", "a new daemon does not mark them again", wait_for("it", lambda: parts()[1] != old[1] and state()["run"] == "on", 15) and usable() and len(marks("requested")) == 2, marks("requested"))
    r = routes("proxy com.example.app@0", "lan com.example.second@0", default="lan-only")
    ok("G25", "lan-only as default: the marks are removed", r == (0, []) and usable() and wait_for("the marks", mine(), 5), (r, marks()))
    got = {uid: to(uid, gw, WEB[4], WEB[6]) + [query(uid, "near.example", net=UP)] for uid in (SECOND, 10150, ITSELF)}
    ok("G25", "all other apps only reach the LAN, without DNS", all(g[0].startswith(f"from {me(4)} ") and fails(g[1], g[2]) and isinstance(g[3], OSError) for g in got.values()), got)
    cap.packets()
    app(SECOND, multicast)
    ok("G25", "including discovery", cap.packets(MDNS))
    r = asked("server", "set", input=server_is(SERVER[4]))
    ok("G25", "the default is kept when the server is changed", r == (0, []) and asked("routes")[1][0]["default"] == "lan-only" and usable(), r)
    routes(default="no-network")
    wait_for("the marks", marked_ranges, 5)
    asked("stop")
    ok("G25", "after stop, all apps have a network", not marked_ranges() and direct(4, app(SECOND, tcp, WEB[4])), marks())
    routes()
    asked("start")
    ok("G25", "back to the proxy", usable(SECOND) and not marked_ranges() and asked("routes")[1][0]["default"] == "proxy")
    os.unlink("/system/bin/app_process")
    os.unlink(MARKED)

    for out, name in (("reject", "no-network"), ("lan-only", "lan-only"), ("direct", "direct")):
        clean(re.sub(r"(\tfinal +-> )vps", r"\1" + out, PHONE))
        app_there()
        write(HOME + "/mine.list", "com.example.app\n")
        was = asked("routes")[1][0]
        r = asked("server", "adopt")
        now = asked("routes")[1][0]
        ok("G25", f"a file written by the user with final -> {out} can be adopted", was["default"] == now["default"] == name and r == (0, []) and f"\tfinal -> {out}\n" in open(HOME + "/bpfroute.conf").read(), (was, r, now, log()[-500:]))


@case("G9")
def words():
    r = subprocess.run((BPFROUTE, "app", "nothing"), capture_output=True, text=True)
    ok("G9", "an unknown word is an error, printed as an object", r.returncode and json.loads(r.stdout)["code"] == "failed", r)
    managed()
    r = asked("server", "test", input=server_is("none.example"))
    ok("G9", "error messages do not contain server names", "none.example" not in json.dumps(r[1]), r)
    results_of = []

    def one(i):
        results_of.append(routes(f"direct com.example.n{i}@0", *(f"no-network com.example.m{i}x{k}@0" for k in range(300))))
    threads = [threading.Thread(target=one, args=(i,)) for i in range(6)]
    [t.start() for t in threads], [t.join() for t in threads]
    got = asked("routes")[1][0]["apps"]
    whose = [a["app"].split(".n")[1].split("@")[0] for a in got if a["route"] == "direct"]
    ok("G9", "of concurrent commands, one takes effect completely", all(r == (0, []) for r in results_of) and len(got) == 301 and len(whose) == 1 and all(f".m{whose[0]}x" in a["app"] for a in got if a["route"] == "no-network"), (len(got), whose))
    clean()
    start(CONF)
    usable()


@case("L2")
def log_to_show():
    reload(CONF)
    usable()
    text, known = bpfroute("log")[1], [*WEB.values(), *SERVER.values(), "ss.example", "1.1.1.1"]
    ok("L2", "the log contains addresses and a name", "ss.example" in log() and any(a in log() for a in SERVER.values()))
    ok("L2", "they are removed from the output", not [k for k in known if k in text], text[-1500:])
    ok("L2", "the rest is unchanged", "server <server> resolved to <address>" in text and " ready\n" in text and len(text.splitlines()) >= len(log().splitlines()), text[-1500:])


@case("L1")
def commands():
    app(PROXIED, tcp, WEB[4])
    code, text = bpfroute("flows")
    ok("L1", "flows shows apps, destinations and outbounds", code == 0 and any(l.split()[:4] in (["com.example.app", "TCP", f"{WEB[4]}:443", out] for out in ("vps", "proxy")) for l in text.splitlines()), text)
    code, text = bpfroute("check")
    ok("L1", "check prints nothing if the configuration is valid", code == 0 and not text, text)
    counts = stat()
    ok("L1", "no errors except those caused by tests", counts.get("malformed") == 0 and counts.get("insert_failed") == 0 and counts.get("no_storage") == 0, counts)
    # names cannot be resolved without a network, and F13 and F15 remove the
    # server
    lines = [l for l in log().splitlines() if "failed" in l and "names: failed to resolve server" not in l and "client vps: failed to connect to" not in l]
    ok("L1", "none are logged either", not lines, lines)


def listed_by_cmd(*names, status=0):
    """Output of cmd package list packages -u, see
    PackageManagerShellCommand.java."""
    lines = "\n".join(f"package:{n}" for n in names)
    write("/system/bin/cmd", f"""#!/bin/busybox sh
[ "$*" = "package list packages -u" ] && [ -p /proc/self/fd/1 ] || exit 1
echo "{lines}"
exit {status}
""", 0o755)


APP = "io.github.aliothlab.approuting"
NO_APP = "".join(l + "\n" for l in LIST.splitlines() if APP not in l)


@case("S11")
def app_removed():
    """Uninstalling the app removes the module, but only if this is confirmed.
    """
    ksud = "/data/adb/ksud"
    write(ksud, f'#!/bin/busybox sh\n[ "$*" = "module uninstall bpfroute" ] && busybox touch {MODULE}/remove\nexit 0\n', 0o755)
    ok("S11", "the service", managed())
    old, marked = parts(), lambda: os.path.exists(MODULE + "/remove")
    stays = Held(PROXIED, WEB[4])
    same = lambda: parts() == old and stays.alive() and not marked() and usable()

    def without(text, seconds):
        """Temporarily replace packages.list."""
        write(PACKAGES + ".new", text, 0o640)
        os.rename(PACKAGES + ".new", PACKAGES)
        time.sleep(seconds)
    listed_by_cmd("android", "com.example.app")
    without(NO_APP, 2)
    without(LIST, 7)
    ok("S11", "it keeps running while the app is missing from the list during an update", same(), (old, parts(), log()[-1500:]))
    for what, how in (("the package manager still lists it", lambda: listed_by_cmd("android", APP)), ("the package manager does not respond", lambda: os.unlink("/system/bin/cmd")),
                      ("the package manager returns nothing", lambda: listed_by_cmd("", status=1)), ("another app has a longer name", lambda: listed_by_cmd("android", APP + ".more", APP))):
        how()
        without(NO_APP, 7)
        ok("S11", f"{what}: it keeps running", same(), (old, parts(), log()[-1500:]))
        without(LIST, 0.5)
    listed_by_cmd("android", "com.example.app")
    without("", 7)
    ok("S11", "an empty list is ignored", same(), (old, parts(), log()[-1500:]))
    without(LIST, 0.5)
    shutil.rmtree("/data/user/0")
    listed_by_cmd("android", APP + ".more")
    cap.packets()
    without(NO_APP, 0)
    got = app(PROXIED, tcp, WEB[4], 443, 5, 1)
    ok("S11", "no direct packets until this is confirmed", by_proxy(4, got) or got.startswith("error") and not cap.packets(WEB[4]), got)
    ok("S11", "after the app was uninstalled, it stops and KernelSU is told to remove the module", wait_for("the end of the service", lambda: marked() and not left(), 20), (left(), log()[-1500:]))
    ok("S11", "all traffic is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S11", "all files written by the app are deleted", sorted(os.listdir(HOME)) == ["run", "vps.key"], os.listdir(HOME))
    ok("S11", "the reason is logged", "the app has been uninstalled" in log() and "stopped, all apps connect directly" in log(), log()[-1500:])
    os.unlink(MODULE + "/remove")
    finished = lambda: subprocess.run(["busybox", "sh", MODULE + "/boot-completed.sh"], capture_output=True, text=True)
    r = finished()
    ok("S11", "if the app is uninstalled while the service is stopped, this is detected during boot", marked(), r)
    os.unlink(MODULE + "/remove")
    start(CONF)
    usable()
    old = parts()
    r = finished()
    ok("S11", "with a configuration and a key of the user, it keeps running", not marked() and parts() == old and usable(), (r, old, parts()))
    without(LIST, 0)
    ok("S11", "removed by the app", managed() and asked("remove") == (0, []) and marked() and not left() and sorted(os.listdir(HOME)) == ["run", "vps.key"], (left(), os.listdir(HOME)))
    os.unlink(MODULE + "/remove")
    os.unlink("/system/bin/cmd")
    os.unlink(ksud)
    clean(CONF)
    start()


@case("S8")
def removed():
    write("/data/adb/ksu/bin/bpfroute", "")
    uninstall = lambda: subprocess.run(["busybox", "sh", MODULE + "/uninstall.sh"], capture_output=True, text=True)
    p = uninstall()
    ok("S8", "nothing remains", p.returncode == 0 and not left() and not os.path.exists(HOME + "/run") and not os.path.exists("/data/adb/ksu/bin/bpfroute"), (p, left()))
    ok("S8", "except files written by the user", sorted(os.listdir(HOME)) == ["bpfroute.conf", "vps.key"], os.listdir(HOME))
    ok("S8", "all traffic is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S8", "the service", managed())
    os.unlink(HOME + "/vps.key")
    p = uninstall()
    ok("S8", "files written by the app are deleted", p.returncode == 0 and not left() and not os.path.exists(HOME), (p, left(), os.path.exists(HOME) and os.listdir(HOME)))


def main():
    # the shell of KernelSU has these commands built in
    os.makedirs("/run/bb")
    for name in subprocess.run(["busybox", "--list"], capture_output=True, text=True).stdout.split():
        os.symlink(shutil.which("busybox"), "/run/bb/" + name)
    os.makedirs(os.path.dirname(SETTINGS), exist_ok=True)
    write(PACKAGES, LIST, 0o640)
    write(HOME + "/vps.key", KEY + "\n")
    write("/run/server.conf", f"server a {{\nlisten = 8443\nkey = {KEY}\n}}\n")
    begin()
    serve()
    # the server only accepts requests that are newer than its own start
    time.clock_settime(time.CLOCK_REALTIME, time.time() + 60)
    for names, f in cases:
        if ONLY and not set(names) & set(ONLY) and names != ("S1",):
            continue
        try:
            f()
        except Exception:
            ok(names[0], "completed", False, traceback.format_exc())
    print(f"1..{len(results)}\n# Totals: pass:{sum(results)} fail:{len(results) - sum(results)}", flush=True)
    if not all(results):
        print(log()[-6000:], bpfroute("stat")[1], bpfroute("flows")[1], open("/run/server.log").read()[-1500:], sep="\n")


main()
