#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""What the phone does, by the numbers of android/test-plan.md, on the kernel of
a phone. The output is KTAP. run.py wlan0|rmnet_data0 [TEST...]. module.zip and
the installer.sh of KernelSU (userspace/ksud/src/) are beside it."""
import concurrent.futures, hashlib, itertools, json, os, re, shutil, signal, socket, struct, subprocess, sys, threading, time, traceback, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import world
from world import *

SETTINGS = "/data/system/users/0/settings_global.xml"

UP = sys.argv[1]
OTHER = "rmnet_data0" if UP == "wlan0" else "wlan0"
ONLY = sys.argv[2:]
PROXIED, WECHAT, SECOND = 10123, 10124, 10125
# who looks whether a network leads anywhere, the radio, the system itself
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
    """The server is on the host that it connects to, so it comes from there."""
    to = (to or WEB)[f]
    return got.startswith(f"from {to} to {to} ") and "WRONG" not in got


def direct(f, got, to=None, name=UP):
    return got.startswith(f"from {me(f, name)} to {(to or WEB)[f]}") and "WRONG" not in got


def new_log():
    """So that what log() has is of the next start."""
    if not service() and os.path.exists(HOME + "/run/bpfroute.log"):
        os.rename(HOME + "/run/bpfroute.log", HOME + "/run/bpfroute.log.old")


def start(conf=CONF, ready=True):
    write(HOME + "/bpfroute.conf", conf)
    new_log()
    r = bpfroute("start")
    return r, not ready or wait_for("ready", lambda: " ready\n" in log())


def usable(uid=PROXIED):
    """The proxy answers: its server has been resolved and its sockets are known."""
    return wait_for("the proxy", lambda: by_proxy(4, app(uid, tcp, WEB[4], 80, 5, 2)), 40)


def serve():
    global server
    server = subprocess.Popen(["ip2", "netns", "exec", "net", MODULE + "/bin/shadowsocks", "-c", "/run/server.conf"], stderr=open("/run/server.log", "w"))
    wait_for("the server", lambda: "ready" in open("/run/server.log").read())


def reload(conf):
    write(HOME + "/bpfroute.conf", conf)
    before = log().count(" ready\n")
    r = bpfroute("reload")
    return r, r[0] == 0 and wait_for("ready again", lambda: log().count(" ready\n") > before)


def left():
    """What is there of the program."""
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
    ok("S3", "a kernel that is too old is named", p.returncode and "too old, 6.6 or later needed" in p.stderr, p.stderr)
    ok("S3", "and nothing stays", not left(), left())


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
    ok("S1", "the first connection on a new interface goes by the rules", not cap.packets(*WEB.values()), got)
    ok("S1", "the proxy works once the network does", usable(), log()[-3000:])
    asked = heard()
    ok("S1", "the server was asked for from the resolver of the network", any(f"dns {NETS[UP]['gw'][4]} udp ss.example 1" in l for l in asked), asked)


@case("S2")
def bad_configuration():
    bpfroute("stop")
    write(HOME + "/bpfroute.conf", CONF.replace("final -> vps", "final -> nowhere"))
    new_log()
    code, text = bpfroute("start")
    ok("S2", "the line with the mistake is named", f":{CONF[:CONF.index('final -> vps')].count(chr(10)) + 1}:" in text and "nowhere" in text, text)
    wait_for("the guard", lambda: "rejecting new connections" in log())
    ok("S2", "apps are refused", [app(PROXIED, tcp, WEB[f], 443) for f in (4, 6)] == ["error ECONNREFUSED"] * 2, log())
    ok("S2", "one that is to go direct too", app(WECHAT, tcp, WEB[4], 443) == "error ECONNREFUSED")
    ok("S2", "so is the system", app(ITSELF, tcp, WEB[4], 443) == "error ECONNREFUSED")
    ok("S2", "who looks whether there is a network is not", direct(4, app(NETWORK, tcp, WEB[4], 443)))
    link_add(OTHER)
    link_up(OTHER)
    only_for_system(OTHER)
    got = [sent(uid, WEB[f], name=OTHER, permission=SYSTEM, timeout=8) for uid in (RADIO, SECOND) for f in (4, 6)]
    ok("S2", "nor are calls", all(direct(f, g, name=OTHER) for f, g in zip((4, 6, 4, 6), got)), got)
    only_for_system(OTHER, False)
    link_down(OTHER)
    r, up = reload(CONF)
    ok("S2", "corrected, a reload is enough", up and usable(), (r, log()[-2000:]))
    ok("S2", "and the rules hold", direct(4, app(WECHAT, tcp, WEB[4], 443)))


@case("S4")
def started_later():
    bpfroute("stop")
    old, stays = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    system, network = Held(ITSELF, WEB[6]), Held(NETWORK, WEB[6])
    link_add(OTHER)
    link_up(OTHER)
    only_for_system(OTHER)
    call = Held(RADIO, WEB[4], name=OTHER, permission=SYSTEM)
    ok("S4", "before, all are direct", all(h.alive() for h in (old, stays, system, network, call)))
    # more than the kernel tells of at once
    many = [socket.socket(AF[f]) for f in (4, 6) for _ in range(350)]
    for s in many:
        os.fchown(s.fileno(), PROXIED, -1)
        s.connect((WEB[4 if s.family == AF[4] else 6], 443))
    state = lambda s: s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
    ok("S4", "and so are many of one app", all(state(s) == 1 for s in many))
    start()
    left_open = sum(state(s) != 7 for s in many)
    ok("S4", "all of the many end", not left_open, left_open)
    for s in many:
        s.close()
    ok("S4", "what is not to be direct ends", not old.alive() and not system.alive())
    # on a slow computer the far end is busy with the end of the many, and has the data without an answer for long
    for h in (stays, network, call):
        h.s.settimeout(60)
    ok("S4", "what is stays", stays.alive() and network.alive() and call.alive(), (stays.alive(), network.alive(), call.alive()))
    only_for_system(OTHER, False)
    link_down(OTHER)
    ok("S4", "it connects again, by the proxy", usable())


@case("S12")
def only_stable():
    """A kfunc is in a section of its own of the BTF: bpf_object__collect_externs() of libbpf.c."""
    with open("/test/bpf.o", "rb") as f:
        ok("S12", "the programs call no kfunc", b".ksyms" not in f.read())


@case("S6")
def stopped():
    proxied, stays = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    ok("S6", "both work", proxied.alive() and stays.alive())
    cap.packets()
    r = bpfroute("stop")
    ok("S6", "stops", r[0] == 0, r)
    ok("S6", "nothing of it is left", not left(), left())
    ok("S6", "accept_local is as before", sysctl("ipv4/conf/lo/accept_local") == "0")
    ok("S6", "a connection by the proxy ends", not proxied.alive())
    ok("S6", "without a packet to the real server", [p for p in cap.packets(WEB[4]) if p[2] & 2 == 0 and p[1] == 443 and p[2] & 4] == [], "")
    ok("S6", "a direct one stays", stays.alive())
    ok("S6", "everything is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S6", "stopping once more says so", "not running" in bpfroute("stop")[1])
    start()
    usable()


@case("S9")
def wrong_time():
    """The server is on the same clock, so it is set while a request is under way."""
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
    ok("S9", "the server refuses what is an hour off", all(not g or g.startswith("error") for g in got) and "timestamp" in open("/run/server.log").read(), got)
    ok("S9", "nothing goes outside instead", not cap.packets(WEB[4]))
    ok("S9", "what is direct goes on", stays.alive())
    old = parts()
    ok("S9", "it works once the time is right, without a new start", usable() and parts() == old, (old, parts()))


@case("S7")
def reloaded():
    stays, turns, proxied = Held(WECHAT, WEB[4]), Held(SECOND, NEAR[4]), Held(PROXIED, WEB[4])
    r, _ = reload(CONF.replace("final -> vps", "final -> nowhere"))
    ok("S7", "a mistake is said and changes nothing", r[0] and "still running" in r[1] and stays.alive() and turns.alive() and proxied.alive(), r)
    r, up = reload(CONF.replace("daddr(@near) || ", "").replace("	ipset near { 198.51.100.0/24 2001:db8:100::/48 }\n", ""))
    ok("S7", "reloads", up, (r, log()[-2000:]))
    ok("S7", "what is direct and stays so goes on", stays.alive())
    ok("S7", "what is not any more ends", not turns.alive())
    ok("S7", "what goes by the proxy ends with the client", not proxied.alive())
    ok("S7", "the new rules hold", usable() and by_proxy(4, app(SECOND, tcp, NEAR[4]), NEAR))
    reload(CONF)
    usable()


@case("A1", "A2", "A3", "A4")
def apps():
    for f in (4, 6):
        cap.packets()
        got = app(PROXIED, tcp, WEB[f])
        out = cap.packets(WEB[f])
        ok("A1", f"IPv{f}: by the proxy, which hears where to", by_proxy(f, got), got)
        ok("A1", f"IPv{f}: nothing of it outside", not out, out)
        got = app(PROXIED, tcp, WEB[f], 443, 4 << 20, 60)
        ok("A1", f"IPv{f}: 4 MiB arrive", by_proxy(f, got) and got.endswith(" 4194304") and not cap.packets(WEB[f]), got)
        got = app(WECHAT, tcp, WEB[f])
        ok("A2", f"IPv{f}: direct, from its own address", direct(f, got), got)
        got = app(WECHAT, tcp, WEB[f], 443, 4 << 20, 60)
        ok("A2", f"IPv{f}: 4 MiB arrive", direct(f, got) and got.endswith(" 4194304"), got)
        got = app(PROXIED, tcp, NEAR[f])
        ok("A2", f"IPv{f}: direct for its address", direct(f, got, NEAR), got)
        for name, connected in (("A3", False), ("A4", True)):
            cap.packets()
            got = app(PROXIED, udp, WEB[f], 443, 5, connected)
            out = cap.packets(WEB[f])
            ok(name, f"IPv{f}: by the proxy, the answer is from where it was sent", by_proxy(f, got) and not out, (got, out))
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
        ok("A3", f"IPv{f}: one socket, each destination on its own", got.split(", ")[1] == f"{me(f)} {NEAR[f]}" and got.split(", ")[0] == got.split(", ")[2]
           and got.split(", ")[0].endswith(WEB[f]) and not got.startswith(me(f)), got)
        cap.packets()
        got = app(PROXIED, udp, WEB[f], 443, 4000)
        out = cap.packets(WEB[f])
        ok("A3", f"IPv{f}: in fragments, by the proxy", by_proxy(f, got) and got.endswith(" 4000") and not out, (got, out))
        got = app(WECHAT, udp, WEB[f], 443, 4000)
        ok("A3", f"IPv{f}: in fragments, direct", direct(f, got) and got.endswith(" 4000"), got)


@case("A12")
def webrtc():
    """RFC 8489 5: what a call begins with."""
    def stun(address):
        s = socket.socket(family(address), socket.SOCK_DGRAM)
        s.settimeout(5)
        s.connect((address, 443))
        s.send(struct.pack("!HHI", 1, 0, 0x2112A442) + b"0123456789ab")
        return s.recv(99).decode()
    for f in (4, 6):
        got = app(PROXIED, stun, NEAR[f])
        ok("A12", f"IPv{f}: refused where the rule says so", got == "error ECONNREFUSED", got)
        got = app(PROXIED, udp, NEAR[f], 443, 20, True)
        ok("A12", f"IPv{f}: anything else to there is not", direct(f, got, NEAR), got)
        got = app(PROXIED, stun, WEB[f])
        ok("A12", f"IPv{f}: by the proxy, to where no rule names it", by_proxy(f, got), got)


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
    ok("A5", "what the server says to an app that has gone costs no packet outside", not out, out)


@case("A6")
def users():
    ok("A6", "a name without a user means the app of each", app(1010126, tcp, WEB[4]) == "error ECONNREFUSED")
    got = app(1010124, tcp, WEB[4])
    ok("A6", "with one only the app of that user", by_proxy(4, got), got)
    got = app(20124, tcp, WEB[4])
    ok("A6", "what an app shuts in counts as the app", direct(4, got), got)
    got = app(1020126, tcp, WEB[4])
    ok("A6", "of another user too", got == "error ECONNREFUSED", got)


@case("A7", "A8")
def installed():
    got = app(10200, tcp, WEB[4])
    ok("A7", "before it is known by the last rule", by_proxy(4, got), got)
    write(PACKAGES, LIST.replace("com.example.refused 10126", "com.example.refused 10200"), 0o640)
    time.sleep(0.3)
    ok("A7", "installed, by its own", app(10200, tcp, WEB[4]) == "error ECONNREFUSED")
    got = app(10126, tcp, WEB[4])
    ok("A8", "a number that it no longer has is another's", by_proxy(4, got), got)
    write(PACKAGES, LIST, 0o640)
    time.sleep(0.3)


@case("A13")
def shared():
    """Two packages with one number."""
    write(PACKAGES, LIST + "com.example.twin 10126 0 /data/user/0/x default none 0 1\n", 0o640)
    code, text = bpfroute("check")
    ok("A13", "check says who is meant as well", code == 0 and "app(com.example.refused): has the same UID as com.example.twin," in text, text)
    write("/run/both.conf", CONF.replace("app(com.example.refused)", "app(com.example.refused, com.example.twin)"))
    code, text = bpfroute("check", "/run/both.conf")
    ok("A13", "nothing if the rule names both", code == 0 and not text, text)
    write(PACKAGES, LIST, 0o640)
    time.sleep(0.3)


@case("A9")
def system():
    for f in (4, 6):
        got = [app(uid, *what) for uid in (ITSELF, RADIO, 0, 1013, 10125) for what in ((tcp, WEB[f]), (udp, WEB[f]))]
        ok("A9", f"IPv{f}: by the proxy, whoever of the system it is", all(by_proxy(f, g) for g in got), got)
    heard()
    a = query(ITSELF, "web.example", net=UP)
    asked = [l for l in heard() if "web.example" in l]
    ok("A9", "names as well", isinstance(a, bytes) and asked == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], asked)
    ok("A9", "one to this phone itself is nobody's business", "ECONNREFUSED" in app(PROXIED, tcp, "127.0.0.1", 9) and "ECONNREFUSED" in app(PROXIED, tcp, me(4), 9))


@case("E1", "E2")
def other_networks():
    """The interface for what follows is there, and is not the default one."""
    link_add(OTHER)
    link_up(OTHER)
    wait_for("the interface", lambda: f"{OTHER}: attached as" in log()[-3000:], 10)
    of = lambda f, got: direct(f, got, name=OTHER)
    for f in (4, 6):
        for dgram in (False, True):
            way = f"IPv{f}, {'UDP' if dgram else 'TCP'}"
            got = sent(RADIO, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN)
            ok("E1", f"{way}: the radio on a network that it has chosen", of(f, got), got)
            got = (sent(PROXIED, WEB[f], dgram=dgram, name=OTHER), sent(ITSELF, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN), sent(1021, WEB[f], dgram=dgram, name=OTHER, permission=PAST_VPN),
                   sent(RADIO, WEB[f], dgram=dgram, name=UP, permission=PAST_VPN), sent(RADIO, WEB[f], dgram=dgram, device=OTHER))
            ok("E1", f"{way}: an app there, the rest of the system there, and the radio on the default one, go by the proxy", all(by_proxy(f, g) for g in got), got)
    heard()
    query(RADIO, "web.example", net=OTHER)
    asked = [l for l in heard() if "web.example" in l]
    ok("E1", "its names are asked for there", asked == [f"dns {NETS[OTHER]['gw'][4]} udp web.example 1 from {me(4, OTHER)}"], asked)
    held = Held(RADIO, WEB[4], name=OTHER)
    reload(CONF.replace("dns-cache = 4096", "dns-cache = 4097"))
    ok("E1", "it goes on with another configuration", held.alive() and usable())

    default(OTHER)
    got = sent(RADIO, WEB[4], name=OTHER), sent(RADIO, WEB[4], name=UP)
    ok("E1", "another one is the default: that one goes by the proxy, the one before is another one now", by_proxy(4, got[0]) and direct(4, got[1]), got)
    default(UP)
    got = sent(RADIO, WEB[4], name=OTHER), sent(RADIO, WEB[4], name=UP)
    ok("E1", "and back", of(4, got[0]) and by_proxy(4, got[1]), got)

    only_for_system(OTHER)
    for f in (4, 6):
        got = [sent(uid, WEB[f], dgram=dgram, name=OTHER, permission=SYSTEM) for uid in (RADIO, SECOND) for dgram in (False, True)]
        ok("E2", f"IPv{f}: one that is for the system alone is direct for whoever may use it", all(of(f, g) for g in got), got)
    call = Held(SECOND, WEB[4], name=OTHER, permission=SYSTEM)
    reload(CONF)
    ok("E2", "with a connection that goes on", call.alive() and usable())
    reload(CONF.replace("route {\n", "route {\n	app(com.android.phone) -> reject\n"))
    got = sent(RADIO, WEB[4], name=OTHER, permission=SYSTEM), sent(SECOND, WEB[4], name=OTHER, permission=SYSTEM)
    ok("E2", "what the user has closed is closed there too", got[0] == "error ECONNREFUSED" and of(4, got[1]), got)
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
    ok("E2", "at once when it comes, never by the proxy", all(of(4, g) or (i % 2 and g == "error timeout") for i, g in enumerate(got)), got)
    link_down(OTHER)
    rules()
    default(UP)
    usable()


# the sockets of who may go past a VPN and has chosen a network: FwmarkServer.cpp
PAST_VPN = 0xE0000


@case("E3", "E4", "E5")
def before_a_proxy():
    for f in (4, 6):
        for port in (500, 4500):
            got = [sent(uid, WEB[f], port, True, name=UP, permission=PAST_VPN) for uid in (ITSELF, SECOND, WECHAT)]
            ok("E3", f"IPv{f}, UDP {port}: a call by Wi-Fi goes where its app goes", by_proxy(f, got[0]) and by_proxy(f, got[1]) and direct(f, got[2]), got)
        got = [sent(uid, WEB[f], 123, dgram, **more) for uid in (ITSELF, PROXIED) for dgram in (True, False) for more in ({}, {"name": UP, "permission": PAST_VPN})]
        ok("E4", f"IPv{f}: who asks for the time goes by the proxy, the system too", all(by_proxy(f, g) for g in got), got)
        got = app(NETWORK, tcp, WEB[f], 80), app(NETWORK, udp, WEB[f]), app(10090, tcp, WEB[f], 80), app(1029, tcp, WEB[f])
        ok("E5", f"IPv{f}: whether a network leads anywhere, and signing in to it", all(direct(f, g) for g in got), got)
    heard()
    query(NETWORK, "web.example", net=UP)
    asked = heard()
    ok("E5", "names are asked for from the network itself", any(f"dns {NETS[UP]['gw'][4]} udp web.example 1" in l for l in asked), asked)


def tunnel(owner, mark, bare=False):
    """What the kernel makes of a packet that the radio sends into a tunnel: XfrmController.cpp and
    IpSecService.java. In UDP it leaves by the port of a socket, by which the keys were agreed on."""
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
    ok("E6", "a call by Wi-Fi goes by the proxy: what agrees on the keys and what is said, and the answers come back", all(by_proxy(f, g[0]) and g[2] is True and not g[3] for f, g in got.items()), got)
    got = tunnel(WECHAT, chosen_)
    ok("E6", "or directly, if the app is direct", all(direct(f, g[0]) and g[2] is True and g[3] == [17] for f, g in got.items()), got)
    got = tunnel(WECHAT, chosen_, True)
    out = [50] if UP == "wlan0" else []
    ok("E6", "without UDP as well, if the mark that says so is left", {f: g[3] for f, g in got.items()} == {4: out, 6: out}, got)
    got = tunnel(SECOND, 0, True)
    ok("E6", "one that is not the system's does not leave by itself", {f: g[3] for f, g in got.items()} == {4: [], 6: []}, got)


ONE_LINK = "ff02::fb"


def everywhere(uid):
    """What an app can send that is not a connection to somewhere on the internet, and what of it is outside."""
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
        ways["the router's own address"] = (ROUTER, lambda: to(ROUTER + "%" + UP, 9999))
    out = {}
    for what, (address, f) in ways.items():
        cap.packets(wait=0.1)
        app(uid, f)
        if cap.packets(address, wait=0.2):
            out[what] = True
    return set(out), set(ways)


def visits(uid, address=None):
    """Whether another device reaches what an app of this user listens on."""
    pid, visit = listens(uid)
    got = app(0, visit)
    os.kill(pid, signal.SIGKILL)
    return got


@case("E7")
def closed_lan():
    """As a VPN that nothing may go around: only who goes without the proxy has the LAN."""
    LAN = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8"
    gw = NETS[UP]["gw"][4]
    usable()
    for uid, who in ((PROXIED, "an app by the proxy"), (ITSELF, "the system")):
        out, _ = everywhere(uid)
        ok("E7", f"{who} sends nothing into the LAN, and no ping", not out, out)
    out, all_ = everywhere(WECHAT)
    ok("E7", "one that is direct has all of it", out == all_, all_ - out)
    out, _ = everywhere(NETWORK)
    ok("E7", "so has who looks after the network", out == all_, all_ - out)
    t = time.monotonic()
    got = app(PROXIED, ping, WEB[4]), app(PROXIED, ping, WEB[6])
    ok("E7", "a ping is refused at once", all(g.startswith("error E") for g in got) and time.monotonic() - t < 2, got)
    ok("E7", "a packet in the LAN goes by the proxy as any other", app(PROXIED, tcp, gw).startswith(f"from {gw} "), app(PROXIED, tcp, gw))
    got = visits(PROXIED)
    ok("E7", "nobody reaches an app that goes by the proxy", got.startswith("error"), got)
    got = visits(WECHAT), visits(2000)
    ok("E7", "but one that is direct, and adb", got == ("echo ", "echo "), got)
    r, up = reload(CONF.replace("	domain cn {", f"	ipset lan {{ {LAN} }}\n	domain cn {{").replace("	app(com.tencent.mm@0)", "	daddr(@lan) -> direct\n	app(com.tencent.mm@0)"))
    usable()
    out, all_ = everywhere(PROXIED)
    ok("E7", "with the LAN open an app by the proxy has all of that, but no ping further", up and out == {w for w in all_ if "ping" not in w or "LAN" in w}, (out, r))
    got = app(PROXIED, tcp, gw), visits(PROXIED)
    ok("E7", "it goes there and is reached from there", got[0].startswith(f"from {me(4)} ") and got[1] == "echo ", got)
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
    ok("E7", "closed again, what was open ends", before == b"echo " and after != b"echo ", (before, after))
    guest.close()
    os.kill(pid, signal.SIGKILL)
    usable()


@case("D1", "D2", "D3", "D4")
def names():
    heard()
    bpfroute("flush")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "before anybody asks, by the last rule", by_proxy(4, got), got)
    a = query(PROXIED, "cn.example", net=UP)
    ok("D1", "answered", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    ok("D1", "by the resolver of the network, for a name that is direct", f"dns {NETS[UP]['gw'][4]} udp cn.example 1 from {me(4)}" in heard(), "")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "who asked goes there directly", direct(4, got), got)
    got = app(SECOND, tcp, WEB[4])
    ok("D1", "who did not does not", by_proxy(4, got), got)
    ok("D2", "nothing for netd to keep", times(a) == [(1, 0)], times(a))
    b = query(SECOND, "cn.example", net=UP)
    ok("D2", "the next one has the same answer", isinstance(b, bytes) and addresses(b) == [WEB[4]] and times(b) == [(1, 0)], b)
    asked = [l for l in heard() if "cn.example" in l]
    ok("D2", "of which the network does not hear", not asked, asked)
    got = app(SECOND, tcp, WEB[4])
    ok("D2", "and it counts for that one", direct(4, got), got)
    a = query(PROXIED, "web.example", net=UP)
    asked = heard()
    ok("D1", "a name by the proxy is asked for there", isinstance(a, bytes) and [l for l in asked if "web.example" in l] == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], asked)
    a = query(PROXIED, "cn.example", 28, UP, f=6, edns=True)
    ok("D1", "IPv6, with EDNS", isinstance(a, bytes) and addresses(a) == [WEB[6]] and (28, 0) in times(a), a)
    a = query(PROXIED, "www.cn.example", net=UP, tcp=True)
    ok("D1", "over TCP", isinstance(a, bytes) and addresses(a) == ["203.0.113.11"] and times(a) == [(1, 0)], a)
    got = app(PROXIED, tcp, "203.0.113.11")
    ok("D1", "which counts as well", got.startswith(f"from {me(4)} "), got)
    a = query(PROXIED, "web.example", net=UP, tcp=True)
    ok("D1", "over TCP by the proxy", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    for name in ("none.cn.example", "none.example"):
        a = query(PROXIED, name, net=UP)
        ok("D4", f"{name}: the SOA record of what is not there says 0 too", isinstance(a, bytes) and a[3] & 15 == 3 and times(a) == [(6, 0)], a)
    bpfroute("flush")
    got = app(PROXIED, tcp, WEB[4])
    ok("D1", "flushed, nobody has asked", by_proxy(4, got), got)
    s = [query(u, "portal.example", net=UP) for u in (PROXIED, SECOND)]
    ok("D3", "who waits for another asks once more and is answered", all(isinstance(a, bytes) for a in s), s)


@case("D10")
def two_networks():
    """The resolver of a network that is not the one in use: what says so is the mark of the socket."""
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
                ok("D10", f"{net}, IPv{f}, {'TCP' if t else 'UDP'}: its own resolver is asked, from its own address", isinstance(a, bytes) and addresses(a) == [WEB[4]] and asked == [f"dns {NETS[net]['gw'][f]} {'tcp' if t else 'udp'} web.example 1 from {me(f, net)}"], (a, asked))
    ok("D10", "none has failed", stat()["relay_failed"] == 0 and "failed to reach resolver" not in log(), stat()["relay_failed"])
    link_down(OTHER)
    usable()


@case("D9")
def link_local():
    """Of the router, as home networks tell it by a router advertisement: every link has the same."""
    if UP != "wlan0":
        ok("D9", "Wi-Fi only # SKIP", True)
        return
    router = f"{ROUTER}%{UP}"
    bpfroute("flush")
    heard()
    a = query(PROXIED, "cn.example", net=UP, server=router)
    asked = heard()
    ok("D9", "answered", isinstance(a, bytes) and addresses(a) == [WEB[4]] and times(a) == [(1, 0)], a)
    ok("D9", "it was asked there, by this", any(f"dns {ROUTER}%to-{UP} udp cn.example 1" in l for l in asked), asked)
    got = app(PROXIED, tcp, WEB[4])
    ok("D9", "and noted of who asked", direct(4, got), got)
    got = app(SECOND, tcp, WEB[4])
    ok("D9", "not of others", by_proxy(4, got), got)
    a = query(PROXIED, "web.example", net=UP, server=router)
    asked = heard()
    ok("D9", "a name by the proxy is not asked for there", isinstance(a, bytes) and addresses(a) == [WEB[4]] and [l for l in asked if "web.example" in l] == [f"dns {PUBLIC} udp web.example 1 from {PUBLIC}"], (a, asked))
    a = query(PROXIED, "www.cn.example", net=UP, server=router, tcp=True)
    ok("D9", "over TCP", isinstance(a, bytes) and addresses(a) == ["203.0.113.11"] and times(a) == [(1, 0)], a)
    a = query(PROXIED, "web.example", net=UP, server=router, tcp=True)
    ok("D9", "over TCP by the proxy", isinstance(a, bytes) and addresses(a) == [WEB[4]], a)
    ok("D9", "nothing of that at the router either", not [l for l in heard() if "web.example" in l and ROUTER in l], "")
    sh(f"ip2 addr flush dev {UP}; ip2 link set {UP} down")
    link_up(UP)
    time.sleep(1)
    heard()
    a = query(PROXIED, "none.cn.example", net=UP, server=router)
    ok("D9", "the interface was down for a moment", isinstance(a, bytes) and times(a) == [(6, 0)] and any("none.cn.example" in l for l in heard()), a)
    usable()


def private_dns(mode):
    """The user sets it: SettingsProvider answers at once, and writes its file a little later."""
    write("/run/private_dns_mode", mode + "\n")
    write("/system/bin/cmd", "#!/bin/busybox sh\n[ \"$*\" = \"settings get global private_dns_mode\" ] && [ -c /proc/self/fd/2 ] && exec busybox cat /run/private_dns_mode\n", 0o755)
    time.sleep(0.3)
    write(SETTINGS + ".new", mode)
    os.rename(SETTINGS + ".new", SETTINGS)


@case("D5")
def private():
    """netd tries on a thread of its own: DnsTlsTransport::validate()."""
    for port, least, most in ((853, 0.9, 2.5), (443, 0, 1)):
        t = time.time()
        got = app(1051, tcp, NETS[UP]["gw"][4], port)
        ok("D5", f"port {port}: refused {'the second time, after a second' if least else 'at once'}", got == "error ECONNREFUSED" and least <= time.time() - t < most, (got, time.time() - t))
    t = time.time()
    ok("D5", "another app is refused by its own rules alone", by_proxy(4, app(PROXIED, tcp, WEB[4], 853)) and time.time() - t < 1)


@case("D7")
def portal():
    heard()
    a = query(10090, "portal.example", net=UP)
    ok("D7", "its names are asked for from the network", isinstance(a, bytes) and addresses(a) == [NEAR[4]] and f"dns {NETS[UP]['gw'][4]} udp portal.example 1 from {me(4)}" in heard(), a)
    ok("D7", "it goes there directly", direct(4, app(10090, tcp, WEB[4], 80)))


@case("F1", "F2")
def refused():
    for f in (4, 6):
        cap.packets()
        t = time.time()
        got = app(10126, tcp, WEB[f])
        ok("F1", f"IPv{f}: refused at once", got == "error ECONNREFUSED" and time.time() - t < 2, got)
        got = app(10126, udp, WEB[f], 443, 5, True)
        ok("F2", f"IPv{f}: connected, refused", got == "error ECONNREFUSED", got)
        got = app(10126, udp, WEB[f], 443, 5, False, 1)
        ok("F2", f"IPv{f}: not connected, hears nothing", got == "error timeout", got)
        got = app(10126, udp, WEB[f], 443, 4000, True)
        ok("F2", f"IPv{f}: in fragments, refused", got == "error ECONNREFUSED", got)
        ok("F1", f"IPv{f}: nothing outside", not cap.packets(WEB[f]))


@case("F3")
def client_dies():
    cap.packets()
    os.kill(pids("oem_2990")[0], signal.SIGKILL)
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 0.5) for f in (4, 6)] + [app(PROXIED, udp, WEB[4], 443, 5, True, 0.5)]
    ok("F3", "without the proxy it fails", all(g.startswith("error") for g in got), got)
    ok("F3", "others go on", direct(4, app(WECHAT, tcp, WEB[4])))
    ok("F3", "nothing of the others outside", not cap.packets(WEB[6]))
    ok("F3", "it comes back", usable())


@case("F4", "D8")
def daemon_dies():
    stays = Held(WECHAT, WEB[4])
    os.kill(service(), signal.SIGSTOP)
    os.kill(pids("daemon")[0], signal.SIGKILL)
    wait_for("the client to go", lambda: not pids("oem_2990"), 5)
    cap.packets()
    heard()
    ok("F4", "a direct one goes on", stays.alive() and direct(4, app(WECHAT, tcp, WEB[4])))
    cap.packets()
    got = app(PROXIED, tcp, WEB[4], 443, 5, 1)
    ok("F4", "one by the proxy fails, nothing outside", got.startswith("error") and not cap.packets(WEB[4]), got)
    ok("F4", "one that is refused is", app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    a = query(PROXIED, "www.cn.example", net=UP)
    ok("D8", "no answer, and nobody else is asked", not isinstance(a, bytes) and not [l for l in heard() if "www.cn" in l], a)
    os.kill(service(), signal.SIGCONT)
    ok("F4", "it is started again", usable())
    ok("F4", "and has ended nothing that is direct", stays.alive())


def service():
    """The one that looks after the daemon, or none."""
    return (pids("service") + [0])[0]


def parts():
    return [service()] + [(pids(n) + [0])[0] for n in ("daemon", "oem_2990")]


def killed(*which, sig=signal.SIGKILL):
    for pid in which:
        os.kill(pid, sig)


def by_whom(pid, name="bpfroute"):
    """What the log says of it: this process is who did it."""
    with open("/proc/self/comm") as f:
        me = f.read().strip()
    return wait_for("who it was", lambda: f"process {pid} ({name}) ended by SIGKILL of process {os.getpid()} ({me}), user 0, a child of " in log(), 15)


@case("K1")
def service_killed():
    usable()
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    before = parts()
    for again in ("", " once more", " a third time"):
        old = service()
        killed(old)
        ok("K1", "the service is back" + again, wait_for("the service", lambda: service() not in (0, old), 12), parts())
        ok("K1", "the log goes on and says who it was" + again, by_whom(old) and f"continuing as process {service()}" in log(), log()[-1500:])
        ok("K1", "the others have not noticed" + again, parts()[1:] == before[1:], (before, parts()))
    with open(f"/proc/{service()}/stat") as f:
        init = f.read().split()[3]
    ok("K1", "it does not name init, which ends what is left", f" of process {init} (" not in log(), log()[-1500:])
    ok("K1", "nor has a connection", stays.alive() and proxied.alive())
    ok("K1", "new ones work", direct(4, app(WECHAT, tcp, WEB[4])) and by_proxy(4, app(PROXIED, tcp, WEB[4])))
    r = bpfroute("start")
    ok("K1", "there is only one", r[0] and "already running" in r[1] and len(pids("service")) == 1, (r, pids("service")))
    ok("K1", "what a program says still comes into the log", reload(CONF)[1], log()[-1500:])


@case("K2")
def each_killed():
    """The service is one that was started again, if K1 was before this."""
    usable()
    stays = Held(WECHAT, WEB[4])
    old = parts()
    cap.packets()
    killed(old[1])
    got = app(PROXIED, tcp, WEB[4], 443, 5, 0.5)
    ok("K2", "without the daemon nothing goes outside", (not got or got.startswith("error") or by_proxy(4, got)) and not cap.packets(WEB[4]), got)
    ok("K2", "it is back", usable(), parts())
    ok("K2", "the service is the same", service() == old[0], (old, parts()))
    ok("K2", "the log says who it was", by_whom(old[1]), log()[-1500:])
    old = parts()
    killed(old[2])
    ok("K2", "the client is back", wait_for("the client", lambda: parts()[2] not in (0, old[2])) and usable())
    ok("K2", "and it says who it was", by_whom(old[2], "shadowsocks"), log()[-1500:])
    ok("K2", "a direct one has gone on", stays.alive())

@case("K3")
def all_killed():
    """At once: each is stopped before, or one of them would be faster."""
    usable()
    stays = Held(WECHAT, WEB[4])
    for again in ("", " once more"):
        old = parts()
        cap.packets()
        killed(*old, sig=signal.SIGSTOP)
        killed(*old)
        got = [app(PROXIED, tcp, WEB[f], 443, 5, 0.3) for f in (4, 6)]
        there = parts()
        ok("K3", "until they are back nothing goes outside" + again, all(not g or g.startswith(("error", f"from {WEB[f]} to {WEB[f]} ")) for f, g in zip((4, 6), got)) and not cap.packets(WEB[4], WEB[6]), got)
        ok("K3", "all are back by themselves" + again, wait_for("all", lambda: 0 not in parts() and not set(parts()) & set(old)) and usable(), (there, parts(), log()[-1500:]))
        ok("K3", "the log says who it was" + again, all(by_whom(p) for p in old[:2]) and "rejecting new" not in log().rsplit("killed by another program", 1)[1], log()[-1500:])
    ok("K3", "what is direct has gone on", stays.alive())


@case("K4")
def without_init():
    """The module is there for the first time, or KernelSU does not tell init of it."""
    bpfroute("stop")
    os.rename(PROPERTIES, PROPERTIES + "-")
    r = bpfroute("start")
    ok("K4", "if init does not know it, it says so and does not start", r[0] and "init does not start it" in r[1] and not left(), (r, left()))
    os.rename(PROPERTIES + "-", PROPERTIES)
    write("/run/init-busy", "")
    r, _ = start()
    os.unlink("/run/init-busy")
    ok("K4", "it starts once init does, also if init has much to do", r[0] == 0 and usable(), r)


@case("K14")
def stopped_meanwhile():
    def both(after, first="start"):
        """What app start says, and how long it goes on once app stop is there."""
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
    ok("K14", "init has not come to it yet: the start ends at once and says why", r == (0, []) and code and '"code":"stopped"' in said and took < 2, (r, code, said, took))
    time.sleep(12)
    ok("K14", "and when init comes to it, it does not start", not left() and state()["run"] == "off", (left(), log()[-800:]))
    got = []
    for i in range(12):
        r, code, said, took = both(0.1 + i * 0.15)
        time.sleep(1.5)
        got.append((i, r[0], code, said, round(took, 1), left(), state()["run"]))
    ok("K14", "at whatever point the stop comes, it holds", all(g[1] == 0 and (g[2] == 0 or '"code":"stopped"' in g[3]) and g[4] < 3 and not g[5] and g[6] == "off" for g in got), got)
    time.sleep(4)
    ok("K14", "and nothing comes back", not left() and parts() == [0, 0, 0], (left(), parts()))
    text = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", text.replace("final -> vps", "final -> nowhere"))
    r = asked("start")
    ok("K14", "one that fails leaves what was wanted as it was", r[0] and open(HOME + "/wanted").read() == "off\n", r)
    write(HOME + "/bpfroute.conf", text)
    start()
    usable()


@case("K5")
def stopped_after():
    for what, how in (("the service", lambda old: killed(old[0])), ("all of them", lambda old: (killed(*old, sig=signal.SIGSTOP), killed(*old)))):
        for wait in (0, 0.3, 3):
            usable()
            how(parts())
            time.sleep(wait)
            r = bpfroute("stop")
            time.sleep(3)
            ok("K5", f"stops {wait} s after {what} was killed, and stays so", r[0] == 0 and not left(), (r, left(), log()[-1500:]))
            ok("K5", "everything is direct", direct(4, app(PROXIED, tcp, WEB[4])))
            start()
    usable()


@case("K7")
def asked_to_end():
    """By something else, with a signal that can be heard."""
    usable()
    stays, proxied, old = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), parts()
    killed(old[0], sig=signal.SIGTERM)
    ok("K7", "the service is back", wait_for("the service", lambda: service() not in (0, old[0]), 12), parts())
    ok("K7", "nothing was undone", parts()[1:] == old[1:] and stays.alive() and proxied.alive(), (old, parts()))


def choose(tags, wait=0):
    """The language of the app, as LocaleManagerShellCommand.java says it. None: there is no cmd."""
    if tags is None:
        return os.unlink("/system/bin/cmd")
    write("/system/bin/cmd", f"""#!/bin/busybox sh
[ "$*" = "locale get-app-locales io.github.aliothlab.approuting --user 0" ] && [ -p /proc/self/fd/1 ] || exit 1
sleep {wait}
echo "Locales for $3 for user $5 are [{tags}]"
""", 0o755)


def broken(f):
    """f, while there is a mistake in the configuration."""
    was = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", was + "nonsense\n")
    try:
        return f()
    finally:
        write(HOME + "/bpfroute.conf", was)


LIVE, STAGED, TRASH = MODULE, "/data/adb/modules_update/bpfroute", "/data/adb/ksu/hot_install_trash"
PACKED, INSTALLER = "/test/module.zip", "/test/installer.sh"


def packed(name, sums=True, **files):
    """The module, but with these files in the place of its own. sums: also of them."""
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
    """ksud module install, after module.rs and hot_install.rs of KernelSU 3.3.2, with its own
    installer.sh: whether it worked, what the module has said of it, and whether it is used at
    once."""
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
    """What KernelSU does when the phone starts, as far as this module goes."""
    if os.path.exists(STAGED):
        shutil.rmtree(LIVE, ignore_errors=True)
        os.rename(STAGED, LIVE)
    shutil.rmtree(TRASH, ignore_errors=True)
    # what a start has another one of is the number in it
    if os.path.exists(HOME + "/run/unknown"):
        write(HOME + "/run/unknown", "of the start before\n")
    return subprocess.run(["busybox", "sh", LIVE + "/service.sh"], capture_output=True, text=True)


def pins():
    return {os.path.join(d, n) for d, _, names in os.walk("/sys/fs/bpf") for n in names}


def tree(path):
    return {os.path.join(d, n): open(os.path.join(d, n), "rb").read() for d, _, names in os.walk(path) for n in names}


@case("K8")
def installed_by():
    """What is not taken, and that nothing has changed by it."""
    usable()
    stays, proxied, old, files, pinned = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), parts(), tree(LIVE), pins()
    dies = lambda *words: b'#!/bin/busybox sh\ncase "$1" in ' + "|".join(words).encode() + b") exit 1;; esac\n"
    no_kernel, no_conf = packed("kernel", bin_bpfroute=dies("try")), packed("config", bin_bpfroute=dies("check"))
    broken_zip = packed("corrupt", bin_resolve=b"\0" * 4096, sums=False)
    for what, want, how in (("the program ksud is too old", "kernelsu", {"ksud": 32766}), ("KernelSU in the kernel is too old", "kernelsu", {"kernel": 32766}),
                            ("KernelSU has come after the start", "late-load", {"KSU_LATE_LOAD": "1"}), ("another processor", "arch", {"abi": "x86_64"}),
                            ("a file is not as it was packed", "corrupt", {"path": broken_zip}), ("the kernel does not take the programs", "kernel", {"path": no_kernel}),
                            ("it does not understand the configuration", "config", {"path": no_conf})):
        r = ksud_install(**how)
        ok("K8", f"{what}: refused, with the word for it", r == (False, [want], None), r)
        ok("K8", f"{what}: nothing has changed", tree(LIVE) == files and parts() == old and stays.alive() and proxied.alive() and not os.path.exists(STAGED), (old, parts()))
    r = bpfroute("try")
    ok("K8", "nothing of the programs that were tried is left", r[0] == 0 and pins() == pinned, (r, pins()))
    r = broken(ksud_install)
    ok("K8", "a configuration that was wrong before is no reason", r == (True, [], True), r)
    # what it says of itself until it runs
    for tags, want in (("zh-CN", "在内核中按应用、域名和地址分流"), ("en-US", "Routes by app, domain, and address in the kernel")):
        choose(tags)
        r = ksud_install()
        ok("K8", f"it is described in the language of the app: {tags}", r[0] and f"description={want}\n" in open(LIVE + "/module.prop").read(), r)
    choose(None)
    usable()
    old = parts()
    r = ksud_install(packed("init", **{"initrc/bpfroute.rc": open(LIVE + "/initrc/bpfroute.rc", "rb").read() + b"    oneshot\n"}))
    ok("K8", "one that init has to be told something else for waits for the next start", r == (True, [], False) and parts() == old and state()["module"] == "restart" and state()["run"] == "on", (r, state()))
    shutil.rmtree(STAGED)
    os.unlink(LIVE + "/update")
    r = ksud_install(packed("comment", **{"initrc/bpfroute.rc": b"# a comment\n" + open(LIVE + "/initrc/bpfroute.rc", "rb").read()}))
    ok("K8", "a changed comment in the service definition does not require a reboot", r == (True, [], True), r)


@case("K16")
def first_module():
    """The app installs it, and everything can be set before the phone starts again."""
    clean()
    app_there()
    shutil.rmtree(LIVE)
    shutil.rmtree(HOME + "/run")
    r = ksud_install()
    s = state()
    ok("K16", "it is there, and waits for the next start", r == (True, [], True) and (s["module"], s["run"]) == ("restart", "down"), (r, s))
    r = asked("server", "set", input=server_is()), routes("direct com.tencent.mm@0"), asked("options", "set", input=lines_of("lan on"))
    ok("K16", "a server, where apps go and the options can be set", r == ((0, []),) * 3, r)
    r = asked("start")
    ok("K16", "it is not started without init, which would not look after it", code(r) == "down" and not left() and state()["module"] == "restart", (r, left()))
    r = ksud_install()
    ok("K16", "another one before that changes nothing of it", r == (True, [], True) and state()["module"] == "restart" and not left(), (r, state()))
    new_log()
    r = restarted()
    ok("K16", "with the next start it is on, by itself", r.returncode == 0 and usable() and (state()["module"], state()["run"]) == ("ok", "on"), (r, state()))
    ok("K16", "as it was set", direct(4, app(WECHAT, tcp, WEB[4])) and asked("options")[1][0]["lan"] is True)
    for mark, want in (("disable", "disabled"), ("remove", "removed")):
        write(f"{LIVE}/{mark}", "")
        s = state()
        os.unlink(f"{LIVE}/{mark}")
        ok("K16", f"switched off or removed in KernelSU, it says so and goes on: {want}", (s["module"], s["run"]) == (want, "on"), s)
    # what there was of an update when the phone lost its power
    good = open(LIVE + "/bin/resolve", "rb").read()
    write(LIVE + "/bin/resolve", "")
    r = restarted()
    ok("K16", "a file is not as it was packed: that is found when the phone starts", state()["module"] == "corrupt", (r, state()))
    r = ksud_install()
    ok("K16", "installed again it is whole", r == (True, [], True) and open(LIVE + "/bin/resolve", "rb").read() == good and wait_for("ok", lambda: state()["module"] == "ok") and usable(), (r, state()))
    r = restarted()
    ok("K16", "and stays so", state()["module"] == "ok", (r, state()))
    clean(CONF)
    start()


def count_failed(n):
    """So many queries that failed, right in the table: bpf(2)."""
    number = {"x86_64": 321, "aarch64": 280}[os.uname().machine]
    path = ctypes.create_string_buffer(b"/sys/fs/bpf/bpfroute/relay_stats")
    fd = libc.syscall(number, 7, struct.pack("QII", ctypes.addressof(path), 0, 0), 16)
    key, value = ctypes.c_uint32(3), ctypes.c_uint64(n)
    if fd < 0 or libc.syscall(number, 2, struct.pack("I4xQQQ", fd, ctypes.addressof(key), ctypes.addressof(value), 0), 32):
        raise OSError(ctypes.get_errno(), "bpf")
    os.close(fd)


@case("K9")
def updated():
    """As ksud has it: hot_install.rs."""
    usable()
    count_failed(528)
    stays, old, was = Held(WECHAT, WEB[4]), parts(), log()
    ok("K9", "a count is there", stat()["relay_failed"] == 528, stat())
    cap.packets()
    got, over = [], threading.Event()

    def goes_on():
        while not over.is_set():
            got.append(app(PROXIED, tcp, WEB[4], 443, 5, 2))
    asking = threading.Thread(target=goes_on)
    asking.start()
    p = ksud_install()
    ok("K9", "all three are of the new one", p == (True, [], True) and wait_for("the new ones", lambda: 0 not in parts() and not set(parts()) & set(old)) and
       all(os.readlink(f"/proc/{pid}/exe").startswith(MODULE) for pid in parts()), (p, old, parts(), log()[-1500:]))
    ok("K9", "and work", usable())
    over.set()
    asking.join()
    ok("K9", "meanwhile nothing went outside", not cap.packets(WEB[4]) and any(by_proxy(4, g) for g in got), got)
    ok("K9", "what is direct has gone on", stays.alive())
    ok("K9", "what went wrong is counted from 0 again, and it is said how much that was", stat()["relay_failed"] == 0 and re.search(r"counters of the previous version: .*relay_failed 528", log()[len(was):]), (stat(), log()[len(was):]))
    ok("K9", "the log goes on and does not take it for an end by others", log().startswith(was) and "updated, replacing the daemon" in log()[len(was):] and not [l for l in log()[len(was):].splitlines() if "ended by" in l], log()[len(was):])


def ctl(what):
    """As setprop does, of something else than this program."""
    s = socket.socket(socket.AF_UNIX)
    s.connect(PROPERTIES)
    s.sendall(struct.pack("<I32s92s", 1, what.encode(), b"bpfroute"))
    s.recv(1)
    s.close()


@case("K10")
def given_up():
    """What init leaves alone for good: Start() of service.cpp without the program, and ctl.stop."""
    usable()
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    old, there = parts(), MODULE + "/bin/bpfroute"
    os.rename(there, there + "-")
    killed(old[0])
    time.sleep(2.5)
    ok("K10", "without its program init does not start it", not service())
    os.rename(there + "-", there)
    ok("K10", "the daemon has init do it", wait_for("the service", service, 10) and "process is missing" in log(), log()[-1500:])
    was = service()
    ctl("ctl.stop")
    ok("K10", "so it does if something else has stopped the service", wait_for("the service", lambda: service() not in (0, was), 10), log()[-1500:])
    ok("K10", "all the while nothing else has changed", parts()[1:] == old[1:] and stays.alive() and proxied.alive(), (old, parts()))
    bpfroute("stop")
    time.sleep(5)
    ok("K10", "what the user has stopped stays so", not left(), left())
    start()


@case("K11")
def from_a_shell():
    """What the app runs: in a root shell that ends."""
    def does(command):
        return subprocess.run(["busybox", "sh", "-c", f"{BPFROUTE} {command} </dev/null"], capture_output=True, text=True)
    usable()
    ok("K11", "in KernelSU there is no page and no button besides the app", not os.path.exists(MODULE + "/webroot") and not os.path.exists(MODULE + "/action.sh"))
    old, stays = parts(), Held(PROXIED, WEB[4])
    said = does("app state")
    ok("K11", "to look at it changes nothing", said.returncode == 0 and [json.loads(l)["t"] for l in said.stdout.splitlines()] == ["state", "troubles"] and json.loads(said.stdout.splitlines()[0])["run"] == "on" and parts() == old and stays.alive(), said)
    r = does("app stop")
    ok("K11", "off by one command", r.returncode == 0 and not left() and state()["run"] == "off", (r, left()))
    r = does("app start")
    ok("K11", "and on again, which outlives the shell", r.returncode == 0 and state()["run"] == "on" and usable(), r)
    r = broken(lambda: does("check"))
    ok("K11", "what is wrong with the configuration can be shown", r.returncode and "nonsense" in r.stderr, r)


@case("K12")
def told_by():
    """Who has stopped and started it, by the log alone."""
    bpfroute("stop")
    for name in ("", ".old"):
        if os.path.exists(HOME + "/run/bpfroute.log" + name):
            os.unlink(HOME + "/run/bpfroute.log" + name)
    # an app of the phone, whose root shell runs the script of the module
    r, w = os.pipe()
    boss = os.fork()
    if not boss:
        script = f"{BPFROUTE} start; sleep 1; {BPFROUTE} stop; true"
        os.execvp("busybox", ["busybox", "sh", "-c", script])
    os.waitpid(boss, 0)
    lines = log().splitlines()
    for what in ("start", "stop"):
        ok("K12", f"{what}: which process, of whom, for which user", [l for l in lines if re.search(rf"service: command {what}, process \d+ of busybox {boss} \(user 0\), of \S+ {os.getpid()} \(user 0\)", l)], lines)
    ok("K12", "nothing of what else was in the command", not [l for l in lines if "sleep" in l])
    ok("K12", "it says when it has stopped, as the last line", lines[-1].endswith("service: stopped, all apps connect directly"), lines[-3:])
    start()
    r = bpfroute("log")[1]
    ok("K12", "and is still there after the next start", "command stop" in r and "command start" in r.split("command stop")[1], r[:1500])


@case("K13", "K15")
def shown():
    """What the app of KernelSU has with the module: module-config.md."""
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
    ok("K13", "starting, then on", wait_for("it", lambda: says() == [start_mark, on], 5), says())
    killed(parts()[1])
    ok("K13", "while the daemon is not there that is said", wait_for("it", lambda: says()[2:] == [start_mark, on], 15), says())
    choose("zh-CN")
    start_mark, on, off, held = chinese
    follow = subprocess.Popen([BPFROUTE, "app", "state", "--follow"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    follow.stdout.readline()
    follow.stdin.close()
    ok("K15", "when the app is closed, the language that was chosen in it is used", follow.wait(10) == 0 and says()[-1] == on, says())
    n = len(says())
    ok("K15", "asked again nothing is written", asked("language")[1] == [{"t": "language", "tag": "zh-CN"}] and len(says()) == n, says())
    got = managed()
    r = asked("hold")
    ok("K13", "hold", got and r[0] == 0 and wait_for("it", lambda: says()[-1] == held, 5), (got, r, says(), log()[-1500:]))
    asked("start")
    ok("K13", "and on again", wait_for("it", lambda: says()[-1] == on, 5), says())
    asked("stop")
    ok("K13", "and off", says()[-1] == off, says())
    for tags, want in (("en-US,zh-CN", "en"), ("zh-Hans-SG", "zh-CN"), ("zh-TW", "en"), ("zh-Hant-HK", "en"), ("zh", "zh-CN"), ("", "en"), ("de", "en")):
        choose(tags)
        got = asked("language")[1]
        ok("K15", f"[{tags}] is {want}", got == [{"t": "language", "tag": want}] and says()[-1] == (chinese if want == "zh-CN" else english)[2], (got, says()[-1]))
    choose("zh-CN", wait=20)
    began = time.monotonic()
    got = asked("language")[1]
    ok("K15", "a system that does not answer is not waited for", got == [{"t": "language", "tag": "en"}] and time.monotonic() - began < 8, (got, time.monotonic() - began))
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
    ok("F5", "the rule comes back", by_proxy(4, got), got)
    rule = [sh(f"ip2 -{f} rule show pref 9000", check=False).stdout for f in (4, 6)]
    ok("F5", "for both families, for its bit alone", all("fwmark 0x200000/0x200000 lookup 990" in r for r in rule), rule)
    ok("F5", "nothing outside", not cap.packets(WEB[4]))


@case("F6", "F7")
def another_network():
    stays = Held(WECHAT, WEB[4])
    link_add(OTHER)
    link_up(OTHER)
    other = Capture(OTHER)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    got = app(WECHAT, tcp, WEB[4])
    ok("F6", "direct on the new one", direct(4, got, name=OTHER), got)
    ok("F6", "the proxy on the new one", usable())
    ok("F6", "nothing outside but the proxy", not [p for p in other.packets(WEB[6], NEAR[4])])
    a = query(PROXIED, "www.cn.example", net=OTHER)
    ok("F6", "names from its resolver", isinstance(a, bytes) and any(f"dns {NETS[OTHER]['gw'][4]} udp www.cn.example" in l for l in heard()), a)
    ok("F6", "the old one goes on while it is there", stays.alive())
    held = [Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])]
    ok("F6", "both work on the new one", all(h.alive() for h in held))
    link_down(OTHER)
    ended = [sockets(me(f, OTHER), destroy=True) for f in (4, 6)]
    ok("F6", "when it goes the app hears at once", sum(ended) >= 3 and not any(h.alive() for h in held), ended)
    ok("F6", "and the client has none of it left", wait_for("the end", lambda: not sockets(WEB[4]), 5), sockets(WEB[4]))
    default(UP)
    open("/run/default", "w").write(UP)
    ok("F6", "and back", usable() and wait_for("removed", lambda: f"{OTHER}: removed" in log(), 5))
    # one that ends within 10 s of its start is left for longer
    time.sleep(10)
    os.kill(service(), signal.SIGSTOP)
    os.kill(pids("daemon")[0], signal.SIGKILL)
    link_add(OTHER)
    link_up(OTHER)
    default(OTHER)
    gap, near = Held(PROXIED, WEB[4]), Held(WECHAT, WEB[4])
    ok("F7", "without the daemon nothing is judged there", gap.alive())
    os.kill(service(), signal.SIGCONT)
    ok("F7", "what began there ends when it is back", wait_for("the end", lambda: not gap.alive(), 20), log()[-1500:])
    ok("F7", "unless it is to be direct", near.alive())
    link_down(OTHER)
    default(UP)
    usable()


@case("F8")
def no_network():
    default(None)
    got = [app(u, tcp, WEB[f]) for u in (PROXIED, WECHAT) for f in (4, 6)]
    ok("F8", "says at once that there is none", got == ["error ENETUNREACH"] * 4, got)
    default(UP)


def went(cap, *to):
    """Whether anything went to one of these."""
    return bool(cap.packets(*to))


@case("F13")
def without_ipv6():
    app(PROXIED, tcp, WEB[4])
    ok("F13", "the server is reached by IPv6 where there is any", went(cap, SERVER[6]) and not went(cap, SERVER[4]))
    link_add(OTHER)
    link_up(OTHER, ipv6=False)
    other = Capture(OTHER)
    # netd first looks whether it leads anywhere
    time.sleep(3)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    ok("F13", "by IPv4 where there is none", usable() and went(other, SERVER[4]), log()[-1500:])
    got = app(PROXIED, tcp, WEB[6])
    ok("F13", "an app hears at once that it has no IPv6 itself", got == "error ENETUNREACH", got)
    got = app(PROXIED, udp, WEB[4])
    ok("F13", "UDP as well", by_proxy(4, got), got)
    default(UP)
    open("/run/default", "w").write(UP)
    link_down(OTHER)
    ok("F13", "and back", usable())


@case("F14")
def server_moves():
    def news(*to):
        said = len(log())
        default(UP)
        return wait_for("the news", lambda: any("changed to " + a in log()[said:] for a in to), 20)
    held = Held(PROXIED, WEB[4])
    open("/run/moved", "w").close()
    ok("F14", "the new address is found", news(*MOVED.values()), log()[-1500:])
    cap.packets()
    got = [app(PROXIED, f, WEB[4]) for f in (tcp, udp)]
    ok("F14", "what is new goes there", all(by_proxy(4, g) for g in got) and went(cap, *MOVED.values()), got)
    ok("F14", "what was connected stays while the old one answers", held.alive())
    os.unlink("/run/moved")
    ok("F14", "and back", news(*SERVER.values()) and usable())


@case("F15")
def server_away():
    direct_one = Held(WECHAT, WEB[4])
    server.kill()
    server.wait()
    cap.packets()
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 4) for f in (4, 6)] + [app(PROXIED, udp, WEB[4], 443, 5, False, 2)]
    ok("F15", "what goes by the proxy fails", not any(g.startswith("from ") for g in got), got)
    ok("F15", "and never directly", not went(cap, *WEB.values()))
    ok("F15", "what is direct works", direct_one.alive() and direct(4, app(WECHAT, tcp, WEB[4])))
    serve()
    began = time.time()
    ok("F15", "when the server is back so is the proxy, with nothing to be done", usable() and time.time() - began < 10, time.time() - began)
    got = app(PROXIED, udp, WEB[4])
    ok("F15", "UDP too", by_proxy(4, got), got)


@case("F16")
def mute_network():
    link_add(OTHER)
    link_up(OTHER)
    os.kill(NETS[OTHER]["resolver"], signal.SIGSTOP)
    default(OTHER)
    open("/run/default", "w").write(OTHER)
    heard()
    wait_for("the question", lambda: any("ss.example" in l for l in heard()), 5)
    open("/run/moved", "w").close()
    said = len(log())
    open("/run/default", "w").write(UP)
    default(UP)
    began = time.time()
    ok("F16", "the next network is asked at once", wait_for("the news", lambda: any("changed to " + a in log()[said:] for a in MOVED.values()), 20) and time.time() - began < 4, time.time() - began)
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
    ok("A11", "without the permission there is nothing of the local network", not any(g.startswith("from") for g in without) and app(WECHAT, tcp, gw[4]).startswith("from"), without)
    got = app(CLIENT_UID, tcp, gw[4], 443, 5, 2)
    ok("F17", "so it would be for the client", not got.startswith("from"), got)
    for f in (4, 6):
        system.system_starts()
        r = asked("server", "test", input=server_is(gw[f]))
        ok("F17", f"IPv{f}: a test of a server there", r[0] == 0 and r[1][0]["ok"] is True, r)
        system.system_starts()
        bpfroute("stop")
        start(CONF.replace("ss.example", gw[f]).replace("\t\tserver_resolver = direct\n", ""))
        ok("F17", f"IPv{f}: the proxy is reached", usable())
        cap.packets()
        got = [app(PROXIED, t, WEB[4]) for t in (tcp, udp)]
        ok("F17", f"IPv{f}: by TCP and by UDP", all(by_proxy(4, g) for g in got) and not went(cap, WEB[4]), got)
        system.system_starts()
        got = app(PROXIED, tcp, WEB[4], 443, 5, 2)
        default(UP)
        ok("F17", f"IPv{f}: the system has started again: with its network it is back", not got.startswith("from") and usable(), got)
    got = [app(SECOND, tcp, gw[f], 443, 5, 2) for f in (4, 6)]
    ok("A11", "nor has this program given it to the app", got == without, got)
    ok("F17", "nothing about it is in the log", "local network" not in log(), log()[-1500:])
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
    ok("F10", "what goes into another VPN is left to it", any(d[0] >> 4 == 4 and d[16:20] == socket.inet_aton(WEB[4]) for d in got), got)
    ok("F10", "and that is said", wait_for("the line", lambda: "tun0: not in uplink, not routing its traffic" in log(), 5))
    sh("ip2 -n phone rule del pref 13000")
    os.close(fd)
    # a device behind this phone
    sh("ip2 netns add guest; ip2 -n phone link add ap0 type veth peer name eth0 netns guest; ip2 -n phone addr add 192.168.43.1/24 dev ap0; ip2 -n phone link set ap0 up;"
       "ip2 -n guest addr add 192.168.43.9/24 dev eth0; ip2 -n guest link set eth0 up; ip2 -n guest route add default via 192.168.43.1;"
       f"ip2 -n phone rule add pref 21000 iif ap0 lookup {NETS[UP]['table']}; ip2 -n phone rule add pref 20000 to 192.168.43.0/24 lookup main;"
       f"ip2 -n net route add 192.168.43.0/24 via {me(4)}")
    sysctl("ipv4/ip_forward", "1")

    def guest():
        return app(0, lambda: (enter("guest"), tcp(WEB[4]))[1])
    got = guest()
    ok("F12", "goes as the system has it", got.startswith("from 192.168.43.9 "), got)
    sysctl("ipv4/ip_forward", "0")
    sh("ip2 -n phone link del ap0; ip2 -n phone rule del pref 21000; ip2 -n phone rule del pref 20000")


@case("F9")
def over_ipv6():
    """A mobile network without IPv4: v4-NAME takes it, and it leaves as IPv6 by NAME."""
    if not UP.startswith("rmnet"):
        return
    fd = tun("phone", "v4-" + UP, 65534)
    nat = lambda a: socket.inet_ntop(AF[6], bytes.fromhex("0064ff9b") + bytes(8) + socket.inet_aton(a))
    words = lambda b: sum(struct.unpack(f"!{len(b) // 2}H", b)) % 65535
    # the address of this side, with which the sum over both addresses stays that of IPv4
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
        ok("F9", f"{f.__name__}: judged by its IPv4 address alone", got.startswith(f"from {mine} to {nat(NEAR[4])} "), got)
        got = app(PROXIED, f, WEB[4])
        ok("F9", f"{f.__name__}: by the proxy", by_proxy(4, got), got)
        got = app(10126, f, WEB[4], 443, 5, *((True,) if f is udp else ()))
        ok("F9", f"{f.__name__}: refused", got == "error ECONNREFUSED", got)
    got = app(WECHAT, tcp, WEB[4], 443, 1 << 20, 60)
    ok("F9", "1 MiB, direct", got.endswith(" 1048576"), got)
    os.close(fd)
    sh(f"ip2 -n phone route replace default via {NETS[UP]['gw'][4]} dev {UP} table {NETS[UP]['table']}; tc2 qdisc del dev {UP} clsact")
    usable()


@case("D6")
def private_name():
    """A host name in Private DNS: PrivateDnsConfiguration.cpp tries it at once, and after a failure not for a minute."""
    dot = lambda uid=1051: app(uid, tcp, WEB[4], 853)
    private_dns("off")
    reload(CONF)
    ok("D6", "off: nothing is said of it", usable() and "Private DNS" not in log(), log()[-800:])
    with concurrent.futures.ThreadPoolExecutor() as pool:
        first = pool.submit(dot)
        private_dns("hostname")
        ok("D6", "a host name: the first try already gets through, by the rules", by_proxy(4, first.result()), first.result())
    ok("D6", "that is told of", wait_for("the line", lambda: "Private DNS has a host name" in log(), 5), log()[-800:])
    ok("D6", "it stays so", by_proxy(4, dot()) and by_proxy(6, app(1051, tcp, WEB[6], 853)) and by_proxy(4, app(1051, udp, WEB[4], 443)))
    ok("D6", "a name is still found by who asks without encryption", isinstance(query(PROXIED, "web.example", net=UP), bytes))
    stays, mine = Held(1051, WEB[4], 853), Held(PROXIED, WEB[4], 853)
    t = time.time()
    private_dns("opportunistic")
    ok("D6", "automatic again: what was encrypted ends, nothing else", wait_for("the end", lambda: not stays.alive(), 5) and mine.alive(), time.time() - t)
    ok("D6", "and is refused", dot() == "error ECONNREFUSED")
    ok("D6", "that is told of", "Private DNS no longer has a host name" in log(), log()[-800:])
    private_dns("hostname")
    reload(CONF)
    ok("D6", "known after a new start as well", wait_for("it", lambda: by_proxy(4, dot()), 8), log()[-800:])
    reload(CONF.replace("private-dns(automatic)", "uid(1051)"))
    ok("D6", "a rule for the number alone holds always, and it is said what to do", wait_for("the line", lambda: "set it to Automatic or Off" in log(), 5) and dot() == "error ECONNREFUSED", log()[-800:])
    write("/run/private_dns_mode", "")
    reload(CONF)
    ok("D6", "it cannot be read: as if it were automatic, and that is said", wait_for("the line", lambda: "failed to read Private DNS" in log(), 5) and dot() == "error ECONNREFUSED", log()[-800:])
    os.unlink("/system/bin/cmd")
    reload(CONF)
    usable()


@case("I1")
def inbound():
    """Somebody connects to the phone: its answers go back as they came."""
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
    ok("I1", "an app that is direct and listens is reached", got == "hello", got)
    os.kill(pid, signal.SIGKILL)


@case("P1", "P2", "P3")
def seen_by_apps():
    """What an app can find out by itself: see the section of the test plan."""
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
    for what, uid, inside in (("an app", PROXIED, True), ("the system", 1000, True), ("another machine", 0, False)):
        got = {}
        for port in (nobody, *ours):
            got[port] = [app(uid, lambda: (inside or enter("net")) and "" or knock(kind, a, port)) for a in (mine if inside else mine[2:]) for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
        ok("P1", f"{what} finds these ports as one that nobody has", set(got[nobody]) == {"error ECONNREFUSED"} and all(g == got[nobody] for g in got.values()), got)

    def scan(address):
        found = []
        for port in range(1, 65536):
            s = socket.socket(family(address))
            # one that was given this very port connects to itself: RFC 9293, 3.5
            if s.connect_ex((address, port)) == 0 and s.getsockname() != s.getpeername():
                found.append(port)
            s.close()
        return str(found)
    got = [app(PROXIED, scan, a) for a in ("127.0.0.1", "::1")]
    ok("P1", "nor does it find another by trying them all", got == ["[]", "[]"], got)

    def look():
        """The interfaces, the addresses and what a connection says of itself."""
        out = [sorted(n for _, n in socket.if_nameindex())]
        for f in (4, 6):
            for a in (WEB[f], WEB[f]):
                s = socket.create_connection((a, 443), 5)
                out.append((s.getsockname()[0], s.getpeername()[:2], s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16)))
        return repr(out)
    got = app(PROXIED, look), app(WECHAT, look)
    ok("P2", "one that goes by the proxy sees what one sees that goes directly", got[0] == got[1] and "wlan0" in got[0] + "wlan0" and me(4) in got[0], got)
    bpfroute("stop")
    without = app(PROXIED, look)
    ok("P2", "and what it sees without this program", without == got[0], (without, got[0]))
    start()
    usable()
    names = [socket.if_nameindex()]
    ok("P3", "there is no interface of a VPN", not [n for n in names[0] if n[1].startswith(("tun", "ppp", "wg", "utun")) and n[1] != "tunl0"], names)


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
    """A socket that stays, of this user."""

    def __init__(self, uid, address):
        self.to = (address, 443)
        self.s = socket.socket(family(address), socket.SOCK_DGRAM)
        self.s.settimeout(5)
        os.fchown(self.s.fileno(), uid, -1)

    def ask(self):
        self.s.sendto(b"x" * 5, self.to)
        return self.s.recv(4096).decode()


@case("N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8")
def lists():
    at = [HOME + "/straight.list", HOME + "/tunneled.list"]
    shown = lambda: [l for l in subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout.splitlines() if l.startswith("app\t")]
    write(HOME + "/bpfroute.conf", LISTS)
    code, text = bpfroute("check")
    ok("N1", "a list that is not there is empty, and check says so", code == 0 and all(f"{a}: no such file, the set is empty" in text for a in at), text)
    r, up = reload(LISTS)
    ok("N1", "it is no reason not to start", up and usable(), (r, log()[-2000:]))
    out = subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout.splitlines()
    ok("N1", "apps shows the sets, their files and rules", out == [
        f"set\tstraight\t{at[0]}", "rule\tstraight\tdirect\tapp(@straight) -> direct",
        f"set\ttunneled\t{at[1]}", "rule\ttunneled\tvps\tapp(@tunneled) && dport(443) -> vps"], out)

    r = apps_set("straight com.example.app", "tunneled com.example.second")
    ok("N2", "a list is taken", r == (0, ""), r)
    ok("N1", "and shown", shown() == ["app\tstraight\tcom.example.app", "app\ttunneled\tcom.example.second"], shown())
    ok("N2", "the files are root's alone", [os.stat(a).st_mode & 0o777 for a in at] == [0o600] * 2)
    was, began = [pids(n) for n in ("daemon", "oem_2990")], log().count(" ready\n")
    turns, leaves = Held(PROXIED, WEB[4]), Held(SECOND, WEB[6])
    stays, by, other, system = Held(WECHAT, WEB[4]), Held(10130, WEB[4]), Held(10130, WEB[6]), Held(NETWORK, WEB[4])
    datagrams, back = HeldUdp(PROXIED, WEB[4]), HeldUdp(SECOND, WEB[6])
    ok("N2", "before, one is direct", direct(4, app(PROXIED, tcp, WEB[4])) and direct(4, datagrams.ask()))
    ok("N2", "the other by the proxy", by_proxy(6, app(SECOND, tcp, WEB[6])) and by_proxy(6, back.ask()))
    r = apps_set("straight com.example.second", "tunneled com.example.app")
    # nothing waits here: it holds when the command returns
    got = app(PROXIED, tcp, WEB[4]), datagrams.ask(), app(SECOND, tcp, WEB[6]), back.ask()
    ok("N2", "the two change places", r == (0, ""), r)
    ok("N2", "what was direct ends and connects by the proxy", not turns.alive() and by_proxy(4, got[0]), got)
    ok("N2", "its UDP socket goes by the proxy", by_proxy(4, got[1]), got)
    ok("N2", "what was by the proxy ends and connects directly", not leaves.alive() and direct(6, got[2]), got)
    ok("N2", "its UDP socket goes directly", direct(6, got[3]), got)
    ok("N3", "what is direct as before goes on", stays.alive() and system.alive())
    ok("N3", "what is by the proxy as before goes on", by.alive() and other.alive())
    ok("N3", "nothing was started again", [pids(n) for n in ("daemon", "oem_2990")] == was and log().count(" ready\n") == began, log()[-1500:])

    near, web, same = Held(SECOND, NEAR[4]), Held(SECOND, WEB[4]), Held(PROXIED, WEB[4], 80)
    r = apps_set()
    ok("N4", "both lists are empty", r == (0, "") and not shown(), (r, shown()))
    ok("N4", "what another rule sends the same way goes on", near.alive() and same.alive(), (near.alive(), same.alive()))
    ok("N4", "what none does ends", not web.alive())

    apps_set("straight com.example.app", "tunneled com.example.second")
    held, files = Held(PROXIED, WEB[4]), [open(a).read() for a in at]
    for what, lines, end, says in (
            ("a set that is not there", ("straight com.example.second", "nowhere com.example.app"), True, "line 2: nowhere: unknown app set"),
            ("what is no package", ("straight com.example/x",), True, "line 1: com.example/x: invalid package name"),
            ("a user that cannot be", ("straight com.example.app@99999",), True, "line 1: com.example.app@99999: invalid package name"),
            ("a line without an app", ("straight",), True, "line 1: expected"),
            ("half a list", ("straight com.example.second",), False, "missing end"),
            ("nothing", (), False, "missing end"),
            ("too many", tuple(f"straight com.example.n{i}" for i in range(4097)), True, "more than 4096")):
        r = apps_set(*lines, end=end)
        ok("N5", f"{what} is refused", r[0] and says in r[1], r)
    ok("N5", "and nothing is changed", [open(a).read() for a in at] == files and held.alive() and direct(4, app(PROXIED, tcp, WEB[4])))

    before = Held(10131, WEB[4])
    r = apps_set("straight com.example.later", "straight com.example.second@10", "straight com.example.later")
    ok("N6", "one that is not installed is taken, and once", r == (0, "") and shown() == ["app\tstraight\tcom.example.later", "app\tstraight\tcom.example.second@10"], (r, shown()))
    ok("N6", "one of a user is that user's", direct(4, app(1010125, tcp, WEB[4])) and by_proxy(4, app(SECOND, tcp, WEB[4])))
    ok("N6", "until it is installed nothing is its", before.alive() and by_proxy(4, app(10131, tcp, WEB[4])))
    write(PACKAGES, LIST + "com.example.later 10131 0 /data/user/0/x default none 0 1\n", 0o640)
    ok("N6", "once it is, it goes by the list", wait_for("the new app", lambda: direct(4, app(10131, tcp, WEB[4])), 5) and not before.alive())
    write(PACKAGES, LIST, 0o640)

    many = tuple(f"straight com.example.n{i}" for i in range(4095))
    began = time.monotonic()
    r = apps_set(*many, "straight com.example.app")
    ok("N6", "4096 are taken in less than a second", r[0] and "more than 4096" in r[1] or r == (0, "") and time.monotonic() - began < 1, (r, time.monotonic() - began))

    apps_set("straight com.example.app")
    held = Held(PROXIED, WEB[4])
    for i in range(2):
        write(at[i], open(at[i]).read() + "not/one\n")
        for command in ("check", "reload", "apps"):
            code, text = bpfroute(command)
            ok("N8", f"{command} names the line with a mistake", code and f"{at[i]}:{2 - i}: not/one: not a package, or a package@user" in text, text)
        write(at[i], open(at[i]).read().replace("not/one\n", "# a remark\n\n"))
    ok("N8", "and all goes on", held.alive() and direct(4, app(PROXIED, tcp, WEB[4])))

    bpfroute("stop")
    r = apps_set("straight com.example.second")
    ok("N7", "without the service it is said that it is for later", r[0] == 0 and "not running" in r[1], r)
    start(LISTS)
    ok("N7", "and holds then", usable() and direct(4, app(SECOND, tcp, WEB[4])) and by_proxy(4, app(PROXIED, tcp, WEB[4])))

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
    """By a socket that is connected, only such a one hears of errors: udp(7)."""
    return udp(address, connected=True)


def multicast():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me(4)))
    s.sendto(b"x", (MDNS, 5353))
    return "sent"


def listens(uid):
    """An app that waits for others, and how one of them can reach it."""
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
    ok("B1", "it starts", up and usable(), (r, log()[-2000:]))
    gw = NETS[UP]["gw"][4]
    everything = [("TCP", tcp, WEB[4]), ("TCP over IPv6", tcp, WEB[6]), ("UDP", asks, WEB[4]), ("UDP over IPv6", asks, WEB[6]), ("TCP in the LAN", tcp, gw), ("ICMP", ping, gw)]
    before = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B1", "before, all of it works", not [g for g in before.values() if "error" in g or not g], before)
    lan, far, mine = Held(PROXIED, NEAR[4]), Held(PROXIED, WEB[4]), Held(SECOND, WEB[4])
    pid, visit = listens(PROXIED)
    ok("B3", "before, others reach the app", app(0, visit) == "echo ")
    enter("net")
    guest = socket.create_connection((me(4), 5555), 3)
    enter("phone")
    r = apps_set("block com.example.app")
    ok("B4", "what the app had ends at once", r == (0, "") and not lan.alive() and not far.alive(), r)
    try:
        guest.sendall(b"echo ")
        heard_of = guest.recv(9)
    except OSError as e:
        heard_of = e
    ok("B4", "so does what others began", heard_of != b"echo ", heard_of)
    guest.close()
    ok("B4", "that of another app goes on", mine.alive())
    cap.packets(), heard()
    began = time.monotonic()
    after = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B1", "the app hears of each that it is refused, at once", all(g.startswith("error E") for g in after.values()) and time.monotonic() - began < 4, (after, time.monotonic() - began))
    a = [query(PROXIED, "near.example", net=UP, f=f) for f in (4, 6)]
    ok("B1", "its queries are refused", all(isinstance(x, OSError) for x in a), a)
    if UP == "wlan0":
        a = query(PROXIED, "near.example", server=f"{ROUTER}%wlan0")
        ok("B1", "also those to a link-local resolver", isinstance(a, ConnectionRefusedError), a)
    app(PROXIED, multicast)
    ok("B1", "nothing is seen outside, not even to a group", not cap.packets(WEB[4], WEB[6], gw, NEAR[4], MDNS, ROUTER) and not heard())
    lo = lambda: (lambda s: (s.connect(s.getsockname()), s.send(b"x"), s.recv(9).decode())[2])((lambda s: (s.bind(("127.0.0.1", 0)), s.settimeout(2), s)[2])(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)))
    ok("B1", "within the device it talks as before", app(PROXIED, lo) == "x", app(PROXIED, lo))
    got = app(0, visit)
    ok("B3", "nobody reaches it", got.startswith("error"), got)

    r = apps_set("lan-only com.example.app")
    got = {what: app(PROXIED, f, to) for what, f, to in everything}
    ok("B2", "in the LAN it is direct", r == (0, "") and got.pop("TCP in the LAN").startswith(f"from {me(4)} "), (r, got))
    ok("B2", "a ping there too", got.pop("ICMP").startswith("answered"), got)
    ok("B2", "everything else is refused", all(g.startswith("error E") for g in got.values()), got)
    ok("B2", "so are its queries, wherever to", all(isinstance(query(PROXIED, "near.example", net=UP, f=f), OSError) for f in (4, 6)) and (UP != "wlan0" or isinstance(query(PROXIED, "near.example", server=f"{ROUTER}%wlan0"), OSError)))
    ok("B2", "outside there is none of it", not cap.packets(WEB[4], WEB[6]) and not heard())
    app(PROXIED, multicast)
    ok("B2", "it still finds what is there", cap.packets(MDNS))
    ok("B3", "one in the LAN reaches it", app(0, visit) == "echo ")
    os.kill(pid, signal.SIGKILL)
    out = subprocess.run((BPFROUTE, "apps"), capture_output=True, text=True).stdout
    ok("B2", "apps names the target", "rule\tlan-only\tlan-only\tapp(@lan-only) -> lan-only" in out and "rule\tblock\treject\tapp(@block) -> reject" in out, out)

    apps_set()
    held_for = Held(SECOND, WEB[4], whom=PROXIED)
    stays = Held(SECOND, WEB[4], whom=1051)
    apps_set("block com.example.app")
    ok("B5", "what another app has open for this one ends", not held_for.alive() and stays.alive())
    ok("B5", "nor can it open one", attempt(SECOND, PROXIED) == "ECONNREFUSED", attempt(SECOND, PROXIED))
    ok("B5", "one that is not for it goes on", attempt(SECOND, WECHAT) == attempt(SECOND, 0) == attempt(SECOND, 1051) == "", (attempt(SECOND, WECHAT), attempt(SECOND, 0)))
    ok("B5", "what the system itself does is not anybody's", attempt(1000, PROXIED) == "", attempt(1000, PROXIED))
    apps_set("block com.example.second")
    ok("B5", "who opens it counts as well", attempt(SECOND, WECHAT) == "ECONNREFUSED", attempt(SECOND, WECHAT))
    apps_set()

    for where, text in (("below another rule", CLOSED.replace("	app(@lan-only) -> lan-only\n", "").replace("	daddr(@near) ||", "	app(@lan-only) -> lan-only\n	daddr(@near) ||")),
                        ("with another condition", CLOSED.replace("app(@lan-only) ->", "app(@lan-only) && dport(80) ->"))):
        write(HOME + "/bpfroute.conf", text)
        r = bpfroute("check")
        ok("B6", f"lan-only {where} is refused, with the rule", r[0] and "a rule with lan-only can only use app() and uid(), and must precede all other rules" in r[1] and "-> lan-only" in r[1], r)
    reload(CONF)
    usable()


def attempt(uid, whom):
    try:
        Held(uid, WEB[4], whom=whom)
        return ""
    except OSError as e:
        return __import__("errno").errorcode.get(e.errno, "timeout")


# ---- the app that shows and sets it: interface.md ----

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
	ipset private { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 }
	app mine { file(mine.list) }
}
dns {
	dport(53) -> hijack
}
route {
	uid(1051) && dport(853, 443)        -> reject
	uid(0-9999)                         -> direct
	app(com.android.captiveportallogin, com.example.absent) -> direct
	app(com.tencent.mm)                 -> direct
	app(com.example.refused@0)          -> reject
	app(@mine)                          -> vps
	app(com.tencent.mm@10)              -> vps
	daddr(@private)                     -> direct
	final                               -> vps
}
"""
APP_UID = 10140
APP_DIR = "/data/user/0/io.github.aliothlab.approuting/no_backup"
APP_KEY = APP_DIR + "/server.key"
LABEL = b"u:object_r:app_data_file:s0:c140,c256,c512,c768\0"
FIXED = ["app(@block) -> reject", "app(@lan-only) -> lan-only", "private-dns(automatic) && dport(853, 443) -> reject", "system(essential) -> direct",
         "app(@direct) -> direct", "app(@proxy) -> proxy"]
LAN_OPEN = "daddr(@lan) -> direct"
LAN_SET = "	ipset lan { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 169.254.0.0/16 fe80::/10 224.0.0.0/4 255.255.255.255 ff00::/8 }\n"
FORMAT = "# Format 2, by the app of the phone. It can be changed by hand: it needs\n"
FORMAT_BEFORE = "# The app of the phone changes this file, and it can be changed by hand: it needs\n"
PRIVATE_SET = "	ipset private { 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7 }\n"
# as it was until v0.1.0-197, until v0.1.0-180, and until v0.1.0-171
FIXED_197 = FIXED[:2] + ["uid(1051) && dport(853, 443) -> reject"] + FIXED[3:]
FIXED_180 = FIXED_197[:4] + ["daddr(@private) -> direct"] + FIXED_197[4:]
FIXED_171 = FIXED_180[:3] + FIXED_180[4:] + ["uid(0-9999) -> direct"]


def asked(*words, input=""):
    """Its status, and what it printed: an object a line."""
    p = subprocess.run((BPFROUTE, "app") + words, input=input, capture_output=True, text=True, timeout=60)
    return p.returncode, [json.loads(l) for l in p.stdout.splitlines()]


def code(answer):
    """The word for what is wrong, None if nothing is."""
    status, lines = answer
    failed = bool(lines) and lines[-1]["t"] == "error"
    return lines[-1]["code"] if failed and status else None if not status and not failed else f"{answer}"


def state():
    return asked("state")[1][0]


def lines_of(*lines, end=True):
    return "".join(l + "\n" for l in lines + (("end",) if end else ()))


def trusted():
    """As the module of Android that has them: the names are hashes of the subject."""
    roots = "/apex/com.android.conscrypt/cacerts"
    os.makedirs(roots, exist_ok=True)
    shutil.copy("/test/ca.pem", roots + "/00000000.0")


def server_is(host="ss.example", port=8443, key=KEY, *more, dns=None):
    return lines_of(f"host {host}", f"port {port}", *([] if dns is None else [f"dns {dns}"]), f"key {key}", *more)


def routes(*lines, default="proxy"):
    return asked("routes", "set", input=lines_of(f"default {default}", *lines))


class Follow:
    """A command that goes on until its standard input is closed."""

    def __init__(self, *words):
        self.p = subprocess.Popen((BPFROUTE, "app") + words, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lines = []
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for l in self.p.stdout:
            self.lines.append(json.loads(l))

    def has(self, f, seconds=6):
        """The first line that f holds for, or None."""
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
    """What the package manager and the app itself make."""
    os.makedirs(APP_DIR, exist_ok=True)
    os.chown(APP_DIR, APP_UID, APP_UID)
    os.chmod(APP_DIR, 0o700)
    os.setxattr(APP_DIR, "security.selinux", LABEL)
    os.makedirs("/data/user_de/0", exist_ok=True)
    os.makedirs("/data/user_de/10/com.tencent.mm", exist_ok=True)


def clean(conf=None):
    """As if nobody had ever set anything, or with this file."""
    bpfroute("stop")
    for name in os.listdir(HOME):
        if name not in ("run", "vps.key"):
            os.unlink(HOME + "/" + name)
    write(HOME + "/vps.key", KEY + "\n")
    shutil.rmtree("/data/user/0", ignore_errors=True)
    if conf:
        write(HOME + "/bpfroute.conf", conf)


def managed():
    """Set by the app from nothing, and it runs."""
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
    ok("G1", "without a server it is off and knows nothing else", [s[k] for k in ("t", "v", "module", "run", "net", "server", "key", "since")] == ["state", 1, "ok", "off", None, None, None, None], s)
    ok("G1", "there is no server to show, no rule and no app", asked("server") == (0, [{"t": "server", "host": None, "dns": None, "dns-resolver": None}]) and asked("rules") == (0, [{"t": "rules", "gen": None}])
       and asked("routes") == (0, [{"t": "routes", "default": "proxy", "apps": []}]))
    ok("G1", "it cannot start", [code(asked(w)) for w in ("start", "hold")] == ["no-server"] * 2 and code(asked("server", "adopt")) == "no-server")
    ok("G1", "and nothing is written", sorted(os.listdir(HOME)) == ["run", "vps.key"], os.listdir(HOME))
    for default_ in ("direct", "proxy"):
        r = routes("block com.example.refused@0", "direct com.tencent.mm@0", "proxy com.example.second@0", default=default_)
        got = asked("routes")[1][0]
        ok("G1", f"where apps go can be said before there is a server, by default {default_}", r == (0, []) and got == {"t": "routes", "default": default_, "apps": [
            {"app": "com.example.refused@0", "route": "block"}, {"app": "com.tencent.mm@0", "route": "direct"}, {"app": "com.example.second@0", "route": "proxy"}]}, (r, got))
    ok("G1", "of half of it nothing is taken", code(asked("routes", "set", input=lines_of("default direct", end=False))) == "syntax" and asked("routes")[1][0] == got and state()["run"] == "off")
    r = asked("server", "set", input=server_is())
    ok("G1", "a server is taken", r == (0, []), r)
    st = os.stat(APP_KEY)
    ok("G1", "its key is a file of the app's, for it alone", open(APP_KEY).read() == KEY + "\n" and (st.st_uid, st.st_gid, st.st_mode & 0o777) == (APP_UID, APP_UID, 0o600) and os.getxattr(APP_KEY, "security.selinux") == LABEL, st)
    text = open(HOME + "/bpfroute.conf").read()
    ok("G1", "and stands nowhere else", KEY not in text and not [n for n in os.listdir(HOME) if n != "run" and n != "vps.key" and KEY in open(HOME + "/" + n).read()] and not os.path.exists(APP_KEY + ".new"), text)
    ok("G1", "it is shown", asked("server")[1] == [{"t": "server", "host": "ss.example", "port": 8443, "method": "2022-blake3-aes-256-gcm", "key": "app", "dns": None, "dns-resolver": None}], asked("server"))
    ok("G1", "and the apps are where they were, no other one is there", asked("routes")[1][0] == got and not os.path.exists(HOME + "/default"), asked("routes"))
    s = state()
    ok("G1", "it is off, and has its key", (s["run"], s["key"]) == ("off", "ok"), s)
    began = int(time.time())
    r = asked("start")
    s = state()
    ok("G1", "when start returns it is on", code(r) is None and s["run"] == "on" and s["net"] and began <= s["since"] <= time.time(), (r, s))
    ok("G1", "starting once more changes nothing", asked("start") == (0, []) and state()["since"] == s["since"])
    ok("G1", "they hold at once", usable() and direct(4, app(WECHAT, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    ok("G1", "all else goes by the proxy", all(by_proxy(4, app(uid, tcp, WEB[4])) for uid in (ITSELF, 10130, SECOND)))
    clean()
    app_there()
    routes(default="direct")
    asked("server", "set", input=server_is())
    asked("start")
    ok("G1", "direct by default, if that was said before", asked("routes")[1][0] == {"t": "routes", "default": "direct", "apps": []} and wait_for("it", lambda: direct(4, app(PROXIED, tcp, WEB[4])), 10), asked("routes"))


def before(text):
    return text.replace(FORMAT, FORMAT_BEFORE).replace("\nset {\n", "\nset {\n" + PRIVATE_SET)


@case("G10")
def renewed_180():
    """A file that this program wrote from v0.1.0-172 to 180: the LAN was open to everybody."""
    for mine, kept in (("", False), ("	daddr(@private) && dport(9999) -> reject\n", True)):
        ok("G10", "it runs", managed())
        routes("direct com.android.captiveportallogin@0")
        asked("stop")
        os.unlink(HOME + "/wanted")
        text = open(HOME + "/bpfroute.conf").read()
        route = text.index("route {")
        write(HOME + "/bpfroute.conf", before(text[:route]) + "route {\n\t" + "\n\t".join(FIXED_180[:2]) + "\n" + mine + "\t" + "\n\t".join(FIXED_180[2:]) + "\n\tfinal -> proxy\n}\n")
        subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True)
        now = open(HOME + "/bpfroute.conf").read()
        want = text.replace(f"	{FIXED[1]}\n", f"	{FIXED[1]}\n" + mine)
        ok("G10", f"the LAN is closed, and nothing else has changed{', a rule of the user is there with its set' if kept else ''}", now == (want.replace("\nset {\n", "\nset {\n" + PRIVATE_SET) if kept else want), now)
        ok("G10", "an app that somebody has chosen is left", asked("routes")[1][0]["apps"] == [{"app": "com.android.captiveportallogin@0", "route": "direct"}], asked("routes"))
        ok("G10", "it runs with it", usable() and app(PROXIED, tcp, NETS[UP]["gw"][4]).startswith(f"from {NETS[UP]['gw'][4]} "))
    r = asked("options", "set", input=lines_of("lan on"))
    asked("stop")
    os.unlink(HOME + "/wanted")
    subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True)
    ok("G10", "opened by the user it stays so", asked("options")[1][0]["lan"] is True, (r, asked("options")))
    asked("options", "set", input=lines_of("lan off"))
    asked("stop")
    os.unlink(HOME + "/wanted")
    own = open(HOME + "/bpfroute.conf").read().replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	daddr(@private) -> direct\n")
    write(HOME + "/bpfroute.conf", own)
    subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True)
    ok("G10", "so it does if they wrote the rule themselves now", open(HOME + "/bpfroute.conf").read() == own and usable() and asked("options")[1][0]["lan"] is True, asked("options"))
    r = asked("options", "set", input=lines_of("lan off"))
    ok("G10", "and that one can be closed too", r == (0, []) and open(HOME + "/bpfroute.conf").read() == own.replace("	daddr(@private) -> direct\n", "") and asked("options")[1][0]["lan"] is False, (r, open(HOME + "/bpfroute.conf").read()))


@case("G10")
def renewed_197():
    """A file that this program wrote until v0.1.0-197: the encrypted queries of the system were refused whatever the user had set."""
    for lan in ("", f"	{LAN_OPEN}\n", "	daddr(@private) -> direct\n"):
        ok("G10", "it runs", managed())
        text = open(HOME + "/bpfroute.conf").read().replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	# mine\n" + lan)
        if lan:
            text = text.replace("\nset {\n", "\nset {\n" + (LAN_SET if "@lan" in lan else PRIVATE_SET))
        asked("stop")
        os.unlink(HOME + "/wanted")
        write(HOME + "/bpfroute.conf", text.replace(FIXED[2], FIXED_197[2]))
        subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True)
        now = open(HOME + "/bpfroute.conf").read()
        ok("G10", f"only that rule has changed, {lan.strip() or 'no rule for the LAN'}", now == text and usable(), now)


@case("G10")
def renewed():
    """A file that this program wrote until v0.1.0-171, with what it had put on the list itself."""
    ok("G10", "it runs", managed())
    asked("stop")
    os.unlink(HOME + "/wanted")
    text = open(HOME + "/bpfroute.conf").read()
    route = text.index("route {")
    old = before(text[:route]) + "route {\n\t" + "\n\t".join(FIXED_171[:3] + ["# mine", "dport(9999) -> reject"] + FIXED_171[3:]) + "\n\tfinal -> proxy\n}\n"
    write(HOME + "/bpfroute.conf", old)
    write(HOME + "/direct.list", "com.android.captiveportallogin@0\ncom.tencent.mm@0\norg.codeaurora.ims@0\ncom.qti.phone@10\ncom.example.second@0\n")
    write(HOME + "/block.list", "com.example.refused@0\n")
    for i, done in enumerate(("renewed", "once")):
        subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True)
        now = open(HOME + "/bpfroute.conf").read()
        at = [now.find("\t" + l + "\n") for l in FIXED]
        ok("G10", f"{done}: the rules are those of now, what somebody has added is there", -1 not in at and at == sorted(at) and "uid(0-9999)" not in now and "\t# mine\n\tdport(9999) -> reject\n" in now and "ipset private" not in now and "@private" not in now and now[:route] == text[:route], now)
        got = asked("routes")[1][0]["apps"]
        ok("G10", f"{done}: of the apps those are left that somebody has chosen", sorted((a["app"], a["route"]) for a in got) == [("com.android.captiveportallogin@0", "direct")] * i + [("com.example.refused@0", "block"), ("com.example.second@0", "direct"), ("com.tencent.mm@0", "direct")], got)
        ok("G10", f"{done}: it runs with them", usable() and by_proxy(4, app(ITSELF, tcp, WEB[4])) and direct(4, app(WECHAT, tcp, WEB[4])), log()[-1500:])
        # now it is somebody's choice
        routes("direct com.android.captiveportallogin@0", "direct com.tencent.mm@0", "direct com.example.second@0", "block com.example.refused@0")
        asked("stop")
        os.unlink(HOME + "/wanted")
    ok("G10", "the file before is kept", open(HOME + "/bpfroute.conf.old").read() == old)


def told(address, port, what=b"hello", timeout=5):
    """As an app does: it waits for the answer with its own end open."""
    s = socket.create_connection((address, port), timeout)
    s.sendall(what)
    return s.recv(99).decode()


@case("G11")
def troubles():
    ok("G11", "it runs", managed())
    said = lambda: asked("state")[1][1]
    none = {"t": "troubles", "apps": []}
    ok("G11", "no app has any", said() == none, said())
    follow = Follow("state", "--follow")
    follow.has(lambda l: l["t"] == "troubles")
    seen = lambda uid: [a for a in said()["apps"] if a["uid"] == uid]
    query(SECOND, "near.example", net=UP)

    def fails(uid, address, port=444, *what):
        """Nobody is there, and the server says so by its end, while others have an answer."""
        got = app(uid, told, address, port, *what)
        app(PROXIED, tcp, WEB[4])
        time.sleep(1.1)
        return got

    got = [fails(SECOND, NEAR[4]) for _ in range(4)]
    ok("G11", "one place that does not answer is not said", all(not g or g.startswith("error") for g in got) and not seen(SECOND), (got, said()))
    fails(SECOND, WEB[4])
    began = int(time.time())
    fails(SECOND, NEAR[4])
    now = seen(SECOND)
    ok("G11", "several are, with how many, since when and the last name", len(now) == 1 and now[0]["count"] >= 5 and began - 60 < now[0]["since"] <= began and now[0]["name"] == "near.example", (now, said()))
    ok("G11", "nobody else is", [a["uid"] for a in said()["apps"]] == [SECOND], said())
    ok("G11", "who follows hears it", follow.has(lambda l: l["t"] == "troubles" and [a["uid"] for a in l["apps"]] == [SECOND]), follow.lines)
    app(SECOND, tcp, WEB[4])
    ok("G11", "one answer, and it is over", wait_for("none", lambda: said() == none, 5) and follow.has(lambda l: l is follow.lines[-1] and l == none), (said(), follow.lines))
    for _ in range(2):
        fails(SECOND, NEAR[4])
        fails(SECOND, WEB[4])
    ok("G11", "again", wait_for("it", lambda: seen(SECOND), 5), said())
    routes("direct com.example.second@0")
    ok("G11", "it is over too if the app goes another way", said() == none, said())
    routes()
    got = [fails(SECOND, a, 443, b"none ") for a in (NEAR[4], WEB[4]) * 2]
    ok("G11", "an end without a word before it is no answer", got == [""] * 4 and seen(SECOND), (got, said()))
    app(SECOND, tcp, WEB[4])
    ok("G11", "one is", wait_for("none", lambda: said() == none, 5), said())

    server.kill()
    server.wait()
    for _ in range(4):
        for a in (NEAR[4], WEB[4]):
            app(PROXIED, tcp, a, 443, 5, 2)
    ok("G11", "the server is what is wrong: no app is said", said() == none, said())
    serve()
    ok("G11", "nor when it is back", usable() and said() == none, said())
    asked("stop")
    ok("G11", "nor once it is off", said() == none and follow.has(lambda l: l["t"] == "state" and l["run"] == "off"))
    follow.close()


INITIAL = b"\xc3\0\0\0\1\x08" + b"\x11" * 1194   # RFC 9000 17.2.2, as long as 14.1 wants it


class Quic:
    """What a client sends until it has an answer: RFC 9002 sends it again after 1 and 3 seconds."""

    def __init__(self, uid, address, port=444, what=INITIAL):
        self.s, self.what = socket.socket(family(address), socket.SOCK_DGRAM), what
        os.fchown(self.s.fileno(), uid, -1)
        self.s.connect((address, port))
        self.s.send(what)

    def answered(self, timeout=0):
        return bool(select.select([self.s], [], [], timeout)[0])


@case("G18")
def troubles_of_quic():
    ok("G18", "it runs", managed())
    said = lambda: asked("state")[1][1]
    none = {"t": "troubles", "apps": []}
    seen = lambda: {a["uid"]: a["count"] for a in said()["apps"]}
    both = (NEAR[4], WEB[4]) * 2
    query(SECOND, "near.example", net=UP)
    one, other, once, back, tcp_not, mixed, down, late = range(10501, 10509)

    def told_to(uid, places):
        """Over TCP: nobody is there, and the server says so by its end."""
        for a in places:
            app(uid, told, a, 444)

    ok("G18", "over QUIC there are answers", Quic(PROXIED, WEB[4], 443).answered(5))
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
    ok("G18", "nothing is said before 10 seconds are over", SECOND not in seen(), said())
    time.sleep(max(0, began + 3.5 - time.time()))
    for q in fails:
        q.s.send(q.what)
    ok("G18", "it falls back to TCP, as RFC 9114 wants it", by_proxy(4, app(back, tcp, WEB[4])))
    ok("G18", "or TCP does not work, and QUIC does", Quic(tcp_not, WEB[4], 443).answered(5))
    ok("G18", "no answer came", not any(q.answered() for q in fails + given_up))
    time.sleep(max(0, began + 12 - time.time()))
    told_to(late, both[:2])
    app(PROXIED, tcp, WEB[4])
    now = said()["apps"]
    ok("G18", "who has no answer at all is said, over QUIC, or some over it and some over TCP", {a["uid"]: a["count"] for a in now} == {SECOND: 5, mixed: 4}, now)
    ok("G18", "since the first one, with the last name", began - 2 <= next(a for a in now if a["uid"] == SECOND)["since"] <= began + 2, (now, began))
    q = Quic(SECOND, WEB[4], 443)
    q.s.close()
    ok("G18", "an answer ends it, also if the app is gone", wait_for("it", lambda: seen() == {mixed: 4}, 5), said())
    app(mixed, tcp, WEB[4])
    ok("G18", "one over TCP too", wait_for("it", lambda: said() == none, 5), said())
    Quic(late, WEB[4], 443).answered(5)
    told_to(late, both[:1])
    app(PROXIED, tcp, WEB[4])
    ok("G18", "one over QUIC begins the count over TCP anew", said() == none, said())

    server.kill()
    server.wait()
    fails = [Quic(uid, a) for uid in (SECOND, down) for a in both]
    time.sleep(3)
    for q in fails:
        q.s.send(q.what)
    serve()
    ok("G18", "the server is back", usable())
    time.sleep(9)
    ok("G18", "it was the server: no app is said", said() == none, said())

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
    ok("G18", "it is over if the app goes another way", said() == none, said())
    routes()


@case("G13")
def one_app_alone():
    """The server is as good as before, only an app asks where nobody answers."""
    ok("G13", "it runs", managed() and state()["server"] == "ok", state())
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
    ok("G13", "with a doubt the daemon asks itself", wait_for("it", said_so, 20) and "server: responds, but" in said_so()[0], log()[len(was):])
    time.sleep(15)
    over.set()
    looking.join()
    ok("G13", "the server is never said to be what is wrong", set(heard) == {"ok"}, heard)
    ok("G13", "it was asked once", len(said_so()) == 1, said_so())


@case("G2")
def adopted():
    clean(PHONE)
    app_there()
    write(HOME + "/mine.list", "com.example.second\ncom.example.app@0\n")
    start(PHONE)
    usable()
    before = asked("routes")[1][0]
    want = [("com.example.absent@0", "direct"), ("com.tencent.mm@0", "direct"), ("com.tencent.mm@10", "direct"),
            ("com.example.refused@0", "block"), ("com.example.second@0", "proxy"), ("com.example.app@0", "proxy")]
    ok("G2", "a file that somebody wrote is shown, each app where the first rule has it", before["default"] == "proxy" and [(a["app"], a["route"]) for a in before["apps"]] == want, before)
    ok("G2", "with its server, whose key is not the app's", asked("server")[1][0]["key"] == "module")
    ok("G2", "it can only be changed once it is adopted", code(routes("block com.example.app@0")) == "custom")
    shutil.rmtree("/data/user/0")
    r = asked("server", "adopt")
    ok("G2", "without the app's directory it is not", code(r) == "no-app", r)
    app_there()
    world.phone.set("false")
    r = asked("server", "adopt")
    ok("G2", "nor on a phone that is locked", code(r) == "locked", r)
    world.phone.set("true")
    ok("G2", "and all is as it was", open(HOME + "/bpfroute.conf").read() == PHONE and os.path.exists(HOME + "/vps.key") and state()["run"] == "on")
    stays = Held(WECHAT, WEB[4])
    r = asked("server", "adopt")
    ok("G2", "adopted", code(r) is None, (r, log()[-1500:]))
    text = open(HOME + "/bpfroute.conf").read()
    at = [text.find("\t" + l + "\n") for l in FIXED]
    ok("G2", "the rules stand in their order", -1 not in at and at == sorted(at) and "\tfinal -> proxy\n" in text, text)
    ok("G2", "what it said besides is there", all(l in text for l in ("uplink = wlan*, rmnet_data*, v4-*\n", "dns-cache = 1024", "dns = 1.1.1.1:53", "server = ss.example")), text)
    ok("G2", "but for the port, which nobody can know", 32768 <= port_in(text) <= 60999 and port_in(text) != 34685, text)
    ok("G2", "each app is where it was", asked("routes")[1][0]["default"] == "proxy" and sorted((a["app"], a["route"]) for a in asked("routes")[1][0]["apps"]) == sorted(want), asked("routes"))
    ok("G2", "the key has moved", asked("server")[1][0]["key"] == "app" and not os.path.exists(HOME + "/vps.key") and open(APP_KEY).read() == KEY + "\n")
    ok("G2", "the file before is kept", open(HOME + "/bpfroute.conf.old").read() == PHONE)
    ok("G2", "it is in use when the command returns", usable() and direct(4, app(WECHAT, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED")
    ok("G2", "what is direct has gone on", stays.alive())
    was = parts(), os.stat(HOME + "/bpfroute.conf").st_ino
    ok("G2", "once more does nothing", asked("server", "adopt") == (0, []) and (parts(), os.stat(HOME + "/bpfroute.conf").st_ino) == was)
    for what, text in (("a rule for a domain", PHONE.replace("	daddr(@private) ", "	domain(cn.example) -> direct\n	daddr(@private) ")),
                       ("one for a port", PHONE.replace("	daddr(@private) ", "	dport(123) -> direct\n	daddr(@private) ")),
                       ("two servers", PHONE.replace("	vps {", "	other {\n		type = shadowsocks\n		server = 192.0.2.1\n		server_port = 1\n		key = vps.key\n		port = 34686\n		dns = 1.1.1.1\n	}\n	vps {").replace("	app(@mine) ", "	app(com.example.other) -> other\n	app(@mine) "))):
        clean(text)
        app_there()
        ok("G2", f"{what} is left to who wrote it", [code(asked("server", "adopt")), code(routes()), code(asked("server", "set", input=server_is()))] == ["custom"] * 3 and open(HOME + "/bpfroute.conf").read() == text and not os.path.exists(APP_KEY),
           [asked("server", "adopt"), routes(), asked("server", "set", input=server_is())])


@case("G3")
def routes_set():
    ok("G3", "it runs", managed())
    old = parts()
    stays, turns, mine = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4]), Held(SECOND, WEB[4])
    r = routes("direct com.example.app@0", "block com.example.refused@0", "lan-only com.example.later@0", "proxy com.tencent.mm@0", "direct com.tencent.mm@10")
    ok("G3", "taken", r == (0, []), r)
    ok("G3", "it holds at once", direct(4, app(PROXIED, tcp, WEB[4])) and app(10126, tcp, WEB[4]) == "error ECONNREFUSED" and direct(4, app(1010124, tcp, WEB[4])))
    ok("G3", "only what goes elsewhere now has ended", stays.alive() and mine.alive() and not turns.alive() and parts() == old, (stays.alive(), mine.alive(), old, parts()))
    got = asked("routes")[1][0]
    ok("G3", "it is shown", got == {"t": "routes", "default": "proxy", "apps": [{"app": a, "route": r} for a, r in (("com.example.refused@0", "block"), ("com.example.later@0", "lan-only"), ("com.example.app@0", "direct"), ("com.tencent.mm@10", "direct"), ("com.tencent.mm@0", "proxy"))]}, got)
    was = got, open(HOME + "/bpfroute.conf").read()
    for what, text, says in (("half of it", lines_of("default direct", end=False), "syntax"), ("nothing", "", "syntax"), ("without a default", lines_of(), "syntax"),
                             ("two defaults", lines_of("default proxy", "default direct"), "syntax"), ("a word that is none", lines_of("default proxy", "allow com.example.app@0"), "syntax"),
                             ("no package", lines_of("default proxy", "block com/x@0"), "syntax"), ("no user", lines_of("default proxy", "block com.example.app"), "syntax"),
                             ("one app twice", lines_of("default proxy", "block com.example.app@0", "direct com.example.app@0"), "syntax"),
                             ("too many", lines_of("default proxy", *(f"block com.example.n{i}@0" for i in range(4097))), "too-many")):
        r = asked("routes", "set", input=text)
        ok("G3", f"{what}: {says}", code(r) == says, r)
    ok("G3", "nothing of that has changed anything", (asked("routes")[1][0], open(HOME + "/bpfroute.conf").read()) == was and parts() == old)
    for route, holds in (("block", lambda g: g == "error ECONNREFUSED"), ("direct", lambda g: direct(4, g)), ("lan-only", lambda g: g == "error ECONNREFUSED"), ("proxy", lambda g: by_proxy(4, g))):
        r = routes("direct com.example.app@0", f"{route} com.android.phone@0")
        got = app(RADIO, tcp, WEB[4])
        ok("G3", f"a part of the system too: {route}", r == (0, []) and holds(got), (r, got))
    direct_one = Held(PROXIED, WEB[4])
    r = routes("direct com.example.app@0", "proxy com.example.second@0", default="direct")
    ok("G3", "the default changes with a new daemon", r == (0, []) and parts()[1] != old[1] and parts()[0] == old[0], (r, old, parts()))
    ok("G3", "and holds when the command returns", direct(4, app(10130, tcp, WEB[4])) and direct_one.alive() and wait_for("the proxy", lambda: by_proxy(4, app(SECOND, tcp, WEB[4], 80, 5, 2))), log()[-1500:])
    ok("G3", "it is shown as well", asked("routes")[1][0]["default"] == "direct")
    asked("stop")
    ok("G3", "it can be changed while nothing runs", routes("block com.example.app@0") == (0, []) and asked("start")[0] == 0 and usable(SECOND) and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED")


@case("G4")
def another_server():
    ok("G4", "it runs", managed())
    was = open(HOME + "/bpfroute.conf").read(), open(APP_KEY).read()
    other = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
    for what, text in (("no key", lines_of("host a.example", "port 1")), ("a key that is none", server_is(key="abc")), ("half of it", server_is()[:-4]), ("no port", server_is(port=0)), ("port 65536", server_is(port=65536)),
                       ("no name", server_is(host="a_b/c")), ("something else in the name", server_is(host="a.example}")), ("a line of something else", server_is("ss.example", 8443, KEY, "method x"))):
        r = asked("server", "set", input=text)
        ok("G4", f"{what} is refused", code(r) == "syntax", r)
    tests = [("this one", server_is(), None), ("by its address", server_is(SERVER[4]), None), ("by its other address", server_is(SERVER[6]), None), ("a name that is not there", server_is("none.example"), "unresolved"),
             ("nobody there", server_is(port=8444), "unreachable"), ("another key", server_is(key=other), "silent"), ("somebody else there", server_is(WEB[4], 443), "silent"), ("one that ends without a word", server_is(WEB[4], 8446), "silent")]
    for what, text, says in tests:
        began = time.monotonic()
        r = asked("server", "test", input=text)
        ok("G4", f"a test of {what}: {says or 'ok'}", code(r) == says and (says or r[1][0]["ok"] is True and 0 <= r[1][0]["ms"] < 5000) and time.monotonic() - began < 10, (r, time.monotonic() - began))
    ok("G4", "none of it has changed anything", (open(HOME + "/bpfroute.conf").read(), open(APP_KEY).read()) == was and state()["run"] == "on")
    text = was[0].replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	# mine\n	dport(123) -> direct\n")
    write(HOME + "/bpfroute.conf", text)
    r = asked("server", "set", input=server_is(SERVER[4], 8443, other))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G4", "another one is taken, and only it is changed in the file", r == (0, []) and now == text.replace("server = ss.example", f"server = {SERVER[4]}").replace(f"port = {port_in(text)}", f"port = {port_in(now)}") and open(APP_KEY).read() == other + "\n", (r, now))
    wait_for("the client", lambda: 0 not in parts())
    got = app(PROXIED, tcp, WEB[4], 443, 5, 2)
    s = wait_for("the state", lambda: state()["server"] == "silent", 20) and state()
    ok("G4", "it does not know this key, and that is said", got.startswith("error") or not got, got)
    ok("G4", "in the state too", s and s["server"] == "silent" and s["run"] == "on", state())
    r = asked("server", "set", input=server_is())
    ok("G4", "and back", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (r, state()))
    r = asked("server", "set", input=server_is(WEB[4], 8446))
    ok("G4", "one that ends without a word has not answered", r == (0, []) and wait_for("the state", lambda: [app(PROXIED, told, WEB[4], 443)] and state()["server"] == "silent", 20), (r, state(), log()[-1500:]))
    r = asked("server", "set", input=server_is())
    ok("G4", "and back again", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (r, state()))


@case("G5")
def on_and_off():
    ok("G5", "it runs", managed())
    routes("direct com.tencent.mm@0")
    follow = Follow("state", "--follow")
    ok("G5", "who follows hears it at once", follow.has(lambda l: l.get("run") == "on"), follow.lines)
    stays, proxied = Held(WECHAT, WEB[4]), Held(PROXIED, WEB[4])
    cap.packets()
    r = asked("hold")
    ok("G5", "held", r == (0, []) and state()["run"] == "hold", (r, state()))
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 2) for f in (4, 6)] + [app(PROXIED, asks, WEB[4])]
    ok("G5", "what is for the proxy is refused", got == ["error ECONNREFUSED"] * 3 and not proxied.alive(), got)
    ok("G5", "nothing of it is outside, nor to the server but the end of what was", not cap.packets(WEB[4], WEB[6]) and not [p for p in cap.packets(SERVER[4], SERVER[6]) if p[0] != 6 or p[2] & 2])
    ok("G5", "the rest goes on", direct(4, app(NETWORK, tcp, WEB[4])) and direct(4, app(WECHAT, tcp, WEB[4])))
    ok("G5", "there is no client", not pids("oem_2990"))
    killed(*[p for p in parts() if p])
    ok("G5", "killed, it comes back held", wait_for("it", lambda: state()["run"] == "hold", 15) and app(PROXIED, tcp, WEB[4], 443, 5, 2) == "error ECONNREFUSED", state())
    since = state()["since"]
    r = asked("start")
    ok("G5", "and on again", r == (0, []) and state()["run"] == "on" and usable(), (r, state()))
    ok("G5", "since when the user started it stays", state()["since"] == since)
    wait_for("the follower", lambda: [l["run"] for l in follow.lines if l["t"] == "state"][-1] == "on", 3)
    asked("stop")
    s = state()
    ok("G5", "stopped, nothing is left", s["run"] == "off" and s["since"] is None and not left(), (s, left()))
    ok("G5", "who follows has heard of all of it", follow.has(lambda l: l.get("run") == "off") and [k for k, _ in itertools.groupby(l["run"] for l in follow.lines if l.get("run") in ("on", "hold", "off"))] == ["on", "hold", "on", "off"], follow.lines)
    ok("G5", "and ends with its input", follow.close() == 0)
    boot = lambda: subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True, text=True)
    boot()
    ok("G5", "stopped by the user, it does not start with the phone", not left() and state()["run"] == "off", left())
    asked("hold")
    asked("stop")
    r = asked("start")
    ok("G5", "started by the user, it does", r == (0, []) and usable())
    bpfroute("stop")
    os.unlink(HOME + "/wanted")
    boot()
    ok("G5", "as it does if nobody has said anything", usable() and state()["run"] == "on")
    asked("stop")
    os.rename(PROPERTIES, PROPERTIES + "-")
    r = asked("start")
    ok("G5", "init does not know it: down", code(r) == "down" and state()["run"] == "down" and code(asked("start")) == "down" and not left(), (r, state()))
    ok("G5", "of the network nothing is known then", state()["net"] is None, state())
    os.rename(PROPERTIES + "-", PROPERTIES)
    os.unlink(HOME + "/run/unknown")
    write(MODULE + "/disable", "")
    ok("G5", "so is a module that is switched off", state()["run"] == "down" and code(asked("start")) == "down")
    os.unlink(MODULE + "/disable")
    ok("G5", "and once it is not, it starts", asked("start") == (0, []) and usable())
    text = open(HOME + "/bpfroute.conf").read()
    asked("stop")
    write(HOME + "/bpfroute.conf", text.replace("final -> proxy", "final -> nowhere"))
    ok("G5", "a mistake in the file is said, and it does not start", code(asked("start")) == "config" and not left(), left())
    bpfroute("start")
    ok("G5", "started nevertheless, it is bad", wait_for("bad", lambda: state()["run"] == "bad" and app(PROXIED, tcp, WEB[4]) == "error ECONNREFUSED", 8), state())
    write(HOME + "/bpfroute.conf", text)
    bpfroute("reload")
    ok("G5", "and on once it is corrected", wait_for("on", lambda: state()["run"] == "on", 15) and usable())


@case("G6")
def locked():
    ok("G6", "it runs", managed())
    asked("stop")
    write("/run/key", open(APP_KEY).read())
    os.unlink(APP_KEY)
    world.phone.set("false")
    cap.packets()
    os.unlink(HOME + "/wanted")
    p = subprocess.run(["busybox", "sh", MODULE + "/service.sh"], capture_output=True, text=True)
    s = wait_for("it", lambda: state()["run"] == "on", 15) and state()
    ok("G6", "before the phone is unlocked it runs without the key", s and s["key"] == "locked", (p, s, log()[-1500:]))
    got = [app(PROXIED, tcp, WEB[f], 443, 5, 2) for f in (4, 6)]
    ok("G6", "what is for the proxy is refused, nothing outside", got == ["error ECONNREFUSED"] * 2 and not cap.packets(WEB[4], WEB[6]), got)
    stays = Held(NETWORK, WEB[4])
    ok("G6", "the rest is there", direct(4, app(NETWORK, tcp, WEB[4])) and direct(4, app(10090, tcp, WEB[4], 80)))
    heard()
    got = query(ITSELF, "near.example", net=UP), app(ITSELF, udp, NEAR[4], 123, 5, True)
    asked_ = heard()
    ok("G6", "the system waits as the apps do, and nobody is asked for a name", not isinstance(got[0], bytes) and got[1] == "error ECONNREFUSED" and not asked_, (got, asked_))
    ok("G6", "a server cannot be set yet", code(asked("server", "set", input=server_is())) == "locked")
    world.phone.set("false")
    time.sleep(1)
    ok("G6", "another property changes nothing", state()["key"] == "locked" and pids("unlocked"))
    shutil.copy("/run/key", APP_KEY)
    os.chown(APP_KEY, APP_UID, APP_UID)
    os.chmod(APP_KEY, 0o600)
    world.phone.set("true")
    ok("G6", "unlocked, it goes by the proxy by itself", usable() and state()["key"] == "ok", (state(), log()[-1500:]))
    ok("G6", "what is direct has gone on", stays.alive() and not pids("unlocked"))
    os.chmod(APP_KEY, 0o644)
    r = bpfroute("check")
    ok("G6", "a key that others can read is refused", r[0] and "readable or writable by others" in r[1], r)
    os.unlink(APP_KEY)
    r = bpfroute("reload")
    ok("G6", "a key that the app has lost is missing", wait_for("missing", lambda: (state()["run"], state()["key"]) == ("on", "missing"), 15) and wait_for("held", lambda: app(PROXIED, tcp, WEB[4], 443, 5, 2) == "error ECONNREFUSED", 5), (r, state()))
    r = asked("server", "set", input=server_is())
    ok("G6", "set again, it is there", r == (0, []) and usable(), r)


@case("G7")
def rules_shown():
    ok("G7", "it runs", managed())
    routes("block com.example.refused@0", "direct com.tencent.mm@0", "direct com.tencent.mm@10")
    r, lines = asked("rules")
    texts = [(l["text"], l["kind"]) for l in lines[1:]]
    want = [("app(com.example.refused) -> reject", "app"), (FIXED[2], "dns"), (FIXED[3], "exempt"), ("app(com.tencent.mm) -> direct", "app"), ("app(com.tencent.mm@10) -> direct", "app"), ("final -> proxy", "final")]
    ok("G7", "each rule in its order, each app on its own", r == 0 and texts == want and [l["n"] for l in lines[1:]] == list(range(1, 7)), lines)
    gen = lines[0]["gen"]
    ok("G7", "its number stays while they do", asked("rules")[1][0]["gen"] == gen)
    routes("block com.example.refused@0", "direct com.tencent.mm@10", "direct com.tencent.mm@0")
    ok("G7", "and is another one for another order", asked("rules")[1][0]["gen"] != gen)
    routes("block com.example.refused@0", "direct com.tencent.mm@0", "direct com.tencent.mm@10")
    ok("G7", "the same for the same", asked("rules")[1][0]["gen"] == gen)
    write(HOME + "/bpfroute.conf", open(HOME + "/bpfroute.conf").read().replace(f"	{FIXED[3]}\n", f"	{FIXED[3]}\n	dport(123) -> direct\n"))
    bpfroute("reload")
    ok("G7", "one that somebody has written is told apart", wait_for("it", lambda: [l for l in asked("rules")[1] if l.get("kind") == "conf"] == [{"t": "rule", "n": 4, "text": "dport(123) -> direct", "kind": "conf"}], 10), asked("rules"))


@case("G14")
def options():
    """What holds for all apps. The other one is Android's own setting, which a file stands for here."""
    clean()
    app_there()
    ok("G14", "without the system one of them is not known", asked("options") == (0, [{"t": "options", "lan": False, "network-check": None, "proxy-dns": "1.1.1.1"}]), asked("options"))
    write("/system/bin/cmd", """#!/bin/busybox sh
f=/run/captive_portal_mode
case "$*" in
"settings get global captive_portal_mode") cat $f 2>/dev/null || echo null ;;
"settings put global captive_portal_mode 0") echo 0 > $f ;;
"settings delete global captive_portal_mode") rm -f $f; echo "Deleted 1 rows" ;;
esac
""", 0o755)
    shown = lambda: {k: v for k, v in asked("options")[1][0].items() if k not in ("t", "proxy-dns")}
    put = lambda *lines: asked("options", "set", input=lines_of(*lines))
    ok("G14", "by default the networks are looked at and the LAN is closed", shown() == {"lan": False, "network-check": True}, shown())
    r = put("lan on")
    ok("G14", "it can be opened before there is a server", r == (0, []) and shown() == {"lan": True, "network-check": True}, (r, shown()))
    routes("direct com.tencent.mm@0", default="direct")
    ok("G14", "where the apps go is something else", shown()["lan"] and asked("routes")[1][0]["default"] == "direct")
    routes("direct com.tencent.mm@0")
    asked("server", "set", input=server_is())
    text = open(HOME + "/bpfroute.conf").read()
    ok("G14", "the server comes with both", f"	{FIXED[3]}\n	{LAN_OPEN}\n	{FIXED[4]}\n" in text and shown()["lan"] and not os.path.exists(HOME + "/default"), text)
    gw = NETS[UP]["gw"][4]
    r = asked("start")
    ok("G14", "it is open", r == (0, []) and usable() and app(PROXIED, tcp, gw).startswith(f"from {me(4)} "), r)
    stays = Held(WECHAT, WEB[4])
    r = put("lan off", "network-check off")
    ok("G14", "both changed at once", r == (0, []) and shown() == {"lan": False, "network-check": False} and open(HOME + "/bpfroute.conf").read() == text.replace(f"	{LAN_OPEN}\n", "").replace(LAN_SET, ""), (r, shown()))
    ok("G14", "it holds when the command returns, and what is direct goes on", usable() and app(PROXIED, tcp, gw).startswith(f"from {gw} ") and stays.alive())
    old = parts()
    ok("G14", "the same again does nothing", put("lan off", "network-check off") == (0, []) and parts() == old)
    r = put("network-check on")
    ok("G14", "what is not named stays, and as Android has it there is no setting", r == (0, []) and shown() == {"lan": False, "network-check": True} and not os.path.exists("/run/captive_portal_mode") and parts() == old, (r, shown()))
    r = put("lan on")
    ok("G14", "the rule is shown", r == (0, []) and [l["text"] for l in asked("rules")[1] if l.get("kind") == "lan"] == [LAN_OPEN], asked("rules"))
    was = open(HOME + "/bpfroute.conf").read()
    for what, given in (("half of it", lines_of("lan off", end=False)), ("a word that is none", lines_of("wan off")), ("a value that is none", lines_of("lan maybe")), ("twice", lines_of("lan off", "lan off"))):
        r = asked("options", "set", input=given)
        ok("G14", f"{what}: syntax", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)
    write("/system/bin/cmd", "#!/bin/busybox sh\n", 0o755)
    r = put("network-check off", "lan off")
    ok("G14", "if the system does not take it, that is said and nothing changes", code(r) == "failed" and open(HOME + "/bpfroute.conf").read() == was, r)
    os.unlink("/system/bin/cmd")


@case("G16")
def who_knows_the_names():
    """Who is asked, through the proxy, for the names of the apps that go by it."""
    clean()
    app_there()
    shown = lambda: asked("options")[1][0]["proxy-dns"]
    put = lambda *lines: asked("options", "set", input=lines_of(*lines))
    ask = lambda: isinstance(query(PROXIED, "web.example", net=UP), bytes) and sorted({l.split()[1] for l in heard() if "web.example" in l})
    ok("G16", "it is 1.1.1.1 unless the user says something else", shown() == PUBLIC, shown())
    r = put(f"proxy-dns {OWN[4]}")
    ok("G16", "it can be named before there is a server", r == (0, []) and shown() == OWN[4], (r, shown()))
    routes("direct com.tencent.mm@0", default="direct")
    put("lan on")
    ok("G16", "it stays when something else is chosen", shown() == OWN[4] and asked("options")[1][0]["lan"] and asked("routes")[1][0]["default"] == "direct", open(HOME + "/default").read())
    routes("direct com.tencent.mm@0")
    put("lan off")
    r = asked("server", "set", input=server_is()), asked("start")
    text = open(HOME + "/bpfroute.conf").read()
    ok("G16", "the server comes with it", r == ((0, []),) * 2 and f"		dns = {OWN[4]}\n" in text and shown() == OWN[4] and usable(), (r, text))
    heard()
    query(PROXIED, "web.example", net=UP)
    what = [l for l in heard() if "web.example" in l]
    ok("G16", "it is asked, alone and by the server", what and all(l.startswith(f"dns {OWN[4]} ") and not l.endswith((f" from {me(4)}", f" from {me(6)}")) for l in what), what)
    ok("G16", "what it has said is remembered", ask() == [])
    stays = Held(WECHAT, WEB[4])
    r = put(f"proxy-dns {OWN[6]}")
    now = open(HOME + "/bpfroute.conf").read()
    ok("G16", "another one: only it is changed in the file", r == (0, []) and shown() == OWN[6] and now == text.replace(f"		dns = {OWN[4]}\n", f"		dns = {OWN[6]}\n"), (r, now))
    usable()
    heard()
    r = query(PROXIED, "web.example", net=UP)
    what = [l for l in heard() if "web.example" in l]
    ok("G16", "it is asked, nothing is remembered from the one before", isinstance(r, bytes) and what and all(l.startswith(f"dns {OWN[6]} ") for l in what), (r, what, log()[-1500:]))
    ok("G16", "what is direct goes on, and its resolver is the one of the network", stays.alive() and isinstance(query(WECHAT, "web.example", net=UP), bytes) and not [l for l in heard() if OWN[6] in l])
    old = parts()
    ok("G16", "the same again does nothing", put(f"proxy-dns {OWN[6]}") == (0, []) and parts() == old)
    r = asked("server", "set", input=server_is(SERVER[4]))
    ok("G16", "it stays with another server", r == (0, []) and shown() == OWN[6], (r, shown()))
    asked("server", "set", input=server_is())
    r = put("lan on", f"proxy-dns {MUTE}")
    ok("G16", "two at once", r == (0, []) and shown() == MUTE and asked("options")[1][0]["lan"] and usable(), (r, shown()))
    heard()
    r = query(PROXIED, "video.example", net=UP)
    what = [l for l in heard() if "video.example" in l]
    ok("G16", "one that does not answer: there is no answer, and nobody else is asked", not isinstance(r, bytes) and what and all(l.startswith(f"dns {MUTE} ") for l in what), (r, what))
    was = open(HOME + "/bpfroute.conf").read()
    write(HOME + "/bpfroute.conf", was.replace(f"dns = {MUTE}", f"dns = {OWN[4]}, [{OWN[6]}]:53  # mine"))
    ok("G16", "of several the first is shown", shown() == OWN[4], shown())
    r = put(f"proxy-dns {PUBLIC}")
    ok("G16", "one takes the place of all, and what stands behind stays", r == (0, []) and open(HOME + "/bpfroute.conf").read() == was.replace(f"dns = {MUTE}", f"dns = {PUBLIC}  # mine"), open(HOME + "/bpfroute.conf").read())
    was = open(HOME + "/bpfroute.conf").read()
    for what, dns in (("a name", "dns.example"), ("a port", OWN[4] + ":53"), ("this phone", "127.0.0.1"), ("a group", "ff02::fb"), ("no address", "::"), ("one of the link", ROUTER)):
        r = put("lan off", f"proxy-dns {dns}")
        ok("G16", f"{what} is refused", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)
    r = put(f"proxy-dns {OWN[4]}", f"proxy-dns {OWN[6]}")
    ok("G16", "so are two", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)


@case("G15")
def who_knows_the_server():
    """The user can name who is asked where the server is: then nobody else is."""
    ok("G15", "it runs", managed())
    was = open(HOME + "/bpfroute.conf").read()
    shown = lambda: asked("server")[1][0]
    by = lambda name, dns=None: server_is(name, dns=dns)
    for what, dns in (("a name", "dns.example"), ("a port", OWN[4] + ":53"), ("nothing", ""), ("this phone", "127.0.0.1"), ("this phone, IPv6", "::1"), ("a group", "224.0.0.251"), ("a group, IPv6", "ff02::fb"), ("all", "255.255.255.255"), ("no address", "0.0.0.0"), ("one of the link", ROUTER)):
        r = asked("server", "test", input=by("ss.example", dns))
        ok("G15", f"{what} is refused", code(r) == "syntax", r)
    r = asked("server", "set", input=lines_of("host ss.example", "port 8443", f"dns {OWN[4]}", f"dns {OWN[6]}", f"key {KEY}"))
    ok("G15", "two are refused, and nothing has changed", code(r) == "syntax" and open(HOME + "/bpfroute.conf").read() == was, r)

    r = asked("server", "test", input=by("private.example"))
    ok("G15", "the network does not know this name", code(r) == "unresolved", r)
    open("/run/first_mute", "w").close()
    r = asked("server", "test", input=by("ss.example"))
    os.unlink("/run/first_mute")
    ok("G15", "the first one of the network does not answer: the second is waited for", code(r) is None, r)
    open("/run/slow_netd", "w").close()
    began = time.monotonic()
    r = asked("server", "test", input=by("ss.example"))
    os.unlink("/run/slow_netd")
    ok("G15", "nobody of the network answers for long: it is given up in time", code(r) == "unresolved" and time.monotonic() - began < 9, (r, time.monotonic() - began))
    for f in (4, 6):
        heard()
        r = asked("server", "test", input=by("private.example", OWN[f]))
        what = heard()
        ok("G15", f"IPv{f}: who was named does, and is asked directly and alone", code(r) is None and sorted(l for l in what if "private" in l) == [f"dns {OWN[f]} udp private.example {k} from {me(f)}" for k in (1, 28)], (r, what))
    for name, holds in (("forged", lambda l: True), ("alias", lambda l: True), ("lost", lambda l: sum("udp lost" in x for x in l) == 4), ("cut", lambda l: sum("tcp cut" in x for x in l) == 2)):
        heard()
        r = asked("server", "test", input=by(name + ".example", OWN[4]))
        what = heard()
        ok("G15", {"forged": "what is not the answer is not taken for it", "alias": "a name for another name", "lost": "a query that is lost is sent again", "cut": "an answer that is too long comes by TCP"}[name], code(r) is None and holds(what), (r, what))
    for what, dns in (("one that does not answer", MUTE), ("one that is not there", MOVED[4]), ("one that does not know the name", OWN[4])):
        heard()
        began = time.monotonic()
        r = asked("server", "test", input=by("none.example" if dns == OWN[4] else "ss.example", dns))
        ok("G15", f"{what}: unresolved, and nobody else is asked", code(r) == "unresolved" and time.monotonic() - began < 5 and not [l for l in heard() if "example" in l and f"dns {dns}" not in l], (r, time.monotonic() - began))
    ok("G15", "none of it has changed anything", open(HOME + "/bpfroute.conf").read() == was and shown()["dns"] is None)

    heard()
    r = asked("server", "set", input=by("private.example", OWN[4]))
    now = open(HOME + "/bpfroute.conf").read()
    block = f"	server-dns {{\n		type = direct\n		dns = {OWN[4]}\n	}}\n"
    want = was.replace("server = ss.example", "server = private.example").replace("server_resolver = direct", "server_resolver = server-dns").replace("	}\n}\n\nset {", "	}\n" + block + "}\n\nset {").replace(f"port = {port_in(was)}", f"port = {port_in(now)}")
    ok("G15", "it is taken, and only it is changed in the file", r == (0, []) and now == want, (r, now))
    ok("G15", "it is shown", shown()["host"] == "private.example" and shown()["dns"] == OWN[4], shown())
    ok("G15", "the proxy works", usable() and wait_for("the state", lambda: state()["server"] == "ok", 5), (state(), log()[-1500:]))
    what = [l for l in heard() if "private" in l]
    ok("G15", "the name was asked for there alone", what and all(l.startswith(f"dns {OWN[4]} ") and l.endswith(f" from {me(4)}") for l in what), what)
    ok("G15", "names of the apps are not", isinstance(query(PROXIED, "web.example", net=UP), bytes) and not [l for l in heard() if OWN[4] in l and "web.example" in l])
    r = routes("direct com.tencent.mm@0")
    ok("G15", "it stays when something else changes", r == (0, []) and shown()["dns"] == OWN[4] and usable() and asked("server", "adopt") == (0, []) and shown()["dns"] == OWN[4], (r, shown()))

    r = asked("server", "set", input=by("ss.example", OWN[6]))
    text = open(HOME + "/bpfroute.conf").read()
    ok("G15", "another one takes its place", r == (0, []) and shown()["dns"] == OWN[6] and text.count("server-dns {") == 1 and usable(), (r, text))
    said = len(log())
    heard()
    open("/run/moved", "w").close()
    default(UP)
    ok("G15", "it is asked again when the network changes", wait_for("the news", lambda: any("changed to " + a in log()[said:] for a in MOVED.values()), 20) and not [l for l in heard() if "ss.example" in l and f"dns {OWN[6]}" not in l], log()[-1500:])
    os.unlink("/run/moved")
    default(UP)

    r = asked("server", "set", input=by("private.example", MUTE))
    ok("G15", "if it does not answer, that is what the state says", r == (0, []) and wait_for("the state", lambda: state()["server"] == "unresolved", 10) and shown()["dns"] == MUTE, (r, state()))
    ok("G15", "and nobody else is asked", wait_for("the question", lambda: any("private" in l for l in heard()), 40) and not [l for l in heard() if "private" in l and MUTE not in l])
    r = asked("server", "set", input=by(SERVER[4], OWN[4]))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "with an address there is nobody to ask", r == (0, []) and shown()["dns"] is None and "server-dns" not in now and usable(), (r, now))
    r = asked("server", "set", input=by("ss.example"))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "without it the file is as it was", r == (0, []) and now.replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", ""), now)

    # what somebody has written
    own = PHONE.replace("	vps {", f"	names {{\n		type = direct\n		dns = {OWN[4]}, {MUTE}:5353\n	}}\n	vps {{").replace("server_resolver = direct", "server_resolver = names").replace("ss.example", "private.example")
    clean(own)
    app_there()
    start(own)
    ok("G15", "a file that names somebody itself", usable() and shown()["dns"] == OWN[4], (shown(), log()[-1500:]))
    r = asked("server", "adopt")
    text = open(HOME + "/bpfroute.conf").read()
    ok("G15", "is adopted with it", r == (0, []) and block in text and shown()["dns"] == OWN[4] and usable(), (r, text))
    text = text.replace("		dns = original\n", f"		dns = {PUBLIC}\n")
    write(HOME + "/bpfroute.conf", text)
    r = asked("server", "set", input=by("ss.example"))
    now = open(HOME + "/bpfroute.conf").read()
    ok("G15", "the network is asked where that is wanted, whoever else is asked for what is direct", r == (0, []) and "	server-dns {\n		type = direct\n		dns = original\n	}\n" in now and shown()["dns"] is None and usable(), (r, now))


@case("G17")
def asked_by_tls():
    """Who is named can also be asked by TLS or HTTPS, and somebody else for its name."""
    ok("G17", "it runs", managed())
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
        ok("G17", f"{dns[:40]} is refused", code(r) == "syntax", r)
    for knows in ("dns.example", OWN[4] + ":53", "127.0.0.1", "tls://" + OWN[4]):
        r = asked("server", "set", input=by("tls://dns.example", knows))
        ok("G17", f"{knows} is not who is asked for a name", code(r) == "syntax", r)
    ok("G17", "nothing has changed", text() == was)

    for dns, knows, want in (
            (f"tls://{OWN[4]}", None, blocks(f"tls://{OWN[4]}")),
            (f"https://[{OWN[6]}]:8443/dns-query", None, blocks(f"https://[{OWN[6]}]:8443/dns-query")),
            ("tls://dns.example:8853", None, blocks("tls://dns.example:8853", "direct")),
            ("https://dns.example/dns-query", OWN[4], blocks("https://dns.example/dns-query", "server-dns-resolver", OWN[4])),
            ("https://dns.example/dns-query", OWN[6], blocks("https://dns.example/dns-query", "server-dns-resolver", OWN[6]))):
        r = asked("server", "set", input=by(dns, knows))
        now = text()
        ok("G17", f"{dns}, {knows}: it stands so in the file, and nowhere else", r == (0, []) and now.count("server-dns {") == 1 and now.replace(want, "").replace("private.example", "ss.example").replace("server_resolver = server-dns", "server_resolver = direct").replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", ""), (r, now))
        ok("G17", "it is shown", shown() == [dns, knows], shown())
        ok("G17", "it stays when something else changes", routes("direct com.tencent.mm@0") == (0, []) and asked("server", "adopt") == (0, []) and shown() == [dns, knows] and want in text(), text())
        ok("G17", "it is not in the log that is shown", not any(l in bpfroute("log")[1] for l in ("dns.example", OWN[4], OWN[6])))
    r = asked("server", "set", input=by(f"tls://{OWN[4]}", OWN[6]))
    ok("G17", "with an address nobody is asked for a name", r == (0, []) and shown() == [f"tls://{OWN[4]}", None], (r, shown()))
    r = asked("server", "set", input=by("https://dns.example/dns-query", OWN[4], name="ss.example"))
    text_direct = text().replace("		dns = original\n", f"		dns = {PUBLIC}\n")
    write(HOME + "/bpfroute.conf", text_direct)
    r = asked("server", "set", input=by("tls://dns.example"))
    ok("G17", "the network is asked for the name, whoever else is asked for what is direct", r == (0, []) and blocks("tls://dns.example", "server-dns-resolver", "original") in text() and shown() == ["tls://dns.example", None], (r, text()))
    write(HOME + "/bpfroute.conf", text().replace(f"		dns = {PUBLIC}\n", "		dns = original\n", 1))
    r = asked("server", "set", input=server_is("ss.example"))
    now = text()
    ok("G17", "without it the file is as it was", r == (0, []) and now.replace(f"port = {port_in(now)}", "") == was.replace(f"port = {port_in(was)}", "") and shown() == [None, None] and usable(), now)

    # asked in earnest
    trusted()
    reason = lambda r: r[1][-1].get("reason") if r[1] else r
    for f in (4, 6):
        for how, dns in (("tls", f"tls://{OWN[f]}" if f == 4 else f"tls://[{OWN[f]}]"), ("https", f"https://{OWN[f]}/dns-query" if f == 4 else f"https://[{OWN[f]}]/dns-query")):
            heard()
            r = asked("server", "test", input=by(dns))
            what = [l for l in heard() if "private" in l]
            ok("G17", f"IPv{f}, {how}: it is asked directly and alone, and nothing is asked plainly", code(r) is None and sorted(what) == [f"dns {OWN[4]} {how} private.example {k} from {me(f)}" for k in (1, 28)], (r, what))
    for dns, knows in (("tls://dns.example", OWN[4]), ("https://dns.example/dns-query", OWN[6]), ("tls://dns.example", None)):
        heard()
        r = asked("server", "test", input=by(dns, knows))
        what = heard()
        named = {l.split()[1] for l in what if "dns.example" in l and l.startswith("dns ")}
        ok("G17", f"{dns}: where it is is asked of {knows or 'the network'}", code(r) is None and named <= ({knows} if knows else set(NETS[UP]["gw"].values())) and named and not [l for l in what if "private" in l and " udp " in l], (r, what))
    for what, dns, knows, name, why in (
            ("signed by nobody that is trusted", f"tls://{OWN[4]}:8853", None, "private.example", "certificate"),
            ("for another name", "tls://other.example", OWN[4], "private.example", "certificate-name"),
            ("it says nothing", f"tls://{OWN[4]}:8854", None, "private.example", "silent"),
            ("it is not there", f"tls://{MOVED[4]}", None, "private.example", "unreachable"),
            ("it does not speak HTTP/2", f"https://{OWN[4]}:853/dns-query", None, "private.example", "http"),
            ("it does not know the name", f"https://{OWN[4]}/dns-query", None, "none.example", "no-name"),
            ("nobody knows where it is", "tls://absent.example", OWN[4], "private.example", "bootstrap.no-name"),
            ("who should know does not answer", "tls://dns.example", MUTE, "private.example", "bootstrap.silent")):
        heard()
        began = time.monotonic()
        r = asked("server", "test", input=by(dns, knows, name))
        ok("G17", f"{what}: {why}", code(r) == "unresolved" and reason(r) == why and time.monotonic() - began < 9, (r, time.monotonic() - began))
        ok("G17", "and nobody else is asked", not [l for l in heard() if name in l and " https " not in l])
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
    ok("G17", "the name was asked for there alone", what and all(" https " in l and l.endswith((me(4), me(6))) for l in what), what)
    default(UP)
    ok("G17", "and again when the network changes", wait_for("the question", lambda: any(" https private" in l for l in heard()), 20))
    r = asked("server", "set", input=by(f"tls://{OWN[4]}:8853", name="alias.example"))
    ok("G17", "if it cannot be asked, the state says why", r == (0, []) and wait_for("the state", lambda: (state()["server"], state()["reason"]) == ("unresolved", "certificate"), 15), (r, state()))
    ok("G17", "and the log", "certificate" in bpfroute("log")[1] and "alias.example" not in bpfroute("log")[1], bpfroute("log")[1][-1500:])
    r = asked("server", "set", input=server_is("ss.example"))
    ok("G17", "with another one that is over", r == (0, []) and usable() and wait_for("the state", lambda: state()["server"] == "ok" and state()["reason"] is None, 5), state())

    def checked(text):
        write("/run/other.conf", text)
        return bpfroute("check", "/run/other.conf")

    names = lambda outs: checked(PHONE.replace("	vps {", outs + "	vps {").replace("server_resolver = direct", "server_resolver = names"))
    direct = "		type = direct\n"
    for what, outs, says in (
            ("a name needs somebody", "	names {\n" + direct + "		dns = tls://dns.example\n	}\n", "dns = tls://dns.example needs a server_resolver"),
            ("an address does not", "	names {\n" + direct + f"		dns = tls://{OWN[4]}\n		server_resolver = direct\n	}}\n", "takes no server_resolver"),
            ("two", "	names {\n" + direct + f"		dns = tls://{OWN[4]}, tls://[{OWN[6]}]\n	}}\n", "only one can be specified"),
            ("one besides an address", "	names {\n" + direct + f"		dns = tls://{OWN[4]}, {OWN[4]}\n	}}\n", "cannot be specified with other values"),
            ("one that needs one itself", "	other {\n" + direct + "		dns = tls://a.example\n		server_resolver = direct\n	}\n	names {\n" + direct + "		dns = tls://dns.example\n		server_resolver = other\n	}\n", "has a dns to resolve itself")):
        r = names(outs)
        ok("G17", f"in a file: {what}", r[0] and says in r[1], r)
    r = checked(PHONE.replace("	vps {", f"	names {{\n{direct}		dns = tls://{OWN[4]}\n	}}\n	vps {{").replace("daddr(@private)                     -> direct", "daddr(@private)                     -> names"))
    ok("G17", "in a file: for the names of the apps", r[0] and "is for a server_resolver alone" in r[1], r)


@case("G8")
def activity():
    ok("G8", "it runs", managed())
    routes("block com.example.refused@0", "direct com.tencent.mm@0")
    isinstance(query(PROXIED, "web.example", net=UP), bytes)
    app(PROXIED, tcp, WEB[4])
    app(WECHAT, asks, WEB[6])
    before = Held(PROXIED, WEB[6])
    time.sleep(1.1)
    began = time.time()
    follow = Follow("flows", "--follow")
    ok("G8", "it comes to now", follow.has(lambda l: l["t"] == "now"))
    first = follow.lines[:follow.lines.index({"t": "now"})]
    hello, gen = first[0], asked("rules")[1][0]["gen"]
    ok("G8", "first the outbounds", hello["t"] == "hello" and hello["v"] == 1 and hello["outs"] == {"0": {"name": "direct", "type": "direct"}, "1": {"name": "proxy", "type": "shadowsocks"}, "254": {"name": "reject", "type": "reject"}}, hello)
    find = lambda lines, **want: [l for l in lines if l["t"] == "begin" and all(l[k] == v for k, v in want.items())]
    ended = lambda l: follow.has(lambda e: e["t"] == "end" and e["id"] == l["id"], 3)
    old = find(first, uid=PROXIED, proto="tcp", dst=WEB[4], dport=443)
    ok("G8", "then what was before, with the name that it was asked by", old and old[-1]["name"] == "web.example" and old[-1]["out"] == 1 and began - 30 < old[-1]["ts"] <= began and ended(old[-1])["ts"] is None, old)
    ok("G8", "by the rule that it went by", old and (old[-1]["rule"], old[-1]["gen"]) == (5, gen), (old, asked("rules")))
    live, dgram = find(first, dst=WEB[6], uid=PROXIED), find(first, dst=WEB[6], uid=WECHAT, proto="udp")
    ok("G8", "one that is open has no end", len(live) == 1 and live[0]["name"] is None and not ended(live[0]), live)
    ok("G8", "a datagram of an app, by its rule", dgram and dgram[0]["out"] == 0 and dgram[0]["rule"] == 4 and not ended(dgram[0]), dgram)
    ok("G8", "the oldest first", [l["ts"] for l in first if l["t"] == "begin"] == sorted(l["ts"] for l in first if l["t"] == "begin"))
    ok("G8", "nothing of this program and no query", not find(first, uid=CLIENT_UID) and not find(first, dport=53) and not find(first, dst=SERVER[6]), first)

    new = lambda **want: follow.has(lambda l: bool(find([l], **want)) and l["id"] > max(x.get("id", 0) for x in first), 5)
    of_refused = lambda **want: follow.has(lambda l: l["t"] == "refused" and all(l[k] == v for k, v in want.items()), 5)
    app(10126, tcp, WEB[4])
    l = of_refused(uid=10126)
    ok("G8", "what is refused is there", l and l["out"] == 254 and l["rule"] == 1 and l["gen"] == gen and l["count"] == 1 and (l["proto"], l["dst"], l["dport"]) == ("tcp", WEB[4], 443) and abs(l["ts"] - time.time()) < 5 and l["last"] == l["ts"], l)
    for _ in range(300):
        app(10126, tcp, WEB[4])
    app(10126, asks, WEB[4])
    again = of_refused(uid=10126, count=301)
    ok("G8", "the same again and again is one, which counts", again and again["id"] == l["id"] and again["ts"] == l["ts"] and again["last"] >= l["last"] and len([x for x in follow.lines if x["t"] == "refused" and x["dport"] == 443 and x["proto"] == "tcp"]) <= 2 * (again["last"] - again["ts"] + 2), (again, follow.lines[-3:]))
    ok("G8", "a datagram is another one", of_refused(uid=10126, proto="udp", count=1), follow.lines[-3:])
    ok("G8", "nothing of it is a flow", not new(uid=10126))
    before.s.close()
    l = ended(live[0])
    ok("G8", "the open one ends when it does", l and abs(l["ts"] - time.time()) < 5, l)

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
        ok("G8", f"which process it is, of user {uid}, {f.__name__}", l and l["process"] == name and l["for_uid"] is None and l["out"] == 1, l)
    whole()
    l = new(uid=ITSELF, dport=80, process=None)
    ok("G8", "one that has gone has no name", l, follow.lines[-3:])
    held = Held(SECOND, WEB[4], whom=PROXIED)
    l = new(uid=SECOND)
    ok("G8", "for whom another app connects", l and l["for_uid"] == PROXIED and l["process"] is None and l["out"] == 1, l)
    routes("block com.example.second@0", "direct com.tencent.mm@0")
    ok("G8", "ended by a change it is over", ended(l), l)
    app(SECOND, tcp, NEAR[4])
    l = of_refused(uid=SECOND, dst=NEAR[4])
    ok("G8", "after it the rules have another number", l and l["gen"] == asked("rules")[1][0]["gen"] != gen and l["rule"] == 1, l)

    n = len(follow.lines)
    asked("flows", "clear")
    time.sleep(1.2)
    app(WECHAT, tcp, NEAR[4], 80)
    other = Follow("flows", "--follow")
    ok("G8", "cleared, only what comes after is shown", other.has(lambda l: l["t"] == "now") and {l["dst"] for l in other.lines if l["t"] == "begin"} == {NEAR[4]} and not [l for l in other.lines if l["t"] == "refused"], other.lines)
    ok("G8", "who followed goes on", follow.has(lambda l: l.get("uid") == WECHAT and l["dst"] == NEAR[4]) and len([l for l in follow.lines if l["t"] == "hello"]) == 1, follow.lines[n:])
    ok("G8", "it ends with its input", other.close() == 0)

    routes("direct com.tencent.mm@0", default="direct")
    ok("G8", "a new configuration begins anew", follow.has(lambda l: [x["t"] for x in follow.lines].count("hello") == 2 and [x["t"] for x in follow.lines].count("now") == 2), follow.lines[-5:])
    asked("stop")
    ok("G8", "so does nothing at all", follow.has(lambda l: l["t"] == "hello" and l["outs"] == {}) and follow.has(lambda l: [x["t"] for x in follow.lines].count("now") == 3), follow.lines[-5:])
    asked("start")
    ok("G8", "and what comes then", follow.has(lambda l: [x["t"] for x in follow.lines].count("hello") == 4, 10), follow.lines[-5:])
    ok("G8", "it ends as well", follow.close() == 0)


@case("G12")
def packages():
    """The one with the number 10359 is what the app itself is not told of."""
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
    ok("G12", "without an answer of the system all are there, with no path", asked("packages") == all_there, asked("packages"))
    write("/system/bin/cmd", "#!/bin/busybox sh\nexit 1\n", 0o755)
    ok("G12", "as well if it says nothing", asked("packages") == all_there, asked("packages"))
    write("/system/bin/cmd", f"#!/bin/busybox sh\necho 'package:{at}=me.weishu.kernelsu uid:10359'\nexec sleep 30\n", 0o755)
    r = asked("packages")
    ok("G12", "or does not come to its end", r == all_there, r)
    # as system_server has it, the other end stays open for longer than the command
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
    ok("G12", "those that are installed for the main user and may use the network, each with its file", r == (0, [{"t": "packages", "apps": [first(at), second("/data/app/a=b/base.apk")]}]) and time.monotonic() - began < 5, (r, time.monotonic() - began))
    os.unlink("/system/bin/cmd")
    write(PACKAGES, LIST, 0o640)


@case("G9")
def words():
    r = subprocess.run((BPFROUTE, "app", "nothing"), capture_output=True, text=True)
    ok("G9", "a word that is none fails, as an object", r.returncode and json.loads(r.stdout)["code"] == "failed", r)
    managed()
    r = asked("server", "test", input=server_is("none.example"))
    ok("G9", "what is said of a failure has no name of a server", "none.example" not in json.dumps(r[1]), r)
    results_of = []

    def one(i):
        results_of.append(routes(f"direct com.example.n{i}@0", *(f"block com.example.m{i}x{k}@0" for k in range(300))))
    threads = [threading.Thread(target=one, args=(i,)) for i in range(6)]
    [t.start() for t in threads], [t.join() for t in threads]
    got = asked("routes")[1][0]["apps"]
    whose = [a["app"].split(".n")[1].split("@")[0] for a in got if a["route"] == "direct"]
    ok("G9", "of several at once one is the last, as a whole", all(r == (0, []) for r in results_of) and len(got) == 301 and len(whose) == 1 and all(f".m{whose[0]}x" in a["app"] for a in got if a["route"] == "block"), (len(got), whose))
    clean()
    start(CONF)
    usable()


@case("L2")
def log_to_show():
    reload(CONF)
    usable()
    text, known = bpfroute("log")[1], [*WEB.values(), *SERVER.values(), "ss.example", "1.1.1.1"]
    ok("L2", "there are addresses and a name to leave out", "ss.example" in log() and any(a in log() for a in SERVER.values()))
    ok("L2", "none is left", not [k for k in known if k in text], text[-1500:])
    ok("L2", "the rest is as it was", "server <server> resolved to <address>" in text and " ready\n" in text and len(text.splitlines()) >= len(log().splitlines()), text[-1500:])


@case("L1")
def commands():
    app(PROXIED, tcp, WEB[4])
    code, text = bpfroute("flows")
    ok("L1", "flows names apps, destinations and outbounds", code == 0 and any(l.split()[:4] in (["com.example.app", "TCP", f"{WEB[4]}:443", out] for out in ("vps", "proxy")) for l in text.splitlines()), text)
    code, text = bpfroute("check")
    ok("L1", "check says what is right with nothing", code == 0 and not text, text)
    counts = stat()
    ok("L1", "nothing went wrong that a test did not bring about", counts.get("malformed") == 0 and counts.get("insert_failed") == 0 and counts.get("no_storage") == 0, counts)
    # without a network there is nobody to ask, and F13 and F15 take the server away
    lines = [l for l in log().splitlines() if "failed" in l and "names: failed to resolve server" not in l and "client vps: failed to connect to" not in l]
    ok("L1", "nor is there a line of it", not lines, lines)


def listed_by_cmd(*names, status=0):
    """cmd package list packages -u: PackageManagerShellCommand.java."""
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
    """The module comes with the app and goes with it, but only if that is sure."""
    ksud = "/data/adb/ksud"
    write(ksud, f'#!/bin/busybox sh\n[ "$*" = "module uninstall bpfroute" ] && busybox touch {MODULE}/remove\nexit 0\n', 0o755)
    ok("S11", "it runs", managed())
    old, marked = parts(), lambda: os.path.exists(MODULE + "/remove")
    stays = Held(PROXIED, WEB[4])
    same = lambda: parts() == old and stays.alive() and not marked() and usable()

    def without(text, seconds):
        """The list is another one for so long."""
        write(PACKAGES + ".new", text, 0o640)
        os.rename(PACKAGES + ".new", PACKAGES)
        time.sleep(seconds)
    listed_by_cmd("android", "com.example.app")
    without(NO_APP, 2)
    without(LIST, 7)
    ok("S11", "an update takes it out of the list for a while: it goes on", same(), (old, parts(), log()[-1500:]))
    for what, how in (("the system still has it", lambda: listed_by_cmd("android", APP)), ("the system does not answer", lambda: os.unlink("/system/bin/cmd")),
                      ("the system has no answer", lambda: listed_by_cmd("", status=1)), ("another app has a longer name", lambda: listed_by_cmd("android", APP + ".more", APP))):
        how()
        without(NO_APP, 7)
        ok("S11", f"{what}: it goes on", same(), (old, parts(), log()[-1500:]))
        without(LIST, 0.5)
    listed_by_cmd("android", "com.example.app")
    without("", 7)
    ok("S11", "a list with nothing in it says nothing", same(), (old, parts(), log()[-1500:]))
    without(LIST, 0.5)
    shutil.rmtree("/data/user/0")
    listed_by_cmd("android", APP + ".more")
    cap.packets()
    without(NO_APP, 0)
    got = app(PROXIED, tcp, WEB[4], 443, 5, 1)
    ok("S11", "until that is sure nothing goes outside", by_proxy(4, got) or got.startswith("error") and not cap.packets(WEB[4]), got)
    ok("S11", "gone for good: it ends, and KernelSU is told to remove the module", wait_for("the end", lambda: marked() and not left(), 20), (left(), log()[-1500:]))
    ok("S11", "everything is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S11", "nothing that the app has written is left", sorted(os.listdir(HOME)) == ["run", "vps.key"], os.listdir(HOME))
    ok("S11", "the log says why", "the app has been uninstalled" in log() and "stopped, all apps connect directly" in log(), log()[-1500:])
    os.unlink(MODULE + "/remove")
    finished = lambda: subprocess.run(["busybox", "sh", MODULE + "/boot-completed.sh"], capture_output=True, text=True)
    r = finished()
    ok("S11", "removed while nothing ran: found when the phone starts", marked(), r)
    os.unlink(MODULE + "/remove")
    start(CONF)
    usable()
    old = parts()
    r = finished()
    ok("S11", "with a configuration and a key that the user has written it goes on", not marked() and parts() == old and usable(), (r, old, parts()))
    without(LIST, 0)
    ok("S11", "removed by the app itself", managed() and asked("remove") == (0, []) and marked() and not left() and sorted(os.listdir(HOME)) == ["run", "vps.key"], (left(), os.listdir(HOME)))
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
    ok("S8", "nothing of it is left", p.returncode == 0 and not left() and not os.path.exists(HOME + "/run") and not os.path.exists("/data/adb/ksu/bin/bpfroute"), (p, left()))
    ok("S8", "but what the user has written", sorted(os.listdir(HOME)) == ["bpfroute.conf", "vps.key"], os.listdir(HOME))
    ok("S8", "everything is direct", direct(4, app(PROXIED, tcp, WEB[4])))
    ok("S8", "it runs", managed())
    os.unlink(HOME + "/vps.key")
    p = uninstall()
    ok("S8", "of what the app has written nothing is", p.returncode == 0 and not left() and not os.path.exists(HOME), (p, left(), os.path.exists(HOME) and os.listdir(HOME)))


def main():
    # the shell of KernelSU has all of them built in
    os.makedirs("/run/bb")
    for name in subprocess.run(["busybox", "--list"], capture_output=True, text=True).stdout.split():
        os.symlink(shutil.which("busybox"), "/run/bb/" + name)
    os.makedirs(os.path.dirname(SETTINGS), exist_ok=True)
    write(PACKAGES, LIST, 0o640)
    write(HOME + "/vps.key", KEY + "\n")
    write("/run/server.conf", f"server a {{\nlisten = 8443\nkey = {KEY}\n}}\n")
    begin()
    serve()
    # it takes nothing from before it began, which a server that has run for a while has behind it
    time.clock_settime(time.CLOCK_REALTIME, time.time() + 60)
    for names, f in cases:
        if ONLY and not set(names) & set(ONLY) and names != ("S1",):
            continue
        try:
            f()
        except Exception:
            ok(names[0], "ran to its end", False, traceback.format_exc())
    print(f"1..{len(results)}\n# Totals: pass:{sum(results)} fail:{len(results) - sum(results)}", flush=True)
    if not all(results):
        print(log()[-6000:], bpfroute("stat")[1], bpfroute("flows")[1], open("/run/server.log").read()[-1500:], sep="\n")


main()
