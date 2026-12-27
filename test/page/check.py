#!/usr/bin/env python3
"""check.py [-v] [BROWSER]: what the page makes of what it is told.

The page of src/monitor.html, in a real browser, is given events in the form of
doc/monitor.md instead of the monitor's: recorded.jsonl, which the monitor sent
in the network tests, and what the cases here make up. driver.js presses the
buttons and reads the text; it is held against what doc/monitor.md says.
"""
import collections, http.server, json, pathlib, queue, re, shutil, subprocess, sys, tempfile, threading, time

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import events

args = [a for a in sys.argv[1:] if a != "-v"]
verbose = "-v" in sys.argv
browser = args[0] if args else next(filter(None, map(shutil.which, ("chromium", "google-chrome-stable", "google-chrome"))), None)
page = (here.parent.parent / "src/monitor.html").read_text().replace("</body>", f"<script>\n{(here / 'driver.js').read_text()}</script></body>")
OUTS = {"0": {"name": "direct", "type": "direct"}, "1": {"name": "main", "type": "proxy"}, "2": {"name": "hk", "type": "proxy"},
        "254": {"name": "reject", "type": "reject"}}
HELLO = {"t": "hello", "v": 1, "version": "v0.1.0-136-gd9f11e9", "host": "here", "outs": OUTS}
NAMES = {"direct": "直连", "reject": "拒绝"}
UNKNOWN = "未知进程"
FRAMES = {"/wide": 1880, "/half": 960, "/small": 768}
QTYPES = {1: "A", 28: "AAAA", 65: "HTTPS"}
RCODES = {2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
results = []


class Server(http.server.ThreadingHTTPServer):
    """Serves one page; every connection to /events gets the next of the streams, the last stays open."""
    daemon_threads = True

    def __init__(self, streams, steps):
        super().__init__(("127.0.0.1", 0), Handler)
        self.streams, self.steps, self.result = list(streams), {"streams": len(streams), "steps": steps}, queue.Queue()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, kind, body):
        self.send_response(200); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self.reply("text/html; charset=utf-8", page.encode())
        elif self.path in FRAMES:
            self.reply("text/html; charset=utf-8", f'<iframe src="/" style="width:{FRAMES[self.path]}px;height:800px;border:0"></iframe>'.encode())
        elif self.path == "/steps":
            self.reply("application/json", json.dumps(self.server.steps).encode())
        elif self.path == "/events":
            stream, more = self.server.streams.pop(0), bool(self.server.streams)
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.end_headers()
            self.wfile.write(b"retry: 100\n\n" + b"".join(b"data: " + json.dumps(e, ensure_ascii=False).encode() + b"\n\n" for e in stream))
            self.wfile.flush()
            time.sleep(0.2 if more else 300)
        else:
            self.send_error(404)

    def do_POST(self):
        self.server.result.put(json.loads(self.rfile.read(int(self.headers["Content-Length"])))); self.reply("text/plain", b"")


def show(streams, *steps, path="", dark=False):
    """What the driver reads after each of the steps, in a browser that is told these streams one after the other."""
    streams = [streams] if isinstance(streams[0], dict) else streams
    later = time.time() - max(e["ts"] for s in streams for e in s if "ts" in e)
    shifted = [[{**e, "ts": e["ts"] + later} if "ts" in e else e for e in s] for s in streams]
    server = Server(shifted, [[s] if isinstance(s, str) else s for s in steps])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        p = subprocess.Popen([browser, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-proxy-server", "--lang=zh-CN",
                              "--accept-lang=zh-CN", f"--blink-settings=preferredColorScheme={int(not dark)}", "--window-size=1400,1000", f"--user-data-dir={home}", f"http://127.0.0.1:{server.server_port}/{path}"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            got = server.result.get(timeout=120)
        finally:
            p.kill(); p.wait(); server.shutdown()
    if isinstance(got, dict):
        sys.exit(f"Bail out! the page: {got['error']}")
    return got


def case(name):
    results.append((name, []))


def check(what, ok, got=""):
    results[-1][1].append(bool(ok))
    if verbose or not ok:
        print(f"#   {'ok  ' if ok else 'FAIL'}  [{results[-1][0]}] {what}  {'' if ok else str(got)[:1500]}", flush=True)


class Told:
    """Events as the monitor would tell them."""
    def __init__(self):
        self.list, self.ids, self.now = [dict(HELLO)], 0, 1000.0

    def add(self, e):
        bad = events.wrong(e)
        if bad:
            raise ValueError(f"{bad}: {e}")
        self.list.append(e); self.now += 0.01
        return e.get("id")

    def begin(self, dir, **over):
        self.ids += 1
        e = {"t": "begin", "id": self.ids, "ts": self.now, "dir": dir, "proto": "tcp", "src": None, "sport": None, "dst": "203.0.113.9", "dport": 443,
             "proc": None, "pid": None, "unit": None, "if": "eth0" if dir == "in" else None, "inbound": None, "mac": None, "device": None, "machine": None, "out": None if dir == "in" else 1,
             "rule": None if dir == "in" else "final -> main", "name": None, "proxy": False, "relay": False, "resolver": False,
             "src_geo": None, "dst_geo": None}
        return self.add(numbered({**e, **over}))

    def end(self, id):
        self.add({"t": "end", "id": id, "ts": self.now})

    def dns(self, dir, name, **over):
        e = {"t": "dns", "ts": self.now, "dir": dir, "src": None, "proc": None, "pid": None, "unit": None, "if": None, "inbound": None, "mac": None, "device": None, "machine": None,
             "name": name, "qtype": 1, "rcode": 0, "ips": ["198.51.100.7"], "geo": None, "out": 1, "cached": False}
        self.add(numbered({**e, **over}))


def numbered(e):
    """What has a MAC is that device; a LAN host comes in over an interface of lan, and unless told so nobody else does."""
    return {**e, "device": e["device"] or e["mac"], "if_lan": None if e["if"] is None else e.get("if_lan", e["dir"] == "lan")}


def label(stream, out):
    if out is None:
        return "—"
    name = stream[0]["outs"][str(out)]["name"]
    return NAMES.get(name, name)


def expected(stream):
    """The tables that doc/monitor.md describes, worked out a second time: {tab: {row: connections}}."""
    host = stream[0]["host"]
    here, over = host, {e["id"] for e in stream if e["t"] == "end"}
    device, owner, machine = {}, {}, {}
    for e in stream:
        if e.get("dir") == "lan":
            d = device.setdefault((e["if"] or e["inbound"], e["device"]), {"machine": None, 4: None, 6: None})
            v = 6 if ":" in e["src"] else 4
            d["machine"], d[v] = e["machine"] or d["machine"], d[v] or e["src"]
            owner[e["if"], e["src"]] = (e["if"] or e["inbound"], e["device"])
        elif e.get("dir") == "in" and e["machine"]:
            machine[e["if"], e["src"]] = e["machine"]
    out = {"active": collections.Counter(), "closed": collections.Counter(), "dns": collections.Counter()}
    for e in stream:
        if e["t"] not in ("begin", "dns"):
            continue
        there = e["if"], e["src"]
        card = (e["if"] or e["inbound"], e["device"]) if e["dir"] == "lan" else e["if"] and (owner.get(there) or owner.get((None, e["src"])))
        if card:
            source = (device[card]["machine"] or device[card][4] or device[card][6], card[0])
        else:
            source = (machine.get(there, e["src"]), e["if"] or e["src"]) if e["dir"] == "in" else (e["proc"] or UNKNOWN, here)
        if e["t"] == "dns":
            answer = RCODES[e["rcode"]] if e["rcode"] else ", ".join(e["ips"]) or ("NODATA" if e["qtype"] in (1, 28) else "—")
            out["dns"][(*source, e["name"], QTYPES[e["qtype"]], answer, label(stream, e["out"]))] += 1
        elif not (e["proxy"] or e["relay"] or e["resolver"]):
            target = (e["proc"] or UNKNOWN) if e["dir"] == "in" else e["name"] or e["dst"]
            rule = re.sub(r" ?-> ?\S+$", "", e["rule"]) if e["rule"] else "—"
            port = f"{e['proto']}/{e['dport']}" if e["dport"] else e["proto"]
            out["closed" if e["id"] in over else "active"][(*source, target, port, rule, label(stream, e["out"]))] += 1
    return out


def flows(rows):
    """What the table says, in the form of expected()."""
    got = collections.Counter()
    for r in rows:
        got[(r["source"], r["source_"], plain(r["name"]), r["service"], r["rule"], r["out"])] += int(r["conns"])
    return got


def plain(name):
    return re.sub(r" (局域网|组播|广播|环回)$", "", name)


def queries(rows):
    got = collections.Counter()
    for r in rows:
        got[(r["source"], r["source_"], r["name"], r["type"], r["answer"], r["out"])] += int(r["times"])
    return got


def differ(a, b):
    return {k: (a.get(k), b.get(k)) for k in a.keys() | b.keys() if a.get(k) != b.get(k)}


def named(sources, name):
    return next((r for r in sources if r["name"] == name), None)


def net(org):
    return {"org": org, "asn": None, "cc": "US"}


CARD = {"if": "br0", "mac": "02:00:00:00:00:01"}


def main():
    recorded = [json.loads(line) for line in (here / "recorded.jsonl").read_text().splitlines()]
    tables = [("tab", "active"), ("tab", "closed"), ("tab", "dns")]
    whole = [*tables, "tabs", ("tab", "active"), "sources", ("tab", "closed"), "sources"]

    case("PAGE-01")
    book = events.Book()
    for e in recorded:
        book.add(e)
    check("what was recorded is in the form of doc/monitor.md", not book.wrong, book.wrong[:5])
    kinds = {(e["dir"], e["proto"]) for e in recorded if e["t"] == "begin"}
    check("and has everything in it: each direction over TCP and UDP, queries, what is open and what was refused",
          kinds >= {(d, p) for d in ("out", "in", "lan") for p in ("tcp", "udp")} and any(e["t"] == "dns" for e in recorded), kinds)
    got, want = show(recorded, *whole), expected(recorded)
    for n, name in enumerate(("active", "closed")):
        check(f"{name}: every connection in one row, with its source, destination, rule and outbound: {sum(want[name].values())} in {len(want[name])}",
              flows(got[n]) == want[name], differ(flows(got[n]), want[name]))
    check(f"dns: every query in one row, with who asked, the answer and the outbound: {sum(want['dns'].values())} in {len(want['dns'])}",
          queries(got[2]) == want["dns"] and len(got[2]) == len(want["dns"]), differ(queries(got[2]), want["dns"]))
    check("the numbers on the tabs are those of what is under them", got[3] == {k: sum(v.values()) for k, v in want.items()}, got[3])
    for sources, name in ((got[5], "active"), (got[7], "closed")):
        hosts, procs = [r for r in sources if not r["proc"]], [r for r in sources if r["proc"]]
        check(f"{name}: each machine once, their numbers add up to all, and the processes' to this host's",
              len({(r["name"], r["small"]) for r in hosts}) == len(hosts) and sum(r["count"] for r in hosts) == sum(want[name].values())
              and sum(r["count"] for r in procs) == sum(r["count"] for r in hosts if r["name"] == recorded[0]["host"]), sources)

    case("PAGE-02")
    other = {p: f"{chr(ord('a') + n)}-{p[::-1]}" for n, p in enumerate(sorted({e["proc"] for e in recorded if e.get("proc")}))}
    renamed = show([{**e, "proc": other[e["proc"]]} if e.get("proc") else e for e in recorded], *whole)

    def as_text(got, names):
        got = [sorted((json.dumps({k: names.get(v, v) for k, v in r.items() if k != "time"}, ensure_ascii=False) for r in part)) if isinstance(part, list) else part
               for part in got]
        return json.dumps(got, ensure_ascii=False)
    a, b = as_text(got, {}), as_text(renamed, {v: k for k, v in other.items()})
    at = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), 0)
    check(f"all {len(other)} programs under other names: nothing else on the page changes", a == b, (a[max(0, at - 200):at + 200], b[max(0, at - 200):at + 200]))
    source = page[:page.index("/* Appended to the page")].replace(re.search(r"base64,[^)]*", page)[0], "") + (here.parent.parent / "src/monitor.c").read_text()
    known = [p for p in other if len(p) > 3 and p != "bpfroute" and re.search(rf"\b{re.escape(p)}\b", source)]
    check("neither the page nor the monitor has the name of one in it, except this program's own", not known, known)

    case("PAGE-03")
    t = Told()
    for n in range(300):
        for flow in range(1 + n % 3):
            id = t.begin("in", proto="udp", src=f"198.51.{n // 200}.{n % 200 + 1}", sport=20000 + flow, dst="192.0.2.1", dport=8443, proc="service", pid=7)
            if n >= 250:
                t.end(id)
    for n in range(2):
        t.begin("in", src="198.51.0.1", sport=30000 + n, dst="192.0.2.1", dport=8443, proc="service", pid=7)
    short, more, full, active, tabs, closed = show(t.list, "sources", "more", "more", ("tab", "active"), "tabs", ("tab", "closed"))
    live = sum(1 + n % 3 for n in range(250)) + 2
    check("a UDP service with 300 clients: each client is a source, the service its destination",
          len(active) == 251 and {r["name"] for r in active} == {"service"} and len({r["source"] for r in active}) == 250, len(active))
    open_now = {r["source"]: int(r["conns"]) for r in active if r["service"].startswith("udp")}
    check("with how many it has open, whatever the port", tabs["active"] == live and
          open_now == {f"198.51.{n // 200}.{n % 200 + 1}": 1 + n % 3 for n in range(250)}, tabs)
    check("a client that uses both protocols has a row for each", sorted((r["service"], r["name_"]) for r in active if r["source"] == "198.51.0.1") ==
          [("tcp/8443", "here"), ("udp/8443", "here")], [r for r in active if r["source"] == "198.51.0.1"])
    check("what came in was not routed: no rule, no outbound", {(r["rule"], r["out"]) for r in active} == {("—", "—")}, active[:2])
    check("the thirty busiest of them until more is asked for", [len(x) for x in (short, more, full)] == [30, 120, 250] and {r["count"] for r in short} == {3}, (len(short), len(more), len(full), short[:3]))
    check("the ones that have gone are under closed", len(closed) == 50 and not {r["source"] for r in closed} & {r["source"] for r in active}, len(closed))

    case("PAGE-04")
    t = Told()
    for n in range(3):
        t.begin("in", src=f"198.51.100.{n}", sport=5000, dst="192.0.2.1", dport=443, proc="relay-x", pid=9)
    for n in range(5):
        t.begin("out", dst=f"203.0.113.{n}", name=f"site{n}.example", proc="relay-x", pid=9, out=0, rule="domain(@x) && proto(tcp) -> direct")
    rows, sources = show(t.list, ("tab", "active"), "sources")
    check("a proxy server: it is the destination of its clients", {r["source"] for r in rows if r["name"] == "relay-x"} == {f"198.51.100.{n}" for n in range(3)}, rows)
    check("and the source of what it fetches for them", flows([r for r in rows if r["source"] == "relay-x"]) == {("relay-x", "here", f"site{n}.example", "tcp/443", "domain(@x) && proto(tcp)", "直连"): 1 for n in range(5)}, rows)
    check("neither is counted as the other", named(sources, "relay-x")["count"] == 5 and named(sources, "here")["count"] == 5 and len(rows) == 8, sources)

    case("PAGE-05")
    t = Told()
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", dport=22)
    t.begin("in", src="198.51.100.1", sport=2, dst="192.0.2.1", dport=80)
    t.begin("out", dst="203.0.113.1")
    t.begin("out", proto="icmp", dst="203.0.113.2", dport=None, proc="ping", pid=3)
    t.begin("out", proto="udp", dst="224.0.0.251", dport=5353, proc="ping", pid=3)
    rows = show(t.list, ("tab", "active"))[0]
    check("a process that is not known, at either end, is called so", {(r["source"], r["name"], r["service"]) for r in rows} >=
          {("198.51.100.1", UNKNOWN, "tcp/22"), ("198.51.100.1", UNKNOWN, "tcp/80"), (UNKNOWN, "203.0.113.1", "tcp/443")}, rows)
    check("a protocol without ports", [r["service"] for r in rows if r["name"] == "203.0.113.2"] == ["icmp"], rows)
    check("an address that is not of the internet says of what kind it is", any(r["name"] == "224.0.0.251 组播" for r in rows), rows)

    case("PAGE-18")
    t = Told()
    for port, unit in ((10000, "server@one.service"), (10001, "server@two.service"), (80, "web.service"), (22, None)):
        t.begin("in", src="198.51.100.1", sport=port, dst="192.0.2.1", dport=port, proc="web", pid=port, unit=unit)
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", dport=81, unit="<i>.service")
    t.begin("out", proc="web", unit="server@one.service"); t.begin("out", proc="web", unit="server@two.service")
    rows, one, full = show(t.list, ("tab", "active"), ("filter", "server@two"), ("filter", "server@one.service"))
    beside = {r["service"]: (r["name"], r["name_"]) for r in rows if r["source"] == "198.51.100.1"}
    check("two services of one program: each beside its name", (beside["tcp/10000"], beside["tcp/10001"]) == (("web", "server@one · here"), ("web", "server@two · here")), beside)
    check("a service called as its program, and none: the name alone", beside["tcp/80"] == beside["tcp/22"] == ("web", "here"), beside)
    check("a process that is not known, in a service that is", beside["tcp/81"] == (UNKNOWN, "<i> · here"), beside)
    check("the filter finds a service", [[r["service"] for r in x] for x in (one, full)] == [["tcp/10001"], ["tcp/10000"]], (one, full))
    check("what the program begins stays one row", [r["conns"] for r in rows if r["source"] == "web"] == ["2"], rows)

    case("PAGE-06")
    t = Told()
    t.begin("in", src="192.168.9.5", sport=1, dst="192.168.9.1", dport=22, proc="shell", pid=4, **{"if": "br0", "if_lan": True}); early = list(t.list)
    t.begin("lan", src="2001:db8::5", sport=1, **CARD); first = [t.list[0], t.list[-1]]
    t.begin("lan", src="192.168.9.5", sport=1, dst="203.0.113.1", **CARD); second = [t.list[0], *t.list[2:]]
    joined = list(t.list)
    t.begin("lan", src="2001:db8::5", sport=2, dst="203.0.113.2", machine="box", **CARD)
    t.begin("lan", src="192.168.9.6", sport=1, **{**CARD, "mac": "02:00:00:00:00:02"})
    t.begin("lan", src="192.168.9.7", sport=1, **{**CARD, "if": "wlan0"})
    names = [[r["name"] for r in show(s, "sources")[0]] for s in (first, second)]
    check("a device that has only been seen over IPv6 goes by that address, then by its IPv4 address", names == [["2001:db8::5"], ["192.168.9.5"]], names)
    before, after = show(early, "sources")[0], show(joined, "sources")[0]
    check("where it connects to this host it is the same device, also when that came first",
          [(r["name"], r["small"], r["count"]) for r in before] == [("192.168.9.5", "br0", 1)] and
          [(r["name"], r["small"], r["count"]) for r in after] == [("192.168.9.5", "br0", 3)], (before, after))
    sources, rows = show(t.list, "sources", ("open", "box"))
    check("then by the name it is registered under; another card or interface is another device",
          [(r["name"], r["small"], r["count"]) for r in sources] == [("box", "br0", 4), ("192.168.9.6", "br0", 1), ("192.168.9.7", "wlan0", 1)], sources)
    check("opened: all it has, from it and to this host", len(rows) == 4 and {r["source"] for r in rows} == {"box"} and any(r["name"] == "shell" for r in rows), rows)

    case("PAGE-19")
    t = Told()
    phone, far = {"inbound": "main", "mac": "02:00:00:00:00:01"}, {"inbound": "main", "device": "2001:db8:7:8::/64"}
    t.begin("lan", src="192.168.9.5", sport=1, dst="203.0.113.1", **phone); t.begin("lan", src="fd00::5", sport=2, dst="203.0.113.2", **phone)
    t.begin("lan", src="2001:db8:7:8::1", sport=3, dst="203.0.113.3", **far); t.begin("lan", src="2001:db8:7:8::2", sport=3, dst="203.0.113.3", **far)
    t.begin("lan", src="198.51.100.4", sport=4, dst="203.0.113.4", inbound="main", device="198.51.100.4")
    t.begin("lan", src="198.51.100.4", sport=5, dst="203.0.113.5", inbound="other", device="198.51.100.4")
    t.begin("in", src="192.168.9.5", sport=1, dst="192.168.9.1", dport=10000, proc="served", pid=4)
    t.dns("lan", "a.example", src="2001:db8:7:8::3", **far)
    sources, rows, asked = show(t.list, "sources", ("open", "192.168.9.5"), ("tab", "dns"))
    check("each device that comes through an inbound is a source of its own, with the inbound beside its name, whatever address it uses",
          sorted((r["name"], r["small"], r["count"]) for r in sources) == [("192.168.9.5", "main", 3), ("198.51.100.4", "main", 1), ("198.51.100.4", "other", 1),
                                                                         ("2001:db8:7:8::1", "main", 2)], sources)
    check("opened: where it goes, and its connection to the server itself", {r["name"] for r in rows} == {"203.0.113.1", "203.0.113.2", "served"}, rows)
    check("its queries are its own", [(r["source"], r["name"]) for r in asked] == [("2001:db8:7:8::1", "a.example")], asked)

    case("PAGE-07")
    t = Told()
    t.dns("out", "a.example", proc="fox", pid=2); t.begin("out", dst="198.51.100.7", name="a.example", proc="fox", pid=2)
    t.dns("out", "kept.example", proc="fox", pid=2, cached=True, ips=["198.51.100.7", "198.51.100.8"])
    t.dns("lan", "bad.example", src="192.168.9.5", rcode=3, ips=[], **CARD)
    t.dns("lan", "no.example", src="192.168.9.5", rcode=5, ips=[], out=254, **CARD)
    t.dns("lan", "odd.example", src="192.168.9.5", rcode=23, ips=[], **CARD)
    t.dns("out", "nobody.example", qtype=28, ips=[])
    t.dns("out", "nobody.example", qtype=65, ips=[])
    t.dns("out", "nobody.example", qtype=258, ips=[])
    t.begin("out", dst="1.1.1.1", dport=53, proto="udp", proc="relay", pid=1, relay=True)
    t.begin("out", dst="9.9.9.9", dport=53, proto="udp", proc="resolved", pid=1, resolver=True, out=0)
    t.begin("out", dst="203.0.113.77", proc="tunnel", pid=1, proxy=True, out=0)
    rows, sources, active, inner = show(t.list, ("tab", "dns"), "sources", ("tab", "active"), "internal")
    got = {(r["source"], r["name"], r["type"]): (r["answer"], r["out"], r.get("answer_")) for r in rows}
    check("every query stands with who asked, the answer and the outbound it came through", len(rows) == 8 and got == {
        ("fox", "a.example", "A"): ("198.51.100.7", "main", None), ("fox", "kept.example", "A"): ("198.51.100.7, 198.51.100.8", "main", "缓存命中"),
        ("192.168.9.5", "bad.example", "A"): ("NXDOMAIN", "main", None), ("192.168.9.5", "no.example", "A"): ("REFUSED", "拒绝", None),
        ("192.168.9.5", "odd.example", "A"): ("RCODE23", "main", None), (UNKNOWN, "nobody.example", "AAAA"): ("NODATA", "main", None),
        (UNKNOWN, "nobody.example", "HTTPS"): ("—", "main", None), (UNKNOWN, "nobody.example", "TYPE258"): ("—", "main", None)}, got)
    check("and a source counts its queries", [(r["name"], r["count"]) for r in sources] == [("here", 5), (UNKNOWN, 3), ("fox", 2), ("192.168.9.5", 3)], sources)
    check("what the splitting itself needs is hidden until it is asked for", [r["source"] for r in active] == ["fox"] and
          sorted(r["source"] for r in inner) == ["fox", "relay", "resolved", "tunnel"], (active, inner))

    case("PAGE-16")
    t = Told()
    ask = lambda **over: t.dns("out", "a.example", proc="fox", **over)
    seen = lambda rows: [(r["source"], r["name"], r["type"], r["answer"], r["out"], r["times"], r.get("answer_")) for r in rows]
    row = lambda times, cached=None, **over: tuple({"source": "fox", "name": "a.example", "type": "A", "answer": "198.51.100.7", "out": "main",
                                                     "times": str(times), "cached": cached, **over}.values())
    stages = []
    for cached in (False, True, False):
        ask(cached=cached); stages.append(list(t.list))
    got = [seen(show(s, ("tab", "dns"))[0]) for s in stages]
    check("asked, asked again and answered from the cache, asked anew after that: one row that counts, and says cached of the last time alone",
          got == [[row(1)], [row(2, "缓存命中")], [row(3)]], got)
    t.now += 90000; ask(pid=3)
    check("a day later, by another process of the program: the row is still there and it is the same", seen(show(t.list, ("tab", "dns"))[0]) == [row(4)], "")
    ask(ips=["198.51.100.8"]); ask(ips=["198.51.100.7", "198.51.100.8"]); ask(rcode=2, ips=[]); ask(ips=[]); ask(out=2); ask(qtype=28, ips=["2001:db8::7"])
    t.dns("out", "b.example", proc="fox", pid=2); t.dns("out", "a.example", proc="hen", pid=2)
    t.dns("lan", "a.example", src="192.168.9.5", **CARD); t.dns("lan", "a.example", src="192.168.9.6", **{**CARD, "mac": "02:00:00:00:00:02"})
    t.dns("lan", "a.example", src="2001:db8::5", **CARD)
    rows, tabs, sources, by_times = show(t.list, ("tab", "dns"), "tabs", "sources", ("sort", "times"))
    want = [row(1, name="b.example"), row(1, type="AAAA", answer="2001:db8::7"), row(1, out="hk"), row(1, answer="NODATA"), row(1, answer="SERVFAIL"),
            row(1, answer="198.51.100.7, 198.51.100.8"), row(1, answer="198.51.100.8"), row(4), row(1, source="hen"), row(2, source="192.168.9.5"), row(1, source="192.168.9.6")]
    check("another answer, outbound, type, name, program or device is another row; another address of the device is not; of each source the last asked first", seen(rows) == want, seen(rows))
    check("the numbers on the tab and of the sources are of queries", tabs["dns"] == 15 and [(r["name"], r["count"]) for r in sources] ==
          [("here", 12), ("fox", 11), ("hen", 1), ("192.168.9.5", 2), ("192.168.9.6", 1)], (tabs, sources))
    check("sorted by how often, the most first", [r["times"] for r in by_times] == ["4"] + ["1"] * 8 + ["2", "1"], by_times)
    ask()
    rows = seen(show(t.list, ("tab", "dns"))[0])
    check("the answer that it had before: that row again, now the first", rows == [row(5), *(r for r in want if r != row(4))], rows)

    case("PAGE-08")
    plain_page = show(recorded, *whole)
    newer = [recorded[0] | {"more": 1}] + [x for e in recorded[1:] for x in ({"t": "later", "id": e.get("id"), "what": [1]}, {**e, "extra": {"a": None}})]
    check("fields and types of a later version are passed over", as_text(show(newer, *whole), {}) == as_text(plain_page, {}), "")
    t = Told(); t.begin("out", proc="x", pid=1)
    got = show([{**HELLO, "v": 2, "outs": None}] + t.list[1:], "text")[0]
    check("another version: the page says that it is old and shows nothing", "程序已更新，请重新加载此页面" in got and "203.0.113.9" not in got, got)

    case("PAGE-09")
    t = Told()
    a = t.begin("out", proc="x", pid=1); b = t.begin("in", proc="y", src="198.51.100.1", sport=4, dst="192.0.2.1", pid=2)
    before = list(t.list)
    t.end(b)
    got = show([before, t.list], "tabs", ("tab", "active"), ("tab", "closed"))
    check("the connection to the monitor broke: what it tells again is not counted twice, and what ended meanwhile has ended",
          got[0] == {"active": 1, "closed": 1, "dns": 0} and [r["source"] for r in got[1]] == ["x"] and [r["name"] for r in got[2]] == ["y"], got)
    t = Told(); t.end(77); t.begin("out", proc="x", pid=1)
    got = show(t.list, "tabs")[0]
    check("an end whose beginning is too old to be told: passed over", got == {"active": 1, "closed": 0, "dns": 0}, got)

    case("PAGE-10")
    evil = "<img src=x onerror=ran=1>\"'&"
    t = Told()
    t.begin("out", proc=evil, pid=1, name=evil, rule=evil); t.begin("in", proc=evil, pid=1, src="198.51.100.1", sport=1)
    t.begin("lan", machine=evil, src="192.168.9.5", sport=1, dst_geo={"org": evil, "asn": evil, "cc": evil}, **{**CARD, "if": evil})
    t.dns("out", evil + "2", proc=evil, pid=1)
    rows, picked, sources, names, ran = show([{**t.list[0], "host": evil}] + t.list[1:], ("tab", "active"), ("press", "rule", evil), "sources", ("tab", "dns"), "ran")
    check("names that are HTML are text", {r["source"] for r in rows} == {evil, "198.51.100.1"} and any(r["name"] == evil and r["rule"] == evil for r in rows)
          and any(evil + " · " + evil in r["owner"] for r in rows) and any(r["name"] == evil + "2" for r in names) and ran is False, (rows, names, ran))
    check("and what is pressed is the one that was meant", len(picked) == 1 and picked[0]["rule"] == evil and named(sources, evil), (picked, sources))

    case("PAGE-11")
    t = Told()
    geo = {"org": "Example Net", "asn": "AS64500", "cc": "JP"}
    for n in range(3):
        t.begin("out", dst=f"203.0.113.{n}", proc="many", pid=1, out=0, rule="proc(many) -> direct", dst_geo={"org": ("Other Net", "Third Net")[n // 2], "asn": None, "cc": None})
    for n in (10, 9):
        for _ in range(n):
            t.begin("in", src=f"198.51.100.{n}", sport=1, dst="192.0.2.1", proc="served", pid=2, src_geo=geo if n == 9 else {**geo, "org": "Another Net"})
    t.begin("out", dst="203.0.113.50", name="find.example", proc="fox", pid=1)
    t.dns("out", "find.example", proc="fox", pid=1, geo=geo)
    got = show(t.list, ("filter", "find"), "tabs", ("filter", "日本 served"), ("filter", "proc(many"), ("filter", "tcp/443 main"), ("filter", "absent"), "text", ("filter", ""),
               ("press", "out", "main"), "picked", ("drop", "main"), ("press", "rule", "proc(many)"), ("press", "out", "直连"), "picked", ("press", "out", "直连"),
               ("drop", "proc(many)"),
               ("sort", "name"), ("sort", "name"), ("sort", "name"), ("sort", "conns"), ("sort", "conns"), ("sort", "owner"), ("sort", "time"), ("sort", "time"),
               ("sort", "dests"), ("sort", "dests"))
    sources = lambda rows: [r["source"] for r in rows]
    check("a filter finds a name, under every tab", [r["name"] for r in got[0]] == ["find.example"] and got[1] == {"active": 1, "closed": 0, "dns": 1}, got[:2])
    check("a country and a process together", sorted(sources(got[2])) == ["198.51.100.10", "198.51.100.9"], got[2])
    check("a rule; a port and an outbound", sources(got[3]) == ["many"] * 3 and sources(got[4]) == ["fox"], got[3:5])
    check("nothing: it says so", not got[5] and "无匹配项" in got[6] and len(got[7]) == 6, got[6])
    check("an outbound pressed: only what goes there, until it is dropped", sources(got[8]) == ["fox"] and got[9] == ["main"] and len(got[10]) == 6, got[8:11])
    check("a rule and an outbound pressed: both hold", sources(got[11]) == sources(got[12]) == ["many"] * 3 and got[13] == ["直连", "proc(many) -> direct"]
          and len(got[14]) == 3 and len(got[15]) == 6, got[11:16])
    many = ["many"] * 3
    check("until a column is pressed: this host and what has the most in it first, then the others, the same way", sources(got[7]) == [*many, "fox", "198.51.100.10", "198.51.100.9"], got[7])
    check("sorted by name, the sources and what is in them, numbers as numbers, the other way round, and as it was", [[(r["source"], r["name"]) for r in x] for x in got[16:19]] ==
          [[("fox", "find.example"), *(("many", f"203.0.113.{n}") for n in range(3)), ("198.51.100.9", "served"), ("198.51.100.10", "served")],
           [*(("many", f"203.0.113.{n}") for n in (2, 1, 0)), ("fox", "find.example"), ("198.51.100.10", "served"), ("198.51.100.9", "served")], [(r["source"], r["name"]) for r in got[7]]], got[16:19])
    check("by connections, the most first, then the fewest", [[r["conns"] for r in x if r["source"].startswith("198")] for x in got[19:21]] == [["10", "9"], ["9", "10"]]
          and sources(got[19])[0] == "many" and sources(got[20])[0] == "fox", got[19:21])
    check("by whose the addresses are, a source by its own", [(r["source"], r["owner"]) for r in got[21]] == [("fox", "—"), *[("many", "Other Net")] * 2, ("many", "Third Net"), ("198.51.100.10", ""), ("198.51.100.9", "")], got[21])
    check("by time, the newest first, then the oldest", [r["name"] for r in got[22]][:4] == ["find.example", "203.0.113.2", "203.0.113.1", "203.0.113.0"]
          and [r["name"] for r in got[23]][:4] == ["203.0.113.0", "203.0.113.1", "203.0.113.2", "find.example"], got[22:24])
    check("by how many it goes to, the most first, then the fewest", [list(dict.fromkeys(sources(x)))[:2] for x in got[24:26]] == [["many", "fox"], ["fox", "many"]], got[24:26])

    case("PAGE-17")
    t = Told()
    for n, k in enumerate((1, 3, 2, 1, 1)):
        for _ in range(k):
            t.begin("out", dst=f"203.0.113.{n}", name=f"n{n}.example", proc="fox", pid=1, out=n % 2, proto="udp" if n == 2 else "tcp",
                    rule={2: "domain(@x) -> direct", 4: "proc(y) -> direct"}.get(n, "final -> main"), dst_geo=n < 4 and {"org": "Net " + "CABB"[n], "asn": None, "cc": "US"} or None)
    t.begin("out", dst="203.0.113.8", proc="hen", pid=2)
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=3, src_geo={"org": "Net Z", "asn": None, "cc": "JP"})
    for _ in range(9):
        t.begin("lan", src="192.168.9.5", sport=1, dst="203.0.113.7", **CARD)
    t.begin("lan", src="10.0.5.2", sport=1, dst="203.0.113.6", machine="box", **{"if": "vz-nspawn", "mac": "02:00:00:00:00:09"})
    t.dns("out", "n1.example", proc="fox", pid=1)
    t.dns("out", "n2.example", proc="hen", pid=2)
    got = show(t.list, "sources", "rows", ("open", "fox"), "sources", ("open", "hen"), ("open", "fox"), ("open", "hen"),
               ("open", "hen"), ("look", "n1"), "sources", ("open", "fox"), ("look", "n2"), ("look", ""), "sources",
               ("turn", "dns"), "sources", ("open", "fox"), ("sort", "name"), "order", ("turn", "active"), "order", ("turn", "dns"))
    names = [(r["name"], r["proc"]) for r in got[0]]
    check("each machine is a block: this host with its processes, a container, the LAN, the outside", names ==
          [("here", False), ("fox", True), ("hen", True), ("box", False), ("192.168.9.5", False), ("198.51.100.1", False)], got[0])
    fox, client = named(got[0], "fox"), named(got[0], "198.51.100.1")
    check("a source is closed at first", got[1] == [] and not any(r["open"] for r in got[0]), got[:2])
    check("and says of all its rows together how many they go to, over what, by which rule most of them, through which outbounds, and how many connections that is",
          {k: fox[k] for k in ("small", "owner", "service", "rule", "out", "dests", "conns")} ==
          {"small": "", "owner": "", "service": "tcp/443, udp/443", "rule": "final +2", "out": "直连 main", "dests": "5", "conns": "8"}, fox)
    check("what is not there is a dash", (client["small"], client["rule"], client["out"]) == ("eth0", "—", "—"), client)
    check("open, it says the same", {**named(got[3], "fox"), "open": False, "time": ""} == {**fox, "time": ""}, got[3])
    open_ = lambda sources: [r["name"] for r in sources if r["open"]]
    check("pressed, it shows what it has and nothing else does", len(got[2]) == 5 and {(r["source"], r["source_"]) for r in got[2]} == {("fox", "here")} and open_(got[3]) == ["fox"], got[2:4])
    check("several can be open; pressed again it closes", [sorted({r["source"] for r in x}) for x in got[4:7]] == [["fox", "hen"], ["hen"], []], got[4:7])
    check("with a filter what was found is open, and can be closed", [r["name"] for r in got[8]] == ["n1.example"] and open_(got[9]) == ["fox"] and got[10] == [], got[8:11])
    check("another filter opens it again; without one all is as it was before", [r["name"] for r in got[11]] == ["n2.example"] and
          {r["source"] for r in got[12]} == {"hen"} and open_(got[13]) == ["hen"], got[11:14])
    check("in another tab nothing is open for that, though the sources are the same", got[14] == [] and [r["name"] for r in got[15]] == ["here", "fox", "hen"] and open_(got[15]) == [], got[14:16])
    check("each tab keeps what is open in it, and its order", {r["source"] for r in got[16]} == {"fox"} and (got[18], got[20]) == (["name"], []) and
          {r["source"] for r in got[19]} == {"hen"} and {r["source"] for r in got[21]} == {"fox"}, got[16:])
    many = Told()
    for n in range(23):
        many.begin("out", name=f"n{n}.example", proc="fox", pid=1, rule="final -> main" if n else "proc(fox) -> main")
    says, (opened, shut_), (shut, open_all) = [show(many.list, ("says", "fox"))[0], *show(t.list, "all", "all")]
    check("pointed at, it says the rest: the first twenty that it goes to, and all rules", says["dests"] == [*(f"n{n}.example" for n in range(20)), "+3"] and says["rule"] == ["final", "proc(fox)"], says)
    check("one button opens all, then closes all, and says which", (opened, shut_, shut, open_all) == ([r["name"] for r in got[0][1:]], "全部收起", [], "全部展开"), (opened, shut_, shut, open_all))
    scrolled, lifted, (focus, by_key) = show(t.list, ("touch", "fox", False), ("touch", "fox", True), ("keys", "hen"))
    check("a finger that scrolls opens nothing, one that is lifted does", open_(scrolled) == [] and open_(lifted) == ["fox"], (scrolled, lifted))
    check("the keyboard opens it and stays on it", focus == "hen" and {r["source"] for r in by_key} == {"fox", "hen"}, (focus, by_key))

    case("PAGE-20")
    t = Told(); lan = lambda name, **over: {"if": name, "if_lan": True, "sport": 1, "dst": "192.0.2.1", "proc": "served", "pid": 3, **over}
    inside = {"if": "vz-nspawn", "mac": "02:00:00:00:00:09"}
    t.begin("out", proc="fox", pid=1)
    t.begin("lan", src="10.0.5.2", sport=1, machine="box", **inside)
    t.begin("in", src="10.0.5.3", **lan("vz-nspawn", machine="store")); t.begin("in", src="fd00::3", **lan("vz-nspawn", machine="store"))
    t.begin("in", src="10.0.5.4", **lan("vz-nspawn"))
    t.begin("lan", src="192.168.9.5", sport=1, **{**CARD, "if": "wlan0"}); t.begin("in", src="192.168.9.5", **lan("wlan0"))
    t.begin("lan", src="198.51.100.4", sport=4, inbound="main", device="198.51.100.4")
    t.begin("in", src="198.51.100.1", sport=1); t.begin("in", src="192.168.1.7", sport=1); t.begin("in", src="192.168.9.5", sport=1)
    t.begin("in", src="100.64.0.9", sport=1, **{"if": None}); t.begin("in", src="10.0.5.2", sport=1, **{"if": None})
    sources, icons, _, english = show(t.list, "sources", "icons", "lang", "icons")
    got = {(r["name"], r["small"]): (r["icon"], r["count"]) for r in sources if not r["proc"]}
    check("each kind of source has its icon, by what is known of it: the interface, whether it is one of lan, the name it is registered under, the inbound", got == {
        ("here", ""): ("isHere", 1), ("box", "vz-nspawn"): ("isBox", 1), ("store", "vz-nspawn"): ("isBox", 2), ("10.0.5.4", "vz-nspawn"): ("isLan", 1),
        ("192.168.9.5", "wlan0"): ("isLan", 2), ("198.51.100.4", "main"): ("isVia", 1), ("198.51.100.1", "eth0"): ("isUp", 1), ("192.168.1.7", "eth0"): ("isUp", 1),
        ("192.168.9.5", "eth0"): ("isUp", 1), ("100.64.0.9", ""): ("isNone", 1), ("10.0.5.2", ""): ("isNone", 1)}, got)
    check("a process of this host has none, the kinds keep their order", all(not r["icon"] for r in sources if r["proc"]) and
          [{"isVia": "isLan", "isNone": "isUp"}.get(r["icon"], r["icon"]) for r in sources if not r["proc"]] == ["isHere", *["isBox"] * 2, *["isLan"] * 3, *["isUp"] * 5], sources)
    said = lambda icons: {label for _, label, title in icons if label in title.split("\n")}
    check("in words too, for one who cannot see it or points at it, in both languages", said(icons) == {"本机", "容器或虚拟机", "局域网设备", "代理客户端", "从上联进来", "网卡未知"} and
          said(english) == {"This host", "Container or VM", "LAN device", "Proxy client", "In from an uplink", "Interface unknown"}, (icons, english))
    t = Told()
    t.begin("lan", src="10.0.5.2", sport=1, **inside); plain_ = list(t.list); t.begin("in", src="10.0.5.2", **lan("vz-nspawn", machine="late"))
    got = [[(r["name"], r["icon"], r["count"]) for r in show(s, "sources")[0]] for s in (plain_, t.list)]
    check("a device that turns out to be a machine when it connects to this host: all it has is under that name", got == [[("10.0.5.2", "isLan", 1)], [("late", "isBox", 2)]], got)

    case("PAGE-21")
    t = Told()
    t.begin("out", proc="fox", pid=1, name="a.example", rule="domain(@x) -> main"); t.begin("out", proc="fox", pid=1, dst="2001:db8::9", rule="domain(@x) -> main")
    t.begin("out", proc="fox", pid=1, proto="icmp", dst="224.0.0.1", dport=None, out=0, dst_geo={"org": "Net 1.2", "asn": None, "cc": "JP"})
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=3, unit="web.service")
    t.begin("lan", src="10.0.5.2", sport=1, machine="box:1", out=254, rule="dport(443) -> reject", **inside); t.begin("lan", src="2001:db8::5", sport=1, out=2, **CARD)
    t.dns("out", "b.example", proc="fox", pid=1, ips=["198.51.100.7", "2001:db8::7"], cached=True); t.dns("out", "c.example", proc="fox", pid=1, rcode=3, ips=[])
    t.add({"t": "lost", "ts": t.now, "n": 3})
    address = re.compile(r"[\d.]+\.[\d.]+|[\da-f:]*:[\da-f:]*:[\da-f:]*")
    for dark in (False, True):
        shut, _, active, _, asked, _, picked = show(t.list, "texts", ("tab", "active"), "texts", ("tab", "dns"), "texts", ("filter", "b.example"), "texts", dark=dark)
        texts = [x for part in (shut, active, asked, picked) for x in part["got"]]
        faint = sorted({(round(x["contrast"], 2), x["text"]) for x in texts if x["contrast"] < 4.5})
        check(f"{'dark' if dark else 'light'}: every text can be read against what is behind it, 4.5 to 1", len(texts) > 100 and not faint, faint)
        three = [next(x["contrast"] for x in active["got"] if x["text"] == said) for said in ("a.example", "icmp", "eth0")]
        check("the name stands out, then the service, then what explains it", three[0] > 1.5 * three[1] and three[1] > 1.1 * three[2], three)
        check("both fonts come with the page", asked["loaded"] == ["GSC", "GSF"], asked["loaded"])
        mono = {x["text"] for x in texts if x["mono"]}; other = {x["text"] for x in texts if not x["mono"]}
        want = {"2001:db8::9", "224.0.0.1", "203.0.113.9", "198.51.100.1", "2001:db8::5", "tcp/443", "icmp", "domain(@x)", "dport(443)", "final", "198.51.100.7, 2001:db8::7"}
        check("addresses, ports and rules are in mono", want <= mono and not [x for x in other if all(address.fullmatch(w) for w in x.split(", "))], (want - mono, other))
        check("names are not", {"fox", "a.example", "b.example", "box:1", "here", "served", "web · here", "Net 1.2 · 日本", "NXDOMAIN", "eth0", "main", "拒绝", "—"} <= other, mono)
    case("PAGE-22")
    t = Told()
    to = lambda n, org: t.begin("out", proc="fox", pid=1, name="cdn.example", dst=f"203.0.113.{n}", dst_geo={"org": org, "asn": None, "cc": "JP"})
    stages, ids = [], []
    for n, org in ((1, "Alphanet"), (1, "Alphanet"), (2, "Betanet"), (3, "Gammanet")):
        ids.append(to(n, org)); stages.append(list(t.list))
    for id in (ids[0], ids[3], ids[1]):
        t.end(id); stages.append(list(t.list))
    to(3, "Gammanet"); stages.append(list(t.list))
    got = [show(s, ("tab", "active"), "hints", ("tab", "closed"), "hints") for s in stages]
    says = lambda rows: [(r["name_"], r["owner"], r["conns"]) for r in rows]
    check("open: the address of the last connection, how many others there are, and whose that one is", [says(g[0]) for g in got] ==
          [[("203.0.113.1", "Alphanet · 日本", "1")], [("203.0.113.1", "Alphanet · 日本", "2")], [("203.0.113.2 +1", "Betanet · 日本", "3")], [("203.0.113.3 +2", "Gammanet · 日本", "4")],
           [("203.0.113.3 +2", "Gammanet · 日本", "3")], [("203.0.113.2 +1", "Betanet · 日本", "2")], [("203.0.113.2", "Betanet · 日本", "1")], [("203.0.113.3 +1", "Gammanet · 日本", "2")]], [says(g[0]) for g in got])
    check("pointed at, it says all of them, the last first", (got[3][1], got[6][1]) ==
          ([["cdn.example", "203.0.113.3, 203.0.113.2, 203.0.113.1"]], [["cdn.example", "203.0.113.2"]]), (got[3][1], got[6][1]))
    check("closed: those of the connections that are closed, the last one first", [says(g[2]) for g in got[3:7]] ==
          [[], [("203.0.113.1", "Alphanet · 日本", "1")], [("203.0.113.3 +1", "Gammanet · 日本", "2")], [("203.0.113.1 +1", "Alphanet · 日本", "3")]] and
          got[6][3] == [["cdn.example", "203.0.113.1, 203.0.113.3"]], [(says(g[2]), g[3]) for g in got[3:7]])
    found = show(stages[6], *[x for words in ("203.0.113.3", "gammanet", "203.0.113.2", "betanet") for x in (("filter", words), "tabs")])[1::2]
    check("the filter finds under each tab what it says there", [(x["active"], x["closed"]) for x in found] == [(0, 3), (0, 0), (1, 0), (1, 0)], found)

    case("PAGE-12")
    t = Told()
    for n in range(6500):
        src = f"10.{n // 65536}.{n // 256 % 256}.{n % 256}"
        t.end(t.begin("lan", src=src, src_geo=net("X"), **CARD) if n == 1 else
              t.begin("in", src=src, sport=1, dst="192.0.2.1", proc="served", pid=2, **{"if": "br0", "if_lan": True, "machine": "box", "src_geo": net("X")} if n == 0 else {}))
        t.dns("out", f"n{n}.example", proc="fox", pid=1)
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=2)
    t.list.insert(1, t.list.pop())
    for _ in range(3):
        t.dns("out", "n7.example", proc="fox", pid=1)
    before, *got = show(t.list, "held", "tabs", "forget", "tabs", ("filter", "10.0.0.0"), "tabs", ("filter", "10.0.25.99"), "tabs",
               ("filter", "n1500.example"), "tabs", ("filter", "n1501.example"), "tabs", ("filter", "n7.example"), "tabs")
    check("a page left open keeps the last 5000 that are over, the last 5000 different queries, and what is open",
          got[0] == {"active": 1, "closed": 6500, "dns": 6503} and got[2] == {"active": 1, "closed": 5000, "dns": 5003}, (got[0], got[2]))
    check("and nothing of a device or a machine when the last of it goes", (before, show(t.list, "forget", "held")[1]) == ([1, 1, 1, 2], [0, 0, 0, 0]), before)
    check("the oldest go first", got[4]["closed"] == 0 and got[6]["closed"] == 1, (got[4], got[6]))
    check("of the queries those that were not asked again for the longest", [got[n]["dns"] for n in (8, 10, 12)] == [0, 1, 4], got[7:])

    case("PAGE-13")
    t = Told()
    for _ in range(3):
        id = t.begin("out", proc="fox", pid=1, name="a.example")
    t.end(id)
    t.end(t.begin("out", proc="fox", pid=1, dport=3478, out=254, rule="dport(3478) -> reject"))
    got = show(t.list, ("tab", "active"), ("tab", "closed"), "lang", "text", "terms")
    check("what is open is under active; what is over, and what was refused, under closed",
          [(r["name"], r["conns"]) for r in got[0]] == [("a.example", "2")] and sorted((r["name"], r["conns"], r["out"]) for r in got[1]) ==
          [("203.0.113.9", "1", "拒绝"), ("a.example", "1", "main")], got[:2])
    check("both languages have the same terms, and none is empty", got[4]["zh"] == got[4]["en"] and all(got[4]["zh"].values()), got[4])
    check("the other language", all(w in got[3] for w in ("Name", "Protocol", "Outbound", "reject")) and not re.search(r"[\u4e00-\u9fff]", got[3].replace("中文", "")), got[3])

    case("PAGE-14")
    t = Told(); t.begin("out", proc="x", pid=1)
    quiet = show(t.list, "lost")[0]
    newer = [{**HELLO, "version": "v0.1.0-37-g0123abc"}, *t.list[1:]]; nameless = [{k: v for k, v in HELLO.items() if k != "version"}, *t.list[1:]]
    check("the version of the program that runs, also after another was started; none from one that does not tell", [show(s, "version")[0] for s in (t.list, [t.list, newer], nameless)] ==
          [HELLO["version"], newer[0]["version"], ""], "")
    t.add({"t": "lost", "ts": t.now, "n": 3}); t.add({"t": "lost", "ts": t.now, "n": 12})
    told, again = show(t.list, "lost")[0], show([t.list, t.list[:2]], "lost")[0]
    check("events that were lost: how many, no matter when; a monitor that starts anew starts at none", (quiet, told, again) == ("", "丢失 12 个事件", ""), (quiet, told, again))

    case("PAGE-15")
    t = Told()
    t.begin("out", proc="x", pid=1, dst="203.0.113.0", out=0, rule="final -> x")
    t.dns("out", "a-long-name-0.example", proc="x", pid=1, out=0, cached=True, ips=[]); t.now += 59 * 60
    for n, out in enumerate((0, 1, 2, 254)):
        for _ in range(120):
            t.begin("out", proc="x", pid=1, dst=f"203.0.113.{n}", out=out, rule="final -> x")
        for _ in range(12000 if n == 1 else 2):
            t.dns("out", f"a-long-name-{n}.example", proc="x", pid=1, out=out, cached=True)
    for where, px in (("wide", 1880), ("", 1400), ("half", 960), ("small", 768)):
        rows, cut, _, cut_dns, _, cut_dns_en, _, cut_en = show(t.list, ("tab", "active"), "cut", ("tab", "dns"), "cut", "lang", "cut", ("tab", "active"), "cut", path=where)
        check(f"{px} pixels: the head, the outbounds, the numbers and the times fit, in both languages",
              len(rows) == 4 and (cut, cut_dns, cut_en, cut_dns_en) == ([], [], [], []), (cut, cut_dns, cut_en, cut_dns_en))

    case("PAGE-23")
    t = Told()
    t.begin("out", proc="fox", pid=1, name="a-name-as-long-as-many-are.example", dst="2001:db8:1002:3004::5006", dst_geo=net("A company with a name, Inc."))
    t.begin("out", proc="hen", pid=2, name="b.example", dst_geo=net("Net B")); t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=3, src_geo=net("Net C"))
    t.dns("out", "a.example", proc="fox", pid=1)
    ordinary = list(t.list)
    t.begin("out", proc="hen", pid=2, name="c.example", rule=" || ".join(f"domain(@list{n})" for n in range(20)) + " -> main"); long_rule = list(t.list)
    keys = {"wide": ["name", "owner", "service", "rule", "out", "dests", "conns", "time"], "": ["name", "owner", "service", "rule", "out", "conns", "time"],
            "half": ["name", "service", "rule", "out", "conns", "time"], "small": ["name", "service", "rule", "out", "conns"]}
    for (where, want), px in zip(keys.items(), (1880, 1400, 960, 768)):
        shut, _, opened, _, _, asked = show(ordinary, "columns", "all", "columns", ("turn", "dns"), "all", "columns", path=where)
        dns = [{"service": "answer", "rule": "type", "conns": "times"}.get(k, k) for k in want]
        check(f"{px} pixels: the columns there is room for", list(shut["wide"]) == [*want, "arrow"] and sorted(asked["wide"]) == sorted([*dns, "arrow"]), (shut, asked))
        check("every row has the same, nothing is cut" + (" but an address beside a long name" if px == 768 else "") + ", nothing scrolls sideways",
              opened["same"] and asked["same"] and opened["short"] + asked["short"] == (["name"] if px == 768 else []) and not opened["sideways"] and not asked["sideways"], (opened, asked))
        check("none moves when the sources are opened", opened["wide"] == shut["wide"], (shut, opened))
        opened = show(long_rule, "all", "columns", path=where)[1]
        check("a very long rule is cut, and nothing else for it" if px > 960 else "a very long rule is cut, what is short is not", "rule" in opened["short"] and not {"service", "out", "conns", "owner"} & set(opened["short"])
              and opened["same"] and not opened["sideways"] and (px <= 960 or opened["short"] == ["rule"]), opened)
    longer = {**t.list[1], "id": 99, "name": "x" + t.list[1]["name"]}
    _, before, _, grown, _, after = show(ordinary, "all", "columns", ("tell", longer), "columns", ("tell", {"t": "end", "id": 99, "ts": t.now}), "columns", path="wide")
    another = {**t.list[1], "id": 98, "dst": "2001:db8:1002:3004:5006:7008:9010:a012"}
    moved = show(ordinary, ("tell", another), "columns", "all", "columns", path="wide")[1::2]
    check("a name that one is there already goes to another address, a longer one: there is room for it, before the source is opened", moved[0]["wide"] == moved[1]["wide"] and not moved[1]["short"]
          and moved[0]["wide"]["name"] > before["wide"]["name"], (before, moved))
    t.begin("lan", src="2001:db8:1002:3004:5006:7008:9010:a012", sport=1, inbound="an-inbound-with-a-long-name-of-its-own", device="2001:db8:1002:3004::/64"); client = [*ordinary, t.list[-1]]
    kept = [show(client, ("resize", px), "columns", path=first)[1] for first, px in (("half", 1880), ("small", 960), ("wide", 768))]
    check("a window made wider or narrower: as if it had been so from the start", kept == [show(client, "columns", path=where)[0] for where in ("wide", "half", "small")], kept)
    check("a longer name comes: there is room for it, and it is kept when that has gone", before["wide"]["name"] < grown["wide"]["name"] == after["wide"]["name"] and not grown["short"], (before, grown, after))

    case("PAGE-24")
    t = Told()
    own = {"src_geo": net("Own Net")}
    t.begin("out", proc="fox", pid=1, name="a.example", dst_geo=net("Alphanet")); t.begin("out", proc="fox", pid=1, name="b.example", dst="203.0.113.10", dst_geo=net("Betanet"))
    t.begin("lan", src="10.0.5.2", sport=1, machine="box", dst_geo=net("Alphanet"), **inside)
    t.begin("lan", src="2001:db8::5", sport=1, dst_geo=net("Alphanet"), **CARD, **own); t.begin("in", src="2001:db8::5", dst="2001:db8::1", sport=2, proc="served", pid=3, **{"if": "br0", "if_lan": True}, **own)
    t.begin("lan", src="198.51.100.4", sport=4, inbound="main", device="198.51.100.4", dst_geo=net("Betanet"), src_geo=net("Client Net"))
    t.begin("in", src="198.51.100.4", sport=4, dst="192.0.2.1", proc="served", pid=3, src_geo=net("Client Net"))
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=3, src_geo=net("Outside Net"))
    t.dns("out", "a.example", proc="fox", pid=1, geo=net("Alphanet")); t.dns("out", "bad.example", proc="fox", pid=1, rcode=3, ips=[]); t.dns("out", "b.example", proc="hen", pid=1)
    sources, rows, after, _, asked, answers, _, *found = show(t.list, "sources", ("tab", "active"), "sources", ("turn", "dns"), "sources", ("tab", "dns"), ("turn", "active"),
                                                      ("look", "client net"), ("look", "own net"), ("look", "alphanet"))
    want = {"fox": "", "box": "", "2001:db8::5": "", "198.51.100.4": "Client Net · 美国", "198.51.100.1": "Outside Net · 美国"}
    owners = lambda sources: {r["name"]: r["owner"] for r in sources if r["name"] != "here"}
    check("a source says whose its own address is, open or not; nothing for this host, a container, a device of lan", owners(sources) == owners(after) == want, (sources, after))
    check("a row says whose the address is that it goes to; nothing where that is this host", {(r["source"], r["name"]): r["owner"] for r in rows} ==
          {("fox", "a.example"): "Alphanet · 美国", ("fox", "b.example"): "Betanet · 美国", ("box", "203.0.113.9"): "Alphanet · 美国", ("2001:db8::5", "203.0.113.9"): "Alphanet · 美国", ("2001:db8::5", "served"): "",
           ("198.51.100.4", "203.0.113.9"): "Betanet · 美国", ("198.51.100.4", "served"): "", ("198.51.100.1", "served"): ""}, rows)
    check("of its queries it says how many names it asked for and what failed", {r["name"]: (r["owner"], r["dests"], r["answer"]) for r in asked if r["name"] != "here"} == {"fox": ("", "2", "NXDOMAIN"), "hen": ("", "1", "")}, asked)
    check("each answer says whose its first address is", {r["name"]: r["owner"] for r in answers} == {"a.example": "Alphanet · 美国", "bad.example": "—", "b.example": "—"}, answers)
    check("the filter finds both", [{r["source"] for r in x} for x in found] == [{"198.51.100.4"}, set(), {"fox", "box", "2001:db8::5"}], found)


if __name__ == "__main__":
    if not browser:
        sys.exit("Bail out! no chromium")
    print("TAP version 13", flush=True)
    began = time.time()
    main()
    for n, (name, got) in enumerate(results, 1):
        print(f"{'ok' if all(got) else 'not ok'} {n} [{name}] # {len(got)} checks")
    failed = sum(not all(got) for _, got in results)
    print(f"1..{len(results)}\n# Totals: pass:{len(results) - failed} fail:{failed}, {sum(sum(g) for _, g in results)} of {sum(len(g) for _, g in results)} checks in {time.time() - began:.0f} s")
    sys.exit(bool(failed))
