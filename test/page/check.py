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
HELLO = {"t": "hello", "v": 1, "host": "here", "outs": OUTS}
NAMES = {"direct": "直连", "reject": "拒绝"}
UNKNOWN = "未知进程"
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
        elif self.path == "/phone":
            self.reply("text/html; charset=utf-8", b'<iframe src="/" style="width:360px;height:800px;border:0"></iframe>')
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


def show(streams, *steps, path=""):
    """What the driver reads after each of the steps, in a browser that is told these streams one after the other."""
    streams = [streams] if isinstance(streams[0], dict) else streams
    later = time.time() - max(e["ts"] for s in streams for e in s if "ts" in e)
    shifted = [[{**e, "ts": e["ts"] + later} if "ts" in e else e for e in s] for s in streams]
    server = Server(shifted, [[s] if isinstance(s, str) else s for s in steps])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        p = subprocess.Popen([browser, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-proxy-server", "--lang=zh-CN",
                              "--accept-lang=zh-CN", "--window-size=1400,1000", f"--user-data-dir={home}", f"http://127.0.0.1:{server.server_port}/{path}"],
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
             "proc": None, "pid": None, "if": None, "mac": None, "machine": None, "out": None if dir == "in" else 1,
             "rule": None if dir == "in" else "final -> main", "name": None, "proxy": False, "relay": False, "resolver": False,
             "src_geo": None, "dst_geo": None}
        return self.add({**e, **over})

    def end(self, id):
        self.add({"t": "end", "id": id, "ts": self.now})

    def dns(self, dir, name, **over):
        e = {"t": "dns", "ts": self.now, "dir": dir, "src": None, "proc": None, "pid": None, "if": None, "mac": None, "machine": None,
             "name": name, "qtype": 1, "rcode": 0, "ips": ["198.51.100.7"], "geo": None, "out": 1, "cached": False}
        self.add({**e, **over})


def label(stream, out):
    if out is None:
        return "—"
    name = stream[0]["outs"][str(out)]["name"]
    return NAMES.get(name, name)


def expected(stream):
    """The tables that doc/monitor.md describes, worked out a second time: {tab: {row: connections}}."""
    host = stream[0]["host"]
    here, over = f"{host} 本机", {e["id"] for e in stream if e["t"] == "end"}
    device, owner = {}, {}
    for e in stream:
        if e.get("dir") == "lan":
            d = device.setdefault((e["if"], e["mac"]), {"machine": None, 4: None, 6: None})
            v = 6 if ":" in e["src"] else 4
            d["machine"], d[v] = e["machine"] or d["machine"], d[v] or e["src"]
            owner[e["src"]] = (e["if"], e["mac"])
    out = {"active": collections.Counter(), "closed": collections.Counter(), "dns": collections.Counter()}
    for e in stream:
        if e["t"] not in ("begin", "dns"):
            continue
        card = (e["if"], e["mac"]) if e["dir"] == "lan" else owner.get(e["src"]) if e["dir"] == "in" else None
        if card:
            source = (device[card]["machine"] or device[card][4] or device[card][6], card[0])
        else:
            source = (e["src"], None) if e["dir"] == "in" else (e["proc"] or UNKNOWN, here)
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
    """What the table says, in the form of expected(); what an outside machine has below its name is left out."""
    got = collections.Counter()
    for r in rows:
        below = r["source_"] if r["source_"].endswith("本机") or r["source_"] in ("vz-nspawn", "wlan0", "br0") else None
        got[(r["source"], below, plain(r["target"]), r["target_"].split(" · ")[0], r["rule"], r["out"])] += int(r["conns"])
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


def named(rail, name):
    return next((r for r in rail if r["name"] == name), None)


CARD = {"if": "br0", "mac": "02:00:00:00:00:01"}


def main():
    recorded = [json.loads(line) for line in (here / "recorded.jsonl").read_text().splitlines()]
    tables = [("tab", "active"), ("tab", "closed"), ("tab", "dns")]
    whole = [*tables, "tabs", ("tab", "active"), "rail", ("tab", "closed"), "rail"]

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
    for rail, name in ((got[5], "active"), (got[7], "closed")):
        hosts, procs = [r for r in rail[1:] if not r["proc"]], [r for r in rail if r["proc"]]
        check(f"{name}: at the side each host once, their numbers add up to all, and the processes' to this host's",
              len({(r["name"], r["small"]) for r in hosts}) == len(hosts) and sum(r["count"] for r in hosts) == rail[0]["count"] == sum(want[name].values())
              and sum(r["count"] for r in procs) == sum(r["count"] for r in hosts if r["name"] == recorded[0]["host"]), rail)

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
    check("neither the page nor the monitor has the name of one in it", not [p for p in other if len(p) > 3 and re.search(rf"\b{re.escape(p)}\b", source)],
          [p for p in other if len(p) > 3 and re.search(rf"\b{re.escape(p)}\b", source)])

    case("PAGE-03")
    t = Told()
    for n in range(300):
        for flow in range(1 + n % 3):
            id = t.begin("in", proto="udp", src=f"198.51.{n // 200}.{n % 200 + 1}", sport=20000 + flow, dst="192.0.2.1", dport=8443, proc="service", pid=7)
            if n >= 250:
                t.end(id)
    for n in range(2):
        t.begin("in", src="198.51.0.1", sport=30000 + n, dst="192.0.2.1", dport=8443, proc="service", pid=7)
    active, tabs, short, full, closed = show(t.list, ("tab", "active"), "tabs", "rail", ("fold", "net"), ("tab", "closed"))
    live = sum(1 + n % 3 for n in range(250)) + 2
    check("a UDP service with 300 clients: each client is a source, the service its destination",
          len(active) == 251 and {r["target"] for r in active} == {"service"} and len({r["source"] for r in active}) == 250, len(active))
    open_now = {r["source"]: int(r["conns"]) for r in active if r["target_"].startswith("udp")}
    check("with how many it has open, whatever the port", tabs["active"] == live and
          open_now == {f"198.51.{n // 200}.{n % 200 + 1}": 1 + n % 3 for n in range(250)}, tabs)
    check("a client that uses both protocols has a row for each", sorted(r["target_"] for r in active if r["source"] == "198.51.0.1") ==
          ["tcp/8443 · here 本机", "udp/8443 · here 本机"], [r for r in active if r["source"] == "198.51.0.1"])
    check("what came in was not routed: no rule, no outbound", {(r["rule"], r["out"]) for r in active} == {("—", "—")}, active[:2])
    check("the side shows the eight busiest of them until it is asked for all", len(short) == 9 and len(full) == 251 and short[1]["count"] == 3, (len(short), len(full), short[:3]))
    check("the ones that have gone are under closed", len(closed) == 50 and not {r["source"] for r in closed} & {r["source"] for r in active}, len(closed))

    case("PAGE-04")
    t = Told()
    for n in range(3):
        t.begin("in", src=f"198.51.100.{n}", sport=5000, dst="192.0.2.1", dport=443, proc="relay-x", pid=9)
    for n in range(5):
        t.begin("out", dst=f"203.0.113.{n}", name=f"site{n}.example", proc="relay-x", pid=9, out=0, rule="domain(@x) && proto(tcp) -> direct")
    rows, rail, mine, theirs = show(t.list, ("tab", "active"), "rail", ("source", "relay-x", True), ("source", "198.51.100.1"))
    check("a proxy server: it is the destination of its clients", {r["source"] for r in rows if r["target"] == "relay-x"} == {f"198.51.100.{n}" for n in range(3)}, rows)
    check("and the source of what it fetches for them", flows(mine) == {("relay-x", "here 本机", f"site{n}.example", "tcp/443", "domain(@x) && proto(tcp)", "直连"): 1 for n in range(5)}, mine)
    check("neither is counted as the other", named(rail, "relay-x")["count"] == 5 and named(rail, "here")["count"] == 5 and rail[0]["count"] == 8, rail)
    check("a client picked at the side: its rows alone", [(r["source"], r["target"]) for r in theirs] == [("198.51.100.1", "relay-x")], theirs)

    case("PAGE-05")
    t = Told()
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", dport=22)
    t.begin("in", src="198.51.100.1", sport=2, dst="192.0.2.1", dport=80)
    t.begin("out", dst="203.0.113.1")
    t.begin("out", proto="icmp", dst="203.0.113.2", dport=None, proc="ping", pid=3)
    t.begin("out", proto="udp", dst="224.0.0.251", dport=5353, proc="ping", pid=3)
    rows = show(t.list, ("tab", "active"))[0]
    check("a process that is not known, at either end, is called so", {(r["source"], r["target"], r["target_"].split(" ")[0]) for r in rows} >=
          {("198.51.100.1", UNKNOWN, "tcp/22"), ("198.51.100.1", UNKNOWN, "tcp/80"), (UNKNOWN, "203.0.113.1", "tcp/443")}, rows)
    check("a protocol without ports", [r["target_"] for r in rows if r["target"] == "203.0.113.2"] == ["icmp"], rows)
    check("an address that is not of the internet says of what kind it is", any(r["target"] == "224.0.0.251 组播" for r in rows), rows)

    case("PAGE-06")
    t = Told()
    t.begin("in", src="192.168.9.5", sport=1, dst="192.168.9.1", dport=22, proc="shell", pid=4); early = list(t.list)
    t.begin("lan", src="2001:db8::5", sport=1, **CARD); first = [t.list[0], t.list[-1]]
    t.begin("lan", src="192.168.9.5", sport=1, dst="203.0.113.1", **CARD); second = [t.list[0], *t.list[2:]]
    joined = list(t.list)
    t.begin("lan", src="2001:db8::5", sport=2, dst="203.0.113.2", machine="box", **CARD)
    t.begin("lan", src="192.168.9.6", sport=1, **{**CARD, "mac": "02:00:00:00:00:02"})
    t.begin("lan", src="192.168.9.7", sport=1, **{**CARD, "if": "wlan0"})
    names = [[r["name"] for r in show(s, "rail")[0][1:]] for s in (first, second)]
    check("a device that has only been seen over IPv6 goes by that address, then by its IPv4 address", names == [["2001:db8::5"], ["192.168.9.5"]], names)
    before, after = show(early, "rail")[0], show(joined, "rail")[0]
    check("where it connects to this host it is the same device, also when that came first",
          [(r["name"], r["small"], r["count"]) for r in before[1:]] == [("192.168.9.5", "局域网", 1)] and
          [(r["name"], r["small"], r["count"]) for r in after[1:]] == [("192.168.9.5", "br0", 3)], (before, after))
    rail, rows = show(t.list, "rail", ("source", "box"))
    check("then by the name it is registered under; another card or interface is another device",
          [(r["name"], r["small"], r["count"]) for r in rail[1:]] == [("box", "br0", 4), ("192.168.9.6", "br0", 1), ("192.168.9.7", "wlan0", 1)], rail)
    check("picked at the side: all it has open, from it and to this host", len(rows) == 4 and {r["source"] for r in rows} == {"box"} and any(r["target"] == "shell" for r in rows), rows)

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
    t.begin("out", dst="1.1.1.1", dport=53, proto="udp", proc=None, pid=1, relay=True)
    t.begin("out", dst="9.9.9.9", dport=53, proto="udp", proc="resolved", pid=1, resolver=True, out=0)
    t.begin("out", dst="203.0.113.77", proc="tunnel", pid=1, proxy=True, out=0)
    rows, rail, active, inner = show(t.list, ("tab", "dns"), "rail", ("tab", "active"), "internal")
    got = {(r["source"], r["name"], r["type"]): (r["answer"], r["out"], r.get("out_")) for r in rows}
    check("every query stands with who asked, the answer and the outbound it came through", len(rows) == 8 and got == {
        ("fox", "a.example", "A"): ("198.51.100.7", "main", None), ("fox", "kept.example", "A"): ("198.51.100.7, 198.51.100.8", "main", "缓存"),
        ("192.168.9.5", "bad.example", "A"): ("NXDOMAIN", "main", None), ("192.168.9.5", "no.example", "A"): ("REFUSED", "拒绝", None),
        ("192.168.9.5", "odd.example", "A"): ("RCODE23", "main", None), (UNKNOWN, "nobody.example", "AAAA"): ("NODATA", "main", None),
        (UNKNOWN, "nobody.example", "HTTPS"): ("—", "main", None), (UNKNOWN, "nobody.example", "TYPE258"): ("—", "main", None)}, got)
    check("and the side counts queries", [(r["name"], r["count"]) for r in rail] == [("全部来源", 8), ("here", 5), (UNKNOWN, 3), ("fox", 2), ("192.168.9.5", 3)], rail)
    check("what the splitting itself needs is hidden until it is asked for", [r["source"] for r in active] == ["fox"] and
          sorted(r["source"] for r in inner) == ["fox", "resolved", "tunnel", UNKNOWN], (active, inner))

    case("PAGE-16")
    t = Told()
    ask = lambda **over: t.dns("out", "a.example", proc="fox", **over)
    seen = lambda rows: [(r["source"], r["name"], r["type"], r["answer"], r["out"], r["times"], r.get("out_")) for r in rows]
    row = lambda times, cached=None, **over: tuple({"source": "fox", "name": "a.example", "type": "A", "answer": "198.51.100.7", "out": "main",
                                                     "times": str(times), "cached": cached, **over}.values())
    stages = []
    for cached in (False, True, False):
        ask(cached=cached); stages.append(list(t.list))
    got = [seen(show(s, ("tab", "dns"))[0]) for s in stages]
    check("asked, asked again and answered from the cache, asked anew after that: one row that counts, and says cached of the last time alone",
          got == [[row(1)], [row(2, "缓存")], [row(3)]], got)
    t.now += 90000; ask(pid=3)
    check("a day later, by another process of the program: the row is still there and it is the same", seen(show(t.list, ("tab", "dns"))[0]) == [row(4)], "")
    ask(ips=["198.51.100.8"]); ask(ips=["198.51.100.7", "198.51.100.8"]); ask(rcode=2, ips=[]); ask(ips=[]); ask(out=2); ask(qtype=28, ips=["2001:db8::7"])
    t.dns("out", "b.example", proc="fox", pid=2); t.dns("out", "a.example", proc="hen", pid=2)
    t.dns("lan", "a.example", src="192.168.9.5", **CARD); t.dns("lan", "a.example", src="192.168.9.6", **{**CARD, "mac": "02:00:00:00:00:02"})
    t.dns("lan", "a.example", src="2001:db8::5", **CARD)
    rows, tabs, rail, by_times, by_name = show(t.list, ("tab", "dns"), "tabs", "rail", ("sort", "times"), ("sort", "name"))
    want = [row(2, source="192.168.9.5"), row(1, source="192.168.9.6"), row(1, source="hen"), row(1, name="b.example"), row(1, type="AAAA", answer="2001:db8::7"),
            row(1, out="hk"), row(1, answer="NODATA"), row(1, answer="SERVFAIL"), row(1, answer="198.51.100.7, 198.51.100.8"), row(1, answer="198.51.100.8"), row(4)]
    check("another answer, outbound, type, name, program or device is another row; another address of the device is not; the last asked first", seen(rows) == want, seen(rows))
    check("the numbers on the tab and at the side are of queries", tabs["dns"] == 15 and [(r["name"], r["count"]) for r in rail] ==
          [("全部来源", 15), ("here", 12), ("fox", 11), ("hen", 1), ("192.168.9.5", 2), ("192.168.9.6", 1)], (tabs, rail))
    check("sorted by how often, the most first", [r["times"] for r in by_times] == ["4", "2"] + ["1"] * 9, by_times)
    ask()
    rows = seen(show(t.list, ("tab", "dns"))[0])
    check("the answer that it had before: that row again, now the first", rows == [row(5), *want[:-1]], rows)

    case("PAGE-08")
    plain_page = show(recorded, *whole)
    newer = [recorded[0] | {"more": 1}] + [x for e in recorded[1:] for x in ({"t": "later", "id": e.get("id"), "what": [1]}, {**e, "extra": {"a": None}})]
    check("fields and types of a later version are passed over", as_text(show(newer, *whole), {}) == as_text(plain_page, {}), "")
    t = Told(); t.begin("out", proc="x", pid=1)
    got = show([{**HELLO, "v": 2, "outs": None}] + t.list[1:], "text")[0]
    check("another version: the page says that it is old and shows nothing", "程序已经更新，请刷新页面" in got and "203.0.113.9" not in got, got)

    case("PAGE-09")
    t = Told()
    a = t.begin("out", proc="x", pid=1); b = t.begin("in", proc="y", src="198.51.100.1", sport=4, dst="192.0.2.1", pid=2)
    before = list(t.list)
    t.end(b)
    got = show([before, t.list], "tabs", ("tab", "active"), ("tab", "closed"))
    check("the connection to the monitor broke: what it tells again is not counted twice, and what ended meanwhile has ended",
          got[0] == {"active": 1, "closed": 1, "dns": 0} and [r["source"] for r in got[1]] == ["x"] and [r["target"] for r in got[2]] == ["y"], got)
    t = Told(); t.end(77); t.begin("out", proc="x", pid=1)
    got = show(t.list, "tabs")[0]
    check("an end whose beginning is too old to be told: passed over", got == {"active": 1, "closed": 0, "dns": 0}, got)

    case("PAGE-10")
    evil = "<img src=x onerror=ran=1>\"'&"
    t = Told()
    t.begin("out", proc=evil, pid=1, name=evil, rule=evil); t.begin("in", proc=evil, pid=1, src="198.51.100.1", sport=1)
    t.begin("lan", machine=evil, src="192.168.9.5", sport=1, dst_geo={"org": evil, "asn": evil, "cc": evil}, **{**CARD, "if": evil})
    t.dns("out", evil + "2", proc=evil, pid=1)
    rows, picked, rail, names, ran = show([{**t.list[0], "host": evil}] + t.list[1:], ("tab", "active"), ("press", "rule", evil), "rail", ("tab", "dns"), "ran")
    check("names that are HTML are text", {r["source"] for r in rows} == {evil, "198.51.100.1"} and any(r["target"] == evil and r["rule"] == evil for r in rows)
          and any(evil + " · " + evil in r["target_"] for r in rows) and any(r["name"] == evil + "2" for r in names) and ran is False, (rows, names, ran))
    check("and what is pressed is the one that was meant", len(picked) == 1 and picked[0]["rule"] == evil and named(rail, evil), (picked, rail))

    case("PAGE-11")
    t = Told()
    geo = {"org": "Example Net", "asn": "AS64500", "cc": "JP"}
    for n in range(3):
        t.begin("out", dst=f"203.0.113.{n}", proc="many", pid=1, out=0, rule="proc(many) -> direct")
    for n in (10, 9):
        for _ in range(n):
            t.begin("in", src=f"198.51.100.{n}", sport=1, dst="192.0.2.1", proc="served", pid=2, src_geo=geo)
    t.begin("out", dst="203.0.113.50", name="find.example", proc="fox", pid=1)
    t.dns("out", "find.example", proc="fox", pid=1, geo=geo)
    got = show(t.list, ("filter", "find"), "tabs", ("filter", "日本 served"), ("filter", "proc(many"), ("filter", "tcp/443 main"), ("filter", "absent"), "text", ("filter", ""),
               ("press", "out", "main"), "picked", ("drop", "main"), ("press", "rule", "proc(many)"), ("press", "out", "直连"), "picked", ("press", "out", "直连"),
               ("drop", "proc(many)"), ("press", "source", "fox"), "rail",
               ("source", "全部来源"), ("sort", "source"), ("sort", "source"), ("sort", "conns"), ("sort", "target"), ("sort", "time"), ("sort", "time"))
    sources = lambda rows: [r["source"] for r in rows]
    check("a filter finds a name, under every tab", [r["target"] for r in got[0]] == ["find.example"] and got[1] == {"active": 1, "closed": 0, "dns": 1}, got[:2])
    check("a country and a process together", sorted(sources(got[2])) == ["198.51.100.10", "198.51.100.9"], got[2])
    check("a rule; a port and an outbound", sources(got[3]) == ["many"] * 3 and sources(got[4]) == ["fox"], got[3:5])
    check("nothing: it says so", not got[5] and "没有符合的" in got[6] and len(got[7]) == 6, got[6])
    check("an outbound pressed: only what goes there, until it is dropped", sources(got[8]) == ["fox"] and got[9] == ["main"] and len(got[10]) == 6, got[8:11])
    check("a rule and an outbound pressed: both hold", sources(got[11]) == sources(got[12]) == ["many"] * 3 and got[13] == ["直连", "proc(many) -> direct"]
          and len(got[14]) == 3 and len(got[15]) == 6, got[11:16])
    check("a source pressed is the one picked at the side", sources(got[16]) == ["fox"] and [r["name"] for r in got[17] if r["on"]] == ["fox"], got[16:18])
    check("sorted by source, numbers as numbers, and the other way round", sources(got[19]) == ["198.51.100.9", "198.51.100.10", "fox", "many", "many", "many"] and
          sources(got[20]) == ["many", "many", "many", "fox", "198.51.100.10", "198.51.100.9"], (sources(got[19]), sources(got[20])))
    check("by connections, the most first", [r["conns"] for r in got[21]] == ["10", "9", "1", "1", "1", "1"], got[21])
    check("by destination", [r["target"] for r in got[22]] == ["203.0.113.0", "203.0.113.1", "203.0.113.2", "find.example", "served", "served"], got[22])
    check("by time, the newest first, then the oldest", sources(got[23])[0] == "fox" and sources(got[24])[0] == "many" and got[24][0]["target"] == "203.0.113.0", got[23:25])

    case("PAGE-12")
    t = Told()
    for n in range(6500):
        t.end(t.begin("in", src=f"10.{n // 65536}.{n // 256 % 256}.{n % 256}", sport=1, dst="192.0.2.1", proc="served", pid=2))
        t.dns("out", f"n{n}.example", proc="fox", pid=1)
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=2)
    t.list.insert(1, t.list.pop())
    for _ in range(3):
        t.dns("out", "n7.example", proc="fox", pid=1)
    got = show(t.list, "tabs", "forget", "tabs", ("filter", "10.0.0.0"), "tabs", ("filter", "10.0.25.99"), "tabs",
               ("filter", "n1500.example"), "tabs", ("filter", "n1501.example"), "tabs", ("filter", "n7.example"), "tabs")
    check("a page left open keeps the last 5000 that are over, the last 5000 different queries, and what is open",
          got[0] == {"active": 1, "closed": 6500, "dns": 6503} and got[2] == {"active": 1, "closed": 5000, "dns": 5003}, (got[0], got[2]))
    check("the oldest go first", got[4]["closed"] == 0 and got[6]["closed"] == 1, (got[4], got[6]))
    check("of the queries those that were not asked again for the longest", [got[n]["dns"] for n in (8, 10, 12)] == [0, 1, 4], got[7:])

    case("PAGE-13")
    t = Told()
    for _ in range(3):
        id = t.begin("out", proc="fox", pid=1, name="a.example")
    t.end(id)
    t.end(t.begin("out", proc="fox", pid=1, dport=3478, out=254, rule="dport(3478) -> reject"))
    got = show(t.list, ("tab", "active"), ("tab", "closed"), "lang", "text")
    check("what is open is under active; what is over, and what was refused, under closed",
          [(r["target"], r["conns"]) for r in got[0]] == [("a.example", "2")] and sorted((r["target"], r["conns"], r["out"]) for r in got[1]) ==
          [("203.0.113.9", "1", "拒绝"), ("a.example", "1", "main")], got[:2])
    check("the other language", all(w in got[3] for w in ("All sources", "Destination", "Outbound", "reject")) and not re.search(r"[\u4e00-\u9fff]", got[3].replace("中文", "")), got[3])

    case("PAGE-14")
    t = Told(); t.begin("out", proc="x", pid=1)
    quiet = show(t.list, "lost")[0]
    t.add({"t": "lost", "ts": t.now, "n": 3}); t.add({"t": "lost", "ts": t.now, "n": 12})
    told, again = show(t.list, "lost")[0], show([t.list, t.list[:2]], "lost")[0]
    check("events that were lost: how many, no matter when; a monitor that starts anew starts at none", (quiet, told, again) == ("", "有 12 条没有显示", ""), (quiet, told, again))

    case("PAGE-15")
    t = Told()
    t.begin("out", proc="x", pid=1, dst="203.0.113.0", out=0, rule="final -> x")
    t.dns("out", "a-long-name-0.example", proc="x", pid=1, out=0, cached=True, ips=[]); t.now += 59 * 60
    for n, out in enumerate((0, 1, 2, 254)):
        for _ in range(120):
            t.begin("out", proc="x", pid=1, dst=f"203.0.113.{n}", out=out, rule="final -> x")
        for _ in range(12000 if n == 1 else 2):
            t.dns("out", f"a-long-name-{n}.example", proc="x", pid=1, out=out, cached=True)
    for where in ("", "phone"):
        rows, cut, _, cut_dns, _, cut_dns_en, _, cut_en = show(t.list, ("tab", "active"), "cut", ("tab", "dns"), "cut", "lang", "cut", ("tab", "active"), "cut", path=where)
        check(f"{where or 'a wide window'}: the head, the outbounds, the numbers and the times fit, in both languages",
              len(rows) == 4 and (cut, cut_dns, cut_en, cut_dns_en) == ([], [], [], []), (cut, cut_dns, cut_en, cut_dns_en))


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
