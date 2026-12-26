#!/usr/bin/env python3
"""check.py [-v] [BROWSER]: what the page makes of what it is told.

The page of src/monitor.html, in a real browser, is given events in the form of
doc/monitor.md instead of the monitor's: recorded.jsonl, which the monitor sent
in the network tests, and what the cases here make up. driver.js presses the
buttons and reads the text; it is held against what doc/monitor.md says.
"""
import http.server, json, pathlib, queue, re, shutil, subprocess, sys, tempfile, threading, time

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


def show(streams, *steps):
    """What the driver reads after each of the steps, in a browser that is told these streams one after the other."""
    streams = [streams] if isinstance(streams[0], dict) else streams
    later = time.time() - max(e["ts"] for s in streams for e in s if "ts" in e)
    shifted = [[{**e, "ts": e["ts"] + later} if "ts" in e else e for e in s] for s in streams]
    server = Server(shifted, [s if isinstance(s, list) else [s] for s in steps])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        p = subprocess.Popen([browser, "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--no-proxy-server", "--lang=zh-CN",
                              "--accept-lang=zh-CN", "--window-size=1400,1000", f"--user-data-dir={home}", f"http://127.0.0.1:{server.server_port}/"],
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


def items(outline, group):
    return {i["name"]: i for i in outline["groups"].get(group, {"items": []})["items"]}


def pairs(rows):
    return {(r["name"], r["route"]) for r in rows if not re.fullmatch(r"\d+ 个地址", r["name"])}


def port(e):
    return f"{e['proto']}/{e['dport']}" if e["dport"] else e["proto"]


def expected(stream):
    """The groups that doc/monitor.md describes, worked out a second time: {group: {item: (open, rows)}}."""
    over = {e["id"] for e in stream if e["t"] == "end"}
    cards, out = {}, {"out": {}, "in": {}, "guest": {}}
    for e in stream:
        if e["t"] in ("begin", "dns") and e["dir"] == "guest":
            card = cards.setdefault((e["if"], e["mac"]), {"machine": None, 4: None, 6: None})
            card["machine"] = e["machine"] or card["machine"]
            v = 6 if ":" in e["src"] else 4
            card[v] = card[v] or e["src"]
    def item(e):
        if e["dir"] == "guest":
            card = cards[e["if"], e["mac"]]
            return card["machine"] or card[4] or card[6]
        return e["proc"] or ("未知进程 " + port(e) if e["dir"] == "in" else "未知进程")
    names = {}
    for e in stream:
        if e["t"] != "begin":
            continue
        names.setdefault((e["dir"], item(e)), set()).add(e["name"])
        inner = e["proxy"] or e["relay"] or e["resolver"]
        where = e["src"] if e["dir"] == "in" else e["name"] or e["dst"]
        row = out[e["dir"]].setdefault(item(e), {}).setdefault((where, e["out"]), [True, 0])
        row[0] &= inner; row[1] += e["id"] not in over
    result = {}
    for group, those in out.items():
        for name, rows in those.items():
            rows = {k: n for k, (inner, n) in rows.items() if not inner}
            if rows:
                result.setdefault(group, {})[name] = (sum(rows.values()), {(w, "" if o is None else label(stream, o)) for w, o in rows})
    for e in stream:
        if e["t"] == "dns" and (e["dir"] == "guest" or e["proc"]) and e["name"] not in names.get((e["dir"], item(e)), ()):
            n, rows = result.setdefault(e["dir"], {}).get(item(e), (0, set()))
            result[e["dir"]][item(e)] = (n, rows | {(e["name"], "")})
    return result


def label(stream, out):
    name = stream[0]["outs"][str(out)]["name"]
    return NAMES.get(name, name)


def agrees(what, outline, want):
    got = {g: {i["name"]: (int(i["count"] or 0), pairs(i["rows"])) for i in v["items"]} for g, v in outline["groups"].items()}
    for g in ("out", "in", "guest"):
        a, b = got.get(g, {}), want.get(g, {})
        check(f"{what}: {g}: {len(b)} items, their connections and their rows", a == b,
              {k: (a.get(k), b.get(k)) for k in a.keys() | b.keys() if a.get(k) != b.get(k)})


def main():
    recorded = [json.loads(line) for line in (here / "recorded.jsonl").read_text().splitlines()]

    case("PAGE-01")
    book = events.Book()
    for e in recorded:
        book.add(e)
    check("what was recorded is in the form of doc/monitor.md", not book.wrong, book.wrong[:5])
    kinds = {(e["dir"], e["proto"]) for e in recorded if e["t"] == "begin"}
    check("and has everything in it: each direction over TCP and UDP, queries, what is open and what was refused",
          kinds >= {(d, p) for d in ("out", "in", "guest") for p in ("tcp", "udp")} and any(e["t"] == "dns" for e in recorded), kinds)
    got = show(recorded, "history", "outline")[1]
    agrees("recorded", got, expected(recorded))
    check("three groups in their order, no other", [g["label"] for g in got["groups"].values()] ==
          [f"{n} {len(got['groups'][k]['items'])}" for k, n in (("out", "本机发起"), ("in", "连进本机"), ("guest", "来宾"))], got["groups"].keys())

    case("PAGE-02")
    other = {p: f"{chr(ord('a') + n)}-{p[::-1]}" for n, p in enumerate(sorted({e["proc"] for e in recorded if e.get("proc")}))}
    renamed = show([{**e, "proc": other[e["proc"]]} if e.get("proc") else e for e in recorded], "history", "outline")[1]
    def as_text(outline, names):
        for g in outline["groups"].values():
            g["items"] = sorted(({k: names.get(v, v) if k in ("name", "title") else v for k, v in i.items()} for i in g["items"]), key=lambda i: i["name"])
        text = json.dumps(outline, ensure_ascii=False)
        for a, b in sorted(names.items(), key=lambda x: -len(x[0])):
            text = text.replace(a, b)
        return re.sub(r"\d+ 秒前|刚刚|\d+ 分钟前", "AGO", text)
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
    got = show(t.list, "outline")[0]
    service = items(got, "in").get("service")
    clients = {r["name"]: r for r in service["rows"]}
    check("a UDP service with 300 clients is one item", list(items(got, "in")) == ["service"] and not got["groups"].keys() - {"in"}, items(got, "in").keys())
    live = sum(1 + n % 3 for n in range(250)) + 2
    check("with the number of its open flows", service["count"] == str(live), (service["count"], live))
    check("opened, it has every client once, whatever the port", len(service["rows"]) == len(clients) == 300 and "300 个客户端" in service["sub"], (len(service["rows"]), service["sub"]))
    check("and how much each has open", all(clients[f"198.51.{n // 200}.{n % 200 + 1}"]["state"] == f"{1 + n % 3 + 2 * (n == 0)} 个连接" for n in range(250)),
          list(clients.values())[:3])
    check("the ones that have gone say when", all(not clients[f"198.51.1.{n - 199}"]["live"] for n in range(250, 300)), [clients[f"198.51.1.{n - 199}"] for n in range(250, 253)])
    check("over which protocol: both, for the client that uses both", re.search(r"udp/8443.*tcp/8443", clients["198.51.0.1"]["meta"]) and "tcp" not in clients["198.51.0.2"]["meta"],
          (clients["198.51.0.1"], clients["198.51.0.2"]))

    case("PAGE-04")
    t = Told()
    for n in range(3):
        t.begin("in", src=f"198.51.100.{n}", sport=5000, dst="192.0.2.1", dport=443, proc="relay-x", pid=9)
    for n in range(5):
        t.begin("out", dst=f"203.0.113.{n}", name=f"site{n}.example", proc="relay-x", pid=9, out=0)
    got = show(t.list, "outline")[0]
    inside, outside = items(got, "in").get("relay-x"), items(got, "out").get("relay-x")
    check("a proxy server: its clients under what comes in", inside and pairs(inside["rows"]) == {(f"198.51.100.{n}", "") for n in range(3)} and inside["count"] == "3", inside)
    check("what it fetches under what starts here", outside and pairs(outside["rows"]) == {(f"site{n}.example", "直连") for n in range(5)} and outside["count"] == "5", outside)
    check("the numbers on the outbounds are those of what goes out", got["chips"] == ["直连 5"], got["chips"])
    check("in the list of everything a client stands with its service", len([r for r in got["all"] if r["route"] == "连进本机" and "relay-x" in r["meta"]]) == 3, got["all"])

    case("PAGE-05")
    t = Told()
    t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", dport=22)
    t.begin("in", src="198.51.100.1", sport=2, dst="192.0.2.1", dport=80)
    t.begin("out", dst="203.0.113.1")
    t.begin("out", proto="icmp", dst="203.0.113.2", dport=None, proc="ping", pid=3)
    got = show(t.list, "outline")[0]
    check("services whose process is not known: by protocol and port", list(items(got, "in")) == ["未知进程 tcp/22", "未知进程 tcp/80"], items(got, "in").keys())
    check("a connection whose process is not known, after the ones that are", list(items(got, "out")) == ["ping", "未知进程"], items(got, "out").keys())
    check("a protocol without ports", "icmp" in items(got, "out")["ping"]["rows"][0]["meta"], items(got, "out"))

    case("PAGE-06")
    t = Told()
    card = {"if": "br0", "mac": "02:00:00:00:00:01"}
    t.begin("guest", src="2001:db8::5", sport=1, **card)
    first = list(t.list)
    t.begin("guest", src="192.168.9.5", sport=1, dst="203.0.113.1", **card)
    second = list(t.list)
    t.begin("guest", src="2001:db8::5", sport=2, dst="203.0.113.2", machine="box", **card)
    t.begin("guest", src="192.168.9.6", sport=1, **{**card, "mac": "02:00:00:00:00:02"})
    t.begin("guest", src="192.168.9.5", sport=1, **{**card, "if": "wlan0"})
    names = [list(items(show(s, "outline")[0], "guest")) for s in (first, second)]
    got = show(t.list, "outline")[0]
    check("a device that has only been seen over IPv6 goes by that address, then by its IPv4 address", names == [["2001:db8::5"], ["192.168.9.5"]], names)
    check("then by the name it is registered under; another card or interface is another device",
          sorted(items(got, "guest")) == ["192.168.9.5", "192.168.9.6", "box"] and len(items(got, "guest")["box"]["rows"]) == 3, items(got, "guest"))
    check("with its interface, and its addresses when opened", items(got, "guest")["box"]["small"] == "br0" and "192.168.9.5" in items(got, "guest")["box"]["sub"] and "2001:db8::5" in items(got, "guest")["box"]["sub"], items(got, "guest")["box"])

    case("PAGE-07")
    t = Told()
    t.dns("out", "a.example", proc="fox", pid=2); t.begin("out", dst="198.51.100.7", name="a.example", proc="fox", pid=2)
    t.dns("out", "only.example", proc="fox", pid=2, cached=True)
    t.dns("guest", "bad.example", src="192.168.9.5", rcode=3, ips=[], **card)
    t.dns("guest", "no.example", src="192.168.9.5", rcode=5, ips=[], out=254, **card)
    t.dns("out", "nobody.example")
    t.begin("out", dst="1.1.1.1", dport=53, proto="udp", proc="this", pid=1, relay=True)
    t.begin("out", dst="9.9.9.9", dport=53, proto="udp", proc="resolved", pid=1, resolver=True, out=0)
    t.begin("out", dst="203.0.113.77", proc="tunnel", pid=1, proxy=True, out=0)
    got, _, inner = show(t.list, "outline", "internal", "outline")
    fox = {r["name"]: r for r in items(got, "out")["fox"]["rows"]}
    guest = {r["name"]: r for r in items(got, "guest")["192.168.9.5"]["rows"]}
    check("queries stand with who asked, in no group of their own", list(got["groups"]) == ["out", "guest"] and list(items(got, "out")) == ["fox"], got["groups"].keys())
    check("the name with the connection it was asked for: which outbound answered", "DNS main" in fox["a.example"]["meta"] and fox["a.example"]["state"] == "1 个连接", fox)
    check("a name that was only asked for", fox["only.example"]["state"] == "仅 DNS 查询" and "缓存" in fox["only.example"]["meta"], fox)
    check("a name that failed, a name that was refused", "DNS 解析失败" in guest["bad.example"]["meta"] and "拒绝" in guest["no.example"]["meta"], guest)
    check("what the splitting itself needs is hidden until it is asked for", sorted(items(inner, "out")) == ["fox", "resolved", "this", "tunnel"], items(inner, "out").keys())

    case("PAGE-08")
    plain = show(recorded, "history", "outline")[1]
    newer = [recorded[0] | {"more": 1}] + [x for e in recorded[1:] for x in ({"t": "later", "id": e.get("id"), "what": [1]}, {**e, "extra": {"a": None}})]
    got = show(newer, "history", "outline")[1]
    check("fields and types of a later version are passed over", as_text(got, {}) == as_text(plain, {}), "")
    t = Told(); t.begin("out", proc="x", pid=1)
    got = show([{**HELLO, "v": 2, "outs": None}] + t.list[1:], "text")[0]
    check("another version: the page says that it is old and shows nothing", got == "程序已经更新，请刷新页面", got)

    case("PAGE-09")
    t = Told()
    a = t.begin("out", proc="x", pid=1); b = t.begin("in", proc="y", src="198.51.100.1", sport=4, dst="192.0.2.1", pid=2)
    before = list(t.list)
    t.end(b)
    got = show([before, t.list], "outline")[0]
    check("the connection to the monitor broke: what it tells again is not counted twice", items(got, "out")["x"]["count"] == "1", got["groups"])
    check("and what ended meanwhile has ended", items(got, "in")["y"]["count"] == "" and not items(got, "in")["y"]["rows"][0]["live"], items(got, "in"))
    t = Told(); t.end(77); t.begin("out", proc="x", pid=1)
    got = show(t.list, "outline")[0]
    check("an end whose beginning is too old to be told: passed over", items(got, "out")["x"]["count"] == "1", got["groups"])

    case("PAGE-10")
    evil = "<img src=x onerror=ran=1>\"'&"
    t = Told()
    t.begin("out", proc=evil, pid=1, name=evil, rule=evil); t.begin("in", proc=evil, pid=1, src="198.51.100.1", sport=1)
    t.begin("guest", machine=evil, src="192.168.9.5", sport=1, dst_geo={"org": evil, "asn": evil, "cc": evil}, **{**card, "if": evil})
    t.dns("out", evil + "2", proc=evil, pid=1)
    got, ran = show(t.list, "outline", "ran")
    check("names that are HTML are text", all(list(items(got, g)) == [evil] for g in ("out", "in", "guest")) and ran is False, (got["groups"], ran))
    check("in the rows and the rule as well", (evil, "main") in pairs(items(got, "out")[evil]["rows"]) and any(r["rule"] == evil for r in items(got, "out")[evil]["rows"]), items(got, "out"))

    case("PAGE-11")
    t = Told()
    geo = {"org": "Example Net", "asn": "AS64500", "cc": "JP"}
    for n in range(6):
        t.begin("out", dst=f"203.0.113.{n}", proc="many", pid=1, out=0)
        t.begin("in", src=f"198.51.100.{n}", sport=1, dst="192.0.2.1", proc="served", pid=2, src_geo=geo)
    t.begin("out", dst="203.0.113.50", name="find.example", proc="fox", pid=1)
    got = show(t.list, "all", "open", ["filter", "find"], ["filter", "日本"], ["filter", ""], ["chip", "main"], "outline")
    check("four or more addresses of one item are one row in the list of everything", sorted(r["name"] for r in got[0]) == ["6 个地址", "6 个地址", "find.example"], got[0])
    check("that opens", sum(r["child"] for r in got[1]) == 12, got[1])
    check("a filter finds a name", [r["name"] for r in got[2]] == ["find.example"], got[2])
    check("and the country of a client", [r["name"] for r in got[3]][:1] == ["6 个地址"] and all("served" in r["meta"] for r in got[3]), got[3])
    check("an outbound picked: only what goes there", {g: list(items(got[6], g)) for g in got[6]["groups"]} == {"out": ["fox"]}, got[6]["groups"])

    case("PAGE-12")
    t = Told()
    for n in range(6500):
        t.end(t.begin("in", src=f"10.{n // 65536}.{n // 256 % 256}.{n % 256}", sport=1, dst="192.0.2.1", proc="served", pid=2))
    kept = t.begin("in", src="198.51.100.1", sport=1, dst="192.0.2.1", proc="served", pid=2)
    t.list.insert(1, t.list.pop())
    got = show(t.list, "history", "forget", ["filter", "198.51.100.1"], ["filter", "10.0.0.0"], ["filter", "10.0.25.99"])
    check("a page left open keeps the last 5000 that are over, and what is open", got[1] == 5001 and len(got[2]) == 1 and got[2][0]["live"], (got[1], got[2]))
    check("the oldest go first", not got[3] and len(got[4]) == 1, (got[3], got[4]))

    case("PAGE-13")
    t = Told(); old = t.begin("out", proc="old", pid=1); t.end(old)
    t.now += 90
    t.end(t.begin("out", proc="new", pid=1)); t.begin("in", proc="open", pid=1, src="198.51.100.1", sport=1)
    got = show(t.list, "outline", "history", "outline", "lang", "text")
    check("what is over goes after a minute, and is in the history", list(items(got[0], "out")) == ["new"] and list(items(got[2], "out")) == ["new", "old"], got)
    check("the other language", "All sources" in got[4] and "connection" in got[4], got[4])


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
