"""The event format of GET /events as documented in doc/monitor.md."""
import pathlib, re

NULL = type(None)
GEO = {"org": (str, NULL), "asn": (str, NULL), "cc": (str, NULL)}
WHO = {"src": (str, NULL), "proc": (str, NULL), "pid": (int, NULL), "unit": (str, NULL), "if": (str, NULL), "if_lan": (bool, NULL), "mac": (str, NULL), "device": (str, NULL), "inbound": (str, NULL), "machine": (str, NULL)}
FIELDS = {
    "hello": {"v": (int,), "version": (str,), "host": (str,), "outs": (dict,)},
    "begin": {"id": (int,), "ts": (float, int), "dir": ("out", "in", "lan"), "proto": (str,), "sport": (int, NULL), "dst": (str, NULL),
              "dport": (int, NULL), **WHO, "out": (int, NULL), "rule": (str, NULL), "name": (str, NULL), "proxy": (bool,), "relay": (bool,),
              "resolver": (bool,), "src_geo": GEO, "dst_geo": GEO},
    "end": {"id": (int,), "ts": (float, int)},
    "dns": {"ts": (float, int), "dir": ("out", "lan"), **WHO, "name": (str,), "qtype": (int,), "rcode": (int,), "ips": (list,),
            "geo": GEO, "out": (int,), "cached": (bool,)},
    "lost": {"ts": (float, int), "n": (int,)},
}


def documented():
    """Return the documented fields of each event type."""
    text = (pathlib.Path(__file__).resolve().parent.parent / "doc/monitor.md").read_text()
    out = {}
    for part in re.split(r"^### `", text, flags=re.M)[1:]:
        kind, rest = part.split("`", 1)
        rest = rest.split("\n## ")[0]
        rows = re.findall(r"^\| ((?:`\w+` ?)+)\|", rest, re.M)
        out[kind] = set(re.findall(r"`(\w+)`", " ".join(rows) if rows else rest.strip().split("。")[0]))
    return out


def wrong(e):
    """Return the problems found in an event."""
    want = FIELDS.get(e.get("t"))
    if not want:
        return [f"type {e.get('t')}"]
    out = [f"{k}: missing" for k in want if k not in e] + [f"{k}: not documented" for k in e if k != "t" and k not in want]
    for k, types in want.items():
        v = e.get(k)
        if types is GEO:
            ok = v is None or (set(v) == set(GEO) and all(type(v[g]) in GEO[g] for g in GEO))
        elif isinstance(types[0], str):
            ok = v in types
        else:
            ok = type(v) in types
        if k in e and not ok:
            out.append(f"{k}: {v!r}")
    if not out and "if" in e and (e["if"] is None) != (e["if_lan"] is None):
        out.append("if_lan is present exactly for events with an interface")
    if e["t"] == "begin" and not out:
        d = e["dir"]
        if (d == "lan") != (e["device"] is not None) or (d == "lan" and (e["if"] is None) == (e["inbound"] is None)):
            out.append("LAN devices have an ID, and an interface or inbound; other sources do not")
        if (d == "out" and e["if"]) or (d != "lan" and (e["inbound"] or e["mac"])) or (d == "lan" and e["if_lan"] is False):
            out.append("outgoing connections have no source interface, connections from LAN devices do")
        if (d == "lan" and e["if"] and e["mac"] is None) or (e["mac"] and e["mac"] != e["device"]) or (e["machine"] and not e["if_lan"]):
            out.append("a device on an interface is identified by its MAC address; only LAN devices have a machine name")
        if d == "lan" and (e["proc"] or e["pid"] or e["unit"]):
            out.append("LAN devices have no process on this host")
        if (d == "in") != (e["out"] is None) or (d == "in" and e["rule"]):
            out.append("incoming connections have no outbound or rule")
    return out


class Book:
    """Track open connections, to detect duplicate begin and end events."""
    def __init__(self):
        self.open, self.begun, self.ended, self.wrong = {}, set(), set(), []

    def add(self, e):
        self.wrong += [f"{e.get('t')}: {w}" for w in wrong(e)]
        if e["t"] == "hello":
            self.open, self.begun, self.ended = {}, set(), set()
        elif e["t"] in ("begin", "end"):
            before = self.begun if e["t"] == "begin" else self.ended
            if e["id"] in before:
                self.wrong.append(f"{e['id']}: a second {e['t']}")
            before.add(e["id"])
            if e["t"] == "begin":
                self.open[e["id"]] = e
            else:
                self.open.pop(e["id"], None)
