"""The resolvers on the internet.

Logs every query with the resolver, source address and ID. Responses come from
ZONE by suffix.

  ttl2.*        TTL of two seconds
  soa.invalid   NXDOMAIN, with a minimum TTL of two seconds in the SOA record
  silent.*      no response
  forged.*      two forged responses first, with a wrong ID and a wrong question

Tests can change names in the file zone next to the log: {NAME: [TTL, A or
null, AAAA or null]}.
"""
import json, os, selectors, socket, struct, sys, threading, time

ZONE = {
    "shared.example.com": ("151.101.65.140", "2a04:4e42:200::140"),
    "x.reddit.com": ("151.101.129.140", "2a04:4e42:400::140"),
    "reddit.com": ("151.101.65.140", "2a04:4e42:200::140"),
    "baidu.com": ("220.181.38.148", "240e::148"),
    "example.com": ("151.101.1.140", "2a04:4e42::140"),
}
log = open(sys.argv[1], "a", buffering=1)
sel = selectors.DefaultSelector()

def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET
def place(a, port):
    a, _, dev = a.partition("%")
    return (a, port, 0, socket.if_nametoindex(dev)) if dev else (a, port)
def addr(a): return a[0][7:] if a[0].startswith("::ffff:") else a[0]

def own_zone():
    try:
        return json.load(open(os.path.join(os.path.dirname(sys.argv[1]), "zone")))
    except FileNotFoundError:
        return {}

def answer(q, here, peer, proto):
    labels, i = [], 12
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode()); i += q[i] + 1
    name = ".".join(labels).lower()
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    question = q[12:i + 5]
    log.write(json.dumps({"resolver": here, "src": peer, "name": name, "type": qtype, "proto": proto, "id": q[0] << 8 | q[1]}) + "\n")
    rr = b""
    ttl = 2 if name.startswith("ttl2.") else 60
    own = own_zone().get(name)
    if own:
        ttl, a = own[0], own[1 if qtype == 1 else 2] if qtype in (1, 28) else None
        if a:
            data = socket.inet_pton(fam(a), a)
            rr = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(data)) + data
        return q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if rr else 0, 0, 0) + question + rr
    if name.endswith("soa.invalid"):
        soa = b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 300, 22) + b"\0\0" + struct.pack("!IIIII", 1, 1, 1, 1, 2)
        return q[:2] + b"\x81\x83" + struct.pack("!HHHH", 1, 0, 1, 0) + question + soa
    for suffix, (a4, a6) in ZONE.items():
        if name == suffix or name.endswith("." + suffix):
            if qtype == 1:
                rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_pton(socket.AF_INET, a4)
                if name.startswith("big."):
                    # different addresses, because systemd-resolved removes duplicates
                    near = b"".join(rr[:-2] + bytes([rr[-2] + 1, i]) for i in range(120))
                    return q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 120, 0, 0) + question + near
            elif qtype == 28:
                rr = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + socket.inet_pton(socket.AF_INET6, a6)
            elif qtype == 65:
                hints = struct.pack("!HH", 4, 4) + socket.inet_pton(socket.AF_INET, a4) + struct.pack("!HH", 6, 16) + socket.inet_pton(socket.AF_INET6, a6)
                rr = b"\xc0\x0c" + struct.pack("!HHIH", 65, 1, ttl, 3 + len(hints)) + b"\0\1\0" + hints
            break
    else:
        return q[:2] + b"\x81\x83" + struct.pack("!HHHH", 1, 0, 0, 0) + question
    return q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if rr else 0, 0, 0) + question + rr

def tcp(c, here, peer):
    try:
        c.settimeout(10)
        n = struct.unpack("!H", c.recv(2, socket.MSG_WAITALL))[0]
        r = answer(c.recv(n, socket.MSG_WAITALL), here, peer, "tcp")
        c.sendall(struct.pack("!H", len(r)) + r)
    except (OSError, struct.error, IndexError, ValueError):
        pass
    finally:
        c.close()

for a in sys.argv[2:]:
    t = socket.socket(fam(a)); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(place(a, 53)); t.listen(1024); sel.register(t, selectors.EVENT_READ, ("tcp", a))
    u = socket.socket(fam(a), socket.SOCK_DGRAM); u.bind(place(a, 53)); sel.register(u, selectors.EVENT_READ, ("udp", a))

while True:
    for key, _ in sel.select():
        kind, here = key.data
        if kind == "tcp":
            c, peer = key.fileobj.accept()
            threading.Thread(target=tcp, args=(c, here, addr(peer)), daemon=True).start()
        else:
            data, peer = key.fileobj.recvfrom(4096)
            try:
                good = answer(data, here, addr(peer), "udp")
                if data[13:19] == b"silent":
                    continue
                if data[13:19] == b"forged":
                    lie = good.replace(socket.inet_aton("151.101.1.140"), socket.inet_aton("6.6.6.6"))
                    key.fileobj.sendto(bytes([good[0] ^ 1]) + lie[1:], peer)
                    key.fileobj.sendto(lie.replace(b"\x06forged", b"\x06gorged", 1), peer)
                    time.sleep(0.3)
                key.fileobj.sendto(good, peer)
            except (IndexError, ValueError, struct.error):
                pass
