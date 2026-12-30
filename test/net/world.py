"""Hosts on the internet: responds on all given addresses and logs what it
receives.

  TCP 80, 443, 853, 3478  one line, then close
  TCP 7                   one line for each line received
  TCP 9                   reads until EOF, responds with byte count and SHA-256
  UDP 80, 443, 3478, 7    one datagram for each datagram, sent from another of
                          these addresses and ports for "from ADDRESS PORT"
"""
import hashlib, json, selectors, socket, sys, threading

log = open(sys.argv[1], "a", buffering=1)
sel = selectors.DefaultSelector()

def fam(a): return socket.AF_INET6 if ":" in a else socket.AF_INET
def place(a, port):
    a, _, dev = a.partition("%")
    return (a, port, 0, socket.if_nametoindex(dev)) if dev else (a, port)
def addr(a): return a[0][7:] if a[0].startswith("::ffff:") else a[0]

def serve(c, peer, here, port):
    """No timeout: a test may leave a connection that this host dropped
    silently, and closing it minutes later would disturb another test."""
    try:
        if port == 7:
            f = c.makefile("rwb", buffering=0)
            f.write(f"src={peer} dst={here}:{port}\n".encode())
            for n, _ in enumerate(f, 1):
                f.write(f"src={peer} n={n}\n".encode())
        else:
            h, total = hashlib.sha256(), 0
            while data := c.recv(65536):
                h.update(data); total += len(data)
            c.sendall(f"src={peer} dst={here}:{port} len={total} sha={h.hexdigest()}".encode())
    except OSError:
        pass
    finally:
        c.close()

udp = {}
for a in sys.argv[2:]:
    for p in (80, 443, 853, 3478, 7, 9):
        t = socket.socket(fam(a)); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        t.bind(place(a, p)); t.listen(1024); sel.register(t, selectors.EVENT_READ, ("tcp", a, p))
    for p in (80, 443, 3478, 7, 34684):
        u = socket.socket(fam(a), socket.SOCK_DGRAM); u.bind(place(a, p)); udp[a, p] = u; sel.register(u, selectors.EVENT_READ, ("udp", a, p))

while True:
    for key, _ in sel.select():
        kind, here, port = key.data
        s = key.fileobj
        if kind == "tcp":
            c, peer = s.accept()
            log.write(json.dumps({"proto": "tcp", "src": addr(peer), "dst": f"{here}:{port}"}) + "\n")
            if port in (7, 9):
                threading.Thread(target=serve, args=(c, addr(peer), here, port), daemon=True).start()
            else:
                c.sendall(f"src={addr(peer)} dst={here}:{port}".encode()); c.close()
        else:
            data, peer = s.recvfrom(65536)
            log.write(json.dumps({"proto": "udp", "src": addr(peer), "dst": f"{here}:{port}", "len": len(data)}) + "\n")
            if data.startswith(b"from "):
                here, port = data.decode().split()[1:]; port = int(port); s = udp[here, port]
            try:
                s.sendto(f"src={addr(peer)} dst={here}:{port} len={len(data)}".encode(), peer)
            except OSError:
                pass
