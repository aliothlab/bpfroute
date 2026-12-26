"""phone.py SOCKS_PORT PORT,ADDRESS,PORT...: what an app on the phone does. Each local port leads to one destination, by TCP
and UDP, through the SOCKS5 port of the shadowsocks client (RFC 1928).
"""
import socket, struct, sys, threading


def packed(host, port):
    try:
        return b"\1" + socket.inet_pton(socket.AF_INET, host) + struct.pack("!H", port)
    except OSError:
        pass
    try:
        return b"\4" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
    except OSError:
        return b"\3" + bytes([len(host)]) + host.encode() + struct.pack("!H", port)


def exactly(s, n):
    data = s.recv(n, socket.MSG_WAITALL)
    if len(data) != n:
        raise OSError("closed")
    return data


def ask(socks, command, address):
    """a connection to the client after its answer, and the port it answers with"""
    s = socket.create_connection(("127.0.0.1", socks))
    s.sendall(b"\5\1\0"); exactly(s, 2)
    s.sendall(b"\5" + bytes([command]) + b"\0" + address)
    code, _, kind = exactly(s, 4)[1:]
    bound = exactly(s, {1: 6, 4: 18}[kind])
    if code:
        raise OSError(f"refused: {code}")
    return s, struct.unpack("!H", bound[-2:])[0]


def pipe(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
        b.shutdown(socket.SHUT_WR)
    except OSError:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def connection(client, socks, address):
    try:
        s, _ = ask(socks, 1, address)
    except OSError:
        client.close(); return
    back = threading.Thread(target=pipe, args=(s, client)); back.start()
    pipe(client, s); back.join(); client.close(); s.close()


def tcp(listener, socks, address):
    while True:
        threading.Thread(target=connection, args=(listener.accept()[0], socks, address), daemon=True).start()


def answers(s, listener, client, header):
    while True:
        listener.sendto(s.recv(65536)[header:], client)


def udp(listener, socks, address):
    known = {}
    while True:
        data, client = listener.recvfrom(65536)
        if client not in known:
            held, port = ask(socks, 3, packed("0.0.0.0", 0))
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("127.0.0.1", port))
            known[client] = (s, held)
            threading.Thread(target=answers, args=(s, listener, client, 3 + (19 if address[0] == 4 else 7)), daemon=True).start()
        known[client][0].send(b"\0\0\0" + address + data)


if __name__ == "__main__":
    for spec in sys.argv[2:]:
        port, host, to = spec.split(",")
        for kind, serve in ((socket.SOCK_STREAM, tcp), (socket.SOCK_DGRAM, udp)):
            listener = socket.socket(socket.AF_INET, kind); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", int(port)))
            if kind == socket.SOCK_STREAM:
                listener.listen(64)
            threading.Thread(target=serve, args=(listener, int(sys.argv[1]), packed(host, int(to))), daemon=True).start()
    threading.Event().wait()
