"""Create, connect and use sockets only through io_uring, without the
corresponding system calls."""
import ctypes, errno, mmap, os, signal, socket, struct, sys

ENTER, SETUP = 426, 425
SENDMSG, CONNECT, SEND, RECV, SOCKET, SEND_ZC = 9, 16, 26, 27, 45, 47
ASYNC = 1 << 4                  # IOSQE_ASYNC
MORE, NOTIF = 1 << 1, 1 << 3    # IORING_CQE_F_
MODES = {"inline": (0, 0), "worker": (0, ASYNC), "sqpoll": (1 << 1, 0)}
libc = ctypes.CDLL(None, use_errno=True)


def late(*_): raise TimeoutError(errno.ETIMEDOUT, "no answer")


def sockaddr(dst, port):
    if ":" in dst:
        return struct.pack("=H", socket.AF_INET6) + struct.pack("!HI16sI", port, 0, socket.inet_pton(socket.AF_INET6, dst), 0)
    return struct.pack("=H", socket.AF_INET) + struct.pack("!H4s8x", port, socket.inet_aton(dst))


class Ring:
    """Submits one request at a time, executed by the caller, by a worker
    (IOSQE_ASYNC) or by the SQPOLL thread."""

    def __init__(self, mode):
        flags, self.each = MODES[mode]
        signal.signal(signal.SIGALRM, late); signal.alarm(6)
        p = ctypes.create_string_buffer(struct.pack("=5I", 0, 0, flags, 0, 1000), 120)
        self.fd = libc.syscall(SETUP, 8, p)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "io_uring_setup")
        f = struct.unpack("=10I 8IQ 8IQ", p.raw)
        self.poll, self.sq, self.cq = bool(flags), f[10:18], f[19:27]
        size = max(self.sq[6] + f[0] * 4, self.cq[5] + f[1] * 16)
        self.ring = mmap.mmap(self.fd, size, flags=mmap.MAP_SHARED | mmap.MAP_POPULATE)
        self.sqes = mmap.mmap(self.fd, f[0] * 64, flags=mmap.MAP_SHARED | mmap.MAP_POPULATE, offset=0x10000000)

    def word(self, offset):
        """A word shared with the kernel. Accessed in one piece, as
        struct.pack_into() writes zeros first."""
        return ctypes.c_uint32.from_buffer(self.ring, offset)

    def at(self, offset): return self.word(offset).value

    def result(self):
        """Wait for the next completion."""
        head = self.at(self.cq[0])
        while head == self.at(self.cq[1]):
            if libc.syscall(ENTER, self.fd, 0, 1, 1, None, 0) < 0:
                raise OSError(ctypes.get_errno(), "io_uring_enter")
        _, res, flags = struct.unpack_from("=QiI", self.ring, self.cq[5] + (head & self.at(self.cq[2])) * 16)
        self.word(self.cq[0]).value = head + 1
        return res, flags

    def do(self, op, fd, addr=None, length=0, off=0, tail=0):
        """Submit a request and return its result, raise an exception on error.
        Keeps a reference to `addr` meanwhile."""
        where = ctypes.addressof(addr) if addr is not None else 0
        at = self.at(self.sq[1]); i = at & self.at(self.sq[2])
        struct.pack_into("=BBHiQQIIQHHIQQ", self.sqes, i * 64, op, self.each, 0, fd, off, where, length, 0, 1, 0, 0, tail, 0, 0)
        self.word(self.sq[6] + i * 4).value = i
        self.word(self.sq[1]).value = at + 1
        if libc.syscall(ENTER, self.fd, 1, 0, 2 if self.poll else 0, None, 0) < 0:
            raise OSError(ctypes.get_errno(), "io_uring_enter")
        res, flags = self.result()
        while op == SEND_ZC and flags & MORE:
            _, flags = self.result()
        if res < 0:
            raise OSError(-res, os.strerror(-res))
        return res

    def socket(self, family, kind):
        s = socket.socket(fileno=self.do(SOCKET, family, off=kind)); s.settimeout(None)
        return s

    def connect(self, s, dst, port):
        to = sockaddr(dst, port); self.do(CONNECT, s.fileno(), ctypes.create_string_buffer(to, len(to)), off=len(to))

    def send(self, s, data): return self.do(SEND, s.fileno(), ctypes.create_string_buffer(data, len(data)), len(data))

    def send_to(self, s, data, dst, port, op):
        """Send a datagram to an address with SENDMSG, SEND or SEND_ZC."""
        to = sockaddr(dst, port); name = ctypes.create_string_buffer(to, len(to)); body = ctypes.create_string_buffer(data, len(data))
        if op == SENDMSG:
            vec = ctypes.create_string_buffer(struct.pack("=QQ", ctypes.addressof(body), len(data)), 16)
            msg = ctypes.create_string_buffer(struct.pack("=QI4xQQQQi4x", ctypes.addressof(name), len(to), ctypes.addressof(vec), 1, 0, 0, 0), 56)
            return self.do(SENDMSG, s.fileno(), msg, 1)
        return self.do(op, s.fileno(), body, len(data), off=ctypes.addressof(name), tail=len(to))

    def receive(self, s, n=1500):
        got = ctypes.create_string_buffer(n); r = self.do(RECV, s.fileno(), got, n)
        return got.raw[:r]


def said(e): return f"ERR {errno.errorcode.get(e.errno, e)}"


def family(dst): return socket.AF_INET6 if ":" in dst else socket.AF_INET


def tcp(mode, dst, port):
    try:
        r = Ring(mode); s = r.socket(family(dst), socket.SOCK_STREAM); r.connect(s, dst, port)
        return r.receive(s).decode()
    except OSError as e:
        return said(e)


def udp(mode, dst, port):
    """Use a connected UDP socket."""
    try:
        r = Ring(mode); s = r.socket(family(dst), socket.SOCK_DGRAM); r.connect(s, dst, port); r.send(s, b"q")
        return r.receive(s).decode()
    except OSError as e:
        return said(e)


def udp_to(mode, dst, port, op, data=b"q"):
    """Use an unconnected UDP socket. Returns the response and its source."""
    try:
        r = Ring(mode); s = r.socket(family(dst), socket.SOCK_DGRAM); r.send_to(s, data, dst, port, op)
        s.settimeout(6); got, peer = s.recvfrom(1500)
        return f"from={peer[0]} " + (got.decode() if data == b"q" else f"{len(got)} bytes")
    except OSError as e:
        return said(e) if e.errno else "ERR timeout"


if __name__ == "__main__":
    print(tcp(sys.argv[1], sys.argv[2], int(sys.argv[3])))
