# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent implementation of Shadowsocks 2022, based on SIP022 rather than
on src/ss, so that errors there are not repeated here."""
import base64, ctypes, os, struct, time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_b3 = ctypes.CDLL("libblake3.so.0")
BadTag = InvalidTag


def blake3(data, context=None, n=32):
    h, out = ctypes.create_string_buffer(4096), ctypes.create_string_buffer(n)
    if context:
        _b3.blake3_hasher_init_derive_key(h, context.encode())
    else:
        _b3.blake3_hasher_init(h)
    _b3.blake3_hasher_update(h, data, ctypes.c_size_t(len(data)))
    _b3.blake3_hasher_finalize(h, out, ctypes.c_size_t(n))
    return out.raw


def block(key, data, encrypt=True):
    c = Cipher(algorithms.AES(key), modes.ECB())
    c = c.encryptor() if encrypt else c.decryptor()
    return c.update(data) + c.finalize()


def new_key():
    return os.urandom(32)


def b64(key):
    return base64.b64encode(key).decode()


class Stream:
    def __init__(self, key, salt):
        self.aead = AESGCM(blake3(key + salt, "shadowsocks 2022 session subkey"))
        self.n = 0

    def nonce(self):
        self.n += 1
        return (self.n - 1).to_bytes(12, "little")

    def seal(self, data):
        return self.aead.encrypt(self.nonce(), data, None)

    def open(self, data):
        return self.aead.decrypt(self.nonce(), data, None)

    def chunk(self, data):
        return self.seal(struct.pack(">H", len(data))) + self.seal(data)


def address(host, port):
    import socket
    if isinstance(host, bytes):
        return bytes([3, len(host)]) + host + struct.pack(">H", port)
    kind = 4 if ":" in host else 1
    family = socket.AF_INET6 if kind == 4 else socket.AF_INET
    return bytes([kind]) + socket.inet_pton(family, host) + struct.pack(">H", port)


def parse_address(p):
    import socket
    n = {1: 5, 4: 17}.get(p[0]) or 2 + p[1]
    if p[0] == 3:
        host = p[2:n]
    else:
        host = socket.inet_ntop(socket.AF_INET6 if p[0] == 4 else socket.AF_INET, p[1:n])
    return host, struct.unpack(">H", p[n:n + 2])[0], p[n + 2:]


def request(key, to, payload=b"", pad=None, ts=0, kind=0, salt=None, var=None):
    """ts is an offset from now. Returns the request, the stream state and the
    salt."""
    salt = salt or os.urandom(32)
    s = Stream(key, salt)
    if pad is None:
        pad = 0 if payload else 20
    if var is None:
        var = address(*to) + struct.pack(">H", pad) + bytes(pad) + payload
    fixed = struct.pack(">BQH", kind, int(time.time()) + ts, len(var))
    return salt + s.seal(fixed) + s.seal(var), s, salt


class Response:
    """Decodes a response incrementally."""
    def __init__(self, key, salt):
        self.key, self.salt, self.buf, self.s, self.need, self.data = key, salt, b"", None, None, b""

    def feed(self, data):
        self.buf += data
        if not self.s:
            if len(self.buf) < 32 + 43 + 16:
                return
            self.s = Stream(self.key, self.buf[:32])
            fixed = self.s.open(self.buf[32:91])
            kind, ts = struct.unpack(">BQ", fixed[:9])
            assert kind == 1 and abs(ts - time.time()) <= 30 and fixed[9:41] == self.salt
            self.need, self.buf = struct.unpack(">H", fixed[41:])[0], self.buf[91:]
        while True:
            if self.need is None:
                if len(self.buf) < 18:
                    return
                self.need, self.buf = struct.unpack(">H", self.s.open(self.buf[:18]))[0], self.buf[18:]
            if len(self.buf) < self.need + 16:
                return
            self.data += self.s.open(self.buf[:self.need + 16])
            self.buf, self.need = self.buf[self.need + 16:], None


def answer(key, salt, payload, ts=0, kind=1, to=None):
    """Encode a response of the server. Returns the bytes and the stream state.
    """
    mine = os.urandom(32)
    s = Stream(key, mine)
    fixed = struct.pack(">BQ", kind, int(time.time()) + ts) + (to or salt) + struct.pack(">H", len(payload))
    return mine + s.seal(fixed) + s.seal(payload), s


def parse_request(key, data):
    """Returns address, payload, stream state, remaining data, salt and
    padding."""
    salt, at = data[:32], 32
    s = Stream(key, salt)
    kind, ts, n = struct.unpack(">BQH", s.open(data[at:at + 27]))
    assert kind == 0 and abs(ts - time.time()) <= 30
    at += 27
    host, port, rest = parse_address(s.open(data[at:at + n + 16]))
    pad = struct.unpack(">H", rest[:2])[0]
    return (host, port), rest[2 + pad:], s, data[at + n + 16:], salt, pad


def packet(key, session, n, to, payload, ts=0, kind=0, pad=0, client=None, body=None):
    head = struct.pack(">QQ", session, n)
    aead = AESGCM(blake3(key + head[:8], "shadowsocks 2022 session subkey"))
    if body is None:
        body = struct.pack(">BQ", kind, int(time.time()) + ts)
        if client is not None:
            body += struct.pack(">Q", client)
        body += struct.pack(">H", pad) + bytes(pad) + address(*to) + payload
    return block(key, head) + aead.encrypt(head[4:], body, None)


def parse_packet(key, data, answer=False):
    """Returns session ID, packet ID, session ID of the client or None,
    address, payload."""
    head = block(key, data[:16], False)
    aead = AESGCM(blake3(key + head[:8], "shadowsocks 2022 session subkey"))
    body = aead.decrypt(head[4:], data[16:], None)
    kind, ts = struct.unpack(">BQ", body[:9])
    assert kind == int(answer) and abs(ts - time.time()) <= 30
    body, client = body[9:], None
    if answer:
        client, body = struct.unpack(">Q", body[:8])[0], body[8:]
    pad = struct.unpack(">H", body[:2])[0]
    host, port, payload = parse_address(body[2 + pad:])
    return *struct.unpack(">QQ", head), client, (host, port), payload
