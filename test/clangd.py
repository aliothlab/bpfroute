#!/usr/bin/env python3
"""clangd.py: open every source file in clangd and fail on any diagnostic.

Unlike an editor session, clangd --check omits warnings, so this speaks the
Language Server Protocol. The compile commands come from compile_commands.json,
see the Makefile.
"""
import concurrent.futures, json, os, pathlib, subprocess, sys

root = pathlib.Path(__file__).resolve().parent.parent
LEVELS = {1: "error", 2: "warning", 3: "note", 4: "hint"}


class Server:
    """Language Server Protocol client on the standard input and output of
    clangd."""

    def __init__(self):
        self.process = subprocess.Popen(["clangd", "--log=error", "--background-index=false", "-j=1"], cwd=root,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.send("initialize", id=1, processId=None, rootUri=root.as_uri(), capabilities={})
        while self.receive().get("id") != 1:
            pass
        self.send("initialized")

    def send(self, method, id=None, **params):
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params} | ({"id": id} if id else {})).encode()
        self.process.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.process.stdin.flush()

    def receive(self):
        size = None
        while line := self.process.stdout.readline().strip():
            name, _, value = line.partition(b":")
            if name.lower() == b"content-length":
                size = int(value)
        if size is None:
            sys.exit("clangd exited")
        return json.loads(self.process.stdout.read(size))

    def diagnostics(self, path):
        document = {"uri": path.as_uri()}
        self.send("textDocument/didOpen", textDocument=document | {"languageId": "c", "version": 1, "text": path.read_text()})
        while True:
            message = self.receive()
            if message.get("method") == "textDocument/publishDiagnostics" and message["params"]["uri"] == document["uri"]:
                break
        self.send("textDocument/didClose", textDocument=document)
        return message["params"]["diagnostics"]

    def close(self):
        self.send("shutdown", id=2)
        while self.receive().get("id") != 2:
            pass
        self.send("exit")
        self.process.wait()


def check(paths):
    server = Server()
    found = [(path.relative_to(root), d) for path in paths for d in server.diagnostics(path)]
    server.close()
    return found


if not (root / "compile_commands.json").exists():
    sys.exit("no compile_commands.json: run make compile_commands.json")
files = sorted(p for sub in ("src", "test") for p in (root / sub).rglob("*.[ch]") if not p.name.endswith(".skel.h"))
jobs = len(os.sched_getaffinity(0))
with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    found = sorted((d for part in pool.map(check, [files[i::jobs] for i in range(jobs)]) for d in part),
                   key=lambda f: (f[0], f[1]["range"]["start"]["line"]))
for path, d in found:
    print(f"{path}:{d['range']['start']['line'] + 1}:{d['range']['start']['character'] + 1}: "
          f"{LEVELS[d.get('severity', 1)]}: {d['message'].splitlines()[0]} [{d.get('code', '')}]")
print(f"{len(files)} files, {len({path for path, _ in found})} with diagnostics")
sys.exit(bool(found))
