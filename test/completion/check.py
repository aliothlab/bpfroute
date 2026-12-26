#!/usr/bin/env python3
"""check.py [SHELL...]: what the Tab key makes of a bpfroute command line.

`make install` puts the files into an empty directory, each shell is told that
its data is there, and keys are typed into it on a terminal. The bpfroute that
it runs notes its arguments, so what is judged is what would have been run.
"""
import fcntl, multiprocessing, os, pathlib, pty, re, select, shutil, signal, struct, subprocess, sys, tempfile, termios, time

root = pathlib.Path(__file__).resolve().parent.parent.parent
FILES = {"bash": "usr/share/bash-completion/completions/bpfroute", "zsh": "usr/share/zsh/site-functions/_bpfroute",
         "fish": "usr/share/fish/vendor_completions.d/bpfroute.fish"}
CONFIG = "two words.conf"
HOST = "some.example"
usage = re.search(r'#define USAGE(.*?)\n\n', (root / "src/main.c").read_text(), re.S)[1]
COMMANDS = re.findall(r"[\[|] ?([a-z]+)", "".join(re.findall(r'"(.*?)"', usage)))


class Shell:
    def __init__(self, name, top, data):
        self.top, self.ran = top, top / "ran"
        (top / "home/.ssh").mkdir(parents=True)
        (top / "home/.ssh/known_hosts").write_text(f"{HOST} ssh-ed25519 AAAA\n")
        (top / "home/hosts").write_text(f"192.0.2.1 {HOST}\n")
        (top / "home/.zshrc").write_text(f"fpath=({data}/zsh/site-functions $fpath)\nautoload -Uz compinit && compinit -u\nPS1='$ '\n")
        (top / "home/bashrc").write_text(". /usr/share/bash-completion/bash_completion\nPS1='$ '\n")
        env = {"HOME": str(top / "home"), "PATH": f"{top}/bin:/usr/bin", "TERM": "xterm", "LANG": "C.UTF-8", "RAN": str(self.ran),
               "XDG_DATA_DIRS": f"{data}:/usr/share", "HOSTFILE": str(top / "home/hosts")}
        argv = {"bash": ["bash", "--rcfile", str(top / "home/bashrc"), "-i"], "zsh": ["zsh", "-i"], "fish": ["fish", "-i"]}[name]
        self.pid, self.fd = pty.fork()
        if not self.pid:
            os.chdir(top / "work")
            os.execvpe(argv[0], argv, env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        self.screen(1.5)

    def screen(self, quiet):
        """What it writes until it has been quiet for that long, without the escape sequences."""
        out = b""
        while select.select([self.fd], [], [], quiet)[0]:
            new = os.read(self.fd, 65536)
            if b"\x1b[c" in new or b"\x1b[0c" in new:
                os.write(self.fd, b"\x1b[?62c")
            out += new
        return re.sub(r"\x1b(\[[0-9;?<>=]*[ -/]*[@-~]|[\]P].*?(\x07|\x1b\\)|[()].|[=>78])", "", out.decode(errors="replace"), flags=re.S)

    def type(self, keys, quiet=0.4):
        os.write(self.fd, keys.encode())
        return self.screen(quiet)

    def run(self, line):
        """The arguments that bpfroute gets when LINE is typed, then Tab, then Enter."""
        self.ran.unlink(missing_ok=True)
        self.type(line)
        self.type("\t")
        os.write(self.fd, b"\r")
        end = time.monotonic() + 5
        while not self.ran.exists() and time.monotonic() < end:
            time.sleep(0.02)
        self.screen(0.3)
        return self.ran.read_text().split("\n")[:-1] if self.ran.exists() else None

    def close(self):
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)
        os.close(self.fd)


def prefix(word):
    return next(word[:n] for n in range(1, len(word) + 1) if sum(w.startswith(word[:n]) for w in COMMANDS) == 1)


def case(number, what, checks):
    return f"[{number}] {what} # {len(checks)} checks", [f"{line!r}: {got!r}, not {want!r}" for line, got, want in checks if got != want]


def make(target, dest):
    subprocess.run(["make", "-s", "-o", "bpfroute", target, f"DESTDIR={dest}"], cwd=root, check=True)


def installed(dest):
    return {str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()}


def shell(name, top, data):
    (top / "bin").mkdir(parents=True)
    (top / "work").mkdir()
    (top / "work" / CONFIG).touch()
    for program, text in (("bpfroute", 'printf "%s\\n" "$@" > "$RAN.new"; mv "$RAN.new" "$RAN"'), ("sudo", 'exec "$@"')):
        (top / "bin" / program).write_text(f"#!/bin/sh\n{text}\n")
        (top / "bin" / program).chmod(0o755)
    sh = Shell(name, top, data)

    def typed(*pairs):
        return [(line, sh.run(line), want) for line, want in pairs]

    commands = typed(*((f"bpfroute {prefix(c)}", [c]) for c in COMMANDS))
    shown = sh.type("bpfroute \t\t", 1)
    listed = [("bpfroute", [c for c in COMMANDS if not re.search(rf"\b{c}\b", shown)], []), ("bpfroute", "two" in shown, False)]
    sh.type("\x03")
    cases = [case("COMP-02", f"{name}: every command", commands),
             case("COMP-03", f"{name}: the commands and nothing else are listed", listed),
             case("COMP-04", f"{name}: one configuration",
                  typed(*((f"bpfroute {c} tw", [c, CONFIG]) for c in ("run", "check")), ("bpfroute check x tw", ["check", "x", "tw"]))),
             case("COMP-05", f"{name}: names of hosts",
                  typed(("bpfroute route so", ["route", HOST]), ("bpfroute route ::1 so", ["route", "::1", HOST]),
                        ("bpfroute route fe80::s", ["route", "fe80::s"]), ("bpfroute route tw", ["route", "tw"]))),
             case("COMP-06", f"{name}: nothing", typed(*((f"bpfroute {c} tw", [c, "tw"]) for c in COMMANDS if c not in ("run", "check", "route")))),
             case("COMP-07", f"{name}: after sudo",
                  typed((f"sudo bpfroute {prefix('stat')}", ["stat"]), ("sudo bpfroute check tw", ["check", CONFIG])))]
    sh.close()
    return cases


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        dest = tmp / "dest"
        make("install", dest)
        first = installed(dest)
        make("uninstall", dest)
        cases = [case("COMP-01", "installed where each shell looks, and removed", [("install", set(FILES.values()) - first, set()),
                                                                          ("uninstall", installed(dest), {"etc/bpfroute/bpfroute.conf"})])]
        make("install", dest)
        print("TAP version 14")
        names = sys.argv[1:] or [n for n in FILES if shutil.which(n) or print(f"# SKIP {n} is not installed")]
        with multiprocessing.Pool(len(names)) as pool:
            cases += sum(pool.starmap(shell, [(n, tmp / n, dest / "usr/share") for n in names]), [])
    failed = 0
    for n, (title, wrong) in enumerate(cases, 1):
        failed += bool(wrong)
        print(f"{'not ok' if wrong else 'ok'} {n} {title}", *wrong, sep="\n# ")
    print(f"1..{len(cases)}")
    print(f"# Totals: pass:{len(cases) - failed} fail:{failed}")
    return failed > 0


if __name__ == "__main__":
    sys.exit(main())
