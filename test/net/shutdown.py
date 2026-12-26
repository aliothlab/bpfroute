#!/usr/bin/env python3
"""shutdown.py running|absent: this machine is powered off, and to the last
moment something tries to get out of it.

Run in the machine of test/vm/run.sh, as the last thing there. While everything
is attached, a connection to a port that a rule refuses fails at once; without
it, the kernel begins to connect. Who tries belongs to a unit that shutting down
does not stop, and ignores every signal it can. What it says goes to the
console, since nobody else is left to hear it.
"""
import errno, os, signal, socket, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import FOREIGN, leave, rig, sh

UNIT = "/run/systemd/system/trying.service"
CASE = {"running": "[STOP-09]", "absent": "[STOP-10]"}


def held():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setblocking(False)
        return s.connect_ex((FOREIGN[4], 3478)) == errno.ECONNREFUSED


def pid1():
    with open("/proc/1/comm") as f:
        return f.read().strip()


def try_until_the_end(mode):
    for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(n, signal.SIG_IGN)
    tries, lost, last = {}, None, None
    while not last or time.monotonic() < last:
        who = pid1()
        if who != "systemd" and not last:
            last = time.monotonic() + 3
        got = held()
        lost = lost or (None if got else who)
        tries[who, got] = tries.get((who, got), 0) + 1
    # not before: whoever logs out hangs it up
    console = open("/dev/ttyS0", "w", buffering=1)
    late = {got for who, got in tries if who != "systemd"}
    ok = (lost is None and late == {True}) if mode == "running" else (tries.get(("systemd", True), 0) > 100 and late == {False})
    print("\n# who process 1 was, whether it was refused, how often:", tries, file=console)
    print(f"{'ok' if ok else 'not ok'} {CASE[mode]} # first lost while process 1 was {lost}", file=console)


def main(mode):
    with open(UNIT, "w") as f:
        f.write(f"[Unit]\nDefaultDependencies=no\n[Service]\nExecStart={sys.executable} {os.path.abspath(__file__)} try {mode}\n")
    sh("systemctl daemon-reload; systemctl start trying; sleep 1")
    if mode == "absent":
        print("#", leave("KILL"))
    sh(f"systemctl is-active {rig.daemon} trying; systemctl poweroff")
    time.sleep(100)


if __name__ == "__main__":
    try_until_the_end(sys.argv[2]) if sys.argv[1] == "try" else main(sys.argv[1])
