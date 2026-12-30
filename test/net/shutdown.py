#!/usr/bin/env python3
"""shutdown.py running|absent|server: check that no traffic gets out while the
machine shuts down, and that clients of the built-in Shadowsocks server are
disconnected before the network goes down.

Run as the last command in the virtual machine of test/vm/run.sh; server
requires OWN=1. While the programs are attached, a connection to a rejected port
fails immediately, otherwise the kernel starts to connect. The probe runs in a
unit that is not stopped at shutdown and ignores all signals it can. The output
goes to the console, as nothing else is left to read it.
"""
import errno, json, os, signal, socket, struct, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import CN, FOREIGN, HOST, PHONE, RUN, enter, leave, rig, sh, until

UNIT = "/run/systemd/system/trying.service"
CASE = {"running": "[STOP-09]", "absent": "[STOP-10]", "server": "[STOP-11]"}
SOCKS, PEER = 1090, 7777


def held():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setblocking(False)
        return s.connect_ex((FOREIGN[4], 3478)) == errno.ECONNREFUSED


def pid1():
    with open("/proc/1/comm") as f:
        return f.read().strip()


def has_address():
    with open("/proc/net/fib_trie") as f:
        return f"|-- {HOST[4]}\n" in f.read()


def use_dhcp():
    """Get the address of the uplink from a DHCP server. networkd removes it
    when it is stopped."""
    open(f"{RUN}/kea4.json", "w").write(json.dumps({"Dhcp4": {
        "interfaces-config": {"interfaces": ["eth0"]}, "lease-database": {"type": "memfile", "persist": False}, "valid-lifetime": 3600,
        "subnet4": [{"id": 1, "subnet": "10.99.0.0/24", "interface": "eth0", "pools": [{"pool": f"{HOST[4]} - {HOST[4]}"}],
                     "option-data": [{"name": "routers", "data": "10.99.0.1"}]}]}}))
    sh(f"mkdir -p /run/kea; KEA_PIDFILE_DIR={RUN} KEA_LOCKFILE_DIR={RUN} setsid ip netns exec w kea-dhcp4 -X -c {RUN}/kea4.json > {RUN}/kea4.log 2>&1 < /dev/null &")
    path = "/etc/systemd/network/20-wired.network"
    text = open(path).read().replace(f"Address={HOST[4]}/24\n", "DHCP=ipv4\n").replace("Gateway=10.99.0.1\n", "")
    open(path, "w").write(text)
    sh("networkctl reload; networkctl reconfigure eth0")
    until(lambda: "dynamic" in sh("ip -4 addr show dev eth0"), True, 30)


def connected_through_server():
    """A connection of a phone to the internet through the server of this
    host. All other processes that take part in it run until the end."""
    client = json.load(open(f"{RUN}/phone-main.json")); client["locals"][0]["local_port"] = SOCKS
    json.dump(client, open(f"{RUN}/phone-last.json", "w"))
    subprocess.Popen(["ip", "netns", "exec", "p", "sslocal", "-c", f"{RUN}/phone-last.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    here = os.open("/proc/self/ns/net", os.O_RDONLY); enter("w", None)
    peer = socket.create_server((CN[4], PEER)); enter(*PHONE)
    for _ in range(100):
        try:
            s = socket.create_connection(("127.0.0.1", SOCKS)); break
        except OSError:
            time.sleep(0.1)
    os.setns(here, os.CLONE_NEWNET); os.close(here)
    s.sendall(b"\5\1\0"); s.recv(2)
    s.sendall(b"\5\1\0\1" + socket.inet_aton(CN[4]) + struct.pack("!H", PEER)); s.recv(10, socket.MSG_WAITALL)
    s.sendall(b"q"); c, _ = peer.accept(); c.recv(1)
    return s, c, peer


def try_until_the_end(mode):
    for n in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(n, signal.SIG_IGN)
    tries, lost, last, ended = {}, None, None, []
    if mode == "server":
        phone = connected_through_server()

        def wait():
            try:
                how = "FIN" if not phone[0].recv(1) else "data"
            except OSError as e:
                how = errno.errorcode[e.errno]
            ended.extend((how, pid1(), "address present" if has_address() else "address gone"))

        threading.Thread(target=wait, daemon=True).start()
    open(f"{RUN}/trying", "w").close()
    while not last or time.monotonic() < last:
        who = pid1()
        if who != "systemd" and not last:
            last = time.monotonic() + 3
        got = held()
        lost = lost or (None if got else who)
        tries[who, got] = tries.get((who, got), 0) + 1
    # opened only now, since logout hangs up the terminal
    console = open("/dev/ttyS0", "w", buffering=1)
    late = {got for who, got in tries if who != "systemd"}
    if mode == "absent":
        ok = tries.get(("systemd", True), 0) > 100 and late == {False}
    else:
        ok = lost is None and late == {True}
    if mode == "server":
        ok = ok and ended[1:] == ["systemd", "address present"]
    print("\n# name of PID 1, result, count:", tries, file=console)
    if mode == "server":
        print("# end of the connection of the phone:", ended, "address in the end:", has_address(), file=console)
    print(f"{'ok' if ok else 'not ok'} {CASE[mode]} # first failure while PID 1 was {lost}", file=console)


def main(mode):
    if mode == "server":
        use_dhcp()
    with open(UNIT, "w") as f:
        f.write(f"[Unit]\nDefaultDependencies=no\n[Service]\nExecStart={sys.executable} {os.path.abspath(__file__)} try {mode}\n")
    sh("systemctl daemon-reload; systemctl start trying")
    until(lambda: os.path.exists(f"{RUN}/trying"), True, 30); time.sleep(1)
    if mode == "absent":
        print("#", leave("KILL"))
    sh(f"systemctl is-active {rig.daemon} trying; systemctl poweroff")
    time.sleep(100)


if __name__ == "__main__":
    try_until_the_end(sys.argv[2]) if sys.argv[1] == "try" else main(sys.argv[1])
