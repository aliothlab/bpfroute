#!/usr/bin/env python3
"""bench.py [packets] [connections]: the time spent in the kernel's programs,
per packet and per connection, as kernel.bpf_stats_enabled counts it.

Run after env.sh up and env.sh bpfroute. Of ten rounds the least is taken for
each program: an interrupt that falls into a run is counted with it. The
counting itself costs some tens of nanoseconds a run, and a machine that is
emulated is many times slower: compare two versions on one machine.
"""
import json, os, socket, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import C1, CN, FOREIGN, HOST_DEFAULT, at, sh


def flood(dst, count):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((dst, 443)); left = 0
    for _ in range(count):
        try:
            s.send(b"q" * 100)
        except OSError:
            left += 1
    return str(left)


def connections(dst, count):
    left = 0
    for _ in range(count):
        s = socket.socket(); s.settimeout(5)
        try:
            s.connect((dst, 443)); s.recv(300)
        except OSError:
            left += 1
        s.close()
    return str(left)


def counts():
    return {p["id"]: (p["name"], p.get("run_time_ns", 0), p.get("run_cnt", 0))
            for p in json.loads(sh("bpftool -j prog show")) if p.get("name") and p["type"] != "cgroup_device"}


ROUNDS = 10
packets = int(sys.argv[1]) if len(sys.argv) > 1 else 50000
opened = int(sys.argv[2]) if len(sys.argv) > 2 else 500
sh("sysctl -qw kernel.bpf_stats_enabled=1")
for who, src in (("host", HOST_DEFAULT), ("lan", C1)):
    for what, fn, n in (("udp", flood, packets), ("tcp", connections, opened)):
        for way, dst in (("direct", CN[4]), ("proxied", FOREIGN[4])):
            at(src, fn, dst, 20); time.sleep(0.5)
            spent, runs, failed = {}, {}, 0
            for _ in range(ROUNDS):
                before = counts(); failed += int(at(src, fn, dst, n // ROUNDS)); time.sleep(0.5); after = counts()
                for i, (name_, ns, ran) in after.items():
                    _, ns0, ran0 = before.get(i, (0, 0, 0))
                    if ran - ran0 >= n // ROUNDS // 10 and ran > ran0:
                        spent[name_] = min(spent.get(name_, 1e9), (ns - ns0) / (ran - ran0))
                        runs[name_] = runs.get(name_, 0) + (ran - ran0) / n
            total = sum(spent[k] * runs[k] for k in spent)
            print(f"{who} {what} {way}: {total:.0f} ns each, {failed} failed | "
                  + "; ".join(f"{k} {spent[k]:.0f} ns x {runs[k]:.1f}" for k in sorted(spent)), flush=True)
pid = sh("systemctl show -p MainPID --value bpfroute")
for p in [pid, *sh(f"pgrep -P {pid}").split()]:
    print(f"process {p}: " + sh(f"grep -E 'VmRSS|RssAnon' /proc/{p}/status | tr -s '\\t\\n' ' '"))
ours = {"connect4", "proxy_sk_lookup", "lan_ingress", "host_egress", "tcp_sockops", "sock_create", "unix_connect", "udp_sockets", "outbound_of"}
held = {i for p in json.loads(sh("bpftool -j prog show")) if p.get("name") in ours for i in p.get("map_ids", [])}
maps = [m for m in json.loads(sh("bpftool -j map show")) if m["id"] in held]
print(f"maps: {sum(m['bytes_memlock'] for m in maps) // 1024} kB in {len(maps)}")
