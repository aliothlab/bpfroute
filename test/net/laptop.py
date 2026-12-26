#!/usr/bin/env python3
"""laptop.py CONF: a configuration of a machine with two outbounds, as it is, on the environment of env.sh.

The laptop has two outbounds, no hotspot and no ssserver. Only the addresses of the simulated proxy servers are added.
"""
import os, re, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib
from lib import *

rig.world, rig.dnslog = Log(f"{RUN}/world.log"), Log(f"{RUN}/dns.log")
started = time.time()
CONF = "/etc/bpfroute/bpfroute.conf"
SCOPES = {name: (None, f"/sys/fs/cgroup/{name}.slice/test.scope") for name in ("direct", "proton", "hk")}
kept = open(CONF).read()
servers = re.search(r"ipset vps \{(.*?)\}", kept, re.S).group(1).split()
laptop = open(sys.argv[1]).read().replace("VPS-IPV4 VPS-IPV6", " ".join(servers))
try:
    open(CONF, "w").write(laptop)
    print(sh("bpfroute check; echo check=$?"))
    sh("systemctl stop shadowsocks-rust-local@hk; systemctl restart bpfroute"); time.sleep(2)

    case("LAPTOP-01")
    section(os.path.basename(sys.argv[1]))
    for scope in SCOPES.values():
        os.makedirs(scope[1])
    order = (("direct.slice", SCOPES["direct"], "direct"), ("host", HOST_DEFAULT, "main"),
             ("proton.slice", SCOPES["proton"], "proton"), ("a slice without a line", SCOPES["hk"], "main"),
             ("a group without a line", HOST_HK, "main"), ("c1", C1, "main"))
    for who, src, out in order:
        if who == "host":
            rig.world.mark()
        for v in (4, 6):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = at(src, fn, FOREIGN[v], 80)
                check(f"{who} {proto} {FOREIGN[v]} -> {out}", via(got, out, FOREIGN[v], 80), got)
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for v in (4, 6):
            for proto, fn in (("tcp", tcp), ("udp", udp)):
                got = at(src, fn, CN[v], 80)
                check(f"{who} {proto} {CN[v]} -> direct", via(got, "direct", CN[v], 80), got)
    for v in (4, 6):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            got = at(G, fn, FOREIGN[v], 80)
            check(f"a device on an interface that is not a guest: {proto} {FOREIGN[v]} fails", got.startswith("ERR"), got)
    leaked = [e for e in rig.world.new() if e.get("src") in HOST.values() and e.get("dst", "").rsplit(":", 1)[0] in FOREIGN.values()]
    check("nothing for a foreign address left this host directly", not leaked, leaked[:2])

    at(HOST_DEFAULT, dns, "127.0.0.1", "www.reddit.com"); at(HOST_DEFAULT, dns, "127.0.0.1", "www.reddit.com", 28)
    for v in (4, 6):
        got = at(HOST_DEFAULT, tcp, LEARNED[v], 80)
        check(f"host tcp to an address of www.reddit.com ({LEARNED[v]}) -> proton", via(got, "proton", LEARNED[v], 80), got)
    resolved_by("proton.slice", SCOPES["proton"], "127.0.0.1", "example.com", (PROTON_DNS[4],), "proton", "udp", SITE[4])
    resolved_by("host", HOST_DEFAULT, "127.0.0.1", "example.com", PUBLIC_DNS, "main", "udp", SITE[4])
finally:
    for scope in SCOPES.values():
        if os.path.isdir(scope[1]):
            os.rmdir(scope[1]); os.rmdir(os.path.dirname(scope[1]))
    open(CONF, "w").write(kept)
    sh("systemctl start shadowsocks-rust-local@hk; systemctl restart bpfroute")
sys.exit(lib.report(time.time() - started))
