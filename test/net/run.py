#!/usr/bin/env python3
"""run.py [-v] [--hotspot direct|hk] [section ...]: the network tests.

Requires root and a dedicated virtual machine, after env.sh up and env.sh
bpfroute. The output is KTAP with one result for each case in doc/test-plan.md.
"""
import argparse, os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib
from lib import RUN, Log, find_relay, gateways, rig
import t_conntrack, t_dns, t_handshake, t_ipv6, t_lan, t_leak, t_log, t_monitor, t_oifname, t_older, t_robust, t_route, t_shadowsocks, t_socket, t_stat, t_stun, t_unit

SECTIONS = {
    "destination": t_route.tests_destination,
    "pinned": t_route.tests_pinned,
    "udp": t_route.tests_udp_shapes,
    "refused": t_route.tests_refused,
    "domain": t_route.tests_domain,
    "must": t_route.tests_must,
    "constant": t_route.tests_constant,
    "server": t_route.tests_server,
    "lan": t_route.tests_lan,
    "lan-rename": t_lan.tests_rename,
    "lan-wildcard": t_lan.tests_wildcard,
    "lan-nspawn": t_lan.tests_nspawn,
    "lan-kinds": t_lan.tests_kinds,
    "answer": t_route.tests_answer,
    "service": t_route.tests_service,
    "dns": t_dns.tests_dns,
    "resolvers": t_dns.tests_resolvers,
    "unix": t_dns.tests_unix,
    "cache": t_dns.tests_cache,
    "hostile": t_dns.tests_hostile,
    "relay": t_dns.tests_relay,
    "socket": t_socket.tests_socket,
    "uring": t_socket.tests_uring,
    "paths": t_socket.tests_paths,
    "mptcp": t_socket.tests_mptcp,
    "ports": t_socket.tests_ports,
    "frames": t_socket.tests_frames,
    "uplinks": t_socket.tests_uplinks,
    "ipv6": t_ipv6.tests_ipv6,
    "gone": t_ipv6.tests_gone,
    "restart": t_robust.tests_robust,
    "around": t_robust.tests_hard,
    "reload": t_robust.tests_reload,
    "exchange": t_robust.tests_exchange,
    "failure": t_robust.tests_failure,
    "stop": t_robust.tests_stop,
    "expire": t_robust.tests_expire,
    "conntrack": t_conntrack.tests_conntrack,
    "handshake": t_handshake.tests_handshake,
    "full": t_robust.tests_full,
    "program": t_robust.tests_program,
    "unit": t_unit.tests_unit,
    "log": t_log.tests_log,
    "log-wildcard": t_log.tests_wildcard,
    "stat": t_stat.tests_stat,
    "short": t_stat.tests_short,
    "older": t_older.tests_older,
    "listing": t_monitor.tests_listing,
    "away": t_monitor.tests_away,
    "monitor": t_monitor.tests_monitor,
    "interface": t_monitor.tests_interface,
    "inbound": t_shadowsocks.tests_inbound,
    "listen": t_shadowsocks.tests_listen,
    "services": t_shadowsocks.tests_services,
    "stun": t_stun.tests_stun,
    "stun-rules": t_stun.tests_stun_rules,
    "stun-block": t_stun.tests_stun_block,
    "stun-oifname": t_stun.tests_stun_oifname,
    "oifname": t_oifname.tests_oifname,
    "oif-eth": t_oifname.tests_oif_eth,
    "oif-stacked": t_oifname.tests_oif_stacked,
    "oif-link": t_oifname.tests_oif_link,
    "oif-networkd": t_oifname.tests_oif_networkd,
    "oif-churn": t_oifname.tests_oif_churn,
    "oif-leak": t_oifname.tests_oif_leak,
    "oif-change": t_oifname.tests_oif_change,
    "leak": t_leak.tests_leak,
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--hotspot", default="direct")
    ap.add_argument("sections", nargs="*")
    a = ap.parse_args()
    rig.verbose, rig.hotspot = a.v, a.hotspot
    rig.world, rig.dnslog = Log(f"{RUN}/world.log"), Log(f"{RUN}/dns.log")
    rig.gateway, rig.relay = gateways(), find_relay()

    print("TAP version 13", flush=True)
    if not rig.relay:
        sys.exit("Bail out! bpfroute has no relay")
    started = time.time()
    for key in a.sections or SECTIONS:
        try:
            SECTIONS[key]()
        except Exception as e:
            lib.check(f"tests of {key} completed", False, repr(e))
    return lib.report(time.time() - started)


if __name__ == "__main__":
    sys.exit(main())
