"""unit(): a process by the systemd unit it is in."""
from lib import *


PROBE = """
import socket, sys, time, os
kind, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
six = ":" in dst
def tcp():
    s = socket.socket(socket.AF_INET6 if six else socket.AF_INET); s.settimeout(6)
    try:
        s.connect((dst, port)); return s.recv(300).decode() or "closed"
    except OSError as e:
        return "ERR %r" % e
if kind == "tcp":
    print(tcp())
elif kind == "wait":
    while not os.path.exists(sys.argv[4]):
        time.sleep(0.1)
    open(sys.argv[5], "w").write(tcp())
else:
    s = socket.socket(socket.AF_INET6 if six else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
    for to, go, out in ((port, sys.argv[4], sys.argv[5]), (443, sys.argv[6], sys.argv[7])):
        while not os.path.exists(go):
            time.sleep(0.1)
        try:
            s.sendto(b"q", (dst, to)); got = s.recv(300).decode()
        except OSError as e:
            got = "ERR %r" % e
        open(out, "w").write(got)
"""


def tests_unit():
    section("19  unit(): a systemd unit, by the name of its cgroup")
    case("UNIT-01")
    probe = f"{RUN}/unit-probe.py"
    open(probe, "w").write(PROBE)
    for f in ("go1", "go2", "go3", "out1", "out2", "out3"):
        if os.path.exists(f"{RUN}/{f}"):
            os.unlink(f"{RUN}/{f}")
    run = "systemd-run --quiet --collect"
    sh("systemctl stop probe.slice")
    here = f"python3 {probe} tcp"
    sh(f"{run} --unit=probe-early python3 {probe} wait {FOREIGN[4]} 80 {RUN}/go1 {RUN}/out1")
    sh(f"{run} --unit=probe-socket python3 {probe} udp {FOREIGN[4]} 80 {RUN}/go2 {RUN}/out2 {RUN}/go3 {RUN}/out3")
    rules = ("\tunit(probe-unit.service, probe-early.service, probe-socket.service) -> hk\n"
             "\tunit(probe.slice) && dport(443) -> proton\n")
    kept = reconfigured(lambda t: t.replace("\tproc(probe-proc)", rules + "\tproc(probe-proc)"))
    got = sh("bpftool prog show name cgroup_mkdir; ls /sys/fs/bpf/bpfroute/links")
    check("the program is told of new cgroups", "cgroup_mkdir" in got and "cgroup_rmdir" in got, got)
    got = cgroups_known()
    check("the two units that were running are known",
          got == ["/sys/fs/cgroup/system.slice/probe-early.service", "/sys/fs/cgroup/system.slice/probe-socket.service"], got)

    open(f"{RUN}/go1", "w").close()
    got = awaited(f"{RUN}/out1")
    check("a unit that ran before the program was loaded -> hk", via(got, "hk", FOREIGN[4], 80), got)
    for v in (4, 6):
        got = started(f"{run} --wait --pipe --unit=probe-unit {here} {FOREIGN[v]} 80")
        check(f"a unit started now, tcp {FOREIGN[v]}:80 -> hk", via(got, "hk", FOREIGN[v], 80), got)
    got = [started(f"{run} --wait --pipe --unit=probe-unit {here} {FOREIGN[4]} 80") for _ in range(10)]
    check("started ten times more, its first connection each time -> hk",
          all(via(g, "hk", FOREIGN[4], 80) for g in got), got)
    got = started(f"{run} --wait --pipe --unit=probe-unit sh -c 'sh -c \"{here} {FOREIGN[4]} 80\"'")
    check("a process started by a process of the unit -> hk", via(got, "hk", FOREIGN[4], 80), got)
    case("UNIT-02")
    got = at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
    check("a process of no such unit -> main", via(got, "main", FOREIGN[4], 80), got)
    got = started(f"{run} --wait --pipe --unit=probe-other {here} {FOREIGN[4]} 80")
    check("another unit -> main", via(got, "main", FOREIGN[4], 80), got)
    got = started(f"{run} --wait --pipe --unit=probe-unit -p NetworkNamespacePath=/run/netns/c1 {here} {FOREIGN[4]} 80")
    check("a unit of that name in a container's network namespace is the container -> main",
          via(got, "main", FOREIGN[4], 80), got)

    case("UNIT-03")
    for where, args in (("a scope in the slice", "--scope --slice=probe.slice"),
                        ("a service in the slice", "--wait --pipe --slice=probe.slice"),
                        ("a scope in a slice below the slice", "--scope --slice=probe-inner.slice")):
        got = started(f"{run} {args} {here} {FOREIGN[4]} 443")
        check(f"{where}, tcp {FOREIGN[4]}:443 -> proton", via(got, "proton", FOREIGN[4], 443), got)
        got = started(f"{run} {args} {here} {FOREIGN[4]} 80")
        check(f"{where}, tcp {FOREIGN[4]}:80 -> main", via(got, "main", FOREIGN[4], 80), got)

    case("UNIT-04")
    sh("loginctl enable-linger b; sleep 2")
    got = sh(f"cp {probe} /tmp/unit-probe.py; chmod 644 /tmp/unit-probe.py;"
             f" systemd-run --quiet --collect --user --machine=b@.host --wait --pipe --unit=probe-unit"
             f" python3 /tmp/unit-probe.py tcp {FOREIGN[4]} 80 2>&1")
    check("a unit of that name in a user's session -> hk", via(got, "hk", FOREIGN[4], 80), got)
    got = sh(f"runuser -u b -- env XDG_RUNTIME_DIR=/run/user/$(id -u b) systemd-run --user --scope --quiet --collect"
             f" --slice=probe.slice python3 /tmp/unit-probe.py tcp {FOREIGN[4]} 443 2>&1")
    check("a scope in a slice of that name in a user's session -> proton", via(got, "proton", FOREIGN[4], 443), got)
    sh("loginctl disable-linger b; systemctl stop user@$(id -u b)")

    case("UNIT-05")
    hand = "/sys/fs/cgroup/probe-hand/probe-unit.service"
    os.makedirs(hand)

    def moved(*args):
        open(f"{hand}/cgroup.procs", "w").write(str(os.getpid()))
        return tcp(*args)

    got = at(HOST_DEFAULT, moved, FOREIGN[4], 80)
    check("a cgroup of that name made by hand -> hk", via(got, "hk", FOREIGN[4], 80), got)
    check("it is known", hand in cgroups_known(), cgroups_known())
    os.rmdir(hand); os.rmdir(os.path.dirname(hand))
    check("and forgotten when it is removed", hand not in cgroups_known(), cgroups_known())

    case("UNIT-06")
    open(f"{RUN}/go2", "w").close()
    got = awaited(f"{RUN}/out2")
    check("a socket of a unit, udp -> hk", via(got, "hk", FOREIGN[4], 80), got)
    reconfigured(lambda t: t.replace("probe-socket.service) -> hk", "probe-socket.service) -> proton"))
    open(f"{RUN}/go3", "w").close()
    got = awaited(f"{RUN}/out3")
    check("the same socket, another destination, after the rule was changed to proton -> proton",
          via(got, "proton", FOREIGN[4], 443), got)
    got = cgroups_known()
    check("the slices are still there, and known",
          got == ["/sys/fs/cgroup/probe.slice", "/sys/fs/cgroup/probe.slice/probe-inner.slice"], got)
    sh("systemctl stop probe.slice")
    check("no cgroup is remembered once the units are gone", cgroups_known() == [], cgroups_known())

    case("UNIT-07")
    reconfigured(kept)
    got = sh("bpftool prog show name cgroup_mkdir; ls /sys/fs/bpf/bpfroute/links")
    check("without unit() the program is not told of cgroups", "cgroup_mkdir" not in got, got)
    got = started(f"{run} --wait --pipe --unit=probe-unit {here} {FOREIGN[4]} 80")
    check("without the rule: the unit -> main", via(got, "main", FOREIGN[4], 80), got)
