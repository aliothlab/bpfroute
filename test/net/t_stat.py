"""What bpfroute stat counts, and what the monitor says it was not told."""
import pathlib

from t_dns import asking, flood
from t_monitor import Stream
from lib import *

COUNTERS = re.findall(r"^\| `(\w+)` \|", (pathlib.Path(__file__).resolve().parent.parent.parent / "doc/stat.md").read_text(), re.M)


def stat():
    return {l.split()[0]: int(l.split()[1]) for l in sh("bpfroute stat").splitlines()}


def raised(before):
    now = stat()
    return {k: now[k] - before[k] for k in now if now[k] != before[k]}


def tests_stat():
    section("stat  what went wrong is counted, by its reason")
    case("STAT-03")
    got = sh("bpfroute stat 2>&1").splitlines()
    check("one line for each counter of doc/stat.md, in that order: name, number, what it is",
          [l.split()[0] for l in got] == COUNTERS and all(re.fullmatch(r"\w+ +\d+  \S.*", l) for l in got), got)
    was = stat()
    for src in (HOST_DEFAULT, C1, G):
        for v in (4, 6):
            for dst in (FOREIGN[v], CN[v]):
                at(src, tcp, dst, 80); at(src, udp, dst, 80)
            at(src, tcp, FOREIGN[v], 3478); at(src, udp, FOREIGN[v], 3478)
        for proto in ("udp", "tcp"):
            at(src, dns, FOREIGN[4], unique("example.com"), 1, proto)
    check("connections and queries that go well, or are refused by a rule: nothing goes up", not raised(was), raised(was))

    case("STAT-04")
    away(client_of("main"))
    for who, src in (("host", HOST_DEFAULT), ("c1", C1)):
        for proto, fn in (("tcp", tcp), ("udp", udp)):
            was = stat(); at(src, fn, FOREIGN[4], 80); got = raised(was)
            check(f"no proxy, {who} {proto}: no_proxy, nothing else", list(got) == ["no_proxy"], got)
    got = sh(f"bpfroute route {FOREIGN[4]}").splitlines()
    check("and bpfroute route says that nobody is there", got[:2] == [f"{FOREIGN[4]} -> main", "  unreachable: no proxy is listening on TCP and UDP port 34684"], got[:3])
    was = stat(); at(HOST_DEFAULT, dns, FOREIGN[4], unique("example.com"), 1, "tcp"); got = raised(was)
    check("no proxy, a query over tcp: the resolver was not reached", got.get("relay_failed") == 1 and set(got) == {"relay_failed", "no_proxy"}, got)
    again(client_of("main"))
    was = stat(); at(HOST_DEFAULT, tcp, FOREIGN[4], 80)
    check("the proxy is back: nothing goes up", not raised(was), raised(was))
    got = sh(f"bpfroute route {FOREIGN[4]}").splitlines()
    check("nor is anything wrong with the way there", "unreachable" not in " ".join(got[:2]), got[:3])

    case("STAT-05")
    was = stat(); asked = time.time(); at(HOST_DEFAULT, dns, FOREIGN[4], "silent." + unique("example.com"))
    within("a resolver that does not answer: given up in time", WAITS, lambda: bool(raised(was)), True, asked); time.sleep(1); got = raised(was)
    check("a resolver that does not answer: one timeout for each time it was asked", set(got) == {"relay_timeout"}, got)
    was = stat(); at(C1, flood, FOREIGN[4], 400, lambda n: asking(f"silent.s{n}.example.com"))
    within("400 queries of a container at once: given up in time", WAITS, lambda: raised(was).get("relay_timeout", 0), 128); got = raised(was)
    check("400 queries of a container at once: 128 wait, the others are over the limit",
          got == {"relay_timeout": 128, "relay_busy": 272}, got)
    before = stat(); restart(); now = stat()
    check("a restart does not start them anew", all(now[k] >= before[k] for k in now), (before, now))

    case("STAT-06")
    pid, = monitors()
    st = Stream(); rows = st.read(1.5)
    check("nothing is lost: nothing is said of it", not [e for e in rows if e["t"] == "lost"], rows[-1:])
    qname = unique("example.com"); at(HOST_DEFAULT, dns, FOREIGN[4], qname)
    was = stat()
    os.kill(int(pid), signal.SIGSTOP)
    at(HOST_DEFAULT, burst, CN[4], 20900, 4000)
    at(HOST_DEFAULT, flood, FOREIGN[4], 1000, lambda n: asking(qname))
    got = raised(was)
    os.kill(int(pid), signal.SIGCONT)
    check("the monitor stands still for 4000 connections and 1000 answers: some of both are lost, and counted",
          got.get("event_lost", 0) > 0 and got.get("answer_lost", 0) > 0 and set(got) == {"event_lost", "answer_lost"}, got)
    rows = st.read(4); said = [e["n"] for e in rows if e["t"] == "lost"]; total = sum(got.values())
    check("it says how many, once", said == [total], (said, total))
    late = Stream(); said = [e["n"] for e in late.read(2) if e["t"] == "lost"]; late.s.close()
    check("and to a page that is opened later", said == [total], (said, total))
    got = [e for e in rows if e["t"] == "begin" and e["dport"] == 20900]
    check("what was not lost is told", 0 < len(got) < 4000, len(got))
    check("in the form of doc/monitor.md", not Stream.wrong, Stream.wrong[:3])
    st.s.close()
