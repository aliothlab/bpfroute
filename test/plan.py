#!/usr/bin/env python3
"""plan.py [KERNEL-SOURCE]: doc/test-plan.md and the tests say the same.

Every case of the plan is in a test and every case of a test is in the plan.
With the source of the kernel at hand, every function the plan rests on is
where the plan says.

doc/stat.md explains every counter of src/bpf/stats_list.h, in the same order.

doc/monitor.md has the fields that the tests hold every event against.

doc/architecture.md has every file of the daemon in a layer, and every
#include is one that the layers allow. README.md has every key of the
configuration.

doc/log.md and the source say the same: every line that the program can log
and every reason that it can give has an example there, with its level, and
every example has a place in the source.
"""
import itertools, pathlib, re, sys

import events

root = pathlib.Path(__file__).resolve().parent.parent
plan = (root / "doc/test-plan.md").read_text()
planned = re.findall(r"^\| ([A-Z][A-Z0-9]*-\d+) \|", plan, re.M)
tested = {}
for path in sorted((root / "test").rglob("*")):
    if path.is_file() and (path.suffix in (".py", ".c", ".sh") or path.name == "job") and path != pathlib.Path(__file__).resolve():
        for a, b in re.findall(r'case\("([A-Z][A-Z0-9]*-\d+)"|\[([A-Z][A-Z0-9]*-\d+)\]', path.read_text()):
            tested.setdefault(a or b, set()).add(str(path.relative_to(root)))
        if path.name == "t_socket.py":
            for name in re.findall(r'^\s+\("(LINK-\d+)",', path.read_text(), re.M):
                tested.setdefault(name, set()).add(str(path.relative_to(root)))

wrong = [f"{n}: in the plan twice" for n in sorted(set(planned)) if planned.count(n) > 1]
wrong += [f"{n}: planned, no test" for n in planned if n not in tested]
wrong += [f"{n}: tested in {', '.join(sorted(tested[n]))}, not planned" for n in sorted(tested) if n not in planned]
points = set(re.findall(r"`([\w/.-]+\.(?:c|h|sh|rst))(?::(\w+))?`", plan))
if len(sys.argv) > 1:
    for name, function in sorted(points):
        path = pathlib.Path(sys.argv[1]) / name
        if "/" not in name or (root / name).exists():
            continue
        if not path.exists():
            wrong.append(f"{name}: not in the kernel's source")
        elif function and not re.search(rf"^[^\s#/*][^;]*\b{function}\(|^BPF_CALL_\d\({function},", path.read_text(), re.M):
            wrong.append(f"{name}: has no {function}()")
wrong += [f"doc/monitor.md: {kind}: {sorted(events.documented().get(kind, set()) ^ set(fields))}" for kind, fields in events.FIELDS.items()
          if events.documented().get(kind) != set(fields)]
counters = re.findall(r'_STAT\(\w+,\s*"(\w+)",', (root / "src/bpf/stats_list.h").read_text())
explained = re.findall(r"^\| `(\w+)` \|", (root / "doc/stat.md").read_text(), re.M)
wrong += [f"doc/stat.md: {a} where src/bpf/stats_list.h has {b}" for a, b in itertools.zip_longest(explained, counters) if a != b]


def ticked(text):
    return re.findall(r"`([^`]+)`", text)


def circular(edges):
    """What comes back to itself along these."""
    while leaves := {b for _, b in edges} - {a for a, _ in edges}:
        edges = {(a, b) for a, b in edges if b not in leaves}
    while roots := {a for a, _ in edges} - {b for _, b in edges}:
        edges = {(a, b) for a, b in edges if a not in roots}
    return {a for a, _ in edges}


def layering():
    """What the table of the layers does not allow, and what it has that is not so."""
    text = (root / "doc/architecture.md").read_text()
    rows = [(int(n), ticked(files), same) for n, files, same in re.findall(r"^\| (\d) \| ([^|]+) \|[^|]+\|([^|]*)\|$", text, re.M)]
    layer = {name: n for n, files, _ in rows for name in files}
    allowed = {(a, b) for _, files, same in rows for a in files for b in files if "互相" in same}
    named = {(ticked(a)[0], b) for _, _, same in rows for a, _, to in (part.partition("→") for part in same.split("；")) if to for b in ticked(to)}
    used, found, out = set(), set(), []
    for path in sorted((root / "src").rglob("*.[ch]")):
        if path.name.endswith(".skel.h"):
            continue
        of = path.parent.name
        module = path.name.split(".")[0] if of == "src" else "lib/" if of == "lib" else None
        found |= {module} - {None}
        for include in re.findall(r'^#include "([^"]+)"', path.read_text(), re.M):
            if include.endswith(".skel.h"):
                continue
            at = path.parent / include
            to = (at if at.exists() else root / "src" / include).resolve().relative_to(root / "src")
            other = "lib/" if to.parent.name == "lib" else to.stem
            if of == "ss":
                fine = to.parent.name in ("ss", "lib") or str(to) == "bpf/origin.h"
            elif of in ("bpf", "lib"):
                fine = to.parent.name == of
            elif to.parent.name == "bpf":
                fine = to.name in ("abi.h", "config.h", "event.h", "stats.h", "stats_list.h")
            else:
                used.add((module, other))
                fine = module == other or layer.get(other, 9) < layer.get(module, 0) or (module, other) in allowed | named
            if not fine:
                out.append(f"{path.relative_to(root)}: {include}: not allowed by the layers of doc/architecture.md")
    out += [f"doc/architecture.md: {a} → {b}: not used" for a, b in sorted(named - used)]
    out += [f"doc/architecture.md: {name}: needs itself" for name in sorted(circular(named))]
    out += [f"doc/architecture.md: {name}: in the layers or in src, not in both" for name in sorted(found ^ set(layer))]
    return out


wrong += layering()
readme = (root / "README.md").read_text() + (root / "android/README.md").read_text()
keys = re.findall(r'^\tKEY(?:_TO_ALL)?\("([^"]+)"', (root / "src/parse.c").read_text(), re.M)
wrong += [f"README.md: {key}: not there, a key of the configuration" for key in sorted(set(keys)) if not re.search(rf"(?:^\s+|`){key}\b", readme, re.M)]
LEVELS = {"err": "err", "warn": "warning", "notice": "notice", "info": "info", "debug": "debug"}


def arguments(text):
    """What stands between the parentheses that text begins with, cut at the commas."""
    depth, args = 0, [""]
    for token in re.findall(r'"(?:[^"\\]|\\.)*"|.', text, re.S):
        depth += (token == "(") - (token == ")")
        if not depth:
            return args
        if token == "," and depth == 1:
            args.append("")
        elif args[-1] or token != "(":
            args[-1] += token


def pattern(literal):
    """What a format, with macros in it, can come to."""
    out = ""
    for string, macro in re.findall(r'"([^"]*)"|(\w+)', literal):
        for part in re.findall(r"%[-.*#0-9]*(?:zu|[a-z])|[^%]+", string) if not macro else [macro]:
            out += re.escape(part) if string and part[0] != "%" else r"\d+" if part[-1] in "du" and part != macro else ".*"
    return out


sources = [path for sub in ("src", "src/lib", "src/ss") for path in sorted((root / sub).glob("*.[ch]"))]
# server_log() and the like: what they put before the format
objects = {name: (named, before + "%s: ") for path in sources
           for name, named, before in re.findall(r'^#define (\w+_log(?:_ratelimited)?)\([^"]*?(pr_fmt\()?"([^"]*)"\)?, ', path.read_text(), re.M)}
calls = re.compile(rf"^\t+(?:if \(!)?(?:pr_(err|warn|notice|info|debug|ratelimited)|(log_line|log_ratelimited|{'|'.join(objects)}))(?=\()", re.M)
said = []
for path in sources:
    text = path.read_text()
    prefix = (re.findall(r'^#define pr_fmt\(\.\.\.\) "([^"]*)"', text, re.M) or [""])[0]
    own = {"ss": "shadowsocks: ", "lib": "(?:shadowsocks: )?"}.get(path.parent.name, "")
    for call in calls.finditer(text) if path.suffix == ".c" else ():
        args = arguments(text[call.end():])
        literal = next((a.strip() for a in args if '"' in a), None)
        if not literal:     # the module itself
            continue
        level = next((m[1].lower() for a in args[:2] if (m := re.fullmatch(r"\s*\(?\s*LOG_(\w+)\s*", a))), None)
        named, before = objects.get(call[2], (call[1] or literal.startswith("pr_fmt("), ""))
        before = (prefix if named else "") + before
        said.append((level or LEVELS.get(call[1]), re.compile(own + pattern(f'"{before}"') + pattern(literal.removeprefix("pr_fmt("))),
                     f"{path.name}: {literal}"))
    # the tables of reasons
    for level, reason in re.findall(r'^(?:REFUSAL|DNS_ERROR)\(\w+,(?:\s*LOG_(\w+),)?\s*"([^"]*)"\)', text, re.M):
        said.append((level.lower() or None, re.compile(re.escape(reason) + r"(?: by \d+ s)?"), f"{path.name}: {reason}"))
shown = re.findall(r"^\| `(\w+)` \| `([^`]+)` \|", (root / "doc/log.md").read_text(), re.M)
found = [[s for s in said if s[0] in (None, level) and s[1].fullmatch(line)] for level, line in shown]
wrong += [f"doc/log.md: {line}: not in the source at this level" for (_, line), at in zip(shown, found) if not at]
wrong += [f"{s[2]}: not in doc/log.md" for s in said if not any(s in at for at in found)]
print("\n".join(wrong) or f"{len(planned)} cases, each with its test; {len(said)} places that log, each with its example"
      + (f"; {len(points)} places in the kernel's source, all there" if len(sys.argv) > 1 else ""))
sys.exit(bool(wrong))
