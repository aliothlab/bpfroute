#!/usr/bin/env python3
"""check.py [KERNEL]: run the static checks of the kernel on the source.

This covers checkpatch.pl --strict, sparse, compiler warnings of W=1 and W=2,
the clang-tidy checks for the kernel and `make clang-analyzer`, function size
and formatting. Fails on every finding that is not in the file exceptions, and
on every unused exception.

KERNEL is a kernel build directory with scripts/checkpatch.pl and
scripts/Makefile.warn, by default that of the running kernel (linux-headers on
Arch Linux). In a git repository, commits that are not in the upstream branch
are checked as well.

../../android/test/style.py runs the same checks on the files there, with its own
options().
"""
import concurrent.futures, fnmatch, os, pathlib, re, subprocess, sys

here = pathlib.Path(__file__).resolve().parent
root = here.parent.parent
FORMAT = re.compile(r"^(?P<path>[^:\s][^:]*):(?P<line>\d+):(?:\d+:)? (?:warning|error): (?P<text>.*)$")
# doc/conventions.md: coding-style.rst, 6) Functions
SIZE = {"LineThreshold": 50, "VariableThreshold": 10, "ParameterThreshold": 5, "NestingThreshold": 3,
        "StatementThreshold": 100000, "BranchThreshold": 100000}
TIDY = ["linuxkernel-*", "clang-analyzer-*", "readability-function-size"]
SPARSE = ["-Wsparse-all", "-Wno-undef", "-Wno-one-bit-signed-bitfield", "-Wno-transparent-union",
          "-Wno-flexible-array-sizeof", "-Wno-ptr-subtraction-blows", "-Wno-return-void", "-Wno-unknown-attribute",
          "-fmemcpy-max-count=0"]


def run(*command, stdin=None):
    return subprocess.run([str(c) for c in command], cwd=root, input=stdin, text=True, errors="replace",
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout


def installed():
    for build in sorted(pathlib.Path("/usr/lib/modules").glob("*/build"), reverse=True):
        if (build / "scripts/checkpatch.pl").exists():
            return build
    sys.exit("scripts/checkpatch.pl not found: install linux-headers or specify the kernel build directory")


def warnings(cc):
    return run("make", "-s", "-f", here / "warn.mk", f"KERNEL={kernel}", f"CC={cc}").split()


def options(cc, path):
    """What a compiler or sparse has to know to read a file."""
    if cc == "sparse":
        return ["-gcc-base-dir", gcc_dir, "-I", os.path.dirname(path), "-I", "src", '-DVERSION="x"', '-DSHADOWSOCKS="y"',
                *(["-D__TARGET_ARCH_x86", "-D__bpf__"] if is_bpf(path) else [])]
    return ["-std=gnu23", "-iquote", "src", '-DVERSION="x"', '-DSHADOWSOCKS="y"', "-g", "-O2",
            *(["-target", "bpf"] if is_bpf(path) else [])]


def is_bpf(path):
    return path.endswith(".bpf.c")


def messages(tool, output, name=None):
    """Parse compiler output into (tool, path, line, check, text). Notes of
    clang-tidy about function size are joined with the preceding message. The
    nesting level added by do { } while (0) in macros is not counted."""
    found, last = [], None
    for line in output.splitlines():
        if m := FORMAT.match(line):
            path = os.path.normpath(m["path"])
            check = re.search(r" \[([\w.,=+-]+)\]$", m["text"])
            text = m["text"][:check.start()] if check else m["text"]
            check = check[1].removeprefix("-W").removesuffix(",-warnings-as-errors") if check else name or "error"
            last = [tool, path, int(m["line"]), check, text]
            if path.startswith("/") or path.endswith(".skel.h"):
                last = None
            else:
                found.append(last)
        elif last and last[3] == "readability-function-size" and ": note: " in line:
            last[4] += "; " + line.split(": note: ")[1]
    size = re.compile(r"; nesting level \d+ starts here \(threshold \d+\); expanded from macro '\w+'")
    for f in found:
        f[4] = size.sub("", f[4])
    return [tuple(f) for f in found if not f[4].endswith("exceeds recommended size/complexity thresholds")]


def check_patch(path):
    found = []
    for line in run(*checkpatch, "-f", path).splitlines():
        if m := re.match(r"(.*?):(\d+): \w+:(\w+): (.*)", line):
            found.append(("checkpatch", m[1], int(m[2]), m[3], m[4]))
    return found


def check_format(path):
    return [f[:3] + ("format", "not formatted according to .clang-format")
            for f in messages("clang-format", run("clang-format", "--dry-run", path))]


def check_sparse(path):
    # sparse does not support #embed, and reports standard input as -
    text = re.sub(r"^#embed .*", "0", (root / path).read_text(), flags=re.M)
    output = run("sparse", "-std=gnu17", "-I", here / "sparse", "-include", here / "sparse/prelude.h",
                 *options("sparse", path), *SPARSE, *(["-Wno-decl"] if is_bpf(path) else []), "-", stdin=text)
    return messages("sparse", re.sub(r"^-:", path + ":", output, flags=re.M), "sparse")


def check_gcc(path):
    return messages("gcc", run("gcc", *options("gcc", path), *gcc_flags, "-c", "-o", "/dev/null", path))


def check_clang(path):
    return messages("clang", run("clang", *options("clang", path), "-Wno-unknown-warning-option", *clang_flags,
                                 "-c", "-o", "/dev/null", path))


def check_tidy(path):
    options = ", ".join(f"readability-function-size.{k}: {v}" for k, v in SIZE.items())
    return messages("clang-tidy", run("clang-tidy", "-p", ".", "--quiet", f"-checks=-*,{','.join(TIDY)}",
                                      f"-config={{CheckOptions: {{{options}}}}}", path))


def check_commit(commit):
    """Check the commit message against submitting-patches.rst, as described in
    doc/conventions.md, and with checkpatch.pl."""
    name, _, message = run("git", "show", "-s", "--format=%h%n%B", commit).partition("\n")
    lines = message.rstrip().splitlines()
    found = []

    def report(line, check, text):
        found.append(("commit", name, line, check, text))

    if len(lines[0]) > 72 or ": " not in lines[0] or lines[0].endswith("."):
        report(1, "title", lines[0])
    if len(lines) < 3 or lines[1]:
        report(2, "body", "no description after the subject and an empty line")
    for number, line in enumerate(lines[1:], 2):
        if line.startswith("Fixes: "):
            m = re.fullmatch(r'Fixes: ([0-9a-f]{12}) \("(.*)"\)', line)
            if not m or run("git", "show", "-s", "--format=%s", m[1]).strip() != m[2]:
                report(number, "fixes", line)
        elif len(line) > 75 and " " in line.strip():
            report(number, "body", line)
        elif re.match(r"co-[\w-]+-by:|[\w-]+-session:|generated (with|by) ", line, re.I):
            report(number, "signature", line)
    patch = run("git", "format-patch", "-1", "--stdout", commit)
    for line in run(*checkpatch, "--no-signoff", "-", stdin=patch).splitlines():
        if m := re.match(r"-:(\d+): \w+:(COMMIT_MESSAGE|GIT_COMMIT_ID|UNKNOWN_COMMIT_ID|EMAIL_SUBJECT): (.*)", line):
            report(int(m[1]), m[2], m[3])
    return found


class Exception_:
    def __init__(self, number, words):
        self.number, self.used = number, False
        self.tool, self.path, self.check = words[:3]
        self.source = re.compile(words[3]) if len(words) > 3 else None

    def covers(self, tool, path, line, check):
        if tool != self.tool or not fnmatch.fnmatch(path, self.path) or not fnmatch.fnmatch(check, self.check):
            return False
        if self.source and not self.source.search((root / path).read_text().splitlines()[line - 1]):
            return False
        self.used = True
        return True


def read_exceptions(path):
    """TOOL PATH CHECK [REGEXP of the source line], preceded by a comment with
    the reason"""
    found, reason = [], False
    for number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            reason = False
        elif line.startswith("#"):
            reason = True
        elif not reason:
            sys.exit(f"exceptions:{number}: no reason given above")
        else:
            found.append(Exception_(number, line.split(None, 3)))
    return found


def main(build, subdirectories, known, commits=()):
    """build: kernel build directory; known: file with the exceptions"""
    global kernel, checkpatch, gcc_dir, gcc_flags, clang_flags
    if not (root / "compile_commands.json").exists():
        sys.exit("compile_commands.json not found: run make compile_commands.json")
    kernel = pathlib.Path(build).resolve() if build else installed()
    checkpatch = [kernel / "scripts/checkpatch.pl", "--no-tree", "--strict", "--terse", "--show-types", "--no-summary"]
    exceptions = read_exceptions(known)
    gcc_dir = run("gcc", "-print-file-name=").strip()
    gcc_flags, clang_flags = warnings("gcc"), warnings("clang")
    files = sorted(str(p.relative_to(root)) for pattern in subdirectories for p in root.glob(pattern)
                   if not p.name.endswith(".skel.h") and here not in p.parents)
    sources = [f for f in files if f.endswith(".c")]
    with concurrent.futures.ThreadPoolExecutor(len(os.sched_getaffinity(0))) as pool:
        jobs = [pool.submit(check, f) for check, on in (
            (check_tidy, sources), (check_clang, sources), (check_gcc, [f for f in sources if not is_bpf(f)]),
            (check_sparse, sources), (check_patch, files), (check_format, files), (check_commit, commits)) for f in on]
        found = sorted({m for job in jobs for m in job.result()}, key=lambda m: (m[1], m[2], m[0]))
    for cache in root.glob(".checkpatch-camelcase*"):
        cache.unlink()
    left = [m for m in found if m[0] == "commit" or not [e for e in exceptions if e.covers(*m[:4])]]
    unused = [e for e in exceptions if not e.used]
    for tool, path, line, check, text in left:
        print(f"{path}:{line}: {tool}: {text} [{check}]")
    for e in unused:
        print(f"{known.relative_to(root)}:{e.number}: unused exception")
    print(f"{len(files)} files and {len(commits)} commits, {len(left)} findings, {len(found) - len(left)} known")
    sys.exit(bool(left or unused))


if __name__ == "__main__":
    own = run("git", "rev-list", "--no-merges", "@{upstream}..HEAD").split()
    if not all(re.fullmatch(r"[0-9a-f]{40,64}", c) for c in own):
        own = []
    main(sys.argv[1] if len(sys.argv) > 1 else None, ["src/**/*.[ch]", "test/**/*.[ch]"], here / "exceptions", own)
