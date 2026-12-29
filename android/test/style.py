#!/usr/bin/env python3
"""style.py [KERNEL]: what ../../test/style/check.py says of the source for Android, in
the same way. The options come from compile_commands.json, see `make check-style`.

gcc and sparse read the headers of the NDK too. What these say in words that only
clang has is left out: style/prelude.h.
"""
import json, pathlib, sys

here = pathlib.Path(__file__).resolve().parent
root = here.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(root.parent / "test/style"))
import check


def commands():
    """Of each file: the headers of the NDK, and the options that say what is compiled."""
    found = {}
    for entry in json.loads((root / "compile_commands.json").read_text()):
        words, keep = entry["arguments"], []
        headers = pathlib.Path(words[0]).parent.parent / "sysroot/usr/include"
        for word, value in zip(words, words[1:] + [""]):
            # the headers have functions of their own for it, by overloading
            if word in ("-include", "-iquote", "-isystem", "-D") and not value.startswith("_FORTIFY_SOURCE"):
                keep += [word, value]
        found[entry["file"]] = headers, keep
    return found


def options(cc, path):
    # a header is only read by checkpatch.pl and clang-format
    headers, keep = compiled[path]
    if cc == "clang":
        target = ["--target=bpf"] if check.is_bpf(path) else ["--target=x86_64-linux-android37", f"--sysroot={headers.parent.parent}"]
        return ["-std=gnu23", "-O2", "-g", *target, *keep]
    words = ["-D__ANDROID__", "-nostdinc", "-isystem", check.gcc_dir + "/include", "-include", here / "style/prelude.h", *keep,
             "-isystem", headers, "-isystem", headers / "x86_64-linux-android"]
    if cc == "gcc":
        return ["-std=gnu23", "-O2", "-g", *words]
    # it knows only -I, and nothing of where the file is that comes from a pipe
    words = [{"-iquote": "-I"}.get(w, w) for w in words]
    return ["-gcc-base-dir", check.gcc_dir, "-I", pathlib.Path(path).parent, "-I", ".", *words, *(["-D__TARGET_ARCH_x86", "-D__bpf__"] if check.is_bpf(path) else [])]


if __name__ == "__main__":
    compiled = commands()
    check.root, check.options = root, options
    check.main(sys.argv[1] if len(sys.argv) > 1 else None, ["*.[ch]", "bpf/*.[ch]", "test/*.[ch]"], here / "style/exceptions")
