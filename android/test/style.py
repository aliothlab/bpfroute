#!/usr/bin/env python3
"""style.py [KERNEL]: runs the checks of ../../test/style/check.py on the
source for Android. The options are taken from compile_commands.json, see `make
check-style`. gcc and sparse also read the headers of the NDK, so findings
caused by extensions of clang are ignored, see style/prelude.h."""
import json, pathlib, sys

here = pathlib.Path(__file__).resolve().parent
root = here.parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(root.parent / "test/style"))
import check


def commands():
    """Options of each file: headers of the NDK, and macros."""
    found = {}
    for entry in json.loads((root / "compile_commands.json").read_text()):
        words, keep = entry["arguments"], []
        headers = pathlib.Path(words[0]).parent.parent / "sysroot/usr/include"
        for word, value in zip(words, words[1:] + [""]):
            # the headers of Android implement it by function overloading
            if word in ("-include", "-iquote", "-isystem", "-D") and not value.startswith("_FORTIFY_SOURCE"):
                keep += [word, value]
        found[entry["file"]] = headers, keep
    return found


def options(cc, path):
    # headers are only checked by checkpatch.pl and clang-format
    headers, keep = compiled[path]
    if cc == "clang":
        target = ["--target=bpf"] if check.is_bpf(path) else ["--target=x86_64-linux-android37", f"--sysroot={headers.parent.parent}"]
        return ["-std=gnu23", "-O2", "-g", *target, *keep]
    words = ["-D__ANDROID__", "-nostdinc", "-isystem", check.gcc_dir + "/include", "-include", here / "style/prelude.h", *keep,
             "-isystem", headers, "-isystem", headers / "x86_64-linux-android"]
    if cc == "gcc":
        return ["-std=gnu23", "-O2", "-g", *words]
    # sparse only supports -I, and does not know the directory of a file read
    # from stdin
    words = [{"-iquote": "-I"}.get(w, w) for w in words]
    return ["-gcc-base-dir", check.gcc_dir, "-I", pathlib.Path(path).parent, "-I", ".", *words, *(["-D__TARGET_ARCH_x86", "-D__bpf__"] if check.is_bpf(path) else [])]


if __name__ == "__main__":
    compiled = commands()
    check.root, check.options = root, options
    check.main(sys.argv[1] if len(sys.argv) > 1 else None, ["*.[ch]", "bpf/*.[ch]", "test/*.[ch]"], here / "style/exceptions")
