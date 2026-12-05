#!/usr/bin/env python3
"""arm64 runtime test: compile rttest.c for AArch64 (Linux) against a second library (rtdep.c), lift both into
one image (build_a64.py --lib), link it with the whole hand-written runtime
(recomp/arm64/runtime) natively and run its self-checking r_* exports.

Usage: python3 recomp/arm64/difftest/run_rt.py [--work DIR] [--cflags="-O2 ..."]
Needs: pip install pyelftools capstone ziglang, and a host C compiler (cc / clang). Exits non-zero on failure.
"""
import argparse
import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
A64 = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(A64))
sys.path.insert(0, HERE)
from run import run, zig   # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.path.join(ROOT, "build", "arm64-rttest"))
    ap.add_argument("--cflags", default="-O2")
    a = ap.parse_args()
    w = a.work
    shutil.rmtree(w, ignore_errors=True)
    os.makedirs(f"{w}/files")
    z = zig()
    run(z + ["cc", "-target", "aarch64-linux-musl", *a.cflags.split(), "-ffixed-x18", "-fno-sanitize=all", "-fPIC",
             "-c", "-o", f"{w}/rttest.o", os.path.join(HERE, "rttest.c")])
    run(z + ["cc", "-target", "aarch64-linux-musl", *a.cflags.split(), "-ffixed-x18", "-fno-sanitize=all", "-fPIC",
             "-c", "-o", f"{w}/rtdep.o", os.path.join(HERE, "rtdep.c")])
    run(z + ["ld.lld", "-shared", "--pack-dyn-relocs=android+relr", "-soname", "librtdep.so", "-o", f"{w}/librtdep.so",
             f"{w}/rtdep.o"])
    run(z + ["ld.lld", "-shared", "--pack-dyn-relocs=android+relr", "-o", f"{w}/rttest.so", f"{w}/rttest.o",
             f"{w}/librtdep.so"])
    run([sys.executable, os.path.join(A64, "build_a64.py"), f"{w}/rttest.so", f"{w}/lift", "--name", "rttest",
         "--lib", f"{w}/librtdep.so"])
    run([sys.executable, os.path.join(A64, "gen_imports.py"), f"{w}/lift/imports_gen.c"])
    cc = os.environ.get("CC", "cc")
    rt = [f for f in sorted(glob.glob(os.path.join(A64, "runtime", "*.c"))) if not f.endswith("main.c")]
    srcs = sorted(glob.glob(f"{w}/lift/gen/*.c")) + [f"{w}/lift/table.c", f"{w}/lift/imports_gen.c", *rt,
                                                      os.path.join(HERE, "rt_harness.c")]
    run([cc, "-O1", "-w", "-DANDWASM_NATIVE", "-DANDWASM_NO_GL", f"-I{A64}/runtime", f"-I{w}/lift", *srcs,
         "-lm", "-lpthread", "-o", f"{w}/rt_harness"])
    r = subprocess.run([f"{w}/rt_harness", f"{w}/lift/rttest.img", f"{w}/files"])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
