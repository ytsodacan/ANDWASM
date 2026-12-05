#!/usr/bin/env python3
"""End-to-end arm64 lifter check: compile testlib.c for AArch64, lift it, build the lifted C natively and
compare every call against Unicorn running the original machine code.

Usage: python3 recomp/arm64/difftest/run.py [--work DIR] [--seed N] [--cflags="-O2 ..."] [--cpu generic+lse]
Needs: pip install capstone unicorn pyelftools ziglang   (zig provides the AArch64 compiler and ld.lld)
       a host C compiler (cc / clang)
The reference library is linked without packed relocations and relocated by run_unicorn.py itself; the lifted
one uses Android packed relocations (APS2 + RELR), so the comparison also checks recomp/arm64/elf_a64.py.
"""
import argparse
import glob
import os
import platform
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
A64 = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(A64))


def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def zig():
    import ziglang
    exe = os.path.join(os.path.dirname(ziglang.__file__), "zig" + (".exe" if os.name == "nt" else ""))
    return [exe] if os.path.exists(exe) else [sys.executable, "-m", "ziglang"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", default=os.path.join(ROOT, "build", "arm64-difftest"))
    ap.add_argument("--seed", default="1")
    ap.add_argument("--cflags", default="-O2", help="flags for compiling testlib.c for AArch64")
    ap.add_argument("--cpu", default="", help="zig -mcpu value, e.g. generic+lse to emit LSE atomics")
    ap.add_argument("--ref", choices=("auto", "native", "unicorn"), default="auto",
                    help="reference: run the original code on this CPU (AArch64 hosts) or in Unicorn")
    a = ap.parse_args()
    w = a.work
    shutil.rmtree(w, ignore_errors=True)
    os.makedirs(w)
    z = zig()
    cpu = [f"-mcpu={a.cpu}"] if a.cpu else []
    run(z + ["cc", "-target", "aarch64-linux-musl", *a.cflags.split(), *cpu, "-ffixed-x18", "-fno-sanitize=all", "-fPIC", "-c", "-o", f"{w}/testlib.o",
             os.path.join(HERE, "testlib.c")])
    run(z + ["ld.lld", "-shared", "--pack-dyn-relocs=android+relr", "-o", f"{w}/testlib.so", f"{w}/testlib.o"])
    # code and data on separate 64 KB-aligned pages, so the native reference can map code MAP_JIT and data RW
    run(z + ["ld.lld", "-shared", "-z", "separate-loadable-segments", "-o", f"{w}/testlib_ref.so", f"{w}/testlib.o"])
    run([sys.executable, os.path.join(A64, "build_a64.py"), f"{w}/testlib.so", f"{w}/lift", "--name", "testlib"])
    run([sys.executable, os.path.join(A64, "gen_imports.py"), f"{w}/lift/imports_gen.c"])
    cc = os.environ.get("CC", "cc")
    srcs = sorted(glob.glob(f"{w}/lift/gen/*.c")) + [f"{w}/lift/table.c", f"{w}/lift/imports_gen.c",
                                                      os.path.join(A64, "runtime", "rt.c"), os.path.join(HERE, "harness.c")]
    run([cc, "-O1", "-w", "-DANDWASM_NATIVE", "-DANDWASM_NO_GL", f"-I{A64}/runtime", f"-I{w}/lift", *srcs,
         "-lm", "-lpthread", "-o", f"{w}/harness"])
    run([sys.executable, os.path.join(HERE, "gen_tests.py"), f"{w}/calls.txt", a.seed])
    ref = a.ref if a.ref != "auto" else ("native" if platform.machine().lower() in ("arm64", "aarch64") else "unicorn")
    run([sys.executable, os.path.join(HERE, f"run_{ref}.py"), f"{w}/testlib_ref.so", f"{w}/calls.txt", f"{w}/ref.txt"])
    run([f"{w}/harness", f"{w}/lift/testlib.img", f"{w}/calls.txt", f"{w}/lifted.txt"])
    r = subprocess.run([sys.executable, os.path.join(HERE, "compare.py"), f"{w}/calls.txt", f"{w}/ref.txt", f"{w}/lifted.txt"])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
