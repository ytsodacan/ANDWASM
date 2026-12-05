#!/usr/bin/env python3
"""Compile-check a lifted arm64 library and the arm64 runtime for wasm32, without Emscripten.

Usage: python3 recomp/arm64/wasm_check.py <lift dir (build_a64.py output with imports_gen.c)> [--work DIR]
Uses zig's clang (pip install ziglang) for wasm32-wasi with the features the real build relies on: tail calls
(-mtail-call: musttail -> return_call), atomics/bulk memory (threads, _Thread_local) and setjmp. GL and the
Emscripten-only parts are compiled out (-DANDWASM_NO_GL; no __EMSCRIPTEN__). Reports files that fail and counts
return_call instructions in the lifted code's assembly, so a missing tail-call lowering shows up here.
"""
import argparse
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FLAGS = ["-target", "wasm32-wasi", "-O2", "-w", "-mtail-call", "-matomics", "-mbulk-memory", "-mexception-handling",
         "-mllvm", "-wasm-enable-sjlj", "-D_WASI_EMULATED_MMAN", "-D_WASI_EMULATED_SIGNAL",
         "-D_WASI_EMULATED_PROCESS_CLOCKS", "-DANDWASM_NO_GL"]


def zig():
    import ziglang
    exe = os.path.join(os.path.dirname(ziglang.__file__), "zig" + (".exe" if os.name == "nt" else ""))
    return [exe] if os.path.exists(exe) else [sys.executable, "-m", "ziglang"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lift")
    ap.add_argument("--work", default=None)
    a = ap.parse_args()
    work = a.work or os.path.join(a.lift, "wasm-check")
    os.makedirs(work, exist_ok=True)
    rt = os.path.join(HERE, "runtime")
    srcs = sorted(glob.glob(os.path.join(a.lift, "gen", "*.c"))) + \
        [os.path.join(a.lift, "table.c"), os.path.join(a.lift, "imports_gen.c")] + sorted(glob.glob(os.path.join(rt, "*.c")))
    z, bad, tails = zig(), 0, 0
    for s in srcs:
        obj = os.path.join(work, os.path.basename(os.path.dirname(s)) + "_" + os.path.basename(s) + ".o")
        r = subprocess.run(z + ["cc", *FLAGS, f"-I{rt}", f"-I{a.lift}", "-c", s, "-o", obj], capture_output=True, text=True)
        if r.returncode:
            bad += 1
            print(f"FAIL {s}\n" + "\n".join(l for l in r.stderr.splitlines() if "error" in l)[:2000])
            continue
        if os.sep + "gen" + os.sep in s:     # count tail calls in the assembly (zig has no wasm disassembler)
            asm = obj[:-2] + ".s"
            subprocess.run(z + ["cc", *FLAGS, f"-I{rt}", f"-I{a.lift}", "-S", s, "-o", asm], capture_output=True)
            tails += open(asm, "rb").read().count(b"return_call") if os.path.exists(asm) else 0
    print(f"{len(srcs) - bad}/{len(srcs)} files compiled for wasm32; {tails} return_call instructions in lifted code")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
