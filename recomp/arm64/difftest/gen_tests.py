#!/usr/bin/env python3
"""Generate differential test calls for the arm64 test library (testlib.c).

Usage: gen_tests.py <out.txt> [seed]
Each line is one call:  <name> | <args> | <buffers>
  args : 64-bit values in lowercase hex (so they never look like B<n>) separated by spaces; `B<n>` = pointer to buffer n
  bufs : hex-encoded initial contents of each buffer (`-` when none)
Both runners (run_unicorn.py on real AArch64 code, and the lifted build's harness) print `x0 <buffers hex>`
per line; compare.py checks them.
"""
import random
import struct
import sys

M64 = (1 << 64) - 1


def f2u(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def d2u(x): return struct.unpack("<Q", struct.pack("<d", x))[0]


def main():
    out = sys.argv[1]
    rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
    lines = []

    def add(name, args, bufs=()):
        a = " ".join(x if isinstance(x, str) else f"{x & M64:x}" for x in args)
        lines.append(f"{name} | {a} | {' '.join(b.hex() for b in bufs) or '-'}")

    edge = [0, 1, 2, 3, 7, 0x7F, 0x80, 0xFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x100000000,
            0x7FFFFFFFFFFFFFFF, 0x8000000000000000, M64, M64 - 1]
    def r64(): return rnd.choice(edge) if rnd.random() < 0.3 else rnd.getrandbits(64)
    def r32(): return rnd.choice(edge) & 0xFFFFFFFF if rnd.random() < 0.3 else rnd.getrandbits(32)
    fsp = [0.0, -0.0, 1.0, -1.0, 0.5, 1.5, 2.5, -2.5, 3.14159, 1e-30, 1e30, float("inf"), -float("inf"),
           float("nan"), 123456.789, -7.25, 1e-40, 16777217.0, 2147483648.0, -9.3e18, 1.8e19]
    def rf(): return rnd.choice(fsp) if rnd.random() < 0.4 else rnd.uniform(-1e6, 1e6)
    def bytes_(n): return bytes(rnd.getrandbits(8) for _ in range(n))

    for _ in range(40):
        for nm in ("t_add64", "t_mulh", "t_carry", "t_bitfield", "t_cond", "t_overflow", "t_udiv", "t_sdiv"):
            add(nm, [r64(), r64()])
        add("t_madd", [r64(), r64(), r64()])
        for nm in ("t_add32", "t_sdiv32", "t_shifts32"):
            add(nm, [r32(), r32()])
        add("t_shifts", [r64(), rnd.randrange(128)])
        for nm in ("t_bits", "t_rev", "t_iconv"):
            add(nm, [r64()])
        add("t_switch", [rnd.randrange(18), r64()])
        add("t_fnptr", [rnd.getrandbits(3), r64(), r64()])
        add("t_strings", [rnd.getrandbits(4)])
        add("t_global", [rnd.getrandbits(16)])
        add("t_args", [r64() for _ in range(8)])
        add("t_stackargs", [r64(), r64()])
        add("t_fmath", [f2u(rf()), f2u(rf())])
        add("t_dmath", [d2u(rf()), d2u(rf())])
        add("t_fcmp", [d2u(rf()), d2u(rf())])
        add("t_fsel", [d2u(rf()), d2u(rf())])
        for nm in ("t_fconv", "t_fround", "t_fabs", "t_flibm"):
            add(nm, [f2u(rf())])
    for n in range(0, 21, 4):
        add("t_fib", [n])
    for _ in range(25):
        n = rnd.randrange(0, 64)
        add("t_crc32", ["B0", n], [bytes_(64)])
        add("t_sum", ["B0", n], [bytes_(256)])
        add("t_reverse", ["B0", n], [bytes_(64)])
        add("t_copy", ["B0", "B1", n], [bytes_(72), bytes_(64)])
        add("t_sort", ["B0", n], [bytes_(256)])
        add("t_struct", ["B0"], [bytes_(40)])
        add("t_pairs", ["B0"], [bytes_(32)])
        fl = lambda k: b"".join(struct.pack("<f", rnd.uniform(-100, 100)) for _ in range(k))   # noqa: E731
        add("t_dot", ["B0", "B1", n], [fl(64), fl(64)])
        add("t_saxpy", ["B0", "B1", f2u(rnd.uniform(-3, 3)), n], [fl(64), fl(64)])
        add("t_mat4", ["B0", "B1", "B2"], [fl(4), fl(16), fl(4)])
        add("t_vadd", ["B0", "B1", "B2", n], [bytes_(256), bytes_(256), bytes_(256)])
        add("t_vmax", ["B0", n], [bytes_(64)])
        add("t_vwiden", ["B0", "B1", n], [bytes_(256), bytes_(128)])
        add("t_vsum8", ["B0", n], [bytes_(64)])
        add("t_atomic", ["B0", r64()], [bytes_(24)])
        add("t_import_ptr", ["B0", n], [bytes_(64)])
    open(out, "w").write("\n".join(lines) + "\n")
    print(f"{len(lines)} calls -> {out}")


if __name__ == "__main__":
    main()
