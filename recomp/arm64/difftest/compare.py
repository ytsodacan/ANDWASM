#!/usr/bin/env python3
"""Compare reference (Unicorn) and lifted results: compare.py <calls.txt> <ref.txt> <lifted.txt>
x0 and buffers must match bit for bit, except calls through libm imports (t_flibm), whose float result may
differ by a few ulps between the Python reference and the host libm. For functions testlib.c declares void,
x0 holds leftover register contents (often a buffer address, which differs between the runners), so only
their buffers are compared."""
import os
import re
import struct
import sys
from collections import Counter

LIBM = {"t_flibm"}
VOID = set(re.findall(r"EXPORT\s+void\s+(t_\w+)\s*\(",
                      open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "testlib.c")).read()))


def close_f32(a, b):
    fa, fb = (struct.unpack("<f", struct.pack("<I", int(x, 16) & 0xFFFFFFFF))[0] for x in (a, b))
    return (fa != fa and fb != fb) or abs(int(a, 16) - int(b, 16)) <= 8 or abs(fa - fb) <= 1e-5 * max(1.0, abs(fa))


calls = [l.strip() for l in open(sys.argv[1]) if l.strip()]
ref = [l.strip() for l in open(sys.argv[2])]
lif = [l.strip() for l in open(sys.argv[3])]
bad, examples, skipped = Counter(), {}, 0
for i, c in enumerate(calls):
    name = c.split()[0]
    if i >= len(lif):
        bad[name + " (not run)"] += 1; continue
    r, l = ref[i].split(), lif[i].split()
    if r[0] == "ERR":
        skipped += 1; continue
    if name in VOID:
        r, l = r[1:], l[1:]
    ok = r == l or (name in LIBM and len(r) == len(l) and close_f32(r[0], l[0]))
    if not ok:
        bad[name] += 1; examples.setdefault(name, (i + 1, c[:140], ref[i][:140], lif[i][:140]))
print(f"{len(calls)} calls, {sum(bad.values())} mismatches, {skipped} skipped (reference error)")
for n, k in bad.most_common():
    print(f"  {k:4d}  {n}")
    ln, c, r, l = examples[n]
    print(f"        line {ln}: {c}\n        ref:    {r}\n        lifted: {l}")
sys.exit(1 if bad else 0)
