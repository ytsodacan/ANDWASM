#!/usr/bin/env python3
"""Recompile an arm64-v8a Android .so into C for Emscripten (AArch64 counterpart of recomp/arm/build_arm.py).

Usage: python3 -I recomp/arm64/build_a64.py <lib.so> <out_dir> [--name libg] [--lib dep.so ...] [--stub SYM=VAL] [--wrap SYM]
--lib adds a shared library the game library links against (e.g. libc++_shared.so) to the same image;
imports between them are bound at build time (elf_a64.load_all).
Writes: <out>/gen/*.c (lifted functions), funcs.h, table.c (dispatch, relocations, imports),
        <name>.img (flat memory image), report.txt (unsupported instruction census).
"""
import argparse, bisect, collections, os, sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elf_a64
from lift_a64 import FuncLifter

CHUNK = 300
MAX_FUNC = int(os.environ.get("MAX_FUNC_BYTES", str(4 << 20)))


def symbol_addrs(image, names):
    st = image.elf.get_section_by_name(".symtab") or image.elf.get_section_by_name(".dynsym")
    out = {}
    if st:
        for sym in st.iter_symbols():
            if sym.name in names and sym["st_value"]:
                out[sym.name] = sym["st_value"]
    return out


class Program:
    def __init__(self, image):
        self.image = image
        lo, hi = image.text
        self.starts = {s: e for s, (e, _) in image.funcs.items() if self._in_code(s)}
        self.split = set()
        self.missing = set()
        self.finish()
        self.code_ptrs = set()
        for typ, off, name, val, add in image.relocs:
            v = self.reloc_value(typ, off, val, add)
            if v and self._in_code(v):
                self.code_ptrs.add(v)
        wnames = {n for n in os.environ.get("ANDWASM_WRAPS", "").split(";") if n}
        self.wraps = set(symbol_addrs(image, wnames).values())
        want = dict(kv.split("=", 1) for kv in os.environ.get("ANDWASM_STUBS", "").split(";") if "=" in kv)
        self.stubs = {a: int(want[n], 0) for n, a in symbol_addrs(image, set(want)).items()}

    def _in_code(self, a):
        return any(lo <= a < hi for lo, hi in self.image.exec_ranges) and a % 4 == 0 and a not in self.image.plt

    def reloc_value(self, typ, off, val, add):
        """Image offset a relocation makes the slot point to (code pointer candidates), or 0."""
        if typ == elf_a64.R_AARCH64_RELATIVE:
            return add if add is not None else self.image.u64(off)
        if typ in (elf_a64.R_AARCH64_ABS64, elf_a64.R_AARCH64_GLOB_DAT) and val:
            return val + (add or 0)
        return 0

    def finish(self):
        lo, hi = self.image.text
        srt = sorted(self.starts)
        for a, b in zip(srt, srt[1:]):
            if not self.starts[a] or self.starts[a] > b:
                self.starts[a] = b
        if srt and not self.starts[srt[-1]]:
            self.starts[srt[-1]] = next((h for l, h in self.image.exec_ranges if l <= srt[-1] < h), hi)
        for a in srt:
            # a function never runs past the executable section it starts in (with several libraries in one
            # image, the next start can be in the next library, past this one's data)
            sec_end = next((h for l, h in self.image.exec_ranges if l <= a < h), None)
            if sec_end and self.starts[a] > sec_end:
                self.starts[a] = sec_end
            if self.starts[a] - a > MAX_FUNC:
                self.starts[a] = a + MAX_FUNC
        self.sorted = srt

    def covered(self, a):
        i = bisect.bisect_right(self.sorted, a) - 1
        return i >= 0 and self.sorted[i] <= a < self.starts[self.sorted[i]]

    def add_pointer_functions(self):
        cands = set(self.image.init_array) | self.code_ptrs
        new = inside = 0
        for t in cands:
            if self._in_code(t) and t not in self.starts:
                if self.covered(t):
                    inside += 1          # computed-goto label inside a function: handled by the lifter
                    continue
                self.starts[t] = 0
                new += 1
        self.finish()
        return new, inside

    def add_calls(self, targets):
        """Direct branch/call targets that are not function starts become entries. A target inside another
        function splits it; the first part then falls through into the second as a tail call, with the
        flags carried in g_nzcv."""
        n = 0
        for t in targets:
            if self._in_code(t) and t not in self.starts and self.image.kind_at(t) != "d":
                if self.covered(t):
                    self.split.add(t)
                self.starts[t] = 0
                n += 1
        self.finish()
        return n

    def call_expr(self, t, tail=True):
        plt = self.image.plt.get(t)
        if plt:
            name, val, got = plt
            if name in ("setjmp", "_setjmp", "sigsetjmp"):
                return "if(!setjmp(*rt_setjmp_slot((uint32_t)g_x[0]))) g_x[0]=0;"
            if val and val in self.starts:
                return f"F_{val:X}();"
            if not val:
                return f"imp_{name}();"
        if t in self.starts:
            if t in self.split:
                return f"g_nzcv=(n<<3)|(z<<2)|(c<<1)|v; g_lr0={'lr0' if tail else 'x30'}; F_{t:X}();"
            return f"F_{t:X}();"
        t &= 0xFFFFFFFF                     # out-of-image targets (data decoded as code) wrap like guest addresses
        self.missing.add(t)
        return f"rt_dispatch(B+0x{t:X}u);"


_PROG = None


def _init_worker(path, starts, split, missing_env):
    global _PROG
    _PROG = Program(elf_a64.load_all(path))
    _PROG.starts = starts
    _PROG.split = split
    _PROG.sorted = sorted(starts)


def lift_chunk(chunk):
    prog = _PROG
    prog.missing = set()
    out, uns = [], []
    for s in chunk:
        if s in prog.stubs:
            out.append(f"void F_{s:X}(void){{ RT_TRACE(0x{s:X}u); g_x[0]=0x{prog.stubs[s] & 0xFFFFFFFFFFFFFFFF:X}ull; }}")
            continue
        fl = FuncLifter(prog, s, prog.starts[s])
        text = fl.lift()
        if s in prog.wraps:
            out.append(text.replace(f"void F_{s:X}(void){{", f"void F_{s:X}_orig(void){{", 1))
            out.append(f"void hook_{s:X}(void);\nvoid F_{s:X}(void){{ hook_{s:X}(); }}")
        else:
            out.append(text)
        uns += fl.unsupported
    return "\n\n".join(out), uns, prog.missing


def write_if_changed(path, text):
    try:
        if open(path).read() == text:
            return False
    except FileNotFoundError:
        pass
    with open(path, "w") as f:
        f.write(text)
    return True


def lift_all(a, prog, write=True, only=None):
    funcs = prog.sorted if only is None else sorted(only)
    chunks = [funcs[i:i + CHUNK] for i in range(0, len(funcs), CHUNK)]
    census = collections.Counter(); examples = {}; missing = set()
    with ProcessPoolExecutor(initializer=_init_worker, initargs=([a.so] + a.lib, prog.starts, prog.split, None)) as ex:
        for n, (src, uns, miss) in enumerate(ex.map(lift_chunk, chunks)):
            if write:
                write_if_changed(f"{a.out}/gen/f{n:03d}.c", '#include "rt.h"\n#include "funcs.h"\n\n' + src + "\n")
            for ip, mn, why in uns:
                census[(mn, why)] += 1; examples.setdefault((mn, why), ip)
            missing |= miss
    return census, examples, missing, len(chunks)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("so"); ap.add_argument("out"); ap.add_argument("--name", default="libg")
    ap.add_argument("--lib", action="append", default=[], help="extra shared library to place in the same image")
    ap.add_argument("--stub", action="append", default=[], help="SYMBOL=VALUE: replace a function with `return VALUE`")
    ap.add_argument("--wrap", action="append", default=[], help="SYMBOL: call host hook_<addr>() instead (it can call F_<addr>_orig)")
    a = ap.parse_args()
    if a.wrap:
        os.environ["ANDWASM_WRAPS"] = ";".join(a.wrap)
    if a.stub:
        os.environ["ANDWASM_STUBS"] = ";".join(a.stub)
    img = elf_a64.load_all([a.so] + a.lib)
    if a.lib:
        print(f"libraries: {', '.join(os.path.basename(x) for x in [a.so] + a.lib)}; combined image 0x{img.size:X} bytes")
    prog = Program(img)
    ptrs, inside = prog.add_pointer_functions()
    print(f"symbol/eh_frame functions: {len(img.funcs)}; pointer-discovered: {ptrs} ({inside} inside existing functions)")
    if a.stub:
        print(f"stubbed functions: {len(prog.stubs)} of {len(a.stub)} requested")
    os.makedirs(f"{a.out}/gen", exist_ok=True)

    census, examples, missing, nchunks = lift_all(a, prog, write=False)
    total_added = 0
    for rnd in range(12):
        before = dict(prog.starts)
        added = prog.add_calls(missing)
        total_added += added
        new = {s_ for s_ in prog.starts if before.get(s_) != prog.starts[s_]}
        print(f"  discovery round {rnd + 1}: {added} new functions")
        if not new:
            break
        _, _, missing, _ = lift_all(a, prog, write=False, only=new)
    print(f"call-target functions added: {total_added} ({len(prog.split)} split existing functions)")
    census, examples, missing, nchunks = lift_all(a, prog, write=True)
    for f_ in os.listdir(f"{a.out}/gen"):
        if f_.startswith("f") and f_.endswith(".c") and int(f_[1:-2]) >= nchunks:
            os.remove(f"{a.out}/gen/{f_}")
    funcs = prog.sorted
    print(f"functions: {len(funcs)}; imports: {len(img.imports)}; unresolved call targets: {len(missing)}")

    mem = bytearray(img.size)
    for va, data, msz in img.segments:
        mem[va:va + len(data)] = data
    open(f"{a.out}/{a.name}.img", "wb").write(mem)

    with open(f"{a.out}/funcs.h", "w") as f:
        f.write("#pragma once\n" + "".join(f"void F_{s:X}(void);\n" for s in funcs))
        f.write("".join(f"void F_{s:X}_orig(void);\n" for s in sorted(prog.wraps)))
        f.write("".join(f"void imp_{n}(void);\n" for n in img.imports))

    imports = img.imports
    imp_idx = {n: i for i, n in enumerate(imports)}
    with open(f"{a.out}/table.c", "w") as f:
        f.write('#include "rt.h"\n#include "funcs.h"\n\n')
        f.write(f"const uint32_t IMAGE_SIZE=0x{img.size:X}u;\nconst char IMAGE_NAME[]=\"{a.name}.img\";\n")
        f.write(f"const uint32_t FUNC_COUNT={len(funcs)};\n")
        f.write("const uint32_t FUNC_ADDR[]={" + (",".join(f"0x{s:X}u" for s in funcs) or "0") + "};\n")
        f.write("void (*const FUNC_PTR[])(void)={" + (",".join(f"F_{s:X}" for s in funcs) or "0") + "};\n")
        rel = []
        for typ, off, name, val, add in img.relocs:
            has_add = 0 if add is None else 1
            imp = imp_idx[name] if (name is not None and name in imp_idx and val == 0) else -1
            rel.append(f"{{{typ},0x{off:X}u,0x{val:X}ull,{add or 0}ll,{imp},{has_add}}}")
        f.write(f"const uint32_t RELOC_COUNT={len(rel)};\nconst reloc_t RELOCS[]={{" + (",".join(rel) or "{0}") + "};\n")
        f.write(f"const uint32_t INIT_COUNT={len(img.init_array)};\n")
        f.write("const uint32_t INIT_ARRAY[]={" + (",".join(f"0x{v:X}u" for v in img.init_array) or "0") + "};\n")
        f.write(f"const uint32_t IMPORT_COUNT={len(imports)};\n")
        f.write("const char *const IMPORT_NAME[]={" + (",".join(f'"{n}"' for n in imports) or "0") + "};\n")
        for n in imports:
            f.write(f'__attribute__((weak)) void imp_{n}(void){{ rt_missing_import("{n}"); }}\n')
        f.write("void (*const IMPORT_FN[])(void)={" + (",".join(f"imp_{n}" for n in imports) or "0") + "};\n")
        exp = sorted(img.exports.items())
        f.write(f"const uint32_t EXPORT_COUNT={len(exp)};\n")
        f.write("const export_t EXPORTS[]={" + (",".join(f'{{"{k}",0x{v:X}u}}' for k, v in exp) or "{0}") + "};\n")

    total = sum(census.values())
    rep = [f"functions {len(funcs)}", f"unsupported sites {total}"]
    rep += [f"{c:6d}  {mn:12s} {why:40s} e.g. 0x{examples[(mn, why)]:X}" for (mn, why), c in census.most_common()]
    open(f"{a.out}/report.txt", "w").write("\n".join(rep) + "\n")
    print("\n".join(rep[:60]))


if __name__ == "__main__":
    main()
