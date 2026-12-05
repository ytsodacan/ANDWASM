#!/usr/bin/env python3
"""Reference runner for AArch64 hosts: run the original .so machine code on the real CPU (native_ref.c).

Usage: run_native.py <lib.so> <tests.txt> <out.txt> [--cc CC]
Writes <out>.layout from the ELF (segments, RELA relocations, symbols, init_array), builds native_ref next to
<out> and runs it. Used by run.py instead of run_unicorn.py when the host is AArch64 — Unicorn's JIT cannot
start on macOS 26 (it writes to its MAP_JIT code buffer without pthread_jit_write_protect_np and dies with SIGBUS).
"""
import os
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = os.path.dirname(os.path.abspath(__file__))


def layout(so, path):
    elf = ELFFile(open(so, "rb"))
    L = []
    for s in elf.iter_segments():
        if s["p_type"] == "PT_LOAD":
            L.append(f"seg {s['p_vaddr']:x} {s['p_memsz']:x} {s['p_offset']:x} {s['p_filesz']:x} {s['p_flags'] & 1}")
    dynsym = elf.get_section_by_name(".dynsym")
    for sym in dynsym.iter_symbols():
        if sym.name and sym["st_shndx"] != "SHN_UNDEF":
            L.append(f"def {sym.name} {sym['st_value']:x}")
    for sym in (elf.get_section_by_name(".symtab") or dynsym).iter_symbols():
        if sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"]:
            L.append(f"fn {sym.name} {sym['st_value']:x}")
    rel = {}
    for sec in elf.iter_sections():
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                sym = dynsym.get_symbol(r["r_info_sym"]).name if r["r_info_sym"] else "-"
                rel[r["r_offset"]] = (r["r_info_type"], r["r_addend"], sym)
                L.append(f"rel {r['r_offset']:x} {r['r_info_type']} {r['r_addend'] & (2**64 - 1):x} {sym or '-'}")
    ia = elf.get_section_by_name(".init_array")
    if ia:
        for k in range(ia["sh_size"] // 8):
            off = ia["sh_addr"] + 8 * k
            t, add, _ = rel.get(off, (None, None, None))
            fn = add if t == 1027 else struct.unpack("<Q", ia.data()[8 * k:8 * k + 8])[0]
            if fn:
                L.append(f"init {fn:x}")
    open(path, "w").write("\n".join(L) + "\n")


def main():
    so, tests, out = sys.argv[1:4]
    cc = sys.argv[sys.argv.index("--cc") + 1] if "--cc" in sys.argv else os.environ.get("CC", "cc")
    lay = out + ".layout"
    layout(so, lay)
    exe = os.path.join(os.path.dirname(os.path.abspath(out)), "native_ref")
    subprocess.run([cc, "-O1", "-o", exe, os.path.join(HERE, "native_ref.c"), "-lm", "-ldl"], check=True)
    subprocess.run([exe, so, lay, tests, out], check=True)


if __name__ == "__main__":
    main()
