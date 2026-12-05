#!/usr/bin/env python3
"""Reference runner: execute the calls from gen_tests.py on an AArch64 CPU model (Unicorn) and print
`x0 <buffers>` per call.

Usage: run_unicorn.py <lib.so> <tests.txt> <out.txt>
Relocations are applied here with pyelftools (RELA only: link the reference library without packed
relocations), independently of recomp/arm64/elf_a64.py. Imports are emulated in Python.
"""
import math
import struct
import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import *

UB = 0x10000000          # image base
IMP = 0x0F000000         # import stubs (16 bytes each)
STACK = 0x0E000000       # stack (1 MB)
BUF = 0x0D000000         # call buffers (4 KB each)
RET = 0x0C000000         # magic return address
M64 = (1 << 64) - 1


def f32(x):
    try:
        return struct.unpack("<f", struct.pack("<f", x))[0]
    except OverflowError:
        return math.copysign(float("inf"), x)


def safe(fn, *a):
    try:
        return fn(*a)
    except (ValueError, OverflowError, ZeroDivisionError):
        return float("nan")


def main():
    so, tests, out = sys.argv[1], sys.argv[2], sys.argv[3]
    elf = ELFFile(open(so, "rb"))
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    try:
        from unicorn.arm64_const import UC_CPU_ARM64_MAX
        uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)     # v8.x with LSE atomics
    except Exception:
        pass
    top = max(s["p_vaddr"] + s["p_memsz"] for s in elf.iter_segments() if s["p_type"] == "PT_LOAD")
    uc.mem_map(UB, (top + 0xFFFF) & ~0xFFFF)
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            uc.mem_write(UB + seg["p_vaddr"], seg.data())
    for base, sz in ((IMP, 0x100000), (STACK, 0x100000), (BUF, 0x100000), (RET, 0x1000)):
        uc.mem_map(base, sz)

    dynsym = elf.get_section_by_name(".dynsym")
    symaddr = {s.name: s["st_value"] for s in (elf.get_section_by_name(".symtab") or dynsym).iter_symbols()
               if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]}
    imports, imp_addr = {}, {}

    def import_addr(name):
        if name not in imp_addr:
            a = IMP + 16 * len(imports)
            imports[a] = name
            imp_addr[name] = a
        return imp_addr[name]

    for sec in elf.iter_sections():
        if not isinstance(sec, RelocationSection):
            continue
        for r in sec.iter_relocations():
            t, off, add = r["r_info_type"], r["r_offset"], r["r_addend"]
            sym = dynsym.get_symbol(r["r_info_sym"]) if r["r_info_sym"] else None
            s = 0
            if sym is not None:
                s = import_addr(sym.name) if sym["st_shndx"] == "SHN_UNDEF" else UB + sym["st_value"]
            if t == 1027:                       # RELATIVE
                v = UB + add
            elif t == 257:                      # ABS64
                v = s + add
            elif t in (1025, 1026):             # GLOB_DAT / JUMP_SLOT
                v = s + add
            else:
                raise SystemExit(f"reloc type {t}")
            uc.mem_write(UB + off, struct.pack("<Q", v & M64))

    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 0x300000)      # FP/SIMD on

    state = {"err": None}
    F = lambda u, k: struct.unpack("<f", bytes(u.reg_read(UC_ARM64_REG_Q0 + k).to_bytes(16, "little")[:4]))[0]  # noqa: E731
    D = lambda u, k: struct.unpack("<d", bytes(u.reg_read(UC_ARM64_REG_Q0 + k).to_bytes(16, "little")[:8]))[0]  # noqa: E731

    def retf(u, x): u.reg_write(UC_ARM64_REG_Q0, struct.unpack("<I", struct.pack("<f", f32(x)))[0])
    def retd(u, x): u.reg_write(UC_ARM64_REG_Q0, struct.unpack("<Q", struct.pack("<d", x))[0])

    def on_import(u, addr, size, _):
        name = imports.get(addr)
        if name is None:
            return
        x = [u.reg_read(UC_ARM64_REG_X0 + k) for k in range(3)]
        if name == "memcpy" or name == "memmove":
            if x[2]: u.mem_write(x[0], bytes(u.mem_read(x[1], x[2])))
        elif name == "memset":
            if x[2]: u.mem_write(x[0], bytes([x[1] & 0xFF]) * x[2])
        elif name == "sinf": retf(u, safe(math.sin, F(u, 0)))
        elif name == "cos": retd(u, safe(math.cos, D(u, 0)))
        elif name == "sqrt": retd(u, safe(math.sqrt, D(u, 0)))
        else:
            state["err"] = f"import {name}"
            u.emu_stop(); return
        u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_X30))

    uc.hook_add(UC_HOOK_CODE, on_import, begin=IMP, end=IMP + 0x100000)

    def call(addr, args):
        sp = STACK + 0x100000 - 0x1000
        for k in range(31):
            uc.reg_write(UC_ARM64_REG_X0 + k if k < 29 else (UC_ARM64_REG_X29 if k == 29 else UC_ARM64_REG_X30), 0)
        for k, v in enumerate(args[:8]):
            uc.reg_write(UC_ARM64_REG_X0 + k, v & M64)
        uc.reg_write(UC_ARM64_REG_SP, sp)
        uc.reg_write(UC_ARM64_REG_X30, RET)
        state["err"] = None
        try:
            uc.emu_start(addr, RET, timeout=10_000_000, count=50_000_000)
        except UcError as e:
            state["err"] = f"uc {e} pc={uc.reg_read(UC_ARM64_REG_PC) - UB:x}"
        return uc.reg_read(UC_ARM64_REG_X0)

    ia = elf.get_section_by_name(".init_array")
    if ia:
        for k in range(ia["sh_size"] // 8):
            fn = struct.unpack("<Q", uc.mem_read(UB + ia["sh_addr"] + 8 * k, 8))[0]
            if fn:
                call(fn, [])

    outs = []
    for line in open(tests):
        if not line.strip():
            continue
        head, args, bufs = [p.strip() for p in line.split("|")]
        name = head.split()[0]
        bufs = [] if bufs == "-" else [bytes.fromhex(b) for b in bufs.split()]
        vals = [BUF + 0x1000 * int(a[1:]) if a.startswith("B") else int(a, 16) for a in args.split()]
        for k, b in enumerate(bufs):
            uc.mem_write(BUF + 0x1000 * k, b + bytes(0x1000 - len(b)))
        r = call(UB + symaddr[name], vals)
        if state["err"]:
            outs.append(f"ERR {state['err']}"); continue
        outs.append(" ".join([f"{r:016x}"] + [bytes(uc.mem_read(BUF + 0x1000 * k, len(b))).hex() for k, b in enumerate(bufs)]))
    open(out, "w").write("\n".join(outs) + "\n")
    print(f"{len(outs)} results -> {out} ({sum(1 for o in outs if o.startswith('ERR'))} errors)")


if __name__ == "__main__":
    main()
