"""ELF64 AArch64 (arm64-v8a) loader: image layout, relocations, imports, functions.

Counterpart of recomp/arm/elf_arm.py. Differences that matter on arm64:
- Relocations are RELA (explicit addends) and modern NDK builds pack them: Android `APS2` packed
  relocations (SHT_ANDROID_RELA) and/or RELR relative relocations. All three forms are decoded here.
- There is no .ARM.exidx; stripped libraries are covered by the .eh_frame FDEs instead (every function
  compiled with unwind tables, which the NDK enables by default, has one).
- Mapping symbols are $x (code) and $d (data). There is no Thumb mode, so `funcs` values are (end, False).
"""
import bisect, struct
from dataclasses import dataclass, field
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

R_AARCH64_NONE, R_AARCH64_ABS64 = 0, 257
R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE = 1025, 1026, 1027
R_AARCH64_TLS_TPREL64, R_AARCH64_TLSDESC, R_AARCH64_IRELATIVE = 1030, 1031, 1032
SHT_RELR, SHT_ANDROID_REL, SHT_ANDROID_RELA, SHT_ANDROID_RELR = 19, 0x60000001, 0x60000002, 0x6FFFFF00


@dataclass
class Image:
    path: str
    size: int = 0
    segments: list = field(default_factory=list)   # (vaddr, file bytes, memsz)
    relocs: list = field(default_factory=list)     # (type, offset, symname|None, symvalue, addend)
    imports: list = field(default_factory=list)
    exports: dict = field(default_factory=dict)
    funcs: dict = field(default_factory=dict)      # start -> (end or 0, False)
    maps: list = field(default_factory=list)       # sorted (addr, 'x'|'d')
    init_array: list = field(default_factory=list)
    text: tuple = (0, 0)
    exec_ranges: list = field(default_factory=list)  # executable PT_LOAD ranges
    plt: dict = field(default_factory=dict)        # PLT stub address -> (symbol name, defined value or 0, GOT slot)
    plt_range: tuple = (0, 0)
    elf: object = None

    def read(self, addr, n):
        for va, data, mem in self.segments:
            if va <= addr < va + mem:
                chunk = data[addr - va: addr - va + n]
                return chunk.ljust(n, b"\0")
        return b"\0" * n

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def u64(self, addr):
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def kind_at(self, addr):
        """Mapping-symbol kind covering addr ('x' code, 'd' data) or None."""
        i = bisect.bisect_right(self._map_addrs, addr) - 1
        return self.maps[i][1] if i >= 0 else None

    def is_code(self, addr):
        return any(lo <= addr < hi for lo, hi in self.exec_ranges) and self.kind_at(addr) != "d"

    def regions(self, start, end):
        """Code regions [(lo, hi)] inside [start, end), skipping $d data islands."""
        out = []
        i = bisect.bisect_right(self._map_addrs, start) - 1
        cur = self.maps[i][1] if i >= 0 else "x"
        pos, j = start, bisect.bisect_right(self._map_addrs, start)
        while pos < end:
            nxt = self.maps[j][0] if j < len(self.maps) and self.maps[j][0] < end else end
            if cur != "d" and nxt > pos:
                out.append((pos, nxt))
            if nxt >= end:
                break
            pos, cur = nxt, self.maps[j][1]
            j += 1
        return out


# ------------------------------------------------------------------ packed relocations
def _sleb(data, pos):
    result = shift = 0
    while True:
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            if b & 0x40:
                result -= 1 << shift
            return result, pos


def decode_aps2(data):
    """Android packed relocations ('APS2' + SLEB128 groups) -> [(r_offset, r_info, r_addend)]."""
    if data[:4] != b"APS2":
        raise ValueError("not an APS2 packed relocation section")
    pos = 4
    count, pos = _sleb(data, pos)
    offset, pos = _sleb(data, pos)
    info = addend = 0
    out = []
    while len(out) < count:
        gsize, pos = _sleb(data, pos)
        gflags, pos = _sleb(data, pos)
        by_info, by_delta, by_addend, has_addend = gflags & 1, gflags & 2, gflags & 4, gflags & 8
        if by_delta:
            delta, pos = _sleb(data, pos)
        if by_info:
            info, pos = _sleb(data, pos)
        if has_addend and by_addend:
            d, pos = _sleb(data, pos); addend += d
        elif not has_addend:
            addend = 0
        for _ in range(gsize):
            if by_delta:
                offset += delta
            else:
                d, pos = _sleb(data, pos); offset += d
            if not by_info:
                info, pos = _sleb(data, pos)
            if has_addend and not by_addend:
                d, pos = _sleb(data, pos); addend += d
            out.append((offset & 0xFFFFFFFFFFFFFFFF, info & 0xFFFFFFFFFFFFFFFF, addend))
    return out


def decode_relr(data):
    """RELR: addresses that get the load base added (64-bit entries, bitmap-compressed)."""
    out, base = [], 0
    for (w,) in struct.iter_unpack("<Q", data):
        if not w & 1:
            out.append(w); base = w + 8
        else:
            b = w >> 1
            for k in range(63):
                if b & (1 << k):
                    out.append(base + 8 * k)
            base += 63 * 8
    return out


# ------------------------------------------------------------------ loader
def load(path) -> Image:
    f = ELFFile(open(path, "rb"))
    assert f["e_machine"] == "EM_AARCH64", "only 64-bit ARM (AArch64) ELF supported here"
    img = Image(path=path, elf=f)
    top = 0
    for seg in f.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            img.segments.append((seg["p_vaddr"], seg.data(), seg["p_memsz"]))
            top = max(top, seg["p_vaddr"] + seg["p_memsz"])
            if seg["p_flags"] & 1:
                img.exec_ranges.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"]))
    img.size = (top + 0xFFFF) & ~0xFFFF
    assert img.size < (1 << 31), "image larger than 2 GB cannot live in wasm32 memory"

    dynsym = f.get_section_by_name(".dynsym")
    imports = set()
    for s in dynsym.iter_symbols():
        if not s.name:
            continue
        if s["st_shndx"] == "SHN_UNDEF":
            imports.add(s.name)
        elif s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT", "STT_GNU_IFUNC"):
            img.exports[s.name] = s["st_value"]
    img.imports = sorted(imports)

    def sym_of(idx):
        if not idx:
            return None, 0
        sym = dynsym.get_symbol(idx)
        return sym.name, (0 if sym["st_shndx"] == "SHN_UNDEF" else sym["st_value"])

    for sec in f.iter_sections():
        st = sec["sh_type"]
        if isinstance(sec, RelocationSection) and st in ("SHT_RELA", "SHT_REL") and sec["sh_link"]:
            if f.get_section(sec["sh_link"]).name != ".dynsym":
                continue                                    # static-link leftovers (.rela.debug_*)
            for r in sec.iter_relocations():
                name, val = sym_of(r["r_info_sym"])
                img.relocs.append((r["r_info_type"], r["r_offset"], name, val, r.entry.get("r_addend", 0)))
        elif st in (SHT_ANDROID_RELA, SHT_ANDROID_REL, "SHT_ANDROID_RELA", "SHT_ANDROID_REL"):
            for off, info, add in decode_aps2(sec.data()):
                name, val = sym_of(info >> 32)
                img.relocs.append((info & 0xFFFFFFFF, off, name, val, add))
        elif st in (SHT_RELR, SHT_ANDROID_RELR, "SHT_RELR", "SHT_ANDROID_RELR"):
            for off in decode_relr(sec.data()):
                img.relocs.append((R_AARCH64_RELATIVE, off, None, 0, None))   # addend None: implicit (in place)

    # Functions and mapping symbols.
    maps = []
    for tab in (f.get_section_by_name(".symtab"), dynsym):
        if not tab:
            continue
        for s in tab.iter_symbols():
            if s["st_shndx"] in ("SHN_UNDEF", "SHN_ABS"):
                continue
            n = s.name
            if n[:2] in ("$x", "$d") and (len(n) == 2 or n[2] == "."):
                maps.append((s["st_value"], n[1]))
                continue
            if s["st_info"]["type"] in ("STT_FUNC", "STT_GNU_IFUNC") and s["st_value"]:
                start = s["st_value"]
                end = start + s["st_size"] if s["st_size"] else 0
                old = img.funcs.get(start)
                if not old or (end and (not old[0] or end > old[0])):
                    img.funcs[start] = (end, False)
    img.maps = sorted(set(maps))
    img._map_addrs = [a for a, _ in img.maps]

    # .eh_frame FDEs: one per function with unwind info (covers stripped libraries).
    try:
        dw = f.get_dwarf_info(follow_links=False)
        if dw.has_EH_CFI():
            for e in dw.EH_CFI_entries():
                h = getattr(e, "header", None)
                if h is None or "initial_location" not in h:
                    continue
                start, rng = h["initial_location"], h["address_range"]
                if start and start not in img.funcs:
                    img.funcs[start] = (start + rng if rng else 0, False)
    except Exception as ex:  # noqa: BLE001 — unwind info is an optional source of function starts
        print(f"[elf_a64] .eh_frame not usable ({ex}); using symbols only")

    # Linkers without -z separate-code put .rodata/.eh_frame in the same R+X segment as .text: when section
    # headers exist, only SHF_EXECINSTR sections are code, so pointers into read-only data are not lifted.
    xsec = sorted((s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in f.iter_sections()
                  if s["sh_flags"] & 4 and s["sh_size"] and s["sh_addr"])
    if xsec:
        img.exec_ranges = xsec

    t = f.get_section_by_name(".text")
    img.text =(t["sh_addr"], t["sh_addr"] + t["sh_size"]) if t else (img.exec_ranges[0] if img.exec_ranges else (0, 0))

    # PLT: decode each 16-byte stub (adrp x16, page; ldr x17, [x16, #lo]; add; br x17) to its GOT slot,
    # then name it from the JUMP_SLOT relocation of that slot. Independent of PLT0 size and linker.
    plt = f.get_section_by_name(".plt")
    if plt:
        a0, sz = plt["sh_addr"], plt["sh_size"]
        img.plt_range = (a0, a0 + sz)
        slot_sym = {off: (name, val) for typ, off, name, val, _ in img.relocs if typ == R_AARCH64_JUMP_SLOT}
        a = a0
        while a + 16 <= a0 + sz:
            w0, w1 = img.u32(a), img.u32(a + 4)
            if (w0 & 0x9F00001F) == 0x90000010 and (w1 & 0xFFC003FF) == 0xF9400211:   # adrp x16 ; ldr x17,[x16,#]
                immlo, immhi = (w0 >> 29) & 3, (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (a & ~0xFFF) + (imm << 12)
                got = page + ((w1 >> 10) & 0xFFF) * 8
                if got in slot_sym:
                    name, val = slot_sym[got]
                    img.plt[a] = (name, val, got)
                    a += 16
                    continue
            a += 4

    ia = f.get_section_by_name(".init_array")
    if ia:
        raw = ia.data()
        vals = list(struct.unpack(f"<{len(raw)//8}Q", raw))
        # .init_array entries are usually filled by RELATIVE relocations (raw bytes are 0 in the file)
        rel_at = {off: add for typ, off, _, _, add in img.relocs if typ == R_AARCH64_RELATIVE}
        out = []
        for k, v in enumerate(vals):
            slot = ia["sh_addr"] + 8 * k
            if slot in rel_at and rel_at[slot] is not None:
                v = rel_at[slot]
            if v not in (0, 0xFFFFFFFFFFFFFFFF):
                out.append(v)
        img.init_array = out
    return img


# ------------------------------------------------------------------ several libraries in one image
def _shift(img, d):
    """Move a loaded library up by d bytes (it is position-independent: only its metadata changes).
    Implicit (RELR) addends are read from the original bytes and made explicit so they move with it."""
    def mv(a):
        return a + d if a else 0
    relocs = []
    for typ, off, name, val, add in img.relocs:
        if typ in (R_AARCH64_RELATIVE, R_AARCH64_IRELATIVE):
            add = (img.u64(off) if add is None else add) + d
        elif name is None or val:
            val = mv(val)
        relocs.append((typ, off + d, name, val, add))
    img.relocs = relocs
    img.segments = [(va + d, data, msz) for va, data, msz in img.segments]
    img.exports = {k: v + d for k, v in img.exports.items()}
    img.funcs = {s + d: (mv(e), t) for s, (e, t) in img.funcs.items()}
    img.maps = [(a + d, k) for a, k in img.maps]
    img._map_addrs = [a for a, _ in img.maps]
    img.init_array = [v + d for v in img.init_array]
    img.text = (img.text[0] + d, img.text[1] + d)
    img.exec_ranges = [(lo + d, hi + d) for lo, hi in img.exec_ranges]
    img.plt = {a + d: (name, mv(val), got + d) for a, (name, val, got) in img.plt.items()}
    img.plt_range = (mv(img.plt_range[0]), mv(img.plt_range[1]))
    return img


def load_all(paths) -> Image:
    """Load the game library plus the shared libraries it needs (e.g. libc++_shared.so) as one image:
    each extra library is placed 64 KB-aligned after the previous one, and imports one library has that
    another exports are bound at build time, as the Android linker would at load time. The first path is
    the main library: its exports win, its ELF is kept (stubs/wraps), and the extra libraries' init_array
    entries run before its own (dependencies first)."""
    if isinstance(paths, str):
        paths = [paths]
    imgs, bases, base = [], [], 0
    for p in paths:
        img = load(p)
        if base:
            _shift(img, base)
        imgs.append(img); bases.append(base)
        base = (base + img.size + 0xFFFF) & ~0xFFFF
    if len(imgs) == 1:
        return imgs[0]
    m = Image(path=paths[0], elf=imgs[0].elf, size=base)
    assert m.size < (1 << 31), "combined image larger than 2 GB cannot live in wasm32 memory"
    for img in imgs:
        for k, v in img.exports.items():
            m.exports.setdefault(k, v)
    for img in imgs:
        m.segments += img.segments
        m.funcs.update(img.funcs)
        m.maps += img.maps
        m.exec_ranges += img.exec_ranges
        for typ, off, name, val, add in img.relocs:
            if name is not None and not val and name in m.exports:
                val = m.exports[name]
            m.relocs.append((typ, off, name, val, add))
        for a, (name, val, got) in img.plt.items():
            m.plt[a] = (name, val or m.exports.get(name, 0), got)
    m.init_array = [v for img in imgs[1:] for v in img.init_array] + imgs[0].init_array
    m.imports = sorted({n for img in imgs for n in img.imports if n not in m.exports})
    # mapping symbols are looked up as "nearest one below": start each extra library as code, so a trailing
    # $d of the previous library does not turn it into data
    have = {a for a, _ in m.maps}
    m.maps += [(b, "x") for b in bases[1:] if b not in have]
    m.maps.sort()
    m._map_addrs = [a for a, _ in m.maps]
    m.exec_ranges.sort()
    m.text = (min(i.text[0] for i in imgs), max(i.text[1] for i in imgs))
    m.plt_range = imgs[0].plt_range
    return m
