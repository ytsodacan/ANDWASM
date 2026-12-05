"""AArch64 (A64, +FP/AdvSIMD, LSE atomics) -> C static lifter for ANDWASM.

Same model as recomp/arm/lift_arm.py: every guest function becomes `void F_<off>(void)`. General registers
x0-x30 and sp are uint64_t C locals synced with the thread-local g_x[] around calls and returns; flags n,z,c,v
are locals; SIMD&FP registers live in the thread-local array V[32] (128-bit, lane views). The image is loaded
at `B`, so every PC-relative address becomes `B + off`.

Instructions are decoded from their raw bits (not from a disassembler's alias view): `mov`, `cmp`, `lsl`,
`cset`, `mul`, ... are all aliases of a few canonical encodings, so handling the encodings covers every alias.
Capstone is only used for the comment next to unsupported instructions.

Returns: an indirect branch (RET/BR) whose target equals x30 on entry (`lr0`) is a C return. BR targets that
are jump-table entries become in-function gotos; any other indirect branch is a tail call via rt_dispatch.
"""
import os
import struct

TRACE_FUNCS = {int(x, 16) for x in os.environ.get("TRACE_FUNCS", "").split(",") if x}
COND = ["z", "!z", "c", "!c", "n", "!n", "v", "!v", "(c&&!z)", "(!c||z)", "(n==v)", "(n!=v)",
        "(!z&&n==v)", "(z||n!=v)", "1", "1"]
UT = {8: "uint8_t", 16: "uint16_t", 32: "uint32_t", 64: "uint64_t"}
ST = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}
LN = {8: "b", 16: "h", 32: "s", 64: "d"}        # unsigned lane views of vreg_t
SL = {8: "sb", 16: "sh", 32: "ss", 64: "sd"}    # signed lane views
FL = {32: "f", 64: "fd"}                        # float lane views
FSUF = {32: "f", 64: ""}                        # libm suffix


class Unsupported(Exception):
    pass


def bits(w, hi, lo):
    return (w >> lo) & ((1 << (hi - lo + 1)) - 1)


def sext(v, n):
    return v - (1 << n) if v & (1 << (n - 1)) else v


def hexu(v, sf=True):
    return f"0x{v & (0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF):X}ull" if sf else f"0x{v & 0xFFFFFFFF:X}u"


def decode_bitmask(n, imms, immr, datasize):
    """DecodeBitMasks(immediate=TRUE): the logical-immediate value, or None if the encoding is reserved."""
    x = (n << 6) | (~imms & 0x3F)
    if x == 0:
        return None
    length = x.bit_length() - 1
    if length < 1 or (datasize == 32 and n):
        return None
    levels = (1 << length) - 1
    s, r = imms & levels, immr & levels
    if s == levels:
        return None
    esize = 1 << length
    welem = (1 << (s + 1)) - 1
    emask = (1 << esize) - 1
    elem = ((welem >> r) | (welem << (esize - r))) & emask if r else welem
    out = 0
    for k in range(datasize // esize):
        out |= elem << (k * esize)
    return out


def vfp_expand_imm(imm8, n):
    """VFPExpandImm for FMOV (immediate): bit pattern of an n-bit (16/32/64) float."""
    e = {16: 5, 32: 8, 64: 11}[n]
    f = n - e - 1
    sign = imm8 >> 7
    b6 = (imm8 >> 6) & 1
    exp = ((b6 ^ 1) << (e - 1)) | (((1 << (e - 3)) - 1 if b6 else 0) << 2) | ((imm8 >> 4) & 3)
    frac = (imm8 & 15) << (f - 4)
    return (sign << (n - 1)) | (exp << f) | frac


def adv_simd_expand_imm(op, cmode, imm8):
    """AdvSIMDExpandImm: 64-bit pattern replicated into each 64-bit half."""
    c = cmode >> 1
    if c == 0: return imm8 * 0x0000000100000001
    if c == 1: return (imm8 << 8) * 0x0000000100000001
    if c == 2: return (imm8 << 16) * 0x0000000100000001
    if c == 3: return (imm8 << 24) * 0x0000000100000001
    if c == 4: return imm8 * 0x0001000100010001
    if c == 5: return (imm8 << 8) * 0x0001000100010001
    if c == 6:
        v = ((imm8 << 8) | 0xFF) if not cmode & 1 else ((imm8 << 16) | 0xFFFF)
        return v * 0x0000000100000001
    if cmode == 14:
        if not op:
            return imm8 * 0x0101010101010101
        return sum((0xFF << (8 * k)) for k in range(8) if imm8 >> k & 1)
    if cmode == 15 and not op:
        return vfp_expand_imm(imm8, 32) * 0x0000000100000001
    if cmode == 15 and op:
        return vfp_expand_imm(imm8, 64)
    raise Unsupported("simd imm")


_CS = None


def disasm_text(word, addr):
    global _CS
    try:
        import capstone as C
        if _CS is None:
            _CS = C.Cs(C.CS_ARCH_ARM64, C.CS_MODE_ARM)
        for i in _CS.disasm(struct.pack("<I", word), addr):
            return f"{i.mnemonic} {i.op_str}".replace("*/", "* /")
    except Exception:  # noqa: BLE001 — the comment is optional
        pass
    return f".inst 0x{word:08x}"


class FuncLifter:
    def __init__(self, prog, start, end, standalone=False):
        self.p, self.start, self.end = prog, start, end
        self.standalone = standalone          # difftest fuzzing: end with a plain return
        self.unsupported = []
        self.tables = {}                      # address of BR -> set of in-function targets
        self.cp_cases = set()

    # ------------------------------------------------------------------ registers
    @staticmethod
    def X(r, sp=False):
        if r == 31:
            return "sp" if sp else "0ull"
        return f"x{r}"

    @staticmethod
    def W(r, sp=False):
        if r == 31:
            return "(uint32_t)sp" if sp else "0u"
        return f"(uint32_t)x{r}"

    def R(self, r, sf, sp=False):
        return self.X(r, sp) if sf else self.W(r, sp)

    @staticmethod
    def setr(r, expr, sf, sp=False):
        if r == 31 and not sp:
            return f"(void)({expr});"
        name = "sp" if r == 31 else f"x{r}"
        return f"{name}=(uint64_t)({expr});" if sf else f"{name}=(uint32_t)({expr});"

    def shifted(self, rm, sf, shift, amt):
        x = self.R(rm, sf)
        if amt == 0 and shift != 3:
            return x
        if shift == 0: return f"({x}<<{amt})" if sf else f"(uint32_t)({x}<<{amt})"
        if shift == 1: return f"({x}>>{amt})"
        if shift == 2: return f"asr{64 if sf else 32}({x},{amt})"
        return f"ror{64 if sf else 32}({x},{amt})"

    def extended(self, rm, option, amt, sf):
        x = self.X(rm)
        e = {0: f"(uint64_t)(uint8_t){x}", 1: f"(uint64_t)(uint16_t){x}", 2: f"(uint64_t)(uint32_t){x}", 3: x,
             4: f"(uint64_t)(int64_t)(int8_t){x}", 5: f"(uint64_t)(int64_t)(int16_t){x}",
             6: f"(uint64_t)(int64_t)(int32_t){x}", 7: x}[option]
        if amt:
            e = f"({e}<<{amt})"
        return e if sf else f"(uint32_t)({e})"

    @staticmethod
    def addsub(sf, a, b, sub, setflags, carry=False):
        """Statement computing t0 = a +/- b (+carry); sets n,z,c,v when setflags."""
        T, top = ("uint64_t", 63) if sf else ("uint32_t", 31)
        if carry:
            bb = f"~({b})" if sub else b
            if sf:
                s = f"{{ {T} a_={a}, b_={bb}; unsigned __int128 s_=(unsigned __int128)a_+b_+c; {T} r_=({T})s_;"
                cf = "c=(uint32_t)(s_>>64);"
            else:
                s = f"{{ {T} a_={a}, b_={bb}; uint64_t s_=(uint64_t)a_+b_+c; {T} r_=({T})s_;"
                cf = "c=(uint32_t)(s_>>32);"
            if setflags:
                s += f" n=r_>>{top}; z=r_==0; {cf} v=((a_^r_)&(b_^r_))>>{top};"
            return s + " t0=r_; }"
        if sub:
            s = f"{{ {T} a_={a}, b_={b}, r_=a_-b_;"
            if setflags:
                s += f" n=r_>>{top}; z=r_==0; c=a_>=b_; v=((a_^b_)&(a_^r_))>>{top};"
        else:
            s = f"{{ {T} a_={a}, b_={b}, r_=a_+b_;"
            if setflags:
                s += f" n=r_>>{top}; z=r_==0; c=r_<a_; v=((a_^r_)&(b_^r_))>>{top};"
        return s + " t0=r_; }"

    @staticmethod
    def logic_flags(sf):
        top = 63 if sf else 31
        return f" n=(uint32_t)(t0>>{top})&1; z=t0==0; c=0; v=0;"

    # ------------------------------------------------------------------ control flow
    def ret_addr(self, a):
        return f"(uint64_t)(B+0x{a + 4:X}u)"

    @staticmethod
    def after_call(ra):
        return f"if(g_unwind){{ if(g_unwind=={ra}) g_unwind=0; else return; }}"

    def call(self, t, tail=True):
        return self.p.call_expr(t, tail)

    def tailcall(self, c):
        c = c.strip()
        if c.startswith("rt_dispatch(") and c.endswith(");"):
            return f"MT_DISPATCH({c[len('rt_dispatch('):-2]});"
        pre, _, last = c.rpartition(" ")
        if last.endswith("();") and (last.startswith("F_") or last.startswith("imp_")):
            return f"{pre} MT({last[:-1]});".strip()
        return f"{c} return;"

    def branch(self, t):
        if t in self.addrs:
            return f"goto L_{t:X};"
        if self.standalone:
            return f"SYNC_OUT; g_nzcv=(n<<3)|(z<<2)|(c<<1)|v; g_x[0]=0x{t & 0xFFFFFFFFFFFFFFFF:X}ull; return;"
        return f"SYNC_OUT; g_nzcv=(n<<3)|(z<<2)|(c<<1)|v; {self.tailcall(self.call(t))}"

    def jump(self, a, val, is_ret=False):
        cases = set(self.tables.get(a, ())) | (set() if is_ret else self.cp_cases)
        sw = ""
        if cases:
            sw = "switch((uint32_t)t0-B){ " + " ".join(f"case 0x{x:X}u: goto L_{x:X};" for x in sorted(cases)) + " default: break; } "
        return f"t0={val}; {sw}SYNC_OUT; g_nzcv=(n<<3)|(z<<2)|(c<<1)|v; if(t0==lr0) return; MT_TAIL(t0);"

    # ------------------------------------------------------------------ main
    def lift(self):
        p = self.p
        insns = []
        for lo, hi in p.image.regions(self.start, self.end):
            lo = (lo + 3) & ~3
            data = p.image.read(lo, hi - lo)
            for k in range(0, len(data) - 3, 4):
                insns.append((lo + k, struct.unpack_from("<I", data, k)[0]))
        self.insns = insns
        self.addrs = {a for a, _ in insns}
        targets = set()
        for k, (a, w) in enumerate(insns):
            t = self.direct_target(a, w)
            if t is not None and t in self.addrs:
                targets.add(t)
            if (w & 0xFFFFFC1F) == 0xD61F0000:            # BR Xn
                tt = self.jump_table(k)
                if tt:
                    self.tables[a] = tt
                    targets |= tt
                elif not self.standalone:
                    self.unsupported.append((a, "br", "unresolved indirect branch (tail call assumed)"))
        self.scan_code_pointers(insns)
        cp = {x for x in getattr(p, "code_ptrs", ()) if self.start < x < self.end and x in self.addrs}
        self.cp_cases = cp
        targets |= cp
        o = []
        hit = f" rt_trace_hit(0x{self.start:X}u);" if self.start in TRACE_FUNCS else ""
        o.append(f"void F_{self.start:X}(void){{ RT_TRACE(0x{self.start:X}u);{hit}")
        o.append(" uint64_t " + ",".join(f"x{k}=g_x[{k}]" for k in range(31)) + ",sp=g_x[31];")
        o.append(" uint64_t lr0=x30; uint32_t n=0,z=0,c=0,v=0; uint64_t t0,t1,t2,t3; unsigned __int128 q0;"
                 " (void)t0;(void)t1;(void)t2;(void)t3;(void)q0;(void)lr0;")
        if self.start in getattr(p, "split", ()) or self.standalone:
            o.append(" n=(g_nzcv>>3)&1; z=(g_nzcv>>2)&1; c=(g_nzcv>>1)&1; v=g_nzcv&1;" + ("" if self.standalone else " lr0=g_lr0;"))
        for a, w in insns:
            if a in targets:
                o.append(f"L_{a:X}:;")
            try:
                o.append(" " + self.insn(a, w))
            except (Unsupported, ValueError, KeyError, IndexError) as e:
                # ValueError/KeyError/IndexError: a reserved encoding (usually data the pointer scan took for code)
                # tripped the decoder; trap there at run time instead of aborting the whole library
                txt = disasm_text(w, a)
                self.unsupported.append((a, txt.split()[0] if txt else "?", str(e) if isinstance(e, Unsupported)
                                         else f"reserved encoding ({type(e).__name__})"))
                o.append(f" SYNC_OUT; rt_unsupported(0x{a:X}u); return; /* {txt} */")
        if self.standalone:
            o.append(" SYNC_OUT; g_nzcv=(n<<3)|(z<<2)|(c<<1)|v;\n}")
        elif self.end in p.starts:
            o.append(f" SYNC_OUT; g_nzcv=(n<<3)|(z<<2)|(c<<1)|v; g_lr0=lr0; {self.tailcall(p.call_expr(self.end))}\n}}")
        else:
            o.append(f" SYNC_OUT; rt_fallthrough(0x{self.start:X}u);\n}}")
        text = "\n".join(o)
        if "setjmp(" in text:
            text = text.replace("MT(", "NT(").replace("MT_DISPATCH(", "NT_DISPATCH(").replace("MT_TAIL(", "NT_TAIL(")
        return text

    @staticmethod
    def direct_target(a, w):
        if (w & 0x7C000000) == 0x14000000:                  # B / BL
            return a + 4 * sext(bits(w, 25, 0), 26)
        if (w & 0xFF000000) == 0x54000000:                  # B.cond
            return a + 4 * sext(bits(w, 23, 5), 19)
        if (w & 0x7E000000) == 0x34000000:                  # CBZ / CBNZ
            return a + 4 * sext(bits(w, 23, 5), 19)
        if (w & 0x7E000000) == 0x36000000:                  # TBZ / TBNZ
            return a + 4 * sext(bits(w, 18, 5), 14)
        return None

    def scan_code_pointers(self, insns):
        """Code addresses built PC-relative (adr / adrp+add) that are not function starts: they become
        function entries (callbacks passed by address, e.g. to pthread_create or qsort)."""
        p, img = self.p, self.p.image
        page = {}
        for a, w in insns:
            if (w & 0x9F000000) == 0x10000000:              # ADR
                cand = a + sext((bits(w, 23, 5) << 2) | bits(w, 30, 29), 21)
                self._cand(cand)
            elif (w & 0x9F000000) == 0x90000000:            # ADRP
                page[w & 31] = (a & ~0xFFF) + (sext((bits(w, 23, 5) << 2) | bits(w, 30, 29), 21) << 12)
                continue
            elif (w & 0xFF800000) == 0x91000000 and bits(w, 9, 5) in page:   # ADD Xd, Xn, #imm (no shift)
                self._cand(page[bits(w, 9, 5)] + bits(w, 21, 10))
            if (w & 0x7C000000) == 0x14000000 or (w & 0xFE000000) == 0xD6000000:
                page.clear()

    def _cand(self, t):
        p, img = self.p, self.p.image
        lo, hi = img.text
        if lo <= t < hi and t % 4 == 0 and img.is_code(t) and t not in p.starts and not (self.start <= t < self.end):
            p.missing.add(t)

    # ------------------------------------------------------------------ jump tables
    def jump_table(self, k):
        """Recover the targets of a compiler switch at BR insns[k].

        clang:  adrp xT,tbl; add xT,xT,:lo12:tbl; adr xA,anchor; ldr{b,h,sw} wE,[xT,xI(,lsl #s)];
                add xD, xA, xE(, lsl #2 | sxtw #2); br xD
        gcc:    ...; ldr{b,h} wE,[xT,wI,uxtw #s]; adr xA,anchor; add xD,xA,wE,sxt{b,h} #2; br xD
        The entry count comes from the bounds check (cmp wI,#k; b.hi) when found, else from scanning entries."""
        insns, img = self.insns, self.p.image
        a_br, w_br = insns[k]
        rd = bits(w_br, 9, 5)
        win = insns[max(0, k - 24):k]
        defs = {}            # reg -> (index into win, word) of the latest def before br

        def latest_def(reg, before):
            for j in range(before - 1, -1, -1):
                ww = win[j][1]
                if self._writes(ww) == reg:
                    return j, ww
            return None, None

        j, w = latest_def(rd, len(win))
        if w is None:
            return None
        # add xD, xA, xE, (lsl|ext) #s
        if (w & 0x7F200000) == 0x0B000000 or (w & 0x7F200000) == 0x0B200000:
            ra, re_ = bits(w, 9, 5), bits(w, 20, 16)
            if w & 0x00200000:   # extended register
                opt, sh = bits(w, 15, 13), bits(w, 12, 10)
            else:
                opt, sh = 3, bits(w, 15, 10)
        else:
            return None
        anchor = self._const(win, j, ra)
        if anchor is None:
            anchor, ra, re_ = self._const(win, j, re_), re_, ra
            if anchor is None:
                return None
        je, we = latest_def(re_, j)
        if we is None:
            return None
        # load of the entry: ldr{b,h,sb,sh,w,sw} (register offset)
        if (we & 0x3F200C00) != 0x38200800:
            return None
        size, opc = bits(we, 31, 30), bits(we, 23, 22)
        esz = 1 << size
        signed = opc >= 2
        tbl = self._const(win, je, bits(we, 9, 5))
        idx = bits(we, 20, 16)
        if tbl is None:
            return None
        count = self._bound(win, je, idx)
        out = set()
        for n in range(count or 1024):
            raw = int.from_bytes(img.read(tbl + n * esz, esz), "little")
            if signed or opt in (4, 5, 6):
                ebits = {4: 8, 5: 16, 6: 32}.get(opt, esz * 8)
                raw = sext(raw & ((1 << min(ebits, esz * 8)) - 1), min(ebits, esz * 8))
            t = (anchor + (raw << sh)) & 0xFFFFFFFFFFFFFFFF
            if t not in self.addrs:
                if count:
                    continue
                break
            out.add(t)
        return out or None

    @staticmethod
    def _writes(w):
        """Destination register of simple integer instructions used in switch sequences (else None)."""
        if (w & 0x1F000000) in (0x10000000,) or (w & 0x9F000000) in (0x10000000, 0x90000000):   # adr/adrp
            return w & 31
        if (w & 0x1F000000) == 0x11000000 or (w & 0x1F000000) == 0x0B000000:   # add/sub imm, shifted/extended
            if w & 0x20000000 and (w & 31) == 31:
                return None   # cmp/cmn
            return w & 31
        if (w & 0x3B000000) == 0x38000000 or (w & 0x3B000000) == 0x39000000:   # ldr/str
            return w & 31 if bits(w, 22, 22) or bits(w, 23, 23) else None
        if (w & 0x1F800000) in (0x12800000, 0x13000000) or (w & 0x1F000000) == 0x0A000000:
            return w & 31
        return None

    def _const(self, win, before, reg):
        """Value of reg from adr / adrp(+add) in win[:before], or None."""
        for j in range(before - 1, -1, -1):
            a, w = win[j]
            if self._writes(w) != reg:
                continue
            if (w & 0x9F000000) == 0x10000000:
                return a + sext((bits(w, 23, 5) << 2) | bits(w, 30, 29), 21)
            if (w & 0x9F000000) == 0x90000000:
                return (a & ~0xFFF) + (sext((bits(w, 23, 5) << 2) | bits(w, 30, 29), 21) << 12)
            if (w & 0xFF800000) == 0x91000000 and bits(w, 9, 5) == reg:
                base = self._const(win, j, reg)
                return None if base is None else base + bits(w, 21, 10)
            return None
        return None

    def _bound(self, win, before, idx):
        """k+1 from `cmp idx, #k` followed by b.hi/b.hs (unsigned bounds check) in win[:before]."""
        for j in range(before - 1, -1, -1):
            w = win[j][1]
            if (w & 0x7F80001F) == 0x7100001F and bits(w, 9, 5) == idx and not bits(w, 22, 22):   # subs zr, wI, #k
                k = bits(w, 21, 10)
                nxt = [x for _, x in win[j + 1:before] if (x & 0xFF000010) == 0x54000000]
                if nxt and bits(nxt[0], 3, 0) == 2:      # b.hs: index < k
                    return k
                return k + 1
        return None

    # ------------------------------------------------------------------ dispatcher
    def insn(self, a, w):
        op0 = bits(w, 28, 25)
        if op0 in (8, 9):
            return self.dp_imm(a, w)
        if op0 in (10, 11):
            return self.branch_sys(a, w)
        if op0 & 5 == 4:
            return self.ldst(a, w)
        if op0 & 7 == 5:
            return self.dp_reg(a, w)
        if op0 & 7 == 7:
            return self.simd_fp(a, w)
        if w == 0 or (w >> 16) == 0:
            return f"SYNC_OUT; rt_trap(0x{a:X}u); return;"     # UDF
        raise Unsupported(f"op0 {op0:x}")

    # ------------------------------------------------------------------ data processing (immediate)
    def dp_imm(self, a, w):
        sf, rd, rn = bits(w, 31, 31), bits(w, 4, 0), bits(w, 9, 5)
        g = bits(w, 25, 23)
        if g in (0, 1):                                      # ADR / ADRP
            imm = sext((bits(w, 23, 5) << 2) | bits(w, 30, 29), 21)
            t = (a & ~0xFFF) + (imm << 12) if w >> 31 else a + imm
            return self.setr(rd, f"(uint64_t)(uint32_t)(B+0x{t & 0xFFFFFFFF:X}u)", True)
        if g == 2:                                           # ADD/SUB (immediate)
            op, S, sh, imm = bits(w, 30, 30), bits(w, 29, 29), bits(w, 22, 22), bits(w, 21, 10)
            imm <<= 12 * sh
            s = self.addsub(sf, self.R(rn, sf, True), hexu(imm, sf), op, S)
            return s + " " + self.setr(rd, "t0", sf, sp=not S)
        if g == 4:                                           # logical (immediate)
            opc, N = bits(w, 30, 29), bits(w, 22, 22)
            imm = decode_bitmask(N, bits(w, 15, 10), bits(w, 21, 16), 64 if sf else 32)
            if imm is None:
                raise Unsupported("bitmask")
            x = self.R(rn, sf)
            op = {0: "&", 1: "|", 2: "^", 3: "&"}[opc]
            s = f"t0={x}{op}{hexu(imm, sf)};"
            if opc == 3:
                return s + self.logic_flags(sf) + " " + self.setr(rd, "t0", sf)
            return s + " " + self.setr(rd, "t0", sf, sp=True)
        if g == 5:                                           # MOVN / MOVZ / MOVK
            opc, hw, imm = bits(w, 30, 29), bits(w, 22, 21), bits(w, 20, 5)
            if not sf and hw > 1:
                raise Unsupported("movw hw")
            v = imm << (16 * hw)
            if opc == 0:
                return self.setr(rd, hexu(~v, sf), sf)
            if opc == 2:
                return self.setr(rd, hexu(v, sf), sf)
            if opc == 3:
                mask = ~(0xFFFF << (16 * hw))
                return self.setr(rd, f"({self.R(rd, sf)}&{hexu(mask, sf)})|{hexu(v, sf)}", sf)
            raise Unsupported("movw opc")
        if g == 6:                                           # SBFM / BFM / UBFM
            opc, N, immr, imms = bits(w, 30, 29), bits(w, 22, 22), bits(w, 21, 16), bits(w, 15, 10)
            if opc == 3 or N != sf:
                raise Unsupported("bitfield")
            ds = 64 if sf else 32
            if immr >= ds or imms >= ds:                     # 32-bit form with immr/imms bit 5 set: unallocated
                raise Unsupported("bitfield")
            T, S_ = (UT[ds], ST[ds])
            x = self.R(rn, sf)
            def mask(nb): return (1 << nb) - 1
            if imms >= immr:
                width = imms - immr + 1
                field = f"(({x}>>{immr})&{hexu(mask(width), sf)})"
                if opc == 0:   # SBFX / ASR / SXT*
                    e = f"({T})(({S_})({T})({x}<<{ds - 1 - imms})>>{ds - width})"
                elif opc == 2:  # UBFX / LSR / UXT*
                    e = field
                else:           # BFXIL
                    e = f"({self.R(rd, sf)}&{hexu(~mask(width), sf)})|{field}"
            else:
                width, lsb = imms + 1, ds - immr
                low = f"({x}&{hexu(mask(width), sf)})"
                if opc == 0:   # SBFIZ
                    e = f"({T})((({T})(({S_})({T})({x}<<{ds - width})>>{ds - width}))<<{lsb})"
                elif opc == 2:  # UBFIZ / LSL
                    e = f"({T})({low}<<{lsb})"
                else:           # BFI
                    m = mask(width) << lsb
                    e = f"({self.R(rd, sf)}&{hexu(~m, sf)})|(({T})({low}<<{lsb}))"
            return self.setr(rd, e, sf)
        if g == 7:                                           # EXTR
            if bits(w, 30, 29) or bits(w, 22, 22) != sf or bits(w, 21, 21):
                raise Unsupported("extr")
            rm, lsb = bits(w, 20, 16), bits(w, 15, 10)
            ds = 64 if sf else 32
            if lsb >= ds:
                raise Unsupported("extr")
            if lsb == 0:
                return self.setr(rd, self.R(rm, sf), sf)
            return self.setr(rd, f"({self.R(rm, sf)}>>{lsb})|({self.R(rn, sf)}<<{ds - lsb})", sf)
        raise Unsupported(f"dp_imm {g}")

    # ------------------------------------------------------------------ branches, exceptions, system
    def branch_sys(self, a, w):
        if (w & 0x7C000000) == 0x14000000:                   # B / BL
            t = a + 4 * sext(bits(w, 25, 0), 26)
            if w >> 31:
                ra = self.ret_addr(a)
                if self.standalone:
                    return f"x30={ra}; g_x[0]=0x{t & 0xFFFFFFFFFFFFFFFF:X}ull;"
                return f"x30={ra}; SYNC_OUT; {self.call(t, False)} {self.after_call(ra)} SYNC_IN;"
            return self.branch(t)
        if (w & 0xFF000000) == 0x54000000:                   # B.cond
            t = a + 4 * sext(bits(w, 23, 5), 19)
            return f"if({COND[w & 15]}){{ {self.branch(t)} }}"
        if (w & 0x7E000000) == 0x34000000:                   # CBZ / CBNZ
            sf, t = w >> 31, a + 4 * sext(bits(w, 23, 5), 19)
            return f"if({self.R(w & 31, sf)}{'!=' if bits(w, 24, 24) else '=='}0){{ {self.branch(t)} }}"
        if (w & 0x7E000000) == 0x36000000:                   # TBZ / TBNZ
            b = (bits(w, 31, 31) << 5) | bits(w, 23, 19)
            t = a + 4 * sext(bits(w, 18, 5), 14)
            return f"if((({self.X(w & 31)}>>{b})&1){'!=' if bits(w, 24, 24) else '=='}0){{ {self.branch(t)} }}"
        if (w & 0xFE000000) == 0xD6000000:                   # BR / BLR / RET (+ PAC forms)
            opc, rn = bits(w, 24, 21), bits(w, 9, 5)
            if opc in (0, 8):
                return self.jump(a, self.X(rn))
            if opc in (1, 9):
                ra = self.ret_addr(a)
                if self.standalone:
                    raise Unsupported("blr in standalone")
                return f"t0={self.X(rn)}; x30={ra}; SYNC_OUT; rt_dispatch((uint32_t)t0); {self.after_call(ra)} SYNC_IN;"
            if opc == 2:
                return self.jump(a, self.X(rn), is_ret=True)
            raise Unsupported(f"br opc {opc}")
        if (w & 0xFF000000) == 0xD4000000:                   # exceptions
            opc, ll = bits(w, 23, 21), bits(w, 1, 0)
            if opc == 0 and ll == 1:
                return f"SYNC_OUT; rt_svc(0x{a:X}u); SYNC_IN;"
            return f"SYNC_OUT; rt_trap(0x{a:X}u); return;"
        if (w & 0xFFC00000) == 0xD5000000:                   # system
            return self.system(a, w)
        raise Unsupported("branch/sys")

    SYSREG = {(3, 3, 13, 0, 2): "tpidr", (3, 3, 4, 2, 0): "nzcv", (3, 3, 4, 4, 0): "fpcr", (3, 3, 4, 4, 1): "fpsr"}

    def system(self, a, w):
        L, op0, op1 = bits(w, 21, 21), bits(w, 20, 19), bits(w, 18, 16)
        crn, crm, op2, rt = bits(w, 15, 12), bits(w, 11, 8), bits(w, 7, 5), w & 31
        if op0 == 0 and not L:
            if crn == 2:                                     # HINT: nop, yield, wfe, bti, pac*sp, aut*sp ...
                return ";"
            if crn == 3:                                     # barriers
                return "__atomic_thread_fence(__ATOMIC_SEQ_CST);" if op2 in (4, 5) else ("rt_excl_addr=0;" if op2 == 2 else ";")
            if crn == 4:                                     # MSR (immediate): PSTATE fields
                return ";"
        if op0 == 1:                                         # SYS: cache maintenance
            if not L and op1 == 3 and crn == 7 and crm == 4 and op2 == 1:   # DC ZVA: zero 64 bytes
                return f"t1={self.X(rt)}&~63ull; memset((void*)P(t1),0,64);"
            return ";"
        if op0 >= 2:
            key = (op0, op1, crn, crm, op2)
            name = self.SYSREG.get(key)
            if L:                                            # MRS
                if name == "tpidr": e = "rt_tls()"
                elif name == "nzcv": e = "((uint64_t)n<<31)|((uint64_t)z<<30)|((uint64_t)c<<29)|((uint64_t)v<<28)"
                elif name == "fpcr": e = "0ull"
                elif name == "fpsr": e = "(uint64_t)g_fpsr"
                else:
                    enc = (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
                    e = f"rt_sysreg(0x{enc:X}u)"
                return self.setr(rt, e, True)
            src = self.X(rt)
            if name == "nzcv":
                return f"t0={src}; n=(t0>>31)&1; z=(t0>>30)&1; c=(t0>>29)&1; v=(t0>>28)&1;"
            if name == "fpsr":
                return f"g_fpsr=(uint32_t){src};"
            if name == "fpcr":
                return ";"                                    # rounding-mode changes are not modelled
            raise Unsupported(f"msr {key}")
        raise Unsupported("system")

    # ------------------------------------------------------------------ data processing (register)
    def dp_reg(self, a, w):
        sf, rd, rn, rm = bits(w, 31, 31), w & 31, bits(w, 9, 5), bits(w, 20, 16)
        op1, op2 = bits(w, 28, 28), bits(w, 24, 21)
        if not op1:
            if not op2 & 8:                                  # logical (shifted register)
                opc, sh, N, imm6 = bits(w, 30, 29), bits(w, 23, 22), bits(w, 21, 21), bits(w, 15, 10)
                if not sf and imm6 >= 32:
                    raise Unsupported("shift amount")
                b = self.shifted(rm, sf, sh, imm6)
                if N:
                    b = f"(~{b})" if sf else f"(uint32_t)(~{b})"
                op = {0: "&", 1: "|", 2: "^", 3: "&"}[opc]
                s = f"t0={self.R(rn, sf)}{op}{b};"
                if opc == 3:
                    s += self.logic_flags(sf)
                return s + " " + self.setr(rd, "t0", sf)
            op, S = bits(w, 30, 30), bits(w, 29, 29)
            if not op2 & 1:                                  # add/sub (shifted register)
                sh, imm6 = bits(w, 23, 22), bits(w, 15, 10)
                if sh == 3 or (not sf and imm6 >= 32):
                    raise Unsupported("addsub shift")
                s = self.addsub(sf, self.R(rn, sf), self.shifted(rm, sf, sh, imm6), op, S)
                return s + " " + self.setr(rd, "t0", sf)
            if bits(w, 23, 22) == 0:                         # add/sub (extended register)
                opt, imm3 = bits(w, 15, 13), bits(w, 12, 10)
                s = self.addsub(sf, self.R(rn, sf, True), self.extended(rm, opt, imm3, sf), op, S)
                return s + " " + self.setr(rd, "t0", sf, sp=not S)
            raise Unsupported("addsub ext")
        if op2 == 0:                                         # ADC / SBC
            if bits(w, 15, 10):
                raise Unsupported("rmif/setf")
            op, S = bits(w, 30, 30), bits(w, 29, 29)
            s = self.addsub(sf, self.R(rn, sf), self.R(rm, sf), op, S, carry=True)
            return s + " " + self.setr(rd, "t0", sf)
        if op2 == 2:                                         # CCMN / CCMP
            op, cond, nzcv = bits(w, 30, 30), bits(w, 15, 12), w & 15
            b = hexu(rm, sf) if bits(w, 11, 11) else self.R(rm, sf)
            cmp = self.addsub(sf, self.R(rn, sf), b, op, True)
            return (f"if({COND[cond]}){{ {cmp} }} else {{ n={nzcv >> 3}; z={(nzcv >> 2) & 1}; "
                    f"c={(nzcv >> 1) & 1}; v={nzcv & 1}; }}")
        if op2 == 4:                                         # CSEL / CSINC / CSINV / CSNEG
            op, o2, cond = bits(w, 30, 30), bits(w, 11, 10), bits(w, 15, 12)
            b = self.R(rm, sf)
            T = UT[64 if sf else 32]
            alt = {(0, 0): b, (0, 1): f"({T})({b}+1)", (1, 0): f"({T})~{b}", (1, 1): f"({T})(0-{b})"}.get((op, o2))
            if alt is None:
                raise Unsupported("csel")
            return self.setr(rd, f"{COND[cond]}?{self.R(rn, sf)}:{alt}", sf)
        if op2 == 6:
            if bits(w, 30, 30):                              # 1-source
                opc, opc2 = bits(w, 15, 10), bits(w, 20, 16)
                x = self.R(rn, sf)
                if opc2 == 1:                                # PAC*/AUT*/XPAC*: no pointer authentication, Xd unchanged
                    return ";"
                if opc2:
                    raise Unsupported("1src")
                e = {0: f"rbit64({x})" if sf else f"rbit32({x})",
                     1: f"rev16_64({x})" if sf else f"(uint32_t)rev16_64({x})",
                     2: f"rev32_64({x})" if sf else f"__builtin_bswap32({x})",
                     3: f"__builtin_bswap64({x})" if sf else None,
                     4: f"clz64({x})" if sf else f"clz32({x})",
                     5: f"cls64({x})" if sf else f"cls32({x})"}.get(opc)
                if e is None:
                    raise Unsupported(f"1src {opc}")
                return self.setr(rd, e, sf)
            opc = bits(w, 15, 10)                            # 2-source
            x, y = self.R(rn, sf), self.R(rm, sf)
            ds = 64 if sf else 32
            if opc == 2: return self.setr(rd, f"udiv{ds}({x},{y})", sf)
            if opc == 3: return self.setr(rd, f"sdiv{ds}({x},{y})", sf)
            if opc == 8: return self.setr(rd, f"{x}<<({y}&{ds - 1})", sf)
            if opc == 9: return self.setr(rd, f"{x}>>({y}&{ds - 1})", sf)
            if opc == 10: return self.setr(rd, f"asr{ds}({x},{y})", sf)
            if opc == 11: return self.setr(rd, f"ror{ds}({x},{y})", sf)
            if 16 <= opc <= 23:                              # CRC32{B,H,W,X} / CRC32C*
                sz, cpoly = opc & 3, opc & 4
                poly = "0x82F63B78u" if cpoly else "0xEDB88320u"
                val = self.X(rm) if sz == 3 else f"(uint64_t)({self.W(rm)}&0x{(1 << (8 << sz)) - 1:X}u)"
                return self.setr(rd, f"crc32_a64({self.W(rn)},{val},{1 << sz},{poly})", False)
            raise Unsupported(f"2src {opc}")
        if op2 & 8:                                          # 3-source
            op31, o0, ra = bits(w, 23, 21), bits(w, 15, 15), bits(w, 14, 10)
            if op31 == 0:
                x, y, z_ = self.R(rn, sf), self.R(rm, sf), self.R(ra, sf)
                T = UT[64 if sf else 32]
                return self.setr(rd, f"{z_}{'-' if o0 else '+'}({T})({x}*{y})", sf)
            if op31 in (1, 5):
                if op31 == 1:
                    prod = f"(uint64_t)((int64_t)(int32_t){self.W(rn)}*(int64_t)(int32_t){self.W(rm)})"
                else:
                    prod = f"(uint64_t){self.W(rn)}*(uint64_t){self.W(rm)}"
                return self.setr(rd, f"{self.X(ra)}{'-' if o0 else '+'}{prod}", True)
            if op31 == 2 and not o0:
                return self.setr(rd, f"mulh_s64({self.X(rn)},{self.X(rm)})", True)
            if op31 == 6 and not o0:
                return self.setr(rd, f"mulh_u64({self.X(rn)},{self.X(rm)})", True)
            raise Unsupported("3src")
        raise Unsupported(f"dp_reg op2 {op2}")

    # ------------------------------------------------------------------ loads and stores
    def gload(self, rt, size, signed, sf):
        m = {1: "M8", 2: "M16", 4: "M32", 8: "M64"}[size]
        if signed:
            e = f"({ST[size * 8]}){m}(t1)"
            e = f"(uint64_t)(int64_t){e}" if sf else f"(uint32_t)(int32_t){e}"
        else:
            e = f"{m}(t1)"
        return self.setr(rt, e, sf)

    @staticmethod
    def vload(rt, size, addr="t1"):
        if size == 16:
            return f"memcpy(&V[{rt}],(void*)P({addr}),16);"
        f = {1: "setBb", 2: "setHb", 4: "setSb", 8: "setDb"}[size]
        m = {1: "M8", 2: "M16", 4: "M32", 8: "M64"}[size]
        return f"{f}({rt},{m}({addr}));"

    @staticmethod
    def vstore(rt, size, addr="t1"):
        if size == 16:
            return f"memcpy((void*)P({addr}),&V[{rt}],16);"
        wm = {1: "W8", 2: "W16", 4: "W32", 8: "W64"}[size]
        return f"{wm}({addr},V[{rt}].{LN[size * 8]}[0]);"

    def ldst(self, a, w):
        rt, rn = w & 31, bits(w, 9, 5)
        base = self.X(rn, True)
        V_ = bits(w, 26, 26)
        # ---- AdvSIMD structure loads/stores
        if (w & 0xBE000000) == 0x0C000000 and V_:
            return self.ld_struct(a, w)
        # ---- exclusive / ordered / CAS
        if bits(w, 29, 24) == 0x08:
            return self.ld_excl(a, w)
        # ---- load literal
        if bits(w, 29, 27) == 3 and not bits(w, 24, 24):
            opc = bits(w, 31, 30)
            t = a + 4 * sext(bits(w, 23, 5), 19)
            addr = f"(B+0x{t & 0xFFFFFFFF:X}u)"
            if V_:
                return self.vload(rt, {0: 4, 1: 8, 2: 16}[opc], addr)
            if opc == 3:
                return ";"                                    # PRFM literal
            return f"t1={addr}; " + self.gload(rt, 8 if opc == 1 else 4, opc == 2, opc != 0)
        # ---- load/store pair
        if bits(w, 29, 27) == 5:
            mode, opc, L = bits(w, 24, 23), bits(w, 31, 30), bits(w, 22, 22)
            rt2 = bits(w, 14, 10)
            if V_:
                size = {0: 4, 1: 8, 2: 16}.get(opc)
            else:
                size = {0: 4, 1: 4, 2: 8}.get(opc)
            if size is None or (opc == 1 and not V_ and not L):
                raise Unsupported("ldp opc")
            off = sext(bits(w, 21, 15), 7) * size
            pre, post = self._mode(mode, base, off, rn, pair=True)
            if V_:
                if L:
                    if size == 16:
                        body = "{ vreg_t a_,b_; memcpy(&a_,(void*)P(t1),16); memcpy(&b_,(void*)P(t1+16),16); " \
                               f"V[{rt}]=a_; V[{rt2}]=b_; }}"
                    else:
                        m = "M32" if size == 4 else "M64"
                        f = "setSb" if size == 4 else "setDb"
                        body = f"t2={m}(t1); t3={m}(t1+{size}); {f}({rt},t2); {f}({rt2},t3);"
                else:
                    body = self.vstore(rt, size) + " " + self.vstore(rt2, size, f"t1+{size}")
            elif L:
                if size == 8:
                    body = f"t2=M64(t1); t3=M64(t1+8); {self.setr(rt, 't2', True)} {self.setr(rt2, 't3', True)}"
                elif opc == 1:   # LDPSW
                    body = (f"t2=(uint64_t)(int64_t)(int32_t)M32(t1); t3=(uint64_t)(int64_t)(int32_t)M32(t1+4); "
                            f"{self.setr(rt, 't2', True)} {self.setr(rt2, 't3', True)}")
                else:
                    body = f"t2=M32(t1); t3=M32(t1+4); {self.setr(rt, 't2', False)} {self.setr(rt2, 't3', False)}"
            else:
                if size == 8:
                    body = f"W64(t1,{self.X(rt)}); W64(t1+8,{self.X(rt2)});"
                else:
                    body = f"W32(t1,{self.X(rt)}); W32(t1+4,{self.X(rt2)});"
            return f"{pre} {body} {post}".strip()
        # ---- load/store register
        if bits(w, 29, 27) == 7:
            size, opc = bits(w, 31, 30), bits(w, 23, 22)
            if not V_ and not bits(w, 24, 24) and bits(w, 21, 21) and bits(w, 11, 10) == 0:
                return self.lse(a, w)                        # LSE atomics: bits 23:22 are A:R here, not opc
            if V_:
                nbytes = 16 if (opc & 2 and size == 0) else 1 << size
                if opc & 2 and size != 0:
                    raise Unsupported("simd ldst size")
                load = bool(opc & 1)
            else:
                nbytes = 1 << size
                load = opc != 0
                if size == 3 and opc == 2:
                    load = None                              # PRFM
                if size == 2 and opc == 3:
                    raise Unsupported("ldst opc")
            if bits(w, 24, 24):                              # unsigned offset
                pre, post = f"t1={base}+{bits(w, 21, 10) * nbytes}u;", ""
            elif not bits(w, 21, 21):                        # unscaled / post / unpriv / pre
                imm, m2 = sext(bits(w, 20, 12), 9), bits(w, 11, 10)
                pre, post = self._mode({0: 2, 1: 1, 2: 2, 3: 3}[m2], base, imm, rn)
            elif bits(w, 11, 10) == 2:                       # register offset
                opt, S = bits(w, 15, 13), bits(w, 12, 12)
                sh = (nbytes.bit_length() - 1) if S else 0
                pre, post = f"t1={base}+{self.extended(bits(w, 20, 16), opt, sh, True)};", ""
            else:
                raise Unsupported("ldst form")
            if load is None:
                return ";"
            if V_:
                body = self.vload(rt, nbytes) if load else self.vstore(rt, nbytes)
            elif load:
                signed = opc >= 2
                sf = (opc == 2) or (size == 3)
                body = self.gload(rt, nbytes, signed, sf)
            else:
                wm = {1: "W8", 2: "W16", 4: "W32", 8: "W64"}[nbytes]
                body = f"{wm}(t1,{self.X(rt)});"
            return f"{pre} {body} {post}".strip()
        # ---- MTE tag stores/loads (bionic untags stacks when MTE is on). Wasm memory has no allocation tags:
        # STG/ST2G only do their addressing writeback, STZG/STZ2G also zero the granules, LDG reads tag 0.
        if (w & 0xFF200000) == 0xD9200000:
            opc, op2 = bits(w, 23, 22), bits(w, 11, 10)
            if op2 == 0:
                if opc == 1:                                 # LDG Xt, [Xn, #imm]
                    return self.setr(rt, f"{self.X(rt)}&~(0xFull<<56)", True)
                raise Unsupported("mte bulk tag (EL1)")
            pre, post = self._mode(op2, base, sext(bits(w, 20, 12), 9) << 4, rn)
            body = f"memset((void*)P(t1),0,{16 if opc == 1 else 32});" if opc in (1, 3) else ""
            return f"{pre} {body} {post}".strip()
        raise Unsupported("ldst")

    def _mode(self, mode, base, off, rn, pair=False):
        """(pre, post) statements for an addressing mode. pair: LDP/STP mode numbering."""
        o = f"{off:+d}" if off else ""
        if pair:
            mode = {0: 2, 1: 1, 2: 2, 3: 3}[mode]
        if mode == 2:     # signed/unsigned offset, no writeback
            return f"t1={base}{'+(int64_t)(' + str(off) + ')' if off else ''};", ""
        wb = "sp" if rn == 31 else f"x{rn}"
        if mode == 1:     # post-index
            return f"t1={base};", f"{wb}=t1+(int64_t)({off});"
        return f"t1={base}+(int64_t)({off});", f"{wb}=t1;"          # pre-index

    def ld_excl(self, a, w):
        size, o2, L, o1, o0 = bits(w, 31, 30), bits(w, 23, 23), bits(w, 22, 22), bits(w, 21, 21), bits(w, 15, 15)
        rs, rt2, rt, rn = bits(w, 20, 16), bits(w, 14, 10), w & 31, bits(w, 9, 5)
        nb = 1 << size
        nbits = nb * 8
        sf = size == 3
        addr = self.X(rn, True)
        mm = {1: "M8", 2: "M16", 4: "M32", 8: "M64"}[nb]
        if o2 == 1 and o1 == 1:                              # CAS{A,L,AL}{B,H}
            if rt2 != 31:
                raise Unsupported("cas form")
            return self.setr(rs, f"at_cas{nbits}({addr},{self.R(rs, sf)},{self.R(rt, sf)})", sf)
        if o2 == 0 and o1 == 1 and size < 2:                 # CASP
            raise Unsupported("casp")
        if o2 == 1:                                          # LDAR/STLR (+LDLAR/STLLR)
            if L:
                return f"t1={addr}; " + self.setr(rt, f"__atomic_load_n(({UT[nbits]}*)P(t1),__ATOMIC_SEQ_CST)", sf)
            return f"t1={addr}; __atomic_store_n(({UT[nbits]}*)P(t1),({UT[nbits]}){self.X(rt)},__ATOMIC_SEQ_CST);"
        if o1 == 0:                                          # LDXR/LDAXR, STXR/STLXR
            if L:
                return f"t1={addr}; t2={mm}(t1); rt_excl_set((uint32_t)t1,t2); {self.setr(rt, 't2', sf)}"
            return f"t1={addr}; {self.setr(rs, f'rt_excl_store{nbits}(t1,{self.X(rt)})', False)}"
        # LDXP / STXP
        if size == 2:
            if L:
                return (f"t1={addr}; t2=M64(t1); rt_excl_set((uint32_t)t1,t2); {self.setr(rt, 't2', False)} "
                        f"{self.setr(rt2, 't2>>32', False)}")
            return (f"t1={addr}; {self.setr(rs, f'rt_excl_store64(t1,((uint64_t){self.W(rt2)}<<32)|{self.W(rt)})', False)}")
        if size == 3:
            if L:
                return (f"t1={addr}; memcpy(&q0,(void*)P(t1),16); rt_excl_set((uint32_t)t1,q0); "
                        f"{self.setr(rt, '(uint64_t)q0', True)} {self.setr(rt2, '(uint64_t)(q0>>64)', True)}")
            return (f"t1={addr}; {self.setr(rs, f'rt_excl_store128(t1,((unsigned __int128){self.X(rt2)}<<64)|{self.X(rt)})', False)}")
        raise Unsupported("excl pair")

    def lse(self, a, w):
        size, rs, o3, opc = bits(w, 31, 30), bits(w, 20, 16), bits(w, 15, 15), bits(w, 14, 12)
        rt, rn = w & 31, bits(w, 9, 5)
        nbits = 8 << size
        sf = size == 3
        addr = self.X(rn, True)
        if o3 == 0:
            fn = ["add", "clr", "eor", "set", "smax", "smin", "umax", "umin"][opc]
            return self.setr(rt, f"at_{fn}{nbits}({addr},{self.R(rs, sf)})", sf)
        if opc == 0:
            return self.setr(rt, f"at_swp{nbits}({addr},{self.R(rs, sf)})", sf)
        if opc == 4:                                         # LDAPR
            return f"t1={addr}; " + self.setr(rt, f"__atomic_load_n(({UT[nbits]}*)P(t1),__ATOMIC_SEQ_CST)", sf)
        raise Unsupported("lse")

    def ld_struct(self, a, w):
        Q, L, post, single = bits(w, 30, 30), bits(w, 22, 22), bits(w, 23, 23), bits(w, 24, 24)
        rm, rt, rn = bits(w, 20, 16), w & 31, bits(w, 9, 5)
        opcode, size = bits(w, 15, 12), bits(w, 11, 10)
        out = [f"t1={self.X(rn, True)};"]
        if not single:
            nregs, selem = {7: (1, 1), 10: (2, 1), 6: (3, 1), 2: (4, 1), 0: (1, 4), 4: (1, 3), 8: (1, 2)}.get(opcode, (0, 0))
            if not nregs:
                raise Unsupported("ld/st multiple opcode")
            esz = 8 << size
            lanes = (128 if Q else 64) // esz
            nb = esz // 8
            mm, wm = {8: ("M8", "W8"), 16: ("M16", "W16"), 32: ("M32", "W32"), 64: ("M64", "W64")}[esz]
            total = nregs * selem * lanes * nb
            if selem == 1:
                for r in range(nregs):
                    reg = (rt + r) % 32
                    off = r * lanes * nb
                    if L:
                        if Q:
                            out.append(f"memcpy(&V[{reg}],(void*)P(t1+{off}),16);")
                        else:
                            out.append(f"setDb({reg},M64(t1+{off}));")
                    else:
                        out.append(f"memcpy((void*)P(t1+{off}),&V[{reg}],{16 if Q else 8});")
            else:
                if L:
                    out.append("{ vreg_t r_[4]={{0}};")
                    for e in range(lanes):
                        for s in range(selem):
                            out.append(f"r_[{s}].{LN[esz]}[{e}]={mm}(t1+{(e * selem + s) * nb});")
                    out.append(" ".join(f"V[{(rt + s) % 32}]=r_[{s}];" for s in range(selem)) + " }")
                else:
                    for e in range(lanes):
                        for s in range(selem):
                            out.append(f"{wm}(t1+{(e * selem + s) * nb},V[{(rt + s) % 32}].{LN[esz]}[{e}]);")
        else:
            R = bits(w, 21, 21)
            S = bits(w, 12, 12)
            op3 = bits(w, 15, 13)
            scale = op3 >> 1
            selem = (((op3 & 1) << 1) | R) + 1
            sz_field = bits(w, 11, 10)
            replicate = scale == 3
            if replicate:
                esz = 8 << sz_field
                index = 0
            elif scale == 0:
                esz, index = 8, (Q << 3) | (S << 2) | sz_field
            elif scale == 1:
                if sz_field & 1:
                    raise Unsupported("ld1 lane h")
                esz, index = 16, (Q << 2) | (S << 1) | (sz_field >> 1)
            elif scale == 2:
                if sz_field & 2:
                    raise Unsupported("ld1 lane s")
                if sz_field & 1:
                    if S:
                        raise Unsupported("ld1 lane d")
                    esz, index = 64, Q
                else:
                    esz, index = 32, (Q << 1) | S
            else:
                raise Unsupported("ld/st single")
            nb = esz // 8
            mm, wm = {8: ("M8", "W8"), 16: ("M16", "W16"), 32: ("M32", "W32"), 64: ("M64", "W64")}[esz]
            total = selem * nb
            for s in range(selem):
                reg = (rt + s) % 32
                if replicate:
                    if not L:
                        raise Unsupported("st replicate")
                    lanes = (128 if Q else 64) // esz
                    out.append(f"{{ vreg_t r_={{0}}; {UT[esz]} e_={mm}(t1+{s * nb}); for(int i=0;i<{lanes};i++) r_.{LN[esz]}[i]=e_; V[{reg}]=r_; }}")
                elif L:
                    out.append(f"V[{reg}].{LN[esz]}[{index}]={mm}(t1+{s * nb});")
                else:
                    out.append(f"{wm}(t1+{s * nb},V[{reg}].{LN[esz]}[{index}]);")
        if post:
            wb = "sp" if rn == 31 else f"x{rn}"
            out.append(f"{wb}=t1+{total}u;" if rm == 31 else f"{wb}=t1+{self.X(rm)};")
        return " ".join(out)

    # ------------------------------------------------------------------ SIMD & FP
    def simd_fp(self, a, w):
        if (w & 0x5F000000) == 0x1E000000:                   # FP scalar data processing (bit30=0)
            return self.fp_scalar(a, w)
        if (w & 0x5F000000) == 0x1F000000:                   # FP 3-source
            return self.fp_3src(a, w)
        if (w & 0x9F000000) == 0x0E000000 or (w & 0x9F000000) == 0x0F000000:   # vector
            return self.simd_vector(a, w)
        if (w & 0xDF000000) == 0x5E000000 or (w & 0xDF000000) == 0x5F000000:   # scalar AdvSIMD
            return self.simd_scalar(a, w)
        raise Unsupported("simd/fp class")

    @staticmethod
    def fsz(ptype):
        if ptype == 0: return 32
        if ptype == 1: return 64
        raise Unsupported("half-precision arithmetic")

    @staticmethod
    def fv(r, n):
        return f"V[{r}].{FL[n]}[0]"

    @staticmethod
    def fset(r, n, e):
        return f"setS({r},{e});" if n == 32 else f"setD({r},{e});"

    def fp_scalar(self, a, w):
        ptype, rd, rn, rm = bits(w, 23, 22), w & 31, bits(w, 9, 5), bits(w, 20, 16)
        if bits(w, 29, 29):
            raise Unsupported("fp S")
        conv = not bits(w, 21, 21) or bits(w, 15, 10) == 0
        if not conv and bits(w, 31, 31):
            raise Unsupported("fp M")
        if not bits(w, 21, 21):                              # fixed-point conversions
            sf, rmode, opcode, scale = bits(w, 31, 31), bits(w, 20, 19), bits(w, 18, 16), bits(w, 15, 10)
            sf = bits(w, 31, 31)
            fbits = 64 - scale
            n = self.fsz(ptype)
            if rmode == 0 and opcode in (2, 3):              # SCVTF/UCVTF (fixed)
                src = self.R(rn, sf)
                cast = (f"(int64_t){src}" if sf else f"(int32_t){src}") if opcode == 2 else src
                return self.fset(rd, n, f"ldexp{FSUF[n]}(({'float' if n == 32 else 'double'}){cast},-{fbits})")
            if rmode == 3 and opcode in (0, 1):              # FCVTZS/FCVTZU (fixed)
                fn = ("cvt_s" if opcode == 0 else "cvt_u") + ("64" if sf else "32")
                return self.setr(rd, f"{fn}(ldexp((double){self.fv(rn, n)},{fbits}),0)", sf)
            raise Unsupported("fp fixed")
        if bits(w, 15, 10) == 0:                             # FP <-> integer
            sf, rmode, opcode = bits(w, 31, 31), bits(w, 20, 19), bits(w, 18, 16)
            sf = w >> 31
            if opcode in (6, 7):                             # FMOV between general and FP registers
                if rmode == 1 and ptype == 2 and sf:
                    return (self.setr(rd, f"V[{rn}].d[1]", True) if opcode == 6 else f"V[{rd}].d[1]={self.X(rn)};")
                if rmode:
                    raise Unsupported("fmov rmode")
                if ptype == 3:
                    return (self.setr(rd, f"V[{rn}].h[0]", sf) if opcode == 6 else f"setHb({rd},(uint16_t){self.X(rn)});")
                if opcode == 6:
                    return self.setr(rd, f"V[{rn}].d[0]" if ptype == 1 else f"V[{rn}].s[0]", sf)
                return f"setDb({rd},{self.X(rn)});" if ptype == 1 else f"setSb({rd},{self.W(rn)});"
            if ptype == 3:
                raise Unsupported("fp16 convert")
            n = self.fsz(ptype)
            if opcode in (2, 3):                             # SCVTF / UCVTF
                if rmode:
                    raise Unsupported("cvtf rmode")
                src = self.R(rn, sf)
                cast = (f"(int64_t){src}" if sf else f"(int32_t){src}") if opcode == 2 else src
                return self.fset(rd, n, f"({'float' if n == 32 else 'double'}){cast}")
            mode = {(0, 0): 1, (0, 4): 2, (1, 0): 4, (2, 0): 3, (3, 0): 0, (0, 1): 1, (0, 5): 2,
                    (1, 1): 4, (2, 1): 3, (3, 1): 0}.get((rmode, opcode))
            if mode is None:
                raise Unsupported(f"fcvt int rmode {rmode} opc {opcode}")
            signed = opcode in (0, 4)
            fn = ("cvt_s" if signed else "cvt_u") + ("64" if sf else "32")
            return self.setr(rd, f"{fn}((double){self.fv(rn, n)},{mode})", sf)
        if bits(w, 14, 10) == 0x10:                          # 1-source
            opcode = bits(w, 20, 15)
            if opcode in (4, 5, 7):                          # FCVT between precisions
                src = {0: f"V[{rn}].f[0]", 1: f"V[{rn}].fd[0]", 3: f"h2f(V[{rn}].h[0])"}.get(ptype)
                if src is None:
                    raise Unsupported("fcvt")
                if opcode == 4: return f"setS({rd},(float)({src}));"
                if opcode == 5: return f"setD({rd},(double)({src}));"
                return f"setHb({rd},f2h((float)({src})));"
            n = self.fsz(ptype)
            x = self.fv(rn, n)
            lane = "s" if n == 32 else "d"
            sign = "0x80000000u" if n == 32 else "0x8000000000000000ull"
            setb = "setSb" if n == 32 else "setDb"
            sfx = FSUF[n]
            if opcode == 0: return f"{setb}({rd},V[{rn}].{lane}[0]);"
            if opcode == 1: return f"{setb}({rd},V[{rn}].{lane}[0]&~{sign});"
            if opcode == 2: return f"{setb}({rd},V[{rn}].{lane}[0]^{sign});"
            if opcode == 3: return self.fset(rd, n, f"sqrt{sfx}({x})")
            rf = {8: f"rinte_{'s' if n == 32 else 'd'}", 9: f"ceil{sfx}", 10: f"floor{sfx}", 11: f"trunc{sfx}",
                  12: f"round{sfx}", 14: f"rinte_{'s' if n == 32 else 'd'}", 15: f"rinte_{'s' if n == 32 else 'd'}"}.get(opcode)
            if rf:
                return self.fset(rd, n, f"{rf}({x})")
            raise Unsupported(f"fp 1src {opcode}")
        if bits(w, 13, 10) == 8:                             # FCMP / FCMPE
            n = self.fsz(ptype)
            y = "0.0" if bits(w, 3, 3) else self.fv(rm, n)
            return f"t0=fcmp_nzcv((double){self.fv(rn, n)},(double){y}); n=(t0>>3)&1; z=(t0>>2)&1; c=(t0>>1)&1; v=t0&1;"
        if bits(w, 12, 10) == 4:                             # FMOV (immediate)
            imm8 = bits(w, 20, 13)
            if ptype == 3:
                return f"setHb({rd},0x{vfp_expand_imm(imm8, 16):X}u);"
            n = self.fsz(ptype)
            v = vfp_expand_imm(imm8, n)
            return f"setSb({rd},0x{v:X}u);" if n == 32 else f"setDb({rd},0x{v:X}ull);"
        o = bits(w, 11, 10)
        n = self.fsz(ptype)
        x, y = self.fv(rn, n), self.fv(rm, n)
        if o == 1:                                           # FCCMP / FCCMPE
            cond, nzcv = bits(w, 15, 12), w & 15
            return (f"if({COND[cond]}){{ t0=fcmp_nzcv((double){x},(double){y}); n=(t0>>3)&1; z=(t0>>2)&1; c=(t0>>1)&1; v=t0&1; }}"
                    f" else {{ n={nzcv >> 3}; z={(nzcv >> 2) & 1}; c={(nzcv >> 1) & 1}; v={nzcv & 1}; }}")
        if o == 2:                                           # 2-source
            opcode = bits(w, 15, 12)
            s_, d_ = ("s", "d")
            k = "s" if n == 32 else "d"
            e = {0: f"{x}*{y}", 1: f"{x}/{y}", 2: f"{x}+{y}", 3: f"{x}-{y}", 4: f"fmax_{k}({x},{y})",
                 5: f"fmin_{k}({x},{y})", 6: f"fmaxnm_{k}({x},{y})", 7: f"fminnm_{k}({x},{y})", 8: f"-({x}*{y})"}.get(opcode)
            if e is None:
                raise Unsupported("fp 2src")
            return self.fset(rd, n, e)
        # FCSEL
        lane = "s" if n == 32 else "d"
        setb = "setSb" if n == 32 else "setDb"
        return f"{setb}({rd},{COND[bits(w, 15, 12)]}?V[{rn}].{lane}[0]:V[{rm}].{lane}[0]);"

    def fp_3src(self, a, w):
        ptype, o1, o0 = bits(w, 23, 22), bits(w, 21, 21), bits(w, 15, 15)
        rd, rn, rm, ra = w & 31, bits(w, 9, 5), bits(w, 20, 16), bits(w, 14, 10)
        n = self.fsz(ptype)
        f = "fmaf" if n == 32 else "fma"
        x, y, z_ = self.fv(rn, n), self.fv(rm, n), self.fv(ra, n)
        e = {(0, 0): f"{f}({x},{y},{z_})", (0, 1): f"{f}(-{x},{y},{z_})",
             (1, 0): f"{f}(-{x},{y},-{z_})", (1, 1): f"{f}({x},{y},-{z_})"}[(o1, o0)]
        return self.fset(rd, n, e)

    # ---- generic lane loop: r_ starts as zero (or as Vd for accumulating ops); bytes past `width` are zeroed
    @staticmethod
    def vloop(d, lanes, body, srcs, width, acc=False, pre=""):
        decl = "".join(f"vreg_t {k}=V[{r}]; " for k, r in srcs.items())
        init = f"V[{d}]" if acc else "{0}"
        tail = "" if width >= 16 else f" memset((uint8_t*)&r_+{width},0,{16 - width});"
        loop = f"for(int i=0;i<{lanes};i++){{ {body} }}"
        return f"{{ {decl}vreg_t r_={init}; {pre}{loop}{tail} V[{d}]=r_; }}"

    def dot(self, rd, rn, rm, U, width, idx):
        """SDOT/UDOT: each 32-bit lane of Vd += the dot product of 4 byte lanes of Vn and Vm (or of the 4-byte
        group `idx` of Vm, by-element form)."""
        e = "b" if U else "sb"
        bm = f"b.{e}[4*i+k]" if idx is None else f"b.{e}[{4 * idx}+k]"
        body = (f"int32_t s_=0; for(int k=0;k<4;k++) s_+=(int32_t)a.{e}[4*i+k]*(int32_t){bm}; "
                f"r_.s[i]+=(uint32_t)s_;")
        return self.vloop(rd, width // 4, body, {"a": rn, "b": rm}, width, acc=True)

    def simd_vector(self, a, w):
        Q, U, size = bits(w, 30, 30), bits(w, 29, 29), bits(w, 23, 22)
        rd, rn, rm = w & 31, bits(w, 9, 5), bits(w, 20, 16)
        width = 16 if Q else 8
        if bits(w, 28, 24) == 0x0E:
            if bits(w, 21, 21):
                if bits(w, 10, 10):
                    return self.three_same(a, w, Q, U, size, rd, rn, rm, width, False)
                if bits(w, 11, 10) == 0:
                    return self.three_diff(a, w, Q, U, size, rd, rn, rm)
                if bits(w, 20, 17) == 0 and bits(w, 11, 10) == 2:
                    return self.two_misc(a, w, Q, U, size, rd, rn, width, False)
                if bits(w, 20, 17) == 8 and bits(w, 11, 10) == 2:
                    return self.across(a, w, Q, U, size, rd, rn)
                raise Unsupported("simd 3reg class")
            if bits(w, 23, 21) == 0 and bits(w, 15, 15) == 0 and bits(w, 10, 10):
                return self.simd_copy(a, w, Q, U, rd, rn)
            if not U and not bits(w, 21, 21) and not bits(w, 15, 15) and bits(w, 11, 10) == 2:
                return self.permute(a, w, Q, size, rd, rn, rm)
            if U and bits(w, 23, 21) == 0 and not bits(w, 15, 15) and not bits(w, 10, 10):
                imm4 = bits(w, 14, 11)
                n_ = 16 if Q else 8
                return self.vloop(rd, n_, f"int j=i+{imm4}; r_.b[i]= j<{n_} ? a.b[j] : b.b[j-{n_}];",
                                  {"a": rn, "b": rm}, width)
            if not U and bits(w, 23, 21) == 0 and not bits(w, 15, 15) and bits(w, 11, 10) == 0:   # TBL/TBX
                ln, op = bits(w, 14, 13) + 1, bits(w, 12, 12)
                tbl = " ".join(f"memcpy(t_+{16 * k},&V[{(rn + k) % 32}],16);" for k in range(ln))
                return (f"{{ uint8_t t_[64]; {tbl} vreg_t ix=V[{rm}], r_={'V[%d]' % rd if op else '{0}'}; "
                        f"for(int i=0;i<{16 if Q else 8};i++){{ if(ix.b[i]<{16 * ln}) r_.b[i]=t_[ix.b[i]]; "
                        f"{'' if op else 'else r_.b[i]=0;'} }} {'' if Q else 'r_.d[1]=0; '}V[{rd}]=r_; }}")
            if not bits(w, 21, 21) and bits(w, 15, 15) and bits(w, 10, 10):   # three same (extra)
                if bits(w, 14, 11) == 2 and size == 2:                            # SDOT / UDOT
                    return self.dot(rd, rn, rm, U, width, None)
                raise Unsupported("simd three same extra")
            raise Unsupported("simd vector 0E")
        # 0F: modified immediate, shift by immediate, by element
        if bits(w, 10, 10):
            if bits(w, 23, 19) == 0:
                return self.mod_imm(a, w, Q, U, rd)
            return self.shift_imm(a, w, Q, U, rd, rn, width, False)
        return self.by_elem(a, w, Q, U, size, rd, rn, width, False)

    def simd_scalar(self, a, w):
        U, size, rd, rn, rm = bits(w, 29, 29), bits(w, 23, 22), w & 31, bits(w, 9, 5), bits(w, 20, 16)
        if bits(w, 28, 24) == 0x1E:
            if bits(w, 21, 21):
                if bits(w, 10, 10):
                    return self.three_same(a, w, 1, U, size, rd, rn, rm, 0, True)
                if bits(w, 20, 17) == 0 and bits(w, 11, 10) == 2:
                    return self.two_misc(a, w, 1, U, size, rd, rn, 0, True)
                if bits(w, 20, 17) == 8 and bits(w, 11, 10) == 2:
                    return self.scalar_pairwise(a, w, U, size, rd, rn)
                raise Unsupported("scalar 3reg class")
            if bits(w, 23, 21) == 0 and not U and bits(w, 15, 10) == 1:   # DUP (element), scalar
                imm5 = bits(w, 20, 16)
                lo = (imm5 & -imm5).bit_length() - 1
                if lo > 3:
                    raise Unsupported("dup scalar")
                esz = 8 << lo
                idx = imm5 >> (lo + 1)
                f = {8: "setBb", 16: "setHb", 32: "setSb", 64: "setDb"}[esz]
                return f"{f}({rd},V[{rn}].{LN[esz]}[{idx}]);"
            raise Unsupported("scalar 1E")
        if bits(w, 10, 10):
            if bits(w, 22, 19) == 0:
                raise Unsupported("scalar mod imm")
            return self.shift_imm(a, w, 1, U, rd, rn, 0, True)
        return self.by_elem(a, w, 1, U, size, rd, rn, 0, True)

    # ---------------- three same
    def three_same(self, a, w, Q, U, size, rd, rn, rm, width, scalar):
        opcode = bits(w, 15, 11)
        src = {"a": rn, "b": rm}
        if opcode >= 0x18:                                   # floating point
            sz, hi = bits(w, 22, 22), bits(w, 23, 23)
            esz = 64 if sz else 32
            if not Q and esz == 64 and not scalar:
                raise Unsupported("fp 1d")
            lanes = 1 if scalar else (128 if Q else 64) // esz
            width = esz // 8 if scalar else width
            F, k, I = FL[esz], ("s" if esz == 32 else "d"), LN[esz]
            fm = "fmaf" if esz == 32 else "fma"
            ones = f"({UT[esz]})-1"
            key = (U, hi, opcode)
            pair = None
            if key == (0, 0, 0x1A): body = f"r_.{F}[i]=a.{F}[i]+b.{F}[i];"
            elif key == (0, 1, 0x1A): body = f"r_.{F}[i]=a.{F}[i]-b.{F}[i];"
            elif key == (1, 0, 0x1B): body = f"r_.{F}[i]=a.{F}[i]*b.{F}[i];"
            elif key == (1, 0, 0x1F): body = f"r_.{F}[i]=a.{F}[i]/b.{F}[i];"
            elif key == (0, 0, 0x19): return self.vloop(rd, lanes, f"r_.{F}[i]={fm}(a.{F}[i],b.{F}[i],r_.{F}[i]);", src, width, acc=True)
            elif key == (0, 1, 0x19): return self.vloop(rd, lanes, f"r_.{F}[i]={fm}(-a.{F}[i],b.{F}[i],r_.{F}[i]);", src, width, acc=True)
            elif key == (0, 0, 0x1E): body = f"r_.{F}[i]=fmax_{k}(a.{F}[i],b.{F}[i]);"
            elif key == (0, 1, 0x1E): body = f"r_.{F}[i]=fmin_{k}(a.{F}[i],b.{F}[i]);"
            elif key == (0, 0, 0x18): body = f"r_.{F}[i]=fmaxnm_{k}(a.{F}[i],b.{F}[i]);"
            elif key == (0, 1, 0x18): body = f"r_.{F}[i]=fminnm_{k}(a.{F}[i],b.{F}[i]);"
            elif key == (1, 1, 0x1A): body = f"r_.{F}[i]=fabs{FSUF[esz]}(a.{F}[i]-b.{F}[i]);"
            elif key == (0, 0, 0x1C): body = f"r_.{I}[i]=a.{F}[i]==b.{F}[i]?{ones}:0;"
            elif key == (1, 0, 0x1C): body = f"r_.{I}[i]=a.{F}[i]>=b.{F}[i]?{ones}:0;"
            elif key == (1, 1, 0x1C): body = f"r_.{I}[i]=a.{F}[i]>b.{F}[i]?{ones}:0;"
            elif key == (1, 0, 0x1D): body = f"r_.{I}[i]=fabs{FSUF[esz]}(a.{F}[i])>=fabs{FSUF[esz]}(b.{F}[i])?{ones}:0;"
            elif key == (1, 1, 0x1D): body = f"r_.{I}[i]=fabs{FSUF[esz]}(a.{F}[i])>fabs{FSUF[esz]}(b.{F}[i])?{ones}:0;"
            elif key == (0, 0, 0x1B):   # FMULX
                body = (f"r_.{F}[i]=((isinf(a.{F}[i])&&b.{F}[i]==0)||(a.{F}[i]==0&&isinf(b.{F}[i])))"
                        f"?copysign{FSUF[esz]}(2,a.{F}[i])*copysign{FSUF[esz]}(1,b.{F}[i]):a.{F}[i]*b.{F}[i];")
            elif key == (0, 0, 0x1F): body = f"r_.{F}[i]={fm}(-a.{F}[i],b.{F}[i],2);"           # FRECPS
            elif key == (0, 1, 0x1F): body = f"r_.{F}[i]={fm}(-a.{F}[i],b.{F}[i],3)/2;"         # FRSQRTS
            elif not scalar and U and opcode in (0x1A, 0x1E, 0x18):    # FADDP / FMAXP / FMINP / FMAXNMP / FMINNMP
                op = {(0x1A, 0): "{x}+{y}", (0x1E, 0): f"fmax_{k}({{x}},{{y}})", (0x1E, 1): f"fmin_{k}({{x}},{{y}})",
                      (0x18, 0): f"fmaxnm_{k}({{x}},{{y}})", (0x18, 1): f"fminnm_{k}({{x}},{{y}})"}.get((opcode, hi))
                if op is None:
                    raise Unsupported("fp pairwise")
                return self.pairwise(rd, lanes, F, op, src, width)
            else:
                raise Unsupported(f"fp3same U{U} {hi} {opcode:x}")
            return self.vloop(rd, lanes, body, src, width)
        esz = 8 << size
        if scalar:
            lanes, width = 1, esz // 8
        else:
            lanes = (128 if Q else 64) // esz
        I, S_ = LN[esz], SL[esz]
        ones = f"({UT[esz]})-1"
        key = (U, opcode)
        if opcode == 3:                                      # logical ops on whole register
            op = (U << 2) | size
            n_ = 2 if Q else 1
            e = {0: "a.d[i]&b.d[i]", 1: "a.d[i]&~b.d[i]", 2: "a.d[i]|b.d[i]", 3: "a.d[i]|~b.d[i]",
                 4: "a.d[i]^b.d[i]", 5: "(r_.d[i]&a.d[i])|(~r_.d[i]&b.d[i])",
                 6: "(r_.d[i]&~b.d[i])|(a.d[i]&b.d[i])", 7: "(r_.d[i]&b.d[i])|(a.d[i]&~b.d[i])"}[op]
            return self.vloop(rd, n_, f"r_.d[i]={e};", src, 16 if Q else 8, acc=op >= 5)
        W2 = "__int128" if esz == 64 else "int64_t"
        if key == (0, 0x10): body = f"r_.{I}[i]=a.{I}[i]+b.{I}[i];"
        elif key == (1, 0x10): body = f"r_.{I}[i]=a.{I}[i]-b.{I}[i];"
        elif key == (0, 0x13) and esz < 64: body = f"r_.{I}[i]=a.{I}[i]*b.{I}[i];"
        elif key == (0, 0x12) and esz < 64: return self.vloop(rd, lanes, f"r_.{I}[i]+=a.{I}[i]*b.{I}[i];", src, width, acc=True)
        elif key == (1, 0x12) and esz < 64: return self.vloop(rd, lanes, f"r_.{I}[i]-=a.{I}[i]*b.{I}[i];", src, width, acc=True)
        elif key == (1, 0x11): body = f"r_.{I}[i]=a.{I}[i]==b.{I}[i]?{ones}:0;"
        elif key == (0, 0x11): body = f"r_.{I}[i]=(a.{I}[i]&b.{I}[i])?{ones}:0;"
        elif key == (0, 0x06): body = f"r_.{I}[i]=a.{S_}[i]>b.{S_}[i]?{ones}:0;"
        elif key == (1, 0x06): body = f"r_.{I}[i]=a.{I}[i]>b.{I}[i]?{ones}:0;"
        elif key == (0, 0x07): body = f"r_.{I}[i]=a.{S_}[i]>=b.{S_}[i]?{ones}:0;"
        elif key == (1, 0x07): body = f"r_.{I}[i]=a.{I}[i]>=b.{I}[i]?{ones}:0;"
        elif key == (0, 0x0C): body = f"r_.{I}[i]=a.{S_}[i]>b.{S_}[i]?a.{I}[i]:b.{I}[i];"
        elif key == (1, 0x0C): body = f"r_.{I}[i]=a.{I}[i]>b.{I}[i]?a.{I}[i]:b.{I}[i];"
        elif key == (0, 0x0D): body = f"r_.{I}[i]=a.{S_}[i]<b.{S_}[i]?a.{I}[i]:b.{I}[i];"
        elif key == (1, 0x0D): body = f"r_.{I}[i]=a.{I}[i]<b.{I}[i]?a.{I}[i]:b.{I}[i];"
        elif key == (0, 0x0E): body = f"r_.{I}[i]=a.{S_}[i]>b.{S_}[i]?a.{I}[i]-b.{I}[i]:b.{I}[i]-a.{I}[i];"
        elif key == (1, 0x0E): body = f"r_.{I}[i]=a.{I}[i]>b.{I}[i]?a.{I}[i]-b.{I}[i]:b.{I}[i]-a.{I}[i];"
        elif key == (0, 0x0F): return self.vloop(rd, lanes, f"r_.{I}[i]+=a.{S_}[i]>b.{S_}[i]?a.{I}[i]-b.{I}[i]:b.{I}[i]-a.{I}[i];", src, width, acc=True)
        elif key == (1, 0x0F): return self.vloop(rd, lanes, f"r_.{I}[i]+=a.{I}[i]>b.{I}[i]?a.{I}[i]-b.{I}[i]:b.{I}[i]-a.{I}[i];", src, width, acc=True)
        elif opcode in (0, 2, 4) and esz < 64:               # (S/U)HADD, (S/U)RHADD, (S/U)HSUB
            v_ = S_ if not U else I
            e = {0: f"((int64_t)a.{v_}[i]+b.{v_}[i])>>1", 2: f"((int64_t)a.{v_}[i]+b.{v_}[i]+1)>>1",
                 4: f"((int64_t)a.{v_}[i]-b.{v_}[i])>>1"}[opcode]
            body = f"r_.{I}[i]=({UT[esz]})({e});"
        elif opcode in (1, 5):                               # saturating add / sub
            sgn = "+" if opcode == 1 else "-"
            if U:
                if opcode == 1:
                    body = f"{UT[esz]} s_=a.{I}[i]+b.{I}[i]; if(s_<a.{I}[i]){{ s_=({UT[esz]})-1; g_fpsr|=1u<<27; }} r_.{I}[i]=s_;"
                else:
                    body = f"if(a.{I}[i]<b.{I}[i]){{ r_.{I}[i]=0; g_fpsr|=1u<<27; }} else r_.{I}[i]=a.{I}[i]-b.{I}[i];"
            elif esz < 64:
                body = f"r_.{I}[i]=({UT[esz]})sat_s((int64_t)a.{S_}[i]{sgn}b.{S_}[i],{esz});"
            else:
                body = (f"__int128 s_=(__int128)a.sd[i]{sgn}b.sd[i]; if(s_>INT64_MAX){{ s_=INT64_MAX; g_fpsr|=1u<<27; }} "
                        f"if(s_<INT64_MIN){{ s_=INT64_MIN; g_fpsr|=1u<<27; }} r_.sd[i]=(int64_t)s_;")
        elif opcode in (8, 10):                              # SSHL/USHL, SRSHL/URSHL (shift by signed byte)
            rnd = opcode == 10
            if U:
                right = f"(sh_<= -{esz}+{1 if rnd else 0}?0:((({W2})a.{I}[i]{'+(((' + W2 + ')1)<<(-sh_-1))' if rnd else ''})>>-sh_))"
            else:
                right = f"(sh_<-{esz}?(a.{S_}[i]<0?-1:0):((({W2})a.{S_}[i]{'+(((' + W2 + ')1)<<(-sh_-1))' if rnd else ''})>>-sh_))"
            body = f"int sh_=(int8_t)b.{I}[i]; r_.{I}[i]=({UT[esz]})(sh_>=0?(sh_>={esz}?0:(({UT[esz]})a.{I}[i]<<sh_)):{right});"
        elif opcode == 0x16 and esz in (16, 32):             # SQDMULH / SQRDMULH
            r = f"+(1ll<<{esz - 1})" if U else ""
            body = f"r_.{S_}[i]=({ST[esz]})sat_s(((int64_t)2*a.{S_}[i]*b.{S_}[i]{r})>>{esz},{esz});"
        elif not scalar and opcode in (0x17, 0x14, 0x15):    # ADDP, (S/U)MAXP, (S/U)MINP
            if opcode == 0x17 and not U:
                return self.pairwise(rd, lanes, I, "{x}+{y}", src, width)
            v_ = I if U else S_
            cmp = ">" if opcode == 0x14 else "<"
            return self.pairwise(rd, lanes, v_, f"({{x}}{cmp}{{y}}?{{x}}:{{y}})", src, width)
        else:
            raise Unsupported(f"int3same U{U} {opcode:x}")
        return self.vloop(rd, lanes, body, src, width)

    def pairwise(self, rd, lanes, F, op, src, width):
        half = lanes // 2
        x0, y0 = f"a.{F}[2*i]", f"a.{F}[2*i+1]"
        x1, y1 = f"b.{F}[2*(i-{half})]", f"b.{F}[2*(i-{half})+1]"
        body = f"r_.{F}[i]= i<{half} ? {op.format(x=x0, y=y0)} : {op.format(x=x1, y=y1)};"
        return self.vloop(rd, lanes, body, src, width)

    def scalar_pairwise(self, a, w, U, size, rd, rn):
        opcode = bits(w, 16, 12)
        if not U and opcode == 0x1B and size == 3:
            return f"setDb({rd},V[{rn}].d[0]+V[{rn}].d[1]);"
        if U:
            esz = 64 if size & 1 else 32
            F, k = FL[esz], ("s" if esz == 32 else "d")
            x, y = f"V[{rn}].{F}[0]", f"V[{rn}].{F}[1]"
            hi = size >> 1
            e = {(0x0D, 0): f"{x}+{y}", (0x0F, 0): f"fmax_{k}({x},{y})", (0x0F, 1): f"fmin_{k}({x},{y})",
                 (0x0C, 0): f"fmaxnm_{k}({x},{y})", (0x0C, 1): f"fminnm_{k}({x},{y})"}.get((opcode, hi))
            if e:
                return self.fset(rd, esz, e)
        raise Unsupported("scalar pairwise")

    # ---------------- three different (long / wide / narrow-high)
    def three_diff(self, a, w, Q, U, size, rd, rn, rm):
        opcode = bits(w, 15, 12)
        esz = 8 << size
        if esz == 64:
            raise Unsupported("3diff size")
        wide = esz * 2
        n_ = 64 // esz                                       # result lanes
        off = n_ if Q else 0                                 # the "2" forms read the upper halves
        Ni, Ns, Wi, Ws = LN[esz], SL[esz], LN[wide], SL[wide]
        v_ = Ns if not U else Ni
        src = {"a": rn, "b": rm}
        ext = lambda r: f"({ST[wide] if not U else UT[wide]}){r}.{v_}[i+{off}]"   # noqa: E731
        if opcode in (0, 2):
            body = f"r_.{Wi}[i]={ext('a')}{'+' if opcode == 0 else '-'}{ext('b')};"
        elif opcode in (1, 3):
            body = f"r_.{Wi}[i]=a.{Wi}[i]{'+' if opcode == 1 else '-'}{ext('b')};"
        elif opcode == 0xC:
            body = f"r_.{Wi}[i]=({UT[wide]})({ext('a')}*{ext('b')});"
        elif opcode in (8, 0xA):
            return self.vloop(rd, n_, f"r_.{Wi}[i]{'+' if opcode == 8 else '-'}=({UT[wide]})({ext('a')}*{ext('b')});", src, 16, acc=True)
        elif opcode == 7:
            body = f"r_.{Wi}[i]=({UT[wide]})({ext('a')}>{ext('b')}?{ext('a')}-{ext('b')}:{ext('b')}-{ext('a')});"
        elif opcode == 5:
            return self.vloop(rd, n_, f"r_.{Wi}[i]+=({UT[wide]})({ext('a')}>{ext('b')}?{ext('a')}-{ext('b')}:{ext('b')}-{ext('a')});", src, 16, acc=True)
        elif opcode in (4, 6):                               # ADDHN / SUBHN (+R)
            rnd = f"+((uint64_t)1<<{esz - 1})" if U else ""
            op = "+" if opcode == 4 else "-"
            if Q:
                return self.vloop(rd, n_, f"r_.{Ni}[i+{n_}]=({UT[esz]})(((uint64_t)a.{Wi}[i]{op}b.{Wi}[i]{rnd})>>{esz});",
                                  src, 16, acc=True)
            body = f"r_.{Ni}[i]=({UT[esz]})(((uint64_t)a.{Wi}[i]{op}b.{Wi}[i]{rnd})>>{esz});"
            return self.vloop(rd, n_, body, src, 8)
        else:
            raise Unsupported(f"3diff {opcode:x}")
        return self.vloop(rd, n_, body, src, 16)

    # ---------------- two-register misc
    def two_misc(self, a, w, Q, U, size, rd, rn, width, scalar):
        opcode = bits(w, 16, 12)
        src = {"a": rn}
        if opcode >= 0x18 or opcode in (0x0C, 0x0D, 0x0E, 0x0F) and size >= 2:
            hi, sz = size >> 1, size & 1
            esz = 64 if sz else 32
            lanes = 1 if scalar else (128 if Q else 64) // esz
            width = esz // 8 if scalar else width
            F, I, sfx = FL[esz], LN[esz], FSUF[esz]
            ones = f"({UT[esz]})-1"
            key = (U, opcode, hi)
            k = "s" if esz == 32 else "d"
            cvt = {(0, 0x1A, 0): ("s", 1), (0, 0x1B, 0): ("s", 3), (0, 0x1C, 0): ("s", 2), (0, 0x1A, 1): ("s", 4),
                   (0, 0x1B, 1): ("s", 0), (1, 0x1A, 0): ("u", 1), (1, 0x1B, 0): ("u", 3), (1, 0x1C, 0): ("u", 2),
                   (1, 0x1A, 1): ("u", 4), (1, 0x1B, 1): ("u", 0)}.get(key)
            if cvt:
                body = f"r_.{I}[i]=cvt_{cvt[0]}{esz}((double)a.{F}[i],{cvt[1]});"
            elif key in ((0, 0x1D, 0), (1, 0x1D, 0)):
                cast = f"({'float' if esz == 32 else 'double'})a.{(SL if not U else LN)[esz]}[i]"
                body = f"r_.{F}[i]={cast};"
            elif key == (0, 0x0F, 1): body = f"r_.{I}[i]=a.{I}[i]&~(({UT[esz]})1<<{esz - 1});"
            elif key == (1, 0x0F, 1): body = f"r_.{I}[i]=a.{I}[i]^(({UT[esz]})1<<{esz - 1});"
            elif key == (1, 0x1F, 1): body = f"r_.{F}[i]=sqrt{sfx}(a.{F}[i]);"
            elif key == (0, 0x0C, 1): body = f"r_.{I}[i]=a.{F}[i]>0?{ones}:0;"
            elif key == (0, 0x0D, 1): body = f"r_.{I}[i]=a.{F}[i]==0?{ones}:0;"
            elif key == (0, 0x0E, 1): body = f"r_.{I}[i]=a.{F}[i]<0?{ones}:0;"
            elif key == (1, 0x0C, 1): body = f"r_.{I}[i]=a.{F}[i]>=0?{ones}:0;"
            elif key == (1, 0x0D, 1): body = f"r_.{I}[i]=a.{F}[i]<=0?{ones}:0;"
            elif key in ((0, 0x18, 0), (0, 0x18, 1), (0, 0x19, 0), (0, 0x19, 1), (1, 0x18, 0), (1, 0x19, 0), (1, 0x19, 1)):
                fn = {(0, 0x18, 0): f"rinte_{k}", (0, 0x18, 1): f"ceil{sfx}", (0, 0x19, 0): f"floor{sfx}",
                      (0, 0x19, 1): f"trunc{sfx}", (1, 0x18, 0): f"round{sfx}", (1, 0x19, 0): f"rinte_{k}",
                      (1, 0x19, 1): f"rinte_{k}"}[key]
                body = f"r_.{F}[i]={fn}(a.{F}[i]);"
            elif key == (0, 0x1D, 1): body = f"r_.{F}[i]=1/a.{F}[i];"          # FRECPE (exact, not the 8-bit estimate)
            elif key == (1, 0x1D, 1): body = f"r_.{F}[i]=1/sqrt{sfx}(a.{F}[i]);"  # FRSQRTE (exact)
            else:
                raise Unsupported(f"fp2misc U{U} {opcode:x} {hi}")
            return self.vloop(rd, lanes, body, src, width)
        esz = 8 << size
        if scalar:
            lanes, width = 1, esz // 8
        else:
            lanes = (128 if Q else 64) // esz
        I, S_ = LN[esz], SL[esz]
        ones = f"({UT[esz]})-1"
        key = (U, opcode)
        if opcode in (0, 1) and not scalar:                  # REV64 / REV32 / REV16
            cont = {(0, 0): 64, (1, 0): 32, (0, 1): 16}.get((U, opcode))
            if cont is None or esz >= cont:
                raise Unsupported("rev")
            k = cont // esz
            body = f"r_.{I}[i]=a.{I}[i^{k - 1}];"
        elif key == (0, 5) and size == 0: body = "r_.b[i]=(uint8_t)__builtin_popcount(a.b[i]);"
        elif key == (1, 5) and size == 0: body = "r_.b[i]=(uint8_t)~a.b[i];"
        elif key == (1, 5) and size == 1:
            lanes, I = (16 if Q else 8), "b"
            body = "r_.b[i]=(uint8_t)(rbit32(a.b[i])>>24);"
        elif key == (0, 0x0B): body = f"r_.{I}[i]=a.{S_}[i]<0?-a.{I}[i]:a.{I}[i];"
        elif key == (1, 0x0B): body = f"r_.{I}[i]=0-a.{I}[i];"
        elif key == (0, 8): body = f"r_.{I}[i]=a.{S_}[i]>0?{ones}:0;"
        elif key == (0, 9): body = f"r_.{I}[i]=a.{I}[i]==0?{ones}:0;"
        elif key == (0, 0x0A): body = f"r_.{I}[i]=a.{S_}[i]<0?{ones}:0;"
        elif key == (1, 8): body = f"r_.{I}[i]=a.{S_}[i]>=0?{ones}:0;"
        elif key == (1, 9): body = f"r_.{I}[i]=a.{S_}[i]<=0?{ones}:0;"
        elif key == (1, 4) and esz < 64: body = f"r_.{I}[i]=({UT[esz]})(clz32(a.{I}[i])-{32 - esz});"
        elif key == (0, 4) and esz < 64: body = f"r_.{I}[i]=({UT[esz]})(cls32((uint32_t)(int32_t)a.{S_}[i])-{32 - esz});"
        elif opcode in (2, 6) and esz < 64 and not scalar:   # SADDLP/UADDLP, SADALP/UADALP
            Wd = 2 * esz
            v_ = S_ if not U else I
            e = f"({UT[Wd]})(({ST[Wd] if not U else UT[Wd]})a.{v_}[2*i]+({ST[Wd] if not U else UT[Wd]})a.{v_}[2*i+1])"
            return self.vloop(rd, lanes // 2, f"r_.{LN[Wd]}[i]{'+' if opcode == 6 else ''}={e};", src, width, acc=opcode == 6)
        elif opcode in (0x12, 0x14) or (U and opcode == 0x12):   # XTN / SQXTN / UQXTN / SQXTUN
            if esz == 64:
                raise Unsupported("xtn size")
            Wd = 2 * esz
            nl = 64 // esz
            if opcode == 0x12 and not U:
                e = f"({UT[esz]})a.{LN[Wd]}[i]"
            elif opcode == 0x12 and U:
                e = f"({UT[esz]})sat_u(a.{SL[Wd]}[i],{esz})"
            elif not U:
                e = f"({UT[esz]})sat_s(a.{SL[Wd]}[i],{esz})"
            else:
                e = f"({UT[esz]})sat_uu(a.{LN[Wd]}[i],{esz})"
            if scalar:
                f = {8: "setBb", 16: "setHb", 32: "setSb"}[esz]
                return f"{f}({rd},{e.replace('[i]', '[0]').replace('a.', f'V[{rn}].')});"
            if Q:
                return self.vloop(rd, nl, f"r_.{I}[i+{nl}]={e};", src, 16, acc=True)
            return self.vloop(rd, nl, f"r_.{I}[i]={e};", src, 8)
        elif key == (1, 0x13) and esz < 64:                  # SHLL
            nl = 64 // esz
            off = nl if Q else 0
            return self.vloop(rd, nl, f"r_.{LN[2 * esz]}[i]=({UT[2 * esz]})a.{I}[i+{off}]<<{esz};", src, 16)
        elif opcode in (0x16, 0x17) and not scalar:          # FCVTN / FCVTL (single <-> double; half when sz=0)
            sz = size & 1
            if opcode == 0x16:
                if not sz:
                    raise Unsupported("fcvtn half")
                if Q:
                    return self.vloop(rd, 2, f"r_.f[i+2]=(float)a.fd[i];", src, 16, acc=True)
                return self.vloop(rd, 2, f"r_.f[i]=(float)a.fd[i];", src, 8)
            if not sz:
                off = 4 if Q else 0
                return self.vloop(rd, 4, f"r_.f[i]=h2f(a.h[i+{off}]);", src, 16)
            off = 2 if Q else 0
            return self.vloop(rd, 2, f"r_.fd[i]=(double)a.f[i+{off}];", src, 16)
        else:
            raise Unsupported(f"2misc U{U} {opcode:x}")
        return self.vloop(rd, lanes, body, src, width)

    # ---------------- across lanes
    def across(self, a, w, Q, U, size, rd, rn):
        opcode = bits(w, 16, 12)
        if opcode in (0x0C, 0x0F) and U:                     # FMAXNMV / FMINNMV / FMAXV / FMINV (4S only)
            if not Q or size & 1:
                raise Unsupported("fmaxv")
            k = "fmaxnm_s" if opcode == 0x0C else "fmax_s"
            if size >> 1:
                k = k.replace("max", "min")
            x = f"V[{rn}].f"
            return f"setS({rd},{k}({k}({x}[0],{x}[1]),{k}({x}[2],{x}[3])));"
        esz = 8 << size
        lanes = (128 if Q else 64) // esz
        I, S_ = LN[esz], SL[esz]
        if opcode == 0x1B and not U:                         # ADDV
            acc, e, res = f"{UT[esz]} s_=0;", f"s_+=V[{rn}].{I}[i];", "s_"
            outsz = esz
        elif opcode == 0x03:                                 # SADDLV / UADDLV
            v_ = S_ if not U else I
            acc, e, res = f"{ST[2 * esz] if not U else UT[2 * esz]} s_=0;", f"s_+=V[{rn}].{v_}[i];", f"({UT[2 * esz]})s_"
            outsz = 2 * esz
        elif opcode in (0x0A, 0x1A):                         # (S/U)MAXV, (S/U)MINV
            v_ = S_ if not U else I
            cmp = ">" if opcode == 0x0A else "<"
            acc = f"{ST[esz] if not U else UT[esz]} s_=V[{rn}].{v_}[0];"
            e, res, outsz = f"if(V[{rn}].{v_}[i]{cmp}s_) s_=V[{rn}].{v_}[i];", f"({UT[esz]})s_", esz
        else:
            raise Unsupported(f"across {opcode:x}")
        f = {8: "setBb", 16: "setHb", 32: "setSb", 64: "setDb"}[outsz]
        return f"{{ {acc} for(int i=0;i<{lanes};i++){{ {e} }} {f}({rd},{res}); }}"

    # ---------------- copy
    def simd_copy(self, a, w, Q, op, rd, rn):
        imm5, imm4 = bits(w, 20, 16), bits(w, 14, 11)
        lo = (imm5 & -imm5).bit_length() - 1
        if lo < 0 or lo > 3:
            raise Unsupported("copy imm5")
        esz = 8 << lo
        idx = imm5 >> (lo + 1)
        I = LN[esz]
        lanes = (128 if Q else 64) // esz
        width = 16 if Q else 8
        if op == 1:                                          # INS (element)
            src_idx = imm4 >> lo
            return f"V[{rd}].{I}[{idx}]=V[{rn}].{I}[{src_idx}];"
        if imm4 == 0:                                        # DUP (element)
            return self.vloop(rd, lanes, f"r_.{I}[i]=a.{I}[{idx}];", {"a": rn}, width)
        if imm4 == 1:                                        # DUP (general)
            return self.vloop(rd, lanes, f"r_.{I}[i]=({UT[esz]}){self.X(rn)};", {}, width)
        if imm4 == 3:                                        # INS (general)
            return f"V[{rd}].{I}[{idx}]=({UT[esz]}){self.X(rn)};"
        if imm4 == 5:                                        # SMOV
            return self.setr(rd, f"({'(uint64_t)(int64_t)' if Q else '(uint32_t)(int32_t)'}V[{rn}].{SL[esz]}[{idx}])", bool(Q))
        if imm4 == 7:                                        # UMOV
            return self.setr(rd, f"V[{rn}].{I}[{idx}]", bool(Q))
        raise Unsupported("copy")

    # ---------------- permute
    def permute(self, a, w, Q, size, rd, rn, rm):
        opcode = bits(w, 14, 12)
        esz = 8 << size
        if esz == 64 and not Q:
            raise Unsupported("permute 1d")
        n_ = (128 if Q else 64) // esz
        I = LN[esz]
        half = n_ // 2
        assigns = []
        for i in range(n_):
            if opcode in (3, 7):                             # ZIP1 / ZIP2
                base = 0 if opcode == 3 else half
                src = ("a" if i % 2 == 0 else "b", base + i // 2)
            elif opcode in (1, 5):                           # UZP1 / UZP2
                j = 2 * i + (opcode == 5)
                src = ("a", j) if j < n_ else ("b", j - n_)
            elif opcode in (2, 6):                           # TRN1 / TRN2
                p = opcode == 6
                src = ("a", (i & ~1) + p) if i % 2 == 0 else ("b", (i & ~1) + p)
            else:
                raise Unsupported("permute")
            assigns.append(f"r_.{I}[{i}]={src[0]}.{I}[{src[1]}];")
        return f"{{ vreg_t a=V[{rn}], b=V[{rm}], r_={{0}}; {' '.join(assigns)} V[{rd}]=r_; }}"

    # ---------------- modified immediate
    def mod_imm(self, a, w, Q, op, rd):
        cmode, o2 = bits(w, 15, 12), bits(w, 11, 11)
        imm8 = (bits(w, 18, 16) << 5) | bits(w, 9, 5)
        if o2:
            raise Unsupported("fmov h vector")
        if cmode == 15 and op and not Q:
            raise Unsupported("fmov 1d")
        imm = adv_simd_expand_imm(op, cmode, imm8)
        hi = f"0x{imm:X}ull" if Q else "0"
        is_orr = cmode < 12 and cmode & 1
        if is_orr:
            o = "&~" if op else "|"
            hi_stmt = f"V[{rd}].d[1]=V[{rd}].d[1]{o}0x{imm:X}ull;" if Q else f"V[{rd}].d[1]=0;"
            return f"V[{rd}].d[0]=V[{rd}].d[0]{o}0x{imm:X}ull; {hi_stmt}"
        if op and (cmode < 12 or cmode in (12, 13)):         # MVNI
            imm = ~imm & 0xFFFFFFFFFFFFFFFF
            hi = f"0x{imm:X}ull" if Q else "0"
        return f"V[{rd}].d[0]=0x{imm:X}ull; V[{rd}].d[1]={hi};"

    # ---------------- shift by immediate
    def shift_imm(self, a, w, Q, U, rd, rn, width, scalar):
        immh, immb, opcode = bits(w, 22, 19), bits(w, 18, 16), bits(w, 15, 11)
        if immh == 0:
            raise Unsupported("shift immh")
        hsb = immh.bit_length() - 1
        esz = 8 << hsb
        immhb = (immh << 3) | immb
        shr, shl = 2 * esz - immhb, immhb - esz
        src = {"a": rn}
        if scalar:
            lanes, width = 1, esz // 8
        else:
            if esz == 64 and not Q and opcode not in (0x10, 0x11, 0x12, 0x13, 0x14):
                raise Unsupported("shift 1d")
            lanes = (128 if Q else 64) // esz
        I, S_, T = LN[esz], SL[esz], UT[esz]
        W2 = "__int128" if esz == 64 else "int64_t"
        if opcode in (0, 2, 4, 6):                           # (S/U)SHR, (S/U)SRA, (S/U)RSHR, (S/U)RSRA
            rnd = opcode in (4, 6)
            accum = opcode in (2, 6)
            v_ = I if U else S_
            e = f"((({W2})a.{v_}[i]{'+((' + W2 + ')1<<' + str(shr - 1) + ')' if rnd else ''})>>{shr})" if shr < esz or rnd else \
                (f"0" if U else f"(a.{S_}[i]<0?-1:0)")
            if shr == esz and not rnd:
                e = "0" if U else f"(a.{S_}[i]<0?-1:0)"
            body = f"r_.{I}[i]{'+' if accum else ''}=({T}){e};"
            return self.vloop(rd, lanes, body, src, width, acc=accum)
        if opcode == 0x0A and not U:                         # SHL
            return self.vloop(rd, lanes, f"r_.{I}[i]=({T})(a.{I}[i]<<{shl});", src, width)
        if opcode == 0x0A and U:                             # SLI
            m = ((1 << esz) - 1) << shl & ((1 << esz) - 1)
            return self.vloop(rd, lanes, f"r_.{I}[i]=(r_.{I}[i]&({T})~0x{m:X}ull)|({T})(a.{I}[i]<<{shl});", src, width, acc=True)
        if opcode == 0x08 and U:                             # SRI
            m = ((1 << esz) - 1) >> shr if shr < esz else 0
            e = f"({T})(a.{I}[i]>>{shr})" if shr < esz else "0"
            return self.vloop(rd, lanes, f"r_.{I}[i]=(r_.{I}[i]&({T})~0x{m:X}ull)|{e};", src, width, acc=True)
        if opcode == 0x0E or (opcode == 0x0C and U):         # SQSHL/UQSHL/SQSHLU (immediate)
            if esz == 64:
                raise Unsupported("qshl 64")
            if opcode == 0x0C:
                e = f"sat_u((int64_t)a.{S_}[i]<<{shl},{esz})"
            elif U:
                e = f"sat_uu((uint64_t)a.{I}[i]<<{shl},{esz})"
            else:
                e = f"sat_s((int64_t)a.{S_}[i]<<{shl},{esz})"
            return self.vloop(rd, lanes, f"r_.{I}[i]=({T}){e};", src, width)
        if opcode in (0x10, 0x11, 0x12, 0x13):              # (R)SHRN, SQ(R)SHR(U)N, UQ(R)SHRN: narrow
            if esz == 64:
                raise Unsupported("shrn size")
            Wd = 2 * esz
            shr = 2 * esz - immhb
            rnd = opcode in (0x11, 0x13)
            r = f"+((({'__int128' if Wd == 64 else 'int64_t'})1)<<{shr - 1})" if rnd else ""
            if opcode in (0x10, 0x11) and not U:
                e = f"({T})(((({'unsigned __int128' if Wd == 64 else 'uint64_t'})a.{LN[Wd]}[i]){r})>>{shr})"
            elif opcode in (0x10, 0x11) and U:              # SQSHRUN / SQRSHRUN
                e = f"({T})sat_u((int64_t)(((__int128)a.{SL[Wd]}[i]{r})>>{shr}),{esz})"
            elif not U:
                e = f"({T})sat_s((int64_t)(((__int128)a.{SL[Wd]}[i]{r})>>{shr}),{esz})"
            else:
                e = f"({T})sat_uu((uint64_t)(((unsigned __int128)a.{LN[Wd]}[i]{r})>>{shr}),{esz})"
            nl = 64 // esz
            if scalar:
                f = {8: "setBb", 16: "setHb", 32: "setSb"}[esz]
                return f"{{ vreg_t a=V[{rn}]; {f}({rd},{e.replace('[i]', '[0]')}); }}"
            if Q:
                return self.vloop(rd, nl, f"r_.{I}[i+{nl}]={e};", src, 16, acc=True)
            return self.vloop(rd, nl, f"r_.{I}[i]={e};", src, 8)
        if opcode == 0x14 and not scalar:                    # SSHLL / USHLL (SXTL / UXTL)
            if esz == 64:
                raise Unsupported("shll size")
            Wd = 2 * esz
            nl = 64 // esz
            off = nl if Q else 0
            v_ = I if U else S_
            return self.vloop(rd, nl, f"r_.{LN[Wd]}[i]=({UT[Wd]})(({ST[Wd] if not U else UT[Wd]})a.{v_}[i+{off}]<<{shl});", src, 16)
        if opcode == 0x1C and esz in (32, 64):               # SCVTF / UCVTF (fixed)
            F = FL[esz]
            v_ = I if U else S_
            return self.vloop(rd, lanes, f"r_.{F}[i]=ldexp{FSUF[esz]}(({'float' if esz == 32 else 'double'})a.{v_}[i],-{shr});", src, width)
        if opcode == 0x1F and esz in (32, 64):               # FCVTZS / FCVTZU (fixed)
            F = FL[esz]
            fn = ("cvt_u" if U else "cvt_s") + str(esz)
            return self.vloop(rd, lanes, f"r_.{I}[i]={fn}(ldexp((double)a.{F}[i],{shr}),0);", src, width)
        raise Unsupported(f"shift imm U{U} {opcode:x}")

    # ---------------- by element
    def by_elem(self, a, w, Q, U, size, rd, rn, width, scalar):
        opcode = bits(w, 15, 12)
        L, M, H = bits(w, 21, 21), bits(w, 20, 20), bits(w, 11, 11)
        rm = bits(w, 19, 16)
        fp = opcode in (1, 5, 9) and not (U and opcode != 9)
        if fp:
            sz = size & 1
            if size < 2:
                raise Unsupported("fp16 by element")
            esz = 64 if sz else 32
            idx = H if sz else (H << 1) | L
            rm |= M << 4
            F = FL[esz]
            lanes = 1 if scalar else (128 if Q else 64) // esz
            width = esz // 8 if scalar else width
            fm = "fmaf" if esz == 32 else "fma"
            src = {"a": rn, "b": rm}
            e = f"b.{F}[{idx}]"
            if opcode == 1: return self.vloop(rd, lanes, f"r_.{F}[i]={fm}(a.{F}[i],{e},r_.{F}[i]);", src, width, acc=True)
            if opcode == 5: return self.vloop(rd, lanes, f"r_.{F}[i]={fm}(-a.{F}[i],{e},r_.{F}[i]);", src, width, acc=True)
            if opcode == 9 and not U: return self.vloop(rd, lanes, f"r_.{F}[i]=a.{F}[i]*{e};", src, width)
            raise Unsupported("fp by elem")
        if opcode == 0xE and size == 2 and not scalar:                      # SDOT / UDOT (by element)
            return self.dot(rd, rn, rm | (M << 4), U, width, (H << 1) | L)
        esz = 8 << size
        if esz == 16:
            idx = (H << 2) | (L << 1) | M
        elif esz == 32:
            idx = (H << 1) | L
            rm |= M << 4
        else:
            raise Unsupported("by elem size")
        I, S_ = LN[esz], SL[esz]
        src = {"a": rn, "b": rm}
        if scalar:
            if opcode in (0xC, 0xD):
                lanes, width = 1, esz // 8
            else:
                raise Unsupported("scalar by elem")
        else:
            lanes = (128 if Q else 64) // esz
        e = f"b.{I}[{idx}]"
        if opcode == 8 and not U: return self.vloop(rd, lanes, f"r_.{I}[i]=a.{I}[i]*{e};", src, width)
        if opcode == 0 and U: return self.vloop(rd, lanes, f"r_.{I}[i]+=a.{I}[i]*{e};", src, width, acc=True)
        if opcode == 4 and U: return self.vloop(rd, lanes, f"r_.{I}[i]-=a.{I}[i]*{e};", src, width, acc=True)
        if opcode in (0xC, 0xD) and not U:                   # SQDMULH / SQRDMULH by element
            r = f"+(1ll<<{esz - 1})" if opcode == 0xD else ""
            return self.vloop(rd, lanes, f"r_.{S_}[i]=({ST[esz]})sat_s(((int64_t)2*a.{S_}[i]*b.{S_}[{idx}]{r})>>{esz},{esz});", src, width)
        if opcode in (0xA, 0x2, 0x6):                        # (S/U)MULL, (S/U)MLAL, (S/U)MLSL by element
            nl = 64 // esz
            off = nl if Q else 0
            Wd = 2 * esz
            cast = ST[Wd] if not U else UT[Wd]
            v_ = I if U else S_
            prod = f"({UT[Wd]})(({cast})a.{v_}[i+{off}]*({cast})b.{v_}[{idx}])"
            if opcode == 0xA:
                return self.vloop(rd, nl, f"r_.{LN[Wd]}[i]={prod};", src, 16)
            return self.vloop(rd, nl, f"r_.{LN[Wd]}[i]{'+' if opcode == 2 else '-'}={prod};", src, 16, acc=True)
        raise Unsupported(f"by elem {opcode:x}")
