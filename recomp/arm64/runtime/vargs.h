// AAPCS64 variadic-argument readers shared by the hand-written imports (printf family, JNI Call*Method),
// plus binary128 (long double) conversions.
#pragma once
#include "rt.h"

// ------------------------------------------------------------------ long double (binary128) <-> double
static inline double q2d(unsigned __int128 q) {
  uint64_t hi = (uint64_t)(q >> 64), lo = (uint64_t)q;
  int s = (int)(hi >> 63), e = (int)((hi >> 48) & 0x7FFF);
  uint64_t m = ((hi & 0xFFFFFFFFFFFFull) << 4) | (lo >> 60);       // top 52 mantissa bits
  double d;
  if (e == 0x7FFF) d = (m || (lo << 4)) ? NAN : INFINITY;
  else if (e == 0) d = 0.0;                                          // binary128 subnormals underflow a double
  else d = ldexp(1.0 + (double)m / 4503599627370496.0, e - 16383);
  return s ? -d : d;
}
static inline unsigned __int128 d2q(double d) {
  uint64_t u = d2u(d), s = u >> 63, e = (u >> 52) & 0x7FF, m = u & 0xFFFFFFFFFFFFFull;
  uint64_t qe;
  if (e == 0x7FF) qe = 0x7FFF;
  else if (e == 0) {
    if (!m) qe = 0;
    else { int sh = __builtin_clzll(m) - 11; m = (m << sh) & 0xFFFFFFFFFFFFFull; qe = 15361 - sh; }   // normalise
  } else qe = e - 1023 + 16383;
  uint64_t hi = (s << 63) | (qe << 48) | (m >> 4), lo = m << 60;
  return ((unsigned __int128)hi << 64) | lo;
}
static inline void retq(double d) { vreg_t z = {0}; z.q = d2q(d); V[0] = z; }   // long double results go in q0

// ------------------------------------------------------------------ varargs readers (AAPCS64)
// mode 0: the variadic call itself; gr/vr = next x / v register, stk = next stack slot.
// mode 1: a va_list: { void *__stack; void *__gr_top; void *__vr_top; int __gr_offs; int __vr_offs; }.
typedef struct { int mode; int gr, vr; uint64_t stk, gr_top, vr_top; int32_t gr_offs, vr_offs; } areader;
static inline areader regs(int named_gr, int named_vr) { areader r = { 0, named_gr, named_vr, g_x[31], 0, 0, 0, 0 }; return r; }
static inline areader valist(uint64_t va) {
  areader r = { 1, 0, 0, RDP(va), RDP(va + 8), RDP(va + 16), (int32_t)M32(va + 24), (int32_t)M32(va + 28) };
  return r;
}
static inline uint64_t rdx(areader *r) {                       // integer / pointer argument
  if (r->mode == 0) { if (r->gr < 8) return g_x[r->gr++]; uint64_t v = M64(r->stk); r->stk += 8; return v; }
  if (r->gr_offs < 0) { int32_t o = r->gr_offs; r->gr_offs += 8; if (r->gr_offs <= 0) return M64(r->gr_top + (int64_t)o); }
  uint64_t v = M64(r->stk); r->stk += 8; return v;
}
static inline double rdd(areader *r) {                         // double (floats are promoted to double)
  if (r->mode == 0) { if (r->vr < 8) return V[r->vr++].fd[0]; double v = MF64(r->stk); r->stk += 8; return v; }
  if (r->vr_offs < 0) { int32_t o = r->vr_offs; r->vr_offs += 16; if (r->vr_offs <= 0) return MF64(r->vr_top + (int64_t)o); }
  double v = MF64(r->stk); r->stk += 8; return v;
}
static inline double rdq(areader *r) {                         // long double (binary128), 16-byte aligned on the stack
  unsigned __int128 q;
  if (r->mode == 0 && r->vr < 8) return q2d(V[r->vr++].q);
  if (r->mode == 1 && r->vr_offs < 0) {
    int32_t o = r->vr_offs; r->vr_offs += 16;
    if (r->vr_offs <= 0) { memcpy(&q, (void *)P(r->vr_top + (int64_t)o), 16); return q2d(q); }
  }
  r->stk = (r->stk + 15) & ~15ull; memcpy(&q, (void *)P(r->stk), 16); r->stk += 16; return q2d(q);
}

