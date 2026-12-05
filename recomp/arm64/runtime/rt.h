// Runtime interface for lifted AArch64 (arm64-v8a) code.
//
// Guest registers are 64-bit, but the whole guest (image, heap, stacks) lives in wasm32 memory, so every
// guest address fits in 32 bits: memory accesses truncate the address with P(). Guest pointers stored in
// guest memory are still 8 bytes (LP64), which is what the arm64 code expects.
//
// ANDWASM_NATIVE (difftest builds only): guest memory is an arena at rt_mem and guest addresses are
// offsets into it, so lifted code can be checked natively on a 64-bit host.
#pragma once
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <setjmp.h>

typedef struct { uint32_t type; uint32_t off; uint64_t val; int64_t add; int32_t imp; uint32_t has_add; } reloc_t;
typedef struct { const char *name; uint32_t off; } export_t;

// SIMD & FP register file: v0-v31, 128 bits each, with lane views. b/h/s/d scalar registers are lane 0.
typedef union {
  uint8_t b[16]; uint16_t h[8]; uint32_t s[4]; uint64_t d[2];
  int8_t sb[16]; int16_t sh[8]; int32_t ss[4]; int64_t sd[2];
  float f[4]; double fd[2]; unsigned __int128 q;
} vreg_t;

extern uint32_t B;                          // load base of the image (guest address)
extern _Thread_local uint64_t g_x[32];      // x0-x30, sp (31); per guest thread
extern _Thread_local vreg_t V[32];
extern _Thread_local uint32_t g_nzcv;       // flags carried into split-function entries
extern _Thread_local uint64_t g_lr0;
extern _Thread_local uint64_t g_unwind;     // non-zero: a return is passing through lifted frames to this call site
extern _Thread_local uint32_t g_fpsr;       // cumulative saturation (QC) / exception bits, as read by MRS FPSR

#define SYNC_OUT g_x[0]=x0;g_x[1]=x1;g_x[2]=x2;g_x[3]=x3;g_x[4]=x4;g_x[5]=x5;g_x[6]=x6;g_x[7]=x7;g_x[8]=x8;\
  g_x[9]=x9;g_x[10]=x10;g_x[11]=x11;g_x[12]=x12;g_x[13]=x13;g_x[14]=x14;g_x[15]=x15;g_x[16]=x16;g_x[17]=x17;\
  g_x[18]=x18;g_x[19]=x19;g_x[20]=x20;g_x[21]=x21;g_x[22]=x22;g_x[23]=x23;g_x[24]=x24;g_x[25]=x25;g_x[26]=x26;\
  g_x[27]=x27;g_x[28]=x28;g_x[29]=x29;g_x[30]=x30;g_x[31]=sp;
#define SYNC_IN  x0=g_x[0];x1=g_x[1];x2=g_x[2];x3=g_x[3];x4=g_x[4];x5=g_x[5];x6=g_x[6];x7=g_x[7];x8=g_x[8];\
  x9=g_x[9];x10=g_x[10];x11=g_x[11];x12=g_x[12];x13=g_x[13];x14=g_x[14];x15=g_x[15];x16=g_x[16];x17=g_x[17];\
  x18=g_x[18];x19=g_x[19];x20=g_x[20];x21=g_x[21];x22=g_x[22];x23=g_x[23];x24=g_x[24];x25=g_x[25];x26=g_x[26];\
  x27=g_x[27];x28=g_x[28];x29=g_x[29];x30=g_x[30];sp=g_x[31];

// ---- guest memory ----
#ifdef ANDWASM_NATIVE
extern uint8_t *rt_mem;
#define P(a) ((uintptr_t)rt_mem + (uint32_t)(a))
#define H2G(p) ((uint32_t)((uintptr_t)(p) - (uintptr_t)rt_mem))
#else
#define P(a) ((uintptr_t)(uint32_t)(a))
#define H2G(p) ((uint32_t)(uintptr_t)(p))
#endif
typedef uint16_t __attribute__((aligned(1), may_alias)) u16u;
typedef uint32_t __attribute__((aligned(1), may_alias)) u32u;
typedef uint64_t __attribute__((aligned(1), may_alias)) u64u;
typedef float    __attribute__((aligned(1), may_alias)) f32u;
typedef double   __attribute__((aligned(1), may_alias)) f64u;
#define M8(a)  (*(uint8_t*)P(a))
#define M16(a) (*(u16u*)P(a))
#define M32(a) (*(u32u*)P(a))
#define M64(a) (*(u64u*)P(a))
#define MF32(a) (*(f32u*)P(a))
#define MF64(a) (*(f64u*)P(a))
#define W8(a,v)  (*(uint8_t*)P(a)=(uint8_t)(v))
#define W16(a,v) (*(u16u*)P(a)=(uint16_t)(v))
#define W32(a,v) (*(u32u*)P(a)=(uint32_t)(v))
#define W64(a,v) (*(u64u*)P(a)=(uint64_t)(v))
#define WF32(a,v) (*(f32u*)P(a)=(float)(v))
#define WF64(a,v) (*(f64u*)P(a)=(double)(v))
#define RDP(a)    ((uint32_t)M64(a))          // read a guest pointer stored in guest memory
#define WRP(a,v)  W64(a, (uint64_t)(uint32_t)(v))

// ---- integer helpers ----
static inline uint64_t ror64(uint64_t x, uint32_t n) { n &= 63; return n ? (x >> n) | (x << (64 - n)) : x; }
static inline uint32_t ror32(uint32_t x, uint32_t n) { n &= 31; return n ? (x >> n) | (x << (32 - n)) : x; }
static inline uint64_t asr64(uint64_t x, uint32_t n) { return (uint64_t)((int64_t)x >> (n & 63)); }
static inline uint32_t asr32(uint32_t x, uint32_t n) { return (uint32_t)((int32_t)x >> (n & 31)); }
static inline uint64_t udiv64(uint64_t a, uint64_t b) { return b ? a / b : 0; }
static inline uint32_t udiv32(uint32_t a, uint32_t b) { return b ? a / b : 0; }
static inline uint64_t sdiv64(uint64_t a, uint64_t b) {
  if (!b) return 0; if ((int64_t)b == -1) return 0 - a; return (uint64_t)((int64_t)a / (int64_t)b); }
static inline uint32_t sdiv32(uint32_t a, uint32_t b) {
  if (!b) return 0; if ((int32_t)b == -1) return 0u - a; return (uint32_t)((int32_t)a / (int32_t)b); }
static inline uint64_t clz64(uint64_t x) { return x ? (uint64_t)__builtin_clzll(x) : 64; }
static inline uint32_t clz32(uint32_t x) { return x ? (uint32_t)__builtin_clz(x) : 32; }
// CLS: bits after the top one that equal it. x ^ (x asr 1) has a 0 top bit and its first 1 where the run ends.
static inline uint64_t cls64(uint64_t x) { return clz64(x ^ (uint64_t)((int64_t)x >> 1)) - 1; }
static inline uint32_t cls32(uint32_t x) { return clz32(x ^ (uint32_t)((int32_t)x >> 1)) - 1; }
static inline uint64_t rbit64(uint64_t x) {
  x = ((x >> 1) & 0x5555555555555555ull) | ((x & 0x5555555555555555ull) << 1);
  x = ((x >> 2) & 0x3333333333333333ull) | ((x & 0x3333333333333333ull) << 2);
  x = ((x >> 4) & 0x0F0F0F0F0F0F0F0Full) | ((x & 0x0F0F0F0F0F0F0F0Full) << 4);
  return __builtin_bswap64(x); }
static inline uint32_t rbit32(uint32_t x) { return (uint32_t)(rbit64(x) >> 32); }
static inline uint64_t rev16_64(uint64_t x) { return ((x >> 8) & 0x00FF00FF00FF00FFull) | ((x & 0x00FF00FF00FF00FFull) << 8); }
static inline uint64_t rev32_64(uint64_t x) { uint64_t y = __builtin_bswap64(x); return (y >> 32) | (y << 32); }
static inline uint64_t mulh_u64(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }
static inline uint64_t mulh_s64(uint64_t a, uint64_t b) { return (uint64_t)(((__int128)(int64_t)a * (int64_t)b) >> 64); }
static inline uint32_t crc32_a64(uint32_t crc, uint64_t v, int bytes, uint32_t poly) {
  for (int i = 0; i < bytes * 8; i++) { uint32_t bit = (crc ^ (uint32_t)(v >> i)) & 1; crc = (crc >> 1) ^ (bit ? poly : 0); }
  return crc; }

// ---- floating point (AArch64 semantics where C differs) ----
static inline float  u2f(uint32_t u) { float f; memcpy(&f, &u, 4); return f; }
static inline uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }
static inline double u2d(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
static inline uint64_t d2u(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
// FMAX/FMIN propagate NaN; +0 > -0. FMAXNM/FMINNM return the number when one operand is a quiet NaN.
#define FMAXMIN(T, N, ISMAX)                                                         \
  static inline T N(T a, T b) {                                                      \
    if (a != a) return a + b; if (b != b) return a + b;                               \
    if (a == b) return ISMAX ? (signbit(a) ? b : a) : (signbit(a) ? a : b);           \
    return ISMAX ? (a > b ? a : b) : (a < b ? a : b); }
FMAXMIN(float, fmax_s, 1) FMAXMIN(float, fmin_s, 0) FMAXMIN(double, fmax_d, 1) FMAXMIN(double, fmin_d, 0)
static inline float  fmaxnm_s(float a, float b)   { if (a != a && b == b) return b; if (b != b && a == a) return a; return fmax_s(a, b); }
static inline float  fminnm_s(float a, float b)   { if (a != a && b == b) return b; if (b != b && a == a) return a; return fmin_s(a, b); }
static inline double fmaxnm_d(double a, double b) { if (a != a && b == b) return b; if (b != b && a == a) return a; return fmax_d(a, b); }
static inline double fminnm_d(double a, double b) { if (a != a && b == b) return b; if (b != b && a == a) return a; return fmin_d(a, b); }
// FCMP: NZCV = 0110 equal, 1000 less, 0010 greater, 0011 unordered.
static inline uint32_t fcmp_nzcv(double a, double b) { return (a != a || b != b) ? 3u : a == b ? 6u : a < b ? 8u : 2u; }
// Float -> integer with saturation, NaN -> 0. mode: 0 toward zero, 1 nearest-even, 2 away, 3 floor, 4 ceil.
static inline double rnd_mode(double v, int mode) {
  switch (mode) { case 1: return nearbyint(v); case 2: return round(v); case 3: return floor(v); case 4: return ceil(v); default: return trunc(v); } }
static inline uint64_t cvt_s64(double v, int mode) {
  if (v != v) return 0; v = rnd_mode(v, mode);
  if (v >= 9223372036854775808.0) return 0x7FFFFFFFFFFFFFFFull; if (v < -9223372036854775808.0) return 0x8000000000000000ull;
  return (uint64_t)(int64_t)v; }
static inline uint64_t cvt_u64(double v, int mode) {
  if (v != v) return 0; v = rnd_mode(v, mode); if (v <= 0) return 0;
  if (v >= 18446744073709551616.0) return 0xFFFFFFFFFFFFFFFFull; return (uint64_t)v; }
static inline uint32_t cvt_s32(double v, int mode) {
  if (v != v) return 0; v = rnd_mode(v, mode);
  if (v >= 2147483647.0) return 0x7FFFFFFFu; if (v <= -2147483648.0) return 0x80000000u; return (uint32_t)(int32_t)v; }
static inline uint32_t cvt_u32(double v, int mode) {
  if (v != v) return 0; v = rnd_mode(v, mode); if (v <= 0) return 0; if (v >= 4294967295.0) return 0xFFFFFFFFu; return (uint32_t)v; }
// FRINTN/FRINTX/FRINTI (default rounding: nearest, ties to even)
static inline float  rinte_s(float v)  { return nearbyintf(v); }
static inline double rinte_d(double v) { return nearbyint(v); }

// Scalar SIMD&FP register writes zero the rest of the 128-bit register.
static inline void setS(int r, float v)     { vreg_t z = {0}; z.f[0] = v; V[r] = z; }
static inline void setD(int r, double v)    { vreg_t z = {0}; z.fd[0] = v; V[r] = z; }
static inline void setSb(int r, uint32_t v) { vreg_t z = {0}; z.s[0] = v; V[r] = z; }
static inline void setDb(int r, uint64_t v) { vreg_t z = {0}; z.d[0] = v; V[r] = z; }
static inline void setHb(int r, uint16_t v) { vreg_t z = {0}; z.h[0] = v; V[r] = z; }
static inline void setBb(int r, uint8_t v)  { vreg_t z = {0}; z.b[0] = v; V[r] = z; }
// half-precision conversions (FCVT to/from H)
static inline float h2f(uint16_t h) {
  uint32_t s = (uint32_t)(h >> 15) << 31, e = (h >> 10) & 31, m = h & 1023;
  if (e == 31) return u2f(s | 0x7F800000u | (m << 13));
  if (e == 0) { float v = ldexpf((float)m, -24); return s ? -v : v; }
  return u2f(s | ((e + 112) << 23) | (m << 13)); }
static inline uint16_t f2h(float f) {          // round to nearest even
  uint32_t u = f2u(f), s = (u >> 16) & 0x8000u; float a = fabsf(f);
  if (a != a) return (uint16_t)(s | 0x7E00u | ((u >> 13) & 0x3FF));
  if (a >= 65520.0f) return (uint16_t)(s | 0x7C00u);
  if (a < 6.103515625e-05f) return (uint16_t)(s | (uint32_t)nearbyintf(a * 16777216.0f));   // subnormal (and 0)
  uint32_t e = ((f2u(a) >> 23) - 112), m = f2u(a) & 0x7FFFFF, r = m & 0x1FFF; m >>= 13;
  uint32_t h = (e << 10) | m; if (r > 0x1000 || (r == 0x1000 && (m & 1))) h++;
  return (uint16_t)(s | h); }
// saturating narrowing / arithmetic
static inline int64_t sat_s(int64_t v, int bits) { int64_t hi = (1ll << (bits - 1)) - 1, lo = -hi - 1; if (v > hi) { g_fpsr |= 1u << 27; return hi; } if (v < lo) { g_fpsr |= 1u << 27; return lo; } return v; }
static inline uint64_t sat_u(int64_t v, int bits) { int64_t hi = bits == 64 ? 0x7FFFFFFFFFFFFFFFll : (1ll << bits) - 1; if (v < 0) { g_fpsr |= 1u << 27; return 0; } if (v > hi) { g_fpsr |= 1u << 27; return (uint64_t)hi; } return (uint64_t)v; }
static inline uint64_t sat_uu(uint64_t v, int bits) { uint64_t hi = bits == 64 ? ~0ull : (1ull << bits) - 1; if (v > hi) { g_fpsr |= 1u << 27; return hi; } return v; }

// ---- exclusive monitor (LDXR/STXR) emulated with compare-and-swap on the value LDXR saw ----
extern _Thread_local uint32_t rt_excl_addr; extern _Thread_local unsigned __int128 rt_excl_val;
static inline void rt_excl_set(uint32_t a, unsigned __int128 v) { rt_excl_addr = a; rt_excl_val = v; }
#define EXCL_STORE(N, T) static inline uint32_t rt_excl_store##N(uint64_t a_, uint64_t v) { uint32_t a = (uint32_t)a_; \
  if (a != rt_excl_addr) return 1; T e = (T)rt_excl_val; rt_excl_addr = 0;                                          \
  return __atomic_compare_exchange_n((T *)P(a), &e, (T)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 0 : 1; }
EXCL_STORE(8, uint8_t) EXCL_STORE(16, uint16_t) EXCL_STORE(32, uint32_t) EXCL_STORE(64, uint64_t)
static inline uint32_t rt_excl_store128(uint64_t a_, unsigned __int128 v) {   // STXP of two x registers
  uint32_t a = (uint32_t)a_; if (a != rt_excl_addr) return 1; rt_excl_addr = 0;
  unsigned __int128 cur; memcpy(&cur, (void *)P(a), 16); if (cur != rt_excl_val) return 1; memcpy((void *)P(a), &v, 16); return 0; }
// LSE atomics (LDADD, SWP, CAS, ...): return the old value.
#define ATOMIC_RMW(N, T)                                                                                   \
  static inline uint64_t at_add##N(uint64_t a, uint64_t v) { return __atomic_fetch_add((T *)P(a), (T)v, __ATOMIC_SEQ_CST); } \
  static inline uint64_t at_clr##N(uint64_t a, uint64_t v) { return __atomic_fetch_and((T *)P(a), (T)~v, __ATOMIC_SEQ_CST); } \
  static inline uint64_t at_eor##N(uint64_t a, uint64_t v) { return __atomic_fetch_xor((T *)P(a), (T)v, __ATOMIC_SEQ_CST); } \
  static inline uint64_t at_set##N(uint64_t a, uint64_t v) { return __atomic_fetch_or((T *)P(a), (T)v, __ATOMIC_SEQ_CST); }  \
  static inline uint64_t at_swp##N(uint64_t a, uint64_t v) { return __atomic_exchange_n((T *)P(a), (T)v, __ATOMIC_SEQ_CST); } \
  static inline uint64_t at_cas##N(uint64_t a, uint64_t expect, uint64_t v) {                               \
    T e = (T)expect; __atomic_compare_exchange_n((T *)P(a), &e, (T)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return e; }
ATOMIC_RMW(8, uint8_t) ATOMIC_RMW(16, uint16_t) ATOMIC_RMW(32, uint32_t) ATOMIC_RMW(64, uint64_t)
#define ATOMIC_MINMAX(N, T, S)                                                                             \
  static inline uint64_t at_smax##N(uint64_t a, uint64_t v) { S *p = (S *)P(a); S o = __atomic_load_n(p, __ATOMIC_SEQ_CST); \
    while (!__atomic_compare_exchange_n(p, &o, o > (S)v ? o : (S)v, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); return (T)o; } \
  static inline uint64_t at_smin##N(uint64_t a, uint64_t v) { S *p = (S *)P(a); S o = __atomic_load_n(p, __ATOMIC_SEQ_CST); \
    while (!__atomic_compare_exchange_n(p, &o, o < (S)v ? o : (S)v, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); return (T)o; } \
  static inline uint64_t at_umax##N(uint64_t a, uint64_t v) { T *p = (T *)P(a); T o = __atomic_load_n(p, __ATOMIC_SEQ_CST); \
    while (!__atomic_compare_exchange_n(p, &o, o > (T)v ? o : (T)v, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); return o; }     \
  static inline uint64_t at_umin##N(uint64_t a, uint64_t v) { T *p = (T *)P(a); T o = __atomic_load_n(p, __ATOMIC_SEQ_CST); \
    while (!__atomic_compare_exchange_n(p, &o, o < (T)v ? o : (T)v, 1, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)); return o; }
ATOMIC_MINMAX(8, uint8_t, int8_t) ATOMIC_MINMAX(16, uint16_t, int16_t) ATOMIC_MINMAX(32, uint32_t, int32_t) ATOMIC_MINMAX(64, uint64_t, int64_t)

// ---- call trace ----
extern _Thread_local uint32_t rt_ring[256];
extern _Thread_local uint32_t rt_ring_i;
#ifdef RT_RING
#define RT_TRACE(a) (rt_ring[rt_ring_i++ & 255] = (a))
#else
#define RT_TRACE(a) ((void)0)
#endif

uint64_t rt_tls(void);                      // TPIDR_EL0: bionic TLS slots of the current guest thread
uint64_t rt_sysreg(uint32_t enc);           // MRS of other readable system registers (enc = op0:op1:CRn:CRm:op2)
void rt_svc(uint32_t off);
void rt_trace_hit(uint32_t fn);
void rt_dispatch(uint32_t addr);
void rt_tail(uint32_t addr);
typedef void (*rt_fn)(void);
rt_fn rt_tail_fn(uint32_t addr);
rt_fn rt_dispatch_fn(uint32_t addr);
#define MT(call) do { __attribute__((musttail)) return call; } while (0)
#define MT_TAIL(a) do { rt_fn f_ = rt_tail_fn((uint32_t)(a)); if (f_) { __attribute__((musttail)) return f_(); } return; } while (0)
#define MT_DISPATCH(a) do { rt_fn f_ = rt_dispatch_fn((uint32_t)(a)); __attribute__((musttail)) return f_(); } while (0)
#define NT(call) do { call; return; } while (0)
#define NT_TAIL(a) do { rt_tail((uint32_t)(a)); return; } while (0)
#define NT_DISPATCH(a) do { rt_dispatch((uint32_t)(a)); return; } while (0)
void rt_unsupported(uint32_t off) __attribute__((noreturn));
void rt_fallthrough(uint32_t off) __attribute__((noreturn));
void rt_trap(uint32_t off) __attribute__((noreturn));
void rt_missing_import(const char *name);

// ---- generated tables (table.c) ----
extern const uint32_t IMAGE_SIZE, FUNC_COUNT, RELOC_COUNT, INIT_COUNT, IMPORT_COUNT, EXPORT_COUNT;
extern const char IMAGE_NAME[];
extern const uint32_t FUNC_ADDR[], INIT_ARRAY[];
extern void (*const FUNC_PTR[])(void);
extern const reloc_t RELOCS[];
extern const char *const IMPORT_NAME[];
extern void (*const IMPORT_FN[])(void);
extern const export_t EXPORTS[];

// ---- AAPCS64 argument access for host implementations of imports ----
// Integer/pointer arguments: x0-x7, then 8-byte stack slots. FP arguments are numbered separately: v0-v7.
// (The generator in gen_imports.py works out the stack slot of every argument past the registers.)
static inline uint64_t ARGX(uint32_t n) { return n < 8 ? g_x[n] : M64(g_x[31] + 8u * (n - 8)); }
#define ARG(n) ((uint32_t)ARGX(n))          // 32-bit view (ints, pointers: guest addresses fit 32 bits)
#define ARGP(n) ((void *)P(ARGX(n)))
#define ARGL(n) ARGX(n)
static inline float  ARGF(uint32_t n) { return V[n].f[0]; }
static inline double ARGD(uint32_t n) { return V[n].fd[0]; }
static inline float  argf_stack(uint32_t slot) { return MF32(g_x[31] + 8u * slot); }
static inline double argd_stack(uint32_t slot) { return MF64(g_x[31] + 8u * slot); }
#define RET(v) (g_x[0] = (uint64_t)(uint32_t)(v))           // int / unsigned / pointer (zero-extended)
#define RETS(v) (g_x[0] = (uint64_t)(int64_t)(int32_t)(v))  // int that callers may sign-extend
#define RET64(v) (g_x[0] = (uint64_t)(v))
static inline void retf(float f)  { setS(0, f); }
static inline void retd(double d) { setD(0, d); }

#define THUNK_STRIDE 16u
uint32_t rt_thunk_base(void);
uint32_t rt_export(const char *name);
uint64_t rt_call(uint32_t fn, int argc, ...);   // call a guest function with integer arguments (x0-x7, then stack)
uint32_t rt_host_fn(void (*fn)(void));

jmp_buf *rt_setjmp_slot(uint32_t guest_buf);

// ---- host -> guest calls with floating-point arguments ----
// args go to x0-x7 then the stack; fp[0..nfp) go to v0-v7 (AAPCS64 numbers the two kinds separately).
uint64_t rt_call_fp(uint32_t fn, int argc, const uint64_t *args, int nfp, const vreg_t *fp);
static inline vreg_t VF(float f)  { vreg_t v = {0}; v.f[0] = f; return v; }
static inline vreg_t VD(double d) { vreg_t v = {0}; v.fd[0] = d; return v; }

// ---- guest heap, handles, static strings ----
// Everything the runtime hands to guest code must be guest memory. In the wasm build the host heap *is*
// guest memory (these are malloc + H2G). In ANDWASM_NATIVE builds the guest is an arena, so allocations
// come from it, and opaque host objects (FILE *, DIR *) get small handle numbers the guest only passes back.
uint32_t gmalloc(uint64_t n);
uint32_t gcalloc(uint64_t n, uint64_t size);
uint32_t grealloc(uint32_t a, uint64_t n);
uint32_t gmemalign(uint64_t align, uint64_t n);
void gfree(uint32_t a);
uint32_t gstrdup(const char *s);
uint32_t gstatic(const char *s);            // guest copy of a host string that never changes (cached)
uint32_t HANDLE(void *host);                // opaque host pointer -> guest value (0 for NULL)
void *UNHANDLE(uint32_t g);                 // and back
uint32_t rt_new_guest_stack(uint32_t size); // returns the initial (16-aligned) sp
void rt_start_watchdog(void);
uint32_t rt_galloc(uint32_t n, uint32_t align);
