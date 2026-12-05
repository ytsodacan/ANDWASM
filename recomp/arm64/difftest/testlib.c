// Differential-test library for the arm64 lifter. Build (any host):
//   python3 -m ziglang cc -target aarch64-linux-musl -O2 -fPIC -shared -nostdlib \
//       -Wl,--pack-dyn-relocs=android+relr -o testlib.so recomp/arm64/difftest/testlib.c
// Every exported t_* function takes up to 8 integer/pointer arguments (x0-x7) and returns x0, so the
// Unicorn reference and the lifted build can call them the same way. Floating-point tests take and
// return raw bit patterns and do the FP work inside.
#include <stdint.h>
#include <stddef.h>

#define EXPORT __attribute__((visibility("default"), noinline))
typedef uint64_t u64; typedef int64_t i64; typedef uint32_t u32; typedef int32_t i32;

// imports (provided by the reference runner and the runtime)
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
float sinf(float); double cos(double); double sqrt(double);

static inline float uf(u32 u) { union { u32 u; float f; } x = { u }; return x.f; }
static inline u32 fu(float f) { union { float f; u32 u; } x = { f }; return x.u; }
static inline double ud(u64 u) { union { u64 u; double d; } x = { u }; return x.d; }
static inline u64 du(double d) { union { double d; u64 u; } x = { d }; return x.u; }

// ---------------------------------------------------------------- integer
EXPORT u64 t_add64(u64 a, u64 b) { return a + b * 3 - (a >> 7); }
EXPORT u32 t_add32(u32 a, u32 b) { return a * 2654435761u + (b ^ (a >> 13)); }
EXPORT i64 t_sdiv(i64 a, i64 b) { return b ? a / b + a % b : -1; }
EXPORT u64 t_udiv(u64 a, u64 b) { return b ? a / b * 7 + a % b : 0; }
EXPORT i32 t_sdiv32(i32 a, i32 b) { return b ? a / b : 0; }
EXPORT u64 t_mulh(u64 a, u64 b) { return (u64)(((unsigned __int128)a * b) >> 64) ^ (u64)(((__int128)(i64)a * (i64)b) >> 64); }
EXPORT u64 t_madd(u64 a, u64 b, u64 c) { return a * b + c - (u64)((i64)(i32)a * (i64)(i32)b); }
EXPORT u64 t_bits(u64 a) { return __builtin_clzll(a | 1) + 100 * __builtin_ctzll(a | 0x8000000000000000ull) + __builtin_popcountll(a) * 10000; }
EXPORT u64 t_rev(u64 a) { return __builtin_bswap64(a) ^ __builtin_bswap32((u32)a) ^ __builtin_bitreverse64(a); }
EXPORT u64 t_bitfield(u64 a, u64 b) {
  u64 r = (a >> 5) & 0x3FF;                  // ubfx
  r |= ((b & 0xFF) << 20);                   // bfi / ubfiz
  i64 s = ((i64)(a << 20)) >> 50;            // sbfx
  return r ^ (u64)s ^ (u64)(i64)(int8_t)b ^ (u64)(i64)(int16_t)(a >> 3);
}
EXPORT u64 t_shifts(u64 a, u64 n) { n &= 63; return (a << n) ^ (a >> (63 - n)) ^ (u64)((i64)a >> (n / 2)) ^ ((a >> n) | (a << ((64 - n) & 63))); }
EXPORT u32 t_shifts32(u32 a, u32 n) { n &= 31; return (a << n) ^ (u32)((i32)a >> n) ^ ((a >> n) | (a << ((32 - n) & 31))); }
EXPORT u64 t_cond(i64 a, i64 b) {
  u64 r = 0;
  r += a < b; r += (a <= b) * 2; r += ((u64)a < (u64)b) * 4; r += (a == b) * 8; r += ((u64)a >= (u64)b) * 16;
  r += (a > 0 && b > 0) * 32;               // ccmp
  return r + (a > b ? a : b) + ((u64)a > (u64)b ? 1000 : 2000) + (a < 0 ? -a : a);
}
EXPORT u64 t_carry(u64 a, u64 b) {           // adds / adc chains through 128-bit adds
  unsigned __int128 x = ((unsigned __int128)a << 64) | b, y = ((unsigned __int128)b << 64) | a;
  unsigned __int128 s = x + y, d = x - y;
  return (u64)(s >> 64) ^ (u64)s ^ (u64)(d >> 64) * 3 ^ (u64)d;
}
EXPORT u64 t_overflow(i64 a, i64 b) {
  i64 r; u64 o = __builtin_add_overflow(a, b, &r); o |= (u64)__builtin_sub_overflow(a, b, &r) << 1;
  o |= (u64)__builtin_mul_overflow(a, b, &r) << 2; return o * 1000 + (u64)r;
}

// switch → jump table
EXPORT u64 t_switch(u32 k, u64 a) {
  switch (k) {
    case 0: return a + 1; case 1: return a * 3; case 2: return a ^ 0x55; case 3: return a - 77;
    case 4: return a << 3; case 5: return a >> 2; case 6: return ~a; case 7: return a * a;
    case 8: return a | 0xF0F0; case 9: return a & 0xFFFF; case 10: return a + 1000000; case 11: return 42;
    case 12: return a / 3; case 13: return a % 1000; default: return 0xDEAD;
  }
}

// loops and memory
EXPORT u32 t_crc32(const uint8_t *p, u64 n) {
  u32 c = 0xFFFFFFFFu;
  for (u64 i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1)); }
  return ~c;
}
EXPORT u64 t_sum(const i32 *p, u64 n) { i64 s = 0; for (u64 i = 0; i < n; i++) s += p[i] * (i64)(i + 1); return (u64)s; }
EXPORT void t_reverse(uint8_t *p, u64 n) { for (u64 i = 0; i < n / 2; i++) { uint8_t t = p[i]; p[i] = p[n - 1 - i]; p[n - 1 - i] = t; } }
EXPORT void t_copy(uint8_t *dst, const uint8_t *src, u64 n) { memcpy(dst, src, n); memset(dst + n, 0xAB, 3); }
EXPORT void t_sort(i32 *a, u64 n) {          // insertion sort, signed compares
  for (u64 i = 1; i < n; i++) { i32 v = a[i]; u64 j = i; while (j > 0 && a[j - 1] > v) { a[j] = a[j - 1]; j--; } a[j] = v; }
}
struct S { uint8_t a; uint16_t b; u32 c; u64 d; int8_t e; i64 f; };
EXPORT u64 t_struct(struct S *s) { s->d += s->a * s->b; s->f = s->e * (i64)s->c; s->a ^= 0x5A; return s->d + (u64)s->f; }
EXPORT u64 t_pairs(u64 *p) { u64 a = p[0], b = p[1], c = p[2], d = p[3]; p[0] = d; p[1] = c; p[2] = b; p[3] = a; return a ^ b ^ c ^ d; }

// recursion, calls, function pointers, globals with relocations
EXPORT u64 t_fib(u64 n) { return n < 2 ? n : t_fib(n - 1) + t_fib(n - 2); }
static u64 op_add(u64 a, u64 b) { return a + b; }
static u64 op_sub(u64 a, u64 b) { return a - b; }
static u64 op_xor(u64 a, u64 b) { return a ^ b; }
static u64 op_mul(u64 a, u64 b) { return a * b; }
static u64 (*const ops[])(u64, u64) = { op_add, op_sub, op_xor, op_mul };
EXPORT u64 t_fnptr(u64 k, u64 a, u64 b) { return ops[k & 3](a, b) + ops[(k + 1) & 3](b, a); }
static const char *const names[] = { "alpha", "beta", "gamma", "delta" };
EXPORT u64 t_strings(u64 k) { const char *s = names[k & 3]; u64 h = 5381; while (*s) h = h * 33 + (uint8_t)*s++; return h; }
static u64 counter = 7;
static volatile u64 seed = 1234;               // volatile: the constructor cannot be folded away
__attribute__((constructor)) static void init_counter(void) { counter = seed * 3; }
EXPORT u64 t_global(u64 a) { counter += a; return counter; }
// a data pointer to an import: an ABS64/GLOB_DAT relocation with a symbol (packed as APS2 when packing)
void *(*volatile p_memset)(void *, int, size_t) = memset;
EXPORT u64 t_import_ptr(uint8_t *p, u64 n) { p_memset(p, 0x5C, n); return p[0] + n; }
EXPORT u64 t_args(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h) { return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h; }
static __attribute__((noinline)) u64 many(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j) { return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ (i * 3) ^ (j * 5); }
EXPORT u64 t_stackargs(u64 a, u64 b) { return many(a, b, a + 1, b + 1, a + 2, b + 2, a + 3, b + 3, a + 4, b + 4); }

// ---------------------------------------------------------------- floating point
EXPORT u32 t_fmath(u32 a, u32 b) { float x = uf(a), y = uf(b); return fu(x * y + x / (y == 0 ? 1 : y) - (x > y ? x : y)); }
EXPORT u64 t_dmath(u64 a, u64 b) { double x = ud(a), y = ud(b); return du((x - y) * (x + y) / 3.0 + __builtin_fma(x, y, 0.5)); }
EXPORT u64 t_fconv(u32 a) { float x = uf(a); return (u64)(i64)x ^ ((u64)(u32)(i32)x << 32) ^ du((double)x) ^ (u64)(x >= 0 && x < 1e18f ? (u64)x : 0); }
EXPORT u64 t_iconv(i64 a) { return du((double)a) ^ fu((float)(u64)a) ^ du((double)(i32)a); }
EXPORT u64 t_fcmp(u64 a, u64 b) { double x = ud(a), y = ud(b); return (x < y) | (x <= y) << 1 | (x == y) << 2 | (x > y) << 3 | (x != x) << 4; }
EXPORT u32 t_fround(u32 a) { float x = uf(a); return fu(__builtin_floorf(x) + __builtin_ceilf(x) * 2 + __builtin_truncf(x) * 4 + __builtin_roundf(x) * 8); }
EXPORT u32 t_fabs(u32 a) { float x = uf(a); return fu(__builtin_fabsf(x) - (-x) + __builtin_sqrtf(__builtin_fabsf(x))); }
EXPORT u32 t_flibm(u32 a) { float x = uf(a); return fu(sinf(x) + (float)cos((double)x) + (float)sqrt((double)(x * x))); }
EXPORT u64 t_dot(const float *a, const float *b, u64 n) { float s = 0; for (u64 i = 0; i < n; i++) s += a[i] * b[i]; return fu(s); }
EXPORT void t_saxpy(float *y, const float *x, u32 abits, u64 n) { float a = uf(abits); for (u64 i = 0; i < n; i++) y[i] = a * x[i] + y[i]; }
EXPORT void t_mat4(float *out, const float *m, const float *v) {   // 4x4 * vec4, NEON-friendly
  for (int r = 0; r < 4; r++) out[r] = m[r] * v[0] + m[4 + r] * v[1] + m[8 + r] * v[2] + m[12 + r] * v[3];
}
EXPORT u64 t_fsel(u64 a, u64 b) { double x = ud(a), y = ud(b); double m = x < y ? x : y; return du(m) ^ (x > 0 ? 1 : 0); }

// ---------------------------------------------------------------- vector-ish integer loops (auto-vectorised at -O2)
EXPORT void t_vadd(i32 *d, const i32 *a, const i32 *b, u64 n) { for (u64 i = 0; i < n; i++) d[i] = a[i] + b[i] * 3; }
EXPORT u64 t_vmax(const uint8_t *p, u64 n) { uint8_t m = 0; for (u64 i = 0; i < n; i++) m = p[i] > m ? p[i] : m; return m; }
EXPORT void t_vwiden(i32 *d, const int16_t *s, u64 n) { for (u64 i = 0; i < n; i++) d[i] = (i32)s[i] * 5; }
EXPORT u64 t_vsum8(const uint8_t *p, u64 n) { u32 s = 0; for (u64 i = 0; i < n; i++) s += p[i]; return s; }

// ---------------------------------------------------------------- atomics
EXPORT u64 t_atomic(u64 *p, u64 v) {
  u64 a = __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
  u64 e = a + v; __atomic_compare_exchange_n(p, &e, e * 2, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
  u32 *q = (u32 *)(p + 1); __atomic_fetch_or(q, (u32)v, __ATOMIC_ACQ_REL);
  return a + __atomic_exchange_n(p + 2, v, __ATOMIC_SEQ_CST);
}
