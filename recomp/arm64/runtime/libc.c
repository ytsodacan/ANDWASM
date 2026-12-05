// Hand-written bionic (arm64, LP64) libc imports: stdio, formatted output with AAPCS64 varargs, time, files,
// memory mapping, locale, fortify (_chk) entry points. Straight 1:1 functions are generated (gen_imports.py).
//
// LP64 facts this file relies on: long, size_t, off_t, time_t and pointers are 8 bytes; va_list is a 32-byte
// struct; long double is IEEE binary128 (passed in q registers); struct stat is the 128-byte asm-generic
// layout; struct tm is 56 bytes. Everything returned to the guest is guest memory (gmalloc/gstatic) or a
// handle (HANDLE), so the same file works in wasm and in native arena test builds.
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <ctype.h>

#define LOGI(...) fprintf(stderr, __VA_ARGS__)
static const char *gs(uint64_t a) { return (const char *)P(a); }

// ------------------------------------------------------------------ data imports
#define SF_SIZE 152u   // sizeof(FILE) in 64-bit bionic
static uint32_t d_sF, d_std[3], d_stack_guard, d_sl_iid[8];
static const char *sl_names[8] = { "SL_IID_ANDROIDSIMPLEBUFFERQUEUE", "SL_IID_ENGINE", "SL_IID_METADATAEXTRACTION", "SL_IID_NULL",
                                   "SL_IID_PLAY", "SL_IID_PREFETCHSTATUS", "SL_IID_SEEK", "SL_IID_VOLUME" };
uint32_t hle_data_import(const char *n) {
  if (!d_sF) {
    d_sF = gcalloc(3, SF_SIZE);
    for (int i = 0; i < 3; i++) { d_std[i] = gcalloc(1, 8); WRP(d_std[i], d_sF + i * SF_SIZE); }   // FILE *stdin, ...
    d_stack_guard = gcalloc(1, 8); W64(d_stack_guard, 0x2B1D5EED5EED2B1Dull);
    for (int i = 0; i < 8; i++) { d_sl_iid[i] = gcalloc(1, 16); W32(d_sl_iid[i], 0x5100 + i); }
  }
  if (!strcmp(n, "__sF")) return d_sF;
  if (!strcmp(n, "stdin")) return d_std[0];
  if (!strcmp(n, "stdout")) return d_std[1];
  if (!strcmp(n, "stderr")) return d_std[2];
  if (!strcmp(n, "__stack_chk_guard")) return d_stack_guard;
  for (int i = 0; i < 8; i++) if (!strcmp(n, sl_names[i])) {
    // the import is the SLInterfaceID variable itself: a pointer to the 16-byte interface id
    uint32_t var = gcalloc(1, 8); WRP(var, d_sl_iid[i]); return var;
  }
  return 0;
}
int rt_sl_iid_index(uint32_t id) { for (int i = 0; i < 8; i++) if (d_sl_iid[i] == id) return i; return -1; }

// ------------------------------------------------------------------ errno (a per-thread int in guest memory)
static _Thread_local uint32_t g_errno;
static uint32_t errno_addr(void) { if (!g_errno) g_errno = gcalloc(1, 4); return g_errno; }
void imp___errno(void) { RET(errno_addr()); }
void imp___errno_location(void) { RET(errno_addr()); }   // musl / glibc name (test libraries)
void rt_set_errno(int e) { W32(errno_addr(), e); }
static void seterr(void) { rt_set_errno(errno); }

// ------------------------------------------------------------------ paths
// Guest absolute paths live under ANDWASM_ROOT (the browser FS root); "assets/..." goes to <root>/assets.
const char *rt_fs_root(void) { static const char *r; if (!r) { r = getenv("ANDWASM_ROOT"); if (!r) r = ""; } return r; }
static const char *gpath(uint64_t a, char *buf, size_t n) {
  const char *p = gs(a);
  if (!strncmp(p, "assets/", 7)) { snprintf(buf, n, "%s/assets/%s", rt_fs_root(), p + 7); return buf; }
  if (p[0] == '/' && *rt_fs_root() && strncmp(p, "/dev/", 5) && strncmp(p, "/proc/", 6)) { snprintf(buf, n, "%s%s", rt_fs_root(), p); return buf; }
  return p;
}

#include "vargs.h"

// printf-style formatting of guest arguments into out (returns the full length, like vsnprintf).
static int gfmt(char *out, size_t cap, const char *f, areader *ar) {
  size_t o = 0; char spec[40];
  #define PUT(s, n) do { size_t n_ = (n); for (size_t k_ = 0; k_ < n_; k_++) { if (o + 1 < cap) out[o] = (s)[k_]; o++; } } while (0)
  while (*f) {
    if (*f != '%') { PUT(f, 1); f++; continue; }
    const char *st = f++;
    if (*f == '%') { PUT("%", 1); f++; continue; }
    int sl = 0; spec[sl++] = '%';
    while (*f && strchr("-+ #0'", *f)) { if (sl < 20) spec[sl++] = *f; f++; }
    if (*f == '*') { int v = (int)rdx(ar); sl += snprintf(spec + sl, 12, "%d", v); f++; } else while (isdigit((unsigned char)*f)) { if (sl < 20) spec[sl++] = *f; f++; }
    if (*f == '.') { spec[sl++] = '.'; f++; if (*f == '*') { int v = (int)rdx(ar); sl += snprintf(spec + sl, 12, "%d", v); f++; } else while (isdigit((unsigned char)*f)) { if (sl < 30) spec[sl++] = *f; f++; } }
    int lng = 0, ldbl = 0;                         // lng: 0 int, 1 64-bit (l, ll, z, t, j, q), -1 short, -2 char
    while (*f && strchr("hlLqjzt", *f)) {
      if (*f == 'h') lng = lng < 0 ? -2 : -1; else if (*f == 'L') { ldbl = 1; lng = 1; } else lng = 1;
      f++;
    }
    char cv = *f ? *f++ : 0;
    char tmp[512]; int n = 0;
    switch (cv) {
      case 'd': case 'i': case 'u': case 'x': case 'X': case 'o': case 'c': {
        uint64_t v = rdx(ar);
        if (lng >= 1 && cv != 'c') { spec[sl++] = 'l'; spec[sl++] = 'l'; spec[sl++] = cv; spec[sl] = 0; n = snprintf(tmp, sizeof tmp, spec, (long long)v); }
        else {
          int iv = (int)(uint32_t)v;
          if (lng == -1) iv = (cv == 'd' || cv == 'i') ? (int)(int16_t)iv : (int)(uint16_t)iv;
          if (lng == -2 && cv != 'c') iv = (cv == 'd' || cv == 'i') ? (int)(int8_t)iv : (int)(uint8_t)iv;
          spec[sl++] = cv; spec[sl] = 0; n = snprintf(tmp, sizeof tmp, spec, iv);
        }
        break; }
      case 'p': n = snprintf(tmp, sizeof tmp, "0x%llx", (unsigned long long)rdx(ar)); break;
      case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
        double d = ldbl ? rdq(ar) : rdd(ar);
        spec[sl++] = cv; spec[sl] = 0; n = snprintf(tmp, sizeof tmp, spec, d); break; }
      case 's': {
        uint64_t a = rdx(ar); const char *s = a ? gs(a) : "(null)";
        if (lng >= 1 && a) {   // %ls: wide string (wchar_t is 4 bytes)
          static _Thread_local char nb[2048]; size_t k = 0;
          for (; M32(a + 4 * k) && k < sizeof nb - 1; k++) { uint32_t c = M32(a + 4 * k); nb[k] = c < 128 ? (char)c : '?'; }
          nb[k] = 0; s = nb;
        }
        spec[sl++] = 's'; spec[sl] = 0;
        if (strlen(s) < sizeof tmp - 8 || sl > 2) { n = snprintf(tmp, sizeof tmp, spec, s); if ((size_t)n < sizeof tmp) { PUT(tmp, (size_t)n); continue; } }
        PUT(s, strlen(s)); continue; }
      case 'n': {
        uint64_t a = rdx(ar);
        if (a) { if (lng >= 1) W64(a, o); else if (lng == -1) W16(a, o); else if (lng == -2) W8(a, o); else W32(a, o); }
        continue; }
      default: PUT(st, (size_t)(f - st)); continue;
    }
    if (n > 0) PUT(tmp, (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1);
  }
  if (cap) out[o < cap ? o : cap - 1] = 0;
  return (int)o;
  #undef PUT
}

// ------------------------------------------------------------------ FILE
static FILE *hf(uint64_t g) {
  if (d_sF && g >= d_sF && g < d_sF + 3 * SF_SIZE) { uint32_t k = ((uint32_t)g - d_sF) / SF_SIZE; return k == 0 ? stdin : k == 1 ? stdout : stderr; }
  return (FILE *)UNHANDLE((uint32_t)g);
}
static int is_std(FILE *f) { return f == stdin || f == stdout || f == stderr; }
void imp_fopen(void) {
  char b[1024]; const char *p = gpath(ARGX(0), b, sizeof b);
  FILE *f = fopen(p, gs(ARGX(1)));
  if (!f) seterr();
  if (getenv("FILE_TRACE")) LOGI("fopen(%s, %s) -> %p\n", p, gs(ARGX(1)), (void *)f);
  RET(HANDLE(f));
}
void imp_fdopen(void) { RET(HANDLE(fdopen((int)ARG(0), gs(ARGX(1))))); }
void imp_fclose(void) {
  FILE *f = hf(ARGX(0)); if (!f || is_std(f)) { RETS(0); return; }
  uint32_t g = ARG(0); int r = fclose(f);
#ifdef ANDWASM_NATIVE
  extern void rt_unhandle_free(uint32_t); rt_unhandle_free(g);
#else
  (void)g;
#endif
  RETS(r);
}
void imp_fread(void) { RET64(fread(ARGP(0), ARGX(1), ARGX(2), hf(ARGX(3)))); }
void imp_fwrite(void) { RET64(fwrite(ARGP(0), ARGX(1), ARGX(2), hf(ARGX(3)))); }
void imp_fseek(void) { RETS(fseek(hf(ARGX(0)), (long)(int64_t)ARGX(1), (int)ARG(2))); }
void imp_fseeko(void) { RETS(fseeko(hf(ARGX(0)), (off_t)(int64_t)ARGX(1), (int)ARG(2))); }
void imp_ftell(void) { RET64((int64_t)ftell(hf(ARGX(0)))); }
void imp_ftello(void) { RET64((int64_t)ftello(hf(ARGX(0)))); }
void imp_rewind(void) { rewind(hf(ARGX(0))); }
void imp_fflush(void) { RETS(fflush(ARGX(0) ? hf(ARGX(0)) : NULL)); }
void imp_fgets(void) { char *r = fgets(ARGP(0), (int)ARG(1), hf(ARGX(2))); RET(r ? ARG(0) : 0); }
void imp_fgetc(void) { RETS(fgetc(hf(ARGX(0)))); }
void imp_fputc(void) { RETS(fputc((int)ARG(0), hf(ARGX(1)))); }
void imp_putc(void) { imp_fputc(); }
void imp_fputs(void) { RETS(fputs(gs(ARGX(0)), hf(ARGX(1)))); }
void imp_feof(void) { RETS(feof(hf(ARGX(0)))); }
void imp_ferror(void) { RETS(ferror(hf(ARGX(0)))); }
void imp_clearerr(void) { clearerr(hf(ARGX(0))); }
void imp_fileno(void) { RETS(fileno(hf(ARGX(0)))); }
void imp_getc(void) { RETS(getc(hf(ARGX(0)))); }
void imp_getc_unlocked(void) { imp_getc(); }
void imp_ungetc(void) { RETS(ungetc((int)ARG(0), hf(ARGX(1)))); }
void imp_setvbuf(void) { RETS(0); }
void imp_setbuf(void) {}
void imp_putchar(void) { RETS(putchar((int)ARG(0))); }
void imp_puts(void) { RETS(puts(gs(ARGX(0)))); }
void imp_perror(void) { LOGI("%s: %s\n", ARGX(0) ? gs(ARGX(0)) : "", strerror((int)M32(errno_addr()))); }
void imp_remove(void) { char b[1024]; RETS(remove(gpath(ARGX(0), b, sizeof b))); }
void imp_unlink(void) { char b[1024]; RETS(unlink(gpath(ARGX(0), b, sizeof b))); }
void imp_rmdir(void) { char b[1024]; RETS(rmdir(gpath(ARGX(0), b, sizeof b))); }
void imp_access(void) { char b[1024]; int r = access(gpath(ARGX(0), b, sizeof b), (int)ARG(1)); if (r) seterr(); RETS(r); }

// ------------------------------------------------------------------ formatted output
static int out_file(FILE *f, const char *b, int n) { if (f) fputs(b, f); return n; }
void imp_printf(void)   { char b[8192]; areader r = regs(1, 0); int n = gfmt(b, sizeof b, gs(ARGX(0)), &r); RETS(out_file(stdout, b, n)); }
void imp_vprintf(void)  { char b[8192]; areader r = valist(ARGX(1)); int n = gfmt(b, sizeof b, gs(ARGX(0)), &r); RETS(out_file(stdout, b, n)); }
void imp_fprintf(void)  { char b[8192]; areader r = regs(2, 0); int n = gfmt(b, sizeof b, gs(ARGX(1)), &r); RETS(out_file(hf(ARGX(0)), b, n)); }
void imp_vfprintf(void) { char b[8192]; areader r = valist(ARGX(2)); int n = gfmt(b, sizeof b, gs(ARGX(1)), &r); RETS(out_file(hf(ARGX(0)), b, n)); }
void imp_sprintf(void)  { areader r = regs(2, 0); RETS(gfmt((char *)ARGP(0), 1u << 30, gs(ARGX(1)), &r)); }
void imp_vsprintf(void) { areader r = valist(ARGX(2)); RETS(gfmt((char *)ARGP(0), 1u << 30, gs(ARGX(1)), &r)); }
void imp_snprintf(void) { areader r = regs(3, 0); RETS(gfmt((char *)ARGP(0), ARGX(1), gs(ARGX(2)), &r)); }
void imp_vsnprintf(void) { areader r = valist(ARGX(3)); RETS(gfmt((char *)ARGP(0), ARGX(1), gs(ARGX(2)), &r)); }
void imp_asprintf(void) {
  areader r = regs(2, 0); char tmp[1]; int n = gfmt(tmp, 0, gs(ARGX(1)), &r);
  uint32_t b = gmalloc((uint64_t)n + 1); r = regs(2, 0); gfmt((char *)P(b), (size_t)n + 1, gs(ARGX(1)), &r);
  WRP(ARGX(0), b); RETS(n);
}
void imp_vasprintf(void) {
  areader r = valist(ARGX(2)); char tmp[1]; int n = gfmt(tmp, 0, gs(ARGX(1)), &r);
  uint32_t b = gmalloc((uint64_t)n + 1); r = valist(ARGX(2)); gfmt((char *)P(b), (size_t)n + 1, gs(ARGX(1)), &r);
  WRP(ARGX(0), b); RETS(n);
}
static int wide_fmt(uint64_t out, uint64_t cap, uint64_t wfmt, areader *r) {   // narrow the format, widen the result
  char f[2048]; size_t k = 0;
  for (; M32(wfmt + 4 * k) && k < sizeof f - 1; k++) { uint32_t c = M32(wfmt + 4 * k); f[k] = c < 128 ? (char)c : '?'; }
  f[k] = 0;
  char b[4096]; int n = gfmt(b, sizeof b, f, r);
  if (!cap) return -1;
  uint64_t m = (uint64_t)n < cap - 1 ? (uint64_t)n : cap - 1;
  for (uint64_t i = 0; i < m; i++) W32(out + 4 * i, (uint8_t)b[i]);
  W32(out + 4 * m, 0);
  return (uint64_t)n < cap ? n : -1;
}
void imp_swprintf(void) { areader r = regs(3, 0); RETS(wide_fmt(ARGX(0), ARGX(1), ARGX(2), &r)); }
void imp_vswprintf(void) { areader r = valist(ARGX(3)); RETS(wide_fmt(ARGX(0), ARGX(1), ARGX(2), &r)); }

// sscanf/vsscanf: results are written straight into guest memory, so no host varargs.
static int scan(const char *s, const char *f, areader *r) {
  const char *s0 = s; int n = 0;
  while (*f) {
    if (isspace((unsigned char)*f)) { while (isspace((unsigned char)*s)) s++; f++; continue; }
    if (*f != '%' || f[1] == '%') { if (*f == '%') f++; if (*s != *f) break; s++; f++; continue; }
    f++;
    int skip = 0, width = 0, sz = 0, ldbl = 0;          // sz: -2 hh, -1 h, 0 int, 1 l/ll/j/z/t (8 bytes)
    if (*f == '*') { skip = 1; f++; }
    while (isdigit((unsigned char)*f)) width = width * 10 + (*f++ - '0');
    for (;;) {
      if (*f == 'h') { sz = sz < 0 ? -2 : -1; f++; }
      else if (*f == 'L') { ldbl = 1; sz = 1; f++; }
      else if (strchr("lqjzt", *f) && *f) { sz = 1; f++; }
      else break;
    }
    char cv = *f++;
    if (cv == 'n') { if (!skip) { uint64_t a = rdx(r); if (sz >= 1) W64(a, s - s0); else W32(a, s - s0); } continue; }
    if (cv != 'c' && cv != '[') while (isspace((unsigned char)*s)) s++;
    if (!*s) return n ? n : -1;
    char buf[512]; int lim = width ? width : (int)sizeof buf - 1; if (lim > (int)sizeof buf - 1) lim = sizeof buf - 1;
    if (cv == 'd' || cv == 'i' || cv == 'u' || cv == 'x' || cv == 'X' || cv == 'o' || cv == 'p') {
      int base = cv == 'x' || cv == 'X' || cv == 'p' ? 16 : cv == 'o' ? 8 : cv == 'i' ? 0 : 10;
      int k = 0; while (s[k] && k < lim) { buf[k] = s[k]; k++; } buf[k] = 0;
      char *end; unsigned long long v;
      if (cv == 'd' || cv == 'i') v = (unsigned long long)strtoll(buf, &end, base); else v = strtoull(buf, &end, base);
      if (end == buf) break;
      s += end - buf;
      if (!skip) { uint64_t a = rdx(r); if (sz >= 1 || cv == 'p') W64(a, v); else if (sz == -1) W16(a, v); else if (sz == -2) W8(a, v); else W32(a, v); n++; }
    } else if (cv == 'f' || cv == 'e' || cv == 'g' || cv == 'E' || cv == 'G' || cv == 'a') {
      int k = 0; while (s[k] && k < lim) { buf[k] = s[k]; k++; } buf[k] = 0;
      char *end; double v = strtod(buf, &end);
      if (end == buf) break;
      s += end - buf;
      if (!skip) {
        uint64_t a = rdx(r);
        if (ldbl) { unsigned __int128 q = d2q(v); memcpy((void *)P(a), &q, 16); }
        else if (sz >= 1) WF64(a, v); else WF32(a, (float)v);
        n++;
      }
    } else if (cv == 's') {
      int k = 0; uint64_t a = skip ? 0 : rdx(r);
      while (s[k] && !isspace((unsigned char)s[k]) && k < (width ? width : 1 << 30)) { if (a) W8(a + k, s[k]); k++; }
      if (!k) break;
      if (a) { W8(a + k, 0); n++; }
      s += k;
    } else if (cv == 'c') {
      int cnt = width ? width : 1; uint64_t a = skip ? 0 : rdx(r);
      for (int k = 0; k < cnt; k++) { if (!s[k]) return n ? n : -1; if (a) W8(a + k, s[k]); }
      s += cnt; if (a) n++;
    } else if (cv == '[') {
      int neg = 0; char set[256] = {0};
      if (*f == '^') { neg = 1; f++; }
      if (*f == ']') { set[(unsigned char)']'] = 1; f++; }
      while (*f && *f != ']') {
        if (f[1] == '-' && f[2] && f[2] != ']') { for (int c = (unsigned char)f[0]; c <= (unsigned char)f[2]; c++) set[c] = 1; f += 3; }
        else set[(unsigned char)*f++] = 1;
      }
      if (*f == ']') f++;
      uint64_t a = skip ? 0 : rdx(r); int k = 0;
      while (s[k] && (set[(unsigned char)s[k]] != neg) && k < (width ? width : 1 << 30)) { if (a) W8(a + k, s[k]); k++; }
      if (!k) break;
      if (a) { W8(a + k, 0); n++; }
      s += k;
    } else break;
  }
  return n;
}
void imp_sscanf(void) { areader r = regs(2, 0); RETS(scan(gs(ARGX(0)), gs(ARGX(1)), &r)); }
void imp_vsscanf(void) { areader r = valist(ARGX(2)); RETS(scan(gs(ARGX(0)), gs(ARGX(1)), &r)); }

// ------------------------------------------------------------------ fortify (_FORTIFY_SOURCE) entry points
// The NDK's arm64 builds call these instead of the plain functions; the extra size arguments are only checked.
static void chk(int bad, const char *what) { if (bad) { LOGI("%s: buffer overflow detected\n", what); rt_trap(0); } }
void imp___memcpy_chk(void)  { chk(ARGX(2) > ARGX(3), "memcpy");  memcpy(ARGP(0), ARGP(1), ARGX(2)); RET(ARG(0)); }
void imp___memmove_chk(void) { chk(ARGX(2) > ARGX(3), "memmove"); memmove(ARGP(0), ARGP(1), ARGX(2)); RET(ARG(0)); }
void imp___memset_chk(void)  { chk(ARGX(2) > ARGX(3), "memset");  memset(ARGP(0), (int)ARG(1), ARGX(2)); RET(ARG(0)); }
void imp___strcpy_chk(void)  { size_t n = strlen(gs(ARGX(1))) + 1; chk(n > ARGX(2), "strcpy"); memcpy(ARGP(0), ARGP(1), n); RET(ARG(0)); }
void imp___stpcpy_chk(void)  { size_t n = strlen(gs(ARGX(1))); chk(n + 1 > ARGX(2), "stpcpy"); memcpy(ARGP(0), ARGP(1), n + 1); RET(ARG(0) + n); }
void imp___strcat_chk(void)  { size_t a = strlen(gs(ARGX(0))), b = strlen(gs(ARGX(1))); chk(a + b + 1 > ARGX(2), "strcat"); memcpy((char *)ARGP(0) + a, ARGP(1), b + 1); RET(ARG(0)); }
void imp___strncpy_chk(void) { chk(ARGX(2) > ARGX(3), "strncpy"); strncpy(ARGP(0), gs(ARGX(1)), ARGX(2)); RET(ARG(0)); }
void imp___strncpy_chk2(void) { chk(ARGX(2) > ARGX(3), "strncpy"); strncpy(ARGP(0), gs(ARGX(1)), ARGX(2)); RET(ARG(0)); }
void imp___strncat_chk(void) { strncat(ARGP(0), gs(ARGX(1)), ARGX(2)); chk(strlen(gs(ARGX(0))) + 1 > ARGX(3), "strncat"); RET(ARG(0)); }
void imp___strlen_chk(void)  { size_t n = strlen(gs(ARGX(0))); chk(n >= ARGX(1), "strlen"); RET64(n); }
void imp___strchr_chk(void)  { const char *r = strchr(gs(ARGX(0)), (int)ARG(1)); RET(r ? H2G(r) : 0); }
void imp___strrchr_chk(void) { const char *r = strrchr(gs(ARGX(0)), (int)ARG(1)); RET(r ? H2G(r) : 0); }
void imp___memchr_chk(void)  { const void *r = memchr(ARGP(0), (int)ARG(1), ARGX(2)); RET(r ? H2G(r) : 0); }
void imp___strlcpy_chk(void) { size_t n = strlen(gs(ARGX(1))), c = ARGX(2); if (c) { size_t k = n < c - 1 ? n : c - 1; memcpy(ARGP(0), ARGP(1), k); ((char *)ARGP(0))[k] = 0; } RET64(n); }
void imp___strlcat_chk(void) {
  size_t c = ARGX(2), a = strnlen(gs(ARGX(0)), c), n = strlen(gs(ARGX(1)));
  if (a < c) { size_t k = n < c - a - 1 ? n : c - a - 1; memcpy((char *)ARGP(0) + a, ARGP(1), k); ((char *)ARGP(0))[a + k] = 0; }
  RET64(a + n);
}
void imp___vsnprintf_chk(void) { areader r = valist(ARGX(5)); RETS(gfmt((char *)ARGP(0), ARGX(1), gs(ARGX(4)), &r)); }
void imp___snprintf_chk(void)  { areader r = regs(5, 0); RETS(gfmt((char *)ARGP(0), ARGX(1), gs(ARGX(4)), &r)); }
void imp___vsprintf_chk(void)  { areader r = valist(ARGX(4)); RETS(gfmt((char *)ARGP(0), ARGX(2), gs(ARGX(3)), &r)); }
void imp___sprintf_chk(void)   { areader r = regs(4, 0); RETS(gfmt((char *)ARGP(0), ARGX(2), gs(ARGX(3)), &r)); }
void imp___fgets_chk(void) { char *r = fgets(ARGP(0), (int)ARG(1), hf(ARGX(2))); RET(r ? ARG(0) : 0); }
void imp___read_chk(void) { RET64((int64_t)read((int)ARG(0), ARGP(1), ARGX(2))); }
#ifdef __wasi__
void imp___umask_chk(void) { RETS(022); }        // WASI has no umask (compile checks only; Emscripten has it)
#else
void imp___umask_chk(void) { RETS(umask((mode_t)ARG(0))); }
#endif

// ------------------------------------------------------------------ android log / assert / abort / process
static const char *prio_name(uint32_t p) { static const char *n[] = { "?", "?", "V", "D", "I", "W", "E", "F" }; return p < 8 ? n[p] : "?"; }
void imp___android_log_print(void) {
  char b[4096]; areader r = regs(3, 0); gfmt(b, sizeof b, gs(ARGX(2)), &r);
  LOGI("[%s/%s] %s\n", prio_name(ARG(0)), ARGX(1) ? gs(ARGX(1)) : "", b); RETS(1);
}
void imp___android_log_vprint(void) {
  char b[4096]; areader r = valist(ARGX(3)); gfmt(b, sizeof b, gs(ARGX(2)), &r);
  LOGI("[%s/%s] %s\n", prio_name(ARG(0)), ARGX(1) ? gs(ARGX(1)) : "", b); RETS(1);
}
void imp___android_log_write(void) { LOGI("[%s/%s] %s\n", prio_name(ARG(0)), ARGX(1) ? gs(ARGX(1)) : "", ARGX(2) ? gs(ARGX(2)) : ""); RETS(1); }
void imp___android_log_assert(void) {
  char b[2048] = ""; if (ARGX(2)) { areader r = regs(3, 0); gfmt(b, sizeof b, gs(ARGX(2)), &r); }
  LOGI("[assert/%s] %s %s\n", ARGX(1) ? gs(ARGX(1)) : "", ARGX(0) ? gs(ARGX(0)) : "", b); rt_trap(0);
}
void imp_android_set_abort_message(void) { LOGI("[abort message] %s\n", gs(ARGX(0))); }
void imp___assert2(void) { LOGI("assertion failed: %s (%s:%d %s)\n", gs(ARGX(3)), gs(ARGX(0)), (int)ARG(1), gs(ARGX(2))); rt_trap(0); }
void imp___stack_chk_fail(void) { LOGI("stack smashing detected\n"); rt_trap(0); }
void imp_abort(void) { LOGI("guest abort()\n"); rt_trap(0); }
void imp_exit(void) { LOGI("guest exit(%d)\n", (int)ARG(0)); rt_trap(0); }
void imp__exit(void) { imp_exit(); }
void imp_raise(void) { LOGI("guest raise(%d)\n", (int)ARG(0)); RETS(0); }
void imp_kill(void) { RETS(0); }
void imp___cxa_atexit(void) { RETS(0); }
void imp_atexit(void) { RETS(0); }
void imp___cxa_finalize(void) {}
void imp___register_atfork(void) { RETS(0); }
void imp_dladdr(void) { RETS(0); }
void imp_dl_iterate_phdr(void) { RETS(0); }   // no unwind tables registered: C++ throw ends in terminate
void imp_dlopen(void) { RET(1); }             // the only library is the lifted one; dlsym finds nothing in it
void imp_dlsym(void) { RET(0); }
void imp_dlclose(void) { RETS(0); }
void imp_dlerror(void) { RET(gstatic("dlsym: symbol lookup is not available in a lifted build")); }
void imp___system_property_get(void) { W8(ARGX(1), 0); RETS(0); }
void imp_sigaction(void) { RETS(0); }
void imp_sigemptyset(void) { if (ARGX(0)) W64(ARGX(0), 0); RETS(0); }
void imp_sigaddset(void) { RETS(0); }
void imp_sigprocmask(void) { RETS(0); }
void imp_pthread_sigmask(void) { RETS(0); }
void imp_signal(void) { RET(0); }
void imp_prctl(void) { RETS(0); }
void imp_ioctl(void) { RETS(-1); }
void imp_fork(void) { RETS(-1); }
void imp_execvp(void) { RETS(-1); }
void imp_waitpid(void) { RETS(-1); }
void imp_getpid(void) { RETS(1); }
void imp_getuid(void) { RETS(10000); }
void imp_geteuid(void) { RETS(10000); }
void imp_syscall(void) {   // arm64 numbers
  void imp_gettid(void);
  switch (ARGX(0)) { case 178: imp_gettid(); return; case 172: RETS(1); return; }
  RET64(~0ull);
}
void imp_getrusage(void) { memset(ARGP(1), 0, 144); RETS(0); }
void imp_sysconf(void) {
  uint32_t n = ARG(0);
  RET64(n == 0x27 || n == 0x28 ? 4096 : (n == 0x60 || n == 0x61) ? 4 : n == 6 ? 100 : (uint64_t)-1);
}
void imp_getenv(void) { RET(0); }                // the guest sees an empty environment
void imp_getcwd(void) { if (ARGX(0)) { strncpy(ARGP(0), "/", ARGX(1)); RET(ARG(0)); } else RET(gstrdup("/")); }
void imp_arc4random(void) { RET(((uint32_t)rand() << 16) ^ (uint32_t)rand()); }
void imp_arc4random_uniform(void) { uint32_t n = ARG(0); RET(n ? (((uint32_t)rand() << 16) ^ (uint32_t)rand()) % n : 0); }
void imp_arc4random_buf(void) { for (uint64_t i = 0; i < ARGX(1); i++) W8(ARGX(0) + i, rand()); }
void imp_strerror_r(void) { strncpy(ARGP(1), strerror((int)ARG(0)), ARGX(2)); RETS(0); }
void imp_strerror(void) { RET(gstatic(strerror((int)ARG(0)))); }
void imp_usleep(void) { usleep(ARG(0)); RETS(0); }
void imp_sleep(void) { RET(sleep(ARG(0))); }

// ------------------------------------------------------------------ qsort / bsearch with guest comparators
static _Thread_local uint32_t g_cmp;
static int cmp_tramp(const void *a, const void *b) { return (int)(int32_t)rt_call(g_cmp, 2, (uint64_t)H2G(a), (uint64_t)H2G(b)); }
void imp_qsort(void) { uint32_t old = g_cmp; g_cmp = ARG(3); qsort(ARGP(0), ARGX(1), ARGX(2), cmp_tramp); g_cmp = old; }
void imp_bsearch(void) {
  uint32_t old = g_cmp; g_cmp = ARG(4);
  void *r = bsearch(ARGP(0), ARGP(1), ARGX(2), ARGX(3), cmp_tramp); g_cmp = old; RET(r ? H2G(r) : 0);
}

// ------------------------------------------------------------------ time (64-bit time_t; LP64 struct tm is 56 bytes)
void imp_time(void) { int64_t t = (int64_t)time(NULL); if (ARGX(0)) W64(ARGX(0), t); RET64(t); }
void imp_clock(void) { RET64((int64_t)clock()); }
void imp_gettimeofday(void) {
  struct timeval tv; gettimeofday(&tv, NULL);
  if (ARGX(0)) { W64(ARGX(0), (int64_t)tv.tv_sec); W64(ARGX(0) + 8, (int64_t)tv.tv_usec); }
  if (ARGX(1)) { W32(ARGX(1), 0); W32(ARGX(1) + 4, 0); }
  RETS(0);
}
void imp_clock_gettime(void) {
  struct timespec ts; clock_gettime(ARG(0) == 0 ? CLOCK_REALTIME : CLOCK_MONOTONIC, &ts);
  W64(ARGX(1), (int64_t)ts.tv_sec); W64(ARGX(1) + 8, (int64_t)ts.tv_nsec); RETS(0);
}
void imp_clock_getres(void) { if (ARGX(1)) { W64(ARGX(1), 0); W64(ARGX(1) + 8, 1000); } RETS(0); }
void imp_nanosleep(void) { uint64_t ts = ARGX(0); usleep((useconds_t)(M64(ts) * 1000000u + M64(ts + 8) / 1000u)); RETS(0); }
static void tm_in(uint64_t g, struct tm *t) {
  memset(t, 0, sizeof *t);
  t->tm_sec = (int)M32(g); t->tm_min = (int)M32(g + 4); t->tm_hour = (int)M32(g + 8); t->tm_mday = (int)M32(g + 12);
  t->tm_mon = (int)M32(g + 16); t->tm_year = (int)M32(g + 20); t->tm_wday = (int)M32(g + 24); t->tm_yday = (int)M32(g + 28);
  t->tm_isdst = (int)M32(g + 32);
}
static void tm_out(const struct tm *t, uint64_t g) {
  W32(g, t->tm_sec); W32(g + 4, t->tm_min); W32(g + 8, t->tm_hour); W32(g + 12, t->tm_mday); W32(g + 16, t->tm_mon);
  W32(g + 20, t->tm_year); W32(g + 24, t->tm_wday); W32(g + 28, t->tm_yday); W32(g + 32, t->tm_isdst); W32(g + 36, 0);
  W64(g + 40, (int64_t)t->tm_gmtoff); WRP(g + 48, gstatic(t->tm_zone ? t->tm_zone : "UTC"));
}
static _Thread_local uint32_t tm_static;
static uint32_t tm_buf(void) { if (!tm_static) tm_static = gcalloc(1, 56); return tm_static; }
void imp_mktime(void) { struct tm t; tm_in(ARGX(0), &t); time_t r = mktime(&t); tm_out(&t, ARGX(0)); RET64((int64_t)r); }
void imp_timegm(void) { struct tm t; tm_in(ARGX(0), &t); time_t r = timegm(&t); tm_out(&t, ARGX(0)); RET64((int64_t)r); }
void imp_localtime_r(void) { time_t s = (time_t)(int64_t)M64(ARGX(0)); struct tm t; localtime_r(&s, &t); tm_out(&t, ARGX(1)); RET(ARG(1)); }
void imp_gmtime_r(void) { time_t s = (time_t)(int64_t)M64(ARGX(0)); struct tm t; gmtime_r(&s, &t); tm_out(&t, ARGX(1)); RET(ARG(1)); }
void imp_localtime(void) { time_t s = (time_t)(int64_t)M64(ARGX(0)); struct tm t; localtime_r(&s, &t); tm_out(&t, tm_buf()); RET(tm_buf()); }
void imp_gmtime(void) { time_t s = (time_t)(int64_t)M64(ARGX(0)); struct tm t; gmtime_r(&s, &t); tm_out(&t, tm_buf()); RET(tm_buf()); }
void imp_strftime(void) { struct tm t; tm_in(ARGX(3), &t); RET64(strftime(ARGP(0), ARGX(1), gs(ARGX(2)), &t)); }
void imp_difftime(void) { retd(difftime((time_t)(int64_t)ARGX(0), (time_t)(int64_t)ARGX(1))); }

// ------------------------------------------------------------------ file descriptors, stat, directories
static int a64_oflags(uint32_t f) {   // arm64 (asm-generic) O_* -> host
  int h = f & 3;
  if (f & 0100) h |= O_CREAT; if (f & 0200) h |= O_EXCL; if (f & 01000) h |= O_TRUNC; if (f & 02000) h |= O_APPEND;
  if (f & 04000) h |= O_NONBLOCK; if (f & 040000) h |= O_DIRECTORY; if (f & 0100000) h |= O_NOFOLLOW;
  return h;
}
void imp_open(void) { char b[1024]; int r = open(gpath(ARGX(0), b, sizeof b), a64_oflags(ARG(1)), (int)ARG(2)); if (r < 0) seterr(); RETS(r); }
void imp___open_2(void) { char b[1024]; int r = open(gpath(ARGX(0), b, sizeof b), a64_oflags(ARG(1))); if (r < 0) seterr(); RETS(r); }
void imp_read(void) { RET64((int64_t)read((int)ARG(0), ARGP(1), ARGX(2))); }
void imp_write(void) {
  int fd = (int)ARG(0);
  if (fd == 1 || fd == 2) { fwrite(ARGP(1), 1, ARGX(2), fd == 1 ? stdout : stderr); RET64(ARGX(2)); return; }
  RET64((int64_t)write(fd, ARGP(1), ARGX(2)));
}
void imp_lseek(void) { RET64((int64_t)lseek((int)ARG(0), (off_t)(int64_t)ARGX(1), (int)ARG(2))); }
void imp_lseek64(void) { imp_lseek(); }
static void stat_out(uint64_t a, struct stat *st) {   // 128-byte struct stat of arm64 (asm-generic)
  memset((void *)P(a), 0, 128);
  W64(a + 0, st->st_dev); W64(a + 8, st->st_ino); W32(a + 16, st->st_mode); W32(a + 20, st->st_nlink);
  W32(a + 24, st->st_uid); W32(a + 28, st->st_gid); W64(a + 48, (int64_t)st->st_size); W32(a + 56, 4096);
  W64(a + 64, (int64_t)(st->st_size + 511) / 512);
  W64(a + 72, (int64_t)st->st_atime); W64(a + 88, (int64_t)st->st_mtime); W64(a + 104, (int64_t)st->st_ctime);
}
void imp_stat(void) { char b[1024]; struct stat st; int r = stat(gpath(ARGX(0), b, sizeof b), &st); if (!r) stat_out(ARGX(1), &st); else seterr(); RETS(r); }
void imp_lstat(void) { char b[1024]; struct stat st; int r = lstat(gpath(ARGX(0), b, sizeof b), &st); if (!r) stat_out(ARGX(1), &st); else seterr(); RETS(r); }
void imp_fstat(void) { struct stat st; int r = fstat((int)ARG(0), &st); if (!r) stat_out(ARGX(1), &st); else seterr(); RETS(r); }
void imp_stat64(void) { imp_stat(); }
void imp_fstat64(void) { imp_fstat(); }
void imp_mkdir(void) { char b[1024]; int r = mkdir(gpath(ARGX(0), b, sizeof b), (mode_t)ARG(1)); if (r) seterr(); RETS(r); }
void imp_opendir(void) { char b[1024]; DIR *d = opendir(gpath(ARGX(0), b, sizeof b)); if (!d) seterr(); RET(HANDLE(d)); }
void imp_closedir(void) { DIR *d = (DIR *)UNHANDLE(ARG(0)); RETS(d ? closedir(d) : 0); }
static _Thread_local uint32_t dirent_buf;
void imp_readdir(void) {   // arm64 bionic struct dirent: d_ino@0 d_off@8 d_reclen@16 d_type@18 d_name[256]@19, 280 bytes
  DIR *d = (DIR *)UNHANDLE(ARG(0)); struct dirent *e = d ? readdir(d) : NULL;
  if (!e) { RET(0); return; }
  if (!dirent_buf) dirent_buf = gcalloc(1, 280);
  W64(dirent_buf, e->d_ino); W64(dirent_buf + 8, 0); W16(dirent_buf + 16, 280); W8(dirent_buf + 18, e->d_type);
  strncpy((char *)P(dirent_buf + 19), e->d_name, 255); W8(dirent_buf + 19 + 255, 0);
  RET(dirent_buf);
}

// ------------------------------------------------------------------ memory mapping and aligned allocation
void imp_mmap(void) {
  uint64_t len = ARGX(1); uint32_t flags = ARG(3); int fd = (int)ARG(4); int64_t off = (int64_t)ARGX(5);
  uint32_t m = gmemalign(4096, (len + 4095) & ~4095ull);
  if (!m) { RET64(~0ull); return; }                  // MAP_FAILED
  memset((void *)P(m), 0, len);
  if (!(flags & 0x20) && fd >= 0) {                  // not MAP_ANONYMOUS: read the file range
    lseek(fd, off, SEEK_SET); uint64_t k = 0; ssize_t got;
    while (k < len && (got = read(fd, (char *)P(m) + k, len - k)) > 0) k += (uint64_t)got;
  }
  RET(m);
}
void imp_munmap(void) { RETS(0); }
void imp_mprotect(void) { RETS(0); }
void imp_madvise(void) { RETS(0); }
void imp_posix_memalign(void) { uint32_t p = gmemalign(ARGX(1), ARGX(2)); WRP(ARGX(0), p); RETS(p ? 0 : 12); }
void imp_memalign(void) { RET(gmemalign(ARGX(0), ARGX(1))); }
void imp_aligned_alloc(void) { RET(gmemalign(ARGX(0), ARGX(1))); }
void imp_malloc_usable_size(void) { RET64(0); }

// ------------------------------------------------------------------ locale and multibyte (C/UTF-8 locale only)
void imp_setlocale(void) { RET(gstatic("C")); }
void imp_newlocale(void) { RET(1); }
void imp_freelocale(void) {}
void imp_uselocale(void) { RET(1); }
void imp_localeconv(void) {   // LP64 struct lconv: 10 char * (80 bytes), then 14 char fields
  static uint32_t lc;
  if (!lc) {
    lc = gcalloc(1, 96);
    WRP(lc, gstatic("."));
    for (int i = 1; i < 10; i++) WRP(lc + 8 * i, gstatic(""));
    memset((void *)P(lc + 80), 127, 14);
  }
  RET(lc);
}
static void end_out(uint64_t endp, const char *base_host, uint64_t base_guest, const char *e) {
  if (endp) WRP(endp, base_guest + (uint64_t)(e - base_host));
}
void imp_strtold(void) { const char *s = gs(ARGX(0)); char *e; double d = strtod(s, &e); end_out(ARGX(1), s, ARGX(0), e); retq(d); }
void imp_strtold_l(void) { imp_strtold(); }
void imp_strtod_l(void) { const char *s = gs(ARGX(0)); char *e; double d = strtod(s, &e); end_out(ARGX(1), s, ARGX(0), e); retd(d); }
void imp_strtof_l(void) { const char *s = gs(ARGX(0)); char *e; float f = strtof(s, &e); end_out(ARGX(1), s, ARGX(0), e); retf(f); }
void imp_strtoll_l(void) { const char *s = gs(ARGX(0)); char *e; long long v = strtoll(s, &e, (int)ARG(2)); end_out(ARGX(1), s, ARGX(0), e); RET64(v); }
void imp_strtoull_l(void) { const char *s = gs(ARGX(0)); char *e; unsigned long long v = strtoull(s, &e, (int)ARG(2)); end_out(ARGX(1), s, ARGX(0), e); RET64(v); }
void imp___ctype_get_mb_cur_max(void) { RET64(4); }
void imp_mbrtowc(void) { RET64(mbrtowc(ARGX(0) ? (wchar_t *)ARGP(0) : NULL, ARGX(1) ? gs(ARGX(1)) : NULL, ARGX(2), NULL)); }
void imp_mbrlen(void) { RET64(mbrlen(gs(ARGX(0)), ARGX(1), NULL)); }
void imp_mbtowc(void) { RETS(mbtowc(ARGX(0) ? (wchar_t *)ARGP(0) : NULL, ARGX(1) ? gs(ARGX(1)) : NULL, ARGX(2))); }
void imp_wcrtomb(void) { RET64(wcrtomb(ARGX(0) ? (char *)ARGP(0) : NULL, (wchar_t)ARG(1), NULL)); }
void imp_mbsrtowcs(void) {
  uint64_t sp = ARGX(1), s0 = RDP(sp); const char *s = gs(s0), *h = s;
  size_t r = mbsrtowcs(ARGX(0) ? (wchar_t *)ARGP(0) : NULL, &s, ARGX(2), NULL);
  WRP(sp, s ? s0 + (uint64_t)(s - h) : 0); RET64(r);
}
void imp_mbsnrtowcs(void) {
  uint64_t sp = ARGX(1), s0 = RDP(sp); const char *s = gs(s0), *h = s;
  size_t r = mbsnrtowcs(ARGX(0) ? (wchar_t *)ARGP(0) : NULL, &s, ARGX(2), ARGX(3), NULL);
  WRP(sp, s ? s0 + (uint64_t)(s - h) : 0); RET64(r);
}
void imp_wcsnrtombs(void) {
  uint64_t sp = ARGX(1), s0 = RDP(sp); const wchar_t *s = (const wchar_t *)P(s0), *h = s;
  size_t r = wcsnrtombs(ARGX(0) ? (char *)ARGP(0) : NULL, &s, ARGX(2), ARGX(3), NULL);
  WRP(sp, s ? s0 + 4 * (uint64_t)(s - h) : 0); RET64(r);
}

// ------------------------------------------------------------------ networking: unavailable
void imp_socket(void) { rt_set_errno(97); RETS(-1); }   // EAFNOSUPPORT
void imp_bind(void) { RETS(-1); }
void imp_listen(void) { RETS(-1); }
void imp_accept(void) { RETS(-1); }
void imp_connect(void) { RETS(-1); }
void imp_send(void) { RET64(~0ull); }
void imp_recv(void) { RET64(~0ull); }
void imp_sendto(void) { RET64(~0ull); }
void imp_recvfrom(void) { RET64(~0ull); }
void imp_setsockopt(void) { RETS(-1); }
void imp_select(void) { RETS(0); }
void imp_poll(void) { RETS(0); }
void imp_getaddrinfo(void) { RETS(-2); }   // EAI_NONAME
void imp_freeaddrinfo(void) {}
void imp_gai_strerror(void) { RET(gstatic("no network")); }
void imp_inet_ntop(void) { RET(0); }
void imp_inet_pton(void) { RETS(0); }
// fd_set is an array of 64-bit words on LP64
void imp___FD_SET_chk(void) { uint64_t fd = ARG(0), w = ARGX(1) + 8 * (fd / 64); W64(w, M64(w) | (1ull << (fd % 64))); }
void imp___FD_CLR_chk(void) { uint64_t fd = ARG(0), w = ARGX(1) + 8 * (fd / 64); W64(w, M64(w) & ~(1ull << (fd % 64))); }
void imp___FD_ISSET_chk(void) { uint64_t fd = ARG(0), w = ARGX(1) + 8 * (fd / 64); RETS((M64(w) >> (fd % 64)) & 1); }

// ------------------------------------------------------------------ compiler-rt binary128 (long double) helpers
// AArch64 has no binary128 hardware: compilers call these, and a shared library may import them. Operands come
// in q0/q1 and results go to q0 (or w0/x0). Computed through double, so long double keeps double precision.
static double QA(int k) { return q2d(V[k].q); }
static int tf_cmp(int unord) { double a = QA(0), b = QA(1); if (a != a || b != b) return unord; return (a > b) - (a < b); }
void imp___eqtf2(void) { RETS(tf_cmp(1)); }
void imp___netf2(void) { RETS(tf_cmp(1)); }
void imp___lttf2(void) { RETS(tf_cmp(1)); }
void imp___letf2(void) { RETS(tf_cmp(1)); }
void imp___gttf2(void) { RETS(tf_cmp(-1)); }
void imp___getf2(void) { RETS(tf_cmp(-1)); }
void imp___unordtf2(void) { double a = QA(0), b = QA(1); RETS(a != a || b != b); }
void imp___addtf3(void) { retq(QA(0) + QA(1)); }
void imp___subtf3(void) { retq(QA(0) - QA(1)); }
void imp___multf3(void) { retq(QA(0) * QA(1)); }
void imp___divtf3(void) { retq(QA(0) / QA(1)); }
void imp___negtf2(void) { retq(-QA(0)); }
void imp___extenddftf2(void) { retq(V[0].fd[0]); }
void imp___extendsftf2(void) { retq(V[0].f[0]); }
void imp___trunctfdf2(void) { retd(QA(0)); }
void imp___trunctfsf2(void) { retf((float)QA(0)); }
void imp___floatsitf(void) { retq((double)(int32_t)ARG(0)); }
void imp___floatditf(void) { retq((double)(int64_t)ARGX(0)); }
void imp___floatunsitf(void) { retq((double)ARG(0)); }
void imp___floatunditf(void) { retq((double)ARGX(0)); }
void imp___fixtfsi(void) { RETS(cvt_s32(QA(0), 0)); }
void imp___fixtfdi(void) { RET64(cvt_s64(QA(0), 0)); }
void imp___fixunstfsi(void) { RET(cvt_u32(QA(0), 0)); }
void imp___fixunstfdi(void) { RET64(cvt_u64(QA(0), 0)); }
