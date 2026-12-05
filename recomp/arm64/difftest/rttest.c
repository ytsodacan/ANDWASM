// Runtime test library for the arm64 port: compiled for aarch64-linux, lifted, and run against the
// hand-written runtime (recomp/arm64/runtime). Each r_* export checks one area through real lifted code and
// returns 0, or the source line of the first failed check. Driven by run_rt.py / rt_harness.c.
//
// Covers what the instruction-level difftest cannot: AAPCS64 varargs (register and stack spill, va_list),
// LP64 struct layouts (stat, tm, timespec), host -> guest callbacks (qsort), the guest heap, threads, JNI
// (8-byte table slots, float varargs/returns), long double (binary128), fortify _chk entry points.
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>

#define EXPORT __attribute__((visibility("default"), noinline))
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)
static int streq(const char *a, const char *b) { return strcmp(a, b) == 0; }

EXPORT int r_printf(void) {
  char b[256];
  // 3 named integer arguments, then 8 more: the last 3 integers spill to the stack
  snprintf(b, sizeof b, "%d %d %d %d %d %d %d %d", 1, -2, 3, -4, 5, -6, 7, -8);
  CHECK(streq(b, "1 -2 3 -4 5 -6 7 -8"));
  // 10 doubles: v0-v7, then the stack (interleaved with integers on the stack)
  snprintf(b, sizeof b, "%.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %.1f %d %.1f", 0.5, 1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5, 8.5, 42, 9.5);
  CHECK(streq(b, "0.5 1.5 2.5 3.5 4.5 5.5 6.5 7.5 8.5 42 9.5"));
  snprintf(b, sizeof b, "%ld %lu %lld %zu %lx %hd %hhu %c %s %5.2f|%-4d|%04x", -6000000000L, 6000000000UL, -7LL, (size_t)1 << 40,
           0x123456789abcUL, (short)-3, (unsigned char)200, 'Z', "str", 3.14159, 7, 0xbeef);
  CHECK(streq(b, "-6000000000 6000000000 -7 1099511627776 123456789abc -3 200 Z str  3.14|7   |beef"));
  snprintf(b, sizeof b, "%p", (void *)0x1234);
  CHECK(streq(b, "0x1234"));
  snprintf(b, sizeof b, "%Lf %.3Le", (long double)2.5, (long double)-1234.5);   // binary128 in q registers
  CHECK(streq(b, "2.500000 -1.234e+03"));
  int n = snprintf(b, 4, "%s", "truncated");
  CHECK(n == 9 && streq(b, "tru"));
  CHECK(sprintf(b, "%*d|%.*s", 5, 42, 2, "abcdef") == 8 && streq(b, "   42|ab"));
  return 0;
}

static int vfmt(char *b, size_t n, const char *f, ...) { va_list ap; va_start(ap, f); int r = vsnprintf(b, n, f, ap); va_end(ap); return r; }
EXPORT int r_valist(void) {
  char b[256];
  // a va_list that starts in the register save area and continues on the stack, for both kinds
  vfmt(b, sizeof b, "%d %d %d %d %d %d %d %d %d %d", 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
  CHECK(streq(b, "1 2 3 4 5 6 7 8 9 10"));
  vfmt(b, sizeof b, "%g %g %g %g %g %g %g %g %g %g %s", 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, "end");
  CHECK(streq(b, "1 2 3 4 5 6 7 8 9 10 end"));
  vfmt(b, sizeof b, "%ld %f %s %Lg", 1L << 33, 0.25, "x", (long double)0.125);
  CHECK(streq(b, "8589934592 0.250000 x 0.125"));
  return 0;
}

EXPORT int r_scanf(void) {
  int i; long l; double d; float f; char s[32]; unsigned x; long long ll; short h;
  int n = sscanf("12 -34 5.5 hello 1f 9999999999 2.25 -7", "%d %ld %lf %31s %x %lld %f %hd", &i, &l, &d, s, &x, &ll, &f, &h);
  CHECK(n == 8);
  CHECK(i == 12 && l == -34 && d == 5.5 && streq(s, "hello") && x == 0x1f && ll == 9999999999LL && f == 2.25f && h == -7);
  long double ld; CHECK(sscanf("0.75", "%Lf", &ld) == 1 && ld == 0.75L);
  char w[8]; int pos; CHECK(sscanf("abc,def", "%7[^,]%n", w, &pos) == 1 && streq(w, "abc") && pos == 3);
  return 0;
}

EXPORT int r_strto(void) {
  const char *s = "123abc"; char *e;
  CHECK(strtol(s, &e, 10) == 123 && e == s + 3);
  CHECK(strtoull("ffffffffffffffff", &e, 16) == ~0ULL && *e == 0);
  const char *d = "2.5e3xyz"; CHECK(strtod(d, &e) == 2500.0 && e == d + 5);
  CHECK(strtold("1.5", &e) == 1.5L);
  CHECK(atoi("-77") == -77 && atol("1099511627776") == 1099511627776L);
  return 0;
}

EXPORT int r_heap(void) {
  char *p = malloc(10); CHECK(p); strcpy(p, "abc");
  p = realloc(p, 100000); CHECK(p && streq(p, "abc"));
  free(p);
  int *z = calloc(1000, sizeof *z); CHECK(z); for (int k = 0; k < 1000; k++) CHECK(z[k] == 0);
  free(z);
  char *dup = strdup("duplicate"); CHECK(dup && streq(dup, "duplicate")); free(dup);
  void *al = NULL; CHECK(posix_memalign(&al, 256, 1000) == 0 && al && ((uintptr_t)al & 255) == 0); free(al);
  return 0;
}

static int cmp_int(const void *a, const void *b) { int x = *(const int *)a, y = *(const int *)b; return (x > y) - (x < y); }
EXPORT int r_qsort(void) {   // host qsort calls back into the lifted comparator
  int v[9] = { 5, -1, 9, 3, 3, 0, -7, 8, 2 }, want[9] = { -7, -1, 0, 2, 3, 3, 5, 8, 9 };
  qsort(v, 9, sizeof *v, cmp_int);
  for (int k = 0; k < 9; k++) CHECK(v[k] == want[k]);
  int key = 8; int *hit = bsearch(&key, v, 9, sizeof *v, cmp_int);
  CHECK(hit == &v[7]);
  return 0;
}

EXPORT int r_time(void) {
  time_t t = 365L * 86400 + 3600 * 5 + 61;      // 1971-01-01 05:01:01 UTC
  struct tm tm; CHECK(gmtime_r(&t, &tm) == &tm);
  CHECK(tm.tm_year == 71 && tm.tm_mon == 0 && tm.tm_mday == 1 && tm.tm_hour == 5 && tm.tm_min == 1 && tm.tm_sec == 1);
  char b[64]; CHECK(strftime(b, sizeof b, "%Y-%m-%d %H:%M:%S", &tm) == 19 && streq(b, "1971-01-01 05:01:01"));
  struct timespec ts; CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_nsec >= 0 && ts.tv_nsec < 1000000000L);
  time_t now = time(NULL); CHECK(now > 1700000000L);   // 64-bit time_t
  return 0;
}

EXPORT int r_files(const char *dir) {
  char path[512]; snprintf(path, sizeof path, "%s/rttest.txt", dir);
  FILE *f = fopen(path, "w"); CHECK(f);
  CHECK(fprintf(f, "hello %d\n", 64) == 9);
  CHECK(fputs("second line\n", f) >= 0);
  CHECK(fclose(f) == 0);
  struct stat st; CHECK(stat(path, &st) == 0);
  CHECK(st.st_size == 21 && S_ISREG(st.st_mode));
  f = fopen(path, "r"); CHECK(f);
  char line[64]; CHECK(fgets(line, sizeof line, f) && streq(line, "hello 64\n"));
  CHECK(fseek(f, -5, SEEK_END) == 0 && ftell(f) == 16);
  CHECK(fread(line, 1, 4, f) == 4 && !memcmp(line, "line", 4));
  CHECK(fclose(f) == 0);
  int fd = open(path, O_RDONLY); CHECK(fd >= 0);
  CHECK(fstat(fd, &st) == 0 && st.st_size == 21);
  CHECK(lseek(fd, 6, SEEK_SET) == 6 && read(fd, line, 2) == 2 && !memcmp(line, "64", 2));
  CHECK(close(fd) == 0);
  CHECK(unlink(path) == 0);
  errno = 0; CHECK(open(path, O_RDONLY) == -1 && errno == ENOENT);
  return 0;
}

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int counter, once_runs;
static void once_fn(void) { once_runs++; }
static void *worker(void *arg) {
  pthread_once(&once, once_fn);
  for (int k = 0; k < 1000; k++) { pthread_mutex_lock(&mu); counter++; pthread_mutex_unlock(&mu); }
  return (char *)arg + 1;
}
EXPORT int r_threads(void) {
  pthread_t t[4]; char base[8];
  for (int k = 0; k < 4; k++) CHECK(pthread_create(&t[k], NULL, worker, base + k) == 0);
  for (int k = 0; k < 4; k++) { void *r; CHECK(pthread_join(t[k], &r) == 0 && r == base + k + 1); }
  CHECK(counter == 4000 && once_runs == 1);
  pthread_key_t key; CHECK(pthread_key_create(&key, NULL) == 0);
  CHECK(pthread_setspecific(key, (void *)0x123456789aUL) == 0 && pthread_getspecific(key) == (void *)0x123456789aUL);
  return 0;
}

EXPORT int r_fortify(void) {   // __builtin___*_chk with an unknown object size calls the bionic _chk entry points
  char b[32]; volatile size_t big = sizeof b;
  __builtin___memcpy_chk(b, "abcdef", 7, big); CHECK(streq(b, "abcdef"));
  __builtin___strcpy_chk(b, "xyz", big); CHECK(streq(b, "xyz"));
  __builtin___strcat_chk(b, "123", big); CHECK(streq(b, "xyz123"));
  CHECK(__builtin___snprintf_chk(b, sizeof b, 0, big, "%d-%s", 5, "q") == 3 && streq(b, "5-q"));
  __builtin___memset_chk(b, 'k', 3, big); CHECK(b[0] == 'k' && b[2] == 'k');
  return 0;
}

// ---- JNI, through the function table (no jni.h for this target: slots by index) ----
typedef void *jobject;
#define FN(env, slot, T) ((T)((*(void ***)(env))[slot]))
EXPORT int r_jni(void *env) {
  jobject s = FN(env, 167, jobject (*)(void *, const char *))(env, "héllo");                  // NewStringUTF
  CHECK(s);
  CHECK(FN(env, 168, int (*)(void *, jobject))(env, s) == 6);                                  // GetStringUTFLength
  const char *c = FN(env, 169, const char *(*)(void *, jobject, unsigned char *))(env, s, 0);   // GetStringUTFChars
  CHECK(c && streq(c, "héllo"));
  jobject cls = FN(env, 6, jobject (*)(void *, const char *))(env, "org/cocos2dx/lib/Cocos2dxHelper");   // FindClass
  CHECK(cls);
  // static int getDPI()  -> 320
  jobject mid = FN(env, 113, jobject (*)(void *, jobject, const char *, const char *))(env, cls, "getDPI", "()I");
  CHECK(mid);
  CHECK(FN(env, 129, int (*)(void *, jobject, jobject, ...))(env, cls, mid) == 320);           // CallStaticIntMethod
  // static void setFloatForKey(String, float) then static float getFloatForKey(String, float): float varargs
  // are promoted to double (v registers); the float result comes back in s0
  jobject setf = FN(env, 113, jobject (*)(void *, jobject, const char *, const char *))(env, cls, "setFloatForKey", "(Ljava/lang/String;F)V");
  jobject getf = FN(env, 113, jobject (*)(void *, jobject, const char *, const char *))(env, cls, "getFloatForKey", "(Ljava/lang/String;F)F");
  jobject key = FN(env, 167, jobject (*)(void *, const char *))(env, "k");
  FN(env, 141, void (*)(void *, jobject, jobject, ...))(env, cls, setf, key, 1.5f);           // CallStaticVoidMethod
  CHECK(FN(env, 135, float (*)(void *, jobject, jobject, ...))(env, cls, getf, key, 0.0f) == 1.5f);   // CallStaticFloatMethod
  CHECK(FN(env, 135, float (*)(void *, jobject, jobject, ...))(env, cls, getf, FN(env, 167, jobject (*)(void *, const char *))(env, "none"), 2.75f) == 2.75f);
  // int[] round trip
  jobject arr = FN(env, 179, jobject (*)(void *, int))(env, 4);                                // NewIntArray
  int in[4] = { 7, -8, 9, 1 << 30 }, out[4] = { 0 };
  FN(env, 211, void (*)(void *, jobject, int, int, const int *))(env, arr, 0, 4, in);           // SetIntArrayRegion
  FN(env, 203, void (*)(void *, jobject, int, int, int *))(env, arr, 0, 4, out);               // GetIntArrayRegion
  CHECK(!memcmp(in, out, sizeof in));
  CHECK(FN(env, 171, int (*)(void *, jobject))(env, arr) == 4);                                // GetArrayLength
  int *el = FN(env, 187, int *(*)(void *, jobject, unsigned char *))(env, arr, 0);              // GetIntArrayElements
  CHECK(el && el[1] == -8);
  void *vm = 0; CHECK(FN(env, 219, int (*)(void *, void **))(env, &vm) == 0 && vm);           // GetJavaVM
  void *env2 = 0; CHECK(FN(vm, 6, int (*)(void *, void **, int))(vm, &env2, 0x10006) == 0 && env2 == env);   // GetEnv
  return 0;
}

// ---- several libraries in one image (rtdep.c, lifted with build_a64.py --lib)
struct dep_ops { int (*add)(int, int); int (*mul)(int, int); };
extern int dep_counter;
extern const char *dep_name;
extern const struct dep_ops dep_ops;
int dep_add(int a, int b);
int dep_apply(int (*fn)(int), int x);
int (*dep_get_add(void))(int, int);
int dep_read(void);

static int counter_at_init;
__attribute__((constructor)) static void libs_init(void) { counter_at_init = dep_counter; }
static int twice(int x) { return 2 * x; }

int r_libs(void) {
  CHECK(counter_at_init == 105);                    // the dependency's constructor ran first
  CHECK(dep_add(2, 3) == 5);                         // call through the PLT, bound at build time
  CHECK(dep_apply(twice, 21) == 42);                 // callback from the dependency into this library
  CHECK(dep_get_add() == dep_add);                   // one address for a function, seen from both libraries
  CHECK(streq(dep_name, "rtdep"));                   // RELR pointer inside the moved library
  CHECK(dep_ops.add(40, 2) == 42 && dep_ops.mul(6, 7) == 42);   // relocated code pointers, indirect calls
  dep_counter += 1;                                  // data import: both libraries see one variable
  CHECK(dep_read() == 106);
  return 0;
}
