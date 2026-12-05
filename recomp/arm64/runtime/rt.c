// Core runtime for lifted AArch64 code: image load, AArch64 relocations, dispatch, host<->guest calls,
// TLS (TPIDR_EL0), system registers, setjmp/longjmp.
#include "rt.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>

uint32_t B;
_Thread_local uint64_t g_x[32];
_Thread_local vreg_t V[32];
_Thread_local uint32_t g_nzcv;
_Thread_local uint64_t g_lr0;
_Thread_local uint64_t g_unwind;
_Thread_local uint32_t g_fpsr;
_Thread_local uint32_t rt_excl_addr;
_Thread_local unsigned __int128 rt_excl_val;
_Thread_local uint32_t rt_ring[256];
_Thread_local uint32_t rt_ring_i;
static _Thread_local uint32_t tls_block;

#define MAX_HOST_FNS 2048
static uint32_t thunk_base, thunk_end;
static void (*host_fns[MAX_HOST_FNS])(void);
static int host_count;

uint32_t rt_thunk_base(void) { return thunk_base; }

// Guest allocations: the wasm heap is guest memory. Native difftest builds carve them from the arena.
#ifdef ANDWASM_NATIVE
uint8_t *rt_mem;
static uint32_t arena_top = 0x10000, arena_size;
void rt_arena_init(uint32_t size) {
  arena_size = size;
  rt_mem = calloc(1, size);
  if (!rt_mem) { fprintf(stderr, "arena alloc failed\n"); abort(); }
}
uint32_t rt_galloc(uint32_t n, uint32_t align) {
  uint32_t a = (arena_top + align - 1) & ~(align - 1);
  if ((uint64_t)a + n > arena_size) { fprintf(stderr, "arena exhausted\n"); abort(); }
  arena_top = a + n; memset((void *)P(a), 0, n); return a;
}
#else
uint32_t rt_galloc(uint32_t n, uint32_t align) {
  void *p = aligned_alloc(align < 16 ? 16 : align, (n + align - 1) / align * align);
  if (!p) return 0;
  memset(p, 0, n); return H2G(p);
}
#endif

// Bionic TLS (arm64): TPIDR_EL0 points at the slot array. Slot 0 self (TLS_SLOT_SELF), 1 thread id,
// 2 errno (old bionic), 5 stack guard (TLS_SLOT_STACK_GUARD), others zero. One block per guest thread.
uint64_t rt_tls(void) {
  if (!tls_block) {
    tls_block = rt_galloc(4096, 64);
    W64(tls_block, tls_block); W64(tls_block + 8, 1); W64(tls_block + 40, 0x2B1D5EED5EED2B1Dull);
  }
  return tls_block;
}
void rt_set_tls_tid(uint32_t tid) { W64(rt_tls() + 8, tid); }

// MRS of other EL0-readable registers. enc = op0:op1:CRn:CRm:op2 (as in the A64 MRS encoding).
uint64_t rt_sysreg(uint32_t enc) {
  switch (enc) {
    case 0xDF02: {                     // CNTVCT_EL0 (3,3,14,0,2): virtual count at CNTFRQ
      struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
      return (uint64_t)ts.tv_sec * 24000000ull + (uint64_t)ts.tv_nsec * 3 / 125; }
    case 0xDF00: return 24000000;      // CNTFRQ_EL0: 24 MHz
    case 0xD801: return 0x8444C004u;   // CTR_EL0: 64-byte lines
    case 0xD807: return 0x10;          // DCZID_EL0: DC ZVA allowed, 64-byte blocks
    case 0xC000: return 0x410FD034u;   // MIDR_EL1 (Linux emulates): Cortex-A53
    case 0xC006: return 0;             // MPIDR_EL1
    case 0xC030: return 0x0000000000011120ull;   // ID_AA64ISAR0_EL1: AES, SHA1, SHA2, CRC32 (as reported)
    case 0xDE83: return tls_block;     // TPIDRRO_EL0
    default: fprintf(stderr, "[rt] MRS of unknown system register %x -> 0\n", enc); return 0;
  }
}

static void dump_regs(void) {
  fprintf(stderr, "  last calls (oldest->newest):");
  for (uint32_t i = 64; i > 0; i--) fprintf(stderr, " %x", rt_ring[(rt_ring_i - i) & 255]);
  fprintf(stderr, "\n");
  for (int i = 0; i < 31; i++) fprintf(stderr, "  x%-2d=%016llx%s", i, (unsigned long long)g_x[i], i % 4 == 3 ? "\n" : "");
  fprintf(stderr, "  sp=%016llx B=%08x (lr-B=%llx)\n", (unsigned long long)g_x[31], B, (unsigned long long)(g_x[30] - B));
  fprintf(stderr, "  stack code addresses (image offsets):");
  for (int i = 0; i < 96; i++) { uint64_t v = M64(g_x[31] + 8 * i); if (v >= B && v < (uint64_t)B + IMAGE_SIZE) fprintf(stderr, " %llx", (unsigned long long)(v - B)); }
  fprintf(stderr, "\n");
}
void rt_dump(void) { dump_regs(); }
void rt_unsupported(uint32_t off) { fprintf(stderr, "unsupported instruction at %x\n", off); dump_regs(); abort(); }
void rt_fallthrough(uint32_t off) { fprintf(stderr, "fell off end of function %x\n", off); dump_regs(); abort(); }
void rt_trap(uint32_t off) { fprintf(stderr, "trap at %x\n", off); dump_regs(); abort(); }
void rt_svc(uint32_t off) {
  uint64_t nr = g_x[8];                // arm64 Linux: syscall number in x8
  if (nr == 178) { extern void imp_gettid(void); imp_gettid(); return; }   // gettid
  if (nr == 172) { g_x[0] = 1; return; }                                     // getpid
  fprintf(stderr, "svc (system call) at %x, x8=%llu\n", off, (unsigned long long)nr); dump_regs(); abort();
}
void rt_missing_import(const char *name) { fprintf(stderr, "unimplemented import: %s\n", name); dump_regs(); abort(); }
void rt_trace_hit(uint32_t fn) {
  fprintf(stderr, "[trace] F_%X x0=%llx x1=%llx x2=%llx x3=%llx lr=%llx\n", fn, (unsigned long long)g_x[0],
          (unsigned long long)g_x[1], (unsigned long long)g_x[2], (unsigned long long)g_x[3], (unsigned long long)(g_x[30] - B));
}

static int find_func(uint32_t off) {
  uint32_t lo = 0, hi = FUNC_COUNT;
  while (lo < hi) { uint32_t mid = (lo + hi) / 2; if (FUNC_ADDR[mid] < off) lo = mid + 1; else hi = mid; }
  return (lo < FUNC_COUNT && FUNC_ADDR[lo] == off) ? (int)lo : -1;
}

static void missing_fn(void) { fprintf(stderr, "dispatch to unknown code (tail)\n"); dump_regs(); abort(); }
rt_fn rt_dispatch_fn(uint32_t a) {
  uint32_t off = a - B;
  if (off < IMAGE_SIZE) {
    int i = find_func(off);
    if (i >= 0) return FUNC_PTR[i];
    fprintf(stderr, "dispatch to unknown code offset %x\n", off); dump_regs(); abort();
  }
  if (a >= thunk_base && a < thunk_end) {
    uint32_t idx = (a - thunk_base) / THUNK_STRIDE;
    return idx < IMPORT_COUNT ? IMPORT_FN[idx] : host_fns[idx - IMPORT_COUNT];
  }
  fprintf(stderr, "dispatch to wild address %08x\n", a); dump_regs(); abort();
  return missing_fn;
}
void rt_dispatch(uint32_t a) { rt_dispatch_fn(a)(); }
// An indirect branch whose target is in the image but not a function entry is a return to a caller's call
// site (that caller's lifted C frame is below us): unwind to it. Real entries are tail calls.
rt_fn rt_tail_fn(uint32_t a) {
  uint32_t off = a - B;
  if (off < IMAGE_SIZE && find_func(off) < 0) { g_unwind = a; return 0; }
  if (a == 0xFFFFFFF0u) { g_unwind = a; return 0; }      // return to a host rt_call (its fake lr)
  return rt_dispatch_fn(a);
}
void rt_tail(uint32_t a) { rt_fn f = rt_tail_fn(a); if (f) f(); }

static pthread_mutex_t host_lock = PTHREAD_MUTEX_INITIALIZER;
uint32_t rt_host_fn(void (*fn)(void)) {
  pthread_mutex_lock(&host_lock);
  if (host_count >= MAX_HOST_FNS) abort();
  uint32_t a = thunk_base + (IMPORT_COUNT + host_count) * THUNK_STRIDE;
  host_fns[host_count++] = fn;
  pthread_mutex_unlock(&host_lock);
  return a;
}
uint32_t rt_export(const char *name) {
  for (uint32_t i = 0; i < EXPORT_COUNT; i++)
    if (!strcmp(EXPORTS[i].name, name)) return B + EXPORTS[i].off;
  return 0;
}

// Host -> guest call with integer arguments (AAPCS64: x0-x7, then 8-byte stack slots, sp 16-aligned).
// Every register except x0/x1 and v0/v1 (results) is restored afterwards.
uint64_t rt_call(uint32_t fn, int argc, ...) {
  uint64_t args[16]; va_list ap; va_start(ap, argc);
  for (int i = 0; i < argc && i < 16; i++) args[i] = va_arg(ap, uint64_t);
  va_end(ap);
  return rt_call_fp(fn, argc, args, 0, NULL);
}
uint64_t rt_call_fp(uint32_t fn, int argc, const uint64_t *args, int nfp, const vreg_t *fp) {
  uint64_t saved[32]; memcpy(saved, g_x, sizeof saved);
  for (int i = 0; i < nfp && i < 8; i++) V[i] = fp[i];
  uint64_t sp = g_x[31];
  int nstack = argc > 8 ? argc - 8 : 0;
  sp -= 8u * nstack; sp &= ~15ull;
  for (int i = 0; i < nstack; i++) W64(sp + 8u * i, args[8 + i]);
  for (int i = 0; i < 8; i++) g_x[i] = i < argc ? args[i] : 0;
  g_x[31] = sp;
  g_x[30] = 0xFFFFFFF0u;       // fake return address: the callee's final RET to it is a C return
  rt_dispatch(fn);
  g_unwind = 0;
  uint64_t r = g_x[0];
  uint64_t r1 = g_x[1];
  memcpy(g_x, saved, sizeof saved);
  g_x[0] = r; g_x[1] = r1;     // callers that need x1 (e.g. 128-bit returns) read g_x[1]
  return r;
}

// ---- boot ----
extern uint32_t hle_data_import(const char *name);  // guest address of a data import, or 0

int rt_load(const uint8_t *image, uint32_t len) {
  uint32_t total = IMAGE_SIZE + (IMPORT_COUNT + MAX_HOST_FNS) * THUNK_STRIDE;
  B = rt_galloc((total + 0xFFFF) & ~0xFFFFu, 0x10000);
  if (!B) return -1;
  memcpy((void *)P(B), image, len < IMAGE_SIZE ? len : IMAGE_SIZE);
  thunk_base = B + IMAGE_SIZE;
  thunk_end = thunk_base + (IMPORT_COUNT + MAX_HOST_FNS) * THUNK_STRIDE;
  for (uint32_t i = 0; i < RELOC_COUNT; i++) {
    const reloc_t *r = &RELOCS[i];
    uint32_t p = B + r->off;
    uint64_t s;
    if (r->imp >= 0) {
      s = hle_data_import(IMPORT_NAME[r->imp]);
      if (!s) s = thunk_base + r->imp * THUNK_STRIDE;
    } else s = (uint64_t)B + r->val;
    int64_t A = r->has_add ? r->add : (int64_t)M64(p);     // RELR entries keep the addend in place
    switch (r->type) {
      case 1027: W64(p, (uint64_t)B + (uint64_t)A); break;   // R_AARCH64_RELATIVE
      case 257: W64(p, s + (uint64_t)A); break;               // R_AARCH64_ABS64
      case 1025: case 1026: W64(p, s + (r->has_add ? (uint64_t)A : 0)); break;   // GLOB_DAT / JUMP_SLOT
      case 1032: W64(p, (uint64_t)B + (uint64_t)A); break;   // IRELATIVE: resolver not run, use the default
      case 0: break;
      default: fprintf(stderr, "reloc type %u at %x\n", r->type, r->off); return -1;
    }
  }
  return 0;
}

void rt_run_init_array(void) {
  for (uint32_t i = 0; i < INIT_COUNT; i++) {
    if (getenv("INIT_TRACE")) fprintf(stderr, "[init] %u/%u %x\n", i, INIT_COUNT, INIT_ARRAY[i]);
    rt_call(B + INIT_ARRAY[i], 0);
  }
}

// ---- setjmp / longjmp ----
// The lifted call site has done SYNC_OUT with x0 = guest jmp_buf; registers are recorded and the host setjmp
// runs in the lifted function's own C frame (it returns twice there).
#define MAX_JB 256
static _Thread_local struct { uint32_t key; jmp_buf jb; uint64_t x[32]; vreg_t v[8]; } jbs[MAX_JB];
static _Thread_local uint32_t jb_next;
jmp_buf *rt_setjmp_slot(uint32_t key) {
  int i, slot = -1;
  for (i = 0; i < MAX_JB; i++) { if (jbs[i].key == key) { slot = i; break; } if (!jbs[i].key && slot < 0) slot = i; }
  if (slot < 0) slot = jb_next++ % MAX_JB;
  jbs[slot].key = key;
  memcpy(jbs[slot].x, g_x, sizeof g_x);
  for (int k = 0; k < 8; k++) jbs[slot].v[k] = V[8 + k];     // d8-d15 (low halves of v8-v15) are callee-saved
  return &jbs[slot].jb;
}
void imp_longjmp(void) {
  uint32_t key = ARG(0); uint32_t val = ARG(1);
  for (int i = 0; i < MAX_JB; i++) if (jbs[i].key == key) {
    memcpy(g_x, jbs[i].x, sizeof g_x);
    for (int k = 0; k < 8; k++) V[8 + k] = jbs[i].v[k];
    g_x[0] = val ? val : 1;
    longjmp(jbs[i].jb, 1);
  }
  fprintf(stderr, "longjmp to unknown jmp_buf %x\n", key); abort();
}
void imp_siglongjmp(void) { imp_longjmp(); }
void imp__longjmp(void) { imp_longjmp(); }

// ---- guest heap / handles / static strings ----
#ifdef ANDWASM_NATIVE
// First-fit free list over arena blocks; each block has a 16-byte header holding its usable size.
static pthread_mutex_t heap_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t free_head;                         // guest address of the first free block's header
uint32_t gmemalign(uint64_t align, uint64_t n) {
  if (align < 16) align = 16;
  n = (n + 15) & ~15ull; if (!n) n = 16;
  pthread_mutex_lock(&heap_lock);
  for (uint32_t *pp = &free_head, h = free_head; h; pp = (uint32_t *)P(h + 8), h = *pp) {
    if (M64(h) >= n && ((h + 16) & (align - 1)) == 0) { *pp = M32(h + 8); pthread_mutex_unlock(&heap_lock); return h + 16; }
  }
  pthread_mutex_unlock(&heap_lock);
  uint32_t h = rt_galloc((uint32_t)n + (uint32_t)align, (uint32_t)align);
  h += (uint32_t)align - 16;                       // header right below an aligned payload
  W64(h, n);
  return h + 16;
}
uint32_t gmalloc(uint64_t n) { return gmemalign(16, n); }
void gfree(uint32_t a) {
  if (!a) return;
  pthread_mutex_lock(&heap_lock); W32(a - 16 + 8, free_head); free_head = a - 16; pthread_mutex_unlock(&heap_lock);
}
uint32_t grealloc(uint32_t a, uint64_t n) {
  if (!a) return gmalloc(n);
  uint64_t old = M64(a - 16); if (old >= n) return a;
  uint32_t b = gmalloc(n); memcpy((void *)P(b), (void *)P(a), old); gfree(a); return b;
}
#define MAX_HANDLES 4096
static void *handles[MAX_HANDLES]; static int nhandles = 1;
uint32_t HANDLE(void *h) {
  if (!h) return 0;
  pthread_mutex_lock(&heap_lock);
  for (int i = 1; i < nhandles; i++) if (!handles[i]) { handles[i] = h; pthread_mutex_unlock(&heap_lock); return 0xE0000000u + 16u * i; }
  if (nhandles >= MAX_HANDLES) abort();
  int i = nhandles++; handles[i] = h; pthread_mutex_unlock(&heap_lock);
  return 0xE0000000u + 16u * i;
}
void rt_unhandle_free(uint32_t g) {
  if (g < 0xE0000000u) return;
  uint32_t i = (g - 0xE0000000u) / 16; if (i < MAX_HANDLES) handles[i] = NULL;
}
void *UNHANDLE(uint32_t g) {
  if (g < 0xE0000000u) return NULL;
  uint32_t i = (g - 0xE0000000u) / 16; return i < MAX_HANDLES ? handles[i] : NULL;
}
static struct { const char *host; uint32_t guest; } statics[1024]; static int nstatics;
uint32_t gstatic(const char *s) {
  if (!s) return 0;
  pthread_mutex_lock(&heap_lock);
  for (int i = 0; i < nstatics; i++) if (statics[i].host == s || !strcmp(statics[i].host, s)) { uint32_t g = statics[i].guest; pthread_mutex_unlock(&heap_lock); return g; }
  pthread_mutex_unlock(&heap_lock);
  uint32_t g = gstrdup(s);
  pthread_mutex_lock(&heap_lock);
  if (nstatics < 1024) { statics[nstatics].host = strdup(s); statics[nstatics++].guest = g; }
  pthread_mutex_unlock(&heap_lock);
  return g;
}
#else
uint32_t gmalloc(uint64_t n) { return H2G(malloc(n)); }
uint32_t gmemalign(uint64_t align, uint64_t n) {
  if (align < sizeof(void *)) align = sizeof(void *);
  return H2G(aligned_alloc(align, (n + align - 1) / align * align));
}
void gfree(uint32_t a) { free((void *)P(a)); }
uint32_t grealloc(uint32_t a, uint64_t n) { return H2G(realloc(a ? (void *)P(a) : NULL, n)); }
uint32_t HANDLE(void *h) { return H2G(h); }
void *UNHANDLE(uint32_t g) { return g ? (void *)P(g) : NULL; }
uint32_t gstatic(const char *s) { return s ? H2G(s) : 0; }   // host statics are already in wasm memory
#endif
uint32_t gcalloc(uint64_t n, uint64_t size) {
  uint64_t t = n * size; if (size && t / size != n) return 0;
  uint32_t a = gmalloc(t); if (a) memset((void *)P(a), 0, t); return a;
}
uint32_t gstrdup(const char *s) {
  if (!s) return 0;
  size_t n = strlen(s) + 1; uint32_t a = gmalloc(n); if (a) memcpy((void *)P(a), s, n); return a;
}
uint32_t rt_new_guest_stack(uint32_t size) { uint32_t s = rt_galloc(size, 16); return (s + size - 64) & ~15u; }
void rt_start_watchdog(void) {}

// getauxval: the auxiliary vector a Linux process starts with. Libraries query it for CPU features and page size.
// AT_HWCAP reports only what the lifter implements (FP + ASIMD), so feature-dispatched code keeps to plain NEON paths.
void imp_getauxval(void) {
  switch (g_x[0]) {
  case 6:  RET64(4096); break;            // AT_PAGESZ
  case 16: RET64((1u << 0) | (1u << 1)); break;   // AT_HWCAP: HWCAP_FP | HWCAP_ASIMD
  default: RET64(0); break;               // AT_HWCAP2 and the rest: nothing
  }
}
