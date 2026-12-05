// Reference runner for the arm64 difftest on an AArch64 host (Apple Silicon macOS or arm64 Linux):
// loads the original Linux .so machine code into this process and calls its exports on the real CPU.
// Usage: native_ref <lib.so> <layout.txt> <calls.txt> <out.txt>
// layout.txt (written by run_native.py from the ELF) has lines:
//   seg <vaddr> <memsz> <fileoff> <filesz> <flags>     (flags bit 0 = executable)
//   rel <off> <type> <addend> <symbol|->               (RELA; symbol "-" = none)
//   def <symbol> <vaddr>                               (defined dynamic symbols, for ABS64/GLOB_DAT)
//   fn  <name> <vaddr>                                 (exported functions to call)
//   init <vaddr>                                       (init_array entries, already relocated addresses)
// Code pages are mapped MAP_JIT (macOS requires it for executable anonymous memory); data pages are plain RW,
// so the library's globals stay writable while it runs. Link the library with -z separate-loadable-segments
// so no host page holds both code and data. Compile the library with -ffixed-x18: Darwin owns x18.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#endif

#if !defined(__aarch64__) && !defined(__arm64__)
#error "native_ref runs AArch64 machine code: build it on an AArch64 host"
#endif

typedef uint64_t (*fn8)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

#define MAXSEG 16
static struct { uint64_t va, msz, off, fsz; int x; } seg[MAXSEG];
static int nseg;

int main(int argc, char **argv) {
  if (argc < 5) { fprintf(stderr, "usage: native_ref <lib.so> <layout> <calls> <out>\n"); return 2; }
  FILE *so = fopen(argv[1], "rb"), *lay = fopen(argv[2], "r");
  if (!so || !lay) { perror("open"); return 1; }
  long pg = sysconf(_SC_PAGESIZE);
  char line[1 << 16], name[256];
  uint64_t top = 0;
  // pass 1: segments
  while (fgets(line, sizeof line, lay)) {
    unsigned long long a, b, c, d; int f;
    if (sscanf(line, "seg %llx %llx %llx %llx %d", &a, &b, &c, &d, &f) == 5 && nseg < MAXSEG) {
      seg[nseg].va = a; seg[nseg].msz = b; seg[nseg].off = c; seg[nseg].fsz = d; seg[nseg].x = f & 1; nseg++;
      if (a + b > top) top = a + b;
    }
  }
  top = (top + pg - 1) & ~(uint64_t)(pg - 1);
  uint8_t *base = mmap(NULL, top, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (base == MAP_FAILED) { perror("reserve"); return 1; }
  for (int i = 0; i < nseg; i++) {
    uint64_t lo = seg[i].va & ~(uint64_t)(pg - 1), hi = (seg[i].va + seg[i].msz + pg - 1) & ~(uint64_t)(pg - 1);
    int fl = MAP_PRIVATE | MAP_ANON | MAP_FIXED, pr = PROT_READ | PROT_WRITE;
    if (seg[i].x) {
#ifdef __APPLE__
      // MAP_JIT cannot be combined with MAP_FIXED: give the region back and ask for the same address.
      munmap(base + lo, hi - lo);
      fl = MAP_PRIVATE | MAP_ANON | MAP_JIT; pr |= PROT_EXEC;
#else
      pr |= PROT_EXEC;
#endif
    }
    uint8_t *m = mmap(base + lo, hi - lo, pr, fl, -1, 0);
    if (m != base + lo) { fprintf(stderr, "segment %d could not be mapped at its address (%p, wanted %p)\n", i, m, base + lo); return 1; }
  }
#ifdef __APPLE__
  pthread_jit_write_protect_np(0);          // this thread may write the JIT pages until protection is turned back on
#endif
  for (int i = 0; i < nseg; i++) {
    // read() cannot write MAP_JIT pages (the kernel's copy fails), so stage through ordinary memory
    uint8_t *tmp = malloc(seg[i].fsz ? seg[i].fsz : 1);
    fseek(so, (long)seg[i].off, SEEK_SET);
    if (fread(tmp, 1, seg[i].fsz, so) != seg[i].fsz) { fprintf(stderr, "short read\n"); return 1; }
    memcpy(base + seg[i].va, tmp, seg[i].fsz);
    free(tmp);
  }
  // pass 2: symbols, relocations, entry points
  rewind(lay);
  struct { char n[128]; uint64_t va; } *defs = calloc(4096, sizeof *defs), *fns = calloc(4096, sizeof *fns);
  int ndef = 0, nfn = 0; uint64_t init[64]; int ninit = 0;
  while (fgets(line, sizeof line, lay)) {
    unsigned long long a;
    if (sscanf(line, "def %127s %llx", name, &a) == 2 && ndef < 4096) { strcpy(defs[ndef].n, name); defs[ndef++].va = a; }
    else if (sscanf(line, "fn %127s %llx", name, &a) == 2 && nfn < 4096) { strcpy(fns[nfn].n, name); fns[nfn++].va = a; }
    else if (sscanf(line, "init %llx", &a) == 1 && ninit < 64) init[ninit++] = a;
  }
  rewind(lay);
  while (fgets(line, sizeof line, lay)) {
    unsigned long long off, add; int t;
    if (sscanf(line, "rel %llx %d %llx %255s", &off, &t, &add, name) != 4) continue;
    uint64_t s = 0;
    if (strcmp(name, "-")) {
      int k; for (k = 0; k < ndef && strcmp(defs[k].n, name); k++) {}
      if (k < ndef) s = (uint64_t)base + defs[k].va;
      else if (!(s = (uint64_t)dlsym(RTLD_DEFAULT, name))) { fprintf(stderr, "unresolved import %s\n", name); return 1; }
    }
    uint64_t v;
    if (t == 1027) v = (uint64_t)base + add;                     // RELATIVE
    else if (t == 257 || t == 1025 || t == 1026) v = s + add;     // ABS64 / GLOB_DAT / JUMP_SLOT
    else { fprintf(stderr, "relocation type %d\n", t); return 1; }
    memcpy(base + off, &v, 8);
  }
#ifdef __APPLE__
  pthread_jit_write_protect_np(1);
  for (int i = 0; i < nseg; i++) if (seg[i].x) sys_icache_invalidate(base + seg[i].va, seg[i].msz);
#else
  for (int i = 0; i < nseg; i++) if (seg[i].x) __builtin___clear_cache((char *)base + seg[i].va, (char *)base + seg[i].va + seg[i].msz);
#endif
  for (int i = 0; i < ninit; i++) ((void (*)(void))(base + init[i]))();

  uint8_t *bufs = aligned_alloc(4096, 8 * 4096);
  FILE *in = fopen(argv[3], "r"), *o = fopen(argv[4], "w");
  int count = 0;
  while (fgets(line, sizeof line, in)) {
    char *p1 = strchr(line, '|'); if (!p1) continue;
    char *p2 = strchr(p1 + 1, '|'); if (!p2) continue;
    *p1 = 0; *p2 = 0;
    if (sscanf(line, "%255s", name) != 1) continue;
    int nb = 0, lens[8] = {0};
    char *b = p2 + 1;
    memset(bufs, 0, 8 * 4096);
    while (*b && nb < 8) {
      while (*b == ' ' || *b == '\n') b++;
      if (!*b || *b == '-') break;
      char *e = b; while (*e && *e != ' ' && *e != '\n') e++;
      int len = (int)(e - b) / 2;
      for (int k = 0; k < len; k++) bufs[4096 * nb + k] = (uint8_t)(hexval(b[2 * k]) * 16 + hexval(b[2 * k + 1]));
      lens[nb++] = len; b = e;
    }
    uint64_t w[8] = {0}; int nw = 0; char *a = p1 + 1, *tok;
    while ((tok = strtok(a, " \n")) && nw < 8) { a = NULL; w[nw++] = tok[0] == 'B' ? (uint64_t)(bufs + 4096 * atoi(tok + 1)) : strtoull(tok, NULL, 16); }
    int k; for (k = 0; k < nfn && strcmp(fns[k].n, name); k++) {}
    if (k == nfn) { fprintf(o, "ERR no export %s\n", name); continue; }
    uint64_t r = ((fn8)(base + fns[k].va))(w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
    fprintf(o, "%016llx", (unsigned long long)r);
    for (int j = 0; j < nb; j++) { fputc(' ', o); for (int q = 0; q < lens[j]; q++) fprintf(o, "%02x", bufs[4096 * j + q]); }
    fputc('\n', o); count++;
  }
  fclose(in); fclose(o);
  fprintf(stderr, "[native-ref] %d calls -> %s\n", count, argv[4]);
  return 0;
}
