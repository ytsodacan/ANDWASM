// Known-answer tests that call lifted arm64 library functions directly (lifter debugging aid).
// Run: SELFTEST=1 ANDWASM_ROOT=... node <build>/node/index.js
// Every rt_call argument is passed as uint64_t: rt_call reads its variadic arguments with va_arg(ap, uint64_t).
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>

const char *rt_fs_root(void);
#define U(x) ((uint64_t)(x))

static void hexdump(const char *label, uint32_t a, int n) {
  fprintf(stderr, "%s", label); for (int i = 0; i < n; i++) fprintf(stderr, "%02x", M8(a + i)); fprintf(stderr, "\n");
}

void rt_selftest(void) {
  uint32_t f;
  if ((f = rt_export("crc32"))) {
    uint32_t s = gcalloc(1, 16); memcpy((void *)P(s), "123456789", 9);
    uint32_t r = (uint32_t)rt_call(f, 3, U(0), U(s), U(9));
    fprintf(stderr, "[selftest] crc32(\"123456789\") = %08x (expect cbf43926) %s\n", r, r == 0xcbf43926u ? "OK" : "FAIL");
  } else fprintf(stderr, "[selftest] crc32 not exported\n");

  uint32_t fk = rt_export("aes_encrypt_key128"), fe = rt_export("aes_encrypt");
  if (fk && fe) {
    uint32_t key = gcalloc(1, 16), in = gcalloc(1, 16), out = gcalloc(1, 16), ctx = gcalloc(1, 1024);
    for (int i = 0; i < 16; i++) { W8(key + i, i); W8(in + i, i * 0x11); }
    int r1 = (int)rt_call(fk, 2, U(key), U(ctx));
    int r2 = (int)rt_call(fe, 3, U(in), U(out), U(ctx));
    hexdump("[selftest] aes128 got    ", out, 16);
    fprintf(stderr, "[selftest] aes128 expect 69c4e0d86a7b0430d8cdb78070b4c55a (key rc=%d enc rc=%d)\n", r1, r2);
  } else fprintf(stderr, "[selftest] aes not exported (%x %x)\n", fk, fe);

  if ((f = rt_export("uncompress"))) {
    char p[512]; snprintf(p, sizeof p, "%s/selftest.z", rt_fs_root());
    FILE *fp = fopen(p, "rb");
    if (fp) {
      fseek(fp, 0, SEEK_END); long n = ftell(fp); fseek(fp, 0, SEEK_SET);
      uint32_t src = gcalloc(1, (uint64_t)n); size_t got = fread((void *)P(src), 1, (size_t)n, fp); fclose(fp); (void)got;
      uint32_t dst = gcalloc(1, 1 << 20), dlen = gcalloc(1, 8); W64(dlen, 1 << 20);     // uLongf is 8 bytes on LP64
      int r = (int)rt_call(f, 4, U(dst), U(dlen), U(src), U(n));
      uint64_t len = M64(dlen); int ok = 1;
      for (uint64_t i = 0; i < len; i++) if (M8(dst + i) != (uint8_t)((i * 7 + i / 13) & 0xFF)) { ok = 0; fprintf(stderr, "[selftest] uncompress mismatch at %llu\n", (unsigned long long)i); break; }
      fprintf(stderr, "[selftest] uncompress rc=%d len=%llu %s\n", r, (unsigned long long)len, r == 0 && ok && len == 200000 ? "OK" : "FAIL");
    } else fprintf(stderr, "[selftest] no %s\n", p);
  } else fprintf(stderr, "[selftest] uncompress not exported\n");
}

// Whole WinZip-AES read of the game's archive through the lifted minizip (SELFTEST_ZIP=<guest path>).
void rt_selftest_zip(void) {
  const char *zp = getenv("SELFTEST_ZIP"); if (!zp) return;
  char pw[512] = ""; char p[512]; snprintf(p, sizeof p, "%s/andwasm.cfg", rt_fs_root());
  FILE *cf = fopen(p, "r"); char line[1024];
  while (cf && fgets(line, sizeof line, cf)) if (!strncmp(line, "PTJniHelper.password=", 21)) { strncpy(pw, line + 21, sizeof pw - 1); pw[strcspn(pw, "\r\n")] = 0; }
  if (cf) fclose(cf);
  uint32_t fo = rt_export("unzOpen"), ff = rt_export("unzGoToFirstFile"), fop = rt_export("unzOpenCurrentFilePassword"),
           fr = rt_export("unzReadCurrentFile"), fc = rt_export("unzCloseCurrentFile");
  if (!fo || !ff || !fop || !fr || !fc) { fprintf(stderr, "[selftest] minizip not exported\n"); return; }
  uint32_t path = gstrdup(zp), gpw = gstrdup(pw);
  uint64_t z = rt_call(fo, 1, U(path));
  fprintf(stderr, "[selftest] unzOpen(%s) -> %llx\n", zp, (unsigned long long)z);
  if (!z) return;
  fprintf(stderr, "[selftest] first file rc=%d\n", (int)rt_call(ff, 1, z));
  int r = (int)rt_call(fop, 2, z, U(gpw));
  fprintf(stderr, "[selftest] openCurrentFilePassword rc=%d (pw len %zu)\n", r, strlen(pw));
  uint32_t buf = gcalloc(1, 1 << 20); int total = 0, n;
  while ((n = (int)rt_call(fr, 3, z, U(buf), U(65536))) > 0) total += n;
  fprintf(stderr, "[selftest] read total=%d last rc=%d\n", total, n);
  hexdump("[selftest] first bytes ", buf, 24);
  fprintf(stderr, "[selftest] closeCurrentFile rc=%d (-105 = CRC error)\n", (int)rt_call(fc, 1, z));
}

// Differential testing inside a real build: SELFTEST_CALLS=<calls file> SELFTEST_OUT=<results file> runs the
// lines of recomp/arm64/difftest/gen_tests.py (`name | args | buffers`) through the lifted code by export
// name and writes `x0 <buffers hex>` per line, like recomp/arm64/difftest/harness.c.
static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
void rt_selftest_calls(void) {
  const char *in = getenv("SELFTEST_CALLS"), *outp = getenv("SELFTEST_OUT");
  if (!in || !outp) return;
  FILE *f = fopen(in, "r"), *o = fopen(outp, "w");
  if (!f || !o) { fprintf(stderr, "[difftest] cannot open %s / %s\n", in, outp); return; }
  static char line[1 << 16];
  uint32_t bufs = gcalloc(8, 4096);
  int n = 0;
  while (fgets(line, sizeof line, f)) {
    char *p1 = strchr(line, '|'); if (!p1) continue;
    char *p2 = strchr(p1 + 1, '|'); if (!p2) continue;
    *p1 = 0; *p2 = 0;
    char name[128]; if (sscanf(line, "%127s", name) != 1) continue;
    int nb = 0, lens[8] = {0};
    char *b = p2 + 1;
    memset((void *)P(bufs), 0, 8 * 4096);
    while (*b && nb < 8) {
      while (*b == ' ' || *b == '\n') b++;
      if (!*b || *b == '-') break;
      char *e = b; while (*e && *e != ' ' && *e != '\n') e++;
      int len = (int)(e - b) / 2;
      for (int k = 0; k < len; k++) W8(bufs + 4096 * nb + k, hexval(b[2 * k]) * 16 + hexval(b[2 * k + 1]));
      lens[nb++] = len; b = e;
    }
    uint64_t w[8] = {0}; int nw = 0; char *a = p1 + 1, *tok;
    while ((tok = strtok(a, " \n")) && nw < 8) { a = NULL; w[nw++] = tok[0] == 'B' ? bufs + 4096u * (uint32_t)atoi(tok + 1) : strtoull(tok, NULL, 16); }
    uint32_t fn = rt_export(name);
    if (!fn) { fprintf(o, "ERR no export %s\n", name); continue; }
    uint64_t r = rt_call(fn, nw, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
    fprintf(o, "%016llx", (unsigned long long)r);
    for (int k = 0; k < nb; k++) { fputc(' ', o); for (int j = 0; j < lens[k]; j++) fprintf(o, "%02x", M8(bufs + 4096 * k + j)); }
    fputc('\n', o); n++;
  }
  fclose(f); fclose(o);
  fprintf(stderr, "[difftest] %d calls -> %s\n", n, outp);
}
