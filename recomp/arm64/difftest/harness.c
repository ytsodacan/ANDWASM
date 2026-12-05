// Lifted-side runner for the arm64 difftest, built natively (ANDWASM_NATIVE: guest memory is an arena).
// Usage: harness <image.img> <calls.txt> <out.txt>; prints `x0 <buffers hex>` per call, like run_unicorn.py.
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>

void rt_arena_init(uint32_t size);
uint32_t rt_galloc(uint32_t n, uint32_t align);
int rt_load(const uint8_t *image, uint32_t len);
void rt_run_init_array(void);
uint32_t hle_data_import(const char *name) { (void)name; return 0; }
void imp_gettid(void) { RET(1); }

static int hexval(int c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

int main(int argc, char **argv) {
  if (argc < 4) { fprintf(stderr, "usage: harness <image> <calls> <out>\n"); return 2; }
  rt_arena_init(256u << 20);
  FILE *f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 1; }
  fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  uint8_t *img = malloc(n); if (fread(img, 1, n, f) != (size_t)n) return 1; fclose(f);
  if (rt_load(img, (uint32_t)n)) { fprintf(stderr, "load failed\n"); return 1; }
  uint32_t stack = rt_galloc(1u << 20, 16);
  g_x[31] = stack + (1u << 20) - 0x1000;
  rt_run_init_array();
  uint32_t bufs = rt_galloc(8 * 4096, 4096);

  FILE *in = fopen(argv[2], "r"), *o = fopen(argv[3], "w");
  static char line[1 << 16];
  int count = 0;
  while (fgets(line, sizeof line, in)) {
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
    fputc('\n', o); count++;
  }
  fclose(in); fclose(o);
  fprintf(stderr, "[difftest] %d calls -> %s\n", count, argv[3]);
  return 0;
}
