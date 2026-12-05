// Runs the r_* exports of the lifted rttest.c against the full arm64 runtime (native arena build).
// Usage: rt_harness <image.img> <scratch dir>; prints "name rc" per test, exits non-zero if any failed.
#include "rt.h"
#include <stdio.h>
#include <stdlib.h>

void rt_arena_init(uint32_t size);
int rt_load(const uint8_t *image, uint32_t len);
void rt_run_init_array(void);
uint32_t jni_env(void);

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: rt_harness <image> <scratch dir>\n"); return 2; }
  rt_arena_init(512u << 20);
  FILE *f = fopen(argv[1], "rb"); if (!f) { perror(argv[1]); return 1; }
  fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  uint8_t *img = malloc(n); if (fread(img, 1, n, f) != (size_t)n) return 1; fclose(f);
  if (rt_load(img, (uint32_t)n)) { fprintf(stderr, "load failed\n"); return 1; }
  g_x[31] = rt_new_guest_stack(4u << 20);
  rt_run_init_array();
  static const char *tests[] = { "r_printf", "r_valist", "r_scanf", "r_strto", "r_heap", "r_qsort", "r_time",
                                 "r_files", "r_threads", "r_fortify", "r_jni", "r_libs" };
  int failed = 0;
  for (unsigned i = 0; i < sizeof tests / sizeof *tests; i++) {
    uint32_t fn = rt_export(tests[i]);
    if (!fn) { printf("%-10s MISSING\n", tests[i]); failed++; continue; }
    uint64_t arg = 0;
    if (!strcmp(tests[i], "r_files")) arg = gstrdup(argv[2]);
    if (!strcmp(tests[i], "r_jni")) arg = jni_env();
    int rc = (int)rt_call(fn, 1, arg);
    printf("%-10s %s", tests[i], rc ? "FAIL at rttest.c line " : "ok");
    if (rc) printf("%d", rc);
    printf("\n"); fflush(stdout);
    failed += rc != 0;
  }
  printf("%d of %u runtime tests failed\n", failed, (unsigned)(sizeof tests / sizeof *tests));
  return failed ? 1 : 0;
}
