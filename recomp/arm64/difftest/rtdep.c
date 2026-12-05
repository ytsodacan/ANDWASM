// Second library for the cross-library runtime test (r_libs in rttest.c): rttest.so links against it
// (DT_NEEDED), and build_a64.py --lib places it in the same image. Packed (APS2 + RELR) relocations here
// check that a library moved behind the main one keeps its pointers, implicit RELR addends included.
#include <stddef.h>

int dep_counter = 5;                                 // data import of the main library (GLOB_DAT)
const char *dep_name = "rtdep";                      // pointer into this library (RELR, implicit addend)

int dep_add(int a, int b) { return a + b; }
static int dep_mul(int a, int b) { return a * b; }

struct dep_ops { int (*add)(int, int); int (*mul)(int, int); };
const struct dep_ops dep_ops = { dep_add, dep_mul };  // code pointers in data (relocated, called indirectly)

int dep_apply(int (*fn)(int), int x) { return fn(x) + 0; }   // calls back into the main library
int (*dep_get_add(void))(int, int) { return dep_add; }       // function pointer identity across libraries
int dep_read(void) { return dep_counter; }

__attribute__((constructor)) static void dep_init(void) { dep_counter += 100; }   // must run before the main's
