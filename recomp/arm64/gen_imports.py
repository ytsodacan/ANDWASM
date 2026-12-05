#!/usr/bin/env python3
"""Generate imports_gen.c for arm64: AAPCS64 wrappers for imports whose C prototype maps 1:1 onto Emscripten.

Signature letters: i=int32/unsigned, p=pointer, z=size_t/long (64-bit integer, value fits the host type),
l=int64, f=float, d=double, v=void (return only).
AAPCS64: integer/pointer arguments in x0-x7 and floating-point arguments in v0-v7 are numbered separately;
arguments past the registers take 8-byte stack slots in order. Returns: x0, or v0 for float/double.
Pointers are guest addresses (they fit 32 bits); results that are host pointers go back through H2G().
"""
import sys

SIGS = """
d:d acos acosh asin asinh atan atanh cbrt ceil cos cosh exp exp2 expm1 floor log log10 log1p log2 sin sinh sqrt tan tanh trunc round rint nearbyint fabs erf erfc tgamma lgamma
d:dd atan2 fmod hypot pow fmax fmin copysign remainder fdim nextafter
f:f acosf acoshf asinf asinhf atanf atanhf cbrtf ceilf cosf coshf expf exp2f expm1f floorf log10f log1pf log2f logf roundf rintf nearbyintf sinf sinhf sqrtf tanf tanhf truncf fabsf erff tgammaf lgammaf
f:ff atan2f fmodf powf fmaxf fminf hypotf copysignf remainderf fdimf nextafterf
d:ddd fma
f:fff fmaf
d:di ldexp scalbn
f:fi ldexpf scalbnf
d:dp frexp modf
f:fp frexpf modff
v:dpp sincos
v:fpp sincosf
z:d lround llround lrint llrint
z:f lroundf llroundf lrintf llrintf
z:p strlen wcslen
p:p strdup
i:p atoi isatty_p
z:p atol atoll
d:p atof
d:pp strtod
f:pp strtof wcstof
d:pp wcstod
p:z malloc
v:p free
v:i srand
i:i isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit tolower toupper iswalpha iswcntrl iswdigit iswlower iswprint iswpunct iswspace iswupper iswxdigit towlower towupper btowc wctob close abs
i: rand getpagesize
p:pp strcat strchr_x strcpy strrchr_x strstr strpbrk
i:pp strcmp strcasecmp strcoll rename
z:pp strspn strcspn
p:zz calloc
p:pz realloc
p:pi strchr strrchr
i:ppz memcmp strncmp strncasecmp bcmp
p:ppz memcpy memmove strncpy strncat
p:piz memset memchr memrchr
p:pp strtok
p:ppp strtok_r
z:ppi strtol strtoul strtoll strtoull wcstol wcstoul wcstoll wcstoull
z:ppz strxfrm wcsxfrm
i:i glActiveTexture glCompileShader glCreateShader glDeleteProgram glDeleteShader glDisable glDisableVertexAttribArray glEnable glEnableVertexAttribArray glGenerateMipmap glLinkProgram glUseProgram glClear glClearStencil glDepthMask glBlendEquation glCheckFramebufferStatus glCullFace glFrontFace glDepthFunc glStencilMask glIsBuffer glIsEnabled glIsRenderbuffer glIsTexture glIsProgram glIsShader glValidateProgram glFinish_i
p:i glGetString
i: glCreateProgram glGetError glFinish glFlush
i:ii glAttachShader glDetachShader glBindBuffer glBindFramebuffer glBindRenderbuffer glBindTexture glBlendFunc glPixelStorei glUniform1i glHint glBlendEquationSeparate glStencilMaskSeparate glVertexAttrib1f_x
i:ip glDeleteBuffers glDeleteFramebuffers glDeleteRenderbuffers glDeleteTextures glGenBuffers glGenFramebuffers glGenRenderbuffers glGenTextures glGetIntegerv glGetFloatv glGetBooleanv glGetUniformLocation glGetAttribLocation glVertexAttrib4fv glVertexAttrib3fv glVertexAttrib2fv glVertexAttrib1fv
i:iii glTexParameteri glStencilFunc glStencilOp glUniform2i glDrawArrays glBlendFuncSeparate_x
i:iip glGetProgramiv glGetShaderiv glTexParameteriv glGetTexParameteriv glGetBufferParameteriv glGetRenderbufferParameteriv glGetVertexAttribiv glGetVertexAttribfv glGetUniformfv glGetUniformiv
i:iip glUniform1fv glUniform2fv glUniform3fv glUniform4fv glUniform1iv glUniform2iv glUniform3iv glUniform4iv glBindAttribLocation glTexParameterfv
i:iiii glScissor glViewport glColorMask glRenderbufferStorage glUniform3i glFramebufferRenderbuffer glBlendFuncSeparate glStencilFuncSeparate glStencilOpSeparate
i:iiip glUniformMatrix2fv glUniformMatrix3fv glUniformMatrix4fv glDrawElements glShaderSource glGetProgramInfoLog glGetShaderInfoLog glGetShaderSource glGetFramebufferAttachmentParameteriv
i:izpi glBufferData
i:izzp glBufferSubData
i:iiiii glFramebufferTexture2D glUniform4i
i:iiiiip glVertexAttribPointer
i:iiipppp glGetActiveAttrib glGetActiveUniform
i:iiiiiip glReadPixels
i:iiiiiiip glCompressedTexImage2D glCompressedTexSubImage2D_x
i:iiiiiiiip glTexImage2D glTexSubImage2D
i:iiiiiiii glCopyTexImage2D glCopyTexSubImage2D
i:if glUniform1f glVertexAttrib1f
i:iif glTexParameterf
i:iff glUniform2f glVertexAttrib2f
i:ifff glUniform3f glVertexAttrib3f
i:iffff glUniform4f glVertexAttrib4f
i:ffff glClearColor glBlendColor
i:f glClearDepthf glLineWidth
i:ff glDepthRangef glPolygonOffset glSampleCoverage_x
"""

RENAME = {"isatty_p": None, "glFinish_i": None, "glVertexAttrib1f_x": None, "glBlendFuncSeparate_x": None,
          "glCompressedTexSubImage2D_x": None, "glSampleCoverage_x": None, "strchr_x": None, "strrchr_x": None}
GL_VALUE_RET = {"glCreateShader", "glCreateProgram", "glGetError", "glCheckFramebufferStatus",
                "glGetUniformLocation", "glGetAttribLocation", "glIsBuffer", "glIsEnabled", "glIsRenderbuffer",
                "glIsTexture", "glIsProgram", "glIsShader"}
# allocations the guest sees must be guest memory (rt.c: gmalloc & co. — the arena in native test builds)
GUEST_HEAP = {
    "malloc": "RET(gmalloc(ARGX(0)));",
    "calloc": "RET(gcalloc(ARGX(0), ARGX(1)));",
    "realloc": "RET(grealloc(ARG(0), ARGX(1)));",
    "free": "gfree(ARG(0));",
    "strdup": "RET(gstrdup((const char*)ARGP(0)));",
    "glGetString": "RET(gstatic((const char*)glGetString((GLenum)ARG(0))));",
}


def arg_exprs(args):
    """C expressions for each argument under AAPCS64."""
    ngr = nsr = slot = 0
    out = []
    for a in args:
        if a in "fd":
            if nsr < 8:
                out.append(f"ARG{'F' if a == 'f' else 'D'}({nsr})"); nsr += 1
            else:
                out.append(f"arg{a}_stack({slot})"); slot += 1
        else:
            if ngr < 8:
                k = ngr; ngr += 1
            else:
                k = 8 + slot; slot += 1
            out.append({"i": f"(int32_t)ARG({k})", "p": f"ARGP({k})", "z": f"(size_t)ARGX({k})", "l": f"(int64_t)ARGX({k})"}[a])
    return out


def runtime_defined():
    """imp_* functions the hand-written runtime (runtime/*.c) implements: never generate those."""
    import glob, os, re
    rt = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runtime")
    names = set()
    for f in glob.glob(os.path.join(rt, "*.c")):
        names |= set(re.findall(r"^\s*(?:static\s+)?void\s+imp_(\w+)\s*\(\s*void\s*\)\s*\{", open(f).read(), re.M))
    return names


def main(out):
    skip = runtime_defined()
    L = ['// Generated by recomp/arm64/gen_imports.py — do not edit.', '#include "rt.h"',
         '#pragma clang diagnostic ignored "-Wint-conversion"', '#pragma clang diagnostic ignored "-Wincompatible-pointer-types"',
         '#pragma clang diagnostic ignored "-Wincompatible-library-redeclaration"',
         '#include <stdlib.h>', '#include <stdio.h>', '#include <math.h>', '#include <string.h>', '#include <strings.h>',
         '#include <ctype.h>', '#include <wctype.h>', '#include <wchar.h>', '#include <unistd.h>',
         '#ifndef ANDWASM_NO_GL', '#include <GLES2/gl2.h>', '#endif',
         '// portable stand-ins (macOS libc lacks these; the native difftest build links against it)',
         'static void *a64_memrchr(const void *s, int c, size_t n) { const unsigned char *p = (const unsigned char *)s + n; while (n--) if (*--p == (unsigned char)c) return (void *)p; return 0; }',
         '#ifndef ANDWASM_NO_GL',
         'int rt_gl_debug = -1;',
         'static void glchk(const char *n){ if (rt_gl_debug < 0) rt_gl_debug = getenv("GL_DEBUG") != 0; if (!rt_gl_debug) return; GLenum e = glGetError(); static int k; if (e && k++ < 40) fprintf(stderr, "[gl] %s -> error %x\\n", n, e); }',
         '#endif', '']
    seen = set()
    for row in SIGS.strip().splitlines():
        sig, *names = row.split()
        ret, args = sig.split(":")
        for n in names:
            if n in RENAME or n in skip:
                continue
            if n in seen:
                continue
            seen.add(n)
            ex = arg_exprs(args)
            c = f"{'a64_memrchr' if n == 'memrchr' else n}({', '.join(ex)})"
            gl = n.startswith("gl")
            if n in GUEST_HEAP:
                body = GUEST_HEAP[n]
            elif n in ("frexp", "frexpf"):
                body = f"{'retd' if n == 'frexp' else 'retf'}({n}({ex[0]},(int*)ARGP(0)));"
            elif n in ("modf", "modff"):
                body = f"{'retd' if n == 'modf' else 'retf'}({n}({ex[0]},({'double' if n == 'modf' else 'float'}*)ARGP(0)));"
            elif n in ("sincos", "sincosf"):
                t = "double" if n == "sincos" else "float"
                w = "WF64" if n == "sincos" else "WF32"
                fs, fc = ("sin", "cos") if n == "sincos" else ("sinf", "cosf")
                body = f"{t} x_={ex[0]}; {w}(ARGX(0),{fs}(x_)); {w}(ARGX(1),{fc}(x_));"
            elif n in ("strtod", "strtof", "wcstof", "wcstod", "strtol", "strtoul", "strtoll", "strtoull",
                       "wcstol", "wcstoul", "wcstoll", "wcstoull"):
                # the end pointer is written as a 64-bit guest pointer
                host_end = "wchar_t *" if n.startswith("wcs") else "char *"
                rest = ", (int)ARG(2)" if args.endswith("i") else ""
                call = f"{n}(({'const wchar_t' if n.startswith('wcs') else 'const char'}*)ARGP(0), &e_{rest})"
                store = "if(ARGX(1)) WRP(ARGX(1), H2G(e_));"
                if ret == "d": body = f"{host_end}e_; double r_={call}; {store} retd(r_);"
                elif ret == "f": body = f"{host_end}e_; float r_={call}; {store} retf(r_);"
                else: body = f"{host_end}e_; long long r_=(long long){call}; {store} RET64((uint64_t)r_);"
            elif n == "strtok_r":
                body = "char *sv_=(char*)P(RDP(ARGX(2))); char *r_=strtok_r(ARGX(0)?ARGP(0):NULL, ARGP(1), &sv_); WRP(ARGX(2), H2G(sv_)); RET64(r_?H2G(r_):0);"
            elif n == "strtok":
                body = "char *r_=strtok(ARGX(0)?ARGP(0):NULL, ARGP(1)); RET64(r_?H2G(r_):0);"
            elif gl and n not in GL_VALUE_RET and ret == "i":
                body = f"{c}; glchk(\"{n}\");"
            elif ret == "p":
                body = f"void *r_=(void*){c}; RET64(r_?H2G(r_):0);"
            elif ret == "i":
                body = f"RETS({c});"
            elif ret in ("z", "l"):
                body = f"RET64((uint64_t){c});"
            elif ret == "f":
                body = f"retf((float){c});"
            elif ret == "d":
                body = f"retd((double){c});"
            else:
                body = f"{c};"
            if gl:
                L.append(f"#ifndef ANDWASM_NO_GL\nvoid imp_{n}(void){{ {body} }}\n#endif")
            else:
                L.append(f"void imp_{n}(void){{ {body} }}")
    open(out, "w").write("\n".join(L) + "\n")
    print(f"{len(seen)} wrappers -> {out}")


if __name__ == "__main__":
    main(sys.argv[1])
