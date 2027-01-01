/*
 * ox.c -- native key holder. A --native artifact carries only a 16-byte salt
 * and the module name; the key is KDF(secret, salt) derived here from the
 * 32-byte secret compiled in (native/ox_secret.h, generated, never committed).
 * The key goes straight into the payload decoder; without this binary it
 * cannot be computed at all. Deliberately tiny: few exports, no Lua headers,
 * no allocator or I/O; loaded via LuaJIT FFI. With --native-loader it also
 * decodes the blob (ox_unpack). Build: make native (Linux/macOS),
 * cl /LD ox.c /Fe:ox.dll (MSVC), gcc -shared -O2 ox.c -o ox.dll (MinGW).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>

/* Secure zero: bytes are written through a volatile pointer so the
 * optimiser may not drop the stores the way it drops plain memset()
 * (CWE-14). Defined next to the secret machinery below; declared before
 * first use. */
static void ox_wipe(void *p, size_t n);

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
/* macOS: no /proc, no prctl, and the raw-syscall numbers are BSD ones behind
 * a class offset (the syscall instruction itself is not the Linux door on
 * arm64). So the primitives below are plain libc calls and the /proc readers
 * become dyld/sysctl/Mach-O walks. The import table says more on this
 * platform -- the price of the port; -fvisibility=hidden still exposes
 * nothing but the API. */
#include <unistd.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <mach/vm_prot.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <fcntl.h>
#include <AvailabilityMacros.h>
/* gethostuuid comes from <unistd.h> above: its signature gained a
 * const struct timespec* out-parameter in the macOS 14 SDK, so a local
 * redeclaration here conflicts with the system one on current toolchains
 * (and the call site picks its arity by __MAC_OS_X_VERSION_MAX_ALLOWED). */
#else
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/prctl.h>
#include <fcntl.h>
#endif

#include "ox_secret.h"

/* ------------------------------------------------------------------ secret --
 * The key is not in this binary as bytes. native/ox_secret.h carries three
 * arrays that only mean something together plus the two constants the loop
 * below uses; ox_secret_init() rebuilds the key once, wipes the shares and
 * keeps the result on a page that is locked and kept out of core dumps.
 *
 * This hides no algorithm -- the source is open, and a human reading
 * ox_secret_init() will rebuild the key in minutes. What it removes is the
 * ten-second break: `grep`/`strings` on a leaked .so used to hand over the 32
 * bytes that open *every* artifact ever built with them.
 */
static unsigned char g_secret[32];
static int g_secret_state = 0;      /* 0 = not built yet, 1 = live, -1 = wiped */
static void *g_secret_page = NULL;
static size_t g_secret_page_len = 0;

/* --native-literals: the module's own strings, out of .rodata.
 *
 * Every runtime literal below is written OX_LIT(buf, OX_S_<name>, "text"):
 * `buf` is a stack buffer belonging to the calling function, and the literal is
 * the plain build's copy of the text. A module compiled with the builder's
 * ox_literals.inc (tools/native.lua literals) decodes the text from a masked
 * table into that buffer instead -- so `strings` on the module shows neither the
 * error text nor the HKDF separators nor the registry paths, and there is no
 * writable global copy to breakpoint: the mask is derived from the module secret
 * at run time and each call site owns its bytes.
 *
 * Without the table the same call returns the literal it was handed: a plain
 * `make native` decodes nothing and reads exactly like the masked one, but it is
 * not the old binary -- Phase A also changed the export and import surfaces
 * around it. Same text, same answers, different file; tests/native.lua compares
 * ox_abi, ox_guard and ox_hwid across the two builds instead of a checksum. */
#if defined(__has_include)
#  if __has_include("ox_literals.inc")
#    include "ox_literals.inc"
#  endif
#endif

#  ifndef OX_LIT_MAX
#    define OX_LIT_MAX 64
#  endif
/* A site asks for a buffer and then asks for the string:
 *
 *     OX_LIT_BUF(tag_sep);
 *     ... OX_LIT(tag_sep, OX_S_LP2_WRAP_TAG, "LP2-WRAP-TAG-v1|") ...
 *
 * Both calls are the same in every build, and ox_lit() is a real function in
 * both -- one decodes into the caller's buffer, the other hands back the
 * literal it was given. That shape is deliberate: the earlier version defined
 * OX_LIT_BUF() to nothing when the header was absent and relied on the
 * compiler not to expand an unused macro argument. MSVC's traditional
 * preprocessor does expand it, so the plain build failed on the one platform
 * whose module cannot be built in this sandbox. A function call cannot be
 * mis-expanded, costs nothing after inlining, and keeps the rule the mechanism
 * exists for: the only plaintext copy is the caller's own stack frame. */
#  define OX_LIT_BUF(name) char name[OX_LIT_MAX + 1]
#  define OX_LIT(name, id, lit) ox_lit((uint32_t)(id), (name), sizeof(name), (lit))
static const char *ox_lit(uint32_t id, char *buf, size_t cap, const char *plain);

#if !(defined(OX_LITERALS_INC) && OX_LITERALS_INC)
/* Without the table the ids are never read -- they only have to exist, because
 * the site macro passes one in every build (a function call cannot be
 * selectively mis-expanded the way an unused macro argument can). One #define
 * per site, kept in step with the generator by the plain build itself: a site
 * whose id is missing here fails to compile on the next plain build, which is
 * every CI job. */
#  define OX_S_RB 0
#  define OX_S_URANDOM 0
#  define OX_S_REG_PATH 0
#  define OX_S_REG_MACHINEGUID 0
#  define OX_S_VOLUME_C 0
#  define OX_S_MACHINE_ID 0
#  define OX_S_DBUS_MACHINE_ID 0
#  define OX_S_SEG_TEXT 0
#  define OX_S_LINKEDIT 0
#  define OX_S_DOM_TEXT 0
#  define OX_S_DOM_DATA 0
#  define OX_S_DELETED 0
#  define OX_S_KERNEL32 0
#  define OX_S_BCRYPT_DLL 0
#  define OX_S_ADVAPI32_DLL 0
#  define OX_S_LEASE_MAGIC 0
#  define OX_S_LP2_WRAP_LABEL 0
#  define OX_S_LP2_WRAP_TAG 0
#  define OX_S_LP2_WRAP_STREAM 0
#  define OX_S_PAYLOAD_MAGIC 0
#  define OX_S_PKG_LABEL_PAY 0
#  define OX_S_PAY_REQ_LABEL 0
#  define OX_S_PKG_LABEL_PKG 0
#  define OX_S_PKG_TAG_LABEL 0
#  define OX_S_PKG_STREAM_LABEL 0
#  define OX_S_PKG_MAGIC 0
#endif

#if !defined(_WIN32)
/* --------------------------------------------------------- raw syscalls ---
 * The import table was the last part of this module that described it out
 * loud. `fopen fgets sscanf prctl mlock madvise gethostname strstr strtol
 * clock` is not a signature for a string, it is a signature for a *behaviour*:
 * "reads /proc, marks itself undumpable, locks a page, derives an id from the
 * host name". Anything written against those imports -- a YARA rule, an AV
 * heuristic, or a person deciding what to cut first -- starts from a list we no
 * longer want to publish.
 *
 * So every one of them goes through the syscall instruction instead: the .so
 * then imports what the compiler needs (memcpy/memmove/memset) and nothing that
 * says what it does. Costs one inline `syscall` per call (the libc wrappers were
 * exactly that) and needs the two arches this module actually ships on; anything
 * else keeps the libc wrapper, because a wrong syscall ABI is worse than a
 * readable name in a symbol table.
 */
#if !defined(__APPLE__)
#if defined(__x86_64__)
static long ox_sys6(long n, long a, long b, long c, long d, long e, long f)
{
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#elif defined(__aarch64__)
static long ox_sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
#else
extern long syscall(long, ...);
static long ox_sys6(long n, long a, long b, long c, long d, long e, long f)
{
    return syscall(n, a, b, c, d, e, f);
}
#endif

#define ox_sys(n, a, b, c, d, e, f) ox_sys6((long)(n), (long)(a), (long)(b), \
    (long)(c), (long)(d), (long)(e), (long)(f))
#endif  /* !__APPLE__: raw syscalls are the Linux path; macOS calls libc */

/* One file, read whole and NUL-terminated; 0 when it cannot be opened. */
/* --native-marks: the /proc paths are stored under the build mask like every
 * other marked string, so the file does not answer "this module reads the host's
 * maps and tracer state" to a plain `strings`. ox_mark() is defined with the rest
 * of the mark machinery further down; these are the three thin accessors the
 * code above needs before it. */
#if defined(_WIN32)
/* Resolved by hash from the module's own headers (Phase A, A3): the two names
 * that used to be direct imports -- BCryptGenRandom and RegGetValueA -- are the
 * only ones in the import table that said what this module does with the host.
 * Both live behind these two thin wrappers, so the resolve happens in one place
 * and a machine that cannot answer falls back to the behaviour it had before
 * (weaker hwid material, or no randomness). */
static int ox_win_random(unsigned char *buf, size_t n);
static LONG ox_win_reg_sz(const char *subkey, const char *value, char *out, DWORD *len);
#endif

static const char *ox_path_auxv(void);
static const char *ox_path_maps(void);
static const char *ox_path_status(void);

/* ox_fopen_rb(path): the mode itself comes from the literal table when the
 * build carries one, so the two characters are not a marker in .rodata. */
static FILE *ox_fopen_rb(const char *path)
{
    OX_LIT_BUF(mode);
    return fopen(path, OX_LIT(mode, OX_S_RB, "rb"));
}

static size_t ox_read_file(const char *path, char *buf, size_t cap)
{
#if defined(__APPLE__)
    FILE *file;
    size_t used = 0;
    if (!buf || cap < 2) return 0;
    file = ox_fopen_rb(path);
    if (!file) { buf[0] = 0; return 0; }
    while (used + 1 < cap) {
        size_t n = fread(buf + used, 1, cap - 1 - used, file);
        if (n == 0) break;
        used += n;
    }
    fclose(file);
    buf[used] = 0;
    return used;
#else
    long fd;
    size_t used = 0;
    if (!buf || cap < 2) return 0;
    fd = ox_sys(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) { buf[0] = 0; return 0; }
    while (used + 1 < cap) {
        long n = ox_sys(SYS_read, fd, buf + used, cap - 1 - used, 0, 0, 0);
        if (n <= 0) break;
        used += (size_t)n;
    }
    (void)ox_sys(SYS_close, fd, 0, 0, 0, 0, 0);
    buf[used] = 0;
    return used;
#endif
}

/* Next line of a text read above, in place. CRLF included, because the files we
 * read are kernel-owned but a hook is not. */
static char *ox_next_line(char **cursor)
{
    char *p = *cursor, *start;
    if (!p || !*p) return NULL;
    start = p;
    while (*p && *p != '\n') ++p;
    if (*p == '\n') { *p = 0; *cursor = p + 1; }
    else *cursor = p;
    if (p > start && p[-1] == '\r') p[-1] = 0;
    return start;
}

static int ox_hex64(const char **cursor, unsigned long *out)
{
    const char *p = *cursor;
    unsigned long v = 0;
    int digits = 0;
    for (;;) {
        int c = (unsigned char)*p, d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | (unsigned)d;
        ++p;
        ++digits;
    }
    if (!digits) return -1;
    *cursor = p;
    *out = v;
    return 0;
}

/* volatile on purpose: a plain scan is turned straight back into a call to
 * strlen by the loop-distribution pass, which is one import we are trying to be
 * rid of. Called a few times per run, so the cost does not matter. */
static size_t ox_len(const char *s)
{
    volatile const char *p = (volatile const char *)s;
    size_t n = 0;
    if (!p) return 0;
    while (p[n]) ++n;
    return n;
}

static const char *ox_find(const char *hay, const char *needle)
{
    const char *h, *n;
    if (!needle || !*needle) return hay;
    for (; hay && *hay; ++hay) {
        for (h = hay, n = needle; *n && *h == *n; ++h, ++n) { }
        if (!*n) return hay;
    }
    return NULL;
}

/* `/Proc/self/status` style "Key:	value" lookup, decimal. */
static long ox_status_number(const char *text, const char *key)
{
    const char *p = ox_find(text, key);
    long v = 0;
    if (!p) return -1;
    p += 0;
    while (*p && *p != ':' && *p != '\n') ++p;
    if (*p != ':') return -1;
    ++p;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p < '0' || *p > '9') return -1;
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); ++p; }
    return v;
}

static long ox_page_size(void)
{
#if defined(__APPLE__)
    /* No auxv to read on macOS; the page size is a sysconf, not a file. */
    long page = sysconf(_SC_PAGESIZE);
    return page > 0 ? page : 4096;
#elif defined(__LP64__) || defined(_LP64)
    unsigned char auxv[512];
    size_t n = ox_read_file(ox_path_auxv(), (char *)auxv, sizeof(auxv));
    size_t i;
    for (i = 0; i + 16 <= n; i += 16) {
        unsigned long type, value;
        memcpy(&type, auxv + i, sizeof(type));
        memcpy(&value, auxv + i + 8, sizeof(value));
        if (type == 0) break;            /* AT_NULL */
        if (type == 6) return (long)value;   /* AT_PAGESZ */
    }
#endif
    return 4096;
}

static uint32_t ox_now_seconds(void)
{
    struct timespec ts;
#if defined(__APPLE__)
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
#else
    if (ox_sys(SYS_clock_gettime, CLOCK_REALTIME, &ts, 0, 0, 0, 0) != 0) return 0;
#endif
    return (uint32_t)ts.tv_sec;
}

static uint32_t ox_cpu_seconds(void)
{
#if defined(__APPLE__)
    /* clock() is process CPU time, which is what the beat checks want;
     * CLOCK_PROCESS_CPUTIME_ID via clock_gettime also exists on modern
     * macOS, but clock() needs no feature test and no import beyond time. */
    return (uint32_t)(clock() / CLOCKS_PER_SEC) + 1u;
#else
    struct timespec ts;
    if (ox_sys(SYS_clock_gettime, CLOCK_PROCESS_CPUTIME_ID, &ts, 0, 0, 0, 0) != 0)
        return 0;
    return (uint32_t)ts.tv_sec + 1u;
#endif
}

static int ox_hostname(char *out, size_t cap)
{
    struct utsname u;
    size_t i = 0;
    if (!out || cap == 0) return -1;
#if defined(__APPLE__)
    if (uname(&u) != 0) { out[0] = 0; return -1; }
#else
    if (ox_sys(SYS_uname, &u, 0, 0, 0, 0, 0) != 0) { out[0] = 0; return -1; }
#endif
    while (i + 1 < cap && u.nodename[i]) { out[i] = u.nodename[i]; ++i; }
    out[i] = 0;
    return 0;
}

static int ox_mlock(const void *addr, size_t len)
{
#if defined(__APPLE__)
    return mlock(addr, len) == 0 ? 0 : -1;
#else
    return ox_sys(SYS_mlock, addr, len, 0, 0, 0, 0) == 0 ? 0 : -1;
#endif
}

static int ox_madvise_dontdump(void *addr, size_t len)
{
#if defined(MADV_DONTDUMP) && !defined(__APPLE__)  /* no MADV_DONTDUMP on macOS */
    return ox_sys(SYS_madvise, addr, len, MADV_DONTDUMP, 0, 0, 0) == 0 ? 0 : -1;
#else
    (void)addr; (void)len;
    return -1;
#endif
}

static int ox_drop_dumpable(void)
{
#if defined(__APPLE__)
    /* PR_SET_DUMPABLE has no macOS twin; PT_DENY_ATTACH is its door: after
     * the first clean guard a debugger can no longer attach at all (and a
     * crash report carries registers, not the heap). Stronger in one way,
     * weaker in another (no protection before the first guard) -- the same
     * shape as the Linux drop, which also lands at the first clean check. */
    return ptrace(PT_DENY_ATTACH, 0, (char *)0, 0) == 0 ? 0 : -1;
#else
    return ox_sys(SYS_prctl, PR_SET_DUMPABLE, 0, 0, 0, 0, 0) == 0 ? 0 : -1;
#endif
}
#endif  /* !_WIN32 */

#if defined(_WIN32)
/* ------------------------------------------------------- three shared helpers --
 * The rest of the file calls ox_len/ox_now_seconds/ox_cpu_seconds, which were
 * originally defined only in the !_WIN32 branch next to raw syscalls. On
 * Windows (MSVC/MinGW) linking failed with three unresolved symbols. These
 * are the same three functions via kernel32 with the same contract (Unix
 * seconds, cpu seconds always >= 1, libc-free ox_len).
 */
static size_t ox_len(const char *s)
{
    const char *p = s;
    if (!s) return 0;
    while (*p) ++p;
    return (size_t)(p - s);
}

static uint32_t ox_now_seconds(void)
{
    FILETIME ft;
    ULARGE_INTEGER v;
    GetSystemTimeAsFileTime(&ft);
    v.LowPart = ft.dwLowDateTime;
    v.HighPart = ft.dwHighDateTime;
    /* 100-ns ticks since 1601-01-01; Unix epoch is 116444736000000000 ticks in. */
    return (uint32_t)((v.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

static uint32_t ox_cpu_seconds(void)
{
    FILETIME created, exited, kernel, user;
    ULARGE_INTEGER k, u;

    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
        return 0;
    k.LowPart = kernel.dwLowDateTime;
    k.HighPart = kernel.dwHighDateTime;
    u.LowPart = user.dwLowDateTime;
    u.HighPart = user.dwHighDateTime;
    /* +1, matching the Unix branch: zero means "no time", not "fast". */
    return (uint32_t)((k.QuadPart + u.QuadPart) / 10000000ULL) + 1u;
}
#endif  /* _WIN32 */

static void secret_zero(void *p, size_t n)
{
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static void secret_lock_page(void)
{
#if defined(_WIN32)
    (void)VirtualLock(g_secret, sizeof(g_secret));
#else
    long page = ox_page_size();
    uintptr_t start, end;
    if (page <= 0) return;
    start = (uintptr_t)g_secret & ~(uintptr_t)(page - 1);
    end = ((uintptr_t)g_secret + sizeof(g_secret) + (uintptr_t)page - 1)
          & ~(uintptr_t)(page - 1);
    g_secret_page = (void *)start;
    g_secret_page_len = (size_t)(end - start);
    (void)ox_mlock(g_secret_page, g_secret_page_len);
    /* A core dump of a crashed run otherwise carries the key off the machine. */
    (void)ox_madvise_dontdump(g_secret_page, g_secret_page_len);
#endif
}

static void ox_secret_init(void)
{
    unsigned char tmp[32];
    unsigned i;
    for (i = 0; i < 32; ++i) {
        unsigned a = OX_S_A[i];
        unsigned b = OX_S_B[(i * OX_S_MUL + 7u) % 32u];
        unsigned c = OX_S_C[(i * 11u + 13u) % 32u];
        unsigned v = ((a ^ b) + c) & 0xffu;
        tmp[i] = (unsigned char)(((v << OX_S_ROT) | (v >> (8 - OX_S_ROT))) & 0xffu);
    }
    memcpy(g_secret, tmp, sizeof(tmp));
    secret_zero(tmp, sizeof(tmp));
    secret_zero(OX_S_A, sizeof(OX_S_A));
    secret_zero(OX_S_B, sizeof(OX_S_B));
    secret_zero(OX_S_C, sizeof(OX_S_C));
    secret_lock_page();
    g_secret_state = 1;
}

static const unsigned char *ox_secret(void)
{
    if (g_secret_state == 0) ox_secret_init();
    return g_secret;                /* zeros once wiped */
}

#if defined(OX_LITERALS_INC) && OX_LITERALS_INC
/* The literal table is masked with a keystream that starts from the module's
 * own secret: the bytes in .rodata mean nothing until ox_secret_init() has run,
 * so a copy of the file alone does not decode them. (A copy of the file plus a
 * debugger does -- see docs/native-module.md for what that does and does not
 * buy. This is a cost, not a boundary.)
 *
 * After a tamper verdict the secret is wiped on purpose, so these decodes
 * produce garbage like every other key in the module. That is the intended
 * failure mode, not a bug. */
static uint32_t ox_lit_step(uint32_t x)
{
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

static uint32_t ox_lit_seed(uint32_t id)
{
    const unsigned char *secret = ox_secret();
    uint32_t word = (uint32_t)secret[0] | ((uint32_t)secret[1] << 8) |
                    ((uint32_t)secret[2] << 16) | ((uint32_t)secret[3] << 24);
    uint32_t seed = word ^ (id * 0x9e3779b1u) ^ (uint32_t)OX_LIT_K;
    return seed ? seed : 0x1b873593u;
}

static const char *ox_lit(uint32_t id, char *buf, size_t cap, const char *plain)
{
    uint32_t x, off, i;
    unsigned len;
    (void)plain;
    if (!buf || cap == 0) return buf;
    if (id >= (uint32_t)OX_LIT_COUNT) { buf[0] = 0; return buf; }
    off = (uint32_t)((unsigned short)(ox_lit_off[id] ^
        (unsigned short)((id * 2654435761u) >> 8)));
    len = (unsigned)((unsigned char)(ox_lit_len[id] ^ (unsigned char)((id * 40503u) >> 3)));
    if ((size_t)len + 1 > cap) len = (unsigned)(cap - 1);
    x = ox_lit_seed(id);
    for (i = 0; i < len; ++i) {
        x = ox_lit_step(x);
        buf[i] = (char)(ox_lit_blob[off + i] ^ (unsigned char)(x & 0xffu));
    }
    buf[len] = 0;
    return buf;
}
#else
/* No table in this build: the literal the site passed is the answer, and the
 * buffer the site declared stays untouched (it is passed, so no compiler calls
 * it unused). Inlined to nothing at any optimisation level. */
static const char *ox_lit(uint32_t id, char *buf, size_t cap, const char *plain)
{
    (void)id; (void)buf; (void)cap;
    return plain;
}
#endif

/* Reader detected or hard tamper: the key is gone for good, so every later
 * ox_open()/ox_step() answers with the wrong bytes instead of a hint. */
static void ox_secret_wipe(void)
{
    secret_zero(g_secret, sizeof(g_secret));
    g_secret_state = -1;
}

/* ------------------------------------------------------- tamper evidence ---
 *
 * Every sensor with something to say folds its verdict into g_tamper, and
 * every key the module derives runs through that number (ox_key below).
 *
 * Why this and not a flag: a flag is one store, and one store is one patch --
 * `g_guard = 1` opened the payload, the interpreter blob and the string pool at
 * once. The sensors here are separate code paths, each with its own arithmetic,
 * so removing one leaves the material wrong in its own way. There is nothing to
 * compare, either: no branch that answers "caught", only key selection, and a
 * payload that decodes to garbage exactly like a corrupted release.
 *
 * The clean case is untouched: with no sensor complaining g_tamper stays 0 and
 * ox_key() returns the secret byte for byte, so every key the builder baked into
 * the artifact still opens it. The checks add no new way for a good machine to
 * fail, which is the one property that matters more than any of this.
 */
static uint32_t g_tamper = 0;

#define OX_T_PROLOGUE 0xc2b2ae35u   /* an export prologue is not what it was */
#define OX_T_TEXT     0x85ebca6bu   /* our own text differs from the baseline */
#define OX_T_DEBUGGER 0x7f4a7c15u   /* a tracer is attached */
#define OX_T_INJECTED 0x165667b1u   /* a library appeared that was not ours */
#define OX_T_READER   0x27d4eb2fu   /* the artifact caught its own code being read */

/* --native-mut: the sensor fold and the tamper mix below, drawn per build
 * (native/ox_mut.h). Without the header the stock multipliers apply and the
 * behaviour is identical; with it, two builds fold a verdict through different
 * arithmetic, so a reader who worked out the fold for one customer's module
 * starts again on the next. The clean case never reaches the arithmetic:
 * g_tamper == 0 returns the secret untouched either way. */
#if defined(__has_include)
#  if __has_include("ox_mut.h")
#    include "ox_mut.h"
#  endif
#endif

#ifndef OX_TAMPER_ADD_MUL
#define OX_TAMPER_ADD_MUL 3u
#endif
#ifndef OX_TAMPER_SUB_MUL
#define OX_TAMPER_SUB_MUL 5u
#endif
#ifndef OX_TAMPER_WORD_MUL
#define OX_TAMPER_WORD_MUL 2654435761u
#endif

static void ox_tamper_xor(uint32_t v) { g_tamper ^= v; }
static void ox_tamper_add(uint32_t v) { g_tamper = g_tamper * OX_TAMPER_ADD_MUL + v; }
static void ox_tamper_sub(uint32_t v) { g_tamper = g_tamper * OX_TAMPER_SUB_MUL - v; }

/* 0 while clean, and a number that changes every key when not. */
static uint32_t ox_tamper_word(void)
{
    return g_tamper ? g_tamper * OX_TAMPER_WORD_MUL : 0;
}

/*
 * The key material every consumer uses. Clean: the secret itself, so nothing
 * about a good run changes and no header or artifact has to know about this.
 * Otherwise: the secret with each of its 32 bytes moved by its own amount, so
 * the two halves of a patched module (one that still verifies, one that does
 * not) do not share a single key.
 */
static const unsigned char *ox_key(void)
{
    static unsigned char material[32];
    const unsigned char *secret = ox_secret();
    unsigned i;

    if (g_tamper == 0 || g_secret_state != 1) return secret;
    for (i = 0; i < 32; ++i) {
        uint32_t mix = g_tamper * (uint32_t)(2 * i + 1) * OX_TAMPER_WORD_MUL;
#ifdef OX_MUT_PRESENT
        /* Per-build finaliser over the tamper word: xor/shift/multiply mixing
         * with constants drawn for this module only. Only reached when a
         * sensor has spoken, so the shape costs nothing on a clean run, and
         * the result is wrong-key material either way -- the constants are
         * not a check anyone has to pass. */
        mix ^= mix >> 13;
        mix *= OX_MUT_C1;
        mix += (mix << 3) ^ (g_tamper * OX_MUT_C2);
        mix ^= mix >> 7;
        mix *= OX_MUT_C3;
#endif
        material[i] = (unsigned char)(secret[i] ^ (unsigned char)(mix >> 24));
    }
    return material;
}

/* --native-constants: stock ChaCha sigma / SHA-256 K+IV in the binary would
 * fingerprint every module this tool builds. The tables travel masked in the
 * secret header (keystream from the secret itself) and are unmasked once, on
 * first use, into a private buffer; the salt is per build, so masked words
 * differ every rebuild. Honest boundary: a stripped run still checksums like
 * a ChaCha20+SHA-256 pair -- this removes file identification, not analysis. */
#ifdef OX_CONSTS_MASKED

static uint32_t g_sigma[4], g_sha_k[64], g_sha_iv[8];
static int g_consts_state = 0;      /* 0 = not built yet, 1 = live */

static uint32_t ox_mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/* FNV-1a over the live secret: the tables cannot be unmasked from the file. */
static uint32_t ox_const_seed(const unsigned char *s, size_t n)
{
    uint32_t a = 2166136261u;
    size_t i;
    for (i = 0; i < n; ++i) {
        a ^= s[i];
        a *= 16777619u;
    }
    return ox_mix32(a ^ (uint32_t)n);
}

static void ox_const_step(uint32_t *state)
{
    uint32_t x = *state | 1u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
}

/* The masked word is XORed with the state as it stands and only then advanced:
 * tools/native.lua masks the same way, and one step of disagreement here is
 * enough to make every table wrong. */
static void ox_const_unmask(const uint32_t *masked, int n, uint32_t *out, uint32_t *state)
{
    int i;
    for (i = 0; i < n; ++i) {
        out[i] = masked[i] ^ *state;
        ox_const_step(state);
    }
}

static void ox_consts_init(void)
{
    uint32_t state;
    if (g_consts_state != 0) return;
    g_consts_state = 1;                  /* re-entry guard: ox_secret() may come back */
    state = ox_mix32(ox_const_seed(ox_key(), 32) ^ OX_CONSTS_SALT);
    ox_const_unmask(OX_SIGMA_MASKED, 4, g_sigma, &state);
    ox_const_unmask(OX_SHA_K_MASKED, 64, g_sha_k, &state);
    ox_const_unmask(OX_SHA_IV_MASKED, 8, g_sha_iv, &state);
    /* The unmasked sigma is the one value known in advance: if the derivation is
     * off by a step, every later key is wrong in a way nobody would notice until
     * nothing opens. Fail here instead, with the key gone for good. */
    if (g_sigma[0] != 0x61707865u || g_sigma[1] != 0x3320646eu ||
        g_sigma[2] != 0x79622d32u || g_sigma[3] != 0x6b206574u)
        ox_secret_wipe();
}

#define OX_CONSTS_READY() do { if (g_consts_state != 1) ox_consts_init(); } while (0)

#else   /* stock tables: the algorithm is in the file, as it always was */

static const uint32_t g_sigma[4] = { 0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u };
static const uint32_t g_sha_iv[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                                      0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                                      0x1f83d9abu, 0x5be0cd19u };
static const uint32_t g_sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

#define OX_CONSTS_READY() ((void)0)

#endif  /* OX_CONSTS_MASKED */

/* --native-runtime: the interpreter itself, baked into this binary instead of
 * travelling in the artifact. The builder writes ox_rt.inc (blob, frames,
 * digests, alphabet, salt) next to this file; the include is optional so a
 * plain module still builds and simply reports "no interpreter" at run time. */
#if defined(__has_include)
#  if __has_include("ox_rt.inc")
#    define OX_RT_INC 1
#    include "ox_rt.inc"
#  endif
#endif

/* --native-payload: the packed payload of one build, baked into this binary
 * instead of travelling in the .lua. The builder writes ox_payload.inc next to
 * this file. The bytes are the very ones the artifact used to inline, so the
 * decode path is unchanged (ox_unpack) -- what changes is that a leaked artifact
 * contains none of them. Optional, like the interpreter header. */
#if defined(__has_include)
#  if __has_include("ox_payload.inc")
#    define OX_PAYLOAD_INC 1
#    include "ox_payload.inc"
#  endif
#endif

/* --native-num: the numeric regions of one build (--native-num). The header is
 * the region table, masked with a keystream derived from the module secret, so
 * the numbers are not sitting in .rodata. Optional, like the other headers. */
#if defined(__has_include)
#  if __has_include("ox_num.inc")
#    define OX_NUM_INC 1
#    include "ox_num.inc"
#  endif
#endif

/* --native-names: the export table of one build. The header is a list of
 * #defines (ox_open -> lp<hex12>), so the names below never enter the module's
 * symbol table as themselves and two builds have nothing in common to match on.
 * ox_abi is left alone on purpose: it is the handshake behind the clean
 * "native module mismatch" message. Optional, like the other generated headers.
 *
 * A compile opts in with -DOX_HAS_NAMES, and the header has to be there: this is
 * the build --native-names asks for, and a missing file is an error instead of a
 * module that keeps every real name. A compile without the macro ignores the
 * header on purpose -- a stale ox_names.h must not rename the plain module every
 * artifact without --native-names expects. The old recipe had it backwards: it
 * deleted the header first, so the build that *wanted* the map compiled without
 * it and nothing failed. */
#if defined(OX_HAS_NAMES)
#  include "ox_names.h"
#endif

/* --native-marks: one byte that says how the marks below are stored. The builder
 * draws it per build (native/ox_marks.h), so two builds do not share even the
 * byte pattern of their .rodata. Without the header the default mask applies and
 * the module behaves identically -- only its .rodata is readable. */
#if defined(__has_include)
#  if __has_include("ox_marks.h")
#    include "ox_marks.h"
#  endif
#endif

/* --native-sealed: the digest of the executable segment, taken at build time
 * (see the seal check in the guard section). A module built without it guards
 * the segment from the first call instead of from the file. */
#if defined(__has_include)
#  if __has_include("ox_text.h")
#    include "ox_text.h"
#  endif
#endif

/* --native-cff: the state numbers the flattened key functions dispatch on (see
 * the hard section below). */
#if defined(__has_include)
#  if __has_include("ox_hard.h")
#    include "ox_hard.h"
#  endif
#endif

/* --native-junk: bytes and a seed that exist so that two builds of this module
 * are not the same file (see the junk section below). */
#if defined(__has_include)
#  if __has_include("ox_junk.h")
#    include "ox_junk.h"
#  endif
#endif

/* --native-vm: the oxvm programs and this build's opcode alphabet, written by
 * the builder into native/ox_vm.inc (see the interpreter in the guard section).
 * Presence is the switch, exactly like ox_literals.inc: with no header on disk a
 * plain `make native` compiles the C cores, with one it compiles the machine.
 * The builder passes -DOX_VM for every build it asked for, so a VM build whose
 * header went missing stops at the #error instead of quietly shipping the plain
 * module -- the same rule --native-names learned from (see OX_HAS_NAMES). */
#if defined(__has_include)
#  if __has_include("ox_vm.inc")
#    include "ox_vm.inc"
#  endif
#endif
#if defined(OX_VM) && !defined(OX_VM_INC)
#  error "OX_VM is set but native/ox_vm.inc is missing: rebuild with --native-vm, do not compile the plain module"
#endif

/* The builder writes ox_build.inc for artifacts that use --activate: it tells
 * this module to withhold every payload key until a lease has been accepted,
 * and pins the tag/fingerprint that lease has to name. Compiled in, so deleting
 * the Lua-side activation call does not help: ox_open() refuses on its own. */
#if defined(__has_include)
#  if __has_include("ox_build.inc")
#    include "ox_build.inc"
#  endif
#endif
#ifndef OX_REQUIRE_ACTIVATION
#define OX_REQUIRE_ACTIVATION 0
#endif
#ifndef OX_ACTIVATION_GRACE
#define OX_ACTIVATION_GRACE 0u
#endif
/* How many starts a cached lease may pay for without the server. 0 = no cap
 * (the pre-2026 behaviour): the cache then works until the lease and its grace
 * run out, as often as the user launches the artifact. */
#ifndef OX_OFFLINE_LIMIT
#define OX_OFFLINE_LIMIT 0u
#endif
#ifndef OX_BUILD_TAG
#define OX_BUILD_TAG {0, 0, 0, 0, 0, 0, 0, 0}
#endif
#ifndef OX_BUILD_FP
#define OX_BUILD_FP {0, 0, 0, 0, 0, 0, 0, 0}
#endif

/* Ed25519 public key of the lease issuer for this build; all zero means
 * "signatures are not required" and the HMAC alone decides.  The builder
 * writes it when --activate-sign-key is given. */
/* SHA-256 of this build's payload (LPACT2 binds the lease and the wrap to it).
 * The builder writes it; all zero means "no payload digest was compiled in". */
#ifndef OX_BUILD_DIGEST
#define OX_BUILD_DIGEST {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, \
                         0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
#endif
/* 1 = secure-online build (LPACT2): the LPACT1 entry points refuse, and the
 * payload mount needs a CK genuinely unwrapped from a signed lease v2. */
#ifndef OX_SECURE_ONLINE
#define OX_SECURE_ONLINE 0
#endif

#ifndef OX_BUILD_ED_PUB
#define OX_BUILD_ED_PUB {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, \
                         0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
#endif

#if defined(_WIN32)
#define OX_API __declspec(dllexport)
#else
#define OX_API __attribute__((visibility("default")))
#endif

/* Test-only entry points. One switch, `-DOX_TEST`, and it is OFF in every
 * shipped build: the Makefile's `native`/`native-named` targets do not define
 * it, neither do the two Windows scripts, and the builder refuses a
 * --native-cc command that does. tests/native.lua and tests/secure_online.lua
 * compile their own modules with it.
 *
 * The two older spellings (-DOX_TEST_SENSORS, -DOX_SELFTEST=1) are still
 * accepted: existing command lines and muscle memory keep working, and both
 * resolve to the same switch here rather than to two half-overlapping ones. */
#if defined(OX_TEST) || defined(OX_TEST_SENSORS) || (defined(OX_SELFTEST) && OX_SELFTEST)
#  define OX_TEST_BUILD 1
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define OX_ABI 0x00020017u
#define OX_MOD 2147483647u

/* Offline lease: a build can be told to stop working after a moment in time.
 *   make native EXPIRES=$(date -u -d 2027-01-01 +%s)
 * Zero means "no expiry". The value is compiled in, so patching it means
 * patching the binary, not the Lua text. */
#ifndef OX_BUILD_EXPIRES
#define OX_BUILD_EXPIRES 0u
#endif

/* ---------------------------------------------------------------- ChaCha20 */

static uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static uint32_t load32_le(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

/* --------------------------------------------------------------- hard ---
 *
 * --native-cff rewrites the two functions that hand out keys as state machines
 * whose state numbers come from the build header (native/ox_hard.h). The steps
 * are the same and in the same order; what changes is that the order lives in a
 * jump table of per-build numbers instead of in the top-to-bottom layout of the
 * function, and no signature for one build's code matches the next.
 *
 * The state lives in a `volatile` local on purpose: with an ordinary local gcc
 * proves the whole sequence at -O2 and compiles the machine back into the same
 * straight line (measured: +16 B of .text and no dispatcher at all), which is the
 * one failure mode control-flow flattening usually has.
 *
 * MBA (mixed boolean arithmetic) was tried in the same round and dropped, not for
 * taste: a + b as (a ^ b) + 2*(a & b) is exact, but in this module gcc folds the
 * expansion back -- 320 additions per ChaCha block bought +64 B of .text, and the
 * disassembly showed `and`/`lea` wherever it used to show `add`: nothing hidden
 * at a cost paid on every block (docs/audit.md, round 11).
 */

static void quarter(uint32_t *s, int a, int b, int c, int d)
{
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

/* One RFC 7539 block: 32-byte key, 12-byte nonce, 32-bit counter. */
static void chacha_block(const unsigned char key[32], const unsigned char nonce[12],
                         uint32_t counter, unsigned char out[64])
{
    uint32_t initial[16], state[16];
    int i, j;

    OX_CONSTS_READY();
    initial[0] = g_sigma[0]; initial[1] = g_sigma[1];
    initial[2] = g_sigma[2]; initial[3] = g_sigma[3];
    for (i = 0; i < 8; ++i) initial[4 + i] = load32_le(key + 4 * i);
    initial[12] = counter;
    for (i = 0; i < 3; ++i) initial[13 + i] = load32_le(nonce + 4 * i);
    memcpy(state, initial, sizeof(state));

    for (i = 0; i < 10; ++i) {
        quarter(state, 0, 4, 8, 12); quarter(state, 1, 5, 9, 13);
        quarter(state, 2, 6, 10, 14); quarter(state, 3, 7, 11, 15);
        quarter(state, 0, 5, 10, 15); quarter(state, 1, 6, 11, 12);
        quarter(state, 2, 7, 8, 13); quarter(state, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; ++i) {
        uint32_t word = state[i] + initial[i];
        for (j = 0; j < 4; ++j) out[4 * i + j] = (unsigned char)(word >> (8 * j));
    }
    /* Do not leave the block state on the stack longer than necessary. */
    ox_wipe(state, sizeof(state));
    ox_wipe(initial, sizeof(initial));
}

/* --------------------------------------------------------------- key ladder */

/*
 * KDF(secret, salt) -> k in [1, 2^31-2]
 *   words of `secret` are the ChaCha key, the first 12 bytes of `salt` the
 *   nonce and the last 4 bytes (little endian) the counter. The Lua toolchain
 *   implements the same function in tools/native.lua; tests compare both.
 */
#ifdef OX_CFF
/* Same five steps, as a state machine driven by numbers from the build header:
 * the order is in the jump table, not in the layout of the function. */
static uint32_t ox_kdf(const unsigned char salt[16])
{
    unsigned char block[64];
    uint32_t w1 = 0, w2 = 0, k = 0;
    volatile uint32_t state = OX_CFF_S1;

    while (state != OX_CFF_END) {
        switch (state) {
        case OX_CFF_S1:
            chacha_block(ox_key(), salt, load32_le(salt + 12), block);
            state = OX_CFF_S2;
            break;
        case OX_CFF_S2:
            w1 = load32_le(block); w2 = load32_le(block + 4);
            state = OX_CFF_S3;
            break;
        case OX_CFF_S3:
            k = w1 % OX_MOD;
            k = (uint32_t)(((uint64_t)k * 131u + (w2 % OX_MOD)) % OX_MOD);
            state = OX_CFF_S4;
            break;
        case OX_CFF_S4:
            ox_wipe(block, sizeof(block));
            if (k == 0) k = 1;
            state = OX_CFF_END;
            break;
        /* Unreachable, present so the table has a branch that looks like the
         * others: a reader cannot tell which case is the exit. */
        default:
            k = 1;
            state = OX_CFF_END;
            break;
        }
    }
    return k;
}
#else
static uint32_t ox_kdf(const unsigned char salt[16])
{
    unsigned char block[64];
    uint32_t w1, w2, k;

    chacha_block(ox_key(), salt, load32_le(salt + 12), block);
    w1 = load32_le(block);
    w2 = load32_le(block + 4);
    k = w1 % OX_MOD;
    k = (uint32_t)(((uint64_t)k * 131u + (w2 % OX_MOD)) % OX_MOD);
    ox_wipe(block, sizeof(block));
    if (k == 0) k = 1;
    return k;
}
#endif

/* -------------------------------------------------------------- SHA-256 */

typedef struct {
    uint32_t h[8];
    uint64_t length;
    unsigned char buffer[64];
    size_t used;
} sha256_ctx;

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(sha256_ctx *ctx, const unsigned char *block)
{
    uint32_t w[64], a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; ++i) {
        /* SHA-256 reads its message words big endian. */
        w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
    }
    for (i = 16; i < 64; ++i) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0; i < 64; ++i) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + g_sha_k[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
    ox_wipe(w, sizeof(w));
}

static void sha256_init(sha256_ctx *ctx)
{
    OX_CONSTS_READY();
    memcpy(ctx->h, g_sha_iv, sizeof(g_sha_iv));
    ctx->length = 0;
    ctx->used = 0;
}

static void sha256_update(sha256_ctx *ctx, const unsigned char *data, size_t n)
{
    size_t i;
    ctx->length += n;
    for (i = 0; i < n; ++i) {
        ctx->buffer[ctx->used++] = data[i];
        if (ctx->used == 64) {
            sha256_block(ctx, ctx->buffer);
            ctx->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, unsigned char out[32])
{
    uint64_t bits = ctx->length * 8;
    unsigned char pad[72];
    size_t pad_len = (ctx->used < 56) ? (56 - ctx->used) : (120 - ctx->used);
    int i;

    ox_wipe(pad, sizeof(pad));
    pad[0] = 0x80;
    for (i = 0; i < 8; ++i) pad[pad_len + i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(ctx, pad, pad_len + 8);
    for (i = 0; i < 8; ++i) {
        out[4 * i] = (unsigned char)(ctx->h[i] >> 24);
        out[4 * i + 1] = (unsigned char)(ctx->h[i] >> 16);
        out[4 * i + 2] = (unsigned char)(ctx->h[i] >> 8);
        out[4 * i + 3] = (unsigned char)(ctx->h[i]);
    }
    ox_wipe(ctx, sizeof(*ctx));
}

static void sha256(const unsigned char *data, size_t n, unsigned char out[32])
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, n);
    sha256_final(&ctx, out);
}

static void hmac_sha256(const unsigned char *key, size_t key_len,
                        const unsigned char *message, size_t message_len,
                        unsigned char out[32])
{
    unsigned char block[64], inner[32], outer[32];
    sha256_ctx ctx;
    size_t i;

    ox_wipe(block, sizeof(block));
    if (key_len > 64) sha256(key, key_len, block);
    else memcpy(block, key, key_len);

    for (i = 0; i < 64; ++i) block[i] ^= 0x36;
    sha256_init(&ctx);
    sha256_update(&ctx, block, 64);
    sha256_update(&ctx, message, message_len);
    sha256_final(&ctx, inner);

    for (i = 0; i < 64; ++i) block[i] ^= 0x36 ^ 0x5c;
    sha256_init(&ctx);
    sha256_update(&ctx, block, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, outer);

    memcpy(out, outer, 32);
    ox_wipe(block, sizeof(block));
    ox_wipe(inner, sizeof(inner));
}

typedef long long ox_ed_i64;
typedef ox_ed_i64 ox_ed_gf[16];

static const ox_ed_gf ox_ed_d = {30883, 4953, 19914, 30187, 55467, 16705, 2637, 112, 59544, 30585, 16505, 36039, 65139, 11119, 27886, 20995};
static const ox_ed_gf ox_ed_d2 = {61785, 9906, 39828, 60374, 45398, 33411, 5274, 224, 53552, 61171, 33010, 6542, 64743, 22239, 55772, 9222};
static const ox_ed_gf ox_ed_x = {54554, 36645, 11616, 51542, 42930, 38181, 51040, 26924, 56412, 64982, 57905, 49316, 21502, 52590, 14035, 8553};
static const ox_ed_gf ox_ed_y = {26200, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214, 26214};
static const ox_ed_gf ox_ed_sqrtm1 = {41136, 18958, 6951, 50414, 58488, 44335, 6150, 12099, 55207, 15867, 153, 11085, 57099, 20417, 9344, 11139};
static const unsigned char ox_ed_L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};

static void ox_ed_car25519(ox_ed_gf o)
{
    int i;
    long long c;
    for (i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void ox_ed_sel25519(ox_ed_gf p, ox_ed_gf q, int b)
{
    long long t, i, c = ~(b - 1);
    for (i = 0; i < 16; ++i) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void ox_ed_pack25519(unsigned char *o, const ox_ed_gf n)
{
    int i, j, b;
    ox_ed_gf m, t;
    for (i = 0; i < 16; ++i) t[i] = n[i];
    ox_ed_car25519(t);
    ox_ed_car25519(t);
    ox_ed_car25519(t);
    for (j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        ox_ed_sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; ++i) {
        o[2 * i] = (unsigned char)(t[i] & 0xff);
        o[2 * i + 1] = (unsigned char)(t[i] >> 8);
    }
}

static int ox_ed_neq25519(const ox_ed_gf a, const ox_ed_gf b)
{
    unsigned char c[32], d[32];
    int i;
    ox_ed_pack25519(c, a);
    ox_ed_pack25519(d, b);
    for (i = 0; i < 32; ++i) c[i] ^= d[i];
    { unsigned char v = 0; for (i = 0; i < 32; ++i) v = (unsigned char)(v | c[i]); return v; }
}

static void ox_ed_par25519(ox_ed_gf a, int *r)
{
    unsigned char d[32];
    ox_ed_pack25519(d, a);
    *r = d[0] & 1;
}

static void ox_ed_unpack25519(ox_ed_gf o, const unsigned char *n)
{
    int i;
    for (i = 0; i < 16; ++i) o[i] = n[2 * i] + ((long long)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void ox_ed_A(ox_ed_gf o, const ox_ed_gf a, const ox_ed_gf b) { int i; for (i = 0; i < 16; ++i) o[i] = a[i] + b[i]; }
static void ox_ed_Z(ox_ed_gf o, const ox_ed_gf a, const ox_ed_gf b) { int i; for (i = 0; i < 16; ++i) o[i] = a[i] - b[i]; }

static void ox_ed_M(ox_ed_gf o, const ox_ed_gf a, const ox_ed_gf b)
{
    long long t[31];
    int i, j;
    for (i = 0; i < 31; ++i) t[i] = 0;
    for (i = 0; i < 16; ++i) for (j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; ++i) o[i] = t[i];
    ox_ed_car25519(o);
    ox_ed_car25519(o);
}

static void ox_ed_S(ox_ed_gf o, const ox_ed_gf a) { ox_ed_M(o, a, a); }
static void ox_ed_inv25519(ox_ed_gf o, const ox_ed_gf i)
{
    ox_ed_gf c;
    int a;
    for (a = 0; a < 16; ++a) c[a] = i[a];
    for (a = 253; a >= 0; --a) {
        ox_ed_S(c, c);
        if (a != 2 && a != 4) ox_ed_M(c, c, i);
    }
    for (a = 0; a < 16; ++a) o[a] = c[a];
}

static void ox_ed_pow2523(ox_ed_gf o, const ox_ed_gf i)
{
    ox_ed_gf c;
    int a;
    for (a = 0; a < 16; ++a) c[a] = i[a];
    for (a = 250; a >= 0; --a) {
        ox_ed_S(c, c);
        if (a != 1) ox_ed_M(c, c, i);
    }
    for (a = 0; a < 16; ++a) o[a] = c[a];
}

static const ox_ed_gf ox_ed_zero;

static void ox_ed_add(ox_ed_gf p[4], ox_ed_gf q[4])
{
    ox_ed_gf a, b, c, d, t, e, f, g, h;
    ox_ed_Z(a, p[1], p[0]); ox_ed_Z(t, q[1], q[0]); ox_ed_M(a, a, t);
    ox_ed_A(b, p[0], p[1]); ox_ed_A(t, q[0], q[1]); ox_ed_M(b, b, t);
    ox_ed_M(c, p[3], q[3]); ox_ed_M(c, c, ox_ed_d2);
    ox_ed_M(d, p[2], q[2]); ox_ed_A(d, d, d);
    ox_ed_Z(e, b, a); ox_ed_Z(f, d, c); ox_ed_A(g, d, c); ox_ed_A(h, b, a);
    ox_ed_M(p[0], e, f); ox_ed_M(p[1], h, g); ox_ed_M(p[2], g, f); ox_ed_M(p[3], e, h);
}

static void ox_ed_cswap(ox_ed_gf p[4], ox_ed_gf q[4], unsigned char b)
{
    int i;
    for (i = 0; i < 4; ++i) ox_ed_sel25519(p[i], q[i], b);
}

static void ox_ed_pack(unsigned char *r, ox_ed_gf p[4])
{
    ox_ed_gf tx, ty, zi;
    ox_ed_inv25519(zi, p[2]);
    ox_ed_M(tx, p[0], zi);
    ox_ed_M(ty, p[1], zi);
    ox_ed_pack25519(r, ty);
    { unsigned char v[32]; ox_ed_pack25519(v, tx); r[31] ^= v[0] << 7; }
}

static void ox_ed_scalarmult(ox_ed_gf p[4], ox_ed_gf q[4], const unsigned char *s)
{
    int i;
    /* Identity in extended coordinates is (0, 1, 1, 0): every limb has to be
     * written, not just the first four, or the rest is stack garbage. */
    for (i = 0; i < 16; ++i) {
        p[0][i] = 0;
        p[1][i] = (i == 0) ? 1 : 0;
        p[2][i] = (i == 0) ? 1 : 0;
        p[3][i] = 0;
    }
    for (i = 255; i >= 0; --i) {
        unsigned char b = (unsigned char)((s[i / 8] >> (i & 7)) & 1);
        ox_ed_cswap(p, q, b);
        ox_ed_add(q, p);
        ox_ed_add(p, p);
        ox_ed_cswap(p, q, b);
    }
}

static void ox_ed_scalarbase(ox_ed_gf p[4], const unsigned char *s)
{
    ox_ed_gf q[4];
    int i;
    for (i = 0; i < 4; ++i) { q[0][i] = 0; q[1][i] = 0; q[2][i] = 0; q[3][i] = 0; }
    for (i = 0; i < 16; ++i) { q[0][i] = ox_ed_x[i]; q[1][i] = ox_ed_y[i]; q[2][i] = (i == 0 ? 1 : 0); }
    /* Extended coordinates: T = X*Y*d, not zero. */
    { ox_ed_gf t; ox_ed_M(q[3], q[0], q[1]); ox_ed_M(t, q[3], ox_ed_d); for (i = 0; i < 16; ++i) q[3][i] = t[i]; }
    ox_ed_scalarmult(p, q, s);
}

static int ox_ed_parity(ox_ed_gf a) { int r; ox_ed_par25519(a, &r); return r; }

/* Point decompression: returns 0 on success, -1 when no square root exists.
 * Same arithmetic as ox_ed_unpackneg() but keeps the sign the encoding carries. */
static int ox_ed_unpack(ox_ed_gf r[4], const unsigned char p[32])
{
    ox_ed_gf t, chk, num, den, den2, den4, den6;
    int k;
    for (k = 0; k < 16; ++k) r[2][k] = (k == 0) ? 1 : 0;
    ox_ed_unpack25519(r[1], p);
    ox_ed_S(num, r[1]);
    ox_ed_M(den, num, ox_ed_d);
    ox_ed_Z(num, num, r[2]);
    ox_ed_A(den, r[2], den);
    ox_ed_S(den2, den);
    ox_ed_S(den4, den2);
    ox_ed_M(den6, den4, den2);
    ox_ed_M(t, den6, num);
    ox_ed_M(t, t, den);
    ox_ed_pow2523(t, t);
    ox_ed_M(t, t, num);
    ox_ed_M(t, t, den);
    ox_ed_M(t, t, den);
    ox_ed_M(r[0], t, den);
    ox_ed_S(chk, r[0]);
    ox_ed_M(chk, chk, den);
    if (ox_ed_neq25519(chk, num)) ox_ed_M(r[0], r[0], ox_ed_sqrtm1);
    ox_ed_S(chk, r[0]);
    ox_ed_M(chk, chk, den);
    if (ox_ed_neq25519(chk, num)) return -1;
    if (ox_ed_parity(r[0]) != (p[31] >> 7)) ox_ed_Z(r[0], ox_ed_zero, r[0]);
    ox_ed_M(r[3], r[0], r[1]);
    return 0;
}

/* SHA-512: the prehash of the lease body and the two hashes of the verify
 * equation.  Written here rather than linked: the module has no dependencies,
 * and the artifact carries what it checks. */
typedef struct { unsigned long long h[8]; unsigned long long length; unsigned char buffer[128]; size_t used; } ox_sha512_ctx;
#define OX_ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static const unsigned long long ox_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void ox_sha512_block(ox_sha512_ctx *ctx, const unsigned char *block)
{
    unsigned long long w[80], a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; ++i) {
        w[i] = 0;
        { int j; for (j = 0; j < 8; ++j) w[i] = (w[i] << 8) | block[8 * i + j]; }
    }
    for (i = 16; i < 80; ++i) {
        unsigned long long s0 = OX_ROR64(w[i - 15], 1) ^ OX_ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        unsigned long long s1 = OX_ROR64(w[i - 2], 19) ^ OX_ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0; i < 80; ++i) {
        unsigned long long S1 = OX_ROR64(e, 14) ^ OX_ROR64(e, 18) ^ OX_ROR64(e, 41);
        unsigned long long ch = (e & f) ^ (~e & g);
        unsigned long long t1 = h + S1 + ch + ox_sha512_k[i] + w[i];
        unsigned long long S0 = OX_ROR64(a, 28) ^ OX_ROR64(a, 34) ^ OX_ROR64(a, 39);
        unsigned long long maj = (a & b) ^ (a & c) ^ (b & c);
        unsigned long long t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void ox_sha512_init(ox_sha512_ctx *ctx)
{
    static const unsigned long long iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    int i;
    for (i = 0; i < 8; ++i) ctx->h[i] = iv[i];
    ctx->length = 0;
    ctx->used = 0;
}

static void ox_sha512_update(ox_sha512_ctx *ctx, const unsigned char *data, size_t n)
{
    size_t i;
    ctx->length += n;
    for (i = 0; i < n; ++i) {
        ctx->buffer[ctx->used++] = data[i];
        if (ctx->used == 128) { ox_sha512_block(ctx, ctx->buffer); ctx->used = 0; }
    }
}

static void ox_sha512_final(ox_sha512_ctx *ctx, unsigned char out[64])
{
    /* `length` counts the padding ox_sha512_update() would add: the bit count
     * must not include it, so capture it first (it is already before padding
     * because update() has not been called with the padding yet). */
    unsigned long long bits = ctx->length * 8;
    int i;
    /* Padding fills the block: 0x80, zeros, then the bit count big endian in
     * the last 8 bytes. The length was captured above, before padding is
     * added, or the encoded count would include the padding itself. */
    ctx->buffer[ctx->used++] = 0x80;
    if (ctx->used > 120) {
        while (ctx->used < 128) ctx->buffer[ctx->used++] = 0;
        ox_sha512_block(ctx, ctx->buffer);
        ctx->used = 0;
    }
    while (ctx->used < 120) ctx->buffer[ctx->used++] = 0;
    for (i = 0; i < 8; ++i) ctx->buffer[120 + i] = (unsigned char)(bits >> (56 - 8 * i));
    ox_sha512_block(ctx, ctx->buffer);
    for (i = 0; i < 8; ++i) {
        int j;
        for (j = 0; j < 8; ++j) out[8 * i + j] = (unsigned char)(ctx->h[i] >> (56 - 8 * j));
    }
}

static void ox_sha512(const unsigned char *data, size_t n, unsigned char out[64])
{
    ox_sha512_ctx ctx;
    ox_sha512_init(&ctx);
    ox_sha512_update(&ctx, data, n);
    ox_sha512_final(&ctx, out);
}

/* ------------------------------------------------ randomness, X25519, HKDF --
 * The secure-online handshake needs three things the module did not have: OS
 * randomness for ephemeral keys and nonces, X25519 (RFC 7748) for the key
 * agreement, and HKDF (RFC 5869) over the HMAC-SHA256 above. X25519 reuses the
 * GF(2^255-19) helpers of the Ed25519 code (the same TweetNaCl field), so the
 * module gains no new arithmetic to audit. */

/* Fill buf from the OS. Fails closed: a failed read is an error, never a
 * short or zero-filled key. */
static int ox_os_random(unsigned char *buf, size_t n)
{
#if defined(_WIN32)
    /* BCryptGenRandom is resolved by hash from bcrypt.dll (Phase A, A3): the
     * import table no longer names an RNG. Falls through to advapi32's
     * SystemFunction036 -- the same bytes behind a name the loader shows
     * generically -- and only then to -1. Not exercised by the Linux runner;
     * the Windows CI job is the compile check. */
    return ox_win_random(buf, n);
#else
    size_t got = 0;
    int fd;
    OX_LIT_BUF(urandom);
    fd = open(OX_LIT(urandom, OX_S_URANDOM, "/dev/urandom"), O_RDONLY);
    if (fd < 0) return -1;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) { close(fd); return -1; }
        got += (size_t)r;
    }
    close(fd);
    return 0;
#endif
}

/* RFC 7748 scalar multiplication, the TweetNaCl ladder over ox_ed_gf. The
 * caller rejects an all-zero output; this function only computes it. */
static void ox_x25519_ladder(unsigned char q[32], const unsigned char n_in[32],
                             const unsigned char p[32])
{
    unsigned char z[32];
    ox_ed_gf x, a, b, c, d, e, f, k121665;
    int i;

    memcpy(z, n_in, 32);
    z[31] = (unsigned char)((z[31] & 127) | 64);
    z[0] &= 248;

    ox_ed_unpack25519(x, p);
    for (i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 0; i < 16; ++i) k121665[i] = 0;
    k121665[0] = 0xDB41;
    k121665[1] = 1;

    for (i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        ox_ed_sel25519(a, b, r);
        ox_ed_sel25519(c, d, r);
        ox_ed_A(e, a, c);
        ox_ed_Z(a, a, c);
        ox_ed_A(c, b, d);
        ox_ed_Z(b, b, d);
        ox_ed_S(d, e);
        ox_ed_S(f, a);
        ox_ed_M(a, c, a);
        ox_ed_M(c, b, e);
        ox_ed_A(e, a, c);
        ox_ed_Z(a, a, c);
        ox_ed_S(b, a);
        ox_ed_Z(c, d, f);
        ox_ed_M(a, c, k121665);
        ox_ed_A(a, a, d);
        ox_ed_M(c, c, a);
        ox_ed_M(a, d, f);
        ox_ed_M(d, b, x);
        ox_ed_S(b, e);
        ox_ed_sel25519(a, b, r);
        ox_ed_sel25519(c, d, r);
    }
    ox_ed_inv25519(c, c);
    ox_ed_M(a, a, c);
    ox_ed_pack25519(q, a);

    ox_wipe(z, sizeof(z));
    ox_wipe(x, sizeof(x));
    ox_wipe(a, sizeof(a));
    ox_wipe(b, sizeof(b));
    ox_wipe(c, sizeof(c));
    ox_wipe(d, sizeof(d));
    ox_wipe(e, sizeof(e));
    ox_wipe(f, sizeof(f));
}

static int ox_all_zero(const unsigned char *p, size_t n)
{
    unsigned char acc = 0;
    size_t i;
    for (i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

/* X25519 with the two checks the handshake needs: a zero peer key and a zero
 * shared secret (the small-order points) are refused, not computed on.
 * Returns 0, or -1 for either refusal. */
static int ox_x25519(unsigned char shared[32], const unsigned char priv[32],
                     const unsigned char peer[32])
{
    if (ox_all_zero(peer, 32)) return -1;
    if (ox_all_zero(priv, 32)) return -1;
    ox_x25519_ladder(shared, priv, peer);
    if (ox_all_zero(shared, 32)) {
        ox_wipe(shared, 32);
        return -1;
    }
    return 0;
}

/* Ephemeral client keypair: priv from the OS RNG, pub = priv * 9. */
static int ox_x25519_keypair(unsigned char priv[32], unsigned char pub[32])
{
    static const unsigned char base[32] = {9};
    if (ox_os_random(priv, 32) != 0) return -1;
    ox_x25519_ladder(pub, priv, base);
    if (ox_all_zero(pub, 32)) {
        ox_wipe(priv, 32);
        return -1;
    }
    return 0;
}

/* RFC 5869 HKDF-SHA256. info is bounded so the expand step fits a stack
 * buffer; every caller passes a fixed-length label, well under the bound. */
#define OX_HKDF_INFO_MAX 512u
static int ox_hkdf_sha256(const unsigned char *salt, size_t salt_len,
                          const unsigned char *ikm, size_t ikm_len,
                          const unsigned char *info, size_t info_len,
                          unsigned char *out, size_t out_len)
{
    unsigned char zero_salt[32], prk[32], t[32], buf[32 + OX_HKDF_INFO_MAX + 1];
    size_t done = 0, tlen = 0;
    unsigned char counter = 1;

    if (out_len == 0 || out_len > 255u * 32u) return -1;
    if (info_len > OX_HKDF_INFO_MAX) return -1;
    if (!ikm && ikm_len != 0) return -1;
    if (!salt || salt_len == 0) {
        ox_wipe(zero_salt, sizeof(zero_salt));
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    while (done < out_len) {
        size_t n = 0, take;
        if (tlen) { memcpy(buf, t, tlen); n = tlen; }
        if (info_len) { memcpy(buf + n, info, info_len); n += info_len; }
        buf[n++] = counter;
        hmac_sha256(prk, 32, buf, n, t);
        tlen = 32;
        take = out_len - done < 32 ? out_len - done : 32;
        memcpy(out + done, t, take);
        done += take;
        counter++;
    }
    ox_wipe(prk, sizeof(prk));
    ox_wipe(t, sizeof(t));
    ox_wipe(buf, sizeof(buf));
    return 0;
}

/* Constant-time-friendly zeroing that the optimiser may not drop. */
static void ox_wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

#if defined(OX_TEST_BUILD)
/* Test-only entry points, compiled only into the vector build in
 * tests/secure_online.lua (-DOX_TEST). A shipped module has none of them. */
OX_API int ox_selftest_x25519(unsigned char out[32], const unsigned char k[32],
                              const unsigned char u[32])
{
    return ox_x25519(out, k, u);
}
OX_API int ox_selftest_x25519_keypair(unsigned char priv[32], unsigned char pub[32])
{
    return ox_x25519_keypair(priv, pub);
}
OX_API int ox_selftest_hkdf(const unsigned char *salt, size_t salt_len,
                            const unsigned char *ikm, size_t ikm_len,
                            const unsigned char *info, size_t info_len,
                            unsigned char *out, size_t out_len)
{
    return ox_hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, out, out_len);
}
OX_API int ox_selftest_hmac(const unsigned char *key, size_t key_len,
                            const unsigned char *msg, size_t msg_len,
                            unsigned char out[32])
{
    hmac_sha256(key, key_len, msg, msg_len, out);
    return 0;
}
OX_API int ox_selftest_random(unsigned char *out, size_t n)
{
    return ox_os_random(out, n);
}
#endif

/* --------------------------------------------------------------- verify -- */
/* Ed25519ph (RFC 8032 5.1): the message is SHA-512(message) before signing, so
 * a lease body is hashed once and the 64-byte digest is what gets signed. The
 * scheme is deliberately not plain Ed25519: with the prehash in place the
 * signature cannot be presented as a signature over some other message. */

/* x is a 64-byte little-endian integer; the result goes to r (32 bytes). */
/* r = x mod L. x holds 64 byte values as long long limbs: the intermediate
 * expressions go negative, so the limbs cannot be unsigned char (that truncates every
 * borrow and yields a wrong residue). */
/* RFC 8032 5.1 domain separation for Ed25519ph: "SigEd25519 no Ed25519
 * collisions", then the flags byte 1 (prehashed) and the context length 0. */
static const unsigned char ox_ed_dom2[34] = {
    0x53, 0x69, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x6e,
    0x6f, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x63, 0x6f,
    0x6c, 0x6c, 0x69, 0x73, 0x69, 0x6f, 0x6e, 0x73, 0x01, 0x00
};

static void ox_ed_modL(unsigned char *r, long long x[64])
{
    long long carry, i, j;
    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * ox_ed_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * ox_ed_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; ++j) x[j] -= carry * ox_ed_L[j];
    for (i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (unsigned char)(x[i] & 255);
    }
}

static void ox_ed_reduce(unsigned char *r)
{
    long long x[64], i;
    for (i = 0; i < 64; ++i) x[i] = (long long)r[i];
    for (i = 0; i < 64; ++i) r[i] = 0;
    ox_ed_modL(r, x);
}

/* Hook: add the base point to itself with the real ox_ed_add, return packed. */

/* RFC 8032 5.1 Ed25519ph verification: check S < L, then [S]B == R + [h]A
 * with h = SHA-512(dom2 || R || A || SHA-512(M)).  The point A is unpacked as
 * given (not negated): negation is an implementation trick for the sum form
 * that is harder to audit than packing both sides and comparing bytes. */
static int ox_ed_verify_ph_core(const unsigned char sig64[64], const unsigned char *msg, size_t msglen, const unsigned char pk32[32])
{
    unsigned char prehash[64], h[64], t[32], lhs[32], rhs[32];
    ox_sha512_ctx ctx;
    ox_ed_gf A[4], R[4], hA[4];
    int i;

    /* S must be canonical: S < L, i.e. reducing it changes nothing. */
    {
        long long x[64];
        for (i = 0; i < 64; ++i) x[i] = 0;
        for (i = 0; i < 32; ++i) x[i] = (long long)sig64[32 + i];
        ox_ed_modL(t, x);
    }
    for (i = 0; i < 32; ++i) if (t[i] != sig64[32 + i]) return -1;

    ox_sha512(msg, msglen, prehash);

    ox_sha512_init(&ctx);
    ox_sha512_update(&ctx, ox_ed_dom2, sizeof(ox_ed_dom2));
    ox_sha512_update(&ctx, sig64, 32);
    ox_sha512_update(&ctx, pk32, 32);
    ox_sha512_update(&ctx, prehash, 64);
    ox_sha512_final(&ctx, h);
    ox_ed_reduce(h);

    if (ox_ed_unpack(R, sig64) != 0) return -1;
    if (ox_ed_unpack(A, pk32) != 0) return -1;
    {
        ox_ed_gf SB[4];
        ox_ed_scalarbase(SB, sig64 + 32);   /* point, not the packed form */
        ox_ed_pack(lhs, SB);
    }
    ox_ed_scalarmult(hA, A, h);
    ox_ed_add(hA, R);              /* hA := [h]A + R */
    ox_ed_pack(rhs, hA);
    for (i = 0; i < 32; ++i) if (lhs[i] != rhs[i]) return -1;
    return 0;
}

/* Public face of the check: 0 when the signature verifies over the message,
 * negative otherwise.  No secret is involved, so nothing here needs to be
 * constant time beyond the comparison itself. */
static int ox_ed25519_verify_ph(const unsigned char *sig64, const unsigned char *msg,
                                unsigned long long msglen, const unsigned char *pk32)
{
    return ox_ed_verify_ph_core(sig64, msg, (size_t)msglen, pk32);
}


/* ------------------------------------------------------------ marks ---
 *
 * The strings that name this module and its protocol -- the signing labels, the
 * token magic, the anti-debug list -- used to sit in .rodata as text:
 * `strings libox.so` printed "lua-protect", "LP1-activate" and "frida" without
 * any disassembly. They are stored here XORed with OX_MARK_X, a byte the builder
 * draws per build (native/ox_marks.h, --native-marks), and decoded once into a
 * private buffer by ox_marks_init(). Comparisons read the decoded copy, so the
 * behaviour is identical; the file says nothing. The mask is not a secret: one
 * byte is brute-forced in 256 tries. What it buys is that the list is not sitting
 * in the file as a list -- `strings` and `grep` find nothing, and the byte
 * patterns differ between builds.
 */
#ifndef OX_MARK_X
#  define OX_MARK_X 0xA7
#endif
#define OX_MK(c) ((unsigned char)((unsigned char)(c) ^ (unsigned char)OX_MARK_X))

enum {
    OX_M_LICENSE,
    OX_M_ACTIVATE,
    OX_M_PROJECT,
    OX_M_OXTK,
    OX_M_OXSTEP,
    OX_M_TRACER,
    OX_M_NEEDLE_0,
    OX_M_NEEDLE_1,
    OX_M_NEEDLE_2,
    OX_M_NEEDLE_3,
    OX_M_NEEDLE_4,
    OX_M_NEEDLE_5,
    OX_M_NEEDLE_6,
    OX_M_NEEDLE_7,
    OX_M_NEEDLE_8,
    OX_M_NEEDLE_9,
    OX_M_NEEDLE_10,
    OX_M_PROC_AUXV,
    OX_M_PROC_MAPS,
    OX_M_PROC_STATUS,
    OX_M_COUNT,
    /* One entry per marked string, sum(g_mark_len): 138 before the three
       /proc/self paths below moved in, and those are 15 + 15 + 17 bytes. */
    OX_M_ENCODED = 185,
    OX_M_POOL = 185 + OX_M_COUNT
};

static const unsigned char g_mark_enc[OX_M_ENCODED] = {
    OX_MK('L'), OX_MK('P'), OX_MK('1'), OX_MK('-'), OX_MK('l'), OX_MK('i'), OX_MK('c'), OX_MK('e'), OX_MK('n'), OX_MK('s'), OX_MK('e'),
    OX_MK('L'), OX_MK('P'), OX_MK('1'), OX_MK('-'), OX_MK('a'), OX_MK('c'), OX_MK('t'), OX_MK('i'), OX_MK('v'), OX_MK('a'), OX_MK('t'), OX_MK('e'),
    OX_MK('l'), OX_MK('u'), OX_MK('a'), OX_MK('-'), OX_MK('p'), OX_MK('r'), OX_MK('o'), OX_MK('t'), OX_MK('e'), OX_MK('c'), OX_MK('t'),
    OX_MK('O'), OX_MK('X'), OX_MK('T'), OX_MK('K'),
    OX_MK('O'), OX_MK('X'), OX_MK('S'), OX_MK('T'), OX_MK('E'), OX_MK('P'),
    OX_MK('T'), OX_MK('r'), OX_MK('a'), OX_MK('c'), OX_MK('e'), OX_MK('r'), OX_MK('P'), OX_MK('i'), OX_MK('d'), OX_MK(':'),
    OX_MK('f'), OX_MK('r'), OX_MK('i'), OX_MK('d'), OX_MK('a'),
    OX_MK('g'), OX_MK('u'), OX_MK('m'), OX_MK('-'), OX_MK('j'), OX_MK('s'),
    OX_MK('g'), OX_MK('a'), OX_MK('d'), OX_MK('g'), OX_MK('e'), OX_MK('t'),
    OX_MK('g'), OX_MK('d'), OX_MK('b'), OX_MK('s'), OX_MK('e'), OX_MK('r'), OX_MK('v'), OX_MK('e'), OX_MK('r'),
    OX_MK('l'), OX_MK('i'), OX_MK('b'), OX_MK('S'), OX_MK('e'), OX_MK('g'), OX_MK('F'), OX_MK('a'), OX_MK('u'), OX_MK('l'), OX_MK('t'),
    OX_MK('l'), OX_MK('i'), OX_MK('b'), OX_MK('d'), OX_MK('y'), OX_MK('n'), OX_MK('a'), OX_MK('m'), OX_MK('o'), OX_MK('r'), OX_MK('i'), OX_MK('o'),
    OX_MK('d'), OX_MK('y'), OX_MK('n'), OX_MK('a'), OX_MK('m'), OX_MK('o'), OX_MK('r'), OX_MK('i'), OX_MK('o'),
    OX_MK('l'), OX_MK('i'), OX_MK('b'), OX_MK('p'), OX_MK('i'), OX_MK('n'),
    OX_MK('l'), OX_MK('i'), OX_MK('b'), OX_MK('i'), OX_MK('n'), OX_MK('j'), OX_MK('e'), OX_MK('c'), OX_MK('t'),
    OX_MK('x'), OX_MK('6'), OX_MK('4'), OX_MK('d'), OX_MK('b'), OX_MK('g'),
    OX_MK('i'), OX_MK('d'), OX_MK('a'), OX_MK('6'), OX_MK('4'),
    OX_MK('/'), OX_MK('p'), OX_MK('r'), OX_MK('o'), OX_MK('c'), OX_MK('/'), OX_MK('s'),
    OX_MK('e'), OX_MK('l'), OX_MK('f'), OX_MK('/'), OX_MK('a'), OX_MK('u'), OX_MK('x'),
    OX_MK('v'),
    OX_MK('/'), OX_MK('p'), OX_MK('r'), OX_MK('o'), OX_MK('c'), OX_MK('/'), OX_MK('s'),
    OX_MK('e'), OX_MK('l'), OX_MK('f'), OX_MK('/'), OX_MK('m'), OX_MK('a'), OX_MK('p'), OX_MK('s'),
    OX_MK('/'), OX_MK('p'), OX_MK('r'), OX_MK('o'), OX_MK('c'), OX_MK('/'), OX_MK('s'),
    OX_MK('e'), OX_MK('l'), OX_MK('f'), OX_MK('/'), OX_MK('s'), OX_MK('t'), OX_MK('a'),
    OX_MK('t'), OX_MK('u'), OX_MK('s'),
};

static const unsigned char g_mark_len[OX_M_COUNT] = {
    11, 12, 11, 4, 6, 10,
    5, 6, 6, 9, 11, 12, 9, 6, 9, 6, 5,
    15, 15, 17
};

/* One length per mark, or ox_marks_init() walks off the encoded table. */
typedef char ox_mark_count_check[(sizeof(g_mark_len) == (size_t)OX_M_COUNT) ? 1 : -1];

/* The decoded copy: one NUL-terminated string per mark, packed in enum order. */
static unsigned char g_mark_pool[OX_M_POOL];
static unsigned short g_mark_at[OX_M_COUNT];
static int g_marks_ready = 0;

static void ox_marks_init(void)
{
    unsigned pos = 0, src = 0, i, j;
    for (i = 0; i < (unsigned)OX_M_COUNT; ++i) {
        g_mark_at[i] = (unsigned short)pos;
        for (j = 0; j < (unsigned)g_mark_len[i]; ++j)
            g_mark_pool[pos++] = (unsigned char)(g_mark_enc[src++] ^ OX_MARK_X);
        g_mark_pool[pos++] = 0;
    }
    g_marks_ready = 1;
}

static const char *ox_mark(int id)
{
    if (!g_marks_ready) ox_marks_init();
    return (const char *)(g_mark_pool + g_mark_at[id]);
}

static const char *ox_path_auxv(void) { return ox_mark(OX_M_PROC_AUXV); }
static const char *ox_path_maps(void) { return ox_mark(OX_M_PROC_MAPS); }
static const char *ox_path_status(void) { return ox_mark(OX_M_PROC_STATUS); }

/* --------------------------------------------------------------- junk ---
 *
 * With --native-junk the builder writes native/ox_junk.h: a size, a seed and
 * that many random bytes. Nothing here decides anything -- ox_junk_stir() mixes
 * the table into a volatile sink so the compiler keeps it, and the seed becomes
 * the guard's scan stride. What it buys: a hash, a YARA rule or an AV signature
 * for "the lua-protect module" stops matching after a rebuild, because neither
 * the bytes nor the stride are the same. Without the header the module is the
 * plain one and behaves identically.
 */
#ifdef OX_JUNK_DATA
static volatile unsigned char g_junk_sink;
static const unsigned char *const g_junk_ptr = (const unsigned char *)OX_JUNK_DATA;

static void ox_junk_stir(void)
{
    unsigned i;
    unsigned char acc = (unsigned char)(OX_JUNK_SEED & 0xffu);
    for (i = 0; i < (unsigned)OX_JUNK_LEN; i += 7)
        acc = (unsigned char)(acc * 31u + g_junk_ptr[i] +
                              (unsigned char)((OX_JUNK_SEED >> (i % 24)) & 0xffu));
    g_junk_sink = acc;
}
#  define OX_GUARD_STRIDE (48u + (OX_JUNK_SEED % 32u))

/* Phase A junk blocks. The bytes above are drawn fresh for every module build
 * and mixed with the module secret by the builder, so the arithmetic below is
 * this copy's. _OX_JUNK(n) is neutral by construction -- it writes the same
 * volatile sink ox_junk_stir() writes and nothing reads it -- and _OX_JUNK_IF
 * reads a junk byte twice through a volatile pointer, so the compiler keeps a
 * branch that can never be taken instead of folding it away.
 *
 * They sit only in the functions Phase B will virtualise (the seal compare, the
 * keystream unwrap, the lease/hwid arithmetic), so the next stage starts from
 * code whose shape is already per build rather than from a clean textbook
 * function. Without --native-junk both macros disappear and the module is the
 * plain one, byte for byte in these functions. */
static const volatile unsigned char *const g_junk_v =
    (const volatile unsigned char *)OX_JUNK_DATA;

static unsigned ox_junk_byte(unsigned i)
{
    return (unsigned)g_junk_v[i % (unsigned)OX_JUNK_LEN];
}

#  define _OX_JUNK(n) do { \
        uint32_t _oj_v = (uint32_t)ox_junk_byte((n) * 7u) ^ (uint32_t)(n) * 0x9e3779b1u \
                         ^ (uint32_t)OX_JUNK_SEED; \
        unsigned _oj_i; \
        for (_oj_i = 0; _oj_i < 1u + (unsigned)(_oj_v & 3u); ++_oj_i) \
            _oj_v = _oj_v * 1664525u + 1013904223u; \
        ox_junk_stir(); \
    } while (0)
#  define _OX_JUNK_IF(n, stmt) do { \
        unsigned _oj_a = ox_junk_byte((n) * 13u); \
        if (ox_junk_byte((n) * 13u) != _oj_a) { stmt; } \
    } while (0)
#else
#  define ox_junk_stir() ((void)0)
#  define OX_GUARD_STRIDE 64u
#  define _OX_JUNK(n) ((void)0)
#  define _OX_JUNK_IF(n, stmt) ((void)0)
#endif

/* --------------------------------------------------------------- licensing */

/*
 * Token: 64 bytes, issued off-line by `luajit tools/native.lua issue`:
 *   0..2   "LP1"
 *   3      flags (bit0: pinned to a machine)
 *   4..7   expiry, unix seconds, little endian (0 = never)
 *   8..15  build tag (ties the token to one product, not one artifact)
 *   16..31 machine id (zeros when the token is not pinned)
 *   32..63 HMAC-SHA256(signing key, bytes 0..31)
 *
 * The signing key is derived from the module secret, so only the builder can
 * mint tokens; the module itself cannot sign, only verify.
 */
#define OX_TOKEN_LEN 64

static int g_license = 0;         /* 0 = no token seen, 1 = valid, -1 = failed */
static uint32_t g_last_seen = 0;  /* highest wall clock seen by ox_beat */
static uint32_t g_stall_cpu = 0;  /* CPU seconds when the wall clock stopped */
static uint32_t g_expiry = 0;     /* expiry of the accepted token, 0 = never */
static uint32_t g_ticket = 0;     /* secret-derived token ticket, see ox_check() */
static unsigned char g_tag[8];    /* build tag of the accepted token */
static uint32_t g_step_key = 0;   /* per-release step base, see ox_step() */
static uint32_t g_step_chain = 0; /* token the next ox_step() call must present */
static uint32_t g_step_next = 1;  /* id the next ox_step() call must ask for */

#ifdef OX_CFF
static void signing_key(unsigned char out[32])
{
    const char *label = ox_mark(OX_M_LICENSE);
    size_t n = ox_len(label);
    unsigned char material[32 + 16];
    volatile uint32_t state = OX_CFF_S1;

    while (state != OX_CFF_END) {
        switch (state) {
        case OX_CFF_S1: memcpy(material, ox_key(), 32); state = OX_CFF_S2; break;
        case OX_CFF_S2: memcpy(material + 32, label, n); state = OX_CFF_S3; break;
        case OX_CFF_S3: sha256(material, 32 + n, out); state = OX_CFF_S4; break;
        case OX_CFF_S4: ox_wipe(material, sizeof(material)); state = OX_CFF_END; break;
        default: ox_wipe(material, sizeof(material)); state = OX_CFF_END; break;
        }
    }
}
#else
static void signing_key(unsigned char out[32])
{
    const char *label = ox_mark(OX_M_LICENSE);
    size_t n = ox_len(label);
    unsigned char material[32 + 16];
    memcpy(material, ox_key(), 32);
    memcpy(material + 32, label, n);
    sha256(material, 32 + n, out);
    ox_wipe(material, sizeof(material));
}
#endif

static int constant_time_equal(const unsigned char *a, const unsigned char *b, size_t n)
{
    unsigned char diff = 0;
    size_t i;
    _OX_JUNK(1);
    _OX_JUNK_IF(2, _OX_JUNK(3));
    for (i = 0; i < n; ++i) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* True when the id really came from this machine. The caller uses it to keep a
 * fallback id out of the licence path: an id built from a constant is the same
 * on every machine that failed to produce one, so a token "bound to the machine"
 * would be bound to all of them. */
static int g_machine_id_strong = 0;

static void machine_id(unsigned char out[16])
{
    g_machine_id_strong = 0;
    unsigned char material[512];
    size_t used = 0;
    unsigned char digest[32];

#if defined(_WIN32)
    {
        /* MachineGuid: written once by Windows setup, survives updates, does not
         * need elevation. The volume serial below it is not a machine id at all
         * (it changes on format and two boxes can share one), and the computer
         * name is a label the user edits. Both stay as fallbacks only, and
         * neither sets g_machine_id_strong. */
        char guid[128];
        DWORD guid_len = (DWORD)sizeof(guid);
        OX_LIT_BUF(reg_path);
        OX_LIT_BUF(reg_value);
        if (ox_win_reg_sz(OX_LIT(reg_path, OX_S_REG_PATH,
                            "SOFTWARE\\Microsoft\\Cryptography"),
                         OX_LIT(reg_value, OX_S_REG_MACHINEGUID, "MachineGuid"),
                         guid, &guid_len) == 0 &&
            guid_len > 1) {
            used = (size_t)(guid_len - 1);           /* without the terminating NUL */
            if (used > sizeof(material)) used = sizeof(material);
            memcpy(material, guid, used);
            if (used > 0) g_machine_id_strong = 1;
        }
        if (used == 0) {
            /* SMBIOS UUID: tied to the firmware, so it survives a reinstall. Some
             * VMs report all-zeros (or all-FFs); that is not an id. */
            unsigned char raw[16];
            if (GetSystemFirmwareTable('R', 'BC', raw, sizeof(raw)) == (DWORD)sizeof(raw)) {
                size_t i;
                int real = 0;
                for (i = 0; i < sizeof(raw); ++i)
                    if (raw[i] != 0x00 && raw[i] != 0xFF) real = 1;
                if (real) {
                    memcpy(material, raw, sizeof(raw));
                    used = sizeof(raw);
                    g_machine_id_strong = 1;
                }
            }
        }
        if (used == 0) {
            DWORD serial = 0;
            char name[MAX_COMPUTERNAME_LENGTH + 1];
            DWORD name_len = (DWORD)sizeof(name);
            OX_LIT_BUF(volume);
            if (GetVolumeInformationA(OX_LIT(volume, OX_S_VOLUME_C, "C:\\"), NULL, 0,
                &serial, NULL, NULL, NULL, 0) && used + 4 < sizeof(material)) {
                material[used++] = (unsigned char)(serial);
                material[used++] = (unsigned char)(serial >> 8);
                material[used++] = (unsigned char)(serial >> 16);
                material[used++] = (unsigned char)(serial >> 24);
            }
            if (GetComputerNameA(name, &name_len) && used + name_len < sizeof(material)) {
                memcpy(material + used, name, name_len);
                used += name_len;
            }
        }
    }
#else
    {
#if defined(__APPLE__)
        /* IOPlatformUUID via gethostuuid(): written once per machine,
         * survives reinstalls (kern.uuid is per-boot and is NOT this).
         * The hostname fallback below stays for when it cannot be read. */
        {
            unsigned char uuid[16];
            int have_uuid = 0;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 140000
            /* wait is not optional: gethostuuid() fails with EFAULT when the
             * pointer is not valid memory, so a NULL here made every macOS
             * build with the macOS 14 SDK fall back to the hostname. Zeroed
             * fields mean "wait indefinitely", which completes immediately on
             * any booted machine. */
            struct timespec wait_ts;
            ox_wipe(&wait_ts, sizeof(wait_ts));
            have_uuid = (gethostuuid(uuid, &wait_ts) == 0);
#else
            have_uuid = (gethostuuid(uuid) == 0);
#endif
            if (have_uuid) {
                memcpy(material, uuid, sizeof(uuid));
                used = sizeof(uuid);
                g_machine_id_strong = 1;
            }
        }
#endif
        /* The two paths come from the literal table when the build carries one,
         * so neither file name is a pointer into .rodata any more. */
        size_t i;
        OX_LIT_BUF(machine_id);
        for (i = 0; used == 0 && i < 2; ++i) {
            const char *candidate = (i == 0)
                ? OX_LIT(machine_id, OX_S_MACHINE_ID, "/etc/machine-id")
                : OX_LIT(machine_id, OX_S_DBUS_MACHINE_ID, "/var/lib/dbus/machine-id");
            used = ox_read_file(candidate, (char *)material, sizeof(material));
            if (used > 0) { g_machine_id_strong = 1; break; }
        }
        if (used == 0) {
            char host[256];
            if (ox_hostname(host, sizeof(host)) == 0) {
                size_t len = 0;
                while (len < sizeof(host) && host[len] != 0) ++len;
                if (used + len < sizeof(material)) {
                    memcpy(material + used, host, len);
                    used += len;
                }
            }
        }
    }
#endif

    if (used == 0) {
        const char *fallback = ox_mark(OX_M_PROJECT);
        size_t n = ox_len(fallback);
        memcpy(material, fallback, n);
        used = n;
    }
    sha256(material, used, digest);
    memcpy(out, digest, 16);
    ox_wipe(material, sizeof(material));
    ox_wipe(digest, sizeof(digest));
}

/*
 * Ticket that only a successful ox_check() can produce: an HMAC of the token
 * under a key derived from the module secret. It is NOT the token signature —
 * that one travels inside the artifact, so it is public. The ticket is mixed
 * into the payload key by ox_open(), which is why deleting the ox_check() call
 * from the loader no longer leaves a working build: the key comes out without
 * the ticket and the payload fails like a corrupted one.
 */
static uint32_t token_ticket(const unsigned char *token, size_t n)
{
    unsigned char key[32], mac[32], buf[4 + OX_TOKEN_LEN];
    uint32_t ticket;

    if (!token || n != OX_TOKEN_LEN) return 0;
    memcpy(buf, ox_mark(OX_M_OXTK), 4);
    memcpy(buf + 4, token, n);
    signing_key(key);
    hmac_sha256(key, 32, buf, sizeof(buf), mac);
    ox_wipe(key, sizeof(key));
    ox_wipe(buf, sizeof(buf));
    ticket = load32_le(mac);
    ox_wipe(mac, sizeof(mac));
    return ticket ? ticket : 1u;
}

/*
 * Per-prototype keys. The builder encrypts every prototype's instruction
 * stream with step_mix(step_base, index); the base is derived from the module
 * secret and never leaves C, so a run that does not call ox_step() for each
 * prototype decodes garbage instead of code. ox_step() re-runs the anti-debug
 * guard, so a tracer that attaches after start is caught between prototypes,
 * not only at startup.
 *
 * step_mix() must stay bit-identical to M.step() in tools/native.lua (checked by
 * tests/native.lua) and to the builder side of tools/luavm.lua.
 */
static uint32_t step_mix(uint32_t key, uint32_t index)
{
    uint32_t x = key ^ (index * 0x9E3779B1u);
    x ^= x >> 16;
    x += (index << 7) ^ 0x5BD1E995u;
    x ^= x << 13;
    x ^= x >> 17;
    x += key;
    x ^= x >> 15;
    x %= OX_MOD;
    return x ? x : 1u;
}

static uint32_t step_base_from(const unsigned char *salt, size_t n)
{
    unsigned char key[32], mac[32], buf[6 + 16];
    uint32_t base;

    if (!salt || n != 16) return 0;
    memcpy(buf, ox_mark(OX_M_OXSTEP), 6);
    memcpy(buf + 6, salt, 16);
    signing_key(key);
    hmac_sha256(key, 32, buf, sizeof(buf), mac);
    ox_wipe(key, sizeof(key));
    ox_wipe(buf, sizeof(buf));
    base = load32_le(mac);
    ox_wipe(mac, sizeof(mac));
    return base ? base : 1u;
}

static int license_valid(const unsigned char *token, size_t n,
                         const unsigned char *tag, size_t tag_n)
{
    unsigned char key[32], mac[32], hwid[16];
    uint32_t expiry;
    unsigned int flags;
    time_t now = (time_t)ox_now_seconds();

    if (!token || n != OX_TOKEN_LEN || !tag || tag_n != 8) return -2;
    if (token[0] != 'L' || token[1] != 'P' || token[2] != '1') return -3;

    signing_key(key);
    hmac_sha256(key, 32, token, 32, mac);
    ox_wipe(key, sizeof(key));
    if (!constant_time_equal(mac, token + 32, 32)) return -4;

    if (!constant_time_equal(token + 8, tag, 8)) return -5;

    expiry = load32_le(token + 4);
    if (expiry != 0 && now > 0 && (uint64_t)now > (uint64_t)expiry) return -6;

    flags = token[3];
    if ((flags & 1u) != 0) {
        machine_id(hwid);
        /* A fallback id is the same on every machine that could not produce a
         * real one, so a "machine-bound" token checked against it would accept
         * any of them. Refuse instead of accepting everyone: -8 is "this host
         * cannot be identified", and the caller sees the usual damaged payload. */
        if (!g_machine_id_strong) return -8;
        if (!constant_time_equal(hwid, token + 16, 16)) return -7;
    }
    return 0;
}

/* --------------------------------------------------------------- anti-debug */

/*
 * All checks land in one verdict, and the verdict never leaves C as a message:
 * a failed guard makes ox_open() derive a wrong key, exactly like a rejected
 * licence. Lua only sees "the payload is damaged".
 *
 *   * a debugger or tracer attached to this process (TracerPid on Linux,
 *     IsDebuggerPresent / CheckRemoteDebuggerPresent / PEB flags / hardware
 *     breakpoints on Windows);
 *   * an inline hook on the module's own exports (INT3 or a jmp in the
 *     prologue), and any byte-level change in their first 64 bytes after the
 *     first guard call (runtime patching, hook DLLs, memory editors).
 */
#define OX_TEXT_WINDOW 64
#define OX_GUARD_SLOTS 6

static int g_guard = 0;
/* Reader detection (--anti-reader). Unlike g_guard this is sticky: a later
 * ox_guard() does not clear it, and it needs no new check of its own -- ox_open
 * refuses to derive a usable key and ox_step answers with a wrong one, so the
 * payload dies the way a corrupted build dies. */
static uint32_t g_taint = 0;
static int g_text_known = 0;
/* Guard cadence: the maps scan is heavier than the status check, so it runs on
 * the first call and then every 64th, while the cheap checks run every time. */
static unsigned g_guard_calls = 0;
static int g_dumpable_dropped = 0;
static unsigned char g_text_baseline[OX_GUARD_SLOTS * OX_TEXT_WINDOW];

/* --------------------------------------------- text integrity (HMAC) -----
 *
 * The guard compared the first 64 bytes of six exports with a baseline taken at
 * load, so the six prologues were covered and the other ~12 KB of code were not.
 * A hook that patches a byte in the middle of machine_id() or ox_kdf() -- the
 * interesting ones: the key derivation, not the entry point -- went unnoticed.
 *
 * Now every 256-byte slice of the module's own executable segment is covered by
 * HMAC-SHA256 under the secret: the index goes in front of the bytes, so a
 * slice's digest cannot be swapped for another slice's, and the digests are kept
 * masked with a keystream from the same secret, so a blind patch of that table
 * does not survive. The guard walks one slice per OX_TEXT_CADENCE calls (one
 * HMAC over 256 bytes costs 3.9 us, measured -- the whole sweep would double the
 * cost of ox_open), so a patch is caught within OX_TEXT_CADENCE * slices calls.
 *
 * Honest boundary: the baseline is taken at the first guard call, so a patch
 * that is already in place when the module is loaded is part of the baseline.
 * Catching that needs the digest at build time, which is round 14 (see
 * docs/audit.md); what this closes is the window between load and the last
 * prototype.
 */
/* /proc/self/maps on a LuaJIT host with a few libraries is around 3-4 KB; 16 KB
 * leaves room for a program that loads a lot of them and costs one page of .bss. */
#define OX_MAPS_BYTES 16384

#define OX_TEXT_SLICE 256
#define OX_TEXT_SLICES 128          /* covers 32 KB of code; spread if larger */
#define OX_TEXT_CADENCE 16          /* guard calls between two slices */

static unsigned char g_text_mac[OX_TEXT_SLICES * 32];
static uint32_t g_text_seed;        /* masks the table above */
static const unsigned char *g_text_base;
static long g_text_uuid_off = -1;   /* Mach-O: LC_UUID offset inside __TEXT, -1 elsewhere */
static size_t g_text_len;
static unsigned int g_text_count;   /* slices covered */
static unsigned int g_text_stride;  /* slice step, 1 when they all fit */
static unsigned int g_text_next;    /* slice checked next */
static int g_text_ready;            /* 0 = not yet, 1 = live, -1 = off */

static uint32_t ox_text_mix(uint32_t x)
{
    x ^= x >> 15;
    x *= 0x2545f491u;
    x ^= x >> 13;
    return x;
}

static unsigned char ox_text_mask(unsigned int i)
{
    return (unsigned char)(ox_text_mix(g_text_seed + i * 0x9e3779b9u) >> 24);
}

#if defined(_WIN32)
static int ox_text_bounds(const unsigned char **base, size_t *len)
{
    HMODULE module = NULL;
    const unsigned char *self = (const unsigned char *)&ox_text_bounds;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS *nt;
    const IMAGE_SECTION_HEADER *sec;
    unsigned int i;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)self, &module) || !module)
        return -1;
    dos = (const IMAGE_DOS_HEADER *)module;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;
    nt = (const IMAGE_NT_HEADERS *)((const unsigned char *)module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            sec->SizeOfRawData >= OX_TEXT_SLICE) {
            *base = (const unsigned char *)module + sec->VirtualAddress;
            *len = sec->SizeOfRawData;
            return 0;
        }
    }
    return -1;
}
#else
#if defined(__APPLE__)
/* The dyld image that contains this function: there is no /proc/self/maps
 * on macOS to ask, so walk the image list and match address ranges. */
static int ox_dyld_own(const struct mach_header_64 **hdr_out, intptr_t *slide_out,
                       uint32_t *index_out)
{
    uint32_t count = _dyld_image_count(), i;
    for (i = 0; i < count; ++i) {
        const struct mach_header_64 *hdr =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        const unsigned char *cmds;
        uint32_t j;
        intptr_t slide;
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        slide = _dyld_get_image_vmaddr_slide(i);
        cmds = (const unsigned char *)hdr + sizeof(struct mach_header_64);
        for (j = 0; j < hdr->ncmds; ++j) {
            const struct segment_command_64 *seg =
                (const struct segment_command_64 *)cmds;
            uint32_t size = seg->cmdsize;
            const unsigned char *lo, *hi, *self;
            if (size == 0) break;
            if (seg->cmd == LC_SEGMENT_64 &&
                size >= sizeof(struct segment_command_64)) {
                lo = (const unsigned char *)(uintptr_t)(slide + (intptr_t)seg->vmaddr);
                hi = lo + seg->vmsize;
                self = (const unsigned char *)&ox_dyld_own;
                if (self >= lo && self < hi) {
                    if (hdr_out) *hdr_out = hdr;
                    if (slide_out) *slide_out = slide;
                    if (index_out) *index_out = i;
                    return 0;
                }
            }
            cmds += size;
        }
    }
    return -1;
}

/* The __TEXT segment of our own image, as dyld mapped it, plus the LC_UUID
 * offset the seal blanks out (see ox_text_seal_check). */
static int ox_text_bounds(const unsigned char **base, size_t *len)
{
    const struct mach_header_64 *hdr;
    intptr_t slide;
    const unsigned char *cmds;
    uint32_t j;
    OX_LIT_BUF(text_seg);
    if (ox_dyld_own(&hdr, &slide, NULL) != 0) return -1;
    cmds = (const unsigned char *)hdr + sizeof(struct mach_header_64);
    *base = NULL;
    *len = 0;
    g_text_uuid_off = -1;
    for (j = 0; j < hdr->ncmds; ++j) {
        const struct segment_command_64 *seg =
            (const struct segment_command_64 *)cmds;
        uint32_t size = seg->cmdsize;
        if (size == 0) break;
        if (seg->cmd == LC_SEGMENT_64 && size >= sizeof(struct segment_command_64) &&
            memcmp(seg->segname, OX_LIT(text_seg, OX_S_SEG_TEXT, "__TEXT"), 7) == 0 &&
            (seg->initprot & VM_PROT_EXECUTE)) {
            *base = (const unsigned char *)(uintptr_t)(slide + (intptr_t)seg->vmaddr);
            *len = (size_t)seg->vmsize;
        }
        cmds += size;
    }
    if (!*base) return -1;
    cmds = (const unsigned char *)hdr + sizeof(struct mach_header_64);
    for (j = 0; j < hdr->ncmds; ++j) {
        const uint32_t *cmdp = (const uint32_t *)cmds;
        uint32_t size = cmdp[1];
        if (size == 0) break;
        if (cmdp[0] == LC_UUID && size >= 24) {
            const unsigned char *at = cmds + 8;
            if (at >= *base && at + 16 <= *base + *len)
                g_text_uuid_off = (long)(at - *base);
            break;
        }
        cmds += size;
    }
    return 0;
}
#else
/* The executable mapping that contains this function: /proc/self/maps already
 * feeds injected_libraries(), so the parse is the same one. */
static int ox_text_bounds(const unsigned char **base, size_t *len)
{
    static char maps[OX_MAPS_BYTES];
    char *cursor = maps, *line;
    if (ox_read_file(ox_path_maps(), maps, sizeof(maps)) == 0) return -1;
    while ((line = ox_next_line(&cursor)) != NULL) {
        const char *p = line;
        unsigned long start, end;
        if (ox_hex64(&p, &start) != 0 || *p != '-') continue;
        ++p;
        if (ox_hex64(&p, &end) != 0 || *p != ' ') continue;
        ++p;
        if (p[2] != 'x' || p[3] != 'p') continue;
        if ((size_t)(uintptr_t)&ox_text_bounds >= (size_t)start &&
            (size_t)(uintptr_t)&ox_text_bounds < (size_t)end) {
            *base = (const unsigned char *)start;
            *len = (size_t)(end - start);
            return 0;
        }
    }
    return -1;
}
#endif
#endif

#if defined(_MSC_VER)
#  define OX_NOINLINE __declspec(noinline)
#elif defined(__GNUC__)
#  define OX_NOINLINE __attribute__((noinline))
#else
#  define OX_NOINLINE
#endif

/* One slice, one HMAC. noinline on purpose: inlined into both callers it copies
 * the ~1 KB of SHA-256 into the module twice, and this runs once per guard call. */
static OX_NOINLINE void ox_text_hmac(unsigned int k, const unsigned char *slice,
                                     unsigned char mac[32])
{
    unsigned char key[32];
    unsigned char buf[4 + OX_TEXT_SLICE];
    memcpy(key, ox_secret(), 32);
    store32_le(buf, k);
    memcpy(buf + 4, slice, OX_TEXT_SLICE);
    hmac_sha256(key, 32, buf, sizeof(buf), mac);
    ox_wipe(key, sizeof(key));
}


#if defined(OX_VM_INC)
/* --------------------------------------------------------------- the oxvm ---
 *
 * Phase B: a small register machine that runs three of this module's decisions.
 *
 * The interpreter below is plain C on purpose. It is the thing a reader has to
 * defeat either way, and hiding *it* behind more machinery would only move the
 * same work one level down. What matters is that it never reads anything that
 * looks like C: the programs it runs were assembled by the builder
 * (tools/native.lua) from listings kept next to the encoder, then scaled by
 * three things that belong to this build alone.
 *
 *   - every opcode byte is permuted per build (ox_vm_opmap, drawn from the
 *     module secret), so the same listing has different bytes in two builds and
 *     the same listing in two builds is not a constant to match on;
 *   - the program blob is masked with the ox_num.inc keystream family (FNV-1a
 *     over the secret, mixed, then one xorshift32 word per four bytes), so a
 *     copy of the header without the key decodes to noise;
 *   - the machine is a table dispatch over a switch: no call graph, no strings,
 *     nothing that says "this loop compares a MAC".
 *
 * Fail-closed is the whole contract. The header has to belong to this secret
 * before a byte of it is decoded (ox_vm_paired), every operand is checked before
 * use (register index, buffer index, buffer length, branch target), the program
 * bounds are checked against the header's own offsets, and the step budget is a
 * function of the program length and of the caller's buffer length, so no loop
 * can spin. Every failure returns OX_VM_FAULT, and every caller treats that
 * exactly like "does not match", "not authenticated" or "lapsed" -- there is no
 * path where a broken program produces a successful answer, and no path that
 * depends on which byte of noise happened to look like an instruction.
 *
 * No libc call is made in here, by construction: the machine only touches the
 * buffers its caller marshalled in, its registers and its stack.
 */
#define OX_VM_FAULT (-1)
#define OX_VM_REGS 8u
#define OX_VM_BUFS 4u

typedef struct {
    unsigned char *p;
    uint32_t n;
} ox_vm_buf;

/* The canonical instruction numbers. They are part of the ISA and fixed across
 * builds; what is per build is the byte each one is written as (ox_vm_opmap in
 * the header). This enum and tools/native.lua's VM_ORDER have to stay in step,
 * and the tests compare the two by assembling and reading back.
 */
enum {
    OX_OP_HALT = 0, OX_OP_LDI, OX_OP_MOV, OX_OP_ADD, OX_OP_SUB, OX_OP_XOR,
    OX_OP_AND, OX_OP_MUL, OX_OP_SHL, OX_OP_SHR, OX_OP_ROL, OX_OP_ROR,
    OX_OP_LDB, OX_OP_STB, OX_OP_CMP, OX_OP_BEQ, OX_OP_BNE, OX_OP_BLT,
    OX_OP_BGE, OX_OP_JMP, OX_OP_DJNZ
};

static uint32_t ox_vm_mix32(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x;
}

/* The state the blob was masked from: FNV-1a over the live secret, mixed twice,
 * XOR the per-build salt in the header. Same derivation as ox_consts_init()
 * (that is the table family this belongs to); after a tamper verdict the secret
 * is zeros, so this produces noise and the run faults -- intended. */
static uint32_t ox_vm_mask_state(const unsigned char *s, size_t n)
{
    uint32_t a = 2166136261u;
    size_t i;
    for (i = 0; i < n; ++i) {
        a ^= s[i];
        a *= 16777619u;
    }
    return ox_vm_mix32(ox_vm_mix32(a ^ (uint32_t)n) ^ (uint32_t)OX_VM_SALT);
}

/* Is this header this build's? A word drawn from the secret by a derivation of
 * its own (not the mask state, which would hand the blob to anyone who read the
 * header). Checked before a single program byte is decoded, so a header from
 * another secret is a fault on every call and not a coincidence: without it the
 * foreign blob would decode into noise and, rarely, noise that happens to say
 * "the tags match" -- which is the one answer this machine may never give. */
static int ox_vm_paired(void)
{
    const unsigned char *s = ox_secret();
    uint32_t a = 2166136261u;
    size_t i;
    for (i = 0; i < 32; ++i) {
        a ^= s[i];
        a *= 16777619u;
    }
    return ox_vm_mix32(a ^ 0x4f585643u) == (uint32_t)OX_VM_PAIR;
}

static void ox_vm_mask_step(uint32_t *state)
{
    uint32_t x = *state | 1u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
}

/* One program out of the blob and unmasked, into the caller's stack. The blob is
 * masked a word at a time from offset 0, so a program that does not start on a
 * four-byte boundary would need the words of its prefix: the builder pads them,
 * and the prefix is stepped through here without keeping it. n is the padded
 * length; the instruction bounds still use the real one. */
static int ox_vm_decode(unsigned prog, unsigned char *dst, unsigned *real)
{
    const unsigned char *src = ox_vm_blob;
    unsigned off = (unsigned)ox_vm_prog_off[prog];
    unsigned len = (unsigned)ox_vm_prog_len[prog];
    unsigned n = (len + 3u) & ~3u;
    uint32_t state = ox_vm_mask_state(ox_secret(), 32);
    unsigned i;

    if (len == 0 || n > (unsigned)OX_VM_MAXLEN) return OX_VM_FAULT;
    if ((unsigned)off + n > (unsigned)OX_VM_BLOB_LEN) return OX_VM_FAULT;
    for (i = 0; i < off; i += 4) ox_vm_mask_step(&state);
    for (i = 0; i < n; i += 4) {
        uint32_t w = (uint32_t)src[off + i] | ((uint32_t)src[off + i + 1] << 8) |
                     ((uint32_t)src[off + i + 2] << 16) | ((uint32_t)src[off + i + 3] << 24);
        w ^= state;
        ox_vm_mask_step(&state);
        dst[i] = (unsigned char)(w & 0xffu);
        dst[i + 1] = (unsigned char)((w >> 8) & 0xffu);
        dst[i + 2] = (unsigned char)((w >> 16) & 0xffu);
        dst[i + 3] = (unsigned char)((w >> 24) & 0xffu);
    }
    *real = len;
    return 0;
}

static int32_t ox_vm_sld16(const unsigned char *p)
{
    return (int32_t)(int16_t)((unsigned)p[0] | ((unsigned)p[1] << 8));
}

static uint32_t ox_vm_ld32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* Run program `prog` with `bufs` marshalled by the caller and r6 = arg0,
 * r7 = arg1. arg_units is the amount of work the caller is asking for (a byte
 * count for the keystream program, 0 for the rest): it only widens the step
 * budget, which is otherwise a function of the program's own size. On 0, *out
 * holds r0. Anything else is a fault. */
static int ox_vm_run(unsigned prog, ox_vm_buf *bufs, unsigned nbufs,
                     uint32_t arg0, uint32_t arg1, uint32_t arg_units,
                     uint32_t *out)
{
    unsigned char code[OX_VM_MAXLEN];
    uint32_t r[OX_VM_REGS];
    unsigned len = 0, pc = 0, steps, budget, i;
    int zero = 0, less = 0;

    if (prog >= (unsigned)OX_VM_PROGS || nbufs > OX_VM_BUFS || !out) return OX_VM_FAULT;
    if (!ox_vm_paired()) return OX_VM_FAULT;
    if (ox_vm_decode(prog, code, &len) != 0) return OX_VM_FAULT;
    for (i = 0; i < OX_VM_REGS; ++i) r[i] = 0;
    r[6] = arg0;
    r[7] = arg1;

    /* Every instruction consumes at least one byte of the program, and the
     * keystream program spends a fixed number of instructions per unit of work,
     * so this bound is never reached by a program that terminates -- while a
     * program that does not (a stray branch into its own data, a blob that
     * decoded into nonsense that still parses) is cut off here. */
    budget = len * 16u + 512u + 48u * arg_units;
    for (steps = 0; steps < budget; ++steps) {
        unsigned op, a, b;
        if (pc >= len) return OX_VM_FAULT;
        op = (unsigned)ox_vm_opmap[code[pc] & 0x1fu];
        switch (op) {
        case OX_OP_HALT:
            *out = r[0];
            return 0;
        case OX_OP_LDI:
            if (pc + 6 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            r[a] = ox_vm_ld32(code + pc + 2);
            pc += 6;
            break;
        case OX_OP_MOV:
        case OX_OP_ADD:
        case OX_OP_SUB:
        case OX_OP_XOR:
        case OX_OP_AND:
        case OX_OP_MUL:
            if (pc + 3 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            b = (unsigned)(code[pc + 2] & 7u);
            if (op == OX_OP_MOV) r[a] = r[b];
            else if (op == OX_OP_ADD) r[a] = r[a] + r[b];
            else if (op == OX_OP_SUB) r[a] = r[a] - r[b];
            else if (op == OX_OP_XOR) r[a] = r[a] ^ r[b];
            else if (op == OX_OP_AND) r[a] = r[a] & r[b];
            else r[a] = r[a] * r[b];
            pc += 3;
            break;
        case OX_OP_SHL:
        case OX_OP_SHR:
        case OX_OP_ROL:
        case OX_OP_ROR:
            if (pc + 3 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            b = (unsigned)(code[pc + 2] & 31u);
            if (op == OX_OP_SHL) r[a] = b ? (r[a] << b) : r[a];
            else if (op == OX_OP_SHR) r[a] = b ? (r[a] >> b) : r[a];
            else if (op == OX_OP_ROL) r[a] = b ? ((r[a] << b) | (r[a] >> (32u - b))) : r[a];
            else r[a] = b ? ((r[a] >> b) | (r[a] << (32u - b))) : r[a];
            pc += 3;
            break;
        case OX_OP_LDB:
            if (pc + 4 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            b = (unsigned)code[pc + 2];
            {
                unsigned ix = (unsigned)(code[pc + 3] & 7u);
                if (b >= nbufs || !bufs[b].p || r[ix] >= bufs[b].n) return OX_VM_FAULT;
                r[a] = (uint32_t)bufs[b].p[r[ix]];
            }
            pc += 4;
            break;
        case OX_OP_STB:
            if (pc + 4 > len) return OX_VM_FAULT;
            b = (unsigned)code[pc + 1];
            {
                unsigned ix = (unsigned)(code[pc + 2] & 7u);
                unsigned vx = (unsigned)(code[pc + 3] & 7u);
                if (b >= nbufs || !bufs[b].p || r[ix] >= bufs[b].n) return OX_VM_FAULT;
                bufs[b].p[r[ix]] = (unsigned char)(r[vx] & 0xffu);
            }
            pc += 4;
            break;
        case OX_OP_CMP:
            if (pc + 3 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            b = (unsigned)(code[pc + 2] & 7u);
            zero = (r[a] == r[b]);
            less = (r[a] < r[b]);
            pc += 3;
            break;
        case OX_OP_BEQ:
        case OX_OP_BNE:
        case OX_OP_BLT:
        case OX_OP_BGE:
        case OX_OP_JMP:
            if (pc + 3 > len) return OX_VM_FAULT;
            {
                int32_t rel = ox_vm_sld16(code + pc + 1);
                int take = (op == OX_OP_JMP) || (op == OX_OP_BEQ && zero) ||
                           (op == OX_OP_BNE && !zero) || (op == OX_OP_BLT && less) ||
                           (op == OX_OP_BGE && !less);
                if (take) {
                    int32_t target = (int32_t)pc + rel;
                    if (target < 0 || (unsigned)target >= len) return OX_VM_FAULT;
                    pc = (unsigned)target;
                } else {
                    pc += 3;
                }
            }
            break;
        case OX_OP_DJNZ:
            if (pc + 4 > len) return OX_VM_FAULT;
            a = (unsigned)(code[pc + 1] & 7u);
            r[a] = r[a] - 1u;
            if (r[a] != 0) {
                int32_t rel = ox_vm_sld16(code + pc + 2);
                int32_t target = (int32_t)pc + rel;
                if (target < 0 || (unsigned)target >= len) return OX_VM_FAULT;
                pc = (unsigned)target;
            } else {
                pc += 4;
            }
            break;
        default:
            return OX_VM_FAULT;      /* not an opcode in this build's alphabet */
        }
    }
    return OX_VM_FAULT;
}

#ifdef OX_TEXT_SEAL
/* Core 1: seal/guard tag compare. 1 when the two 32-byte tags agree, 0 when
 * they do not -- and 0 as well when the machine faults, because a broken program
 * must never be able to answer "clean". Only a sealed build has tags to compare,
 * so the wrapper only exists there. */
static int ox_vm_seal_cmp(const unsigned char *mac, const unsigned char *expect, size_t n)
{
    ox_vm_buf bufs[3];
    uint32_t out = 0;

    if (!mac || !expect || n != 32) return 0;
    bufs[0].p = (unsigned char *)mac;
    bufs[0].n = 32;
    bufs[1].p = (unsigned char *)expect;
    bufs[1].n = 32;
    bufs[2].p = (unsigned char *)&out;
    bufs[2].n = 1;
    if (ox_vm_run(OX_VM_SEAL_CMP, bufs, 3, 0, 0, 0, &out) != 0) return 0;
    return out == 1u;
}
#endif

/* Core 2: did the frame authenticate? Two 32-bit numbers in, yes/no out.
 *
 * The digest over the frame is a per-byte loop and stays C: Phase B measured the
 * keystream block of unpack_core running in this machine at 4.3-5.2x the C
 * time on the unpack path (the interpreter spends ~1.5 ns per instruction and
 * the per-byte loop is 21 of them), which is over the budget the phase was
 * given, so the block boundary moved instead: the machine runs the decision
 * (this frame is the one the build was made for, or the payload stops here) and
 * C runs the arithmetic that produces its two inputs. See docs/native-module.md.
 */
static int ox_vm_frame_auth(uint32_t got, uint32_t want)
{
    ox_vm_buf bufs[1];
    uint32_t out = 0;

    bufs[0].p = 0;
    bufs[0].n = 0;
    if (ox_vm_run(OX_VM_FRAME_AUTH, bufs, 0, got, want, 0, &out) != 0) return 0;
    return out == 1u;
}

/* Core 3: the lease decision. 0 = still valid, 1 = lapsed; a fault counts as
 * lapsed, so a damaged blob cannot extend a lease. */
static int ox_vm_lease_lapsed(uint32_t expires, uint32_t now, int *lapsed)
{
    ox_vm_buf bufs[1];
    uint32_t out = 0;

    if (!lapsed) return OX_VM_FAULT;
    bufs[0].p = 0;
    bufs[0].n = 0;
    if (ox_vm_run(OX_VM_LEASE, bufs, 0, expires, now, 0, &out) != 0) {
        *lapsed = 1;
        return OX_VM_FAULT;
    }
    *lapsed = out != 0;
    return 0;
}
#endif  /* OX_VM_INC */

#ifdef OX_TEXT_SEAL
/* The mask comes from the secret, not from the header: only the 32 digest bytes
 * in ox_text.h may change between the two links, and a number that ends up as an
 * immediate in .text would change the very bytes the digest covers. */
static uint32_t ox_seal_seed(void)
{
    uint32_t a = 2166136261u;
    int i;
    for (i = 0; i < 32; ++i) {
        a ^= ox_secret()[i];
        a *= 16777619u;
    }
    return ox_text_mix(a ^ 0x4f585458u);   /* "OXTX" */
}

static unsigned char ox_seal_mask(unsigned int i)
{
    return (unsigned char)(ox_text_mix(ox_seal_seed() + i * 0x9e3779b9u) >> 24);
}

/* HMAC over the label and the whole segment, checked against the digest the
 * build wrote into ox_text.h. This is the one check that catches a patch that
 * was already in the file when the process started: the baseline the guard
 * keeps below is taken from memory, so it can only see changes made after the
 * first call.
 *
 * The tables say the same thing in one number: cost is one hash of ~16 KB,
 * measured at 0.2 ms, once per process. */
static int ox_text_seal_check(const unsigned char *base, size_t len)
{
    sha256_ctx inner, outer;
    unsigned char key[32], pad[64], ipad[64], opad[64];
    unsigned char mac[32];
    int i, bad = 0;
    OX_LIT_BUF(domsg);

    memcpy(key, ox_secret(), 32);
    ox_wipe(pad, sizeof(pad));
    memcpy(pad, key, 32);
    for (i = 0; i < 64; ++i) {
        ipad[i] = (unsigned char)(pad[i] ^ 0x36);
        opad[i] = (unsigned char)(pad[i] ^ 0x5c);
    }
    sha256_init(&inner);
    sha256_update(&inner, ipad, sizeof(ipad));
    sha256_update(&inner, (const unsigned char *)OX_LIT(domsg, OX_S_DOM_TEXT, "OXTEXT"), 6);
    if (g_text_uuid_off >= 0 && (size_t)g_text_uuid_off + 16 <= len) {
        /* Mach-O only: LC_UUID hashes the link, so the builder's two links
         * differ there by construction -- hashing it verbatim could never
         * match the second link. The builder zeroes the same 16 bytes
         * (exec_segment in tools/native.lua), so both sides hash the
         * segment with the UUID blanked. */
        static const unsigned char zeros[16] = { 0 };
        sha256_update(&inner, base, (size_t)g_text_uuid_off);
        sha256_update(&inner, zeros, sizeof(zeros));
        sha256_update(&inner, base + g_text_uuid_off + 16,
                      len - (size_t)g_text_uuid_off - 16);
    } else {
        sha256_update(&inner, base, len);
    }
    sha256_final(&inner, mac);
    sha256_init(&outer);
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, mac, 32);
    sha256_final(&outer, mac);
    ox_wipe(key, sizeof(key));
    ox_wipe(pad, sizeof(pad));
#if defined(OX_VM_INC)
    /* Phase B, core 1: the tags are compared by the machine. The 32 bytes this
     * build sealed are unmasked here and handed over with the hash; the answer
     * is 1 for equal, 0 for different *and* for a fault, so a damaged blob can
     * never say "clean". */
    {
        unsigned char expect[32];
        for (i = 0; i < 32; ++i)
            expect[i] = (unsigned char)(OX_TEXT_SEAL_MAC[i] ^ ox_seal_mask((unsigned int)i));
        bad = ox_vm_seal_cmp(mac, expect, sizeof(expect)) == 1 ? 0 : 1;
        ox_wipe(expect, sizeof(expect));
    }
#else
    for (i = 0; i < 32; ++i)
        bad |= (unsigned char)(OX_TEXT_SEAL_MAC[i] ^ ox_seal_mask((unsigned int)i)) ^ mac[i];
#endif
    return bad == 0 ? 0 : -1;
}
#endif

#if defined(OX_TEXT_SEAL) && defined(OX_SEAL_DATA)
static uint32_t ox_seal_seed2(void)
{
    uint32_t a = 2166136261u;
    int i;
    for (i = 0; i < 32; ++i) {
        a ^= ox_secret()[i];
        a *= 16777619u;
    }
    return ox_text_mix(a ^ 0x4f585244u);   /* "OXRD" */
}

static unsigned char ox_seal_mask2(unsigned int i)
{
    return (unsigned char)(ox_text_mix(ox_seal_seed2() + i * 0x9e3779b9u) >> 24);
}

#  if defined(_WIN32)
/* PE twin of the ELF check below: same "OXDATA" label, same per-segment
 * le64 sizes, same order (section-table order), slots zeroed on the fly.
 * tools/native.lua data_segments() selects identically: every section
 * without IMAGE_SCN_MEM_EXECUTE that carries file bytes. Slot file
 * offsets come from the RVA -> raw translations of the sections holding
 * OX_SEAL_MAC2 / OX_TEXT_SEAL_MAC. */
static int ox_data_seal_check(void)
{
    static unsigned char sechdr[96 * 40];
    static unsigned char chunk[8192];
    static unsigned char optbuf[512];
    static uint32_t zoff[40];
    static unsigned char zlen[40];
    static char path[1024];
    HMODULE module = NULL;
    OX_LIT_BUF(domsg);
    const unsigned char *self = (const unsigned char *)&ox_data_seal_check;
    const unsigned char *slot_addr = OX_SEAL_MAC2;
    const unsigned char *text_slot_addr = OX_TEXT_SEAL_MAC;
    FILE *file;
    unsigned char doshdr[64];
    unsigned char coff[24];
    uint32_t pe_off, nsec, optsize, slot_off = 0, text_slot_off = 0;
    int have_slot = 0, have_text_slot = 0, bad = 0;
    unsigned int i, nz = 0;
    sha256_ctx inner, outer;
    unsigned char key[32], pad[64], ipad[64], opad[64], mac[32], le8[8];

    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCSTR)self, &module) || !module)
        return 0;
    if (!GetModuleFileNameA(module, path, (DWORD)sizeof(path)))
        return 0;
    file = ox_fopen_rb(path);
    if (!file) return 0;    /* deleted after an embed load: skip, as on ELF */
    if (fread(doshdr, 1, sizeof(doshdr), file) != sizeof(doshdr) ||
        doshdr[0] != 'M' || doshdr[1] != 'Z') {
        fclose(file);
        return 0;
    }
    pe_off = load32_le(doshdr + 0x3c);
    if (pe_off == 0 || pe_off > 0x100000) {   /* sanity: headers live up front */
        fclose(file);
        return 0;
    }
    if (fseek(file, (long)pe_off, SEEK_SET) != 0 ||
        fread(coff, 1, sizeof(coff), file) != sizeof(coff) ||
        load32_le(coff) != 0x4550) {          /* "PE\0\0" */
        fclose(file);
        return 0;
    }
    nsec = coff[6] | (coff[7] << 8);
    optsize = coff[20] | (coff[21] << 8);
    if (nsec == 0 || nsec > 96) {
        fclose(file);
        return 0;
    }
    if (fseek(file, (long)(pe_off + 24 + optsize), SEEK_SET) != 0 ||
        fread(sechdr, 40, nsec, file) != nsec) {
        fclose(file);
        return 0;
    }
    /* Debug-directory stamps: the per-link variance GNU ld leaves in .rdata
     * (entry TimeDateStamp, CodeView GUID), zeroed on the fly below like
     * the Mach-O UUID. Mirrors pe_data_zero_ranges in tools/native.lua. */
    {
        unsigned int opt_read = optsize > sizeof(optbuf) ? sizeof(optbuf) : optsize;
        uint32_t dd_off = 0, nrva = 0, dbg_rva = 0, dbg_size = 0, base = 0xffffffffu;
        unsigned int magic;
        if (fseek(file, (long)(pe_off + 24), SEEK_SET) == 0 &&
            fread(optbuf, 1, opt_read, file) == opt_read && opt_read >= 2) {
            magic = optbuf[0] | (optbuf[1] << 8);
            if (magic == 0x20b) { dd_off = 112; nrva = load32_le(optbuf + 108); }
            else if (magic == 0x10b) { dd_off = 96; nrva = load32_le(optbuf + 92); }
        }
        if (nrva > 6 && dd_off + 56 <= opt_read) {
            dbg_rva = load32_le(optbuf + dd_off + 48);
            dbg_size = load32_le(optbuf + dd_off + 52);
        }
        /* Export directory TimeDateStamp: GNU ld stamps the link time
         * there, inside .edata. Mirrors pe_data_zero_ranges. */
        if (nrva > 0 && dd_off + 8 <= opt_read) {
            uint32_t exp_rva = load32_le(optbuf + dd_off);
            if (exp_rva != 0 && nz < 40) {
                unsigned int s2;
                for (s2 = 0; s2 < nsec; ++s2) {
                    const unsigned char *sec = sechdr + (size_t)s2 * 40;
                    uint32_t vaddr = load32_le(sec + 12), rawsize = load32_le(sec + 16);
                    uint32_t rawoff = load32_le(sec + 20);
                    if (exp_rva >= vaddr && exp_rva < vaddr + rawsize) {
                        zoff[nz] = rawoff + (exp_rva - vaddr) + 4;
                        zlen[nz] = 4;
                        nz++;
                        break;
                    }
                }
            }
        }
        if (dbg_rva != 0 && dbg_size >= 28) {
            for (i = 0; i < nsec; ++i) {
                const unsigned char *sec = sechdr + (size_t)i * 40;
                uint32_t vaddr = load32_le(sec + 12), rawsize = load32_le(sec + 16);
                uint32_t rawoff = load32_le(sec + 20);
                if (dbg_rva >= vaddr && dbg_rva < vaddr + rawsize) {
                    base = rawoff + (dbg_rva - vaddr);
                    break;
                }
            }
        }
        if (base != 0xffffffffu) {
            unsigned int entries = dbg_size / 28, e;
            if (entries > 16) entries = 16;
            for (e = 0; e < entries; ++e) {
                unsigned char ent[28];
                uint32_t typ, sz, raw;
                if (fseek(file, (long)(base + e * 28), SEEK_SET) != 0 ||
                    fread(ent, 1, sizeof(ent), file) != sizeof(ent))
                    break;
                if (nz + 2 > 40) break;
                zoff[nz] = base + e * 28 + 4; zlen[nz] = 4; nz++;
                typ = load32_le(ent + 12);
                sz = load32_le(ent + 16);
                raw = load32_le(ent + 24);
                if (typ == 2 && sz >= 24) {
                    unsigned char sig[4];
                    if (fseek(file, (long)raw, SEEK_SET) == 0 &&
                        fread(sig, 1, 4, file) == 4 &&
                        sig[0] == 'R' && sig[1] == 'S' && sig[2] == 'D' && sig[3] == 'S') {
                        zoff[nz] = raw + 4; zlen[nz] = 16; nz++;
                    }
                }
            }
        }
    }
    {
        uint32_t slot_rva = (uint32_t)((uintptr_t)slot_addr - (uintptr_t)module);
        uint32_t text_rva = (uint32_t)((uintptr_t)text_slot_addr - (uintptr_t)module);
        for (i = 0; i < nsec; ++i) {
            const unsigned char *sec = sechdr + (size_t)i * 40;
            uint32_t vsize = load32_le(sec + 8), vaddr = load32_le(sec + 12);
            uint32_t rawsize = load32_le(sec + 16), rawoff = load32_le(sec + 20);
            uint32_t span = vsize > rawsize ? vsize : rawsize;
            if (slot_rva >= vaddr && slot_rva < vaddr + span) {
                slot_off = rawoff + (slot_rva - vaddr);
                have_slot = 1;
            }
            if (text_rva >= vaddr && text_rva < vaddr + span) {
                text_slot_off = rawoff + (text_rva - vaddr);
                have_text_slot = 1;
            }
        }
    }
    if (!have_slot || !have_text_slot) {
        fclose(file);
        return 0;
    }
    memcpy(key, ox_secret(), 32);
    ox_wipe(pad, sizeof(pad));
    memcpy(pad, key, 32);
    for (i = 0; i < 64; ++i) {
        ipad[i] = (unsigned char)(pad[i] ^ 0x36);
        opad[i] = (unsigned char)(pad[i] ^ 0x5c);
    }
    sha256_init(&inner);
    sha256_update(&inner, ipad, sizeof(ipad));
    sha256_update(&inner, (const unsigned char *)OX_LIT(domsg, OX_S_DOM_DATA, "OXDATA"), 6);
    for (i = 0; i < nsec; ++i) {
        const unsigned char *sec = sechdr + (size_t)i * 40;
        uint32_t rawsize = load32_le(sec + 16), rawoff = load32_le(sec + 20);
        uint64_t done = 0, sz;
        int b;
        if ((load32_le(sec + 36) & 0x20000000u) || rawsize == 0) continue;
        ox_wipe(le8, sizeof(le8));
        sz = rawsize;
        for (b = 0; b < 8; ++b) {
            le8[b] = (unsigned char)(sz & 0xff);
            sz >>= 8;
        }
        sha256_update(&inner, le8, sizeof(le8));
        if (fseek(file, (long)rawoff, SEEK_SET) != 0) {
            fclose(file);
            return 0;
        }
        while (done < rawsize) {
            size_t want = sizeof(chunk), got, j;
            if (rawsize - done < want) want = (size_t)(rawsize - done);
            got = fread(chunk, 1, want, file);
            if (got == 0) {
                fclose(file);
                return 0;
            }
            for (j = 0; j < got; ++j) {
                uint64_t at = (uint64_t)rawoff + done + j;
                unsigned int r;
                if ((at >= slot_off && at < slot_off + 32) ||
                    (at >= text_slot_off && at < text_slot_off + 32))
                    chunk[j] = 0;
                else
                    for (r = 0; r < nz; ++r)
                        if (at >= zoff[r] && at < (uint64_t)zoff[r] + zlen[r]) {
                            chunk[j] = 0;
                            break;
                        }
            }
            sha256_update(&inner, chunk, got);
            done += got;
        }
    }
    sha256_final(&inner, mac);
    sha256_init(&outer);
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, mac, 32);
    sha256_final(&outer, mac);
    fclose(file);
    ox_wipe(key, sizeof(key));
#if defined(OX_VM_INC)
    /* Same core as the text seal above: one program, both digests. */
    {
        unsigned char expect[32];
        for (i = 0; i < 32; ++i)
            expect[i] = (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i));
        bad = ox_vm_seal_cmp(mac, expect, sizeof(expect)) == 1 ? 0 : 1;
        ox_wipe(expect, sizeof(expect));
    }
#else
    for (i = 0; i < 32; ++i)
        bad |= (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i)) ^ mac[i];
#endif
    return bad == 0 ? 0 : -1;
}
#  elif defined(__APPLE__)
/* Mach-O twin of the ELF check below: same "OXDATA" label, same per-segment
 * size prefixes, same order (load-command order), slots zeroed on the fly.
 * Segments are the LC_SEGMENT_64s that carry file bytes except __TEXT
 * (the text seal's territory) and __LINKEDIT (the code signature lives
 * there and is computed over the finished file: hashing it could never
 * match the second link, the same reason the slots are zeroed).
 * tools/native.lua data_segments() selects identically. */
static int ox_data_seal_check(void)
{
    static unsigned char lcbuf[8192];
    static unsigned char chunk[8192];
    const struct mach_header_64 *hdr;
    intptr_t slide;
    uint32_t image, ncmds, sizeofcmds, i;
    const unsigned char *cmds;
    const char *path;
    OX_LIT_BUF(domsg);
    OX_LIT_BUF(text_seg);
    OX_LIT_BUF(link_seg);
    FILE *file;
    unsigned char ehdr[32];
    uint64_t slot_off = 0, text_slot_off = 0;
    int have_slot = 0, have_text_slot = 0, bad = 0;
    uint64_t slot_link, text_link;
    sha256_ctx inner, outer;
    unsigned char key[32], pad[64], ipad[64], opad[64], mac[32], le8[8];

    if (ox_dyld_own(&hdr, &slide, &image) != 0) return 0;
    path = _dyld_get_image_name(image);
    if (!path) return 0;
    file = ox_fopen_rb(path);
    if (!file) return 0;    /* deleted after an embed load: skip, as on ELF */
    if (fread(ehdr, 1, sizeof(ehdr), file) != sizeof(ehdr) ||
        load32_le(ehdr) != MH_MAGIC_64) {
        fclose(file);
        return 0;
    }
    ncmds = load32_le(ehdr + 16);
    sizeofcmds = load32_le(ehdr + 20);
    if (sizeofcmds == 0 || sizeofcmds > sizeof(lcbuf) || ncmds > 256) {
        fclose(file);
        return 0;
    }
    if (fseek(file, (long)sizeof(struct mach_header_64), SEEK_SET) != 0 ||
        fread(lcbuf, 1, sizeofcmds, file) != sizeofcmds) {
        fclose(file);
        return 0;
    }
    /* Slot addresses are link-time vmaddrs (runtime minus slide); the file
     * offset follows from the segment that holds them. */
    slot_link = (uint64_t)((uintptr_t)OX_SEAL_MAC2 - (uintptr_t)slide);
    text_link = (uint64_t)((uintptr_t)OX_TEXT_SEAL_MAC - (uintptr_t)slide);
    cmds = lcbuf;
    for (i = 0; i < ncmds; ++i) {
        const struct segment_command_64 *seg =
            (const struct segment_command_64 *)cmds;
        uint32_t size = seg->cmdsize;
        if (size < 8) break;
        if (seg->cmd == LC_SEGMENT_64 && size >= sizeof(struct segment_command_64)) {
            if (slot_link >= seg->vmaddr && slot_link < seg->vmaddr + seg->vmsize) {
                slot_off = seg->fileoff + (slot_link - seg->vmaddr);
                have_slot = 1;
            }
            if (text_link >= seg->vmaddr && text_link < seg->vmaddr + seg->vmsize) {
                text_slot_off = seg->fileoff + (text_link - seg->vmaddr);
                have_text_slot = 1;
            }
        }
        cmds += size;
    }
    if (!have_slot || !have_text_slot) {
        fclose(file);
        return 0;
    }
    memcpy(key, ox_secret(), 32);
    ox_wipe(pad, sizeof(pad));
    memcpy(pad, key, 32);
    for (i = 0; i < 64; ++i) {
        ipad[i] = (unsigned char)(pad[i] ^ 0x36);
        opad[i] = (unsigned char)(pad[i] ^ 0x5c);
    }
    sha256_init(&inner);
    sha256_update(&inner, ipad, sizeof(ipad));
    sha256_update(&inner, (const unsigned char *)OX_LIT(domsg, OX_S_DOM_DATA, "OXDATA"), 6);
    cmds = lcbuf;
    for (i = 0; i < ncmds; ++i) {
        const struct segment_command_64 *seg =
            (const struct segment_command_64 *)cmds;
        uint32_t size = seg->cmdsize;
        uint64_t off, filesz, done = 0;
        int b;
        if (size < 8) break;
        if (seg->cmd == LC_SEGMENT_64 && size >= sizeof(struct segment_command_64) &&
            seg->filesize > 0 &&
            memcmp(seg->segname, OX_LIT(text_seg, OX_S_SEG_TEXT, "__TEXT"), 7) != 0 &&
            memcmp(seg->segname, OX_LIT(link_seg, OX_S_LINKEDIT, "__LINKEDIT"), 11) != 0) {
            off = seg->fileoff;
            filesz = seg->filesize;
            ox_wipe(le8, sizeof(le8));
            for (b = 0; b < 8; ++b) {
                le8[b] = (unsigned char)(filesz & 0xff);
                filesz >>= 8;
            }
            sha256_update(&inner, le8, sizeof(le8));
            filesz = seg->filesize;
            if (fseek(file, (long)off, SEEK_SET) != 0) {
                fclose(file);
                return 0;
            }
            while (done < filesz) {
                size_t want = sizeof(chunk), got, j;
                if (filesz - done < want) want = (size_t)(filesz - done);
                got = fread(chunk, 1, want, file);
                if (got == 0) {
                    fclose(file);
                    return 0;
                }
                for (j = 0; j < got; ++j) {
                    uint64_t at = off + done + j;
                    if ((at >= slot_off && at < slot_off + 32) ||
                        (at >= text_slot_off && at < text_slot_off + 32))
                        chunk[j] = 0;
                }
                sha256_update(&inner, chunk, got);
                done += got;
            }
        }
        cmds += size;
    }
    sha256_final(&inner, mac);
    sha256_init(&outer);
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, mac, 32);
    sha256_final(&outer, mac);
    fclose(file);
    ox_wipe(key, sizeof(key));
#if defined(OX_VM_INC)
    /* Same core as the text seal above: one program, both digests. */
    {
        unsigned char expect[32];
        for (i = 0; i < 32; ++i)
            expect[i] = (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i));
        bad = ox_vm_seal_cmp(mac, expect, sizeof(expect)) == 1 ? 0 : 1;
        ox_wipe(expect, sizeof(expect));
    }
#else
    for (i = 0; i < 32; ++i)
        bad |= (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i)) ^ mac[i];
#endif
    return bad == 0 ? 0 : -1;
}
#  else
static uint64_t ox_rd64_le(const unsigned char *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

/* The non-executable segments (.rodata/.data), hashed from the module's own
 * file: their memory bytes legitimately differ from the linked file
 * (relocations, lazy binding), while the file bytes are what was linked --
 * which is also where a pre-load patch lives. Both 32-byte seal slots sit in
 * .rodata, so they are zeroed on the fly: hashing them verbatim could never
 * match the second link. A module whose file cannot be found or read
 * (deleted after an embed load) skips the check, the same way a missing
 * /proc leaves the text seal off. */
static int ox_data_seal_check(void)
{
    static char maps[OX_MAPS_BYTES];
    static unsigned char phdrs[128 * 56];
    static unsigned char chunk[8192];
    char *cursor = maps, *line, path[1024];
    OX_LIT_BUF(domsg);
    const unsigned char *slot_addr = OX_SEAL_MAC2;
    const unsigned char *text_slot_addr = OX_TEXT_SEAL_MAC;
    FILE *file;
    unsigned char ehdr[64];
    uint64_t slot_off = 0, text_slot_off = 0;
    int have_slot = 0, have_text_slot = 0, bad = 0;
    unsigned int i;
    sha256_ctx inner, outer;
    unsigned char key[32], pad[64], ipad[64], opad[64], mac[32], le8[8];

    uint64_t self_map_start = 0, self_file_base = 0;

    if (ox_read_file(ox_path_maps(), maps, sizeof(maps)) == 0) return 0;
    path[0] = '\0';
    while ((line = ox_next_line(&cursor)) != NULL) {
        const char *p = line;
        unsigned long start, end;
        int field;
        size_t n;
        if (ox_hex64(&p, &start) != 0 || *p != '-') continue;
        ++p;
        if (ox_hex64(&p, &end) != 0 || *p != ' ') continue;
        ++p;
        if ((uintptr_t)&ox_data_seal_check < (uintptr_t)start ||
            (uintptr_t)&ox_data_seal_check >= (uintptr_t)end)
            continue;
        for (field = 0; field < 4; ++field) {
            while (*p == ' ') ++p;
            if (field == 1) {   /* the mapping's file offset */
                unsigned long moff = 0;
                if (ox_hex64(&p, &moff) == 0) self_file_base = moff;
            }
            while (*p && *p != ' ' && *p != '\n') ++p;
        }
        self_map_start = start;
        while (*p == ' ') ++p;
        for (n = 0; p[n] && p[n] != '\n' && n + 1 < sizeof(path); ++n) path[n] = p[n];
        path[n] = '\0';
        break;
    }
    if (!path[0]) return 0;
    {
        size_t n = strlen(path);
        OX_LIT_BUF(gone_buf);
        const char *gone = OX_LIT(gone_buf, OX_S_DELETED, " (deleted)");
        if (n > strlen(gone) && strcmp(path + n - strlen(gone), gone) == 0) return 0;
    }
    file = ox_fopen_rb(path);
    if (!file) return 0;
    if (fread(ehdr, 1, sizeof(ehdr), file) != sizeof(ehdr) ||
        ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F' || ehdr[4] != 2) {
        fclose(file);
        return 0;
    }
    {
        uint64_t phoff = ox_rd64_le(ehdr + 32);
        unsigned int phentsize = ehdr[54] | (ehdr[55] << 8);
        unsigned int phnum = ehdr[56] | (ehdr[57] << 8);
        if (phentsize != 56 || phnum == 0 || phnum > 128) {
            fclose(file);
            return 0;
        }
        if (fseek(file, (long)phoff, SEEK_SET) != 0 ||
            fread(phdrs, 56, phnum, file) != phnum) {
            fclose(file);
            return 0;
        }
        {
            /* p_vaddr is relative to the load bias. Recover it exactly: this
             * function's runtime address and its file offset (from the same
             * /proc/self/maps line) pin its link-time vaddr through the segment
             * that holds that file range, and bias = runtime - link. */
            uint64_t bias = 0;
            int have_bias = 0;
            const unsigned char *self_addr = (const unsigned char *)&ox_data_seal_check;
            for (i = 0; i < phnum; ++i) {
                const unsigned char *ph = phdrs + (size_t)i * 56;
                uint64_t off = ox_rd64_le(ph + 8), filesz = ox_rd64_le(ph + 32);
                uint64_t self_file_off = self_file_base + ((uint64_t)(uintptr_t)self_addr - self_map_start);
                if (load32_le(ph) == 1 && self_file_off >= off && self_file_off < off + filesz) {
                    uint64_t link_self = ox_rd64_le(ph + 16) + (self_file_off - off);
                    bias = (uint64_t)(uintptr_t)self_addr - link_self;
                    have_bias = 1;
                }
            }
            if (!have_bias) {
                fclose(file);
                return 0;
            }
            for (i = 0; i < phnum; ++i) {
                const unsigned char *ph = phdrs + (size_t)i * 56;
                uint64_t vaddr = ox_rd64_le(ph + 16), memsz = ox_rd64_le(ph + 40);
                uint64_t slot_rel = (uint64_t)(uintptr_t)slot_addr - bias;
                uint64_t text_rel = (uint64_t)(uintptr_t)text_slot_addr - bias;
                if (load32_le(ph) == 1 && slot_rel >= vaddr && slot_rel < vaddr + memsz) {
                    slot_off = ox_rd64_le(ph + 8) + (slot_rel - vaddr);
                    have_slot = 1;
                }
                if (load32_le(ph) == 1 && text_rel >= vaddr && text_rel < vaddr + memsz) {
                    text_slot_off = ox_rd64_le(ph + 8) + (text_rel - vaddr);
                    have_text_slot = 1;
                }
            }
        }
        if (!have_slot || !have_text_slot) {
            fclose(file);
            return 0;
        }
        memcpy(key, ox_secret(), 32);
        ox_wipe(pad, sizeof(pad));
        memcpy(pad, key, 32);
        for (i = 0; i < 64; ++i) {
            ipad[i] = (unsigned char)(pad[i] ^ 0x36);
            opad[i] = (unsigned char)(pad[i] ^ 0x5c);
        }
        sha256_init(&inner);
        sha256_update(&inner, ipad, sizeof(ipad));
        sha256_update(&inner, (const unsigned char *)OX_LIT(domsg, OX_S_DOM_DATA, "OXDATA"), 6);
        for (i = 0; i < phnum; ++i) {
            const unsigned char *ph = phdrs + (size_t)i * 56;
            uint64_t off = ox_rd64_le(ph + 8), filesz = ox_rd64_le(ph + 32), done = 0;
            int b;
            if (load32_le(ph) != 1 || (load32_le(ph + 4) & 1u)) continue;   /* PT_LOAD, !PF_X */
            ox_wipe(le8, sizeof(le8));
            for (b = 0; b < 8; ++b) {
                le8[b] = (unsigned char)(filesz & 0xff);
                filesz >>= 8;
            }
            sha256_update(&inner, le8, sizeof(le8));
            filesz = ox_rd64_le(ph + 32);
            if (fseek(file, (long)off, SEEK_SET) != 0) {
                fclose(file);
                return 0;
            }
            while (done < filesz) {
                size_t want = sizeof(chunk), got, j;
                if (filesz - done < want) want = (size_t)(filesz - done);
                got = fread(chunk, 1, want, file);
                if (got == 0) {
                    fclose(file);
                    return 0;
                }
                for (j = 0; j < got; ++j) {
                    uint64_t at = off + done + j;
                    if ((at >= slot_off && at < slot_off + 32) ||
                        (at >= text_slot_off && at < text_slot_off + 32))
                        chunk[j] = 0;
                }
                sha256_update(&inner, chunk, got);
                done += got;
            }
        }
        sha256_final(&inner, mac);
        sha256_init(&outer);
        sha256_update(&outer, opad, sizeof(opad));
        sha256_update(&outer, mac, 32);
        sha256_final(&outer, mac);
    }
    fclose(file);
    ox_wipe(key, sizeof(key));
#if defined(OX_VM_INC)
    /* Same core as the text seal above: one program, both digests. */
    {
        unsigned char expect[32];
        for (i = 0; i < 32; ++i)
            expect[i] = (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i));
        bad = ox_vm_seal_cmp(mac, expect, sizeof(expect)) == 1 ? 0 : 1;
        ox_wipe(expect, sizeof(expect));
    }
#else
    for (i = 0; i < 32; ++i)
        bad |= (unsigned char)(OX_SEAL_MAC2[i] ^ ox_seal_mask2((unsigned int)i)) ^ mac[i];
#endif
    return bad == 0 ? 0 : -1;
}
#  endif
#endif

static int ox_text_capture(void)
{
    unsigned char mac[32];
    unsigned int i, k, slices;
    int j;

    if (ox_text_bounds(&g_text_base, &g_text_len) != 0 ||
        g_text_len < OX_TEXT_SLICE) {
        g_text_ready = -1;
        return 0;
    }
#ifdef OX_TEXT_SEAL
    /* Before anything else: is this the file the build sealed? */
    if (ox_text_seal_check(g_text_base, g_text_len) != 0) {
        g_text_ready = -1;
        return -1;
    }
#  ifdef OX_SEAL_DATA
    if (ox_data_seal_check() != 0) {
        g_text_ready = -1;
        return -1;
    }
#  endif
#endif
    slices = (unsigned int)(g_text_len / OX_TEXT_SLICE);
    g_text_stride = slices <= OX_TEXT_SLICES ? 1 : (slices + OX_TEXT_SLICES - 1) / OX_TEXT_SLICES;
    g_text_seed = 2166136261u;
    for (j = 0; j < 32; ++j) {
        g_text_seed ^= ox_secret()[j];
        g_text_seed *= 16777619u;
    }
    g_text_seed = ox_text_mix(g_text_seed);
    for (i = 0, k = 0; k < OX_TEXT_SLICES; ++k, i += g_text_stride) {
        if (i >= slices) break;
        ox_text_hmac(k, g_text_base + (size_t)i * OX_TEXT_SLICE, mac);
        for (j = 0; j < 32; ++j)
            g_text_mac[k * 32 + j] = (unsigned char)(mac[j] ^ ox_text_mask(k * 32 + (unsigned int)j));
        g_text_count = k + 1;
    }
    /* Start the round-robin at a slice drawn from the secret, so a sweep is not
     * always "the beginning first": a patch in the tail is found as early as one
     * in the head, and the order is not the same in two builds. */
    g_text_next = g_text_count ? ox_text_mix(g_text_seed) % g_text_count : 0;
    g_text_ready = 1;
    return 0;
}

/* One slice: 0 when it still matches, 1 when it does not. */
static int ox_text_verify_one(void)
{
    unsigned char mac[32];
    unsigned int k = g_text_next;
    unsigned int i = k * g_text_stride;
    int bad = 0, j;

    if (g_text_count == 0) return 0;
    if (i + OX_TEXT_SLICE > g_text_len) { g_text_next = 0; return 0; }
    ox_text_hmac(k, g_text_base + (size_t)i * OX_TEXT_SLICE, mac);
    for (j = 0; j < 32; ++j) {
        if ((unsigned char)(mac[j] ^ ox_text_mask(k * 32 + (unsigned int)j)) !=
            g_text_mac[k * 32 + j]) {
            bad = 1;
            break;
        }
    }
    g_text_next = (k + 1) % g_text_count;
    return bad;
}

static int prologue_hooked(const unsigned char *code)
{
    if (code[0] == 0xCC) return 1;                 /* int3 breakpoint */
    if (code[0] == 0xE9) return 1;                 /* rel32 jmp (inline hook) */
    if (code[0] == 0xEB) return 1;                 /* rel8 jmp */
    if (code[0] == 0xFF && (code[1] == 0x25 || code[1] == 0xE0 || code[1] == 0xE1))
        return 1;                                  /* jmp [rip+x] / jmp rax */
    return 0;
}

#if defined(_WIN32)
/*
 * API hashing.
 *
 * The four functions below used to be imports, and an import table that reads
 * IsDebuggerPresent / CheckRemoteDebuggerPresent / GetThreadContext / OpenThread
 * tells a reader what to look for before one instruction is decoded. They are
 * found at run time now, by walking kernel32's export table and comparing FNV-1a
 * hashes of the export names, so the only names left in the file are the ones
 * every Windows program has (GetModuleHandleA, LoadLibraryA, CloseHandle).
 *
 * This hides the surface, it does not defend it: whoever emulates the module
 * still gets the answers. It removes the sign that says "start here".
 *
 * One name stays and cannot be helped here: `IsDebuggerPresent` is imported by
 * the CRT itself (its invalid-parameter path), and a DLL with a single exported
 * int and no other code imports it too -- measured with the same cl. /GS- does
 * not change that. So the import table of this file still shows that one name;
 * the calls, however, go through the resolved pointers below.
 *
 * The hashes are numbers on purpose -- a name spelled in a string literal is
 * exactly what this is meant to keep out of the binary:
 *   0x694a8c81 IsDebuggerPresent
 *   0x4cfe97c1 CheckRemoteDebuggerPresent
 *   0x85cca27e GetThreadContext
 *   0xd435861d OpenThread
 */
static uint32_t ox_fnv1a(const char *text)
{
    uint32_t h = 2166136261u;
    while (*text) { h ^= (unsigned char)*text++; h *= 16777619u; }
    return h;
}

/* Resolve by hash. A forwarded export (kernel32 forwards most of this to
 * kernelbase) points into the export directory instead of at code, so the
 * forwarder string is followed once: it names another module and another hash,
 * both taken from the image, not from this file. */
static void *ox_export_by_hash(HMODULE module, uint32_t want, int depth)
{
    unsigned char *base = (unsigned char *)module;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    IMAGE_DATA_DIRECTORY dir;
    IMAGE_EXPORT_DIRECTORY *exports;
    DWORD *names, *functions;
    WORD *ordinals;
    DWORD i;

    if (!base || depth > 2) return 0;
    dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return 0;
    exports = (IMAGE_EXPORT_DIRECTORY *)(base + dir.VirtualAddress);
    names = (DWORD *)(base + exports->AddressOfNames);
    ordinals = (WORD *)(base + exports->AddressOfNameOrdinals);
    functions = (DWORD *)(base + exports->AddressOfFunctions);

    for (i = 0; i < exports->NumberOfNames; ++i) {
        const char *name = (const char *)(base + names[i]);
        DWORD rva;
        if (ox_fnv1a(name) != want) continue;
        rva = functions[ordinals[i]];
        if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
            const char *forward = (const char *)(base + rva);
            char dll[64];
            size_t at = 0;
            while (forward[at] && forward[at] != '.' && at + 5 < sizeof(dll)) {
                dll[at] = forward[at];
                ++at;
            }
            if (!forward[at]) return 0;
            dll[at] = '.'; dll[at + 1] = 'd'; dll[at + 2] = 'l'; dll[at + 3] = 'l';
            dll[at + 4] = 0;
            return ox_export_by_hash(LoadLibraryA(dll), want, depth + 1);
        }
        return (void *)(base + rva);
    }
    return 0;
}

typedef struct {
    int loaded;
    BOOL (WINAPI *IsDebuggerPresent)(void);
    BOOL (WINAPI *CheckRemoteDebuggerPresent)(HANDLE, PBOOL);
    BOOL (WINAPI *GetThreadContext)(HANDLE, LPCONTEXT);
    HANDLE (WINAPI *OpenThread)(DWORD, BOOL, DWORD);
} ox_win_api;

static ox_win_api g_api;

static void ox_api_load(void)
{
    HMODULE kernel;
    OX_LIT_BUF(dll);

    if (g_api.loaded) return;
    g_api.loaded = 1;
    kernel = GetModuleHandleA(OX_LIT(dll, OX_S_KERNEL32, "kernel32.dll"));
    if (!kernel) return;
    g_api.IsDebuggerPresent =
        (BOOL (WINAPI *)(void))ox_export_by_hash(kernel, 0x694a8c81u, 0);
    g_api.CheckRemoteDebuggerPresent =
        (BOOL (WINAPI *)(HANDLE, PBOOL))ox_export_by_hash(kernel, 0x4cfe97c1u, 0);
    g_api.GetThreadContext =
        (BOOL (WINAPI *)(HANDLE, LPCONTEXT))ox_export_by_hash(kernel, 0x85cca27eu, 0);
    g_api.OpenThread =
        (HANDLE (WINAPI *)(DWORD, BOOL, DWORD))ox_export_by_hash(kernel, 0xd435861du, 0);
}

/* Phase A, A3: the two Windows imports that used to spell out what the module
 * does with the host. Both are resolved from the module's own export directory
 * by FNV-1a hash -- the same walker ox_api_load() uses -- so the import table
 * names no RNG and no registry call. The hashes are checked against the four
 * names ox_api_load() already resolves (0x694a8c81 IsDebuggerPresent and the
 * three others), which is what makes the two below trustworthy without a
 * Windows toolchain to link against:
 *   0x87ee904c BCryptGenRandom      (bcrypt.dll)
 *   0x57949ea7 RegGetValueA         (advapi32.dll)
 *   0xc05622f1 SystemFunction036    (advapi32.dll, the RtlGenRandom behind the
 *                                   registry-free fallback)
 * A machine where the resolve fails keeps the behaviour it had before this
 * change: no randomness (same as a failed BCryptGenRandom) or the weaker hwid
 * material (volume serial and computer name), never a wrong key. */
typedef BOOL (WINAPI *ox_win_rng_fn)(PVOID, ULONG);
typedef NTSTATUS (WINAPI *ox_win_bcrypt_fn)(PVOID, PUCHAR, ULONG, ULONG);
typedef LONG (WINAPI *ox_win_reg_fn)(HKEY, LPCSTR, LPCSTR, DWORD, PVOID, PVOID, LPDWORD);

static ox_win_bcrypt_fn g_win_bcrypt;
static ox_win_rng_fn g_win_rtl;
static ox_win_reg_fn g_win_reg;
static int g_win_resolved;

static void ox_win_resolve(void)
{
    HMODULE module;
    OX_LIT_BUF(bcrypt_name);
    OX_LIT_BUF(advapi_name);

    if (g_win_resolved) return;
    g_win_resolved = 1;
    module = LoadLibraryA(OX_LIT(bcrypt_name, OX_S_BCRYPT_DLL, "bcrypt.dll"));
    if (module)
        g_win_bcrypt = (ox_win_bcrypt_fn)ox_export_by_hash(module, 0x87ee904cu, 0);
    module = LoadLibraryA(OX_LIT(advapi_name, OX_S_ADVAPI32_DLL, "advapi32.dll"));
    if (!module) return;
    g_win_rtl = (ox_win_rng_fn)ox_export_by_hash(module, 0xc05622f1u, 0);
    g_win_reg = (ox_win_reg_fn)ox_export_by_hash(module, 0x57949ea7u, 0);
}

static int ox_win_random(unsigned char *buf, size_t n)
{
    unsigned long long left = (unsigned long long)n;
    unsigned char *cursor = buf;

    ox_win_resolve();
    /* BCryptGenRandom(NULL, ..., BCRYPT_USE_SYSTEM_PREFERRED_RNG) needs no
     * handle; the function itself is what the import table used to name. */
    while (left > 0) {
        ULONG chunk = left > 0x40000000ull ? 0x40000000UL : (ULONG)left;
        if (g_win_bcrypt) {
            if (g_win_bcrypt(NULL, cursor, chunk, 0x00000002UL) != 0) return -1;
        } else if (g_win_rtl) {
            if (!g_win_rtl(cursor, chunk)) return -1;
        } else {
            return -1;
        }
        cursor += chunk;
        left -= chunk;
    }
    return 0;
}

static LONG ox_win_reg_sz(const char *subkey, const char *value, char *out, DWORD *len)
{
    ox_win_resolve();
    if (!g_win_reg) return -1;
    return g_win_reg(HKEY_LOCAL_MACHINE, subkey, value, RRF_RT_REG_SZ, NULL, out, len);
}

static int hardware_breakpoints(void)
{
    CONTEXT ctx;
    DWORD thread_id = GetCurrentThreadId();
    HANDLE thread;
    int hit;

    ox_api_load();
    /* A function we could not resolve is not a reason to call the machine
     * tampered: same rule as everywhere else, no false positives. */
    if (!g_api.OpenThread || !g_api.GetThreadContext) return 0;
    thread = g_api.OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, thread_id);
    if (!thread) return 0;
    ox_wipe(&ctx, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    hit = g_api.GetThreadContext(thread, &ctx) ? 1 : 0;
    CloseHandle(thread);
    if (!hit) return 0;
    if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return 1;
    if (ctx.Dr6 & 0xFu) return 1;
    if (ctx.Dr7 & 0xFFu) return 1;
    return 0;
}

static int peb_flags(void)
{
#if defined(_WIN64) || defined(__x86_64__)
    unsigned char *teb = (unsigned char *)NtCurrentTeb();
    unsigned char *peb;
    if (!teb) return 0;
    peb = *(unsigned char **)(teb + 0x60);
    if (!peb) return 0;
    if (peb[0x02] != 0) return 1;                       /* PEB->BeingDebugged */
    if ((*(uint32_t *)(peb + 0xBC) & 0x70u) != 0) return 1;  /* NtGlobalFlag */
#endif
    return 0;
}

static int debugger_present(void)
{
    BOOL remote = FALSE;

    ox_api_load();
    if (g_api.IsDebuggerPresent && g_api.IsDebuggerPresent()) return 1;
    if (g_api.CheckRemoteDebuggerPresent &&
        g_api.CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) return 1;
    if (peb_flags()) return 1;
    if (hardware_breakpoints()) return 1;
    return 0;
}
#else
#if !defined(__APPLE__)
#include <sys/prctl.h>
#endif

/* Libraries that only show up when someone attached an instrumentation
 * framework instead of a classic debugger. The plain TracerPid check misses
 * them: Frida and friends inject, then detach the tracer, so the process looks
 * clean while a JS agent is still running in it. */
static int injected_libraries(void)
{
    static const int marks[] = {
        OX_M_NEEDLE_0, OX_M_NEEDLE_1, OX_M_NEEDLE_2, OX_M_NEEDLE_3, OX_M_NEEDLE_4,
        OX_M_NEEDLE_5, OX_M_NEEDLE_6, OX_M_NEEDLE_7, OX_M_NEEDLE_8, OX_M_NEEDLE_9,
        OX_M_NEEDLE_10
    };
    int i, n = (int)(sizeof(marks) / sizeof(marks[0]));

#if defined(__APPLE__)
    /* The dyld image list is the /proc/self/maps twin: every loaded
     * library's path, one per image. */
    uint32_t count = _dyld_image_count(), img;
    for (img = 0; img < count; ++img) {
        const char *name = _dyld_get_image_name(img);
        if (!name) continue;
        for (i = 0; i < n; ++i) {
            if (ox_find(name, ox_mark(marks[i]))) return 1;
        }
    }
    return 0;
#else
    static char maps[OX_MAPS_BYTES];
    char *cursor = maps, *line;
    int hit = 0;

    if (ox_read_file(ox_path_maps(), maps, sizeof(maps)) == 0) return 0;
    while (!hit && (line = ox_next_line(&cursor)) != NULL) {
        for (i = 0; i < n; ++i) {
            if (ox_find(line, ox_mark(marks[i]))) { hit = 1; break; }
        }
    }
    return hit;
#endif
}

/* After the first clean check the process stops being dumpable: a same-uid
 * ptrace attach or a core dump of the decoded prototypes no longer works, and
 * /proc/<pid>/mem of another process stays closed. */
static int drop_dumpable(void)
{
    return ox_drop_dumpable();
}

static int debugger_present(void)
{
#if defined(__APPLE__)
    /* P_TRACED in the proc flags is the sysctl twin of TracerPid. After the
     * first guard PT_DENY_ATTACH should make it unreachable; a tracer that
     * was already attached at load still shows here. */
    struct kinfo_proc info;
    size_t len = sizeof(info);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };
    ox_wipe(&info, sizeof(info));
    if (sysctl(mib, 4, &info, &len, NULL, 0) != 0 || len < sizeof(info)) return 0;
    return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
    static char status[4096];
    long pid;
    if (ox_read_file(ox_path_status(), status, sizeof(status)) == 0) return 0;
    pid = ox_status_number(status, ox_mark(OX_M_TRACER));
    return pid > 0;
#endif
}
#endif

/* ----------------------------------------------------------------- exports */



OX_API uint32_t ox_abi(void) { return OX_ABI; }

/* Unix time after which this build refuses to open the payload, 0 = never. */
OX_API uint32_t ox_build_expires(void) { return OX_BUILD_EXPIRES; }

/* Stable 16-byte machine id: volume serial + computer name on Windows,
 * /etc/machine-id (or the host name) elsewhere. */
/* Fills `out` with the 16-byte machine id.
 *
 * Returns 0 when the id came from a real machine source, 1 when only a fallback
 * was available (a constant when nothing else could be read). The caller can
 * refuse to bind a licence to a fallback id: every machine that fails the same
 * way produces the same 16 bytes, so a token bound to it is bound to nothing.
 * The code stays a number on purpose -- like every other verdict in this module,
 * the failure never leaves C as a message. */
OX_API int ox_hwid(unsigned char *out)
{
    _OX_JUNK(7);
    if (!out) return -1;
    machine_id(out);
    return g_machine_id_strong ? 0 : 1;
}

/*
 * Verify a license token against one build tag. Returns 0 when the token is
 * good, a negative code otherwise (the code is not shown to the user: a failed
 * check only makes ox_open() derive a wrong key).
 */
OX_API int ox_check(const unsigned char *token, size_t n,
                    const unsigned char *tag, size_t tag_n)
{
    int rc = license_valid(token, n, tag, tag_n);
    g_license = (rc == 0) ? 1 : -1;
    g_expiry = (rc == 0) ? load32_le(token + 4) : 0;
    g_ticket = (rc == 0) ? token_ticket(token, n) : 0;
    ox_wipe(g_tag, sizeof(g_tag));
    if (rc == 0) memcpy(g_tag, tag, 8);
    if (rc == 0) g_last_seen = 0;
    return rc;
}

/* Seconds of CPU this process has burned, from clock(), which does not care
 * what the wall clock says. Used by ox_beat() to tell "the script is idle" from
 * "the wall clock has been frozen": a beat is not a timer, it is a checkpoint. */
static uint32_t cpu_seconds(void)
{
    return ox_cpu_seconds();
}

/*
 * Runtime heartbeat. Three things are checked, all of them cheap:
 *
 *   - the lease: a token that expires while the process runs kills the run;
 *   - the delta: the wall clock may not go backwards between two beats. The
 *     old rule allowed five minutes, which is enough to walk around a lease
 *     check; anything beyond a couple of seconds is not a clock adjustment but
 *     a patched clock;
 *   - the freeze: if CPU time keeps advancing while the wall clock stands
 *     still, the wall clock has been stopped. Two clocks are compared, so
 *     freezing one does not freeze the other.
 *
 * A failed beat poisons the key state (g_license = -1), so later ox_open()
 * calls return garbage rather than a usable key: the failure stays silent, as
 * everywhere else in this module.
 */
/* Defined with the lease code below; the beat checks the lease as well. */
static int lease_expired(uint32_t now);

#define OX_BEAT_ROLLBACK 5u     /* seconds a clock may step back */
#define OX_BEAT_FREEZE   2u     /* CPU seconds with a frozen clock */

OX_API int ox_beat(uint32_t now)
{
    if (g_guard < 0) return -1;
    if (g_license < 0) return -1;
    if (now == 0) return 0;
    if (g_license != 0 && g_expiry != 0 && now > g_expiry) {
        /* The licence ran out while the script was running. */
        g_license = -1;
        return -3;
    }
    if (lease_expired(now)) return -5;   /* the lease did, same rule */
    if (g_last_seen != 0 && now + OX_BEAT_ROLLBACK < g_last_seen) {
        g_license = -1;
        return -2;
    }
    if (g_last_seen != 0 && now <= g_last_seen) {
        uint32_t cpu = cpu_seconds();
        if (g_stall_cpu == 0) g_stall_cpu = cpu;
        else if (cpu >= g_stall_cpu + OX_BEAT_FREEZE) {
            g_license = -1;
            return -4;
        }
    } else {
        g_stall_cpu = 0;
        g_last_seen = now;
    }
    if (g_license == 0) return 0;   /* build without a licence token */
    return 0;
}

/* --------------------------------------------------------------- activation */

/*
 * Online activation, opt-in per build (--activate-url). The lease is minted by
 * the vendor's server and carried back as text; nothing in the artifact can
 * produce one, because the MAC key lives only in this binary and in the server.
 *
 * Lease, 76 bytes:
 *   0..2   "LA1"
 *   3      flags (reserved)
 *   4..7   expiry, unix seconds, little endian (0 = never)
 *   8..11  not before, unix seconds, little endian (0 = no lower bound)
 *   12..19 build fingerprint (ties the lease to one artifact)
 *   20..35 machine id (the box the lease was issued for)
 *   36..43 nonce echoed from the request (one activation per nonce)
 *   44..75 HMAC-SHA256(activation key, bytes 0..43)
 *
 * The gate is here, not in Lua: with OX_REQUIRE_ACTIVATION the module refuses
 * to derive a payload key until a lease has been accepted, so a patched loader
 * that skips the exchange ends up with a wrong key instead of a working one.
 */
#define OX_LEASE_LEN 76
/* An Ed25519 signature over the 76-byte lease, carried after it.  A build
 * that carries a public key (OX_BUILD_ED_PUB) refuses a lease without it:
 * the HMAC says "somebody with the shared secret made this", the signature
 * says "the issuer's private key made this". */
#define OX_LEASE_SIG_LEN 64
#define OX_SIGNED_LEASE_LEN (OX_LEASE_LEN + OX_LEASE_SIG_LEN)

static const unsigned char ox_build_pub[32] = OX_BUILD_ED_PUB;

static int ox_has_ed_pub(void)
{
    unsigned char acc = 0;
    int i;
    for (i = 0; i < 32; ++i) acc |= ox_build_pub[i];
    return acc != 0;
}

static void ox_build_ed_pub(unsigned char out[32])
{
    memcpy(out, ox_build_pub, 32);
}

static int g_lease_ok = 0;
static uint32_t g_lease_expiry = 0;
/* The fingerprint the accepted lease named. lease_verify() already refuses a
 * lease for another build; the mount gate checks this copy again. */
static unsigned char g_lease_fp[8];
/* The last moment the accepted lease may be used: its expiry, or the expiry
 * plus the offline grace on the cached path (the loader's start allowance).
 * The mount gate checks this limit and leaves the lease state alone. */
static uint32_t g_lease_limit = 0;
/* LPACT2 secure state: CK, the per-activation key that wraps the payload.
 * Lives in this process only; never written out, never returned to Lua. */
static unsigned char g_ck[32];
static int g_ck_ok = 0;
static uint32_t g_ck_expiry = 0;
/* The activation_id of the accepted secure lease (signed by the server at
 * issuance). It is the HKDF salt of every key derived from CK, so the payload
 * package cannot be opened with a CK from another activation. */
static unsigned char g_lease_id[16];

/* The payload key of this build: what ox_open() derives and what the frames of
 * the package are scrambled with. Kept here so the secure mount can decode in
 * C; the artifact never sees it. */
static uint32_t g_open_key = 0;

static void activation_key(unsigned char out[32])
{
    const char *label = ox_mark(OX_M_ACTIVATE);
    size_t label_n = ox_len(label);
    static const unsigned char tag[8] = OX_BUILD_TAG;
    unsigned char material[32 + 16 + 8];
    size_t n = 0;

    memcpy(material, ox_key(), 32);
    n = 32;
    memcpy(material + n, label, label_n);
    n += label_n;
    memcpy(material + n, tag, 8);
    n += 8;
    sha256(material, n, out);
    ox_wipe(material, sizeof(material));
}

/* Checks shared by the online and the cached path. `limit` is the last moment
 * the lease may be used: the lease expiry, or that minus/plus the grace. */
static int lease_verify(const unsigned char *lease, size_t n, uint32_t now,
                        uint32_t limit, const unsigned char *nonce)
{
    unsigned char key[32], mac[32], hwid[16], pk[32];
    static const unsigned char fp[8] = OX_BUILD_FP;
    uint32_t not_before;

    /* Both wire forms arrive here: 76 bytes (HMAC only) and 140 bytes (the
     * same body plus the issuer's signature). Which one is acceptable is the
     * caller's policy, not this function's: a build with an embedded public
     * key refuses the short form in ox_activate()/ox_activate_cached*(),
     * before this runs -- and in such a build the signature alone decides
     * (see below), because the module secret is per-build and the server
     * cannot mint a MAC for it. */
    if (!lease || (n != OX_LEASE_LEN && n != OX_SIGNED_LEASE_LEN)) return -2;
    if (lease[0] != 'L' || lease[1] != 'A' || lease[2] != '1') return -3;
    /* Byte 3 is reserved: it is signed, so a lease that carries a flag this
     * version does not know was minted for a newer format. Refusing beats
     * ignoring: ignoring a flag called "revoked" would be the last mistake. */
    if (lease[3] != 0) return -3;

    if (ox_has_ed_pub()) {
        /* Signed build: the issuer signature is the authority. It is made
         * with the server's Ed25519 private key (which never enters an
         * artifact) and covers the whole 76-byte body, MAC field included,
         * so a lease cannot be moved to another build/machine/clock by
         * anyone who knows the HMAC key (an operator who has one build)
         * but not the issuer's private key. The MAC check is skipped in
         * this mode -- it could not pass anyway: signed builds carry a
         * PER-BUILD module secret the server has never seen (protect.sh
         * mints a fresh one per artifact, so reversing one build's secret
         * out of its DLL teaches nothing about any other build), while
         * the MAC is minted with the server secret. The server still
         * fills the MAC field for wire compatibility with older modules;
         * here the signature over it is what binds the lease. Only the
         * long form carries a signature; the short form never reaches
         * here in such a build (the caller refuses it first), but a
         * caller that slips through gets -11 rather than a walk past the
         * buffer. */
        if (n != OX_SIGNED_LEASE_LEN) return -11;
        ox_build_ed_pub(pk);
        if (ox_ed25519_verify_ph(lease + OX_LEASE_LEN, lease,
                                 (unsigned long long)OX_LEASE_LEN, pk) != 0) {
            ox_wipe(pk, sizeof(pk));
            return -11;
        }
        ox_wipe(pk, sizeof(pk));
    } else {
        activation_key(key);
        hmac_sha256(key, 32, lease, 44, mac);
        ox_wipe(key, sizeof(key));
        if (!constant_time_equal(mac, lease + 44, 32)) return -4;
        /* A build without a key does not look at the tail of the long
         * form. It cannot tell a signature from random bytes, so the
         * tail is not a reason to refuse: no-key builds keep accepting
         * either shape, as they always have. */
    }

    /* The lease names the artifact it was issued for; the fingerprint comes
     * from this binary, not from the caller, so passing someone else's lease
     * does not work. */
    if (!constant_time_equal(lease + 12, fp, 8)) return -5;

    machine_id(hwid);
    if (!g_machine_id_strong) return -8;
    if (!constant_time_equal(hwid, lease + 20, 16)) return -6;

    /* A lease is honoured in the exchange it was minted for: the server echoes
     * the per-run nonce, so a captured lease cannot be replayed later. The
     * cached path passes no nonce, its lease is meant to be reused. */
    if (nonce && !constant_time_equal(lease + 36, nonce, 8)) return -10;

    not_before = load32_le(lease + 8);
    if (not_before != 0 && now != 0 && now < not_before) return -7;
    if (limit != 0 && now != 0 && (uint64_t)now > (uint64_t)limit) return -8;
    return 0;
}

/*
 * The lease ran out while the process was running.
 *
 * Setting g_lease_ok once and never looking at the expiry again meant "a lease
 * lasts until the process exits", while the document says "a lease lasts as
 * long as it says". The VM calls this on every prototype decode and the loader
 * on every beat, so a long run loses a lease that expired during it -- the same
 * way ox_beat() already does for the licence token.
 *
 * Returns 1 when a lease that used to be good is now past its expiry. `0` means
 * "never expires", so it is not a deadline. The grace is not applied here: it
 * is an offline-start allowance counted by the loader, not permission to run a
 * live process past the end of the lease.
 */
static int lease_expired(uint32_t now)
{
    if (!g_lease_ok) return 0;
    if (g_lease_expiry == 0 || now == 0) return 0;
    if ((uint64_t)now <= (uint64_t)g_lease_expiry) return 0;
    g_lease_ok = 0;
    g_lease_expiry = 0;
    return 1;
}

/* ------------------------------------------------ LPACT2: lease v2, unwrap --
 * The secure-online handshake (docs/activation.md, "LPACT2"). The client makes
 * an ephemeral X25519 key per activation and sends its public half with a
 * 16-byte nonce. The server answers with a signed lease v2 and the CK wrapped
 * under the ECDH secret, and forgets its own ephemeral private key. This code
 * checks the lease, derives the wrap key, verifies the wrap tag BEFORE it
 * unwraps anything (encrypt-then-MAC), and keeps CK in memory only.
 *
 * Lease v2 body, fixed length, every field at a fixed offset (161 bytes):
 *    0  "LA2"           3   magic
 *    3  version = 2     1
 *    4  flags = 0       1   reserved, must be 0
 *    5  expires         4   u32le, unix seconds
 *    9  fingerprint     8   the build this lease is for
 *   17  hwid           16   the machine it is for
 *   33  build digest   32   SHA-256 of the payload blob
 *   65  nonce          16   the client's request nonce
 *   81  activation_id  16   server-minted, per issuance
 *   97  client_pub     32   client ephemeral X25519 public key
 *  129  server_pub     32   server ephemeral X25519 public key
 * then the Ed25519ph signature (64 bytes): 225 bytes in all.
 */
#define OX_LEASE2_BODY 161u
#define OX_LEASE2_SIGNED 225u

static int lease2_verify(const unsigned char *lease, size_t n, uint32_t now,
                         const unsigned char client_pub[32])
{
    unsigned char pk[32], hwid[16];
    static const unsigned char fp[8] = OX_BUILD_FP;
    static const unsigned char digest[32] = OX_BUILD_DIGEST;
    uint32_t expires;

    if (!lease || n != OX_LEASE2_SIGNED) return -2;
    if (!ox_has_ed_pub()) return -2;         /* a secure build is always signed */
    OX_LIT_BUF(la2);
    if (memcmp(lease, OX_LIT(la2, OX_S_LEASE_MAGIC, "LA2"), 3) != 0) return -3;
    if (lease[3] != 2 || lease[4] != 0) return -3;

    ox_build_ed_pub(pk);
    if (ox_ed25519_verify_ph(lease + OX_LEASE2_BODY, lease,
                             (unsigned long long)OX_LEASE2_BODY, pk) != 0) {
        ox_wipe(pk, sizeof(pk));
        return -11;
    }
    ox_wipe(pk, sizeof(pk));

    if (!constant_time_equal(lease + 9, fp, 8)) return -5;
    if (ox_all_zero(digest, 32)) return -7;  /* no digest compiled in: refuse */
    if (!constant_time_equal(lease + 33, digest, 32)) return -7;
    if (!constant_time_equal(lease + 97, client_pub, 32)) return -9;

    machine_id(hwid);
    if (!g_machine_id_strong) return -8;
    if (!constant_time_equal(hwid, lease + 17, 16)) return -6;

    _OX_JUNK(8);
    expires = load32_le(lease + 5);
    _OX_JUNK_IF(9, _OX_JUNK(10));
#if defined(OX_VM_INC)
    /* Phase B, core 3: "expired or not" is a compare and two branches, so it
     * runs in the machine. Both operands are 32-bit (the lease stores the
     * expiry as le32, the caller passes a 32-bit clock), so the 32-bit compare
     * inside the VM is the same one the C line used to do. A fault counts as
     * expired: a damaged blob refuses the lease, it does not extend it. */
    {
        int lapsed = 1;
        if (ox_vm_lease_lapsed(expires, now, &lapsed) != 0 || lapsed) return -8;
    }
#else
    if (expires == 0 || now == 0 || (uint64_t)now > (uint64_t)expires) return -8;
#endif
    return 0;
}

/* info = label || fp || "|" || digest || "|" || client_pub || "|" || server_pub
 * Every variable field is fixed length, so the concatenation is unambiguous. */
static size_t lp2_wrap_info(unsigned char *out, const unsigned char *lease)
{
    OX_LIT_BUF(label);
    const char *lab = OX_LIT(label, OX_S_LP2_WRAP_LABEL, "lua-protect/lpact2/wrap/v1|");
    size_t n = strlen(lab);
    memcpy(out, lab, n);
    memcpy(out + n, lease + 9, 8); n += 8;
    out[n++] = '|';
    memcpy(out + n, lease + 33, 32); n += 32;
    out[n++] = '|';
    memcpy(out + n, lease + 97, 32); n += 32;
    out[n++] = '|';
    memcpy(out + n, lease + 129, 32); n += 32;
    return n;
}

/* Unwrap CK from one LPACT2 reply. On success CK is in g_ck and the lease is
 * accepted (g_lease_ok), so the mount gate opens. On any failure nothing is
 * kept: keys are wiped and the state stays closed.
 *   lease/n         -- the signed lease v2 (225 bytes)
 *   now             -- unix time as the artifact sees it (must be nonzero)
 *   client_priv/pub -- this activation's ephemeral keypair (zeroed by the
 *                      caller after use; we never store them)
 *   wrap_nonce      -- 16 bytes from the reply
 *   wrapped_ck      -- 32 bytes from the reply
 *   wrap_tag        -- 32 bytes from the reply
 * Returns 0, or a negative code: -2 malformed, -3 bad magic/version, -5 wrong
 * fingerprint, -6 wrong machine, -7 wrong digest, -8 expired/clock, -9 not
 * this client's exchange, -11 bad signature, -12 LPACT1 build, -13 bad key
 * exchange (zero or small-order key), -14 wrap tag mismatch. */
OX_API int ox_secure_unwrap(const unsigned char *lease, size_t n, uint32_t now,
                            const unsigned char client_priv[32],
                            const unsigned char client_pub[32],
                            const unsigned char wrap_nonce[16],
                            const unsigned char wrapped_ck[32],
                            const unsigned char wrap_tag[32])
{
    unsigned char shared[32], seed[64], enc_key[32], mac_key[32];
    unsigned char info[27 + 8 + 1 + 32 + 1 + 32 + 1 + 32];
    unsigned char tag_in[16 + OX_LEASE2_BODY + 16 + 32];
    unsigned char tag[32], stream[32], ck[32];
    unsigned char stream_in[19 + 16 + 4];
    size_t info_n;
    int rc;
    OX_LIT_BUF(tag_sep);
    OX_LIT_BUF(stream_sep);

    if (g_guard < 0) return -1;
    if (!lease || !client_priv || !client_pub || !wrap_nonce ||
        !wrapped_ck || !wrap_tag) return -2;
    rc = lease2_verify(lease, n, now, client_pub);
    if (rc != 0) return rc;

    if (ox_x25519(shared, client_priv, lease + 129) != 0) {
        ox_wipe(shared, sizeof(shared));
        return -13;
    }
    info_n = lp2_wrap_info(info, lease);
    /* salt = activation_id (signed in the lease), IKM = the ECDH secret. */
    if (ox_hkdf_sha256(lease + 81, 16, shared, 32, info, info_n, seed, 64) != 0) {
        ox_wipe(shared, sizeof(shared));
        ox_wipe(seed, sizeof(seed));
        return -2;
    }
    ox_wipe(shared, sizeof(shared));
    memcpy(enc_key, seed, 32);
    memcpy(mac_key, seed + 32, 32);
    ox_wipe(seed, sizeof(seed));

    /* Encrypt-then-MAC: the tag covers the signed lease body, the nonce and
     * the wrapped CK. It is checked before any byte of CK is produced. */
    memcpy(tag_in, OX_LIT(tag_sep, OX_S_LP2_WRAP_TAG, "LP2-WRAP-TAG-v1|"), 16);
    memcpy(tag_in + 16, lease, OX_LEASE2_BODY);
    memcpy(tag_in + 16 + OX_LEASE2_BODY, wrap_nonce, 16);
    memcpy(tag_in + 16 + OX_LEASE2_BODY + 16, wrapped_ck, 32);
    hmac_sha256(mac_key, 32, tag_in, sizeof(tag_in), tag);
    if (!constant_time_equal(tag, wrap_tag, 32)) {
        ox_wipe(enc_key, sizeof(enc_key));
        ox_wipe(mac_key, sizeof(mac_key));
        ox_wipe(tag, sizeof(tag));
        return -14;
    }
    ox_wipe(mac_key, sizeof(mac_key));

    /* One 32-byte keystream block: HMAC(enc_key, label || nonce || be32(0)). */
    memcpy(stream_in, OX_LIT(stream_sep, OX_S_LP2_WRAP_STREAM, "LP2-WRAP-STREAM-v1|"), 19);
    memcpy(stream_in + 19, wrap_nonce, 16);
    stream_in[35] = 0; stream_in[36] = 0; stream_in[37] = 0; stream_in[38] = 0;
    hmac_sha256(enc_key, 32, stream_in, sizeof(stream_in), stream);
    {
        size_t i;
        for (i = 0; i < 32; ++i) ck[i] = wrapped_ck[i] ^ stream[i];
    }
    ox_wipe(enc_key, sizeof(enc_key));
    ox_wipe(stream, sizeof(stream));

    memcpy(g_ck, ck, 32);
    ox_wipe(ck, sizeof(ck));
    memcpy(g_lease_id, lease + 81, 16);
    g_ck_ok = 1;
    g_ck_expiry = load32_le(lease + 5);
    g_lease_ok = 1;
    g_lease_expiry = g_ck_expiry;
    g_lease_limit = g_ck_expiry;
    memcpy(g_lease_fp, lease + 9, 8);
    return 0;
}

/* The client's ephemeral keypair for one activation. The private half stays
 * with the caller, who zeroes it after the reply is unwrapped. */
OX_API int ox_secure_keypair(unsigned char priv[32], unsigned char pub[32])
{
    if (g_guard < 0) return -1;
    if (!priv || !pub) return -1;
    return ox_x25519_keypair(priv, pub) == 0 ? 0 : -1;
}

/* A 16-byte nonce from the OS RNG (the request nonce for LPACT2). */
OX_API int ox_secure_nonce(unsigned char out[16])
{
    if (!out) return -1;
    return ox_os_random(out, 16) == 0 ? 0 : -1;
}

/* The mount gate, shared by every mount. Nothing is released to Lua before it
 * passes: a lease that was accepted, is not expired, names this build, and in
 * a secure build comes with a CK that was genuinely unwrapped. Returns 0 or
 * -5. */
static int ox_mount_gate(void)
{
    static const unsigned char fp[8] = OX_BUILD_FP;
    static const unsigned char digest[32] = OX_BUILD_DIGEST;
    uint32_t now = ox_now_seconds();
    if (OX_REQUIRE_ACTIVATION) {
        /* An activation-gated build mounts only behind an accepted lease: a
         * lease that is not expired, names this build, and (secure builds)
         * comes with a CK that was genuinely unwrapped. The limit is the
         * verified one (expiry, plus grace on the cached path), so a cached
         * lease the loader may start on offline still mounts. A lease past
         * its limit is refused here; the state is not cleared, which is
         * lease_expired()'s job on the running path. */
        if (!g_lease_ok) return -5;
        if (g_lease_limit != 0 && (uint64_t)now > (uint64_t)g_lease_limit) return -5;
        if (!constant_time_equal(g_lease_fp, fp, 8)) return -5;
    } else {
        /* No activation compiled in: there is no lease to check, and the
         * nested-stage path depends on it -- stage N+1 is mounted over a
         * compiled-in stage N in a build the user never activation-gated
         * (exactly what the pre-gate code did). The mount is still pinned
         * to this build by the digest/frame checks below it. */
        (void)fp;
    }
#if OX_SECURE_ONLINE
    if (!g_ck_ok) return -5;
    if (g_ck_expiry == 0 || (uint64_t)now > (uint64_t)g_ck_expiry) {
        ox_wipe(g_ck, sizeof(g_ck));
        g_ck_ok = 0;
        return -5;
    }
    if (ox_all_zero(digest, 32)) return -5;
#else
    (void)digest;
#endif
    return 0;
}

/*
 * Accept a lease obtained from the activation server. Returns 0 on success; a
 * failure leaves the module without a grant, which is what ox_open() looks at.
 *   now     -- unix time as the artifact sees it
 *   nonce   -- the 8 bytes this run asked the server for, or NULL to skip
 *   expiry  -- receives the lease expiry (0 = never)
 */
OX_API int ox_activate(const unsigned char *lease, size_t n, uint32_t now,
                       const unsigned char *nonce, uint32_t *expiry)
{
    uint32_t exp;
    int rc;
    if (expiry) *expiry = 0;
#if OX_SECURE_ONLINE
    /* LPACT1 is a bearer lease: a secure build takes only LPACT2 (see
     * ox_secure_unwrap). Refusing here means no fallback exists. */
    return -12;
#endif
    if (g_guard < 0) return -1;
    if (!lease || (n != OX_LEASE_LEN && n != OX_SIGNED_LEASE_LEN)) return -2;
    /* A build that demands signatures does not accept the short form: the
     * length is the first thing an attacker would strip. The verified length
     * is always the signed one; lease_verify() reads exactly that. */
    if (ox_has_ed_pub() && n != OX_SIGNED_LEASE_LEN) return -2;
    exp = load32_le(lease + 4);
    rc = lease_verify(lease, n, now, exp, nonce);
    if (rc != 0) return rc;
    g_lease_ok = 1;
    memcpy(g_lease_fp, lease + 12, 8);
    g_lease_expiry = exp;
    g_lease_limit = exp;
    if (expiry) *expiry = exp;
    return 0;
}

/*
 * Same, for a lease that was cached during an earlier online activation: an
 * unexpired lease is accepted as is, an expired one only within the build's
 * grace window, and never if the clock went backwards since `last_seen` (that
 * is the cheapest way to make an expired lease look fresh).
 */
OX_API int ox_activate_cached(const unsigned char *lease, size_t n, uint32_t now,
                              uint32_t last_seen, uint32_t *expiry)
{
    uint32_t exp, limit;
    int rc;
#if OX_SECURE_ONLINE
    return -12;
#endif
    if (expiry) *expiry = 0;
    if (g_guard < 0) return -1;
    if (!lease || (n != OX_LEASE_LEN && n != OX_SIGNED_LEASE_LEN)) return -2;
    if (ox_has_ed_pub() && n != OX_SIGNED_LEASE_LEN) return -2;
    exp = load32_le(lease + 4);
    limit = exp;
    if (last_seen != 0 && now != 0 && now + 5u < last_seen) return -9;
    if (exp != 0) limit = (uint32_t)((uint64_t)exp + (uint64_t)OX_ACTIVATION_GRACE);
    rc = lease_verify(lease, n, now, limit, (const unsigned char *)0);
    if (rc != 0) return rc;
    g_lease_ok = 1;
    memcpy(g_lease_fp, lease + 12, 8);
    g_lease_expiry = exp;
    g_lease_limit = limit;
    if (expiry) *expiry = exp;
    return 0;
}

/*
 * The offline budget.
 *
 * A cached lease is what makes an artifact start with the network gone, and
 * "gone" used to mean "as often as the user starts it until the lease plus
 * grace runs out": a month of grace was a month of unlimited starts. The count
 * lives in the cache file the loader writes, so the module seals it -- a 16-byte
 * MAC over (lease, epoch, runs) under the activation key. Editing the counter
 * back to 0 therefore does not buy a free start, it makes the cache unreadable
 * and sends the user online once.
 *
 * The cap itself is compiled in (OX_OFFLINE_LIMIT, from --activate-offline), not
 * passed by the caller, for the same reason the grace is: the Lua side of the
 * artifact is the part an attacker gets to rewrite.
 */
static void cache_state_mac(const unsigned char *lease, size_t n,
                            uint32_t runs, uint32_t epoch,
                            unsigned char out[16])
{
    unsigned char key[32], mac[32], buf[OX_LEASE_LEN + 8];
    size_t len = 0;

    if (n > OX_LEASE_LEN) n = OX_LEASE_LEN;
    memcpy(buf, lease, n);
    len = n;
    store32_le(buf + len, runs); len += 4;
    store32_le(buf + len, epoch); len += 4;
    activation_key(key);
    hmac_sha256(key, 32, buf, len, mac);
    ox_wipe(key, sizeof(key));
    memcpy(out, mac, 16);
}

/* Seal a cache state: called by the loader after an online grant (runs = 0) and
 * after it has counted an offline start, before the file is rewritten. */
OX_API int ox_cache_seal(const unsigned char *lease, size_t n, uint32_t runs,
                         uint32_t epoch, unsigned char *out)
{
    if (g_guard < 0) return -1;
    /* Both wire forms are sealed: a build that demands a signature keeps the
     * 140-byte lease in its cache, and sealing only the short one would mean
     * the signed build could never write a cache at all. */
    if (!lease || (n != OX_LEASE_LEN && n != OX_SIGNED_LEASE_LEN) || !out) return -2;
    cache_state_mac(lease, n, runs, epoch, out);
    return 0;
}

/* The cap this module was built with, 0 when it has none. */
OX_API uint32_t ox_offline_limit(void) { return OX_OFFLINE_LIMIT; }

/* The grace this module was built with. The builder compares both numbers with
 * what the artifact asks for: the header says what the run time expects, the
 * module says what it will do, and a stale module is the case where they differ
 * -- silently, before this call existed. */
OX_API uint32_t ox_activation_grace(void) { return OX_ACTIVATION_GRACE; }

/*
 * ox_activate_cached() with the budget: `runs` offline starts have already been
 * paid for, `seal` is the 16 bytes the module produced for (lease, epoch, runs).
 * With OX_OFFLINE_LIMIT == 0 the seal and the count are ignored and this behaves
 * exactly like ox_activate_cached().
 *   -12 -- the cache state is not the one this module sealed
 *   -13 -- the offline budget is spent
 */
OX_API int ox_activate_cached2(const unsigned char *lease, size_t n, uint32_t now,
                               uint32_t last_seen, uint32_t runs,
                               const unsigned char *seal, uint32_t *expiry)
{
    uint32_t exp, limit;
#if OX_SECURE_ONLINE
    return -12;
#endif
    unsigned char mac[16];
    int rc;

    if (expiry) *expiry = 0;
    if (g_guard < 0) return -1;
    if (!lease || (n != OX_LEASE_LEN && n != OX_SIGNED_LEASE_LEN)) return -2;
    if (ox_has_ed_pub() && n != OX_SIGNED_LEASE_LEN) return -2;
    if (OX_OFFLINE_LIMIT != 0) {
        /* The seal covers the signed form, so a short lease cannot dodge it
         * by being the thing that is hashed. */
        if (!seal) return -12;
        cache_state_mac(lease, OX_SIGNED_LEASE_LEN, runs, last_seen, mac);
        if (!constant_time_equal(mac, seal, 16)) return -12;
        if (runs >= OX_OFFLINE_LIMIT) return -13;
    }
    exp = load32_le(lease + 4);
    limit = exp;
    if (last_seen != 0 && now != 0 && now + 5u < last_seen) return -9;
    if (exp != 0) limit = (uint32_t)((uint64_t)exp + (uint64_t)OX_ACTIVATION_GRACE);
    rc = lease_verify(lease, n, now, limit, (const unsigned char *)0);
    if (rc != 0) return rc;
    g_lease_ok = 1;
    memcpy(g_lease_fp, lease + 12, 8);
    g_lease_expiry = exp;
    g_lease_limit = limit;
    if (expiry) *expiry = exp;
    return 0;
}

/* Expiry of the accepted lease, 0 when never or when no lease was accepted. */
OX_API uint32_t ox_lease_until(void) { return g_lease_ok ? g_lease_expiry : 0; }

/* 1 when the lease accepted earlier has run out; the VM asks on every decode.
 * Returns 0 when there is no lease or it never expires. */
OX_API int ox_lease_lapsed(uint32_t now) { return lease_expired(now); }

/* 1 when this module was built for an artifact that requires activation. */
OX_API int ox_require_activation(void) { return OX_REQUIRE_ACTIVATION; }

#if defined(OX_TEST_BUILD)
/* The lease check under a name a test can call.
 *
 * With --native-names the artifact's calls are lp<hex> and a test cannot know
 * them, so this stays under its real name and forwards. It is not a way in:
 * asking whether the lease lapsed changes nothing. Nothing in the tree calls
 * it -- it is here so a test can, which is why it is behind the same switch as
 * the other test entry points: a shipped module does not export it at all. */
OX_API int ox_lease_lapsed_plain(uint32_t now) { return lease_expired(now); }
#endif

/*
 * Per-run nonce for the activation request (8 bytes). It is not a secret, it
 * only has to be unique per run and hard to guess in advance, so the server can
 * tell a fresh exchange from a replayed one. Built from the clocks, an address,
 * a counter and the module secret.
 */
OX_API int ox_activation_nonce(unsigned char *out)
{
    static uint32_t counter = 0;
    unsigned char material[32 + 8 + 8 + 8 + 8];
    unsigned char digest[32];
    uint32_t now = ox_now_seconds();
    uint32_t cpu = cpu_seconds();
    uint64_t addr = (uint64_t)(size_t)&counter;
    size_t n = 0;
    int i;

    if (!out) return -1;
    counter += 1u;
    memcpy(material, ox_key(), 32);
    n = 32;
    for (i = 0; i < 4; ++i) material[n++] = (unsigned char)(now >> (8 * i));
    for (i = 0; i < 4; ++i) material[n++] = (unsigned char)(cpu >> (8 * i));
    for (i = 0; i < 8; ++i) material[n++] = (unsigned char)(addr >> (8 * i));
    for (i = 0; i < 4; ++i) material[n++] = (unsigned char)(counter >> (8 * i));
    sha256(material, n, digest);
    memcpy(out, digest, 8);
    ox_wipe(material, sizeof(material));
    ox_wipe(digest, sizeof(digest));
    return 0;
}

/*
 * Derive the payload key for one release.
 *   salt  — 16 bytes, public (it travels in the artifact)
 *   extra — public per-build mix (runtime digest, host binding, anti-emulator)
 *   out   — receives (KDF(secret, salt) + extra) % M, never zero
 * Returns 0 on success, -1 on bad arguments.
 */
OX_API int ox_open(const unsigned char *salt, size_t salt_len,
                   uint32_t extra, uint32_t *out)
{
    uint32_t k;
    int expired = 0;
    if (!salt || !out || salt_len != 16) return -1;
    k = ox_kdf(salt);
    k = (uint32_t)(((uint64_t)k + (uint64_t)extra + (uint64_t)g_ticket) % OX_MOD);
    g_step_key = step_base_from(salt, salt_len);
    /* Every ox_open() starts the key schedule from the top: token zero, id 1. */
    g_step_chain = 0;
    g_step_next = 1;
    if (OX_BUILD_EXPIRES != 0u && (uint64_t)ox_now_seconds() > (uint64_t)OX_BUILD_EXPIRES)
        expired = 1;
    /* A rejected license does not report anything: it derives a stable but
     * wrong key, so the payload fails exactly like a corrupted build.
     *
     * The guard must have RUN and passed: g_guard != 1 covers a tracer that
     * failed the check (g_guard == -1) and, just as important, a patched
     * loader that deleted the ox_guard() call altogether (g_guard == 0).
     * Without this an attacker could drop the anti-debug call and keep a
     * working key — the check would only be a Lua-level if(). */
    /* Time passes between ox_activate() and the first decode: a lease that is
     * stale by now is not a grant, whatever flag was set earlier. */
    if (g_lease_ok && lease_expired(ox_now_seconds())) {
        /* lease_expired() already cleared the flag; nothing else to do here */
    }
    if (g_license < 0 || g_guard != 1 || g_taint || expired ||
        (OX_REQUIRE_ACTIVATION && !g_lease_ok))
        k = (uint32_t)(((uint64_t)k * 7919u + 104729u) % OX_MOD);
    if (k == 0) k = 1;
    /* The package frames are scrambled with this value (the builder's
     * payload_key, mirrored here): remembering it is what lets
     * ox_secure_payload_mount() unpack them without the artifact ever holding
     * the key. */
    g_open_key = k;
    *out = k;
    return 0;
}

/* Declared here because ox_step() re-runs it; defined below. */
OX_API int ox_guard(void);

/* ------------------------------------------------- loader (payload decode) */
/*
 * The release artifact used to carry a Lua decoder: base64 with a shuffled
 * alphabet, a per-frame xor descrambler, a djb2-style digest and an LZSS
 * unpacker. That was the last readable code in the file and told a static
 * reader the exact payload schema. With --native-loader the same work happens
 * here, so the artifact is data, a handful of calls and nothing else.
 *
 *   blob    — the runtime layers, base64 text of all frames concatenated
 *   sizes   — decoded size of every frame (frame i carries ceil(size/5)*8
 *             symbols of `blob`, exactly like the Lua encoder; a separator
 *             character between symbols does not count)
 *   digests — expected digest of every decoded frame, computed over the
 *             plaintext with `digest_key`
 *   key     — start of the chained xor key; part j+1 uses
 *             key = (key*131 + digests[j]) % 2147483647
 *   out     — caller-provided buffer, used in place: frames are decoded into
 *             it first, then the LZSS stream is expanded inside the same
 *             buffer (expansion only ever writes behind the read cursor)
 *
 * Returns 0 on success, OX_NEED_BUF with *out_len set when `out_cap` is too
 * small (the caller grows the buffer and repeats the call), 1 when the data
 * does not authenticate or the buffer is garbage, -1 on bad arguments.
 */
#define OX_NEED_BUF 2

static uint32_t ox_digest(const unsigned char *p, size_t n, uint32_t key)
{
    uint64_t h = 5381u;
    size_t i;
    for (i = 0; i < n; ++i)
        h = (h * 31u + (uint64_t)p[i] + (uint64_t)key) % (uint64_t)OX_MOD;
    return (uint32_t)h;
}

/* Size of the LZSS output for `n` input bytes, or (size_t)-1 when the stream
 * is malformed. Mirrors __lz() in the Lua runtime byte for byte. */
static size_t ox_lzss_size(const unsigned char *in, size_t n)
{
    size_t i = 0, out = 0;
    while (i < n) {
        unsigned flags = in[i++];
        unsigned mask;
        for (mask = 128u; mask >= 1u && i < n; mask >>= 1) {
            if (flags >= mask) {
                flags -= mask;
                ++i; ++out;                       /* literal */
            } else {
                unsigned b2;
                if (i + 1 >= n) return (size_t)-1;
                b2 = in[i + 1];
                i += 2;
                if (out < (size_t)(in[i - 2] * 16u + (b2 - b2 % 16u) / 16u))
                    return (size_t)-1;
                out += (size_t)(b2 % 16u) + 3u;   /* back reference */
            }
        }
    }
    return out;
}

/* Base64 is case-sensitive: 'A' and 'a' are different symbols, that is where the
 * sixth bit goes. No case folding here, unlike the base32 reader this replaced. */

static int unpack_core(const unsigned char *blob, size_t blob_len,
                       const uint32_t *sizes, size_t frames,
                       const uint32_t *digests,
                       const char *alphabet, size_t alphabet_len,
                       uint32_t key, uint32_t digest_key,
                       unsigned char *out, size_t out_cap,
                       size_t *out_len, uint32_t *blob_digest)
{
    signed char map[256];
    signed char sep = -1;
    size_t i, pos = 0, total = 0, cursor = 0;
    uint32_t k = key;

    if (!blob || !sizes || !digests || !alphabet || !out_len || !blob_digest)
        return -1;
    /* 64 symbols, or 65 where the last character is the separator the builder
       drops between runs (see B64_SEPS in tools/luavm.lua). */
    if ((alphabet_len != 64 && alphabet_len != 65) || frames == 0) return -1;
    if (alphabet_len == 65) sep = (signed char)alphabet[64];

    for (i = 0; i < frames; ++i) total += (size_t)sizes[i];
    if (!out || out_cap < total) { *out_len = total; return OX_NEED_BUF; }

    /* A failed guard must not decode anything: same silent poison as ox_open. */
    if (g_guard != 1) {
        ox_wipe(out, out_cap < 64 ? out_cap : 64);
        return 1;
    }

    /* Case carries information in base64, so the map is keyed by the byte as
       written. A duplicated symbol would make the alphabet ambiguous: reject it
       instead of decoding it into garbage. */
    memset(map, -1, sizeof(map)); /* nosemgrep: c.lang.security.insecure-use-memset -- int sentinel array (-1 = symbol absent), not secret material */
    for (i = 0; i < 64; ++i) {
        unsigned char sym = (unsigned char)alphabet[i];
        if (map[sym] != -1) return -1;
        map[sym] = (signed char)i;
    }

    for (i = 0; i < frames; ++i) {
        size_t want = (size_t)sizes[i];
        size_t groups = (want + 2) / 3;
        size_t g;
        uint32_t x = k % OX_MOD;              /* keystream state for this frame */
        if (x == 0) x = 1;
        for (g = 0; g < groups; ++g) {
            uint32_t v = 0;
            unsigned char bytes[3];
            size_t c;
            for (c = 0; c < 4; ++c) {
                signed char d;
                while (pos < blob_len && sep >= 0 && blob[pos] == (unsigned char)sep)
                    ++pos;
                if (pos >= blob_len) return 1;
                d = map[blob[pos]];
                if (d < 0) return 1;
                ++pos;
                v = v * 64u + (uint32_t)d;
            }
            for (c = 3; c > 0; --c) { bytes[c - 1] = (unsigned char)(v & 0xFFu); v >>= 8; }
            for (c = 0; c < 3 && g * 3 + c < want; ++c) {
                /* xorshift32 stream over the whole key, one step per byte; it
                   restarts for every frame, exactly like the builder's
                   xor_bytes() in tools/luavm.lua. A plain "byte - key % 256"
                   here would make the key an 8-bit mask.
                   Phase B: this loop stays C. Running it in oxvm cost 4.3-5.2x
                   the unpack time, over the phase's budget, so the machine
                   decides the frame below instead -- see ox_vm_frame_auth. */
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                out[cursor++] = (unsigned char)(bytes[c] ^ (unsigned char)(x & 0xFFu));
            }
        }
#if defined(OX_VM_INC)
        /* Core 2: one decision per frame, on the two numbers the C digest and
         * the build's table produced. A fault is a refusal, like a mismatch. */
        if (!ox_vm_frame_auth(ox_digest(out + cursor - want, want, digest_key), digests[i]))
            return 1;
#else
        if (ox_digest(out + cursor - want, want, digest_key) != digests[i]) return 1;
#endif
        k = (uint32_t)(((uint64_t)k * 131u + (uint64_t)digests[i]) % (uint64_t)OX_MOD);
        if (k == 0) k = 1;
    }
    total = cursor;
    *blob_digest = ox_digest(blob, blob_len, digest_key);

    if (total == 0) { *out_len = 0; return 0; }
    if (out[0] != 1) {                       /* stored as-is: drop the tag */
        memmove(out, out + 1, total - 1);
        *out_len = total - 1;
        return 0;
    }
    {
        /* The LZSS stream expands faster than it is consumed, so writing the
         * output over the input would overwrite unread bytes. The caller gives
         * one buffer for both: frames up front, expanded text behind them. */
        unsigned char *dstp;
        size_t src = 1, dst = 0;
        size_t need = ox_lzss_size(out + 1, total - 1);
        if (need == (size_t)-1) return 1;
        if (out_cap < total + need) { *out_len = total + need; return OX_NEED_BUF; }
        dstp = out + total;
        while (src < total) {
            unsigned flags = out[src++];
            unsigned mask;
            for (mask = 128u; mask >= 1u && src < total; mask >>= 1) {
                if (flags >= mask) {
                    flags -= mask;
                    dstp[dst++] = out[src++];
                } else {
                    unsigned b1, b2, len, mv;
                    size_t off, start;
                    if (src + 1 >= total) return 1;
                    b1 = out[src]; b2 = out[src + 1];
                    src += 2;
                    off = (size_t)(b1 * 16u + (b2 - b2 % 16u) / 16u);
                    if (dst < off) return 1;
                    start = dst - off;
                    len = (unsigned)(b2 % 16u) + 3u;
                    for (mv = 0; mv < len; ++mv) dstp[dst++] = dstp[start + mv];
                }
            }
        }
        memmove(out, dstp, dst);
        *out_len = dst;
    }
    return 0;
}

/* --native-loader: the same decoder, driven by data the artifact hands over. */
OX_API int ox_unpack(const unsigned char *blob, size_t blob_len,
                     const uint32_t *sizes, size_t frames,
                     const uint32_t *digests,
                     const char *alphabet, size_t alphabet_len,
                     uint32_t key, uint32_t digest_key,
                     unsigned char *out, size_t out_cap,
                     size_t *out_len, uint32_t *blob_digest)
{
    _OX_JUNK(4);
    _OX_JUNK_IF(5, _OX_JUNK(6));
    return unpack_core(blob, blob_len, sizes, frames, digests, alphabet, alphabet_len,
                       key, digest_key, out, out_cap, out_len, blob_digest);
}

/*
 * --native-runtime: hand back the interpreter this binary was built with.
 *
 * The artifact then carries no interpreter blob at all: the program payload,
 * the module name and a digest -- nothing else. The key of the baked blob is
 * ox_kdf(salt) with a salt that never leaves this binary, so a dumped module is
 * the only way in, and ox_guard() has to pass first (a failed guard returns the
 * poison code without touching the buffer, so even the size stays hidden).
 *
 * The interpreter text is sliced into independently keyed chunks -- the
 * dispatcher slice, then compatibility slices the loader fetches only when
 * the first cold call needs them -- so a process dump never holds the whole
 * interpreter as one compiled text. Slice i's base key derives from slice
 * 0's by a fixed recurrence (mirrored in tools/luavm.lua), because slices
 * are fetched in an order the builder cannot know.
 *
 *   slice       — 0 .. OX_RT_SLICES-1, as baked into the module
 *   out/out_cap — caller buffer, used in place (pass out_cap 0 and out NULL to
 *                 ask for the size: returns OX_NEED_BUF with *out_len set)
 *   out_len     — decoded length of the slice's source
 *   digest      — digest of the whole packed region (every slice concatenated),
 *                 the value the payload key is built from; the artifact compares
 *                 it with its own copy on every fetch
 *
 * Returns 0, OX_NEED_BUF, 1 (guard failed / data did not authenticate), -1 on
 * bad arguments, -2 on a slice this module does not carry, -3 when this module
 * was built without an interpreter.
 */
static uint32_t ox_rt_slice_key(uint32_t base, uint32_t slice)
{
    uint32_t k = base, i;
    for (i = 0; i < slice; ++i) {
        k = (uint32_t)(((uint64_t)k * 131u + (uint64_t)(i * 40503u + 7u)) % (uint64_t)OX_MOD);
        if (k == 0) k = 1;
    }
    return k;
}

OX_API int ox_runtime_chunk(uint32_t slice, unsigned char *out, size_t out_cap,
                            size_t *out_len, uint32_t *digest)
{
#if defined(OX_RT_INC) && OX_RT_INC
    uint32_t whole_dummy;
    int rc;
    if (!out_len || !digest) return -1;
    if (slice >= (uint32_t)OX_RT_SLICES) return -2;
    if (g_guard != 1) {
        if (out && out_cap) ox_wipe(out, out_cap < 64 ? out_cap : 64);
        return 1;
    }
    /* A NULL buffer is a size query: force the capacity down, so the decoder
       takes its "tell me how much" path and cannot write through the pointer. */
    if (!out) out_cap = 0;
    rc = unpack_core((const unsigned char *)g_rt_blob + g_rt_slice_off[slice],
                     g_rt_slice_off[slice + 1] - g_rt_slice_off[slice],
                     g_rt_sizes + g_rt_slice_first[slice],
                     (size_t)g_rt_slice_frames[slice],
                     g_rt_digests + g_rt_slice_first[slice],
                     (const char *)g_rt_alpha, sizeof(g_rt_alpha) - 1,
                     ox_rt_slice_key(ox_kdf(g_rt_salt), slice), g_rt_digest_key,
                     out, out_cap, out_len, &whole_dummy);
    *digest = ox_digest((const unsigned char *)g_rt_blob, sizeof(g_rt_blob) - 1,
                        g_rt_digest_key);
    return rc;
#else
    (void)slice; (void)out; (void)out_cap;
    if (out_len) *out_len = 0;
    if (digest) *digest = 0;
    return -3;
#endif
}

/* Whether this module carries a payload. The builder asks right after the
 * rebuild: a build command that ignored ox_payload.inc would otherwise ship an
 * artifact that cannot start ("native module has no payload"). */
/* State of the build key: 0 = not built yet, 1 = live, -1 = wiped (a reader was
 * detected). Exported so a test can prove the wipe happened; it tells an
 * attacker nothing they could not learn by calling ox_open twice. */
#if defined(OX_TEST_BUILD)
/* Test-only: nothing in the tree ships a call, and a shipped module has no
 * business answering questions about its own key state. -DOX_TEST builds
 * (tests/native.lua) still read it. */
OX_API int ox_secret_state(void)
{
    if (g_secret_state == 0) ox_secret_init();
    return g_secret_state;
}
#endif

#if defined(OX_TEST_BUILD)
/*
 * Test-only switches, compiled in with -DOX_TEST and absent from any release
 * module: force a sensor verdict, and read the material the module would
 * derive from it. tests/native.lua uses these to prove that each sensor
 * lands in its own part of the key, which is the property a single "guard
 * passed" flag cannot have.
 */
OX_API void ox_test_tamper(uint32_t bits) { g_tamper ^= bits; }

OX_API void ox_test_key(unsigned char *out)
{
    if (!out) return;
    memcpy(out, ox_key(), 32);
}

/* Which of the four hashed APIs actually resolved here: bit 0 IsDebuggerPresent,
 * bit 1 CheckRemoteDebuggerPresent, bit 2 GetThreadContext, bit 3 OpenThread.
 * A module that cannot resolve one of them skips that check, and a check that
 * silently skips is worse than no check at all -- the Windows job in CI reads
 * this and expects 0xf. Everywhere else there is nothing to hash. */
OX_API uint32_t ox_test_api_mask(void)
{
#ifdef _WIN32
    ox_api_load();
    return (g_api.IsDebuggerPresent ? 1u : 0u) |
           (g_api.CheckRemoteDebuggerPresent ? 2u : 0u) |
           (g_api.GetThreadContext ? 4u : 0u) |
           (g_api.OpenThread ? 8u : 0u);
#else
    return 0u;
#endif
}
#endif

/*
 * ox_key_tag: four bytes of SHA-256(secret || "LPKT").
 *
 * The builder used to trust a file: it read native/secret.key, built the
 * artifact around that key and assumed the module carried the same one. Two ways
 * that is wrong happen on a normal day -- a module that `make` considered up to
 * date (nothing was rebuilt), and `--native-secret auto`, which rewrites
 * ox_secret.h with a fresh key and leaves secret.key alone. Both end as "bad
 * payload" on the user's machine, after the artifact has shipped.
 *
 * This is the question that can be asked at build time instead: "do you hold the
 * key I built with?" Four bytes of a hash of the secret answer it and give
 * nothing away -- the secret is not recoverable from them, and the module that
 * answers is the module that can already open every artifact of this build.
 */
OX_API uint32_t ox_key_tag(void)
{
    unsigned char buf[32 + 4];
    unsigned char out[32];
    uint32_t tag;

    if (g_secret_state == 0) ox_secret_init();
    /* -1 means a reader was detected and the key was wiped: there is no tag to
     * compare, and pretending otherwise would turn a detection into a mismatch. */
    if (g_secret_state != 1) return 0;
    memcpy(buf, g_secret, 32);
    buf[32] = (unsigned char)'L';
    buf[33] = (unsigned char)'P';
    buf[34] = (unsigned char)'K';
    buf[35] = (unsigned char)'T';
    sha256(buf, sizeof(buf), out);
    tag = ((uint32_t)out[0] << 24) | ((uint32_t)out[1] << 16) |
          ((uint32_t)out[2] << 8) | (uint32_t)out[3];
    return tag;
}

OX_API int ox_has_payload(void)
{
#if defined(OX_PAYLOAD_INC) && OX_PAYLOAD_INC
    return 1;
#else
    return 0;
#endif
}

/*
 * --online-payload: the packed payload arrives over the activation channel
 * instead of being baked in. The artifact fetches the blob from the server
 * after the lease check passes (POST /payload in server/activate_server.py),
 * mounts it here, and ox_frame() then serves frames from memory exactly as
 * the compiled-in path does. The wire layout is the compiled-in layout with
 * a header, so the builder can hand the server the payload as one file:
 *
 *   magic  "LPP1"
 *   u32le  frame count
 *   u32le  payload digest (the same value ox_frames reports)
 *   count * u32le frame lengths
 *   count * u32le frame offsets (from the first payload byte)
 *   payload bytes (the very bytes g_payload_blob would carry)
 *
 * The mount copies: the caller's buffer is wiped right after the call, and a
 * mounted payload must outlive it. Returns 0, -1 bad arguments, -4 malformed
 * blob. Without OX_ONLINE_PAYLOAD there is no mount entry point at all: a
 * module built for embedded payloads cannot be talked into serving a
 * foreign blob, and a mounted blob never overrides a compiled-in one.
 */
#if defined(OX_ONLINE_PAYLOAD) && OX_ONLINE_PAYLOAD
static unsigned char *g_mount = NULL;

static uint32_t ox_rd32le(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

OX_API int ox_payload_mount(const unsigned char *data, size_t len)
{
    static const unsigned char want[32] = OX_BUILD_DIGEST;
    unsigned char got[32];
    if (!data || len < 12) return -1;
    /* Gate first: a blob is not even parsed until a lease for this build has
     * been accepted (and, in a secure build, CK unwrapped). */
    if (ox_mount_gate() != 0) return -5;
    OX_LIT_BUF(lpp1);
    if (memcmp(data, OX_LIT(lpp1, OX_S_PAYLOAD_MAGIC, "LPP1"), 4) != 0) return -4;
    uint32_t count = ox_rd32le(data + 4);
    size_t header = 12 + (size_t)count * 8;
    if (count == 0 || count > 65536 || len < header) return -4;
    size_t total = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t flen = ox_rd32le(data + 12 + (size_t)i * 4);
        uint32_t off = ox_rd32le(data + 12 + (size_t)count * 4 + (size_t)i * 4);
        if (off != total) return -4;
        total += flen;
    }
    if (header + total != len) return -4;
    /* The blob must be the one this build was made with: its SHA-256 is the
     * digest the build compiled in (and the lease signed). A blob from another
     * build fails here, before anything is copied. */
    if (!ox_all_zero(want, 32) || OX_SECURE_ONLINE) {
        sha256(data, len, got);
        if (!constant_time_equal(got, want, 32)) return -7;
    }
    unsigned char *copy = (unsigned char *)malloc(len);
    if (!copy) return -1;
    memcpy(copy, data, len);
    free(g_mount);
    g_mount = copy;
    return 0;
}

/* Serving from the mounted blob. Helpers because ox_frames()/ox_frame() call
 * them both when the mount is the only payload there is (--online-payload)
 * and when it replaces a compiled-in one (nested stages: stage N+1 is
 * mounted over a compiled-in stage N). */
static int ox_mount_frames(uint32_t *count, uint32_t *digest)
{
    if (!count || !digest) return -1;
    if (!g_mount) return -3;
    *count = ox_rd32le(g_mount + 4);
    *digest = ox_rd32le(g_mount + 8);
    return 0;
}

static int ox_mount_frame(uint32_t index, unsigned char *out, size_t out_cap,
                          size_t *out_len)
{
    if (!out_len) return -1;
    if (!g_mount) { *out_len = 0; return -3; }
    uint32_t count = ox_rd32le(g_mount + 4);
    if ((size_t)index >= (size_t)count) return -2;
    const size_t hdr = 12 + (size_t)count * 8;
    const size_t len = ox_rd32le(g_mount + 12 + (size_t)index * 4);
    const size_t off = ox_rd32le(g_mount + 12 + (size_t)count * 4 + (size_t)index * 4);
    if (!out || out_cap < len) {
        *out_len = len;
        return OX_NEED_BUF;
    }
    if (g_guard != 1) {
        ox_wipe(out, out_cap < 64 ? out_cap : 64);
        *out_len = 0;
        return 1;
    }
    memcpy(out, g_mount + hdr + off, len);
    *out_len = len;
    return 0;
}
#endif


/*
 * --secure-online: the payload package, and how it is opened.
 *
 * The builder writes the frames of a secure build into one "LPS2" package and
 * hands that file to the activation server. The artifact carries no frame, no
 * frame key and no alphabet; the package lives on the server (0600, next to the
 * payloads it serves) and reaches the client encrypted under keys derived from
 * CK, the per-activation key ox_secure_unwrap() recovered. Three separate
 * steps guard it, and each fails closed:
 *
 *   1. the wrap tag, over nonce || ciphertext, is checked before a byte is
 *      decrypted (encrypt-then-MAC), so a tampered package costs nothing;
 *   2. the plaintext's SHA-256 must equal the digest compiled into this module
 *      -- the same digest the lease v2 body names and CK is derived from, so a
 *      package from another build, or from another activation, is refused;
 *   3. the frames are unpacked here, with the key ox_open() derived, so Lua
 *      only ever sees the plaintext of the frame it asks for.
 *
 * Package layout (little endian, exactly this many bytes):
 *
 *   "LPS2"                      magic
 *   u32le frames                count, 1 .. 65536
 *   u32le digest_key            the frame digest key (not a secret: it only
 *                               hashes, and the frames themselves need the key
 *                               below)
 *   u32le alphabet_len          64, or 65 with the separator
 *   u32le blob_len              total encoded bytes
 *   u32le payload_sum           the u32 ox_frames() reports
 *   alphabet[alphabet_len]
 *   frames * u32le              length of each frame's base64 text inside
 *                               the blob (separators skipped when decoding)
 *   frames * u32le              length of each frame's body, what the base64
 *                               decodes to (what the artifact knows as __plen)
 *   frames * u32le              digest of each frame's plaintext
 *   blob[blob_len]              the encoded frames, in order
 *
 * The frame key is not in the package: it is ox_open()'s answer, i.e. what the
 * module's embedded secret makes of the build's salt. A package plus a client's
 * CK therefore still does not decode anything -- the module is the third part.
 */
#if defined(OX_SECURE_ONLINE) && OX_SECURE_ONLINE
/* The package magic and its separators are OX_LIT sites at their use sites below,
 * so a --native-literals module carries none of them in .rodata. */
#define OX_PKG_HEAD 24u
#define OX_PKG_MAX ((size_t)64u * 1024u * 1024u)
/* The three wire labels, spelled once: an off-by-one here is a tag that never
 * matches, and sizeof - 1 keeps the length and the text in step. */

static unsigned char *g_pkg_data = NULL;   /* decoded frames, one block */
static size_t g_pkg_data_len = 0;
static uint32_t *g_pkg_off = NULL;
static uint32_t *g_pkg_len = NULL;
static uint32_t g_pkg_count = 0;
static uint32_t g_pkg_sum = 0;
static int g_pkg_ready = 0;

static uint32_t lp2_rd32le(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* HMAC-SHA256 as a stream, so a tag over "label || nonce || ciphertext" costs
 * no copy of the ciphertext (which is the payload, and can be megabytes). */
typedef struct {
    sha256_ctx inner;
    unsigned char opad[64];
} ox_hmac_ctx;

static void ox_hmac_begin(ox_hmac_ctx *c, const unsigned char *key, size_t key_len)
{
    unsigned char block[64];
    size_t i;
    ox_wipe(block, sizeof(block));
    if (key_len > 64) sha256(key, key_len, block);
    else memcpy(block, key, key_len);
    for (i = 0; i < 64; ++i) {
        c->opad[i] = (unsigned char)(block[i] ^ 0x5c);
        block[i] ^= 0x36;
    }
    sha256_init(&c->inner);
    sha256_update(&c->inner, block, 64);
    ox_wipe(block, sizeof(block));
}

static void ox_hmac_feed(ox_hmac_ctx *c, const unsigned char *p, size_t n)
{
    if (n) sha256_update(&c->inner, p, n);
}

static void ox_hmac_end(ox_hmac_ctx *c, unsigned char out[32])
{
    unsigned char inner[32];
    sha256_ctx outer;
    sha256_final(&c->inner, inner);
    sha256_init(&outer);
    sha256_update(&outer, c->opad, 64);
    sha256_update(&outer, inner, 32);
    sha256_final(&outer, out);
    ox_wipe(inner, sizeof(inner));
    ox_wipe(c->opad, sizeof(c->opad));
}

/* one 4-byte big-endian counter, the block index of every stream here */
static void ox_be32(unsigned char out[4], uint32_t v)
{
    out[0] = (unsigned char)(v >> 24);
    out[1] = (unsigned char)(v >> 16);
    out[2] = (unsigned char)(v >> 8);
    out[3] = (unsigned char)v;
}

/* seed = HKDF-SHA256(salt = activation_id, IKM = CK,
 *          info = label || fp || "|" || digest)
 * Every key this file derives from CK is a slice of that seed, and the
 * activation_id salt is what ties it to one issuance: CK and the package of
 * another activation do not mix. */
static int lp2_derive(unsigned char *out, size_t out_len, const char *label,
                      size_t label_len)
{
    static const unsigned char fp[8] = OX_BUILD_FP;
    static const unsigned char digest[32] = OX_BUILD_DIGEST;
    /* label (28) + fp (8) + '|' + digest (32), with room to spare */
    unsigned char info[96];
    size_t n = 0;
    if (label_len + 8 + 1 + 32 > sizeof(info)) return -1;
    memcpy(info, label, label_len); n += label_len;
    memcpy(info + n, fp, 8); n += 8;
    info[n++] = '|';
    memcpy(info + n, digest, 32); n += 32;
    if (ox_hkdf_sha256(g_lease_id, 16, g_ck, 32, info, n, out, out_len) != 0) {
        ox_wipe(info, sizeof(info));
        return -1;
    }
    ox_wipe(info, sizeof(info));
    return 0;
}

/*
 * The proof that the client of an activation is the one asking for the
 * package. The server recomputes CK from the master key and the record it kept
 * for this activation_id, so it can check the tag without ever storing CK:
 *
 *   pkey = HKDF-SHA256(salt = activation_id, IKM = CK, info = pay label)
 *   tag  = HMAC(pkey, "LP2-PAY-REQ-v1|" || activation_id || fp || digest
 *                    || nonce || be32(now))
 *
 * Returns 0, or -1 guard failed, -2 bad arguments, -5 no live CK.
 */
OX_API int ox_secure_pay_auth(const unsigned char nonce[16], uint32_t now,
                              unsigned char tag[32])
{
    static const unsigned char fp[8] = OX_BUILD_FP;
    static const unsigned char digest[32] = OX_BUILD_DIGEST;
    unsigned char pkey[32];
    unsigned char be[4];
    ox_hmac_ctx h;
    if (!nonce || !tag) return -2;
    if (g_guard < 0) return -1;
    /* The gate, not just g_ck_ok: an expired activation must not fetch a
     * package it could no longer mount. */
    if (ox_mount_gate() != 0) return -5;
    OX_LIT_BUF(pay_label);
    const char *pay = OX_LIT(pay_label, OX_S_PKG_LABEL_PAY, "lua-protect/lpact2/pay/v1|");
    if (lp2_derive(pkey, sizeof(pkey), pay, strlen(pay)) != 0) return -2;
    ox_be32(be, now);
    ox_hmac_begin(&h, pkey, sizeof(pkey));
    OX_LIT_BUF(req_label);
    {
        const char *req = OX_LIT(req_label, OX_S_PAY_REQ_LABEL, "LP2-PAY-REQ-v1|");
        ox_hmac_feed(&h, (const unsigned char *)req, strlen(req));
    }
    ox_hmac_feed(&h, g_lease_id, 16);
    ox_hmac_feed(&h, fp, 8);
    ox_hmac_feed(&h, digest, 32);
    ox_hmac_feed(&h, nonce, 16);
    ox_hmac_feed(&h, be, 4);
    ox_hmac_end(&h, tag);
    ox_wipe(pkey, sizeof(pkey));
    return 0;
}

static void ox_pkg_clear(void)
{
    if (g_pkg_data) {
        ox_wipe(g_pkg_data, g_pkg_data_len);
        free(g_pkg_data);
    }
    free(g_pkg_off);
    free(g_pkg_len);
    g_pkg_data = NULL;
    g_pkg_data_len = 0;
    g_pkg_off = NULL;
    g_pkg_len = NULL;
    g_pkg_count = 0;
    g_pkg_sum = 0;
    g_pkg_ready = 0;
}

/* One frame: base64 with this build's alphabet, xorshift32 descramble keyed by
 * the chained frame key, LZSS expand, then the frame digest -- byte for byte
 * what the Lua runtime's __b64/__desc/__unblob/__dig used to do, so a package
 * built for the Lua decoder would still open here (and vice versa). */
static int lp2_frame_open(const unsigned char *b64, size_t n, size_t want,
                          const signed char *map, signed char sep,
                          uint32_t key, uint32_t digest_key, uint32_t digest,
                          unsigned char *out, size_t out_cap, size_t *out_len)
{
    unsigned char *tmp;
    size_t pos = 0, dec = 0, i;
    uint32_t x;
    int rc = -4;

    if (want == 0 || want > OX_PKG_MAX) return -4;
    tmp = (unsigned char *)malloc(want);
    if (!tmp) return -1;
    while (dec < want) {
        uint64_t v = 0;
        int got = 0;
        while (got < 8) {
            unsigned char c;
            signed char d;
            if (pos >= n) break;
            c = b64[pos++];
            if (sep >= 0 && (signed char)c == sep) continue;
            d = map[c];
            if (d < 0) goto done;
            v = v * 64u + (uint64_t)d;
            ++got;
        }
        if (got == 0) goto done;
        while (got < 8) { v *= 64u; ++got; }
        for (i = 0; i < 6 && dec < want; ++i)
            tmp[dec++] = (unsigned char)(v >> (40 - 8 * i));
    }
    /* The descrambler restarts for every frame, exactly like __desc(). */
    x = key % 4294967296u;
    if (x == 0) x = 1;
    {
        size_t plain_len;
        for (i = 0; i < want; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            tmp[i] = (unsigned char)(tmp[i] ^ (unsigned char)(x & 0xFFu));
        }
        /* __unblob(): the first byte says whether the rest is an LZSS stream. */
        if (tmp[0] == 1) {
            size_t need = ox_lzss_size(tmp + 1, want - 1);
            if (need == (size_t)-1) { rc = -4; goto done; }
            plain_len = need;
            if (out_cap < plain_len) { *out_len = plain_len; rc = OX_NEED_BUF; goto done; }
            {
                size_t src = 1, dst = 0;
                while (src < want) {
                    unsigned flags = tmp[src++];
                    unsigned mask;
                    for (mask = 128u; mask >= 1u && src < want; mask >>= 1) {
                        if (flags >= mask) {
                            flags -= mask;
                            out[dst++] = tmp[src++];
                        } else {
                            unsigned b1, b2, len, mv;
                            size_t off, start;
                            if (src + 1 >= want) { rc = -4; goto done; }
                            b1 = tmp[src]; b2 = tmp[src + 1];
                            src += 2;
                            off = (size_t)(b1 * 16u + (b2 - b2 % 16u) / 16u);
                            if (dst < off) { rc = -4; goto done; }
                            start = dst - off;
                            len = (unsigned)(b2 % 16u) + 3u;
                            for (mv = 0; mv < len; ++mv) out[dst++] = out[start + mv];
                        }
                    }
                }
                plain_len = dst;
            }
        } else {
            plain_len = want - 1;
            if (out_cap < plain_len) { *out_len = plain_len; rc = OX_NEED_BUF; goto done; }
            memcpy(out, tmp + 1, plain_len);
        }
        /* __dig(plain, digest_key + index) against the digest the builder
         * stored: a frame that decodes to something else stops the mount. */
        if (ox_digest(out, plain_len, digest_key) != digest) { rc = -7; goto done; }
        *out_len = plain_len;
        rc = 0;
    }
done:
    ox_wipe(tmp, want);
    free(tmp);
    return rc;
}
#endif

#if defined(OX_SECURE_ONLINE) && OX_SECURE_ONLINE
/*
 * Mount one encrypted package. Everything is checked before anything is kept:
 * the gate (lease, clock, CK), the wrap tag, the plaintext digest against
 * OX_BUILD_DIGEST, the package layout, and every frame's own digest. A failure
 * leaves no state behind -- the previous mount, if any, keeps serving, so a
 * refused refresh cannot break a running process.
 *
 *   nonce     -- 16 bytes from the reply (fresh for every package)
 *   tag       -- 32 bytes, HMAC over "LP2-PKG-TAG-v1|" || nonce || ciphertext
 *   ct/ct_len -- the ciphertext body of the reply
 *
 * Returns 0, -1 bad arguments or out of memory, -4 malformed package, -5 gate
 * (no live lease/CK, or ox_open() has not run), -7 digest mismatch, -14 wrap
 * tag mismatch.
 */
OX_API int ox_secure_payload_mount(const unsigned char nonce[16],
                                   const unsigned char tag[32],
                                   const unsigned char *ct, size_t ct_len)
{
    static const unsigned char want[32] = OX_BUILD_DIGEST;
    unsigned char seed[64], enc_key[32], mac_key[32], got[32], ks[32];
    unsigned char be[4];
    unsigned char *plain = NULL;
    signed char map[256];
    signed char sep = -1;
    ox_hmac_ctx h;
    size_t i, pos, blob_len, total;
    uint32_t count, digest_key, alpha_len, sum, need;
    unsigned char *data = NULL;
    uint32_t *off = NULL, *len = NULL;
    size_t head, cursor;
    uint32_t key;
    int rc = -4;

    if (!nonce || !tag || !ct || ct_len == 0 || ct_len > OX_PKG_MAX) return -1;
    if (ox_mount_gate() != 0) return -5;
    if (g_open_key == 0) return -5;        /* ox_open() has not run yet */
    if (ox_all_zero(want, 32)) return -5;  /* no digest compiled in: nothing to check against */
    OX_LIT_BUF(pkg_label);
    const char *pkg = OX_LIT(pkg_label, OX_S_PKG_LABEL_PKG, "lua-protect/lpact2/pkg/v1|");
    if (lp2_derive(seed, sizeof(seed), pkg, strlen(pkg)) != 0) return -2;
    memcpy(enc_key, seed, 32);
    memcpy(mac_key, seed + 32, 32);
    ox_wipe(seed, sizeof(seed));

    /* Encrypt-then-MAC: the tag is over the ciphertext, so nothing is
     * decrypted before it verifies. */
    ox_hmac_begin(&h, mac_key, sizeof(mac_key));
    {
        OX_LIT_BUF(pkg_tag_label);
        const char *pkg_tag = OX_LIT(pkg_tag_label, OX_S_PKG_TAG_LABEL, "LP2-PKG-TAG-v1|");
        ox_hmac_feed(&h, (const unsigned char *)pkg_tag, strlen(pkg_tag));
    }
    ox_hmac_feed(&h, nonce, 16);
    ox_hmac_feed(&h, ct, ct_len);
    ox_hmac_end(&h, got);
    ox_wipe(mac_key, sizeof(mac_key));
    if (!constant_time_equal(got, tag, 32)) {
        ox_wipe(enc_key, sizeof(enc_key));
        ox_wipe(got, sizeof(got));
        return -14;
    }

    /* One HMAC keystream block per 32 bytes, counter in big endian. */
    plain = (unsigned char *)malloc(ct_len);
    if (!plain) { ox_wipe(enc_key, sizeof(enc_key)); return -1; }
    OX_LIT_BUF(pkg_stream_buf);
    const char *pkg_stream =
        OX_LIT(pkg_stream_buf, OX_S_PKG_STREAM_LABEL, "LP2-PKG-STREAM-v1|");
    for (pos = 0; pos < ct_len; pos += 32) {
        size_t take = ct_len - pos < 32 ? ct_len - pos : 32;
        ox_be32(be, (uint32_t)(pos / 32));
        ox_hmac_begin(&h, enc_key, sizeof(enc_key));
        ox_hmac_feed(&h, (const unsigned char *)pkg_stream, strlen(pkg_stream));
        ox_hmac_feed(&h, nonce, 16);
        ox_hmac_feed(&h, be, 4);
        ox_hmac_end(&h, ks);
        for (i = 0; i < take; ++i) plain[pos + i] = (unsigned char)(ct[pos + i] ^ ks[i]);
    }
    ox_wipe(enc_key, sizeof(enc_key));
    ox_wipe(ks, sizeof(ks));

    /* The package must be this build's: its SHA-256 is the digest compiled in,
     * named by the lease, and mixed into CK. Nothing is parsed before this. */
    sha256(plain, ct_len, got);
    if (!constant_time_equal(got, want, 32)) { rc = -7; goto done; }

    if (ct_len < OX_PKG_HEAD) goto done;
    OX_LIT_BUF(pkg_magic);
    if (memcmp(plain, OX_LIT(pkg_magic, OX_S_PKG_MAGIC, "LPS2"), 4) != 0) goto done;
    count = lp2_rd32le(plain + 4);
    digest_key = lp2_rd32le(plain + 8);
    alpha_len = lp2_rd32le(plain + 12);
    blob_len = lp2_rd32le(plain + 16);
    sum = lp2_rd32le(plain + 20);
    if (count == 0 || count > 65536) goto done;
    if (alpha_len != 64 && alpha_len != 65) goto done;
    head = OX_PKG_HEAD + (size_t)alpha_len + (size_t)count * 12;
    if (head > ct_len || blob_len != ct_len - head) goto done;
    total = 0;
    for (i = 0; i < count; ++i) {
        uint32_t tlen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len + i * 4);
        uint32_t blen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len
                                   + (size_t)count * 4 + i * 4);
        if (tlen == 0 || blen == 0) goto done;
        total += tlen;
    }
    if (total != blob_len) goto done;

    /* A duplicated symbol would make the alphabet ambiguous: refuse rather than
     * decode into garbage, same rule as the Lua decoder. */
    memset(map, -1, sizeof(map)); /* nosemgrep: c.lang.security.insecure-use-memset -- int sentinel array (-1 = symbol absent), not secret material */
    for (i = 0; i < 64; ++i) {
        unsigned char sym = plain[OX_PKG_HEAD + i];
        if (map[sym] != -1) goto done;
        map[sym] = (signed char)i;
    }
    if (alpha_len == 65) sep = (signed char)plain[OX_PKG_HEAD + 64];

    off = (uint32_t *)malloc(sizeof(uint32_t) * count);
    len = (uint32_t *)malloc(sizeof(uint32_t) * count);
    if (!off || !len) { rc = -1; goto done; }
    /* A frame expands (LZSS) to more than its encoded length, so the sizes are
     * asked for first: pass one decodes for the digest and the plaintext
     * length, pass two fills the block. */
    cursor = 0;
    key = g_open_key;
    total = 0;
    for (need = 0; need < count; ++need) {
        uint32_t flen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len + (size_t)need * 4);
        uint32_t blen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len
                                   + (size_t)count * 4 + (size_t)need * 4);
        uint32_t fdig = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len
                                   + (size_t)count * 8 + (size_t)need * 4);
        size_t got_len = 0;
        int frc = lp2_frame_open(plain + head + cursor, flen, blen, map, sep,
                                 key, digest_key + need + 1, fdig,
                                 NULL, 0, &got_len);
        if (frc != 0 && frc != OX_NEED_BUF) { rc = frc == -7 ? -7 : -4; goto done; }
        if (got_len > OX_PKG_MAX || total + got_len > OX_PKG_MAX) goto done;
        off[need] = (uint32_t)total;
        len[need] = (uint32_t)got_len;
        total += got_len;
        cursor += flen;
        /* frame i+1 is keyed by the plaintext digest of frame i */
        key = (uint32_t)(((uint64_t)g_open_key + (uint64_t)fdig) % (uint64_t)OX_MOD);
        if (key == 0) key = 1;
    }
    data = (unsigned char *)malloc(total ? total : 1);
    if (!data) { rc = -1; goto done; }
    {
        size_t epos = 0;
        uint32_t k = g_open_key;
        for (need = 0; need < count; ++need) {
            uint32_t flen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len + (size_t)need * 4);
            uint32_t blen = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len
                                       + (size_t)count * 4 + (size_t)need * 4);
            uint32_t fdig = lp2_rd32le(plain + OX_PKG_HEAD + alpha_len
                                       + (size_t)count * 8 + (size_t)need * 4);
            size_t got_len = 0;
            if (lp2_frame_open(plain + head + epos, flen, blen, map, sep, k,
                               digest_key + need + 1, fdig,
                               data + off[need], len[need], &got_len) != 0) goto done;
            if (got_len != len[need]) goto done;
            epos += flen;
            k = (uint32_t)(((uint64_t)g_open_key + (uint64_t)fdig) % (uint64_t)OX_MOD);
            if (k == 0) k = 1;
        }
    }
    rc = 0;
done:
    if (plain) { ox_wipe(plain, ct_len); free(plain); }
    ox_wipe(got, sizeof(got));
    if (rc != 0) {
        if (data) { ox_wipe(data, total); free(data); }
        free(off);
        free(len);
        return rc;
    }
    ox_pkg_clear();
    g_pkg_data = data;
    g_pkg_data_len = total;
    g_pkg_off = off;
    g_pkg_len = len;
    g_pkg_count = count;
    g_pkg_sum = sum;
    g_pkg_ready = 1;
    return 0;
}

/* Serving a decoded frame. Same contract as ox_frame(): out_len first, then
 * the bytes, and a failed guard copies nothing. */
static int ox_pkg_frames(uint32_t *count, uint32_t *digest)
{
    if (!count || !digest) return -1;
    if (!g_pkg_ready) return -3;
    *count = g_pkg_count;
    *digest = g_pkg_sum;
    return 0;
}

static int ox_pkg_frame(uint32_t index, unsigned char *out, size_t out_cap,
                        size_t *out_len)
{
    if (!out_len) return -1;
    if (!g_pkg_ready) { *out_len = 0; return -3; }
    if ((size_t)index >= (size_t)g_pkg_count) return -2;
    if (!out || out_cap < g_pkg_len[index]) {
        *out_len = g_pkg_len[index];
        return OX_NEED_BUF;
    }
    if (g_guard != 1) {
        ox_wipe(out, out_cap < 64 ? out_cap : 64);
        *out_len = 0;
        return 1;
    }
    memcpy(out, g_pkg_data + g_pkg_off[index], g_pkg_len[index]);
    *out_len = g_pkg_len[index];
    return 0;
}
#endif /* OX_SECURE_ONLINE: package mount */

/*
 * --native-payload: the packed payload of this build, handed out one frame at
 * a time.
 *
 * The artifact keeps only what it has to pair with (the frame count and the
 * digest); the bytes stay here. `ox_frame()` returns the text of one frame --
 * base64, scrambled, LZSS-packed exactly as the builder left it -- so the
 * artifact decodes a frame, parses it, drops it, and asks for the next one.
 * Nothing in the process ever holds the whole payload, and a leaked .lua holds
 * no payload at all.
 *
 *   count  -- number of frames this module carries
 *   digest -- digest the builder computed over the whole payload text; the
 *             artifact compares it with its own copy, so an artifact paired
 *             with the module of another build fails instead of running a
 *             different program
 *
 * ox_frames() answers before the guard on purpose: it hands out no payload
 * bytes, and the builder has to be able to ask a module it just rebuilt which
 * payload it carries -- on the build machine, in a process where the guard
 * never ran. "Does this .so hold the build I asked for" is a question about the
 * file, not about the environment.
 *
 * Returns 0, -1 bad arguments, -3 when this module was built without a payload.
 */
OX_API int ox_frames(uint32_t *count, uint32_t *digest)
{
#if defined(OX_SECURE_ONLINE) && OX_SECURE_ONLINE
    /* A secure build has no compiled-in payload: the frames arrive in the
     * package, decoded, and this reports them. */
    if (g_pkg_ready) return ox_pkg_frames(count, digest);
#endif
#if defined(OX_ONLINE_PAYLOAD) && OX_ONLINE_PAYLOAD
    if (g_mount) return ox_mount_frames(count, digest);
#endif
#if defined(OX_PAYLOAD_INC) && OX_PAYLOAD_INC
    if (!count || !digest) return -1;
    *count = (uint32_t)g_payload_count;
    *digest = g_payload_digest;
    return 0;
#elif defined(OX_ONLINE_PAYLOAD) && OX_ONLINE_PAYLOAD
    return ox_mount_frames(count, digest);
#else
    (void)count; (void)digest;
    return -3;
#endif
}

/*
 * The text of one frame. Frames are indexed from zero; the artifact walks them
 * in order, which is also the only order that opens them (the key of a frame is
 * built from the plaintext digest of the one before).
 *
 *   index       -- 0 .. count-1, as ox_frames() reported it
 *   out/out_cap -- caller buffer; pass out NULL (or a short buffer) for a size
 *                  query: returns OX_NEED_BUF with *out_len set and copies
 *                  nothing, so the caller learns the length before allocating
 *   out_len     -- length of the frame text
 *
 * Returns 0, OX_NEED_BUF, 1 (guard failed: nothing is copied, and the first
 * bytes of the caller's buffer are zeroed), -1 bad arguments, -2 index out of
 * range, -3 when this module was built without a payload.
 */
OX_API int ox_frame(uint32_t index, unsigned char *out, size_t out_cap, size_t *out_len)
{
#if defined(OX_SECURE_ONLINE) && OX_SECURE_ONLINE
    /* In a secure build the frames are unpacked here, so this hands out the
     * plaintext the runtime parses -- never the encoded text. */
    if (g_pkg_ready) return ox_pkg_frame(index, out, out_cap, out_len);
#endif
#if defined(OX_ONLINE_PAYLOAD) && OX_ONLINE_PAYLOAD
    if (g_mount) return ox_mount_frame(index, out, out_cap, out_len);
#endif
#if defined(OX_PAYLOAD_INC) && OX_PAYLOAD_INC
    if (!out_len) return -1;
    if ((size_t)index >= (size_t)g_payload_count) return -2;
    const size_t len = (size_t)g_payload_lens[index];
    if (!out || out_cap < len) {
        *out_len = len;
        return OX_NEED_BUF;
    }
    if (g_guard != 1) {
        ox_wipe(out, out_cap < 64 ? out_cap : 64);
        *out_len = 0;
        return 1;
    }
    memcpy(out, g_payload_blob + g_payload_offsets[index], len);
    *out_len = len;
    return 0;
#elif defined(OX_ONLINE_PAYLOAD) && OX_ONLINE_PAYLOAD
    return ox_mount_frame(index, out, out_cap, out_len);
#else
    (void)index; (void)out; (void)out_cap;
    if (out_len) *out_len = 0;
    return -3;
#endif
}

/*
 * --native-num: the numeric regions of one build, executed by this module.
 *
 * A region is a run of the compiled program whose whole effect is arithmetic on
 * numbers and locals: the `for` header, the body of a numeric loop, its trailer.
 * The builder finds them (tools/luavm/numeric.lua), writes them here as a flat
 * op table (native/ox_num.inc) and leaves the same instructions in the payload
 * as the fallback. The artifact enters a region through a NUM instruction, which
 * copies the locals the region touches into a double array, calls ox_num() and
 * copies them back.
 *
 * What this buys is speed and nothing else: the arithmetic of a region stops
 * being Lua source and runs at the C rate instead of the dispatcher's. What it
 * does not buy is secrecy -- the instructions stay in the payload for the
 * fallback, so a reader who decodes the program gains nothing new here. That is
 * the honest half of P2 (docs/native-num.md); the other half is a dispatcher for
 * the whole instruction set, which is a different project.
 *
 * ox_num() is not gated on the guard, deliberately: it hands out no code, only
 * the result of arithmetic the artifact asked for, and the same run is available
 * through the interpreter anyway. A gate here would be theatre -- the guard
 * matters where it changes a key.
 */
#if defined(OX_NUM_INC) && OX_NUM_INC

enum {
    OX_NUM_GETL = 1, OX_NUM_SETL, OX_NUM_CONST, OX_NUM_NEG,
    OX_NUM_ADD, OX_NUM_SUB, OX_NUM_MUL, OX_NUM_DIV,
    OX_NUM_EQ, OX_NUM_NE, OX_NUM_LT, OX_NUM_GT, OX_NUM_LE, OX_NUM_GE,
    OX_NUM_DUP, OX_NUM_SWAP, OX_NUM_POP,
    OX_NUM_REFL, OX_NUM_ASSIGN,
    OX_NUM_JMP, OX_NUM_JMPF,
    OX_NUM_FORINIT, OX_NUM_FORTEST, OX_NUM_FORINC,
    /* Upvalue forms. The module never resolves an upvalue itself: the artifact
     * hands it a flat array of the slots the region touches (locals and
     * upvalues alike), so GETU is GETL on that array. The distinct opcode is
     * kept because the two read different things in the artifact and a table
     * that spelled both GETL would be wrong to reuse. */
    OX_NUM_GETU, OX_NUM_SETU, OX_NUM_REFU,
    /* `%` on two numbers. Lua defines it as a - floor(a/b)*b, which for doubles
     * is fmod() with the sign of the divisor -- not fmod()'s own sign. A zero
     * divisor gives NaN on both sides, so the case needs no guard. */
    OX_NUM_MOD
};
/* Words per op: the opcode, three operands and a branch target. */
#define OX_NUM_WORDS 5
/* Deepest operand stack a region may use. tools/luavm/numeric.lua refuses a
 * deeper one (MAX_DEPTH), so this is a ceiling and not a hint. */
#define OX_NUM_STACK 32
/* How many instructions one call may run before it has to hand control back: a
 * numeric `while true do` loop is a real loop, and without a bound it would spin
 * inside C where the interpreter's step budget cannot see it. 2^30 is about two
 * seconds of this loop at the measured rate -- long enough that a normal numeric
 * loop finishes in one call (which is where the speed comes from, since a region
 * that stops half way is finished by the interpreter and never re-entered), and
 * short enough that a runaway one still returns. */
#define OX_NUM_LIMIT_DEFAULT 1073741824u

/* A value on the region's own stack: a number, a boolean from a comparison, or
 * a reference to a local, which only ASSIGN consumes. */
typedef struct { double num; uint32_t ref; uint32_t kind; } ox_num_val;
enum { OX_NUM_K_NUM = 0, OX_NUM_K_BOOL = 1, OX_NUM_K_REF = 2 };

static uint32_t g_num_ops_plain[OX_NUM_OP_WORDS];
static uint64_t g_num_consts_plain[OX_NUM_CONSTS];
static int g_num_state = 0;                  /* 0 = masked, 1 = decoded */
static uint32_t g_num_runs = 0, g_num_steps = 0;

static uint32_t ox_num_step32(uint32_t x)
{
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x ? x : 0x9E3779B9u;
}

/* tools/luavm.lua masks with the same stream: one step per 32-bit word, seeded
 * from the live secret. A disagreement here would decode a different program
 * and look like a wrong answer rather than a crash, so the builder asks the
 * module for g_num_digest (ox_num_info) and refuses a module from another build. */
static void ox_num_decode(void)
{
    uint32_t state, i;
    if (g_num_state != 0) return;
    g_num_state = 1;
    state = ox_num_step32(ox_kdf(g_num_salt) ^ 0x4E554D31u);
    for (i = 0; i < (uint32_t)OX_NUM_OP_WORDS; ++i) {
        g_num_ops_plain[i] = g_num_ops_masked[i] ^ state;
        state = ox_num_step32(state);
    }
    for (i = 0; i < (uint32_t)OX_NUM_CONSTS; ++i) {
        uint32_t lo = (uint32_t)g_num_consts_masked[i];
        uint32_t hi = (uint32_t)(g_num_consts_masked[i] >> 32);
        lo ^= state; state = ox_num_step32(state);
        hi ^= state; state = ox_num_step32(state);
        g_num_consts_plain[i] = (uint64_t)lo | ((uint64_t)hi << 32);
    }
}

/*
 * Run one region to completion. `values` is the region's own slot array: the
 * artifact filled it from the frame's locals and copies it back afterwards.
 *
 * Returns 0 when the region ran to its end, 2 when `limit` was reached (the
 * caller then throws the local copy away and interprets the region, because a
 * half-run region is not a state the interpreter knows how to resume), 1 for an
 * op this build does not know.
 */
static int ox_num_exec(uint32_t id, double *values, uint32_t limit, uint32_t *ran)
{
    const uint32_t off = g_num_off[id];
    const uint32_t len = g_num_len[id];
    const double *konst = (const double *)g_num_consts_plain + g_num_c_off[id];
    ox_num_val stack[OX_NUM_STACK];
    uint32_t pc = 0, steps = 0;
    int sp = 0;
    double a, b;

    while (pc < len) {
        const uint32_t *op = g_num_ops_plain + (size_t)(off + pc) * OX_NUM_WORDS;
        const uint32_t code = op[0];
        ++pc;
        switch (code) {
        case OX_NUM_GETL:
            stack[sp].num = values[op[1]]; stack[sp].kind = OX_NUM_K_NUM; ++sp; break;
        case OX_NUM_SETL:
            values[op[1]] = stack[--sp].num; break;
        case OX_NUM_GETU:
            stack[sp].num = values[op[1]]; stack[sp].kind = OX_NUM_K_NUM; ++sp; break;
        case OX_NUM_SETU:
            values[op[1]] = stack[--sp].num; break;
        case OX_NUM_CONST:
            stack[sp].num = konst[op[1]]; stack[sp].kind = OX_NUM_K_NUM; ++sp; break;
        case OX_NUM_NEG:
            stack[sp - 1].num = -stack[sp - 1].num; break;
        case OX_NUM_ADD:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = a + b; stack[sp - 1].kind = OX_NUM_K_NUM; break;
        case OX_NUM_SUB:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = a - b; stack[sp - 1].kind = OX_NUM_K_NUM; break;
        case OX_NUM_MUL:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = a * b; stack[sp - 1].kind = OX_NUM_K_NUM; break;
        case OX_NUM_DIV:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = a / b; stack[sp - 1].kind = OX_NUM_K_NUM; break;
        case OX_NUM_MOD:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            {
                double r = fmod(a, b);
                if (r != 0.0 && ((r < 0.0) != (b < 0.0))) r += b;
                stack[sp - 1].num = r;
            }
            stack[sp - 1].kind = OX_NUM_K_NUM; break;
        case OX_NUM_EQ:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a == b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_NE:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a != b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_LT:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a < b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_GT:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a > b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_LE:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a <= b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_GE:
            a = stack[sp - 2].num; b = stack[sp - 1].num; --sp;
            stack[sp - 1].num = (a >= b) ? 1.0 : 0.0; stack[sp - 1].kind = OX_NUM_K_BOOL; break;
        case OX_NUM_DUP:
            stack[sp] = stack[sp - 1]; ++sp; break;
        case OX_NUM_SWAP: {
            ox_num_val t = stack[sp - 1];
            stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = t;
        } break;
        case OX_NUM_POP:
            --sp; break;
        case OX_NUM_REFL:
            stack[sp].kind = OX_NUM_K_REF; stack[sp].ref = op[1]; ++sp; break;
        case OX_NUM_REFU:
            stack[sp].kind = OX_NUM_K_REF; stack[sp].ref = op[1]; ++sp; break;
        case OX_NUM_ASSIGN: {
            /* The interpreter pops the values first and the references after
             * them, then assigns from the last target back to the first, so a
             * repeated target keeps the value written last. Same order here. */
            const uint32_t nt = op[1], ne = op[2];
            double vs[OX_NUM_STACK];
            uint32_t refs[OX_NUM_STACK], i;
            if (nt > OX_NUM_STACK || ne > OX_NUM_STACK) return 1;
            for (i = 1; i <= ne; ++i) vs[i] = stack[sp - i].num;
            sp -= (int)ne;
            for (i = 1; i <= nt; ++i) refs[i] = stack[sp - i].ref;
            sp -= (int)nt;
            for (i = 1; i <= nt; ++i) values[refs[i]] = vs[i];
        } break;
        case OX_NUM_JMP:
            pc = op[1]; break;
        case OX_NUM_JMPF:
            --sp;
            if (stack[sp].num == 0.0) pc = op[1];
            break;
        case OX_NUM_FORINIT: {
            const double step = stack[sp - 1].num;
            const double lim = stack[sp - 2].num;
            const double init = stack[sp - 3].num;
            sp -= 3;
            values[op[1]] = init; values[op[2]] = lim; values[op[3]] = step;
        } break;
        case OX_NUM_FORTEST: {
            const double x = values[op[1]], lim = values[op[2]], step = values[op[3]];
            const int go = (step >= 0 && x <= lim) || (step < 0 && x >= lim);
            if (!go) pc = op[4];
        } break;
        case OX_NUM_FORINC:
            values[op[1]] += values[op[2]]; break;
        default:
            return 1;
        }
        if (++steps > limit) { *ran = steps; g_num_steps += steps; return 2; }
    }
    *ran = steps;
    ++g_num_runs;
    g_num_steps += steps;
    return 0;
}
#endif /* OX_NUM_INC */

/*
 * Which regions this module carries. Like ox_frames(), it answers before the
 * guard: it hands out no code, and the builder has to be able to ask a module it
 * just rebuilt what it holds -- on the build machine, in a process where the
 * guard never ran.
 *
 * Returns 0, -1 bad arguments, -3 when this module was built without regions.
 */
OX_API int ox_num_info(uint32_t *count, uint32_t *digest)
{
#if defined(OX_NUM_INC) && OX_NUM_INC
    if (!count || !digest) return -1;
    *count = (uint32_t)g_num_count;
    *digest = g_num_digest;
    return 0;
#else
    (void)count; (void)digest;
    return -3;
#endif
}

/*
 * Run one numeric region. `values` carries the region's slots in the region's
 * own order (`nslots` of them); the caller copies them back into the frame.
 *
 * `limit` bounds how many instructions one call may run (0 = this build's
 * default). `ran` leaves with the number of instructions executed.
 *
 * Returns 0 when the region ran to its end, 2 when the limit was hit -- the
 * caller must then discard `values` and interpret the region instead, because a
 * half-run region is not a state anything can resume from -- 1 for an unknown
 * op, -1 bad arguments, -2 no such region, -3 no regions in this module.
 */
OX_API int ox_num(uint32_t id, double *values, uint32_t nslots, uint32_t limit,
                 uint32_t *ran)
{
#if defined(OX_NUM_INC) && OX_NUM_INC
    if (!values || !ran) return -1;
    if (id >= (uint32_t)g_num_count) return -2;
    if (nslots < (uint32_t)g_num_s_len[id]) return -1;
    ox_num_decode();
    *ran = 0;
    if (!limit) limit = OX_NUM_LIMIT_DEFAULT;
    return ox_num_exec(id, values, limit, ran);
#else
    (void)id; (void)values; (void)nslots; (void)limit;
    if (ran) *ran = 0;
    return -3;
#endif
}

/* Counters for tests and for tools/bench.lua: how many regions ran and how many
 * instructions they executed. Not a security surface, so no guard here. */
/* Kept shipped, deliberately (Phase A, A2): its only readers are
 * tests/numeric.lua, which loads the module at the path the Makefile builds --
 * moving it under -DOX_TEST would mean those tests compile a module of their
 * own, and the counters are what proves the numeric regions actually ran. It
 * answers two integers and names nothing. */
OX_API int ox_num_stat(uint32_t *runs, uint32_t *steps)
{
#if defined(OX_NUM_INC) && OX_NUM_INC
    if (runs) *runs = g_num_runs;
    if (steps) *steps = g_num_steps;
    return 0;
#else
    if (runs) *runs = 0;
    if (steps) *steps = 0;
    return -3;
#endif
}

/*
 * Key for one prototype's instruction stream. The verdict never reaches Lua:
 * a failed guard yields a wrong key, so the payload decodes to garbage and dies
 * exactly like a corrupted build.
 *
 * The schedule is a state machine, not a lookup. `*out` is used in place: on
 * entry it must hold the token the previous call returned (zero for the first
 * call after ox_open), and it leaves with the key for `index`. Only the id the
 * schedule is waiting for is answered; asking for a later one -- the "walk the
 * ids in a loop" harness, or a dump of one prototype on its own -- gets a key
 * derived from a different base, so the records decode to garbage. A request
 * for an id that was already served is answered again only while the caller
 * still holds the current token: the runtime re-decodes an evicted prototype
 * that way, and it does not move the chain.
 */
OX_API int ox_step(uint32_t index, uint32_t *out)
{
    uint32_t token, key;
    if (!out) return -1;
    token = *out;
    if (g_step_key == 0) { *out = step_mix(0x5EED1234u, index); return 0; }
    if (ox_guard() != 0 || g_license < 0) {
        /* Silently wrong: no flag the caller could branch on. */
        *out = step_mix(g_step_key ^ 0xA5A5A5A5u ^ ox_tamper_word(), index);
        return 0;
    }
    /* The evidence rides along here as well: a step key is not just
     * step_mix(base, index) any more, so a patched guard yields keys that are
     * wrong in their own way rather than one flag's worth of wrong. */
    key = step_mix(g_step_key ^ ox_tamper_word(), index);
    if (index != g_step_next || token != g_step_chain) {
        /* Out of order, replayed or wrong token: a stable, wrong key. The chain
         * is left untouched, so a second attempt with the right token works. */
        *out = step_mix(g_step_key ^ 0x6A09E667u, index + token);
        return 0;
    }
    ++g_step_next;
    g_step_chain = key;
    *out = key;
    return 0;
}

#if defined(_WIN32)
/*
 * Erase the PE headers of the host image after the guard has passed.
 *
 * The headers are the first thing a static reader gets: "This program cannot be
 * run in DOS mode", the section table, the import directory (which names the
 * Lua library and everything else the host pulls in) and often the PDB path. The
 * loader has already mapped the image by then and does not read them again, so
 * zeroing them costs nothing at run time and leaves the file on disk untouched
 * (it does not help against a copy of the disk image, only against a dump of a
 * running process, which is the case this defends).
 *
 * Only the first page is touched: `e_lfanew + sizeof(IMAGE_NT_HEADERS)` is far
 * below 0x1000 for every normal build, and the first section starts after it.
 * The page is made writable with VirtualProtect and restored afterwards, so the
 * change looks like ordinary initialisation rather than a mapping primitive.
 */
static void erase_host_headers(void)
{
    HMODULE host = GetModuleHandleA(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)host;
    IMAGE_NT_HEADERS *nt;
    SIZE_T size;
    DWORD old = 0;

    if (!host || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    nt = (IMAGE_NT_HEADERS *)((unsigned char *)host + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    size = (SIZE_T)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS);
    if (size > 0x1000u) size = 0x1000u;        /* never touch the first section */
    if (!VirtualProtect(host, size, PAGE_READWRITE, &old)) return;
    ox_wipe(host, size);
    VirtualProtect(host, size, old, &old);
    FlushInstructionCache(GetCurrentProcess(), host, size);
}
#endif

/*
 * Reader detection, reported by the artifact.
 *
 * The Lua half of the loader wraps string.dump / debug.getupvalue / sethook /
 * jit.util and calls this when one of them is pointed at the runtime. It cannot
 * undo the dump that was already taken, but it takes the payload key away, so
 * the run that was being read ends as "damaged payload" instead of continuing
 * under the reader. Sticky by design: removing the wrapper afterwards does not
 * clear the flag, and the reason is kept for tools, never compared against.
 */
OX_API void ox_taint(uint32_t reason)
{
    if (!g_taint) g_taint = reason ? reason : 1;
    ox_tamper_add(OX_T_READER);
    ox_secret_wipe();
}
/*
 * Run the anti-debug checks. 0 = clean. Anything else also poisons the key
 * derivation, so the payload stops opening without pointing at the guard.
 */
OX_API int ox_guard(void)
{
    const unsigned char *slots[OX_GUARD_SLOTS];
    int i;

    /* The artifact caught its own code being read: nothing below can change
     * that, and the loop should stop rather than keep decoding. */
    if (g_taint) return -6;

    slots[0] = (const unsigned char *)&ox_abi;
    slots[1] = (const unsigned char *)&ox_open;
    slots[2] = (const unsigned char *)&ox_check;
    slots[3] = (const unsigned char *)&ox_beat;
    slots[4] = (const unsigned char *)&ox_hwid;
    slots[5] = (const unsigned char *)&ox_guard;

    for (i = 0; i < OX_GUARD_SLOTS; ++i) {
        if (prologue_hooked(slots[i])) { ox_tamper_xor(OX_T_PROLOGUE); g_guard = -1; return -1; }
    }
    if (!g_text_known) {
        for (i = 0; i < OX_GUARD_SLOTS; ++i)
            memcpy(g_text_baseline + i * OX_TEXT_WINDOW, slots[i], OX_TEXT_WINDOW);
        g_text_known = 1;
    } else {
        for (i = 0; i < OX_GUARD_SLOTS; ++i) {
            if (memcmp(g_text_baseline + i * OX_TEXT_WINDOW, slots[i], OX_TEXT_WINDOW) != 0) {
                ox_tamper_xor(OX_T_TEXT);
                g_guard = -1;
                return -2;
            }
        }
    }
    /* The six prologues above are the cheap check, run every call; this is the
     * whole executable segment, one 256-byte slice every OX_TEXT_CADENCE calls. */
    if (g_text_ready == 0) {
        if (ox_text_capture() != 0) { ox_tamper_add(OX_T_TEXT); g_guard = -1; return -5; }
    } else if (g_text_ready == 1 && (g_guard_calls % OX_TEXT_CADENCE) == 0) {
        if (ox_text_verify_one()) { ox_tamper_sub(OX_T_TEXT); g_guard = -1; return -5; }
    }
#ifdef OX_TEXT_SEAL
    /* Phase B4: in a sealed build one more 256-byte slice is re-verified on
     * *every* call, not every OX_TEXT_CADENCE calls, so the sweep covers the
     * segment 16x sooner (a slice per call instead of a slice per 16). Same
     * seed, same stride, same round-robin the cadence check above uses.
     *
     * The disagreement is not answered here: it is folded into g_tamper with
     * the same ox_tamper_* the other sensors use, and the punishment is what
     * g_tamper already means everywhere -- every key derived after this point is
     * wrong, so the artifact decodes into garbage. A refusal here would be a
     * new, visible branch for a patcher to find and toggles off; a poisoned key
     * is not a branch at all. A clean process never reaches the body: the slice
     * matches, nothing is folded, and ox_guard returns exactly what it did. */
    if (g_text_ready == 1 && (g_guard_calls % OX_TEXT_CADENCE) != 0) {
        if (ox_text_verify_one()) ox_tamper_xor(OX_T_TEXT);
    }
#endif
    if (debugger_present()) { ox_tamper_xor(OX_T_DEBUGGER); g_guard = -1; return -3; }

    ox_junk_stir();

#if !defined(_WIN32)
    if (g_guard_calls % OX_GUARD_STRIDE == 0) {
        if (injected_libraries()) { ox_tamper_add(OX_T_INJECTED); g_guard = -1; return -4; }
        if (!g_dumpable_dropped) { drop_dumpable(); g_dumpable_dropped = 1; }
    }
#else
    if (g_guard_calls == 0) erase_host_headers();
#endif
    ++g_guard_calls;

    g_guard = 1;
    return 0;
}

/* --------------------------------------------- string key for source builds */

/*
 * A VM build derives its payload key inside the module, but a source build
 * (`--vm off`) has no payload: its literals are the artifact, and the ChaCha
 * key that opens them used to sit in the file as eight words. With
 * --native-lib in source mode the key comes from here instead, so the artifact
 * carries no key material at all -- only salt and calls.
 *
 * Domain-separated from ox_kdf by the counter (same secret, another stream).
 * Poisoned, not rejected, when the guard has not passed: the artifact then
 * builds garbage strings exactly like a corrupted release.
 */
#define OX_STRK_DOMAIN 0x5354524Bu   /* "STRK" */

static void ox_strkey_words(const unsigned char salt[16], uint32_t key[8])
{
    unsigned char block[64];
    int i;
    chacha_block(ox_key(), salt, load32_le(salt + 12) ^ OX_STRK_DOMAIN, block);
    for (i = 0; i < 8; ++i) key[i] = load32_le(block + 4 * i);
    ox_wipe(block, sizeof(block));
}

OX_API uint32_t ox_strkey(const unsigned char *salt, size_t salt_len, uint32_t index)
{
    uint32_t key[8];
    uint32_t word;
    if (index >= 8) return 0u;
    if (!salt || salt_len != 16 || g_guard != 1)
        return 0x9E3779B9u ^ (index * 0x85EBCA6Bu);
    ox_strkey_words(salt, key);
    word = key[index];
    ox_wipe(key, sizeof(key));
    return word;
}

/* ------------------------------------------------------- VM string literals */

/*
 * The interpreter rebuilds a string literal from a masked pool:
 *   out[i] = (pool[off + i] - sel - ((off + i + 1) * 11)) mod 256
 * Doing it here keeps the plaintext out of Lua-level string builders, which is
 * what public dumpers hook (`string.char`, `string.byte`, `table.concat`) --
 * so a hook sees the interpreter work, not the literal. The mask is public by
 * design: this is about where the bytes appear at run time, not about a secret.
 * Gated on the guard having passed, like every other call that produces data.
 */
OX_API int ox_vstr(const unsigned char *pool, size_t pool_len, uint32_t off,
                   uint32_t len, uint32_t sel, unsigned char *out, size_t cap,
                   size_t *written)
{
    size_t i;
    if (written) *written = 0;
    if (g_guard != 1 || g_license < 0) return 1;
    if (!pool || !out) return 2;
    if ((size_t)off + (size_t)len > pool_len) return 2;
    if ((size_t)len > cap) return 2;
    for (i = 0; i < len; ++i) {
        unsigned int mask = (unsigned int)(((size_t)off + i + 1) * 11u) % 256u;
        out[i] = (unsigned char)(((unsigned int)pool[off + i] - sel - mask) & 0xffu);
    }
    if (written) *written = (size_t)len;
    return 0;
}

/* Session-less by design; present so callers can wipe anything they cached. */
#ifdef __cplusplus
}
#endif
