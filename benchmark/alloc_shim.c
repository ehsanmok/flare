/* Heap-allocation census shim for the flare benchmark tree.
 *
 * LD_PRELOAD / DYLD_INSERT_LIBRARIES interposer around the dynamic
 * allocator. It counts allocator *calls*, not bytes: one bump per
 * malloc/calloc/realloc/aligned-alloc call and one per free, plus a
 * running total of allocating calls. The counters live in a small
 * MAP_SHARED file so an out-of-process driver can read them at two
 * quiescent boundaries and take the difference.
 *
 * The Mojo runtime does not route its heap through the libc malloc
 * family: a compiled program obtains memory from the compiler runtime's
 * ``KGEN_CompilerRT_AlignedAlloc`` / ``KGEN_CompilerRT_AlignedFree``.
 * Those two entry points are interposed as well, so a Mojo allocation
 * is counted exactly like a libc one.
 *
 * The shim owns no heap: real entry points are resolved once through
 * dlsym(RTLD_NEXT), and the allocations dlsym itself performs while
 * resolving are served from a fixed static arena. Every wrapper
 * delegates to libc and returns exactly what libc returned.
 *
 * Environment:
 *   FF_ALLOC_SHM  path of a pre-created >=48-byte file (the 6 counters).
 *                 Unset or unreadable leaves the shim inactive.
 *
 * Build:
 *   cc -O2 -shared -fPIC benchmark/alloc_shim.c -o build/alloc-census/alloc_shim.so -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    FF_MALLOC = 0,
    FF_CALLOC = 1,
    FF_REALLOC = 2,
    FF_ALIGNED = 3,
    FF_FREE = 4,
    FF_TOTAL = 5,
    FF_NCOUNTERS = 6
};

static _Atomic uint64_t *g_counters;

static void *(*g_malloc)(size_t);
static void *(*g_calloc)(size_t, size_t);
static void *(*g_realloc)(void *, size_t);
static void (*g_free)(void *);
static int (*g_posix_memalign)(void **, size_t, size_t);
static void *(*g_aligned_alloc)(size_t, size_t);
static void *(*g_memalign)(size_t, size_t);
static void *(*g_valloc)(size_t);
static void *(*g_kgen_alloc)(size_t, size_t);
static void (*g_kgen_free)(void *);

/* Bootstrap arena: dlsym may allocate before the real symbols exist, and
 * an interposer cannot use the allocator it is replacing to set itself
 * up. Static storage, bump-allocated, never returned to any allocator. */
static _Alignas(16) char g_bootstrap[1 << 16];
static _Atomic size_t g_bootstrap_used;

static void bump(int which) {
    _Atomic uint64_t *c = g_counters;
    if (c == NULL)
        return;
    if (which != FF_FREE)
        atomic_fetch_add_explicit(&c[FF_TOTAL], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&c[which], 1, memory_order_relaxed);
}

static int in_bootstrap(const void *p) {
    if (p == NULL)
        return 0;
    const char *q = (const char *)p;
    return q >= g_bootstrap && q < g_bootstrap + sizeof(g_bootstrap);
}

static void *bootstrap_alloc(size_t n) {
    size_t off = atomic_fetch_add_explicit(&g_bootstrap_used, (n + 15) & ~(size_t)15,
                                           memory_order_relaxed);
    if (off + n > sizeof(g_bootstrap))
        return NULL;
    return g_bootstrap + off;
}

/* dlsym itself can reach the interposed allocator, so guard against
 * re-entering resolve() before the symbols are in place. */
static volatile int g_resolving;

static void resolve(void) {
    if (g_malloc != NULL || g_resolving)
        return;
    g_resolving = 1;
    void *(*m)(size_t) = dlsym(RTLD_NEXT, "malloc");
    g_calloc = dlsym(RTLD_NEXT, "calloc");
    g_realloc = dlsym(RTLD_NEXT, "realloc");
    g_free = dlsym(RTLD_NEXT, "free");
    g_posix_memalign = dlsym(RTLD_NEXT, "posix_memalign");
    g_aligned_alloc = dlsym(RTLD_NEXT, "aligned_alloc");
    g_memalign = dlsym(RTLD_NEXT, "memalign");
    g_valloc = dlsym(RTLD_NEXT, "valloc");
    g_kgen_alloc = dlsym(RTLD_NEXT, "KGEN_CompilerRT_AlignedAlloc");
    g_kgen_free = dlsym(RTLD_NEXT, "KGEN_CompilerRT_AlignedFree");
    g_malloc = m; /* published last: g_malloc non-NULL means fully resolved */
    g_resolving = 0;
}

__attribute__((constructor)) static void ff_shim_init(void) {
    const char *path = getenv("FF_ALLOC_SHM");
    if (path == NULL || path[0] == '\0')
        return;
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return;
    void *p = mmap(NULL, FF_NCOUNTERS * sizeof(uint64_t), PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return;
    g_counters = (_Atomic uint64_t *)p;
}

void *malloc(size_t n) {
    resolve();
    bump(FF_MALLOC);
    if (g_malloc == NULL)
        return bootstrap_alloc(n);
    return g_malloc(n);
}

void *calloc(size_t n, size_t sz) {
    resolve();
    bump(FF_CALLOC);
    if (g_calloc == NULL) {
        size_t total = n * sz;
        void *p = bootstrap_alloc(total);
        if (p != NULL)
            memset(p, 0, total);
        return p;
    }
    return g_calloc(n, sz);
}

void *realloc(void *p, size_t n) {
    resolve();
    bump(FF_REALLOC);
    if (g_realloc == NULL || in_bootstrap(p))
        return bootstrap_alloc(n);
    return g_realloc(p, n);
}

void free(void *p) {
    resolve();
    bump(FF_FREE);
    if (g_free == NULL || in_bootstrap(p))
        return;
    g_free(p);
}

int posix_memalign(void **out, size_t align, size_t n) {
    resolve();
    bump(FF_ALIGNED);
    if (g_posix_memalign == NULL)
        return 12; /* ENOMEM */
    return g_posix_memalign(out, align, n);
}

void *aligned_alloc(size_t align, size_t n) {
    resolve();
    bump(FF_ALIGNED);
    if (g_aligned_alloc == NULL)
        return NULL;
    return g_aligned_alloc(align, n);
}

void *memalign(size_t align, size_t n) {
    resolve();
    bump(FF_ALIGNED);
    if (g_memalign == NULL)
        return NULL;
    return g_memalign(align, n);
}

void *valloc(size_t n) {
    resolve();
    bump(FF_ALIGNED);
    if (g_valloc == NULL)
        return NULL;
    return g_valloc(n);
}

/* Mojo's heap entry points (compiler runtime). A compiled Mojo program
 * reaches these instead of the libc family, so count them as aligned
 * allocations; the byte count is irrelevant to this census. */
void *KGEN_CompilerRT_AlignedAlloc(size_t n, size_t alignment) {
    resolve();
    bump(FF_ALIGNED);
    if (g_kgen_alloc == NULL)
        return bootstrap_alloc(n);
    return g_kgen_alloc(n, alignment);
}

void KGEN_CompilerRT_AlignedFree(void *p) {
    resolve();
    bump(FF_FREE);
    if (g_kgen_free == NULL || in_bootstrap(p))
        return;
    g_kgen_free(p);
}
