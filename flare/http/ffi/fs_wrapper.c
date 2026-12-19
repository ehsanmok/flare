/*
 * Tiny libc wrapper for flare's FileServer.
 *
 * Mojo's stdlib registers ``open`` / ``read`` / ``write`` / ``close``
 * with specific external_call signatures; calling those names again
 * from user code produces "existing function with conflicting
 * signature" errors during LLVM lowering. Wrapping them under
 * unique names keeps flare's static-file path independent of the
 * stdlib's internal FFI bindings.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifdef __linux__
#include <sys/inotify.h>
#include <sys/syscall.h>
/* Local copies so older build headers without <linux/openat2.h> or a
 * libc wrapper still compile; the values are the kernel ABI. */
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
struct flare_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
/* Also refuses magic links (/proc/<pid>/fd/..., /proc/self/root). */
#define FLARE_RESOLVE_NO_SYMLINKS 0x04
/* Set once openat2 reports ENOSYS (kernel before 5.6, or seccomp). */
static int flare_fs_no_openat2 = 0;
#endif

int flare_fs_open_rdonly(const char* path) {
    return open(path, O_RDONLY | O_CLOEXEC);
}

int flare_fs_close(int fd) {
    return close(fd);
}

int64_t flare_fs_size(const char* path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    off_t s = lseek(fd, 0, SEEK_END);
    close(fd);
    return (int64_t)s;
}

/* Stat ``path`` and write (mtime_ns, size, ino) into the caller's out
 * pointers for cheap file-change detection (e.g. TLS cert hot-reload).
 * Returns 0 on success, -1 on stat(2) failure. */
int flare_fs_stat_fingerprint(
    const char* path,
    int64_t* out_mtime_ns,
    int64_t* out_size,
    int64_t* out_ino
) {
    if (!path || !out_mtime_ns || !out_size || !out_ino) return -1;
    struct stat st;
    if (stat(path, &st) != 0) return -1;
#if defined(__APPLE__)
    *out_mtime_ns = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL
                  + (int64_t)st.st_mtimespec.tv_nsec;
#else
    *out_mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL
                  + (int64_t)st.st_mtim.tv_nsec;
#endif
    *out_size = (int64_t)st.st_size;
    *out_ino = (int64_t)st.st_ino;
    return 0;
}

/* Read exactly ``n`` bytes at ``offset`` unless EOF comes first. A
 * single read() may return less than asked for, which silently
 * truncated large bodies. Returns the byte count, or -1 on error. */
int64_t flare_fs_pread(int fd, void* buf, size_t n, int64_t offset) {
    size_t done = 0;
    while (done < n) {
        ssize_t got = pread(fd, (char*)buf + done, n - done,
                            (off_t)(offset + (int64_t)done));
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) break;
        done += (size_t)got;
    }
    return (int64_t)done;
}

/* Resolve ``path`` into ``out`` (``cap`` bytes) as realpath(3) does.
 * Returns the length, or -1 when it does not resolve or does not fit. */
int64_t flare_fs_realpath(const char* path, char* out, size_t cap) {
    char buf[PATH_MAX];
    if (realpath(path, buf) == NULL) return -1;
    size_t n = strlen(buf);
    if (n >= cap) return -1;
    memcpy(out, buf, n + 1);
    return (int64_t)n;
}

/* Whether resolved ``real_path`` is ``real_root`` or below it. An empty
 * ``real_root`` (nothing resolved) contains nothing. */
static int flare_fs_under(const char* real_path, const char* real_root) {
    size_t rl = strlen(real_root);
    if (rl == 0) return 0;
    if (strncmp(real_path, real_root, rl) != 0) return 0;
    if (rl > 1 && real_path[rl] != '/' && real_path[rl] != '\0') return 0;
    return 1;
}

/* ``fd`` when it is open on a regular file, with its size and mtime (Unix
 * seconds) written out; otherwise -1, with ``fd`` closed. */
static int flare_fs_regular(int fd, int64_t* size_out, int64_t* mtime_out) {
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    *size_out = (int64_t)st.st_size;
    *mtime_out = (int64_t)st.st_mtime;
    return fd;
}

/* Open ``path`` for serving from ``root``. Returns an fd, or -1 when
 * the file does not exist, is not a regular file (directories used to
 * reach read() and fail with EISDIR, a 500), or resolves -- through
 * any symlink along the way -- to somewhere outside ``root``. On
 * success writes the size and mtime (Unix seconds).
 *
 * ``real_root`` is ``root`` as the caller resolved it earlier, or empty.
 * The request path is resolved on every call. Its prefix ``real_root``
 * is then a symlink-free path, so when it is still the same directory
 * (device and inode) that ``root`` names now, it is realpath(root): the
 * check is the one an uncached resolve makes, for two stat(2) calls
 * instead of a readlink per component. Otherwise (root created, moved
 * or re-pointed since) ``root`` is resolved again. A directory
 * bind-mounted at two places has one inode, so there either place
 * counts as the root; both show the same directory.
 *
 * This is the user-space check ``flare_fs_open_under`` falls back to. */
int flare_fs_open_under_realpath(const char* path, const char* real_root,
                                 const char* root, int64_t* size_out,
                                 int64_t* mtime_out) {
    char real_path[PATH_MAX];
    if (realpath(path, real_path) == NULL) return -1;
    struct stat cached_st, root_st;
    if (!flare_fs_under(real_path, real_root)
        || stat(real_root, &cached_st) != 0 || stat(root, &root_st) != 0
        || cached_st.st_dev != root_st.st_dev
        || cached_st.st_ino != root_st.st_ino) {
        char fresh_root[PATH_MAX];
        if (realpath(root, fresh_root) == NULL) return -1;
        if (!flare_fs_under(real_path, fresh_root)) return -1;
    }
    return flare_fs_regular(open(real_path, O_RDONLY | O_CLOEXEC), size_out,
                            mtime_out);
}

#ifdef __linux__
/* Whether ``rel`` has a ``..`` component. */
static int flare_fs_has_dotdot(const char* rel) {
    for (const char* c = rel; *c; ) {
        if (c[0] == '.' && c[1] == '.' && (c[2] == '/' || c[2] == '\0'))
            return 1;
        while (*c && *c != '/') c++;
        while (*c == '/') c++;
    }
    return 0;
}
#endif

/* Open ``path`` (``root`` followed by the request path) for serving from
 * ``root``, with the result ``flare_fs_open_under_realpath`` gives.
 *
 * On Linux, when the part of ``path`` after ``root`` has no ``..``
 * component, the file is first opened with openat2(RESOLVE_NO_SYMLINKS),
 * which refuses to follow any symlink (magic links included) anywhere in
 * the path. Without a link to follow, ``path`` names a file under the
 * directory ``root`` names, with no gap between check and open, for two
 * syscalls (openat2, fstat) instead of a realpath walk, two stats, open
 * and fstat. Success is final. ENOENT and ENOTDIR are final too: up to
 * the first link both walks visit the same components, so realpath fails
 * the same way. Any other refusal (a link anywhere in the path, the
 * root's own spelling included, no openat2) is no verdict: the realpath
 * check decides, exactly as it did alone, one failed syscall later. One
 * difference: a file under the root whose resolved path is PATH_MAX or
 * longer, which realpath cannot report, is served when a shorter request
 * path reaches it. */
int flare_fs_open_under(const char* path, const char* real_root,
                        const char* root, int64_t* size_out,
                        int64_t* mtime_out) {
#ifdef __linux__
    size_t rl = strlen(root);
    /* A path realpath would refuse for its length stays its call. Only
     * ENOSYS is remembered, so a seccomp profile answering EPERM pays the
     * failed attempt on every open. */
    if (rl > 0 && strlen(path) < PATH_MAX && strncmp(path, root, rl) == 0
        && (path[rl] == '/' || root[rl - 1] == '/')
        && !flare_fs_has_dotdot(path + rl)
        && !__atomic_load_n(&flare_fs_no_openat2, __ATOMIC_RELAXED)) {
        struct flare_open_how how = {O_RDONLY | O_CLOEXEC, 0,
                                     FLARE_RESOLVE_NO_SYMLINKS};
        int fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
        int e = errno;
        if (fd >= 0) return flare_fs_regular(fd, size_out, mtime_out);
        if (e == ENOENT || e == ENOTDIR) return -1;
        if (e == ENOSYS)
            __atomic_store_n(&flare_fs_no_openat2, 1, __ATOMIC_RELAXED);
    }
#endif
    return flare_fs_open_under_realpath(path, real_root, root, size_out,
                                        mtime_out);
}

int flare_fs_access(const char* path) {
    return access(path, F_OK);
}

/* What is at ``path``, without following a final symlink: 0 nothing,
 * 1 a socket (its device and inode written out), 2 anything else, -1
 * any other lstat failure. Used by the UDS listener to tell a stale
 * socket from a live one or from a file that is not a socket at all. */
int flare_fs_lstat_kind(const char* path, uint64_t* dev, uint64_t* ino) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (dev) *dev = (uint64_t)st.st_dev;
    if (ino) *ino = (uint64_t)st.st_ino;
    return S_ISSOCK(st.st_mode) ? 1 : 2;
}

/* ── Thread-local inotify-backed static file cache ─────────────────────────── */

#ifdef __linux__

#define FLARE_FS_CACHE_MAX_BYTES (32u * 1024u * 1024u)
#define FLARE_FS_CACHE_MAX_FILE  (1u * 1024u * 1024u)
#define FLARE_FS_CACHE_SLOTS     1024u
#define FLARE_FS_CACHE_MASK      (FLARE_FS_CACHE_SLOTS - 1u)
#define FLARE_FS_MAX_WATCHES     256u
#define FLARE_FS_INOTIFY_MASK \
    (IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | \
     IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)

struct flare_fs_blob {
    int64_t refcnt;
    size_t len;
    uint8_t bytes[];
};

struct flare_fs_entry {
    char* key;
    uint32_t key_len;
    uint8_t state; /* 0 = empty, 1 = file, 2 = enoent */
    uint8_t cl_len;
    int32_t br_idx; /* -2 = unchecked, -1 = missing, >= 0 = cached slot index */
    int32_t gz_idx; /* -2 = unchecked, -1 = missing, >= 0 = cached slot index */
    uint64_t hash;
    struct flare_fs_blob* blob;
    int64_t size;
    char last_modified[30];
    char content_length[24];
};

void flare_fs_blob_release(void* p) {
    if (!p) return;
    struct flare_fs_blob* b = (struct flare_fs_blob*)p;
    if (__atomic_sub_fetch(&b->refcnt, 1, __ATOMIC_ACQ_REL) == 0) {
        free(b);
    }
}

struct flare_fs_watch {
    char* dir;
    uint32_t dir_len;
    uint64_t hash;
    int wd;
};

struct flare_fs_tls_cache {
    int inotify_fd; /* -2 = uninit, -1 = unavailable, >= 0 = fd */
    int reactor_managed;
    uint32_t count;
    size_t total_bytes;
    uint32_t watch_count;
    uint64_t generation;
    struct flare_fs_watch watches[FLARE_FS_MAX_WATCHES];
    struct flare_fs_entry entries[FLARE_FS_CACHE_SLOTS];
};

static __thread struct flare_fs_tls_cache tls_fs_cache = { -2, 0, 0, 0, 0, 0 };

static inline uint64_t flare_fs_fnv1a(const char* s, size_t n) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

static void flare_fs_format_imf_fixdate(int64_t unix_secs, char out[30]) {
    static const char DAYS[7][3] = {
        {'T','h','u'}, {'F','r','i'}, {'S','a','t'}, {'S','u','n'},
        {'M','o','n'}, {'T','u','e'}, {'W','e','d'}
    };
    static const char MONS[12][3] = {
        {'J','a','n'}, {'F','e','b'}, {'M','a','r'}, {'A','p','r'},
        {'M','a','y'}, {'J','u','n'}, {'J','u','l'}, {'A','u','g'},
        {'S','e','p'}, {'O','c','t'}, {'N','o','v'}, {'D','e','c'}
    };
    int64_t z = unix_secs / 86400;
    int64_t rem = unix_secs % 86400;
    if (rem < 0) { rem += 86400; z -= 1; }
    int dow = (int)((z % 7 + 7) % 7);
    int64_t hh = rem / 3600;
    int64_t mm = (rem % 3600) / 60;
    int64_t ss = rem % 60;

    int64_t zc = z + 719468;
    int64_t era = (zc >= 0 ? zc : zc - 146096) / 146097;
    uint64_t doe = (uint64_t)(zc - era * 146097);
    uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint64_t mp = (5 * doy + 2) / 153;
    uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) y += 1;

    out[0] = DAYS[dow][0]; out[1] = DAYS[dow][1]; out[2] = DAYS[dow][2];
    out[3] = ','; out[4] = ' ';
    out[5] = (char)('0' + d / 10); out[6] = (char)('0' + d % 10);
    out[7] = ' ';
    out[8] = MONS[m - 1][0]; out[9] = MONS[m - 1][1]; out[10] = MONS[m - 1][2];
    out[11] = ' ';
    int64_t yv = y < 0 ? 0 : (y > 9999 ? 9999 : y);
    out[12] = (char)('0' + (yv / 1000) % 10);
    out[13] = (char)('0' + (yv / 100) % 10);
    out[14] = (char)('0' + (yv / 10) % 10);
    out[15] = (char)('0' + yv % 10);
    out[16] = ' ';
    out[17] = (char)('0' + hh / 10); out[18] = (char)('0' + hh % 10);
    out[19] = ':';
    out[20] = (char)('0' + mm / 10); out[21] = (char)('0' + mm % 10);
    out[22] = ':';
    out[23] = (char)('0' + ss / 10); out[24] = (char)('0' + ss % 10);
    out[25] = ' '; out[26] = 'G'; out[27] = 'M'; out[28] = 'T';
    out[29] = '\0';
}

static uint8_t flare_fs_format_u64(uint64_t v, char out[24]) {
    char tmp[24];
    uint8_t n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    } while (v > 0);
    for (uint8_t i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    return n;
}

static void flare_fs_cache_clear(void) {
    for (uint32_t i = 0; i < FLARE_FS_CACHE_SLOTS; i++) {
        if (tls_fs_cache.entries[i].state != 0) {
            free(tls_fs_cache.entries[i].key);
            flare_fs_blob_release(tls_fs_cache.entries[i].blob);
            tls_fs_cache.entries[i].key = NULL;
            tls_fs_cache.entries[i].blob = NULL;
            tls_fs_cache.entries[i].state = 0;
            tls_fs_cache.entries[i].br_idx = -2;
            tls_fs_cache.entries[i].gz_idx = -2;
        }
    }
    tls_fs_cache.count = 0;
    tls_fs_cache.total_bytes = 0;
    tls_fs_cache.generation++;
    if (tls_fs_cache.inotify_fd >= 0) {
        for (uint32_t i = 0; i < tls_fs_cache.watch_count; i++) {
            inotify_rm_watch(tls_fs_cache.inotify_fd, tls_fs_cache.watches[i].wd);
            free(tls_fs_cache.watches[i].dir);
            tls_fs_cache.watches[i].dir = NULL;
        }
    }
    tls_fs_cache.watch_count = 0;
}

static int flare_fs_ensure_inotify(void) {
    if (tls_fs_cache.inotify_fd == -2) {
        int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        tls_fs_cache.inotify_fd = (fd >= 0) ? fd : -1;
    }
    return tls_fs_cache.inotify_fd;
}

int flare_fs_inotify_fd(void) {
    return flare_fs_ensure_inotify();
}

void flare_fs_cache_drain_inotify(void) {
    if (tls_fs_cache.inotify_fd < 0) return;
    char buf[4096] __attribute__((aligned(8)));
    int dirty = 0;
    for (;;) {
        ssize_t n = read(tls_fs_cache.inotify_fd, buf, sizeof(buf));
        if (n > 0) {
            dirty = 1;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        dirty = 1;
        break;
    }
    if (dirty) flare_fs_cache_clear();
}

void flare_fs_set_reactor_managed(int managed) {
    tls_fs_cache.reactor_managed = managed ? 1 : 0;
    if (managed) flare_fs_cache_drain_inotify();
}

static int flare_fs_watch_dir(const char* dir, size_t len) {
    if (len == 0 || len >= PATH_MAX) return 0;
    int ifd = flare_fs_ensure_inotify();
    if (ifd < 0) return 0;
    uint64_t h = flare_fs_fnv1a(dir, len);
    for (uint32_t i = 0; i < tls_fs_cache.watch_count; i++) {
        if (tls_fs_cache.watches[i].hash == h &&
            tls_fs_cache.watches[i].dir_len == len &&
            memcmp(tls_fs_cache.watches[i].dir, dir, len) == 0) {
            return 1;
        }
    }
    if (tls_fs_cache.watch_count >= FLARE_FS_MAX_WATCHES) return 0;
    char tmp[PATH_MAX];
    memcpy(tmp, dir, len);
    tmp[len] = '\0';
    int wd = inotify_add_watch(ifd, tmp, FLARE_FS_INOTIFY_MASK);
    if (wd < 0) return 0;
    char* copy = (char*)malloc(len + 1);
    if (!copy) {
        inotify_rm_watch(ifd, wd);
        return 0;
    }
    memcpy(copy, tmp, len + 1);
    uint32_t idx = tls_fs_cache.watch_count++;
    tls_fs_cache.watches[idx].dir = copy;
    tls_fs_cache.watches[idx].dir_len = (uint32_t)len;
    tls_fs_cache.watches[idx].hash = h;
    tls_fs_cache.watches[idx].wd = wd;
    return 1;
}

static int flare_fs_watch_ancestors(const char* root, size_t rl,
                                    const char* path, size_t pl) {
    /* Watch dirname(root) to catch root rename/replacement. */
    if (rl > 1) {
        size_t p = rl;
        while (p > 0 && root[p - 1] != '/') p--;
        size_t parent_len = (p <= 1) ? 1 : p - 1;
        if (p > 0) {
            if (!flare_fs_watch_dir(root, parent_len)) return 0;
        }
    }
    /* Watch root itself. */
    if (!flare_fs_watch_dir(root, rl)) return 0;
    /* Watch every subdirectory between root and dirname(path). */
    size_t i = rl;
    while (i < pl && path[i] == '/') i++;
    while (i < pl) {
        size_t next = i;
        while (next < pl && path[next] != '/') next++;
        if (next >= pl) break; /* last component is the filename */
        if (!flare_fs_watch_dir(path, next)) return 0;
        i = next + 1;
        while (i < pl && path[i] == '/') i++;
    }
    return 1;
}

static struct flare_fs_entry* flare_fs_find_slot(const char* key, size_t len,
                                                 uint64_t h) {
    uint32_t idx = (uint32_t)(h & FLARE_FS_CACHE_MASK);
    for (uint32_t probe = 0; probe < FLARE_FS_CACHE_SLOTS; probe++) {
        struct flare_fs_entry* e = &tls_fs_cache.entries[(idx + probe) & FLARE_FS_CACHE_MASK];
        if (e->state == 0) return e;
        if (e->hash == h && e->key_len == len && memcmp(e->key, key, len) == 0)
            return e;
    }
    return NULL;
}

static int flare_fs_cache_lookup_one(const char* path, size_t pl,
                                     const char* root, size_t rl,
                                     struct flare_fs_entry** out) {
    uint64_t h = flare_fs_fnv1a(path, pl);
    struct flare_fs_entry* slot = flare_fs_find_slot(path, pl, h);
    if (slot && slot->state != 0) {
        if (slot->state == 1) {
            *out = slot;
            return 1;
        }
        return 0; /* cached ENOENT */
    }

    if (__atomic_load_n(&flare_fs_no_openat2, __ATOMIC_RELAXED)) return -1;
    if (!flare_fs_watch_ancestors(root, rl, path, pl)) return -1;

    struct flare_open_how how = {O_RDONLY | O_CLOEXEC, 0,
                                 FLARE_RESOLVE_NO_SYMLINKS};
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
    int err = errno;
    if (fd < 0) {
        if (err == ENOENT || err == ENOTDIR) {
            if (tls_fs_cache.count >= 640) {
                flare_fs_cache_clear();
                if (!flare_fs_watch_ancestors(root, rl, path, pl)) return 0;
            }
            slot = flare_fs_find_slot(path, pl, h);
            if (slot && slot->state == 0) {
                char* kcopy = (char*)malloc(pl + 1);
                if (kcopy) {
                    memcpy(kcopy, path, pl + 1);
                    slot->key = kcopy;
                    slot->key_len = (uint32_t)pl;
                    slot->hash = h;
                    slot->blob = NULL;
                    slot->size = 0;
                    slot->state = 2;
                    tls_fs_cache.count++;
                }
            }
            return 0;
        }
        if (err == ENOSYS)
            __atomic_store_n(&flare_fs_no_openat2, 1, __ATOMIC_RELAXED);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    if (st.st_size < 0 || (size_t)st.st_size > FLARE_FS_CACHE_MAX_FILE) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    struct flare_fs_blob* blob = (struct flare_fs_blob*)malloc(
        sizeof(struct flare_fs_blob) + (sz > 0 ? sz : 1)
    );
    if (!blob) {
        close(fd);
        return -1;
    }
    blob->refcnt = 1;
    if (sz > 0) {
        int64_t got = flare_fs_pread(fd, blob->bytes, sz, 0);
        if (got < 0) {
            free(blob);
            close(fd);
            return -1;
        }
        sz = (size_t)got;
    }
    blob->len = sz;
    close(fd);

    if (tls_fs_cache.count >= 640 ||
        tls_fs_cache.total_bytes + sz > FLARE_FS_CACHE_MAX_BYTES) {
        flare_fs_cache_clear();
        if (!flare_fs_watch_ancestors(root, rl, path, pl)) {
            free(blob);
            return -1;
        }
    }
    slot = flare_fs_find_slot(path, pl, h);
    if (!slot || slot->state != 0) {
        free(blob);
        return -1;
    }
    char* kcopy = (char*)malloc(pl + 1);
    if (!kcopy) {
        free(blob);
        return -1;
    }
    memcpy(kcopy, path, pl + 1);
    slot->key = kcopy;
    slot->key_len = (uint32_t)pl;
    slot->hash = h;
    slot->blob = blob;
    slot->size = (int64_t)sz;
    flare_fs_format_imf_fixdate((int64_t)st.st_mtime, slot->last_modified);
    slot->cl_len = flare_fs_format_u64((uint64_t)sz, slot->content_length);
    slot->br_idx = -2;
    slot->gz_idx = -2;
    slot->state = 1;
    tls_fs_cache.count++;
    tls_fs_cache.total_bytes += sz;
    *out = slot;
    return 1;
}

int flare_fs_cache_resolve(
    const char* root, size_t root_len,
    const char* real_root, size_t real_root_len,
    const char* url, size_t url_len,
    const char* index_file, size_t index_len,
    int ae_pref,
    int64_t* out
) {
    if (root_len == 0 || real_root_len == 0 || url_len == 0) return -1;
    /* Strip trailing '/' from root for canonical comparison (keep "/"). */
    size_t rl = root_len;
    while (rl > 1 && root[rl - 1] == '/') rl--;
    if (rl != real_root_len || memcmp(root, real_root, rl) != 0) return -1;

    int append_idx = (url[url_len - 1] == '/');
    size_t pl = root_len + url_len + (append_idx ? index_len : 0);
    if (pl + 4 >= PATH_MAX) return -1;

    char full[PATH_MAX];
    memcpy(full, root, root_len);
    memcpy(full + root_len, url, url_len);
    if (append_idx && index_len > 0)
        memcpy(full + root_len + url_len, index_file, index_len);
    full[pl] = '\0';

    if (flare_fs_has_dotdot(full + rl)) return -1;

    if (!tls_fs_cache.reactor_managed) flare_fs_cache_drain_inotify();

    struct flare_fs_entry* id_entry = NULL;
    int rc = flare_fs_cache_lookup_one(full, pl, real_root, rl, &id_entry);
    if (rc <= 0) return rc; /* 0 = 404, -1 = fallback */

    struct flare_fs_entry* chosen = id_entry;
    int coding = 0;

    if (ae_pref != 0) {
        uint64_t gen = tls_fs_cache.generation;
        if (ae_pref == 2 || ae_pref == 3) {
            if (id_entry->br_idx >= 0) {
                chosen = &tls_fs_cache.entries[id_entry->br_idx];
                coding = 2;
            } else if (id_entry->br_idx == -2) {
                full[pl] = '.'; full[pl + 1] = 'b'; full[pl + 2] = 'r'; full[pl + 3] = '\0';
                struct flare_fs_entry* br_entry = NULL;
                int brc = flare_fs_cache_lookup_one(full, pl + 3, real_root, rl, &br_entry);
                if (brc < 0) return -1;
                if (tls_fs_cache.generation != gen) return -1;
                if (brc == 1) {
                    id_entry->br_idx = (int32_t)(br_entry - tls_fs_cache.entries);
                    chosen = br_entry;
                    coding = 2;
                } else {
                    id_entry->br_idx = -1;
                }
            }
        }
        if (coding == 0 && (ae_pref == 1 || ae_pref == 3)) {
            if (id_entry->gz_idx >= 0) {
                chosen = &tls_fs_cache.entries[id_entry->gz_idx];
                coding = 1;
            } else if (id_entry->gz_idx == -2) {
                full[pl] = '.'; full[pl + 1] = 'g'; full[pl + 2] = 'z'; full[pl + 3] = '\0';
                struct flare_fs_entry* gz_entry = NULL;
                int grc = flare_fs_cache_lookup_one(full, pl + 3, real_root, rl, &gz_entry);
                if (grc < 0) return -1;
                if (tls_fs_cache.generation != gen) return -1;
                if (grc == 1) {
                    id_entry->gz_idx = (int32_t)(gz_entry - tls_fs_cache.entries);
                    chosen = gz_entry;
                    coding = 1;
                } else {
                    id_entry->gz_idx = -1;
                }
            }
        }
    }

    out[0] = (int64_t)(uintptr_t)chosen->blob->bytes;
    out[1] = chosen->size;
    out[2] = (int64_t)(uintptr_t)chosen->last_modified;
    out[3] = (int64_t)(uintptr_t)chosen->content_length;
    out[4] = (int64_t)chosen->cl_len;
    out[5] = (int64_t)coding;
    if (tls_fs_cache.reactor_managed && chosen->size > 0) {
        __atomic_fetch_add(&chosen->blob->refcnt, 1, __ATOMIC_RELAXED);
        out[6] = (int64_t)(uintptr_t)chosen->blob;
    } else {
        out[6] = 0;
    }
    return 1;
}

#else

void flare_fs_blob_release(void* p) { (void)p; }
int flare_fs_inotify_fd(void) { return -1; }
void flare_fs_cache_drain_inotify(void) {}
void flare_fs_set_reactor_managed(int managed) { (void)managed; }
int flare_fs_cache_resolve(
    const char* root, size_t root_len,
    const char* real_root, size_t real_root_len,
    const char* url, size_t url_len,
    const char* index_file, size_t index_len,
    int ae_pref,
    int64_t* out
) {
    (void)root; (void)root_len; (void)real_root; (void)real_root_len;
    (void)url; (void)url_len; (void)index_file; (void)index_len;
    (void)ae_pref; (void)out;
    return -1;
}

#endif
