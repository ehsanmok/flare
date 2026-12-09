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
