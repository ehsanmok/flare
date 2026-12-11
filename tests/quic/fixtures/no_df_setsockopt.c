/*
 * Preload that makes the IPv4/IPv6 don't-fragment socket controls fail,
 * as on a platform that does not offer them: setsockopt(2) for
 * IP_MTU_DISCOVER / IP_DONTFRAG (and the IPv6 equivalents) returns -1 with
 * ENOPROTOOPT, every other socket option passes through. Used to drive the
 * branch where path-MTU probing must stay at the base datagram size
 * instead of fragmenting.
 *
 * Build: cc -shared -fPIC -o no_df_setsockopt.so no_df_setsockopt.c -ldl
 * Run:   LD_PRELOAD=/path/no_df_setsockopt.so <test-binary>
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

#ifndef IP_MTU_DISCOVER
#define IP_MTU_DISCOVER 10
#endif
#ifndef IP_DONTFRAG
#define IP_DONTFRAG 67
#endif
#ifndef IPV6_MTU_DISCOVER
#define IPV6_MTU_DISCOVER 23
#endif

typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);

static setsockopt_fn real_setsockopt;

static int is_dont_fragment_option(int level, int optname) {
    if (level == IPPROTO_IP &&
        (optname == IP_MTU_DISCOVER || optname == IP_DONTFRAG)) {
        return 1;
    }
    if (level == IPPROTO_IPV6 && optname == IPV6_MTU_DISCOVER) {
        return 1;
    }
    return 0;
}

int setsockopt(int fd, int level, int optname, const void *optval,
               socklen_t optlen) {
    if (real_setsockopt == 0) {
        real_setsockopt = (setsockopt_fn)dlsym(RTLD_NEXT, "setsockopt");
    }
    if (is_dont_fragment_option(level, optname)) {
        errno = ENOPROTOOPT;
        return -1;
    }
    return real_setsockopt(fd, level, optname, optval, optlen);
}
