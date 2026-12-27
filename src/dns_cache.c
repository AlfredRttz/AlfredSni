#define _GNU_SOURCE
#include "dns_cache.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define DNS_CACHE_CAP 256
#define DNS_CACHE_TTL_SECS 60

typedef struct {
    char host[256];
    struct sockaddr_storage addr;
    socklen_t addrlen;
    time_t expires_at;
} dns_entry_t;

static pthread_mutex_t g_dns_mu = PTHREAD_MUTEX_INITIALIZER;
static dns_entry_t g_dns[DNS_CACHE_CAP];

void mirage_dns_cache_clear(void) {
    pthread_mutex_lock(&g_dns_mu);
    memset(g_dns, 0, sizeof(g_dns));
    pthread_mutex_unlock(&g_dns_mu);
}

static int dns_lookup_cache(const char *host, struct sockaddr_storage *out, socklen_t *out_len) {
    time_t now = time(NULL);
    int hit = 0;
    pthread_mutex_lock(&g_dns_mu);
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        if (g_dns[i].expires_at > now && strcasecmp(g_dns[i].host, host) == 0) {
            *out = g_dns[i].addr;
            *out_len = g_dns[i].addrlen;
            hit = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mu);
    return hit;
}

static void dns_store_cache(const char *host, const struct sockaddr *addr, socklen_t addrlen) {
    if (!host || !addr || strlen(host) >= 256 || addrlen <= 0 || (size_t)addrlen > sizeof(struct sockaddr_storage)) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_dns_mu);
    int slot = 0;
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        if (g_dns[i].expires_at <= now || strcasecmp(g_dns[i].host, host) == 0) {
            slot = i;
            break;
        }
        if (g_dns[i].expires_at < g_dns[slot].expires_at) {
            slot = i;
        }
    }
    strncpy(g_dns[slot].host, host, 255);
    g_dns[slot].host[255] = '\0';
    memcpy(&g_dns[slot].addr, addr, addrlen);
    g_dns[slot].addrlen = addrlen;
    g_dns[slot].expires_at = now + DNS_CACHE_TTL_SECS;
    pthread_mutex_unlock(&g_dns_mu);
}

static int connect_with_timeout(const struct sockaddr *sa, socklen_t salen, int timeout_ms) {
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int rc = connect(fd, sa, salen);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 8000);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    /* Restore blocking mode for clean sendfile() + poll() relay. */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    return fd;
}

static void set_port(struct sockaddr_storage *ss, uint16_t port) {
    if (ss->ss_family == AF_INET) {
        ((struct sockaddr_in *)ss)->sin_port = htons(port);
    } else if (ss->ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
    }
}

int mirage_connect_host(
    const char *host,
    uint16_t port,
    int timeout_ms,
    struct sockaddr_storage *peer_out,
    socklen_t *peer_len_out
) {
    if (!host || host[0] == '\0' || port == 0) return -1;

    /* Fast path: numeric IPv4 or IPv6 literal */
    struct sockaddr_storage lit;
    memset(&lit, 0, sizeof(lit));
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&lit;
        s4->sin_family = AF_INET;
        s4->sin_addr = v4;
        s4->sin_port = htons(port);
        int fd = connect_with_timeout((struct sockaddr *)&lit, sizeof(*s4), timeout_ms);
        if (fd >= 0 && peer_out && peer_len_out) {
            *peer_out = lit;
            *peer_len_out = sizeof(*s4);
        }
        return fd;
    }
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&lit;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = v6;
        s6->sin6_port = htons(port);
        int fd = connect_with_timeout((struct sockaddr *)&lit, sizeof(*s6), timeout_ms);
        if (fd >= 0 && peer_out && peer_len_out) {
            *peer_out = lit;
            *peer_len_out = sizeof(*s6);
        }
        return fd;
    }

    /* Try TTL DNS cache first. */
    struct sockaddr_storage cached;
    socklen_t cached_len = 0;
    if (dns_lookup_cache(host, &cached, &cached_len)) {
        set_port(&cached, port);
        int fd = connect_with_timeout((struct sockaddr *)&cached, cached_len, timeout_ms);
        if (fd >= 0) {
            if (peer_out && peer_len_out) {
                *peer_out = cached;
                *peer_len_out = cached_len;
            }
            return fd;
        }
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);
    struct addrinfo hints, *res = NULL, *it = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0) return -1;

    /* Prefer IPv4 first for predictable MTU/TTL behavior, then fall back to IPv6. */
    for (int pass = 0; pass < 2; pass++) {
        int want_fam = (pass == 0) ? AF_INET : AF_INET6;
        for (it = res; it; it = it->ai_next) {
            if (it->ai_family != want_fam) continue;
            int fd = connect_with_timeout(it->ai_addr, it->ai_addrlen, timeout_ms);
            if (fd >= 0) {
                dns_store_cache(host, it->ai_addr, it->ai_addrlen);
                if (peer_out && peer_len_out) {
                    memcpy(peer_out, it->ai_addr, it->ai_addrlen);
                    *peer_len_out = it->ai_addrlen;
                }
                freeaddrinfo(res);
                return fd;
            }
        }
    }
    freeaddrinfo(res);
    return -1;
}
