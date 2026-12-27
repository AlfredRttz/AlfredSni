#define _GNU_SOURCE
#include "alfredsni.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PREFIX_CACHE_CAP 64
#define SPLIT_BACKOFF_SECS 300

typedef struct {
    uint8_t key[6]; /* IPv4 /24 (3B + zeros) or IPv6 /48 (6B) */
    uint8_t family; /* AF_INET / AF_INET6 / 0 = empty */
    int ttl;
    int mirage_fails;
    int prefer_split;
    time_t updated_at;
} prefix_entry_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static prefix_entry_t g_prefixes[PREFIX_CACHE_CAP];
static mirage_stats_t g_stats;

void mirage_engine_init(const mirage_config_t *cfg) {
    (void)cfg;
    pthread_mutex_lock(&g_mu);
    memset(g_prefixes, 0, sizeof(g_prefixes));
    memset(&g_stats, 0, sizeof(g_stats));
    pthread_mutex_unlock(&g_mu);
}

mirage_mode_t mirage_parse_mode(const char *s) {
    if (!s) return MIRAGE_MODE_AUTO;
    if (strcasecmp(s, "mirage") == 0 || strcasecmp(s, "ttl") == 0) return MIRAGE_MODE_MIRAGE;
    if (strcasecmp(s, "split") == 0 || strcasecmp(s, "frag") == 0) return MIRAGE_MODE_SPLIT;
    if (strcasecmp(s, "direct") == 0 || strcasecmp(s, "off") == 0) return MIRAGE_MODE_DIRECT;
    return MIRAGE_MODE_AUTO;
}

const char *mirage_mode_name(mirage_mode_t m) {
    switch (m) {
        case MIRAGE_MODE_MIRAGE: return "mirage";
        case MIRAGE_MODE_SPLIT: return "split";
        case MIRAGE_MODE_DIRECT: return "direct";
        default: return "auto";
    }
}

int net_write_all(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, buf + sent, n - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int extract_prefix(const struct sockaddr *peer, uint8_t *family, uint8_t key[6]) {
    memset(key, 0, 6);
    if (!peer) return 0;
    if (peer->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)peer;
        *family = AF_INET;
        memcpy(key, &sin->sin_addr.s_addr, 3); /* /24 */
        return 1;
    }
    if (peer->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)peer;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            *family = AF_INET;
            memcpy(key, &sin6->sin6_addr.s6_addr[12], 3);
        } else {
            *family = AF_INET6;
            memcpy(key, &sin6->sin6_addr.s6_addr[0], 6); /* /48 */
        }
        return 1;
    }
    return 0;
}

static prefix_entry_t *find_or_alloc_prefix_locked(uint8_t family, const uint8_t key[6], int default_ttl) {
    time_t now = time(NULL);
    int oldest = 0;
    for (int i = 0; i < PREFIX_CACHE_CAP; i++) {
        if (g_prefixes[i].family == family && memcmp(g_prefixes[i].key, key, 6) == 0) {
            return &g_prefixes[i];
        }
        if (g_prefixes[i].family == 0) {
            oldest = i;
            break;
        }
        if (g_prefixes[i].updated_at < g_prefixes[oldest].updated_at) {
            oldest = i;
        }
    }
    prefix_entry_t *e = &g_prefixes[oldest];
    memset(e, 0, sizeof(*e));
    e->family = family;
    memcpy(e->key, key, 6);
    e->ttl = default_ttl;
    e->updated_at = now;
    return e;
}

int mirage_prefix_ttl(const struct sockaddr *peer, int default_ttl) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return default_ttl;
    pthread_mutex_lock(&g_mu);
    int ttl = default_ttl;
    for (int i = 0; i < PREFIX_CACHE_CAP; i++) {
        if (g_prefixes[i].family == fam && memcmp(g_prefixes[i].key, key, 6) == 0) {
            if (g_prefixes[i].ttl >= 2 && g_prefixes[i].ttl <= 32) {
                ttl = g_prefixes[i].ttl;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return ttl;
}

int mirage_prefix_prefers_split(const struct sockaddr *peer) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return 0;
    time_t now = time(NULL);
    int prefer = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < PREFIX_CACHE_CAP; i++) {
        if (g_prefixes[i].family == fam && memcmp(g_prefixes[i].key, key, 6) == 0) {
            if (g_prefixes[i].prefer_split && (now - g_prefixes[i].updated_at) < SPLIT_BACKOFF_SECS) {
                prefer = 1;
            } else if (g_prefixes[i].prefer_split) {
                /* Re-probe mirage after backoff window expires. */
                g_prefixes[i].prefer_split = 0;
                g_prefixes[i].mirage_fails = 0;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return prefer;
}

void mirage_prefix_record_success(const struct sockaddr *peer, int used_mirage, int ttl_used) {
    uint8_t fam = 0, key[6];
    int has = extract_prefix(peer, &fam, key);
    pthread_mutex_lock(&g_mu);
    g_stats.total_tls++;
    if (used_mirage) {
        g_stats.mirage_ok++;
    } else {
        g_stats.split_sent++;
    }
    if (has) {
        prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, ttl_used > 0 ? ttl_used : 6);
        if (used_mirage) {
            e->ttl = ttl_used;
            e->mirage_fails = 0;
            e->prefer_split = 0;
        }
        e->updated_at = time(NULL);
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_prefix_record_mirage_fail(const struct sockaddr *peer, int ttl_too_high, int ttl_used) {
    uint8_t fam = 0, key[6];
    int has = extract_prefix(peer, &fam, key);
    pthread_mutex_lock(&g_mu);
    g_stats.mirage_fallback_split++;
    if (ttl_too_high) g_stats.mirage_ttl_too_high++;
    if (has) {
        prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, ttl_used > 0 ? ttl_used : 6);
        if (ttl_too_high && ttl_used > 2) {
            e->ttl = ttl_used - 1;
        }
        e->mirage_fails++;
        if (e->mirage_fails >= 2) {
            e->prefer_split = 1;
        }
        e->updated_at = time(NULL);
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_get_stats(mirage_stats_t *out) {
    if (!out) return;
    pthread_mutex_lock(&g_mu);
    *out = g_stats;
    pthread_mutex_unlock(&g_mu);
}

static int get_effective_ttl(int sock_fd, int *is_v6) {
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    *is_v6 = 0;
    if (getsockname(sock_fd, (struct sockaddr *)&ss, &slen) == 0 && ss.ss_family == AF_INET6) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        int v4_mapped = 0;
        if (getpeername(sock_fd, (struct sockaddr *)&peer, &plen) == 0 && peer.ss_family == AF_INET6) {
            const struct sockaddr_in6 *p6 = (const struct sockaddr_in6 *)&peer;
            if (IN6_IS_ADDR_V4MAPPED(&p6->sin6_addr)) v4_mapped = 1;
        }
        if (!v4_mapped) {
            *is_v6 = 1;
            int hops = 64;
            socklen_t hl = sizeof(hops);
            getsockopt(sock_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, &hl);
            return hops;
        }
    }
    int ttl = 64;
    socklen_t tl = sizeof(ttl);
    getsockopt(sock_fd, IPPROTO_IP, IP_TTL, &ttl, &tl);
    return ttl;
}

static int set_effective_ttl(int sock_fd, int is_v6, int ttl) {
    if (is_v6) {
        return setsockopt(sock_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl));
    }
    return setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
}

static int open_temp_page_file(const char *work_dir, size_t len) {
    (void)len;
    int fd = -1;
#ifdef O_TMPFILE
    fd = open(work_dir && work_dir[0] ? work_dir : "/tmp", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) return fd;
#endif
    char tmpl[600];
    snprintf(tmpl, sizeof(tmpl), "%s/.am-XXXXXX", work_dir && work_dir[0] ? work_dir : "/tmp");
    fd = mkstemp(tmpl);
    if (fd >= 0) {
        unlink(tmpl);
    }
    return fd;
}

static void sleep_us(long us) {
    if (us <= 0) return;
    struct timespec ts;
    ts.tv_sec = us / 1000000L;
    ts.tv_nsec = (us % 1000000L) * 1000L;
    nanosleep(&ts, NULL);
}

int mirage_send_decoy_swap(
    int sock_fd,
    const struct sockaddr *peer,
    const uint8_t *real,
    size_t len,
    const mirage_config_t *cfg,
    mirage_send_result_t *res
) {
    if (res) memset(res, 0, sizeof(*res));
    if (!real || len == 0 || !cfg) return -1;

    const char *sni = cfg->fake_sni[0] ? cfg->fake_sni : mirage_pick_default_sni();
    uint8_t *decoy = (uint8_t *)malloc(len);
    if (!decoy) return -1;

    if (tls_build_decoy_hello(sni, decoy, len) != len) {
        free(decoy);
        return -1;
    }

    int ffd = open_temp_page_file(cfg->work_dir, len);
    if (ffd < 0) {
        free(decoy);
        return -1;
    }
    if (write(ffd, decoy, len) != (ssize_t)len) {
        close(ffd);
        free(decoy);
        return -1;
    }
    free(decoy);

    void *mapped = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0);
    if (mapped == MAP_FAILED) {
        close(ffd);
        return -1;
    }

    int is_v6 = 0;
    int orig_ttl = get_effective_ttl(sock_fd, &is_v6);
    int low_ttl = cfg->auto_ttl ? mirage_prefix_ttl(peer, cfg->ttl) : cfg->ttl;
    if (low_ttl < 1) low_ttl = 1;
    if (low_ttl > 32) low_ttl = 32;

    if (res) {
        res->used_mirage = 1;
        res->ttl_used = low_ttl;
    }

    int one = 1;
    setsockopt(sock_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    /* Sample kernel RTT from the completed TCP 3-way handshake to pace the swap precisely. */
    struct tcp_info ti;
    socklen_t til = sizeof(ti);
    long target_wait_us = 6000;
    if (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) == 0 && ti.tcpi_rtt > 0) {
        long paced = (long)(ti.tcpi_rtt / 6);
        if (paced < 2000) paced = 2000;
        if (paced > 12000) paced = 12000;
        target_wait_us = paced;
    }

    if (set_effective_ttl(sock_fd, is_v6, low_ttl) != 0) {
        munmap(mapped, len);
        close(ffd);
        return -1;
    }

    off_t off = 0;
    ssize_t sent = sendfile(sock_fd, ffd, &off, len);
    if (sent != (ssize_t)len) {
        set_effective_ttl(sock_fd, is_v6, orig_ttl);
        munmap(mapped, len);
        close(ffd);
        return -1;
    }

    /* Poll TCP_INFO briefly while the low-TTL decoy travels toward the DPI middlebox.
     * If tcpi_unacked drops to 0 before we swap, the real server already ACKed the decoy
     * (meaning low_ttl was too high for this path). */
    long waited_us = 0;
    int acked_early = 0;
    while (waited_us < target_wait_us) {
        sleep_us(500);
        waited_us += 500;
        til = sizeof(ti);
        if (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) == 0) {
            if (ti.tcpi_unacked == 0 && waited_us >= 1000) {
                acked_early = 1;
                break;
            }
        }
    }

    /* Swap the shared page-cache contents to the real ClientHello for kernel retransmission. */
    memcpy(mapped, real, len);
    __sync_synchronize();
    set_effective_ttl(sock_fd, is_v6, orig_ttl);
    munmap(mapped, len);
    close(ffd);

    if (res) {
        res->ttl_too_high = acked_early;
        res->swap_ok = !acked_early;
    }
    return acked_early ? 1 : 0;
}

int mirage_send_sni_split(
    int sock_fd,
    const uint8_t *real,
    size_t len,
    const tls_hello_info_t *info,
    const mirage_config_t *cfg
) {
    if (!real || len == 0) return -1;
    int one = 1;
    setsockopt(sock_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    size_t split_at = 0;
    if (info && info->sni_len >= 2 && info->sni_offset + info->sni_len <= len) {
        /* Split squarely in the middle of the SNI hostname to defeat naive DPI parsers. */
        split_at = info->sni_offset + (info->sni_len / 2);
    } else if (cfg && cfg->split_chunk > 0 && (size_t)cfg->split_chunk < len) {
        split_at = (size_t)cfg->split_chunk;
    } else if (len > 5) {
        split_at = 5;
    } else {
        return net_write_all(sock_fd, real, len);
    }

    int delay_ms = (cfg && cfg->split_delay_ms >= 0) ? cfg->split_delay_ms : 4;
    if (net_write_all(sock_fd, real, split_at) != 0) return -1;
    if (delay_ms > 0) sleep_us((long)delay_ms * 1000L);
    return net_write_all(sock_fd, real + split_at, len - split_at);
}
