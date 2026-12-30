#define _GNU_SOURCE
#include "alfredsni.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef TCP_FASTOPEN_CONNECT
#define TCP_FASTOPEN_CONNECT 30
#endif
#ifndef IPPROTO_MPTCP
#define IPPROTO_MPTCP 262
#endif
#ifndef TCP_MD5SIG
#define TCP_MD5SIG 14
#endif
#ifndef TCP_MD5SIG_MAXKEYLEN
#define TCP_MD5SIG_MAXKEYLEN 80
#endif

/* Frozen Linux UAPI tcp_info layout (works on glibc, static musl without linux/tcp.h, and Android NDK). */
typedef struct {
    uint8_t  tcpi_state;
    uint8_t  tcpi_ca_state;
    uint8_t  tcpi_retransmits;
    uint8_t  tcpi_probes;
    uint8_t  tcpi_backoff;
    uint8_t  tcpi_options;
    uint8_t  tcpi_scales;
    uint8_t  tcpi_flags;

    uint32_t tcpi_rto;
    uint32_t tcpi_ato;
    uint32_t tcpi_snd_mss;
    uint32_t tcpi_rcv_mss;

    uint32_t tcpi_unacked;
    uint32_t tcpi_sacked;
    uint32_t tcpi_lost;
    uint32_t tcpi_retrans;
    uint32_t tcpi_fackets;

    uint32_t tcpi_last_data_sent;
    uint32_t tcpi_last_ack_sent;
    uint32_t tcpi_last_data_recv;
    uint32_t tcpi_last_ack_recv;

    uint32_t tcpi_pmtu;
    uint32_t tcpi_rcv_ssthresh;
    uint32_t tcpi_rtt;
    uint32_t tcpi_rttvar;
    uint32_t tcpi_snd_ssthresh;
    uint32_t tcpi_snd_cwnd;
    uint32_t tcpi_advmss;
    uint32_t tcpi_reordering;

    uint32_t tcpi_rcv_rtt;
    uint32_t tcpi_rcv_space;

    uint32_t tcpi_total_retrans;

    uint64_t tcpi_pacing_rate;
    uint64_t tcpi_max_pacing_rate;
    uint64_t tcpi_bytes_acked;
    uint64_t tcpi_bytes_received;
    uint32_t tcpi_segs_out;
    uint32_t tcpi_segs_in;

    uint32_t tcpi_notsent_bytes;
    uint32_t tcpi_min_rtt;
} zs_tcp_info_t;

typedef struct {
    struct sockaddr_storage tcpm_addr;
    uint8_t tcpm_flags;
    uint8_t tcpm_prefixlen;
    uint16_t tcpm_keylen;
    int tcpm_ifindex;
    uint8_t tcpm_key[TCP_MD5SIG_MAXKEYLEN];
} zs_tcp_md5sig_t;

_Static_assert(offsetof(zs_tcp_info_t, tcpi_rtt) == 68, "tcpi_rtt offset");
_Static_assert(offsetof(zs_tcp_info_t, tcpi_total_retrans) == 100, "tcpi_total_retrans offset");
_Static_assert(offsetof(zs_tcp_info_t, tcpi_pacing_rate) == 104, "tcpi_pacing_rate offset");
_Static_assert(offsetof(zs_tcp_info_t, tcpi_bytes_acked) == 120, "tcpi_bytes_acked offset");
_Static_assert(offsetof(zs_tcp_info_t, tcpi_notsent_bytes) == 144, "tcpi_notsent_bytes offset");
_Static_assert(sizeof(zs_tcp_md5sig_t) == 216, "zs_tcp_md5sig_t size");

#define PREFIX_CACHE_CAP 64
#define HOP_CACHE_SECS 900
#define DROP_COOLDOWN_SECS 300
#define SPLIT_BACKOFF_SECS 300
#define QUEUE_WAIT_MS 1000
#define SETTLE_MIN_MS 5
#define SETTLE_MAX_MS 60
#define HOP_PROBE_TIMEOUT_MS 2500
#define HOP_GRACE_MS 20
#define HOP_MAX_TTL 30
#define HOP_FINE_FLOWS 2

typedef struct {
    uint8_t key[6]; /* IPv4 /24 (3B + zeros) or IPv6 /48 (6B) */
    uint8_t family; /* AF_INET / AF_INET6 / 0 = empty */
    int hop;
    time_t hop_at;
    int ttl;
    int fails[DROP_COUNT];
    time_t cooldown_until[DROP_COUNT];
    time_t split_until;
    time_t updated_at;
} prefix_entry_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static prefix_entry_t g_prefixes[PREFIX_CACHE_CAP];
static mirage_stats_t g_stats;
static int g_memfd_disabled = 0;
static pthread_once_t g_md5_once = PTHREAD_ONCE_INIT;
static int g_md5_supported = 0;

static const uint8_t IP_OPT_NOPS[4] = {1, 1, 1, 1};
static const char MD5_PROBE_KEY[] = "zero-sni";
static const int HOP_COARSE_TTLS[] = {4, 6, 10, 16, 24};

static int clamp_ttl(int v) {
    if (v < 1) return 6;
    if (v > 32) return 32;
    return v;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + (ts.tv_nsec / 1000000L);
}

static void sleep_us(long us) {
    if (us <= 0) return;
    struct timespec ts;
    ts.tv_sec = us / 1000000L;
    ts.tv_nsec = (us % 1000000L) * 1000L;
    nanosleep(&ts, NULL);
}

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

const char *mirage_drop_name(int drop_kind) {
    switch (drop_kind) {
        case DROP_TTL: return "ttl";
        case DROP_IPOPT: return "ipopt";
        case DROP_MD5: return "md5";
        default: return "unknown";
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
        memcpy(key, &sin->sin_addr.s_addr, 3);
        return 1;
    }
    if (peer->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)peer;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            *family = AF_INET;
            memcpy(key, &sin6->sin6_addr.s6_addr[12], 3);
        } else {
            *family = AF_INET6;
            memcpy(key, &sin6->sin6_addr.s6_addr[0], 6);
        }
        return 1;
    }
    return 0;
}

static prefix_entry_t *find_prefix_locked(uint8_t family, const uint8_t key[6]) {
    for (int i = 0; i < PREFIX_CACHE_CAP; i++) {
        if (g_prefixes[i].family == family && memcmp(g_prefixes[i].key, key, 6) == 0) {
            return &g_prefixes[i];
        }
    }
    return NULL;
}

static prefix_entry_t *find_or_alloc_prefix_locked(uint8_t family, const uint8_t key[6], int default_ttl) {
    prefix_entry_t *e = find_prefix_locked(family, key);
    if (e) return e;
    time_t now = time(NULL);
    int oldest = 0;
    for (int i = 0; i < PREFIX_CACHE_CAP; i++) {
        if (g_prefixes[i].family == 0) {
            oldest = i;
            break;
        }
        if (g_prefixes[i].updated_at < g_prefixes[oldest].updated_at) {
            oldest = i;
        }
    }
    e = &g_prefixes[oldest];
    memset(e, 0, sizeof(*e));
    e->family = family;
    memcpy(e->key, key, 6);
    e->ttl = clamp_ttl(default_ttl);
    e->updated_at = now;
    return e;
}

int mirage_prefix_cached_hop(const struct sockaddr *peer, int *hop_out) {
    if (hop_out) *hop_out = 0;
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return 0;
    time_t now = time(NULL);
    int found = 0;
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_prefix_locked(fam, key);
    if (e && e->hop_at > 0 && (now - e->hop_at) < HOP_CACHE_SECS) {
        if (hop_out) *hop_out = e->hop;
        found = 1;
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

void mirage_prefix_store_hop(const struct sockaddr *peer, int hop) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, 6);
    int first_hop = (e->hop_at == 0);
    e->hop = hop;
    e->hop_at = now;
    if (hop >= 2) {
        int safe = hop - 2;
        if (safe < 2) safe = 1;
        if (safe > 32) safe = 32;
        if (first_hop || e->ttl <= 0 || e->ttl >= hop || e->ttl > safe + 1) {
            e->ttl = safe;
        }
    }
    e->updated_at = now;
    pthread_mutex_unlock(&g_mu);
}

int mirage_prefix_ttl(const struct sockaddr *peer, int default_ttl) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return clamp_ttl(default_ttl);
    int ttl = clamp_ttl(default_ttl);
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_prefix_locked(fam, key);
    if (e && e->ttl >= 1 && e->ttl <= 32) {
        ttl = e->ttl;
    }
    pthread_mutex_unlock(&g_mu);
    return ttl;
}

int mirage_prefix_drop_usable(const struct sockaddr *peer, int drop_kind) {
    if (drop_kind < 0 || drop_kind >= DROP_COUNT) return 0;
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return 1;
    time_t now = time(NULL);
    int usable = 1;
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_prefix_locked(fam, key);
    if (e && e->cooldown_until[drop_kind] > 0) {
        if (now < e->cooldown_until[drop_kind]) {
            usable = 0;
        } else {
            e->cooldown_until[drop_kind] = 0;
            e->fails[drop_kind] = 0;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return usable;
}

int mirage_prefix_prefers_split(const struct sockaddr *peer) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return 0;
    time_t now = time(NULL);
    int prefer = 0;
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_prefix_locked(fam, key);
    if (e && e->split_until > 0) {
        if (now < e->split_until) {
            prefer = 1;
        } else {
            e->split_until = 0;
        }
    }
    pthread_mutex_unlock(&g_mu);
    return prefer;
}

void mirage_prefix_record_success(const struct sockaddr *peer, int used_mirage, int drop_kind, int ttl_used) {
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
        if (used_mirage && drop_kind >= 0 && drop_kind < DROP_COUNT) {
            if (drop_kind == DROP_TTL && ttl_used >= 1 && ttl_used <= 32) {
                e->ttl = ttl_used;
            }
            e->fails[drop_kind] = 0;
            e->cooldown_until[drop_kind] = 0;
            e->split_until = 0;
        }
        e->updated_at = time(NULL);
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_prefix_record_reached(const struct sockaddr *peer, int drop_kind, int ttl_used) {
    uint8_t fam = 0, key[6];
    int has = extract_prefix(peer, &fam, key);
    time_t now = time(NULL);
    pthread_mutex_lock(&g_mu);
    g_stats.mirage_ttl_too_high++;
    if (has) {
        prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, ttl_used > 0 ? ttl_used : 6);
        if (drop_kind == DROP_TTL) {
            if (ttl_used > 2) {
                int next = (ttl_used >= 6) ? (ttl_used - 2) : (ttl_used - 1);
                if (next < 2) next = 2;
                e->ttl = next;
                e->fails[DROP_TTL] = 0;
            } else {
                e->cooldown_until[DROP_TTL] = now + DROP_COOLDOWN_SECS;
            }
        } else if (drop_kind >= 0 && drop_kind < DROP_COUNT) {
            e->cooldown_until[drop_kind] = now + DROP_COOLDOWN_SECS;
        }
        e->updated_at = now;
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_prefix_record_mirage_fail(const struct sockaddr *peer, int drop_kind, int ttl_used) {
    uint8_t fam = 0, key[6];
    int has = extract_prefix(peer, &fam, key);
    time_t now = time(NULL);
    pthread_mutex_lock(&g_mu);
    g_stats.mirage_fallback_split++;
    if (has && drop_kind >= 0 && drop_kind < DROP_COUNT) {
        prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, ttl_used > 0 ? ttl_used : 6);
        e->fails[drop_kind]++;
        if (e->fails[drop_kind] >= 2) {
            e->cooldown_until[drop_kind] = now + DROP_COOLDOWN_SECS;
        }
        e->updated_at = now;
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_prefix_record_split_backoff(const struct sockaddr *peer) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_or_alloc_prefix_locked(fam, key, 6);
    e->split_until = now + SPLIT_BACKOFF_SECS;
    e->updated_at = now;
    pthread_mutex_unlock(&g_mu);
}

void mirage_prefix_clear_cooldowns(const struct sockaddr *peer) {
    uint8_t fam = 0, key[6];
    if (!extract_prefix(peer, &fam, key)) return;
    pthread_mutex_lock(&g_mu);
    prefix_entry_t *e = find_prefix_locked(fam, key);
    if (e) {
        for (int i = 0; i < DROP_COUNT; i++) {
            e->fails[i] = 0;
            e->cooldown_until[i] = 0;
        }
        e->split_until = 0;
    }
    pthread_mutex_unlock(&g_mu);
}

void mirage_get_stats(mirage_stats_t *out) {
    if (!out) return;
    pthread_mutex_lock(&g_mu);
    *out = g_stats;
    pthread_mutex_unlock(&g_mu);
}

static int is_native_ipv6(const struct sockaddr *peer) {
    if (!peer || peer->sa_family != AF_INET6) return 0;
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)peer;
    return !IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr);
}

static int set_tcp_md5(int fd, const struct sockaddr *peer, const char *key) {
#if defined(TCP_MD5SIG)
    zs_tcp_md5sig_t sig;
    memset(&sig, 0, sizeof(sig));
    if (key) {
        size_t kl = strlen(key);
        if (kl > sizeof(sig.tcpm_key)) kl = sizeof(sig.tcpm_key);
        sig.tcpm_keylen = (uint16_t)kl;
        memcpy(sig.tcpm_key, key, kl);
    }
    if (!peer) return -1;
    if (peer->sa_family == AF_INET) {
        memcpy(&sig.tcpm_addr, peer, sizeof(struct sockaddr_in));
    } else if (peer->sa_family == AF_INET6) {
        memcpy(&sig.tcpm_addr, peer, sizeof(struct sockaddr_in6));
    } else {
        return -1;
    }
    return setsockopt(fd, IPPROTO_TCP, TCP_MD5SIG, &sig, sizeof(sig));
#else
    (void)fd;
    (void)peer;
    (void)key;
    errno = ENOTSUP;
    return -1;
#endif
}

static void probe_md5_support(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_in lo;
    memset(&lo, 0, sizeof(lo));
    lo.sin_family = AF_INET;
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_md5_supported = (set_tcp_md5(fd, (const struct sockaddr *)&lo, MD5_PROBE_KEY) == 0);
    close(fd);
}

static int drop_supported(int drop_kind, int is_v6) {
    if (drop_kind == DROP_TTL) return 1;
    if (drop_kind == DROP_IPOPT) return !is_v6;
    if (drop_kind == DROP_MD5) {
        pthread_once(&g_md5_once, probe_md5_support);
        return g_md5_supported;
    }
    return 0;
}

int mirage_socket_incompatible(int sock_fd, const char **reason_out) {
    int tfo = 0;
    socklen_t tl = sizeof(tfo);
    if (getsockopt(sock_fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &tfo, &tl) == 0 && tfo != 0) {
        if (reason_out) *reason_out = "incompatible with TCP_FASTOPEN_CONNECT";
        return 1;
    }
    int proto = 0;
    socklen_t pl = sizeof(proto);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_PROTOCOL, &proto, &pl) == 0 && proto == IPPROTO_MPTCP) {
        if (reason_out) *reason_out = "incompatible with MPTCP";
        return 1;
    }
    return 0;
}

static int get_effective_ttl(int sock_fd, int is_v6) {
    int val = 64;
    socklen_t vl = sizeof(val);
    if (is_v6) {
        if (getsockopt(sock_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &val, &vl) == 0 && val > 0) return val;
        return 64;
    }
    if (getsockopt(sock_fd, IPPROTO_IP, IP_TTL, &val, &vl) == 0 && val > 0) return val;
    return 64;
}

static int set_effective_ttl(int sock_fd, int is_v6, int ttl) {
    if (is_v6) {
        return setsockopt(sock_fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof(ttl));
    }
    return setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl));
}

static int apply_drop(int sock_fd, int drop_kind, int ttl, const struct sockaddr *peer, int is_v6, int *old_ttl_out) {
    if (drop_kind == DROP_TTL) {
        *old_ttl_out = get_effective_ttl(sock_fd, is_v6);
        return set_effective_ttl(sock_fd, is_v6, clamp_ttl(ttl));
    }
    if (drop_kind == DROP_IPOPT) {
        return setsockopt(sock_fd, IPPROTO_IP, IP_OPTIONS, IP_OPT_NOPS, sizeof(IP_OPT_NOPS));
    }
    if (drop_kind == DROP_MD5) {
        return set_tcp_md5(sock_fd, peer, MD5_PROBE_KEY);
    }
    errno = EINVAL;
    return -1;
}

static int undo_drop(int sock_fd, int drop_kind, int old_ttl, const struct sockaddr *peer, int is_v6) {
    if (drop_kind == DROP_TTL) {
        return set_effective_ttl(sock_fd, is_v6, old_ttl > 0 ? old_ttl : 64);
    }
    if (drop_kind == DROP_IPOPT) {
        return setsockopt(sock_fd, IPPROTO_IP, IP_OPTIONS, "", 0);
    }
    if (drop_kind == DROP_MD5) {
        return set_tcp_md5(sock_fd, peer, NULL);
    }
    return 0;
}

static int poll_hop_fds(int *fds, const int *ttls, int count, int wait_ms) {
    struct pollfd *pfds = (struct pollfd *)calloc((size_t)count, sizeof(*pfds));
    if (!pfds) return 0;
    for (int i = 0; i < count; i++) {
        pfds[i].fd = fds[i];
        pfds[i].events = POLLOUT;
    }
    int hop = 0;
    long start = now_ms();
    long deadline = start + wait_ms;
    for (;;) {
        int pending = 0;
        for (int i = 0; i < count; i++) {
            if (pfds[i].fd >= 0 && (hop == 0 || ttls[i] < hop)) {
                pending = 1;
                break;
            }
        }
        long left = deadline - now_ms();
        if (!pending || left <= 0) break;
        int rc = poll(pfds, (nfds_t)count, (int)left + 1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) break;
        for (int i = 0; i < count; i++) {
            if (pfds[i].fd < 0 || pfds[i].revents == 0) continue;
            int so_err = 0;
            socklen_t el = sizeof(so_err);
            if (getsockopt(pfds[i].fd, SOL_SOCKET, SO_ERROR, &so_err, &el) == 0 && so_err == 0) {
                if (hop == 0 || ttls[i] < hop) {
                    if (hop == 0) {
                        long grace = (now_ms() - start) / 4;
                        if (grace < HOP_GRACE_MS) grace = HOP_GRACE_MS;
                        long nd = now_ms() + grace;
                        if (nd < deadline) deadline = nd;
                    }
                    hop = ttls[i];
                }
            }
            pfds[i].fd = -1;
        }
    }
    free(pfds);
    return hop;
}

static int run_hop_round(
    int family,
    const struct sockaddr *local,
    socklen_t local_len,
    const struct sockaddr *peer,
    socklen_t peer_len,
    int is_v6,
    const int *ttls,
    int count,
    int wait_ms
) {
    int fds[64];
    if (count > 64) count = 64;
    int opened = 0;
    for (int i = 0; i < count; i++) {
        int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) break;
        fds[opened++] = fd;
        if (local && local_len > 0) {
            (void)bind(fd, local, local_len);
        }
        if (set_effective_ttl(fd, is_v6, ttls[i]) != 0) break;
        int rc = connect(fd, peer, peer_len);
        if (rc != 0 && errno != EINPROGRESS) {
            continue;
        }
    }
    int hop = (opened > 0) ? poll_hop_fds(fds, ttls, opened, wait_ms) : 0;
    for (int i = 0; i < opened; i++) {
        struct linger lg = { .l_onoff = 1, .l_linger = 0 };
        setsockopt(fds[i], SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        close(fds[i]);
    }
    return hop;
}

int mirage_measure_hop(int sock_fd, const struct sockaddr *peer) {
    if (!peer) return 0;
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(sock_fd, (struct sockaddr *)&local, &local_len) != 0) {
        return 0;
    }
    socklen_t peer_len = 0;
    if (peer->sa_family == AF_INET) {
        peer_len = sizeof(struct sockaddr_in);
        ((struct sockaddr_in *)&local)->sin_port = 0;
    } else if (peer->sa_family == AF_INET6) {
        peer_len = sizeof(struct sockaddr_in6);
        ((struct sockaddr_in6 *)&local)->sin6_port = 0;
    } else {
        return 0;
    }

    int is_v6 = is_native_ipv6(peer);
    int wait_ms = HOP_PROBE_TIMEOUT_MS;
    zs_tcp_info_t ti;
    memset(&ti, 0, sizeof(ti));
    socklen_t til = sizeof(ti);
    if (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) == 0 && ti.tcpi_rtt > 0) {
        int dyn = (int)((ti.tcpi_rtt * 2) / 1000) + 150;
        if (dyn < wait_ms) wait_ms = dyn;
    }

    int coarse_n = (int)(sizeof(HOP_COARSE_TTLS) / sizeof(HOP_COARSE_TTLS[0]));
    int hop = run_hop_round(peer->sa_family, (const struct sockaddr *)&local, local_len,
                            peer, peer_len, is_v6, HOP_COARSE_TTLS, coarse_n, wait_ms);
    int below = 0;
    if (hop == 0) {
        int last = HOP_MAX_TTL;
        hop = run_hop_round(peer->sa_family, (const struct sockaddr *)&local, local_len,
                            peer, peer_len, is_v6, &last, 1, wait_ms);
        below = HOP_COARSE_TTLS[coarse_n - 1];
    }
    if (hop == 0) return 0;

    for (int i = 0; i < coarse_n; i++) {
        if (HOP_COARSE_TTLS[i] < hop) below = HOP_COARSE_TTLS[i];
    }
    int fine[64];
    int fine_n = 0;
    int start = (below + 1 < 2) ? 2 : (below + 1);
    for (int t = start; t < hop && fine_n + HOP_FINE_FLOWS <= 64; t++) {
        for (int k = 0; k < HOP_FINE_FLOWS; k++) {
            fine[fine_n++] = t;
        }
    }
    if (fine_n > 0) {
        int lower = run_hop_round(peer->sa_family, (const struct sockaddr *)&local, local_len,
                                  peer, peer_len, is_v6, fine, fine_n, wait_ms);
        if (lower > 0 && lower < hop) hop = lower;
    }
    return hop;
}

static int resolve_auto_ttl(int sock_fd, const struct sockaddr *peer, const mirage_config_t *cfg) {
    int hop = 0;
    if (!mirage_prefix_cached_hop(peer, &hop)) {
        hop = mirage_measure_hop(sock_fd, peer);
        mirage_prefix_store_hop(peer, hop);
        if (hop > 0) {
            fprintf(stderr, "[zero-sni] measured hop=%d\n", hop);
        } else {
            fprintf(stderr, "[zero-sni] hop probe returned 0, using ttl=%d\n",
                    mirage_prefix_ttl(peer, cfg->ttl));
        }
    }
    if (hop >= 2) {
        int def = hop - 2;
        if (def < 2) def = 2;
        if (def > 32) def = 32;
        return mirage_prefix_ttl(peer, def);
    }
    return mirage_prefix_ttl(peer, cfg->ttl);
}

int mirage_pick_drop(
    int sock_fd,
    const struct sockaddr *peer,
    const mirage_config_t *cfg,
    int *drop_out,
    int *ttl_out
) {
    int is_v6 = is_native_ipv6(peer);
    if (cfg->force_drop >= 0) {
        if (!drop_supported(cfg->force_drop, is_v6)) return 0;
        *drop_out = cfg->force_drop;
        *ttl_out = (cfg->auto_ttl && cfg->force_drop == DROP_TTL)
            ? resolve_auto_ttl(sock_fd, peer, cfg)
            : clamp_ttl(cfg->ttl);
        return 1;
    }
    if (cfg->mode == MIRAGE_MODE_MIRAGE) {
        *drop_out = DROP_TTL;
        *ttl_out = cfg->auto_ttl ? resolve_auto_ttl(sock_fd, peer, cfg) : clamp_ttl(cfg->ttl);
        return 1;
    }

    static const int order[DROP_COUNT] = {DROP_TTL, DROP_IPOPT, DROP_MD5};
    for (int round = 0; round < 2; round++) {
        for (int i = 0; i < DROP_COUNT; i++) {
            int k = order[i];
            if (!drop_supported(k, is_v6) || !mirage_prefix_drop_usable(peer, k)) continue;
            *drop_out = k;
            *ttl_out = (k == DROP_TTL) ? resolve_auto_ttl(sock_fd, peer, cfg) : 0;
            return 1;
        }
        if (round == 0) {
            if (mirage_prefix_prefers_split(peer)) return 0;
            mirage_prefix_clear_cooldowns(peer);
        }
    }
    return 0;
}

typedef struct {
    uint8_t *mem;
    size_t len;
    int memfd;
    int pipe[2];
    int use_splice;
    char mode[32];
} decoy_buf_t;

static void decoy_buf_close(decoy_buf_t *b) {
    if (b->mem && b->mem != MAP_FAILED) {
        munmap(b->mem, b->len);
        b->mem = NULL;
    }
    if (b->memfd >= 0) {
        close(b->memfd);
        b->memfd = -1;
    }
    for (int i = 0; i < 2; i++) {
        if (b->pipe[i] >= 0) {
            close(b->pipe[i]);
            b->pipe[i] = -1;
        }
    }
}

static int open_temp_page_file(const char *work_dir) {
    const char *dir = (work_dir && work_dir[0]) ? work_dir : getenv("TMPDIR");
    if (!dir || !dir[0]) dir = "/tmp";
#ifdef O_TMPFILE
    int fd = open(dir, O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) return fd;
#endif
    char tmpl[600];
    snprintf(tmpl, sizeof(tmpl), "%s/.zs-XXXXXX", dir);
    int fd2 = mkstemp(tmpl);
    if (fd2 >= 0) unlink(tmpl);
    return fd2;
}

static int new_decoy_buf(const uint8_t *decoy, size_t len, const char *work_dir, decoy_buf_t *b) {
    memset(b, 0, sizeof(*b));
    b->mem = MAP_FAILED;
    b->memfd = -1;
    b->pipe[0] = -1;
    b->pipe[1] = -1;
    b->len = len;

    /* 1. Primary: memfd_create (RAM-only, works on Android without TMPDIR or filesystem). */
#ifdef SYS_memfd_create
    int disabled = 0;
    pthread_mutex_lock(&g_mu);
    disabled = g_memfd_disabled;
    pthread_mutex_unlock(&g_mu);
    if (!disabled) {
        int mfd = (int)syscall(SYS_memfd_create, "zero-sni-decoy", MFD_CLOEXEC);
        if (mfd >= 0) {
            if (ftruncate(mfd, (off_t)len) == 0) {
                void *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
                if (m != MAP_FAILED) {
                    b->memfd = mfd;
                    b->mem = (uint8_t *)m;
                    memcpy(b->mem, decoy, len);
                    strcpy(b->mode, "memfd+sendfile");
                    return 0;
                }
            }
            fprintf(stderr, "[zero-sni] memfd setup failed (%s), trying vmsplice\n", strerror(errno));
            close(mfd);
        } else {
            if (errno == ENOSYS || errno == EPERM || errno == EACCES) {
                pthread_mutex_lock(&g_mu);
                g_memfd_disabled = 1;
                pthread_mutex_unlock(&g_mu);
            }
            fprintf(stderr, "[zero-sni] memfd_create failed (%s), trying vmsplice\n", strerror(errno));
        }
    }
#endif

    /* 2. Fallback: anonymous MAP_SHARED page + pipe2 + vmsplice/splice (RAM-only, zero TMPDIR). */
    void *am = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (am != MAP_FAILED) {
        if (pipe2(b->pipe, O_CLOEXEC) == 0) {
            b->mem = (uint8_t *)am;
            b->use_splice = 1;
            memcpy(b->mem, decoy, len);
            strcpy(b->mode, "vmsplice+splice");
            return 0;
        }
        fprintf(stderr, "[zero-sni] pipe2 failed (%s), trying temp file\n", strerror(errno));
        munmap(am, len);
    }

    /* 3. Last-resort fallback: temp file under work_dir / TMPDIR / /tmp. */
    int ffd = open_temp_page_file(work_dir);
    if (ffd < 0) {
        fprintf(stderr, "[zero-sni] all decoy buffers failed (work_dir=%s: %s)\n",
                work_dir && work_dir[0] ? work_dir : "(unset)", strerror(errno));
        return -1;
    }
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(ffd, decoy + written, len - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(ffd);
            return -1;
        }
        written += (size_t)w;
    }
    void *fm = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0);
    if (fm == MAP_FAILED) {
        close(ffd);
        return -1;
    }
    b->memfd = ffd;
    b->mem = (uint8_t *)fm;
    strcpy(b->mode, "tmpfile+sendfile");
    return 0;
}

static int decoy_buf_send(int sock_fd, decoy_buf_t *b) {
    long deadline = now_ms() + QUEUE_WAIT_MS;
    if (b->use_splice) {
        struct iovec iov = { .iov_base = b->mem, .iov_len = b->len };
        ssize_t q = vmsplice(b->pipe[1], &iov, 1, 0);
        if (q != (ssize_t)b->len) {
            fprintf(stderr, "[zero-sni] vmsplice failed (%zd/%zu: %s)\n", q, b->len, strerror(errno));
            return -1;
        }
        size_t rem = b->len;
        while (rem > 0) {
            ssize_t n = splice(b->pipe[0], NULL, sock_fd, NULL, rem, 0);
            if (n > 0) {
                rem -= (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                long left = deadline - now_ms();
                if (left <= 0) return -1;
                struct pollfd pfd = { .fd = sock_fd, .events = POLLOUT };
                (void)poll(&pfd, 1, (int)left);
                continue;
            }
            fprintf(stderr, "[zero-sni] splice failed (%s)\n", strerror(errno));
            return -1;
        }
        return 0;
    }

    off_t off = 0;
    while ((size_t)off < b->len) {
        ssize_t n = sendfile(sock_fd, b->memfd, &off, b->len - (size_t)off);
        if (n > 0) continue;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            long left = deadline - now_ms();
            if (left <= 0) return -1;
            struct pollfd pfd = { .fd = sock_fd, .events = POLLOUT };
            (void)poll(&pfd, 1, (int)left);
            continue;
        }
        fprintf(stderr, "[zero-sni] sendfile failed (%s)\n", strerror(errno));
        return -1;
    }
    return 0;
}

static int wait_queue_empty(int sock_fd, int limit_ms) {
    long deadline = now_ms() + limit_ms;
    for (;;) {
        zs_tcp_info_t ti;
        memset(&ti, 0, sizeof(ti));
        socklen_t til = sizeof(ti);
        if (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) != 0) {
            return 1;
        }
        if ((size_t)til < offsetof(zs_tcp_info_t, tcpi_notsent_bytes) + sizeof(ti.tcpi_notsent_bytes)) {
            return 1;
        }
        if (ti.tcpi_notsent_bytes == 0) {
            return 1;
        }
        if (now_ms() >= deadline) {
            return 0;
        }
        sleep_us(1000);
    }
}

int mirage_send_decoy_swap(
    int sock_fd,
    const struct sockaddr *peer,
    const uint8_t *real,
    size_t len,
    int drop_kind,
    int low_ttl,
    const mirage_config_t *cfg,
    mirage_send_result_t *res
) {
    if (res) memset(res, 0, sizeof(*res));
    if (!real || len == 0 || !cfg) return -1;

    uint8_t real_sid[32];
    size_t real_sid_len = 0;
    (void)tls_extract_session_id(real, len, real_sid, &real_sid_len);

    const char *sni = cfg->fake_sni[0] ? cfg->fake_sni : mirage_pick_default_sni();
    uint8_t *decoy = (uint8_t *)malloc(len);
    if (!decoy) return -1;

    if (tls_build_decoy_hello_ex(sni, decoy, len, real_sid, real_sid_len) != len) {
        int built = 0;
        for (int i = 0; i < 4; i++) {
            const char *alt = mirage_pick_default_sni();
            if (tls_build_decoy_hello_ex(alt, decoy, len, real_sid, real_sid_len) == len) {
                built = 1;
                break;
            }
        }
        if (!built) {
            fprintf(stderr, "[zero-sni] could not craft exact-length decoy (%zu bytes)\n", len);
            free(decoy);
            return -1;
        }
    }

    decoy_buf_t db;
    if (new_decoy_buf(decoy, len, cfg->work_dir, &db) != 0) {
        free(decoy);
        return -1;
    }

    if (res) {
        res->used_mirage = 1;
        res->drop_kind = drop_kind;
        res->ttl_used = (drop_kind == DROP_TTL) ? clamp_ttl(low_ttl) : 0;
        snprintf(res->backend, sizeof(res->backend), "%s", db.mode);
        (void)tls_extract_session_id(decoy, len, res->decoy_sid, &res->decoy_sid_len);
    }
    free(decoy);

    int one = 1;
    setsockopt(sock_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    /* Ensure prior bytes have left the socket before applying decoy drop options. */
    (void)wait_queue_empty(sock_fd, 100);

    zs_tcp_info_t before;
    memset(&before, 0, sizeof(before));
    socklen_t til = sizeof(before);
    int has_before = (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &before, &til) == 0);
    int has_bytes_acked = (has_before && (size_t)til >= offsetof(zs_tcp_info_t, tcpi_bytes_acked) + sizeof(before.tcpi_bytes_acked));
    if (res && has_before) {
        res->retrans_before = before.tcpi_total_retrans;
        if (has_bytes_acked) res->bytes_acked_before = before.tcpi_bytes_acked;
    }

    long settle_ms = SETTLE_MIN_MS;
    if (has_before && before.tcpi_rtt > 0) {
        long paced = (long)((before.tcpi_rtt / 2 + before.tcpi_rttvar) / 1000);
        if (paced < SETTLE_MIN_MS) paced = SETTLE_MIN_MS;
        if (paced > SETTLE_MAX_MS) paced = SETTLE_MAX_MS;
        settle_ms = paced;
    }

    int is_v6 = is_native_ipv6(peer);
    int old_ttl = 64;
    if (apply_drop(sock_fd, drop_kind, low_ttl, peer, is_v6, &old_ttl) != 0) {
        fprintf(stderr, "[zero-sni] apply drop %s failed (%s)\n", mirage_drop_name(drop_kind), strerror(errno));
        decoy_buf_close(&db);
        return -1;
    }

    if (res) res->queued = 1;
    int send_rc = decoy_buf_send(sock_fd, &db);
    int acked_early = 0;
    if (send_rc == 0) {
        if (!wait_queue_empty(sock_fd, QUEUE_WAIT_MS)) {
            fprintf(stderr, "[zero-sni] decoy still unsent after %dms; aborting swap to protect real hello\n", QUEUE_WAIT_MS);
            send_rc = -1;
        } else {
            long waited = 0;
            while (waited < settle_ms) {
                sleep_us(1000);
                waited += 1;
                zs_tcp_info_t ti;
                memset(&ti, 0, sizeof(ti));
                til = sizeof(ti);
                if (has_before && getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) == 0) {
                    if (has_bytes_acked && (size_t)til >= offsetof(zs_tcp_info_t, tcpi_bytes_acked) + sizeof(ti.tcpi_bytes_acked)) {
                        if (ti.tcpi_bytes_acked >= before.tcpi_bytes_acked + len) {
                            acked_early = 1;
                            break;
                        }
                    } else if (ti.tcpi_unacked == 0 && waited >= 2) {
                        acked_early = 1;
                        break;
                    }
                }
            }
            /* Swap shared RAM page to real ClientHello for kernel retransmission. */
            memcpy(db.mem, real, len);
            __sync_synchronize();
        }
    }

    int undo_rc = undo_drop(sock_fd, drop_kind, old_ttl, peer, is_v6);
    if (undo_rc != 0) {
        fprintf(stderr, "[zero-sni] restore drop %s failed (%s)\n", mirage_drop_name(drop_kind), strerror(errno));
    }
    decoy_buf_close(&db);

    if (send_rc != 0 || undo_rc != 0) return 1;
    if (res) {
        res->ttl_too_high = acked_early;
        res->swap_ok = !acked_early;
    }
    return acked_early ? 1 : 0;
}

int mirage_check_decoy_dropped(int sock_fd, const mirage_send_result_t *res, size_t payload_len) {
    if (!res || !res->used_mirage) return 1;
    zs_tcp_info_t ti;
    memset(&ti, 0, sizeof(ti));
    socklen_t til = sizeof(ti);
    if (getsockopt(sock_fd, IPPROTO_TCP, TCP_INFO, &ti, &til) != 0) return -1;
    if ((size_t)til < offsetof(zs_tcp_info_t, tcpi_bytes_acked) + sizeof(ti.tcpi_bytes_acked)) return -1;
    if (ti.tcpi_bytes_acked < res->bytes_acked_before + payload_len) return -1;
    return (ti.tcpi_total_retrans > res->retrans_before) ? 1 : 0;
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
