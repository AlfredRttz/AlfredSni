#ifndef ALFRED_SNI_ENGINE_H
#define ALFRED_SNI_ENGINE_H

#include "tls_craft.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum {
    MIRAGE_MODE_AUTO = 0,   /* Active hop-probed mirage (TTL -> IP_OPTIONS -> MD5), SNI-split fallback */
    MIRAGE_MODE_MIRAGE = 1, /* Force decoy page-swap */
    MIRAGE_MODE_SPLIT = 2,  /* Force SNI-midpoint TCP segmentation */
    MIRAGE_MODE_DIRECT = 3, /* Plain passthrough */
} mirage_mode_t;

typedef enum {
    DROP_TTL = 0,
    DROP_IPOPT = 1,
    DROP_MD5 = 2,
    DROP_COUNT = 3,
} mirage_drop_t;

typedef struct {
    mirage_mode_t mode;
    char fake_sni[256]; /* Empty = rotate CDN SNIs automatically */
    int ttl;            /* Initial low hop limit for decoy (1..32, default 6) */
    int auto_ttl;       /* Probe hop count and adjust cached TTL per /24 & /48 */
    int strict;         /* Close connection instead of falling back when decoy cannot run */
    int force_drop;     /* -1 = auto, else mirage_drop_t */
    int split_chunk;    /* Fallback chunk size for non-SNI splits (default 4) */
    int split_delay_ms; /* Gap between TCP split segments (default 4 ms) */
    char work_dir[512]; /* Last-resort fallback temp dir (after memfd_create and vmsplice) */
} mirage_config_t;

typedef struct {
    int used_mirage;
    int used_split;
    int drop_kind;
    int ttl_used;
    int ttl_too_high; /* Peer ACKed before swap — decoy likely reached real server */
    int queued;       /* 1 if decoy bytes may already have entered the wire */
    int swap_ok;
    uint8_t decoy_sid[32];
    size_t decoy_sid_len;
    uint32_t retrans_before;
    uint64_t bytes_acked_before;
    char backend[32]; /* "memfd+sendfile", "vmsplice+splice", or "tmpfile+sendfile" */
} mirage_send_result_t;

typedef struct {
    uint64_t total_tls;
    uint64_t mirage_ok;
    uint64_t mirage_ttl_too_high;
    uint64_t mirage_fallback_split;
    uint64_t split_sent;
    uint64_t direct_sent;
} mirage_stats_t;

void mirage_engine_init(const mirage_config_t *cfg);
mirage_mode_t mirage_parse_mode(const char *s);
const char *mirage_mode_name(mirage_mode_t m);
const char *mirage_drop_name(int drop_kind);

/* Prefix (/24 IPv4, /48 IPv6) hop & drop learning cache. */
int mirage_prefix_cached_hop(const struct sockaddr *peer, int *hop_out);
void mirage_prefix_store_hop(const struct sockaddr *peer, int hop);
int mirage_prefix_ttl(const struct sockaddr *peer, int default_ttl);
int mirage_prefix_drop_usable(const struct sockaddr *peer, int drop_kind);
int mirage_prefix_prefers_split(const struct sockaddr *peer);
void mirage_prefix_record_success(const struct sockaddr *peer, int used_mirage, int drop_kind, int ttl_used);
void mirage_prefix_record_reached(const struct sockaddr *peer, int drop_kind, int ttl_used);
void mirage_prefix_record_mirage_fail(const struct sockaddr *peer, int drop_kind, int ttl_used);
void mirage_prefix_record_split_backoff(const struct sockaddr *peer);
void mirage_prefix_clear_cooldowns(const struct sockaddr *peer);

/* Actively probe TCP hop distance to `peer` using non-blocking SYN probes (copies bind/mark best-effort). */
int mirage_measure_hop(int sock_fd, const struct sockaddr *peer);

/* Check whether `sock_fd` is incompatible with decoy sockopts (e.g. TFO or MPTCP). */
int mirage_socket_incompatible(int sock_fd, const char **reason_out);

/* Pick the next usable decoy drop mechanism and TTL for `peer` / `sock_fd`. */
int mirage_pick_drop(
    int sock_fd,
    const struct sockaddr *peer,
    const mirage_config_t *cfg,
    int *drop_out,
    int *ttl_out
);

/* Transmit `real[0..len]` using zero-copy memfd+sendfile / vmsplice+splice page-swap with TCP_INFO pacing.
 * Returns: 0 = swapped cleanly, 1 = queued but ttl_too_high or swap error (caller should redial), -1 = not queued. */
int mirage_send_decoy_swap(
    int sock_fd,
    const struct sockaddr *peer,
    const uint8_t *real,
    size_t len,
    int drop_kind,
    int low_ttl,
    const mirage_config_t *cfg,
    mirage_send_result_t *res
);

/* Read TCP_INFO retransmission/ACK counters to verify whether the decoy was actually dropped. */
int mirage_check_decoy_dropped(int sock_fd, const mirage_send_result_t *res, size_t payload_len);

/* Transmit `real[0..len]` segmented right through the middle of the TLS SNI hostname. */
int mirage_send_sni_split(
    int sock_fd,
    const uint8_t *real,
    size_t len,
    const tls_hello_info_t *info,
    const mirage_config_t *cfg
);

void mirage_get_stats(mirage_stats_t *out);

/* Reliable full write helper ignoring EINTR and suppressing SIGPIPE. */
int net_write_all(int fd, const uint8_t *buf, size_t n);

#endif
