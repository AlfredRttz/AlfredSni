#ifndef ALFRED_MIRAGE_ENGINE_H
#define ALFRED_MIRAGE_ENGINE_H

#include "tls_craft.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum {
    MIRAGE_MODE_AUTO = 0,   /* Zero-copy low-TTL mirage first, seamless SNI-split fallback */
    MIRAGE_MODE_MIRAGE = 1, /* Force low-TTL sendfile+mmap page-swap */
    MIRAGE_MODE_SPLIT = 2,  /* Force SNI-midpoint TCP segmentation */
    MIRAGE_MODE_DIRECT = 3, /* Plain passthrough */
} mirage_mode_t;

typedef struct {
    mirage_mode_t mode;
    char fake_sni[256]; /* Empty = rotate CDN SNIs automatically */
    int ttl;            /* Initial low hop limit for decoy (1..32, default 6) */
    int auto_ttl;       /* Adjust cached TTL downward when peer ACKs decoy early */
    int split_chunk;    /* Fallback chunk size for non-SNI splits (default 4) */
    int split_delay_ms; /* Gap between TCP split segments (default 4 ms) */
    char work_dir[512]; /* Directory for fallback unlinked temp file */
} mirage_config_t;

typedef struct {
    int used_mirage;
    int used_split;
    int ttl_used;
    int ttl_too_high; /* Peer ACKed before swap — decoy likely reached real server */
    int swap_ok;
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

/* Query cached strategy for a connected peer prefix (/24 IPv4 or /48 IPv6). */
int mirage_prefix_ttl(const struct sockaddr *peer, int default_ttl);
int mirage_prefix_prefers_split(const struct sockaddr *peer);
void mirage_prefix_record_success(const struct sockaddr *peer, int used_mirage, int ttl_used);
void mirage_prefix_record_mirage_fail(const struct sockaddr *peer, int ttl_too_high, int ttl_used);

/* Transmit `real[0..len]` using zero-copy sendfile()+mmap() page-swap with TCP_INFO pacing. */
int mirage_send_decoy_swap(
    int sock_fd,
    const struct sockaddr *peer,
    const uint8_t *real,
    size_t len,
    const mirage_config_t *cfg,
    mirage_send_result_t *res
);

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
