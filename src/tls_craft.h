#ifndef ALFRED_SNI_TLS_CRAFT_H
#define ALFRED_SNI_TLS_CRAFT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int is_client_hello;
    size_t sni_offset;  /* Offset of the SNI hostname bytes inside the record */
    size_t sni_len;     /* Length of the SNI hostname bytes */
    char sni_host[256]; /* Null-terminated extracted SNI (if present) */
} tls_hello_info_t;

/* Inspect `buf[0..len]` for a TLS Handshake ClientHello and locate its SNI hostname. */
int tls_parse_client_hello(const uint8_t *buf, size_t len, tls_hello_info_t *info);

/* Extract legacy_session_id from a TLS ClientHello or ServerHello record.
 * Returns 1 if a non-empty session ID was copied into `sid_out`, else 0. */
int tls_extract_session_id(const uint8_t *buf, size_t len, uint8_t sid_out[32], size_t *sid_len_out);

/* Build a realistic TLS 1.3 ClientHello (with GREASE, X25519 key_share, browser extensions,
 * and RFC 7685 padding) carrying `fake_sni` and matching `target_len` byte-for-byte.
 * Returns `target_len` on success, or `0` if `target_len` cannot hold a valid decoy. */
size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t target_len);

/* Same as tls_build_decoy_hello, ensuring the decoy's TLS 1.3 session ID differs from `real_sid`. */
size_t tls_build_decoy_hello_ex(
    const char *fake_sni,
    uint8_t *out,
    size_t target_len,
    const uint8_t *real_sid,
    size_t real_sid_len
);

/* Fill `buf[0..len]` with OS cryptographic randomness (/dev/urandom fallback to PRNG). */
void mirage_random_bytes(uint8_t *buf, size_t len);

/* Pick a plausible random CDN/HTTPS SNI when none is fixed. */
const char *mirage_pick_default_sni(void);

#endif
