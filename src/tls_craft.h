#ifndef ALFRED_MIRAGE_TLS_CRAFT_H
#define ALFRED_MIRAGE_TLS_CRAFT_H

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

/* Build a realistic TLS 1.3 ClientHello (with GREASE, browser extensions, and RFC 7685
 * padding) carrying `fake_sni` and matching `target_len` byte-for-byte.
 * Returns `target_len` on success, or `0` if `target_len` cannot hold a valid decoy. */
size_t tls_build_decoy_hello(const char *fake_sni, uint8_t *out, size_t target_len);

/* Fill `buf[0..len]` with OS cryptographic randomness (/dev/urandom fallback to PRNG). */
void mirage_random_bytes(uint8_t *buf, size_t len);

/* Pick a plausible random CDN/HTTPS SNI when none is fixed. */
const char *mirage_pick_default_sni(void);

#endif
