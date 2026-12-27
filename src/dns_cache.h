#ifndef ALFRED_MIRAGE_DNS_CACHE_H
#define ALFRED_MIRAGE_DNS_CACHE_H

#include <netdb.h>
#include <sys/socket.h>

/* Connect to `host:port` with a thread-safe TTL DNS cache (256 entries, 60s TTL)
 * and bounded non-blocking TCP connect timeout. Writes the connected sockaddr into `peer_out`.
 * Returns connected fd, or -1 on failure. */
int mirage_connect_host(
    const char *host,
    uint16_t port,
    int timeout_ms,
    struct sockaddr_storage *peer_out,
    socklen_t *peer_len_out
);

/* Exposed for unit testing. */
void mirage_dns_cache_clear(void);

#endif
