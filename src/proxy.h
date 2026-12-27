#ifndef ALFRED_MIRAGE_PROXY_H
#define ALFRED_MIRAGE_PROXY_H

#include "mirage.h"
#include <signal.h>

typedef struct {
    char bind_addr[128];
    int port;
    int connect_timeout_ms;
    int max_conns;
    mirage_config_t mirage;
} proxy_config_t;

/* Run the mixed SOCKS5 + HTTP proxy server until `*stop_flag` becomes non-zero. */
int proxy_serve(const proxy_config_t *cfg, volatile sig_atomic_t *stop_flag);

/* Helper exposed for unit tests: parse `host:port` (handles IPv4, domain, `[IPv6]:port`). */
int proxy_parse_host_port(const char *raw, uint16_t default_port, char *host_out, size_t host_cap, uint16_t *port_out);

#endif
