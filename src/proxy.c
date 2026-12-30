#define _GNU_SOURCE
#include "proxy.h"
#include "dns_cache.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_HTTP_HDR 16384
#define FIRST_TLS_BUF 8192
#define RELAY_BUF 32768
#define HANDSHAKE_TIMEOUT_MS 10000
#define MIRAGE_PROBE_TIMEOUT_MS 2500

static pthread_mutex_t g_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active_conns = 0;

typedef struct {
    int cfd;
    const proxy_config_t *cfg;
    volatile sig_atomic_t *stop_flag;
} client_ctx_t;

static int recv_with_timeout(int fd, uint8_t *buf, size_t cap, int timeout_ms) {
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    int rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0) return -1;
    ssize_t n = recv(fd, buf, cap, 0);
    if (n <= 0) return -1;
    return (int)n;
}

static int read_exact_timeout(int fd, uint8_t *buf, size_t n, int timeout_ms) {
    size_t got = 0;
    while (got < n) {
        int r = recv_with_timeout(fd, buf + got, n - got, timeout_ms);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

int proxy_parse_host_port(const char *raw, uint16_t default_port, char *host_out, size_t host_cap, uint16_t *port_out) {
    if (!raw || !host_out || host_cap < 2 || !port_out) return -1;
    while (*raw == ' ' || *raw == '\t') raw++;
    size_t len = strlen(raw);
    while (len > 0 && (raw[len - 1] == ' ' || raw[len - 1] == '\t')) len--;
    if (len == 0) return -1;

    if (raw[0] == '[') {
        const char *rb = memchr(raw, ']', len);
        if (!rb) return -1;
        size_t hlen = (size_t)(rb - (raw + 1));
        if (hlen == 0 || hlen >= host_cap) return -1;
        memcpy(host_out, raw + 1, hlen);
        host_out[hlen] = '\0';
        size_t rem = len - (size_t)((rb + 1) - raw);
        if (rem == 0) {
            *port_out = default_port;
            return 0;
        }
        if (rb[1] != ':') return -1;
        char pbuf[16];
        if (rem - 1 == 0 || rem - 1 >= sizeof(pbuf)) return -1;
        memcpy(pbuf, rb + 2, rem - 1);
        pbuf[rem - 1] = '\0';
        long p = strtol(pbuf, NULL, 10);
        if (p < 1 || p > 65535) return -1;
        *port_out = (uint16_t)p;
        return 0;
    }

    const char *colon = NULL;
    for (size_t i = 0; i < len; i++) {
        if (raw[i] == ':') colon = raw + i;
    }
    if (!colon) {
        if (len >= host_cap) return -1;
        memcpy(host_out, raw, len);
        host_out[len] = '\0';
        *port_out = default_port;
        return 0;
    }
    size_t hlen = (size_t)(colon - raw);
    if (hlen == 0 || hlen >= host_cap) return -1;
    memcpy(host_out, raw, hlen);
    host_out[hlen] = '\0';
    size_t plen = len - hlen - 1;
    char pbuf[16];
    if (plen == 0 || plen >= sizeof(pbuf)) return -1;
    memcpy(pbuf, colon + 1, plen);
    pbuf[plen] = '\0';
    char *endp = NULL;
    long p = strtol(pbuf, &endp, 10);
    if (!endp || *endp != '\0' || p < 1 || p > 65535) return -1;
    *port_out = (uint16_t)p;
    return 0;
}

static void relay_bidi(int cfd, int ufd, volatile sig_atomic_t *stop_flag) {
    uint8_t buf[RELAY_BUF];
    int c_read = 1, u_read = 1;
    while ((c_read || u_read) && !(*stop_flag)) {
        struct pollfd pfd[2];
        int nfds = 0;
        int c_idx = -1, u_idx = -1;
        if (c_read) {
            c_idx = nfds;
            pfd[nfds].fd = cfd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        }
        if (u_read) {
            u_idx = nfds;
            pfd[nfds].fd = ufd;
            pfd[nfds].events = POLLIN;
            pfd[nfds].revents = 0;
            nfds++;
        }
        int rc = poll(pfd, (nfds_t)nfds, 30000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        if (c_idx >= 0 && (pfd[c_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) {
                c_read = 0;
                shutdown(ufd, SHUT_WR);
            } else if (net_write_all(ufd, buf, (size_t)n) != 0) {
                break;
            }
        }
        if (u_idx >= 0 && (pfd[u_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(ufd, buf, sizeof(buf), 0);
            if (n <= 0) {
                u_read = 0;
                shutdown(cfd, SHUT_WR);
            } else if (net_write_all(cfd, buf, (size_t)n) != 0) {
                break;
            }
        }
    }
}

/* Dispatch initial payload through the selected evasion mode with seamless auto-fallback.
 * Returns the active upstream fd (may replace `*ufd_io` on transparent reconnect), or -1 on error. */
static int send_initial_and_verify(
    int cfd,
    int *ufd_io,
    struct sockaddr_storage *peer,
    const char *host,
    uint16_t port,
    const uint8_t *first,
    size_t first_len,
    const proxy_config_t *cfg
) {
    int ufd = *ufd_io;
    tls_hello_info_t info;
    int is_tls = tls_parse_client_hello(first, first_len, &info);
    mirage_mode_t mode = cfg->mirage.mode;

    if (!is_tls || mode == MIRAGE_MODE_DIRECT) {
        return net_write_all(ufd, first, first_len) == 0 ? 0 : -1;
    }

    if (mode == MIRAGE_MODE_SPLIT) {
        if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
        mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
        return 0;
    }

    if (mode == MIRAGE_MODE_MIRAGE) {
        const char *incompat = NULL;
        if (mirage_socket_incompatible(ufd, &incompat)) {
            fprintf(stderr, "[zero-sni] socket incompatible (%s)\n", incompat);
            if (cfg->mirage.strict) return -1;
            if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
            mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
            return 0;
        }
        int drop_kind = DROP_TTL;
        int low_ttl = cfg->mirage.ttl;
        if (!mirage_pick_drop(ufd, (struct sockaddr *)peer, &cfg->mirage, &drop_kind, &low_ttl)) {
            fprintf(stderr, "[zero-sni] no usable decoy drop method\n");
            if (cfg->mirage.strict) return -1;
            if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
            mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
            return 0;
        }
        mirage_send_result_t mr;
        int mrc = mirage_send_decoy_swap(ufd, (struct sockaddr *)peer, first, first_len, drop_kind, low_ttl, &cfg->mirage, &mr);
        if (mrc == 0) {
            mirage_prefix_record_success((struct sockaddr *)peer, 1, drop_kind, mr.ttl_used);
            return 0;
        }
        if (mrc == 1 && mr.ttl_too_high) {
            mirage_prefix_record_reached((struct sockaddr *)peer, drop_kind, mr.ttl_used);
        } else {
            mirage_prefix_record_mirage_fail((struct sockaddr *)peer, drop_kind, mr.ttl_used);
        }
        if (cfg->mirage.strict) return -1;
        if (mr.queued) {
            close(ufd);
            socklen_t new_plen = 0;
            struct sockaddr_storage new_peer;
            int ufd2 = mirage_connect_host(host, port, cfg->connect_timeout_ms, &new_peer, &new_plen);
            if (ufd2 < 0) {
                *ufd_io = -1;
                return -1;
            }
            *ufd_io = ufd2;
            *peer = new_peer;
            ufd = ufd2;
        }
        if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
        mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
        return 0;
    }

    /* MIRAGE_MODE_AUTO: active hop-probed mirage (TTL -> lower-TTL retry -> IP_OPTIONS -> MD5),
     * falling back cleanly to SNI-midpoint split only when drop methods fail. */
    if (mirage_prefix_prefers_split((struct sockaddr *)peer)) {
        if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
        mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
        return 0;
    }

    const char *incompat = NULL;
    if (mirage_socket_incompatible(ufd, &incompat)) {
        fprintf(stderr, "[zero-sni] falling back to SNI-split (%s)\n", incompat);
        if (cfg->mirage.strict) return -1;
        if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
        mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
        return 0;
    }

    int drop_kind = DROP_TTL;
    int low_ttl = cfg->mirage.ttl;
    if (!mirage_pick_drop(ufd, (struct sockaddr *)peer, &cfg->mirage, &drop_kind, &low_ttl)) {
        mirage_prefix_record_split_backoff((struct sockaddr *)peer);
        fprintf(stderr, "[zero-sni] no usable decoy drop method; using SNI-split\n");
        if (cfg->mirage.strict) return -1;
        if (mirage_send_sni_split(ufd, first, first_len, &info, &cfg->mirage) != 0) return -1;
        mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
        return 0;
    }

    mirage_send_result_t mr;
    int mrc = mirage_send_decoy_swap(ufd, (struct sockaddr *)peer, first, first_len, drop_kind, low_ttl, &cfg->mirage, &mr);
    if (mrc == 1 && drop_kind == DROP_TTL && low_ttl > 2) {
        if (mr.ttl_too_high) {
            mirage_prefix_record_reached((struct sockaddr *)peer, drop_kind, mr.ttl_used);
        } else {
            mirage_prefix_record_mirage_fail((struct sockaddr *)peer, drop_kind, mr.ttl_used);
        }
        int retry_ttl = (low_ttl >= 4) ? (low_ttl - 2) : 2;
        close(ufd);
        socklen_t new_plen = 0;
        struct sockaddr_storage new_peer;
        int ufd_retry = mirage_connect_host(host, port, cfg->connect_timeout_ms, &new_peer, &new_plen);
        if (ufd_retry < 0) {
            *ufd_io = -1;
            return -1;
        }
        *ufd_io = ufd_retry;
        *peer = new_peer;
        ufd = ufd_retry;
        fprintf(stderr, "[zero-sni] retrying decoy with lower ttl=%d\n", retry_ttl);
        drop_kind = DROP_TTL;
        low_ttl = retry_ttl;
        mrc = mirage_send_decoy_swap(ufd, (struct sockaddr *)peer, first, first_len, drop_kind, low_ttl, &cfg->mirage, &mr);
    }

    if (mrc == 0) {
        uint8_t probe_buf[4096];
        int pn = recv_with_timeout(ufd, probe_buf, sizeof(probe_buf), MIRAGE_PROBE_TIMEOUT_MS);
        if (pn > 0 && probe_buf[0] != 0x15) {
            uint8_t rsid[32];
            size_t rsid_len = 0;
            int echoed = (mr.decoy_sid_len > 0 &&
                          tls_extract_session_id(probe_buf, (size_t)pn, rsid, &rsid_len) &&
                          rsid_len == mr.decoy_sid_len &&
                          memcmp(rsid, mr.decoy_sid, rsid_len) == 0);
            int dropped_state = mirage_check_decoy_dropped(ufd, &mr, first_len);
            if (echoed || dropped_state == 0) {
                fprintf(stderr, "[zero-sni] decoy (%s ttl=%d) reached server (%s)\n",
                        mirage_drop_name(drop_kind), mr.ttl_used,
                        echoed ? "ServerHello echoed decoy SessionID" : "acked without retransmission");
                mirage_prefix_record_reached((struct sockaddr *)peer, drop_kind, mr.ttl_used);
            } else {
                mirage_prefix_record_success((struct sockaddr *)peer, 1, drop_kind, mr.ttl_used);
            }
            return net_write_all(cfd, probe_buf, (size_t)pn) == 0 ? 0 : -1;
        }
        fprintf(stderr, "[zero-sni] no ServerHello after decoy (%s ttl=%d backend=%s); falling back to SNI-split\n",
                mirage_drop_name(drop_kind), mr.ttl_used, mr.backend);
        mirage_prefix_record_mirage_fail((struct sockaddr *)peer, drop_kind, mr.ttl_used);
    } else if (mrc == 1 && mr.ttl_too_high) {
        mirage_prefix_record_reached((struct sockaddr *)peer, drop_kind, mr.ttl_used);
    } else {
        mirage_prefix_record_mirage_fail((struct sockaddr *)peer, drop_kind, mr.ttl_used);
    }

    if (cfg->mirage.strict) return -1;

    /* Seamless 1-shot retry on a fresh TCP socket using SNI-midpoint segmentation. */
    close(ufd);
    socklen_t new_plen = 0;
    struct sockaddr_storage new_peer;
    int ufd2 = mirage_connect_host(host, port, cfg->connect_timeout_ms, &new_peer, &new_plen);
    if (ufd2 < 0) {
        *ufd_io = -1;
        return -1;
    }
    *ufd_io = ufd2;
    *peer = new_peer;
    if (mirage_send_sni_split(ufd2, first, first_len, &info, &cfg->mirage) != 0) return -1;
    mirage_prefix_record_success((struct sockaddr *)peer, 0, -1, cfg->mirage.ttl);
    return 0;
}

static void handle_socks5(int cfd, const proxy_config_t *cfg, volatile sig_atomic_t *stop_flag) {
    uint8_t nmethods = 0;
    if (read_exact_timeout(cfd, &nmethods, 1, HANDSHAKE_TIMEOUT_MS) != 0) return;
    uint8_t methods[256];
    if (nmethods > 0 && read_exact_timeout(cfd, methods, nmethods, HANDSHAKE_TIMEOUT_MS) != 0) return;
    int has_noauth = 0;
    for (int i = 0; i < nmethods; i++) {
        if (methods[i] == 0x00) {
            has_noauth = 1;
            break;
        }
    }
    if (!has_noauth) {
        const uint8_t rej[2] = {0x05, 0xFF};
        net_write_all(cfd, rej, 2);
        return;
    }
    const uint8_t ok_auth[2] = {0x05, 0x00};
    if (net_write_all(cfd, ok_auth, 2) != 0) return;

    uint8_t req[4];
    if (read_exact_timeout(cfd, req, 4, HANDSHAKE_TIMEOUT_MS) != 0 || req[0] != 0x05) return;
    if (req[1] != 0x01) {
        const uint8_t err_cmd[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        net_write_all(cfd, err_cmd, 10);
        return;
    }

    char host[256];
    uint16_t port = 0;
    uint8_t pbuf[2];
    if (req[3] == 0x01) {
        uint8_t ip4[4];
        if (read_exact_timeout(cfd, ip4, 4, HANDSHAKE_TIMEOUT_MS) != 0 ||
            read_exact_timeout(cfd, pbuf, 2, HANDSHAKE_TIMEOUT_MS) != 0) return;
        inet_ntop(AF_INET, ip4, host, sizeof(host));
        port = (uint16_t)(((uint16_t)pbuf[0] << 8) | pbuf[1]);
    } else if (req[3] == 0x03) {
        uint8_t dlen = 0;
        if (read_exact_timeout(cfd, &dlen, 1, HANDSHAKE_TIMEOUT_MS) != 0 || dlen == 0) return;
        if (read_exact_timeout(cfd, (uint8_t *)host, dlen, HANDSHAKE_TIMEOUT_MS) != 0) return;
        host[dlen] = '\0';
        if (read_exact_timeout(cfd, pbuf, 2, HANDSHAKE_TIMEOUT_MS) != 0) return;
        port = (uint16_t)(((uint16_t)pbuf[0] << 8) | pbuf[1]);
    } else if (req[3] == 0x04) {
        uint8_t ip6[16];
        if (read_exact_timeout(cfd, ip6, 16, HANDSHAKE_TIMEOUT_MS) != 0 ||
            read_exact_timeout(cfd, pbuf, 2, HANDSHAKE_TIMEOUT_MS) != 0) return;
        inet_ntop(AF_INET6, ip6, host, sizeof(host));
        port = (uint16_t)(((uint16_t)pbuf[0] << 8) | pbuf[1]);
    } else {
        const uint8_t err_atyp[10] = {0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        net_write_all(cfd, err_atyp, 10);
        return;
    }

    struct sockaddr_storage peer;
    socklen_t plen = 0;
    int ufd = mirage_connect_host(host, port, cfg->connect_timeout_ms, &peer, &plen);
    if (ufd < 0) {
        const uint8_t err_conn[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        net_write_all(cfd, err_conn, 10);
        return;
    }
    const uint8_t ok_rep[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (net_write_all(cfd, ok_rep, 10) != 0) {
        close(ufd);
        return;
    }

    uint8_t first[FIRST_TLS_BUF];
    int fn = recv_with_timeout(cfd, first, sizeof(first), 5000);
    if (fn > 0) {
        if (send_initial_and_verify(cfd, &ufd, &peer, host, port, first, (size_t)fn, cfg) != 0) {
            if (ufd >= 0) close(ufd);
            return;
        }
    } else {
        close(ufd);
        return;
    }

    relay_bidi(cfd, ufd, stop_flag);
    if (ufd >= 0) close(ufd);
}

static void handle_http(int cfd, uint8_t first_byte, const proxy_config_t *cfg, volatile sig_atomic_t *stop_flag) {
    char raw[MAX_HTTP_HDR + 1];
    raw[0] = (char)first_byte;
    size_t got = 1;
    char *hdr_end = NULL;

    while (got < MAX_HTTP_HDR) {
        int n = recv_with_timeout(cfd, (uint8_t *)raw + got, MAX_HTTP_HDR - got, HANDSHAKE_TIMEOUT_MS);
        if (n <= 0) return;
        got += (size_t)n;
        raw[got] = '\0';
        hdr_end = strstr(raw, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) return;

    size_t hdr_len = (size_t)((hdr_end + 4) - raw);
    const uint8_t *leftover = (const uint8_t *)(raw + hdr_len);
    size_t leftover_len = got - hdr_len;

    char *line_end = strstr(raw, "\r\n");
    if (!line_end) return;
    *line_end = '\0';

    char *sp1 = strchr(raw, ' ');
    if (!sp1) return;
    *sp1 = '\0';
    char *uri = sp1 + 1;
    char *sp2 = strchr(uri, ' ');
    const char *version = "HTTP/1.1";
    if (sp2) {
        *sp2 = '\0';
        version = sp2 + 1;
    }

    if (strcasecmp(raw, "CONNECT") == 0) {
        char host[256];
        uint16_t port = 443;
        if (proxy_parse_host_port(uri, 443, host, sizeof(host), &port) != 0) return;
        struct sockaddr_storage peer;
        socklen_t plen = 0;
        int ufd = mirage_connect_host(host, port, cfg->connect_timeout_ms, &peer, &plen);
        if (ufd < 0) {
            const char *bad = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            net_write_all(cfd, (const uint8_t *)bad, strlen(bad));
            return;
        }
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        if (net_write_all(cfd, (const uint8_t *)ok, strlen(ok)) != 0) {
            close(ufd);
            return;
        }

        uint8_t first[FIRST_TLS_BUF];
        size_t fn = 0;
        if (leftover_len > 0) {
            fn = leftover_len < sizeof(first) ? leftover_len : sizeof(first);
            memcpy(first, leftover, fn);
        } else {
            int r = recv_with_timeout(cfd, first, sizeof(first), 5000);
            if (r <= 0) {
                close(ufd);
                return;
            }
            fn = (size_t)r;
        }
        if (send_initial_and_verify(cfd, &ufd, &peer, host, port, first, fn, cfg) != 0) {
            if (ufd >= 0) close(ufd);
            return;
        }
        relay_bidi(cfd, ufd, stop_flag);
        if (ufd >= 0) close(ufd);
        return;
    }

    if (strncasecmp(uri, "http://", 7) == 0) {
        const char *after = uri + 7;
        const char *slash = strchr(after, '/');
        char auth[300];
        const char *path = "/";
        if (slash) {
            size_t al = (size_t)(slash - after);
            if (al == 0 || al >= sizeof(auth)) return;
            memcpy(auth, after, al);
            auth[al] = '\0';
            path = slash;
        } else {
            if (strlen(after) >= sizeof(auth)) return;
            strcpy(auth, after);
        }
        char host[256];
        uint16_t port = 80;
        if (proxy_parse_host_port(auth, 80, host, sizeof(host), &port) != 0) return;
        struct sockaddr_storage peer;
        socklen_t plen = 0;
        int ufd = mirage_connect_host(host, port, cfg->connect_timeout_ms, &peer, &plen);
        if (ufd < 0) {
            const char *bad = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            net_write_all(cfd, (const uint8_t *)bad, strlen(bad));
            return;
        }

        char req_head[MAX_HTTP_HDR + 64];
        int pos = snprintf(req_head, sizeof(req_head), "%s %s %s\r\n", raw, path, version);
        char *cur = line_end + 2;
        while (cur < hdr_end && pos > 0 && (size_t)pos < sizeof(req_head) - 64) {
            char *next = strstr(cur, "\r\n");
            if (!next || next == cur) break;
            *next = '\0';
            if (strncasecmp(cur, "proxy-connection:", 17) != 0 &&
                strncasecmp(cur, "proxy-authorization:", 20) != 0 &&
                strncasecmp(cur, "connection:", 11) != 0) {
                pos += snprintf(req_head + pos, sizeof(req_head) - (size_t)pos, "%s\r\n", cur);
            }
            cur = next + 2;
        }
        pos += snprintf(req_head + pos, sizeof(req_head) - (size_t)pos, "Connection: close\r\n\r\n");
        if (net_write_all(ufd, (const uint8_t *)req_head, (size_t)pos) != 0 ||
            (leftover_len > 0 && net_write_all(ufd, leftover, leftover_len) != 0)) {
            close(ufd);
            return;
        }
        relay_bidi(cfd, ufd, stop_flag);
        close(ufd);
        return;
    }

    const char *mna = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    net_write_all(cfd, (const uint8_t *)mna, strlen(mna));
}

static void *client_thread(void *arg) {
    client_ctx_t *ctx = (client_ctx_t *)arg;
    int cfd = ctx->cfd;
    const proxy_config_t *cfg = ctx->cfg;
    volatile sig_atomic_t *stop_flag = ctx->stop_flag;
    free(ctx);

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    uint8_t first = 0;
    if (recv_with_timeout(cfd, &first, 1, HANDSHAKE_TIMEOUT_MS) == 1) {
        if (first == 0x05) {
            handle_socks5(cfd, cfg, stop_flag);
        } else if (first >= 'A' && first <= 'Z') {
            handle_http(cfd, first, cfg, stop_flag);
        }
    }

    close(cfd);
    pthread_mutex_lock(&g_conn_mu);
    if (g_active_conns > 0) g_active_conns--;
    pthread_mutex_unlock(&g_conn_mu);
    return NULL;
}

static int bind_listener(const char *bind_ip, int port) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t slen = 0;

    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, bind_ip, &v4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_addr = v4;
        s4->sin_port = htons((uint16_t)port);
        slen = sizeof(*s4);
    } else if (inet_pton(AF_INET6, bind_ip, &v6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = v6;
        s6->sin6_port = htons((uint16_t)port);
        slen = sizeof(*s6);
    } else {
        return -1;
    }

    int lfd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (ss.ss_family == AF_INET6) {
        int zero = 0;
        setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    }
    if (bind(lfd, (struct sockaddr *)&ss, slen) != 0) {
        close(lfd);
        return -1;
    }
    if (listen(lfd, 128) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

int proxy_serve(const proxy_config_t *cfg, volatile sig_atomic_t *stop_flag) {
    mirage_engine_init(&cfg->mirage);
    int lfd = bind_listener(cfg->bind_addr, cfg->port);
    if (lfd < 0) {
        perror("bind/listen");
        return 1;
    }

    fprintf(stderr,
            "[zero-sni] listening on %s:%d (mode=%s, ttl=%d, auto_ttl=%s, sni=%s, max_conns=%d)\n",
            cfg->bind_addr, cfg->port,
            mirage_mode_name(cfg->mirage.mode),
            cfg->mirage.ttl,
            cfg->mirage.auto_ttl ? "on" : "off",
            cfg->mirage.fake_sni[0] ? cfg->mirage.fake_sni : "auto-rotate",
            cfg->max_conns);
    fflush(stderr);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024); /* Lean 256KB stack per worker */

    while (!(*stop_flag)) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        int rc = poll(&pfd, 1, 500);
        if (rc <= 0) continue;

        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == ECONNABORTED) continue;
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
            nanosleep(&ts, NULL);
            continue;
        }

        pthread_mutex_lock(&g_conn_mu);
        if (g_active_conns >= cfg->max_conns) {
            pthread_mutex_unlock(&g_conn_mu);
            close(cfd);
            continue;
        }
        g_active_conns++;
        pthread_mutex_unlock(&g_conn_mu);

        client_ctx_t *ctx = (client_ctx_t *)malloc(sizeof(*ctx));
        if (!ctx) {
            pthread_mutex_lock(&g_conn_mu);
            g_active_conns--;
            pthread_mutex_unlock(&g_conn_mu);
            close(cfd);
            continue;
        }
        ctx->cfd = cfd;
        ctx->cfg = cfg;
        ctx->stop_flag = stop_flag;

        pthread_t th;
        if (pthread_create(&th, &attr, client_thread, ctx) != 0) {
            free(ctx);
            pthread_mutex_lock(&g_conn_mu);
            g_active_conns--;
            pthread_mutex_unlock(&g_conn_mu);
            close(cfd);
        }
    }

    pthread_attr_destroy(&attr);
    close(lfd);

    mirage_stats_t st;
    mirage_get_stats(&st);
    fprintf(stderr,
            "[zero-sni] stopped (tls=%llu, mirage_ok=%llu, ttl_too_high=%llu, fallback=%llu, split=%llu)\n",
            (unsigned long long)st.total_tls,
            (unsigned long long)st.mirage_ok,
            (unsigned long long)st.mirage_ttl_too_high,
            (unsigned long long)st.mirage_fallback_split,
            (unsigned long long)st.split_sent);
    return 0;
}
