#define _GNU_SOURCE
#include "../src/dns_cache.h"
#include "../src/alfredsni.h"
#include "../src/proxy.h"
#include "../src/tls_craft.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_decoy_exact_length_and_sni_parse(void) {
    size_t lengths[] = {175, 220, 300, 517, 1200, 1789};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        size_t len = lengths[i];
        uint8_t *buf = (uint8_t *)calloc(1, len);
        assert(buf);
        size_t n = tls_build_decoy_hello("www.cloudflare.com", buf, len);
        assert(n == len);

        tls_hello_info_t info;
        assert(tls_parse_client_hello(buf, len, &info) == 1);
        assert(info.is_client_hello == 1);
        assert(strcmp(info.sni_host, "www.cloudflare.com") == 0);
        assert(info.sni_len == strlen("www.cloudflare.com"));
        assert(memcmp(buf + info.sni_offset, "www.cloudflare.com", info.sni_len) == 0);

        size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
        assert(5 + rec_len == len);
        size_t hs_len = ((size_t)buf[6] << 16) | ((size_t)buf[7] << 8) | buf[8];
        assert(4 + hs_len == rec_len);
        /* Full-browser decoys (>= 300B) must carry TLS 1.3 key_share (0x0033). */
        if (len >= 300) {
            int found_ks = 0;
            for (size_t k = 0; k + 1 < len; k++) {
                if (buf[k] == 0x00 && buf[k + 1] == 0x33) { found_ks = 1; break; }
            }
            assert(found_ks);
        }
        free(buf);
    }
    /* Non-matching SessionID guarantee. */
    uint8_t real_sid[32];
    memset(real_sid, 0x42, sizeof(real_sid));
    uint8_t dec[517];
    assert(tls_build_decoy_hello_ex("www.cloudflare.com", dec, sizeof(dec), real_sid, sizeof(real_sid)) == sizeof(dec));
    uint8_t dsid[32];
    size_t dsid_len = 0;
    assert(tls_extract_session_id(dec, sizeof(dec), dsid, &dsid_len) == 1 && dsid_len == 32);
    assert(memcmp(dsid, real_sid, 32) != 0);
    /* Non-TLS traffic must not trigger mirage. */
    const uint8_t http_get[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    tls_hello_info_t info;
    assert(tls_parse_client_hello(http_get, sizeof(http_get) - 1, &info) == 0);
    printf("PASS: test_decoy_exact_length_and_sni_parse\n");
}

static void test_prefix_ttl_and_split_learning(void) {
    mirage_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.ttl = 6;
    mirage_engine_init(&cfg);

    struct sockaddr_in p4;
    memset(&p4, 0, sizeof(p4));
    p4.sin_family = AF_INET;
    inet_pton(AF_INET, "104.16.132.229", &p4.sin_addr);

    assert(mirage_prefix_ttl((struct sockaddr *)&p4, 6) == 6);
    assert(mirage_prefix_prefers_split((struct sockaddr *)&p4) == 0);

    /* Measured hop=9 derives safe TTL=7 (hop-2). */
    mirage_prefix_store_hop((struct sockaddr *)&p4, 9);
    int hop = 0;
    assert(mirage_prefix_cached_hop((struct sockaddr *)&p4, &hop) == 1 && hop == 9);
    assert(mirage_prefix_ttl((struct sockaddr *)&p4, 6) == 7);

    /* Reached event steps TTL down from 7 -> 5. */
    mirage_prefix_record_reached((struct sockaddr *)&p4, DROP_TTL, 7);
    assert(mirage_prefix_ttl((struct sockaddr *)&p4, 6) == 5);

    /* Reached at ttl=2 puts DROP_TTL in cooldown while IP_OPTIONS stays usable. */
    mirage_prefix_record_reached((struct sockaddr *)&p4, DROP_TTL, 2);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_TTL) == 0);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_IPOPT) == 1);

    /* Same /24 neighbor shares learned prefix state. */
    inet_pton(AF_INET, "104.16.132.10", &p4.sin_addr);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_TTL) == 0);

    /* Success resets cooldown and restores TTL preference. */
    mirage_prefix_record_success((struct sockaddr *)&p4, 1, DROP_TTL, 4);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_TTL) == 1);
    assert(mirage_prefix_ttl((struct sockaddr *)&p4, 6) == 4);

    /* Two DROP_IPOPT failures trigger DROP_IPOPT cooldown (without global split backoff). */
    mirage_prefix_record_mirage_fail((struct sockaddr *)&p4, DROP_IPOPT, 0);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_IPOPT) == 1);
    mirage_prefix_record_mirage_fail((struct sockaddr *)&p4, DROP_IPOPT, 0);
    assert(mirage_prefix_drop_usable((struct sockaddr *)&p4, DROP_IPOPT) == 0);

    /* IPv6 /48 prefix tracking works identically. */
    struct sockaddr_in6 p6;
    memset(&p6, 0, sizeof(p6));
    p6.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "2606:4700:4700::1111", &p6.sin6_addr);
    mirage_prefix_record_reached((struct sockaddr *)&p6, DROP_TTL, 7);
    assert(mirage_prefix_ttl((struct sockaddr *)&p6, 7) == 5);
    printf("PASS: test_prefix_ttl_and_split_learning\n");
}

static void test_host_port_parser(void) {
    char host[256];
    uint16_t port = 0;

    assert(proxy_parse_host_port("example.com:443", 80, host, sizeof(host), &port) == 0);
    assert(strcmp(host, "example.com") == 0 && port == 443);

    assert(proxy_parse_host_port("example.com", 443, host, sizeof(host), &port) == 0);
    assert(strcmp(host, "example.com") == 0 && port == 443);

    assert(proxy_parse_host_port("[::1]:10820", 80, host, sizeof(host), &port) == 0);
    assert(strcmp(host, "::1") == 0 && port == 10820);

    assert(proxy_parse_host_port("[2606:4700::1]", 443, host, sizeof(host), &port) == 0);
    assert(strcmp(host, "2606:4700::1") == 0 && port == 443);

    assert(proxy_parse_host_port("bad:99999", 80, host, sizeof(host), &port) != 0);
    printf("PASS: test_host_port_parser\n");
}

static int bind_ephemeral(int *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in s;
    memset(&s, 0, sizeof(s));
    s.sin_family = AF_INET;
    s.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&s, sizeof(s)) == 0);
    socklen_t sl = sizeof(s);
    assert(getsockname(fd, (struct sockaddr *)&s, &sl) == 0);
    *port_out = ntohs(s.sin_port);
    assert(listen(fd, 8) == 0);
    return fd;
}

typedef struct {
    int lfd;
    uint8_t received[1024];
    size_t received_len;
} echo_args_t;

static void *echo_tls_server(void *arg) {
    echo_args_t *ea = (echo_args_t *)arg;
    for (int iter = 0; iter < 2; iter++) {
        int cfd = accept(ea->lfd, NULL, NULL);
        if (cfd < 0) break;
        size_t total = 0;
        uint8_t tmp[512];
        while (total < 1024) {
            ssize_t n = recv(cfd, tmp, sizeof(tmp), 0);
            if (n <= 0) break;
            if (total + (size_t)n <= sizeof(ea->received)) {
                memcpy(ea->received + total, tmp, (size_t)n);
            }
            total += (size_t)n;
            /* Once we received a ClientHello record, echo back a fake ServerHello header. */
            if (total >= 5 && tmp[0] == 0x16) {
                /* Wait until full record arrives */
            }
            if (total >= 5 + (((size_t)ea->received[3] << 8) | ea->received[4])) {
                uint8_t sh[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00};
                send(cfd, sh, sizeof(sh), MSG_NOSIGNAL);
                break;
            }
        }
        ea->received_len = total;
        close(cfd);
    }
    return NULL;
}

static volatile sig_atomic_t g_test_stop = 0;

static void *run_proxy_thread(void *arg) {
    proxy_serve((const proxy_config_t *)arg, &g_test_stop);
    return NULL;
}

static void test_mixed_proxy_and_sni_split_e2e(void) {
    int echo_port = 0;
    int echo_lfd = bind_ephemeral(&echo_port);
    echo_args_t ea;
    memset(&ea, 0, sizeof(ea));
    ea.lfd = echo_lfd;
    pthread_t eth;
    assert(pthread_create(&eth, NULL, echo_tls_server, &ea) == 0);

    int proxy_port = 0;
    int tmp_lfd = bind_ephemeral(&proxy_port);
    close(tmp_lfd);

    proxy_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.bind_addr, "127.0.0.1");
    cfg.port = proxy_port;
    cfg.connect_timeout_ms = 3000;
    cfg.max_conns = 32;
    cfg.mirage.mode = MIRAGE_MODE_SPLIT;
    cfg.mirage.ttl = 6;
    cfg.mirage.auto_ttl = 1;
    cfg.mirage.force_drop = -1;
    cfg.mirage.split_delay_ms = 2;
    strcpy(cfg.mirage.work_dir, "/tmp");

    g_test_stop = 0;
    pthread_t pth;
    assert(pthread_create(&pth, NULL, run_proxy_thread, &cfg) == 0);
    usleep(150000);

    /* Craft a valid TLS ClientHello targeting blocked.example.com */
    uint8_t hello[260];
    size_t hlen = tls_build_decoy_hello("blocked.example.com", hello, sizeof(hello));
    assert(hlen == sizeof(hello));

    /* 1. SOCKS5 CONNECT + SNI split */
    struct sockaddr_in pa;
    memset(&pa, 0, sizeof(pa));
    pa.sin_family = AF_INET;
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    pa.sin_port = htons((uint16_t)proxy_port);

    int sc = socket(AF_INET, SOCK_STREAM, 0);
    assert(connect(sc, (struct sockaddr *)&pa, sizeof(pa)) == 0);
    const uint8_t greet[] = {0x05, 0x01, 0x00};
    assert(net_write_all(sc, greet, 3) == 0);
    uint8_t gresp[2];
    assert(recv(sc, gresp, 2, MSG_WAITALL) == 2 && gresp[1] == 0x00);
    uint8_t creq[] = {0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, (uint8_t)(echo_port >> 8), (uint8_t)(echo_port & 0xFF)};
    assert(net_write_all(sc, creq, sizeof(creq)) == 0);
    uint8_t crep[10];
    assert(recv(sc, crep, 10, MSG_WAITALL) == 10 && crep[1] == 0x00);
    assert(net_write_all(sc, hello, hlen) == 0);
    uint8_t sh[9];
    assert(recv(sc, sh, sizeof(sh), MSG_WAITALL) == 9 && sh[0] == 0x16 && sh[5] == 0x02);
    close(sc);
    assert(ea.received_len == hlen && memcmp(ea.received, hello, hlen) == 0);

    /* 2. HTTP CONNECT + SNI split on the exact same port */
    int hc = socket(AF_INET, SOCK_STREAM, 0);
    assert(connect(hc, (struct sockaddr *)&pa, sizeof(pa)) == 0);
    char hreq[128];
    int hrl = snprintf(hreq, sizeof(hreq), "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echo_port, echo_port);
    assert(net_write_all(hc, (const uint8_t *)hreq, (size_t)hrl) == 0);
    char hresp[64];
    ssize_t rn = recv(hc, hresp, sizeof(hresp) - 1, 0);
    assert(rn > 0);
    hresp[rn] = '\0';
    assert(strncmp(hresp, "HTTP/1.1 200", 12) == 0);
    assert(net_write_all(hc, hello, hlen) == 0);
    assert(recv(hc, sh, sizeof(sh), MSG_WAITALL) == 9 && sh[0] == 0x16 && sh[5] == 0x02);
    close(hc);

    g_test_stop = 1;
    pthread_join(pth, NULL);
    pthread_join(eth, NULL);
    close(echo_lfd);
    printf("PASS: test_mixed_proxy_and_sni_split_e2e\n");
}

static void *accept_drain_server(void *arg) {
    int lfd = *(int *)arg;
    while (!g_test_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        uint8_t buf[1024];
        ssize_t n = recv(cfd, buf, sizeof(buf), MSG_DONTWAIT);
        (void)n;
        close(cfd);
    }
    return NULL;
}

static void test_memfd_and_hop_without_tmpdir(void) {
    int hop_port = 0;
    int hop_lfd = bind_ephemeral(&hop_port);
    g_test_stop = 0;
    pthread_t hth;
    assert(pthread_create(&hth, NULL, accept_drain_server, &hop_lfd) == 0);

    struct sockaddr_in hsa;
    memset(&hsa, 0, sizeof(hsa));
    hsa.sin_family = AF_INET;
    hsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hsa.sin_port = htons((uint16_t)hop_port);

    int hcli = socket(AF_INET, SOCK_STREAM, 0);
    assert(hcli >= 0 && connect(hcli, (struct sockaddr *)&hsa, sizeof(hsa)) == 0);
    int hop = mirage_measure_hop(hcli, (const struct sockaddr *)&hsa);
    assert(hop >= 1);
    close(hcli);
    g_test_stop = 1;
    pthread_join(hth, NULL);
    close(hop_lfd);

    int port = 0;
    int lfd = bind_ephemeral(&port);
    echo_args_t ea;
    memset(&ea, 0, sizeof(ea));
    ea.lfd = lfd;
    pthread_t eth;
    assert(pthread_create(&eth, NULL, echo_tls_server, &ea) == 0);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli >= 0);
    assert(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0);

    mirage_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.mode = MIRAGE_MODE_MIRAGE;
    cfg.ttl = 6;
    cfg.auto_ttl = 0;
    cfg.force_drop = -1;
    strcpy(cfg.work_dir, "/nonexistent-android-dir-should-not-be-used");

    uint8_t hello[517];
    assert(tls_build_decoy_hello("target.example", hello, sizeof(hello)) == sizeof(hello));
    mirage_send_result_t mr;
    int rc = mirage_send_decoy_swap(cli, (const struct sockaddr *)&sa, hello, sizeof(hello), DROP_TTL, 6, &cfg, &mr);
    assert(rc >= 0);
    assert(mr.queued == 1);
    assert(strcmp(mr.backend, "memfd+sendfile") == 0 || strcmp(mr.backend, "vmsplice+splice") == 0);
    uint8_t sh[9];
    assert(recv(cli, sh, sizeof(sh), MSG_WAITALL) == 9 && sh[0] == 0x16);
    close(cli);

    /* Second connection to satisfy echo_tls_server loop */
    int cli2 = socket(AF_INET, SOCK_STREAM, 0);
    assert(connect(cli2, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(net_write_all(cli2, hello, sizeof(hello)) == 0);
    assert(recv(cli2, sh, sizeof(sh), MSG_WAITALL) == 9);
    close(cli2);

    pthread_join(eth, NULL);
    close(lfd);
    printf("PASS: test_memfd_and_hop_without_tmpdir (hop=%d backend=%s)\n", hop, mr.backend);
}

int main(void) {
    test_decoy_exact_length_and_sni_parse();
    test_prefix_ttl_and_split_learning();
    test_host_port_parser();
    test_memfd_and_hop_without_tmpdir();
    test_mixed_proxy_and_sni_split_e2e();
    printf("ALL ZERO-SNI TESTS PASSED!\n");
    return 0;
}
