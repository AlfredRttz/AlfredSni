#define _GNU_SOURCE
#include "proxy.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define ZERO_SNI_VERSION "0.1.0"

static volatile sig_atomic_t g_stop = 0;
static pid_t g_initial_ppid = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void *parent_watchdog(void *arg) {
    (void)arg;
    while (!g_stop) {
        usleep(500000);
        if (g_initial_ppid > 1 && getppid() != g_initial_ppid) {
            fprintf(stderr, "[zero-sni] parent process exited; shutting down cleanly\n");
            g_stop = 1;
            break;
        }
    }
    return NULL;
}

static void print_help(const char *prog) {
    printf(
        "Zero-Sni v%s — Unprivileged Zero-Copy TLS SNI Evasion Proxy (SOCKS5 + HTTP)\n\n"
        "Usage: %s [options]\n\n"
        "Options:\n"
        "  --bind <IP:PORT>       Mixed SOCKS5+HTTP bind address (default 127.0.0.1:10820)\n"
        "  --port <PORT>          Loopback port shorthand (default 10820)\n"
        "  --mode <MODE>          auto (mirage -> sni-split fallback), mirage, split, direct\n"
        "  --sni <HOST>           Fixed decoy SNI hostname (omit to auto-rotate CDN SNIs)\n"
        "  --ttl <1..32>          Initial low IP_TTL / IPV6_UNICAST_HOPS for decoy (default 6)\n"
        "  --no-auto-ttl          Disable active hop probing & adaptive per-/24 & /48 TTL tuning\n"
        "  --strict               Close connection instead of falling back to SNI-split\n"
        "  --split-delay <MS>     Delay between SNI-midpoint TCP segments (default 4 ms)\n"
        "  --timeout <MS>         Upstream TCP connect timeout (default 8000 ms)\n"
        "  --max-conns <N>        Maximum concurrent proxy sessions (default 256)\n"
        "  --work-dir <DIR>       Last-resort temp dir fallback (prefers memfd/vmsplice, then $TMPDIR)\n"
        "  --parent-pid <PID>     Exit automatically when parent PID terminates\n"
        "  --version              Print version and exit\n"
        "  --help                 Print this help and exit\n",
        ZERO_SNI_VERSION, prog);
}

int main(int argc, char **argv) {
    proxy_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    strcpy(cfg.bind_addr, "127.0.0.1");
    cfg.port = 10820;
    cfg.connect_timeout_ms = 8000;
    cfg.max_conns = 256;
    cfg.mirage.mode = MIRAGE_MODE_AUTO;
    cfg.mirage.ttl = 6;
    cfg.mirage.auto_ttl = 1;
    cfg.mirage.strict = 0;
    cfg.mirage.force_drop = -1;
    cfg.mirage.split_chunk = 4;
    cfg.mirage.split_delay_ms = 4;
    const char *env_tmp = getenv("TMPDIR");
    if (env_tmp && env_tmp[0]) {
        strncpy(cfg.mirage.work_dir, env_tmp, sizeof(cfg.mirage.work_dir) - 1);
        cfg.mirage.work_dir[sizeof(cfg.mirage.work_dir) - 1] = '\0';
    } else {
        strcpy(cfg.mirage.work_dir, "/tmp");
    }

    int watch_parent = 0;
    const char *env_ppid = getenv("ALFRED_PARENT_PID");
    if (env_ppid && atoi(env_ppid) > 1) watch_parent = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("zero-sni %s\n", ZERO_SNI_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--no-auto-ttl") == 0) {
            cfg.mirage.auto_ttl = 0;
            continue;
        }
        if (strcmp(argv[i], "--strict") == 0) {
            cfg.mirage.strict = 1;
            continue;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "missing value for option: %s\n", argv[i]);
            return 2;
        }
        if (strcmp(argv[i], "--bind") == 0) {
            uint16_t parsed_port = 0;
            if (proxy_parse_host_port(argv[++i], (uint16_t)cfg.port, cfg.bind_addr, sizeof(cfg.bind_addr), &parsed_port) != 0) {
                fprintf(stderr, "invalid --bind value\n");
                return 2;
            }
            cfg.port = (int)parsed_port;
        } else if (strcmp(argv[i], "--port") == 0) {
            cfg.port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mode") == 0) {
            cfg.mirage.mode = mirage_parse_mode(argv[++i]);
        } else if (strcmp(argv[i], "--sni") == 0) {
            strncpy(cfg.mirage.fake_sni, argv[++i], sizeof(cfg.mirage.fake_sni) - 1);
            cfg.mirage.fake_sni[sizeof(cfg.mirage.fake_sni) - 1] = '\0';
        } else if (strcmp(argv[i], "--ttl") == 0) {
            cfg.mirage.ttl = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--split-delay") == 0) {
            cfg.mirage.split_delay_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--timeout") == 0) {
            cfg.connect_timeout_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-conns") == 0) {
            cfg.max_conns = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--work-dir") == 0) {
            strncpy(cfg.mirage.work_dir, argv[++i], sizeof(cfg.mirage.work_dir) - 1);
            cfg.mirage.work_dir[sizeof(cfg.mirage.work_dir) - 1] = '\0';
        } else if (strcmp(argv[i], "--parent-pid") == 0) {
            if (atoi(argv[++i]) > 1) watch_parent = 1;
        } else {
            fprintf(stderr, "unknown option: %s (try --help)\n", argv[i]);
            return 2;
        }
    }

    if (cfg.port < 1 || cfg.port > 65535) cfg.port = 10820;
    if (cfg.mirage.ttl < 1 || cfg.mirage.ttl > 32) cfg.mirage.ttl = 6;
    if (cfg.max_conns < 8) cfg.max_conns = 8;
    if (cfg.max_conns > 2048) cfg.max_conns = 2048;
    if (cfg.connect_timeout_ms < 500) cfg.connect_timeout_ms = 500;
    if (cfg.mirage.split_delay_ms < 0) cfg.mirage.split_delay_ms = 0;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    pthread_t wd_thread;
    int wd_started = 0;
    if (watch_parent) {
        g_initial_ppid = getppid();
        if (g_initial_ppid > 1 && pthread_create(&wd_thread, NULL, parent_watchdog, NULL) == 0) {
            wd_started = 1;
        }
    }

    int rc = proxy_serve(&cfg, &g_stop);
    g_stop = 1;
    if (wd_started) {
        pthread_join(wd_thread, NULL);
    }
    return rc;
}
