# Zero-Sni v0.1.0

*(Formerly `AlfredSni`)*

Ultra-lightweight (~30–45 KB stripped C11), unprivileged **zero-copy TLS SNI evasion proxy** built from scratch for **Linux (`x86_64` static musl, `aarch64`)** and **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`)**.

## Why Zero-Sni?
- **Zero-copy `sendfile()` + `mmap()` page-swap with `TCP_INFO` pacing:** sends a realistic **Chrome/BoringSSL TLS 1.3 decoy ClientHello** (GREASE, `supported_versions`, `supported_groups`, `ec_point_formats`, `signature_algorithms`, `psk_key_exchange_modes`, ALPN, and exact-length RFC 7685 `padding`) with low `IP_TTL` / `IPV6_UNICAST_HOPS`, paces the swap using kernel handshake RTT (`tcpi_rtt`) instead of blind sleeps, and detects early server ACKs (`tcpi_unacked == 0`).
- **Adaptive per-prefix Auto-TTL & hybrid SNI-midpoint split fallback:** caches learned TTLs per IPv4 `/24` and IPv6 `/48` prefix. If a middlebox inspects retransmissions, ACKs the decoy early, or a driver does not do zero-copy page references, `auto` mode transparently retries the connection on a fresh socket by **splitting the TLS ClientHello squarely inside the SNI hostname**.
- **Mixed SOCKS5 + HTTP Proxy on One Port (`--bind`):** speaks RFC 1928 SOCKS5 (`CONNECT` IPv4/IPv6/domain) **and** HTTP `CONNECT` / plain HTTP forward proxy automatically.
- **Full IPv4 + IPv6 Support:** handles `IP_TTL`, `IPV6_UNICAST_HOPS`, and dual-stack IPv4-mapped IPv6 sockets.
- **TTL DNS Cache + Lean Worker Model:** 256-entry 60 s DNS cache, bounded `--max-conns` (`256`), lean `256 KB` worker stacks, clean TCP half-close (`shutdown(SHUT_WR)`), and Android/Throne parent-death watchdog (`--parent-pid` / `ALFRED_PARENT_PID`).
- **Independent original C11 implementation:** zero external dependencies, GPL-3.0 licensed.

## Downloads
Latest prebuilt binaries (`x86_64` static musl, `aarch64`, and Android `.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64`) plus `SHA256SUMS.txt` are available on the [**Releases (`v0.1.0`)**](https://github.com/AlfredRttz/Zero-Sni/releases/tag/v0.1.0) page.

## Build & Test
```bash
make test
make
```

## Usage
```bash
# Auto mode (zero-copy low-TTL mirage + automatic SNI-split fallback)
./alfredsni --bind 127.0.0.1:10820 --mode auto --ttl 6

# Force SNI-midpoint TCP splitting (zero kernel race dependency)
./alfredsni --bind 127.0.0.1:10820 --mode split --split-delay 4

# Fixed decoy SNI on IPv6 loopback
./alfredsni --bind [::1]:10820 --sni www.cloudflare.com --ttl 5 --work-dir ~/.alfredsni
```

> **Note:** Zero-copy `sendfile()` + `mmap()` page-swap specifically targets Linux and Android kernels. Some networks perform full TCP stream reassembly or inspect retransmissions; `--mode auto` handles those automatically via SNI-midpoint splitting.

## License
GPL-3.0
