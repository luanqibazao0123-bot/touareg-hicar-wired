/**
 * @file hicar_dmsdp.c
 * @brief Huawei Wired HiCar DMSDP (Business 20) Control, Device Records,
 *        speaker1 Downlink Audio & mic1 Uplink Audio Implementation (Pure C11).
 */

#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "hicar_dmsdp.h"
#include "hicar_common.h"

#include "mbedtls/aes.h"
#include "cJSON.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET dmsdp_sock_t;
typedef int    dmsdp_socklen_t;
#define DMSDP_INVALID_SOCK INVALID_SOCKET
#define DMSDP_CLOSESOCK(s) closesocket(s)
typedef CRITICAL_SECTION dmsdp_mutex_t;
static inline void dmsdp_mutex_init(dmsdp_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void dmsdp_mutex_destroy(dmsdp_mutex_t *m) { DeleteCriticalSection(m); }
static inline void dmsdp_mutex_lock(dmsdp_mutex_t *m)    { EnterCriticalSection(m); }
static inline void dmsdp_mutex_unlock(dmsdp_mutex_t *m)  { LeaveCriticalSection(m); }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int       dmsdp_sock_t;
typedef socklen_t dmsdp_socklen_t;
#define DMSDP_INVALID_SOCK (-1)
#define DMSDP_CLOSESOCK(s) close(s)
typedef pthread_mutex_t dmsdp_mutex_t;
static inline void dmsdp_mutex_init(dmsdp_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void dmsdp_mutex_destroy(dmsdp_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void dmsdp_mutex_lock(dmsdp_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void dmsdp_mutex_unlock(dmsdp_mutex_t *m)  { pthread_mutex_unlock(m); }
#endif

#define DMSDP_TAG            "DMSDP"
#define DMSDP_RX_BUF_CAP     70000u
#define DMSDP_PLAIN_BUF_CAP  66000u
#define DMSDP_TX_BUF_CAP     66000u
#define DMSDP_MAX_HEADERS    32

/* ============================================================================
 * 1. Portable String, EA, CRC-16/ARC & Socket Utilities (file-local static)
 * ============================================================================ */

static int dmsdp_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int dmsdp_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int la = tolower(ca);
        int lb = tolower(cb);
        if (la != lb) return la - lb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static int dmsdp_ea_encode(uint32_t value, uint8_t out[4]) {
    if (value > 0x0FFFFFFFu) return -1;
    int n = 0;
    for (;;) {
        uint8_t b = (uint8_t)(value & 0x7Fu);
        value >>= 7;
        if (value == 0u) {
            out[n++] = (uint8_t)(b | 0x80u);
            return n;
        }
        out[n++] = b;
    }
}

static int dmsdp_ea_decode(const uint8_t *buf, size_t len, uint32_t *out_val) {
    if (!buf || !out_val) return -1;
    uint32_t v = 0u;
    size_t max_n = len < 4u ? len : 4u;
    for (size_t i = 0u; i < max_n; i++) {
        v |= (uint32_t)(buf[i] & 0x7Fu) << (7u * i);
        if (buf[i] & 0x80u) {
            *out_val = v;
            return (int)(i + 1u);
        }
    }
    return (len >= 4u) ? -1 : 0;
}

static uint16_t dmsdp_crc16_arc(const uint8_t *data, size_t len) {
    uint16_t crc = 0x0000u;
    for (size_t i = 0u; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? (uint16_t)((crc >> 1) ^ 0xA001u) : (uint16_t)(crc >> 1);
        }
    }
    return crc;
}

static void dmsdp_wsa_init_once(void) {
#ifdef _WIN32
    static volatile LONG g_wsa_done = 0;
    if (InterlockedCompareExchange(&g_wsa_done, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
#endif
}

static void dmsdp_sock_set_nodelay(dmsdp_sock_t fd) {
    int opt = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&opt, sizeof(opt));
}

static int dmsdp_sock_wait_readable(dmsdp_sock_t fd, int timeout_ms) {
    if (fd == DMSDP_INVALID_SOCK) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    int rc = select(0, &rfds, NULL, NULL, &tv);
#else
    int rc = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (rc < 0 && errno == EINTR) return 0;
#endif
    return rc;
}

static int dmsdp_sock_wait_two_readable(dmsdp_sock_t fd1, dmsdp_sock_t fd2, int timeout_ms,
                                        bool *r1, bool *r2) {
    if (r1) *r1 = false;
    if (r2) *r2 = false;
    if (fd1 == DMSDP_INVALID_SOCK && fd2 == DMSDP_INVALID_SOCK) return -1;

    fd_set rfds;
    FD_ZERO(&rfds);
#ifndef _WIN32
    int maxfd = -1;
#endif
    if (fd1 != DMSDP_INVALID_SOCK) {
        FD_SET(fd1, &rfds);
#ifndef _WIN32
        if (fd1 > maxfd) maxfd = fd1;
#endif
    }
    if (fd2 != DMSDP_INVALID_SOCK) {
        FD_SET(fd2, &rfds);
#ifndef _WIN32
        if (fd2 > maxfd) maxfd = fd2;
#endif
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    int rc = select(0, &rfds, NULL, NULL, &tv);
#else
    int rc = select(maxfd + 1, &rfds, NULL, NULL, &tv);
    if (rc < 0 && errno == EINTR) return 0;
#endif
    if (rc > 0) {
        if (r1 && fd1 != DMSDP_INVALID_SOCK && FD_ISSET(fd1, &rfds)) *r1 = true;
        if (r2 && fd2 != DMSDP_INVALID_SOCK && FD_ISSET(fd2, &rfds)) *r2 = true;
    }
    return rc;
}

static int dmsdp_send_all(dmsdp_sock_t fd, const uint8_t *buf, size_t len) {
    if (fd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;
    size_t sent = 0u;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (sent < len) {
        size_t chunk = len - sent;
#ifdef _WIN32
        int n = send(fd, (const char *)(buf + sent), (int)chunk, flags);
        if (n <= 0) return HICAR_ERR_IO;
        sent += (size_t)n;
#else
        ssize_t n = send(fd, buf + sent, chunk, flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return HICAR_ERR_IO;
        }
        if (n == 0) return HICAR_ERR_IO;
        sent += (size_t)n;
#endif
    }
    return HICAR_OK;
}

static dmsdp_sock_t dmsdp_tcp_listen_ex(const char *bind_ip, uint16_t req_port,
                                        bool allow_any_fallback, uint16_t *out_port) {
    dmsdp_wsa_init_once();
    bool has_explicit_ip = (bind_ip && bind_ip[0] != '\0' && strcmp(bind_ip, "0.0.0.0") != 0);
    if (!allow_any_fallback && !has_explicit_ip) {
        return DMSDP_INVALID_SOCK;
    }

    dmsdp_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == DMSDP_INVALID_SOCK) return DMSDP_INVALID_SOCK;

    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(req_port);
    if (has_explicit_ip) {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            if (!allow_any_fallback) {
                DMSDP_CLOSESOCK(fd);
                return DMSDP_INVALID_SOCK;
            }
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(fd, (struct sockaddr *)&addr, (dmsdp_socklen_t)sizeof(addr)) != 0) {
        if (!allow_any_fallback || addr.sin_addr.s_addr == htonl(INADDR_ANY)) {
            DMSDP_CLOSESOCK(fd);
            return DMSDP_INVALID_SOCK;
        }
        /* Fallback to INADDR_ANY only when allowed (NEVER for EXLAP port 25010!) */
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, (struct sockaddr *)&addr, (dmsdp_socklen_t)sizeof(addr)) != 0) {
            DMSDP_CLOSESOCK(fd);
            return DMSDP_INVALID_SOCK;
        }
    }

    if (listen(fd, 4) != 0) {
        DMSDP_CLOSESOCK(fd);
        return DMSDP_INVALID_SOCK;
    }

    if (out_port) {
        struct sockaddr_in bound;
        dmsdp_socklen_t blen = (dmsdp_socklen_t)sizeof(bound);
        memset(&bound, 0, sizeof(bound));
        if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
            *out_port = ntohs(bound.sin_port);
        } else {
            *out_port = req_port;
        }
    }
    return fd;
}

static dmsdp_sock_t dmsdp_tcp_listen_prefer(const char *bind_ip,
                                            const uint16_t *pref_ports, size_t pref_count,
                                            uint16_t *out_port) {
    for (size_t i = 0u; i < pref_count; i++) {
        uint16_t p = pref_ports[i];
        /* P2878 EXLAP guard: OEM EXLAP binds 127.0.0.1/bcm0/bcm1/bcm2:25010.
         * Port 25010 MUST ONLY bind explicit ncm0 IP and NEVER fallback to INADDR_ANY! */
        bool allow_any = (p != HICAR_PF_PORT_EXLAP_TCP);
        dmsdp_sock_t fd = dmsdp_tcp_listen_ex(bind_ip, p, allow_any, out_port);
        if (fd != DMSDP_INVALID_SOCK) {
            return fd;
        }
    }
    return dmsdp_tcp_listen_ex(bind_ip, 0u, true, out_port);
}

static dmsdp_sock_t dmsdp_udp_bind(const char *bind_ip, uint16_t req_port, uint16_t *out_port) {
    dmsdp_wsa_init_once();
    dmsdp_sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == DMSDP_INVALID_SOCK) return DMSDP_INVALID_SOCK;

    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(req_port);
    if (bind_ip && bind_ip[0] != '\0' && strcmp(bind_ip, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(fd, (struct sockaddr *)&addr, (dmsdp_socklen_t)sizeof(addr)) != 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(fd, (struct sockaddr *)&addr, (dmsdp_socklen_t)sizeof(addr)) != 0) {
            DMSDP_CLOSESOCK(fd);
            return DMSDP_INVALID_SOCK;
        }
    }

    if (out_port) {
        struct sockaddr_in bound;
        dmsdp_socklen_t blen = (dmsdp_socklen_t)sizeof(bound);
        memset(&bound, 0, sizeof(bound));
        if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
            *out_port = ntohs(bound.sin_port);
        } else {
            *out_port = req_port;
        }
    }
    return fd;
}

static dmsdp_sock_t dmsdp_udp_bind_prefer(const char *bind_ip,
                                          const uint16_t *pref_ports, size_t pref_count,
                                          uint16_t *out_port) {
    for (size_t i = 0u; i < pref_count; i++) {
        dmsdp_sock_t fd = dmsdp_udp_bind(bind_ip, pref_ports[i], out_port);
        if (fd != DMSDP_INVALID_SOCK) {
            return fd;
        }
    }
    return dmsdp_udp_bind(bind_ip, 0u, out_port);
}

static size_t dmsdp_json_escape(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) return 0u;
    if (!src) {
        dst[0] = '\0';
        return 0u;
    }
    size_t j = 0u;
    for (size_t i = 0u; src[i] != '\0' && j + 2u < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2u >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 0x20u) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return j;
}

static int dmsdp_json_get_int_compat(const cJSON *obj, const char *key, int fallback) {
    if (!obj || !key) return fallback;
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!it) return fallback;
    if (cJSON_IsNumber(it)) {
        return it->valueint;
    }
    if (cJSON_IsString(it) && it->valuestring && it->valuestring[0] != '\0') {
        char *endp = NULL;
        long v = strtol(it->valuestring, &endp, 10);
        if (endp != it->valuestring) return (int)v;
    }
    if (cJSON_IsBool(it)) {
        return cJSON_IsTrue(it) ? 1 : 0;
    }
    return fallback;
}

/* ============================================================================
 * 2. Pure Wire Codec, Crypto & JSON Builder Functions
 * ============================================================================ */

int hicar_dmsdp_encode_biz20_frame(uint32_t module, const uint8_t *payload, size_t payload_len,
                                   uint8_t *out, size_t cap) {
    if (!out || (payload_len > 0u && !payload)) return HICAR_ERR_INVAL;
    if (payload_len > 0x0FFFFFFFu) return HICAR_ERR_OVERFLOW;

    uint8_t mod_ea[4];
    uint8_t len_ea[4];
    int mod_n = dmsdp_ea_encode(module, mod_ea);
    int len_n = dmsdp_ea_encode((uint32_t)payload_len, len_ea);
    if (mod_n <= 0 || len_n <= 0) return HICAR_ERR_INVAL;

    size_t total = 1u + (size_t)mod_n + (size_t)len_n + payload_len + 2u;
    if (total > cap) return HICAR_ERR_OVERFLOW;

    size_t pos = 0u;
    out[pos++] = HICAR_DMSDP_BIZ20_SOF;
    memcpy(out + pos, mod_ea, (size_t)mod_n);
    pos += (size_t)mod_n;
    memcpy(out + pos, len_ea, (size_t)len_n);
    pos += (size_t)len_n;
    if (payload_len > 0u) {
        memcpy(out + pos, payload, payload_len);
        pos += payload_len;
    }
    uint16_t crc = dmsdp_crc16_arc(out, pos);
    hicar_wr_le16(out + pos, crc);
    pos += 2u;
    return (int)pos;
}

int hicar_dmsdp_decode_biz20_frame(const uint8_t *buf, size_t len,
                                   uint32_t *out_module,
                                   const uint8_t **out_payload, size_t *out_payload_len,
                                   size_t *out_consumed) {
    if (!buf) return HICAR_ERR_INVAL;
    if (len == 0u) return HICAR_ERR_AGAIN;
    if (buf[0] != HICAR_DMSDP_BIZ20_SOF) return HICAR_ERR_PROTO;

    size_t pos = 1u;
    uint32_t module = 0u;
    int r = dmsdp_ea_decode(buf + pos, len - pos, &module);
    if (r == 0) return HICAR_ERR_AGAIN;
    if (r < 0) return HICAR_ERR_PROTO;
    pos += (size_t)r;

    uint32_t plen = 0u;
    r = dmsdp_ea_decode(buf + pos, len - pos, &plen);
    if (r == 0) return HICAR_ERR_AGAIN;
    if (r < 0 || plen > 65535u) return HICAR_ERR_PROTO;
    pos += (size_t)r;

    size_t need = pos + (size_t)plen + 2u;
    if (len < need) return HICAR_ERR_AGAIN;

    uint16_t expected_crc = dmsdp_crc16_arc(buf, pos + (size_t)plen);
    uint16_t actual_crc = hicar_rd_le16(buf + pos + (size_t)plen);
    if (expected_crc != actual_crc) return HICAR_ERR_CRC;

    if (out_module)      *out_module = module;
    if (out_payload)     *out_payload = buf + pos;
    if (out_payload_len) *out_payload_len = (size_t)plen;
    if (out_consumed)    *out_consumed = need;
    return HICAR_OK;
}

int hicar_dmsdp_build_biz20_port_reply(uint16_t ctrl_port, uint8_t out21[21]) {
    if (!out21) return HICAR_ERR_INVAL;
    uint8_t payload[16];
    memset(payload, 0, sizeof(payload));
    payload[0] = 0x00u;
    hicar_wr_be16(payload + 1, ctrl_port);
    int n = hicar_dmsdp_encode_biz20_frame(1u, payload, sizeof(payload), out21, 21u);
    return (n == 21) ? HICAR_OK : HICAR_ERR_PROTO;
}

int hicar_dmsdp_ctr_crypt(const uint8_t key[16], const uint8_t iv[16],
                          const uint8_t *in, uint8_t *out, size_t len) {
    if (!key || !iv || (len > 0u && (!in || !out))) return HICAR_ERR_INVAL;
    if (len == 0u) return HICAR_OK;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int rc = mbedtls_aes_setkey_enc(&aes, key, 128u);
    if (rc != 0) {
        mbedtls_aes_free(&aes);
        return HICAR_ERR_CRYPTO;
    }

    uint8_t nonce_counter[16];
    uint8_t stream_block[16];
    size_t nc_off = 0u;
    memcpy(nonce_counter, iv, 16u);
    memset(stream_block, 0, sizeof(stream_block));

    /* mbedtls_aes_crypt_ctr increments nonce_counter as 128-bit big-endian (bytes 15..0),
     * matching NIST SP 800-38A / OpenHC / HiPlay AES-128-CTR specification verbatim. */
    rc = mbedtls_aes_crypt_ctr(&aes, len, &nc_off, nonce_counter, stream_block, in, out);
    mbedtls_aes_free(&aes);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

int hicar_dmsdp_frame_encode_plain(const uint8_t *plain, size_t plain_len,
                                   uint8_t *out, size_t cap) {
    if (!out || (plain_len > 0u && !plain)) return HICAR_ERR_INVAL;
    if (plain_len > 65535u || 3u + plain_len > cap) return HICAR_ERR_OVERFLOW;

    out[0] = HICAR_DMSDP_FLAG_PLAIN;
    hicar_wr_be16(out + 1, (uint16_t)plain_len);
    if (plain_len > 0u) {
        memcpy(out + 3, plain, plain_len);
    }
    return (int)(3u + plain_len);
}

int hicar_dmsdp_frame_encode_enc(const uint8_t key[16], const uint8_t iv_opt[16],
                                 const uint8_t *plain, size_t plain_len,
                                 uint8_t *out, size_t cap) {
    if (!key || !out || (plain_len > 0u && !plain)) return HICAR_ERR_INVAL;
    if (plain_len == 0u || plain_len > 65535u - 16u) return HICAR_ERR_OVERFLOW;

    size_t payload_len = 16u + plain_len;
    if (3u + payload_len > cap) return HICAR_ERR_OVERFLOW;

    uint8_t iv[16];
    if (iv_opt) {
        memcpy(iv, iv_opt, 16u);
    } else {
        if (hicar_random_bytes(iv, 16u) != HICAR_OK) {
            return HICAR_ERR_CRYPTO;
        }
    }

    out[0] = HICAR_DMSDP_FLAG_ENC;
    hicar_wr_be16(out + 1, (uint16_t)payload_len);
    memcpy(out + 3, iv, 16u);

    int rc = hicar_dmsdp_ctr_crypt(key, iv, plain, out + 19, plain_len);
    if (rc != HICAR_OK) return rc;
    return (int)(3u + payload_len);
}

int hicar_dmsdp_frame_decode(const uint8_t *buf, size_t len,
                             bool expect_enc, const uint8_t key[16],
                             uint8_t *out_plain, size_t out_cap,
                             size_t *out_plain_len, uint8_t *out_flag,
                             size_t *out_consumed) {
    if (!buf || !out_plain || !out_plain_len) return HICAR_ERR_INVAL;
    if (len < 3u) return HICAR_ERR_AGAIN;

    uint8_t flag = buf[0];
    uint16_t flen = hicar_rd_be16(buf + 1);
    size_t total = 3u + (size_t)flen;
    if (len < total) return HICAR_ERR_AGAIN;

    if (flag == HICAR_DMSDP_FLAG_PLAIN) {
        if (expect_enc) return HICAR_ERR_PROTO;
        if ((size_t)flen > out_cap) return HICAR_ERR_OVERFLOW;
        if (flen > 0u) memcpy(out_plain, buf + 3, (size_t)flen);
        *out_plain_len = (size_t)flen;
        if (out_flag)     *out_flag = flag;
        if (out_consumed) *out_consumed = total;
        return HICAR_OK;
    }

    if (flag == HICAR_DMSDP_FLAG_ENC) {
        if (!key || flen < 17u) return HICAR_ERR_PROTO;
        size_t clen = (size_t)flen - 16u;
        if (clen > out_cap) return HICAR_ERR_OVERFLOW;
        int rc = hicar_dmsdp_ctr_crypt(key, buf + 3, buf + 19, out_plain, clen);
        if (rc != HICAR_OK) return rc;
        *out_plain_len = clen;
        if (out_flag)     *out_flag = flag;
        if (out_consumed) *out_consumed = total;
        return HICAR_OK;
    }

    return HICAR_ERR_PROTO;
}

/* OpenHC DmsdpMessage.kt:93-105 looksLikeText: reject binary payloads before text parsing */
bool hicar_dmsdp_looks_like_text(const uint8_t *buf, size_t len) {
    if (!buf || len == 0u) return false;

    size_t end = 0u;
    while (end < len && buf[end] != '\r' && buf[end] != '\n') {
        if (buf[end] < 0x20u || buf[end] > 0x7Eu) return false;
        end++;
    }
    if (end == 0u) return false;

    /* Response: starts with "DMSDP/1.0 " (or "DMSDP/<ver> ") */
    if (end >= 10u && memcmp(buf, "DMSDP/1.0 ", 10u) == 0) {
        return true;
    }

    /* Request: "<METHOD> <TARGET> DMSDP/<ver>" (at least 3 space-separated tokens,
     * token 0 strictly [A-Z_]+, last token starts with "DMSDP/") */
    size_t first_sp = 0u;
    while (first_sp < end && buf[first_sp] != ' ') {
        uint8_t c = buf[first_sp];
        if (!((c >= 'A' && c <= 'Z') || c == '_')) return false;
        first_sp++;
    }
    if (first_sp == 0u || first_sp >= end) return false;

    size_t last_sp = end;
    while (last_sp > first_sp && buf[last_sp - 1u] != ' ') {
        last_sp--;
    }
    if (last_sp <= first_sp + 1u) return false; /* must have middle token (at least 3 tokens) */

    size_t last_len = end - last_sp;
    if (last_len < 6u || memcmp(buf + last_sp, "DMSDP/", 6u) != 0) return false;
    return true;
}

/* OpenHC KeepAlive.kt:50-141 UDP KeepAlive 35B datagram encoder/decoder */
int hicar_dmsdp_udp_ka_encode(const uint8_t key[16], const uint8_t iv_opt[16],
                              bool extended, uint8_t out35[35]) {
    if (!key || !out35) return HICAR_ERR_INVAL;
    uint8_t plain[16];
    memset(plain, 0, sizeof(plain));
    plain[5] = 0x0Au;
    if (extended) {
        plain[6] = 0x0Au;
        plain[7] = 0xDEu;
        hicar_wr_be32(plain + 8u, 30u);
    }
    int n = hicar_dmsdp_frame_encode_enc(key, iv_opt, plain, sizeof(plain), out35, 35u);
    return (n == 35) ? 35 : HICAR_ERR_CRYPTO;
}

int hicar_dmsdp_udp_ka_decode(const uint8_t key[16], const uint8_t *dgram, size_t len,
                              bool *out_extended) {
    if (!key || !dgram || len < 35u) return HICAR_ERR_PROTO;
    if (dgram[0] != HICAR_DMSDP_FLAG_ENC) return HICAR_ERR_PROTO;
    uint16_t declared = hicar_rd_be16(dgram + 1u);
    if ((size_t)declared != len - 3u || declared != 32u) return HICAR_ERR_PROTO;

    uint8_t plain[32];
    size_t plen = 0u, cons = 0u;
    uint8_t flag = 0u;
    int rc = hicar_dmsdp_frame_decode(dgram, len, true, key, plain, sizeof(plain),
                                      &plen, &flag, &cons);
    if (rc != HICAR_OK || plen != 16u) return HICAR_ERR_PROTO;

    static const uint8_t k_prefix[6] = { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Au };
    if (memcmp(plain, k_prefix, sizeof(k_prefix)) != 0) return HICAR_ERR_PROTO;

    bool ext = (plain[6] == 0x0Au && plain[7] == 0xDEu && hicar_rd_be32(plain + 8u) == 30u);
    if (out_extended) *out_extended = ext;
    return HICAR_OK;
}

/* RFC 3550 RTP / RTCP structural validator (matches OpenHC RtpView.kt:778-800) */
static bool dmsdp_is_valid_rtp_or_rtcp(const uint8_t *buf, size_t len) {
    if (!buf || len < 8u) return false;
    if ((buf[0] >> 6) != 2u) return false;
    uint8_t b1 = buf[1];
    if (b1 >= 200u && b1 <= 204u) {
        size_t rtcp_bytes = ((size_t)hicar_rd_be16(buf + 2u) + 1u) * 4u;
        return (rtcp_bytes <= len);
    }
    if (len < 13u) return false;
    size_t cc = (size_t)(buf[0] & 0x0Fu);
    size_t off = 12u + cc * 4u;
    if (off > len) return false;
    if (buf[0] & 0x10u) {
        if (off + 4u > len) return false;
        size_t ext_words = (size_t)hicar_rd_be16(buf + off + 2u);
        off += 4u + ext_words * 4u;
        if (off > len) return false;
    }
    size_t end = len;
    if (buf[0] & 0x20u) {
        uint8_t pad = buf[end - 1u];
        if (pad == 0u || (size_t)pad > end - off) return false;
        end -= (size_t)pad;
    }
    return (end > off);
}

static int dmsdp_try_open_audio_body(const uint8_t key[16], const uint8_t *body, size_t body_len,
                                     bool allow_plain, bool allow_enc,
                                     uint8_t *out_rtp, size_t out_cap, size_t *out_rtp_len) {
    if (!body || !out_rtp || !out_rtp_len || body_len < 8u) return HICAR_ERR_PROTO;
    if (allow_enc && key && body_len >= 24u && (body_len - 16u) <= out_cap) {
        size_t clen = body_len - 16u;
        if (hicar_dmsdp_ctr_crypt(key, body, body + 16u, out_rtp, clen) == HICAR_OK &&
            dmsdp_is_valid_rtp_or_rtcp(out_rtp, clen)) {
            *out_rtp_len = clen;
            return HICAR_OK;
        }
    }
    if (allow_plain && body_len <= out_cap && dmsdp_is_valid_rtp_or_rtcp(body, body_len)) {
        memcpy(out_rtp, body, body_len);
        *out_rtp_len = body_len;
        return HICAR_OK;
    }
    return HICAR_ERR_PROTO;
}

int hicar_dmsdp_unpack_udp_audio(const uint8_t key[16], const uint8_t *dgram, size_t len,
                                 uint8_t *out_rtp, size_t out_cap, size_t *out_rtp_len) {
    if (!dgram || !out_rtp || !out_rtp_len || len < 8u) return HICAR_ERR_INVAL;

    /* 1. 0xAB | BE16(len) | IV16 | cipher */
    if (len >= 27u && dgram[0] == HICAR_DMSDP_FLAG_ENC) {
        uint16_t flen = hicar_rd_be16(dgram + 1u);
        if (3u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 3u, (size_t)flen, false, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 2. 0x00 / 0x01 | BE16(len) | (plain RTP or IV16+cipher) */
    if (len >= 11u && (dgram[0] == 0x00u || dgram[0] == 0x01u)) {
        uint16_t flen = hicar_rd_be16(dgram + 1u);
        if (3u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 3u, (size_t)flen, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 3. (0x01 / 0x00 / 0xAB) | BE32(len) | body */
    if (len >= 13u && (dgram[0] == 0x01u || dgram[0] == 0x00u || dgram[0] == HICAR_DMSDP_FLAG_ENC)) {
        uint32_t flen = hicar_rd_be32(dgram + 1u);
        if (flen >= 8u && 5u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 5u, (size_t)flen,
                                      dgram[0] != HICAR_DMSDP_FLAG_ENC, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 4. BE32(len) | body */
    if (len >= 12u) {
        uint32_t flen = hicar_rd_be32(dgram);
        if (flen >= 8u && 4u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 4u, (size_t)flen, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 5. BE16(len) | body */
    if (len >= 10u) {
        uint16_t flen = hicar_rd_be16(dgram);
        if (flen >= 8u && 2u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 2u, (size_t)flen, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 6. RTSP interleaved '$' | ch | BE16(len) | body */
    if (len >= 12u && dgram[0] == '$') {
        uint16_t flen = hicar_rd_be16(dgram + 2u);
        if (flen >= 8u && 4u + (size_t)flen == len &&
            dmsdp_try_open_audio_body(key, dgram + 4u, (size_t)flen, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            return HICAR_OK;
        }
    }
    /* 7. Bare IV16+cipher OR bare plaintext RTP/RTCP */
    return dmsdp_try_open_audio_body(key, dgram, len, true, true, out_rtp, out_cap, out_rtp_len);
}

int hicar_dmsdp_unpack_tcp_audio(const uint8_t key[16], const uint8_t *buf, size_t len,
                                 uint8_t *out_rtp, size_t out_cap, size_t *out_rtp_len,
                                 size_t *out_consumed) {
    if (!buf || !out_rtp || !out_rtp_len || !out_consumed) return HICAR_ERR_INVAL;
    if (len < 3u) return HICAR_ERR_AGAIN;

    uint8_t b0 = buf[0];

    /* 1. 0xAB | BE16(len) | IV16 | cipher */
    if (b0 == HICAR_DMSDP_FLAG_ENC) {
        uint16_t flen = hicar_rd_be16(buf + 1u);
        if (flen >= 24u) {
            if (len < 3u + (size_t)flen) return HICAR_ERR_AGAIN;
            if (dmsdp_try_open_audio_body(key, buf + 3u, (size_t)flen, false, true,
                                          out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                *out_consumed = 3u + (size_t)flen;
                return HICAR_OK;
            }
        }
    }

    /* 2. 0x01 header (0x01|BE16, 0x01|BE32, or BE16 length 0x01xx) */
    if (b0 == 0x01u) {
        uint16_t flen16 = hicar_rd_be16(buf + 1u);
        if (flen16 >= 8u && len >= 3u + (size_t)flen16 &&
            dmsdp_try_open_audio_body(key, buf + 3u, (size_t)flen16, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            *out_consumed = 3u + (size_t)flen16;
            return HICAR_OK;
        }
        if (len >= 5u) {
            uint32_t flen32 = hicar_rd_be32(buf + 1u);
            if (flen32 >= 8u && flen32 <= 65536u) {
                if (len < 5u + (size_t)flen32) return HICAR_ERR_AGAIN;
                if (dmsdp_try_open_audio_body(key, buf + 5u, (size_t)flen32, true, true,
                                              out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                    *out_consumed = 5u + (size_t)flen32;
                    return HICAR_OK;
                }
            }
        }
        uint16_t rfc_len = hicar_rd_be16(buf);
        if (rfc_len >= 8u) {
            if (len < 2u + (size_t)rfc_len) return HICAR_ERR_AGAIN;
            if (dmsdp_try_open_audio_body(key, buf + 2u, (size_t)rfc_len, true, true,
                                          out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                *out_consumed = 2u + (size_t)rfc_len;
                return HICAR_OK;
            }
        }
        if (flen16 >= 8u && flen16 <= 16384u && len < 3u + (size_t)flen16) {
            return HICAR_ERR_AGAIN;
        }
    }

    /* 3. 0x00 header (0x00|BE16, BE32(00 00 xx yy), 0x00|BE32, or BE16(00 xx)) */
    if (b0 == 0x00u) {
        uint16_t flen16 = hicar_rd_be16(buf + 1u);
        if (flen16 >= 8u && len >= 3u + (size_t)flen16 &&
            dmsdp_try_open_audio_body(key, buf + 3u, (size_t)flen16, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            *out_consumed = 3u + (size_t)flen16;
            return HICAR_OK;
        }
        if (len >= 4u) {
            uint32_t flen32 = hicar_rd_be32(buf);
            if (flen32 >= 8u && flen32 <= 65536u) {
                if (len < 4u + (size_t)flen32) return HICAR_ERR_AGAIN;
                if (dmsdp_try_open_audio_body(key, buf + 4u, (size_t)flen32, true, true,
                                              out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                    *out_consumed = 4u + (size_t)flen32;
                    return HICAR_OK;
                }
            }
        }
        if (len >= 5u) {
            uint32_t flen5 = hicar_rd_be32(buf + 1u);
            if (flen5 >= 8u && flen5 <= 65536u) {
                if (len < 5u + (size_t)flen5) return HICAR_ERR_AGAIN;
                if (dmsdp_try_open_audio_body(key, buf + 5u, (size_t)flen5, true, true,
                                              out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                    *out_consumed = 5u + (size_t)flen5;
                    return HICAR_OK;
                }
            }
        }
        uint16_t rfc_len = hicar_rd_be16(buf);
        if (rfc_len >= 8u) {
            if (len < 2u + (size_t)rfc_len) return HICAR_ERR_AGAIN;
            if (dmsdp_try_open_audio_body(key, buf + 2u, (size_t)rfc_len, true, true,
                                          out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                *out_consumed = 2u + (size_t)rfc_len;
                return HICAR_OK;
            }
        }
        if (len < 4u) return HICAR_ERR_AGAIN;
        if (flen16 >= 8u && flen16 <= 16384u && len < 3u + (size_t)flen16) {
            return HICAR_ERR_AGAIN;
        }
    }

    /* 4. RTSP interleaved '$' | ch | BE16(len) | body */
    if (b0 == '$') {
        if (len < 4u) return HICAR_ERR_AGAIN;
        uint16_t ilen = hicar_rd_be16(buf + 2u);
        if (ilen >= 8u) {
            if (len < 4u + (size_t)ilen) return HICAR_ERR_AGAIN;
            if (dmsdp_try_open_audio_body(key, buf + 4u, (size_t)ilen, true, true,
                                          out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
                *out_consumed = 4u + (size_t)ilen;
                return HICAR_OK;
            }
        }
    }

    /* 5. Generic RFC 4571 BE16(len) | body */
    uint16_t b16 = hicar_rd_be16(buf);
    if (b16 >= 8u && b16 <= 16384u) {
        if (len < 2u + (size_t)b16) return HICAR_ERR_AGAIN;
        if (dmsdp_try_open_audio_body(key, buf + 2u, (size_t)b16, true, true,
                                      out_rtp, out_cap, out_rtp_len) == HICAR_OK) {
            *out_consumed = 2u + (size_t)b16;
            return HICAR_OK;
        }
    }

    return HICAR_ERR_PROTO;
}

int hicar_dmsdp_encode_record(uint32_t module, int32_t type,
                              const uint8_t *data, size_t data_len,
                              uint8_t *out, size_t cap) {
    if (!out || (data_len > 0u && !data)) return HICAR_ERR_INVAL;
    if (data_len > 65535u || 11u + data_len > cap) return HICAR_ERR_OVERFLOW;

    out[0] = HICAR_DMSDP_REC_MAGIC;
    hicar_wr_be32(out + 1, module);
    hicar_wr_be32(out + 5, (uint32_t)type);
    hicar_wr_be16(out + 9, (uint16_t)data_len);
    if (data_len > 0u) {
        memcpy(out + 11, data, data_len);
    }
    return (int)(11u + data_len);
}

int hicar_dmsdp_decode_record(const uint8_t *buf, size_t len,
                              uint32_t *out_module, int32_t *out_type,
                              const uint8_t **out_data, size_t *out_data_len) {
    if (!buf || len < 11u || buf[0] != HICAR_DMSDP_REC_MAGIC) return HICAR_ERR_PROTO;
    uint32_t mod  = hicar_rd_be32(buf + 1);
    int32_t  type = (int32_t)hicar_rd_be32(buf + 5);
    uint16_t dlen = hicar_rd_be16(buf + 9);
    if (11u + (size_t)dlen > len) return HICAR_ERR_PROTO;

    if (out_module)   *out_module = mod;
    if (out_type)     *out_type = type;
    if (out_data)     *out_data = buf + 11;
    if (out_data_len) *out_data_len = (size_t)dlen;
    return HICAR_OK;
}

int hicar_dmsdp_build_device_info_json(const hicar_dmsdp_config_t *cfg, const char *remote_ip,
                                       char *out, size_t cap) {
    if (!cfg || !out || cap == 0u) return HICAR_ERR_INVAL;

    char dev_id[132], dev_name[132], bt_mac[64], loc_ip[64], rem_ip[64], model_id[64];
    dmsdp_json_escape(cfg->device_id_hex, dev_id, sizeof(dev_id));
    dmsdp_json_escape(cfg->device_name[0] ? cfg->device_name : "VW Touareg", dev_name, sizeof(dev_name));
    dmsdp_json_escape(cfg->bt_mac[0] ? cfg->bt_mac : "02:4F:48:43:00:01", bt_mac, sizeof(bt_mac));
    dmsdp_json_escape(cfg->bind_ip[0] ? cfg->bind_ip : "192.168.66.150", loc_ip, sizeof(loc_ip));
    dmsdp_json_escape((remote_ip && remote_ip[0]) ? remote_ip : "192.168.66.1", rem_ip, sizeof(rem_ip));
    dmsdp_json_escape(cfg->model_id[0] ? cfg->model_id : "00040A04", model_id, sizeof(model_id));

    uint16_t vw  = cfg->video_w  ? cfg->video_w  : 1664u;
    uint16_t vh  = cfg->video_h  ? cfg->video_h  : 736u;
    uint16_t sw  = cfg->screen_w ? cfg->screen_w : vw;
    uint16_t sh  = cfg->screen_h ? cfg->screen_h : vh;
    uint16_t dpi = cfg->dpi      ? cfg->dpi      : 260u;
    uint8_t  fps = cfg->fps      ? cfg->fps      : 60u;
    uint8_t  cod = cfg->codecs   ? cfg->codecs   : 1u;

    /* Exact field ordering & types verified against OpenHC DeviceMessageHandler.kt + HiPlay 5002:true */
    int n = snprintf(
        out, cap,
        "{\"deviceId\":\"%s\",\"deviceName\":\"%s\",\"deviceType\":4,"
        "\"bluetoothMac\":\"%s\",\"btName\":\"%s\","
        "\"localIp\":\"%s\",\"remoteIp\":\"%s\",\"port\":-1,\"businessId\":1,"
        "\"properties\":{"
        "\"1005\":%u,\"1006\":%u,\"1012\":%u,\"1013\":%u,"
        "\"1011\":%u,\"1015\":%u,\"1014\":%u,"
        "\"2003\":\"%s\",\"5002\":%s}}",
        dev_id, dev_name, bt_mac, dev_name, loc_ip, rem_ip,
        (unsigned)vw, (unsigned)vh, (unsigned)sw, (unsigned)sh,
        (unsigned)dpi, (unsigned)fps, (unsigned)cod,
        model_id, cfg->support_mic ? "true" : "false"
    );
    if (n < 0 || (size_t)n >= cap) return HICAR_ERR_OVERFLOW;
    return n;
}

int hicar_dmsdp_build_service_info_json(const hicar_dmsdp_config_t *cfg, uint32_t svc_type,
                                        char *out, size_t cap) {
    if (!cfg || !out || cap == 0u) return HICAR_ERR_INVAL;

    char dev_id[132], dev_name[132];
    dmsdp_json_escape(cfg->device_id_hex, dev_id, sizeof(dev_id));
    dmsdp_json_escape(cfg->device_name[0] ? cfg->device_name : "VW Touareg", dev_name, sizeof(dev_name));

    int n = -1;
    if (svc_type == HICAR_DMSDP_SVC_DISPLAY) {
        uint16_t sw  = cfg->screen_w ? cfg->screen_w : (cfg->video_w ? cfg->video_w : 1664u);
        uint16_t sh  = cfg->screen_h ? cfg->screen_h : (cfg->video_h ? cfg->video_h : 736u);
        uint16_t dpi = cfg->dpi ? cfg->dpi : 260u;
        double density = (double)dpi / 160.0;
        n = snprintf(
            out, cap,
            "{\"deviceId\":\"%s\",\"deviceName\":\"%s\","
            "\"serviceType\":8,\"serviceId\":\"display1\","
            "\"properties\":{\"4001\":%.6g,\"1009\":%u,\"1010\":%u},\"status\":{}}",
            dev_id, dev_name, density, (unsigned)sw, (unsigned)sh
        );
    } else if (svc_type == HICAR_DMSDP_SVC_SPEAKER_DECL) {
        /* 2102 MUST be an escaped JSON string with 2005/2004/2003 empty strings preserved.
         * Named MultiAudioBusCap/MultiAudioBusPolicy strings are required for HarmonyOS NEXT split audio. */
        const char *ext_json = cfg->multi_audio_bus
            ? "\\\"MultiAudioBusCap\\\":\\\"true\\\",\\\"MultiAudioBusPolicy\\\":\\\"8:4096:1\\\""
            : "";
        if (cfg->speaker_pcm_mode) {
            n = snprintf(
                out, cap,
                "{\"deviceId\":\"%s\",\"deviceName\":\"%s\","
                "\"serviceType\":4,\"serviceId\":\"speaker1\","
                "\"properties\":{\"2005\":\"\",\"2004\":\"\",\"2003\":\"\","
                "\"2102\":\"{\\\"codecs\\\":[1],\\\"currentVolume\\\":{\\\"a\\\":false},"
                "\\\"extendInfo\\\":{%s},"
                "\\\"profiles\\\":[{\\\"sampleRate\\\":48000,\\\"channel\\\":12,\\\"format\\\":1}],"
                "\\\"soundEffect\\\":0}\"},\"status\":{}}",
                dev_id, dev_name, ext_json
            );
        } else {
            n = snprintf(
                out, cap,
                "{\"deviceId\":\"%s\",\"deviceName\":\"%s\","
                "\"serviceType\":4,\"serviceId\":\"speaker1\","
                "\"properties\":{\"2005\":\"\",\"2004\":\"\",\"2003\":\"\","
                "\"2102\":\"{\\\"codecs\\\":[],\\\"currentVolume\\\":{\\\"a\\\":false},"
                "\\\"extendInfo\\\":{%s},"
                "\\\"profiles\\\":[],\\\"soundEffect\\\":0}\"},\"status\":{}}",
                dev_id, dev_name, ext_json
            );
        }
    } else if (svc_type == HICAR_DMSDP_SVC_MIC) {
        /* mic1: 2102 codecs:[1] = PCM (reversed enum!), 16kHz mono (channel=16), format=1 (S16_LE) */
        n = snprintf(
            out, cap,
            "{\"deviceId\":\"%s\",\"deviceName\":\"%s\","
            "\"serviceType\":2,\"serviceId\":\"mic1\","
            "\"properties\":{\"2005\":\"\",\"2004\":\"\",\"2003\":\"\","
            "\"2102\":\"{\\\"codecs\\\":[1],\\\"currentVolume\\\":{\\\"a\\\":false},"
            "\\\"extendInfo\\\":{},"
            "\\\"profiles\\\":[{\\\"sampleRate\\\":16000,\\\"channel\\\":16,\\\"format\\\":1}],"
            "\\\"soundEffect\\\":0}\"},\"status\":{}}",
            dev_id, dev_name
        );
    } else {
        return HICAR_ERR_INVAL;
    }

    if (n < 0 || (size_t)n >= cap) return HICAR_ERR_OVERFLOW;
    return n;
}

hicar_mic_format_t hicar_dmsdp_mic_codec_from_para(int para_codec, int sample_rate,
                                                   int channels, int bits) {
    /* Reversed Codec Enum (HICAR_WIRE_SPEC.md Section 4.6):
     * ParaAudio / 2102: 1 = PCM, 0 = AAC.
     * When Codec is absent (para_codec < 0): bitrate <= 520000 bps -> PCM, else AAC. */
    if (para_codec == 1) return HICAR_MIC_FMT_PCM;
    if (para_codec == 0) return HICAR_MIC_FMT_AAC;
    int sr = (sample_rate > 0) ? sample_rate : 16000;
    int ch = (channels > 0) ? channels : 1;
    int bt = (bits > 0) ? bits : 16;
    long long bps = (long long)sr * (long long)ch * (long long)bt;
    return (bps <= 520000LL) ? HICAR_MIC_FMT_PCM : HICAR_MIC_FMT_AAC;
}

int hicar_dmsdp_options_codec_flag(hicar_mic_format_t fmt) {
    /* OPTIONS / SETUP Codec header is compressedFlag: 0 = PCM, 1 = AAC! */
    return (fmt == HICAR_MIC_FMT_AAC) ? 1 : 0;
}

int hicar_dmsdp_mic_packetize_pcm(const uint8_t key[16], const uint8_t iv_opt[16],
                                  uint16_t *io_seq, uint32_t ts_90khz,
                                  const uint8_t *pcm, size_t pcm_len,
                                  hicar_dmsdp_frame_emit_fn emit_fn, void *user) {
    if (!key || !io_seq || !pcm || !emit_fn || pcm_len == 0u) return HICAR_ERR_INVAL;
    if (pcm_len > HICAR_DMSDP_MIC_PCM_BLOCK_MAX) pcm_len = HICAR_DMSDP_MIC_PCM_BLOCK_MAX;

    size_t frag_count = (pcm_len + HICAR_DMSDP_MIC_PCM_FRAG_MAX - 1u) / HICAR_DMSDP_MIC_PCM_FRAG_MAX;
    size_t offset = 0u;
    int frames_emitted = 0;

    for (size_t i = 0u; i < frag_count; i++) {
        size_t chunk = pcm_len - offset;
        if (chunk > HICAR_DMSDP_MIC_PCM_FRAG_MAX) chunk = HICAR_DMSDP_MIC_PCM_FRAG_MAX;

        bool is_last = (i + 1u == frag_count);
        uint8_t frag_pos;
        if (i == 0u) {
            frag_pos = 1u; /* First or sole fragment */
        } else if (is_last) {
            frag_pos = 3u; /* Last fragment */
        } else {
            frag_pos = 2u; /* Middle fragment */
        }

        uint8_t rtp[12 + 12 + HICAR_DMSDP_MIC_PCM_FRAG_MAX];
        rtp[0] = 0x80u;
        rtp[1] = (uint8_t)((is_last ? 0x80u : 0x00u) | HICAR_DMSDP_MIC_PT_PCM);
        hicar_wr_be16(rtp + 2, (*io_seq)++);
        hicar_wr_be32(rtp + 4, ts_90khz);
        hicar_wr_be32(rtp + 8, HICAR_DMSDP_MIC_SSRC);

        /* 12-byte PCM fragmentation header */
        memset(rtp + 12, 0, 12u);
        rtp[12] = 0x00u;
        rtp[13] = frag_pos;
        hicar_wr_be16(rtp + 16, (uint16_t)i);
        hicar_wr_be16(rtp + 22, (uint16_t)chunk);
        memcpy(rtp + 24, pcm + offset, chunk);

        uint8_t sealed[3 + HICAR_DMSDP_MIC_SEALED_MAX];
        int n = hicar_dmsdp_frame_encode_enc(key, iv_opt, rtp, 24u + chunk, sealed, sizeof(sealed));
        if (n < 0) return n;

        int rc = emit_fn(user, sealed, (size_t)n);
        if (rc != HICAR_OK) return rc;

        offset += chunk;
        frames_emitted++;
    }
    return frames_emitted;
}

int hicar_dmsdp_mic_packetize_aac(const uint8_t key[16], const uint8_t iv_opt[16],
                                  uint16_t *io_seq, uint32_t ts_90khz,
                                  const uint8_t *adts, size_t adts_len,
                                  uint8_t *out_frame, size_t out_cap) {
    if (!key || !io_seq || !adts || !out_frame || adts_len == 0u || adts_len > 1472u) {
        return HICAR_ERR_INVAL;
    }

    uint8_t rtp[12 + 1472];
    rtp[0] = 0x80u;
    rtp[1] = (uint8_t)(0x80u | HICAR_DMSDP_MIC_PT_AAC); /* M=1, PT=96 */
    hicar_wr_be16(rtp + 2, (*io_seq)++);
    hicar_wr_be32(rtp + 4, ts_90khz);
    hicar_wr_be32(rtp + 8, HICAR_DMSDP_MIC_SSRC);
    memcpy(rtp + 12, adts, adts_len);

    return hicar_dmsdp_frame_encode_enc(key, iv_opt, rtp, 12u + adts_len, out_frame, out_cap);
}

/* ============================================================================
 * 3. Internal Text Message Parser & Runtime Context
 * ============================================================================ */

typedef struct {
    char key[48];
    char val[256];
} dmsdp_hdr_t;

typedef struct {
    bool        is_response;
    char        method[32];
    int         status_code;
    dmsdp_hdr_t hdrs[DMSDP_MAX_HEADERS];
    int         hdr_count;
    char        body[1024];
} dmsdp_text_msg_t;

static void dmsdp_trim(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
                        s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
    size_t start = 0u;
    while (s[start] == ' ' || s[start] == '\t') start++;
    if (start > 0u) {
        memmove(s, s + start, len - start + 1u);
    }
}

static bool dmsdp_parse_text_msg(const uint8_t *buf, size_t len, dmsdp_text_msg_t *msg) {
    if (!buf || len == 0u || !msg) return false;
    if (!hicar_dmsdp_looks_like_text(buf, len)) return false;
    memset(msg, 0, sizeof(*msg));

    /* Copy to NUL-terminated scratch */
    size_t copy_len = len < 4095u ? len : 4095u;
    char tmp[4096];
    memcpy(tmp, buf, copy_len);
    tmp[copy_len] = '\0';

    /* Split header / body */
    char *body_sep = strstr(tmp, "\r\n\r\n");
    size_t sep_len = 4u;
    if (!body_sep) {
        body_sep = strstr(tmp, "\n\n");
        sep_len = 2u;
    }
    size_t hdr_len = body_sep ? (size_t)(body_sep - tmp) : copy_len;
    for (size_t i = 0u; i < hdr_len; i++) {
        if ((unsigned char)tmp[i] >= 0x80u) return false;
    }
    if (body_sep) {
        *body_sep = '\0';
        snprintf(msg->body, sizeof(msg->body), "%s", body_sep + sep_len);
        dmsdp_trim(msg->body);
    }

    char *save = tmp;
    int line_no = 0;
    while (save && *save) {
        char *eol = strchr(save, '\n');
        if (eol) *eol = '\0';
        size_t llen = strlen(save);
        if (llen > 0u && save[llen - 1u] == '\r') save[llen - 1u] = '\0';

        if (line_no == 0) {
            if (dmsdp_strncasecmp(save, "DMSDP/", 6u) == 0) {
                msg->is_response = true;
                const char *sp = strchr(save, ' ');
                if (sp) msg->status_code = atoi(sp + 1);
            } else {
                msg->is_response = false;
                size_t i = 0u;
                while (save[i] && save[i] != ' ' && i + 1u < sizeof(msg->method)) {
                    msg->method[i] = save[i];
                    i++;
                }
                msg->method[i] = '\0';
            }
        } else if (save[0] != '\0') {
            char *colon = strchr(save, ':');
            if (!colon) return false;
            if (msg->hdr_count < DMSDP_MAX_HEADERS) {
                *colon = '\0';
                dmsdp_hdr_t *h = &msg->hdrs[msg->hdr_count++];
                snprintf(h->key, sizeof(h->key), "%s", save);
                snprintf(h->val, sizeof(h->val), "%s", colon + 1);
                dmsdp_trim(h->key);
                dmsdp_trim(h->val);
            }
        }
        line_no++;
        save = eol ? (eol + 1) : NULL;
    }
    return (line_no > 0);
}

static const char *dmsdp_msg_get_hdr(const dmsdp_text_msg_t *msg, const char *key) {
    if (!msg || !key) return NULL;
    for (int i = 0; i < msg->hdr_count; i++) {
        if (dmsdp_strcasecmp(msg->hdrs[i].key, key) == 0) {
            return msg->hdrs[i].val;
        }
    }
    return NULL;
}

static bool dmsdp_body_get_param(const char *body, const char *key, char *out, size_t cap) {
    if (!body || !key || !out || cap == 0u) return false;
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = body;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        while (llen > 0u && (p[llen - 1u] == '\r' || p[llen - 1u] == ' ')) llen--;
        if (llen > klen && dmsdp_strncasecmp(p, key, klen) == 0 && p[klen] == ':') {
            const char *v = p + klen + 1u;
            size_t vlen = llen - klen - 1u;
            while (vlen > 0u && (*v == ' ' || *v == '\t')) { v++; vlen--; }
            size_t cp = vlen < (cap - 1u) ? vlen : (cap - 1u);
            memcpy(out, v, cp);
            out[cp] = '\0';
            return true;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return false;
}

static void dmsdp_parse_para_audio(const char *para, int *out_sr, int *out_fmt,
                                   int *out_ch, int *out_codec) {
    if (out_sr)    *out_sr = 0;
    if (out_fmt)   *out_fmt = 0;
    if (out_ch)    *out_ch = 0;
    if (out_codec) *out_codec = -1;
    if (!para || !para[0]) return;

    char copy[256];
    snprintf(copy, sizeof(copy), "%s", para);
    char *p = copy;
    while (p && *p) {
        char *semi = strchr(p, ';');
        if (semi) *semi = '\0';
        char *eq = strchr(p, '=');
        if (eq) {
            *eq = '\0';
            char *k = p;
            char *v = eq + 1;
            dmsdp_trim(k);
            dmsdp_trim(v);
            if (dmsdp_strcasecmp(k, "SampleRate") == 0 && out_sr)    *out_sr = atoi(v);
            else if (dmsdp_strcasecmp(k, "Format") == 0 && out_fmt)  *out_fmt = atoi(v);
            else if (dmsdp_strcasecmp(k, "ChannelNum") == 0 && out_ch) *out_ch = atoi(v);
            else if (dmsdp_strcasecmp(k, "Codec") == 0 && out_codec) *out_codec = atoi(v);
        }
        p = semi ? (semi + 1) : NULL;
    }
}

#define DMSDP_CTRL_AUDIO_MAX_STREAMS 4
#define DMSDP_CTRL_AUDIO_MAX_FRAGS   32u
#define DMSDP_CTRL_AUDIO_MAX_GROUP   65536u

typedef struct dmsdp_ctrl_asm {
    bool     in_use;
    uint32_t stream_id;
    uint32_t group_seq;
    uint16_t count;
    uint64_t order;
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} dmsdp_ctrl_asm_t;

struct hicar_dmsdp {
    hicar_dmsdp_config_t cfg;
    dmsdp_mutex_t        mu;
    dmsdp_mutex_t        tx_mu;
    dmsdp_mutex_t        mic_mu;

    volatile int         stop_req;
    bool                 running;
    bool                 encrypted;
    bool                 local_info_sent;
    uint32_t             vc_log_count;

    dmsdp_sock_t         biz20_listen_fd;
    dmsdp_sock_t         ctrl_listen_fd;
    dmsdp_sock_t         ctrl_fd;
    uint16_t             biz20_port;
    uint16_t             ctrl_port;

    char                 phone_ip[32];
    int                  phone_hicar_major;
    bool                 phone_ver_pending;
    uint32_t             self_cseq;

    /* UDP Keepalive (mutually exclusive with TCP GET_PARAMETER) */
    bool                 udp_ka_active;
    bool                 udp_ka_extended;
    uint16_t             udp_ka_port;
    dmsdp_sock_t         udp_ka_fd;
    uint32_t             udp_ka_round;

    /* Time Sync */
    bool                 has_time_sync;
    uint64_t             sync_phone_us;
    uint64_t             sync_local_ms;

    /* Multi-bus audio router state (matches OpenHC AudioRouter) */
    bool                 audio_splitting;
    int                  audio_split_bus;

    /* '#' control-channel audio fragment reassembly (HarmonyOS 3.0 14B / 4.x 18B) */
    dmsdp_ctrl_asm_t     ctrl_asm[DMSDP_CTRL_AUDIO_MAX_STREAMS];
    uint64_t             ctrl_asm_order;

    /* speaker1 downlink audio worker */
    volatile int         spk_stop;
    bool                 spk_running;
    bool                 spk_is_tcp;
    bool                 spk_udp_fallback;
    dmsdp_sock_t         spk_fd;
    dmsdp_sock_t         spk_client_fd;
    uint16_t             spk_port;
    int                  spk_tcp_timeouts;
    int                  spk_answered_no_connect;
    uint32_t             spk_setup_cseq;
    bool                 spk_setup_answered;
    bool                 spk_setup_acked;
    uint64_t             spk_setup_sent_ms;
    uint64_t             spk_setup_acked_ms;
    bool                 spk_data_connected;
    int                  spk_sample_rate;
    int                  spk_channels;
    char                 spk_session_id[64];
#ifdef _WIN32
    HANDLE               spk_th;
#else
    pthread_t            spk_th;
    bool                 spk_th_valid;
#endif

    /* mic1 uplink audio worker */
    volatile int         mic_stop;
    bool                 mic_running;
    dmsdp_sock_t         mic_listen_fd;
    dmsdp_sock_t         mic_client_fd;
    uint16_t             mic_port;
    hicar_mic_format_t   mic_fmt;
    uint16_t             mic_seq;
    uint32_t             mic_ts_base_90k;
    char                 mic_session_id[64];
#ifdef _WIN32
    HANDLE               mic_th;
#else
    pthread_t            mic_th;
    bool                 mic_th_valid;
#endif

    /* Main thread */
#ifdef _WIN32
    HANDLE               main_th;
#else
    pthread_t            main_th;
    bool                 main_th_valid;
#endif

    /* Telemetry */
    hicar_dmsdp_stats_t  stats;
};

/* ============================================================================
 * 4. Control Channel Send Helpers
 * ============================================================================ */

static int dmsdp_ctrl_send_raw(hicar_dmsdp_t *ctx, const uint8_t *plain, size_t plain_len,
                               bool force_plain) {
    uint8_t *tx_buf = (uint8_t *)malloc(DMSDP_TX_BUF_CAP);
    if (!tx_buf) return HICAR_ERR_NOMEM;

    dmsdp_mutex_lock(&ctx->tx_mu);
    dmsdp_sock_t fd = ctx->ctrl_fd;
    bool use_enc = (!force_plain) && ctx->encrypted;
    uint8_t key[16];
    memcpy(key, ctx->cfg.session_key, 16u);

    int n;
    if (use_enc) {
        n = hicar_dmsdp_frame_encode_enc(key, NULL, plain, plain_len, tx_buf, DMSDP_TX_BUF_CAP);
    } else {
        n = hicar_dmsdp_frame_encode_plain(plain, plain_len, tx_buf, DMSDP_TX_BUF_CAP);
    }

    int rc = (n > 0) ? dmsdp_send_all(fd, tx_buf, (size_t)n) : n;
    if (rc == HICAR_OK) {
        dmsdp_mutex_lock(&ctx->mu);
        ctx->stats.ctrl_tx_frames++;
        dmsdp_mutex_unlock(&ctx->mu);
    }
    dmsdp_mutex_unlock(&ctx->tx_mu);

    free(tx_buf);
    return rc;
}

static int dmsdp_ctrl_send_text(hicar_dmsdp_t *ctx, const char *text, bool force_plain) {
    if (!text) return HICAR_ERR_INVAL;
    return dmsdp_ctrl_send_raw(ctx, (const uint8_t *)text, strlen(text), force_plain);
}

static int dmsdp_ctrl_send_record(hicar_dmsdp_t *ctx, uint32_t module, int32_t type,
                                  const uint8_t *data, size_t data_len) {
    uint8_t *rec = (uint8_t *)malloc(11u + data_len + 16u);
    if (!rec) return HICAR_ERR_NOMEM;
    int n = hicar_dmsdp_encode_record(module, type, data, data_len, rec, 11u + data_len + 16u);
    int rc = (n > 0) ? dmsdp_ctrl_send_raw(ctx, rec, (size_t)n, false) : n;
    free(rec);
    return rc;
}

static int dmsdp_ctrl_send_device_cmd(hicar_dmsdp_t *ctx, uint32_t cmd,
                                      const uint8_t *body, size_t body_len) {
    uint8_t ea[4];
    int ean = dmsdp_ea_encode(cmd, ea);
    if (ean <= 0) return HICAR_ERR_INVAL;

    uint8_t *buf = (uint8_t *)malloc((size_t)ean + body_len);
    if (!buf) return HICAR_ERR_NOMEM;
    memcpy(buf, ea, (size_t)ean);
    if (body_len > 0u) memcpy(buf + ean, body, body_len);

    int rc = dmsdp_ctrl_send_record(ctx, HICAR_DMSDP_MOD_DEVICE, -1, buf, (size_t)ean + body_len);
    free(buf);
    return rc;
}

static uint32_t dmsdp_next_cseq(hicar_dmsdp_t *ctx) {
    dmsdp_mutex_lock(&ctx->mu);
    uint32_t v = ++ctx->self_cseq;
    dmsdp_mutex_unlock(&ctx->mu);
    return v;
}

/* ============================================================================
 * 5. speaker1 Downlink Audio Receiver Thread (TCP / UDP -> hicar_audio_feed_packet)
 * ============================================================================ */

static int dmsdp_usage_to_bus(uint32_t usage) {
    if (usage == 2u || usage == 3u) return HICAR_AUDIO_BUS_VOICE;
    if (usage == 6u) return HICAR_AUDIO_BUS_RING;
    if (usage == 12u || usage == 4u || usage == 5u || (usage >= 7u && usage <= 11u) ||
        usage == 13u || (usage >= 16u && usage <= 18u)) {
        return HICAR_AUDIO_BUS_PROMPT;
    }
    return -1;
}

static int dmsdp_route_audio_bus(hicar_dmsdp_t *ctx, int bus, uint32_t usage) {
    bool multi = ctx->cfg.multi_audio_bus;
    dmsdp_mutex_lock(&ctx->mu);
    if (multi && bus == 8) {
        ctx->audio_splitting = true;
    }
    bool splitting = ctx->audio_splitting;
    int split_bus = ctx->audio_split_bus;
    dmsdp_mutex_unlock(&ctx->mu);

    int by_usage = dmsdp_usage_to_bus(usage);
    if (by_usage == HICAR_AUDIO_BUS_VOICE || by_usage == HICAR_AUDIO_BUS_RING) {
        return by_usage;
    }
    if (by_usage == HICAR_AUDIO_BUS_PROMPT && multi) {
        return HICAR_AUDIO_BUS_PROMPT;
    }
    if (!multi || !splitting) {
        return HICAR_AUDIO_BUS_MUSIC;
    }
    if (bus == 0) {
        return split_bus;
    }
    return HICAR_AUDIO_BUS_MUSIC;
}

static void dmsdp_feed_decrypted_rtp(hicar_dmsdp_t *ctx, const uint8_t *rtp, size_t rtp_len) {
    if (!ctx || !rtp || rtp_len < 8u) return;
    if ((rtp[0] >> 6) != 2u) return;

    /* P1-1: Drop RTCP packets (PT 200..204: SR/RR/SDES/BYE/APP) before audio decode */
    if (rtp[1] >= 200u && rtp[1] <= 204u) {
        dmsdp_mutex_lock(&ctx->mu);
        ctx->stats.rtcp_dropped++;
        dmsdp_mutex_unlock(&ctx->mu);
        return;
    }
    if (rtp_len < 12u) return;

    size_t cc = (size_t)(rtp[0] & 0x0Fu);
    size_t off = 12u + cc * 4u;
    if (off > rtp_len) return;

    if (rtp[0] & 0x10u) { /* RTP X extension */
        if (off + 4u > rtp_len) return;
        size_t ext_words = (size_t)hicar_rd_be16(rtp + off + 2u);
        off += 4u + ext_words * 4u;
        if (off > rtp_len) return;
    }

    size_t end = rtp_len;
    if ((rtp[0] & 0x20u) && end > off) { /* RTP Padding */
        uint8_t pad = rtp[end - 1u];
        if ((size_t)pad <= end - off) end -= (size_t)pad;
    }
    if (end <= off) return;

    uint32_t ssrc = hicar_rd_be32(rtp + 8u);
    const uint8_t *payload = rtp + off;
    size_t payload_len = end - off;

    dmsdp_mutex_lock(&ctx->mu);
    ctx->stats.speaker_rx_pkts++;
    dmsdp_mutex_unlock(&ctx->mu);

    if (!ctx->cfg.audio) return;

    /* Priority: 4B LE trailer bus overrides SSRC (HICAR_AUDIO_BUS_AUTO lets hicar_audio route it). */
    hicar_audio_unpacked_t u;
    if (hicar_audio_unpack_packet(payload, payload_len, &u) == 0 && u.has_trailer_bus) {
        if (ctx->cfg.multi_audio_bus && u.normalized_bus == 8) {
            dmsdp_mutex_lock(&ctx->mu);
            ctx->audio_splitting = true;
            dmsdp_mutex_unlock(&ctx->mu);
        }
        static uint32_t s_last_tr_ssrc = 0xFFFFFFFFu;
        static uint32_t s_last_tr_val  = 0xFFFFFFFFu;
        static int s_tr_log_cnt = 0;
        if ((ssrc != s_last_tr_ssrc || u.trailer_bus_raw != s_last_tr_val) && s_tr_log_cnt < 24) {
            s_last_tr_ssrc = ssrc;
            s_last_tr_val  = u.trailer_bus_raw;
            s_tr_log_cnt++;
            HICAR_LOGI(DMSDP_TAG,
                       "speaker1 RTP trailer route: ssrc=0x%08X usage=%u bus_id=%u trailer=%u norm=%d is_aac=%d pt=%u len=%zu",
                       (unsigned)ssrc, (unsigned)((ssrc >> 16) & 0xFFFFu), (unsigned)(ssrc & 0x0FFFu),
                       (unsigned)u.trailer_bus_raw, (int)u.normalized_bus, u.is_aac ? 1 : 0,
                       (unsigned)(rtp[1] & 0x7Fu), payload_len);
        }
        (void)hicar_audio_feed_packet(ctx->cfg.audio, HICAR_AUDIO_BUS_AUTO, payload, payload_len);
        return;
    }

    uint32_t usage  = (ssrc >> 16) & 0xFFFFu;
    uint32_t bus_id = ssrc & 0x0FFFu;
    int bus_num = (bus_id >= 1000u && bus_id <= 1063u) ? (int)(bus_id - 1000u) : -1;
    int bus = dmsdp_route_audio_bus(ctx, bus_num, usage);
    static uint32_t s_last_ssrc = 0xFFFFFFFFu;
    static int s_last_bus = -99;
    static int s_ssrc_log_cnt = 0;
    if ((ssrc != s_last_ssrc || bus != s_last_bus) && s_ssrc_log_cnt < 24) {
        s_last_ssrc = ssrc;
        s_last_bus  = bus;
        s_ssrc_log_cnt++;
        HICAR_LOGI(DMSDP_TAG,
                   "speaker1 RTP ssrc route: ssrc=0x%08X usage=%u bus_id=%u bus_num=%d -> bus=%d pt=%u len=%zu",
                   (unsigned)ssrc, (unsigned)usage, (unsigned)bus_id, bus_num, bus,
                   (unsigned)(rtp[1] & 0x7Fu), payload_len);
    }
    (void)hicar_audio_feed_packet(ctx->cfg.audio, bus, payload, payload_len);
}

#ifdef _WIN32
static DWORD WINAPI dmsdp_speaker_thread(LPVOID arg) {
#else
static void *dmsdp_speaker_thread(void *arg) {
#endif
    hicar_dmsdp_t *ctx = (hicar_dmsdp_t *)arg;
    uint8_t *rx_buf    = (uint8_t *)malloc(DMSDP_RX_BUF_CAP);
    uint8_t *plain_buf = (uint8_t *)malloc(DMSDP_PLAIN_BUF_CAP);
    if (!rx_buf || !plain_buf) {
        free(rx_buf);
        free(plain_buf);
        return 0;
    }

    uint8_t key[16];
    uint32_t no_connect_ms;
    dmsdp_mutex_lock(&ctx->mu);
    memcpy(key, ctx->cfg.session_key, 16u);
    bool is_tcp = ctx->spk_is_tcp;
    dmsdp_sock_t lfd = ctx->spk_fd;
    no_connect_ms = ctx->cfg.spk_no_connect_ms
        ? ctx->cfg.spk_no_connect_ms : HICAR_DMSDP_SPK_NO_CONNECT_MS;
    dmsdp_mutex_unlock(&ctx->mu);

    if (is_tcp) {
        uint64_t wait_start = hicar_monotonic_ms();
        dmsdp_sock_t cfd = DMSDP_INVALID_SOCK;
        bool logged_accept_wait = false;
        while (!ctx->spk_stop && !ctx->stop_req) {
            int rc = dmsdp_sock_wait_readable(lfd, 50);
            if (rc > 0) {
                struct sockaddr_in peer;
                dmsdp_socklen_t plen = (dmsdp_socklen_t)sizeof(peer);
                cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
                if (cfd != DMSDP_INVALID_SOCK) {
                    dmsdp_sock_set_nodelay(cfd);
                    dmsdp_mutex_lock(&ctx->mu);
                    ctx->spk_client_fd = cfd;
                    ctx->spk_data_connected = true;
                    ctx->spk_tcp_timeouts = 0;
                    ctx->spk_answered_no_connect = 0;
                    dmsdp_mutex_unlock(&ctx->mu);
                    HICAR_LOGI(DMSDP_TAG, "speaker1 TCP client connected (port=%u)",
                               (unsigned)ctx->spk_port);
                    break;
                }
            } else if (rc < 0) {
                break;
            }
            if (!logged_accept_wait) {
                uint64_t now_ms = hicar_monotonic_ms();
                if (now_ms - wait_start >= (uint64_t)no_connect_ms) {
                    logged_accept_wait = true;
                    HICAR_LOGW(DMSDP_TAG,
                               "speaker1 TCP accept still pending after %ums (port=%u); "
                               "fallback tracked via NO_ANSWER / ACCEPTED_NO_CONNECT / CONTROL_INSTEAD",
                               (unsigned)no_connect_ms, (unsigned)ctx->spk_port);
                }
            }
        }

        size_t rx_len = 0u;
        while (!ctx->spk_stop && !ctx->stop_req && cfd != DMSDP_INVALID_SOCK) {
            int rc = dmsdp_sock_wait_readable(cfd, 50);
            if (rc == 0) continue;
            if (rc < 0) break;

            if (rx_len >= DMSDP_RX_BUF_CAP) {
                rx_len = 0u;
            }
            int n = (int)recv(cfd, (char *)(rx_buf + rx_len),
                              (int)(DMSDP_RX_BUF_CAP - rx_len), 0);
            if (n <= 0) break;
            rx_len += (size_t)n;

            while (rx_len >= 3u) {
                size_t plen_out = 0u, consumed = 0u;
                int dec_rc = hicar_dmsdp_unpack_tcp_audio(
                    key, rx_buf, rx_len, plain_buf, DMSDP_PLAIN_BUF_CAP, &plen_out, &consumed
                );
                if (dec_rc == HICAR_OK) {
                    dmsdp_feed_decrypted_rtp(ctx, plain_buf, plen_out);
                    if (consumed < rx_len) {
                        memmove(rx_buf, rx_buf + consumed, rx_len - consumed);
                    }
                    rx_len -= consumed;
                } else if (dec_rc == HICAR_ERR_AGAIN) {
                    break;
                } else {
                    /* Bare IV16+cipher fallback on single unframed chunk, else 1-byte sliding resync */
                    if (rx_len >= 24u && rx_len <= 4096u &&
                        dmsdp_try_open_audio_body(key, rx_buf, rx_len, false, true,
                                                  plain_buf, DMSDP_PLAIN_BUF_CAP, &plen_out) == HICAR_OK) {
                        dmsdp_feed_decrypted_rtp(ctx, plain_buf, plen_out);
                        rx_len = 0u;
                        break;
                    }
                    memmove(rx_buf, rx_buf + 1u, rx_len - 1u);
                    rx_len -= 1u;
                }
            }
        }

        dmsdp_mutex_lock(&ctx->mu);
        if (ctx->spk_client_fd != DMSDP_INVALID_SOCK) {
            DMSDP_CLOSESOCK(ctx->spk_client_fd);
            ctx->spk_client_fd = DMSDP_INVALID_SOCK;
        }
        dmsdp_mutex_unlock(&ctx->mu);
    } else {
        /* UDP speaker1 mode: supports 0xAB/0x01/0x00/BE32/BE16/$ch/bare IV16+cipher & plain RTP */
        while (!ctx->spk_stop && !ctx->stop_req && lfd != DMSDP_INVALID_SOCK) {
            int rc = dmsdp_sock_wait_readable(lfd, 50);
            if (rc == 0) continue;
            if (rc < 0) break;

            struct sockaddr_in from;
            dmsdp_socklen_t flen = (dmsdp_socklen_t)sizeof(from);
            int n = (int)recvfrom(lfd, (char *)rx_buf, (int)DMSDP_RX_BUF_CAP, 0,
                                  (struct sockaddr *)&from, &flen);
            if (n <= 0) continue;

            dmsdp_mutex_lock(&ctx->mu);
            ctx->spk_data_connected = true;
            dmsdp_mutex_unlock(&ctx->mu);

            size_t plen_out = 0u;
            if (hicar_dmsdp_unpack_udp_audio(key, rx_buf, (size_t)n,
                                             plain_buf, DMSDP_PLAIN_BUF_CAP, &plen_out) == HICAR_OK) {
                dmsdp_feed_decrypted_rtp(ctx, plain_buf, plen_out);
            }
        }
    }

    free(rx_buf);
    free(plain_buf);
    return 0;
}

static void dmsdp_stop_speaker(hicar_dmsdp_t *ctx) {
    if (!ctx) return;
    ctx->spk_stop = 1;

    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->spk_client_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->spk_client_fd);
        ctx->spk_client_fd = DMSDP_INVALID_SOCK;
    }
    if (ctx->spk_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->spk_fd);
        ctx->spk_fd = DMSDP_INVALID_SOCK;
    }
    bool was_running = ctx->spk_running;
    ctx->spk_running = false;
    ctx->spk_port = 0u;
    ctx->stats.speaker_active = false;
    ctx->stats.speaker_port = 0u;
    dmsdp_mutex_unlock(&ctx->mu);

    if (was_running) {
#ifdef _WIN32
        if (ctx->spk_th) {
            WaitForSingleObject(ctx->spk_th, 3000);
            CloseHandle(ctx->spk_th);
            ctx->spk_th = NULL;
        }
#else
        if (ctx->spk_th_valid) {
            pthread_join(ctx->spk_th, NULL);
            ctx->spk_th_valid = false;
        }
#endif
    }
    ctx->spk_stop = 0;
}

static bool dmsdp_is_wireless_bind_ip(const char *bind_ip) {
    if (!bind_ip || bind_ip[0] == '\0') return false;
    /* P2878 bcm0 SoftAP uses 10.174.189.1 (PF allows TCP 7200:7205 & UDP 7203:7205;
     * OEM EXLAP occupies bcm0:25010). Wired ncm0 uses 192.168.66.150 (PF allows 7200:7202, 25010). */
    return (strncmp(bind_ip, "10.", 3u) == 0);
}

static bool dmsdp_flag_exists(const char *path) {
    if (!path || path[0] == '\0') return false;
    FILE *f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return true;
    }
    return false;
}

static bool dmsdp_tcp_port_available(const char *bind_ip, uint16_t port) {
    if (!bind_ip || bind_ip[0] == '\0' || port == 0u) return false;
    dmsdp_wsa_init_once();
    dmsdp_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == DMSDP_INVALID_SOCK) return false;

    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        DMSDP_CLOSESOCK(fd);
        return false;
    }

    bool ok = (bind(fd, (struct sockaddr *)&addr, (dmsdp_socklen_t)sizeof(addr)) == 0);
    DMSDP_CLOSESOCK(fd);
    return ok;
}

static bool dmsdp_tcp_port_in_use_locked(const hicar_dmsdp_t *ctx, uint16_t p) {
    if (ctx->biz20_listen_fd != DMSDP_INVALID_SOCK && ctx->biz20_port == p) return true;
    if (ctx->ctrl_listen_fd  != DMSDP_INVALID_SOCK && ctx->ctrl_port  == p) return true;
    if (ctx->spk_running && ctx->spk_is_tcp && ctx->spk_port == p) return true;
    if (ctx->mic_running && ctx->mic_port == p) return true;
    return false;
}

static int dmsdp_start_speaker(hicar_dmsdp_t *ctx, bool use_tcp, uint16_t *out_port) {
    dmsdp_stop_speaker(ctx);

    char bind_ip[32];
    uint16_t spk_tcp_prefs[5];
    size_t spk_tcp_n = 0u;

    dmsdp_mutex_lock(&ctx->mu);
    snprintf(bind_ip, sizeof(bind_ip), "%s", ctx->cfg.bind_ip);
    bool wireless_ip = dmsdp_is_wireless_bind_ip(bind_ip);
    if (wireless_ip) {
        /* Wireless bcm0 PF whitelist: TCP 7200:7205 (NEVER touch EXLAP bcm0:25010!) */
        static const uint16_t k_wl_spk[] = {
            HICAR_PF_PORT_WIFI_BIZ20_TCP, /* 7201 (released right after Biz20 reply21) */
            HICAR_PF_PORT_WIFI_SPK_TCP,   /* 7204 */
            HICAR_PF_PORT_WIFI_MIC_TCP,   /* 7203 */
            HICAR_PF_PORT_WIFI_AUX_TCP    /* 7205 */
        };
        for (size_t i = 0u; i < HICAR_ARRAY_LEN(k_wl_spk); i++) {
            if (!dmsdp_tcp_port_in_use_locked(ctx, k_wl_spk[i])) {
                spk_tcp_prefs[spk_tcp_n++] = k_wl_spk[i];
            }
        }
    } else {
        /* Wired ncm0 PF whitelist (100% v1.2.0 behavior) */
        if (!dmsdp_tcp_port_in_use_locked(ctx, HICAR_PF_PORT_SPEAKER_TCP)) {
            spk_tcp_prefs[spk_tcp_n++] = HICAR_PF_PORT_SPEAKER_TCP; /* 7202 */
        }
        spk_tcp_prefs[spk_tcp_n++] = HICAR_PF_PORT_EXLAP_TCP;       /* 25010 (explicit bind_ip ONLY) */
    }
    dmsdp_mutex_unlock(&ctx->mu);

    uint16_t port = 0u;
    static const uint16_t k_spk_udp_prefs[] = {
        HICAR_PF_PORT_SPEAKER_UDP_2, /* 7204 (even RTP port preferred per RFC 3550 / OpenHC) */
        HICAR_PF_PORT_SPEAKER_UDP_1, /* 7203 */
        HICAR_PF_PORT_SPEAKER_UDP_3  /* 7205 */
    };
    dmsdp_sock_t fd = use_tcp
        ? dmsdp_tcp_listen_prefer(bind_ip, spk_tcp_prefs, spk_tcp_n, &port)
        : dmsdp_udp_bind_prefer(bind_ip, k_spk_udp_prefs, HICAR_ARRAY_LEN(k_spk_udp_prefs), &port);
    if (fd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;

    dmsdp_mutex_lock(&ctx->mu);
    ctx->spk_stop = 0;
    ctx->spk_fd = fd;
    ctx->spk_client_fd = DMSDP_INVALID_SOCK;
    ctx->spk_port = port;
    ctx->spk_is_tcp = use_tcp;
    ctx->spk_running = true;
    ctx->stats.speaker_active = true;
    ctx->stats.speaker_is_tcp = use_tcp;
    ctx->stats.speaker_port = port;
    dmsdp_mutex_unlock(&ctx->mu);

#ifdef _WIN32
    ctx->spk_th = CreateThread(NULL, 0, dmsdp_speaker_thread, ctx, 0, NULL);
    if (!ctx->spk_th) {
        dmsdp_stop_speaker(ctx);
        return HICAR_ERR_IO;
    }
#else
    if (pthread_create(&ctx->spk_th, NULL, dmsdp_speaker_thread, ctx) != 0) {
        dmsdp_stop_speaker(ctx);
        return HICAR_ERR_IO;
    }
    ctx->spk_th_valid = true;
#endif

    if (out_port) *out_port = port;
    return HICAR_OK;
}

/* ============================================================================
 * 6. mic1 Uplink Audio Thread & Packet Sender (SSRC=0x044C)
 * ============================================================================ */

static int dmsdp_mic_emit_socket(void *user, const uint8_t *frame, size_t frame_len) {
    hicar_dmsdp_t *ctx = (hicar_dmsdp_t *)user;
    if (!ctx || ctx->mic_client_fd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;
    int rc = dmsdp_send_all(ctx->mic_client_fd, frame, frame_len);
    if (rc == HICAR_OK) {
        dmsdp_mutex_lock(&ctx->mu);
        ctx->stats.mic_tx_frames++;
        ctx->stats.mic_tx_bytes += frame_len;
        dmsdp_mutex_unlock(&ctx->mu);
    }
    return rc;
}

int hicar_dmsdp_mic_push_frame(hicar_dmsdp_t *ctx, hicar_mic_format_t fmt,
                               const uint8_t *data, size_t len, uint32_t ts_90khz) {
    if (!ctx || !data || len == 0u) return HICAR_ERR_INVAL;

    dmsdp_mutex_lock(&ctx->mic_mu);
    if (ctx->mic_client_fd == DMSDP_INVALID_SOCK) {
        dmsdp_mutex_unlock(&ctx->mic_mu);
        return HICAR_ERR_AGAIN;
    }

    uint8_t key[16];
    uint32_t eff_ts;
    dmsdp_mutex_lock(&ctx->mu);
    memcpy(key, ctx->cfg.session_key, 16u);
    eff_ts = ctx->has_time_sync ? (ctx->mic_ts_base_90k + ts_90khz) : ts_90khz;
    dmsdp_mutex_unlock(&ctx->mu);

    int rc;
    if (fmt == HICAR_MIC_FMT_PCM) {
        int cnt = hicar_dmsdp_mic_packetize_pcm(key, NULL, &ctx->mic_seq, eff_ts,
                                                data, len, dmsdp_mic_emit_socket, ctx);
        rc = (cnt > 0) ? HICAR_OK : cnt;
    } else {
        uint8_t sealed[3 + HICAR_DMSDP_MIC_SEALED_MAX];
        int n = hicar_dmsdp_mic_packetize_aac(key, NULL, &ctx->mic_seq, eff_ts,
                                              data, len, sealed, sizeof(sealed));
        rc = (n > 0) ? dmsdp_mic_emit_socket(ctx, sealed, (size_t)n) : n;
    }
    dmsdp_mutex_unlock(&ctx->mic_mu);
    return rc;
}

static void dmsdp_on_audio_mic_frame(void *user, hicar_mic_format_t fmt,
                                     const uint8_t *data, size_t len_bytes,
                                     uint32_t ts_90khz) {
    (void)hicar_dmsdp_mic_push_frame((hicar_dmsdp_t *)user, fmt, data, len_bytes, ts_90khz);
}

#ifdef _WIN32
static DWORD WINAPI dmsdp_mic_thread(LPVOID arg) {
#else
static void *dmsdp_mic_thread(void *arg) {
#endif
    hicar_dmsdp_t *ctx = (hicar_dmsdp_t *)arg;
    dmsdp_sock_t lfd = ctx->mic_listen_fd;

    while (!ctx->mic_stop && !ctx->stop_req && lfd != DMSDP_INVALID_SOCK) {
        int rc = dmsdp_sock_wait_readable(lfd, 50);
        if (rc == 0) continue;
        if (rc < 0) break;

        struct sockaddr_in peer;
        dmsdp_socklen_t plen = (dmsdp_socklen_t)sizeof(peer);
        dmsdp_sock_t cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
        if (cfd == DMSDP_INVALID_SOCK) continue;

        dmsdp_sock_set_nodelay(cfd);

        dmsdp_mutex_lock(&ctx->mic_mu);
        if (ctx->mic_client_fd != DMSDP_INVALID_SOCK) {
            DMSDP_CLOSESOCK(ctx->mic_client_fd);
        }
        ctx->mic_client_fd = cfd;
        ctx->mic_seq = 0u;
        dmsdp_mutex_unlock(&ctx->mic_mu);

        dmsdp_mutex_lock(&ctx->mu);
        if (ctx->has_time_sync) {
            uint64_t elapsed_us = (hicar_monotonic_ms() - ctx->sync_local_ms) * 1000ULL;
            ctx->mic_ts_base_90k = (uint32_t)(((ctx->sync_phone_us + elapsed_us) * 9ULL) / 100ULL);
        } else {
            ctx->mic_ts_base_90k = 0u;
        }
        hicar_mic_format_t fmt = ctx->mic_fmt;
        ctx->stats.mic_active = true;
        dmsdp_mutex_unlock(&ctx->mu);

        HICAR_LOGI(DMSDP_TAG, "mic1 TCP client connected (port=%u, fmt=%s)",
                   (unsigned)ctx->mic_port, (fmt == HICAR_MIC_FMT_PCM) ? "PCM" : "AAC");

        if (ctx->cfg.audio) {
            (void)hicar_audio_mic1_start(ctx->cfg.audio, fmt, dmsdp_on_audio_mic_frame, ctx);
        }

        /* Drain / detect peer close while mic1 streams via callback */
        uint8_t sink[256];
        while (!ctx->mic_stop && !ctx->stop_req) {
            int prc = dmsdp_sock_wait_readable(cfd, 50);
            if (prc == 0) continue;
            if (prc < 0) break;
            int n = (int)recv(cfd, (char *)sink, (int)sizeof(sink), 0);
            if (n <= 0) break;
        }

        if (ctx->cfg.audio) {
            hicar_audio_mic1_stop(ctx->cfg.audio);
        }

        dmsdp_mutex_lock(&ctx->mic_mu);
        if (ctx->mic_client_fd == cfd) {
            DMSDP_CLOSESOCK(cfd);
            ctx->mic_client_fd = DMSDP_INVALID_SOCK;
        }
        dmsdp_mutex_unlock(&ctx->mic_mu);

        dmsdp_mutex_lock(&ctx->mu);
        ctx->stats.mic_active = false;
        dmsdp_mutex_unlock(&ctx->mu);
        break;
    }

    return 0;
}

static void dmsdp_stop_mic(hicar_dmsdp_t *ctx) {
    if (!ctx) return;
    ctx->mic_stop = 1;

    if (ctx->cfg.audio) {
        hicar_audio_mic1_stop(ctx->cfg.audio);
    }

    dmsdp_mutex_lock(&ctx->mic_mu);
    if (ctx->mic_client_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->mic_client_fd);
        ctx->mic_client_fd = DMSDP_INVALID_SOCK;
    }
    dmsdp_mutex_unlock(&ctx->mic_mu);

    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->mic_listen_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->mic_listen_fd);
        ctx->mic_listen_fd = DMSDP_INVALID_SOCK;
    }
    bool was_running = ctx->mic_running;
    ctx->mic_running = false;
    ctx->mic_port = 0u;
    ctx->stats.mic_active = false;
    ctx->stats.mic_port = 0u;
    dmsdp_mutex_unlock(&ctx->mu);

    if (was_running) {
#ifdef _WIN32
        if (ctx->mic_th) {
            WaitForSingleObject(ctx->mic_th, 3000);
            CloseHandle(ctx->mic_th);
            ctx->mic_th = NULL;
        }
#else
        if (ctx->mic_th_valid) {
            pthread_join(ctx->mic_th, NULL);
            ctx->mic_th_valid = false;
        }
#endif
    }
    ctx->mic_stop = 0;
}

static int dmsdp_start_mic(hicar_dmsdp_t *ctx, uint16_t *out_port) {
    dmsdp_stop_mic(ctx);

    char bind_ip[32];
    uint16_t mic_tcp_prefs[5];
    size_t mic_tcp_n = 0u;

    dmsdp_mutex_lock(&ctx->mu);
    snprintf(bind_ip, sizeof(bind_ip), "%s", ctx->cfg.bind_ip);
    bool wireless_ip = dmsdp_is_wireless_bind_ip(bind_ip);
    if (wireless_ip) {
        /* Wireless bcm0 PF whitelist: TCP 7200:7205 (avoid EXLAP bcm0:25010) */
        static const uint16_t k_wl_mic[] = {
            HICAR_PF_PORT_WIFI_MIC_TCP,   /* 7203 */
            HICAR_PF_PORT_WIFI_AUX_TCP,   /* 7205 */
            HICAR_PF_PORT_WIFI_SPK_TCP,   /* 7204 */
            HICAR_PF_PORT_WIFI_BIZ20_TCP  /* 7201 */
        };
        for (size_t i = 0u; i < HICAR_ARRAY_LEN(k_wl_mic); i++) {
            if (!dmsdp_tcp_port_in_use_locked(ctx, k_wl_mic[i])) {
                mic_tcp_prefs[mic_tcp_n++] = k_wl_mic[i];
            }
        }
    } else {
        if (!dmsdp_tcp_port_in_use_locked(ctx, HICAR_PF_PORT_MIC_TCP)) {
            mic_tcp_prefs[mic_tcp_n++] = HICAR_PF_PORT_MIC_TCP; /* 7202 (free when speaker1 runs UDP!) */
        }
        mic_tcp_prefs[mic_tcp_n++] = HICAR_PF_PORT_EXLAP_TCP;   /* 25010 (explicit bind_ip ONLY) */
    }
    dmsdp_mutex_unlock(&ctx->mu);

    uint16_t port = 0u;
    dmsdp_sock_t lfd = dmsdp_tcp_listen_prefer(bind_ip, mic_tcp_prefs, mic_tcp_n, &port);
    if (lfd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;

    if (!wireless_ip && port != HICAR_PF_PORT_MIC_TCP && port != HICAR_PF_PORT_EXLAP_TCP) {
        HICAR_LOGW(DMSDP_TAG,
                   "mic1 bound ephemeral port %u (outside wired ncm0 PF whitelist %u/%u)!",
                   (unsigned)port, (unsigned)HICAR_PF_PORT_MIC_TCP,
                   (unsigned)HICAR_PF_PORT_EXLAP_TCP);
    }

    dmsdp_mutex_lock(&ctx->mu);
    ctx->mic_stop = 0;
    ctx->mic_listen_fd = lfd;
    ctx->mic_port = port;
    ctx->mic_running = true;
    ctx->stats.mic_port = port;
    dmsdp_mutex_unlock(&ctx->mu);

#ifdef _WIN32
    ctx->mic_th = CreateThread(NULL, 0, dmsdp_mic_thread, ctx, 0, NULL);
    if (!ctx->mic_th) {
        dmsdp_stop_mic(ctx);
        return HICAR_ERR_IO;
    }
#else
    if (pthread_create(&ctx->mic_th, NULL, dmsdp_mic_thread, ctx) != 0) {
        dmsdp_stop_mic(ctx);
        return HICAR_ERR_IO;
    }
    ctx->mic_th_valid = true;
#endif

    if (out_port) *out_port = port;
    return HICAR_OK;
}

/* ============================================================================
 * 7. Control Channel Handlers ('$', '#', and DMSDP/1.0 Text)
 * ============================================================================ */

static void dmsdp_ctrl_asm_reset_all(hicar_dmsdp_t *ctx, bool free_bufs) {
    if (!ctx) return;
    for (int i = 0; i < DMSDP_CTRL_AUDIO_MAX_STREAMS; i++) {
        dmsdp_ctrl_asm_t *a = &ctx->ctrl_asm[i];
        a->in_use    = false;
        a->stream_id = 0u;
        a->group_seq = 0u;
        a->count     = 0u;
        a->order     = 0u;
        a->len       = 0u;
        if (free_bufs && a->buf) {
            free(a->buf);
            a->buf = NULL;
            a->cap = 0u;
        }
    }
    ctx->ctrl_asm_order = 0u;
}

static dmsdp_ctrl_asm_t *dmsdp_ctrl_asm_get(hicar_dmsdp_t *ctx, uint32_t stream_id) {
    dmsdp_ctrl_asm_t *free_slot = NULL;
    dmsdp_ctrl_asm_t *oldest = &ctx->ctrl_asm[0];
    for (int i = 0; i < DMSDP_CTRL_AUDIO_MAX_STREAMS; i++) {
        dmsdp_ctrl_asm_t *a = &ctx->ctrl_asm[i];
        if (a->in_use && a->stream_id == stream_id) {
            a->order = ++ctx->ctrl_asm_order;
            return a;
        }
        if (!a->in_use && !free_slot) {
            free_slot = a;
        }
        if (a->in_use && (!oldest->in_use || a->order < oldest->order)) {
            oldest = a;
        }
    }
    dmsdp_ctrl_asm_t *slot = free_slot ? free_slot : oldest;
    slot->in_use    = true;
    slot->stream_id = stream_id;
    slot->group_seq = 0u;
    slot->count     = 0u;
    slot->len       = 0u;
    slot->order     = ++ctx->ctrl_asm_order;
    return slot;
}

static void dmsdp_check_control_instead(hicar_dmsdp_t *ctx, uint64_t now_ms) {
    if (!ctx) return;
    uint32_t no_connect_ms = ctx->cfg.spk_no_connect_ms
        ? ctx->cfg.spk_no_connect_ms : HICAR_DMSDP_SPK_NO_CONNECT_MS;
    bool flipped = false;
    uint64_t elapsed = 0u;

    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->spk_running && ctx->spk_is_tcp && !ctx->spk_udp_fallback &&
        ctx->cfg.prefer_tcp_audio && !ctx->spk_data_connected &&
        ctx->spk_setup_acked && ctx->spk_setup_acked_ms > 0u &&
        now_ms >= ctx->spk_setup_acked_ms &&
        (now_ms - ctx->spk_setup_acked_ms) >= (uint64_t)no_connect_ms) {
        ctx->spk_udp_fallback = true;
        ctx->stats.speaker_udp_fallback = true;
        elapsed = now_ms - ctx->spk_setup_acked_ms;
        flipped = true;
    }
    dmsdp_mutex_unlock(&ctx->mu);

    if (flipped) {
        HICAR_LOGW(DMSDP_TAG,
                   "speaker1 TCP SETUP 200 OK but control-channel '#' audio arrived after %llu ms -> UDP fallback (CONTROL_INSTEAD)",
                   (unsigned long long)elapsed);
    }
}

/* OpenHC ControlChannelAudio.kt:1-182 + SpeakerSession.kt:320-358:
 * 18B fragment header + multi-stream reassembly + 14B (HarmonyOS 3.0) / 18B (HarmonyOS 4.x) group header stripping.
 * Returns true if payload was recognized as a '#' control-channel audio fragment. */
static bool dmsdp_handle_ctrl_audio_fallback(hicar_dmsdp_t *ctx, const uint8_t *buf, size_t len,
                                             uint64_t now_ms) {
    if (!ctx || !buf || len < 18u) return false;
    if (buf[0] != HICAR_DMSDP_CTRL_AUDIO_MAGIC) return false;
    if (buf[5] != 0xFEu || buf[6] != 0xDCu || buf[7] != 0xBAu) return false;

    uint8_t svc = buf[8];
    if (svc != 3u && svc != 10u && svc != 13u) return false;

    uint8_t pos = buf[9];
    uint16_t frag_len = hicar_rd_be16(buf + 16u);
    if (pos < 1u || pos > 3u || (size_t)frag_len != len - 18u) return false;

    dmsdp_mutex_lock(&ctx->mu);
    ctx->stats.ctrl_audio_pkts++;
    dmsdp_mutex_unlock(&ctx->mu);

    dmsdp_check_control_instead(ctx, now_ms);

    uint32_t stream_id = hicar_rd_be32(buf + 1u);
    uint32_t group_seq = hicar_rd_be32(buf + 10u);
    uint16_t frag_idx  = hicar_rd_be16(buf + 14u);

    dmsdp_ctrl_asm_t *a = dmsdp_ctrl_asm_get(ctx, stream_id);
    if (frag_idx == 0u) {
        a->group_seq = group_seq;
        a->count     = 0u;
        a->len       = 0u;
    } else if (a->count == 0u || group_seq != a->group_seq || frag_idx != a->count) {
        a->count = 0u;
        a->len   = 0u;
        return true;
    }

    if ((size_t)a->count + 1u > DMSDP_CTRL_AUDIO_MAX_FRAGS ||
        a->len + (size_t)frag_len > DMSDP_CTRL_AUDIO_MAX_GROUP) {
        a->count = 0u;
        a->len   = 0u;
        return true;
    }

    if (a->len + (size_t)frag_len > a->cap) {
        size_t new_cap = a->cap ? a->cap : 4096u;
        while (new_cap < a->len + (size_t)frag_len) new_cap *= 2u;
        if (new_cap > DMSDP_CTRL_AUDIO_MAX_GROUP) new_cap = DMSDP_CTRL_AUDIO_MAX_GROUP;
        uint8_t *nb = (uint8_t *)realloc(a->buf, new_cap);
        if (!nb) {
            a->count = 0u;
            a->len   = 0u;
            return true;
        }
        a->buf = nb;
        a->cap = new_cap;
    }
    if (frag_len > 0u) {
        memcpy(a->buf + a->len, buf + 18u, (size_t)frag_len);
        a->len += (size_t)frag_len;
    }
    a->count++;

    if (pos != 3u) {
        return true; /* Wait for LAST (pos == 3) fragment */
    }

    const uint8_t *whole = a->buf;
    size_t whole_len = a->len;
    a->count = 0u;
    a->len   = 0u;

    /* Try group header lengths 14 (HarmonyOS 3.0) then 18 (HarmonyOS 4.x):
     * last 4 bytes of group header == BE32(whole_len), whole[0] == svc, PCM length even. */
    size_t grp_hdr = 0u;
    if (14u < whole_len && hicar_rd_be32(whole + 10u) == (uint32_t)whole_len) {
        grp_hdr = 14u;
    } else if (18u < whole_len && hicar_rd_be32(whole + 14u) == (uint32_t)whole_len) {
        grp_hdr = 18u;
    }
    if (grp_hdr == 0u || ((whole_len - grp_hdr) % 2u) != 0u || whole[0] != svc) {
        return true;
    }

    uint32_t usage = 0u;
    int grp_bus = -1;
    if (grp_hdr == 18u) {
        uint32_t u = hicar_rd_be32(whole + 6u);
        uint32_t b = hicar_rd_be32(whole + 10u);
        if (u <= 0xFFFFu) usage = u;
        if (b <= 63u) grp_bus = (int)b;
    }

    /* Route per OpenHC SpeakerSession.kt:335-336 & ControlChannelAudio.kt:155-158:
     * svc==10 -> VOICE (call speaker), svc==3/13 -> route by group header usage/bus. */
    int target_bus;
    if (svc == 10u) {
        target_bus = HICAR_AUDIO_BUS_VOICE;
    } else {
        target_bus = dmsdp_route_audio_bus(ctx, grp_bus, usage);
    }

    int sr = 48000, ch = 2;
    dmsdp_mutex_lock(&ctx->mu);
    ctx->stats.ctrl_audio_groups++;
    if (ctx->spk_sample_rate > 0) sr = ctx->spk_sample_rate;
    if (ctx->spk_channels > 0)    ch = ctx->spk_channels;
    dmsdp_mutex_unlock(&ctx->mu);

    if (ctx->cfg.audio) {
        const uint8_t *pcm = whole + grp_hdr;
        size_t pcm_len = whole_len - grp_hdr;
        (void)hicar_audio_feed_packet_ex(ctx->cfg.audio, target_bus, sr, ch, false,
                                         pcm, pcm_len, NULL);
    }
    return true;
}

static void dmsdp_parse_phone_hicar_ver(hicar_dmsdp_t *ctx, const cJSON *root) {
    if (!ctx || !root) return;
    /* Authoritative version comes from Biz 19 oper_type=1 via hicar_dmsdp_set_phone_version().
     * Only use cmd=101 JSON fields as fallback when phone_hicar_major is still 0 (unknown). */
    dmsdp_mutex_lock(&ctx->mu);
    int cur = ctx->phone_hicar_major;
    dmsdp_mutex_unlock(&ctx->mu);
    if (cur > 0) return;

    const cJSON *props = cJSON_GetObjectItemCaseSensitive(root, "properties");
    const cJSON *ver = cJSON_GetObjectItemCaseSensitive(root, "version");
    if (!ver && props) ver = cJSON_GetObjectItemCaseSensitive(props, "version");
    if (!ver && props) ver = cJSON_GetObjectItemCaseSensitive(props, "hicarVersion");
    if (!ver) return;

    int major = 0;
    if (cJSON_IsNumber(ver)) {
        major = ver->valueint;
    } else if (cJSON_IsString(ver) && ver->valuestring) {
        major = atoi(ver->valuestring);
    }
    if (major > 0) {
        dmsdp_mutex_lock(&ctx->mu);
        if (ctx->phone_hicar_major == 0) {
            ctx->phone_hicar_major = major;
            ctx->stats.phone_hicar_major = major;
        }
        dmsdp_mutex_unlock(&ctx->mu);
    }
}

/* ============================================================================
 * VehicleControl (module=1 type=500/508) Diagnostic Probe & :6001 Climate Bridge
 * ============================================================================ */

static bool dmsdp_str_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0u;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool dmsdp_is_forbidden_veh_ctrl_token(const char *s) {
    if (!s || !*s) return false;
    static const char *const kBlocked[] = {
        "window", "sunroof", "moonroof", "door", "lock", "unlock", "trunk", "boot", "tailgate"
    };
    for (size_t i = 0u; i < sizeof(kBlocked) / sizeof(kBlocked[0]); i++) {
        if (dmsdp_str_contains_ci(s, kBlocked[i])) return true;
    }
    return false;
}

static bool dmsdp_json_has_forbidden_ctrl(const cJSON *node, int depth) {
    if (!node) return false;
    if (depth > 6) return true; /* fail-closed on deeply nested payloads */
    if (node->string && dmsdp_is_forbidden_veh_ctrl_token(node->string)) return true;
    if (cJSON_IsString(node) && node->valuestring &&
        dmsdp_is_forbidden_veh_ctrl_token(node->valuestring)) {
        return true;
    }
    for (const cJSON *ch = node->child; ch; ch = ch->next) {
        if (dmsdp_json_has_forbidden_ctrl(ch, depth + 1)) return true;
    }
    return false;
}

static int dmsdp_fmt_ac_bool(const cJSON *val, const char *key, char *out, size_t cap) {
    int b = -1;
    if (cJSON_IsBool(val)) b = cJSON_IsTrue(val) ? 1 : 0;
    else if (cJSON_IsNumber(val)) {
        double d = val->valuedouble;
        if (d == 0.0) b = 0;
        else if (d == 1.0) b = 1;
    } else if (cJSON_IsString(val) && val->valuestring) {
        if (strcmp(val->valuestring, "1") == 0 ||
            dmsdp_strcasecmp(val->valuestring, "on") == 0 ||
            dmsdp_strcasecmp(val->valuestring, "true") == 0) b = 1;
        else if (strcmp(val->valuestring, "0") == 0 ||
                 dmsdp_strcasecmp(val->valuestring, "off") == 0 ||
                 dmsdp_strcasecmp(val->valuestring, "false") == 0) b = 0;
    }
    if (b < 0) return -1;
    int n = snprintf(out, cap, "/ac?k=%s&v=%d", key, b);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

static int dmsdp_fmt_ac_int(const cJSON *val, const char *key, int lo, int hi,
                            char *out, size_t cap) {
    int v = 0;
    if (cJSON_IsNumber(val)) {
        double d = val->valuedouble;
        if (!(d >= (double)lo && d <= (double)hi)) return -1;
        v = (int)d;
        if ((double)v != d) return -1;
    } else if (cJSON_IsString(val) && val->valuestring && *val->valuestring) {
        if (isspace((unsigned char)val->valuestring[0])) return -1;
        char *endp = NULL;
        errno = 0;
        long lv = strtol(val->valuestring, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0') return -1;
        if (lv < (long)lo || lv > (long)hi) return -1;
        v = (int)lv;
    } else {
        return -1;
    }
    int n = snprintf(out, cap, "/ac?k=%s&v=%d", key, v);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

static int dmsdp_fmt_ac_temp(const cJSON *val, const char *key, char *out, size_t cap) {
    double t = 0.0;
    if (cJSON_IsNumber(val)) {
        t = val->valuedouble;
    } else if (cJSON_IsString(val) && val->valuestring && *val->valuestring) {
        if (isspace((unsigned char)val->valuestring[0])) return -1;
        char *endp = NULL;
        errno = 0;
        t = strtod(val->valuestring, &endp);
        if (errno != 0 || !endp || *endp != '\0') return -1;
    } else {
        return -1;
    }
    /* Negated range check rejects NaN, +/-Inf, and out-of-range values */
    if (!(t >= 16.0 && t <= 29.5)) return -1;
    int half = (int)(t * 2.0 + 0.5);
    int whole = half / 2;
    int frac = (half % 2) ? 5 : 0;
    int n = snprintf(out, cap, "/ac?k=%s&v=%d.%d", key, whole, frac);
    return (n > 0 && (size_t)n < cap) ? n : -1;
}

int hicar_dmsdp_veh_ctrl_build_ac_path(const char *json, size_t len,
                                       char *out_path, size_t out_cap) {
    if (!json || len == 0u || !out_path || out_cap < 24u) return -1;
    out_path[0] = '\0';
    cJSON *root = cJSON_ParseWithLength(json, len);
    if (!root || !cJSON_IsObject(root)) {
        if (root) cJSON_Delete(root);
        return -1;
    }
    if (dmsdp_json_has_forbidden_ctrl(root, 0)) {
        cJSON_Delete(root);
        return -2;
    }

    const cJSON *data_obj = cJSON_GetObjectItemCaseSensitive(root, "data");
    const cJSON *src = (cJSON_IsObject(data_obj)) ? data_obj : root;
    int rc = -1;

    /* Strict allowlist matching VWVoiceClimate (:6001) /ac?k=&v= keys */
    const cJSON *it = NULL;
    if ((it = cJSON_GetObjectItemCaseSensitive(src, "temp_l")) != NULL ||
        (it = cJSON_GetObjectItemCaseSensitive(src, "driverTemp")) != NULL ||
        (it = cJSON_GetObjectItemCaseSensitive(src, "temp")) != NULL ||
        (it = cJSON_GetObjectItemCaseSensitive(src, "temperature")) != NULL) {
        rc = dmsdp_fmt_ac_temp(it, "temp_l", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "temp_r")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "passengerTemp")) != NULL) {
        rc = dmsdp_fmt_ac_temp(it, "temp_r", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "fan")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "fanSpeed")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "fan", 0, 7, out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "ac")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "acPower")) != NULL) {
        rc = dmsdp_fmt_ac_bool(it, "ac", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "defrost_front")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "frontDefrost")) != NULL) {
        rc = dmsdp_fmt_ac_bool(it, "defrost_front", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "defrost_rear")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "rearDefrost")) != NULL) {
        rc = dmsdp_fmt_ac_bool(it, "defrost_rear", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "recirc")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "recirculation")) != NULL) {
        rc = dmsdp_fmt_ac_bool(it, "recirc", out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "seat_heat_l")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "driverSeatHeat")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "seat_heat_l", 0, 3, out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "seat_heat_r")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "passengerSeatHeat")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "seat_heat_r", 0, 3, out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "seat_vent_l")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "driverSeatVent")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "seat_vent_l", 0, 3, out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "seat_vent_r")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "passengerSeatVent")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "seat_vent_r", 0, 3, out_path, out_cap);
    } else if ((it = cJSON_GetObjectItemCaseSensitive(src, "wheel_heat")) != NULL ||
               (it = cJSON_GetObjectItemCaseSensitive(src, "steeringWheelHeat")) != NULL) {
        rc = dmsdp_fmt_ac_int(it, "wheel_heat", 0, 3, out_path, out_cap);
    } else {
        /* Also accept generic {"key":"...","value":...} format */
        const cJSON *k = cJSON_GetObjectItemCaseSensitive(src, "key");
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(src, "value");
        if (cJSON_IsString(k) && k->valuestring && v) {
            if (strcmp(k->valuestring, "temp_l") == 0 || strcmp(k->valuestring, "temp_r") == 0) {
                rc = dmsdp_fmt_ac_temp(v, k->valuestring, out_path, out_cap);
            } else if (strcmp(k->valuestring, "fan") == 0) {
                rc = dmsdp_fmt_ac_int(v, "fan", 0, 7, out_path, out_cap);
            } else if (strcmp(k->valuestring, "ac") == 0 ||
                       strcmp(k->valuestring, "defrost_front") == 0 ||
                       strcmp(k->valuestring, "defrost_rear") == 0 ||
                       strcmp(k->valuestring, "recirc") == 0) {
                rc = dmsdp_fmt_ac_bool(v, k->valuestring, out_path, out_cap);
            } else if (strcmp(k->valuestring, "seat_heat_l") == 0 ||
                       strcmp(k->valuestring, "seat_heat_r") == 0 ||
                       strcmp(k->valuestring, "seat_vent_l") == 0 ||
                       strcmp(k->valuestring, "seat_vent_r") == 0 ||
                       strcmp(k->valuestring, "wheel_heat") == 0) {
                rc = dmsdp_fmt_ac_int(v, k->valuestring, 0, 3, out_path, out_cap);
            }
        }
    }

    cJSON_Delete(root);
    return rc;
}

static int dmsdp_http_get_loopback(uint16_t port, const char *path,
                                   char *resp_out, size_t resp_cap, int timeout_ms) {
    if (!path || !resp_out || resp_cap < 2u) return -1;
    resp_out[0] = '\0';

    dmsdp_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == DMSDP_INVALID_SOCK) return -1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

#ifdef _WIN32
    DWORD tv = (DWORD)((timeout_ms > 0) ? timeout_ms : 400);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    int tms = (timeout_ms > 0) ? timeout_ms : 400;
    tv.tv_sec = tms / 1000;
    tv.tv_usec = (tms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        DMSDP_CLOSESOCK(fd);
        return -1;
    }

    char req[320];
    int rn = snprintf(req, sizeof(req),
                      "GET %s HTTP/1.0\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                      path, (unsigned)port);
    if (rn <= 0 || (size_t)rn >= sizeof(req) ||
        dmsdp_send_all(fd, (const uint8_t *)req, (size_t)rn) != HICAR_OK) {
        DMSDP_CLOSESOCK(fd);
        return -1;
    }

    size_t got = 0u;
    while (got + 1u < resp_cap) {
        if (dmsdp_sock_wait_readable(fd, timeout_ms > 0 ? timeout_ms : 400) <= 0) break;
#ifdef _WIN32
        int n = recv(fd, resp_out + got, (int)(resp_cap - 1u - got), 0);
#else
        ssize_t n = recv(fd, resp_out + got, resp_cap - 1u - got, 0);
#endif
        if (n <= 0) break;
        got += (size_t)n;
    }
    resp_out[got] = '\0';
    DMSDP_CLOSESOCK(fd);
    return (got > 0u) ? (int)got : -1;
}

static bool dmsdp_http_status_is_200(const char *resp) {
    if (!resp) return false;
    return (strncmp(resp, "HTTP/1.", 7) == 0 &&
            (resp[7] == '0' || resp[7] == '1') &&
            resp[8] == ' ' &&
            strncmp(resp + 9, "200", 3) == 0 &&
            (resp[12] == ' ' || resp[12] == '\r' || resp[12] == '\n' || resp[12] == '\0'));
}

static void dmsdp_handle_veh_ctrl(hicar_dmsdp_t *ctx, int32_t type,
                                  const uint8_t *data, size_t data_len) {
    uint32_t log_idx = 0u;
    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->vc_log_count < 32u) {
        ctx->vc_log_count++;
        log_idx = ctx->vc_log_count;
    }
    dmsdp_mutex_unlock(&ctx->mu);
    if (log_idx > 0u) {
        char sample[961];
        size_t cp = (data && data_len < sizeof(sample) - 1u) ? data_len : (sizeof(sample) - 1u);
        if (!data) cp = 0u;
        for (size_t i = 0u; i < cp; i++) {
            unsigned char c = data[i];
            sample[i] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : '.';
        }
        sample[cp] = '\0';
        HICAR_LOGI(DMSDP_TAG, "VehCtrl (%d) #%u (%zu B): %s",
                   (int)type, (unsigned)log_idx, data_len, sample);
    }

    if (type == 500) {
        if (!dmsdp_flag_exists(HICAR_FLAG_VEH_CTRL_PROBE_REPLY)) return;
        char caps_buf[1024];
        bool backend_up = (dmsdp_http_get_loopback((uint16_t)HICAR_CLIMATE_HTTP_PORT,
                                                   "/caps", caps_buf, sizeof(caps_buf), 400) > 0 &&
                           dmsdp_http_status_is_200(caps_buf));
        char reply[384];
        /* Probe reply: strictly never advertises window/sunroof/door/lock/trunk control! */
        int rn = snprintf(
            reply, sizeof(reply),
            "{\"service\":\"vehicleControl\",\"subService\":\"capability\",\"command\":1,"
            "\"errorCode\":%d,\"data\":{\"climate\":%s,\"seatHeat\":%s,\"seatVent\":%s,"
            "\"steeringWheelHeat\":%s,\"window\":false,\"doorLock\":false,\"trunk\":false}}",
            backend_up ? 100000 : 100003,
            backend_up ? "true" : "false",
            backend_up ? "true" : "false",
            backend_up ? "true" : "false",
            backend_up ? "true" : "false");
        if (rn > 0 && (size_t)rn < sizeof(reply)) {
            int rc = dmsdp_ctrl_send_record(ctx, HICAR_DMSDP_MOD_APP, 500,
                                            (const uint8_t *)reply, (size_t)rn);
            HICAR_LOGI(DMSDP_TAG, "Replied VehCtrl capability probe (500) backend=%d rc=%d",
                       backend_up ? 1 : 0, rc);
        }
        return;
    }

    if (type == 508) {
        if (!dmsdp_flag_exists(HICAR_FLAG_ENABLE_VEH_CTRL)) return;
        char path[128];
        int prc = hicar_dmsdp_veh_ctrl_build_ac_path((const char *)data, data_len,
                                                     path, sizeof(path));
        if (prc == -2) {
            HICAR_LOGW(DMSDP_TAG, "VehCtrl (508) BLOCKED by safety policy (window/door/lock/trunk forbidden)");
            return;
        }
        if (prc <= 0) {
            HICAR_LOGI(DMSDP_TAG, "VehCtrl (508) ignored: unsupported or unmapped JSON payload");
            return;
        }
        char resp[512];
        int hrc = dmsdp_http_get_loopback((uint16_t)HICAR_CLIMATE_HTTP_PORT,
                                          path, resp, sizeof(resp), 400);
        HICAR_LOGI(DMSDP_TAG, "VehCtrl (508) forwarded -> :%u%s (http_bytes=%d)",
                   (unsigned)HICAR_CLIMATE_HTTP_PORT, path, hrc);
    }
}

static void dmsdp_dispatch_one_record(hicar_dmsdp_t *ctx, uint32_t module, int32_t type,
                                      const uint8_t *data, size_t data_len) {

    if (module == HICAR_DMSDP_MOD_DEVICE && type == -1) {
        uint32_t cmd = 0u;
        int ean = dmsdp_ea_decode(data, data_len, &cmd);
        if (ean <= 0) return;
        const uint8_t *body = data + ean;
        size_t body_len = data_len - (size_t)ean;

        if (cmd == HICAR_DMSDP_CMD_DEVICE_INFO) {
            cJSON *j = cJSON_ParseWithLength((const char *)body, body_len);
            if (j) {
                dmsdp_parse_phone_hicar_ver(ctx, j);
                cJSON_Delete(j);
            }
            /* Reply car DeviceInfo ONCE per control connection (Pitfall 11 anti-echo) */
            bool should_send = false;
            char rem_ip[32];
            dmsdp_mutex_lock(&ctx->mu);
            if (!ctx->local_info_sent) {
                ctx->local_info_sent = true;
                ctx->stats.local_info_sent = true;
                should_send = true;
            }
            snprintf(rem_ip, sizeof(rem_ip), "%s", ctx->phone_ip);
            dmsdp_mutex_unlock(&ctx->mu);

            if (should_send) {
                char json[1024];
                int jn = hicar_dmsdp_build_device_info_json(&ctx->cfg, rem_ip, json, sizeof(json));
                if (jn > 0) {
                    (void)dmsdp_ctrl_send_device_cmd(ctx, HICAR_DMSDP_CMD_DEVICE_INFO,
                                                     (const uint8_t *)json, (size_t)jn);
                    HICAR_LOGI(DMSDP_TAG, "Sent car DeviceInfo (101) -> %s (%d B)", rem_ip, jn);
                }
            }
        } else if (cmd == HICAR_DMSDP_CMD_SERVICE_REQ && body_len >= 4u) {
            uint32_t mask = hicar_rd_be32(body);
            HICAR_LOGI(DMSDP_TAG, "Phone ServiceReq (104) mask=0x%08X", (unsigned)mask);
            char json[1024];
            /* Strict order: display1 (0x08) -> speaker1 (0x04) -> mic1 (0x02) */
            if (mask & 0x08u) {
                int jn = hicar_dmsdp_build_service_info_json(&ctx->cfg, HICAR_DMSDP_SVC_DISPLAY,
                                                             json, sizeof(json));
                if (jn > 0) {
                    (void)dmsdp_ctrl_send_device_cmd(ctx, HICAR_DMSDP_CMD_SERVICE_INFO,
                                                     (const uint8_t *)json, (size_t)jn);
                }
            }
            if (mask & 0x04u) {
                int jn = hicar_dmsdp_build_service_info_json(&ctx->cfg, HICAR_DMSDP_SVC_SPEAKER_DECL,
                                                             json, sizeof(json));
                if (jn > 0) {
                    (void)dmsdp_ctrl_send_device_cmd(ctx, HICAR_DMSDP_CMD_SERVICE_INFO,
                                                     (const uint8_t *)json, (size_t)jn);
                }
            }
            if ((mask & 0x02u) && ctx->cfg.support_mic) {
                int jn = hicar_dmsdp_build_service_info_json(&ctx->cfg, HICAR_DMSDP_SVC_MIC,
                                                             json, sizeof(json));
                if (jn > 0) {
                    (void)dmsdp_ctrl_send_device_cmd(ctx, HICAR_DMSDP_CMD_SERVICE_INFO,
                                                     (const uint8_t *)json, (size_t)jn);
                }
            }
        } else if (cmd == HICAR_DMSDP_CMD_DISCONNECT) {
            int reason = (body_len >= 4u) ? (int)hicar_rd_be32(body) : 0;
            HICAR_LOGI(DMSDP_TAG, "Phone sent DMSDP disconnect reason=%d", reason);
            if (ctx->cfg.on_disconnect) {
                ctx->cfg.on_disconnect(ctx->cfg.user, reason);
            }
        } else {
            HICAR_LOGD(DMSDP_TAG, "Device mgmt cmd=%u (%zu B) ignored", (unsigned)cmd, body_len);
        }
        return;
    }

    if (module == HICAR_DMSDP_MOD_DISPLAY && type == -1) {
        uint32_t cmd = 0u;
        int n1 = dmsdp_ea_decode(data, data_len, &cmd);
        if (n1 > 0 && cmd == 101u) {
            uint32_t rtsp_port = 0u;
            int n2 = dmsdp_ea_decode(data + n1, data_len - (size_t)n1, &rtsp_port);
            if (n2 > 0 && rtsp_port > 0u && rtsp_port <= 65535u) {
                char pip[32];
                dmsdp_mutex_lock(&ctx->mu);
                ctx->stats.hisight_rtsp_port = (uint16_t)rtsp_port;
                snprintf(pip, sizeof(pip), "%s", ctx->phone_ip);
                dmsdp_mutex_unlock(&ctx->mu);

                HICAR_LOGI(DMSDP_TAG, "HiSight RTSP port announced: %s:%u",
                           pip, (unsigned)rtsp_port);
                if (ctx->cfg.on_hisight_port) {
                    ctx->cfg.on_hisight_port(ctx->cfg.user, pip, (uint16_t)rtsp_port);
                }
            }
        }
        return;
    }

    /* Module 1 & Module 4 confirmed events (503/504/505 & AudioFocus) */
    if ((module == HICAR_DMSDP_MOD_APP || module == HICAR_DMSDP_MOD_AUDIO_FOCUS) &&
        (type == 503 || type == 504 || type == 505)) {
        cJSON *j = cJSON_ParseWithLength((const char *)data, data_len);
        if (!j) return;
        if (type == 503) {
            const cJSON *nf = cJSON_GetObjectItemCaseSensitive(j, "navFocus");
            const cJSON *pkg = cJSON_GetObjectItemCaseSensitive(j, "navPackageName");
            bool active = (cJSON_IsString(nf) && nf->valuestring &&
                           strcmp(nf->valuestring, "HICAR") == 0);
            const char *pkg_str = (cJSON_IsString(pkg) && pkg->valuestring) ? pkg->valuestring : "";
            dmsdp_mutex_lock(&ctx->mu);
            ctx->stats.app_evts_503++;
            dmsdp_mutex_unlock(&ctx->mu);
            if (ctx->cfg.on_nav_focus) {
                ctx->cfg.on_nav_focus(ctx->cfg.user, active, pkg_str);
            }
        } else if (type == 504) {
            int cs = dmsdp_json_get_int_compat(j, "callState", 0);
            dmsdp_mutex_lock(&ctx->mu);
            ctx->stats.app_evts_504++;
            dmsdp_mutex_unlock(&ctx->mu);
            if (ctx->cfg.on_call_state) {
                ctx->cfg.on_call_state(ctx->cfg.user, cs);
            }
        } else if (type == 505) {
            int vs = dmsdp_json_get_int_compat(j, "voiceState", 0);
            dmsdp_mutex_lock(&ctx->mu);
            ctx->stats.app_evts_505++;
            dmsdp_mutex_unlock(&ctx->mu);
            if (ctx->cfg.on_voice_state) {
                ctx->cfg.on_voice_state(ctx->cfg.user, vs);
            }
        }
        cJSON_Delete(j);
        return;
    }

    if (module == HICAR_DMSDP_MOD_AUDIO_FOCUS) {
        hicar_dmsdp_audio_focus_evt_t evt;
        memset(&evt, 0, sizeof(evt));
        evt.content_type = -1;
        evt.usage = -1;

        bool valid = false;
        if (type >= 1 && type <= 5) {
            char num[32];
            size_t cp = data_len < 31u ? data_len : 31u;
            memcpy(num, data, cp);
            num[cp] = '\0';
            evt.focus_type = type;
            evt.usage = atoi(num);
            valid = true;
        } else if (type == 14 || type == 16) {
            cJSON *j = cJSON_ParseWithLength((const char *)data, data_len);
            if (j) {
                evt.focus_type   = dmsdp_json_get_int_compat(j, "focusType", 1);
                evt.usage        = dmsdp_json_get_int_compat(j, "usage", 1);
                evt.content_type = dmsdp_json_get_int_compat(j, "contentType", -1);
                evt.is_multi_bus = true;
                valid = true;
                cJSON_Delete(j);

                if (ctx->cfg.multi_audio_bus) {
                    dmsdp_mutex_lock(&ctx->mu);
                    ctx->audio_splitting = true;
                    if (evt.focus_type >= 1 && evt.focus_type <= 4 && evt.usage >= 0) {
                        int sb = dmsdp_usage_to_bus((uint32_t)evt.usage);
                        if (sb >= 0) {
                            ctx->audio_split_bus = sb;
                        }
                    }
                    dmsdp_mutex_unlock(&ctx->mu);
                }
            }
        } else if (type == 57) {
            evt.focus_type = 57;
            evt.usage = -1;
            valid = true;
        } else if (type == 15) {
            HICAR_LOGD(DMSDP_TAG, "Phone multiPolicy received (%zu B)", data_len);
            if (ctx->cfg.multi_audio_bus && data_len > 0u) {
                cJSON *j = cJSON_ParseWithLength((const char *)data, data_len);
                if (j) {
                    const cJSON *mp = cJSON_GetObjectItemCaseSensitive(j, "multiPolicy");
                    if (cJSON_IsString(mp) && mp->valuestring && mp->valuestring[0] != '\0') {
                        dmsdp_mutex_lock(&ctx->mu);
                        ctx->audio_splitting = true;
                        dmsdp_mutex_unlock(&ctx->mu);
                    }
                    cJSON_Delete(j);
                }
            }
        }

        if (valid) {
            static uint32_t s_af_logs = 0u;
            if (s_af_logs < 48u) {
                s_af_logs++;
                HICAR_LOGI(DMSDP_TAG, "audioFocus #%u mod=%u type=%d focusType=%d usage=%d content=%d multi=%d",
                           (unsigned)s_af_logs, (unsigned)module, (int)type,
                           evt.focus_type, evt.usage, evt.content_type, evt.is_multi_bus ? 1 : 0);
            }
            dmsdp_mutex_lock(&ctx->mu);
            ctx->stats.audio_focus_evts++;
            dmsdp_mutex_unlock(&ctx->mu);
            if (ctx->cfg.on_audio_focus) {
                ctx->cfg.on_audio_focus(ctx->cfg.user, &evt);
            }
        }
        return;
    }

    /* Module 1 type 523: Huawei HiCar virtualModem capability query/control (Issue #2 r5).
     * Reply errorCode=100003 + showCallUI=0 by default so carrier calls route cleanly via
     * OEM car Bluetooth HFP. Opt-in escape hatch: /tmp/hicar_enable_virtual_modem (100000). */
    if (module == HICAR_DMSDP_MOD_APP && type == 523 && data && data_len > 0u && data[0] == '{') {
        cJSON *j = cJSON_ParseWithLength((const char *)data, data_len);
        if (j) {
            const cJSON *svc = cJSON_GetObjectItemCaseSensitive(j, "service");
            const cJSON *sub = cJSON_GetObjectItemCaseSensitive(j, "subService");
            int cmd = dmsdp_json_get_int_compat(j, "command", -1);
            if (cJSON_IsString(svc) && svc->valuestring &&
                strcmp(svc->valuestring, "virtualModem") == 0) {
                if (cJSON_IsString(sub) && sub->valuestring &&
                    strcmp(sub->valuestring, "capability") == 0 && cmd == 0) {
                    bool vm_enabled = dmsdp_flag_exists("/tmp/hicar_enable_virtual_modem");
                    const char *resp = vm_enabled
                        ? "{\"service\":\"virtualModem\",\"subService\":\"capability\",\"command\":1,\"errorCode\":100000}"
                        : "{\"service\":\"virtualModem\",\"subService\":\"capability\",\"command\":1,\"errorCode\":100003,\"data\":{\"showCallUI\":0}}";
                    int rc = dmsdp_ctrl_send_record(ctx, HICAR_DMSDP_MOD_APP, 523,
                                                    (const uint8_t *)resp, strlen(resp));
                    HICAR_LOGI(DMSDP_TAG, "Replied virtualModem capability (523) -> %s (rc=%d)",
                               vm_enabled ? "supported(100000)" : "bt_hfp(100003,showCallUI=0)", rc);
                    cJSON_Delete(j);
                    return;
                }
                static uint32_t s_vm_logs = 0u;
                if (s_vm_logs < 32u) {
                    char sample[224];
                    size_t cp = (data_len < sizeof(sample) - 1u) ? data_len : (sizeof(sample) - 1u);
                    for (size_t i = 0u; i < cp; i++) {
                        unsigned char c = data[i];
                        sample[i] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : '.';
                    }
                    sample[cp] = '\0';
                    s_vm_logs++;
                    HICAR_LOGI(DMSDP_TAG, "virtualModem (523) #%u (%zu B): %s",
                               (unsigned)s_vm_logs, data_len, sample);
                }
                cJSON_Delete(j);
                return;
            }
            cJSON_Delete(j);
        }
    }

    /* Module 1 type 500 (VehicleControlCapability) & type 508 (VehicleControl command).
     * Default behavior: capture full sanitized JSON (up to 960 B, 32 records) for wire-spec
     * verification without sending unverified replies. Opt-in runtime flags:
     *   - /tmp/hicar_veh_ctrl_probe_reply : reply minimal capability JSON on type=500
     *     after checking local 127.0.0.1:6001/caps (never claims window/door/lock/boot).
     *   - /tmp/hicar_enable_veh_ctrl      : forward allowlisted type=508 climate/seat/wheel
     *     commands to 127.0.0.1:6001/ac?k=&v=; hard-blocks window/sunroof/door/lock/trunk. */
    if (module == HICAR_DMSDP_MOD_APP && (type == 500 || type == 508)) {
        dmsdp_handle_veh_ctrl(ctx, type, data, data_len);
        return;
    }

    /* Unverified module=1 types (e.g., 17/502/519): log compact sanitized JSON sample for future TBT/HUD mapping */
    static uint32_t s_unver_json_logs = 0u;
    if (data && data_len > 0u && data[0] == '{' && s_unver_json_logs < 12u) {
        char sample[224];
        size_t cp = (data_len < sizeof(sample) - 1u) ? data_len : (sizeof(sample) - 1u);
        for (size_t i = 0u; i < cp; i++) {
            unsigned char c = data[i];
            sample[i] = (c >= 0x20u && c <= 0x7Eu) ? (char)c : '.';
        }
        sample[cp] = '\0';
        s_unver_json_logs++;
        HICAR_LOGI(DMSDP_TAG, "Unverified '$' JSON #%u module=%u type=%d (%zu B): %s",
                   (unsigned)s_unver_json_logs, (unsigned)module, (int)type, data_len, sample);
    } else {
        HICAR_LOGD(DMSDP_TAG, "Ignoring unverified '$' record module=%u type=%d (%zu B)",
                   (unsigned)module, (int)type, data_len);
    }
}

/* P2: Parse ALL concatenated '$' records inside a single 0xAB decrypted frame (OpenHC Framing.kt:153-169) */
static void dmsdp_handle_record(hicar_dmsdp_t *ctx, const uint8_t *buf, size_t len) {
    size_t pos = 0u;
    while (pos < len) {
        uint32_t module = 0u;
        int32_t  type = 0;
        const uint8_t *data = NULL;
        size_t data_len = 0u;
        if (hicar_dmsdp_decode_record(buf + pos, len - pos, &module, &type, &data, &data_len) != HICAR_OK) {
            HICAR_LOGW(DMSDP_TAG, "Malformed '$' record at offset %zu/%zu", pos, len);
            break;
        }
        dmsdp_dispatch_one_record(ctx, module, type, data, data_len);
        pos += 11u + data_len;
    }
}

/* Evaluate TCP->UDP fallback policy before stopping an active speaker1 session (OpenHC SpeakerSession.kt:500-522) */
static void dmsdp_speaker_evaluate_end(hicar_dmsdp_t *ctx, bool peer_teardown, uint64_t now_ms) {
    if (!ctx) return;
    uint32_t no_connect_ms = ctx->cfg.spk_no_connect_ms
        ? ctx->cfg.spk_no_connect_ms : HICAR_DMSDP_SPK_NO_CONNECT_MS;

    bool log_no_ans = false;
    bool log_acc_nc = false;
    bool flipped_acc = false;
    int  anc_count = 0;
    uint64_t elapsed_ms = 0u;

    dmsdp_mutex_lock(&ctx->mu);
    bool tcp_asked = ctx->spk_running && ctx->spk_is_tcp && !ctx->spk_udp_fallback &&
                     ctx->cfg.prefer_tcp_audio && ctx->spk_port != 0u && !ctx->spk_data_connected;
    if (tcp_asked && peer_teardown && !ctx->spk_setup_acked) {
        /* P0-1b NO_ANSWER: phone tore down TCP SETUP without 200 OK & without connecting -> immediate UDP! */
        ctx->spk_udp_fallback = true;
        ctx->stats.speaker_udp_fallback = true;
        elapsed_ms = (ctx->spk_setup_sent_ms > 0u && now_ms >= ctx->spk_setup_sent_ms)
            ? (now_ms - ctx->spk_setup_sent_ms) : 0u;
        log_no_ans = true;
    } else if (tcp_asked && ctx->spk_setup_acked && ctx->spk_setup_acked_ms > 0u &&
               now_ms >= ctx->spk_setup_acked_ms &&
               (now_ms - ctx->spk_setup_acked_ms) >= (uint64_t)no_connect_ms) {
        /* P0-1b ACCEPTED_NO_CONNECT: phone sent 200 OK but never connected data socket for >= 5000ms */
        ctx->spk_answered_no_connect++;
        ctx->spk_tcp_timeouts = ctx->spk_answered_no_connect;
        anc_count = ctx->spk_answered_no_connect;
        elapsed_ms = now_ms - ctx->spk_setup_acked_ms;
        log_acc_nc = true;
        if (ctx->spk_answered_no_connect >= 2) {
            ctx->spk_udp_fallback = true;
            ctx->stats.speaker_udp_fallback = true;
            flipped_acc = true;
        }
    }
    ctx->spk_setup_cseq = 0u;
    ctx->spk_setup_answered = false;
    ctx->spk_setup_acked = false;
    ctx->spk_setup_sent_ms = 0u;
    ctx->spk_setup_acked_ms = 0u;
    ctx->spk_data_connected = false;
    ctx->spk_session_id[0] = '\0';
    dmsdp_mutex_unlock(&ctx->mu);

    if (log_no_ans) {
        HICAR_LOGW(DMSDP_TAG,
                   "speaker1 TCP SETUP received NO_ANSWER before TEARDOWN/CLOSE (%llu ms) -> immediate UDP fallback!",
                   (unsigned long long)elapsed_ms);
    } else if (log_acc_nc) {
        HICAR_LOGW(DMSDP_TAG,
                   "speaker1 TCP SETUP 200 OK but no data connect for %llu ms (count=%d/2%s)",
                   (unsigned long long)elapsed_ms, anc_count,
                   flipped_acc ? " -> switching to UDP fallback!" : "");
    }
}

static void dmsdp_send_speaker_setup(hicar_dmsdp_t *ctx, const char *sid, uint16_t spk_port,
                                     bool use_tcp, bool is_aac, uint64_t now_ms) {
    uint32_t out_cseq = dmsdp_next_cseq(ctx);
    dmsdp_mutex_lock(&ctx->mu);
    ctx->spk_setup_cseq     = out_cseq;
    ctx->spk_setup_answered = false;
    ctx->spk_setup_acked    = false;
    ctx->spk_setup_sent_ms  = now_ms;
    ctx->spk_setup_acked_ms = 0u;
    dmsdp_mutex_unlock(&ctx->mu);

    /* CRITICAL PITFALL 13 & 15:
     * - Omit TCP line completely when UDP (NEVER write TCP: 0).
     * - SETUP Codec is compressedFlag: 0=PCM, 1=AAC, strictly aligned to 2102 declaration!
     * - Transport MUST be client_port=P--1 (RTCP port = -1)! */
    char setup[512];
    snprintf(setup, sizeof(setup),
             "SETUP * DMSDP/1.0\r\n"
             "ServiceID: speaker1\r\n"
             "ServiceType: 3\r\n"
             "DataSessionID: %s\r\n"
             "CSeq: %u\r\n"
             "Simple: 1\r\n"
             "CryptoVer: 1\r\n"
             "CryptoAbility: 222\r\n"
             "CryptoAlg: aes128-ctr\r\n"
             "Fillp: 0\r\n"
             "%s"
             "Codec: %d\r\n"
             "Transport: RTP/AVP/UDP;unicast;client_port=%u--1\r\n"
             "\r\n",
             sid, (unsigned)out_cseq,
             use_tcp ? "TCP: 1\r\n" : "",
             is_aac ? 1 : 0,
             (unsigned)spk_port);
    (void)dmsdp_ctrl_send_text(ctx, setup, false);
    HICAR_LOGI(DMSDP_TAG, "speaker1 SETUP sent (sid=%s, CSeq=%u, port=%u, %s, Codec=%d[%s])",
               sid, (unsigned)out_cseq, (unsigned)spk_port, use_tcp ? "TCP" : "UDP",
               is_aac ? 1 : 0, is_aac ? "AAC" : "PCM");
}

static void dmsdp_handle_text(hicar_dmsdp_t *ctx, const uint8_t *buf, size_t len, uint64_t now_ms) {
    dmsdp_text_msg_t msg;
    if (!dmsdp_parse_text_msg(buf, len, &msg)) return;

    const char *cseq_str = dmsdp_msg_get_hdr(&msg, "CSeq");

    if (msg.is_response) {
        /* P0-1b: Match 200 OK / error responses against outgoing speaker1 SETUP CSeq */
        uint32_t resp_cseq = cseq_str ? (uint32_t)strtoul(cseq_str, NULL, 10) : 0u;
        bool matched_spk = false;
        uint64_t rtt_ms = 0u;
        dmsdp_mutex_lock(&ctx->mu);
        if (resp_cseq != 0u && resp_cseq == ctx->spk_setup_cseq) {
            matched_spk = true;
            ctx->spk_setup_answered = true;
            rtt_ms = (ctx->spk_setup_sent_ms > 0u && now_ms >= ctx->spk_setup_sent_ms)
                ? (now_ms - ctx->spk_setup_sent_ms) : 0u;
            if (msg.status_code == 200) {
                ctx->spk_setup_acked    = true;
                ctx->spk_setup_acked_ms = now_ms;
                ctx->stats.spk_setup_200_rx++;
            }
        }
        dmsdp_mutex_unlock(&ctx->mu);

        if (matched_spk) {
            HICAR_LOGI(DMSDP_TAG, "speaker1 SETUP response %d (CSeq=%u, %llu ms)",
                       msg.status_code, (unsigned)resp_cseq, (unsigned long long)rtt_ms);
        } else {
            HICAR_LOGD(DMSDP_TAG, "DMSDP response %d (CSeq=%s)",
                       msg.status_code, cseq_str ? cseq_str : "?");
        }
        return;
    }

    const char *cseq = cseq_str ? cseq_str : "1";

    /* 1. TCP Keepalive: phone sends GET_PARAMETER -> DO NOT reply 200 OK (Section 4.3 item 4) */
    if (dmsdp_strcasecmp(msg.method, "GET_PARAMETER") == 0) {
        return;
    }

    /* 2. SET_PARAMETER handling */
    if (dmsdp_strcasecmp(msg.method, "SET_PARAMETER") == 0) {
        /* 2a. Encryption negotiation (plaintext phase) */
        const char *crypto_sw = dmsdp_msg_get_hdr(&msg, "CryptoSwitch");
        if (!ctx->encrypted && crypto_sw) {
            const char *udp_ka = dmsdp_msg_get_hdr(&msg, "UdpKA");
            const char *udp_port = dmsdp_msg_get_hdr(&msg, "UdpKAport");
            if (ctx->cfg.enable_udp_ka && udp_ka && atoi(udp_ka) == 1 && udp_port) {
                int p = atoi(udp_port);
                if (p > 0 && p <= 65535) {
                    dmsdp_sock_t ufd = dmsdp_udp_bind(ctx->cfg.bind_ip, 0u, NULL);
                    dmsdp_mutex_lock(&ctx->mu);
                    if (ctx->udp_ka_fd != DMSDP_INVALID_SOCK) {
                        DMSDP_CLOSESOCK(ctx->udp_ka_fd);
                    }
                    ctx->udp_ka_fd = ufd;
                    ctx->udp_ka_active = (ufd != DMSDP_INVALID_SOCK);
                    ctx->udp_ka_extended = false;
                    ctx->udp_ka_round = 0u;
                    ctx->udp_ka_port = ctx->udp_ka_active ? (uint16_t)p : 0u;
                    ctx->stats.udp_ka_port = ctx->udp_ka_port;
                    dmsdp_mutex_unlock(&ctx->mu);
                    HICAR_LOGI(DMSDP_TAG, "Negotiated UDP KeepAlive (phone_port=%d, active=%d)",
                               p, ctx->udp_ka_active ? 1 : 0);
                }
            }

            /* CRITICAL PITFALL 11: MUST send 200 OK in PLAINTEXT (0x00) FIRST,
             * and ONLY THEN flip ctx->encrypted = true (0xAB)! */
            char resp[512];
            snprintf(resp, sizeof(resp),
                     "DMSDP/1.0 200 OK\r\n"
                     "CSeq: %s\r\n"
                     "CryptoVer: 1\r\n"
                     "CryptoSwitch: 222\r\n"
                     "CryptoAlg: aes128-ctr\r\n"
                     "Platform: 0\r\n"
                     "\r\n",
                     cseq);
            if (dmsdp_ctrl_send_text(ctx, resp, true) == HICAR_OK) {
                char pip[32];
                dmsdp_mutex_lock(&ctx->tx_mu);
                dmsdp_mutex_lock(&ctx->mu);
                ctx->encrypted = true;
                ctx->stats.encrypted = true;
                snprintf(pip, sizeof(pip), "%s", ctx->phone_ip);
                dmsdp_mutex_unlock(&ctx->mu);
                dmsdp_mutex_unlock(&ctx->tx_mu);

                HICAR_LOGI(DMSDP_TAG, "Switched DMSDP control channel to 0xAB AES-128-CTR (%s KA)",
                           ctx->udp_ka_active ? "UDP" : "TCP");
                if (ctx->cfg.on_state) {
                    ctx->cfg.on_state(ctx->cfg.user, true, pip);
                }
            }
            return;
        }

        /* 2b. Time sync (TimeUsHigh / TimeUsLow) */
        const char *ts_hi = dmsdp_msg_get_hdr(&msg, "TimeUsHigh");
        const char *ts_lo = dmsdp_msg_get_hdr(&msg, "TimeUsLow");
        if (ts_hi && ts_lo) {
            uint64_t hi = (uint64_t)strtoull(ts_hi, NULL, 10);
            uint64_t lo = (uint64_t)strtoull(ts_lo, NULL, 10);
            dmsdp_mutex_lock(&ctx->mu);
            ctx->sync_phone_us = (hi << 32) | (lo & 0xFFFFFFFFULL);
            ctx->sync_local_ms = now_ms;
            ctx->has_time_sync = true;
            dmsdp_mutex_unlock(&ctx->mu);

            char resp[128];
            snprintf(resp, sizeof(resp), "DMSDP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
            return;
        }

        /* 2c. Audio Service triggers (speaker1 / mic1) */
        const char *svc_id   = dmsdp_msg_get_hdr(&msg, "ServiceID");
        const char *sess_id  = dmsdp_msg_get_hdr(&msg, "DataSessionID");
        const char *para     = dmsdp_msg_get_hdr(&msg, "ParaAudio");
        const char *au_param = dmsdp_msg_get_hdr(&msg, "AudioParameter");
        char trig[64];
        trig[0] = '\0';
        if (!dmsdp_body_get_param(msg.body, "msdp_trigger_method", trig, sizeof(trig))) {
            const char *hdr_trig = dmsdp_msg_get_hdr(&msg, "msdp_trigger_method");
            if (hdr_trig) snprintf(trig, sizeof(trig), "%s", hdr_trig);
        }

        if (svc_id && dmsdp_strcasecmp(svc_id, "speaker1") == 0) {
            const char *sid = sess_id ? sess_id : (ctx->spk_session_id[0] ? ctx->spk_session_id : "0");
            bool is_teardown = (dmsdp_strcasecmp(trig, "TEARDOWN") == 0 ||
                                dmsdp_strcasecmp(trig, "CLOSE") == 0);
            char resp[256];
            /* CRITICAL PITFALL 13: speaker1 control text MUST use ServiceType: 3! */
            snprintf(resp, sizeof(resp),
                     "DMSDP/1.0 200 OK\r\n"
                     "ServiceID: speaker1\r\n"
                     "ServiceType: 3\r\n"
                     "DataSessionID: %s\r\n"
                     "CSeq: %s\r\n"
                     "\r\n",
                     sid, cseq);
            /* For OPTIONS / AudioParameter, send 200 OK before follow-up SETUP;
             * for TEARDOWN / CLOSE, evaluate & stop speaker BEFORE 200 OK so phone
             * cannot race a fresh OPTIONS against half-closed port/fallback state! */
            if (!is_teardown) {
                (void)dmsdp_ctrl_send_text(ctx, resp, false);
            }

            if (dmsdp_strcasecmp(trig, "OPTIONS") == 0) {
                int sr = 48000, fmt = 16, ch = 2, pcodec = -1;
                dmsdp_parse_para_audio(para, &sr, &fmt, &ch, &pcodec);
                (void)fmt;
                (void)pcodec;
                /* P1-2: SETUP Codec MUST strictly align with our 2102 capability declaration!
                 * speaker_pcm_mode == false -> 2102 codecs:[] -> SETUP Codec: 1 (AAC)
                 * speaker_pcm_mode == true  -> 2102 codecs:[1] -> SETUP Codec: 0 (PCM) */
                bool is_aac = !ctx->cfg.speaker_pcm_mode;
                if (sr < 8000 || sr > 192000) sr = 48000;
                if (ch < 1 || ch > 2) ch = 2;
                if (ctx->cfg.audio) {
                    hicar_audio_set_pcm_format(ctx->cfg.audio, HICAR_AUDIO_BUS_MUSIC, sr, ch, false);
                }

                bool same_active = false;
                uint16_t cur_port = 0u;
                bool cur_tcp = false;
                bool had_other = false;
                dmsdp_mutex_lock(&ctx->mu);
                ctx->spk_sample_rate = sr;
                ctx->spk_channels    = ch;
                if (ctx->spk_running && ctx->spk_session_id[0] != '\0' &&
                    strcmp(ctx->spk_session_id, sid) == 0 && ctx->spk_port != 0u) {
                    same_active = true;
                    cur_port    = ctx->spk_port;
                    cur_tcp     = ctx->spk_is_tcp;
                } else if (ctx->spk_running) {
                    had_other = true;
                }
                dmsdp_mutex_unlock(&ctx->mu);

                if (same_active) {
                    dmsdp_send_speaker_setup(ctx, sid, cur_port, cur_tcp, is_aac, now_ms);
                    return;
                }
                if (had_other) {
                    dmsdp_speaker_evaluate_end(ctx, false, now_ms);
                    dmsdp_stop_speaker(ctx);
                }

                /* P0-1a Dual-generation transport selection:
                 * - Known HiCar < 15 (HarmonyOS 3.0/4.x): immediately use UDP (7204), omit TCP: 1.
                 * - HiCar >= 15 (HarmonyOS 5/6): default TCP (7202) with TCP: 1.
                 * - Unknown (0): try TCP on round 1; P0-1b NO_ANSWER instantly switches to UDP! */
                char spk_bind_ip[32];
                dmsdp_mutex_lock(&ctx->mu);
                snprintf(spk_bind_ip, sizeof(spk_bind_ip), "%s", ctx->cfg.bind_ip);
                bool known_legacy = (ctx->phone_hicar_major > 0 &&
                                     ctx->phone_hicar_major < HICAR_DMSDP_TCP_MIN_HICAR_MAJOR);
                if (known_legacy && !ctx->spk_udp_fallback) {
                    ctx->spk_udp_fallback = true;
                    ctx->stats.speaker_udp_fallback = true;
                    HICAR_LOGI(DMSDP_TAG, "Phone HiCar major=%d (< %d) -> direct UDP speaker1",
                               ctx->phone_hicar_major, HICAR_DMSDP_TCP_MIN_HICAR_MAJOR);
                }
                bool use_tcp = ctx->cfg.prefer_tcp_audio && !ctx->spk_udp_fallback && !known_legacy;
                dmsdp_mutex_unlock(&ctx->mu);

                /* Wired ncm0 PF allows TCP 7200:7202 + 25010 and UDP 7203:7205.
                 * When OEM EXLAP holds bind_ip:25010, reserve TCP 7202 exclusively for mic1
                 * and run speaker1 on UDP (7204) so music + call/voice mic never exhaust PF ports. */
                if (use_tcp && !dmsdp_is_wireless_bind_ip(spk_bind_ip) &&
                    !dmsdp_flag_exists("/tmp/hicar_wired_spk_tcp_always") &&
                    !dmsdp_tcp_port_available(spk_bind_ip, HICAR_PF_PORT_EXLAP_TCP)) {
                    use_tcp = false;
                    HICAR_LOGI(DMSDP_TAG,
                               "Wired ncm0: %s:%u unavailable (OEM EXLAP) -> speaker1 UDP (reserving TCP %u for mic1)",
                               spk_bind_ip, (unsigned)HICAR_PF_PORT_EXLAP_TCP,
                               (unsigned)HICAR_PF_PORT_MIC_TCP);
                }

                uint16_t spk_port = 0u;
                if (dmsdp_start_speaker(ctx, use_tcp, &spk_port) == HICAR_OK) {
                    dmsdp_mutex_lock(&ctx->mu);
                    snprintf(ctx->spk_session_id, sizeof(ctx->spk_session_id), "%s", sid);
                    ctx->spk_data_connected = false;
                    dmsdp_mutex_unlock(&ctx->mu);
                    dmsdp_send_speaker_setup(ctx, sid, spk_port, use_tcp, is_aac, now_ms);
                }
            } else if (is_teardown) {
                /* P0-1b & P1-2: Handle both TEARDOWN and CLOSE, verifying DataSessionID match! */
                bool matches_cur = false;
                char cur_sid[64];
                dmsdp_mutex_lock(&ctx->mu);
                snprintf(cur_sid, sizeof(cur_sid), "%s", ctx->spk_session_id);
                matches_cur = ctx->spk_running &&
                              (cur_sid[0] == '\0' || strcmp(cur_sid, sid) == 0);
                dmsdp_mutex_unlock(&ctx->mu);

                if (matches_cur) {
                    dmsdp_speaker_evaluate_end(ctx, true, now_ms);
                    dmsdp_stop_speaker(ctx);
                    HICAR_LOGI(DMSDP_TAG, "speaker1 %s (sid=%s)", trig, sid);
                } else {
                    HICAR_LOGD(DMSDP_TAG, "speaker1 %s for stale sid=%s (active=%s) ignored",
                               trig, sid, cur_sid);
                }
                (void)dmsdp_ctrl_send_text(ctx, resp, false);
            } else if (trig[0] == '\0' && au_param != NULL) {
                /* P1-2: SET_PARAMETER without msdp_trigger_method carrying AudioParameter */
                int sr = 0, fmt = 0, ch = 0, pcodec = -1;
                dmsdp_parse_para_audio(au_param, &sr, &fmt, &ch, &pcodec);
                (void)fmt; (void)pcodec;
                if (sr >= 8000 && sr <= 192000 && ch >= 1 && ch <= 2) {
                    dmsdp_mutex_lock(&ctx->mu);
                    ctx->spk_sample_rate = sr;
                    ctx->spk_channels = ch;
                    dmsdp_mutex_unlock(&ctx->mu);
                    if (ctx->cfg.audio) {
                        hicar_audio_set_pcm_format(ctx->cfg.audio, HICAR_AUDIO_BUS_MUSIC, sr, ch, false);
                    }
                }
                HICAR_LOGI(DMSDP_TAG, "speaker1 AudioParameter '%s' acknowledged (200 OK)", au_param);
            }
            return;
        }

        if (svc_id && dmsdp_strcasecmp(svc_id, "mic1") == 0) {
            const char *sid = sess_id ? sess_id : (ctx->mic_session_id[0] ? ctx->mic_session_id : "2");
            bool is_teardown = (dmsdp_strcasecmp(trig, "TEARDOWN") == 0 ||
                                dmsdp_strcasecmp(trig, "CLOSE") == 0);
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "DMSDP/1.0 200 OK\r\n"
                     "ServiceID: mic1\r\n"
                     "ServiceType: 2\r\n"
                     "DataSessionID: %s\r\n"
                     "CSeq: %s\r\n"
                     "\r\n",
                     sid, cseq);
            if (!is_teardown) {
                (void)dmsdp_ctrl_send_text(ctx, resp, false);
            }

            if (dmsdp_strcasecmp(trig, "OPTIONS") == 0) {
                int sr = 16000, bits = 16, ch = 1, pcodec = -1;
                dmsdp_parse_para_audio(para, &sr, &bits, &ch, &pcodec);
                /* CRITICAL PITFALL 15: ParaAudio 1=PCM, 0=AAC -> OPTIONS Codec 0=PCM, 1=AAC! */
                hicar_mic_format_t mfmt = hicar_dmsdp_mic_codec_from_para(pcodec, sr, ch, bits);
                int opt_codec = hicar_dmsdp_options_codec_flag(mfmt);

                dmsdp_mutex_lock(&ctx->mu);
                ctx->mic_fmt = mfmt;
                snprintf(ctx->mic_session_id, sizeof(ctx->mic_session_id), "%s", sid);
                dmsdp_mutex_unlock(&ctx->mu);

                uint32_t out_cseq = dmsdp_next_cseq(ctx);
                char opt[512];
                snprintf(opt, sizeof(opt),
                         "OPTIONS * DMSDP/1.0\r\n"
                         "ServiceID: mic1\r\n"
                         "ServiceType: 2\r\n"
                         "DataSessionID: %s\r\n"
                         "CSeq: %u\r\n"
                         "CryptoVer: 1\r\n"
                         "CryptoAbility: 222\r\n"
                         "CryptoAlg: aes128-ctr\r\n"
                         "Fillp: 0\r\n"
                         "TCP: 1\r\n"
                         "Codec: %d\r\n"
                         "Simple: 1\r\n"
                         "\r\n",
                         sid, (unsigned)out_cseq, opt_codec);
                (void)dmsdp_ctrl_send_text(ctx, opt, false);
                HICAR_LOGI(DMSDP_TAG, "mic1 OPTIONS sent (ParaCodec=%d -> OPTIONS Codec=%d[%s])",
                           pcodec, opt_codec, (mfmt == HICAR_MIC_FMT_PCM) ? "PCM" : "AAC");
            } else if (is_teardown) {
                bool matches_cur = false;
                dmsdp_mutex_lock(&ctx->mu);
                matches_cur = ctx->mic_running &&
                              (ctx->mic_session_id[0] == '\0' || strcmp(ctx->mic_session_id, sid) == 0);
                if (matches_cur) ctx->mic_session_id[0] = '\0';
                dmsdp_mutex_unlock(&ctx->mu);
                if (matches_cur) {
                    dmsdp_stop_mic(ctx);
                    HICAR_LOGI(DMSDP_TAG, "mic1 %s (sid=%s)", trig, sid);
                }
                (void)dmsdp_ctrl_send_text(ctx, resp, false);
            }
            return;
        }

        /* Unknown SET_PARAMETER with valid CSeq -> safe 200 OK */
        if (cseq_str) {
            char resp[128];
            snprintf(resp, sizeof(resp), "DMSDP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
        }
        return;
    }

    /* 3. SETUP from phone (mic1) */
    if (dmsdp_strcasecmp(msg.method, "SETUP") == 0) {
        const char *svc_id  = dmsdp_msg_get_hdr(&msg, "ServiceID");
        const char *sess_id = dmsdp_msg_get_hdr(&msg, "DataSessionID");
        const char *tr      = dmsdp_msg_get_hdr(&msg, "Transport");
        if (svc_id && dmsdp_strcasecmp(svc_id, "mic1") == 0) {
            const char *sid = sess_id ? sess_id : ctx->mic_session_id;
            char client_port[64];
            snprintf(client_port, sizeof(client_port), "0--1");
            if (tr) {
                const char *cp = strstr(tr, "client_port=");
                if (cp) {
                    cp += 12;
                    size_t i = 0u;
                    while (cp[i] && cp[i] != ';' && cp[i] != '\r' && cp[i] != '\n' &&
                           i + 1u < sizeof(client_port)) {
                        client_port[i] = cp[i];
                        i++;
                    }
                    client_port[i] = '\0';
                }
            }
            uint16_t mic_port = 0u;
            if (dmsdp_start_mic(ctx, &mic_port) == HICAR_OK) {
                char resp[384];
                snprintf(resp, sizeof(resp),
                         "DMSDP/1.0 200 OK\r\n"
                         "ServiceID: mic1\r\n"
                         "ServiceType: 2\r\n"
                         "DataSessionID: %s\r\n"
                         "CSeq: %s\r\n"
                         "Transport: RTP/AVP/UDP;unicast;client_port=%s;server_port=%u--1\r\n"
                         "\r\n",
                         sid[0] ? sid : "2", cseq, client_port, (unsigned)mic_port);
                (void)dmsdp_ctrl_send_text(ctx, resp, false);
                HICAR_LOGI(DMSDP_TAG, "mic1 SETUP 200 OK sent (server_port=%u--1)",
                           (unsigned)mic_port);
            }
            return;
        }
        if (cseq_str) {
            char resp[128];
            snprintf(resp, sizeof(resp), "DMSDP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
        }
        return;
    }

    /* 4. Direct TEARDOWN / CLOSE from phone */
    if (dmsdp_strcasecmp(msg.method, "TEARDOWN") == 0 ||
        dmsdp_strcasecmp(msg.method, "CLOSE") == 0) {
        const char *svc_id  = dmsdp_msg_get_hdr(&msg, "ServiceID");
        const char *sess_id = dmsdp_msg_get_hdr(&msg, "DataSessionID");
        if (svc_id && dmsdp_strcasecmp(svc_id, "mic1") == 0) {
            const char *sid = sess_id ? sess_id : "2";
            bool matches_cur = false;
            dmsdp_mutex_lock(&ctx->mu);
            matches_cur = ctx->mic_running &&
                          (ctx->mic_session_id[0] == '\0' || strcmp(ctx->mic_session_id, sid) == 0);
            if (matches_cur) ctx->mic_session_id[0] = '\0';
            dmsdp_mutex_unlock(&ctx->mu);
            if (matches_cur) dmsdp_stop_mic(ctx);
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "DMSDP/1.0 200 OK\r\nServiceID: mic1\r\nServiceType: 2\r\n"
                     "DataSessionID: %s\r\nCSeq: %s\r\n\r\n",
                     sid, cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
        } else if (svc_id && dmsdp_strcasecmp(svc_id, "speaker1") == 0) {
            const char *sid = sess_id ? sess_id : "1";
            bool matches_cur = false;
            dmsdp_mutex_lock(&ctx->mu);
            matches_cur = ctx->spk_running &&
                          (ctx->spk_session_id[0] == '\0' || strcmp(ctx->spk_session_id, sid) == 0);
            dmsdp_mutex_unlock(&ctx->mu);
            if (matches_cur) {
                dmsdp_speaker_evaluate_end(ctx, true, now_ms);
                dmsdp_stop_speaker(ctx);
            }
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "DMSDP/1.0 200 OK\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
                     "DataSessionID: %s\r\nCSeq: %s\r\n\r\n",
                     sid, cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
        } else if (cseq_str) {
            char resp[128];
            snprintf(resp, sizeof(resp), "DMSDP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq);
            (void)dmsdp_ctrl_send_text(ctx, resp, false);
        }
        return;
    }

    /* Any other valid text request with explicit CSeq -> safe 200 OK */
    if (cseq_str) {
        char resp[128];
        snprintf(resp, sizeof(resp), "DMSDP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", cseq);
        (void)dmsdp_ctrl_send_text(ctx, resp, false);
    }
}

static void dmsdp_send_udp_ka_once(hicar_dmsdp_t *ctx) {
    if (!ctx->udp_ka_active || ctx->udp_ka_port == 0u || !ctx->phone_ip[0]) return;
    if (ctx->udp_ka_fd == DMSDP_INVALID_SOCK) {
        ctx->udp_ka_fd = dmsdp_udp_bind(ctx->cfg.bind_ip, 0u, NULL);
        if (ctx->udp_ka_fd == DMSDP_INVALID_SOCK) return;
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(ctx->udp_ka_port);
    if (inet_pton(AF_INET, ctx->phone_ip, &dst.sin_addr) != 1) return;

    uint8_t key[16];
    bool ext;
    dmsdp_mutex_lock(&ctx->mu);
    memcpy(key, ctx->cfg.session_key, 16u);
    ext = ctx->udp_ka_extended;
    dmsdp_mutex_unlock(&ctx->mu);

    /* Send 2 packets on round 0 (immediately opens QNX PF state table) & even rounds */
    int burst = ((ctx->udp_ka_round % 2u) == 0u) ? 2 : 1;
    ctx->udp_ka_round++;
    for (int i = 0; i < burst; i++) {
        uint8_t pkt[35];
        int n = hicar_dmsdp_udp_ka_encode(key, NULL, ext, pkt);
        if (n == 35) {
            (void)sendto(ctx->udp_ka_fd, (const char *)pkt, n, 0,
                         (struct sockaddr *)&dst, (dmsdp_socklen_t)sizeof(dst));
            dmsdp_mutex_lock(&ctx->mu);
            ctx->stats.udp_ka_sent++;
            dmsdp_mutex_unlock(&ctx->mu);
        }
    }
}

/* ============================================================================
 * 8. Main DMSDP Session Thread (Business 20 Handshake -> Control Channel Loop)
 * ============================================================================ */

static int dmsdp_handle_biz20_handshake(hicar_dmsdp_t *ctx, dmsdp_sock_t biz_fd) {
    uint8_t rx[256];
    size_t rx_len = 0u;
    uint64_t deadline = hicar_monotonic_ms() + 8000ULL;

    while (!ctx->stop_req && hicar_monotonic_ms() < deadline) {
        int rc = dmsdp_sock_wait_readable(biz_fd, 50);
        if (rc == 0) continue;
        if (rc < 0) return HICAR_ERR_IO;

        int n = (int)recv(biz_fd, (char *)(rx + rx_len), (int)(sizeof(rx) - rx_len), 0);
        if (n <= 0) return HICAR_ERR_IO;
        rx_len += (size_t)n;

        uint32_t module = 0u;
        const uint8_t *pl = NULL;
        size_t plen = 0u, consumed = 0u;
        int drc = hicar_dmsdp_decode_biz20_frame(rx, rx_len, &module, &pl, &plen, &consumed);
        if (drc == HICAR_ERR_AGAIN) {
            if (rx_len >= sizeof(rx)) return HICAR_ERR_OVERFLOW;
            continue;
        }
        if (drc != HICAR_OK) {
            HICAR_LOGW(DMSDP_TAG, "Biz20 0x7F short frame decode error: %s", hicar_err_str(drc));
            return drc;
        }

        /* Open DMSDP control listening socket BEFORE replying with ctrlPort.
         * Wired ncm0: prefer 7201 (reusing released Biz 19), then bind_ip:25010, else 0.
         * Wireless bcm0: prefer 7202/7203/7205 inside bcm0 PF 7200:7205 (never hit EXLAP 25010). */
        if (ctx->ctrl_listen_fd == DMSDP_INVALID_SOCK) {
            uint16_t cport = 0u;
            char bind_ip[32];
            uint16_t ctrl_prefs[4];
            size_t ctrl_n = 0u;
            dmsdp_mutex_lock(&ctx->mu);
            snprintf(bind_ip, sizeof(bind_ip), "%s", ctx->cfg.bind_ip);
            bool wireless_ip = dmsdp_is_wireless_bind_ip(bind_ip);
            if (wireless_ip) {
                static const uint16_t k_wl_ctrl[] = {
                    HICAR_PF_PORT_WIFI_CTRL_TCP,  /* 7202 */
                    HICAR_PF_PORT_WIFI_MIC_TCP,   /* 7203 */
                    HICAR_PF_PORT_WIFI_AUX_TCP    /* 7205 */
                };
                for (size_t i = 0u; i < HICAR_ARRAY_LEN(k_wl_ctrl); i++) {
                    if (!dmsdp_tcp_port_in_use_locked(ctx, k_wl_ctrl[i])) {
                        ctrl_prefs[ctrl_n++] = k_wl_ctrl[i];
                    }
                }
            } else {
                ctrl_prefs[ctrl_n++] = HICAR_PF_PORT_CTRL_TCP;  /* 7201 */
                ctrl_prefs[ctrl_n++] = HICAR_PF_PORT_EXLAP_TCP; /* 25010 (explicit bind_ip ONLY) */
            }
            dmsdp_mutex_unlock(&ctx->mu);
            ctx->ctrl_listen_fd = dmsdp_tcp_listen_prefer(bind_ip, ctrl_prefs, ctrl_n, &cport);
            if (ctx->ctrl_listen_fd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;
            dmsdp_mutex_lock(&ctx->mu);
            ctx->ctrl_port = cport;
            ctx->stats.ctrl_port = cport;
            dmsdp_mutex_unlock(&ctx->mu);
        }

        uint8_t reply21[21];
        if (hicar_dmsdp_build_biz20_port_reply(ctx->ctrl_port, reply21) != HICAR_OK) {
            return HICAR_ERR_PROTO;
        }
        int src = dmsdp_send_all(biz_fd, reply21, sizeof(reply21));
        if (src == HICAR_OK) {
            HICAR_LOGI(DMSDP_TAG, "Biz20 0x7F handshake OK (mod=%u, %zu B) -> ctrlPort=%u",
                       (unsigned)module, plen, (unsigned)ctx->ctrl_port);
        }
        return src;
    }
    return HICAR_ERR_TIMEOUT;
}

static void dmsdp_run_ctrl_session(hicar_dmsdp_t *ctx, dmsdp_sock_t cfd) {
    uint8_t *rx_buf    = (uint8_t *)malloc(DMSDP_RX_BUF_CAP);
    uint8_t *plain_buf = (uint8_t *)malloc(DMSDP_PLAIN_BUF_CAP);
    if (!rx_buf || !plain_buf) {
        free(rx_buf);
        free(plain_buf);
        return;
    }

    /* Pitfall 11: Reset per-control-connection state */
    dmsdp_mutex_lock(&ctx->tx_mu);
    dmsdp_mutex_lock(&ctx->mu);
    ctx->ctrl_fd = cfd;
    ctx->encrypted = false;
    ctx->local_info_sent = false;
    ctx->vc_log_count = 0u;
    ctx->self_cseq = 1u;
    if (ctx->udp_ka_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->udp_ka_fd);
        ctx->udp_ka_fd = DMSDP_INVALID_SOCK;
    }
    ctx->udp_ka_active = false;
    ctx->udp_ka_extended = false;
    ctx->udp_ka_port = 0u;
    ctx->udp_ka_round = 0u;
    ctx->stats.encrypted = false;
    ctx->stats.local_info_sent = false;
    ctx->stats.udp_ka_port = 0u;
    dmsdp_mutex_unlock(&ctx->mu);
    dmsdp_mutex_unlock(&ctx->tx_mu);
    dmsdp_ctrl_asm_reset_all(ctx, false);

    /* Car immediately initiates plaintext OPTIONS * DMSDP/1.0 (CSeq: 1) */
    char init_opt[256];
    snprintf(init_opt, sizeof(init_opt),
             "OPTIONS * DMSDP/1.0\r\n"
             "CryptoVer: 1\r\n"
             "CryptoAbility: 222\r\n"
             "CryptoAlg: aes128-ctr\r\n"
             "UdpKA: %d\r\n"
             "KaRetry: 160\r\n"
             "LowDelay: 1\r\n"
             "CSeq: 1\r\n"
             "\r\n",
             ctx->cfg.enable_udp_ka ? 1 : 0);
    if (dmsdp_ctrl_send_text(ctx, init_opt, true) != HICAR_OK) {
        goto done;
    }

    size_t rx_len = 0u;
    uint64_t last_rx_ms = hicar_monotonic_ms();
    uint64_t last_ka_ms = last_rx_ms;
    uint32_t ka_timeout = ctx->cfg.keepalive_timeout_ms
        ? ctx->cfg.keepalive_timeout_ms : HICAR_DMSDP_DEFAULT_KA_TIMEOUT_MS;

    while (!ctx->stop_req) {
        dmsdp_sock_t ufd = ctx->udp_ka_active ? ctx->udp_ka_fd : DMSDP_INVALID_SOCK;
        bool tcp_ready = false, udp_ready = false;
        int rc = dmsdp_sock_wait_two_readable(cfd, ufd, 50, &tcp_ready, &udp_ready);
        uint64_t now_ms = hicar_monotonic_ms();

        if (rc < 0) break;

        /* P0-2: Receive peer UDP KeepAlive datagrams & refresh last_rx_ms! */
        if (udp_ready && ufd != DMSDP_INVALID_SOCK) {
            uint8_t ubuf[128];
            struct sockaddr_in ufrom;
            dmsdp_socklen_t uflen = (dmsdp_socklen_t)sizeof(ufrom);
            int un = (int)recvfrom(ufd, (char *)ubuf, (int)sizeof(ubuf), 0,
                                   (struct sockaddr *)&ufrom, &uflen);
            if (un > 0) {
                uint8_t ukey[16];
                dmsdp_mutex_lock(&ctx->mu);
                memcpy(ukey, ctx->cfg.session_key, 16u);
                dmsdp_mutex_unlock(&ctx->mu);

                bool is_ext = false;
                if (hicar_dmsdp_udp_ka_decode(ukey, ubuf, (size_t)un, &is_ext) == HICAR_OK) {
                    last_rx_ms = now_ms;
                    dmsdp_mutex_lock(&ctx->mu);
                    bool changed = (ctx->udp_ka_extended != is_ext);
                    ctx->udp_ka_extended = is_ext;
                    ctx->stats.udp_ka_rx++;
                    dmsdp_mutex_unlock(&ctx->mu);
                    if (changed) {
                        HICAR_LOGI(DMSDP_TAG, "UDP KeepAlive switched to %s mode (%s)",
                                   is_ext ? "extended" : "legacy",
                                   is_ext ? "15s" : "1s");
                    }
                }
            }
        }

        if (tcp_ready) {
            if (rx_len >= DMSDP_RX_BUF_CAP) break;
            int n = (int)recv(cfd, (char *)(rx_buf + rx_len),
                              (int)(DMSDP_RX_BUF_CAP - rx_len), 0);
            if (n <= 0) break;
            rx_len += (size_t)n;
            last_rx_ms = now_ms;

            while (rx_len >= 3u && !ctx->stop_req) {
                uint8_t key[16];
                bool expect_enc;
                dmsdp_mutex_lock(&ctx->mu);
                memcpy(key, ctx->cfg.session_key, 16u);
                expect_enc = ctx->encrypted;
                dmsdp_mutex_unlock(&ctx->mu);

                size_t plen = 0u, consumed = 0u;
                uint8_t flag = 0u;
                int drc = hicar_dmsdp_frame_decode(
                    rx_buf, rx_len, expect_enc, key,
                    plain_buf, DMSDP_PLAIN_BUF_CAP - 1u, &plen, &flag, &consumed
                );
                if (drc == HICAR_ERR_AGAIN) break;
                if (drc != HICAR_OK) {
                    HICAR_LOGW(DMSDP_TAG, "Control frame decode error (%s, enc=%d, flag=0x%02X)",
                               hicar_err_str(drc), expect_enc ? 1 : 0, (unsigned)rx_buf[0]);
                    goto done;
                }
                plain_buf[plen] = '\0';

                dmsdp_mutex_lock(&ctx->mu);
                ctx->stats.ctrl_rx_frames++;
                dmsdp_mutex_unlock(&ctx->mu);

                if (plen > 0u) {
                    if (plain_buf[0] == HICAR_DMSDP_REC_MAGIC) {
                        dmsdp_handle_record(ctx, plain_buf, plen);
                    } else if (!hicar_dmsdp_looks_like_text(plain_buf, plen)) {
                        /* P1-3: Non-text payload -> try '#' control-channel audio reassembler, else ignore */
                        if (!dmsdp_handle_ctrl_audio_fallback(ctx, plain_buf, plen, now_ms)) {
                            HICAR_LOGD(DMSDP_TAG, "Skipped unrecognized binary control payload (%zu B, head=0x%02X)",
                                       plen, (unsigned)plain_buf[0]);
                        }
                    } else {
                        dmsdp_handle_text(ctx, plain_buf, plen, now_ms);
                    }
                }

                if (consumed < rx_len) {
                    memmove(rx_buf, rx_buf + consumed, rx_len - consumed);
                }
                rx_len -= consumed;
            }
        }

        /* P0-2: Mutually exclusive TCP vs UDP KeepAlive while encrypted (OpenHC DmsdpSession.kt:428-433) */
        if (ctx->encrypted) {
            if (ctx->udp_ka_active) {
                uint64_t udp_interval = ctx->udp_ka_extended ? 15000ULL : 1000ULL;
                if (ctx->udp_ka_round == 0u || (now_ms - last_ka_ms >= udp_interval)) {
                    last_ka_ms = now_ms;
                    dmsdp_send_udp_ka_once(ctx);
                }
            } else if (now_ms - last_ka_ms >= 1000ULL) {
                last_ka_ms = now_ms;
                uint32_t kseq = dmsdp_next_cseq(ctx);
                char ka[96];
                snprintf(ka, sizeof(ka), "GET_PARAMETER * DMSDP/1.0\r\nCSeq: %u\r\n\r\n",
                         (unsigned)kseq);
                if (dmsdp_ctrl_send_text(ctx, ka, false) != HICAR_OK) {
                    break;
                }
            }
        }

        /* P0-2: Relaxed idle timeout window when UDP KA is active (>= 20s legacy / 45s extended) */
        uint64_t eff_timeout = (uint64_t)ka_timeout;
        if (ctx->udp_ka_active) {
            uint64_t udp_min = ctx->udp_ka_extended
                ? (uint64_t)HICAR_DMSDP_UDP_KA_EXT_TIMEOUT_MS
                : (uint64_t)HICAR_DMSDP_UDP_KA_MIN_TIMEOUT_MS;
            if (ctx->cfg.keepalive_timeout_ms == 0u ||
                ctx->cfg.keepalive_timeout_ms >= HICAR_DMSDP_DEFAULT_KA_TIMEOUT_MS) {
                if (eff_timeout < udp_min) eff_timeout = udp_min;
            }
        }
        if (eff_timeout > 0u && (now_ms - last_rx_ms > eff_timeout)) {
            HICAR_LOGW(DMSDP_TAG, "Control channel idle timeout (%llu ms, mode=%s)",
                       (unsigned long long)eff_timeout,
                       ctx->udp_ka_active ? "UDP_KA" : "TCP_KA");
            break;
        }
    }

done:
    dmsdp_stop_mic(ctx);
    dmsdp_stop_speaker(ctx);
    dmsdp_ctrl_asm_reset_all(ctx, false);

    dmsdp_mutex_lock(&ctx->tx_mu);
    dmsdp_mutex_lock(&ctx->mu);
    ctx->ctrl_fd = DMSDP_INVALID_SOCK;
    ctx->encrypted = false;
    ctx->stats.encrypted = false;
    if (ctx->udp_ka_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->udp_ka_fd);
        ctx->udp_ka_fd = DMSDP_INVALID_SOCK;
    }
    ctx->udp_ka_active = false;
    ctx->udp_ka_extended = false;
    ctx->udp_ka_port = 0u;
    ctx->udp_ka_round = 0u;
    ctx->stats.udp_ka_port = 0u;
    dmsdp_mutex_unlock(&ctx->mu);
    dmsdp_mutex_unlock(&ctx->tx_mu);

    free(rx_buf);
    free(plain_buf);
}

#ifdef _WIN32
static DWORD WINAPI dmsdp_main_thread(LPVOID arg) {
#else
static void *dmsdp_main_thread(void *arg) {
#endif
    hicar_dmsdp_t *ctx = (hicar_dmsdp_t *)arg;

    /* Phase 1: Accept Business 20 entry connection and perform 0x7F short-frame handshake */
    while (!ctx->stop_req && ctx->biz20_listen_fd != DMSDP_INVALID_SOCK) {
        int rc = dmsdp_sock_wait_readable(ctx->biz20_listen_fd, 50);
        if (rc == 0) continue;
        if (rc < 0) break;

        struct sockaddr_in peer;
        dmsdp_socklen_t plen = (dmsdp_socklen_t)sizeof(peer);
        dmsdp_sock_t biz_fd = accept(ctx->biz20_listen_fd, (struct sockaddr *)&peer, &plen);
        if (biz_fd == DMSDP_INVALID_SOCK) continue;

        dmsdp_sock_set_nodelay(biz_fd);
        char ipbuf[32];
        memset(ipbuf, 0, sizeof(ipbuf));
        if (inet_ntop(AF_INET, &peer.sin_addr, ipbuf, (dmsdp_socklen_t)sizeof(ipbuf))) {
            dmsdp_mutex_lock(&ctx->mu);
            snprintf(ctx->phone_ip, sizeof(ctx->phone_ip), "%s", ipbuf);
            snprintf(ctx->stats.phone_ip, sizeof(ctx->stats.phone_ip), "%s", ipbuf);
            dmsdp_mutex_unlock(&ctx->mu);
        }

        int hrc = dmsdp_handle_biz20_handshake(ctx, biz_fd);
        DMSDP_CLOSESOCK(biz_fd);
        if (hrc == HICAR_OK) {
            break;
        }
    }

    /* Immediately release Biz 20 entry listener (port 7202) after Phase 1 so speaker1/mic1
     * can reuse PF-whitelisted TCP port 7202 cleanly without colliding with EXLAP 25010. */
    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->biz20_listen_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->biz20_listen_fd);
        ctx->biz20_listen_fd = DMSDP_INVALID_SOCK;
    }
    dmsdp_mutex_unlock(&ctx->mu);

    /* Phase 2: Accept DMSDP Control TCP connection(s) */
    while (!ctx->stop_req && ctx->ctrl_listen_fd != DMSDP_INVALID_SOCK) {
        int rc = dmsdp_sock_wait_readable(ctx->ctrl_listen_fd, 50);
        if (rc == 0) continue;
        if (rc < 0) break;

        struct sockaddr_in peer;
        dmsdp_socklen_t plen = (dmsdp_socklen_t)sizeof(peer);
        dmsdp_sock_t cfd = accept(ctx->ctrl_listen_fd, (struct sockaddr *)&peer, &plen);
        if (cfd == DMSDP_INVALID_SOCK) continue;

        dmsdp_sock_set_nodelay(cfd);
        char ipbuf[32];
        memset(ipbuf, 0, sizeof(ipbuf));
        if (inet_ntop(AF_INET, &peer.sin_addr, ipbuf, (dmsdp_socklen_t)sizeof(ipbuf))) {
            dmsdp_mutex_lock(&ctx->mu);
            snprintf(ctx->phone_ip, sizeof(ctx->phone_ip), "%s", ipbuf);
            snprintf(ctx->stats.phone_ip, sizeof(ctx->stats.phone_ip), "%s", ipbuf);
            dmsdp_mutex_unlock(&ctx->mu);
        }

        HICAR_LOGI(DMSDP_TAG, "Control channel accepted from %s (port=%u)",
                   ctx->phone_ip, (unsigned)ctx->ctrl_port);
        dmsdp_run_ctrl_session(ctx, cfd);
        DMSDP_CLOSESOCK(cfd);

        if (!ctx->stop_req && ctx->cfg.on_state) {
            ctx->cfg.on_state(ctx->cfg.user, false, ctx->phone_ip);
        }
        /* Wait for clean stop or control reconnect */
    }

    dmsdp_mutex_lock(&ctx->mu);
    ctx->running = false;
    ctx->stats.running = false;
    dmsdp_mutex_unlock(&ctx->mu);
    return 0;
}

/* ============================================================================
 * 9. Public Lifecycle & Runtime API
 * ============================================================================ */

void hicar_dmsdp_config_init_defaults(hicar_dmsdp_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->device_name, sizeof(cfg->device_name), "%s", HICAR_DEFAULT_SHORT_NAME);
    snprintf(cfg->bt_mac, sizeof(cfg->bt_mac), "02:4F:48:43:00:01");
    snprintf(cfg->model_id, sizeof(cfg->model_id), "%s", HICAR_DEFAULT_MODEL_ID);
    snprintf(cfg->bind_ip, sizeof(cfg->bind_ip), "%s", HICAR_DEFAULT_NCM_IP);
    cfg->video_w = HICAR_DEFAULT_VIDEO_W;
    cfg->video_h = HICAR_DEFAULT_VIDEO_H;
    cfg->screen_w = HICAR_DEFAULT_VIDEO_W;
    cfg->screen_h = HICAR_DEFAULT_VIDEO_H;
    cfg->dpi = HICAR_DEFAULT_DPI;
    cfg->fps = HICAR_DEFAULT_FPS;
    cfg->codecs = 1u;
    cfg->support_mic = true;
    cfg->multi_audio_bus = true;
    cfg->speaker_pcm_mode = false;
    cfg->prefer_tcp_audio = true;
    cfg->enable_udp_ka = true;
    cfg->keepalive_timeout_ms = HICAR_DMSDP_DEFAULT_KA_TIMEOUT_MS;
    cfg->spk_no_connect_ms = HICAR_DMSDP_SPK_NO_CONNECT_MS;
}

static void dmsdp_reset_session_state_locked(hicar_dmsdp_t *ctx, bool clear_phone_ver) {
    if (clear_phone_ver) {
        ctx->phone_hicar_major = 0;
        ctx->phone_ver_pending = false;
        ctx->stats.phone_hicar_major = 0;
    }
    ctx->local_info_sent         = false;
    ctx->vc_log_count            = 0u;
    ctx->has_time_sync           = false;
    ctx->sync_phone_us           = 0u;
    ctx->sync_local_ms           = 0u;
    ctx->udp_ka_active           = false;
    ctx->udp_ka_extended         = false;
    ctx->udp_ka_port             = 0u;
    ctx->udp_ka_round            = 0u;
    ctx->audio_splitting         = false;
    ctx->audio_split_bus         = HICAR_AUDIO_BUS_PROMPT;
    ctx->spk_udp_fallback        = false;
    ctx->spk_tcp_timeouts        = 0;
    ctx->spk_answered_no_connect = 0;
    ctx->spk_setup_cseq          = 0u;
    ctx->spk_setup_answered      = false;
    ctx->spk_setup_acked         = false;
    ctx->spk_setup_sent_ms       = 0u;
    ctx->spk_setup_acked_ms      = 0u;
    ctx->spk_data_connected      = false;
    ctx->spk_sample_rate         = 48000;
    ctx->spk_channels            = 2;
    ctx->spk_session_id[0]       = '\0';
    ctx->mic_session_id[0]       = '\0';
    ctx->stats.local_info_sent   = false;
    ctx->stats.udp_ka_port       = 0u;
    ctx->stats.speaker_udp_fallback = false;
}

hicar_dmsdp_t *hicar_dmsdp_create(const hicar_dmsdp_config_t *cfg) {
    hicar_dmsdp_t *ctx = (hicar_dmsdp_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        hicar_dmsdp_config_init_defaults(&ctx->cfg);
    }
    if (ctx->cfg.video_w == 0u)  ctx->cfg.video_w = HICAR_DEFAULT_VIDEO_W;
    if (ctx->cfg.video_h == 0u)  ctx->cfg.video_h = HICAR_DEFAULT_VIDEO_H;
    if (ctx->cfg.screen_w == 0u) ctx->cfg.screen_w = ctx->cfg.video_w;
    if (ctx->cfg.screen_h == 0u) ctx->cfg.screen_h = ctx->cfg.video_h;
    if (ctx->cfg.dpi == 0u)      ctx->cfg.dpi = HICAR_DEFAULT_DPI;
    if (ctx->cfg.fps == 0u)      ctx->cfg.fps = HICAR_DEFAULT_FPS;
    if (ctx->cfg.codecs == 0u)   ctx->cfg.codecs = 1u;

    dmsdp_mutex_init(&ctx->mu);
    dmsdp_mutex_init(&ctx->tx_mu);
    dmsdp_mutex_init(&ctx->mic_mu);

    ctx->biz20_listen_fd = DMSDP_INVALID_SOCK;
    ctx->ctrl_listen_fd  = DMSDP_INVALID_SOCK;
    ctx->ctrl_fd         = DMSDP_INVALID_SOCK;
    ctx->udp_ka_fd       = DMSDP_INVALID_SOCK;
    ctx->spk_fd          = DMSDP_INVALID_SOCK;
    ctx->spk_client_fd   = DMSDP_INVALID_SOCK;
    ctx->mic_listen_fd   = DMSDP_INVALID_SOCK;
    ctx->mic_client_fd   = DMSDP_INVALID_SOCK;
    ctx->audio_split_bus = HICAR_AUDIO_BUS_PROMPT;
    ctx->spk_sample_rate = 48000;
    ctx->spk_channels    = 2;
    return ctx;
}

void hicar_dmsdp_destroy(hicar_dmsdp_t *ctx) {
    if (!ctx) return;
    hicar_dmsdp_stop(ctx);
    dmsdp_ctrl_asm_reset_all(ctx, true);
    dmsdp_mutex_destroy(&ctx->mic_mu);
    dmsdp_mutex_destroy(&ctx->tx_mu);
    dmsdp_mutex_destroy(&ctx->mu);
    free(ctx);
}

int hicar_dmsdp_set_session_key(hicar_dmsdp_t *ctx, const uint8_t key[16]) {
    if (!ctx || !key) return HICAR_ERR_INVAL;
    dmsdp_mutex_lock(&ctx->tx_mu);
    dmsdp_mutex_lock(&ctx->mu);
    memcpy(ctx->cfg.session_key, key, 16u);
    dmsdp_mutex_unlock(&ctx->mu);
    dmsdp_mutex_unlock(&ctx->tx_mu);
    return HICAR_OK;
}

int hicar_dmsdp_set_bind_ip(hicar_dmsdp_t *ctx, const char *bind_ip) {
    if (!ctx || !bind_ip || bind_ip[0] == '\0') return HICAR_ERR_INVAL;
    size_t len = strlen(bind_ip);
    if (len >= sizeof(ctx->cfg.bind_ip)) return HICAR_ERR_INVAL;
    dmsdp_mutex_lock(&ctx->mu);
    memcpy(ctx->cfg.bind_ip, bind_ip, len + 1u);
    dmsdp_mutex_unlock(&ctx->mu);
    HICAR_LOGI(DMSDP_TAG, "Updated DMSDP bind_ip -> %s (%s)",
               bind_ip, dmsdp_is_wireless_bind_ip(bind_ip) ? "wireless bcm0" : "wired/loopback");
    return HICAR_OK;
}

const char *hicar_dmsdp_get_bind_ip(const hicar_dmsdp_t *ctx) {
    if (!ctx) return "";
    return ctx->cfg.bind_ip;
}

int hicar_dmsdp_set_identity(hicar_dmsdp_t *ctx,
                             const char *device_id_hex,
                             const char *bt_mac) {
    if (!ctx) return HICAR_ERR_INVAL;
    dmsdp_mutex_lock(&ctx->mu);
    if (device_id_hex && device_id_hex[0] != '\0') {
        snprintf(ctx->cfg.device_id_hex, sizeof(ctx->cfg.device_id_hex), "%s", device_id_hex);
    }
    if (bt_mac && bt_mac[0] != '\0') {
        snprintf(ctx->cfg.bt_mac, sizeof(ctx->cfg.bt_mac), "%s", bt_mac);
    }
    dmsdp_mutex_unlock(&ctx->mu);
    return HICAR_OK;
}

void hicar_dmsdp_set_phone_version(hicar_dmsdp_t *ctx, int phone_hicar_major) {
    if (!ctx) return;
    int v = (phone_hicar_major > 0) ? phone_hicar_major : 0;
    bool was_running = false;
    dmsdp_mutex_lock(&ctx->mu);
    ctx->phone_hicar_major = v;
    ctx->stats.phone_hicar_major = v;
    ctx->phone_ver_pending = true;
    was_running = ctx->running;
    dmsdp_mutex_unlock(&ctx->mu);
    HICAR_LOGI(DMSDP_TAG, "Set phone HiCar major version=%d (running=%d, pending=1)",
               v, was_running ? 1 : 0);
}

int hicar_dmsdp_start(hicar_dmsdp_t *ctx, uint16_t *out_biz20_port) {
    if (!ctx) return HICAR_ERR_INVAL;

    char bind_ip[32];
    dmsdp_mutex_lock(&ctx->mu);
    bool keep_pending_ver = ctx->phone_ver_pending;
    int  pending_ver = ctx->phone_hicar_major;
    ctx->phone_ver_pending = false;
    snprintf(bind_ip, sizeof(bind_ip), "%s", ctx->cfg.bind_ip);
    dmsdp_mutex_unlock(&ctx->mu);

    hicar_dmsdp_stop(ctx);

    uint16_t bport = 0u;
    static const uint16_t k_biz20_wired_prefs[] = {
        HICAR_PF_PORT_BIZ20_TCP       /* 7202 (wired ncm0 PF whitelist; fallback 0 if busy) */
    };
    static const uint16_t k_biz20_wireless_prefs[] = {
        HICAR_PF_PORT_WIFI_BIZ20_TCP, /* 7201 (wireless bcm0 PF 7200:7205; Biz19 ran on BT FE36) */
        HICAR_PF_PORT_WIFI_CTRL_TCP,  /* 7202 */
        HICAR_PF_PORT_WIFI_AUX_TCP    /* 7205 */
    };
    bool wireless_ip = dmsdp_is_wireless_bind_ip(bind_ip);
    dmsdp_sock_t bfd = wireless_ip
        ? dmsdp_tcp_listen_prefer(bind_ip, k_biz20_wireless_prefs, HICAR_ARRAY_LEN(k_biz20_wireless_prefs), &bport)
        : dmsdp_tcp_listen_prefer(bind_ip, k_biz20_wired_prefs, HICAR_ARRAY_LEN(k_biz20_wired_prefs), &bport);
    if (bfd == DMSDP_INVALID_SOCK) return HICAR_ERR_IO;

    dmsdp_ctrl_asm_reset_all(ctx, false);

    dmsdp_mutex_lock(&ctx->mu);
    /* P2: Clean session-level state on start, preserving version explicitly set right before start */
    dmsdp_reset_session_state_locked(ctx, !keep_pending_ver);
    if (keep_pending_ver) {
        ctx->phone_hicar_major = pending_ver;
        ctx->stats.phone_hicar_major = pending_ver;
        ctx->phone_ver_pending = false;
    }
    ctx->stop_req = 0;
    ctx->biz20_listen_fd = bfd;
    ctx->biz20_port = bport;
    ctx->running = true;
    ctx->stats.running = true;
    ctx->stats.biz20_port = bport;
    dmsdp_mutex_unlock(&ctx->mu);

#ifdef _WIN32
    ctx->main_th = CreateThread(NULL, 0, dmsdp_main_thread, ctx, 0, NULL);
    if (!ctx->main_th) {
        hicar_dmsdp_stop(ctx);
        return HICAR_ERR_IO;
    }
#else
    if (pthread_create(&ctx->main_th, NULL, dmsdp_main_thread, ctx) != 0) {
        hicar_dmsdp_stop(ctx);
        return HICAR_ERR_IO;
    }
    ctx->main_th_valid = true;
#endif

    if (out_biz20_port) *out_biz20_port = bport;
    HICAR_LOGI(DMSDP_TAG, "Started Business 20 listener on %s:%u (phone_hicar_major=%d)",
               ctx->cfg.bind_ip, (unsigned)bport, ctx->phone_hicar_major);
    return HICAR_OK;
}

void hicar_dmsdp_stop(hicar_dmsdp_t *ctx) {
    if (!ctx) return;
    ctx->stop_req = 1;

    dmsdp_mutex_lock(&ctx->tx_mu);
    dmsdp_mutex_lock(&ctx->mu);
    if (ctx->ctrl_fd != DMSDP_INVALID_SOCK) {
        shutdown(ctx->ctrl_fd, 2);
    }
    if (ctx->biz20_listen_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->biz20_listen_fd);
        ctx->biz20_listen_fd = DMSDP_INVALID_SOCK;
    }
    if (ctx->ctrl_listen_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->ctrl_listen_fd);
        ctx->ctrl_listen_fd = DMSDP_INVALID_SOCK;
    }
    if (ctx->udp_ka_fd != DMSDP_INVALID_SOCK) {
        DMSDP_CLOSESOCK(ctx->udp_ka_fd);
        ctx->udp_ka_fd = DMSDP_INVALID_SOCK;
    }
    dmsdp_mutex_unlock(&ctx->mu);
    dmsdp_mutex_unlock(&ctx->tx_mu);

#ifdef _WIN32
    if (ctx->main_th) {
        WaitForSingleObject(ctx->main_th, 4000);
        CloseHandle(ctx->main_th);
        ctx->main_th = NULL;
    }
#else
    if (ctx->main_th_valid) {
        pthread_join(ctx->main_th, NULL);
        ctx->main_th_valid = false;
    }
#endif

    dmsdp_stop_mic(ctx);
    dmsdp_stop_speaker(ctx);
    dmsdp_ctrl_asm_reset_all(ctx, false);

    dmsdp_mutex_lock(&ctx->mu);
    ctx->running = false;
    ctx->encrypted = false;
    ctx->biz20_port = 0u;
    ctx->ctrl_port = 0u;
    ctx->stats.running = false;
    ctx->stats.encrypted = false;
    /* P2:彻底清零跨会话状态，防止鸿蒙3.0切纯血鸿蒙5/6残留UDP回退状态 */
    dmsdp_reset_session_state_locked(ctx, true);
    dmsdp_mutex_unlock(&ctx->mu);
}

int hicar_dmsdp_send_audio_focus(hicar_dmsdp_t *ctx, int focus_type) {
    if (!ctx) return HICAR_ERR_INVAL;
    if (!ctx->encrypted) return HICAR_ERR_AGAIN;
    const char *id = ctx->cfg.device_id_hex;
    size_t len = strlen(id);
    if (len == 0u) return HICAR_ERR_INVAL;
    return dmsdp_ctrl_send_record(ctx, HICAR_DMSDP_MOD_AUDIO_FOCUS, (int32_t)focus_type,
                                  (const uint8_t *)id, len);
}

void hicar_dmsdp_apply_call_state_to_audio(hicar_audio_t *audio, int call_state) {
    if (!audio) return;
    if (call_state == 0) {
        /* Clear MODEM_CALL & IP_CALL on hangup so music never stays stuck at -12dB (64/256)
         * on phones that omit focusType=5 (Issue #2 r5). */
        hicar_audio_set_stream_state(audio, HICAR_AUDIO_STREAM_RING, false);
        hicar_audio_set_stream_state(audio, HICAR_AUDIO_STREAM_MODEM_CALL, false);
        hicar_audio_set_stream_state(audio, HICAR_AUDIO_STREAM_IP_CALL, false);
        hicar_audio_set_call_session_active(audio, false);
        hicar_audio_on_call_ended(audio);
    } else if (call_state == 1) {
        hicar_audio_set_call_session_active(audio, true);
        hicar_audio_set_stream_state(audio, HICAR_AUDIO_STREAM_RING, true);
    } else if (call_state == 2) {
        hicar_audio_set_stream_state(audio, HICAR_AUDIO_STREAM_RING, false);
        hicar_audio_on_call_connected(audio);
    }
}

void hicar_dmsdp_get_stats(const hicar_dmsdp_t *ctx, hicar_dmsdp_stats_t *out) {
    if (!ctx || !out) return;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    *out = m->stats;
    dmsdp_mutex_unlock(&m->mu);
}

bool hicar_dmsdp_is_encrypted(const hicar_dmsdp_t *ctx) {
    if (!ctx) return false;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    bool e = m->encrypted;
    dmsdp_mutex_unlock(&m->mu);
    return e;
}

uint16_t hicar_dmsdp_get_biz20_port(const hicar_dmsdp_t *ctx) {
    if (!ctx) return 0u;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    uint16_t p = m->biz20_port;
    dmsdp_mutex_unlock(&m->mu);
    return p;
}

uint16_t hicar_dmsdp_get_ctrl_port(const hicar_dmsdp_t *ctx) {
    if (!ctx) return 0u;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    uint16_t p = m->ctrl_port;
    dmsdp_mutex_unlock(&m->mu);
    return p;
}

uint16_t hicar_dmsdp_get_speaker_port(const hicar_dmsdp_t *ctx) {
    if (!ctx) return 0u;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    uint16_t p = m->spk_port;
    dmsdp_mutex_unlock(&m->mu);
    return p;
}

uint16_t hicar_dmsdp_get_mic_port(const hicar_dmsdp_t *ctx) {
    if (!ctx) return 0u;
    hicar_dmsdp_t *m = (hicar_dmsdp_t *)ctx;
    dmsdp_mutex_lock(&m->mu);
    uint16_t p = m->mic_port;
    dmsdp_mutex_unlock(&m->mu);
    return p;
}
