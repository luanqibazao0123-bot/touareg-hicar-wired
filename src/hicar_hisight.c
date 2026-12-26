/**
 * @file hicar_hisight.c
 * @brief Huawei Wired HiCar HiSight TCP RTSP Control, Encrypted Video Stream
 *        (RTP/PES/AES-128-CTR -> H.264 Annex-B) & UIBC Reverse Control Implementation.
 */

#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "hicar_hisight.h"
#include "hicar_common.h"

#include "mbedtls/aes.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET hs_sock_t;
typedef int    hs_socklen_t;
#define HS_INVALID_SOCK INVALID_SOCKET
#define HS_CLOSESOCK(s) closesocket(s)
typedef CRITICAL_SECTION hs_mutex_t;
static inline void hs_mutex_init(hs_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void hs_mutex_destroy(hs_mutex_t *m) { DeleteCriticalSection(m); }
static inline void hs_mutex_lock(hs_mutex_t *m)    { EnterCriticalSection(m); }
static inline void hs_mutex_unlock(hs_mutex_t *m)  { LeaveCriticalSection(m); }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
typedef int       hs_sock_t;
typedef socklen_t hs_socklen_t;
#define HS_INVALID_SOCK (-1)
#define HS_CLOSESOCK(s) close(s)
typedef pthread_mutex_t hs_mutex_t;
static inline void hs_mutex_init(hs_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void hs_mutex_destroy(hs_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void hs_mutex_lock(hs_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void hs_mutex_unlock(hs_mutex_t *m)  { pthread_mutex_unlock(m); }
#endif

#define HS_TAG              "HISIGHT"
#define HS_RTSP_BUF_CAP     70000u
#define HS_VDEP_INIT_CAP    (256u * 1024u)
#define HS_MAX_HEADERS      32
#define HS_MAX_PRESSED_KEYS 16

/* ============================================================================
 * 1. Portable String, Crypto & Socket Helpers (file-local static)
 * ============================================================================ */

static int hs_strcasecmp(const char *a, const char *b) {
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

static int hs_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int la = tolower(ca);
        int lb = tolower(cb);
        if (la != lb) return la - lb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static void hs_trim(char *s) {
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

static int hs_ctr_crypt(const uint8_t key[16], const uint8_t iv[16],
                        const uint8_t *in, uint8_t *out, size_t len) {
    if (!key || !iv || (len > 0u && (!in || !out))) return HICAR_ERR_INVAL;
    if (len == 0u) return HICAR_OK;

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_enc(&aes, key, 128u) != 0) {
        mbedtls_aes_free(&aes);
        return HICAR_ERR_CRYPTO;
    }
    uint8_t nc[16];
    uint8_t sb[16];
    size_t nc_off = 0u;
    memcpy(nc, iv, 16u);
    memset(sb, 0, sizeof(sb));
    int rc = mbedtls_aes_crypt_ctr(&aes, len, &nc_off, nc, sb, in, out);
    mbedtls_aes_free(&aes);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

static void hs_wsa_init_once(void) {
#ifdef _WIN32
    static volatile LONG g_hs_wsa_done = 0;
    if (InterlockedCompareExchange(&g_hs_wsa_done, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
#endif
}

static void hs_sock_set_nonblock(hs_sock_t fd, bool nb) {
#ifdef _WIN32
    u_long mode = nb ? 1UL : 0UL;
    (void)ioctlsocket(fd, FIONBIO, &mode);
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        if (nb) flags |= O_NONBLOCK;
        else    flags &= ~O_NONBLOCK;
        (void)fcntl(fd, F_SETFL, flags);
    }
#endif
}

static void hs_sock_set_nodelay(hs_sock_t fd) {
    int opt = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&opt, sizeof(opt));
}

static int hs_sock_wait_readable(hs_sock_t fd, int timeout_ms) {
    if (fd == HS_INVALID_SOCK) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    return select(0, &rfds, NULL, NULL, &tv);
#else
    int rc = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (rc < 0 && errno == EINTR) return 0;
    return rc;
#endif
}

static hs_sock_t hs_tcp_connect(const char *ip, uint16_t port, int timeout_ms,
                                const volatile int *stop_req) {
    if (!ip || !ip[0] || port == 0u) return HS_INVALID_SOCK;
    hs_wsa_init_once();

    hs_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == HS_INVALID_SOCK) return HS_INVALID_SOCK;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        HS_CLOSESOCK(fd);
        return HS_INVALID_SOCK;
    }

    hs_sock_set_nonblock(fd, true);
    int rc = connect(fd, (struct sockaddr *)&addr, (hs_socklen_t)sizeof(addr));
    if (rc != 0) {
        bool in_prog = false;
#ifdef _WIN32
        int err = WSAGetLastError();
        in_prog = (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
        in_prog = (errno == EINPROGRESS || errno == EWOULDBLOCK);
#endif
        if (!in_prog) {
            HS_CLOSESOCK(fd);
            return HS_INVALID_SOCK;
        }

        uint64_t deadline = hicar_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 5000);
        bool connected = false;
        while (hicar_monotonic_ms() < deadline) {
            if (stop_req && *stop_req) break;
            fd_set wfds, efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(fd, &wfds);
            FD_SET(fd, &efds);
            struct timeval tv = { 0, 50000 };
#ifdef _WIN32
            int src = select(0, NULL, &wfds, &efds, &tv);
#else
            int src = select(fd + 1, NULL, &wfds, &efds, &tv);
#endif
            if (src > 0) {
                int so_err = 0;
                hs_socklen_t slen = (hs_socklen_t)sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err == 0) {
                    connected = true;
                }
                break;
            } else if (src < 0) {
#ifndef _WIN32
                if (errno == EINTR) continue;
#endif
                break;
            }
        }
        if (!connected) {
            HS_CLOSESOCK(fd);
            return HS_INVALID_SOCK;
        }
    }

    hs_sock_set_nonblock(fd, false);
    hs_sock_set_nodelay(fd);
    return fd;
}

static int hs_send_all(hs_sock_t fd, const uint8_t *buf, size_t len) {
    if (fd == HS_INVALID_SOCK) return HICAR_ERR_IO;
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

static int hs_recv_exact(hs_sock_t fd, uint8_t *buf, size_t need, const volatile int *stop_req) {
    size_t got = 0u;
    while (got < need) {
        if (stop_req && *stop_req) return HICAR_ERR_AGAIN;
        int rc = hs_sock_wait_readable(fd, 50);
        if (rc == 0) continue;
        if (rc < 0) return HICAR_ERR_IO;

        size_t rem = need - got;
        int chunk = (rem > 65536u) ? 65536 : (int)rem;
        int n = (int)recv(fd, (char *)(buf + got), chunk, 0);
        if (n <= 0) return HICAR_ERR_IO;
        got += (size_t)n;
    }
    return HICAR_OK;
}

/* ============================================================================
 * 2. Pure Date, RTSP Framing, Video Depacketizer & UIBC Codecs
 * ============================================================================ */

int hicar_hisight_format_date(char *out, size_t cap) {
    if (!out || cap < 28u) return HICAR_ERR_INVAL;
    static const char *const WDAYS[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    time_t now = time(NULL);
    struct tm t;
#ifdef _WIN32
    localtime_s(&t, &now);
#else
    localtime_r(&now, &t);
#endif
    int wday = (t.tm_wday >= 0 && t.tm_wday <= 6) ? t.tm_wday : 0;
    const char *ampm = (t.tm_hour < 12) ? "AM" : "PM";
    int n = snprintf(out, cap, "%04d-%02d-%02d %02d:%02d:%02d %s %s",
                     t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
                     t.tm_hour, t.tm_min, t.tm_sec, ampm, WDAYS[wday]);
    if (n < 0 || (size_t)n >= cap) return HICAR_ERR_OVERFLOW;
    return n;
}

int hicar_hisight_rtsp_encode(bool encrypted, const uint8_t key[16], const uint8_t iv_opt[16],
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *out, size_t cap) {
    if (!plain || !out || plain_len == 0u) return HICAR_ERR_INVAL;

    if (!encrypted) {
        if (plain_len > HICAR_HISIGHT_RTSP_MAX_FRAME || 4u + plain_len > cap) {
            return HICAR_ERR_OVERFLOW;
        }
        hicar_wr_be32(out, (uint32_t)plain_len);
        memcpy(out + 4, plain, plain_len);
        return (int)(4u + plain_len);
    }

    if (!key) return HICAR_ERR_INVAL;
    size_t body_len = 16u + plain_len;
    if (body_len > HICAR_HISIGHT_RTSP_MAX_FRAME || 4u + body_len > cap) {
        return HICAR_ERR_OVERFLOW;
    }

    uint8_t iv[16];
    if (iv_opt) {
        memcpy(iv, iv_opt, 16u);
    } else if (hicar_random_bytes(iv, 16u) != HICAR_OK) {
        return HICAR_ERR_CRYPTO;
    }

    hicar_wr_be32(out, (uint32_t)body_len);
    memcpy(out + 4, iv, 16u);
    int rc = hs_ctr_crypt(key, iv, plain, out + 20, plain_len);
    if (rc != HICAR_OK) return rc;
    return (int)(4u + body_len);
}

int hicar_hisight_rtsp_decode(const uint8_t *buf, size_t len,
                              bool encrypted, const uint8_t key[16],
                              uint8_t *out_plain, size_t out_cap,
                              size_t *out_plain_len, size_t *out_consumed) {
    if (!buf || !out_plain || !out_plain_len) return HICAR_ERR_INVAL;
    if (len < 4u) return HICAR_ERR_AGAIN;

    uint32_t flen = hicar_rd_be32(buf);
    if (flen == 0u || flen > HICAR_HISIGHT_RTSP_MAX_FRAME) return HICAR_ERR_PROTO;
    if (len < 4u + (size_t)flen) return HICAR_ERR_AGAIN;

    if (!encrypted) {
        if ((size_t)flen > out_cap) return HICAR_ERR_OVERFLOW;
        memcpy(out_plain, buf + 4, (size_t)flen);
        *out_plain_len = (size_t)flen;
        if (out_consumed) *out_consumed = 4u + (size_t)flen;
        return HICAR_OK;
    }

    if (!key || flen < 17u) return HICAR_ERR_PROTO;
    size_t clen = (size_t)flen - 16u;
    if (clen > out_cap) return HICAR_ERR_OVERFLOW;
    int rc = hs_ctr_crypt(key, buf + 4, buf + 20, out_plain, clen);
    if (rc != HICAR_OK) return rc;
    *out_plain_len = clen;
    if (out_consumed) *out_consumed = 4u + (size_t)flen;
    return HICAR_OK;
}

/* ---- Video RTP / Plaintext PES / AES-128-CTR Depacketizer ---- */

static bool vdep_is_pes_start(const uint8_t *p, size_t len) {
    return (len >= 14u &&
            p[0] == 0x00u && p[1] == 0x00u && p[2] == 0x01u &&
            p[6] == HICAR_HISIGHT_PES_FLAG0 &&
            (p[7] & 0x80u) != 0u);
}

int hicar_hisight_vdep_init(hicar_hisight_vdep_t *vd, const uint8_t session_key[16]) {
    if (!vd || !session_key) return HICAR_ERR_INVAL;
    memset(vd, 0, sizeof(*vd));
    memcpy(vd->session_key, session_key, 16u);
    vd->pes_buf = (uint8_t *)malloc(HS_VDEP_INIT_CAP);
    if (!vd->pes_buf) return HICAR_ERR_NOMEM;
    vd->pes_cap = HS_VDEP_INIT_CAP;
    return HICAR_OK;
}

void hicar_hisight_vdep_free(hicar_hisight_vdep_t *vd) {
    if (!vd) return;
    free(vd->pes_buf);
    vd->pes_buf = NULL;
    vd->pes_cap = 0u;
    vd->pes_len = 0u;
}

void hicar_hisight_vdep_reset(hicar_hisight_vdep_t *vd) {
    if (!vd) return;
    vd->has_last_seq = false;
    vd->last_seq = 0u;
    vd->has_ssrc = false;
    vd->ssrc = 0u;
    vd->cur_rtp_ts = 0u;
    vd->resyncing = false;
    vd->pes_len = 0u;
}

static int vdep_ensure_cap(hicar_hisight_vdep_t *vd, size_t need) {
    if (need <= vd->pes_cap) return HICAR_OK;
    if (need > HICAR_HISIGHT_VIDEO_MAX_PKT) return HICAR_ERR_OVERFLOW;
    size_t new_cap = vd->pes_cap ? vd->pes_cap : HS_VDEP_INIT_CAP;
    while (new_cap < need) {
        new_cap *= 2u;
        if (new_cap > HICAR_HISIGHT_VIDEO_MAX_PKT) {
            new_cap = HICAR_HISIGHT_VIDEO_MAX_PKT;
            break;
        }
    }
    uint8_t *nb = (uint8_t *)realloc(vd->pes_buf, new_cap);
    if (!nb) return HICAR_ERR_NOMEM;
    vd->pes_buf = nb;
    vd->pes_cap = new_cap;
    return HICAR_OK;
}

int hicar_hisight_vdep_feed_rtp(hicar_hisight_vdep_t *vd,
                                const uint8_t *rtp, size_t rtp_len,
                                uint8_t *out_es, size_t out_cap,
                                size_t *out_es_len, uint64_t *out_pts_us) {
    if (!vd || !rtp || !out_es || !out_es_len) return HICAR_ERR_INVAL;
    if (rtp_len < 12u || rtp_len > HICAR_HISIGHT_VIDEO_MAX_PKT) return HICAR_ERR_PROTO;

    vd->rtp_pkts++;

    uint8_t b0 = rtp[0];
    uint8_t b1 = rtp[1];
    uint8_t ver = (uint8_t)(b0 >> 6);
    uint8_t pad = (uint8_t)((b0 >> 5) & 1u);
    uint8_t ext = (uint8_t)((b0 >> 4) & 1u);
    uint8_t cc  = (uint8_t)(b0 & 0x0Fu);
    uint8_t m   = (uint8_t)((b1 >> 7) & 1u);
    uint8_t pt  = (uint8_t)(b1 & 0x7Fu);

    if (ver != 2u || pad != 0u || pt != HICAR_HISIGHT_VIDEO_PT) {
        return 0; /* Drop malformed packet without killing stream */
    }

    size_t off = 12u + (size_t)cc * 4u;
    if (off > rtp_len) return 0;

    if (ext) {
        /* PITFALL 17: HiSight RTP X extension length is in BYTES (NOT 32-bit words!). */
        if (off + 4u > rtp_len) return 0;
        uint16_t profile = hicar_rd_be16(rtp + off);
        uint16_t ext_len_bytes = hicar_rd_be16(rtp + off + 2u);
        if ((profile & 1u) == 0u) return 0;
        off += 4u + (size_t)ext_len_bytes;
        if (off > rtp_len) return 0;
    }

    uint16_t seq    = hicar_rd_be16(rtp + 2u);
    uint32_t rtp_ts = hicar_rd_be32(rtp + 4u);
    uint32_t ssrc   = hicar_rd_be32(rtp + 8u);

    const uint8_t *payload = rtp + off;
    size_t plen = rtp_len - off;
    if (plen == 0u) return 0;

    /* PITFALL 17: Non-standard RTP sequence wraparound: 64999 -> 0 (NOT 65535!). */
    if (vd->has_last_seq) {
        uint16_t expected = (vd->last_seq == HICAR_HISIGHT_VIDEO_SEQ_MAX)
            ? 0u : (uint16_t)(vd->last_seq + 1u);
        if (vd->last_seq == HICAR_HISIGHT_VIDEO_SEQ_MAX && seq == 0u) {
            vd->seq_wraps_64999++;
        }
        if (seq != expected) {
            vd->seq_jumps++;
            vd->pes_len = 0u;
            vd->resyncing = true;
        }
    }
    vd->last_seq = seq;
    vd->has_last_seq = true;

    if (!vd->has_ssrc) {
        vd->ssrc = ssrc;
        vd->has_ssrc = true;
    } else if (ssrc != vd->ssrc) {
        vd->ssrc = ssrc;
        vd->pes_len = 0u;
        vd->resyncing = true;
    }

    if (vd->pes_len > 0u && rtp_ts != vd->cur_rtp_ts) {
        vd->pes_len = 0u;
        vd->resyncing = true;
    }

    /* Jump-sequence PES resynchronization (never fatal disconnect!) */
    if (vd->resyncing) {
        if (!vdep_is_pes_start(payload, plen)) {
            vd->resync_drops++;
            return 0;
        }
        vd->resyncing = false;
        vd->pes_len = 0u;
    }

    if (vd->pes_len == 0u) {
        if (!vdep_is_pes_start(payload, plen)) {
            vd->resyncing = true;
            vd->resync_drops++;
            return 0;
        }
        vd->cur_rtp_ts = rtp_ts;
    }

    if (vdep_ensure_cap(vd, vd->pes_len + plen) != HICAR_OK) {
        vd->pes_len = 0u;
        vd->resyncing = true;
        return HICAR_ERR_NOMEM;
    }
    memcpy(vd->pes_buf + vd->pes_len, payload, plen);
    vd->pes_len += plen;

    if (!m) {
        return 0; /* Wait for final RTP packet with Marker=1 */
    }

    /* Complete plaintext PES received -> parse header & decrypt Annex-B H.264 ES */
    const uint8_t *p = vd->pes_buf;
    size_t total = vd->pes_len;
    vd->pes_len = 0u;

    if (total < 31u || !vdep_is_pes_start(p, total)) {
        vd->resyncing = true;
        return 0;
    }

    uint16_t pes_decl = hicar_rd_be16(p + 4u);
    if (pes_decl != 0u && (size_t)pes_decl + 6u != total) {
        vd->resyncing = true;
        return 0;
    }

    uint8_t flags    = p[7];
    uint8_t hdr_data = p[8];
    uint64_t pts90k =
        (((uint64_t)(p[9]  & 0x06u)) << 29) |
        (((uint64_t)(p[10] & 0xFFu)) << 22) |
        (((uint64_t)(p[11] & 0xFEu)) << 14) |
        (((uint64_t)(p[12] & 0xFFu)) << 7)  |
        (((uint64_t)(p[13] & 0xFEu)) >> 1);
    uint64_t pts_us = (pts90k * 100ULL) / 9ULL;

    /* PITFALL 17: Non-standard PES extension offset: 15 + headerData (NOT 9 + headerData)! */
    size_t es_offset = 14u;
    if ((flags & 0x01u) && hdr_data > 0u) {
        if (hdr_data == 1u || 14u >= total || p[14] != HICAR_HISIGHT_PES_EXT_MAGIC) {
            vd->resyncing = true;
            return 0;
        }
        es_offset = 15u + (size_t)hdr_data;
    }

    if (es_offset + 17u > total) {
        vd->resyncing = true;
        return 0;
    }

    const uint8_t *iv     = p + es_offset;
    const uint8_t *cipher = p + es_offset + 16u;
    size_t clen           = total - es_offset - 16u;
    if (clen > out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    int rc = hs_ctr_crypt(vd->session_key, iv, cipher, out_es, clen);
    if (rc != HICAR_OK) return rc;

    *out_es_len = clen;
    if (out_pts_us) *out_pts_us = pts_us;
    vd->frames_out++;
    return 1;
}

/* ---- UIBC Pure Body & Packet Encoders ---- */

bool hicar_uibc_is_basic_keycode(uint16_t keycode) {
    switch (keycode) {
        case HICAR_ANDROID_KEY_HOME:
        case HICAR_ANDROID_KEY_BACK:
        case HICAR_ANDROID_KEY_CALL:
        case HICAR_ANDROID_KEY_ENDCALL:
        case HICAR_ANDROID_KEY_DPAD_UP:
        case HICAR_ANDROID_KEY_DPAD_DOWN:
        case HICAR_ANDROID_KEY_DPAD_LEFT:
        case HICAR_ANDROID_KEY_DPAD_RIGHT:
        case HICAR_ANDROID_KEY_DPAD_CENTER:
        case HICAR_ANDROID_KEY_VOL_UP:
        case HICAR_ANDROID_KEY_VOL_DOWN:
        case HICAR_ANDROID_KEY_PLAY_PAUSE:
        case HICAR_ANDROID_KEY_MEDIA_STOP:
        case HICAR_ANDROID_KEY_MEDIA_NEXT:
        case HICAR_ANDROID_KEY_MEDIA_PREV:
        case HICAR_ANDROID_KEY_MEDIA_REWIND:
        case HICAR_ANDROID_KEY_MEDIA_FF:
        case HICAR_ANDROID_KEY_MEDIA_PLAY:
        case HICAR_ANDROID_KEY_MEDIA_PAUSE:
            return true;
        default:
            return false;
    }
}

int hicar_uibc_encode_touch_body(uint8_t action, const hicar_uibc_point_t *points, size_t count,
                                 uint8_t *out, size_t cap) {
    if (!points || !out || count == 0u || count > HICAR_UIBC_MAX_POINTS) {
        return HICAR_ERR_INVAL;
    }
    if (action != HICAR_UIBC_ACT_TOUCH_DOWN &&
        action != HICAR_UIBC_ACT_TOUCH_UP &&
        action != HICAR_UIBC_ACT_TOUCH_MOVE) {
        return HICAR_ERR_INVAL;
    }
    /* PITFALL 19: UP (1) MUST carry EXACTLY 1 point (N == 1)! */
    if (action == HICAR_UIBC_ACT_TOUCH_UP && count != 1u) {
        return HICAR_ERR_INVAL;
    }

    /* Copy & sort points by ascending id (0..31), rejecting duplicates */
    hicar_uibc_point_t sorted[HICAR_UIBC_MAX_POINTS];
    for (size_t i = 0u; i < count; i++) {
        if (points[i].id > 31u) return HICAR_ERR_INVAL;
        sorted[i] = points[i];
    }
    for (size_t i = 1u; i < count; i++) {
        hicar_uibc_point_t cur = sorted[i];
        size_t j = i;
        while (j > 0u && sorted[j - 1u].id > cur.id) {
            sorted[j] = sorted[j - 1u];
            j--;
        }
        sorted[j] = cur;
    }
    for (size_t i = 1u; i < count; i++) {
        if (sorted[i].id == sorted[i - 1u].id) return HICAR_ERR_INVAL;
    }

    size_t raw_len = 4u + 5u * count;
    size_t pad = raw_len % 2u;
    size_t body_len = raw_len + pad;
    if (body_len > cap) return HICAR_ERR_OVERFLOW;

    out[0] = action;
    hicar_wr_be16(out + 1u, (uint16_t)(body_len - 3u));
    out[3] = (uint8_t)count;
    size_t pos = 4u;
    for (size_t i = 0u; i < count; i++) {
        out[pos++] = sorted[i].id;
        hicar_wr_be16(out + pos, sorted[i].x);
        pos += 2u;
        hicar_wr_be16(out + pos, sorted[i].y);
        pos += 2u;
    }
    if (pad) {
        out[pos++] = 0x00u;
    }
    return (int)pos;
}

int hicar_uibc_encode_key_body(uint8_t action, uint16_t keycode, uint32_t meta_state,
                               uint8_t out12[12]) {
    if (!out12) return HICAR_ERR_INVAL;
    if (action != HICAR_UIBC_ACT_KEY_DOWN && action != HICAR_UIBC_ACT_KEY_UP) {
        return HICAR_ERR_INVAL;
    }
    out12[0] = action;
    hicar_wr_be16(out12 + 1u, 9u);
    out12[3] = 0x00u;
    hicar_wr_be16(out12 + 4u, keycode);
    out12[6] = 0x00u;
    out12[7] = 0x00u;
    hicar_wr_be32(out12 + 8u, meta_state);
    return 12;
}

int hicar_uibc_encode_text_body(const char *utf8_text, uint8_t *out, size_t cap) {
    if (!utf8_text || !out) return HICAR_ERR_INVAL;
    size_t n = strlen(utf8_text);
    if (n == 0u || n > HICAR_UIBC_MAX_TEXT_BYTES) return HICAR_ERR_INVAL;
    size_t pad = (5u + n) % 2u;
    size_t body_len = 5u + n + pad;
    if (body_len > cap) return HICAR_ERR_OVERFLOW;

    out[0] = 0x00u;
    hicar_wr_be16(out + 1u, (uint16_t)(2u + n + pad));
    hicar_wr_be16(out + 3u, (uint16_t)n);
    memcpy(out + 5u, utf8_text, n);
    if (pad) out[5u + n] = 0x00u;
    return (int)body_len;
}

int hicar_uibc_seal_packet(const uint8_t key[16], const uint8_t iv_opt[16],
                           uint8_t category, const uint8_t *body, size_t body_len,
                           uint8_t *out, size_t cap) {
    if (!key || !body || !out || body_len == 0u || body_len > 1024u) return HICAR_ERR_INVAL;
    size_t total_len = 26u + body_len; /* 4B hdr + 16B IV + 6B 0xFF + bodyLen */
    if (total_len > cap || total_len > 65535u) return HICAR_ERR_OVERFLOW;

    uint8_t iv[16];
    if (iv_opt) {
        memcpy(iv, iv_opt, 16u);
    } else if (hicar_random_bytes(iv, 16u) != HICAR_OK) {
        return HICAR_ERR_CRYPTO;
    }

    uint8_t plain[6 + 1024];
    memset(plain, 0xFF, 6u);
    memcpy(plain + 6u, body, body_len);

    out[0] = 0x00u;
    out[1] = category;
    hicar_wr_be16(out + 2u, (uint16_t)total_len);
    memcpy(out + 4u, iv, 16u);

    int rc = hs_ctr_crypt(key, iv, plain, out + 20u, 6u + body_len);
    if (rc != HICAR_OK) return rc;
    return (int)total_len;
}

int hicar_uibc_unseal_packet(const uint8_t key[16], const uint8_t *pkt, size_t pkt_len,
                             uint8_t *out_cat, uint8_t *out_body, size_t out_cap,
                             size_t *out_body_len) {
    if (!key || !pkt || !out_body || !out_body_len) return HICAR_ERR_INVAL;
    if (pkt_len < 27u || pkt[0] != 0x00u) return HICAR_ERR_PROTO;
    uint16_t total_len = hicar_rd_be16(pkt + 2u);
    if ((size_t)total_len != pkt_len || total_len < 27u) return HICAR_ERR_PROTO;

    size_t plain_len = pkt_len - 20u;
    size_t body_len = plain_len - 6u;
    if (body_len > out_cap || plain_len > 1030u) return HICAR_ERR_OVERFLOW;

    uint8_t plain[1030];
    int rc = hs_ctr_crypt(key, pkt + 4u, pkt + 20u, plain, plain_len);
    if (rc != HICAR_OK) return rc;

    for (size_t i = 0u; i < 6u; i++) {
        if (plain[i] != 0xFFu) return HICAR_ERR_PROTO;
    }
    memcpy(out_body, plain + 6u, body_len);
    if (out_cat) *out_cat = pkt[1];
    *out_body_len = body_len;
    return HICAR_OK;
}

/* ============================================================================
 * 3. Internal RTSP Parser & Runtime Session Context
 * ============================================================================ */

typedef struct {
    char key[64];
    char val[512];
} hs_hdr_t;

typedef struct {
    bool     is_response;
    char     method[32];
    int      status_code;
    hs_hdr_t hdrs[HS_MAX_HEADERS];
    int      hdr_count;
    char     body[4096];
} hs_rtsp_msg_t;

static bool hs_parse_rtsp_msg(const uint8_t *buf, size_t len, hs_rtsp_msg_t *msg) {
    if (!buf || len == 0u || !msg) return false;
    memset(msg, 0, sizeof(*msg));

    size_t copy_len = len < 8191u ? len : 8191u;
    char tmp[8192];
    memcpy(tmp, buf, copy_len);
    tmp[copy_len] = '\0';

    char *sep = strstr(tmp, "\r\n\r\n");
    size_t sep_len = 4u;
    if (!sep) {
        sep = strstr(tmp, "\n\n");
        sep_len = 2u;
    }
    if (sep) {
        *sep = '\0';
        snprintf(msg->body, sizeof(msg->body), "%s", sep + sep_len);
    }

    char *p = tmp;
    int line_no = 0;
    while (p && *p) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        size_t llen = strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') p[llen - 1u] = '\0';

        if (line_no == 0) {
            if (hs_strncasecmp(p, "RTSP/", 5u) == 0) {
                msg->is_response = true;
                const char *sp = strchr(p, ' ');
                if (sp) msg->status_code = atoi(sp + 1);
            } else {
                msg->is_response = false;
                size_t i = 0u;
                while (p[i] && p[i] != ' ' && i + 1u < sizeof(msg->method)) {
                    msg->method[i] = p[i];
                    i++;
                }
                msg->method[i] = '\0';
            }
        } else if (p[0] != '\0' && msg->hdr_count < HS_MAX_HEADERS) {
            char *colon = strchr(p, ':');
            if (colon) {
                *colon = '\0';
                hs_hdr_t *h = &msg->hdrs[msg->hdr_count++];
                snprintf(h->key, sizeof(h->key), "%s", p);
                snprintf(h->val, sizeof(h->val), "%s", colon + 1);
                hs_trim(h->key);
                hs_trim(h->val);
            }
        }
        line_no++;
        p = eol ? (eol + 1) : NULL;
    }
    return (line_no > 0);
}

static const char *hs_msg_get_hdr(const hs_rtsp_msg_t *msg, const char *key) {
    if (!msg || !key) return NULL;
    for (int i = 0; i < msg->hdr_count; i++) {
        if (hs_strcasecmp(msg->hdrs[i].key, key) == 0) {
            return msg->hdrs[i].val;
        }
    }
    return NULL;
}

static int hs_parse_transport_port(const char *transport, const char *key) {
    if (!transport || !key) return 0;
    size_t klen = strlen(key);
    const char *p = transport;
    while (*p) {
        if (hs_strncasecmp(p, key, klen) == 0 && p[klen] == '=') {
            int port = atoi(p + klen + 1u);
            if (port > 0 && port <= 65535) return port;
        }
        p++;
    }
    return 0;
}

struct hicar_hisight {
    hicar_hisight_config_t cfg;
    hs_mutex_t             mu;
    hs_mutex_t             rtsp_tx_mu;
    hs_mutex_t             uibc_tx_mu;

    volatile int           stop_req;
    volatile int           video_stop;
    bool                   running;
    bool                   rtsp_encrypted;
    bool                   streaming;
    bool                   paused;
    bool                   uibc_cap_negotiated;
    bool                   uibc_touch_allowed;
    bool                   uibc_key_allowed;
    bool                   uibc_text_allowed;
    bool                   uibc_ext_keys_allowed;

    char                   phone_ip[32];
    uint16_t               rtsp_port;
    uint16_t               video_port;
    uint16_t               uibc_port;
    uint16_t               decoder_w;
    uint16_t               decoder_h;

    uint32_t               self_cseq;
    uint32_t               setup_cseq;
    uint32_t               play_cseq;

    hs_sock_t              rtsp_fd;
    hs_sock_t              video_fd;
    hs_sock_t              uibc_fd;

    /* Active UIBC touch & key tracking for anti-stuck release */
    hicar_uibc_point_t     active_pts[HICAR_UIBC_MAX_POINTS];
    size_t                 active_pt_count;
    uint16_t               pressed_keys[HS_MAX_PRESSED_KEYS];
    size_t                 pressed_key_count;

#ifdef _WIN32
    HANDLE                 rtsp_th;
    HANDLE                 video_th;
#else
    pthread_t              rtsp_th;
    bool                   rtsp_th_valid;
    pthread_t              video_th;
    bool                   video_th_valid;
#endif

    hicar_hisight_stats_t  stats;
};

/* ============================================================================
 * 4. H.264 Annex-B SPS/PPS Scanner & Video Receiver Thread
 * ============================================================================ */

static const uint8_t *hs_find_start_code(const uint8_t *p, const uint8_t *end, size_t *out_sc_len) {
    while (p + 3 <= end) {
        if (p[0] == 0x00u && p[1] == 0x00u) {
            if (p[2] == 0x01u) {
                *out_sc_len = 3u;
                return p;
            }
            if (p + 4 <= end && p[2] == 0x00u && p[3] == 0x01u) {
                *out_sc_len = 4u;
                return p;
            }
        }
        p++;
    }
    return NULL;
}

static void hs_scan_annexb_sps_pps(hicar_hisight_t *ctx, const uint8_t *buf, size_t len) {
    const uint8_t *cur = buf;
    const uint8_t *end = buf + len;
    const uint8_t *sps = NULL;
    size_t sps_len = 0u;
    const uint8_t *pps = NULL;
    size_t pps_len = 0u;

    size_t sc_len = 0u;
    const uint8_t *sc = hs_find_start_code(cur, end, &sc_len);
    while (sc) {
        const uint8_t *nal = sc + sc_len;
        size_t next_sc_len = 0u;
        const uint8_t *next_sc = hs_find_start_code(nal, end, &next_sc_len);
        size_t nlen = next_sc ? (size_t)(next_sc - nal) : (size_t)(end - nal);
        if (nlen > 0u) {
            uint8_t ntype = (uint8_t)(nal[0] & 0x1Fu);
            if (ntype == 7u) {
                sps = nal;
                sps_len = nlen;
            } else if (ntype == 8u) {
                pps = nal;
                pps_len = nlen;
            }
        }
        sc = next_sc;
        sc_len = next_sc_len;
    }

    if (sps && sps_len >= 4u) {
        uint32_t w = 0u, h = 0u;
        if (hicar_cluster_parse_sps_dimensions(sps, sps_len, &w, &h) &&
            w > 0u && w <= 8192u && h > 0u && h <= 8192u) {
            bool changed = false;
            hs_mutex_lock(&ctx->mu);
            if (ctx->decoder_w != (uint16_t)w || ctx->decoder_h != (uint16_t)h) {
                ctx->decoder_w = (uint16_t)w;
                ctx->decoder_h = (uint16_t)h;
                ctx->stats.decoder_w = (uint16_t)w;
                ctx->stats.decoder_h = (uint16_t)h;
                changed = true;
            }
            hs_mutex_unlock(&ctx->mu);

            if (changed) {
                HICAR_LOGI(HS_TAG, "H.264 SPS actual decoder size: %ux%u",
                           (unsigned)w, (unsigned)h);
                if (ctx->cfg.cluster_shm) {
                    hicar_cluster_shm_set_video_info(ctx->cfg.cluster_shm, w, h, ctx->cfg.fps);
                }
                if (ctx->cfg.on_video_size) {
                    ctx->cfg.on_video_size(ctx->cfg.user, (uint16_t)w, (uint16_t)h);
                }
            }
        }
    }

    if (ctx->cfg.cluster_shm && sps && pps) {
        hicar_cluster_shm_seed_sps_pps(ctx->cfg.cluster_shm, sps, sps_len, pps, pps_len);
    }
}

#ifdef _WIN32
static DWORD WINAPI hs_video_thread(LPVOID arg) {
#else
static void *hs_video_thread(void *arg) {
#endif
    hicar_hisight_t *ctx = (hicar_hisight_t *)arg;

    uint8_t key[16];
    hs_mutex_lock(&ctx->mu);
    memcpy(key, ctx->cfg.session_key, 16u);
    hs_sock_t vfd = ctx->video_fd;
    hs_mutex_unlock(&ctx->mu);

    hicar_hisight_vdep_t vdep;
    if (hicar_hisight_vdep_init(&vdep, key) != HICAR_OK) {
        return 0;
    }

    size_t rtp_cap = 256u * 1024u;
    size_t es_cap  = 256u * 1024u;
    uint8_t *rtp_buf = (uint8_t *)malloc(rtp_cap);
    uint8_t *es_buf  = (uint8_t *)malloc(es_cap);
    if (!rtp_buf || !es_buf) {
        free(rtp_buf);
        free(es_buf);
        hicar_hisight_vdep_free(&vdep);
        return 0;
    }

    uint64_t prev_jumps = 0u;
    while (!ctx->video_stop && !ctx->stop_req && vfd != HS_INVALID_SOCK) {
        uint8_t len4[4];
        int rc = hs_recv_exact(vfd, len4, 4u, &ctx->video_stop);
        if (rc != HICAR_OK) break;

        uint32_t rtp_len = hicar_rd_be32(len4);
        if (rtp_len < 12u || rtp_len > HICAR_HISIGHT_VIDEO_MAX_PKT) {
            HICAR_LOGW(HS_TAG, "Invalid video RTP frame length=%u", (unsigned)rtp_len);
            break;
        }
        if ((size_t)rtp_len > rtp_cap) {
            uint8_t *nb = (uint8_t *)realloc(rtp_buf, (size_t)rtp_len);
            if (!nb) break;
            rtp_buf = nb;
            rtp_cap = (size_t)rtp_len;
        }
        if ((size_t)rtp_len + 65536u > es_cap) {
            size_t new_es = (size_t)rtp_len + 65536u;
            if (new_es > HICAR_HISIGHT_VIDEO_MAX_PKT) new_es = HICAR_HISIGHT_VIDEO_MAX_PKT;
            uint8_t *nb = (uint8_t *)realloc(es_buf, new_es);
            if (!nb) break;
            es_buf = nb;
            es_cap = new_es;
        }

        rc = hs_recv_exact(vfd, rtp_buf, (size_t)rtp_len, &ctx->video_stop);
        if (rc != HICAR_OK) break;

        size_t es_len = 0u;
        uint64_t pts_us = 0u;
        int feed_rc = hicar_hisight_vdep_feed_rtp(&vdep, rtp_buf, (size_t)rtp_len,
                                                  es_buf, es_cap, &es_len, &pts_us);

        if (vdep.seq_jumps != prev_jumps) {
            prev_jumps = vdep.seq_jumps;
            if (ctx->cfg.nvdec) {
                hicar_nvdec_require_idr_sync(ctx->cfg.nvdec);
            }
        }

        if (feed_rc == HICAR_ERR_OVERFLOW) {
            /* Grow ES buffer if a multi-packet IDR exceeded current cap */
            size_t bigger = es_cap * 2u;
            if (bigger <= HICAR_HISIGHT_VIDEO_MAX_PKT) {
                uint8_t *nb = (uint8_t *)realloc(es_buf, bigger);
                if (nb) {
                    es_buf = nb;
                    es_cap = bigger;
                }
            }
            continue;
        }

        if (feed_rc == 1 && es_len > 0u) {
            hs_scan_annexb_sps_pps(ctx, es_buf, es_len);

            hs_mutex_lock(&ctx->mu);
            bool paused = ctx->paused;
            ctx->stats.rtp_pkts_rx     = vdep.rtp_pkts;
            ctx->stats.video_frames_out = vdep.frames_out;
            ctx->stats.video_bytes_out += es_len;
            ctx->stats.seq_wraps_64999 = vdep.seq_wraps_64999;
            ctx->stats.seq_jumps       = vdep.seq_jumps;
            ctx->stats.resync_drops    = vdep.resync_drops;
            hs_mutex_unlock(&ctx->mu);

            if (!paused) {
                if (ctx->cfg.nvdec) {
                    (void)hicar_nvdec_feed_h264(ctx->cfg.nvdec, es_buf, es_len, pts_us);
                }
                if (ctx->cfg.cluster_shm && hicar_cluster_shm_is_active(ctx->cfg.cluster_shm)) {
                    (void)hicar_cluster_shm_feed_bytes(ctx->cfg.cluster_shm, es_buf, es_len);
                    (void)hicar_cluster_shm_flush_au(ctx->cfg.cluster_shm);
                }
                if (ctx->cfg.on_video_frame) {
                    ctx->cfg.on_video_frame(ctx->cfg.user, es_buf, es_len, pts_us);
                }
            }
        } else {
            hs_mutex_lock(&ctx->mu);
            ctx->stats.rtp_pkts_rx     = vdep.rtp_pkts;
            ctx->stats.seq_wraps_64999 = vdep.seq_wraps_64999;
            ctx->stats.seq_jumps       = vdep.seq_jumps;
            ctx->stats.resync_drops    = vdep.resync_drops;
            hs_mutex_unlock(&ctx->mu);
        }
    }

    free(rtp_buf);
    free(es_buf);
    hicar_hisight_vdep_free(&vdep);

    hs_mutex_lock(&ctx->mu);
    ctx->stats.video_connected = false;
    hs_mutex_unlock(&ctx->mu);
    return 0;
}

static void hs_stop_video_and_uibc(hicar_hisight_t *ctx) {
    if (!ctx) return;

    hicar_hisight_uibc_release_all(ctx);

    ctx->video_stop = 1;
    hs_mutex_lock(&ctx->mu);
    if (ctx->video_fd != HS_INVALID_SOCK) {
        shutdown(ctx->video_fd, 2);
        HS_CLOSESOCK(ctx->video_fd);
        ctx->video_fd = HS_INVALID_SOCK;
    }
    ctx->stats.video_connected = false;
    hs_mutex_unlock(&ctx->mu);

#ifdef _WIN32
    if (ctx->video_th) {
        WaitForSingleObject(ctx->video_th, 3000);
        CloseHandle(ctx->video_th);
        ctx->video_th = NULL;
    }
#else
    if (ctx->video_th_valid) {
        pthread_join(ctx->video_th, NULL);
        ctx->video_th_valid = false;
    }
#endif

    hs_mutex_lock(&ctx->uibc_tx_mu);
    if (ctx->uibc_fd != HS_INVALID_SOCK) {
        HS_CLOSESOCK(ctx->uibc_fd);
        ctx->uibc_fd = HS_INVALID_SOCK;
    }
    hs_mutex_unlock(&ctx->uibc_tx_mu);

    hs_mutex_lock(&ctx->mu);
    ctx->streaming = false;
    ctx->stats.uibc_connected = false;
    ctx->stats.streaming = false;
    hs_mutex_unlock(&ctx->mu);
    ctx->video_stop = 0;
}

/* ============================================================================
 * 5. RTSP Control State Machine Thread
 * ============================================================================ */

static uint32_t hs_next_cseq(hicar_hisight_t *ctx) {
    hs_mutex_lock(&ctx->mu);
    uint32_t v = ++ctx->self_cseq;
    hs_mutex_unlock(&ctx->mu);
    return v;
}

static int hs_rtsp_send_text(hicar_hisight_t *ctx, const char *text, bool force_plain) {
    if (!ctx || !text) return HICAR_ERR_INVAL;
    size_t tlen = strlen(text);
    uint8_t *wire = (uint8_t *)malloc(4u + 16u + tlen + 16u);
    if (!wire) return HICAR_ERR_NOMEM;

    hs_mutex_lock(&ctx->rtsp_tx_mu);
    hs_sock_t fd = ctx->rtsp_fd;
    bool use_enc = (!force_plain) && ctx->rtsp_encrypted;
    uint8_t key[16];
    memcpy(key, ctx->cfg.session_key, 16u);

    int n = hicar_hisight_rtsp_encode(use_enc, key, NULL, (const uint8_t *)text, tlen,
                                      wire, 4u + 16u + tlen + 16u);
    int rc = (n > 0) ? hs_send_all(fd, wire, (size_t)n) : n;
    if (rc == HICAR_OK) {
        hs_mutex_lock(&ctx->mu);
        ctx->stats.rtsp_tx_msgs++;
        hs_mutex_unlock(&ctx->mu);
    }
    hs_mutex_unlock(&ctx->rtsp_tx_mu);

    free(wire);
    return rc;
}

static void hs_build_get_param_body(hicar_hisight_t *ctx, const char *req_body,
                                    char *out_body, size_t cap) {
    out_body[0] = '\0';
    size_t pos = 0u;
    if (!req_body || !req_body[0]) return;

    char copy[4096];
    snprintf(copy, sizeof(copy), "%s", req_body);
    char *p = copy;
    while (p && *p) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        hs_trim(p);
        /* Strip optional trailing ':' */
        size_t plen = strlen(p);
        if (plen > 0u && p[plen - 1u] == ':') {
            p[--plen] = '\0';
            hs_trim(p);
        }

        if (p[0] != '\0') {
            int n = 0;
            if (hs_strcasecmp(p, "his_version") == 0) {
                n = snprintf(out_body + pos, cap - pos, "his_version: 1.1\r\n");
            } else if (hs_strcasecmp(p, "his_video_formats") == 0) {
                n = snprintf(out_body + pos, cap - pos,
                             "his_video_formats: codecs %u;fps %u;dpi %u;scr-w %u;scr-h %u;width %u;height %u\r\n",
                             (unsigned)ctx->cfg.codecs, (unsigned)ctx->cfg.fps, (unsigned)ctx->cfg.dpi,
                             (unsigned)ctx->cfg.screen_w, (unsigned)ctx->cfg.screen_h,
                             (unsigned)ctx->cfg.video_w, (unsigned)ctx->cfg.video_h);
            } else if (hs_strcasecmp(p, "his_feature") == 0) {
                n = snprintf(out_body + pos, cap - pos, "his_feature: input_feature_set=;\r\n");
            } else if (hs_strcasecmp(p, "his_device_type") == 0) {
                n = snprintf(out_body + pos, cap - pos, "his_device_type: device_type 4;subtype 0;\r\n");
            } else if (hs_strcasecmp(p, "his_uibc_capability") == 0) {
                /* PITFALL 18: MUST ALWAYS declare his_uibc_capability! */
                n = snprintf(out_body + pos, cap - pos,
                             "his_uibc_capability: input_category_list=GENERIC;"
                             "generic_cap_list=left_point_down, left_point_up, left_move, "
                             "left_key_down, left_key_up;\r\n");
            }
            if (n > 0 && pos + (size_t)n < cap) {
                pos += (size_t)n;
            }
        }
        p = eol ? (eol + 1) : NULL;
    }
}

static bool hs_handle_rtsp_msg(hicar_hisight_t *ctx, const hs_rtsp_msg_t *msg) {
    char date[40];
    (void)hicar_hisight_format_date(date, sizeof(date));

    const char *cseq_hdr = hs_msg_get_hdr(msg, "CSeq"); /* Case-insensitive: matches Cseq/CSeq */
    const char *cseq = cseq_hdr ? cseq_hdr : "1";
    uint32_t cseq_num = (uint32_t)strtoul(cseq, NULL, 10);

    if (msg->is_response) {
        if (msg->status_code == 200) {
            const char *tr = hs_msg_get_hdr(msg, "Transport");
            if (tr && (cseq_num == ctx->setup_cseq || strstr(tr, "server_port=") != NULL)) {
                int vport = hs_parse_transport_port(tr, "server_port");
                int uport = hs_parse_transport_port(tr, "remotectl_port");
                if (vport <= 0) {
                    HICAR_LOGW(HS_TAG, "SETUP 200 OK missing server_port in Transport: %s", tr);
                    return true;
                }

                /* CRITICAL SECTION 5.1 ORDER:
                 * 1. Connect Video TCP FIRST
                 * 2. Connect UIBC TCP SECOND (if remotectl_port > 0)
                 * 3. Send RTSP PLAY LAST! */
                hs_sock_t vfd = hs_tcp_connect(ctx->phone_ip, (uint16_t)vport, 5000, &ctx->stop_req);
                if (vfd == HS_INVALID_SOCK) {
                    HICAR_LOGE(HS_TAG, "Failed to connect Video TCP %s:%d", ctx->phone_ip, vport);
                    return false;
                }

                hs_sock_t ufd = HS_INVALID_SOCK;
                if (uport > 0) {
                    ufd = hs_tcp_connect(ctx->phone_ip, (uint16_t)uport, 5000, &ctx->stop_req);
                    if (ufd == HS_INVALID_SOCK) {
                        HICAR_LOGW(HS_TAG, "Failed to connect UIBC TCP %s:%d (continuing video-only)",
                                   ctx->phone_ip, uport);
                    }
                }

                hs_mutex_lock(&ctx->uibc_tx_mu);
                ctx->uibc_fd = ufd;
                hs_mutex_unlock(&ctx->uibc_tx_mu);

                hs_mutex_lock(&ctx->mu);
                ctx->video_fd = vfd;
                ctx->video_port = (uint16_t)vport;
                ctx->uibc_port = (uint16_t)uport;
                ctx->video_stop = 0;
                ctx->stats.video_port = (uint16_t)vport;
                ctx->stats.uibc_port = (uint16_t)uport;
                ctx->stats.video_connected = true;
                ctx->stats.uibc_connected = (ufd != HS_INVALID_SOCK);
                if (!ctx->uibc_cap_negotiated && ufd != HS_INVALID_SOCK) {
                    ctx->uibc_touch_allowed = true;
                    ctx->uibc_key_allowed = true;
                    ctx->stats.uibc_touch_allowed = true;
                    ctx->stats.uibc_key_allowed = true;
                }
                hs_mutex_unlock(&ctx->mu);

                /* Start Video RX thread before sending PLAY */
#ifdef _WIN32
                ctx->video_th = CreateThread(NULL, 0, hs_video_thread, ctx, 0, NULL);
#else
                if (pthread_create(&ctx->video_th, NULL, hs_video_thread, ctx) == 0) {
                    ctx->video_th_valid = true;
                }
#endif

                uint32_t play_cseq = hs_next_cseq(ctx);
                ctx->play_cseq = play_cseq;
                char play[256];
                snprintf(play, sizeof(play),
                         "PLAY * RTSP/1.0\r\n"
                         "CSeq: %u\r\n"
                         "Transport: RTP/AVP/UDP;unicast;client_port=-1\r\n"
                         "\r\n",
                         (unsigned)play_cseq);
                (void)hs_rtsp_send_text(ctx, play, false);

                hs_mutex_lock(&ctx->mu);
                ctx->streaming = true;
                ctx->stats.streaming = true;
                bool uibc_ok = (ufd != HS_INVALID_SOCK);
                hs_mutex_unlock(&ctx->mu);

                HICAR_LOGI(HS_TAG, "Connected Video(%d) + UIBC(%d) -> RTSP PLAY sent",
                           vport, uport);
                if (ctx->cfg.on_state) {
                    ctx->cfg.on_state(ctx->cfg.user, true, uibc_ok);
                }
            }
        }
        return true;
    }

    /* 1. Phone ANNOUNCE (plaintext encryption confirmation) -> reply plaintext 200 OK THEN flip CTR! */
    if (hs_strcasecmp(msg->method, "ANNOUNCE") == 0 && !ctx->rtsp_encrypted) {
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "RTSP/1.0 200 OK\r\n"
                 "Date: %s\r\n"
                 "Cseq: %s\r\n"
                 "\r\n",
                 date, cseq);
        if (hs_rtsp_send_text(ctx, resp, true) != HICAR_OK) {
            return false;
        }
        hs_mutex_lock(&ctx->rtsp_tx_mu);
        hs_mutex_lock(&ctx->mu);
        ctx->rtsp_encrypted = true;
        ctx->stats.rtsp_encrypted = true;
        hs_mutex_unlock(&ctx->mu);
        hs_mutex_unlock(&ctx->rtsp_tx_mu);
        HICAR_LOGI(HS_TAG, "HiSight RTSP switched to AES-128-CTR");
        return true;
    }

    /* 2. Phone OPTIONS -> 200 OK with Public + Car OPTIONS with Require: hisight1.1 */
    if (hs_strcasecmp(msg->method, "OPTIONS") == 0) {
        char resp[256];
        snprintf(resp, sizeof(resp),
                 "RTSP/1.0 200 OK\r\n"
                 "Date: %s\r\n"
                 "Cseq: %s\r\n"
                 "Public: hisight1.1, GET_PARAMETER, SET_PARAMETER\r\n"
                 "\r\n",
                 date, cseq);
        (void)hs_rtsp_send_text(ctx, resp, false);

        uint32_t ocseq = hs_next_cseq(ctx);
        char opt[256];
        snprintf(opt, sizeof(opt),
                 "OPTIONS * RTSP/1.0\r\n"
                 "Date: %s\r\n"
                 "Cseq: %u\r\n"
                 "Require: hisight1.1\r\n"
                 "\r\n",
                 date, (unsigned)ocseq);
        (void)hs_rtsp_send_text(ctx, opt, false);
        return true;
    }

    /* 3. Phone GET_PARAMETER -> reply in exact queried order (NO Date: header per §5.2 item 5!) */
    if (hs_strcasecmp(msg->method, "GET_PARAMETER") == 0) {
        char body[2048];
        hs_build_get_param_body(ctx, msg->body, body, sizeof(body));
        size_t blen = strlen(body);

        char resp[2560];
        if (blen > 0u) {
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\n"
                     "Cseq: %s\r\n"
                     "Content-Type: text/parameters\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n"
                     "%s",
                     cseq, blen, body);
        } else {
            snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\n"
                     "Cseq: %s\r\n"
                     "\r\n",
                     cseq);
        }
        (void)hs_rtsp_send_text(ctx, resp, false);
        return true;
    }

    /* 4. Phone SET_PARAMETER -> parse capabilities & trigger, ALWAYS reply 200 OK! */
    if (hs_strcasecmp(msg->method, "SET_PARAMETER") == 0) {
        bool trig_setup = false;
        bool trig_teardown = false;

        char copy[4096];
        snprintf(copy, sizeof(copy), "%s", msg->body);
        char *p = copy;
        while (p && *p) {
            char *eol = strchr(p, '\n');
            if (eol) *eol = '\0';
            hs_trim(p);

            if (hs_strncasecmp(p, "his_uibc_capability:", 20u) == 0) {
                const char *v = p + 20u;
                bool t_ok = (strstr(v, "left_point_down") != NULL &&
                             strstr(v, "left_point_up") != NULL &&
                             strstr(v, "left_move") != NULL);
                bool k_ok = (strstr(v, "left_key_down") != NULL &&
                             strstr(v, "left_key_up") != NULL);
                bool txt_ok = (strstr(v, "input_content") != NULL);
                hs_mutex_lock(&ctx->mu);
                ctx->uibc_cap_negotiated = true;
                ctx->uibc_touch_allowed = t_ok;
                ctx->uibc_key_allowed = k_ok;
                ctx->uibc_text_allowed = txt_ok;
                ctx->stats.uibc_touch_allowed = t_ok;
                ctx->stats.uibc_key_allowed = k_ok;
                hs_mutex_unlock(&ctx->mu);
                HICAR_LOGI(HS_TAG, "UIBC cap negotiated: touch=%d key=%d text=%d",
                           t_ok ? 1 : 0, k_ok ? 1 : 0, txt_ok ? 1 : 0);
            } else if (strstr(p, "source_device_type 7") != NULL) {
                hs_mutex_lock(&ctx->mu);
                ctx->uibc_ext_keys_allowed = true;
                ctx->stats.uibc_ext_keys_allowed = true;
                hs_mutex_unlock(&ctx->mu);
            } else if (hs_strncasecmp(p, "his_video_formats:", 18u) == 0) {
                const char *wp = strstr(p, "width ");
                const char *hp = strstr(p, "height ");
                int w = wp ? atoi(wp + 6) : 0;
                int h = hp ? atoi(hp + 7) : 0;
                if (w > 0 && w <= 8192 && h > 0 && h <= 8192) {
                    hs_mutex_lock(&ctx->mu);
                    ctx->decoder_w = (uint16_t)w;
                    ctx->decoder_h = (uint16_t)h;
                    ctx->stats.decoder_w = (uint16_t)w;
                    ctx->stats.decoder_h = (uint16_t)h;
                    hs_mutex_unlock(&ctx->mu);
                }
            } else if (hs_strncasecmp(p, "his_trigger_method:", 19u) == 0) {
                char *v = p + 19u;
                hs_trim(v);
                if (hs_strcasecmp(v, "SETUP") == 0) {
                    trig_setup = true;
                } else if (hs_strcasecmp(v, "TEARDOWN") == 0) {
                    trig_teardown = true;
                }
            }
            p = eol ? (eol + 1) : NULL;
        }

        char resp[256];
        snprintf(resp, sizeof(resp),
                 "RTSP/1.0 200 OK\r\n"
                 "Date: %s\r\n"
                 "Cseq: %s\r\n"
                 "\r\n",
                 date, cseq);
        (void)hs_rtsp_send_text(ctx, resp, false);

        if (trig_setup) {
            uint32_t scseq = hs_next_cseq(ctx);
            ctx->setup_cseq = scseq;
            char setup[256];
            snprintf(setup, sizeof(setup),
                     "SETUP * RTSP/1.0\r\n"
                     "CSeq: %u\r\n"
                     "Transport: RTP/AVP/UDP;unicast;client_port=0\r\n"
                     "\r\n",
                     (unsigned)scseq);
            (void)hs_rtsp_send_text(ctx, setup, false);
        } else if (trig_teardown) {
            hs_stop_video_and_uibc(ctx);
            uint32_t tcseq = hs_next_cseq(ctx);
            char td[128];
            snprintf(td, sizeof(td), "TEARDOWN  RTSP/1.0\r\nCSeq: %u\r\n\r\n", (unsigned)tcseq);
            (void)hs_rtsp_send_text(ctx, td, false);
            return false;
        }
        return true;
    }

    /* Unknown method -> fault-tolerant 200 OK (Pitfall 16) */
    char resp[256];
    snprintf(resp, sizeof(resp),
             "RTSP/1.0 200 OK\r\n"
             "Date: %s\r\n"
             "Cseq: %s\r\n"
             "\r\n",
             date, cseq);
    (void)hs_rtsp_send_text(ctx, resp, false);
    return true;
}

#ifdef _WIN32
static DWORD WINAPI hs_rtsp_thread(LPVOID arg) {
#else
static void *hs_rtsp_thread(void *arg) {
#endif
    hicar_hisight_t *ctx = (hicar_hisight_t *)arg;
    uint8_t *rx_buf    = (uint8_t *)malloc(HS_RTSP_BUF_CAP);
    uint8_t *plain_buf = (uint8_t *)malloc(HS_RTSP_BUF_CAP);
    if (!rx_buf || !plain_buf) {
        free(rx_buf);
        free(plain_buf);
        return 0;
    }

    hs_sock_t rfd = hs_tcp_connect(ctx->phone_ip, ctx->rtsp_port, 5000, &ctx->stop_req);
    if (rfd == HS_INVALID_SOCK) {
        HICAR_LOGE(HS_TAG, "Failed to connect HiSight RTSP %s:%u",
                   ctx->phone_ip, (unsigned)ctx->rtsp_port);
        goto cleanup;
    }

    hs_mutex_lock(&ctx->rtsp_tx_mu);
    hs_mutex_lock(&ctx->mu);
    ctx->rtsp_fd = rfd;
    ctx->rtsp_encrypted = false;
    ctx->self_cseq = 1u;
    ctx->stats.rtsp_encrypted = false;
    hs_mutex_unlock(&ctx->mu);
    hs_mutex_unlock(&ctx->rtsp_tx_mu);

    /* Step 1: Send plaintext ANNOUNCE (CSeq: 1, Content-Length: 55 exact!) */
    static const char INIT_ANNOUNCE[] =
        "ANNOUNCE * RTSP/1.0\r\n"
        "CSeq: 1\r\n"
        "Content-Type: text/parameters\r\n"
        "Content-Length: 55\r\n"
        "\r\n"
        "encrypt_description: encrypt_list=aes128ctr;version=1\r\n";
    if (hs_rtsp_send_text(ctx, INIT_ANNOUNCE, true) != HICAR_OK) {
        goto cleanup;
    }

    size_t rx_len = 0u;
    while (!ctx->stop_req) {
        int rc = hs_sock_wait_readable(rfd, 50);
        if (rc == 0) continue;
        if (rc < 0) break;

        if (rx_len >= HS_RTSP_BUF_CAP) break;
        int n = (int)recv(rfd, (char *)(rx_buf + rx_len), (int)(HS_RTSP_BUF_CAP - rx_len), 0);
        if (n <= 0) break;
        rx_len += (size_t)n;

        while (rx_len >= 4u && !ctx->stop_req) {
            bool is_enc;
            uint8_t key[16];
            hs_mutex_lock(&ctx->mu);
            is_enc = ctx->rtsp_encrypted;
            memcpy(key, ctx->cfg.session_key, 16u);
            hs_mutex_unlock(&ctx->mu);

            size_t plen = 0u, consumed = 0u;
            int drc = hicar_hisight_rtsp_decode(rx_buf, rx_len, is_enc, key,
                                                plain_buf, HS_RTSP_BUF_CAP - 1u,
                                                &plen, &consumed);
            if (drc == HICAR_ERR_AGAIN) break;
            if (drc != HICAR_OK) {
                HICAR_LOGW(HS_TAG, "RTSP decode error: %s", hicar_err_str(drc));
                goto cleanup;
            }
            plain_buf[plen] = '\0';

            hs_mutex_lock(&ctx->mu);
            ctx->stats.rtsp_rx_msgs++;
            hs_mutex_unlock(&ctx->mu);

            hs_rtsp_msg_t msg;
            if (hs_parse_rtsp_msg(plain_buf, plen, &msg)) {
                if (!hs_handle_rtsp_msg(ctx, &msg)) {
                    goto cleanup;
                }
            }

            if (consumed < rx_len) {
                memmove(rx_buf, rx_buf + consumed, rx_len - consumed);
            }
            rx_len -= consumed;
        }
    }

cleanup:
    hs_stop_video_and_uibc(ctx);

    hs_mutex_lock(&ctx->rtsp_tx_mu);
    if (ctx->rtsp_fd != HS_INVALID_SOCK) {
        HS_CLOSESOCK(ctx->rtsp_fd);
        ctx->rtsp_fd = HS_INVALID_SOCK;
    }
    hs_mutex_unlock(&ctx->rtsp_tx_mu);

    hs_mutex_lock(&ctx->mu);
    ctx->running = false;
    ctx->rtsp_encrypted = false;
    ctx->streaming = false;
    ctx->stats.running = false;
    ctx->stats.rtsp_encrypted = false;
    ctx->stats.streaming = false;
    hs_mutex_unlock(&ctx->mu);

    if (ctx->cfg.on_state) {
        ctx->cfg.on_state(ctx->cfg.user, false, false);
    }

    free(rx_buf);
    free(plain_buf);
    return 0;
}

/* ============================================================================
 * 6. UIBC Live Senders & Coordinate Mapping
 * ============================================================================ */

static int hs_uibc_send_body_locked(hicar_hisight_t *ctx, uint8_t cat,
                                    const uint8_t *body, size_t body_len) {
    if (ctx->uibc_fd == HS_INVALID_SOCK) return HICAR_ERR_AGAIN;

    uint8_t key[16];
    hs_mutex_lock(&ctx->mu);
    memcpy(key, ctx->cfg.session_key, 16u);
    hs_mutex_unlock(&ctx->mu);

    uint8_t pkt[1100];
    int n = hicar_uibc_seal_packet(key, NULL, cat, body, body_len, pkt, sizeof(pkt));
    if (n < 0) return n;
    return hs_send_all(ctx->uibc_fd, pkt, (size_t)n);
}

int hicar_hisight_send_touch(hicar_hisight_t *ctx, uint8_t action,
                             const hicar_uibc_point_t *points, size_t count) {
    if (!ctx || !points || count == 0u || count > HICAR_UIBC_MAX_POINTS) {
        return HICAR_ERR_INVAL;
    }
    if (action == HICAR_UIBC_ACT_TOUCH_UP && count != 1u) {
        return HICAR_ERR_INVAL;
    }

    hs_mutex_lock(&ctx->mu);
    bool allowed = ctx->uibc_touch_allowed;
    uint16_t dw = ctx->decoder_w ? ctx->decoder_w : HICAR_DEFAULT_VIDEO_W;
    uint16_t dh = ctx->decoder_h ? ctx->decoder_h : HICAR_DEFAULT_VIDEO_H;
    hs_mutex_unlock(&ctx->mu);

    if (!allowed) return HICAR_ERR_UNSUPPORTED;

    /* Clamp coordinates to actual decoder output bounds [0, dw-1] x [0, dh-1] */
    hicar_uibc_point_t clamped[HICAR_UIBC_MAX_POINTS];
    for (size_t i = 0u; i < count; i++) {
        clamped[i].id = points[i].id;
        clamped[i].x  = (points[i].x >= dw) ? (uint16_t)(dw - 1u) : points[i].x;
        clamped[i].y  = (points[i].y >= dh) ? (uint16_t)(dh - 1u) : points[i].y;
    }

    uint8_t body[64];
    int blen = hicar_uibc_encode_touch_body(action, clamped, count, body, sizeof(body));
    if (blen < 0) return blen;

    hs_mutex_lock(&ctx->uibc_tx_mu);
    int rc = hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, (size_t)blen);
    if (rc == HICAR_OK) {
        if (action == HICAR_UIBC_ACT_TOUCH_UP) {
            ctx->active_pt_count = 0u;
        } else {
            memcpy(ctx->active_pts, clamped, count * sizeof(hicar_uibc_point_t));
            ctx->active_pt_count = count;
        }
        hs_mutex_lock(&ctx->mu);
        ctx->stats.uibc_touch_tx++;
        hs_mutex_unlock(&ctx->mu);
    }
    hs_mutex_unlock(&ctx->uibc_tx_mu);
    return rc;
}

int hicar_hisight_send_key(hicar_hisight_t *ctx, uint8_t action,
                           uint16_t keycode, uint32_t meta_state) {
    if (!ctx) return HICAR_ERR_INVAL;
    if (action != HICAR_UIBC_ACT_KEY_DOWN && action != HICAR_UIBC_ACT_KEY_UP) {
        return HICAR_ERR_INVAL;
    }

    hs_mutex_lock(&ctx->mu);
    bool allowed = ctx->uibc_key_allowed;
    bool ext_ok  = ctx->uibc_ext_keys_allowed;
    hs_mutex_unlock(&ctx->mu);

    if (!allowed) return HICAR_ERR_UNSUPPORTED;
    if (!ext_ok) {
        if (!hicar_uibc_is_basic_keycode(keycode)) {
            return HICAR_ERR_UNSUPPORTED;
        }
        meta_state = 0u;
    }

    uint8_t body[12];
    int rc;

    hs_mutex_lock(&ctx->uibc_tx_mu);
    if (action == HICAR_UIBC_ACT_KEY_DOWN) {
        /* Anti-stuck guard: if key is already pressed, send KEY_UP first */
        for (size_t i = 0u; i < ctx->pressed_key_count; i++) {
            if (ctx->pressed_keys[i] == keycode) {
                (void)hicar_uibc_encode_key_body(HICAR_UIBC_ACT_KEY_UP, keycode, 0u, body);
                (void)hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, 12u);
                memmove(&ctx->pressed_keys[i], &ctx->pressed_keys[i + 1u],
                        (ctx->pressed_key_count - i - 1u) * sizeof(uint16_t));
                ctx->pressed_key_count--;
                break;
            }
        }
    }

    (void)hicar_uibc_encode_key_body(action, keycode, meta_state, body);
    rc = hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, 12u);
    if (rc == HICAR_OK) {
        if (action == HICAR_UIBC_ACT_KEY_DOWN) {
            if (ctx->pressed_key_count < HS_MAX_PRESSED_KEYS) {
                ctx->pressed_keys[ctx->pressed_key_count++] = keycode;
            }
        } else {
            for (size_t i = 0u; i < ctx->pressed_key_count; i++) {
                if (ctx->pressed_keys[i] == keycode) {
                    memmove(&ctx->pressed_keys[i], &ctx->pressed_keys[i + 1u],
                            (ctx->pressed_key_count - i - 1u) * sizeof(uint16_t));
                    ctx->pressed_key_count--;
                    break;
                }
            }
        }
        hs_mutex_lock(&ctx->mu);
        ctx->stats.uibc_key_tx++;
        hs_mutex_unlock(&ctx->mu);
    }
    hs_mutex_unlock(&ctx->uibc_tx_mu);
    return rc;
}

int hicar_hisight_send_key_click(hicar_hisight_t *ctx, uint16_t keycode) {
    int rc = hicar_hisight_send_key(ctx, HICAR_UIBC_ACT_KEY_DOWN, keycode, 0u);
    if (rc != HICAR_OK) return rc;
    return hicar_hisight_send_key(ctx, HICAR_UIBC_ACT_KEY_UP, keycode, 0u);
}

int hicar_hisight_send_text(hicar_hisight_t *ctx, const char *utf8_text) {
    if (!ctx || !utf8_text) return HICAR_ERR_INVAL;
    hs_mutex_lock(&ctx->mu);
    bool allowed = ctx->uibc_text_allowed;
    hs_mutex_unlock(&ctx->mu);
    if (!allowed) return HICAR_ERR_UNSUPPORTED;

    uint8_t body[512];
    int blen = hicar_uibc_encode_text_body(utf8_text, body, sizeof(body));
    if (blen < 0) return blen;

    hs_mutex_lock(&ctx->uibc_tx_mu);
    int rc = hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_VENDOR, body, (size_t)blen);
    if (rc == HICAR_OK) {
        hs_mutex_lock(&ctx->mu);
        ctx->stats.uibc_text_tx++;
        hs_mutex_unlock(&ctx->mu);
    }
    hs_mutex_unlock(&ctx->uibc_tx_mu);
    return rc;
}

void hicar_hisight_uibc_release_all(hicar_hisight_t *ctx) {
    if (!ctx) return;
    hs_mutex_lock(&ctx->uibc_tx_mu);
    if (ctx->uibc_fd != HS_INVALID_SOCK) {
        uint8_t body[64];
        if (ctx->active_pt_count > 1u) {
            /* Step down multi-touch to 1 point via MOVE before sending legal 1-point UP */
            int blen = hicar_uibc_encode_touch_body(HICAR_UIBC_ACT_TOUCH_MOVE,
                                                    &ctx->active_pts[0], 1u, body, sizeof(body));
            if (blen > 0) {
                (void)hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, (size_t)blen);
            }
        }
        if (ctx->active_pt_count >= 1u) {
            int blen = hicar_uibc_encode_touch_body(HICAR_UIBC_ACT_TOUCH_UP,
                                                    &ctx->active_pts[0], 1u, body, sizeof(body));
            if (blen > 0) {
                (void)hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, (size_t)blen);
            }
            ctx->active_pt_count = 0u;
        }
        while (ctx->pressed_key_count > 0u) {
            uint16_t kc = ctx->pressed_keys[--ctx->pressed_key_count];
            (void)hicar_uibc_encode_key_body(HICAR_UIBC_ACT_KEY_UP, kc, 0u, body);
            (void)hs_uibc_send_body_locked(ctx, HICAR_UIBC_CAT_GENERIC, body, 12u);
        }
    } else {
        ctx->active_pt_count = 0u;
        ctx->pressed_key_count = 0u;
    }
    hs_mutex_unlock(&ctx->uibc_tx_mu);
}

void hicar_hisight_map_touch_xy(const hicar_hisight_t *ctx,
                                int src_x, int src_y, int src_w, int src_h,
                                uint16_t *out_x, uint16_t *out_y) {
    uint16_t dw = HICAR_DEFAULT_VIDEO_W;
    uint16_t dh = HICAR_DEFAULT_VIDEO_H;
    if (ctx) {
        hicar_hisight_get_decoder_size(ctx, &dw, &dh);
    }
    if (src_w <= 0) src_w = (int)dw;
    if (src_h <= 0) src_h = (int)dh;

    if (src_x < 0) src_x = 0;
    if (src_x >= src_w) src_x = src_w - 1;
    if (src_y < 0) src_y = 0;
    if (src_y >= src_h) src_y = src_h - 1;

    uint32_t mx = ((uint32_t)src_x * (uint32_t)dw) / (uint32_t)src_w;
    uint32_t my = ((uint32_t)src_y * (uint32_t)dh) / (uint32_t)src_h;
    if (mx >= dw) mx = (uint32_t)(dw - 1u);
    if (my >= dh) my = (uint32_t)(dh - 1u);

    if (out_x) *out_x = (uint16_t)mx;
    if (out_y) *out_y = (uint16_t)my;
}

/* ============================================================================
 * 7. Public Lifecycle API
 * ============================================================================ */

void hicar_hisight_config_init_defaults(hicar_hisight_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->video_w  = HICAR_DEFAULT_VIDEO_W;
    cfg->video_h  = HICAR_DEFAULT_VIDEO_H;
    cfg->screen_w = HICAR_DEFAULT_VIDEO_W;
    cfg->screen_h = HICAR_DEFAULT_VIDEO_H;
    cfg->dpi      = HICAR_DEFAULT_DPI;
    cfg->fps      = HICAR_DEFAULT_FPS;
    cfg->codecs   = 1u;
}

hicar_hisight_t *hicar_hisight_create(const hicar_hisight_config_t *cfg) {
    hicar_hisight_t *ctx = (hicar_hisight_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        hicar_hisight_config_init_defaults(&ctx->cfg);
    }
    if (ctx->cfg.video_w == 0u)  ctx->cfg.video_w  = HICAR_DEFAULT_VIDEO_W;
    if (ctx->cfg.video_h == 0u)  ctx->cfg.video_h  = HICAR_DEFAULT_VIDEO_H;
    if (ctx->cfg.screen_w == 0u) ctx->cfg.screen_w = ctx->cfg.video_w;
    if (ctx->cfg.screen_h == 0u) ctx->cfg.screen_h = ctx->cfg.video_h;
    if (ctx->cfg.dpi == 0u)      ctx->cfg.dpi      = HICAR_DEFAULT_DPI;
    if (ctx->cfg.fps == 0u)      ctx->cfg.fps      = HICAR_DEFAULT_FPS;
    if (ctx->cfg.codecs == 0u)   ctx->cfg.codecs   = 1u;

    ctx->decoder_w = ctx->cfg.video_w;
    ctx->decoder_h = ctx->cfg.video_h;
    ctx->stats.decoder_w = ctx->decoder_w;
    ctx->stats.decoder_h = ctx->decoder_h;

    hs_mutex_init(&ctx->mu);
    hs_mutex_init(&ctx->rtsp_tx_mu);
    hs_mutex_init(&ctx->uibc_tx_mu);

    ctx->rtsp_fd  = HS_INVALID_SOCK;
    ctx->video_fd = HS_INVALID_SOCK;
    ctx->uibc_fd  = HS_INVALID_SOCK;
    return ctx;
}

void hicar_hisight_destroy(hicar_hisight_t *ctx) {
    if (!ctx) return;
    hicar_hisight_stop(ctx);
    hs_mutex_destroy(&ctx->uibc_tx_mu);
    hs_mutex_destroy(&ctx->rtsp_tx_mu);
    hs_mutex_destroy(&ctx->mu);
    free(ctx);
}

int hicar_hisight_set_session_key(hicar_hisight_t *ctx, const uint8_t key[16]) {
    if (!ctx || !key) return HICAR_ERR_INVAL;
    hs_mutex_lock(&ctx->rtsp_tx_mu);
    hs_mutex_lock(&ctx->mu);
    memcpy(ctx->cfg.session_key, key, 16u);
    hs_mutex_unlock(&ctx->mu);
    hs_mutex_unlock(&ctx->rtsp_tx_mu);
    return HICAR_OK;
}

int hicar_hisight_start(hicar_hisight_t *ctx, const char *phone_ip, uint16_t rtsp_port) {
    if (!ctx || !phone_ip || !phone_ip[0] || rtsp_port == 0u) return HICAR_ERR_INVAL;
    hicar_hisight_stop(ctx);

    hs_mutex_lock(&ctx->mu);
    ctx->stop_req = 0;
    ctx->video_stop = 0;
    ctx->running = true;
    ctx->rtsp_encrypted = false;
    ctx->streaming = false;
    ctx->uibc_cap_negotiated = false;
    ctx->uibc_touch_allowed = false;
    ctx->uibc_key_allowed = false;
    ctx->uibc_text_allowed = false;
    ctx->uibc_ext_keys_allowed = false;
    snprintf(ctx->phone_ip, sizeof(ctx->phone_ip), "%s", phone_ip);
    ctx->rtsp_port = rtsp_port;
    ctx->video_port = 0u;
    ctx->uibc_port = 0u;
    ctx->decoder_w = ctx->cfg.video_w;
    ctx->decoder_h = ctx->cfg.video_h;
    ctx->stats.running = true;
    ctx->stats.rtsp_port = rtsp_port;
    ctx->stats.decoder_w = ctx->decoder_w;
    ctx->stats.decoder_h = ctx->decoder_h;
    snprintf(ctx->stats.phone_ip, sizeof(ctx->stats.phone_ip), "%s", phone_ip);
    hs_mutex_unlock(&ctx->mu);

#ifdef _WIN32
    ctx->rtsp_th = CreateThread(NULL, 0, hs_rtsp_thread, ctx, 0, NULL);
    if (!ctx->rtsp_th) {
        hicar_hisight_stop(ctx);
        return HICAR_ERR_IO;
    }
#else
    if (pthread_create(&ctx->rtsp_th, NULL, hs_rtsp_thread, ctx) != 0) {
        hicar_hisight_stop(ctx);
        return HICAR_ERR_IO;
    }
    ctx->rtsp_th_valid = true;
#endif

    HICAR_LOGI(HS_TAG, "Starting HiSight client -> %s:%u", phone_ip, (unsigned)rtsp_port);
    return HICAR_OK;
}

void hicar_hisight_stop(hicar_hisight_t *ctx) {
    if (!ctx) return;

    /* Gracefully release held touches/keys and send RTSP TEARDOWN if encrypted & connected */
    hicar_hisight_uibc_release_all(ctx);
    if (ctx->rtsp_encrypted && ctx->rtsp_fd != HS_INVALID_SOCK) {
        uint32_t tcseq = hs_next_cseq(ctx);
        char td[128];
        snprintf(td, sizeof(td), "TEARDOWN  RTSP/1.0\r\nCSeq: %u\r\n\r\n", (unsigned)tcseq);
        (void)hs_rtsp_send_text(ctx, td, false);
    }

    ctx->stop_req = 1;
    ctx->video_stop = 1;

    hs_mutex_lock(&ctx->rtsp_tx_mu);
    if (ctx->rtsp_fd != HS_INVALID_SOCK) {
        shutdown(ctx->rtsp_fd, 2);
    }
    hs_mutex_unlock(&ctx->rtsp_tx_mu);

#ifdef _WIN32
    if (ctx->rtsp_th) {
        WaitForSingleObject(ctx->rtsp_th, 4000);
        CloseHandle(ctx->rtsp_th);
        ctx->rtsp_th = NULL;
    }
#else
    if (ctx->rtsp_th_valid) {
        pthread_join(ctx->rtsp_th, NULL);
        ctx->rtsp_th_valid = false;
    }
#endif

    hs_stop_video_and_uibc(ctx);

    hs_mutex_lock(&ctx->mu);
    ctx->running = false;
    ctx->stats.running = false;
    hs_mutex_unlock(&ctx->mu);
}

void hicar_hisight_set_paused(hicar_hisight_t *ctx, bool paused) {
    if (!ctx) return;
    hs_mutex_lock(&ctx->mu);
    bool prev = ctx->paused;
    ctx->paused = paused;
    ctx->stats.paused = paused;
    hs_mutex_unlock(&ctx->mu);

    if (paused && !prev) {
        hicar_hisight_uibc_release_all(ctx);
    } else if (!paused && prev && ctx->cfg.nvdec) {
        hicar_nvdec_require_idr_sync(ctx->cfg.nvdec);
    }
}

bool hicar_hisight_is_paused(const hicar_hisight_t *ctx) {
    if (!ctx) return false;
    hicar_hisight_t *m = (hicar_hisight_t *)ctx;
    hs_mutex_lock(&m->mu);
    bool p = m->paused;
    hs_mutex_unlock(&m->mu);
    return p;
}

void hicar_hisight_get_stats(const hicar_hisight_t *ctx, hicar_hisight_stats_t *out) {
    if (!ctx || !out) return;
    hicar_hisight_t *m = (hicar_hisight_t *)ctx;
    hs_mutex_lock(&m->mu);
    *out = m->stats;
    hs_mutex_unlock(&m->mu);
}

void hicar_hisight_get_decoder_size(const hicar_hisight_t *ctx, uint16_t *out_w, uint16_t *out_h) {
    if (!ctx) return;
    hicar_hisight_t *m = (hicar_hisight_t *)ctx;
    hs_mutex_lock(&m->mu);
    if (out_w) *out_w = m->decoder_w;
    if (out_h) *out_h = m->decoder_h;
    hs_mutex_unlock(&m->mu);
}

/* ============================================================================
 * 8. QNX /tmp Flat Bridge Flag Lifecycle (VWHicarBridge.jar [16,59] & INTERCEPT)
 * ============================================================================ */

static void hs_write_flat_flag(const char *path, const char *content) {
    if (!path || !path[0] || !content) return;
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    size_t len = strlen(content);
    (void)fwrite(content, 1u, len, fp);
    fflush(fp);
    fclose(fp);
#ifndef _WIN32
    (void)chmod(path, 0644);
#endif
}

static void hs_remove_flat_flag(const char *path) {
    if (!path || !path[0]) return;
    (void)remove(path);
}

void hicar_bridge_flags_init_defaults(hicar_bridge_flag_paths_t *paths) {
    if (!paths) return;
    paths->native59_enable = HICAR_BRIDGE_FLAG_NATIVE59_ENABLE;
    paths->probe_intercept = HICAR_BRIDGE_FLAG_PROBE_INTERCEPT;
    paths->require_hb      = HICAR_BRIDGE_FLAG_REQUIRE_HB;
    paths->probe_quiet     = HICAR_BRIDGE_FLAG_PROBE_QUIET;
    paths->video_active    = HICAR_BRIDGE_FLAG_VIDEO_ACTIVE;
}

void hicar_bridge_flags_heartbeat(const hicar_bridge_flag_paths_t *paths, uint32_t now_sec) {
    hicar_bridge_flag_paths_t def;
    if (!paths) {
        hicar_bridge_flags_init_defaults(&def);
        paths = &def;
    }
    char buf[32];
    snprintf(buf, sizeof(buf), "%u\n", (unsigned)now_sec);
    hs_write_flat_flag(paths->video_active, buf);
}

void hicar_bridge_flags_activate(const hicar_bridge_flag_paths_t *paths, uint32_t now_sec) {
    hicar_bridge_flag_paths_t def;
    if (!paths) {
        hicar_bridge_flags_init_defaults(&def);
        paths = &def;
    }
    /* Order: arm require_hb & quiet & fresh video_active BEFORE probe_intercept so TouchZoneFilter
     * immediately enters MODE_INTERCEPT with active heartbeat guard, and create native59_enable
     * so CarlifeNativeHost activates OEM [16,59] Displayable "59". */
    hs_write_flat_flag(paths->require_hb, "1\n");
    hs_write_flat_flag(paths->probe_quiet, "1\n");
    hicar_bridge_flags_heartbeat(paths, now_sec);
    hs_write_flat_flag(paths->probe_intercept, "1\n");
    hs_write_flat_flag(paths->native59_enable, "1\n");
}

void hicar_bridge_flags_deactivate(const hicar_bridge_flag_paths_t *paths) {
    hicar_bridge_flag_paths_t def;
    if (!paths) {
        hicar_bridge_flags_init_defaults(&def);
        paths = &def;
    }
    /* Reverse order: disarm heartbeat & touch intercept FIRST (0ms), then native59 & aux flags. */
    hs_remove_flat_flag(paths->video_active);
    hs_remove_flat_flag(paths->probe_intercept);
    hs_remove_flat_flag(paths->native59_enable);
    hs_remove_flat_flag(paths->require_hb);
    hs_remove_flat_flag(paths->probe_quiet);
}
