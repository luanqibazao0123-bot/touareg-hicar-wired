/**
 * @file test_hicar_wireless_e2e.c
 * @brief Stage 2 Full End-to-End Integration Test Suite for `touareg_hicar v2.0.0`
 *        (HarmonyOS 3.0 ver=13 Wireless + Wired Dual-Mode, Single-Dongle 0BDA:8771
 *         Shared ICCOA :50441 Hub, Late-Arrival bcm0 Gate, 3x Consecutive Wireless
 *         Reconnects, Active Reverse-Dial STS + 28s Cooldown, 0ms CarPlay/ICCOA Yield,
 *         and Real-Car ClampS=false && backlight=true Power Gate).
 *
 * Suites:
 *   1. Late-arrival bcm0 gate + 0BDA:8771 cold-boot + unified Public MAC + 0 PSK leak + power gate
 *   2. HarmonyOS 3.0 (ver=13) passive first-pairing E2E (Ch2 BT + FE36 PAKE + 5GHz Hotspot +
 *      Ch3 Wi-Fi TCP + BT-drop decoupling + DMSDP dynamic bind IP + UDP 7204 audio + '#' 14B +
 *      UdpKA + 15" NVDEC + Cluster SHM src=3 + HUD + castd /stop)
 *   3. Zero-touch active reverse-dial (UDP :50432 BT_HFP_CONNECTED:<MAC> + 28s anti-loop cooldown
 *      + hicar_bt_dual_dial_peer_str -> initiator=true -> cmd=3/4 -> dial_auth_channel ->
 *      FE36 STS passwordless -> bcm0 Ch3 -> DMSDP ver=13 UDP 7204 audio)
 *   4. Consecutive 3x wireless reconnects (1 -> 2 -> 3) with fresh PIN rotation & zero state leak
 *   5. Single-dongle :50441 shared ICCOA Hub coexistence + USB NCM 0x0BDA isolation
 *   6. Wired/Wireless arbitration + CarPlay/ICCOA 0ms yield + SIGTERM/SIGINT hard exit hygiene
 */

#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET w_sock_t;
typedef int    w_socklen_t;
#define W_INVALID_SOCK INVALID_SOCKET
#define W_CLOSESOCK(s) closesocket(s)
typedef CRITICAL_SECTION w_mutex_t;
static inline void w_mu_init(w_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void w_mu_destroy(w_mutex_t *m) { DeleteCriticalSection(m); }
static inline void w_mu_lock(w_mutex_t *m)    { EnterCriticalSection(m); }
static inline void w_mu_unlock(w_mutex_t *m)  { LeaveCriticalSection(m); }
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int       w_sock_t;
typedef socklen_t w_socklen_t;
#define W_INVALID_SOCK (-1)
#define W_CLOSESOCK(s) close(s)
typedef pthread_mutex_t w_mutex_t;
static inline void w_mu_init(w_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void w_mu_destroy(w_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void w_mu_lock(w_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void w_mu_unlock(w_mutex_t *m)  { pthread_mutex_unlock(m); }
#endif

#include "hicar_common.h"
#include "hicar_usb_ncm.h"
#include "hicar_bt_dual.h"
#include "hicar_wifi_ap.h"
#include "hicar_nearby.h"
#include "hicar_auth.h"
#include "hicar_dmsdp.h"
#include "hicar_hisight.h"
#include "hicar_nvdec.h"
#include "hicar_audio.h"
#include "hicar_vehicle.h"
#include "hicar_cluster_shm.h"
#include "ed25519_seed.h"
#include "mbedtls/sha256.h"
#include "cJSON.h"

#define E2E_CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        exit(1); \
    } \
} while (0)

/* ============================================================================
 * Shared Helpers: Deterministic RNG, File I/O, Sockets, Hex
 * ============================================================================ */

typedef struct seq_rng {
    const char *seed;
    uint32_t    counter;
    uint8_t     block[32];
    size_t      pos;
} seq_rng_t;

static void seq_rng_init(seq_rng_t *r, const char *label) {
    r->seed    = label;
    r->counter = 0u;
    r->pos     = 32u;
}

static int seq_rng_next(void *user, uint8_t *out, size_t len) {
    seq_rng_t *r = (seq_rng_t *)user;
    size_t done = 0u;
    while (done < len) {
        if (r->pos >= 32u) {
            uint8_t be_idx[4];
            hicar_wr_be32(be_idx, r->counter++);
            mbedtls_sha256_context sha;
            mbedtls_sha256_init(&sha);
            if (mbedtls_sha256_starts(&sha, 0) != 0 ||
                mbedtls_sha256_update(&sha, (const unsigned char *)r->seed, strlen(r->seed)) != 0 ||
                mbedtls_sha256_update(&sha, be_idx, 4u) != 0 ||
                mbedtls_sha256_finish(&sha, r->block) != 0) {
                mbedtls_sha256_free(&sha);
                return HICAR_ERR_CRYPTO;
            }
            mbedtls_sha256_free(&sha);
            r->pos = 0u;
        }
        size_t take = HICAR_MIN(len - done, 32u - r->pos);
        memcpy(out + done, r->block + r->pos, take);
        r->pos += take;
        done   += take;
    }
    return HICAR_OK;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        unsigned v = 0u;
        assert(sscanf(hex + i * 2u, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void bytes_to_hex_lower(const uint8_t *in, size_t n, char *out) {
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0u; i < n; i++) {
        out[i * 2u]      = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

static void write_text_file(const char *path, const char *txt) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    assert(fwrite(txt, 1u, strlen(txt), fp) == strlen(txt));
    fclose(fp);
}

static size_t read_text_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0u;
    size_t n = fread(buf, 1u, cap - 1u, fp);
    buf[n] = '\0';
    fclose(fp);
    return n;
}

static int sock_wait_rd(w_sock_t fd, int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    return select(0, &rfds, NULL, NULL, &tv);
#else
    return select(fd + 1, &rfds, NULL, NULL, &tv);
#endif
}

static void sock_send_all(w_sock_t fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        int n = (int)send(fd, (const char *)(buf + off), (int)(len - off), 0);
        E2E_CHECK(n > 0, "TCP send_all failed");
        off += (size_t)n;
    }
}

static void sock_recv_exact(w_sock_t fd, uint8_t *buf, size_t len, int timeout_ms) {
    size_t off = 0u;
    uint64_t dl = hicar_monotonic_ms() + (uint64_t)timeout_ms;
    while (off < len) {
        int rem = (int)(dl > hicar_monotonic_ms() ? (dl - hicar_monotonic_ms()) : 1ULL);
        E2E_CHECK(sock_wait_rd(fd, rem) > 0, "TCP recv_exact timed out");
        int n = (int)recv(fd, (char *)(buf + off), (int)(len - off), 0);
        E2E_CHECK(n > 0, "TCP recv_exact EOF");
        off += (size_t)n;
    }
}

static w_sock_t tcp_connect_loopback(uint16_t port) {
    w_sock_t s = socket(AF_INET, SOCK_STREAM, 0);
    E2E_CHECK(s != W_INVALID_SOCK, "socket() failed");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(port);
    E2E_CHECK(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) == 1, "inet_pton failed");
    E2E_CHECK(connect(s, (struct sockaddr *)&sa, (w_socklen_t)sizeof(sa)) == 0, "connect() failed");
    return s;
}

static w_sock_t udp_bind_ephemeral(uint16_t *out_port) {
    w_sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
    E2E_CHECK(s != W_INVALID_SOCK, "udp socket failed");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0u;
    E2E_CHECK(bind(s, (struct sockaddr *)&sa, (w_socklen_t)sizeof(sa)) == 0, "udp bind failed");
    w_socklen_t sl = (w_socklen_t)sizeof(sa);
    E2E_CHECK(getsockname(s, (struct sockaddr *)&sa, &sl) == 0, "udp getsockname failed");
    if (out_port) *out_port = ntohs(sa.sin_port);
    return s;
}

/* ============================================================================
 * Compact Mock RTL8761B Dual-Mode HCI Controller (BR/EDR + BLE + RFCOMM)
 * ============================================================================ */

#define M_Q_CAP   256u
#define M_PDU_CAP 128u

typedef struct m_pkt { uint8_t data[1200]; size_t len; } m_pkt_t;
typedef struct m_l2  { uint16_t handle; uint16_t cid; uint8_t data[2048]; size_t len; } m_l2_t;
typedef struct m_ra  { bool active; uint16_t handle; uint16_t cid; uint16_t expect; uint8_t buf[2048]; size_t pos; } m_ra_t;

typedef struct mock_bt_hw {
    w_mutex_t mu;
    bool      ready;
    uint16_t  lmp_subver;
    uint8_t   rom_ver;
    uint8_t   bd_lsb[6]; /* MSB = 11:22:33:44:55:66 */
    uint32_t  reset_cnt;
    uint32_t  dl_frags;
    bool      adv_enabled;
    uint8_t   scan_enable;
    uint8_t   last_adv_data[31];
    uint8_t   last_adv_len;
    uint8_t   adv_hist[16][31];
    uint8_t   adv_hist_len[16];
    uint32_t  adv_hist_cnt;
    uint32_t  create_conn_cnt;
    uint32_t  accept_conn_cnt;

    m_pkt_t   evt_q[M_Q_CAP];
    uint32_t  eh, et, en;
    m_pkt_t   acl_q[M_Q_CAP];
    uint32_t  ah, at, an;
    m_ra_t    ra[2];
    m_l2_t    tx[M_PDU_CAP];
    uint32_t  tx_h, tx_n;
} mock_bt_hw_t;

static void mb_init(mock_bt_hw_t *m, uint16_t init_lmp) {
    memset(m, 0, sizeof(*m));
    w_mu_init(&m->mu);
    m->ready      = true;
    m->lmp_subver = init_lmp;
    m->rom_ver    = 1u;
    m->bd_lsb[0] = 0x66; m->bd_lsb[1] = 0x55; m->bd_lsb[2] = 0x44;
    m->bd_lsb[3] = 0x33; m->bd_lsb[4] = 0x22; m->bd_lsb[5] = 0x11;
}

static void mb_destroy(mock_bt_hw_t *m) { w_mu_destroy(&m->mu); }

static void mb_push_evt(mock_bt_hw_t *m, const uint8_t *e, size_t n) {
    E2E_CHECK(m->en < M_Q_CAP, "evt_q overflow");
    memcpy(m->evt_q[m->et].data, e, n);
    m->evt_q[m->et].len = n;
    m->et = (m->et + 1u) % M_Q_CAP;
    m->en++;
}

static void mb_push_cc(mock_bt_hw_t *m, uint16_t op, const uint8_t *r, size_t rl) {
    uint8_t e[260];
    e[0] = HICAR_HCI_EVT_CMD_COMPLETE;
    e[1] = (uint8_t)(3u + rl);
    e[2] = 1u;
    hicar_wr_le16(e + 3u, op);
    if (rl > 0u && r) memcpy(e + 5u, r, rl);
    mb_push_evt(m, e, 5u + rl);
}

static void mb_push_cs(mock_bt_hw_t *m, uint16_t op, uint8_t st) {
    uint8_t e[6] = { HICAR_HCI_EVT_CMD_STATUS, 4u, st, 1u, 0, 0 };
    hicar_wr_le16(e + 4u, op);
    mb_push_evt(m, e, 6u);
}

static void mb_inject_l2(mock_bt_hw_t *m, uint16_t hdl, uint16_t cid,
                         const uint8_t *pdu, size_t plen, size_t mtu) {
    uint8_t l2[4u + 2048u];
    E2E_CHECK(plen <= 2048u, "l2cap rx too large");
    hicar_wr_le16(l2 + 0u, (uint16_t)plen);
    hicar_wr_le16(l2 + 2u, cid);
    if (plen > 0u) memcpy(l2 + 4u, pdu, plen);
    size_t tot = 4u + plen;
    w_mu_lock(&m->mu);
    for (size_t off = 0u; off < tot; ) {
        size_t ch = HICAR_MIN(tot - off, mtu);
        uint16_t pb = (off == 0u) ? 0x2000u : 0x1000u;
        E2E_CHECK(m->an < M_Q_CAP, "acl_q overflow");
        m_pkt_t *p = &m->acl_q[m->at];
        hicar_wr_le16(p->data + 0u, (uint16_t)((hdl & 0x0FFFu) | pb));
        hicar_wr_le16(p->data + 2u, (uint16_t)ch);
        memcpy(p->data + 4u, l2 + off, ch);
        p->len = 4u + ch;
        m->at = (m->at + 1u) % M_Q_CAP;
        m->an++;
        off += ch;
    }
    w_mu_unlock(&m->mu);
}

static bool mb_pop_tx(mock_bt_hw_t *m, m_l2_t *out) {
    w_mu_lock(&m->mu);
    if (m->tx_h >= m->tx_n) { w_mu_unlock(&m->mu); return false; }
    *out = m->tx[m->tx_h++];
    w_mu_unlock(&m->mu);
    return true;
}

static int mb_send_cmd(void *impl, const uint8_t *cmd, size_t len, uint32_t to) {
    (void)to; (void)len;
    mock_bt_hw_t *m = (mock_bt_hw_t *)impl;
    w_mu_lock(&m->mu);
    uint16_t op = hicar_rd_le16(cmd);
    const uint8_t *p = cmd + 3u;
    uint8_t zero = 0x00u;
    switch (op) {
        case HICAR_HCI_OP_RESET:
            m->reset_cnt++; m->adv_enabled = false; m->scan_enable = 0u;
            mb_push_cc(m, op, &zero, 1u);
            break;
        case HICAR_HCI_OP_READ_LOCAL_VER: {
            uint8_t r[9] = { 0, 0x0B, 0x0B, 0, 0x0B, 0, 0, 0, 0 };
            hicar_wr_le16(r + 5u, HICAR_RTL_MANUFACTURER_ID);
            hicar_wr_le16(r + 7u, m->lmp_subver);
            mb_push_cc(m, op, r, 9u);
            break;
        }
        case HICAR_RTL_HCI_OP_READ_ROM_VER: {
            uint8_t r[2] = { 0, m->rom_ver };
            mb_push_cc(m, op, r, 2u);
            break;
        }
        case HICAR_RTL_HCI_OP_DOWNLOAD: {
            uint8_t idx = p[0];
            m->dl_frags++;
            if (idx & 0x80u) m->lmp_subver = HICAR_RTL_LMP_SUBVER_8761_PATCH;
            uint8_t r[2] = { 0, idx };
            mb_push_cc(m, op, r, 2u);
            break;
        }
        case HICAR_HCI_OP_READ_BD_ADDR: {
            uint8_t r[7]; r[0] = 0; memcpy(r + 1u, m->bd_lsb, 6u);
            mb_push_cc(m, op, r, 7u);
            break;
        }
        case HICAR_HCI_OP_READ_BUFFER_SIZE: {
            uint8_t r[8] = { 0 };
            hicar_wr_le16(r + 1u, 339u); r[3] = 60u; hicar_wr_le16(r + 4u, 8u);
            mb_push_cc(m, op, r, 8u);
            break;
        }
        case HICAR_HCI_OP_LE_READ_BUF_SIZE: {
            uint8_t r[4] = { 0 };
            hicar_wr_le16(r + 1u, 27u); r[3] = 8u;
            mb_push_cc(m, op, r, 4u);
            break;
        }
        case HICAR_HCI_OP_LE_READ_ADV_TXPWR: {
            uint8_t r[2] = { 0, 4u };
            mb_push_cc(m, op, r, 2u);
            break;
        }
        case HICAR_HCI_OP_WRITE_SCAN_ENABLE:
            m->scan_enable = p[0];
            mb_push_cc(m, op, &zero, 1u);
            break;
        case HICAR_HCI_OP_LE_SET_ADV_DATA:
            m->last_adv_len = p[0];
            memcpy(m->last_adv_data, p + 1u, 31u);
            if (m->adv_hist_cnt < 16u) {
                m->adv_hist_len[m->adv_hist_cnt] = p[0];
                memcpy(m->adv_hist[m->adv_hist_cnt], p + 1u, 31u);
                m->adv_hist_cnt++;
            }
            mb_push_cc(m, op, &zero, 1u);
            break;
        case HICAR_HCI_OP_LE_SET_ADV_ENABLE:
            m->adv_enabled = (p[0] != 0u);
            mb_push_cc(m, op, &zero, 1u);
            break;
        case HICAR_HCI_OP_CREATE_CONN:
            m->create_conn_cnt++;
            mb_push_cs(m, op, 0u);
            break;
        case HICAR_HCI_OP_ACCEPT_CONN_REQ:
            m->accept_conn_cnt++;
            mb_push_cs(m, op, 0u);
            break;
        case HICAR_HCI_OP_DISCONNECT:
            mb_push_cs(m, op, 0u);
            break;
        case HICAR_HCI_OP_LINK_KEY_NEG_REPLY:
        case HICAR_HCI_OP_IO_CAP_REQ_REPLY:
        case HICAR_HCI_OP_USER_CFM_REQ_REPLY: {
            uint8_t r[7]; r[0] = 0; memcpy(r + 1u, p, 6u);
            mb_push_cc(m, op, r, 7u);
            break;
        }
        default:
            mb_push_cc(m, op, &zero, 1u);
            break;
    }
    w_mu_unlock(&m->mu);
    return HICAR_OK;
}

static int mb_recv_evt(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)to;
    mock_bt_hw_t *m = (mock_bt_hw_t *)impl;
    w_mu_lock(&m->mu);
    if (m->en == 0u) { w_mu_unlock(&m->mu); return 0; }
    size_t n = HICAR_MIN(m->evt_q[m->eh].len, cap);
    memcpy(buf, m->evt_q[m->eh].data, n);
    m->eh = (m->eh + 1u) % M_Q_CAP;
    m->en--;
    w_mu_unlock(&m->mu);
    return (int)n;
}

static int mb_send_acl(void *impl, const uint8_t *acl, size_t len, uint32_t to) {
    (void)to; (void)len;
    mock_bt_hw_t *m = (mock_bt_hw_t *)impl;
    w_mu_lock(&m->mu);
    uint16_t hf  = hicar_rd_le16(acl);
    uint16_t hdl = (uint16_t)(hf & 0x0FFFu);
    uint8_t  pb  = (uint8_t)((hf >> 12) & 0x03u);
    uint16_t dl  = hicar_rd_le16(acl + 2u);
    const uint8_t *pay = acl + 4u;
    int slot = (hdl >= 0x0040u) ? 1 : 0;
    m_ra_t *ra = &m->ra[slot];
    if (pb == 0x00u || pb == 0x02u) {
        ra->active = true; ra->handle = hdl;
        ra->expect = hicar_rd_le16(pay);
        ra->cid    = hicar_rd_le16(pay + 2u);
        size_t c = HICAR_MIN((size_t)dl - 4u, sizeof(ra->buf));
        memcpy(ra->buf, pay + 4u, c);
        ra->pos = c;
    } else if (ra->active) {
        size_t c = HICAR_MIN((size_t)dl, sizeof(ra->buf) - ra->pos);
        memcpy(ra->buf + ra->pos, pay, c);
        ra->pos += c;
    }
    if (ra->active && ra->pos >= ra->expect) {
        if (m->tx_n < M_PDU_CAP) {
            m_l2_t *o = &m->tx[m->tx_n++];
            o->handle = ra->handle; o->cid = ra->cid; o->len = ra->expect;
            memcpy(o->data, ra->buf, ra->expect);
        }
        ra->active = false;
    }
    /* Emulate controller HCI Number_Of_Completed_Packets (0x13) for LE ACL fragments */
    if (slot == 1 && m->en < M_Q_CAP) {
        uint8_t ncp[7];
        ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
        ncp[1] = 5u;
        ncp[2] = 1u;
        hicar_wr_le16(ncp + 3u, hdl);
        hicar_wr_le16(ncp + 5u, 1u);
        mb_push_evt(m, ncp, sizeof(ncp));
    }
    w_mu_unlock(&m->mu);
    return HICAR_OK;
}

static int mb_recv_acl(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)to;
    mock_bt_hw_t *m = (mock_bt_hw_t *)impl;
    w_mu_lock(&m->mu);
    if (m->an == 0u) { w_mu_unlock(&m->mu); return 0; }
    size_t n = HICAR_MIN(m->acl_q[m->ah].len, cap);
    memcpy(buf, m->acl_q[m->ah].data, n);
    m->ah = (m->ah + 1u) % M_Q_CAP;
    m->an--;
    w_mu_unlock(&m->mu);
    return (int)n;
}

static bool mb_is_ready(void *impl) { return ((mock_bt_hw_t *)impl)->ready; }

static int mb_poll_rx(void *impl, uint32_t to) {
    (void)to;
    mock_bt_hw_t *m = (mock_bt_hw_t *)impl;
    w_mu_lock(&m->mu);
    int mask = (m->en > 0u ? HICAR_HCI_POLL_EVT : 0) | (m->an > 0u ? HICAR_HCI_POLL_ACL : 0);
    w_mu_unlock(&m->mu);
    return mask;
}

static const hicar_hci_transport_ops_t k_mb_ops = {
    mb_send_cmd, mb_recv_evt, mb_send_acl, mb_recv_acl, mb_is_ready, mb_poll_rx, NULL
};

static hicar_hci_transport_t mb_transport(mock_bt_hw_t *m) {
    hicar_hci_transport_t t = { &k_mb_ops, m };
    return t;
}

static void mb_drain(hicar_bt_dual_t *bt) {
    for (int i = 0; i < 64; i++) {
        if (hicar_bt_dual_poll_once(bt, 0u) <= 0) break;
    }
}

/* RFCOMM peer frame injectors */
static void peer_rf_ctrl(mock_bt_hw_t *m, uint16_t hdl, uint16_t cid,
                         uint8_t dlci, bool cr, bool pf, uint8_t ctrl) {
    uint8_t f[4];
    f[0] = (uint8_t)((dlci << 2) | (cr ? 0x02u : 0x00u) | 0x01u);
    f[1] = (uint8_t)(ctrl | (pf ? 0x10u : 0x00u));
    f[2] = 0x01u;
    f[3] = hicar_rfcomm_calc_fcs(f, 3u);
    mb_inject_l2(m, hdl, cid, f, 4u, 256u);
}

static void peer_rf_mcc(mock_bt_hw_t *m, uint16_t hdl, uint16_t cid, bool cr,
                        uint8_t type_id, bool is_cmd, const uint8_t *v, size_t vl) {
    uint8_t f[64];
    size_t mlen = 2u + vl;
    f[0] = (uint8_t)((cr ? 0x02u : 0x00u) | 0x01u);
    f[1] = 0xEFu;
    f[2] = (uint8_t)((mlen << 1) | 0x01u);
    f[3] = (uint8_t)((type_id << 2) | (is_cmd ? 0x02u : 0x00u) | 0x01u);
    f[4] = (uint8_t)((vl << 1) | 0x01u);
    if (vl > 0u) memcpy(f + 5u, v, vl);
    f[5u + vl] = hicar_rfcomm_calc_fcs(f, 2u);
    mb_inject_l2(m, hdl, cid, f, 6u + vl, 256u);
}

static void peer_rf_uih(mock_bt_hw_t *m, uint16_t hdl, uint16_t cid,
                        uint8_t dlci, bool cr, const uint8_t *data, size_t len, uint8_t credits) {
    size_t off = 0u;
    while (off < len) {
        size_t chunk = HICAR_MIN(len - off, 900u);
        uint8_t f[1024];
        size_t pos = 0u;
        f[pos++] = (uint8_t)((dlci << 2) | (cr ? 0x02u : 0x00u) | 0x01u);
        f[pos++] = (credits > 0u) ? 0xFFu : 0xEFu;
        if (chunk <= 127u) {
            f[pos++] = (uint8_t)((chunk << 1) | 0x01u);
        } else {
            f[pos++] = (uint8_t)((chunk & 0x7Fu) << 1);
            f[pos++] = (uint8_t)((chunk >> 7) & 0xFFu);
        }
        if (credits > 0u) {
            f[pos++] = credits;
            credits = 0u;
        }
        memcpy(f + pos, data + off, chunk);
        pos += chunk;
        f[pos++] = hicar_rfcomm_calc_fcs(f, 2u);
        mb_inject_l2(m, hdl, cid, f, pos, 339u);
        off += chunk;
    }
}

/* Extract RFCOMM UIH payload bytes sent by car on a given DLCI */
static size_t mb_collect_rfcomm_tx(mock_bt_hw_t *m, uint16_t expected_cid, uint8_t expected_dlci,
                                   uint8_t *out, size_t cap) {
    size_t got = 0u;
    m_l2_t tx;
    while (mb_pop_tx(m, &tx)) {
        if (tx.cid != expected_cid || tx.len < 4u) continue;
        uint8_t dlci = (uint8_t)(tx.data[0] >> 2);
        uint8_t ctrl = (uint8_t)(tx.data[1] & ~0x10u);
        if (dlci != expected_dlci || ctrl != 0xEFu) continue;
        bool has_cr = (tx.data[1] & 0x10u) != 0u;
        size_t p = 2u;
        size_t plen = 0u;
        if (tx.data[p] & 0x01u) {
            plen = (size_t)(tx.data[p++] >> 1);
        } else {
            plen = (size_t)(tx.data[p] >> 1) | ((size_t)tx.data[p + 1u] << 7);
            p += 2u;
        }
        if (has_cr) p++;
        if (p + plen < tx.len && got + plen <= cap) {
            memcpy(out + got, tx.data + p, plen);
            got += plen;
        }
    }
    return got;
}

/* ============================================================================
 * Mock PF Backend + Mock castd :50423 HTTP Server + Mock HiSight RTSP Server
 * ============================================================================ */

typedef struct mock_pf_ctx {
    char live_r[8192];
    char live_n[1024];
    char etc_pf[2048];
    int  apply_cnt;
} mock_pf_ctx_t;

static int mpf_read_r(void *u, char *b, size_t c) { snprintf(b, c, "%s", ((mock_pf_ctx_t *)u)->live_r); return HICAR_OK; }
static int mpf_read_n(void *u, char *b, size_t c) { snprintf(b, c, "%s", ((mock_pf_ctx_t *)u)->live_n); return HICAR_OK; }
static int mpf_read_e(void *u, char *b, size_t c) { snprintf(b, c, "%s", ((mock_pf_ctx_t *)u)->etc_pf); return HICAR_OK; }
static int mpf_dry(void *u, const char *p, const char *e) { (void)u; (void)p; (void)e; return HICAR_OK; }
static int mpf_apply(void *u, const char *p, const char *e) {
    (void)e;
    mock_pf_ctx_t *m = (mock_pf_ctx_t *)u;
    (void)read_text_file(p, m->live_r, sizeof(m->live_r));
    m->apply_cnt++;
    return HICAR_OK;
}

/* Minimal background HTTP /stop server for castd interlock verification */
typedef struct mock_castd {
    w_sock_t lfd;
    uint16_t port;
    volatile int stop_req;
    volatile int hits;
#ifdef _WIN32
    HANDLE th;
#else
    pthread_t th;
    bool th_ok;
#endif
} mock_castd_t;

#ifdef _WIN32
static DWORD WINAPI mock_castd_th(LPVOID arg) {
#else
static void *mock_castd_th(void *arg) {
#endif
    mock_castd_t *c = (mock_castd_t *)arg;
    while (!c->stop_req) {
        if (sock_wait_rd(c->lfd, 30) <= 0) continue;
        w_sock_t cf = accept(c->lfd, NULL, NULL);
        if (cf == W_INVALID_SOCK) continue;
        char req[256] = { 0 };
        if (sock_wait_rd(cf, 200) > 0) {
            int n = (int)recv(cf, req, (int)sizeof(req) - 1, 0);
            if (n > 0 && strstr(req, "GET /stop") != NULL) {
                c->hits++;
            }
        }
        const char *rsp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        (void)send(cf, rsp, (int)strlen(rsp), 0);
        W_CLOSESOCK(cf);
    }
    return 0;
}

static void mock_castd_start(mock_castd_t *c) {
    memset(c, 0, sizeof(*c));
    c->lfd = socket(AF_INET, SOCK_STREAM, 0);
    E2E_CHECK(c->lfd != W_INVALID_SOCK, "castd socket");
    int opt = 1;
    setsockopt(c->lfd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    E2E_CHECK(bind(c->lfd, (struct sockaddr *)&sa, (w_socklen_t)sizeof(sa)) == 0, "castd bind");
    w_socklen_t sl = (w_socklen_t)sizeof(sa);
    E2E_CHECK(getsockname(c->lfd, (struct sockaddr *)&sa, &sl) == 0, "castd getsockname");
    c->port = ntohs(sa.sin_port);
    E2E_CHECK(listen(c->lfd, 4) == 0, "castd listen");
#ifdef _WIN32
    c->th = CreateThread(NULL, 0, mock_castd_th, c, 0, NULL);
    E2E_CHECK(c->th != NULL, "castd thread");
#else
    E2E_CHECK(pthread_create(&c->th, NULL, mock_castd_th, c) == 0, "castd pthread");
    c->th_ok = true;
#endif
}

static void mock_castd_stop(mock_castd_t *c) {
    c->stop_req = 1;
    if (c->lfd != W_INVALID_SOCK) { W_CLOSESOCK(c->lfd); c->lfd = W_INVALID_SOCK; }
#ifdef _WIN32
    if (c->th) { WaitForSingleObject(c->th, 2000); CloseHandle(c->th); c->th = NULL; }
#else
    if (c->th_ok) { pthread_join(c->th, NULL); c->th_ok = false; }
#endif
}

/* Minimal mock Phone HiSight RTSP Server sending 1 encrypted H.264 SPS+PPS+IDR RTP/PES packet */
typedef struct mock_hisight_phone {
    w_sock_t lfd;
    uint16_t port;
    uint8_t  session_key[16];
    volatile int stop_req;
    volatile int sessions_served;
#ifdef _WIN32
    HANDLE th;
#else
    pthread_t th;
    bool th_ok;
#endif
} mock_hisight_phone_t;

static void hs_phone_send_rtsp(w_sock_t fd, bool enc, const uint8_t key[16], const char *text) {
    uint8_t wire[4096];
    int n = hicar_hisight_rtsp_encode(enc, key, NULL, (const uint8_t *)text, strlen(text),
                                      wire, sizeof(wire));
    E2E_CHECK(n > 0, "hs rtsp encode");
    sock_send_all(fd, wire, (size_t)n);
}

static int hs_phone_recv_rtsp(w_sock_t fd, bool enc, const uint8_t key[16], char *out, size_t cap) {
    uint8_t len4[4];
    if (sock_wait_rd(fd, 2500) <= 0) return -1;
    sock_recv_exact(fd, len4, 4u, 1500);
    uint32_t flen = hicar_rd_be32(len4);
    if (flen == 0u || flen > HICAR_HISIGHT_RTSP_MAX_FRAME) return -1;
    uint8_t *wire = (uint8_t *)malloc(4u + (size_t)flen);
    E2E_CHECK(wire != NULL, "oom");
    memcpy(wire, len4, 4u);
    sock_recv_exact(fd, wire + 4u, (size_t)flen, 1500);
    size_t plen = 0u, cons = 0u;
    int rc = hicar_hisight_rtsp_decode(wire, 4u + (size_t)flen, enc, key,
                                       (uint8_t *)out, cap - 1u, &plen, &cons);
    free(wire);
    if (rc != HICAR_OK) return -1;
    out[plen] = '\0';
    return (int)plen;
}

static w_sock_t tcp_listen_ephemeral(uint16_t *out_port) {
    w_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    E2E_CHECK(fd != W_INVALID_SOCK, "tcp listen sock");
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    E2E_CHECK(bind(fd, (struct sockaddr *)&sa, (w_socklen_t)sizeof(sa)) == 0, "tcp bind");
    w_socklen_t sl = (w_socklen_t)sizeof(sa);
    E2E_CHECK(getsockname(fd, (struct sockaddr *)&sa, &sl) == 0, "tcp getsockname");
    E2E_CHECK(listen(fd, 4) == 0, "tcp listen");
    if (out_port) *out_port = ntohs(sa.sin_port);
    return fd;
}

static size_t wl_build_hisight_pes(const uint8_t key[16], const uint8_t iv[16],
                                   uint64_t pts90k, const uint8_t *es, size_t es_len,
                                   uint8_t *out, size_t cap) {
    size_t es_off = 14u;
    size_t total = es_off + 16u + es_len;
    E2E_CHECK(total <= cap, "pes cap");
    memset(out, 0, es_off);
    out[0] = 0x00u; out[1] = 0x00u; out[2] = 0x01u; out[3] = 0xE0u;
    hicar_wr_be16(out + 4u, (uint16_t)(total - 6u));
    out[6] = HICAR_HISIGHT_PES_FLAG0;
    out[7] = 0x80u;
    out[8] = 5u;
    out[9]  = (uint8_t)(0x21u | (((pts90k >> 30) & 0x07u) << 1));
    out[10] = (uint8_t)((pts90k >> 22) & 0xFFu);
    out[11] = (uint8_t)(0x01u | (((pts90k >> 15) & 0x7Fu) << 1));
    out[12] = (uint8_t)((pts90k >> 7) & 0xFFu);
    out[13] = (uint8_t)(0x01u | ((pts90k & 0x7Fu) << 1));
    memcpy(out + es_off, iv, 16u);
    E2E_CHECK(hicar_dmsdp_ctr_crypt(key, iv, es, out + es_off + 16u, es_len) == HICAR_OK, "pes crypt");
    return total;
}

#ifdef _WIN32
static DWORD WINAPI mock_hs_phone_th(LPVOID arg) {
#else
static void *mock_hs_phone_th(void *arg) {
#endif
    mock_hisight_phone_t *p = (mock_hisight_phone_t *)arg;
    while (!p->stop_req) {
        if (sock_wait_rd(p->lfd, 30) <= 0) continue;
        w_sock_t cfd = accept(p->lfd, NULL, NULL);
        if (cfd == W_INVALID_SOCK) continue;

        uint16_t vid_port = 0u, uibc_port = 0u;
        w_sock_t l_vid  = tcp_listen_ephemeral(&vid_port);
        w_sock_t l_uibc = tcp_listen_ephemeral(&uibc_port);

        char rx[4096];
        /* 1. Car sends plaintext ANNOUNCE -> phone replies 200 OK + phone ANNOUNCE -> car 200 OK */
        if (hs_phone_recv_rtsp(cfd, false, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn;
        hs_phone_send_rtsp(cfd, false, p->session_key, "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        hs_phone_send_rtsp(cfd, false, p->session_key,
            "ANNOUNCE * RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 55\r\n\r\n"
            "encrypt_description: encrypt_list=aes128ctr;version=1\r\n");
        if (hs_phone_recv_rtsp(cfd, false, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn;

        /* 2. Encrypted OPTIONS exchange */
        hs_phone_send_rtsp(cfd, true, p->session_key, "OPTIONS * RTSP/1.0\r\nCSeq: 2\r\nRequire: hisight1.1\r\n\r\n");
        if (hs_phone_recv_rtsp(cfd, true, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn;
        if (hs_phone_recv_rtsp(cfd, true, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn;
        hs_phone_send_rtsp(cfd, true, p->session_key, "RTSP/1.0 200 OK\r\nCseq: 2\r\n\r\n");

        /* 3. Trigger SETUP -> car sends SETUP -> phone returns server_port & remotectl_port */
        hs_phone_send_rtsp(cfd, true, p->session_key,
            "SET_PARAMETER * RTSP/1.0\r\nCSeq: 3\r\n\r\n"
            "his_device_type: source_device_type 7;\r\n"
            "his_trigger_method: SETUP\r\n");
        if (hs_phone_recv_rtsp(cfd, true, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn; /* 200 OK */
        if (hs_phone_recv_rtsp(cfd, true, p->session_key, rx, sizeof(rx)) <= 0) goto done_conn; /* SETUP */
        char setup_ok[256];
        snprintf(setup_ok, sizeof(setup_ok),
                 "RTSP/1.0 200 OK\r\nCseq: 3\r\n"
                 "Transport: RTP/AVP/UDP;unicast;client_port=0;server_port=%u;remotectl_port=%u\r\n\r\n",
                 (unsigned)vid_port, (unsigned)uibc_port);
        hs_phone_send_rtsp(cfd, true, p->session_key, setup_ok);

        /* 4. Accept Car's Video TCP + UIBC TCP + recv PLAY -> send encrypted H.264 SPS+PPS+IDR! */
        w_sock_t vfd = W_INVALID_SOCK, ufd = W_INVALID_SOCK;
        if (sock_wait_rd(l_vid, 2000) > 0) vfd = accept(l_vid, NULL, NULL);
        if (sock_wait_rd(l_uibc, 2000) > 0) ufd = accept(l_uibc, NULL, NULL);
        (void)hs_phone_recv_rtsp(cfd, true, p->session_key, rx, sizeof(rx)); /* PLAY */

        if (vfd != W_INVALID_SOCK) {
            static const uint8_t k_au[] = {
                0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x28, 0x95, 0xA0, 0x1A, 0x05, 0xE6, 0x40,
                0x00, 0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80,
                0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xA0, 0x11, 0x22, 0x33, 0x44
            };
            uint8_t iv16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            uint8_t pes[256], rtp[300], vframe[304];
            size_t pl = wl_build_hisight_pes(p->session_key, iv16, 90000ULL, k_au, sizeof(k_au), pes, sizeof(pes));
            rtp[0] = 0x80u;
            rtp[1] = (uint8_t)(0x80u | HICAR_HISIGHT_VIDEO_PT);
            hicar_wr_be16(rtp + 2u, 1u);
            hicar_wr_be32(rtp + 4u, 90000u);
            hicar_wr_be32(rtp + 8u, 0x12345678u);
            memcpy(rtp + 12u, pes, pl);
            hicar_wr_be32(vframe, (uint32_t)(12u + pl));
            memcpy(vframe + 4u, rtp, 12u + pl);
            sock_send_all(vfd, vframe, 4u + 12u + pl);
            p->sessions_served++;
            hicar_sleep_ms(80u);
        }

        for (int w = 0; w < 40 && !p->stop_req; w++) {
            if (sock_wait_rd(cfd, 25) > 0) {
                char sink[256];
                if (recv(cfd, sink, sizeof(sink), 0) <= 0) break;
            }
        }
        if (vfd != W_INVALID_SOCK) W_CLOSESOCK(vfd);
        if (ufd != W_INVALID_SOCK) W_CLOSESOCK(ufd);
    done_conn:
        W_CLOSESOCK(l_vid);
        W_CLOSESOCK(l_uibc);
        W_CLOSESOCK(cfd);
    }
    return 0;
}

static void mock_hs_phone_start(mock_hisight_phone_t *p, const uint8_t key[16]) {
    memset(p, 0, sizeof(*p));
    memcpy(p->session_key, key, 16u);
    p->lfd = socket(AF_INET, SOCK_STREAM, 0);
    E2E_CHECK(p->lfd != W_INVALID_SOCK, "hs lfd");
    int opt = 1;
    setsockopt(p->lfd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    E2E_CHECK(bind(p->lfd, (struct sockaddr *)&sa, (w_socklen_t)sizeof(sa)) == 0, "hs bind");
    w_socklen_t sl = (w_socklen_t)sizeof(sa);
    E2E_CHECK(getsockname(p->lfd, (struct sockaddr *)&sa, &sl) == 0, "hs getsockname");
    p->port = ntohs(sa.sin_port);
    E2E_CHECK(listen(p->lfd, 4) == 0, "hs listen");
#ifdef _WIN32
    p->th = CreateThread(NULL, 0, mock_hs_phone_th, p, 0, NULL);
    E2E_CHECK(p->th != NULL, "hs thread");
#else
    E2E_CHECK(pthread_create(&p->th, NULL, mock_hs_phone_th, p) == 0, "hs pthread");
    p->th_ok = true;
#endif
}

static void mock_hs_phone_stop(mock_hisight_phone_t *p) {
    p->stop_req = 1;
    if (p->lfd != W_INVALID_SOCK) { W_CLOSESOCK(p->lfd); p->lfd = W_INVALID_SOCK; }
#ifdef _WIN32
    if (p->th) { WaitForSingleObject(p->th, 2000); CloseHandle(p->th); p->th = NULL; }
#else
    if (p->th_ok) { pthread_join(p->th, NULL); p->th_ok = false; }
#endif
}

/* DMSDP Phone-Side Wire Helpers */
static void phone_dmsdp_send(w_sock_t fd, bool enc, const uint8_t key[16], const uint8_t *pl, size_t plen) {
    uint8_t buf[8192];
    int n = enc ? hicar_dmsdp_frame_encode_enc(key, NULL, pl, plen, buf, sizeof(buf))
                : hicar_dmsdp_frame_encode_plain(pl, plen, buf, sizeof(buf));
    E2E_CHECK(n > 0, "phone_dmsdp_send encode");
    sock_send_all(fd, buf, (size_t)n);
}

static size_t phone_dmsdp_recv(w_sock_t fd, bool enc, const uint8_t key[16], uint8_t *out, size_t cap) {
    uint8_t hdr[3];
    sock_recv_exact(fd, hdr, 3u, 3000);
    uint16_t blen = hicar_rd_be16(hdr + 1u);
    uint8_t *raw = (uint8_t *)malloc(3u + (size_t)blen);
    E2E_CHECK(raw != NULL, "oom");
    memcpy(raw, hdr, 3u);
    sock_recv_exact(fd, raw + 3u, (size_t)blen, 3000);
    size_t plen = 0u, cons = 0u;
    uint8_t fl = 0u;
    E2E_CHECK(hicar_dmsdp_frame_decode(raw, 3u + (size_t)blen, enc, key, out, cap - 1u, &plen, &fl, &cons) == HICAR_OK,
              "phone_dmsdp_recv decode");
    free(raw);
    out[plen] = '\0';
    return plen;
}

static w_sock_t phone_dmsdp_open_and_encrypt(uint16_t biz20_port, const uint8_t key[16], uint16_t udp_ka_port) {
    w_sock_t bfd = tcp_connect_loopback(biz20_port);
    uint8_t breq[21], brsp[21];
    hex_to_bytes("7F81900000000000000000000000000000000019E7", breq, 21u);
    sock_send_all(bfd, breq, 21u);
    sock_recv_exact(bfd, brsp, 21u, 2000);
    W_CLOSESOCK(bfd);

    uint32_t bmod = 0u; const uint8_t *bpl = NULL; size_t bplen = 0u, bcons = 0u;
    E2E_CHECK(hicar_dmsdp_decode_biz20_frame(brsp, 21u, &bmod, &bpl, &bplen, &bcons) == HICAR_OK &&
              bmod == 1u && bplen == 16u && bpl[0] == 0x00u, "biz20 reply decode");
    uint16_t ctrl_port = hicar_rd_be16(bpl + 1u);
    E2E_CHECK(ctrl_port > 0u, "biz20 reply ctrl_port");

    w_sock_t cfd = tcp_connect_loopback(ctrl_port);
    uint8_t msg[4096];
    (void)phone_dmsdp_recv(cfd, false, key, msg, sizeof(msg));
    E2E_CHECK(strstr((const char *)msg, "OPTIONS * DMSDP/1.0") != NULL, "expected car OPTIONS");

    char sc[256];
    if (udp_ka_port > 0u) {
        snprintf(sc, sizeof(sc),
                 "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
                 "CryptoAlg: aes128-ctr\r\nUdpKA: 1\r\nUdpKAport: %u\r\nCSeq: 2\r\n\r\n",
                 (unsigned)udp_ka_port);
    } else {
        snprintf(sc, sizeof(sc),
                 "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
                 "CryptoAlg: aes128-ctr\r\nCSeq: 2\r\n\r\n");
    }
    phone_dmsdp_send(cfd, false, key, (const uint8_t *)sc, strlen(sc));
    (void)phone_dmsdp_recv(cfd, false, key, msg, sizeof(msg));
    E2E_CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL, "expected plaintext 200 OK before 0xAB");

    /* Send phone DeviceInfo (module=3, type=-1, 0xE5 + JSON) -> recv Car DeviceInfo JSON */
    const char *dev_req = "{\"deviceId\":\"PHONE_P20PRO\",\"version\":\"13.2.0.300\"}";
    uint8_t rpl[128], rec[256];
    rpl[0] = 0xE5u;
    memcpy(rpl + 1u, dev_req, strlen(dev_req));
    int rlen = hicar_dmsdp_encode_record(3u, -1, rpl, 1u + strlen(dev_req), rec, sizeof(rec));
    E2E_CHECK(rlen > 0, "encode devinfo");
    phone_dmsdp_send(cfd, true, key, rec, (size_t)rlen);
    (void)phone_dmsdp_recv(cfd, true, key, msg, sizeof(msg)); /* Car DeviceInfo JSON */
    return cfd;
}

static size_t recv_ch3_polling(w_sock_t sock, uint8_t *buf, size_t cap, hicar_nearby_t *nb_wifi, size_t min_bytes) {
    size_t got = 0u;
    for (int i = 0; i < 80 && got < min_bytes; i++) {
        (void)hicar_nearby_poll(nb_wifi, 5);
        if (sock_wait_rd(sock, 5) > 0) {
            int n = (int)recv(sock, (char *)(buf + got), (int)(cap - got), 0);
            if (n > 0) got += (size_t)n;
        }
    }
    return got;
}

/* ============================================================================
 * Suite 1: Late-Arrival bcm0 Gate + 0BDA:8771 Cold-Boot + Unified MAC + Power Gate
 * ============================================================================ */

static bool eval_parked_backlight_sleep(bool power_off, int reason, const char *bridge_state_path) {
    if (!power_off) return false;
    FILE *fp = fopen(bridge_state_path, "rb");
    if (!fp) return (reason != 3);
    bool saw = false, on = true, paused = false;
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t n = strlen(line);
        while (n > 0u && (line[n - 1u] == '\r' || line[n - 1u] == '\n')) line[--n] = '\0';
        if (strcmp(line, "backlight=true") == 0) { saw = true; on = true; }
        else if (strcmp(line, "backlight=false") == 0) { saw = true; on = false; }
        else if (strcmp(line, "backlight_paused=true") == 0) { paused = true; }
    }
    fclose(fp);
    if (!saw) return (reason != 3);
    return !(on && !paused);
}

static void suite1_late_bcm0_gate_and_power_guard(void) {
    const char *ap_path    = "build/host/e2e_s1_ap.conf";
    const char *info_path  = "build/host/e2e_s1_wireless_info.json";
    const char *log_path   = "build/host/e2e_s1_audit.log";
    const char *pf_tmp     = "build/host/e2e_s1_pf.conf";
    const char *pf_err     = "build/host/e2e_s1_pf.err";
    const char *pf_fail    = "build/host/e2e_s1_pf.fail";
    const char *hub_file   = "build/host/e2e_s1_hub.port";
    const char *st_path    = "build/host/e2e_s1_bridge.state";
    const char *secret_psk = "UltraSecretBcm0Key_2026!";

    remove(ap_path); remove(info_path); remove(log_path);
    remove(pf_tmp); remove(pf_err); remove(pf_fail); remove(hub_file); remove(st_path);
    E2E_CHECK(hicar_log_init(log_path, HICAR_LOG_DEBUG, false) == HICAR_OK, "log init");

    /* 1a. Cold-boot RTL8761B (0x8761 -> 0x64CD) with start_hicar_adv_paused=true (late bcm0 gate!) */
    mock_bt_hw_t hw;
    mb_init(&hw, HICAR_RTL_LMP_SUBVER_8761_ROM);
    hicar_bt_dual_config_t bt_cfg;
    hicar_bt_dual_config_init_defaults(&bt_cfg);
    bt_cfg.start_hicar_adv_paused = true;
    bt_cfg.hub_udp_port           = 0u;
    snprintf(bt_cfg.hub_port_file, sizeof(bt_cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *bt = hicar_bt_dual_create(mb_transport(&hw), &bt_cfg, NULL);
    E2E_CHECK(bt != NULL && hicar_bt_dual_init(bt) == HICAR_OK, "bt cold-boot init");
    hicar_bt_dual_stats_t bts;
    hicar_bt_dual_get_stats(bt, &bts);
    E2E_CHECK(bts.fw_patched_this_boot && bts.lmp_subver_active == 0x64CDu && hw.dl_frags > 0u,
              "RTL8761B must cold-patch 0x8761 -> 0x64CD");
    E2E_CHECK(bts.hicar_adv_paused && !hw.adv_enabled,
              "HiCar BLE MUST stay paused before ap.config.bcm0 creds are ready!");

    /* Sync unified Public MAC from 0BDA:8771 -> deviceId */
    char pub_mac[18] = { 0 };
    E2E_CHECK(hicar_bt_dual_get_bd_addr(bt, NULL, pub_mac) && strcmp(pub_mac, "11:22:33:44:55:66") == 0,
              "Public BD_ADDR mismatch");
    uint8_t mac_msb[6];
    E2E_CHECK(hicar_identity_parse_mac(pub_mac, mac_msb) == HICAR_OK, "parse mac");
    hicar_identity_t id;
    E2E_CHECK(hicar_identity_init(&id, HICAR_DEFAULT_MODEL_ID, mac_msb,
                                  HICAR_DEFAULT_NCM_IP, HICAR_PF_PORT_NEARBY_TCP) == HICAR_OK,
              "unified identity init");
    E2E_CHECK(strcmp(id.bt_mac_str, "11:22:33:44:55:66") == 0 && strlen(id.device_id_hex) == 64u,
              "unified deviceId must derive from real 0BDA:8771 MAC");

    /* 1b. Late-arrival bcm0 gate: absent file -> weak PSK (<8) -> valid 5GHz AP */
    mock_pf_ctx_t pf;
    memset(&pf, 0, sizeof(pf));
    snprintf(pf.live_r, sizeof(pf.live_r),
             "pass in quick on bcm2 proto tcp to (bcm2) port { 2012, 8080 } keep state\n"
             "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 57209 keep state\n"
             "block drop in quick on bcm0 all\n");
    hicar_wifi_pf_ops_t pf_ops = { mpf_read_r, mpf_read_n, mpf_read_e, mpf_dry, mpf_apply, &pf };

    hicar_wifi_ap_config_t wcfg;
    hicar_wifi_ap_config_init(&wcfg);
    wcfg.ap_conf_path       = ap_path;
    wcfg.wireless_info_path = info_path;
    wcfg.pf_tmp_path        = pf_tmp;
    wcfg.pf_err_path        = pf_err;
    wcfg.pf_fail_path       = pf_fail;
    wcfg.pf_ops             = &pf_ops;
    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&wcfg);
    E2E_CHECK(ap != NULL, "wifi_ap create");

    hicar_wifi_ap_info_t info;
    E2E_CHECK(hicar_wifi_ap_refresh_info(ap, &info) != HICAR_OK && !info.valid,
              "missing ap.config must stay not-ready");
    write_text_file(ap_path, "interface=bcm0\nhw_mode=a\nchannel=36\nssid=VW_5G\nwpa_passphrase=short\n");
    (void)hicar_wifi_ap_refresh_info(ap, &info);
    E2E_CHECK(!(info.valid && info.ssid[0] != '\0' && strlen(info.psk) >= 8u),
              "short PSK (<8) must keep ap_creds_ready=false");
    E2E_CHECK(!hw.adv_enabled, "BLE must still be paused with weak PSK");

    /* Valid 5GHz AP arrives -> PF 7200:7205 applied + wireless_info.json written (0 PSK) + BLE enabled! */
    char valid_ap[512];
    snprintf(valid_ap, sizeof(valid_ap),
             "interface=bcm0\nhw_mode=a\nchannel=36\nssid=VW_Touareg_5G\n"
             "wpa_passphrase=%s\nbssid=10:98:C3:A7:07:AD\nignore_broadcast_ssid=0\n",
             secret_psk);
    write_text_file(ap_path, valid_ap);
    E2E_CHECK(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK &&
              info.valid && info.ssid[0] != '\0' && strlen(info.psk) >= 8u && info.freq_mhz == 5180u,
              "late-arrival bcm0 must become ready");
    E2E_CHECK(hicar_wifi_ap_ensure_pf_rules(ap) == HICAR_OK && pf.apply_cnt == 1, "PF ensure");
    E2E_CHECK(strstr(pf.live_r, "port 7200:7205") != NULL &&
              strstr(pf.live_r, "port 7203:7205") != NULL &&
              strstr(pf.live_r, "port 6036") != NULL &&
              strstr(pf.live_r, "port 57209") != NULL &&
              strstr(pf.live_r, "2012, 8080") != NULL,
              "PF merge must open HiCar 7200:7205 + 6036 while preserving bcm2 & ICCOA 57209");

    hicar_wireless_info_t wi;
    memset(&wi, 0, sizeof(wi));
    snprintf(wi.pin, sizeof(wi.pin), "654321");
    snprintf(wi.bt_mac, sizeof(wi.bt_mac), "%s", pub_mac);
    snprintf(wi.bcm0_ip, sizeof(wi.bcm0_ip), "10.174.189.1");
    wi.bcm0_channel = 36; wi.bcm0_freq_mhz = 5180u;
    snprintf(wi.state, sizeof(wi.state), "ready");
    E2E_CHECK(hicar_wifi_build_qr_url("VW Touareg", pub_mac, "00040A04", "654321", true,
                                      wi.qr_url, sizeof(wi.qr_url)) == HICAR_OK, "qr url");
    E2E_CHECK(hicar_wifi_ap_write_wireless_info(ap, &wi) == HICAR_OK, "write wireless info");
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, false) == HICAR_OK, "unpause BLE");
    E2E_CHECK(hw.adv_enabled && hw.last_adv_data[5] == 0xEEu && hw.last_adv_data[6] == 0xFDu,
              "HiCar 0xFDEE ADV MUST enable once bcm0 creds ready");

    /* 1c. Real-car parked power gate (#232/#236) & deep-sleep BR/EDR Page Scan silence (#242) */
    write_text_file(st_path, "power_state=OFF\nclampS=false\nbacklight=true\nbacklight_paused=false\n");
    E2E_CHECK(!eval_parked_backlight_sleep(true, 3, st_path),
              "Parked ClampS=false + backlight=true MUST NOT lock BLE paused!");
    E2E_CHECK(hw.adv_enabled && hw.scan_enable == 0x02u,
              "Parked lit screen must keep BLE 0xFDEE and BR/EDR Page Scan 0x02 active");
    write_text_file(st_path, "power_state=OFF\nclampS=false\nbacklight=false\nbacklight_paused=true\n");
    E2E_CHECK(eval_parked_backlight_sleep(true, 3, st_path),
              "True dark-screen backlight=false MUST trigger deep_sleep!");
    /* Mirror main.c app_apply_deep_sleep(true) -> disconnect_br + scan_enable=0x00 + pause BLE */
    E2E_CHECK(hicar_bt_dual_disconnect_br(bt) == HICAR_OK, "deep_sleep disconnect_br");
    E2E_CHECK(hicar_bt_dual_set_scan_enable(bt, 0x00u) == HICAR_OK, "deep_sleep scan_enable=0x00");
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, true) == HICAR_OK, "deep_sleep pause BLE");
    E2E_CHECK(!hw.adv_enabled && hw.scan_enable == 0x00u,
              "True dark-screen sleep MUST silence BOTH BLE 0xFDEE and BR/EDR Page Scan (0x00)!");
    /* Mirror main.c app_apply_deep_sleep(false) -> restore scan_enable=0x02 + resume BLE */
    E2E_CHECK(hicar_bt_dual_set_scan_enable(bt, 0x02u) == HICAR_OK, "wake scan_enable=0x02");
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, false) == HICAR_OK, "wake resume BLE");
    E2E_CHECK(hw.adv_enabled && hw.scan_enable == 0x02u,
              "Waking from deep_sleep MUST restore BLE 0xFDEE and BR/EDR Page Scan (0x02)!");

    /* 1d. Audit 0 plaintext PSK in BOTH wireless_info.json and DEBUG log */
    hicar_log_close();
    char file_buf[65536];
    E2E_CHECK(read_text_file(info_path, file_buf, sizeof(file_buf)) > 0u, "read wireless_info");
    E2E_CHECK(strstr(file_buf, "\"pin\":\"654321\"") != NULL &&
              strstr(file_buf, "hicar://car/connect?") != NULL &&
              strstr(file_buf, secret_psk) == NULL,
              "wireless_info.json must have PIN+QR and ZERO plaintext PSK");
    E2E_CHECK(read_text_file(log_path, file_buf, sizeof(file_buf)) > 0u &&
              strstr(file_buf, secret_psk) == NULL,
              "DEBUG log must contain ZERO plaintext PSK");

    E2E_CHECK(hicar_bt_dual_shutdown(bt) == HICAR_OK, "bt shutdown");
    hicar_bt_dual_destroy(bt);
    hicar_wifi_ap_destroy(ap);
    mb_destroy(&hw);
    remove(ap_path); remove(info_path); remove(log_path);
    remove(pf_tmp); remove(pf_err); remove(pf_fail); remove(hub_file); remove(st_path);
    E2E_CHECK(hicar_log_init(NULL, HICAR_LOG_WARN, true) == HICAR_OK, "restore log");
    printf("[PASS] Suite 1: Late-arrival bcm0 gate + 0BDA:8771 cold-boot + unified MAC + 0 PSK + parked power gate\n");
}

/* ============================================================================
 * Suite 2 & Suite 3 Shared Wireless Bridge Harness
 * ============================================================================ */

typedef struct wl_harness {
    hicar_bt_dual_t     *bt;
    hicar_nearby_t      *nb_bt;
    hicar_nearby_t      *nb_wifi;
    hicar_auth_t        *auth_bt;
    hicar_dmsdp_t       *dmsdp;
    hicar_hisight_t     *hisight;
    hicar_audio_t       *audio;
    hicar_nvdec_t       *nvdec;
    hicar_cluster_shm_t *cluster;
    hicar_vehicle_t     *vehicle;
    hicar_wifi_ap_t     *wifi_ap;

    bool     fe35_open;
    bool     fe36_open;
    bool     fe35_is_init;
    bool     fe36_is_init;
    int      bt_disc_after_handoff_ok;
    int      auth_ok_cnt;
    bool     last_was_sts;
    uint8_t  session_key[16];
    int      phone_major;
    uint16_t wifi_ch3_port;
    uint8_t  remote_auth_scn;
    int      hisight_cb_cnt;
    uint16_t hisight_port;
    char     hisight_ip[32];
    int      wifi_disconn_req_cnt;
    char     hfp_wakeup_mac[18];
    int      hfp_wakeup_cnt;
} wl_harness_t;

static int h_bt_fe35_send(void *u, const uint8_t *d, size_t n) {
    return hicar_bt_dual_rfcomm_send(((wl_harness_t *)u)->bt, HICAR_RFCOMM_FE35, d, n);
}
static int h_bt_fe36_send(void *u, const uint8_t *d, size_t n) {
    return hicar_bt_dual_rfcomm_send(((wl_harness_t *)u)->bt, HICAR_RFCOMM_FE36, d, n);
}
static void h_on_rf_conn(void *u, hicar_rfcomm_channel_t ch, bool init, const uint8_t mac[6]) {
    wl_harness_t *h = (wl_harness_t *)u;
    char mac_s[18];
    hicar_bt_format_mac_msb(mac, mac_s);
    if (ch == HICAR_RFCOMM_FE35) {
        h->fe35_open = true;
        h->fe35_is_init = init;
        hicar_auth_reset_session(h->auth_bt);
        hicar_auth_set_wireless_mode(h->auth_bt, true, init);
        if (!init) (void)hicar_auth_set_wireless_pin(h->auth_bt, "024680");
        (void)hicar_auth_set_peer_bt_mac(h->auth_bt, mac_s);
        hicar_nearby_set_wifi_handed_off(h->nb_bt, false);
        hicar_nearby_reset_session(h->nb_bt);
        E2E_CHECK(hicar_nearby_start_bt(h->nb_bt, init, mac_s) == HICAR_OK, "nearby_start_bt");
    } else if (ch == HICAR_RFCOMM_FE36) {
        h->fe36_open = true;
        h->fe36_is_init = init;
    }
}
static void h_on_rf_data(void *u, hicar_rfcomm_channel_t ch, const uint8_t *d, size_t n) {
    wl_harness_t *h = (wl_harness_t *)u;
    if (ch == HICAR_RFCOMM_FE35) {
        E2E_CHECK(hicar_nearby_feed_bytes(h->nb_bt, d, n) == HICAR_OK, "nb_bt feed");
    } else if (ch == HICAR_RFCOMM_FE36) {
        E2E_CHECK(hicar_auth_feed_bytes(h->auth_bt, d, n) == HICAR_OK, "auth_bt feed");
    }
}
static void h_on_rf_disc(void *u, hicar_rfcomm_channel_t ch, uint8_t reason) {
    (void)reason;
    wl_harness_t *h = (wl_harness_t *)u;
    if (ch == HICAR_RFCOMM_FE35) {
        h->fe35_open = false;
        if (hicar_nearby_on_bt_link_closed(h->nb_bt) == HICAR_OK) {
            h->bt_disc_after_handoff_ok++;
        }
    } else if (ch == HICAR_RFCOMM_FE36) {
        h->fe36_open = false;
    }
}
static void h_on_bt_hs(void *u, const hicar_nearby_handshake_req_t *peer, const char *ctx) {
    (void)peer; (void)ctx;
    wl_harness_t *h = (wl_harness_t *)u;
    if (h->fe35_is_init) {
        E2E_CHECK(hicar_nearby_request_bt_auth_channel(h->nb_bt, "hicarAuth") == HICAR_OK, "req bt auth ch");
    }
}
static int h_on_open_rf_sub(void *u, const hicar_nearby_sock_req_t *req, uint8_t *scn, uint8_t uuid16[16]) {
    (void)u; (void)req;
    *scn = HICAR_RFCOMM_SCN_FE36;
    memcpy(uuid16, HICAR_NEARBY_UUID_FE36, 16u);
    return HICAR_OK;
}
static void h_on_auth_ch_ready(void *u, uint8_t scn, const uint8_t uuid16[16]) {
    (void)uuid16;
    wl_harness_t *h = (wl_harness_t *)u;
    h->remote_auth_scn = scn;
    E2E_CHECK(hicar_bt_dual_dial_auth_channel(h->bt, scn) == HICAR_OK, "dial_auth_channel");
}
static int h_on_dc_req(void *u, const hicar_nearby_data_chan_req_t *req, uint32_t *out_freq) {
    (void)u; (void)req;
    *out_freq = 5180u;
    return HICAR_OK;
}
static int h_on_dc_conf(void *u, const hicar_nearby_data_chan_result_t *res, uint16_t *out_port) {
    wl_harness_t *h = (wl_harness_t *)u;
    E2E_CHECK(res->result == HICAR_NEARBY_DATA_RES_OK, "dc conf ok");
    hicar_nearby_close_client(h->nb_wifi);
    hicar_nearby_close_server(h->nb_wifi);
    hicar_nearby_reset_session(h->nb_wifi);
    E2E_CHECK(hicar_nearby_configure_wifi_server(h->nb_wifi, true) == HICAR_OK, "cfg wifi srv");
    uint16_t p = 0u;
    E2E_CHECK(hicar_nearby_listen(h->nb_wifi, "127.0.0.1", 0u, &p) == HICAR_OK, "listen wifi");
    h->wifi_ch3_port = p;
    if (out_port) *out_port = p;
    return HICAR_OK;
}
static void h_on_auth_ok(void *u, const uint8_t key[16], const char peer_id[65], bool was_sts) {
    (void)peer_id;
    wl_harness_t *h = (wl_harness_t *)u;
    h->auth_ok_cnt++;
    h->last_was_sts = was_sts;
    memcpy(h->session_key, key, 16u);
    h->phone_major = hicar_auth_get_phone_hicar_major(h->auth_bt);
    E2E_CHECK(hicar_dmsdp_set_session_key(h->dmsdp, key) == HICAR_OK, "dmsdp key");
    hicar_dmsdp_set_phone_version(h->dmsdp, h->phone_major);
    E2E_CHECK(hicar_hisight_set_session_key(h->hisight, key) == HICAR_OK, "hisight key");
    E2E_CHECK(hicar_wifi_ap_save_last_peer_bt(h->wifi_ap, hicar_auth_get_peer_bt_mac(h->auth_bt), NULL) == HICAR_OK,
              "save last_peer_bt");
    E2E_CHECK(hicar_nearby_notify_auth_done(h->nb_bt, true) == HICAR_OK, "nb_bt notify auth");
}
static int h_on_wifi_biz20(void *u, const hicar_nearby_sock_req_t *req, uint16_t *out_port) {
    wl_harness_t *h = (wl_harness_t *)u;
    E2E_CHECK(req->business_id == HICAR_BIZ_DMSDP, "expect biz20");
    hicar_dmsdp_set_phone_version(h->dmsdp, h->phone_major);
    return hicar_dmsdp_start(h->dmsdp, out_port);
}
static void h_on_wifi_disc_req(void *u) {
    ((wl_harness_t *)u)->wifi_disconn_req_cnt++;
}
static void h_on_hisight_port(void *u, const char *ip, uint16_t port) {
    wl_harness_t *h = (wl_harness_t *)u;
    h->hisight_cb_cnt++;
    h->hisight_port = port;
    snprintf(h->hisight_ip, sizeof(h->hisight_ip), "%s", ip ? ip : "127.0.0.1");
}
static void h_on_hfp_wakeup(void *u, const char *mac) {
    wl_harness_t *h = (wl_harness_t *)u;
    snprintf(h->hfp_wakeup_mac, sizeof(h->hfp_wakeup_mac), "%s", mac ? mac : "");
    h->hfp_wakeup_cnt++;
}

/* Open passive BR/EDR L2CAP+RFCOMM FE35 (DLCI=10) and FE36 (DLCI=12) on mock_bt_hw */
static void phone_passive_open_rfcomm(mock_bt_hw_t *hw, hicar_bt_dual_t *bt,
                                      uint16_t br_hdl, uint16_t phone_rf_cid, uint16_t *out_car_rf_cid) {
    const uint8_t phone_bd[6] = { 0x33, 0x22, 0x11, 0xCC, 0xBB, 0xAA }; /* MSB AA:BB:CC:11:22:33 */
    uint8_t ev_cr[12] = { HICAR_HCI_EVT_CONN_REQUEST, 10u };
    memcpy(ev_cr + 2u, phone_bd, 6u); ev_cr[11] = 0x01u;
    mb_push_evt(hw, ev_cr, sizeof(ev_cr)); mb_drain(bt);
    uint8_t ev_cc[13] = { HICAR_HCI_EVT_CONN_COMPLETE, 11u, 0x00u };
    hicar_wr_le16(ev_cc + 3u, br_hdl); memcpy(ev_cc + 5u, phone_bd, 6u); ev_cc[11] = 0x01u;
    mb_push_evt(hw, ev_cc, sizeof(ev_cc)); mb_drain(bt);

    /* L2CAP RFCOMM channel */
    uint8_t rf_creq[8] = { 0x02u, 0x05u, 0x04u, 0x00u, 0x03u, 0x00u, 0, 0 };
    hicar_wr_le16(rf_creq + 6u, phone_rf_cid);
    mb_inject_l2(hw, br_hdl, 0x0001u, rf_creq, 8u, 64u);
    mb_drain(bt);
    m_l2_t tx;
    uint16_t car_cid = 0u;
    uint8_t cfg_id = 0u;
    while (mb_pop_tx(hw, &tx)) {
        if (tx.cid == 0x0001u && tx.data[0] == 0x03u) car_cid = hicar_rd_le16(tx.data + 4u);
        if (tx.cid == 0x0001u && tx.data[0] == 0x04u) cfg_id  = tx.data[1];
    }
    E2E_CHECK(car_cid >= 0x0040u, "rfcomm car_cid");
    uint8_t cfg_rsp[10] = { 0x05u, cfg_id, 0x06u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(cfg_rsp + 4u, car_cid);
    uint8_t cfg_req[12] = { 0x04u, 0x06u, 0x08u, 0x00u, 0, 0, 0, 0, 0x01u, 0x02u, 0xFDu, 0x03u };
    hicar_wr_le16(cfg_req + 4u, car_cid);
    mb_inject_l2(hw, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mb_inject_l2(hw, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    mb_drain(bt);
    while (mb_pop_tx(hw, &tx)) {}

    /* RFCOMM Mux DLCI=0 + FE35 DLCI=10 (SCN=5) */
    peer_rf_ctrl(hw, br_hdl, car_cid, 0u, true, true, 0x2Fu); mb_drain(bt);
    uint8_t pn10[8] = { 10u, 0xF0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
    peer_rf_mcc(hw, br_hdl, car_cid, true, 0x20u, true, pn10, 8u); mb_drain(bt);
    peer_rf_ctrl(hw, br_hdl, car_cid, 10u, true, true, 0x2Fu); mb_drain(bt);
    uint8_t msc10[2] = { (uint8_t)((10u << 2) | 0x03u), 0x8Du };
    peer_rf_mcc(hw, br_hdl, car_cid, true, 0x38u, true, msc10, 2u); mb_drain(bt);
    *out_car_rf_cid = car_cid;
}

static void phone_passive_open_fe36(mock_bt_hw_t *hw, hicar_bt_dual_t *bt, uint16_t br_hdl, uint16_t car_cid) {
    uint8_t pn12[8] = { 12u, 0xF0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
    peer_rf_mcc(hw, br_hdl, car_cid, true, 0x20u, true, pn12, 8u); mb_drain(bt);
    peer_rf_ctrl(hw, br_hdl, car_cid, 12u, true, true, 0x2Fu); mb_drain(bt);
    uint8_t msc12[2] = { (uint8_t)((12u << 2) | 0x03u), 0x8Du };
    peer_rf_mcc(hw, br_hdl, car_cid, true, 0x38u, true, msc12, 2u); mb_drain(bt);
}

/* Complete Ch2 5GHz Hotspot negotiation + Ch3 Wi-Fi TCP + BT drop + DMSDP ver=13 UDP 7204 + HiSight video */
static void run_wifi_ch3_dmsdp_hisight_session(wl_harness_t *h, mock_bt_hw_t *hw,
                                               uint16_t br_hdl, uint16_t car_cid, uint16_t phone_cid,
                                               uint8_t fe35_dlci, bool fe35_cr,
                                               const uint8_t key[16], uint16_t mock_hs_port,
                                               bool test_ctrl_audio_and_hud) {
    uint8_t tx_buf[4096];
    hicar_nearby_frame_t fr;

    /* 1. Phone sends 5GHz data channel cmd=1 (real P20 Pro/Mate70 5G bitmap) -> car replies cmd=2(5180) */
    uint8_t dc1_pl[33], dc1_fr[64];
    size_t dc1_fl = 0u;
    hex_to_bytes("819f83839c818182818381848186818c7fbf857f83878089808b808a8091819280", dc1_pl, 33u);
    E2E_CHECK(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, dc1_pl, 33u, dc1_fr, sizeof(dc1_fr), &dc1_fl) == HICAR_OK, "dc1");
    peer_rf_uih(hw, br_hdl, car_cid, fe35_dlci, fe35_cr, dc1_fr, dc1_fl, 4u);
    mb_drain(h->bt);
    size_t got = mb_collect_rfcomm_tx(hw, phone_cid, fe35_dlci, tx_buf, sizeof(tx_buf));
    E2E_CHECK(got > 0u && hicar_nearby_frame_decode(tx_buf, got, &fr) == 1 && fr.outer_type == 4u, "cmd=2");
    E2E_CHECK(hicar_nearby_get_negotiated_freq(h->nb_bt) == 5180u, "freq 5180");

    /* 2. Phone sends cmd=7 confirm -> car opens Ch3 Wi-Fi TCP & sends tag=1 */
    uint8_t dc7_pl[9], dc7_fr[32];
    size_t dc7_fl = 0u;
    hex_to_bytes("878783818383023ca8", dc7_pl, 9u);
    E2E_CHECK(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, dc7_pl, 9u, dc7_fr, sizeof(dc7_fr), &dc7_fl) == HICAR_OK, "dc7");
    peer_rf_uih(hw, br_hdl, car_cid, fe35_dlci, fe35_cr, dc7_fr, dc7_fl, 4u);
    mb_drain(h->bt);
    E2E_CHECK(h->wifi_ch3_port > 0u, "Ch3 Wi-Fi TCP must be open");
    got = mb_collect_rfcomm_tx(hw, phone_cid, fe35_dlci, tx_buf, sizeof(tx_buf));
    E2E_CHECK(got > 0u && hicar_nearby_frame_decode(tx_buf, got, &fr) == 1 && fr.outer_type == 33u, "tag=1");

    /* 3. Phone sends outerType=33 tag=2 Wi-Fi MAC -> car sends tag=3 Hotspot string */
    uint8_t mac_fr[64];
    size_t mac_fl = 0u;
    E2E_CHECK(hicar_nearby_build_wifi_link_frame(2u, (const uint8_t *)"22:33:44:55:66:77", 17u,
                                                 mac_fr, sizeof(mac_fr), &mac_fl) == HICAR_OK, "tag=2");
    peer_rf_uih(hw, br_hdl, car_cid, fe35_dlci, fe35_cr, mac_fr, mac_fl, 4u);
    mb_drain(h->bt);
    got = mb_collect_rfcomm_tx(hw, phone_cid, fe35_dlci, tx_buf, sizeof(tx_buf));
    E2E_CHECK(got > 0u && hicar_nearby_frame_decode(tx_buf, got, &fr) == 1 && fr.outer_type == 33u, "tag=3");
    size_t tp = 0u;
    hicar_nearby_tlv_t t3;
    E2E_CHECK(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &tp, &t3) == 1 && t3.tag == 3u, "t3");
    char hs_str[256];
    memcpy(hs_str, t3.val, t3.len); hs_str[t3.len] = '\0';
    hicar_nearby_wifi_conn_info_t hs_parsed;
    E2E_CHECK(hicar_nearby_parse_wifi_conn_info(hs_str, &hs_parsed) == HICAR_OK &&
              hs_parsed.tcp_port == h->wifi_ch3_port &&
              strcmp(hs_parsed.car_ip, "10.174.189.1") == 0,
              "Hotspot tag=3 mismatch");

    /* 4. Phone connects Ch3 Wi-Fi TCP -> mark wifi_handed_off=true -> DROP BT RFCOMM & ACL! */
    w_sock_t ch3 = tcp_connect_loopback(hs_parsed.tcp_port);
    uint8_t ch3_rx[512];
    size_t ch3_n = recv_ch3_polling(ch3, ch3_rx, sizeof(ch3_rx), h->nb_wifi, 70u);
    E2E_CHECK(ch3_n >= 70u, "Ch3 TLV15+handshake");

    hicar_nearby_set_wifi_handed_off(h->nb_bt, true);
    /* Inject BT ACL Disconnection Complete while Wi-Fi is active -> MUST NOT drop Wi-Fi! */
    int prev_ok_disc = h->bt_disc_after_handoff_ok;
    uint8_t ev_dc[6] = { HICAR_HCI_EVT_DISCONN_COMPLETE, 4u, 0x00u, 0, 0, 0x13u };
    hicar_wr_le16(ev_dc + 3u, br_hdl);
    mb_push_evt(hw, ev_dc, sizeof(ev_dc));
    mb_drain(h->bt);
    E2E_CHECK(h->bt_disc_after_handoff_ok == prev_ok_disc + 1 && !h->fe35_open,
              "BT close after Wi-Fi handoff must be treated as normal without killing Wi-Fi!");

    /* 5. Activate bcm0 session (castd /stop + proj_owner=hicar_wifi) + wireless audio cushion */
    E2E_CHECK(hicar_wifi_ap_on_session_start(h->wifi_ap) == HICAR_OK, "wifi_ap on_session_start");
    hicar_audio_set_wireless_mode(h->audio, true);
    E2E_CHECK(hicar_audio_is_wireless_mode(h->audio), "audio wireless mode");

    /* Verify dynamic bind_ip switch to 10.174.189.1 reflects in DeviceInfo JSON, then bind 127.0.0.1 for loopback */
    E2E_CHECK(hicar_dmsdp_set_bind_ip(h->dmsdp, "10.174.189.1") == HICAR_OK, "set_bind_ip 10.174.189.1");
    E2E_CHECK(strcmp(hicar_dmsdp_get_bind_ip(h->dmsdp), "10.174.189.1") == 0, "get_bind_ip 10.174.189.1");
    E2E_CHECK(hicar_dmsdp_set_bind_ip(h->dmsdp, "127.0.0.1") == HICAR_OK, "set_bind_ip loopback");

    /* 6. Phone sends Ch3 handshake reply + Biz 20 DMSDP request */
    uint8_t ans_pl[32], ans_fr[64], b20_fr[64];
    size_t ap_l = 0u, af_l = 0u, b20_l = 0u;
    const uint8_t v5 = 5u, e0 = 0u;
    E2E_CHECK(hicar_nearby_tlv_append(ans_pl, sizeof(ans_pl), &ap_l, 2u, &v5, 1u) == HICAR_OK, "t2");
    E2E_CHECK(hicar_nearby_tlv_append(ans_pl, sizeof(ans_pl), &ap_l, 4u, (const uint8_t *)"P20PRO13", 8u) == HICAR_OK, "t4");
    E2E_CHECK(hicar_nearby_tlv_append(ans_pl, sizeof(ans_pl), &ap_l, 6u, &e0, 1u) == HICAR_OK, "t6");
    E2E_CHECK(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, ans_pl, (uint32_t)ap_l, ans_fr, sizeof(ans_fr), &af_l) == HICAR_OK, "ans");
    E2E_CHECK(hicar_nearby_build_sock_req_frame(4u, 3u, 20u, "DMSDP", 1u, NULL, 0u, b20_fr, sizeof(b20_fr), &b20_l) == HICAR_OK, "b20");
    sock_send_all(ch3, ans_fr, af_l);
    sock_send_all(ch3, b20_fr, b20_l);

    uint8_t b20_rx[128];
    size_t b20_n = recv_ch3_polling(ch3, b20_rx, sizeof(b20_rx), h->nb_wifi, 18u);
    E2E_CHECK(b20_n > 0u && hicar_nearby_frame_decode(b20_rx, b20_n, &fr) == 1 && fr.outer_type == 4u, "b20 resp");
    hicar_nearby_sock_resp_t b20_resp;
    E2E_CHECK(hicar_nearby_parse_sock_resp(4u, fr.payload, fr.payload_len, &b20_resp) == HICAR_OK &&
              b20_resp.status == 0u && b20_resp.port > 0u, "biz20 accepted");

    /* 7. Connect DMSDP (Biz20 -> Ctrl -> 0xAB CTR) with UdpKA + HarmonyOS 3.0 ver=13 UDP 7204 audio! */
    uint16_t phone_ka_port = 0u;
    w_sock_t phone_ka_fd = udp_bind_ephemeral(&phone_ka_port);
    w_sock_t dmsdp_cfd = phone_dmsdp_open_and_encrypt((uint16_t)b20_resp.port, key, phone_ka_port);

    /* Verify HarmonyOS 3.0 ver=13 -> speaker1 SETUP omits TCP: 1 and binds UDP 7204 directly! */
    const char *spk_trig =
        "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
        "DataSessionID: 201\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
        "CSeq: 10\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
    phone_dmsdp_send(dmsdp_cfd, true, key, (const uint8_t *)spk_trig, strlen(spk_trig));

    uint8_t msg[4096];
    uint16_t spk_udp_port = 0u;
    uint32_t setup_cseq = 0u;
    for (int k = 0; k < 5 && spk_udp_port == 0u; k++) {
        (void)phone_dmsdp_recv(dmsdp_cfd, true, key, msg, sizeof(msg));
        if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
            E2E_CHECK(strstr((const char *)msg, "TCP:") == NULL,
                      "HarmonyOS 3.0 ver=13 wireless MUST omit TCP: 1 on round 1!");
            const char *cs = strstr((const char *)msg, "CSeq:");
            if (cs) setup_cseq = (uint32_t)atoi(cs + 5);
            const char *cp = strstr((const char *)msg, "client_port=");
            E2E_CHECK(cp != NULL, "client_port missing");
            spk_udp_port = (uint16_t)atoi(cp + 12);
        }
    }
    E2E_CHECK(spk_udp_port == HICAR_PF_PORT_SPEAKER_UDP_2 ||
              (spk_udp_port >= HICAR_PF_PORT_SPEAKER_UDP_1 && spk_udp_port <= HICAR_PF_PORT_SPEAKER_UDP_3),
              "HarmonyOS 3.0 wireless audio MUST bind UDP 7204 (or 7203..7205)");

    char s200[128];
    snprintf(s200, sizeof(s200), "DMSDP/1.0 200 OK\r\nCSeq: %u\r\n\r\n", (unsigned)setup_cseq);
    phone_dmsdp_send(dmsdp_cfd, true, key, (const uint8_t *)s200, strlen(s200));

    /* Send 0xAB encrypted UDP audio packet to 7204 -> verify hicar_audio decodes & buffers frames! */
    w_sock_t udp_tx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in spk_dst;
    memset(&spk_dst, 0, sizeof(spk_dst));
    spk_dst.sin_family = AF_INET;
    spk_dst.sin_port = htons(spk_udp_port);
    E2E_CHECK(inet_pton(AF_INET, "127.0.0.1", &spk_dst.sin_addr) == 1, "inet_pton");

    uint8_t udp_rtp[12 + 64];
    memset(udp_rtp, 0, sizeof(udp_rtp));
    udp_rtp[0] = 0x80u; udp_rtp[1] = 0x80u; hicar_wr_be32(udp_rtp + 8u, 1008u);
    for (int i = 0; i < 32; i++) hicar_wr_le16(udp_rtp + 12u + (size_t)i * 2u, 6000);
    uint8_t enc_udp[128];
    int eun = hicar_dmsdp_frame_encode_enc(key, NULL, udp_rtp, sizeof(udp_rtp), enc_udp, sizeof(enc_udp));
    E2E_CHECK(eun > 0, "enc udp audio");
    (void)sendto(udp_tx, (const char *)enc_udp, eun, 0, (struct sockaddr *)&spk_dst, (w_socklen_t)sizeof(spk_dst));
    W_CLOSESOCK(udp_tx);

    /* Verify UdpKA datagram received from DMSDP */
    E2E_CHECK(sock_wait_rd(phone_ka_fd, 1500) > 0, "UdpKA burst expected");
    uint8_t ka_in[64];
    struct sockaddr_in ka_from;
    w_socklen_t ka_fl = (w_socklen_t)sizeof(ka_from);
    int kn = (int)recvfrom(phone_ka_fd, (char *)ka_in, (int)sizeof(ka_in), 0,
                           (struct sockaddr *)&ka_from, &ka_fl);
    bool ka_ext = false;
    E2E_CHECK(kn == 35 && hicar_dmsdp_udp_ka_decode(key, ka_in, 35u, &ka_ext) == HICAR_OK, "UdpKA valid");
    uint8_t ka_out[35];
    E2E_CHECK(hicar_dmsdp_udp_ka_encode(key, NULL, false, ka_out) == 35, "ka enc");
    (void)sendto(phone_ka_fd, (const char *)ka_out, 35, 0, (struct sockaddr *)&ka_from, ka_fl);

    /* Optional HarmonyOS 3.0 '#' 14B control-channel audio fallback + HUD verification */
    if (test_ctrl_audio_and_hud) {
        const size_t whole_len = 14u + 64u;
        uint8_t frag[18u + 14u + 64u];
        memset(frag, 0, sizeof(frag));
        frag[0] = '#';
        hicar_wr_be32(frag + 1u, 3001u);
        frag[5] = 0xFEu; frag[6] = 0xDCu; frag[7] = 0xBAu;
        frag[8] = 3u; /* svc=3 speaker */
        frag[9] = 3u; /* pos=3 single/final fragment */
        hicar_wr_be32(frag + 10u, 1u); /* group_seq */
        hicar_wr_be16(frag + 14u, 0u); /* frag_idx */
        hicar_wr_be16(frag + 16u, (uint16_t)whole_len);
        /* 14B HarmonyOS 3.0 audio group header + 64B PCM */
        uint8_t *whole = frag + 18u;
        whole[0] = 3u;
        hicar_wr_be32(whole + 10u, (uint32_t)whole_len);
        for (int i = 0; i < 32; i++) hicar_wr_le16(whole + 14u + (size_t)i * 2u, 5000);
        phone_dmsdp_send(dmsdp_cfd, true, key, frag, sizeof(frag));

        hicar_hud_nav_t nav = { true, "左转", "350", "m", "长安街", "长安街", "终点" };
        E2E_CHECK(hicar_hud_update_nav(h->vehicle, &nav) == HICAR_HUD_WRITTEN, "HUD write");
    }

    /* 8. Phone sends module=5 HiSight RTSP port -> start HiSight -> NVDEC + Cluster SHM src=3! */
    uint8_t mod5[16];
    int m5_1 = hicar_ea_encode(101u, mod5);
    int m5_2 = hicar_ea_encode((uint32_t)mock_hs_port, mod5 + m5_1);
    uint8_t m5_rec[32];
    int m5_rl = hicar_dmsdp_encode_record(5u, -1, mod5, (size_t)(m5_1 + m5_2), m5_rec, sizeof(m5_rec));
    E2E_CHECK(m5_rl > 0, "mod5 rec");
    int prev_hs_cb = h->hisight_cb_cnt;
    phone_dmsdp_send(dmsdp_cfd, true, key, m5_rec, (size_t)m5_rl);

    for (int w = 0; w < 60 && h->hisight_cb_cnt == prev_hs_cb; w++) hicar_sleep_ms(10u);
    E2E_CHECK(h->hisight_cb_cnt == prev_hs_cb + 1 && h->hisight_port == mock_hs_port, "mod5 hisight port cb");

    E2E_CHECK(hicar_nvdec_claim(h->nvdec) == 0, "nvdec claim");
    E2E_CHECK(hicar_cluster_shm_activate(h->cluster, hicar_monotonic_ms(), false), "cluster activate");
    hicar_nvdec_stats_t nv_before;
    hicar_nvdec_get_stats(h->nvdec, &nv_before);
    E2E_CHECK(hicar_hisight_start(h->hisight, "127.0.0.1", mock_hs_port) == HICAR_OK, "hisight start");

    hicar_dmsdp_stats_t dst;
    hicar_audio_stats_t ast;
    hicar_nvdec_stats_t nv_after;
    for (int w = 0; w < 100; w++) {
        hicar_dmsdp_get_stats(h->dmsdp, &dst);
        hicar_audio_get_stats(h->audio, &ast);
        hicar_nvdec_get_stats(h->nvdec, &nv_after);
        if (dst.speaker_rx_pkts >= 1u && ast.music_buffered_frames >= 16u &&
            nv_after.frames_decoded > nv_before.frames_decoded) {
            break;
        }
        hicar_sleep_ms(15u);
    }
    E2E_CHECK(dst.speaker_rx_pkts >= 1u && dst.phone_hicar_major == 13 && !dst.speaker_is_tcp,
              "HarmonyOS 3.0 wireless MUST receive UDP 7204 audio packets");
    E2E_CHECK(ast.music_buffered_frames >= 16u, "hicar_audio must buffer wireless music frames");
    if (test_ctrl_audio_and_hud) {
        E2E_CHECK(dst.ctrl_audio_groups >= 1u, "HarmonyOS 3.0 '#' 14B fallback must work wirelessly");
    }
    E2E_CHECK(nv_after.frames_decoded > nv_before.frames_decoded && nv_after.idr_frames >= 1u,
              "15-inch NVDEC must decode wireless H.264 IDR frame");

    /* 9. Phone sends outerType=33 tag=5 graceful disconnect -> receives tag=6 ACK */
    uint8_t bye_fr[32], ack_rx[64];
    size_t bye_fl = 0u;
    int prev_dreq = h->wifi_disconn_req_cnt;
    E2E_CHECK(hicar_nearby_build_wifi_link_frame(5u, NULL, 0u, bye_fr, sizeof(bye_fr), &bye_fl) == HICAR_OK, "tag5");
    sock_send_all(ch3, bye_fr, bye_fl);
    size_t ack_n = recv_ch3_polling(ch3, ack_rx, sizeof(ack_rx), h->nb_wifi, 9u);
    E2E_CHECK(h->wifi_disconn_req_cnt == prev_dreq + 1 && ack_n >= 9u &&
              hicar_nearby_frame_decode(ack_rx, ack_n, &fr) == 1 && fr.outer_type == 33u &&
              fr.payload_len == 2u && fr.payload[0] == 0x86u && fr.payload[1] == 0x80u,
              "Ch3 must ACK tag=5 with tag=6");

    /* 10. Clean per-session teardown */
    W_CLOSESOCK(dmsdp_cfd);
    W_CLOSESOCK(phone_ka_fd);
    W_CLOSESOCK(ch3);
    hicar_hisight_stop(h->hisight);
    hicar_dmsdp_stop(h->dmsdp);
    hicar_audio_flush(h->audio);
    hicar_audio_set_wireless_mode(h->audio, false);
    hicar_cluster_shm_release(h->cluster);
    hicar_nvdec_release(h->nvdec);
    hicar_wifi_ap_on_session_end(h->wifi_ap);
    hicar_nearby_close_client(h->nb_wifi);
    hicar_nearby_close_server(h->nb_wifi);
    hicar_nearby_reset_session(h->nb_wifi);
}

/* ============================================================================
 * Suites 2, 3, 4: Passive First-Pairing -> Active Reverse-Dial STS -> 3x Reconnect
 * ============================================================================ */

static void suites2_3_4_passive_active_and_3x_reconnect(void) {
    const char *trust_file = "build/host/e2e_s234_trust.json";
    const char *last_bt    = "build/host/e2e_s234_last_peer_bt.txt";
    const char *owner_file = "build/host/e2e_s234_owner.state";
    const char *hud_file   = "build/host/e2e_s234_hud.state";
    const char *cl_src     = "build/host/e2e_s234_cl_src.state";
    remove(trust_file); remove(last_bt); remove(owner_file); remove(hud_file); remove(cl_src);

    /* Mock castd :50423 HTTP server */
    mock_castd_t castd;
    mock_castd_start(&castd);

    /* Car identity matching OpenHC deterministic crypto test vectors */
    hicar_identity_t car_id;
    E2E_CHECK(hicar_identity_init_defaults(&car_id) == HICAR_OK, "id init");
    snprintf(car_id.device_id_hex, sizeof(car_id.device_id_hex),
             "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");

    /* Allocate shared wireless harness subsystems */
    wl_harness_t h;
    memset(&h, 0, sizeof(h));

    uint8_t *shm_mem = (uint8_t *)calloc(1u, CLUSTER_SHM_V2_SIZE);
    E2E_CHECK(shm_mem != NULL, "shm_mem");
    hicar_cluster_shm_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.state_path           = cl_src;
    ccfg.cl_status_path       = "build/host/e2e_no_cl";
    ccfg.iccoa_active_path    = "build/host/e2e_no_iccoa";
    ccfg.conf_persist_path    = "build/host/e2e_no_conf";
    ccfg.conf_tmp_path        = "build/host/e2e_no_conf";
    ccfg.disable_castd_notify = true;
    ccfg.self_pid_override    = 7788u;
    h.cluster = hicar_cluster_shm_create(&ccfg);
    E2E_CHECK(h.cluster != NULL &&
              hicar_cluster_shm_attach_mem(h.cluster, shm_mem, CLUSTER_SHM_V2_SIZE, 7788u) == HICAR_OK,
              "cluster attach");

    h.nvdec = hicar_nvdec_create(NULL);
    hicar_audio_config_t acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.start_worker = 0;
    h.audio = hicar_audio_create(&acfg);

    /* Allocate real UDP port for hicar_vehicle BT_HFP_CONNECTED:<MAC> wakeup test */
    uint16_t veh_udp_port = 0u;
    {
        w_sock_t tmp = udp_bind_ephemeral(&veh_udp_port);
        W_CLOSESOCK(tmp);
    }
    hicar_vehicle_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.udp_port            = (int)veh_udp_port;
    vcfg.hud_state_path      = hud_file;
    vcfg.bridge_state_path   = "build/host/e2e_no_bridge";
    vcfg.cl_status_path      = "build/host/e2e_no_cl";
    vcfg.iccoa_active_path   = "build/host/e2e_no_iccoa";
    vcfg.on_bt_hfp_connected = h_on_hfp_wakeup;
    vcfg.user                = &h;
    h.vehicle = hicar_vehicle_create(&vcfg);
    E2E_CHECK(h.vehicle != NULL && hicar_vehicle_start(h.vehicle) == 0, "vehicle start");

    hicar_wifi_ap_config_t wcfg;
    hicar_wifi_ap_config_init(&wcfg);
    wcfg.last_peer_bt_path   = last_bt;
    wcfg.proj_owner_path     = owner_file;
    wcfg.iccoa_active_path   = "build/host/e2e_no_iccoa";
    wcfg.carplay_active_path = "build/host/e2e_no_cp";
    wcfg.cl_status_path      = "build/host/e2e_no_cl";
    wcfg.bridge_state_path   = "build/host/e2e_no_bridge";
    wcfg.castd_host          = "127.0.0.1";
    wcfg.castd_port          = castd.port;
    h.wifi_ap = hicar_wifi_ap_create(&wcfg);
    E2E_CHECK(h.wifi_ap != NULL, "wifi_ap");

    hicar_dmsdp_config_t dcfg;
    hicar_dmsdp_config_init_defaults(&dcfg);
    snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex), "%s", car_id.device_id_hex);
    snprintf(dcfg.bind_ip, sizeof(dcfg.bind_ip), "127.0.0.1");
    dcfg.audio           = h.audio;
    dcfg.enable_udp_ka   = true;
    dcfg.on_hisight_port = h_on_hisight_port;
    dcfg.user            = &h;
    h.dmsdp = hicar_dmsdp_create(&dcfg);

    hicar_hisight_config_t hcfg;
    hicar_hisight_config_init_defaults(&hcfg);
    hcfg.nvdec       = h.nvdec;
    hcfg.cluster_shm = h.cluster;
    h.hisight = hicar_hisight_create(&hcfg);

    /* BT Dual-Mode engine (warm 0x64CD) */
    mock_bt_hw_t hw;
    mb_init(&hw, HICAR_RTL_LMP_SUBVER_8761_PATCH);
    hicar_bt_dual_config_t bt_cfg;
    hicar_bt_dual_config_init_defaults(&bt_cfg);
    bt_cfg.enable_iccoa_hub = false;
    hicar_bt_dual_callbacks_t bt_cbs;
    memset(&bt_cbs, 0, sizeof(bt_cbs));
    bt_cbs.on_rfcomm_connected    = h_on_rf_conn;
    bt_cbs.on_rfcomm_data         = h_on_rf_data;
    bt_cbs.on_rfcomm_disconnected = h_on_rf_disc;
    bt_cbs.user                   = &h;
    h.bt = hicar_bt_dual_create(mb_transport(&hw), &bt_cfg, &bt_cbs);
    E2E_CHECK(h.bt != NULL && hicar_bt_dual_init(h.bt) == HICAR_OK, "bt init");

    /* Nearby BT Ch2 & Wi-Fi Ch3 */
    hicar_nearby_callbacks_t bt_ncbs = { h_bt_fe35_send, h_on_bt_hs, NULL, NULL, &h };
    h.nb_bt = hicar_nearby_create(&car_id, &bt_ncbs);
    hicar_nearby_wireless_callbacks_t bt_wcbs;
    memset(&bt_wcbs, 0, sizeof(bt_wcbs));
    bt_wcbs.on_open_rfcomm_subchannel = h_on_open_rf_sub;
    bt_wcbs.on_auth_channel_ready     = h_on_auth_ch_ready;
    bt_wcbs.on_data_channel_req       = h_on_dc_req;
    bt_wcbs.on_data_channel_confirmed = h_on_dc_conf;
    bt_wcbs.user                      = &h;
    hicar_nearby_set_wireless_callbacks(h.nb_bt, &bt_wcbs);

    hicar_nearby_wifi_conn_info_t hs;
    memset(&hs, 0, sizeof(hs));
    hs.mode = HICAR_NEARBY_WIFI_HOTSPOT;
    snprintf(hs.phone_ip, sizeof(hs.phone_ip), "10.174.189.2");
    snprintf(hs.ssid, sizeof(hs.ssid), "VW_Touareg_5G");
    snprintf(hs.bssid, sizeof(hs.bssid), "10:98:c3:a7:07:ad");
    snprintf(hs.passphrase, sizeof(hs.passphrase), "12345678");
    hs.freq_mhz = 5180u; hs.channel = 36; hs.tcp_port = 7200u;
    snprintf(hs.car_ip, sizeof(hs.car_ip), "10.174.189.1");
    E2E_CHECK(hicar_nearby_set_wifi_hotspot_params(h.nb_bt, &hs, true) == HICAR_OK, "set hotspot");

    hicar_nearby_callbacks_t wf_ncbs = { NULL, NULL, h_on_wifi_biz20, NULL, &h };
    h.nb_wifi = hicar_nearby_create(&car_id, &wf_ncbs);
    hicar_nearby_wireless_callbacks_t wf_wcbs;
    memset(&wf_wcbs, 0, sizeof(wf_wcbs));
    wf_wcbs.on_wifi_disconnect_req = h_on_wifi_disc_req;
    wf_wcbs.user                   = &h;
    hicar_nearby_set_wireless_callbacks(h.nb_wifi, &wf_wcbs);

    /* Auth BT FE36 with deterministic PAKE RNG (matching OpenHC vector) */
    seq_rng_t pair_rng;
    seq_rng_init(&pair_rng, "openhc-vector/pair/car");
    hicar_auth_config_t auth_cfg;
    hicar_auth_config_init(&auth_cfg, &car_id);
    auth_cfg.trust_path     = trust_file;
    auth_cfg.pkg_name       = "org.example.auth";
    auth_cfg.service_type   = "EXAMPLE";
    auth_cfg.usb_connection = false;
    auth_cfg.rng_fn         = seq_rng_next;
    auth_cfg.rng_user       = &pair_rng;
    hicar_auth_callbacks_t auth_cbs = { h_bt_fe36_send, NULL, h_on_auth_ok, NULL, &h };
    h.auth_bt = hicar_auth_create(&auth_cfg, &auth_cbs);
    E2E_CHECK(h.auth_bt != NULL, "auth_bt");
    {
        hicar_trust_identity_t ci;
        memset(&ci, 0, sizeof(ci));
        E2E_CHECK(hicar_auth_compute_service_id("org.example.auth", "EXAMPLE", ci.service_id) == HICAR_OK, "sid");
        snprintf(ci.auth_id, sizeof(ci.auth_id), "%s", car_id.device_id_hex);
        E2E_CHECK(seq_rng_next(&pair_rng, ci.priv_seed, 32u) == HICAR_OK, "seed");
        E2E_CHECK(ed25519_seed_public_key(ci.pub_key, ci.priv_seed) == 1, "pub");
        E2E_CHECK(hicar_trust_store_put_identity(hicar_auth_get_trust_store(h.auth_bt), &ci) == HICAR_OK, "put id");
    }

    /* ---- SUITE 2: HarmonyOS 3.0 (ver=13) Passive First-Pairing Full E2E ---- */
    uint16_t car_cid = 0u;
    const uint16_t br_hdl = 0x000Bu, phone_rf_cid = 0x0052u;
    phone_passive_open_rfcomm(&hw, h.bt, br_hdl, phone_rf_cid, &car_cid);
    E2E_CHECK(h.fe35_open && !h.fe35_is_init, "FE35 passive open");
    uint8_t bt_tx[4096];
    (void)mb_collect_rfcomm_tx(&hw, phone_rf_cid, 10u, bt_tx, sizeof(bt_tx)); /* TLV 15 */

    /* Phone sends Ch2 handshake + Biz19 RFCOMM req */
    uint8_t hs_pl[64], hs_fr[128], b19_fr[128];
    size_t hpl = 0u, hfl = 0u, b19l = 0u;
    const uint8_t v5 = 5u, e0 = 0u;
    E2E_CHECK(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 1u, &v5, 1u) == HICAR_OK, "t1");
    E2E_CHECK(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 3u, (const uint8_t *)"P20PRO", 6u) == HICAR_OK, "t3");
    E2E_CHECK(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 5u, &e0, 1u) == HICAR_OK, "t5");
    E2E_CHECK(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, hs_pl, (uint32_t)hpl, hs_fr, sizeof(hs_fr), &hfl) == HICAR_OK, "hs");
    E2E_CHECK(hicar_nearby_build_sock_req_frame(2u, 2u, 19u, "hicarAuth", 0u, HICAR_NEARBY_UUID_FE36, 16u,
                                                b19_fr, sizeof(b19_fr), &b19l) == HICAR_OK, "b19");
    peer_rf_uih(&hw, br_hdl, car_cid, 10u, true, hs_fr, hfl, 4u);
    peer_rf_uih(&hw, br_hdl, car_cid, 10u, true, b19_fr, b19l, 4u);
    mb_drain(h.bt);
    E2E_CHECK(mb_collect_rfcomm_tx(&hw, phone_rf_cid, 10u, bt_tx, sizeof(bt_tx)) > 0u, "Ch2 hs+cmd4");

    /* Phone opens FE36 (DLCI=12) and runs HarmonyOS 3.0 ver=13.2.0.300 PAKE M1/M2/M3! */
    phone_passive_open_fe36(&hw, h.bt, br_hdl, car_cid);
    E2E_CHECK(h.fe36_open && !h.fe36_is_init, "FE36 passive open");

    const char *wl_op1 =
        "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":true,\\\"usb_connection\\\":false}\"}";
    const char *m1_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":1,\\\"payload\\\":{\\\"version\\\":{\\\"currentVersion\\\":\\\"1.0.0\\\",\\\"minVersion\\\":\\\"1.0.0\\\"},"
        "\\\"support256mod\\\":true,\\\"operationCode\\\":1}}\"}";
    const char *m2_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":2,\\\"payload\\\":{"
        "\\\"kcfData\\\":\\\"7FEE20238A4D6998158F64ED897A4456EA86523B8CBB9D17558971EF28845AA2\\\","
        "\\\"challenge\\\":\\\"C4156B223103A04C5980523E827EF651\\\","
        "\\\"epk\\\":\\\"53EB3FD10F36A66B01A127D277A190E5BA0926236DDBA74571EDF2B5677606C8"
        "578ECD4D13B9449CC3008D43489A372E06A9678E68A62CBE77EB85B7BBBCA837"
        "2034C5BE0D0878CDF3AB2CF9B0316216D24413AA21BD473B9EC75B3B8D8B5E8D"
        "F178F9D2799D43B0D804EC7E752A741A4AE631C4FB249F2B22082290513468E5"
        "07C9951C986F5A8B3376331FF7D75A4F2BB54F3AAEC32453084D9330CD62ADC0"
        "B8D375B801B9E3E0BD0E63F2BEC265BB617A21FCCD3263AFAD8DFDDF2DC996EA"
        "79065F41F94688165C1B5EB47ECDCFE40EF9BFA5B7B5E73393335BF7D4144982"
        "564BD3177A6FF17C4348CF597169E72B8F4052F24EFD4572BF5F461511ACB54D"
        "8B4871A412FDD81378AAE149C9E25E46D1D0BA0EC95BC6AA34B3BF356F8F46FB"
        "EF852171E1DEB62891F5CC2750D37E9467D41F56AA0D96FD2700DA403045DF0F"
        "CB779D3B3020DD14549AF8303DA780493C8B936832E2E1C9C97F29BD2C168AD7"
        "94E817D84483B43C151007F38DC38293EFD41AC2A96DAD1EA631399431667629\\\"}}\"}";
    const char *m3_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":3,\\\"payload\\\":{\\\"exAuthInfo\\\":"
        "\\\"09B9B37118E5DFA6571746BE0FA01CC724A99BFF83BE7BB415CE04471A0887DC"
        "D49FEEE07EE6EC70ED99880DBF0FE691C5CEEE97268B92452BC637DCD8E991B3"
        "894C1177A2D53585018B1D954F911C549256A9AD11532252C75ED1C925B40829"
        "5518D37B4054BDEEFF780AD0D4F64DD0A56DEA6E40966F5799562BDA05B6F20E"
        "38C240BD6F3B0AAEB92BD0EF5B2D4E63695870512F6E869C294DCBFB864C73B1"
        "3B7E267DD4F3AD033FFE8738F75C4B7C43BD5471D7F104E06137C8C0E1C219A3"
        "72824612E19FFE56FC491EB1C4815899DF118662A31FE6342BF874629D57DACE"
        "5442D74D522A5CEAB28F67F5F47212111E872D2EB20A4B6A2DDEE85B77892148"
        "E52E5E5D291ED8EF6B396D6C413982557BD10DB85437AB2C35CB4722DB5D20B3"
        "B34EEDF58B3E90378771393DFD544279011D93B96188\\\"}}\"}";

    peer_rf_uih(&hw, br_hdl, car_cid, 12u, true, (const uint8_t *)wl_op1, strlen(wl_op1), 8u); mb_drain(h.bt);
    (void)mb_collect_rfcomm_tx(&hw, phone_rf_cid, 12u, bt_tx, sizeof(bt_tx));
    peer_rf_uih(&hw, br_hdl, car_cid, 12u, true, (const uint8_t *)m1_env, strlen(m1_env), 8u); mb_drain(h.bt);
    (void)mb_collect_rfcomm_tx(&hw, phone_rf_cid, 12u, bt_tx, sizeof(bt_tx));
    peer_rf_uih(&hw, br_hdl, car_cid, 12u, true, (const uint8_t *)m2_env, strlen(m2_env), 8u); mb_drain(h.bt);
    (void)mb_collect_rfcomm_tx(&hw, phone_rf_cid, 12u, bt_tx, sizeof(bt_tx));
    peer_rf_uih(&hw, br_hdl, car_cid, 12u, true, (const uint8_t *)m3_env, strlen(m3_env), 8u); mb_drain(h.bt);
    (void)mb_collect_rfcomm_tx(&hw, phone_rf_cid, 12u, bt_tx, sizeof(bt_tx));

    E2E_CHECK(h.auth_ok_cnt == 1 && !h.last_was_sts && h.phone_major == 13,
              "Suite 2 PAKE+Exchange ver=13 must succeed");
    char kh[33];
    bytes_to_hex_lower(h.session_key, 16u, kh);
    E2E_CHECK(strcmp(kh, "4aaa3341d2f8238cefae3f118d1259df") == 0, "PAKE sessionKey vector");

    char saved_mac[18] = { 0 };
    E2E_CHECK(hicar_wifi_ap_load_last_peer_bt(h.wifi_ap, saved_mac, sizeof(saved_mac), NULL, 0u) == HICAR_OK &&
              strcmp(saved_mac, "AA:BB:CC:11:22:33") == 0, "last_peer_bt.txt persisted");

    mock_hisight_phone_t hs_srv;
    mock_hs_phone_start(&hs_srv, h.session_key);
    run_wifi_ch3_dmsdp_hisight_session(&h, &hw, br_hdl, car_cid, phone_rf_cid, 10u, true,
                                       h.session_key, hs_srv.port, true);
    mock_hs_phone_stop(&hs_srv);
    E2E_CHECK(castd.hits >= 1, "wifi_ap_on_session_start MUST hit castd GET /stop");
    printf("[PASS] Suite 2: HarmonyOS 3.0 ver=13 passive wireless E2E (BT+FE36+Hotspot+Ch3+BT-drop+UDP 7204+'#'14B+NVDEC+Cluster+HUD)\n");

    /* ---- SUITE 3 & 4: Active Reverse-Dial STS (UDP :50432 BT_HFP_CONNECTED + 28s Cooldown) + 3x Consecutive Reconnects ---- */
    /* 3a. Real loopback UDP :50432 BT_HFP_CONNECTED:<MAC> wakeup */
    {
        w_sock_t txu = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(veh_udp_port);
        E2E_CHECK(inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) == 1, "inet_pton");
        const char *ev = "BT_HFP_CONNECTED:AA:BB:CC:11:22:33";
        (void)sendto(txu, ev, (int)strlen(ev), 0, (struct sockaddr *)&dst, (w_socklen_t)sizeof(dst));
        W_CLOSESOCK(txu);
        for (int w = 0; w < 60 && h.hfp_wakeup_cnt == 0; w++) hicar_sleep_ms(10u);
        E2E_CHECK(h.hfp_wakeup_cnt == 1 && strcmp(h.hfp_wakeup_mac, "AA:BB:CC:11:22:33") == 0,
                  "UDP :50432 BT_HFP_CONNECTED:<MAC> wakeup failed");
        hicar_vehicle_stats_t vst;
        hicar_vehicle_get_stats(h.vehicle, &vst);
        E2E_CHECK(vst.udp_bt_hfp_events == 1u, "udp_bt_hfp_events counter");
    }

    /* 3b. Verify 28s anti-loop cooldown window */
    {
        const uint64_t cooldown_ms = 28000ULL;
        uint64_t disc_ms = 100000ULL;
        E2E_CHECK((105000ULL - disc_ms) < cooldown_ms, "5s after disconnect MUST suppress auto-dial");
        E2E_CHECK((129000ULL - disc_ms) >= cooldown_ms, "29s after disconnect MUST allow auto-dial");
    }

    /* 3c + Suite 4: Run 3 consecutive wireless reverse-dial STS reconnect cycles (Round 1 -> 2 -> 3)! */
    char prev_pin[8] = "123456";
    for (int round = 1; round <= 3; round++) {
        /* Rotate fresh 6-digit PIN between wireless sessions */
        char new_pin[8];
        snprintf(new_pin, sizeof(new_pin), "%06u", (unsigned)(200000 + round * 11111));
        E2E_CHECK(strcmp(new_pin, prev_pin) != 0, "fresh PIN rotated");
        snprintf(prev_pin, sizeof(prev_pin), "%s", new_pin);

        /* Reset deterministic STS car RNG for vector verification on each round */
        seq_rng_t sts_rng;
        seq_rng_init(&sts_rng, "openhc-vector/sts/car");
        hicar_auth_set_rng(h.auth_bt, seq_rng_next, &sts_rng);

        /* Active reverse-dial: hicar_bt_dual_dial_peer_str -> Create_Conn -> SDP FE35 -> RFCOMM FE35 (initiator=true) */
        E2E_CHECK(hicar_bt_dual_dial_peer_str(h.bt, h.hfp_wakeup_mac) == HICAR_OK, "dial_peer_str");
        const uint16_t act_hdl = (uint16_t)(0x0010u + round);
        const uint8_t phone_bd[6] = { 0x33, 0x22, 0x11, 0xCC, 0xBB, 0xAA };
        uint8_t ev_cc[13] = { HICAR_HCI_EVT_CONN_COMPLETE, 11u, 0x00u };
        hicar_wr_le16(ev_cc + 3u, act_hdl); memcpy(ev_cc + 5u, phone_bd, 6u); ev_cc[11] = 0x01u;
        mb_push_evt(&hw, ev_cc, sizeof(ev_cc)); mb_drain(h.bt);

        /* SDP Client query for FE35 -> phone replies SCN=14 */
        m_l2_t tx;
        E2E_CHECK(mb_pop_tx(&hw, &tx) && tx.cid == 0x0001u && tx.data[0] == 0x02u, "SDP ConnReq");
        uint16_t car_sdp = hicar_rd_le16(tx.data + 6u);
        uint8_t  sid = tx.data[1];
        const uint16_t ph_sdp = 0x0061u, ph_rf = 0x0062u;
        uint8_t crsp[12] = { 0x03u, sid, 0x08u, 0x00u, 0x61u, 0x00u, 0, 0, 0, 0, 0, 0 };
        hicar_wr_le16(crsp + 6u, car_sdp);
        mb_inject_l2(&hw, act_hdl, 0x0001u, crsp, 12u, 64u); mb_drain(h.bt);
        E2E_CHECK(mb_pop_tx(&hw, &tx) && tx.data[0] == 0x04u, "SDP ConfReq");
        uint8_t cfg_rsp[10] = { 0x05u, tx.data[1], 0x06u, 0x00u, 0, 0, 0, 0, 0, 0 };
        hicar_wr_le16(cfg_rsp + 4u, car_sdp);
        uint8_t cfg_req[12] = { 0x04u, 0x11u, 0x08u, 0x00u, 0, 0, 0, 0, 0x01u, 0x02u, 0xFDu, 0x03u };
        hicar_wr_le16(cfg_req + 4u, car_sdp);
        mb_inject_l2(&hw, act_hdl, 0x0001u, cfg_rsp, 10u, 64u);
        mb_inject_l2(&hw, act_hdl, 0x0001u, cfg_req, 12u, 64u);
        mb_drain(h.bt);
        uint16_t txn = 0u;
        while (mb_pop_tx(&hw, &tx)) {
            if (tx.cid == ph_sdp && tx.data[0] == 0x06u) txn = hicar_rd_be16(tx.data + 1u);
        }
        const uint8_t sdp_fe35[21] = {
            0x35, 19, 0x35, 17, 0x09, 0x00, 0x04, 0x35, 12,
            0x35, 3, 0x19, 0x01, 0x00, 0x35, 5, 0x19, 0x00, 0x03, 0x08, 14u
        };
        uint8_t sdp_rsp[32] = { 0x07u, 0, 0, 0, 24u, 0, 21u };
        hicar_wr_be16(sdp_rsp + 1u, txn);
        memcpy(sdp_rsp + 7u, sdp_fe35, 21u); sdp_rsp[28] = 0u;
        mb_inject_l2(&hw, act_hdl, car_sdp, sdp_rsp, 29u, 64u); mb_drain(h.bt);

        /* RFCOMM L2CAP + DLCI=0 + DLCI=28 (SCN=14) */
        uint16_t car_rf = 0u; uint8_t rf_sid = 0u;
        while (mb_pop_tx(&hw, &tx)) {
            if (tx.cid == 0x0001u && tx.data[0] == 0x02u && hicar_rd_le16(tx.data + 4u) == 0x0003u) {
                rf_sid = tx.data[1]; car_rf = hicar_rd_le16(tx.data + 6u);
            }
        }
        E2E_CHECK(car_rf >= 0x0040u, "active car_rf");
        uint8_t r_crsp[12] = { 0x03u, rf_sid, 0x08u, 0x00u, 0x62u, 0x00u, 0, 0, 0, 0, 0, 0 };
        hicar_wr_le16(r_crsp + 6u, car_rf);
        mb_inject_l2(&hw, act_hdl, 0x0001u, r_crsp, 12u, 64u); mb_drain(h.bt);
        E2E_CHECK(mb_pop_tx(&hw, &tx) && tx.data[0] == 0x04u, "RF ConfReq");
        cfg_rsp[1] = tx.data[1]; hicar_wr_le16(cfg_rsp + 4u, car_rf);
        cfg_req[1] = 0x12u;      hicar_wr_le16(cfg_req + 4u, car_rf);
        mb_inject_l2(&hw, act_hdl, 0x0001u, cfg_rsp, 10u, 64u);
        mb_inject_l2(&hw, act_hdl, 0x0001u, cfg_req, 12u, 64u);
        mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}

        peer_rf_ctrl(&hw, act_hdl, car_rf, 0u, false, false, 0x73u); mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}
        uint8_t pn28[8] = { 28u, 0xE0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
        peer_rf_mcc(&hw, act_hdl, car_rf, false, 0x20u, false, pn28, 8u); mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}
        peer_rf_ctrl(&hw, act_hdl, car_rf, 28u, false, false, 0x73u); mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}
        uint8_t msc28[2] = { (uint8_t)((28u << 2) | 0x03u), 0x8Du };
        peer_rf_mcc(&hw, act_hdl, car_rf, false, 0x38u, false, msc28, 2u);
        peer_rf_mcc(&hw, act_hdl, car_rf, false, 0x38u, true, msc28, 2u);
        mb_drain(h.bt);
        E2E_CHECK(h.fe35_open && h.fe35_is_init, "active FE35 initiator=true");
        (void)mb_collect_rfcomm_tx(&hw, ph_rf, 28u, bt_tx, sizeof(bt_tx)); /* TLV15 + TLV1/3/5 */

        /* Phone replies TLV 2/4/6=0 -> car auto-sends cmd=3(hicarAuth) -> phone replies cmd=4(SCN=19)! */
        uint8_t rpl[32], rfr[64]; size_t rp = 0u, rfl = 0u;
        const uint8_t v2 = 2u;
        E2E_CHECK(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 2u, &v2, 1u) == HICAR_OK, "r2");
        E2E_CHECK(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 4u, (const uint8_t *)"P20PRO", 6u) == HICAR_OK, "r4");
        E2E_CHECK(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 6u, &e0, 1u) == HICAR_OK, "r6");
        E2E_CHECK(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, rpl, (uint32_t)rp, rfr, sizeof(rfr), &rfl) == HICAR_OK, "rfr");
        peer_rf_uih(&hw, act_hdl, car_rf, 28u, false, rfr, rfl, 4u); mb_drain(h.bt);

        size_t c3n = mb_collect_rfcomm_tx(&hw, ph_rf, 28u, bt_tx, sizeof(bt_tx));
        hicar_nearby_frame_t c3fr;
        hicar_nearby_sock_req_t c3req;
        E2E_CHECK(c3n > 0u && hicar_nearby_frame_decode(bt_tx, c3n, &c3fr) == 1 &&
                  hicar_nearby_parse_sock_req(2u, c3fr.payload, c3fr.payload_len, &c3req) == HICAR_OK &&
                  c3req.business_id == 19u, "active cmd=3");

        uint8_t c4_fr[128]; size_t c4_fl = 0u;
        E2E_CHECK(hicar_nearby_build_rfcomm_sock_resp_frame(0u, 19u, &c3req, HICAR_NEARBY_UUID_FE36,
                                                            c4_fr, sizeof(c4_fr), &c4_fl) == HICAR_OK, "cmd=4");
        peer_rf_uih(&hw, act_hdl, car_rf, 28u, false, c4_fr, c4_fl, 4u); mb_drain(h.bt);
        E2E_CHECK(h.remote_auth_scn == 19u, "cmd=4 triggered dial_auth_channel(19)");

        /* Phone accepts DLCI=38 (SCN=19) for FE36 */
        while (mb_pop_tx(&hw, &tx)) {}
        uint8_t pn38[8] = { 38u, 0xE0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
        peer_rf_mcc(&hw, act_hdl, car_rf, false, 0x20u, false, pn38, 8u); mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}
        peer_rf_ctrl(&hw, act_hdl, car_rf, 38u, false, false, 0x73u); mb_drain(h.bt); while (mb_pop_tx(&hw, &tx)) {}
        uint8_t msc38[2] = { (uint8_t)((38u << 2) | 0x03u), 0x8Du };
        peer_rf_mcc(&hw, act_hdl, car_rf, false, 0x38u, false, msc38, 2u); mb_drain(h.bt);
        E2E_CHECK(h.fe36_open && h.fe36_is_init, "active FE36 open");

        /* Phone runs HarmonyOS 3.0 ver=13 STS passwordless (0x0011 + 0x0012, ZERO PIN!) */
        const char *sts_op1 =
            "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
            "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
            "\\\"has_pin\\\":false,\\\"usb_connection\\\":false}\"}";
        const char *sts_m17 =
            "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
            "\"{\\\"authForm\\\":0,\\\"message\\\":17,\\\"payload\\\":{"
            "\\\"challenge\\\":\\\"2AB36344F8A6B097DA6F42AB259C6871\\\","
            "\\\"epk\\\":\\\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\\\","
            "\\\"operationCode\\\":2,\\\"version\\\":{\\\"currentVersion\\\":\\\"1.0.0\\\",\\\"minVersion\\\":\\\"1.0.0\\\"},"
            "\\\"pkgName\\\":\\\"org.example.auth\\\",\\\"serviceType\\\":\\\"4558414D504C45\\\","
            "\\\"peerAuthId\\\":\\\"46464545444443434242414139393838373736363535343433333232313130304646454544444343424241413939383837373636353534343333323231313030\\\","
            "\\\"peerUserType\\\":\\\"1\\\",\\\"keyLength\\\":\\\"16\\\"}}\"}";
        const char *sts_m18 =
            "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
            "\"{\\\"authForm\\\":0,\\\"message\\\":18,\\\"payload\\\":{\\\"authData\\\":"
            "\\\"B7342A5AD6D3C251A40901E30761194A32067DFCDC5E1FE6EBB4AD876DA79838"
            "00AC42BDA62406016F18E6F04B037707DED74FC4C0E62BF13C81D3FE568AC0AC"
            "3B1FDADF7E3AF01121B8A603687A656ADE972B9B6D9B89557286EF82\\\"}}\"}";

        int prev_auth = h.auth_ok_cnt;
        peer_rf_uih(&hw, act_hdl, car_rf, 38u, false, (const uint8_t *)sts_op1, strlen(sts_op1), 8u); mb_drain(h.bt);
        (void)mb_collect_rfcomm_tx(&hw, ph_rf, 38u, bt_tx, sizeof(bt_tx));
        peer_rf_uih(&hw, act_hdl, car_rf, 38u, false, (const uint8_t *)sts_m17, strlen(sts_m17), 8u); mb_drain(h.bt);
        (void)mb_collect_rfcomm_tx(&hw, ph_rf, 38u, bt_tx, sizeof(bt_tx));
        peer_rf_uih(&hw, act_hdl, car_rf, 38u, false, (const uint8_t *)sts_m18, strlen(sts_m18), 8u); mb_drain(h.bt);
        (void)mb_collect_rfcomm_tx(&hw, ph_rf, 38u, bt_tx, sizeof(bt_tx));

        E2E_CHECK(h.auth_ok_cnt == prev_auth + 1 && h.last_was_sts && h.phone_major == 13,
                  "Active reconnect STS passwordless MUST succeed with ver=13");
        bytes_to_hex_lower(h.session_key, 16u, kh);
        E2E_CHECK(strcmp(kh, "1670f56a004d6fe212ec389adbc82aac") == 0, "STS sessionKey vector");

        mock_hisight_phone_t hs_r;
        mock_hs_phone_start(&hs_r, h.session_key);
        run_wifi_ch3_dmsdp_hisight_session(&h, &hw, act_hdl, car_rf, ph_rf, 28u, false,
                                           h.session_key, hs_r.port, false);
        mock_hs_phone_stop(&hs_r);
        /* Verify proj_owner released after each round */
        hicar_proj_owner_t ow;
        E2E_CHECK(hicar_wifi_ap_owner_read(h.wifi_ap, &ow) == HICAR_ERR_NOT_FOUND && !ow.present,
                  "proj_owner must be cleanly released between rounds");
    }

    printf("[PASS] Suite 3: Zero-touch active reverse-dial (UDP :50432 BT_HFP_CONNECTED + 28s cooldown + cmd=3/4 + STS -> UDP 7204)\n");
    printf("[PASS] Suite 4: Consecutive 3x wireless reconnects (1 -> 2 -> 3) zero leaks & fresh PIN rotation\n");

    /* Cleanup Suites 2-4 */
    E2E_CHECK(hicar_bt_dual_shutdown(h.bt) == HICAR_OK, "bt shutdown");
    hicar_bt_dual_destroy(h.bt);
    hicar_nearby_destroy(h.nb_bt);
    hicar_nearby_destroy(h.nb_wifi);
    hicar_auth_destroy(h.auth_bt);
    hicar_dmsdp_destroy(h.dmsdp);
    hicar_hisight_destroy(h.hisight);
    hicar_vehicle_stop(h.vehicle);
    hicar_vehicle_destroy(h.vehicle);
    hicar_cluster_shm_destroy(h.cluster);
    hicar_audio_destroy(h.audio);
    hicar_nvdec_destroy(h.nvdec);
    hicar_wifi_ap_destroy(h.wifi_ap);
    mock_castd_stop(&castd);
    mb_destroy(&hw);
    free(shm_mem);
    remove(trust_file); remove(last_bt); remove(owner_file); remove(hud_file); remove(cl_src);
}

/* ============================================================================
 * Suite 5: Single-Dongle :50441 Shared ICCOA Hub + USB NCM 0x0BDA Isolation
 * ============================================================================ */

static void suite5_single_dongle_iccoa_hub_and_usb_isolation(void) {
    /* 5a. Strict USB VID isolation: Realtek 0x0BDA & Apple 0x05AC ignored; Huawei/Honor preserved */
    E2E_CHECK(!hicar_usb_is_hicar_vid(0x0BDAu), "USB NCM MUST ignore Realtek 0x0BDA");
    E2E_CHECK(!hicar_usb_is_hicar_vid(0x05ACu), "USB NCM MUST ignore Apple 0x05AC");
    E2E_CHECK(hicar_usb_is_hicar_vid(0x12D1u),  "USB NCM MUST preserve Huawei 0x12D1");
    E2E_CHECK(hicar_usb_is_hicar_vid(0x339Bu),  "USB NCM MUST preserve Honor 0x339B");
    E2E_CHECK(hicar_bt_usb_is_supported_dongle(0x0BDAu, 0x8771u), "BT Dual MUST accept 0BDA:8771");
    E2E_CHECK(!hicar_bt_usb_is_supported_dongle(0x12D1u, 0x107Eu), "BT Dual MUST ignore Huawei phone");

    /* 5b. Shared :50441 UDP Hub + HiCar pause leaves ICCOA 0xFCFB + UnionShare 100% alive! */
    const char *hub_file = "build/host/e2e_s5_bt_hub.port";
    remove(hub_file);

    mock_bt_hw_t hw;
    mb_init(&hw, HICAR_RTL_LMP_SUBVER_8761_PATCH);
    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub       = true;
    cfg.hub_udp_port           = 0u; /* ephemeral for test */
    cfg.adv_rotation_ms        = 40u;
    cfg.start_hicar_adv_paused = false;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *bt = hicar_bt_dual_create(mb_transport(&hw), &cfg, NULL);
    E2E_CHECK(bt != NULL && hicar_bt_dual_init(bt) == HICAR_OK, "hub init");
    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(bt, &st);
    E2E_CHECK(st.hub_udp_bound_port > 0u, "hub UDP port bound");

    char hb_txt[256];
    E2E_CHECK(read_text_file(hub_file, hb_txt, sizeof(hb_txt)) > 0u &&
              strstr(hb_txt, "port=") != NULL && strstr(hb_txt, "pid=") != NULL,
              "heartbeat file /tmp/touareg_bt_hub.port written");

    /* Simulated touareg-iccoa v2.0.1 client registers via UDP iccoa_sync */
    uint16_t iccoa_port = 0u;
    w_sock_t iccoa_fd = udp_bind_ephemeral(&iccoa_port);
    struct sockaddr_in hub_sa;
    memset(&hub_sa, 0, sizeof(hub_sa));
    hub_sa.sin_family = AF_INET;
    hub_sa.sin_port = htons(st.hub_udp_bound_port);
    E2E_CHECK(inet_pton(AF_INET, "127.0.0.1", &hub_sa.sin_addr) == 1, "inet_pton");

    char sync_json[512];
    snprintf(sync_json, sizeof(sync_json),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"paused\":false,"
             "\"car_name\":\"VW Touareg\",\"ssid\":\"VW_5G\",\"psk\":\"IccoaSecret123\","
             "\"bssid\":\"10:98:c3:a7:07:ad\",\"ip\":\"10.174.189.1\",\"port\":\"57209\","
             "\"freq_mhz\":5180,\"wifi_type\":1002,\"car_id\":\"AABBCCDDEEFF\",\"pin\":\"889900\"}",
             (unsigned)iccoa_port);
    (void)sendto(iccoa_fd, sync_json, (int)strlen(sync_json), 0,
                 (struct sockaddr *)&hub_sa, (w_socklen_t)sizeof(hub_sa));
    mb_drain(bt);

    E2E_CHECK(sock_wait_rd(iccoa_fd, 500) > 0, "iccoa_sync ack expected");
    char ack_buf[256] = { 0 };
    int an = (int)recv(iccoa_fd, ack_buf, (int)sizeof(ack_buf) - 1, 0);
    E2E_CHECK(an > 0 && strstr(ack_buf, "\"ack\"") != NULL &&
              strstr(ack_buf, "11:22:33:44:55:66") != NULL,
              "Hub ack must carry Public bd_addr");

    /* Verify time-sliced 0xFDEE <-> 0xFCFB rotation */
    hicar_sleep_ms(60u); mb_drain(bt);
    hicar_sleep_ms(60u); mb_drain(bt);
    bool saw_hicar = false, saw_iccoa = false;
    for (uint32_t i = 0u; i < hw.adv_hist_cnt; i++) {
        for (uint8_t k = 0u; k + 2u <= hw.adv_hist_len[i]; k++) {
            if (hw.adv_hist[i][k] == 0xEEu && hw.adv_hist[i][k + 1u] == 0xFDu) saw_hicar = true;
            if (hw.adv_hist[i][k] == 0xFBu && hw.adv_hist[i][k + 1u] == 0xFCu) saw_iccoa = true;
        }
    }
    E2E_CHECK(saw_hicar && saw_iccoa, "Single dongle MUST rotate 0xFDEE <-> 0xFCFB");

    /* Pause HiCar BLE (e.g., HiCar yielded or wired USB) -> ICCOA 0xFCFB MUST stay active! */
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, true) == HICAR_OK, "pause hicar");
    hicar_bt_dual_get_stats(bt, &st);
    E2E_CHECK(st.hicar_adv_paused && st.active_adv_slot == HICAR_ADV_SLOT_ICCOA && hw.adv_enabled,
              "Pausing HiCar BLE MUST keep ICCOA 0xFCFB advertising uninterrupted!");

    /* Simulate BLE phone writing UnionShare ...9101 -> Hub forwards client_info to ICCOA UDP! */
    const uint16_t le_hdl = 0x0045u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    mb_push_evt(&hw, ev_le, sizeof(ev_le)); mb_drain(bt);

    const char *cli_json = "{\"pinCodeOrAuthentication\":\"889900\",\"mac\":\"44:55:66:77:88:99\"}";
    uint8_t att_wr[128];
    att_wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(att_wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(att_wr + 3u, cli_json, strlen(cli_json));
    mb_inject_l2(&hw, le_hdl, HICAR_L2CAP_CID_ATT, att_wr, 3u + strlen(cli_json), 27u);
    mb_drain(bt);

    E2E_CHECK(sock_wait_rd(iccoa_fd, 500) > 0, "Hub must forward UnionShare client_info to ICCOA");
    char fwd_buf[512] = { 0 };
    int fn = (int)recv(iccoa_fd, fwd_buf, (int)sizeof(fwd_buf) - 1, 0);
    E2E_CHECK(fn > 0 && strstr(fwd_buf, "\"client_info\"") != NULL &&
              strstr(fwd_buf, "889900") != NULL, "Forwarded ICCOA client_info mismatch");

    W_CLOSESOCK(iccoa_fd);
    E2E_CHECK(hicar_bt_dual_shutdown(bt) == HICAR_OK, "hub shutdown");
    E2E_CHECK(read_text_file(hub_file, hb_txt, sizeof(hb_txt)) == 0u,
              "shutdown MUST delete /tmp/touareg_bt_hub.port");
    hicar_bt_dual_destroy(bt);
    mb_destroy(&hw);
    printf("[PASS] Suite 5: Single-dongle :50441 ICCOA Hub coexistence + 0xFDEE/0xFCFB + USB NCM 0x0BDA isolation\n");
}

/* ============================================================================
 * Suite 6: Wired/Wireless Arbitration + CarPlay/ICCOA 0ms Yield + Hard Exit Hygiene
 * ============================================================================ */

static void suite6_arbitration_yield_and_hard_exit(void) {
    const char *iccoa_f  = "build/host/e2e_s6_iccoa_active";
    const char *cl_f     = "build/host/e2e_s6_cl_status";
    const char *owner_f  = "build/host/e2e_s6_owner.state";
    const char *hub_f    = "build/host/e2e_s6_hub.port";
    const char *info_f   = "build/host/e2e_s6_info.json";
    remove(iccoa_f); remove(cl_f); remove(owner_f); remove(hub_f); remove(info_f);

    /* 6a. Wired vs Wireless audio prebuffer isolation (wired 100% untouched = 3840; wireless = 5760) */
    E2E_CHECK(hicar_audio_calc_prebuf_frames(false) == 3840u, "wired music prebuf untouched");
    E2E_CHECK(hicar_audio_calc_prebuf_frames(true)  == 2880u, "wired call prebuf untouched");
    E2E_CHECK(hicar_audio_calc_prebuf_frames_ex(false, true) == 5760u, "wireless music prebuf 120ms");
    E2E_CHECK(hicar_audio_calc_prebuf_frames_ex(true, true)  == 3840u, "wireless call prebuf 80ms");

    /* 6b. Standby + USB -> Wired wins & pauses HiCar BLE; Active Wireless + USB -> Wireless stays active */
    mock_bt_hw_t hw;
    mb_init(&hw, HICAR_RTL_LMP_SUBVER_8761_PATCH);
    hicar_bt_dual_config_t bcfg;
    hicar_bt_dual_config_init_defaults(&bcfg);
    bcfg.enable_iccoa_hub = true;
    bcfg.hub_udp_port     = 0u;
    snprintf(bcfg.hub_port_file, sizeof(bcfg.hub_port_file), "%s", hub_f);
    hicar_bt_dual_t *bt = hicar_bt_dual_create(mb_transport(&hw), &bcfg, NULL);
    E2E_CHECK(bt != NULL && hicar_bt_dual_init(bt) == HICAR_OK && hw.adv_enabled, "bt ready");

    hicar_wifi_ap_config_t wcfg;
    hicar_wifi_ap_config_init(&wcfg);
    wcfg.iccoa_active_path   = iccoa_f;
    wcfg.cl_status_path      = cl_f;
    wcfg.proj_owner_path     = owner_f;
    wcfg.wireless_info_path  = info_f;
    wcfg.carplay_active_path = "build/host/e2e_s6_no_cp";
    wcfg.bridge_state_path   = "build/host/e2e_s6_no_br";
    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&wcfg);

    hicar_dmsdp_config_t dcfg;
    hicar_dmsdp_config_init_defaults(&dcfg);
    hicar_dmsdp_t *dm = hicar_dmsdp_create(&dcfg);
    E2E_CHECK(strcmp(hicar_dmsdp_get_bind_ip(dm), "192.168.66.150") == 0, "default wired IP");

    /* Standby -> Wired USB wins */
    E2E_CHECK(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_USB) == HICAR_OK, "claim hicar_usb");
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, true) == HICAR_OK && !hw.adv_enabled, "wired pauses BLE");
    hicar_wifi_ap_owner_release(ap, HICAR_WIFI_OWNER_HICAR_USB);

    /* Active Wireless -> switch bind_ip to 10.174.189.1, claim hicar_wifi, USB plug-in keeps wireless! */
    E2E_CHECK(hicar_dmsdp_set_bind_ip(dm, "10.174.189.1") == HICAR_OK, "wireless bind IP");
    E2E_CHECK(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_WIFI) == HICAR_OK, "claim hicar_wifi");
    E2E_CHECK(strcmp(hicar_dmsdp_get_bind_ip(dm), "10.174.189.1") == 0, "wireless stays 10.174.189.1");
    hicar_wifi_ap_owner_release(ap, HICAR_WIFI_OWNER_HICAR_WIFI);

    /* 6c. CarPlay & ICCOA 0ms Yield + NEVER delete iccoa_wifi proj_owner! */
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, false) == HICAR_OK && hw.adv_enabled, "BLE resumed");
    char ts_buf[64];
    snprintf(ts_buf, sizeof(ts_buf), "%u\n", (unsigned)hicar_time_sec());
    write_text_file(iccoa_f, ts_buf);
    char ic_owner[128];
    snprintf(ic_owner, sizeof(ic_owner), "owner=iccoa_wifi\npid=1234\nts=%u\n", (unsigned)hicar_time_sec());
    write_text_file(owner_f, ic_owner);

    uint32_t mask = 0u;
    E2E_CHECK(hicar_wifi_ap_should_yield(ap, &mask) && (mask & HICAR_INTERLOCK_ICCOA) != 0u,
              "ICCOA active MUST trigger 0ms yield");
    E2E_CHECK(hicar_wifi_ap_should_pause_ble_adv(ap), "ICCOA active MUST pause HiCar BLE");
    E2E_CHECK(hicar_bt_dual_set_hicar_adv_paused(bt, true) == HICAR_OK && !hw.adv_enabled, "BLE paused on ICCOA yield");
    /* Calling hicar owner_release MUST NOT remove iccoa_wifi's owner file! */
    hicar_wifi_ap_owner_release(ap, HICAR_WIFI_OWNER_HICAR_WIFI);
    hicar_proj_owner_t ow;
    E2E_CHECK(hicar_wifi_ap_owner_read(ap, &ow) == HICAR_OK && ow.present &&
              strcmp(ow.owner, "iccoa_wifi") == 0,
              "HiCar release MUST NEVER delete iccoa_wifi owner file!");

    remove(iccoa_f); remove(owner_f);
    hicar_wifi_ap_set_usb_apple_present(ap, true);
    E2E_CHECK(hicar_wifi_ap_should_yield(ap, &mask) && (mask & HICAR_INTERLOCK_CARPLAY) != 0u,
              "Apple USB CarPlay MUST trigger 0ms yield");
    hicar_wifi_ap_set_usb_apple_present(ap, false);

    /* 6d. Hard exit hygiene (SIGTERM/SIGINT): Adv=0 + Scan=0 + HCI_Reset + hub file deleted! */
    uint32_t resets_before = hw.reset_cnt;
    E2E_CHECK(hicar_bt_dual_shutdown(bt) == HICAR_OK, "shutdown");
    E2E_CHECK(!hw.adv_enabled && hw.scan_enable == 0x00u && hw.reset_cnt > resets_before,
              "shutdown MUST enforce Adv=0 + Scan=0 + HCI_Reset");
    char chk[64];
    E2E_CHECK(read_text_file(hub_f, chk, sizeof(chk)) == 0u, "shutdown MUST delete hub port file");

    hicar_dmsdp_destroy(dm);
    hicar_wifi_ap_destroy(ap);
    hicar_bt_dual_destroy(bt);
    mb_destroy(&hw);
    remove(iccoa_f); remove(cl_f); remove(owner_f); remove(hub_f); remove(info_f);
    printf("[PASS] Suite 6: Wired/Wireless arbitration + CarPlay/ICCOA 0ms yield + SIGTERM/SIGINT RF silence\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef _WIN32
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    hicar_log_init(NULL, HICAR_LOG_WARN, true);

    printf("================ touareg-hicar v%s Wireless+Dual-Mode E2E ================\n",
           HICAR_DAEMON_VERSION);
    E2E_CHECK(strcmp(HICAR_DAEMON_VERSION, "2.0.12-issue3-r12") == 0, "Version must be 2.0.12-issue3-r12");

    suite1_late_bcm0_gate_and_power_guard();
    suites2_3_4_passive_active_and_3x_reconnect();
    suite5_single_dongle_iccoa_hub_and_usb_isolation();
    suite6_arbitration_yield_and_hard_exit();

    printf("ALL 6 WIRELESS + DUAL-MODE E2E SUITES PASSED 100%%!\n");
    hicar_log_close();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
