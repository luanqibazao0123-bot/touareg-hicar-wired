/**
 * @file test_hicar_bt_dual.c
 * @brief Comprehensive host C11 test suite for hicar_bt_dual:
 *        1. Realtek RTL8761B USB whitelist, MAC parser, RFCOMM TS 07.10 CRC-8 vectors, EPATCH
 *        2. Huawei HiCar 0xFDEE ADV_IND byte-level audit & ICCOA Server JSON BSSID/port audit
 *        3. Cold-boot 0x8761 -> 0x64CD (81 frags 0xFC20) & warm-boot 0x64CD skip
 *        4. Passive BR/EDR SSP Just-Works -> L2CAP Info/Conn/Config -> SDP 128b/16b+Continuation
 *           -> RFCOMM FE35 & FE36 bidirectional 3072-bit SPEKE large JSON + credit flow control
 *        5. Active reverse-dial: dial_peer (HCI Create_Conn -> SDP Client FE35 -> RFCOMM Client)
 *           + dial_auth_channel (direct remote SCN & SDP Client FE36 query)
 *        6. Joint BLE GATT: HiCar FE35 (2A00..2A03) + 046A/046C ("busy") + ICCOA UnionShare
 *        7. Shared ICCOA local UDP proxy: heartbeat port file, iccoa_sync/ack, 0xFDEE<->0xFCFB
 *           rotation, Samsung no-CCCD UnionShare ...9101 -> ...9102 + UDP client_info forward,
 *           iccoa_unregister fallback to 100% HiCar
 *        8. Privacy guard (ZERO plaintext PSK in logs), pause/scan controls & shutdown HCI_Reset
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef CRITICAL_SECTION mock_mutex_t;
typedef SOCKET           test_sock_t;
#define TEST_INV_SOCK    INVALID_SOCKET
static inline void mock_lock_init(mock_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void mock_lock_destroy(mock_mutex_t *m) { DeleteCriticalSection(m); }
static inline void mock_lock(mock_mutex_t *m)         { EnterCriticalSection(m); }
static inline void mock_unlock(mock_mutex_t *m)       { LeaveCriticalSection(m); }
static void test_sock_close(test_sock_t s)            { if (s != TEST_INV_SOCK) closesocket(s); }
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef pthread_mutex_t mock_mutex_t;
typedef int             test_sock_t;
#define TEST_INV_SOCK   (-1)
static inline void mock_lock_init(mock_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void mock_lock_destroy(mock_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void mock_lock(mock_mutex_t *m)         { pthread_mutex_lock(m); }
static inline void mock_unlock(mock_mutex_t *m)       { pthread_mutex_unlock(m); }
static void test_sock_close(test_sock_t s)            { if (s != TEST_INV_SOCK) close(s); }
#endif

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "hicar_bt_dual.h"
#include "hicar_rtl8761b_fw.h"

static int g_pass = 0;

static bool test_sock_has_data(test_sock_t s, uint32_t timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv;
    tv.tv_sec  = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
#ifdef _WIN32
    return select(0, &rfds, NULL, NULL, &tv) > 0;
#else
    return select(s + 1, &rfds, NULL, NULL, &tv) > 0;
#endif
}
static int g_fail = 0;

#define TEST_CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s (line %d): %s\n", __func__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int before = g_fail; \
    printf("[RUN ] %s ...\n", #fn); \
    fn(); \
    if (g_fail == before) { \
        g_pass++; \
        printf("[PASS] %s\n", #fn); \
    } \
} while (0)

/* ============================================================================
 * In-Memory Dual-Mode Mock RTL8761B Controller (BR/EDR + BLE + L2CAP Capture)
 * ============================================================================ */

#define MOCK_Q_CAP    128u
#define MOCK_PDU_CAP  128u

typedef struct mock_pkt {
    size_t  len;
    uint8_t data[1040];
} mock_pkt_t;

typedef struct mock_l2_pdu {
    uint16_t handle;
    uint16_t cid;
    size_t   len;
    uint8_t  data[2048];
} mock_l2_pdu_t;

typedef struct mock_l2_reasm {
    uint16_t handle;
    uint16_t cid;
    uint16_t expected;
    uint16_t got;
    bool     active;
    uint8_t  buf[2048];
} mock_l2_reasm_t;

typedef struct mock_ctrl {
    mock_mutex_t mu;
    bool     mu_inited;
    bool     ready;
    bool     contended;
    uint16_t lmp_subver;
    uint8_t  rom_ver;
    uint16_t br_acl_mtu;
    uint16_t le_acl_mtu;
    uint16_t br_acl_max_pkts;
    uint8_t  le_acl_max_pkts;
    bool     reject_dle_cmd;
    bool     reject_br_buf_cmd;
    bool     fail_next_le_acl_send;
    uint32_t dle_cmd_count;
    uint32_t le_evt_mask_count;
    uint8_t  last_le_evt_mask[8];
    bool     auto_complete_le_acl;
    bool     strict_le_buf_check;
    uint32_t ctrl_le_inflight;
    uint32_t max_ctrl_le_inflight;
    uint32_t le_acl_tx_frags;
    bool     le_buf_overflowed;
    void    (*on_evt_empty)(struct mock_ctrl *m);
    void    *on_evt_user;
    uint8_t  bd_addr_lsb[6];
    int8_t   adv_tx_pwr;

    /* Recorded HCI Commands */
    uint32_t reset_count;
    uint32_t dl_frag_count;
    uint32_t create_conn_count;
    uint32_t accept_conn_count;
    uint8_t  last_accept_role;
    uint32_t link_key_neg_count;
    uint32_t io_cap_reply_count;
    uint8_t  last_io_cap[3];
    uint32_t user_cfm_reply_count;
    uint32_t disconnect_count;
    uint16_t disconnected_handles[8];
    uint32_t adv_enable_calls;
    uint32_t adv_disable_calls;
    bool     adv_enabled;
    uint8_t  last_adv_type;
    uint8_t  last_own_addr_type;
    uint8_t  last_adv_len;
    uint8_t  last_adv_data[31];
    uint8_t  last_sr_len;
    uint8_t  last_sr_data[31];
    char     local_name[64];
    uint32_t class_of_dev;
    uint8_t  ssp_mode;
    uint16_t page_timeout;
    uint8_t  scan_enable;
    uint32_t scan_enable_calls;

    /* Reassembled 0xFC20 firmware download */
    uint8_t  dl_buf[32768];
    size_t   dl_len;
    uint8_t  dl_indices[256];
    uint32_t dl_idx_count;

    /* History of ADV snapshots (for rotation test) */
    uint8_t  adv_hist[16][31];
    uint8_t  adv_hist_len[16];
    uint32_t adv_hist_cnt;

    /* Queues: EVT (ctrl->host), ACL RX (peer->host) */
    mock_pkt_t evt_q[MOCK_Q_CAP];
    uint32_t   evt_h, evt_t, evt_n;

    mock_pkt_t acl_rx_q[MOCK_Q_CAP];
    uint32_t   arx_h, arx_t, arx_n;

    /* Reassembled TX L2CAP PDUs (host->peer) */
    mock_l2_reasm_t tx_reasm[2]; /* 0: BR/EDR, 1: LE */
    mock_l2_pdu_t   tx_pdus[MOCK_PDU_CAP];
    uint32_t        tx_pdu_head;
    uint32_t        tx_pdu_count;
} mock_ctrl_t;

static void mock_init(mock_ctrl_t *m, uint16_t init_lmp, uint8_t rom_ver) {
    memset(m, 0, sizeof(*m));
    mock_lock_init(&m->mu);
    m->mu_inited  = true;
    m->ready      = true;
    m->lmp_subver = init_lmp;
    m->rom_ver    = rom_ver;
    m->br_acl_mtu           = 339u; /* Realistic DH5/2-DH3 fragment size to exercise BR ACL fragmentation */
    m->le_acl_mtu           = 27u;  /* Classic BLE small ACL size to exercise LE fragmentation */
    m->br_acl_max_pkts      = 8u;
    m->le_acl_max_pkts      = 8u;
    m->auto_complete_le_acl = true;
    m->adv_tx_pwr           = 4;
    /* BD_ADDR LSB: canonical MSB = 11:22:33:44:55:66 */
    m->bd_addr_lsb[0] = 0x66; m->bd_addr_lsb[1] = 0x55; m->bd_addr_lsb[2] = 0x44;
    m->bd_addr_lsb[3] = 0x33; m->bd_addr_lsb[4] = 0x22; m->bd_addr_lsb[5] = 0x11;
}

static void mock_destroy(mock_ctrl_t *m) {
    if (m && m->mu_inited) {
        mock_lock_destroy(&m->mu);
        m->mu_inited = false;
    }
}

static void mock_push_evt(mock_ctrl_t *m, const uint8_t *evt, size_t len) {
    assert(m->evt_n < MOCK_Q_CAP);
    mock_pkt_t *p = &m->evt_q[m->evt_t];
    p->len = len;
    memcpy(p->data, evt, len);
    m->evt_t = (m->evt_t + 1u) % MOCK_Q_CAP;
    m->evt_n++;
}

static void mock_push_cmd_complete(mock_ctrl_t *m, uint16_t op, const uint8_t *ret, size_t rlen) {
    uint8_t evt[260];
    evt[0] = HICAR_HCI_EVT_CMD_COMPLETE;
    evt[1] = (uint8_t)(3u + rlen);
    evt[2] = 1u;
    hicar_wr_le16(evt + 3u, op);
    if (rlen > 0u && ret) memcpy(evt + 5u, ret, rlen);
    mock_push_evt(m, evt, 5u + rlen);
}

static void mock_push_cmd_status(mock_ctrl_t *m, uint16_t op, uint8_t status) {
    uint8_t evt[6];
    evt[0] = HICAR_HCI_EVT_CMD_STATUS;
    evt[1] = 4u;
    evt[2] = status;
    evt[3] = 1u;
    hicar_wr_le16(evt + 4u, op);
    mock_push_evt(m, evt, 6u);
}

static void mock_inject_l2cap_rx(mock_ctrl_t *m, uint16_t handle, uint16_t cid,
                                 const uint8_t *pdu, size_t pdu_len, size_t frag_mtu) {
    uint8_t l2[4u + 2048u];
    assert(pdu_len <= 2048u);
    hicar_wr_le16(l2 + 0u, (uint16_t)pdu_len);
    hicar_wr_le16(l2 + 2u, cid);
    if (pdu_len > 0u) memcpy(l2 + 4u, pdu, pdu_len);
    size_t total = 4u + pdu_len;

    mock_lock(&m->mu);
    size_t off = 0u;
    while (off < total) {
        size_t chunk = HICAR_MIN(total - off, frag_mtu);
        uint16_t pb = (off == 0u) ? 0x2000u : 0x1000u; /* Controller->Host start=0b10, cont=0b01 */
        assert(m->arx_n < MOCK_Q_CAP);
        mock_pkt_t *p = &m->acl_rx_q[m->arx_t];
        hicar_wr_le16(p->data + 0u, (uint16_t)((handle & 0x0FFFu) | pb));
        hicar_wr_le16(p->data + 2u, (uint16_t)chunk);
        memcpy(p->data + 4u, l2 + off, chunk);
        p->len = 4u + chunk;
        m->arx_t = (m->arx_t + 1u) % MOCK_Q_CAP;
        m->arx_n++;
        off += chunk;
    }
    mock_unlock(&m->mu);
}

static bool mock_pop_tx_pdu(mock_ctrl_t *m, mock_l2_pdu_t *out) {
    mock_lock(&m->mu);
    if (m->tx_pdu_head >= m->tx_pdu_count) {
        mock_unlock(&m->mu);
        return false;
    }
    *out = m->tx_pdus[m->tx_pdu_head++];
    mock_unlock(&m->mu);
    return true;
}

static int mock_send_cmd(void *impl, const uint8_t *cmd, size_t len, uint32_t to) {
    (void)to;
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    if (!m->ready) { mock_unlock(&m->mu); return HICAR_ERR_USB_UNPLUGGED; }
    uint16_t op   = hicar_rd_le16(cmd + 0u);
    uint8_t  plen = cmd[2];
    const uint8_t *p = cmd + 3u;
    assert(len == 3u + (size_t)plen);

    switch (op) {
        case HICAR_HCI_OP_RESET: {
            m->reset_count++;
            m->adv_enabled = false;
            m->scan_enable = 0x00u;
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_READ_LOCAL_VER: {
            uint8_t r[9];
            r[0] = 0x00u; r[1] = 0x0Bu;
            hicar_wr_le16(r + 2u, 0x000Bu);
            r[4] = 0x0Bu;
            hicar_wr_le16(r + 5u, HICAR_RTL_MANUFACTURER_ID);
            hicar_wr_le16(r + 7u, m->lmp_subver);
            mock_push_cmd_complete(m, op, r, 9u);
            break;
        }
        case HICAR_RTL_HCI_OP_READ_ROM_VER: {
            uint8_t r[2] = { 0x00u, m->rom_ver };
            mock_push_cmd_complete(m, op, r, 2u);
            break;
        }
        case HICAR_RTL_HCI_OP_DOWNLOAD: {
            uint8_t idx = p[0];
            size_t clen = (size_t)plen - 1u;
            m->dl_frag_count++;
            if (m->dl_idx_count < 256u) m->dl_indices[m->dl_idx_count++] = idx;
            if (clen > 0u && m->dl_len + clen <= sizeof(m->dl_buf)) {
                memcpy(m->dl_buf + m->dl_len, p + 1u, clen);
                m->dl_len += clen;
            }
            if ((idx & 0x80u) != 0u) {
                /* Final fragment activates 0x64CD RAM patch! */
                m->lmp_subver = HICAR_RTL_LMP_SUBVER_8761_PATCH;
            }
            uint8_t r[2] = { 0x00u, idx };
            mock_push_cmd_complete(m, op, r, 2u);
            break;
        }
        case HICAR_HCI_OP_READ_BD_ADDR: {
            uint8_t r[7];
            r[0] = 0x00u;
            memcpy(r + 1u, m->bd_addr_lsb, 6u);
            mock_push_cmd_complete(m, op, r, 7u);
            break;
        }
        case HICAR_HCI_OP_READ_BUFFER_SIZE: {
            if (m->reject_br_buf_cmd) {
                uint8_t r[1] = { 0x01u };
                mock_push_cmd_complete(m, op, r, 1u);
            } else {
                uint8_t r[8];
                memset(r, 0, sizeof(r));
                r[0] = 0x00u;
                hicar_wr_le16(r + 1u, m->br_acl_mtu);
                r[3] = 60u;
                hicar_wr_le16(r + 4u, m->br_acl_max_pkts);
                mock_push_cmd_complete(m, op, r, 8u);
            }
            break;
        }
        case HICAR_HCI_OP_LE_SET_EVENT_MASK: {
            m->le_evt_mask_count++;
            if (plen >= 8u) {
                memcpy(m->last_le_evt_mask, p, 8u);
            }
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_READ_BUF_SIZE: {
            uint8_t r[4];
            r[0] = 0x00u;
            hicar_wr_le16(r + 1u, m->le_acl_mtu);
            r[3] = m->le_acl_max_pkts;
            mock_push_cmd_complete(m, op, r, 4u);
            break;
        }
        case HICAR_HCI_OP_LE_WRITE_SUGG_DLEN: {
            m->dle_cmd_count++;
            uint8_t r[1] = { m->reject_dle_cmd ? 0x01u : 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_READ_ADV_TXPWR: {
            uint8_t r[2] = { 0x00u, (uint8_t)m->adv_tx_pwr };
            mock_push_cmd_complete(m, op, r, 2u);
            break;
        }
        case HICAR_HCI_OP_WRITE_LOCAL_NAME: {
            size_t n = HICAR_MIN((size_t)plen, sizeof(m->local_name) - 1u);
            memcpy(m->local_name, p, n);
            m->local_name[n] = '\0';
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_WRITE_CLASS_OF_DEV: {
            m->class_of_dev = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_WRITE_SSP_MODE: {
            m->ssp_mode = p[0];
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_WRITE_PAGE_TIMEOUT: {
            m->page_timeout = hicar_rd_le16(p);
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_WRITE_SCAN_ENABLE: {
            m->scan_enable = p[0];
            m->scan_enable_calls++;
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_SET_ADV_PARAMS: {
            m->last_adv_type      = p[4];
            m->last_own_addr_type = p[5];
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_SET_ADV_DATA: {
            m->last_adv_len = p[0];
            memcpy(m->last_adv_data, p + 1u, 31u);
            if (m->adv_hist_cnt < 16u) {
                m->adv_hist_len[m->adv_hist_cnt] = p[0];
                memcpy(m->adv_hist[m->adv_hist_cnt], p + 1u, 31u);
                m->adv_hist_cnt++;
            }
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_SET_SCAN_RSP: {
            m->last_sr_len = p[0];
            memcpy(m->last_sr_data, p + 1u, 31u);
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_LE_SET_ADV_ENABLE: {
            if (p[0]) { m->adv_enable_calls++; m->adv_enabled = true; }
            else      { m->adv_disable_calls++; m->adv_enabled = false; }
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
        case HICAR_HCI_OP_CREATE_CONN:
            m->create_conn_count++;
            mock_push_cmd_status(m, op, 0x00u);
            break;
        case HICAR_HCI_OP_ACCEPT_CONN_REQ:
            m->accept_conn_count++;
            m->last_accept_role = p[6];
            mock_push_cmd_status(m, op, 0x00u);
            break;
        case HICAR_HCI_OP_LINK_KEY_NEG_REPLY: {
            m->link_key_neg_count++;
            uint8_t r[7]; r[0] = 0x00u; memcpy(r + 1u, p, 6u);
            mock_push_cmd_complete(m, op, r, 7u);
            break;
        }
        case HICAR_HCI_OP_IO_CAP_REQ_REPLY: {
            m->io_cap_reply_count++;
            memcpy(m->last_io_cap, p + 6u, 3u);
            uint8_t r[7]; r[0] = 0x00u; memcpy(r + 1u, p, 6u);
            mock_push_cmd_complete(m, op, r, 7u);
            break;
        }
        case HICAR_HCI_OP_USER_CFM_REQ_REPLY: {
            m->user_cfm_reply_count++;
            uint8_t r[7]; r[0] = 0x00u; memcpy(r + 1u, p, 6u);
            mock_push_cmd_complete(m, op, r, 7u);
            break;
        }
        case HICAR_HCI_OP_DISCONNECT: {
            if (m->disconnect_count < 8u) {
                m->disconnected_handles[m->disconnect_count] = hicar_rd_le16(p);
            }
            m->disconnect_count++;
            mock_push_cmd_status(m, op, 0x00u);
            break;
        }
        default: {
            uint8_t r[1] = { 0x00u };
            mock_push_cmd_complete(m, op, r, 1u);
            break;
        }
    }
    mock_unlock(&m->mu);
    return HICAR_OK;
}

static int mock_recv_evt(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)to;
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    if (!m->ready) { mock_unlock(&m->mu); return HICAR_ERR_USB_UNPLUGGED; }
    if (m->evt_n == 0u && m->on_evt_empty) {
        m->on_evt_empty(m);
    }
    if (m->evt_n == 0u) { mock_unlock(&m->mu); return 0; }
    mock_pkt_t *p = &m->evt_q[m->evt_h];
    size_t n = HICAR_MIN(p->len, cap);
    memcpy(buf, p->data, n);
    m->evt_h = (m->evt_h + 1u) % MOCK_Q_CAP;
    m->evt_n--;
    mock_unlock(&m->mu);
    return (int)n;
}

static int mock_send_acl(void *impl, const uint8_t *acl, size_t len, uint32_t to) {
    (void)to;
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    if (!m->ready) { mock_unlock(&m->mu); return HICAR_ERR_USB_UNPLUGGED; }
    uint16_t hflags = hicar_rd_le16(acl + 0u);
    uint16_t handle = (uint16_t)(hflags & 0x0FFFu);
    uint8_t  pb     = (uint8_t)((hflags >> 12) & 0x03u);
    uint16_t dlen   = hicar_rd_le16(acl + 2u);
    assert(4u + (size_t)dlen == len);
    const uint8_t *pay = acl + 4u;

    /* Slot 0 if handle < 0x0040 (BR), slot 1 if handle >= 0x0040 (LE) */
    bool is_le = (handle >= 0x0040u);
    if (is_le && m->fail_next_le_acl_send) {
        m->fail_next_le_acl_send = false;
        mock_unlock(&m->mu);
        return HICAR_ERR_IO;
    }
    if (is_le) {
        m->le_acl_tx_frags++;
        m->ctrl_le_inflight++;
        if (m->ctrl_le_inflight > m->max_ctrl_le_inflight) {
            m->max_ctrl_le_inflight = m->ctrl_le_inflight;
        }
        uint32_t cap_pkts = m->le_acl_max_pkts ? (uint32_t)m->le_acl_max_pkts
                          : (m->br_acl_max_pkts ? (uint32_t)m->br_acl_max_pkts : 4u);
        if (m->strict_le_buf_check && m->ctrl_le_inflight > cap_pkts) {
            m->le_buf_overflowed = true;
        }
    }
    mock_l2_reasm_t *r = is_le ? &m->tx_reasm[1] : &m->tx_reasm[0];
    if (pb == 0x00u || pb == 0x02u) {
        r->handle   = handle;
        r->expected = hicar_rd_le16(pay + 0u);
        r->cid      = hicar_rd_le16(pay + 2u);
        size_t b    = HICAR_MIN((size_t)(dlen - 4u), (size_t)r->expected);
        memcpy(r->buf, pay + 4u, b);
        r->got      = (uint16_t)b;
        r->active   = true;
    } else if (pb == 0x01u && r->active) {
        size_t take = HICAR_MIN((size_t)dlen, (size_t)(r->expected - r->got));
        memcpy(r->buf + r->got, pay, take);
        r->got = (uint16_t)(r->got + take);
    }
    if (r->active && r->got >= r->expected) {
        if (m->tx_pdu_count < MOCK_PDU_CAP) {
            mock_l2_pdu_t *dst = &m->tx_pdus[m->tx_pdu_count++];
            dst->handle = r->handle;
            dst->cid    = r->cid;
            dst->len    = r->expected;
            memcpy(dst->data, r->buf, r->expected);
        }
        r->active = false;
        r->got    = 0u;
    }
    if (is_le && m->auto_complete_le_acl) {
        if (m->ctrl_le_inflight > 0u) m->ctrl_le_inflight--;
        if (m->evt_n < MOCK_Q_CAP) {
            uint8_t ncp[7];
            ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
            ncp[1] = 5u;
            ncp[2] = 1u;
            hicar_wr_le16(ncp + 3u, handle);
            hicar_wr_le16(ncp + 5u, 1u);
            mock_push_evt(m, ncp, sizeof(ncp));
        }
    }
    mock_unlock(&m->mu);
    return HICAR_OK;
}

static int mock_recv_acl(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)to;
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    if (!m->ready) { mock_unlock(&m->mu); return HICAR_ERR_USB_UNPLUGGED; }
    if (m->arx_n == 0u) { mock_unlock(&m->mu); return 0; }
    mock_pkt_t *p = &m->acl_rx_q[m->arx_h];
    size_t n = HICAR_MIN(p->len, cap);
    memcpy(buf, p->data, n);
    m->arx_h = (m->arx_h + 1u) % MOCK_Q_CAP;
    m->arx_n--;
    mock_unlock(&m->mu);
    return (int)n;
}

static bool mock_is_ready(void *impl) {
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    bool r = m->ready;
    mock_unlock(&m->mu);
    return r;
}

static bool mock_is_contended(void *impl) {
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    bool c = m->contended;
    mock_unlock(&m->mu);
    return c;
}

static int mock_poll_rx(void *impl, uint32_t to) {
    (void)to;
    mock_ctrl_t *m = (mock_ctrl_t *)impl;
    mock_lock(&m->mu);
    if (!m->ready) { mock_unlock(&m->mu); return HICAR_ERR_USB_UNPLUGGED; }
    int mask = 0;
    if (m->evt_n > 0u) mask |= HICAR_HCI_POLL_EVT;
    if (m->arx_n > 0u) mask |= HICAR_HCI_POLL_ACL;
    mock_unlock(&m->mu);
    return mask;
}

static const hicar_hci_transport_ops_t g_mock_ops = {
    .send_cmd     = mock_send_cmd,
    .recv_evt     = mock_recv_evt,
    .send_acl     = mock_send_acl,
    .recv_acl     = mock_recv_acl,
    .is_ready     = mock_is_ready,
    .poll_rx      = mock_poll_rx,
    .is_contended = mock_is_contended
};

static hicar_hci_transport_t mock_as_transport(mock_ctrl_t *m) {
    hicar_hci_transport_t t = { &g_mock_ops, m };
    return t;
}

static void drain_engine(hicar_bt_dual_t *ctx) {
    for (int i = 0; i < 32; i++) {
        if (hicar_bt_dual_poll_once(ctx, 0u) <= 0) break;
    }
}

/* Helpers to inject peer RFCOMM frames (phone -> car) */
static void peer_send_rfcomm_ctrl(mock_ctrl_t *m, uint16_t br_hdl, uint16_t car_l2_cid,
                                  uint8_t dlci, bool phone_is_mux_init, bool is_cmd, uint8_t ctrl) {
    uint8_t frame[4];
    bool cr = is_cmd ? phone_is_mux_init : !phone_is_mux_init;
    frame[0] = (uint8_t)((dlci << 2) | (cr ? 0x02u : 0x00u) | 0x01u);
    frame[1] = ctrl;
    frame[2] = 0x01u;
    frame[3] = hicar_rfcomm_calc_fcs(frame, 3u);
    mock_inject_l2cap_rx(m, br_hdl, car_l2_cid, frame, 4u, 128u);
}

static void peer_send_rfcomm_uih(mock_ctrl_t *m, uint16_t br_hdl, uint16_t car_l2_cid,
                                 uint8_t dlci, bool phone_is_mux_init,
                                 bool has_credit, uint8_t credit,
                                 const uint8_t *pay, size_t plen) {
    uint8_t frame[1024];
    size_t pos = 0u;
    frame[pos++] = (uint8_t)((dlci << 2) | (phone_is_mux_init ? 0x02u : 0x00u) | 0x01u);
    frame[pos++] = has_credit ? 0xFFu : 0xEFu;
    if (plen <= 127u) {
        frame[pos++] = (uint8_t)((plen << 1) | 0x01u);
    } else {
        frame[pos++] = (uint8_t)((plen & 0x7Fu) << 1);
        frame[pos++] = (uint8_t)((plen >> 7) & 0xFFu);
    }
    if (has_credit) frame[pos++] = credit;
    if (plen > 0u && pay) { memcpy(frame + pos, pay, plen); pos += plen; }
    frame[pos++] = hicar_rfcomm_calc_fcs(frame, 2u);
    mock_inject_l2cap_rx(m, br_hdl, car_l2_cid, frame, pos, 120u); /* Force ACL PB fragmentation! */
}

static void peer_send_rfcomm_mcc(mock_ctrl_t *m, uint16_t br_hdl, uint16_t car_l2_cid,
                                 bool phone_is_mux_init, uint8_t mcc_code, bool is_cmd,
                                 const uint8_t *val, size_t vlen) {
    uint8_t buf[64];
    buf[0] = (uint8_t)((mcc_code << 2) | (is_cmd ? 0x02u : 0x00u) | 0x01u);
    buf[1] = (uint8_t)((vlen << 1) | 0x01u);
    memcpy(buf + 2u, val, vlen);
    peer_send_rfcomm_uih(m, br_hdl, car_l2_cid, 0u, phone_is_mux_init, false, 0u, buf, 2u + vlen);
}

/* ============================================================================
 * Test 1: USB Whitelist, MAC Parser, TS 07.10 CRC-8 Vectors & Realtek EPATCH
 * ============================================================================ */

static void test_usb_whitelist_and_helpers(void) {
    /* Whitelisted Realtek RTL8761B dongles ONLY */
    TEST_CHECK(hicar_bt_usb_is_supported_dongle(0x0BDAu, 0x8771u), "0BDA:8771 must match");
    TEST_CHECK(hicar_bt_usb_is_supported_dongle(0x0BDAu, 0xA725u), "0BDA:A725 must match");
    TEST_CHECK(hicar_bt_usb_is_supported_dongle(0x0BDAu, 0x877Bu), "0BDA:877B must match");
    TEST_CHECK(hicar_bt_usb_is_supported_dongle(0x0BDAu, 0xB85Bu), "0BDA:B85B must match");
    /* Strictly rejected phones / non-BT devices */
    TEST_CHECK(!hicar_bt_usb_is_supported_dongle(0x05ACu, 0x12A8u), "Apple iPhone must be rejected");
    TEST_CHECK(!hicar_bt_usb_is_supported_dongle(0x12D1u, 0x107Eu), "Huawei phone must be rejected");
    TEST_CHECK(!hicar_bt_usb_is_supported_dongle(0x339Bu, 0x107Eu), "Honor phone must be rejected");
    TEST_CHECK(!hicar_bt_usb_is_supported_dongle(0x04E8u, 0x6860u), "Samsung phone must be rejected");
    TEST_CHECK(!hicar_bt_usb_is_supported_dongle(0x0BDAu, 0x8153u), "Realtek NIC must be rejected");

    TEST_CHECK(hicar_bt_usb_is_bt_hci_interface(0xE0u, 0x01u, 0x01u), "BT HCI class must match");
    TEST_CHECK(!hicar_bt_usb_is_bt_hci_interface(0x02u, 0x0Du, 0x00u), "CDC-NCM must not match");

    /* MAC parser: 12-hex + colon + dash */
    uint8_t mac[6];
    const uint8_t exp_mac[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    TEST_CHECK(hicar_bt_parse_mac_str("aabbccddeeff", mac) == HICAR_OK && memcmp(mac, exp_mac, 6) == 0,
               "12-hex MAC parse failed");
    TEST_CHECK(hicar_bt_parse_mac_str("AA:BB:CC:DD:EE:FF", mac) == HICAR_OK && memcmp(mac, exp_mac, 6) == 0,
               "colon MAC parse failed");
    TEST_CHECK(hicar_bt_parse_mac_str("aa-bb-cc-dd-ee-ff", mac) == HICAR_OK && memcmp(mac, exp_mac, 6) == 0,
               "dash MAC parse failed");
    TEST_CHECK(hicar_bt_parse_mac_str("bad-mac", mac) != HICAR_OK, "invalid MAC must fail");

    /* TS 07.10 RFCOMM standard CRC-8 test vectors */
    const uint8_t sabm0[3] = { 0x03, 0x3F, 0x01 };
    const uint8_t ua0[3]   = { 0x03, 0x73, 0x01 };
    const uint8_t dm0[3]   = { 0x03, 0x1F, 0x01 };
    const uint8_t disc0[3] = { 0x03, 0x53, 0x01 };
    TEST_CHECK(hicar_rfcomm_calc_fcs(sabm0, 3) == 0x1Cu && hicar_rfcomm_check_fcs(sabm0, 3, 0x1Cu),
               "SABM DLCI=0 FCS must be 0x1C");
    TEST_CHECK(hicar_rfcomm_calc_fcs(ua0, 3) == 0xD7u && hicar_rfcomm_check_fcs(ua0, 3, 0xD7u),
               "UA DLCI=0 FCS must be 0xD7");
    TEST_CHECK(hicar_rfcomm_calc_fcs(dm0, 3) == 0x36u && hicar_rfcomm_check_fcs(dm0, 3, 0x36u),
               "DM DLCI=0 FCS must be 0x36");
    TEST_CHECK(hicar_rfcomm_calc_fcs(disc0, 3) == 0xFDu && hicar_rfcomm_check_fcs(disc0, 3, 0xFDu),
               "DISC DLCI=0 FCS must be 0xFD");
    TEST_CHECK(!hicar_rfcomm_check_fcs(sabm0, 3, 0x1Du), "Corrupted FCS must fail");

    /* Embedded 34,428B RTL8761B EPATCH verification */
    hicar_rtl_epatch_info_t info;
    TEST_CHECK(sizeof(hicar_rtl8761b_fw_data) == 34428u, "FW array must be 34428 bytes");
    TEST_CHECK(hicar_rtl_epatch_select_patch(hicar_rtl8761b_fw_data, sizeof(hicar_rtl8761b_fw_data),
                                             1u, &info) == HICAR_OK, "select rom_ver=1 failed");
    TEST_CHECK(info.selected_chip_id == 2u && info.patch_len == 20212u &&
               info.fw_version == 0xD89964CDu && info.has_project_id && info.project_id == 0x0Eu,
               "rom_ver=1 EPATCH metadata mismatch");

    uint8_t *dl = NULL;
    size_t dl_len = 0;
    uint32_t fw_ver = 0;
    TEST_CHECK(hicar_rtl_epatch_build_payload(hicar_rtl8761b_fw_data, sizeof(hicar_rtl8761b_fw_data),
                                              1u, NULL, 0u, &dl, &dl_len, &fw_ver) == HICAR_OK,
               "build_payload failed");
    TEST_CHECK(dl_len == 20212u && hicar_rd_le32(dl + dl_len - 4u) == 0xD89964CDu,
               "build_payload tail fw_version mismatch");
    free(dl);
}

/* ============================================================================
 * Test 2: HiCar 0xFDEE ADV Byte Audit & ICCOA Server Info JSON Audit
 * ============================================================================ */

static void test_hicar_fdee_adv_and_iccoa_json_bytes(void) {
    const uint8_t model[3] = { 0x00u, 0x04u, 0x0Au };
    uint8_t adv[31];
    uint8_t len = 0u;
    TEST_CHECK(hicar_bt_build_hicar_adv_data(model, 0x04u, 0x2Au, adv, &len) == HICAR_OK,
               "build HiCar ADV failed");
    const uint8_t expected[18] = {
        0x02, 0x01, 0x02, /* Flags: LE General Discoverable, BR/EDR Supported! */
        0x0E, 0x16, 0xEE, 0xFD, /* AD 0x16 UUID 0xFDEE */
        0x01, 0x01, 0x01, 0x03, 0x00, 0x04, 0x0A, 0x04, 0x04, 0x10, 0x2A
    };
    TEST_CHECK(len == 18u && memcmp(adv, expected, 18u) == 0,
               "HiCar 0xFDEE ADV bytes do not match HarmonyOS spec!");

    /* ICCOA Server Info JSON: quoted "port" + all-zero BSSID -> "02:00:00:00:00:00" */
    hicar_iccoa_proxy_creds_t creds;
    memset(&creds, 0, sizeof(creds));
    snprintf(creds.car_name, sizeof(creds.car_name), "VW_Touareg");
    snprintf(creds.ssid, sizeof(creds.ssid), "VW_5G_AP");
    snprintf(creds.psk, sizeof(creds.psk), "pass123456");
    snprintf(creds.bssid, sizeof(creds.bssid), "00:00:00:00:00:00");
    snprintf(creds.ip, sizeof(creds.ip), "10.174.189.1");
    creds.port     = 57209u;
    creds.freq_mhz = 5180u;
    char jbuf[512];
    int jlen = hicar_bt_build_iccoa_server_info_json(&creds, jbuf, sizeof(jbuf));
    TEST_CHECK(jlen > 0, "build ICCOA server JSON failed");
    TEST_CHECK(strstr(jbuf, "\"port\":\"57209\"") != NULL, "port MUST be JSON string");
    TEST_CHECK(strstr(jbuf, "\"mac\":\"02:00:00:00:00:00\"") != NULL,
               "all-zero BSSID MUST fall back to 02:00:00:00:00:00");
    TEST_CHECK(strstr(jbuf, "\"freq\":5180") != NULL && strstr(jbuf, "\"type\":1002") != NULL,
               "freq/type mismatch");
}

/* ============================================================================
 * Test 3: Cold-Boot 0x8761->0x64CD (81 frags) & Warm-Boot 0x64CD Skip
 * ============================================================================ */

static void test_cold_boot_epatch_and_warm_boot_skip(void) {
    /* 3a. Cold boot (0x8761, rom_ver=1 -> 20212B / 252 = 80 rem 52 -> 81 frags!) */
    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_ROM, 1u);

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(ctx != NULL, "create failed");
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "cold-boot init failed");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.initialized && st.fw_patched_this_boot, "must patch on cold boot");
    TEST_CHECK(st.lmp_subver_initial == 0x8761u && st.lmp_subver_active == 0x64CDu,
               "LMP subver must transition 0x8761 -> 0x64CD");
    TEST_CHECK(mc.dl_frag_count == 81u && st.fw_frags_sent == 81u, "must send exact 81 frags");
    TEST_CHECK(mc.dl_len == 20212u && mc.dl_indices[0] == 0x00u && mc.dl_indices[80] == (80u | 0x80u),
               "EPATCH fragment indices/length mismatch");
    TEST_CHECK(strcmp(mc.local_name, "VW_Touareg") == 0, "BR/EDR local name mismatch");
    TEST_CHECK(mc.class_of_dev == 0x200408u, "CoD must be 0x200408");
    TEST_CHECK(mc.ssp_mode == 1u && mc.page_timeout == 0x2000u && mc.scan_enable == 0x02u,
               "BR/EDR SSP=1, PageTimeout=0x2000, ScanEnable=0x02 mismatch");
    TEST_CHECK(mc.adv_enabled && mc.last_adv_type == 0x00u && mc.last_own_addr_type == 0x00u,
               "HiCar ADV must be ADV_IND with Public MAC (own_addr_type=0x00)");
    TEST_CHECK(mc.last_adv_len == 18u && mc.last_adv_data[2] == 0x02u &&
               mc.last_adv_data[5] == 0xEEu && mc.last_adv_data[6] == 0xFDu,
               "Controller ADV payload must be HiCar 0xFDEE");

    char mac_s[18];
    TEST_CHECK(hicar_bt_dual_get_bd_addr(ctx, NULL, mac_s) && strcmp(mac_s, "11:22:33:44:55:66") == 0,
               "BD_ADDR string mismatch");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* 3b. Warm restart (already 0x64CD -> skip 0xFC20) */
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "warm-boot init failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!st.fw_patched_this_boot && mc.dl_frag_count == 0u && st.lmp_subver_active == 0x64CDu,
               "warm boot MUST skip 0xFC20 download");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
}

/* ============================================================================
 * Test 4: Passive BR/EDR SSP -> L2CAP -> SDP (128b/16b + Cont) -> RFCOMM FE35/FE36
 *         + 3072-bit SPEKE Big JSON Bidirectional Transfer & Credit Replenishment
 * ============================================================================ */

typedef struct rf_rec {
    int      fe35_conn_cnt;
    int      fe36_conn_cnt;
    bool     fe35_init;
    bool     fe36_init;
    int      fe35_disc_cnt;
    int      fe36_disc_cnt;
    uint8_t  fe35_rx[8192];
    size_t   fe35_rx_len;
    uint8_t  fe36_rx[8192];
    size_t   fe36_rx_len;
} rf_rec_t;

static void on_rf_conn(void *u, hicar_rfcomm_channel_t ch, bool init, const uint8_t mac[6]) {
    (void)mac;
    rf_rec_t *r = (rf_rec_t *)u;
    if (ch == HICAR_RFCOMM_FE35) { r->fe35_conn_cnt++; r->fe35_init = init; }
    if (ch == HICAR_RFCOMM_FE36) { r->fe36_conn_cnt++; r->fe36_init = init; }
}
static void on_rf_data(void *u, hicar_rfcomm_channel_t ch, const uint8_t *d, size_t n) {
    rf_rec_t *r = (rf_rec_t *)u;
    if (ch == HICAR_RFCOMM_FE35 && r->fe35_rx_len + n <= sizeof(r->fe35_rx)) {
        memcpy(r->fe35_rx + r->fe35_rx_len, d, n);
        r->fe35_rx_len += n;
    } else if (ch == HICAR_RFCOMM_FE36 && r->fe36_rx_len + n <= sizeof(r->fe36_rx)) {
        memcpy(r->fe36_rx + r->fe36_rx_len, d, n);
        r->fe36_rx_len += n;
    }
}
static void on_rf_disc(void *u, hicar_rfcomm_channel_t ch, uint8_t reason) {
    (void)reason;
    rf_rec_t *r = (rf_rec_t *)u;
    if (ch == HICAR_RFCOMM_FE35) r->fe35_disc_cnt++;
    if (ch == HICAR_RFCOMM_FE36) r->fe36_disc_cnt++;
}

static void test_passive_bredr_ssp_l2cap_sdp_and_rfcomm_big_json(void) {
    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    rf_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    hicar_bt_dual_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_rfcomm_connected    = on_rf_conn;
    cbs.on_rfcomm_data         = on_rf_data;
    cbs.on_rfcomm_disconnected = on_rf_disc;
    cbs.user                   = &rec;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, &cbs);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init failed");

    const uint8_t phone_bd[6] = { 0x66, 0x55, 0x44, 0x33, 0x22, 0xAA }; /* MSB AA:22:33:44:55:66 */
    const uint16_t br_hdl = 0x000Bu;

    /* 1. SSP Just-Works Pairing-Free Handshake */
    uint8_t ev_cr[12] = { HICAR_HCI_EVT_CONN_REQUEST, 10u };
    memcpy(ev_cr + 2u, phone_bd, 6u); ev_cr[11] = 0x01u; /* ACL */
    mock_push_evt(&mc, ev_cr, sizeof(ev_cr));
    drain_engine(ctx);
    TEST_CHECK(mc.accept_conn_count == 1u && mc.last_accept_role == 0x01u,
               "must Accept_Connection_Request(role=0x01)");

    uint8_t ev_lk[8] = { HICAR_HCI_EVT_LINK_KEY_REQ, 6u };
    memcpy(ev_lk + 2u, phone_bd, 6u);
    mock_push_evt(&mc, ev_lk, sizeof(ev_lk));
    drain_engine(ctx);
    TEST_CHECK(mc.link_key_neg_count == 1u, "must send Link_Key_Request_Negative_Reply");

    uint8_t ev_io[8] = { HICAR_HCI_EVT_IO_CAP_REQ, 6u };
    memcpy(ev_io + 2u, phone_bd, 6u);
    mock_push_evt(&mc, ev_io, sizeof(ev_io));
    drain_engine(ctx);
    TEST_CHECK(mc.io_cap_reply_count == 1u &&
               mc.last_io_cap[0] == 0x03u && mc.last_io_cap[1] == 0x00u && mc.last_io_cap[2] == 0x00u,
               "IO Cap must be NoInputNoOutput(0x03), OOB=0, AuthReq=0x00");

    uint8_t ev_uc[12] = { HICAR_HCI_EVT_USER_CFM_REQ, 10u };
    memcpy(ev_uc + 2u, phone_bd, 6u);
    mock_push_evt(&mc, ev_uc, sizeof(ev_uc));
    drain_engine(ctx);
    TEST_CHECK(mc.user_cfm_reply_count == 1u, "must send User_Confirmation_Request_Reply");

    uint8_t ev_cc[13] = { HICAR_HCI_EVT_CONN_COMPLETE, 11u, 0x00u };
    hicar_wr_le16(ev_cc + 3u, br_hdl);
    memcpy(ev_cc + 5u, phone_bd, 6u);
    ev_cc[11] = 0x01u;
    mock_push_evt(&mc, ev_cc, sizeof(ev_cc));
    drain_engine(ctx);

    /* 2. L2CAP InfoReq (ExtFeat=0, FixedChannels=0x0002) */
    uint8_t info_ext[6] = { 0x0Au, 0x01u, 0x02u, 0x00u, 0x02u, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, HICAR_L2CAP_CID_SIGNALING, info_ext, 6u, 64u);
    uint8_t info_fc[6]  = { 0x0Au, 0x02u, 0x02u, 0x00u, 0x03u, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, HICAR_L2CAP_CID_SIGNALING, info_fc, 6u, 64u);
    drain_engine(ctx);

    mock_l2_pdu_t tx;
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == 0x0001u && tx.data[0] == 0x0Bu &&
               hicar_rd_le32(tx.data + 8u) == 0u, "ExtFeat InfoResp must be 0");
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == 0x0001u && tx.data[0] == 0x0Bu &&
               tx.data[8] == 0x02u, "FixedChannels InfoResp must be 0x0002");

    /* 3. L2CAP SDP Channel Setup + SDP 0x06 (128-bit FE35 with Continuation State) */
    const uint16_t phone_sdp_cid = 0x0051u;
    uint8_t sdp_creq[8] = { 0x02u, 0x03u, 0x04u, 0x00u, 0x01u, 0x00u, 0x51u, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, sdp_creq, 8u, 64u);
    drain_engine(ctx);

    uint16_t car_sdp_cid = 0u;
    uint8_t  car_cfg_id  = 0u;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == 0x0001u && tx.data[0] == 0x03u) car_sdp_cid = hicar_rd_le16(tx.data + 4u);
        if (tx.cid == 0x0001u && tx.data[0] == 0x04u) car_cfg_id  = tx.data[1];
    }
    TEST_CHECK(car_sdp_cid >= 0x0040u && car_cfg_id != 0u, "SDP ConnRsp/ConfReq missing");

    /* Phone replies ConfigRsp + sends ConfigReq */
    uint8_t cfg_rsp[10] = { 0x05u, car_cfg_id, 0x06u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(cfg_rsp + 4u, car_sdp_cid);
    uint8_t cfg_req[12] = { 0x04u, 0x04u, 0x08u, 0x00u, 0, 0, 0, 0, 0x01u, 0x02u, 0xFDu, 0x03u };
    hicar_wr_le16(cfg_req + 4u, car_sdp_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* SDP 0x06 for 128-bit 0000FE35-0000-1000-8000-00805F9B34FB with tiny max_bytes=24 -> Continuation! */
    uint8_t sdp_reasm[512];
    size_t  sdp_reasm_len = 0u;
    uint8_t cont[16];
    uint8_t cont_len = 0u;
    int sdp_rounds = 0;
    do {
        uint8_t req[64];
        size_t pos = 5u;
        req[pos++] = 0x35u; req[pos++] = 17u; req[pos++] = 0x1Cu;
        const uint8_t u_fe35[16] = { 0x00,0x00,0xFE,0x35,0x00,0x00,0x10,0x00,0x80,0x00,0x00,0x80,0x5F,0x9B,0x34,0xFB };
        memcpy(req + pos, u_fe35, 16u); pos += 16u;
        hicar_wr_be16(req + pos, 24u); pos += 2u; /* tiny chunk forces Continuation State */
        req[pos++] = 0x35u; req[pos++] = 5u; req[pos++] = 0x0Au;
        hicar_wr_be32(req + pos, 0x0000FFFFu); pos += 4u;
        req[pos++] = cont_len;
        if (cont_len > 0u) { memcpy(req + pos, cont, cont_len); pos += cont_len; }
        req[0] = 0x06u;
        hicar_wr_be16(req + 1u, (uint16_t)(1u + sdp_rounds));
        hicar_wr_be16(req + 3u, (uint16_t)(pos - 5u));
        mock_inject_l2cap_rx(&mc, br_hdl, car_sdp_cid, req, pos, 64u);
        drain_engine(ctx);

        TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_sdp_cid && tx.data[0] == 0x07u,
                   "SDP 0x07 response missing");
        uint16_t ab = hicar_rd_be16(tx.data + 5u);
        memcpy(sdp_reasm + sdp_reasm_len, tx.data + 7u, ab);
        sdp_reasm_len += ab;
        cont_len = tx.data[7u + ab];
        if (cont_len > 0u) memcpy(cont, tx.data + 8u + ab, cont_len);
        sdp_rounds++;
    } while (cont_len > 0u && sdp_rounds < 16);

    TEST_CHECK(sdp_rounds >= 3, "SDP 0x06 must exercise multi-chunk Continuation State");
    /* Verify HiCarNearby name & RFCOMM SCN=5 inside reassembled SDP attributes */
    bool found_name = false, found_scn5 = false;
    for (size_t i = 0; i + 11u <= sdp_reasm_len; i++) {
        if (memcmp(sdp_reasm + i, "HiCarNearby", 11u) == 0) found_name = true;
    }
    for (size_t i = 0; i + 5u <= sdp_reasm_len; i++) {
        if (sdp_reasm[i] == 0x19u && sdp_reasm[i + 1] == 0x00u && sdp_reasm[i + 2] == 0x03u &&
            sdp_reasm[i + 3] == 0x08u && sdp_reasm[i + 4] == 5u) found_scn5 = true;
    }
    TEST_CHECK(found_name && found_scn5, "SDP 0xFE35 must contain HiCarNearby and SCN=5");

    /* Also verify 16-bit 0xFE36 query via 0x02 ServiceSearchRequest + 0x04 ServiceAttributeRequest */
    uint8_t ss_req[13] = { 0x02u, 0x00u, 0x20u, 0x00u, 0x08u, 0x35u, 0x03u, 0x19u, 0xFEu, 0x36u, 0x00u, 0x04u, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, car_sdp_cid, ss_req, 13u, 64u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == 0x03u &&
               hicar_rd_be16(tx.data + 5u) == 1u && hicar_rd_be32(tx.data + 9u) == 0x00010002u,
               "SDP 0x02 16-bit 0xFE36 query must return handle 0x00010002");

    uint8_t sa_req[20] = { 0x04u, 0x00u, 0x21u, 0x00u, 0x0Eu, 0x00u, 0x01u, 0x00u, 0x02u, 0x01u, 0x00u,
                           0x35u, 0x05u, 0x0Au, 0x00u, 0x00u, 0xFFu, 0xFFu, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, car_sdp_cid, sa_req, 19u, 64u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == 0x05u, "SDP 0x04 response missing");
    bool found_auth = false, found_scn6 = false;
    for (size_t i = 0; i + 9u <= tx.len; i++) {
        if (memcmp(tx.data + i, "HiCarAuth", 9u) == 0) found_auth = true;
    }
    for (size_t i = 0; i + 5u <= tx.len; i++) {
        if (tx.data[i] == 0x19u && tx.data[i + 1] == 0x00u && tx.data[i + 2] == 0x03u &&
            tx.data[i + 3] == 0x08u && tx.data[i + 4] == 6u) found_scn6 = true;
    }
    TEST_CHECK(found_auth && found_scn6, "SDP 0x04 0xFE36 must contain HiCarAuth and SCN=6");

    /* 4. Open L2CAP RFCOMM (PSM 0x0003) & Bring Up FE35 (SCN=5) + FE36 (SCN=6) */
    const uint16_t phone_rf_cid = 0x0052u;
    uint8_t rf_creq[8] = { 0x02u, 0x05u, 0x04u, 0x00u, 0x03u, 0x00u, 0x52u, 0x00u };
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, rf_creq, 8u, 64u);
    drain_engine(ctx);
    uint16_t car_rf_cid = 0u;
    car_cfg_id = 0u;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == 0x0001u && tx.data[0] == 0x03u) car_rf_cid = hicar_rd_le16(tx.data + 4u);
        if (tx.cid == 0x0001u && tx.data[0] == 0x04u) car_cfg_id = tx.data[1];
    }
    TEST_CHECK(car_rf_cid >= 0x0040u, "RFCOMM L2CAP ConnRsp missing");
    hicar_wr_le16(cfg_rsp + 4u, car_rf_cid); cfg_rsp[1] = car_cfg_id;
    hicar_wr_le16(cfg_req + 4u, car_rf_cid); cfg_req[1] = 0x06u;
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* RFCOMM Mux DLCI 0 SABM -> UA */
    peer_send_rfcomm_ctrl(&mc, br_hdl, car_rf_cid, 0u, true, true, 0x3Fu);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_rf_cid &&
               tx.data[0] == 0x03u && tx.data[1] == 0x73u && tx.data[3] == 0xD7u,
               "RFCOMM UA(DLCI=0) must be exact 03 73 01 D7");

    /* Open FE35 (SCN=5 -> DLCI=10) & FE36 (SCN=6 -> DLCI=12) with MFS=256 and initial credits=2 */
    const uint8_t dlcis[2] = { 10u, 12u };
    for (int k = 0; k < 2; k++) {
        uint8_t pn[8] = { dlcis[k], 0xF0u, 0x07u, 0x00u, 0x00u, 0x01u, 0x00u, 0x02u }; /* MFS=256, cr=2 */
        peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, true, 0x20u, true, pn, 8u);
        drain_engine(ctx);
        TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[1] == 0xEFu && tx.data[3] == 0x81u &&
                   tx.data[6] == 0xE0u && hicar_rd_le16(tx.data + 9u) == 256u,
                   "RFCOMM PN_Rsp must confirm CL=0xE0 and MFS=256");

        peer_send_rfcomm_ctrl(&mc, br_hdl, car_rf_cid, dlcis[k], true, true, 0x3Fu);
        drain_engine(ctx);
        while (mock_pop_tx_pdu(&mc, &tx)) {} /* UA + local MSC Cmd */

        uint8_t msc[2] = { (uint8_t)((dlcis[k] << 2) | 0x03u), 0x8Du };
        peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, true, 0x38u, true, msc, 2u);
        peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, true, 0x38u, false, msc, 2u);
        drain_engine(ctx);
        while (mock_pop_tx_pdu(&mc, &tx)) {}
    }
    TEST_CHECK(rec.fe35_conn_cnt == 1 && !rec.fe35_init && rec.fe36_conn_cnt == 1 && !rec.fe36_init,
               "Both FE35 and FE36 passive RFCOMM channels must be OPEN");

    /* 5. Car -> Phone 3200B Big SPEKE JSON over FE36 (MFS=256, initial credits=2 -> queues & flushes!) */
    uint8_t big_tx[3200];
    for (size_t i = 0; i < sizeof(big_tx); i++) big_tx[i] = (uint8_t)('A' + (i % 26u));
    TEST_CHECK(hicar_bt_dual_rfcomm_send(ctx, HICAR_RFCOMM_FE36, big_tx, sizeof(big_tx)) == HICAR_OK,
               "rfcomm_send 3200B failed");

    uint8_t peer_got[4096];
    size_t  peer_got_len = 0u;
    int tx_frames = 0;
    for (int round = 0; round < 16 && peer_got_len < sizeof(big_tx); round++) {
        while (mock_pop_tx_pdu(&mc, &tx)) {
            if (tx.cid == phone_rf_cid && (tx.data[0] >> 2) == 12u && (tx.data[1] & ~0x10u) == 0xEFu) {
                size_t p = 2u, plen = 0u;
                if (tx.data[p] & 1u) { plen = tx.data[p++] >> 1; }
                else { plen = (size_t)((tx.data[p] >> 1) | ((size_t)tx.data[p + 1u] << 7)); p += 2u; }
                if (tx.data[1] & 0x10u) p++;
                TEST_CHECK(hicar_rfcomm_check_fcs(tx.data, 2u, tx.data[p + plen]), "TX UIH FCS bad");
                memcpy(peer_got + peer_got_len, tx.data + p, plen);
                peer_got_len += plen;
                tx_frames++;
            }
        }
        if (peer_got_len < sizeof(big_tx)) {
            /* Phone grants 3 more RFCOMM credits via zero-data UIH */
            peer_send_rfcomm_uih(&mc, br_hdl, car_rf_cid, 12u, true, true, 3u, NULL, 0u);
            drain_engine(ctx);
        }
    }
    TEST_CHECK(peer_got_len == sizeof(big_tx) && memcmp(peer_got, big_tx, sizeof(big_tx)) == 0,
               "3200B SPEKE JSON TX reassembly mismatch");
    TEST_CHECK(tx_frames == 13, "3200B / 256B must produce 13 RFCOMM UIH frames");

    /* 6. Phone -> Car 10 frames (3000B) over FE35 -> triggers auto credit replenishment! */
    uint8_t big_rx[3000];
    for (size_t i = 0; i < sizeof(big_rx); i++) big_rx[i] = (uint8_t)('0' + (i % 10u));
    for (size_t off = 0; off < sizeof(big_rx); off += 300u) {
        peer_send_rfcomm_uih(&mc, br_hdl, car_rf_cid, 10u, true, false, 0u, big_rx + off, 300u);
        drain_engine(ctx);
    }
    TEST_CHECK(rec.fe35_rx_len == sizeof(big_rx) && memcmp(rec.fe35_rx, big_rx, sizeof(big_rx)) == 0,
               "3000B RX over FE35 mismatch");
    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.rfcomm_credits_replenished >= 7u, "auto RFCOMM credit replenishment must trigger");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
}

/* ============================================================================
 * Test 5: Active Reverse-Dial (dial_peer -> SDP Client FE35 -> RFCOMM Client)
 *         + dial_auth_channel (direct SCN & SDP Client FE36)
 * ============================================================================ */

static void test_active_reverse_dial_fe35_and_fe36(void) {
    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    rf_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    hicar_bt_dual_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_rfcomm_connected = on_rf_conn;
    cbs.on_rfcomm_data      = on_rf_data;
    cbs.user                = &rec;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, &cbs);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init failed");

    /* 1. Trigger active dial_peer */
    TEST_CHECK(hicar_bt_dual_dial_peer_str(ctx, "AA:BB:CC:DD:EE:FF") == HICAR_OK, "dial_peer failed");
    TEST_CHECK(mc.create_conn_count == 1u, "must emit HCI_Create_Connection");

    /* 2. Inject BR/EDR Connection Complete -> car auto-initiates L2CAP SDP ConnReq */
    const uint16_t br_hdl = 0x000Cu;
    uint8_t ev_cc[13] = { HICAR_HCI_EVT_CONN_COMPLETE, 11u, 0x00u };
    hicar_wr_le16(ev_cc + 3u, br_hdl);
    ev_cc[5]=0xFF; ev_cc[6]=0xEE; ev_cc[7]=0xDD; ev_cc[8]=0xCC; ev_cc[9]=0xBB; ev_cc[10]=0xAA;
    ev_cc[11] = 0x01u;
    mock_push_evt(&mc, ev_cc, sizeof(ev_cc));
    drain_engine(ctx);

    mock_l2_pdu_t tx;
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == 0x0001u && tx.data[0] == 0x02u &&
               hicar_rd_le16(tx.data + 4u) == HICAR_L2CAP_PSM_SDP,
               "dial must send L2CAP ConnReq(PSM=SDP)");
    uint16_t car_sdp_cid = hicar_rd_le16(tx.data + 6u);
    uint8_t  sig_id      = tx.data[1];

    /* Phone accepts SDP L2CAP + exchanges Config */
    const uint16_t phone_sdp_cid = 0x0061u;
    uint8_t crsp[12] = { 0x03u, sig_id, 0x08u, 0x00u, 0x61u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(crsp + 6u, car_sdp_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, crsp, 12u, 64u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == 0x04u, "SDP ConfReq missing");
    uint8_t c_id = tx.data[1];

    uint8_t cfg_rsp[10] = { 0x05u, c_id, 0x06u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(cfg_rsp + 4u, car_sdp_cid);
    uint8_t cfg_req[12] = { 0x04u, 0x11u, 0x08u, 0x00u, 0, 0, 0, 0, 0x01u, 0x02u, 0xFDu, 0x03u };
    hicar_wr_le16(cfg_req + 4u, car_sdp_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    drain_engine(ctx);

    /* Expect ConfRsp + SDP 0x06 Query for 0xFE35 */
    bool got_sdp_q = false;
    uint16_t txn = 0u;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == phone_sdp_cid && tx.data[0] == 0x06u) {
            got_sdp_q = true;
            txn = hicar_rd_be16(tx.data + 1u);
        }
    }
    TEST_CHECK(got_sdp_q, "SDP Client must send 0x06 query for 0xFE35");

    /* Phone sends 2-part SDP 0x07 response (with Continuation State) advertising FE35 on SCN=14:
     * Outer DES(19) -> Rec DES(17) -> AttrID 0x0004(3) + ProtoList DES(12) -> L2CAP(5) + RFCOMM(7) = 21B exact */
    const uint8_t sdp_payload[21] = {
        0x35, 19, 0x35, 17, 0x09, 0x00, 0x04, 0x35, 12,
        0x35, 3, 0x19, 0x01, 0x00,
        0x35, 5, 0x19, 0x00, 0x03, 0x08, 14u /* RFCOMM SCN = 14 */
    };
    uint8_t sdp_p1[32] = { 0x07u, 0, 0, 0, 17u, 0, 12u };
    hicar_wr_be16(sdp_p1 + 1u, txn);
    memcpy(sdp_p1 + 7u, sdp_payload, 12u);
    sdp_p1[19] = 2u; sdp_p1[20] = 0x00u; sdp_p1[21] = 12u;
    mock_inject_l2cap_rx(&mc, br_hdl, car_sdp_cid, sdp_p1, 22u, 64u);
    drain_engine(ctx);

    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_sdp_cid && tx.data[0] == 0x06u,
               "SDP Client must auto-request continuation chunk");
    txn = hicar_rd_be16(tx.data + 1u);

    uint8_t sdp_p2[32] = { 0x07u, 0, 0, 0, 12u, 0, 9u };
    hicar_wr_be16(sdp_p2 + 1u, txn);
    memcpy(sdp_p2 + 7u, sdp_payload + 12u, 9u);
    sdp_p2[16] = 0u; /* cont_len = 0 */
    mock_inject_l2cap_rx(&mc, br_hdl, car_sdp_cid, sdp_p2, 17u, 64u);
    drain_engine(ctx);

    /* Expect SDP DisconnReq + L2CAP ConnReq(PSM=RFCOMM) */
    uint16_t car_rf_cid = 0u;
    uint8_t  rf_sig_id  = 0u;
    bool got_sdp_disc = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == 0x0001u && tx.data[0] == 0x06u) got_sdp_disc = true;
        if (tx.cid == 0x0001u && tx.data[0] == 0x02u && hicar_rd_le16(tx.data + 4u) == 0x0003u) {
            rf_sig_id  = tx.data[1];
            car_rf_cid = hicar_rd_le16(tx.data + 6u);
        }
    }
    TEST_CHECK(got_sdp_disc && car_rf_cid >= 0x0040u, "must close SDP and initiate RFCOMM L2CAP");

    /* Phone accepts RFCOMM L2CAP */
    const uint16_t phone_rf_cid = 0x0062u;
    uint8_t rf_crsp[12] = { 0x03u, rf_sig_id, 0x08u, 0x00u, 0x62u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(rf_crsp + 6u, car_rf_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, rf_crsp, 12u, 64u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == 0x04u, "RFCOMM ConfReq missing");
    cfg_rsp[1] = tx.data[1]; hicar_wr_le16(cfg_rsp + 4u, car_rf_cid);
    cfg_req[1] = 0x12u;      hicar_wr_le16(cfg_req + 4u, car_rf_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    drain_engine(ctx);

    /* Expect SABM(DLCI=0) from car -> phone replies UA(DLCI=0) */
    bool got_sabm0 = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == phone_rf_cid && tx.data[0] == 0x03u && tx.data[1] == 0x3Fu && tx.data[3] == 0x1Cu) {
            got_sabm0 = true;
        }
    }
    TEST_CHECK(got_sabm0, "RFCOMM client must send exact SABM(DLCI=0) 03 3F 01 1C");
    peer_send_rfcomm_ctrl(&mc, br_hdl, car_rf_cid, 0u, false, false, 0x73u);
    drain_engine(ctx);

    /* Expect PN(DLCI=28 [SCN=14, D=0], CL=0xF0) -> phone replies PN_Rsp(CL=0xE0) */
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_rf_cid &&
               tx.data[3] == 0x83u && tx.data[5] == 28u && tx.data[6] == 0xF0u,
               "RFCOMM client must send PN(DLCI=28, CL=0xF0)");
    uint8_t pn_rsp[8] = { 28u, 0xE0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
    peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, false, 0x20u, false, pn_rsp, 8u);
    drain_engine(ctx);

    /* Expect SABM(DLCI=28) -> phone replies UA(DLCI=28) */
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_rf_cid &&
               (tx.data[0] >> 2) == 28u && tx.data[1] == 0x3Fu, "must send SABM(DLCI=28)");
    peer_send_rfcomm_ctrl(&mc, br_hdl, car_rf_cid, 28u, false, false, 0x73u);
    drain_engine(ctx);

    /* Expect MSC_Cmd(DLCI=28) -> phone replies MSC_Rsp + MSC_Cmd */
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_rf_cid && tx.data[3] == 0xE3u,
               "must send MSC_Cmd(DLCI=28)");
    uint8_t msc28[2] = { (uint8_t)((28u << 2) | 0x03u), 0x8Du };
    peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, false, 0x38u, false, msc28, 2u);
    peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, false, 0x38u, true, msc28, 2u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    TEST_CHECK(rec.fe35_conn_cnt == 1 && rec.fe35_init == true,
               "Active dial MUST trigger on_rfcomm_connected(HICAR_RFCOMM_FE35, initiator=true)");

    /* 3. Now open Auth channel FE36 directly via dial_auth_channel(remote_scn=19) on same Mux! */
    TEST_CHECK(hicar_bt_dual_dial_auth_channel(ctx, 19u) == HICAR_OK, "dial_auth_channel(19) failed");
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == phone_rf_cid &&
               tx.data[3] == 0x83u && tx.data[5] == 38u && tx.data[6] == 0xF0u,
               "dial_auth_channel(19) must send PN(DLCI=38, CL=0xF0)");
    uint8_t pn38[8] = { 38u, 0xE0u, 0x07u, 0x00u, 0xDEu, 0x03u, 0x00u, 0x07u };
    peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, false, 0x20u, false, pn38, 8u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && (tx.data[0] >> 2) == 38u && tx.data[1] == 0x3Fu,
               "must send SABM(DLCI=38)");
    peer_send_rfcomm_ctrl(&mc, br_hdl, car_rf_cid, 38u, false, false, 0x73u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}
    uint8_t msc38[2] = { (uint8_t)((38u << 2) | 0x03u), 0x8Du };
    peer_send_rfcomm_mcc(&mc, br_hdl, car_rf_cid, false, 0x38u, false, msc38, 2u);
    drain_engine(ctx);
    TEST_CHECK(rec.fe36_conn_cnt == 1 && rec.fe36_init == true,
               "dial_auth_channel MUST trigger on_rfcomm_connected(HICAR_RFCOMM_FE36, initiator=true)");

    /* 4. Close FE36 and also verify dial_auth_channel(0) auto-queries phone SDP for 0xFE36 */
    TEST_CHECK(hicar_bt_dual_rfcomm_close(ctx, HICAR_RFCOMM_FE36) == HICAR_OK, "rfcomm_close FE36 failed");
    while (mock_pop_tx_pdu(&mc, &tx)) {}
    TEST_CHECK(hicar_bt_dual_dial_auth_channel(ctx, 0u) == HICAR_OK, "dial_auth_channel(0) failed");
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.cid == 0x0001u && tx.data[0] == 0x02u &&
               hicar_rd_le16(tx.data + 4u) == HICAR_L2CAP_PSM_SDP,
               "dial_auth_channel(0) must initiate SDP Client query for 0xFE36");
    uint16_t car_sdp2_cid = hicar_rd_le16(tx.data + 6u);
    uint8_t  sdp2_sig_id  = tx.data[1];
    uint8_t  crsp2[12] = { 0x03u, sdp2_sig_id, 0x08u, 0x00u, 0x63u, 0x00u, 0, 0, 0, 0, 0, 0 };
    hicar_wr_le16(crsp2 + 6u, car_sdp2_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, crsp2, 12u, 64u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == 0x04u, "SDP2 ConfReq missing");
    cfg_rsp[1] = tx.data[1]; hicar_wr_le16(cfg_rsp + 4u, car_sdp2_cid);
    cfg_req[1] = 0x13u;      hicar_wr_le16(cfg_req + 4u, car_sdp2_cid);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_rsp, 10u, 64u);
    mock_inject_l2cap_rx(&mc, br_hdl, 0x0001u, cfg_req, 12u, 64u);
    drain_engine(ctx);

    bool got_fe36_sdp = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == 0x0063u && tx.data[0] == 0x06u) {
            /* Verify UUID 0xFE36 appears inside query */
            for (size_t i = 0; i + 2u <= tx.len; i++) {
                if (tx.data[i] == 0xFEu && tx.data[i + 1u] == 0x36u) got_fe36_sdp = true;
            }
            txn = hicar_rd_be16(tx.data + 1u);
        }
    }
    TEST_CHECK(got_fe36_sdp, "dial_auth_channel(0) SDP query must target UUID 0xFE36");

    /* Phone answers FE36 -> SCN=21 */
    uint8_t sdp_fe36_rsp[32] = { 0x07u, 0, 0, 0, 24u, 0, 21u };
    hicar_wr_be16(sdp_fe36_rsp + 1u, txn);
    memcpy(sdp_fe36_rsp + 7u, sdp_payload, 21u);
    sdp_fe36_rsp[7u + 20u] = 21u; /* SCN = 21 */
    sdp_fe36_rsp[28u] = 0u;
    mock_inject_l2cap_rx(&mc, br_hdl, car_sdp2_cid, sdp_fe36_rsp, 29u, 64u);
    drain_engine(ctx);

    bool got_pn42 = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == phone_rf_cid && tx.data[3] == 0x83u && tx.data[5] == 42u) got_pn42 = true;
    }
    TEST_CHECK(got_pn42, "SDP FE36->SCN=21 must open RFCOMM DLCI=42 on existing Mux");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
}

/* ============================================================================
 * Test 6: Joint BLE GATT Table (HiCar FE35 + 046A/046C "busy" + UnionShare)
 * ============================================================================ */

static void test_hicar_gatt_fe35_and_046a_busy(void) {
    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init failed");

    const uint16_t le_hdl = 0x0041u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    ev_le[8]=0x11; ev_le[9]=0x22; ev_le[10]=0x33; ev_le[11]=0x44; ev_le[12]=0x55; ev_le[13]=0x66;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    /* 1. Exchange MTU -> 512 */
    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == HICAR_ATT_OP_EXCHANGE_MTU_RSP,
               "Exchange MTU Rsp missing");

    /* 2. Discover Primary Services (0x2800): 16-bit group (GAP, GATT, FE35, 046A) + 128-bit UnionShare */
    uint8_t grp1[7] = { HICAR_ATT_OP_READ_BY_GRP_REQ, 0x01u, 0x00u, 0xFFu, 0xFFu, 0x00u, 0x28u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, grp1, 7u, 27u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == HICAR_ATT_OP_READ_BY_GRP_RSP &&
               tx.data[1] == 6u && tx.len == 2u + 4u * 6u,
               "must expose all 4 16-bit Primary Services (GAP, GATT, FE35, 046A)");
    TEST_CHECK(hicar_rd_le16(tx.data + 2u + 2u * 6u + 4u) == 0xFE35u &&
               hicar_rd_le16(tx.data + 2u + 3u * 6u + 4u) == 0x046Au,
               "FE35 and 046A service UUIDs mismatch");

    uint8_t grp2[7] = { HICAR_ATT_OP_READ_BY_GRP_REQ, 0x18u, 0x00u, 0xFFu, 0xFFu, 0x00u, 0x28u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, grp2, 7u, 27u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == HICAR_ATT_OP_READ_BY_GRP_RSP &&
               tx.data[1] == 20u, "must expose 128-bit ICCOA UnionShare service");

    /* 3. Read HiCar Legacy 046C -> MUST return "busy" */
    uint8_t rd_046c[3] = { HICAR_ATT_OP_READ_REQ, (uint8_t)HICAR_GATT_HDL_046C_VAL, 0x00u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, rd_046c, 3u, 27u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == HICAR_ATT_OP_READ_RSP &&
               tx.len == 5u && memcmp(tx.data + 1u, "busy", 4u) == 0,
               "HiCar GATT 0x046C MUST return \"busy\"");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
}

/* ============================================================================
 * Test 7 & 8: Shared ICCOA UDP :50441 Hub, 1.2s Rotation, UnionShare Forward,
 *             Zero Plaintext PSK in Logs & Hard Shutdown Protection
 * ============================================================================ */

static void test_iccoa_hub_rotation_unionshare_privacy_and_shutdown(void) {
    const char *hub_file = "build/host/test_bt_hub.port";
    const char *log_file = "build/host/test_bt_dual_privacy.log";
    const char *secret_psk = "SuperSecret_TestPSK_998877!";
    (void)remove(hub_file);
    (void)remove(log_file);

    /* Capture ALL engine logs into log_file to verify ZERO plaintext PSK leakage */
    TEST_CHECK(hicar_log_init(log_file, HICAR_LOG_DEBUG, false) == HICAR_OK, "log init failed");

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub   = true;
    cfg.hub_udp_port       = 0u; /* OS ephemeral loopback port to avoid host conflicts */
    cfg.adv_rotation_ms    = 40u; /* Accelerated for deterministic unit test (default verified=1200ms) */
    cfg.hub_hb_interval_ms = 100u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init with hub failed");

    /* 1. Verify /tmp/touareg_bt_hub.port flat heartbeat format */
    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.hub_udp_bound_port > 0u, "hub UDP must bind loopback port");

    FILE *fp = fopen(hub_file, "rb");
    TEST_CHECK(fp != NULL, "hub port file must be created on init");
    char fbuf[256];
    size_t fn = fread(fbuf, 1, sizeof(fbuf) - 1u, fp);
    fclose(fp);
    fbuf[fn] = '\0';
    char exp_port[32];
    snprintf(exp_port, sizeof(exp_port), "port=%u\n", (unsigned)st.hub_udp_bound_port);
    TEST_CHECK(strstr(fbuf, exp_port) != NULL &&
               strstr(fbuf, "pid=") != NULL &&
               strstr(fbuf, "ts=") != NULL &&
               strstr(fbuf, "bt_mac=11:22:33:44:55:66\n") != NULL,
               "hub port file format mismatch");

    /* 2. Simulate touareg-iccoa v2.0.3 UDP client sending iccoa_sync with custom "pin":"654321" */
    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "client UDP socket failed");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    caddr.sin_port        = 0;
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "client bind failed");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "getsockname failed");
    uint16_t cli_port = ntohs(caddr.sin_port);

#ifdef _WIN32
    DWORD tv = 1000u;
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 1, 0 };
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(st.hub_udp_bound_port);

    char sync_msg[512];
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"%s\",\"bssid\":\"00:00:00:00:00:00\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"aabbccddeeff\",\"car_name\":\"VW_Touareg\",\"pin\":\"654321\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));

    hicar_sleep_ms(10u);
    drain_engine(ctx);

    char udp_rx[2048];
    int rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "must receive ack from BT Hub");
    udp_rx[rn] = '\0';
    TEST_CHECK(strstr(udp_rx, "\"evt\":\"ack\"") != NULL &&
               strstr(udp_rx, "\"ok\":1") != NULL &&
               strstr(udp_rx, "\"bt_mac\":\"11:22:33:44:55:66\"") != NULL &&
               strstr(udp_rx, "\"ready\":1") != NULL,
               "Hub ack JSON mismatch");

    /* 3. Drive rotation ticks -> verify 0xFDEE <-> 0xFCFB alternation! */
    for (int i = 0; i < 4; i++) {
        hicar_sleep_ms(55u);
        (void)hicar_bt_dual_poll_once(ctx, 0u);
    }
    bool saw_fdee = false, saw_fcfb = false;
    for (uint32_t i = 0; i < mc.adv_hist_cnt; i++) {
        if (mc.adv_hist_len[i] == 18u && mc.adv_hist[i][5] == 0xEEu && mc.adv_hist[i][6] == 0xFDu) {
            saw_fdee = true;
        }
        if (mc.adv_hist_len[i] == 27u && mc.adv_hist[i][5] == 0xFBu && mc.adv_hist[i][6] == 0xFCu &&
            mc.adv_hist[i][14] == 0xAAu && mc.adv_hist[i][19] == 0xFFu) {
            saw_fcfb = true;
        }
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(saw_fdee && saw_fcfb && st.adv_rotations >= 2u,
               "BLE advertising MUST rotate between HiCar 0xFDEE and ICCOA 0xFCFB");

    /* 4. Simulate Samsung S26U BLE connect (NO CCCD write!) -> Strict ICCOA 6-digit PIN gate */
    const uint16_t le_hdl = 0x0042u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    ev_le[8]=0x10; ev_le[9]=0x20; ev_le[10]=0x30; ev_le[11]=0x40; ev_le[12]=0x50; ev_le[13]=0x60;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* 4a. Unauthenticated Read on ...9102 MUST NOT disclose PSK */
    uint8_t rd_9102[3] = { HICAR_ATT_OP_READ_REQ, (uint8_t)HICAR_GATT_HDL_UNION_TX_VAL, 0x00u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, rd_9102, 3u, 27u);
    drain_engine(ctx);
    TEST_CHECK(mock_pop_tx_pdu(&mc, &tx) && tx.data[0] == HICAR_ATT_OP_READ_RSP && tx.len == 1u,
               "Unauthenticated Read ...9102 MUST return empty payload (0 PSK leak)");

    /* 4b. Wrong 6-digit PIN "123456" (when synced pin="654321") -> MUST reject ...9102 Notify & 0 UDP forward! */
    const char *bad_cli_json = "{\"id\":\"stranger\",\"model\":\"SM-S9480\",\"name\":\"Stranger\","
                               "\"pinCodeOrAuthentication\":\"123456\",\"band\":1,\"mac\":\"60:50:40:30:20:10\",\"type\":1002}";
    uint8_t wr[384];
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, bad_cli_json, strlen(bad_cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(bad_cli_json), 27u);
    drain_engine(ctx);

    bool got_wrsp = false, got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_WRITE_RSP) got_wrsp = true;
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
        }
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(got_wrsp && !got_ntf, "Wrong PIN \"123456\" MUST NOT emit ...9102 Notify (0 PSK disclosure)");
    TEST_CHECK(st.iccoa_pin_rejects == 1u && st.iccoa_client_forwards_tx == 0u,
               "Wrong PIN MUST increment iccoa_pin_rejects and keep client_forwards_tx == 0");
    TEST_CHECK(!test_sock_has_data(cli, 40u), "Wrong PIN MUST NOT forward client_info over UDP");

    /* 4c. Matching 6-digit PIN "654321" -> MUST immediately emit ...9102 Notify + UDP client_info forward! */
    const char *cli_json = "{\"id\":\"s26u\",\"model\":\"SM-S9480\",\"name\":\"Galaxy\","
                           "\"pinCodeOrAuthentication\":\"654321\",\"band\":1,\"mac\":\"60:50:40:30:20:10\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);
    drain_engine(ctx);

    got_wrsp = false;
    got_ntf  = false;
    char ntf_json[512] = { 0 };
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_WRITE_RSP) got_wrsp = true;
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
            size_t n = HICAR_MIN(tx.len - 3u, sizeof(ntf_json) - 1u);
            memcpy(ntf_json, tx.data + 3u, n);
            ntf_json[n] = '\0';
        }
    }
    TEST_CHECK(got_wrsp && got_ntf, "Matching PIN \"654321\" MUST immediately emit ...9102 Notify");
    TEST_CHECK(strstr(ntf_json, "\"port\":\"57209\"") != NULL &&
               strstr(ntf_json, "\"mac\":\"02:00:00:00:00:00\"") != NULL &&
               strstr(ntf_json, secret_psk) != NULL,
               "UnionShare ...9102 Server Info JSON content mismatch");

    /* Verify ICCOA UDP received client_info forwarding */
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "ICCOA client must receive forwarded client_info over UDP");
    udp_rx[rn] = '\0';
    TEST_CHECK(strstr(udp_rx, "\"evt\":\"client_info\"") != NULL &&
               strstr(udp_rx, "\"pin\":\"654321\"") != NULL &&
               strstr(udp_rx, "\"peer_bt_mac\":\"60:50:40:30:20:10\"") != NULL &&
               strstr(udp_rx, "\"client_json\":") != NULL,
               "forwarded client_info UDP JSON mismatch");

    /* 4d. Fresh BLE reconnect with paired-device fast-reconnect auth JSON ({...}) -> MUST pass directly! */
    uint8_t ev_disc[6] = { HICAR_HCI_EVT_DISCONN_COMPLETE, 4u, 0x00u, 0x42u, 0x00u, 0x13u };
    mock_push_evt(&mc, ev_disc, sizeof(ev_disc));
    drain_engine(ctx);
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    const char *paired_cli_json = "{\"id\":\"s26u\",\"model\":\"SM-S9480\",\"name\":\"Galaxy\","
                                  "\"pinCodeOrAuthentication\":\"{\\\"authCode\\\":\\\"FAST_TOKEN\\\",\\\"deviceId\\\":\\\"s26u\\\"}\","
                                  "\"band\":1,\"mac\":\"60:50:40:30:20:10\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, paired_cli_json, strlen(paired_cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(paired_cli_json), 27u);
    drain_engine(ctx);

    got_wrsp = false;
    got_ntf  = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_WRITE_RSP) got_wrsp = true;
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
        }
    }
    TEST_CHECK(got_wrsp && got_ntf, "Paired-device {...} auth JSON MUST pass and emit ...9102 Notify");
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "Paired-device {...} auth JSON MUST forward client_info over UDP");
    udp_rx[rn] = '\0';
    TEST_CHECK(strstr(udp_rx, "\"evt\":\"client_info\"") != NULL &&
               strstr(udp_rx, "FAST_TOKEN") != NULL,
               "Paired-device forwarded client_info UDP JSON mismatch");

    /* 4e. Invalid/missing pin in iccoa_sync falls back to default "123456" */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"%s\",\"bssid\":\"00:00:00:00:00:00\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"aabbccddeeff\",\"car_name\":\"VW_Touareg\",\"pin\":\"bad!\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0 && strstr(udp_rx, "\"evt\":\"ack\"") != NULL, "fallback sync ack missing");

    /* Now "654321" MUST fail while default "123456" MUST pass */
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);
    drain_engine(ctx);
    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_ntf = true;
    }
    TEST_CHECK(!got_ntf && !test_sock_has_data(cli, 30u),
               "After invalid pin fallback to default 123456, old pin 654321 MUST be rejected");

    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, bad_cli_json, strlen(bad_cli_json)); /* carries "123456" */
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(bad_cli_json), 27u);
    drain_engine(ctx);
    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) got_ntf = true;
    }
    TEST_CHECK(got_ntf, "After fallback to default 123456, PIN 123456 MUST pass");
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0 && strstr(udp_rx, "\"pin\":\"123456\"") != NULL,
               "Fallback default PIN 123456 must forward client_info");

    /* 5. Disconnect BLE + send iccoa_unregister -> 100% HiCar 0xFDEE */
    mock_push_evt(&mc, ev_disc, sizeof(ev_disc));
    drain_engine(ctx);

    const char *unreg = "{\"cmd\":\"iccoa_unregister\"}";
    (void)sendto(cli, unreg, (int)strlen(unreg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0 && strstr(udp_rx, "\"evt\":\"ack\"") != NULL, "unregister ack missing");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!st.iccoa_registered && st.active_adv_slot == HICAR_ADV_SLOT_HICAR,
               "after unregister must stay 100% on HiCar 0xFDEE");
    test_sock_close(cli);

    /* 6. Test pause HiCar ADV + scan_enable toggle + hard shutdown */
    TEST_CHECK(hicar_bt_dual_set_hicar_adv_paused(ctx, true) == HICAR_OK && !mc.adv_enabled,
               "set_hicar_adv_paused(true) must disable ADV");
    TEST_CHECK(hicar_bt_dual_set_scan_enable(ctx, 0x03u) == HICAR_OK && mc.scan_enable == 0x03u,
               "set_scan_enable(0x03) failed");

    /* Connect both BR/EDR & BLE before shutdown to prove both get disconnected */
    uint8_t ev_br[13] = { HICAR_HCI_EVT_CONN_COMPLETE, 11u, 0x00u, 0x0Eu, 0x00u,
                          1,2,3,4,5,6, 0x01u, 0x00u };
    mock_push_evt(&mc, ev_br, sizeof(ev_br));
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    uint32_t resets_before = mc.reset_count;
    TEST_CHECK(hicar_bt_dual_shutdown(ctx) == HICAR_OK, "shutdown failed");
    TEST_CHECK(mc.disconnect_count == 2u, "shutdown must disconnect both BR/EDR and BLE handles");
    TEST_CHECK(!mc.adv_enabled && mc.scan_enable == 0x00u && mc.reset_count == resets_before + 1u,
               "shutdown must send Adv=0 + Scan=0x00 + HCI_Reset(0x0C03)");
    TEST_CHECK(fopen(hub_file, "rb") == NULL, "shutdown MUST delete /tmp/touareg_bt_hub.port");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* 7. Privacy Audit: scan entire log file -> MUST NOT contain plaintext PSK! */
    hicar_log_close();
    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "log file missing");
    fseek(lfp, 0, SEEK_END);
    long lsz = ftell(lfp);
    rewind(lfp);
    char *lbuf = (char *)calloc(1, (size_t)lsz + 1u);
    TEST_CHECK(lbuf != NULL, "oom");
    if (lsz > 0) (void)fread(lbuf, 1, (size_t)lsz, lfp);
    fclose(lfp);
    TEST_CHECK(strstr(lbuf, secret_psk) == NULL, "PRIVACY VIOLATION: plaintext PSK leaked to log!");
    TEST_CHECK(strstr(lbuf, "ICCOA BLE PIN mismatch") != NULL, "Expected PIN mismatch WARN in log");
    free(lbuf);
    (void)remove(log_file);
}

/* ============================================================================
 * Test 8: Contended Startup USB Takeover (iccoacd first -> Hub ready:0 no bt_mac
 *         -> peer release -> takeover skip EPATCH + proactive ready:1 real MAC)
 *         + Pre-Init set_scan_enable(0x00) Persistence + No Fake Hub When Absent
 * ============================================================================ */

static void test_contended_usb_startup_takeover_and_scan_persist(void) {
    const char *hub_file = "build/host/test_bt_hub_contended.port";
    (void)remove(hub_file);

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.ready     = false;
    mc.contended = false; /* Phase 1: NO physical dongle -> MUST NOT write fake Hub file */

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub   = true;
    cfg.hub_udp_port       = 0u;
    cfg.hub_hb_interval_ms = 120u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(ctx != NULL, "create failed");

    /* Simulate deep_sleep calling set_scan_enable(0x00) BEFORE controller init completes */
    TEST_CHECK(hicar_bt_dual_set_scan_enable(ctx, HICAR_BT_SCAN_DISABLED) == HICAR_OK,
               "pre-init set_scan_enable(0x00) failed");

    /* Phase 1: Absent dongle -> poll_once must NOT publish fake Hub file */
    TEST_CHECK(hicar_bt_dual_poll_once(ctx, 0u) == 0, "absent dongle poll should be idle");
    TEST_CHECK(fopen(hub_file, "rb") == NULL, "MUST NOT write fake Hub file when no dongle present");

    /* Phase 2: Dongle plugged in & held by touareg_iccoacd -> contended=true, ready=false */
    mock_lock(&mc.mu);
    mc.contended = true;
    mock_unlock(&mc.mu);

    TEST_CHECK(hicar_bt_dual_start(ctx) == HICAR_OK, "start worker failed");

    /* Wait up to 1s for worker to publish contended Hub file (WITHOUT bt_mac= line!) */
    char fbuf[256] = { 0 };
    uint16_t hub_port = 0u;
    for (int i = 0; i < 40; i++) {
        FILE *fp = fopen(hub_file, "rb");
        if (fp) {
            size_t fn = fread(fbuf, 1, sizeof(fbuf) - 1u, fp);
            fclose(fp);
            fbuf[fn] = '\0';
            unsigned p = 0u;
            if (sscanf(fbuf, "port=%u", &p) == 1 && p > 0u) {
                hub_port = (uint16_t)p;
                break;
            }
        }
        hicar_sleep_ms(25u);
    }
    TEST_CHECK(hub_port > 0u, "worker must publish Hub port file when contended");
    TEST_CHECK(strstr(fbuf, "pid=") != NULL && strstr(fbuf, "ts=") != NULL,
               "contended Hub file missing pid/ts");
    TEST_CHECK(strstr(fbuf, "bt_mac=") == NULL,
               "contended Hub file MUST omit bt_mac= before real BD_ADDR is read!");

    /* Phase 3: Simulated touareg_iccoacd sends iccoa_sync -> receives ready:0 + empty bt_mac */
    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "client socket failed");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    caddr.sin_port        = 0;
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "client bind failed");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "getsockname failed");
    uint16_t cli_port = ntohs(caddr.sin_port);
#ifdef _WIN32
    DWORD tv = 1500u;
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 1, 500000 };
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(hub_port);

    char sync_msg[384];
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"ContendPsk123\",\"bssid\":\"\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"\",\"car_name\":\"VW_Touareg\"}",
             (unsigned)cli_port);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));

    char rx[512];
    int rn = (int)recvfrom(cli, rx, (int)(sizeof(rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "must receive contended ready:0 ack");
    rx[rn] = '\0';
    TEST_CHECK(strstr(rx, "\"evt\":\"ack\"") != NULL &&
               strstr(rx, "\"ok\":1") != NULL &&
               strstr(rx, "\"bt_mac\":\"\"") != NULL &&
               strstr(rx, "\"ready\":0") != NULL,
               "contended ack MUST be ok:1, bt_mac:\"\", ready:0");

    /* Phase 4: touareg_iccoacd releases USB -> hicar_bt_usb reclaims dongle (0x64CD warm skip) */
    mock_lock(&mc.mu);
    mc.contended = false;
    mc.ready     = true;
    mock_unlock(&mc.mu);

    /* Without iccoacd re-sending anything, Hub MUST proactively push ready:1 + real bt_mac! */
    rn = (int)recvfrom(cli, rx, (int)(sizeof(rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "Hub MUST proactively push ready:1 ack upon takeover");
    rx[rn] = '\0';
    TEST_CHECK(strstr(rx, "\"evt\":\"ack\"") != NULL &&
               strstr(rx, "\"ok\":1") != NULL &&
               strstr(rx, "\"bt_mac\":\"11:22:33:44:55:66\"") != NULL &&
               strstr(rx, "\"ready\":1") != NULL,
               "proactive takeover ack MUST contain real bt_mac and ready:1");

    /* Verify port file updated with real bt_mac, EPATCH skipped (0x64CD), and scan_enable stayed 0x00! */
    FILE *fp2 = fopen(hub_file, "rb");
    TEST_CHECK(fp2 != NULL, "hub file missing after takeover");
    size_t fn2 = fread(fbuf, 1, sizeof(fbuf) - 1u, fp2);
    fclose(fp2);
    fbuf[fn2] = '\0';
    TEST_CHECK(strstr(fbuf, "bt_mac=11:22:33:44:55:66\n") != NULL,
               "hub file MUST contain real bt_mac after takeover");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    mock_lock(&mc.mu);
    uint32_t dl_frags = mc.dl_frag_count;
    uint8_t  hw_scan  = mc.scan_enable;
    mock_unlock(&mc.mu);
    TEST_CHECK(st.initialized && !st.fw_patched_this_boot && dl_frags == 0u,
               "takeover of 0x64CD dongle MUST skip EPATCH download");
    TEST_CHECK(hw_scan == HICAR_BT_SCAN_DISABLED && st.scan_enable == HICAR_BT_SCAN_DISABLED,
               "delayed init MUST preserve persisted set_scan_enable(0x00) for deep_sleep");

    /* Phase 5: Physical unplug (ready=false, contended=false) -> worker removes stale Hub file */
    mock_lock(&mc.mu);
    mc.ready     = false;
    mc.contended = false;
    mock_unlock(&mc.mu);

    bool removed = false;
    for (int i = 0; i < 40; i++) {
        struct stat fst;
        if (stat(hub_file, &fst) != 0) { removed = true; break; }
        hicar_sleep_ms(30u);
    }
    TEST_CHECK(removed, "physical unplug MUST remove stale Hub port file");

    test_sock_close(cli);
    hicar_bt_dual_stop(ctx);
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
    (void)remove(hub_file);
}

/* ============================================================================
 * Test 9: LE_Read_Buffer_Size Fallback (0->br_pkts->4), Optional 0x2024 DLE,
 *         and Strict Non-Interleaved 0x13 Multi-Handle Parsing (1 + 2*N + 2*i)
 * ============================================================================ */

static void test_le_buffer_size_fallback_and_num_comp_non_interleaved(void) {
    const char *log_file = "build/host/test_bt_le_fc_init.log";
    (void)remove(log_file);
    hicar_log_init(log_file, HICAR_LOG_INFO, false);

    /* Case 9a: Dedicated LE buffers (le_mtu=27, le_pkts=4, br_mtu=339, br_pkts=8)
     *          + controller rejects optional 0x2024 DLE -> init MUST still succeed! */
    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu           = 27u;
    mc.le_acl_max_pkts      = 4u;
    mc.br_acl_mtu           = 339u;
    mc.br_acl_max_pkts      = 8u;
    mc.reject_dle_cmd       = true;
    mc.auto_complete_le_acl = false; /* Keep inflight manual to verify 0x13 math */

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init must succeed even if 0x2024 is rejected");
    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(mc.le_evt_mask_count == 1u && mc.last_le_evt_mask[0] == 0x5Fu && mc.last_le_evt_mask[1] == 0x02u,
               "LE_Set_Event_Mask MUST clear bit 5 (0x5F, 0x02)");
    TEST_CHECK(st.le_acl_mtu == 27u && st.le_acl_max_pkts == 4u &&
               st.le_acl_tx_window == HICAR_BLE_LE_ACL_TX_WINDOW &&
               st.br_acl_mtu == 339u && st.br_acl_max_pkts == 8u &&
               st.le_acl_inflight == 0u && mc.dle_cmd_count == 1u,
               "LE/BR buffer size stats mismatch");

    /* Connect LE handle 0x0042, send 2 small ATT responses (fills le_win=2) -> inflight == 2 */
    const uint16_t le_hdl = 0x0042u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    for (int i = 0; i < 2; i++) {
        uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
        mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
        drain_engine(ctx);
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 2u, "expected le_acl_inflight == 2 before 0x13");

    /* Inject 3-handle NON-INTERLEAVED 0x13 event (BT Core Spec Vol 2 Part E 7.7.19):
     *   num_handles = 3
     *   handles[0..2] = { 0x000E (BR), 0x3042 (LE 0x0042 + upper bits), 0x0055 (other) }
     *   counts[0..2]  = { 5,           1,                               7             }
     * An interleaved parser would read counts wrongly or misparse handle[1]! */
    uint8_t ncp3[2 + 1 + 4 * 3];
    ncp3[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
    ncp3[1] = 1u + 4u * 3u;
    ncp3[2] = 3u;
    /* Handles block: params[1 + 2*i] */
    hicar_wr_le16(ncp3 + 3u + 0u, 0x000Eu);
    hicar_wr_le16(ncp3 + 3u + 2u, 0x3042u); /* upper 4 bits must be masked by & 0x0FFF */
    hicar_wr_le16(ncp3 + 3u + 4u, 0x0055u);
    /* Counts block: params[1 + 2*N + 2*i] */
    hicar_wr_le16(ncp3 + 3u + 6u + 0u, 5u);
    hicar_wr_le16(ncp3 + 3u + 6u + 2u, 1u);
    hicar_wr_le16(ncp3 + 3u + 6u + 4u, 7u);
    mock_push_evt(&mc, ncp3, sizeof(ncp3));
    drain_engine(ctx);

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 1u && st.le_acl_pkts_completed == 1u && st.le_num_comp_evts_rx == 1u,
               "3-handle non-interleaved 0x13 MUST decrement inflight from 2 to 1");

    /* Malformed truncated 0x13 (claims num_handles=3 but plen=5) MUST be safely ignored */
    uint8_t bad_ncp[7] = { HICAR_HCI_EVT_NUM_COMP_PKTS, 5u, 3u, 0x42u, 0x00u, 0x01u, 0x00u };
    mock_push_evt(&mc, bad_ncp, sizeof(bad_ncp));
    drain_engine(ctx);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 1u, "truncated 0x13 must not corrupt inflight");

    /* Over-credit 0x13 (cnt=99 > inflight=1) MUST clamp safely to 0 without underflow */
    uint8_t over_ncp[7];
    over_ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
    over_ncp[1] = 5u;
    over_ncp[2] = 1u;
    hicar_wr_le16(over_ncp + 3u, le_hdl);
    hicar_wr_le16(over_ncp + 5u, 99u);
    mock_push_evt(&mc, over_ncp, sizeof(over_ncp));
    drain_engine(ctx);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 0u, "over-credit 0x13 MUST clamp inflight to 0 (no underflow)");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* Verify init INFO log prints le_mtu=27 le_pkts=4 le_win=2 br_mtu=339 br_pkts=8 */
    hicar_log_close();
    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "init log file missing");
    char lbuf[8192] = { 0 };
    size_t lread = fread(lbuf, 1, sizeof(lbuf) - 1u, lfp);
    fclose(lfp);
    lbuf[lread] = '\0';
    TEST_CHECK(strstr(lbuf, "le_mtu=27 le_pkts=4 le_win=2 br_mtu=339 br_pkts=8") != NULL,
               "init INFO log MUST contain le_mtu=27 le_pkts=4 le_win=2 br_mtu=339 br_pkts=8");
    (void)remove(log_file);

    /* Case 9b: Shared buffer controller (LE_Read_Buffer_Size returns 0/0) -> fallback to br_mtu/br_pkts */
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu      = 0u;
    mc.le_acl_max_pkts = 0u;
    mc.br_acl_mtu      = 512u;
    mc.br_acl_max_pkts = 12u;
    ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "shared-buf init failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_mtu == 512u && st.le_acl_max_pkts == 12u && st.le_acl_tx_window == 2u,
               "0/0 LE buffer size MUST fallback to br_mtu=512, br_pkts=12, le_win=2");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* Case 9c: Both LE and BR max_pkts return 0 -> conservative fallback le_acl_max_pkts == 4 */
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu      = 27u;
    mc.le_acl_max_pkts = 0u;
    mc.br_acl_mtu      = 339u;
    mc.br_acl_max_pkts = 0u;
    ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "zero-pkts fallback init failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_max_pkts == 4u && st.le_acl_tx_window == 2u,
               "zero LE & BR max_pkts MUST conservatively fallback to max=4, win=2");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* Case 9d: 0x1005 fails AND 0x2002 returns 0/0 -> conservative le_mtu=27 (NEVER 1021!) */
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.reject_br_buf_cmd = true;
    mc.le_acl_mtu        = 0u;
    mc.le_acl_max_pkts   = 0u;
    ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "0x1005-fail + 0/0 LE init failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_mtu == 27u && st.le_acl_max_pkts == 4u && st.le_acl_tx_window == 2u,
               "0x1005 fail + 0x2002 zero MUST default le_mtu=27 (not 1021!)");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* Case 9e: Small controller reporting le_pkts=1 -> eff_win clamped to 1 */
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu      = 27u;
    mc.le_acl_max_pkts = 1u;
    ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "le_pkts=1 init failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_max_pkts == 1u && st.le_acl_tx_window == 1u,
               "le_pkts=1 MUST yield eff_win=1");
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
}

/* ============================================================================
 * Test 10: RTL8761B le_mtu=27, le_pkts=4 Back-to-Back ATT_WRITE_RSP + 159B
 *          ...9102 Notify (7 LE ACL Pkts) via 0x13 Credit Return & Zero-Drop
 *          Zero-Recursion deferred_evts + ATT_WRITE_CMD (0x52) + paused=1 Safe
 * ============================================================================ */

typedef struct fc_script_state {
    uint16_t le_hdl;
    int      stage;
    uint32_t accept_count_at_stage0;
    uint32_t accept_count_at_stage1;
} fc_script_state_t;

static void fc_7pkt_script_on_evt_empty(mock_ctrl_t *m) {
    fc_script_state_t *sc = (fc_script_state_t *)m->on_evt_user;
    if (!sc) return;

    if (sc->stage == 0 && m->ctrl_le_inflight >= 2u) {
        sc->accept_count_at_stage0 = m->accept_conn_count;
        /* 1. Inject an unrelated async BR/EDR Connection_Request BEFORE 0x13!
         *    Must NOT execute recursively inside bt_send_l2cap_pdu(); must be deferred! */
        uint8_t conn_req[12] = {
            HICAR_HCI_EVT_CONN_REQUEST, 10u,
            0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x04, 0x02, 0x5A, 0x01u /* ACL */
        };
        mock_push_evt(m, conn_req, sizeof(conn_req));

        /* 2. Inject 2-handle non-interleaved 0x13 returning 2 LE packets */
        uint8_t ncp[2 + 1 + 4 * 2];
        ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
        ncp[1] = 1u + 4u * 2u;
        ncp[2] = 2u;
        hicar_wr_le16(ncp + 3u, 0x000Fu);     /* unrelated handle */
        hicar_wr_le16(ncp + 5u, sc->le_hdl);  /* active LE handle */
        hicar_wr_le16(ncp + 7u, 1u);
        hicar_wr_le16(ncp + 9u, 2u);
        mock_push_evt(m, ncp, sizeof(ncp));
        m->ctrl_le_inflight = (m->ctrl_le_inflight >= 2u) ? (m->ctrl_le_inflight - 2u) : 0u;
        sc->stage = 1;
    } else if (sc->stage == 1 && m->ctrl_le_inflight >= 2u) {
        sc->accept_count_at_stage1 = m->accept_conn_count;
        /* 1. Inject an unrelated Disconnection_Complete for handle 0x0099 (must NOT abort LE!) */
        uint8_t disc_other[6] = { HICAR_HCI_EVT_DISCONN_COMPLETE, 4u, 0x00u, 0x99u, 0x00u, 0x13u };
        mock_push_evt(m, disc_other, sizeof(disc_other));

        /* 2. Return 2 more LE packets */
        uint8_t ncp[7];
        ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
        ncp[1] = 5u;
        ncp[2] = 1u;
        hicar_wr_le16(ncp + 3u, sc->le_hdl);
        hicar_wr_le16(ncp + 5u, 2u);
        mock_push_evt(m, ncp, sizeof(ncp));
        m->ctrl_le_inflight = (m->ctrl_le_inflight >= 2u) ? (m->ctrl_le_inflight - 2u) : 0u;
        sc->stage = 2;
    } else if (sc->stage >= 2 && m->ctrl_le_inflight >= 2u) {
        /* Return 2 more LE packets for remaining tail fragments */
        uint8_t ncp[7];
        ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
        ncp[1] = 5u;
        ncp[2] = 1u;
        hicar_wr_le16(ncp + 3u, sc->le_hdl);
        hicar_wr_le16(ncp + 5u, 2u);
        mock_push_evt(m, ncp, sizeof(ncp));
        m->ctrl_le_inflight = (m->ctrl_le_inflight >= 2u) ? (m->ctrl_le_inflight - 2u) : 0u;
        sc->stage++;
    }
}

static void test_le_acl_flow_control_9102_notify_7pkts_and_deferred_evts(void) {
    const char *hub_file   = "build/host/test_bt_fc7.port";
    const char *log_file   = "build/host/test_bt_fc7.log";
    const char *secret_psk = "Fc7TopSecretWifiPass99";
    (void)remove(hub_file);
    (void)remove(log_file);
    hicar_log_init(log_file, HICAR_LOG_INFO, false);

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu           = 27u;
    mc.le_acl_max_pkts      = 4u;
    mc.auto_complete_le_acl = false;
    mc.strict_le_buf_check  = true;

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = true;
    cfg.hub_udp_port     = 0u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init failed");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);

    /* Sync realistic S26U 152B-range SoftAP credentials via local UDP :50441 */
    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "udp sock failed");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "bind failed");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "getsockname failed");
    uint16_t cli_port = ntohs(caddr.sin_port);
    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(st.hub_udp_bound_port);

    char sync_msg[512];
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_WLAN_8777\",\"psk\":\"%s\",\"bssid\":\"aa:bb:cc:dd:ee:01\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"112233445566\",\"car_name\":\"VW_Touareg\",\"pin\":\"123456\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);

    /* Connect S26U BLE (hdl=0x0042) & negotiate ATT MTU=512 (auto-credit 1 packet for MTU RSP) */
    const uint16_t le_hdl = 0x0042u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    mc.auto_complete_le_acl = true;
    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* Verify iccoa_sync(paused=1) while LE is active NEVER disconnects or disrupts le_con! */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":1,"
             "\"ssid\":\"VW_WLAN_8777\",\"psk\":\"%s\",\"bssid\":\"aa:bb:cc:dd:ee:01\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"112233445566\",\"car_name\":\"VW_Touareg\",\"pin\":\"123456\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.ble_connected && st.ble_conn_handle == le_hdl && mc.disconnect_count == 0u,
               "iccoa_sync(paused=1) MUST NOT disconnect active BLE link");

    /* Arm strict 4-slot controller with scripted 0x13 + interleaved async events */
    fc_script_state_t script;
    memset(&script, 0, sizeof(script));
    script.le_hdl           = le_hdl;
    mc.auto_complete_le_acl = false;
    mc.ctrl_le_inflight     = 0u;
    mc.max_ctrl_le_inflight = 0u;
    mc.le_acl_tx_frags      = 0u;
    mc.le_buf_overflowed    = false;
    mc.on_evt_empty         = fc_7pkt_script_on_evt_empty;
    mc.on_evt_user          = &script;

    /* Inject S26U ATT_WRITE_REQ (0x12) on ...9101 -> triggers 1B ATT_WRITE_RSP (1 pkt) +
     * ~152B JSON ...9102 Notify (159B = 6x27B frags) = 7 LE ACL packets total! */
    const char *cli_json = "{\"id\":\"s26u\",\"model\":\"SM-S9480\",\"name\":\"Galaxy S26 Ultra\","
                           "\"pinCodeOrAuthentication\":\"123456\",\"band\":1,\"mac\":\"02:00:00:00:00:00\",\"type\":1002}";
    uint8_t wr[384];
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);

    /* Pump ONLY the ACL RX + inline FC wait (do not drain deferred events yet!) */
    for (int i = 0; i < 16; i++) {
        mock_lock(&mc.mu);
        uint32_t arx_rem = mc.arx_n;
        mock_unlock(&mc.mu);
        if (arx_rem == 0u) break;
        (void)hicar_bt_dual_poll_once(ctx, 0u);
    }

    /* CRITICAL CHECK 1: Zero controller buffer overflow (max inflight <= 2 via conservative window!) across all >=7 LE ACL frags! */
    TEST_CHECK(!mc.le_buf_overflowed && mc.max_ctrl_le_inflight == 2u && mc.le_acl_tx_frags >= 7u,
               "7-pkt ATT_WRITE_RSP + 159B Notify MUST stay <= 2 inflight with zero overflow");
    TEST_CHECK(script.stage >= 3, "expected >= 3 rounds of 0x13 credit release during 7-pkt burst with win=2");
    /* CRITICAL CHECK 2: Deferred CONN_REQUEST did NOT recurse inside bt_send_l2cap_pdu()! */
    TEST_CHECK(script.accept_count_at_stage0 == 0u && script.accept_count_at_stage1 == 0u &&
               mc.accept_conn_count == 0u,
               "async HCI event during FC wait MUST be deferred, NEVER processed recursively!");

    /* Verify both ATT_WRITE_RSP and complete reassembled ...9102 Server Info JSON arrived intact! */
    bool got_wrsp = false, got_ntf = false;
    char ntf_json[512] = { 0 };
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_WRITE_RSP) got_wrsp = true;
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
            size_t n = HICAR_MIN(tx.len - 3u, sizeof(ntf_json) - 1u);
            memcpy(ntf_json, tx.data + 3u, n);
            ntf_json[n] = '\0';
        }
    }
    TEST_CHECK(got_wrsp && got_ntf, "both ATT_WRITE_RSP and full ...9102 Notify MUST be reassembled");
    TEST_CHECK(strstr(ntf_json, "\"ssid\":\"VW_WLAN_8777\"") != NULL &&
               strstr(ntf_json, "\"port\":\"57209\"") != NULL &&
               strstr(ntf_json, "\"type\":1002") != NULL &&
               strstr(ntf_json, "\"freq\":5180") != NULL &&
               strstr(ntf_json, "\"mac\":\"aa:bb:cc:dd:ee:01\"") != NULL &&
               strstr(ntf_json, secret_psk) != NULL,
               "reassembled ...9102 JSON tail or fields corrupted!");

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_fc_waits >= 2u, "expected >= 2 flow-control waits for 7 pkts on 4-slot ctrl");

    /* CRITICAL CHECK 3: Now main loop drains deferred_evts -> deferred BR CONN_REQUEST executes cleanly! */
    mc.on_evt_empty = NULL;
    drain_engine(ctx);
    TEST_CHECK(mc.accept_conn_count == 1u,
               "deferred CONN_REQUEST MUST be drained and executed in order by main loop!");

    /* Also verify ATT_WRITE_CMD (0x52) logs att_op=0x52 and succeeds cleanly */
    mc.auto_complete_le_acl = true;
    /* Return remaining 3 in-flight packets from previous burst first */
    uint8_t ncp_fin[7] = { HICAR_HCI_EVT_NUM_COMP_PKTS, 5u, 1u, 0, 0, 0, 0 };
    hicar_wr_le16(ncp_fin + 3u, le_hdl);
    hicar_wr_le16(ncp_fin + 5u, 4u);
    mock_push_evt(&mc, ncp_fin, sizeof(ncp_fin));
    drain_engine(ctx);

    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);
    drain_engine(ctx);
    bool got_cmd_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_cmd_ntf = true;
    }
    TEST_CHECK(got_cmd_ntf, "ATT_WRITE_CMD (0x52) MUST emit ...9102 Notify");

    test_sock_close(cli);
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
    (void)remove(hub_file);

    /* Log verification: att_op=0x12, att_op=0x52, frags=, and ZERO plaintext PSK leak! */
    hicar_log_close();
    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "fc7 log missing");
    char lbuf[16384] = { 0 };
    size_t ln = fread(lbuf, 1, sizeof(lbuf) - 1u, lfp);
    fclose(lfp);
    lbuf[ln] = '\0';
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify sent (att_op=0x12 ") != NULL,
               "log must record att_op=0x12 on ...9102 Notify sent");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify sent (att_op=0x52 ") != NULL,
               "log must record att_op=0x52 on ...9102 Notify sent");
    TEST_CHECK(strstr(lbuf, "frags=") != NULL && strstr(lbuf, "le_win=2") != NULL && strstr(lbuf, "ncp_waits=") != NULL,
               "log must record frags=, le_win=2, ncp_waits=");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify ACKed by controller") != NULL,
               "log must record ...9102 Notify ACKed by controller when inflight hits 0");
    TEST_CHECK(strstr(lbuf, secret_psk) == NULL, "PRIVACY VIOLATION: plaintext PSK leaked to log!");
    (void)remove(log_file);
}

/* ============================================================================
 * Test 11: HCI Data_Buffer_Overflow (0x1A) LOGE + Mid-Burst LE Disconnection
 *          (0x05) Immediate Abort & Deferred Cleanup + ADV Recovery
 * ============================================================================ */

typedef struct abort_script_state {
    uint16_t le_hdl;
    bool     fired;
} abort_script_state_t;

static void fc_abort_script_on_evt_empty(mock_ctrl_t *m) {
    abort_script_state_t *sc = (abort_script_state_t *)m->on_evt_user;
    if (!sc || sc->fired) return;
    if (m->ctrl_le_inflight >= 2u) {
        /* 1. Inject HCI Data_Buffer_Overflow (0x1A, ACL=0x01) */
        uint8_t ovf[3] = { HICAR_HCI_EVT_DATA_BUF_OVERFLOW, 1u, 0x01u };
        mock_push_evt(m, ovf, sizeof(ovf));
        /* 2. Inject Disconnection_Complete (0x05) for current LE handle */
        uint8_t disc[6] = { HICAR_HCI_EVT_DISCONN_COMPLETE, 4u, 0x00u, 0, 0, 0x13u };
        hicar_wr_le16(disc + 3u, sc->le_hdl);
        mock_push_evt(m, disc, sizeof(disc));
        sc->fired = true;
    }
}

typedef struct abort_cb_state {
    uint32_t ble_disc_cnt;
    uint16_t last_disc_hdl;
    uint8_t  last_disc_reason;
} abort_cb_state_t;

static void on_abort_ble_disc(void *user, uint16_t hdl, uint8_t reason) {
    abort_cb_state_t *cb = (abort_cb_state_t *)user;
    cb->ble_disc_cnt++;
    cb->last_disc_hdl    = hdl;
    cb->last_disc_reason = reason;
}

static void test_le_acl_data_buf_overflow_0x1a_and_disconn_abort(void) {
    const char *log_file = "build/host/test_bt_fc_abort.log";
    (void)remove(log_file);
    hicar_log_init(log_file, HICAR_LOG_INFO, false);

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu           = 27u;
    mc.le_acl_max_pkts      = 4u;
    mc.auto_complete_le_acl = true;
    mc.strict_le_buf_check  = true;

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = false;

    abort_cb_state_t cb_st;
    memset(&cb_st, 0, sizeof(cb_st));
    hicar_bt_dual_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_ble_disconnected = on_abort_ble_disc;
    cbs.user                = &cb_st;

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, &cbs);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "init failed");

    /* Also test standalone 0x1A handled by bt_handle_hci_event() */
    uint8_t standalone_ovf[3] = { HICAR_HCI_EVT_DATA_BUF_OVERFLOW, 1u, 0x01u };
    mock_push_evt(&mc, standalone_ovf, sizeof(standalone_ovf));
    drain_engine(ctx);
    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.hci_data_buf_overflows == 1u, "bt_handle_hci_event must count 0x1A");

    /* Connect BLE & negotiate MTU=512 */
    const uint16_t le_hdl = 0x0044u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* Switch to manual flow control: after 4 frags fill controller, emit 0x1A + LE 0x05 Disconn */
    abort_script_state_t asc = { le_hdl, false };
    mc.auto_complete_le_acl = false;
    mc.ctrl_le_inflight     = 0u;
    mc.le_buf_overflowed    = false;
    mc.on_evt_empty         = fc_abort_script_on_evt_empty;
    mc.on_evt_user          = &asc;

    const char *cli_json = "{\"id\":\"s26u\",\"model\":\"SM-S9480\",\"name\":\"Galaxy\","
                           "\"pinCodeOrAuthentication\":\"123456\",\"band\":1,\"mac\":\"02:00:00:00:00:00\",\"type\":1002}";
    uint8_t wr[384];
    wr[0] = HICAR_ATT_OP_WRITE_REQ;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);

    uint64_t t0 = hicar_monotonic_ms();
    for (int i = 0; i < 16; i++) {
        mock_lock(&mc.mu);
        uint32_t arx_rem = mc.arx_n;
        mock_unlock(&mc.mu);
        if (arx_rem == 0u) break;
        (void)hicar_bt_dual_poll_once(ctx, 0u);
    }
    uint64_t dt = hicar_monotonic_ms() - t0;

    TEST_CHECK(asc.fired && !mc.le_buf_overflowed, "abort script must trigger without overflow");
    TEST_CHECK(dt < 500u, "LE Disconnection_Complete during FC wait MUST abort immediately (not 1500ms timeout!)");

    /* Now drain deferred_evts -> deferred 0x05 executes disconnect cleanup + callback + ADV restart! */
    mc.on_evt_empty = NULL;
    uint32_t adv_en_before = mc.adv_enable_calls;
    drain_engine(ctx);

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!st.ble_connected && st.le_acl_inflight == 0u && st.hci_data_buf_overflows == 2u,
               "after draining deferred 0x05: ble_connected=0, inflight=0, overflows=2");
    TEST_CHECK(cb_st.ble_disc_cnt == 1u && cb_st.last_disc_hdl == le_hdl && cb_st.last_disc_reason == 0x13u,
               "deferred 0x05 MUST invoke on_ble_disconnected(0x0044, 0x13)");
    TEST_CHECK(mc.adv_enable_calls > adv_en_before && mc.adv_enabled,
               "deferred 0x05 MUST re-enable BLE advertising");

    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);

    /* Log check: MUST contain 0x1A LOGE & Notify failed, and MUST NOT print Notify sent! */
    hicar_log_close();
    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "abort log missing");
    char lbuf[16384] = { 0 };
    size_t ln = fread(lbuf, 1, sizeof(lbuf) - 1u, lfp);
    fclose(lfp);
    lbuf[ln] = '\0';
    TEST_CHECK(strstr(lbuf, "HCI Data_Buffer_Overflow (0x1A)") != NULL,
               "0x1A Data_Buffer_Overflow MUST log explicit ERROR");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify failed") != NULL,
               "aborted Notify MUST log Notify failed");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify sent") == NULL,
               "aborted Notify MUST NOT falsely log Notify sent!");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify ACKed") == NULL,
               "aborted Notify MUST NOT falsely log Notify ACKed!");
    (void)remove(log_file);
}

/* ============================================================================
 * Test 12: v2.0.3 Real-Car RTL8761B (le_pkts=8) Conservative 2-Frag Window,
 *          LE Event Mask 0x5F, LE Meta 0x07/0x03 & ATT Telemetry, Notify ACKed,
 *          and EXEC_WRITE_RSP Failure Abort Guard
 * ============================================================================ */

typedef struct pkts8_script_state {
    uint16_t le_hdl;
    uint32_t rounds;
} pkts8_script_state_t;

static void pkts8_win2_script_on_evt_empty(mock_ctrl_t *m) {
    pkts8_script_state_t *sc = (pkts8_script_state_t *)m->on_evt_user;
    if (!sc) return;
    if (m->ctrl_le_inflight >= 2u) {
        uint8_t ncp[7];
        ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
        ncp[1] = 5u;
        ncp[2] = 1u;
        hicar_wr_le16(ncp + 3u, sc->le_hdl);
        hicar_wr_le16(ncp + 5u, 2u);
        mock_push_evt(m, ncp, sizeof(ncp));
        m->ctrl_le_inflight = (m->ctrl_le_inflight >= 2u) ? (m->ctrl_le_inflight - 2u) : 0u;
        sc->rounds++;
    }
}

static void test_v203_le_mask_0x5f_window2_on_pkts8_dle_conn_update_and_ntf_ack(void) {
    const char *hub_file   = "build/host/test_bt_v203.port";
    const char *log_file   = "build/host/test_bt_v203.log";
    const char *secret_psk = "V203Pass"; /* 8B PSK -> exact 152B JSON -> 159B L2CAP -> 6x27B LE ACL frags */
    const char *secret_pin = "739104";
    (void)remove(hub_file);
    (void)remove(log_file);
    hicar_log_init(log_file, HICAR_LOG_INFO, false);

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);
    mc.le_acl_mtu           = 27u;
    mc.le_acl_max_pkts      = 8u;   /* Exact RTL8761B field value */
    mc.br_acl_mtu           = 1021u;
    mc.br_acl_max_pkts      = 6u;
    mc.auto_complete_le_acl = true;
    mc.strict_le_buf_check  = true;

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub = true;
    cfg.hub_udp_port     = 0u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "v2.0.3 init failed");

    /* 1. Verify LE Event Mask == 0x5F (bit 5 off, bit 6 DLE on, bit 2 ConnUpdate on) */
    TEST_CHECK(mc.le_evt_mask_count == 1u &&
               mc.last_le_evt_mask[0] == 0x5Fu &&
               mc.last_le_evt_mask[1] == 0x02u &&
               (mc.last_le_evt_mask[0] & 0x20u) == 0u &&
               (mc.last_le_evt_mask[0] & 0x40u) != 0u &&
               (mc.last_le_evt_mask[0] & 0x04u) != 0u,
               "k_le_evt_mask[0] MUST be 0x5F");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_mtu == 27u && st.le_acl_max_pkts == 8u && st.le_acl_tx_window == 2u,
               "RTL8761B le_pkts=8 MUST clamp eff_win to 2");

    /* Sync exact 152B-producing SoftAP credentials via Hub UDP */
    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "udp sock failed");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "bind failed");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "getsockname failed");
    uint16_t cli_port = ntohs(caddr.sin_port);
    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(st.hub_udp_bound_port);

    char sync_msg[512];
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_WLAN_8777\",\"psk\":\"%s\",\"bssid\":\"aa:bb:cc:dd:ee:02\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":2437,"
             "\"car_id\":\"112233445566\",\"car_name\":\"VW Touareg\",\"pin\":\"%s\"}",
             (unsigned)cli_port, secret_psk, secret_pin);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);

    /* 2. Connect LE handle 0x0048, inject 0x3E/0x07 (DLE) & 0x3E/0x03 (Conn Update) + malformed guards */
    const uint16_t le_hdl = 0x0048u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));

    /* Valid LE_Data_Length_Change (0x3E / 0x07, plen=11, total=13) */
    uint8_t ev_dle[13];
    ev_dle[0] = HICAR_HCI_EVT_LE_META;
    ev_dle[1] = 11u;
    ev_dle[2] = HICAR_HCI_LE_SUBEVT_DATA_LEN_CHG;
    hicar_wr_le16(ev_dle + 3u, le_hdl);
    hicar_wr_le16(ev_dle + 5u, 251u);
    hicar_wr_le16(ev_dle + 7u, 2120u);
    hicar_wr_le16(ev_dle + 9u, 251u);
    hicar_wr_le16(ev_dle + 11u, 2120u);
    mock_push_evt(&mc, ev_dle, sizeof(ev_dle));

    /* Truncated DLE event (plen=8 < 11) MUST be safely ignored */
    uint8_t bad_dle[10] = { HICAR_HCI_EVT_LE_META, 8u, HICAR_HCI_LE_SUBEVT_DATA_LEN_CHG, 0x48u, 0x00u, 0, 0, 0, 0, 0 };
    mock_push_evt(&mc, bad_dle, sizeof(bad_dle));

    /* Valid LE_Connection_Update_Complete (0x3E / 0x03, plen=10, total=12) */
    uint8_t ev_cu[12];
    ev_cu[0] = HICAR_HCI_EVT_LE_META;
    ev_cu[1] = 10u;
    ev_cu[2] = HICAR_HCI_LE_SUBEVT_CONN_UPDATE;
    ev_cu[3] = 0x00u; /* status OK */
    hicar_wr_le16(ev_cu + 4u, le_hdl);
    hicar_wr_le16(ev_cu + 6u, 24u);  /* interval */
    hicar_wr_le16(ev_cu + 8u, 0u);   /* latency */
    hicar_wr_le16(ev_cu + 10u, 500u);/* timeout */
    mock_push_evt(&mc, ev_cu, sizeof(ev_cu));

    /* Truncated Conn Update event (plen=7 < 10) MUST be safely ignored */
    uint8_t bad_cu[9] = { HICAR_HCI_EVT_LE_META, 7u, HICAR_HCI_LE_SUBEVT_CONN_UPDATE, 0, 0x48u, 0x00u, 0, 0, 0 };
    mock_push_evt(&mc, bad_cu, sizeof(bad_cu));
    drain_engine(ctx);

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.ble_dle_evts_rx == 1u && st.ble_conn_update_evts_rx == 1u,
               "valid 0x3E/0x07 and 0x3E/0x03 MUST parse cleanly and reject truncated copies");

    /* 3. ATT Exchange MTU=512 + incoming ATT_ERROR_RSP (0x01) must log WRN without replying */
    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    uint8_t att_err_in[5] = { HICAR_ATT_OP_ERROR_RSP, HICAR_ATT_OP_READ_BY_GRP_REQ, 0x01u, 0x00u, 0x0Au };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, att_err_in, sizeof(att_err_in), 27u);
    drain_engine(ctx);
    TEST_CHECK(!mock_pop_tx_pdu(&mc, &tx), "incoming ATT_ERROR_RSP(0x01) MUST NOT emit an ATT reply!");

    /* 4. Under le_pkts=8, S26U ATT_WRITE_CMD (0x52) triggers 6-frag (159B) ...9102 Notify:
     *    peak inflight MUST stay <= 2, MUST trigger >= 2 0x13 waits (2->wait->2->wait->2)! */
    pkts8_script_state_t psc = { le_hdl, 0u };
    mc.auto_complete_le_acl = false;
    mc.ctrl_le_inflight     = 0u;
    mc.max_ctrl_le_inflight = 0u;
    mc.le_acl_tx_frags      = 0u;
    mc.le_buf_overflowed    = false;
    mc.on_evt_empty         = pkts8_win2_script_on_evt_empty;
    mc.on_evt_user          = &psc;

    char cli_json[256];
    snprintf(cli_json, sizeof(cli_json),
             "{\"id\":\"s26u\",\"model\":\"SM-S9480\",\"name\":\"Galaxy S26 Ultra\","
             "\"pinCodeOrAuthentication\":\"%s\",\"band\":1,\"mac\":\"02:00:00:00:00:00\",\"type\":1002}",
             secret_pin);
    uint8_t wr[384];
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(cli_json), 27u);

    for (int i = 0; i < 16; i++) {
        mock_lock(&mc.mu);
        uint32_t arx_rem = mc.arx_n;
        mock_unlock(&mc.mu);
        if (arx_rem == 0u) break;
        (void)hicar_bt_dual_poll_once(ctx, 0u);
    }

    TEST_CHECK(!mc.le_buf_overflowed && mc.le_acl_tx_frags == 6u && mc.max_ctrl_le_inflight == 2u,
               "6-frag 159B Notify on le_pkts=8 MUST cap peak inflight at 2");
    TEST_CHECK(psc.rounds == 2u, "6-frag Notify with win=2 MUST trigger exactly 2 mid-burst 0x13 waits");

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 2u && st.le_acl_fc_waits == 2u &&
               st.union_ntf_pending_ack && st.union_ntf_acked == 0u,
               "after 6-frag Notify returns, final 2 frags must remain pending ACK");

    /* 5. Final 0x13 drains inflight 2 -> 0 -> MUST trigger UnionShare ...9102 Notify ACKed! */
    mc.on_evt_empty = NULL;
    uint8_t final_ncp[7];
    final_ncp[0] = HICAR_HCI_EVT_NUM_COMP_PKTS;
    final_ncp[1] = 5u;
    final_ncp[2] = 1u;
    hicar_wr_le16(final_ncp + 3u, le_hdl);
    hicar_wr_le16(final_ncp + 5u, 2u);
    mock_push_evt(&mc, final_ncp, sizeof(final_ncp));
    drain_engine(ctx);

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.le_acl_inflight == 0u && !st.union_ntf_pending_ack && st.union_ntf_acked == 1u,
               "final 0x13 returning inflight to 0 MUST clear pending flag & increment union_ntf_acked");

    /* Verify complete 152B Notify JSON arrived intact */
    bool got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = (tx.len == 3u + 152u);
        }
    }
    TEST_CHECK(got_ntf, "6-frag 152B ...9102 Notify MUST reassemble to exact 155B ATT PDU");

    /* 6. Verify ATT_EXEC_WRITE_REQ (0x18) aborts Notify when EXEC_WRITE_RSP send_acl fails */
    mc.auto_complete_le_acl = true;
    uint8_t pw[384];
    pw[0] = HICAR_ATT_OP_PREP_WRITE_REQ;
    hicar_wr_le16(pw + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    hicar_wr_le16(pw + 3u, 0u);
    memcpy(pw + 5u, cli_json, strlen(cli_json));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, pw, 5u + strlen(cli_json), 27u);
    drain_engine(ctx);
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    mc.fail_next_le_acl_send = true;
    uint8_t ew[2] = { HICAR_ATT_OP_EXEC_WRITE_REQ, 0x01u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, ew, sizeof(ew), 27u);
    drain_engine(ctx);
    TEST_CHECK(!mock_pop_tx_pdu(&mc, &tx),
               "failed ATT_EXEC_WRITE_RSP MUST abort ...9102 Notify without sending Notify");

    test_sock_close(cli);
    hicar_bt_dual_destroy(ctx);
    mock_destroy(&mc);
    (void)remove(hub_file);

    /* Log telemetry & privacy verification (ZERO plaintext PSK or PIN!) */
    hicar_log_close();
    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "v203 log missing");
    char lbuf[16384] = { 0 };
    size_t ln = fread(lbuf, 1, sizeof(lbuf) - 1u, lfp);
    fclose(lfp);
    lbuf[ln] = '\0';

    TEST_CHECK(strstr(lbuf, "le_mtu=27 le_pkts=8 le_win=2 br_mtu=1021 br_pkts=6") != NULL,
               "init log must record le_win=2 alongside le_pkts=8");
    TEST_CHECK(strstr(lbuf, "BLE DLE changed: handle=0x0048 tx=251B/2120us rx=251B/2120us") != NULL,
               "log must record BLE DLE changed telemetry");
    TEST_CHECK(strstr(lbuf, "BLE conn update: status=0x00 handle=0x0048 interval=24 latency=0 timeout=500") != NULL,
               "log must record BLE conn update telemetry");
    TEST_CHECK(strstr(lbuf, "ATT Exchange MTU: hdl=0x0048 cli=512 srv=512 neg=512 rc=0") != NULL,
               "log must record ATT Exchange MTU telemetry");
    TEST_CHECK(strstr(lbuf, "ATT_ERROR_RSP RX: hdl=0x0048 req_op=0x10 attr=0x0001 err=0x0a") != NULL,
               "log must record incoming ATT_ERROR_RSP WRN");
    TEST_CHECK(strstr(lbuf, "ATT ...9101 Write RX: hdl=0x0048 op=0x52 ") != NULL,
               "log must record ATT ...9101 Write RX");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify sent (att_op=0x52 hdl=0x0048 json_len=152 frags=6 le_mtu=27 le_win=2 ncp_waits=2") != NULL,
               "log must record full Notify sent telemetry with le_win=2 ncp_waits=2");
    TEST_CHECK(strstr(lbuf, "UnionShare ...9102 Notify ACKed by controller (frags=6 completed, inflight=0)") != NULL,
               "log must record Notify ACKed by controller (frags=6 completed, inflight=0)");
    TEST_CHECK(strstr(lbuf, "ATT_EXEC_WRITE_RSP failed") != NULL,
               "log must record failed ATT_EXEC_WRITE_RSP abort");
    TEST_CHECK(strstr(lbuf, secret_psk) == NULL, "PRIVACY VIOLATION: plaintext PSK leaked!");
    TEST_CHECK(strstr(lbuf, secret_pin) == NULL, "PRIVACY VIOLATION: plaintext PIN leaked!");
    (void)remove(log_file);
}

/* ============================================================================
 * Test 13: v2.0.4 QNX 6.6 Async Bulk OUT Completion Evaluator, STALL/TIMEOUT/
 *          Hot-Unplug Drain State Machine & Full-Repo usbd_io(func!=NULL) Audit
 * ============================================================================ */

#ifdef _WIN32
typedef CONDITION_VARIABLE sim_cond_t;
typedef HANDLE             sim_thread_t;
static inline void sim_cond_init(sim_cond_t *c)      { InitializeConditionVariable(c); }
static inline void sim_cond_destroy(sim_cond_t *c)   { (void)c; }
static inline void sim_cond_broadcast(sim_cond_t *c) { WakeAllConditionVariable(c); }
static inline bool sim_cond_timedwait(sim_cond_t *c, mock_mutex_t *m, uint32_t ms) {
    return SleepConditionVariableCS(c, m, (DWORD)ms) != 0;
}
#else
typedef pthread_cond_t sim_cond_t;
typedef pthread_t      sim_thread_t;
static inline void sim_cond_init(sim_cond_t *c)      { pthread_cond_init(c, NULL); }
static inline void sim_cond_destroy(sim_cond_t *c)   { pthread_cond_destroy(c); }
static inline void sim_cond_broadcast(sim_cond_t *c) { pthread_cond_broadcast(c); }
static inline bool sim_cond_timedwait(sim_cond_t *c, mock_mutex_t *m, uint32_t ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec  += (time_t)(ms / 1000u);
    ts.tv_nsec += (long)((ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec  += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(c, m, &ts) == 0;
}
#endif

typedef enum sim_tx_mode {
    SIM_TX_OK_ASYNC      = 0,
    SIM_TX_STALL         = 1,
    SIM_TX_IOUSB_TIMEOUT = 2,
    SIM_TX_HANG_FOR_ABORT= 3,
    SIM_TX_SUBMIT_FAIL   = 4
} sim_tx_mode_t;

typedef struct sim_qnx_bulk_tx {
    mock_mutex_t acl_tx_lock;
    mock_mutex_t lock;
    sim_cond_t   tx_cond;
    sim_cond_t   drain_cond;

    bool         attached;
    bool         closing;
    bool         pipe_open;
    bool         urb_alive;
    bool         dma_alive;
    uint8_t      dma_buf[2048];
    size_t       buf_size;

    bool         in_flight;
    bool         done;
    int          st_rc;
    uint32_t     status;
    uint32_t     xfer_len;
    uint32_t     acl_tx_inflight;
    uint32_t     acl_tx_active;

    /* Test orchestration state */
    sim_tx_mode_t mode;
    uint32_t      req_len;
    uint32_t      delay_ms;
    uint32_t      guard_pad_ms;
    bool          abort_requested;
    uint32_t      abort_pipe_calls;
    uint32_t      reset_pipe_calls;
    uint32_t      uaf_violations;
    bool          cb_thread_started;
    sim_thread_t  cb_thread;
} sim_qnx_bulk_tx_t;

static void sim_qnx_bulk_tx_cb(sim_qnx_bulk_tx_t *s, int st_rc, uint32_t st, uint32_t xlen) {
    /* Verify URB/DMA/pipe were NEVER freed while callback runs (zero UAF) */
    if (!s->urb_alive || !s->dma_alive || !s->pipe_open) {
        s->uaf_violations++;
    }
    if (hicar_bt_qnx_bulk_tx_need_reset_pipe(st_rc, st)) {
        /* reset_pipe MUST execute strictly outside s->lock */
        s->reset_pipe_calls++;
    }
    mock_lock(&s->lock);
    s->st_rc     = st_rc;
    s->status    = st;
    s->xfer_len  = xlen;
    s->in_flight = false;
    s->done      = true;
    if (s->acl_tx_inflight > 0u) s->acl_tx_inflight--;
    sim_cond_broadcast(&s->tx_cond);
    if (s->acl_tx_inflight == 0u && s->acl_tx_active == 0u) {
        sim_cond_broadcast(&s->drain_cond);
    }
    mock_unlock(&s->lock);
}

#ifdef _WIN32
static DWORD WINAPI sim_io_usb_worker(LPVOID arg)
#else
static void *sim_io_usb_worker(void *arg)
#endif
{
    sim_qnx_bulk_tx_t *s = (sim_qnx_bulk_tx_t *)arg;
    if (s->mode == SIM_TX_HANG_FOR_ABORT) {
        uint64_t dl = hicar_monotonic_ms() + 1500u;
        while (hicar_monotonic_ms() < dl) {
            mock_lock(&s->lock);
            bool ab = s->abort_requested;
            mock_unlock(&s->lock);
            if (ab) break;
            hicar_sleep_ms(5u);
        }
        sim_qnx_bulk_tx_cb(s, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_ABORTED, 0u);
    } else {
        if (s->delay_ms > 0u) hicar_sleep_ms(s->delay_ms);
        if (s->mode == SIM_TX_OK_ASYNC) {
            sim_qnx_bulk_tx_cb(s, 0, HICAR_USBD_STATUS_CMP, s->req_len);
        } else if (s->mode == SIM_TX_STALL) {
            /* QNX 6.6 libusbdi.so.2!usbdi_status_errno returns EIO (5) for USBD_STATUS_STALL */
            sim_qnx_bulk_tx_cb(s, 5, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_STALL, 0u);
        } else if (s->mode == SIM_TX_IOUSB_TIMEOUT) {
            sim_qnx_bulk_tx_cb(s, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_TIMEOUT, 0u);
        }
    }
#ifdef _WIN32
    return 0u;
#else
    return NULL;
#endif
}

static void sim_abort_pipe(sim_qnx_bulk_tx_t *s) {
    if (!s->pipe_open) {
        s->uaf_violations++;
    }
    mock_lock(&s->lock);
    s->abort_requested = true;
    s->abort_pipe_calls++;
    mock_unlock(&s->lock);
}

static int sim_send_acl(sim_qnx_bulk_tx_t *s, const uint8_t *acl, size_t len, uint32_t to_ms) {
    if (!s || !acl || len < 4u || len > s->buf_size) return HICAR_ERR_INVAL;
    mock_lock(&s->acl_tx_lock);
    mock_lock(&s->lock);

    if (!s->attached || s->closing || !s->pipe_open || !s->urb_alive || !s->dma_alive) {
        mock_unlock(&s->lock);
        mock_unlock(&s->acl_tx_lock);
        return HICAR_ERR_USB_UNPLUGGED;
    }
    memcpy(s->dma_buf, acl, len);
    s->in_flight       = true;
    s->done            = false;
    s->st_rc           = -1;
    s->status          = 0u;
    s->xfer_len        = 0u;
    s->req_len         = (uint32_t)len;
    s->abort_requested = false;
    s->acl_tx_inflight++;
    s->acl_tx_active++;
    mock_unlock(&s->lock);

    int io_rc = (s->mode == SIM_TX_SUBMIT_FAIL) ? (-1) : 0;
    if (io_rc == 0) {
#ifdef _WIN32
        s->cb_thread = CreateThread(NULL, 0, sim_io_usb_worker, s, 0, NULL);
        s->cb_thread_started = (s->cb_thread != NULL);
#else
        s->cb_thread_started = (pthread_create(&s->cb_thread, NULL, sim_io_usb_worker, s) == 0);
#endif
        if (!s->cb_thread_started) io_rc = -1;
    }

    if (io_rc != 0) {
        mock_lock(&s->lock);
        s->in_flight = false;
        s->done      = false;
        if (s->acl_tx_inflight > 0u) s->acl_tx_inflight--;
        if (s->acl_tx_active > 0u) s->acl_tx_active--;
        if (s->acl_tx_inflight == 0u && s->acl_tx_active == 0u) {
            sim_cond_broadcast(&s->drain_cond);
        }
        sim_cond_broadcast(&s->tx_cond);
        bool detached = (!s->attached || s->closing);
        mock_unlock(&s->lock);
        mock_unlock(&s->acl_tx_lock);
        return detached ? HICAR_ERR_USB_UNPLUGGED : HICAR_ERR_IO;
    }

    mock_lock(&s->lock);
    uint64_t guard_dl = hicar_monotonic_ms() + (uint64_t)to_ms + (uint64_t)s->guard_pad_ms;
    while (s->in_flight && s->attached && !s->closing) {
        uint64_t now = hicar_monotonic_ms();
        if (now >= guard_dl) break;
        uint32_t rem = (uint32_t)(guard_dl - now);
        (void)sim_cond_timedwait(&s->tx_cond, &s->lock, rem ? rem : 1u);
    }

    bool guard_timed_out = false;
    if (s->in_flight) {
        guard_timed_out = (s->attached && !s->closing);
        mock_unlock(&s->lock);
        sim_abort_pipe(s);
        mock_lock(&s->lock);

        uint64_t reclaim_dl = hicar_monotonic_ms() + 1000u;
        while (s->in_flight) {
            uint64_t now = hicar_monotonic_ms();
            if (now >= reclaim_dl) break;
            uint32_t rem = (uint32_t)(reclaim_dl - now);
            (void)sim_cond_timedwait(&s->tx_cond, &s->lock, rem ? rem : 1u);
        }
    }

    bool     still_in_flight = s->in_flight;
    bool     done            = s->done;
    int      st_rc           = s->st_rc;
    uint32_t st              = s->status;
    uint32_t xlen            = s->xfer_len;
    bool     attached        = (s->attached && !s->closing);

    if (s->acl_tx_active > 0u) s->acl_tx_active--;
    if (s->acl_tx_inflight == 0u && s->acl_tx_active == 0u) {
        sim_cond_broadcast(&s->drain_cond);
    }
    mock_unlock(&s->lock);
    mock_unlock(&s->acl_tx_lock);

    if (s->cb_thread_started) {
#ifdef _WIN32
        WaitForSingleObject(s->cb_thread, 2000u);
        CloseHandle(s->cb_thread);
        s->cb_thread = NULL;
#else
        (void)pthread_join(s->cb_thread, NULL);
#endif
        s->cb_thread_started = false;
    }

    hicar_bt_bulk_tx_eval_t ev;
    hicar_bt_qnx_bulk_tx_eval(done && !still_in_flight, st_rc, st, xlen, (uint32_t)len,
                              attached, guard_timed_out, &ev);
    return ev.rc;
}

typedef struct sim_detach_arg {
    sim_qnx_bulk_tx_t *s;
    uint32_t           delay_ms;
    bool               drained_cleanly;
} sim_detach_arg_t;

#ifdef _WIN32
static DWORD WINAPI sim_detach_worker(LPVOID arg)
#else
static void *sim_detach_worker(void *arg)
#endif
{
    sim_detach_arg_t *da = (sim_detach_arg_t *)arg;
    sim_qnx_bulk_tx_t *s = da->s;
    hicar_sleep_ms(da->delay_ms);

    /* Mirrors qnx_bt_detach_active(): NEVER acquires acl_tx_lock! */
    mock_lock(&s->lock);
    s->closing  = true;
    s->attached = false;
    sim_cond_broadcast(&s->tx_cond);
    mock_unlock(&s->lock);

    sim_abort_pipe(s);

    mock_lock(&s->lock);
    uint64_t dl = hicar_monotonic_ms() + 2000u;
    while ((s->acl_tx_inflight > 0u || s->acl_tx_active > 0u) && hicar_monotonic_ms() < dl) {
        (void)sim_cond_timedwait(&s->drain_cond, &s->lock, 50u);
    }
    da->drained_cleanly = (!s->in_flight && s->acl_tx_inflight == 0u && s->acl_tx_active == 0u);
    mock_unlock(&s->lock);

    if (da->drained_cleanly) {
        s->pipe_open = false;
        s->urb_alive = false;
        s->dma_alive = false;
    }
    mock_lock(&s->lock);
    s->closing = false;
    sim_cond_broadcast(&s->drain_cond);
    sim_cond_broadcast(&s->tx_cond);
    mock_unlock(&s->lock);
#ifdef _WIN32
    return 0u;
#else
    return NULL;
#endif
}

static bool audit_src_file_usbd_io(const char *path, uint32_t *out_total_calls,
                                   uint32_t *out_async_bulk_tx_calls) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return false; }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 2 * 1024 * 1024) { fclose(fp); return false; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(fp); return false; }
    size_t rd = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[rd] = '\0';

    bool ok = true;
    const char *p = buf;
    while ((p = strstr(p, "usbd_io(")) != NULL) {
        /* Skip comments or declarations where preceding token isn't a real call if needed;
         * inspect the argument list up to ')' */
        const char *open = p + 8;
        const char *close = strchr(open, ')');
        if (!close) break;
        size_t alen = (size_t)(close - open);
        char args[256];
        if (alen >= sizeof(args)) alen = sizeof(args) - 1u;
        memcpy(args, open, alen);
        args[alen] = '\0';

        /* Extract 2nd arg (pipe) and 3rd arg (func) */
        char *c1 = strchr(args, ',');
        char *c2 = c1 ? strchr(c1 + 1, ',') : NULL;
        char *c3 = c2 ? strchr(c2 + 1, ',') : NULL;
        if (c1 && c2 && c3) {
            (*out_total_calls)++;
            *c2 = '\0';
            *c3 = '\0';
            const char *pipe_arg = c1 + 1;
            const char *func_arg = c2 + 1;
            while (*pipe_arg == ' ' || *pipe_arg == '\t') pipe_arg++;
            while (*func_arg == ' ' || *func_arg == '\t') func_arg++;
            bool is_null_cb = (strncmp(func_arg, "NULL", 4) == 0);
            bool is_ep0     = (strstr(pipe_arg, "ep0") != NULL);
            if (is_null_cb && !is_ep0) {
                fprintf(stderr, "  [AUDIT FAIL] %s: non-EP0 usbd_io with NULL callback! pipe='%s'\n",
                        path, pipe_arg);
                ok = false;
            }
            if (strstr(func_arg, "qnx_bt_bulk_tx_cb") != NULL) {
                (*out_async_bulk_tx_calls)++;
            }
        }
        p = close + 1;
    }
    free(buf);
    return ok;
}

static void test_v204_qnx_bulk_tx_async_state_machine_and_usbd_io_audit(void) {
    /* Part A: Exhaustive QNX 6.6 Bulk OUT completion evaluator & STALL reset predicate */
    hicar_bt_bulk_tx_eval_t ev;

    /* 1. Exact clean completion (USBD_STATUS_CMP, usb_st=0, xlen==req_len) */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP, 31u, 31u, true, false, &ev);
    TEST_CHECK(ev.is_ok && ev.rc == HICAR_OK && !ev.is_stall && !ev.is_timeout && !ev.is_noanswer,
               "CMP with exact xlen MUST succeed");

    /* 2. Short OUT write (xlen < req_len) MUST fail with IO_ERROR */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP, 20u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.rc == HICAR_ERR_IO, "Short OUT transfer MUST return HICAR_ERR_IO");

    /* 3. v2.0.3 race signature: INPROG(0) / EBUSY(16) MUST fail with IO_ERROR and NEVER reset pipe */
    TEST_CHECK(!hicar_bt_qnx_bulk_tx_need_reset_pipe(16, HICAR_USBD_STATUS_INPROG),
               "INPROG (0) with EBUSY (16) MUST NOT reset pipe");
    TEST_CHECK(!hicar_bt_qnx_bulk_tx_need_reset_pipe(0, HICAR_USBD_STATUS_INPROG),
               "INPROG (0) with st_rc==0 MUST NOT reset pipe");
    TEST_CHECK(!hicar_bt_qnx_bulk_tx_need_reset_pipe(16, HICAR_USBD_STATUS_INPROG | HICAR_USBD_STATUS_STALL),
               "INPROG upper byte MUST NOT reset pipe even if low bits match STALL");
    hicar_bt_qnx_bulk_tx_eval(true, 16, HICAR_USBD_STATUS_INPROG, 0u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && !ev.is_stall && ev.rc == HICAR_ERR_IO,
               "EBUSY/INPROG MUST fail with HICAR_ERR_IO without STALL");

    /* 4. CMP_ERR without CMP MUST fail (aligned with AOA strict criterion) */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP_ERR, 31u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && !ev.is_stall && ev.rc == HICAR_ERR_IO, "CMP_ERR MUST NOT be treated as OK");

    /* 5. STALL (CMP_ERR | STALL = 0x02000004): real QNX libusbdi returns EIO (5), NOT EOK (0)!
     *    MUST trigger reset_pipe outside lock, set ev.is_stall==true, and map to HICAR_ERR_IO. */
    TEST_CHECK(hicar_bt_qnx_bulk_tx_need_reset_pipe(5, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_STALL),
               "STALL with real QNX st_rc==5 (EIO) MUST request usbd_reset_pipe");
    TEST_CHECK(hicar_bt_qnx_bulk_tx_need_reset_pipe(0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_STALL),
               "STALL with st_rc==0 MUST also request usbd_reset_pipe");
    hicar_bt_qnx_bulk_tx_eval(true, 5, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_STALL,
                              0u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.is_stall && ev.rc == HICAR_ERR_IO,
               "STALL with EIO (5) MUST set ev.is_stall and return HICAR_ERR_IO");

    /* 6. TIMEOUT (0x04000000 and 0x06000000 TIMEOUT|CMP_ERR) -> HICAR_ERR_TIMEOUT */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_TIMEOUT, 0u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.is_timeout && ev.rc == HICAR_ERR_TIMEOUT, "TIMEOUT -> HICAR_ERR_TIMEOUT");
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_TIMEOUT,
                              0u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.is_timeout && ev.rc == HICAR_ERR_TIMEOUT,
               "TIMEOUT|CMP_ERR -> HICAR_ERR_TIMEOUT");

    /* 7. Guard timeout + abort completion (ABORTED|CMP_ERR while attached) -> HICAR_ERR_TIMEOUT */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_ABORTED,
                              0u, 31u, true, true, &ev);
    TEST_CHECK(!ev.is_ok && ev.is_timeout && ev.is_aborted && ev.rc == HICAR_ERR_TIMEOUT,
               "Guard-triggered abort MUST map to HICAR_ERR_TIMEOUT");

    /* 8. DEV_NOANSWER (0x02000005) or !attached -> HICAR_ERR_USB_UNPLUGGED */
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_DEV_NOANSWER,
                              0u, 31u, true, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.is_noanswer && ev.rc == HICAR_ERR_USB_UNPLUGGED,
               "DEV_NOANSWER -> HICAR_ERR_USB_UNPLUGGED");
    hicar_bt_qnx_bulk_tx_eval(true, 0, HICAR_USBD_STATUS_CMP_ERR | HICAR_USBD_STATUS_ABORTED,
                              0u, 31u, false, false, &ev);
    TEST_CHECK(!ev.is_ok && ev.rc == HICAR_ERR_USB_UNPLUGGED,
               "ABORTED while detached -> HICAR_ERR_USB_UNPLUGGED");

    /* Part B: Multi-threaded Async Bulk OUT Condvar State Machine */
    sim_qnx_bulk_tx_t sim;
    memset(&sim, 0, sizeof(sim));
    mock_lock_init(&sim.acl_tx_lock);
    mock_lock_init(&sim.lock);
    sim_cond_init(&sim.tx_cond);
    sim_cond_init(&sim.drain_cond);
    sim.attached     = true;
    sim.pipe_open    = true;
    sim.urb_alive    = true;
    sim.dma_alive    = true;
    sim.buf_size     = sizeof(sim.dma_buf);
    sim.guard_pad_ms = 40u;

    uint8_t pkt[31];
    for (size_t i = 0; i < sizeof(pkt); i++) pkt[i] = (uint8_t)(0xA0u + i);

    /* B1: Normal async completion (15ms callback latency) */
    sim.mode     = SIM_TX_OK_ASYNC;
    sim.delay_ms = 15u;
    int rc = sim_send_acl(&sim, pkt, sizeof(pkt), 200u);
    TEST_CHECK(rc == HICAR_OK, "Async Bulk OUT completion MUST return HICAR_OK");
    TEST_CHECK(memcmp(sim.dma_buf, pkt, sizeof(pkt)) == 0, "DMA buffer payload must match");
    TEST_CHECK(sim.acl_tx_inflight == 0u && sim.acl_tx_active == 0u && !sim.in_flight,
               "In-flight counters must return to 0 after async completion");

    /* B2: STALL (real QNX st_rc=5/EIO) -> reset_pipe outside lock -> HICAR_ERR_IO -> next packet recovers */
    sim.mode     = SIM_TX_STALL;
    sim.delay_ms = 10u;
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 200u);
    TEST_CHECK(rc == HICAR_ERR_IO && sim.st_rc == 5 && sim.reset_pipe_calls == 1u,
               "STALL (st_rc=5/EIO) MUST call reset_pipe once and return HICAR_ERR_IO");
    sim.mode     = SIM_TX_OK_ASYNC;
    sim.delay_ms = 5u;
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 200u);
    TEST_CHECK(rc == HICAR_OK && sim.acl_tx_inflight == 0u,
               "Subsequent Bulk OUT after STALL reset MUST succeed");

    /* B3: io-usb TIMEOUT callback -> HICAR_ERR_TIMEOUT */
    sim.mode     = SIM_TX_IOUSB_TIMEOUT;
    sim.delay_ms = 15u;
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 200u);
    TEST_CHECK(rc == HICAR_ERR_TIMEOUT && sim.acl_tx_inflight == 0u,
               "io-usb TIMEOUT callback MUST map to HICAR_ERR_TIMEOUT");

    /* B4: Guard timeout + usbd_abort_pipe + callback reclaim (zero UAF) */
    sim.mode     = SIM_TX_HANG_FOR_ABORT;
    sim.delay_ms = 0u;
    uint32_t aborts_before = sim.abort_pipe_calls;
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 40u);
    TEST_CHECK(rc == HICAR_ERR_TIMEOUT && sim.abort_pipe_calls == aborts_before + 1u &&
               sim.acl_tx_inflight == 0u && sim.acl_tx_active == 0u && !sim.in_flight,
               "Guard timeout MUST abort pipe, reclaim URB ownership, and return HICAR_ERR_TIMEOUT");

    /* B5: Submit-time failure -> immediate rollback */
    sim.mode = SIM_TX_SUBMIT_FAIL;
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 200u);
    TEST_CHECK(rc == HICAR_ERR_IO && sim.acl_tx_inflight == 0u && sim.acl_tx_active == 0u && !sim.in_flight,
               "Submit failure MUST roll back in_flight/acl_tx_inflight immediately");

    /* B6: Concurrent hot-unplug detach while sender is blocked waiting on tx_cond:
     *     detach wakes tx_cond, aborts pipe, waits on drain_cond until inflight==0 && active==0,
     *     THEN frees URB/DMA (ZERO UAF, ZERO deadlock, sender returns HICAR_ERR_USB_UNPLUGGED)! */
    sim.mode = SIM_TX_HANG_FOR_ABORT;
    sim_detach_arg_t darg = { &sim, 25u, false };
    sim_thread_t dth;
#ifdef _WIN32
    dth = CreateThread(NULL, 0, sim_detach_worker, &darg, 0, NULL);
    TEST_CHECK(dth != NULL, "detach thread spawn failed");
#else
    TEST_CHECK(pthread_create(&dth, NULL, sim_detach_worker, &darg) == 0, "detach thread spawn failed");
#endif
    rc = sim_send_acl(&sim, pkt, sizeof(pkt), 1000u);
#ifdef _WIN32
    WaitForSingleObject(dth, 3000u);
    CloseHandle(dth);
#else
    (void)pthread_join(dth, NULL);
#endif
    TEST_CHECK(rc == HICAR_ERR_USB_UNPLUGGED,
               "Hot-unplug during Bulk OUT MUST wake sender and return HICAR_ERR_USB_UNPLUGGED");
    TEST_CHECK(darg.drained_cleanly && !sim.urb_alive && !sim.dma_alive && !sim.pipe_open,
               "Detach MUST drain inflight==0 && active==0 before freeing URB/DMA");
    TEST_CHECK(sim.uaf_violations == 0u,
               "ZERO UAF violations permitted across all Bulk OUT + detach interleavings!");

    sim_cond_destroy(&sim.drain_cond);
    sim_cond_destroy(&sim.tx_cond);
    mock_lock_destroy(&sim.lock);
    mock_lock_destroy(&sim.acl_tx_lock);

    /* Part C: Static Full-Repo usbd_io() Source Audit (0 non-EP0 func=NULL regressions!) */
    uint32_t total_usbd_io = 0u;
    uint32_t async_bulk_tx = 0u;
    TEST_CHECK(audit_src_file_usbd_io("src/hicar_bt_dual.c", &total_usbd_io, &async_bulk_tx),
               "src/hicar_bt_dual.c MUST have ZERO non-EP0 usbd_io(func=NULL) calls!");
    TEST_CHECK(audit_src_file_usbd_io("src/hicar_usb_ncm.c", &total_usbd_io, &async_bulk_tx),
               "src/hicar_usb_ncm.c MUST have ZERO non-EP0 usbd_io(func=NULL) calls!");
    TEST_CHECK(total_usbd_io == 5u && async_bulk_tx == 1u,
               "Expected 5 total usbd_io calls (2 EP0 sync + 2 RX async + 1 Bulk OUT async)");
}

/* ============================================================================
 * Test 14: v2.0.5 ICCOA trusted_ids No-PIN Auto-Reconnect & YIELD Scan Silence
 * ============================================================================ */

static void test_v205_iccoa_trusted_ids_reconnect_and_yield_scan(void) {
    const char *hub_file = "build/host/test_bt_hub_v205.port";
    const char *log_file = "build/host/test_bt_dual_v205.log";
    const char *secret_psk = "SecretV205_NoLeak_778899!";
    (void)remove(hub_file);
    (void)remove(log_file);

    TEST_CHECK(hicar_log_init(log_file, HICAR_LOG_DEBUG, false) == HICAR_OK, "v205 log init failed");

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub   = true;
    cfg.hub_udp_port       = 0u;
    cfg.adv_rotation_ms    = 40u;
    cfg.hub_hb_interval_ms = 100u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "v205 init failed");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.hub_udp_bound_port > 0u, "v205 hub UDP bound port");
    TEST_CHECK(st.iccoa_trusted_id_count == 0u, "initial trusted_id_count must be 0");
    TEST_CHECK(mc.scan_enable == 0x02u && st.scan_enable == 0x02u, "initial scan_enable must be 0x02");

    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "v205 client UDP socket failed");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    caddr.sin_port        = 0;
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "v205 client bind failed");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "v205 getsockname failed");
    uint16_t cli_port = ntohs(caddr.sin_port);
#ifdef _WIN32
    DWORD tv = 1000u;
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 1, 0 };
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(st.hub_udp_bound_port);

    char sync_msg[1024];
    char udp_rx[2048];

    /* 1. Sync trusted_ids via iccoa_sync (including duplicate dedup check) */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"%s\",\"bssid\":\"02:00:00:00:00:00\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"aabbccddeeff\",\"car_name\":\"VW_Touareg\",\"pin\":\"123456\","
             "\"trusted_ids\":[\"3a8b9c\",\"peer_two_id\",\"3a8b9c\"]}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    int rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "v205 must receive ack for iccoa_sync with trusted_ids");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.iccoa_trusted_id_count == 2u, "trusted_id_count must deduplicate to 2");

    /* Backward compatibility: iccoa_sync omitting trusted_ids keeps existing list intact */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"%s\",\"bssid\":\"02:00:00:00:00:00\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"aabbccddeeff\",\"car_name\":\"VW_Touareg\",\"pin\":\"123456\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "v205 ack for legacy iccoa_sync without trusted_ids");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.iccoa_trusted_id_count == 2u, "omitted trusted_ids must preserve existing trusted list");

    /* Establish BLE link + MTU 512 */
    const uint16_t le_hdl = 0x0045u;
    uint8_t ev_le[21] = { HICAR_HCI_EVT_LE_META, 19u, HICAR_HCI_LE_SUBEVT_CONN_COMP, 0x00u };
    hicar_wr_le16(ev_le + 4u, le_hdl);
    ev_le[6] = 1u; ev_le[7] = 1u;
    ev_le[8]=0x02; ev_le[9]=0xC2; ev_le[10]=0xC5; ev_le[11]=0xA2; ev_le[12]=0xB4; ev_le[13]=0x62;
    mock_push_evt(&mc, ev_le, sizeof(ev_le));
    drain_engine(ctx);

    uint8_t mtu_req[3] = { HICAR_ATT_OP_EXCHANGE_MTU_REQ, 0x00u, 0x02u };
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, mtu_req, 3u, 27u);
    drain_engine(ctx);
    mock_l2_pdu_t tx;
    while (mock_pop_tx_pdu(&mc, &tx)) {}

    /* Case 1: Paired S26U exact 118-byte no-PIN Write Command (op=0x52, rx_len=0) -> ACCEPT & emit ...9102 Notify! */
    const char *s26u_118 =
        "{\"id\":\"3a8b9c\",\"model\":\"\xE5\xB0\x91\xE9\x9B\xA8 \xE7\x9A\x84 S26 Ultra\","
        "\"name\":\"SamsungAuto_dcd\",\"band\":1,\"mac\":\"62:b4:a2:c5:c2:02\",\"type\":1002}";
    TEST_CHECK(strlen(s26u_118) == 118u, "S26U real-car reconnect JSON must be exact 118 bytes");

    uint8_t wr[384];
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, s26u_118, strlen(s26u_118));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(s26u_118), 27u);
    drain_engine(ctx);

    bool got_ntf = false;
    char ntf_json[512] = { 0 };
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
            size_t n = HICAR_MIN(tx.len - 3u, sizeof(ntf_json) - 1u);
            memcpy(ntf_json, tx.data + 3u, n);
            ntf_json[n] = '\0';
        }
    }
    TEST_CHECK(got_ntf, "Trusted peer no-PIN (rx_len=0, 118B) MUST emit ...9102 Notify");
    TEST_CHECK(strstr(ntf_json, "\"port\":\"57209\"") != NULL &&
               strstr(ntf_json, secret_psk) != NULL,
               "Trusted peer ...9102 Notify payload must contain Server Info");

    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "Trusted peer reconnect MUST forward client_info over UDP");
    udp_rx[rn] = '\0';
    TEST_CHECK(strstr(udp_rx, "\"evt\":\"client_info\"") != NULL &&
               strstr(udp_rx, "\"pin\":\"\"") != NULL &&
               strstr(udp_rx, "\"peer_bt_mac\":\"62:b4:a2:c5:c2:02\"") != NULL,
               "Trusted peer forwarded client_info UDP mismatch");

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.iccoa_trusted_reconnects == 1u && st.iccoa_pin_rejects == 0u,
               "Trusted peer reconnect must increment iccoa_trusted_reconnects without pin rejects");

    /* Case 2: Unpaired stranger id without PIN (rx_len=0) -> MUST REJECT PSK! */
    const char *stranger_nopin =
        "{\"id\":\"stranger_99\",\"model\":\"Unknown\",\"name\":\"Stranger\","
        "\"band\":1,\"mac\":\"aa:bb:cc:dd:ee:01\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, stranger_nopin, strlen(stranger_nopin));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(stranger_nopin), 27u);
    drain_engine(ctx);

    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_ntf = true;
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!got_ntf && st.iccoa_pin_rejects == 1u,
               "Unpaired stranger without PIN MUST be rejected (0 PSK disclosure)");
    TEST_CHECK(!test_sock_has_data(cli, 30u), "Rejected stranger must NOT trigger UDP forward");

    /* Case 2b: Missing both id and PIN -> MUST REJECT PSK! */
    const char *no_id_nopin = "{\"model\":\"NoId\",\"band\":1,\"mac\":\"aa:bb:cc:dd:ee:02\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, no_id_nopin, strlen(no_id_nopin));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(no_id_nopin), 27u);
    drain_engine(ctx);
    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_ntf = true;
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!got_ntf && st.iccoa_pin_rejects == 2u, "Missing id + missing PIN MUST be rejected");

    /* Case 3: Trusted peer id supplying WRONG non-empty PIN "999999" -> MUST STILL REJECT! */
    const char *trusted_wrong_pin =
        "{\"id\":\"3a8b9c\",\"model\":\"S26U\",\"name\":\"SamsungAuto_dcd\","
        "\"pinCodeOrAuthentication\":\"999999\",\"band\":1,\"mac\":\"62:b4:a2:c5:c2:02\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, trusted_wrong_pin, strlen(trusted_wrong_pin));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(trusted_wrong_pin), 27u);
    drain_engine(ctx);

    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_ntf = true;
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!got_ntf && st.iccoa_pin_rejects == 3u,
               "Trusted peer with WRONG non-empty PIN MUST still be rejected!");
    TEST_CHECK(!test_sock_has_data(cli, 30u), "Wrong PIN on trusted peer must NOT forward UDP");

    /* Case 4: First-time pairing with correct PIN "123456" -> MUST PASS! */
    const char *first_pair_ok =
        "{\"id\":\"new_phone_1\",\"model\":\"Galaxy\",\"name\":\"SamsungAuto_new\","
        "\"pinCodeOrAuthentication\":\"123456\",\"band\":1,\"mac\":\"11:22:33:44:55:99\",\"type\":1002}";
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, first_pair_ok, strlen(first_pair_ok));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(first_pair_ok), 27u);
    drain_engine(ctx);

    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF &&
            hicar_rd_le16(tx.data + 1u) == HICAR_GATT_HDL_UNION_TX_VAL) {
            got_ntf = true;
        }
    }
    TEST_CHECK(got_ntf, "First-time pairing with correct PIN 123456 MUST emit ...9102 Notify");
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0 && strstr(udp_rx, "\"pin\":\"123456\"") != NULL,
               "First-time pairing must forward client_info with pin=123456");

    /* Case 5: iccoa_unregister clears trusted_ids -> previously trusted id no-PIN MUST now be rejected! */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_unregister\",\"reply_port\":%u}", (unsigned)cli_port);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    rn = (int)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);
    TEST_CHECK(rn > 0, "v205 must receive ack for iccoa_unregister");

    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.iccoa_trusted_id_count == 0u && !st.iccoa_registered,
               "iccoa_unregister MUST clear trusted_id_count to 0");

    /* Re-send 118B no-PIN reconnect after unregister -> MUST be rejected */
    wr[0] = HICAR_ATT_OP_WRITE_CMD;
    hicar_wr_le16(wr + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
    memcpy(wr + 3u, s26u_118, strlen(s26u_118));
    mock_inject_l2cap_rx(&mc, le_hdl, HICAR_L2CAP_CID_ATT, wr, 3u + strlen(s26u_118), 27u);
    drain_engine(ctx);

    got_ntf = false;
    while (mock_pop_tx_pdu(&mc, &tx)) {
        if (tx.cid == HICAR_L2CAP_CID_ATT && tx.data[0] == HICAR_ATT_OP_HANDLE_VAL_NTF) got_ntf = true;
    }
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(!got_ntf && st.iccoa_pin_rejects == 4u,
               "After iccoa_unregister, former trusted id without PIN MUST be rejected");

    /* Disconnect BLE so ADV state returns to idle for YIELD scan_enable test */
    uint8_t ev_disc[6] = { HICAR_HCI_EVT_DISCONN_COMPLETE, 4u, 0x00u, 0x45u, 0x00u, 0x13u };
    mock_push_evt(&mc, ev_disc, sizeof(ev_disc));
    drain_engine(ctx);

    /* Case 6: YIELD scan_enable toggle (0x02 -> 0x00 -> 0x02) zero-regression with ICCOA BLE ADV */
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_Touareg_5G\",\"psk\":\"%s\",\"bssid\":\"02:00:00:00:00:00\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":5180,"
             "\"car_id\":\"aabbccddeeff\",\"car_name\":\"VW_Touareg\",\"pin\":\"123456\"}",
             (unsigned)cli_port, secret_psk);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0,
                 (const struct sockaddr *)&hub_addr, (int)sizeof(hub_addr));
    hicar_sleep_ms(10u);
    drain_engine(ctx);
    (void)recvfrom(cli, udp_rx, (int)(sizeof(udp_rx) - 1u), 0, NULL, NULL);

    /* YIELD ENTER: pause HiCar 0xFDEE + silence BR/EDR Page Scan (0x00) */
    TEST_CHECK(hicar_bt_dual_set_hicar_adv_paused(ctx, true) == HICAR_OK, "pause HiCar ADV failed");
    TEST_CHECK(hicar_bt_dual_set_scan_enable(ctx, 0x00u) == HICAR_OK, "set_scan_enable(0x00) failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(mc.scan_enable == 0x00u && st.scan_enable == 0x00u,
               "YIELD ENTER MUST silence BR/EDR scan_enable to 0x00");
    TEST_CHECK(mc.adv_enabled && st.active_adv_slot == HICAR_ADV_SLOT_ICCOA,
               "Silencing BR/EDR scan_enable MUST NOT disturb ICCOA 0xFCFB BLE advertising");

    /* YIELD EXIT (not deep_sleep): restore BR/EDR Page Scan (0x02) + resume HiCar 0xFDEE */
    TEST_CHECK(hicar_bt_dual_set_scan_enable(ctx, 0x02u) == HICAR_OK, "set_scan_enable(0x02) failed");
    TEST_CHECK(hicar_bt_dual_set_hicar_adv_paused(ctx, false) == HICAR_OK, "resume HiCar ADV failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(mc.scan_enable == 0x02u && st.scan_enable == 0x02u && mc.adv_enabled,
               "YIELD EXIT MUST restore BR/EDR scan_enable to 0x02 and keep BLE active");

    /* Verify log contents: trusted auto-reconnect INFO + reject WARN + ZERO plaintext PSK! */
    TEST_CHECK(hicar_bt_dual_shutdown(ctx) == HICAR_OK, "v205 shutdown failed");
    hicar_bt_dual_destroy(ctx);
    test_sock_close(cli);
    mock_destroy(&mc);
    hicar_log_close();

    FILE *lfp = fopen(log_file, "rb");
    TEST_CHECK(lfp != NULL, "v205 log file must exist");
    char *lbuf = (char *)calloc(1u, 131072u);
    TEST_CHECK(lbuf != NULL, "v205 log alloc");
    size_t lsz = fread(lbuf, 1u, 131071u, lfp);
    fclose(lfp);
    lbuf[lsz] = '\0';
    TEST_CHECK(strstr(lbuf, secret_psk) == NULL, "PRIVACY VIOLATION: plaintext PSK leaked to v205 log!");
    TEST_CHECK(strstr(lbuf, "ICCOA BLE trusted peer auto-reconnect accepted (att_op=0x52 id=3a8b9c peer=62:b4:a2:c5:c2:02)") != NULL,
               "Missing expected INFO log for trusted peer auto-reconnect");
    TEST_CHECK(strstr(lbuf, "id=stranger_99 peer=aa:bb:cc:dd:ee:01 rx_len=0 trusted=0") != NULL,
               "Missing expected WARN log for stranger rx_len=0 trusted=0");
    TEST_CHECK(strstr(lbuf, "id=3a8b9c peer=62:b4:a2:c5:c2:02 rx_len=6 trusted=1") != NULL,
               "Missing expected WARN log for trusted peer wrong non-empty PIN");
    free(lbuf);
    (void)remove(hub_file);
    (void)remove(log_file);
}

/* ============================================================================
 * Test 15: v2.0.8 Smart Protocol Lock (Pause Switching on Phone Activity),
 *          Idle Equal 2.5s/50ms Rotation, and 0x04 Page Timeout Self-Heal
 * ============================================================================ */
static void test_v208_smart_adv_lock_and_0x04_recovery(void) {
    const char *hub_file = "build/host/test_bt_hub_v208.port";
    (void)remove(hub_file);

    /* 1. Verify v2.0.8 production defaults (2.5s equal rotation, 50-60ms fast ADV, 30s smart lock) */
    hicar_bt_dual_config_t def_cfg;
    hicar_bt_dual_config_init_defaults(&def_cfg);
    TEST_CHECK(def_cfg.adv_rotation_ms == 2500u, "default adv_rotation_ms must be 2500ms");
    TEST_CHECK(def_cfg.adv_interval_min == 0x0050u && def_cfg.adv_interval_max == 0x0060u,
               "default BLE ADV interval must be 50-60ms (0x0050..0x0060)");
    TEST_CHECK(def_cfg.adv_lock_ms == 30000u, "default adv_lock_ms must be 30000ms");

    mock_ctrl_t mc;
    mock_init(&mc, HICAR_RTL_LMP_SUBVER_8761_PATCH, 1u);

    hicar_bt_dual_config_t cfg;
    hicar_bt_dual_config_init_defaults(&cfg);
    cfg.enable_iccoa_hub   = true;
    cfg.hub_udp_port       = 0u;
    cfg.adv_rotation_ms    = 40u;  /* Accelerated for unit test */
    cfg.adv_lock_ms        = 160u; /* Accelerated smart lock window for unit test */
    cfg.hub_hb_interval_ms = 100u;
    snprintf(cfg.hub_port_file, sizeof(cfg.hub_port_file), "%s", hub_file);

    hicar_bt_dual_t *ctx = hicar_bt_dual_create(mock_as_transport(&mc), &cfg, NULL);
    TEST_CHECK(hicar_bt_dual_init(ctx) == HICAR_OK, "v208 init failed");

    hicar_bt_dual_stats_t st;
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.hub_udp_bound_port > 0u, "v208 hub port must be bound");

    /* Register active ICCOA via local UDP Hub so both HiCar 0xFDEE and ICCOA 0xFCFB compete */
    test_sock_t cli = socket(AF_INET, SOCK_DGRAM, 0);
    TEST_CHECK(cli != TEST_INV_SOCK, "v208 udp socket");
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family      = AF_INET;
    caddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    caddr.sin_port        = 0;
    TEST_CHECK(bind(cli, (struct sockaddr *)&caddr, sizeof(caddr)) == 0, "v208 bind");
    socklen_t clen = (socklen_t)sizeof(caddr);
    TEST_CHECK(getsockname(cli, (struct sockaddr *)&caddr, &clen) == 0, "v208 getsockname");
    uint16_t cli_port = ntohs(caddr.sin_port);
    struct sockaddr_in hub_addr;
    memset(&hub_addr, 0, sizeof(hub_addr));
    hub_addr.sin_family      = AF_INET;
    hub_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hub_addr.sin_port        = htons(st.hub_udp_bound_port);

    char sync_msg[512];
    snprintf(sync_msg, sizeof(sync_msg),
             "{\"cmd\":\"iccoa_sync\",\"reply_port\":%u,\"active\":1,\"paused\":0,"
             "\"ssid\":\"VW_WLAN_8777\",\"psk\":\"TestPass99\",\"bssid\":\"10:98:c3:a7:07:ad\","
             "\"ip\":\"10.174.189.1\",\"port\":\"57209\",\"freq\":2462,\"pin\":\"123456\"}",
             (unsigned)cli_port);
    (void)sendto(cli, sync_msg, (int)strlen(sync_msg), 0, (struct sockaddr *)&hub_addr, sizeof(hub_addr));
    hicar_sleep_ms(10u);
    (void)hicar_bt_dual_poll_once(ctx, 20u);

    /* 2. Idle (no phone detected): equal rotation MUST alternate between HICAR and ICCOA */
    bool saw_hicar = false, saw_iccoa = false;
    for (int i = 0; i < 6; i++) {
        hicar_sleep_ms(50u);
        (void)hicar_bt_dual_poll_once(ctx, 10u);
        hicar_bt_dual_get_stats(ctx, &st);
        if (st.active_adv_slot == HICAR_ADV_SLOT_HICAR) saw_hicar = true;
        if (st.active_adv_slot == HICAR_ADV_SLOT_ICCOA) saw_iccoa = true;
    }
    TEST_CHECK(saw_hicar && saw_iccoa && st.adv_rotations >= 2u,
               "Idle state must rotate cleanly between HICAR and ICCOA");

    /* 3. Huawei BR/EDR Connection Request -> MUST lock BLE adv to HICAR and pause switching! */
    uint8_t ev_cr[12] = {
        HICAR_HCI_EVT_CONN_REQUEST, 10u,
        0xC3u, 0x44u, 0xB3u, 0xE3u, 0x57u, 0xA0u,
        0x0Cu, 0x02u, 0x5Au, 0x01u
    };
    mock_push_evt(&mc, ev_cr, sizeof(ev_cr));
    (void)hicar_bt_dual_poll_once(ctx, 20u);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.adv_lock_slot == HICAR_ADV_SLOT_HICAR && st.adv_lock_events >= 1u,
               "BR/EDR Connection Request must lock BLE adv to HICAR");
    uint64_t rot_before = st.adv_rotations;
    for (int i = 0; i < 2; i++) {
        hicar_sleep_ms(45u);
        (void)hicar_bt_dual_poll_once(ctx, 10u);
        hicar_bt_dual_get_stats(ctx, &st);
        TEST_CHECK(st.active_adv_slot == HICAR_ADV_SLOT_HICAR,
                   "During HiCar lock window, BLE adv must NOT flip to ICCOA");
    }
    TEST_CHECK(st.adv_rotations == rot_before, "No rotation allowed during HiCar lock");

    /* 4. Wait for lock expiry -> MUST resume dual-protocol rotation automatically */
    hicar_sleep_ms(120u);
    (void)hicar_bt_dual_poll_once(ctx, 10u);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.adv_lock_slot == HICAR_ADV_SLOT_NONE,
               "Smart lock must expire automatically when phone does not finish connecting");

    /* 5. ICCOA smart lock -> MUST pause switching to HiCar until explicitly cleared */
    TEST_CHECK(hicar_bt_dual_lock_adv_slot(ctx, HICAR_ADV_SLOT_ICCOA, 200u) == HICAR_OK,
               "lock ICCOA failed");
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(st.active_adv_slot == HICAR_ADV_SLOT_ICCOA && st.adv_lock_slot == HICAR_ADV_SLOT_ICCOA,
               "ICCOA lock must immediately pin active slot to ICCOA");
    rot_before = st.adv_rotations;
    for (int i = 0; i < 2; i++) {
        hicar_sleep_ms(50u);
        (void)hicar_bt_dual_poll_once(ctx, 10u);
        hicar_bt_dual_get_stats(ctx, &st);
        TEST_CHECK(st.active_adv_slot == HICAR_ADV_SLOT_ICCOA,
                   "During ICCOA lock window, BLE adv must NOT flip to HiCar");
    }
    TEST_CHECK(st.adv_rotations == rot_before, "No rotation allowed during ICCOA lock");
    TEST_CHECK(hicar_bt_dual_lock_adv_slot(ctx, HICAR_ADV_SLOT_NONE, 0u) == HICAR_OK,
               "unlock failed");

    /* 6. Active reverse-dial fails with 0x04 Page Timeout -> MUST self-heal ScanEnable=0x02 & BLE ADV! */
    const uint8_t peer_mac[6] = { 0xA0u, 0x57u, 0xE3u, 0xB3u, 0x44u, 0xC3u };
    TEST_CHECK(hicar_bt_dual_dial_peer(ctx, peer_mac) == HICAR_OK, "dial_peer failed");
    /* Simulate RTL8761B losing scan/adv state during page timeout */
    mc.scan_enable = 0x00u;
    mc.adv_enabled = false;
    uint8_t ev_cc_04[13] = {
        HICAR_HCI_EVT_CONN_COMPLETE, 11u,
        0x04u, /* Page Timeout */
        0x00u, 0x00u,
        0xC3u, 0x44u, 0xB3u, 0xE3u, 0x57u, 0xA0u,
        0x01u, 0x00u
    };
    mock_push_evt(&mc, ev_cc_04, sizeof(ev_cc_04));
    (void)hicar_bt_dual_poll_once(ctx, 20u);
    hicar_bt_dual_get_stats(ctx, &st);
    TEST_CHECK(mc.scan_enable == 0x02u && mc.adv_enabled,
               "0x04 Page Timeout MUST re-arm BR/EDR Write_Scan_Enable=0x02 and BLE advertising");
    TEST_CHECK(st.br_fail_recoveries >= 1u && st.adv_lock_slot == HICAR_ADV_SLOT_NONE,
               "0x04 recovery must increment br_fail_recoveries and leave adv unlocked for ICCOA");

    TEST_CHECK(hicar_bt_dual_shutdown(ctx) == HICAR_OK, "v208 shutdown failed");
    hicar_bt_dual_destroy(ctx);
    test_sock_close(cli);
    mock_destroy(&mc);
    (void)remove(hub_file);
}

int main(void) {
    printf("=== touareg-hicar v2.0.8 Dual-Mode BT Engine (hicar_bt_dual) Host C11 Suite ===\n");
    RUN_TEST(test_usb_whitelist_and_helpers);
    RUN_TEST(test_hicar_fdee_adv_and_iccoa_json_bytes);
    RUN_TEST(test_cold_boot_epatch_and_warm_boot_skip);
    RUN_TEST(test_passive_bredr_ssp_l2cap_sdp_and_rfcomm_big_json);
    RUN_TEST(test_active_reverse_dial_fe35_and_fe36);
    RUN_TEST(test_hicar_gatt_fe35_and_046a_busy);
    RUN_TEST(test_iccoa_hub_rotation_unionshare_privacy_and_shutdown);
    RUN_TEST(test_contended_usb_startup_takeover_and_scan_persist);
    RUN_TEST(test_le_buffer_size_fallback_and_num_comp_non_interleaved);
    RUN_TEST(test_le_acl_flow_control_9102_notify_7pkts_and_deferred_evts);
    RUN_TEST(test_le_acl_data_buf_overflow_0x1a_and_disconn_abort);
    RUN_TEST(test_v203_le_mask_0x5f_window2_on_pkts8_dle_conn_update_and_ntf_ack);
    RUN_TEST(test_v204_qnx_bulk_tx_async_state_machine_and_usbd_io_audit);
    RUN_TEST(test_v205_iccoa_trusted_ids_reconnect_and_yield_scan);
    RUN_TEST(test_v208_smart_adv_lock_and_0x04_recovery);

    printf("\nSummary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
