/**
 * @file hicar_bt_dual.c
 * @brief Pure C11 Dual-Mode Bluetooth Engine (BR/EDR + BLE) for Realtek RTL8761B (0BDA:8771):
 *        - Native QNX 6.6 USB-HCI driver (libusbdi.so.2, pending_reattach hot-replug)
 *        - Realtek btrtl EPATCH ROM patch loader (0x8761 -> 0x64CD via 0xFC20)
 *        - BR/EDR Classic stack: SSP Just-Works, L2CAP (CID 0x0001), SDP Server & Client
 *          (0xFE35 SCN=5 / 0xFE36 SCN=6), RFCOMM TS 07.10 (CRC-8 FCS, PN credit flow,
 *          auto credit replenishment, 16KB TX queue), active reverse-dial
 *        - Dual-protocol BLE Peripheral: HiCar 0xFDEE (Public MAC) <-> ICCOA 0xFCFB
 *          1.2s rotation, joint GATT table (FE35 + 046A/046C "busy" + UnionShare)
 *        - Shared local UDP :50441 ICCOA proxy + /tmp/touareg_bt_hub.port heartbeat
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

#if defined(__QNX__) || defined(__QNXNTO__)
#include <sys/usbdi.h>
#include <sys/usb100.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hicar_bt_dual.h"
#include "hicar_rtl8761b_fw.h"

#define TAG "BT_DUAL"

/* ============================================================================
 * 1. Cross-Platform Thread, Lock, PID & Non-Blocking UDP Socket Primitives
 * ============================================================================ */

#ifdef _WIN32
typedef CRITICAL_SECTION   bt_mutex_t;
typedef CONDITION_VARIABLE bt_cond_t;
typedef HANDLE             bt_thread_t;
typedef SOCKET             bt_sock_t;
#define BT_INVALID_SOCK    INVALID_SOCKET

static inline void bt_mutex_init(bt_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void bt_mutex_destroy(bt_mutex_t *m) { DeleteCriticalSection(m); }
static inline void bt_mutex_lock(bt_mutex_t *m)    { EnterCriticalSection(m); }
static inline void bt_mutex_unlock(bt_mutex_t *m)  { LeaveCriticalSection(m); }
static HICAR_UNUSED inline void bt_cond_init(bt_cond_t *c)      { InitializeConditionVariable(c); }
static HICAR_UNUSED inline void bt_cond_destroy(bt_cond_t *c)   { (void)c; }
static HICAR_UNUSED inline void bt_cond_signal(bt_cond_t *c)    { WakeConditionVariable(c); }
static HICAR_UNUSED inline void bt_cond_broadcast(bt_cond_t *c) { WakeAllConditionVariable(c); }
static HICAR_UNUSED inline bool bt_cond_timedwait(bt_cond_t *c, bt_mutex_t *m, uint32_t ms) {
    return SleepConditionVariableCS(c, m, (DWORD)ms) != 0;
}

static INIT_ONCE g_bt_wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK bt_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    return TRUE;
}
static void bt_sock_subsystem_init(void) {
    InitOnceExecuteOnce(&g_bt_wsa_once, bt_wsa_init_cb, NULL, NULL);
}
static void bt_sock_close(bt_sock_t s) {
    if (s != BT_INVALID_SOCK) {
        closesocket(s);
    }
}
static int bt_sock_set_nonblock(bt_sock_t s) {
    u_long mode = 1u;
    return (ioctlsocket(s, FIONBIO, &mode) == 0) ? 0 : -1;
}
static unsigned long bt_get_pid(void) {
    return (unsigned long)_getpid();
}
#else
typedef pthread_mutex_t bt_mutex_t;
typedef pthread_cond_t  bt_cond_t;
typedef pthread_t       bt_thread_t;
typedef int             bt_sock_t;
#define BT_INVALID_SOCK (-1)

static inline void bt_mutex_init(bt_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void bt_mutex_destroy(bt_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void bt_mutex_lock(bt_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void bt_mutex_unlock(bt_mutex_t *m)  { pthread_mutex_unlock(m); }
static HICAR_UNUSED inline void bt_cond_init(bt_cond_t *c)      { pthread_cond_init(c, NULL); }
static HICAR_UNUSED inline void bt_cond_destroy(bt_cond_t *c)   { pthread_cond_destroy(c); }
static HICAR_UNUSED inline void bt_cond_signal(bt_cond_t *c)    { pthread_cond_signal(c); }
static HICAR_UNUSED inline void bt_cond_broadcast(bt_cond_t *c) { pthread_cond_broadcast(c); }
static HICAR_UNUSED inline bool bt_cond_timedwait(bt_cond_t *c, bt_mutex_t *m, uint32_t ms) {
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

static void bt_sock_subsystem_init(void) {}
static void bt_sock_close(bt_sock_t s) {
    if (s != BT_INVALID_SOCK) {
        close(s);
    }
}
static int bt_sock_set_nonblock(bt_sock_t s) {
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) flags = 0;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK);
}
static unsigned long bt_get_pid(void) {
    return (unsigned long)getpid();
}
#endif

/* ============================================================================
 * 2. Pure Helpers: USB Whitelist, MAC, EPATCH, ADV/JSON Builders, RFCOMM FCS
 * ============================================================================ */

bool hicar_bt_usb_is_supported_dongle(uint16_t vid, uint16_t pid) {
    /* Strict whitelist: ONLY Realtek RTL8761B family USB BT dongles.
     * NEVER touches Apple (0x05AC), Huawei (0x12D1), Honor (0x339B), Samsung (0x04E8). */
    if (vid != HICAR_BT_USB_VID_REALTEK) {
        return false;
    }
    return pid == HICAR_BT_USB_PID_RTL8761B_8771 ||
           pid == HICAR_BT_USB_PID_RTL8761B_A725 ||
           pid == HICAR_BT_USB_PID_RTL8761B_877B ||
           pid == HICAR_BT_USB_PID_RTL8761B_B85B;
}

bool hicar_bt_usb_is_bt_hci_interface(uint8_t cls, uint8_t sub, uint8_t proto) {
    return cls == HICAR_BT_USB_CLASS_WIRELESS &&
           sub == HICAR_BT_USB_SUBCLASS_RF &&
           proto == HICAR_BT_USB_PROTO_BT;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int hicar_bt_parse_mac_str(const char *str, uint8_t out_msb[6]) {
    if (!str || !out_msb || str[0] == '\0') {
        return HICAR_ERR_INVAL;
    }
    uint8_t tmp[6];
    int nibbles = 0;
    for (const char *p = str; *p; p++) {
        if (*p == ':' || *p == '-' || *p == ' ') {
            continue;
        }
        int v = hex_nibble(*p);
        if (v < 0 || nibbles >= 12) {
            return HICAR_ERR_INVAL;
        }
        if ((nibbles & 1) == 0) {
            tmp[nibbles / 2] = (uint8_t)(v << 4);
        } else {
            tmp[nibbles / 2] = (uint8_t)(tmp[nibbles / 2] | (uint8_t)v);
        }
        nibbles++;
    }
    if (nibbles != 12) {
        return HICAR_ERR_INVAL;
    }
    memcpy(out_msb, tmp, 6u);
    return HICAR_OK;
}

void hicar_bt_format_mac_msb(const uint8_t mac_msb[6], char out[18]) {
    if (!mac_msb || !out) return;
    snprintf(out, 18u, "%02X:%02X:%02X:%02X:%02X:%02X",
             (unsigned)mac_msb[0], (unsigned)mac_msb[1], (unsigned)mac_msb[2],
             (unsigned)mac_msb[3], (unsigned)mac_msb[4], (unsigned)mac_msb[5]);
}

static void mac_lsb_to_msb(const uint8_t lsb[6], uint8_t msb[6]) {
    for (int i = 0; i < 6; i++) {
        msb[i] = lsb[5 - i];
    }
}

static void mac_msb_to_lsb(const uint8_t msb[6], uint8_t lsb[6]) {
    for (int i = 0; i < 6; i++) {
        lsb[i] = msb[5 - i];
    }
}

int hicar_rtl_epatch_select_patch(const uint8_t *fw, size_t fw_len,
                                  uint8_t rom_ver,
                                  hicar_rtl_epatch_info_t *out) {
    static const uint8_t k_magic[8] = { 'R', 'e', 'a', 'l', 't', 'e', 'c', 'h' };
    if (!fw || !out || fw_len < 18u) {
        return HICAR_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (memcmp(fw, k_magic, sizeof(k_magic)) != 0) {
        return HICAR_ERR_PROTO;
    }
    uint32_t tail_sig = hicar_rd_le32(fw + fw_len - 4u);
    if (tail_sig != HICAR_RTL_EPATCH_EXT_SIG_LE32) {
        return HICAR_ERR_CRC;
    }

    uint32_t fw_ver = hicar_rd_le32(fw + 8u);
    uint16_t num_patches = hicar_rd_le16(fw + 12u);
    if (num_patches == 0u || num_patches > 32u) {
        return HICAR_ERR_PROTO;
    }
    size_t table_end = 14u + (size_t)num_patches * 8u;
    if (table_end > fw_len - 4u) {
        return HICAR_ERR_PROTO;
    }

    const uint8_t *chip_ids_p   = fw + 14u;
    const uint8_t *patch_lens_p = chip_ids_p + (size_t)num_patches * 2u;
    const uint8_t *patch_offs_p = patch_lens_p + (size_t)num_patches * 2u;

    /* Parse trailing project_id extension (Linux btrtl.c) */
    size_t pos = fw_len - 4u;
    while (pos > table_end) {
        uint8_t opcode = fw[pos - 1u];
        if (opcode == 0xFFu) break;
        if (pos < 2u) break;
        uint8_t ext_len = fw[pos - 2u];
        if (pos < (size_t)ext_len + 2u || (pos - 2u - ext_len) < table_end) break;
        if (opcode == 0x00u && ext_len >= 1u) {
            out->project_id     = fw[pos - 2u - ext_len];
            out->has_project_id = true;
        }
        pos = pos - 2u - ext_len;
    }

    uint16_t wanted_chip_id = (uint16_t)((uint16_t)rom_ver + 1u);
    for (uint16_t i = 0; i < num_patches; i++) {
        uint16_t cid  = hicar_rd_le16(chip_ids_p + (size_t)i * 2u);
        uint16_t plen = hicar_rd_le16(patch_lens_p + (size_t)i * 2u);
        uint32_t poff = hicar_rd_le32(patch_offs_p + (size_t)i * 4u);
        if (cid == wanted_chip_id) {
            if (plen < 4u || (size_t)poff < table_end ||
                (size_t)poff + (size_t)plen > fw_len - 4u) {
                return HICAR_ERR_PROTO;
            }
            out->fw_version       = fw_ver;
            out->num_patches      = num_patches;
            out->selected_chip_id = cid;
            out->patch_len        = plen;
            out->patch_offset     = poff;
            return HICAR_OK;
        }
    }
    return HICAR_ERR_NOT_FOUND;
}

int hicar_rtl_epatch_build_payload(const uint8_t *fw, size_t fw_len,
                                   uint8_t rom_ver,
                                   const uint8_t *cfg, size_t cfg_len,
                                   uint8_t **out_buf, size_t *out_len,
                                   uint32_t *out_fw_ver) {
    if (!fw || !out_buf || !out_len || (cfg_len > 0u && !cfg)) {
        return HICAR_ERR_INVAL;
    }
    *out_buf = NULL;
    *out_len = 0u;

    hicar_rtl_epatch_info_t info;
    int rc = hicar_rtl_epatch_select_patch(fw, fw_len, rom_ver, &info);
    if (rc != HICAR_OK) {
        return rc;
    }

    size_t total_len = (size_t)info.patch_len + cfg_len;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) {
        return HICAR_ERR_NOMEM;
    }
    memcpy(buf, fw + info.patch_offset, info.patch_len);
    hicar_wr_le32(buf + info.patch_len - 4u, info.fw_version);
    if (cfg_len > 0u) {
        memcpy(buf + info.patch_len, cfg, cfg_len);
    }
    *out_buf = buf;
    *out_len = total_len;
    if (out_fw_ver) {
        *out_fw_ver = info.fw_version;
    }
    return HICAR_OK;
}

/* Huawei HiCar 0xFDEE ADV_IND builder (18 bytes total <= 31B):
 *   02 01 02
 *   0E 16 EE FD  01 01 01  03 <m0> <m1> <m2>  04 <sub1>  10 <seq> */
int hicar_bt_build_hicar_adv_data(const uint8_t model_id[3],
                                  uint8_t sub_model_id,
                                  uint8_t seq,
                                  uint8_t out_data[31],
                                  uint8_t *out_len) {
    if (!model_id || !out_data || !out_len) {
        return HICAR_ERR_INVAL;
    }
    memset(out_data, 0, 31u);
    size_t pos = 0u;

    /* AD Struct 1: Flags = 0x02 (LE General Discoverable; DO NOT set BR/EDR Not Supported!) */
    out_data[pos++] = 0x02u;
    out_data[pos++] = 0x01u;
    out_data[pos++] = 0x02u;

    /* AD Struct 2: Service Data - 16-bit UUID 0xFDEE (wire order EE FD) + 11B payload */
    out_data[pos++] = 0x0Eu; /* 1 (type) + 2 (UUID) + 11 (payload) = 14 */
    out_data[pos++] = 0x16u;
    hicar_wr_le16(out_data + pos, HICAR_BLE_ADV_UUID_HICAR); /* EE FD */
    pos += 2u;

    out_data[pos++] = 0x01u;
    out_data[pos++] = 0x01u;
    out_data[pos++] = 0x01u;
    out_data[pos++] = 0x03u;
    out_data[pos++] = model_id[0];
    out_data[pos++] = model_id[1];
    out_data[pos++] = model_id[2];
    out_data[pos++] = 0x04u;
    out_data[pos++] = sub_model_id;
    out_data[pos++] = 0x10u;
    out_data[pos++] = seq;

    *out_len = (uint8_t)pos; /* 18 bytes */
    return HICAR_OK;
}

static int hicar_bt_build_hicar_scan_rsp_data(const char *local_name,
                                              int8_t tx_power_dbm,
                                              uint8_t out_data[31],
                                              uint8_t *out_len) {
    memset(out_data, 0, 31u);
    const char *nm = (local_name && local_name[0] != '\0') ? local_name : "VW_Touareg";
    size_t nlen = strlen(nm);
    if (nlen > 24u) nlen = 24u;
    size_t pos = 0u;

    out_data[pos++] = (uint8_t)(1u + nlen);
    out_data[pos++] = 0x09u; /* Complete Local Name */
    memcpy(out_data + pos, nm, nlen);
    pos += nlen;

    out_data[pos++] = 0x02u;
    out_data[pos++] = 0x0Au; /* TX Power Level */
    out_data[pos++] = (uint8_t)tx_power_dbm;

    *out_len = (uint8_t)pos;
    return HICAR_OK;
}

int hicar_bt_build_iccoa_adv_data(const uint8_t car_id_6b[6],
                                  uint8_t serial,
                                  int8_t rssi_threshold,
                                  uint8_t out_data[31],
                                  uint8_t *out_len) {
    if (!car_id_6b || !out_data || !out_len) {
        return HICAR_ERR_INVAL;
    }
    memset(out_data, 0, 31u);
    size_t pos = 0u;

    /* AD Struct 1: Flags 0x06 */
    out_data[pos++] = 0x02u;
    out_data[pos++] = 0x01u;
    out_data[pos++] = 0x06u;

    /* AD Struct 2: Complete 16-bit Service UUID 0xFCFB */
    out_data[pos++] = 0x03u;
    out_data[pos++] = 0x03u;
    hicar_wr_le16(out_data + pos, HICAR_ICCOA_ADV_UUID);
    pos += 2u;

    /* AD Struct 3: Service Data UUID 0x0001 + 16B ICCOA v1.5 payload */
    out_data[pos++] = (uint8_t)(1u + 2u + 16u);
    out_data[pos++] = 0x16u;
    hicar_wr_le16(out_data + pos, HICAR_ICCOA_ADV_UUID_SVC_1);
    pos += 2u;

    out_data[pos++] = 1u; /* major */
    out_data[pos++] = 5u; /* minor */
    out_data[pos++] = serial;
    memcpy(out_data + pos, car_id_6b, 6u);
    pos += 6u;
    /* vendor_id(2) + product_id(2) + vendor_data(2) = zeros */
    pos += 6u;
    out_data[pos++] = (uint8_t)rssi_threshold;

    *out_len = (uint8_t)pos; /* 27 bytes */
    return HICAR_OK;
}

int hicar_bt_build_iccoa_scan_rsp_data(const char *car_name,
                                       int8_t tx_power_dbm,
                                       uint8_t out_data[31],
                                       uint8_t *out_len) {
    if (!out_data || !out_len) {
        return HICAR_ERR_INVAL;
    }
    memset(out_data, 0, 31u);
    const char *name = (car_name && car_name[0] != '\0') ? car_name : "VW_Touareg";
    size_t nlen = strlen(name);
    if (nlen > 16u) nlen = 16u;

    size_t pos = 0u;
    out_data[pos++] = (uint8_t)(1u + 2u + 16u);
    out_data[pos++] = 0x16u;
    hicar_wr_le16(out_data + pos, HICAR_ICCOA_ADV_UUID_SVC_2);
    pos += 2u;
    memcpy(out_data + pos, name, nlen);
    pos += 16u;

    out_data[pos++] = 0x02u;
    out_data[pos++] = 0x0Au;
    out_data[pos++] = (uint8_t)tx_power_dbm;

    *out_len = (uint8_t)pos; /* 23 bytes */
    return HICAR_OK;
}

/* Minimal zero-dependency JSON builder & safe scanner */
static int json_append_raw(char *dst, size_t cap, size_t *pos, const char *s) {
    size_t slen = strlen(s);
    if (*pos + slen >= cap) {
        return HICAR_ERR_OVERFLOW;
    }
    memcpy(dst + *pos, s, slen);
    *pos += slen;
    dst[*pos] = '\0';
    return HICAR_OK;
}

static int json_append_escaped_str_n(char *dst, size_t cap, size_t *pos, const char *s, size_t len) {
    if (json_append_raw(dst, cap, pos, "\"") != HICAR_OK) {
        return HICAR_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        char tmp[8];
        if (ch == '"' || ch == '\\') {
            tmp[0] = '\\'; tmp[1] = (char)ch; tmp[2] = '\0';
        } else if (ch == '\n') {
            tmp[0] = '\\'; tmp[1] = 'n'; tmp[2] = '\0';
        } else if (ch == '\r') {
            tmp[0] = '\\'; tmp[1] = 'r'; tmp[2] = '\0';
        } else if (ch == '\t') {
            tmp[0] = '\\'; tmp[1] = 't'; tmp[2] = '\0';
        } else if (ch < 0x20u) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", (unsigned)ch);
        } else {
            tmp[0] = (char)ch; tmp[1] = '\0';
        }
        if (json_append_raw(dst, cap, pos, tmp) != HICAR_OK) {
            return HICAR_ERR_OVERFLOW;
        }
    }
    return json_append_raw(dst, cap, pos, "\"");
}

static int json_append_escaped_str(char *dst, size_t cap, size_t *pos, const char *s) {
    if (!s) s = "";
    return json_append_escaped_str_n(dst, cap, pos, s, strlen(s));
}

int hicar_bt_build_iccoa_server_info_json(const hicar_iccoa_proxy_creds_t *creds,
                                          char *out_json,
                                          size_t out_cap) {
    if (!creds || !out_json || out_cap < 32u) {
        return HICAR_ERR_INVAL;
    }
    const char *name  = (creds->car_name[0] != '\0') ? creds->car_name : "VW_Touareg";
    const char *ssid  = creds->ssid;
    const char *psk   = creds->psk;
    /* Samsung S26U skips setBssid() ONLY for "" or "02:00:00:00:00:00" (all-zero fails!) */
    const char *bssid = (creds->bssid[0] != '\0' && strcmp(creds->bssid, "00:00:00:00:00:00") != 0)
                        ? creds->bssid
                        : "02:00:00:00:00:00";
    uint16_t freq     = creds->freq_mhz ? creds->freq_mhz : 5180u;
    uint16_t port     = creds->port ? creds->port : HICAR_ICCOA_DEFAULT_PORT;
    int32_t wifi_type = creds->wifi_type ? creds->wifi_type : HICAR_ICCOA_WIFI_TYPE_SOFTAP;

    char num_buf[64];
    size_t pos = 0u;
    out_json[0] = '\0';

    if (json_append_raw(out_json, out_cap, &pos, "{\"name\":") != HICAR_OK ||
        json_append_escaped_str(out_json, out_cap, &pos, name) != HICAR_OK ||
        json_append_raw(out_json, out_cap, &pos, ",\"ssid\":") != HICAR_OK ||
        json_append_escaped_str(out_json, out_cap, &pos, ssid) != HICAR_OK ||
        json_append_raw(out_json, out_cap, &pos, ",\"psk\":") != HICAR_OK ||
        json_append_escaped_str(out_json, out_cap, &pos, psk) != HICAR_OK ||
        json_append_raw(out_json, out_cap, &pos, ",\"mac\":") != HICAR_OK ||
        json_append_escaped_str(out_json, out_cap, &pos, bssid) != HICAR_OK) {
        return HICAR_ERR_OVERFLOW;
    }
    if (creds->ip[0] != '\0') {
        if (json_append_raw(out_json, out_cap, &pos, ",\"ipAddress\":") != HICAR_OK ||
            json_append_escaped_str(out_json, out_cap, &pos, creds->ip) != HICAR_OK) {
            return HICAR_ERR_OVERFLOW;
        }
    }
    snprintf(num_buf, sizeof(num_buf), ",\"freq\":%u,\"port\":\"%u\",\"type\":%d}",
             (unsigned)freq, (unsigned)port, (int)wifi_type);
    if (json_append_raw(out_json, out_cap, &pos, num_buf) != HICAR_OK) {
        return HICAR_ERR_OVERFLOW;
    }
    return (int)pos;
}

static void json_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) {
        (*pos)++;
    }
}

static int json_read_string(const char *s, size_t len, size_t *pos,
                            char *out, size_t out_cap) {
    if (*pos >= len || s[*pos] != '"') {
        return HICAR_ERR_PROTO;
    }
    (*pos)++;
    size_t w = 0u;
    while (*pos < len) {
        char c = s[(*pos)++];
        if (c == '"') {
            if (out && out_cap > 0u) out[w] = '\0';
            return HICAR_OK;
        }
        if (c == '\\') {
            if (*pos >= len) return HICAR_ERR_PROTO;
            char e = s[(*pos)++];
            char dec = e;
            if (e == '"' || e == '\\' || e == '/') dec = e;
            else if (e == 'n') dec = '\n';
            else if (e == 'r') dec = '\r';
            else if (e == 't') dec = '\t';
            else if (e == 'b') dec = '\b';
            else if (e == 'f') dec = '\f';
            else if (e == 'u' && (*pos + 4u) <= len) {
                int h0 = hex_nibble(s[*pos]);
                int h1 = hex_nibble(s[*pos + 1u]);
                int h2 = hex_nibble(s[*pos + 2u]);
                int h3 = hex_nibble(s[*pos + 3u]);
                if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                    uint32_t cp = (uint32_t)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                    *pos += 4u;
                    dec = (cp < 0x80u) ? (char)cp : '?';
                }
            }
            if (out && out_cap > 0u && (w + 1u) < out_cap) out[w++] = dec;
        } else {
            if (out && out_cap > 0u && (w + 1u) < out_cap) out[w++] = c;
        }
    }
    return HICAR_ERR_PROTO;
}

static int json_skip_value(const char *s, size_t len, size_t *pos, int depth) {
    if (depth > 16) return HICAR_ERR_PROTO;
    json_skip_ws(s, len, pos);
    if (*pos >= len) return HICAR_ERR_PROTO;
    char c = s[*pos];
    if (c == '"') return json_read_string(s, len, pos, NULL, 0u);
    if (c == '{' || c == '[') {
        char open_ch = c, close_ch = (c == '{') ? '}' : ']';
        (*pos)++;
        int nesting = 1;
        while (*pos < len && nesting > 0) {
            char cur = s[*pos];
            if (cur == '"') {
                if (json_read_string(s, len, pos, NULL, 0u) != HICAR_OK) return HICAR_ERR_PROTO;
                continue;
            }
            if (cur == open_ch) nesting++;
            else if (cur == close_ch) nesting--;
            (*pos)++;
        }
        return (nesting == 0) ? HICAR_OK : HICAR_ERR_PROTO;
    }
    while (*pos < len && s[*pos] != ',' && s[*pos] != '}' && s[*pos] != ']' &&
           s[*pos] != ' ' && s[*pos] != '\t' && s[*pos] != '\r' && s[*pos] != '\n') {
        (*pos)++;
    }
    return HICAR_OK;
}

static int json_read_int(const char *s, size_t len, size_t *pos, int32_t *out_val) {
    json_skip_ws(s, len, pos);
    if (*pos >= len) return HICAR_ERR_PROTO;
    char buf[32];
    if (s[*pos] == '"') {
        if (json_read_string(s, len, pos, buf, sizeof(buf)) != HICAR_OK) return HICAR_ERR_PROTO;
        *out_val = (int32_t)strtol(buf, NULL, 10);
        return HICAR_OK;
    }
    size_t start = *pos;
    if (s[*pos] == '-' || s[*pos] == '+') (*pos)++;
    while (*pos < len && isdigit((unsigned char)s[*pos])) (*pos)++;
    size_t n = *pos - start;
    if (n == 0u || n >= sizeof(buf)) return HICAR_ERR_PROTO;
    memcpy(buf, s + start, n);
    buf[n] = '\0';
    *out_val = (int32_t)strtol(buf, NULL, 10);
    return HICAR_OK;
}

static int json_read_bool_or_int(const char *s, size_t len, size_t *pos, int32_t *out_val) {
    json_skip_ws(s, len, pos);
    if (*pos >= len) return HICAR_ERR_PROTO;
    if (*pos + 4u <= len && memcmp(s + *pos, "true", 4u) == 0) {
        *pos += 4u;
        if (out_val) *out_val = 1;
        return HICAR_OK;
    }
    if (*pos + 5u <= len && memcmp(s + *pos, "false", 5u) == 0) {
        *pos += 5u;
        if (out_val) *out_val = 0;
        return HICAR_OK;
    }
    return json_read_int(s, len, pos, out_val);
}

/* Standard 3GPP TS 07.10 / Bluetooth RFCOMM CRC-8 table (reversed poly 0xE0) */
static const uint8_t k_rfcomm_crc_table[256] = {
    0x00, 0x91, 0xE3, 0x72, 0x07, 0x96, 0xE4, 0x75, 0x0E, 0x9F, 0xED, 0x7C, 0x09, 0x98, 0xEA, 0x7B,
    0x1C, 0x8D, 0xFF, 0x6E, 0x1B, 0x8A, 0xF8, 0x69, 0x12, 0x83, 0xF1, 0x60, 0x15, 0x84, 0xF6, 0x67,
    0x38, 0xA9, 0xDB, 0x4A, 0x3F, 0xAE, 0xDC, 0x4D, 0x36, 0xA7, 0xD5, 0x44, 0x31, 0xA0, 0xD2, 0x43,
    0x24, 0xB5, 0xC7, 0x56, 0x23, 0xB2, 0xC0, 0x51, 0x2A, 0xBB, 0xC9, 0x58, 0x2D, 0xBC, 0xCE, 0x5F,
    0x70, 0xE1, 0x93, 0x02, 0x77, 0xE6, 0x94, 0x05, 0x7E, 0xEF, 0x9D, 0x0C, 0x79, 0xE8, 0x9A, 0x0B,
    0x6C, 0xFD, 0x8F, 0x1E, 0x6B, 0xFA, 0x88, 0x19, 0x62, 0xF3, 0x81, 0x10, 0x65, 0xF4, 0x86, 0x17,
    0x48, 0xD9, 0xAB, 0x3A, 0x4F, 0xDE, 0xAC, 0x3D, 0x46, 0xD7, 0xA5, 0x34, 0x41, 0xD0, 0xA2, 0x33,
    0x54, 0xC5, 0xB7, 0x26, 0x53, 0xC2, 0xB0, 0x21, 0x5A, 0xCB, 0xB9, 0x28, 0x5D, 0xCC, 0xBE, 0x2F,
    0xE0, 0x71, 0x03, 0x92, 0xE7, 0x76, 0x04, 0x95, 0xEE, 0x7F, 0x0D, 0x9C, 0xE9, 0x78, 0x0A, 0x9B,
    0xFC, 0x6D, 0x1F, 0x8E, 0xFB, 0x6A, 0x18, 0x89, 0xF2, 0x63, 0x11, 0x80, 0xF5, 0x64, 0x16, 0x87,
    0xD8, 0x49, 0x3B, 0xAA, 0xDF, 0x4E, 0x3C, 0xAD, 0xD6, 0x47, 0x35, 0xA4, 0xD1, 0x40, 0x32, 0xA3,
    0xC4, 0x55, 0x27, 0xB6, 0xC3, 0x52, 0x20, 0xB1, 0xCA, 0x5B, 0x29, 0xB8, 0xCD, 0x5C, 0x2E, 0xBF,
    0x90, 0x01, 0x73, 0xE2, 0x97, 0x06, 0x74, 0xE5, 0x9E, 0x0F, 0x7D, 0xEC, 0x99, 0x08, 0x7A, 0xEB,
    0x8C, 0x1D, 0x6F, 0xFE, 0x8B, 0x1A, 0x68, 0xF9, 0x82, 0x13, 0x61, 0xF0, 0x85, 0x14, 0x66, 0xF7,
    0xA8, 0x39, 0x4B, 0xDA, 0xAF, 0x3E, 0x4C, 0xDD, 0xA6, 0x37, 0x45, 0xD4, 0xA1, 0x30, 0x42, 0xD3,
    0xB4, 0x25, 0x57, 0xC6, 0xB3, 0x22, 0x50, 0xC1, 0xBA, 0x2B, 0x59, 0xC8, 0xBD, 0x2C, 0x5E, 0xCF
};

uint8_t hicar_rfcomm_calc_fcs(const uint8_t *data, size_t len) {
    uint8_t fcs = 0xFFu;
    for (size_t i = 0; i < len; i++) {
        fcs = k_rfcomm_crc_table[fcs ^ data[i]];
    }
    return (uint8_t)(0xFFu - fcs);
}

bool hicar_rfcomm_check_fcs(const uint8_t *data, size_t len, uint8_t rx_fcs) {
    uint8_t fcs = 0xFFu;
    for (size_t i = 0; i < len; i++) {
        fcs = k_rfcomm_crc_table[fcs ^ data[i]];
    }
    fcs = k_rfcomm_crc_table[fcs ^ rx_fcs];
    return fcs == 0xCFu;
}

void hicar_bt_dual_config_init_defaults(hicar_bt_dual_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->local_name, sizeof(cfg->local_name), "VW_Touareg");
    cfg->class_of_device        = 0x200408u;
    cfg->page_timeout           = 0x2000u;
    cfg->scan_enable            = HICAR_BT_SCAN_PAGE_ONLY; /* 0x02 non-discoverable */

    cfg->model_id[0]            = 0x00u;
    cfg->model_id[1]            = 0x04u;
    cfg->model_id[2]            = 0x0Au;
    cfg->sub_model_id           = 0x04u;
    cfg->hicar_adv_seq          = 0x01u;
    cfg->adv_interval_min       = 0x0050u; /* 50 ms (v2.0.8 fast discovery for both HiCar & ICCOA) */
    cfg->adv_interval_max       = 0x0060u; /* 60 ms */
    cfg->adv_rotation_ms        = HICAR_BT_ADV_ROTATION_DEFAULT_MS; /* 2500 ms equal idle rotation */
    cfg->start_hicar_adv_paused = false;
    cfg->cmd_timeout_ms         = 2000u;

    snprintf(cfg->fw_override_path, sizeof(cfg->fw_override_path), "%s",
             HICAR_RTL8761B_FW_OVERRIDE_PATH);
    snprintf(cfg->cfg_override_path, sizeof(cfg->cfg_override_path), "%s",
             HICAR_RTL8761B_CFG_OVERRIDE_PATH);

    cfg->enable_iccoa_hub       = true;
    cfg->hub_udp_port           = HICAR_BT_HUB_DEFAULT_PORT;
    snprintf(cfg->hub_port_file, sizeof(cfg->hub_port_file), "%s",
             HICAR_BT_HUB_DEFAULT_PORT_FILE);
    cfg->hub_hb_interval_ms     = HICAR_BT_HUB_DEFAULT_HB_MS;
    cfg->iccoa_sync_timeout_ms  = HICAR_BT_ICCOA_TIMEOUT_MS;
    cfg->adv_lock_ms            = HICAR_BT_ADV_LOCK_DEFAULT_MS; /* 30000 ms smart lock */
}

/* Portable QNX 6.6 Bulk OUT URB completion classification (used on QNX & host tests).
 * QNX 6.6 libusbdi.so.2!usbdi_status_errno maps USBD_STATUS_STALL (0x02000004) to EIO (5),
 * NEVER EOK (0), so STALL must be tested directly on status bits while rejecting INPROG (0). */
bool hicar_bt_qnx_bulk_tx_need_reset_pipe(int st_rc, uint32_t status) {
    (void)st_rc;
    return ((status & HICAR_USBD_URB_STATUS_MASK) != HICAR_USBD_STATUS_INPROG &&
            (status & HICAR_USBD_USB_STATUS_MASK) == HICAR_USBD_STATUS_STALL);
}

void hicar_bt_qnx_bulk_tx_eval(bool completed,
                               int st_rc,
                               uint32_t status,
                               uint32_t xfer_len,
                               uint32_t req_len,
                               bool attached,
                               bool guard_timed_out,
                               hicar_bt_bulk_tx_eval_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    uint32_t urb_st = status & HICAR_USBD_URB_STATUS_MASK;
    uint32_t usb_st = status & HICAR_USBD_USB_STATUS_MASK;
    bool is_timeout  = ((urb_st & HICAR_USBD_STATUS_TIMEOUT) != 0u);
    bool is_aborted  = ((urb_st & HICAR_USBD_STATUS_ABORTED) != 0u);
    bool is_noanswer = (usb_st == HICAR_USBD_STATUS_DEV_NOANSWER);
    bool is_stall    = hicar_bt_qnx_bulk_tx_need_reset_pipe(st_rc, status);

    out->urb_st      = urb_st;
    out->usb_st      = usb_st;
    out->is_timeout  = is_timeout || guard_timed_out;
    out->is_aborted  = is_aborted;
    out->is_noanswer = is_noanswer;
    out->is_stall    = is_stall;

    /* Strict QNX libusbdi Bulk OUT completion criterion (aligned with iccoa_usb_aoa.c):
     * callback completed, usbd_urb_status == EOK (0), URB status == USBD_STATUS_CMP,
     * USB status == 0, and exact xfer_len == req_len (> 0). */
    if (completed && st_rc == 0 &&
        urb_st == HICAR_USBD_STATUS_CMP &&
        usb_st == 0u &&
        req_len > 0u && xfer_len == req_len) {
        out->is_ok = true;
        out->rc    = HICAR_OK;
        return;
    }

    if (is_noanswer || !attached) {
        out->rc = HICAR_ERR_USB_UNPLUGGED;
    } else if (is_timeout || guard_timed_out) {
        out->rc = HICAR_ERR_TIMEOUT;
    } else {
        out->rc = HICAR_ERR_IO;
    }
}

/* ============================================================================
 * 3. Native QNX 6.6 USB-HCI Driver (/lib/libusbdi.so.2, Class 0xE0/0x01/0x01)
 * ============================================================================ */

#if defined(__QNX__) || defined(__QNXNTO__)

_Static_assert(EOK == 0, "QNX EOK must be 0");
_Static_assert(USBD_URB_STATUS_MASK == HICAR_USBD_URB_STATUS_MASK, "USBD_URB_STATUS_MASK mismatch");
_Static_assert(USBD_USB_STATUS_MASK == HICAR_USBD_USB_STATUS_MASK, "USBD_USB_STATUS_MASK mismatch");
_Static_assert(USBD_STATUS_INPROG == HICAR_USBD_STATUS_INPROG, "USBD_STATUS_INPROG mismatch");
_Static_assert(USBD_STATUS_CMP == HICAR_USBD_STATUS_CMP, "USBD_STATUS_CMP mismatch");
_Static_assert(USBD_STATUS_CMP_ERR == HICAR_USBD_STATUS_CMP_ERR, "USBD_STATUS_CMP_ERR mismatch");
_Static_assert(USBD_STATUS_TIMEOUT == HICAR_USBD_STATUS_TIMEOUT, "USBD_STATUS_TIMEOUT mismatch");
_Static_assert(USBD_STATUS_ABORTED == HICAR_USBD_STATUS_ABORTED, "USBD_STATUS_ABORTED mismatch");
_Static_assert(USBD_STATUS_STALL == HICAR_USBD_STATUS_STALL, "USBD_STATUS_STALL mismatch");
_Static_assert(USBD_STATUS_DEV_NOANSWER == HICAR_USBD_STATUS_DEV_NOANSWER, "USBD_STATUS_DEV_NOANSWER mismatch");

#define QNX_BT_EVT_Q_CAP       64u
#define QNX_BT_EVT_MAX_LEN     260u
#define QNX_BT_ACL_Q_CAP       64u
#define QNX_BT_ACL_MAX_LEN     1036u
#define QNX_BT_INTR_URBS       2u
#define QNX_BT_INTR_BUF_SIZE   512u
#define QNX_BT_BULK_RX_URBS    4u
#define QNX_BT_BULK_RX_SIZE    1036u
#define QNX_BT_CTRL_DMA_SIZE   512u
#define QNX_BT_TX_DMA_SIZE     2048u /* Covers 4 + br_mtu and 4 + le_mtu with margin */

typedef struct qnx_bt_evt_pkt {
    uint16_t len;
    uint8_t  data[QNX_BT_EVT_MAX_LEN];
} qnx_bt_evt_pkt_t;

typedef struct qnx_bt_acl_pkt {
    uint16_t len;
    uint8_t  data[QNX_BT_ACL_MAX_LEN];
} qnx_bt_acl_pkt_t;

typedef struct qnx_bt_urb_slot {
    struct hicar_bt_usb *owner;
    struct usbd_urb     *urb;
    uint8_t             *dma_buf;
    size_t               buf_size;
    bool                 in_flight;
    bool                 done;
    int                  st_rc;
    uint32_t             status;
    uint32_t             xfer_len;
} qnx_bt_urb_slot_t;

struct hicar_bt_usb {
    bt_mutex_t              lock;
    bt_mutex_t              ep0_lock;
    bt_mutex_t              acl_tx_lock;
    bt_cond_t               rx_cond;
    bt_cond_t               tx_cond;
    bt_cond_t               ready_cond;
    bt_cond_t               drain_cond;
    bt_cond_t               detach_cond;

    bt_thread_t             detach_thread;
    bool                    detach_thread_started;

    struct usbd_connection *conn;
    bool                    running;
    bool                    stopping;
    bool                    closing;
    bool                    detach_pending;
    bool                    attached;
    bool                    pending_reattach;
    usbd_device_instance_t  pending_inst;
    bool                    attach_retry_pending;
    usbd_device_instance_t  contended_inst;

    struct usbd_device     *dev;
    usbd_device_instance_t  dev_inst;
    struct usbd_pipe       *pipe_ep0;
    struct usbd_pipe       *pipe_intr_in;
    struct usbd_pipe       *pipe_bulk_in;
    struct usbd_pipe       *pipe_bulk_out;

    uint8_t                *ep0_dma;
    uint32_t                ep0_inflight;
    qnx_bt_urb_slot_t       acl_tx_slot;
    uint32_t                acl_tx_inflight;
    uint32_t                acl_tx_active;

    qnx_bt_urb_slot_t       intr_slots[QNX_BT_INTR_URBS];
    qnx_bt_urb_slot_t       bulk_rx_slots[QNX_BT_BULK_RX_URBS];
    uint32_t                intr_inflight;
    uint32_t                bulk_rx_inflight;

    uint8_t                 evt_reasm[QNX_BT_EVT_MAX_LEN * 2u];
    size_t                  evt_reasm_len;
    qnx_bt_evt_pkt_t        evt_q[QNX_BT_EVT_Q_CAP];
    uint32_t                evt_head, evt_tail, evt_count;

    uint8_t                 acl_reasm[QNX_BT_ACL_MAX_LEN * 2u];
    size_t                  acl_reasm_len;
    qnx_bt_acl_pkt_t        acl_q[QNX_BT_ACL_Q_CAP];
    uint32_t                acl_head, acl_tail, acl_count;
};

static struct hicar_bt_usb *g_qnx_bt_usb = NULL;

static inline bool qnx_bt_all_inflight_zero_locked(const struct hicar_bt_usb *u) {
    return u->intr_inflight == 0u &&
           u->bulk_rx_inflight == 0u &&
           u->ep0_inflight == 0u &&
           u->acl_tx_inflight == 0u &&
           u->acl_tx_active == 0u;
}

static bool qnx_bt_urb_is_cmp(int st_rc, uint32_t st, uint32_t xlen, size_t max_len,
                              bool *out_fatal, bool *out_stall) {
    uint32_t urb_st = st & USBD_URB_STATUS_MASK;
    uint32_t usb_st = st & USBD_USB_STATUS_MASK;
    bool is_aborted  = ((urb_st & USBD_STATUS_ABORTED) != 0u);
    bool is_noanswer = ((urb_st & USBD_STATUS_DEV_NOANSWER) != 0u) ||
                       (usb_st == USBD_STATUS_DEV_NOANSWER);
    if (out_fatal) *out_fatal = (is_aborted || is_noanswer);
    if (out_stall) *out_stall = (usb_st == USBD_STATUS_STALL);
    return (st_rc == EOK && urb_st == USBD_STATUS_CMP && usb_st == 0u &&
            xlen > 0u && (size_t)xlen <= max_len);
}

static void qnx_bt_push_evt_locked(struct hicar_bt_usb *u, const uint8_t *data, size_t len) {
    if (len == 0u || len > QNX_BT_EVT_MAX_LEN) return;
    if (u->evt_count >= QNX_BT_EVT_Q_CAP) {
        u->evt_head = (u->evt_head + 1u) % QNX_BT_EVT_Q_CAP;
        u->evt_count--;
    }
    qnx_bt_evt_pkt_t *slot = &u->evt_q[u->evt_tail];
    slot->len = (uint16_t)len;
    memcpy(slot->data, data, len);
    u->evt_tail = (u->evt_tail + 1u) % QNX_BT_EVT_Q_CAP;
    u->evt_count++;
    bt_cond_broadcast(&u->rx_cond);
}

static void qnx_bt_feed_evt_bytes_locked(struct hicar_bt_usb *u, const uint8_t *src, size_t len) {
    if (len > sizeof(u->evt_reasm) - u->evt_reasm_len) {
        u->evt_reasm_len = 0u;
        if (len > sizeof(u->evt_reasm)) return;
    }
    memcpy(u->evt_reasm + u->evt_reasm_len, src, len);
    u->evt_reasm_len += len;
    while (u->evt_reasm_len >= 2u) {
        size_t need = 2u + (size_t)u->evt_reasm[1];
        if (need > QNX_BT_EVT_MAX_LEN) {
            u->evt_reasm_len = 0u;
            break;
        }
        if (u->evt_reasm_len < need) break;
        qnx_bt_push_evt_locked(u, u->evt_reasm, need);
        size_t rem = u->evt_reasm_len - need;
        if (rem > 0u) memmove(u->evt_reasm, u->evt_reasm + need, rem);
        u->evt_reasm_len = rem;
    }
}

static void qnx_bt_push_acl_locked(struct hicar_bt_usb *u, const uint8_t *data, size_t len) {
    if (len < 4u || len > QNX_BT_ACL_MAX_LEN) return;
    if (u->acl_count >= QNX_BT_ACL_Q_CAP) {
        u->acl_head = (u->acl_head + 1u) % QNX_BT_ACL_Q_CAP;
        u->acl_count--;
    }
    qnx_bt_acl_pkt_t *slot = &u->acl_q[u->acl_tail];
    slot->len = (uint16_t)len;
    memcpy(slot->data, data, len);
    u->acl_tail = (u->acl_tail + 1u) % QNX_BT_ACL_Q_CAP;
    u->acl_count++;
    bt_cond_broadcast(&u->rx_cond);
}

static void qnx_bt_feed_acl_bytes_locked(struct hicar_bt_usb *u, const uint8_t *src, size_t len) {
    if (len > sizeof(u->acl_reasm) - u->acl_reasm_len) {
        u->acl_reasm_len = 0u;
        if (len > sizeof(u->acl_reasm)) return;
    }
    memcpy(u->acl_reasm + u->acl_reasm_len, src, len);
    u->acl_reasm_len += len;
    while (u->acl_reasm_len >= 4u) {
        size_t need = 4u + (size_t)hicar_rd_le16(u->acl_reasm + 2u);
        if (need > QNX_BT_ACL_MAX_LEN) {
            u->acl_reasm_len = 0u;
            break;
        }
        if (u->acl_reasm_len < need) break;
        qnx_bt_push_acl_locked(u, u->acl_reasm, need);
        size_t rem = u->acl_reasm_len - need;
        if (rem > 0u) memmove(u->acl_reasm, u->acl_reasm + need, rem);
        u->acl_reasm_len = rem;
    }
}

static void qnx_bt_intr_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl);
static void qnx_bt_bulk_rx_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl);
static void qnx_bt_bulk_tx_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl);

static int qnx_bt_submit_intr_locked(struct hicar_bt_usb *u, qnx_bt_urb_slot_t *s) {
    if (!u->attached || u->closing || !u->pipe_intr_in) return HICAR_ERR_IO;
    if (usbd_setup_interrupt(s->urb, URB_DIR_IN | URB_SHORT_XFER_OK,
                             s->dma_buf, (uint32_t)s->buf_size) != EOK) {
        return HICAR_ERR_IO;
    }
    s->in_flight = true;
    u->intr_inflight++;
    if (usbd_io(s->urb, u->pipe_intr_in, qnx_bt_intr_cb, s, USBD_TIME_INFINITY) != EOK) {
        s->in_flight = false;
        u->intr_inflight--;
        return HICAR_ERR_IO;
    }
    return HICAR_OK;
}

static int qnx_bt_submit_bulk_rx_locked(struct hicar_bt_usb *u, qnx_bt_urb_slot_t *s) {
    if (!u->attached || u->closing || !u->pipe_bulk_in) return HICAR_ERR_IO;
    if (usbd_setup_bulk(s->urb, URB_DIR_IN | URB_SHORT_XFER_OK,
                        s->dma_buf, (uint32_t)s->buf_size) != EOK) {
        return HICAR_ERR_IO;
    }
    s->in_flight = true;
    u->bulk_rx_inflight++;
    if (usbd_io(s->urb, u->pipe_bulk_in, qnx_bt_bulk_rx_cb, s, USBD_TIME_INFINITY) != EOK) {
        s->in_flight = false;
        u->bulk_rx_inflight--;
        return HICAR_ERR_IO;
    }
    return HICAR_OK;
}

static void qnx_bt_intr_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl) {
    qnx_bt_urb_slot_t *s = (qnx_bt_urb_slot_t *)hdl;
    if (!s || !s->owner) return;
    struct hicar_bt_usb *u = s->owner;

    uint32_t st = 0, xlen = 0;
    int st_rc = usbd_urb_status(urb, &st, &xlen);
    bool fatal = false, stall = false;
    bool ok = qnx_bt_urb_is_cmp(st_rc, st, xlen, s->buf_size, &fatal, &stall);
    if (stall && pipe) (void)usbd_reset_pipe(pipe);

    bt_mutex_lock(&u->lock);
    bool owned = (s->urb == urb);
    if (owned) s->in_flight = false;
    if (u->intr_inflight > 0u) u->intr_inflight--;
    if (owned && ok) qnx_bt_feed_evt_bytes_locked(u, s->dma_buf, xlen);
    if (!owned || fatal || !u->attached || u->closing) {
        if (owned && fatal && u->attached) {
            u->attached = false;
            u->detach_pending = true;
            bt_cond_broadcast(&u->rx_cond);
            bt_cond_broadcast(&u->tx_cond);
            bt_cond_broadcast(&u->ready_cond);
            bt_cond_broadcast(&u->detach_cond);
        }
        if (qnx_bt_all_inflight_zero_locked(u)) bt_cond_broadcast(&u->drain_cond);
    } else {
        if (qnx_bt_submit_intr_locked(u, s) != HICAR_OK && qnx_bt_all_inflight_zero_locked(u)) {
            bt_cond_broadcast(&u->drain_cond);
        }
    }
    bt_mutex_unlock(&u->lock);
}

static void qnx_bt_bulk_rx_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl) {
    qnx_bt_urb_slot_t *s = (qnx_bt_urb_slot_t *)hdl;
    if (!s || !s->owner) return;
    struct hicar_bt_usb *u = s->owner;

    uint32_t st = 0, xlen = 0;
    int st_rc = usbd_urb_status(urb, &st, &xlen);
    bool fatal = false, stall = false;
    bool ok = qnx_bt_urb_is_cmp(st_rc, st, xlen, s->buf_size, &fatal, &stall);
    if (stall && pipe) (void)usbd_reset_pipe(pipe);

    bt_mutex_lock(&u->lock);
    bool owned = (s->urb == urb);
    if (owned) s->in_flight = false;
    if (u->bulk_rx_inflight > 0u) u->bulk_rx_inflight--;
    if (owned && ok) qnx_bt_feed_acl_bytes_locked(u, s->dma_buf, xlen);
    if (!owned || fatal || !u->attached || u->closing) {
        if (owned && fatal && u->attached) {
            u->attached = false;
            u->detach_pending = true;
            bt_cond_broadcast(&u->rx_cond);
            bt_cond_broadcast(&u->tx_cond);
            bt_cond_broadcast(&u->ready_cond);
            bt_cond_broadcast(&u->detach_cond);
        }
        if (qnx_bt_all_inflight_zero_locked(u)) bt_cond_broadcast(&u->drain_cond);
    } else {
        if (qnx_bt_submit_bulk_rx_locked(u, s) != HICAR_OK && qnx_bt_all_inflight_zero_locked(u)) {
            bt_cond_broadcast(&u->drain_cond);
        }
    }
    bt_mutex_unlock(&u->lock);
}

static void qnx_bt_bulk_tx_cb(struct usbd_urb *urb, struct usbd_pipe *pipe, void *hdl) {
    qnx_bt_urb_slot_t *slot = (qnx_bt_urb_slot_t *)hdl;
    if (!slot || !slot->owner) return;
    struct hicar_bt_usb *u = slot->owner;

    uint32_t st = 0u, xlen = 0u;
    int st_rc = usbd_urb_status(urb, &st, &xlen);
    if (hicar_bt_qnx_bulk_tx_need_reset_pipe(st_rc, st) && pipe) {
        (void)usbd_reset_pipe(pipe);
    }

    bt_mutex_lock(&u->lock);
    if (slot->urb == urb) {
        slot->st_rc     = st_rc;
        slot->status    = st;
        slot->xfer_len  = xlen;
        slot->in_flight = false;
        slot->done      = true;
    }
    if (u->acl_tx_inflight > 0u) u->acl_tx_inflight--;
    bt_cond_broadcast(&u->tx_cond);
    if (qnx_bt_all_inflight_zero_locked(u)) {
        bt_cond_broadcast(&u->drain_cond);
    }
    bt_mutex_unlock(&u->lock);
}

static void qnx_bt_detach_active(struct hicar_bt_usb *u) {
    bt_mutex_lock(&u->lock);
    while (u->closing) {
        (void)bt_cond_timedwait(&u->drain_cond, &u->lock, 100u);
    }
    if (!u->dev && !u->pipe_ep0 && !u->pipe_intr_in && !u->pipe_bulk_in && !u->pipe_bulk_out) {
        u->detach_pending = false;
        bt_mutex_unlock(&u->lock);
        return;
    }
    u->closing        = true;
    u->detach_pending = false;
    u->attached       = false;
    struct usbd_pipe   *pep0  = u->pipe_ep0;
    struct usbd_pipe   *pintr = u->pipe_intr_in;
    struct usbd_pipe   *pbin  = u->pipe_bulk_in;
    struct usbd_pipe   *pbout = u->pipe_bulk_out;
    struct usbd_device *dev   = u->dev;
    bt_cond_broadcast(&u->rx_cond);
    bt_cond_broadcast(&u->tx_cond);
    bt_cond_broadcast(&u->ready_cond);
    bt_mutex_unlock(&u->lock);

    if (pintr) (void)usbd_abort_pipe(pintr);
    if (pbin)  (void)usbd_abort_pipe(pbin);
    if (pbout) (void)usbd_abort_pipe(pbout);
    if (pep0)  (void)usbd_abort_pipe(pep0);

    bt_mutex_lock(&u->lock);
    uint64_t dl = hicar_monotonic_ms() + 2000u;
    while (!qnx_bt_all_inflight_zero_locked(u) && hicar_monotonic_ms() < dl) {
        (void)bt_cond_timedwait(&u->drain_cond, &u->lock, 100u);
    }
    u->pipe_ep0 = u->pipe_intr_in = u->pipe_bulk_in = u->pipe_bulk_out = NULL;
    u->dev = NULL;

    struct usbd_urb *intr_urbs[QNX_BT_INTR_URBS];
    uint8_t         *intr_dmas[QNX_BT_INTR_URBS];
    for (uint32_t i = 0; i < QNX_BT_INTR_URBS; i++) {
        intr_urbs[i] = NULL;
        intr_dmas[i] = NULL;
        if (!u->intr_slots[i].in_flight) {
            intr_urbs[i] = u->intr_slots[i].urb;
            intr_dmas[i] = u->intr_slots[i].dma_buf;
        } else {
            HICAR_LOGW(TAG, "Detach drain timeout: intr_slot[%u] still in_flight, skipping free to prevent UAF",
                       (unsigned)i);
        }
        u->intr_slots[i].urb       = NULL;
        u->intr_slots[i].dma_buf   = NULL;
        u->intr_slots[i].buf_size  = 0u;
        u->intr_slots[i].in_flight = false;
        u->intr_slots[i].done      = false;
    }

    struct usbd_urb *bulk_rx_urbs[QNX_BT_BULK_RX_URBS];
    uint8_t         *bulk_rx_dmas[QNX_BT_BULK_RX_URBS];
    for (uint32_t i = 0; i < QNX_BT_BULK_RX_URBS; i++) {
        bulk_rx_urbs[i] = NULL;
        bulk_rx_dmas[i] = NULL;
        if (!u->bulk_rx_slots[i].in_flight) {
            bulk_rx_urbs[i] = u->bulk_rx_slots[i].urb;
            bulk_rx_dmas[i] = u->bulk_rx_slots[i].dma_buf;
        } else {
            HICAR_LOGW(TAG, "Detach drain timeout: bulk_rx_slot[%u] still in_flight, skipping free to prevent UAF",
                       (unsigned)i);
        }
        u->bulk_rx_slots[i].urb       = NULL;
        u->bulk_rx_slots[i].dma_buf   = NULL;
        u->bulk_rx_slots[i].buf_size  = 0u;
        u->bulk_rx_slots[i].in_flight = false;
        u->bulk_rx_slots[i].done      = false;
    }

    struct usbd_urb *tx_urb = NULL;
    uint8_t         *tx_dma = NULL;
    if (!u->acl_tx_slot.in_flight && u->acl_tx_inflight == 0u && u->acl_tx_active == 0u) {
        tx_urb = u->acl_tx_slot.urb;
        tx_dma = u->acl_tx_slot.dma_buf;
    } else {
        HICAR_LOGW(TAG, "Detach drain timeout: acl_tx_slot still busy (in_flight=%d inflight=%u active=%u), skipping free to prevent UAF",
                   u->acl_tx_slot.in_flight ? 1 : 0,
                   (unsigned)u->acl_tx_inflight,
                   (unsigned)u->acl_tx_active);
    }
    u->acl_tx_slot.urb       = NULL;
    u->acl_tx_slot.dma_buf   = NULL;
    u->acl_tx_slot.buf_size  = 0u;
    u->acl_tx_slot.in_flight = false;
    u->acl_tx_slot.done      = false;

    uint8_t *ep0_dma = NULL;
    if (u->ep0_inflight == 0u) {
        ep0_dma = u->ep0_dma;
    } else {
        HICAR_LOGW(TAG, "Detach drain timeout: ep0 still inflight=%u, skipping ep0_dma free to prevent UAF",
                   (unsigned)u->ep0_inflight);
    }
    u->ep0_dma = NULL;
    bt_mutex_unlock(&u->lock);

    if (pintr) (void)usbd_close_pipe(pintr);
    if (pbin)  (void)usbd_close_pipe(pbin);
    if (pbout) (void)usbd_close_pipe(pbout);
    if (pep0)  (void)usbd_close_pipe(pep0);

    for (uint32_t i = 0; i < QNX_BT_INTR_URBS; i++) {
        if (intr_urbs[i]) usbd_free_urb(intr_urbs[i]);
        if (intr_dmas[i]) usbd_free(intr_dmas[i]);
    }
    for (uint32_t i = 0; i < QNX_BT_BULK_RX_URBS; i++) {
        if (bulk_rx_urbs[i]) usbd_free_urb(bulk_rx_urbs[i]);
        if (bulk_rx_dmas[i]) usbd_free(bulk_rx_dmas[i]);
    }
    if (tx_urb)  usbd_free_urb(tx_urb);
    if (tx_dma)  usbd_free(tx_dma);
    if (ep0_dma) usbd_free(ep0_dma);
    if (dev) (void)usbd_detach(dev);

    bt_mutex_lock(&u->lock);
    u->evt_reasm_len = 0u;
    u->acl_reasm_len = 0u;
    u->evt_head = u->evt_tail = u->evt_count = 0u;
    u->acl_head = u->acl_tail = u->acl_count = 0u;
    u->closing = false;
    bt_cond_broadcast(&u->drain_cond);
    bt_cond_broadcast(&u->ready_cond);
    bt_cond_broadcast(&u->tx_cond);
    bt_mutex_unlock(&u->lock);
    HICAR_LOGI(TAG, "RTL8761B USB-HCI device detached cleanly");
}

static void qnx_bt_attach_device(struct hicar_bt_usb *u,
                                 struct usbd_connection *conn,
                                 usbd_device_instance_t *inst);

static void *qnx_bt_detach_thread_fn(void *arg) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)arg;
    uint64_t next_retry_ms = 0u;

    for (;;) {
        bt_mutex_lock(&u->lock);
        while (u->running && !u->stopping && !u->detach_pending && !u->pending_reattach) {
            bool want_retry = (u->attach_retry_pending && !u->attached && !u->dev && !u->closing);
            if (!want_retry) {
                next_retry_ms = 0u;
                (void)bt_cond_timedwait(&u->detach_cond, &u->lock, 500u);
            } else {
                uint64_t now = hicar_monotonic_ms();
                if (next_retry_ms == 0u) {
                    next_retry_ms = now + 250u;
                }
                if (now >= next_retry_ms) {
                    break;
                }
                uint32_t wait_ms = (uint32_t)HICAR_MIN(250u, next_retry_ms - now);
                (void)bt_cond_timedwait(&u->detach_cond, &u->lock, wait_ms ? wait_ms : 1u);
            }
        }
        bool run    = (u->running && !u->stopping);
        bool do_det = u->detach_pending;
        bt_mutex_unlock(&u->lock);
        if (!run) break;
        if (do_det) qnx_bt_detach_active(u);

        bt_mutex_lock(&u->lock);
        bool do_reattach = (u->running && !u->stopping &&
                            u->pending_reattach &&
                            !u->attached && !u->dev && !u->closing && !u->detach_pending);
        usbd_device_instance_t reattach_inst;
        struct usbd_connection *conn_local = NULL;
        if (do_reattach) {
            reattach_inst       = u->pending_inst;
            conn_local          = u->conn;
            u->pending_reattach = false;
        }
        bt_mutex_unlock(&u->lock);

        if (do_reattach && conn_local) {
            HICAR_LOGI(TAG, "Executing deferred RTL8761B re-attach (%04x:%04x path=%u devno=%u)",
                       (unsigned)reattach_inst.ident.vendor,
                       (unsigned)reattach_inst.ident.device,
                       (unsigned)reattach_inst.path,
                       (unsigned)reattach_inst.devno);
            qnx_bt_attach_device(u, conn_local, &reattach_inst);
            continue;
        }

        /* Contended startup retry (~250ms): reclaim 0BDA:8771 once peer daemon releases it */
        bt_mutex_lock(&u->lock);
        bool do_retry = (u->running && !u->stopping &&
                         u->attach_retry_pending &&
                         !u->attached && !u->dev && !u->closing && !u->detach_pending);
        usbd_device_instance_t retry_inst;
        conn_local = NULL;
        if (do_retry) {
            retry_inst = u->contended_inst;
            conn_local = u->conn;
        }
        bt_mutex_unlock(&u->lock);

        if (do_retry && conn_local) {
            qnx_bt_attach_device(u, conn_local, &retry_inst);
            next_retry_ms = hicar_monotonic_ms() + 250u;
        }
    }
    return NULL;
}

static void qnx_bt_attach_device(struct hicar_bt_usb *u,
                                 struct usbd_connection *conn,
                                 usbd_device_instance_t *inst) {
    uint16_t vid = (uint16_t)inst->ident.vendor;
    uint16_t pid = (uint16_t)inst->ident.device;

    bt_mutex_lock(&u->lock);
    bool busy = (u->stopping || u->attached || u->dev != NULL || u->closing || u->detach_pending ||
                 !qnx_bt_all_inflight_zero_locked(u) || u->acl_tx_slot.in_flight);
    bt_mutex_unlock(&u->lock);
    if (busy) return;

    struct usbd_device *dev = NULL;
    if (usbd_attach(conn, inst, 0, &dev) != EOK || !dev) {
        int err = errno;
        bool first_contend = false;
        bt_mutex_lock(&u->lock);
        if (!u->stopping && !u->attached && u->dev == NULL) {
            first_contend           = !u->attach_retry_pending;
            u->contended_inst       = *inst;
            u->attach_retry_pending = true;
            if (!u->conn && conn) u->conn = conn;
            bt_cond_broadcast(&u->detach_cond);
        }
        bt_mutex_unlock(&u->lock);
        if (first_contend) {
            HICAR_LOGW(TAG, "RTL8761B %04x:%04x usbd_attach(iface=0) contended (errno=%d) -> retrying every 250ms",
                       vid, pid, err);
        }
        return;
    }

    struct usbd_desc_node *dev_node = NULL;
    usbd_device_descriptor_t *ddesc = usbd_device_descriptor(dev, &dev_node);
    struct usbd_desc_node *cfg_node = NULL;
    uint8_t cfg_val = (uint8_t)(inst->config ? inst->config : 1u);
    usbd_configuration_descriptor_t *cdesc = usbd_configuration_descriptor(dev, cfg_val, &cfg_node);
    if (!ddesc || !cdesc || !cfg_node) {
        (void)usbd_detach(dev);
        return;
    }

    struct usbd_desc_node *if_node = NULL;
    for (int i = 0; i < 32; i++) {
        struct usbd_desc_node *in = NULL;
        usbd_descriptors_t *d = usbd_parse_descriptors(dev, cfg_node, USB_DESC_INTERFACE, i, &in);
        if (!d) break;
        if (d->interface.bInterfaceNumber == 0u &&
            d->interface.bAlternateSetting == 0u &&
            hicar_bt_usb_is_bt_hci_interface(d->interface.bInterfaceClass,
                                             d->interface.bInterfaceSubClass,
                                             d->interface.bInterfaceProtocol)) {
            if_node = in;
            break;
        }
    }
    if (!if_node) {
        HICAR_LOGW(TAG, "Device %04x:%04x lacks 0xE0/0x01/0x01 Interface 0", vid, pid);
        (void)usbd_detach(dev);
        return;
    }

    usbd_descriptors_t *ep_intr_in = NULL, *ep_bulk_in = NULL, *ep_bulk_out = NULL;
    for (int e = 0; e < 16; e++) {
        struct usbd_desc_node *en = NULL;
        usbd_descriptors_t *ed = usbd_parse_descriptors(dev, if_node, USB_DESC_ENDPOINT, e, &en);
        if (!ed) break;
        uint8_t attr = (uint8_t)(ed->endpoint.bmAttributes & 0x03u);
        bool is_in   = (ed->endpoint.bEndpointAddress & USB_ENDPOINT_IN) != 0u;
        if (attr == USB_ATTRIB_INTERRUPT && is_in && !ep_intr_in) ep_intr_in = ed;
        else if (attr == USB_ATTRIB_BULK && is_in && !ep_bulk_in) ep_bulk_in = ed;
        else if (attr == USB_ATTRIB_BULK && !is_in && !ep_bulk_out) ep_bulk_out = ed;
    }
    if (!ep_intr_in || !ep_bulk_in || !ep_bulk_out) {
        HICAR_LOGE(TAG, "RTL8761B %04x:%04x missing HCI endpoints", vid, pid);
        (void)usbd_detach(dev);
        return;
    }

    struct usbd_pipe *pep0 = NULL, *pintr = NULL, *pbin = NULL, *pbout = NULL;
    if (usbd_open_pipe(dev, (usbd_descriptors_t *)ddesc, &pep0) != EOK ||
        usbd_open_pipe(dev, ep_intr_in, &pintr) != EOK ||
        usbd_open_pipe(dev, ep_bulk_in, &pbin) != EOK ||
        usbd_open_pipe(dev, ep_bulk_out, &pbout) != EOK) {
        HICAR_LOGE(TAG, "RTL8761B %04x:%04x usbd_open_pipe failed", vid, pid);
        if (pbout) (void)usbd_close_pipe(pbout);
        if (pbin)  (void)usbd_close_pipe(pbin);
        if (pintr) (void)usbd_close_pipe(pintr);
        if (pep0)  (void)usbd_close_pipe(pep0);
        (void)usbd_detach(dev);
        return;
    }

    bt_mutex_lock(&u->lock);
    if (u->stopping || u->attached || u->dev != NULL || u->closing || u->detach_pending ||
        !qnx_bt_all_inflight_zero_locked(u) || u->acl_tx_slot.in_flight) {
        bt_mutex_unlock(&u->lock);
        (void)usbd_close_pipe(pbout);
        (void)usbd_close_pipe(pbin);
        (void)usbd_close_pipe(pintr);
        (void)usbd_close_pipe(pep0);
        (void)usbd_detach(dev);
        return;
    }

    u->dev           = dev;
    u->dev_inst      = *inst;
    u->pipe_ep0      = pep0;
    u->pipe_intr_in  = pintr;
    u->pipe_bulk_in  = pbin;
    u->pipe_bulk_out = pbout;
    u->ep0_dma       = (uint8_t *)usbd_alloc(QNX_BT_CTRL_DMA_SIZE);
    u->evt_reasm_len = u->acl_reasm_len = 0u;
    u->evt_head = u->evt_tail = u->evt_count = 0u;
    u->acl_head = u->acl_tail = u->acl_count = 0u;

    bool alloc_ok = (u->ep0_dma != NULL);
    memset(&u->acl_tx_slot, 0, sizeof(u->acl_tx_slot));
    u->acl_tx_slot.owner     = u;
    u->acl_tx_slot.buf_size  = QNX_BT_TX_DMA_SIZE;
    u->acl_tx_slot.in_flight = false;
    u->acl_tx_slot.done      = false;
    u->acl_tx_slot.urb       = usbd_alloc_urb(NULL);
    u->acl_tx_slot.dma_buf   = (uint8_t *)usbd_alloc(QNX_BT_TX_DMA_SIZE);
    if (!u->acl_tx_slot.urb || !u->acl_tx_slot.dma_buf) alloc_ok = false;

    for (uint32_t i = 0; i < QNX_BT_INTR_URBS; i++) {
        memset(&u->intr_slots[i], 0, sizeof(u->intr_slots[i]));
        u->intr_slots[i].owner     = u;
        u->intr_slots[i].buf_size  = QNX_BT_INTR_BUF_SIZE;
        u->intr_slots[i].in_flight = false;
        u->intr_slots[i].urb       = usbd_alloc_urb(NULL);
        u->intr_slots[i].dma_buf   = (uint8_t *)usbd_alloc(QNX_BT_INTR_BUF_SIZE);
        if (!u->intr_slots[i].urb || !u->intr_slots[i].dma_buf) alloc_ok = false;
    }
    for (uint32_t i = 0; i < QNX_BT_BULK_RX_URBS; i++) {
        memset(&u->bulk_rx_slots[i], 0, sizeof(u->bulk_rx_slots[i]));
        u->bulk_rx_slots[i].owner     = u;
        u->bulk_rx_slots[i].buf_size  = QNX_BT_BULK_RX_SIZE;
        u->bulk_rx_slots[i].in_flight = false;
        u->bulk_rx_slots[i].urb       = usbd_alloc_urb(NULL);
        u->bulk_rx_slots[i].dma_buf   = (uint8_t *)usbd_alloc(QNX_BT_BULK_RX_SIZE);
        if (!u->bulk_rx_slots[i].urb || !u->bulk_rx_slots[i].dma_buf) alloc_ok = false;
    }

    if (!alloc_ok) {
        for (uint32_t i = 0; i < QNX_BT_INTR_URBS; i++) {
            if (u->intr_slots[i].urb) { usbd_free_urb(u->intr_slots[i].urb); u->intr_slots[i].urb = NULL; }
            if (u->intr_slots[i].dma_buf) { usbd_free(u->intr_slots[i].dma_buf); u->intr_slots[i].dma_buf = NULL; }
            u->intr_slots[i].buf_size = 0u;
        }
        for (uint32_t i = 0; i < QNX_BT_BULK_RX_URBS; i++) {
            if (u->bulk_rx_slots[i].urb) { usbd_free_urb(u->bulk_rx_slots[i].urb); u->bulk_rx_slots[i].urb = NULL; }
            if (u->bulk_rx_slots[i].dma_buf) { usbd_free(u->bulk_rx_slots[i].dma_buf); u->bulk_rx_slots[i].dma_buf = NULL; }
            u->bulk_rx_slots[i].buf_size = 0u;
        }
        if (u->acl_tx_slot.urb) { usbd_free_urb(u->acl_tx_slot.urb); u->acl_tx_slot.urb = NULL; }
        if (u->acl_tx_slot.dma_buf) { usbd_free(u->acl_tx_slot.dma_buf); u->acl_tx_slot.dma_buf = NULL; }
        u->acl_tx_slot.buf_size  = 0u;
        u->acl_tx_slot.in_flight = false;
        u->acl_tx_slot.done      = false;
        if (u->ep0_dma) { usbd_free(u->ep0_dma); u->ep0_dma = NULL; }
        u->dev = NULL;
        u->pipe_ep0 = u->pipe_intr_in = u->pipe_bulk_in = u->pipe_bulk_out = NULL;
        bt_mutex_unlock(&u->lock);
        (void)usbd_close_pipe(pbout);
        (void)usbd_close_pipe(pbin);
        (void)usbd_close_pipe(pintr);
        (void)usbd_close_pipe(pep0);
        (void)usbd_detach(dev);
        return;
    }

    u->attached             = true;
    u->attach_retry_pending = false;
    for (uint32_t i = 0; i < QNX_BT_INTR_URBS; i++) {
        (void)qnx_bt_submit_intr_locked(u, &u->intr_slots[i]);
    }
    for (uint32_t i = 0; i < QNX_BT_BULK_RX_URBS; i++) {
        (void)qnx_bt_submit_bulk_rx_locked(u, &u->bulk_rx_slots[i]);
    }
    bt_cond_broadcast(&u->ready_cond);
    bt_mutex_unlock(&u->lock);

    HICAR_LOGI(TAG, "Attached Realtek BT %04x:%04x (0xE0/0x01/0x01) EP_INTR=0x%02x EP_BIN=0x%02x EP_BOUT=0x%02x",
               vid, pid,
               (unsigned)ep_intr_in->endpoint.bEndpointAddress,
               (unsigned)ep_bulk_in->endpoint.bEndpointAddress,
               (unsigned)ep_bulk_out->endpoint.bEndpointAddress);
}

static void qnx_bt_cb_insertion(struct usbd_connection *conn, usbd_device_instance_t *inst) {
    struct hicar_bt_usb *u = g_qnx_bt_usb;
    if (!u || !inst) return;
    uint16_t vid = (uint16_t)inst->ident.vendor;
    uint16_t pid = (uint16_t)inst->ident.device;
    if (!hicar_bt_usb_is_supported_dongle(vid, pid)) return;
    if (inst->iface != 0u) return;

    bt_mutex_lock(&u->lock);
    if (u->stopping) {
        bt_mutex_unlock(&u->lock);
        return;
    }
    if (!u->conn && conn) u->conn = conn;
    if (u->closing || u->detach_pending) {
        u->pending_reattach = true;
        u->pending_inst     = *inst;
        bt_cond_broadcast(&u->detach_cond);
        bt_mutex_unlock(&u->lock);
        HICAR_LOGI(TAG, "RTL8761B %04x:%04x inserted during detach -> queued pending_reattach", vid, pid);
        return;
    }
    bool already = (u->attached || u->dev != NULL);
    bt_mutex_unlock(&u->lock);
    if (already) return;
    qnx_bt_attach_device(u, conn, inst);
}

static void qnx_bt_cb_removal(struct usbd_connection *conn, usbd_device_instance_t *inst) {
    (void)conn;
    struct hicar_bt_usb *u = g_qnx_bt_usb;
    if (!u || !inst) return;

    bt_mutex_lock(&u->lock);
    bool cancelled = false;
    if (u->pending_reattach &&
        u->pending_inst.path == inst->path &&
        u->pending_inst.devno == inst->devno &&
        u->pending_inst.generation == inst->generation) {
        u->pending_reattach = false;
        cancelled = true;
    }
    if (u->attach_retry_pending &&
        u->contended_inst.path == inst->path &&
        u->contended_inst.devno == inst->devno &&
        u->contended_inst.generation == inst->generation) {
        u->attach_retry_pending = false;
        cancelled = true;
    }
    bool match = (u->dev != NULL &&
                  u->dev_inst.path == inst->path &&
                  u->dev_inst.devno == inst->devno &&
                  u->dev_inst.generation == inst->generation);
    if (match) {
        u->attached       = false;
        u->detach_pending = true;
        bt_cond_broadcast(&u->rx_cond);
        bt_cond_broadcast(&u->tx_cond);
        bt_cond_broadcast(&u->ready_cond);
        bt_cond_broadcast(&u->detach_cond);
    }
    bt_mutex_unlock(&u->lock);
    if (cancelled) {
        HICAR_LOGI(TAG, "Cancelled pending RTL8761B re-attach for removed path=%u devno=%u",
                   (unsigned)inst->path, (unsigned)inst->devno);
    }
    if (match) {
        HICAR_LOGW(TAG, "RTL8761B USB dongle removed (path=%u devno=%u) -> scheduled async detach",
                   (unsigned)inst->path, (unsigned)inst->devno);
    }
}

static int qnx_hci_send_cmd(void *impl, const uint8_t *cmd, size_t len, uint32_t timeout_ms) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)impl;
    if (!u || !cmd || len < 3u || len > QNX_BT_CTRL_DMA_SIZE) return HICAR_ERR_INVAL;
    bt_mutex_lock(&u->ep0_lock);
    bt_mutex_lock(&u->lock);
    if (!u->attached || u->closing || !u->pipe_ep0 || !u->ep0_dma) {
        bt_mutex_unlock(&u->lock);
        bt_mutex_unlock(&u->ep0_lock);
        return HICAR_ERR_USB_UNPLUGGED;
    }
    struct usbd_pipe *ep0 = u->pipe_ep0;
    uint8_t *dma = u->ep0_dma;
    u->ep0_inflight++;
    bt_mutex_unlock(&u->lock);

    memcpy(dma, cmd, len);
    struct usbd_urb *urb = usbd_alloc_urb(NULL);
    int res = HICAR_ERR_IO;
    if (urb) {
        uint16_t rtype = (uint16_t)(USB_TYPE_CLASS | USB_RECIPIENT_DEVICE);
        if (usbd_setup_vendor(urb, URB_DIR_OUT | URB_SHORT_XFER_OK,
                              0u, rtype, 0u, 0u, dma, (uint32_t)len) == EOK) {
            uint32_t to = timeout_ms ? timeout_ms : 2000u;
            int io_rc = usbd_io(urb, ep0, NULL, NULL, to);
            uint32_t st = 0, xlen = 0;
            int st_rc = usbd_urb_status(urb, &st, &xlen);
            if (io_rc == EOK && st_rc == EOK &&
                (st & USBD_URB_STATUS_MASK) == USBD_STATUS_CMP &&
                (st & USBD_USB_STATUS_MASK) == 0u &&
                xlen == (uint32_t)len) {
                res = HICAR_OK;
            }
        }
        usbd_free_urb(urb);
    } else {
        res = HICAR_ERR_NOMEM;
    }

    bt_mutex_lock(&u->lock);
    if (u->ep0_inflight > 0u) u->ep0_inflight--;
    if (qnx_bt_all_inflight_zero_locked(u)) bt_cond_broadcast(&u->drain_cond);
    bt_mutex_unlock(&u->lock);
    bt_mutex_unlock(&u->ep0_lock);
    return res;
}

static int qnx_hci_recv_evt(void *impl, uint8_t *buf, size_t cap, uint32_t timeout_ms) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)impl;
    if (!u || !buf || cap == 0u) return HICAR_ERR_INVAL;
    bt_mutex_lock(&u->lock);
    uint64_t dl = hicar_monotonic_ms() + timeout_ms;
    while (u->evt_count == 0u && u->attached && !u->closing) {
        uint64_t now = hicar_monotonic_ms();
        if (timeout_ms == 0u || now >= dl) break;
        (void)bt_cond_timedwait(&u->rx_cond, &u->lock, (uint32_t)(dl - now));
    }
    if (u->evt_count == 0u) {
        int rc = (!u->attached || u->closing) ? HICAR_ERR_USB_UNPLUGGED : 0;
        bt_mutex_unlock(&u->lock);
        return rc;
    }
    qnx_bt_evt_pkt_t *slot = &u->evt_q[u->evt_head];
    size_t n = HICAR_MIN((size_t)slot->len, cap);
    memcpy(buf, slot->data, n);
    u->evt_head = (u->evt_head + 1u) % QNX_BT_EVT_Q_CAP;
    u->evt_count--;
    bt_mutex_unlock(&u->lock);
    return (int)n;
}

static int qnx_hci_send_acl(void *impl, const uint8_t *acl, size_t len, uint32_t timeout_ms) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)impl;
    if (!u || !acl || len < 4u || len > QNX_BT_TX_DMA_SIZE) return HICAR_ERR_INVAL;
    uint32_t to = timeout_ms ? timeout_ms : 2000u;

    /* Strict lock order: acl_tx_lock -> lock (detach_active NEVER acquires acl_tx_lock).
     * Never hold u->lock across usbd_setup_bulk / usbd_io / usbd_abort_pipe / usbd_reset_pipe! */
    bt_mutex_lock(&u->acl_tx_lock);
    bt_mutex_lock(&u->lock);

    qnx_bt_urb_slot_t *slot = &u->acl_tx_slot;
    if (slot->in_flight && u->attached && !u->closing && !u->stopping) {
        uint64_t wait_dl = hicar_monotonic_ms() + to;
        while (slot->in_flight && u->attached && !u->closing && !u->stopping) {
            uint64_t now = hicar_monotonic_ms();
            if (now >= wait_dl) break;
            uint32_t rem = (uint32_t)(wait_dl - now);
            (void)bt_cond_timedwait(&u->tx_cond, &u->lock, rem ? rem : 1u);
        }
    }

    if (!u->attached || u->closing || u->stopping || !u->pipe_bulk_out || !slot->urb || !slot->dma_buf) {
        bt_mutex_unlock(&u->lock);
        bt_mutex_unlock(&u->acl_tx_lock);
        return HICAR_ERR_USB_UNPLUGGED;
    }
    if (len > slot->buf_size) {
        bt_mutex_unlock(&u->lock);
        bt_mutex_unlock(&u->acl_tx_lock);
        return HICAR_ERR_INVAL;
    }
    if (slot->in_flight) {
        bt_mutex_unlock(&u->lock);
        bt_mutex_unlock(&u->acl_tx_lock);
        HICAR_LOGW(TAG, "Bulk OUT ACL slot still in_flight after %ums wait (len=%zu)",
                   (unsigned)to, len);
        return HICAR_ERR_TIMEOUT;
    }

    struct usbd_pipe *pout = u->pipe_bulk_out;
    struct usbd_urb  *urb  = slot->urb;
    uint8_t          *dma  = slot->dma_buf;

    memcpy(dma, acl, len);
    slot->in_flight = true;
    slot->done      = false;
    slot->st_rc     = -1;
    slot->status    = 0u;
    slot->xfer_len  = 0u;
    u->acl_tx_inflight++;
    u->acl_tx_active++;
    bt_mutex_unlock(&u->lock);

    /* QNX 6.6 libusbdi.so.2: non-EP0 Bulk OUT MUST pass async completion callback (NEVER NULL!). */
    int setup_rc = usbd_setup_bulk(urb, URB_DIR_OUT | URB_SHORT_XFER_OK, dma, (uint32_t)len);
    int io_rc    = (setup_rc == EOK)
                 ? usbd_io(urb, pout, qnx_bt_bulk_tx_cb, slot, to)
                 : setup_rc;

    if (io_rc != EOK) {
        bt_mutex_lock(&u->lock);
        if (slot->urb == urb) {
            slot->in_flight = false;
            slot->done      = false;
        }
        if (u->acl_tx_inflight > 0u) u->acl_tx_inflight--;
        if (u->acl_tx_active > 0u) u->acl_tx_active--;
        if (qnx_bt_all_inflight_zero_locked(u)) bt_cond_broadcast(&u->drain_cond);
        bt_cond_broadcast(&u->tx_cond);
        bool detached = (!u->attached || u->closing || u->stopping);
        bt_mutex_unlock(&u->lock);
        bt_mutex_unlock(&u->acl_tx_lock);
        HICAR_LOGW(TAG, "Bulk OUT ACL submit failed (len=%zu setup_rc=%d io_rc=%d st_rc=-1 st=0x00000000 xlen=0)",
                   len, setup_rc, io_rc);
        return detached ? HICAR_ERR_USB_UNPLUGGED : HICAR_ERR_IO;
    }

    /* Guard timeout = to + 500ms so io-usb's own `to` timer triggers qnx_bt_bulk_tx_cb first */
    bt_mutex_lock(&u->lock);
    uint64_t guard_dl = hicar_monotonic_ms() + (uint64_t)to + 500u;
    while (slot->in_flight && u->attached && !u->closing && !u->stopping) {
        uint64_t now = hicar_monotonic_ms();
        if (now >= guard_dl) break;
        uint32_t rem = (uint32_t)(guard_dl - now);
        (void)bt_cond_timedwait(&u->tx_cond, &u->lock, rem ? rem : 1u);
    }

    bool guard_timed_out = false;
    if (slot->in_flight) {
        /* Abort pipe outside u->lock (pout remains pinned by u->acl_tx_active > 0) and wait
         * up to 1000ms for qnx_bt_bulk_tx_cb to return ownership (never touch in-flight URB!). */
        guard_timed_out = (u->attached && !u->closing && !u->stopping);
        bt_mutex_unlock(&u->lock);
        (void)usbd_abort_pipe(pout);
        bt_mutex_lock(&u->lock);

        uint64_t reclaim_dl = hicar_monotonic_ms() + 1000u;
        while (slot->in_flight) {
            uint64_t now = hicar_monotonic_ms();
            if (now >= reclaim_dl) break;
            uint32_t rem = (uint32_t)(reclaim_dl - now);
            (void)bt_cond_timedwait(&u->tx_cond, &u->lock, rem ? rem : 1u);
        }
    }

    bool     still_in_flight = slot->in_flight;
    bool     done            = slot->done;
    int      st_rc           = slot->st_rc;
    uint32_t st              = slot->status;
    uint32_t xlen            = slot->xfer_len;
    bool     attached        = (u->attached && !u->closing && !u->stopping);

    if (u->acl_tx_active > 0u) u->acl_tx_active--;
    if (qnx_bt_all_inflight_zero_locked(u)) bt_cond_broadcast(&u->drain_cond);
    bt_mutex_unlock(&u->lock);
    bt_mutex_unlock(&u->acl_tx_lock);

    hicar_bt_bulk_tx_eval_t ev;
    hicar_bt_qnx_bulk_tx_eval(done && !still_in_flight, st_rc, st, xlen, (uint32_t)len,
                              attached, guard_timed_out, &ev);
    if (ev.rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Bulk OUT ACL failed (len=%zu io_rc=%d st_rc=%d st=0x%08x xlen=%u done=%d inflight=%d attached=%d rc=%d/%s)",
                   len, io_rc, st_rc, (unsigned)st, (unsigned)xlen,
                   done ? 1 : 0, still_in_flight ? 1 : 0, attached ? 1 : 0,
                   ev.rc, hicar_err_str(ev.rc));
    }
    return ev.rc;
}

static int qnx_hci_recv_acl(void *impl, uint8_t *buf, size_t cap, uint32_t timeout_ms) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)impl;
    if (!u || !buf || cap == 0u) return HICAR_ERR_INVAL;
    bt_mutex_lock(&u->lock);
    uint64_t dl = hicar_monotonic_ms() + timeout_ms;
    while (u->acl_count == 0u && u->attached && !u->closing) {
        uint64_t now = hicar_monotonic_ms();
        if (timeout_ms == 0u || now >= dl) break;
        (void)bt_cond_timedwait(&u->rx_cond, &u->lock, (uint32_t)(dl - now));
    }
    if (u->acl_count == 0u) {
        int rc = (!u->attached || u->closing) ? HICAR_ERR_USB_UNPLUGGED : 0;
        bt_mutex_unlock(&u->lock);
        return rc;
    }
    qnx_bt_acl_pkt_t *slot = &u->acl_q[u->acl_head];
    size_t n = HICAR_MIN((size_t)slot->len, cap);
    memcpy(buf, slot->data, n);
    u->acl_head = (u->acl_head + 1u) % QNX_BT_ACL_Q_CAP;
    u->acl_count--;
    bt_mutex_unlock(&u->lock);
    return (int)n;
}

static bool qnx_hci_is_ready(void *impl) {
    return hicar_bt_usb_is_ready((const struct hicar_bt_usb *)impl);
}

static bool qnx_hci_is_contended(void *impl) {
    return hicar_bt_usb_is_contended((const struct hicar_bt_usb *)impl);
}

static int qnx_hci_poll_rx(void *impl, uint32_t timeout_ms) {
    struct hicar_bt_usb *u = (struct hicar_bt_usb *)impl;
    if (!u) return HICAR_ERR_INVAL;
    bt_mutex_lock(&u->lock);
    uint64_t dl = hicar_monotonic_ms() + timeout_ms;
    while (u->evt_count == 0u && u->acl_count == 0u && u->attached && !u->closing) {
        uint64_t now = hicar_monotonic_ms();
        if (timeout_ms == 0u || now >= dl) break;
        (void)bt_cond_timedwait(&u->rx_cond, &u->lock, (uint32_t)(dl - now));
    }
    int mask = 0;
    if (u->evt_count > 0u) mask |= HICAR_HCI_POLL_EVT;
    if (u->acl_count > 0u) mask |= HICAR_HCI_POLL_ACL;
    if (mask == 0 && (!u->attached || u->closing)) mask = HICAR_ERR_USB_UNPLUGGED;
    bt_mutex_unlock(&u->lock);
    return mask;
}

static const hicar_hci_transport_ops_t g_qnx_bt_usb_ops = {
    .send_cmd     = qnx_hci_send_cmd,
    .recv_evt     = qnx_hci_recv_evt,
    .send_acl     = qnx_hci_send_acl,
    .recv_acl     = qnx_hci_recv_acl,
    .is_ready     = qnx_hci_is_ready,
    .poll_rx      = qnx_hci_poll_rx,
    .is_contended = qnx_hci_is_contended
};

hicar_bt_usb_t *hicar_bt_usb_create(void) {
    hicar_bt_usb_t *u = (hicar_bt_usb_t *)calloc(1, sizeof(*u));
    if (!u) return NULL;
    bt_mutex_init(&u->lock);
    bt_mutex_init(&u->ep0_lock);
    bt_mutex_init(&u->acl_tx_lock);
    bt_cond_init(&u->rx_cond);
    bt_cond_init(&u->tx_cond);
    bt_cond_init(&u->ready_cond);
    bt_cond_init(&u->drain_cond);
    bt_cond_init(&u->detach_cond);
    return u;
}

void hicar_bt_usb_destroy(hicar_bt_usb_t *usb) {
    if (!usb) return;
    hicar_bt_usb_stop(usb);
    bt_cond_destroy(&usb->detach_cond);
    bt_cond_destroy(&usb->drain_cond);
    bt_cond_destroy(&usb->ready_cond);
    bt_cond_destroy(&usb->tx_cond);
    bt_cond_destroy(&usb->rx_cond);
    bt_mutex_destroy(&usb->acl_tx_lock);
    bt_mutex_destroy(&usb->ep0_lock);
    bt_mutex_destroy(&usb->lock);
    free(usb);
}

int hicar_bt_usb_start(hicar_bt_usb_t *usb) {
    if (!usb) return HICAR_ERR_INVAL;
    if (usb->running) return HICAR_OK;

    static usbd_device_ident_t ident = {
        HICAR_BT_USB_VID_REALTEK,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD
    };
    static usbd_funcs_t funcs = {
        _USBDI_NFUNCS,
        qnx_bt_cb_insertion,
        qnx_bt_cb_removal,
        NULL
    };
    usbd_connect_parm_t parm;
    memset(&parm, 0, sizeof(parm));
    parm.path         = HICAR_BT_USB_STACK_PATH;
    parm.vusb         = USB_VERSION;
    parm.vusbd        = USBD_VERSION;
    parm.flags        = 0;
    parm.ident        = &ident;
    parm.funcs        = &funcs;
    parm.connect_wait = USBD_CONNECT_WAIT;
    parm.evtprio      = 15;

    bt_mutex_lock(&usb->lock);
    usb->stopping = usb->detach_pending = usb->pending_reattach = usb->attach_retry_pending = false;
    bt_mutex_unlock(&usb->lock);

    g_qnx_bt_usb = usb;
    int rc = usbd_connect(&parm, &usb->conn);
    if (rc != EOK || !usb->conn) {
        g_qnx_bt_usb = NULL;
        HICAR_LOGE(TAG, "usbd_connect(%s) for RTL8761B failed: rc=%d", HICAR_BT_USB_STACK_PATH, rc);
        return HICAR_ERR_IO;
    }

    bt_mutex_lock(&usb->lock);
    usb->running = true;
    bt_mutex_unlock(&usb->lock);

    if (pthread_create(&usb->detach_thread, NULL, qnx_bt_detach_thread_fn, usb) != 0) {
        bt_mutex_lock(&usb->lock);
        usb->running = false;
        usb->stopping = true;
        bt_mutex_unlock(&usb->lock);
        (void)usbd_disconnect(usb->conn);
        usb->conn = NULL;
        g_qnx_bt_usb = NULL;
        return HICAR_ERR_IO;
    }
    usb->detach_thread_started = true;
    HICAR_LOGI(TAG, "Connected to QNX %s watching Realtek RTL8761B (0BDA:8771/A725/877B/B85B)",
               HICAR_BT_USB_STACK_PATH);
    return HICAR_OK;
}

void hicar_bt_usb_stop(hicar_bt_usb_t *usb) {
    if (!usb || (!usb->running && !usb->conn && !usb->detach_thread_started)) return;

    bt_mutex_lock(&usb->lock);
    usb->stopping = true;
    usb->running  = false;
    usb->pending_reattach = false;
    usb->attach_retry_pending = false;
    bt_cond_broadcast(&usb->detach_cond);
    bt_cond_broadcast(&usb->rx_cond);
    bt_cond_broadcast(&usb->tx_cond);
    bt_cond_broadcast(&usb->ready_cond);
    bt_mutex_unlock(&usb->lock);

    if (usb->detach_thread_started) {
        (void)pthread_join(usb->detach_thread, NULL);
        usb->detach_thread_started = false;
    }
    qnx_bt_detach_active(usb);
    if (usb->conn) {
        (void)usbd_disconnect(usb->conn);
        usb->conn = NULL;
    }
    if (g_qnx_bt_usb == usb) g_qnx_bt_usb = NULL;
}

bool hicar_bt_usb_is_ready(const hicar_bt_usb_t *usb) {
    if (!usb) return false;
    hicar_bt_usb_t *mu = (hicar_bt_usb_t *)usb;
    bt_mutex_lock(&mu->lock);
    bool r = mu->attached && !mu->closing && !mu->detach_pending;
    bt_mutex_unlock(&mu->lock);
    return r;
}

bool hicar_bt_usb_is_contended(const hicar_bt_usb_t *usb) {
    if (!usb) return false;
    hicar_bt_usb_t *mu = (hicar_bt_usb_t *)usb;
    bt_mutex_lock(&mu->lock);
    bool c = (!mu->attached && !mu->stopping && mu->attach_retry_pending);
    bt_mutex_unlock(&mu->lock);
    return c;
}

int hicar_bt_usb_wait_ready(hicar_bt_usb_t *usb, uint32_t timeout_ms) {
    if (!usb) return HICAR_ERR_INVAL;
    bt_mutex_lock(&usb->lock);
    uint64_t dl = hicar_monotonic_ms() + timeout_ms;
    while (!usb->attached && usb->running && !usb->stopping) {
        uint64_t now = hicar_monotonic_ms();
        if (timeout_ms > 0u && now >= dl) break;
        uint32_t w = (timeout_ms == 0u) ? 500u : (uint32_t)HICAR_MIN(500u, dl - now);
        (void)bt_cond_timedwait(&usb->ready_cond, &usb->lock, w);
    }
    int rc = usb->attached ? HICAR_OK : (usb->running ? HICAR_ERR_TIMEOUT : HICAR_ERR_IO);
    bt_mutex_unlock(&usb->lock);
    return rc;
}

hicar_hci_transport_t hicar_bt_usb_as_transport(hicar_bt_usb_t *usb) {
    hicar_hci_transport_t t;
    t.ops  = &g_qnx_bt_usb_ops;
    t.impl = usb;
    return t;
}

#else /* Host stub (Windows/Linux unit tests inject mock HCI transport) */

struct hicar_bt_usb { bool running; };

static int stub_send_cmd(void *impl, const uint8_t *cmd, size_t len, uint32_t to) {
    (void)impl; (void)cmd; (void)len; (void)to;
    return HICAR_ERR_UNSUPPORTED;
}
static int stub_recv_evt(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)impl; (void)buf; (void)cap; (void)to;
    return HICAR_ERR_UNSUPPORTED;
}
static int stub_send_acl(void *impl, const uint8_t *acl, size_t len, uint32_t to) {
    (void)impl; (void)acl; (void)len; (void)to;
    return HICAR_ERR_UNSUPPORTED;
}
static int stub_recv_acl(void *impl, uint8_t *buf, size_t cap, uint32_t to) {
    (void)impl; (void)buf; (void)cap; (void)to;
    return HICAR_ERR_UNSUPPORTED;
}
static bool stub_is_ready(void *impl) { (void)impl; return false; }
static bool stub_is_contended(void *impl) { (void)impl; return false; }

static const hicar_hci_transport_ops_t g_stub_bt_usb_ops = {
    .send_cmd     = stub_send_cmd,
    .recv_evt     = stub_recv_evt,
    .send_acl     = stub_send_acl,
    .recv_acl     = stub_recv_acl,
    .is_ready     = stub_is_ready,
    .poll_rx      = NULL,
    .is_contended = stub_is_contended
};

hicar_bt_usb_t *hicar_bt_usb_create(void) { return (hicar_bt_usb_t *)calloc(1, sizeof(hicar_bt_usb_t)); }
void hicar_bt_usb_destroy(hicar_bt_usb_t *usb) { free(usb); }
int hicar_bt_usb_start(hicar_bt_usb_t *usb) {
    if (!usb) return HICAR_ERR_INVAL;
    usb->running = true;
    return HICAR_OK;
}
void hicar_bt_usb_stop(hicar_bt_usb_t *usb) { if (usb) usb->running = false; }
bool hicar_bt_usb_is_ready(const hicar_bt_usb_t *usb) { (void)usb; return false; }
bool hicar_bt_usb_is_contended(const hicar_bt_usb_t *usb) { (void)usb; return false; }
int hicar_bt_usb_wait_ready(hicar_bt_usb_t *usb, uint32_t to) { (void)usb; (void)to; return HICAR_ERR_UNSUPPORTED; }
hicar_hci_transport_t hicar_bt_usb_as_transport(hicar_bt_usb_t *usb) {
    hicar_hci_transport_t t;
    t.ops  = &g_stub_bt_usb_ops;
    t.impl = usb;
    return t;
}

#endif /* __QNX__ || __QNXNTO__ */

/* ============================================================================
 * 4. Internal State Structures (Dual-Mode HCI + Classic L2CAP/SDP/RFCOMM + BLE/Hub)
 * ============================================================================ */

#define BT_DEFERRED_EVT_Q_CAP      64u
#define BT_LE_ACL_FC_WAIT_MAX_MS   1500u
#define BT_LE_ACL_FC_POLL_SLICE_MS 50u
#define BT_LE_ACL_DEFAULT_MAX_PKTS 4u
#define BT_L2CAP_MAX_CH            8u
#define BT_BR_L2CAP_RX_CAP      4096u
#define BT_LE_L2CAP_RX_CAP      1024u
#define BT_ATT_DEFAULT_MTU      23u
#define BT_ATT_MAX_MTU          512u
#define BT_BLE_MAX_JSON_LEN     1024u
#define BT_RFCOMM_MAX_DLCS      4u
#define BT_RFCOMM_TX_Q_CAP      16384u
#define BT_RFCOMM_INIT_CREDITS  7u
#define BT_RFCOMM_REPLENISH_LOW 3u
#define BT_RFCOMM_REPLENISH_ADD 7u
#define BT_SDP_CLI_BUF_CAP      2048u

/* Bluetooth Base UUID (Big-Endian) for SDP 16/32->128 expansion */
static const uint8_t k_bt_base_uuid_be[16] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00,
    0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB
};

/* UnionShare 128-bit UUIDs (Little-Endian wire order for ATT/GATT) */
static const uint8_t k_uuid_union_svc[16] = {
    0x00, 0x91, 0x78, 0x56, 0x34, 0x12, 0x84, 0xBA,
    0x8A, 0x4F, 0x35, 0x99, 0x50, 0xC8, 0xBC, 0x2A
};
static const uint8_t k_uuid_union_rx[16] = {
    0x01, 0x91, 0x78, 0x56, 0x34, 0x12, 0x84, 0xBA,
    0x8A, 0x4F, 0x35, 0x99, 0x50, 0xC8, 0xBC, 0x2A
};
static const uint8_t k_uuid_union_tx[16] = {
    0x02, 0x91, 0x78, 0x56, 0x34, 0x12, 0x84, 0xBA,
    0x8A, 0x4F, 0x35, 0x99, 0x50, 0xC8, 0xBC, 0x2A
};

typedef enum l2_ch_state {
    L2_ST_CLOSED = 0,
    L2_ST_WAIT_CONN_RSP,
    L2_ST_CONFIG,
    L2_ST_OPEN,
    L2_ST_WAIT_DISC_RSP
} l2_ch_state_t;

typedef enum l2_ch_role {
    L2_ROLE_NONE = 0,
    L2_ROLE_SDP_SRV,
    L2_ROLE_SDP_CLI,
    L2_ROLE_RFCOMM
} l2_ch_role_t;

typedef struct l2cap_ch {
    bool          in_use;
    l2_ch_state_t state;
    l2_ch_role_t  role;
    uint16_t      local_cid;
    uint16_t      remote_cid;
    uint16_t      psm;
    bool          is_initiator;
    bool          local_cfg_done;
    bool          remote_cfg_done;
    uint16_t      peer_mtu;
    uint16_t      local_mtu;
} l2cap_ch_t;

typedef enum rf_dlc_state {
    RF_DLC_CLOSED = 0,
    RF_DLC_WAIT_PN_RSP,
    RF_DLC_WAIT_UA,
    RF_DLC_WAIT_MSC,
    RF_DLC_OPEN
} rf_dlc_state_t;

typedef struct rfcomm_dlc {
    bool                   in_use;
    rf_dlc_state_t         state;
    uint8_t                dlci;
    uint8_t                scn;
    hicar_rfcomm_channel_t ch_type;
    bool                   is_initiator;
    bool                   notified_open;
    bool                   msc_local_sent;
    bool                   msc_local_acked;
    bool                   msc_remote_rx;
    bool                   cfc_enabled;
    uint16_t               mfs;
    uint32_t               tx_credits;
    uint32_t               rx_credits;
    uint8_t                tx_q[BT_RFCOMM_TX_Q_CAP];
    size_t                 tx_head;
    size_t                 tx_len;
} rfcomm_dlc_t;

typedef enum dial_stage {
    DIAL_IDLE = 0,
    DIAL_WAIT_ACL,
    DIAL_SDP_QUERY,
    DIAL_RFCOMM_OPEN
} dial_stage_t;

typedef struct bt_deferred_evt {
    uint16_t len;
    uint8_t  data[260];
} bt_deferred_evt_t;

struct hicar_bt_dual {
    hicar_hci_transport_t    transport;
    hicar_bt_dual_config_t   cfg;
    hicar_bt_dual_callbacks_t cbs;
    hicar_bt_dual_stats_t    stats;

    /* Strict lock order (NEVER invert): adv_lock -> cmd_lock -> state_lock
     * Separate acl_tx_lock serializes send_acl() and is NEVER held with state_lock/cmd_lock. */
    bt_mutex_t               adv_lock;
    bt_mutex_t               cmd_lock;
    bt_mutex_t               state_lock;
    bt_mutex_t               acl_tx_lock;

    bool                     shutting_down;
    bt_thread_t              worker_thread;
    bool                     worker_running;
    bool                     worker_stop_req;

    /* Deferred non-matching HCI Events collected inside hci_cmd_sync() */
    bt_deferred_evt_t        deferred_evts[BT_DEFERRED_EVT_Q_CAP];
    uint32_t                 def_head, def_tail, def_count;

    /* Controller ACL MTUs, LE ACL flow control & BD_ADDR validity */
    uint16_t                 br_acl_mtu;
    uint16_t                 le_acl_mtu;
    uint16_t                 br_acl_max_pkts;
    uint16_t                 le_acl_max_pkts;
    uint16_t                 le_acl_inflight;
    bool                     bd_addr_valid;

    /* BLE Connection + ATT/GATT State */
    bool                     le_connected;
    uint16_t                 le_conn_handle;
    uint8_t                  le_peer_addr_lsb[6];
    uint16_t                 att_mtu;
    uint16_t                 gatt_sc_cccd;
    uint16_t                 fe35_2a01_cccd;
    uint16_t                 fe35_2a03_cccd;
    uint16_t                 union_cccd;
    bool                     union_pin_verified;
    bool                     union_ntf_pending_ack;
    uint16_t                 union_ntf_frags;
    uint8_t                  le_l2_rx_buf[BT_LE_L2CAP_RX_CAP];
    uint16_t                 le_l2_rx_cid;
    uint16_t                 le_l2_rx_expected;
    uint16_t                 le_l2_rx_got;
    bool                     le_l2_rx_active;
    uint8_t                  prep_buf[BT_BLE_MAX_JSON_LEN];
    uint16_t                 prep_handle;
    uint16_t                 prep_len;
    bool                     prep_active;

    /* BLE Advertising Rotation & Shared ICCOA Proxy Hub */
    hicar_ble_adv_slot_t     active_adv_slot;
    hicar_ble_adv_slot_t     adv_lock_slot;
    uint64_t                 adv_lock_until_ms;
    uint64_t                 last_adv_switch_ms;
    bool                     adv_dirty;
    uint8_t                  hicar_adv_seq;
    uint8_t                  iccoa_adv_serial;

    bt_sock_t                hub_sock;
    uint16_t                 hub_bound_port;
    bool                     hub_file_present;
    uint64_t                 last_hub_hb_ms;
    bool                     iccoa_registered;
    bool                     iccoa_paused;
    uint16_t                 iccoa_reply_port;
    uint64_t                 iccoa_last_sync_ms;
    hicar_iccoa_proxy_creds_t iccoa_creds;
    char                     iccoa_pin[16];
    char                     iccoa_trusted_ids[HICAR_ICCOA_MAX_TRUSTED_IDS][HICAR_ICCOA_TRUSTED_ID_MAX_LEN];
    size_t                   iccoa_trusted_id_count;

    /* BR/EDR Classic Connection + L2CAP + SDP Client + RFCOMM State */
    bool                     br_connected;
    uint16_t                 br_conn_handle;
    uint8_t                  br_peer_addr_lsb[6];
    uint8_t                  br_peer_mac_msb[6];
    uint8_t                  br_l2_rx_buf[BT_BR_L2CAP_RX_CAP];
    uint16_t                 br_l2_rx_cid;
    uint16_t                 br_l2_rx_expected;
    uint16_t                 br_l2_rx_got;
    bool                     br_l2_rx_active;

    uint8_t                  l2_sig_ident;
    uint16_t                 l2_next_cid;
    l2cap_ch_t               l2_chs[BT_L2CAP_MAX_CH];

    /* SDP Client state (for active reverse-dial) */
    uint16_t                 sdp_cli_txn_id;
    uint16_t                 sdp_cli_target_uuid16;
    bool                     sdp_cli_tried_uuid16_fallback;
    uint8_t                  sdp_cli_buf[BT_SDP_CLI_BUF_CAP];
    size_t                   sdp_cli_len;
    uint16_t                 sdp_cli_l2_cid;

    /* RFCOMM Multiplexer & DLCI table */
    bool                     rf_mux_up;
    bool                     rf_mux_initiator;
    bool                     rf_mux_wait_ua;
    uint16_t                 rf_l2_cid;
    rfcomm_dlc_t             rf_dlcs[BT_RFCOMM_MAX_DLCS];

    /* Active Reverse-Dial State Machine */
    dial_stage_t             dial_stage;
    hicar_rfcomm_channel_t   dial_target_ch;
    uint8_t                  dial_target_mac_msb[6];
    uint8_t                  dial_target_scn;
};

static const char *adv_slot_name(hicar_ble_adv_slot_t slot);
static void bt_lock_adv_slot_locked(hicar_bt_dual_t *ctx,
                                    hicar_ble_adv_slot_t slot,
                                    uint32_t duration_ms,
                                    bool *out_changed,
                                    uint32_t *out_eff_ms);

/* Forward declarations */
static int  hci_cmd_sync(hicar_bt_dual_t *ctx, uint16_t opcode,
                         const uint8_t *params, uint8_t param_len,
                         uint8_t *out_rsp, size_t *out_rsp_len,
                         uint8_t *out_status);
static int  bt_send_l2cap_pdu(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                              bool is_bredr, uint16_t cid,
                              const uint8_t *pdu, size_t pdu_len);
static int  bt_adv_sync_state(hicar_bt_dual_t *ctx, bool force_reprogram, bool allow_rotate);
static void br_reset_stack_state(hicar_bt_dual_t *ctx, bool notify_disconnect, uint8_t reason);
static void l2cap_initiate_conn(hicar_bt_dual_t *ctx, uint16_t psm, l2_ch_role_t role);
static void l2cap_send_disconn_req(hicar_bt_dual_t *ctx, l2cap_ch_t *ch);
static void rfcomm_start_client_dlc(hicar_bt_dual_t *ctx, hicar_rfcomm_channel_t ch_type, uint8_t scn);
static void rfcomm_flush_tx(hicar_bt_dual_t *ctx, rfcomm_dlc_t *dlc);
static void sdp_client_send_query(hicar_bt_dual_t *ctx, uint16_t local_cid,
                                  const uint8_t *cont_state, uint8_t cont_len);
static void hub_send_iccoa_client_info_udp(hicar_bt_dual_t *ctx,
                                           const char *pin,
                                           const char *peer_bt_mac,
                                           const char *client_json,
                                           size_t client_json_len);

/* ============================================================================
 * 5. Synchronous HCI Command Engine & Deferred Event Queue
 * ============================================================================ */

static uint16_t bt_le_acl_eff_window_locked(const hicar_bt_dual_t *ctx) {
    uint16_t max_p = ctx->le_acl_max_pkts ? ctx->le_acl_max_pkts : BT_LE_ACL_DEFAULT_MAX_PKTS;
    uint16_t eff   = (max_p < HICAR_BLE_LE_ACL_TX_WINDOW) ? max_p : (uint16_t)HICAR_BLE_LE_ACL_TX_WINDOW;
    return (eff >= 1u) ? eff : 1u;
}

static void bt_reset_session_locked(hicar_bt_dual_t *ctx) {
    ctx->def_head = ctx->def_tail = ctx->def_count = 0u;
    ctx->bd_addr_valid       = false;
    ctx->le_connected        = false;
    ctx->le_conn_handle      = 0xFFFFu;
    ctx->le_acl_inflight     = 0u;
    ctx->att_mtu             = BT_ATT_DEFAULT_MTU;
    ctx->gatt_sc_cccd        = 0u;
    ctx->fe35_2a01_cccd      = 0u;
    ctx->fe35_2a03_cccd      = 0u;
    ctx->union_cccd          = 0u;
    ctx->union_pin_verified  = false;
    ctx->union_ntf_pending_ack = false;
    ctx->union_ntf_frags     = 0u;
    ctx->le_l2_rx_active     = false;
    ctx->le_l2_rx_got        = 0u;
    ctx->prep_active         = false;
    ctx->prep_len            = 0u;
    ctx->br_connected        = false;
    ctx->br_conn_handle      = 0xFFFFu;
    ctx->br_l2_rx_active     = false;
    ctx->br_l2_rx_got        = 0u;
    ctx->active_adv_slot     = HICAR_ADV_SLOT_NONE;
    ctx->stats.adv_enabled   = false;
    ctx->stats.active_adv_slot = HICAR_ADV_SLOT_NONE;
    ctx->stats.ble_connected   = false;
    ctx->stats.ble_conn_handle = 0xFFFFu;
    ctx->stats.ble_att_mtu     = BT_ATT_DEFAULT_MTU;
    ctx->stats.le_acl_inflight = 0u;
    ctx->stats.union_ntf_pending_ack = false;
    ctx->stats.br_connected  = false;
    ctx->stats.br_conn_handle = 0xFFFFu;
    ctx->stats.rfcomm_fe35_open = false;
    ctx->stats.rfcomm_fe36_open = false;
    memset(ctx->l2_chs, 0, sizeof(ctx->l2_chs));
    memset(ctx->rf_dlcs, 0, sizeof(ctx->rf_dlcs));
    ctx->rf_mux_up        = false;
    ctx->rf_mux_initiator = false;
    ctx->rf_mux_wait_ua   = false;
    ctx->rf_l2_cid        = 0u;
    ctx->sdp_cli_l2_cid   = 0u;
    ctx->sdp_cli_len      = 0u;
    ctx->dial_stage       = DIAL_IDLE;
}

static void bt_defer_evt_locked(hicar_bt_dual_t *ctx, const uint8_t *evt, size_t len) {
    if (len == 0u || len > sizeof(ctx->deferred_evts[0].data)) return;
    if (ctx->def_count >= BT_DEFERRED_EVT_Q_CAP) {
        uint8_t dropped = ctx->deferred_evts[ctx->def_head].data[0];
        ctx->def_head = (ctx->def_head + 1u) % BT_DEFERRED_EVT_Q_CAP;
        ctx->def_count--;
        HICAR_LOGW(TAG, "Deferred HCI event queue full (%u), dropped oldest evt=0x%02x",
                   (unsigned)BT_DEFERRED_EVT_Q_CAP, (unsigned)dropped);
    }
    bt_deferred_evt_t *slot = &ctx->deferred_evts[ctx->def_tail];
    slot->len = (uint16_t)len;
    memcpy(slot->data, evt, len);
    ctx->def_tail = (ctx->def_tail + 1u) % BT_DEFERRED_EVT_Q_CAP;
    ctx->def_count++;
}

/* BT Core Spec Vol 2/4 Part E 7.7.19 Number_Of_Completed_Packets (0x13):
 * STRICT non-interleaved layout:
 *   params[0] = num_handles (N)
 *   params[1 + 2*i]       = Connection_Handle[i] & 0x0FFF (i = 0..N-1)
 *   params[1 + 2*N + 2*i] = HC_Num_Of_Completed_Packets[i] (i = 0..N-1) */
static void bt_process_num_comp_pkts(hicar_bt_dual_t *ctx, const uint8_t *evt, size_t len) {
    if (!ctx || !evt || len < 3u) return;
    uint8_t plen = evt[1];
    size_t avail = len - 2u;
    if ((size_t)plen < 1u || avail < 1u || avail < (size_t)plen) {
        HICAR_LOGW(TAG, "Malformed HCI Number_Of_Completed_Packets(0x13): len=%zu plen=%u",
                   len, (unsigned)plen);
        return;
    }
    const uint8_t *params = evt + 2u;
    uint8_t num_handles = params[0];
    if ((size_t)plen < 1u + 4u * (size_t)num_handles) {
        HICAR_LOGW(TAG, "Truncated HCI Number_Of_Completed_Packets(0x13): plen=%u num_handles=%u",
                   (unsigned)plen, (unsigned)num_handles);
        return;
    }

    bool ntf_acked = false;
    uint16_t ntf_ack_frags = 0u;

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.le_num_comp_evts_rx++;
    for (size_t i = 0u; i < (size_t)num_handles; i++) {
        uint16_t hdl = (uint16_t)(hicar_rd_le16(params + 1u + 2u * i) & 0x0FFFu);
        uint16_t cnt = hicar_rd_le16(params + 1u + 2u * (size_t)num_handles + 2u * i);
        if (ctx->le_connected && ctx->le_conn_handle == hdl) {
            if (cnt >= ctx->le_acl_inflight) {
                ctx->le_acl_inflight = 0u;
            } else {
                ctx->le_acl_inflight = (uint16_t)(ctx->le_acl_inflight - cnt);
            }
            ctx->stats.le_acl_inflight = ctx->le_acl_inflight;
            ctx->stats.le_acl_pkts_completed += (uint64_t)cnt;
            if (ctx->union_ntf_pending_ack && ctx->le_acl_inflight == 0u) {
                ctx->union_ntf_pending_ack       = false;
                ntf_ack_frags                    = ctx->union_ntf_frags;
                ctx->union_ntf_frags             = 0u;
                ctx->stats.union_ntf_pending_ack = false;
                ctx->stats.union_ntf_acked++;
                ntf_acked = true;
            }
        }
    }
    bt_mutex_unlock(&ctx->state_lock);

    if (ntf_acked) {
        HICAR_LOGI(TAG, "UnionShare ...9102 Notify ACKed by controller (frags=%u completed, inflight=0)",
                   (unsigned)ntf_ack_frags);
    }
}

/* BT Core Spec Vol 4 Part E 7.7.26 Data_Buffer_Overflow (0x1A) */
static void bt_process_data_buf_overflow(hicar_bt_dual_t *ctx, const uint8_t *evt, size_t len) {
    uint8_t link_type = (evt && len >= 3u) ? evt[2] : 0xFFu;
    const char *ltype_str = (link_type == 0x00u) ? "SCO" :
                            (link_type == 0x01u) ? "ACL" : "UNKNOWN";
    bool le_con = false;
    uint16_t le_hdl = 0xFFFFu, inflight = 0u, max_pkts = 0u;
    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.hci_data_buf_overflows++;
    le_con   = ctx->le_connected;
    le_hdl   = ctx->le_conn_handle;
    inflight = ctx->le_acl_inflight;
    max_pkts = ctx->le_acl_max_pkts;
    bt_mutex_unlock(&ctx->state_lock);
    HICAR_LOGE(TAG, "HCI Data_Buffer_Overflow (0x1A): link_type=0x%02x (%s) le_con=%d le_hdl=0x%04x le_inflight=%u/%u",
               (unsigned)link_type, ltype_str, le_con ? 1 : 0, (unsigned)le_hdl,
               (unsigned)inflight, (unsigned)max_pkts);
}

static size_t bt_pop_deferred_evt(hicar_bt_dual_t *ctx, uint8_t *out, size_t cap) {
    size_t n = 0u;
    bt_mutex_lock(&ctx->state_lock);
    if (ctx->def_count > 0u) {
        bt_deferred_evt_t *slot = &ctx->deferred_evts[ctx->def_head];
        n = HICAR_MIN((size_t)slot->len, cap);
        memcpy(out, slot->data, n);
        ctx->def_head = (ctx->def_head + 1u) % BT_DEFERRED_EVT_Q_CAP;
        ctx->def_count--;
    }
    bt_mutex_unlock(&ctx->state_lock);
    return n;
}

static int hci_cmd_sync(hicar_bt_dual_t *ctx, uint16_t opcode,
                        const uint8_t *params, uint8_t param_len,
                        uint8_t *out_rsp, size_t *out_rsp_len,
                        uint8_t *out_status) {
    if (!ctx || !ctx->transport.ops || !ctx->transport.ops->send_cmd || !ctx->transport.ops->recv_evt) {
        return HICAR_ERR_INVAL;
    }
    uint8_t cmd_buf[258];
    hicar_wr_le16(cmd_buf, opcode);
    cmd_buf[2] = param_len;
    if (param_len > 0u && params) {
        memcpy(cmd_buf + 3u, params, param_len);
    }

    uint32_t to_ms = ctx->cfg.cmd_timeout_ms ? ctx->cfg.cmd_timeout_ms : 2000u;

    bt_mutex_lock(&ctx->cmd_lock);
    int rc = ctx->transport.ops->send_cmd(ctx->transport.impl, cmd_buf, (size_t)param_len + 3u, to_ms);
    if (rc != HICAR_OK) {
        bt_mutex_unlock(&ctx->cmd_lock);
        return rc;
    }
    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.hci_cmds_sent++;
    bt_mutex_unlock(&ctx->state_lock);

    uint64_t deadline = hicar_monotonic_ms() + (uint64_t)to_ms;
    uint8_t evt[260];
    int wait_rc = HICAR_ERR_TIMEOUT;

    for (;;) {
        uint64_t now = hicar_monotonic_ms();
        uint32_t rem = (now < deadline) ? (uint32_t)(deadline - now) : 0u;
        int n = ctx->transport.ops->recv_evt(ctx->transport.impl, evt, sizeof(evt),
                                             rem > 0u ? rem : 1u);
        if (n < 0) {
            wait_rc = n;
            break;
        }
        if (n == 0) {
            if (hicar_monotonic_ms() >= deadline) {
                wait_rc = HICAR_ERR_TIMEOUT;
                break;
            }
            continue;
        }

        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.hci_evts_rx++;
        bt_mutex_unlock(&ctx->state_lock);

        if (n >= 5 && evt[0] == HICAR_HCI_EVT_CMD_COMPLETE) {
            uint16_t rsp_op = hicar_rd_le16(evt + 3u);
            if (rsp_op == opcode) {
                size_t ret_len = (size_t)n - 5u;
                uint8_t st = (ret_len >= 1u) ? evt[5] : 0xFFu;
                if (out_status) *out_status = st;
                if (out_rsp && out_rsp_len) {
                    size_t copy_n = HICAR_MIN(ret_len, *out_rsp_len);
                    if (copy_n > 0u) memcpy(out_rsp, evt + 5u, copy_n);
                    *out_rsp_len = ret_len;
                }
                wait_rc = (st == 0x00u) ? HICAR_OK : HICAR_ERR_PROTO;
                break;
            }
        } else if (n >= 6 && evt[0] == HICAR_HCI_EVT_CMD_STATUS) {
            uint16_t rsp_op = hicar_rd_le16(evt + 4u);
            if (rsp_op == opcode) {
                uint8_t st = evt[2];
                if (out_status) *out_status = st;
                if (out_rsp_len) *out_rsp_len = 0u;
                wait_rc = (st == 0x00u) ? HICAR_OK : HICAR_ERR_PROTO;
                break;
            }
        }

        if (evt[0] == HICAR_HCI_EVT_NUM_COMP_PKTS) {
            bt_process_num_comp_pkts(ctx, evt, (size_t)n);
        } else if (evt[0] == HICAR_HCI_EVT_DATA_BUF_OVERFLOW) {
            bt_process_data_buf_overflow(ctx, evt, (size_t)n);
        } else {
            bt_mutex_lock(&ctx->state_lock);
            bt_defer_evt_locked(ctx, evt, (size_t)n);
            bt_mutex_unlock(&ctx->state_lock);
        }
    }

    bt_mutex_unlock(&ctx->cmd_lock);
    return wait_rc;
}

/* ============================================================================
 * 6. Realtek RTL8761B Firmware Loader (External Override -> Embedded Fallback)
 * ============================================================================ */

static int bt_read_optional_file(const char *path, size_t max_bytes,
                                 uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0u;
    if (!path || path[0] == '\0') return HICAR_ERR_NOT_FOUND;
    FILE *fp = fopen(path, "rb");
    if (!fp) return HICAR_ERR_NOT_FOUND;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return HICAR_ERR_IO;
    }
    long sz = ftell(fp);
    if (sz <= 0 || (size_t)sz > max_bytes) {
        fclose(fp);
        return HICAR_ERR_OVERFLOW;
    }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        fclose(fp);
        return HICAR_ERR_NOMEM;
    }
    size_t got = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    if (got != (size_t)sz) {
        free(buf);
        return HICAR_ERR_IO;
    }
    *out_buf = buf;
    *out_len = got;
    return HICAR_OK;
}

static int bt_rtl8761b_download_epatch(hicar_bt_dual_t *ctx) {
    uint8_t rom_rsp[8];
    size_t rom_rsp_len = sizeof(rom_rsp);
    uint8_t st = 0u;
    uint8_t rom_ver = 0u;
    int rc = hci_cmd_sync(ctx, HICAR_RTL_HCI_OP_READ_ROM_VER, NULL, 0u,
                          rom_rsp, &rom_rsp_len, &st);
    if (rc == HICAR_OK && rom_rsp_len >= 2u) {
        rom_ver = rom_rsp[1];
    } else {
        HICAR_LOGW(TAG, "RTL_Read_ROM_Version(0xFC6D) rc=%d st=0x%02x; fallback rom_ver=0",
                   rc, (unsigned)st);
        rom_ver = 0u;
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.rom_version = rom_ver;
    bt_mutex_unlock(&ctx->state_lock);

    uint8_t *ext_fw = NULL;
    size_t ext_fw_len = 0u;
    const uint8_t *fw_ptr = hicar_rtl8761b_fw_data;
    size_t fw_len = sizeof(hicar_rtl8761b_fw_data);
    bool used_ext = false;

    if (bt_read_optional_file(ctx->cfg.fw_override_path, 256u * 1024u,
                              &ext_fw, &ext_fw_len) == HICAR_OK) {
        hicar_rtl_epatch_info_t probe;
        if (hicar_rtl_epatch_select_patch(ext_fw, ext_fw_len, rom_ver, &probe) == HICAR_OK) {
            fw_ptr   = ext_fw;
            fw_len   = ext_fw_len;
            used_ext = true;
            HICAR_LOGI(TAG, "Using external RTL8761B EPATCH override: %s (%u B, fw_ver=0x%08x)",
                       ctx->cfg.fw_override_path, (unsigned)ext_fw_len, (unsigned)probe.fw_version);
        } else {
            HICAR_LOGW(TAG, "External override %s invalid for rom_ver=%u; using embedded image",
                       ctx->cfg.fw_override_path, (unsigned)rom_ver);
            free(ext_fw);
            ext_fw = NULL;
        }
    }

    uint8_t *ext_cfg = NULL;
    size_t ext_cfg_len = 0u;
    (void)bt_read_optional_file(ctx->cfg.cfg_override_path, 4096u, &ext_cfg, &ext_cfg_len);

    uint8_t *dl_buf = NULL;
    size_t dl_len = 0u;
    uint32_t fw_ver = 0u;
    rc = hicar_rtl_epatch_build_payload(fw_ptr, fw_len, rom_ver, ext_cfg, ext_cfg_len,
                                        &dl_buf, &dl_len, &fw_ver);
    free(ext_fw);
    free(ext_cfg);
    if (rc != HICAR_OK) {
        HICAR_LOGE(TAG, "Failed to build RTL8761B EPATCH payload for rom_ver=%u (rc=%d)",
                   (unsigned)rom_ver, rc);
        return rc;
    }

    uint32_t frag_num = (uint32_t)(dl_len / HICAR_RTL_FRAG_LEN) + 1u;
    HICAR_LOGI(TAG, "Downloading RTL8761B EPATCH (rom_ver=%u chip_id=%u fw_ver=0x%08x payload=%uB frags=%u ext=%d)",
               (unsigned)rom_ver, (unsigned)(rom_ver + 1u), (unsigned)fw_ver,
               (unsigned)dl_len, (unsigned)frag_num, used_ext ? 1 : 0);

    size_t offset = 0u;
    uint8_t idx = 0u;
    uint8_t pkt[1u + HICAR_RTL_FRAG_LEN];
    for (uint32_t i = 0; i < frag_num; i++) {
        bool is_last = ((i + 1u) == frag_num);
        size_t chunk_len = is_last ? (dl_len % HICAR_RTL_FRAG_LEN) : HICAR_RTL_FRAG_LEN;
        uint8_t pkt_idx = is_last ? (uint8_t)(idx | 0x80u) : idx;
        pkt[0] = pkt_idx;
        if (chunk_len > 0u) memcpy(pkt + 1u, dl_buf + offset, chunk_len);

        uint8_t dl_rsp[8];
        size_t dl_rsp_len = sizeof(dl_rsp);
        st = 0u;
        rc = hci_cmd_sync(ctx, HICAR_RTL_HCI_OP_DOWNLOAD, pkt, (uint8_t)(1u + chunk_len),
                          dl_rsp, &dl_rsp_len, &st);
        if (rc != HICAR_OK) {
            HICAR_LOGE(TAG, "RTL8761B 0xFC20 frag %u/%u failed: rc=%d st=0x%02x",
                       (unsigned)(i + 1u), (unsigned)frag_num, rc, (unsigned)st);
            free(dl_buf);
            return rc;
        }
        offset += chunk_len;
        idx++;
        if (idx == 0x80u) idx = 0x01u;
    }
    free(dl_buf);

    uint8_t ver_rsp[16];
    size_t ver_len = sizeof(ver_rsp);
    uint16_t new_lmp = HICAR_RTL_LMP_SUBVER_8761_ROM;
    for (int attempt = 0; attempt < 3; attempt++) {
        ver_len = sizeof(ver_rsp);
        st = 0u;
        rc = hci_cmd_sync(ctx, HICAR_HCI_OP_READ_LOCAL_VER, NULL, 0u, ver_rsp, &ver_len, &st);
        if (rc == HICAR_OK && ver_len >= 9u) {
            new_lmp = hicar_rd_le16(ver_rsp + 7u);
            if (new_lmp != HICAR_RTL_LMP_SUBVER_8761_ROM) break;
        }
        hicar_sleep_ms(30u);
    }
    if (rc != HICAR_OK || new_lmp == HICAR_RTL_LMP_SUBVER_8761_ROM) {
        HICAR_LOGE(TAG, "RTL8761B EPATCH verify failed: lmp_subver=0x%04x", (unsigned)new_lmp);
        return HICAR_ERR_PROTO;
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.fw_patched_this_boot  = true;
    ctx->stats.fw_used_external_file = used_ext;
    ctx->stats.fw_frags_sent         = frag_num;
    ctx->stats.lmp_subver_active     = new_lmp;
    bt_mutex_unlock(&ctx->state_lock);

    HICAR_LOGI(TAG, "RTL8761B EPATCH active! LMP subver 0x8761 -> 0x%04x (%u frags)",
               (unsigned)new_lmp, (unsigned)frag_num);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_RESET, NULL, 0u, NULL, NULL, &st);
    return HICAR_OK;
}

/* ============================================================================
 * 7. Fragmented L2CAP ACL TX (BR/EDR & LE)
 * ============================================================================ */

/* Pump HCI events (WITHOUT holding acl_tx_lock / adv_lock / state_lock) until LE ACL
 * controller credit returns (< le_acl_max_pkts), current LE handle disconnects, or timeout.
 * Strictly obeys lock order: cmd_lock -> state_lock; defers non-0x13/0x1A events to prevent
 * reentrant att_handle_pdu() recursion while losing zero events. */
static int bt_wait_le_acl_credit(hicar_bt_dual_t *ctx, uint16_t conn_handle, uint32_t max_wait_ms) {
    if (!ctx || !ctx->transport.ops || !ctx->transport.ops->recv_evt) {
        return HICAR_ERR_TIMEOUT;
    }

    uint64_t deadline = hicar_monotonic_ms() + (uint64_t)max_wait_ms;
    uint8_t evt[260];

    for (;;) {
        bool online = false;
        bool has_credit = false;
        uint16_t inflight = 0u, max_pkts = BT_LE_ACL_DEFAULT_MAX_PKTS, eff_win = HICAR_BLE_LE_ACL_TX_WINDOW;

        bt_mutex_lock(&ctx->state_lock);
        online   = (!ctx->shutting_down && ctx->le_connected && ctx->le_conn_handle == conn_handle);
        max_pkts = ctx->le_acl_max_pkts ? ctx->le_acl_max_pkts : BT_LE_ACL_DEFAULT_MAX_PKTS;
        eff_win  = bt_le_acl_eff_window_locked(ctx);
        inflight = ctx->le_acl_inflight;
        has_credit = (inflight < eff_win);
        bt_mutex_unlock(&ctx->state_lock);

        if (!online) {
            return HICAR_ERR_IO;
        }
        if (has_credit) {
            return HICAR_OK;
        }

        uint64_t now = hicar_monotonic_ms();
        if (now >= deadline) {
            HICAR_LOGW(TAG, "LE ACL flow-control wait timed out after %ums (hdl=0x%04x inflight=%u/%u max=%u)",
                       (unsigned)max_wait_ms, (unsigned)conn_handle,
                       (unsigned)inflight, (unsigned)eff_win, (unsigned)max_pkts);
            return HICAR_ERR_TIMEOUT;
        }

        uint32_t rem = (uint32_t)(deadline - now);
        uint32_t slice = HICAR_MIN(rem, BT_LE_ACL_FC_POLL_SLICE_MS);
        uint64_t t_before = now;

        bt_mutex_lock(&ctx->cmd_lock);
        int n = ctx->transport.ops->recv_evt(ctx->transport.impl, evt, sizeof(evt), slice);
        bt_mutex_unlock(&ctx->cmd_lock);

        if (n < 0) {
            return n;
        }
        if (n == 0) {
            if (hicar_monotonic_ms() == t_before && hicar_monotonic_ms() < deadline) {
                hicar_sleep_ms(1u);
            }
            continue;
        }

        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.hci_evts_rx++;
        bt_mutex_unlock(&ctx->state_lock);

        if (evt[0] == HICAR_HCI_EVT_NUM_COMP_PKTS) {
            bt_process_num_comp_pkts(ctx, evt, (size_t)n);
        } else if (evt[0] == HICAR_HCI_EVT_DATA_BUF_OVERFLOW) {
            bt_process_data_buf_overflow(ctx, evt, (size_t)n);
        } else if (evt[0] == HICAR_HCI_EVT_DISCONN_COMPLETE) {
            bt_mutex_lock(&ctx->state_lock);
            bt_defer_evt_locked(ctx, evt, (size_t)n);
            bt_mutex_unlock(&ctx->state_lock);
            if (n >= 6 && evt[2] == 0x00u) {
                uint16_t dhdl = (uint16_t)(hicar_rd_le16(evt + 3u) & 0x0FFFu);
                if (dhdl == conn_handle) {
                    HICAR_LOGW(TAG, "LE ACL TX aborted: Disconnection_Complete (hdl=0x%04x reason=0x%02x) during FC wait",
                               (unsigned)dhdl, (unsigned)evt[5]);
                    return HICAR_ERR_IO;
                }
            }
        } else {
            bt_mutex_lock(&ctx->state_lock);
            bt_defer_evt_locked(ctx, evt, (size_t)n);
            bt_mutex_unlock(&ctx->state_lock);
        }
    }
}

static int bt_send_l2cap_pdu(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                             bool is_bredr, uint16_t cid,
                             const uint8_t *pdu, size_t pdu_len) {
    if (!ctx || !ctx->transport.ops || !ctx->transport.ops->send_acl) {
        return HICAR_ERR_INVAL;
    }
    if (pdu_len > BT_BR_L2CAP_RX_CAP) {
        return HICAR_ERR_OVERFLOW;
    }

    uint8_t l2cap[4u + BT_BR_L2CAP_RX_CAP];
    hicar_wr_le16(l2cap + 0u, (uint16_t)pdu_len);
    hicar_wr_le16(l2cap + 2u, cid);
    if (pdu_len > 0u) {
        memcpy(l2cap + 4u, pdu, pdu_len);
    }
    size_t total = 4u + pdu_len;

    bt_mutex_lock(&ctx->state_lock);
    uint16_t acl_mtu = is_bredr
                       ? (ctx->br_acl_mtu ? ctx->br_acl_mtu : 1021u)
                       : (ctx->le_acl_mtu ? ctx->le_acl_mtu : 27u);
    bt_mutex_unlock(&ctx->state_lock);
    if (acl_mtu > 1021u) acl_mtu = 1021u;
    if (acl_mtu < 27u) acl_mtu = 27u;

    uint8_t acl_pkt[4u + 1024u];
    size_t off = 0u;
    int rc = HICAR_OK;

    if (is_bredr) {
        /* BR/EDR path: serialize whole L2CAP PDU under leaf acl_tx_lock (never holds state_lock) */
        uint64_t frags_sent = 0u;
        bt_mutex_lock(&ctx->acl_tx_lock);
        while (off < total) {
            size_t chunk = HICAR_MIN(total - off, (size_t)acl_mtu);
            /* BT Core Spec Vol 4 Part E 5.4.2: BR/EDR start PB=0b10 (0x2000), cont PB=0b01 (0x1000) */
            uint16_t pb = (off == 0u) ? 0x2000u : 0x1000u;
            uint16_t hflags = (uint16_t)((conn_handle & 0x0FFFu) | pb);
            hicar_wr_le16(acl_pkt + 0u, hflags);
            hicar_wr_le16(acl_pkt + 2u, (uint16_t)chunk);
            memcpy(acl_pkt + 4u, l2cap + off, chunk);

            rc = ctx->transport.ops->send_acl(ctx->transport.impl, acl_pkt, 4u + chunk, 2000u);
            if (rc != HICAR_OK) break;
            frags_sent++;
            off += chunk;
        }
        bt_mutex_unlock(&ctx->acl_tx_lock);
        if (frags_sent > 0u) {
            bt_mutex_lock(&ctx->state_lock);
            ctx->stats.acl_pkts_tx += frags_sent;
            bt_mutex_unlock(&ctx->state_lock);
        }
        return rc;
    }

    /* LE path: strict per-fragment HCI LE ACL credit flow control (0x13 Number_Of_Completed_Packets).
     * Never holds acl_tx_lock while pumping recv_evt(); reserves credit before send_acl() and rolls
     * back on TX error so concurrent 0x13 events can never underflow inflight accounting. */
    while (off < total) {
        size_t chunk = HICAR_MIN(total - off, (size_t)acl_mtu);
        /* BT Core Spec Vol 4 Part E 5.4.2: LE Host->Controller start PB=0b00 (0x0000), cont PB=0b01 (0x1000) */
        uint16_t pb = (off == 0u) ? 0x0000u : 0x1000u;
        uint16_t hflags = (uint16_t)((conn_handle & 0x0FFFu) | pb);
        hicar_wr_le16(acl_pkt + 0u, hflags);
        hicar_wr_le16(acl_pkt + 2u, (uint16_t)chunk);
        memcpy(acl_pkt + 4u, l2cap + off, chunk);

        for (;;) {
            bool online = false;
            bool need_wait = false;
            bt_mutex_lock(&ctx->state_lock);
            online = (!ctx->shutting_down && ctx->le_connected && ctx->le_conn_handle == conn_handle);
            if (online) {
                uint16_t eff_win = bt_le_acl_eff_window_locked(ctx);
                if (ctx->le_acl_inflight < eff_win) {
                    ctx->le_acl_inflight++;
                    ctx->stats.le_acl_inflight = ctx->le_acl_inflight;
                } else {
                    ctx->stats.le_acl_fc_waits++;
                    need_wait = true;
                }
            }
            bt_mutex_unlock(&ctx->state_lock);

            if (!online) {
                rc = HICAR_ERR_IO;
                break;
            }
            if (!need_wait) {
                break;
            }
            rc = bt_wait_le_acl_credit(ctx, conn_handle, BT_LE_ACL_FC_WAIT_MAX_MS);
            if (rc != HICAR_OK) {
                break;
            }
        }
        if (rc != HICAR_OK) break;

        bt_mutex_lock(&ctx->acl_tx_lock);
        rc = ctx->transport.ops->send_acl(ctx->transport.impl, acl_pkt, 4u + chunk, 2000u);
        bt_mutex_unlock(&ctx->acl_tx_lock);

        if (rc != HICAR_OK) {
            bt_mutex_lock(&ctx->state_lock);
            if (ctx->le_connected && ctx->le_conn_handle == conn_handle && ctx->le_acl_inflight > 0u) {
                ctx->le_acl_inflight--;
                ctx->stats.le_acl_inflight = ctx->le_acl_inflight;
            }
            bt_mutex_unlock(&ctx->state_lock);
            HICAR_LOGW(TAG, "LE ACL send_acl failed (hdl=0x%04x off=%zu/%zu rc=%d/%s)",
                       (unsigned)conn_handle, off, total, rc, hicar_err_str(rc));
            break;
        }

        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.acl_pkts_tx++;
        bt_mutex_unlock(&ctx->state_lock);
        off += chunk;
    }
    return rc;
}

/* ============================================================================
 * 8. SDP Server (0xFE35 SCN=5, 0xFE36 SCN=6) & SDP Client (Active Dial)
 * ============================================================================ */

#define SDP_PDU_ERROR_RSP           0x01u
#define SDP_PDU_SVC_SEARCH_REQ      0x02u
#define SDP_PDU_SVC_SEARCH_RSP      0x03u
#define SDP_PDU_SVC_ATTR_REQ        0x04u
#define SDP_PDU_SVC_ATTR_RSP        0x05u
#define SDP_PDU_SVC_SEARCH_ATTR_REQ 0x06u
#define SDP_PDU_SVC_SEARCH_ATTR_RSP 0x07u

#define SDP_REC_HANDLE_FE35         0x00010001u
#define SDP_REC_HANDLE_FE36         0x00010002u

typedef struct sdp_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    bool     err;
} sdp_writer_t;

static void sw_init(sdp_writer_t *w, uint8_t *buf, size_t cap) {
    w->buf = buf; w->cap = cap; w->len = 0u; w->err = false;
}
static void sw_put_u8(sdp_writer_t *w, uint8_t v) {
    if (w->err || w->len + 1u > w->cap) { w->err = true; return; }
    w->buf[w->len++] = v;
}
static void sw_put_be16(sdp_writer_t *w, uint16_t v) {
    if (w->err || w->len + 2u > w->cap) { w->err = true; return; }
    hicar_wr_be16(w->buf + w->len, v);
    w->len += 2u;
}
static void sw_put_be32(sdp_writer_t *w, uint32_t v) {
    if (w->err || w->len + 4u > w->cap) { w->err = true; return; }
    hicar_wr_be32(w->buf + w->len, v);
    w->len += 4u;
}
static void sw_put_bytes(sdp_writer_t *w, const uint8_t *p, size_t n) {
    if (w->err || w->len + n > w->cap) { w->err = true; return; }
    memcpy(w->buf + w->len, p, n);
    w->len += n;
}
static void sw_put_de_u8(sdp_writer_t *w, uint8_t v) {
    sw_put_u8(w, 0x08u); sw_put_u8(w, v);
}
static void sw_put_de_u16(sdp_writer_t *w, uint16_t v) {
    sw_put_u8(w, 0x09u); sw_put_be16(w, v);
}
static void sw_put_de_u32(sdp_writer_t *w, uint32_t v) {
    sw_put_u8(w, 0x0Au); sw_put_be32(w, v);
}
static void sw_put_de_uuid16(sdp_writer_t *w, uint16_t u16) {
    sw_put_u8(w, 0x19u); sw_put_be16(w, u16);
}
static void sw_put_de_uuid128_from16(sdp_writer_t *w, uint16_t u16) {
    uint8_t u128[16];
    memcpy(u128, k_bt_base_uuid_be, 16u);
    hicar_wr_be16(u128 + 2u, u16);
    sw_put_u8(w, 0x1Cu);
    sw_put_bytes(w, u128, 16u);
}
static void sw_put_de_str(sdp_writer_t *w, const char *s) {
    size_t n = strlen(s);
    if (n <= 255u) {
        sw_put_u8(w, 0x25u);
        sw_put_u8(w, (uint8_t)n);
    } else {
        sw_put_u8(w, 0x26u);
        sw_put_be16(w, (uint16_t)n);
    }
    sw_put_bytes(w, (const uint8_t *)s, n);
}
/* Begin DES reserving 3 bytes (0x36 + BE16); sw_end_des shrinks to 0x35 + 1B if payload <= 255 */
static size_t sw_begin_des(sdp_writer_t *w) {
    size_t start = w->len;
    sw_put_u8(w, 0x36u);
    sw_put_be16(w, 0u);
    return start;
}
static void sw_end_des(sdp_writer_t *w, size_t start) {
    if (w->err || w->len < start + 3u) { w->err = true; return; }
    size_t body_len = w->len - (start + 3u);
    if (body_len <= 255u) {
        w->buf[start]     = 0x35u;
        w->buf[start + 1] = (uint8_t)body_len;
        if (body_len > 0u) {
            memmove(w->buf + start + 2u, w->buf + start + 3u, body_len);
        }
        w->len -= 1u;
    } else {
        hicar_wr_be16(w->buf + start + 1u, (uint16_t)body_len);
    }
}

/* Parse SDP Data Element header at buf[pos..len) */
static bool sdp_parse_de(const uint8_t *buf, size_t len, size_t *pos,
                         uint8_t *out_type, const uint8_t **out_val, size_t *out_vlen) {
    if (*pos >= len) return false;
    uint8_t hdr = buf[(*pos)++];
    uint8_t type = (uint8_t)(hdr >> 3);
    uint8_t sd   = (uint8_t)(hdr & 0x07u);
    size_t vlen = 0u;
    if (type == 0u) {
        vlen = 0u;
    } else if (sd <= 4u) {
        vlen = (size_t)1u << sd;
    } else if (sd == 5u) {
        if (*pos + 1u > len) return false;
        vlen = buf[(*pos)++];
    } else if (sd == 6u) {
        if (*pos + 2u > len) return false;
        vlen = hicar_rd_be16(buf + *pos);
        *pos += 2u;
    } else {
        if (*pos + 4u > len) return false;
        vlen = hicar_rd_be32(buf + *pos);
        *pos += 4u;
    }
    if (*pos + vlen > len) return false;
    *out_type = type;
    *out_val  = buf + *pos;
    *out_vlen = vlen;
    *pos += vlen;
    return true;
}

static bool sdp_uuid_to_128(const uint8_t *raw, size_t len, uint8_t out16[16]) {
    if (len == 2u) {
        memcpy(out16, k_bt_base_uuid_be, 16u);
        out16[2] = raw[0];
        out16[3] = raw[1];
        return true;
    }
    if (len == 4u) {
        memcpy(out16, k_bt_base_uuid_be, 16u);
        memcpy(out16, raw, 4u);
        return true;
    }
    if (len == 16u) {
        memcpy(out16, raw, 16u);
        return true;
    }
    return false;
}

typedef struct sdp_static_rec {
    uint32_t    handle;
    uint16_t    svc_uuid16; /* 0xFE35 or 0xFE36 */
    uint8_t     rfcomm_scn; /* 5 or 6 */
    const char *name;
} sdp_static_rec_t;

static const sdp_static_rec_t k_sdp_records[2] = {
    { SDP_REC_HANDLE_FE35, HICAR_BT_UUID16_HICAR_NEARBY, HICAR_RFCOMM_SCN_FE35, "HiCarNearby" },
    { SDP_REC_HANDLE_FE36, HICAR_BT_UUID16_HICAR_AUTH,   HICAR_RFCOMM_SCN_FE36, "HiCarAuth"   }
};

static bool sdp_rec_has_uuid128(const sdp_static_rec_t *rec, const uint8_t want16[16]) {
    static const uint16_t k_common_uuids[3] = { 0x0100u, 0x0003u, 0x1002u }; /* L2CAP, RFCOMM, BrowseRoot */
    uint8_t cand[16];
    memcpy(cand, k_bt_base_uuid_be, 16u);
    hicar_wr_be16(cand + 2u, rec->svc_uuid16);
    if (memcmp(cand, want16, 16u) == 0) return true;
    for (size_t i = 0; i < HICAR_ARRAY_LEN(k_common_uuids); i++) {
        hicar_wr_be16(cand + 2u, k_common_uuids[i]);
        if (memcmp(cand, want16, 16u) == 0) return true;
    }
    return false;
}

/* Parse ServiceSearchPattern DES (max 12 UUIDs per BT Core Spec) */
static bool sdp_match_search_pattern(const uint8_t *pat_val, size_t pat_len,
                                     const sdp_static_rec_t *rec) {
    size_t pos = 0u;
    int uuid_count = 0;
    while (pos < pat_len) {
        uint8_t t = 0;
        const uint8_t *v = NULL;
        size_t vl = 0;
        if (!sdp_parse_de(pat_val, pat_len, &pos, &t, &v, &vl)) return false;
        if (t != 3u) continue;
        uint8_t u128[16];
        if (!sdp_uuid_to_128(v, vl, u128)) return false;
        uuid_count++;
        if (!sdp_rec_has_uuid128(rec, u128)) return false;
    }
    return uuid_count > 0;
}

typedef struct sdp_attr_range {
    uint16_t lo;
    uint16_t hi;
} sdp_attr_range_t;

static size_t sdp_parse_attr_ranges(const uint8_t *list_val, size_t list_len,
                                    sdp_attr_range_t out[16]) {
    size_t pos = 0u, n = 0u;
    while (pos < list_len && n < 16u) {
        uint8_t t = 0;
        const uint8_t *v = NULL;
        size_t vl = 0;
        if (!sdp_parse_de(list_val, list_len, &pos, &t, &v, &vl)) break;
        if (t == 1u && vl == 2u) {
            uint16_t id = hicar_rd_be16(v);
            out[n].lo = id;
            out[n].hi = id;
            n++;
        } else if (t == 1u && vl == 4u) {
            out[n].lo = hicar_rd_be16(v);
            out[n].hi = hicar_rd_be16(v + 2u);
            n++;
        }
    }
    return n;
}

static bool sdp_attr_in_ranges(uint16_t id, const sdp_attr_range_t *ranges, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (id >= ranges[i].lo && id <= ranges[i].hi) return true;
    }
    return false;
}

static void sdp_serialize_record_attrs(sdp_writer_t *w, const sdp_static_rec_t *rec,
                                       const sdp_attr_range_t *ranges, size_t nranges) {
    size_t rec_des = sw_begin_des(w);

    /* 0x0000 ServiceRecordHandle */
    if (sdp_attr_in_ranges(0x0000u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0000u);
        sw_put_de_u32(w, rec->handle);
    }
    /* 0x0001 ServiceClassIDList (128-bit Huawei UUID) */
    if (sdp_attr_in_ranges(0x0001u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0001u);
        size_t s = sw_begin_des(w);
        sw_put_de_uuid128_from16(w, rec->svc_uuid16);
        sw_end_des(w, s);
    }
    /* 0x0004 ProtocolDescriptorList: L2CAP + RFCOMM(SCN) */
    if (sdp_attr_in_ranges(0x0004u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0004u);
        size_t outer = sw_begin_des(w);
        size_t l2 = sw_begin_des(w);
        sw_put_de_uuid16(w, 0x0100u); /* L2CAP */
        sw_end_des(w, l2);
        size_t rf = sw_begin_des(w);
        sw_put_de_uuid16(w, 0x0003u); /* RFCOMM */
        sw_put_de_u8(w, rec->rfcomm_scn);
        sw_end_des(w, rf);
        sw_end_des(w, outer);
    }
    /* 0x0005 BrowseGroupList */
    if (sdp_attr_in_ranges(0x0005u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0005u);
        size_t s = sw_begin_des(w);
        sw_put_de_uuid16(w, 0x1002u); /* PublicBrowseRoot */
        sw_end_des(w, s);
    }
    /* 0x0006 LanguageBaseAttributeIDList */
    if (sdp_attr_in_ranges(0x0006u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0006u);
        size_t s = sw_begin_des(w);
        sw_put_de_u16(w, 0x656Eu); /* "en" */
        sw_put_de_u16(w, 0x006Au); /* UTF-8 */
        sw_put_de_u16(w, 0x0100u); /* base offset */
        sw_end_des(w, s);
    }
    /* 0x0100 ServiceName */
    if (sdp_attr_in_ranges(0x0100u, ranges, nranges)) {
        sw_put_de_u16(w, 0x0100u);
        sw_put_de_str(w, rec->name);
    }

    sw_end_des(w, rec_des);
}

static void sdp_send_error(hicar_bt_dual_t *ctx, l2cap_ch_t *ch, uint16_t txn_id, uint16_t err_code) {
    uint8_t pdu[7];
    pdu[0] = SDP_PDU_ERROR_RSP;
    hicar_wr_be16(pdu + 1u, txn_id);
    hicar_wr_be16(pdu + 3u, 2u);
    hicar_wr_be16(pdu + 5u, err_code);
    (void)bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, ch->remote_cid, pdu, sizeof(pdu));
}

static void sdp_send_attr_chunked(hicar_bt_dual_t *ctx, l2cap_ch_t *ch,
                                  uint8_t rsp_pdu_id, uint16_t txn_id,
                                  const uint8_t *full, size_t full_len,
                                  uint16_t req_max_bytes,
                                  const uint8_t *cont, uint8_t cont_len) {
    size_t offset = 0u;
    if (cont_len == 0u) {
        offset = 0u;
    } else if (cont_len == 2u) {
        offset = hicar_rd_be16(cont);
        if (offset >= full_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0005u); /* Invalid Continuation State */
            return;
        }
    } else {
        sdp_send_error(ctx, ch, txn_id, 0x0005u);
        return;
    }

    size_t mtu_budget = (ch->peer_mtu > 20u) ? (size_t)(ch->peer_mtu - 16u) : 32u;
    size_t max_slice = req_max_bytes;
    if (max_slice < 7u) max_slice = 7u;
    if (max_slice > mtu_budget) max_slice = mtu_budget;
    if (max_slice > 980u) max_slice = 980u;

    size_t remain = full_len - offset;
    size_t slice  = HICAR_MIN(remain, max_slice);
    bool more     = (offset + slice < full_len);
    uint8_t out_cont_len = more ? 2u : 0u;

    uint8_t pdu[1024];
    size_t param_len = 2u + slice + 1u + out_cont_len;
    pdu[0] = rsp_pdu_id;
    hicar_wr_be16(pdu + 1u, txn_id);
    hicar_wr_be16(pdu + 3u, (uint16_t)param_len);
    hicar_wr_be16(pdu + 5u, (uint16_t)slice);
    if (slice > 0u) memcpy(pdu + 7u, full + offset, slice);
    pdu[7u + slice] = out_cont_len;
    if (more) {
        hicar_wr_be16(pdu + 8u + slice, (uint16_t)(offset + slice));
    }
    (void)bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, ch->remote_cid, pdu, 5u + param_len);
}

static void sdp_server_handle_pdu(hicar_bt_dual_t *ctx, l2cap_ch_t *ch,
                                  const uint8_t *pdu, size_t len) {
    if (len < 5u) return;
    uint8_t  pdu_id    = pdu[0];
    uint16_t txn_id    = hicar_rd_be16(pdu + 1u);
    uint16_t param_len = hicar_rd_be16(pdu + 3u);
    if (5u + (size_t)param_len > len) {
        sdp_send_error(ctx, ch, txn_id, 0x0004u); /* Invalid PDU Size */
        return;
    }
    const uint8_t *params = pdu + 5u;

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.sdp_reqs_rx++;
    bt_mutex_unlock(&ctx->state_lock);

    if (pdu_id == SDP_PDU_SVC_SEARCH_REQ) {
        size_t pos = 0u;
        uint8_t pat_t = 0;
        const uint8_t *pat_v = NULL;
        size_t pat_l = 0;
        if (!sdp_parse_de(params, param_len, &pos, &pat_t, &pat_v, &pat_l) || pat_t != 6u ||
            pos + 3u > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0003u);
            return;
        }
        uint16_t max_cnt = hicar_rd_be16(params + pos); pos += 2u;
        uint8_t cont_len = params[pos++];
        if (pos + cont_len > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0004u);
            return;
        }
        uint16_t start_idx = 0u;
        if (cont_len == 2u) {
            start_idx = hicar_rd_be16(params + pos);
        } else if (cont_len != 0u) {
            sdp_send_error(ctx, ch, txn_id, 0x0005u);
            return;
        }

        uint32_t matched[2];
        uint16_t total = 0u;
        for (size_t i = 0; i < HICAR_ARRAY_LEN(k_sdp_records); i++) {
            if (sdp_match_search_pattern(pat_v, pat_l, &k_sdp_records[i])) {
                matched[total++] = k_sdp_records[i].handle;
            }
        }
        if (start_idx > total) {
            sdp_send_error(ctx, ch, txn_id, 0x0005u);
            return;
        }
        uint16_t rem = (uint16_t)(total - start_idx);
        uint16_t send_cnt = HICAR_MIN(rem, max_cnt);
        bool more = ((uint16_t)(start_idx + send_cnt) < total);
        uint8_t out_cont = more ? 2u : 0u;

        uint8_t rsp[64];
        size_t rp_len = 4u + (size_t)send_cnt * 4u + 1u + out_cont;
        rsp[0] = SDP_PDU_SVC_SEARCH_RSP;
        hicar_wr_be16(rsp + 1u, txn_id);
        hicar_wr_be16(rsp + 3u, (uint16_t)rp_len);
        hicar_wr_be16(rsp + 5u, total);
        hicar_wr_be16(rsp + 7u, send_cnt);
        for (uint16_t i = 0; i < send_cnt; i++) {
            hicar_wr_be32(rsp + 9u + (size_t)i * 4u, matched[start_idx + i]);
        }
        size_t cpos = 9u + (size_t)send_cnt * 4u;
        rsp[cpos++] = out_cont;
        if (more) {
            hicar_wr_be16(rsp + cpos, (uint16_t)(start_idx + send_cnt));
        }
        (void)bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, ch->remote_cid, rsp, 5u + rp_len);
        return;
    }

    if (pdu_id == SDP_PDU_SVC_ATTR_REQ) {
        if (param_len < 8u) {
            sdp_send_error(ctx, ch, txn_id, 0x0004u);
            return;
        }
        uint32_t rec_hdl = hicar_rd_be32(params + 0u);
        uint16_t max_b   = hicar_rd_be16(params + 4u);
        size_t pos = 6u;
        uint8_t at_t = 0;
        const uint8_t *at_v = NULL;
        size_t at_l = 0;
        if (!sdp_parse_de(params, param_len, &pos, &at_t, &at_v, &at_l) || at_t != 6u ||
            pos + 1u > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0003u);
            return;
        }
        uint8_t cont_len = params[pos++];
        if (pos + cont_len > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0004u);
            return;
        }
        const sdp_static_rec_t *rec = NULL;
        for (size_t i = 0; i < HICAR_ARRAY_LEN(k_sdp_records); i++) {
            if (k_sdp_records[i].handle == rec_hdl) {
                rec = &k_sdp_records[i];
                break;
            }
        }
        if (!rec) {
            sdp_send_error(ctx, ch, txn_id, 0x0002u); /* Invalid Service Record Handle */
            return;
        }

        sdp_attr_range_t ranges[16];
        size_t nranges = sdp_parse_attr_ranges(at_v, at_l, ranges);
        uint8_t full[512];
        sdp_writer_t w;
        sw_init(&w, full, sizeof(full));
        sdp_serialize_record_attrs(&w, rec, ranges, nranges);
        sdp_send_attr_chunked(ctx, ch, SDP_PDU_SVC_ATTR_RSP, txn_id,
                              full, w.len, max_b, params + pos, cont_len);
        return;
    }

    if (pdu_id == SDP_PDU_SVC_SEARCH_ATTR_REQ) {
        size_t pos = 0u;
        uint8_t pat_t = 0, at_t = 0;
        const uint8_t *pat_v = NULL, *at_v = NULL;
        size_t pat_l = 0, at_l = 0;
        if (!sdp_parse_de(params, param_len, &pos, &pat_t, &pat_v, &pat_l) || pat_t != 6u ||
            pos + 2u > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0003u);
            return;
        }
        uint16_t max_b = hicar_rd_be16(params + pos); pos += 2u;
        if (!sdp_parse_de(params, param_len, &pos, &at_t, &at_v, &at_l) || at_t != 6u ||
            pos + 1u > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0003u);
            return;
        }
        uint8_t cont_len = params[pos++];
        if (pos + cont_len > param_len) {
            sdp_send_error(ctx, ch, txn_id, 0x0004u);
            return;
        }

        sdp_attr_range_t ranges[16];
        size_t nranges = sdp_parse_attr_ranges(at_v, at_l, ranges);
        uint8_t full[1024];
        sdp_writer_t w;
        sw_init(&w, full, sizeof(full));
        size_t outer = sw_begin_des(&w);
        for (size_t i = 0; i < HICAR_ARRAY_LEN(k_sdp_records); i++) {
            if (sdp_match_search_pattern(pat_v, pat_l, &k_sdp_records[i])) {
                sdp_serialize_record_attrs(&w, &k_sdp_records[i], ranges, nranges);
            }
        }
        sw_end_des(&w, outer);
        sdp_send_attr_chunked(ctx, ch, SDP_PDU_SVC_SEARCH_ATTR_RSP, txn_id,
                              full, w.len, max_b, params + pos, cont_len);
        return;
    }

    sdp_send_error(ctx, ch, txn_id, 0x0003u);
}

/* Recursive SDP DE scanner to locate RFCOMM (UUID 0x0003) Server Channel Number */
static uint8_t sdp_extract_rfcomm_scn_rec(const uint8_t *buf, size_t len, int depth) {
    if (depth > 8) return 0u;
    size_t pos = 0u;
    bool prev_was_rfcomm_uuid = false;
    while (pos < len) {
        uint8_t t = 0;
        const uint8_t *v = NULL;
        size_t vl = 0;
        if (!sdp_parse_de(buf, len, &pos, &t, &v, &vl)) break;
        if (prev_was_rfcomm_uuid && t == 1u && vl == 1u) {
            uint8_t scn = v[0];
            if (scn >= 1u && scn <= 30u) return scn;
        }
        prev_was_rfcomm_uuid = false;
        if (t == 3u) {
            uint8_t u128[16], rf128[16];
            memcpy(rf128, k_bt_base_uuid_be, 16u);
            hicar_wr_be16(rf128 + 2u, 0x0003u);
            if (sdp_uuid_to_128(v, vl, u128) && memcmp(u128, rf128, 16u) == 0) {
                prev_was_rfcomm_uuid = true;
            }
        } else if (t == 6u || t == 7u) {
            uint8_t scn = sdp_extract_rfcomm_scn_rec(v, vl, depth + 1);
            if (scn != 0u) return scn;
        }
    }
    return 0u;
}

static l2cap_ch_t *l2cap_find_by_local(hicar_bt_dual_t *ctx, uint16_t local_cid);

static void sdp_client_send_query(hicar_bt_dual_t *ctx, uint16_t local_cid,
                                  const uint8_t *cont_state, uint8_t cont_len) {
    l2cap_ch_t *ch = l2cap_find_by_local(ctx, local_cid);
    if (!ch || ch->state != L2_ST_OPEN) return;

    uint8_t body[64];
    sdp_writer_t w;
    sw_init(&w, body, sizeof(body));

    /* ServiceSearchPattern: 128-bit Huawei UUID (or 16-bit fallback on retry) */
    size_t pat = sw_begin_des(&w);
    if (!ctx->sdp_cli_tried_uuid16_fallback) {
        sw_put_de_uuid128_from16(&w, ctx->sdp_cli_target_uuid16);
    } else {
        sw_put_de_uuid16(&w, ctx->sdp_cli_target_uuid16);
    }
    sw_end_des(&w, pat);

    /* MaximumAttributeByteCount */
    sw_put_be16(&w, 0x0200u);

    /* AttributeIDList: ProtocolDescriptorList (0x0004) */
    size_t atl = sw_begin_des(&w);
    sw_put_de_u16(&w, 0x0004u);
    sw_end_des(&w, atl);

    /* ContinuationState */
    sw_put_u8(&w, cont_len);
    if (cont_len > 0u && cont_state) {
        sw_put_bytes(&w, cont_state, cont_len);
    }

    uint8_t pdu[80];
    ctx->sdp_cli_txn_id++;
    pdu[0] = SDP_PDU_SVC_SEARCH_ATTR_REQ;
    hicar_wr_be16(pdu + 1u, ctx->sdp_cli_txn_id);
    hicar_wr_be16(pdu + 3u, (uint16_t)w.len);
    memcpy(pdu + 5u, body, w.len);

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.sdp_client_queries++;
    bt_mutex_unlock(&ctx->state_lock);

    (void)bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, ch->remote_cid, pdu, 5u + w.len);
}

static void sdp_client_handle_pdu(hicar_bt_dual_t *ctx, l2cap_ch_t *ch,
                                  const uint8_t *pdu, size_t len) {
    if (len < 5u) return;
    uint8_t  pdu_id    = pdu[0];
    uint16_t param_len = hicar_rd_be16(pdu + 3u);
    if (5u + (size_t)param_len > len) return;
    const uint8_t *params = pdu + 5u;

    if (pdu_id == SDP_PDU_ERROR_RSP) {
        HICAR_LOGW(TAG, "SDP Client received ErrorResponse for UUID 0x%04x",
                   (unsigned)ctx->sdp_cli_target_uuid16);
        l2cap_send_disconn_req(ctx, ch);
        hicar_rfcomm_channel_t fail_ch = ctx->dial_target_ch;
        ctx->dial_stage = DIAL_IDLE;
        if (ctx->cbs.on_dial_failed) {
            ctx->cbs.on_dial_failed(ctx->cbs.user, fail_ch, HICAR_ERR_NOT_FOUND);
        }
        return;
    }

    if (pdu_id != SDP_PDU_SVC_SEARCH_ATTR_RSP || param_len < 3u) return;
    uint16_t attr_bytes = hicar_rd_be16(params + 0u);
    if (2u + (size_t)attr_bytes + 1u > param_len) return;

    size_t copy_n = HICAR_MIN((size_t)attr_bytes, sizeof(ctx->sdp_cli_buf) - ctx->sdp_cli_len);
    if (copy_n > 0u) {
        memcpy(ctx->sdp_cli_buf + ctx->sdp_cli_len, params + 2u, copy_n);
        ctx->sdp_cli_len += copy_n;
    }

    uint8_t cont_len = params[2u + attr_bytes];
    if (cont_len > 0u && cont_len <= 16u && (2u + (size_t)attr_bytes + 1u + cont_len <= param_len)) {
        sdp_client_send_query(ctx, ch->local_cid, params + 3u + attr_bytes, cont_len);
        return;
    }

    /* Full SDP response collected: extract remote RFCOMM SCN */
    uint8_t scn = sdp_extract_rfcomm_scn_rec(ctx->sdp_cli_buf, ctx->sdp_cli_len, 0);
    if (scn == 0u && !ctx->sdp_cli_tried_uuid16_fallback) {
        ctx->sdp_cli_tried_uuid16_fallback = true;
        ctx->sdp_cli_len = 0u;
        sdp_client_send_query(ctx, ch->local_cid, NULL, 0u);
        return;
    }

    l2cap_send_disconn_req(ctx, ch);
    ctx->sdp_cli_l2_cid = 0u;

    if (scn == 0u) {
        HICAR_LOGW(TAG, "SDP Client: remote UUID 0x%04x not found on phone",
                   (unsigned)ctx->sdp_cli_target_uuid16);
        hicar_rfcomm_channel_t fail_ch = ctx->dial_target_ch;
        ctx->dial_stage = DIAL_IDLE;
        if (ctx->cbs.on_dial_failed) {
            ctx->cbs.on_dial_failed(ctx->cbs.user, fail_ch, HICAR_ERR_NOT_FOUND);
        }
        return;
    }

    HICAR_LOGI(TAG, "SDP Client resolved remote UUID 0x%04x -> RFCOMM SCN=%u",
               (unsigned)ctx->sdp_cli_target_uuid16, (unsigned)scn);
    ctx->dial_target_scn = scn;
    ctx->dial_stage      = DIAL_RFCOMM_OPEN;
    rfcomm_start_client_dlc(ctx, ctx->dial_target_ch, scn);
}

/* ============================================================================
 * 9. RFCOMM (TS 07.10 over L2CAP PSM 0x0003)
 * ============================================================================ */

#define RF_CTRL_SABM  0x2Fu
#define RF_CTRL_UA    0x63u
#define RF_CTRL_DM    0x0Fu
#define RF_CTRL_DISC  0x43u
#define RF_CTRL_UIH   0xEFu
#define RF_CTRL_PF    0x10u

#define RF_MCC_TEST   0x08u
#define RF_MCC_FCON   0x28u
#define RF_MCC_FCOFF  0x18u
#define RF_MCC_MSC    0x38u
#define RF_MCC_RPN    0x24u
#define RF_MCC_RLS    0x14u
#define RF_MCC_PN     0x20u
#define RF_MCC_NSC    0x04u

static rfcomm_dlc_t *rfcomm_find_dlc(hicar_bt_dual_t *ctx, uint8_t dlci) {
    for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
        if (ctx->rf_dlcs[i].in_use && ctx->rf_dlcs[i].dlci == dlci) {
            return &ctx->rf_dlcs[i];
        }
    }
    return NULL;
}

static rfcomm_dlc_t *rfcomm_find_by_channel(hicar_bt_dual_t *ctx, hicar_rfcomm_channel_t ch_type) {
    for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
        if (ctx->rf_dlcs[i].in_use && ctx->rf_dlcs[i].ch_type == ch_type) {
            return &ctx->rf_dlcs[i];
        }
    }
    return NULL;
}

static rfcomm_dlc_t *rfcomm_alloc_dlc(hicar_bt_dual_t *ctx, uint8_t dlci, uint8_t scn,
                                      hicar_rfcomm_channel_t ch_type, bool is_initiator) {
    rfcomm_dlc_t *existing = rfcomm_find_dlc(ctx, dlci);
    if (existing) return existing;
    for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
        if (!ctx->rf_dlcs[i].in_use) {
            rfcomm_dlc_t *d = &ctx->rf_dlcs[i];
            memset(d, 0, sizeof(*d));
            d->in_use       = true;
            d->dlci         = dlci;
            d->scn          = scn;
            d->ch_type      = ch_type;
            d->is_initiator = is_initiator;
            d->mfs          = HICAR_RFCOMM_DEFAULT_MFS;
            d->cfc_enabled  = true;
            d->tx_credits   = BT_RFCOMM_INIT_CREDITS;
            d->rx_credits   = BT_RFCOMM_INIT_CREDITS;
            return d;
        }
    }
    return NULL;
}

static uint8_t rfcomm_make_addr(const hicar_bt_dual_t *ctx, uint8_t dlci, bool is_cmd) {
    bool cr = is_cmd ? ctx->rf_mux_initiator : !ctx->rf_mux_initiator;
    return (uint8_t)(((dlci & 0x3Fu) << 2) | (cr ? 0x02u : 0x00u) | 0x01u);
}

static int rfcomm_send_ctrl_frame(hicar_bt_dual_t *ctx, uint8_t dlci,
                                  uint8_t ctrl, bool is_cmd) {
    l2cap_ch_t *l2 = l2cap_find_by_local(ctx, ctx->rf_l2_cid);
    if (!l2 || l2->state != L2_ST_OPEN) return HICAR_ERR_IO;
    uint8_t frame[4];
    frame[0] = rfcomm_make_addr(ctx, dlci, is_cmd);
    frame[1] = ctrl;
    frame[2] = 0x01u; /* Length = 0, EA = 1 */
    frame[3] = hicar_rfcomm_calc_fcs(frame, 3u); /* SABM/UA/DM/DISC FCS covers addr+ctrl+len */
    return bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, l2->remote_cid, frame, 4u);
}

static int rfcomm_send_uih(hicar_bt_dual_t *ctx, uint8_t dlci,
                           bool has_credit, uint8_t credit,
                           const uint8_t *payload, size_t payload_len) {
    l2cap_ch_t *l2 = l2cap_find_by_local(ctx, ctx->rf_l2_cid);
    if (!l2 || l2->state != L2_ST_OPEN) return HICAR_ERR_IO;
    if (payload_len > 1015u) return HICAR_ERR_OVERFLOW;

    uint8_t frame[1024];
    size_t pos = 0u;
    frame[pos++] = rfcomm_make_addr(ctx, dlci, true); /* UIH is always a command */
    frame[pos++] = has_credit ? (uint8_t)(RF_CTRL_UIH | RF_CTRL_PF) : RF_CTRL_UIH;
    if (payload_len <= 127u) {
        frame[pos++] = (uint8_t)((payload_len << 1) | 0x01u);
    } else {
        frame[pos++] = (uint8_t)((payload_len & 0x7Fu) << 1);
        frame[pos++] = (uint8_t)((payload_len >> 7) & 0xFFu);
    }
    if (has_credit) {
        frame[pos++] = credit;
    }
    if (payload_len > 0u && payload) {
        memcpy(frame + pos, payload, payload_len);
        pos += payload_len;
    }
    /* TS 07.10: UIH FCS covers ONLY Address + Control (first 2 bytes!) */
    frame[pos++] = hicar_rfcomm_calc_fcs(frame, 2u);
    return bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, l2->remote_cid, frame, pos);
}

static int rfcomm_send_mcc(hicar_bt_dual_t *ctx, uint8_t mcc_code, bool is_cmd,
                           const uint8_t *val, size_t val_len) {
    uint8_t buf[64];
    if (val_len + 2u > sizeof(buf)) return HICAR_ERR_OVERFLOW;
    buf[0] = (uint8_t)((mcc_code << 2) | (is_cmd ? 0x02u : 0x00u) | 0x01u);
    buf[1] = (uint8_t)((val_len << 1) | 0x01u);
    if (val_len > 0u && val) memcpy(buf + 2u, val, val_len);
    return rfcomm_send_uih(ctx, 0u, false, 0u, buf, 2u + val_len);
}

static void rfcomm_send_pn(hicar_bt_dual_t *ctx, rfcomm_dlc_t *dlc, bool is_cmd) {
    uint8_t pn[8];
    pn[0] = (uint8_t)(dlc->dlci & 0x3Fu);
    if (dlc->cfc_enabled) {
        pn[1] = is_cmd ? 0xF0u : 0xE0u; /* Request CL=0xF0, Confirm CL=0xE0 */
    } else {
        pn[1] = 0x00u;
    }
    pn[2] = 0x07u; /* priority */
    pn[3] = 0x00u; /* T1 */
    hicar_wr_le16(pn + 4u, dlc->mfs);
    pn[6] = 0x00u; /* N2 */
    pn[7] = (uint8_t)(dlc->cfc_enabled ? BT_RFCOMM_INIT_CREDITS : 0u);
    (void)rfcomm_send_mcc(ctx, RF_MCC_PN, is_cmd, pn, sizeof(pn));
}

static void rfcomm_send_msc(hicar_bt_dual_t *ctx, uint8_t dlci, bool is_cmd, uint8_t v24) {
    uint8_t msc[2];
    msc[0] = (uint8_t)(((dlci & 0x3Fu) << 2) | 0x03u);
    msc[1] = v24;
    (void)rfcomm_send_mcc(ctx, RF_MCC_MSC, is_cmd, msc, sizeof(msc));
}

static void rfcomm_notify_dlc_open(hicar_bt_dual_t *ctx, rfcomm_dlc_t *dlc) {
    if (dlc->notified_open) return;
    dlc->state         = RF_DLC_OPEN;
    dlc->notified_open = true;

    bt_mutex_lock(&ctx->state_lock);
    if (dlc->ch_type == HICAR_RFCOMM_FE35) ctx->stats.rfcomm_fe35_open = true;
    else if (dlc->ch_type == HICAR_RFCOMM_FE36) ctx->stats.rfcomm_fe36_open = true;
    uint8_t peer_msb[6];
    memcpy(peer_msb, ctx->br_peer_mac_msb, 6u);
    hicar_bt_dual_callbacks_t cbs = ctx->cbs;
    bt_mutex_unlock(&ctx->state_lock);

    if (ctx->dial_stage == DIAL_RFCOMM_OPEN && ctx->dial_target_ch == dlc->ch_type) {
        ctx->dial_stage = DIAL_IDLE;
    }
    HICAR_LOGI(TAG, "RFCOMM channel %s OPEN (dlci=%u scn=%u initiator=%d mfs=%u cfc=%d)",
               (dlc->ch_type == HICAR_RFCOMM_FE35) ? "FE35" : "FE36",
               (unsigned)dlc->dlci, (unsigned)dlc->scn,
               dlc->is_initiator ? 1 : 0, (unsigned)dlc->mfs, dlc->cfc_enabled ? 1 : 0);

    if (cbs.on_rfcomm_connected) {
        cbs.on_rfcomm_connected(cbs.user, dlc->ch_type, dlc->is_initiator, peer_msb);
    }
}

static void rfcomm_maybe_replenish_credits(hicar_bt_dual_t *ctx, rfcomm_dlc_t *dlc) {
    uint8_t dlci = 0u;
    uint8_t add  = 0u;
    bt_mutex_lock(&ctx->state_lock);
    if (dlc->in_use && dlc->cfc_enabled && dlc->state == RF_DLC_OPEN &&
        dlc->rx_credits <= BT_RFCOMM_REPLENISH_LOW) {
        dlci = dlc->dlci;
        add  = (uint8_t)BT_RFCOMM_REPLENISH_ADD;
        dlc->rx_credits += add;
        ctx->stats.rfcomm_credits_replenished += add;
    }
    bt_mutex_unlock(&ctx->state_lock);
    if (add > 0u) {
        (void)rfcomm_send_uih(ctx, dlci, true, add, NULL, 0u);
    }
}

static void rfcomm_flush_tx(hicar_bt_dual_t *ctx, rfcomm_dlc_t *dlc) {
    if (!ctx || !dlc) return;

    for (;;) {
        uint8_t tmp[HICAR_RFCOMM_DEFAULT_MFS];
        size_t chunk = 0u;
        uint8_t dlci = 0u;
        bool piggy_credit = false;
        uint8_t add_credit = 0u;

        bt_mutex_lock(&ctx->state_lock);
        if (!dlc->in_use || dlc->state != RF_DLC_OPEN || dlc->tx_len == 0u) {
            bt_mutex_unlock(&ctx->state_lock);
            break;
        }
        if (dlc->cfc_enabled && dlc->tx_credits == 0u) {
            bt_mutex_unlock(&ctx->state_lock);
            break; /* Wait for peer UIH credit replenishment */
        }
        uint16_t mfs = dlc->mfs ? dlc->mfs : HICAR_RFCOMM_DEFAULT_MFS;
        if (mfs > HICAR_RFCOMM_DEFAULT_MFS) mfs = HICAR_RFCOMM_DEFAULT_MFS;

        chunk = HICAR_MIN(dlc->tx_len, (size_t)mfs);
        for (size_t i = 0; i < chunk; i++) {
            tmp[i] = dlc->tx_q[(dlc->tx_head + i) % BT_RFCOMM_TX_Q_CAP];
        }
        dlci = dlc->dlci;
        dlc->tx_head = (dlc->tx_head + chunk) % BT_RFCOMM_TX_Q_CAP;
        dlc->tx_len -= chunk;
        if (dlc->cfc_enabled && dlc->tx_credits > 0u) dlc->tx_credits--;
        if (dlc->cfc_enabled && dlc->rx_credits <= BT_RFCOMM_REPLENISH_LOW) {
            piggy_credit = true;
            add_credit   = (uint8_t)BT_RFCOMM_REPLENISH_ADD;
            dlc->rx_credits += add_credit;
            ctx->stats.rfcomm_credits_replenished += add_credit;
        }
        ctx->stats.rfcomm_tx_bytes += chunk;
        bt_mutex_unlock(&ctx->state_lock);

        int rc = rfcomm_send_uih(ctx, dlci, piggy_credit, add_credit, tmp, chunk);
        if (rc != HICAR_OK) break;
    }
}

static void rfcomm_start_client_dlc(hicar_bt_dual_t *ctx, hicar_rfcomm_channel_t ch_type, uint8_t scn) {
    l2cap_ch_t *l2 = l2cap_find_by_local(ctx, ctx->rf_l2_cid);
    if (!l2 || l2->state != L2_ST_OPEN) {
        /* Open L2CAP PSM 0x0003 first; l2cap_on_channel_open will bring up Mux & DLC */
        ctx->dial_stage      = DIAL_RFCOMM_OPEN;
        ctx->dial_target_ch  = ch_type;
        ctx->dial_target_scn = scn;
        if (!l2) {
            l2cap_initiate_conn(ctx, HICAR_L2CAP_PSM_RFCOMM, L2_ROLE_RFCOMM);
        }
        return;
    }

    if (!ctx->rf_mux_up) {
        ctx->dial_stage      = DIAL_RFCOMM_OPEN;
        ctx->dial_target_ch  = ch_type;
        ctx->dial_target_scn = scn;
        if (!ctx->rf_mux_wait_ua) {
            ctx->rf_mux_initiator = true;
            ctx->rf_mux_wait_ua   = true;
            (void)rfcomm_send_ctrl_frame(ctx, 0u, (uint8_t)(RF_CTRL_SABM | RF_CTRL_PF), true);
        }
        return;
    }

    /* Direction bit D of remote server: 0 if we initiated mux, 1 if peer initiated mux */
    uint8_t d_bit = ctx->rf_mux_initiator ? 0u : 1u;
    uint8_t dlci  = (uint8_t)((scn << 1) | d_bit);
    rfcomm_dlc_t *dlc = rfcomm_alloc_dlc(ctx, dlci, scn, ch_type, true);
    if (!dlc) {
        HICAR_LOGE(TAG, "No free RFCOMM DLC slot for scn=%u", (unsigned)scn);
        return;
    }
    uint16_t max_mfs = (l2->peer_mtu > 10u) ? (uint16_t)HICAR_MIN((size_t)(l2->peer_mtu - 5u),
                                                                   (size_t)HICAR_RFCOMM_DEFAULT_MFS)
                                            : HICAR_RFCOMM_DEFAULT_MFS;
    dlc->mfs         = max_mfs;
    dlc->cfc_enabled = true;
    dlc->rx_credits  = BT_RFCOMM_INIT_CREDITS;
    dlc->state       = RF_DLC_WAIT_PN_RSP;
    rfcomm_send_pn(ctx, dlc, true);
}

static void rfcomm_handle_mcc(hicar_bt_dual_t *ctx, const uint8_t *data, size_t len) {
    if (len < 2u) return;
    uint8_t type_b = data[0];
    bool is_cmd    = (type_b & 0x02u) != 0u;
    uint8_t code   = (uint8_t)(type_b >> 2);
    size_t pos = 1u;
    size_t vlen = 0u;
    if (data[pos] & 0x01u) {
        vlen = (size_t)(data[pos] >> 1);
        pos += 1u;
    } else {
        if (len < 3u) return;
        vlen = (size_t)((data[pos] >> 1) | ((size_t)data[pos + 1u] << 7));
        pos += 2u;
    }
    if (pos + vlen > len) return;
    const uint8_t *val = data + pos;

    switch (code) {
        case RF_MCC_PN: {
            if (vlen < 8u) return;
            uint8_t  dlci    = (uint8_t)(val[0] & 0x3Fu);
            uint8_t  cl      = (uint8_t)(val[1] & 0xF0u);
            uint16_t req_mfs = hicar_rd_le16(val + 4u);
            uint8_t  init_cr = (uint8_t)(val[7] & 0x07u);
            uint8_t  scn     = (uint8_t)(dlci >> 1);

            if (is_cmd) {
                hicar_rfcomm_channel_t ch_type = (scn == HICAR_RFCOMM_SCN_FE35) ? HICAR_RFCOMM_FE35 :
                                                 (scn == HICAR_RFCOMM_SCN_FE36) ? HICAR_RFCOMM_FE36 :
                                                 (hicar_rfcomm_channel_t)0;
                if (ch_type == 0) {
                    (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_DM | RF_CTRL_PF), false);
                    return;
                }
                rfcomm_dlc_t *dlc = rfcomm_alloc_dlc(ctx, dlci, scn, ch_type, false);
                if (!dlc) return;
                dlc->cfc_enabled = (cl == 0xF0u);
                if (req_mfs < 23u) req_mfs = 23u;
                dlc->mfs = HICAR_MIN(req_mfs, (uint16_t)HICAR_RFCOMM_DEFAULT_MFS);
                dlc->tx_credits = dlc->cfc_enabled ? init_cr : 0u;
                dlc->rx_credits = dlc->cfc_enabled ? BT_RFCOMM_INIT_CREDITS : 0u;
                rfcomm_send_pn(ctx, dlc, false);
            } else {
                rfcomm_dlc_t *dlc = rfcomm_find_dlc(ctx, dlci);
                if (!dlc || dlc->state != RF_DLC_WAIT_PN_RSP) return;
                dlc->cfc_enabled = (cl == 0xE0u || cl == 0xF0u);
                if (req_mfs >= 23u && req_mfs < dlc->mfs) dlc->mfs = req_mfs;
                dlc->tx_credits = dlc->cfc_enabled ? init_cr : 0u;
                dlc->state = RF_DLC_WAIT_UA;
                (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_SABM | RF_CTRL_PF), true);
            }
            return;
        }

        case RF_MCC_MSC: {
            if (vlen < 2u) return;
            uint8_t dlci = (uint8_t)(val[0] >> 2);
            rfcomm_dlc_t *dlc = rfcomm_find_dlc(ctx, dlci);
            if (is_cmd) {
                /* Echo exact MSC payload as MSC Response */
                (void)rfcomm_send_mcc(ctx, RF_MCC_MSC, false, val, vlen);
                if (dlc) {
                    dlc->msc_remote_rx = true;
                    if (!dlc->msc_local_sent) {
                        dlc->msc_local_sent = true;
                        rfcomm_send_msc(ctx, dlci, true, 0x8Du);
                    }
                    rfcomm_notify_dlc_open(ctx, dlc);
                    rfcomm_flush_tx(ctx, dlc);
                }
            } else {
                if (dlc) {
                    dlc->msc_local_acked = true;
                    if (dlc->msc_remote_rx || dlc->is_initiator) {
                        rfcomm_notify_dlc_open(ctx, dlc);
                        rfcomm_flush_tx(ctx, dlc);
                    }
                }
            }
            return;
        }

        case RF_MCC_TEST:
            if (is_cmd) (void)rfcomm_send_mcc(ctx, RF_MCC_TEST, false, val, vlen);
            return;

        case RF_MCC_RPN:
            if (is_cmd) (void)rfcomm_send_mcc(ctx, RF_MCC_RPN, false, val, vlen);
            return;

        case RF_MCC_RLS:
            if (is_cmd) (void)rfcomm_send_mcc(ctx, RF_MCC_RLS, false, val, vlen);
            return;

        default:
            if (is_cmd) {
                uint8_t nsc[1] = { type_b };
                (void)rfcomm_send_mcc(ctx, RF_MCC_NSC, false, nsc, 1u);
            }
            return;
    }
}

static void rfcomm_handle_pdu(hicar_bt_dual_t *ctx, const uint8_t *pdu, size_t len) {
    if (len < 4u) return;
    uint8_t addr = pdu[0];
    uint8_t ctrl = pdu[1];
    uint8_t dlci = (uint8_t)(addr >> 2);
    uint8_t base_ctrl = (uint8_t)(ctrl & ~RF_CTRL_PF);
    bool pf = (ctrl & RF_CTRL_PF) != 0u;

    size_t pos = 2u;
    size_t payload_len = 0u;
    size_t hdr_len = 3u;
    if (pdu[pos] & 0x01u) {
        payload_len = (size_t)(pdu[pos] >> 1);
        pos += 1u;
        hdr_len = 3u;
    } else {
        if (len < 5u) return;
        payload_len = (size_t)((pdu[pos] >> 1) | ((size_t)pdu[pos + 1u] << 7));
        pos += 2u;
        hdr_len = 4u;
    }

    bool has_credit = (base_ctrl == RF_CTRL_UIH && dlci != 0u && pf);
    if (pos + (has_credit ? 1u : 0u) + payload_len + 1u > len) return;

    uint8_t rx_fcs = pdu[pos + (has_credit ? 1u : 0u) + payload_len];
    size_t fcs_cov = (base_ctrl == RF_CTRL_UIH) ? 2u : hdr_len;
    if (!hicar_rfcomm_check_fcs(pdu, fcs_cov, rx_fcs)) {
        HICAR_LOGW(TAG, "RFCOMM FCS mismatch on dlci=%u ctrl=0x%02x", (unsigned)dlci, (unsigned)ctrl);
        return;
    }

    if (base_ctrl == RF_CTRL_SABM) {
        if (dlci == 0u) {
            ctx->rf_mux_initiator = false;
            ctx->rf_mux_up        = true;
            (void)rfcomm_send_ctrl_frame(ctx, 0u, (uint8_t)(RF_CTRL_UA | RF_CTRL_PF), false);
            return;
        }
        uint8_t scn = (uint8_t)(dlci >> 1);
        hicar_rfcomm_channel_t ch_type = (scn == HICAR_RFCOMM_SCN_FE35) ? HICAR_RFCOMM_FE35 :
                                         (scn == HICAR_RFCOMM_SCN_FE36) ? HICAR_RFCOMM_FE36 :
                                         (hicar_rfcomm_channel_t)0;
        if (ch_type == 0) {
            (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_DM | RF_CTRL_PF), false);
            return;
        }
        rfcomm_dlc_t *dlc = rfcomm_alloc_dlc(ctx, dlci, scn, ch_type, false);
        if (!dlc) {
            (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_DM | RF_CTRL_PF), false);
            return;
        }
        dlc->state = RF_DLC_WAIT_MSC;
        (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_UA | RF_CTRL_PF), false);
        if (!dlc->msc_local_sent) {
            dlc->msc_local_sent = true;
            rfcomm_send_msc(ctx, dlci, true, 0x8Du);
        }
        return;
    }

    if (base_ctrl == RF_CTRL_UA) {
        if (dlci == 0u) {
            ctx->rf_mux_wait_ua = false;
            ctx->rf_mux_up      = true;
            if (ctx->dial_stage == DIAL_RFCOMM_OPEN && ctx->dial_target_scn != 0u) {
                rfcomm_start_client_dlc(ctx, ctx->dial_target_ch, ctx->dial_target_scn);
            }
            return;
        }
        rfcomm_dlc_t *dlc = rfcomm_find_dlc(ctx, dlci);
        if (dlc && dlc->state == RF_DLC_WAIT_UA) {
            dlc->state = RF_DLC_WAIT_MSC;
            if (!dlc->msc_local_sent) {
                dlc->msc_local_sent = true;
                rfcomm_send_msc(ctx, dlci, true, 0x8Du);
            }
        }
        return;
    }

    if (base_ctrl == RF_CTRL_DISC || base_ctrl == RF_CTRL_DM) {
        if (base_ctrl == RF_CTRL_DISC) {
            (void)rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_UA | RF_CTRL_PF), false);
        }
        if (dlci == 0u) {
            ctx->rf_mux_up = false;
            for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
                if (ctx->rf_dlcs[i].in_use) {
                    hicar_rfcomm_channel_t ct = ctx->rf_dlcs[i].ch_type;
                    bool was_open = ctx->rf_dlcs[i].notified_open;
                    ctx->rf_dlcs[i].in_use = false;
                    bt_mutex_lock(&ctx->state_lock);
                    if (ct == HICAR_RFCOMM_FE35) ctx->stats.rfcomm_fe35_open = false;
                    if (ct == HICAR_RFCOMM_FE36) ctx->stats.rfcomm_fe36_open = false;
                    hicar_bt_dual_callbacks_t cbs = ctx->cbs;
                    bt_mutex_unlock(&ctx->state_lock);
                    if (was_open && cbs.on_rfcomm_disconnected) {
                        cbs.on_rfcomm_disconnected(cbs.user, ct, 0x13u);
                    }
                }
            }
            return;
        }
        rfcomm_dlc_t *dlc = rfcomm_find_dlc(ctx, dlci);
        if (dlc) {
            hicar_rfcomm_channel_t ct = dlc->ch_type;
            bool was_open = dlc->notified_open;
            dlc->in_use = false;
            bt_mutex_lock(&ctx->state_lock);
            if (ct == HICAR_RFCOMM_FE35) ctx->stats.rfcomm_fe35_open = false;
            if (ct == HICAR_RFCOMM_FE36) ctx->stats.rfcomm_fe36_open = false;
            hicar_bt_dual_callbacks_t cbs = ctx->cbs;
            bt_mutex_unlock(&ctx->state_lock);
            if (was_open && cbs.on_rfcomm_disconnected) {
                cbs.on_rfcomm_disconnected(cbs.user, ct, (base_ctrl == RF_CTRL_DM) ? 0x16u : 0x13u);
            } else if (!was_open && base_ctrl == RF_CTRL_DM && cbs.on_dial_failed) {
                if (ctx->dial_stage == DIAL_RFCOMM_OPEN && ctx->dial_target_ch == ct) {
                    ctx->dial_stage = DIAL_IDLE;
                }
                cbs.on_dial_failed(cbs.user, ct, HICAR_ERR_IO);
            }
        }
        return;
    }

    if (base_ctrl == RF_CTRL_UIH) {
        if (dlci == 0u) {
            rfcomm_handle_mcc(ctx, pdu + pos, payload_len);
            return;
        }
        rfcomm_dlc_t *dlc = rfcomm_find_dlc(ctx, dlci);
        if (!dlc) return;

        uint8_t rx_cr = 0u;
        if (has_credit) {
            rx_cr = pdu[pos++];
            bt_mutex_lock(&ctx->state_lock);
            dlc->cfc_enabled = true;
            dlc->tx_credits += rx_cr;
            bt_mutex_unlock(&ctx->state_lock);
        }
        const uint8_t *data = pdu + pos;

        if (!dlc->notified_open) {
            rfcomm_notify_dlc_open(ctx, dlc);
        }

        if (payload_len > 0u) {
            bt_mutex_lock(&ctx->state_lock);
            if (dlc->cfc_enabled && dlc->rx_credits > 0u) {
                dlc->rx_credits--;
            }
            ctx->stats.rfcomm_rx_bytes += payload_len;
            hicar_bt_dual_callbacks_t cbs = ctx->cbs;
            bt_mutex_unlock(&ctx->state_lock);

            rfcomm_maybe_replenish_credits(ctx, dlc);
            if (cbs.on_rfcomm_data) {
                cbs.on_rfcomm_data(cbs.user, dlc->ch_type, data, payload_len);
            }
        }
        /* Flush any queued TX packets unlocked by newly received credits */
        rfcomm_flush_tx(ctx, dlc);
    }
}

/* ============================================================================
 * 10. L2CAP Classic Signaling (CID 0x0001) & Channel Dispatch
 * ============================================================================ */

#define L2_SIG_CMD_REJECT   0x01u
#define L2_SIG_CONN_REQ     0x02u
#define L2_SIG_CONN_RSP     0x03u
#define L2_SIG_CONF_REQ     0x04u
#define L2_SIG_CONF_RSP     0x05u
#define L2_SIG_DISCONN_REQ  0x06u
#define L2_SIG_DISCONN_RSP  0x07u
#define L2_SIG_ECHO_REQ     0x08u
#define L2_SIG_ECHO_RSP     0x09u
#define L2_SIG_INFO_REQ     0x0Au
#define L2_SIG_INFO_RSP     0x0Bu

static l2cap_ch_t *l2cap_find_by_local(hicar_bt_dual_t *ctx, uint16_t local_cid) {
    if (local_cid == 0u) return NULL;
    for (size_t i = 0; i < BT_L2CAP_MAX_CH; i++) {
        if (ctx->l2_chs[i].in_use && ctx->l2_chs[i].local_cid == local_cid) {
            return &ctx->l2_chs[i];
        }
    }
    return NULL;
}

static l2cap_ch_t *l2cap_alloc_ch(hicar_bt_dual_t *ctx, uint16_t psm, l2_ch_role_t role, bool is_init) {
    for (size_t i = 0; i < BT_L2CAP_MAX_CH; i++) {
        if (!ctx->l2_chs[i].in_use) {
            uint16_t cid = ctx->l2_next_cid;
            if (cid < 0x0040u || cid > 0x00F0u) cid = 0x0040u;
            for (int tries = 0; tries < 64 && l2cap_find_by_local(ctx, cid) != NULL; tries++) {
                cid = (cid >= 0x00F0u) ? 0x0040u : (uint16_t)(cid + 1u);
            }
            ctx->l2_next_cid = (cid >= 0x00F0u) ? 0x0040u : (uint16_t)(cid + 1u);

            l2cap_ch_t *ch = &ctx->l2_chs[i];
            memset(ch, 0, sizeof(*ch));
            ch->in_use       = true;
            ch->local_cid    = cid;
            ch->psm          = psm;
            ch->role         = role;
            ch->is_initiator = is_init;
            ch->local_mtu    = HICAR_L2CAP_CLASSIC_MTU;
            ch->peer_mtu     = 672u; /* BT Core Spec default L2CAP MTU */
            return ch;
        }
    }
    return NULL;
}

static uint8_t l2cap_next_ident(hicar_bt_dual_t *ctx) {
    ctx->l2_sig_ident++;
    if (ctx->l2_sig_ident == 0u) ctx->l2_sig_ident = 1u;
    return ctx->l2_sig_ident;
}

static void l2cap_send_sig(hicar_bt_dual_t *ctx, uint8_t code, uint8_t ident,
                           const uint8_t *data, uint16_t data_len) {
    uint8_t pdu[64];
    if (4u + (size_t)data_len > sizeof(pdu)) return;
    pdu[0] = code;
    pdu[1] = ident;
    hicar_wr_le16(pdu + 2u, data_len);
    if (data_len > 0u && data) memcpy(pdu + 4u, data, data_len);
    (void)bt_send_l2cap_pdu(ctx, ctx->br_conn_handle, true, HICAR_L2CAP_CID_SIGNALING,
                            pdu, 4u + (size_t)data_len);
}

static void l2cap_send_conf_req(hicar_bt_dual_t *ctx, l2cap_ch_t *ch) {
    uint8_t body[8];
    hicar_wr_le16(body + 0u, ch->remote_cid);
    hicar_wr_le16(body + 2u, 0x0000u); /* flags = 0 */
    body[4] = 0x01u; /* Option: MTU */
    body[5] = 0x02u; /* Length = 2 */
    hicar_wr_le16(body + 6u, ch->local_mtu);
    l2cap_send_sig(ctx, L2_SIG_CONF_REQ, l2cap_next_ident(ctx), body, 8u);
}

static void l2cap_send_disconn_req(hicar_bt_dual_t *ctx, l2cap_ch_t *ch) {
    if (!ch || !ch->in_use) return;
    uint8_t body[4];
    hicar_wr_le16(body + 0u, ch->remote_cid);
    hicar_wr_le16(body + 2u, ch->local_cid);
    ch->state = L2_ST_WAIT_DISC_RSP;
    l2cap_send_sig(ctx, L2_SIG_DISCONN_REQ, l2cap_next_ident(ctx), body, 4u);
}

static void l2cap_initiate_conn(hicar_bt_dual_t *ctx, uint16_t psm, l2_ch_role_t role) {
    if (!ctx->br_connected) return;
    l2cap_ch_t *ch = l2cap_alloc_ch(ctx, psm, role, true);
    if (!ch) return;
    ch->state = L2_ST_WAIT_CONN_RSP;
    if (role == L2_ROLE_SDP_CLI) ctx->sdp_cli_l2_cid = ch->local_cid;
    if (role == L2_ROLE_RFCOMM)  ctx->rf_l2_cid      = ch->local_cid;

    uint8_t body[4];
    hicar_wr_le16(body + 0u, psm);
    hicar_wr_le16(body + 2u, ch->local_cid);
    l2cap_send_sig(ctx, L2_SIG_CONN_REQ, l2cap_next_ident(ctx), body, 4u);
}

static void l2cap_on_channel_open(hicar_bt_dual_t *ctx, l2cap_ch_t *ch) {
    ch->state = L2_ST_OPEN;
    HICAR_LOGD(TAG, "L2CAP Classic channel OPEN: psm=0x%04x lcid=0x%04x rcid=0x%04x mtu=%u",
               (unsigned)ch->psm, (unsigned)ch->local_cid,
               (unsigned)ch->remote_cid, (unsigned)ch->peer_mtu);
    if (ch->role == L2_ROLE_SDP_CLI) {
        ctx->sdp_cli_len = 0u;
        sdp_client_send_query(ctx, ch->local_cid, NULL, 0u);
    } else if (ch->role == L2_ROLE_RFCOMM && ch->is_initiator) {
        ctx->rf_l2_cid        = ch->local_cid;
        ctx->rf_mux_initiator = true;
        ctx->rf_mux_wait_ua   = true;
        (void)rfcomm_send_ctrl_frame(ctx, 0u, (uint8_t)(RF_CTRL_SABM | RF_CTRL_PF), true);
    }
}

static void l2cap_classic_handle_sig(hicar_bt_dual_t *ctx, const uint8_t *pdu, size_t len) {
    size_t pos = 0u;
    while (pos + 4u <= len) {
        uint8_t  code  = pdu[pos + 0u];
        uint8_t  ident = pdu[pos + 1u];
        uint16_t slen  = hicar_rd_le16(pdu + pos + 2u);
        pos += 4u;
        if (pos + slen > len) break;
        const uint8_t *data = pdu + pos;
        pos += slen;

        switch (code) {
            case L2_SIG_CONN_REQ: {
                if (slen < 4u) break;
                uint16_t psm  = hicar_rd_le16(data + 0u);
                uint16_t scid = hicar_rd_le16(data + 2u);
                uint8_t rsp[8];
                if (psm != HICAR_L2CAP_PSM_SDP && psm != HICAR_L2CAP_PSM_RFCOMM) {
                    hicar_wr_le16(rsp + 0u, 0x0000u);
                    hicar_wr_le16(rsp + 2u, scid);
                    hicar_wr_le16(rsp + 4u, 0x0002u); /* PSM Not Supported */
                    hicar_wr_le16(rsp + 6u, 0x0000u);
                    l2cap_send_sig(ctx, L2_SIG_CONN_RSP, ident, rsp, 8u);
                    break;
                }
                l2_ch_role_t role = (psm == HICAR_L2CAP_PSM_SDP) ? L2_ROLE_SDP_SRV : L2_ROLE_RFCOMM;
                l2cap_ch_t *ch = l2cap_alloc_ch(ctx, psm, role, false);
                if (!ch) {
                    hicar_wr_le16(rsp + 0u, 0x0000u);
                    hicar_wr_le16(rsp + 2u, scid);
                    hicar_wr_le16(rsp + 4u, 0x0004u); /* No Resources */
                    hicar_wr_le16(rsp + 6u, 0x0000u);
                    l2cap_send_sig(ctx, L2_SIG_CONN_RSP, ident, rsp, 8u);
                    break;
                }
                ch->remote_cid = scid;
                ch->state      = L2_ST_CONFIG;
                if (role == L2_ROLE_RFCOMM) ctx->rf_l2_cid = ch->local_cid;

                hicar_wr_le16(rsp + 0u, ch->local_cid);
                hicar_wr_le16(rsp + 2u, scid);
                hicar_wr_le16(rsp + 4u, 0x0000u); /* Connection Successful */
                hicar_wr_le16(rsp + 6u, 0x0000u);
                l2cap_send_sig(ctx, L2_SIG_CONN_RSP, ident, rsp, 8u);
                l2cap_send_conf_req(ctx, ch);
                break;
            }

            case L2_SIG_CONN_RSP: {
                if (slen < 8u) break;
                uint16_t dcid   = hicar_rd_le16(data + 0u);
                uint16_t scid   = hicar_rd_le16(data + 2u);
                uint16_t result = hicar_rd_le16(data + 4u);
                l2cap_ch_t *ch  = l2cap_find_by_local(ctx, scid);
                if (!ch) break;
                if (result == 0x0001u) break; /* Pending */
                if (result == 0x0000u) {
                    ch->remote_cid = dcid;
                    ch->state      = L2_ST_CONFIG;
                    l2cap_send_conf_req(ctx, ch);
                } else {
                    HICAR_LOGW(TAG, "L2CAP ConnRsp failed: psm=0x%04x result=0x%04x",
                               (unsigned)ch->psm, (unsigned)result);
                    bool was_dial = (ch->role == L2_ROLE_SDP_CLI || ch->role == L2_ROLE_RFCOMM);
                    ch->in_use = false;
                    if (was_dial && ctx->dial_stage != DIAL_IDLE) {
                        hicar_rfcomm_channel_t fc = ctx->dial_target_ch;
                        ctx->dial_stage = DIAL_IDLE;
                        if (ctx->cbs.on_dial_failed) {
                            ctx->cbs.on_dial_failed(ctx->cbs.user, fc, HICAR_ERR_IO);
                        }
                    }
                }
                break;
            }

            case L2_SIG_CONF_REQ: {
                if (slen < 4u) break;
                uint16_t dcid  = hicar_rd_le16(data + 0u);
                uint16_t flags = hicar_rd_le16(data + 2u);
                l2cap_ch_t *ch = l2cap_find_by_local(ctx, dcid);
                if (!ch) break;

                size_t opos = 4u;
                while (opos + 2u <= slen) {
                    uint8_t otype = (uint8_t)(data[opos] & 0x7Fu);
                    uint8_t olen  = data[opos + 1u];
                    opos += 2u;
                    if (opos + olen > slen) break;
                    if (otype == 0x01u && olen == 2u) {
                        uint16_t mtu = hicar_rd_le16(data + opos);
                        if (mtu < 48u) mtu = 48u;
                        ch->peer_mtu = mtu;
                    }
                    opos += olen;
                }

                uint8_t rsp[10];
                hicar_wr_le16(rsp + 0u, ch->remote_cid);
                hicar_wr_le16(rsp + 2u, 0x0000u);
                hicar_wr_le16(rsp + 4u, 0x0000u); /* Success */
                rsp[6] = 0x01u;
                rsp[7] = 0x02u;
                hicar_wr_le16(rsp + 8u, ch->peer_mtu);
                l2cap_send_sig(ctx, L2_SIG_CONF_RSP, ident, rsp, 10u);

                if ((flags & 0x0001u) == 0u) {
                    ch->remote_cfg_done = true;
                    if (ch->local_cfg_done && ch->state != L2_ST_OPEN) {
                        l2cap_on_channel_open(ctx, ch);
                    }
                }
                break;
            }

            case L2_SIG_CONF_RSP: {
                if (slen < 6u) break;
                uint16_t scid   = hicar_rd_le16(data + 0u);
                uint16_t flags  = hicar_rd_le16(data + 2u);
                uint16_t result = hicar_rd_le16(data + 4u);
                l2cap_ch_t *ch  = l2cap_find_by_local(ctx, scid);
                if (!ch) break;
                if (result == 0x0000u && (flags & 0x0001u) == 0u) {
                    ch->local_cfg_done = true;
                    if (ch->remote_cfg_done && ch->state != L2_ST_OPEN) {
                        l2cap_on_channel_open(ctx, ch);
                    }
                } else if (result == 0x0001u && slen >= 10u) {
                    /* Unacceptable Params: accept peer-suggested MTU if present */
                    if ((data[6] & 0x7Fu) == 0x01u && data[7] == 2u) {
                        uint16_t sug = hicar_rd_le16(data + 8u);
                        if (sug >= 48u && sug <= HICAR_L2CAP_CLASSIC_MTU) {
                            ch->local_mtu = sug;
                            l2cap_send_conf_req(ctx, ch);
                        }
                    }
                }
                break;
            }

            case L2_SIG_DISCONN_REQ: {
                if (slen < 4u) break;
                uint16_t dcid = hicar_rd_le16(data + 0u);
                uint16_t scid = hicar_rd_le16(data + 2u);
                uint8_t rsp[4];
                hicar_wr_le16(rsp + 0u, dcid);
                hicar_wr_le16(rsp + 2u, scid);
                l2cap_send_sig(ctx, L2_SIG_DISCONN_RSP, ident, rsp, 4u);

                l2cap_ch_t *ch = l2cap_find_by_local(ctx, dcid);
                if (ch) {
                    bool is_rf = (ch->role == L2_ROLE_RFCOMM);
                    if (ch->local_cid == ctx->rf_l2_cid) ctx->rf_l2_cid = 0u;
                    if (ch->local_cid == ctx->sdp_cli_l2_cid) ctx->sdp_cli_l2_cid = 0u;
                    ch->in_use = false;
                    if (is_rf) {
                        ctx->rf_mux_up = false;
                        ctx->rf_mux_wait_ua = false;
                        for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
                            if (ctx->rf_dlcs[i].in_use) {
                                hicar_rfcomm_channel_t ct = ctx->rf_dlcs[i].ch_type;
                                bool was_open = ctx->rf_dlcs[i].notified_open;
                                ctx->rf_dlcs[i].in_use = false;
                                bt_mutex_lock(&ctx->state_lock);
                                if (ct == HICAR_RFCOMM_FE35) ctx->stats.rfcomm_fe35_open = false;
                                if (ct == HICAR_RFCOMM_FE36) ctx->stats.rfcomm_fe36_open = false;
                                hicar_bt_dual_callbacks_t cbs = ctx->cbs;
                                bt_mutex_unlock(&ctx->state_lock);
                                if (was_open && cbs.on_rfcomm_disconnected) {
                                    cbs.on_rfcomm_disconnected(cbs.user, ct, 0x13u);
                                }
                            }
                        }
                    }
                }
                break;
            }

            case L2_SIG_DISCONN_RSP: {
                if (slen < 4u) break;
                uint16_t scid = hicar_rd_le16(data + 2u);
                l2cap_ch_t *ch = l2cap_find_by_local(ctx, scid);
                if (ch) {
                    if (ch->local_cid == ctx->rf_l2_cid) ctx->rf_l2_cid = 0u;
                    if (ch->local_cid == ctx->sdp_cli_l2_cid) ctx->sdp_cli_l2_cid = 0u;
                    ch->in_use = false;
                }
                break;
            }

            case L2_SIG_ECHO_REQ:
                l2cap_send_sig(ctx, L2_SIG_ECHO_RSP, ident, data, slen);
                break;

            case L2_SIG_INFO_REQ: {
                if (slen < 2u) break;
                uint16_t info_type = hicar_rd_le16(data + 0u);
                if (info_type == 0x0002u) {
                    /* Extended Features Mask = 0 */
                    uint8_t rsp[8];
                    hicar_wr_le16(rsp + 0u, info_type);
                    hicar_wr_le16(rsp + 2u, 0x0000u); /* Success */
                    hicar_wr_le32(rsp + 4u, 0x00000000u);
                    l2cap_send_sig(ctx, L2_SIG_INFO_RSP, ident, rsp, 8u);
                } else if (info_type == 0x0003u) {
                    /* Fixed Channels Supported = 0x0002 (CID 0x0001 Signaling) */
                    uint8_t rsp[12];
                    memset(rsp, 0, sizeof(rsp));
                    hicar_wr_le16(rsp + 0u, info_type);
                    hicar_wr_le16(rsp + 2u, 0x0000u); /* Success */
                    rsp[4] = 0x02u;
                    l2cap_send_sig(ctx, L2_SIG_INFO_RSP, ident, rsp, 12u);
                } else {
                    uint8_t rsp[4];
                    hicar_wr_le16(rsp + 0u, info_type);
                    hicar_wr_le16(rsp + 2u, 0x0001u); /* Not Supported */
                    l2cap_send_sig(ctx, L2_SIG_INFO_RSP, ident, rsp, 4u);
                }
                break;
            }

            default:
                if (code != L2_SIG_CMD_REJECT) {
                    uint8_t rej[2] = { 0x00u, 0x00u }; /* Command not understood */
                    l2cap_send_sig(ctx, L2_SIG_CMD_REJECT, ident, rej, 2u);
                }
                break;
        }
    }
}

static void br_handle_l2cap_pdu(hicar_bt_dual_t *ctx, uint16_t cid, const uint8_t *pdu, size_t len) {
    if (cid == HICAR_L2CAP_CID_SIGNALING) {
        l2cap_classic_handle_sig(ctx, pdu, len);
        return;
    }
    l2cap_ch_t *ch = l2cap_find_by_local(ctx, cid);
    if (!ch || ch->state != L2_ST_OPEN) return;
    if (ch->role == L2_ROLE_SDP_SRV) {
        sdp_server_handle_pdu(ctx, ch, pdu, len);
    } else if (ch->role == L2_ROLE_SDP_CLI) {
        sdp_client_handle_pdu(ctx, ch, pdu, len);
    } else if (ch->role == L2_ROLE_RFCOMM) {
        rfcomm_handle_pdu(ctx, pdu, len);
    }
}

/* ============================================================================
 * 11. Joint BLE ATT/GATT Server (GAP + GATT + HiCar FE35/046A + ICCOA UnionShare)
 * ============================================================================ */

#define UUID16_PRIMARY_SVC  0x2800u
#define UUID16_CHAR_DECL    0x2803u
#define UUID16_CCCD         0x2902u
#define UUID16_GAP_SVC      0x1800u
#define UUID16_GATT_SVC     0x1801u
#define UUID16_DEV_NAME     0x2A00u
#define UUID16_APPEARANCE   0x2A01u
#define UUID16_CHR_2A02     0x2A02u
#define UUID16_CHR_2A03     0x2A03u
#define UUID16_SVC_CHANGED  0x2A05u

#define ATT_ERR_INVALID_HANDLE     0x01u
#define ATT_ERR_READ_NOT_PERM      0x02u
#define ATT_ERR_WRITE_NOT_PERM     0x03u
#define ATT_ERR_INVALID_PDU        0x04u
#define ATT_ERR_REQ_NOT_SUPPORTED  0x06u
#define ATT_ERR_INVALID_OFFSET     0x07u
#define ATT_ERR_ATTR_NOT_FOUND     0x0Au
#define ATT_ERR_INVALID_ATTR_LEN   0x0Du

typedef struct att_attr_meta {
    uint16_t handle;
    uint16_t group_end;
    uint8_t  uuid_len;
    uint8_t  uuid[16];
    bool     readable;
    bool     writable;
} att_attr_meta_t;

#define BT_GATT_ATTR_COUNT 29u

static size_t att_build_table(att_attr_meta_t out[BT_GATT_ATTR_COUNT]) {
    memset(out, 0, sizeof(att_attr_meta_t) * BT_GATT_ATTR_COUNT);
    size_t n = 0u;

#define ADD16(hdl, gend, u16, rd, wr) do { \
        out[n].handle    = (hdl); \
        out[n].group_end = (gend); \
        out[n].uuid_len  = 2u; \
        hicar_wr_le16(out[n].uuid, (u16)); \
        out[n].readable  = (rd); \
        out[n].writable  = (wr); \
        n++; \
    } while (0)

#define ADD128(hdl, gend, u128, rd, wr) do { \
        out[n].handle    = (hdl); \
        out[n].group_end = (gend); \
        out[n].uuid_len  = 16u; \
        memcpy(out[n].uuid, (u128), 16u); \
        out[n].readable  = (rd); \
        out[n].writable  = (wr); \
        n++; \
    } while (0)

    /* 1. GAP Service (0x1800): 0x0001..0x0005 */
    ADD16(HICAR_GATT_HDL_GAP_SVC,         0x0005u, UUID16_PRIMARY_SVC,              true,  false);
    ADD16(HICAR_GATT_HDL_GAP_NAME_DECL,   0x0002u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_GAP_NAME_VAL,    0x0003u, UUID16_DEV_NAME,                 true,  false);
    ADD16(HICAR_GATT_HDL_GAP_APPEAR_DECL, 0x0004u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_GAP_APPEAR_VAL,  0x0005u, UUID16_APPEARANCE,               true,  false);

    /* 2. GATT Service (0x1801): 0x0006..0x0009 */
    ADD16(HICAR_GATT_HDL_GATT_SVC,        0x0009u, UUID16_PRIMARY_SVC,              true,  false);
    ADD16(HICAR_GATT_HDL_GATT_SC_DECL,    0x0007u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_GATT_SC_VAL,     0x0008u, UUID16_SVC_CHANGED,              true,  false);
    ADD16(HICAR_GATT_HDL_GATT_SC_CCCD,    0x0009u, UUID16_CCCD,                     true,  true);

    /* 3. Huawei HiCar Nearby GATT Service (0xFE35): 0x000A..0x0014 */
    ADD16(HICAR_GATT_HDL_FE35_SVC,        0x0014u, UUID16_PRIMARY_SVC,              true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A00_DECL,  0x000Bu, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A00_VAL,   0x000Cu, UUID16_DEV_NAME,                 true,  true);
    ADD16(HICAR_GATT_HDL_FE35_2A01_DECL,  0x000Du, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A01_VAL,   0x000Eu, UUID16_APPEARANCE,               true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A01_CCCD,  0x000Fu, UUID16_CCCD,                     true,  true);
    ADD16(HICAR_GATT_HDL_FE35_2A02_DECL,  0x0010u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A02_VAL,   0x0011u, UUID16_CHR_2A02,                 false, true);
    ADD16(HICAR_GATT_HDL_FE35_2A03_DECL,  0x0012u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A03_VAL,   0x0013u, UUID16_CHR_2A03,                 true,  false);
    ADD16(HICAR_GATT_HDL_FE35_2A03_CCCD,  0x0014u, UUID16_CCCD,                     true,  true);

    /* 4. Huawei HiCar Legacy Status GATT Service (0x046A / 0x046C="busy"): 0x0015..0x0017 */
    ADD16(HICAR_GATT_HDL_046A_SVC,        0x0017u, UUID16_PRIMARY_SVC,              true,  false);
    ADD16(HICAR_GATT_HDL_046C_DECL,       0x0016u, UUID16_CHAR_DECL,                true,  false);
    ADD16(HICAR_GATT_HDL_046C_VAL,        0x0017u, HICAR_BT_UUID16_HICAR_LEGACY_CHR,true,  false);

    /* 5. Shared ICCOA UnionShare Service (...9100/9101/9102): 0x0018..0x001D */
    ADD16(HICAR_GATT_HDL_UNION_SVC,       0x001Du, UUID16_PRIMARY_SVC,              true,  false);
    ADD16(HICAR_GATT_HDL_UNION_RX_DECL,   0x0019u, UUID16_CHAR_DECL,                true,  false);
    ADD128(HICAR_GATT_HDL_UNION_RX_VAL,   0x001Au, k_uuid_union_rx,                 false, true);
    ADD16(HICAR_GATT_HDL_UNION_TX_DECL,   0x001Bu, UUID16_CHAR_DECL,                true,  false);
    ADD128(HICAR_GATT_HDL_UNION_TX_VAL,   0x001Cu, k_uuid_union_tx,                 true,  false);
    ADD16(HICAR_GATT_HDL_UNION_TX_CCCD,   0x001Du, UUID16_CCCD,                     true,  true);

#undef ADD16
#undef ADD128
    return n;
}

static size_t att_read_value(hicar_bt_dual_t *ctx, uint16_t handle, uint8_t *out, size_t cap) {
    char local_name[32];
    hicar_iccoa_proxy_creds_t iccoa;
    uint16_t sc_cccd, fe_2a01_cccd, fe_2a03_cccd, un_cccd;
    bool union_verified;

    bt_mutex_lock(&ctx->state_lock);
    memcpy(local_name, ctx->cfg.local_name, sizeof(local_name));
    iccoa          = ctx->iccoa_creds;
    sc_cccd        = ctx->gatt_sc_cccd;
    fe_2a01_cccd   = ctx->fe35_2a01_cccd;
    fe_2a03_cccd   = ctx->fe35_2a03_cccd;
    un_cccd        = ctx->union_cccd;
    union_verified = ctx->union_pin_verified;
    bt_mutex_unlock(&ctx->state_lock);

    switch (handle) {
        case HICAR_GATT_HDL_GAP_SVC:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, UUID16_GAP_SVC); return 2u;
        case HICAR_GATT_HDL_GAP_NAME_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x02u; hicar_wr_le16(out + 1u, HICAR_GATT_HDL_GAP_NAME_VAL);
            hicar_wr_le16(out + 3u, UUID16_DEV_NAME); return 5u;
        case HICAR_GATT_HDL_GAP_NAME_VAL: {
            const char *nm = (local_name[0] != '\0') ? local_name : "VW_Touareg";
            size_t n = HICAR_MIN(strlen(nm), cap);
            memcpy(out, nm, n); return n;
        }
        case HICAR_GATT_HDL_GAP_APPEAR_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x02u; hicar_wr_le16(out + 1u, HICAR_GATT_HDL_GAP_APPEAR_VAL);
            hicar_wr_le16(out + 3u, UUID16_APPEARANCE); return 5u;
        case HICAR_GATT_HDL_GAP_APPEAR_VAL:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, 0x0000u); return 2u;
        case HICAR_GATT_HDL_GATT_SVC:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, UUID16_GATT_SVC); return 2u;
        case HICAR_GATT_HDL_GATT_SC_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x20u; hicar_wr_le16(out + 1u, HICAR_GATT_HDL_GATT_SC_VAL);
            hicar_wr_le16(out + 3u, UUID16_SVC_CHANGED); return 5u;
        case HICAR_GATT_HDL_GATT_SC_VAL:
            if (cap < 4u) return 0u;
            hicar_wr_le16(out + 0u, 0x0001u); hicar_wr_le16(out + 2u, 0xFFFFu); return 4u;
        case HICAR_GATT_HDL_GATT_SC_CCCD:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, sc_cccd); return 2u;

        /* HiCar FE35 GATT Service */
        case HICAR_GATT_HDL_FE35_SVC:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, HICAR_BT_UUID16_HICAR_NEARBY); return 2u;
        case HICAR_GATT_HDL_FE35_2A00_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x0Eu; /* Read | WriteNoRsp | Write */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_FE35_2A00_VAL);
            hicar_wr_le16(out + 3u, UUID16_DEV_NAME); return 5u;
        case HICAR_GATT_HDL_FE35_2A00_VAL: {
            const char *nm = (local_name[0] != '\0') ? local_name : "VW_Touareg";
            size_t n = HICAR_MIN(strlen(nm), cap);
            memcpy(out, nm, n); return n;
        }
        case HICAR_GATT_HDL_FE35_2A01_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x10u; /* Notify */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_FE35_2A01_VAL);
            hicar_wr_le16(out + 3u, UUID16_APPEARANCE); return 5u;
        case HICAR_GATT_HDL_FE35_2A01_VAL:
            return 0u;
        case HICAR_GATT_HDL_FE35_2A01_CCCD:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, fe_2a01_cccd); return 2u;
        case HICAR_GATT_HDL_FE35_2A02_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x0Cu; /* WriteNoRsp | Write */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_FE35_2A02_VAL);
            hicar_wr_le16(out + 3u, UUID16_CHR_2A02); return 5u;
        case HICAR_GATT_HDL_FE35_2A03_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x10u; /* Notify */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_FE35_2A03_VAL);
            hicar_wr_le16(out + 3u, UUID16_CHR_2A03); return 5u;
        case HICAR_GATT_HDL_FE35_2A03_VAL:
            return 0u;
        case HICAR_GATT_HDL_FE35_2A03_CCCD:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, fe_2a03_cccd); return 2u;

        /* HiCar Legacy 046A / 046C ("busy") */
        case HICAR_GATT_HDL_046A_SVC:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, HICAR_BT_UUID16_HICAR_LEGACY_SVC); return 2u;
        case HICAR_GATT_HDL_046C_DECL:
            if (cap < 5u) return 0u;
            out[0] = 0x02u; /* Read */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_046C_VAL);
            hicar_wr_le16(out + 3u, HICAR_BT_UUID16_HICAR_LEGACY_CHR); return 5u;
        case HICAR_GATT_HDL_046C_VAL: {
            static const char k_busy[4] = { 'b', 'u', 's', 'y' };
            size_t n = HICAR_MIN(4u, cap);
            memcpy(out, k_busy, n); return n;
        }

        /* Shared ICCOA UnionShare */
        case HICAR_GATT_HDL_UNION_SVC:
            if (cap < 16u) return 0u;
            memcpy(out, k_uuid_union_svc, 16u); return 16u;
        case HICAR_GATT_HDL_UNION_RX_DECL:
            if (cap < 19u) return 0u;
            out[0] = 0x0Cu;
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_UNION_RX_VAL);
            memcpy(out + 3u, k_uuid_union_rx, 16u); return 19u;
        case HICAR_GATT_HDL_UNION_TX_DECL:
            if (cap < 19u) return 0u;
            out[0] = 0x12u; /* Read | Notify */
            hicar_wr_le16(out + 1u, HICAR_GATT_HDL_UNION_TX_VAL);
            memcpy(out + 3u, k_uuid_union_tx, 16u); return 19u;
        case HICAR_GATT_HDL_UNION_TX_VAL: {
            if (!union_verified) return 0u;
            char jbuf[BT_BLE_MAX_JSON_LEN];
            int jlen = hicar_bt_build_iccoa_server_info_json(&iccoa, jbuf, sizeof(jbuf));
            if (jlen <= 0) return 0u;
            size_t n = HICAR_MIN((size_t)jlen, cap);
            memcpy(out, jbuf, n); return n;
        }
        case HICAR_GATT_HDL_UNION_TX_CCCD:
            if (cap < 2u) return 0u;
            hicar_wr_le16(out, un_cccd); return 2u;

        default:
            return 0u;
    }
}

static bool att_uuid_matches(const att_attr_meta_t *attr, const uint8_t *req_uuid, size_t req_len) {
    if (req_len == attr->uuid_len) {
        return memcmp(attr->uuid, req_uuid, req_len) == 0;
    }
    if (attr->uuid_len == 2u && req_len == 16u) {
        static const uint8_t k_bt_base_lo[12] = {
            0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00
        };
        if (memcmp(req_uuid, k_bt_base_lo, 12u) == 0 &&
            req_uuid[14] == 0x00u && req_uuid[15] == 0x00u &&
            req_uuid[12] == attr->uuid[0] && req_uuid[13] == attr->uuid[1]) {
            return true;
        }
    }
    return false;
}

static int att_send_error(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                          uint8_t req_op, uint16_t handle, uint8_t err_code) {
    if (err_code != ATT_ERR_ATTR_NOT_FOUND) {
        HICAR_LOGW(TAG, "ATT_ERROR_RSP TX: hdl=0x%04x req_op=0x%02x attr=0x%04x err=0x%02x",
                   (unsigned)conn_handle, (unsigned)req_op, (unsigned)handle, (unsigned)err_code);
    }
    uint8_t rsp[5];
    rsp[0] = HICAR_ATT_OP_ERROR_RSP;
    rsp[1] = req_op;
    hicar_wr_le16(rsp + 2u, handle);
    rsp[4] = err_code;
    return bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, sizeof(rsp));
}

static bool iccoa_is_valid_pin6(const char *s) {
    if (!s) return false;
    for (size_t i = 0u; i < 6u; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return s[6] == '\0';
}

static bool iccoa_is_paired_auth_json(const char *s) {
    if (!s) return false;
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '{') {
        return strchr(p + 1, '}') != NULL;
    }
    if (*p == '"') {
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\\' && p[1] == '{') p++;
        if (*p == '{') {
            return strchr(p + 1, '}') != NULL;
        }
        return false;
    }
    if (*p == '\\' && p[1] == '{') {
        return strchr(p + 2, '}') != NULL;
    }
    return false;
}

static bool iccoa_is_trusted_id_locked(const hicar_bt_dual_t *ctx, const char *client_id) {
    if (!ctx || !client_id || client_id[0] == '\0') return false;
    size_t n = HICAR_MIN(ctx->iccoa_trusted_id_count, (size_t)HICAR_ICCOA_MAX_TRUSTED_IDS);
    for (size_t i = 0u; i < n; i++) {
        if (ctx->iccoa_trusted_ids[i][0] != '\0' &&
            strcmp(ctx->iccoa_trusted_ids[i], client_id) == 0) {
            return true;
        }
    }
    return false;
}

static void parse_union_client_pin_mac(const char *json, size_t json_len,
                                       char *out_pin, size_t pin_cap,
                                       char *out_mac, size_t mac_cap,
                                       char *out_id, size_t id_cap) {
    if (out_pin && pin_cap > 0u) out_pin[0] = '\0';
    if (out_mac && mac_cap > 0u) out_mac[0] = '\0';
    if (out_id  && id_cap  > 0u) out_id[0]  = '\0';
    size_t pos = 0u;
    json_skip_ws(json, json_len, &pos);
    if (pos >= json_len || json[pos] != '{') return;
    pos++;
    while (pos < json_len) {
        json_skip_ws(json, json_len, &pos);
        if (pos >= json_len || json[pos] == '}') break;
        if (json[pos] == ',') { pos++; continue; }
        char key[64];
        if (json_read_string(json, json_len, &pos, key, sizeof(key)) != HICAR_OK) break;
        json_skip_ws(json, json_len, &pos);
        if (pos >= json_len || json[pos] != ':') break;
        pos++;
        json_skip_ws(json, json_len, &pos);
        if (pos >= json_len) break;
        if (strcmp(key, "pinCodeOrAuthentication") == 0) {
            if (json[pos] == '"') {
                (void)json_read_string(json, json_len, &pos, out_pin, pin_cap);
            } else if (json[pos] == '{') {
                size_t start = pos;
                if (json_skip_value(json, json_len, &pos, 0) != HICAR_OK) break;
                size_t vlen = pos - start;
                if (out_pin && pin_cap > 0u) {
                    size_t n = HICAR_MIN(vlen, pin_cap - 1u);
                    memcpy(out_pin, json + start, n);
                    out_pin[n] = '\0';
                }
            } else {
                if (json_skip_value(json, json_len, &pos, 0) != HICAR_OK) break;
            }
        } else if (strcmp(key, "mac") == 0 && json[pos] == '"') {
            (void)json_read_string(json, json_len, &pos, out_mac, mac_cap);
        } else if (strcmp(key, "id") == 0) {
            if (json[pos] == '"') {
                (void)json_read_string(json, json_len, &pos, out_id, id_cap);
            } else {
                if (json_skip_value(json, json_len, &pos, 0) != HICAR_OK) break;
            }
        } else {
            if (json_skip_value(json, json_len, &pos, 0) != HICAR_OK) break;
        }
    }
}

static void ble_process_union_client_write(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                                           uint8_t att_op,
                                           const uint8_t *payload, size_t payload_len) {
    char pin[BT_BLE_MAX_JSON_LEN];
    char peer_mac[32];
    char rx_id[HICAR_ICCOA_TRUSTED_ID_MAX_LEN];
    parse_union_client_pin_mac((const char *)payload, payload_len,
                               pin, sizeof(pin),
                               peer_mac, sizeof(peer_mac),
                               rx_id, sizeof(rx_id));

    hicar_iccoa_proxy_creds_t iccoa;
    char expected_pin[16];
    uint16_t eff_mtu;
    uint16_t eff_le_mtu;
    uint8_t le_peer_msb[6];
    hicar_bt_dual_callbacks_t cbs;
    bool is_trusted_id = false;
    bt_mutex_lock(&ctx->state_lock);
    iccoa         = ctx->iccoa_creds;
    eff_mtu       = ctx->att_mtu ? ctx->att_mtu : BT_ATT_DEFAULT_MTU;
    eff_le_mtu    = ctx->le_acl_mtu ? ctx->le_acl_mtu : 27u;
    mac_lsb_to_msb(ctx->le_peer_addr_lsb, le_peer_msb);
    cbs           = ctx->cbs;
    is_trusted_id = iccoa_is_trusted_id_locked(ctx, rx_id);
    snprintf(expected_pin, sizeof(expected_pin), "%s",
             iccoa_is_valid_pin6(ctx->iccoa_pin) ? ctx->iccoa_pin : HICAR_ICCOA_DEFAULT_PIN);
    bt_mutex_unlock(&ctx->state_lock);
    if (eff_le_mtu > 1021u) eff_le_mtu = 1021u;
    if (eff_le_mtu < 27u) eff_le_mtu = 27u;

    if (peer_mac[0] == '\0') {
        hicar_bt_format_mac_msb(le_peer_msb, peer_mac);
    }

    /* Strict ICCOA PIN & paired-peer reconnect gate (prevent unauthorized Wi-Fi PSK disclosure):
     * - Non-empty rx_pin (rx_len > 0): MUST match expected 6-digit PIN or {...} auth JSON
     *   (even a trusted peer supplying a wrong non-empty PIN is strictly rejected!).
     * - Missing/empty rx_pin (rx_len == 0): e.g. Samsung S26U reconnect omitting key;
     *   allow ONLY when non-empty client "id" matches a synced peers.bin trusted_ids entry. */
    size_t rx_len = strlen(pin);
    bool auth_ok = false;
    bool trusted_auto_reconnect = false;
    if (rx_len > 0u) {
        auth_ok = (iccoa_is_paired_auth_json(pin) || strcmp(pin, expected_pin) == 0);
    } else if (rx_id[0] != '\0' && is_trusted_id) {
        auth_ok = true;
        trusted_auto_reconnect = true;
    }

    if (!auth_ok) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->union_pin_verified = false;
        ctx->stats.iccoa_pin_rejects++;
        bt_mutex_unlock(&ctx->state_lock);
        HICAR_LOGW(TAG, "ICCOA BLE PIN mismatch (att_op=0x%02x id=%s peer=%s rx_len=%zu trusted=%d) -> rejecting ...9102 PSK disclosure",
                   (unsigned)att_op, rx_id[0] ? rx_id : "<none>", peer_mac, rx_len,
                   is_trusted_id ? 1 : 0);
        return;
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->union_pin_verified = true;
    if (trusted_auto_reconnect) {
        ctx->stats.iccoa_trusted_reconnects++;
    }
    bt_mutex_unlock(&ctx->state_lock);

    if (trusted_auto_reconnect) {
        HICAR_LOGI(TAG, "ICCOA BLE trusted peer auto-reconnect accepted (att_op=0x%02x id=%s peer=%s)",
                   (unsigned)att_op, rx_id, peer_mac);
    }

    /* 1. Immediately emit ...9102 Handle Value Notification (Samsung no-CCCD & Xiaomi/OV CCCD) */
    char server_json[BT_BLE_MAX_JSON_LEN];
    int jlen = hicar_bt_build_iccoa_server_info_json(&iccoa, server_json, sizeof(server_json));
    if (jlen > 0) {
        size_t max_val = (eff_mtu > 3u) ? (size_t)(eff_mtu - 3u) : 20u;
        if (max_val > BT_ATT_MAX_MTU - 3u) max_val = BT_ATT_MAX_MTU - 3u;

        uint64_t waits_before = 0u;
        uint16_t eff_le_win   = HICAR_BLE_LE_ACL_TX_WINDOW;
        bt_mutex_lock(&ctx->state_lock);
        waits_before                     = ctx->stats.le_acl_fc_waits;
        eff_le_win                       = bt_le_acl_eff_window_locked(ctx);
        ctx->union_ntf_pending_ack       = false;
        ctx->union_ntf_frags             = 0u;
        ctx->stats.union_ntf_pending_ack = false;
        bt_mutex_unlock(&ctx->state_lock);

        uint8_t ntf[3u + BT_ATT_MAX_MTU];
        ntf[0] = HICAR_ATT_OP_HANDLE_VAL_NTF;
        hicar_wr_le16(ntf + 1u, HICAR_GATT_HDL_UNION_TX_VAL);
        size_t off = 0u;
        uint32_t total_frags = 0u;
        int ntf_rc = HICAR_OK;
        while (off < (size_t)jlen) {
            size_t chunk = HICAR_MIN((size_t)jlen - off, max_val);
            memcpy(ntf + 3u, server_json + off, chunk);
            ntf_rc = bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT,
                                       ntf, 3u + chunk);
            if (ntf_rc != HICAR_OK) {
                break;
            }
            total_frags += (uint32_t)((4u + 3u + chunk + (size_t)eff_le_mtu - 1u) / (size_t)eff_le_mtu);
            off += chunk;
        }
        /* Privacy guard: NEVER log plaintext psk or raw server_json! */
        if (ntf_rc == HICAR_OK) {
            uint64_t ncp_waits = 0u;
            bool already_acked = false;
            bt_mutex_lock(&ctx->state_lock);
            ncp_waits  = ctx->stats.le_acl_fc_waits - waits_before;
            eff_le_win = bt_le_acl_eff_window_locked(ctx);
            if (ctx->le_connected && ctx->le_conn_handle == conn_handle) {
                if (ctx->le_acl_inflight == 0u) {
                    ctx->union_ntf_pending_ack       = false;
                    ctx->union_ntf_frags             = 0u;
                    ctx->stats.union_ntf_pending_ack = false;
                    ctx->stats.union_ntf_acked++;
                    already_acked = true;
                } else {
                    ctx->union_ntf_pending_ack       = true;
                    ctx->union_ntf_frags             = (uint16_t)total_frags;
                    ctx->stats.union_ntf_pending_ack = true;
                }
            }
            bt_mutex_unlock(&ctx->state_lock);

            HICAR_LOGI(TAG, "UnionShare ...9102 Notify sent (att_op=0x%02x hdl=0x%04x json_len=%u frags=%u le_mtu=%u le_win=%u ncp_waits=%u mtu=%u ssid=\"%s\" freq=%u port=\"%u\" psk_len=%u)",
                       (unsigned)att_op, (unsigned)conn_handle, (unsigned)jlen,
                       (unsigned)total_frags, (unsigned)eff_le_mtu, (unsigned)eff_le_win,
                       (unsigned)ncp_waits, (unsigned)eff_mtu, iccoa.ssid,
                       (unsigned)(iccoa.freq_mhz ? iccoa.freq_mhz : 5180u),
                       (unsigned)(iccoa.port ? iccoa.port : HICAR_ICCOA_DEFAULT_PORT),
                       (unsigned)strlen(iccoa.psk));
            if (already_acked) {
                HICAR_LOGI(TAG, "UnionShare ...9102 Notify ACKed by controller (frags=%u completed, inflight=0)",
                           (unsigned)total_frags);
            }
        } else {
            uint64_t ncp_waits = 0u;
            bt_mutex_lock(&ctx->state_lock);
            ncp_waits                        = ctx->stats.le_acl_fc_waits - waits_before;
            eff_le_win                       = bt_le_acl_eff_window_locked(ctx);
            ctx->union_ntf_pending_ack       = false;
            ctx->union_ntf_frags             = 0u;
            ctx->stats.union_ntf_pending_ack = false;
            bt_mutex_unlock(&ctx->state_lock);

            HICAR_LOGE(TAG, "UnionShare ...9102 Notify failed (att_op=0x%02x hdl=0x%04x rc=%d/%s sent=%zu/%d frags=%u mtu=%u le_mtu=%u le_win=%u ncp_waits=%u)",
                       (unsigned)att_op, (unsigned)conn_handle, ntf_rc, hicar_err_str(ntf_rc),
                       off, jlen, (unsigned)total_frags, (unsigned)eff_mtu,
                       (unsigned)eff_le_mtu, (unsigned)eff_le_win, (unsigned)ncp_waits);
            return;
        }
    }

    /* 2. Forward client_info to ICCOA daemon over local UDP 127.0.0.1:<reply_port> */
    hub_send_iccoa_client_info_udp(ctx, pin, peer_mac, (const char *)payload, payload_len);

    if (cbs.on_iccoa_client_info) {
        cbs.on_iccoa_client_info(cbs.user, pin, peer_mac, (const char *)payload, payload_len);
    }
}

static void att_handle_pdu(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                           const uint8_t *pdu, size_t len) {
    if (len < 1u) return;
    uint8_t op = pdu[0];

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.att_reqs_rx++;
    uint16_t eff_mtu = ctx->att_mtu ? ctx->att_mtu : BT_ATT_DEFAULT_MTU;
    bt_mutex_unlock(&ctx->state_lock);

    att_attr_meta_t table[BT_GATT_ATTR_COUNT];
    size_t table_len = att_build_table(table);

    switch (op) {
        case HICAR_ATT_OP_ERROR_RSP: {
            if (len >= 5u) {
                uint8_t  req_op   = pdu[1];
                uint16_t err_hdl  = hicar_rd_le16(pdu + 2u);
                uint8_t  err_code = pdu[4];
                HICAR_LOGW(TAG, "ATT_ERROR_RSP RX: hdl=0x%04x req_op=0x%02x attr=0x%04x err=0x%02x",
                           (unsigned)conn_handle, (unsigned)req_op, (unsigned)err_hdl, (unsigned)err_code);
            } else {
                HICAR_LOGW(TAG, "ATT_ERROR_RSP RX (short len=%zu): hdl=0x%04x",
                           len, (unsigned)conn_handle);
            }
            return;
        }

        case HICAR_ATT_OP_EXCHANGE_MTU_REQ: {
            if (len < 3u) {
                (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU);
                return;
            }
            uint16_t cli_mtu = hicar_rd_le16(pdu + 1u);
            if (cli_mtu < BT_ATT_DEFAULT_MTU) cli_mtu = BT_ATT_DEFAULT_MTU;
            uint16_t srv_mtu = BT_ATT_MAX_MTU;
            uint16_t neg_mtu = HICAR_MIN(cli_mtu, srv_mtu);
            bt_mutex_lock(&ctx->state_lock);
            ctx->att_mtu           = neg_mtu;
            ctx->stats.ble_att_mtu = neg_mtu;
            bt_mutex_unlock(&ctx->state_lock);
            uint8_t rsp[3];
            rsp[0] = HICAR_ATT_OP_EXCHANGE_MTU_RSP;
            hicar_wr_le16(rsp + 1u, srv_mtu);
            int mtu_rc = bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, 3u);
            HICAR_LOGI(TAG, "ATT Exchange MTU: hdl=0x%04x cli=%u srv=%u neg=%u rc=%d",
                       (unsigned)conn_handle, (unsigned)cli_mtu, (unsigned)srv_mtu, (unsigned)neg_mtu, mtu_rc);
            return;
        }

        case HICAR_ATT_OP_FIND_INFO_REQ: {
            if (len < 5u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint16_t start_h = hicar_rd_le16(pdu + 1u);
            uint16_t end_h   = hicar_rd_le16(pdu + 3u);
            if (start_h == 0u || start_h > end_h) {
                (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_INVALID_HANDLE);
                return;
            }
            uint8_t rsp[BT_ATT_MAX_MTU];
            size_t pos = 2u;
            uint8_t fmt = 0u;
            for (size_t i = 0; i < table_len; i++) {
                if (table[i].handle < start_h || table[i].handle > end_h) continue;
                uint8_t cur_fmt = (table[i].uuid_len == 2u) ? 0x01u : 0x02u;
                size_t item_len = 2u + table[i].uuid_len;
                if (fmt == 0u) fmt = cur_fmt;
                else if (fmt != cur_fmt) break;
                if (pos + item_len > eff_mtu) break;
                hicar_wr_le16(rsp + pos, table[i].handle);
                memcpy(rsp + pos + 2u, table[i].uuid, table[i].uuid_len);
                pos += item_len;
            }
            if (fmt == 0u) { (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_ATTR_NOT_FOUND); return; }
            rsp[0] = HICAR_ATT_OP_FIND_INFO_RSP;
            rsp[1] = fmt;
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, pos);
            return;
        }

        case HICAR_ATT_OP_FIND_BY_TYPE_REQ: {
            if (len < 7u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint16_t start_h = hicar_rd_le16(pdu + 1u);
            uint16_t end_h   = hicar_rd_le16(pdu + 3u);
            uint16_t type16  = hicar_rd_le16(pdu + 5u);
            const uint8_t *want = pdu + 7u;
            size_t want_len = len - 7u;
            if (start_h == 0u || start_h > end_h) {
                (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_INVALID_HANDLE);
                return;
            }
            uint8_t type_le[2];
            hicar_wr_le16(type_le, type16);
            uint8_t rsp[BT_ATT_MAX_MTU];
            uint8_t vbuf[256];
            size_t pos = 1u;
            for (size_t i = 0; i < table_len; i++) {
                if (table[i].handle < start_h || table[i].handle > end_h) continue;
                if (!att_uuid_matches(&table[i], type_le, 2u)) continue;
                size_t vlen = att_read_value(ctx, table[i].handle, vbuf, sizeof(vbuf));
                if (vlen == want_len && (want_len == 0u || memcmp(vbuf, want, want_len) == 0)) {
                    if (pos + 4u > eff_mtu) break;
                    hicar_wr_le16(rsp + pos, table[i].handle);
                    hicar_wr_le16(rsp + pos + 2u, table[i].group_end);
                    pos += 4u;
                }
            }
            if (pos == 1u) { (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_ATTR_NOT_FOUND); return; }
            rsp[0] = HICAR_ATT_OP_FIND_BY_TYPE_RSP;
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, pos);
            return;
        }

        case HICAR_ATT_OP_READ_BY_TYPE_REQ: {
            if (len != 7u && len != 21u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint16_t start_h = hicar_rd_le16(pdu + 1u);
            uint16_t end_h   = hicar_rd_le16(pdu + 3u);
            const uint8_t *req_u = pdu + 5u;
            size_t req_ul = len - 5u;
            if (start_h == 0u || start_h > end_h) {
                (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_INVALID_HANDLE);
                return;
            }
            uint8_t rsp[BT_ATT_MAX_MTU], vbuf[BT_ATT_MAX_MTU];
            size_t pos = 2u, entry_len = 0u;
            for (size_t i = 0; i < table_len; i++) {
                if (table[i].handle < start_h || table[i].handle > end_h) continue;
                if (!att_uuid_matches(&table[i], req_u, req_ul)) continue;
                if (!table[i].readable) {
                    if (entry_len == 0u) {
                        (void)att_send_error(ctx, conn_handle, op, table[i].handle, ATT_ERR_READ_NOT_PERM);
                        return;
                    }
                    break;
                }
                size_t vlen = att_read_value(ctx, table[i].handle, vbuf, sizeof(vbuf));
                size_t max_v = (eff_mtu > 4u) ? (size_t)(eff_mtu - 4u) : 1u;
                if (max_v > 253u) max_v = 253u;
                if (vlen > max_v) vlen = max_v;
                size_t cur_len = 2u + vlen;
                if (entry_len == 0u) entry_len = cur_len;
                else if (cur_len != entry_len) break;
                if (pos + cur_len > eff_mtu) break;
                hicar_wr_le16(rsp + pos, table[i].handle);
                memcpy(rsp + pos + 2u, vbuf, vlen);
                pos += cur_len;
            }
            if (entry_len == 0u) { (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_ATTR_NOT_FOUND); return; }
            rsp[0] = HICAR_ATT_OP_READ_BY_TYPE_RSP;
            rsp[1] = (uint8_t)entry_len;
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, pos);
            return;
        }

        case HICAR_ATT_OP_READ_BY_GRP_REQ: {
            if (len != 7u && len != 21u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint16_t start_h = hicar_rd_le16(pdu + 1u);
            uint16_t end_h   = hicar_rd_le16(pdu + 3u);
            const uint8_t *req_u = pdu + 5u;
            size_t req_ul = len - 5u;
            if (start_h == 0u || start_h > end_h) {
                (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_INVALID_HANDLE);
                return;
            }
            att_attr_meta_t prim;
            memset(&prim, 0, sizeof(prim));
            prim.uuid_len = 2u;
            hicar_wr_le16(prim.uuid, UUID16_PRIMARY_SVC);
            if (!att_uuid_matches(&prim, req_u, req_ul)) {
                (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_ATTR_NOT_FOUND);
                return;
            }
            uint8_t rsp[BT_ATT_MAX_MTU], vbuf[32];
            size_t pos = 2u, entry_len = 0u;
            for (size_t i = 0; i < table_len; i++) {
                if (table[i].handle < start_h || table[i].handle > end_h) continue;
                if (table[i].uuid_len != 2u || hicar_rd_le16(table[i].uuid) != UUID16_PRIMARY_SVC) continue;
                size_t vlen = att_read_value(ctx, table[i].handle, vbuf, sizeof(vbuf));
                size_t cur_len = 4u + vlen;
                if (entry_len == 0u) entry_len = cur_len;
                else if (cur_len != entry_len) break;
                if (pos + cur_len > eff_mtu) break;
                hicar_wr_le16(rsp + pos + 0u, table[i].handle);
                hicar_wr_le16(rsp + pos + 2u, table[i].group_end);
                memcpy(rsp + pos + 4u, vbuf, vlen);
                pos += cur_len;
            }
            if (entry_len == 0u) { (void)att_send_error(ctx, conn_handle, op, start_h, ATT_ERR_ATTR_NOT_FOUND); return; }
            rsp[0] = HICAR_ATT_OP_READ_BY_GRP_RSP;
            rsp[1] = (uint8_t)entry_len;
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, pos);
            return;
        }

        case HICAR_ATT_OP_READ_REQ:
        case HICAR_ATT_OP_READ_BLOB_REQ: {
            bool is_blob = (op == HICAR_ATT_OP_READ_BLOB_REQ);
            if ((is_blob && len < 5u) || (!is_blob && len < 3u)) {
                (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return;
            }
            uint16_t hdl = hicar_rd_le16(pdu + 1u);
            uint16_t off = is_blob ? hicar_rd_le16(pdu + 3u) : 0u;
            const att_attr_meta_t *found = NULL;
            for (size_t i = 0; i < table_len; i++) {
                if (table[i].handle == hdl) { found = &table[i]; break; }
            }
            if (!found) { (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_INVALID_HANDLE); return; }
            if (!found->readable) { (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_READ_NOT_PERM); return; }
            uint8_t vbuf[BT_BLE_MAX_JSON_LEN];
            size_t vlen = att_read_value(ctx, hdl, vbuf, sizeof(vbuf));
            if (off > vlen) { (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_INVALID_OFFSET); return; }
            size_t chunk = HICAR_MIN(vlen - off, (size_t)(eff_mtu - 1u));
            uint8_t rsp[BT_ATT_MAX_MTU];
            rsp[0] = is_blob ? HICAR_ATT_OP_READ_BLOB_RSP : HICAR_ATT_OP_READ_RSP;
            if (chunk > 0u) memcpy(rsp + 1u, vbuf + off, chunk);
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, 1u + chunk);
            return;
        }

        case HICAR_ATT_OP_WRITE_REQ:
        case HICAR_ATT_OP_WRITE_CMD: {
            bool is_req = (op == HICAR_ATT_OP_WRITE_REQ);
            if (len < 3u) {
                if (is_req) (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU);
                return;
            }
            uint16_t hdl = hicar_rd_le16(pdu + 1u);
            const uint8_t *val = pdu + 3u;
            size_t vlen = len - 3u;

            if (hdl == HICAR_GATT_HDL_GATT_SC_CCCD ||
                hdl == HICAR_GATT_HDL_FE35_2A01_CCCD ||
                hdl == HICAR_GATT_HDL_FE35_2A03_CCCD ||
                hdl == HICAR_GATT_HDL_UNION_TX_CCCD) {
                if (vlen != 2u) {
                    if (is_req) (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_INVALID_ATTR_LEN);
                    return;
                }
                uint16_t cv = hicar_rd_le16(val);
                bt_mutex_lock(&ctx->state_lock);
                if (hdl == HICAR_GATT_HDL_GATT_SC_CCCD)      ctx->gatt_sc_cccd   = cv;
                else if (hdl == HICAR_GATT_HDL_FE35_2A01_CCCD) ctx->fe35_2a01_cccd = cv;
                else if (hdl == HICAR_GATT_HDL_FE35_2A03_CCCD) ctx->fe35_2a03_cccd = cv;
                else                                           ctx->union_cccd     = cv;
                bt_mutex_unlock(&ctx->state_lock);
                if (is_req) {
                    uint8_t wrsp = HICAR_ATT_OP_WRITE_RSP;
                    (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, &wrsp, 1u);
                }
                return;
            }

            if (hdl == HICAR_GATT_HDL_FE35_2A00_VAL || hdl == HICAR_GATT_HDL_FE35_2A02_VAL) {
                bool lchg = false;
                uint32_t lms = 0u;
                bt_mutex_lock(&ctx->state_lock);
                bt_lock_adv_slot_locked(ctx, HICAR_ADV_SLOT_HICAR, 0u, &lchg, &lms);
                bt_mutex_unlock(&ctx->state_lock);
                if (lchg) {
                    HICAR_LOGI(TAG, "HiCar GATT activity detected -> locking BLE adv to HICAR(0xFDEE) for %ums",
                               (unsigned)lms);
                }
                if (is_req) {
                    uint8_t wrsp = HICAR_ATT_OP_WRITE_RSP;
                    (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, &wrsp, 1u);
                }
                return;
            }

            if (hdl == HICAR_GATT_HDL_UNION_RX_VAL) {
                bool lchg = false;
                uint32_t lms = 0u;
                bt_mutex_lock(&ctx->state_lock);
                bt_lock_adv_slot_locked(ctx, HICAR_ADV_SLOT_ICCOA, 0u, &lchg, &lms);
                bt_mutex_unlock(&ctx->state_lock);
                if (lchg) {
                    HICAR_LOGI(TAG, "ICCOA UnionShare GATT write detected -> locking BLE adv to ICCOA(0xFCFB) for %ums",
                               (unsigned)lms);
                }
                HICAR_LOGI(TAG, "ATT ...9101 Write RX: hdl=0x%04x op=0x%02x len=%zu",
                           (unsigned)conn_handle, (unsigned)op, vlen);
                if (is_req) {
                    uint8_t wrsp = HICAR_ATT_OP_WRITE_RSP;
                    int wrsp_rc = bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, &wrsp, 1u);
                    if (wrsp_rc != HICAR_OK) {
                        HICAR_LOGW(TAG, "ATT_WRITE_RSP on ...9101 failed (att_op=0x%02x rc=%d/%s) -> aborting ...9102 Notify",
                                   (unsigned)op, wrsp_rc, hicar_err_str(wrsp_rc));
                        return;
                    }
                }
                ble_process_union_client_write(ctx, conn_handle, op, val, vlen);
                return;
            }

            if (is_req) {
                bool exists = false;
                for (size_t i = 0; i < table_len; i++) {
                    if (table[i].handle == hdl) { exists = true; break; }
                }
                (void)att_send_error(ctx, conn_handle, op, hdl,
                                     exists ? ATT_ERR_WRITE_NOT_PERM : ATT_ERR_INVALID_HANDLE);
            }
            return;
        }

        case HICAR_ATT_OP_PREP_WRITE_REQ: {
            if (len < 5u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint16_t hdl = hicar_rd_le16(pdu + 1u);
            uint16_t off = hicar_rd_le16(pdu + 3u);
            const uint8_t *val = pdu + 5u;
            size_t vlen = len - 5u;
            if (hdl != HICAR_GATT_HDL_UNION_RX_VAL) {
                (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_WRITE_NOT_PERM); return;
            }
            if ((size_t)off + vlen > sizeof(ctx->prep_buf)) {
                (void)att_send_error(ctx, conn_handle, op, hdl, ATT_ERR_INVALID_OFFSET); return;
            }
            if (!ctx->prep_active || ctx->prep_handle != hdl) {
                ctx->prep_active = true;
                ctx->prep_handle = hdl;
                ctx->prep_len    = 0u;
            }
            if (vlen > 0u) memcpy(ctx->prep_buf + off, val, vlen);
            if ((uint16_t)(off + vlen) > ctx->prep_len) ctx->prep_len = (uint16_t)(off + vlen);
            uint8_t rsp[BT_ATT_MAX_MTU];
            size_t rlen = HICAR_MIN(len, (size_t)eff_mtu);
            rsp[0] = HICAR_ATT_OP_PREP_WRITE_RSP;
            memcpy(rsp + 1u, pdu + 1u, rlen - 1u);
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, rsp, rlen);
            return;
        }

        case HICAR_ATT_OP_EXEC_WRITE_REQ: {
            if (len < 2u) { (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_INVALID_PDU); return; }
            uint8_t flags = pdu[1];
            bool is_union_exec = (flags == 0x01u && ctx->prep_active &&
                                  ctx->prep_handle == HICAR_GATT_HDL_UNION_RX_VAL);
            uint8_t copy[BT_BLE_MAX_JSON_LEN];
            size_t clen = 0u;
            if (is_union_exec) {
                clen = ctx->prep_len;
                if (clen > 0u) memcpy(copy, ctx->prep_buf, clen);
                HICAR_LOGI(TAG, "ATT ...9101 ExecWrite RX: hdl=0x%04x op=0x%02x len=%zu",
                           (unsigned)conn_handle, (unsigned)op, clen);
            }
            ctx->prep_active = false;
            ctx->prep_len    = 0u;

            uint8_t rsp = HICAR_ATT_OP_EXEC_WRITE_RSP;
            int ersp_rc = bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_ATT, &rsp, 1u);
            if (ersp_rc != HICAR_OK) {
                HICAR_LOGW(TAG, "ATT_EXEC_WRITE_RSP failed (hdl=0x%04x op=0x%02x rc=%d/%s)%s",
                           (unsigned)conn_handle, (unsigned)op, ersp_rc, hicar_err_str(ersp_rc),
                           is_union_exec ? " -> aborting ...9102 Notify" : "");
                return;
            }
            if (is_union_exec) {
                ble_process_union_client_write(ctx, conn_handle, op, copy, clen);
            }
            return;
        }

        default:
            if ((op & 0x40u) == 0u) {
                (void)att_send_error(ctx, conn_handle, op, 0u, ATT_ERR_REQ_NOT_SUPPORTED);
            }
            return;
    }
}

static void le_handle_l2cap_pdu(hicar_bt_dual_t *ctx, uint16_t conn_handle,
                                uint16_t cid, const uint8_t *pdu, size_t len) {
    if (cid == HICAR_L2CAP_CID_ATT) {
        att_handle_pdu(ctx, conn_handle, pdu, len);
    } else if (cid == HICAR_L2CAP_CID_LE_SIG && len >= 4u) {
        if (pdu[0] != 0x01u) {
            uint8_t rej[6] = { 0x01u, pdu[1], 0x02u, 0x00u, 0x00u, 0x00u };
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_LE_SIG, rej, sizeof(rej));
        }
    } else if (cid == HICAR_L2CAP_CID_SMP && len >= 1u) {
        if (pdu[0] == 0x01u) {
            uint8_t fail[2] = { 0x05u, 0x05u }; /* Pairing Not Supported */
            (void)bt_send_l2cap_pdu(ctx, conn_handle, false, HICAR_L2CAP_CID_SMP, fail, sizeof(fail));
        }
    }
}

/* ============================================================================
 * 12. Dual-Link HCI ACL RX Reassembly (Independent BR/EDR & BLE Buffers)
 * ============================================================================ */

static void bt_reasm_acl_into(uint8_t pb_flag, const uint8_t *payload, uint16_t dlen,
                              uint8_t *rx_buf, size_t rx_cap,
                              uint16_t *rx_cid, uint16_t *rx_exp, uint16_t *rx_got,
                              bool *rx_active, bool *out_ready) {
    *out_ready = false;
    if (pb_flag == 0x02u || pb_flag == 0x00u) {
        if (dlen < 4u) { *rx_active = false; return; }
        uint16_t l2_len = hicar_rd_le16(payload + 0u);
        uint16_t l2_cid = hicar_rd_le16(payload + 2u);
        if (l2_len > rx_cap) {
            HICAR_LOGW(TAG, "Dropping oversized L2CAP SDU (%u B, cid=0x%04x)",
                       (unsigned)l2_len, (unsigned)l2_cid);
            *rx_active = false;
            return;
        }
        size_t body = HICAR_MIN((size_t)(dlen - 4u), (size_t)l2_len);
        if (body > 0u) memcpy(rx_buf, payload + 4u, body);
        *rx_cid    = l2_cid;
        *rx_exp    = l2_len;
        *rx_got    = (uint16_t)body;
        *rx_active = true;
    } else if (pb_flag == 0x01u) {
        if (!*rx_active) return;
        size_t remain = (size_t)(*rx_exp - *rx_got);
        size_t take   = HICAR_MIN((size_t)dlen, remain);
        if (take > 0u) {
            memcpy(rx_buf + *rx_got, payload, take);
            *rx_got = (uint16_t)(*rx_got + take);
        }
    } else {
        return;
    }

    if (*rx_active && *rx_got >= *rx_exp) {
        *rx_active = false;
        *rx_got    = 0u;
        *out_ready = true;
    }
}

static void bt_handle_acl_packet(hicar_bt_dual_t *ctx, const uint8_t *acl, size_t len) {
    if (len < 4u) return;
    uint16_t hflags  = hicar_rd_le16(acl + 0u);
    uint16_t handle  = (uint16_t)(hflags & 0x0FFFu);
    uint8_t  pb_flag = (uint8_t)((hflags >> 12) & 0x03u);
    uint16_t dlen    = hicar_rd_le16(acl + 2u);
    if ((size_t)dlen + 4u > len) return;
    const uint8_t *payload = acl + 4u;

    bool is_le = false, is_br = false;
    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.acl_pkts_rx++;
    if (ctx->le_connected && ctx->le_conn_handle == handle) is_le = true;
    else if (ctx->br_connected && ctx->br_conn_handle == handle) is_br = true;
    bt_mutex_unlock(&ctx->state_lock);

    if (is_le) {
        bool ready = false;
        bt_reasm_acl_into(pb_flag, payload, dlen,
                          ctx->le_l2_rx_buf, sizeof(ctx->le_l2_rx_buf),
                          &ctx->le_l2_rx_cid, &ctx->le_l2_rx_expected,
                          &ctx->le_l2_rx_got, &ctx->le_l2_rx_active, &ready);
        if (ready) {
            le_handle_l2cap_pdu(ctx, handle, ctx->le_l2_rx_cid,
                                ctx->le_l2_rx_buf, ctx->le_l2_rx_expected);
        }
    } else if (is_br) {
        bool ready = false;
        bt_reasm_acl_into(pb_flag, payload, dlen,
                          ctx->br_l2_rx_buf, sizeof(ctx->br_l2_rx_buf),
                          &ctx->br_l2_rx_cid, &ctx->br_l2_rx_expected,
                          &ctx->br_l2_rx_got, &ctx->br_l2_rx_active, &ready);
        if (ready) {
            br_handle_l2cap_pdu(ctx, ctx->br_l2_rx_cid,
                                ctx->br_l2_rx_buf, ctx->br_l2_rx_expected);
        }
    }
}

/* ============================================================================
 * 13. Asynchronous HCI Event Dispatch (BR/EDR SSP Just-Works + BLE Events)
 * ============================================================================ */

static void br_reset_stack_state(hicar_bt_dual_t *ctx, bool notify_disconnect, uint8_t reason) {
    hicar_rfcomm_channel_t open_chs[BT_RFCOMM_MAX_DLCS];
    size_t n_open = 0u;

    bt_mutex_lock(&ctx->state_lock);
    for (size_t i = 0; i < BT_RFCOMM_MAX_DLCS; i++) {
        if (ctx->rf_dlcs[i].in_use && ctx->rf_dlcs[i].notified_open) {
            open_chs[n_open++] = ctx->rf_dlcs[i].ch_type;
        }
    }
    memset(ctx->rf_dlcs, 0, sizeof(ctx->rf_dlcs));
    memset(ctx->l2_chs, 0, sizeof(ctx->l2_chs));
    ctx->rf_mux_up        = false;
    ctx->rf_mux_initiator = false;
    ctx->rf_mux_wait_ua   = false;
    ctx->rf_l2_cid        = 0u;
    ctx->sdp_cli_l2_cid   = 0u;
    ctx->sdp_cli_len      = 0u;
    ctx->br_l2_rx_active  = false;
    ctx->br_l2_rx_got     = 0u;
    ctx->stats.rfcomm_fe35_open = false;
    ctx->stats.rfcomm_fe36_open = false;
    hicar_bt_dual_callbacks_t cbs = ctx->cbs;
    bt_mutex_unlock(&ctx->state_lock);

    if (notify_disconnect && cbs.on_rfcomm_disconnected) {
        for (size_t i = 0; i < n_open; i++) {
            cbs.on_rfcomm_disconnected(cbs.user, open_chs[i], reason);
        }
    }
}

static void bt_handle_hci_event(hicar_bt_dual_t *ctx, const uint8_t *evt, size_t len) {
    if (len < 2u) return;
    uint8_t code = evt[0];
    uint8_t st = 0u;

    switch (code) {
        case HICAR_HCI_EVT_CONN_REQUEST: {
            if (len < 12u) return;
            const uint8_t *bd = evt + 2u;
            uint8_t link_type = evt[11];
            uint8_t msb[6];
            mac_lsb_to_msb(bd, msb);
            char mac_s[18];
            hicar_bt_format_mac_msb(msb, mac_s);

            if (link_type == 0x01u) { /* ACL */
                bool lchg = false;
                uint32_t lms = 0u;
                bt_mutex_lock(&ctx->state_lock);
                bt_lock_adv_slot_locked(ctx, HICAR_ADV_SLOT_HICAR, 0u, &lchg, &lms);
                bt_mutex_unlock(&ctx->state_lock);
                if (lchg) {
                    HICAR_LOGI(TAG, "Huawei BR/EDR phone detected (%s) -> locking BLE adv to HICAR(0xFDEE) for %ums",
                               mac_s, (unsigned)lms);
                }
                uint8_t p[7];
                memcpy(p, bd, 6u);
                p[6] = 0x01u; /* Role = 0x01 (remain peripheral/slave) */
                HICAR_LOGI(TAG, "BR/EDR Connection Request from %s -> Accept(role=0x01)", mac_s);
                (void)hci_cmd_sync(ctx, HICAR_HCI_OP_ACCEPT_CONN_REQ, p, 7u, NULL, NULL, &st);
            } else {
                uint8_t p[7];
                memcpy(p, bd, 6u);
                p[6] = 0x0Du; /* Limited Resources (reject SCO/eSCO) */
                (void)hci_cmd_sync(ctx, HICAR_HCI_OP_REJECT_CONN_REQ, p, 7u, NULL, NULL, &st);
            }
            return;
        }

        case HICAR_HCI_EVT_CONN_COMPLETE: {
            if (len < 13u) return;
            uint8_t  status = evt[2];
            uint16_t handle = (uint16_t)(hicar_rd_le16(evt + 3u) & 0x0FFFu);
            const uint8_t *bd = evt + 5u;
            uint8_t  link_type = evt[11];
            if (link_type != 0x01u) return;

            uint8_t msb[6];
            mac_lsb_to_msb(bd, msb);
            char mac_s[18];
            hicar_bt_format_mac_msb(msb, mac_s);

            if (status != 0x00u) {
                HICAR_LOGW(TAG, "BR/EDR Connection Complete failed for %s: status=0x%02x",
                           mac_s, (unsigned)status);
                bool was_dial = false;
                hicar_rfcomm_channel_t fc = ctx->dial_target_ch;
                if (ctx->dial_stage == DIAL_WAIT_ACL) {
                    was_dial = true;
                    ctx->dial_stage = DIAL_IDLE;
                }
                /* v2.0.8: Self-heal RTL8761B listening state after failed page/connect (e.g. 0x04
                 * Page Timeout): explicitly re-arm Write_Scan_Enable and reprogram BLE ADV so
                 * the dongle NEVER goes deaf to incoming phone connections! */
                bt_mutex_lock(&ctx->state_lock);
                uint8_t scan_en = ctx->cfg.scan_enable;
                bool inited_now = ctx->stats.initialized && !ctx->shutting_down;
                if (inited_now) {
                    ctx->stats.br_fail_recoveries++;
                }
                if (was_dial && ctx->adv_lock_slot == HICAR_ADV_SLOT_HICAR) {
                    /* Dialed phone not reachable (e.g. 0x04 Page Timeout): clear lock so ICCOA rotates freely */
                    bt_lock_adv_slot_locked(ctx, HICAR_ADV_SLOT_NONE, 0u, NULL, NULL);
                }
                bt_mutex_unlock(&ctx->state_lock);
                if (inited_now) {
                    if (scan_en != 0u) {
                        uint8_t rst = 0u;
                        (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_SCAN_ENABLE,
                                           &scan_en, 1u, NULL, NULL, &rst);
                    }
                    (void)bt_adv_sync_state(ctx, true, false);
                    HICAR_LOGI(TAG, "Recovered BR/EDR scan=0x%02x & BLE adv after failed connect (status=0x%02x)",
                               (unsigned)scan_en, (unsigned)status);
                }
                if (was_dial && ctx->cbs.on_dial_failed) {
                    ctx->cbs.on_dial_failed(ctx->cbs.user, fc, HICAR_ERR_IO);
                }
                return;
            }

            br_reset_stack_state(ctx, false, 0u);
            bt_mutex_lock(&ctx->state_lock);
            ctx->br_connected   = true;
            ctx->br_conn_handle = handle;
            memcpy(ctx->br_peer_addr_lsb, bd, 6u);
            memcpy(ctx->br_peer_mac_msb, msb, 6u);
            ctx->stats.br_connected   = true;
            ctx->stats.br_conn_handle = handle;
            memcpy(ctx->stats.br_peer_mac_msb, msb, 6u);
            bt_lock_adv_slot_locked(ctx, HICAR_ADV_SLOT_HICAR, 0u, NULL, NULL);
            hicar_bt_dual_callbacks_t cbs = ctx->cbs;
            bt_mutex_unlock(&ctx->state_lock);

            HICAR_LOGI(TAG, "BR/EDR ACL connected: handle=0x%04x peer=%s", (unsigned)handle, mac_s);
            if (cbs.on_br_connected) {
                cbs.on_br_connected(cbs.user, handle, msb);
            }

            /* Advance active reverse-dial: ACL ready -> SDP Client query for 0xFE35 */
            if (ctx->dial_stage == DIAL_WAIT_ACL) {
                ctx->dial_stage                    = DIAL_SDP_QUERY;
                ctx->sdp_cli_target_uuid16         = (ctx->dial_target_ch == HICAR_RFCOMM_FE36)
                                                     ? HICAR_BT_UUID16_HICAR_AUTH
                                                     : HICAR_BT_UUID16_HICAR_NEARBY;
                ctx->sdp_cli_tried_uuid16_fallback = false;
                ctx->sdp_cli_len                   = 0u;
                l2cap_initiate_conn(ctx, HICAR_L2CAP_PSM_SDP, L2_ROLE_SDP_CLI);
            }
            return;
        }

        case HICAR_HCI_EVT_LINK_KEY_REQ: {
            if (len < 8u) return;
            /* Pairing-free SSP Just-Works: ALWAYS reply negative so no stale link key is assumed */
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_LINK_KEY_NEG_REPLY, evt + 2u, 6u, NULL, NULL, &st);
            return;
        }

        case HICAR_HCI_EVT_PIN_CODE_REQ: {
            if (len < 8u) return;
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_PIN_CODE_NEG_REPLY, evt + 2u, 6u, NULL, NULL, &st);
            return;
        }

        case HICAR_HCI_EVT_IO_CAP_REQ: {
            if (len < 8u) return;
            uint8_t p[9];
            memcpy(p, evt + 2u, 6u);
            p[6] = 0x03u; /* NoInputNoOutput */
            p[7] = 0x00u; /* OOB Data Not Present */
            p[8] = 0x00u; /* AuthReq = No Bonding, MITM Not Required */
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_IO_CAP_REQ_REPLY, p, 9u, NULL, NULL, &st);
            return;
        }

        case HICAR_HCI_EVT_USER_CFM_REQ: {
            if (len < 8u) return;
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_USER_CFM_REQ_REPLY, evt + 2u, 6u, NULL, NULL, &st);
            return;
        }

        case HICAR_HCI_EVT_SSP_COMPLETE:
            if (len >= 9u) {
                HICAR_LOGI(TAG, "SSP Simple Pairing Complete: status=0x%02x", (unsigned)evt[2]);
            }
            return;

        case HICAR_HCI_EVT_LE_META: {
            if (len < 3u) return;
            uint8_t sub = evt[2];
            if ((sub == HICAR_HCI_LE_SUBEVT_CONN_COMP || sub == HICAR_HCI_LE_SUBEVT_ENH_CONN_COMP) &&
                len >= 14u) {
                uint8_t  status = evt[3];
                uint16_t handle = (uint16_t)(hicar_rd_le16(evt + 4u) & 0x0FFFu);
                uint8_t  ptype  = evt[7];
                uint8_t  paddr[6];
                memcpy(paddr, evt + 8u, 6u);
                if (status != 0x00u) return;

                bt_mutex_lock(&ctx->state_lock);
                ctx->le_connected          = true;
                ctx->le_conn_handle        = handle;
                ctx->le_acl_inflight       = 0u;
                memcpy(ctx->le_peer_addr_lsb, paddr, 6u);
                ctx->att_mtu               = BT_ATT_DEFAULT_MTU;
                ctx->gatt_sc_cccd          = 0u;
                ctx->fe35_2a01_cccd        = 0u;
                ctx->fe35_2a03_cccd        = 0u;
                ctx->union_cccd            = 0u;
                ctx->union_pin_verified    = false;
                ctx->union_ntf_pending_ack = false;
                ctx->union_ntf_frags       = 0u;
                ctx->le_l2_rx_active       = false;
                ctx->le_l2_rx_got          = 0u;
                ctx->prep_active           = false;
                ctx->prep_len              = 0u;
                ctx->stats.ble_connected   = true;
                ctx->stats.ble_conn_handle = handle;
                ctx->stats.ble_att_mtu     = BT_ATT_DEFAULT_MTU;
                ctx->stats.le_acl_inflight = 0u;
                ctx->stats.union_ntf_pending_ack = false;
                ctx->stats.adv_enabled     = false; /* Controller stops ADV on LE connection */
                hicar_ble_adv_slot_t lock_target = ctx->active_adv_slot;
                bool lchg = false;
                uint32_t lms = 0u;
                if (lock_target == HICAR_ADV_SLOT_HICAR || lock_target == HICAR_ADV_SLOT_ICCOA) {
                    bt_lock_adv_slot_locked(ctx, lock_target, 0u, &lchg, &lms);
                }
                hicar_bt_dual_callbacks_t cbs = ctx->cbs;
                bt_mutex_unlock(&ctx->state_lock);

                HICAR_LOGI(TAG, "BLE peer connected: handle=0x%04x addr=%02X:%02X:%02X:%02X:%02X:%02X (lock=%s)",
                           (unsigned)handle, paddr[5], paddr[4], paddr[3], paddr[2], paddr[1], paddr[0],
                           adv_slot_name(lock_target));
                if (lchg) {
                    HICAR_LOGI(TAG, "Phone BLE connect detected -> locking BLE adv to %s for %ums",
                               adv_slot_name(lock_target), (unsigned)lms);
                }
                if (cbs.on_ble_connected) {
                    cbs.on_ble_connected(cbs.user, handle, ptype, paddr);
                }
            } else if (sub == HICAR_HCI_LE_SUBEVT_DATA_LEN_CHG) {
                /* BT Core Spec Vol 4 Part E 7.7.65.7: plen >= 11 (2B HCI hdr + 11B params = 13B) */
                if (evt[1] >= 11u && len >= 13u) {
                    uint16_t handle   = (uint16_t)(hicar_rd_le16(evt + 3u) & 0x0FFFu);
                    uint16_t tx_oct   = hicar_rd_le16(evt + 5u);
                    uint16_t tx_time  = hicar_rd_le16(evt + 7u);
                    uint16_t rx_oct   = hicar_rd_le16(evt + 9u);
                    uint16_t rx_time  = hicar_rd_le16(evt + 11u);
                    bt_mutex_lock(&ctx->state_lock);
                    ctx->stats.ble_dle_evts_rx++;
                    bt_mutex_unlock(&ctx->state_lock);
                    HICAR_LOGI(TAG, "BLE DLE changed: handle=0x%04x tx=%uB/%uus rx=%uB/%uus",
                               (unsigned)handle, (unsigned)tx_oct, (unsigned)tx_time,
                               (unsigned)rx_oct, (unsigned)rx_time);
                } else {
                    HICAR_LOGW(TAG, "Malformed LE_Data_Length_Change(0x07): len=%zu plen=%u",
                               len, (unsigned)evt[1]);
                }
            } else if (sub == HICAR_HCI_LE_SUBEVT_CONN_UPDATE) {
                /* BT Core Spec Vol 4 Part E 7.7.65.3: plen >= 10 (2B HCI hdr + 10B params = 12B) */
                if (evt[1] >= 10u && len >= 12u) {
                    uint8_t  status   = evt[3];
                    uint16_t handle   = (uint16_t)(hicar_rd_le16(evt + 4u) & 0x0FFFu);
                    uint16_t interval = hicar_rd_le16(evt + 6u);
                    uint16_t latency  = hicar_rd_le16(evt + 8u);
                    uint16_t timeout  = hicar_rd_le16(evt + 10u);
                    bt_mutex_lock(&ctx->state_lock);
                    ctx->stats.ble_conn_update_evts_rx++;
                    bt_mutex_unlock(&ctx->state_lock);
                    HICAR_LOGI(TAG, "BLE conn update: status=0x%02x handle=0x%04x interval=%u latency=%u timeout=%u",
                               (unsigned)status, (unsigned)handle, (unsigned)interval,
                               (unsigned)latency, (unsigned)timeout);
                } else {
                    HICAR_LOGW(TAG, "Malformed LE_Connection_Update_Complete(0x03): len=%zu plen=%u",
                               len, (unsigned)evt[1]);
                }
            }
            return;
        }

        case HICAR_HCI_EVT_DISCONN_COMPLETE: {
            if (len < 6u) return;
            uint8_t  status = evt[2];
            uint16_t handle = (uint16_t)(hicar_rd_le16(evt + 3u) & 0x0FFFu);
            uint8_t  reason = evt[5];
            if (status != 0x00u) return;

            bool was_le = false, was_br = false;
            bt_mutex_lock(&ctx->state_lock);
            if (ctx->le_connected && ctx->le_conn_handle == handle) {
                was_le = true;
                ctx->le_connected          = false;
                ctx->le_conn_handle        = 0xFFFFu;
                ctx->le_acl_inflight       = 0u;
                ctx->att_mtu               = BT_ATT_DEFAULT_MTU;
                ctx->union_pin_verified    = false;
                ctx->union_ntf_pending_ack = false;
                ctx->union_ntf_frags       = 0u;
                ctx->le_l2_rx_active       = false;
                ctx->le_l2_rx_got          = 0u;
                ctx->prep_active           = false;
                ctx->prep_len              = 0u;
                ctx->stats.ble_connected   = false;
                ctx->stats.ble_conn_handle = 0xFFFFu;
                ctx->stats.ble_att_mtu     = BT_ATT_DEFAULT_MTU;
                ctx->stats.le_acl_inflight = 0u;
                ctx->stats.union_ntf_pending_ack = false;
            } else if (ctx->br_connected && ctx->br_conn_handle == handle) {
                was_br = true;
                ctx->br_connected         = false;
                ctx->br_conn_handle       = 0xFFFFu;
                ctx->stats.br_connected   = false;
                ctx->stats.br_conn_handle = 0xFFFFu;
            }
            hicar_bt_dual_callbacks_t cbs = ctx->cbs;
            bt_mutex_unlock(&ctx->state_lock);

            if (was_br) {
                bool dial_was_active = (ctx->dial_stage != DIAL_IDLE);
                hicar_rfcomm_channel_t fc = ctx->dial_target_ch;
                ctx->dial_stage = DIAL_IDLE;
                br_reset_stack_state(ctx, true, reason);
                HICAR_LOGI(TAG, "BR/EDR ACL disconnected: handle=0x%04x reason=0x%02x",
                           (unsigned)handle, (unsigned)reason);
                if (dial_was_active && cbs.on_dial_failed) {
                    cbs.on_dial_failed(cbs.user, fc, HICAR_ERR_IO);
                }
                if (cbs.on_br_disconnected) {
                    cbs.on_br_disconnected(cbs.user, handle, reason);
                }
            } else if (was_le) {
                HICAR_LOGI(TAG, "BLE peer disconnected: handle=0x%04x reason=0x%02x",
                           (unsigned)handle, (unsigned)reason);
                if (cbs.on_ble_disconnected) {
                    cbs.on_ble_disconnected(cbs.user, handle, reason);
                }
                (void)bt_adv_sync_state(ctx, false, false);
            }
            return;
        }

        case HICAR_HCI_EVT_NUM_COMP_PKTS:
            bt_process_num_comp_pkts(ctx, evt, len);
            return;

        case HICAR_HCI_EVT_DATA_BUF_OVERFLOW:
            bt_process_data_buf_overflow(ctx, evt, len);
            return;

        case HICAR_HCI_EVT_HARDWARE_ERROR:
            if (len >= 3u) {
                HICAR_LOGE(TAG, "HCI Hardware Error event: code=0x%02x", (unsigned)evt[2]);
            }
            return;

        default:
            return;
    }
}

/* ============================================================================
 * 14. Dual-Protocol BLE Advertising Rotation & Local UDP :50441 ICCOA Hub Proxy
 * ============================================================================ */

static const char *adv_slot_name(hicar_ble_adv_slot_t slot) {
    if (slot == HICAR_ADV_SLOT_HICAR) return "HICAR(0xFDEE)";
    if (slot == HICAR_ADV_SLOT_ICCOA) return "ICCOA(0xFCFB)";
    return "NONE";
}

static void bt_lock_adv_slot_locked(hicar_bt_dual_t *ctx,
                                    hicar_ble_adv_slot_t slot,
                                    uint32_t duration_ms,
                                    bool *out_changed,
                                    uint32_t *out_eff_ms) {
    if (out_changed) *out_changed = false;
    if (out_eff_ms)  *out_eff_ms  = 0u;
    if (!ctx) return;

    if (slot == HICAR_ADV_SLOT_NONE) {
        if (ctx->adv_lock_slot != HICAR_ADV_SLOT_NONE) {
            ctx->adv_lock_slot       = HICAR_ADV_SLOT_NONE;
            ctx->adv_lock_until_ms   = 0u;
            ctx->stats.adv_lock_slot = HICAR_ADV_SLOT_NONE;
            if (out_changed) *out_changed = true;
        }
        return;
    }

    uint32_t dur = duration_ms;
    if (dur == 0u) {
        dur = ctx->cfg.adv_lock_ms ? ctx->cfg.adv_lock_ms : HICAR_BT_ADV_LOCK_DEFAULT_MS;
    }
    uint64_t now = hicar_monotonic_ms();
    bool changed = (ctx->adv_lock_slot != slot);
    ctx->adv_lock_slot       = slot;
    ctx->adv_lock_until_ms   = now + (uint64_t)dur;
    ctx->stats.adv_lock_slot = slot;
    if (changed) {
        ctx->stats.adv_lock_events++;
    }
    if (out_changed) *out_changed = changed;
    if (out_eff_ms)  *out_eff_ms  = dur;
}

static int bt_hci_set_adv_enable_hw(hicar_bt_dual_t *ctx, bool enable) {
    uint8_t p = enable ? 0x01u : 0x00u;
    uint8_t st = 0u;
    int rc = hci_cmd_sync(ctx, HICAR_HCI_OP_LE_SET_ADV_ENABLE, &p, 1u, NULL, NULL, &st);
    if (!enable && rc == HICAR_ERR_PROTO && st == 0x0Cu) {
        rc = HICAR_OK; /* Already disabled */
    }
    if (rc == HICAR_OK) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.adv_enabled = enable;
        bt_mutex_unlock(&ctx->state_lock);
    }
    return rc;
}

static int bt_hci_program_adv_slot(hicar_bt_dual_t *ctx, hicar_ble_adv_slot_t slot) {
    hicar_bt_dual_config_t cfg_snap;
    hicar_iccoa_proxy_creds_t iccoa_snap;
    uint8_t bd_msb[6];
    uint8_t hicar_seq, iccoa_ser;
    int8_t tx_pwr;

    bt_mutex_lock(&ctx->state_lock);
    cfg_snap   = ctx->cfg;
    iccoa_snap = ctx->iccoa_creds;
    mac_lsb_to_msb(ctx->stats.bd_addr_lsb, bd_msb);
    hicar_seq  = ctx->hicar_adv_seq;
    iccoa_ser  = ctx->iccoa_adv_serial;
    tx_pwr     = ctx->stats.adv_tx_power_dbm;
    bt_mutex_unlock(&ctx->state_lock);

    /* 1. LE_Set_Advertising_Parameters (0x2006):
     *    ADV_IND (0x00), own_addr_type = 0x00 (BLE_ADDR_TYPE_PUBLIC - CRITICAL for HiCar!) */
    uint8_t adv_params[15];
    memset(adv_params, 0, sizeof(adv_params));
    hicar_wr_le16(adv_params + 0u, cfg_snap.adv_interval_min ? cfg_snap.adv_interval_min : 0x0050u);
    hicar_wr_le16(adv_params + 2u, cfg_snap.adv_interval_max ? cfg_snap.adv_interval_max : 0x0060u);
    adv_params[4]  = 0x00u; /* ADV_IND */
    adv_params[5]  = 0x00u; /* Own_Address_Type = PUBLIC (0x00) */
    adv_params[6]  = 0x00u;
    adv_params[13] = 0x07u; /* Channels 37/38/39 */
    adv_params[14] = 0x00u;

    uint8_t st = 0u;
    int rc = hci_cmd_sync(ctx, HICAR_HCI_OP_LE_SET_ADV_PARAMS, adv_params, 15u, NULL, NULL, &st);
    if (rc != HICAR_OK) {
        HICAR_LOGE(TAG, "LE_Set_Adv_Params failed: rc=%d st=0x%02x", rc, (unsigned)st);
        return rc;
    }

    uint8_t adv_cmd[32], sr_cmd[32];
    memset(adv_cmd, 0, sizeof(adv_cmd));
    memset(sr_cmd, 0, sizeof(sr_cmd));
    uint8_t adv_len = 0u, sr_len = 0u;

    if (slot == HICAR_ADV_SLOT_HICAR) {
        rc = hicar_bt_build_hicar_adv_data(cfg_snap.model_id, cfg_snap.sub_model_id,
                                           hicar_seq, adv_cmd + 1u, &adv_len);
        if (rc != HICAR_OK) return rc;
        rc = hicar_bt_build_hicar_scan_rsp_data(cfg_snap.local_name, tx_pwr,
                                                sr_cmd + 1u, &sr_len);
        if (rc != HICAR_OK) return rc;
    } else {
        const uint8_t *car_id = iccoa_snap.has_car_id ? iccoa_snap.car_id : bd_msb;
        rc = hicar_bt_build_iccoa_adv_data(car_id, iccoa_ser,
                                           (int8_t)HICAR_ICCOA_DEFAULT_RSSI_GATE,
                                           adv_cmd + 1u, &adv_len);
        if (rc != HICAR_OK) return rc;
        const char *cname = (iccoa_snap.car_name[0] != '\0') ? iccoa_snap.car_name : cfg_snap.local_name;
        rc = hicar_bt_build_iccoa_scan_rsp_data(cname, tx_pwr, sr_cmd + 1u, &sr_len);
        if (rc != HICAR_OK) return rc;
    }

    adv_cmd[0] = adv_len;
    rc = hci_cmd_sync(ctx, HICAR_HCI_OP_LE_SET_ADV_DATA, adv_cmd, 32u, NULL, NULL, &st);
    if (rc != HICAR_OK) {
        HICAR_LOGE(TAG, "LE_Set_Adv_Data(slot=%d) failed: rc=%d st=0x%02x", (int)slot, rc, (unsigned)st);
        return rc;
    }

    sr_cmd[0] = sr_len;
    rc = hci_cmd_sync(ctx, HICAR_HCI_OP_LE_SET_SCAN_RSP, sr_cmd, 32u, NULL, NULL, &st);
    if (rc != HICAR_OK) {
        HICAR_LOGE(TAG, "LE_Set_Scan_Rsp(slot=%d) failed: rc=%d st=0x%02x", (int)slot, rc, (unsigned)st);
        return rc;
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->active_adv_slot       = slot;
    ctx->stats.active_adv_slot = slot;
    ctx->stats.hicar_adv_seq   = hicar_seq;
    ctx->stats.iccoa_adv_serial = iccoa_ser;
    ctx->adv_dirty             = false;
    ctx->last_adv_switch_ms    = hicar_monotonic_ms();
    bt_mutex_unlock(&ctx->state_lock);
    return HICAR_OK;
}

static int bt_adv_sync_state(hicar_bt_dual_t *ctx, bool force_reprogram, bool allow_rotate) {
    bt_mutex_lock(&ctx->adv_lock);
    bt_mutex_lock(&ctx->state_lock);
    bool inited = ctx->stats.initialized;
    bool shut   = ctx->shutting_down;
    bool le_con = ctx->le_connected;
    bool br_con = ctx->br_connected;
    bool paging = (ctx->dial_stage != DIAL_IDLE);
    uint64_t now = hicar_monotonic_ms();

    /* Expire stale ICCOA registration if daemon crashed without unregistering */
    uint32_t iccoa_to = ctx->cfg.iccoa_sync_timeout_ms ? ctx->cfg.iccoa_sync_timeout_ms
                                                       : HICAR_BT_ICCOA_TIMEOUT_MS;
    if (ctx->iccoa_registered && (now - ctx->iccoa_last_sync_ms) > (uint64_t)iccoa_to) {
        ctx->iccoa_registered       = false;
        ctx->stats.iccoa_registered = false;
    }

    /* v2.0.8: Expire smart protocol lock window once deadline passes */
    bool lock_expired = false;
    hicar_ble_adv_slot_t prev_lock = ctx->adv_lock_slot;
    if (ctx->adv_lock_slot != HICAR_ADV_SLOT_NONE &&
        !br_con && !le_con && !paging &&
        ctx->adv_lock_until_ms > 0u && now >= ctx->adv_lock_until_ms) {
        ctx->adv_lock_slot       = HICAR_ADV_SLOT_NONE;
        ctx->adv_lock_until_ms   = 0u;
        ctx->stats.adv_lock_slot = HICAR_ADV_SLOT_NONE;
        lock_expired             = true;
    }
    hicar_ble_adv_slot_t lock_slot = ctx->adv_lock_slot;

    bool want_hicar = !ctx->stats.hicar_adv_paused;
    bool want_iccoa = ctx->iccoa_registered && !ctx->iccoa_paused;
    hicar_ble_adv_slot_t cur_slot = ctx->active_adv_slot;
    bool adv_en   = ctx->stats.adv_enabled;
    bool dirty    = ctx->adv_dirty;
    uint32_t rot_ms = ctx->cfg.adv_rotation_ms ? ctx->cfg.adv_rotation_ms
                                               : HICAR_BT_ADV_ROTATION_DEFAULT_MS;
    uint64_t elapsed = now - ctx->last_adv_switch_ms;
    bt_mutex_unlock(&ctx->state_lock);

    if (lock_expired) {
        HICAR_LOGI(TAG, "BLE adv protocol lock (%s) expired -> resuming idle dual-protocol rotation",
                   adv_slot_name(prev_lock));
    }

    if (!inited || shut || le_con) {
        bt_mutex_unlock(&ctx->adv_lock);
        return HICAR_OK;
    }
    /* Never churn BLE adv parameters mid-paging unless explicitly forced */
    if (paging && !force_reprogram && !dirty) {
        bt_mutex_unlock(&ctx->adv_lock);
        return HICAR_OK;
    }

    hicar_ble_adv_slot_t target = HICAR_ADV_SLOT_NONE;
    bool is_rotation = false;
    if (!want_hicar && !want_iccoa) {
        target = HICAR_ADV_SLOT_NONE;
    } else if (want_hicar && !want_iccoa) {
        target = HICAR_ADV_SLOT_HICAR;
    } else if (!want_hicar && want_iccoa) {
        target = HICAR_ADV_SLOT_ICCOA;
    } else {
        /* Both HiCar 0xFDEE and ICCOA 0xFCFB active:
         *  - If a phone was detected (smart lock or active BR/EDR), pin to that slot!
         *  - Otherwise idle equal rotation (default 2.5s / 2.5s @ 50ms interval). */
        if (br_con || lock_slot == HICAR_ADV_SLOT_HICAR) {
            target = HICAR_ADV_SLOT_HICAR;
        } else if (lock_slot == HICAR_ADV_SLOT_ICCOA) {
            target = HICAR_ADV_SLOT_ICCOA;
        } else if (cur_slot == HICAR_ADV_SLOT_NONE) {
            target = HICAR_ADV_SLOT_HICAR;
        } else if (allow_rotate && elapsed >= (uint64_t)rot_ms) {
            target = (cur_slot == HICAR_ADV_SLOT_HICAR) ? HICAR_ADV_SLOT_ICCOA
                                                        : HICAR_ADV_SLOT_HICAR;
            is_rotation = true;
        } else {
            target = cur_slot;
        }
    }

    if (target == HICAR_ADV_SLOT_NONE) {
        int rc = HICAR_OK;
        if (adv_en) rc = bt_hci_set_adv_enable_hw(ctx, false);
        bt_mutex_lock(&ctx->state_lock);
        ctx->active_adv_slot       = HICAR_ADV_SLOT_NONE;
        ctx->stats.active_adv_slot = HICAR_ADV_SLOT_NONE;
        bt_mutex_unlock(&ctx->state_lock);
        bt_mutex_unlock(&ctx->adv_lock);
        return rc;
    }

    bool need_prog = force_reprogram || dirty || (target != cur_slot) || !adv_en;
    int rc = HICAR_OK;
    if (need_prog) {
        if (adv_en) {
            (void)bt_hci_set_adv_enable_hw(ctx, false);
        }
        rc = bt_hci_program_adv_slot(ctx, target);
        if (rc == HICAR_OK) {
            bt_mutex_lock(&ctx->state_lock);
            bool still_ok = (ctx->stats.initialized && !ctx->le_connected && !ctx->shutting_down);
            if (is_rotation) ctx->stats.adv_rotations++;
            bt_mutex_unlock(&ctx->state_lock);
            if (still_ok) {
                rc = bt_hci_set_adv_enable_hw(ctx, true);
            }
        }
    }
    bt_mutex_unlock(&ctx->adv_lock);
    return rc;
}

/* Flat heartbeat file /tmp/touareg_bt_hub.port (QNX /tmp RAMFS safe: no subdir, no rename).
 * Before real BD_ADDR is read (contended takeover phase), omit bt_mac= line so peer never sees 00:00:.. */
static void hub_write_port_file(hicar_bt_dual_t *ctx) {
    char path[256];
    char mac_str[18];
    uint16_t port;
    bool has_mac;

    bt_mutex_lock(&ctx->state_lock);
    if (!ctx->cfg.enable_iccoa_hub || ctx->cfg.hub_port_file[0] == '\0' || ctx->hub_bound_port == 0u) {
        bt_mutex_unlock(&ctx->state_lock);
        return;
    }
    memcpy(path, ctx->cfg.hub_port_file, sizeof(path));
    port    = ctx->hub_bound_port;
    has_mac = ctx->bd_addr_valid;
    if (has_mac) {
        uint8_t bd_msb[6];
        mac_lsb_to_msb(ctx->stats.bd_addr_lsb, bd_msb);
        hicar_bt_format_mac_msb(bd_msb, mac_str);
    } else {
        mac_str[0] = '\0';
    }
    bt_mutex_unlock(&ctx->state_lock);

    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    if (has_mac) {
        fprintf(fp, "port=%u\npid=%lu\nts=%u\nbt_mac=%s\n",
                (unsigned)port, bt_get_pid(), (unsigned)hicar_time_sec(), mac_str);
    } else {
        fprintf(fp, "port=%u\npid=%lu\nts=%u\n",
                (unsigned)port, bt_get_pid(), (unsigned)hicar_time_sec());
    }
    fflush(fp);
    fclose(fp);

    bt_mutex_lock(&ctx->state_lock);
    ctx->hub_file_present = true;
    ctx->last_hub_hb_ms   = hicar_monotonic_ms();
    bt_mutex_unlock(&ctx->state_lock);
}

static void hub_delete_port_file(hicar_bt_dual_t *ctx) {
    char path[256];
    bt_mutex_lock(&ctx->state_lock);
    memcpy(path, ctx->cfg.hub_port_file, sizeof(path));
    bt_mutex_unlock(&ctx->state_lock);
    if (path[0] == '\0') return;
    if (remove(path) == 0 || errno == ENOENT) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->hub_file_present = false;
        bt_mutex_unlock(&ctx->state_lock);
    }
}

static int hub_open_udp_socket(hicar_bt_dual_t *ctx) {
    if (!ctx->cfg.enable_iccoa_hub) return HICAR_OK;
    if (ctx->hub_sock != BT_INVALID_SOCK) return HICAR_OK;

    bt_sock_subsystem_init();
    bt_sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == BT_INVALID_SOCK) return HICAR_ERR_IO;

    int reuse = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
    (void)bt_sock_set_nonblock(s);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = htons(ctx->cfg.hub_udp_port);

    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        HICAR_LOGW(TAG, "Failed to bind ICCOA Hub UDP 127.0.0.1:%u", (unsigned)ctx->cfg.hub_udp_port);
        bt_sock_close(s);
        return HICAR_ERR_IO;
    }

    struct sockaddr_in bound;
    socklen_t blen = (socklen_t)sizeof(bound);
    uint16_t actual_port = ctx->cfg.hub_udp_port;
    if (getsockname(s, (struct sockaddr *)&bound, &blen) == 0) {
        actual_port = ntohs(bound.sin_port);
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->hub_sock                 = s;
    ctx->hub_bound_port           = actual_port;
    ctx->stats.hub_udp_bound_port = actual_port;
    bt_mutex_unlock(&ctx->state_lock);

    HICAR_LOGI(TAG, "Shared ICCOA BT Hub UDP listening on 127.0.0.1:%u (hb=%s)",
               (unsigned)actual_port, ctx->cfg.hub_port_file);
    return HICAR_OK;
}

static void hub_close_udp_socket(hicar_bt_dual_t *ctx) {
    bt_mutex_lock(&ctx->state_lock);
    bt_sock_t s = ctx->hub_sock;
    ctx->hub_sock                 = BT_INVALID_SOCK;
    ctx->hub_bound_port           = 0u;
    ctx->stats.hub_udp_bound_port = 0u;
    bt_mutex_unlock(&ctx->state_lock);
    bt_sock_close(s);
}

static void hub_send_udp_to(hicar_bt_dual_t *ctx, uint16_t dst_port, const char *msg, size_t len) {
    if (dst_port == 0u || !msg || len == 0u) return;
    bt_mutex_lock(&ctx->state_lock);
    bt_sock_t s = ctx->hub_sock;
    bt_mutex_unlock(&ctx->state_lock);
    if (s == BT_INVALID_SOCK) return;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port        = htons(dst_port);
#ifdef _WIN32
    (void)sendto(s, msg, (int)len, 0, (const struct sockaddr *)&dst, (int)sizeof(dst));
#else
    (void)sendto(s, msg, len, 0, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst));
#endif
}

static void hub_send_ack_udp(hicar_bt_dual_t *ctx, uint16_t dst_port) {
    char mac_str[18];
    bool ready;
    bt_mutex_lock(&ctx->state_lock);
    ready = (ctx->stats.initialized && ctx->bd_addr_valid);
    if (ready) {
        uint8_t bd_msb[6];
        mac_lsb_to_msb(ctx->stats.bd_addr_lsb, bd_msb);
        hicar_bt_format_mac_msb(bd_msb, mac_str);
    } else {
        mac_str[0] = '\0';
    }
    bt_mutex_unlock(&ctx->state_lock);

    char buf[128];
    int n = snprintf(buf, sizeof(buf), "{\"evt\":\"ack\",\"ok\":1,\"bt_mac\":\"%s\",\"ready\":%d}",
                     mac_str, ready ? 1 : 0);
    if (n > 0) hub_send_udp_to(ctx, dst_port, buf, (size_t)n);
}

static void hub_send_iccoa_client_info_udp(hicar_bt_dual_t *ctx,
                                           const char *pin,
                                           const char *peer_bt_mac,
                                           const char *client_json,
                                           size_t client_json_len) {
    bt_mutex_lock(&ctx->state_lock);
    uint16_t dst_port = ctx->iccoa_reply_port;
    bt_mutex_unlock(&ctx->state_lock);
    if (dst_port == 0u) return;

    char buf[2400];
    size_t pos = 0u;
    buf[0] = '\0';
    if (json_append_raw(buf, sizeof(buf), &pos, "{\"evt\":\"client_info\",\"pin\":") != HICAR_OK ||
        json_append_escaped_str(buf, sizeof(buf), &pos, pin ? pin : "") != HICAR_OK ||
        json_append_raw(buf, sizeof(buf), &pos, ",\"peer_bt_mac\":") != HICAR_OK ||
        json_append_escaped_str(buf, sizeof(buf), &pos, peer_bt_mac ? peer_bt_mac : "") != HICAR_OK ||
        json_append_raw(buf, sizeof(buf), &pos, ",\"client_json\":") != HICAR_OK ||
        json_append_escaped_str_n(buf, sizeof(buf), &pos,
                                  client_json ? client_json : "", client_json_len) != HICAR_OK ||
        json_append_raw(buf, sizeof(buf), &pos, "}") != HICAR_OK) {
        return;
    }

    hub_send_udp_to(ctx, dst_port, buf, pos);
    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.iccoa_client_forwards_tx++;
    bt_mutex_unlock(&ctx->state_lock);
}

static bool hub_poll_udp_once(hicar_bt_dual_t *ctx) {
    bt_mutex_lock(&ctx->state_lock);
    bt_sock_t s = ctx->hub_sock;
    bt_mutex_unlock(&ctx->state_lock);
    if (s == BT_INVALID_SOCK) return false;

    bool handled_any = false;
    for (int iter = 0; iter < 8; iter++) {
        char buf[3072];
        struct sockaddr_in from;
        socklen_t flen = (socklen_t)sizeof(from);
#ifdef _WIN32
        int n = recvfrom(s, buf, (int)(sizeof(buf) - 1u), 0, (struct sockaddr *)&from, &flen);
#else
        ssize_t n = recvfrom(s, buf, sizeof(buf) - 1u, 0, (struct sockaddr *)&from, &flen);
#endif
        if (n <= 0) break;
        buf[n] = '\0';
        handled_any = true;
        uint16_t src_port = ntohs(from.sin_port);

        /* Parse ICCOA Hub JSON command safely without logging plaintext PSK */
        char cmd[32] = { 0 };
        int32_t reply_port = 0, active = 1, paused = 0, freq = 0, port_val = 0;
        char ssid[64] = { 0 }, psk[64] = { 0 }, bssid[24] = { 0 };
        char ip[32] = { 0 }, car_id_str[32] = { 0 }, car_name[32] = { 0 }, pin_str[32] = { 0 };
        char trusted_ids[HICAR_ICCOA_MAX_TRUSTED_IDS][HICAR_ICCOA_TRUSTED_ID_MAX_LEN];
        size_t trusted_count = 0u;
        bool has_ssid = false, has_psk = false, has_bssid = false;
        bool has_ip = false, has_car_id = false, has_car_name = false, has_pin = false;
        bool has_trusted_ids = false;

        size_t pos = 0u, jlen = (size_t)n;
        json_skip_ws(buf, jlen, &pos);
        if (pos < jlen && buf[pos] == '{') {
            pos++;
            while (pos < jlen) {
                json_skip_ws(buf, jlen, &pos);
                if (pos >= jlen || buf[pos] == '}') break;
                if (buf[pos] == ',') { pos++; continue; }
                char key[64];
                if (json_read_string(buf, jlen, &pos, key, sizeof(key)) != HICAR_OK) break;
                json_skip_ws(buf, jlen, &pos);
                if (pos >= jlen || buf[pos] != ':') break;
                pos++;
                json_skip_ws(buf, jlen, &pos);
                if (pos >= jlen) break;

                if (strcmp(key, "cmd") == 0 && buf[pos] == '"') {
                    (void)json_read_string(buf, jlen, &pos, cmd, sizeof(cmd));
                } else if (strcmp(key, "reply_port") == 0) {
                    (void)json_read_int(buf, jlen, &pos, &reply_port);
                } else if (strcmp(key, "active") == 0) {
                    (void)json_read_bool_or_int(buf, jlen, &pos, &active);
                } else if (strcmp(key, "paused") == 0) {
                    (void)json_read_bool_or_int(buf, jlen, &pos, &paused);
                } else if (strcmp(key, "freq") == 0) {
                    (void)json_read_int(buf, jlen, &pos, &freq);
                } else if (strcmp(key, "port") == 0) {
                    (void)json_read_int(buf, jlen, &pos, &port_val);
                } else if (strcmp(key, "ssid") == 0 && buf[pos] == '"') {
                    has_ssid = (json_read_string(buf, jlen, &pos, ssid, sizeof(ssid)) == HICAR_OK);
                } else if (strcmp(key, "psk") == 0 && buf[pos] == '"') {
                    has_psk = (json_read_string(buf, jlen, &pos, psk, sizeof(psk)) == HICAR_OK);
                } else if (strcmp(key, "bssid") == 0 && buf[pos] == '"') {
                    has_bssid = (json_read_string(buf, jlen, &pos, bssid, sizeof(bssid)) == HICAR_OK);
                } else if (strcmp(key, "ip") == 0 && buf[pos] == '"') {
                    has_ip = (json_read_string(buf, jlen, &pos, ip, sizeof(ip)) == HICAR_OK);
                } else if (strcmp(key, "car_id") == 0 && buf[pos] == '"') {
                    has_car_id = (json_read_string(buf, jlen, &pos, car_id_str, sizeof(car_id_str)) == HICAR_OK);
                } else if (strcmp(key, "car_name") == 0 && buf[pos] == '"') {
                    has_car_name = (json_read_string(buf, jlen, &pos, car_name, sizeof(car_name)) == HICAR_OK);
                } else if (strcmp(key, "pin") == 0) {
                    if (buf[pos] == '"') {
                        has_pin = (json_read_string(buf, jlen, &pos, pin_str, sizeof(pin_str)) == HICAR_OK);
                    } else {
                        if (json_skip_value(buf, jlen, &pos, 0) != HICAR_OK) break;
                    }
                } else if (strcmp(key, "trusted_ids") == 0) {
                    if (buf[pos] == '[') {
                        has_trusted_ids = true;
                        trusted_count = 0u;
                        memset(trusted_ids, 0, sizeof(trusted_ids));
                        pos++;
                        while (pos < jlen) {
                            json_skip_ws(buf, jlen, &pos);
                            if (pos >= jlen) break;
                            if (buf[pos] == ']') {
                                pos++;
                                break;
                            }
                            if (buf[pos] == ',') {
                                pos++;
                                continue;
                            }
                            if (buf[pos] == '"') {
                                char tid[HICAR_ICCOA_TRUSTED_ID_MAX_LEN];
                                if (json_read_string(buf, jlen, &pos, tid, sizeof(tid)) != HICAR_OK) break;
                                if (tid[0] != '\0' && trusted_count < HICAR_ICCOA_MAX_TRUSTED_IDS) {
                                    bool dup = false;
                                    for (size_t di = 0u; di < trusted_count; di++) {
                                        if (strcmp(trusted_ids[di], tid) == 0) {
                                            dup = true;
                                            break;
                                        }
                                    }
                                    if (!dup) {
                                        snprintf(trusted_ids[trusted_count],
                                                 HICAR_ICCOA_TRUSTED_ID_MAX_LEN, "%s", tid);
                                        trusted_count++;
                                    }
                                }
                            } else {
                                if (json_skip_value(buf, jlen, &pos, 0) != HICAR_OK) break;
                            }
                        }
                    } else {
                        if (json_skip_value(buf, jlen, &pos, 0) != HICAR_OK) break;
                    }
                } else {
                    if (json_skip_value(buf, jlen, &pos, 0) != HICAR_OK) break;
                }
            }
        }

        uint16_t ack_port = (reply_port > 0 && reply_port <= 65535) ? (uint16_t)reply_port : src_port;

        if (strcmp(cmd, "iccoa_sync") == 0) {
            bool creds_changed = false;
            bt_mutex_lock(&ctx->state_lock);
            ctx->iccoa_registered       = (active != 0);
            ctx->iccoa_paused           = (paused != 0);
            ctx->iccoa_reply_port       = ack_port;
            ctx->iccoa_last_sync_ms     = hicar_monotonic_ms();
            ctx->stats.iccoa_registered = ctx->iccoa_registered;
            ctx->stats.iccoa_paused     = ctx->iccoa_paused;
            ctx->stats.iccoa_reply_port = ack_port;
            ctx->stats.iccoa_syncs_rx++;

            if (has_ssid && strcmp(ctx->iccoa_creds.ssid, ssid) != 0) {
                snprintf(ctx->iccoa_creds.ssid, sizeof(ctx->iccoa_creds.ssid), "%s", ssid);
                creds_changed = true;
            }
            if (has_psk) {
                snprintf(ctx->iccoa_creds.psk, sizeof(ctx->iccoa_creds.psk), "%s", psk);
            }
            if (has_bssid) {
                if (bssid[0] == '\0' || strcmp(bssid, "00:00:00:00:00:00") == 0) {
                    snprintf(ctx->iccoa_creds.bssid, sizeof(ctx->iccoa_creds.bssid), "02:00:00:00:00:00");
                } else {
                    snprintf(ctx->iccoa_creds.bssid, sizeof(ctx->iccoa_creds.bssid), "%s", bssid);
                }
            } else if (ctx->iccoa_creds.bssid[0] == '\0') {
                snprintf(ctx->iccoa_creds.bssid, sizeof(ctx->iccoa_creds.bssid), "02:00:00:00:00:00");
            }
            if (has_ip) {
                snprintf(ctx->iccoa_creds.ip, sizeof(ctx->iccoa_creds.ip), "%s", ip);
            }
            if (port_val > 0 && port_val <= 65535) {
                ctx->iccoa_creds.port = (uint16_t)port_val;
            } else if (ctx->iccoa_creds.port == 0u) {
                ctx->iccoa_creds.port = HICAR_ICCOA_DEFAULT_PORT;
            }
            if (freq > 0 && freq <= 65535) {
                ctx->iccoa_creds.freq_mhz = (uint16_t)freq;
            } else if (ctx->iccoa_creds.freq_mhz == 0u) {
                ctx->iccoa_creds.freq_mhz = 5180u;
            }
            if (ctx->iccoa_creds.wifi_type == 0) {
                ctx->iccoa_creds.wifi_type = HICAR_ICCOA_WIFI_TYPE_SOFTAP;
            }
            if (has_car_name && strcmp(ctx->iccoa_creds.car_name, car_name) != 0) {
                snprintf(ctx->iccoa_creds.car_name, sizeof(ctx->iccoa_creds.car_name), "%s", car_name);
                creds_changed = true;
            }
            if (has_car_id) {
                uint8_t parsed_id[6];
                if (car_id_str[0] != '\0' && hicar_bt_parse_mac_str(car_id_str, parsed_id) == HICAR_OK) {
                    if (!ctx->iccoa_creds.has_car_id ||
                        memcmp(ctx->iccoa_creds.car_id, parsed_id, 6u) != 0) {
                        memcpy(ctx->iccoa_creds.car_id, parsed_id, 6u);
                        ctx->iccoa_creds.has_car_id = true;
                        creds_changed = true;
                    }
                } else {
                    ctx->iccoa_creds.has_car_id = false;
                }
            }
            if (has_pin && iccoa_is_valid_pin6(pin_str)) {
                snprintf(ctx->iccoa_pin, sizeof(ctx->iccoa_pin), "%s", pin_str);
            } else {
                snprintf(ctx->iccoa_pin, sizeof(ctx->iccoa_pin), "%s", HICAR_ICCOA_DEFAULT_PIN);
            }
            if (has_trusted_ids) {
                memset(ctx->iccoa_trusted_ids, 0, sizeof(ctx->iccoa_trusted_ids));
                for (size_t ti = 0u; ti < trusted_count && ti < HICAR_ICCOA_MAX_TRUSTED_IDS; ti++) {
                    snprintf(ctx->iccoa_trusted_ids[ti], HICAR_ICCOA_TRUSTED_ID_MAX_LEN,
                             "%s", trusted_ids[ti]);
                }
                ctx->iccoa_trusted_id_count       = trusted_count;
                ctx->stats.iccoa_trusted_id_count = (uint32_t)trusted_count;
            }
            size_t eff_trusted_cnt = ctx->iccoa_trusted_id_count;
            if (creds_changed) {
                ctx->iccoa_adv_serial++;
                if (ctx->active_adv_slot == HICAR_ADV_SLOT_ICCOA) ctx->adv_dirty = true;
            }
            bt_mutex_unlock(&ctx->state_lock);

            /* Privacy guard: NEVER log plaintext psk! */
            HICAR_LOGD(TAG, "ICCOA Hub sync: active=%d paused=%d reply_port=%u ssid=\"%s\" freq=%u port=%u psk_len=%u pin_custom=%d trusted_ids=%u",
                       (int)active, (int)paused, (unsigned)ack_port,
                       ssid, (unsigned)freq, (unsigned)port_val, (unsigned)strlen(psk),
                       (has_pin && iccoa_is_valid_pin6(pin_str)) ? 1 : 0,
                       (unsigned)eff_trusted_cnt);

            hub_send_ack_udp(ctx, ack_port);
            (void)bt_adv_sync_state(ctx, false, false);
        } else if (strcmp(cmd, "iccoa_unregister") == 0) {
            bt_mutex_lock(&ctx->state_lock);
            ctx->iccoa_registered             = false;
            ctx->iccoa_paused                 = false;
            ctx->stats.iccoa_registered       = false;
            ctx->stats.iccoa_paused           = false;
            memset(ctx->iccoa_trusted_ids, 0, sizeof(ctx->iccoa_trusted_ids));
            ctx->iccoa_trusted_id_count       = 0u;
            ctx->stats.iccoa_trusted_id_count = 0u;
            snprintf(ctx->iccoa_pin, sizeof(ctx->iccoa_pin), "%s", HICAR_ICCOA_DEFAULT_PIN);
            bt_mutex_unlock(&ctx->state_lock);
            HICAR_LOGI(TAG, "ICCOA Hub unregistered (reply_port=%u)", (unsigned)ack_port);
            hub_send_ack_udp(ctx, ack_port);
            (void)bt_adv_sync_state(ctx, false, false);
        }
    }
    return handled_any;
}

/* ============================================================================
 * 15. Public Engine Lifecycle, Active Reverse-Dial, RFCOMM IO & Hard Shutdown
 * ============================================================================ */

hicar_bt_dual_t *hicar_bt_dual_create(hicar_hci_transport_t transport,
                                      const hicar_bt_dual_config_t *cfg,
                                      const hicar_bt_dual_callbacks_t *cbs) {
    hicar_bt_dual_t *ctx = (hicar_bt_dual_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->transport = transport;
    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        hicar_bt_dual_config_init_defaults(&ctx->cfg);
    }
    if (cbs) ctx->cbs = *cbs;

    bt_mutex_init(&ctx->adv_lock);
    bt_mutex_init(&ctx->cmd_lock);
    bt_mutex_init(&ctx->state_lock);
    bt_mutex_init(&ctx->acl_tx_lock);

    ctx->hub_sock              = BT_INVALID_SOCK;
    ctx->le_conn_handle        = 0xFFFFu;
    ctx->br_conn_handle        = 0xFFFFu;
    ctx->att_mtu               = BT_ATT_DEFAULT_MTU;
    ctx->br_acl_mtu            = 1021u;
    ctx->le_acl_mtu            = 27u;
    ctx->br_acl_max_pkts       = BT_LE_ACL_DEFAULT_MAX_PKTS;
    ctx->le_acl_max_pkts       = BT_LE_ACL_DEFAULT_MAX_PKTS;
    ctx->le_acl_inflight       = 0u;
    ctx->l2_next_cid           = 0x0040u;
    ctx->hicar_adv_seq         = ctx->cfg.hicar_adv_seq ? ctx->cfg.hicar_adv_seq : 1u;
    ctx->iccoa_adv_serial      = 1u;
    ctx->stats.ble_conn_handle = 0xFFFFu;
    ctx->stats.br_conn_handle  = 0xFFFFu;
    ctx->stats.ble_att_mtu     = BT_ATT_DEFAULT_MTU;
    ctx->stats.br_acl_max_pkts = ctx->br_acl_max_pkts;
    ctx->stats.le_acl_max_pkts = ctx->le_acl_max_pkts;
    ctx->stats.le_acl_tx_window = bt_le_acl_eff_window_locked(ctx);
    ctx->stats.le_acl_inflight = 0u;
    ctx->stats.hicar_adv_paused = ctx->cfg.start_hicar_adv_paused;
    ctx->stats.hicar_adv_seq   = ctx->hicar_adv_seq;
    snprintf(ctx->iccoa_creds.car_name, sizeof(ctx->iccoa_creds.car_name), "%s", ctx->cfg.local_name);
    snprintf(ctx->iccoa_creds.bssid, sizeof(ctx->iccoa_creds.bssid), "02:00:00:00:00:00");
    snprintf(ctx->iccoa_creds.ip, sizeof(ctx->iccoa_creds.ip), "10.174.189.1");
    ctx->iccoa_creds.port      = HICAR_ICCOA_DEFAULT_PORT;
    ctx->iccoa_creds.freq_mhz  = 5180u;
    ctx->iccoa_creds.wifi_type = HICAR_ICCOA_WIFI_TYPE_SOFTAP;
    snprintf(ctx->iccoa_pin, sizeof(ctx->iccoa_pin), "%s", HICAR_ICCOA_DEFAULT_PIN);
    return ctx;
}

void hicar_bt_dual_destroy(hicar_bt_dual_t *ctx) {
    if (!ctx) return;
    hicar_bt_dual_stop(ctx);
    hub_close_udp_socket(ctx);
    hub_delete_port_file(ctx);
    bt_mutex_destroy(&ctx->acl_tx_lock);
    bt_mutex_destroy(&ctx->state_lock);
    bt_mutex_destroy(&ctx->cmd_lock);
    bt_mutex_destroy(&ctx->adv_lock);
    free(ctx);
}

int hicar_bt_dual_init(hicar_bt_dual_t *ctx) {
    if (!ctx || !ctx->transport.ops || !ctx->transport.ops->send_cmd || !ctx->transport.ops->recv_evt) {
        return HICAR_ERR_INVAL;
    }
    if (ctx->transport.ops->is_ready && !ctx->transport.ops->is_ready(ctx->transport.impl)) {
        return HICAR_ERR_NOT_FOUND;
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->shutting_down     = false;
    ctx->stats.initialized = false;
    bt_reset_session_locked(ctx);
    bt_mutex_unlock(&ctx->state_lock);

    uint8_t st = 0u;

    /* 1. HCI_Reset (0x0C03) */
    int rc = hci_cmd_sync(ctx, HICAR_HCI_OP_RESET, NULL, 0u, NULL, NULL, &st);
    if (rc != HICAR_OK) {
        HICAR_LOGE(TAG, "HCI_Reset(0x0C03) failed: rc=%d st=0x%02x", rc, (unsigned)st);
        return rc;
    }

    /* 2. HCI_Read_Local_Version_Info (0x1001) + Conditional Realtek btrtl EPATCH */
    uint8_t ver_rsp[16];
    size_t ver_len = sizeof(ver_rsp);
    rc = hci_cmd_sync(ctx, HICAR_HCI_OP_READ_LOCAL_VER, NULL, 0u, ver_rsp, &ver_len, &st);
    if (rc != HICAR_OK || ver_len < 9u) {
        HICAR_LOGE(TAG, "HCI_Read_Local_Version_Info failed: rc=%d len=%u", rc, (unsigned)ver_len);
        return (rc != HICAR_OK) ? rc : HICAR_ERR_PROTO;
    }
    uint16_t manuf      = hicar_rd_le16(ver_rsp + 5u);
    uint16_t lmp_subver = hicar_rd_le16(ver_rsp + 7u);

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.manufacturer        = manuf;
    ctx->stats.lmp_subver_initial  = lmp_subver;
    ctx->stats.lmp_subver_active   = lmp_subver;
    ctx->stats.fw_patched_this_boot = false;
    ctx->stats.fw_frags_sent       = 0u;
    bt_mutex_unlock(&ctx->state_lock);

    if (lmp_subver == HICAR_RTL_LMP_SUBVER_8761_ROM) {
        rc = bt_rtl8761b_download_epatch(ctx);
        if (rc != HICAR_OK) return rc;
    } else {
        HICAR_LOGI(TAG, "RTL8761B already patched (lmp_subver=0x%04x); skipping EPATCH",
                   (unsigned)lmp_subver);
    }

    /* 3. HCI_Read_BD_ADDR (0x1009) */
    uint8_t bd_rsp[8];
    size_t bd_len = sizeof(bd_rsp);
    rc = hci_cmd_sync(ctx, HICAR_HCI_OP_READ_BD_ADDR, NULL, 0u, bd_rsp, &bd_len, &st);
    if (rc != HICAR_OK || bd_len < 7u) {
        HICAR_LOGE(TAG, "HCI_Read_BD_ADDR(0x1009) failed: rc=%d", rc);
        return (rc != HICAR_OK) ? rc : HICAR_ERR_PROTO;
    }
    bt_mutex_lock(&ctx->state_lock);
    memcpy(ctx->stats.bd_addr_lsb, bd_rsp + 1u, 6u);
    ctx->bd_addr_valid = (bd_rsp[1] | bd_rsp[2] | bd_rsp[3] | bd_rsp[4] | bd_rsp[5] | bd_rsp[6]) != 0u;
    bt_mutex_unlock(&ctx->state_lock);

    uint8_t bd_msb[6];
    char mac_s[18];
    mac_lsb_to_msb(bd_rsp + 1u, bd_msb);
    hicar_bt_format_mac_msb(bd_msb, mac_s);
    HICAR_LOGI(TAG, "RTL8761B Public BD_ADDR=%s", mac_s);

    /* 4. HCI Event Masks & Dual-Mode LE Host Support */
    static const uint8_t k_evt_mask[8]    = { 0xFF, 0xFF, 0xFB, 0xFF, 0x07, 0xF8, 0xBF, 0x3D };
    static const uint8_t k_le_host_sup[2] = { 0x01, 0x00 };
    /* Bit 5 (0x20 = LE_Remote_Connection_Parameter_Request) intentionally cleared so controller
     * resolves peer LL_CONNECTION_PARAM_REQ locally instead of waiting for Host 0x2020/0x2021.
     * Retains bit 2 (0x04 = Conn Update Complete), bit 6 (0x40 = Data Length Change), bit 9 (Enh Conn). */
    static const uint8_t k_le_evt_mask[8] = { 0x5F, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_SET_EVENT_MASK, k_evt_mask, 8u, NULL, NULL, &st);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_LE_HOST_SUPP, k_le_host_sup, 2u, NULL, NULL, &st);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_LE_SET_EVENT_MASK, k_le_evt_mask, 8u, NULL, NULL, &st);

    /* 5. BR/EDR Classic Controller Configuration (HarmonyOS 3.0 mandatory) */
    uint8_t name_buf[248];
    memset(name_buf, 0, sizeof(name_buf));
    const char *lname = (ctx->cfg.local_name[0] != '\0') ? ctx->cfg.local_name : "VW_Touareg";
    size_t ln = HICAR_MIN(strlen(lname), 247u);
    memcpy(name_buf, lname, ln);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_LOCAL_NAME, name_buf, 248u, NULL, NULL, &st);

    uint32_t cod = ctx->cfg.class_of_device ? ctx->cfg.class_of_device : 0x200408u;
    uint8_t cod_b[3] = {
        (uint8_t)(cod & 0xFFu),
        (uint8_t)((cod >> 8) & 0xFFu),
        (uint8_t)((cod >> 16) & 0xFFu)
    };
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_CLASS_OF_DEV, cod_b, 3u, NULL, NULL, &st);

    uint8_t ssp_en = 0x01u;
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_SSP_MODE, &ssp_en, 1u, NULL, NULL, &st);

    uint8_t pt_b[2];
    hicar_wr_le16(pt_b, ctx->cfg.page_timeout ? ctx->cfg.page_timeout : 0x2000u);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_PAGE_TIMEOUT, pt_b, 2u, NULL, NULL, &st);

    bt_mutex_lock(&ctx->state_lock);
    uint8_t scan_en = ctx->cfg.scan_enable; /* Default 0x02; honors pre-init set_scan_enable(0x00) */
    bt_mutex_unlock(&ctx->state_lock);
    (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_SCAN_ENABLE, &scan_en, 1u, NULL, NULL, &st);

    /* 6. Read BR/EDR & LE ACL Buffer Sizes (MTU + Max Packets) + Optional DLE + ADV TX Power */
    uint16_t br_mtu = 1021u, le_mtu = 27u;
    uint16_t br_pkts = 0u, le_pkts = 0u;
    bool br_buf_ok = false;
    uint8_t buf_rsp[16];
    size_t buf_len = sizeof(buf_rsp);
    if (hci_cmd_sync(ctx, HICAR_HCI_OP_READ_BUFFER_SIZE, NULL, 0u, buf_rsp, &buf_len, &st) == HICAR_OK &&
        buf_len >= 8u) {
        uint16_t v = hicar_rd_le16(buf_rsp + 1u);
        if (v >= 27u) {
            br_mtu    = v;
            br_buf_ok = true;
        }
        br_pkts = hicar_rd_le16(buf_rsp + 4u);
    }
    buf_len = sizeof(buf_rsp);
    if (hci_cmd_sync(ctx, HICAR_HCI_OP_LE_READ_BUF_SIZE, NULL, 0u, buf_rsp, &buf_len, &st) == HICAR_OK &&
        buf_len >= 4u) {
        uint16_t raw_le_mtu  = hicar_rd_le16(buf_rsp + 1u);
        uint8_t  raw_le_pkts = buf_rsp[3];
        if (raw_le_mtu == 0u || raw_le_pkts == 0u) {
            /* BT Core Spec Vol 4 Part E 7.8.2: 0 means shared BR/EDR ACL buffers.
             * If 0x1005 failed, stay conservative at le_mtu=27 rather than inheriting 1021. */
            le_mtu  = br_buf_ok ? br_mtu : 27u;
            le_pkts = (br_buf_ok && br_pkts > 0u) ? br_pkts : BT_LE_ACL_DEFAULT_MAX_PKTS;
        } else {
            le_mtu  = (raw_le_mtu >= 27u) ? raw_le_mtu : 27u;
            le_pkts = (uint16_t)raw_le_pkts;
        }
    } else {
        le_mtu  = br_buf_ok ? br_mtu : 27u;
        le_pkts = (br_buf_ok && br_pkts > 0u) ? br_pkts : BT_LE_ACL_DEFAULT_MAX_PKTS;
    }

    /* Optional LE Data Length Extension hint (tx_octets=251, tx_time=2120); non-fatal if unsupported.
     * HCI TX still strictly fragments by le_acl_mtu and enforces 0x13 flow control. */
    uint8_t dle_p[4];
    hicar_wr_le16(dle_p + 0u, 251u);
    hicar_wr_le16(dle_p + 2u, 2120u);
    uint8_t dle_st = 0u;
    int dle_rc = hci_cmd_sync(ctx, HICAR_HCI_OP_LE_WRITE_SUGG_DLEN, dle_p, 4u, NULL, NULL, &dle_st);
    if (dle_rc == HICAR_OK) {
        HICAR_LOGI(TAG, "LE_Write_Suggested_Default_Data_Length(251, 2120) accepted");
    } else {
        HICAR_LOGD(TAG, "LE_Write_Suggested_Default_Data_Length(0x2024) unsupported/skipped: rc=%d st=0x%02x",
                   dle_rc, (unsigned)dle_st);
    }

    int8_t tx_pwr = 0;
    uint8_t pwr_rsp[4];
    size_t pwr_len = sizeof(pwr_rsp);
    if (hci_cmd_sync(ctx, HICAR_HCI_OP_LE_READ_ADV_TXPWR, NULL, 0u, pwr_rsp, &pwr_len, &st) == HICAR_OK &&
        pwr_len >= 2u) {
        tx_pwr = (int8_t)pwr_rsp[1];
    }

    bt_mutex_lock(&ctx->state_lock);
    ctx->br_acl_mtu             = br_mtu;
    ctx->le_acl_mtu             = le_mtu;
    ctx->br_acl_max_pkts        = br_pkts;
    ctx->le_acl_max_pkts        = le_pkts;
    ctx->le_acl_inflight        = 0u;
    uint16_t le_win             = bt_le_acl_eff_window_locked(ctx);
    ctx->stats.br_acl_mtu       = br_mtu;
    ctx->stats.le_acl_mtu       = le_mtu;
    ctx->stats.br_acl_max_pkts  = br_pkts;
    ctx->stats.le_acl_max_pkts  = le_pkts;
    ctx->stats.le_acl_tx_window = le_win;
    ctx->stats.le_acl_inflight  = 0u;
    ctx->stats.scan_enable      = scan_en;
    ctx->stats.adv_tx_power_dbm = tx_pwr;
    ctx->stats.initialized      = true;
    bt_mutex_unlock(&ctx->state_lock);

    /* 7. Open Shared ICCOA UDP :50441 Hub & Publish /tmp/touareg_bt_hub.port (now with real bt_mac) */
    (void)hub_open_udp_socket(ctx);
    hub_write_port_file(ctx);

    /* 8. Program & Enable Initial BLE Advertising (0xFDEE Public MAC unless paused) */
    rc = bt_adv_sync_state(ctx, true, false);
    if (rc != HICAR_OK) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.initialized = false;
        bt_mutex_unlock(&ctx->state_lock);
        return rc;
    }

    /* 9. If ICCOA already synced while contended (received ready:0), proactively push ready:1 + real bt_mac */
    bt_mutex_lock(&ctx->state_lock);
    uint16_t pending_iccoa_port = ctx->iccoa_reply_port;
    bt_mutex_unlock(&ctx->state_lock);
    if (pending_iccoa_port != 0u) {
        hub_send_ack_udp(ctx, pending_iccoa_port);
    }

    HICAR_LOGI(TAG, "Dual-Mode BT ready: MAC=%s le_mtu=%u le_pkts=%u le_win=%u br_mtu=%u br_pkts=%u scan=0x%02x hub_port=%u",
               mac_s, (unsigned)le_mtu, (unsigned)le_pkts, (unsigned)le_win, (unsigned)br_mtu, (unsigned)br_pkts,
               (unsigned)scan_en, (unsigned)ctx->hub_bound_port);
    return HICAR_OK;
}

/* Service contended startup Hub: when 0BDA:8771 is physically present but held by touareg_iccoacd,
 * publish /tmp/touareg_bt_hub.port (without bt_mac=) & serve UDP :50441 (ack ready:0, bt_mac:"")
 * so peer daemon gracefully releases USB for us to take over. Never writes fake file if no dongle. */
static bool bt_service_contended_hub(hicar_bt_dual_t *ctx) {
    bool contended = (ctx->transport.ops && ctx->transport.ops->is_contended &&
                      ctx->transport.ops->is_contended(ctx->transport.impl));

    bt_mutex_lock(&ctx->state_lock);
    bool hub_en      = ctx->cfg.enable_iccoa_hub;
    bool has_udp     = (ctx->hub_sock != BT_INVALID_SOCK);
    bool has_file    = ctx->hub_file_present;
    uint32_t hb_ms   = ctx->cfg.hub_hb_interval_ms ? ctx->cfg.hub_hb_interval_ms
                                                   : HICAR_BT_HUB_DEFAULT_HB_MS;
    uint64_t last_hb = ctx->last_hub_hb_ms;
    bt_mutex_unlock(&ctx->state_lock);

    if (!hub_en) return false;

    if (contended) {
        if (!has_udp) {
            if (hub_open_udp_socket(ctx) == HICAR_OK) {
                hub_write_port_file(ctx);
                HICAR_LOGI(TAG, "RTL8761B contended -> published takeover Hub port file (ready=0, awaiting USB release)");
            }
        } else {
            uint64_t now = hicar_monotonic_ms();
            if (!has_file || (now - last_hb) >= (uint64_t)hb_ms) {
                hub_write_port_file(ctx);
            }
        }
        (void)hub_poll_udp_once(ctx);
        return true;
    }

    /* Dongle is neither ready nor contended -> idempotently close UDP & delete stale Hub file */
    if (has_udp) {
        hub_close_udp_socket(ctx);
    }
    if (has_udp || has_file) {
        hub_delete_port_file(ctx);
    }
    return false;
}

int hicar_bt_dual_poll_once(hicar_bt_dual_t *ctx, uint32_t timeout_ms) {
    if (!ctx || !ctx->transport.ops) return HICAR_ERR_INVAL;

    bt_mutex_lock(&ctx->state_lock);
    bool inited       = ctx->stats.initialized;
    bool hub_en       = ctx->cfg.enable_iccoa_hub;
    uint32_t hb_ms    = ctx->cfg.hub_hb_interval_ms ? ctx->cfg.hub_hb_interval_ms : HICAR_BT_HUB_DEFAULT_HB_MS;
    uint64_t last_hb  = ctx->last_hub_hb_ms;
    bt_mutex_unlock(&ctx->state_lock);

    if (!inited) {
        bool ready = (!ctx->transport.ops->is_ready ||
                      ctx->transport.ops->is_ready(ctx->transport.impl));
        if (!ready) {
            return bt_service_contended_hub(ctx) ? 1 : 0;
        }
    }

    int handled = 0;

    /* 1. Service Shared ICCOA UDP :50441 & Periodic 2s /tmp/touareg_bt_hub.port Heartbeat */
    if (hub_poll_udp_once(ctx)) {
        handled = 1;
    }
    uint64_t now = hicar_monotonic_ms();
    if (inited && hub_en && (now - last_hb) >= (uint64_t)hb_ms) {
        hub_write_port_file(ctx);
    }

    /* 2. Check 1.2s BLE Advertising Rotation (HiCar 0xFDEE <-> ICCOA 0xFCFB) */
    if (inited) {
        (void)bt_adv_sync_state(ctx, false, true);
    }

    /* 3. Drain Deferred HCI Events first */
    uint8_t buf[1040];
    size_t def_n = bt_pop_deferred_evt(ctx, buf, sizeof(buf));
    if (def_n > 0u) {
        bt_handle_hci_event(ctx, buf, def_n);
        return 1;
    }

    /* 4. Poll HCI EVT & ACL from Transport */
    int mask = HICAR_HCI_POLL_EVT | HICAR_HCI_POLL_ACL;
    uint32_t read_to = 0u;
    if (ctx->transport.ops->poll_rx) {
        mask = ctx->transport.ops->poll_rx(ctx->transport.impl, handled ? 0u : timeout_ms);
        if (mask < 0) return mask;
        if (mask == 0) return handled;
    } else {
        read_to = handled ? 0u : timeout_ms;
    }

    if ((mask & HICAR_HCI_POLL_EVT) && ctx->transport.ops->recv_evt) {
        uint32_t evt_to = ctx->transport.ops->poll_rx
                        ? 0u
                        : HICAR_MIN((read_to > 0u ? (read_to + 1u) / 2u : 0u), 20u);
        bt_mutex_lock(&ctx->cmd_lock);
        int n = ctx->transport.ops->recv_evt(ctx->transport.impl, buf, sizeof(buf), evt_to);
        bt_mutex_unlock(&ctx->cmd_lock);
        if (n < 0) return n;
        if (n > 0) {
            bt_mutex_lock(&ctx->state_lock);
            ctx->stats.hci_evts_rx++;
            bt_mutex_unlock(&ctx->state_lock);
            bt_handle_hci_event(ctx, buf, (size_t)n);
            handled = 1;
        }
    }
    if ((mask & HICAR_HCI_POLL_ACL) && ctx->transport.ops->recv_acl) {
        int n = ctx->transport.ops->recv_acl(ctx->transport.impl, buf, sizeof(buf),
                                             (ctx->transport.ops->poll_rx || handled) ? 0u : (read_to / 2u));
        if (n < 0) return n;
        if (n > 0) {
            bt_handle_acl_packet(ctx, buf, (size_t)n);
            handled = 1;
        }
    }
    return handled;
}

static void bt_worker_body(hicar_bt_dual_t *ctx) {
    HICAR_LOGI(TAG, "Dual-Mode BT worker started");
    for (;;) {
        bt_mutex_lock(&ctx->state_lock);
        bool stop_req = ctx->worker_stop_req;
        bool inited   = ctx->stats.initialized;
        bt_mutex_unlock(&ctx->state_lock);
        if (stop_req) break;

        if (!inited) {
            bool ready = (!ctx->transport.ops->is_ready ||
                          ctx->transport.ops->is_ready(ctx->transport.impl));
            if (!ready) {
                bool contended = bt_service_contended_hub(ctx);
                hicar_sleep_ms(contended ? 50u : 100u);
                continue;
            }
            if (hicar_bt_dual_init(ctx) != HICAR_OK) {
                hicar_sleep_ms(500u);
                continue;
            }
        }

        uint32_t poll_ms = ctx->transport.ops->poll_rx ? 50u : 20u;
        int rc = hicar_bt_dual_poll_once(ctx, poll_ms);
        if (rc < 0) {
            HICAR_LOGW(TAG, "Dual-Mode BT transport lost (rc=%d); waiting for dongle re-attach", rc);
            br_reset_stack_state(ctx, true, 0x08u);
            bt_mutex_lock(&ctx->state_lock);
            ctx->stats.initialized = false;
            bt_reset_session_locked(ctx);
            bt_mutex_unlock(&ctx->state_lock);
            /* Immediately clean stale Hub port file on unplug without waiting 250ms */
            (void)bt_service_contended_hub(ctx);
            hicar_sleep_ms(250u);
        }
    }
    HICAR_LOGI(TAG, "Dual-Mode BT worker stopped");
}

#ifdef _WIN32
static DWORD WINAPI bt_worker_trampoline(LPVOID arg) {
    bt_worker_body((hicar_bt_dual_t *)arg);
    return 0;
}
#else
static void *bt_worker_trampoline(void *arg) {
    bt_worker_body((hicar_bt_dual_t *)arg);
    return NULL;
}
#endif

int hicar_bt_dual_start(hicar_bt_dual_t *ctx) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    if (ctx->worker_running) {
        bt_mutex_unlock(&ctx->state_lock);
        return HICAR_OK;
    }
    ctx->worker_stop_req = false;
    ctx->worker_running  = true;
    bt_mutex_unlock(&ctx->state_lock);

#ifdef _WIN32
    ctx->worker_thread = CreateThread(NULL, 0, bt_worker_trampoline, ctx, 0, NULL);
    if (!ctx->worker_thread) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->worker_running = false;
        bt_mutex_unlock(&ctx->state_lock);
        return HICAR_ERR_IO;
    }
#else
    if (pthread_create(&ctx->worker_thread, NULL, bt_worker_trampoline, ctx) != 0) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->worker_running = false;
        bt_mutex_unlock(&ctx->state_lock);
        return HICAR_ERR_IO;
    }
#endif
    return HICAR_OK;
}

void hicar_bt_dual_stop(hicar_bt_dual_t *ctx) {
    if (!ctx) return;
    bt_mutex_lock(&ctx->state_lock);
    bool was_running = ctx->worker_running;
    ctx->worker_stop_req = true;
    bt_mutex_unlock(&ctx->state_lock);

    if (was_running) {
#ifdef _WIN32
        WaitForSingleObject(ctx->worker_thread, INFINITE);
        CloseHandle(ctx->worker_thread);
        ctx->worker_thread = NULL;
#else
        (void)pthread_join(ctx->worker_thread, NULL);
#endif
        bt_mutex_lock(&ctx->state_lock);
        ctx->worker_running = false;
        bt_mutex_unlock(&ctx->state_lock);
    }
}

int hicar_bt_dual_set_hicar_adv_paused(hicar_bt_dual_t *ctx, bool paused) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.hicar_adv_paused = paused;
    bt_mutex_unlock(&ctx->state_lock);
    HICAR_LOGI(TAG, "HiCar 0xFDEE BLE advertising %s", paused ? "PAUSED" : "RESUMED");
    return bt_adv_sync_state(ctx, false, false);
}

int hicar_bt_dual_lock_adv_slot(hicar_bt_dual_t *ctx,
                                hicar_ble_adv_slot_t slot,
                                uint32_t duration_ms) {
    if (!ctx) return HICAR_ERR_INVAL;
    bool changed = false;
    uint32_t eff_ms = 0u;
    bt_mutex_lock(&ctx->state_lock);
    bt_lock_adv_slot_locked(ctx, slot, duration_ms, &changed, &eff_ms);
    bt_mutex_unlock(&ctx->state_lock);
    if (slot == HICAR_ADV_SLOT_NONE) {
        if (changed) {
            HICAR_LOGI(TAG, "BLE adv protocol lock cleared -> resuming dual-protocol rotation");
        }
    } else if (changed) {
        HICAR_LOGI(TAG, "BLE adv locked to %s for %ums", adv_slot_name(slot), (unsigned)eff_ms);
    }
    return bt_adv_sync_state(ctx, false, false);
}

int hicar_bt_dual_bump_hicar_adv_seq(hicar_bt_dual_t *ctx) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    ctx->hicar_adv_seq++;
    if (ctx->hicar_adv_seq == 0u) ctx->hicar_adv_seq = 1u;
    ctx->stats.hicar_adv_seq = ctx->hicar_adv_seq;
    ctx->adv_dirty = true;
    bt_mutex_unlock(&ctx->state_lock);
    return bt_adv_sync_state(ctx, false, false);
}

int hicar_bt_dual_set_scan_enable(hicar_bt_dual_t *ctx, uint8_t scan_enable) {
    if (!ctx || scan_enable > 0x03u) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    ctx->cfg.scan_enable = scan_enable;
    bool inited = ctx->stats.initialized;
    if (!inited) {
        ctx->stats.scan_enable = scan_enable;
    }
    bt_mutex_unlock(&ctx->state_lock);
    if (!inited) return HICAR_OK;

    uint8_t st = 0u;
    int rc = hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_SCAN_ENABLE, &scan_enable, 1u, NULL, NULL, &st);
    if (rc == HICAR_OK) {
        bt_mutex_lock(&ctx->state_lock);
        ctx->stats.scan_enable = scan_enable;
        bt_mutex_unlock(&ctx->state_lock);
    }
    return rc;
}

int hicar_bt_dual_dial_peer(hicar_bt_dual_t *ctx, const uint8_t peer_br_mac_msb[6]) {
    if (!ctx || !peer_br_mac_msb) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    bool inited = ctx->stats.initialized;
    bool br_con = ctx->br_connected;
    bool same_peer = br_con && (memcmp(ctx->br_peer_mac_msb, peer_br_mac_msb, 6u) == 0);
    bt_mutex_unlock(&ctx->state_lock);
    if (!inited) return HICAR_ERR_IO;

    char mac_s[18];
    hicar_bt_format_mac_msb(peer_br_mac_msb, mac_s);
    HICAR_LOGI(TAG, "Active reverse-dial peer %s (same_acl=%d)", mac_s, same_peer ? 1 : 0);

    memcpy(ctx->dial_target_mac_msb, peer_br_mac_msb, 6u);
    ctx->dial_target_ch                = HICAR_RFCOMM_FE35;
    ctx->dial_target_scn               = 0u;
    ctx->sdp_cli_target_uuid16         = HICAR_BT_UUID16_HICAR_NEARBY;
    ctx->sdp_cli_tried_uuid16_fallback = false;
    ctx->sdp_cli_len                   = 0u;

    if (same_peer) {
        ctx->dial_stage = DIAL_SDP_QUERY;
        l2cap_initiate_conn(ctx, HICAR_L2CAP_PSM_SDP, L2_ROLE_SDP_CLI);
        return HICAR_OK;
    }

    if (br_con) {
        (void)hicar_bt_dual_disconnect_br(ctx);
    }

    /* HCI_Create_Connection (0x0405): 13 bytes */
    uint8_t p[13];
    mac_msb_to_lsb(peer_br_mac_msb, p + 0u);
    hicar_wr_le16(p + 6u, 0xCC18u);  /* DM1/DH1/DM3/DH3/DM5/DH5 */
    p[8]  = 0x02u;                    /* Page_Scan_Repetition_Mode = R2 */
    p[9]  = 0x00u;                    /* Reserved */
    hicar_wr_le16(p + 10u, 0x0000u);  /* Clock_Offset invalid */
    p[12] = 0x01u;                    /* Allow_Role_Switch */

    ctx->dial_stage = DIAL_WAIT_ACL;
    uint8_t st = 0u;
    int rc = hci_cmd_sync(ctx, HICAR_HCI_OP_CREATE_CONN, p, sizeof(p), NULL, NULL, &st);
    if (rc != HICAR_OK) {
        ctx->dial_stage = DIAL_IDLE;
        HICAR_LOGE(TAG, "HCI_Create_Connection(%s) failed: rc=%d st=0x%02x", mac_s, rc, (unsigned)st);
        return rc;
    }
    return HICAR_OK;
}

int hicar_bt_dual_dial_peer_str(hicar_bt_dual_t *ctx, const char *peer_mac_str) {
    uint8_t mac_msb[6];
    int rc = hicar_bt_parse_mac_str(peer_mac_str, mac_msb);
    if (rc != HICAR_OK) return rc;
    return hicar_bt_dual_dial_peer(ctx, mac_msb);
}

int hicar_bt_dual_dial_auth_channel(hicar_bt_dual_t *ctx, uint8_t remote_scn) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    bool br_con = ctx->br_connected;
    bt_mutex_unlock(&ctx->state_lock);
    if (!br_con) return HICAR_ERR_IO;

    ctx->dial_target_ch = HICAR_RFCOMM_FE36;
    if (remote_scn >= 1u && remote_scn <= 30u) {
        HICAR_LOGI(TAG, "Opening HiCarAuth RFCOMM channel directly on remote SCN=%u",
                   (unsigned)remote_scn);
        ctx->dial_target_scn = remote_scn;
        ctx->dial_stage      = DIAL_RFCOMM_OPEN;
        rfcomm_start_client_dlc(ctx, HICAR_RFCOMM_FE36, remote_scn);
        return HICAR_OK;
    }

    HICAR_LOGI(TAG, "Querying phone SDP for 0xFE36 HiCarAuth channel");
    ctx->dial_target_scn               = 0u;
    ctx->dial_stage                    = DIAL_SDP_QUERY;
    ctx->sdp_cli_target_uuid16         = HICAR_BT_UUID16_HICAR_AUTH;
    ctx->sdp_cli_tried_uuid16_fallback = false;
    ctx->sdp_cli_len                   = 0u;
    l2cap_initiate_conn(ctx, HICAR_L2CAP_PSM_SDP, L2_ROLE_SDP_CLI);
    return HICAR_OK;
}

int hicar_bt_dual_rfcomm_send(hicar_bt_dual_t *ctx,
                              hicar_rfcomm_channel_t ch,
                              const uint8_t *data,
                              size_t len) {
    if (!ctx || (!data && len > 0u)) return HICAR_ERR_INVAL;
    if (len == 0u) return HICAR_OK;

    bt_mutex_lock(&ctx->state_lock);
    rfcomm_dlc_t *dlc = rfcomm_find_by_channel(ctx, ch);
    if (!dlc || dlc->state != RF_DLC_OPEN) {
        bt_mutex_unlock(&ctx->state_lock);
        return HICAR_ERR_IO;
    }
    if (len > BT_RFCOMM_TX_Q_CAP - dlc->tx_len) {
        bt_mutex_unlock(&ctx->state_lock);
        return HICAR_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < len; i++) {
        dlc->tx_q[(dlc->tx_head + dlc->tx_len + i) % BT_RFCOMM_TX_Q_CAP] = data[i];
    }
    dlc->tx_len += len;
    bt_mutex_unlock(&ctx->state_lock);

    rfcomm_flush_tx(ctx, dlc);
    return HICAR_OK;
}

int hicar_bt_dual_rfcomm_close(hicar_bt_dual_t *ctx, hicar_rfcomm_channel_t ch) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    rfcomm_dlc_t *dlc = rfcomm_find_by_channel(ctx, ch);
    uint8_t dlci = dlc ? dlc->dlci : 0u;
    if (dlc) {
        dlc->in_use = false;
        if (ch == HICAR_RFCOMM_FE35) ctx->stats.rfcomm_fe35_open = false;
        if (ch == HICAR_RFCOMM_FE36) ctx->stats.rfcomm_fe36_open = false;
    }
    bt_mutex_unlock(&ctx->state_lock);
    if (dlci == 0u) return HICAR_OK;
    return rfcomm_send_ctrl_frame(ctx, dlci, (uint8_t)(RF_CTRL_DISC | RF_CTRL_PF), true);
}

int hicar_bt_dual_disconnect_br(hicar_bt_dual_t *ctx) {
    if (!ctx) return HICAR_ERR_INVAL;
    bt_mutex_lock(&ctx->state_lock);
    bool br_con = ctx->br_connected;
    uint16_t h  = ctx->br_conn_handle;
    bt_mutex_unlock(&ctx->state_lock);
    if (!br_con || h == 0xFFFFu) return HICAR_OK;

    uint8_t disc[3];
    hicar_wr_le16(disc, h);
    disc[2] = 0x13u; /* Remote User Terminated Connection */
    uint8_t st = 0u;
    return hci_cmd_sync(ctx, HICAR_HCI_OP_DISCONNECT, disc, 3u, NULL, NULL, &st);
}

int hicar_bt_dual_shutdown(hicar_bt_dual_t *ctx) {
    if (!ctx) return HICAR_ERR_INVAL;

    bt_mutex_lock(&ctx->state_lock);
    ctx->shutting_down          = true;
    ctx->stats.hicar_adv_paused = true;
    bt_mutex_unlock(&ctx->state_lock);

    hicar_bt_dual_stop(ctx);

    bt_mutex_lock(&ctx->adv_lock);
    bt_mutex_lock(&ctx->state_lock);
    bool br_con   = ctx->br_connected;
    uint16_t br_h = ctx->br_conn_handle;
    bool le_con   = ctx->le_connected;
    uint16_t le_h = ctx->le_conn_handle;
    bool ready    = (ctx->transport.ops && ctx->transport.ops->send_cmd &&
                     (!ctx->transport.ops->is_ready ||
                      ctx->transport.ops->is_ready(ctx->transport.impl)));
    bt_mutex_unlock(&ctx->state_lock);

    int rc = HICAR_OK;
    if (ready) {
        uint8_t st = 0u;
        /* 1. Disconnect active BR/EDR & BLE links */
        if (br_con && br_h != 0xFFFFu) {
            uint8_t disc[3];
            hicar_wr_le16(disc, br_h);
            disc[2] = 0x13u;
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_DISCONNECT, disc, 3u, NULL, NULL, &st);
        }
        if (le_con && le_h != 0xFFFFu) {
            uint8_t disc[3];
            hicar_wr_le16(disc, le_h);
            disc[2] = 0x13u;
            (void)hci_cmd_sync(ctx, HICAR_HCI_OP_DISCONNECT, disc, 3u, NULL, NULL, &st);
        }
        /* 2. Disable BLE Advertising (LE_Set_Adv_Enable=0) */
        (void)bt_hci_set_adv_enable_hw(ctx, false);
        /* 3. Disable BR/EDR Page & Inquiry Scan (Write_Scan_Enable=0x00) */
        uint8_t scan_off = HICAR_BT_SCAN_DISABLED;
        (void)hci_cmd_sync(ctx, HICAR_HCI_OP_WRITE_SCAN_ENABLE, &scan_off, 1u, NULL, NULL, &st);
        /* 4. Hard HCI_Reset (0x0C03) for guaranteed RF silence */
        rc = hci_cmd_sync(ctx, HICAR_HCI_OP_RESET, NULL, 0u, NULL, NULL, &st);
    }

    hub_close_udp_socket(ctx);
    hub_delete_port_file(ctx);

    bt_mutex_lock(&ctx->state_lock);
    ctx->stats.initialized = false;
    ctx->stats.scan_enable = HICAR_BT_SCAN_DISABLED;
    bt_reset_session_locked(ctx);
    bt_mutex_unlock(&ctx->state_lock);
    bt_mutex_unlock(&ctx->adv_lock);

    HICAR_LOGI(TAG, "Dual-Mode BT shutdown complete (Adv=0 + Scan=0 + HCI_Reset rc=%d)", rc);
    return rc;
}

void hicar_bt_dual_get_stats(const hicar_bt_dual_t *ctx, hicar_bt_dual_stats_t *out) {
    if (!ctx || !out) return;
    hicar_bt_dual_t *m = (hicar_bt_dual_t *)ctx;
    bt_mutex_lock(&m->state_lock);
    *out = m->stats;
    bt_mutex_unlock(&m->state_lock);
}

bool hicar_bt_dual_get_bd_addr(const hicar_bt_dual_t *ctx,
                               uint8_t out_bd_addr_lsb[6],
                               char out_str[18]) {
    if (!ctx) return false;
    hicar_bt_dual_t *m = (hicar_bt_dual_t *)ctx;
    bt_mutex_lock(&m->state_lock);
    bool ok = m->stats.initialized;
    uint8_t bd[6];
    memcpy(bd, m->stats.bd_addr_lsb, 6u);
    bt_mutex_unlock(&m->state_lock);
    if (out_bd_addr_lsb) memcpy(out_bd_addr_lsb, bd, 6u);
    if (out_str) {
        uint8_t msb[6];
        mac_lsb_to_msb(bd, msb);
        hicar_bt_format_mac_msb(msb, out_str);
    }
    return ok;
}
