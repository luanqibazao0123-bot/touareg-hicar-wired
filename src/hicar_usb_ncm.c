/**
 * @file hicar_usb_ncm.c
 * @brief Native Wired Huawei HiCar USB Trigger (91B carInfo) & QNX CDC-NCM Network Layer.
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__QNX__) || defined(__QNXNTO__)
#include <sys/usbdi.h>
#include <sys/usb100.h>
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/sha256.h"
#include "hicar_usb_ncm.h"
#include "hicar_nearby.h"

#define TAG "USB_NCM"

#define HICAR_PF_LIVE_TMP_PATH "/tmp/hicar_pf_live.conf"
#define HICAR_PF_TMP_PATH      "/tmp/hicar_pf.conf"
#define HICAR_PF_FAIL_PATH     "/tmp/hicar_pf_fail.conf"
#define HICAR_PF_ERR_PATH      "/tmp/hicar_pf_err.txt"

static const uint8_t k_fallback_bt_mac[6] = { 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
static const uint8_t k_carinfo_magic[8]   = { 'h', 'w', 'n', 'e', 'a', 'r', 'b', 'y' };
static const uint8_t k_carinfo_hdr9[9]    = {
    0x01u, 0x00u, 0x00u, 0x01u, 0x01u, 0x00u, 0x00u, 0x01u, 0x01u
};

/* ============================================================================
 * 1. Hex & String Helpers
 * ============================================================================ */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_exact(const char *hex, uint8_t *out, size_t nbytes) {
    if (!hex || !out) {
        return HICAR_ERR_INVAL;
    }
    if (strlen(hex) != nbytes * 2u) {
        return HICAR_ERR_INVAL;
    }
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return HICAR_ERR_INVAL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return HICAR_OK;
}

static void bytes_to_upper_hex(const uint8_t *in, size_t nbytes, char *out) {
    static const char k_hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2u]      = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[nbytes * 2u] = '\0';
}

static char *trim_inplace(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t n = strlen(s);
    while (n > 0u && isspace((unsigned char)s[n - 1u])) {
        s[--n] = '\0';
    }
    return s;
}

/* ============================================================================
 * 2. Identity Derivation & 91-Byte carInfo Codec
 * ============================================================================ */

static int hicar_identity_derive_device_id(hicar_identity_t *id) {
    if (!id) {
        return HICAR_ERR_INVAL;
    }

    /* Spec Section 1.3.1:
     * When btMac == 02:00:00:00:00:00, btMacForHash is 00:00:00:00:00:00
     * while wire TLV 0x04 keeps 02 00 00 00 00 00. */
    uint8_t bt_for_hash[6];
    if (memcmp(id->bt_mac, k_fallback_bt_mac, 6) == 0) {
        memset(bt_for_hash, 0, sizeof(bt_for_hash));
    } else {
        memcpy(bt_for_hash, id->bt_mac, sizeof(bt_for_hash));
    }

    char ascii_in[21];
    snprintf(ascii_in, sizeof(ascii_in),
             "%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X",
             (unsigned)id->model3[0], (unsigned)id->model3[1],
             (unsigned)id->model3[2], (unsigned)id->sub_model,
             (unsigned)bt_for_hash[0], (unsigned)bt_for_hash[1],
             (unsigned)bt_for_hash[2], (unsigned)bt_for_hash[3],
             (unsigned)bt_for_hash[4], (unsigned)bt_for_hash[5]);

    if (mbedtls_sha256((const unsigned char *)ascii_in, 20u, id->device_id_bin, 0) != 0) {
        return HICAR_ERR_CRYPTO;
    }

    bytes_to_upper_hex(id->device_id_bin, 32u, id->device_id_hex);
    snprintf(id->model_id_hex, sizeof(id->model_id_hex), "%02X%02X%02X%02X",
             (unsigned)id->model3[0], (unsigned)id->model3[1],
             (unsigned)id->model3[2], (unsigned)id->sub_model);
    snprintf(id->bt_mac_str, sizeof(id->bt_mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             (unsigned)id->bt_mac[0], (unsigned)id->bt_mac[1],
             (unsigned)id->bt_mac[2], (unsigned)id->bt_mac[3],
             (unsigned)id->bt_mac[4], (unsigned)id->bt_mac[5]);
    return HICAR_OK;
}

int hicar_identity_parse_mac(const char *str, uint8_t out_mac[6]) {
    if (!str || !out_mac) {
        return HICAR_ERR_INVAL;
    }
    char clean[13];
    size_t pos = 0u;
    for (size_t i = 0; str[i] != '\0'; i++) {
        char c = str[i];
        if (c == ':' || c == '-' || c == ' ') {
            continue;
        }
        if (pos >= 12u || hex_nibble(c) < 0) {
            return HICAR_ERR_INVAL;
        }
        clean[pos++] = c;
    }
    if (pos != 12u) {
        return HICAR_ERR_INVAL;
    }
    clean[12] = '\0';
    return parse_hex_exact(clean, out_mac, 6u);
}

int hicar_identity_generate_rotated_bt_mac(const uint8_t cur_mac[6],
                                           const uint8_t rand_bytes[6],
                                           uint8_t out_mac[6]) {
    if (!rand_bytes || !out_mac) {
        return HICAR_ERR_INVAL;
    }
    static const uint8_t k_zero[6] = { 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
    out_mac[0] = (uint8_t)((rand_bytes[0] & 0xFCu) | 0x02u); /* LAA unicast */
    memcpy(&out_mac[1], &rand_bytes[1], 5u);
    if (memcmp(out_mac, k_zero, 6u) == 0 || memcmp(out_mac, k_fallback_bt_mac, 6u) == 0) {
        out_mac[5] = 0x5Au;
    }
    if (cur_mac && memcmp(out_mac, cur_mac, 6u) == 0) {
        out_mac[5] ^= 0x5Au;
        if (memcmp(out_mac, k_fallback_bt_mac, 6u) == 0) {
            out_mac[4] ^= 0xA5u;
        }
    }
    return HICAR_OK;
}

int hicar_identity_init(hicar_identity_t *id,
                        const char *model_id_hex,
                        const uint8_t bt_mac[6],
                        const char *host_ip,
                        uint32_t nearby_port) {
    if (!id) {
        return HICAR_ERR_INVAL;
    }
    memset(id, 0, sizeof(*id));

    const char *mhex = (model_id_hex && model_id_hex[0] != '\0')
                           ? model_id_hex
                           : HICAR_DEFAULT_MODEL_ID;
    uint8_t model4[4];
    if (parse_hex_exact(mhex, model4, 4u) != HICAR_OK) {
        return HICAR_ERR_INVAL;
    }
    id->model3[0] = model4[0];
    id->model3[1] = model4[1];
    id->model3[2] = model4[2];
    id->sub_model = model4[3];

    if (bt_mac) {
        memcpy(id->bt_mac, bt_mac, 6u);
    } else {
        memcpy(id->bt_mac, k_fallback_bt_mac, 6u);
    }

    const char *ip = (host_ip && host_ip[0] != '\0') ? host_ip : HICAR_DEFAULT_NCM_IP;
    size_t ip_len = strlen(ip);
    if (ip_len == 0u || ip_len >= sizeof(id->host_ip)) {
        return HICAR_ERR_INVAL;
    }
    memcpy(id->host_ip, ip, ip_len + 1u);

    id->nearby_port = (nearby_port != 0u) ? nearby_port : HICAR_USB_DEFAULT_NEARBY_PORT;
    snprintf(id->short_name, sizeof(id->short_name), "%s", HICAR_DEFAULT_SHORT_NAME);
    id->tlv6_enc = 0u;

    return hicar_identity_derive_device_id(id);
}

int hicar_identity_init_defaults(hicar_identity_t *id) {
    return hicar_identity_init(id,
                               HICAR_DEFAULT_MODEL_ID,
                               k_fallback_bt_mac,
                               HICAR_DEFAULT_NCM_IP,
                               HICAR_USB_DEFAULT_NEARBY_PORT);
}

int hicar_identity_load_conf(hicar_identity_t *id, const char *conf_path) {
    if (!id || !conf_path || conf_path[0] == '\0') {
        return HICAR_ERR_INVAL;
    }
    FILE *fp = fopen(conf_path, "rb");
    if (!fp) {
        return HICAR_ERR_NOT_FOUND;
    }

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
        }
        char *p = trim_inplace(line);
        if (*p == '\0') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        char *key = trim_inplace(p);
        char *val = trim_inplace(eq + 1);
        if (*key == '\0' || *val == '\0') {
            continue;
        }

        if (strcmp(key, "model_id") == 0) {
            uint8_t m4[4];
            if (parse_hex_exact(val, m4, 4u) == HICAR_OK) {
                id->model3[0] = m4[0];
                id->model3[1] = m4[1];
                id->model3[2] = m4[2];
                id->sub_model = m4[3];
            } else {
                HICAR_LOGW(TAG, "identity.conf: ignoring invalid model_id='%s'", val);
            }
        } else if (strcmp(key, "bt_mac") == 0) {
            uint8_t mac[6];
            if (hicar_identity_parse_mac(val, mac) == HICAR_OK) {
                memcpy(id->bt_mac, mac, 6u);
            } else {
                HICAR_LOGW(TAG, "identity.conf: ignoring invalid bt_mac='%s'", val);
            }
        } else if (strcmp(key, "ncm_ip") == 0 || strcmp(key, "host_ip") == 0) {
            if (strlen(val) > 0u && strlen(val) < sizeof(id->host_ip)) {
                snprintf(id->host_ip, sizeof(id->host_ip), "%s", val);
            } else {
                HICAR_LOGW(TAG, "identity.conf: ignoring invalid ncm_ip='%s'", val);
            }
        } else if (strcmp(key, "nearby_port") == 0) {
            unsigned long port = strtoul(val, NULL, 10);
            if (port >= 1ul && port <= 65535ul) {
                id->nearby_port = (uint32_t)port;
            } else {
                HICAR_LOGW(TAG, "identity.conf: ignoring invalid nearby_port='%s'", val);
            }
        } else if (strcmp(key, "short_name") == 0) {
            snprintf(id->short_name, sizeof(id->short_name), "%s", val);
        } else if (strcmp(key, "tlv6_enc") == 0) {
            unsigned long enc = strtoul(val, NULL, 10);
            id->tlv6_enc = (enc != 0ul) ? 1u : 0u;
        }
    }
    fclose(fp);

    return hicar_identity_derive_device_id(id);
}

int hicar_carinfo_build(const hicar_identity_t *id, uint8_t out[HICAR_CARINFO_LEN]) {
    if (!id || !out) {
        return HICAR_ERR_INVAL;
    }
    /* Spec Section 1.3: host_ip MUST be strictly 14 ASCII bytes (no NUL, no space padding). */
    if (strlen(id->host_ip) != HICAR_CARINFO_IP_LEN) {
        HICAR_LOGE(TAG, "carInfo host_ip='%s' len=%zu (MUST be strictly 14 bytes!)",
                   id->host_ip, strlen(id->host_ip));
        return HICAR_ERR_INVAL;
    }

    size_t pos = 0u;
    /* 0..7: magic "hwnearby" */
    memcpy(out + pos, k_carinfo_magic, 8u);
    pos += 8u;
    /* 8..9: totalLen = 91 (u16le) */
    hicar_wr_le16(out + pos, (uint16_t)HICAR_CARINFO_LEN);
    pos += 2u;
    /* 10..18: fixed 9-byte header */
    memcpy(out + pos, k_carinfo_hdr9, 9u);
    pos += 9u;
    /* 19..23: TLV 0x01 (len 3) modelId[3] */
    out[pos++] = 0x01u;
    out[pos++] = 0x03u;
    memcpy(out + pos, id->model3, 3u);
    pos += 3u;
    /* 24..26: TLV 0x02 (len 1) subModelId */
    out[pos++] = 0x02u;
    out[pos++] = 0x01u;
    out[pos++] = id->sub_model;
    /* 27..60: TLV 0x03 (len 32) deviceId raw SHA-256 */
    out[pos++] = 0x03u;
    out[pos++] = 0x20u;
    memcpy(out + pos, id->device_id_bin, 32u);
    pos += 32u;
    /* 61..68: TLV 0x04 (len 6) btMac */
    out[pos++] = 0x04u;
    out[pos++] = 0x06u;
    memcpy(out + pos, id->bt_mac, 6u);
    pos += 6u;
    /* 69..84: TLV 0x06 (skip 0x05! len 14) hostIp ASCII */
    out[pos++] = 0x06u;
    out[pos++] = 0x0Eu;
    memcpy(out + pos, id->host_ip, HICAR_CARINFO_IP_LEN);
    pos += HICAR_CARINFO_IP_LEN;
    /* 85..90: TLV 0x07 (len 4) nearby_port (u32le) */
    out[pos++] = 0x07u;
    out[pos++] = 0x04u;
    hicar_wr_le32(out + pos, id->nearby_port);
    pos += 4u;

    return (pos == HICAR_CARINFO_LEN) ? HICAR_OK : HICAR_ERR_PROTO;
}

int hicar_carinfo_parse(const uint8_t in[HICAR_CARINFO_LEN], hicar_identity_t *out) {
    if (!in || !out) {
        return HICAR_ERR_INVAL;
    }
    if (memcmp(in, k_carinfo_magic, 8u) != 0) {
        return HICAR_ERR_PROTO;
    }
    if (hicar_rd_le16(in + 8u) != (uint16_t)HICAR_CARINFO_LEN) {
        return HICAR_ERR_PROTO;
    }
    if (memcmp(in + 10u, k_carinfo_hdr9, 9u) != 0) {
        return HICAR_ERR_PROTO;
    }

    hicar_identity_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    snprintf(tmp.short_name, sizeof(tmp.short_name), "%s", HICAR_DEFAULT_SHORT_NAME);

    uint8_t wire_devid[32];
    bool seen[8];
    memset(seen, 0, sizeof(seen));

    size_t pos = 19u;
    while (pos < HICAR_CARINFO_LEN) {
        if (pos + 2u > HICAR_CARINFO_LEN) {
            return HICAR_ERR_PROTO;
        }
        uint8_t tag = in[pos++];
        uint8_t len = in[pos++];
        if (pos + len > HICAR_CARINFO_LEN) {
            return HICAR_ERR_PROTO;
        }
        switch (tag) {
            case 0x01u:
                if (len != 3u) return HICAR_ERR_PROTO;
                memcpy(tmp.model3, in + pos, 3u);
                seen[1] = true;
                break;
            case 0x02u:
                if (len != 1u) return HICAR_ERR_PROTO;
                tmp.sub_model = in[pos];
                seen[2] = true;
                break;
            case 0x03u:
                if (len != 32u) return HICAR_ERR_PROTO;
                memcpy(wire_devid, in + pos, 32u);
                seen[3] = true;
                break;
            case 0x04u:
                if (len != 6u) return HICAR_ERR_PROTO;
                memcpy(tmp.bt_mac, in + pos, 6u);
                seen[4] = true;
                break;
            case 0x06u:
                if (len != HICAR_CARINFO_IP_LEN) return HICAR_ERR_PROTO;
                memcpy(tmp.host_ip, in + pos, HICAR_CARINFO_IP_LEN);
                tmp.host_ip[HICAR_CARINFO_IP_LEN] = '\0';
                seen[6] = true;
                break;
            case 0x07u:
                if (len != 4u) return HICAR_ERR_PROTO;
                tmp.nearby_port = hicar_rd_le32(in + pos);
                seen[7] = true;
                break;
            default:
                return HICAR_ERR_PROTO;
        }
        pos += len;
    }

    if (!seen[1] || !seen[2] || !seen[3] || !seen[4] || !seen[6] || !seen[7]) {
        return HICAR_ERR_PROTO;
    }
    int rc = hicar_identity_derive_device_id(&tmp);
    if (rc != HICAR_OK) {
        return rc;
    }
    if (memcmp(tmp.device_id_bin, wire_devid, 32u) != 0) {
        return HICAR_ERR_PROTO;
    }
    *out = tmp;
    return HICAR_OK;
}

/* ============================================================================
 * 3. Pure USB Classification & pfctl Rule Merge Helpers
 * ============================================================================ */

bool hicar_usb_is_hicar_vid(uint16_t vid) {
    /* Strictly ignore Apple CarPlay (0x05AC) and Realtek BT dongle (0x0BDA, owned by hicar_bt_dual) */
    if (vid == HICAR_USB_VID_APPLE || vid == HICAR_USB_VID_REALTEK) {
        return false;
    }
    return (vid == HICAR_USB_VID_HUAWEI || vid == HICAR_USB_VID_HONOR);
}

bool hicar_usb_has_ncm_interface(const uint8_t *classes,
                                 const uint8_t *subclasses,
                                 const uint8_t *protos,
                                 size_t count,
                                 int *out_comm_idx,
                                 int *out_data_idx) {
    (void)protos;
    if (out_comm_idx) *out_comm_idx = -1;
    if (out_data_idx) *out_data_idx = -1;
    if (!classes || !subclasses || count == 0u) {
        return false;
    }
    int comm = -1;
    int data = -1;
    for (size_t i = 0; i < count; i++) {
        if (comm < 0 &&
            classes[i] == HICAR_CDC_CLASS_COMM &&
            subclasses[i] == HICAR_CDC_SUBCLASS_NCM) {
            comm = (int)i;
        }
        if (data < 0 &&
            classes[i] == HICAR_CDC_CLASS_DATA &&
            subclasses[i] == 0x00u) {
            data = (int)i;
        }
    }
    if (out_comm_idx) *out_comm_idx = comm;
    if (out_data_idx) *out_data_idx = data;
    return (comm >= 0 && data >= 0);
}

bool hicar_usb_has_adb_interface(const uint8_t *classes,
                                 const uint8_t *subclasses,
                                 const uint8_t *protos,
                                 size_t count) {
    if (!classes || !subclasses || !protos || count == 0u) {
        return false;
    }
    for (size_t i = 0; i < count; i++) {
        if (classes[i] == HICAR_ADB_CLASS &&
            subclasses[i] == HICAR_ADB_SUBCLASS &&
            protos[i] == HICAR_ADB_PROTOCOL) {
            return true;
        }
    }
    return false;
}

static bool pf_line_is_filter_rule(const char *trimmed) {
    static const char *const k_filter_kw[] = {
        "pass ", "pass\t", "block ", "block\t", "block\0", "match ", "antispoof "
    };
    if (!trimmed || trimmed[0] == '\0' || trimmed[0] == '#') {
        return false;
    }
    if (strcmp(trimmed, "pass") == 0 || strcmp(trimmed, "block") == 0) {
        return true;
    }
    for (size_t i = 0; i < HICAR_ARRAY_LEN(k_filter_kw); i++) {
        size_t klen = strlen(k_filter_kw[i]);
        if (klen > 0u && strncmp(trimmed, k_filter_kw[i], klen) == 0) {
            return true;
        }
    }
    return false;
}

static int append_str(char *dst, size_t cap, size_t *pos, const char *s, size_t slen) {
    if (*pos + slen + 1u > cap) {
        return HICAR_ERR_OVERFLOW;
    }
    if (slen > 0u) {
        memcpy(dst + *pos, s, slen);
        *pos += slen;
    }
    dst[*pos] = '\0';
    return HICAR_OK;
}

int hicar_pfctl_merge_ncm_rule(const char *current_rules,
                               const char *iface,
                               const char *subnet_cidr,
                               char *out_buf,
                               size_t out_cap) {
    if (!iface || iface[0] == '\0' || !subnet_cidr || subnet_cidr[0] == '\0' ||
        !out_buf || out_cap < 64u) {
        return HICAR_ERR_INVAL;
    }

    char target_rule[256];
    int tr_n = snprintf(target_rule, sizeof(target_rule),
                        "pass in quick on %s inet from %s to (%s) keep state",
                        iface, subnet_cidr, iface);
    if (tr_n <= 0 || (size_t)tr_n >= sizeof(target_rule)) {
        return HICAR_ERR_OVERFLOW;
    }

    const char *src = current_rules ? current_rules : "";

    /* Pass 1: detect if exact rule already exists (idempotent check). */
    bool already_present = false;
    {
        const char *p = src;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0u && p[llen - 1u] == '\r') {
                llen--;
            }
            char line_copy[512];
            if (llen < sizeof(line_copy)) {
                memcpy(line_copy, p, llen);
                line_copy[llen] = '\0';
                char *tr = trim_inplace(line_copy);
                if (strcmp(tr, target_rule) == 0) {
                    already_present = true;
                    break;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    size_t out_pos = 0u;
    out_buf[0] = '\0';
    bool inserted = already_present;

    const char *p = src;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t raw_len = nl ? (size_t)(nl - p) : strlen(p);
        size_t llen = raw_len;
        if (llen > 0u && p[llen - 1u] == '\r') {
            llen--;
        }

        char line_copy[512];
        const char *trimmed = "";
        if (llen < sizeof(line_copy)) {
            memcpy(line_copy, p, llen);
            line_copy[llen] = '\0';
            trimmed = trim_inplace(line_copy);
        }

        /* Insert right before the first filter rule so PF ordering
         * (options -> scrub -> nat/rdr -> filter rules) stays 100% valid
         * AND our quick rule precedes any catch-all block rules, while
         * leaving all bcm2 SSH rules untouched! */
        if (!inserted && pf_line_is_filter_rule(trimmed)) {
            int rc = append_str(out_buf, out_cap, &out_pos, target_rule, (size_t)tr_n);
            if (rc != HICAR_OK) return rc;
            rc = append_str(out_buf, out_cap, &out_pos, "\n", 1u);
            if (rc != HICAR_OK) return rc;
            inserted = true;
        }

        int rc = append_str(out_buf, out_cap, &out_pos, p, llen);
        if (rc != HICAR_OK) return rc;
        rc = append_str(out_buf, out_cap, &out_pos, "\n", 1u);
        if (rc != HICAR_OK) return rc;

        if (!nl) break;
        p = nl + 1;
    }

    if (!inserted) {
        int rc = append_str(out_buf, out_cap, &out_pos, target_rule, (size_t)tr_n);
        if (rc != HICAR_OK) return rc;
        rc = append_str(out_buf, out_cap, &out_pos, "\n", 1u);
        if (rc != HICAR_OK) return rc;
    }

    return HICAR_OK;
}

int hicar_pfctl_remove_ncm_rule(const char *current_rules,
                                const char *iface,
                                char *out_buf,
                                size_t out_cap) {
    if (!iface || iface[0] == '\0' || !out_buf || out_cap < 16u) {
        return HICAR_ERR_INVAL;
    }
    char prefix[128];
    char suffix[64];
    snprintf(prefix, sizeof(prefix), "pass in quick on %s inet from ", iface);
    snprintf(suffix, sizeof(suffix), " to (%s) keep state", iface);
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);

    size_t out_pos = 0u;
    out_buf[0] = '\0';
    const char *p = current_rules ? current_rules : "";
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') {
            llen--;
        }
        bool match = false;
        char line_copy[512];
        if (llen < sizeof(line_copy)) {
            memcpy(line_copy, p, llen);
            line_copy[llen] = '\0';
            char *tr = trim_inplace(line_copy);
            size_t tlen = strlen(tr);
            if (tlen >= plen + slen &&
                strncmp(tr, prefix, plen) == 0 &&
                strcmp(tr + tlen - slen, suffix) == 0) {
                match = true;
            }
        }
        if (!match) {
            int rc = append_str(out_buf, out_cap, &out_pos, p, llen);
            if (rc != HICAR_OK) return rc;
            rc = append_str(out_buf, out_cap, &out_pos, "\n", 1u);
            if (rc != HICAR_OK) return rc;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return HICAR_OK;
}

static bool pf_line_is_macro_def(const char *tr) {
    if (!tr || !(isalpha((unsigned char)tr[0]) || tr[0] == '_')) {
        return false;
    }
    size_t i = 1u;
    while (tr[i] && (isalnum((unsigned char)tr[i]) || tr[i] == '_')) {
        i++;
    }
    while (tr[i] == ' ' || tr[i] == '\t') {
        i++;
    }
    return (tr[i] == '=');
}

static bool pf_line_starts_kw(const char *tr, const char *kw) {
    size_t klen = strlen(kw);
    if (!tr || strncmp(tr, kw, klen) != 0) {
        return false;
    }
    return (tr[klen] == ' ' || tr[klen] == '\t');
}

bool hicar_pfctl_is_stock_ncm_whitelist_active(const char *live_rules,
                                               const char *iface,
                                               uint32_t nearby_port) {
    if (!live_rules || !iface || strcmp(iface, "ncm0") != 0) {
        return false;
    }
    if (nearby_port < HICAR_PF_PORT_NEARBY_TCP || nearby_port > HICAR_PF_PORT_BIZ20_TCP) {
        return false;
    }

    bool has_in_tcp = false;
    bool has_out_all = false;
    const char *p = live_rules;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char line_copy[512];
        if (llen > 0u && llen < sizeof(line_copy)) {
            memcpy(line_copy, p, llen);
            line_copy[llen] = '\0';
            char *tr = trim_inplace(line_copy);
            if (strstr(tr, "pass in quick on ncm0") != NULL &&
                strstr(tr, "proto tcp") != NULL &&
                strstr(tr, "7200:7202") != NULL) {
                has_in_tcp = true;
            }
            if (strstr(tr, "pass out quick on ncm0") != NULL) {
                has_out_all = true;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return has_in_tcp && has_out_all;
}

int hicar_pfctl_strip_queue_clause(const char *line, char *out_buf, size_t out_cap) {
    if (!line || !out_buf || out_cap == 0u) {
        return HICAR_ERR_INVAL;
    }
    size_t len = strlen(line);
    size_t pos = 0u;
    bool in_quote = false;
    size_t i = 0u;

    while (i < len) {
        char c = line[i];
        if (c == '"') {
            in_quote = !in_quote;
            if (pos + 1u >= out_cap) return HICAR_ERR_OVERFLOW;
            out_buf[pos++] = c;
            i++;
            continue;
        }
        if (!in_quote &&
            i > 0u && isspace((unsigned char)line[i - 1u]) &&
            i + 5u <= len && strncmp(line + i, "queue", 5u) == 0 &&
            (i + 5u == len || line[i + 5u] == '(' || isspace((unsigned char)line[i + 5u]))) {
            size_t j = i + 5u;
            while (j < len && (line[j] == ' ' || line[j] == '\t')) {
                j++;
            }
            if (j < len && line[j] == '(') {
                j++;
                while (j < len && line[j] != ')') {
                    j++;
                }
                if (j < len && line[j] == ')') {
                    j++;
                }
                while (pos > 0u && (out_buf[pos - 1u] == ' ' || out_buf[pos - 1u] == '\t')) {
                    pos--;
                }
                if (j < len && !isspace((unsigned char)line[j]) && pos > 0u) {
                    if (pos + 1u >= out_cap) return HICAR_ERR_OVERFLOW;
                    out_buf[pos++] = ' ';
                }
                i = j;
                continue;
            } else if (j < len && (isalnum((unsigned char)line[j]) || line[j] == '_' || line[j] == '-')) {
                while (j < len && (isalnum((unsigned char)line[j]) || line[j] == '_' || line[j] == '-')) {
                    j++;
                }
                while (pos > 0u && (out_buf[pos - 1u] == ' ' || out_buf[pos - 1u] == '\t')) {
                    pos--;
                }
                if (j < len && !isspace((unsigned char)line[j]) && pos > 0u) {
                    if (pos + 1u >= out_cap) return HICAR_ERR_OVERFLOW;
                    out_buf[pos++] = ' ';
                }
                i = j;
                continue;
            }
        }
        if (pos + 1u >= out_cap) return HICAR_ERR_OVERFLOW;
        out_buf[pos++] = c;
        i++;
    }

    while (pos > 0u && (out_buf[pos - 1u] == ' ' || out_buf[pos - 1u] == '\t')) {
        pos--;
    }
    out_buf[pos] = '\0';
    return HICAR_OK;
}

typedef enum pf_etc_section {
    PF_ETC_MACROS = 0,
    PF_ETC_TABLES,
    PF_ETC_OPTIONS,
    PF_ETC_QUEUES
} pf_etc_section_t;

static int append_etc_pf_section(const char *etc_pf_conf, pf_etc_section_t sec,
                                 bool *io_saw_skip_lo0,
                                 char *out_buf, size_t out_cap, size_t *out_pos) {
    if (!etc_pf_conf) return HICAR_OK;
    const char *p = etc_pf_conf;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char copy[512];
        if (llen > 0u && llen < sizeof(copy)) {
            memcpy(copy, p, llen);
            copy[llen] = '\0';
            char *tr = trim_inplace(copy);
            if (tr[0] != '\0' && tr[0] != '#') {
                bool take = false;
                switch (sec) {
                    case PF_ETC_MACROS:
                        take = pf_line_is_macro_def(tr);
                        break;
                    case PF_ETC_TABLES:
                        take = pf_line_starts_kw(tr, "table");
                        break;
                    case PF_ETC_OPTIONS:
                        take = pf_line_starts_kw(tr, "set");
                        if (take && io_saw_skip_lo0 && strstr(tr, "skip") && strstr(tr, "lo0")) {
                            *io_saw_skip_lo0 = true;
                        }
                        break;
                    case PF_ETC_QUEUES:
                        take = pf_line_starts_kw(tr, "altq") || pf_line_starts_kw(tr, "queue");
                        break;
                }
                if (take) {
                    int rc = append_str(out_buf, out_cap, out_pos, tr, strlen(tr));
                    if (rc != HICAR_OK) return rc;
                    rc = append_str(out_buf, out_cap, out_pos, "\n", 1u);
                    if (rc != HICAR_OK) return rc;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return HICAR_OK;
}

int hicar_pfctl_build_atomic_conf(const char *etc_pf_conf,
                                  const char *live_r,
                                  const char *live_n,
                                  const char *iface,
                                  const char *subnet_cidr,
                                  bool with_queues,
                                  char *out_buf,
                                  size_t out_cap) {
    if (!iface || iface[0] == '\0' || !subnet_cidr || subnet_cidr[0] == '\0' ||
        !out_buf || out_cap < 256u) {
        return HICAR_ERR_INVAL;
    }

    char rule_out[160];
    char rule_in[256];
    int n_out = snprintf(rule_out, sizeof(rule_out), "pass out quick on %s all keep state", iface);
    int n_in  = snprintf(rule_in, sizeof(rule_in),
                         "pass in quick on %s inet from %s to (%s) keep state",
                         iface, subnet_cidr, iface);
    if (n_out <= 0 || (size_t)n_out >= sizeof(rule_out) ||
        n_in <= 0 || (size_t)n_in >= sizeof(rule_in)) {
        return HICAR_ERR_OVERFLOW;
    }

    size_t pos = 0u;
    out_buf[0] = '\0';
    bool saw_skip_lo0 = false;
    int rc;

    /* Strict OpenBSD/QNX PF section order:
     * 1. Macros -> 2. Tables -> 3. Options -> 4. Scrub -> 5. ALTQ/Queue -> 6. NAT/RDR -> 7. Filter */
    if (with_queues) {
        rc = append_etc_pf_section(etc_pf_conf, PF_ETC_MACROS, NULL, out_buf, out_cap, &pos);
        if (rc != HICAR_OK) return rc;
    }
    rc = append_etc_pf_section(etc_pf_conf, PF_ETC_TABLES, NULL, out_buf, out_cap, &pos);
    if (rc != HICAR_OK) return rc;
    rc = append_etc_pf_section(etc_pf_conf, PF_ETC_OPTIONS, &saw_skip_lo0, out_buf, out_cap, &pos);
    if (rc != HICAR_OK) return rc;
    if (!saw_skip_lo0) {
        static const char k_lo0[] = "set skip on lo0\n";
        rc = append_str(out_buf, out_cap, &pos, k_lo0, sizeof(k_lo0) - 1u);
        if (rc != HICAR_OK) return rc;
    }

    /* 4. Scrub lines from live_r */
    if (live_r) {
        const char *p = live_r;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0u && p[llen - 1u] == '\r') llen--;
            char copy[512];
            if (llen > 0u && llen < sizeof(copy)) {
                memcpy(copy, p, llen);
                copy[llen] = '\0';
                char *tr = trim_inplace(copy);
                if (pf_line_starts_kw(tr, "scrub")) {
                    rc = append_str(out_buf, out_cap, &pos, tr, strlen(tr));
                    if (rc != HICAR_OK) return rc;
                    rc = append_str(out_buf, out_cap, &pos, "\n", 1u);
                    if (rc != HICAR_OK) return rc;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    /* 5. Queueing: valid altq/queue definitions from /etc/pf.conf (NEVER pfctl -sq!) */
    if (with_queues) {
        rc = append_etc_pf_section(etc_pf_conf, PF_ETC_QUEUES, NULL, out_buf, out_cap, &pos);
        if (rc != HICAR_OK) return rc;
    }

    /* 6. Translation (NAT/RDR) from live_n */
    if (live_n) {
        const char *p = live_n;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0u && p[llen - 1u] == '\r') llen--;
            char copy[512];
            if (llen > 0u && llen < sizeof(copy)) {
                memcpy(copy, p, llen);
                copy[llen] = '\0';
                char *tr = trim_inplace(copy);
                if (tr[0] != '\0' && tr[0] != '#') {
                    rc = append_str(out_buf, out_cap, &pos, tr, strlen(tr));
                    if (rc != HICAR_OK) return rc;
                    rc = append_str(out_buf, out_cap, &pos, "\n", 1u);
                    if (rc != HICAR_OK) return rc;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    /* 7. Filter rules: prepend HiCar NCM rules, then preserve all live rules (including bcm2 SSH) */
    rc = append_str(out_buf, out_cap, &pos, rule_out, (size_t)n_out);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, &pos, "\n", 1u);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, &pos, rule_in, (size_t)n_in);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, &pos, "\n", 1u);
    if (rc != HICAR_OK) return rc;

    if (live_r) {
        const char *p = live_r;
        while (*p != '\0') {
            const char *nl = strchr(p, '\n');
            size_t llen = nl ? (size_t)(nl - p) : strlen(p);
            if (llen > 0u && p[llen - 1u] == '\r') llen--;
            char copy[512];
            char stripped[512];
            if (llen > 0u && llen < sizeof(copy)) {
                memcpy(copy, p, llen);
                copy[llen] = '\0';
                char *tr = trim_inplace(copy);
                if (tr[0] != '\0' && tr[0] != '#' && !pf_line_starts_kw(tr, "scrub") &&
                    strcmp(tr, rule_out) != 0 && strcmp(tr, rule_in) != 0) {
                    const char *emit = tr;
                    if (!with_queues) {
                        if (hicar_pfctl_strip_queue_clause(tr, stripped, sizeof(stripped)) == HICAR_OK) {
                            emit = stripped;
                        }
                    }
                    if (emit[0] != '\0') {
                        rc = append_str(out_buf, out_cap, &pos, emit, strlen(emit));
                        if (rc != HICAR_OK) return rc;
                        rc = append_str(out_buf, out_cap, &pos, "\n", 1u);
                        if (rc != HICAR_OK) return rc;
                    }
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    return HICAR_OK;
}

static void HICAR_UNUSED derive_subnet_cidr_24(const char *ip, char out[32]) {
    unsigned a = 192u, b = 168u, c = 66u, d = 150u;
    if (ip && sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
        snprintf(out, 32u, "%u.%u.%u.0/24", a & 0xFFu, b & 0xFFu, c & 0xFFu);
    } else {
        snprintf(out, 32u, "%s", HICAR_QNX_NCM_SUBNET_CIDR);
    }
}

/* ============================================================================
 * 4. Runtime Manager (QNX libusbdi.so.2 + Dynamic NCM Mount + pfctl)
 * ============================================================================ */

#ifdef _WIN32
typedef CRITICAL_SECTION   ncm_mutex_t;
static inline void ncm_mutex_init(ncm_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void ncm_mutex_destroy(ncm_mutex_t *m) { DeleteCriticalSection(m); }
static inline void ncm_mutex_lock(ncm_mutex_t *m)    { EnterCriticalSection(m); }
static inline void ncm_mutex_unlock(ncm_mutex_t *m)  { LeaveCriticalSection(m); }
#else
typedef pthread_mutex_t ncm_mutex_t;
static inline void ncm_mutex_init(ncm_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void ncm_mutex_destroy(ncm_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void ncm_mutex_lock(ncm_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void ncm_mutex_unlock(ncm_mutex_t *m)  { pthread_mutex_unlock(m); }
#endif

#if defined(__QNX__) || defined(__QNXNTO__)

#define HICAR_MAX_USB_IFACES 16u

typedef struct qnx_usb_dev_slot {
    bool     active;
    uint8_t  path;
    uint8_t  devno;
    uint16_t generation;
    uint16_t vid;
    uint16_t pid;
    uint32_t iface_count;
    usbd_device_instance_t ifaces[HICAR_MAX_USB_IFACES];
    bool     processed;
    bool     is_ncm;
    int      ncm_comm_iface;
    uint64_t seen_ms;
} qnx_usb_dev_slot_t;

#define HICAR_MAX_USB_SLOTS 16u

#endif /* __QNX__ || __QNXNTO__ */

struct hicar_usb_ncm {
    hicar_usb_ncm_config_t    cfg;
    hicar_usb_ncm_callbacks_t cbs;
    char usb_stack_path[128];
    char devnp_ncm_path[128];
    char devnp_usbnet_path[128];
    char ncm_iface[32];

    ncm_mutex_t lock;
    bool        running;
    bool        stopping;

    hicar_usb_ncm_stats_t stats;

#if defined(__QNX__) || defined(__QNXNTO__)
    struct usbd_connection *conn;
    pthread_t               worker_thread;
    bool                    worker_started;
    pthread_cond_t          cond;
    qnx_usb_dev_slot_t      slots[HICAR_MAX_USB_SLOTS];
    bool                    carinfo_sent_this_plug;
    uint64_t                carinfo_sent_ms;
    bool                    ncm_dev_active;
    uint8_t                 ncm_busnum;
    uint8_t                 ncm_devnum;
    uint16_t                ncm_gen;
    uint32_t                apple_count;
#endif
};

void hicar_usb_ncm_config_init(hicar_usb_ncm_config_t *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    (void)hicar_identity_init_defaults(&cfg->identity);
    cfg->usb_stack_path     = HICAR_QNX_USB_STACK_PATH;
    cfg->devnp_ncm_path     = HICAR_QNX_DEVNP_NCM_PATH;
    cfg->devnp_usbnet_path  = HICAR_QNX_DEVNP_USBNET_PATH;
    cfg->ncm_iface          = HICAR_QNX_NCM_IFACE;
    cfg->identity_conf_path = HICAR_DEFAULT_IDENTITY_CONF;
    cfg->carinfo_timeout_ms = 1500u;
    cfg->carinfo_retries    = 3u;
    cfg->reenum_timeout_ms  = 15000u;
    cfg->net_only           = false;
}

#if defined(__QNX__) || defined(__QNXNTO__)

static hicar_usb_ncm_t *g_qnx_ncm_inst = NULL;

static int qnx_run_shell_cmd(const char *cmd) {
    HICAR_LOGI(TAG, "exec: %s", cmd);
    int rc = system(cmd);
    if (rc == -1) {
        HICAR_LOGW(TAG, "system() failed errno=%d for: %s", errno, cmd);
        return HICAR_ERR_IO;
    }
    if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
        return HICAR_OK;
    }
    HICAR_LOGW(TAG, "cmd exit=%d for: %s", WIFEXITED(rc) ? WEXITSTATUS(rc) : rc, cmd);
    return HICAR_ERR_IO;
}

static bool qnx_iface_exists(const char *iface) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ifconfig %s >/dev/null 2>&1", iface);
    int rc = system(cmd);
    return (rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0);
}

static const char *qnx_pfctl_bin(void) {
    if (access("/mnt/app/armle/sbin/pfctl", X_OK) == 0) {
        return "/mnt/app/armle/sbin/pfctl";
    }
    return "pfctl";
}

static int qnx_read_cmd_via_tmp(const char *cmd, char *dst, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0u;
    if (!cmd || !dst || cap == 0u) return HICAR_ERR_INVAL;
    dst[0] = '\0';
    (void)unlink(HICAR_PF_LIVE_TMP_PATH);
    int st = system(cmd);
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        (void)unlink(HICAR_PF_LIVE_TMP_PATH);
        HICAR_LOGW(TAG, "pfctl read command failed (wait_st=%d exited=%d exit_code=%d): %s",
                   st,
                   (st != -1 && WIFEXITED(st)) ? 1 : 0,
                   (st != -1 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1,
                   cmd);
        return HICAR_ERR_IO;
    }
    size_t n = 0u;
    FILE *fp = fopen(HICAR_PF_LIVE_TMP_PATH, "rb");
    if (fp) {
        n = fread(dst, 1u, cap - 1u, fp);
        dst[n] = '\0';
        fclose(fp);
    }
    (void)unlink(HICAR_PF_LIVE_TMP_PATH);
    if (out_len) *out_len = n;
    return HICAR_OK;
}

static bool qnx_pf_text_has_rule(const char *txt) {
    if (!txt) return false;
    const char *p = txt;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') break;
        if (*p == '#') {
            while (*p != '\0' && *p != '\n') p++;
            continue;
        }
        return true;
    }
    return false;
}

static size_t qnx_read_file_to_buf(const char *path, char *dst, size_t cap) {
    if (!path || !dst || cap == 0u) return 0u;
    dst[0] = '\0';
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0u;
    size_t n = fread(dst, 1u, cap - 1u, fp);
    dst[n] = '\0';
    fclose(fp);
    return n;
}

static bool qnx_write_flat_file(const char *path, const char *data, size_t len) {
    if (!path || !data) return false;
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    size_t wr = fwrite(data, 1u, len, fp);
    fflush(fp);
    fclose(fp);
    return (wr == len);
}

static void qnx_log_pfctl_stderr(const char *stage, int with_q) {
    char err_buf[512];
    size_t n = qnx_read_file_to_buf(HICAR_PF_ERR_PATH, err_buf, sizeof(err_buf));
    for (size_t i = 0u; i < n; i++) {
        if (err_buf[i] == '\r' || err_buf[i] == '\n') {
            err_buf[i] = ' ';
        }
    }
    HICAR_LOGW(TAG, "pfctl %s failed (with_q=%d): %s",
               stage, with_q, (n > 0u) ? err_buf : "(no stderr)");
}

static int qnx_pfctl_apply_ncm_rule(const char *iface, const char *host_ip, uint32_t nearby_port) {
    char subnet[32];
    derive_subnet_cidr_24(host_ip, subnet);
    const char *pfctl = qnx_pfctl_bin();

    static const size_t k_live_r_cap = 65536u;
    static const size_t k_live_n_cap = 8192u;
    static const size_t k_etc_pf_cap = 32768u;
    static const size_t k_merged_cap = 98304u;

    char *live_r = (char *)malloc(k_live_r_cap);
    char *live_n = (char *)malloc(k_live_n_cap);
    char *etc_pf = (char *)malloc(k_etc_pf_cap);
    char *merged = (char *)malloc(k_merged_cap);
    if (!live_r || !live_n || !etc_pf || !merged) {
        free(live_r);
        free(live_n);
        free(etc_pf);
        free(merged);
        return HICAR_ERR_NOMEM;
    }
    live_r[0] = '\0';
    live_n[0] = '\0';
    etc_pf[0] = '\0';
    merged[0] = '\0';

    char dump_cmd[256];
    size_t live_r_len = 0u;
    snprintf(dump_cmd, sizeof(dump_cmd), "%s -sr >%s 2>/dev/null", pfctl, HICAR_PF_LIVE_TMP_PATH);
    int rrc = qnx_read_cmd_via_tmp(dump_cmd, live_r, k_live_r_cap, &live_r_len);
    if (rrc != HICAR_OK || live_r_len == 0u || !qnx_pf_text_has_rule(live_r)) {
        HICAR_LOGW(TAG, "pfctl -sr %s (rc=%d len=%zu) -> skipping pfctl -f to protect OEM rules",
                   (rrc != HICAR_OK) ? "failed" : "returned empty rules", rrc, live_r_len);
        free(live_r);
        free(live_n);
        free(etc_pf);
        free(merged);
        return HICAR_ERR_IO;
    }

    /* Fast, zero-risk path: when using default ncm0 + PF-whitelisted ports (7200..7202, 25010,
     * UDP 7203..7205) and live `pfctl -sr` confirms OEM whitelist rules are active, skip
     * intrusive `pfctl -f` reload completely (bcm2 SSH & ALTQ queues 100% untouched)! */
    if (hicar_pfctl_is_stock_ncm_whitelist_active(live_r, iface, nearby_port)) {
        HICAR_LOGI(TAG,
                   "pfctl: stock ncm0 PF whitelist active (TCP 7200:7202+25010, UDP 7203:7205) "
                   "covers nearby_port=%u -> skipping intrusive pfctl -f reload",
                   (unsigned)nearby_port);
        free(live_r);
        free(live_n);
        free(etc_pf);
        free(merged);
        return HICAR_OK;
    }

    snprintf(dump_cmd, sizeof(dump_cmd), "%s -sn >%s 2>/dev/null", pfctl, HICAR_PF_LIVE_TMP_PATH);
    int nrc = qnx_read_cmd_via_tmp(dump_cmd, live_n, k_live_n_cap, NULL);
    if (nrc != HICAR_OK) {
        HICAR_LOGW(TAG, "pfctl -sn failed (rc=%d) -> skipping pfctl -f to protect OEM NAT rules", nrc);
        free(live_r);
        free(live_n);
        free(etc_pf);
        free(merged);
        return nrc;
    }
    (void)qnx_read_file_to_buf("/etc/pf.conf", etc_pf, k_etc_pf_cap);

    int final_rc = HICAR_ERR_PROTO;
    for (int with_q = 1; with_q >= 0; with_q--) {
        int brc = hicar_pfctl_build_atomic_conf(etc_pf, live_r, live_n,
                                                iface, subnet, with_q != 0,
                                                merged, k_merged_cap);
        if (brc != HICAR_OK) {
            HICAR_LOGW(TAG, "pfctl build_atomic_conf failed (with_q=%d rc=%d)", with_q, brc);
            continue;
        }
        size_t mlen = strlen(merged);
        if (!qnx_write_flat_file(HICAR_PF_TMP_PATH, merged, mlen)) {
            HICAR_LOGE(TAG, "Cannot write %s errno=%d", HICAR_PF_TMP_PATH, errno);
            final_rc = HICAR_ERR_IO;
            break;
        }

        char cmd[256];
        (void)unlink(HICAR_PF_ERR_PATH);
        snprintf(cmd, sizeof(cmd), "%s -nf %s >/dev/null 2>%s",
                 pfctl, HICAR_PF_TMP_PATH, HICAR_PF_ERR_PATH);
        if (qnx_run_shell_cmd(cmd) != HICAR_OK) {
            qnx_log_pfctl_stderr("-nf", with_q);
            /* Preserve failed config sample in flat /tmp file (zero rename() on QNX /tmp RAMFS) */
            (void)qnx_write_flat_file(HICAR_PF_FAIL_PATH, merged, mlen);
            HICAR_LOGW(TAG, "Saved failed PF candidate to %s (%zu B); %s",
                       HICAR_PF_FAIL_PATH, mlen,
                       with_q ? "retrying without ALTQ/queue clauses" : "aborting to protect bcm2 SSH");
            (void)unlink(HICAR_PF_TMP_PATH);
            continue;
        }

        (void)unlink(HICAR_PF_ERR_PATH);
        snprintf(cmd, sizeof(cmd), "%s -f %s >/dev/null 2>%s",
                 pfctl, HICAR_PF_TMP_PATH, HICAR_PF_ERR_PATH);
        int arc = qnx_run_shell_cmd(cmd);
        (void)unlink(HICAR_PF_TMP_PATH);
        if (arc == HICAR_OK) {
            (void)unlink(HICAR_PF_ERR_PATH);
            (void)unlink(HICAR_PF_FAIL_PATH);
            HICAR_LOGI(TAG, "pfctl atomic merge OK (with_q=%d, tables+lo0+bcm2 preserved) on %s (%s)",
                       with_q, iface, subnet);
            final_rc = HICAR_OK;
            break;
        } else {
            qnx_log_pfctl_stderr("-f", with_q);
            (void)qnx_write_flat_file(HICAR_PF_FAIL_PATH, merged, mlen);
        }
    }

    if (final_rc != HICAR_OK) {
        HICAR_LOGE(TAG, "pfctl atomic apply failed on %s (sample kept at %s, err at %s)",
                   iface, HICAR_PF_FAIL_PATH, HICAR_PF_ERR_PATH);
    }

    free(live_r);
    free(live_n);
    free(etc_pf);
    free(merged);
    return final_rc;
}

static int qnx_send_carinfo_once(struct usbd_connection *conn,
                                 const qnx_usb_dev_slot_t *slot,
                                 const uint8_t carinfo[HICAR_CARINFO_LEN],
                                 uint32_t timeout_ms,
                                 bool *out_is_ncm,
                                 int *out_comm_iface,
                                 bool *out_adb_detected,
                                 int *out_xfer_len) {
    if (out_is_ncm) *out_is_ncm = false;
    if (out_comm_iface) *out_comm_iface = -1;
    if (out_adb_detected) *out_adb_detected = false;
    if (out_xfer_len) *out_xfer_len = -1;

    struct usbd_device *dev = NULL;
    usbd_device_instance_t attached_inst;
    memset(&attached_inst, 0, sizeof(attached_inst));

    for (uint32_t k = 0; k < slot->iface_count; k++) {
        usbd_device_instance_t try_inst = slot->ifaces[k];
        if (usbd_attach(conn, &try_inst, 0, &dev) == EOK && dev) {
            attached_inst = try_inst;
            break;
        }
        dev = NULL;
    }
    if (!dev) {
        HICAR_LOGW(TAG, "usbd_attach failed on %04X:%04X (bus=%u dev=%u)",
                   slot->vid, slot->pid, (unsigned)slot->path, (unsigned)slot->devno);
        return HICAR_ERR_IO;
    }

    struct usbd_desc_node *dev_node = NULL;
    usbd_device_descriptor_t *ddesc = usbd_device_descriptor(dev, &dev_node);
    if (!ddesc) {
        (void)usbd_detach(dev);
        return HICAR_ERR_IO;
    }

    uint8_t cls[32], sub[32], pro[32], ifnum[32];
    size_t nif = 0u;
    struct usbd_desc_node *cfg_node = NULL;
    uint8_t cfg_val = (uint8_t)(attached_inst.config ? attached_inst.config : 1u);
    usbd_configuration_descriptor_t *cdesc = usbd_configuration_descriptor(dev, cfg_val, &cfg_node);
    if (cdesc && cfg_node) {
        for (int i = 0; i < 64 && nif < 32u; i++) {
            struct usbd_desc_node *in = NULL;
            usbd_descriptors_t *id = usbd_parse_descriptors(dev, cfg_node, USB_DESC_INTERFACE, i, &in);
            if (!id) break;
            cls[nif]   = id->interface.bInterfaceClass;
            sub[nif]   = id->interface.bInterfaceSubClass;
            pro[nif]   = id->interface.bInterfaceProtocol;
            ifnum[nif] = id->interface.bInterfaceNumber;
            HICAR_LOGI(TAG, "USB %04X:%04X iface[%zu]: num=%u alt=%u %02X/%02X/%02X eps=%u",
                       slot->vid, slot->pid, nif,
                       (unsigned)id->interface.bInterfaceNumber,
                       (unsigned)id->interface.bAlternateSetting,
                       (unsigned)cls[nif], (unsigned)sub[nif], (unsigned)pro[nif],
                       (unsigned)id->interface.bNumEndpoints);
            nif++;
        }
    }

    int comm_idx = -1, data_idx = -1;
    bool is_ncm = hicar_usb_has_ncm_interface(cls, sub, pro, nif, &comm_idx, &data_idx);
    bool has_adb = hicar_usb_has_adb_interface(cls, sub, pro, nif);
    if (out_adb_detected) *out_adb_detected = has_adb;

    if (is_ncm) {
        if (out_is_ncm) *out_is_ncm = true;
        if (out_comm_iface && comm_idx >= 0) *out_comm_iface = (int)ifnum[comm_idx];
        /* MUST release usbd_attach placeholder BEFORE mounting devnp-ncm.so! */
        (void)usbd_detach(dev);
        return HICAR_OK;
    }

    if (has_adb) {
        HICAR_LOGW(TAG, "USB %04X:%04X has ADB interface (FF/42/01) - user should disable USB debugging; still attempting carInfo",
                   slot->vid, slot->pid);
    }

    /* P0-1 P2878 QNX 6.6 FIX: usbd_open_pipe(dev, desc, &ep0) MUST receive valid ddesc (not NULL)! */
    struct usbd_pipe *ep0 = NULL;
    uint8_t *dma = (uint8_t *)usbd_alloc(128u);
    if (!dma) {
        (void)usbd_detach(dev);
        return HICAR_ERR_NOMEM;
    }
    memcpy(dma, carinfo, HICAR_CARINFO_LEN);

    int orc = usbd_open_pipe(dev, (usbd_descriptors_t *)ddesc, &ep0);
    if (orc != EOK || !ep0) {
        HICAR_LOGE(TAG, "usbd_open_pipe(EP0) failed rc=%d on %04X:%04X", orc, slot->vid, slot->pid);
        usbd_free(dma);
        (void)usbd_detach(dev);
        return HICAR_ERR_IO;
    }

    struct usbd_urb *urb = usbd_alloc_urb(NULL);
    if (!urb) {
        (void)usbd_close_pipe(ep0);
        usbd_free(dma);
        (void)usbd_detach(dev);
        return HICAR_ERR_NOMEM;
    }

    uint16_t rtype = (uint16_t)(USB_TYPE_VENDOR | USB_RECIPIENT_DEVICE); /* 0x40 */
    uint32_t flags = URB_DIR_OUT | URB_SHORT_XFER_OK;
    int s_rc = usbd_setup_vendor(urb, flags,
                                 HICAR_USB_REQ_CARINFO, rtype,
                                 HICAR_USB_WVALUE_CARINFO, HICAR_USB_WINDEX_CARINFO,
                                 dma, HICAR_CARINFO_LEN);
    int res = HICAR_ERR_IO;
    if (s_rc == EOK) {
        int io_rc = usbd_io(urb, ep0, NULL, NULL, timeout_ms);
        uint32_t st = 0u, xlen = 0u;
        int st_rc = usbd_urb_status(urb, &st, &xlen);
        if (out_xfer_len) *out_xfer_len = (int)xlen;
        uint32_t urb_st = st & USBD_URB_STATUS_MASK;
        uint32_t usb_st = st & USBD_USB_STATUS_MASK;
        HICAR_LOGI(TAG, "carInfo 0x40/0x34/0/0xA0 (%uB) on %04X:%04X -> io_rc=%d st_rc=%d st=0x%08X xlen=%u",
                   (unsigned)HICAR_CARINFO_LEN, slot->vid, slot->pid,
                   io_rc, st_rc, (unsigned)st, (unsigned)xlen);
        if (io_rc == EOK && st_rc == EOK && urb_st == USBD_STATUS_CMP &&
            usb_st == 0u && xlen == HICAR_CARINFO_LEN) {
            res = HICAR_OK;
        }
    } else {
        HICAR_LOGE(TAG, "usbd_setup_vendor failed rc=%d", s_rc);
    }

    usbd_free_urb(urb);
    (void)usbd_close_pipe(ep0);
    usbd_free(dma);
    /* Spec Section 1.2: Immediately close USB handle after sending carInfo! */
    (void)usbd_detach(dev);
    return res;
}

static bool qnx_detect_new_usbnet_iface(hicar_usb_ncm_t *ctx,
                                        const char *const *cands,
                                        const bool *pre_exist,
                                        size_t cand_count) {
    if (qnx_iface_exists(ctx->ncm_iface)) {
        return true;
    }
    for (size_t k = 0u; k < cand_count; k++) {
        if (!pre_exist[k] && strcmp(cands[k], ctx->ncm_iface) != 0 && qnx_iface_exists(cands[k])) {
            HICAR_LOGI(TAG, "Detected new USB-NCM interface '%s' (switching from '%s')",
                       cands[k], ctx->ncm_iface);
            snprintf(ctx->ncm_iface, sizeof(ctx->ncm_iface), "%s", cands[k]);
            return true;
        }
    }
    return false;
}

static int qnx_mount_and_config_ncm(hicar_usb_ncm_t *ctx,
                                    uint8_t busnum, uint8_t devnum, int comm_iface,
                                    bool *out_used_fallback) {
    if (out_used_fallback) *out_used_fallback = false;

    /* Clean any stale interface before mounting */
    (void)hicar_usb_ncm_teardown_iface(ctx);

    /* Snapshot existing candidate interfaces so fallback never steals an existing en0 SSH dongle */
    static const char *const k_cands[] = { "ncm0", "ncm1", "usbnet0", "en0" };
    bool pre_exist[4] = { false, false, false, false };
    for (size_t k = 0u; k < HICAR_ARRAY_LEN(k_cands); k++) {
        pre_exist[k] = qnx_iface_exists(k_cands[k]);
    }
    bool stale_target_exists = qnx_iface_exists(ctx->ncm_iface);
    if (stale_target_exists) {
        HICAR_LOGW(TAG, "Interface '%s' still present after teardown (io-pkt non-clonable); "
                        "will re-mount or safely reuse after IP reconfiguration",
                   ctx->ncm_iface);
    }

    char cmd[320];
    snprintf(cmd, sizeof(cmd),
             "mount -T io-pkt -o path=%s,busnum=%u,devnum=%u,cache=3 %s >/dev/null 2>&1",
             ctx->usb_stack_path, (unsigned)busnum, (unsigned)devnum, ctx->devnp_ncm_path);
    int mrc = qnx_run_shell_cmd(cmd);
    bool up = false;
    if (mrc == HICAR_OK) {
        for (int i = 0; i < 20; i++) {
            if (qnx_detect_new_usbnet_iface(ctx, k_cands, pre_exist, HICAR_ARRAY_LEN(k_cands))) {
                up = true;
                break;
            }
            hicar_sleep_ms(100u);
        }
    } else if (stale_target_exists && qnx_iface_exists(ctx->ncm_iface)) {
        HICAR_LOGI(TAG, "devnp-ncm.so mount rc=%d with existing '%s'; reusing existing interface",
                   mrc, ctx->ncm_iface);
        up = true;
    }

    if (!up) {
        HICAR_LOGW(TAG, "devnp-ncm.so mount did not bring up %s; falling back to devnp-usbnet.so (iface=%d)",
                   ctx->ncm_iface, comm_iface >= 0 ? comm_iface : 0);
        int iface_arg = (comm_iface >= 0) ? comm_iface : 0;
        snprintf(cmd, sizeof(cmd),
                 "mount -T io-pkt -o path=%s,busnum=%u,devnum=%u,iface=%d,cache=3 %s >/dev/null 2>&1",
                 ctx->usb_stack_path, (unsigned)busnum, (unsigned)devnum,
                 iface_arg, ctx->devnp_usbnet_path);
        mrc = qnx_run_shell_cmd(cmd);
        if (mrc != HICAR_OK) {
            snprintf(cmd, sizeof(cmd),
                     "mount -T io-pkt -o path=%s,busnum=%u,devnum=%u,iface=%d,cache=3 /lib/dll/devnp-usbnet.so >/dev/null 2>&1",
                     ctx->usb_stack_path, (unsigned)busnum, (unsigned)devnum, iface_arg);
            mrc = qnx_run_shell_cmd(cmd);
        }
        if (mrc == HICAR_OK) {
            for (int i = 0; i < 20; i++) {
                if (qnx_detect_new_usbnet_iface(ctx, k_cands, pre_exist, HICAR_ARRAY_LEN(k_cands))) {
                    up = true;
                    break;
                }
                hicar_sleep_ms(100u);
            }
        }
        if (up && out_used_fallback) {
            *out_used_fallback = true;
        }
    }

    if (!up) {
        HICAR_LOGE(TAG, "Failed to mount CDC-NCM interface %s (bus=%u dev=%u)",
                   ctx->ncm_iface, (unsigned)busnum, (unsigned)devnum);
        return HICAR_ERR_IO;
    }

    snprintf(cmd, sizeof(cmd), "ifconfig %s %s/24 up >/dev/null 2>&1",
             ctx->ncm_iface, ctx->cfg.identity.host_ip);
    if (qnx_run_shell_cmd(cmd) != HICAR_OK) {
        HICAR_LOGE(TAG, "ifconfig %s %s/24 up failed", ctx->ncm_iface, ctx->cfg.identity.host_ip);
        return HICAR_ERR_IO;
    }

    int prc = qnx_pfctl_apply_ncm_rule(ctx->ncm_iface, ctx->cfg.identity.host_ip,
                                       ctx->cfg.identity.nearby_port);
    if (prc != HICAR_OK) {
        HICAR_LOGW(TAG, "pfctl merge returned %d (continuing - stock ncm0 whitelist covers 7200..7205/25010)", prc);
    }

    return HICAR_OK;
}

static void qnx_cb_insertion(struct usbd_connection *conn, usbd_device_instance_t *inst) {
    (void)conn;
    hicar_usb_ncm_t *ctx = g_qnx_ncm_inst;
    if (!ctx || !inst) {
        return;
    }
    uint16_t vid = (uint16_t)inst->ident.vendor;
    uint16_t pid = (uint16_t)inst->ident.device;

    /* STRICT CarPlay coexistence: NEVER call usbd_attach on Apple 0x05AC! */
    if (vid == HICAR_USB_VID_APPLE) {
        bool notify = false;
        ncm_mutex_lock(&ctx->lock);
        ctx->apple_count++;
        if (!ctx->stats.apple_present) {
            ctx->stats.apple_present = true;
            notify = true;
        }
        ncm_mutex_unlock(&ctx->lock);
        if (notify && ctx->cbs.on_apple_presence) {
            ctx->cbs.on_apple_presence(ctx->cbs.user, true);
        }
        return;
    }

    /* STRICT Realtek 0x0BDA coexistence: RTL8761B dual-mode BT dongle belongs to hicar_bt_dual */
    if (vid == HICAR_USB_VID_REALTEK) {
        return;
    }

    if (!hicar_usb_is_hicar_vid(vid)) {
        return;
    }

    ncm_mutex_lock(&ctx->lock);
    qnx_usb_dev_slot_t *slot = NULL;
    for (size_t i = 0; i < HICAR_MAX_USB_SLOTS; i++) {
        if (ctx->slots[i].active &&
            ctx->slots[i].path == inst->path &&
            ctx->slots[i].devno == inst->devno &&
            ctx->slots[i].generation == inst->generation) {
            slot = &ctx->slots[i];
            break;
        }
    }
    if (!slot) {
        for (size_t i = 0; i < HICAR_MAX_USB_SLOTS; i++) {
            if (!ctx->slots[i].active) {
                slot = &ctx->slots[i];
                memset(slot, 0, sizeof(*slot));
                slot->active         = true;
                slot->path           = inst->path;
                slot->devno          = inst->devno;
                slot->generation     = inst->generation;
                slot->vid            = vid;
                slot->pid            = pid;
                slot->ncm_comm_iface = -1;
                slot->seen_ms        = hicar_monotonic_ms();
                break;
            }
        }
    }
    if (slot && slot->iface_count < HICAR_MAX_USB_IFACES) {
        slot->ifaces[slot->iface_count++] = *inst;
    }
    ctx->stats.last_vid    = vid;
    ctx->stats.last_pid    = pid;
    ctx->stats.last_busnum = inst->path;
    ctx->stats.last_devnum = inst->devno;
    pthread_cond_broadcast(&ctx->cond);
    ncm_mutex_unlock(&ctx->lock);
}

static void qnx_cb_removal(struct usbd_connection *conn, usbd_device_instance_t *inst) {
    (void)conn;
    hicar_usb_ncm_t *ctx = g_qnx_ncm_inst;
    if (!ctx || !inst) {
        return;
    }
    uint16_t vid = (uint16_t)inst->ident.vendor;

    if (vid == HICAR_USB_VID_APPLE) {
        bool notify = false;
        ncm_mutex_lock(&ctx->lock);
        if (ctx->apple_count > 0u) {
            ctx->apple_count--;
        }
        if (ctx->apple_count == 0u && ctx->stats.apple_present) {
            ctx->stats.apple_present = false;
            notify = true;
        }
        ncm_mutex_unlock(&ctx->lock);
        if (notify && ctx->cbs.on_apple_presence) {
            ctx->cbs.on_apple_presence(ctx->cbs.user, false);
        }
        return;
    }

    /* STRICT Realtek 0x0BDA coexistence: RTL8761B dual-mode BT dongle belongs to hicar_bt_dual */
    if (vid == HICAR_USB_VID_REALTEK) {
        return;
    }

    if (!hicar_usb_is_hicar_vid(vid)) {
        return;
    }

    bool ncm_was_removed = false;
    ncm_mutex_lock(&ctx->lock);
    bool any_remaining_same_addr = false;
    for (size_t i = 0; i < HICAR_MAX_USB_SLOTS; i++) {
        if (ctx->slots[i].active &&
            ctx->slots[i].path == inst->path &&
            ctx->slots[i].devno == inst->devno) {
            if (ctx->slots[i].generation == inst->generation) {
                ctx->slots[i].active = false;
            } else {
                any_remaining_same_addr = true;
            }
        }
    }
    if (ctx->ncm_dev_active &&
        ctx->ncm_busnum == inst->path &&
        ctx->ncm_devnum == inst->devno &&
        (ctx->ncm_gen == inst->generation || !any_remaining_same_addr)) {
        ctx->ncm_dev_active         = false;
        ctx->stats.ncm_up           = false;
        ctx->stats.state            = HICAR_USB_NCM_IDLE;
        ctx->carinfo_sent_this_plug = false;
        ncm_was_removed             = true;
    }
    pthread_cond_broadcast(&ctx->cond);
    ncm_mutex_unlock(&ctx->lock);

    if (ncm_was_removed) {
        HICAR_LOGI(TAG, "Huawei/Honor NCM device removed (bus=%u dev=%u); tearing down %s",
                   (unsigned)inst->path, (unsigned)inst->devno, ctx->ncm_iface);
        (void)hicar_usb_ncm_teardown_iface(ctx);
        if (ctx->cbs.on_ncm_down) {
            ctx->cbs.on_ncm_down(ctx->cbs.user, ctx->ncm_iface);
        }
    }
}

static void *qnx_ncm_worker_fn(void *arg) {
    hicar_usb_ncm_t *ctx = (hicar_usb_ncm_t *)arg;
    uint8_t carinfo[HICAR_CARINFO_LEN];
    if (hicar_carinfo_build(&ctx->cfg.identity, carinfo) != HICAR_OK) {
        HICAR_LOGE(TAG, "Failed to build 91B carInfo in worker");
        return NULL;
    }

    while (1) {
        ncm_mutex_lock(&ctx->lock);
        if (ctx->stopping) {
            ncm_mutex_unlock(&ctx->lock);
            break;
        }

        /* Reset one-shot carInfo guard if re-enumeration timed out cleanly without NCM */
        if (ctx->carinfo_sent_this_plug && !ctx->ncm_dev_active) {
            uint64_t elapsed = hicar_monotonic_ms() - ctx->carinfo_sent_ms;
            if (elapsed > (uint64_t)ctx->cfg.reenum_timeout_ms) {
                HICAR_LOGW(TAG, "CDC-NCM re-enumeration timeout (%u ms); ready for next plug-in",
                           (unsigned)ctx->cfg.reenum_timeout_ms);
                ctx->carinfo_sent_this_plug = false;
                ctx->stats.state = HICAR_USB_NCM_IDLE;
            }
        }

        int work_idx = -1;
        qnx_usb_dev_slot_t snap;
        memset(&snap, 0, sizeof(snap));
        uint64_t now = hicar_monotonic_ms();
        for (size_t i = 0; i < HICAR_MAX_USB_SLOTS; i++) {
            if (ctx->slots[i].active && !ctx->slots[i].processed) {
                /* Small 150ms coalesce window so all interfaces of the device report in */
                if (now - ctx->slots[i].seen_ms >= 150u) {
                    work_idx = (int)i;
                    snap = ctx->slots[i];
                    ctx->slots[i].processed = true;
                    break;
                }
            }
        }

        if (work_idx < 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 150000000L;
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            (void)pthread_cond_timedwait(&ctx->cond, &ctx->lock, &ts);
            ncm_mutex_unlock(&ctx->lock);
            continue;
        }

        struct usbd_connection *conn = ctx->conn;
        bool already_sent = ctx->carinfo_sent_this_plug;
        hicar_identity_t cur_id = ctx->cfg.identity;
        ncm_mutex_unlock(&ctx->lock);

        if (!conn) {
            continue;
        }
        if (!already_sent) {
            if (hicar_carinfo_build(&cur_id, carinfo) != HICAR_OK) {
                HICAR_LOGE(TAG, "Failed to rebuild 91B carInfo in worker (deviceId=%.16s...)",
                           cur_id.device_id_hex);
                continue;
            }
        }

        /* Probe descriptors and either detect CDC-NCM or send 91B carInfo */
        bool is_ncm = false;
        int comm_iface = -1;
        bool has_adb = false;
        int xlen = -1;

        uint32_t max_tries = ctx->cfg.carinfo_retries ? ctx->cfg.carinfo_retries : 3u;
        int probe_rc = HICAR_ERR_IO;
        for (uint32_t attempt = 1u; attempt <= max_tries; attempt++) {
            if (already_sent) {
                /* Only inspect whether this re-enumerated device is CDC-NCM; NEVER resend carInfo */
                struct usbd_device *dev = NULL;
                usbd_device_instance_t attached_inst;
                memset(&attached_inst, 0, sizeof(attached_inst));
                for (uint32_t k = 0; k < snap.iface_count; k++) {
                    usbd_device_instance_t ti = snap.ifaces[k];
                    if (usbd_attach(conn, &ti, 0, &dev) == EOK && dev) {
                        attached_inst = ti;
                        break;
                    }
                    dev = NULL;
                }
                if (dev) {
                    uint8_t cls[32], sub[32], pro[32], ifnum[32];
                    size_t nif = 0u;
                    struct usbd_desc_node *cfg_node = NULL;
                    uint8_t cv = (uint8_t)(attached_inst.config ? attached_inst.config : 1u);
                    usbd_configuration_descriptor_t *cd = usbd_configuration_descriptor(dev, cv, &cfg_node);
                    if (cd && cfg_node) {
                        for (int j = 0; j < 64 && nif < 32u; j++) {
                            struct usbd_desc_node *in = NULL;
                            usbd_descriptors_t *id = usbd_parse_descriptors(dev, cfg_node, USB_DESC_INTERFACE, j, &in);
                            if (!id) break;
                            cls[nif]   = id->interface.bInterfaceClass;
                            sub[nif]   = id->interface.bInterfaceSubClass;
                            pro[nif]   = id->interface.bInterfaceProtocol;
                            ifnum[nif] = id->interface.bInterfaceNumber;
                            nif++;
                        }
                    }
                    int cidx = -1, didx = -1;
                    is_ncm = hicar_usb_has_ncm_interface(cls, sub, pro, nif, &cidx, &didx);
                    if (is_ncm && cidx >= 0) comm_iface = (int)ifnum[cidx];
                    (void)usbd_detach(dev);
                    probe_rc = HICAR_OK;
                }
                break;
            }

            probe_rc = qnx_send_carinfo_once(conn, &snap, carinfo,
                                             ctx->cfg.carinfo_timeout_ms,
                                             &is_ncm, &comm_iface, &has_adb, &xlen);
            if (has_adb) {
                ncm_mutex_lock(&ctx->lock);
                ctx->stats.adb_detected = true;
                ncm_mutex_unlock(&ctx->lock);
                if (ctx->cbs.on_adb_warning) {
                    ctx->cbs.on_adb_warning(ctx->cbs.user, snap.vid, snap.pid);
                }
            }
            if (is_ncm || probe_rc == HICAR_OK) {
                break;
            }
            if (attempt < max_tries) {
                hicar_sleep_ms(300u);
            }
        }

        if (is_ncm) {
            HICAR_LOGI(TAG, "CDC-NCM enumerated on %04X:%04X (bus=%u dev=%u comm_iface=%d)",
                       snap.vid, snap.pid, (unsigned)snap.path, (unsigned)snap.devno, comm_iface);
            bool used_fb = false;
            int mrc = qnx_mount_and_config_ncm(ctx, snap.path, snap.devno, comm_iface, &used_fb);
            if (mrc == HICAR_OK) {
                ncm_mutex_lock(&ctx->lock);
                ctx->ncm_dev_active         = true;
                ctx->ncm_busnum             = snap.path;
                ctx->ncm_devnum             = snap.devno;
                ctx->ncm_gen                = snap.generation;
                ctx->stats.ncm_up           = true;
                ctx->stats.state            = HICAR_USB_NCM_READY;
                ctx->stats.ncm_mount_count++;
                ctx->stats.pfctl_apply_count++;
                ctx->stats.used_usbnet_fallback = used_fb;
                if (used_fb) ctx->stats.usbnet_fallback_count++;
                ncm_mutex_unlock(&ctx->lock);

                if (ctx->cbs.on_ncm_ready) {
                    ctx->cbs.on_ncm_ready(ctx->cbs.user, ctx->ncm_iface,
                                          ctx->cfg.identity.host_ip,
                                          ctx->cfg.identity.nearby_port);
                }
            } else {
                ncm_mutex_lock(&ctx->lock);
                ctx->stats.state = HICAR_USB_NCM_ERROR;
                ncm_mutex_unlock(&ctx->lock);
            }
        } else if (!already_sent) {
            if (probe_rc == HICAR_OK) {
                HICAR_LOGI(TAG, "91B carInfo accepted by %04X:%04X! Waiting for CDC-NCM re-enumeration...",
                           snap.vid, snap.pid);
                ncm_mutex_lock(&ctx->lock);
                ctx->carinfo_sent_this_plug = true;
                ctx->carinfo_sent_ms        = hicar_monotonic_ms();
                ctx->stats.carinfo_sent_count++;
                ctx->stats.state            = HICAR_USB_NCM_WAIT_REENUM;
                ncm_mutex_unlock(&ctx->lock);
            } else {
                ncm_mutex_lock(&ctx->lock);
                ctx->stats.carinfo_fail_count++;
                ncm_mutex_unlock(&ctx->lock);
            }
        }
    }
    return NULL;
}

#endif /* __QNX__ || __QNXNTO__ */

hicar_usb_ncm_t *hicar_usb_ncm_create(const hicar_usb_ncm_config_t *cfg,
                                      const hicar_usb_ncm_callbacks_t *cbs) {
    hicar_usb_ncm_t *ctx = (hicar_usb_ncm_t *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        return NULL;
    }
    if (cfg) {
        ctx->cfg = *cfg;
    } else {
        hicar_usb_ncm_config_init(&ctx->cfg);
    }
    if (ctx->cfg.identity.device_id_hex[0] == '\0') {
        (void)hicar_identity_init_defaults(&ctx->cfg.identity);
    }
    if (ctx->cfg.identity_conf_path && ctx->cfg.identity_conf_path[0] != '\0') {
        int lrc = hicar_identity_load_conf(&ctx->cfg.identity, ctx->cfg.identity_conf_path);
        if (lrc == HICAR_OK) {
            HICAR_LOGI(TAG, "Loaded identity overrides from %s (model=%s ip=%s port=%u tlv6=%u)",
                       ctx->cfg.identity_conf_path, ctx->cfg.identity.model_id_hex,
                       ctx->cfg.identity.host_ip, (unsigned)ctx->cfg.identity.nearby_port,
                       (unsigned)ctx->cfg.identity.tlv6_enc);
        }
    }
    if (cbs) {
        ctx->cbs = *cbs;
    }
    snprintf(ctx->usb_stack_path, sizeof(ctx->usb_stack_path), "%s",
             ctx->cfg.usb_stack_path ? ctx->cfg.usb_stack_path : HICAR_QNX_USB_STACK_PATH);
    snprintf(ctx->devnp_ncm_path, sizeof(ctx->devnp_ncm_path), "%s",
             ctx->cfg.devnp_ncm_path ? ctx->cfg.devnp_ncm_path : HICAR_QNX_DEVNP_NCM_PATH);
    snprintf(ctx->devnp_usbnet_path, sizeof(ctx->devnp_usbnet_path), "%s",
             ctx->cfg.devnp_usbnet_path ? ctx->cfg.devnp_usbnet_path : HICAR_QNX_DEVNP_USBNET_PATH);
    snprintf(ctx->ncm_iface, sizeof(ctx->ncm_iface), "%s",
             ctx->cfg.ncm_iface ? ctx->cfg.ncm_iface : HICAR_QNX_NCM_IFACE);
    if (ctx->cfg.carinfo_timeout_ms == 0u) ctx->cfg.carinfo_timeout_ms = 1500u;
    if (ctx->cfg.carinfo_retries == 0u)    ctx->cfg.carinfo_retries    = 3u;
    if (ctx->cfg.reenum_timeout_ms == 0u)  ctx->cfg.reenum_timeout_ms  = 15000u;

    ncm_mutex_init(&ctx->lock);
#if defined(__QNX__) || defined(__QNXNTO__)
    pthread_cond_init(&ctx->cond, NULL);
#endif
    return ctx;
}

void hicar_usb_ncm_destroy(hicar_usb_ncm_t *ctx) {
    if (!ctx) {
        return;
    }
    hicar_usb_ncm_stop(ctx);
#if defined(__QNX__) || defined(__QNXNTO__)
    pthread_cond_destroy(&ctx->cond);
#endif
    ncm_mutex_destroy(&ctx->lock);
    free(ctx);
}

int hicar_usb_ncm_teardown_iface(hicar_usb_ncm_t *ctx) {
    if (!ctx) {
        return HICAR_ERR_INVAL;
    }
#if defined(__QNX__) || defined(__QNXNTO__)
    if (!ctx->cfg.net_only && qnx_iface_exists(ctx->ncm_iface)) {
        char cmd[256];
        if (ctx->cfg.identity.host_ip[0] != '\0') {
            snprintf(cmd, sizeof(cmd), "ifconfig %s delete %s >/dev/null 2>&1",
                     ctx->ncm_iface, ctx->cfg.identity.host_ip);
            (void)system(cmd);
        }
        snprintf(cmd, sizeof(cmd),
                 "ifconfig %s down >/dev/null 2>&1; ifconfig %s destroy >/dev/null 2>&1",
                 ctx->ncm_iface, ctx->ncm_iface);
        (void)system(cmd);
        bool still = qnx_iface_exists(ctx->ncm_iface);
        HICAR_LOGI(TAG, "teardown %s completed (still_exists=%d)",
                   ctx->ncm_iface, still ? 1 : 0);
    }
#endif
    ncm_mutex_lock(&ctx->lock);
    ctx->stats.ncm_up = false;
    ncm_mutex_unlock(&ctx->lock);
    return HICAR_OK;
}

int hicar_usb_ncm_start(hicar_usb_ncm_t *ctx) {
    if (!ctx) {
        return HICAR_ERR_INVAL;
    }
    if (ctx->running) {
        return HICAR_OK;
    }

    if (ctx->cfg.net_only) {
        ncm_mutex_lock(&ctx->lock);
        ctx->running      = true;
        ctx->stopping     = false;
        ctx->stats.ncm_up = true;
        ctx->stats.state  = HICAR_USB_NCM_READY;
        ncm_mutex_unlock(&ctx->lock);
        HICAR_LOGI(TAG, "USB/NCM running in net-only mode (%s:%u)",
                   ctx->cfg.identity.host_ip, (unsigned)ctx->cfg.identity.nearby_port);
        if (ctx->cbs.on_ncm_ready) {
            ctx->cbs.on_ncm_ready(ctx->cbs.user, "net-only",
                                  ctx->cfg.identity.host_ip,
                                  ctx->cfg.identity.nearby_port);
        }
        return HICAR_OK;
    }

#if defined(__QNX__) || defined(__QNXNTO__)
    /* Boot / crash-restart hygiene: clean any stale ncm0 left behind by a prior SIGKILL */
    if (qnx_iface_exists(ctx->ncm_iface)) {
        HICAR_LOGW(TAG, "Found stale '%s' at startup -> cleaning up before USB attach",
                   ctx->ncm_iface);
        (void)hicar_usb_ncm_teardown_iface(ctx);
    }

    static usbd_device_ident_t ident = {
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD,
        USBD_CONNECT_WILDCARD
    };
    static usbd_funcs_t funcs = {
        _USBDI_NFUNCS,
        qnx_cb_insertion,
        qnx_cb_removal,
        NULL
    };
    usbd_connect_parm_t parm;
    memset(&parm, 0, sizeof(parm));
    parm.path         = ctx->usb_stack_path;
    parm.vusb         = USB_VERSION;
    parm.vusbd        = USBD_VERSION;
    parm.flags        = 0;
    parm.ident        = &ident;
    parm.funcs        = &funcs;
    parm.connect_wait = USBD_CONNECT_WAIT;
    parm.evtprio      = 21;

    ncm_mutex_lock(&ctx->lock);
    ctx->stopping               = false;
    ctx->carinfo_sent_this_plug = false;
    ctx->ncm_dev_active         = false;
    ctx->apple_count            = 0u;
    memset(ctx->slots, 0, sizeof(ctx->slots));
    ncm_mutex_unlock(&ctx->lock);

    g_qnx_ncm_inst = ctx;
    int rc = usbd_connect(&parm, &ctx->conn);
    if (rc != EOK || !ctx->conn) {
        g_qnx_ncm_inst = NULL;
        HICAR_LOGE(TAG, "usbd_connect(%s) failed rc=%d", ctx->usb_stack_path, rc);
        return HICAR_ERR_IO;
    }

    int trc = pthread_create(&ctx->worker_thread, NULL, qnx_ncm_worker_fn, ctx);
    if (trc != 0) {
        (void)usbd_disconnect(ctx->conn);
        ctx->conn = NULL;
        g_qnx_ncm_inst = NULL;
        HICAR_LOGE(TAG, "pthread_create(ncm_worker) failed rc=%d", trc);
        return HICAR_ERR_IO;
    }
    ctx->worker_started = true;
    ctx->running = true;
    HICAR_LOGI(TAG, "Connected to QNX %s (watching Huawei 0x12D1 / Honor 0x339B, passive on Apple 0x05AC)",
               ctx->usb_stack_path);
    return HICAR_OK;
#else
    /* Non-QNX host build without net_only: succeed in simulated idle state */
    ncm_mutex_lock(&ctx->lock);
    ctx->running     = true;
    ctx->stopping    = false;
    ctx->stats.state = HICAR_USB_NCM_IDLE;
    ncm_mutex_unlock(&ctx->lock);
    HICAR_LOGI(TAG, "USB/NCM started in host simulation mode (use net_only=true for TCP loopback)");
    return HICAR_OK;
#endif
}

void hicar_usb_ncm_stop(hicar_usb_ncm_t *ctx) {
    if (!ctx || !ctx->running) {
        return;
    }
    ncm_mutex_lock(&ctx->lock);
    ctx->stopping = true;
#if defined(__QNX__) || defined(__QNXNTO__)
    pthread_cond_broadcast(&ctx->cond);
#endif
    ncm_mutex_unlock(&ctx->lock);

#if defined(__QNX__) || defined(__QNXNTO__)
    if (ctx->worker_started) {
        (void)pthread_join(ctx->worker_thread, NULL);
        ctx->worker_started = false;
    }
    if (ctx->conn) {
        (void)usbd_disconnect(ctx->conn);
        ctx->conn = NULL;
    }
    if (g_qnx_ncm_inst == ctx) {
        g_qnx_ncm_inst = NULL;
    }
    if (!ctx->cfg.net_only) {
        (void)hicar_usb_ncm_teardown_iface(ctx);
    }
#endif

    ncm_mutex_lock(&ctx->lock);
    ctx->running      = false;
    ctx->stats.ncm_up = false;
    ctx->stats.state  = HICAR_USB_NCM_IDLE;
    ncm_mutex_unlock(&ctx->lock);
}

bool hicar_usb_ncm_is_ready(const hicar_usb_ncm_t *ctx) {
    if (!ctx) return false;
    return ctx->stats.ncm_up;
}

bool hicar_usb_ncm_is_apple_present(const hicar_usb_ncm_t *ctx) {
    if (!ctx) return false;
    return ctx->stats.apple_present;
}

void hicar_usb_ncm_get_stats(const hicar_usb_ncm_t *ctx, hicar_usb_ncm_stats_t *out) {
    if (!ctx || !out) return;
    *out = ctx->stats;
}

const hicar_identity_t *hicar_usb_ncm_get_identity(const hicar_usb_ncm_t *ctx) {
    if (!ctx) return NULL;
    return &ctx->cfg.identity;
}

int hicar_usb_ncm_set_identity(hicar_usb_ncm_t *ctx, const hicar_identity_t *id) {
    if (!ctx || !id || id->device_id_hex[0] == '\0') {
        return HICAR_ERR_INVAL;
    }
    ncm_mutex_lock(&ctx->lock);
    ctx->cfg.identity = *id;
    ncm_mutex_unlock(&ctx->lock);
    return HICAR_OK;
}

/* ============================================================================
 * 5. Stage 0 Real-Car Probe (`touareg_hicard --probe`)
 * ============================================================================ */

typedef struct probe_nb_ctx {
    hicar_probe_result_t *res;
    bool                  handshake_done;
} probe_nb_ctx_t;

static void probe_on_handshake(void *user, const hicar_nearby_handshake_req_t *peer, const char *phone_ip) {
    probe_nb_ctx_t *p = (probe_nb_ctx_t *)user;
    if (!p || !p->res) return;
    p->handshake_done = true;
    p->res->phone_connected     = true;
    p->res->nearby_first_pkt_ok = true;
    if (phone_ip) {
        snprintf(p->res->phone_ip, sizeof(p->res->phone_ip), "%s", phone_ip);
    }
    HICAR_LOGI(TAG, "[PROBE] Nearby handshake OK from %s (peerVer=%u peerEnc=%u)",
               phone_ip ? phone_ip : "?",
               peer ? (unsigned)peer->peer_ver : 0u,
               peer ? (unsigned)peer->peer_enc : 0u);
}

int hicar_usb_ncm_run_probe(const hicar_usb_ncm_config_t *cfg,
                            uint32_t wait_timeout_ms,
                            hicar_probe_result_t *out_res) {
    hicar_probe_result_t local_res;
    memset(&local_res, 0, sizeof(local_res));

    hicar_usb_ncm_config_t eff_cfg;
    if (cfg) {
        eff_cfg = *cfg;
    } else {
        hicar_usb_ncm_config_init(&eff_cfg);
    }

    if (wait_timeout_ms == 0u) {
        wait_timeout_ms = 25000u;
    }

    hicar_usb_ncm_t *ncm = hicar_usb_ncm_create(&eff_cfg, NULL);
    if (!ncm) {
        if (out_res) *out_res = local_res;
        return HICAR_ERR_NOMEM;
    }

    const hicar_identity_t *id = hicar_usb_ncm_get_identity(ncm);
    uint8_t carinfo[HICAR_CARINFO_LEN];
    int crc = hicar_carinfo_build(id, carinfo);
    printf("================ touareg-hicar Stage 0 Probe ================\n");
    printf("  Model ID    : %s\n", id->model_id_hex);
    printf("  BT MAC      : %s\n", id->bt_mac_str);
    printf("  Device ID   : %s\n", id->device_id_hex);
    printf("  Host IP:Port: %s:%u (tlv6_enc=%u)\n",
           id->host_ip, (unsigned)id->nearby_port, (unsigned)id->tlv6_enc);
    if (crc == HICAR_OK) {
        hicar_log_hexdump(HICAR_LOG_INFO, TAG, "carInfo(91B)", carinfo, sizeof(carinfo));
    } else {
        printf("  [WARN] carInfo build failed rc=%d (host_ip must be 14B for USB)\n", crc);
    }

    /* Spec Section 1.5: ALWAYS bind+listen Nearby TCP BEFORE NCM mounts and answers ARP! */
    probe_nb_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.res = &local_res;

    hicar_nearby_callbacks_t ncbs;
    memset(&ncbs, 0, sizeof(ncbs));
    ncbs.on_handshake_done = probe_on_handshake;
    ncbs.user              = &pctx;

    hicar_nearby_t *nb = hicar_nearby_create(id, &ncbs);
    if (!nb) {
        hicar_usb_ncm_destroy(ncm);
        if (out_res) *out_res = local_res;
        return HICAR_ERR_NOMEM;
    }

    const char *bind_ip = eff_cfg.net_only ? id->host_ip : "0.0.0.0";
    uint16_t bound_port = 0u;
    int lrc = hicar_nearby_listen(nb, bind_ip, (uint16_t)id->nearby_port, &bound_port);
    if (lrc == HICAR_OK) {
        local_res.tcp_listening = true;
        printf("  [OK] Nearby TCP listening on %s:%u\n", bind_ip, (unsigned)bound_port);
    } else {
        printf("  [FAIL] Nearby TCP listen(%s:%u) rc=%d\n", bind_ip, (unsigned)id->nearby_port, lrc);
    }

    int src = hicar_usb_ncm_start(ncm);
    if (src == HICAR_OK) {
        local_res.usb_connected = true;
        printf("  [OK] USB/NCM manager started; waiting up to %u ms for phone...\n",
               (unsigned)wait_timeout_ms);
    } else {
        printf("  [FAIL] USB/NCM manager start rc=%d\n", src);
    }

    uint64_t deadline = hicar_monotonic_ms() + (uint64_t)wait_timeout_ms;
    while (hicar_monotonic_ms() < deadline) {
        (void)hicar_nearby_poll(nb, 100);
        if (pctx.handshake_done) {
            break;
        }
        hicar_usb_ncm_stats_t st;
        hicar_usb_ncm_get_stats(ncm, &st);
        if (st.last_vid != 0u) {
            local_res.huawei_found = true;
            local_res.vid          = st.last_vid;
            local_res.pid          = st.last_pid;
            local_res.busnum       = st.last_busnum;
            local_res.devnum       = st.last_devnum;
        }
        local_res.adb_detected         = st.adb_detected;
        local_res.carinfo_sent         = (st.carinfo_sent_count > 0u);
        local_res.carinfo_xfer_len     = local_res.carinfo_sent ? (int)HICAR_CARINFO_LEN : 0;
        local_res.ncm_enumerated       = st.ncm_up || (st.ncm_mount_count > 0u);
        local_res.ncm_mounted          = st.ncm_up;
        local_res.used_usbnet_fallback = st.used_usbnet_fallback;
        local_res.ip_configured        = st.ncm_up;
        local_res.pfctl_ok             = (st.pfctl_apply_count > 0u) || eff_cfg.net_only;
    }

    printf("---------------- Stage 0 Probe Summary ----------------\n");
    printf("  USB Stack   : %s\n", local_res.usb_connected ? "OK" : "FAIL");
    printf("  Phone Found : %s (%04X:%04X bus=%u dev=%u adb=%d)\n",
           local_res.huawei_found ? "YES" : "NO",
           local_res.vid, local_res.pid,
           (unsigned)local_res.busnum, (unsigned)local_res.devnum,
           local_res.adb_detected ? 1 : 0);
    printf("  91B carInfo : %s (xfer=%d)\n",
           local_res.carinfo_sent ? "SENT" : "NOT_SENT", local_res.carinfo_xfer_len);
    printf("  CDC-NCM Up  : %s (usbnet_fallback=%d, pfctl=%d)\n",
           local_res.ncm_mounted ? "UP" : "DOWN",
           local_res.used_usbnet_fallback ? 1 : 0,
           local_res.pfctl_ok ? 1 : 0);
    printf("  Nearby TCP  : listen=%d phone_conn=%d handshake=%d phone_ip=%s\n",
           local_res.tcp_listening ? 1 : 0,
           local_res.phone_connected ? 1 : 0,
           local_res.nearby_first_pkt_ok ? 1 : 0,
           local_res.phone_ip[0] ? local_res.phone_ip : "-");
    printf("=============================================================\n");

    hicar_nearby_destroy(nb);
    hicar_usb_ncm_destroy(ncm);

    if (out_res) {
        *out_res = local_res;
    }
    return local_res.nearby_first_pkt_ok ? HICAR_OK : HICAR_ERR_TIMEOUT;
}
