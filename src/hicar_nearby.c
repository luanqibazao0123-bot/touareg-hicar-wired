/**
 * @file hicar_nearby.c
 * @brief Huawei HiCar Nearby Control Channel (Wired Ch6 + Wireless Ch2 BT RFCOMM + Ch3 Wi-Fi TCP).
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET hicar_sock_t;
#define HICAR_INVALID_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int hicar_sock_t;
#define HICAR_INVALID_SOCK (-1)
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hicar_nearby.h"

#define TAG "NEARBY"

const uint8_t HICAR_NEARBY_UUID_FE35[16] = {
    0x00u, 0x00u, 0xFEu, 0x35u, 0x00u, 0x00u, 0x10u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x80u, 0x5Fu, 0x9Bu, 0x34u, 0xFBu
};

const uint8_t HICAR_NEARBY_UUID_FE36[16] = {
    0x00u, 0x00u, 0xFEu, 0x36u, 0x00u, 0x00u, 0x10u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x80u, 0x5Fu, 0x9Bu, 0x34u, 0xFBu
};

static const int k_channels_5g[9] = { 36, 40, 44, 48, 149, 153, 157, 161, 165 };

/* ============================================================================
 * 1. Cross-Platform Socket & Channel/MAC/IPv4 Helpers
 * ============================================================================ */

static void nb_sock_init_once(void) {
#ifdef _WIN32
    static bool wsa_ok = false;
    if (!wsa_ok) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            wsa_ok = true;
        }
    }
#endif
}

static void nb_sock_close(hicar_sock_t *s) {
    if (!s || *s == HICAR_INVALID_SOCK) {
        return;
    }
#ifdef _WIN32
    closesocket(*s);
#else
    close(*s);
#endif
    *s = HICAR_INVALID_SOCK;
}

static void nb_sock_set_nonblock(hicar_sock_t s) {
#ifdef _WIN32
    u_long nb = 1ul;
    (void)ioctlsocket(s, FIONBIO, &nb);
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(s, F_SETFL, fl | O_NONBLOCK);
    }
#endif
}

static int nb_sock_send_all(hicar_sock_t s, const uint8_t *data, size_t len) {
    if (s == HICAR_INVALID_SOCK) {
        return HICAR_ERR_IO;
    }
    size_t sent = 0u;
    int retries = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(s, (const char *)(data + sent), (int)(len - sent), 0);
        if (n > 0) {
            sent += (size_t)n;
            retries = 0;
            continue;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK && retries < 200) {
            retries++;
            hicar_sleep_ms(5u);
            continue;
        }
        return HICAR_ERR_IO;
#else
        ssize_t n = send(s, data + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            retries = 0;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && retries < 200) {
            retries++;
            hicar_sleep_ms(5u);
            continue;
        }
        return HICAR_ERR_IO;
#endif
    }
    return HICAR_OK;
}

static int nb_freq_to_channel(uint32_t freq_mhz) {
    if (freq_mhz == 2484u) return 14;
    if (freq_mhz >= 2412u && freq_mhz <= 2472u && ((freq_mhz - 2407u) % 5u) == 0u) {
        return (int)((freq_mhz - 2407u) / 5u);
    }
    if (freq_mhz >= 5160u && freq_mhz <= 5885u && (freq_mhz % 5u) == 0u) {
        return (int)((freq_mhz - 5000u) / 5u);
    }
    return 0;
}

static bool nb_is_2g_freq(uint32_t freq_mhz) {
    return (freq_mhz >= 2412u && freq_mhz <= 2484u && nb_freq_to_channel(freq_mhz) > 0);
}

static bool nb_is_5g_freq(uint32_t freq_mhz) {
    return (freq_mhz >= 5160u && freq_mhz <= 5885u && nb_freq_to_channel(freq_mhz) > 0);
}

static bool nb_is_canonical_ipv4(const char *s) {
    if (!s || s[0] == '\0') return false;
    int parts = 0;
    const char *p = s;
    while (parts < 4) {
        if (!isdigit((unsigned char)*p)) return false;
        /* Reject leading zeroes like "02" */
        if (*p == '0' && isdigit((unsigned char)p[1])) return false;
        unsigned val = 0u;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            if (++digits > 3) return false;
            val = val * 10u + (unsigned)(*p - '0');
            p++;
        }
        if (val > 255u) return false;
        parts++;
        if (parts < 4) {
            if (*p != '.') return false;
            p++;
        }
    }
    return (*p == '\0');
}

static bool nb_normalize_colon_mac_lower(const char *in, size_t in_len, char out[18]) {
    if (!in || in_len != 17u || !out) return false;
    for (int i = 0; i < 6; i++) {
        char c0 = in[i * 3];
        char c1 = in[i * 3 + 1];
        if (!isxdigit((unsigned char)c0) || !isxdigit((unsigned char)c1)) return false;
        if (i < 5 && in[i * 3 + 2] != ':') return false;
        out[i * 3]     = (char)tolower((unsigned char)c0);
        out[i * 3 + 1] = (char)tolower((unsigned char)c1);
        if (i < 5) out[i * 3 + 2] = ':';
    }
    out[17] = '\0';
    return true;
}

static bool nb_is_valid_wpa2_passphrase(const char *psk) {
    if (!psk) return false;
    size_t len = strlen(psk);
    if (strstr(psk, "##") != NULL) return false;
    if (len >= 8u && len <= 63u) {
        for (size_t i = 0u; i < len; i++) {
            unsigned char c = (unsigned char)psk[i];
            if (c < 0x20u || c > 0x7Eu) return false;
        }
        return true;
    }
    if (len == 64u) {
        for (size_t i = 0u; i < len; i++) {
            if (!isxdigit((unsigned char)psk[i])) return false;
        }
        return true;
    }
    return false;
}

/* ============================================================================
 * 2. EA Varint & CRC-16/ARC (Spec Sections 2.1 & 2.2)
 * ============================================================================ */

int hicar_ea_encode(uint32_t value, uint8_t out[4]) {
    if (!out || value > 0x0FFFFFFFu) {
        return -1;
    }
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

int hicar_ea_decode(const uint8_t *buf, size_t len, uint32_t *out_val) {
    if (!buf || !out_val) {
        return -1;
    }
    uint32_t v = 0u;
    size_t max_n = (len < 4u) ? len : 4u;
    for (size_t i = 0; i < max_n; i++) {
        v |= (uint32_t)(buf[i] & 0x7Fu) << (7u * (unsigned)i);
        if ((buf[i] & 0x80u) != 0u) {
            *out_val = v;
            return (int)(i + 1u);
        }
    }
    return (len >= 4u) ? -1 : 0;
}

/* Extended 63-bit EA varint (up to 9 bytes) used for Wi-Fi capability bitmaps (DataChannel.kt) */
static int nb_ea63_decode(const uint8_t *buf, size_t len, uint64_t *out_val) {
    if (!buf || !out_val) return -1;
    uint64_t v = 0u;
    size_t max_n = (len < 9u) ? len : 9u;
    for (size_t i = 0u; i < max_n; i++) {
        v |= (uint64_t)(buf[i] & 0x7Fu) << (7u * (unsigned)i);
        if ((buf[i] & 0x80u) != 0u) {
            *out_val = v;
            return (int)(i + 1u);
        }
    }
    return -1;
}

uint16_t hicar_crc16_arc(const uint8_t *data, size_t len) {
    uint16_t crc = 0x0000u;
    if (!data) {
        return crc;
    }
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)data[i];
        for (int bit = 0; bit < 8; bit++) {
            if ((crc & 1u) != 0u) {
                crc = (uint16_t)((crc >> 1) ^ HICAR_CRC16_ARC_POLY_REF);
            } else {
                crc = (uint16_t)(crc >> 1);
            }
        }
    }
    return crc;
}

/* ============================================================================
 * 3. EA-TLV & 0x7F Frame Codec (Spec Section 2.3)
 * ============================================================================ */

int hicar_nearby_tlv_append(uint8_t *buf, size_t cap, size_t *pos,
                            uint32_t tag, const uint8_t *val, uint32_t len) {
    if (!buf || !pos || (len > 0u && !val)) {
        return HICAR_ERR_INVAL;
    }
    uint8_t ea_tag[4], ea_len[4];
    int nt = hicar_ea_encode(tag, ea_tag);
    int nl = hicar_ea_encode(len, ea_len);
    if (nt < 0 || nl < 0) {
        return HICAR_ERR_INVAL;
    }
    size_t need = (size_t)nt + (size_t)nl + (size_t)len;
    if (*pos + need > cap) {
        return HICAR_ERR_OVERFLOW;
    }
    memcpy(buf + *pos, ea_tag, (size_t)nt);
    *pos += (size_t)nt;
    memcpy(buf + *pos, ea_len, (size_t)nl);
    *pos += (size_t)nl;
    if (len > 0u) {
        memcpy(buf + *pos, val, (size_t)len);
        *pos += (size_t)len;
    }
    return HICAR_OK;
}

int hicar_nearby_tlv_next(const uint8_t *buf, size_t len, size_t *pos,
                          hicar_nearby_tlv_t *out) {
    if (!pos || !out || (len > 0u && !buf)) {
        return HICAR_ERR_INVAL;
    }
    if (*pos >= len) {
        return 0;
    }
    size_t p = *pos;
    uint32_t tag = 0u, vlen = 0u;
    int nt = hicar_ea_decode(buf + p, len - p, &tag);
    if (nt <= 0) {
        return HICAR_ERR_PROTO;
    }
    p += (size_t)nt;
    int nl = hicar_ea_decode(buf + p, len - p, &vlen);
    if (nl <= 0) {
        return HICAR_ERR_PROTO;
    }
    p += (size_t)nl;
    if (p + (size_t)vlen > len) {
        return HICAR_ERR_PROTO;
    }
    out->tag = tag;
    out->len = vlen;
    out->val = buf + p;
    *pos = p + (size_t)vlen;
    return 1;
}

int hicar_nearby_frame_encode(uint32_t outer_type,
                              uint32_t flag,
                              const uint8_t *flag_val,
                              uint32_t flag_val_len,
                              const uint8_t *payload,
                              uint32_t payload_len,
                              uint8_t *out,
                              size_t out_cap,
                              size_t *out_len) {
    if (!out || !out_len || (flag_val_len > 0u && !flag_val) || (payload_len > 0u && !payload)) {
        return HICAR_ERR_INVAL;
    }
    uint8_t ea_ot[4], ea_fl[4], ea_fvl[4], ea_pl[4];
    int n_ot  = hicar_ea_encode(outer_type, ea_ot);
    int n_fl  = hicar_ea_encode(flag, ea_fl);
    int n_fvl = hicar_ea_encode(flag_val_len, ea_fvl);
    int n_pl  = hicar_ea_encode(payload_len, ea_pl);
    if (n_ot < 0 || n_fl < 0 || n_fvl < 0 || n_pl < 0) {
        return HICAR_ERR_INVAL;
    }

    size_t body_len = 1u + (size_t)n_ot + (size_t)n_fl + (size_t)n_fvl +
                      (size_t)flag_val_len + (size_t)n_pl + (size_t)payload_len;
    size_t total = body_len + 2u;
    if (total > out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    size_t pos = 0u;
    out[pos++] = HICAR_NEARBY_SOF;
    memcpy(out + pos, ea_ot, (size_t)n_ot);   pos += (size_t)n_ot;
    memcpy(out + pos, ea_fl, (size_t)n_fl);   pos += (size_t)n_fl;
    memcpy(out + pos, ea_fvl, (size_t)n_fvl); pos += (size_t)n_fvl;
    if (flag_val_len > 0u) {
        memcpy(out + pos, flag_val, (size_t)flag_val_len);
        pos += (size_t)flag_val_len;
    }
    memcpy(out + pos, ea_pl, (size_t)n_pl);   pos += (size_t)n_pl;
    if (payload_len > 0u) {
        memcpy(out + pos, payload, (size_t)payload_len);
        pos += (size_t)payload_len;
    }

    uint16_t crc = hicar_crc16_arc(out, pos);
    hicar_wr_le16(out + pos, crc);
    pos += 2u;

    *out_len = pos;
    return HICAR_OK;
}

int hicar_nearby_frame_decode(const uint8_t *buf, size_t len,
                              hicar_nearby_frame_t *out) {
    if (!buf || !out) {
        return HICAR_ERR_INVAL;
    }
    if (len == 0u) {
        return 0;
    }
    if (buf[0] != HICAR_NEARBY_SOF) {
        return HICAR_ERR_PROTO;
    }

    size_t pos = 1u;
    uint32_t outer_type = 0u, flag = 0u, flag_val_len = 0u, payload_len = 0u;

    int n = hicar_ea_decode(buf + pos, len - pos, &outer_type);
    if (n == 0) return 0;
    if (n < 0)  return HICAR_ERR_PROTO;
    pos += (size_t)n;

    n = hicar_ea_decode(buf + pos, len - pos, &flag);
    if (n == 0) return 0;
    if (n < 0)  return HICAR_ERR_PROTO;
    pos += (size_t)n;

    n = hicar_ea_decode(buf + pos, len - pos, &flag_val_len);
    if (n == 0) return 0;
    if (n < 0)  return HICAR_ERR_PROTO;
    pos += (size_t)n;

    if (flag_val_len > HICAR_NEARBY_MAX_FRAME_SIZE) {
        return HICAR_ERR_PROTO;
    }
    if (pos + (size_t)flag_val_len > len) {
        return 0;
    }
    const uint8_t *flag_val_ptr = (flag_val_len > 0u) ? (buf + pos) : NULL;
    pos += (size_t)flag_val_len;

    n = hicar_ea_decode(buf + pos, len - pos, &payload_len);
    if (n == 0) return 0;
    if (n < 0)  return HICAR_ERR_PROTO;
    pos += (size_t)n;

    if (payload_len > HICAR_NEARBY_MAX_FRAME_SIZE) {
        return HICAR_ERR_PROTO;
    }
    size_t body_end = pos + (size_t)payload_len;
    size_t wire_len = body_end + 2u;
    if (wire_len > len) {
        return 0;
    }

    uint16_t expected_crc = hicar_crc16_arc(buf, body_end);
    uint16_t actual_crc   = hicar_rd_le16(buf + body_end);
    if (expected_crc != actual_crc) {
        return HICAR_ERR_CRC;
    }

    out->outer_type   = outer_type;
    out->flag         = flag;
    out->flag_val     = flag_val_ptr;
    out->flag_val_len = flag_val_len;
    out->payload      = (payload_len > 0u) ? (buf + pos) : NULL;
    out->payload_len  = payload_len;
    out->wire_len     = wire_len;
    return 1;
}

/* ============================================================================
 * 4. Handshake & Socket Negotiation Messages (Wired + Wireless)
 * ============================================================================ */

static int append_ea(uint8_t *buf, size_t cap, size_t *pos, uint32_t val) {
    uint8_t ea[4];
    int n = hicar_ea_encode(val, ea);
    if (n < 0) return HICAR_ERR_INVAL;
    if (*pos + (size_t)n > cap) return HICAR_ERR_OVERFLOW;
    memcpy(buf + *pos, ea, (size_t)n);
    *pos += (size_t)n;
    return HICAR_OK;
}

int hicar_nearby_build_connect_id_frame(const char connect_id[6],
                                        uint8_t *out, size_t cap, size_t *out_len) {
    if (!connect_id || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }
    uint8_t payload[16];
    size_t ppos = 0u;
    int rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_CONNECT_ID,
                                     (const uint8_t *)connect_id, 6u);
    if (rc != HICAR_OK) {
        return rc;
    }
    return hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_CTRL, 0u, NULL, 0u,
                                     payload, (uint32_t)ppos, out, cap, out_len);
}

static int parse_ctrl_tlvs_internal(const uint8_t *payload, size_t len,
                                    hicar_nearby_handshake_req_t *out,
                                    bool *out_has_req,
                                    bool *out_has_resp,
                                    bool *out_has_tlv7_req) {
    if (!out || (len > 0u && !payload)) {
        return HICAR_ERR_INVAL;
    }
    memset(out, 0, sizeof(*out));
    if (out_has_req)      *out_has_req      = false;
    if (out_has_resp)     *out_has_resp     = false;
    if (out_has_tlv7_req) *out_has_tlv7_req = false;

    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    int r;
    while ((r = hicar_nearby_tlv_next(payload, len, &pos, &tlv)) > 0) {
        switch (tlv.tag) {
            case HICAR_NEARBY_TLV_PEER_VER:
            case HICAR_NEARBY_TLV_LOCAL_VER:
                if (tlv.tag == HICAR_NEARBY_TLV_PEER_VER && out_has_req)  *out_has_req  = true;
                if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_VER && out_has_resp) *out_has_resp = true;
                if (tlv.len >= 1u && tlv.len <= 4u) {
                    uint32_t v = 0u;
                    for (uint32_t i = 0; i < tlv.len; i++) {
                        v |= ((uint32_t)tlv.val[i]) << (8u * i);
                    }
                    out->peer_ver     = v;
                    out->has_peer_ver = true;
                }
                break;
            case HICAR_NEARBY_TLV_PEER_ID:
            case HICAR_NEARBY_TLV_LOCAL_DEVID: {
                if (tlv.tag == HICAR_NEARBY_TLV_PEER_ID && out_has_req)     *out_has_req  = true;
                if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_DEVID && out_has_resp) *out_has_resp = true;
                size_t clen = HICAR_MIN((size_t)tlv.len, sizeof(out->peer_id) - 1u);
                while (clen > 0u && tlv.val[clen - 1u] == 0u) clen--;
                if (clen > 0u) {
                    memcpy(out->peer_id, tlv.val, clen);
                }
                out->peer_id[clen] = '\0';
                out->has_peer_id   = true;
                break;
            }
            case HICAR_NEARBY_TLV_PEER_ENC:
            case HICAR_NEARBY_TLV_LOCAL_ENC:
                if (tlv.tag == HICAR_NEARBY_TLV_PEER_ENC && out_has_req)  *out_has_req  = true;
                if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_ENC && out_has_resp) *out_has_resp = true;
                if (tlv.len >= 1u) {
                    out->peer_enc     = tlv.val[0];
                    out->has_peer_enc = true;
                }
                break;
            case HICAR_NEARBY_TLV_PEER_BT:
            case HICAR_NEARBY_TLV_LOCAL_BT: {
                if (tlv.tag == HICAR_NEARBY_TLV_PEER_BT) {
                    if (out_has_req)      *out_has_req      = true;
                    if (out_has_tlv7_req) *out_has_tlv7_req = true;
                } else if (out_has_resp) {
                    *out_has_resp = true;
                }
                size_t clen = HICAR_MIN((size_t)tlv.len, sizeof(out->peer_bt_mac) - 1u);
                while (clen > 0u && tlv.val[clen - 1u] == 0u) clen--;
                if (clen > 0u) {
                    memcpy(out->peer_bt_mac, tlv.val, clen);
                }
                out->peer_bt_mac[clen] = '\0';
                out->has_peer_bt_mac   = true;
                break;
            }
            default:
                /* Ignore TLV 15/16/18 and any unknown metadata cleanly */
                break;
        }
    }
    return (r == 0) ? HICAR_OK : r;
}

int hicar_nearby_parse_handshake_req(const uint8_t *payload, size_t len,
                                     hicar_nearby_handshake_req_t *out) {
    return parse_ctrl_tlvs_internal(payload, len, out, NULL, NULL, NULL);
}

int hicar_nearby_build_handshake_req_frame(const char device_id_hex[65],
                                           uint8_t local_enc,
                                           const char *local_bt_mac_opt,
                                           uint8_t *out, size_t cap, size_t *out_len) {
    if (!device_id_hex || strlen(device_id_hex) != 64u || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }

    uint8_t payload[160];
    size_t ppos = 0u;

    /* TLV 1: initiator channel mgmt version = 0x02 */
    const uint8_t ver = 0x02u;
    int rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_PEER_VER, &ver, 1u);
    if (rc != HICAR_OK) return rc;

    /* TLV 3: 64-byte uppercase ASCII deviceId (NO NUL terminator) */
    rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                 HICAR_NEARBY_TLV_PEER_ID,
                                 (const uint8_t *)device_id_hex, 64u);
    if (rc != HICAR_OK) return rc;

    /* TLV 5: initiator encryption request (0x00 = plain Nearby, zero nearbyKeys dependency!) */
    rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                 HICAR_NEARBY_TLV_PEER_ENC, &local_enc, 1u);
    if (rc != HICAR_OK) return rc;

    /* Optional TLV 7: local BT MAC ASCII (omitted on wireless BT/Wi-Fi per OpenHC NearbyLink.kt) */
    if (local_bt_mac_opt && local_bt_mac_opt[0] != '\0') {
        size_t blen = strlen(local_bt_mac_opt);
        rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_PEER_BT,
                                     (const uint8_t *)local_bt_mac_opt, (uint32_t)blen);
        if (rc != HICAR_OK) return rc;
    }

    return hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_CTRL, 0u, NULL, 0u,
                                     payload, (uint32_t)ppos, out, cap, out_len);
}

int hicar_nearby_build_handshake_resp_frame(const char device_id_hex[65],
                                            uint8_t local_enc,
                                            const char *local_bt_mac_opt,
                                            uint8_t *out, size_t cap, size_t *out_len) {
    if (!device_id_hex || strlen(device_id_hex) != 64u || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }

    uint8_t payload[160];
    size_t ppos = 0u;

    /* TLV 2: local channel mgmt version = 0x02 */
    const uint8_t ver = 0x02u;
    int rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_LOCAL_VER, &ver, 1u);
    if (rc != HICAR_OK) return rc;

    /* TLV 4: 64-byte uppercase ASCII deviceId (NO NUL terminator!) */
    rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                 HICAR_NEARBY_TLV_LOCAL_DEVID,
                                 (const uint8_t *)device_id_hex, 64u);
    if (rc != HICAR_OK) return rc;

    /* TLV 6: local encryption negotiation (0x00 = plain, zero nearbyKeys dependency!) */
    rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                 HICAR_NEARBY_TLV_LOCAL_ENC, &local_enc, 1u);
    if (rc != HICAR_OK) return rc;

    /* Optional TLV 8: local BT MAC ASCII (only when peer provided TLV 7) */
    if (local_bt_mac_opt && local_bt_mac_opt[0] != '\0') {
        size_t blen = strlen(local_bt_mac_opt);
        rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_LOCAL_BT,
                                     (const uint8_t *)local_bt_mac_opt, (uint32_t)blen);
        if (rc != HICAR_OK) return rc;
    }

    return hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_CTRL, 0u, NULL, 0u,
                                     payload, (uint32_t)ppos, out, cap, out_len);
}

static int parse_sock_req_value(uint32_t outer_type, const uint8_t *v, size_t vlen,
                                hicar_nearby_sock_req_t *out) {
    memset(out, 0, sizeof(*out));
    out->outer_type = outer_type;

    size_t vp = 0u;
    int n = hicar_ea_decode(v + vp, vlen - vp, &out->channel);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->business_id);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    uint32_t tag_len = 0u;
    n = hicar_ea_decode(v + vp, vlen - vp, &tag_len);
    if (n <= 0 || vp + (size_t)n + (size_t)tag_len > vlen) {
        return HICAR_ERR_PROTO;
    }
    vp += (size_t)n;
    size_t copy_tag = HICAR_MIN((size_t)tag_len, sizeof(out->tag) - 1u);
    if (copy_tag > 0u) {
        memcpy(out->tag, v + vp, copy_tag);
    }
    out->tag[copy_tag] = '\0';
    vp += (size_t)tag_len;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->protocol);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    if (vp < vlen) {
        uint32_t uuid_len = 0u;
        n = hicar_ea_decode(v + vp, vlen - vp, &uuid_len);
        if (n <= 0 || vp + (size_t)n + (size_t)uuid_len > vlen) {
            return HICAR_ERR_PROTO;
        }
        vp += (size_t)n;
        size_t copy_u = HICAR_MIN((size_t)uuid_len, sizeof(out->uuid) - 1u);
        if (copy_u > 0u) {
            memcpy(out->uuid, v + vp, copy_u);
        }
        out->uuid[copy_u] = '\0';
        size_t copy_raw = HICAR_MIN((size_t)uuid_len, sizeof(out->uuid_raw));
        if (copy_raw > 0u) {
            memcpy(out->uuid_raw, v + vp, copy_raw);
        }
        out->uuid_raw_len = (size_t)uuid_len;
        out->has_uuid     = true;
        vp += (size_t)uuid_len;
        if (vp < vlen) {
            return HICAR_ERR_PROTO;
        }
    }
    return HICAR_OK;
}

int hicar_nearby_parse_sock_req(uint32_t outer_type,
                                const uint8_t *payload, size_t len,
                                hicar_nearby_sock_req_t *out) {
    if (!payload || !out) {
        return HICAR_ERR_INVAL;
    }
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    bool found_tlv3 = false;
    int r;
    while ((r = hicar_nearby_tlv_next(payload, len, &pos, &tlv)) > 0) {
        if (tlv.tag == HICAR_NEARBY_TLV_SOCK_REQ) {
            found_tlv3 = true;
            break;
        }
    }
    if (r < 0) return r;
    if (!found_tlv3) return HICAR_ERR_NOT_FOUND;

    return parse_sock_req_value(outer_type, tlv.val, (size_t)tlv.len, out);
}

static int parse_sock_resp_value(uint32_t outer_type, const uint8_t *v, size_t vlen,
                                 hicar_nearby_sock_resp_t *out) {
    memset(out, 0, sizeof(*out));
    out->outer_type = outer_type;

    size_t vp = 0u;
    int n = hicar_ea_decode(v + vp, vlen - vp, &out->status);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->port);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->channel);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->business_id);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    uint32_t tag_len = 0u;
    n = hicar_ea_decode(v + vp, vlen - vp, &tag_len);
    if (n <= 0 || vp + (size_t)n + (size_t)tag_len > vlen) {
        return HICAR_ERR_PROTO;
    }
    vp += (size_t)n;
    size_t copy_tag = HICAR_MIN((size_t)tag_len, sizeof(out->tag) - 1u);
    if (copy_tag > 0u) {
        memcpy(out->tag, v + vp, copy_tag);
    }
    out->tag[copy_tag] = '\0';
    vp += (size_t)tag_len;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->protocol);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    if (vp < vlen) {
        uint32_t uuid_len = 0u;
        n = hicar_ea_decode(v + vp, vlen - vp, &uuid_len);
        if (n <= 0 || vp + (size_t)n + (size_t)uuid_len > vlen) {
            return HICAR_ERR_PROTO;
        }
        vp += (size_t)n;
        size_t copy_raw = HICAR_MIN((size_t)uuid_len, sizeof(out->uuid_raw));
        if (copy_raw > 0u) {
            memcpy(out->uuid_raw, v + vp, copy_raw);
        }
        out->uuid_raw_len = (size_t)uuid_len;
        out->has_uuid     = true;
        vp += (size_t)uuid_len;
        if (vp < vlen) {
            return HICAR_ERR_PROTO;
        }
    }
    return HICAR_OK;
}

int hicar_nearby_parse_sock_resp(uint32_t outer_type,
                                 const uint8_t *payload, size_t len,
                                 hicar_nearby_sock_resp_t *out) {
    if (!payload || !out) return HICAR_ERR_INVAL;
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    bool found_tlv4 = false;
    int r;
    while ((r = hicar_nearby_tlv_next(payload, len, &pos, &tlv)) > 0) {
        if (tlv.tag == HICAR_NEARBY_TLV_SOCK_RESP) {
            found_tlv4 = true;
            break;
        }
    }
    if (r < 0) return r;
    if (!found_tlv4) return HICAR_ERR_NOT_FOUND;

    return parse_sock_resp_value(outer_type, tlv.val, (size_t)tlv.len, out);
}

int hicar_nearby_build_sock_req_frame(uint32_t outer_type,
                                      uint32_t channel,
                                      uint32_t business_id,
                                      const char *tag,
                                      uint32_t protocol,
                                      const uint8_t *uuid_opt,
                                      size_t uuid_len,
                                      uint8_t *out, size_t cap, size_t *out_len) {
    if (!tag || tag[0] == '\0' || !out || !out_len || (uuid_len > 0u && !uuid_opt)) {
        return HICAR_ERR_INVAL;
    }
    uint8_t val[160];
    size_t vp = 0u;
    size_t tag_len = strlen(tag);

    if (append_ea(val, sizeof(val), &vp, channel) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, business_id) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, (uint32_t)tag_len) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (vp + tag_len > sizeof(val)) return HICAR_ERR_OVERFLOW;
    memcpy(val + vp, tag, tag_len);
    vp += tag_len;
    if (append_ea(val, sizeof(val), &vp, protocol) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (uuid_opt && uuid_len > 0u) {
        if (append_ea(val, sizeof(val), &vp, (uint32_t)uuid_len) != HICAR_OK) return HICAR_ERR_OVERFLOW;
        if (vp + uuid_len > sizeof(val)) return HICAR_ERR_OVERFLOW;
        memcpy(val + vp, uuid_opt, uuid_len);
        vp += uuid_len;
    }

    uint8_t payload[192];
    size_t ppos = 0u;
    int rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos,
                                     HICAR_NEARBY_TLV_SOCK_REQ, val, (uint32_t)vp);
    if (rc != HICAR_OK) return rc;

    return hicar_nearby_frame_encode(outer_type, 0u, NULL, 0u,
                                     payload, (uint32_t)ppos, out, cap, out_len);
}

int hicar_nearby_build_sock_resp_payload(uint32_t status, uint32_t port,
                                         const hicar_nearby_sock_req_t *req,
                                         uint8_t *out, size_t cap, size_t *out_len) {
    if (!req || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }
    uint8_t val[128];
    size_t vp = 0u;

    uint32_t eff_port  = (status == HICAR_NEARBY_SOCK_STATUS_OK) ? port : 0u;
    uint32_t eff_proto = (status == HICAR_NEARBY_SOCK_STATUS_OK) ? HICAR_NEARBY_PROTO_TCP : 0u;
    size_t   tag_len   = strlen(req->tag);

    if (append_ea(val, sizeof(val), &vp, status) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, eff_port) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, req->channel) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, req->business_id) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, (uint32_t)tag_len) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (vp + tag_len > sizeof(val)) return HICAR_ERR_OVERFLOW;
    if (tag_len > 0u) {
        memcpy(val + vp, req->tag, tag_len);
        vp += tag_len;
    }
    if (append_ea(val, sizeof(val), &vp, eff_proto) != HICAR_OK) return HICAR_ERR_OVERFLOW;

    size_t pos = 0u;
    int rc = hicar_nearby_tlv_append(out, cap, &pos, HICAR_NEARBY_TLV_SOCK_RESP,
                                     val, (uint32_t)vp);
    if (rc != HICAR_OK) {
        return rc;
    }
    *out_len = pos;
    return HICAR_OK;
}

int hicar_nearby_build_sock_resp_frame(uint32_t status, uint32_t port,
                                       const hicar_nearby_sock_req_t *req,
                                       uint8_t *out, size_t cap, size_t *out_len) {
    if (!req || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }
    uint8_t payload[160];
    size_t plen = 0u;
    int rc = hicar_nearby_build_sock_resp_payload(status, port, req,
                                                  payload, sizeof(payload), &plen);
    if (rc != HICAR_OK) {
        return rc;
    }
    uint32_t ot = req->outer_type ? req->outer_type : HICAR_NEARBY_OUTER_RESOURCE;
    return hicar_nearby_frame_encode(ot, 0u, NULL, 0u, payload, (uint32_t)plen,
                                     out, cap, out_len);
}

int hicar_nearby_build_rfcomm_sock_resp_payload(uint32_t status, uint32_t rfcomm_scn,
                                                const hicar_nearby_sock_req_t *req,
                                                const uint8_t uuid16_opt[16],
                                                uint8_t *out, size_t cap, size_t *out_len) {
    if (!req || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }
    if (status == HICAR_NEARBY_SOCK_STATUS_OK &&
        (rfcomm_scn < 1u || rfcomm_scn > HICAR_NEARBY_MAX_RFCOMM_SCN)) {
        return HICAR_ERR_INVAL;
    }

    uint8_t val[160];
    size_t vp = 0u;

    uint32_t eff_port  = (status == HICAR_NEARBY_SOCK_STATUS_OK) ? rfcomm_scn : 0u;
    uint32_t eff_proto = (status == HICAR_NEARBY_SOCK_STATUS_OK) ? req->protocol : 0u;
    size_t   tag_len   = strlen(req->tag);

    if (append_ea(val, sizeof(val), &vp, status) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, eff_port) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, req->channel) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, req->business_id) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, (uint32_t)tag_len) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (vp + tag_len > sizeof(val)) return HICAR_ERR_OVERFLOW;
    if (tag_len > 0u) {
        memcpy(val + vp, req->tag, tag_len);
        vp += tag_len;
    }
    if (append_ea(val, sizeof(val), &vp, eff_proto) != HICAR_OK) return HICAR_ERR_OVERFLOW;

    if (status == HICAR_NEARBY_SOCK_STATUS_OK) {
        const uint8_t *u = uuid16_opt;
        if (!u) {
            u = (req->has_uuid && req->uuid_raw_len == HICAR_NEARBY_UUID_BYTES)
                    ? req->uuid_raw
                    : HICAR_NEARBY_UUID_FE36;
        }
        if (append_ea(val, sizeof(val), &vp, HICAR_NEARBY_UUID_BYTES) != HICAR_OK) {
            return HICAR_ERR_OVERFLOW;
        }
        if (vp + HICAR_NEARBY_UUID_BYTES > sizeof(val)) return HICAR_ERR_OVERFLOW;
        memcpy(val + vp, u, HICAR_NEARBY_UUID_BYTES);
        vp += HICAR_NEARBY_UUID_BYTES;
    }

    size_t pos = 0u;
    int rc = hicar_nearby_tlv_append(out, cap, &pos, HICAR_NEARBY_TLV_SOCK_RESP,
                                     val, (uint32_t)vp);
    if (rc != HICAR_OK) return rc;
    *out_len = pos;
    return HICAR_OK;
}

int hicar_nearby_build_rfcomm_sock_resp_frame(uint32_t status, uint32_t rfcomm_scn,
                                              const hicar_nearby_sock_req_t *req,
                                              const uint8_t uuid16_opt[16],
                                              uint8_t *out, size_t cap, size_t *out_len) {
    if (!req || !out || !out_len) return HICAR_ERR_INVAL;
    uint8_t payload[192];
    size_t plen = 0u;
    int rc = hicar_nearby_build_rfcomm_sock_resp_payload(status, rfcomm_scn, req, uuid16_opt,
                                                         payload, sizeof(payload), &plen);
    if (rc != HICAR_OK) return rc;
    uint32_t ot = req->outer_type ? req->outer_type : HICAR_NEARBY_OUTER_MSG;
    return hicar_nearby_frame_encode(ot, 0u, NULL, 0u, payload, (uint32_t)plen,
                                     out, cap, out_len);
}

/* ============================================================================
 * 5. Wireless 5GHz Data Channel Negotiation (outerType=4 cmd=1/2/7)
 * ============================================================================ */

int hicar_nearby_parse_wifi_cap(const uint8_t *bytes, size_t len, hicar_nearby_wifi_cap_t *out) {
    if (!out || (len > 0u && !bytes)) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    out->unparsed_from = -1;

    size_t pos = 0u;
    while (pos < len) {
        size_t start = pos;
        uint32_t tag = 0u;
        int nt = hicar_ea_decode(bytes + pos, len - pos, &tag);
        if (nt <= 0) {
            out->unparsed_from = (int)start;
            break;
        }
        pos += (size_t)nt;

        uint64_t val = 0u;
        int nv = nb_ea63_decode(bytes + pos, len - pos, &val);
        if (nv <= 0) {
            out->unparsed_from = (int)start;
            break;
        }
        pos += (size_t)nv;

        switch (tag) {
            case 1u:
                out->has_can_be_go = true;
                out->can_be_go     = (val != 0u);
                break;
            case 2u:
                out->has_can_be_gc = true;
                out->can_be_gc     = (val != 0u);
                break;
            case 3u:
                out->has_supports_2g = true;
                out->supports_2g     = (val != 0u);
                break;
            case 4u:
                out->has_supports_5g = true;
                out->supports_5g     = (val != 0u);
                break;
            case 5u:
                out->has_channel_bitmap = true;
                out->channel_bitmap     = val;
                break;
            case 6u:
                out->has_dual_band = true;
                out->dual_band     = (val != 0u);
                break;
            case 7u:
                if (val <= 0xFFFFFFFFu) {
                    out->has_connected_freq = true;
                    out->connected_freq_mhz = (uint32_t)val;
                }
                break;
            default:
                /* Ignore unknown phone capability tags safely */
                break;
        }
    }
    return HICAR_OK;
}

bool hicar_nearby_wifi_cap_can_use(const hicar_nearby_wifi_cap_t *cap, uint32_t freq_mhz) {
    if (!cap) return false;
    if (nb_is_2g_freq(freq_mhz)) {
        return (!cap->has_supports_2g) || cap->supports_2g;
    }
    if (nb_is_5g_freq(freq_mhz)) {
        if (!cap->has_supports_5g || !cap->supports_5g) {
            return false;
        }
        if (!cap->has_channel_bitmap) {
            return true;
        }
        int ch = nb_freq_to_channel(freq_mhz);
        for (size_t i = 0u; i < HICAR_ARRAY_LEN(k_channels_5g); i++) {
            if (k_channels_5g[i] == ch) {
                return ((cap->channel_bitmap & (1ull << i)) != 0ull);
            }
        }
        return false;
    }
    return false;
}

static int parse_data_chan_req_value(const uint8_t *v, size_t vlen,
                                     hicar_nearby_data_chan_req_t *out) {
    memset(out, 0, sizeof(*out));
    out->cap.unparsed_from = -1;

    size_t vp = 0u;
    int n = hicar_ea_decode(v + vp, vlen - vp, &out->data_channel);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    bool found_detail = false;
    hicar_nearby_tlv_t sub;
    int r;
    while ((r = hicar_nearby_tlv_next(v, vlen, &vp, &sub)) > 0) {
        if (sub.tag == HICAR_NEARBY_DATA_TAG_DETAIL && !found_detail) {
            (void)hicar_nearby_parse_wifi_cap(sub.val, (size_t)sub.len, &out->cap);
            found_detail = true;
        }
    }
    if (r < 0) return r;
    return found_detail ? HICAR_OK : HICAR_ERR_PROTO;
}

int hicar_nearby_parse_data_chan_req(const uint8_t *payload, size_t len,
                                     hicar_nearby_data_chan_req_t *out) {
    if (!payload || !out) return HICAR_ERR_INVAL;
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    int r;
    while ((r = hicar_nearby_tlv_next(payload, len, &pos, &tlv)) > 0) {
        if (tlv.tag == HICAR_NEARBY_DATA_CMD_REQ) {
            return parse_data_chan_req_value(tlv.val, (size_t)tlv.len, out);
        }
    }
    if (r < 0) return r;
    return HICAR_ERR_NOT_FOUND;
}

int hicar_nearby_build_data_chan_resp_payload(uint32_t data_channel,
                                              uint32_t result,
                                              uint8_t role,
                                              uint32_t freq_mhz,
                                              uint8_t *out, size_t cap, size_t *out_len) {
    if (!out || !out_len) return HICAR_ERR_INVAL;

    uint8_t val[32];
    size_t vp = 0u;
    if (append_ea(val, sizeof(val), &vp, data_channel) != HICAR_OK) return HICAR_ERR_OVERFLOW;
    if (append_ea(val, sizeof(val), &vp, result) != HICAR_OK) return HICAR_ERR_OVERFLOW;

    if (result == HICAR_NEARBY_DATA_RES_OK) {
        if (nb_freq_to_channel(freq_mhz) == 0) {
            return HICAR_ERR_INVAL;
        }
        /* TLV 3 detail = raw 1B role || EA(freq_mhz) (exact DataChannel.kt layout) */
        uint8_t detail[8];
        size_t dp = 0u;
        detail[dp++] = role;
        if (append_ea(detail, sizeof(detail), &dp, freq_mhz) != HICAR_OK) {
            return HICAR_ERR_OVERFLOW;
        }
        int rc = hicar_nearby_tlv_append(val, sizeof(val), &vp,
                                         HICAR_NEARBY_DATA_TAG_DETAIL, detail, (uint32_t)dp);
        if (rc != HICAR_OK) return rc;
    }

    size_t pos = 0u;
    int rc = hicar_nearby_tlv_append(out, cap, &pos, HICAR_NEARBY_DATA_CMD_RESP,
                                     val, (uint32_t)vp);
    if (rc != HICAR_OK) return rc;
    *out_len = pos;
    return HICAR_OK;
}

int hicar_nearby_build_data_chan_resp_frame(uint32_t data_channel,
                                            uint32_t result,
                                            uint8_t role,
                                            uint32_t freq_mhz,
                                            uint8_t *out, size_t cap, size_t *out_len) {
    uint8_t payload[48];
    size_t plen = 0u;
    int rc = hicar_nearby_build_data_chan_resp_payload(data_channel, result, role, freq_mhz,
                                                       payload, sizeof(payload), &plen);
    if (rc != HICAR_OK) return rc;
    return hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_RESOURCE, 0u, NULL, 0u,
                                     payload, (uint32_t)plen, out, cap, out_len);
}

static int parse_data_chan_result_value(const uint8_t *v, size_t vlen,
                                        hicar_nearby_data_chan_result_t *out) {
    memset(out, 0, sizeof(*out));
    size_t vp = 0u;
    int n = hicar_ea_decode(v + vp, vlen - vp, &out->data_channel);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    n = hicar_ea_decode(v + vp, vlen - vp, &out->result);
    if (n <= 0) return HICAR_ERR_PROTO;
    vp += (size_t)n;

    hicar_nearby_tlv_t sub;
    int r;
    while ((r = hicar_nearby_tlv_next(v, vlen, &vp, &sub)) > 0) {
        if (sub.tag == HICAR_NEARBY_DATA_TAG_DETAIL && !out->has_detail) {
            if (sub.len < 2u) return HICAR_ERR_PROTO;
            out->peer_role = sub.val[0];
            uint32_t freq = 0u;
            int fn = hicar_ea_decode(sub.val + 1u, (size_t)sub.len - 1u, &freq);
            if (fn <= 0 || (size_t)(1 + fn) != (size_t)sub.len) {
                return HICAR_ERR_PROTO;
            }
            out->freq_mhz   = freq;
            out->has_detail = true;
        }
    }
    return (r == 0) ? HICAR_OK : r;
}

int hicar_nearby_parse_data_chan_result(const uint8_t *payload, size_t len,
                                        hicar_nearby_data_chan_result_t *out) {
    if (!payload || !out) return HICAR_ERR_INVAL;
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    int r;
    while ((r = hicar_nearby_tlv_next(payload, len, &pos, &tlv)) > 0) {
        if (tlv.tag == HICAR_NEARBY_DATA_CMD_RESULT) {
            return parse_data_chan_result_value(tlv.val, (size_t)tlv.len, out);
        }
    }
    if (r < 0) return r;
    return HICAR_ERR_NOT_FOUND;
}

/* ============================================================================
 * 6. Wi-Fi Link Layer (outerType=33) & Hotspot Connection String Codec
 * ============================================================================ */

int hicar_nearby_format_wifi_conn_info(const hicar_nearby_wifi_conn_info_t *info,
                                       char *out, size_t out_cap) {
    if (!info || !out || out_cap < 64u) return HICAR_ERR_INVAL;

    if (!nb_is_canonical_ipv4(info->phone_ip) || !nb_is_canonical_ipv4(info->car_ip) ||
        strcmp(info->phone_ip, info->car_ip) == 0) {
        return HICAR_ERR_INVAL;
    }

    char bssid_lower[18];
    if (!nb_normalize_colon_mac_lower(info->bssid, strlen(info->bssid), bssid_lower)) {
        return HICAR_ERR_INVAL;
    }

    if (!nb_is_valid_wpa2_passphrase(info->passphrase)) {
        return HICAR_ERR_INVAL;
    }

    int ch = nb_freq_to_channel(info->freq_mhz);
    if (ch <= 0 || info->tcp_port == 0u) {
        return HICAR_ERR_INVAL;
    }
    if (info->channel > 0 && info->channel != ch) {
        return HICAR_ERR_INVAL;
    }

    /* Strip surrounding paired double-quotes from SSID, reject control chars & "##", escape '\' -> '\\' */
    const char *s = info->ssid;
    size_t slen = strlen(s);
    if (slen >= 2u && s[0] == '"' && s[slen - 1u] == '"') {
        s++;
        slen -= 2u;
    }
    if (slen == 0u) return HICAR_ERR_INVAL;

    char esc_ssid[140];
    size_t ep = 0u;
    for (size_t i = 0u; i < slen; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7Fu) return HICAR_ERR_INVAL;
        if (c == '#' && i + 1u < slen && s[i + 1u] == '#') return HICAR_ERR_INVAL;
        if (c == '\\') {
            if (ep + 2u >= sizeof(esc_ssid)) return HICAR_ERR_OVERFLOW;
            esc_ssid[ep++] = '\\';
            esc_ssid[ep++] = '\\';
        } else {
            if (ep + 1u >= sizeof(esc_ssid)) return HICAR_ERR_OVERFLOW;
            esc_ssid[ep++] = (char)c;
        }
    }
    esc_ssid[ep] = '\0';

    int n;
    if (info->mode == HICAR_NEARBY_WIFI_HOTSPOT) {
        /* Huawei HwNearby GcCfgInfo.<init>(String) parses segment[4] as
         * mRemoteSupportIpAssignType (0 = DHCP supported -> keeps '\n1' & mIsDhcp=true;
         * any non-zero value rewrites '\n1' -> '\n2' and disables DHCP!). */
        n = snprintf(out, out_cap,
                     "%s##%s\n%s\n%s\n%u\n1##version:3##%u##0##hicarApIp:%s",
                     info->phone_ip, esc_ssid, bssid_lower, info->passphrase,
                     (unsigned)info->freq_mhz, (unsigned)info->tcp_port, info->car_ip);
    } else {
        n = snprintf(out, out_cap,
                     "%s##%s\n%s\n%s\n%u##version:3##%u##hicarApIp:%s",
                     info->phone_ip, esc_ssid, bssid_lower, info->passphrase,
                     (unsigned)info->freq_mhz, (unsigned)info->tcp_port, info->car_ip);
    }
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return HICAR_ERR_OVERFLOW;
    }
    return HICAR_OK;
}

static bool nb_parse_strict_decimal(const char *s, size_t len, uint32_t *out_val) {
    if (!s || len == 0u || len > 9u || !out_val) return false;
    uint32_t v = 0u;
    for (size_t i = 0u; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    *out_val = v;
    return true;
}

int hicar_nearby_parse_wifi_conn_info(const char *text, hicar_nearby_wifi_conn_info_t *out) {
    if (!text || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    /* Split by "##" into 5 (DIRECT) or 6 (HOTSPOT) segments */
    const char *seg_ptr[7];
    size_t seg_len[7];
    int nseg = 0;
    const char *p = text;
    while (nseg < 7) {
        const char *sep = strstr(p, "##");
        seg_ptr[nseg] = p;
        if (!sep) {
            seg_len[nseg] = strlen(p);
            nseg++;
            break;
        }
        seg_len[nseg] = (size_t)(sep - p);
        nseg++;
        p = sep + 2;
    }
    if (nseg != 5 && nseg != 6) return HICAR_ERR_PROTO;
    out->mode = (nseg == 6) ? HICAR_NEARBY_WIFI_HOTSPOT : HICAR_NEARBY_WIFI_DIRECT;

    /* Seg 0: phoneIp */
    if (seg_len[0] == 0u || seg_len[0] >= sizeof(out->phone_ip)) return HICAR_ERR_PROTO;
    memcpy(out->phone_ip, seg_ptr[0], seg_len[0]);
    out->phone_ip[seg_len[0]] = '\0';
    if (!nb_is_canonical_ipv4(out->phone_ip)) return HICAR_ERR_PROTO;

    /* Seg 2: "version:3" */
    if (seg_len[2] != 9u || memcmp(seg_ptr[2], "version:3", 9u) != 0) return HICAR_ERR_PROTO;

    /* Seg 3: tcpPort */
    uint32_t port_v = 0u;
    if (!nb_parse_strict_decimal(seg_ptr[3], seg_len[3], &port_v) ||
        port_v < 1u || port_v > 65535u) {
        return HICAR_ERR_PROTO;
    }
    out->tcp_port = (uint16_t)port_v;

    /* Last seg: "hicarApIp:<carIp>" */
    int last_idx = nseg - 1;
    if (seg_len[last_idx] <= 10u || memcmp(seg_ptr[last_idx], "hicarApIp:", 10u) != 0) {
        return HICAR_ERR_PROTO;
    }
    size_t cip_len = seg_len[last_idx] - 10u;
    if (cip_len >= sizeof(out->car_ip)) return HICAR_ERR_PROTO;
    memcpy(out->car_ip, seg_ptr[last_idx] + 10u, cip_len);
    out->car_ip[cip_len] = '\0';
    if (!nb_is_canonical_ipv4(out->car_ip) || strcmp(out->car_ip, out->phone_ip) == 0) {
        return HICAR_ERR_PROTO;
    }

    /* Seg 1: split by '\n' into 4 (DIRECT) or 5 (HOTSPOT) lines */
    const char *ln_ptr[6];
    size_t ln_len[6];
    int nln = 0;
    const char *q = seg_ptr[1];
    const char *qend = seg_ptr[1] + seg_len[1];
    while (nln < 6) {
        const char *nl = (const char *)memchr(q, '\n', (size_t)(qend - q));
        ln_ptr[nln] = q;
        if (!nl) {
            ln_len[nln] = (size_t)(qend - q);
            nln++;
            break;
        }
        ln_len[nln] = (size_t)(nl - q);
        nln++;
        q = nl + 1;
    }
    int want_lines = (out->mode == HICAR_NEARBY_WIFI_HOTSPOT) ? 5 : 4;
    if (nln != want_lines) return HICAR_ERR_PROTO;

    /* Line 0: unescape SSID ('\\' -> '\') */
    size_t sp = 0u;
    for (size_t i = 0u; i < ln_len[0]; i++) {
        char c = ln_ptr[0][i];
        if ((unsigned char)c < 0x20u || (unsigned char)c == 0x7Fu) return HICAR_ERR_PROTO;
        if (c == '\\') {
            if (i + 1u >= ln_len[0] || ln_ptr[0][i + 1u] != '\\') return HICAR_ERR_PROTO;
            i++;
        }
        if (sp + 1u >= sizeof(out->ssid)) return HICAR_ERR_OVERFLOW;
        out->ssid[sp++] = c;
    }
    out->ssid[sp] = '\0';
    if (sp == 0u) return HICAR_ERR_PROTO;

    /* Line 1: BSSID */
    if (!nb_normalize_colon_mac_lower(ln_ptr[1], ln_len[1], out->bssid)) {
        return HICAR_ERR_PROTO;
    }

    /* Line 2: passphrase */
    if (ln_len[2] >= sizeof(out->passphrase)) return HICAR_ERR_PROTO;
    memcpy(out->passphrase, ln_ptr[2], ln_len[2]);
    out->passphrase[ln_len[2]] = '\0';
    if (!nb_is_valid_wpa2_passphrase(out->passphrase)) return HICAR_ERR_PROTO;

    /* Line 3: frequencyMhz */
    uint32_t freq_v = 0u;
    if (!nb_parse_strict_decimal(ln_ptr[3], ln_len[3], &freq_v)) return HICAR_ERR_PROTO;
    int ch = nb_freq_to_channel(freq_v);
    if (ch <= 0) return HICAR_ERR_PROTO;
    out->freq_mhz = freq_v;

    if (out->mode == HICAR_NEARBY_WIFI_HOTSPOT) {
        if (ln_len[4] != 1u || ln_ptr[4][0] != '1') return HICAR_ERR_PROTO;
        uint32_t ip_assign_v = 0u;
        if (!nb_parse_strict_decimal(seg_ptr[4], seg_len[4], &ip_assign_v) || ip_assign_v != 0u) {
            return HICAR_ERR_PROTO;
        }
        out->channel = ch;
    } else {
        out->channel = 0;
    }
    return HICAR_OK;
}

int hicar_nearby_build_wifi_link_frame(uint32_t tag,
                                       const uint8_t *val, uint32_t val_len,
                                       uint8_t *out, size_t cap, size_t *out_len) {
    if (!out || !out_len || (val_len > 0u && !val)) return HICAR_ERR_INVAL;
    uint8_t payload[512];
    size_t ppos = 0u;
    int rc = hicar_nearby_tlv_append(payload, sizeof(payload), &ppos, tag, val, val_len);
    if (rc != HICAR_OK) return rc;
    return hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_WIFI_LINK, 0u, NULL, 0u,
                                     payload, (uint32_t)ppos, out, cap, out_len);
}

/* ============================================================================
 * 7. Stateful Nearby Session & TCP Server (Ch6 Wired + Ch2 BT + Ch3 Wi-Fi)
 * ============================================================================ */

struct hicar_nearby {
    hicar_identity_t                  id;
    hicar_nearby_callbacks_t          cbs;
    hicar_nearby_wireless_callbacks_t wcbs;
    bool                              has_wcbs;

    hicar_nearby_link_t       link_mode;
    bool                      initiator;
    bool                      wifi_preset_auth_done;

    char                      connect_id[7];
    bool                      connect_id_fixed;
    char                      phone_ip[32];
    char                      peer_bt_mac[32];
    char                      peer_wifi_mac[18];

    bool                      handshake_done;
    uint8_t                   hs_seen_mask;
    hicar_nearby_auth_state_t auth_state;
    bool                      has_held_dmsdp;
    hicar_nearby_sock_req_t   held_dmsdp_req;

    /* Active BT Ch2 reconnect auth subchannel tracking */
    char                      pending_auth_tag[64];
    bool                      has_pending_auth_tag;
    bool                      auth_chan_answered;

    /* Wireless 5GHz negotiation & Hotspot configuration */
    hicar_nearby_wifi_conn_info_t hotspot;
    bool                      has_hotspot;
    bool                      auto_send_wifi_link;
    uint32_t                  negotiated_freq_mhz;
    bool                      data_chan_confirmed;
    bool                      wifi_handed_off;

    uint8_t                   rx_buf[HICAR_NEARBY_MAX_FRAME_SIZE + 64u];
    size_t                    rx_len;

    hicar_sock_t              listen_fd;
    hicar_sock_t              client_fd;
};

static void nb_generate_connect_id(char out[7]) {
    uint32_t r = 0u;
    if (hicar_random_bytes((uint8_t *)&r, sizeof(r)) != HICAR_OK) {
        r = (uint32_t)hicar_monotonic_ms() ^ 0x5A3C91u;
    }
    uint32_t val = 100000u + (r % 900000u);
    snprintf(out, 7u, "%06u", (unsigned)val);
}

static int nb_emit_bytes(hicar_nearby_t *nb, const uint8_t *data, size_t len) {
    if (nb->cbs.send_bytes) {
        return nb->cbs.send_bytes(nb->cbs.user, data, len);
    }
    if (nb->client_fd != HICAR_INVALID_SOCK) {
        return nb_sock_send_all(nb->client_fd, data, len);
    }
    return HICAR_ERR_IO;
}

static int nb_send_sock_resp(hicar_nearby_t *nb, uint32_t status, uint32_t port,
                             const hicar_nearby_sock_req_t *req) {
    uint8_t frame[256];
    size_t flen = 0u;
    int rc = hicar_nearby_build_sock_resp_frame(status, port, req,
                                                frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) {
        return rc;
    }
    HICAR_LOGI(TAG, "Nearby TLV 4 resp: biz=%u tag='%s' status=%u port=%u (%zuB)",
               (unsigned)req->business_id, req->tag, (unsigned)status,
               (unsigned)port, flen);
    return nb_emit_bytes(nb, frame, flen);
}

static int nb_send_rfcomm_sock_resp(hicar_nearby_t *nb, uint32_t status, uint32_t scn,
                                    const hicar_nearby_sock_req_t *req,
                                    const uint8_t uuid16_opt[16]) {
    uint8_t frame[256];
    size_t flen = 0u;
    int rc = hicar_nearby_build_rfcomm_sock_resp_frame(status, scn, req, uuid16_opt,
                                                       frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) return rc;
    HICAR_LOGI(TAG, "Nearby BT RFCOMM TLV 4 resp: biz=%u tag='%s' status=%u scn=%u (%zuB)",
               (unsigned)req->business_id, req->tag, (unsigned)status,
               (unsigned)scn, flen);
    return nb_emit_bytes(nb, frame, flen);
}

static int nb_dispatch_open_port(hicar_nearby_t *nb, const hicar_nearby_sock_req_t *req) {
    if ((req->protocol & HICAR_NEARBY_PROTO_TCP) == 0u || !nb->cbs.on_open_biz_port) {
        return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, req);
    }
    uint16_t port = 0u;
    int rc = nb->cbs.on_open_biz_port(nb->cbs.user, req, &port);
    if (rc == HICAR_OK && port > 0u) {
        return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_OK, (uint32_t)port, req);
    }
    return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, req);
}

static int nb_handle_ctrl_frame(hicar_nearby_t *nb, const hicar_nearby_frame_t *fr) {
    hicar_nearby_handshake_req_t req;
    bool has_req = false, has_resp = false, has_tlv7 = false;
    int rc = parse_ctrl_tlvs_internal(fr->payload, fr->payload_len, &req,
                                      &has_req, &has_resp, &has_tlv7);
    if (rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Failed to parse Nearby handshake TLVs rc=%d", rc);
        return rc;
    }

    if (req.has_peer_bt_mac && req.peer_bt_mac[0] != '\0') {
        snprintf(nb->peer_bt_mac, sizeof(nb->peer_bt_mac), "%s", req.peer_bt_mac);
    }

    /* Wired USB Ch6 exact legacy behavior (100% zero regression) */
    if (nb->link_mode == HICAR_NEARBY_LINK_USB) {
        HICAR_LOGI(TAG, "Nearby handshake req: peerVer=%u peerEnc=%u peerId='%s' hasBt=%d",
                   (unsigned)req.peer_ver, (unsigned)req.peer_enc,
                   req.has_peer_id ? req.peer_id : "",
                   req.has_peer_bt_mac ? 1 : 0);

        const char *bt_opt = req.has_peer_bt_mac ? nb->id.bt_mac_str : NULL;
        uint8_t resp[256];
        size_t rlen = 0u;
        rc = hicar_nearby_build_handshake_resp_frame(nb->id.device_id_hex,
                                                     nb->id.tlv6_enc,
                                                     bt_opt,
                                                     resp, sizeof(resp), &rlen);
        if (rc != HICAR_OK) return rc;
        rc = nb_emit_bytes(nb, resp, rlen);
        if (rc != HICAR_OK) return rc;

        nb->handshake_done = true;
        HICAR_LOGI(TAG, "Nearby handshake resp sent (%zuB, TLV6=%u plain)",
                   rlen, (unsigned)nb->id.tlv6_enc);
        if (nb->cbs.on_handshake_done) {
            nb->cbs.on_handshake_done(nb->cbs.user, &req, nb->phone_ip);
        }
        return HICAR_OK;
    }

    /* Wireless Ch2 (BT) / Ch3 (Wi-Fi): bidirectional handshake (phone-first OR car-first) */
    if (req.has_peer_ver) nb->hs_seen_mask |= 0x01u;
    if (req.has_peer_id)  nb->hs_seen_mask |= 0x02u;
    if (req.has_peer_enc) nb->hs_seen_mask |= 0x04u;

    HICAR_LOGI(TAG, "Wireless Nearby ch=%u ctrl: hasReq=%d hasResp=%d ver=%u enc=%u peerId='%.16s'",
               (unsigned)nb->link_mode, has_req ? 1 : 0, has_resp ? 1 : 0,
               (unsigned)req.peer_ver, (unsigned)req.peer_enc,
               req.has_peer_id ? req.peer_id : "");

    if (has_req) {
        const char *bt_opt = has_tlv7 ? nb->id.bt_mac_str : NULL;
        uint8_t resp[256];
        size_t rlen = 0u;
        rc = hicar_nearby_build_handshake_resp_frame(nb->id.device_id_hex,
                                                     0u, /* TLV 6=0 plain wireless Nearby */
                                                     bt_opt,
                                                     resp, sizeof(resp), &rlen);
        if (rc != HICAR_OK) return rc;
        rc = nb_emit_bytes(nb, resp, rlen);
        if (rc != HICAR_OK) return rc;
        HICAR_LOGI(TAG, "Wireless Nearby ch=%u handshake resp sent (%zuB, TLV6=0 plain)",
                   (unsigned)nb->link_mode, rlen);
    }

    bool ready_now = has_req || (has_resp && (nb->hs_seen_mask & 0x05u) == 0x05u);
    if (!nb->handshake_done && ready_now) {
        nb->handshake_done = true;
        if (nb->cbs.on_handshake_done) {
            const char *peer_id_ctx = nb->phone_ip[0] ? nb->phone_ip : nb->peer_bt_mac;
            nb->cbs.on_handshake_done(nb->cbs.user, &req, peer_id_ctx);
        }
    }
    return HICAR_OK;
}

static int nb_handle_sock_req_item(hicar_nearby_t *nb, uint32_t outer_type,
                                   const uint8_t *val, size_t vlen) {
    hicar_nearby_sock_req_t sreq;
    int rc = parse_sock_req_value(outer_type, val, vlen, &sreq);
    if (rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Malformed Nearby TLV 3 socket request rc=%d", rc);
        return rc;
    }

    /* Wireless BT Ch2 RFCOMM subchannel request (protocol bit0 == 0) */
    if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
        (sreq.protocol & HICAR_NEARBY_PROTO_TCP) == 0u) {
        if (sreq.channel == 0u) {
            sreq.channel = HICAR_NEARBY_CHANNEL_BT;
        }
        HICAR_LOGI(TAG, "Nearby BT RFCOMM subchannel req: outer=%u ch=%u biz=%u tag='%s' proto=%u uuidLen=%zu",
                   (unsigned)sreq.outer_type, (unsigned)sreq.channel,
                   (unsigned)sreq.business_id, sreq.tag, (unsigned)sreq.protocol,
                   sreq.uuid_raw_len);

        if (!nb->handshake_done ||
            (sreq.has_uuid && sreq.uuid_raw_len != HICAR_NEARBY_UUID_BYTES) ||
            sreq.business_id != HICAR_BIZ_HICAR_AUTH) {
            return nb_send_rfcomm_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, &sreq, NULL);
        }

        uint8_t scn = HICAR_NEARBY_DEFAULT_AUTH_SCN;
        uint8_t uuid16[16];
        if (sreq.has_uuid && sreq.uuid_raw_len == HICAR_NEARBY_UUID_BYTES) {
            memcpy(uuid16, sreq.uuid_raw, 16u);
        } else {
            memcpy(uuid16, HICAR_NEARBY_UUID_FE36, 16u);
        }

        int orc = HICAR_OK;
        if (nb->has_wcbs && nb->wcbs.on_open_rfcomm_subchannel) {
            orc = nb->wcbs.on_open_rfcomm_subchannel(nb->wcbs.user, &sreq, &scn, uuid16);
        } else if (nb->cbs.on_open_biz_port) {
            uint16_t p = 0u;
            orc = nb->cbs.on_open_biz_port(nb->cbs.user, &sreq, &p);
            if (orc == HICAR_OK && p >= 1u && p <= HICAR_NEARBY_MAX_RFCOMM_SCN) {
                scn = (uint8_t)p;
            }
        }

        if (orc == HICAR_OK && scn >= 1u && scn <= HICAR_NEARBY_MAX_RFCOMM_SCN) {
            nb->auth_state = HICAR_NEARBY_AUTH_IN_PROGRESS;
            return nb_send_rfcomm_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_OK, scn, &sreq, uuid16);
        }
        return nb_send_rfcomm_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, &sreq, NULL);
    }

    /* TCP Socket request (Wired Ch6 & Wireless Wi-Fi Ch3) */
    HICAR_LOGI(TAG, "Nearby sock req: outer=%u ch=%u biz=%u tag='%s' proto=%u (auth_state=%d)",
               (unsigned)sreq.outer_type, (unsigned)sreq.channel,
               (unsigned)sreq.business_id, sreq.tag, (unsigned)sreq.protocol,
               (int)nb->auth_state);

    if (sreq.business_id == HICAR_BIZ_HICAR_AUTH) {
        nb->auth_state = HICAR_NEARBY_AUTH_IN_PROGRESS;
        return nb_dispatch_open_port(nb, &sreq);
    }

    if (sreq.business_id == HICAR_BIZ_DMSDP) {
        if (nb->auth_state == HICAR_NEARBY_AUTH_IDLE ||
            nb->auth_state == HICAR_NEARBY_AUTH_FAILED) {
            HICAR_LOGW(TAG, "Denying biz 20 (DMSDP) because auth_state=%d", (int)nb->auth_state);
            return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, &sreq);
        }
        if (nb->auth_state == HICAR_NEARBY_AUTH_IN_PROGRESS) {
            HICAR_LOGI(TAG, "Holding biz 20 (DMSDP) request until HiChain END_SUCCESS");
            nb->held_dmsdp_req = sreq;
            nb->has_held_dmsdp = true;
            return HICAR_OK;
        }
        return nb_dispatch_open_port(nb, &sreq);
    }

    HICAR_LOGW(TAG, "Denying unsupported businessId=%u tag='%s'",
               (unsigned)sreq.business_id, sreq.tag);
    return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, &sreq);
}

static int nb_handle_sock_resp_item(hicar_nearby_t *nb, uint32_t outer_type,
                                    const uint8_t *val, size_t vlen) {
    hicar_nearby_sock_resp_t sresp;
    int rc = parse_sock_resp_value(outer_type, val, vlen, &sresp);
    if (rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Malformed Nearby TLV 4 response rc=%d", rc);
        return rc;
    }

    if (!nb->has_pending_auth_tag || nb->auth_chan_answered ||
        sresp.business_id != HICAR_BIZ_HICAR_AUTH ||
        strcmp(sresp.tag, nb->pending_auth_tag) != 0) {
        HICAR_LOGD(TAG, "Ignoring unmatched TLV 4 resp biz=%u tag='%s'",
                   (unsigned)sresp.business_id, sresp.tag);
        return HICAR_OK;
    }

    nb->auth_chan_answered = true;
    if (sresp.status != HICAR_NEARBY_SOCK_STATUS_OK ||
        sresp.port < 1u || sresp.port > HICAR_NEARBY_MAX_RFCOMM_SCN) {
        uint32_t st = (sresp.status != HICAR_NEARBY_SOCK_STATUS_OK)
                          ? sresp.status : HICAR_NEARBY_SOCK_STATUS_DENY;
        HICAR_LOGW(TAG, "Active BT reconnect auth subchannel rejected (status=%u port=%u)",
                   (unsigned)st, (unsigned)sresp.port);
        if (nb->has_wcbs && nb->wcbs.on_auth_channel_rejected) {
            nb->wcbs.on_auth_channel_rejected(nb->wcbs.user, st);
        }
        return HICAR_OK;
    }

    nb->auth_state = HICAR_NEARBY_AUTH_IN_PROGRESS;
    const uint8_t *uuid16 = (sresp.has_uuid && sresp.uuid_raw_len == HICAR_NEARBY_UUID_BYTES)
                                ? sresp.uuid_raw : HICAR_NEARBY_UUID_FE36;
    HICAR_LOGI(TAG, "Active BT reconnect auth subchannel ready: remote_scn=%u", (unsigned)sresp.port);
    if (nb->has_wcbs && nb->wcbs.on_auth_channel_ready) {
        nb->wcbs.on_auth_channel_ready(nb->wcbs.user, (uint8_t)sresp.port, uuid16);
    }
    return HICAR_OK;
}

static int nb_handle_data_chan_req_item(hicar_nearby_t *nb, const uint8_t *val, size_t vlen) {
    hicar_nearby_data_chan_req_t dreq;
    int rc = parse_data_chan_req_value(val, vlen, &dreq);
    if (rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Malformed outerType=4 cmd=1 data channel request rc=%d", rc);
        return HICAR_OK; /* Discard malformed request frame without killing session */
    }

    HICAR_LOGI(TAG, "BT DataChannel req: ch=%u 5G=%d 2G=%d bitmap=0x%llx auth=%d",
               (unsigned)dreq.data_channel,
               dreq.cap.has_supports_5g ? (dreq.cap.supports_5g ? 1 : 0) : -1,
               dreq.cap.has_supports_2g ? (dreq.cap.supports_2g ? 1 : 0) : -1,
               (unsigned long long)dreq.cap.channel_bitmap,
               (int)nb->auth_state);

    uint8_t frame[64];
    size_t flen = 0u;
    uint32_t res_code = HICAR_NEARBY_DATA_RES_NO_CHAN;
    uint32_t chosen_freq = 0u;

    if (nb->auth_state != HICAR_NEARBY_AUTH_DONE) {
        res_code = HICAR_NEARBY_DATA_RES_BUSY;
    } else if (dreq.data_channel != HICAR_NEARBY_CHANNEL_WIFI) {
        res_code = HICAR_NEARBY_DATA_RES_NO_CHAN;
    } else if (nb->negotiated_freq_mhz > 0u) {
        /* Phone retried cmd=1 -> idempotently reply the same frequency */
        res_code    = HICAR_NEARBY_DATA_RES_OK;
        chosen_freq = nb->negotiated_freq_mhz;
    } else if (nb->has_wcbs && nb->wcbs.on_data_channel_req) {
        uint32_t cb_freq = nb->has_hotspot ? nb->hotspot.freq_mhz : 0u;
        int cb_rc = nb->wcbs.on_data_channel_req(nb->wcbs.user, &dreq, &cb_freq);
        if (cb_rc == HICAR_OK && nb_freq_to_channel(cb_freq) > 0) {
            res_code    = HICAR_NEARBY_DATA_RES_OK;
            chosen_freq = cb_freq;
        } else if (cb_rc == HICAR_ERR_AGAIN) {
            res_code = HICAR_NEARBY_DATA_RES_BUSY;
        } else {
            res_code = HICAR_NEARBY_DATA_RES_NO_CHAN;
        }
    } else if (nb->has_hotspot && nb_freq_to_channel(nb->hotspot.freq_mhz) > 0) {
        if (hicar_nearby_wifi_cap_can_use(&dreq.cap, nb->hotspot.freq_mhz)) {
            res_code    = HICAR_NEARBY_DATA_RES_OK;
            chosen_freq = nb->hotspot.freq_mhz;
        } else if (nb_is_2g_freq(nb->hotspot.freq_mhz)) {
            /* P2878 real-car /tmp/ap.config.bcm1 defaults to 2.4GHz Ch6 (2437MHz):
             * never hard-reject with NO_CHAN(255) when phone cap reports 5G-only bitmap
             * or supports_2g=0; allow compatible 2.4GHz fallback and return actual freq/ch. */
            res_code    = HICAR_NEARBY_DATA_RES_OK;
            chosen_freq = nb->hotspot.freq_mhz;
        } else {
            res_code = HICAR_NEARBY_DATA_RES_NO_CHAN;
        }
    }

    if (res_code == HICAR_NEARBY_DATA_RES_OK) {
        nb->negotiated_freq_mhz = chosen_freq;
        if (nb_is_2g_freq(chosen_freq)) {
            int ch2g = nb_freq_to_channel(chosen_freq);
            HICAR_LOGW(TAG, "bcm0 is currently on 2.4GHz Ch%d (%u MHz; phone cap 2G=%d 5G=%d bitmap=0x%llx) -> "
                            "allowing 2.4GHz compatibility mode; recommend switching car WLAN hotspot to 5GHz for higher frame rate",
                       ch2g, (unsigned)chosen_freq,
                       dreq.cap.has_supports_2g ? (dreq.cap.supports_2g ? 1 : 0) : -1,
                       dreq.cap.has_supports_5g ? (dreq.cap.supports_5g ? 1 : 0) : -1,
                       (unsigned long long)dreq.cap.channel_bitmap);
        }
    }

    rc = hicar_nearby_build_data_chan_resp_frame(dreq.data_channel, res_code,
                                                 HICAR_NEARBY_ROLE_GO, chosen_freq,
                                                 frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) return rc;
    HICAR_LOGI(TAG, "BT DataChannel cmd=2 resp: ch=%u res=%u role=%u freq=%u MHz (%zuB)",
               (unsigned)dreq.data_channel, (unsigned)res_code,
               (unsigned)HICAR_NEARBY_ROLE_GO, (unsigned)chosen_freq, flen);
    return nb_emit_bytes(nb, frame, flen);
}

static int nb_handle_data_chan_result_item(hicar_nearby_t *nb, const uint8_t *val, size_t vlen) {
    hicar_nearby_data_chan_result_t dres;
    int rc = parse_data_chan_result_value(val, vlen, &dres);
    if (rc != HICAR_OK) {
        HICAR_LOGW(TAG, "Malformed outerType=4 cmd=7 data channel result rc=%d", rc);
        return HICAR_OK;
    }
    HICAR_LOGI(TAG, "BT DataChannel cmd=7 result: ch=%u res=%u role=%u freq=%u MHz",
               (unsigned)dres.data_channel, (unsigned)dres.result,
               (unsigned)dres.peer_role, (unsigned)dres.freq_mhz);

    if (dres.result == HICAR_NEARBY_DATA_RES_OK) {
        nb->data_chan_confirmed = true;
    }

    uint16_t wifi_port = nb->has_hotspot ? nb->hotspot.tcp_port : 0u;
    int cb_rc = HICAR_OK;
    if (nb->has_wcbs && nb->wcbs.on_data_channel_confirmed) {
        cb_rc = nb->wcbs.on_data_channel_confirmed(
            nb->wcbs.user, &dres,
            (dres.result == HICAR_NEARBY_DATA_RES_OK) ? &wifi_port : NULL);
    }

    if (dres.result == HICAR_NEARBY_DATA_RES_OK && cb_rc == HICAR_OK) {
        if (wifi_port > 0u) {
            nb->hotspot.tcp_port = wifi_port;
        }
        if (nb->auto_send_wifi_link) {
            return hicar_nearby_request_wifi_peer_mac(nb);
        }
    }
    return HICAR_OK;
}

static int nb_handle_wifi_link_frame(hicar_nearby_t *nb, const hicar_nearby_frame_t *fr) {
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    int r;
    while ((r = hicar_nearby_tlv_next(fr->payload, fr->payload_len, &pos, &tlv)) > 0) {
        switch (tlv.tag) {
            case HICAR_NEARBY_WLINK_PEER_MAC: {
                if (tlv.len == 4u && memcmp(tlv.val, "busy", 4u) == 0) {
                    HICAR_LOGW(TAG, "Phone replied Wi-Fi link tag=2 'busy'");
                    if (nb->has_wcbs && nb->wcbs.on_wifi_peer_busy) {
                        nb->wcbs.on_wifi_peer_busy(nb->wcbs.user);
                    }
                    break;
                }
                char mac_lower[18];
                if (!nb_normalize_colon_mac_lower((const char *)tlv.val, (size_t)tlv.len, mac_lower)) {
                    HICAR_LOGW(TAG, "Malformed phone Wi-Fi MAC in outerType=33 tag=2 (len=%u)",
                               (unsigned)tlv.len);
                    break;
                }
                snprintf(nb->peer_wifi_mac, sizeof(nb->peer_wifi_mac), "%s", mac_lower);
                HICAR_LOGI(TAG, "Received phone Wi-Fi MAC (tag=2): %.8s...", mac_lower);
                if (nb->has_wcbs && nb->wcbs.on_wifi_peer_mac) {
                    nb->wcbs.on_wifi_peer_mac(nb->wcbs.user, mac_lower);
                }
                if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
                    nb->auto_send_wifi_link && nb->has_hotspot && nb->hotspot.tcp_port > 0u) {
                    int src = hicar_nearby_send_wifi_hotspot_info(nb, &nb->hotspot);
                    if (src != HICAR_OK) {
                        HICAR_LOGW(TAG, "Failed sending Hotspot tag=3 info rc=%d", src);
                        return src;
                    }
                }
                break;
            }
            case HICAR_NEARBY_WLINK_DISCONNECT: {
                uint8_t ack[32];
                size_t alen = 0u;
                int rc = hicar_nearby_build_wifi_link_frame(HICAR_NEARBY_WLINK_DISCONN_ACK,
                                                            NULL, 0u, ack, sizeof(ack), &alen);
                if (rc != HICAR_OK) return rc;
                rc = nb_emit_bytes(nb, ack, alen);
                if (rc != HICAR_OK) return rc;
                HICAR_LOGI(TAG, "Received Wi-Fi disconnect req (tag=5) -> sent ACK (tag=6)");
                if (nb->has_wcbs && nb->wcbs.on_wifi_disconnect_req) {
                    nb->wcbs.on_wifi_disconnect_req(nb->wcbs.user);
                }
                break;
            }
            case HICAR_NEARBY_WLINK_DISCONN_ACK:
                HICAR_LOGI(TAG, "Received Wi-Fi disconnect ACK (tag=6)");
                if (nb->has_wcbs && nb->wcbs.on_wifi_disconnect_ack) {
                    nb->wcbs.on_wifi_disconnect_ack(nb->wcbs.user);
                }
                break;
            default:
                HICAR_LOGD(TAG, "Ignoring outerType=33 tag=%u len=%u",
                           (unsigned)tlv.tag, (unsigned)tlv.len);
                break;
        }
    }
    return (r == 0) ? HICAR_OK : HICAR_OK;
}

static int nb_handle_frame(hicar_nearby_t *nb, const hicar_nearby_frame_t *fr) {
    if (fr->outer_type == HICAR_NEARBY_OUTER_CTRL) {
        return nb_handle_ctrl_frame(nb, fr);
    }

    if (fr->outer_type == HICAR_NEARBY_OUTER_RESOURCE ||
        fr->outer_type == HICAR_NEARBY_OUTER_MSG) {
        size_t pos = 0u;
        hicar_nearby_tlv_t tlv;
        int r;
        while ((r = hicar_nearby_tlv_next(fr->payload, fr->payload_len, &pos, &tlv)) > 0) {
            if (tlv.tag == HICAR_NEARBY_TLV_SOCK_REQ) {
                int rc = nb_handle_sock_req_item(nb, fr->outer_type, tlv.val, (size_t)tlv.len);
                if (rc != HICAR_OK) return rc;
            } else if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
                       nb->initiator &&
                       fr->outer_type == HICAR_NEARBY_OUTER_MSG &&
                       tlv.tag == HICAR_NEARBY_TLV_SOCK_RESP) {
                int rc = nb_handle_sock_resp_item(nb, fr->outer_type, tlv.val, (size_t)tlv.len);
                if (rc != HICAR_OK) return rc;
            } else if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
                       fr->outer_type == HICAR_NEARBY_OUTER_MSG &&
                       tlv.tag == HICAR_NEARBY_MSG_PROBE) {
                uint8_t p_pl[8], p_fr[32];
                size_t ppl = 0u, pfl = 0u;
                int rc = hicar_nearby_tlv_append(p_pl, sizeof(p_pl), &ppl,
                                                 HICAR_NEARBY_MSG_PROBE_ACK, NULL, 0u);
                if (rc == HICAR_OK) {
                    rc = hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_MSG, 0u, NULL, 0u,
                                                   p_pl, (uint32_t)ppl, p_fr, sizeof(p_fr), &pfl);
                }
                if (rc != HICAR_OK) return rc;
                rc = nb_emit_bytes(nb, p_fr, pfl);
                if (rc != HICAR_OK) return rc;
            } else if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
                       fr->outer_type == HICAR_NEARBY_OUTER_RESOURCE &&
                       tlv.tag == HICAR_NEARBY_DATA_CMD_REQ) {
                int rc = nb_handle_data_chan_req_item(nb, tlv.val, (size_t)tlv.len);
                if (rc != HICAR_OK) return rc;
            } else if (nb->link_mode == HICAR_NEARBY_LINK_BLUETOOTH &&
                       fr->outer_type == HICAR_NEARBY_OUTER_RESOURCE &&
                       tlv.tag == HICAR_NEARBY_DATA_CMD_RESULT) {
                int rc = nb_handle_data_chan_result_item(nb, tlv.val, (size_t)tlv.len);
                if (rc != HICAR_OK) return rc;
            } else {
                HICAR_LOGD(TAG, "Ignoring outerType=%u tag=%u (%uB)",
                           (unsigned)fr->outer_type, (unsigned)tlv.tag, (unsigned)tlv.len);
            }
        }
        return (r == 0) ? HICAR_OK : r;
    }

    if (fr->outer_type == HICAR_NEARBY_OUTER_WIFI_LINK &&
        nb->link_mode != HICAR_NEARBY_LINK_USB) {
        return nb_handle_wifi_link_frame(nb, fr);
    }

    HICAR_LOGD(TAG, "Ignoring Nearby outerType=%u (%uB)",
               (unsigned)fr->outer_type, (unsigned)fr->payload_len);
    return HICAR_OK;
}

hicar_nearby_t *hicar_nearby_create(const hicar_identity_t *id,
                                    const hicar_nearby_callbacks_t *cbs) {
    hicar_nearby_t *nb = (hicar_nearby_t *)calloc(1u, sizeof(*nb));
    if (!nb) {
        return NULL;
    }
    if (id) {
        nb->id = *id;
    } else {
        (void)hicar_identity_init_defaults(&nb->id);
    }
    if (cbs) {
        nb->cbs = *cbs;
    }
    nb->link_mode = HICAR_NEARBY_LINK_USB;
    nb->initiator = false;
    nb->listen_fd = HICAR_INVALID_SOCK;
    nb->client_fd = HICAR_INVALID_SOCK;
    nb_generate_connect_id(nb->connect_id);
    return nb;
}

void hicar_nearby_destroy(hicar_nearby_t *nb) {
    if (!nb) return;
    hicar_nearby_close_client(nb);
    hicar_nearby_close_server(nb);
    memset(&nb->hotspot, 0, sizeof(nb->hotspot));
    free(nb);
}

void hicar_nearby_set_wireless_callbacks(hicar_nearby_t *nb,
                                         const hicar_nearby_wireless_callbacks_t *wcbs) {
    if (!nb) return;
    if (wcbs) {
        nb->wcbs     = *wcbs;
        nb->has_wcbs = true;
    } else {
        memset(&nb->wcbs, 0, sizeof(nb->wcbs));
        nb->has_wcbs = false;
    }
}

int hicar_nearby_set_link_mode(hicar_nearby_t *nb, hicar_nearby_link_t link, bool initiator) {
    if (!nb) return HICAR_ERR_INVAL;
    if (link == HICAR_NEARBY_LINK_USB && initiator) {
        return HICAR_ERR_INVAL;
    }
    if (link == HICAR_NEARBY_LINK_WIFI && !initiator) {
        return HICAR_ERR_INVAL;
    }
    nb->link_mode = link;
    nb->initiator = initiator;
    return HICAR_OK;
}

hicar_nearby_link_t hicar_nearby_get_link_mode(const hicar_nearby_t *nb) {
    return nb ? nb->link_mode : HICAR_NEARBY_LINK_USB;
}

bool hicar_nearby_is_initiator(const hicar_nearby_t *nb) {
    return nb ? nb->initiator : false;
}

int hicar_nearby_set_wifi_hotspot_params(hicar_nearby_t *nb,
                                         const hicar_nearby_wifi_conn_info_t *info,
                                         bool auto_send_wifi_link) {
    if (!nb || !info) return HICAR_ERR_INVAL;
    nb->hotspot             = *info;
    nb->has_hotspot         = true;
    nb->auto_send_wifi_link = auto_send_wifi_link;
    return HICAR_OK;
}

void hicar_nearby_reset_session(hicar_nearby_t *nb) {
    if (!nb) return;
    nb->handshake_done        = false;
    nb->hs_seen_mask          = 0u;
    nb->auth_state            = HICAR_NEARBY_AUTH_IDLE;
    nb->has_held_dmsdp        = false;
    memset(&nb->held_dmsdp_req, 0, sizeof(nb->held_dmsdp_req));
    nb->pending_auth_tag[0]   = '\0';
    nb->has_pending_auth_tag  = false;
    nb->auth_chan_answered    = false;
    nb->negotiated_freq_mhz   = 0u;
    nb->data_chan_confirmed   = false;
    nb->wifi_handed_off       = false;
    nb->peer_wifi_mac[0]      = '\0';
    nb->rx_len                = 0u;
    nb->phone_ip[0]           = '\0';
    if (!nb->connect_id_fixed) {
        nb_generate_connect_id(nb->connect_id);
    }
}

int hicar_nearby_set_connect_id(hicar_nearby_t *nb, const char connect_id[6]) {
    if (!nb || !connect_id) {
        return HICAR_ERR_INVAL;
    }
    for (int i = 0; i < 6; i++) {
        if (connect_id[i] < '0' || connect_id[i] > '9') {
            return HICAR_ERR_INVAL;
        }
    }
    memcpy(nb->connect_id, connect_id, 6u);
    nb->connect_id[6]    = '\0';
    nb->connect_id_fixed = true;
    return HICAR_OK;
}

int hicar_nearby_on_connected(hicar_nearby_t *nb, const char *phone_ip) {
    if (!nb) return HICAR_ERR_INVAL;
    hicar_nearby_reset_session(nb);
    if (phone_ip) {
        snprintf(nb->phone_ip, sizeof(nb->phone_ip), "%s", phone_ip);
    }
    if (nb->link_mode == HICAR_NEARBY_LINK_WIFI && nb->wifi_preset_auth_done) {
        nb->auth_state = HICAR_NEARBY_AUTH_DONE;
    }

    uint8_t frame[32];
    size_t flen = 0u;
    int rc = hicar_nearby_build_connect_id_frame(nb->connect_id, frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) {
        return rc;
    }
    HICAR_LOGI(TAG, "Nearby peer connected (ch=%u init=%d peer=%s); sending TLV 15 connectId='%s' (%zuB)",
               (unsigned)nb->link_mode, nb->initiator ? 1 : 0,
               nb->phone_ip[0] ? nb->phone_ip : (nb->peer_bt_mac[0] ? nb->peer_bt_mac : "mock"),
               nb->connect_id, flen);
    rc = nb_emit_bytes(nb, frame, flen);
    if (rc != HICAR_OK) return rc;

    if (nb->initiator) {
        uint8_t req_fr[160];
        size_t rflen = 0u;
        /* Plaintext TLV 5=0 (verified on P20 Pro HarmonyOS 3.0 & HarmonyOS NEXT 5/6) */
        rc = hicar_nearby_build_handshake_req_frame(nb->id.device_id_hex, 0u, NULL,
                                                    req_fr, sizeof(req_fr), &rflen);
        if (rc != HICAR_OK) return rc;
        HICAR_LOGI(TAG, "Nearby initiator ch=%u sending plaintext TLV 1/3/5(0) (%zuB)",
                   (unsigned)nb->link_mode, rflen);
        rc = nb_emit_bytes(nb, req_fr, rflen);
        if (rc != HICAR_OK) return rc;
    }
    return HICAR_OK;
}

int hicar_nearby_start_bt(hicar_nearby_t *nb, bool initiator, const char *peer_bt_mac_opt) {
    if (!nb) return HICAR_ERR_INVAL;
    nb->link_mode             = HICAR_NEARBY_LINK_BLUETOOTH;
    nb->initiator             = initiator;
    nb->wifi_preset_auth_done = false;
    if (peer_bt_mac_opt && peer_bt_mac_opt[0] != '\0') {
        snprintf(nb->peer_bt_mac, sizeof(nb->peer_bt_mac), "%s", peer_bt_mac_opt);
    } else {
        nb->peer_bt_mac[0] = '\0';
    }
    return hicar_nearby_on_connected(nb, NULL);
}

int hicar_nearby_configure_wifi_server(hicar_nearby_t *nb, bool pre_authed) {
    if (!nb) return HICAR_ERR_INVAL;
    nb->link_mode             = HICAR_NEARBY_LINK_WIFI;
    nb->initiator             = true;
    nb->wifi_preset_auth_done = pre_authed;
    return HICAR_OK;
}

int hicar_nearby_start_wifi(hicar_nearby_t *nb, const char *phone_ip, bool pre_authed) {
    if (!nb) return HICAR_ERR_INVAL;
    nb->link_mode             = HICAR_NEARBY_LINK_WIFI;
    nb->initiator             = true;
    nb->wifi_preset_auth_done = pre_authed;
    return hicar_nearby_on_connected(nb, phone_ip);
}

int hicar_nearby_request_bt_auth_channel(hicar_nearby_t *nb, const char *peer_tag) {
    if (!nb || !peer_tag || peer_tag[0] == '\0') return HICAR_ERR_INVAL;
    if (nb->link_mode != HICAR_NEARBY_LINK_BLUETOOTH || !nb->initiator || !nb->handshake_done) {
        return HICAR_ERR_PROTO;
    }
    if (nb->has_pending_auth_tag) {
        return HICAR_ERR_AGAIN;
    }

    uint8_t frame[256];
    size_t flen = 0u;
    int rc = hicar_nearby_build_sock_req_frame(HICAR_NEARBY_OUTER_MSG,
                                               HICAR_NEARBY_CHANNEL_BT,
                                               HICAR_BIZ_HICAR_AUTH,
                                               peer_tag,
                                               HICAR_NEARBY_PROTO_RFCOMM,
                                               NULL, 0u,
                                               frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) return rc;

    snprintf(nb->pending_auth_tag, sizeof(nb->pending_auth_tag), "%s", peer_tag);
    nb->has_pending_auth_tag = true;
    nb->auth_chan_answered   = false;
    HICAR_LOGI(TAG, "Active BT reconnect sending cmd=3 auth subchannel req tag='%s' (%zuB)",
               nb->pending_auth_tag, flen);
    return nb_emit_bytes(nb, frame, flen);
}

int hicar_nearby_request_wifi_peer_mac(hicar_nearby_t *nb) {
    if (!nb) return HICAR_ERR_INVAL;
    if (nb->link_mode != HICAR_NEARBY_LINK_BLUETOOTH || !nb->handshake_done) {
        return HICAR_ERR_PROTO;
    }
    uint8_t frame[32];
    size_t flen = 0u;
    int rc = hicar_nearby_build_wifi_link_frame(HICAR_NEARBY_WLINK_GET_PEER_MAC,
                                                NULL, 0u, frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) return rc;
    HICAR_LOGI(TAG, "BT Ch2 sending outerType=33 tag=1 (request phone Wi-Fi MAC, %zuB)", flen);
    return nb_emit_bytes(nb, frame, flen);
}

int hicar_nearby_send_wifi_hotspot_info(hicar_nearby_t *nb,
                                        const hicar_nearby_wifi_conn_info_t *info) {
    if (!nb || !info) return HICAR_ERR_INVAL;
    if (nb->link_mode != HICAR_NEARBY_LINK_BLUETOOTH || !nb->handshake_done) {
        return HICAR_ERR_PROTO;
    }

    char conn_str[384];
    int rc = hicar_nearby_format_wifi_conn_info(info, conn_str, sizeof(conn_str));
    if (rc != HICAR_OK) return rc;

    uint8_t frame[512];
    size_t flen = 0u;
    rc = hicar_nearby_build_wifi_link_frame(HICAR_NEARBY_WLINK_CONN_INFO,
                                            (const uint8_t *)conn_str,
                                            (uint32_t)strlen(conn_str),
                                            frame, sizeof(frame), &flen);
    /* Wipe temporary plaintext PSK copy on stack before returning! */
    memset(conn_str, 0, sizeof(conn_str));
    if (rc != HICAR_OK) return rc;

    /* NEVER log plaintext passphrase! */
    HICAR_LOGI(TAG, "BT Ch2 sending outerType=33 tag=3 Hotspot info (%s:%u freq=%uMHz ch=%d, %zuB)",
               info->car_ip, (unsigned)info->tcp_port,
               (unsigned)info->freq_mhz,
               info->channel > 0 ? info->channel : nb_freq_to_channel(info->freq_mhz),
               flen);
    return nb_emit_bytes(nb, frame, flen);
}

int hicar_nearby_send_wifi_disconnect(hicar_nearby_t *nb) {
    if (!nb) return HICAR_ERR_INVAL;
    if (nb->link_mode != HICAR_NEARBY_LINK_WIFI || !nb->handshake_done) {
        return HICAR_ERR_PROTO;
    }
    uint8_t frame[32];
    size_t flen = 0u;
    int rc = hicar_nearby_build_wifi_link_frame(HICAR_NEARBY_WLINK_DISCONNECT,
                                                NULL, 0u, frame, sizeof(frame), &flen);
    if (rc != HICAR_OK) return rc;
    HICAR_LOGI(TAG, "Wi-Fi Ch3 sending outerType=33 tag=5 disconnect req (%zuB)", flen);
    return nb_emit_bytes(nb, frame, flen);
}

void hicar_nearby_set_wifi_handed_off(hicar_nearby_t *nb, bool handed_off) {
    if (!nb) return;
    nb->wifi_handed_off = handed_off;
}

bool hicar_nearby_is_wifi_handed_off(const hicar_nearby_t *nb) {
    return nb ? nb->wifi_handed_off : false;
}

int hicar_nearby_on_bt_link_closed(hicar_nearby_t *nb) {
    if (!nb) return HICAR_ERR_INVAL;
    if (nb->wifi_handed_off) {
        HICAR_LOGI(TAG, "BT Ch2 RFCOMM closed after Wi-Fi Ch3 handoff (normal, keeping Wi-Fi projection)");
        return HICAR_OK;
    }
    HICAR_LOGI(TAG, "BT Ch2 RFCOMM closed prior to Wi-Fi handoff -> notifying disconnect");
    if (nb->cbs.on_disconnect) {
        nb->cbs.on_disconnect(nb->cbs.user, HICAR_ERR_IO);
    }
    return HICAR_ERR_IO;
}

int hicar_nearby_feed_bytes(hicar_nearby_t *nb, const uint8_t *data, size_t len) {
    if (!nb || (!data && len > 0u)) {
        return HICAR_ERR_INVAL;
    }
    size_t off = 0u;
    while (off < len) {
        size_t avail = sizeof(nb->rx_buf) - nb->rx_len;
        if (avail == 0u) {
            nb->rx_len = 0u;
            return HICAR_ERR_OVERFLOW;
        }
        size_t take = HICAR_MIN(avail, len - off);
        memcpy(nb->rx_buf + nb->rx_len, data + off, take);
        nb->rx_len += take;
        off += take;

        for (;;) {
            if (nb->rx_len == 0u) break;
            hicar_nearby_frame_t fr;
            int dr = hicar_nearby_frame_decode(nb->rx_buf, nb->rx_len, &fr);
            if (dr == 0) {
                break; /* Need more bytes */
            }
            if (dr < 0) {
                HICAR_LOGE(TAG, "Nearby frame decode error rc=%d (rx_len=%zu)", dr, nb->rx_len);
                nb->rx_len = 0u;
                return dr;
            }
            /* Dispatch frame before shifting buffer (fr pointers reference nb->rx_buf) */
            int hrc = nb_handle_frame(nb, &fr);
            size_t rem = nb->rx_len - fr.wire_len;
            if (rem > 0u) {
                memmove(nb->rx_buf, nb->rx_buf + fr.wire_len, rem);
            }
            nb->rx_len = rem;
            if (hrc != HICAR_OK) {
                return hrc;
            }
        }
    }
    return HICAR_OK;
}

int hicar_nearby_notify_auth_done(hicar_nearby_t *nb, bool success) {
    if (!nb) return HICAR_ERR_INVAL;
    nb->auth_state = success ? HICAR_NEARBY_AUTH_DONE : HICAR_NEARBY_AUTH_FAILED;
    if (!nb->has_held_dmsdp) {
        return HICAR_OK;
    }
    hicar_nearby_sock_req_t req = nb->held_dmsdp_req;
    nb->has_held_dmsdp = false;
    memset(&nb->held_dmsdp_req, 0, sizeof(nb->held_dmsdp_req));

    HICAR_LOGI(TAG, "Flushing held biz 20 (DMSDP) request (auth_success=%d)", success ? 1 : 0);
    if (!success) {
        return nb_send_sock_resp(nb, HICAR_NEARBY_SOCK_STATUS_DENY, 0u, &req);
    }
    return nb_dispatch_open_port(nb, &req);
}

bool hicar_nearby_is_handshake_done(const hicar_nearby_t *nb) {
    return nb ? nb->handshake_done : false;
}

bool hicar_nearby_has_held_dmsdp(const hicar_nearby_t *nb) {
    return nb ? nb->has_held_dmsdp : false;
}

hicar_nearby_auth_state_t hicar_nearby_get_auth_state(const hicar_nearby_t *nb) {
    return nb ? nb->auth_state : HICAR_NEARBY_AUTH_IDLE;
}

const char *hicar_nearby_get_phone_ip(const hicar_nearby_t *nb) {
    return nb ? nb->phone_ip : "";
}

const char *hicar_nearby_get_peer_bt_mac(const hicar_nearby_t *nb) {
    return nb ? nb->peer_bt_mac : "";
}

const char *hicar_nearby_get_peer_wifi_mac(const hicar_nearby_t *nb) {
    return nb ? nb->peer_wifi_mac : "";
}

uint32_t hicar_nearby_get_negotiated_freq(const hicar_nearby_t *nb) {
    return nb ? nb->negotiated_freq_mhz : 0u;
}

const char *hicar_nearby_get_connect_id(const hicar_nearby_t *nb) {
    return nb ? nb->connect_id : "";
}

/* ============================================================================
 * 8. Cross-Platform TCP Server API
 * ============================================================================ */

int hicar_nearby_listen(hicar_nearby_t *nb, const char *bind_ip, uint16_t port,
                        uint16_t *out_bound_port) {
    if (!nb) return HICAR_ERR_INVAL;
    nb_sock_init_once();
    hicar_nearby_close_server(nb);

    hicar_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == HICAR_INVALID_SOCK) {
        return HICAR_ERR_IO;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (bind_ip && bind_ip[0] != '\0' && strcmp(bind_ip, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            nb_sock_close(&fd);
            return HICAR_ERR_INVAL;
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        nb_sock_close(&fd);
        return HICAR_ERR_IO;
    }
    if (listen(fd, 4) != 0) {
        nb_sock_close(&fd);
        return HICAR_ERR_IO;
    }
    nb_sock_set_nonblock(fd);

    if (out_bound_port) {
        struct sockaddr_in actual;
        socklen_t alen = (socklen_t)sizeof(actual);
        memset(&actual, 0, sizeof(actual));
        if (getsockname(fd, (struct sockaddr *)&actual, &alen) == 0) {
            *out_bound_port = ntohs(actual.sin_port);
        } else {
            *out_bound_port = port;
        }
    }

    nb->listen_fd = fd;
    return HICAR_OK;
}

int hicar_nearby_poll(hicar_nearby_t *nb, int timeout_ms) {
    if (!nb) return HICAR_ERR_INVAL;
    if (nb->listen_fd == HICAR_INVALID_SOCK && nb->client_fd == HICAR_INVALID_SOCK) {
        return HICAR_OK;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    int maxfd = -1;
    if (nb->listen_fd != HICAR_INVALID_SOCK) {
        FD_SET(nb->listen_fd, &rfds);
#ifndef _WIN32
        if ((int)nb->listen_fd > maxfd) maxfd = (int)nb->listen_fd;
#endif
    }
    if (nb->client_fd != HICAR_INVALID_SOCK) {
        FD_SET(nb->client_fd, &rfds);
#ifndef _WIN32
        if ((int)nb->client_fd > maxfd) maxfd = (int)nb->client_fd;
#endif
    }

    struct timeval tv;
    if (timeout_ms < 0) timeout_ms = 0;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int sel = select(maxfd + 1, &rfds, NULL, NULL, &tv);
    if (sel <= 0) {
        return HICAR_OK;
    }

    if (nb->listen_fd != HICAR_INVALID_SOCK && FD_ISSET(nb->listen_fd, &rfds)) {
        struct sockaddr_in peer;
        socklen_t plen = (socklen_t)sizeof(peer);
        memset(&peer, 0, sizeof(peer));
        hicar_sock_t cfd = accept(nb->listen_fd, (struct sockaddr *)&peer, &plen);
        if (cfd != HICAR_INVALID_SOCK) {
            nb_sock_close(&nb->client_fd);
            nb_sock_set_nonblock(cfd);
            int nodelay = 1;
            (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY,
                             (const char *)&nodelay, sizeof(nodelay));
            nb->client_fd = cfd;
            char ipbuf[32];
            ipbuf[0] = '\0';
            (void)inet_ntop(AF_INET, &peer.sin_addr, ipbuf, (socklen_t)sizeof(ipbuf));
            int crc = hicar_nearby_on_connected(nb, ipbuf);
            if (crc != HICAR_OK) {
                nb_sock_close(&nb->client_fd);
                if (nb->cbs.on_disconnect) {
                    nb->cbs.on_disconnect(nb->cbs.user, crc);
                }
                return crc;
            }
        }
    }

    if (nb->client_fd != HICAR_INVALID_SOCK && FD_ISSET(nb->client_fd, &rfds)) {
        uint8_t tmp[4096];
#ifdef _WIN32
        int r = recv(nb->client_fd, (char *)tmp, (int)sizeof(tmp), 0);
        if (r > 0) {
            int frc = hicar_nearby_feed_bytes(nb, tmp, (size_t)r);
            if (frc != HICAR_OK) {
                nb_sock_close(&nb->client_fd);
                if (nb->cbs.on_disconnect) {
                    nb->cbs.on_disconnect(nb->cbs.user, frc);
                }
                return frc;
            }
        } else if (r == 0 || WSAGetLastError() != WSAEWOULDBLOCK) {
            nb_sock_close(&nb->client_fd);
            if (nb->cbs.on_disconnect) {
                nb->cbs.on_disconnect(nb->cbs.user, HICAR_ERR_IO);
            }
        }
#else
        ssize_t r = recv(nb->client_fd, tmp, sizeof(tmp), 0);
        if (r > 0) {
            int frc = hicar_nearby_feed_bytes(nb, tmp, (size_t)r);
            if (frc != HICAR_OK) {
                nb_sock_close(&nb->client_fd);
                if (nb->cbs.on_disconnect) {
                    nb->cbs.on_disconnect(nb->cbs.user, frc);
                }
                return frc;
            }
        } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            nb_sock_close(&nb->client_fd);
            if (nb->cbs.on_disconnect) {
                nb->cbs.on_disconnect(nb->cbs.user, HICAR_ERR_IO);
            }
        }
#endif
    }

    return HICAR_OK;
}

void hicar_nearby_close_client(hicar_nearby_t *nb) {
    if (!nb) return;
    nb_sock_close(&nb->client_fd);
}

void hicar_nearby_close_server(hicar_nearby_t *nb) {
    if (!nb) return;
    nb_sock_close(&nb->listen_fd);
}

int hicar_nearby_get_listen_fd(const hicar_nearby_t *nb) {
    if (!nb || nb->listen_fd == HICAR_INVALID_SOCK) return -1;
    return (int)nb->listen_fd;
}

int hicar_nearby_get_client_fd(const hicar_nearby_t *nb) {
    if (!nb || nb->client_fd == HICAR_INVALID_SOCK) return -1;
    return (int)nb->client_fd;
}
