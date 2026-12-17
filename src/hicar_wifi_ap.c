/**
 * @file hicar_wifi_ap.c
 * @brief VW Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) `bcm0` 5GHz SoftAP
 *        infrastructure manager, RAM incremental PF merger + 30s keepalive,
 *        `auto_bcm2` scan backoff, `castd` stop interlock, symmetric CarPlay /
 *        ICCOA / HiCar arbitration, `/tmp/hicar_wireless_info.json` publisher,
 *        and `last_peer_bt.txt` persistence.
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
#include <sys/stat.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#if defined(__QNX__) || defined(__QNXNTO__) || defined(__APPLE__) || defined(__FreeBSD__)
#include <net/if_dl.h>
#endif
#include <netinet/in.h>
#if defined(__QNX__) || defined(__QNXNTO__)
#include <sys/poll.h>
#else
#include <poll.h>
#endif
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cJSON.h"
#include "hicar_wifi_ap.h"

#define TAG "WIFI_AP"

/* ============================================================================
 * 1. Cross-Platform Locks, Socket Init & QNX /tmp Flat-File Helpers
 * ============================================================================ */

#ifdef _WIN32
typedef CRITICAL_SECTION hwifi_mutex_t;
static inline void hwifi_lock_init(hwifi_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void hwifi_lock_destroy(hwifi_mutex_t *m) { DeleteCriticalSection(m); }
static inline void hwifi_lock(hwifi_mutex_t *m)         { EnterCriticalSection(m); }
static inline void hwifi_unlock(hwifi_mutex_t *m)       { LeaveCriticalSection(m); }

static LONG g_hwifi_wsa_init = 0;
static void hwifi_ensure_wsa(void) {
    if (InterlockedCompareExchange(&g_hwifi_wsa_init, 1, 0) == 0) {
        WSADATA wsa;
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    }
}

static int64_t hwifi_get_pid(void) {
    return (int64_t)_getpid();
}
#else
typedef pthread_mutex_t hwifi_mutex_t;
static inline void hwifi_lock_init(hwifi_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void hwifi_lock_destroy(hwifi_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void hwifi_lock(hwifi_mutex_t *m)         { pthread_mutex_lock(m); }
static inline void hwifi_unlock(hwifi_mutex_t *m)       { pthread_mutex_unlock(m); }

static void hwifi_ensure_wsa(void) {
}

static int64_t hwifi_get_pid(void) {
    return (int64_t)getpid();
}
#endif

static bool hwifi_write_flat_file(const char *path, const char *data, size_t len, unsigned mode) {
    if (!path || path[0] == '\0' || (!data && len > 0u)) {
        return false;
    }
#ifdef _WIN32
    (void)mode;
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    size_t wr = (len > 0u) ? fwrite(data, 1u, len, fp) : 0u;
    fflush(fp);
    fclose(fp);
    return (wr == len);
#else
    /* QNX /tmp RAMFS safe: single open with O_TRUNC, zero mkdir, zero rename! */
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);
    if (fd < 0) return false;
    size_t off = 0u;
    bool ok = true;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        off += (size_t)n;
    }
    (void)fchmod(fd, (mode_t)mode);
    close(fd);
    (void)chmod(path, (mode_t)mode);
    return ok;
#endif
}

static void hwifi_remove_flat_file(const char *path) {
    if (!path || path[0] == '\0') return;
#ifdef _WIN32
    (void)remove(path);
#else
    (void)unlink(path);
#endif
}

static size_t hwifi_read_file_buf(const char *path, char *dst, size_t cap) {
    if (!path || !dst || cap == 0u) return 0u;
    dst[0] = '\0';
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0u;
    size_t n = fread(dst, 1u, cap - 1u, fp);
    dst[n] = '\0';
    fclose(fp);
    return n;
}

static char *trim_inplace(char *s) {
    if (!s) return s;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0u &&
           (s[len - 1u] == ' ' || s[len - 1u] == '\t' ||
            s[len - 1u] == '\r' || s[len - 1u] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

static bool ascii_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; p++) {
        size_t i = 0u;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static int append_str(char *dst, size_t cap, size_t *pos, const char *src, size_t len) {
    if (!dst || !pos || !src) return HICAR_ERR_INVAL;
    if (*pos + len + 1u > cap) return HICAR_ERR_OVERFLOW;
    if (len > 0u) {
        memcpy(dst + *pos, src, len);
        *pos += len;
    }
    dst[*pos] = '\0';
    return HICAR_OK;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_mac_flexible(const char *str, uint8_t out[6]) {
    if (!str || !out) return false;
    /* Accept "AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", or 12 hex chars */
    size_t slen = strlen(str);
    if (slen == 17u) {
        char sep = str[2];
        if (sep != ':' && sep != '-') return false;
        for (int i = 0; i < 6; i++) {
            int hi = hex_nibble(str[i * 3]);
            int lo = hex_nibble(str[i * 3 + 1]);
            if (hi < 0 || lo < 0) return false;
            if (i < 5 && str[i * 3 + 2] != sep) return false;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }
    if (slen == 12u) {
        for (int i = 0; i < 6; i++) {
            int hi = hex_nibble(str[i * 2]);
            int lo = hex_nibble(str[i * 2 + 1]);
            if (hi < 0 || lo < 0) return false;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }
    return false;
}

static bool mac_is_placeholder_or_zero(const uint8_t mac[6]) {
    static const uint8_t k_zero[6]  = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t k_dummy[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    return (memcmp(mac, k_zero, 6u) == 0) || (memcmp(mac, k_dummy, 6u) == 0);
}

/* ============================================================================
 * 2. Channel/Frequency Conversion, Phone IP Picker, QR URL & ap.config Parser
 * ============================================================================ */

uint32_t hicar_wifi_channel_to_freq_mhz(int channel) {
    if (channel >= 1 && channel <= 13) {
        return (uint32_t)(2407 + channel * 5);
    }
    if (channel == 14) {
        return 2484u;
    }
    if (channel >= 32 && channel <= 177) {
        return (uint32_t)(5000 + channel * 5);
    }
    return 0u;
}

int hicar_wifi_freq_to_channel(uint32_t freq_mhz) {
    if (freq_mhz == 2484u) {
        return 14;
    }
    if (freq_mhz >= 2412u && freq_mhz <= 2472u && ((freq_mhz - 2407u) % 5u) == 0u) {
        return (int)((freq_mhz - 2407u) / 5u);
    }
    if (freq_mhz >= 5160u && freq_mhz <= 5885u && (freq_mhz % 5u) == 0u) {
        return (int)((freq_mhz - 5000u) / 5u);
    }
    return 0;
}

bool hicar_wifi_is_5ghz_non_dfs(int channel) {
    switch (channel) {
        case 36: case 40: case 44: case 48:
        case 149: case 153: case 157: case 161: case 165:
            return true;
        default:
            return false;
    }
}

void hicar_wifi_derive_subnet_24(const char *ip, char out_cidr[32]) {
    if (!out_cidr) return;
    unsigned a = 10u, b = 174u, c = 189u, d = 1u;
    if (ip && sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
        a <= 255u && b <= 255u && c <= 255u && d <= 255u) {
        snprintf(out_cidr, 32u, "%u.%u.%u.0/24", a, b, c);
    } else {
        snprintf(out_cidr, 32u, "%s", HICAR_WIFI_AP_DEFAULT_SUBNET);
    }
}

int hicar_wifi_pick_phone_ip(const char *car_ip, char out_phone_ip[32]) {
    if (!car_ip || !out_phone_ip) return HICAR_ERR_INVAL;
    unsigned a = 0u, b = 0u, c = 0u, d = 0u;
    char extra = '\0';
    if (sscanf(car_ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4 ||
        a > 255u || b > 255u || c > 255u || d > 255u) {
        return HICAR_ERR_INVAL;
    }
    /* Match OpenHC WifiConnectionInfo.pickPhoneAddress: pick first in .2..100 != car_ip
     * (on P2878 10.174.189.1 -> 10.174.189.2, cleanly avoiding dnsmasq DHCP .128..247). */
    unsigned host = (d == 2u) ? 3u : 2u;
    snprintf(out_phone_ip, 32u, "%u.%u.%u.%u", a, b, c, host);
    return HICAR_OK;
}

int hicar_wifi_build_qr_url(const char *device_name,
                            const char *bt_mac,
                            const char *model_id_8hex,
                            const char *pin6,
                            bool supports_usb,
                            char *out_url,
                            size_t out_cap) {
    if (!device_name || !bt_mac || !model_id_8hex || !pin6 || !out_url || out_cap < 64u) {
        return HICAR_ERR_INVAL;
    }

    uint8_t mac[6];
    if (!parse_mac_flexible(bt_mac, mac) || mac_is_placeholder_or_zero(mac)) {
        return HICAR_ERR_INVAL;
    }
    char mac_upper[18];
    snprintf(mac_upper, sizeof(mac_upper), "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    if (strlen(model_id_8hex) != 8u) {
        return HICAR_ERR_INVAL;
    }
    char mod6[7], sub2[3];
    for (int i = 0; i < 8; i++) {
        if (hex_nibble(model_id_8hex[i]) < 0) return HICAR_ERR_INVAL;
        char uc = (char)toupper((unsigned char)model_id_8hex[i]);
        if (i < 6) mod6[i] = uc;
        else       sub2[i - 6] = uc;
    }
    mod6[6] = '\0';
    sub2[2] = '\0';

    if (strlen(pin6) != 6u) {
        return HICAR_ERR_INVAL;
    }
    for (int i = 0; i < 6; i++) {
        if (pin6[i] < '0' || pin6[i] > '9') return HICAR_ERR_INVAL;
    }

    /* Sanitize display name per OpenHC PairingQrCode.displayName:
     * trim leading/trailing whitespace, replace & = # % + ?, whitespace, control chars with '_'. */
    char clean_name[64];
    const char *s = device_name;
    while (*s != '\0' && isspace((unsigned char)*s)) s++;
    size_t slen = strlen(s);
    while (slen > 0u && isspace((unsigned char)s[slen - 1u])) slen--;
    if (slen == 0u || slen >= sizeof(clean_name)) {
        return HICAR_ERR_INVAL;
    }
    for (size_t i = 0u; i < slen; i++) {
        unsigned char ch = (unsigned char)s[i];
        bool bad = (ch < 0x20u || ch == 0x7Fu || isspace(ch) ||
                    ch == '&' || ch == '=' || ch == '#' ||
                    ch == '%' || ch == '+' || ch == '?');
        clean_name[i] = bad ? '_' : (char)ch;
    }
    clean_name[slen] = '\0';

    int n = snprintf(out_url, out_cap,
                     "hicar://car/connect?devicename=%s&mac=%s&moduleid=%s&submoduleid=%s&pin=%s&ability=%s",
                     clean_name, mac_upper, mod6, sub2, pin6, supports_usb ? "6" : "4");
    if (n <= 0 || (size_t)n >= out_cap) {
        out_url[0] = '\0';
        return HICAR_ERR_OVERFLOW;
    }
    return HICAR_OK;
}

static int wifi_ap_parse_conf_text_ex(const char *text, hicar_wifi_ap_info_t *out, bool emit_warns) {
    if (!text || !out) {
        return HICAR_ERR_INVAL;
    }

    memset(out, 0, sizeof(*out));
    snprintf(out->iface, sizeof(out->iface), "%s", HICAR_WIFI_AP_DEFAULT_IFACE);
    snprintf(out->ip_addr, sizeof(out->ip_addr), "%s", HICAR_WIFI_AP_DEFAULT_IP);
    hicar_wifi_derive_subnet_24(out->ip_addr, out->subnet_cidr);
    out->nearby_tcp_port = HICAR_PF_PORT_NEARBY_TCP;

    const char *p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        while (llen > 0u && (p[llen - 1u] == '\r' || p[llen - 1u] == '\n')) {
            llen--;
        }

        char line[512];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';

            char *s = line;
            while (*s == ' ' || *s == '\t') s++;
            if (*s != '\0' && *s != '#') {
                char *eq = strchr(s, '=');
                if (eq) {
                    *eq = '\0';
                    char *key = trim_inplace(s);
                    char *val = eq + 1;

                    if (strcmp(key, "ssid") == 0) {
                        /* Preserve SSID verbatim (spaces inside SSID are legal in 802.11) */
                        snprintf(out->ssid, sizeof(out->ssid), "%s", val);
                    } else if (strcmp(key, "wpa_passphrase") == 0) {
                        /* Preserve WPA2 passphrase verbatim; NEVER log this value! */
                        snprintf(out->psk, sizeof(out->psk), "%s", val);
                    } else if (strcmp(key, "interface") == 0) {
                        char *tv = trim_inplace(val);
                        if (tv[0] != '\0') {
                            snprintf(out->iface, sizeof(out->iface), "%s", tv);
                        }
                    } else if (strcmp(key, "hw_mode") == 0) {
                        char *tv = trim_inplace(val);
                        snprintf(out->hw_mode, sizeof(out->hw_mode), "%s", tv);
                    } else if (strcmp(key, "channel") == 0) {
                        char *tv = trim_inplace(val);
                        out->channel  = atoi(tv);
                        out->freq_mhz = hicar_wifi_channel_to_freq_mhz(out->channel);
                    } else if (strcmp(key, "ignore_broadcast_ssid") == 0) {
                        char *tv = trim_inplace(val);
                        out->ignore_broadcast_ssid = atoi(tv);
                        out->ssid_hidden = (out->ignore_broadcast_ssid != 0);
                    } else if (strcmp(key, "bssid") == 0) {
                        char *tv = trim_inplace(val);
                        uint8_t mac[6];
                        if (parse_mac_flexible(tv, mac)) {
                            memcpy(out->bssid_bytes, mac, 6u);
                            snprintf(out->bssid, sizeof(out->bssid),
                                     "%02x:%02x:%02x:%02x:%02x:%02x",
                                     mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                            out->has_bssid = true;
                        }
                    }
                }
            }
        }

        if (!nl) break;
        p = nl + 1;
    }

    if (emit_warns) {
        if (out->ssid_hidden) {
            HICAR_LOGW(TAG, "SoftAP %s has ignore_broadcast_ssid=%d (hidden SSID)! "
                            "Enable hotspot visibility in MIB3 WLAN settings for reliable wireless join!",
                       out->iface, out->ignore_broadcast_ssid);
        }

        if (out->channel > 0 && out->freq_mhz >= 5000u && !hicar_wifi_is_5ghz_non_dfs(out->channel)) {
            HICAR_LOGW(TAG, "SoftAP %s channel=%d (%u MHz) is DFS/non-standard; non-DFS UNII-1/3 preferred",
                       out->iface, out->channel, (unsigned)out->freq_mhz);
        }
    }

    out->valid = (out->ssid[0] != '\0' && strlen(out->psk) >= 8u);
    return out->valid ? HICAR_OK : HICAR_ERR_PROTO;
}

int hicar_wifi_ap_parse_conf_text(const char *text, hicar_wifi_ap_info_t *out) {
    return wifi_ap_parse_conf_text_ex(text, out, true);
}

static int wifi_ap_read_conf_file_ex(const char *conf_path, hicar_wifi_ap_info_t *out, bool emit_warns) {
    if (!conf_path || conf_path[0] == '\0' || !out) {
        return HICAR_ERR_INVAL;
    }
    char buf[8192];
    size_t n = hwifi_read_file_buf(conf_path, buf, sizeof(buf));
    if (n == 0u) {
        memset(out, 0, sizeof(*out));
        snprintf(out->iface, sizeof(out->iface), "%s", HICAR_WIFI_AP_DEFAULT_IFACE);
        snprintf(out->ip_addr, sizeof(out->ip_addr), "%s", HICAR_WIFI_AP_DEFAULT_IP);
        hicar_wifi_derive_subnet_24(out->ip_addr, out->subnet_cidr);
        out->nearby_tcp_port = HICAR_PF_PORT_NEARBY_TCP;
        return HICAR_ERR_NOT_FOUND;
    }
    int rc = wifi_ap_parse_conf_text_ex(buf, out, emit_warns);
    if (rc == HICAR_OK) {
        snprintf(out->conf_path, sizeof(out->conf_path), "%s", conf_path);
    }
    return rc;
}

int hicar_wifi_ap_read_conf_file(const char *conf_path, hicar_wifi_ap_info_t *out) {
    return wifi_ap_read_conf_file_ex(conf_path, out, true);
}

static int wifi_ap_discover_conf_ex(const char *primary_path,
                                    const char *fallback_path,
                                    const char *expected_iface,
                                    hicar_wifi_ap_info_t *out,
                                    bool emit_warns) {
    if (!out) {
        return HICAR_ERR_INVAL;
    }

    const char *cands[2] = { NULL, NULL };
    size_t n_cands = 0u;

    const char *p0 = (primary_path && primary_path[0] != '\0')
                         ? primary_path
                         : HICAR_WIFI_AP_DEFAULT_CONF_PATH;
    cands[n_cands++] = p0;

    if (fallback_path != NULL) {
        if (fallback_path[0] != '\0' && strcmp(fallback_path, p0) != 0) {
            cands[n_cands++] = fallback_path;
        }
    } else if (strcmp(p0, HICAR_WIFI_AP_DEFAULT_CONF_PATH) == 0) {
        /* P2878 real-car hostapd-2.5-wapi writes /tmp/ap.config.bcm1 with interface=bcm0! */
        cands[n_cands++] = HICAR_WIFI_AP_FALLBACK_CONF_PATH;
    }

    int last_rc = HICAR_ERR_NOT_FOUND;
    for (size_t i = 0u; i < n_cands; i++) {
        hicar_wifi_ap_info_t cand;
        int rc = wifi_ap_read_conf_file_ex(cands[i], &cand, emit_warns);
        if (rc == HICAR_OK && cand.valid) {
            if (expected_iface && expected_iface[0] != '\0' &&
                strcmp(cand.iface, expected_iface) != 0) {
                if (emit_warns) {
                    HICAR_LOGW(TAG, "Ignoring AP conf %s: interface='%s' != expected '%s'",
                               cands[i], cand.iface, expected_iface);
                }
                last_rc = HICAR_ERR_PROTO;
                continue;
            }
            snprintf(cand.conf_path, sizeof(cand.conf_path), "%s", cands[i]);
            *out = cand;
            return HICAR_OK;
        }
        if (rc != HICAR_ERR_NOT_FOUND) {
            last_rc = rc;
        }
    }

    memset(out, 0, sizeof(*out));
    snprintf(out->iface, sizeof(out->iface), "%s",
             (expected_iface && expected_iface[0] != '\0') ? expected_iface : HICAR_WIFI_AP_DEFAULT_IFACE);
    snprintf(out->ip_addr, sizeof(out->ip_addr), "%s", HICAR_WIFI_AP_DEFAULT_IP);
    hicar_wifi_derive_subnet_24(out->ip_addr, out->subnet_cidr);
    out->nearby_tcp_port = HICAR_PF_PORT_NEARBY_TCP;
    return last_rc;
}

int hicar_wifi_ap_discover_conf(const char *primary_path,
                                const char *fallback_path,
                                const char *expected_iface,
                                hicar_wifi_ap_info_t *out) {
    return wifi_ap_discover_conf_ex(primary_path, fallback_path, expected_iface, out, true);
}

int hicar_wifi_ap_query_iface_addr(const char *iface,
                                   char *out_ip, size_t ip_cap,
                                   char *out_bssid, size_t bssid_cap,
                                   uint8_t out_mac[6]) {
    if (out_ip && ip_cap > 0u) {
        snprintf(out_ip, ip_cap, "%s", HICAR_WIFI_AP_DEFAULT_IP);
    }
    if (out_bssid && bssid_cap > 0u) {
        out_bssid[0] = '\0';
    }
    if (out_mac) {
        memset(out_mac, 0, 6u);
    }
    if (!iface || iface[0] == '\0') {
        return HICAR_ERR_INVAL;
    }

#ifdef _WIN32
    (void)iface;
    return HICAR_ERR_NOT_FOUND;
#else
    struct ifaddrs *iflist = NULL;
    if (getifaddrs(&iflist) != 0 || !iflist) {
        return HICAR_ERR_IO;
    }

    bool got_ip  = false;
    bool got_mac = false;

    for (struct ifaddrs *ifa = iflist; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        if (strcmp(ifa->ifa_name, iface) != 0) continue;

        if (ifa->ifa_addr->sa_family == AF_INET && !got_ip) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            char ip_tmp[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &sin->sin_addr, ip_tmp, sizeof(ip_tmp)) != NULL) {
                if (out_ip && ip_cap > 0u) {
                    snprintf(out_ip, ip_cap, "%s", ip_tmp);
                }
                got_ip = true;
            }
        }
#ifdef AF_LINK
        else if (ifa->ifa_addr->sa_family == AF_LINK && !got_mac) {
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen == 6) {
                const uint8_t *ll = (const uint8_t *)CLLADDR(sdl);
                if (out_mac) {
                    memcpy(out_mac, ll, 6u);
                }
                if (out_bssid && bssid_cap > 0u) {
                    /* Always lowercase aa:bb:cc:dd:ee:ff per OpenHC WifiConnectionInfo */
                    snprintf(out_bssid, bssid_cap, "%02x:%02x:%02x:%02x:%02x:%02x",
                             ll[0], ll[1], ll[2], ll[3], ll[4], ll[5]);
                }
                got_mac = true;
            }
        }
#endif
    }

    freeifaddrs(iflist);
    return (got_ip || got_mac) ? HICAR_OK : HICAR_ERR_NOT_FOUND;
#endif
}

/* ============================================================================
 * 3. P2878 PF RAM Incremental Merger (OpenBSD 4.x QNX 6.6 Compliant)
 * ============================================================================ */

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

static bool pf_line_has_token(const char *tr, const char *tok) {
    if (!tr || !tok || tok[0] == '\0') return false;
    size_t tlen = strlen(tok);
    const char *p = tr;
    while ((p = strstr(p, tok)) != NULL) {
        bool left_ok  = (p == tr) || isspace((unsigned char)p[-1]);
        bool right_ok = (p[tlen] == '\0') || isspace((unsigned char)p[tlen]);
        if (left_ok && right_ok) {
            return true;
        }
        p += tlen;
    }
    return false;
}

static bool pf_line_has_on_iface(const char *tr, const char *iface) {
    if (!tr || !iface || iface[0] == '\0') return false;
    size_t ilen = strlen(iface);
    const char *p = tr;
    while ((p = strstr(p, "on ")) != NULL) {
        bool left_ok = (p == tr) || isspace((unsigned char)p[-1]);
        if (left_ok) {
            const char *q = p + 3;
            while (*q == ' ' || *q == '\t') q++;
            if (strncmp(q, iface, ilen) == 0 &&
                (q[ilen] == '\0' || isspace((unsigned char)q[ilen]))) {
                return true;
            }
        }
        p += 3;
    }
    return false;
}

static bool pf_line_matches_proto(const char *tr, const char *proto) {
    if (!tr || !proto) return false;
    const char *p = strstr(tr, "proto");
    if (!p) return false;
    size_t plen = strlen(proto);
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    if (strncmp(p, proto, plen) == 0 &&
        (p[plen] == '\0' || isspace((unsigned char)p[plen]))) {
        return true;
    }
    if (*p == '{') {
        const char *rb = strchr(p, '}');
        if (!rb) return false;
        const char *q = p + 1;
        while (q < rb) {
            const char *hit = strstr(q, proto);
            if (!hit || hit >= rb) break;
            bool left_ok  = !isalpha((unsigned char)hit[-1]);
            bool right_ok = !isalpha((unsigned char)hit[plen]);
            if (left_ok && right_ok) {
                return true;
            }
            q = hit + 1;
        }
    }
    return false;
}

/* Parse `port [=|>=|<=] <lo>[:<hi>]` after `port ` token; check if [lo..hi] covers or equals [want_s..want_e]. */
static bool pf_line_port_range_check(const char *tr, uint16_t want_s, uint16_t want_e, bool exact_only) {
    if (!tr || want_s == 0u || want_e < want_s) return false;

    const char *p = strstr(tr, "port");
    while (p != NULL) {
        bool left_ok = (p == tr) || isspace((unsigned char)p[-1]);
        if (left_ok && (p[4] == ' ' || p[4] == '\t')) {
            const char *q = p + 4;
            while (*q == ' ' || *q == '\t') q++;
            if (*q == '=') {
                q++;
                while (*q == ' ' || *q == '\t') q++;
            }
            if (isdigit((unsigned char)*q)) {
                char *end1 = NULL;
                unsigned long lo = strtoul(q, &end1, 10);
                unsigned long hi = lo;
                if (end1 && *end1 == ':') {
                    char *end2 = NULL;
                    hi = strtoul(end1 + 1, &end2, 10);
                    end1 = end2;
                }
                if (end1 && (*end1 == '\0' || isspace((unsigned char)*end1) ||
                             *end1 == ',' || *end1 == '}')) {
                    if (exact_only) {
                        if (lo == (unsigned long)want_s && hi == (unsigned long)want_e) {
                            return true;
                        }
                    } else {
                        if (lo <= (unsigned long)want_s && hi >= (unsigned long)want_e) {
                            return true;
                        }
                    }
                }
            }
        }
        p = strstr(p + 4, "port");
    }
    return false;
}

int hicar_wifi_pf_strip_queue_clause(const char *line, char *out_buf, size_t out_cap) {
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

bool hicar_wifi_pf_has_hicar_rules(const char *live_r,
                                   const char *iface,
                                   uint16_t tcp_start,
                                   uint16_t tcp_end,
                                   uint16_t udp_start,
                                   uint16_t udp_end) {
    if (!live_r || !iface || iface[0] == '\0') {
        return false;
    }
    if (tcp_start == 0u) tcp_start = HICAR_WIFI_PF_TCP_PORT_START;
    if (tcp_end == 0u)   tcp_end   = HICAR_WIFI_PF_TCP_PORT_END;
    if (udp_start == 0u) udp_start = HICAR_WIFI_PF_UDP_PORT_START;
    if (udp_end == 0u)   udp_end   = HICAR_WIFI_PF_UDP_PORT_END;

    bool has_tcp = false;
    bool has_udp = false;
    bool has_qr  = false;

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
            if (pf_line_starts_kw(tr, "pass") &&
                strstr(tr, " in ") != NULL &&
                pf_line_has_on_iface(tr, iface)) {
                if (pf_line_matches_proto(tr, "tcp")) {
                    if (pf_line_port_range_check(tr, tcp_start, tcp_end, false)) {
                        has_tcp = true;
                    }
                    if (pf_line_port_range_check(tr, HICAR_WIFI_PF_QR_HTTP_PORT,
                                                 HICAR_WIFI_PF_QR_HTTP_PORT, false)) {
                        has_qr = true;
                    }
                }
                if (pf_line_matches_proto(tr, "udp") &&
                    pf_line_port_range_check(tr, udp_start, udp_end, false)) {
                    has_udp = true;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return has_tcp && has_udp && has_qr;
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

/* Strictly match ONLY our own HiCar bcm0 rules (7200:7205, 7203:7205, 6036) so
 * ICCOA 57209/15550, OEM 6030, bcm2 {2012,8080}, 50421, ncm0, carplay0 stay untouched! */
static bool pf_line_is_our_hicar_rule(const char *tr, const char *iface,
                                      uint16_t tcp_start, uint16_t tcp_end,
                                      uint16_t udp_start, uint16_t udp_end) {
    if (!pf_line_starts_kw(tr, "pass") || strstr(tr, " in ") == NULL) {
        return false;
    }
    if (!pf_line_has_on_iface(tr, iface)) {
        return false;
    }
    if (pf_line_matches_proto(tr, "tcp") && !pf_line_matches_proto(tr, "udp") &&
        (pf_line_port_range_check(tr, tcp_start, tcp_end, true) ||
         pf_line_port_range_check(tr, HICAR_WIFI_PF_QR_HTTP_PORT,
                                  HICAR_WIFI_PF_QR_HTTP_PORT, true))) {
        return true;
    }
    if (pf_line_matches_proto(tr, "udp") && !pf_line_matches_proto(tr, "tcp") &&
        pf_line_port_range_check(tr, udp_start, udp_end, true)) {
        return true;
    }
    return false;
}

static bool pf_line_is_iface_catchall_block(const char *tr, const char *iface) {
    if (!pf_line_starts_kw(tr, "block")) {
        return false;
    }
    if (pf_line_has_on_iface(tr, iface)) {
        char to_iface[48];
        snprintf(to_iface, sizeof(to_iface), "to (%s", iface);
        if (strstr(tr, "from any") != NULL && strstr(tr, to_iface) != NULL) {
            return true;
        }
        if (pf_line_has_token(tr, "all") && !pf_line_has_token(tr, "out")) {
            return true;
        }
        return false;
    }
    /* Global catch-all block rules: `block all`, `block drop all`, `block drop in all`,
     * `block return all`, `block return in all`, with or without trailing queue/label. */
    if (!pf_line_has_token(tr, "on") &&
        pf_line_has_token(tr, "all") &&
        !pf_line_has_token(tr, "out")) {
        return true;
    }
    return false;
}

static int emit_hicar_pf_rules(char *out_buf, size_t out_cap, size_t *pos,
                               const char *rule_tcp, size_t n_tcp,
                               const char *rule_udp, size_t n_udp,
                               const char *rule_qr,  size_t n_qr) {
    int rc = append_str(out_buf, out_cap, pos, rule_tcp, n_tcp);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, pos, "\n", 1u);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, pos, rule_udp, n_udp);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, pos, "\n", 1u);
    if (rc != HICAR_OK) return rc;
    rc = append_str(out_buf, out_cap, pos, rule_qr, n_qr);
    if (rc != HICAR_OK) return rc;
    return append_str(out_buf, out_cap, pos, "\n", 1u);
}

int hicar_wifi_pf_build_merged_conf(const char *etc_pf_conf,
                                    const char *live_r,
                                    const char *live_n,
                                    const char *iface,
                                    const char *subnet_cidr,
                                    uint16_t tcp_start,
                                    uint16_t tcp_end,
                                    uint16_t udp_start,
                                    uint16_t udp_end,
                                    bool strip_queues,
                                    char *out_buf,
                                    size_t out_cap) {
    if (!iface || iface[0] == '\0' || !subnet_cidr || subnet_cidr[0] == '\0' ||
        !out_buf || out_cap < 256u) {
        return HICAR_ERR_INVAL;
    }
    if (tcp_start == 0u) tcp_start = HICAR_WIFI_PF_TCP_PORT_START;
    if (tcp_end == 0u)   tcp_end   = HICAR_WIFI_PF_TCP_PORT_END;
    if (udp_start == 0u) udp_start = HICAR_WIFI_PF_UDP_PORT_START;
    if (udp_end == 0u)   udp_end   = HICAR_WIFI_PF_UDP_PORT_END;
    if (tcp_end < tcp_start || udp_end < udp_start) {
        return HICAR_ERR_INVAL;
    }

    char tcp_port_expr[32];
    char udp_port_expr[32];
    if (tcp_start == tcp_end) {
        snprintf(tcp_port_expr, sizeof(tcp_port_expr), "%u", (unsigned)tcp_start);
    } else {
        snprintf(tcp_port_expr, sizeof(tcp_port_expr), "%u:%u",
                 (unsigned)tcp_start, (unsigned)tcp_end);
    }
    if (udp_start == udp_end) {
        snprintf(udp_port_expr, sizeof(udp_port_expr), "%u", (unsigned)udp_start);
    } else {
        snprintf(udp_port_expr, sizeof(udp_port_expr), "%u:%u",
                 (unsigned)udp_start, (unsigned)udp_end);
    }

    char rule_tcp[256];
    char rule_udp[256];
    char rule_qr[256];
    /* Strict QNX 6.6 / OpenBSD 4.x PF syntax verified on P2878:
     * explicit `inet` prevents dual-stack AF error on `(bcm0)`, and
     * `source-track rule` is required before `max-src-nodes` / `max-src-states`. */
    int n_tcp = snprintf(rule_tcp, sizeof(rule_tcp),
                         "pass in quick on %s inet proto tcp from %s to (%s) port %s keep state (max %u, source-track rule, max-src-nodes %u, max-src-states %u)",
                         iface, subnet_cidr, iface, tcp_port_expr,
                         (unsigned)HICAR_WIFI_PF_MAX_STATES,
                         (unsigned)HICAR_WIFI_PF_MAX_SRC_NODES,
                         (unsigned)HICAR_WIFI_PF_MAX_SRC_STATES);
    int n_udp = snprintf(rule_udp, sizeof(rule_udp),
                         "pass in quick on %s inet proto udp from %s to (%s) port %s keep state (max %u, source-track rule, max-src-nodes %u, max-src-states %u)",
                         iface, subnet_cidr, iface, udp_port_expr,
                         (unsigned)HICAR_WIFI_PF_MAX_STATES,
                         (unsigned)HICAR_WIFI_PF_MAX_SRC_NODES,
                         (unsigned)HICAR_WIFI_PF_MAX_SRC_STATES);
    int n_qr  = snprintf(rule_qr, sizeof(rule_qr),
                         "pass in quick on %s inet proto tcp from %s to (%s) port %u keep state (max %u, source-track rule, max-src-nodes %u)",
                         iface, subnet_cidr, iface,
                         (unsigned)HICAR_WIFI_PF_QR_HTTP_PORT,
                         (unsigned)HICAR_WIFI_PF_QR_MAX_STATES,
                         (unsigned)HICAR_WIFI_PF_MAX_SRC_NODES);
    if (n_tcp <= 0 || (size_t)n_tcp >= sizeof(rule_tcp) ||
        n_udp <= 0 || (size_t)n_udp >= sizeof(rule_udp) ||
        n_qr  <= 0 || (size_t)n_qr  >= sizeof(rule_qr)) {
        return HICAR_ERR_OVERFLOW;
    }

    size_t pos = 0u;
    out_buf[0] = '\0';
    bool saw_skip_lo0 = false;
    int rc;

    /* Strict OpenBSD/QNX PF section order:
     * 1. Macros -> 2. Tables -> 3. Options -> 4. Scrub -> 5. ALTQ/Queue -> 6. NAT/RDR -> 7. Filter */
    if (!strip_queues) {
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

    /* 5. Queueing definitions from /etc/pf.conf ONLY when !strip_queues */
    if (!strip_queues) {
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

    /* 7. Filter rules: preserve ALL live rules (bcm2 {2012,8080}, 50421, ncm0, carplay0,
     *    and ICCOA 57209/15550), deduplicate only our own HiCar port-range rules, and insert
     *    our rules strictly BEFORE the catch-all `block ... on <iface>` / `block ... all`. */
    bool inserted = false;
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
                if (tr[0] != '\0' && tr[0] != '#' && !pf_line_starts_kw(tr, "scrub")) {
                    if (pf_line_is_our_hicar_rule(tr, iface, tcp_start, tcp_end, udp_start, udp_end)) {
                        /* Skip old copy so repeated merges stay 100% idempotent */
                    } else {
                        if (!inserted && pf_line_is_iface_catchall_block(tr, iface)) {
                            rc = emit_hicar_pf_rules(out_buf, out_cap, &pos,
                                                     rule_tcp, (size_t)n_tcp,
                                                     rule_udp, (size_t)n_udp,
                                                     rule_qr,  (size_t)n_qr);
                            if (rc != HICAR_OK) return rc;
                            inserted = true;
                        }
                        const char *emit = tr;
                        if (strip_queues) {
                            if (hicar_wifi_pf_strip_queue_clause(tr, stripped, sizeof(stripped)) == HICAR_OK) {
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
            }
            if (!nl) break;
            p = nl + 1;
        }
    }

    if (!inserted) {
        rc = emit_hicar_pf_rules(out_buf, out_cap, &pos,
                                 rule_tcp, (size_t)n_tcp,
                                 rule_udp, (size_t)n_udp,
                                 rule_qr,  (size_t)n_qr);
        if (rc != HICAR_OK) return rc;
    }

    return HICAR_OK;
}

/* ============================================================================
 * 4. Persistent Last Trusted Phone BT MAC (`last_peer_bt.txt`, 0600)
 * ============================================================================ */

int hicar_wifi_save_last_peer_bt(const char *path,
                                 const char *peer_bt_mac,
                                 const char *peer_name_opt) {
    if (!path || path[0] == '\0' || !peer_bt_mac) {
        return HICAR_ERR_INVAL;
    }
    uint8_t mac[6];
    if (!parse_mac_flexible(peer_bt_mac, mac) || mac_is_placeholder_or_zero(mac)) {
        return HICAR_ERR_INVAL;
    }

    char clean_name[96];
    clean_name[0] = '\0';
    if (peer_name_opt && peer_name_opt[0] != '\0') {
        size_t j = 0u;
        for (size_t i = 0u; peer_name_opt[i] != '\0' && j + 1u < sizeof(clean_name); i++) {
            unsigned char c = (unsigned char)peer_name_opt[i];
            if (c == '\r' || c == '\n' || c == '\t') continue;
            clean_name[j++] = (char)c;
        }
        clean_name[j] = '\0';
    }

    char content[160];
    int clen;
    if (clean_name[0] != '\0') {
        clen = snprintf(content, sizeof(content), "%02X:%02X:%02X:%02X:%02X:%02X\t%s\n",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], clean_name);
    } else {
        clen = snprintf(content, sizeof(content), "%02X:%02X:%02X:%02X:%02X:%02X\n",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    if (clen <= 0 || (size_t)clen >= sizeof(content)) {
        return HICAR_ERR_OVERFLOW;
    }

    /* Atomic persist write (.new + fsync + chmod 0600 + rename) for /mnt/persist_new/vw_hicar/ */
    char tmp_path[320];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.new", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return HICAR_ERR_OVERFLOW;
    }

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        return HICAR_ERR_IO;
    }
    size_t wr = fwrite(content, 1u, (size_t)clen, fp);
    int fl = fflush(fp);
#ifndef _WIN32
    int fd = fileno(fp);
    if (fd >= 0) {
        (void)fsync(fd);
    }
#endif
    fclose(fp);

    if (wr != (size_t)clen || fl != 0) {
        (void)remove(tmp_path);
        return HICAR_ERR_IO;
    }

#ifdef _WIN32
    if (!MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        (void)remove(path);
        if (rename(tmp_path, path) != 0) {
            (void)remove(tmp_path);
            return HICAR_ERR_IO;
        }
    }
#else
    (void)chmod(tmp_path, 0600);
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return HICAR_ERR_IO;
    }
#endif
    return HICAR_OK;
}

int hicar_wifi_load_last_peer_bt(const char *path,
                                 char *out_bt_mac,
                                 size_t mac_cap,
                                 char *out_peer_name_opt,
                                 size_t name_cap) {
    if (!path || path[0] == '\0' || !out_bt_mac || mac_cap < 18u) {
        return HICAR_ERR_INVAL;
    }
    out_bt_mac[0] = '\0';
    if (out_peer_name_opt && name_cap > 0u) {
        out_peer_name_opt[0] = '\0';
    }

    char buf[256];
    if (hwifi_read_file_buf(path, buf, sizeof(buf)) == 0u) {
        return HICAR_ERR_NOT_FOUND;
    }

    /* First line only */
    char *nl = strpbrk(buf, "\r\n");
    if (nl) *nl = '\0';

    char *tab = strchr(buf, '\t');
    char *name_part = NULL;
    if (tab) {
        *tab = '\0';
        name_part = trim_inplace(tab + 1);
    }
    char *mac_part = trim_inplace(buf);

    uint8_t mac[6];
    if (!parse_mac_flexible(mac_part, mac) || mac_is_placeholder_or_zero(mac)) {
        return HICAR_ERR_PROTO;
    }
    snprintf(out_bt_mac, mac_cap, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (out_peer_name_opt && name_cap > 0u && name_part && name_part[0] != '\0') {
        snprintf(out_peer_name_opt, name_cap, "%s", name_part);
    }
    return HICAR_OK;
}

int hicar_wifi_ap_parse_hostapd_status(const char *status_text, hicar_hostapd_status_t *out) {
    if (!status_text || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    bool saw_any = false;
    const char *p = status_text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;

        char line[512];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *tr = trim_inplace(line);
            char *eq = strchr(tr, '=');
            if (eq) {
                *eq = '\0';
                char *k = trim_inplace(tr);
                char *v = trim_inplace(eq + 1);
                if (strcmp(k, "state") == 0) {
                    saw_any = true;
                    out->enabled = (strcmp(v, "ENABLED") == 0);
                } else if (strcmp(k, "freq") == 0) {
                    unsigned long fv = strtoul(v, NULL, 10);
                    if (fv >= 2412ul && fv <= 5885ul) {
                        out->freq_mhz = (uint32_t)fv;
                        saw_any = true;
                    }
                } else if (strcmp(k, "channel") == 0) {
                    long chv = strtol(v, NULL, 10);
                    if (chv >= 1 && chv <= 177) {
                        out->channel = (int)chv;
                        saw_any = true;
                    }
                } else if (strcmp(k, "ssid[0]") == 0 && v[0] != '\0') {
                    snprintf(out->ssid, sizeof(out->ssid), "%s", v);
                    saw_any = true;
                } else if (strcmp(k, "bssid[0]") == 0) {
                    uint8_t mac[6];
                    if (parse_mac_flexible(v, mac) && !mac_is_placeholder_or_zero(mac)) {
                        memcpy(out->bssid_bytes, mac, 6u);
                        snprintf(out->bssid, sizeof(out->bssid),
                                 "%02x:%02x:%02x:%02x:%02x:%02x",
                                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                        out->has_bssid = true;
                        saw_any = true;
                    }
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    if (out->freq_mhz > 0u && out->channel <= 0) {
        out->channel = hicar_wifi_freq_to_channel(out->freq_mhz);
    } else if (out->channel > 0 && out->freq_mhz == 0u) {
        out->freq_mhz = hicar_wifi_channel_to_freq_mhz(out->channel);
    }
    if (out->freq_mhz > 0u) {
        int derived = hicar_wifi_freq_to_channel(out->freq_mhz);
        if (derived > 0) {
            out->channel = derived;
        }
    }

    return (saw_any && (out->freq_mhz > 0u || out->channel > 0)) ? HICAR_OK : HICAR_ERR_NOT_FOUND;
}

static bool wl_parse_chanspec_token(const char *tok, int *out_ch, uint32_t *out_freq) {
    if (!tok || !out_ch || !out_freq) return false;
    const char *p = tok;
    while (*p == ' ' || *p == '\t') p++;
    /* Optional band prefix: "2g1", "5g36/40", "2.4g6" */
    if ((p[0] == '2' || p[0] == '5') && (p[1] == 'g' || p[1] == 'G')) {
        p += 2;
    } else if (strncmp(p, "2.4g", 4u) == 0 || strncmp(p, "2.4G", 4u) == 0) {
        p += 4;
    }
    if (!isdigit((unsigned char)*p)) return false;
    char *endp = NULL;
    long ch = strtol(p, &endp, 10);
    if (!endp || endp == p || ch < 1 || ch > 177) return false;
    /* Valid trailing chars in Broadcom chanspec: EOL, space, '/', 'l', 'u', '(', ',' */
    char c = *endp;
    if (c != '\0' && !isspace((unsigned char)c) && c != '/' &&
        c != 'l' && c != 'L' && c != 'u' && c != 'U' && c != '(' && c != ',') {
        return false;
    }
    uint32_t freq = hicar_wifi_channel_to_freq_mhz((int)ch);
    if (freq == 0u) return false;
    *out_ch = (int)ch;
    *out_freq = freq;
    return true;
}

int hicar_wifi_ap_parse_wl_chanspec(const char *text, int *out_channel, uint32_t *out_freq_mhz) {
    if (!text || !out_channel || !out_freq_mhz) return HICAR_ERR_INVAL;
    *out_channel = 0;
    *out_freq_mhz = 0u;

    /* Pass 1: Look for explicit `Chanspec:` or `Channel:` / `Primary channel:` lines (`wl status`). */
    const char *p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char line[256];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *tr = trim_inplace(line);
            const char *kw = strstr(tr, "Chanspec:");
            if (kw) {
                const char *ch_kw = strstr(kw + 9, "channel");
                if (!ch_kw) ch_kw = strstr(kw + 9, "Channel");
                if (ch_kw) {
                    if (wl_parse_chanspec_token(ch_kw + 7, out_channel, out_freq_mhz)) {
                        return HICAR_OK;
                    }
                } else if (wl_parse_chanspec_token(kw + 9, out_channel, out_freq_mhz)) {
                    return HICAR_OK;
                }
            }
            kw = strstr(tr, "Primary channel:");
            if (kw && wl_parse_chanspec_token(kw + 16, out_channel, out_freq_mhz)) {
                return HICAR_OK;
            }
            if (strncmp(tr, "Channel:", 8u) == 0 &&
                wl_parse_chanspec_token(tr + 8, out_channel, out_freq_mhz)) {
                return HICAR_OK;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    /* Pass 2: Plain `wl chanspec` output (e.g. "1 (0x1001)", "36/40 (0xd826)", "11l"). */
    p = text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char line[256];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *tr = trim_inplace(line);
            if (tr[0] != '\0' && strchr(tr, ':') == NULL &&
                wl_parse_chanspec_token(tr, out_channel, out_freq_mhz)) {
                return HICAR_OK;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    return HICAR_ERR_NOT_FOUND;
}

int hicar_wifi_ap_parse_wpa_status(const char *status_text, hicar_wpa_status_t *out) {
    if (!status_text || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    const char *p = status_text;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char line[512];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *tr = trim_inplace(line);
            char *eq = strchr(tr, '=');
            if (eq) {
                *eq = '\0';
                char *k = trim_inplace(tr);
                char *v = trim_inplace(eq + 1);
                if (strcmp(k, "wpa_state") == 0) {
                    out->completed = (strcmp(v, "COMPLETED") == 0);
                } else if (strcmp(k, "freq") == 0) {
                    unsigned long fv = strtoul(v, NULL, 10);
                    if (fv >= 2412ul && fv <= 5885ul) {
                        out->freq_mhz = (uint32_t)fv;
                        out->channel = hicar_wifi_freq_to_channel((uint32_t)fv);
                    }
                } else if (strcmp(k, "ssid") == 0 && v[0] != '\0') {
                    snprintf(out->ssid, sizeof(out->ssid), "%s", v);
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return (out->freq_mhz > 0u && out->channel > 0) ? HICAR_OK : HICAR_ERR_NOT_FOUND;
}

int hicar_wifi_ap_format_assoclist_summary(const char *raw,
                                           char *out_buf,
                                           size_t out_cap,
                                           int *out_count) {
    if (out_count) *out_count = 0;
    if (!out_buf || out_cap < 16u) return HICAR_ERR_INVAL;
    if (!raw || raw[0] == '\0') {
        snprintf(out_buf, out_cap, "count=0");
        return HICAR_OK;
    }

    int count = 0;
    char prefixes[4][12];
    int n_pref = 0;

    const char *p = raw;
    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t llen = nl ? (size_t)(nl - p) : strlen(p);
        if (llen > 0u && p[llen - 1u] == '\r') llen--;
        char line[256];
        if (llen > 0u && llen < sizeof(line)) {
            memcpy(line, p, llen);
            line[llen] = '\0';
            char *tr = trim_inplace(line);
            const char *tok = tr;
            if (ascii_contains_ci(tr, "assoclist")) {
                tok = tr + 9;
                while (*tok == ' ' || *tok == '\t' || *tok == ':') tok++;
            }
            /* Trim trailing whitespace from token */
            char mac_tok[32];
            size_t mlen = 0u;
            while (tok[mlen] != '\0' && tok[mlen] != ' ' && tok[mlen] != '\t' && mlen + 1u < sizeof(mac_tok)) {
                mac_tok[mlen] = tok[mlen];
                mlen++;
            }
            mac_tok[mlen] = '\0';
            uint8_t mac[6];
            if (parse_mac_flexible(mac_tok, mac)) {
                count++;
                if (n_pref < 4) {
                    snprintf(prefixes[n_pref], sizeof(prefixes[n_pref]),
                             "%02x:%02x:%02x...",
                             (unsigned)mac[0], (unsigned)mac[1], (unsigned)mac[2]);
                    n_pref++;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    if (out_count) *out_count = count;
    if (count == 0) {
        snprintf(out_buf, out_cap, "count=0");
        return HICAR_OK;
    }

    size_t pos = 0u;
    int w = snprintf(out_buf, out_cap, "count=%d [", count);
    if (w > 0 && (size_t)w < out_cap) pos = (size_t)w;
    for (int i = 0; i < n_pref; i++) {
        if (i > 0 && pos + 2u < out_cap) {
            out_buf[pos++] = ',';
        }
        w = snprintf(out_buf + pos, out_cap - pos, "%s", prefixes[i]);
        if (w > 0 && pos + (size_t)w < out_cap) pos += (size_t)w;
    }
    if (count > n_pref && pos + 4u < out_cap) {
        w = snprintf(out_buf + pos, out_cap - pos, ",...");
        if (w > 0 && pos + (size_t)w < out_cap) pos += (size_t)w;
    }
    if (pos + 2u <= out_cap) {
        out_buf[pos++] = ']';
        out_buf[pos]   = '\0';
    }
    return HICAR_OK;
}

/* ============================================================================
 * 5. Stateful Manager Definition & QNX Production PF Backend
 * ============================================================================ */

struct hicar_wifi_ap {
    char     iface[32];
    char     ap_conf_path[256];
    char     ap_conf_fallback_path[256];
    char     default_ip[32];
    char     etc_pf_path[256];
    char     pf_tmp_path[256];
    char     pf_err_path[256];
    char     pf_fail_path[256];
    char     startup_flag_path[256];
    char     wireless_info_path[256];
    char     last_peer_bt_path[256];
    char     wpa_bcm2_ctrl_path[256];
    char     hostapd_ctrl_dir[256];
    int    (*read_hostapd_status)(void *user, const char *iface, char *out_buf, size_t cap);
    void    *hostapd_user;
    int    (*read_wl_chanspec)(void *user, const char *iface, char *out_buf, size_t cap);
    void    *wl_user;
    int    (*read_wpa_bcm2_status)(void *user, char *out_buf, size_t cap);
    void    *wpa_status_user;
    int    (*send_wpa_bcm2_cmd)(void *user, const char *cmd, char *out_reply, size_t cap);
    void    *wpa_cmd_user;
    int    (*read_wl_assoclist)(void *user, const char *iface, char *out_buf, size_t cap);
    char     castd_host[64];
    uint16_t castd_port;
    uint16_t tcp_port_start;
    uint16_t tcp_port_end;
    uint16_t udp_port_start;
    uint16_t udp_port_end;
    uint32_t pf_keepalive_ms;
    uint32_t pf_boot_defer_ms;

    char     iccoa_active_path[256];
    char     carplay_active_path[256];
    char     cl_status_path[256];
    char     bridge_state_path[256];
    char     proj_owner_path[256];
    int      active_stale_sec;
    int      bridge_stale_sec;

    bool                has_custom_pf_ops;
    hicar_wifi_pf_ops_t pf_ops;

    hwifi_mutex_t          lock;
    hicar_wifi_ap_info_t   info;
    hicar_wifi_ap_stats_t  stats;
    uint64_t               created_ms;
    uint64_t               last_pf_check_ms;
    uint32_t               pf_next_interval_ms;
    uint32_t               pf_altq_busy_streak;
    bool                   has_pf_check;
    bool                   pf_applied_once;
    bool                   pf_in_flight;
    bool                   pf_boot_defer_logged;
    bool                   info_loaded_once;
    bool                   carplay_hint;
    bool                   usb_apple_present;
    bool                   bcm2_scan_backed_off;
    uint32_t               wpa_seq;
    uint32_t               hapd_seq;
    char                   last_rf_probe_sig[160];
};

static bool pf_text_has_rule(const char *txt) {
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

#if defined(__QNX__) || defined(__QNXNTO__)

static const char *qnx_pfctl_bin(void) {
    if (access("/mnt/app/armle/sbin/pfctl", X_OK) == 0) {
        return "/mnt/app/armle/sbin/pfctl";
    }
    return "pfctl";
}

static int qnx_run_shell_cmd(const char *cmd) {
    int rc = system(cmd);
    if (rc == -1) {
        return HICAR_ERR_IO;
    }
    if (WIFEXITED(rc) && WEXITSTATUS(rc) == 0) {
        return HICAR_OK;
    }
    return HICAR_ERR_IO;
}

static int qnx_pf_read_cmd(const char *flag, char *out_buf, size_t cap) {
    if (!flag || !out_buf || cap == 0u) return HICAR_ERR_INVAL;
    out_buf[0] = '\0';
    hwifi_remove_flat_file(HICAR_WIFI_PF_LIVE_TMP_PATH);
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s %s >%s 2>/dev/null",
             qnx_pfctl_bin(), flag, HICAR_WIFI_PF_LIVE_TMP_PATH);
    int st = system(cmd);
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        hwifi_remove_flat_file(HICAR_WIFI_PF_LIVE_TMP_PATH);
        HICAR_LOGW(TAG, "pfctl %s failed (wait_st=%d exited=%d exit_code=%d) -> skipping PF overwrite",
                   flag, st,
                   (st != -1 && WIFEXITED(st)) ? 1 : 0,
                   (st != -1 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1);
        return HICAR_ERR_IO;
    }
    size_t n = hwifi_read_file_buf(HICAR_WIFI_PF_LIVE_TMP_PATH, out_buf, cap);
    hwifi_remove_flat_file(HICAR_WIFI_PF_LIVE_TMP_PATH);
    if (strcmp(flag, "-sr") == 0 && (n == 0u || !pf_text_has_rule(out_buf))) {
        out_buf[0] = '\0';
        HICAR_LOGW(TAG, "pfctl -sr returned empty/blank rules (len=%zu) -> refusing to overwrite PF", n);
        return HICAR_ERR_IO;
    }
    return HICAR_OK;
}

static int qnx_pf_read_live_rules(void *user, char *out_buf, size_t cap) {
    (void)user;
    return qnx_pf_read_cmd("-sr", out_buf, cap);
}

static int qnx_pf_read_live_nat(void *user, char *out_buf, size_t cap) {
    (void)user;
    return qnx_pf_read_cmd("-sn", out_buf, cap);
}

static int qnx_pf_read_etc(void *user, char *out_buf, size_t cap) {
    const hicar_wifi_ap_t *ap = (const hicar_wifi_ap_t *)user;
    const char *path = (ap && ap->etc_pf_path[0]) ? ap->etc_pf_path : HICAR_WIFI_AP_DEFAULT_ETC_PF;
    (void)hwifi_read_file_buf(path, out_buf, cap);
    return HICAR_OK;
}

static int qnx_pf_dry_run_file(void *user, const char *conf_path, const char *err_path) {
    (void)user;
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s -nf %s >/dev/null 2>%s",
             qnx_pfctl_bin(), conf_path, err_path);
    return qnx_run_shell_cmd(cmd);
}

static int qnx_pf_apply_file(void *user, const char *conf_path, const char *err_path) {
    (void)user;
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "%s -f %s >/dev/null 2>%s",
             qnx_pfctl_bin(), conf_path, err_path);
    return qnx_run_shell_cmd(cmd);
}

#endif /* __QNX__ || __QNXNTO__ */

void hicar_wifi_ap_config_init(hicar_wifi_ap_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->iface               = HICAR_WIFI_AP_DEFAULT_IFACE;
    cfg->ap_conf_path        = HICAR_WIFI_AP_DEFAULT_CONF_PATH;
    cfg->default_ip          = HICAR_WIFI_AP_DEFAULT_IP;
    cfg->etc_pf_path         = HICAR_WIFI_AP_DEFAULT_ETC_PF;
    cfg->pf_tmp_path         = HICAR_WIFI_PF_TMP_PATH;
    cfg->pf_err_path         = HICAR_WIFI_PF_ERR_PATH;
    cfg->pf_fail_path        = HICAR_WIFI_PF_FAIL_PATH;
    cfg->wireless_info_path  = HICAR_WIFI_WIRELESS_INFO_PATH;
    cfg->last_peer_bt_path   = HICAR_WIFI_LAST_PEER_BT_PATH;
    cfg->wpa_bcm2_ctrl_path  = HICAR_WIFI_WPA_BCM2_CTRL_PATH;
    cfg->castd_host          = HICAR_WIFI_CASTD_HOST;
    cfg->castd_port          = HICAR_WIFI_CASTD_PORT;
    cfg->tcp_port_start      = HICAR_WIFI_PF_TCP_PORT_START;
    cfg->tcp_port_end        = HICAR_WIFI_PF_TCP_PORT_END;
    cfg->udp_port_start      = HICAR_WIFI_PF_UDP_PORT_START;
    cfg->udp_port_end        = HICAR_WIFI_PF_UDP_PORT_END;
    cfg->pf_keepalive_ms     = HICAR_WIFI_PF_KEEPALIVE_MS;
    cfg->iccoa_active_path   = HICAR_WIFI_ICCOA_ACTIVE_PATH;
    cfg->carplay_active_path = HICAR_WIFI_CARPLAY_ACTIVE_PATH;
    cfg->cl_status_path      = HICAR_WIFI_CL_STATUS_PATH;
    cfg->bridge_state_path   = HICAR_WIFI_BRIDGE_STATE_PATH;
    cfg->proj_owner_path     = HICAR_WIFI_PROJ_OWNER_PATH;
    cfg->active_stale_sec    = HICAR_WIFI_ACTIVE_STALE_SEC;
    cfg->bridge_stale_sec    = HICAR_WIFI_BRIDGE_STALE_SEC;
    cfg->ap_conf_fallback_path = NULL;
#if defined(__QNX__) || defined(__QNXNTO__)
    cfg->startup_flag_path   = HICAR_WIFI_STARTUP_FLAG_PATH;
    cfg->pf_boot_defer_ms    = HICAR_WIFI_PF_BOOT_DEFER_MS;
#else
    cfg->startup_flag_path   = NULL;
    cfg->pf_boot_defer_ms    = 0u;
#endif
}

hicar_wifi_ap_t *hicar_wifi_ap_create(const hicar_wifi_ap_config_t *cfg) {
    hwifi_ensure_wsa();

    hicar_wifi_ap_t *ap = (hicar_wifi_ap_t *)calloc(1u, sizeof(*ap));
    if (!ap) return NULL;

    hicar_wifi_ap_config_t def;
    hicar_wifi_ap_config_init(&def);
    const hicar_wifi_ap_config_t *c = cfg ? cfg : &def;

    snprintf(ap->iface, sizeof(ap->iface), "%s",
             (c->iface && c->iface[0]) ? c->iface : def.iface);
    snprintf(ap->ap_conf_path, sizeof(ap->ap_conf_path), "%s",
             (c->ap_conf_path && c->ap_conf_path[0]) ? c->ap_conf_path : def.ap_conf_path);
    if (c->ap_conf_fallback_path != NULL) {
        snprintf(ap->ap_conf_fallback_path, sizeof(ap->ap_conf_fallback_path), "%s",
                 c->ap_conf_fallback_path);
    } else if (strcmp(ap->ap_conf_path, HICAR_WIFI_AP_DEFAULT_CONF_PATH) == 0) {
        snprintf(ap->ap_conf_fallback_path, sizeof(ap->ap_conf_fallback_path), "%s",
                 HICAR_WIFI_AP_FALLBACK_CONF_PATH);
    }
    snprintf(ap->default_ip, sizeof(ap->default_ip), "%s",
             (c->default_ip && c->default_ip[0]) ? c->default_ip : def.default_ip);
    snprintf(ap->etc_pf_path, sizeof(ap->etc_pf_path), "%s",
             (c->etc_pf_path && c->etc_pf_path[0]) ? c->etc_pf_path : def.etc_pf_path);
    snprintf(ap->pf_tmp_path, sizeof(ap->pf_tmp_path), "%s",
             (c->pf_tmp_path && c->pf_tmp_path[0]) ? c->pf_tmp_path : def.pf_tmp_path);
    snprintf(ap->pf_err_path, sizeof(ap->pf_err_path), "%s",
             (c->pf_err_path && c->pf_err_path[0]) ? c->pf_err_path : def.pf_err_path);
    snprintf(ap->pf_fail_path, sizeof(ap->pf_fail_path), "%s",
             (c->pf_fail_path && c->pf_fail_path[0]) ? c->pf_fail_path : def.pf_fail_path);
    if (c->startup_flag_path != NULL) {
        snprintf(ap->startup_flag_path, sizeof(ap->startup_flag_path), "%s",
                 c->startup_flag_path);
        ap->pf_boot_defer_ms = (c->pf_boot_defer_ms > 0u)
                                   ? c->pf_boot_defer_ms
                                   : (ap->startup_flag_path[0] ? HICAR_WIFI_PF_BOOT_DEFER_MS : 0u);
    } else {
#if defined(__QNX__) || defined(__QNXNTO__)
        if (!c->pf_ops) {
            snprintf(ap->startup_flag_path, sizeof(ap->startup_flag_path), "%s",
                     HICAR_WIFI_STARTUP_FLAG_PATH);
            ap->pf_boot_defer_ms = c->pf_boot_defer_ms ? c->pf_boot_defer_ms : HICAR_WIFI_PF_BOOT_DEFER_MS;
        }
#endif
    }
    snprintf(ap->wireless_info_path, sizeof(ap->wireless_info_path), "%s",
             (c->wireless_info_path && c->wireless_info_path[0]) ? c->wireless_info_path : def.wireless_info_path);
    snprintf(ap->last_peer_bt_path, sizeof(ap->last_peer_bt_path), "%s",
             (c->last_peer_bt_path && c->last_peer_bt_path[0]) ? c->last_peer_bt_path : def.last_peer_bt_path);
    snprintf(ap->wpa_bcm2_ctrl_path, sizeof(ap->wpa_bcm2_ctrl_path), "%s",
             (c->wpa_bcm2_ctrl_path && c->wpa_bcm2_ctrl_path[0]) ? c->wpa_bcm2_ctrl_path : def.wpa_bcm2_ctrl_path);
    if (c->hostapd_ctrl_dir != NULL) {
        snprintf(ap->hostapd_ctrl_dir, sizeof(ap->hostapd_ctrl_dir), "%s", c->hostapd_ctrl_dir);
    } else {
        snprintf(ap->hostapd_ctrl_dir, sizeof(ap->hostapd_ctrl_dir), "%s", "/var/run/hostapd");
    }
    ap->read_hostapd_status = c->read_hostapd_status;
    ap->hostapd_user        = c->hostapd_user;
    ap->read_wl_chanspec    = c->read_wl_chanspec;
    ap->wl_user             = c->wl_user;
    ap->read_wpa_bcm2_status = c->read_wpa_bcm2_status;
    ap->wpa_status_user     = c->wpa_status_user;
    ap->send_wpa_bcm2_cmd   = c->send_wpa_bcm2_cmd;
    ap->wpa_cmd_user        = c->wpa_cmd_user;
    ap->read_wl_assoclist   = c->read_wl_assoclist;
    snprintf(ap->castd_host, sizeof(ap->castd_host), "%s",
             (c->castd_host && c->castd_host[0]) ? c->castd_host : def.castd_host);

    ap->castd_port      = c->castd_port ? c->castd_port : def.castd_port;
    ap->tcp_port_start  = c->tcp_port_start ? c->tcp_port_start : def.tcp_port_start;
    ap->tcp_port_end    = c->tcp_port_end ? c->tcp_port_end : def.tcp_port_end;
    ap->udp_port_start  = c->udp_port_start ? c->udp_port_start : def.udp_port_start;
    ap->udp_port_end    = c->udp_port_end ? c->udp_port_end : def.udp_port_end;
    ap->pf_keepalive_ms = c->pf_keepalive_ms ? c->pf_keepalive_ms : def.pf_keepalive_ms;

    snprintf(ap->iccoa_active_path, sizeof(ap->iccoa_active_path), "%s",
             (c->iccoa_active_path && c->iccoa_active_path[0]) ? c->iccoa_active_path : def.iccoa_active_path);
    snprintf(ap->carplay_active_path, sizeof(ap->carplay_active_path), "%s",
             (c->carplay_active_path && c->carplay_active_path[0]) ? c->carplay_active_path : def.carplay_active_path);
    snprintf(ap->cl_status_path, sizeof(ap->cl_status_path), "%s",
             (c->cl_status_path && c->cl_status_path[0]) ? c->cl_status_path : def.cl_status_path);
    snprintf(ap->bridge_state_path, sizeof(ap->bridge_state_path), "%s",
             (c->bridge_state_path && c->bridge_state_path[0]) ? c->bridge_state_path : def.bridge_state_path);
    snprintf(ap->proj_owner_path, sizeof(ap->proj_owner_path), "%s",
             (c->proj_owner_path && c->proj_owner_path[0]) ? c->proj_owner_path : def.proj_owner_path);

    ap->active_stale_sec = (c->active_stale_sec > 0) ? c->active_stale_sec : def.active_stale_sec;
    ap->bridge_stale_sec = (c->bridge_stale_sec > 0) ? c->bridge_stale_sec : def.bridge_stale_sec;

    if (c->pf_ops) {
        ap->has_custom_pf_ops = true;
        ap->pf_ops            = *c->pf_ops;
    }
#if defined(__QNX__) || defined(__QNXNTO__)
    else {
        ap->has_custom_pf_ops        = true;
        ap->pf_ops.read_live_rules   = qnx_pf_read_live_rules;
        ap->pf_ops.read_live_nat     = qnx_pf_read_live_nat;
        ap->pf_ops.read_etc_pf       = qnx_pf_read_etc;
        ap->pf_ops.dry_run_file      = qnx_pf_dry_run_file;
        ap->pf_ops.apply_file        = qnx_pf_apply_file;
        ap->pf_ops.user              = ap;
    }
#endif

    snprintf(ap->info.iface, sizeof(ap->info.iface), "%s", ap->iface);
    snprintf(ap->info.ip_addr, sizeof(ap->info.ip_addr), "%s", ap->default_ip);
    hicar_wifi_derive_subnet_24(ap->info.ip_addr, ap->info.subnet_cidr);
    ap->info.nearby_tcp_port = HICAR_PF_PORT_NEARBY_TCP;
    ap->created_ms           = hicar_monotonic_ms();
    ap->pf_next_interval_ms  = ap->pf_keepalive_ms;

    hwifi_lock_init(&ap->lock);
    return ap;
}

void hicar_wifi_ap_destroy(hicar_wifi_ap_t *ap) {
    if (!ap) return;
    if (ap->bcm2_scan_backed_off) {
        (void)hicar_wifi_ap_set_bcm2_scan_interval(ap, HICAR_WIFI_BCM2_SCAN_IDLE_SEC);
    }
    hwifi_lock_destroy(&ap->lock);
    /* Zero sensitive PSK buffer before free */
    memset(&ap->info, 0, sizeof(ap->info));
    free(ap);
}

#ifndef _WIN32
static bool iface_name_is_safe(const char *iface) {
    if (!iface || iface[0] == '\0') return false;
    for (const char *p = iface; *p != '\0'; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') return false;
    }
    return true;
}

static const char *find_wl_bin(void) {
    static const char *const k_wl_paths[] = {
        "/mnt/app/armle/sbin/wl",
        "/mnt/app/armle/usr/sbin/wl",
        "/mnt/app/armle/bin/wl",
        "/mnt/app/armle/usr/bin/wl",
        "/sbin/wl",
        "/usr/sbin/wl",
        "/bin/wl",
        "/usr/bin/wl"
    };
    for (size_t i = 0u; i < sizeof(k_wl_paths) / sizeof(k_wl_paths[0]); i++) {
        if (access(k_wl_paths[i], X_OK) == 0) {
            return k_wl_paths[i];
        }
    }
    return NULL;
}

static int run_cmd_capture_flat(const char *cmd_no_redir, char *out_buf, size_t cap) {
    if (!cmd_no_redir || !out_buf || cap == 0u) return HICAR_ERR_INVAL;
    out_buf[0] = '\0';
    static const char k_wl_tmp[] = "/tmp/hicar_wl_out.txt";
    hwifi_remove_flat_file(k_wl_tmp);
    char full_cmd[256];
    int n = snprintf(full_cmd, sizeof(full_cmd), "%s >%s 2>/dev/null", cmd_no_redir, k_wl_tmp);
    if (n <= 0 || (size_t)n >= sizeof(full_cmd)) return HICAR_ERR_OVERFLOW;
    int st = system(full_cmd);
    if (st == -1) {
        hwifi_remove_flat_file(k_wl_tmp);
        return HICAR_ERR_IO;
    }
    size_t got = hwifi_read_file_buf(k_wl_tmp, out_buf, cap);
    hwifi_remove_flat_file(k_wl_tmp);
    return (got > 0u) ? HICAR_OK : HICAR_ERR_NOT_FOUND;
}

static int unix_dgram_ctrl_query(const char *dst_path, const char *local_prefix,
                                 uint32_t seq, const char *cmd,
                                 char *out_buf, size_t out_cap) {
    if (!dst_path || !dst_path[0] || !local_prefix || !cmd || !out_buf || out_cap < 2u) {
        return HICAR_ERR_INVAL;
    }
    out_buf[0] = '\0';
    struct stat st;
    if (stat(dst_path, &st) != 0) {
        return HICAR_ERR_NOT_FOUND;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return HICAR_ERR_IO;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    /* QNX /tmp RAMFS safe flat client socket path (NO subdirectories under /tmp!) */
    char local_path[96];
    snprintf(local_path, sizeof(local_path), "/tmp/%s_%lld_%u",
             local_prefix, (long long)hwifi_get_pid(), (unsigned)seq);
    (void)unlink(local_path);

    struct sockaddr_un local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sun_family = AF_UNIX;
    snprintf(local_addr.sun_path, sizeof(local_addr.sun_path), "%s", local_path);

    if (bind(fd, (const struct sockaddr *)&local_addr, (socklen_t)sizeof(local_addr)) != 0) {
        close(fd);
        (void)unlink(local_path);
        return HICAR_ERR_IO;
    }
    /* Ensure non-root hostapd/wpa_supplicant on QNX can send replies back to our root socket! */
    (void)chmod(local_path, 0666);

    struct sockaddr_un dst_addr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sun_family = AF_UNIX;
    snprintf(dst_addr.sun_path, sizeof(dst_addr.sun_path), "%s", dst_path);

    size_t clen = strlen(cmd);
    ssize_t sent = sendto(fd, cmd, clen, 0,
                          (const struct sockaddr *)&dst_addr, (socklen_t)sizeof(dst_addr));
    if (sent != (ssize_t)clen) {
        close(fd);
        (void)unlink(local_path);
        return HICAR_ERR_IO;
    }

    struct pollfd pfd;
    pfd.fd      = fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;
    ssize_t rn = -1;
    if (poll(&pfd, 1, 250) > 0) {
        rn = recv(fd, out_buf, out_cap - 1u, 0);
        if (rn > 0) {
            out_buf[rn] = '\0';
        }
    }

    close(fd);
    (void)unlink(local_path);

    if (rn <= 0 || out_buf[0] == '\0') {
        return HICAR_ERR_TIMEOUT;
    }
    return HICAR_OK;
}
#endif

static int wifi_ap_query_wl_chanspec(hicar_wifi_ap_t *ap, const char *iface,
                                     int *out_ch, uint32_t *out_freq) {
    if (!ap || !iface || !iface[0] || !out_ch || !out_freq) return HICAR_ERR_INVAL;
    *out_ch = 0;
    *out_freq = 0u;
    char buf[1024];
    buf[0] = '\0';

    if (ap->read_wl_chanspec) {
        int rc = ap->read_wl_chanspec(ap->wl_user, iface, buf, sizeof(buf));
        if (rc != HICAR_OK || buf[0] == '\0') {
            return (rc != HICAR_OK) ? rc : HICAR_ERR_NOT_FOUND;
        }
        return hicar_wifi_ap_parse_wl_chanspec(buf, out_ch, out_freq);
    }

#ifdef _WIN32
    return HICAR_ERR_UNSUPPORTED;
#else
    if (!iface_name_is_safe(iface)) return HICAR_ERR_INVAL;
    const char *wl_bin = find_wl_bin();
    if (!wl_bin) return HICAR_ERR_NOT_FOUND;

    char cmd[192];
    snprintf(cmd, sizeof(cmd), "%s -i %s chanspec", wl_bin, iface);
    if (run_cmd_capture_flat(cmd, buf, sizeof(buf)) == HICAR_OK &&
        hicar_wifi_ap_parse_wl_chanspec(buf, out_ch, out_freq) == HICAR_OK) {
        return HICAR_OK;
    }
    snprintf(cmd, sizeof(cmd), "%s -i %s status", wl_bin, iface);
    if (run_cmd_capture_flat(cmd, buf, sizeof(buf)) == HICAR_OK &&
        hicar_wifi_ap_parse_wl_chanspec(buf, out_ch, out_freq) == HICAR_OK) {
        return HICAR_OK;
    }
    return HICAR_ERR_NOT_FOUND;
#endif
}

static int wifi_ap_query_wpa_bcm2_status(hicar_wifi_ap_t *ap, hicar_wpa_status_t *out) {
    if (!ap || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    char buf[2048];
    buf[0] = '\0';

    if (ap->read_wpa_bcm2_status) {
        int rc = ap->read_wpa_bcm2_status(ap->wpa_status_user, buf, sizeof(buf));
        if (rc != HICAR_OK || buf[0] == '\0') {
            return (rc != HICAR_OK) ? rc : HICAR_ERR_NOT_FOUND;
        }
        return hicar_wifi_ap_parse_wpa_status(buf, out);
    }

#ifdef _WIN32
    return HICAR_ERR_UNSUPPORTED;
#else
    if (ap->wpa_bcm2_ctrl_path[0] == '\0') return HICAR_ERR_UNSUPPORTED;
    hwifi_lock(&ap->lock);
    uint32_t seq = ++ap->wpa_seq;
    hwifi_unlock(&ap->lock);
    int qrc = unix_dgram_ctrl_query(ap->wpa_bcm2_ctrl_path, "hicar_wpast", seq,
                                    "STATUS", buf, sizeof(buf));
    if (qrc != HICAR_OK) return qrc;
    return hicar_wifi_ap_parse_wpa_status(buf, out);
#endif
}

static int wifi_ap_query_hostapd_status(hicar_wifi_ap_t *ap, const char *iface,
                                        hicar_hostapd_status_t *out) {
    if (!ap || !iface || !iface[0] || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    char buf[2048];
    buf[0] = '\0';

    if (ap->read_hostapd_status) {
        int rc = ap->read_hostapd_status(ap->hostapd_user, iface, buf, sizeof(buf));
        if (rc != HICAR_OK || buf[0] == '\0') {
            return (rc != HICAR_OK) ? rc : HICAR_ERR_NOT_FOUND;
        }
        return hicar_wifi_ap_parse_hostapd_status(buf, out);
    }

#ifdef _WIN32
    return HICAR_ERR_UNSUPPORTED;
#else
    if (ap->hostapd_ctrl_dir[0] == '\0') {
        return HICAR_ERR_UNSUPPORTED;
    }
    char ctrl_path[300];
    snprintf(ctrl_path, sizeof(ctrl_path), "%s/%s", ap->hostapd_ctrl_dir, iface);
    hwifi_lock(&ap->lock);
    uint32_t seq = ++ap->hapd_seq;
    hwifi_unlock(&ap->lock);
    int qrc = unix_dgram_ctrl_query(ctrl_path, "hicar_hapd", seq, "STATUS", buf, sizeof(buf));
    if (qrc != HICAR_OK) return qrc;
    return hicar_wifi_ap_parse_hostapd_status(buf, out);
#endif
}

int hicar_wifi_ap_refresh_info(hicar_wifi_ap_t *ap, hicar_wifi_ap_info_t *out) {
    if (!ap) return HICAR_ERR_INVAL;

    hicar_wifi_ap_info_t info;
    int rc = wifi_ap_discover_conf_ex(ap->ap_conf_path,
                                      ap->ap_conf_fallback_path,
                                      ap->iface,
                                      &info,
                                      false);
    if (info.iface[0] == '\0') {
        snprintf(info.iface, sizeof(info.iface), "%s", ap->iface);
    }
    info.nearby_tcp_port = HICAR_PF_PORT_NEARBY_TCP;

    char live_ip[32];
    char live_bssid[18];
    uint8_t live_mac[6];
    int qrc = hicar_wifi_ap_query_iface_addr(info.iface, live_ip, sizeof(live_ip),
                                             live_bssid, sizeof(live_bssid), live_mac);
    if (qrc == HICAR_OK && live_ip[0] != '\0') {
        snprintf(info.ip_addr, sizeof(info.ip_addr), "%s", live_ip);
    } else {
        snprintf(info.ip_addr, sizeof(info.ip_addr), "%s", ap->default_ip);
    }
    hicar_wifi_derive_subnet_24(info.ip_addr, info.subnet_cidr);

    if (!info.has_bssid && qrc == HICAR_OK && live_bssid[0] != '\0') {
        snprintf(info.bssid, sizeof(info.bssid), "%s", live_bssid);
        memcpy(info.bssid_bytes, live_mac, 6u);
        info.has_bssid = true;
    }

    /* v2.0.7: 3-Tier Live RF Frequency Probe (NEVER trusts stale /tmp/ap.config.bcm1 alone!):
     *   Tier 1: Broadcom `wl -i <iface> chanspec/status` (true hardware RF channel)
     *   Tier 2: `/var/run/wpa_supplicant/bcm2` STATUS (2.4GHz SCC channel when bcm2 STA is active!)
     *   Tier 3: `/var/run/hostapd/<iface>` STATUS (with chmod 0666 client socket for non-root replies) */
    if (rc == HICAR_OK) {
        int cfg_ch = info.channel;
        uint32_t cfg_freq = info.freq_mhz;
        bool cfg_is_2g = (cfg_freq >= 2400u && cfg_freq < 2500u);

        int wl_ch = 0;
        uint32_t wl_freq = 0u;
        int wl_rc = wifi_ap_query_wl_chanspec(ap, info.iface, &wl_ch, &wl_freq);

        hicar_wpa_status_t wst;
        memset(&wst, 0, sizeof(wst));
        int wpa_rc = HICAR_ERR_UNSUPPORTED;
        if (cfg_is_2g && wl_rc != HICAR_OK) {
            wpa_rc = wifi_ap_query_wpa_bcm2_status(ap, &wst);
        }

        hicar_hostapd_status_t hst;
        memset(&hst, 0, sizeof(hst));
        int hapd_rc = wifi_ap_query_hostapd_status(ap, info.iface, &hst);

        const char *rf_src = "config";
        if (wl_rc == HICAR_OK && wl_freq > 0u) {
            rf_src = "wl";
            info.freq_mhz = wl_freq;
            info.channel  = wl_ch;
            snprintf(info.hw_mode, sizeof(info.hw_mode), "%s",
                     (wl_freq >= 5000u) ? "a" : "g");
        } else if (cfg_is_2g && wpa_rc == HICAR_OK && wst.completed &&
                   wst.freq_mhz >= 2412u && wst.freq_mhz <= 2484u) {
            rf_src = "bcm2_scc";
            info.freq_mhz = wst.freq_mhz;
            info.channel  = wst.channel;
            snprintf(info.hw_mode, sizeof(info.hw_mode), "g");
        } else if (hapd_rc == HICAR_OK && hst.freq_mhz > 0u) {
            rf_src = "hostapd";
            info.freq_mhz = hst.freq_mhz;
            if (hst.channel > 0) {
                info.channel = hst.channel;
            }
            snprintf(info.hw_mode, sizeof(info.hw_mode), "%s",
                     (hst.freq_mhz >= 5000u) ? "a" : "g");
        }

        if (hapd_rc == HICAR_OK) {
            if (hst.ssid[0] != '\0') {
                snprintf(info.ssid, sizeof(info.ssid), "%s", hst.ssid);
            }
            if (hst.has_bssid) {
                snprintf(info.bssid, sizeof(info.bssid), "%s", hst.bssid);
                memcpy(info.bssid_bytes, hst.bssid_bytes, 6u);
                info.has_bssid = true;
            }
        }

        char wl_diag[32], bcm2_diag[40], hapd_diag[32], sig[160];
        if (wl_rc == HICAR_OK) {
            snprintf(wl_diag, sizeof(wl_diag), "ch%d/%uMHz", wl_ch, (unsigned)wl_freq);
        } else {
            snprintf(wl_diag, sizeof(wl_diag), "%s", hicar_err_str(wl_rc));
        }
        if (wpa_rc == HICAR_OK) {
            snprintf(bcm2_diag, sizeof(bcm2_diag), "%s/ch%d/%uMHz",
                     wst.completed ? "COMPLETED" : "IDLE", wst.channel, (unsigned)wst.freq_mhz);
        } else {
            snprintf(bcm2_diag, sizeof(bcm2_diag), "%s", hicar_err_str(wpa_rc));
        }
        if (hapd_rc == HICAR_OK) {
            snprintf(hapd_diag, sizeof(hapd_diag), "ch%d/%uMHz", hst.channel, (unsigned)hst.freq_mhz);
        } else {
            snprintf(hapd_diag, sizeof(hapd_diag), "%s", hicar_err_str(hapd_rc));
        }
        snprintf(sig, sizeof(sig), "%s:%d:%u:%d:%s:%s:%s",
                 rf_src, info.channel, (unsigned)info.freq_mhz, cfg_ch,
                 wl_diag, bcm2_diag, hapd_diag);

        bool log_rf = false;
        hwifi_lock(&ap->lock);
        if (strcmp(ap->last_rf_probe_sig, sig) != 0) {
            snprintf(ap->last_rf_probe_sig, sizeof(ap->last_rf_probe_sig), "%s", sig);
            log_rf = true;
        }
        hwifi_unlock(&ap->lock);

        if (log_rf) {
            if (info.freq_mhz != cfg_freq || info.channel != cfg_ch) {
                HICAR_LOGI(TAG, "Live RF probe %s overrides config ch=%d(%uMHz) -> ch=%d(%uMHz) [src=%s wl=%s bcm2=%s hostapd=%s]",
                           info.iface, cfg_ch, (unsigned)cfg_freq,
                           info.channel, (unsigned)info.freq_mhz,
                           rf_src, wl_diag, bcm2_diag, hapd_diag);
            } else {
                HICAR_LOGI(TAG, "Live RF probe %s: src=%s ch=%d(%uMHz) [wl=%s bcm2=%s hostapd=%s]",
                           info.iface, rf_src, info.channel, (unsigned)info.freq_mhz,
                           wl_diag, bcm2_diag, hapd_diag);
            }
        }
    }

    bool should_log = false;
    hwifi_lock(&ap->lock);
    if (rc == HICAR_OK) {
        const char *old_path  = ap->info.conf_path[0] ? ap->info.conf_path : ap->ap_conf_path;
        const char *new_path  = info.conf_path[0] ? info.conf_path : ap->ap_conf_path;
        const char *old_bssid = ap->info.has_bssid ? ap->info.bssid : "";
        const char *new_bssid = info.has_bssid ? info.bssid : "";
        if (!ap->info_loaded_once ||
            strcmp(old_path, new_path) != 0 ||
            strcmp(ap->info.iface, info.iface) != 0 ||
            strcmp(ap->info.ssid, info.ssid) != 0 ||
            ap->info.channel != info.channel ||
            strcmp(ap->info.ip_addr, info.ip_addr) != 0 ||
            ap->info.has_bssid != info.has_bssid ||
            strcmp(old_bssid, new_bssid) != 0 ||
            ap->info.ssid_hidden != info.ssid_hidden) {
            should_log = true;
        }
        ap->info_loaded_once = true;
    } else {
        ap->info_loaded_once = false;
    }
    ap->info = info;
    hwifi_unlock(&ap->lock);

    if (out) {
        *out = info;
    }

    if (rc == HICAR_OK && should_log) {
        const char *matched_path = info.conf_path[0] ? info.conf_path : ap->ap_conf_path;
        const char *band_str = (info.freq_mhz >= 5000u)
                                   ? "5GHz"
                                   : ((info.freq_mhz >= 2400u && info.freq_mhz < 2500u) ? "2.4GHz" : "unknown");
        /* NEVER log plaintext PSK! */
        HICAR_LOGI(TAG, "Loaded SoftAP %s from %s: band=%s ssid='%s' ch=%d(%uMHz) ip=%s bssid=%s hidden=%d psk_len=%zu",
                   info.iface, matched_path, band_str, info.ssid, info.channel, (unsigned)info.freq_mhz,
                   info.ip_addr, info.has_bssid ? info.bssid : "unknown",
                   info.ssid_hidden ? 1 : 0, strlen(info.psk));
        if (info.ssid_hidden) {
            HICAR_LOGW(TAG, "SoftAP %s has ignore_broadcast_ssid=%d (hidden SSID)! "
                            "Enable hotspot visibility in MIB3 WLAN settings for reliable wireless join!",
                       info.iface, info.ignore_broadcast_ssid);
        }
        if (info.channel > 0 && info.freq_mhz >= 5000u && !hicar_wifi_is_5ghz_non_dfs(info.channel)) {
            HICAR_LOGW(TAG, "SoftAP %s channel=%d (%u MHz) is DFS/non-standard; non-DFS UNII-1/3 preferred",
                       info.iface, info.channel, (unsigned)info.freq_mhz);
        }
        if (info.freq_mhz >= 2400u && info.freq_mhz < 2500u) {
            HICAR_LOGW(TAG, "SoftAP %s (%s) is running on 2.4GHz Ch%d (%uMHz); "
                            "compatible fallback enabled - switch car WLAN hotspot to 5GHz for higher frame rate",
                       info.iface, matched_path, info.channel, (unsigned)info.freq_mhz);
        }
    }
    return rc;
}

int hicar_wifi_ap_get_info(const hicar_wifi_ap_t *ap, hicar_wifi_ap_info_t *out) {
    if (!ap || !out) return HICAR_ERR_INVAL;
    hicar_wifi_ap_t *mut = (hicar_wifi_ap_t *)ap;
    hwifi_lock(&mut->lock);
    *out = ap->info;
    hwifi_unlock(&mut->lock);
    return out->valid ? HICAR_OK : HICAR_ERR_NOT_FOUND;
}

/* ============================================================================
 * 6. PF Atomic RAM Merge & 30s Keepalive Enforcement
 * ============================================================================ */

static void log_pf_err_snippet(const char *err_path, const char *stage, bool strip_q) {
    char err_buf[512];
    size_t n = hwifi_read_file_buf(err_path, err_buf, sizeof(err_buf));
    for (size_t i = 0u; i < n; i++) {
        if (err_buf[i] == '\r' || err_buf[i] == '\n') err_buf[i] = ' ';
    }
    HICAR_LOGW(TAG, "pfctl %s failed (strip_queues=%d): %s",
               stage, strip_q ? 1 : 0, (n > 0u) ? err_buf : "(no stderr)");
}

static bool pf_err_is_altq_busy(const char *err_path) {
    char err_buf[512];
    if (hwifi_read_file_buf(err_path, err_buf, sizeof(err_buf)) == 0u) {
        return false;
    }
    return ascii_contains_ci(err_buf, "DIOCADDALTQ") ||
           ascii_contains_ci(err_buf, "Resource busy");
}

static bool pf_boot_gate_should_defer(hicar_wifi_ap_t *ap, uint64_t now_ms, uint64_t *out_elapsed_ms) {
    if (out_elapsed_ms) *out_elapsed_ms = 0u;
    if (!ap || ap->startup_flag_path[0] == '\0' || ap->pf_boot_defer_ms == 0u) {
        return false;
    }

    hwifi_lock(&ap->lock);
    bool applied_once = ap->pf_applied_once;
    uint64_t created  = ap->created_ms;
    hwifi_unlock(&ap->lock);

    if (applied_once) {
        return false;
    }

    struct stat st;
    if (stat(ap->startup_flag_path, &st) == 0) {
        return false;
    }

    /* Support both real monotonic clocks (now_ms >= created) and host test virtual clocks (now_ms < created) */
    uint64_t elapsed = (now_ms >= created) ? (now_ms - created) : now_ms;
    if (out_elapsed_ms) *out_elapsed_ms = elapsed;
    return (elapsed < (uint64_t)ap->pf_boot_defer_ms);
}

static int hicar_wifi_ap_ensure_pf_rules_at(hicar_wifi_ap_t *ap, uint64_t now_ms, bool bypass_boot_defer) {
    if (!ap) return HICAR_ERR_INVAL;
    if (!ap->has_custom_pf_ops || !ap->pf_ops.read_live_rules ||
        !ap->pf_ops.dry_run_file || !ap->pf_ops.apply_file) {
        return HICAR_ERR_UNSUPPORTED;
    }

    char iface[32];
    char subnet[32];
    uint16_t tcp_s = ap->tcp_port_start;
    uint16_t tcp_e = ap->tcp_port_end;
    uint16_t udp_s = ap->udp_port_start;
    uint16_t udp_e = ap->udp_port_end;

    hwifi_lock(&ap->lock);
    if (ap->pf_in_flight) {
        hwifi_unlock(&ap->lock);
        return HICAR_ERR_AGAIN;
    }
    ap->pf_in_flight = true;
    snprintf(iface, sizeof(iface), "%s", ap->info.iface[0] ? ap->info.iface : ap->iface);
    snprintf(subnet, sizeof(subnet), "%s",
             ap->info.subnet_cidr[0] ? ap->info.subnet_cidr : HICAR_WIFI_AP_DEFAULT_SUBNET);
    ap->stats.pf_checks++;
    hwifi_unlock(&ap->lock);

    static const size_t k_live_r_cap = 65536u;
    static const size_t k_live_n_cap = 8192u;
    static const size_t k_etc_pf_cap = 32768u;
    static const size_t k_merged_cap = 98304u;

    int final_rc = HICAR_ERR_PROTO;
    char *live_r = (char *)malloc(k_live_r_cap);
    char *live_n = (char *)malloc(k_live_n_cap);
    char *etc_pf = (char *)malloc(k_etc_pf_cap);
    char *merged = (char *)malloc(k_merged_cap);
    if (!live_r || !live_n || !etc_pf || !merged) {
        final_rc = HICAR_ERR_NOMEM;
        goto pf_done;
    }
    live_r[0] = '\0';
    live_n[0] = '\0';
    etc_pf[0] = '\0';
    merged[0] = '\0';

    int rrc = ap->pf_ops.read_live_rules(ap->pf_ops.user, live_r, k_live_r_cap);
    if (rrc != HICAR_OK || !pf_text_has_rule(live_r)) {
        HICAR_LOGW(TAG, "pfctl -sr %s (rc=%s len=%zu) -> skipping pfctl -f to protect OEM & ICCOA rules",
                   (rrc != HICAR_OK) ? "failed" : "returned empty rules",
                   hicar_err_str(rrc), strlen(live_r));
        final_rc = (rrc != HICAR_OK) ? rrc : HICAR_ERR_IO;
        goto pf_done;
    }

    /* Fast path: TCP 7200:7205 and UDP 7203:7205 already active on iface -> zero reload! */
    if (hicar_wifi_pf_has_hicar_rules(live_r, iface, tcp_s, tcp_e, udp_s, udp_e)) {
        hwifi_lock(&ap->lock);
        ap->pf_applied_once     = true;
        ap->pf_altq_busy_streak = 0u;
        ap->pf_next_interval_ms = ap->pf_keepalive_ms;
        hwifi_unlock(&ap->lock);
        final_rc = HICAR_OK;
        goto pf_done;
    }

    /* Early-boot ALTQ race protection: wait for /tmp/startupFinishedFlag or 25s uptime
     * before executing the first passive `pfctl -f`, avoiding DIOCADDALTQ: Resource busy.
     * Active wireless handoff (`bypass_boot_defer=true`) skips the passive timer so the
     * first post-ignition phone join never hits a blocked port 7200 (still retains -nf
     * validation and DIOCADDALTQ busy safe retry!). */
    uint64_t boot_elapsed_ms = 0u;
    if (!bypass_boot_defer && pf_boot_gate_should_defer(ap, now_ms, &boot_elapsed_ms)) {
        hwifi_lock(&ap->lock);
        ap->stats.pf_deferred_boot++;
        bool first_log = !ap->pf_boot_defer_logged;
        ap->pf_boot_defer_logged = true;
        ap->pf_next_interval_ms  = HICAR_MIN(ap->pf_keepalive_ms, HICAR_WIFI_PF_BOOT_POLL_MS);
        hwifi_unlock(&ap->lock);

        if (first_log) {
            HICAR_LOGI(TAG, "Deferring first pfctl -f during early boot (elapsed=%llums < %ums, waiting for %s) to preserve OEM ALTQ",
                       (unsigned long long)boot_elapsed_ms, (unsigned)ap->pf_boot_defer_ms,
                       ap->startup_flag_path);
        }
        final_rc = HICAR_ERR_AGAIN;
        goto pf_done;
    }

    if (ap->pf_ops.read_live_nat) {
        int nrc = ap->pf_ops.read_live_nat(ap->pf_ops.user, live_n, k_live_n_cap);
        if (nrc != HICAR_OK) {
            HICAR_LOGW(TAG, "pfctl -sn failed (rc=%s) -> skipping pfctl -f to protect OEM NAT rules",
                       hicar_err_str(nrc));
            final_rc = nrc;
            goto pf_done;
        }
    }
    if (ap->pf_ops.read_etc_pf) {
        (void)ap->pf_ops.read_etc_pf(ap->pf_ops.user, etc_pf, k_etc_pf_cap);
    }

    bool etc_has_altq = (strstr(etc_pf, "altq ") != NULL);
    int start_pass = etc_has_altq ? 0 : 1;

    for (int pass = start_pass; pass <= 1; pass++) {
        bool strip_q = (pass == 1);
        int brc = hicar_wifi_pf_build_merged_conf(etc_pf, live_r, live_n,
                                                  iface, subnet,
                                                  tcp_s, tcp_e, udp_s, udp_e,
                                                  strip_q, merged, k_merged_cap);
        if (brc != HICAR_OK) {
            HICAR_LOGW(TAG, "PF merge build failed (strip_queues=%d rc=%s)",
                       strip_q ? 1 : 0, hicar_err_str(brc));
            continue;
        }

        size_t mlen = strlen(merged);
        if (!hwifi_write_flat_file(ap->pf_tmp_path, merged, mlen, 0644u)) {
            HICAR_LOGE(TAG, "Failed writing flat PF file %s", ap->pf_tmp_path);
            final_rc = HICAR_ERR_IO;
            break;
        }

        /* Mandatory dry-run syntax validation BEFORE applying live rules! */
        hwifi_remove_flat_file(ap->pf_err_path);
        if (ap->pf_ops.dry_run_file(ap->pf_ops.user, ap->pf_tmp_path, ap->pf_err_path) != HICAR_OK) {
            log_pf_err_snippet(ap->pf_err_path, "-nf", strip_q);
            (void)hwifi_write_flat_file(ap->pf_fail_path, merged, mlen, 0644u);
            hwifi_remove_flat_file(ap->pf_tmp_path);
            continue;
        }

        hwifi_remove_flat_file(ap->pf_err_path);
        int arc = ap->pf_ops.apply_file(ap->pf_ops.user, ap->pf_tmp_path, ap->pf_err_path);
        hwifi_remove_flat_file(ap->pf_tmp_path);
        if (arc == HICAR_OK) {
            hwifi_remove_flat_file(ap->pf_err_path);
            hwifi_remove_flat_file(ap->pf_fail_path);
            hwifi_lock(&ap->lock);
            ap->stats.pf_reloads_ok++;
            ap->pf_applied_once     = true;
            ap->pf_altq_busy_streak = 0u;
            ap->pf_next_interval_ms = ap->pf_keepalive_ms;
            hwifi_unlock(&ap->lock);
            HICAR_LOGI(TAG, "PF incremental merge applied OK on %s (%s tcp %u:%u udp %u:%u qr_tcp %u strip_q=%d)",
                       iface, subnet, (unsigned)tcp_s, (unsigned)tcp_e,
                       (unsigned)udp_s, (unsigned)udp_e,
                       (unsigned)HICAR_WIFI_PF_QR_HTTP_PORT, strip_q ? 1 : 0);
            final_rc = HICAR_OK;
            break;
        } else {
            log_pf_err_snippet(ap->pf_err_path, "-f", strip_q);
            (void)hwifi_write_flat_file(ap->pf_fail_path, merged, mlen, 0644u);

            if (!strip_q && pf_err_is_altq_busy(ap->pf_err_path)) {
                hwifi_lock(&ap->lock);
                ap->pf_altq_busy_streak++;
                ap->stats.pf_altq_busy_retries++;
                uint32_t streak = ap->pf_altq_busy_streak;
                if (streak <= HICAR_WIFI_PF_ALTQ_MAX_DEFER) {
                    ap->pf_next_interval_ms = HICAR_MIN(ap->pf_keepalive_ms, HICAR_WIFI_PF_ALTQ_RETRY_MS);
                }
                hwifi_unlock(&ap->lock);

                if (streak <= HICAR_WIFI_PF_ALTQ_MAX_DEFER) {
                    HICAR_LOGW(TAG, "pfctl -f hit DIOCADDALTQ/Resource busy (attempt %u/%u) -> "
                                    "deferring retry in %ums instead of degrading strip_q=1 (preserving OEM ALTQ)",
                               (unsigned)streak, (unsigned)HICAR_WIFI_PF_ALTQ_MAX_DEFER,
                               (unsigned)HICAR_MIN(ap->pf_keepalive_ms, HICAR_WIFI_PF_ALTQ_RETRY_MS));
                    final_rc = HICAR_ERR_AGAIN;
                    break;
                }
                HICAR_LOGW(TAG, "pfctl -f DIOCADDALTQ busy persisted %u times -> falling back to strip_q=1",
                           (unsigned)streak);
            }
        }
    }

    if (final_rc != HICAR_OK && final_rc != HICAR_ERR_AGAIN) {
        hwifi_lock(&ap->lock);
        ap->stats.pf_reloads_fail++;
        ap->pf_next_interval_ms = ap->pf_keepalive_ms;
        hwifi_unlock(&ap->lock);
        HICAR_LOGE(TAG, "PF merge aborted safely (err saved at %s, candidate at %s)",
                   ap->pf_err_path, ap->pf_fail_path);
    }

pf_done:
    hwifi_lock(&ap->lock);
    ap->pf_in_flight = false;
    hwifi_unlock(&ap->lock);
    free(live_r);
    free(live_n);
    free(etc_pf);
    free(merged);
    return final_rc;
}

int hicar_wifi_ap_ensure_pf_rules(hicar_wifi_ap_t *ap) {
    return hicar_wifi_ap_ensure_pf_rules_at(ap, hicar_monotonic_ms(), false);
}

int hicar_wifi_ap_ensure_pf_rules_now(hicar_wifi_ap_t *ap) {
    return hicar_wifi_ap_ensure_pf_rules_at(ap, hicar_monotonic_ms(), true);
}

int hicar_wifi_ap_check_pf_keepalive(hicar_wifi_ap_t *ap, uint64_t now_ms) {
    if (!ap) return HICAR_ERR_INVAL;

    hwifi_lock(&ap->lock);
    uint32_t interval_ms = ap->pf_next_interval_ms ? ap->pf_next_interval_ms : ap->pf_keepalive_ms;
    bool due = (!ap->has_pf_check) ||
               (now_ms < ap->last_pf_check_ms) ||
               ((now_ms - ap->last_pf_check_ms) >= (uint64_t)interval_ms);
    if (due) {
        ap->last_pf_check_ms = now_ms;
        ap->has_pf_check     = true;
    }
    hwifi_unlock(&ap->lock);

    if (!due) {
        return HICAR_OK;
    }
    return hicar_wifi_ap_ensure_pf_rules_at(ap, now_ms, false);
}

/* ============================================================================
 * 7. Non-Blocking touareg_castd Stop & bcm2 wpa_ctrl Scan Backoff
 * ============================================================================ */

int hicar_wifi_ap_stop_castd(hicar_wifi_ap_t *ap) {
    if (!ap) return HICAR_ERR_INVAL;
    hwifi_ensure_wsa();

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(ap->castd_port);
    if (inet_pton(AF_INET, ap->castd_host, &addr.sin_addr) != 1) {
        return HICAR_ERR_INVAL;
    }

    char req[160];
    int rlen = snprintf(req, sizeof(req),
                        "GET /stop HTTP/1.1\r\n"
                        "Host: %s:%u\r\n"
                        "Connection: close\r\n\r\n",
                        ap->castd_host, (unsigned)ap->castd_port);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
        return HICAR_ERR_OVERFLOW;
    }

#ifdef _WIN32
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return HICAR_ERR_IO;

    u_long nb = 1u;
    (void)ioctlsocket(fd, FIONBIO, &nb);

    int crc = connect(fd, (const struct sockaddr *)&addr, (int)sizeof(addr));
    if (crc == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            closesocket(fd);
            return HICAR_ERR_NOT_FOUND;
        }
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(fd, &wfds);
        FD_SET(fd, &efds);
        struct timeval tv;
        tv.tv_sec  = 0;
        tv.tv_usec = 200000;
        int sel = select(0, NULL, &wfds, &efds, &tv);
        if (sel <= 0 || FD_ISSET(fd, &efds)) {
            closesocket(fd);
            return (sel == 0) ? HICAR_ERR_TIMEOUT : HICAR_ERR_NOT_FOUND;
        }
        int so_err = 0;
        int slen = (int)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) != 0 || so_err != 0) {
            closesocket(fd);
            return HICAR_ERR_NOT_FOUND;
        }
    }

    (void)send(fd, req, rlen, 0);

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval rtv;
    rtv.tv_sec  = 0;
    rtv.tv_usec = 100000;
    if (select(0, &rfds, NULL, NULL, &rtv) > 0) {
        char sink[256];
        (void)recv(fd, sink, (int)sizeof(sink), 0);
    }
    closesocket(fd);
#else
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return HICAR_ERR_IO;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    int crc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (crc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return HICAR_ERR_NOT_FOUND;
        }
        struct pollfd pfd;
        pfd.fd      = fd;
        pfd.events  = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 200);
        if (prc <= 0) {
            close(fd);
            return (prc == 0) ? HICAR_ERR_TIMEOUT : HICAR_ERR_IO;
        }
        int so_err = 0;
        socklen_t slen = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return HICAR_ERR_NOT_FOUND;
        }
    }

#ifdef MSG_NOSIGNAL
    (void)send(fd, req, (size_t)rlen, MSG_NOSIGNAL);
#else
    (void)send(fd, req, (size_t)rlen, 0);
#endif

    struct pollfd rpfd;
    rpfd.fd      = fd;
    rpfd.events  = POLLIN;
    rpfd.revents = 0;
    if (poll(&rpfd, 1, 100) > 0) {
        char sink[256];
        (void)recv(fd, sink, sizeof(sink), 0);
    }
    close(fd);
#endif

    hwifi_lock(&ap->lock);
    ap->stats.castd_stops_sent++;
    hwifi_unlock(&ap->lock);
    HICAR_LOGI(TAG, "Sent non-blocking GET /stop to castd (%s:%u)",
               ap->castd_host, (unsigned)ap->castd_port);
    return HICAR_OK;
}

static int wifi_ap_send_wpa_bcm2_cmd(hicar_wifi_ap_t *ap, const char *cmd,
                                     char *out_reply, size_t reply_cap) {
    if (!ap || !cmd || cmd[0] == '\0') return HICAR_ERR_INVAL;
    if (out_reply && reply_cap > 0u) out_reply[0] = '\0';

    if (ap->send_wpa_bcm2_cmd) {
        char tmp_reply[64];
        tmp_reply[0] = '\0';
        char *dst = (out_reply && reply_cap > 0u) ? out_reply : tmp_reply;
        size_t dcap = (out_reply && reply_cap > 0u) ? reply_cap : sizeof(tmp_reply);
        int rc = ap->send_wpa_bcm2_cmd(ap->wpa_cmd_user, cmd, dst, dcap);
        if (rc == HICAR_OK) {
            (void)trim_inplace(dst);
        }
        return rc;
    }

#ifdef _WIN32
    return HICAR_ERR_UNSUPPORTED;
#else
    struct stat st;
    if (stat(ap->wpa_bcm2_ctrl_path, &st) != 0) {
        HICAR_LOGD(TAG, "wpa_ctrl socket %s absent -> skipping '%s'",
                   ap->wpa_bcm2_ctrl_path, cmd);
        return HICAR_ERR_NOT_FOUND;
    }

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        return HICAR_ERR_IO;
    }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    /* QNX /tmp RAMFS safe flat client socket path (NO subdirectories under /tmp!) */
    hwifi_lock(&ap->lock);
    uint32_t seq = ++ap->wpa_seq;
    hwifi_unlock(&ap->lock);

    char local_path[96];
    snprintf(local_path, sizeof(local_path), "/tmp/hicar_wpactrl_%lld_%u",
             (long long)hwifi_get_pid(), (unsigned)seq);
    (void)unlink(local_path);

    struct sockaddr_un local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sun_family = AF_UNIX;
    snprintf(local_addr.sun_path, sizeof(local_addr.sun_path), "%s", local_path);

    if (bind(fd, (const struct sockaddr *)&local_addr, (socklen_t)sizeof(local_addr)) != 0) {
        HICAR_LOGW(TAG, "wpa_ctrl bind(%s) failed errno=%d (degrading gracefully)",
                   local_path, errno);
        close(fd);
        (void)unlink(local_path);
        return HICAR_ERR_IO;
    }
    (void)chmod(local_path, 0666);

    struct sockaddr_un dst_addr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sun_family = AF_UNIX;
    snprintf(dst_addr.sun_path, sizeof(dst_addr.sun_path), "%s", ap->wpa_bcm2_ctrl_path);

    size_t clen = strlen(cmd);
    ssize_t sent = sendto(fd, cmd, clen, 0,
                          (const struct sockaddr *)&dst_addr, (socklen_t)sizeof(dst_addr));
    if (sent != (ssize_t)clen) {
        HICAR_LOGW(TAG, "wpa_ctrl sendto(%s, '%s') failed errno=%d",
                   ap->wpa_bcm2_ctrl_path, cmd, errno);
        close(fd);
        (void)unlink(local_path);
        return HICAR_ERR_IO;
    }

    char tmp_reply[64];
    tmp_reply[0] = '\0';
    char *dst = (out_reply && reply_cap > 0u) ? out_reply : tmp_reply;
    size_t dcap = (out_reply && reply_cap > 0u) ? reply_cap : sizeof(tmp_reply);

    struct pollfd pfd;
    pfd.fd      = fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 200) > 0) {
        ssize_t rn = recv(fd, dst, dcap - 1u, 0);
        if (rn > 0) {
            dst[rn] = '\0';
            (void)trim_inplace(dst);
        }
    }

    close(fd);
    (void)unlink(local_path);
    return HICAR_OK;
#endif
}

int hicar_wifi_ap_set_bcm2_scan_interval(hicar_wifi_ap_t *ap, int interval_sec) {
    if (!ap || interval_sec <= 0) return HICAR_ERR_INVAL;

    char cmd[64];
    snprintf(cmd, sizeof(cmd), "SCAN_INTERVAL %d", interval_sec);

    char reply[64];
    reply[0] = '\0';
    int rc = wifi_ap_send_wpa_bcm2_cmd(ap, cmd, reply, sizeof(reply));
    if (rc != HICAR_OK) {
        if (rc == HICAR_ERR_IO) {
            hwifi_lock(&ap->lock);
            ap->stats.wpa_cmds_fail++;
            hwifi_unlock(&ap->lock);
        }
        return rc;
    }

    hwifi_lock(&ap->lock);
    ap->stats.wpa_cmds_ok++;
    ap->bcm2_scan_backed_off       = (interval_sec >= HICAR_WIFI_BCM2_SCAN_STREAMING_SEC);
    ap->stats.bcm2_scan_backed_off = ap->bcm2_scan_backed_off;
    hwifi_unlock(&ap->lock);

    HICAR_LOGI(TAG, "wpa_ctrl %s: '%s' -> '%s'",
               ap->wpa_bcm2_ctrl_path, cmd, reply[0] ? reply : "(no reply)");
    return HICAR_OK;
}

/* ============================================================================
 * 8. Wireless Pairing Info JSON Publisher (/tmp/hicar_wireless_info.json)
 * ============================================================================ */

int hicar_wifi_ap_write_wireless_info(hicar_wifi_ap_t *ap, const hicar_wireless_info_t *info) {
    if (!ap || !info) return HICAR_ERR_INVAL;

    cJSON *root = cJSON_CreateObject();
    if (!root) return HICAR_ERR_NOMEM;

    const char *bcm0_ip = info->bcm0_ip[0] ? info->bcm0_ip :
                          (ap->info.ip_addr[0] ? ap->info.ip_addr : ap->default_ip);
    int bcm0_ch = (info->bcm0_channel > 0) ? info->bcm0_channel : ap->info.channel;
    uint32_t bcm0_freq = (info->bcm0_freq_mhz > 0u) ? info->bcm0_freq_mhz : ap->info.freq_mhz;
    const char *state_str = info->state[0] ? info->state : "idle";

    /* Strictly exclude wpa_passphrase / PSK! Safe for VWHicarBridge :6036/qr public read. */
    cJSON_AddStringToObject(root, "pin", info->pin);
    cJSON_AddStringToObject(root, "qr_url", info->qr_url);
    cJSON_AddStringToObject(root, "bt_mac", info->bt_mac);
    cJSON_AddStringToObject(root, "bcm0_ip", bcm0_ip);
    cJSON_AddNumberToObject(root, "bcm0_channel", bcm0_ch);
    cJSON_AddNumberToObject(root, "bcm0_freq_mhz", (double)bcm0_freq);
    cJSON_AddStringToObject(root, "state", state_str);
    cJSON_AddNumberToObject(root, "ts", (double)time(NULL));

    char *printed = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!printed) return HICAR_ERR_NOMEM;

    size_t plen = strlen(printed);
    bool ok = hwifi_write_flat_file(ap->wireless_info_path, printed, plen, 0644u);
    cJSON_free(printed);
    if (!ok) return HICAR_ERR_IO;

    hwifi_lock(&ap->lock);
    ap->stats.info_writes++;
    hwifi_unlock(&ap->lock);
    return HICAR_OK;
}

void hicar_wifi_ap_remove_wireless_info(hicar_wifi_ap_t *ap) {
    if (!ap) return;
    hwifi_remove_flat_file(ap->wireless_info_path);
}

int hicar_wifi_ap_save_last_peer_bt(const hicar_wifi_ap_t *ap,
                                    const char *peer_bt_mac,
                                    const char *peer_name_opt) {
    if (!ap) return HICAR_ERR_INVAL;
    return hicar_wifi_save_last_peer_bt(ap->last_peer_bt_path, peer_bt_mac, peer_name_opt);
}

int hicar_wifi_ap_load_last_peer_bt(const hicar_wifi_ap_t *ap,
                                    char *out_bt_mac, size_t mac_cap,
                                    char *out_peer_name_opt, size_t name_cap) {
    if (!ap) return HICAR_ERR_INVAL;
    return hicar_wifi_load_last_peer_bt(ap->last_peer_bt_path,
                                        out_bt_mac, mac_cap,
                                        out_peer_name_opt, name_cap);
}

/* ============================================================================
 * 9. Symmetric Multi-Ecosystem Interlocks & /tmp/proj_owner.state
 * ============================================================================ */

static bool check_fresh_flag_file(const char *path, int max_age_sec) {
    if (!path || path[0] == '\0') return false;
    struct stat st;
    if (stat(path, &st) != 0) return false;

    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)max_age_sec || age < -(int64_t)max_age_sec) {
        return false;
    }

    char buf[64];
    size_t n = hwifi_read_file_buf(path, buf, sizeof(buf));
    if (n == 0u) {
        return true; /* Empty freshly-touched flag file counts as active */
    }
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p[0] == '0' && (p[1] == '\0' || isspace((unsigned char)p[1]))) {
        return false;
    }
    return true;
}

/* Authoritative CarPlay truth: /tmp/cl_status (rx=1 && mtime <= 6s). NEVER reads sticky carPlayYield! */
static bool check_cl_status_carplay_rx(const char *path, int max_age_sec) {
    if (!path || path[0] == '\0') return false;
    struct stat st;
    if (stat(path, &st) != 0) return false;
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)max_age_sec || age < -(int64_t)max_age_sec) {
        return false;
    }
    char buf[1024];
    if (hwifi_read_file_buf(path, buf, sizeof(buf)) == 0u) return false;
    const char *p = buf;
    while ((p = strstr(p, "rx=1")) != NULL) {
        bool left_ok  = (p == buf) || isspace((unsigned char)p[-1]);
        char rc       = p[4];
        bool right_ok = (rc == '\0') || isspace((unsigned char)rc);
        if (left_ok && right_ok) {
            return true;
        }
        p += 4;
    }
    return false;
}

/* Authoritative bridge state check (4096B buffer; strictly ignores sticky carPlayYield!). */
static bool check_bridge_real_carplay(const char *path, int max_age_sec) {
    if (!path || path[0] == '\0') return false;
    struct stat st;
    if (stat(path, &st) != 0) return false;
    time_t now = time(NULL);
    if (now > st.st_mtime && (now - st.st_mtime) > (time_t)max_age_sec) {
        return false;
    }

    char buf[4096];
    if (hwifi_read_file_buf(path, buf, sizeof(buf)) == 0u) return false;

    const char *p = buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0u && p[len - 1u] == '\r') len--;

        char line[256];
        size_t copy_len = (len < sizeof(line) - 1u) ? len : (sizeof(line) - 1u);
        memcpy(line, p, copy_len);
        line[copy_len] = '\0';

        /* Intentionally NEVER reads `carPlayYield=` (known sticky OEM flag)! */
        if (strncmp(line, "real_carplay_busy=", 18u) == 0) {
            const char *val = line + 18u;
            if (strncmp(val, "true", 4u) == 0 || val[0] == '1') {
                return true;
            }
        } else if (strncmp(line, "CARPLAY_ACTIVE=", 15u) == 0) {
            const char *val = line + 15u;
            if (strncmp(val, "true", 4u) == 0 || val[0] == '1') {
                return true;
            }
        } else if (strncmp(line, "native59=", 9u) == 0) {
            if (ascii_contains_ci(line + 9u, "carplay")) {
                return true;
            }
        } else if (strncmp(line, "current_view=", 13u) == 0) {
            if (strstr(line + 13u, "Cm_0409") != NULL) {
                return true;
            }
        }

        if (!eol) break;
        p = eol + 1;
    }
    return false;
}

void hicar_wifi_ap_set_carplay_hint(hicar_wifi_ap_t *ap, bool active) {
    if (!ap) return;
    hwifi_lock(&ap->lock);
    ap->carplay_hint = active;
    hwifi_unlock(&ap->lock);
}

void hicar_wifi_ap_set_usb_apple_present(hicar_wifi_ap_t *ap, bool present) {
    if (!ap) return;
    hwifi_lock(&ap->lock);
    ap->usb_apple_present = present;
    hwifi_unlock(&ap->lock);
}

bool hicar_wifi_ap_is_iccoa_active(const hicar_wifi_ap_t *ap) {
    if (!ap) return false;
    return check_fresh_flag_file(ap->iccoa_active_path, ap->active_stale_sec);
}

bool hicar_wifi_ap_is_carplay_active(const hicar_wifi_ap_t *ap) {
    if (!ap) return false;
    hicar_wifi_ap_t *mut = (hicar_wifi_ap_t *)ap;
    hwifi_lock(&mut->lock);
    bool mem_active = ap->carplay_hint || ap->usb_apple_present;
    hwifi_unlock(&mut->lock);
    if (mem_active) return true;

    if (check_fresh_flag_file(ap->carplay_active_path, ap->active_stale_sec)) {
        return true;
    }
    if (check_cl_status_carplay_rx(ap->cl_status_path, ap->active_stale_sec)) {
        return true;
    }
    if (check_bridge_real_carplay(ap->bridge_state_path, ap->bridge_stale_sec)) {
        return true;
    }
    return false;
}

bool hicar_wifi_owner_is_hicar(const char *owner_name) {
    if (!owner_name) return false;
    return (strcmp(owner_name, HICAR_WIFI_OWNER_HICAR) == 0) ||
           (strncmp(owner_name, "hicar_", 6u) == 0);
}

int hicar_wifi_ap_owner_read(const hicar_wifi_ap_t *ap, hicar_proj_owner_t *out) {
    if (!ap || !out) return HICAR_ERR_INVAL;
    memset(out, 0, sizeof(*out));

    struct stat st;
    if (stat(ap->proj_owner_path, &st) != 0) {
        return HICAR_ERR_NOT_FOUND;
    }

    char buf[256];
    if (hwifi_read_file_buf(ap->proj_owner_path, buf, sizeof(buf)) == 0u) {
        return HICAR_ERR_NOT_FOUND;
    }

    out->present = true;
    const char *p = buf;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') break;
        if (strncmp(p, "owner=", 6u) == 0) {
            p += 6;
            size_t n = 0u;
            while (*p != '\0' && !isspace((unsigned char)*p) && n + 1u < sizeof(out->owner)) {
                out->owner[n++] = *p++;
            }
            out->owner[n] = '\0';
        } else if (strncmp(p, "pid=", 4u) == 0) {
            p += 4;
            out->pid = (int64_t)strtoll(p, NULL, 10);
            while (*p != '\0' && !isspace((unsigned char)*p)) p++;
        } else if (strncmp(p, "ts=", 3u) == 0) {
            p += 3;
            out->ts_sec = (int64_t)strtoll(p, NULL, 10);
            while (*p != '\0' && !isspace((unsigned char)*p)) p++;
        } else {
            while (*p != '\0' && !isspace((unsigned char)*p)) p++;
        }
    }

    time_t now = time(NULL);
    int64_t mtime_age = (int64_t)now - (int64_t)st.st_mtime;
    bool mtime_ok = (mtime_age <= (int64_t)ap->active_stale_sec &&
                     mtime_age >= -(int64_t)ap->active_stale_sec);
    bool ts_ok = true;
    if (out->ts_sec > 0) {
        int64_t ts_age = (int64_t)now - out->ts_sec;
        ts_ok = (ts_age <= (int64_t)ap->active_stale_sec &&
                 ts_age >= -(int64_t)ap->active_stale_sec);
    }
    out->fresh = (out->owner[0] != '\0' && mtime_ok && ts_ok);
    return HICAR_OK;
}

uint32_t hicar_wifi_ap_eval_interlock(hicar_wifi_ap_t *ap, uint32_t *out_mask) {
    uint32_t mask = HICAR_INTERLOCK_NONE;
    if (!ap) {
        if (out_mask) *out_mask = mask;
        return mask;
    }

    if (hicar_wifi_ap_is_carplay_active(ap)) {
        mask |= HICAR_INTERLOCK_CARPLAY;
    }
    if (hicar_wifi_ap_is_iccoa_active(ap)) {
        mask |= HICAR_INTERLOCK_ICCOA;
    }

    hicar_proj_owner_t ow;
    if (hicar_wifi_ap_owner_read(ap, &ow) == HICAR_OK &&
        ow.fresh && !hicar_wifi_owner_is_hicar(ow.owner)) {
        mask |= HICAR_INTERLOCK_OWNER_OTHER;
    }

    hwifi_lock(&ap->lock);
    uint32_t prev = ap->stats.last_interlock_mask;
    ap->stats.last_interlock_mask = mask;
    hwifi_unlock(&ap->lock);

    if (prev != mask) {
        HICAR_LOGI(TAG, "Interlock mask flip 0x%x -> 0x%x (carplay=%d iccoa=%d other_owner=%d)",
                   (unsigned)prev, (unsigned)mask,
                   (mask & HICAR_INTERLOCK_CARPLAY) ? 1 : 0,
                   (mask & HICAR_INTERLOCK_ICCOA) ? 1 : 0,
                   (mask & HICAR_INTERLOCK_OWNER_OTHER) ? 1 : 0);
    }

    if (out_mask) *out_mask = mask;
    return mask;
}

bool hicar_wifi_ap_should_yield(hicar_wifi_ap_t *ap, uint32_t *out_reason_mask) {
    uint32_t mask = hicar_wifi_ap_eval_interlock(ap, out_reason_mask);
    return (mask != HICAR_INTERLOCK_NONE);
}

bool hicar_wifi_ap_should_pause_ble_adv(hicar_wifi_ap_t *ap) {
    return hicar_wifi_ap_should_yield(ap, NULL);
}

int hicar_wifi_ap_owner_try_claim(hicar_wifi_ap_t *ap, const char *owner_name) {
    if (!ap || !owner_name || owner_name[0] == '\0') {
        return HICAR_ERR_INVAL;
    }

    /* CarPlay always preempts HiCar/ICCOA; ICCOA active file blocks HiCar claim */
    if (strcmp(owner_name, HICAR_WIFI_OWNER_CARPLAY) != 0 &&
        hicar_wifi_ap_is_carplay_active(ap)) {
        hwifi_lock(&ap->lock);
        ap->stats.owner_conflicts++;
        hwifi_unlock(&ap->lock);
        return HICAR_ERR_AGAIN;
    }
    if (hicar_wifi_owner_is_hicar(owner_name) &&
        hicar_wifi_ap_is_iccoa_active(ap)) {
        hwifi_lock(&ap->lock);
        ap->stats.owner_conflicts++;
        hwifi_unlock(&ap->lock);
        return HICAR_ERR_AGAIN;
    }

    hicar_proj_owner_t cur;
    if (hicar_wifi_ap_owner_read(ap, &cur) == HICAR_OK && cur.fresh) {
        bool same_or_hicar_switch =
            (strcmp(cur.owner, owner_name) == 0) ||
            (hicar_wifi_owner_is_hicar(owner_name) && hicar_wifi_owner_is_hicar(cur.owner));
        if (!same_or_hicar_switch) {
            hwifi_lock(&ap->lock);
            ap->stats.owner_conflicts++;
            hwifi_unlock(&ap->lock);
            HICAR_LOGW(TAG, "Refusing proj_owner claim for '%s': held by '%s' (pid=%lld)",
                       owner_name, cur.owner, (long long)cur.pid);
            return HICAR_ERR_AGAIN;
        }
    }

    char line[128];
    int n = snprintf(line, sizeof(line), "owner=%s pid=%lld ts=%lld\n",
                     owner_name, (long long)hwifi_get_pid(), (long long)time(NULL));
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        return HICAR_ERR_OVERFLOW;
    }
    if (!hwifi_write_flat_file(ap->proj_owner_path, line, (size_t)n, 0666u)) {
        return HICAR_ERR_IO;
    }

    hwifi_lock(&ap->lock);
    ap->stats.owner_claims++;
    hwifi_unlock(&ap->lock);
    return HICAR_OK;
}

int hicar_wifi_ap_owner_heartbeat(hicar_wifi_ap_t *ap, const char *owner_name) {
    return hicar_wifi_ap_owner_try_claim(ap, owner_name);
}

void hicar_wifi_ap_owner_release(hicar_wifi_ap_t *ap, const char *owner_name) {
    if (!ap || !owner_name || owner_name[0] == '\0') return;
    hicar_proj_owner_t cur;
    if (hicar_wifi_ap_owner_read(ap, &cur) == HICAR_OK && cur.present) {
        /* NEVER remove proj_owner.state when owned by iccoa* or carplay! */
        bool match = (strcmp(cur.owner, owner_name) == 0) ||
                     (strcmp(owner_name, HICAR_WIFI_OWNER_HICAR) == 0 &&
                      hicar_wifi_owner_is_hicar(cur.owner));
        if (match) {
            hwifi_remove_flat_file(ap->proj_owner_path);
        }
    }
}

/* ============================================================================
 * 10. High-Level Wireless Session Start / End Hooks & Stats
 * ============================================================================ */

static int wifi_ap_query_wl_assoclist(hicar_wifi_ap_t *ap, const char *iface,
                                      char *out_buf, size_t cap) {
    if (!ap || !iface || !iface[0] || !out_buf || cap < 2u) return HICAR_ERR_INVAL;
    out_buf[0] = '\0';

    if (ap->read_wl_assoclist) {
        return ap->read_wl_assoclist(ap->wl_user, iface, out_buf, cap);
    }

#ifdef _WIN32
    return HICAR_ERR_UNSUPPORTED;
#else
    if (!iface_name_is_safe(iface)) return HICAR_ERR_INVAL;
    const char *wl_bin = find_wl_bin();
    if (!wl_bin) return HICAR_ERR_NOT_FOUND;

    char cmd[192];
    snprintf(cmd, sizeof(cmd), "%s -i %s assoclist", wl_bin, iface);
    int rc = run_cmd_capture_flat(cmd, out_buf, cap);
    /* Empty assoclist output means 0 associated STAs (still valid diagnostic info!) */
    if (rc == HICAR_ERR_NOT_FOUND) {
        out_buf[0] = '\0';
        return HICAR_OK;
    }
    return rc;
#endif
}

int hicar_wifi_ap_on_handoff_begin(hicar_wifi_ap_t *ap) {
    if (!ap) return HICAR_ERR_INVAL;

    uint32_t mask = 0u;
    if (hicar_wifi_ap_should_yield(ap, &mask)) {
        HICAR_LOGW(TAG, "Wireless HiCar handoff RF shield skipped by interlock mask=0x%x",
                   (unsigned)mask);
        return HICAR_ERR_AGAIN;
    }

    /* v2.0.9: Freeze bcm2 5-second All-active-scan storm BEFORE sending tag=3 so bcm0 keeps
     * 100% 2.4GHz RF airtime during phone's 8s magiclinkConnect window! NEVER sends
     * DISABLE_NETWORK/DISCONNECT so active bcm2 SSH/DSH Go stays 100% uninterrupted. */
    int scan_rc = hicar_wifi_ap_set_bcm2_scan_interval(ap, HICAR_WIFI_BCM2_SCAN_STREAMING_SEC);
    char abort_reply[64];
    abort_reply[0] = '\0';
    int abort_rc = wifi_ap_send_wpa_bcm2_cmd(ap, "ABORT_SCAN", abort_reply, sizeof(abort_reply));

    /* v2.0.9: Immediately arm bcm0 PF rules (bypassing passive 25s early-boot wait) so even
     * the first connection within 45s of ignition never hits a blocked port 7200! */
    int pf_rc = hicar_wifi_ap_ensure_pf_rules_now(ap);

    HICAR_LOGI(TAG, "Handoff RF shield armed: bcm2 SCAN_INTERVAL=%d(%s) ABORT_SCAN=%s('%s') pf_now=%s",
               HICAR_WIFI_BCM2_SCAN_STREAMING_SEC, hicar_err_str(scan_rc),
               hicar_err_str(abort_rc), abort_reply[0] ? abort_reply : "-",
               hicar_err_str(pf_rc));
    return HICAR_OK;
}

void hicar_wifi_ap_log_handoff_diag(hicar_wifi_ap_t *ap) {
    if (!ap) return;

    char iface[32];
    uint64_t pf_ok = 0u, pf_defer = 0u;
    bool frozen = false;
    hwifi_lock(&ap->lock);
    snprintf(iface, sizeof(iface), "%s", ap->info.iface[0] ? ap->info.iface : ap->iface);
    pf_ok    = ap->stats.pf_reloads_ok;
    pf_defer = ap->stats.pf_deferred_boot;
    frozen   = ap->bcm2_scan_backed_off;
    hwifi_unlock(&ap->lock);

    int wl_ch = 0;
    uint32_t wl_freq = 0u;
    int wl_rc = wifi_ap_query_wl_chanspec(ap, iface, &wl_ch, &wl_freq);

    char assoc_raw[512];
    char assoc_sum[96];
    assoc_raw[0] = '\0';
    snprintf(assoc_sum, sizeof(assoc_sum), "unavailable");
    int assoc_rc = wifi_ap_query_wl_assoclist(ap, iface, assoc_raw, sizeof(assoc_raw));
    if (assoc_rc == HICAR_OK) {
        (void)hicar_wifi_ap_format_assoclist_summary(assoc_raw, assoc_sum, sizeof(assoc_sum), NULL);
    }

    hicar_wpa_status_t wst;
    memset(&wst, 0, sizeof(wst));
    int bcm2_rc = wifi_ap_query_wpa_bcm2_status(ap, &wst);

    HICAR_LOGW(TAG, "Handoff timeout RF diag %s: wl=%s(ch=%d/%uMHz) assoc=[%s] bcm2=%s(%s ch=%d/%uMHz) pf_ok=%llu pf_defer=%llu bcm2_frozen=%d",
               iface,
               (wl_rc == HICAR_OK) ? "OK" : hicar_err_str(wl_rc), wl_ch, (unsigned)wl_freq,
               assoc_sum,
               (bcm2_rc == HICAR_OK) ? "OK" : hicar_err_str(bcm2_rc),
               wst.completed ? "COMPLETED" : "IDLE", wst.channel, (unsigned)wst.freq_mhz,
               (unsigned long long)pf_ok, (unsigned long long)pf_defer,
               frozen ? 1 : 0);
}

int hicar_wifi_ap_on_session_start(hicar_wifi_ap_t *ap) {
    if (!ap) return HICAR_ERR_INVAL;

    uint32_t mask = 0u;
    if (hicar_wifi_ap_should_yield(ap, &mask)) {
        HICAR_LOGW(TAG, "Wireless HiCar session start blocked by interlock mask=0x%x",
                   (unsigned)mask);
        return HICAR_ERR_AGAIN;
    }

    int orc = hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_WIFI);
    if (orc != HICAR_OK) {
        return orc;
    }

    /* Non-blocking castd stop (ignore NOT_FOUND if castd isn't running) */
    (void)hicar_wifi_ap_stop_castd(ap);

    /* Ensure PF rules are active before streaming */
    int prc = hicar_wifi_ap_ensure_pf_rules_now(ap);
    if (prc != HICAR_OK && prc != HICAR_ERR_UNSUPPORTED) {
        HICAR_LOGW(TAG, "PF rule check returned %s (continuing without overwriting PF)",
                   hicar_err_str(prc));
    }

    /* Back off auto_bcm2 scan interval to 180s to avoid 5GHz video stutter */
    (void)hicar_wifi_ap_set_bcm2_scan_interval(ap, HICAR_WIFI_BCM2_SCAN_STREAMING_SEC);
    return HICAR_OK;
}

void hicar_wifi_ap_on_session_end(hicar_wifi_ap_t *ap) {
    if (!ap) return;

    hwifi_lock(&ap->lock);
    bool was_backed_off = ap->bcm2_scan_backed_off;
    hwifi_unlock(&ap->lock);

    if (was_backed_off) {
        (void)hicar_wifi_ap_set_bcm2_scan_interval(ap, HICAR_WIFI_BCM2_SCAN_IDLE_SEC);
    }
    hicar_wifi_ap_owner_release(ap, HICAR_WIFI_OWNER_HICAR);
}

void hicar_wifi_ap_get_stats(const hicar_wifi_ap_t *ap, hicar_wifi_ap_stats_t *out) {
    if (!ap || !out) return;
    hicar_wifi_ap_t *mut = (hicar_wifi_ap_t *)ap;
    hwifi_lock(&mut->lock);
    *out = ap->stats;
    hwifi_unlock(&mut->lock);
}
