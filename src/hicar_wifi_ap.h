/**
 * @file hicar_wifi_ap.h
 * @brief VW Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) `bcm0` 5GHz SoftAP
 *        wireless infrastructure manager, RAM-only incremental PF merge + 30s
 *        keepalive, `auto_bcm2` scan-freeze mitigation, `castd` stop interlock,
 *        symmetric CarPlay / ICCOA / HiCar projection arbitration, QR/wireless
 *        pairing info publisher (`/tmp/hicar_wireless_info.json`), and trusted
 *        peer BT MAC persistence (`last_peer_bt.txt`).
 *
 * P2878 Hard Safety Redlines Enforced:
 *   1. NEVER modifies `/ramdisks/sys/connect/dhcp-opts`, `/tmp/dhcp.opts`, or
 *      `/var/useinetinwlan` (preserves CarPlay connectivity & phone 5G cellular).
 *   2. NEVER creates subdirectories or calls `rename()`/`mv`/`ln` under QNX `/tmp`
 *      RAMFS (all temporary/state files under `/tmp` are flat single-open writes).
 *   3. NEVER blindly overwrites PF rules: merges live `pfctl -sr`/`-sn`, strips
 *      `queue(...)` when ALTQ is absent, preserves `bcm2 {2012,8080}`, `50421`,
 *      `ncm0`, `carplay0`, and wireless ICCOA `57209/15550` rules; enforces
 *      `pfctl -nf /tmp/hicar_pf.conf` precheck before `pfctl -f`.
 *   4. NEVER logs or writes plaintext `wpa_passphrase` (PSK) to logs or
 *      `/tmp/hicar_wireless_info.json`.
 *   5. NEVER trusts sticky `carPlayYield` or `activeEntConn==162`; checks only
 *      authoritative real-time CarPlay + `/tmp/iccoa_video_active` + `/tmp/proj_owner.state`.
 */
#ifndef HICAR_WIFI_AP_H
#define HICAR_WIFI_AP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hicar_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. P2878 Constants & Default Paths (Flat Files Under /tmp)
 * ============================================================================ */

#define HICAR_WIFI_AP_DEFAULT_IFACE         "bcm0"
#define HICAR_WIFI_AP_DEFAULT_CONF_PATH     "/tmp/ap.config.bcm0"
#define HICAR_WIFI_AP_FALLBACK_CONF_PATH    "/tmp/ap.config.bcm1"
#define HICAR_WIFI_AP_DEFAULT_IP            "10.174.189.1"
#define HICAR_WIFI_AP_DEFAULT_PHONE_IP      "10.174.189.2"
#define HICAR_WIFI_AP_DEFAULT_SUBNET        "10.174.189.0/24"
#define HICAR_WIFI_AP_DEFAULT_ETC_PF        "/etc/pf.conf"

/* P2878 early-boot PF ALTQ race mitigation (DIOCADDALTQ: Resource busy) */
#define HICAR_WIFI_STARTUP_FLAG_PATH        "/tmp/startupFinishedFlag"
#define HICAR_WIFI_PF_BOOT_DEFER_MS         25000u
#define HICAR_WIFI_PF_BOOT_POLL_MS          2000u
#define HICAR_WIFI_PF_ALTQ_RETRY_MS         5000u
#define HICAR_WIFI_PF_ALTQ_MAX_DEFER        3u

/* HiCar bcm0 inbound PF port ranges (aligned with OpenBSD 4.x QNX 6.6 PF syntax) */
#define HICAR_WIFI_PF_TCP_PORT_START        7200u
#define HICAR_WIFI_PF_TCP_PORT_END          7205u
#define HICAR_WIFI_PF_UDP_PORT_START        7203u
#define HICAR_WIFI_PF_UDP_PORT_END          7205u
#define HICAR_WIFI_PF_QR_HTTP_PORT          6036u
#define HICAR_WIFI_PF_MAX_STATES            128u
#define HICAR_WIFI_PF_QR_MAX_STATES         64u
#define HICAR_WIFI_PF_MAX_SRC_NODES         8u
#define HICAR_WIFI_PF_MAX_SRC_STATES        64u
#define HICAR_WIFI_PF_KEEPALIVE_MS          30000u

/* QNX /tmp RAMFS compliant flat PF staging files (zero mkdir, zero rename!) */
#define HICAR_WIFI_PF_TMP_PATH              "/tmp/hicar_pf.conf"
#define HICAR_WIFI_PF_ERR_PATH              "/tmp/hicar_pf_err.txt"
#define HICAR_WIFI_PF_FAIL_PATH             "/tmp/hicar_pf_fail.conf"
#define HICAR_WIFI_PF_LIVE_TMP_PATH         "/tmp/hicar_pf_live.tmp"

/* Wireless pairing info JSON (read by VWHicarBridge :6036/qr; NEVER contains PSK!) */
#define HICAR_WIFI_WIRELESS_INFO_PATH       "/tmp/hicar_wireless_info.json"

/* Persistent last trusted phone BT MAC for zero-touch auto-reconnect (0600) */
#define HICAR_WIFI_LAST_PEER_BT_PATH        "/mnt/persist_new/vw_hicar/last_peer_bt.txt"

/* bcm2 wpa_supplicant control socket & scan backoff intervals (anti 5GHz freeze) */
#define HICAR_WIFI_WPA_BCM2_CTRL_PATH       "/var/run/wpa_supplicant/bcm2"
#define HICAR_WIFI_BCM2_SCAN_STREAMING_SEC  180
#define HICAR_WIFI_BCM2_SCAN_IDLE_SEC       20

/* touareg_castd HTTP stop endpoint */
#define HICAR_WIFI_CASTD_HOST               "127.0.0.1"
#define HICAR_WIFI_CASTD_PORT               50423u

/* Symmetric multi-ecosystem interlock paths (flat files under /tmp) */
#define HICAR_WIFI_ICCOA_ACTIVE_PATH        "/tmp/iccoa_video_active"
#define HICAR_WIFI_CARPLAY_ACTIVE_PATH      "/tmp/carplay_active"
#define HICAR_WIFI_CL_STATUS_PATH           "/tmp/cl_status"
#define HICAR_WIFI_BRIDGE_STATE_PATH        "/tmp/hicar_touch_probe.state"
#define HICAR_WIFI_PROJ_OWNER_PATH          "/tmp/proj_owner.state"
#define HICAR_WIFI_ACTIVE_STALE_SEC         6
#define HICAR_WIFI_BRIDGE_STALE_SEC         20

#define HICAR_WIFI_OWNER_HICAR              "hicar"
#define HICAR_WIFI_OWNER_HICAR_USB          "hicar_usb"
#define HICAR_WIFI_OWNER_HICAR_WIFI         "hicar_wifi"
#define HICAR_WIFI_OWNER_ICCOA              "iccoa"
#define HICAR_WIFI_OWNER_ICCOA_USB          "iccoa_usb"
#define HICAR_WIFI_OWNER_ICCOA_WIFI         "iccoa_wifi"
#define HICAR_WIFI_OWNER_CARPLAY            "carplay"

/* Interlock blocker bitmask */
typedef enum hicar_wifi_interlock_reason {
    HICAR_INTERLOCK_NONE        = 0u,
    HICAR_INTERLOCK_CARPLAY     = (1u << 0), /* Real CarPlay active (highest priority) */
    HICAR_INTERLOCK_ICCOA       = (1u << 1), /* Fresh /tmp/iccoa_video_active */
    HICAR_INTERLOCK_OWNER_OTHER = (1u << 2)  /* Fresh /tmp/proj_owner.state held by non-HiCar */
} hicar_wifi_interlock_reason_t;

/* ============================================================================
 * 2. Data Structures
 * ============================================================================ */

typedef struct hicar_wifi_ap_info {
    char     iface[32];              /* e.g. "bcm0" */
    char     ssid[64];               /* SoftAP SSID from ap.config.bcm0 */
    char     psk[128];               /* WPA2 passphrase from wpa_passphrase= (NEVER logged!) */
    char     bssid[18];              /* lowercase "aa:bb:cc:dd:ee:ff" */
    uint8_t  bssid_bytes[6];
    bool     has_bssid;
    char     ip_addr[32];            /* Default "10.174.189.1" */
    char     subnet_cidr[32];        /* Default "10.174.189.0/24" */
    char     hw_mode[8];             /* e.g. "a" (5GHz) or "g" (2.4GHz) */
    int      channel;                /* e.g. 36 or 149 */
    uint32_t freq_mhz;               /* e.g. 5180 or 5745 */
    int      ignore_broadcast_ssid;  /* 0=visible, 1/2=hidden (logs WARN) */
    bool     ssid_hidden;            /* true iff ignore_broadcast_ssid != 0 */
    uint16_t nearby_tcp_port;        /* default HICAR_PF_PORT_NEARBY_TCP (7200) */
    bool     valid;                  /* true when ssid non-empty && strlen(psk) >= 8 */
    char     conf_path[256];         /* Actual matched hostapd conf path (e.g. /tmp/ap.config.bcm1) */
} hicar_wifi_ap_info_t;

typedef struct hicar_proj_owner {
    bool    present;
    bool    fresh;
    char    owner[32];
    int64_t pid;
    int64_t ts_sec;
} hicar_proj_owner_t;

/* Public wireless pairing metadata published to /tmp/hicar_wireless_info.json.
 * Strictly excludes wpa_passphrase / PSK! */
typedef struct hicar_wireless_info {
    char     pin[8];          /* 6-digit pairing PIN (e.g. "123456") */
    char     qr_url[256];     /* hicar://car/connect?devicename=...&mac=...&ability=6 */
    char     bt_mac[18];      /* Uppercase "AA:BB:CC:DD:EE:FF" */
    char     bcm0_ip[32];     /* e.g. "10.174.189.1" */
    int      bcm0_channel;    /* e.g. 36 */
    uint32_t bcm0_freq_mhz;   /* e.g. 5180 */
    char     state[32];       /* e.g. "ready", "pairing", "connecting", "connected", "yielded" */
} hicar_wireless_info_t;

/* Optional injectable PF backend hooks (NULL -> production QNX pfctl CLI). */
typedef struct hicar_wifi_pf_ops {
    int (*read_live_rules)(void *user, char *out_buf, size_t cap);
    int (*read_live_nat)(void *user, char *out_buf, size_t cap);
    int (*read_etc_pf)(void *user, char *out_buf, size_t cap);
    int (*dry_run_file)(void *user, const char *conf_path, const char *err_path);
    int (*apply_file)(void *user, const char *conf_path, const char *err_path);
    void *user;
} hicar_wifi_pf_ops_t;

typedef struct hicar_wifi_ap_config {
    const char *iface;                /* NULL -> "bcm0" */
    const char *ap_conf_path;         /* NULL -> "/tmp/ap.config.bcm0" */
    const char *default_ip;           /* NULL -> "10.174.189.1" */
    const char *etc_pf_path;          /* NULL -> "/etc/pf.conf" */
    const char *pf_tmp_path;          /* NULL -> "/tmp/hicar_pf.conf" */
    const char *pf_err_path;          /* NULL -> "/tmp/hicar_pf_err.txt" */
    const char *pf_fail_path;         /* NULL -> "/tmp/hicar_pf_fail.conf" */
    const char *wireless_info_path;   /* NULL -> "/tmp/hicar_wireless_info.json" */
    const char *last_peer_bt_path;    /* NULL -> "/mnt/persist_new/vw_hicar/last_peer_bt.txt" */
    const char *wpa_bcm2_ctrl_path;   /* NULL -> "/var/run/wpa_supplicant/bcm2" */
    const char *castd_host;           /* NULL -> "127.0.0.1" */
    uint16_t    castd_port;           /* 0    -> 50423 */
    uint16_t    tcp_port_start;       /* 0    -> 7200 */
    uint16_t    tcp_port_end;         /* 0    -> 7205 */
    uint16_t    udp_port_start;       /* 0    -> 7203 */
    uint16_t    udp_port_end;         /* 0    -> 7205 */
    uint32_t    pf_keepalive_ms;      /* 0    -> 30000ms */

    /* Injectable interlock paths for host unit tests (NULL -> production /tmp paths) */
    const char *iccoa_active_path;    /* NULL -> "/tmp/iccoa_video_active" */
    const char *carplay_active_path;  /* NULL -> "/tmp/carplay_active" */
    const char *cl_status_path;       /* NULL -> "/tmp/cl_status" */
    const char *bridge_state_path;    /* NULL -> "/tmp/hicar_touch_probe.state" */
    const char *proj_owner_path;      /* NULL -> "/tmp/proj_owner.state" */
    int         active_stale_sec;     /* 0    -> 6s */
    int         bridge_stale_sec;     /* 0    -> 20s */

    /* Optional injectable PF backend (NULL -> real QNX pfctl) */
    const hicar_wifi_pf_ops_t *pf_ops;

    /* Optional AP conf auto-discovery fallback & early-boot PF ALTQ guard (zero-init safe) */
    const char *ap_conf_fallback_path; /* NULL -> auto "/tmp/ap.config.bcm1" for default primary; "" disables */
    const char *startup_flag_path;     /* QNX default "/tmp/startupFinishedFlag", host default NULL; "" disables */
    uint32_t    pf_boot_defer_ms;      /* QNX default 25000ms (0 disables boot defer) */

    /* Optional live RF frequency probe hooks (zero-init safe; overrides stale ap.config channel/freq):
     *   Tier 1: Broadcom `wl -i <iface> chanspec/status` (true hardware RF channel)
     *   Tier 2: `/var/run/wpa_supplicant/bcm2` STATUS (2.4GHz SCC dragged channel)
     *   Tier 3: `/var/run/hostapd/<iface>` STATUS */
    const char *hostapd_ctrl_dir;      /* NULL -> "/var/run/hostapd"; "" disables live STATUS probe */
    int (*read_hostapd_status)(void *user, const char *iface, char *out_buf, size_t cap);
    void       *hostapd_user;
    int (*read_wl_chanspec)(void *user, const char *iface, char *out_buf, size_t cap);
    void       *wl_user;
    int (*read_wpa_bcm2_status)(void *user, char *out_buf, size_t cap);
    void       *wpa_status_user;

    /* v2.0.9 optional injectable hooks for bcm2 wpa_ctrl commands & wl assoclist diag (zero-init safe) */
    int (*send_wpa_bcm2_cmd)(void *user, const char *cmd, char *out_reply, size_t cap);
    void       *wpa_cmd_user;
    int (*read_wl_assoclist)(void *user, const char *iface, char *out_buf, size_t cap);
} hicar_wifi_ap_config_t;

/* Parsed live `hostapd` `STATUS` reply (from `/var/run/hostapd/<iface>`). */
typedef struct hicar_hostapd_status {
    bool     enabled;
    int      channel;
    uint32_t freq_mhz;
    char     ssid[64];
    char     bssid[18];
    uint8_t  bssid_bytes[6];
    bool     has_bssid;
} hicar_hostapd_status_t;

/* Parsed live `wpa_supplicant` `STATUS` reply (from `/var/run/wpa_supplicant/bcm2`). */
typedef struct hicar_wpa_status {
    bool     completed;
    int      channel;
    uint32_t freq_mhz;
    char     ssid[64];
} hicar_wpa_status_t;

typedef struct hicar_wifi_ap_stats {
    uint64_t pf_checks;
    uint64_t pf_reloads_ok;
    uint64_t pf_reloads_fail;
    uint64_t castd_stops_sent;
    uint64_t wpa_cmds_ok;
    uint64_t wpa_cmds_fail;
    uint64_t owner_claims;
    uint64_t owner_conflicts;
    uint64_t info_writes;
    bool     bcm2_scan_backed_off;
    uint32_t last_interlock_mask;
    uint64_t pf_deferred_boot;
    uint64_t pf_altq_busy_retries;
} hicar_wifi_ap_stats_t;

typedef struct hicar_wifi_ap hicar_wifi_ap_t;

/* ============================================================================
 * 3. Pure Host-Testable Utilities (Channel/Freq, QR URL, ap.config, PF Merger)
 * ============================================================================ */

/** Convert IEEE 802.11 channel number to center frequency in MHz (0 if invalid). */
uint32_t hicar_wifi_channel_to_freq_mhz(int channel);

/** Convert IEEE 802.11 center frequency in MHz to channel number (0 if invalid). */
int      hicar_wifi_freq_to_channel(uint32_t freq_mhz);

/** Returns true iff channel is a standard non-DFS 5GHz channel (UNII-1 36..48 or UNII-3 149..165). */
bool     hicar_wifi_is_5ghz_non_dfs(int channel);

/** Derive /24 CIDR string (e.g. "10.174.189.1" -> "10.174.189.0/24"). */
void     hicar_wifi_derive_subnet_24(const char *ip, char out_cidr[32]);

/** Pick a phone IPv4 address in the same /24 subnet as car_ip (e.g. "10.174.189.1" -> "10.174.189.2"). */
int      hicar_wifi_pick_phone_ip(const char *car_ip, char out_phone_ip[32]);

/**
 * Build Huawei HiCar pairing QR deep link (no URL-encoding; unsafe chars replaced by '_'):
 *   hicar://car/connect?devicename=<name>&mac=<UPPER_MAC>&moduleid=<6HEX>&submoduleid=<2HEX>&pin=<6>&ability=<6|4>
 * Rejects placeholder MAC `02:00:00:00:00:00`, malformed MAC, or non-6-digit PIN.
 */
int      hicar_wifi_build_qr_url(const char *device_name,
                                 const char *bt_mac,
                                 const char *model_id_8hex,
                                 const char *pin6,
                                 bool supports_usb,
                                 char *out_url,
                                 size_t out_cap);

/** Parse hostapd-style `/tmp/ap.config.bcm0` text into `out` (NEVER logs plaintext PSK). */
int      hicar_wifi_ap_parse_conf_text(const char *text, hicar_wifi_ap_info_t *out);

/** Parse live `hostapd` `STATUS` reply text (state/freq/channel/ssid[0]/bssid[0]). */
int      hicar_wifi_ap_parse_hostapd_status(const char *status_text, hicar_hostapd_status_t *out);

/** Parse Broadcom `wl chanspec` or `wl status` output into operating channel & frequency MHz. */
int      hicar_wifi_ap_parse_wl_chanspec(const char *text, int *out_channel, uint32_t *out_freq_mhz);

/** Parse live `wpa_supplicant` `STATUS` reply text (wpa_state/freq/ssid). */
int      hicar_wifi_ap_parse_wpa_status(const char *status_text, hicar_wpa_status_t *out);

/** Read and parse hostapd ap.config file from `conf_path`. */
int      hicar_wifi_ap_read_conf_file(const char *conf_path, hicar_wifi_ap_info_t *out);

/**
 * Auto-discover P2878 hostapd ap.config file (probes `primary_path` then `fallback_path`,
 * e.g. `/tmp/ap.config.bcm0` -> `/tmp/ap.config.bcm1`), verifying matching `expected_iface`
 * (e.g. "bcm0") and valid SSID+PSK. Populates `out->conf_path` with the matched file.
 */
int      hicar_wifi_ap_discover_conf(const char *primary_path,
                                     const char *fallback_path,
                                     const char *expected_iface,
                                     hicar_wifi_ap_info_t *out);

/** Query live IPv4 address and lowercase BSSID MAC of `iface` (QNX/POSIX getifaddrs). */
int      hicar_wifi_ap_query_iface_addr(const char *iface,
                                        char *out_ip, size_t ip_cap,
                                        char *out_bssid, size_t bssid_cap,
                                        uint8_t out_mac[6]);

/** Strip trailing/inline PF `queue(...)` or `queue <name>` clauses for ALTQ-less reload. */
int      hicar_wifi_pf_strip_queue_clause(const char *line, char *out_buf, size_t out_cap);

/**
 * Check whether live `pfctl -sr` output already allows inbound TCP `tcp_start:tcp_end`,
 * UDP `udp_start:udp_end`, and QR HTTP TCP `6036` on `iface`.
 */
bool     hicar_wifi_pf_has_hicar_rules(const char *live_r,
                                       const char *iface,
                                       uint16_t tcp_start,
                                       uint16_t tcp_end,
                                       uint16_t udp_start,
                                       uint16_t udp_end);

/**
 * Pure RAM incremental PF merger (P2878 / OpenBSD 4.x QNX PF section-order compliant):
 *   - Preserves ALL existing rules (`bcm2 {2012,8080}`, `6030`, `50421`, `ncm0`, `carplay0`,
 *     AND wireless ICCOA `57209` / `15550` rules!).
 *   - Incrementally adds strictly before `block ... on <iface>` / `block ... all`:
 *       pass in quick on <iface> inet proto tcp from <subnet> to (<iface>) port <tcp_s>:<tcp_e> keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)
 *       pass in quick on <iface> inet proto udp from <subnet> to (<iface>) port <udp_s>:<udp_e> keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)
 *       pass in quick on <iface> inet proto tcp from <subnet> to (<iface>) port 6036 keep state (max 64, source-track rule, max-src-nodes 8)
 *   - Idempotent: deduplicates only prior copies of our HiCar port-range & 6036 rules on `iface`.
 */
int      hicar_wifi_pf_build_merged_conf(const char *etc_pf_conf,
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
                                         size_t out_cap);

/**
 * Atomically persist trusted phone BT MAC (and optional UTF-8 peer name) to `path`
 * (default `/mnt/persist_new/vw_hicar/last_peer_bt.txt`, chmod 0600 on POSIX/QNX).
 */
int      hicar_wifi_save_last_peer_bt(const char *path,
                                      const char *peer_bt_mac,
                                      const char *peer_name_opt);

/** Load trusted phone BT MAC (uppercase `AA:BB:CC:DD:EE:FF`) and optional peer name from `path`. */
int      hicar_wifi_load_last_peer_bt(const char *path,
                                      char *out_bt_mac,
                                      size_t mac_cap,
                                      char *out_peer_name_opt,
                                      size_t name_cap);

/* ============================================================================
 * 4. Stateful P2878 Wi-Fi SoftAP, Interlock & Pairing Info Manager API
 * ============================================================================ */

void             hicar_wifi_ap_config_init(hicar_wifi_ap_config_t *cfg);
hicar_wifi_ap_t *hicar_wifi_ap_create(const hicar_wifi_ap_config_t *cfg);
void             hicar_wifi_ap_destroy(hicar_wifi_ap_t *ap);

/** Reload `/tmp/ap.config.bcm0` credentials + live `bcm0` IP/lowercase BSSID MAC. */
int  hicar_wifi_ap_refresh_info(hicar_wifi_ap_t *ap, hicar_wifi_ap_info_t *out);
int  hicar_wifi_ap_get_info(const hicar_wifi_ap_t *ap, hicar_wifi_ap_info_t *out);

/**
 * Format Broadcom `wl -i <iface> assoclist` output into a privacy-safe summary
 * (e.g. "count=0" or "count=1 [a2:57:e3...]"), never exposing full STA MACs.
 */
int  hicar_wifi_ap_format_assoclist_summary(const char *raw,
                                            char *out_buf,
                                            size_t out_cap,
                                            int *out_count);

/**
 * Ensure PF rules on `bcm0` allow TCP 7200:7205, UDP 7203:7205, and TCP 6036 (:6036/qr)
 * with `pfctl -nf` precheck before `pfctl -f`, preserving all OEM & ICCOA rules.
 */
int  hicar_wifi_ap_ensure_pf_rules(hicar_wifi_ap_t *ap);

/**
 * Immediate PF ensure for active wireless Wi-Fi handoff: bypasses passive early-boot
 * 25s deferral so the first post-ignition phone join never hits a blocked port 7200,
 * while retaining full `pfctl -nf` validation and `DIOCADDALTQ busy` safe retry.
 */
int  hicar_wifi_ap_ensure_pf_rules_now(hicar_wifi_ap_t *ap);

/** Lightweight 30s periodic PF keepalive check for main loop. */
int  hicar_wifi_ap_check_pf_keepalive(hicar_wifi_ap_t *ap, uint64_t now_ms);

/** Non-blocking HTTP `GET /stop` to `127.0.0.1:50423` (touareg_castd). */
int  hicar_wifi_ap_stop_castd(hicar_wifi_ap_t *ap);

/**
 * Send `SCAN_INTERVAL <sec>` over `/var/run/wpa_supplicant/bcm2` UNIX DGRAM control
 * socket using flat `/tmp/hicar_wpactrl_<pid>_<seq>` client path.
 */
int  hicar_wifi_ap_set_bcm2_scan_interval(hicar_wifi_ap_t *ap, int interval_sec);

/**
 * Write `/tmp/hicar_wireless_info.json` (flat single-open write under `/tmp`).
 * Contains: pin, qr_url, bt_mac, bcm0_ip, bcm0_channel, state (NEVER plaintext PSK!).
 */
int  hicar_wifi_ap_write_wireless_info(hicar_wifi_ap_t *ap, const hicar_wireless_info_t *info);
void hicar_wifi_ap_remove_wireless_info(hicar_wifi_ap_t *ap);

/** Convenience wrappers using configured `last_peer_bt_path`. */
int  hicar_wifi_ap_save_last_peer_bt(const hicar_wifi_ap_t *ap,
                                     const char *peer_bt_mac,
                                     const char *peer_name_opt);
int  hicar_wifi_ap_load_last_peer_bt(const hicar_wifi_ap_t *ap,
                                     char *out_bt_mac, size_t mac_cap,
                                     char *out_peer_name_opt, size_t name_cap);

/**
 * High-level wireless handoff & streaming lifecycle hooks:
 *   - handoff_begin: v2.0.9 freeze bcm2 5s active-scan storm (SCAN_INTERVAL 180 + best-effort
 *                    ABORT_SCAN, NEVER disabling bcm2/SSH) and immediately ensure PF rules
 *                    BEFORE sending tag=3 so phone's 8s magiclinkConnect sees 100% clean RF!
 *   - log_handoff_diag: v2.0.9 log live wl chanspec + privacy-safe assoclist + bcm2 STATUS on timeout.
 *   - start: check interlock, claim proj_owner="hicar_wifi", stop castd, ensure PF, bcm2 SCAN_INTERVAL 180
 *   - end  : restore bcm2 SCAN_INTERVAL 20, release proj_owner (ONLY if owned by hicar/hicar_*)
 */
int  hicar_wifi_ap_on_handoff_begin(hicar_wifi_ap_t *ap);
void hicar_wifi_ap_log_handoff_diag(hicar_wifi_ap_t *ap);
int  hicar_wifi_ap_on_session_start(hicar_wifi_ap_t *ap);
void hicar_wifi_ap_on_session_end(hicar_wifi_ap_t *ap);

/* Bidirectional Symmetric Interlocks (CarPlay > ICCOA <-> HiCar; NEVER trusts sticky carPlayYield!) */
void     hicar_wifi_ap_set_carplay_hint(hicar_wifi_ap_t *ap, bool active);
void     hicar_wifi_ap_set_usb_apple_present(hicar_wifi_ap_t *ap, bool present);
bool     hicar_wifi_ap_is_iccoa_active(const hicar_wifi_ap_t *ap);
bool     hicar_wifi_ap_is_carplay_active(const hicar_wifi_ap_t *ap);
uint32_t hicar_wifi_ap_eval_interlock(hicar_wifi_ap_t *ap, uint32_t *out_mask);
bool     hicar_wifi_ap_should_yield(hicar_wifi_ap_t *ap, uint32_t *out_reason_mask);
bool     hicar_wifi_ap_should_pause_ble_adv(hicar_wifi_ap_t *ap);

/* Unified `/tmp/proj_owner.state` ownership lock (flat single-open write, zero rename!) */
bool hicar_wifi_owner_is_hicar(const char *owner_name);
int  hicar_wifi_ap_owner_read(const hicar_wifi_ap_t *ap, hicar_proj_owner_t *out);
int  hicar_wifi_ap_owner_try_claim(hicar_wifi_ap_t *ap, const char *owner_name);
int  hicar_wifi_ap_owner_heartbeat(hicar_wifi_ap_t *ap, const char *owner_name);
void hicar_wifi_ap_owner_release(hicar_wifi_ap_t *ap, const char *owner_name);

void hicar_wifi_ap_get_stats(const hicar_wifi_ap_t *ap, hicar_wifi_ap_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_WIFI_AP_H */
