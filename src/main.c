/**
 * @file main.c
 * @brief Touareg CR7 (MH2p / CN P2878 / QNX 6.6 ARMv7) Native Dual-Mode (Wired USB + Wireless
 *        BT/5GHz Wi-Fi) Huawei HiCar Daemon (`touareg_hicard` v2.0.0) - Pure C11, Zero Closed-Source .so.
 *
 * Dual-mode architecture:
 *   - Wired USB (100% v1.2.0 zero-regression):
 *       hicar_usb_ncm (Huawei 0x12D1 / Honor 0x339B, strictly ignores Apple 0x05AC & Realtek 0x0BDA)
 *         -> nearby_usb (Ch6 0x7F, TLV 6=0 plain, Biz 19/20 + Hold Queue)
 *           -> auth_usb (TCP Biz 19 HiChain PAKE+Exchange / STS + shared trust.json)
 *             -> dmsdp (192.168.66.150, v1.2.0 HarmonyOS 3.0 UDP 7204 + '#' + UdpKA)
 *   - Wireless BT + 5GHz SoftAP bcm0 (v2.0.0):
 *       hicar_bt_dual (direct RTL8761B 0BDA:8771 over QNX libusbdi.so.2, BLE 0xFDEE + BR/EDR
 *                      FE35/FE36 + shared ICCOA UDP :50441 Hub Proxy)
 *         + hicar_wifi_ap (late-arrival bcm0 gate, RAM PF merge 7200:7205 + 30s keepalive,
 *                          castd /stop, bcm2 SCAN_INTERVAL 180<->20, proj_owner, /tmp/hicar_wireless_info.json)
 *         -> nearby_bt (Ch2 RFCOMM FE35 passive pairing / active initiator reverse-dial + 5GHz Hotspot)
 *         -> auth_bt (RFCOMM FE36 wireless PAKE/STS, usb_connection=false, shared trust.json + last_peer_bt.txt)
 *         -> nearby_wifi (Ch3 10.174.189.1:7200 pre-authed TCP, BT-drop-decoupled)
 *         -> dmsdp (10.174.189.1:7201 Biz20 -> 7202 Ctrl -> HarmonyOS 3.0 UDP 7204 audio)
 *   - Shared Media & Vehicle Fusion:
 *       hicar_hisight + hicar_nvdec (15" [16,59] 60fps H.264) + hicar_audio (FAAD2 4-bus + :6036 self-heal)
 *       + hicar_vehicle (UDP :50432 touch/keys + BT_HFP_CONNECTED:<MAC> wakeup + CarPlay/ICCOA 0ms yield + HUD)
 *       + hicar_cluster_shm (Display 4 SHM V2 "HC"/src=3)
 */

#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <process.h>
typedef CRITICAL_SECTION app_mutex_t;
static inline void app_mutex_init(app_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void app_mutex_destroy(app_mutex_t *m) { DeleteCriticalSection(m); }
static inline void app_mutex_lock(app_mutex_t *m)    { EnterCriticalSection(m); }
static inline void app_mutex_unlock(app_mutex_t *m)  { LeaveCriticalSection(m); }
static unsigned long app_getpid(void)                { return (unsigned long)_getpid(); }
#else
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
typedef pthread_mutex_t app_mutex_t;
static inline void app_mutex_init(app_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void app_mutex_destroy(app_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void app_mutex_lock(app_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void app_mutex_unlock(app_mutex_t *m)  { pthread_mutex_unlock(m); }
static unsigned long app_getpid(void)                { return (unsigned long)getpid(); }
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

#define MAIN_TAG                        "MAIN"
#define HICAR_STOP_FLAG_PATH            "/tmp/hicar_stop"

/* Wireless timing budgets */
#define HICAR_AP_POLL_WAIT_MS           1500ULL   /* Late-arrival bcm0 poll until creds ready */
#define HICAR_AP_POLL_READY_MS          15000ULL  /* Idle bcm0 channel/IP refresh */
#define HICAR_WIFI_HANDOFF_TIMEOUT_MS   25000ULL  /* Max wait from tag=3 Hotspot -> Ch3 TCP connect */
#define HICAR_REDIAL_COOLDOWN_MS        28000ULL  /* 25-30s anti-loop cooldown after active disconnect */
#define HICAR_STARTUP_AUTODIAL_DELAY_MS 2000ULL   /* Settle delay after BT+bcm0 ready before auto-dial */
#define HICAR_OWNER_HB_MS               2000ULL   /* /tmp/proj_owner.state refresh period (< 6s TTL) */

/* Aligned with java_bridge/src/vwhicar/UdpTouchForwarder.java */
#define HICAR_KEY_VR_START              0x1FAB
#define HICAR_KEY_VR_STOP               0x1FAC
#define HICAR_KEY_MAIN_HOME             0x1FA7

static volatile sig_atomic_t g_stop_signal = 0;

static void main_signal_handler(int sig) {
    (void)sig;
    g_stop_signal = 1;
}

static bool main_file_exists(const char *path) {
    if (!path || !path[0]) return false;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static bool main_should_stop_persist(void *user) {
    (void)user;
    return (g_stop_signal != 0) || main_file_exists(HICAR_STOP_FLAG_PATH);
}

/* QNX /tmp RAMFS-safe single-file write (ZERO subdirs, ZERO rename/symlink) */
static void main_write_flat_file(const char *path, const char *content) {
    if (!path || !content) return;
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

static void main_remove_flat_file(const char *path) {
    if (!path) return;
    (void)remove(path);
}

static void main_write_pid_file(const char *path) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%lu\n", app_getpid());
    main_write_flat_file(path, buf);
}

static void main_write_video_heartbeat(void) {
    hicar_bridge_flags_heartbeat(NULL, hicar_time_sec());
}

static void main_activate_bridge_flags(void) {
    hicar_bridge_flags_activate(NULL, hicar_time_sec());
}

static void main_deactivate_bridge_flags(void) {
    hicar_bridge_flags_deactivate(NULL);
}

static bool app_is_valid_public_bt_mac(const char *mac_str) {
    if (!mac_str || strlen(mac_str) != 17u) return false;
    if (strcmp(mac_str, "00:00:00:00:00:00") == 0) return false;
    if (strcmp(mac_str, "02:00:00:00:00:00") == 0) return false;
    if (strcmp(mac_str, "FF:FF:FF:FF:FF:FF") == 0) return false;
    return true;
}

static void app_generate_pin6(char out[8]) {
    uint8_t r[4] = { 0 };
    uint32_t v = 0u;
    if (hicar_random_bytes(r, sizeof(r)) == HICAR_OK) {
        v = hicar_rd_le32(r);
    } else {
        v = (uint32_t)(hicar_monotonic_ms() ^ (uint64_t)app_getpid() ^ 0x5A3C96A5u);
    }
    uint32_t pin = 100000u + (v % 900000u);
    snprintf(out, 8u, "%06u", (unsigned)pin);
}

/* ============================================================================
 * Dual-Mode Transport State & Application Context
 * ============================================================================ */

typedef enum hicar_transport_mode {
    HICAR_MODE_IDLE = 0,
    HICAR_MODE_WIRED_USB,
    HICAR_MODE_WIRELESS_PAIRING,  /* BT Ch2/FE36 active; awaiting Wi-Fi Ch3 handoff */
    HICAR_MODE_WIRELESS_ACTIVE    /* Wi-Fi Ch3 / DMSDP / HiSight active */
} hicar_transport_mode_t;

typedef struct hicar_app {
    /* Strict acyclic lock order: bt_proto_mu -> net_mu -> mu */
    app_mutex_t          bt_proto_mu;
    app_mutex_t          net_mu;
    app_mutex_t          mu;

    hicar_config_t       cfg;
    hicar_identity_t     identity;
    bool                 net_only;
    bool                 no_bt;
    char                 wired_ip[32];
    char                 bind_ip[32];
    char                 trust_path[300];
    char                 code17_rotated_path[300];
    char                 last_peer_bt_path[300];
    char                 fixed_pin[8];
    char                 wireless_pin[8];

    /* Subsystems */
    hicar_usb_ncm_t     *usb_ncm;
    hicar_bt_usb_t      *bt_usb;
    hicar_bt_dual_t     *bt_dual;
    hicar_wifi_ap_t     *wifi_ap;
    hicar_nearby_t      *nearby_usb;   /* Ch6 wired TCP (0.0.0.0:7200) */
    hicar_nearby_t      *nearby_bt;    /* Ch2 wireless BT RFCOMM FE35 */
    hicar_nearby_t      *nearby_wifi;  /* Ch3 wireless bcm0 TCP (10.174.189.1:7200) */
    hicar_auth_t        *auth_usb;     /* Biz 19 wired TCP auth */
    hicar_auth_t        *auth_bt;      /* Biz 19 wireless RFCOMM FE36 auth */
    hicar_dmsdp_t       *dmsdp;
    hicar_hisight_t     *hisight;
    hicar_nvdec_t       *nvdec;
    hicar_audio_t       *audio;
    hicar_vehicle_t     *vehicle;
    hicar_cluster_shm_t *cluster;

    /* Dual-mode transport & BT/Wi-Fi state */
    hicar_transport_mode_t mode;
    bool                 usb_ncm_up;
    bool                 bt_ready;
    bool                 identity_synced_from_bt;
    char                 bt_public_mac[18];
    bool                 ap_creds_ready;
    hicar_wifi_ap_info_t ap_info;
    bool                 wifi_session_ap_started;
    bool                 wifi_handoff_pending;
    bool                 wifi_ch3_accepted;
    bool                 req_pf_ensure;
    uint64_t             wifi_handoff_deadline_ms;
    bool                 bt_active_initiator;
    char                 active_peer_bt_mac[18];
    uint16_t             wifi_ch3_bound_port;

    /* Auto-reconnect & cooldown state (25-30s cooldown after active disconnect) */
    uint64_t             last_wireless_disconnect_ms;
    uint64_t             last_dial_attempt_ms;
    bool                 startup_autodial_armed;
    bool                 startup_autodial_done;
    uint32_t             startup_autodial_attempts;
    uint64_t             startup_autodial_ready_ms;
    bool                 req_bt_dial;
    char                 req_bt_dial_mac[18];
    bool                 req_dial_auth_scn;
    uint8_t              dial_auth_scn_val;

    /* Session media state */
    uint8_t              session_key[16];
    bool                 has_session_key;
    int                  phone_hicar_major;
    bool                 dmsdp_ready;
    bool                 video_streaming;
    bool                 uibc_ready;
    bool                 music_playing;
    bool                 voice_active;
    bool                 yield_applied;
    bool                 power_off;
    int                  power_off_reason;
    bool                 veh_audio_power_off;
    bool                 deep_sleep_applied;
    char                 bridge_state_path[256];
    int                  veh_ent_conn;
    char                 active_owner_name[24];

    /* Touch canvas & state */
    int                  canvas_w;
    int                  canvas_h;
    int                  active_fingers;
    hicar_uibc_point_t   last_pt0;

    /* Cross-thread requests consumed by main loop */
    bool                 req_hisight_start;
    char                 req_phone_ip[32];
    uint16_t             req_hisight_port;
    bool                 req_session_reset;
    bool                 req_reset_record_cooldown;
    bool                 req_ncm_relisten;
    bool                 req_sync_usb_trust;
    bool                 req_sync_bt_trust;
    bool                 req_publish_wireless_info;
    bool                 req_refresh_ble_adv;
    /* Experimental Issue #3 r6: code=17 wired identity rotation + trust prune */
    bool                 req_code17_id_rotate;
    char                 req_code17_peer_id[HICAR_AUTH_ID_BYTES + 1u];
    uint32_t             code17_rotate_count;
    uint64_t             code17_last_rotate_ms;
    char                 code17_last_peer_id[HICAR_AUTH_ID_BYTES + 1u];
    bool                 code17_rotate_pending_verify;
} hicar_app_t;

/* Forward declarations for subsystem lifecycle helpers */
static void app_refresh_ble_adv_state(hicar_app_t *app);
static void app_publish_wireless_info(hicar_app_t *app, const char *state_override);
static void app_sync_hotspot_to_nearby_bt(hicar_app_t *app, uint16_t tcp_port);
static void app_rotate_wireless_pin(hicar_app_t *app);
static void app_ensure_usb_nearby_listening(hicar_app_t *app);

/* ============================================================================
 * Combined Yield & Wireless Info / BLE Advertising Gating
 * ============================================================================ */

static bool app_eval_combined_yield(hicar_app_t *app, uint32_t *out_veh_mask) {
    uint32_t vmask = HICAR_YIELD_NONE;
    bool vy = false;
    if (app->vehicle) {
        vy = hicar_vehicle_should_yield(app->vehicle);
        vmask = hicar_vehicle_get_yield_mask(app->vehicle);
    }
    bool ap_y = false;
    uint32_t ap_mask = HICAR_INTERLOCK_NONE;
    if (app->wifi_ap) {
        hicar_wifi_ap_set_carplay_hint(app->wifi_ap, (vmask & HICAR_YIELD_CARPLAY) != 0u);
        ap_y = hicar_wifi_ap_should_yield(app->wifi_ap, &ap_mask);
        if (ap_mask & HICAR_INTERLOCK_CARPLAY) vmask |= HICAR_YIELD_CARPLAY;
        if (ap_mask & HICAR_INTERLOCK_ICCOA)   vmask |= HICAR_YIELD_ICCOA;
    }
    if (out_veh_mask) *out_veh_mask = vmask;
    return vy || ap_y;
}

/* Read VWHicarBridge /tmp/hicar_touch_probe.state backlight status:
 * On P2878 parked head-unit (volume knob ON, ignition OFF), bridge writes:
 *   power_state=OFF / clampS=false / backlight=true / backlight_paused=false
 * In that state the 15" display is ON and wireless HiCar MUST remain active.
 * Only true dark-screen sleep (backlight=false, backlight_paused=true, or audio
 * activeConn==191&&activeEntConn==0) hard-pauses BLE & projection! */
static bool app_read_bridge_backlight(const char *path, bool *out_known, bool *out_on) {
    if (out_known) *out_known = false;
    if (out_on)    *out_on    = true;
    if (!path || !path[0]) return false;

    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    bool saw_bl = false;
    bool bl_on = true;
    bool bl_paused = false;
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t n = strlen(line);
        while (n > 0u && (line[n - 1u] == '\r' || line[n - 1u] == '\n' || line[n - 1u] == ' ')) {
            line[--n] = '\0';
        }
        if (strcmp(line, "backlight=true") == 0 || strcmp(line, "backlight=1") == 0) {
            saw_bl = true;
            bl_on = true;
        } else if (strcmp(line, "backlight=false") == 0 || strcmp(line, "backlight=0") == 0) {
            saw_bl = true;
            bl_on = false;
        } else if (strcmp(line, "backlight_paused=true") == 0 || strcmp(line, "backlight_paused=1") == 0) {
            bl_paused = true;
        }
    }
    fclose(fp);

    if (!saw_bl) return false;
    if (out_known) *out_known = true;
    if (out_on)    *out_on    = (bl_on && !bl_paused);
    return true;
}

static bool app_is_deep_sleep(hicar_app_t *app) {
    if (!app) return false;
    bool pwr_off = false;
    int  pwr_reason = 0;
    bool audio_pwr_off = false;
    char bpath[256];

    app_mutex_lock(&app->mu);
    pwr_off       = app->power_off;
    pwr_reason    = app->power_off_reason;
    audio_pwr_off = app->veh_audio_power_off;
    snprintf(bpath, sizeof(bpath), "%s",
             app->bridge_state_path[0] ? app->bridge_state_path : HICAR_VEHICLE_BRIDGE_STATE);
    app_mutex_unlock(&app->mu);

    if (audio_pwr_off) return true;
    if (!pwr_off)      return false;

    bool known = false;
    bool bl_on = true;
    if (app_read_bridge_backlight(bpath, &known, &bl_on) && known) {
        /* Real-car rule (#232/#236): backlight=true with ClampS=false is parked screen-on! */
        return !bl_on;
    }
    /* Fallback when state file absent: Clamp-only reason (3) does not lock out BLE/wireless */
    return (pwr_reason != 3);
}

static void app_refresh_ble_adv_state(hicar_app_t *app) {
    if (!app || !app->bt_dual) return;

    bool yielding   = app_eval_combined_yield(app, NULL);
    bool ap_pause   = app->wifi_ap ? hicar_wifi_ap_should_pause_ble_adv(app->wifi_ap) : false;
    bool deep_sleep = app_is_deep_sleep(app);

    app_mutex_lock(&app->mu);
    bool ap_ready = app->ap_creds_ready;
    bool bt_ready = app->bt_ready;
    hicar_transport_mode_t mode = app->mode;
    app_mutex_unlock(&app->mu);

    /* Late-arrival bcm0 gate + arbitration + 0ms yield + dark-screen sleep gate:
     * NEVER broadcast HiCar 0xFDEE until bcm0 SSID/PSK>=8 are valid AND idle AND not yielded!
     * Parked ClampS=false && backlight=true is NOT deep_sleep -> HiCar BLE stays awake!
     * (Shared ICCOA 0xFCFB on the same 0BDA:8771 dongle remains completely unaffected!) */
    bool should_pause = (!ap_ready) || (!bt_ready) || yielding || ap_pause ||
                        deep_sleep || (mode != HICAR_MODE_IDLE);
    (void)hicar_bt_dual_set_hicar_adv_paused(app->bt_dual, should_pause);
}

static void app_publish_wireless_info(hicar_app_t *app, const char *state_override) {
    if (!app || !app->wifi_ap) return;

    hicar_wireless_info_t wi;
    memset(&wi, 0, sizeof(wi));

    bool ap_ready = false;
    bool bt_ready = false;
    bool yielding = app_eval_combined_yield(app, NULL);
    char pin[8], bt_mac[18], dev_name[32], model_id[16];
    hicar_wifi_ap_info_t ap;
    hicar_transport_mode_t mode;

    app_mutex_lock(&app->mu);
    ap_ready = app->ap_creds_ready;
    bt_ready = app->bt_ready;
    snprintf(pin, sizeof(pin), "%s", app->wireless_pin);
    snprintf(bt_mac, sizeof(bt_mac), "%s",
             app->bt_public_mac[0] ? app->bt_public_mac : app->identity.bt_mac_str);
    snprintf(dev_name, sizeof(dev_name), "%s", app->identity.short_name);
    snprintf(model_id, sizeof(model_id), "%s", app->identity.model_id_hex);
    ap = app->ap_info;
    mode = app->mode;
    app_mutex_unlock(&app->mu);

    if (!ap_ready || !bt_ready || !app_is_valid_public_bt_mac(bt_mac) || strlen(pin) != 6u) {
        return;
    }

    snprintf(wi.pin, sizeof(wi.pin), "%s", pin);
    snprintf(wi.bt_mac, sizeof(wi.bt_mac), "%s", bt_mac);
    snprintf(wi.bcm0_ip, sizeof(wi.bcm0_ip), "%s",
             ap.ip_addr[0] ? ap.ip_addr : HICAR_WIFI_AP_DEFAULT_IP);
    wi.bcm0_channel  = ap.channel;
    wi.bcm0_freq_mhz = ap.freq_mhz;

    const char *st = state_override;
    if (!st || !st[0]) {
        if (yielding) {
            st = "yielded";
        } else if (mode == HICAR_MODE_WIRELESS_ACTIVE) {
            st = "connected";
        } else if (mode == HICAR_MODE_WIRELESS_PAIRING) {
            st = "pairing";
        } else if (mode == HICAR_MODE_WIRED_USB) {
            st = "wired_usb";
        } else {
            st = "ready";
        }
    }
    snprintf(wi.state, sizeof(wi.state), "%s", st);

    (void)hicar_wifi_build_qr_url(dev_name, bt_mac, model_id, pin, true,
                                  wi.qr_url, sizeof(wi.qr_url));
    /* Strictly excludes plaintext PSK! */
    (void)hicar_wifi_ap_write_wireless_info(app->wifi_ap, &wi);
}

static void app_rotate_wireless_pin(hicar_app_t *app) {
    if (!app) return;
    char next_pin[8];
    if (app->fixed_pin[0] && strlen(app->fixed_pin) == 6u) {
        snprintf(next_pin, sizeof(next_pin), "%s", app->fixed_pin);
    } else {
        app_generate_pin6(next_pin);
    }
    app_mutex_lock(&app->mu);
    snprintf(app->wireless_pin, sizeof(app->wireless_pin), "%s", next_pin);
    app_mutex_unlock(&app->mu);

    app_mutex_lock(&app->bt_proto_mu);
    if (app->auth_bt) {
        (void)hicar_auth_set_wireless_pin(app->auth_bt, next_pin);
    }
    app_mutex_unlock(&app->bt_proto_mu);
}

static void app_sync_hotspot_to_nearby_bt_locked(hicar_app_t *app, uint16_t tcp_port) {
    if (!app) return;
    hicar_wifi_ap_info_t ap;
    bool ready = false;
    app_mutex_lock(&app->mu);
    ap = app->ap_info;
    ready = app->ap_creds_ready;
    app_mutex_unlock(&app->mu);
    if (!ready) return;

    hicar_nearby_wifi_conn_info_t hs;
    memset(&hs, 0, sizeof(hs));
    hs.mode = HICAR_NEARBY_WIFI_HOTSPOT;
    snprintf(hs.car_ip, sizeof(hs.car_ip), "%s",
             ap.ip_addr[0] ? ap.ip_addr : HICAR_WIFI_AP_DEFAULT_IP);
    if (hicar_wifi_pick_phone_ip(hs.car_ip, hs.phone_ip) != HICAR_OK) {
        snprintf(hs.phone_ip, sizeof(hs.phone_ip), "%s", HICAR_WIFI_AP_DEFAULT_PHONE_IP);
    }
    snprintf(hs.ssid, sizeof(hs.ssid), "%s", ap.ssid);
    snprintf(hs.bssid, sizeof(hs.bssid), "%s",
             ap.has_bssid ? ap.bssid : "02:00:00:00:00:00");
    snprintf(hs.passphrase, sizeof(hs.passphrase), "%s", ap.psk);
    hs.freq_mhz = ap.freq_mhz ? ap.freq_mhz : 5180u;
    hs.channel  = ap.channel  ? ap.channel  : hicar_wifi_freq_to_channel(hs.freq_mhz);
    hs.tcp_port = tcp_port ? tcp_port : (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP;

    if (app->nearby_bt) {
        (void)hicar_nearby_set_wifi_hotspot_params(app->nearby_bt, &hs, true);
    }
    memset(&hs, 0, sizeof(hs)); /* scrub PSK from stack */
}

static void app_sync_hotspot_to_nearby_bt(hicar_app_t *app, uint16_t tcp_port) {
    if (!app) return;
    app_mutex_lock(&app->bt_proto_mu);
    app_sync_hotspot_to_nearby_bt_locked(app, tcp_port);
    app_mutex_unlock(&app->bt_proto_mu);
}

static void app_ensure_usb_nearby_listening(hicar_app_t *app) {
    if (!app) return;
    app_mutex_lock(&app->net_mu);
    if (app->nearby_usb && hicar_nearby_get_listen_fd(app->nearby_usb) < 0) {
        uint16_t bp = 0u;
        const char *bind_addr = app->net_only ? app->wired_ip : "0.0.0.0";
        if (hicar_nearby_listen(app->nearby_usb, bind_addr,
                                (uint16_t)app->identity.nearby_port, &bp) == HICAR_OK) {
            HICAR_LOGI(MAIN_TAG, "Wired Nearby Ch6 listening on %s:%u",
                       bind_addr, (unsigned)bp);
        }
    }
    app_mutex_unlock(&app->net_mu);
}

/* ============================================================================
 * Yield / Visibility / Session State Transitions
 * ============================================================================ */

static void app_apply_yield(hicar_app_t *app, bool yield_now, uint32_t mask) {
    if (!app) return;

    bool deep_sleep = app_is_deep_sleep(app);
    app_mutex_lock(&app->mu);
    bool was_yield = app->yield_applied;
    bool streaming = app->video_streaming;
    bool music     = app->music_playing;
    int  ent_conn  = app->veh_ent_conn;
    hicar_transport_mode_t mode = app->mode;
    bool ap_started = app->wifi_session_ap_started;
    char owner_copy[24];
    snprintf(owner_copy, sizeof(owner_copy), "%s", app->active_owner_name);
    app->yield_applied = yield_now;
    app_mutex_unlock(&app->mu);

    if (yield_now && !was_yield) {
        HICAR_LOGI(MAIN_TAG, "0ms YIELD ENTER (mask=0x%X: CarPlay=%d ICCOA=%d) -> pausing video/audio/HUD/BLE",
                   (unsigned)mask,
                   (mask & HICAR_YIELD_CARPLAY) ? 1 : 0,
                   (mask & HICAR_YIELD_ICCOA) ? 1 : 0);
        if (app->hisight) hicar_hisight_set_paused(app->hisight, true);
        if (app->dmsdp && hicar_dmsdp_is_encrypted(app->dmsdp)) {
            (void)hicar_dmsdp_send_audio_focus(app->dmsdp, -1);
        }
        if (app->audio) {
            hicar_audio_focus_end(app->audio);
            hicar_audio_flush(app->audio);
            hicar_audio_session_hfp_restore(app->audio);
        }
        if (app->nvdec) {
            hicar_nvdec_set_hidden(app->nvdec, 1);
            hicar_nvdec_release(app->nvdec);
        }
        if (app->cluster) hicar_cluster_shm_release(app->cluster);
        if (app->vehicle) (void)hicar_hud_clear(app->vehicle);
        main_deactivate_bridge_flags();

        /* Pause HiCar BLE (leaves shared ICCOA 0xFCFB untouched!), silence BR/EDR Page Scan
         * to reduce 2.4GHz co-channel interference during ICCOA/CarPlay, restore bcm2 scan & release hicar owner */
        if (app->bt_dual) {
            (void)hicar_bt_dual_set_scan_enable(app->bt_dual, 0x00u);
        }
        if (app->wifi_ap) {
            if (ap_started) {
                hicar_wifi_ap_on_session_end(app->wifi_ap);
                app_mutex_lock(&app->mu);
                app->wifi_session_ap_started = false;
                app_mutex_unlock(&app->mu);
            } else if (owner_copy[0]) {
                hicar_wifi_ap_owner_release(app->wifi_ap, owner_copy);
            }
        }
        app_refresh_ble_adv_state(app);
        app_publish_wireless_info(app, "yielded");
    } else if (!yield_now && was_yield) {
        HICAR_LOGI(MAIN_TAG, "0ms YIELD EXIT -> restoring HiCar pipeline (streaming=%d mode=%d deep_sleep=%d)",
                   streaming ? 1 : 0, (int)mode, deep_sleep ? 1 : 0);
        if (app->bt_dual && !deep_sleep) {
            (void)hicar_bt_dual_set_scan_enable(app->bt_dual, 0x02u);
        }
        if (streaming && !deep_sleep) {
            if (app->wifi_ap && mode == HICAR_MODE_WIRELESS_ACTIVE) {
                if (hicar_wifi_ap_on_session_start(app->wifi_ap) == HICAR_OK) {
                    app_mutex_lock(&app->mu);
                    app->wifi_session_ap_started = true;
                    snprintf(app->active_owner_name, sizeof(app->active_owner_name), "%s",
                             HICAR_WIFI_OWNER_HICAR_WIFI);
                    app_mutex_unlock(&app->mu);
                }
            } else if (app->wifi_ap && mode == HICAR_MODE_WIRED_USB) {
                (void)hicar_wifi_ap_owner_try_claim(app->wifi_ap, HICAR_WIFI_OWNER_HICAR_USB);
            }
            bool occluded = app->nvdec ? hicar_nvdec_is_view_occluded(app->nvdec) : false;
            main_activate_bridge_flags();
            if (app->nvdec && !occluded) {
                (void)hicar_nvdec_claim(app->nvdec);
                hicar_nvdec_set_hidden(app->nvdec, 0);
            }
            if (app->hisight) hicar_hisight_set_paused(app->hisight, occluded);
            if (app->cluster) {
                (void)hicar_cluster_shm_activate(app->cluster, hicar_monotonic_ms(), false);
            }
            if (app->audio) {
                hicar_audio_session_hfp_yield(app->audio);
                if (music) hicar_audio_focus_reacquire(app->audio, ent_conn);
            }
        }
        app_refresh_ble_adv_state(app);
        app_publish_wireless_info(app, NULL);
    }
}

static void app_apply_deep_sleep(hicar_app_t *app, bool deep_sleep, const char *trigger) {
    if (!app) return;

    app_mutex_lock(&app->mu);
    bool prev = app->deep_sleep_applied;
    bool streaming = app->video_streaming;
    bool yield_active = app->yield_applied;
    if (deep_sleep == prev) {
        app_mutex_unlock(&app->mu);
        return;
    }
    app->deep_sleep_applied = deep_sleep;
    app_mutex_unlock(&app->mu);

    HICAR_LOGI(MAIN_TAG, "Deep-sleep state transitioned %d -> %d (%s) -> syncing BLE/BR-EDR/video",
               prev ? 1 : 0, deep_sleep ? 1 : 0, trigger ? trigger : "poll");

    if (deep_sleep) {
        if (app->hisight) hicar_hisight_set_paused(app->hisight, true);
        if (app->nvdec)   hicar_nvdec_set_hidden(app->nvdec, 1);
        if (app->audio)   hicar_audio_focus_end(app->audio);
        main_deactivate_bridge_flags();
        /* Lock-car / dark-screen sleep: silence BOTH BLE 0xFDEE and BR/EDR Page Scan
         * (disconnecting any residual BR/EDR link so passing phones cannot page 0BDA:8771).
         * Parked ClampS=false && backlight=true is NOT deep_sleep and stays awake! */
        if (app->bt_dual) {
            (void)hicar_bt_dual_disconnect_br(app->bt_dual);
            (void)hicar_bt_dual_set_scan_enable(app->bt_dual, 0x00u);
        }
    } else {
        bool yielding_now = yield_active || app_eval_combined_yield(app, NULL);
        if (app->bt_dual && !yielding_now) {
            (void)hicar_bt_dual_set_scan_enable(app->bt_dual, 0x02u);
        }
        if (streaming && !yielding_now) {
            main_activate_bridge_flags();
            if (app->nvdec)   hicar_nvdec_set_hidden(app->nvdec, 0);
            if (app->hisight) hicar_hisight_set_paused(app->hisight, false);
        }
    }
    app_refresh_ble_adv_state(app);
}

static void app_teardown_session(hicar_app_t *app, bool record_wireless_cooldown) {
    if (!app) return;

    app_mutex_lock(&app->mu);
    hicar_transport_mode_t prev_mode = app->mode;
    bool ap_started = app->wifi_session_ap_started;
    char owner_copy[24];
    snprintf(owner_copy, sizeof(owner_copy), "%s", app->active_owner_name);
    app_mutex_unlock(&app->mu);

    bool was_wireless = (prev_mode == HICAR_MODE_WIRELESS_PAIRING ||
                         prev_mode == HICAR_MODE_WIRELESS_ACTIVE);

    HICAR_LOGI(MAIN_TAG, "Tearing down HiCar session (prev_mode=%d cooldown=%d)",
               (int)prev_mode, record_wireless_cooldown ? 1 : 0);

    if (app->hisight) hicar_hisight_stop(app->hisight);
    if (app->dmsdp)   hicar_dmsdp_stop(app->dmsdp);
    if (app->auth_usb) {
        hicar_auth_close_server(app->auth_usb);
        hicar_auth_close_client(app->auth_usb);
    }

    /* Reset Wi-Fi Ch3 & Wired Ch6 sessions */
    app_mutex_lock(&app->net_mu);
    if (app->nearby_wifi) {
        hicar_nearby_close_client(app->nearby_wifi);
        hicar_nearby_close_server(app->nearby_wifi);
        hicar_nearby_reset_session(app->nearby_wifi);
    }
    if (app->nearby_usb) {
        hicar_nearby_close_client(app->nearby_usb);
        hicar_nearby_reset_session(app->nearby_usb);
    }
    app_mutex_unlock(&app->net_mu);

    /* Reset BT Ch2 / FE36 protocol engines cleanly */
    app_mutex_lock(&app->bt_proto_mu);
    if (app->nearby_bt) {
        hicar_nearby_set_wifi_handed_off(app->nearby_bt, false);
        hicar_nearby_reset_session(app->nearby_bt);
    }
    if (app->auth_bt) {
        hicar_auth_reset_session(app->auth_bt);
    }
    app_mutex_unlock(&app->bt_proto_mu);

    if (was_wireless && app->bt_dual) {
        (void)hicar_bt_dual_disconnect_br(app->bt_dual);
        if (record_wireless_cooldown) {
            /* User intentionally disconnected HiCar -> release adv lock so ICCOA is free immediately */
            (void)hicar_bt_dual_lock_adv_slot(app->bt_dual, HICAR_ADV_SLOT_NONE, 0u);
        }
    }

    if (app->audio) {
        hicar_audio_mic1_stop(app->audio);
        hicar_audio_flush(app->audio);
        hicar_audio_focus_end(app->audio);
        hicar_audio_session_hfp_restore(app->audio);
        hicar_audio_silence_wd_reset(app->audio);
        hicar_audio_set_wireless_mode(app->audio, false);
    }
    if (app->cluster) hicar_cluster_shm_release(app->cluster);
    if (app->nvdec) {
        hicar_nvdec_set_hidden(app->nvdec, 1);
        hicar_nvdec_release(app->nvdec);
    }
    if (app->vehicle) (void)hicar_hud_clear(app->vehicle);
    main_deactivate_bridge_flags();

    if (app->wifi_ap) {
        if (ap_started || was_wireless) {
            /* v2.0.9: Always restore bcm2 SCAN_INTERVAL 20 if handoff RF shield froze it
             * (idempotent: only sends SCAN_INTERVAL 20 when bcm2_scan_backed_off==true),
             * and release proj_owner ONLY if owned by hicar*! */
            hicar_wifi_ap_on_session_end(app->wifi_ap);
        } else if (owner_copy[0]) {
            hicar_wifi_ap_owner_release(app->wifi_ap, owner_copy);
        }
    }

    /* Restore default wired bind_ip on DMSDP until next wireless session switches it */
    if (app->dmsdp) {
        (void)hicar_dmsdp_set_bind_ip(app->dmsdp, app->wired_ip);
    }

    app_mutex_lock(&app->mu);
    app->mode = HICAR_MODE_IDLE;
    app->wifi_session_ap_started = false;
    app->wifi_handoff_pending = false;
    app->wifi_ch3_accepted = false;
    app->wifi_handoff_deadline_ms = 0u;
    app->wifi_ch3_bound_port = 0u;
    app->bt_active_initiator = false;
    app->active_peer_bt_mac[0] = '\0';
    app->active_owner_name[0] = '\0';
    app->has_session_key = false;
    app->phone_hicar_major = 0;
    app->dmsdp_ready = false;
    app->video_streaming = false;
    app->uibc_ready = false;
    app->music_playing = false;
    app->active_fingers = 0;
    app->req_hisight_start = false;
    snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", app->wired_ip);
    memset(app->session_key, 0, sizeof(app->session_key));
    if (was_wireless && record_wireless_cooldown) {
        app->last_wireless_disconnect_ms = hicar_monotonic_ms();
    }
    app_mutex_unlock(&app->mu);

    /* Restore wired Ch6 listener on 0.0.0.0:7200 so next wired plug-in has 0ms latency */
    app_ensure_usb_nearby_listening(app);

    /* Rotate wireless pairing PIN, bump BLE 0xFDEE seq, refresh JSON & resume BLE if eligible */
    if (was_wireless) {
        app_rotate_wireless_pin(app);
        if (app->bt_dual) {
            (void)hicar_bt_dual_bump_hicar_adv_seq(app->bt_dual);
        }
    }
    app_publish_wireless_info(app, NULL);
    app_refresh_ble_adv_state(app);
}

/* ============================================================================
 * BT Dual-Mode RFCOMM Callbacks (Ch2 FE35 + Auth FE36)
 * ============================================================================ */

static int bt_fe35_send_bytes(void *user, const uint8_t *data, size_t len) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !app->bt_dual) return HICAR_ERR_IO;
    return hicar_bt_dual_rfcomm_send(app->bt_dual, HICAR_RFCOMM_FE35, data, len);
}

static int bt_fe36_send_bytes(void *user, const uint8_t *data, size_t len) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !app->bt_dual) return HICAR_ERR_IO;
    return hicar_bt_dual_rfcomm_send(app->bt_dual, HICAR_RFCOMM_FE36, data, len);
}

static void on_bt_rfcomm_connected(void *user, hicar_rfcomm_channel_t ch,
                                   bool initiator, const uint8_t peer_mac_msb[6]) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;

    char peer_mac[18] = { 0 };
    if (peer_mac_msb) {
        hicar_bt_format_mac_msb(peer_mac_msb, peer_mac);
    }

    if (ch == HICAR_RFCOMM_FE35) {
        /* Arbitration check: if wired USB session is active or yielded, decline BT pairing! */
        bool yielding = app_eval_combined_yield(app, NULL);
        app_mutex_lock(&app->mu);
        bool busy_wired = (app->mode == HICAR_MODE_WIRED_USB);
        bool ap_ready   = app->ap_creds_ready;
        if (!busy_wired && !yielding && ap_ready) {
            app->mode = HICAR_MODE_WIRELESS_PAIRING;
            app->bt_active_initiator = initiator;
            app->wifi_handoff_pending = false;
            app->wifi_ch3_accepted = false;
            snprintf(app->active_peer_bt_mac, sizeof(app->active_peer_bt_mac), "%s", peer_mac);
            app->req_publish_wireless_info = true;
            app->req_refresh_ble_adv = true;
        }
        char pin_copy[8];
        bool has_fixed_pin = false;
        snprintf(pin_copy, sizeof(pin_copy), "%s", app->wireless_pin);
        has_fixed_pin = (app->fixed_pin[0] != '\0' && strlen(app->fixed_pin) == 6u);
        app_mutex_unlock(&app->mu);

        if (busy_wired || yielding || !ap_ready) {
            HICAR_LOGW(MAIN_TAG, "Ignoring BT FE35 connect (busy_wired=%d yielding=%d ap_ready=%d)",
                       busy_wired ? 1 : 0, yielding ? 1 : 0, ap_ready ? 1 : 0);
            if (app->bt_dual) (void)hicar_bt_dual_rfcomm_close(app->bt_dual, HICAR_RFCOMM_FE35);
            return;
        }

        HICAR_LOGI(MAIN_TAG, "BT RFCOMM FE35 connected (initiator=%d peer=%.8s...)",
                   initiator ? 1 : 0, peer_mac[0] ? peer_mac : "?");

        app_sync_hotspot_to_nearby_bt(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);

        app_mutex_lock(&app->bt_proto_mu);
        if (app->auth_bt) {
            hicar_auth_reset_session(app->auth_bt);
            hicar_auth_set_wireless_mode(app->auth_bt, true, initiator);
            if ((!initiator || has_fixed_pin) && strlen(pin_copy) == 6u) {
                (void)hicar_auth_set_wireless_pin(app->auth_bt, pin_copy);
            } else {
                (void)hicar_auth_set_wireless_pin(app->auth_bt, NULL);
            }
            if (peer_mac[0]) {
                (void)hicar_auth_set_peer_bt_mac(app->auth_bt, peer_mac);
            }
        }
        if (app->nearby_bt) {
            hicar_nearby_set_wifi_handed_off(app->nearby_bt, false);
            hicar_nearby_reset_session(app->nearby_bt);
            (void)hicar_nearby_start_bt(app->nearby_bt, initiator, peer_mac[0] ? peer_mac : NULL);
        }
        app_mutex_unlock(&app->bt_proto_mu);
    } else if (ch == HICAR_RFCOMM_FE36) {
        HICAR_LOGI(MAIN_TAG, "BT RFCOMM FE36 (HiChain Auth) connected (initiator=%d peer=%.8s...)",
                   initiator ? 1 : 0, peer_mac[0] ? peer_mac : "?");
        app_mutex_lock(&app->bt_proto_mu);
        if (app->auth_bt && peer_mac[0]) {
            (void)hicar_auth_set_peer_bt_mac(app->auth_bt, peer_mac);
        }
        app_mutex_unlock(&app->bt_proto_mu);
    }
}

static void on_bt_rfcomm_data(void *user, hicar_rfcomm_channel_t ch,
                              const uint8_t *data, size_t len) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !data || len == 0u) return;

    if (ch == HICAR_RFCOMM_FE35) {
        app_mutex_lock(&app->bt_proto_mu);
        if (app->nearby_bt) {
            int rc = hicar_nearby_feed_bytes(app->nearby_bt, data, len);
            if (rc != HICAR_OK) {
                HICAR_LOGW(MAIN_TAG, "BT Ch2 nearby_feed_bytes returned %s", hicar_err_str(rc));
            }
        }
        app_mutex_unlock(&app->bt_proto_mu);
    } else if (ch == HICAR_RFCOMM_FE36) {
        app_mutex_lock(&app->bt_proto_mu);
        if (app->auth_bt) {
            int rc = hicar_auth_feed_bytes(app->auth_bt, data, len);
            if (rc == HICAR_ERR_AUTH_NEED_PIN) {
                HICAR_LOGW(MAIN_TAG, "Wireless active reconnect phone requires re-pairing (has_pin=true); "
                           "aborting dial and refreshing QR/PIN");
                app_mutex_unlock(&app->bt_proto_mu);
                app_mutex_lock(&app->mu);
                app->req_session_reset = true;
                app->req_reset_record_cooldown = true;
                app_mutex_unlock(&app->mu);
                return;
            } else if (rc != HICAR_OK) {
                HICAR_LOGW(MAIN_TAG, "BT FE36 auth_feed_bytes returned %s", hicar_err_str(rc));
            }
        }
        app_mutex_unlock(&app->bt_proto_mu);
    }
}

static void on_bt_rfcomm_disconnected(void *user, hicar_rfcomm_channel_t ch, uint8_t reason) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;

    if (ch == HICAR_RFCOMM_FE35) {
        app_mutex_lock(&app->bt_proto_mu);
        bool handed_off = app->nearby_bt ? hicar_nearby_is_wifi_handed_off(app->nearby_bt) : false;
        int rc = app->nearby_bt ? hicar_nearby_on_bt_link_closed(app->nearby_bt) : HICAR_OK;
        app_mutex_unlock(&app->bt_proto_mu);

        if (handed_off || rc == HICAR_OK) {
            HICAR_LOGI(MAIN_TAG, "BT RFCOMM FE35 closed after Wi-Fi handoff (reason=0x%02X) -> Wi-Fi projection stays active",
                       (unsigned)reason);
        } else {
            HICAR_LOGI(MAIN_TAG, "BT RFCOMM FE35 closed before Wi-Fi handoff (reason=0x%02X) -> resetting pairing state",
                       (unsigned)reason);
            app_mutex_lock(&app->mu);
            if (app->mode == HICAR_MODE_WIRELESS_PAIRING && !app->wifi_handoff_pending) {
                app->req_session_reset = true;
                app->req_reset_record_cooldown = false;
            }
            app_mutex_unlock(&app->mu);
        }
    } else if (ch == HICAR_RFCOMM_FE36) {
        HICAR_LOGD(MAIN_TAG, "BT RFCOMM FE36 closed (reason=0x%02X)", (unsigned)reason);
    }
}

static void on_bt_dial_failed(void *user, hicar_rfcomm_channel_t ch, int err) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGW(MAIN_TAG, "BT active reverse-dial failed (ch=%d err=%s)", (int)ch, hicar_err_str(err));
    app_mutex_lock(&app->mu);
    app->last_dial_attempt_ms = hicar_monotonic_ms();
    if (app->mode == HICAR_MODE_WIRELESS_PAIRING && !app->wifi_handoff_pending) {
        app->req_session_reset = true;
        app->req_reset_record_cooldown = false;
    }
    app_mutex_unlock(&app->mu);
}

/* ============================================================================
 * Wireless Nearby Ch2 (BT) & Ch3 (Wi-Fi) Callbacks
 * ============================================================================ */

static void on_nearby_bt_handshake_done(void *user, const hicar_nearby_handshake_req_t *peer,
                                        const char *ctx_id) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    bool initiator = false;
    app_mutex_lock(&app->mu);
    initiator = app->bt_active_initiator;
    if (peer && peer->has_peer_bt_mac && peer->peer_bt_mac[0]) {
        snprintf(app->active_peer_bt_mac, sizeof(app->active_peer_bt_mac), "%s", peer->peer_bt_mac);
    }
    app_mutex_unlock(&app->mu);

    HICAR_LOGI(MAIN_TAG, "Wireless BT Ch2 handshake done (initiator=%d ctx=%s ver=%u enc=%u)",
               initiator ? 1 : 0, ctx_id ? ctx_id : "?",
               (unsigned)(peer ? peer->peer_ver : 0u),
               (unsigned)(peer ? peer->peer_enc : 0u));

    if (initiator && app->nearby_bt) {
        /* Active reconnect: immediately request phone's Biz 19 RFCOMM auth subchannel (cmd=3) */
        int rc = hicar_nearby_request_bt_auth_channel(app->nearby_bt, "hicarAuth");
        HICAR_LOGI(MAIN_TAG, "Active reconnect sent BT Biz19 cmd=3 request (rc=%d)", rc);
    }
}

static int on_nearby_bt_open_rfcomm_subchannel(void *user,
                                               const hicar_nearby_sock_req_t *req,
                                               uint8_t *out_scn,
                                               uint8_t out_uuid16[16]) {
    (void)user;
    if (!req || !out_scn) return HICAR_ERR_INVAL;
    if (req->business_id != HICAR_BIZ_HICAR_AUTH) {
        return HICAR_ERR_UNSUPPORTED;
    }
    *out_scn = (uint8_t)HICAR_RFCOMM_SCN_FE36; /* SCN 6 */
    if (out_uuid16) {
        memcpy(out_uuid16, HICAR_NEARBY_UUID_FE36, 16u);
    }
    HICAR_LOGI(MAIN_TAG, "Passive BT Ch2 Biz19 auth subchannel accepted -> local RFCOMM SCN=%u (FE36)",
               (unsigned)*out_scn);
    return HICAR_OK;
}

static void on_nearby_bt_auth_channel_ready(void *user, uint8_t remote_scn, const uint8_t uuid16[16]) {
    (void)uuid16;
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGI(MAIN_TAG, "Active BT Ch2 cmd=4 received remote FE36 SCN=%u -> scheduling dial_auth_channel",
               (unsigned)remote_scn);
    app_mutex_lock(&app->mu);
    app->dial_auth_scn_val = remote_scn;
    app->req_dial_auth_scn = true;
    app_mutex_unlock(&app->mu);
}

static void on_nearby_bt_auth_channel_rejected(void *user, uint32_t status) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGW(MAIN_TAG, "Active BT Ch2 cmd=4 rejected by phone (status=%u)", (unsigned)status);
    app_mutex_lock(&app->mu);
    app->req_session_reset = true;
    app->req_reset_record_cooldown = true;
    app_mutex_unlock(&app->mu);
}

static int on_nearby_bt_data_channel_req(void *user,
                                         const hicar_nearby_data_chan_req_t *req,
                                         uint32_t *out_freq_mhz) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !req || !out_freq_mhz) return HICAR_ERR_INVAL;

    if (app_eval_combined_yield(app, NULL)) {
        return HICAR_ERR_AGAIN; /* BUSY */
    }

    /* v2.0.6: Immediately refresh live bcm0 SoftAP freq/channel/BSSID from hostapd STATUS
     * right before BT Ch2 Wi-Fi negotiation so cmd=2 & tag=3 NEVER advertise a stale channel! */
    if (app->wifi_ap) {
        hicar_wifi_ap_info_t fresh_ap;
        if (hicar_wifi_ap_refresh_info(app->wifi_ap, &fresh_ap) == HICAR_OK && fresh_ap.valid) {
            app_mutex_lock(&app->mu);
            app->ap_info = fresh_ap;
            app->ap_creds_ready = true;
            app->req_publish_wireless_info = true;
            app_mutex_unlock(&app->mu);
            /* Caller (on_bt_rfcomm_data) already holds app->bt_proto_mu! */
            app_sync_hotspot_to_nearby_bt_locked(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);
        }
        memset(&fresh_ap, 0, sizeof(fresh_ap));
    }

    app_mutex_lock(&app->mu);
    bool ap_ready = app->ap_creds_ready;
    uint32_t freq = app->ap_info.freq_mhz;
    bool busy_wired = (app->mode == HICAR_MODE_WIRED_USB);
    app_mutex_unlock(&app->mu);

    if (busy_wired) return HICAR_ERR_AGAIN;
    if (!ap_ready || freq == 0u) return HICAR_ERR_NOT_FOUND;

    /* v2.0.9: Freeze bcm2 5s active-scan storm & ensure bcm0 PF rules BEFORE replying cmd=2/tag=3
     * so P20 Pro's 8-second magiclinkConnect window gets uninterrupted bcm0 2.4GHz RF airtime! */
    if (app->wifi_ap) {
        (void)hicar_wifi_ap_on_handoff_begin(app->wifi_ap);
    }

    *out_freq_mhz = freq;
    HICAR_LOGI(MAIN_TAG, "BT Ch2 Wi-Fi data channel negotiated -> bcm0 freq=%u MHz (phone_5g=%d)",
               (unsigned)freq, req->cap.supports_5g ? 1 : 0);
    return HICAR_OK;
}

static int on_nearby_bt_data_channel_confirmed(void *user,
                                               const hicar_nearby_data_chan_result_t *res,
                                               uint16_t *out_wifi_tcp_port) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !res) return HICAR_ERR_INVAL;
    if (res->result != HICAR_NEARBY_DATA_RES_OK) {
        HICAR_LOGW(MAIN_TAG, "BT Ch2 data channel cmd=7 failed (result=%u)", (unsigned)res->result);
        return HICAR_ERR_IO;
    }
    if (app_eval_combined_yield(app, NULL)) {
        return HICAR_ERR_AGAIN;
    }

    char ap_ip[32];
    app_mutex_lock(&app->mu);
    if (app->mode == HICAR_MODE_WIRED_USB || !app->ap_creds_ready) {
        app_mutex_unlock(&app->mu);
        return HICAR_ERR_AGAIN;
    }
    snprintf(ap_ip, sizeof(ap_ip), "%s",
             app->ap_info.ip_addr[0] ? app->ap_info.ip_addr : HICAR_WIFI_AP_DEFAULT_IP);
    app_mutex_unlock(&app->mu);

    /* Open Ch3 Wi-Fi TCP listener on 10.174.189.1:7200 (closing idle wired 0.0.0.0:7200 first
     * so port 7200 binds cleanly on QNX without EADDRINUSE!). */
    uint16_t bound_port = 0u;
    int lrc = HICAR_ERR_IO;
    app_mutex_lock(&app->net_mu);
    if (app->nearby_usb) {
        hicar_nearby_close_server(app->nearby_usb);
    }
    if (app->nearby_wifi) {
        hicar_nearby_close_client(app->nearby_wifi);
        hicar_nearby_close_server(app->nearby_wifi);
        hicar_nearby_reset_session(app->nearby_wifi);
        (void)hicar_nearby_configure_wifi_server(app->nearby_wifi, true);
        lrc = hicar_nearby_listen(app->nearby_wifi, ap_ip, HICAR_PF_PORT_WIFI_NEARBY_TCP, &bound_port);
        if (lrc != HICAR_OK) {
            lrc = hicar_nearby_listen(app->nearby_wifi, ap_ip, HICAR_PF_PORT_WIFI_AUX_TCP, &bound_port);
        }
        if (lrc != HICAR_OK) {
            lrc = hicar_nearby_listen(app->nearby_wifi, ap_ip, 0u, &bound_port);
        }
    }
    app_mutex_unlock(&app->net_mu);

    if (lrc != HICAR_OK || bound_port == 0u) {
        HICAR_LOGE(MAIN_TAG, "Failed to bind Wireless Ch3 TCP on %s (%s)", ap_ip, hicar_err_str(lrc));
        app_ensure_usb_nearby_listening(app);
        return HICAR_ERR_IO;
    }

    app_mutex_lock(&app->mu);
    app->wifi_ch3_bound_port = bound_port;
    app->wifi_handoff_pending = true;
    app->req_pf_ensure = true;
    app->wifi_handoff_deadline_ms = hicar_monotonic_ms() + HICAR_WIFI_HANDOFF_TIMEOUT_MS;
    app_mutex_unlock(&app->mu);

    if (out_wifi_tcp_port) *out_wifi_tcp_port = bound_port;
    HICAR_LOGI(MAIN_TAG, "Opened Wireless Ch3 TCP listener on %s:%u -> proceeding to tag=1/2/3 Hotspot handoff",
               ap_ip, (unsigned)bound_port);
    return HICAR_OK;
}

static void on_nearby_bt_wifi_peer_mac(void *user, const char *peer_wifi_mac) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGI(MAIN_TAG, "BT Ch2 received phone Wi-Fi MAC (%.8s...) -> sending Hotspot tag=3 & arming Wi-Fi handoff",
               peer_wifi_mac ? peer_wifi_mac : "?");
    /* Mark BT handed off BEFORE tag=3 finishes so phone disconnecting BT while joining bcm0
     * never aborts the Ch3 Wi-Fi listener! (Protected by 25s wifi_handoff_deadline_ms.) */
    if (app->nearby_bt) {
        hicar_nearby_set_wifi_handed_off(app->nearby_bt, true);
    }
    app_mutex_lock(&app->mu);
    app->wifi_handoff_pending = true;
    app->wifi_handoff_deadline_ms = hicar_monotonic_ms() + HICAR_WIFI_HANDOFF_TIMEOUT_MS;
    app_mutex_unlock(&app->mu);
}

static void on_nearby_bt_wifi_peer_busy(void *user) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGW(MAIN_TAG, "Phone reported Wi-Fi busy (outerType=33 tag=2 \"busy\") -> resetting pairing");
    app_mutex_lock(&app->mu);
    app->req_session_reset = true;
    app->req_reset_record_cooldown = false;
    app_mutex_unlock(&app->mu);
}

static void on_nearby_bt_disconnect(void *user, int err) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGI(MAIN_TAG, "BT Ch2 disconnected unexpectedly (%s)", hicar_err_str(err));
    app_mutex_lock(&app->mu);
    if (app->mode == HICAR_MODE_WIRELESS_PAIRING && !app->wifi_handoff_pending) {
        app->req_session_reset = true;
        app->req_reset_record_cooldown = false;
    }
    app_mutex_unlock(&app->mu);
}

static void on_nearby_wifi_handshake_done(void *user, const hicar_nearby_handshake_req_t *peer,
                                          const char *phone_ip) {
    (void)user;
    HICAR_LOGI(MAIN_TAG, "Wireless Ch3 Wi-Fi handshake done: phone=%s ver=%u enc=%u",
               phone_ip ? phone_ip : "?",
               (unsigned)(peer ? peer->peer_ver : 0u),
               (unsigned)(peer ? peer->peer_enc : 0u));
}

static int on_nearby_wifi_open_biz_port(void *user, const hicar_nearby_sock_req_t *req,
                                        uint16_t *out_port) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !req || !out_port) return HICAR_ERR_INVAL;
    if (req->business_id != HICAR_BIZ_DMSDP) {
        return HICAR_ERR_UNSUPPORTED;
    }

    uint8_t key[16];
    bool has_key = false;
    int phone_major = 0;
    char ap_ip[32];
    app_mutex_lock(&app->mu);
    has_key = app->has_session_key;
    phone_major = app->phone_hicar_major;
    if (has_key) memcpy(key, app->session_key, 16u);
    snprintf(ap_ip, sizeof(ap_ip), "%s",
             app->ap_info.ip_addr[0] ? app->ap_info.ip_addr : HICAR_WIFI_AP_DEFAULT_IP);
    snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", ap_ip);
    app_mutex_unlock(&app->mu);

    if (!has_key) {
        HICAR_LOGW(MAIN_TAG, "Refused Wireless Biz 20 open without sessionKey");
        return HICAR_ERR_AUTH_FAILED;
    }

    (void)hicar_dmsdp_set_bind_ip(app->dmsdp, ap_ip);
    (void)hicar_dmsdp_set_session_key(app->dmsdp, key);
    hicar_dmsdp_set_phone_version(app->dmsdp, phone_major);
    int rc = hicar_dmsdp_start(app->dmsdp, out_port);
    if (rc == HICAR_OK) {
        HICAR_LOGI(MAIN_TAG, "Opened Wireless Biz 20 (DMSDP) listener on %s:%u (phone_hicar_major=%d)",
                   ap_ip, (unsigned)*out_port, phone_major);
    }
    return rc;
}

static void on_nearby_wifi_disconnect(void *user, int err) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGI(MAIN_TAG, "Wireless Ch3 Wi-Fi disconnected (%s) -> scheduling reset + cooldown",
               hicar_err_str(err));
    app_mutex_lock(&app->mu);
    app->req_session_reset = true;
    app->req_reset_record_cooldown = true;
    app_mutex_unlock(&app->mu);
}

static void on_nearby_wifi_disconnect_req(void *user) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGI(MAIN_TAG, "Phone requested graceful Wireless Wi-Fi disconnect (outerType=33 tag=5) -> cooldown 28s");
    app_mutex_lock(&app->mu);
    app->req_session_reset = true;
    app->req_reset_record_cooldown = true;
    app_mutex_unlock(&app->mu);
}

/* ============================================================================
 * Wired USB/NCM & Wired Nearby Ch6 Callbacks (100% v1.2.0 Zero-Regression)
 * ============================================================================ */

static void on_usb_ncm_ready(void *user, const char *iface, const char *local_ip, uint32_t port) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "USB/NCM ready: iface=%s ip=%s nearby_port=%u",
               iface ? iface : "?", local_ip ? local_ip : "?", (unsigned)port);

    app_mutex_lock(&app->mu);
    app->usb_ncm_up = true;
    if (local_ip && local_ip[0]) {
        snprintf(app->wired_ip, sizeof(app->wired_ip), "%s", local_ip);
    }
    /* Arbitration: if Wireless projection is actively streaming, keep Wireless uninterrupted (USB charging)!
     * If IDLE (or still pairing before Wi-Fi handoff), Wired USB takes priority and pauses HiCar BLE. */
    if (app->mode == HICAR_MODE_WIRELESS_ACTIVE) {
        HICAR_LOGI(MAIN_TAG, "USB plugged while wireless session active -> keeping wireless uninterrupted (charging)");
        app_mutex_unlock(&app->mu);
        return;
    }
    if (local_ip && local_ip[0]) {
        snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", local_ip);
    }
    app->req_ncm_relisten = true;
    app->req_refresh_ble_adv = true;
    app_mutex_unlock(&app->mu);
}

static void on_usb_ncm_down(void *user, const char *iface) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "USB/NCM down: iface=%s", iface ? iface : "?");
    app_mutex_lock(&app->mu);
    app->usb_ncm_up = false;
    if (app->mode == HICAR_MODE_WIRED_USB) {
        app->req_session_reset = true;
        app->req_reset_record_cooldown = false;
    }
    app_mutex_unlock(&app->mu);
}

static void on_usb_apple_presence(void *user, bool present) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (app->wifi_ap) {
        hicar_wifi_ap_set_usb_apple_present(app->wifi_ap, present);
    }
    if (app->vehicle) {
        hicar_vehicle_set_usb_apple_present(app->vehicle, present);
    }
    uint32_t ymask = HICAR_YIELD_NONE;
    bool y = app_eval_combined_yield(app, &ymask);
    app_apply_yield(app, y, ymask);
}

static void on_usb_adb_warning(void *user, uint16_t vid, uint16_t pid) {
    (void)user;
    HICAR_LOGW(MAIN_TAG, "ADB interface detected on Huawei/Honor phone (%04X:%04X) - "
               "please disable USB debugging if HiCar does not switch to NCM",
               (unsigned)vid, (unsigned)pid);
}

static void on_nearby_usb_handshake_done(void *user, const hicar_nearby_handshake_req_t *peer,
                                         const char *phone_ip) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "Wired Nearby Ch6 handshake done: phone=%s ver=%u peer_enc=%u (TLV6=0 plain)",
               phone_ip ? phone_ip : "?", (unsigned)(peer ? peer->peer_ver : 0u),
               (unsigned)(peer ? peer->peer_enc : 0u));
    if (!app) return;

    app_mutex_lock(&app->mu);
    app->mode = HICAR_MODE_WIRED_USB;
    snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", app->wired_ip);
    snprintf(app->active_owner_name, sizeof(app->active_owner_name), "%s", HICAR_WIFI_OWNER_HICAR_USB);
    app->req_refresh_ble_adv = true;
    app->req_publish_wireless_info = true;
    app_mutex_unlock(&app->mu);

    if (app->audio)   hicar_audio_set_wireless_mode(app->audio, false);
    if (app->dmsdp)   (void)hicar_dmsdp_set_bind_ip(app->dmsdp, app->wired_ip);
    if (app->wifi_ap) (void)hicar_wifi_ap_owner_try_claim(app->wifi_ap, HICAR_WIFI_OWNER_HICAR_USB);
}

static int on_nearby_usb_open_biz_port(void *user, const hicar_nearby_sock_req_t *req,
                                       uint16_t *out_port) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !req || !out_port) return HICAR_ERR_INVAL;

    char bip[32];
    app_mutex_lock(&app->mu);
    snprintf(bip, sizeof(bip), "%s", app->wired_ip);
    app_mutex_unlock(&app->mu);

    if (req->business_id == HICAR_BIZ_HICAR_AUTH) {
        hicar_auth_reset_session(app->auth_usb);
        hicar_auth_set_sts_code17_repair(app->auth_usb, !main_file_exists(HICAR_FLAG_NO_STS_CODE17_REPAIR));
        hicar_auth_set_code17_id_rotate(app->auth_usb, !main_file_exists(HICAR_FLAG_NO_CODE17_ID_ROTATE));
        int rc = hicar_auth_listen(app->auth_usb, bip, HICAR_PF_PORT_AUTH_TCP, out_port);
        if (rc != HICAR_OK) {
            HICAR_LOGW(MAIN_TAG, "Biz 19 preferred port %u busy on %s; falling back to ephemeral port",
                       (unsigned)HICAR_PF_PORT_AUTH_TCP, bip);
            rc = hicar_auth_listen(app->auth_usb, bip, 0u, out_port);
        }
        if (rc == HICAR_OK) {
            HICAR_LOGI(MAIN_TAG, "Opened Wired Biz 19 (hicarAuth) listener on %s:%u",
                       bip, (unsigned)*out_port);
        }
        return rc;
    }

    if (req->business_id == HICAR_BIZ_DMSDP) {
        uint8_t key[16];
        bool has_key = false;
        int phone_major = 0;
        app_mutex_lock(&app->mu);
        has_key = app->has_session_key;
        phone_major = app->phone_hicar_major;
        if (has_key) memcpy(key, app->session_key, 16u);
        app_mutex_unlock(&app->mu);

        if (!has_key) {
            HICAR_LOGW(MAIN_TAG, "Refused Wired Biz 20 open without sessionKey");
            return HICAR_ERR_AUTH_FAILED;
        }
        (void)hicar_dmsdp_set_bind_ip(app->dmsdp, bip);
        (void)hicar_dmsdp_set_session_key(app->dmsdp, key);
        hicar_dmsdp_set_phone_version(app->dmsdp, phone_major);
        int rc = hicar_dmsdp_start(app->dmsdp, out_port);
        if (rc == HICAR_OK) {
            HICAR_LOGI(MAIN_TAG, "Opened Wired Biz 20 (DMSDP) listener on %s:%u (phone_hicar_major=%d)",
                       bip, (unsigned)*out_port, phone_major);
        }
        return rc;
    }

    return HICAR_ERR_UNSUPPORTED;
}

static void on_nearby_usb_disconnect(void *user, int err) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "Wired Nearby Ch6 client disconnected (%s) -> scheduling session reset",
               hicar_err_str(err));
    app_mutex_lock(&app->mu);
    if (app->mode == HICAR_MODE_WIRED_USB) {
        app->req_session_reset = true;
        app->req_reset_record_cooldown = false;
    }
    app_mutex_unlock(&app->mu);
}

/* ============================================================================
 * HiChain Authentication Callbacks (Wired auth_usb & Wireless auth_bt)
 * ============================================================================ */

static void on_auth_usb_pin_generated(void *user, const char pin_code[7]) {
    (void)user;
    HICAR_LOGI(MAIN_TAG, "HiChain wired pairing PIN generated: %s", pin_code ? pin_code : "?");
}

static void on_auth_usb_success(void *user, const uint8_t session_key[HICAR_SESSION_KEY_BYTES],
                                const char peer_device_id[HICAR_AUTH_ID_BYTES + 1u], bool was_sts) {
    hicar_app_t *app = (hicar_app_t *)user;
    int phone_major = app->auth_usb ? hicar_auth_get_phone_hicar_major(app->auth_usb) : 0;
    const char *phone_ver = app->auth_usb ? hicar_auth_get_phone_version(app->auth_usb) : "";
    HICAR_LOGI(MAIN_TAG, "Wired HiChain auth SUCCESS (%s, peer=%.16s..., phone_ver='%s'[major=%d]) -> releasing Biz 20 Hold queue",
               was_sts ? "STS passwordless" : "PAKE+Exchange first-bind",
               peer_device_id ? peer_device_id : "?",
               (phone_ver && phone_ver[0]) ? phone_ver : "unknown",
               phone_major);

    app_mutex_lock(&app->mu);
    memcpy(app->session_key, session_key, 16u);
    app->has_session_key = true;
    app->phone_hicar_major = phone_major;
    app->req_sync_bt_trust = true; /* Share trust.json immediately with wireless auth_bt! */
    if (app->code17_rotate_pending_verify) {
        app->code17_rotate_pending_verify = false;
        app->code17_rotate_count = 0u;
        app->code17_last_rotate_ms = 0u;
        app->code17_last_peer_id[0] = '\0';
        HICAR_LOGI(MAIN_TAG, "[EXP-R6] code=17 identity rotation RECOVERED session (%s, deviceId=%.16s..., peer=%.16s...)",
                   was_sts ? "STS" : "PAKE+Exchange",
                   app->identity.device_id_hex,
                   peer_device_id ? peer_device_id : "?");
    }
    app_mutex_unlock(&app->mu);

    (void)hicar_dmsdp_set_session_key(app->dmsdp, session_key);
    hicar_dmsdp_set_phone_version(app->dmsdp, phone_major);
    (void)hicar_hisight_set_session_key(app->hisight, session_key);

    /* Release Biz 19 TCP 7201 immediately so DMSDP control channel reuses 7201 */
    if (app->auth_usb) {
        hicar_auth_close_server(app->auth_usb);
        hicar_auth_close_client(app->auth_usb);
    }

    (void)hicar_nearby_notify_auth_done(app->nearby_usb, true);
}

static void on_auth_usb_failed(void *user, uint16_t hc_err, const char *reason) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGW(MAIN_TAG, "Wired HiChain auth FAILED (err=%u: %s)",
               (unsigned)hc_err, reason ? reason : "unknown");
    if (app->auth_usb) {
        if (hc_err == (uint16_t)HICHAIN_ERR_VERIFY_PROOF) {
            char rot_peer[HICAR_AUTH_ID_BYTES + 1u] = { 0 };
            if (hicar_auth_consume_code17_id_rotate(app->auth_usb, rot_peer, sizeof(rot_peer))) {
                app_mutex_lock(&app->mu);
                app->req_code17_id_rotate = true;
                snprintf(app->req_code17_peer_id, sizeof(app->req_code17_peer_id), "%s", rot_peer);
                app_mutex_unlock(&app->mu);
            }
        }
        hicar_auth_close_server(app->auth_usb);
    }
    (void)hicar_nearby_notify_auth_done(app->nearby_usb, false);
}

static void on_auth_bt_success(void *user, const uint8_t session_key[HICAR_SESSION_KEY_BYTES],
                               const char peer_device_id[HICAR_AUTH_ID_BYTES + 1u], bool was_sts) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    int phone_major = app->auth_bt ? hicar_auth_get_phone_hicar_major(app->auth_bt) : 0;
    const char *phone_ver = app->auth_bt ? hicar_auth_get_phone_version(app->auth_bt) : "";
    const char *peer_mac = app->auth_bt ? hicar_auth_get_peer_bt_mac(app->auth_bt) : "";

    HICAR_LOGI(MAIN_TAG, "Wireless FE36 HiChain auth SUCCESS (%s, peer=%.16s..., phone_ver='%s'[major=%d])",
               was_sts ? "STS passwordless" : "PAKE+Exchange first-bind",
               peer_device_id ? peer_device_id : "?",
               (phone_ver && phone_ver[0]) ? phone_ver : "unknown",
               phone_major);

    char save_mac[18] = { 0 };
    app_mutex_lock(&app->mu);
    memcpy(app->session_key, session_key, 16u);
    app->has_session_key = true;
    app->phone_hicar_major = phone_major;
    app->req_sync_usb_trust = true; /* Share trust.json immediately with wired auth_usb! */
    if (peer_mac && peer_mac[0]) {
        snprintf(save_mac, sizeof(save_mac), "%s", peer_mac);
    } else if (app->active_peer_bt_mac[0]) {
        snprintf(save_mac, sizeof(save_mac), "%s", app->active_peer_bt_mac);
    }
    app_mutex_unlock(&app->mu);

    if (save_mac[0] && app->wifi_ap) {
        (void)hicar_wifi_ap_save_last_peer_bt(app->wifi_ap, save_mac, NULL);
    }

    (void)hicar_dmsdp_set_session_key(app->dmsdp, session_key);
    hicar_dmsdp_set_phone_version(app->dmsdp, phone_major);
    (void)hicar_hisight_set_session_key(app->hisight, session_key);

    /* Notify Ch2 BT Nearby that auth succeeded (bt_proto_mu is already held by on_bt_rfcomm_data) */
    if (app->nearby_bt) {
        (void)hicar_nearby_notify_auth_done(app->nearby_bt, true);
    }
}

static void on_auth_bt_failed(void *user, uint16_t hc_err, const char *reason) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app) return;
    HICAR_LOGW(MAIN_TAG, "Wireless FE36 HiChain auth FAILED (err=%u: %s)",
               (unsigned)hc_err, reason ? reason : "unknown");
    if (app->nearby_bt) {
        (void)hicar_nearby_notify_auth_done(app->nearby_bt, false);
    }
}

/* ============================================================================
 * DMSDP, HiSight & Vehicle Callbacks (Shared Wired + Wireless)
 * ============================================================================ */

static void on_dmsdp_hisight_port(void *user, const char *phone_ip, uint16_t rtsp_port) {
    hicar_app_t *app = (hicar_app_t *)user;
    app_mutex_lock(&app->mu);
    snprintf(app->req_phone_ip, sizeof(app->req_phone_ip), "%s",
             (phone_ip && phone_ip[0]) ? phone_ip : "127.0.0.1");
    app->req_hisight_port = rtsp_port;
    app->req_hisight_start = true;
    app_mutex_unlock(&app->mu);
}

static void on_dmsdp_audio_focus(void *user, const hicar_dmsdp_audio_focus_evt_t *evt) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !evt || !app->audio) return;

    bool yielding = app_eval_combined_yield(app, NULL);
    if (evt->focus_type >= 1 && evt->focus_type <= 4) {
        if (yielding) {
            (void)hicar_dmsdp_send_audio_focus(app->dmsdp, -1);
            return;
        }
        if (evt->usage == 2 || evt->usage == 3) {
            hicar_audio_set_split_bus(app->audio, HICAR_AUDIO_BUS_VOICE);
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_MODEM_CALL, true);
        } else if (evt->usage == 6) {
            hicar_audio_set_split_bus(app->audio, HICAR_AUDIO_BUS_RING);
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_RING, true);
        } else if (evt->usage == 12) {
            hicar_audio_set_split_bus(app->audio, HICAR_AUDIO_BUS_PROMPT);
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_TTS, true);
        } else {
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_CAST_MUSIC, true);
            app_mutex_lock(&app->mu);
            app->music_playing = true;
            app_mutex_unlock(&app->mu);
        }
        hicar_audio_focus_begin(app->audio);
        (void)hicar_dmsdp_send_audio_focus(app->dmsdp, 1);
    } else if (evt->focus_type == 5 || evt->focus_type == 57) {
        if (evt->focus_type == 57 || evt->usage == 1 || evt->usage == 14) {
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_CAST_MUSIC, false);
            app_mutex_lock(&app->mu);
            app->music_playing = false;
            app_mutex_unlock(&app->mu);
        }
        if (evt->focus_type == 57 || evt->usage == 12) {
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_TTS, false);
        }
        if (evt->focus_type == 57 || evt->usage == 2 || evt->usage == 3) {
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_MODEM_CALL, false);
        }
        if (evt->focus_type == 57 || evt->usage == 6) {
            hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_RING, false);
        }
    }
}

static void on_dmsdp_nav_focus(void *user, bool active, const char *nav_pkg) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "Nav focus %s (pkg=%s)", active ? "HICAR" : "HICAR_STOP",
               nav_pkg ? nav_pkg : "");
    if (app->audio) {
        hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_TTS, active);
    }
    if (!active && app->vehicle) {
        (void)hicar_hud_clear(app->vehicle);
    }
}

static void on_dmsdp_call_state(void *user, int call_state) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "Phone callState=%d (data-driven v1.9.2 routing)", call_state);
    hicar_dmsdp_apply_call_state_to_audio(app ? app->audio : NULL, call_state);
}

static void on_dmsdp_voice_state(void *user, int voice_state) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "Phone voiceState=%d", voice_state);
    app->voice_active = (voice_state != 0);
    if (app->audio) {
        hicar_audio_set_stream_state(app->audio, HICAR_AUDIO_STREAM_AI_ASSISTANT, voice_state != 0);
    }
}

static void on_dmsdp_disconnect(void *user, int reason) {
    hicar_app_t *app = (hicar_app_t *)user;
    HICAR_LOGI(MAIN_TAG, "DMSDP disconnect (reason=%d) -> scheduling session reset", reason);
    app_mutex_lock(&app->mu);
    app->req_session_reset = true;
    app->req_reset_record_cooldown = (app->mode == HICAR_MODE_WIRELESS_ACTIVE);
    app_mutex_unlock(&app->mu);
}

static void on_dmsdp_state(void *user, bool encrypted_ready, const char *phone_ip) {
    hicar_app_t *app = (hicar_app_t *)user;
    app_mutex_lock(&app->mu);
    app->dmsdp_ready = encrypted_ready;
    app_mutex_unlock(&app->mu);
    HICAR_LOGI(MAIN_TAG, "DMSDP state: encrypted=%d phone=%s",
               encrypted_ready ? 1 : 0, phone_ip ? phone_ip : "?");
}

static void on_hisight_state(void *user, bool streaming, bool uibc_ready) {
    hicar_app_t *app = (hicar_app_t *)user;
    app_mutex_lock(&app->mu);
    app->video_streaming = streaming;
    app->uibc_ready = uibc_ready;
    app_mutex_unlock(&app->mu);

    bool yielding   = app_eval_combined_yield(app, NULL);
    bool deep_sleep = app_is_deep_sleep(app);
    if (streaming && !yielding && !deep_sleep) {
        main_activate_bridge_flags();
        if (app->nvdec) {
            (void)hicar_nvdec_claim(app->nvdec);
            hicar_nvdec_set_hidden(app->nvdec, 0);
        }
        if (app->hisight) hicar_hisight_set_paused(app->hisight, false);
        if (app->cluster) {
            hicar_cluster_shm_set_stream_live(app->cluster, true);
            hicar_cluster_shm_set_peer_info(app->cluster, 1u, "Huawei", "HiCar", HICAR_USB_VID_HUAWEI);
            (void)hicar_cluster_shm_activate(app->cluster, hicar_monotonic_ms(), false);
        }
        if (app->audio) hicar_audio_session_hfp_yield(app->audio);
    } else if (!streaming) {
        main_deactivate_bridge_flags();
        if (app->cluster) {
            hicar_cluster_shm_set_stream_live(app->cluster, false);
            hicar_cluster_shm_release(app->cluster);
        }
        if (app->nvdec) {
            hicar_nvdec_set_hidden(app->nvdec, 1);
            hicar_nvdec_release(app->nvdec);
        }
        if (app->audio) {
            hicar_audio_session_hfp_restore(app->audio);
            hicar_audio_focus_end(app->audio);
        }
    }
}

/* ---- Vehicle Callbacks (Status / Touch / ViewRect / Power / Keys / Yield / BT HFP Wakeup) ---- */

static void on_veh_status(void *user, const hicar_vehicle_status_t *st) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !st) return;

    bool prev_apwr = false;
    bool cur_apwr  = (st->power_off != 0);
    app_mutex_lock(&app->mu);
    app->veh_ent_conn = st->active_ent_conn;
    prev_apwr = app->veh_audio_power_off;
    app->veh_audio_power_off = cur_apwr;
    if (prev_apwr != cur_apwr) {
        app->req_refresh_ble_adv = true;
    }
    app_mutex_unlock(&app->mu);

    if (app->audio) {
        hicar_audio_on_vehicle_audio_state(app->audio, st->active_conn, st->active_ent_conn);
    }
}

static void on_veh_yield(void *user, uint32_t yield_mask, bool carplay_active, bool iccoa_active) {
    (void)carplay_active;
    (void)iccoa_active;
    hicar_app_t *app = (hicar_app_t *)user;
    uint32_t combined_mask = yield_mask;
    bool combined_y = app_eval_combined_yield(app, &combined_mask);
    app_apply_yield(app, combined_y, combined_mask);
}

static void on_veh_bt_hfp_connected(void *user, const char *bt_mac) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !bt_mac || !bt_mac[0]) return;
    HICAR_LOGI(MAIN_TAG, "UDP :50432 BT_HFP_CONNECTED wakeup received (peer=%.8s...) -> queuing reverse-dial check",
               bt_mac);
    app_mutex_lock(&app->mu);
    snprintf(app->req_bt_dial_mac, sizeof(app->req_bt_dial_mac), "%s", bt_mac);
    app->req_bt_dial = true;
    app_mutex_unlock(&app->mu);
}

static void on_veh_view_rect(void *user, int view_state, int x, int y, int w, int h) {
    (void)x;
    (void)y;
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !app->nvdec) return;

    if (w > 0 && h > 0) {
        app_mutex_lock(&app->mu);
        app->canvas_w = w;
        app->canvas_h = h;
        app_mutex_unlock(&app->mu);
    }

    int evt = hicar_nvdec_on_view_rect(app->nvdec, view_state, w, h, hicar_monotonic_ms());
    if (evt == HICAR_VIEW_EVT_OCCLUDED) {
        hicar_nvdec_set_hidden(app->nvdec, 1);
        bool keep_bg = app->cluster && hicar_cluster_shm_keep_video_in_bg_active(app->cluster);
        if (!keep_bg && app->hisight) {
            hicar_hisight_set_paused(app->hisight, true);
        }
    } else if (evt == HICAR_VIEW_EVT_VISIBLE) {
        bool yielding = app_eval_combined_yield(app, NULL);
        if (!yielding && !app_is_deep_sleep(app)) {
            hicar_nvdec_set_hidden(app->nvdec, 0);
            if (app->hisight) hicar_hisight_set_paused(app->hisight, false);
        }
    }
}

static void on_veh_power(void *user, bool power_off, int reason, int raw_state) {
    hicar_app_t *app = (hicar_app_t *)user;
    app_mutex_lock(&app->mu);
    app->power_off = power_off;
    app->power_off_reason = reason;
    app_mutex_unlock(&app->mu);

    bool deep_sleep = app_is_deep_sleep(app);
    HICAR_LOGI(MAIN_TAG, "Vehicle power_off=%d (reason=%d raw=%d deep_sleep=%d)",
               power_off ? 1 : 0, reason, raw_state, deep_sleep ? 1 : 0);

    app_apply_deep_sleep(app, deep_sleep, "veh_power");
    app_refresh_ble_adv_state(app);
}

static void on_veh_dock_hide(void *user) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (app && app->nvdec) {
        hicar_nvdec_set_hidden(app->nvdec, 1);
    }
}

static void on_veh_touch(void *user, const hicar_udp_pkt_t *pkt) {
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !pkt || !app->hisight) return;
    if (app_eval_combined_yield(app, NULL)) return;

    app_mutex_lock(&app->mu);
    int cw = app->canvas_w > 0 ? app->canvas_w : HICAR_CENTER_WIN_W;
    int ch = app->canvas_h > 0 ? app->canvas_h : HICAR_CENTER_WIN_H;
    int prev_fingers = app->active_fingers;
    hicar_uibc_point_t last_p0 = app->last_pt0;
    app_mutex_unlock(&app->mu);

    if (pkt->type == HICAR_UDP_TYPE_RELEASE_ALL) {
        hicar_hisight_uibc_release_all(app->hisight);
        hicar_vehicle_reset_raw2_track();
        app_mutex_lock(&app->mu);
        app->active_fingers = 0;
        app_mutex_unlock(&app->mu);
        return;
    }

    hicar_uibc_point_t pt;
    pt.id = 0u;
    hicar_hisight_map_touch_xy(app->hisight, pkt->rel_x, pkt->rel_y, cw, ch, &pt.x, &pt.y);

    /* P2878 emits PRESS(4,g1=1) -> TAP(1,g1=0) for single taps and terminates gestures
     * with g1<=0 or type in {1,2,3,12,17,19,20,21}. Never send a second TOUCH_DOWN while
     * a finger is already down (prevents double characters on soft keyboards) or leak UP. */
    bool is_terminal = (pkt->g1 <= 0 ||
                        pkt->type == HICAR_UDP_TYPE_TAP ||
                        pkt->type == 2  /* DOUBLETAP */ ||
                        pkt->type == HICAR_UDP_TYPE_RELEASE ||
                        pkt->type == 12 /* RIGHTCLICK */ ||
                        pkt->type == 17 /* FORCE_TAP */ ||
                        pkt->type == 19 /* FORCE_RELEASE */ ||
                        pkt->type == 20 /* TAP2 */ ||
                        pkt->type == 21 /* DOUBLETAP2 */);
    if (is_terminal) {
        if (prev_fingers == 2) {
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_MOVE, &last_p0, 1u);
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_UP, &last_p0, 1u);
        } else if (prev_fingers == 1) {
            hicar_uibc_point_t up_pt = (pkt->rel_x == 0 && pkt->rel_y == 0) ? last_p0 : pt;
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_UP, &up_pt, 1u);
        } else if (pkt->type == HICAR_UDP_TYPE_TAP) {
            /* Isolated TAP with no preceding PRESS: synthesize DOWN + UP */
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_DOWN, &pt, 1u);
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_UP, &pt, 1u);
        }
        hicar_vehicle_reset_raw2_track();
        app_mutex_lock(&app->mu);
        app->active_fingers = 0;
        app->last_pt0 = pt;
        app_mutex_unlock(&app->mu);
        return;
    }

    if (pkt->type == HICAR_UDP_TYPE_RAW2) {
        int x0 = 0, y0 = 0, x1 = 0, y1 = 0;
        hicar_vehicle_expand_raw2(pkt->rel_x, pkt->rel_y, pkt->p1, pkt->p2,
                                  cw, ch, HICAR_VEHICLE_RAW2_DIST_SCALE,
                                  &x0, &y0, &x1, &y1);
        hicar_uibc_point_t pts[2];
        pts[0].id = 0u;
        pts[1].id = 1u;
        hicar_hisight_map_touch_xy(app->hisight, x0, y0, cw, ch, &pts[0].x, &pts[0].y);
        hicar_hisight_map_touch_xy(app->hisight, x1, y1, cw, ch, &pts[1].x, &pts[1].y);

        if (prev_fingers == 0) {
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_DOWN, &pts[0], 1u);
        }
        (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_MOVE, pts, 2u);

        app_mutex_lock(&app->mu);
        app->active_fingers = 2;
        app->last_pt0 = pts[0];
        app_mutex_unlock(&app->mu);
        return;
    }

    if (pkt->type == HICAR_UDP_TYPE_PRESS) {
        if (prev_fingers == 2) {
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_MOVE, &last_p0, 1u);
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_UP, &last_p0, 1u);
        } else if (prev_fingers == 1) {
            (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_UP, &last_p0, 1u);
        }
        (void)hicar_hisight_send_touch(app->hisight, HICAR_UIBC_ACT_TOUCH_DOWN, &pt, 1u);
        app_mutex_lock(&app->mu);
        app->active_fingers = 1;
        app->last_pt0 = pt;
        app_mutex_unlock(&app->mu);
    } else if (pkt->type == HICAR_UDP_TYPE_DRAG || pkt->type == HICAR_UDP_TYPE_FLICK) {
        uint8_t act = (prev_fingers == 0) ? HICAR_UIBC_ACT_TOUCH_DOWN : HICAR_UIBC_ACT_TOUCH_MOVE;
        (void)hicar_hisight_send_touch(app->hisight, act, &pt, 1u);
        app_mutex_lock(&app->mu);
        app->active_fingers = 1;
        app->last_pt0 = pt;
        app_mutex_unlock(&app->mu);
    }
}

static void on_veh_key_event(void *user, int action, int keycode, int source,
                             int press_ms, int raw_state) {
    (void)source;
    (void)press_ms;
    (void)raw_state;
    hicar_app_t *app = (hicar_app_t *)user;
    if (!app || !app->hisight) return;
    if (app_eval_combined_yield(app, NULL)) return;

    uint16_t mapped = 0u;
    if (keycode == HICAR_KEY_VR_START || keycode == (int)HICAR_ANDROID_KEY_VOICE_ASSIST) {
        mapped = HICAR_ANDROID_KEY_VOICE_ASSIST;
        HICAR_LOGI(MAIN_TAG, "Steering wheel voice key -> waking Xiaoyi (Android key %u)",
                   (unsigned)mapped);
    } else if (keycode == HICAR_KEY_VR_STOP) {
        mapped = HICAR_ANDROID_KEY_BACK;
    } else if (keycode == HICAR_KEY_MAIN_HOME) {
        mapped = HICAR_ANDROID_KEY_HOME;
    } else if (keycode > 0 && keycode <= 65535) {
        mapped = (uint16_t)keycode;
    }
    if (mapped == 0u) return;

    if (action == HICAR_KEY_ACTION_CLICK) {
        (void)hicar_hisight_send_key_click(app->hisight, mapped);
    } else if (action == HICAR_KEY_ACTION_DOWN) {
        (void)hicar_hisight_send_key(app->hisight, HICAR_UIBC_ACT_KEY_DOWN, mapped, 0u);
    } else if (action == HICAR_KEY_ACTION_UP) {
        (void)hicar_hisight_send_key(app->hisight, HICAR_UIBC_ACT_KEY_UP, mapped, 0u);
    }
}

/* ============================================================================
 * Protocol Engine Builders & Unified Public BT MAC Identity Sync
 * ============================================================================ */

static int app_apply_bt_public_mac_to_identity(hicar_identity_t *id, const char *bt_mac_str) {
    if (!id || !app_is_valid_public_bt_mac(bt_mac_str)) return HICAR_ERR_INVAL;
    uint8_t mac_msb[6];
    if (hicar_identity_parse_mac(bt_mac_str, mac_msb) != HICAR_OK) {
        return HICAR_ERR_INVAL;
    }
    char saved_name[32];
    uint8_t saved_tlv6 = id->tlv6_enc;
    snprintf(saved_name, sizeof(saved_name), "%s", id->short_name);

    int rc = hicar_identity_init(id, id->model_id_hex, mac_msb, id->host_ip, id->nearby_port);
    if (rc != HICAR_OK) return rc;
    snprintf(id->short_name, sizeof(id->short_name), "%s", saved_name);
    id->tlv6_enc = saved_tlv6;
    return HICAR_OK;
}

static int app_create_protocol_engines(hicar_app_t *app) {
    const char *tpath = hicar_persist_dir_try_ready(app->cfg.persist_dir) ? app->trust_path : "";

    /* 1. Wired Ch6 Nearby */
    hicar_nearby_callbacks_t usb_nb_cbs;
    memset(&usb_nb_cbs, 0, sizeof(usb_nb_cbs));
    usb_nb_cbs.on_handshake_done = on_nearby_usb_handshake_done;
    usb_nb_cbs.on_open_biz_port  = on_nearby_usb_open_biz_port;
    usb_nb_cbs.on_disconnect     = on_nearby_usb_disconnect;
    usb_nb_cbs.user              = app;
    app->nearby_usb = hicar_nearby_create(&app->identity, &usb_nb_cbs);

    /* 2. Wireless Ch2 BT RFCOMM Nearby */
    hicar_nearby_callbacks_t bt_nb_cbs;
    memset(&bt_nb_cbs, 0, sizeof(bt_nb_cbs));
    bt_nb_cbs.send_bytes        = bt_fe35_send_bytes;
    bt_nb_cbs.on_handshake_done = on_nearby_bt_handshake_done;
    bt_nb_cbs.on_disconnect     = on_nearby_bt_disconnect;
    bt_nb_cbs.user              = app;
    app->nearby_bt = hicar_nearby_create(&app->identity, &bt_nb_cbs);
    if (app->nearby_bt) {
        hicar_nearby_wireless_callbacks_t wcbs;
        memset(&wcbs, 0, sizeof(wcbs));
        wcbs.on_open_rfcomm_subchannel = on_nearby_bt_open_rfcomm_subchannel;
        wcbs.on_auth_channel_ready     = on_nearby_bt_auth_channel_ready;
        wcbs.on_auth_channel_rejected  = on_nearby_bt_auth_channel_rejected;
        wcbs.on_data_channel_req       = on_nearby_bt_data_channel_req;
        wcbs.on_data_channel_confirmed = on_nearby_bt_data_channel_confirmed;
        wcbs.on_wifi_peer_mac          = on_nearby_bt_wifi_peer_mac;
        wcbs.on_wifi_peer_busy         = on_nearby_bt_wifi_peer_busy;
        wcbs.user                      = app;
        hicar_nearby_set_wireless_callbacks(app->nearby_bt, &wcbs);
        (void)hicar_nearby_set_link_mode(app->nearby_bt, HICAR_NEARBY_LINK_BLUETOOTH, false);
    }

    /* 3. Wireless Ch3 Wi-Fi TCP Nearby */
    hicar_nearby_callbacks_t wifi_nb_cbs;
    memset(&wifi_nb_cbs, 0, sizeof(wifi_nb_cbs));
    wifi_nb_cbs.on_handshake_done = on_nearby_wifi_handshake_done;
    wifi_nb_cbs.on_open_biz_port  = on_nearby_wifi_open_biz_port;
    wifi_nb_cbs.on_disconnect     = on_nearby_wifi_disconnect;
    wifi_nb_cbs.user              = app;
    app->nearby_wifi = hicar_nearby_create(&app->identity, &wifi_nb_cbs);
    if (app->nearby_wifi) {
        hicar_nearby_wireless_callbacks_t w3cbs;
        memset(&w3cbs, 0, sizeof(w3cbs));
        w3cbs.on_wifi_disconnect_req = on_nearby_wifi_disconnect_req;
        w3cbs.user                   = app;
        hicar_nearby_set_wireless_callbacks(app->nearby_wifi, &w3cbs);
        (void)hicar_nearby_configure_wifi_server(app->nearby_wifi, true);
    }

    /* 4. Wired Biz19 TCP Auth */
    hicar_auth_config_t usb_acfg;
    hicar_auth_config_init(&usb_acfg, &app->identity);
    usb_acfg.trust_path     = tpath;
    usb_acfg.usb_connection = true;
    usb_acfg.fixed_pin      = app->fixed_pin[0] ? app->fixed_pin : NULL;
    hicar_auth_callbacks_t usb_acbs;
    memset(&usb_acbs, 0, sizeof(usb_acbs));
    usb_acbs.on_pin_generated = on_auth_usb_pin_generated;
    usb_acbs.on_auth_success  = on_auth_usb_success;
    usb_acbs.on_auth_failed   = on_auth_usb_failed;
    usb_acbs.user             = app;
    app->auth_usb = hicar_auth_create(&usb_acfg, &usb_acbs);
    if (app->auth_usb) {
        hicar_auth_set_sts_code17_repair(app->auth_usb, !main_file_exists(HICAR_FLAG_NO_STS_CODE17_REPAIR));
        hicar_auth_set_code17_id_rotate(app->auth_usb, !main_file_exists(HICAR_FLAG_NO_CODE17_ID_ROTATE));
    }

    /* 5. Wireless Biz19 RFCOMM FE36 Auth (shares trust.json!) */
    hicar_auth_config_t bt_acfg;
    hicar_auth_config_init(&bt_acfg, &app->identity);
    bt_acfg.trust_path     = tpath;
    bt_acfg.usb_connection = false;
    bt_acfg.fixed_pin      = app->fixed_pin[0] ? app->fixed_pin : NULL;
    hicar_auth_callbacks_t bt_acbs;
    memset(&bt_acbs, 0, sizeof(bt_acbs));
    bt_acbs.send_bytes      = bt_fe36_send_bytes;
    bt_acbs.on_auth_success = on_auth_bt_success;
    bt_acbs.on_auth_failed  = on_auth_bt_failed;
    bt_acbs.user            = app;
    app->auth_bt = hicar_auth_create(&bt_acfg, &bt_acbs);
    if (app->auth_bt) {
        hicar_auth_set_wireless_mode(app->auth_bt, true, false);
        if (strlen(app->wireless_pin) == 6u) {
            (void)hicar_auth_set_wireless_pin(app->auth_bt, app->wireless_pin);
        }
    }

    return (app->nearby_usb && app->nearby_bt && app->nearby_wifi &&
            app->auth_usb && app->auth_bt) ? HICAR_OK : HICAR_ERR_NOMEM;
}

static void app_hotplug_sync_bt_identity(hicar_app_t *app, const char *bt_mac_str) {
    if (!app || !app_is_valid_public_bt_mac(bt_mac_str)) return;

    app_mutex_lock(&app->mu);
    if (app->mode != HICAR_MODE_IDLE ||
        (app->identity_synced_from_bt && strcmp(app->bt_public_mac, bt_mac_str) == 0)) {
        app_mutex_unlock(&app->mu);
        return;
    }
    hicar_identity_t next_id = app->identity;
    if (app_apply_bt_public_mac_to_identity(&next_id, bt_mac_str) != HICAR_OK) {
        app_mutex_unlock(&app->mu);
        return;
    }
    app->identity = next_id;
    snprintf(app->bt_public_mac, sizeof(app->bt_public_mac), "%s", bt_mac_str);
    app->identity_synced_from_bt = true;
    app_mutex_unlock(&app->mu);

    HICAR_LOGI(MAIN_TAG, "Synced unified wired+wireless identity from 0BDA:8771 Public MAC (%s, deviceId=%.16s...)",
               bt_mac_str, next_id.device_id_hex);

    if (app->dmsdp) {
        (void)hicar_dmsdp_set_identity(app->dmsdp, next_id.device_id_hex, next_id.bt_mac_str);
    }

    /* Rebuild idle protocol engines with unified identity (preserves shared trust.json!) */
    app_mutex_lock(&app->bt_proto_mu);
    app_mutex_lock(&app->net_mu);
    if (app->nearby_usb)  { hicar_nearby_destroy(app->nearby_usb);  app->nearby_usb  = NULL; }
    if (app->nearby_bt)   { hicar_nearby_destroy(app->nearby_bt);   app->nearby_bt   = NULL; }
    if (app->nearby_wifi) { hicar_nearby_destroy(app->nearby_wifi); app->nearby_wifi = NULL; }
    if (app->auth_usb)    { hicar_auth_destroy(app->auth_usb);      app->auth_usb    = NULL; }
    if (app->auth_bt)     { hicar_auth_destroy(app->auth_bt);       app->auth_bt     = NULL; }
    (void)app_create_protocol_engines(app);
    app_mutex_unlock(&app->net_mu);
    app_mutex_unlock(&app->bt_proto_mu);

    app_ensure_usb_nearby_listening(app);
    app_sync_hotspot_to_nearby_bt(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);
    app_publish_wireless_info(app, NULL);
    app_refresh_ble_adv_state(app);
}

/* ============================================================================
 * Experimental Issue #3 r6: Wired STS code=17 Identity Rotation & Trust Prune
 * ============================================================================ */

static int app_copy_file_once(const char *src_path, const char *dst_path) {
    if (!src_path || !dst_path || src_path[0] == '\0' || dst_path[0] == '\0') return HICAR_ERR_INVAL;
    if (main_file_exists(dst_path)) return HICAR_OK;
    FILE *in = fopen(src_path, "rb");
    if (!in) return HICAR_ERR_NOT_FOUND;
    FILE *out = fopen(dst_path, "wb");
    if (!out) {
        fclose(in);
        return HICAR_ERR_IO;
    }
    uint8_t buf[1024];
    size_t n;
    while ((n = fread(buf, 1u, sizeof(buf), in)) > 0u) {
        if (fwrite(buf, 1u, n, out) != n) {
            fclose(in);
            fclose(out);
            return HICAR_ERR_IO;
        }
    }
    (void)fflush(out);
#ifndef _WIN32
    (void)fsync(fileno(out));
#endif
    fclose(in);
    fclose(out);
#ifndef _WIN32
    (void)chmod(dst_path, 0600);
#endif
    return HICAR_OK;
}

static int app_code17_load_rotated_mac(const char *path, char out_mac[18]) {
    if (!path || !out_mac || path[0] == '\0') return HICAR_ERR_INVAL;
    out_mac[0] = '\0';
    FILE *fp = fopen(path, "rb");
    if (!fp) return HICAR_ERR_NOT_FOUND;
    char line[128];
    int rc = HICAR_ERR_NOT_FOUND;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *val = eq + 1;
        size_t vl = strlen(val);
        while (vl > 0u && (val[vl - 1u] == '\r' || val[vl - 1u] == '\n' || val[vl - 1u] == ' ' || val[vl - 1u] == '\t')) {
            val[--vl] = '\0';
        }
        if (strcmp(line, "bt_mac") == 0 && app_is_valid_public_bt_mac(val)) {
            snprintf(out_mac, 18u, "%s", val);
            rc = HICAR_OK;
            break;
        }
    }
    fclose(fp);
    return rc;
}

static int app_code17_save_rotated_mac(const char *path, const char *mac_str) {
    if (!path || !mac_str || path[0] == '\0' || mac_str[0] == '\0') return HICAR_ERR_INVAL;
#ifdef _WIN32
    FILE *fp = fopen(path, "wb");
    if (!fp) return HICAR_ERR_IO;
    int w = fprintf(fp, "bt_mac=%s\n", mac_str);
    fclose(fp);
    return (w > 0) ? HICAR_OK : HICAR_ERR_IO;
#else
    char tmp_path[320];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.new", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return HICAR_ERR_OVERFLOW;
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return HICAR_ERR_IO;
    int w = fprintf(fp, "bt_mac=%s\n", mac_str);
    int f_ok = (w > 0 && fflush(fp) == 0 && fsync(fileno(fp)) == 0);
    fclose(fp);
    if (!f_ok) {
        (void)unlink(tmp_path);
        return HICAR_ERR_IO;
    }
    (void)chmod(tmp_path, 0600);
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return HICAR_ERR_IO;
    }
    return HICAR_OK;
#endif
}

static void app_execute_code17_id_rotate(hicar_app_t *app, const char *peer_id) {
    if (!app) return;
    if (main_file_exists(HICAR_FLAG_NO_CODE17_ID_ROTATE)) {
        HICAR_LOGW(MAIN_TAG, "[EXP-R6] code=17 identity rotation skipped (%s present)",
                   HICAR_FLAG_NO_CODE17_ID_ROTATE);
        return;
    }

    uint64_t now_ms = hicar_monotonic_ms();
    hicar_identity_t old_id;
    char trust_path[300], rot_path[300];
    uint32_t rot_num = 0u;
    bool persist_ok = hicar_persist_dir_try_ready(app->cfg.persist_dir);

    app_mutex_lock(&app->mu);
    if (app->mode == HICAR_MODE_WIRELESS_ACTIVE) {
        app_mutex_unlock(&app->mu);
        HICAR_LOGW(MAIN_TAG, "[EXP-R6] code=17 identity rotation deferred (wireless session active)");
        return;
    }
    bool same_peer = (peer_id && peer_id[0] && strcmp(app->code17_last_peer_id, peer_id) == 0);
    if (same_peer && app->code17_rotate_count >= HICAR_CODE17_ROTATE_MAX_PER_BOOT) {
        uint32_t cnt = app->code17_rotate_count;
        app_mutex_unlock(&app->mu);
        HICAR_LOGW(MAIN_TAG, "[EXP-R6] code=17 identity rotation CAPPED (%u/%u) for peer='%.16s...'; please delete car pairing on phone",
                   (unsigned)cnt, (unsigned)HICAR_CODE17_ROTATE_MAX_PER_BOOT,
                   peer_id ? peer_id : "?");
        return;
    }
    if (app->code17_last_rotate_ms > 0u &&
        (now_ms - app->code17_last_rotate_ms) < (uint64_t)HICAR_CODE17_ROTATE_COOLDOWN_MS) {
        uint64_t wait_ms = (uint64_t)HICAR_CODE17_ROTATE_COOLDOWN_MS - (now_ms - app->code17_last_rotate_ms);
        app_mutex_unlock(&app->mu);
        HICAR_LOGW(MAIN_TAG, "[EXP-R6] code=17 identity rotation cooling down (%lu ms left) for peer='%.16s...'",
                   (unsigned long)wait_ms, peer_id ? peer_id : "?");
        return;
    }
    old_id = app->identity;
    snprintf(trust_path, sizeof(trust_path), "%s", app->trust_path);
    snprintf(rot_path, sizeof(rot_path), "%s", app->code17_rotated_path);
    app_mutex_unlock(&app->mu);

    uint8_t rand6[6], new_mac[6];
    if (hicar_random_bytes(rand6, sizeof(rand6)) != HICAR_OK ||
        hicar_identity_generate_rotated_bt_mac(old_id.bt_mac, rand6, new_mac) != HICAR_OK) {
        HICAR_LOGE(MAIN_TAG, "[EXP-R6] Failed to generate rotated BT MAC");
        return;
    }

    hicar_identity_t next_id;
    if (hicar_identity_init(&next_id, old_id.model_id_hex, new_mac, old_id.host_ip, old_id.nearby_port) != HICAR_OK) {
        HICAR_LOGE(MAIN_TAG, "[EXP-R6] Failed to derive rotated HiCar deviceId");
        return;
    }
    snprintf(next_id.short_name, sizeof(next_id.short_name), "%s", old_id.short_name);
    next_id.tlv6_enc = old_id.tlv6_enc;

    /* 1. One-time backup + targeted prune of trust.json (never deletes other phones) */
    size_t rm_peers = 0u, rm_ids = 0u, rem_peers = 0u, rem_ids = 0u;
    if (persist_ok && trust_path[0] != '\0') {
        char bak_path[320];
        snprintf(bak_path, sizeof(bak_path), "%s.bak_code17", trust_path);
        (void)app_copy_file_once(trust_path, bak_path);

        hicar_trust_store_t ts;
        hicar_trust_store_init(&ts);
        if (hicar_trust_store_load(&ts, trust_path) == HICAR_OK) {
            if (peer_id && peer_id[0] != '\0') {
                rm_peers = hicar_trust_store_remove_peer(&ts, peer_id);
            }
            rm_ids = hicar_trust_store_remove_identity(&ts, old_id.device_id_hex);
            rem_peers = ts.peer_count;
            rem_ids = ts.identity_count;
            int src = hicar_trust_store_save(&ts, trust_path);
            if (src != HICAR_OK) {
                HICAR_LOGW(MAIN_TAG, "[EXP-R6] Failed to save pruned trust.json rc=%d", src);
            }
        }
    }

    /* 2. Persist rotated bt_mac in separate file (NEVER overwrites user's identity.conf) */
    bool saved_rot = false;
    if (persist_ok && rot_path[0] != '\0') {
        if (app_code17_save_rotated_mac(rot_path, next_id.bt_mac_str) == HICAR_OK) {
            saved_rot = true;
        } else {
            HICAR_LOGW(MAIN_TAG, "[EXP-R6] Failed to persist rotated MAC to '%s'", rot_path);
        }
    }

    /* 3. Cleanly tear down failed wired session, swap identity everywhere, rebuild engines */
    app_teardown_session(app, false);

    app_mutex_lock(&app->mu);
    app->identity = next_id;
    if (!same_peer) {
        app->code17_rotate_count = 0u;
        snprintf(app->code17_last_peer_id, sizeof(app->code17_last_peer_id), "%s", peer_id ? peer_id : "");
    }
    app->code17_rotate_count++;
    rot_num = app->code17_rotate_count;
    app->code17_last_rotate_ms = now_ms;
    app->code17_rotate_pending_verify = true;
    app_mutex_unlock(&app->mu);

    if (app->usb_ncm) {
        (void)hicar_usb_ncm_set_identity(app->usb_ncm, &next_id);
    }
    if (app->dmsdp) {
        (void)hicar_dmsdp_set_identity(app->dmsdp, next_id.device_id_hex, next_id.bt_mac_str);
    }

    app_mutex_lock(&app->bt_proto_mu);
    app_mutex_lock(&app->net_mu);
    if (app->nearby_usb)  { hicar_nearby_destroy(app->nearby_usb);  app->nearby_usb  = NULL; }
    if (app->nearby_bt)   { hicar_nearby_destroy(app->nearby_bt);   app->nearby_bt   = NULL; }
    if (app->nearby_wifi) { hicar_nearby_destroy(app->nearby_wifi); app->nearby_wifi = NULL; }
    if (app->auth_usb)    { hicar_auth_destroy(app->auth_usb);      app->auth_usb    = NULL; }
    if (app->auth_bt)     { hicar_auth_destroy(app->auth_bt);       app->auth_bt     = NULL; }
    (void)app_create_protocol_engines(app);
    app_mutex_unlock(&app->net_mu);
    app_mutex_unlock(&app->bt_proto_mu);

    app_ensure_usb_nearby_listening(app);
    app_sync_hotspot_to_nearby_bt(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);
    app_publish_wireless_info(app, NULL);
    app_refresh_ble_adv_state(app);

    HICAR_LOGW(MAIN_TAG,
               "[EXP-R6] code=17 identity ROTATED (#%u/%u): oldBt=%s oldId=%.16s... -> newBt=%s newId=%.16s... "
               "trustPruned(peers=%zu ids=%zu remainPeers=%zu remainIds=%zu) peer='%.16s...' persisted=%d('%s')",
               (unsigned)rot_num, (unsigned)HICAR_CODE17_ROTATE_MAX_PER_BOOT,
               old_id.bt_mac_str, old_id.device_id_hex,
               next_id.bt_mac_str, next_id.device_id_hex,
               rm_peers, rm_ids, rem_peers, rem_ids,
               peer_id ? peer_id : "?", saved_rot ? 1 : 0, rot_path);
}

/* ============================================================================
 * Active Reverse-Dial Guarded Executor (Cooldown + Yield + Trust Check)
 * ============================================================================ */

static void app_try_active_dial(hicar_app_t *app, const char *peer_mac, uint64_t now_ms, const char *trigger) {
    if (!app || !app->bt_dual || !peer_mac || !peer_mac[0]) return;
    if (app_eval_combined_yield(app, NULL)) {
        HICAR_LOGI(MAIN_TAG, "Skipping active reverse-dial (%s): yield active", trigger);
        return;
    }

    bool deep_sleep = app_is_deep_sleep(app);
    app_mutex_lock(&app->mu);
    bool bt_ready = app->bt_ready;
    bool ap_ready = app->ap_creds_ready;
    hicar_transport_mode_t mode = app->mode;
    uint64_t last_disc = app->last_wireless_disconnect_ms;
    uint64_t last_dial = app->last_dial_attempt_ms;
    app_mutex_unlock(&app->mu);

    if (!bt_ready || !ap_ready || deep_sleep || mode != HICAR_MODE_IDLE) {
        HICAR_LOGD(MAIN_TAG, "Skipping active reverse-dial (%s): bt=%d ap=%d sleep=%d mode=%d",
                   trigger, bt_ready ? 1 : 0, ap_ready ? 1 : 0, deep_sleep ? 1 : 0, (int)mode);
        return;
    }
    if (last_disc > 0u && now_ms >= last_disc && (now_ms - last_disc) < HICAR_REDIAL_COOLDOWN_MS) {
        HICAR_LOGI(MAIN_TAG, "Active reverse-dial (%s) suppressed by %us anti-loop cooldown (%llu ms remaining)",
                   trigger, (unsigned)(HICAR_REDIAL_COOLDOWN_MS / 1000ULL),
                   (unsigned long long)(HICAR_REDIAL_COOLDOWN_MS - (now_ms - last_disc)));
        return;
    }
    if (last_dial > 0u && now_ms >= last_dial && (now_ms - last_dial) < HICAR_REDIAL_COOLDOWN_MS) {
        HICAR_LOGD(MAIN_TAG, "Active reverse-dial (%s) rate-limited by dial cooldown", trigger);
        return;
    }

    /* Check peer is trusted in trust.json OR matches saved last_peer_bt.txt */
    bool trusted = false;
    app_mutex_lock(&app->bt_proto_mu);
    if (app->auth_bt) {
        hicar_trust_store_t *ts = hicar_auth_get_trust_store(app->auth_bt);
        if (ts && hicar_trust_store_find_peer_by_bt_mac(ts, peer_mac) != NULL) {
            trusted = true;
        }
    }
    app_mutex_unlock(&app->bt_proto_mu);

    if (!trusted && app->wifi_ap) {
        char saved_mac[18] = { 0 };
        if (hicar_wifi_ap_load_last_peer_bt(app->wifi_ap, saved_mac, sizeof(saved_mac), NULL, 0u) == HICAR_OK &&
            strcmp(saved_mac, peer_mac) == 0) {
            trusted = true;
        }
    }
    if (!trusted) {
        HICAR_LOGD(MAIN_TAG, "Ignoring active reverse-dial (%s) for untrusted BT MAC %.8s...",
                   trigger, peer_mac);
        return;
    }

    app_mutex_lock(&app->mu);
    app->last_dial_attempt_ms = now_ms;
    app_mutex_unlock(&app->mu);

    HICAR_LOGI(MAIN_TAG, "Starting zero-touch wireless reverse-dial (%s -> %.8s...)", trigger, peer_mac);
    if (trigger && strcmp(trigger, "UDP_BT_HFP_CONNECTED") == 0) {
        (void)hicar_bt_dual_lock_adv_slot(app->bt_dual, HICAR_ADV_SLOT_HICAR, 0u);
    }
    int rc = hicar_bt_dual_dial_peer_str(app->bt_dual, peer_mac);
    if (rc != HICAR_OK) {
        HICAR_LOGW(MAIN_TAG, "hicar_bt_dual_dial_peer_str failed (%s)", hicar_err_str(rc));
    }
}

/* ============================================================================
 * CLI Usage & Main Entry Point
 * ============================================================================ */

static void print_usage(const char *prog) {
    printf("VW Touareg CR7 (P2878) Native Wired+Wireless Huawei HiCar Daemon v%s\n"
           "Usage: %s [options]\n"
           "  --version               Print version and exit\n"
           "  --probe [timeout_sec]   Stage 0 real-car USB/NCM/pfctl/Nearby probe\n"
           "  --net-only <bind_ip>    Bypass USB/NCM & BT, listen TCP directly on <bind_ip>\n"
           "  --no-bt                 Disable 0BDA:8771 BT dongle (wired USB only)\n"
           "  --port <port>           Override Nearby TCP port (default 7200)\n"
           "  --persist-dir <dir>     Override persist directory (default %s)\n"
           "  --ap-conf <path>        Override bcm0 SoftAP config (default %s)\n"
           "  --bt-hub-port <port>    Override shared ICCOA BT Hub UDP port (default %u)\n"
           "  --bt-hub-file <path>    Override BT Hub heartbeat path (default %s)\n"
           "  --wireless-info <path>  Override wireless info JSON path (default %s)\n"
           "  --pin <6digits>         Optional fixed 6-digit pairing PIN (debug)\n"
           "  --log-level <0..4>      0=ERR 1=WRN 2=INF 3=DBG 4=TRC\n"
           "  --help                  Show this help\n",
           HICAR_DAEMON_VERSION, prog ? prog : "touareg_hicard",
           HICAR_DEFAULT_PERSIST_DIR,
           HICAR_WIFI_AP_DEFAULT_CONF_PATH,
           (unsigned)HICAR_BT_HUB_DEFAULT_PORT,
           HICAR_BT_HUB_DEFAULT_PORT_FILE,
           HICAR_WIFI_WIRELESS_INFO_PATH);
}

int main(int argc, char **argv) {
    bool     probe_mode             = false;
    uint32_t probe_timeout          = 30000u;
    bool     net_only               = false;
    bool     no_bt                  = false;
    char     bind_ip_arg[32]        = { 0 };
    uint16_t port_override          = 0u;
    char     persist_dir_arg[256]   = { 0 };
    char     ap_conf_arg[256]       = { 0 };
    uint16_t bt_hub_port_arg        = HICAR_BT_HUB_DEFAULT_PORT;
    char     bt_hub_file_arg[256]   = { 0 };
    char     wireless_info_arg[256] = { 0 };
    char     pin_arg[16]            = { 0 };
    int      log_level              = HICAR_LOG_INFO;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            printf("touareg_hicard %s (QNX 6.6 P2878 Pure C11 Native Wired+Wireless Huawei HiCar)\n",
                   HICAR_DAEMON_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--probe") == 0) {
            probe_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                int sec = atoi(argv[++i]);
                if (sec > 0 && sec <= 600) probe_timeout = (uint32_t)sec * 1000u;
            }
        } else if (strcmp(argv[i], "--net-only") == 0) {
            net_only = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                snprintf(bind_ip_arg, sizeof(bind_ip_arg), "%s", argv[++i]);
            } else {
                snprintf(bind_ip_arg, sizeof(bind_ip_arg), "127.0.0.1");
            }
        } else if (strcmp(argv[i], "--no-bt") == 0) {
            no_bt = true;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p > 0 && p <= 65535) port_override = (uint16_t)p;
        } else if (strcmp(argv[i], "--persist-dir") == 0 && i + 1 < argc) {
            snprintf(persist_dir_arg, sizeof(persist_dir_arg), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--ap-conf") == 0 && i + 1 < argc) {
            snprintf(ap_conf_arg, sizeof(ap_conf_arg), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--bt-hub-port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p >= 0 && p <= 65535) bt_hub_port_arg = (uint16_t)p;
        } else if (strcmp(argv[i], "--bt-hub-file") == 0 && i + 1 < argc) {
            snprintf(bt_hub_file_arg, sizeof(bt_hub_file_arg), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--wireless-info") == 0 && i + 1 < argc) {
            snprintf(wireless_info_arg, sizeof(wireless_info_arg), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
            snprintf(pin_arg, sizeof(pin_arg), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) {
            log_level = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

#ifdef _WIN32
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT,  main_signal_handler);
    signal(SIGTERM, main_signal_handler);

    (void)hicar_log_init(net_only ? NULL : HICAR_DEFAULT_LOG_PATH, log_level, true);
    HICAR_LOGI(MAIN_TAG, "touareg_hicard v%s starting (pid=%lu, mode=%s, bt=%s)",
               HICAR_DAEMON_VERSION, app_getpid(),
               probe_mode ? "probe" : (net_only ? "net-only" : "dual-daemon"),
               (net_only || no_bt) ? "disabled" : "auto-0BDA:8771");

    /* Stage 0 real-car diagnostic probe mode */
    if (probe_mode) {
        hicar_usb_ncm_config_t ucfg;
        hicar_usb_ncm_config_init(&ucfg);
        if (port_override > 0u) ucfg.identity.nearby_port = port_override;
        hicar_probe_result_t res;
        memset(&res, 0, sizeof(res));
        int prc = hicar_usb_ncm_run_probe(&ucfg, probe_timeout, &res);
        HICAR_LOGI(MAIN_TAG, "Stage 0 probe finished: rc=%d (%s) phone=%s first_pkt=%zuB",
                   prc, hicar_err_str(prc), res.phone_ip[0] ? res.phone_ip : "none",
                   res.first_pkt_len);
        hicar_log_close();
#ifdef _WIN32
        WSACleanup();
#endif
        return (prc == HICAR_OK) ? 0 : 1;
    }

    hicar_app_t *app = (hicar_app_t *)calloc(1, sizeof(*app));
    if (!app) return 1;
    app_mutex_init(&app->bt_proto_mu);
    app_mutex_init(&app->net_mu);
    app_mutex_init(&app->mu);
    hicar_config_init_defaults(&app->cfg);
    app->net_only = net_only;
    app->no_bt = no_bt;
    app->canvas_w = HICAR_CENTER_WIN_W;
    app->canvas_h = HICAR_CENTER_WIN_H;
    app->veh_ent_conn = -1;
    snprintf(app->bridge_state_path, sizeof(app->bridge_state_path), "%s", HICAR_VEHICLE_BRIDGE_STATE);

    if (persist_dir_arg[0]) {
        snprintf(app->cfg.persist_dir, sizeof(app->cfg.persist_dir), "%s", persist_dir_arg);
    }
    if (pin_arg[0] && strlen(pin_arg) == 6u) {
        snprintf(app->fixed_pin, sizeof(app->fixed_pin), "%s", pin_arg);
        snprintf(app->wireless_pin, sizeof(app->wireless_pin), "%s", pin_arg);
    } else {
        /* v2.0.6: Permanently default to fixed PIN 123456 (no random screen popup/rotation;
         * previously paired phones pass directly via trust.json STS without PIN!). */
        snprintf(app->fixed_pin, sizeof(app->fixed_pin), "%s", HICAR_DEFAULT_WIRELESS_PIN);
        snprintf(app->wireless_pin, sizeof(app->wireless_pin), "%s", HICAR_DEFAULT_WIRELESS_PIN);
    }

    /* Wait for persist dir readiness on QNX boot (up to 60s @ 500ms step) */
    if (!net_only) {
        main_write_pid_file(HICAR_DEFAULT_PID_PATH);
        uint32_t attempts = 0u;
        int wrc = hicar_persist_dir_wait_ready(app->cfg.persist_dir,
                                               HICAR_PERSIST_WAIT_MAX_MS,
                                               HICAR_PERSIST_WAIT_STEP_MS,
                                               main_should_stop_persist,
                                               NULL, NULL, &attempts);
        if (wrc != HICAR_OK) {
            HICAR_LOGW(MAIN_TAG, "persist_dir '%s' not ready after %u attempts (%s); continuing with fallback",
                       app->cfg.persist_dir, (unsigned)attempts, hicar_err_str(wrc));
        }
    }

    /* Load head-unit identity (model 00040A04, bt_mac, 14B IPv4, nearby port) */
    hicar_usb_ncm_config_t usb_cfg;
    hicar_usb_ncm_config_init(&usb_cfg);
    char id_conf[300];
    snprintf(id_conf, sizeof(id_conf), "%s/identity.conf", app->cfg.persist_dir);
    (void)hicar_identity_load_conf(&usb_cfg.identity, id_conf);
    if (port_override > 0u) {
        usb_cfg.identity.nearby_port = port_override;
    }
    app->identity = usb_cfg.identity;
    usb_cfg.net_only = net_only;

    if (net_only && bind_ip_arg[0]) {
        snprintf(app->wired_ip, sizeof(app->wired_ip), "%s", bind_ip_arg);
    } else {
        snprintf(app->wired_ip, sizeof(app->wired_ip), "%s", app->identity.host_ip);
    }
    snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", app->wired_ip);
    snprintf(app->trust_path, sizeof(app->trust_path), "%s/trust.json", app->cfg.persist_dir);
    snprintf(app->code17_rotated_path, sizeof(app->code17_rotated_path), "%s/%s",
             app->cfg.persist_dir, HICAR_CODE17_ROTATED_ID_FILE);
    snprintf(app->last_peer_bt_path, sizeof(app->last_peer_bt_path), "%s/last_peer_bt.txt", app->cfg.persist_dir);

    /* 1. Initialize P2878 bcm0 Wi-Fi SoftAP manager & Dual-Mode BT Hub (0BDA:8771) FIRST
     *    so if 0BDA:8771 is present at boot, wired+wireless share its real Public bt_mac! */
    hicar_wifi_ap_config_t wcfg;
    hicar_wifi_ap_config_init(&wcfg);
    if (ap_conf_arg[0])       wcfg.ap_conf_path       = ap_conf_arg;
    if (wireless_info_arg[0]) wcfg.wireless_info_path = wireless_info_arg;
    wcfg.last_peer_bt_path = app->last_peer_bt_path;
    app->wifi_ap = hicar_wifi_ap_create(&wcfg);
    if (app->wifi_ap) {
        hicar_wifi_ap_info_t init_ap;
        memset(&init_ap, 0, sizeof(init_ap));
        if (hicar_wifi_ap_refresh_info(app->wifi_ap, &init_ap) == HICAR_OK &&
            init_ap.valid && init_ap.ssid[0] != '\0' && strlen(init_ap.psk) >= 8u) {
            app->ap_info = init_ap;
            app->ap_creds_ready = true;
            HICAR_LOGI(MAIN_TAG, "bcm0 SoftAP ready at startup: ip=%s ch=%d (%u MHz) psk_len=%zu",
                       init_ap.ip_addr, init_ap.channel, (unsigned)init_ap.freq_mhz, strlen(init_ap.psk));
            (void)hicar_wifi_ap_ensure_pf_rules(app->wifi_ap);
        } else {
            HICAR_LOGI(MAIN_TAG, "bcm0 SoftAP creds not ready yet -> HiCar BLE paused until ap.config.bcm0 valid (1.5s poll)");
        }
    }

    if (!net_only && !no_bt) {
        app->bt_usb = hicar_bt_usb_create();
        if (app->bt_usb && hicar_bt_usb_start(app->bt_usb) == HICAR_OK) {
            (void)hicar_bt_usb_wait_ready(app->bt_usb, 1200u);
        }

        hicar_bt_dual_config_t bt_cfg;
        hicar_bt_dual_config_init_defaults(&bt_cfg);
        bt_cfg.model_id[0]           = app->identity.model3[0];
        bt_cfg.model_id[1]           = app->identity.model3[1];
        bt_cfg.model_id[2]           = app->identity.model3[2];
        bt_cfg.sub_model_id          = app->identity.sub_model;
        bt_cfg.start_hicar_adv_paused = true; /* Late-arrival bcm0 gate: NEVER broadcast empty creds! */
        bt_cfg.enable_iccoa_hub      = true;
        bt_cfg.hub_udp_port          = bt_hub_port_arg;
        if (bt_hub_file_arg[0]) {
            snprintf(bt_cfg.hub_port_file, sizeof(bt_cfg.hub_port_file), "%s", bt_hub_file_arg);
        }

        hicar_bt_dual_callbacks_t bt_cbs;
        memset(&bt_cbs, 0, sizeof(bt_cbs));
        bt_cbs.on_rfcomm_connected    = on_bt_rfcomm_connected;
        bt_cbs.on_rfcomm_data         = on_bt_rfcomm_data;
        bt_cbs.on_rfcomm_disconnected = on_bt_rfcomm_disconnected;
        bt_cbs.on_dial_failed         = on_bt_dial_failed;
        bt_cbs.user                   = app;

        if (app->bt_usb) {
            app->bt_dual = hicar_bt_dual_create(hicar_bt_usb_as_transport(app->bt_usb), &bt_cfg, &bt_cbs);
        }
        if (app->bt_dual) {
            if (hicar_bt_usb_is_ready(app->bt_usb)) {
                if (hicar_bt_dual_init(app->bt_dual) == HICAR_OK) {
                    char pub_mac[18] = { 0 };
                    if (hicar_bt_dual_get_bd_addr(app->bt_dual, NULL, pub_mac) &&
                        app_is_valid_public_bt_mac(pub_mac)) {
                        if (app_apply_bt_public_mac_to_identity(&app->identity, pub_mac) == HICAR_OK) {
                            usb_cfg.identity = app->identity;
                            snprintf(app->bt_public_mac, sizeof(app->bt_public_mac), "%s", pub_mac);
                            app->identity_synced_from_bt = true;
                            HICAR_LOGI(MAIN_TAG, "Unified wired+wireless identity locked to 0BDA:8771 MAC=%s (deviceId=%.16s...)",
                                       pub_mac, app->identity.device_id_hex);
                        }
                    }
                    app->bt_ready = true;
                }
            } else {
                HICAR_LOGI(MAIN_TAG, "0BDA:8771 BT dongle not attached at boot -> graceful wired-NCM fallback (hotplug armed)");
            }
            (void)hicar_bt_dual_start(app->bt_dual);
        }
    }

    /* 2. Create media & vehicle foundation subsystems */
    if (main_file_exists(HICAR_FLAG_NO_CODE17_ID_ROTATE)) {
        HICAR_LOGI(MAIN_TAG, "[EXP-R6] code=17 rotated identity disabled via %s (using base identity)",
                   HICAR_FLAG_NO_CODE17_ID_ROTATE);
    } else if (hicar_persist_dir_try_ready(app->cfg.persist_dir)) {
        char rot_mac[18] = { 0 };
        if (app_code17_load_rotated_mac(app->code17_rotated_path, rot_mac) == HICAR_OK &&
            app_apply_bt_public_mac_to_identity(&app->identity, rot_mac) == HICAR_OK) {
            usb_cfg.identity = app->identity;
            HICAR_LOGI(MAIN_TAG, "[EXP-R6] Loaded persisted code=17 rotated identity (bt_mac=%s, deviceId=%.16s...)",
                       rot_mac, app->identity.device_id_hex);
        }
    }

    app->nvdec = hicar_nvdec_create(NULL);

    hicar_audio_config_t acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.start_worker = net_only ? 0 : 1;
    app->audio = hicar_audio_create(&acfg);

    hicar_vehicle_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.on_status           = on_veh_status;
    vcfg.on_touch            = on_veh_touch;
    vcfg.on_view_rect        = on_veh_view_rect;
    vcfg.on_power            = on_veh_power;
    vcfg.on_dock_hide        = on_veh_dock_hide;
    vcfg.on_key_event        = on_veh_key_event;
    vcfg.on_yield            = on_veh_yield;
    vcfg.on_bt_hfp_connected = on_veh_bt_hfp_connected;
    vcfg.user                = app;
    app->vehicle = hicar_vehicle_create(&vcfg);

    app->cluster = hicar_cluster_shm_create(NULL);

    /* 3. Create protocol engines: Nearby (Ch6/Ch2/Ch3), Auth (USB/BT), DMSDP, HiSight, USB/NCM */
    int proto_rc = app_create_protocol_engines(app);

    /* Optional video/DPI override config: /tmp/hicar_video.conf wins over /mnt/persist_new/vw_hicar/video.conf */
    uint16_t cfg_vw  = HICAR_DEFAULT_VIDEO_W;
    uint16_t cfg_vh  = HICAR_DEFAULT_VIDEO_H;
    uint16_t cfg_dpi = HICAR_DEFAULT_DPI;
    uint8_t  cfg_fps = HICAR_DEFAULT_FPS;
    const char *vcfg_paths[2] = { "/tmp/hicar_video.conf", "/mnt/persist_new/vw_hicar/video.conf" };
    for (int vi = 0; vi < 2; vi++) {
        FILE *vfp = fopen(vcfg_paths[vi], "rb");
        if (!vfp) continue;
        char vline[128];
        while (fgets(vline, sizeof(vline), vfp)) {
            char *eq = strchr(vline, '=');
            if (!eq || vline[0] == '#') continue;
            *eq = '\0';
            int val = atoi(eq + 1);
            if (strcmp(vline, "dpi") == 0 && val >= 120 && val <= 360) cfg_dpi = (uint16_t)val;
            else if (strcmp(vline, "video_w") == 0 && val >= 800 && val <= 2560 && (val % 16) == 0) cfg_vw = (uint16_t)val;
            else if (strcmp(vline, "video_h") == 0 && val >= 480 && val <= 1200 && (val % 16) == 0) cfg_vh = (uint16_t)val;
            else if (strcmp(vline, "fps") == 0 && val >= 15 && val <= 60) cfg_fps = (uint8_t)val;
        }
        fclose(vfp);
        HICAR_LOGI(MAIN_TAG, "Loaded video override %s -> %ux%u@%ufps dpi=%u",
                   vcfg_paths[vi], (unsigned)cfg_vw, (unsigned)cfg_vh, (unsigned)cfg_fps, (unsigned)cfg_dpi);
        break;
    }

    hicar_dmsdp_config_t dcfg;
    hicar_dmsdp_config_init_defaults(&dcfg);
    dcfg.video_w  = cfg_vw;
    dcfg.video_h  = cfg_vh;
    dcfg.screen_w = cfg_vw;
    dcfg.screen_h = cfg_vh;
    dcfg.dpi      = cfg_dpi;
    dcfg.fps      = cfg_fps;
    snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex), "%s", app->identity.device_id_hex);
    snprintf(dcfg.device_name, sizeof(dcfg.device_name), "%s", app->identity.short_name);
    snprintf(dcfg.bt_mac, sizeof(dcfg.bt_mac), "%s", app->identity.bt_mac_str);
    snprintf(dcfg.model_id, sizeof(dcfg.model_id), "%s", app->identity.model_id_hex);
    snprintf(dcfg.bind_ip, sizeof(dcfg.bind_ip), "%s", app->wired_ip);
    dcfg.audio           = app->audio;
    dcfg.on_hisight_port = on_dmsdp_hisight_port;
    dcfg.on_audio_focus  = on_dmsdp_audio_focus;
    dcfg.on_nav_focus    = on_dmsdp_nav_focus;
    dcfg.on_call_state   = on_dmsdp_call_state;
    dcfg.on_voice_state  = on_dmsdp_voice_state;
    dcfg.on_disconnect   = on_dmsdp_disconnect;
    dcfg.on_state        = on_dmsdp_state;
    dcfg.user            = app;
    app->dmsdp = hicar_dmsdp_create(&dcfg);

    hicar_hisight_config_t hcfg;
    hicar_hisight_config_init_defaults(&hcfg);
    hcfg.video_w     = cfg_vw;
    hcfg.video_h     = cfg_vh;
    hcfg.screen_w    = cfg_vw;
    hcfg.screen_h    = cfg_vh;
    hcfg.dpi         = cfg_dpi;
    hcfg.fps         = cfg_fps;
    hcfg.nvdec       = app->nvdec;
    hcfg.cluster_shm = app->cluster;
    hcfg.on_state    = on_hisight_state;
    hcfg.user        = app;
    app->hisight = hicar_hisight_create(&hcfg);

    hicar_usb_ncm_callbacks_t usb_cbs;
    memset(&usb_cbs, 0, sizeof(usb_cbs));
    usb_cbs.on_ncm_ready      = on_usb_ncm_ready;
    usb_cbs.on_ncm_down       = on_usb_ncm_down;
    usb_cbs.on_apple_presence = on_usb_apple_presence;
    usb_cbs.on_adb_warning    = on_usb_adb_warning;
    usb_cbs.user              = app;
    app->usb_ncm = hicar_usb_ncm_create(&usb_cfg, &usb_cbs);

    if (proto_rc != HICAR_OK || !app->nvdec || !app->audio || !app->vehicle || !app->cluster ||
        !app->dmsdp || !app->hisight || !app->usb_ncm || !app->wifi_ap) {
        HICAR_LOGE(MAIN_TAG, "Failed to allocate one or more HiCar v2.0 subsystems");
        goto shutdown;
    }

    /* 4. Clear stale /tmp flags, start vehicle bridge, bind Wired Ch6 BEFORE USB/NCM answers ARP */
    main_deactivate_bridge_flags();
    if (!net_only) {
        (void)hicar_vehicle_start(app->vehicle);
    }

    app_ensure_usb_nearby_listening(app);

    if (hicar_usb_ncm_start(app->usb_ncm) != HICAR_OK) {
        HICAR_LOGW(MAIN_TAG, "USB/NCM manager start returned error; continuing in dual-mode loop");
    }

    /* If both BT & bcm0 are already ready at boot, publish wireless JSON, open BLE & arm startup auto-dial */
    if (app->bt_ready && app->ap_creds_ready) {
        app_sync_hotspot_to_nearby_bt(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);
        app_publish_wireless_info(app, "ready");
        app_refresh_ble_adv_state(app);
        app->startup_autodial_armed = true;
        app->startup_autodial_ready_ms = hicar_monotonic_ms() + HICAR_STARTUP_AUTODIAL_DELAY_MS;
    }

    /* 5. Production Dual-Mode Main Event Loop */
    uint64_t last_hb_ms       = 0u;
    uint64_t last_owner_hb_ms = 0u;
    uint64_t last_ap_poll_ms  = hicar_monotonic_ms();
    uint64_t last_tick_ms     = hicar_monotonic_ms();

    while (!g_stop_signal && !main_file_exists(HICAR_STOP_FLAG_PATH)) {
        /* Poll Wired Ch6, Wireless Ch3, and Wired Biz19 sockets safely under net_mu (short 10ms slices) */
        bool wifi_newly_accepted = false;
        app_mutex_lock(&app->net_mu);
        if (app->nearby_usb &&
            (hicar_nearby_get_listen_fd(app->nearby_usb) >= 0 ||
             hicar_nearby_get_client_fd(app->nearby_usb) >= 0)) {
            (void)hicar_nearby_poll(app->nearby_usb, 10);
        }
        if (app->nearby_wifi &&
            (hicar_nearby_get_listen_fd(app->nearby_wifi) >= 0 ||
             hicar_nearby_get_client_fd(app->nearby_wifi) >= 0)) {
            (void)hicar_nearby_poll(app->nearby_wifi, 10);
            if (hicar_nearby_get_client_fd(app->nearby_wifi) >= 0 && !app->wifi_ch3_accepted) {
                wifi_newly_accepted = true;
            }
        }
        app_mutex_unlock(&app->net_mu);

        if (app->auth_usb &&
            (hicar_auth_get_listen_fd(app->auth_usb) >= 0 ||
             hicar_auth_get_client_fd(app->auth_usb) >= 0)) {
            (void)hicar_auth_poll(app->auth_usb, 10);
        }

        /* Handle Wireless Ch3 TCP accept -> lock wifi_handed_off=true + start bcm0 streaming protections */
        if (wifi_newly_accepted) {
            app_mutex_lock(&app->bt_proto_mu);
            if (app->nearby_bt) {
                hicar_nearby_set_wifi_handed_off(app->nearby_bt, true);
            }
            app_mutex_unlock(&app->bt_proto_mu);

            char ap_ip[32];
            app_mutex_lock(&app->mu);
            app->wifi_ch3_accepted = true;
            app->wifi_handoff_pending = false;
            app->mode = HICAR_MODE_WIRELESS_ACTIVE;
            snprintf(ap_ip, sizeof(ap_ip), "%s",
                     app->ap_info.ip_addr[0] ? app->ap_info.ip_addr : HICAR_WIFI_AP_DEFAULT_IP);
            snprintf(app->bind_ip, sizeof(app->bind_ip), "%s", ap_ip);
            snprintf(app->active_owner_name, sizeof(app->active_owner_name), "%s",
                     HICAR_WIFI_OWNER_HICAR_WIFI);
            app_mutex_unlock(&app->mu);

            HICAR_LOGI(MAIN_TAG, "Wireless Ch3 TCP connected on %s -> wifi_handed_off=true, activating bcm0 session",
                       ap_ip);
            if (app->audio) hicar_audio_set_wireless_mode(app->audio, true);
            if (app->dmsdp) (void)hicar_dmsdp_set_bind_ip(app->dmsdp, ap_ip);
            if (app->wifi_ap && !app_eval_combined_yield(app, NULL)) {
                if (hicar_wifi_ap_on_session_start(app->wifi_ap) == HICAR_OK) {
                    app_mutex_lock(&app->mu);
                    app->wifi_session_ap_started = true;
                    app_mutex_unlock(&app->mu);
                }
            }
            app_refresh_ble_adv_state(app);
            app_publish_wireless_info(app, "connected");
        }

        /* Process deferred cross-thread requests safely on main thread */
        bool do_relisten = false, do_reset = false, do_cooldown = false, do_hisight = false;
        bool do_sync_usb = false, do_sync_bt = false, do_pub_info = false, do_ref_ble = false;
        bool do_bt_dial = false, do_dial_auth = false, do_code17_rotate = false;
        char hs_ip[32] = { 0 };
        char dial_mac[18] = { 0 };
        char rot_peer[HICAR_AUTH_ID_BYTES + 1u] = { 0 };
        uint16_t hs_port = 0u;
        uint8_t auth_scn = 0u;

        app_mutex_lock(&app->mu);
        if (app->req_ncm_relisten)          { do_relisten = true; app->req_ncm_relisten = false; }
        if (app->req_code17_id_rotate)      {
            do_code17_rotate = true;
            snprintf(rot_peer, sizeof(rot_peer), "%s", app->req_code17_peer_id);
            app->req_code17_id_rotate = false;
            app->req_code17_peer_id[0] = '\0';
        }
        if (app->req_session_reset)         {
            do_reset    = true;
            do_cooldown = app->req_reset_record_cooldown;
            app->req_session_reset = false;
            app->req_reset_record_cooldown = false;
        }
        if (app->req_hisight_start) {
            do_hisight = true;
            snprintf(hs_ip, sizeof(hs_ip), "%s", app->req_phone_ip);
            hs_port = app->req_hisight_port;
            app->req_hisight_start = false;
        }
        if (app->req_sync_usb_trust)        { do_sync_usb = true; app->req_sync_usb_trust = false; }
        if (app->req_sync_bt_trust)         { do_sync_bt  = true; app->req_sync_bt_trust  = false; }
        if (app->req_publish_wireless_info) { do_pub_info = true; app->req_publish_wireless_info = false; }
        if (app->req_refresh_ble_adv)       { do_ref_ble  = true; app->req_refresh_ble_adv = false; }
        if (app->req_bt_dial) {
            do_bt_dial = true;
            snprintf(dial_mac, sizeof(dial_mac), "%s", app->req_bt_dial_mac);
            app->req_bt_dial = false;
        }
        if (app->req_dial_auth_scn) {
            do_dial_auth = true;
            auth_scn = app->dial_auth_scn_val;
            app->req_dial_auth_scn = false;
        }
        bool streaming = app->video_streaming;
        bool music     = app->music_playing;
        int  ent_conn  = app->veh_ent_conn;
        hicar_transport_mode_t cur_mode = app->mode;
        bool handoff_pending = app->wifi_handoff_pending;
        uint64_t handoff_dl  = app->wifi_handoff_deadline_ms;
        char active_owner[24];
        snprintf(active_owner, sizeof(active_owner), "%s", app->active_owner_name);
        app_mutex_unlock(&app->mu);

        if (do_code17_rotate) {
            app_execute_code17_id_rotate(app, rot_peer);
            do_reset = false;
            cur_mode = HICAR_MODE_IDLE;
            handoff_pending = false;
        }
        if (do_sync_usb && app->auth_usb && app->trust_path[0]) {
            (void)hicar_trust_store_load(hicar_auth_get_trust_store(app->auth_usb), app->trust_path);
        }
        if (do_sync_bt && app->auth_bt && app->trust_path[0]) {
            app_mutex_lock(&app->bt_proto_mu);
            (void)hicar_trust_store_load(hicar_auth_get_trust_store(app->auth_bt), app->trust_path);
            app_mutex_unlock(&app->bt_proto_mu);
        }
        if (do_dial_auth && app->bt_dual) {
            int drc = hicar_bt_dual_dial_auth_channel(app->bt_dual, auth_scn);
            HICAR_LOGI(MAIN_TAG, "hicar_bt_dual_dial_auth_channel(scn=%u) -> %s",
                       (unsigned)auth_scn, hicar_err_str(drc));
        }
        if (do_relisten) {
            if (cur_mode == HICAR_MODE_WIRELESS_PAIRING) {
                /* Wired USB plugged during idle pairing (before Wi-Fi active): wired wins! */
                app_teardown_session(app, false);
                cur_mode = HICAR_MODE_IDLE;
            }
            if (cur_mode != HICAR_MODE_WIRELESS_ACTIVE) {
                app_ensure_usb_nearby_listening(app);
            }
        }
        if (do_reset) {
            app_teardown_session(app, do_cooldown);
            cur_mode = HICAR_MODE_IDLE;
            handoff_pending = false;
        }
        if (do_hisight && hs_port > 0u) {
            (void)hicar_hisight_start(app->hisight, hs_ip, hs_port);
        }
        if (do_pub_info) app_publish_wireless_info(app, NULL);
        if (do_ref_ble)  app_refresh_ble_adv_state(app);

        uint64_t now_ms = hicar_monotonic_ms();

        /* Active reverse-dial trigger from UDP :50432 BT_HFP_CONNECTED:<MAC> */
        if (do_bt_dial && dial_mac[0]) {
            app_try_active_dial(app, dial_mac, now_ms, "UDP_BT_HFP_CONNECTED");
        }

        /* Watchdog for Wi-Fi Ch3 handoff timeout (if phone never connected after tag=3) */
        if (handoff_pending && cur_mode == HICAR_MODE_WIRELESS_PAIRING &&
            handoff_dl > 0u && now_ms >= handoff_dl) {
            HICAR_LOGW(MAIN_TAG, "Wireless Ch3 Wi-Fi handoff timed out (25s) -> resetting to IDLE");
            if (app->wifi_ap) {
                hicar_wifi_ap_log_handoff_diag(app->wifi_ap);
            }
            app_teardown_session(app, false);
        }

        if (now_ms - last_tick_ms >= 50ULL) {
            last_tick_ms = now_ms;

            /* Hotplug sync of 0BDA:8771 BT controller readiness & Public MAC */
            if (app->bt_dual) {
                hicar_bt_dual_stats_t bts;
                hicar_bt_dual_get_stats(app->bt_dual, &bts);
                char pub_mac[18] = { 0 };
                bool have_mac = hicar_bt_dual_get_bd_addr(app->bt_dual, NULL, pub_mac);
                bool became_ready = false;

                app_mutex_lock(&app->mu);
                if (bts.initialized && !app->bt_ready) {
                    app->bt_ready = true;
                    became_ready = true;
                } else if (!bts.initialized && app->bt_ready) {
                    app->bt_ready = false;
                }
                bool need_id_sync = (bts.initialized && have_mac && app_is_valid_public_bt_mac(pub_mac) &&
                                     (!app->identity_synced_from_bt || strcmp(app->bt_public_mac, pub_mac) != 0));
                bool ap_ok_now = app->ap_creds_ready;
                app_mutex_unlock(&app->mu);

                if (need_id_sync) {
                    app_hotplug_sync_bt_identity(app, pub_mac);
                }
                if (became_ready) {
                    HICAR_LOGI(MAIN_TAG, "0BDA:8771 BT Dual-Mode Hub is online (ap_creds_ready=%d)",
                               ap_ok_now ? 1 : 0);
                    app_publish_wireless_info(app, NULL);
                    app_refresh_ble_adv_state(app);
                    if (ap_ok_now && !app->startup_autodial_done) {
                        app->startup_autodial_armed = true;
                        app->startup_autodial_ready_ms = now_ms + HICAR_STARTUP_AUTODIAL_DELAY_MS;
                    }
                }
            }

            /* Late-arrival bcm0 SoftAP gate (1.5s poll until ready; 15s idle refresh) + 30s PF keepalive */
            if (app->wifi_ap) {
                uint64_t ap_period = app->ap_creds_ready ? HICAR_AP_POLL_READY_MS : HICAR_AP_POLL_WAIT_MS;
                if (now_ms - last_ap_poll_ms >= ap_period) {
                    last_ap_poll_ms = now_ms;
                    hicar_wifi_ap_info_t polled;
                    memset(&polled, 0, sizeof(polled));
                    int prc = hicar_wifi_ap_refresh_info(app->wifi_ap, &polled);
                    bool ready_now = (prc == HICAR_OK && polled.valid &&
                                      polled.ssid[0] != '\0' && strlen(polled.psk) >= 8u);
                    bool changed = false;
                    bool just_became_ready = false;

                    app_mutex_lock(&app->mu);
                    if (ready_now) {
                        if (!app->ap_creds_ready) {
                            just_became_ready = true;
                            changed = true;
                        } else if (strcmp(app->ap_info.ssid, polled.ssid) != 0 ||
                                   strcmp(app->ap_info.psk, polled.psk) != 0 ||
                                   strcmp(app->ap_info.ip_addr, polled.ip_addr) != 0 ||
                                   app->ap_info.channel != polled.channel) {
                            changed = true;
                        }
                        app->ap_info = polled;
                        app->ap_creds_ready = true;
                    } else if (app->ap_creds_ready && app->mode == HICAR_MODE_IDLE) {
                        app->ap_creds_ready = false;
                        changed = true;
                    }
                    bool bt_ok_now = app->bt_ready;
                    app_mutex_unlock(&app->mu);
                    memset(&polled, 0, sizeof(polled));

                    if (just_became_ready) {
                        HICAR_LOGI(MAIN_TAG, "Late-arrival bcm0 SoftAP ready (ip=%s ch=%d freq=%u MHz) -> opening PF & HiCar BLE",
                                   app->ap_info.ip_addr, app->ap_info.channel, (unsigned)app->ap_info.freq_mhz);
                        (void)hicar_wifi_ap_ensure_pf_rules(app->wifi_ap);
                        if (bt_ok_now && !app->startup_autodial_done) {
                            app->startup_autodial_armed = true;
                            app->startup_autodial_ready_ms = now_ms + HICAR_STARTUP_AUTODIAL_DELAY_MS;
                        }
                    }
                    if (changed) {
                        app_sync_hotspot_to_nearby_bt(app, (uint16_t)HICAR_PF_PORT_WIFI_NEARBY_TCP);
                        app_publish_wireless_info(app, NULL);
                        app_refresh_ble_adv_state(app);
                    }
                }

                /* Lightweight 30s PF keepalive check once bcm0 is ready
                 * (v2.0.5: skip while yielded to ICCOA/CarPlay to prevent 30s pfctl -f stalls;
                 *  v2.0.7: immediate fast-path PF check when Wi-Fi Ch3 handoff is armed!) */
                app_mutex_lock(&app->mu);
                bool run_pf_keepalive = app->ap_creds_ready && !app->yield_applied;
                bool immediate_pf = app->req_pf_ensure && run_pf_keepalive;
                app->req_pf_ensure = false;
                app_mutex_unlock(&app->mu);
                if (immediate_pf) {
                    (void)hicar_wifi_ap_ensure_pf_rules_now(app->wifi_ap);
                } else if (run_pf_keepalive) {
                    (void)hicar_wifi_ap_check_pf_keepalive(app->wifi_ap, now_ms);
                }
            }

            /* Gentle startup auto-reconnect from last_peer_bt.txt (v2.0.8: up to 4 retries @ 30s
             * during the first 3 minutes while strictly IDLE and not yielded to ICCOA/CarPlay!) */
            if (app->startup_autodial_armed && !app->startup_autodial_done &&
                now_ms >= app->startup_autodial_ready_ms) {
                app_mutex_lock(&app->mu);
                hicar_transport_mode_t cur_mode = app->mode;
                uint64_t last_disc_ms = app->last_wireless_disconnect_ms;
                bool yielded_now = app->yield_applied;
                app_mutex_unlock(&app->mu);

                if (cur_mode != HICAR_MODE_IDLE || last_disc_ms > 0u) {
                    /* Already connected or user already ran a session -> stop startup retries */
                    app->startup_autodial_done = true;
                    app->startup_autodial_armed = false;
                } else if (!yielded_now) {
                    char last_mac[18] = { 0 };
                    if (app->wifi_ap &&
                        hicar_wifi_ap_load_last_peer_bt(app->wifi_ap, last_mac, sizeof(last_mac), NULL, 0u) == HICAR_OK) {
                        app->startup_autodial_attempts++;
                        app_try_active_dial(app, last_mac, now_ms, "STARTUP_LAST_PEER_BT");
                        if (app->startup_autodial_attempts >= 4u) {
                            app->startup_autodial_done = true;
                            app->startup_autodial_armed = false;
                        } else {
                            app->startup_autodial_ready_ms = now_ms + 30000ULL;
                        }
                    } else {
                        app->startup_autodial_done = true;
                        app->startup_autodial_armed = false;
                    }
                } else {
                    /* Yielded to ICCOA/CarPlay -> defer retry cleanly without interfering */
                    app->startup_autodial_ready_ms = now_ms + 30000ULL;
                }
            }

            /* 3-way 0ms coexistence check (CarPlay + ICCOA + proj_owner) & dark-screen sleep check */
            uint32_t ymask = HICAR_YIELD_NONE;
            bool yielding = app_eval_combined_yield(app, &ymask);
            app_apply_yield(app, yielding, ymask);

            bool deep_sleep = app_is_deep_sleep(app);
            app_apply_deep_sleep(app, deep_sleep, "backlight_poll");

            /* 800ms VIEW_RECT(0) anti-flicker debounce expiry */
            if (hicar_nvdec_poll_view_debounce(app->nvdec, now_ms)) {
                hicar_nvdec_set_hidden(app->nvdec, 1);
                bool keep_bg = hicar_cluster_shm_keep_video_in_bg_active(app->cluster);
                if (!keep_bg) hicar_hisight_set_paused(app->hisight, true);
            }
            hicar_nvdec_tick(app->nvdec);

            /* Audio self-healing & Cluster SHM tick (supports live stock <-> hicar mode switch) */
            hicar_audio_tick(app->audio, now_ms);
            hicar_cluster_shm_set_stream_live(app->cluster, streaming && !deep_sleep);
            hicar_cluster_shm_tick(app->cluster, now_ms, yielding);

            /* Cluster IDR request poll (/tmp/hicar_idr_req -> arm force_sps_pps_next_idr) */
            if (hicar_cluster_shm_poll_idr_req(app->cluster, HICAR_CLUSTER_IDR_REQ_PATH, now_ms)) {
                HICAR_LOGI(MAIN_TAG, "Cluster IDR request detected (%s) -> armed force_sps_pps_next_idr (streaming=%d)",
                           HICAR_CLUSTER_IDR_REQ_PATH, streaming ? 1 : 0);
            }

            /* Keep /tmp/proj_owner.state heartbeat fresh while owning projection */
            if (app->wifi_ap && !yielding && active_owner[0] &&
                (cur_mode == HICAR_MODE_WIRED_USB || cur_mode == HICAR_MODE_WIRELESS_ACTIVE) &&
                (now_ms - last_owner_hb_ms >= HICAR_OWNER_HB_MS)) {
                last_owner_hb_ms = now_ms;
                (void)hicar_wifi_ap_owner_heartbeat(app->wifi_ap, active_owner);
            }

            /* Post-camera / focus-loss L1 -> L2 silence recovery watchdog (paused during voice assistant) */
            if (streaming && !yielding && !deep_sleep && !app->voice_active) {
                bool fg_ok = !hicar_nvdec_is_view_occluded(app->nvdec);
                hicar_audio_wd_action_t wd = hicar_audio_silence_wd_tick(app->audio, now_ms,
                                                                         music, fg_ok);
                if (wd == HICAR_AUDIO_WD_L1_PAUSE) {
                    HICAR_LOGW(MAIN_TAG, "Silence WD L1 -> sending MEDIA_PAUSE");
                    (void)hicar_hisight_send_key_click(app->hisight, HICAR_ANDROID_KEY_MEDIA_PAUSE);
                } else if (wd == HICAR_AUDIO_WD_L1_PLAY) {
                    HICAR_LOGW(MAIN_TAG, "Silence WD L1 -> sending MEDIA_PLAY");
                    (void)hicar_hisight_send_key_click(app->hisight, HICAR_ANDROID_KEY_MEDIA_PLAY);
                } else if (wd == HICAR_AUDIO_WD_L2_RESET) {
                    HICAR_LOGW(MAIN_TAG, "Silence WD L2 -> flushing audio & reacquiring focus");
                    hicar_audio_flush(app->audio);
                    hicar_audio_focus_reacquire(app->audio, ent_conn);
                    hicar_audio_wd_record_l2(app->audio, now_ms);
                }

                /* Refresh /tmp/hicar_video_active heartbeat every 1s */
                if (now_ms - last_hb_ms >= 1000ULL) {
                    last_hb_ms = now_ms;
                    main_write_video_heartbeat();
                }
            }
        }
    }

    HICAR_LOGI(MAIN_TAG, "Graceful shutdown triggered (signal=%d stop_flag=%d)",
               (int)g_stop_signal, main_file_exists(HICAR_STOP_FLAG_PATH) ? 1 : 0);

shutdown:
    /* Hard exit protection:
     *   1. Tear down media + restore bcm2 SCAN_INTERVAL 20 + release proj_owner (ONLY if hicar*)
     *   2. hicar_bt_dual_shutdown() -> Adv=0 + Scan=0 + HCI_Reset + delete /tmp/touareg_bt_hub.port
     *   3. Remove /tmp/hicar_wireless_info.json + bridge flags + PID file */
    app_teardown_session(app, false);

    if (app->bt_dual) {
        (void)hicar_bt_dual_shutdown(app->bt_dual);
        hicar_bt_dual_destroy(app->bt_dual);
        app->bt_dual = NULL;
    }
    if (app->bt_usb) {
        hicar_bt_usb_stop(app->bt_usb);
        hicar_bt_usb_destroy(app->bt_usb);
        app->bt_usb = NULL;
    }
    if (app->wifi_ap) {
        hicar_wifi_ap_on_session_end(app->wifi_ap);
        hicar_wifi_ap_owner_release(app->wifi_ap, HICAR_WIFI_OWNER_HICAR_USB);
        hicar_wifi_ap_owner_release(app->wifi_ap, HICAR_WIFI_OWNER_HICAR_WIFI);
        hicar_wifi_ap_remove_wireless_info(app->wifi_ap);
        hicar_wifi_ap_destroy(app->wifi_ap);
        app->wifi_ap = NULL;
    }
    if (app->usb_ncm) {
        hicar_usb_ncm_stop(app->usb_ncm);
        hicar_usb_ncm_destroy(app->usb_ncm);
    }
    if (app->nearby_usb)  hicar_nearby_destroy(app->nearby_usb);
    if (app->nearby_bt)   hicar_nearby_destroy(app->nearby_bt);
    if (app->nearby_wifi) hicar_nearby_destroy(app->nearby_wifi);
    if (app->auth_usb)    hicar_auth_destroy(app->auth_usb);
    if (app->auth_bt)     hicar_auth_destroy(app->auth_bt);
    if (app->dmsdp)       hicar_dmsdp_destroy(app->dmsdp);
    if (app->hisight)     hicar_hisight_destroy(app->hisight);
    if (app->vehicle) {
        hicar_vehicle_stop(app->vehicle);
        hicar_vehicle_destroy(app->vehicle);
    }
    if (app->cluster)     hicar_cluster_shm_destroy(app->cluster);
    if (app->audio) {
        hicar_audio_release_sync(app->audio);
        hicar_audio_destroy(app->audio);
    }
    if (app->nvdec)       hicar_nvdec_destroy(app->nvdec);

    if (!net_only) {
        main_remove_flat_file(HICAR_DEFAULT_PID_PATH);
    }
    main_deactivate_bridge_flags();

    app_mutex_destroy(&app->mu);
    app_mutex_destroy(&app->net_mu);
    app_mutex_destroy(&app->bt_proto_mu);
    free(app);

    hicar_log_close();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
