#ifndef HICAR_VEHICLE_H
#define HICAR_VEHICLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Huawei HiCar <-> VW Touareg CR7 (MH2p P2878) Vehicle Fusion & HMI IPC Module
 *
 * Responsibilities:
 *   1. 1Hz poller for VWTouaregPlus http://127.0.0.1:6030/status with automatic fallback to
 *      VWHicarBridge http://127.0.0.1:6036/audio/status when VWTouaregPlus is absent:
 *        - Extracts effectiveNight, speedKmh, gearMode / gear, reverseGear, oemOverride,
 *          audioFocus (nested or top-level activeConn/activeEntConn power-off & CarPlay detection).
 *   2. Local UDP 127.0.0.1:50432 listener (isolated from ICCOA 50431; 24B wire-compatible
 *      with VWHicarBridge.jar):
 *        - 24-byte little-endian packet (magic = 0x56575450 'VWTP'):
 *            1=TAP, 3=RELEASE, 4=PRESS, 5=DRAG, 6=FLICK, 14=RAW2 (dual-finger),
 *            -100=DOCK_HIDE, -101=RELEASE_ALL, -102=POWER_OFF, -103=VIEW_RECT,
 *            -104=POWER_ON, -105=KEY_EVENT (steering wheel & Xiaoyi voice key),
 *            -106=CARPLAY_ACTIVE (0ms bridge CarPlay active/inactive signal).
 *        - High-frequency motion coalescing for 50Hz DRAG/FLICK/RAW2 with zero boundary loss.
 *        - Calibrated RAW2 dual-finger geometry expander (dist_scale = 8.08f) with nearest-neighbor
 *          anti-swap tracking across 0/180 deg azimuth wraparound.
 *   3. Three-way 0ms coexistence interlock (OEM CarPlay / ICCOA CarLink / Huawei HiCar):
 *        - CarPlay yield: physical USB Apple (0x05AC), /tmp/cl_status (rx=1 <= 6s),
 *          /tmp/hicar_touch_probe.state (real_carplay_busy / CARPLAY_ACTIVE / Cm_0409 / native59),
 *          UDP -106 CARPLAY_ACTIVE, and :6030 carPlaySessionActive.
 *        - ICCOA yield: /tmp/iccoa_video_active (fresh <= 6s) or explicit hint.
 *   4. /tmp/cluster_cp.state HUD TBT writer for VWClusterNav_v6.jar with strict yield interlock
 *      and QNX /tmp RAMFS-safe single-call writes (no subdirs, no rename()).
 */

#define HICAR_VEHICLE_HTTP_PORT           6030
#define HICAR_VEHICLE_AUDIO_STATUS_PORT   6036
#define HICAR_VEHICLE_UDP_PORT            50432
#define HICAR_VEHICLE_UDP_MAGIC           0x56575450u /* 'VWTP' */
#define HICAR_VEHICLE_HUD_STATE_PATH      "/tmp/cluster_cp.state"
#define HICAR_VEHICLE_BRIDGE_STATE        "/tmp/hicar_touch_probe.state"
#define HICAR_VEHICLE_CL_STATUS_PATH      "/tmp/cl_status"
#define HICAR_VEHICLE_ICCOA_ACTIVE_PATH   "/tmp/iccoa_video_active"
#define HICAR_VEHICLE_BRIDGE_STALE_SEC    20
#define HICAR_VEHICLE_CL_STATUS_STALE_SEC 6
#define HICAR_VEHICLE_ICCOA_STALE_SEC     6
#define HICAR_VEHICLE_HUD_FRESH_SEC       15
#define HICAR_VEHICLE_BRIDGE_POLL_MS      200u
#define HICAR_VEHICLE_HUD_SOURCE_NAME     "Huawei HiCar"
#define HICAR_VEHICLE_RAW2_DIST_SCALE     8.08f

/* Yield reason bitmask */
#define HICAR_YIELD_NONE                  0x00u
#define HICAR_YIELD_CARPLAY               0x01u
#define HICAR_YIELD_ICCOA                 0x02u

/* UDP packet types (aligned with VWHicarBridge.jar) */
enum {
    HICAR_UDP_TYPE_TAP            = 1,
    HICAR_UDP_TYPE_RELEASE        = 3,
    HICAR_UDP_TYPE_PRESS          = 4,
    HICAR_UDP_TYPE_DRAG           = 5,
    HICAR_UDP_TYPE_FLICK          = 6,
    HICAR_UDP_TYPE_RAW2           = 14,
    HICAR_UDP_TYPE_DOCK_HIDE      = -100,
    HICAR_UDP_TYPE_RELEASE_ALL    = -101,
    HICAR_UDP_TYPE_POWER_OFF      = -102,
    HICAR_UDP_TYPE_VIEW_RECT      = -103,
    HICAR_UDP_TYPE_POWER_ON       = -104,
    HICAR_UDP_TYPE_KEY_EVENT      = -105,
    HICAR_UDP_TYPE_CARPLAY_ACTIVE = -106
};

/* VIEW_RECT g1 values */
enum {
    HICAR_VIEW_HIDDEN_OCCLUDED = 0,
    HICAR_VIEW_FULLSCREEN      = 1,
    HICAR_VIEW_BIGTILE         = 2,
    HICAR_VIEW_CUSTOM_VISIBLE  = 3
};

/* KEY_EVENT g1 actions and rel_y sources */
enum {
    HICAR_KEY_ACTION_DOWN  = 0,
    HICAR_KEY_ACTION_UP    = 1,
    HICAR_KEY_ACTION_CLICK = 2
};

enum {
    HICAR_KEY_SRC_KEYPANEL = 1, /* DSIKeyPanel ATTR_KEY2 */
    HICAR_KEY_SRC_CARLIFE  = 2  /* DSICarlife.postButtonEvent */
};

/* Mapped gear states */
enum {
    HICAR_VEH_GEAR_UNKNOWN = 0,
    HICAR_VEH_GEAR_PARK    = 1,
    HICAR_VEH_GEAR_DRIVE   = 2,
    HICAR_VEH_GEAR_REVERSE = 3,
    HICAR_VEH_GEAR_NEUTRAL = 4
};

/* Return codes for HUD state writer */
enum {
    HICAR_HUD_WRITTEN         = 0,
    HICAR_HUD_SKIPPED_YIELD   = 1,
    HICAR_HUD_SKIPPED_CARPLAY = 1, /* alias */
    HICAR_HUD_ERR             = -1
};

/* Exact 24-byte wire packet (magic + 4x int32 + 2x int16 = 24B) */
typedef struct {
    uint32_t magic;
    int32_t  type;
    int32_t  g1;
    int32_t  rel_x;
    int32_t  rel_y;
    int16_t  p1;
    int16_t  p2;
} hicar_udp_pkt_t;

typedef struct {
    int    valid;
    int    effective_night;    /* -1=unknown, 0=day, 1=night */
    double speed_kmh;          /* vehicle speed in km/h */
    int    gear_mode;          /* raw VWTouaregPlus gearMode */
    int    hicar_gear;         /* HICAR_VEH_GEAR_* (0..4) */
    char   gear_str[16];       /* e.g. "P", "R", "N", "D", "S" */
    int    reverse_gear;       /* 1 if R gear active */
    int    standstill;         /* 1 if vehicle stopped */
    int    oem_override;       /* 1 if R-cam / AC / seat popup active */
    int    active_conn;        /* audioFocus.activeConn (-1 if absent) */
    int    active_ent_conn;    /* audioFocus.activeEntConn (-1 if absent) */
    int    power_off;          /* 1 if activeConn==191 && activeEntConn==0 streak */
    int    carplay_active;     /* 1 if OEM CarPlay active (yield!) */
    int    iccoa_active;       /* 1 if touareg-iccoa active (/tmp/iccoa_video_active, yield!) */
    int    yield_active;       /* 1 if carplay_active || iccoa_active */
} hicar_vehicle_status_t;

/* Navigation TBT input for /tmp/cluster_cp.state HUD translation */
typedef struct {
    bool        is_navigating;
    const char *operation;     /* maneuver verb / Chinese or English turn cue */
    const char *distance;      /* numeric string, e.g. "350" or "1.2" */
    const char *distance_unit; /* e.g. "m", "米", "km", "公里" */
    const char *where;         /* target road name */
    const char *title1;        /* optional primary title / current road */
    const char *title2;        /* optional secondary title / exit info / destination */
} hicar_hud_nav_t;

/* Callbacks */
typedef void (*hicar_veh_status_cb_t)(void *user, const hicar_vehicle_status_t *st);
typedef void (*hicar_veh_touch_cb_t)(void *user, const hicar_udp_pkt_t *pkt);
typedef void (*hicar_veh_view_cb_t)(void *user, int view_state, int x, int y, int w, int h);
typedef void (*hicar_veh_power_cb_t)(void *user, bool power_off, int reason, int raw_state);
typedef void (*hicar_veh_dock_hide_cb_t)(void *user);
typedef void (*hicar_veh_key_cb_t)(void *user, int action, int keycode, int source, int press_ms, int raw_state);
typedef void (*hicar_veh_yield_cb_t)(void *user, uint32_t yield_mask, bool carplay_active, bool iccoa_active);
typedef void (*hicar_veh_bt_hfp_cb_t)(void *user, const char *bt_mac);

typedef struct {
    int                      plus_http_port;    /* <=0 -> 6030 */
    int                      udp_port;          /* <=0 -> 50432 */
    const char              *hud_state_path;    /* NULL -> "/tmp/cluster_cp.state" */
    const char              *bridge_state_path; /* NULL -> "/tmp/hicar_touch_probe.state" */
    const char              *cl_status_path;    /* NULL -> "/tmp/cl_status" */
    const char              *iccoa_active_path; /* NULL -> "/tmp/iccoa_video_active" */
    hicar_veh_status_cb_t    on_status;
    hicar_veh_touch_cb_t     on_touch;
    hicar_veh_view_cb_t      on_view_rect;
    hicar_veh_power_cb_t     on_power;
    hicar_veh_dock_hide_cb_t on_dock_hide;
    hicar_veh_key_cb_t       on_key_event;
    hicar_veh_yield_cb_t     on_yield;
    void                    *user;
    int                      audio_status_http_port; /* <=0 -> 6036 (/audio/status fallback) */
    hicar_veh_bt_hfp_cb_t    on_bt_hfp_connected;    /* Optional UDP :50432 "BT_HFP_CONNECTED:<MAC>" wakeup */
} hicar_vehicle_config_t;

typedef struct {
    uint64_t udp_pkts_rx;
    uint64_t udp_pkts_coalesced;
    uint64_t udp_key_events;
    uint64_t udp_carplay_events;
    uint64_t status_polls_ok;
    uint64_t status_polls_err;
    uint64_t hud_writes;
    uint64_t hud_skips_yield;
    int      hud_owned;
    uint64_t udp_bt_hfp_events;
} hicar_vehicle_stats_t;

typedef struct hicar_vehicle hicar_vehicle_t;

/* Lifecycle */
hicar_vehicle_t *hicar_vehicle_create(const hicar_vehicle_config_t *cfg);
void             hicar_vehicle_destroy(hicar_vehicle_t *ctx);

/* Start / stop background threads (1Hz :6030/status poller + UDP :50432 receiver) */
int  hicar_vehicle_start(hicar_vehicle_t *ctx);
void hicar_vehicle_stop(hicar_vehicle_t *ctx);

/* Pure JSON parser for VWTouaregPlus /status payload (unit-testable offline) */
int  hicar_vehicle_parse_status_json(const char *json, hicar_vehicle_status_t *out);

/* Perform one synchronous poll of http://127.0.0.1:6030/status + bridge/cl_status/iccoa state files */
int  hicar_vehicle_poll_status_once(hicar_vehicle_t *ctx, hicar_vehicle_status_t *out);
int  hicar_vehicle_apply_status_json(hicar_vehicle_t *ctx, const char *json, hicar_vehicle_status_t *out);
void hicar_vehicle_get_status(hicar_vehicle_t *ctx, hicar_vehicle_status_t *out);

/* Decode & dispatch a raw 24-byte little-endian UDP packet (unit-testable offline) */
int  hicar_vehicle_decode_udp_pkt(const uint8_t raw24[24], hicar_udp_pkt_t *out);
void hicar_vehicle_dispatch_udp_pkt(hicar_vehicle_t *ctx, const hicar_udp_pkt_t *pkt);

/* Parse & feed raw UDP :50432 datagrams (both 24B VWTP binary packets & "BT_HFP_CONNECTED:<MAC>" text) */
int  hicar_vehicle_parse_bt_hfp_event(const uint8_t *buf, size_t len, char out_mac[18]);
int  hicar_vehicle_feed_udp_raw(hicar_vehicle_t *ctx, const uint8_t *buf, size_t len);

/* Expand Touareg RAW2 (center x,y + inter-finger dist p1 + azimuth deg p2) into two finger coords */
void hicar_vehicle_expand_raw2(int rel_x, int rel_y, int16_t p1, int16_t p2,
                               int canvas_w, int canvas_h, float dist_scale,
                               int *x0, int *y0, int *x1, int *y1);
void hicar_vehicle_reset_raw2_track(void);

/* ---- Three-Way Coexistence Interlock (CarPlay + ICCOA + HiCar) ---- */

void     hicar_vehicle_set_carplay_active(hicar_vehicle_t *ctx, bool active);
void     hicar_vehicle_set_usb_apple_present(hicar_vehicle_t *ctx, bool present);
bool     hicar_vehicle_is_usb_apple_present(hicar_vehicle_t *ctx);
bool     hicar_vehicle_is_carplay_active(hicar_vehicle_t *ctx);

void     hicar_vehicle_set_iccoa_active(hicar_vehicle_t *ctx, bool active);
bool     hicar_vehicle_is_iccoa_active(hicar_vehicle_t *ctx);

/* Combined 0ms yield check (returns true if CarPlay OR ICCOA is active) */
bool     hicar_vehicle_should_yield(hicar_vehicle_t *ctx);
uint32_t hicar_vehicle_get_yield_mask(hicar_vehicle_t *ctx);
void     hicar_vehicle_invalidate_bridge_cache(hicar_vehicle_t *ctx);

/* ---- HUD /tmp/cluster_cp.state Writer ---- */

int      hicar_hud_map_operation(const char *operation, const char *fallback_title,
                                 uint32_t *out_iap_type, uint32_t *out_junction_type);
uint32_t hicar_hud_parse_distance_meters(const char *distance, const char *unit);
int      hicar_hud_format_state(const hicar_hud_nav_t *nav, char *out_buf, size_t cap);
int      hicar_hud_update_nav(hicar_vehicle_t *ctx, const hicar_hud_nav_t *nav);
int      hicar_hud_clear(hicar_vehicle_t *ctx);

void     hicar_vehicle_get_stats(hicar_vehicle_t *ctx, hicar_vehicle_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_VEHICLE_H */
