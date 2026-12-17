#ifndef HICAR_NVDEC_H
#define HICAR_NVDEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Tegra K1 NvMedia + NvParser + QNX Screen 60fps Hardware H.264 Decoder & Renderer
 * Adapted from v1.9.2 real-car proven P2878 pipeline for VW Touareg CR7 (MH2p P2878).
 *
 * Verified P2878 real-car invariants preserved verbatim:
 *   - Primary mode: OEM [16, 59] Displayable "59" via screen_manage_window("How are you gentlemen?")
 *     BEFORE screen_create_window_buffers(4, 1672x748, RGBX8888).
 *     In HICAR_RENDER_NATIVE59 mode, displaymanager exclusively owns cid=59 visibility.
 *   - Fallback mode: Legacy cid=37 front overlay via VWTouaregPlus :6030 /display/show.
 *   - Hardware YV12 sibling surfaces (usage=0x480, clamp(dpb+7, 9, 16)) + 2-slot FIFO
 *     + dedicated async VIC render_thread (true VDE || VIC parallelism, 4Hz static keepalive).
 *   - Default target stream: 1664x736@60fps (16px aligned; AR diff vs 1672x748 < 3% -> 1:1 full).
 *   - Zero-artifact HiSight H.264 intake:
 *       hicar_nvdec_feed_h264(ctx, nal, len, pts_us)
 *         * Accepts Annex-B frame/AU or bare single NAL (auto-prepends 00 00 00 01).
 *         * Automatic SPS(7)/PPS(8) caching & auto-prepend before IDR(5).
 *         * IDR fast-sync gate: drops orphan pre-IDR P-slices after claim/reset to eliminate artifacts.
 *         * Automatic 6B H.264 AUD (00 00 00 01 09 F0) zero-latency flush after each VCL access unit.
 *   - Built-in 800ms VIEW_RECT(0) anti-flicker debounce + 4000ms cold-start grace period.
 *   - Non-__QNX__ (Windows/Linux host test): full SPS/PPS/IDR/AUD/debounce simulation & telemetry.
 */

#define HICAR_CENTER_WIN_X                 240
#define HICAR_CENTER_WIN_Y                 80
#define HICAR_CENTER_WIN_W                 1672
#define HICAR_CENTER_WIN_H                 748
#define HICAR_CID_NATIVE_CARLIFE           59
#define HICAR_CID_LEGACY_OVERLAY           37

#define HICAR_NVDEC_DEFAULT_STREAM_W       1664
#define HICAR_NVDEC_DEFAULT_STREAM_H       736
#define HICAR_NVDEC_DEFAULT_FPS            60
#define HICAR_NVDEC_MAX_SPS_LEN            256u
#define HICAR_NVDEC_MAX_PPS_LEN            256u
#define HICAR_NVDEC_VIEW_HIDE_DEBOUNCE_MS  800u
#define HICAR_NVDEC_COLD_START_GRACE_MS    4000u

typedef enum {
    HICAR_FILL_LETTER  = 0, /* Preserve aspect ratio, centered (fills 1:1 if within 3% AR diff) */
    HICAR_FILL_STRETCH = 1  /* Fill canvas edge-to-edge */
} hicar_fill_mode_t;

typedef enum {
    HICAR_RENDER_NATIVE59 = 0, /* OEM [16, 59] transparent hole */
    HICAR_RENDER_LEGACY37 = 1  /* Legacy cid=37 overlay via :6030 /display/show */
} hicar_render_mode_t;

/* Result codes for hicar_nvdec_on_view_rect() */
typedef enum {
    HICAR_VIEW_EVT_UNCHANGED    = 0, /* No effective foreground/background transition */
    HICAR_VIEW_EVT_VISIBLE      = 1, /* Became visible (or cancelled pending hide debounce) */
    HICAR_VIEW_EVT_HIDE_PENDING = 2, /* Debouncing VIEW_RECT(0) in native59 (800ms) */
    HICAR_VIEW_EVT_OCCLUDED     = 3  /* Immediately occluded (legacy37 or debounce disabled) */
} hicar_view_evt_t;

typedef struct {
    int                 win_x;               /* default 240 */
    int                 win_y;               /* default 80 */
    int                 win_w;               /* default 1672 */
    int                 win_h;               /* default 748 */
    int                 crop_bottom;         /* default 0 */
    int                 cid;                 /* 0 -> auto (59 for NATIVE59, 37 for LEGACY37) */
    int                 target_fps;          /* default 60 */
    hicar_fill_mode_t   fill_mode;           /* default HICAR_FILL_LETTER */
    hicar_render_mode_t render_mode;         /* default HICAR_RENDER_NATIVE59 */
    int                 disable_idr_sync;    /* 0 (default) = enforce IDR sync after claim/reset */
    int                 disable_auto_aud;    /* 0 (default) = auto 6B AUD flush in feed_h264 */
    uint32_t            view_hide_debounce_ms; /* 0 -> default 800ms */
    uint32_t            cold_start_grace_ms;   /* 0 -> default 4000ms */
} hicar_nvdec_config_t;

typedef struct {
    uint64_t stream_calls;
    uint64_t bytes_fed;
    uint64_t aud_flushes;
    uint64_t sps_updates;
    uint64_t pps_updates;
    uint64_t sps_pps_injects;
    uint64_t idr_frames;
    uint64_t pre_idr_drops;
    uint64_t frames_decoded;
    uint64_t frames_displayed;
    uint64_t frames_dropped;
    uint64_t blit_errors;
    uint64_t last_pts_us;
    size_t   cached_sps_len;
    size_t   cached_pps_len;
    int      awaiting_idr;
    int      dec_w;
    int      dec_h;
    int      win_x;
    int      win_y;
    int      win_w;
    int      win_h;
    int      crop_bottom;
    int      hidden;
    int      claimed;
    int      cid;
    int      native_carlife;
    int      view_occluded;
    int      view_hide_pending;
    uint64_t view_hide_cancelled;
    int      obs_valid;
    int      obs_vis;
    int      obs_x;
    int      obs_y;
    int      obs_w;
    int      obs_h;
} hicar_nvdec_stats_t;

typedef struct hicar_nvdec hicar_nvdec_t;

/* Create / destroy decoder context (NULL cfg uses verified P2878 1672x748@60fps cid=59 defaults) */
hicar_nvdec_t *hicar_nvdec_create(const hicar_nvdec_config_t *cfg);
void           hicar_nvdec_destroy(hicar_nvdec_t *ctx);

/* Claim / release hardware display & Tegra K1 VDE/VIC pipeline */
int  hicar_nvdec_claim(hicar_nvdec_t *ctx);
void hicar_nvdec_release(hicar_nvdec_t *ctx);
void hicar_nvdec_emergency_restore(hicar_nvdec_t *ctx);

/* Hot-switch between OEM [16,59] native mode and legacy cid=37 overlay */
int  hicar_nvdec_switch_mode(hicar_nvdec_t *ctx, int cid, hicar_render_mode_t mode);

/* Primary HiCar H.264 intake API:
 *   - Accepts complete Annex-B AU/NAL or bare single NAL (auto-adds 00 00 00 01 if missing).
 *   - Caches SPS(7)/PPS(8), gates orphan pre-IDR P-slices until first IDR(5), auto-prepends
 *     cached SPS+PPS before IDR when absent, and appends 6B H.264 AUD low-latency flush.
 *   - Returns 0 on success (including buffered CSD / dropped pre-IDR slice), <0 on error. */
int  hicar_nvdec_feed_h264(hicar_nvdec_t *ctx, const uint8_t *nal, size_t len, uint64_t pts_us);

/* Re-arm IDR fast-sync gate (e.g. after RTP sequence loss or video stream restart) */
void hicar_nvdec_require_idr_sync(hicar_nvdec_t *ctx);
bool hicar_nvdec_is_awaiting_idr(const hicar_nvdec_t *ctx);

/* Low-level zero-buffering streaming Annex-B feed (directly passes through to NvParser) */
int  hicar_nvdec_feed_stream(hicar_nvdec_t *ctx, const uint8_t *data, size_t len);
static inline int hicar_nvdec_feed_bytes(hicar_nvdec_t *ctx, const uint8_t *data, size_t len) {
    return hicar_nvdec_feed_stream(ctx, data, len);
}

/* Inject standard 6-byte H.264 AUD (00 00 00 01 09 F0) to flush NvParser immediately */
int  hicar_nvdec_flush_aud(hicar_nvdec_t *ctx);

/* Re-inject cached SPS/PPS into NvParser (e.g. after packet loss or decoder recovery) */
int  hicar_nvdec_reinject_sps_pps(hicar_nvdec_t *ctx);

/* Query cached SPS/PPS bytes (returns length copied, or 0 if not yet cached) */
size_t hicar_nvdec_get_cached_sps(const hicar_nvdec_t *ctx, uint8_t *out, size_t cap);
size_t hicar_nvdec_get_cached_pps(const hicar_nvdec_t *ctx, uint8_t *out, size_t cap);

/* 800ms VIEW_RECT(0) anti-flicker debounce & 4s cold-start grace state machine */
int  hicar_nvdec_on_view_rect(hicar_nvdec_t *ctx, int view_state, int w, int h, uint64_t now_ms);
bool hicar_nvdec_poll_view_debounce(hicar_nvdec_t *ctx, uint64_t now_ms);
bool hicar_nvdec_is_view_occluded(const hicar_nvdec_t *ctx);
bool hicar_nvdec_is_view_hide_pending(const hicar_nvdec_t *ctx);
void hicar_nvdec_set_view_debounce_ms(hicar_nvdec_t *ctx, uint32_t debounce_ms);
void hicar_nvdec_set_cold_start_grace_ms(hicar_nvdec_t *ctx, uint32_t grace_ms);

/* Periodic tick (no-op fast path when async render_thread is active) */
void hicar_nvdec_tick(hicar_nvdec_t *ctx);

/* Thread-safe live controls */
void hicar_nvdec_set_hidden(hicar_nvdec_t *ctx, int hidden);
int  hicar_nvdec_is_hidden(const hicar_nvdec_t *ctx);
void hicar_nvdec_set_crop_bottom(hicar_nvdec_t *ctx, int crop_px);
void hicar_nvdec_set_fill_mode(hicar_nvdec_t *ctx, hicar_fill_mode_t fill);
void hicar_nvdec_set_target_fps(hicar_nvdec_t *ctx, int fps);
bool hicar_nvdec_get_dst_rect(const hicar_nvdec_t *ctx, int *x, int *y, int *w, int *h);
void hicar_nvdec_get_stats(const hicar_nvdec_t *ctx, hicar_nvdec_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_NVDEC_H */
