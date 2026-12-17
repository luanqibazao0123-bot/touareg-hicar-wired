/**
 * @file hicar_hisight.h
 * @brief Huawei Wired HiCar HiSight TCP RTSP Control, Encrypted Video Stream
 *        (RTP/PES/AES-128-CTR -> H.264 Annex-B) & UIBC Reverse Control Module.
 *
 * Strictly conforms to docs/HICAR_WIRE_SPEC.md Section 5 & Section 6 (Pitfalls 16-20):
 *   - Head unit initiates ALL 3 TCP connections as client in strict order:
 *       1) RTSP control (BE32 length + plaintext ANNOUNCE -> 200 OK -> AES-128-CTR)
 *       2) Video stream (server_port)
 *       3) UIBC control (remotectl_port)
 *       4) Send RTSP PLAY (client_port=-1) ONLY after Video & UIBC are connected.
 *   - Non-standard RTSP handling:
 *       * Date: yyyy-MM-dd HH:mm:ss AM/PM EEE
 *       * Case-insensitive headers + underscore/dot header names (his_heartbeat)
 *       * Cseq: on 200 OK / OPTIONS, CSeq: on ANNOUNCE / SETUP / PLAY / TEARDOWN
 *       * Always declare his_uibc_capability in GET_PARAMETER response
 *       * Always reply 200 OK to unknown SET_PARAMETER (never drop session)
 *   - Non-standard Video depacketizer:
 *       * RTP PT=96, sequence wraparound at 64999 -> 0 (NOT 65535)
 *       * RTP X=1 extension length in BYTES (NOT 32-bit words!)
 *       * Plaintext PES (0x84, flags&0x80 PTS; if flags&1 && hdrData>0 verify 0x8E
 *         and esOffset = 15 + hdrData, NOT 9 + hdrData) + IV16 + AES-128-CTR(Annex-B)
 *       * Sequence jump -> PES header resync (never fatal disconnect)
 *       * H.264 SPS actual decoder width/height tracking for UIBC coordinates
 *   - UIBC Reverse Control (0x00 | cat | BE16(totalLen) | IV16 | CTR(0xFF*6 || body)):
 *       * Full-snapshot multi-touch semantics: UP (1) strictly enforces N == 1!
 *       * 12B key payload (KEY_DOWN=3, KEY_UP=4), basic key whitelist & anti-stuck release.
 */
#ifndef HICAR_HISIGHT_H
#define HICAR_HISIGHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hicar_nvdec.h"
#include "hicar_cluster_shm.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Protocol Constants (docs/HICAR_WIRE_SPEC.md Section 5 & Appendix A)
 * ============================================================================ */

#define HICAR_HISIGHT_RTSP_MAX_FRAME    65000u
#define HICAR_HISIGHT_VIDEO_MAX_PKT     (10u * 1024u * 1024u)
#define HICAR_HISIGHT_VIDEO_PT          96u
#define HICAR_HISIGHT_VIDEO_SEQ_MAX     64999u  /* 64999 -> 0 non-standard wrap! */
#define HICAR_HISIGHT_PES_FLAG0         0x84u
#define HICAR_HISIGHT_PES_EXT_MAGIC     0x8Eu

#define HICAR_UIBC_CAT_GENERIC          0u
#define HICAR_UIBC_CAT_VENDOR           2u
#define HICAR_UIBC_ACT_TOUCH_DOWN       0u
#define HICAR_UIBC_ACT_TOUCH_UP         1u      /* MUST have count == 1! */
#define HICAR_UIBC_ACT_TOUCH_MOVE       2u
#define HICAR_UIBC_ACT_KEY_DOWN         3u
#define HICAR_UIBC_ACT_KEY_UP           4u
#define HICAR_UIBC_MAX_POINTS           10u
#define HICAR_UIBC_MAX_TEXT_BYTES       472u

/* Common Android KeyEvent codes for HiCar UIBC */
#define HICAR_ANDROID_KEY_HOME          3u
#define HICAR_ANDROID_KEY_BACK          4u
#define HICAR_ANDROID_KEY_CALL          5u
#define HICAR_ANDROID_KEY_ENDCALL       6u
#define HICAR_ANDROID_KEY_DPAD_UP       19u
#define HICAR_ANDROID_KEY_DPAD_DOWN     20u
#define HICAR_ANDROID_KEY_DPAD_LEFT     21u
#define HICAR_ANDROID_KEY_DPAD_RIGHT    22u
#define HICAR_ANDROID_KEY_DPAD_CENTER   23u
#define HICAR_ANDROID_KEY_VOL_UP        24u
#define HICAR_ANDROID_KEY_VOL_DOWN      25u
#define HICAR_ANDROID_KEY_PLAY_PAUSE    85u
#define HICAR_ANDROID_KEY_MEDIA_STOP    86u
#define HICAR_ANDROID_KEY_MEDIA_NEXT    87u
#define HICAR_ANDROID_KEY_MEDIA_PREV    88u
#define HICAR_ANDROID_KEY_MEDIA_REWIND  89u
#define HICAR_ANDROID_KEY_MEDIA_FF      90u
#define HICAR_ANDROID_KEY_MEDIA_PLAY    126u
#define HICAR_ANDROID_KEY_MEDIA_PAUSE   127u
#define HICAR_ANDROID_KEY_VOICE_ASSIST  231u

/* ============================================================================
 * Structures, Callbacks & Configuration
 * ============================================================================ */

typedef struct hicar_uibc_point {
    uint8_t  id;  /* 0..31 */
    uint16_t x;   /* 0..decoder_w-1 */
    uint16_t y;   /* 0..decoder_h-1 */
} hicar_uibc_point_t;

typedef void (*hicar_hisight_video_frame_cb_t)(void *user, const uint8_t *annexb,
                                               size_t len, uint64_t pts_us);
typedef void (*hicar_hisight_video_size_cb_t)(void *user, uint16_t width, uint16_t height);
typedef void (*hicar_hisight_state_cb_t)(void *user, bool streaming, bool uibc_ready);

typedef struct hicar_hisight_config {
    uint16_t video_w;                /* default 1664 */
    uint16_t video_h;                /* default 736 */
    uint16_t screen_w;               /* default 1664 */
    uint16_t screen_h;               /* default 736 */
    uint16_t dpi;                    /* default 260 */
    uint8_t  fps;                    /* default 60 */
    uint8_t  codecs;                 /* default 1 (H.264) */
    uint8_t  session_key[16];        /* 16B AES-128-CTR session key */

    hicar_nvdec_t       *nvdec;       /* optional hardware/sim H.264 decoder */
    hicar_cluster_shm_t *cluster_shm; /* optional Display 4 cluster SHM bypass */

    hicar_hisight_video_frame_cb_t on_video_frame;
    hicar_hisight_video_size_cb_t  on_video_size;
    hicar_hisight_state_cb_t       on_state;
    void                          *user;
} hicar_hisight_config_t;

typedef struct hicar_hisight_stats {
    bool     running;
    bool     rtsp_encrypted;
    bool     video_connected;
    bool     uibc_connected;
    bool     streaming;
    bool     paused;
    bool     uibc_touch_allowed;
    bool     uibc_key_allowed;
    bool     uibc_ext_keys_allowed;
    uint16_t rtsp_port;
    uint16_t video_port;
    uint16_t uibc_port;
    uint16_t decoder_w;
    uint16_t decoder_h;
    uint64_t rtsp_rx_msgs;
    uint64_t rtsp_tx_msgs;
    uint64_t rtp_pkts_rx;
    uint64_t video_frames_out;
    uint64_t video_bytes_out;
    uint64_t seq_wraps_64999;
    uint64_t seq_jumps;
    uint64_t resync_drops;
    uint64_t uibc_touch_tx;
    uint64_t uibc_key_tx;
    uint64_t uibc_text_tx;
    char     phone_ip[32];
} hicar_hisight_stats_t;

typedef struct hicar_hisight hicar_hisight_t;

/* ============================================================================
 * Lifecycle, Streaming & UIBC Control API
 * ============================================================================ */

void             hicar_hisight_config_init_defaults(hicar_hisight_config_t *cfg);
hicar_hisight_t *hicar_hisight_create(const hicar_hisight_config_t *cfg);
void             hicar_hisight_destroy(hicar_hisight_t *ctx);

int  hicar_hisight_set_session_key(hicar_hisight_t *ctx, const uint8_t key[16]);

/* Start client session: connects RTSP -> negotiates -> connects Video -> UIBC -> PLAY */
int  hicar_hisight_start(hicar_hisight_t *ctx, const char *phone_ip, uint16_t rtsp_port);

/* Graceful shutdown: releases active UIBC touches/keys, sends TEARDOWN, closes sockets */
void hicar_hisight_stop(hicar_hisight_t *ctx);

/* Pause/resume video feeding to NVDEC & Cluster SHM (used for CarPlay/ICCOA 0ms yield) */
void hicar_hisight_set_paused(hicar_hisight_t *ctx, bool paused);
bool hicar_hisight_is_paused(const hicar_hisight_t *ctx);

/* UIBC reverse control senders */
int  hicar_hisight_send_touch(hicar_hisight_t *ctx, uint8_t action,
                              const hicar_uibc_point_t *points, size_t count);
int  hicar_hisight_send_key(hicar_hisight_t *ctx, uint8_t action,
                            uint16_t keycode, uint32_t meta_state);
int  hicar_hisight_send_key_click(hicar_hisight_t *ctx, uint16_t keycode);
int  hicar_hisight_send_text(hicar_hisight_t *ctx, const char *utf8_text);
void hicar_hisight_uibc_release_all(hicar_hisight_t *ctx);

/* Coordinate mapping from car display canvas to actual H.264 decoder output space */
void hicar_hisight_map_touch_xy(const hicar_hisight_t *ctx,
                                int src_x, int src_y, int src_w, int src_h,
                                uint16_t *out_x, uint16_t *out_y);

void hicar_hisight_get_stats(const hicar_hisight_t *ctx, hicar_hisight_stats_t *out);
void hicar_hisight_get_decoder_size(const hicar_hisight_t *ctx, uint16_t *out_w, uint16_t *out_h);

/* ============================================================================
 * QNX /tmp Flat Bridge Flag Lifecycle (VWHicarBridge.jar [16,59] & Touch INTERCEPT)
 * Strictly QNX /tmp RAMFS safe: flat files only, ZERO subdirs, ZERO rename/symlink.
 * ============================================================================ */

#define HICAR_BRIDGE_FLAG_NATIVE59_ENABLE "/tmp/hicar_native59_enable"
#define HICAR_BRIDGE_FLAG_PROBE_INTERCEPT "/tmp/hicar_probe_intercept"
#define HICAR_BRIDGE_FLAG_REQUIRE_HB      "/tmp/hicar_require_hb"
#define HICAR_BRIDGE_FLAG_PROBE_QUIET     "/tmp/hicar_probe_quiet"
#define HICAR_BRIDGE_FLAG_VIDEO_ACTIVE    "/tmp/hicar_video_active"

typedef struct hicar_bridge_flag_paths {
    const char *native59_enable;
    const char *probe_intercept;
    const char *require_hb;
    const char *probe_quiet;
    const char *video_active;
} hicar_bridge_flag_paths_t;

void hicar_bridge_flags_init_defaults(hicar_bridge_flag_paths_t *paths);
void hicar_bridge_flags_activate(const hicar_bridge_flag_paths_t *paths, uint32_t now_sec);
void hicar_bridge_flags_heartbeat(const hicar_bridge_flag_paths_t *paths, uint32_t now_sec);
void hicar_bridge_flags_deactivate(const hicar_bridge_flag_paths_t *paths);

/* ============================================================================
 * Pure Offline-Testable Codec, Depacketizer & UIBC Encoder API
 * ============================================================================ */

/* Non-RFC HiSight Date: yyyy-MM-dd HH:mm:ss AM/PM EEE */
int hicar_hisight_format_date(char *out, size_t cap);

/* RTSP BE32 framing (plain & AES-128-CTR encrypted) */
int hicar_hisight_rtsp_encode(bool encrypted, const uint8_t key[16], const uint8_t iv_opt[16],
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *out, size_t cap);
int hicar_hisight_rtsp_decode(const uint8_t *buf, size_t len,
                              bool encrypted, const uint8_t key[16],
                              uint8_t *out_plain, size_t out_cap,
                              size_t *out_plain_len, size_t *out_consumed);

/* Standalone stateful Video RTP/PES/AES-128-CTR depacketizer (unit-testable offline) */
typedef struct hicar_hisight_vdep {
    uint8_t   session_key[16];
    bool      has_last_seq;
    uint16_t  last_seq;
    bool      has_ssrc;
    uint32_t  ssrc;
    uint32_t  cur_rtp_ts;
    bool      resyncing;

    uint8_t  *pes_buf;
    size_t    pes_cap;
    size_t    pes_len;

    uint64_t  rtp_pkts;
    uint64_t  frames_out;
    uint64_t  seq_wraps_64999;
    uint64_t  seq_jumps;
    uint64_t  resync_drops;
} hicar_hisight_vdep_t;

int  hicar_hisight_vdep_init(hicar_hisight_vdep_t *vd, const uint8_t session_key[16]);
void hicar_hisight_vdep_free(hicar_hisight_vdep_t *vd);
void hicar_hisight_vdep_reset(hicar_hisight_vdep_t *vd);

/* Feed one complete RTP packet (without the outer BE32 length prefix).
 * Returns:
 *   1 if a complete decrypted Annex-B H.264 access unit was written to out_es (*out_es_len, *out_pts_us),
 *   0 if buffered/dropped cleanly (more RTP packets needed or resyncing),
 *  <0 on fatal invalid args/overflow. */
int  hicar_hisight_vdep_feed_rtp(hicar_hisight_vdep_t *vd,
                                 const uint8_t *rtp, size_t rtp_len,
                                 uint8_t *out_es, size_t out_cap,
                                 size_t *out_es_len, uint64_t *out_pts_us);

/* UIBC pure body & encrypted packet encoders */
bool hicar_uibc_is_basic_keycode(uint16_t keycode);
int  hicar_uibc_encode_touch_body(uint8_t action, const hicar_uibc_point_t *points, size_t count,
                                  uint8_t *out, size_t cap);
int  hicar_uibc_encode_key_body(uint8_t action, uint16_t keycode, uint32_t meta_state,
                                uint8_t out12[12]);
int  hicar_uibc_encode_text_body(const char *utf8_text, uint8_t *out, size_t cap);
int  hicar_uibc_seal_packet(const uint8_t key[16], const uint8_t iv_opt[16],
                            uint8_t category, const uint8_t *body, size_t body_len,
                            uint8_t *out, size_t cap);
int  hicar_uibc_unseal_packet(const uint8_t key[16], const uint8_t *pkt, size_t pkt_len,
                              uint8_t *out_cat, uint8_t *out_body, size_t out_cap,
                              size_t *out_body_len);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_HISIGHT_H */
