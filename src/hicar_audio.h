#ifndef HICAR_AUDIO_H
#define HICAR_AUDIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Huawei HiCar Audio Subsystem for VW Touareg CR7 (MH2p P2878 / QNX 6.6)
 *
 * Ported from v1.9.2 real-car proven P2878 audio engine with full isolation from touareg-iccoa:
 *   - Focus HTTP: 127.0.0.1:6036 (built-in VWHicarBridge AudioFocusServer, isolated from ICCOA
 *     6035) primary -> 127.0.0.1:6030 (VWTouaregPlus) emergency fallback ONLY when :6036 is
 *     unreachable or not_bound >= 12s. All v1.9.2 extended endpoints (/audio/force_release,
 *     /audio/hfp_yield, /audio/hfp_restore, TEL6/168) strictly target :6036 only.
 *     All /tmp flags use /tmp/hicar_* (QNX RAMFS flat-file safe).
 *   - FAAD2 2.11 dual-instance ADTS decoder + 4-bus fixed-point 48kHz stereo software mixer:
 *       music_bus / voice_bus / ring_bus / prompt_bus (+ optional 16kHz mono tel_bus).
 *   - Strict paired stereo media route {MPL8,167,ms_ent=9} -> {MPL6,156,ms_ent=3} (NEVER ANN8/112).
 *   - All v1.9.2 real-car self-healing watchdogs preserved:
 *       * Stuck conn=112 15s auto force_release via :6036 (/tmp/hicar_no_ann_heal escape hatch)
 *       * AHUB MS_ENT=0 2s periodic re-verify & 3-strike in-place focus self-heal
 *       * Stolen-ent honest telemetry (tracks veh_active_ent_conn without fighting user Radio/BT)
 *       * Session-scoped & late-arrival BT HFP yield/restore guard via :6036
 *       * Post-camera / focus-loss L1->L2 silence recovery watchdog (/tmp/hicar_no_audio_wd escape)
 *   - Huawei HiCar native extensions:
 *       * hicar_audio_feed_packet(ctx, bus_type, buf, len): auto-detects & unpacks all 4 HiCar
 *         downlink payload formats (Raw ADTS AAC / 12B hdr + ADTS AAC / 12B hdr + PCM /
 *         12B hdr + payload + 4B LE trailer bus ID, plus raw PCM fallback).
 *       * mic1 16kHz mono capture via /dev/snd/MIC6 (fallback MIC3): ducks background
 *         music_bus by -24dB (16/256 Q8) only while dedicated overlay audio is active,
 *         keeps prompt_bus at 0dB (256/256) and solo music_bus at ~-2dB (204/256) so
 *         XiaoYi assistant replies remain loud and clear, and emits timestamped (90kHz)
 *         PCM or AAC uplink frames via callback.
 */

#define HICAR_AUDIO_DEFAULT_DEV           "/dev/snd/MPL8"
#define HICAR_AUDIO_DEFAULT_CONN          167
#define HICAR_AUDIO_FOCUS_PORT_PRIMARY    6036
#define HICAR_AUDIO_FOCUS_PORT_FALLBACK   6030
#define HICAR_AUDIO_FORCE_DEV_PATH        "/tmp/hicar_force_audio_dev"
#define HICAR_AUDIO_USE_TEL6_FLAG_PATH    "/tmp/hicar_use_tel6"
#define HICAR_AUDIO_NO_SESS_HFP_PATH      "/tmp/hicar_no_session_hfp_yield"
#define HICAR_AUDIO_NO_ANN_HEAL_PATH      "/tmp/hicar_no_ann_heal"
#define HICAR_AUDIO_NO_SILENCE_WD_PATH    "/tmp/hicar_no_audio_wd"

#define HICAR_AUDIO_STUCK_ANN_CONN        112     /* CL_ANN_AMP_TTS_SDS */
#define HICAR_AUDIO_MS_ENT_RECHECK_MS     2000u   /* Periodic MS_ENT re-probe while deferred/mismatched */
#define HICAR_AUDIO_STUCK_ANN_HEAL_MS     15000u  /* Auto force-release stuck conn=112 after 15s block */
#define HICAR_AUDIO_MS_ENT_ZERO_HEAL_CHECKS 3u    /* 3 consecutive ms_ent==0 checks -> self-heal */
#define HICAR_AUDIO_SELF_HEAL_COOLDOWN_MS 15000u
#define HICAR_AUDIO_SELF_HEAL_MAX_TRIES   3u
#define HICAR_AUDIO_RELEASE_COOLDOWN_MS   400u
#define HICAR_AUDIO_TRANSIT_RETRY_MS      300u
#define HICAR_AUDIO_TRANSIT_MAX_RETRIES   3u
#define HICAR_AUDIO_NOT_BOUND_RETRY_MS    400u
#define HICAR_AUDIO_NOT_BOUND_FB_MS       12000u
#define HICAR_AUDIO_ALSA_FRAGS_MAX        12
#define HICAR_AUDIO_IDLE_PREPARE_MS       60u
#define HICAR_AUDIO_TEL_PROBE_RETRY_MS    3000u
#define HICAR_AUDIO_TEL_PROBE_MAX_TRIES   3u

/* Post-camera / focus-loss silence watchdog defaults (v1.9.2 proven) */
#define HICAR_AUDIO_WD_L1_SILENCE_MS      4000u
#define HICAR_AUDIO_WD_L1_PAUSE_GAP_MS    400u
#define HICAR_AUDIO_WD_L2_OBSERVE_MS      3500u
#define HICAR_AUDIO_WD_L2_COOLDOWN_MS     60000u
#define HICAR_AUDIO_WD_L2_MAX_ATTEMPTS    2u

#define HICAR_AUDIO_MIC_DEFAULT_DEV       "/dev/snd/MIC6"
#define HICAR_AUDIO_MIC_FALLBACK_DEV      "/dev/snd/MIC3"
#define HICAR_AUDIO_TEL_DEV               "/dev/snd/TEL6"
#define HICAR_AUDIO_TEL_CONN              168
#define HICAR_AUDIO_TEL_RATE              16000u
#define HICAR_AUDIO_TEL_CHANNELS          1u
#define HICAR_AUDIO_TEL_RING_CAP          4096u
#define HICAR_AUDIO_OUT_RATE              48000u
#define HICAR_AUDIO_OUT_CHANNELS          2u
#define HICAR_AUDIO_MIC_RATE              16000u
#define HICAR_AUDIO_MIC_CHANNELS          1u

/* Startup prebuffer thresholds (48kHz stereo frames; 48 frames = 1ms) */
#define HICAR_AUDIO_PREBUF_MUSIC_FRAMES      3840u   /* 80ms smooth startup prefill for wired music */
#define HICAR_AUDIO_PREBUF_MUSIC_WAIT_MS     85u
#define HICAR_AUDIO_PREBUF_CALL_FRAMES       2880u   /* 60ms prefill for wired call/ring/TTS packets */
#define HICAR_AUDIO_PREBUF_CALL_WAIT_MS      65u
/* Wireless 5GHz Wi-Fi startup jitter cushion (strictly inactive when wireless_mode == false) */
#define HICAR_AUDIO_PREBUF_WL_MUSIC_FRAMES   5760u   /* 120ms wireless startup prefill for music */
#define HICAR_AUDIO_PREBUF_WL_MUSIC_WAIT_MS  125u
#define HICAR_AUDIO_PREBUF_WL_CALL_FRAMES    3840u   /* 80ms wireless prefill for call/ring/TTS */
#define HICAR_AUDIO_PREBUF_WL_CALL_WAIT_MS   85u

/* Anti-drift watermark parameters (in 48kHz stereo frames; 48 frames = 1ms) */
#define HICAR_AUDIO_TARGET_WM_FRAMES      3840u   /* 80ms target */
#define HICAR_AUDIO_HIGH_WM_FRAMES        7680u   /* 160ms -> smooth 1-frame micro-trim */
#define HICAR_AUDIO_HARD_MAX_FRAMES       14400u  /* 300ms -> snap back to 80ms target */
#define HICAR_AUDIO_RING_CAP_FRAMES       16384u  /* 341ms stereo ring capacity per bus */

/* Music ducking & full-duplex gains in Q8 fixed-point (256 = 1.0x = 0dB) */
#define HICAR_AUDIO_GAIN_FULL_Q8          256
#define HICAR_AUDIO_GAIN_CALL_OV_Q8       204     /* ~ -2 dB call voice headroom */
#define HICAR_AUDIO_GAIN_CALL_RING_Q8     230     /* ~ -1 dB incoming ringtone */
#define HICAR_AUDIO_GAIN_CALL_PROMPT_Q8   128     /* -6 dB soft prompt during active call / mic1 */
#define HICAR_AUDIO_GAIN_DUCK_Q8          64      /* 0.25x (-12 dB) during nav TTS / prompts */
#define HICAR_AUDIO_GAIN_MIC_MUSIC_DUCK_Q8 16     /* 16/256 (-24.08 dB) music_bus AEC ducking during mic1 */
#define HICAR_AUDIO_MIC_DUCK_MUTE         (-1)    /* Pass in config.mic_duck_q8 to force hard 0 mute */

/* Data-driven call routing windows (ms) & thresholds */
#define HICAR_AUDIO_CALL_DUPLEX_HOLD_MS   500u
#define HICAR_AUDIO_CALL_HFP_NO_PCM_MS    350u
#define HICAR_AUDIO_CALL_TEL_IDLE_MS      600u
#define HICAR_AUDIO_CALL_TEL_MIN_FRAMES   3u

/* HiCar downlink logical bus selector for hicar_audio_feed_packet() */
typedef enum {
    HICAR_AUDIO_BUS_AUTO   = -1, /* Auto-route from 4B trailer bus (8=MUSIC, 0=split_bus) else MUSIC */
    HICAR_AUDIO_BUS_MUSIC  = 0,  /* music_bus (HiCar bus 8 / media playback) */
    HICAR_AUDIO_BUS_PROMPT = 1,  /* prompt_bus (HiCar bus 0 / nav TTS / Xiaoyi; ducks music -12dB) */
    HICAR_AUDIO_BUS_VOICE  = 2,  /* voice_bus (call voice, full-duplex) */
    HICAR_AUDIO_BUS_RING   = 3   /* ring_bus (incoming call ringtone) */
} hicar_audio_bus_t;

/* Detected HiCar downlink packet framing format */
typedef enum {
    HICAR_AUDIO_PKT_UNKNOWN           = 0,
    HICAR_AUDIO_PKT_RAW_ADTS          = 1, /* Bare ADTS AAC frame(s) */
    HICAR_AUDIO_PKT_HDR12_ADTS        = 2, /* 12B HiCar header + ADTS AAC (+ optional <=16B trailer) */
    HICAR_AUDIO_PKT_HDR12_PCM         = 3, /* 12B HiCar header + PCM (+ optional <=16B trailer) */
    HICAR_AUDIO_PKT_HDR12_TRAILER_BUS = 4, /* 12B header (00 01..03 01 !=0) + payload + 4B LE bus trailer */
    HICAR_AUDIO_PKT_RAW_PCM           = 5  /* Raw PCM fallback */
} hicar_audio_pkt_kind_t;

/* Unpacked HiCar downlink packet descriptor */
typedef struct {
    hicar_audio_pkt_kind_t kind;
    bool                   is_aac;          /* true = ADTS AAC, false = PCM */
    const uint8_t         *payload;         /* pointer into caller's buf */
    size_t                 payload_len;     /* stripped payload byte length */
    bool                   has_trailer_bus; /* true if 4B LE trailer bus was present */
    uint32_t               trailer_bus_raw; /* raw 32-bit LE bus ID (e.g. 8, 0, 4096) */
    int                    normalized_bus;  /* (1000+raw)&0xFFF - 1000 -> 0..63, or -1 if unknown */
} hicar_audio_unpacked_t;

/* Data-driven 3-mode call audio route state */
typedef enum {
    HICAR_CALL_ROUTE_NONE         = 0,
    HICAR_CALL_ROUTE_USB_DUPLEX   = 1, /* Mode A: USB full-duplex call on MPL8/167 + MIC6 */
    HICAR_CALL_ROUTE_HFP_YIELD    = 2, /* Mode B: Pure BT HFP yield (pause ALSA, keep ent=167) */
    HICAR_CALL_ROUTE_TEL6_168     = 3, /* Mode C: /dev/snd/TEL6 (conn=168) 16kHz 1ch HW AEC */
    HICAR_CALL_ROUTE_HFP_CONFLICT = 4  /* Mode C blocked by conn=104 */
} hicar_call_route_mode_t;

/* Stream identifiers (mirrors 4-bus mixer semantics) */
typedef enum {
    HICAR_AUDIO_STREAM_IP_CALL      = 1,
    HICAR_AUDIO_STREAM_MODEM_CALL   = 2,
    HICAR_AUDIO_STREAM_AI_ASSISTANT = 3,
    HICAR_AUDIO_STREAM_RING         = 4,
    HICAR_AUDIO_STREAM_NOTIFICATION = 5,
    HICAR_AUDIO_STREAM_TTS          = 6,
    HICAR_AUDIO_STREAM_SYSTEM       = 7,
    HICAR_AUDIO_STREAM_MICROPHONE   = 9,
    HICAR_AUDIO_STREAM_CAST_MUSIC   = 16
} hicar_audio_stream_type_t;

/* mic1 uplink output format */
typedef enum {
    HICAR_MIC_FMT_PCM = 0, /* 16kHz 1ch S16_LE PCM (DMSDP ParaAudio codec=1) */
    HICAR_MIC_FMT_AAC = 1  /* ADTS AAC frame (DMSDP ParaAudio codec=0, requires AAC encoder hook) */
} hicar_mic_format_t;

/* Post-camera / focus-loss silence watchdog action */
typedef enum {
    HICAR_AUDIO_WD_NONE     = 0,
    HICAR_AUDIO_WD_L1_PAUSE = 1, /* Caller should emit media PAUSE */
    HICAR_AUDIO_WD_L1_PLAY  = 2, /* Caller should emit media PLAY after 400ms */
    HICAR_AUDIO_WD_L2_RESET = 3  /* Caller should soft-reset audio/session */
} hicar_audio_wd_action_t;

typedef void (*hicar_audio_mic_cb_t)(void *user, const uint8_t *pcm_s16le, size_t len_bytes);
typedef void (*hicar_audio_mic_frame_cb_t)(void *user,
                                           hicar_mic_format_t fmt,
                                           const uint8_t *data,
                                           size_t len_bytes,
                                           uint32_t ts_90khz);
/* Optional external AAC encoder hook for mic1 HICAR_MIC_FMT_AAC mode:
 * returns encoded ADTS byte count (>0), 0 if buffering, or <0 on error. */
typedef int  (*hicar_audio_aac_encode_fn)(void *user,
                                          const int16_t *pcm_16k_mono,
                                          size_t num_samples,
                                          uint8_t *out_adts,
                                          size_t out_cap);
typedef void (*hicar_audio_wd_cb_t)(void *user, hicar_audio_wd_action_t action);

typedef struct {
    const char *playback_dev;   /* NULL or "auto" -> paired with dsi_conn_id (default /dev/snd/MPL8) */
    int         dsi_conn_id;    /* <=0 -> auto paired fallback 167(MPL8)->156(MPL6) (no ANN8!) */
    const char *mic_dev;        /* NULL -> /dev/snd/MIC6 (fallback /dev/snd/MIC3) */
    int         start_worker;   /* 1 = spawn QNX ALSA worker thread, 0 = manual mixer_pull only (host tests) */
    int         mic_duck_q8;    /* 0 -> default 16 (-24dB); 1..64 custom Q8; HICAR_AUDIO_MIC_DUCK_MUTE (-1) -> hard mute (0) */
    const char *force_dev_path; /* NULL -> "/tmp/hicar_force_audio_dev" */
} hicar_audio_config_t;

typedef struct {
    const char *dev;
    int         conn;
    int         expected_ms_ent_src; /* 9=MPL8, 3=MPL6, -1=N/A */
} hicar_audio_route_pair_t;

typedef struct {
    uint64_t aac_frames_decoded;
    uint64_t aac_decode_errors;
    uint64_t music_frames_in;
    uint64_t overlay_frames_in;
    uint64_t mixed_frames_out;
    uint64_t ducked_frames;
    uint64_t clipped_samples;
    uint64_t drift_trims;
    uint64_t ring_drops;
    uint64_t pcm_bytes_written;
    uint64_t underruns;
    uint64_t write_errors;
    uint64_t gated_drops;
    uint64_t call_yield_drops;
    uint64_t tel_pcm_bytes_written;
    uint64_t call_voice_rx_pkts;
    uint64_t call_first_rx_ms;
    uint64_t call_first_nz_ms;
    int      call_first_nz_peak;
    uint64_t tel_probe_reqs;
    uint64_t tel_probe_ok;
    uint64_t tel_hfp_yield_reqs;
    uint64_t tel_hfp_yield_ok;
    uint64_t tel_hfp_restores;
    uint64_t ms_ent_heals;
    uint64_t stuck_ann_heals;
    uint64_t tel_first_wr_ms;
    uint64_t mic_bytes_captured;
    uint64_t mic_frames_emitted;
    uint64_t mic_starts;
    uint64_t mic_reuses;
    /* HiCar downlink packet framing breakdown */
    uint64_t pkt_raw_adts;
    uint64_t pkt_hdr12_adts;
    uint64_t pkt_hdr12_pcm;
    uint64_t pkt_trailer_bus;
    uint64_t pkt_raw_pcm;
    size_t   music_buffered_frames;
    size_t   overlay_buffered_frames;
    size_t   voice_buffered_frames;
    size_t   ring_buffered_frames;
    size_t   prompt_buffered_frames;
    size_t   tel_buffered_samples;
    int      aac_sample_rate;
    int      aac_channels;
    int      focus_want;
    int      focus_held;
    int      focus_port;
    int      active_conn;
    int      veh_active_conn;
    int      veh_active_ent_conn;
    int      ms_ent_src;
    int      ms_ent_verify_pending;
    int      user_muted;
    int      last_peak_abs;
    int      last_tel_peak_abs;
    int      phone_call_active;
    int      call_session_active;
    int      call_route_mode;
    int      tel_focus_held;
    int      tel_hfp_yielded;
    int      session_hfp_yielded;
    int      session_hfp_armed;
    int      tel_alsa_ready;
    int      mic_active;
    int      mic_duck_q8;
    int      overlay_ducking_active;
    int      alsa_ready;
    uint64_t last_focus_release_ms;
    uint64_t next_focus_retry_ms;
    char     dev_name[64];
} hicar_audio_stats_t;

/* Read-only silence telemetry snapshot for L1->L2 post-camera/focus-loss watchdog */
typedef struct {
    int      focus_want;
    int      focus_held;
    int      muted;                  /* user_muted (active=8) || software mute || volume == 0 */
    int      phone_call_active;
    int      mic_active;
    int      overlay_active;         /* overlay_hint_mask != 0 || overlay bus used > 0 */
    int      active_conn;
    int      recent_peak;            /* most recent music PCM peak abs (0..32767) */
    uint64_t music_aac_rx_count;     /* ADTS frames received & decoded */
    uint64_t music_frames_in;        /* total music frames pushed (ADTS + PCM) */
    uint64_t music_non_zero_frames;  /* count of music pushes with peak > 0 */
    uint64_t music_non_zero_ms;      /* monotonic ms of last non-zero music frame */
    uint64_t last_music_rx_ms;       /* monotonic ms of last music push */
    uint32_t wd_l2_consecutive;      /* cross-session consecutive L2 recovery count */
    uint64_t wd_last_l2_ms;          /* monotonic ms of last L2 recovery trigger */
    char     dev_name[64];
} hicar_audio_silence_telemetry_t;

/* Parsed :6030 / :6036 /audio/focus HTTP response */
typedef struct {
    bool ok_confirmed;
    bool is_transient;
    bool is_paused;
    bool not_bound;
    bool user_muted;
    bool late_confirmed;
    int  err_code;
    int  active_conn;
    int  ent_conn;
    int  confirmed_conn;
} hicar_audio_focus_resp_info_t;

/* Optional injectable focus HTTP/clock/sleep & AHUB MS_ENT hooks (deterministic host unit tests) */
typedef int      (*hicar_audio_http_get_fn)(void *user, int port, const char *path,
                                            char *out_body, size_t body_cap, int timeout_ms);
typedef uint64_t (*hicar_audio_now_ms_fn)(void *user);
typedef void     (*hicar_audio_sleep_ms_fn)(void *user, uint32_t ms);
typedef int      (*hicar_audio_read_ms_ent_fn)(void *user, int *out_src, int *out_dst);

typedef struct {
    hicar_audio_http_get_fn http_get;
    hicar_audio_now_ms_fn   now_ms;
    hicar_audio_sleep_ms_fn sleep_ms;
    void                   *user;
} hicar_audio_focus_hooks_t;

typedef struct hicar_audio hicar_audio_t;

/* Lifecycle */
hicar_audio_t *hicar_audio_create(const hicar_audio_config_t *cfg);
void           hicar_audio_destroy(hicar_audio_t *ctx);

/* ---- HiCar Downlink Packet Auto-Unpacker & Feeder (4 Framing Formats) ---- */

/* Pure packet inspector/unpacker (unit-testable without audio context):
 * Detects in priority order:
 *   1. 12B hdr + payload + 4B LE bus trailer (buf[0]==0, buf[1] in 1..3, buf[2]==1, buf[3]!=0)
 *   2. 12B hdr + ADTS AAC (buf[0]==0, buf[1] in 1..3, BE16 len == ADTS frame len, trailer <= 16B)
 *   3. Bare ADTS AAC (0xFF 0xFx sync, valid sr_idx<=12, hdr<=frame_len<=len)
 *   4. 12B hdr + PCM (buf[0]==0, buf[1] in 1..3, even BE16 len, trailer <= 16B)
 *   5. Raw PCM fallback
 * Returns 0 on success, -1 on invalid/empty packet. */
int  hicar_audio_unpack_packet(const uint8_t *buf, size_t len, hicar_audio_unpacked_t *out);

/* Primary HiCar audio intake: auto-unpacks any of the 4 HiCar downlink payload formats and
 * feeds FAAD2 / 4-bus 48kHz stereo software mixer.
 *   bus_type: HICAR_AUDIO_BUS_AUTO (-1) | MUSIC (0) | PROMPT (1) | VOICE (2) | RING (3).
 * Returns decoded/pushed frames (>=0) or <0 on error. */
int  hicar_audio_feed_packet(hicar_audio_t *ctx, int bus_type, const uint8_t *buf, size_t len);

/* Extended intake allowing per-packet PCM format override & returning unpacked metadata. */
int  hicar_audio_feed_packet_ex(hicar_audio_t *ctx, int bus_type,
                                int pcm_rate, int pcm_channels, bool pcm_big_endian,
                                const uint8_t *buf, size_t len,
                                hicar_audio_unpacked_t *out_info);

/* Configure default PCM parameters per logical bus (default 48000Hz 2ch S16_LE). */
void hicar_audio_set_pcm_format(hicar_audio_t *ctx, hicar_audio_bus_t bus,
                                int sample_rate, int channels, bool big_endian);

/* Configure target bus for HiCar split-audio bus=0 packets (default HICAR_AUDIO_BUS_PROMPT). */
void hicar_audio_set_split_bus(hicar_audio_t *ctx, hicar_audio_bus_t target_bus);

/* Direct ADTS / PCM push helpers */
int  hicar_audio_feed_adts(hicar_audio_t *ctx, const uint8_t *adts_frame, size_t len);
int  hicar_audio_push_media_pcm(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type,
                                int sample_rate, int channels,
                                const int16_t *pcm, size_t num_frames);
int  hicar_audio_push_media_adts(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type,
                                 const uint8_t *adts_frame, size_t len);

/* Notify explicit stream start/stop (ducking hold & call voice state) */
void hicar_audio_set_stream_state(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type, bool playing);

/* Pull mixed 48kHz stereo S16_LE PCM (num_frames * 2 int16_t) */
size_t hicar_audio_mixer_pull(hicar_audio_t *ctx, int16_t *out_stereo, size_t num_frames);
size_t hicar_audio_calc_pull_frames(size_t avail, bool timed_out);
size_t hicar_audio_calc_prebuf_frames(bool is_call_or_overlay);
size_t hicar_audio_calc_prebuf_frames_ex(bool is_call_or_overlay, bool wireless);
size_t hicar_audio_calc_burst_frames(size_t avail, bool is_low_lat);
size_t hicar_audio_tel_pull(hicar_audio_t *ctx, int16_t *out_mono, size_t max_samples);

/* Optional wireless startup jitter cushion (default false -> 100% unchanged wired behavior) */
void   hicar_audio_set_wireless_mode(hicar_audio_t *ctx, bool wireless);
bool   hicar_audio_is_wireless_mode(const hicar_audio_t *ctx);

/* Flush audio rings & reset FAAD2 decoders */
void hicar_audio_flush(hicar_audio_t *ctx);

/* QNX DSI focus control (:6030 -> :6036 fallback) */
void hicar_audio_focus_begin(hicar_audio_t *ctx);
void hicar_audio_focus_end(hicar_audio_t *ctx);
void hicar_audio_focus_reacquire(hicar_audio_t *ctx, int cur_active_ent_conn);
void hicar_audio_reset_primary_route(hicar_audio_t *ctx);
int  hicar_audio_get_active_conn(const hicar_audio_t *ctx);
void hicar_audio_release_sync(hicar_audio_t *ctx);

/* Data-driven call routing, BT HFP yield/restore & live vehicle DSI sync */
bool hicar_audio_is_hfp_conn(int conn);
void hicar_audio_set_user_muted(hicar_audio_t *ctx, bool muted);
void hicar_audio_on_vehicle_active_conn(hicar_audio_t *ctx, int active_conn);
void hicar_audio_on_vehicle_audio_state(hicar_audio_t *ctx, int active_conn, int active_ent_conn);
void hicar_audio_set_call_session_active(hicar_audio_t *ctx, bool active);
void hicar_audio_on_call_connected(hicar_audio_t *ctx);
void hicar_audio_on_call_ended(hicar_audio_t *ctx);
void hicar_audio_session_hfp_yield(hicar_audio_t *ctx);
void hicar_audio_session_hfp_restore(hicar_audio_t *ctx);
void hicar_audio_set_use_tel6(hicar_audio_t *ctx, bool enable);
void hicar_audio_tick(hicar_audio_t *ctx, uint64_t now_ms);

void hicar_audio_set_phone_call_active(hicar_audio_t *ctx, bool active);
bool hicar_audio_is_phone_call_active(const hicar_audio_t *ctx);

/* ---- mic1 16kHz Mono Uplink Capture (Local -24dB Music Ducking + PCM/AAC Callback) ---- */

/* Start HiCar mic1 capture (16kHz mono on MIC6/MIC3). Automatically ducks music_bus by -24dB
 * (16/256 Q8) for acoustic echo suppression and delivers PCM or AAC frames with 90kHz timestamps. */
int  hicar_audio_mic1_start(hicar_audio_t *ctx, hicar_mic_format_t fmt,
                            hicar_audio_mic_frame_cb_t on_frame, void *user);
void hicar_audio_mic1_stop(hicar_audio_t *ctx);
void hicar_audio_mic_set_aac_encoder(hicar_audio_t *ctx, hicar_audio_aac_encode_fn fn, void *user);
/* Host-test / loopback PCM injection into mic1 uplink pipeline (16kHz mono S16_LE). */
int  hicar_audio_mic_inject_pcm(hicar_audio_t *ctx, const int16_t *pcm_16k_mono, size_t num_samples);

/* Generic raw PCM MIC capture (backward-compatible) */
int  hicar_audio_mic_start(hicar_audio_t *ctx, int sample_rate, int channels,
                           hicar_audio_mic_cb_t on_mic_pcm, void *user);
void hicar_audio_mic_stop(hicar_audio_t *ctx);
bool hicar_audio_is_mic_active(const hicar_audio_t *ctx);
void hicar_audio_set_mic_duck_q8(hicar_audio_t *ctx, int duck_q8);

/* Master volume (0..100) & mute */
void hicar_audio_set_volume(hicar_audio_t *ctx, int vol_0_100);
void hicar_audio_set_mute(hicar_audio_t *ctx, bool mute);

/* Telemetry & Post-Camera / Focus-Loss Silence Watchdog */
void hicar_audio_get_stats(hicar_audio_t *ctx, hicar_audio_stats_t *out);
void hicar_audio_get_silence_telemetry(hicar_audio_t *ctx, hicar_audio_silence_telemetry_t *out);
void hicar_audio_clear_recent_peak(hicar_audio_t *ctx);
void hicar_audio_wd_record_l2(hicar_audio_t *ctx, uint64_t now_ms);
void hicar_audio_wd_reset_l2_failures(hicar_audio_t *ctx);
void hicar_audio_silence_wd_set_cb(hicar_audio_t *ctx, hicar_audio_wd_cb_t cb, void *user);
void hicar_audio_silence_wd_set_disable_path(hicar_audio_t *ctx, const char *path);
void hicar_audio_silence_wd_reset(hicar_audio_t *ctx);
/* Evaluate post-camera / focus-loss L1->L2 silence recovery state machine (call at >= 5Hz). */
hicar_audio_wd_action_t hicar_audio_silence_wd_tick(hicar_audio_t *ctx, uint64_t now_ms,
                                                    bool music_playing, bool foreground_ok);

/* Strict paired stereo media fallback route table: {MPL8,167,9} -> {MPL6,156,3} */
const hicar_audio_route_pair_t *hicar_audio_get_fallback_routes(size_t *out_count);
const char *hicar_audio_dev_for_conn(int dsi_conn_id);
int         hicar_audio_conn_for_dev(const char *dev_name);

/* Parse :6030 / :6036 /audio/focus HTTP response */
int  hicar_audio_check_focus_resp(int http_code, const char *resp, bool *out_user_muted);
void hicar_audio_parse_focus_resp(int http_code, const char *resp, int req_conn,
                                  hicar_audio_focus_resp_info_t *out);

/* Host unit-test helpers for deterministic DSI focus / cooldown / TEL6 / MS_ENT / watchdog testing */
void hicar_audio_set_focus_hooks(hicar_audio_t *ctx, const hicar_audio_focus_hooks_t *hooks);
void hicar_audio_set_ms_ent_hook(hicar_audio_t *ctx, hicar_audio_read_ms_ent_fn fn, void *user);
void hicar_audio_drive_focus_begin_sync(hicar_audio_t *ctx);
void hicar_audio_drive_focus_end_sync(hicar_audio_t *ctx);
void hicar_audio_drive_tel_probe_sync(hicar_audio_t *ctx);
void hicar_audio_drive_tel_release_sync(hicar_audio_t *ctx);
void hicar_audio_drive_session_hfp_yield_sync(hicar_audio_t *ctx);
void hicar_audio_drive_hfp_restore_sync(hicar_audio_t *ctx);
void hicar_audio_drive_ms_ent_refresh_sync(hicar_audio_t *ctx);
void hicar_audio_drive_self_heal_sync(hicar_audio_t *ctx);
void hicar_audio_set_no_ann_heal_path(hicar_audio_t *ctx, const char *path);
void hicar_audio_set_test_focus_state(hicar_audio_t *ctx, int focus_held, int user_muted);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_AUDIO_H */
