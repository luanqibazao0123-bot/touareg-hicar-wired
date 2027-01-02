/**
 * @file hicar_dmsdp.h
 * @brief Huawei Wired HiCar DMSDP (Business 20) Control, Device Records,
 *        speaker1 Downlink Audio & mic1 Uplink Audio Protocol Module.
 *
 * Strictly conforms to docs/HICAR_WIRE_SPEC.md Section 4 & Section 6 (Pitfalls 11-15):
 *   - Business 20 entry port 0x7F short frame (NO flag / flagValLen) + CRC-16/ARC LE.
 *   - Control channel 3-byte frame header (0x00 plaintext -> 0xAB + IV16 + AES-128-CTR
 *     128-bit BE counter; plaintext 200 OK MUST be sent BEFORE switching to 0xAB).
 *   - '$' binary device records:
 *       * module=3 type=-1: DeviceInfo (101, 1664x736@60fps, dpi=260, codecs=1,
 *         2003="00040A04", 5002=true) & ServiceReq (104) -> display1 (4001=1.625),
 *         speaker1 (2102 MultiAudioBusCap="true", MultiAudioBusPolicy="8:4096:1"),
 *         mic1 (16kHz mono PCM, reversed codec enum).
 *       * module=5 type=-1: EA(101) || EA(hisightRtspPort) callback.
 *       * module=4: audio focus events (1..5, 14, 15, 16, 57) + Car->Phone focus notify.
 *       * module=1: confirmed events 503 (navFocus), 504 (callState), 505 (voiceState);
 *         unknown module=1 types are logged and silently ignored (zero fabrication).
 *   - speaker1 downlink audio: ServiceType=3 in text, client_port=P--1, TCP/UDP + '#'
 *     control-channel fallback, SSRC / 4B LE trailer bus routing -> hicar_audio_feed_packet().
 *   - mic1 uplink audio: reversed codec enum (ParaAudio/2102: 1=PCM,0=AAC vs OPTIONS:
 *     0=PCM,1=AAC), SSRC=0x044C, 12B PCM fragmentation header -> hicar_audio_mic1_start/stop().
 */
#ifndef HICAR_DMSDP_H
#define HICAR_DMSDP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hicar_audio.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Protocol Constants (docs/HICAR_WIRE_SPEC.md Section 4 & Appendix A)
 * ============================================================================ */

#define HICAR_DMSDP_BIZ20_SOF          0x7Fu
#define HICAR_DMSDP_FLAG_PLAIN         0x00u
#define HICAR_DMSDP_FLAG_ENC           0xABu
#define HICAR_DMSDP_REC_MAGIC          0x24u /* '$' */
#define HICAR_DMSDP_CTRL_AUDIO_MAGIC   0x23u /* '#' */

#define HICAR_DMSDP_MOD_APP            1u
#define HICAR_DMSDP_MOD_DEVICE         3u
#define HICAR_DMSDP_MOD_AUDIO_FOCUS    4u
#define HICAR_DMSDP_MOD_DISPLAY        5u

#define HICAR_DMSDP_CMD_DEVICE_INFO    101u
#define HICAR_DMSDP_CMD_SERVICE_INFO   102u
#define HICAR_DMSDP_CMD_SERVICE_STATUS 103u
#define HICAR_DMSDP_CMD_SERVICE_REQ    104u
#define HICAR_DMSDP_CMD_DISCONNECT     105u

#define HICAR_DMSDP_SVC_MIC            2u
#define HICAR_DMSDP_SVC_SPEAKER_DATA   3u    /* Control text SETUP/200 MUST use 3 */
#define HICAR_DMSDP_SVC_SPEAKER_DECL   4u    /* cmd=102 ServiceInfo uses 4 */
#define HICAR_DMSDP_SVC_DISPLAY        8u

#define HICAR_DMSDP_MIC_SSRC           0x0000044Cu
#define HICAR_DMSDP_MIC_PT_PCM         0u
#define HICAR_DMSDP_MIC_PT_AAC         96u
#define HICAR_DMSDP_MIC_PCM_FRAG_MAX   1024u
#define HICAR_DMSDP_MIC_PCM_BLOCK_MAX  4096u
#define HICAR_DMSDP_MIC_SEALED_MAX     1500u

#define HICAR_DMSDP_DEFAULT_KA_TIMEOUT_MS 10000u
#define HICAR_DMSDP_UDP_KA_MIN_TIMEOUT_MS 20000u
#define HICAR_DMSDP_UDP_KA_EXT_TIMEOUT_MS 45000u
#define HICAR_DMSDP_SPK_NO_CONNECT_MS     5000u
#define HICAR_DMSDP_TCP_MIN_HICAR_MAJOR   15

/* ============================================================================
 * Events, Callbacks, Configuration & Telemetry
 * ============================================================================ */

typedef struct hicar_dmsdp_audio_focus_evt {
    int  focus_type;     /* 1=gain, 2=transient, 3=duck, 4=exclusive, 5=abandon, 57=abandon_all */
    int  usage;          /* Android usage (1=media, 12=nav, 2/3=call, 6=ring, etc.; -1 if none) */
    int  content_type;   /* -1 if absent */
    bool is_multi_bus;   /* true if delivered via type 14/16 JSON */
} hicar_dmsdp_audio_focus_evt_t;

typedef void (*hicar_dmsdp_hisight_port_cb_t)(void *user, const char *phone_ip, uint16_t rtsp_port);
typedef void (*hicar_dmsdp_audio_focus_cb_t)(void *user, const hicar_dmsdp_audio_focus_evt_t *evt);
typedef void (*hicar_dmsdp_nav_focus_cb_t)(void *user, bool active, const char *nav_pkg);
typedef void (*hicar_dmsdp_call_state_cb_t)(void *user, int call_state);
typedef void (*hicar_dmsdp_voice_state_cb_t)(void *user, int voice_state);
typedef void (*hicar_dmsdp_disconnect_cb_t)(void *user, int reason);
typedef void (*hicar_dmsdp_state_cb_t)(void *user, bool encrypted_ready, const char *phone_ip);

typedef struct hicar_dmsdp_config {
    char           device_id_hex[65];   /* 64-char uppercase hex ASCII deviceId */
    char           device_name[64];     /* default "VW Touareg" */
    char           bt_mac[24];          /* e.g. "02:4F:48:43:00:01" */
    char           model_id[16];        /* default "00040A04" */
    char           bind_ip[32];         /* e.g. "192.168.66.150" or "127.0.0.1" */
    uint16_t       video_w;             /* default 1664 */
    uint16_t       video_h;             /* default 736 */
    uint16_t       screen_w;            /* default 1664 */
    uint16_t       screen_h;            /* default 736 */
    uint16_t       dpi;                 /* default 260 */
    uint8_t        fps;                 /* default 60 */
    uint8_t        codecs;              /* default 1 (H.264) */
    bool           support_mic;         /* default true -> DeviceInfo "5002": true */
    bool           multi_audio_bus;     /* default true -> speaker1 2102 MultiAudioBusCap */
    bool           speaker_pcm_mode;    /* default false (AAC recommended) */
    bool           prefer_tcp_audio;    /* default true (HiCar >=15 TCP, auto UDP fallback) */
    bool           enable_udp_ka;       /* default true */
    uint32_t       keepalive_timeout_ms;/* 0 -> 10000ms (TCP) / >=20000ms (UDP KA) */
    uint32_t       spk_no_connect_ms;   /* 0 -> 5000ms (ACCEPTED_NO_CONNECT / CONTROL_INSTEAD) */
    uint8_t        session_key[16];     /* 16B AES-128-CTR key from HiChain */

    hicar_audio_t *audio;               /* optional audio engine for speaker1 & mic1 */

    hicar_dmsdp_hisight_port_cb_t on_hisight_port;
    hicar_dmsdp_audio_focus_cb_t  on_audio_focus;
    hicar_dmsdp_nav_focus_cb_t    on_nav_focus;
    hicar_dmsdp_call_state_cb_t   on_call_state;
    hicar_dmsdp_voice_state_cb_t  on_voice_state;
    hicar_dmsdp_disconnect_cb_t   on_disconnect;
    hicar_dmsdp_state_cb_t        on_state;
    void                         *user;
} hicar_dmsdp_config_t;

typedef struct hicar_dmsdp_stats {
    bool     running;
    bool     encrypted;
    bool     local_info_sent;
    bool     speaker_active;
    bool     speaker_is_tcp;
    bool     speaker_udp_fallback;
    bool     mic_active;
    uint16_t biz20_port;
    uint16_t ctrl_port;
    uint16_t speaker_port;
    uint16_t mic_port;
    uint16_t hisight_rtsp_port;
    uint16_t udp_ka_port;
    int      phone_hicar_major;
    uint64_t ctrl_rx_frames;
    uint64_t ctrl_tx_frames;
    uint64_t speaker_rx_pkts;
    uint64_t rtcp_dropped;
    uint64_t ctrl_audio_pkts;
    uint64_t ctrl_audio_groups;
    uint64_t spk_setup_200_rx;
    uint64_t mic_tx_frames;
    uint64_t mic_tx_bytes;
    uint64_t audio_focus_evts;
    uint64_t app_evts_503;
    uint64_t app_evts_504;
    uint64_t app_evts_505;
    uint64_t udp_ka_sent;
    uint64_t udp_ka_rx;
    char     phone_ip[32];
} hicar_dmsdp_stats_t;

typedef struct hicar_dmsdp hicar_dmsdp_t;

/* ============================================================================
 * Lifecycle & Session Control API
 * ============================================================================ */

void           hicar_dmsdp_config_init_defaults(hicar_dmsdp_config_t *cfg);
hicar_dmsdp_t *hicar_dmsdp_create(const hicar_dmsdp_config_t *cfg);
void           hicar_dmsdp_destroy(hicar_dmsdp_t *ctx);

int         hicar_dmsdp_set_session_key(hicar_dmsdp_t *ctx, const uint8_t key[16]);
int         hicar_dmsdp_set_bind_ip(hicar_dmsdp_t *ctx, const char *bind_ip);
const char *hicar_dmsdp_get_bind_ip(const hicar_dmsdp_t *ctx);
int         hicar_dmsdp_set_identity(hicar_dmsdp_t *ctx,
                                     const char *device_id_hex,
                                     const char *bt_mac);
void        hicar_dmsdp_set_phone_version(hicar_dmsdp_t *ctx, int phone_hicar_major);
int         hicar_dmsdp_start(hicar_dmsdp_t *ctx, uint16_t *out_biz20_port);
void        hicar_dmsdp_stop(hicar_dmsdp_t *ctx);

/* Car -> Phone audio focus notification (module=4, type=1|-1|-2|-3, data=deviceId64) */
int  hicar_dmsdp_send_audio_focus(hicar_dmsdp_t *ctx, int focus_type);

/* Data-driven v1.9.2 callState (0=idle, 1=ring, 2=active) -> hicar_audio routing helper.
 * NEVER triggers manual_phone_call_yield (hicar_audio_set_phone_call_active(true)) which
 * would mute ringtone & USB full-duplex calls and block :6036/audio/hfp_yield?mode=call. */
void hicar_dmsdp_apply_call_state_to_audio(hicar_audio_t *audio, int call_state);

/* Direct mic1 uplink frame push (also hooked automatically via hicar_audio_mic1_start) */
int  hicar_dmsdp_mic_push_frame(hicar_dmsdp_t *ctx, hicar_mic_format_t fmt,
                                const uint8_t *data, size_t len, uint32_t ts_90khz);

/* Queries */
void     hicar_dmsdp_get_stats(const hicar_dmsdp_t *ctx, hicar_dmsdp_stats_t *out);
bool     hicar_dmsdp_is_encrypted(const hicar_dmsdp_t *ctx);
uint16_t hicar_dmsdp_get_biz20_port(const hicar_dmsdp_t *ctx);
uint16_t hicar_dmsdp_get_ctrl_port(const hicar_dmsdp_t *ctx);
uint16_t hicar_dmsdp_get_speaker_port(const hicar_dmsdp_t *ctx);
uint16_t hicar_dmsdp_get_mic_port(const hicar_dmsdp_t *ctx);

/* ============================================================================
 * Pure Wire Codec / Crypto / Builder Helpers (Unit-Testable Offline)
 * ============================================================================ */

/* Business 20 0x7F short frame (NO flag/flagValLen) + CRC-16/ARC LE */
int hicar_dmsdp_encode_biz20_frame(uint32_t module, const uint8_t *payload, size_t payload_len,
                                   uint8_t *out, size_t cap);
int hicar_dmsdp_decode_biz20_frame(const uint8_t *buf, size_t len,
                                   uint32_t *out_module,
                                   const uint8_t **out_payload, size_t *out_payload_len,
                                   size_t *out_consumed);
int hicar_dmsdp_build_biz20_port_reply(uint16_t ctrl_port, uint8_t out21[21]);

/* 128-bit BE AES-128-CTR & 3B (0x00 / 0xAB) DMSDP framing */
int hicar_dmsdp_ctr_crypt(const uint8_t key[16], const uint8_t iv[16],
                          const uint8_t *in, uint8_t *out, size_t len);
int hicar_dmsdp_frame_encode_plain(const uint8_t *plain, size_t plain_len,
                                   uint8_t *out, size_t cap);
int hicar_dmsdp_frame_encode_enc(const uint8_t key[16], const uint8_t iv_opt[16],
                                 const uint8_t *plain, size_t plain_len,
                                 uint8_t *out, size_t cap);
int hicar_dmsdp_frame_decode(const uint8_t *buf, size_t len,
                             bool expect_enc, const uint8_t key[16],
                             uint8_t *out_plain, size_t out_cap,
                             size_t *out_plain_len, uint8_t *out_flag,
                             size_t *out_consumed);

/* Control-channel text validation (OpenHC DmsdpMessage.looksLikeText) */
bool hicar_dmsdp_looks_like_text(const uint8_t *buf, size_t len);

/* UDP Keepalive 35B datagram codec (0xAB | BE16(32) | IV16 | CTR(16B)) */
int hicar_dmsdp_udp_ka_encode(const uint8_t key[16], const uint8_t iv_opt[16],
                              bool extended, uint8_t out35[35]);
int hicar_dmsdp_udp_ka_decode(const uint8_t key[16], const uint8_t *dgram, size_t len,
                              bool *out_extended);

/* Multi-framing speaker1 UDP/TCP audio depacketizers (0xAB/0x01/0x00/BE32/BE16/$ch/bare IV16+cipher) */
int hicar_dmsdp_unpack_udp_audio(const uint8_t key[16], const uint8_t *dgram, size_t len,
                                 uint8_t *out_rtp, size_t out_cap, size_t *out_rtp_len);
int hicar_dmsdp_unpack_tcp_audio(const uint8_t key[16], const uint8_t *buf, size_t len,
                                 uint8_t *out_rtp, size_t out_cap, size_t *out_rtp_len,
                                 size_t *out_consumed);

/* '$' binary device records: '$' | BE32(module) | BE32(type) | BE16(len) | data */
int hicar_dmsdp_encode_record(uint32_t module, int32_t type,
                              const uint8_t *data, size_t data_len,
                              uint8_t *out, size_t cap);
int hicar_dmsdp_decode_record(const uint8_t *buf, size_t len,
                              uint32_t *out_module, int32_t *out_type,
                              const uint8_t **out_data, size_t *out_data_len);

/* Deterministic JSON builders matching OpenHC / HiPlay verified templates */
int hicar_dmsdp_build_device_info_json(const hicar_dmsdp_config_t *cfg, const char *remote_ip,
                                       char *out, size_t cap);
int hicar_dmsdp_build_service_info_json(const hicar_dmsdp_config_t *cfg, uint32_t svc_type,
                                        char *out, size_t cap);

/* Reversed mic1 / speaker1 Codec helpers (ParaAudio/2102: 1=PCM,0=AAC vs OPTIONS/SETUP: 0=PCM,1=AAC) */
hicar_mic_format_t hicar_dmsdp_mic_codec_from_para(int para_codec, int sample_rate,
                                                   int channels, int bits);
int                hicar_dmsdp_options_codec_flag(hicar_mic_format_t fmt);

/* mic1 RTP + 0xAB packetizer (SSRC=0x044C, 12B PCM frag header, M=1 on last frag) */
typedef int (*hicar_dmsdp_frame_emit_fn)(void *user, const uint8_t *frame, size_t frame_len);

int hicar_dmsdp_mic_packetize_pcm(const uint8_t key[16], const uint8_t iv_opt[16],
                                  uint16_t *io_seq, uint32_t ts_90khz,
                                  const uint8_t *pcm, size_t pcm_len,
                                  hicar_dmsdp_frame_emit_fn emit_fn, void *user);
int hicar_dmsdp_mic_packetize_aac(const uint8_t key[16], const uint8_t iv_opt[16],
                                  uint16_t *io_seq, uint32_t ts_90khz,
                                  const uint8_t *adts, size_t adts_len,
                                  uint8_t *out_frame, size_t out_cap);

/* VehicleControl (module=1 type=508) strict allowlist mapper -> :6001 /ac?k=...&v=...
 * Returns >0 (path length) on allowed climate/seat/wheel-heat command,
 * -2 when blocked by hard safety policy (window/sunroof/door/lock/trunk/boot),
 * -1 on malformed or unsupported JSON. */
int hicar_dmsdp_veh_ctrl_build_ac_path(const char *json, size_t len,
                                       char *out_path, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_DMSDP_H */
