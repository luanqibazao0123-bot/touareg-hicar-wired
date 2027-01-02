/**
 * @file hicar_common.h
 * @brief Global definitions, cross-platform endian helpers, thread-safe logger,
 *        error codes, protocol constants, and configuration for touareg-hicar.
 *
 * Target: QNX 6.6.0 ARMv7 softfp (VW Touareg CR7 MH2p P2878) & Windows host tests (C11).
 * Coexistence guarantee:
 *   All ports, /tmp flags, PID/log files, and persist paths are strictly isolated
 *   from touareg-iccoa (50431 / 6035 / /tmp/iccoa_* / /mnt/persist_new/vw_iccoa)
 *   and OEM CarPlay (/tmp/cl_status).
 */
#ifndef HICAR_COMMON_H
#define HICAR_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Compiler & Utility Macros
 * ============================================================================ */

#if defined(__clang__) || defined(__GNUC__)
#define HICAR_PRINTF_FMT(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#define HICAR_UNUSED __attribute__((unused))
#else
#define HICAR_PRINTF_FMT(fmt_idx, arg_idx)
#define HICAR_UNUSED
#endif

#define HICAR_MIN(a, b) (((a) < (b)) ? (a) : (b))
#define HICAR_MAX(a, b) (((a) > (b)) ? (a) : (b))
#define HICAR_ARRAY_LEN(arr) (sizeof(arr) / sizeof((arr)[0]))

/* ============================================================================
 * Cross-Platform Big-Endian / Little-Endian Unaligned-Safe Helpers
 * ============================================================================ */

static inline uint16_t hicar_rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t hicar_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline uint64_t hicar_rd_be64(const uint8_t *p) {
    return ((uint64_t)hicar_rd_be32(p) << 32) | (uint64_t)hicar_rd_be32(p + 4);
}

static inline void hicar_wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void hicar_wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8)  & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void hicar_wr_be64(uint8_t *p, uint64_t v) {
    hicar_wr_be32(p, (uint32_t)(v >> 32));
    hicar_wr_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint16_t hicar_rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t hicar_rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t hicar_rd_le64(const uint8_t *p) {
    return (uint64_t)hicar_rd_le32(p) | ((uint64_t)hicar_rd_le32(p + 4) << 32);
}

static inline void hicar_wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void hicar_wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void hicar_wr_le64(uint8_t *p, uint64_t v) {
    hicar_wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    hicar_wr_le32(p + 4, (uint32_t)(v >> 32));
}

static inline double hicar_rd_f64_le(const uint8_t *p) {
    uint64_t u = hicar_rd_le64(p);
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline void hicar_wr_f64_le(uint8_t *p, double d) {
    uint64_t u = 0;
    memcpy(&u, &d, sizeof(u));
    hicar_wr_le64(p, u);
}

static inline float hicar_rd_f32_le(const uint8_t *p) {
    uint32_t u = hicar_rd_le32(p);
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static inline void hicar_wr_f32_le(uint8_t *p, float f) {
    uint32_t u = 0;
    memcpy(&u, &f, sizeof(u));
    hicar_wr_le32(p, u);
}

#define HICAR_BE16_READ(p)     hicar_rd_be16((const uint8_t *)(p))
#define HICAR_BE32_READ(p)     hicar_rd_be32((const uint8_t *)(p))
#define HICAR_BE64_READ(p)     hicar_rd_be64((const uint8_t *)(p))
#define HICAR_BE16_WRITE(p, v) hicar_wr_be16((uint8_t *)(p), (uint16_t)(v))
#define HICAR_BE32_WRITE(p, v) hicar_wr_be32((uint8_t *)(p), (uint32_t)(v))
#define HICAR_BE64_WRITE(p, v) hicar_wr_be64((uint8_t *)(p), (uint64_t)(v))
#define HICAR_LE16_READ(p)     hicar_rd_le16((const uint8_t *)(p))
#define HICAR_LE32_READ(p)     hicar_rd_le32((const uint8_t *)(p))
#define HICAR_LE64_READ(p)     hicar_rd_le64((const uint8_t *)(p))
#define HICAR_LE16_WRITE(p, v) hicar_wr_le16((uint8_t *)(p), (uint16_t)(v))
#define HICAR_LE32_WRITE(p, v) hicar_wr_le32((uint8_t *)(p), (uint32_t)(v))
#define HICAR_LE64_WRITE(p, v) hicar_wr_le64((uint8_t *)(p), (uint64_t)(v))

/* ============================================================================
 * Error Codes
 * ============================================================================ */

typedef enum hicar_err {
    HICAR_OK                    =  0,
    HICAR_ERR_INVAL             = -1,
    HICAR_ERR_NOMEM             = -2,
    HICAR_ERR_OVERFLOW          = -3,
    HICAR_ERR_CRC               = -4,
    HICAR_ERR_PROTO             = -5,
    HICAR_ERR_CRYPTO            = -6,
    HICAR_ERR_AUTH_NEED_PIN     = -7,
    HICAR_ERR_AUTH_FAILED       = -8,
    HICAR_ERR_IO                = -10,
    HICAR_ERR_NOT_FOUND         = -11,
    HICAR_ERR_TIMEOUT           = -12,
    HICAR_ERR_AGAIN             = -13,
    HICAR_ERR_UNSUPPORTED       = -14,
    HICAR_ERR_USB_UNPLUGGED     = -15
} hicar_err_t;

const char *hicar_err_str(int err);

/* ============================================================================
 * Global Protocol & P2878 Hardware Constants (Zero Conflict with ICCOA/CarPlay)
 * ============================================================================ */

/* P2878 15-inch screen optimal 16-aligned 60fps HiCar parameters:
 *   1664x736 @ dpi=220 -> logical width = 1664 / (220/160) = 1210vp (> 840vp)
 *   hits HarmonyOS "lg" widescreen card layout with crisper/denser icons than dpi=260,
 *   while matching [16,59] 1672x748 AR (<3%). Override via /mnt/persist_new/vw_hicar/video.conf. */
#define HICAR_DEFAULT_VIDEO_W       1664u
#define HICAR_DEFAULT_VIDEO_H       736u
#define HICAR_DEFAULT_DPI           220u
#define HICAR_DEFAULT_FPS           60u

/* Daemon release version */
#define HICAR_DAEMON_VERSION        "2.0.14"
#define HICAR_VERSION               HICAR_DAEMON_VERSION
#define HICAR_VERSION_STR           HICAR_DAEMON_VERSION

/* Optional local climate/vehicle-control backend (VWVoiceClimate.jar on loopback :6001) */
#define HICAR_CLIMATE_HTTP_PORT           6001u
#define HICAR_FLAG_VEH_CTRL_PROBE_REPLY   "/tmp/hicar_veh_ctrl_probe_reply"
#define HICAR_FLAG_ENABLE_VEH_CTRL        "/tmp/hicar_enable_veh_ctrl"

/* Default fixed wireless pairing PIN (no random screen popup; paired phones auto-pass via STS) */
#define HICAR_DEFAULT_WIRELESS_PIN  "123456"

/* QNX 6.6 isolated paths (STRICT QNX /tmp RAMFS rule: ZERO subdirs, ZERO rename()/mv/ln!) */
#define HICAR_DEFAULT_PERSIST_DIR   "/mnt/persist_new/vw_hicar"
#define HICAR_DEFAULT_LOG_PATH      "/tmp/hicar_debug.log"
#define HICAR_DEFAULT_PID_PATH      "/tmp/hicar_daemon.pid"
#define HICAR_FLAG_VIDEO_ACTIVE     "/tmp/hicar_video_active"
#define HICAR_FLAG_NATIVE59_ENABLE  "/tmp/hicar_native59_enable"
#define HICAR_FLAG_INTERCEPT        "/tmp/hicar_probe_intercept"
#define HICAR_FLAG_REQUIRE_HB       "/tmp/hicar_require_hb"
#define HICAR_FLAG_QUIET            "/tmp/hicar_probe_quiet"
#define HICAR_FLAG_NO_STS_CODE17_REPAIR "/tmp/hicar_no_sts_code17_repair"
#define HICAR_FLAG_NO_CODE17_ID_ROTATE  "/tmp/hicar_no_code17_id_rotate"
#define HICAR_CODE17_ROTATED_ID_FILE    "code17_rotated_id"
#define HICAR_CODE17_ROTATE_MAX_PER_BOOT 3u
#define HICAR_CODE17_ROTATE_COOLDOWN_MS  20000u
#define HICAR_ICCOA_VIDEO_ACTIVE    "/tmp/iccoa_video_active"

/* Isolated loopback IPC ports (ICCOA uses 50431 / 6035; shared VWTouaregPlus is 6030) */
#define HICAR_PORT_PLUS_HTTP        6030
#define HICAR_PORT_AUDIO_BRIDGE     6036
#define HICAR_PORT_UDP_BRIDGE       50432

/* Persist directory startup readiness retry (defeats early boot mount races) */
#define HICAR_PERSIST_WAIT_MAX_MS   60000u
#define HICAR_PERSIST_WAIT_STEP_MS  500u

/* Default Huawei HiCar head-unit identity values
 * P2878 stock /etc/pf.conf permanently permits inbound on ncm0:
 *   TCP 7200:7202, 25010 (note: OEM EXLAP binds 127.0.0.1/bcm0..2:25010 -> never fallback INADDR_ANY)
 *   UDP 68, 1900, 7203:7205, 28500
 *   and ALL outbound: pass out quick on ncm0 all keep state. */
#define HICAR_DEFAULT_MODEL_ID      "00040A04"
#define HICAR_DEFAULT_SHORT_NAME    "VW Touareg"
#define HICAR_DEFAULT_NCM_IP        "192.168.66.150"
#define HICAR_DEFAULT_NEARBY_PORT   7200u

/* P2878 stock ncm0 PF-whitelisted inbound ports (zero-pfctl-reload budget across all 6 listeners) */
#define HICAR_PF_PORT_NEARBY_TCP    7200u
#define HICAR_PF_PORT_AUTH_TCP      7201u   /* Biz 19 hicarAuth (released immediately on END_SUCCESS) */
#define HICAR_PF_PORT_BIZ20_TCP     7202u   /* Biz 20 entry (released immediately after reply21) */
#define HICAR_PF_PORT_CTRL_TCP      7201u   /* DMSDP control (reuses released Biz 19 port 7201) */
#define HICAR_PF_PORT_SPEAKER_TCP   7202u   /* speaker1 TCP (reuses released Biz 20 port 7202) */
#define HICAR_PF_PORT_MIC_TCP       7202u   /* mic1 TCP (7202 when speaker1 is UDP, else bind_ip:25010) */
#define HICAR_PF_PORT_EXLAP_TCP     25010u  /* Secondary TCP whitelist port (explicit bind_ip ONLY!) */
#define HICAR_PF_PORT_SPEAKER_UDP_1 7203u
#define HICAR_PF_PORT_SPEAKER_UDP_2 7204u
#define HICAR_PF_PORT_SPEAKER_UDP_3 7205u

/* P2878 wireless bcm0 PF-whitelisted TCP ports (TCP 7200:7205, UDP 7203:7205; EXLAP holds bcm0:25010) */
#define HICAR_PF_PORT_WIFI_NEARBY_TCP 7200u
#define HICAR_PF_PORT_WIFI_BIZ20_TCP  7201u
#define HICAR_PF_PORT_WIFI_CTRL_TCP   7202u
#define HICAR_PF_PORT_WIFI_MIC_TCP    7203u
#define HICAR_PF_PORT_WIFI_SPK_TCP    7204u
#define HICAR_PF_PORT_WIFI_AUX_TCP    7205u

/* USB Huawei / Honor VIDs (Apple 0x05AC passive yield; Realtek 0x0BDA owned exclusively by hicar_bt_dual) */
#define HICAR_USB_VID_HUAWEI        0x12D1u
#define HICAR_USB_VID_HONOR         0x339Bu
#define HICAR_USB_VID_APPLE         0x05ACu
#define HICAR_USB_VID_REALTEK       0x0BDAu

/* Day / Night mode values */
#define HICAR_DAY_NIGHT_UNKNOWN     0
#define HICAR_DAY_NIGHT_DAY         1
#define HICAR_DAY_NIGHT_NIGHT       2

/* ============================================================================
 * Global Configuration Structure
 * ============================================================================ */

typedef struct hicar_config {
    char     device_id[64];       /* 20-char uppercase hex ASCII (or custom persistent ID) */
    char     model_id[16];        /* default "00040A04" */
    char     short_name[32];      /* UTF-8 display name, default "VW Touareg" */
    char     ncm_ip[32];          /* default "192.168.66.150" */
    uint16_t nearby_port;         /* default 7200 (P2878 stock PF ncm0 whitelist) */

    uint16_t video_w;             /* default 1664 */
    uint16_t video_h;             /* default 736 */
    uint16_t screen_w;            /* default 1664 */
    uint16_t screen_h;            /* default 736 */
    uint16_t dpi;                 /* default 260 */
    uint8_t  fps;                 /* default 60 */
    uint8_t  day_night_mode;      /* HICAR_DAY_NIGHT_DAY (1) or NIGHT (2) */

    bool     support_hevc;        /* MUST stay false on Tegra K1 (H.264 only) */
    bool     support_mic;         /* default true */
    bool     multi_audio_bus;     /* default true (speaker1 2102 MultiAudioBusCap) */

    char     persist_dir[256];    /* default "/mnt/persist_new/vw_hicar" */
    char     log_path[256];       /* default "/tmp/hicar_debug.log" */
    int      log_level;           /* default HICAR_LOG_INFO */
} hicar_config_t;

void hicar_config_init_defaults(hicar_config_t *cfg);

/* ============================================================================
 * Cross-Platform Clocks, Sleep & CSPRNG
 * ============================================================================ */

uint64_t hicar_time_ms(void);
uint32_t hicar_time_sec(void);
uint64_t hicar_monotonic_ms(void);
void     hicar_sleep_ms(uint32_t ms);

/* Cryptographically secure random bytes (/dev/urandom on QNX/POSIX, rand_s() on Windows) */
int      hicar_random_bytes(uint8_t *out, size_t len);

/* ============================================================================
 * Startup Persist Directory Readiness Retry (up to 60s @ 500ms step)
 * ============================================================================ */

typedef bool (*hicar_stop_check_fn)(void *user);
typedef bool (*hicar_dir_ready_fn)(const char *dir, void *user);

bool hicar_persist_dir_try_ready(const char *persist_dir);
int  hicar_persist_dir_wait_ready(const char *persist_dir,
                                  uint32_t max_wait_ms,
                                  uint32_t step_ms,
                                  hicar_stop_check_fn should_stop,
                                  hicar_dir_ready_fn probe_fn,
                                  void *user,
                                  uint32_t *out_attempts);

/* ============================================================================
 * Thread-Safe Tiered Logger (/tmp/hicar_debug.log + stdout)
 * ============================================================================ */

typedef enum hicar_log_level {
    HICAR_LOG_ERROR = 0,
    HICAR_LOG_WARN  = 1,
    HICAR_LOG_INFO  = 2,
    HICAR_LOG_DEBUG = 3,
    HICAR_LOG_TRACE = 4
} hicar_log_level_t;

int  hicar_log_init(const char *log_path, int min_level, bool also_stdout);
void hicar_log_close(void);
void hicar_log_set_level(int min_level);
int  hicar_log_get_level(void);
void hicar_log_write(int level, const char *tag, const char *fmt, ...) HICAR_PRINTF_FMT(3, 4);
void hicar_log_hexdump(int level, const char *tag, const char *label, const uint8_t *data, size_t len);

#define HICAR_LOGE(tag, ...) hicar_log_write(HICAR_LOG_ERROR, (tag), __VA_ARGS__)
#define HICAR_LOGW(tag, ...) hicar_log_write(HICAR_LOG_WARN,  (tag), __VA_ARGS__)
#define HICAR_LOGI(tag, ...) hicar_log_write(HICAR_LOG_INFO,  (tag), __VA_ARGS__)
#define HICAR_LOGD(tag, ...) hicar_log_write(HICAR_LOG_DEBUG, (tag), __VA_ARGS__)
#define HICAR_LOGT(tag, ...) hicar_log_write(HICAR_LOG_TRACE, (tag), __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif /* HICAR_COMMON_H */
