/**
 * @file hicar_cluster_shm.h
 * @brief Lock-free, zero-blocking H.264 Annex-B SHM V2 bypass writer for VW Touareg CR7
 *        Display 4 instrument cluster (`cl_render` / `clusterd` v1.7+).
 *
 * Cross-process binary contract (/cluster_h264_shm, CLUSTER_SHM_V2_SIZE = 2,097,184 B):
 *   - +0x000000 .. +0x00000F : 16B header (magic="H264", write_pos, total_bytes, flags)
 *   - +0x000010 .. +0x20000F : 2 MiB circular Annex-B H.264 byte ring
 *   - +0x200010 .. +0x20001F : 16B V2 tail extension (ext_magic="SEQ2", write_begin, reserved[2])
 *     - flags bit 0     = ACTIVE (1u)
 *     - flags bit 1     = EXT_V2 (2u)
 *     - flags bits 2..3 = SRC_HICAR (3u << 2)  (0=LEGACY, 1=CARPLAY, 2=ICCOA, 3=HICAR)
 *     - flags bits 8..31= 24-bit monotonic non-zero heartbeat counter (wraps 0xFFFFFF -> 1)
 *     - ext->reserved[0]= 0x48430000u ("HC") | ((brand_id & 0xFFu) << 8) | 3u
 *     - ext->reserved[1]= (uint32_t)getpid()
 *
 * Three-way coexistence interlock:
 *   NEVER writes or clears ACTIVE when occupied by CarPlay (/tmp/cl_status rx=1, V1/src=0..1)
 *   OR active ICCOA (/tmp/iccoa_video_active, "IC"/src=2).
 */
#ifndef HICAR_CLUSTER_SHM_H
#define HICAR_CLUSTER_SHM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. Cross-Process SHM V2 Constants & Binary Layout (bit-exact with cl_render)
 * ============================================================================ */

#ifndef CLUSTER_SHM_NAME
#define CLUSTER_SHM_NAME          "/cluster_h264_shm"
#endif
#ifndef CLUSTER_SHM_MAGIC
#define CLUSTER_SHM_MAGIC         0x48323634u /* "H264" */
#endif
#ifndef CLUSTER_RING_SIZE
#define CLUSTER_RING_SIZE         (2u * 1024u * 1024u) /* 2,097,152 B (2 MiB) */
#endif
#ifndef CLUSTER_RING_MASK
#define CLUSTER_RING_MASK         (CLUSTER_RING_SIZE - 1u)
#endif
#ifndef CLUSTER_SHM_BASE_SIZE
#define CLUSTER_SHM_BASE_SIZE     (16u + CLUSTER_RING_SIZE) /* 2,097,168 B */
#endif
#ifndef CLUSTER_SHM_EXT_MAGIC
#define CLUSTER_SHM_EXT_MAGIC     0x53455132u /* "SEQ2" */
#endif
#ifndef CLUSTER_SHM_V2_SIZE
#define CLUSTER_SHM_V2_SIZE       (CLUSTER_SHM_BASE_SIZE + 16u) /* 2,097,184 B */
#endif

#ifndef CLUSTER_SHM_FLAG_ACTIVE
#define CLUSTER_SHM_FLAG_ACTIVE   (1u << 0)
#endif
#ifndef CLUSTER_SHM_FLAG_EXT_V2
#define CLUSTER_SHM_FLAG_EXT_V2   (1u << 1)
#endif
#ifndef CLUSTER_SHM_SRC_SHIFT
#define CLUSTER_SHM_SRC_SHIFT     2u
#endif
#ifndef CLUSTER_SHM_SRC_MASK
#define CLUSTER_SHM_SRC_MASK      (0x3u << CLUSTER_SHM_SRC_SHIFT)
#endif
#ifndef CLUSTER_SHM_SRC_LEGACY
#define CLUSTER_SHM_SRC_LEGACY    0u
#endif
#ifndef CLUSTER_SHM_SRC_CARPLAY
#define CLUSTER_SHM_SRC_CARPLAY   1u
#endif
#ifndef CLUSTER_SHM_SRC_ICCOA
#define CLUSTER_SHM_SRC_ICCOA     2u
#endif
#ifndef CLUSTER_SHM_SRC_HICAR
#define CLUSTER_SHM_SRC_HICAR     3u
#endif

#ifndef CLUSTER_EXT_META_MAGIC_HICAR
#define CLUSTER_EXT_META_MAGIC_HICAR 0x48430000u /* "HC" high 16-bit tag */
#endif
#ifndef CLUSTER_EXT_META_MASK
#define CLUSTER_EXT_META_MASK        0xFFFF0000u
#endif

typedef struct cluster_h264_shm {
    volatile uint32_t magic;       /* +0x000000: 0x48323634 ("H264") */
    volatile uint32_t write_pos;   /* +0x000004: [0, 2MiB-1] */
    volatile uint32_t total_bytes; /* +0x000008: monotonic total bytes written */
    volatile uint32_t flags;       /* +0x00000C: bit0=ACTIVE, bit1=EXT_V2, bits2..3=SRC, bits8..31=hb */
    uint8_t           ring[CLUSTER_RING_SIZE];
} cluster_h264_shm_t;

typedef struct cluster_h264_shm_ext {
    volatile uint32_t ext_magic;   /* +0x200010: 0x53455132 ("SEQ2") */
    volatile uint32_t write_begin; /* +0x200014: published BEFORE ring memcpy */
    volatile uint32_t reserved[2]; /* +0x200018: [0]=0x48430000|(brand_id<<8)|3, [1]=writer_pid */
} cluster_h264_shm_ext_t;

/* Default QNX 6.6 / P2878 paths & timings (isolated from touareg-iccoa!) */
#define HICAR_CLUSTER_STATE_PATH         "/tmp/cluster_source.state"
#define HICAR_CLUSTER_IDR_REQ_PATH       "/tmp/hicar_idr_req"
#define HICAR_CLUSTER_CL_STATUS_PATH     "/tmp/cl_status"
#define HICAR_CLUSTER_ICCOA_ACTIVE_PATH  "/tmp/iccoa_video_active"
#define HICAR_CLUSTER_NO_CLUSTER_PATH    "/tmp/hicar_no_cluster"
#define HICAR_CLUSTER_DISABLE_PATH       "/mnt/app/eso/bin/apps/touareg_hicar/disable_cluster_map"
#define HICAR_CLUSTER_CONF_APP_PATH      "/mnt/app/eso/bin/apps/touareg_hicar/cluster_map.conf"
#define HICAR_CLUSTER_CONF_PERSIST_PATH  "/mnt/persist_new/vw_hicar/cluster_map.conf"
#define HICAR_CLUSTER_CONF_TMP_PATH      "/tmp/hicar_cluster_map.conf"
#define HICAR_CLUSTER_MODE_TMP_PATH      "/tmp/hicar_cluster_mode"
#define HICAR_CLUSTER_MODE_PERSIST_PATH  "/mnt/persist_new/vw_hicar/cluster_mode.state"
#define HICAR_CLUSTER_MODE_POLL_MS       200u
#define HICAR_CLUSTER_CASTD_PORT         50423
#define HICAR_CLUSTER_CASTD_TIMEOUT_MS   200
#define HICAR_CLUSTER_RECONNECT_GRACE_MS 6000u
#define HICAR_CLUSTER_IDR_POLL_MS        150u
#define HICAR_CLUSTER_CL_STATUS_STALE_SEC 6
#define HICAR_CLUSTER_ICCOA_STALE_SEC    6
#define HICAR_CLUSTER_MAX_SPS_LEN        256u
#define HICAR_CLUSTER_MAX_PPS_LEN        256u

/* Persistent two-state user selection (stock map <-> HiCar cluster projection).
 * UNSET means no explicit toggle has occurred yet; falls back to cluster_map.conf. */
typedef enum hicar_cluster_mode {
    HICAR_CLUSTER_MODE_UNSET = 0,
    HICAR_CLUSTER_MODE_STOCK = 1,
    HICAR_CLUSTER_MODE_HICAR = 2
} hicar_cluster_mode_t;

/* ============================================================================
 * 2. Configuration, Telemetry & Public API
 * ============================================================================ */

typedef struct hicar_cluster_shm_config {
    const char *shm_name;           /* NULL -> "/cluster_h264_shm" */
    const char *state_path;         /* NULL -> "/tmp/cluster_source.state" */
    const char *cl_status_path;     /* NULL -> "/tmp/cl_status" */
    const char *iccoa_active_path;  /* NULL -> "/tmp/iccoa_video_active" */
    const char *no_cluster_path;    /* NULL -> "/tmp/hicar_no_cluster" */
    const char *disable_file_path;  /* NULL -> "/mnt/app/eso/bin/apps/touareg_hicar/disable_cluster_map" */
    const char *conf_app_path;      /* NULL -> "/mnt/app/eso/bin/apps/touareg_hicar/cluster_map.conf" */
    const char *conf_persist_path;  /* NULL -> "/mnt/persist_new/vw_hicar/cluster_map.conf" */
    const char *conf_tmp_path;      /* NULL -> "/tmp/hicar_cluster_map.conf" */
    const char *mode_tmp_path;      /* NULL -> "/tmp/hicar_cluster_mode" */
    const char *mode_persist_path;  /* NULL -> "/mnt/persist_new/vw_hicar/cluster_mode.state" */
    int         castd_port;         /* <=0 -> 50423 */
    bool        disable_castd_notify; /* true in host unit tests to skip TCP loopback notify */
    uint32_t    self_pid_override;  /* 0 -> getpid() / _getpid() */
} hicar_cluster_shm_config_t;

typedef struct hicar_cluster_shm_stats {
    bool     enabled;
    bool     effective_enabled;
    bool     stream_live;
    int      user_mode;
    uint32_t mode_seq;
    bool     keep_video_in_bg;
    bool     active;
    bool     reconnecting;
    bool     blocked_by_carplay;
    bool     blocked_by_iccoa;
    bool     blocked_by_switch;
    uint8_t  brand_id;
    uint16_t probed_vid;
    uint32_t self_pid;
    uint32_t src_w;
    uint32_t src_h;
    uint32_t fps;
    size_t   cached_sps_len;
    size_t   cached_pps_len;
    uint64_t bytes_written;
    uint64_t writes_count;
    uint64_t au_flushes;
    uint64_t sps_pps_prepends;
    uint64_t heartbeats;
    uint64_t carplay_blocks;
    uint64_t iccoa_blocks;
    uint64_t castd_notifies;
    uint64_t config_reloads;
} hicar_cluster_shm_stats_t;

typedef struct hicar_cluster_shm hicar_cluster_shm_t;

/* Lifecycle */
hicar_cluster_shm_t *hicar_cluster_shm_create(const hicar_cluster_shm_config_t *cfg);
void                 hicar_cluster_shm_destroy(hicar_cluster_shm_t *ctx);

/* Host unit-test memory injection: attaches an external 2,097,184 B SHM V2 buffer */
int hicar_cluster_shm_attach_mem(hicar_cluster_shm_t *ctx, void *mem, size_t mem_size,
                                 uint32_t self_pid);

/* Metadata updates (control thread) */
void hicar_cluster_shm_set_peer_info(hicar_cluster_shm_t *ctx,
                                     uint8_t brand_id,
                                     const char *model,
                                     const char *product_name,
                                     uint16_t vid);
void hicar_cluster_shm_set_video_info(hicar_cluster_shm_t *ctx,
                                      uint32_t src_w, uint32_t src_h, uint32_t fps);
void hicar_cluster_shm_seed_sps_pps(hicar_cluster_shm_t *ctx,
                                    const uint8_t *sps, size_t sps_len,
                                    const uint8_t *pps, size_t pps_len);

/* Reload cluster_map.conf, persistent cluster_mode.state & check hard kill-switches */
void hicar_cluster_shm_reload_config(hicar_cluster_shm_t *ctx);
void hicar_cluster_shm_set_stream_live(hicar_cluster_shm_t *ctx, bool live);
int  hicar_cluster_shm_get_mode(const hicar_cluster_shm_t *ctx);
bool hicar_cluster_shm_is_effective_enabled(const hicar_cluster_shm_t *ctx);

/* Control-path activation / release / reconnect grace / periodic 1Hz tick */
bool hicar_cluster_shm_activate(hicar_cluster_shm_t *ctx, uint64_t now_ms, bool yield_active);
void hicar_cluster_shm_release(hicar_cluster_shm_t *ctx);
void hicar_cluster_shm_begin_reconnect(hicar_cluster_shm_t *ctx, uint64_t now_ms, uint32_t grace_ms);
void hicar_cluster_shm_mark_idr_requested(hicar_cluster_shm_t *ctx);
bool hicar_cluster_shm_poll_idr_req(hicar_cluster_shm_t *ctx,
                                    const char *idr_req_path,
                                    uint64_t now_ms);
void hicar_cluster_shm_tick(hicar_cluster_shm_t *ctx, uint64_t now_ms, bool yield_active);

/* Hot-path video bypass (<5 us, 0 syscalls, 0 locks, 0 blocking) */
int hicar_cluster_shm_feed_bytes(hicar_cluster_shm_t *ctx, const uint8_t *data, size_t len);
int hicar_cluster_shm_flush_au(hicar_cluster_shm_t *ctx);

/* Queries */
bool hicar_cluster_shm_is_active(const hicar_cluster_shm_t *ctx);
bool hicar_cluster_shm_is_reconnecting(const hicar_cluster_shm_t *ctx);
bool hicar_cluster_shm_keep_video_in_bg_active(const hicar_cluster_shm_t *ctx);
void hicar_cluster_shm_get_stats(const hicar_cluster_shm_t *ctx, hicar_cluster_shm_stats_t *out);

/* Standalone helpers (directly unit-testable) */
bool hicar_cluster_check_cl_status_rx(const char *cl_status_path);
bool hicar_cluster_check_iccoa_active(const char *iccoa_active_path);
bool hicar_cluster_parse_sps_dimensions(const uint8_t *sps_nal, size_t len,
                                        uint32_t *out_w, uint32_t *out_h);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_CLUSTER_SHM_H */
