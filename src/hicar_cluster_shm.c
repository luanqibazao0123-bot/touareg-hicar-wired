/**
 * @file hicar_cluster_shm.c
 * @brief Lock-free, zero-blocking H.264 Annex-B SHM V2 bypass writer for VW Touareg CR7
 *        Display 4 instrument cluster (`cl_render` / `clusterd` v1.7+).
 *
 * Three-way coexistence interlock:
 *   Yields immediately to OEM CarPlay (/tmp/cl_status rx=1, V1/src=0..1) and active
 *   touareg-iccoa (/tmp/iccoa_video_active, "IC"/src=2). Uses dedicated src=3 and
 *   "HC" metadata tag so release NEVER disturbs CarPlay or ICCOA writers.
 */

#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "hicar_cluster_shm.h"
#include "hicar_common.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#define CL_TAG "CL_SHM"

/* Compile-time verification of exact cross-process SHM V2 binary sizes */
_Static_assert(sizeof(cluster_h264_shm_t) == CLUSTER_SHM_BASE_SIZE,
               "cluster_h264_shm_t must be exactly 2,097,168 bytes");
_Static_assert(sizeof(cluster_h264_shm_ext_t) == 16u,
               "cluster_h264_shm_ext_t must be exactly 16 bytes");
_Static_assert(CLUSTER_SHM_V2_SIZE == 2097184u,
               "CLUSTER_SHM_V2_SIZE must be exactly 2,097,184 bytes");

/* 12-byte AU tail aligned with cl_probe & cl_render (ZeroDisplayDelay=1) */
static const uint8_t k_au_tail[12] = {
    0x00u, 0x00u, 0x00u, 0x01u, 0x09u, 0xE0u,
    0x00u, 0x00u, 0x00u, 0x01u, 0x12u, 0xFFu
};

static const uint8_t k_sc4[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
static const uint8_t k_sc3[3] = { 0x00u, 0x00u, 0x01u };

/* ============================================================================
 * 1. Portable Atomic & Barrier Helpers (zero locks on hot path)
 * ============================================================================ */

static inline void cl_full_barrier(void) {
#if defined(_MSC_VER) && !defined(__clang__)
    MemoryBarrier();
#else
    __sync_synchronize();
#endif
}

static inline uint32_t cl_atomic_inc(volatile uint32_t *v) {
#if defined(_MSC_VER) && !defined(__clang__)
    return (uint32_t)InterlockedIncrement((volatile LONG *)v);
#else
    return __sync_add_and_fetch(v, 1u);
#endif
}

static inline uint32_t cl_atomic_dec(volatile uint32_t *v) {
#if defined(_MSC_VER) && !defined(__clang__)
    return (uint32_t)InterlockedDecrement((volatile LONG *)v);
#else
    return __sync_sub_and_fetch(v, 1u);
#endif
}

static uint32_t cl_current_pid(void) {
#ifdef _WIN32
    return (uint32_t)_getpid();
#else
    return (uint32_t)getpid();
#endif
}

static const char *cl_brand_id_to_name(uint8_t brand_id) {
    switch (brand_id) {
        case 1u: return "huawei";
        case 2u: return "honor";
        case 7u: return "fullscreen";
        default: return "huawei";
    }
}

/* ============================================================================
 * 2. Internal Context
 * ============================================================================ */

struct hicar_cluster_shm {
    /* Configured paths */
    char     shm_name[128];
    char     state_path[256];
    char     cl_status_path[256];
    char     iccoa_active_path[256];
    char     no_cluster_path[256];
    char     disable_file_path[256];
    char     conf_app_path[256];
    char     conf_persist_path[256];
    char     conf_tmp_path[256];
    char     mode_tmp_path[256];
    char     mode_persist_path[256];
    int      castd_port;
    bool     disable_castd_notify;

    /* SHM V2 mapping */
    void                   *raw_mem;
    cluster_h264_shm_t     *shm;
    cluster_h264_shm_ext_t *ext;
    int                     shm_fd;
    bool                    mem_injected;
    uint32_t                self_pid;

    /* Policy & state */
    bool                    cfg_enabled;
    bool                    cfg_keep_video_in_bg;
    bool                    switch_disabled;
    bool                    stream_live;
    int                     user_mode;         /* hicar_cluster_mode_t */
    uint32_t                mode_seq;
    uint64_t                mode_updated_ms;
    bool                    mode_initialized;
    char                    last_mode_src[48];
    bool                    blocked_by_carplay;
    bool                    blocked_by_iccoa;
    volatile uint32_t       streaming_allowed; /* 1 when hot-path feed/flush may write SHM */
    volatile uint32_t       feed_inflight;     /* hot-path lock-free active writer counter */
    bool                    active;
    bool                    reconnecting;
    uint64_t                reconnect_deadline_ms;
    uint64_t                last_hb_ms;
    uint64_t                last_cfg_poll_ms;
    uint64_t                last_mode_poll_ms;
    uint64_t                last_cl_poll_ms;
    uint64_t                last_activate_attempt_ms;
    uint64_t                last_idr_poll_ms;
    bool                    has_idr_baseline;
    int64_t                 last_idr_mtime;
    char                    last_idr_val[64];
    volatile uint32_t       state_dirty;
    uint32_t                hb_counter;

    /* Peer & video metadata */
    uint8_t                 brand_id;
    uint16_t                probed_vid;
    char                    model[128];
    char                    product_name[128];
    volatile uint32_t       src_w;
    volatile uint32_t       src_h;
    uint32_t                fps;

    /* Cross-fragment Annex-B NAL scanner & SPS/PPS cache */
    uint8_t                 cached_sps[HICAR_CLUSTER_MAX_SPS_LEN];
    size_t                  cached_sps_len;
    uint8_t                 cached_pps[HICAR_CLUSTER_MAX_PPS_LEN];
    size_t                  cached_pps_len;
    uint8_t                 nal_cap_buf[HICAR_CLUSTER_MAX_SPS_LEN];
    size_t                  nal_cap_len;
    int                     nal_cap_type; /* 0=none, 7=SPS, 8=PPS */
    uint8_t                 zero_run;     /* 0..3 held-back 0x00 bytes */
    bool                    have_sc;      /* held-back start code waiting for NAL hdr byte */
    uint8_t                 sc_len;       /* 3 or 4 */
    bool                    au_sent_sps;
    bool                    au_sent_pps;
    volatile uint32_t       need_initial_sps_pps;
    volatile uint32_t       force_sps_pps_next_idr;

    /* Counters */
    uint64_t                bytes_written;
    uint64_t                writes_count;
    uint64_t                au_flushes;
    uint64_t                sps_pps_prepends;
    uint64_t                heartbeats;
    uint64_t                carplay_blocks;
    uint64_t                iccoa_blocks;
    uint64_t                castd_notifies;
    uint64_t                config_reloads;
};

/* ============================================================================
 * 3. File, Config, /tmp/cl_status & /tmp/iccoa_video_active Helpers
 * ============================================================================ */

static bool cl_file_exists(const char *path) {
    if (!path || path[0] == '\0') return false;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES);
#else
    struct stat st;
    return (stat(path, &st) == 0);
#endif
}

static int cl_read_small_file(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2u) return -1;
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    size_t n = fread(buf, 1, cap - 1u, fp);
    fclose(fp);
    buf[n] = '\0';
    return (int)n;
}

/* QNX /tmp RAMFS safe single open(O_WRONLY|O_CREAT|O_TRUNC, 0666) + single write().
 * STRICTLY NO rename() and NO /tmp subdirectories! */
static int cl_write_flat_file(const char *path, const char *buf, size_t len) {
    if (!path || path[0] == '\0' || !buf || len == 0u) return -1;
#ifdef _WIN32
    int fd = _open(path, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) return -1;
    int wr = _write(fd, buf, (unsigned int)len);
    _close(fd);
    return (wr == (int)len) ? 0 : -1;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return -1;
    (void)fchmod(fd, 0666);
    ssize_t wr = write(fd, buf, len);
    close(fd);
    (void)chmod(path, 0666);
    return (wr == (ssize_t)len) ? 0 : -1;
#endif
}

static void cl_sanitize_val(const char *in, char *out, size_t cap) {
    if (!out || cap == 0u) return;
    out[0] = '\0';
    if (!in) return;
    size_t j = 0u;
    for (size_t i = 0u; in[i] != '\0' && j + 1u < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '\r' || c == '\n') continue;
        out[j++] = (char)c;
    }
    out[j] = '\0';
}

bool hicar_cluster_check_cl_status_rx(const char *cl_status_path) {
    const char *path = (cl_status_path && cl_status_path[0])
                     ? cl_status_path : HICAR_CLUSTER_CL_STATUS_PATH;
    struct stat st;
    if (stat(path, &st) != 0) {
        return false;
    }
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)HICAR_CLUSTER_CL_STATUS_STALE_SEC ||
        age < -(int64_t)HICAR_CLUSTER_CL_STATUS_STALE_SEC) {
        return false;
    }

    char buf[1024];
    if (cl_read_small_file(path, buf, sizeof(buf)) <= 0) {
        return false;
    }

    const char *p = buf;
    while ((p = strstr(p, "rx=1")) != NULL) {
        bool left_ok = (p == buf) || isspace((unsigned char)p[-1]);
        char rc = p[4];
        bool right_ok = (rc == '\0') || isspace((unsigned char)rc);
        if (left_ok && right_ok) {
            return true;
        }
        p += 4;
    }
    return false;
}

bool hicar_cluster_check_iccoa_active(const char *iccoa_active_path) {
    const char *path = (iccoa_active_path && iccoa_active_path[0])
                     ? iccoa_active_path : HICAR_CLUSTER_ICCOA_ACTIVE_PATH;
    struct stat st;
    if (stat(path, &st) != 0) {
        return false;
    }
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)HICAR_CLUSTER_ICCOA_STALE_SEC ||
        age < -(int64_t)HICAR_CLUSTER_ICCOA_STALE_SEC) {
        return false;
    }
    char buf[64];
    int n = cl_read_small_file(path, buf, sizeof(buf));
    if (n <= 0) {
        return true; /* Fresh zero-byte flag file still treated as active */
    }
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p[0] == '0' && (p[1] == '\0' || isspace((unsigned char)p[1]))) {
        return false;
    }
    return true;
}

static bool parse_bool_val(const char *v, bool def_val) {
    if (!v) return def_val;
    while (*v == ' ' || *v == '\t') v++;
    if (*v == '1' || *v == 't' || *v == 'T' || *v == 'y' || *v == 'Y') return true;
    if (*v == '0' || *v == 'f' || *v == 'F' || *v == 'n' || *v == 'N') return false;
    return def_val;
}

static bool cl_load_conf_file(const char *path, bool *io_enabled, bool *io_keep_bg) {
    if (!path || path[0] == '\0') return false;
    char buf[2048];
    if (cl_read_small_file(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    const char *p = buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0u && (p[len - 1u] == '\r' || p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
            len--;
        }
        size_t s = 0u;
        while (s < len && (p[s] == ' ' || p[s] == '\t')) s++;
        if (s < len && p[s] != '#' && p[s] != ';' && p[s] != '[') {
            char line[256];
            size_t clen = HICAR_MIN(len - s, sizeof(line) - 1u);
            memcpy(line, p + s, clen);
            line[clen] = '\0';
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                char *k = line;
                char *kend = eq;
                while (kend > k && (kend[-1] == ' ' || kend[-1] == '\t')) {
                    *--kend = '\0';
                }
                char *val = eq + 1;
                if (strcmp(k, "enabled") == 0) {
                    *io_enabled = parse_bool_val(val, *io_enabled);
                } else if (strcmp(k, "keep_video_in_bg") == 0) {
                    *io_keep_bg = parse_bool_val(val, *io_keep_bg);
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return true;
}

static const char *cl_mode_to_str(int mode) {
    switch (mode) {
        case HICAR_CLUSTER_MODE_STOCK: return "stock";
        case HICAR_CLUSTER_MODE_HICAR: return "hicar";
        default:                       return "unset";
    }
}

static int cl_parse_mode_str(const char *v) {
    if (!v) return HICAR_CLUSTER_MODE_UNSET;
    while (*v == ' ' || *v == '\t') v++;
    if (strncmp(v, "stock", 5) == 0 || strncmp(v, "native", 6) == 0 ||
        (v[0] == '0' && (v[1] == '\0' || isspace((unsigned char)v[1])))) {
        return HICAR_CLUSTER_MODE_STOCK;
    }
    if (strncmp(v, "hicar", 5) == 0 ||
        (v[0] == '1' && (v[1] == '\0' || isspace((unsigned char)v[1])))) {
        return HICAR_CLUSTER_MODE_HICAR;
    }
    return HICAR_CLUSTER_MODE_UNSET;
}

static bool cl_read_mode_file(const char *path, int *out_mode, uint32_t *out_seq,
                              uint64_t *out_updated_ms, char *out_src, size_t src_cap) {
    if (!path || path[0] == '\0' || !out_mode) return false;
    char buf[512];
    if (cl_read_small_file(path, buf, sizeof(buf)) <= 0) {
        return false;
    }
    int mode = HICAR_CLUSTER_MODE_UNSET;
    uint32_t seq = 0u;
    uint64_t upd = 0u;
    if (out_src && src_cap > 0u) out_src[0] = '\0';

    const char *p = buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0u && (p[len - 1u] == '\r' || p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
            len--;
        }
        size_t s = 0u;
        while (s < len && (p[s] == ' ' || p[s] == '\t')) s++;
        if (s < len && p[s] != '#' && p[s] != ';') {
            char line[160];
            size_t clen = HICAR_MIN(len - s, sizeof(line) - 1u);
            memcpy(line, p + s, clen);
            line[clen] = '\0';
            char *eq = strchr(line, '=');
            if (eq) {
                *eq = '\0';
                char *k = line;
                char *kend = eq;
                while (kend > k && (kend[-1] == ' ' || kend[-1] == '\t')) *--kend = '\0';
                char *val = eq + 1;
                if (strcmp(k, "mode") == 0) {
                    int m = cl_parse_mode_str(val);
                    if (m != HICAR_CLUSTER_MODE_UNSET) mode = m;
                } else if (strcmp(k, "seq") == 0) {
                    seq = (uint32_t)strtoul(val, NULL, 10);
                } else if (strcmp(k, "updated_ms") == 0) {
                    upd = (uint64_t)strtoull(val, NULL, 10);
                } else if (strcmp(k, "src") == 0 && out_src && src_cap > 0u) {
                    cl_sanitize_val(val, out_src, src_cap);
                }
            } else if (mode == HICAR_CLUSTER_MODE_UNSET) {
                int m = cl_parse_mode_str(line);
                if (m != HICAR_CLUSTER_MODE_UNSET) mode = m;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    if (mode == HICAR_CLUSTER_MODE_UNSET) return false;
    *out_mode = mode;
    if (out_seq) *out_seq = seq;
    if (out_updated_ms) *out_updated_ms = upd;
    return true;
}

static int cl_write_mode_file(const char *path, int mode, uint32_t seq,
                              uint64_t updated_ms, const char *src) {
    if (!path || path[0] == '\0') return -1;
    if (mode != HICAR_CLUSTER_MODE_STOCK && mode != HICAR_CLUSTER_MODE_HICAR) return -1;
    char clean_src[48];
    cl_sanitize_val((src && src[0]) ? src : "daemon", clean_src, sizeof(clean_src));
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "mode=%s\n"
                     "seq=%u\n"
                     "updated_ms=%llu\n"
                     "src=%s\n",
                     cl_mode_to_str(mode),
                     (unsigned)seq,
                     (unsigned long long)updated_ms,
                     clean_src);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    return cl_write_flat_file(path, buf, (size_t)n);
}

static void cl_sync_cluster_mode(hicar_cluster_shm_t *ctx) {
    if (!ctx) return;

    int tmp_mode = HICAR_CLUSTER_MODE_UNSET;
    uint32_t tmp_seq = 0u;
    uint64_t tmp_upd = 0u;
    char tmp_src[48];
    tmp_src[0] = '\0';
    bool has_tmp = cl_read_mode_file(ctx->mode_tmp_path, &tmp_mode, &tmp_seq, &tmp_upd,
                                     tmp_src, sizeof(tmp_src));

    if (!ctx->mode_initialized) {
        ctx->mode_initialized = true;
        int p_mode = HICAR_CLUSTER_MODE_UNSET;
        uint32_t p_seq = 0u;
        uint64_t p_upd = 0u;
        char p_src[48];
        p_src[0] = '\0';
        bool has_persist = cl_read_mode_file(ctx->mode_persist_path, &p_mode, &p_seq, &p_upd,
                                             p_src, sizeof(p_src));
        if (has_tmp) {
            ctx->user_mode       = tmp_mode;
            ctx->mode_seq        = tmp_seq;
            ctx->mode_updated_ms = tmp_upd;
            snprintf(ctx->last_mode_src, sizeof(ctx->last_mode_src), "%s",
                     tmp_src[0] ? tmp_src : "tmp");
            if (!has_persist || p_mode != tmp_mode || p_seq != tmp_seq || p_upd != tmp_upd) {
                (void)cl_write_mode_file(ctx->mode_persist_path, tmp_mode, tmp_seq, tmp_upd,
                                         ctx->last_mode_src);
            }
            HICAR_LOGI(CL_TAG, "Cluster mode loaded from tmp: mode=%s seq=%u src=%s",
                       cl_mode_to_str(ctx->user_mode), (unsigned)ctx->mode_seq, ctx->last_mode_src);
        } else if (has_persist) {
            ctx->user_mode       = p_mode;
            ctx->mode_seq        = p_seq;
            ctx->mode_updated_ms = p_upd;
            snprintf(ctx->last_mode_src, sizeof(ctx->last_mode_src), "%s",
                     p_src[0] ? p_src : "persist");
            /* Mirror restored persistent mode to /tmp (0666) so uid 1021 Java bridge reads it cleanly */
            (void)cl_write_mode_file(ctx->mode_tmp_path, p_mode, p_seq, p_upd,
                                     ctx->last_mode_src);
            HICAR_LOGI(CL_TAG, "Cluster mode restored from persist: mode=%s seq=%u src=%s",
                       cl_mode_to_str(ctx->user_mode), (unsigned)ctx->mode_seq, ctx->last_mode_src);
        }
        return;
    }

    if (has_tmp) {
        bool changed = (tmp_mode != ctx->user_mode) ||
                       (tmp_seq != ctx->mode_seq) ||
                       (tmp_upd != ctx->mode_updated_ms);
        if (changed) {
            int prev_mode        = ctx->user_mode;
            ctx->user_mode       = tmp_mode;
            ctx->mode_seq        = tmp_seq;
            ctx->mode_updated_ms = tmp_upd;
            snprintf(ctx->last_mode_src, sizeof(ctx->last_mode_src), "%s",
                     tmp_src[0] ? tmp_src : "tmp");
            (void)cl_write_mode_file(ctx->mode_persist_path, tmp_mode, tmp_seq, tmp_upd,
                                     ctx->last_mode_src);
            HICAR_LOGI(CL_TAG, "Cluster mode switched: %s -> %s (seq=%u src=%s, persisted)",
                       cl_mode_to_str(prev_mode), cl_mode_to_str(ctx->user_mode),
                       (unsigned)ctx->mode_seq, ctx->last_mode_src);
        }
    }
}

static bool cl_effective_enabled(const hicar_cluster_shm_t *ctx) {
    if (!ctx || ctx->switch_disabled) return false;
    if (ctx->user_mode == HICAR_CLUSTER_MODE_STOCK) return false;
    if (ctx->user_mode == HICAR_CLUSTER_MODE_HICAR) return true;
    return ctx->cfg_enabled;
}

void hicar_cluster_shm_reload_config(hicar_cluster_shm_t *ctx) {
    if (!ctx) return;
    bool enabled = true;
    bool keep_bg = true;
    /* Priority: /tmp/hicar_cluster_map.conf > /mnt/persist_new/vw_hicar/cluster_map.conf > /mnt/app/... */
    (void)cl_load_conf_file(ctx->conf_app_path, &enabled, &keep_bg);
    (void)cl_load_conf_file(ctx->conf_persist_path, &enabled, &keep_bg);
    (void)cl_load_conf_file(ctx->conf_tmp_path, &enabled, &keep_bg);

    bool sw_off = cl_file_exists(ctx->no_cluster_path) ||
                  cl_file_exists(ctx->disable_file_path);

    ctx->cfg_enabled          = enabled;
    ctx->cfg_keep_video_in_bg = keep_bg;
    ctx->switch_disabled      = sw_off;
    ctx->config_reloads++;

    cl_sync_cluster_mode(ctx);
}

void hicar_cluster_shm_set_stream_live(hicar_cluster_shm_t *ctx, bool live) {
    if (!ctx) return;
    ctx->stream_live = live;
}

int hicar_cluster_shm_get_mode(const hicar_cluster_shm_t *ctx) {
    return ctx ? ctx->user_mode : HICAR_CLUSTER_MODE_UNSET;
}

bool hicar_cluster_shm_is_effective_enabled(const hicar_cluster_shm_t *ctx) {
    return cl_effective_enabled(ctx);
}

static void cl_write_source_state(hicar_cluster_shm_t *ctx, bool is_active, bool is_reconnecting) {
    if (!ctx || ctx->state_path[0] == '\0') return;

    char clean_model[128];
    char clean_prod[128];
    cl_sanitize_val(ctx->model, clean_model, sizeof(clean_model));
    cl_sanitize_val(ctx->product_name, clean_prod, sizeof(clean_prod));

    uint32_t w = ctx->src_w;
    uint32_t h = ctx->src_h;
    uint32_t fps = (ctx->fps > 0u) ? ctx->fps : HICAR_DEFAULT_FPS;
    uint64_t ts_ms = hicar_time_ms();

    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "source=%s\n"
                     "brand=%s\n"
                     "brand_id=%u\n"
                     "model=%s\n"
                     "product_name=%s\n"
                     "vid=0x%04x\n"
                     "pid=%u\n"
                     "src_w=%u\n"
                     "src_h=%u\n"
                     "fps=%u\n"
                     "active=%d\n"
                     "reconnecting=%d\n"
                     "ts_ms=%llu\n",
                     is_active ? "hicar" : "none",
                     is_active ? cl_brand_id_to_name(ctx->brand_id) : "none",
                     is_active ? (unsigned)ctx->brand_id : 0u,
                     is_active ? clean_model : "",
                     is_active ? clean_prod : "",
                     is_active ? (unsigned)ctx->probed_vid : 0u,
                     (unsigned)ctx->self_pid,
                     (unsigned)w,
                     (unsigned)h,
                     (unsigned)fps,
                     is_active ? 1 : 0,
                     (is_active && is_reconnecting) ? 1 : 0,
                     (unsigned long long)ts_ms);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)cl_write_flat_file(ctx->state_path, buf, (size_t)n);
    }
    ctx->state_dirty = 0u;
}

/* Non-blocking <= 200ms notification to touareg_castd to yield cluster Display 4. */
static void cl_notify_castd_stop_cluster(hicar_cluster_shm_t *ctx) {
    if (!ctx || ctx->disable_castd_notify || ctx->mem_injected || ctx->castd_port <= 0) {
        return;
    }
#ifdef _WIN32
    (void)ctx;
#else
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family      = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port        = htons((uint16_t)ctx->castd_port);

    int crc = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (crc != 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return;
        }
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);
        struct timeval tv;
        tv.tv_sec  = 0;
        tv.tv_usec = HICAR_CLUSTER_CASTD_TIMEOUT_MS * 1000;
        int sel = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (sel <= 0) {
            close(fd);
            return;
        }
        int so_err = 0;
        socklen_t so_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
            close(fd);
            return;
        }
    }

    char req[160];
    int n = snprintf(req, sizeof(req),
                     "GET /stop?target=cluster HTTP/1.0\r\n"
                     "Host: 127.0.0.1:%d\r\n"
                     "Connection: close\r\n\r\n",
                     ctx->castd_port);
    if (n > 0) {
        (void)send(fd, req, (size_t)n, 0);
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval rtv;
        rtv.tv_sec  = 0;
        rtv.tv_usec = 100 * 1000;
        if (select(fd + 1, &rfds, NULL, NULL, &rtv) > 0) {
            char drain[256];
            (void)recv(fd, drain, sizeof(drain), 0);
        }
        ctx->castd_notifies++;
        HICAR_LOGI(CL_TAG, "Notified touareg_castd (:%d/stop?target=cluster) to yield cluster Display 4",
                   ctx->castd_port);
    }
    close(fd);
#endif
}

/* ============================================================================
 * 4. H.264 Annex-B SPS Dimension Parser (RBSP + Exp-Golomb, 100% bounds-safe)
 * ============================================================================ */

typedef struct sps_bitreader {
    const uint8_t *buf;
    size_t         len;
    size_t         bit_pos;
    bool           err;
} sps_bitreader_t;

static uint32_t br_read_bits(sps_bitreader_t *br, unsigned n) {
    if (!br || br->err || n > 32u) {
        if (br) br->err = true;
        return 0u;
    }
    if (n == 0u) return 0u;
    if (br->bit_pos + n > br->len * 8u) {
        br->err = true;
        return 0u;
    }
    uint32_t v = 0u;
    for (unsigned i = 0u; i < n; i++) {
        size_t byte_idx = br->bit_pos >> 3;
        unsigned bit_in_byte = 7u - (unsigned)(br->bit_pos & 7u);
        v = (v << 1) | ((uint32_t)(br->buf[byte_idx] >> bit_in_byte) & 1u);
        br->bit_pos++;
    }
    return v;
}

static uint32_t br_read_ue(sps_bitreader_t *br) {
    unsigned lz = 0u;
    while (!br->err) {
        uint32_t b = br_read_bits(br, 1u);
        if (br->err) return 0u;
        if (b != 0u) break;
        lz++;
        if (lz >= 31u) {
            br->err = true;
            return 0u;
        }
    }
    if (lz == 0u) return 0u;
    uint32_t suffix = br_read_bits(br, lz);
    if (br->err) return 0u;
    return ((1u << lz) - 1u) + suffix;
}

static int32_t br_read_se(sps_bitreader_t *br) {
    uint32_t ue = br_read_ue(br);
    if (br->err) return 0;
    if ((ue & 1u) != 0u) {
        return (int32_t)((ue + 1u) >> 1);
    }
    return -(int32_t)(ue >> 1);
}

static void br_skip_scaling_list(sps_bitreader_t *br, unsigned size_of_list) {
    int32_t last_scale = 8;
    int32_t next_scale = 8;
    for (unsigned j = 0u; j < size_of_list && !br->err; j++) {
        if (next_scale != 0) {
            int32_t delta = br_read_se(br);
            next_scale = (last_scale + delta + 256) % 256;
        }
        last_scale = (next_scale == 0) ? last_scale : next_scale;
    }
}

bool hicar_cluster_parse_sps_dimensions(const uint8_t *sps_nal, size_t len,
                                        uint32_t *out_w, uint32_t *out_h) {
    if (!sps_nal || len < 5u || !out_w || !out_h) return false;
    if ((sps_nal[0] & 0x1Fu) != 7u) return false;

    uint8_t rbsp[HICAR_CLUSTER_MAX_SPS_LEN];
    size_t rlen = 0u;
    unsigned zcnt = 0u;
    for (size_t i = 1u; i < len && rlen < sizeof(rbsp); i++) {
        uint8_t b = sps_nal[i];
        if (zcnt == 2u && b == 0x03u) {
            zcnt = 0u;
            continue;
        }
        rbsp[rlen++] = b;
        zcnt = (b == 0x00u) ? (zcnt + 1u) : 0u;
    }
    if (rlen < 4u) return false;

    sps_bitreader_t br;
    br.buf     = rbsp;
    br.len     = rlen;
    br.bit_pos = 0u;
    br.err     = false;

    uint32_t profile_idc = br_read_bits(&br, 8u);
    (void)br_read_bits(&br, 8u);
    (void)br_read_bits(&br, 8u);
    (void)br_read_ue(&br);

    uint32_t chroma_format_idc = 1u;
    uint32_t separate_colour_plane_flag = 0u;
    if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
        profile_idc == 244u || profile_idc == 44u  || profile_idc == 83u  ||
        profile_idc == 86u  || profile_idc == 118u || profile_idc == 128u ||
        profile_idc == 138u || profile_idc == 139u || profile_idc == 134u ||
        profile_idc == 135u) {
        chroma_format_idc = br_read_ue(&br);
        if (chroma_format_idc == 3u) {
            separate_colour_plane_flag = br_read_bits(&br, 1u);
        }
        (void)br_read_ue(&br);
        (void)br_read_ue(&br);
        (void)br_read_bits(&br, 1u);
        uint32_t seq_scaling_matrix_present = br_read_bits(&br, 1u);
        if (seq_scaling_matrix_present) {
            unsigned cnt = (chroma_format_idc != 3u) ? 8u : 12u;
            for (unsigned i = 0u; i < cnt && !br.err; i++) {
                if (br_read_bits(&br, 1u)) {
                    br_skip_scaling_list(&br, (i < 6u) ? 16u : 64u);
                }
            }
        }
    }

    (void)br_read_ue(&br);
    uint32_t poc_type = br_read_ue(&br);
    if (poc_type == 0u) {
        (void)br_read_ue(&br);
    } else if (poc_type == 1u) {
        (void)br_read_bits(&br, 1u);
        (void)br_read_se(&br);
        (void)br_read_se(&br);
        uint32_t num_ref = br_read_ue(&br);
        if (num_ref > 256u) return false;
        for (uint32_t i = 0u; i < num_ref && !br.err; i++) {
            (void)br_read_se(&br);
        }
    }

    (void)br_read_ue(&br);
    (void)br_read_bits(&br, 1u);

    uint32_t pic_width_in_mbs_minus1 = br_read_ue(&br);
    uint32_t pic_height_in_map_units_minus1 = br_read_ue(&br);
    uint32_t frame_mbs_only_flag = br_read_bits(&br, 1u);
    if (!frame_mbs_only_flag) {
        (void)br_read_bits(&br, 1u);
    }
    (void)br_read_bits(&br, 1u);

    uint32_t crop_l = 0u, crop_r = 0u, crop_t = 0u, crop_b = 0u;
    uint32_t frame_cropping_flag = br_read_bits(&br, 1u);
    if (frame_cropping_flag) {
        crop_l = br_read_ue(&br);
        crop_r = br_read_ue(&br);
        crop_t = br_read_ue(&br);
        crop_b = br_read_ue(&br);
    }

    if (br.err) return false;
    if (pic_width_in_mbs_minus1 > 512u || pic_height_in_map_units_minus1 > 512u) {
        return false;
    }

    uint32_t raw_w = (pic_width_in_mbs_minus1 + 1u) * 16u;
    uint32_t raw_h = (2u - frame_mbs_only_flag) * (pic_height_in_map_units_minus1 + 1u) * 16u;

    uint32_t sub_w = (chroma_format_idc == 1u || chroma_format_idc == 2u) ? 2u : 1u;
    uint32_t sub_h = (chroma_format_idc == 1u) ? 2u : 1u;
    uint32_t crop_ux = (chroma_format_idc == 0u || separate_colour_plane_flag) ? 1u : sub_w;
    uint32_t crop_uy = ((chroma_format_idc == 0u || separate_colour_plane_flag) ? 1u : sub_h)
                     * (2u - frame_mbs_only_flag);

    uint32_t cx = (crop_l + crop_r) * crop_ux;
    uint32_t cy = (crop_t + crop_b) * crop_uy;
    if (cx >= raw_w || cy >= raw_h) return false;

    uint32_t w = raw_w - cx;
    uint32_t h = raw_h - cy;
    if (w < 64u || w > 4096u || h < 64u || h > 4096u) return false;

    *out_w = w;
    *out_h = h;
    return true;
}

/* ============================================================================
 * 5. SHM V2 Ownership, Mapping & Strict Write Primitive
 * ============================================================================ */

static inline uint32_t cl_make_reserved0(uint8_t brand_id) {
    return CLUSTER_EXT_META_MAGIC_HICAR |
           (((uint32_t)(brand_id & 0xFFu)) << 8) |
           CLUSTER_SHM_SRC_HICAR;
}

static inline uint32_t cl_next_hb(hicar_cluster_shm_t *ctx) {
    uint32_t hb = (ctx->hb_counter + 1u) & 0x00FFFFFFu;
    if (hb == 0u) hb = 1u;
    ctx->hb_counter = hb;
    return hb;
}

static inline uint32_t cl_make_active_flags(uint32_t hb) {
    return (hb << 8) |
           (CLUSTER_SHM_SRC_HICAR << CLUSTER_SHM_SRC_SHIFT) |
           CLUSTER_SHM_FLAG_EXT_V2 |
           CLUSTER_SHM_FLAG_ACTIVE;
}

static bool cl_pid_is_alive(uint32_t pid) {
    if (pid <= 1u) return false;
#ifdef _WIN32
    return true;
#else
    if (kill((pid_t)pid, 0) == 0) return true;
    return (errno != ESRCH);
#endif
}

/* Returns true if SHM is currently occupied by CarPlay, ICCOA, or another live writer. */
static bool cl_shm_occupied_by_other(const hicar_cluster_shm_t *ctx) {
    if (!ctx || !ctx->shm || !ctx->ext) return false;
    cl_full_barrier();
    uint32_t flags = ctx->shm->flags;
    if ((flags & CLUSTER_SHM_FLAG_ACTIVE) == 0u) {
        return false;
    }

    uint32_t emagic = ctx->ext->ext_magic;
    uint32_t res0   = ctx->ext->reserved[0];
    uint32_t res1   = ctx->ext->reserved[1];
    uint32_t src    = (flags & CLUSTER_SHM_SRC_MASK) >> CLUSTER_SHM_SRC_SHIFT;

    /* Native cl_probe.so (CarPlay) or ICCOA ("IC", src=2) -> occupied by other! */
    if (emagic != CLUSTER_SHM_EXT_MAGIC ||
        res1 == 0u ||
        (res0 & CLUSTER_EXT_META_MASK) != CLUSTER_EXT_META_MAGIC_HICAR ||
        src != CLUSTER_SHM_SRC_HICAR) {
        return true;
    }

    if (res1 == ctx->self_pid) {
        return false;
    }

    return cl_pid_is_alive(res1);
}

static bool cl_shm_owned_by_self(const hicar_cluster_shm_t *ctx) {
    if (!ctx || !ctx->shm || !ctx->ext) return false;
    cl_full_barrier();
    return (ctx->ext->ext_magic == CLUSTER_SHM_EXT_MAGIC) &&
           ((ctx->ext->reserved[0] & CLUSTER_EXT_META_MASK) == CLUSTER_EXT_META_MAGIC_HICAR) &&
           (ctx->ext->reserved[1] == ctx->self_pid);
}

static bool cl_ensure_shm_mapped(hicar_cluster_shm_t *ctx) {
    if (!ctx) return false;
    if (ctx->shm && ctx->ext) return true;
    if (ctx->mem_injected) return false;

#ifdef _WIN32
    return false;
#else
    int fd = shm_open(ctx->shm_name, O_RDWR | O_CREAT, 0666);
    if (fd < 0) {
        HICAR_LOGW(CL_TAG, "shm_open('%s') failed errno=%d", ctx->shm_name, errno);
        return false;
    }
    (void)fchmod(fd, 0666);

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return false;
    }
    if ((size_t)st.st_size < (size_t)CLUSTER_SHM_V2_SIZE) {
        if (ftruncate(fd, (off_t)CLUSTER_SHM_V2_SIZE) != 0) {
            HICAR_LOGW(CL_TAG, "ftruncate('%s', %u) failed errno=%d",
                       ctx->shm_name, (unsigned)CLUSTER_SHM_V2_SIZE, errno);
            close(fd);
            return false;
        }
    }

    void *p = mmap(NULL, CLUSTER_SHM_V2_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) {
        HICAR_LOGW(CL_TAG, "mmap('%s', %u) failed errno=%d",
                   ctx->shm_name, (unsigned)CLUSTER_SHM_V2_SIZE, errno);
        close(fd);
        return false;
    }

    ctx->shm_fd  = fd;
    ctx->raw_mem = p;
    ctx->shm     = (cluster_h264_shm_t *)p;
    ctx->ext     = (cluster_h264_shm_ext_t *)((uint8_t *)p + CLUSTER_SHM_BASE_SIZE);
    return true;
#endif
}

/* Strict V2 atomic write commit (HOT PATH: 0 syscalls, 0 locks, 0 blocking, <5 us). */
static void cl_shm_commit_bytes(hicar_cluster_shm_t *ctx, const uint8_t *data, size_t n) {
    if (!ctx || !ctx->shm || !ctx->ext || !data || n == 0u) return;
    if (n >= (size_t)(CLUSTER_RING_SIZE - 4096u)) return;

    cluster_h264_shm_t *shm     = ctx->shm;
    cluster_h264_shm_ext_t *ext = ctx->ext;
    uint32_t total              = shm->total_bytes;

    /* 1. Publish V2 identity + write_begin BEFORE ring memcpy */
    ext->ext_magic   = CLUSTER_SHM_EXT_MAGIC;
    ext->reserved[0] = cl_make_reserved0(ctx->brand_id);
    ext->reserved[1] = ctx->self_pid;
    ext->write_begin = total + (uint32_t)n;
    cl_full_barrier();

    /* 2. Circular ring memcpy */
    uint32_t pos = total & CLUSTER_RING_MASK;
    size_t first = (size_t)(CLUSTER_RING_SIZE - pos);
    if (first >= n) {
        memcpy(&shm->ring[pos], data, n);
    } else {
        memcpy(&shm->ring[pos], data, first);
        memcpy(&shm->ring[0], data + first, n - first);
    }

    /* 3. Publish write_pos / total_bytes / flags AFTER ring memcpy */
    cl_full_barrier();
    uint32_t new_total = total + (uint32_t)n;
    shm->magic         = CLUSTER_SHM_MAGIC;
    shm->write_pos     = new_total & CLUSTER_RING_MASK;
    shm->total_bytes   = new_total;
    shm->flags         = cl_make_active_flags(cl_next_hb(ctx));

    ctx->bytes_written += (uint64_t)n;
    ctx->writes_count++;
}

static void cl_shm_publish_heartbeat(hicar_cluster_shm_t *ctx) {
    if (!ctx || !ctx->shm || !ctx->ext) return;
    if (cl_shm_occupied_by_other(ctx)) return;
    cluster_h264_shm_t *shm     = ctx->shm;
    cluster_h264_shm_ext_t *ext = ctx->ext;
    ext->ext_magic   = CLUSTER_SHM_EXT_MAGIC;
    ext->reserved[0] = cl_make_reserved0(ctx->brand_id);
    ext->reserved[1] = ctx->self_pid;
    cl_full_barrier();
    shm->magic       = CLUSTER_SHM_MAGIC;
    shm->flags       = cl_make_active_flags(cl_next_hb(ctx));
    ctx->heartbeats++;
}

/* ============================================================================
 * 6. Streaming Annex-B State Machine (Cross-Fragment SPS/PPS Cache & Auto-Prepend)
 * ============================================================================ */

typedef struct cl_out_batch {
    hicar_cluster_shm_t *ctx;
    uint8_t              buf[4096];
    size_t               len;
} cl_out_batch_t;

static void batch_flush(cl_out_batch_t *b) {
    if (b->len > 0u) {
        cl_shm_commit_bytes(b->ctx, b->buf, b->len);
        b->len = 0u;
    }
}

static void batch_emit(cl_out_batch_t *b, const uint8_t *src, size_t n) {
    while (n > 0u) {
        size_t avail = sizeof(b->buf) - b->len;
        if (avail == 0u) {
            batch_flush(b);
            avail = sizeof(b->buf);
        }
        size_t chunk = HICAR_MIN(avail, n);
        memcpy(b->buf + b->len, src, chunk);
        b->len += chunk;
        src    += chunk;
        n      -= chunk;
    }
}

static void batch_emit_byte(cl_out_batch_t *b, uint8_t v) {
    if (b->len >= sizeof(b->buf)) {
        batch_flush(b);
    }
    b->buf[b->len++] = v;
}

static void cl_finalize_nal_capture(hicar_cluster_shm_t *ctx) {
    if (ctx->nal_cap_type == 7 && ctx->nal_cap_len > 0u &&
        ctx->nal_cap_len <= sizeof(ctx->cached_sps)) {
        memcpy(ctx->cached_sps, ctx->nal_cap_buf, ctx->nal_cap_len);
        ctx->cached_sps_len = ctx->nal_cap_len;
        ctx->au_sent_sps    = true;
        uint32_t w = 0u, h = 0u;
        if (hicar_cluster_parse_sps_dimensions(ctx->cached_sps, ctx->cached_sps_len, &w, &h)) {
            if (w != ctx->src_w || h != ctx->src_h) {
                ctx->src_w       = w;
                ctx->src_h       = h;
                ctx->state_dirty = 1u;
            }
        }
    } else if (ctx->nal_cap_type == 8 && ctx->nal_cap_len > 0u &&
               ctx->nal_cap_len <= sizeof(ctx->cached_pps)) {
        memcpy(ctx->cached_pps, ctx->nal_cap_buf, ctx->nal_cap_len);
        ctx->cached_pps_len = ctx->nal_cap_len;
        ctx->au_sent_pps    = true;
    }
    ctx->nal_cap_type = 0;
    ctx->nal_cap_len  = 0u;
}

static inline void cl_cap_append_byte(hicar_cluster_shm_t *ctx, uint8_t v) {
    if (ctx->nal_cap_type == 7 || ctx->nal_cap_type == 8) {
        if (ctx->nal_cap_len < sizeof(ctx->nal_cap_buf)) {
            ctx->nal_cap_buf[ctx->nal_cap_len++] = v;
        } else {
            ctx->nal_cap_type = 0;
            ctx->nal_cap_len  = 0u;
        }
    }
}

static void cl_reset_parser_state(hicar_cluster_shm_t *ctx) {
    ctx->nal_cap_type = 0;
    ctx->nal_cap_len  = 0u;
    ctx->zero_run     = 0u;
    ctx->have_sc      = false;
    ctx->sc_len       = 0u;
    ctx->au_sent_sps  = false;
    ctx->au_sent_pps  = false;
}

int hicar_cluster_shm_feed_bytes(hicar_cluster_shm_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || !data || len == 0u) return 0;
    if (ctx->streaming_allowed == 0u) return 0;

    (void)cl_atomic_inc(&ctx->feed_inflight);
    cl_full_barrier();
    if (ctx->streaming_allowed == 0u || !ctx->shm || !ctx->ext) {
        (void)cl_atomic_dec(&ctx->feed_inflight);
        return 0;
    }

    cl_out_batch_t batch;
    batch.ctx = ctx;
    batch.len = 0u;

    for (size_t i = 0u; i < len; i++) {
        uint8_t b = data[i];

        if (ctx->have_sc) {
            cl_finalize_nal_capture(ctx);

            uint8_t ntype = b & 0x1Fu;
            if (ntype == 7u || ntype == 8u) {
                ctx->nal_cap_type   = (int)ntype;
                ctx->nal_cap_buf[0] = b;
                ctx->nal_cap_len    = 1u;
            } else if (ntype == 9u) {
                ctx->au_sent_sps = false;
                ctx->au_sent_pps = false;
            } else if (ntype == 5u) {
                bool need_prepend = (!ctx->au_sent_sps || !ctx->au_sent_pps ||
                                     ctx->force_sps_pps_next_idr != 0u);
                if (need_prepend && ctx->cached_sps_len > 0u && ctx->cached_pps_len > 0u) {
                    batch_emit(&batch, k_sc4, sizeof(k_sc4));
                    batch_emit(&batch, ctx->cached_sps, ctx->cached_sps_len);
                    batch_emit(&batch, k_sc4, sizeof(k_sc4));
                    batch_emit(&batch, ctx->cached_pps, ctx->cached_pps_len);
                    ctx->au_sent_sps = true;
                    ctx->au_sent_pps = true;
                    ctx->sps_pps_prepends++;
                }
                ctx->need_initial_sps_pps   = 0u;
                ctx->force_sps_pps_next_idr = 0u;
            }

            if (ctx->sc_len == 3u) {
                batch_emit(&batch, k_sc3, sizeof(k_sc3));
            } else {
                batch_emit(&batch, k_sc4, sizeof(k_sc4));
            }
            batch_emit_byte(&batch, b);
            ctx->have_sc  = false;
            ctx->sc_len   = 0u;
            ctx->zero_run = 0u;
            continue;
        }

        if (b == 0x00u) {
            if (ctx->zero_run < 3u) {
                ctx->zero_run++;
            } else {
                batch_emit_byte(&batch, 0x00u);
                cl_cap_append_byte(ctx, 0x00u);
            }
        } else if (b == 0x01u && ctx->zero_run >= 2u) {
            ctx->sc_len   = (ctx->zero_run >= 3u) ? 4u : 3u;
            ctx->zero_run = 0u;
            ctx->have_sc  = true;
        } else {
            while (ctx->zero_run > 0u) {
                batch_emit_byte(&batch, 0x00u);
                cl_cap_append_byte(ctx, 0x00u);
                ctx->zero_run--;
            }
            batch_emit_byte(&batch, b);
            cl_cap_append_byte(ctx, b);
        }
    }

    batch_flush(&batch);
    (void)cl_atomic_dec(&ctx->feed_inflight);
    return 0;
}

int hicar_cluster_shm_flush_au(hicar_cluster_shm_t *ctx) {
    if (!ctx) return 0;
    if (ctx->streaming_allowed == 0u) return 0;

    (void)cl_atomic_inc(&ctx->feed_inflight);
    cl_full_barrier();
    if (ctx->streaming_allowed == 0u || !ctx->shm || !ctx->ext) {
        (void)cl_atomic_dec(&ctx->feed_inflight);
        return 0;
    }

    uint8_t tail_buf[24];
    size_t tlen = 0u;

    while (ctx->zero_run > 0u) {
        tail_buf[tlen++] = 0x00u;
        cl_cap_append_byte(ctx, 0x00u);
        ctx->zero_run--;
    }
    if (ctx->have_sc) {
        const uint8_t *sc = (ctx->sc_len == 3u) ? k_sc3 : k_sc4;
        size_t sl = (ctx->sc_len == 3u) ? 3u : 4u;
        memcpy(tail_buf + tlen, sc, sl);
        tlen += sl;
        ctx->have_sc = false;
        ctx->sc_len  = 0u;
    }

    cl_finalize_nal_capture(ctx);

    memcpy(tail_buf + tlen, k_au_tail, sizeof(k_au_tail));
    tlen += sizeof(k_au_tail);

    cl_shm_commit_bytes(ctx, tail_buf, tlen);

    ctx->au_sent_sps = false;
    ctx->au_sent_pps = false;
    ctx->au_flushes++;

    (void)cl_atomic_dec(&ctx->feed_inflight);
    return 0;
}

/* ============================================================================
 * 7. Lifecycle & Control-Path State Machine
 * ============================================================================ */

static void cl_wait_hotpath_quiesce(hicar_cluster_shm_t *ctx) {
    ctx->streaming_allowed = 0u;
    cl_full_barrier();
    for (unsigned i = 0u; i < 2000u; i++) {
        if (ctx->feed_inflight == 0u) break;
        cl_full_barrier();
    }
}

hicar_cluster_shm_t *hicar_cluster_shm_create(const hicar_cluster_shm_config_t *cfg) {
    hicar_cluster_shm_t *ctx = (hicar_cluster_shm_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    ctx->shm_fd = -1;
    snprintf(ctx->shm_name, sizeof(ctx->shm_name), "%s",
             (cfg && cfg->shm_name && cfg->shm_name[0]) ? cfg->shm_name : CLUSTER_SHM_NAME);
    snprintf(ctx->state_path, sizeof(ctx->state_path), "%s",
             (cfg && cfg->state_path && cfg->state_path[0]) ? cfg->state_path : HICAR_CLUSTER_STATE_PATH);
    snprintf(ctx->cl_status_path, sizeof(ctx->cl_status_path), "%s",
             (cfg && cfg->cl_status_path && cfg->cl_status_path[0])
                 ? cfg->cl_status_path : HICAR_CLUSTER_CL_STATUS_PATH);
    snprintf(ctx->iccoa_active_path, sizeof(ctx->iccoa_active_path), "%s",
             (cfg && cfg->iccoa_active_path && cfg->iccoa_active_path[0])
                 ? cfg->iccoa_active_path : HICAR_CLUSTER_ICCOA_ACTIVE_PATH);
    snprintf(ctx->no_cluster_path, sizeof(ctx->no_cluster_path), "%s",
             (cfg && cfg->no_cluster_path && cfg->no_cluster_path[0])
                 ? cfg->no_cluster_path : HICAR_CLUSTER_NO_CLUSTER_PATH);
    snprintf(ctx->disable_file_path, sizeof(ctx->disable_file_path), "%s",
             (cfg && cfg->disable_file_path && cfg->disable_file_path[0])
                 ? cfg->disable_file_path : HICAR_CLUSTER_DISABLE_PATH);
    snprintf(ctx->conf_app_path, sizeof(ctx->conf_app_path), "%s",
             (cfg && cfg->conf_app_path && cfg->conf_app_path[0])
                 ? cfg->conf_app_path : HICAR_CLUSTER_CONF_APP_PATH);
    snprintf(ctx->conf_persist_path, sizeof(ctx->conf_persist_path), "%s",
             (cfg && cfg->conf_persist_path && cfg->conf_persist_path[0])
                 ? cfg->conf_persist_path : HICAR_CLUSTER_CONF_PERSIST_PATH);
    snprintf(ctx->conf_tmp_path, sizeof(ctx->conf_tmp_path), "%s",
             (cfg && cfg->conf_tmp_path && cfg->conf_tmp_path[0])
                 ? cfg->conf_tmp_path : HICAR_CLUSTER_CONF_TMP_PATH);
    snprintf(ctx->mode_tmp_path, sizeof(ctx->mode_tmp_path), "%s",
             (cfg && cfg->mode_tmp_path && cfg->mode_tmp_path[0])
                 ? cfg->mode_tmp_path : HICAR_CLUSTER_MODE_TMP_PATH);
    snprintf(ctx->mode_persist_path, sizeof(ctx->mode_persist_path), "%s",
             (cfg && cfg->mode_persist_path && cfg->mode_persist_path[0])
                 ? cfg->mode_persist_path : HICAR_CLUSTER_MODE_PERSIST_PATH);

    ctx->castd_port           = (cfg && cfg->castd_port > 0) ? cfg->castd_port : HICAR_CLUSTER_CASTD_PORT;
    ctx->disable_castd_notify = (cfg != NULL) && cfg->disable_castd_notify;
    ctx->self_pid             = (cfg && cfg->self_pid_override > 0u)
                              ? cfg->self_pid_override : cl_current_pid();
    ctx->brand_id             = 1u; /* Huawei default */
    ctx->src_w                = HICAR_DEFAULT_VIDEO_W;
    ctx->src_h                = HICAR_DEFAULT_VIDEO_H;
    ctx->fps                  = HICAR_DEFAULT_FPS;
    ctx->cfg_enabled          = true;
    ctx->cfg_keep_video_in_bg = true;

    hicar_cluster_shm_reload_config(ctx);
    return ctx;
}

void hicar_cluster_shm_destroy(hicar_cluster_shm_t *ctx) {
    if (!ctx) return;
    hicar_cluster_shm_release(ctx);
#ifndef _WIN32
    if (!ctx->mem_injected && ctx->raw_mem) {
        (void)munmap(ctx->raw_mem, CLUSTER_SHM_V2_SIZE);
    }
    if (!ctx->mem_injected && ctx->shm_fd >= 0) {
        close(ctx->shm_fd);
    }
#endif
    ctx->raw_mem = NULL;
    ctx->shm     = NULL;
    ctx->ext     = NULL;
    ctx->shm_fd  = -1;
    free(ctx);
}

int hicar_cluster_shm_attach_mem(hicar_cluster_shm_t *ctx, void *mem, size_t mem_size,
                                 uint32_t self_pid) {
    if (!ctx || !mem || mem_size < CLUSTER_SHM_V2_SIZE) {
        return HICAR_ERR_INVAL;
    }
    cl_wait_hotpath_quiesce(ctx);
#ifndef _WIN32
    if (!ctx->mem_injected && ctx->raw_mem) {
        (void)munmap(ctx->raw_mem, CLUSTER_SHM_V2_SIZE);
    }
    if (!ctx->mem_injected && ctx->shm_fd >= 0) {
        close(ctx->shm_fd);
        ctx->shm_fd = -1;
    }
#endif
    ctx->raw_mem      = mem;
    ctx->shm          = (cluster_h264_shm_t *)mem;
    ctx->ext          = (cluster_h264_shm_ext_t *)((uint8_t *)mem + CLUSTER_SHM_BASE_SIZE);
    ctx->mem_injected = true;
    if (self_pid > 0u) {
        ctx->self_pid = self_pid;
    }
    return HICAR_OK;
}

void hicar_cluster_shm_set_peer_info(hicar_cluster_shm_t *ctx,
                                     uint8_t brand_id,
                                     const char *model,
                                     const char *product_name,
                                     uint16_t vid) {
    if (!ctx) return;
    ctx->brand_id   = brand_id;
    ctx->probed_vid = vid;
    snprintf(ctx->model, sizeof(ctx->model), "%s", model ? model : "");
    snprintf(ctx->product_name, sizeof(ctx->product_name), "%s", product_name ? product_name : "");
    ctx->state_dirty = 1u;
    if (ctx->active) {
        cl_write_source_state(ctx, true, ctx->reconnecting);
    }
}

void hicar_cluster_shm_set_video_info(hicar_cluster_shm_t *ctx,
                                      uint32_t src_w, uint32_t src_h, uint32_t fps) {
    if (!ctx) return;
    bool changed = false;
    if (src_w > 0u && src_h > 0u && (src_w != ctx->src_w || src_h != ctx->src_h)) {
        ctx->src_w = src_w;
        ctx->src_h = src_h;
        changed = true;
    }
    if (fps > 0u && fps != ctx->fps) {
        ctx->fps = fps;
        changed = true;
    }
    if (changed) {
        ctx->state_dirty = 1u;
    }
}

void hicar_cluster_shm_seed_sps_pps(hicar_cluster_shm_t *ctx,
                                    const uint8_t *sps, size_t sps_len,
                                    const uint8_t *pps, size_t pps_len) {
    if (!ctx) return;
    if (sps && sps_len > 0u && sps_len <= sizeof(ctx->cached_sps)) {
        memcpy(ctx->cached_sps, sps, sps_len);
        ctx->cached_sps_len = sps_len;
        uint32_t w = 0u, h = 0u;
        if (hicar_cluster_parse_sps_dimensions(sps, sps_len, &w, &h)) {
            ctx->src_w       = w;
            ctx->src_h       = h;
            ctx->state_dirty = 1u;
        }
    }
    if (pps && pps_len > 0u && pps_len <= sizeof(ctx->cached_pps)) {
        memcpy(ctx->cached_pps, pps, pps_len);
        ctx->cached_pps_len = pps_len;
    }
}

bool hicar_cluster_shm_activate(hicar_cluster_shm_t *ctx, uint64_t now_ms, bool yield_active) {
    if (!ctx) return false;

    if (!ctx->active && !ctx->reconnecting &&
        ctx->last_activate_attempt_ms != 0u &&
        now_ms >= ctx->last_activate_attempt_ms &&
        (now_ms - ctx->last_activate_attempt_ms) < 1000u) {
        return false;
    }
    ctx->last_activate_attempt_ms = (now_ms != 0u) ? now_ms : 1u;

    if (ctx->last_cfg_poll_ms == 0u || now_ms < ctx->last_cfg_poll_ms ||
        (now_ms - ctx->last_cfg_poll_ms) >= 1000u) {
        hicar_cluster_shm_reload_config(ctx);
        ctx->last_cfg_poll_ms = (now_ms != 0u) ? now_ms : 1u;
        ctx->last_mode_poll_ms = ctx->last_cfg_poll_ms;
    } else if (ctx->last_mode_poll_ms == 0u || now_ms < ctx->last_mode_poll_ms ||
               (now_ms - ctx->last_mode_poll_ms) >= (uint64_t)HICAR_CLUSTER_MODE_POLL_MS) {
        cl_sync_cluster_mode(ctx);
        ctx->last_mode_poll_ms = (now_ms != 0u) ? now_ms : 1u;
    }

    if (!cl_effective_enabled(ctx)) {
        if (ctx->active || ctx->reconnecting) {
            hicar_cluster_shm_release(ctx);
        }
        return false;
    }

    bool cl_rx     = hicar_cluster_check_cl_status_rx(ctx->cl_status_path);
    bool iccoa_act = hicar_cluster_check_iccoa_active(ctx->iccoa_active_path);
    ctx->last_cl_poll_ms = (now_ms != 0u) ? now_ms : 1u;
    if (yield_active || cl_rx || iccoa_act) {
        if (yield_active || cl_rx) {
            if (!ctx->blocked_by_carplay) {
                ctx->blocked_by_carplay = true;
                ctx->carplay_blocks++;
            }
        }
        if (iccoa_act) {
            if (!ctx->blocked_by_iccoa) {
                ctx->blocked_by_iccoa = true;
                ctx->iccoa_blocks++;
            }
        }
        if (ctx->active || ctx->reconnecting) {
            hicar_cluster_shm_release(ctx);
        }
        return false;
    }

    if (!cl_ensure_shm_mapped(ctx)) {
        return false;
    }

    if (cl_shm_occupied_by_other(ctx)) {
        if (!ctx->blocked_by_carplay) {
            ctx->blocked_by_carplay = true;
            ctx->carplay_blocks++;
        }
        if (ctx->active || ctx->reconnecting) {
            hicar_cluster_shm_release(ctx);
        }
        return false;
    }

    ctx->blocked_by_carplay = false;
    ctx->blocked_by_iccoa   = false;

    if (ctx->reconnecting) {
        ctx->reconnecting          = false;
        ctx->reconnect_deadline_ms = 0u;
        cl_reset_parser_state(ctx);
        ctx->need_initial_sps_pps  = 1u;
        ctx->active                = true;
        ctx->streaming_allowed     = 1u;
        cl_full_barrier();
        cl_shm_publish_heartbeat(ctx);
        ctx->last_hb_ms = now_ms;
        cl_write_source_state(ctx, true, false);
        HICAR_LOGI(CL_TAG, "Cluster SHM V2 resumed from reconnect grace (brand=%s[%u] pid=%u)",
                   cl_brand_id_to_name(ctx->brand_id), (unsigned)ctx->brand_id,
                   (unsigned)ctx->self_pid);
        return true;
    }

    if (ctx->active && ctx->streaming_allowed != 0u) {
        return false;
    }

    cl_notify_castd_stop_cluster(ctx);

    if (hicar_cluster_check_cl_status_rx(ctx->cl_status_path) ||
        hicar_cluster_check_iccoa_active(ctx->iccoa_active_path) ||
        cl_shm_occupied_by_other(ctx)) {
        ctx->blocked_by_carplay = true;
        ctx->carplay_blocks++;
        return false;
    }

    cl_reset_parser_state(ctx);
    ctx->need_initial_sps_pps = 1u;

    if (ctx->shm->magic != CLUSTER_SHM_MAGIC) {
        ctx->shm->write_pos   = 0u;
        ctx->shm->total_bytes = 0u;
    }
    ctx->ext->ext_magic   = CLUSTER_SHM_EXT_MAGIC;
    ctx->ext->write_begin = ctx->shm->total_bytes;
    ctx->ext->reserved[0] = cl_make_reserved0(ctx->brand_id);
    ctx->ext->reserved[1] = ctx->self_pid;
    cl_full_barrier();
    ctx->shm->magic       = CLUSTER_SHM_MAGIC;
    ctx->shm->flags       = cl_make_active_flags(cl_next_hb(ctx));

    ctx->active            = true;
    ctx->reconnecting      = false;
    ctx->streaming_allowed = 1u;
    ctx->last_hb_ms        = now_ms;
    cl_full_barrier();

    cl_write_source_state(ctx, true, false);
    HICAR_LOGI(CL_TAG, "Cluster SHM V2 ACTIVATED (brand=%s[%u] model='%s' vid=0x%04x %ux%u@%ufps pid=%u keep_bg=%d)",
               cl_brand_id_to_name(ctx->brand_id), (unsigned)ctx->brand_id,
               ctx->model, (unsigned)ctx->probed_vid,
               (unsigned)ctx->src_w, (unsigned)ctx->src_h, (unsigned)ctx->fps,
               (unsigned)ctx->self_pid, ctx->cfg_keep_video_in_bg ? 1 : 0);
    return true;
}

void hicar_cluster_shm_release(hicar_cluster_shm_t *ctx) {
    if (!ctx) return;

    bool was_live = (ctx->active || ctx->reconnecting || ctx->streaming_allowed != 0u);
    cl_wait_hotpath_quiesce(ctx);

    ctx->active                   = false;
    ctx->reconnecting             = false;
    ctx->reconnect_deadline_ms    = 0u;
    ctx->last_activate_attempt_ms = 0u;
    cl_reset_parser_state(ctx);

    /* Safe PID-owned clear: NEVER disturb CarPlay or ICCOA if they already took over! */
    if (ctx->shm && ctx->ext && cl_shm_owned_by_self(ctx)) {
        cl_full_barrier();
        ctx->shm->flags &= ~CLUSTER_SHM_FLAG_ACTIVE;
        cl_full_barrier();
    }

    if (was_live) {
        cl_write_source_state(ctx, false, false);
        HICAR_LOGI(CL_TAG, "Cluster SHM V2 released cleanly (pid=%u bytes=%llu prepends=%llu flushes=%llu)",
                   (unsigned)ctx->self_pid,
                   (unsigned long long)ctx->bytes_written,
                   (unsigned long long)ctx->sps_pps_prepends,
                   (unsigned long long)ctx->au_flushes);
    }
}

void hicar_cluster_shm_begin_reconnect(hicar_cluster_shm_t *ctx, uint64_t now_ms, uint32_t grace_ms) {
    if (!ctx) return;
    if (!ctx->active && !ctx->reconnecting) return;

    uint32_t g = (grace_ms > 0u) ? grace_ms : HICAR_CLUSTER_RECONNECT_GRACE_MS;

    cl_wait_hotpath_quiesce(ctx);
    if (hicar_cluster_check_cl_status_rx(ctx->cl_status_path) ||
        hicar_cluster_check_iccoa_active(ctx->iccoa_active_path) ||
        cl_shm_occupied_by_other(ctx)) {
        hicar_cluster_shm_release(ctx);
        return;
    }

    ctx->reconnecting             = true;
    ctx->active                   = true;
    ctx->reconnect_deadline_ms    = now_ms + (uint64_t)g;
    ctx->last_activate_attempt_ms = 0u;
    ctx->last_hb_ms               = now_ms;
    cl_shm_publish_heartbeat(ctx);
    cl_write_source_state(ctx, true, true);
    HICAR_LOGI(CL_TAG, "Cluster SHM V2 entering reconnect grace (%ums, reconnecting=1)", (unsigned)g);
}

void hicar_cluster_shm_mark_idr_requested(hicar_cluster_shm_t *ctx) {
    if (!ctx) return;
    ctx->force_sps_pps_next_idr = 1u;
    cl_full_barrier();
}

bool hicar_cluster_shm_poll_idr_req(hicar_cluster_shm_t *ctx,
                                    const char *idr_req_path,
                                    uint64_t now_ms) {
    if (!ctx) return false;
    const char *path = (idr_req_path && idr_req_path[0])
                     ? idr_req_path : HICAR_CLUSTER_IDR_REQ_PATH;

    if (ctx->last_idr_poll_ms != 0u && now_ms >= ctx->last_idr_poll_ms &&
        (now_ms - ctx->last_idr_poll_ms) < (uint64_t)HICAR_CLUSTER_IDR_POLL_MS) {
        return false;
    }
    ctx->last_idr_poll_ms = (now_ms != 0u) ? now_ms : 1u;

    struct stat ist;
    if (stat(path, &ist) == 0) {
        char cur_val[64];
        cur_val[0] = '\0';
        (void)cl_read_small_file(path, cur_val, sizeof(cur_val));
        int64_t mtime_now = (int64_t)ist.st_mtime;
        if (!ctx->has_idr_baseline) {
            ctx->has_idr_baseline = true;
            ctx->last_idr_mtime   = mtime_now;
            snprintf(ctx->last_idr_val, sizeof(ctx->last_idr_val), "%s", cur_val);
            return false;
        }
        if (mtime_now != ctx->last_idr_mtime || strcmp(cur_val, ctx->last_idr_val) != 0) {
            ctx->last_idr_mtime = mtime_now;
            snprintf(ctx->last_idr_val, sizeof(ctx->last_idr_val), "%s", cur_val);
            hicar_cluster_shm_mark_idr_requested(ctx);
            return true;
        }
    } else {
        ctx->has_idr_baseline = true;
        ctx->last_idr_mtime   = 0;
        ctx->last_idr_val[0]  = '\0';
    }
    return false;
}

void hicar_cluster_shm_tick(hicar_cluster_shm_t *ctx, uint64_t now_ms, bool yield_active) {
    if (!ctx) return;

    if (ctx->last_cfg_poll_ms == 0u || now_ms < ctx->last_cfg_poll_ms ||
        (now_ms - ctx->last_cfg_poll_ms) >= 1000u) {
        hicar_cluster_shm_reload_config(ctx);
        ctx->last_cfg_poll_ms = (now_ms != 0u) ? now_ms : 1u;
        ctx->last_mode_poll_ms = ctx->last_cfg_poll_ms;
    } else if (ctx->last_mode_poll_ms == 0u || now_ms < ctx->last_mode_poll_ms ||
               (now_ms - ctx->last_mode_poll_ms) >= (uint64_t)HICAR_CLUSTER_MODE_POLL_MS) {
        cl_sync_cluster_mode(ctx);
        ctx->last_mode_poll_ms = (now_ms != 0u) ? now_ms : 1u;
    }

    if (!cl_effective_enabled(ctx)) {
        if (ctx->active || ctx->reconnecting) {
            HICAR_LOGI(CL_TAG, "Cluster bypass disabled (mode=%s enabled=%d switch=%d) -> releasing",
                       cl_mode_to_str(ctx->user_mode),
                       ctx->cfg_enabled ? 1 : 0, ctx->switch_disabled ? 1 : 0);
            hicar_cluster_shm_release(ctx);
        }
        return;
    }

    /* Instant live re-activation when user switches stock -> hicar during active streaming */
    if (!ctx->active && !ctx->reconnecting) {
        if (ctx->stream_live && !yield_active) {
            if (hicar_cluster_shm_activate(ctx, now_ms, false)) {
                hicar_cluster_shm_mark_idr_requested(ctx);
                HICAR_LOGI(CL_TAG, "Cluster bypass re-activated live (mode=%s seq=%u) -> armed SPS/PPS+IDR",
                           cl_mode_to_str(ctx->user_mode), (unsigned)ctx->mode_seq);
            }
        }
        return;
    }

    bool cl_rx     = false;
    bool iccoa_act = false;
    if (!yield_active &&
        (ctx->last_cl_poll_ms == 0u || now_ms < ctx->last_cl_poll_ms ||
         (now_ms - ctx->last_cl_poll_ms) >= 200u)) {
        cl_rx     = hicar_cluster_check_cl_status_rx(ctx->cl_status_path);
        iccoa_act = hicar_cluster_check_iccoa_active(ctx->iccoa_active_path);
        ctx->last_cl_poll_ms = (now_ms != 0u) ? now_ms : 1u;
    }
    bool shm_other = cl_shm_occupied_by_other(ctx);
    if (yield_active || cl_rx || iccoa_act || shm_other) {
        if (yield_active || cl_rx || shm_other) {
            if (!ctx->blocked_by_carplay) {
                ctx->blocked_by_carplay = true;
                ctx->carplay_blocks++;
            }
        }
        if (iccoa_act) {
            if (!ctx->blocked_by_iccoa) {
                ctx->blocked_by_iccoa = true;
                ctx->iccoa_blocks++;
            }
        }
        HICAR_LOGW(CL_TAG, "Cluster SHM yield (yield=%d cl_rx=%d iccoa=%d shm_other=%d reconnecting=%d)",
                   yield_active ? 1 : 0, cl_rx ? 1 : 0, iccoa_act ? 1 : 0,
                   shm_other ? 1 : 0, ctx->reconnecting ? 1 : 0);
        hicar_cluster_shm_release(ctx);
        return;
    }
    ctx->blocked_by_carplay = false;
    ctx->blocked_by_iccoa   = false;

    if (ctx->reconnecting) {
        if (now_ms >= ctx->reconnect_deadline_ms) {
            HICAR_LOGW(CL_TAG, "Cluster SHM reconnect grace expired -> releasing cleanly");
            hicar_cluster_shm_release(ctx);
            return;
        }
    }

    if (!ctx->active) {
        return;
    }

    bool need_hb = (ctx->last_hb_ms == 0u || now_ms < ctx->last_hb_ms ||
                    (now_ms - ctx->last_hb_ms) >= 1000u);
    if (need_hb) {
        cl_shm_publish_heartbeat(ctx);
        cl_write_source_state(ctx, true, ctx->reconnecting);
        ctx->last_hb_ms = now_ms;
    } else if (ctx->state_dirty != 0u) {
        cl_write_source_state(ctx, true, ctx->reconnecting);
    }
}

bool hicar_cluster_shm_is_active(const hicar_cluster_shm_t *ctx) {
    return ctx != NULL && ctx->active;
}

bool hicar_cluster_shm_is_reconnecting(const hicar_cluster_shm_t *ctx) {
    return ctx != NULL && ctx->reconnecting;
}

bool hicar_cluster_shm_keep_video_in_bg_active(const hicar_cluster_shm_t *ctx) {
    return ctx != NULL && ctx->active && cl_effective_enabled(ctx) &&
           ctx->cfg_keep_video_in_bg;
}

void hicar_cluster_shm_get_stats(const hicar_cluster_shm_t *ctx, hicar_cluster_shm_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx) return;
    out->enabled            = ctx->cfg_enabled;
    out->effective_enabled  = cl_effective_enabled(ctx);
    out->stream_live        = ctx->stream_live;
    out->user_mode          = ctx->user_mode;
    out->mode_seq           = ctx->mode_seq;
    out->keep_video_in_bg   = ctx->cfg_keep_video_in_bg;
    out->active             = ctx->active;
    out->reconnecting       = ctx->reconnecting;
    out->blocked_by_carplay = ctx->blocked_by_carplay;
    out->blocked_by_iccoa   = ctx->blocked_by_iccoa;
    out->blocked_by_switch  = ctx->switch_disabled;
    out->brand_id           = ctx->brand_id;
    out->probed_vid         = ctx->probed_vid;
    out->self_pid           = ctx->self_pid;
    out->src_w              = ctx->src_w;
    out->src_h              = ctx->src_h;
    out->fps                = ctx->fps;
    out->cached_sps_len     = ctx->cached_sps_len;
    out->cached_pps_len     = ctx->cached_pps_len;
    out->bytes_written      = ctx->bytes_written;
    out->writes_count       = ctx->writes_count;
    out->au_flushes         = ctx->au_flushes;
    out->sps_pps_prepends   = ctx->sps_pps_prepends;
    out->heartbeats         = ctx->heartbeats;
    out->carplay_blocks     = ctx->carplay_blocks;
    out->iccoa_blocks       = ctx->iccoa_blocks;
    out->castd_notifies     = ctx->castd_notifies;
    out->config_reloads     = ctx->config_reloads;
}
