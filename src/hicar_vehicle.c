#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "hicar_vehicle.h"
#include "hicar_common.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define VEH_TAG "VEHICLE"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET veh_sock_t;
#define VEH_INVALID_SOCK INVALID_SOCKET
#define VEH_CLOSESOCK(s) closesocket(s)
typedef CRITICAL_SECTION veh_mutex_t;
static inline void veh_mutex_init(veh_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void veh_mutex_destroy(veh_mutex_t *m) { DeleteCriticalSection(m); }
static inline void veh_mutex_lock(veh_mutex_t *m)    { EnterCriticalSection(m); }
static inline void veh_mutex_unlock(veh_mutex_t *m)  { LeaveCriticalSection(m); }
static void veh_sleep_ms(uint32_t ms) { Sleep(ms); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
typedef int veh_sock_t;
#define VEH_INVALID_SOCK (-1)
#define VEH_CLOSESOCK(s) close(s)
typedef pthread_mutex_t veh_mutex_t;
static inline void veh_mutex_init(veh_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void veh_mutex_destroy(veh_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void veh_mutex_lock(veh_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void veh_mutex_unlock(veh_mutex_t *m)  { pthread_mutex_unlock(m); }
static void veh_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&ts, NULL);
}
#endif

/* Compile-time verification of 24-byte wire size */
_Static_assert(sizeof(hicar_udp_pkt_t) == 24, "hicar_udp_pkt_t must be exactly 24 bytes");

struct hicar_vehicle {
    veh_mutex_t            mx;
    hicar_vehicle_config_t cfg;
    char                   hud_path[256];
    char                   bridge_path[256];
    char                   cl_status_path[256];
    char                   iccoa_active_path[256];

    hicar_vehicle_status_t status;
    hicar_vehicle_stats_t  stats;

    /* Three-way 0ms coexistence interlock flags */
    int                    carplay_hint;
    int                    usb_apple_present;
    int                    bridge_udp_carplay_active;
    int                    plus_carplay_session_active;
    int                    iccoa_hint;
    int                    last_carplay_active;
    int                    last_iccoa_active;

    uint32_t               bridge_poll_interval_ms;
    uint64_t               last_bridge_check_ms;
    int                    cached_bridge_busy;
    int                    cached_cl_status_rx;
    int                    cached_iccoa_active;
    int                    cached_hud_other_fresh;
    char                   cached_bridge_src[32];
    bool                   has_bridge_cache;

    int                    poweroff_streak;
    int                    poweron_streak;
    int                    saw_poweroff;

    volatile int           stop_req;
    int                    started;
#ifdef _WIN32
    HANDLE                 udp_th;
    HANDLE                 poll_th;
#else
    pthread_t              udp_th;
    pthread_t              poll_th;
    int                    udp_started;
    int                    poll_started;
#endif
};

/* ---- Little-Endian Wire Helpers ---- */

static inline uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* ---- Lightweight JSON Field Helpers (zero external deps) ---- */

static const char *json_find_val(const char *json, const char *key) {
    if (!json || !key) return NULL;
    const char *p = strstr(json, key);
    if (!p) return NULL;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static int json_get_bool(const char *json, const char *key, int *out) {
    const char *p = json_find_val(json, key);
    if (!p) return 0;
    if (strncmp(p, "true", 4) == 0)  { *out = 1; return 1; }
    if (strncmp(p, "false", 5) == 0) { *out = 0; return 1; }
    return 0;
}

static int json_get_int(const char *json, const char *key, int *out) {
    const char *p = json_find_val(json, key);
    if (!p) return 0;
    if (*p != '-' && (*p < '0' || *p > '9')) return 0;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    if (endp == p) return 0;
    *out = (int)v;
    return 1;
}

static int json_get_double(const char *json, const char *key, double *out) {
    const char *p = json_find_val(json, key);
    if (!p) return 0;
    if (*p != '-' && *p != '+' && *p != '.' && (*p < '0' || *p > '9')) return 0;
    char *endp = NULL;
    double v = strtod(p, &endp);
    if (endp == p) return 0;
    *out = v;
    return 1;
}

static int json_get_str(const char *json, const char *key, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    const char *p = json_find_val(json, key);
    if (!p || *p != '"') return 0;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1u < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

/* ---- Local HTTP GET to 127.0.0.1:6030 ---- */

static int veh_local_http_get(int port, const char *path, char *out_body, size_t body_cap, int timeout_ms) {
    if (out_body && body_cap > 0) out_body[0] = '\0';
    if (port <= 0 || !path) return -1;

    veh_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == VEH_INVALID_SOCK) return -1;

#ifdef _WIN32
    DWORD tv = (DWORD)(timeout_ms > 0 ? timeout_ms : 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    int tms = (timeout_ms > 0) ? timeout_ms : 1000;
    tv.tv_sec = tms / 1000;
    tv.tv_usec = (tms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        VEH_CLOSESOCK(fd);
        return -1;
    }

    char req[256];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.0\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n",
                     path, port);
    if (n <= 0 || send(fd, req, (size_t)n, 0) < n) {
        VEH_CLOSESOCK(fd);
        return -1;
    }

    const size_t buf_cap = 16384u;
    char *buf = (char *)malloc(buf_cap);
    if (!buf) {
        VEH_CLOSESOCK(fd);
        return -1;
    }
    size_t tot = 0;
    while (tot + 1u < buf_cap) {
        int r = (int)recv(fd, buf + tot, (int)(buf_cap - 1u - tot), 0);
        if (r <= 0) break;
        tot += (size_t)r;
    }
    VEH_CLOSESOCK(fd);
    buf[tot] = '\0';

    const char *sp = strchr(buf, ' ');
    int code = sp ? atoi(sp + 1) : 0;
    const char *body = strstr(buf, "\r\n\r\n");
    if (body && out_body && body_cap > 0) {
        snprintf(out_body, body_cap, "%s", body + 4);
    }
    free(buf);
    return code;
}

/* ---- Status JSON Parser ---- */

static int map_gear_to_hicar(const char *gear_str, int gear_mode, int reverse_gear) {
    if (reverse_gear) return HICAR_VEH_GEAR_REVERSE;
    if (gear_str && gear_str[0]) {
        char c = (char)toupper((unsigned char)gear_str[0]);
        if (c == 'P') return HICAR_VEH_GEAR_PARK;
        if (c == 'R') return HICAR_VEH_GEAR_REVERSE;
        if (c == 'N') return HICAR_VEH_GEAR_NEUTRAL;
        if (c == 'D' || c == 'S' || c == 'M' || c == 'E' || c == 'B') return HICAR_VEH_GEAR_DRIVE;
    }
    switch (gear_mode) {
        case 1: return HICAR_VEH_GEAR_PARK;
        case 2: return HICAR_VEH_GEAR_REVERSE;
        case 3: return HICAR_VEH_GEAR_NEUTRAL;
        case 4:
        case 5:
        case 6: return HICAR_VEH_GEAR_DRIVE;
        default: return HICAR_VEH_GEAR_UNKNOWN;
    }
}

int hicar_vehicle_parse_status_json(const char *json, hicar_vehicle_status_t *out) {
    if (!json || !json[0] || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->effective_night = -1;
    out->active_conn     = -1;
    out->active_ent_conn = -1;

    int any = 0;
    int bv = 0, iv = 0;
    double dv = 0.0;

    if (json_get_bool(json, "\"effectiveNight\"", &bv)) {
        out->effective_night = bv;
        any = 1;
    }

    const char *veh = strstr(json, "\"vehicle\"");
    const char *vscope = veh ? veh : json;

    if (json_get_double(vscope, "\"speedKmh\"", &dv)) {
        out->speed_kmh = dv;
        any = 1;
    }
    if (json_get_int(vscope, "\"gearMode\"", &iv)) {
        out->gear_mode = iv;
        any = 1;
    }
    if (json_get_str(vscope, "\"gear\"", out->gear_str, sizeof(out->gear_str))) {
        any = 1;
    }
    if (json_get_bool(vscope, "\"reverseGear\"", &bv)) {
        out->reverse_gear = bv;
        any = 1;
    }
    if (json_get_bool(vscope, "\"standstill\"", &bv)) {
        out->standstill = bv;
    }

    out->hicar_gear = map_gear_to_hicar(out->gear_str, out->gear_mode, out->reverse_gear);

    const char *oem = strstr(json, "\"oemOverride\"");
    if (oem && json_get_bool(oem, "\"active\"", &bv)) {
        out->oem_override = bv;
    }

    const char *af = strstr(json, "\"audioFocus\"");
    if (af) {
        if (json_get_int(af, "\"activeConn\"", &iv)) {
            out->active_conn = iv;
            any = 1;
        }
        if (json_get_int(af, "\"activeEntConn\"", &iv)) {
            out->active_ent_conn = iv;
            any = 1;
        }
        /* NEVER infer CarPlay from sticky activeEntConn==162! */
        if (json_get_bool(af, "\"carPlaySessionActive\"", &bv) && bv) {
            out->carplay_active = 1;
        }
    }
    /* Compatibility with flat top-level JSON from VWHicarBridge 127.0.0.1:6036/audio/status */
    if (out->active_conn < 0 && json_get_int(json, "\"activeConn\"", &iv)) {
        out->active_conn = iv;
        any = 1;
    }
    if (out->active_ent_conn < 0 && json_get_int(json, "\"activeEntConn\"", &iv)) {
        out->active_ent_conn = iv;
        any = 1;
    }
    if (json_get_bool(json, "\"carPlaySessionActive\"", &bv) && bv) {
        out->carplay_active = 1;
    }
    if (json_get_bool(json, "\"carplayActive\"", &bv) && bv) {
        out->carplay_active = 1;
    }

    out->valid = any;
    return any ? 0 : -1;
}

/* ---- Bridge State, CarPlay & ICCOA Coexistence Interlock Checks ---- */

static int read_small_file(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap < 2u) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, cap - 1u, f);
    fclose(f);
    buf[n] = '\0';
    return (int)n;
}

static int ci_contains(const char *hay, const char *needle);

static int check_bridge_carplay_yield(const char *bridge_path, char *out_src, size_t src_cap) {
    if (out_src && src_cap > 0u) out_src[0] = '\0';
    if (!bridge_path || !bridge_path[0]) return 0;

    struct stat st;
    if (stat(bridge_path, &st) != 0) return 0;
    time_t now = time(NULL);
    if (now > st.st_mtime && (now - st.st_mtime) > HICAR_VEHICLE_BRIDGE_STALE_SEC) {
        return 0;
    }

    /* 4096 B buffer prevents truncating lines past offset 1100B (e.g. current_view=Cm_0409) */
    char buf[4096];
    if (read_small_file(bridge_path, buf, sizeof(buf)) <= 0) return 0;

    int busy = 0;
    const char *p = buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        while (len > 0u && p[len - 1u] == '\r') {
            len--;
        }

        char line[256];
        size_t copy_len = (len < sizeof(line) - 1u) ? len : (sizeof(line) - 1u);
        memcpy(line, p, copy_len);
        line[copy_len] = '\0';

        if (strncmp(line, "real_carplay_src=", 17u) == 0 && out_src && src_cap > 0u) {
            snprintf(out_src, src_cap, "%s", line + 17u);
        } else if (strncmp(line, "real_carplay_busy=", 18u) == 0) {
            const char *val = line + 18u;
            if (strncmp(val, "true", 4u) == 0 || val[0] == '1') {
                busy = 1;
            }
        } else if (strncmp(line, "CARPLAY_ACTIVE=", 15u) == 0 ||
                   strncmp(line, "carplay_active=", 15u) == 0) {
            const char *val = line + 15u;
            if (strncmp(val, "true", 4u) == 0 || val[0] == '1') {
                busy = 1;
                if (out_src && src_cap > 0u && out_src[0] == '\0') {
                    snprintf(out_src, src_cap, "CARPLAY_ACTIVE");
                }
            }
        } else if (strncmp(line, "native59=", 9u) == 0) {
            if (ci_contains(line + 9u, "carplay")) {
                busy = 1;
            }
        } else if (strncmp(line, "current_view=", 13u) == 0) {
            if (strstr(line + 13u, "Cm_0409") != NULL) {
                busy = 1;
            }
        }

        if (!eol) break;
        p = eol + 1;
    }
    return busy;
}

static int check_hud_file_owned_by_other(const char *hud_path) {
    char buf[2048];
    if (read_small_file(hud_path, buf, sizeof(buf)) <= 0) return 0;
    if (strstr(buf, "session_active:b:true") != NULL) {
        if (strstr(buf, "source_name:s:" HICAR_VEHICLE_HUD_SOURCE_NAME) == NULL) {
            return 1;
        }
    }
    return 0;
}

static int check_hud_file_owned_by_other_fresh(const char *hud_path, int max_age_sec) {
    if (!hud_path || !hud_path[0]) return 0;
    struct stat st;
    if (stat(hud_path, &st) != 0) return 0;
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)max_age_sec || age < -(int64_t)max_age_sec) {
        return 0;
    }
    return check_hud_file_owned_by_other(hud_path);
}

/* Golden C-side wired + wireless CarPlay truth source: /tmp/cl_status (rx=1 && mtime <= 6s) */
static int check_cl_status_carplay_rx(const char *cl_status_path) {
    if (!cl_status_path || !cl_status_path[0]) return 0;
    struct stat st;
    if (stat(cl_status_path, &st) != 0) return 0;
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)HICAR_VEHICLE_CL_STATUS_STALE_SEC ||
        age < -(int64_t)HICAR_VEHICLE_CL_STATUS_STALE_SEC) {
        return 0;
    }
    char buf[1024];
    if (read_small_file(cl_status_path, buf, sizeof(buf)) <= 0) return 0;
    const char *p = buf;
    while ((p = strstr(p, "rx=1")) != NULL) {
        bool left_ok = (p == buf) || isspace((unsigned char)p[-1]);
        char rc = p[4];
        bool right_ok = (rc == '\0') || isspace((unsigned char)rc);
        if (left_ok && right_ok) {
            return 1;
        }
        p += 4;
    }
    return 0;
}

/* ICCOA coexistence guard: /tmp/iccoa_video_active (1Hz heartbeat while ICCOA active, stale > 6s) */
static int check_iccoa_video_active_file(const char *iccoa_path) {
    if (!iccoa_path || !iccoa_path[0]) return 0;
    struct stat st;
    if (stat(iccoa_path, &st) != 0) return 0;
    time_t now = time(NULL);
    int64_t age = (int64_t)now - (int64_t)st.st_mtime;
    if (age > (int64_t)HICAR_VEHICLE_ICCOA_STALE_SEC ||
        age < -(int64_t)HICAR_VEHICLE_ICCOA_STALE_SEC) {
        return 0;
    }
    char buf[64];
    int n = read_small_file(iccoa_path, buf, sizeof(buf));
    if (n <= 0) {
        return 1;
    }
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p[0] == '0' && (p[1] == '\0' || isspace((unsigned char)p[1]))) {
        return 0;
    }
    return 1;
}

static int check_hud_file_owned_by_hicar(const char *hud_path) {
    char buf[2048];
    if (read_small_file(hud_path, buf, sizeof(buf)) <= 0) return 0;
    return (strstr(buf, "source_name:s:" HICAR_VEHICLE_HUD_SOURCE_NAME) != NULL) ? 1 : 0;
}

static uint32_t veh_eval_yield_mask(hicar_vehicle_t *ctx, bool force_io) {
    if (!ctx) return HICAR_YIELD_NONE;
    uint64_t now_ms = hicar_monotonic_ms();
    bool need_io = false;
    int bridge_busy = 0;
    int cl_rx = 0;
    int iccoa_file = 0;
    int hud_other = 0;
    char bridge_src[32];
    bridge_src[0] = '\0';
    char bp[256], cp[256], ip[256], hp[256];

    veh_mutex_lock(&ctx->mx);
    if (force_io || !ctx->has_bridge_cache ||
        ctx->bridge_poll_interval_ms == 0u ||
        now_ms < ctx->last_bridge_check_ms ||
        (now_ms - ctx->last_bridge_check_ms) >= (uint64_t)ctx->bridge_poll_interval_ms) {
        need_io = true;
        snprintf(bp, sizeof(bp), "%s", ctx->bridge_path);
        snprintf(cp, sizeof(cp), "%s", ctx->cl_status_path);
        snprintf(ip, sizeof(ip), "%s", ctx->iccoa_active_path);
        snprintf(hp, sizeof(hp), "%s", ctx->hud_path);
    } else {
        bridge_busy = ctx->cached_bridge_busy;
        cl_rx       = ctx->cached_cl_status_rx;
        iccoa_file  = ctx->cached_iccoa_active;
        hud_other   = ctx->cached_hud_other_fresh;
        snprintf(bridge_src, sizeof(bridge_src), "%s", ctx->cached_bridge_src);
    }
    veh_mutex_unlock(&ctx->mx);

    if (need_io) {
        bridge_busy = check_bridge_carplay_yield(bp, bridge_src, sizeof(bridge_src));
        cl_rx       = check_cl_status_carplay_rx(cp);
        iccoa_file  = check_iccoa_video_active_file(ip);
        hud_other   = check_hud_file_owned_by_other_fresh(hp, HICAR_VEHICLE_HUD_FRESH_SEC);
    }

    int prev_cp = 0, prev_ic = 0;
    int cp_now = 0, ic_now = 0;
    int hint = 0, usb_apple = 0, udp_cp = 0, plus_sess = 0, ic_hint = 0;
    hicar_veh_yield_cb_t yield_cb = NULL;
    void *cb_user = NULL;

    veh_mutex_lock(&ctx->mx);
    if (need_io) {
        ctx->cached_bridge_busy     = bridge_busy;
        ctx->cached_cl_status_rx    = cl_rx;
        ctx->cached_iccoa_active    = iccoa_file;
        ctx->cached_hud_other_fresh = hud_other;
        snprintf(ctx->cached_bridge_src, sizeof(ctx->cached_bridge_src), "%s", bridge_src);
        ctx->last_bridge_check_ms   = now_ms;
        ctx->has_bridge_cache       = true;
    }
    hint      = ctx->carplay_hint;
    usb_apple = ctx->usb_apple_present;
    udp_cp    = ctx->bridge_udp_carplay_active;
    plus_sess = ctx->plus_carplay_session_active;
    ic_hint   = ctx->iccoa_hint;

    cp_now = (hint || usb_apple || udp_cp || bridge_busy || cl_rx || plus_sess) ? 1 : 0;
    ic_now = (ic_hint || iccoa_file) ? 1 : 0;
    prev_cp = ctx->last_carplay_active;
    prev_ic = ctx->last_iccoa_active;
    ctx->last_carplay_active   = cp_now;
    ctx->last_iccoa_active     = ic_now;
    ctx->status.carplay_active = cp_now;
    ctx->status.iccoa_active   = ic_now;
    ctx->status.yield_active   = (cp_now || ic_now) ? 1 : 0;
    yield_cb = ctx->cfg.on_yield;
    cb_user  = ctx->cfg.user;
    veh_mutex_unlock(&ctx->mx);

    uint32_t mask = HICAR_YIELD_NONE;
    if (cp_now) mask |= HICAR_YIELD_CARPLAY;
    if (ic_now) mask |= HICAR_YIELD_ICCOA;

    if (prev_cp != cp_now) {
        HICAR_LOGI(VEH_TAG, "CarPlay active flip %d -> %d (usb_apple=%d udp_cp=%d bridge=%d src=%s cl_rx=%d plus_sess=%d hint=%d)",
                   prev_cp, cp_now, usb_apple, udp_cp, bridge_busy,
                   bridge_src[0] ? bridge_src : "-", cl_rx, plus_sess, hint);
    }
    if (prev_ic != ic_now) {
        HICAR_LOGI(VEH_TAG, "ICCOA active flip %d -> %d (file=%d hint=%d)",
                   prev_ic, ic_now, iccoa_file, ic_hint);
    }
    if ((prev_cp != cp_now || prev_ic != ic_now) && yield_cb) {
        yield_cb(cb_user, mask, cp_now != 0, ic_now != 0);
    }
    return mask;
}

static bool veh_hud_blocked_by_yield(hicar_vehicle_t *ctx) {
    if (!ctx) return false;
    if (hicar_vehicle_should_yield(ctx)) {
        return true;
    }
    char hp[256];
    veh_mutex_lock(&ctx->mx);
    snprintf(hp, sizeof(hp), "%s", ctx->hud_path);
    veh_mutex_unlock(&ctx->mx);
    return check_hud_file_owned_by_other(hp) != 0;
}

void hicar_vehicle_set_carplay_active(hicar_vehicle_t *ctx, bool active) {
    if (!ctx) return;
    veh_mutex_lock(&ctx->mx);
    ctx->carplay_hint = active ? 1 : 0;
    veh_mutex_unlock(&ctx->mx);
    (void)veh_eval_yield_mask(ctx, false);
}

void hicar_vehicle_set_usb_apple_present(hicar_vehicle_t *ctx, bool present) {
    if (!ctx) return;
    /* 0ms latency, zero disk I/O fast path (safe from libusbdi event thread) */
    hicar_veh_yield_cb_t yield_cb = NULL;
    void *cb_user = NULL;

    veh_mutex_lock(&ctx->mx);
    ctx->usb_apple_present = present ? 1 : 0;
    int hint      = ctx->carplay_hint;
    int usb_apple = ctx->usb_apple_present;
    int udp_cp    = ctx->bridge_udp_carplay_active;
    int plus_sess = ctx->plus_carplay_session_active;
    int bridge_b  = ctx->has_bridge_cache ? ctx->cached_bridge_busy : 0;
    int cl_rx     = ctx->has_bridge_cache ? ctx->cached_cl_status_rx : 0;
    int ic_now    = (ctx->iccoa_hint || (ctx->has_bridge_cache ? ctx->cached_iccoa_active : 0)) ? 1 : 0;
    int cp_now    = (hint || usb_apple || udp_cp || bridge_b || cl_rx || plus_sess) ? 1 : 0;
    int prev_cp   = ctx->last_carplay_active;
    ctx->last_carplay_active   = cp_now;
    ctx->last_iccoa_active     = ic_now;
    ctx->status.carplay_active = cp_now;
    ctx->status.iccoa_active   = ic_now;
    ctx->status.yield_active   = (cp_now || ic_now) ? 1 : 0;
    yield_cb = ctx->cfg.on_yield;
    cb_user  = ctx->cfg.user;
    veh_mutex_unlock(&ctx->mx);

    if (prev_cp != cp_now) {
        HICAR_LOGI(VEH_TAG, "CarPlay active flip %d -> %d (usb_apple=%d udp_cp=%d bridge=%d cl_rx=%d plus_sess=%d hint=%d)",
                   prev_cp, cp_now, usb_apple, udp_cp, bridge_b, cl_rx, plus_sess, hint);
        if (yield_cb) {
            uint32_t mask = (cp_now ? HICAR_YIELD_CARPLAY : 0u) | (ic_now ? HICAR_YIELD_ICCOA : 0u);
            yield_cb(cb_user, mask, cp_now != 0, ic_now != 0);
        }
    }
}

bool hicar_vehicle_is_usb_apple_present(hicar_vehicle_t *ctx) {
    if (!ctx) return false;
    veh_mutex_lock(&ctx->mx);
    bool p = (ctx->usb_apple_present != 0);
    veh_mutex_unlock(&ctx->mx);
    return p;
}

void hicar_vehicle_set_iccoa_active(hicar_vehicle_t *ctx, bool active) {
    if (!ctx) return;
    veh_mutex_lock(&ctx->mx);
    ctx->iccoa_hint = active ? 1 : 0;
    veh_mutex_unlock(&ctx->mx);
    (void)veh_eval_yield_mask(ctx, false);
}

void hicar_vehicle_invalidate_bridge_cache(hicar_vehicle_t *ctx) {
    if (!ctx) return;
    veh_mutex_lock(&ctx->mx);
    ctx->has_bridge_cache     = false;
    ctx->last_bridge_check_ms = 0u;
    veh_mutex_unlock(&ctx->mx);
}

bool hicar_vehicle_is_carplay_active(hicar_vehicle_t *ctx) {
    if (!ctx) return false;
    return (veh_eval_yield_mask(ctx, false) & HICAR_YIELD_CARPLAY) != 0u;
}

bool hicar_vehicle_is_iccoa_active(hicar_vehicle_t *ctx) {
    if (!ctx) return false;
    return (veh_eval_yield_mask(ctx, false) & HICAR_YIELD_ICCOA) != 0u;
}

uint32_t hicar_vehicle_get_yield_mask(hicar_vehicle_t *ctx) {
    if (!ctx) return HICAR_YIELD_NONE;
    return veh_eval_yield_mask(ctx, false);
}

bool hicar_vehicle_should_yield(hicar_vehicle_t *ctx) {
    return hicar_vehicle_get_yield_mask(ctx) != HICAR_YIELD_NONE;
}

/* ---- UDP 24-Byte Packet Decoding, Coalescing & RAW2 Expander ---- */

int hicar_vehicle_decode_udp_pkt(const uint8_t raw24[24], hicar_udp_pkt_t *out) {
    if (!raw24 || !out) return -1;
    uint32_t magic = rd_le32(raw24 + 0u);
    if (magic != HICAR_VEHICLE_UDP_MAGIC) return -1;
    out->magic = magic;
    out->type  = (int32_t)rd_le32(raw24 + 4u);
    out->g1    = (int32_t)rd_le32(raw24 + 8u);
    out->rel_x = (int32_t)rd_le32(raw24 + 12u);
    out->rel_y = (int32_t)rd_le32(raw24 + 16u);
    out->p1    = (int16_t)rd_le16(raw24 + 20u);
    out->p2    = (int16_t)rd_le16(raw24 + 22u);
    return 0;
}

void hicar_vehicle_dispatch_udp_pkt(hicar_vehicle_t *ctx, const hicar_udp_pkt_t *pkt) {
    if (!ctx || !pkt || pkt->magic != HICAR_VEHICLE_UDP_MAGIC) return;

    switch (pkt->type) {
        case HICAR_UDP_TYPE_DOCK_HIDE:
            hicar_vehicle_reset_raw2_track();
            if (ctx->cfg.on_dock_hide) ctx->cfg.on_dock_hide(ctx->cfg.user);
            break;
        case HICAR_UDP_TYPE_POWER_OFF:
            hicar_vehicle_reset_raw2_track();
            if (ctx->cfg.on_power) ctx->cfg.on_power(ctx->cfg.user, true, (int)pkt->g1, (int)pkt->rel_x);
            break;
        case HICAR_UDP_TYPE_POWER_ON:
            if (ctx->cfg.on_power) ctx->cfg.on_power(ctx->cfg.user, false, (int)pkt->g1, (int)pkt->rel_x);
            break;
        case HICAR_UDP_TYPE_VIEW_RECT: {
            int vs = (int)pkt->g1;
            int cw = (int)pkt->p1;
            int ch = (int)pkt->p2;
            if (vs == HICAR_VIEW_HIDDEN_OCCLUDED) {
                hicar_vehicle_reset_raw2_track();
            }
            /* Filter out BigTile slide animation micro-frames (<200px) when visible */
            if (vs == HICAR_VIEW_HIDDEN_OCCLUDED || (cw >= 200 && ch >= 200)) {
                if (ctx->cfg.on_view_rect) {
                    ctx->cfg.on_view_rect(ctx->cfg.user, vs, (int)pkt->rel_x, (int)pkt->rel_y, cw, ch);
                }
            }
            break;
        }
        case HICAR_UDP_TYPE_KEY_EVENT:
            veh_mutex_lock(&ctx->mx);
            ctx->stats.udp_key_events++;
            veh_mutex_unlock(&ctx->mx);
            if (ctx->cfg.on_key_event) {
                ctx->cfg.on_key_event(ctx->cfg.user, (int)pkt->g1, (int)pkt->rel_x,
                                      (int)pkt->rel_y, (int)pkt->p1, (int)pkt->p2);
            }
            break;
        case HICAR_UDP_TYPE_CARPLAY_ACTIVE:
            hicar_vehicle_reset_raw2_track();
            veh_mutex_lock(&ctx->mx);
            ctx->stats.udp_carplay_events++;
            ctx->bridge_udp_carplay_active = (pkt->g1 != 0) ? 1 : 0;
            veh_mutex_unlock(&ctx->mx);
            (void)veh_eval_yield_mask(ctx, false);
            break;
        default:
            if (!(pkt->type == HICAR_UDP_TYPE_RAW2 && pkt->g1 >= 2)) {
                hicar_vehicle_reset_raw2_track();
            }
            if (ctx->cfg.on_touch) {
                ctx->cfg.on_touch(ctx->cfg.user, pkt);
            }
            break;
    }
}

int hicar_vehicle_parse_bt_hfp_event(const uint8_t *buf, size_t len, char out_mac[18]) {
    static const char k_prefix[] = "BT_HFP_CONNECTED:";
    const size_t plen = sizeof(k_prefix) - 1u;
    if (!buf || !out_mac || len < plen + 12u || len > 128u) return -1;
    if (memcmp(buf, k_prefix, plen) != 0) return -1;

    char hex[13];
    size_t hpos = 0u;
    size_t pos = plen;
    while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
    for (; pos < len; pos++) {
        unsigned char c = buf[pos];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '\0') {
            break;
        }
        if (c == ':' || c == '-') continue;
        if (hpos >= 12u || !isxdigit(c)) return -1;
        hex[hpos++] = (char)toupper(c);
    }
    if (hpos != 12u) return -1;
    hex[12] = '\0';
    if (strcmp(hex, "000000000000") == 0 || strcmp(hex, "FFFFFFFFFFFF") == 0) {
        return -1;
    }
    snprintf(out_mac, 18u, "%c%c:%c%c:%c%c:%c%c:%c%c:%c%c",
             hex[0], hex[1], hex[2], hex[3], hex[4], hex[5],
             hex[6], hex[7], hex[8], hex[9], hex[10], hex[11]);
    return 0;
}

static void veh_dispatch_bt_hfp(hicar_vehicle_t *ctx, const char *mac) {
    if (!ctx || !mac || !mac[0]) return;
    hicar_veh_bt_hfp_cb_t cb = NULL;
    void *user = NULL;
    veh_mutex_lock(&ctx->mx);
    ctx->stats.udp_bt_hfp_events++;
    cb = ctx->cfg.on_bt_hfp_connected;
    user = ctx->cfg.user;
    veh_mutex_unlock(&ctx->mx);
    if (cb) {
        cb(user, mac);
    }
}

int hicar_vehicle_feed_udp_raw(hicar_vehicle_t *ctx, const uint8_t *buf, size_t len) {
    if (!ctx || !buf || len == 0u) return -1;
    if (len == 24u) {
        hicar_udp_pkt_t pkt;
        if (hicar_vehicle_decode_udp_pkt(buf, &pkt) == 0) {
            veh_mutex_lock(&ctx->mx);
            ctx->stats.udp_pkts_rx++;
            veh_mutex_unlock(&ctx->mx);
            hicar_vehicle_dispatch_udp_pkt(ctx, &pkt);
            return 1;
        }
    }
    char mac[18];
    if (hicar_vehicle_parse_bt_hfp_event(buf, len, mac) == 0) {
        veh_dispatch_bt_hfp(ctx, mac);
        return 2;
    }
    return -1;
}

typedef struct {
    bool active;
    int  x0;
    int  y0;
    int  x1;
    int  y1;
} hicar_raw2_track_t;

static hicar_raw2_track_t g_raw2_track = { false, 0, 0, 0, 0 };

void hicar_vehicle_reset_raw2_track(void) {
    g_raw2_track.active = false;
    g_raw2_track.x0 = 0;
    g_raw2_track.y0 = 0;
    g_raw2_track.x1 = 0;
    g_raw2_track.y1 = 0;
}

void hicar_vehicle_expand_raw2(int rel_x, int rel_y, int16_t p1, int16_t p2,
                               int canvas_w, int canvas_h, float dist_scale,
                               int *x0, int *y0, int *x1, int *y1) {
    float scale = (dist_scale > 0.1f) ? dist_scale : HICAR_VEHICLE_RAW2_DIST_SCALE;
    float radius = 0.5f * (float)(p1 > 0 ? p1 : 1) * scale;
    double rad = ((double)p2) * (3.14159265358979323846 / 180.0);
    float dx = (float)(sin(rad) * (double)radius);
    float dy = (float)(-cos(rad) * (double)radius);

    int ax = (int)((float)rel_x + dx);
    int ay = (int)((float)rel_y + dy);
    int bx = (int)((float)rel_x - dx);
    int by = (int)((float)rel_y - dy);

    if (canvas_w > 1) {
        if (ax < 0) ax = 0; else if (ax >= canvas_w) ax = canvas_w - 1;
        if (bx < 0) bx = 0; else if (bx >= canvas_w) bx = canvas_w - 1;
    }
    if (canvas_h > 1) {
        if (ay < 0) ay = 0; else if (ay >= canvas_h) ay = canvas_h - 1;
        if (by < 0) by = 0; else if (by >= canvas_h) by = canvas_h - 1;
    }

    if (g_raw2_track.active) {
        int64_t dax0 = (int64_t)ax - (int64_t)g_raw2_track.x0;
        int64_t day0 = (int64_t)ay - (int64_t)g_raw2_track.y0;
        int64_t dbx1 = (int64_t)bx - (int64_t)g_raw2_track.x1;
        int64_t dby1 = (int64_t)by - (int64_t)g_raw2_track.y1;
        int64_t cost_ab = dax0 * dax0 + day0 * day0 + dbx1 * dbx1 + dby1 * dby1;

        int64_t dbx0 = (int64_t)bx - (int64_t)g_raw2_track.x0;
        int64_t dby0 = (int64_t)by - (int64_t)g_raw2_track.y0;
        int64_t dax1 = (int64_t)ax - (int64_t)g_raw2_track.x1;
        int64_t day1 = (int64_t)ay - (int64_t)g_raw2_track.y1;
        int64_t cost_ba = dbx0 * dbx0 + dby0 * dby0 + dax1 * dax1 + day1 * day1;

        if (cost_ba < cost_ab) {
            int tx = ax, ty = ay;
            ax = bx; ay = by;
            bx = tx; by = ty;
        }
    }

    g_raw2_track.active = true;
    g_raw2_track.x0 = ax;
    g_raw2_track.y0 = ay;
    g_raw2_track.x1 = bx;
    g_raw2_track.y1 = by;

    if (x0) *x0 = ax;
    if (y0) *y0 = ay;
    if (x1) *x1 = bx;
    if (y1) *y1 = by;
}

#ifndef _WIN32
static int is_single_motion(const hicar_udp_pkt_t *p) {
    return (p->type == HICAR_UDP_TYPE_DRAG || p->type == HICAR_UDP_TYPE_FLICK) && p->g1 == 1;
}

static int is_raw2_motion(const hicar_udp_pkt_t *p) {
    return p->type == HICAR_UDP_TYPE_RAW2 && p->g1 >= 2;
}

static int can_coalesce_pair(const hicar_udp_pkt_t *a, const hicar_udp_pkt_t *b) {
    return (is_single_motion(a) && is_single_motion(b)) ||
           (is_raw2_motion(a) && is_raw2_motion(b));
}
#endif

/* ---- Background Threads (UDP :50432 + 1Hz :6030/status) ---- */

static void udp_loop_body(hicar_vehicle_t *ctx) {
    veh_sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == VEH_INVALID_SOCK) return;

    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));

#ifdef _WIN32
    DWORD tv = 200;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 0, 200000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    int port = (ctx->cfg.udp_port > 0) ? ctx->cfg.udp_port : HICAR_VEHICLE_UDP_PORT;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        VEH_CLOSESOCK(fd);
        return;
    }

    hicar_udp_pkt_t pkt, pending;
    memset(&pending, 0, sizeof(pending));
    int has_pending = 0;

    while (!ctx->stop_req) {
        if (has_pending) {
            pkt = pending;
            has_pending = 0;
        } else {
            uint8_t raw[128];
            int n = (int)recv(fd, (char *)raw, (int)sizeof(raw), 0);
            if (n <= 0) continue;
            if (n != 24 || hicar_vehicle_decode_udp_pkt(raw, &pkt) != 0) {
                char mac[18];
                if (hicar_vehicle_parse_bt_hfp_event(raw, (size_t)n, mac) == 0) {
                    veh_dispatch_bt_hfp(ctx, mac);
                }
                continue;
            }
            veh_mutex_lock(&ctx->mx);
            ctx->stats.udp_pkts_rx++;
            veh_mutex_unlock(&ctx->mx);
        }

#ifndef _WIN32
        if (is_single_motion(&pkt) || is_raw2_motion(&pkt)) {
            for (int d = 0; d < 128; d++) {
                uint8_t raw2[128];
                ssize_t nn = recv(fd, raw2, sizeof(raw2), MSG_DONTWAIT);
                if (nn < 0) break;
                if (nn != 24) {
                    char mac2[18];
                    if (nn > 0 && hicar_vehicle_parse_bt_hfp_event(raw2, (size_t)nn, mac2) == 0) {
                        veh_dispatch_bt_hfp(ctx, mac2);
                    }
                    continue;
                }
                hicar_udp_pkt_t nxt;
                if (hicar_vehicle_decode_udp_pkt(raw2, &nxt) != 0) continue;
                veh_mutex_lock(&ctx->mx);
                ctx->stats.udp_pkts_rx++;
                veh_mutex_unlock(&ctx->mx);
                if (can_coalesce_pair(&pkt, &nxt)) {
                    pkt = nxt;
                    veh_mutex_lock(&ctx->mx);
                    ctx->stats.udp_pkts_coalesced++;
                    veh_mutex_unlock(&ctx->mx);
                } else {
                    pending = nxt;
                    has_pending = 1;
                    break;
                }
            }
        }
#endif
        hicar_vehicle_dispatch_udp_pkt(ctx, &pkt);
    }

    VEH_CLOSESOCK(fd);
}

static void poll_loop_body(hicar_vehicle_t *ctx) {
    while (!ctx->stop_req) {
        hicar_vehicle_status_t st;
        if (hicar_vehicle_poll_status_once(ctx, &st) != 0) {
            /* Even when VWTouaregPlus :6030 is absent, still poll local CarPlay/ICCOA yield files! */
            (void)veh_eval_yield_mask(ctx, true);
        }
        for (int i = 0; i < 10 && !ctx->stop_req; i++) {
            veh_sleep_ms(100);
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI win_udp_thread(LPVOID arg)  { udp_loop_body((hicar_vehicle_t *)arg); return 0; }
static DWORD WINAPI win_poll_thread(LPVOID arg) { poll_loop_body((hicar_vehicle_t *)arg); return 0; }
#else
static void *posix_udp_thread(void *arg)  { udp_loop_body((hicar_vehicle_t *)arg); return NULL; }
static void *posix_poll_thread(void *arg) { poll_loop_body((hicar_vehicle_t *)arg); return NULL; }
#endif

/* ---- HUD Translation -> VWClusterNav_v6 (/tmp/cluster_cp.state) ---- */

static void clean_state_str(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t o = 0;
    for (size_t i = 0; src[i] != '\0' && o + 1u < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n') {
            if (o + 1u < cap) dst[o++] = ' ';
        } else if (c >= 0x20u) {
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
}

static int ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

uint32_t hicar_hud_parse_distance_meters(const char *distance, const char *unit) {
    if (!distance || !distance[0]) return 0u;
    const char *p = distance;
    while (*p && !isdigit((unsigned char)*p) && *p != '.') p++;
    if (!*p) return 0u;
    char *endp = NULL;
    double val = strtod(p, &endp);
    if (endp == p || val < 0.0) return 0u;

    int is_km = 0;
    if (unit && unit[0]) {
        if (ci_contains(unit, "km") || strstr(unit, "\xE5\x85\xAC\xE9\x87\x8C") != NULL ||
            strstr(unit, "\xE5\x8D\x83\xE7\xB1\xB3") != NULL) {
            is_km = 1;
        }
    } else if (endp && *endp) {
        if (ci_contains(endp, "km") || strstr(endp, "\xE5\x85\xAC\xE9\x87\x8C") != NULL ||
            strstr(endp, "\xE5\x8D\x83\xE7\xB1\xB3") != NULL) {
            is_km = 1;
        }
    }

    double meters = is_km ? (val * 1000.0) : val;
    if (meters < 0.0) meters = 0.0;
    if (meters > 20000000.0) meters = 20000000.0;
    return (uint32_t)(meters + 0.5);
}

static int parse_roundabout_exit_num(const char *s) {
    if (!s) return 0;
    for (const char *p = s; *p; p++) {
        if (*p >= '1' && *p <= '9') return (int)(*p - '0');
    }
    static const char *cn_nums[9] = {
        "\xE4\xB8\x80", "\xE4\xBA\x8C", "\xE4\xB8\x89",
        "\xE5\x9B\x9B", "\xE4\xBA\x94", "\xE5\x85\xAD",
        "\xE4\xB8\x83", "\xE5\x85\xAB", "\xE4\xB9\x9D"
    };
    for (int i = 0; i < 9; i++) {
        if (strstr(s, cn_nums[i]) != NULL) return i + 1;
    }
    return 0;
}

int hicar_hud_map_operation(const char *operation, const char *fallback_title,
                            uint32_t *out_iap_type, uint32_t *out_junction_type) {
    const char *s = (operation && operation[0]) ? operation :
                    ((fallback_title && fallback_title[0]) ? fallback_title : "");
    uint32_t mt = 5u;
    uint32_t jt = 0u;

    if (!s[0]) {
        if (out_iap_type) *out_iap_type = mt;
        if (out_junction_type) *out_junction_type = jt;
        return 0;
    }

    if (strstr(s, "\xE5\x88\xB0\xE8\xBE\xBE") != NULL ||
        strstr(s, "\xE7\xBB\x88\xE7\x82\xB9") != NULL ||
        strstr(s, "\xE7\x9B\xAE\xE7\x9A\x84\xE5\x9C\xB0") != NULL ||
        ci_contains(s, "arrive") || ci_contains(s, "destination")) {
        mt = 12u;
    } else if (strstr(s, "\xE7\x8E\xAF\xE5\xB2\x9B") != NULL || ci_contains(s, "roundabout")) {
        jt = 1u;
        int ex = parse_roundabout_exit_num(s);
        if (ex >= 1 && ex <= 9) {
            mt = (uint32_t)(28 + (ex - 1));
        } else if (strstr(s, "\xE9\xA9\xB6\xE5\x87\xBA") != NULL ||
                   strstr(s, "\xE5\x87\xBA\xE5\x8F\xA3") != NULL ||
                   ci_contains(s, "exit")) {
            mt = 7u;
        } else {
            mt = 6u;
        }
    } else if (strstr(s, "\xE6\x8E\x89\xE5\xA4\xB4") != NULL ||
               strstr(s, "\xE8\xB0\x83\xE5\xA4\xB4") != NULL ||
               ci_contains(s, "u-turn") || ci_contains(s, "uturn")) {
        mt = 4u;
    } else if (strstr(s, "\xE5\x87\xBA\xE5\x8F\xA3") != NULL ||
               strstr(s, "\xE9\xA9\xB6\xE5\x87\xBA") != NULL ||
               ci_contains(s, "off-ramp") || ci_contains(s, "off ramp") || ci_contains(s, "exit")) {
        if (strstr(s, "\xE5\xB7\xA6") != NULL || ci_contains(s, "left"))       mt = 22u;
        else if (strstr(s, "\xE5\x8F\xB3") != NULL || ci_contains(s, "right")) mt = 23u;
        else                                                                   mt = 8u;
    } else if (strstr(s, "\xE5\x8C\x9D\xE9\x81\x93") != NULL || ci_contains(s, "on-ramp") || ci_contains(s, "ramp")) {
        mt = 9u;
    } else if (strstr(s, "\xE5\xB7\xA6\xE5\x90\x8E") != NULL ||
               strstr(s, "\xE6\x80\xA5\xE5\xB7\xA6") != NULL ||
               ci_contains(s, "sharp left")) {
        mt = 47u;
    } else if (strstr(s, "\xE5\x8F\xB3\xE5\x90\x8E") != NULL ||
               strstr(s, "\xE6\x80\xA5\xE5\x8F\xB3") != NULL ||
               ci_contains(s, "sharp right")) {
        mt = 48u;
    } else if (strstr(s, "\xE5\xB7\xA6\xE5\x89\x8D") != NULL ||
               strstr(s, "\xE7\xA8\x8D\xE5\xB7\xA6") != NULL ||
               ci_contains(s, "slight left")) {
        mt = 49u;
    } else if (strstr(s, "\xE5\x8F\xB3\xE5\x89\x8D") != NULL ||
               strstr(s, "\xE7\xA8\x8D\xE5\x8F\xB3") != NULL ||
               ci_contains(s, "slight right")) {
        mt = 50u;
    } else if (strstr(s, "\xE9\x9D\xA0\xE5\xB7\xA6") != NULL || ci_contains(s, "keep left")) {
        mt = 13u;
    } else if (strstr(s, "\xE9\x9D\xA0\xE5\x8F\xB3") != NULL || ci_contains(s, "keep right")) {
        mt = 14u;
    } else if (strstr(s, "\xE5\xB7\xA6") != NULL || ci_contains(s, "left")) {
        mt = 1u;
    } else if (strstr(s, "\xE5\x8F\xB3") != NULL || ci_contains(s, "right")) {
        mt = 2u;
    } else if (strstr(s, "\xE7\x9B\xB4\xE8\xA1\x8C") != NULL || ci_contains(s, "straight")) {
        mt = 3u;
    }

    if (out_iap_type) *out_iap_type = mt;
    if (out_junction_type) *out_junction_type = jt;
    return 0;
}

int hicar_hud_format_state(const hicar_hud_nav_t *nav, char *out_buf, size_t cap) {
    if (!nav || !out_buf || cap < 256u) return -1;

    if (!nav->is_navigating) {
        int n = snprintf(out_buf, cap,
            "@cluster_cp\n"
            "session_active:b:false\n"
            "route_state:n:0\n"
            "source_name:s:" HICAR_VEHICLE_HUD_SOURCE_NAME "\n"
            "source_supports_rg:n:1\n"
            "slot_count:n:0\n"
            "current_slot:n:-1\n"
            "lane_active:b:false\n");
        return (n > 0 && (size_t)n < cap) ? n : -1;
    }

    uint32_t iap_type = 5u, jtype = 0u;
    (void)hicar_hud_map_operation(nav->operation, nav->title1, &iap_type, &jtype);
    uint32_t dist_m = hicar_hud_parse_distance_meters(nav->distance, nav->distance_unit);

    char road[256], desc[128], cur_road[128], exit_info[128];
    clean_state_str((nav->where && nav->where[0]) ? nav->where : nav->title1, road, sizeof(road));
    clean_state_str((nav->operation && nav->operation[0]) ? nav->operation : nav->title1, desc, sizeof(desc));
    clean_state_str((nav->title1 && nav->title1[0]) ? nav->title1 : road, cur_road, sizeof(cur_road));
    clean_state_str(nav->title2, exit_info, sizeof(exit_info));

    int n = snprintf(out_buf, cap,
        "@cluster_cp\n"
        "session_active:b:true\n"
        "route_state:n:1\n"
        "destination:s:%s\n"
        "current_road:s:%s\n"
        "source_name:s:" HICAR_VEHICLE_HUD_SOURCE_NAME "\n"
        "distance_remaining:n:%u\n"
        "time_remaining:n:0\n"
        "eta:n:0\n"
        "distance_units:n:0\n"
        "source_supports_rg:n:1\n"
        "dist_to_maneuver:n:%u\n"
        "dist_to_maneuver_units:n:0\n"
        "lane_guidance_showing:n:0\n"
        "slot_0_iap_idx:n:0\n"
        "slot_0_type:n:%u\n"
        "slot_0_description:s:%s\n"
        "slot_0_road:s:%s\n"
        "slot_0_distance:n:%u\n"
        "slot_0_driving_side:n:0\n"
        "slot_0_junction_type:n:%u\n"
        "slot_0_exit_angle:n:1000\n"
        "slot_0_exit_info:s:%s\n"
        "slot_0_junction_angles:s:\n"
        "slot_count:n:1\n"
        "current_slot:n:0\n"
        "lane_active:b:false\n",
        exit_info, cur_road,
        (unsigned)dist_m, (unsigned)dist_m,
        (unsigned)iap_type, desc, road, (unsigned)dist_m,
        (unsigned)jtype, exit_info);

    return (n > 0 && (size_t)n < cap) ? n : -1;
}

static int write_file_single_call(const char *path, const char *buf, size_t len) {
    if (!path || !buf || len == 0) return -1;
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

int hicar_hud_update_nav(hicar_vehicle_t *ctx, const hicar_hud_nav_t *nav) {
    if (!ctx || !nav) return HICAR_HUD_ERR;

    if (veh_hud_blocked_by_yield(ctx)) {
        veh_mutex_lock(&ctx->mx);
        ctx->stats.hud_skips_yield++;
        veh_mutex_unlock(&ctx->mx);
        return HICAR_HUD_SKIPPED_YIELD;
    }

    char buf[2048];
    int len = hicar_hud_format_state(nav, buf, sizeof(buf));
    if (len <= 0) return HICAR_HUD_ERR;

    char hp[256];
    veh_mutex_lock(&ctx->mx);
    snprintf(hp, sizeof(hp), "%s", ctx->hud_path);
    veh_mutex_unlock(&ctx->mx);

    if (write_file_single_call(hp, buf, (size_t)len) != 0) {
        return HICAR_HUD_ERR;
    }

    veh_mutex_lock(&ctx->mx);
    ctx->stats.hud_writes++;
    ctx->stats.hud_owned = nav->is_navigating ? 1 : 0;
    veh_mutex_unlock(&ctx->mx);
    return HICAR_HUD_WRITTEN;
}

int hicar_hud_clear(hicar_vehicle_t *ctx) {
    if (!ctx) return HICAR_HUD_ERR;
    if (veh_hud_blocked_by_yield(ctx)) {
        veh_mutex_lock(&ctx->mx);
        ctx->stats.hud_skips_yield++;
        ctx->stats.hud_owned = 0;
        veh_mutex_unlock(&ctx->mx);
        return HICAR_HUD_SKIPPED_YIELD;
    }

    char hp[256];
    int owned = 0;
    veh_mutex_lock(&ctx->mx);
    snprintf(hp, sizeof(hp), "%s", ctx->hud_path);
    owned = ctx->stats.hud_owned;
    veh_mutex_unlock(&ctx->mx);

    if (!owned && !check_hud_file_owned_by_hicar(hp)) {
        return HICAR_HUD_WRITTEN;
    }

    hicar_hud_nav_t off_nav;
    memset(&off_nav, 0, sizeof(off_nav));
    off_nav.is_navigating = false;
    return hicar_hud_update_nav(ctx, &off_nav);
}

/* ---- Public Lifecycle & Poller API ---- */

hicar_vehicle_t *hicar_vehicle_create(const hicar_vehicle_config_t *cfg) {
    hicar_vehicle_t *ctx = (hicar_vehicle_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    veh_mutex_init(&ctx->mx);
    if (cfg) ctx->cfg = *cfg;
    if (ctx->cfg.plus_http_port <= 0)         ctx->cfg.plus_http_port         = HICAR_VEHICLE_HTTP_PORT;
    if (ctx->cfg.audio_status_http_port <= 0) ctx->cfg.audio_status_http_port = HICAR_PORT_AUDIO_BRIDGE;
    if (ctx->cfg.udp_port <= 0)               ctx->cfg.udp_port               = HICAR_VEHICLE_UDP_PORT;

    snprintf(ctx->hud_path, sizeof(ctx->hud_path), "%s",
             (cfg && cfg->hud_state_path && cfg->hud_state_path[0])
                 ? cfg->hud_state_path : HICAR_VEHICLE_HUD_STATE_PATH);
    snprintf(ctx->bridge_path, sizeof(ctx->bridge_path), "%s",
             (cfg && cfg->bridge_state_path && cfg->bridge_state_path[0])
                 ? cfg->bridge_state_path : HICAR_VEHICLE_BRIDGE_STATE);
    snprintf(ctx->cl_status_path, sizeof(ctx->cl_status_path), "%s",
             (cfg && cfg->cl_status_path && cfg->cl_status_path[0])
                 ? cfg->cl_status_path : HICAR_VEHICLE_CL_STATUS_PATH);
    snprintf(ctx->iccoa_active_path, sizeof(ctx->iccoa_active_path), "%s",
             (cfg && cfg->iccoa_active_path && cfg->iccoa_active_path[0])
                 ? cfg->iccoa_active_path : HICAR_VEHICLE_ICCOA_ACTIVE_PATH);

    ctx->status.effective_night  = -1;
    ctx->status.active_conn      = -1;
    ctx->status.active_ent_conn  = -1;
    ctx->bridge_poll_interval_ms = HICAR_VEHICLE_BRIDGE_POLL_MS;
    hicar_vehicle_reset_raw2_track();
    return ctx;
}

void hicar_vehicle_destroy(hicar_vehicle_t *ctx) {
    if (!ctx) return;
    hicar_vehicle_stop(ctx);
    veh_mutex_destroy(&ctx->mx);
    free(ctx);
}

int hicar_vehicle_start(hicar_vehicle_t *ctx) {
    if (!ctx) return -1;
    if (ctx->started) return 0;
    ctx->stop_req = 0;

#ifdef _WIN32
    ctx->udp_th  = CreateThread(NULL, 0, win_udp_thread, ctx, 0, NULL);
    ctx->poll_th = CreateThread(NULL, 0, win_poll_thread, ctx, 0, NULL);
    ctx->started = 1;
#else
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 131072);
    if (pthread_create(&ctx->udp_th, &attr, posix_udp_thread, ctx) == 0) {
        ctx->udp_started = 1;
    }
    if (pthread_create(&ctx->poll_th, &attr, posix_poll_thread, ctx) == 0) {
        ctx->poll_started = 1;
    }
    pthread_attr_destroy(&attr);
    ctx->started = 1;
#endif
    return 0;
}

void hicar_vehicle_stop(hicar_vehicle_t *ctx) {
    if (!ctx || !ctx->started) return;
    ctx->stop_req = 1;
#ifdef _WIN32
    if (ctx->udp_th)  { WaitForSingleObject(ctx->udp_th, 1500); CloseHandle(ctx->udp_th); ctx->udp_th = NULL; }
    if (ctx->poll_th) { WaitForSingleObject(ctx->poll_th, 1500); CloseHandle(ctx->poll_th); ctx->poll_th = NULL; }
#else
    if (ctx->udp_started)  { pthread_join(ctx->udp_th, NULL); ctx->udp_started = 0; }
    if (ctx->poll_started) { pthread_join(ctx->poll_th, NULL); ctx->poll_started = 0; }
#endif
    ctx->started = 0;
}

int hicar_vehicle_apply_status_json(hicar_vehicle_t *ctx, const char *body, hicar_vehicle_status_t *out) {
    if (!ctx || !body || !body[0]) return -1;

    hicar_vehicle_status_t parsed;
    if (hicar_vehicle_parse_status_json(body, &parsed) != 0) {
        veh_mutex_lock(&ctx->mx);
        ctx->stats.status_polls_err++;
        veh_mutex_unlock(&ctx->mx);
        return -1;
    }

    int plus_sess = parsed.carplay_active;
    char bp[256], cp[256], ip[256], hp[256];
    veh_mutex_lock(&ctx->mx);
    snprintf(bp, sizeof(bp), "%s", ctx->bridge_path);
    snprintf(cp, sizeof(cp), "%s", ctx->cl_status_path);
    snprintf(ip, sizeof(ip), "%s", ctx->iccoa_active_path);
    snprintf(hp, sizeof(hp), "%s", ctx->hud_path);
    veh_mutex_unlock(&ctx->mx);

    char bridge_src[32];
    bridge_src[0] = '\0';
    int bridge_busy = check_bridge_carplay_yield(bp, bridge_src, sizeof(bridge_src));
    int cl_rx       = check_cl_status_carplay_rx(cp);
    int iccoa_file  = check_iccoa_video_active_file(ip);
    int hud_other   = check_hud_file_owned_by_other_fresh(hp, HICAR_VEHICLE_HUD_FRESH_SEC);
    uint64_t bridge_check_ms = hicar_monotonic_ms();

    int changed = 0;
    int prev_cp = 0, cp_now = 0;
    int prev_ic = 0, ic_now = 0;
    int snap_usb = 0, snap_udp_cp = 0, snap_hint = 0, snap_ic_hint = 0;
    hicar_veh_yield_cb_t yield_cb = NULL;
    void *cb_user = NULL;

    veh_mutex_lock(&ctx->mx);
    ctx->stats.status_polls_ok++;
    ctx->plus_carplay_session_active = plus_sess;
    ctx->cached_bridge_busy          = bridge_busy;
    ctx->cached_cl_status_rx         = cl_rx;
    ctx->cached_iccoa_active         = iccoa_file;
    ctx->cached_hud_other_fresh      = hud_other;
    snprintf(ctx->cached_bridge_src, sizeof(ctx->cached_bridge_src), "%s", bridge_src);
    ctx->last_bridge_check_ms        = bridge_check_ms;
    ctx->has_bridge_cache            = true;

    snap_usb     = ctx->usb_apple_present;
    snap_udp_cp  = ctx->bridge_udp_carplay_active;
    snap_hint    = ctx->carplay_hint;
    snap_ic_hint = ctx->iccoa_hint;

    cp_now  = (snap_hint || snap_usb || snap_udp_cp || bridge_busy || cl_rx || plus_sess) ? 1 : 0;
    ic_now  = (snap_ic_hint || iccoa_file) ? 1 : 0;
    prev_cp = ctx->last_carplay_active;
    prev_ic = ctx->last_iccoa_active;
    ctx->last_carplay_active = cp_now;
    ctx->last_iccoa_active   = ic_now;
    parsed.carplay_active    = cp_now;
    parsed.iccoa_active      = ic_now;
    parsed.yield_active      = (cp_now || ic_now) ? 1 : 0;

    /* Power-off debounce (activeConn==191 && activeEntConn==0 x2) */
    if (parsed.active_conn == 191 && parsed.active_ent_conn == 0) {
        ctx->poweron_streak = 0;
        ctx->poweroff_streak++;
        if (ctx->poweroff_streak >= 2) {
            ctx->saw_poweroff = 1;
            parsed.power_off = 1;
        } else {
            parsed.power_off = ctx->status.power_off;
        }
    } else if (parsed.active_conn >= 0) {
        ctx->poweroff_streak = 0;
        if (ctx->status.power_off && ctx->saw_poweroff) {
            ctx->poweron_streak++;
            if (ctx->poweron_streak >= 2) {
                parsed.power_off = 0;
                ctx->saw_poweroff = 0;
                ctx->poweron_streak = 0;
            } else {
                parsed.power_off = 1;
            }
        }
    }

    if (!ctx->status.valid ||
        ctx->status.effective_night != parsed.effective_night ||
        ctx->status.hicar_gear != parsed.hicar_gear ||
        ctx->status.reverse_gear != parsed.reverse_gear ||
        ctx->status.oem_override != parsed.oem_override ||
        ctx->status.active_ent_conn != parsed.active_ent_conn ||
        ctx->status.active_conn != parsed.active_conn ||
        ctx->status.power_off != parsed.power_off ||
        ctx->status.carplay_active != parsed.carplay_active ||
        ctx->status.iccoa_active != parsed.iccoa_active ||
        fabs(ctx->status.speed_kmh - parsed.speed_kmh) >= 0.5) {
        changed = 1;
    }
    ctx->status = parsed;
    if (out) *out = parsed;
    yield_cb = ctx->cfg.on_yield;
    cb_user  = ctx->cfg.user;
    veh_mutex_unlock(&ctx->mx);

    if (prev_cp != cp_now) {
        HICAR_LOGI(VEH_TAG, "CarPlay active flip %d -> %d (usb_apple=%d udp_cp=%d bridge=%d src=%s cl_rx=%d plus_sess=%d hint=%d)",
                   prev_cp, cp_now, snap_usb, snap_udp_cp, bridge_busy,
                   bridge_src[0] ? bridge_src : "-", cl_rx, plus_sess, snap_hint);
    }
    if (prev_ic != ic_now) {
        HICAR_LOGI(VEH_TAG, "ICCOA active flip %d -> %d (file=%d hint=%d)",
                   prev_ic, ic_now, iccoa_file, snap_ic_hint);
    }
    if ((prev_cp != cp_now || prev_ic != ic_now) && yield_cb) {
        uint32_t mask = (cp_now ? HICAR_YIELD_CARPLAY : 0u) | (ic_now ? HICAR_YIELD_ICCOA : 0u);
        yield_cb(cb_user, mask, cp_now != 0, ic_now != 0);
    }

    if (changed && ctx->cfg.on_status) {
        ctx->cfg.on_status(ctx->cfg.user, &parsed);
    }
    return 0;
}

int hicar_vehicle_poll_status_once(hicar_vehicle_t *ctx, hicar_vehicle_status_t *out) {
    if (!ctx) return -1;
    char body[16384];
    int code = veh_local_http_get(ctx->cfg.plus_http_port, "/status", body, sizeof(body), 800);
    if ((code != 200 || !body[0]) &&
        ctx->cfg.audio_status_http_port > 0 &&
        ctx->cfg.audio_status_http_port != ctx->cfg.plus_http_port) {
        code = veh_local_http_get(ctx->cfg.audio_status_http_port, "/audio/status", body, sizeof(body), 800);
    }
    if (code != 200 || !body[0]) {
        veh_mutex_lock(&ctx->mx);
        ctx->stats.status_polls_err++;
        veh_mutex_unlock(&ctx->mx);
        return -1;
    }
    return hicar_vehicle_apply_status_json(ctx, body, out);
}

void hicar_vehicle_get_status(hicar_vehicle_t *ctx, hicar_vehicle_status_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx) return;
    veh_mutex_lock(&ctx->mx);
    *out = ctx->status;
    veh_mutex_unlock(&ctx->mx);
}

void hicar_vehicle_get_stats(hicar_vehicle_t *ctx, hicar_vehicle_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx) return;
    veh_mutex_lock(&ctx->mx);
    *out = ctx->stats;
    veh_mutex_unlock(&ctx->mx);
}
