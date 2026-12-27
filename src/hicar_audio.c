#if !defined(__QNX__) && !defined(__QNXNTO__) && !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "hicar_audio.h"
#include "hicar_common.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "neaacdec.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION au_mutex_t;
static inline void au_mutex_init(au_mutex_t *m)    { InitializeCriticalSection(m); }
static inline void au_mutex_destroy(au_mutex_t *m) { DeleteCriticalSection(m); }
static inline void au_mutex_lock(au_mutex_t *m)    { EnterCriticalSection(m); }
static inline void au_mutex_unlock(au_mutex_t *m)  { LeaveCriticalSection(m); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef pthread_mutex_t au_mutex_t;
static inline void au_mutex_init(au_mutex_t *m)    { pthread_mutex_init(m, NULL); }
static inline void au_mutex_destroy(au_mutex_t *m) { pthread_mutex_destroy(m); }
static inline void au_mutex_lock(au_mutex_t *m)    { pthread_mutex_lock(m); }
static inline void au_mutex_unlock(au_mutex_t *m)  { pthread_mutex_unlock(m); }
#endif

static void au_strip_crlf(char *s) {
    if (!s) return;
    for (char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n') *p = ' ';
    }
    size_t n = strlen(s);
    while (n > 0 && s[n - 1u] == ' ') {
        s[--n] = '\0';
    }
}

static void au_log(const char *fmt, ...) {
    if (!fmt) return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    int lvl = HICAR_LOG_INFO;
    if (strncmp(msg, "ERR ", 4) == 0 || strncmp(msg, "ERR:", 4) == 0) {
        lvl = HICAR_LOG_ERROR;
    } else if (strncmp(msg, "WARN ", 5) == 0 || strncmp(msg, "WRN ", 4) == 0) {
        lvl = HICAR_LOG_WARN;
    }
    hicar_log_write(lvl, "AUDIO", "%s", msg);
}

#if defined(__QNX__) || defined(__QNXNTO__)
#define HICAR_AUDIO_QNX_ALSA 1
#include <dlfcn.h>
#include <sched.h>
#include <sys/asoundlib.h>

static void au_boost_thread_prio_qnx(int delta, const char *name) {
    int policy = 0;
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    if (pthread_getschedparam(pthread_self(), &policy, &sp) == 0) {
        int max_p = sched_get_priority_max(policy);
        int target = sp.sched_priority + delta;
        if (max_p > 0 && target > max_p) target = max_p;
        if (target > sp.sched_priority) {
            sp.sched_priority = target;
            if (pthread_setschedparam(pthread_self(), policy, &sp) == 0) {
                au_log("Boosted QNX %s thread priority -> %d (policy=%d)", name, target, policy);
            }
        }
    }
}

static uint64_t au_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000L);
}

static void au_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    nanosleep(&ts, NULL);
}

static void au_make_cond_deadline(struct timespec *ts, uint32_t add_ms) {
    /* ctx->cv is initialized with NULL attr -> CLOCK_REALTIME on QNX 6.6 */
    if (clock_gettime(CLOCK_REALTIME, ts) != 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        ts->tv_sec = tv.tv_sec;
        ts->tv_nsec = (long)tv.tv_usec * 1000L;
    }
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}
#endif

#ifdef HICAR_AUDIO_QNX_ALSA
static int au_local_http_get(int port, const char *path, char *out_body, size_t body_cap, int timeout_ms) {
    if (out_body && body_cap > 0) out_body[0] = '\0';
    if (port <= 0 || !path) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv;
    int tms = (timeout_ms > 0) ? timeout_ms : 1500;
    tv.tv_sec = tms / 1000;
    tv.tv_usec = (tms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons((uint16_t)port);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1;
    }

    char req[256];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.0\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n",
                     path, port);
    if (n <= 0 || send(fd, req, (size_t)n, 0) < n) {
        close(fd);
        return -1;
    }

    char buf[2048];
    size_t tot = 0;
    while (tot + 1u < sizeof(buf)) {
        ssize_t r = recv(fd, buf + tot, sizeof(buf) - 1u - tot, 0);
        if (r <= 0) break;
        tot += (size_t)r;
    }
    close(fd);
    buf[tot] = '\0';

    const char *sp = strchr(buf, ' ');
    int code = sp ? atoi(sp + 1) : 0;
    const char *body = strstr(buf, "\r\n\r\n");
    if (body && out_body && body_cap > 0) {
        snprintf(out_body, body_cap, "%s", body + 4);
    }
    return code;
}

typedef int         (*fn_snd_pcm_open_name_t)(snd_pcm_t **, char *, int);
typedef int         (*fn_snd_pcm_open_preferred_t)(snd_pcm_t **, int *, int *, int);
typedef int         (*fn_snd_pcm_close_t)(snd_pcm_t *);
typedef int         (*fn_snd_pcm_plugin_info_t)(snd_pcm_t *, snd_pcm_channel_info_t *);
typedef int         (*fn_snd_pcm_plugin_params_t)(snd_pcm_t *, snd_pcm_channel_params_t *);
typedef int         (*fn_snd_pcm_plugin_prepare_t)(snd_pcm_t *, int);
typedef ssize_t     (*fn_snd_pcm_plugin_write_t)(snd_pcm_t *, const void *, size_t);
typedef ssize_t     (*fn_snd_pcm_plugin_read_t)(snd_pcm_t *, void *, size_t);
typedef int         (*fn_snd_pcm_plugin_status_t)(snd_pcm_t *, snd_pcm_channel_status_t *);
typedef int         (*fn_snd_pcm_plugin_flush_t)(snd_pcm_t *, int);
typedef int         (*fn_snd_pcm_capture_go_t)(snd_pcm_t *);
typedef const char *(*fn_snd_strerror_t)(int);
typedef int         (*fn_snd_ctl_open_t)(snd_ctl_t **, int);
typedef int         (*fn_snd_ctl_close_t)(snd_ctl_t *);
typedef int         (*fn_snd_ctl_mixer_switch_list_t)(snd_ctl_t *, int, snd_switch_list_t *);
typedef int         (*fn_snd_ctl_mixer_switch_read_t)(snd_ctl_t *, int, snd_switch_t *);

static struct {
    int loaded;
    void *h;
    fn_snd_pcm_open_name_t          open_name;
    fn_snd_pcm_open_preferred_t     open_preferred;
    fn_snd_pcm_close_t              close;
    fn_snd_pcm_plugin_info_t        plugin_info;
    fn_snd_pcm_plugin_params_t      plugin_params;
    fn_snd_pcm_plugin_prepare_t     plugin_prepare;
    fn_snd_pcm_plugin_write_t       plugin_write;
    fn_snd_pcm_plugin_read_t        plugin_read;
    fn_snd_pcm_plugin_status_t      plugin_status;
    fn_snd_pcm_plugin_flush_t       plugin_flush;
    fn_snd_pcm_capture_go_t         capture_go;
    fn_snd_strerror_t               strerror;
    fn_snd_ctl_open_t               ctl_open;
    fn_snd_ctl_close_t              ctl_close;
    fn_snd_ctl_mixer_switch_list_t  ctl_sw_list;
    fn_snd_ctl_mixer_switch_read_t  ctl_sw_read;
} g_alsa;

static int load_alsa_api(void) {
    if (g_alsa.loaded != 0) return (g_alsa.loaded == 1) ? 0 : -1;
    g_alsa.loaded = -1;
    static const char *cands[] = {
        "libasound.so.2",
        "/usr/lib/libasound.so.2",
        "/lib/libasound.so.2",
        NULL
    };
    for (int i = 0; cands[i] && !g_alsa.h; i++) {
        g_alsa.h = dlopen(cands[i], RTLD_LAZY);
    }
    if (!g_alsa.h) {
        au_log("WARN dlopen(libasound.so.2) failed: %s", dlerror());
        return -1;
    }

#define LOAD_ALSA(field, sym) do { \
    g_alsa.field = (fn_##sym##_t)dlsym(g_alsa.h, #sym); \
    if (!g_alsa.field) { \
        au_log("WARN missing libasound symbol %s", #sym); \
        dlclose(g_alsa.h); \
        g_alsa.h = NULL; \
        return -1; \
    } \
} while (0)

    LOAD_ALSA(open_name,      snd_pcm_open_name);
    LOAD_ALSA(open_preferred, snd_pcm_open_preferred);
    LOAD_ALSA(close,          snd_pcm_close);
    LOAD_ALSA(plugin_info,    snd_pcm_plugin_info);
    LOAD_ALSA(plugin_params,  snd_pcm_plugin_params);
    LOAD_ALSA(plugin_prepare, snd_pcm_plugin_prepare);
    LOAD_ALSA(plugin_write,   snd_pcm_plugin_write);
    LOAD_ALSA(plugin_status,  snd_pcm_plugin_status);
    LOAD_ALSA(plugin_flush,   snd_pcm_plugin_flush);
    LOAD_ALSA(strerror,       snd_strerror);
#undef LOAD_ALSA

    /* Optional capture symbols for MIC6/MIC3 */
    g_alsa.plugin_read = (fn_snd_pcm_plugin_read_t)dlsym(g_alsa.h, "snd_pcm_plugin_read");
    g_alsa.capture_go  = (fn_snd_pcm_capture_go_t)dlsym(g_alsa.h, "snd_pcm_capture_go");

    /* Optional read-only Tegra AHUB MS_ENT switch probe symbols (never blocks playback if absent) */
    g_alsa.ctl_open    = (fn_snd_ctl_open_t)dlsym(g_alsa.h, "snd_ctl_open");
    g_alsa.ctl_close   = (fn_snd_ctl_close_t)dlsym(g_alsa.h, "snd_ctl_close");
    g_alsa.ctl_sw_list = (fn_snd_ctl_mixer_switch_list_t)dlsym(g_alsa.h, "snd_ctl_mixer_switch_list");
    g_alsa.ctl_sw_read = (fn_snd_ctl_mixer_switch_read_t)dlsym(g_alsa.h, "snd_ctl_mixer_switch_read");

    int has_ctl = (g_alsa.ctl_open && g_alsa.ctl_close && g_alsa.ctl_sw_list && g_alsa.ctl_sw_read) ? 1 : 0;
    g_alsa.loaded = 1;
    au_log("libasound.so.2 loaded OK (mic_read=%d ms_ent_probe=%d)",
           g_alsa.plugin_read ? 1 : 0, has_ctl);
    return 0;
}

static int read_ms_ent_src_readonly(int *out_src, int *out_dst) {
    if (out_src) *out_src = -1;
    if (out_dst) *out_dst = -1;
    if (load_alsa_api() != 0) return -1;
    if (!g_alsa.ctl_open || !g_alsa.ctl_close || !g_alsa.ctl_sw_list || !g_alsa.ctl_sw_read) {
        return -1;
    }

    snd_ctl_t *ctl = NULL;
    int rc = g_alsa.ctl_open(&ctl, 0);
    if (rc < 0 || !ctl) {
        return -1;
    }

    int found_src = -1;
    int found_dst = -1;
    snd_switch_list_t sl;
    memset(&sl, 0, sizeof(sl));
    if (g_alsa.ctl_sw_list(ctl, 0, &sl) == 0 && sl.switches_over > 0) {
        int cnt = sl.switches_over;
        if (cnt > 64) cnt = 64;
        snd_switch_list_item_t *items =
            (snd_switch_list_item_t *)calloc((size_t)cnt, sizeof(snd_switch_list_item_t));
        if (items) {
            memset(&sl, 0, sizeof(sl));
            sl.switches_size = cnt;
            sl.pswitches = items;
            if (g_alsa.ctl_sw_list(ctl, 0, &sl) == 0) {
                for (int i = 0; i < sl.switches; i++) {
                    if (strcmp(items[i].name, "MS_ENT") == 0) {
                        snd_switch_t sw;
                        memset(&sw, 0, sizeof(sw));
                        snprintf(sw.name, sizeof(sw.name), "%s", items[i].name);
                        if (g_alsa.ctl_sw_read(ctl, 0, &sw) == 0) {
                            found_src = (int)sw.value.raw[0];
                            found_dst = (int)sw.value.raw[2];
                        }
                        break;
                    }
                }
            }
            free(items);
        }
    }
    (void)g_alsa.ctl_close(ctl);

    if (out_src) *out_src = found_src;
    if (out_dst) *out_dst = found_dst;
    return (found_src >= 0) ? 0 : -1;
}
#endif /* HICAR_AUDIO_QNX_ALSA */

/* Strict paired stereo media fallback route table (Tegra K1 AHUB MS_ENT alignment on P2878):
 *   conn=167 (CL_ENT_AMP_BCL_MEDIA) -> MS_ENT src=9 -> /dev/snd/MPL8
 *   conn=156 (CL_ENT_AMP_MEDIA)     -> MS_ENT src=3 -> /dev/snd/MPL6
 * v1.6 P0-1 FIX: Mono announcement channel ANN8/112 (MS_ENT=0) is REMOVED from automatic
 * media fallback so transient DSI states NEVER lock cabin audio onto non-media ANN8!
 * Excludes CarPlay DIO conn=162 and NEVER mixes MPL6 with conn=167. */
static const hicar_audio_route_pair_t g_fallback_routes[] = {
    { "/dev/snd/MPL8", 167, 9 },
    { "/dev/snd/MPL6", 156, 3 },
};

const hicar_audio_route_pair_t *hicar_audio_get_fallback_routes(size_t *out_count) {
    if (out_count) {
        *out_count = sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]);
    }
    return g_fallback_routes;
}

const char *hicar_audio_dev_for_conn(int dsi_conn_id) {
    for (size_t i = 0; i < sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]); i++) {
        if (g_fallback_routes[i].conn == dsi_conn_id) {
            return g_fallback_routes[i].dev;
        }
    }
    /* Manual / speech override support (NEVER in g_fallback_routes) */
    if (dsi_conn_id == HICAR_AUDIO_TEL_CONN) {
        return HICAR_AUDIO_TEL_DEV;
    }
    if (dsi_conn_id == 112) {
        return "/dev/snd/ANN8";
    }
    return NULL;
}

int hicar_audio_conn_for_dev(const char *dev_name) {
    if (!dev_name || !dev_name[0]) return -1;
    for (size_t i = 0; i < sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]); i++) {
        if (strcmp(g_fallback_routes[i].dev, dev_name) == 0) {
            return g_fallback_routes[i].conn;
        }
    }
    if (strstr(dev_name, "MPL8")) return 167;
    if (strstr(dev_name, "MPL6")) return 156;
    if (strstr(dev_name, "TEL6")) return HICAR_AUDIO_TEL_CONN;
    if (strstr(dev_name, "ANN8")) return 112;
    return -1;
}

static bool resp_extract_int_kv(const char *resp, const char *key, int *out_val) {
    if (!resp || !key || !key[0]) return false;
    size_t klen = strlen(key);
    const char *p = resp;
    while ((p = strstr(p, key)) != NULL) {
        bool left_ok = (p == resp) || (!isalnum((unsigned char)p[-1]) && p[-1] != '_');
        if (left_ok) {
            const char *v = p + klen;
            const char *s = v;
            if (*s == '-') s++;
            if (isdigit((unsigned char)*s)) {
                char *endp = NULL;
                long val = strtol(v, &endp, 10);
                if (endp && endp > v && !isdigit((unsigned char)*endp)) {
                    if (out_val) *out_val = (int)val;
                    return true;
                }
            }
        }
        p += klen;
    }
    return false;
}

int hicar_audio_check_focus_resp(int http_code, const char *resp, bool *out_user_muted) {
    int active_v = -1;
    bool muted = resp_extract_int_kv(resp, "active=", &active_v) && (active_v == 8);
    if (out_user_muted) *out_user_muted = muted;
    if (http_code != 200 || !resp) return 0;
    if (strncmp(resp, "OK:", 3) != 0) return 0;
    int err_v = -1;
    if (!resp_extract_int_kv(resp, "err=", &err_v) || err_v != 0) return 0;
    if (strstr(resp, "confirmed=false") != NULL) return 0;
    return 1;
}

void hicar_audio_parse_focus_resp(int http_code, const char *resp, int req_conn,
                                  hicar_audio_focus_resp_info_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->err_code       = -1;
    out->active_conn    = -1;
    out->ent_conn       = -1;
    out->confirmed_conn = -1;

    bool has_pause_ev = false;
    if (resp) {
        (void)resp_extract_int_kv(resp, "err=", &out->err_code);
        (void)resp_extract_int_kv(resp, "active=", &out->active_conn);
        (void)resp_extract_int_kv(resp, "ent=", &out->ent_conn);
        out->not_bound  = (strstr(resp, "not bound") != NULL);
        out->user_muted = (out->active_conn == 8);
        has_pause_ev    = (strstr(resp, "ev=pauseConn") != NULL);
    }

    bool muted_dummy = false;
    out->ok_confirmed = (hicar_audio_check_focus_resp(http_code, resp, &muted_dummy) == 1);
    if (out->ok_confirmed) {
        out->confirmed_conn = (req_conn > 0) ? req_conn : HICAR_AUDIO_DEFAULT_CONN;
        out->is_paused = has_pause_ev ||
                         (out->active_conn > 0 && out->confirmed_conn > 0 &&
                          out->active_conn != out->confirmed_conn);
        return;
    }

    /* v1.6 P0-1 FIX: Recognize late-arriving MPL8/167 (or target) confirmation inside
     * an err=0 response (e.g. L265 "ERR: conn=156 ev=fadedIn(167) err=0 confirmed=false active=167 ent=167")! */
    if (http_code == 200 && !out->not_bound && out->err_code == 0) {
        if ((req_conn == 167 || req_conn == 156) &&
            (out->active_conn == 167 || out->ent_conn == 167)) {
            out->late_confirmed = true;
            out->confirmed_conn = 167;
            out->is_paused = has_pause_ev ||
                             (out->active_conn > 0 && out->active_conn != 167);
            return;
        }
        if (req_conn == 156 &&
            (out->active_conn == 156 || out->ent_conn == 156)) {
            out->late_confirmed = true;
            out->confirmed_conn = 156;
            out->is_paused = has_pause_ev ||
                             (out->active_conn > 0 && out->active_conn != 156);
            return;
        }
        if (resp && strstr(resp, "confirmed=false") != NULL) {
            out->is_transient = true;
        }
    }
    out->is_paused = has_pause_ev ||
                     (out->active_conn > 0 && req_conn > 0 &&
                      out->active_conn != req_conn);
}

/* Optional runtime override file (/tmp/hicar_force_audio_dev):
 * Supports "/dev/snd/MPL6", "MPL6", "/dev/snd/MPL6 156", "/dev/snd/MPL6,156", or "156".
 * Empty / "auto" / missing file disables runtime override (restores MPL8/167 primary). */
static bool au_read_force_override(const char *path, char *out_dev, size_t dev_cap, int *out_conn) {
    if (out_dev && dev_cap > 0) out_dev[0] = '\0';
    if (out_conn) *out_conn = -1;
    if (!path || !path[0]) return false;

    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    char line[128];
    size_t n = fread(line, 1, sizeof(line) - 1u, fp);
    fclose(fp);
    line[n] = '\0';

    /* Take first line only and trim whitespace */
    char *nl = strpbrk(line, "\r\n");
    if (nl) *nl = '\0';
    char *s = line;
    while (*s == ' ' || *s == '\t') s++;
    size_t slen = strlen(s);
    while (slen > 0 && (s[slen - 1u] == ' ' || s[slen - 1u] == '\t')) {
        s[--slen] = '\0';
    }
    if (slen == 0 || strcmp(s, "auto") == 0 || strcmp(s, "none") == 0 || strcmp(s, "0") == 0) {
        return false;
    }

    /* Check if pure positive integer (conn ID only) */
    bool all_digits = true;
    for (size_t i = 0; i < slen; i++) {
        if (!isdigit((unsigned char)s[i])) {
            all_digits = false;
            break;
        }
    }
    if (all_digits) {
        int conn = atoi(s);
        if (conn <= 0 || conn > 512) return false;
        const char *dev = hicar_audio_dev_for_conn(conn);
        if (out_dev && dev_cap > 0) {
            snprintf(out_dev, dev_cap, "%s", dev ? dev : HICAR_AUDIO_DEFAULT_DEV);
        }
        if (out_conn) *out_conn = conn;
        return true;
    }

    /* Parse "<dev>" with optional delimiter (' ', '\t', ',', ':') and "<conn>" */
    char tok1[64];
    size_t t1 = 0;
    while (s[t1] && s[t1] != ' ' && s[t1] != '\t' && s[t1] != ',' && s[t1] != ':' &&
           t1 + 1u < sizeof(tok1)) {
        tok1[t1] = s[t1];
        t1++;
    }
    tok1[t1] = '\0';
    if (tok1[0] == '\0') return false;

    const char *rest = s + t1;
    while (*rest == ' ' || *rest == '\t' || *rest == ',' || *rest == ':') rest++;
    int conn = -1;
    if (*rest && isdigit((unsigned char)*rest)) {
        int c = atoi(rest);
        if (c > 0 && c <= 512) conn = c;
    }

    char dev_full[64];
    if (tok1[0] == '/') {
        snprintf(dev_full, sizeof(dev_full), "%s", tok1);
    } else {
        snprintf(dev_full, sizeof(dev_full), "/dev/snd/%s", tok1);
    }
    if (conn <= 0) {
        int matched = hicar_audio_conn_for_dev(dev_full);
        conn = (matched > 0) ? matched : HICAR_AUDIO_DEFAULT_CONN;
    }

    if (out_dev && dev_cap > 0) {
        snprintf(out_dev, dev_cap, "%s", dev_full);
    }
    if (out_conn) *out_conn = conn;
    return true;
}

/* ---- Stereo 48kHz Bus Ring + Phase-Continuous Linear Resampler ---- */

typedef struct {
    int16_t  samples[HICAR_AUDIO_RING_CAP_FRAMES * 2u];
    size_t   head; /* frame index */
    size_t   tail; /* frame index */
    size_t   used; /* buffered stereo frames */

    /* Exact rational phase-continuous linear resampler state (zero FP drift!) */
    int      last_rate;
    int      has_prev;
    int16_t  prev_l;
    int16_t  prev_r;
    uint32_t phase_num; /* 0 .. HICAR_AUDIO_OUT_RATE - 1 */
} hicar_pcm_bus_t;

typedef struct {
    int16_t  samples[HICAR_AUDIO_TEL_RING_CAP];
    size_t   head;
    size_t   tail;
    size_t   used;
    int      last_rate;
    uint32_t phase_num;
} hicar_tel_bus_t;

typedef struct {
    NeAACDecHandle dec;
    int            inited;
    int            sample_rate;
    int            channels;
    int            err_streak;
} hicar_aac_dec_t;

struct hicar_audio {
    au_mutex_t      mx;

    /* FAAD2 decoders (independent for WFD music and MEDIA overlay so sample rates never clash) */
    hicar_aac_dec_t wfd_aac;
    hicar_aac_dec_t media_aac;

    /* Independent 48kHz stereo software mixer buses (v1.9.1: split overlay into voice/ring/prompt
     * so concurrent S26U type=2/4/5 streams mix in parallel on the same timeline at 1.00x rate!)
     * + 16kHz mono TEL6 speech bus (optional /tmp/hicar_use_tel6 Mode C) */
    hicar_pcm_bus_t music_bus;
    hicar_pcm_bus_t voice_bus;   /* type=1 (IP_CALL) & type=2 (MODEM_CALL) */
    hicar_pcm_bus_t ring_bus;    /* type=4 (RING) */
    hicar_pcm_bus_t prompt_bus;  /* type=3/5/6/7 (AI/NOTIFICATION/TTS/SYSTEM) */
    hicar_tel_bus_t tel_bus;

    /* Gain, ducking & full-duplex call routing state (v1.8/v1.9.1 P0/P1) */
    volatile int    volume_0_100;
    volatile int    mute;
    int             mic_duck_q8;
    int             overlay_hint_mask;     /* bitmask of active overlay streams from NotifyAudioPlayerState */
    int             call_stream_active_mask;/* bitmask of active full-duplex call/ring streams (type=1/2/4) */
    int             call_voice_stream_mask;/* bitmask of active voice call streams (type=1/2) */
    int             call_voice_started;    /* 1 once type=1/2 START or CallInfo ACTIVE(7) seen */
    int             has_call_pcm;          /* 1 once any type=1/2/4 packet arrived (safe even at now_ms=0) */
    int             has_call_voice_pcm;    /* 1 once any type=1/2 packet arrived (cleared on stop/flush) */
    uint64_t        last_call_pcm_ms;      /* monotonic ms of most recent type=1/2/4 packet */
    uint64_t        last_call_voice_pcm_ms;/* monotonic ms of most recent type=1/2 packet */
    uint32_t        call_voice_rx_frames;  /* valid type=1/2 packets received while HFP active */
    int             veh_active_conn;       /* latest :6030/:6036 status activeConn (-1 unknown) */
    int             veh_active_ent_conn;   /* latest :6030/:6036 status activeEntConn (-1 unknown) */
    int             veh_hfp_active;        /* 1 iff veh_active_conn in {9, 13, 103, 104, 106, 174} */
    int             call_preempted_ent;    /* 1 if HFP/OEM call preempted active HiCar focus */
    uint64_t        call_ended_recover_until_ms; /* 8s post-call focus recovery window */
    uint32_t        post_call_recover_attempts;  /* capped retries inside post-call window */
    uint64_t        post_call_last_recover_ms;   /* >=1s spacing guard between post-call retries */
    int             manual_phone_call_yield;
    int             call_session_active;   /* 1 while HiCar CallInfo/NotifyPhoneState reports active call */
    int             call_route_mode;       /* hicar_call_route_mode_t */
    int             use_tel6_override;     /* -1 = cached /tmp/hicar_use_tel6 (default off -> Mode A MPL8/167), 0=ModeA, 1=ModeC */
    int             use_tel6_cached;       /* unlocked low-rate cached existence of use_tel6_path (0/1) */
    uint64_t        use_tel6_checked_ms;   /* last monotonic ms use_tel6_path was stat'd outside ctx->mx */
    char            use_tel6_path[256];
    char            no_ann_heal_path[256]; /* escape hatch: /tmp/hicar_no_ann_heal */
    int             tel_focus_held;        /* 1 when conn=168 (CL_ANN_AMP_BCL_SPEECH) is held */
    int             tel_probe_req;         /* 1 to run call HFP yield / optional TEL6 probe on worker */
    int             tel_release_req;       /* 1 to close TEL6 & /audio/release?conn=168 on worker */
    int             tel_probe_attempted;   /* legacy/compat flag: 1 once probed in current conflict */
    int             tel_probe_attempts;    /* probe retry counter (capped at HICAR_AUDIO_TEL_PROBE_MAX_TRIES) */
    int             tel_probe_last_veh_conn;/* veh_active_conn snapshot on last HFP yield / TEL6 probe */
    uint64_t        tel_probe_last_ms;     /* monotonic ms of last HFP yield / TEL6 probe */
    int             tel_hfp_yield_tried;   /* 1 once /audio/hfp_yield tried in current call */
    int             tel_hfp_yielded;       /* 1 if :6036/audio/hfp_yield yielded BT HFP during call */
    int             session_hfp_yield_req; /* 1 to invoke :6036/audio/hfp_yield?mode=session on worker */
    int             session_hfp_yielded;   /* 1 if session-scoped Tier1 BT HFP yield is active */
    int             session_hfp_armed;     /* 1 if :6036 armed late-arrival BT HFP guard (needs restore to disarm!) */
    int             tel_hfp_restore_req;   /* 1 to invoke :6036/audio/hfp_restore on worker */
    int             tel_conflict_warned;   /* 1 once user-actionable HFP conflict WARN emitted */
    int             overlay_hold_frames;   /* short release tail (~80ms) to avoid choppy ducking between words */
    int             overlay_ducking_active;
    volatile int    phone_call_active;
    volatile int    mic_active;
    bool            wireless_mode;         /* false = wired (100% v1.2.0), true = 5GHz startup cushion */

    /* Focus & ALSA config */
    char            pref_dev[64];
    int             pref_conn;
    char            dev_name[64];
    volatile int    active_conn;
    char            mic_dev[64];
    char            force_dev_path[256];

    int             focus_want;
    int             focus_tried;
    int             focus_held;
    int             focus_port;
    int             focus_requested;
    int             focus_release_req;
    int             flush_req;
    int             ms_ent_src;
    int             ms_ent_verify_pending;
    int             ms_ent_refresh_req;
    int             last_logged_ms_ent_src;
    uint64_t        ms_ent_last_check_ms;
    uint32_t        ms_ent_zero_streak;
    uint32_t        ms_ent_zero_heal_attempts;
    uint64_t        ms_ent_zero_last_heal_ms;
    uint64_t        stuck_ann_since_ms;
    int             stuck_ann_heal_req;
    uint32_t        stuck_ann_heal_attempts;
    uint64_t        stuck_ann_last_heal_ms;
    int             user_muted;
    int             last_peak_abs;
    int             window_peak_abs;
    int             last_tel_peak_abs;
    int             window_tel_peak_abs;
    int             last_music_gain_q8;
    uint32_t        route_fallback_mask; /* bitmask of g_fallback_routes already failed open */
    uint64_t        last_focus_release_ms;
    uint64_t        next_focus_retry_ms;
    uint64_t        not_bound_since_ms;

    /* Silence telemetry & post-camera / focus-loss L1->L2 watchdog state */
    int             recent_music_peak;
    uint64_t        music_aac_rx_count;
    uint64_t        music_non_zero_frames;
    uint64_t        music_non_zero_ms;
    uint64_t        last_music_rx_ms;
    uint32_t        wd_l2_consecutive;
    uint64_t        wd_last_l2_ms;
    int             wd_state; /* 0=IDLE, 1=L1_WAIT_PLAY, 2=L1_OBSERVE, 3=COOLDOWN */
    uint64_t        wd_silence_since_ms;
    uint64_t        wd_silence_start_aac_rx;
    uint64_t        wd_silence_start_music_in;
    uint64_t        wd_l1_pause_ms;
    uint64_t        wd_l1_play_ms;
    uint64_t        wd_l1_observe_since_ms;
    char            wd_disable_path[256];
    hicar_audio_wd_cb_t wd_cb;
    void           *wd_cb_user;

    /* HiCar downlink per-bus PCM config & split-bus routing */
    struct {
        int  sample_rate;
        int  channels;
        bool big_endian;
    } pcm_fmt[4]; /* indexed by hicar_audio_bus_t 0..3 */
    hicar_audio_bus_t split_bus;

    /* Optional host unit-test focus & MS_ENT hooks */
    hicar_audio_focus_hooks_t  focus_hooks;
    hicar_audio_read_ms_ent_fn ms_ent_hook_fn;
    void                      *ms_ent_hook_user;

    /* Telemetry */
    uint64_t        aac_frames_decoded;
    uint64_t        aac_decode_errors;
    uint64_t        music_frames_in;
    uint64_t        overlay_frames_in;
    uint64_t        mixed_frames_out;
    uint64_t        ducked_frames;
    uint64_t        clipped_samples;
    uint64_t        drift_trims;
    uint64_t        ring_drops;
    uint64_t        pcm_bytes_written;
    uint64_t        underruns;
    uint64_t        write_errors;
    uint64_t        gated_drops;
    uint64_t        call_yield_drops;
    uint64_t        tel_pcm_bytes_written;
    uint64_t        call_voice_rx_pkts;
    uint64_t        call_first_rx_ms;
    uint64_t        call_first_nz_ms;
    int             call_first_nz_peak;
    uint64_t        tel_probe_reqs;
    uint64_t        tel_probe_ok;
    uint64_t        tel_hfp_yield_reqs;
    uint64_t        tel_hfp_yield_ok;
    uint64_t        tel_hfp_restores;
    uint64_t        ms_ent_heals;
    uint64_t        stuck_ann_heals;
    uint64_t        tel_first_wr_ms;
    uint64_t        mic_bytes_captured;
    uint64_t        mic_frames_emitted;
    uint64_t        mic_starts;
    uint64_t        mic_reuses;
    uint64_t        pkt_raw_adts;
    uint64_t        pkt_hdr12_adts;
    uint64_t        pkt_hdr12_pcm;
    uint64_t        pkt_trailer_bus;
    uint64_t        pkt_raw_pcm;

    /* MIC6/MIC3 capture + HiCar mic1 uplink (PCM / AAC + 90kHz timestamps) */
    hicar_audio_mic_cb_t       mic_cb;
    void                      *mic_user;
    hicar_audio_mic_frame_cb_t mic_frame_cb;
    void                      *mic_frame_user;
    hicar_mic_format_t         mic_fmt;
    hicar_audio_aac_encode_fn  mic_aac_enc_fn;
    void                      *mic_aac_enc_user;
    uint32_t                   mic_ts_90khz;
    int16_t                    mic_aac_acc[1024];
    size_t                     mic_aac_acc_len;
    int                        mic_aac_fallback_warned;
    int                        mic_rate;
    int                        mic_ch;

#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_t  cv;
    pthread_t       pb_th;
    int             pb_started;
    volatile int    pb_stop;
    snd_pcm_t      *pcm;
    int             pcm_rate;
    int             pcm_ch;
    uint64_t        last_open_fail_ms;

    snd_pcm_t      *tel_pcm;
    int             tel_pcm_rate;
    int             tel_pcm_ch;
    uint64_t        tel_last_open_fail_ms;

    pthread_t       mic_th;
    int             mic_started;
    volatile int    mic_stop;
#endif
};

static void au_mic_emit_pcm_block(hicar_audio_t *ctx, const uint8_t *buf, size_t len_bytes);

/* ---- Core Software Mixer Helpers (~150 lines) ---- */

static inline int16_t clamp_s16(int32_t v, uint64_t *clip_cnt) {
    if (v > 32767) {
        if (clip_cnt) (*clip_cnt)++;
        return 32767;
    }
    if (v < -32768) {
        if (clip_cnt) (*clip_cnt)++;
        return -32768;
    }
    return (int16_t)v;
}

static void bus_reset(hicar_pcm_bus_t *b) {
    b->head = 0;
    b->tail = 0;
    b->used = 0;
    b->has_prev = 0;
    b->phase_num = 0u;
}

static void bus_push_48k_stereo(hicar_pcm_bus_t *b, const int16_t *lr, size_t frames,
                                uint64_t *ring_drops) {
    if (!b || !lr || frames == 0) return;

    /* Overflow protection: cap at HARD_MAX and snap to TARGET_WM so latency never builds to 1s+ */
    if (frames >= HICAR_AUDIO_RING_CAP_FRAMES) {
        lr += (frames - HICAR_AUDIO_TARGET_WM_FRAMES) * 2u;
        frames = HICAR_AUDIO_TARGET_WM_FRAMES;
        b->head = 0;
        b->tail = 0;
        b->used = 0;
        if (ring_drops) (*ring_drops)++;
    } else if (b->used + frames > HICAR_AUDIO_HARD_MAX_FRAMES) {
        size_t keep = (HICAR_AUDIO_TARGET_WM_FRAMES > frames) ? (HICAR_AUDIO_TARGET_WM_FRAMES - frames) : 0u;
        if (b->used > keep) {
            size_t drop = b->used - keep;
            b->head = (b->head + drop) % HICAR_AUDIO_RING_CAP_FRAMES;
            b->used -= drop;
            if (ring_drops) (*ring_drops)++;
        }
    }

    size_t first = HICAR_AUDIO_RING_CAP_FRAMES - b->tail;
    if (first >= frames) {
        memcpy(b->samples + b->tail * 2u, lr, frames * 2u * sizeof(int16_t));
    } else {
        memcpy(b->samples + b->tail * 2u, lr, first * 2u * sizeof(int16_t));
        memcpy(b->samples, lr + first * 2u, (frames - first) * 2u * sizeof(int16_t));
    }
    b->tail = (b->tail + frames) % HICAR_AUDIO_RING_CAP_FRAMES;
    b->used += frames;
}

/* Linear resampler (any rate -> 48000Hz) + mono->stereo upmix -> pushes into 48kHz stereo bus */
static size_t bus_push_resampled(hicar_pcm_bus_t *b, int src_rate, int src_ch,
                                 const int16_t *in_pcm, size_t in_frames,
                                 uint64_t *ring_drops) {
    if (!b || !in_pcm || in_frames == 0) return 0;
    if (src_rate < 8000 || src_rate > 96000) src_rate = (int)HICAR_AUDIO_OUT_RATE;
    if (src_ch != 1 && src_ch != 2) src_ch = 2;

    /* Fast path: exact 48kHz stereo -> 1:1 copy */
    if (src_rate == (int)HICAR_AUDIO_OUT_RATE && src_ch == 2) {
        bus_push_48k_stereo(b, in_pcm, in_frames, ring_drops);
        b->last_rate = src_rate;
        b->prev_l = in_pcm[(in_frames - 1u) * 2u];
        b->prev_r = in_pcm[(in_frames - 1u) * 2u + 1u];
        b->has_prev = 1;
        b->phase_num = 0u;
        return in_frames;
    }

    if (b->last_rate != src_rate) {
        b->last_rate = src_rate;
        b->has_prev = 0;
        b->phase_num = 0u;
    }

    /* Fast path: exact 48kHz mono -> stereo duplicate */
    if (src_rate == (int)HICAR_AUDIO_OUT_RATE && src_ch == 1) {
        int16_t tmp[1024 * 2];
        size_t done = 0;
        while (done < in_frames) {
            size_t chunk = in_frames - done;
            if (chunk > 1024u) chunk = 1024u;
            for (size_t i = 0; i < chunk; i++) {
                int16_t s = in_pcm[done + i];
                tmp[i * 2u]      = s;
                tmp[i * 2u + 1u] = s;
            }
            bus_push_48k_stereo(b, tmp, chunk, ring_drops);
            done += chunk;
        }
        b->prev_l = b->prev_r = in_pcm[in_frames - 1u];
        b->has_prev = 1;
        return in_frames;
    }

    /* Exact rational integer phase-continuous linear resampler (zero FP drift, zero softfp cost!) */
    const uint32_t out_rate = HICAR_AUDIO_OUT_RATE;
    const uint32_t step_num = (uint32_t)src_rate;
    uint32_t phase = b->phase_num;
    size_t idx = 0;
    int16_t tmp[1024 * 2];
    size_t out_n = 0;
    size_t total_out = 0;

    while (idx < in_frames) {
        size_t i1 = (idx + 1u < in_frames) ? (idx + 1u) : idx;
        int16_t l0 = (src_ch == 1) ? in_pcm[idx] : in_pcm[idx * 2u];
        int16_t r0 = (src_ch == 1) ? in_pcm[idx] : in_pcm[idx * 2u + 1u];
        int16_t l1 = (src_ch == 1) ? in_pcm[i1]  : in_pcm[i1 * 2u];
        int16_t r1 = (src_ch == 1) ? in_pcm[i1]  : in_pcm[i1 * 2u + 1u];

        int32_t lo = (int32_t)l0 + (int32_t)(((int64_t)(l1 - l0) * (int64_t)phase) / (int64_t)out_rate);
        int32_t ro = (int32_t)r0 + (int32_t)(((int64_t)(r1 - r0) * (int64_t)phase) / (int64_t)out_rate);
        tmp[out_n * 2u]      = (int16_t)lo;
        tmp[out_n * 2u + 1u] = (int16_t)ro;
        out_n++;
        total_out++;
        if (out_n == 1024u) {
            bus_push_48k_stereo(b, tmp, out_n, ring_drops);
            out_n = 0;
        }

        phase += step_num;
        while (phase >= out_rate) {
            phase -= out_rate;
            idx++;
        }
    }
    if (out_n > 0) {
        bus_push_48k_stereo(b, tmp, out_n, ring_drops);
    }

    b->phase_num = phase;
    b->prev_l = (src_ch == 1) ? in_pcm[in_frames - 1u] : in_pcm[(in_frames - 1u) * 2u];
    b->prev_r = (src_ch == 1) ? in_pcm[in_frames - 1u] : in_pcm[(in_frames - 1u) * 2u + 1u];
    b->has_prev = 1;
    return total_out;
}

/* Pull 1 stereo frame from bus (returns 1 if available, 0 if empty) */
static inline int bus_pop_one(hicar_pcm_bus_t *b, int16_t *l, int16_t *r) {
    if (b->used == 0) {
        *l = 0; *r = 0;
        return 0;
    }
    size_t idx = b->head * 2u;
    *l = b->samples[idx];
    *r = b->samples[idx + 1u];
    b->head = (b->head + 1u) % HICAR_AUDIO_RING_CAP_FRAMES;
    b->used--;
    return 1;
}

/* Smooth anti-drift micro-trim: when buffered watermark exceeds 160ms, discard 1 stereo frame per pull */
static inline int bus_check_drift_trim(hicar_pcm_bus_t *b, uint64_t *drift_trims) {
    if (b->used > HICAR_AUDIO_HIGH_WM_FRAMES) {
        b->head = (b->head + 1u) % HICAR_AUDIO_RING_CAP_FRAMES;
        b->used--;
        if (drift_trims) (*drift_trims)++;
        return 1;
    }
    return 0;
}

static int is_overlay_stream(hicar_audio_stream_type_t st) {
    return (st != HICAR_AUDIO_STREAM_CAST_MUSIC);
}

static int is_call_duplex_stream(hicar_audio_stream_type_t st) {
    return (st == HICAR_AUDIO_STREAM_IP_CALL ||
            st == HICAR_AUDIO_STREAM_MODEM_CALL ||
            st == HICAR_AUDIO_STREAM_RING);
}

static int is_call_voice_stream(hicar_audio_stream_type_t st) {
    return (st == HICAR_AUDIO_STREAM_IP_CALL ||
            st == HICAR_AUDIO_STREAM_MODEM_CALL);
}

bool hicar_audio_is_hfp_conn(int conn) {
    return (conn == 9 || conn == 13 ||
            conn == 103 || conn == 104 || conn == 106 || conn == 174);
}

static bool au_flag_exists(const char *path) {
    if (!path || !path[0]) return false;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static bool au_is_tel6_enabled_locked(const hicar_audio_t *ctx) {
    if (!ctx) return false;
    if (ctx->use_tel6_override >= 0) {
        return ctx->use_tel6_override != 0;
    }
    return ctx->use_tel6_cached != 0;
}

static void au_refresh_use_tel6_unlocked(hicar_audio_t *ctx, uint64_t now_m, bool force) {
    if (!ctx) return;
    char path_local[256];
    path_local[0] = '\0';
    au_mutex_lock(&ctx->mx);
    if (ctx->use_tel6_override >= 0) {
        au_mutex_unlock(&ctx->mx);
        return;
    }
    if (!force && ctx->use_tel6_checked_ms != 0u &&
        now_m >= ctx->use_tel6_checked_ms &&
        (now_m - ctx->use_tel6_checked_ms) < 1000u) {
        au_mutex_unlock(&ctx->mx);
        return;
    }
    snprintf(path_local, sizeof(path_local), "%s", ctx->use_tel6_path);
    au_mutex_unlock(&ctx->mx);

    int exists = au_flag_exists(path_local) ? 1 : 0;

    au_mutex_lock(&ctx->mx);
    ctx->use_tel6_cached = exists;
    ctx->use_tel6_checked_ms = (now_m != 0u) ? now_m : 1u;
    au_mutex_unlock(&ctx->mx);
}

static void au_reset_all_overlays_locked(hicar_audio_t *ctx) {
    bus_reset(&ctx->voice_bus);
    bus_reset(&ctx->ring_bus);
    bus_reset(&ctx->prompt_bus);
}

static size_t au_max_overlay_used_locked(const hicar_audio_t *ctx) {
    size_t u = ctx->voice_bus.used;
    if (ctx->ring_bus.used > u) u = ctx->ring_bus.used;
    if (ctx->prompt_bus.used > u) u = ctx->prompt_bus.used;
    return u;
}

#ifdef HICAR_AUDIO_QNX_ALSA
static size_t au_max_avail_locked(const hicar_audio_t *ctx) {
    size_t ov = au_max_overlay_used_locked(ctx);
    return (ctx->music_bus.used > ov) ? ctx->music_bus.used : ov;
}

static void au_trim_bus_to_wm_locked(hicar_pcm_bus_t *b, size_t wm) {
    if (b->used > wm) {
        size_t trim = b->used - wm;
        b->head = (b->head + trim) % HICAR_AUDIO_RING_CAP_FRAMES;
        b->used -= trim;
    }
}
#endif

static hicar_pcm_bus_t *au_select_overlay_bus(hicar_audio_t *ctx, hicar_audio_stream_type_t st) {
    if (is_call_voice_stream(st)) return &ctx->voice_bus;
    if (st == HICAR_AUDIO_STREAM_RING) return &ctx->ring_bus;
    return &ctx->prompt_bus;
}

static void au_record_call_voice_nz_locked(hicar_audio_t *ctx, int peak, int sr, int ch, uint64_t now_m) {
    if (peak <= 0) return;
    if (ctx->call_first_nz_ms == 0u) {
        ctx->call_first_nz_ms = (now_m > 0u) ? now_m : 1u;
        ctx->call_first_nz_peak = peak;
        uint64_t delta = (ctx->call_first_rx_ms > 0u && now_m >= ctx->call_first_rx_ms)
                       ? (now_m - ctx->call_first_rx_ms) : 0u;
        au_log("First non-zero call voice frame rx: peak=%d rate=%dHz ch=%d (+%llums from first call pkt)",
               peak, sr, ch, (unsigned long long)delta);
    }
}

/* ---- 16kHz 1ch S16_LE TEL6 Speech Bus Ring (Mode C HW AEC path) ---- */

static void tel_bus_reset(hicar_tel_bus_t *tb) {
    if (!tb) return;
    tb->head = 0u;
    tb->tail = 0u;
    tb->used = 0u;
    tb->phase_num = 0u;
}

static void tel_bus_push_mono_16k(hicar_tel_bus_t *tb, const int16_t *mono, size_t n) {
    if (!tb || !mono || n == 0u) return;
    const size_t cap = HICAR_AUDIO_TEL_RING_CAP;
    const size_t max_lat = 2400u; /* 150ms @ 16kHz */
    const size_t target  = 960u;  /* 60ms @ 16kHz */
    if (n >= cap) {
        mono += (n - target);
        n = target;
        tb->head = 0u;
        tb->tail = 0u;
        tb->used = 0u;
    } else if (tb->used + n > max_lat) {
        size_t keep = (target > n) ? (target - n) : 0u;
        if (tb->used > keep) {
            size_t drop = tb->used - keep;
            tb->head = (tb->head + drop) % cap;
            tb->used -= drop;
        }
    }
    size_t first = cap - tb->tail;
    if (first >= n) {
        memcpy(tb->samples + tb->tail, mono, n * sizeof(int16_t));
    } else {
        memcpy(tb->samples + tb->tail, mono, first * sizeof(int16_t));
        memcpy(tb->samples, mono + first, (n - first) * sizeof(int16_t));
    }
    tb->tail = (tb->tail + n) % cap;
    tb->used += n;
}

static size_t tel_bus_push_downmixed_16k(hicar_tel_bus_t *tb, int src_rate, int src_ch,
                                         const int16_t *in_pcm, size_t in_frames) {
    if (!tb || !in_pcm || in_frames == 0u) return 0u;
    if (src_rate < 8000 || src_rate > 96000) src_rate = (int)HICAR_AUDIO_TEL_RATE;
    if (src_ch != 1 && src_ch != 2) src_ch = 2;

    if (src_rate == (int)HICAR_AUDIO_TEL_RATE && src_ch == 1) {
        tb->last_rate = src_rate;
        tb->phase_num = 0u;
        tel_bus_push_mono_16k(tb, in_pcm, in_frames);
        return in_frames;
    }

    if (src_rate == (int)HICAR_AUDIO_TEL_RATE && src_ch == 2) {
        int16_t tmp[512];
        size_t done = 0u;
        while (done < in_frames) {
            size_t chunk = in_frames - done;
            if (chunk > 512u) chunk = 512u;
            for (size_t i = 0; i < chunk; i++) {
                int32_t l = (int32_t)in_pcm[(done + i) * 2u];
                int32_t r = (int32_t)in_pcm[(done + i) * 2u + 1u];
                tmp[i] = (int16_t)((l + r) >> 1);
            }
            tel_bus_push_mono_16k(tb, tmp, chunk);
            done += chunk;
        }
        tb->last_rate = src_rate;
        tb->phase_num = 0u;
        return in_frames;
    }

    if (tb->last_rate != src_rate) {
        tb->last_rate = src_rate;
        tb->phase_num = 0u;
    }
    const uint32_t out_rate = HICAR_AUDIO_TEL_RATE;
    const uint32_t step_num = (uint32_t)src_rate;
    uint32_t phase = tb->phase_num;
    size_t idx = 0u;
    int16_t tmp[512];
    size_t out_n = 0u;
    size_t total_out = 0u;
    while (idx < in_frames) {
        size_t i1 = (idx + 1u < in_frames) ? (idx + 1u) : idx;
        int32_t s0 = (src_ch == 1)
            ? (int32_t)in_pcm[idx]
            : (((int32_t)in_pcm[idx * 2u] + (int32_t)in_pcm[idx * 2u + 1u]) >> 1);
        int32_t s1 = (src_ch == 1)
            ? (int32_t)in_pcm[i1]
            : (((int32_t)in_pcm[i1 * 2u] + (int32_t)in_pcm[i1 * 2u + 1u]) >> 1);
        int32_t so = s0 + (int32_t)(((int64_t)(s1 - s0) * (int64_t)phase) / (int64_t)out_rate);
        tmp[out_n++] = (int16_t)so;
        total_out++;
        if (out_n == 512u) {
            tel_bus_push_mono_16k(tb, tmp, out_n);
            out_n = 0u;
        }
        phase += step_num;
        while (phase >= out_rate) {
            phase -= out_rate;
            idx++;
        }
    }
    if (out_n > 0u) {
        tel_bus_push_mono_16k(tb, tmp, out_n);
    }
    tb->phase_num = phase;
    return total_out;
}

static size_t tel_bus_pull_locked(hicar_tel_bus_t *tb, int16_t *out, size_t max_samples) {
    if (!tb || !out || max_samples == 0u || tb->used == 0u) return 0u;
    size_t take = (tb->used < max_samples) ? tb->used : max_samples;
    const size_t cap = HICAR_AUDIO_TEL_RING_CAP;
    size_t first = cap - tb->head;
    if (first >= take) {
        memcpy(out, tb->samples + tb->head, take * sizeof(int16_t));
    } else {
        memcpy(out, tb->samples + tb->head, first * sizeof(int16_t));
        memcpy(out + first, tb->samples, (take - first) * sizeof(int16_t));
    }
    tb->head = (tb->head + take) % cap;
    tb->used -= take;
    return take;
}

/* ---- FAAD2 2.11 Single-Frame ADTS Decoder ---- */

static void aac_dec_close(hicar_aac_dec_t *d) {
    if (d->dec) {
        NeAACDecClose(d->dec);
        d->dec = NULL;
    }
    d->inited = 0;
    d->sample_rate = 0;
    d->channels = 0;
    d->err_streak = 0;
}

static int aac_dec_ensure_open(hicar_aac_dec_t *d) {
    if (d->dec) return 0;
    d->dec = NeAACDecOpen();
    if (!d->dec) return -1;
    NeAACDecConfigurationPtr cfg = NeAACDecGetCurrentConfiguration(d->dec);
    if (cfg) {
        cfg->outputFormat = FAAD_FMT_16BIT;
        cfg->downMatrix = 1;
        cfg->dontUpSampleImplicitSBR = 0;
        NeAACDecSetConfiguration(d->dec, cfg);
    }
    return 0;
}

/* Decode exactly ONE standalone ADTS frame into out_pcm (max_samples int16_t) */
static int aac_decode_single_adts(hicar_aac_dec_t *d, const uint8_t *adts_frame, size_t len,
                                  int16_t *out_pcm, size_t max_samples,
                                  int *out_rate, int *out_ch) {
    if (!d || !adts_frame || len < 7u || !out_pcm) return -1;
    if (aac_dec_ensure_open(d) != 0) return -1;

    if (!d->inited) {
        unsigned long sr = 0;
        unsigned char ch = 0;
        long consumed = NeAACDecInit(d->dec, (unsigned char *)adts_frame, (unsigned long)len, &sr, &ch);
        if (consumed < 0 || sr == 0 || ch == 0) {
            d->err_streak++;
            if (d->err_streak >= 3) {
                HICAR_LOGW("AUDIO", "FAAD2 init failed %d consecutive times -> resetting decoder", d->err_streak);
                aac_dec_close(d);
            }
            return -1;
        }
        d->inited = 1;
        d->sample_rate = (int)sr;
        d->channels = (int)ch;
        d->err_streak = 0;
        if ((size_t)consumed >= len) {
            if (out_rate) *out_rate = d->sample_rate;
            if (out_ch)   *out_ch   = d->channels;
            return 0;
        }
        adts_frame += (size_t)consumed;
        len -= (size_t)consumed;
    }

    NeAACDecFrameInfo fi;
    memset(&fi, 0, sizeof(fi));
    int16_t *pcm = (int16_t *)NeAACDecDecode(d->dec, &fi, (unsigned char *)adts_frame, (unsigned long)len);
    if (fi.error != 0) {
        d->err_streak++;
        if (d->err_streak >= 3) {
            HICAR_LOGW("AUDIO", "FAAD2 decode err_streak=%d (last err=%u) -> resetting decoder",
                       d->err_streak, (unsigned)fi.error);
            aac_dec_close(d);
        }
        return -1;
    }
    d->err_streak = 0;
    if (!pcm || fi.samples == 0) {
        /* FAAD2 priming frame (e.g. first ADTS frame initializes overlap-add): NOT an error! */
        if (fi.samplerate) d->sample_rate = (int)fi.samplerate;
        if (fi.channels)   d->channels    = (int)fi.channels;
        if (out_rate) *out_rate = d->sample_rate;
        if (out_ch)   *out_ch   = d->channels;
        return 0;
    }

    int ch = fi.channels ? (int)fi.channels : (d->channels ? d->channels : 2);
    int sr = fi.samplerate ? (int)fi.samplerate : (d->sample_rate ? d->sample_rate : 48000);
    d->sample_rate = sr;
    d->channels = ch;

    size_t n_samp = (size_t)fi.samples;
    if (n_samp > max_samples) n_samp = max_samples;
    memcpy(out_pcm, pcm, n_samp * sizeof(int16_t));
    if (out_rate) *out_rate = sr;
    if (out_ch)   *out_ch   = ch;
    return (int)(n_samp / (size_t)ch); /* return decoded frames */
}

/* ---- Portable DSI Focus State Machine & Clock/HTTP/Route Helpers ---- */

static uint64_t au_ctx_now_ms(const hicar_audio_t *ctx) {
    if (ctx && ctx->focus_hooks.now_ms) {
        return ctx->focus_hooks.now_ms(ctx->focus_hooks.user);
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    return au_now_ms();
#else
    return hicar_monotonic_ms();
#endif
}

static void au_ctx_sleep_ms(const hicar_audio_t *ctx, uint32_t ms) {
    if (ms == 0u) return;
    if (ctx && ctx->focus_hooks.sleep_ms) {
        ctx->focus_hooks.sleep_ms(ctx->focus_hooks.user, ms);
        return;
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    au_sleep_ms(ms);
#else
    hicar_sleep_ms(ms);
#endif
}

static int au_ctx_http_get(const hicar_audio_t *ctx, int port, const char *path,
                           char *out_body, size_t body_cap, int timeout_ms) {
    if (out_body && body_cap > 0) out_body[0] = '\0';
    if (ctx && ctx->focus_hooks.http_get) {
        return ctx->focus_hooks.http_get(ctx->focus_hooks.user, port, path,
                                         out_body, body_cap, timeout_ms);
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    return au_local_http_get(port, path, out_body, body_cap, timeout_ms);
#else
    (void)port;
    (void)path;
    (void)timeout_ms;
    return -1;
#endif
}

/* Unified focus HTTP GET: strictly prefers built-in VWHicarBridge AudioFocusServer :6036
 * (which owns all v1.9.2 DSI AudioManagement / stuck-112 / BT HFP state) so VWTouaregPlus :6030
 * NEVER shadows :6036 or splits focus ownership. ONLY when code < 0 (TCP refused = :6036 absent)
 * seamlessly falls back to VWTouaregPlus :6030. */
static int au_ctx_focus_http_get(hicar_audio_t *ctx, const char *path,
                                 char *out_body, size_t body_cap,
                                 int timeout_ms, int *out_port) {
    int used_port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
    int code = au_ctx_http_get(ctx, HICAR_AUDIO_FOCUS_PORT_PRIMARY, path,
                               out_body, body_cap, timeout_ms);
    if (code < 0) {
        used_port = HICAR_AUDIO_FOCUS_PORT_FALLBACK;
        code = au_ctx_http_get(ctx, HICAR_AUDIO_FOCUS_PORT_FALLBACK, path,
                               out_body, body_cap, timeout_ms);
    }
    if (out_port) *out_port = used_port;
    if (ctx && code >= 0) {
        au_mutex_lock(&ctx->mx);
        ctx->focus_port = used_port;
        au_mutex_unlock(&ctx->mx);
    }
    return code;
}

static int au_compute_pcm_peak(const int16_t *pcm, size_t n_samples) {
    int32_t peak = 0;
    if (!pcm) return 0;
    for (size_t i = 0; i < n_samples; i++) {
        int32_t v = (int32_t)pcm[i];
        int32_t a = (v < 0) ? -v : v;
        if (a > peak) peak = a;
    }
    return (int)peak;
}

static void au_record_music_activity_locked(hicar_audio_t *ctx, int frame_peak, uint64_t now_m, bool is_aac) {
    if (is_aac) {
        ctx->music_aac_rx_count++;
    }
    ctx->last_music_rx_ms = now_m;
    ctx->recent_music_peak = frame_peak;
    if (frame_peak > 0) {
        ctx->music_non_zero_frames++;
        ctx->music_non_zero_ms = now_m;
        ctx->wd_l2_consecutive = 0u; /* Sound restored -> clear consecutive L2 failure guard */
    }
}

/* Reset route back to primary MPL8/167 unless CLI explicit pref or runtime override file is active. */
static bool au_apply_primary_route_locked(hicar_audio_t *ctx, bool has_rt_ov,
                                          const char *rt_dev, int rt_conn) {
    const char *target_dev = HICAR_AUDIO_DEFAULT_DEV;
    int target_conn = HICAR_AUDIO_DEFAULT_CONN;

    if (ctx->pref_conn > 0 || ctx->pref_dev[0] != '\0') {
        target_conn = (ctx->pref_conn > 0) ? ctx->pref_conn : HICAR_AUDIO_DEFAULT_CONN;
        if (ctx->pref_dev[0] != '\0') {
            target_dev = ctx->pref_dev;
        } else {
            const char *matched = hicar_audio_dev_for_conn(target_conn);
            target_dev = matched ? matched : HICAR_AUDIO_DEFAULT_DEV;
        }
    } else if (has_rt_ov && rt_dev && rt_dev[0] != '\0' && rt_conn > 0) {
        target_dev = rt_dev;
        target_conn = rt_conn;
    }

    bool changed = (ctx->active_conn != target_conn) || (strcmp(ctx->dev_name, target_dev) != 0);
    ctx->active_conn = target_conn;
    snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", target_dev);
    ctx->route_fallback_mask = 0u;
    return changed;
}

/* Schedule next focus acquisition while strictly enforcing >= 400ms post-release cooldown. */
static void au_schedule_focus_retry_locked(hicar_audio_t *ctx, uint64_t now_m) {
    ctx->focus_tried = 0;
    uint64_t cool_until = (ctx->last_focus_release_ms > 0u)
                        ? (ctx->last_focus_release_ms + (uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS)
                        : 0u;
    ctx->next_focus_retry_ms = (cool_until > now_m) ? cool_until : 0u;
}

static int au_read_ms_ent_src(hicar_audio_t *ctx, int *out_src, int *out_dst) {
    hicar_audio_read_ms_ent_fn hook = NULL;
    void *hook_user = NULL;
    if (ctx) {
        au_mutex_lock(&ctx->mx);
        hook = ctx->ms_ent_hook_fn;
        hook_user = ctx->ms_ent_hook_user;
        au_mutex_unlock(&ctx->mx);
    }
    if (hook) {
        return hook(hook_user, out_src, out_dst);
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    return read_ms_ent_src_readonly(out_src, out_dst);
#else
    (void)out_src;
    (void)out_dst;
    return -1;
#endif
}

static int expected_ms_ent_for_conn(int conn) {
    for (size_t i = 0; i < sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]); i++) {
        if (g_fallback_routes[i].conn == conn) {
            return g_fallback_routes[i].expected_ms_ent_src;
        }
    }
    return -1;
}

/* v1.8 P1-1: Strict AHUB MS_ENT verification & safe degradation gate.
 *   1. ONLY allow auto-degradation from MPL8/167 -> MPL6/156 when:
 *        info != NULL && info->active_conn == 167 && !info->is_paused && !info->user_muted.
 *   2. NEVER degrade when active_conn != 167 (e.g. active=104 HFP, active=8 mute) or ev=pauseConn!
 *   3. NEVER degrade on MS_ENT == 0 (crossbar disconnected/paused/not yet switched)!
 *      Retry up to 3x at 50ms intervals, and degrade ONLY if a definite non-zero wrong source
 *      (ms_src > 0 && ms_src != 9, e.g. src=3 MPL6) persists across all retries. */
static void verify_ms_ent_after_focus(hicar_audio_t *ctx, int *conn_io, char *dev_io, size_t dev_cap,
                                      int allow_auto_fallback,
                                      const hicar_audio_focus_resp_info_t *focus_info) {
    int exp_src = expected_ms_ent_for_conn(*conn_io);
    bool focus_active_for_ent = (focus_info != NULL) &&
                                (focus_info->active_conn == *conn_io) &&
                                !focus_info->is_paused &&
                                !focus_info->user_muted;
    bool can_auto_degrade = (allow_auto_fallback != 0) &&
                            (*conn_io == HICAR_AUDIO_DEFAULT_CONN) &&
                            (exp_src == 9) &&
                            focus_active_for_ent;

    /* If conn=167 was paused by HFP(104)/announcement(112) or user-muted(8), AHUB MS_ENT is
     * legitimately 0 or owned by another source. Record pending verification & keep MPL8/167
     * untouched — v1.9.2 periodic MS_ENT re-verify & stuck-112 watchdog will self-heal if needed! */
    if (*conn_io == HICAR_AUDIO_DEFAULT_CONN && focus_info != NULL && !focus_active_for_ent) {
        int ms_src = -1, ms_dst = -1;
        int rc = au_read_ms_ent_src(ctx, &ms_src, &ms_dst);
        uint64_t now_m = au_ctx_now_ms(ctx);
        au_mutex_lock(&ctx->mx);
        ctx->ms_ent_src = (rc == 0) ? ms_src : -1;
        ctx->last_logged_ms_ent_src = ctx->ms_ent_src;
        ctx->ms_ent_verify_pending = 1;
        ctx->ms_ent_last_check_ms = now_m ? now_m : 1u;
        ctx->ms_ent_zero_streak = 0u;
        if (focus_info->active_conn == HICAR_AUDIO_STUCK_ANN_CONN && ctx->stuck_ann_since_ms == 0u) {
            ctx->stuck_ann_since_ms = now_m ? now_m : 1u;
        }
        au_mutex_unlock(&ctx->mx);
        au_log("AHUB MS_ENT verify deferred (dev=%s conn=%d active=%d paused=%d muted=%d ms_ent=%d) -> keeping MPL8/167 (periodic recheck armed)",
               dev_io, *conn_io, focus_info->active_conn,
               focus_info->is_paused ? 1 : 0, focus_info->user_muted ? 1 : 0,
               (rc == 0) ? ms_src : -1);
        return;
    }

    int ms_src = -1, ms_dst = -1;
    if (au_read_ms_ent_src(ctx, &ms_src, &ms_dst) != 0) {
        au_mutex_lock(&ctx->mx);
        ctx->ms_ent_src = -1;
        ctx->ms_ent_verify_pending = 0;
        au_mutex_unlock(&ctx->mx);
        return;
    }

    if (exp_src >= 0 && ms_src != exp_src) {
        /* Give audioProc SwitchMediator up to 3 x 50ms to finish AHUB crossbar update */
        for (int retry = 0; retry < 3 && ms_src != exp_src; retry++) {
            au_ctx_sleep_ms(ctx, 50);
            (void)au_read_ms_ent_src(ctx, &ms_src, &ms_dst);
        }
    }

    uint64_t now_v = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    ctx->ms_ent_src = ms_src;
    ctx->last_logged_ms_ent_src = ms_src;
    ctx->ms_ent_verify_pending = (exp_src >= 0 && ms_src != exp_src) ? 1 : 0;
    ctx->ms_ent_last_check_ms = now_v ? now_v : 1u;
    ctx->ms_ent_zero_streak = (exp_src > 0 && ms_src == 0) ? 1u : 0u;
    if (exp_src > 0 && ms_src == exp_src) {
        ctx->ms_ent_zero_heal_attempts = 0u;
        ctx->stuck_ann_since_ms = 0u;
        ctx->stuck_ann_heal_attempts = 0u;
    }
    au_mutex_unlock(&ctx->mx);

    au_log("AHUB MS_ENT verify: src=%d dst=%d (expected=%d for dev=%s conn=%d)",
           ms_src, ms_dst, exp_src, dev_io, *conn_io);

    if (can_auto_degrade && ms_src == 0) {
        au_log("AHUB MS_ENT src=0 (disconnected/idle) for dev=/dev/snd/MPL8 conn=167 -> NOT degrading to MPL6/156");
        return;
    }

    /* Degrade to paired { "/dev/snd/MPL6", 156 } ONLY on definite non-zero wrong source (e.g. src=3). */
    if (can_auto_degrade && ms_src > 0 && ms_src != 9) {
        au_log("WARN AHUB MS_ENT mismatch for dev=/dev/snd/MPL8 conn=167 (got non-zero src=%d, expected 9) -> degrading to paired dev=/dev/snd/MPL6 conn=156",
               ms_src);
        char resp2[384];
        int port2 = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
        int code2 = au_ctx_focus_http_get(ctx, "/audio/focus?conn=156", resp2, sizeof(resp2), 2500, &port2);
        au_strip_crlf(resp2);
        hicar_audio_focus_resp_info_t info2;
        hicar_audio_parse_focus_resp(code2, resp2, 156, &info2);
        if (info2.late_confirmed && info2.confirmed_conn == 167) {
            int ms_src2 = -1, ms_dst2 = -1;
            au_ctx_sleep_ms(ctx, 30);
            int rc2 = au_read_ms_ent_src(ctx, &ms_src2, &ms_dst2);
            au_mutex_lock(&ctx->mx);
            ctx->ms_ent_src = (rc2 == 0) ? ms_src2 : -1;
            ctx->ms_ent_verify_pending = (rc2 == 0 && ms_src2 == 9) ? 0 : 1;
            ctx->user_muted = info2.user_muted ? 1 : 0;
            au_mutex_unlock(&ctx->mx);
            au_log("AHUB MS_ENT fallback saw late active=167/ent=167 (port=%d) -> keeping dev=/dev/snd/MPL8 conn=167 ms_ent=%d (%s)",
                   port2, (rc2 == 0) ? ms_src2 : -1, resp2);
        } else if (info2.ok_confirmed || info2.late_confirmed) {
            int ms_src2 = -1, ms_dst2 = -1;
            au_ctx_sleep_ms(ctx, 30);
            int rc2 = au_read_ms_ent_src(ctx, &ms_src2, &ms_dst2);
            *conn_io = 156;
            snprintf(dev_io, dev_cap, "%s", "/dev/snd/MPL6");
            au_mutex_lock(&ctx->mx);
            ctx->active_conn = 156;
            snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", "/dev/snd/MPL6");
            ctx->ms_ent_src = (rc2 == 0) ? ms_src2 : -1;
            ctx->ms_ent_verify_pending = 0;
            ctx->user_muted = info2.user_muted ? 1 : 0;
            ctx->flush_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
            ctx->last_open_fail_ms = 0;
            pthread_cond_signal(&ctx->cv);
#endif
            au_mutex_unlock(&ctx->mx);
            au_log("AHUB MS_ENT fallback OK (port=%d) -> dev=/dev/snd/MPL6 conn=156 ms_ent=%d (%s)",
                   port2, (rc2 == 0) ? ms_src2 : -1, resp2);
            if (info2.user_muted) {
                au_log("WARN DSI audio focus reports active=8 (MUTE_USER): cabin is muted by user; dev=/dev/snd/MPL6 conn=156");
            }
        } else {
            au_log("WARN paired fallback dev=/dev/snd/MPL6 conn=156 focus failed (port=%d http=%d resp=%s) -> keeping dev=%s conn=%d",
                   port2, code2, resp2[0] ? resp2 : "<empty>", dev_io, *conn_io);
        }
    }
}

/* v1.9.2 P0 FIX: Periodic MS_ENT re-verify & self-heal (eliminates permanent "verify deferred"
 * dead end AND keeps HB telemetry honest if an external source steals entertainment focus). */
static void do_ms_ent_refresh_sync(hicar_audio_t *ctx) {
    char dev_local[64];
    int conn_local = -1;
    int prev_ms = -1;
    int prev_pending = 0;
    int prev_logged = -2;
    au_mutex_lock(&ctx->mx);
    ctx->ms_ent_refresh_req = 0;
    conn_local = ctx->active_conn;
    prev_ms = ctx->ms_ent_src;
    prev_pending = ctx->ms_ent_verify_pending;
    prev_logged = ctx->last_logged_ms_ent_src;
    snprintf(dev_local, sizeof(dev_local), "%s", ctx->dev_name);
    au_mutex_unlock(&ctx->mx);

    int exp_src = expected_ms_ent_for_conn(conn_local);
    int ms_src = -1, ms_dst = -1;
    if (au_read_ms_ent_src(ctx, &ms_src, &ms_dst) != 0) {
        au_mutex_lock(&ctx->mx);
        ctx->ms_ent_verify_pending = 0;
        au_mutex_unlock(&ctx->mx);
        return;
    }
    if (exp_src >= 0 && ms_src != exp_src && prev_pending) {
        au_ctx_sleep_ms(ctx, 50);
        (void)au_read_ms_ent_src(ctx, &ms_src, &ms_dst);
    }

    uint64_t now_m = au_ctx_now_ms(ctx);
    int trigger_zero_heal = 0;
    uint32_t streak_snap = 0u;
    int vact_snap = -1;
    int vent_snap = -1;
    int log_ok = 0;
    int log_warn = 0;

    au_mutex_lock(&ctx->mx);
    ctx->ms_ent_src = ms_src;
    ctx->ms_ent_last_check_ms = now_m ? now_m : 1u;
    vact_snap = ctx->veh_active_conn;
    vent_snap = ctx->veh_active_ent_conn;

    if (exp_src > 0 && ms_src == exp_src) {
        ctx->ms_ent_verify_pending = 0;
        ctx->ms_ent_zero_streak = 0u;
        ctx->ms_ent_zero_heal_attempts = 0u;
        ctx->stuck_ann_since_ms = 0u;
        ctx->stuck_ann_heal_attempts = 0u;
        if (prev_pending || prev_ms != exp_src) {
            log_ok = 1;
        }
        ctx->last_logged_ms_ent_src = ms_src;
    } else if (exp_src > 0 && ms_src == 0) {
        ctx->ms_ent_verify_pending = 1;
        if (ctx->veh_active_conn == HICAR_AUDIO_STUCK_ANN_CONN &&
            ctx->stuck_ann_since_ms == 0u &&
            ctx->focus_want && ctx->focus_held && !ctx->phone_call_active &&
            !ctx->user_muted && !ctx->tel_focus_held) {
            ctx->stuck_ann_since_ms = now_m ? now_m : 1u;
        }
        if (prev_logged != 0) {
            log_warn = 1;
            ctx->last_logged_ms_ent_src = 0;
        }
        bool own_active = (ctx->focus_want && ctx->focus_held && !ctx->phone_call_active &&
                           !ctx->user_muted && !ctx->tel_focus_held &&
                           ctx->veh_active_conn == conn_local &&
                           (ctx->veh_active_ent_conn < 0 || ctx->veh_active_ent_conn == conn_local));
        if (own_active) {
            ctx->ms_ent_zero_streak++;
            streak_snap = ctx->ms_ent_zero_streak;
            bool cool_ok = (ctx->ms_ent_zero_last_heal_ms == 0u) ||
                           (now_m >= ctx->ms_ent_zero_last_heal_ms &&
                            (now_m - ctx->ms_ent_zero_last_heal_ms) >= (uint64_t)HICAR_AUDIO_SELF_HEAL_COOLDOWN_MS);
            if (ctx->ms_ent_zero_streak >= HICAR_AUDIO_MS_ENT_ZERO_HEAL_CHECKS &&
                ctx->ms_ent_zero_heal_attempts < HICAR_AUDIO_SELF_HEAL_MAX_TRIES &&
                cool_ok) {
                ctx->ms_ent_zero_streak = 0u;
                ctx->ms_ent_zero_heal_attempts++;
                ctx->ms_ent_zero_last_heal_ms = now_m ? now_m : 1u;
                ctx->ms_ent_heals++;
                ctx->focus_held = 0;
                au_schedule_focus_retry_locked(ctx, now_m);
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
                trigger_zero_heal = 1;
            }
        } else {
            ctx->ms_ent_zero_streak = 0u;
        }
    } else {
        ctx->ms_ent_zero_streak = 0u;
        /* If an external entertainment source genuinely owns activeEntConn (e.g. user switched to Radio/BT),
         * clear pending so we don't fight user source selection; keep pending during active post-call recovery. */
        bool post_call_win = (ctx->call_ended_recover_until_ms > 0u &&
                              now_m <= ctx->call_ended_recover_until_ms);
        bool external_ent = (!post_call_win &&
                             ctx->veh_active_ent_conn > 0 &&
                             ctx->veh_active_ent_conn != conn_local);
        ctx->ms_ent_verify_pending = external_ent ? 0 : ((exp_src > 0 && ms_src != exp_src) ? 1 : 0);
        if (prev_logged != ms_src) {
            log_ok = 1;
            ctx->last_logged_ms_ent_src = ms_src;
        }
    }
    au_mutex_unlock(&ctx->mx);

    if (log_ok) {
        au_log("AHUB MS_ENT refreshed: src=%d dst=%d (expected=%d for dev=%s conn=%d active=%d ent=%d)",
               ms_src, ms_dst, exp_src, dev_local, conn_local, vact_snap, vent_snap);
    } else if (log_warn) {
        au_log("WARN AHUB MS_ENT still 0 for dev=%s conn=%d (active=%d ent=%d) -> periodic recheck active",
               dev_local, conn_local, vact_snap, vent_snap);
    }
    if (trigger_zero_heal) {
        au_log("WARN AHUB MS_ENT stuck at 0 for dev=%s conn=%d (%u consecutive checks, active=%d) -> triggering in-place DSI focus self-heal",
               dev_local, conn_local, (unsigned)streak_snap, vact_snap);
    }
}

/* v1.9.2 P0 FIX: Self-heal stuck conn=112 (CL_ANN_AMP_TTS_SDS) that pauses ent=167 with ms_ent=0
 * continuously past HICAR_AUDIO_STUCK_ANN_HEAL_MS (15s). Invokes :6036/audio/force_release?conn=112
 * strictly outside ctx->mx, re-verifies MS_ENT, and re-acquires MPL8/167 in-place if still muted. */
static void do_stuck_ann_heal_sync(hicar_audio_t *ctx) {
    char no_heal_path[256];
    char dev_local[64];
    int conn_local = -1;
    int ms_before = -1;
    uint64_t since_ms = 0u;
    uint32_t attempt_no = 0u;
    uint64_t now_m = au_ctx_now_ms(ctx);

    au_mutex_lock(&ctx->mx);
    ctx->stuck_ann_heal_req = 0;
    snprintf(no_heal_path, sizeof(no_heal_path), "%s", ctx->no_ann_heal_path);
    snprintf(dev_local, sizeof(dev_local), "%s", ctx->dev_name);
    conn_local = ctx->active_conn;
    ms_before = ctx->ms_ent_src;
    since_ms = ctx->stuck_ann_since_ms;
    bool still_stuck = (ctx->focus_want && ctx->focus_held && !ctx->phone_call_active &&
                        !ctx->user_muted && !ctx->tel_focus_held &&
                        ctx->veh_active_conn == HICAR_AUDIO_STUCK_ANN_CONN);
    au_mutex_unlock(&ctx->mx);

    if (!still_stuck) return;
    if (au_flag_exists(no_heal_path)) {
        au_log("Stuck conn=112 self-heal skipped (disabled by %s)", no_heal_path);
        return;
    }

    au_mutex_lock(&ctx->mx);
    ctx->stuck_ann_heal_attempts++;
    attempt_no = ctx->stuck_ann_heal_attempts;
    ctx->stuck_ann_last_heal_ms = now_m ? now_m : 1u;
    au_mutex_unlock(&ctx->mx);

    uint64_t held_ms = (since_ms > 0u && now_m >= since_ms) ? (now_m - since_ms) : 0u;
    au_log("WARN Stuck conn=%d blocked dev=%s conn=%d for %llums (ms_ent=%d, attempt %u/%u) -> invoking :%d/audio/force_release?conn=%d",
           HICAR_AUDIO_STUCK_ANN_CONN, dev_local, conn_local,
           (unsigned long long)held_ms, ms_before,
           (unsigned)attempt_no, (unsigned)HICAR_AUDIO_SELF_HEAL_MAX_TRIES,
           HICAR_AUDIO_FOCUS_PORT_PRIMARY, HICAR_AUDIO_STUCK_ANN_CONN);

    char path[96], resp[320];
    snprintf(path, sizeof(path), "/audio/force_release?conn=%d&reason=hicar_wd", HICAR_AUDIO_STUCK_ANN_CONN);
    int port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
    int code = au_ctx_http_get(ctx, port, path, resp, sizeof(resp), 2500);
    au_strip_crlf(resp);
    au_log("DSI force_release conn=%d via :%d -> http=%d resp=%s",
           HICAR_AUDIO_STUCK_ANN_CONN, port, code, resp[0] ? resp : "<empty>");

    if (code != 200 || strncmp(resp, "OK:", 3) != 0) {
        return;
    }

    int resp_act = -1, resp_ent = -1;
    (void)resp_extract_int_kv(resp, "active=", &resp_act);
    (void)resp_extract_int_kv(resp, "ent=", &resp_ent);
    bool cleared = (strstr(resp, "cleared=true") != NULL);

    au_ctx_sleep_ms(ctx, 80);
    int exp_src = expected_ms_ent_for_conn(conn_local);
    int ms_src = -1, ms_dst = -1;
    int rc_ms = au_read_ms_ent_src(ctx, &ms_src, &ms_dst);
    uint64_t after_m = au_ctx_now_ms(ctx);

    int need_reacq = 0;
    au_mutex_lock(&ctx->mx);
    ctx->stuck_ann_heals++;
    if (resp_act >= 0) {
        ctx->veh_active_conn = resp_act;
        if (resp_act != HICAR_AUDIO_STUCK_ANN_CONN) {
            ctx->stuck_ann_since_ms = 0u;
        }
    }
    if (resp_ent >= 0) {
        ctx->veh_active_ent_conn = resp_ent;
    }
    if (rc_ms == 0) {
        ctx->ms_ent_src = ms_src;
        ctx->last_logged_ms_ent_src = ms_src;
        ctx->ms_ent_last_check_ms = after_m ? after_m : 1u;
    }
    if (rc_ms == 0 && exp_src > 0 && ms_src == exp_src) {
        ctx->ms_ent_verify_pending = 0;
        ctx->ms_ent_zero_streak = 0u;
        ctx->stuck_ann_since_ms = 0u;
        ctx->stuck_ann_heal_attempts = 0u;
    } else if (cleared && ctx->focus_want && !ctx->phone_call_active && !ctx->user_muted) {
        /* 112 is cleared, but MS_ENT is not yet routed to MPL8/167 -> re-acquire MPL8/167 in-place! */
        ctx->ms_ent_verify_pending = 1;
        ctx->focus_held = 0;
        au_schedule_focus_retry_locked(ctx, after_m);
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
        need_reacq = 1;
    }
    au_mutex_unlock(&ctx->mx);

    if (rc_ms == 0 && exp_src > 0 && ms_src == exp_src) {
        au_log("Stuck conn=%d self-heal RECOVERED cabin audio immediately (dev=%s conn=%d ms_ent=%d)",
               HICAR_AUDIO_STUCK_ANN_CONN, dev_local, conn_local, ms_src);
    } else if (need_reacq) {
        au_log("Stuck conn=%d cleared (active=%d ent=%d ms_ent=%d) -> scheduled in-place DSI focus reacquire for dev=%s conn=%d",
               HICAR_AUDIO_STUCK_ANN_CONN, resp_act, resp_ent,
               (rc_ms == 0) ? ms_src : -1, dev_local, conn_local);
    }
}

/* Evaluate periodic MS_ENT re-verify & stuck conn=112 watchdog timers under ctx->mx. */
static void au_eval_ms_ent_watchdog_locked(hicar_audio_t *ctx, uint64_t now_m) {
    if (!ctx) return;
    if (!ctx->focus_want || !ctx->focus_held || ctx->phone_call_active ||
        ctx->user_muted || ctx->tel_focus_held) {
        ctx->stuck_ann_since_ms = 0u;
        ctx->ms_ent_zero_streak = 0u;
        return;
    }

    int exp_src = expected_ms_ent_for_conn(ctx->active_conn);
    if (exp_src <= 0) return;

    /* 1. Stuck conn=112 (CL_ANN_AMP_TTS_SDS) timer: heal after 15s continuous block */
    if (ctx->veh_active_conn == HICAR_AUDIO_STUCK_ANN_CONN && ctx->ms_ent_src != exp_src) {
        if (ctx->stuck_ann_since_ms == 0u) {
            ctx->stuck_ann_since_ms = now_m ? now_m : 1u;
        } else if (now_m >= ctx->stuck_ann_since_ms &&
                   (now_m - ctx->stuck_ann_since_ms) >= (uint64_t)HICAR_AUDIO_STUCK_ANN_HEAL_MS) {
            bool cool_ok = (ctx->stuck_ann_last_heal_ms == 0u) ||
                           (now_m >= ctx->stuck_ann_last_heal_ms &&
                            (now_m - ctx->stuck_ann_last_heal_ms) >= (uint64_t)HICAR_AUDIO_SELF_HEAL_COOLDOWN_MS);
            if (!ctx->stuck_ann_heal_req &&
                ctx->stuck_ann_heal_attempts < HICAR_AUDIO_SELF_HEAL_MAX_TRIES &&
                cool_ok) {
                ctx->stuck_ann_heal_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
            }
        }
    } else if (ctx->veh_active_conn != HICAR_AUDIO_STUCK_ANN_CONN || ctx->ms_ent_src == exp_src) {
        ctx->stuck_ann_since_ms = 0u;
    }

    /* 2. Periodic MS_ENT re-probe every 2s whenever deferred, mismatched, or blocked by conn=112 */
    bool need_recheck = (ctx->ms_ent_verify_pending != 0) ||
                        (ctx->veh_active_conn == HICAR_AUDIO_STUCK_ANN_CONN) ||
                        (ctx->ms_ent_src >= 0 && ctx->ms_ent_src != exp_src &&
                         (ctx->veh_active_ent_conn < 0 || ctx->veh_active_ent_conn == ctx->active_conn));
    if (need_recheck && !ctx->ms_ent_refresh_req) {
        if (ctx->ms_ent_last_check_ms == 0u ||
            (now_m >= ctx->ms_ent_last_check_ms &&
             (now_m - ctx->ms_ent_last_check_ms) >= (uint64_t)HICAR_AUDIO_MS_ENT_RECHECK_MS)) {
            ctx->ms_ent_last_check_ms = now_m ? now_m : 1u;
            ctx->ms_ent_refresh_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
            pthread_cond_signal(&ctx->cv);
#endif
        }
    }
}

/* ---- Data-Driven 3-Mode Full-Duplex Call Audio Arbitrator (v1.8 P0-1 & P0-2) ---- */

static int au_is_call_duplex_locked(const hicar_audio_t *ctx, uint64_t now_m) {
    if (ctx->call_session_active != 0) return 1;
    if (ctx->call_stream_active_mask != 0) return 1;
    if (ctx->voice_bus.used > 0u || ctx->ring_bus.used > 0u) return 1;
    if (ctx->has_call_pcm && now_m >= ctx->last_call_pcm_ms &&
        (now_m - ctx->last_call_pcm_ms) < (uint64_t)HICAR_AUDIO_CALL_DUPLEX_HOLD_MS) {
        return 1;
    }
    return 0;
}

static void au_eval_call_route_locked(hicar_audio_t *ctx, uint64_t now_m) {
    bool voice_recent_350 = (ctx->has_call_voice_pcm != 0) &&
                            (now_m >= ctx->last_call_voice_pcm_ms) &&
                            ((now_m - ctx->last_call_voice_pcm_ms) < (uint64_t)HICAR_AUDIO_CALL_HFP_NO_PCM_MS);
    bool voice_recent_600 = (ctx->has_call_voice_pcm != 0) &&
                            (now_m >= ctx->last_call_voice_pcm_ms) &&
                            ((now_m - ctx->last_call_voice_pcm_ms) < (uint64_t)HICAR_AUDIO_CALL_TEL_IDLE_MS);
    int duplex_active = au_is_call_duplex_locked(ctx, now_m);
    int prev_yield = ctx->phone_call_active;
    bool call_allowed = (ctx->focus_want != 0 || ctx->call_session_active != 0);
    bool use_tel6 = au_is_tel6_enabled_locked(ctx);

    /* 1. Mode C active (experimental TEL6 / conn=168 held): keep held until stop or 600ms silence */
    if (ctx->tel_focus_held) {
        if (!call_allowed || (ctx->focus_release_req && !ctx->call_session_active) || !voice_recent_600) {
            if (!ctx->tel_release_req) {
                ctx->tel_release_req = 1;
                ctx->call_voice_rx_frames = 0u;
                ctx->tel_probe_attempted = 0;
                ctx->tel_probe_attempts = 0;
                ctx->tel_probe_last_ms = 0u;
                ctx->tel_conflict_warned = 0;
                if (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded && !ctx->call_session_active) {
                    ctx->tel_hfp_restore_req = 1;
                }
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
            }
        } else {
            ctx->call_route_mode = HICAR_CALL_ROUTE_TEL6_168;
            ctx->phone_call_active = 1;
        }
        return;
    }

    /* 2. Direct manual yield (e.g. explicit HFP yield): pause ALSA & clear music, KEEP ent=167! */
    if (ctx->manual_phone_call_yield) {
        if (!prev_yield) {
            bus_reset(&ctx->music_bus);
            au_reset_all_overlays_locked(ctx);
            ctx->overlay_hold_frames = 0;
        }
        ctx->phone_call_active = 1;
        ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_YIELD;
        return;
    }

    /* 3. Vehicle BT HFP active (activeConn in {103,104,106,174}) OR experimental Mode C independent TEL6 */
    bool need_independent_tel = (use_tel6 && !ctx->focus_want && ctx->call_session_active != 0 &&
                                 (ctx->has_call_voice_pcm != 0 || ctx->tel_probe_req != 0));
    if (ctx->veh_hfp_active || ctx->tel_probe_req || need_independent_tel) {
        if (!prev_yield) {
            bus_reset(&ctx->music_bus);
            ctx->overlay_hold_frames = 0;
        }
        ctx->phone_call_active = 1;
        /* v1.9.1 P0 FIX:
         *   - Default Mode A (!use_tel6): trigger on-demand HFP yield IMMEDIATELY on call edge
         *     (call_session_active==1, without waiting for 3x type=2 PCM frames!) OR once 3 voice
         *     frames arrive, then stay/resume on live-verified clear MPL8/167 full-duplex!
         *   - Experimental Mode C (use_tel6): probe TEL6/168 once >=3 type=1/2 frames arrive. */
        bool ready_to_probe = (!use_tel6 && ctx->call_session_active != 0) ||
                              (voice_recent_350 && ctx->call_voice_rx_frames >= HICAR_AUDIO_CALL_TEL_MIN_FRAMES);
        if (ready_to_probe) {
            bool state_changed = (ctx->tel_probe_attempts > 0 &&
                                  ctx->veh_active_conn != ctx->tel_probe_last_veh_conn);
            bool cooldown_ok   = (ctx->tel_probe_attempts > 0 &&
                                  ctx->tel_probe_last_ms > 0u &&
                                  now_m >= ctx->tel_probe_last_ms &&
                                  (now_m - ctx->tel_probe_last_ms) >= (uint64_t)HICAR_AUDIO_TEL_PROBE_RETRY_MS);
            bool can_probe = (ctx->tel_probe_attempts == 0) ||
                             (ctx->tel_probe_attempts < (int)HICAR_AUDIO_TEL_PROBE_MAX_TRIES &&
                              (state_changed || cooldown_ok));
            if (can_probe && !ctx->tel_probe_req && call_allowed) {
                ctx->tel_probe_req = 1;
                ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_YIELD;
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
            } else if (ctx->tel_probe_attempted || ctx->tel_probe_attempts > 0) {
                ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_CONFLICT;
            } else {
                ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_YIELD;
            }
        } else {
            ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_YIELD;
            if (!voice_recent_600) {
                tel_bus_reset(&ctx->tel_bus);
            }
        }
        return;
    }

    /* 4. No BT HFP active: pure USB playback (Mode A full-duplex call on MPL8/167 OR normal) */
    ctx->tel_probe_attempted = 0;
    ctx->tel_probe_attempts = 0;
    ctx->tel_probe_last_ms = 0u;
    ctx->tel_conflict_warned = 0;
    ctx->call_voice_rx_frames = 0u;
    tel_bus_reset(&ctx->tel_bus);
    ctx->phone_call_active = 0;
    ctx->call_route_mode = duplex_active ? HICAR_CALL_ROUTE_USB_DUPLEX : HICAR_CALL_ROUTE_NONE;
    if (prev_yield) {
        if (ctx->focus_want && !ctx->focus_held) {
            au_schedule_focus_retry_locked(ctx, now_m);
        }
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
}

/* Session-scoped Tier 1 BT HFP temporary yield:
 * Issue #2 r5: DISABLED BY DEFAULT for wired HiCar! r4 real-car logs proved
 * VWHicarBridge kicked the user's native car BT HFP off the phone immediately
 * after pairing (late-arrival BT HFP -> DSIBluetooth.disconnectService mask=0x2),
 * breaking all cellular hands-free calls. Keep OEM BT HFP alive unless the user
 * explicitly opts in via /tmp/hicar_force_session_hfp_yield. */
static void do_session_hfp_yield_sync(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    ctx->session_hfp_yield_req = 0;
    int already = ctx->session_hfp_yielded;
    au_mutex_unlock(&ctx->mx);

    if (already) return;
    if (au_flag_exists(HICAR_AUDIO_NO_SESS_HFP_PATH)) {
        au_log("Session BT HFP yield skipped (disabled by %s)", HICAR_AUDIO_NO_SESS_HFP_PATH);
        return;
    }
    if (!au_flag_exists("/tmp/hicar_force_session_hfp_yield")) {
        au_log("Session BT HFP yield skipped (keeping OEM BT HFP alive for calls; touch /tmp/hicar_force_session_hfp_yield to opt in)");
        return;
    }

    char resp[320];
    int port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
    int code = au_ctx_http_get(ctx, port, "/audio/hfp_yield?mode=session", resp, sizeof(resp), 2500);
    au_strip_crlf(resp);
    au_mutex_lock(&ctx->mx);
    ctx->tel_hfp_yield_reqs++;
    if (code == 200 && strncmp(resp, "OK: yielded=true", 16) == 0) {
        ctx->session_hfp_yielded = 1;
        ctx->session_hfp_armed = 1;
        ctx->tel_hfp_yield_ok++;
    } else if (code == 200 && strstr(resp, "armed=true") != NULL) {
        /* Late-arrival BT HFP guard armed on :6036 -> MUST send /audio/hfp_restore on exit! */
        ctx->session_hfp_armed = 1;
    }
    au_mutex_unlock(&ctx->mx);
    au_log("DSI session BT HFP yield via :%d -> http=%d resp=%s",
           port, code, resp[0] ? resp : "<empty>");
}

/* Call HFP conflict handler:
 *   - Default Mode A (!use_tel6, live-verified clear & loud on P2878 MPL8/167):
 *       NEVER touches silent TEL6/168! Immediately calls :6036/audio/hfp_yield?mode=call to
 *       clear OEM BT HFP (104/106/174) and routes full-duplex call audio directly via MPL8/167!
 *   - Experimental Mode C (use_tel6 == true, e.g. /tmp/hicar_use_tel6):
 *       Probes :6036/audio/focus?conn=168 with auto HFP-yield retry & Mode A fallback. */
static void do_tel_focus_probe_sync(hicar_audio_t *ctx) {
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_refresh_use_tel6_unlocked(ctx, now_m, true);
    au_mutex_lock(&ctx->mx);
    ctx->tel_probe_req = 0;
    bool call_allowed = (ctx->focus_want != 0 || ctx->call_session_active != 0);
    if (ctx->tel_focus_held || !call_allowed || (ctx->focus_release_req && !ctx->call_session_active)) {
        au_mutex_unlock(&ctx->mx);
        return;
    }
    bool use_tel6 = au_is_tel6_enabled_locked(ctx);
    ctx->tel_probe_attempted = 1;
    ctx->tel_probe_attempts++;
    ctx->tel_probe_last_ms = now_m;
    ctx->tel_probe_last_veh_conn = ctx->veh_active_conn;
    int veh_conn_snap = ctx->veh_active_conn;
    int veh_hfp_snap = ctx->veh_hfp_active;
    int yield_tried_snap = ctx->tel_hfp_yield_tried;
    int focus_want_snap = ctx->focus_want;
    int manual_yield_snap = ctx->manual_phone_call_yield;
    if (use_tel6) {
        ctx->tel_probe_reqs++;
    }
    au_mutex_unlock(&ctx->mx);

    int port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;

    /* ---- DEFAULT MODE A PATH (!use_tel6): keep OEM BT HFP alive for calls unless opted in ---- */
    if (!use_tel6) {
        if (!au_flag_exists("/tmp/hicar_force_call_hfp_yield")) {
            int emit_info = 0;
            au_mutex_lock(&ctx->mx);
            ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_YIELD;
            if (!ctx->tel_conflict_warned) {
                ctx->tel_conflict_warned = 1;
                emit_info = 1;
            }
            au_mutex_unlock(&ctx->mx);
            if (emit_info) {
                au_log("DSI native BT HFP kept alive for call (active=%d); HiCar ALSA paused until call ends (touch /tmp/hicar_force_call_hfp_yield to force USB yield)",
                       veh_conn_snap);
            }
            return;
        }
        char yresp[320];
        au_mutex_lock(&ctx->mx);
        ctx->tel_hfp_yield_tried = 1;
        ctx->tel_hfp_yield_reqs++;
        au_mutex_unlock(&ctx->mx);

        int ycode = au_ctx_http_get(ctx, port, "/audio/hfp_yield?mode=call", yresp, sizeof(yresp), 2500);
        au_strip_crlf(yresp);
        au_log("DSI P0 Mode-A call HFP yield via :%d -> http=%d resp=%s",
               port, ycode, yresp[0] ? yresp : "<empty>");

        bool y_ok = (ycode == 200 && strncmp(yresp, "OK:", 3) == 0);
        bool y_cleared = y_ok && (strstr(yresp, "cleared=true") != NULL);
        int y_active = -1;
        if (y_ok) {
            (void)resp_extract_int_kv(yresp, "active=", &y_active);
        }

        if (y_ok && y_cleared && !hicar_audio_is_hfp_conn(y_active) && !manual_yield_snap) {
            uint64_t now2 = au_ctx_now_ms(ctx);
            char dev_local[64];
            int conn_local = HICAR_AUDIO_DEFAULT_CONN;
            au_mutex_lock(&ctx->mx);
            ctx->tel_hfp_yielded = 1;
            ctx->tel_hfp_yield_ok++;
            ctx->veh_hfp_active = 0;
            if (y_active >= 0) {
                ctx->veh_active_conn = y_active;
            }
            ctx->phone_call_active = 0;
            ctx->call_route_mode = HICAR_CALL_ROUTE_USB_DUPLEX;
            /* Ensure ent=167 MPL8 focus is active even if call started with focus_want==0 (Call #1 fix!) */
            ctx->focus_want = 1;
            ctx->focus_release_req = 0;
            if (!ctx->focus_held) {
                au_schedule_focus_retry_locked(ctx, now2);
            }
            snprintf(dev_local, sizeof(dev_local), "%s", ctx->dev_name);
            conn_local = ctx->active_conn;
#ifdef HICAR_AUDIO_QNX_ALSA
            pthread_cond_signal(&ctx->cv);
#endif
            au_mutex_unlock(&ctx->mx);
            au_log("DSI HFP yielded cleanly (active=%d) -> Mode A USB full-duplex call active on dev=%s conn=%d",
                   y_active, dev_local, conn_local);
            return;
        }

        bool y_did_yield = y_ok && (strstr(yresp, "yielded=true") != NULL ||
                                    strstr(yresp, "yielded=partial") != NULL);
        int emit_warn = 0;
        au_mutex_lock(&ctx->mx);
        if (y_did_yield) ctx->tel_hfp_yielded = 1;
        ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_CONFLICT;
        if (!ctx->tel_conflict_warned) {
            ctx->tel_conflict_warned = 1;
            emit_warn = 1;
        }
        au_mutex_unlock(&ctx->mx);
        if (emit_warn) {
            int hfp_id = (y_active > 0) ? y_active : (veh_conn_snap > 0 ? veh_conn_snap : 104);
            HICAR_LOGW("AUDIO",
                       "原车蓝牙 HFP (conn=%d) 正在抢占通话焦点且自动暂离未清除，请在手机蓝牙设置中关闭途锐的‘通话音频’开关以启用清晰 USB 全双工通话 (port=%d http=%d resp=%s)",
                       hfp_id, port, ycode, yresp[0] ? yresp : "<empty>");
        }
        return;
    }

    /* ---- EXPERIMENTAL MODE C PATH (use_tel6 == true): /dev/snd/TEL6 (conn=168) ---- */
    char path[64], resp[384];
    snprintf(path, sizeof(path), "/audio/focus?conn=%d", HICAR_AUDIO_TEL_CONN);
    int code = au_ctx_http_get(ctx, port, path, resp, sizeof(resp), 2000);
    au_strip_crlf(resp);

    hicar_audio_focus_resp_info_t info;
    hicar_audio_parse_focus_resp(code, resp, HICAR_AUDIO_TEL_CONN, &info);
    bool tel_ok = (info.ok_confirmed || info.late_confirmed) &&
                  !info.is_paused &&
                  (info.active_conn == HICAR_AUDIO_TEL_CONN);

    /* Safety cleanup before any yield retry if :6036 returned OK/confirmed yet active != 168 */
    if (!tel_ok && code == 200 && (info.ok_confirmed || info.late_confirmed)) {
        char rel_path[64], rel_resp[256];
        snprintf(rel_path, sizeof(rel_path), "/audio/release?conn=%d", HICAR_AUDIO_TEL_CONN);
        int rel_code = au_ctx_http_get(ctx, port, rel_path, rel_resp, sizeof(rel_resp), 1500);
        au_strip_crlf(rel_resp);
        au_log("DSI TEL6 client-side reject cleanup via :%d (active=%d paused=%d rel_http=%d rel_resp=%s)",
               port, info.active_conn, info.is_paused ? 1 : 0, rel_code,
               rel_resp[0] ? rel_resp : "<empty>");
    }

    /* Automatic HFP yield & retry under Mode C */
    bool hfp_preempted = hicar_audio_is_hfp_conn(info.active_conn) || (veh_hfp_snap != 0);
    if (!tel_ok && code == 200 && hfp_preempted && !yield_tried_snap) {
        au_mutex_lock(&ctx->mx);
        ctx->tel_hfp_yield_tried = 1;
        ctx->tel_hfp_yield_reqs++;
        au_mutex_unlock(&ctx->mx);

        char yresp[320];
        int ycode = au_ctx_http_get(ctx, port, "/audio/hfp_yield?mode=call", yresp, sizeof(yresp), 2500);
        au_strip_crlf(yresp);
        au_log("DSI P0 auto HFP yield via :%d -> http=%d resp=%s",
               port, ycode, yresp[0] ? yresp : "<empty>");

        if (ycode == 200 && strncmp(yresp, "OK:", 3) == 0) {
            bool y_cleared = (strstr(yresp, "cleared=true") != NULL);
            int y_active = -1;
            (void)resp_extract_int_kv(yresp, "active=", &y_active);

            au_mutex_lock(&ctx->mx);
            ctx->tel_hfp_yielded = 1;
            if (y_cleared) {
                ctx->tel_hfp_yield_ok++;
            }
            ctx->tel_probe_reqs++;
            au_mutex_unlock(&ctx->mx);

            /* Immediately retry TEL6/168 now that HFP preemption has been yielded */
            code = au_ctx_http_get(ctx, port, path, resp, sizeof(resp), 2000);
            au_strip_crlf(resp);
            hicar_audio_parse_focus_resp(code, resp, HICAR_AUDIO_TEL_CONN, &info);
            tel_ok = (info.ok_confirmed || info.late_confirmed) &&
                     !info.is_paused &&
                     (info.active_conn == HICAR_AUDIO_TEL_CONN);

            if (!tel_ok && code == 200 && (info.ok_confirmed || info.late_confirmed)) {
                char rel_path[64], rel_resp[256];
                snprintf(rel_path, sizeof(rel_path), "/audio/release?conn=%d", HICAR_AUDIO_TEL_CONN);
                (void)au_ctx_http_get(ctx, port, rel_path, rel_resp, sizeof(rel_resp), 1500);
            }

            /* Mode A emergency rescue: if HFP was completely cleared yet TEL6/168 declined -> MPL8/167! */
            if (!tel_ok && y_cleared && !hicar_audio_is_hfp_conn(y_active) &&
                !hicar_audio_is_hfp_conn(info.active_conn) &&
                focus_want_snap && !manual_yield_snap) {
                uint64_t now2 = au_ctx_now_ms(ctx);
                au_mutex_lock(&ctx->mx);
                ctx->veh_hfp_active = 0;
                if (y_active >= 0) {
                    ctx->veh_active_conn = y_active;
                }
                ctx->phone_call_active = 0;
                ctx->call_route_mode = HICAR_CALL_ROUTE_USB_DUPLEX;
                if (!ctx->focus_held) {
                    au_schedule_focus_retry_locked(ctx, now2);
                }
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
                au_mutex_unlock(&ctx->mx);
                au_log("DSI HFP cleared (active=%d) while TEL6/168 declined -> switching call audio to Mode A USB duplex (dev=%s conn=%d)",
                       y_active, ctx->dev_name, ctx->active_conn);
                return;
            }
        }
    }

    if (tel_ok) {
        au_mutex_lock(&ctx->mx);
        bool still_allowed = (ctx->focus_want != 0 || ctx->call_session_active != 0);
        int aborted = (!still_allowed || (ctx->focus_release_req && !ctx->call_session_active));
#ifdef HICAR_AUDIO_QNX_ALSA
        if (ctx->pb_stop) aborted = 1;
#endif
        if (aborted) {
            ctx->tel_focus_held = 1;
            ctx->tel_release_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
            pthread_cond_signal(&ctx->cv);
#endif
            au_mutex_unlock(&ctx->mx);
            return;
        }
        ctx->tel_focus_held = 1;
        ctx->tel_probe_ok++;
        ctx->call_route_mode = HICAR_CALL_ROUTE_TEL6_168;
        ctx->phone_call_active = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
        ctx->tel_last_open_fail_ms = 0;
        pthread_cond_signal(&ctx->cv);
#endif
        au_mutex_unlock(&ctx->mx);
        au_log("DSI TEL6 speech focus OK (port=%d) -> dev=%s conn=%d (%s)",
               port, HICAR_AUDIO_TEL_DEV, HICAR_AUDIO_TEL_CONN, resp);
        return;
    }

    int emit_warn = 0;
    au_mutex_lock(&ctx->mx);
    ctx->call_route_mode = HICAR_CALL_ROUTE_HFP_CONFLICT;
    if (!ctx->tel_conflict_warned) {
        ctx->tel_conflict_warned = 1;
        emit_warn = 1;
    }
    au_mutex_unlock(&ctx->mx);

    if (emit_warn) {
        int hfp_id = (info.active_conn > 0) ? info.active_conn : (veh_conn_snap > 0 ? veh_conn_snap : 104);
        HICAR_LOGW("AUDIO",
                   "原车蓝牙 HFP (conn=%d) 压制了 CarLife 语音通道 (168) 且自动让出未成功，请在手机蓝牙设置中关闭途锐的‘通话音频’开关以启用无损 USB 全双工通话 (port=%d http=%d resp=%s)",
                   hfp_id, port, code, resp[0] ? resp : "<empty>");
    }
}

/* Restore OEM BT HFP service after HiCar session disconnect / CarPlay yield / power-off / call hangup. */
static void do_hfp_restore_sync(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    int need = (ctx->tel_hfp_yielded || ctx->session_hfp_yielded || ctx->session_hfp_armed);
    ctx->tel_hfp_restore_req = 0;
    ctx->tel_hfp_yielded = 0;
    ctx->session_hfp_yielded = 0;
    ctx->session_hfp_armed = 0;
    ctx->tel_hfp_yield_tried = 0;
    au_mutex_unlock(&ctx->mx);

    if (!need) return;

    char resp[256];
    int port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
    int code = au_ctx_http_get(ctx, port, "/audio/hfp_restore", resp, sizeof(resp), 2000);
    au_strip_crlf(resp);
    au_mutex_lock(&ctx->mx);
    ctx->tel_hfp_restores++;
    au_mutex_unlock(&ctx->mx);
    au_log("DSI BT HFP restored (port=%d http=%d resp=%s)",
           port, code, resp[0] ? resp : "<empty>");
}

/* Mode C cleanup: release ONLY conn=168 strictly via built-in :6036 /audio/release?conn=168,
 * NEVER touching :6030 or ent=167! */
static void do_tel_focus_release_sync(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    int was_held = ctx->tel_focus_held;
    int restore_hfp = (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded && !ctx->call_session_active);
    ctx->tel_focus_held = 0;
    ctx->tel_release_req = 0;
    tel_bus_reset(&ctx->tel_bus);
    au_mutex_unlock(&ctx->mx);

    if (was_held) {
        char path[64], resp[320];
        snprintf(path, sizeof(path), "/audio/release?conn=%d", HICAR_AUDIO_TEL_CONN);
        int port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
        int code = au_ctx_http_get(ctx, port, path, resp, sizeof(resp), 2000);
        au_strip_crlf(resp);
        au_log("DSI TEL6 speech focus released (port=%d http=%d resp=%s)",
               port, code, resp[0] ? resp : "<empty>");

        if (restore_hfp) {
            do_hfp_restore_sync(ctx);
        }

        int resp_ent = -1;
        (void)resp_extract_int_kv(resp, "ent=", &resp_ent);
        uint64_t now_m = au_ctx_now_ms(ctx);
        au_mutex_lock(&ctx->mx);
        if (resp_ent >= 0 && resp_ent != ctx->active_conn && ctx->focus_want && !ctx->veh_hfp_active) {
            ctx->focus_held = 0;
            au_schedule_focus_retry_locked(ctx, now_m);
        }
        au_eval_call_route_locked(ctx, now_m);
        au_mutex_unlock(&ctx->mx);
        return;
    }

    if (restore_hfp) {
        do_hfp_restore_sync(ctx);
    }

    uint64_t now_m = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    au_eval_call_route_locked(ctx, now_m);
    au_mutex_unlock(&ctx->mx);
}

#ifdef HICAR_AUDIO_QNX_ALSA

/* Forward declaration for playback_worker_main locked mixer pull */
static size_t mixer_pull_locked(hicar_audio_t *ctx, int16_t *out_stereo, size_t num_frames);
#endif /* HICAR_AUDIO_QNX_ALSA */

static void do_focus_begin_sync(hicar_audio_t *ctx) {
    char dev_local[64];
    char pref_dev_local[64];
    char force_path_local[256];
    char rt_dev[64];
    int rt_conn = -1;

    au_refresh_use_tel6_unlocked(ctx, au_ctx_now_ms(ctx), false);
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);

    /* Read optional /tmp/hicar_force_audio_dev strictly OUTSIDE ctx->mx */
    bool has_rt_ov = au_read_force_override(force_path_local, rt_dev, sizeof(rt_dev), &rt_conn);

    au_mutex_lock(&ctx->mx);
    if (ctx->focus_held || ctx->phone_call_active || !ctx->focus_want) {
        if (!ctx->focus_held) ctx->focus_tried = 0;
        au_mutex_unlock(&ctx->mx);
        return;
    }
    int pref_conn_local = ctx->pref_conn;
    snprintf(pref_dev_local, sizeof(pref_dev_local), "%s", ctx->pref_dev);
    int allow_auto_fb = (pref_conn_local <= 0 && pref_dev_local[0] == '\0' && !has_rt_ov) ? 1 : 0;

    if (!allow_auto_fb || ctx->route_fallback_mask == 0u) {
        /* Always start from primary MPL8/167 (or explicit CLI / runtime override) */
        (void)au_apply_primary_route_locked(ctx, has_rt_ov, rt_dev, rt_conn);
    }
    int conn_local = (ctx->active_conn > 0) ? ctx->active_conn : HICAR_AUDIO_DEFAULT_CONN;
    uint32_t fb_mask = ctx->route_fallback_mask;
    uint64_t last_rel_ms = ctx->last_focus_release_ms;
    snprintf(dev_local, sizeof(dev_local), "%s",
             ctx->dev_name[0] ? ctx->dev_name : HICAR_AUDIO_DEFAULT_DEV);
    au_mutex_unlock(&ctx->mx);

    /* v1.6 P0-1 FIX #1: Enforce >= 400ms cooldown after /audio/release strictly OUTSIDE ctx->mx! */
    if (last_rel_ms > 0u) {
        uint64_t now_c = au_ctx_now_ms(ctx);
        if (now_c >= last_rel_ms &&
            (now_c - last_rel_ms) < (uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS) {
            uint32_t wait_ms = (uint32_t)((uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS - (now_c - last_rel_ms));
            au_log("DSI focus release cooldown active -> waiting %ums before requesting dev=%s conn=%d",
                   (unsigned)wait_ms, dev_local, conn_local);
            au_ctx_sleep_ms(ctx, wait_ms);

            au_mutex_lock(&ctx->mx);
            int abort_acq = (ctx->focus_held || ctx->phone_call_active ||
                             !ctx->focus_want || ctx->focus_release_req);
#ifdef HICAR_AUDIO_QNX_ALSA
            if (ctx->pb_stop) abort_acq = 1;
#endif
            if (abort_acq && !ctx->focus_held) ctx->focus_tried = 0;
            au_mutex_unlock(&ctx->mx);
            if (abort_acq) return;
        }
    }

    /* v1.6 P0-1 FIX #2: Try primary route (e.g. MPL8/167); if err=0 && confirmed=false
     * (transitional state like ev=fadedIn(21)), retry IN-PLACE after 300ms up to 3 times
     * instead of domino-downgrading immediately! */
    char path[160], resp[384];
    int code = -1;
    hicar_audio_focus_resp_info_t info;
    memset(&info, 0, sizeof(info));
    snprintf(path, sizeof(path), "/audio/focus?conn=%d", conn_local);

    for (uint32_t attempt = 0u; attempt <= HICAR_AUDIO_TRANSIT_MAX_RETRIES; attempt++) {
        if (attempt > 0u) {
            au_ctx_sleep_ms(ctx, HICAR_AUDIO_TRANSIT_RETRY_MS);
            au_mutex_lock(&ctx->mx);
            int abort_acq = (ctx->focus_held || ctx->phone_call_active ||
                             !ctx->focus_want || ctx->focus_release_req);
#ifdef HICAR_AUDIO_QNX_ALSA
            if (ctx->pb_stop) abort_acq = 1;
#endif
            if (abort_acq && !ctx->focus_held) ctx->focus_tried = 0;
            au_mutex_unlock(&ctx->mx);
            if (abort_acq) return;
        }

        int focus_port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
        code = au_ctx_focus_http_get(ctx, path, resp, sizeof(resp), 2500, &focus_port);
        au_strip_crlf(resp);
        if (code == 200) {
            au_mutex_lock(&ctx->mx);
            ctx->focus_requested = 1;
            au_mutex_unlock(&ctx->mx);
        }

        hicar_audio_parse_focus_resp(code, resp, conn_local, &info);
        if (info.ok_confirmed || info.late_confirmed) {
            int eff_conn = info.confirmed_conn;
            const char *eff_dev = (eff_conn == conn_local)
                                ? dev_local
                                : (hicar_audio_dev_for_conn(eff_conn) ? hicar_audio_dev_for_conn(eff_conn) : dev_local);
            char eff_dev_buf[64];
            snprintf(eff_dev_buf, sizeof(eff_dev_buf), "%s", eff_dev);

            au_mutex_lock(&ctx->mx);
            bool dev_changed = (strcmp(ctx->dev_name, eff_dev_buf) != 0);
            ctx->focus_held = 1;
            ctx->focus_tried = 1;
            ctx->next_focus_retry_ms = 0;
            ctx->not_bound_since_ms = 0;
            ctx->active_conn = eff_conn;
            if (info.active_conn >= 0) {
                ctx->veh_active_conn = info.active_conn;
            }
            if (info.ent_conn >= 0) {
                ctx->veh_active_ent_conn = info.ent_conn;
            }
            ctx->user_muted = info.user_muted ? 1 : 0;
            snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", eff_dev_buf);
            if (dev_changed) {
                ctx->flush_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
                ctx->last_open_fail_ms = 0;
#endif
            }
#ifdef HICAR_AUDIO_QNX_ALSA
            pthread_cond_signal(&ctx->cv);
#endif
            au_mutex_unlock(&ctx->mx);

            au_log("DSI focus %s (port=%d) -> dev=%s conn=%d (%s)",
                   info.late_confirmed ? "late-confirmed OK" : "OK",
                   focus_port, eff_dev_buf, eff_conn, resp);
            if (info.user_muted) {
                au_log("WARN DSI audio focus reports active=8 (MUTE_USER): cabin is muted by user; audio routed to dev=%s conn=%d",
                       eff_dev_buf, eff_conn);
            }
            verify_ms_ent_after_focus(ctx, &eff_conn, eff_dev_buf, sizeof(eff_dev_buf),
                                      allow_auto_fb, &info);
            return;
        }

        if (info.is_transient) {
            if (attempt < HICAR_AUDIO_TRANSIT_MAX_RETRIES) {
                au_log("WARN DSI focus transient dev=%s conn=%d (port=%d retry %u/%u in %ums, http=%d resp=%s)",
                       dev_local, conn_local, focus_port, (unsigned)(attempt + 1u),
                       (unsigned)HICAR_AUDIO_TRANSIT_MAX_RETRIES,
                       (unsigned)HICAR_AUDIO_TRANSIT_RETRY_MS,
                       code, resp[0] ? resp : "<empty>");
                continue;
            }
            au_log("WARN DSI focus transient exhausted dev=%s conn=%d after %u retries (port=%d http=%d resp=%s)",
                   dev_local, conn_local, (unsigned)HICAR_AUDIO_TRANSIT_MAX_RETRIES,
                   focus_port, code, resp[0] ? resp : "<empty>");
            break;
        }

        au_log("WARN DSI focus req dev=%s conn=%d failed (port=%d http=%d resp=%s)",
               dev_local, conn_local, focus_port, code, resp[0] ? resp : "<empty>");
        break;
    }

    if (allow_auto_fb && code == 200 && !info.not_bound) {
        /* Strict stereo media fallback ONLY: {MPL8,167} -> {MPL6,156} (ZERO ANN8/112 auto-fallback!) */
        for (size_t i = 0; i < sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]); i++) {
            if (g_fallback_routes[i].conn == conn_local) continue;
            if ((fb_mask & (1u << i)) != 0u) continue;
            int fb_conn = g_fallback_routes[i].conn;
            const char *fb_dev = g_fallback_routes[i].dev;
            snprintf(path, sizeof(path), "/audio/focus?conn=%d", fb_conn);
            int fb_port = HICAR_AUDIO_FOCUS_PORT_PRIMARY;
            code = au_ctx_focus_http_get(ctx, path, resp, sizeof(resp), 2500, &fb_port);
            au_strip_crlf(resp);
            if (code == 200) {
                au_mutex_lock(&ctx->mx);
                ctx->focus_requested = 1;
                au_mutex_unlock(&ctx->mx);
            }
            hicar_audio_focus_resp_info_t fb_info;
            hicar_audio_parse_focus_resp(code, resp, fb_conn, &fb_info);

            /* v1.6 P0-1 FIX #3: If conn=156 response already shows active=167 or ent=167,
             * recognize late-arriving MPL8/167 focus acquisition instead of treating it as failure! */
            if (fb_info.late_confirmed && fb_info.confirmed_conn == HICAR_AUDIO_DEFAULT_CONN) {
                int eff_conn = HICAR_AUDIO_DEFAULT_CONN;
                snprintf(dev_local, sizeof(dev_local), "%s", HICAR_AUDIO_DEFAULT_DEV);
                au_mutex_lock(&ctx->mx);
                bool dev_changed = (strcmp(ctx->dev_name, HICAR_AUDIO_DEFAULT_DEV) != 0);
                ctx->focus_held = 1;
                ctx->focus_tried = 1;
                ctx->next_focus_retry_ms = 0;
                ctx->active_conn = eff_conn;
                ctx->user_muted = fb_info.user_muted ? 1 : 0;
                snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", HICAR_AUDIO_DEFAULT_DEV);
                if (dev_changed) {
                    ctx->flush_req = 1;
                }
#ifdef HICAR_AUDIO_QNX_ALSA
                ctx->last_open_fail_ms = 0;
                pthread_cond_signal(&ctx->cv);
#endif
                au_mutex_unlock(&ctx->mx);
                au_log("DSI focus late-confirmed during fallback(dev=%s conn=%d port=%d) -> dev=/dev/snd/MPL8 conn=167 (%s)",
                       fb_dev, fb_conn, fb_port, resp);
                if (fb_info.user_muted) {
                    au_log("WARN DSI audio focus reports active=8 (MUTE_USER): cabin is muted by user; audio routed to dev=/dev/snd/MPL8 conn=167");
                }
                verify_ms_ent_after_focus(ctx, &eff_conn, dev_local, sizeof(dev_local), 0, &fb_info);
                return;
            }

            if (fb_info.ok_confirmed || fb_info.late_confirmed) {
                int eff_conn = fb_info.confirmed_conn;
                snprintf(dev_local, sizeof(dev_local), "%s", fb_dev);
                au_mutex_lock(&ctx->mx);
                ctx->focus_held = 1;
                ctx->focus_tried = 1;
                ctx->next_focus_retry_ms = 0;
                ctx->active_conn = eff_conn;
                ctx->user_muted = fb_info.user_muted ? 1 : 0;
                snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", fb_dev);
                ctx->flush_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
                ctx->last_open_fail_ms = 0;
                pthread_cond_signal(&ctx->cv);
#endif
                au_mutex_unlock(&ctx->mx);
                au_log("DSI focus paired fallback OK (port=%d) -> dev=%s conn=%d (%s)",
                       fb_port, fb_dev, eff_conn, resp);
                if (fb_info.user_muted) {
                    au_log("WARN DSI audio focus reports active=8 (MUTE_USER): cabin is muted by user; audio routed to dev=%s conn=%d",
                           fb_dev, eff_conn);
                }
                verify_ms_ent_after_focus(ctx, &eff_conn, dev_local, sizeof(dev_local), 0, &fb_info);
                return;
            }
            au_log("WARN DSI focus fallback dev=%s conn=%d failed (port=%d http=%d resp=%s)",
                   fb_dev, fb_conn, fb_port, code, resp[0] ? resp : "<empty>");
        }
    }

    /* v1.9.0 P2-A3 FIX: Shorten cold-boot "DSIAudioManagement not bound yet" retry from 3000ms
     * to 400ms (eliminates the 8-second silent startup window while preserving :6036 ownership).
     * If primary :6036 remains stuck not_bound for >= 12000ms, try :6030 emergency fallback. */
    uint64_t fail_now = au_ctx_now_ms(ctx);
    if (info.not_bound) {
        au_mutex_lock(&ctx->mx);
        if (ctx->not_bound_since_ms == 0u) {
            ctx->not_bound_since_ms = fail_now ? fail_now : 1u;
        }
        uint64_t stuck_ms = (fail_now >= ctx->not_bound_since_ms)
                          ? (fail_now - ctx->not_bound_since_ms) : 0u;
        au_mutex_unlock(&ctx->mx);

        if (stuck_ms >= (uint64_t)HICAR_AUDIO_NOT_BOUND_FB_MS) {
            char fb_resp[384];
            int fb_code = au_ctx_http_get(ctx, HICAR_AUDIO_FOCUS_PORT_FALLBACK,
                                          path, fb_resp, sizeof(fb_resp), 2000);
            au_strip_crlf(fb_resp);
            hicar_audio_focus_resp_info_t fb_emerg;
            hicar_audio_parse_focus_resp(fb_code, fb_resp, conn_local, &fb_emerg);
            if (fb_emerg.ok_confirmed || fb_emerg.late_confirmed) {
                int eff_conn = fb_emerg.confirmed_conn;
                au_mutex_lock(&ctx->mx);
                ctx->focus_held = 1;
                ctx->focus_tried = 1;
                ctx->focus_port = HICAR_AUDIO_FOCUS_PORT_FALLBACK;
                ctx->focus_requested = 1;
                ctx->next_focus_retry_ms = 0;
                ctx->not_bound_since_ms = 0;
                ctx->active_conn = eff_conn;
                ctx->user_muted = fb_emerg.user_muted ? 1 : 0;
#ifdef HICAR_AUDIO_QNX_ALSA
                pthread_cond_signal(&ctx->cv);
#endif
                au_mutex_unlock(&ctx->mx);
                au_log("DSI focus :%d fallback OK after :%d not_bound %llums -> dev=%s conn=%d (%s)",
                       HICAR_AUDIO_FOCUS_PORT_FALLBACK, HICAR_AUDIO_FOCUS_PORT_PRIMARY,
                       (unsigned long long)stuck_ms, dev_local, eff_conn, fb_resp);
                verify_ms_ent_after_focus(ctx, &eff_conn, dev_local, sizeof(dev_local),
                                          allow_auto_fb, &fb_emerg);
                return;
            }
        }
    } else {
        au_mutex_lock(&ctx->mx);
        ctx->not_bound_since_ms = 0u;
        au_mutex_unlock(&ctx->mx);
    }

    uint32_t retry_ms = info.not_bound ? HICAR_AUDIO_NOT_BOUND_RETRY_MS : 3000u;
    au_mutex_lock(&ctx->mx);
    if (!ctx->focus_held) {
        ctx->focus_tried = 0;
        ctx->next_focus_retry_ms = fail_now + (uint64_t)retry_ms;
    }
    au_mutex_unlock(&ctx->mx);
    au_log("WARN DSI focus not acquired (dev=%s conn=%d) -> will retry in %ums",
           dev_local, conn_local, (unsigned)retry_ms);
}

static void do_focus_end_sync(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    int need_rel = (ctx->focus_held || ctx->focus_requested);
    int held_port = (ctx->focus_port > 0) ? ctx->focus_port : HICAR_AUDIO_FOCUS_PORT_PRIMARY;
    ctx->focus_held = 0;
    ctx->focus_requested = 0;
    au_mutex_unlock(&ctx->mx);
    if (!need_rel) return;

    char resp[320];
    int rel_port = held_port;
    int code = au_ctx_http_get(ctx, rel_port, "/audio/release", resp, sizeof(resp), 2000);
    if (code < 0) {
        rel_port = (held_port == HICAR_AUDIO_FOCUS_PORT_PRIMARY)
                 ? HICAR_AUDIO_FOCUS_PORT_FALLBACK
                 : HICAR_AUDIO_FOCUS_PORT_PRIMARY;
        code = au_ctx_http_get(ctx, rel_port, "/audio/release", resp, sizeof(resp), 2000);
    }
    if (code >= 0) {
        au_mutex_lock(&ctx->mx);
        ctx->focus_port = rel_port;
        au_mutex_unlock(&ctx->mx);
    }
    au_strip_crlf(resp);
    uint64_t rel_done_ms = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    ctx->last_focus_release_ms = rel_done_ms;
    uint64_t cool_until = rel_done_ms + (uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS;
    if (ctx->focus_want && !ctx->focus_held && ctx->next_focus_retry_ms < cool_until) {
        ctx->next_focus_retry_ms = cool_until;
    }
    au_mutex_unlock(&ctx->mx);
    au_log("DSI focus released (port=%d http=%d resp=%s cooldown=%ums)",
           rel_port, code, resp[0] ? resp : "<empty>", (unsigned)HICAR_AUDIO_RELEASE_COOLDOWN_MS);
}

#ifdef HICAR_AUDIO_QNX_ALSA

static int open_alsa_pcm_exact(snd_pcm_t **out_pcm, const char *dev_name,
                               int want_rate, int want_ch,
                               int *out_rate, int *out_ch) {
    *out_pcm = NULL;
    snd_pcm_t *pcm = NULL;
    int rc = -1;
    if (dev_name && dev_name[0]) {
        rc = g_alsa.open_name(&pcm, (char *)dev_name, SND_PCM_OPEN_PLAYBACK);
        if (rc < 0) return rc;
    } else {
        int card = 0, dev = 0;
        rc = g_alsa.open_preferred(&pcm, &card, &dev, SND_PCM_OPEN_PLAYBACK);
        if (rc < 0) return rc;
    }

    snd_pcm_channel_info_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.channel = SND_PCM_CHANNEL_PLAYBACK;
    (void)g_alsa.plugin_info(pcm, &pi);

    snd_pcm_channel_params_t pp;
    memset(&pp, 0, sizeof(pp));
    pp.mode = SND_PCM_MODE_BLOCK;
    pp.channel = SND_PCM_CHANNEL_PLAYBACK;
    pp.start_mode = SND_PCM_START_DATA;
    pp.stop_mode = SND_PCM_STOP_STOP;
    int rate_eff = (want_rate > 0) ? want_rate : (int)HICAR_AUDIO_OUT_RATE;
    int ch_eff = (want_ch > 0) ? want_ch : 2;
    int want_frag = ch_eff * 2 * (rate_eff / 50); /* 20ms: 3840B @ 48k/2ch, 640B @ 16k/1ch */
    pp.buf.block.frag_size = (pi.max_fragment_size > 0 && pi.max_fragment_size < want_frag)
                                ? pi.max_fragment_size : want_frag;
    if (pp.buf.block.frag_size < 256) pp.buf.block.frag_size = 256;
    pp.buf.block.frags_max = HICAR_AUDIO_ALSA_FRAGS_MAX;
    pp.buf.block.frags_min = 1;
    pp.format.interleave = 1;
    pp.format.rate = want_rate;
    pp.format.voices = want_ch;
    pp.format.format = SND_PCM_SFMT_S16_LE;

    rc = g_alsa.plugin_params(pcm, &pp);
    if (rc < 0) { g_alsa.close(pcm); return rc; }
    rc = g_alsa.plugin_prepare(pcm, SND_PCM_CHANNEL_PLAYBACK);
    if (rc < 0) { g_alsa.close(pcm); return rc; }

    *out_pcm = pcm;
    if (out_rate) *out_rate = pp.format.rate;
    if (out_ch)   *out_ch   = pp.format.voices;
    return 0;
}

static int ensure_alsa_open_worker(hicar_audio_t *ctx) {
    if (ctx->pcm && ctx->pcm_rate > 0) return 0;
    if (load_alsa_api() != 0) return -1;

    uint64_t now = au_now_ms();
    if (ctx->last_open_fail_ms && (now - ctx->last_open_fail_ms < 2500ULL)) return -1;

    char dev_local[64];
    char pref_dev_local[64];
    int pref_conn_local = -1;
    int conn_local = -1;
    au_mutex_lock(&ctx->mx);
    if (!ctx->focus_want || ctx->phone_call_active) {
        au_mutex_unlock(&ctx->mx);
        return -1;
    }
    snprintf(dev_local, sizeof(dev_local), "%s", ctx->dev_name);
    snprintf(pref_dev_local, sizeof(pref_dev_local), "%s", ctx->pref_dev);
    pref_conn_local = ctx->pref_conn;
    conn_local = ctx->active_conn;
    au_mutex_unlock(&ctx->mx);

    int want_c = (int)HICAR_AUDIO_OUT_CHANNELS;
    if (strstr(dev_local, "ANN8") || strstr(dev_local, "ANN_M") || strstr(dev_local, "ANN4")) {
        want_c = 1;
    }

    int got_r = 0, got_c = 0;
    snd_pcm_t *pcm = NULL;
    int rc = open_alsa_pcm_exact(&pcm, dev_local, (int)HICAR_AUDIO_OUT_RATE, want_c, &got_r, &got_c);
    if (rc < 0 && want_c == 2 && rc != -EAGAIN && rc != -ENOENT && rc != -EBUSY) {
        rc = open_alsa_pcm_exact(&pcm, dev_local, (int)HICAR_AUDIO_OUT_RATE, 1, &got_r, &got_c);
    }
    if (rc == 0 && pcm) {
        au_mutex_lock(&ctx->mx);
        ctx->pcm = pcm;
        ctx->pcm_rate = got_r;
        ctx->pcm_ch = got_c;
        au_mutex_unlock(&ctx->mx);
        au_log("ALSA playback ready dev=%s conn=%d rate=%dHz ch=%d", dev_local, conn_local, got_r, got_c);
        return 0;
    }

    au_log("WARN ALSA open dev=%s (conn=%d) failed rc=%d (%s)",
           dev_local, conn_local, rc, g_alsa.strerror ? g_alsa.strerror(rc) : "?");

    /* Auto-paired stereo media route degradation on open error / EBUSY:
     * {MPL8,167} -> {MPL6,156} ONLY (NEVER auto-degrade to mono ANN8/112!). */
    char force_path_local[256];
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);
    bool has_rt_ov = au_read_force_override(force_path_local, NULL, 0, NULL);
    if (pref_conn_local <= 0 && pref_dev_local[0] == '\0' && !has_rt_ov) {
        const size_t n_routes = sizeof(g_fallback_routes) / sizeof(g_fallback_routes[0]);
        au_mutex_lock(&ctx->mx);
        for (size_t i = 0; i < n_routes; i++) {
            if (strcmp(g_fallback_routes[i].dev, dev_local) == 0) {
                ctx->route_fallback_mask |= (1u << i);
                break;
            }
        }
        int next_idx = -1;
        for (size_t i = 0; i < n_routes; i++) {
            if ((ctx->route_fallback_mask & (1u << i)) == 0u) {
                next_idx = (int)i;
                break;
            }
        }
        if (next_idx >= 0) {
            const hicar_audio_route_pair_t *nr = &g_fallback_routes[next_idx];
            snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", nr->dev);
            ctx->active_conn = nr->conn;
            ctx->focus_held = 0;
            ctx->focus_tried = 0;
            ctx->next_focus_retry_ms = 0;
            ctx->last_open_fail_ms = 0;
            au_mutex_unlock(&ctx->mx);
            au_log("WARN ALSA open fallback -> switching strict paired route to dev=%s conn=%d",
                   nr->dev, nr->conn);
            return -1;
        }
        /* All routes tried in this cycle: reset mask and backoff 2500ms from primary MPL8/167 */
        ctx->route_fallback_mask = 0u;
        snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", g_fallback_routes[0].dev);
        ctx->active_conn = g_fallback_routes[0].conn;
        ctx->focus_held = 0;
        ctx->focus_tried = 0;
        ctx->next_focus_retry_ms = now + 2500ULL;
        ctx->last_open_fail_ms = now;
        au_mutex_unlock(&ctx->mx);
        return -1;
    }

    ctx->last_open_fail_ms = now;
    return -1;
}

static void close_alsa_worker(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    snd_pcm_t *pcm = ctx->pcm;
    ctx->pcm = NULL;
    ctx->pcm_rate = 0;
    ctx->pcm_ch = 0;
    au_mutex_unlock(&ctx->mx);
    if (pcm) {
        if (g_alsa.plugin_flush) (void)g_alsa.plugin_flush(pcm, SND_PCM_CHANNEL_PLAYBACK);
        if (g_alsa.close) (void)g_alsa.close(pcm);
    }
}

static int ensure_tel_alsa_open_worker(hicar_audio_t *ctx) {
    if (ctx->tel_pcm && ctx->tel_pcm_rate > 0) return 0;
    if (load_alsa_api() != 0) return -1;

    uint64_t now = au_now_ms();
    if (ctx->tel_last_open_fail_ms && (now - ctx->tel_last_open_fail_ms < 1500ULL)) return -1;

    int got_r = 0, got_c = 0;
    snd_pcm_t *pcm = NULL;
    int rc = open_alsa_pcm_exact(&pcm, HICAR_AUDIO_TEL_DEV,
                                 (int)HICAR_AUDIO_TEL_RATE, (int)HICAR_AUDIO_TEL_CHANNELS,
                                 &got_r, &got_c);
    if (rc == 0 && pcm) {
        au_mutex_lock(&ctx->mx);
        ctx->tel_pcm = pcm;
        ctx->tel_pcm_rate = got_r;
        ctx->tel_pcm_ch = got_c;
        au_mutex_unlock(&ctx->mx);
        au_log("ALSA TEL6 playback ready dev=%s conn=%d rate=%dHz ch=%d",
               HICAR_AUDIO_TEL_DEV, HICAR_AUDIO_TEL_CONN, got_r, got_c);
        return 0;
    }

    ctx->tel_last_open_fail_ms = now;
    au_log("WARN ALSA TEL6 open dev=%s (conn=%d) failed rc=%d (%s)",
           HICAR_AUDIO_TEL_DEV, HICAR_AUDIO_TEL_CONN, rc,
           g_alsa.strerror ? g_alsa.strerror(rc) : "?");
    return -1;
}

static void close_tel_alsa_worker(hicar_audio_t *ctx) {
    au_mutex_lock(&ctx->mx);
    snd_pcm_t *pcm = ctx->tel_pcm;
    ctx->tel_pcm = NULL;
    ctx->tel_pcm_rate = 0;
    ctx->tel_pcm_ch = 0;
    au_mutex_unlock(&ctx->mx);
    if (pcm) {
        if (g_alsa.plugin_flush) (void)g_alsa.plugin_flush(pcm, SND_PCM_CHANNEL_PLAYBACK);
        if (g_alsa.close) (void)g_alsa.close(pcm);
    }
}

static void *playback_worker_main(void *arg) {
    hicar_audio_t *ctx = (hicar_audio_t *)arg;
    au_boost_thread_prio_qnx(2, "playback");
    int16_t mix_buf[960 * 2 * 3]; /* up to 60ms (3 x 20ms) @ 48kHz stereo for startup prefill burst */
    int16_t mono_buf[960 * 3];
    int16_t tel_buf[320];         /* 20ms @ 16kHz mono for /dev/snd/TEL6 */
    bool need_prebuf = true;
    bool burst_prefill_on_start = true;
    bool idle_prepare_needed = false;
    uint64_t empty_since_ms = 0;
    uint64_t last_hb_ms = au_now_ms();
    uint64_t last_werr_log_ms = 0;
    uint64_t last_tel_werr_log_ms = 0;
    int write_err_streak = 0;
    int tel_write_err_streak = 0;

    for (;;) {
        int do_flush = 0;
        int do_focus_acq = 0;
        int do_focus_rel = 0;
        int do_tel_probe = 0;
        int do_tel_rel = 0;
        int do_tel_close_only = 0;
        int do_sess_hfp_yield = 0;
        int do_hfp_restore = 0;
        int do_ms_ent_ref = 0;
        int do_stuck_ann_heal = 0;
        int need_open_alsa = 0;
        int need_open_tel = 0;
        size_t frames = 0;
        size_t tel_samples = 0;

        au_mutex_lock(&ctx->mx);
        for (;;) {
            if (ctx->pb_stop) {
                do_tel_rel = ctx->tel_focus_held ? 1 : 0;
                do_hfp_restore = (ctx->tel_hfp_yielded || ctx->session_hfp_yielded || ctx->session_hfp_armed) ? 1 : 0;
                do_focus_rel = (ctx->focus_held || ctx->focus_requested);
                break;
            }
            if (ctx->tel_release_req) {
                ctx->tel_release_req = 0;
                tel_bus_reset(&ctx->tel_bus);
                do_tel_rel = 1;
                break;
            }
            if (ctx->tel_hfp_restore_req && !ctx->tel_focus_held) {
                ctx->tel_hfp_restore_req = 0;
                do_hfp_restore = 1;
                break;
            }
            if (ctx->session_hfp_yield_req && !ctx->session_hfp_yielded) {
                ctx->session_hfp_yield_req = 0;
                do_sess_hfp_yield = 1;
                break;
            }
            if (ctx->focus_release_req) {
                ctx->focus_release_req = 0;
                ctx->focus_tried = 0;
                ctx->next_focus_retry_ms = 0;
                ctx->flush_req = 0;
                ctx->stuck_ann_since_ms = 0u;
                ctx->stuck_ann_heal_req = 0;
                ctx->ms_ent_zero_streak = 0u;
                bus_reset(&ctx->music_bus);
                au_reset_all_overlays_locked(ctx);
                if (!ctx->call_session_active) {
                    tel_bus_reset(&ctx->tel_bus);
                    if (ctx->tel_focus_held) do_tel_rel = 1;
                    if (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded && !ctx->session_hfp_armed) do_hfp_restore = 1;
                }
                need_prebuf = true;
                burst_prefill_on_start = true;
                idle_prepare_needed = false;
                empty_since_ms = 0;
                do_flush = 1;
                do_focus_rel = 1;
                break;
            }
            if (ctx->tel_probe_req) {
                do_tel_probe = 1;
                break;
            }
            if (ctx->stuck_ann_heal_req) {
                ctx->stuck_ann_heal_req = 0;
                do_stuck_ann_heal = 1;
                break;
            }
            if (ctx->ms_ent_refresh_req) {
                ctx->ms_ent_refresh_req = 0;
                do_ms_ent_ref = 1;
                break;
            }

            uint64_t now_m = au_now_ms();
            int focus_pending = (ctx->focus_want && !ctx->focus_held &&
                                 !ctx->focus_tried && !ctx->phone_call_active);
            uint64_t rel_cool_until = (ctx->last_focus_release_ms > 0u)
                                    ? (ctx->last_focus_release_ms + (uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS)
                                    : 0u;
            uint64_t eff_retry_ms = (rel_cool_until > ctx->next_focus_retry_ms)
                                  ? rel_cool_until : ctx->next_focus_retry_ms;
            if (focus_pending && (eff_retry_ms == 0 || now_m >= eff_retry_ms)) {
                ctx->focus_tried = 1;
                do_focus_acq = 1;
                break;
            }

            if (ctx->flush_req) {
                ctx->flush_req = 0;
                bus_reset(&ctx->music_bus);
                au_reset_all_overlays_locked(ctx);
                need_prebuf = true;
                burst_prefill_on_start = true;
                idle_prepare_needed = false;
                empty_since_ms = 0;
                do_flush = 1;
                break;
            }

            /* P1 focus_want gate: NEVER reopen or write MPL8 ALSA while focus_want==0!
             * v1.9.0 P0 FIX: Still allow independent TEL6/168 speech channel when call_session_active! */
            if (!ctx->focus_want) {
                if (ctx->pcm != NULL) {
                    need_prebuf = true;
                    burst_prefill_on_start = true;
                    idle_prepare_needed = false;
                    empty_since_ms = 0;
                    do_flush = 1;
                    break;
                }
                if (ctx->call_session_active && ctx->tel_focus_held) {
                    /* Fall through to Mode C TEL6/168 playback block below! */
                } else {
                    if (ctx->tel_pcm != NULL) {
                        do_tel_close_only = 1;
                        break;
                    }
                    pthread_cond_wait(&ctx->cv, &ctx->mx);
                    continue;
                }
            }

            /* v1.8/v1.9 Mode C: /dev/snd/TEL6 (conn=168) 16kHz 1ch HW-AEC speech playback */
            if (ctx->tel_focus_held) {
                au_eval_call_route_locked(ctx, now_m);
                if (ctx->tel_release_req) {
                    ctx->tel_release_req = 0;
                    tel_bus_reset(&ctx->tel_bus);
                    do_tel_rel = 1;
                    break;
                }
                if (ctx->tel_bus.used > 0u) {
                    if (!ctx->tel_pcm || ctx->tel_pcm_rate <= 0) {
                        need_open_tel = 1;
                        break;
                    }
                    tel_samples = tel_bus_pull_locked(&ctx->tel_bus, tel_buf, 320u);
                    if (tel_samples > 0u) {
                        break;
                    }
                }
                struct timespec ts;
                au_make_cond_deadline(&ts, 100u);
                (void)pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                continue;
            } else if (ctx->tel_pcm != NULL) {
                do_tel_close_only = 1;
                break;
            }

            /* v1.9.0 P1-A2 FIX: While focus is NOT yet held (e.g. cold boot "DSIAudioManagement not
             * bound yet" first 8s) and ALSA is not opened yet, NEVER open/write MPL8 prematurely
             * (eliminates 29/43 boot underruns!). Keep rings fresh <= 80ms and wait cleanly for retry. */
            if (!ctx->focus_held && ctx->pcm == NULL) {
                au_trim_bus_to_wm_locked(&ctx->music_bus, HICAR_AUDIO_TARGET_WM_FRAMES);
                au_trim_bus_to_wm_locked(&ctx->voice_bus, HICAR_AUDIO_TARGET_WM_FRAMES);
                au_trim_bus_to_wm_locked(&ctx->ring_bus, HICAR_AUDIO_TARGET_WM_FRAMES);
                au_trim_bus_to_wm_locked(&ctx->prompt_bus, HICAR_AUDIO_TARGET_WM_FRAMES);
                uint32_t wait_ms = 200u;
                if (focus_pending && eff_retry_ms > now_m) {
                    uint64_t rem = eff_retry_ms - now_m;
                    wait_ms = (rem > 500ULL) ? 500u : (uint32_t)rem;
                    if (wait_ms < 5u) wait_ms = 5u;
                }
                struct timespec ts;
                au_make_cond_deadline(&ts, wait_ms);
                (void)pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                continue;
            }

            /* v1.6 P0-1: During the short <=400ms post-release cooldown window while ALSA is closed,
             * wait cleanly on cv (lock released by timedwait!) before re-acquiring MPL8/167. */
            if (focus_pending && rel_cool_until > now_m && ctx->pcm == NULL) {
                uint64_t rem = rel_cool_until - now_m;
                uint32_t wait_ms = (rem > (uint64_t)HICAR_AUDIO_RELEASE_COOLDOWN_MS)
                                 ? HICAR_AUDIO_RELEASE_COOLDOWN_MS : (uint32_t)rem;
                if (wait_ms < 5u) wait_ms = 5u;
                struct timespec ts;
                au_make_cond_deadline(&ts, wait_ms);
                (void)pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                continue;
            }

            size_t avail = au_max_avail_locked(ctx);
            if (ctx->phone_call_active || avail == 0u) {
                if (empty_since_ms == 0) {
                    empty_since_ms = now_m;
                } else if (now_m >= empty_since_ms &&
                           (now_m - empty_since_ms) >= (uint64_t)HICAR_AUDIO_IDLE_PREPARE_MS) {
                    need_prebuf = true;
                    burst_prefill_on_start = true;
                    idle_prepare_needed = true;
                }
                if (focus_pending && eff_retry_ms > now_m) {
                    uint64_t rem = eff_retry_ms - now_m;
                    uint32_t wait_ms = (rem > 500ULL) ? 500u : (uint32_t)rem;
                    if (wait_ms < 10u) wait_ms = 10u;
                    struct timespec ts;
                    au_make_cond_deadline(&ts, wait_ms);
                    (void)pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                } else {
                    pthread_cond_wait(&ctx->cv, &ctx->mx);
                }
                continue;
            }

            /* Re-arm startup prebuffer & silent ALSA prepare if buffer stayed empty for >= 60ms */
            if (empty_since_ms != 0) {
                if (now_m >= empty_since_ms &&
                    (now_m - empty_since_ms) >= (uint64_t)HICAR_AUDIO_IDLE_PREPARE_MS) {
                    need_prebuf = true;
                    burst_prefill_on_start = true;
                    idle_prepare_needed = true;
                }
                empty_since_ms = 0;
            }

            /* Open ALSA BEFORE clearing need_prebuf so the very first hardware write always benefits
             * from the full prebuffer burst (fixes v1.8 startup urun after ALSA open/reopen!). */
            if (!ctx->pcm || ctx->pcm_rate <= 0) {
                need_open_alsa = 1;
                break;
            }

            /* v1.9.1 P0-C2 / v2.0.0 Startup prebuffer smoothing:
             *   - Wired (default): Music 80ms (3840) / Call 60ms (2880) (100% unchanged v1.2.0!)
             *   - Wireless 5GHz:   Music 120ms (5760) / Call 80ms (3840) to absorb Wi-Fi burst jitter. */
            bool is_low_lat = (au_is_call_duplex_locked(ctx, now_m) != 0) ||
                              (au_max_overlay_used_locked(ctx) > 0u) ||
                              (ctx->overlay_hint_mask != 0);
            bool wl_mode = ctx->wireless_mode;
            size_t prebuf_target = hicar_audio_calc_prebuf_frames_ex(is_low_lat, wl_mode);
            if (need_prebuf && avail < prebuf_target) {
                uint64_t wait_cap = is_low_lat
                    ? (uint64_t)(wl_mode ? HICAR_AUDIO_PREBUF_WL_CALL_WAIT_MS : HICAR_AUDIO_PREBUF_CALL_WAIT_MS)
                    : (uint64_t)(wl_mode ? HICAR_AUDIO_PREBUF_WL_MUSIC_WAIT_MS : HICAR_AUDIO_PREBUF_MUSIC_WAIT_MS);
                uint64_t pre_deadline = now_m + wait_cap;
                while (!ctx->pb_stop && !ctx->flush_req && !ctx->focus_release_req &&
                       !ctx->tel_probe_req && !ctx->tel_release_req && !ctx->ms_ent_refresh_req &&
                       !ctx->stuck_ann_heal_req &&
                       !ctx->session_hfp_yield_req && !ctx->tel_hfp_restore_req &&
                       ctx->focus_want && !ctx->phone_call_active && !ctx->tel_focus_held) {
                    uint64_t cur_m = au_now_ms();
                    bool cur_low_lat = (au_is_call_duplex_locked(ctx, cur_m) != 0) ||
                                       (au_max_overlay_used_locked(ctx) > 0u) ||
                                       (ctx->overlay_hint_mask != 0);
                    wl_mode = ctx->wireless_mode;
                    prebuf_target = hicar_audio_calc_prebuf_frames_ex(cur_low_lat, wl_mode);
                    avail = au_max_avail_locked(ctx);
                    if (avail >= prebuf_target) break;
                    if (cur_low_lat && !is_low_lat) {
                        uint64_t call_dl = now_m + (uint64_t)(wl_mode ? HICAR_AUDIO_PREBUF_WL_CALL_WAIT_MS
                                                                      : HICAR_AUDIO_PREBUF_CALL_WAIT_MS);
                        if (call_dl < pre_deadline) pre_deadline = call_dl;
                        is_low_lat = true;
                    }
                    if (cur_m >= pre_deadline) break;
                    struct timespec ts;
                    au_make_cond_deadline(&ts, (uint32_t)(pre_deadline - cur_m));
                    int wrc = pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                    if (wrc == ETIMEDOUT) break;
                }
                if (ctx->pb_stop || ctx->flush_req || ctx->focus_release_req ||
                    ctx->tel_probe_req || ctx->tel_release_req || ctx->ms_ent_refresh_req ||
                    ctx->stuck_ann_heal_req ||
                    ctx->session_hfp_yield_req || ctx->tel_hfp_restore_req ||
                    !ctx->focus_want || ctx->phone_call_active || ctx->tel_focus_held) {
                    continue;
                }
                need_prebuf = false;
                avail = au_max_avail_locked(ctx);
                if (avail == 0u) continue;
            } else if (need_prebuf) {
                need_prebuf = false;
            }

            /* v1.9.1 P0-C2: On fresh ALSA start/resume, burst-prefill via hicar_audio_calc_burst_frames()
             * (caps low-lat call/ring burst at <=1920 frames while keeping >=960 frames cushion in ring!). */
            size_t want = 0u;
            if (burst_prefill_on_start) {
                burst_prefill_on_start = false;
                want = hicar_audio_calc_burst_frames(avail, is_low_lat);
            } else {
                want = hicar_audio_calc_pull_frames(avail, false);
            }
            if (want == 0u) {
                uint64_t tail_deadline = au_now_ms() + 12ULL;
                while (!ctx->pb_stop && !ctx->flush_req && !ctx->focus_release_req &&
                       !ctx->tel_probe_req && !ctx->tel_release_req && !ctx->ms_ent_refresh_req &&
                       !ctx->stuck_ann_heal_req &&
                       !ctx->session_hfp_yield_req && !ctx->tel_hfp_restore_req &&
                       ctx->focus_want && !ctx->phone_call_active && !ctx->tel_focus_held) {
                    avail = au_max_avail_locked(ctx);
                    if (avail >= 960u) break;
                    uint64_t cur_m = au_now_ms();
                    if (cur_m >= tail_deadline) break;
                    struct timespec ts;
                    au_make_cond_deadline(&ts, (uint32_t)(tail_deadline - cur_m));
                    int wrc = pthread_cond_timedwait(&ctx->cv, &ctx->mx, &ts);
                    if (wrc == ETIMEDOUT) break;
                }
                if (ctx->pb_stop || ctx->flush_req || ctx->focus_release_req ||
                    ctx->tel_probe_req || ctx->tel_release_req || ctx->ms_ent_refresh_req ||
                    ctx->stuck_ann_heal_req ||
                    ctx->session_hfp_yield_req || ctx->tel_hfp_restore_req ||
                    !ctx->focus_want || ctx->phone_call_active || ctx->tel_focus_held) {
                    continue;
                }
                avail = au_max_avail_locked(ctx);
                want = hicar_audio_calc_pull_frames(avail, true);
                if (want == 0u) continue;
            }

            frames = mixer_pull_locked(ctx, mix_buf, want);
            break;
        }
        int stop_now = ctx->pb_stop;
        au_mutex_unlock(&ctx->mx);

        if (stop_now) {
            close_tel_alsa_worker(ctx);
            close_alsa_worker(ctx);
            if (do_tel_rel) do_tel_focus_release_sync(ctx);
            if (do_hfp_restore) do_hfp_restore_sync(ctx);
            if (do_focus_rel) do_focus_end_sync(ctx);
            break;
        }
        if (do_tel_rel && !do_focus_rel) {
            tel_write_err_streak = 0;
            close_tel_alsa_worker(ctx);
            do_tel_focus_release_sync(ctx);
            continue;
        }
        if (do_hfp_restore && !do_focus_rel) {
            do_hfp_restore_sync(ctx);
            continue;
        }
        if (do_sess_hfp_yield) {
            do_session_hfp_yield_sync(ctx);
            continue;
        }
        if (do_tel_close_only) {
            tel_write_err_streak = 0;
            close_tel_alsa_worker(ctx);
            continue;
        }
        if (do_tel_probe) {
            do_tel_focus_probe_sync(ctx);
            continue;
        }
        if (do_stuck_ann_heal) {
            do_stuck_ann_heal_sync(ctx);
            continue;
        }
        if (do_ms_ent_ref) {
            do_ms_ent_refresh_sync(ctx);
            continue;
        }
        if (do_focus_acq) {
            do_focus_begin_sync(ctx);
            continue;
        }
        if (do_flush) {
            if (do_tel_rel) {
                tel_write_err_streak = 0;
                close_tel_alsa_worker(ctx);
                do_tel_focus_release_sync(ctx);
            }
            if (do_hfp_restore) {
                do_hfp_restore_sync(ctx);
            }
            close_alsa_worker(ctx);
            if (do_focus_rel) do_focus_end_sync(ctx);
            continue;
        }
        if (need_open_tel) {
            if (ensure_tel_alsa_open_worker(ctx) != 0) {
                au_sleep_ms(20);
            } else {
                tel_write_err_streak = 0;
            }
            continue;
        }
        if (need_open_alsa) {
            if (ensure_alsa_open_worker(ctx) != 0) {
                au_sleep_ms(20);
            } else {
                idle_prepare_needed = false;
                burst_prefill_on_start = true;
            }
            continue;
        }
        if (tel_samples > 0u) {
            int tpeak_cur = au_compute_pcm_peak(tel_buf, tel_samples);
            size_t tbytes = tel_samples * sizeof(int16_t);
            ssize_t twr = g_alsa.plugin_write(ctx->tel_pcm, tel_buf, tbytes);
            if (twr < (ssize_t)tbytes) {
                snd_pcm_channel_status_t tst;
                memset(&tst, 0, sizeof(tst));
                tst.channel = SND_PCM_CHANNEL_PLAYBACK;
                if (g_alsa.plugin_status(ctx->tel_pcm, &tst) == 0 &&
                    (tst.status == SND_PCM_STATUS_UNDERRUN || tst.status == SND_PCM_STATUS_READY)) {
                    (void)g_alsa.plugin_prepare(ctx->tel_pcm, SND_PCM_CHANNEL_PLAYBACK);
                    twr = g_alsa.plugin_write(ctx->tel_pcm, tel_buf, tbytes);
                }
            }
            if (twr > 0) {
                uint64_t now_t = au_now_ms();
                au_mutex_lock(&ctx->mx);
                ctx->tel_pcm_bytes_written += (uint64_t)twr;
                ctx->last_tel_peak_abs = tpeak_cur;
                if (tpeak_cur > ctx->window_tel_peak_abs) {
                    ctx->window_tel_peak_abs = tpeak_cur;
                }
                if (ctx->tel_first_wr_ms == 0u) {
                    ctx->tel_first_wr_ms = now_t;
                }
                au_mutex_unlock(&ctx->mx);
                tel_write_err_streak = 0;
            }
            if (twr < (ssize_t)tbytes) {
                int werr = errno;
                au_mutex_lock(&ctx->mx);
                ctx->write_errors++;
                au_mutex_unlock(&ctx->mx);
                tel_write_err_streak++;
                uint64_t now_e = au_now_ms();
                if (last_tel_werr_log_ms == 0 || (now_e - last_tel_werr_log_ms) >= 2000ULL) {
                    last_tel_werr_log_ms = now_e;
                    au_log("WARN ALSA TEL6 write error dev=%s written=%ld/%u errno=%d (%s) streak=%d",
                           HICAR_AUDIO_TEL_DEV, (long)twr, (unsigned)tbytes, werr, strerror(werr),
                           tel_write_err_streak);
                }
                if (tel_write_err_streak >= 5) {
                    tel_write_err_streak = 0;
                    close_tel_alsa_worker(ctx);
                    au_sleep_ms(50);
                }
            }
        } else if (frames > 0u) {
            /* v1.6 P1-3 FIX: After >= 120ms empty-buffer pause, silently prepare an underrun/ready
             * PCM stream before writing the first resumed frame (eliminates 9/9 false pause urun!). */
            if (idle_prepare_needed) {
                idle_prepare_needed = false;
                snd_pcm_channel_status_t pst;
                memset(&pst, 0, sizeof(pst));
                pst.channel = SND_PCM_CHANNEL_PLAYBACK;
                if (g_alsa.plugin_status(ctx->pcm, &pst) == 0 &&
                    (pst.status == SND_PCM_STATUS_UNDERRUN ||
                     pst.status == SND_PCM_STATUS_READY ||
                     pst.status == SND_PCM_STATUS_PAUSED)) {
                    (void)g_alsa.plugin_prepare(ctx->pcm, SND_PCM_CHANNEL_PLAYBACK);
                }
            }

            const void *wptr = mix_buf;
            size_t wbytes = frames * 4u;
            if (ctx->pcm_ch == 1) {
                for (size_t i = 0; i < frames; i++) {
                    mono_buf[i] = (int16_t)(((int32_t)mix_buf[i * 2u] + (int32_t)mix_buf[i * 2u + 1u]) / 2);
                }
                wptr = mono_buf;
                wbytes = frames * 2u;
            }

            ssize_t written = g_alsa.plugin_write(ctx->pcm, wptr, wbytes);
            if (written < (ssize_t)wbytes) {
                snd_pcm_channel_status_t st;
                memset(&st, 0, sizeof(st));
                st.channel = SND_PCM_CHANNEL_PLAYBACK;
                if (g_alsa.plugin_status(ctx->pcm, &st) == 0 &&
                    (st.status == SND_PCM_STATUS_UNDERRUN || st.status == SND_PCM_STATUS_READY)) {
                    au_mutex_lock(&ctx->mx);
                    ctx->underruns++;
                    au_mutex_unlock(&ctx->mx);
                    (void)g_alsa.plugin_prepare(ctx->pcm, SND_PCM_CHANNEL_PLAYBACK);
                    written = g_alsa.plugin_write(ctx->pcm, wptr, wbytes);
                }
            }
            if (written > 0) {
                au_mutex_lock(&ctx->mx);
                ctx->pcm_bytes_written += (uint64_t)written;
                au_mutex_unlock(&ctx->mx);
                write_err_streak = 0;
            }
            if (written < (ssize_t)wbytes) {
                int werr = errno;
                au_mutex_lock(&ctx->mx);
                ctx->write_errors++;
                au_mutex_unlock(&ctx->mx);
                write_err_streak++;
                uint64_t now_e = au_now_ms();
                if (last_werr_log_ms == 0 || (now_e - last_werr_log_ms) >= 2000ULL) {
                    last_werr_log_ms = now_e;
                    au_log("WARN ALSA write error dev=%s written=%ld/%u errno=%d (%s) streak=%d",
                           ctx->dev_name, (long)written, (unsigned)wbytes, werr, strerror(werr),
                           write_err_streak);
                }
                if (write_err_streak >= 5) {
                    write_err_streak = 0;
                    close_alsa_worker(ctx);
                    au_sleep_ms(50);
                }
            }
        } else {
            continue;
        }

        /* P1 periodic 5s runtime audio telemetry heartbeat (covers BOTH MPL8/MPL6 and Mode C TEL6!) */
        uint64_t now_hb = au_now_ms();
        if (now_hb >= last_hb_ms && (now_hb - last_hb_ms) >= 5000ULL) {
            last_hb_ms = now_hb;
            char hb_dev[64];
            int hb_conn, hb_ms_ent, hb_focus, hb_muted, hb_peak, hb_tpeak, hb_cmode, hb_tel, hb_vact, hb_vent;
            int hb_mgain, hb_ovh;
            uint64_t hb_aac, hb_aerr, hb_mus, hb_ov, hb_bytes, hb_tbytes, hb_urun, hb_werr, hb_gdrop, hb_cdrop, hb_rdrop;
            uint64_t hb_crx, hb_treq, hb_tok, hb_yreq, hb_yok, hb_mheal, hb_aheal;
            au_mutex_lock(&ctx->mx);
            au_eval_ms_ent_watchdog_locked(ctx, now_hb);
            snprintf(hb_dev, sizeof(hb_dev), "%s", ctx->dev_name);
            hb_conn   = ctx->active_conn;
            hb_vact   = ctx->veh_active_conn;
            hb_vent   = ctx->veh_active_ent_conn;
            hb_ms_ent = ctx->ms_ent_src;
            hb_focus  = ctx->focus_held;
            hb_muted  = ctx->user_muted;
            hb_cmode  = ctx->call_route_mode;
            hb_tel    = ctx->tel_focus_held;
            hb_peak   = ctx->window_peak_abs;
            ctx->window_peak_abs = 0;
            hb_tpeak  = ctx->window_tel_peak_abs;
            ctx->window_tel_peak_abs = 0;
            hb_mgain  = ctx->last_music_gain_q8;
            hb_ovh    = ctx->overlay_hint_mask;
            hb_aac    = ctx->aac_frames_decoded;
            hb_aerr   = ctx->aac_decode_errors;
            hb_mus    = ctx->music_frames_in;
            hb_ov     = ctx->overlay_frames_in;
            hb_bytes  = ctx->pcm_bytes_written;
            hb_tbytes = ctx->tel_pcm_bytes_written;
            hb_crx    = ctx->call_voice_rx_pkts;
            hb_treq   = ctx->tel_probe_reqs;
            hb_tok    = ctx->tel_probe_ok;
            hb_yreq   = ctx->tel_hfp_yield_reqs;
            hb_yok    = ctx->tel_hfp_yield_ok;
            hb_mheal  = ctx->ms_ent_heals;
            hb_aheal  = ctx->stuck_ann_heals;
            hb_urun   = ctx->underruns;
            hb_werr   = ctx->write_errors;
            hb_gdrop  = ctx->gated_drops;
            hb_cdrop  = ctx->call_yield_drops;
            hb_rdrop  = ctx->ring_drops;
            au_mutex_unlock(&ctx->mx);
            au_log("HB dev=%s conn=%d vact=%d vent=%d ms_ent=%d focus=%d muted=%d cmode=%d tel=%d aac_dec=%llu(err=%llu) "
                   "music_in=%llu ov_in=%llu pcm_KB=%llu tel_KB=%llu call_rx=%llu tel_req=%llu/%llu yld=%llu/%llu heal=%llu/%llu "
                   "peak=%d tpeak=%d urun=%llu write_err=%llu rdrop=%llu gdrop=%llu cdrop=%llu mg=%d ovh=0x%x",
                   hb_dev, hb_conn, hb_vact, hb_vent, hb_ms_ent, hb_focus, hb_muted, hb_cmode, hb_tel,
                   (unsigned long long)hb_aac, (unsigned long long)hb_aerr,
                   (unsigned long long)hb_mus, (unsigned long long)hb_ov,
                   (unsigned long long)(hb_bytes / 1024ULL), (unsigned long long)(hb_tbytes / 1024ULL),
                   (unsigned long long)hb_crx,
                   (unsigned long long)hb_tok, (unsigned long long)hb_treq,
                   (unsigned long long)hb_yok, (unsigned long long)hb_yreq,
                   (unsigned long long)hb_aheal, (unsigned long long)hb_mheal,
                   hb_peak, hb_tpeak, (unsigned long long)hb_urun, (unsigned long long)hb_werr,
                   (unsigned long long)hb_rdrop, (unsigned long long)hb_gdrop, (unsigned long long)hb_cdrop,
                   hb_mgain, hb_ovh);
        }
    }
    return NULL;
}

static bool au_load_mic_dev_override(char *out, size_t out_cap) {
    if (!out || out_cap < 16u) return false;
    const char *paths[2] = { "/tmp/hicar_mic_dev", "/mnt/persist_new/vw_hicar/mic.conf" };
    for (int i = 0; i < 2; i++) {
        FILE *fp = fopen(paths[i], "rb");
        if (!fp) continue;
        char line[96];
        bool ok = false;
        while (fgets(line, sizeof(line), fp) != NULL) {
            char *p = line;
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '\0' || *p == '#' || *p == '\r' || *p == '\n') continue;
            if (strncmp(p, "mic_dev=", 8) == 0) p += 8;
            else if (strncmp(p, "dev=", 4) == 0) p += 4;
            char *end = p;
            while (*end && *end != '\r' && *end != '\n' && *end != ' ' && *end != '\t' && *end != '#') end++;
            *end = '\0';
            if (*p == '\0') continue;
            if (strncmp(p, "/dev/snd/", 9) == 0) {
                snprintf(out, out_cap, "%s", p);
            } else {
                snprintf(out, out_cap, "/dev/snd/%s", p);
            }
            ok = true;
            break;
        }
        fclose(fp);
        if (ok) return true;
    }
    return false;
}

static snd_pcm_t *au_open_and_prep_mic(const char *dev_path, int want_rate, int want_ch,
                                       size_t *out_want_bytes) {
    snd_pcm_t *pcm = NULL;
    int rc = g_alsa.open_name(&pcm, (char *)dev_path, SND_PCM_OPEN_CAPTURE);
    if (rc < 0 || !pcm) {
        au_log("WARN open MIC %s failed rc=%d", dev_path, rc);
        return NULL;
    }

    snd_pcm_channel_info_t ci;
    memset(&ci, 0, sizeof(ci));
    ci.channel = SND_PCM_CHANNEL_CAPTURE;
    int irc = g_alsa.plugin_info(pcm, &ci);

    snd_pcm_channel_params_t pp;
    memset(&pp, 0, sizeof(pp));
    pp.mode = SND_PCM_MODE_BLOCK;
    pp.channel = SND_PCM_CHANNEL_CAPTURE;
    pp.start_mode = SND_PCM_START_GO;
    pp.stop_mode = SND_PCM_STOP_STOP;
    pp.buf.block.frag_size = 640; /* 20ms @ 16kHz mono S16_LE */
    if (ci.max_fragment_size > 0 && ci.max_fragment_size < pp.buf.block.frag_size) {
        pp.buf.block.frag_size = ci.max_fragment_size;
    }
    if (pp.buf.block.frag_size < 256) pp.buf.block.frag_size = 256;
    pp.buf.block.frags_max = 6;
    pp.buf.block.frags_min = 1;
    pp.format.interleave = 1;
    pp.format.rate = (want_rate >= 8000 && want_rate <= 48000) ? want_rate : (int)HICAR_AUDIO_MIC_RATE;
    pp.format.voices = (want_ch == 1 || want_ch == 2) ? want_ch : (int)HICAR_AUDIO_MIC_CHANNELS;
    pp.format.format = SND_PCM_SFMT_S16_LE;

    int prc = g_alsa.plugin_params(pcm, &pp);
    int rrc = (prc >= 0) ? g_alsa.plugin_prepare(pcm, SND_PCM_CHANNEL_CAPTURE) : -1;
    if (prc < 0 || rrc < 0) {
        au_log("WARN MIC %s params/prepare failed (params_rc=%d prep_rc=%d rate=%d ch=%d)",
               dev_path, prc, rrc, pp.format.rate, pp.format.voices);
        g_alsa.close(pcm);
        return NULL;
    }
    if (g_alsa.capture_go) (void)g_alsa.capture_go(pcm);

    size_t want_bytes = (size_t)pp.format.rate * (size_t)pp.format.voices * 2u / 50u; /* 20ms */
    if (want_bytes < 320u) want_bytes = 320u;
    if (want_bytes > 1280u) want_bytes = 1280u;
    if (out_want_bytes) *out_want_bytes = want_bytes;

    au_log("MIC capture ready dev=%s rate=%dHz ch=%d fmt=%d frag=%d want=%zuB (info_rc=%d ci_fmts=0x%x)",
           dev_path, pp.format.rate, pp.format.voices, pp.format.format,
           pp.buf.block.frag_size, want_bytes, irc, (unsigned)ci.formats);
    return pcm;
}

static int au_mic_dev_to_conn(const char *dev_path) {
    if (!dev_path) return -1;
    if (strstr(dev_path, "MIC6") != NULL) return 169;
    if (strstr(dev_path, "MIC3") != NULL) return 159;
    if (strstr(dev_path, "SDS_UL") != NULL) return 113;
    return -1;
}

static bool au_mic_route_ctrl(hicar_audio_t *ctx, const char *op, int conn) {
    if (!ctx || !op || conn <= 0) return false;
    char path[96];
    char resp[256];
    resp[0] = '\0';
    snprintf(path, sizeof(path), "/mic/route?op=%s&conn=%d", op, conn);
    int code = au_ctx_http_get(ctx, HICAR_AUDIO_FOCUS_PORT_PRIMARY, path,
                               resp, sizeof(resp), 1200);
    bool ok = (code == 200 && strncmp(resp, "OK:", 3) == 0);
    if (ok) {
        au_log("MIC route %s conn=%d via :%d -> http=%d resp=%s",
               op, conn, HICAR_AUDIO_FOCUS_PORT_PRIMARY, code, resp);
    } else {
        au_log("WARN MIC route %s conn=%d via :%d -> http=%d resp=%s",
               op, conn, HICAR_AUDIO_FOCUS_PORT_PRIMARY, code, resp[0] ? resp : "(empty)");
    }
    return ok;
}

static snd_pcm_t *au_open_mic_with_route(hicar_audio_t *ctx, const char *dev_path,
                                         int want_rate, int want_ch,
                                         size_t *out_want_bytes, int *io_held_conn) {
    int want_conn = au_mic_dev_to_conn(dev_path);
    int held_conn = io_held_conn ? *io_held_conn : -1;
    if (held_conn > 0 && held_conn != want_conn) {
        (void)au_mic_route_ctrl(ctx, "stop", held_conn);
        held_conn = -1;
        if (io_held_conn) *io_held_conn = -1;
    }
    if (want_conn > 0 && held_conn != want_conn) {
        if (au_mic_route_ctrl(ctx, "start", want_conn)) {
            held_conn = want_conn;
            if (io_held_conn) *io_held_conn = held_conn;
            au_sleep_ms(30);
        }
    }
    return au_open_and_prep_mic(dev_path, want_rate, want_ch, out_want_bytes);
}

static void *mic_capture_worker_main(void *arg) {
    hicar_audio_t *ctx = (hicar_audio_t *)arg;
    au_boost_thread_prio_qnx(2, "mic");
    snd_pcm_t *pcm = NULL;
    int held_mic_conn = -1;

    if (load_alsa_api() != 0 || !g_alsa.plugin_read) {
        au_log("WARN MIC capture unavailable (libasound missing plugin_read)");
        goto cleanup;
    }

    char override_dev[64];
    bool has_override = au_load_mic_dev_override(override_dev, sizeof(override_dev));
    const char *cands[3];
    int cand_count = 0;
    if (has_override) {
        cands[cand_count++] = override_dev;
        au_log("MIC override active: %s", override_dev);
    } else {
        cands[cand_count++] = ctx->mic_dev;
        if (strcmp(ctx->mic_dev, HICAR_AUDIO_MIC_FALLBACK_DEV) != 0) {
            cands[cand_count++] = HICAR_AUDIO_MIC_FALLBACK_DEV;
        }
        if (strcmp(ctx->mic_dev, "/dev/snd/SDS_UL") != 0) {
            cands[cand_count++] = "/dev/snd/SDS_UL";
        }
    }

    int cand_idx = 0;
    size_t want_bytes = 640u;
    char opened_dev[64];
    opened_dev[0] = '\0';
    while (cand_idx < cand_count && !pcm) {
        snprintf(opened_dev, sizeof(opened_dev), "%s", cands[cand_idx]);
        pcm = au_open_mic_with_route(ctx, opened_dev, ctx->mic_rate, ctx->mic_ch,
                                     &want_bytes, &held_mic_conn);
        if (!pcm) cand_idx++;
    }
    if (!pcm) {
        au_log("ERR open MIC failed on all %d candidate(s)", cand_count);
        goto cleanup;
    }

    uint8_t buf[1280];
    uint32_t silent_blocks = 0u;
    bool first_nz_logged = false;
    bool all_silent_warned = false;

    while (!ctx->mic_stop) {
        ssize_t n = g_alsa.plugin_read(pcm, buf, want_bytes);
        if (n > 0) {
            if (!first_nz_logged) {
                int blk_peak = au_compute_pcm_peak((const int16_t *)buf, (size_t)n / 2u);
                if (blk_peak > 0) {
                    first_nz_logged = true;
                    au_log("MIC first non-zero audio dev=%s conn=%d peak=%d after_blocks=%u",
                           opened_dev, held_mic_conn, blk_peak, (unsigned)silent_blocks);
                } else {
                    silent_blocks++;
                    if (silent_blocks >= 50u) {
                        if (!has_override && (cand_idx + 1) < cand_count) {
                            au_log("WARN MIC %s returned pure silence (%u blocks peak=0) -> probing fallback %s",
                                   opened_dev, (unsigned)silent_blocks, cands[cand_idx + 1]);
                            (void)g_alsa.plugin_flush(pcm, SND_PCM_CHANNEL_CAPTURE);
                            g_alsa.close(pcm);
                            pcm = NULL;
                            silent_blocks = 0u;
                            cand_idx++;
                            while (cand_idx < cand_count && !pcm) {
                                snprintf(opened_dev, sizeof(opened_dev), "%s", cands[cand_idx]);
                                pcm = au_open_mic_with_route(ctx, opened_dev, ctx->mic_rate, ctx->mic_ch,
                                                             &want_bytes, &held_mic_conn);
                                if (!pcm) cand_idx++;
                            }
                            if (!pcm) {
                                au_log("ERR all fallback MIC nodes failed to open");
                                goto cleanup;
                            }
                            continue;
                        } else if (!all_silent_warned) {
                            all_silent_warned = true;
                            au_log("WARN MIC %s still pure silence (%u blocks peak=0); no active non-zero node found (likely missing OEM DSI voice/mic route)",
                                   opened_dev, (unsigned)silent_blocks);
                        }
                    }
                }
            }
            au_mic_emit_pcm_block(ctx, buf, (size_t)n);
        } else {
            snd_pcm_channel_status_t st;
            memset(&st, 0, sizeof(st));
            st.channel = SND_PCM_CHANNEL_CAPTURE;
            if (g_alsa.plugin_status(pcm, &st) == 0 && st.status == SND_PCM_STATUS_OVERRUN) {
                (void)g_alsa.plugin_prepare(pcm, SND_PCM_CHANNEL_CAPTURE);
                if (g_alsa.capture_go) (void)g_alsa.capture_go(pcm);
            } else {
                au_sleep_ms(5);
            }
        }
    }

    (void)g_alsa.plugin_flush(pcm, SND_PCM_CHANNEL_CAPTURE);
    g_alsa.close(pcm);
    pcm = NULL;

cleanup:
    if (held_mic_conn > 0) {
        (void)au_mic_route_ctrl(ctx, "stop", held_mic_conn);
        held_mic_conn = -1;
    }
    /* v1.8.0 P1 FIX: ALWAYS clear mic_active on EVERY exit path (early open/params failure
     * OR normal stop) while keeping mic_started intact so next hicar_audio_mic_start() sees
     * can_reuse==0, safely joins this exited thread via hicar_audio_mic_stop(), and reopens
     * MIC6 cleanly without zombie lock-out or permanent playback muting! */
    au_mutex_lock(&ctx->mx);
    ctx->mic_active = 0;
    au_mutex_unlock(&ctx->mx);
    return NULL;
}

#endif /* HICAR_AUDIO_QNX_ALSA */

/* ---- Public API ---- */

hicar_audio_t *hicar_audio_create(const hicar_audio_config_t *cfg) {
    hicar_audio_t *ctx = (hicar_audio_t *)calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    au_mutex_init(&ctx->mx);
    ctx->volume_0_100 = 100;
    ctx->mute = 0;
    ctx->ms_ent_src = -1;
    ctx->last_logged_ms_ent_src = -2;
    ctx->veh_active_conn = -1;
    ctx->veh_active_ent_conn = -1;
    ctx->use_tel6_override = -1;
    snprintf(ctx->use_tel6_path, sizeof(ctx->use_tel6_path), "%s", HICAR_AUDIO_USE_TEL6_FLAG_PATH);
    snprintf(ctx->no_ann_heal_path, sizeof(ctx->no_ann_heal_path), "%s", HICAR_AUDIO_NO_ANN_HEAL_PATH);
    snprintf(ctx->wd_disable_path, sizeof(ctx->wd_disable_path), "%s", HICAR_AUDIO_NO_SILENCE_WD_PATH);
    for (int i = 0; i < 4; i++) {
        ctx->pcm_fmt[i].sample_rate = (int)HICAR_AUDIO_OUT_RATE;
        ctx->pcm_fmt[i].channels    = (int)HICAR_AUDIO_OUT_CHANNELS;
        ctx->pcm_fmt[i].big_endian  = false;
    }
    ctx->split_bus = HICAR_AUDIO_BUS_PROMPT;
    ctx->use_tel6_cached = au_flag_exists(ctx->use_tel6_path) ? 1 : 0;
    ctx->use_tel6_checked_ms = au_ctx_now_ms(ctx);
    if (ctx->use_tel6_checked_ms == 0u) ctx->use_tel6_checked_ms = 1u;
    if (!cfg || cfg->mic_duck_q8 == 0) {
        ctx->mic_duck_q8 = HICAR_AUDIO_GAIN_MIC_MUSIC_DUCK_Q8; /* -24.08 dB local AEC ducking */
    } else if (cfg->mic_duck_q8 < 0) {
        ctx->mic_duck_q8 = 0; /* HICAR_AUDIO_MIC_DUCK_MUTE (-1) -> hard mute */
    } else {
        ctx->mic_duck_q8 = (cfg->mic_duck_q8 <= 64) ? cfg->mic_duck_q8 : 64;
    }

    int want_worker = cfg ? cfg->start_worker : 1;
    /* Host unit-test manual pull mode (start_worker==0) starts with focus_want=1 so existing
     * tests can push PCM/AAC directly while focus_end() still exercises the P1 gate cleanly.
     * Production QNX mode (start_worker!=0) starts with focus_want=0 until focus_begin(). */
    ctx->focus_want = (want_worker == 0) ? 1 : 0;

    if (cfg && cfg->force_dev_path && cfg->force_dev_path[0]) {
        snprintf(ctx->force_dev_path, sizeof(ctx->force_dev_path), "%s", cfg->force_dev_path);
    } else {
        snprintf(ctx->force_dev_path, sizeof(ctx->force_dev_path), "%s", HICAR_AUDIO_FORCE_DEV_PATH);
    }

    bool has_explicit_dev = (cfg && cfg->playback_dev && cfg->playback_dev[0] &&
                             strcmp(cfg->playback_dev, "auto") != 0);
    bool has_explicit_conn = (cfg && cfg->dsi_conn_id > 0);

    if (has_explicit_dev && has_explicit_conn) {
        ctx->pref_conn = cfg->dsi_conn_id;
        ctx->active_conn = cfg->dsi_conn_id;
        snprintf(ctx->pref_dev, sizeof(ctx->pref_dev), "%s", cfg->playback_dev);
        snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", cfg->playback_dev);
    } else if (has_explicit_conn) {
        /* Auto-pair device with forced DSI conn so we NEVER mix MPL6 + conn=167! */
        ctx->pref_conn = cfg->dsi_conn_id;
        ctx->active_conn = cfg->dsi_conn_id;
        const char *matched_dev = hicar_audio_dev_for_conn(cfg->dsi_conn_id);
        snprintf(ctx->pref_dev, sizeof(ctx->pref_dev), "%s",
                 matched_dev ? matched_dev : HICAR_AUDIO_DEFAULT_DEV);
        snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", ctx->pref_dev);
    } else if (has_explicit_dev) {
        /* Auto-pair DSI conn with forced playback device */
        int matched_conn = hicar_audio_conn_for_dev(cfg->playback_dev);
        ctx->pref_conn = (matched_conn > 0) ? matched_conn : HICAR_AUDIO_DEFAULT_CONN;
        ctx->active_conn = ctx->pref_conn;
        snprintf(ctx->pref_dev, sizeof(ctx->pref_dev), "%s", cfg->playback_dev);
        snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", cfg->playback_dev);
    } else {
        ctx->pref_conn = -1;
        char rt_dev[64];
        int rt_conn = -1;
        if (au_read_force_override(ctx->force_dev_path, rt_dev, sizeof(rt_dev), &rt_conn)) {
            ctx->active_conn = rt_conn;
            snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", rt_dev);
        } else {
            ctx->active_conn = HICAR_AUDIO_DEFAULT_CONN;
            snprintf(ctx->dev_name, sizeof(ctx->dev_name), "%s", HICAR_AUDIO_DEFAULT_DEV);
        }
    }

    if (cfg && cfg->mic_dev && cfg->mic_dev[0]) {
        snprintf(ctx->mic_dev, sizeof(ctx->mic_dev), "%s", cfg->mic_dev);
    } else {
        snprintf(ctx->mic_dev, sizeof(ctx->mic_dev), "%s", HICAR_AUDIO_MIC_DEFAULT_DEV);
    }

#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_init(&ctx->cv, NULL);
    if (want_worker) {
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 262144);
        if (pthread_create(&ctx->pb_th, &attr, playback_worker_main, ctx) == 0) {
            ctx->pb_started = 1;
        }
        pthread_attr_destroy(&attr);
    }
#endif
    return ctx;
}

void hicar_audio_destroy(hicar_audio_t *ctx) {
    if (!ctx) return;
    hicar_audio_mic_stop(ctx);
#ifdef HICAR_AUDIO_QNX_ALSA
    if (ctx->pb_started) {
        au_mutex_lock(&ctx->mx);
        ctx->focus_want = 0;
        ctx->pb_stop = 1;
        pthread_cond_signal(&ctx->cv);
        au_mutex_unlock(&ctx->mx);
        pthread_join(ctx->pb_th, NULL);
        ctx->pb_started = 0;
    }
    pthread_cond_destroy(&ctx->cv);
#endif
    aac_dec_close(&ctx->wfd_aac);
    aac_dec_close(&ctx->media_aac);
    au_mutex_destroy(&ctx->mx);
    free(ctx);
}

int hicar_audio_feed_adts(hicar_audio_t *ctx, const uint8_t *adts_frame, size_t len) {
    if (!ctx || !adts_frame || len < 7u) return -1;

    int16_t pcm_buf[8192];
    int sr = 0, ch = 0;
    uint64_t now_m = au_ctx_now_ms(ctx);

    au_mutex_lock(&ctx->mx);
    if (!ctx->focus_want) {
        ctx->gated_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }
    if (ctx->phone_call_active) {
        ctx->call_yield_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }
    int frames = aac_decode_single_adts(&ctx->wfd_aac, adts_frame, len,
                                        pcm_buf, 8192u, &sr, &ch);
    if (frames < 0) {
        ctx->aac_decode_errors++;
        au_mutex_unlock(&ctx->mx);
        return -1;
    }
    if (frames > 0) {
        int frame_peak = au_compute_pcm_peak(pcm_buf, (size_t)frames * (size_t)(ch > 0 ? ch : 2));
        ctx->aac_frames_decoded++;
        size_t pushed = bus_push_resampled(&ctx->music_bus, sr, ch, pcm_buf, (size_t)frames, &ctx->ring_drops);
        ctx->music_frames_in += (uint64_t)pushed;
        au_record_music_activity_locked(ctx, frame_peak, now_m, true);
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
    return frames;
}

int hicar_audio_push_media_pcm(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type,
                               int sample_rate, int channels,
                               const int16_t *pcm, size_t num_frames) {
    if (!ctx || !pcm || num_frames == 0) return -1;

    uint64_t now_m = au_ctx_now_ms(ctx);
    int is_duplex = is_call_duplex_stream(stream_type);
    int is_voice = is_call_voice_stream(stream_type);
    int eff_ch_in = (channels == 1) ? 1 : 2;
    int frame_peak_in = (is_voice || !is_overlay_stream(stream_type))
                      ? au_compute_pcm_peak(pcm, num_frames * (size_t)eff_ch_in) : 0;

    au_mutex_lock(&ctx->mx);
    if (is_voice) {
        ctx->call_voice_rx_pkts++;
        if (ctx->call_first_rx_ms == 0u) {
            ctx->call_first_rx_ms = now_m;
        }
        au_record_call_voice_nz_locked(ctx, frame_peak_in, sample_rate, eff_ch_in, now_m);
    }
    bool use_tel6 = au_is_tel6_enabled_locked(ctx);
    /* v1.9.1 P0 FIX (Call #1): Allow active HiCar call voice/ring streams during call_session_active
     * even if focus_want==0 transiently (e.g. deferred on HFP entry), so voice/ring is NEVER gated
     * into gdrop while HFP yield / focus reacquire is completing! */
    bool call_voice_bypass = (is_duplex != 0) && (ctx->call_session_active != 0) &&
                             (ctx->manual_phone_call_yield == 0);
    if (!ctx->focus_want && !call_voice_bypass) {
        ctx->gated_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }

    if (is_duplex) {
        ctx->has_call_pcm = 1;
        ctx->last_call_pcm_ms = now_m;
    }
    if (is_voice) {
        ctx->has_call_voice_pcm = 1;
        ctx->last_call_voice_pcm_ms = now_m;
        if (ctx->veh_hfp_active || ctx->tel_focus_held || ctx->tel_probe_req ||
            (use_tel6 && !ctx->focus_want)) {
            if (!ctx->tel_focus_held) {
                ctx->call_voice_rx_frames++;
            }
            if (use_tel6 || ctx->tel_focus_held) {
                size_t tel_pushed = tel_bus_push_downmixed_16k(&ctx->tel_bus, sample_rate, channels, pcm, num_frames);
                if (frame_peak_in > ctx->window_tel_peak_abs) {
                    ctx->window_tel_peak_abs = frame_peak_in;
                }
                ctx->last_tel_peak_abs = frame_peak_in;
                au_eval_call_route_locked(ctx, now_m);
                if (ctx->tel_focus_held) {
                    ctx->overlay_frames_in += (uint64_t)tel_pushed;
#ifdef HICAR_AUDIO_QNX_ALSA
                    pthread_cond_signal(&ctx->cv);
#endif
                    au_mutex_unlock(&ctx->mx);
                    return (int)tel_pushed;
                }
            } else {
                au_eval_call_route_locked(ctx, now_m);
            }
            ctx->call_yield_drops++;
            au_mutex_unlock(&ctx->mx);
            return 0;
        }
        if (ctx->phone_call_active) {
            ctx->call_yield_drops++;
            au_mutex_unlock(&ctx->mx);
            return 0;
        }
        au_eval_call_route_locked(ctx, now_m);
    } else if (ctx->phone_call_active) {
        ctx->call_yield_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    } else if (is_duplex) {
        au_eval_call_route_locked(ctx, now_m);
    }

    /* v1.9.1 P0-C1: Drop trailing RING packets arriving after call connected (type=1/2 START)
     * so Samsung's 213ms post-answer ring tail never pollutes the first spoken word! */
    if (stream_type == HICAR_AUDIO_STREAM_RING && ctx->call_voice_started &&
        (ctx->call_stream_active_mask & (1 << (int)HICAR_AUDIO_STREAM_RING)) == 0) {
        au_mutex_unlock(&ctx->mx);
        return 0;
    }

    size_t pushed = 0;
    if (is_overlay_stream(stream_type)) {
        hicar_pcm_bus_t *dst_bus = au_select_overlay_bus(ctx, stream_type);
        pushed = bus_push_resampled(dst_bus, sample_rate, channels, pcm, num_frames, &ctx->ring_drops);
        ctx->overlay_frames_in += (uint64_t)pushed;
    } else {
        pushed = bus_push_resampled(&ctx->music_bus, sample_rate, channels, pcm, num_frames, &ctx->ring_drops);
        ctx->music_frames_in += (uint64_t)pushed;
        au_record_music_activity_locked(ctx, frame_peak_in, now_m, false);
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
    return (int)pushed;
}

int hicar_audio_push_media_adts(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type,
                                const uint8_t *adts_frame, size_t len) {
    if (!ctx || !adts_frame || len < 7u) return -1;

    int16_t pcm_buf[8192];
    int sr = 0, ch = 0;
    uint64_t now_m = au_ctx_now_ms(ctx);
    int is_duplex = is_call_duplex_stream(stream_type);
    int is_voice = is_call_voice_stream(stream_type);

    au_mutex_lock(&ctx->mx);
    if (is_voice) {
        ctx->call_voice_rx_pkts++;
        if (ctx->call_first_rx_ms == 0u) {
            ctx->call_first_rx_ms = now_m;
        }
    }
    bool call_voice_bypass = (is_voice != 0) && (ctx->call_session_active != 0) &&
                             (ctx->manual_phone_call_yield == 0);
    if (!ctx->focus_want && !call_voice_bypass) {
        ctx->gated_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }
    if (!is_voice && ctx->phone_call_active) {
        ctx->call_yield_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }
    if (is_voice && ctx->phone_call_active &&
        !ctx->veh_hfp_active && !ctx->tel_focus_held && !ctx->tel_probe_req && ctx->focus_want) {
        ctx->call_yield_drops++;
        au_mutex_unlock(&ctx->mx);
        return 0;
    }

    hicar_aac_dec_t *dec = is_overlay_stream(stream_type) ? &ctx->media_aac : &ctx->wfd_aac;
    int frames = aac_decode_single_adts(dec, adts_frame, len, pcm_buf, 8192u, &sr, &ch);
    if (frames < 0) {
        ctx->aac_decode_errors++;
        au_mutex_unlock(&ctx->mx);
        return -1;
    }
    if (frames > 0) {
        ctx->aac_frames_decoded++;
        bool use_tel6 = au_is_tel6_enabled_locked(ctx);
        int dec_ch = (ch > 0) ? ch : 2;
        int frame_peak = au_compute_pcm_peak(pcm_buf, (size_t)frames * (size_t)dec_ch);
        if (is_duplex) {
            ctx->has_call_pcm = 1;
            ctx->last_call_pcm_ms = now_m;
        }
        if (is_voice) {
            ctx->has_call_voice_pcm = 1;
            ctx->last_call_voice_pcm_ms = now_m;
            au_record_call_voice_nz_locked(ctx, frame_peak, sr, dec_ch, now_m);
            if (ctx->veh_hfp_active || ctx->tel_focus_held || ctx->tel_probe_req ||
                (use_tel6 && !ctx->focus_want)) {
                if (!ctx->tel_focus_held) {
                    ctx->call_voice_rx_frames++;
                }
                if (use_tel6 || ctx->tel_focus_held) {
                    size_t tel_pushed = tel_bus_push_downmixed_16k(&ctx->tel_bus, sr, ch, pcm_buf, (size_t)frames);
                    if (frame_peak > ctx->window_tel_peak_abs) {
                        ctx->window_tel_peak_abs = frame_peak;
                    }
                    ctx->last_tel_peak_abs = frame_peak;
                    au_eval_call_route_locked(ctx, now_m);
                    if (ctx->tel_focus_held) {
                        ctx->overlay_frames_in += (uint64_t)tel_pushed;
#ifdef HICAR_AUDIO_QNX_ALSA
                        pthread_cond_signal(&ctx->cv);
#endif
                        au_mutex_unlock(&ctx->mx);
                        return frames;
                    }
                } else {
                    au_eval_call_route_locked(ctx, now_m);
                }
                ctx->call_yield_drops++;
                au_mutex_unlock(&ctx->mx);
                return 0;
            }
            au_eval_call_route_locked(ctx, now_m);
        } else if (is_duplex) {
            au_eval_call_route_locked(ctx, now_m);
        }

        if (is_overlay_stream(stream_type)) {
            if (!(stream_type == HICAR_AUDIO_STREAM_RING && ctx->call_voice_started &&
                  (ctx->call_stream_active_mask & (1 << (int)HICAR_AUDIO_STREAM_RING)) == 0)) {
                hicar_pcm_bus_t *dst_bus = au_select_overlay_bus(ctx, stream_type);
                size_t pushed = bus_push_resampled(dst_bus, sr, ch, pcm_buf, (size_t)frames, &ctx->ring_drops);
                ctx->overlay_frames_in += (uint64_t)pushed;
            }
        } else {
            size_t pushed = bus_push_resampled(&ctx->music_bus, sr, ch, pcm_buf, (size_t)frames, &ctx->ring_drops);
            ctx->music_frames_in += (uint64_t)pushed;
            au_record_music_activity_locked(ctx, frame_peak, now_m, true);
        }
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
    return frames;
}

void hicar_audio_set_stream_state(hicar_audio_t *ctx, hicar_audio_stream_type_t stream_type, bool playing) {
    if (!ctx) return;
    int bit = 1 << ((int)stream_type & 31);
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    if (is_overlay_stream(stream_type) && stream_type != HICAR_AUDIO_STREAM_MICROPHONE) {
        if (playing) ctx->overlay_hint_mask |= bit;
        else         ctx->overlay_hint_mask &= ~bit;
    }
    if (is_call_duplex_stream(stream_type)) {
        if (playing) {
            ctx->call_stream_active_mask |= bit;
            ctx->has_call_pcm = 1;
            ctx->last_call_pcm_ms = now_m;
        } else {
            ctx->call_stream_active_mask &= ~bit;
        }
    }
    if (is_call_voice_stream(stream_type)) {
        if (playing) {
            ctx->call_voice_stream_mask |= bit;
            ctx->call_voice_started = 1;
            /* Clear stale RING bit & ring_bus so S26U's +213ms post-answer trailing type=4
             * packets (arriving before type=4 STOP) are dropped immediately! If a new 2nd
             * incoming call arrives later, its type=4 START naturally re-arms bit 4 above. */
            ctx->call_stream_active_mask &= ~(1 << (int)HICAR_AUDIO_STREAM_RING);
            bus_reset(&ctx->ring_bus);
        } else {
            ctx->call_voice_stream_mask &= ~bit;
            if (ctx->call_voice_stream_mask == 0) {
                ctx->call_voice_started = 0;
                ctx->has_call_voice_pcm = 0;
                ctx->last_call_voice_pcm_ms = 0u;
                ctx->call_voice_rx_frames = 0u;
            }
        }
    } else if (stream_type == HICAR_AUDIO_STREAM_RING && !playing) {
        bus_reset(&ctx->ring_bus);
    }
    if (is_call_duplex_stream(stream_type)) {
        au_eval_call_route_locked(ctx, now_m);
    }
    au_mutex_unlock(&ctx->mx);
}

size_t hicar_audio_calc_pull_frames(size_t avail, bool timed_out) {
    if (avail == 0u) return 0u;
    if (avail >= 960u) return 960u;
    return timed_out ? avail : 0u;
}

size_t hicar_audio_calc_prebuf_frames_ex(bool is_call_or_overlay, bool wireless) {
    if (wireless) {
        return is_call_or_overlay ? (size_t)HICAR_AUDIO_PREBUF_WL_CALL_FRAMES
                                  : (size_t)HICAR_AUDIO_PREBUF_WL_MUSIC_FRAMES;
    }
    return is_call_or_overlay ? (size_t)HICAR_AUDIO_PREBUF_CALL_FRAMES
                              : (size_t)HICAR_AUDIO_PREBUF_MUSIC_FRAMES;
}

size_t hicar_audio_calc_prebuf_frames(bool is_call_or_overlay) {
    return hicar_audio_calc_prebuf_frames_ex(is_call_or_overlay, false);
}

void hicar_audio_set_wireless_mode(hicar_audio_t *ctx, bool wireless) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->wireless_mode = wireless;
    au_mutex_unlock(&ctx->mx);
}

bool hicar_audio_is_wireless_mode(const hicar_audio_t *ctx) {
    if (!ctx) return false;
    hicar_audio_t *m = (hicar_audio_t *)ctx;
    au_mutex_lock(&m->mx);
    bool wl = m->wireless_mode;
    au_mutex_unlock(&m->mx);
    return wl;
}

size_t hicar_audio_calc_burst_frames(size_t avail, bool is_low_lat) {
    if (is_low_lat) {
        /* Cap initial low-lat burst at 1920 frames (40ms) and ALWAYS leave >=960 frames (20ms)
         * jitter cushion in the ring so 40ms S26U call/ring packets never drain to zero! */
        if (avail >= 2880u) return 1920u;
        if (avail >= 1920u) return 960u;
        return hicar_audio_calc_pull_frames(avail, false);
    }
    if (avail >= 2880u) return 2880u;
    if (avail >= 1920u) return 1920u;
    return hicar_audio_calc_pull_frames(avail, false);
}

size_t hicar_audio_tel_pull(hicar_audio_t *ctx, int16_t *out_mono, size_t max_samples) {
    if (!ctx || !out_mono || max_samples == 0u) return 0u;
    au_mutex_lock(&ctx->mx);
    size_t n = tel_bus_pull_locked(&ctx->tel_bus, out_mono, max_samples);
    au_mutex_unlock(&ctx->mx);
    return n;
}

static size_t mixer_pull_locked(hicar_audio_t *ctx, int16_t *out_stereo, size_t num_frames) {
    if (ctx->phone_call_active || ctx->mute) {
        memset(out_stereo, 0, num_frames * 2u * sizeof(int16_t));
        ctx->overlay_ducking_active = 0;
        return num_frames;
    }

    /* Independent anti-drift smooth 1-frame micro-trim per bus when watermark exceeds 160ms */
    (void)bus_check_drift_trim(&ctx->music_bus, &ctx->drift_trims);
    (void)bus_check_drift_trim(&ctx->voice_bus, &ctx->drift_trims);
    (void)bus_check_drift_trim(&ctx->ring_bus, &ctx->drift_trims);
    (void)bus_check_drift_trim(&ctx->prompt_bus, &ctx->drift_trims);

    int vol = ctx->volume_0_100;
    if (vol < 0) vol = 0;
    if (vol > 100) vol = 100;
    int mic_on = ctx->mic_active ? 1 : 0;
    int mic_q8 = ctx->mic_duck_q8;
    uint64_t now_m = au_ctx_now_ms(ctx);
    int call_duplex = au_is_call_duplex_locked(ctx, now_m);

    int duck_active_any = 0;
    int32_t peak_abs = 0;
    int last_mgain_q8 = HICAR_AUDIO_GAIN_FULL_Q8;
    const int ai_bit = 1 << ((int)HICAR_AUDIO_STREAM_AI_ASSISTANT & 31);
    int ai_hint = (ctx->overlay_hint_mask & ai_bit) != 0;
    int non_ai_hint = (ctx->overlay_hint_mask & ~ai_bit) != 0;
    for (size_t i = 0; i < num_frames; i++) {
        int16_t ml = 0, mr = 0;
        int16_t vl = 0, vr = 0;
        int16_t rl = 0, rr = 0;
        int16_t pl = 0, pr = 0;
        (void)bus_pop_one(&ctx->music_bus, &ml, &mr);
        int has_v = bus_pop_one(&ctx->voice_bus, &vl, &vr);
        int has_r = bus_pop_one(&ctx->ring_bus, &rl, &rr);
        int has_p = bus_pop_one(&ctx->prompt_bus, &pl, &pr);
        int has_ov = (has_v || has_r || has_p);

        int has_ov_audio = 0;
        int duck_now = 0;
        if (has_ov) {
            ctx->overlay_hold_frames = 3840; /* 80ms smooth hold between TTS phrases */
            has_ov_audio = 1;
            duck_now = 1;
        } else if (ctx->overlay_hold_frames > 0) {
            ctx->overlay_hold_frames--;
            has_ov_audio = 1;
            duck_now = 1;
        }
        /* Issue #2 r4: Do NOT let voiceState=1 (AI_ASSISTANT) — or a long-lived
         * Nav focus TTS hint while prompt_bus is completely empty during an active
         * assistant turn — crush XiaoYi replies mixed on music_bus to 64/256 (-12dB). */
        if (non_ai_hint && !ai_hint) {
            duck_now = 1;
        }

        /* True 4-bus parallel amplitude mixing:
         *   - Full-duplex call/ring (call_duplex != 0):
         *       music  = 0 (zero echo leak into MIC6), EXCEPT safety net 204/256 if
         *                mic1 is active with no dedicated voice_bus/overlay audio yet
         *                (prevents muting a virtualModem call mixed onto music_bus).
         *       voice  = 204/256 (~-2dB, NEVER muted by mic_active!)
         *       ring   = 230/256 (~-1dB, NEVER muted by mic_active!)
         *       prompt = 128/256 (-6dB soft notification/nav during call)
         *   - HiCar mic1 voice assistant capture (mic_on && !call_duplex):
         *       * Explicit hard mute (mic_q8 == 0): mute all buses.
         *       * Dedicated overlay audio active (has_ov_audio != 0):
         *           music_bus is true background music -> duck to mic_q8 (-24dB AEC);
         *           voice  = 204/256 (~-2dB), ring = 230/256 (~-1dB),
         *           prompt = 256/256 (0dB full clarity for XiaoYi / nav TTS!).
         *       * No dedicated overlay audio (has_ov_audio == 0):
         *           e.g. Huawei Mate 70 / HiCar 14.x mixing XiaoYi reply into music_bus
         *           when Nav focus is inactive -> keep music_bus clearly audible at
         *           204/256 (~-2dB) instead of crushing it to 16/256 (-24.08dB)!
         *   - Normal music + nav/TTS/notification (!call_duplex && !mic_on):
         *       music = 64/256 (-12dB ducking) when overlay audio active (or non-AI hint),
         *               else 256/256 (keeps XiaoYi post-mic reply at full 0dB!).
         *       voice/ring/prompt = 256/256 (1.0x). */
        int music_gain_q8;
        int voice_gain_q8;
        int ring_gain_q8;
        int prompt_gain_q8;
        if (call_duplex) {
            if (mic_on && mic_q8 != 0 && !has_ov_audio && !ctx->has_call_voice_pcm) {
                music_gain_q8 = HICAR_AUDIO_GAIN_CALL_OV_Q8;
            } else {
                music_gain_q8 = 0;
            }
            voice_gain_q8  = HICAR_AUDIO_GAIN_CALL_OV_Q8;
            ring_gain_q8   = HICAR_AUDIO_GAIN_CALL_RING_Q8;
            prompt_gain_q8 = HICAR_AUDIO_GAIN_CALL_PROMPT_Q8;
        } else if (mic_on) {
            if (mic_q8 == 0) {
                music_gain_q8  = 0;
                voice_gain_q8  = 0;
                ring_gain_q8   = 0;
                prompt_gain_q8 = 0;
            } else {
                music_gain_q8  = has_ov_audio ? mic_q8 : HICAR_AUDIO_GAIN_CALL_OV_Q8;
                voice_gain_q8  = HICAR_AUDIO_GAIN_CALL_OV_Q8;
                ring_gain_q8   = HICAR_AUDIO_GAIN_CALL_RING_Q8;
                prompt_gain_q8 = HICAR_AUDIO_GAIN_FULL_Q8;
            }
        } else {
            music_gain_q8  = duck_now ? HICAR_AUDIO_GAIN_DUCK_Q8 : HICAR_AUDIO_GAIN_FULL_Q8;
            voice_gain_q8  = HICAR_AUDIO_GAIN_FULL_Q8;
            ring_gain_q8   = HICAR_AUDIO_GAIN_FULL_Q8;
            prompt_gain_q8 = HICAR_AUDIO_GAIN_FULL_Q8;
        }
        last_mgain_q8 = music_gain_q8;
        if (duck_now) {
            duck_active_any = 1;
            ctx->ducked_frames++;
        }

        int32_t mix_l = (((int32_t)ml * music_gain_q8) >> 8)
                      + (((int32_t)vl * voice_gain_q8) >> 8)
                      + (((int32_t)rl * ring_gain_q8) >> 8)
                      + (((int32_t)pl * prompt_gain_q8) >> 8);
        int32_t mix_r = (((int32_t)mr * music_gain_q8) >> 8)
                      + (((int32_t)vr * voice_gain_q8) >> 8)
                      + (((int32_t)rr * ring_gain_q8) >> 8)
                      + (((int32_t)pr * prompt_gain_q8) >> 8);

        if (vol < 100) {
            mix_l = (mix_l * vol) / 100;
            mix_r = (mix_r * vol) / 100;
        }

        int16_t sl = clamp_s16(mix_l, &ctx->clipped_samples);
        int16_t sr_s = clamp_s16(mix_r, &ctx->clipped_samples);
        out_stereo[i * 2u]      = sl;
        out_stereo[i * 2u + 1u] = sr_s;

        int32_t al = (sl < 0) ? -(int32_t)sl : (int32_t)sl;
        int32_t ar = (sr_s < 0) ? -(int32_t)sr_s : (int32_t)sr_s;
        if (al > peak_abs) peak_abs = al;
        if (ar > peak_abs) peak_abs = ar;
    }

    ctx->last_music_gain_q8 = last_mgain_q8;
    ctx->last_peak_abs = (int)peak_abs;
    if ((int)peak_abs > ctx->window_peak_abs) {
        ctx->window_peak_abs = (int)peak_abs;
    }
    ctx->overlay_ducking_active = duck_active_any;
    ctx->mixed_frames_out += (uint64_t)num_frames;
    return num_frames;
}

size_t hicar_audio_mixer_pull(hicar_audio_t *ctx, int16_t *out_stereo, size_t num_frames) {
    if (!ctx || !out_stereo || num_frames == 0) return 0;

    au_mutex_lock(&ctx->mx);
    size_t pulled = mixer_pull_locked(ctx, out_stereo, num_frames);
    au_mutex_unlock(&ctx->mx);
    return pulled;
}

void hicar_audio_flush(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    bus_reset(&ctx->music_bus);
    au_reset_all_overlays_locked(ctx);
    tel_bus_reset(&ctx->tel_bus);
    /* P0-6 FIX: reset FAAD2 decoder handles cleanly so reconnect / sample-rate switch never stalls */
    aac_dec_close(&ctx->wfd_aac);
    aac_dec_close(&ctx->media_aac);
    ctx->overlay_hold_frames = 0;
    ctx->overlay_hint_mask = 0;
    ctx->call_stream_active_mask = 0;
    ctx->call_voice_stream_mask = 0;
    ctx->call_voice_started = 0;
    ctx->has_call_pcm = 0;
    ctx->has_call_voice_pcm = 0;
    ctx->last_call_pcm_ms = 0u;
    ctx->last_call_voice_pcm_ms = 0u;
    ctx->call_voice_rx_frames = 0u;
    ctx->recent_music_peak = 0;
    ctx->flush_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_reset_primary_route(hicar_audio_t *ctx) {
    if (!ctx) return;
    char force_path_local[256];
    char rt_dev[64];
    int rt_conn = -1;
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);

    bool has_rt_ov = au_read_force_override(force_path_local, rt_dev, sizeof(rt_dev), &rt_conn);
    uint64_t now_m = au_ctx_now_ms(ctx);

    au_mutex_lock(&ctx->mx);
    bool changed = au_apply_primary_route_locked(ctx, has_rt_ov, rt_dev, rt_conn);
    if (changed) {
        ctx->focus_held = 0;
        ctx->flush_req = 1;
        if (ctx->focus_want) {
            au_schedule_focus_retry_locked(ctx, now_m);
        }
#ifdef HICAR_AUDIO_QNX_ALSA
        ctx->last_open_fail_ms = 0;
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_focus_begin(hicar_audio_t *ctx) {
    if (!ctx) return;
    char force_path_local[256];
    char rt_dev[64];
    int rt_conn = -1;
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);

    bool has_rt_ov = au_read_force_override(force_path_local, rt_dev, sizeof(rt_dev), &rt_conn);
    uint64_t now_m = au_ctx_now_ms(ctx);

    bool reacquire_drifted = false;
    int drift_vact = -1, drift_vent = -1, drift_ms = -1, drift_conn = -1;
    au_mutex_lock(&ctx->mx);
    int exp_src = expected_ms_ent_for_conn(ctx->active_conn);
    bool drifted = (ctx->veh_active_ent_conn > 0 && ctx->veh_active_ent_conn != ctx->active_conn) ||
                   (ctx->user_muted != 0) ||
                   (exp_src > 0 && ctx->ms_ent_src >= 0 && ctx->ms_ent_src != exp_src);
    if (ctx->focus_held && drifted && !ctx->veh_hfp_active &&
        !ctx->phone_call_active && !ctx->call_session_active) {
        drift_vact = ctx->veh_active_conn;
        drift_vent = ctx->veh_active_ent_conn;
        drift_ms   = ctx->ms_ent_src;
        drift_conn = ctx->active_conn;
        ctx->focus_held = 0;
        ctx->user_muted = 0;
        ctx->focus_tried = 0;
        ctx->ms_ent_verify_pending = 1;
        reacquire_drifted = true;
    }
    if (!ctx->focus_want || !ctx->focus_held) {
        (void)au_apply_primary_route_locked(ctx, has_rt_ov, rt_dev, rt_conn);
    }
    ctx->focus_want = 1;
    ctx->focus_release_req = 0;
    if (!ctx->focus_held) {
        au_schedule_focus_retry_locked(ctx, now_m);
    }
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
    if (reacquire_drifted) {
        au_log("HiCar focus_begin detected drifted cabin audio (vact=%d vent=%d ms_ent=%d) -> re-acquiring conn=%d",
               drift_vact, drift_vent, drift_ms, drift_conn);
    }
}

void hicar_audio_focus_end(hicar_audio_t *ctx) {
    if (!ctx) return;
    char force_path_local[256];
    char rt_dev[64];
    int rt_conn = -1;
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);

    bool has_rt_ov = au_read_force_override(force_path_local, rt_dev, sizeof(rt_dev), &rt_conn);

    au_mutex_lock(&ctx->mx);
    int was_active = (ctx->focus_want || ctx->focus_held || ctx->focus_requested ||
                      ctx->tel_focus_held || ctx->tel_hfp_yielded);
    ctx->focus_want = 0;
    ctx->next_focus_retry_ms = 0;
    ctx->not_bound_since_ms = 0;
    ctx->stuck_ann_since_ms = 0u;
    ctx->stuck_ann_heal_req = 0;
    ctx->ms_ent_zero_streak = 0u;
    ctx->recent_music_peak = 0;
    ctx->call_preempted_ent = 0;
    ctx->call_ended_recover_until_ms = 0u;
    ctx->post_call_recover_attempts = 0u;
    ctx->post_call_last_recover_ms = 0u;
    if (!ctx->call_session_active) {
        ctx->call_stream_active_mask = 0;
        ctx->call_voice_stream_mask = 0;
        ctx->has_call_pcm = 0;
        ctx->has_call_voice_pcm = 0;
        ctx->last_call_pcm_ms = 0u;
        ctx->last_call_voice_pcm_ms = 0u;
        ctx->call_voice_rx_frames = 0u;
        ctx->tel_probe_req = 0;
        ctx->tel_probe_attempted = 0;
        ctx->tel_probe_attempts = 0;
        ctx->tel_probe_last_ms = 0u;
        ctx->tel_conflict_warned = 0;
        tel_bus_reset(&ctx->tel_bus);
        if (ctx->tel_focus_held) {
            ctx->tel_release_req = 1;
        }
        if (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded) {
            ctx->tel_hfp_restore_req = 1;
        }
    }
    bus_reset(&ctx->music_bus);
    au_reset_all_overlays_locked(ctx);
    /* v1.6 P0-1 FIX: Never latch a fallback route past focus_end; reset back to primary MPL8/167! */
    (void)au_apply_primary_route_locked(ctx, has_rt_ov, rt_dev, rt_conn);
    if (was_active) {
        ctx->focus_release_req = 1;
        ctx->flush_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_focus_reacquire(hicar_audio_t *ctx, int cur_active_ent_conn) {
    if (!ctx) return;
    char force_path_local[256];
    char rt_dev[64];
    char new_dev[64];
    int rt_conn = -1;
    au_mutex_lock(&ctx->mx);
    snprintf(force_path_local, sizeof(force_path_local), "%s", ctx->force_dev_path);
    au_mutex_unlock(&ctx->mx);

    bool has_rt_ov = au_read_force_override(force_path_local, rt_dev, sizeof(rt_dev), &rt_conn);
    uint64_t now_m = au_ctx_now_ms(ctx);

    int need_reacq = 0;
    int prev_conn = -1;
    int new_conn = -1;
    au_mutex_lock(&ctx->mx);
    prev_conn = ctx->active_conn;
    /* v1.6 P0-1 FIX: Always reset back to primary MPL8/167 (unless CLI/runtime override) on reacquire! */
    bool route_reset = au_apply_primary_route_locked(ctx, has_rt_ov, rt_dev, rt_conn);
    if (route_reset || !ctx->focus_held ||
        (cur_active_ent_conn >= 0 && cur_active_ent_conn != ctx->active_conn)) {
        ctx->focus_held = 0;
        if (route_reset) {
            ctx->flush_req = 1;
        }
        au_schedule_focus_retry_locked(ctx, now_m);
        need_reacq = 1;
    }
    ctx->focus_want = 1;
    ctx->focus_release_req = 0;
    new_conn = ctx->active_conn;
    snprintf(new_dev, sizeof(new_dev), "%s", ctx->dev_name);
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
    if (need_reacq) {
        HICAR_LOGI("AUDIO", "DSI focus reacquire triggered (cur_ent=%d prev_conn=%d -> dev=%s conn=%d)",
                   cur_active_ent_conn, prev_conn, new_dev, new_conn);
    }
}

int hicar_audio_get_active_conn(const hicar_audio_t *ctx) {
    if (!ctx) return -1;
    return ctx->active_conn;
}

void hicar_audio_release_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    hicar_audio_set_call_session_active(ctx, false);
    hicar_audio_session_hfp_restore(ctx);
    hicar_audio_focus_end(ctx);
#ifdef HICAR_AUDIO_QNX_ALSA
    for (int i = 0; i < 15; i++) {
        au_mutex_lock(&ctx->mx);
        int busy = (ctx->focus_held || ctx->focus_requested || ctx->focus_release_req ||
                    ctx->tel_focus_held || ctx->tel_release_req ||
                    ctx->tel_hfp_yielded || ctx->session_hfp_yielded ||
                    ctx->session_hfp_armed || ctx->tel_hfp_restore_req);
        au_mutex_unlock(&ctx->mx);
        if (!busy) return;
        au_sleep_ms(20);
    }
    do_tel_focus_release_sync(ctx);
    do_hfp_restore_sync(ctx);
    do_focus_end_sync(ctx);
#endif
}

void hicar_audio_set_user_muted(hicar_audio_t *ctx, bool muted) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->user_muted = muted ? 1 : 0;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_on_vehicle_active_conn(hicar_audio_t *ctx, int active_conn) {
    hicar_audio_on_vehicle_audio_state(ctx, active_conn, -1);
}

static bool au_eval_post_call_recovery_locked(hicar_audio_t *ctx, uint64_t now_m,
                                              int *out_vact, int *out_vent,
                                              int *out_conn, uint32_t *out_attempt) {
    if (!ctx || ctx->call_ended_recover_until_ms == 0u) return false;
    if (!ctx->focus_want || ctx->phone_call_active || ctx->veh_hfp_active || ctx->call_session_active) {
        return false;
    }
    if (now_m > ctx->call_ended_recover_until_ms) {
        ctx->call_preempted_ent = 0;
        ctx->call_ended_recover_until_ms = 0u;
        ctx->post_call_recover_attempts = 0u;
        return false;
    }

    int conn_local = (ctx->active_conn > 0) ? ctx->active_conn : HICAR_AUDIO_DEFAULT_CONN;
    int exp_src = expected_ms_ent_for_conn(conn_local);
    bool own_restored = (ctx->focus_held && !ctx->user_muted &&
                         ctx->veh_active_conn == conn_local &&
                         (ctx->veh_active_ent_conn < 0 || ctx->veh_active_ent_conn == conn_local) &&
                         (exp_src <= 0 || ctx->ms_ent_src < 0 || ctx->ms_ent_src == exp_src));
    if (own_restored) {
        ctx->call_preempted_ent = 0;
        ctx->call_ended_recover_until_ms = 0u;
        ctx->post_call_recover_attempts = 0u;
        return false;
    }

    bool need_recover = (ctx->user_muted != 0) ||
                        (ctx->veh_active_ent_conn > 0 && ctx->veh_active_ent_conn != conn_local) ||
                        (exp_src > 0 && ctx->ms_ent_src >= 0 && ctx->ms_ent_src != exp_src) ||
                        !ctx->focus_held;
    if (!need_recover || ctx->post_call_recover_attempts >= 3u) {
        return false;
    }

    bool cool_ok = (ctx->post_call_last_recover_ms == 0u) ||
                   (now_m >= ctx->post_call_last_recover_ms &&
                    (now_m - ctx->post_call_last_recover_ms) >= 1000u);
    if (!cool_ok) {
        return false;
    }

    ctx->focus_held = 0;
    ctx->user_muted = 0;
    ctx->focus_tried = 0;
    ctx->ms_ent_verify_pending = 1;
    ctx->post_call_recover_attempts++;
    ctx->post_call_last_recover_ms = now_m ? now_m : 1u;
    au_schedule_focus_retry_locked(ctx, now_m);
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    if (out_vact)    *out_vact    = ctx->veh_active_conn;
    if (out_vent)    *out_vent    = ctx->veh_active_ent_conn;
    if (out_conn)    *out_conn    = conn_local;
    if (out_attempt) *out_attempt = ctx->post_call_recover_attempts;
    return true;
}

void hicar_audio_on_vehicle_audio_state(hicar_audio_t *ctx, int active_conn, int active_ent_conn) {
    if (!ctx || (active_conn < 0 && active_ent_conn < 0)) return;
    uint64_t now_m = au_ctx_now_ms(ctx);
    bool post_call_triggered = false;
    int rec_vact = -1, rec_vent = -1, rec_conn = -1;
    uint32_t rec_attempt = 0u;

    au_mutex_lock(&ctx->mx);
    int prev_conn = ctx->veh_active_conn;
    int prev_ent  = ctx->veh_active_ent_conn;
    int prev_hfp  = ctx->veh_hfp_active;
    if (active_conn >= 0) {
        ctx->veh_active_conn = active_conn;
        ctx->user_muted = (active_conn == 8) ? 1 : 0;
        ctx->veh_hfp_active = hicar_audio_is_hfp_conn(active_conn) ? 1 : 0;
    }
    if (active_ent_conn >= 0) {
        ctx->veh_active_ent_conn = active_ent_conn;
    }

    /* v2.0.6: Track OEM/HFP call (9, 13, 103, 104, 106, 174) preempting active HiCar entertainment
     * so when headunit falls back to BT Audio (21) + MUTE_USER (8) after hangup we recover conn=167! */
    if (!prev_hfp && ctx->veh_hfp_active) {
        if (ctx->focus_want && (ctx->focus_held || ctx->focus_requested)) {
            ctx->call_preempted_ent = 1;
            ctx->call_ended_recover_until_ms = 0u;
            ctx->post_call_recover_attempts = 0u;
            ctx->post_call_last_recover_ms = 0u;
        }
    } else if (prev_hfp && !ctx->veh_hfp_active) {
        if (ctx->call_preempted_ent && !ctx->call_session_active && ctx->focus_want) {
            ctx->call_ended_recover_until_ms = (now_m ? now_m : 1u) + 8000u;
            ctx->post_call_recover_attempts = 0u;
            ctx->post_call_last_recover_ms = 0u;
        }
    }

    au_eval_call_route_locked(ctx, now_m);
    post_call_triggered = au_eval_post_call_recovery_locked(ctx, now_m,
                                                            &rec_vact, &rec_vent,
                                                            &rec_conn, &rec_attempt);

    int exp_src = expected_ms_ent_for_conn(ctx->active_conn);
    /* v1.8/v1.9.2: Trigger immediate AHUB MS_ENT refresh when activeConn returns to our route
     * OR when activeEntConn transitions away from our route (keeps telemetry accurate if BT/Radio took focus!). */
    bool returned_to_own = (active_conn >= 0 && active_conn == ctx->active_conn && ctx->focus_held &&
                            (ctx->ms_ent_verify_pending ||
                             (prev_conn != ctx->active_conn && exp_src > 0 && ctx->ms_ent_src != exp_src)));
    bool ent_changed_away = (active_ent_conn > 0 && ctx->focus_held &&
                             active_ent_conn != ctx->active_conn && prev_ent != active_ent_conn);
    bool entered_stuck_ann = (active_conn == HICAR_AUDIO_STUCK_ANN_CONN && ctx->focus_held &&
                              prev_conn != HICAR_AUDIO_STUCK_ANN_CONN);
    if (returned_to_own || ent_changed_away || entered_stuck_ann) {
        ctx->ms_ent_refresh_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_eval_ms_ent_watchdog_locked(ctx, now_m);
    au_mutex_unlock(&ctx->mx);
    if (post_call_triggered) {
        au_log("Post-call audio recovery #%u: headunit fell back to vact=%d vent=%d after call -> re-acquiring conn=%d",
               (unsigned)rec_attempt, rec_vact, rec_vent, rec_conn);
    }
}

void hicar_audio_set_call_session_active(hicar_audio_t *ctx, bool active) {
    if (!ctx) return;
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_refresh_use_tel6_unlocked(ctx, now_m, active);
    bool post_call_triggered = false;
    int rec_vact = -1, rec_vent = -1, rec_conn = -1;
    uint32_t rec_attempt = 0u;
    au_mutex_lock(&ctx->mx);
    int nv = active ? 1 : 0;
    if (ctx->call_session_active != nv) {
        ctx->call_session_active = nv;
        if (nv) {
            ctx->call_first_nz_ms = 0u;
            ctx->call_first_nz_peak = 0;
            if (ctx->focus_want && (ctx->focus_held || ctx->focus_requested)) {
                ctx->call_preempted_ent = 1;
                ctx->call_ended_recover_until_ms = 0u;
                ctx->post_call_recover_attempts = 0u;
                ctx->post_call_last_recover_ms = 0u;
            }
        } else {
            if (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded) {
                ctx->tel_hfp_restore_req = 1;
            }
            if (ctx->call_preempted_ent && !ctx->veh_hfp_active && ctx->focus_want) {
                ctx->call_ended_recover_until_ms = (now_m ? now_m : 1u) + 8000u;
                ctx->post_call_recover_attempts = 0u;
                ctx->post_call_last_recover_ms = 0u;
            }
        }
        au_eval_call_route_locked(ctx, now_m);
        post_call_triggered = au_eval_post_call_recovery_locked(ctx, now_m,
                                                                &rec_vact, &rec_vent,
                                                                &rec_conn, &rec_attempt);
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
    if (post_call_triggered) {
        au_log("Post-call audio recovery #%u (call_session=0): vact=%d vent=%d -> re-acquiring conn=%d",
               (unsigned)rec_attempt, rec_vact, rec_vent, rec_conn);
    }
}

void hicar_audio_on_call_connected(hicar_audio_t *ctx) {
    if (!ctx) return;
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    ctx->call_session_active = 1;
    ctx->call_voice_started = 1;
    if (ctx->focus_want && (ctx->focus_held || ctx->focus_requested)) {
        ctx->call_preempted_ent = 1;
        ctx->call_ended_recover_until_ms = 0u;
        ctx->post_call_recover_attempts = 0u;
        ctx->post_call_last_recover_ms = 0u;
    }
    ctx->call_stream_active_mask &= ~(1 << (int)HICAR_AUDIO_STREAM_RING);
    bus_reset(&ctx->ring_bus);
    au_eval_call_route_locked(ctx, now_m);
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_on_call_ended(hicar_audio_t *ctx) {
    if (!ctx) return;
    uint64_t now_m = au_ctx_now_ms(ctx);
    bool post_call_triggered = false;
    int rec_vact = -1, rec_vent = -1, rec_conn = -1;
    uint32_t rec_attempt = 0u;
    au_mutex_lock(&ctx->mx);
    ctx->call_session_active = 0;
    ctx->call_stream_active_mask = 0;
    ctx->call_voice_stream_mask = 0;
    ctx->call_voice_started = 0;
    ctx->has_call_pcm = 0;
    ctx->has_call_voice_pcm = 0;
    ctx->last_call_pcm_ms = 0u;
    ctx->last_call_voice_pcm_ms = 0u;
    ctx->call_voice_rx_frames = 0u;
    ctx->tel_probe_req = 0;
    ctx->tel_probe_attempted = 0;
    ctx->tel_probe_attempts = 0;
    ctx->tel_probe_last_ms = 0u;
    ctx->tel_hfp_yield_tried = 0;
    ctx->tel_conflict_warned = 0;
    if (ctx->tel_hfp_yielded && !ctx->session_hfp_yielded) {
        ctx->tel_hfp_restore_req = 1;
    }
    if (ctx->call_preempted_ent && !ctx->veh_hfp_active && ctx->focus_want) {
        ctx->call_ended_recover_until_ms = (now_m ? now_m : 1u) + 8000u;
        ctx->post_call_recover_attempts = 0u;
        ctx->post_call_last_recover_ms = 0u;
    }
    bus_reset(&ctx->voice_bus);
    bus_reset(&ctx->ring_bus);
    tel_bus_reset(&ctx->tel_bus);
    au_eval_call_route_locked(ctx, now_m);
    post_call_triggered = au_eval_post_call_recovery_locked(ctx, now_m,
                                                            &rec_vact, &rec_vent,
                                                            &rec_conn, &rec_attempt);
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
    if (post_call_triggered) {
        au_log("Post-call audio recovery #%u (call_ended): vact=%d vent=%d -> re-acquiring conn=%d",
               (unsigned)rec_attempt, rec_vact, rec_vent, rec_conn);
    }
}

void hicar_audio_session_hfp_yield(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    if (!ctx->session_hfp_yielded) {
        ctx->session_hfp_yield_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_session_hfp_restore(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->session_hfp_yield_req = 0;
    if (ctx->session_hfp_yielded || ctx->session_hfp_armed || ctx->tel_hfp_yielded) {
        ctx->tel_hfp_restore_req = 1;
#ifdef HICAR_AUDIO_QNX_ALSA
        pthread_cond_signal(&ctx->cv);
#endif
    }
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_set_use_tel6(hicar_audio_t *ctx, bool enable) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->use_tel6_override = enable ? 1 : 0;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_tick(hicar_audio_t *ctx, uint64_t now_ms) {
    if (!ctx) return;
    au_refresh_use_tel6_unlocked(ctx, now_ms, false);
    bool post_call_triggered = false;
    int rec_vact = -1, rec_vent = -1, rec_conn = -1;
    uint32_t rec_attempt = 0u;
    au_mutex_lock(&ctx->mx);
    au_eval_call_route_locked(ctx, now_ms);
    post_call_triggered = au_eval_post_call_recovery_locked(ctx, now_ms,
                                                            &rec_vact, &rec_vent,
                                                            &rec_conn, &rec_attempt);
    au_eval_ms_ent_watchdog_locked(ctx, now_ms);
    au_mutex_unlock(&ctx->mx);
    if (post_call_triggered) {
        au_log("Post-call audio recovery #%u (tick): vact=%d vent=%d -> re-acquiring conn=%d",
               (unsigned)rec_attempt, rec_vact, rec_vent, rec_conn);
    }
}

void hicar_audio_set_phone_call_active(hicar_audio_t *ctx, bool active) {
    if (!ctx) return;
    int nv = active ? 1 : 0;
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    if (ctx->manual_phone_call_yield == nv && ctx->phone_call_active == nv) {
        au_mutex_unlock(&ctx->mx);
        return;
    }
    /* v1.8 P0-1 FIX: Mode B HFP yield pauses ALSA & clears music_bus WITHOUT calling /audio/release!
     * Keeping ent=167 lets OEM DSI auto-resume HiCar media within ~2ms when HFP ends. */
    ctx->manual_phone_call_yield = nv;
    au_eval_call_route_locked(ctx, now_m);
#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_cond_signal(&ctx->cv);
#endif
    au_mutex_unlock(&ctx->mx);
}

bool hicar_audio_is_phone_call_active(const hicar_audio_t *ctx) {
    return (ctx && ctx->phone_call_active) ? true : false;
}

int hicar_audio_mic_start(hicar_audio_t *ctx, int sample_rate, int channels,
                          hicar_audio_mic_cb_t on_mic_pcm, void *user) {
    if (!ctx) return -1;
    int eff_rate = (sample_rate > 0) ? sample_rate : (int)HICAR_AUDIO_MIC_RATE;
    int eff_ch   = (channels == 1 || channels == 2) ? channels : (int)HICAR_AUDIO_MIC_CHANNELS;

    /* v1.8 P0-2 Killer #5 FIX: Idempotent MIC6 reuse when already capturing with identical
     * (rate, ch) — eliminates 3x teardown/reopen per call that disrupted phone AEC delay! */
    au_mutex_lock(&ctx->mx);
#ifdef HICAR_AUDIO_QNX_ALSA
    int can_reuse = (ctx->mic_started && !ctx->mic_stop && ctx->mic_active &&
                     ctx->mic_rate == eff_rate && ctx->mic_ch == eff_ch);
#else
    int can_reuse = (ctx->mic_active && ctx->mic_rate == eff_rate && ctx->mic_ch == eff_ch);
#endif
    if (can_reuse) {
        ctx->mic_cb   = on_mic_pcm;
        ctx->mic_user = user;
        ctx->mic_reuses++;
        uint64_t reuses = ctx->mic_reuses;
        au_mutex_unlock(&ctx->mx);
        au_log("MIC capture reused idempotently (rate=%dHz ch=%d reuses=%llu)",
               eff_rate, eff_ch, (unsigned long long)reuses);
        return 0;
    }
    au_mutex_unlock(&ctx->mx);

    hicar_audio_mic_stop(ctx);

    au_mutex_lock(&ctx->mx);
    ctx->mic_rate = eff_rate;
    ctx->mic_ch   = eff_ch;
    ctx->mic_cb   = on_mic_pcm;
    ctx->mic_user = user;
    ctx->mic_active = 1;
    ctx->mic_starts++;
#ifdef HICAR_AUDIO_QNX_ALSA
    ctx->mic_stop = 0;
#endif
    au_mutex_unlock(&ctx->mx);

#ifdef HICAR_AUDIO_QNX_ALSA
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 131072);
    if (pthread_create(&ctx->mic_th, &attr, mic_capture_worker_main, ctx) == 0) {
        au_mutex_lock(&ctx->mx);
        ctx->mic_started = 1;
        au_mutex_unlock(&ctx->mx);
    } else {
        au_mutex_lock(&ctx->mx);
        ctx->mic_active = 0;
        au_mutex_unlock(&ctx->mx);
        pthread_attr_destroy(&attr);
        return -1;
    }
    pthread_attr_destroy(&attr);
#endif
    return 0;
}

void hicar_audio_mic_stop(hicar_audio_t *ctx) {
    if (!ctx) return;
#ifdef HICAR_AUDIO_QNX_ALSA
    au_mutex_lock(&ctx->mx);
    int started = ctx->mic_started;
    if (started) {
        ctx->mic_stop = 1;
    }
    au_mutex_unlock(&ctx->mx);
    if (started) {
        pthread_join(ctx->mic_th, NULL);
        au_mutex_lock(&ctx->mx);
        ctx->mic_started = 0;
        au_mutex_unlock(&ctx->mx);
    }
#endif
    au_mutex_lock(&ctx->mx);
    ctx->mic_active = 0;
    ctx->mic_cb = NULL;
    ctx->mic_user = NULL;
    ctx->mic_frame_cb = NULL;
    ctx->mic_frame_user = NULL;
    ctx->mic_aac_acc_len = 0u;
    ctx->mic_aac_fallback_warned = 0;
    au_mutex_unlock(&ctx->mx);
}

bool hicar_audio_is_mic_active(const hicar_audio_t *ctx) {
    return (ctx && ctx->mic_active) ? true : false;
}

void hicar_audio_set_mic_duck_q8(hicar_audio_t *ctx, int duck_q8) {
    if (!ctx) return;
    if (duck_q8 < 0) duck_q8 = 0;
    if (duck_q8 > 64) duck_q8 = 64;
    au_mutex_lock(&ctx->mx);
    ctx->mic_duck_q8 = duck_q8;
    au_mutex_unlock(&ctx->mx);
}

static void au_mic_emit_pcm_block(hicar_audio_t *ctx, const uint8_t *buf, size_t len_bytes) {
    if (!ctx || !buf || len_bytes == 0u) return;

    hicar_audio_mic_cb_t       raw_cb = NULL;
    void                      *raw_user = NULL;
    hicar_audio_mic_frame_cb_t frame_cb = NULL;
    void                      *frame_user = NULL;
    hicar_mic_format_t         fmt = HICAR_MIC_FMT_PCM;
    hicar_audio_aac_encode_fn  enc_fn = NULL;
    void                      *enc_user = NULL;
    int                        eff_rate = (int)HICAR_AUDIO_MIC_RATE;
    int                        eff_ch = (int)HICAR_AUDIO_MIC_CHANNELS;
    uint32_t                   ts_base = 0u;
    bool                       warn_aac_fb = false;

    au_mutex_lock(&ctx->mx);
    ctx->mic_bytes_captured += (uint64_t)len_bytes;
    raw_cb     = ctx->mic_cb;
    raw_user   = ctx->mic_user;
    frame_cb   = ctx->mic_frame_cb;
    frame_user = ctx->mic_frame_user;
    fmt        = ctx->mic_fmt;
    enc_fn     = ctx->mic_aac_enc_fn;
    enc_user   = ctx->mic_aac_enc_user;
    if (ctx->mic_rate > 0) eff_rate = ctx->mic_rate;
    if (ctx->mic_ch == 1 || ctx->mic_ch == 2) eff_ch = ctx->mic_ch;
    ts_base = ctx->mic_ts_90khz;
    if (frame_cb && fmt == HICAR_MIC_FMT_AAC && !enc_fn && !ctx->mic_aac_fallback_warned) {
        ctx->mic_aac_fallback_warned = 1;
        warn_aac_fb = true;
    }
    au_mutex_unlock(&ctx->mx);

    /* Lightweight MIC capture peak diagnostic (~1/sec @ 20ms blocks) */
    {
        static uint32_t s_mic_log_blocks = 0u;
        static int32_t  s_mic_log_peak   = 0;
        const int16_t *sp = (const int16_t *)buf;
        size_t nsamp = len_bytes / 2u;
        for (size_t i = 0u; i < nsamp; i++) {
            int32_t av = (sp[i] < 0) ? -(int32_t)sp[i] : (int32_t)sp[i];
            if (av > s_mic_log_peak) s_mic_log_peak = av;
        }
        s_mic_log_blocks++;
        if (s_mic_log_blocks >= 50u) {
            au_log("MIC uplink stats: blocks=%u peak=%d rate=%dHz ch=%d fmt=%s",
                   (unsigned)s_mic_log_blocks, (int)s_mic_log_peak, eff_rate, eff_ch,
                   (fmt == HICAR_MIC_FMT_AAC) ? "AAC" : "PCM");
            s_mic_log_blocks = 0u;
            s_mic_log_peak   = 0;
        }
    }

    if (warn_aac_fb) {
        au_log("WARN mic1 AAC mode requested without registered AAC encoder hook -> falling back to 16kHz PCM uplink");
    }
    if (raw_cb) {
        raw_cb(raw_user, buf, len_bytes);
    }
    if (!frame_cb) {
        return;
    }

    size_t bytes_per_frame = (size_t)eff_ch * 2u;
    if (bytes_per_frame == 0u) bytes_per_frame = 2u;

    /* AAC uplink path (requires 16kHz mono 1024-sample framing + registered encoder hook) */
    if (fmt == HICAR_MIC_FMT_AAC && enc_fn && eff_ch == 1) {
        const int16_t *samples = (const int16_t *)buf;
        size_t total_samp = len_bytes / 2u;
        size_t pos = 0u;
        while (pos < total_samp) {
            int16_t block1024[1024];
            bool have_full = false;
            uint32_t block_ts = 0u;
            au_mutex_lock(&ctx->mx);
            size_t room = 1024u - ctx->mic_aac_acc_len;
            size_t take = HICAR_MIN(room, total_samp - pos);
            memcpy(ctx->mic_aac_acc + ctx->mic_aac_acc_len, samples + pos, take * sizeof(int16_t));
            ctx->mic_aac_acc_len += take;
            pos += take;
            if (ctx->mic_aac_acc_len == 1024u) {
                memcpy(block1024, ctx->mic_aac_acc, sizeof(block1024));
                ctx->mic_aac_acc_len = 0u;
                block_ts = ctx->mic_ts_90khz;
                ctx->mic_ts_90khz += (uint32_t)((1024ULL * 90000ULL) / (uint64_t)eff_rate);
                have_full = true;
            }
            au_mutex_unlock(&ctx->mx);

            if (have_full) {
                uint8_t adts_out[1472];
                int enc_n = enc_fn(enc_user, block1024, 1024u, adts_out, sizeof(adts_out));
                if (enc_n > 0) {
                    au_mutex_lock(&ctx->mx);
                    ctx->mic_frames_emitted++;
                    au_mutex_unlock(&ctx->mx);
                    frame_cb(frame_user, HICAR_MIC_FMT_AAC, adts_out, (size_t)enc_n, block_ts);
                }
            }
        }
        return;
    }

    /* PCM uplink path: emit <=640B (20ms @ 16kHz mono) chunks with monotonic 90kHz timestamps */
    const size_t max_chunk = 640u;
    size_t off = 0u;
    uint32_t cur_ts = ts_base;
    while (off < len_bytes) {
        size_t chunk = HICAR_MIN(max_chunk, len_bytes - off);
        chunk -= (chunk % bytes_per_frame);
        if (chunk == 0u) break;
        size_t chunk_frames = chunk / bytes_per_frame;
        uint32_t ts_step = (uint32_t)(((uint64_t)chunk_frames * 90000ULL) / (uint64_t)eff_rate);
        au_mutex_lock(&ctx->mx);
        ctx->mic_ts_90khz = cur_ts + ts_step;
        ctx->mic_frames_emitted++;
        au_mutex_unlock(&ctx->mx);
        frame_cb(frame_user, HICAR_MIC_FMT_PCM, buf + off, chunk, cur_ts);
        cur_ts += ts_step;
        off += chunk;
    }
}

void hicar_audio_mic_set_aac_encoder(hicar_audio_t *ctx, hicar_audio_aac_encode_fn fn, void *user) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->mic_aac_enc_fn = fn;
    ctx->mic_aac_enc_user = user;
    ctx->mic_aac_fallback_warned = 0;
    au_mutex_unlock(&ctx->mx);
}

int hicar_audio_mic1_start(hicar_audio_t *ctx, hicar_mic_format_t fmt,
                           hicar_audio_mic_frame_cb_t on_frame, void *user) {
    if (!ctx) return -1;
    int rc = hicar_audio_mic_start(ctx, (int)HICAR_AUDIO_MIC_RATE, (int)HICAR_AUDIO_MIC_CHANNELS,
                                   NULL, NULL);
    if (rc != 0) return rc;
    au_mutex_lock(&ctx->mx);
    ctx->mic_fmt = fmt;
    ctx->mic_frame_cb = on_frame;
    ctx->mic_frame_user = user;
    ctx->mic_aac_acc_len = 0u;
    ctx->mic_aac_fallback_warned = 0;
    au_mutex_unlock(&ctx->mx);
    au_log("HiCar mic1 active (16kHz 1ch fmt=%s music_duck_q8=%d/256 music_solo_q8=%d/256 voice_gain_q8=%d/256 prompt_gain_q8=%d/256)",
           (fmt == HICAR_MIC_FMT_AAC) ? "AAC" : "PCM", ctx->mic_duck_q8,
           (ctx->mic_duck_q8 == 0) ? 0 : HICAR_AUDIO_GAIN_CALL_OV_Q8,
           (ctx->mic_duck_q8 == 0) ? 0 : HICAR_AUDIO_GAIN_CALL_OV_Q8,
           (ctx->mic_duck_q8 == 0) ? 0 : HICAR_AUDIO_GAIN_FULL_Q8);
    return 0;
}

void hicar_audio_mic1_stop(hicar_audio_t *ctx) {
    hicar_audio_mic_stop(ctx);
}

int hicar_audio_mic_inject_pcm(hicar_audio_t *ctx, const int16_t *pcm_16k_mono, size_t num_samples) {
    if (!ctx || !pcm_16k_mono || num_samples == 0u) return -1;
    if (!ctx->mic_active) return 0;
    au_mic_emit_pcm_block(ctx, (const uint8_t *)pcm_16k_mono, num_samples * sizeof(int16_t));
    return (int)num_samples;
}

/* ---- HiCar Downlink 4-Format Packet Unpacker & Feeder ---- */

static int adts_parse_frame_len(const uint8_t *buf, size_t len) {
    if (!buf || len < 7u) return -1;
    if (buf[0] != 0xFFu || (buf[1] & 0xF6u) != 0xF0u) return -1;
    size_t hdr_len = (buf[1] & 0x01u) ? 7u : 9u;
    uint8_t sr_idx = (uint8_t)((buf[2] >> 2) & 0x0Fu);
    if (sr_idx > 12u) return -1;
    size_t frame_len = (((size_t)(buf[3] & 0x03u)) << 11) |
                       (((size_t)buf[4]) << 3) |
                       (((size_t)buf[5]) >> 5);
    if (frame_len < hdr_len || frame_len > len) return -1;
    return (int)frame_len;
}

static int hdr12_declared_len(const uint8_t *buf, size_t len) {
    if (!buf || len <= 12u) return -1;
    if (buf[0] != 0x00u || buf[1] < 1u || buf[1] > 3u) return -1;
    size_t declared = (size_t)hicar_rd_be16(buf + 10u);
    size_t rest = len - 12u;
    if (declared == 0u || declared > rest || (rest - declared) > 16u) return -1;
    return (int)declared;
}

int hicar_audio_unpack_packet(const uint8_t *buf, size_t len, hicar_audio_unpacked_t *out) {
    if (!buf || len == 0u || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->normalized_bus = -1;

    /* Format 4: 12B header (00 01..03 01 !=00 ...) + payload + 4B LE bus trailer */
    if (len >= 16u && buf[0] == 0x00u && buf[1] >= 1u && buf[1] <= 3u &&
        buf[2] == 0x01u && buf[3] != 0x00u) {
        uint32_t raw_bus = hicar_rd_le32(buf + len - 4u);
        uint32_t lane = (1000u + raw_bus) & 0x0FFFu;
        int norm_bus = (lane >= 1000u && lane <= 1063u) ? (int)(lane - 1000u) : -1;
        const uint8_t *pl = buf + 12u;
        size_t plen = len - 16u;
        out->kind            = HICAR_AUDIO_PKT_HDR12_TRAILER_BUS;
        out->payload         = pl;
        out->payload_len     = plen;
        out->has_trailer_bus = true;
        out->trailer_bus_raw = raw_bus;
        out->normalized_bus  = norm_bus;
        out->is_aac          = (plen >= 7u && adts_parse_frame_len(pl, plen) > 0);
        return 0;
    }

    /* Format 2: 12B prefix + ADTS AAC (exact length match defeats false PCM FF Fx match) */
    int decl = hdr12_declared_len(buf, len);
    if (decl > 0 && adts_parse_frame_len(buf + 12u, (size_t)decl) == decl) {
        out->kind        = HICAR_AUDIO_PKT_HDR12_ADTS;
        out->is_aac      = true;
        out->payload     = buf + 12u;
        out->payload_len = (size_t)decl;
        return 0;
    }

    /* Format 1: Bare ADTS AAC (single or concatenated ADTS frames; trailing <=few bytes ignored) */
    int adts_len = adts_parse_frame_len(buf, len);
    if (adts_len > 0) {
        out->kind        = HICAR_AUDIO_PKT_RAW_ADTS;
        out->is_aac      = true;
        out->payload     = buf;
        /* If multiple concatenated ADTS frames exist in one packet, keep full span so feeder loops */
        if ((size_t)adts_len < len && adts_parse_frame_len(buf + adts_len, len - (size_t)adts_len) > 0) {
            out->payload_len = len;
        } else {
            out->payload_len = (size_t)adts_len;
        }
        return 0;
    }

    /* Format 3: 12B prefix + PCM (declared must be positive even byte count) */
    if (decl > 0 && ((size_t)decl % 2u) == 0u) {
        out->kind        = HICAR_AUDIO_PKT_HDR12_PCM;
        out->is_aac      = false;
        out->payload     = buf + 12u;
        out->payload_len = (size_t)decl;
        return 0;
    }

    /* Format 5: Raw PCM fallback */
    if (len >= 2u) {
        out->kind        = HICAR_AUDIO_PKT_RAW_PCM;
        out->is_aac      = false;
        out->payload     = buf;
        out->payload_len = len & ~(size_t)1u;
        return 0;
    }
    return -1;
}

static hicar_audio_stream_type_t bus_to_stream_type(hicar_audio_bus_t bus) {
    switch (bus) {
        case HICAR_AUDIO_BUS_PROMPT: return HICAR_AUDIO_STREAM_TTS;
        case HICAR_AUDIO_BUS_VOICE:  return HICAR_AUDIO_STREAM_IP_CALL;
        case HICAR_AUDIO_BUS_RING:   return HICAR_AUDIO_STREAM_RING;
        case HICAR_AUDIO_BUS_MUSIC:
        default:                     return HICAR_AUDIO_STREAM_CAST_MUSIC;
    }
}

void hicar_audio_set_pcm_format(hicar_audio_t *ctx, hicar_audio_bus_t bus,
                                int sample_rate, int channels, bool big_endian) {
    if (!ctx) return;
    int idx = (int)bus;
    if (idx < 0 || idx > 3) idx = 0;
    if (sample_rate < 8000 || sample_rate > 96000) sample_rate = (int)HICAR_AUDIO_OUT_RATE;
    if (channels != 1 && channels != 2) channels = (int)HICAR_AUDIO_OUT_CHANNELS;
    au_mutex_lock(&ctx->mx);
    ctx->pcm_fmt[idx].sample_rate = sample_rate;
    ctx->pcm_fmt[idx].channels    = channels;
    ctx->pcm_fmt[idx].big_endian  = big_endian;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_set_split_bus(hicar_audio_t *ctx, hicar_audio_bus_t target_bus) {
    if (!ctx) return;
    if (target_bus < HICAR_AUDIO_BUS_MUSIC || target_bus > HICAR_AUDIO_BUS_RING) {
        target_bus = HICAR_AUDIO_BUS_PROMPT;
    }
    au_mutex_lock(&ctx->mx);
    ctx->split_bus = target_bus;
    au_mutex_unlock(&ctx->mx);
}

int hicar_audio_feed_packet_ex(hicar_audio_t *ctx, int bus_type,
                               int pcm_rate, int pcm_channels, bool pcm_big_endian,
                               const uint8_t *buf, size_t len,
                               hicar_audio_unpacked_t *out_info) {
    if (!ctx || !buf || len == 0u) return -1;

    hicar_audio_unpacked_t u;
    if (hicar_audio_unpack_packet(buf, len, &u) != 0) {
        return -1;
    }
    if (out_info) {
        *out_info = u;
    }

    hicar_audio_bus_t eff_bus = HICAR_AUDIO_BUS_MUSIC;
    int def_rate = (int)HICAR_AUDIO_OUT_RATE;
    int def_ch   = (int)HICAR_AUDIO_OUT_CHANNELS;
    bool def_be  = false;

    au_mutex_lock(&ctx->mx);
    switch (u.kind) {
        case HICAR_AUDIO_PKT_RAW_ADTS:          ctx->pkt_raw_adts++; break;
        case HICAR_AUDIO_PKT_HDR12_ADTS:        ctx->pkt_hdr12_adts++; break;
        case HICAR_AUDIO_PKT_HDR12_PCM:         ctx->pkt_hdr12_pcm++; break;
        case HICAR_AUDIO_PKT_HDR12_TRAILER_BUS: ctx->pkt_trailer_bus++; break;
        case HICAR_AUDIO_PKT_RAW_PCM:           ctx->pkt_raw_pcm++; break;
        default: break;
    }
    if (u.has_trailer_bus && bus_type == HICAR_AUDIO_BUS_AUTO) {
        if (u.normalized_bus == 0) {
            eff_bus = ctx->split_bus;
        } else {
            eff_bus = HICAR_AUDIO_BUS_MUSIC;
        }
    } else if (bus_type >= (int)HICAR_AUDIO_BUS_MUSIC && bus_type <= (int)HICAR_AUDIO_BUS_RING) {
        eff_bus = (hicar_audio_bus_t)bus_type;
    } else if (u.has_trailer_bus && u.normalized_bus == 0) {
        eff_bus = ctx->split_bus;
    } else {
        eff_bus = HICAR_AUDIO_BUS_MUSIC;
    }
    int bi = (int)eff_bus;
    if (bi < 0 || bi > 3) bi = 0;
    def_rate = ctx->pcm_fmt[bi].sample_rate;
    def_ch   = ctx->pcm_fmt[bi].channels;
    def_be   = ctx->pcm_fmt[bi].big_endian;
    au_mutex_unlock(&ctx->mx);

    hicar_audio_stream_type_t st = bus_to_stream_type(eff_bus);

    if (u.is_aac) {
        size_t off = 0u;
        int total_frames = 0;
        while (off + 7u <= u.payload_len) {
            int flen = adts_parse_frame_len(u.payload + off, u.payload_len - off);
            if (flen <= 0) break;
            int dec = (st == HICAR_AUDIO_STREAM_CAST_MUSIC)
                    ? hicar_audio_feed_adts(ctx, u.payload + off, (size_t)flen)
                    : hicar_audio_push_media_adts(ctx, st, u.payload + off, (size_t)flen);
            if (dec < 0) {
                return (total_frames > 0) ? total_frames : dec;
            }
            total_frames += dec;
            off += (size_t)flen;
        }
        return total_frames;
    }

    int eff_rate = (pcm_rate > 0) ? pcm_rate : def_rate;
    int eff_ch   = (pcm_channels == 1 || pcm_channels == 2) ? pcm_channels : def_ch;
    bool eff_be  = (pcm_rate > 0 || pcm_channels > 0) ? pcm_big_endian : def_be;
    size_t frame_bytes = (size_t)eff_ch * 2u;
    size_t nframes = u.payload_len / frame_bytes;
    if (nframes == 0u) return 0;

    if (!eff_be) {
        /* Safe unaligned copy into aligned int16_t buffer (ARMv7 strict-alignment safe) */
        int16_t stack_pcm[2048];
        size_t total_pushed = 0u;
        size_t max_frames = (sizeof(stack_pcm) / sizeof(stack_pcm[0])) / (size_t)eff_ch;
        size_t done = 0u;
        while (done < nframes) {
            size_t chunk = HICAR_MIN(max_frames, nframes - done);
            size_t cbytes = chunk * frame_bytes;
            memcpy(stack_pcm, u.payload + done * frame_bytes, cbytes);
            int p = hicar_audio_push_media_pcm(ctx, st, eff_rate, eff_ch, stack_pcm, chunk);
            if (p < 0) return (total_pushed > 0u) ? (int)total_pushed : p;
            total_pushed += (size_t)p;
            done += chunk;
        }
        return (int)total_pushed;
    }

    /* Big-endian PCM -> S16_LE byte swap */
    int16_t swap_pcm[2048];
    size_t max_frames = (sizeof(swap_pcm) / sizeof(swap_pcm[0])) / (size_t)eff_ch;
    size_t done = 0u;
    size_t total_pushed = 0u;
    while (done < nframes) {
        size_t chunk = HICAR_MIN(max_frames, nframes - done);
        size_t nsamp = chunk * (size_t)eff_ch;
        const uint8_t *src = u.payload + done * frame_bytes;
        for (size_t i = 0u; i < nsamp; i++) {
            swap_pcm[i] = (int16_t)hicar_rd_be16(src + i * 2u);
        }
        int p = hicar_audio_push_media_pcm(ctx, st, eff_rate, eff_ch, swap_pcm, chunk);
        if (p < 0) return (total_pushed > 0u) ? (int)total_pushed : p;
        total_pushed += (size_t)p;
        done += chunk;
    }
    return (int)total_pushed;
}

int hicar_audio_feed_packet(hicar_audio_t *ctx, int bus_type, const uint8_t *buf, size_t len) {
    return hicar_audio_feed_packet_ex(ctx, bus_type, 0, 0, false, buf, len, NULL);
}

/* ---- Built-in Post-Camera / Focus-Loss L1->L2 Silence Watchdog ---- */

void hicar_audio_silence_wd_set_cb(hicar_audio_t *ctx, hicar_audio_wd_cb_t cb, void *user) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->wd_cb = cb;
    ctx->wd_cb_user = user;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_silence_wd_set_disable_path(hicar_audio_t *ctx, const char *path) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    snprintf(ctx->wd_disable_path, sizeof(ctx->wd_disable_path), "%s",
             (path && path[0]) ? path : HICAR_AUDIO_NO_SILENCE_WD_PATH);
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_silence_wd_reset(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->wd_state                  = 0;
    ctx->wd_silence_since_ms       = 0u;
    ctx->wd_silence_start_aac_rx   = 0u;
    ctx->wd_silence_start_music_in = 0u;
    ctx->wd_l1_pause_ms            = 0u;
    ctx->wd_l1_play_ms             = 0u;
    ctx->wd_l1_observe_since_ms    = 0u;
    au_mutex_unlock(&ctx->mx);
}

hicar_audio_wd_action_t hicar_audio_silence_wd_tick(hicar_audio_t *ctx, uint64_t now_ms,
                                                    bool music_playing, bool foreground_ok) {
    if (!ctx) return HICAR_AUDIO_WD_NONE;
    if (now_ms == 0u) now_ms = au_ctx_now_ms(ctx);

    char dis_path[256];
    au_mutex_lock(&ctx->mx);
    snprintf(dis_path, sizeof(dis_path), "%s", ctx->wd_disable_path);
    au_mutex_unlock(&ctx->mx);

    if (au_flag_exists(dis_path)) {
        hicar_audio_silence_wd_reset(ctx);
        return HICAR_AUDIO_WD_NONE;
    }

    hicar_audio_silence_telemetry_t tel;
    hicar_audio_get_silence_telemetry(ctx, &tel);

    hicar_audio_wd_action_t act = HICAR_AUDIO_WD_NONE;
    hicar_audio_wd_cb_t cb = NULL;
    void *cb_user = NULL;

    au_mutex_lock(&ctx->mx);
    cb = ctx->wd_cb;
    cb_user = ctx->wd_cb_user;

    /* Any non-zero music sound immediately heals & resets watchdog */
    if (tel.recent_peak > 0) {
        ctx->wd_state = 0;
        ctx->wd_silence_since_ms = 0u;
        ctx->wd_l1_observe_since_ms = 0u;
        au_mutex_unlock(&ctx->mx);
        return HICAR_AUDIO_WD_NONE;
    }

    /* Step 2 of L1: emit PLAY 400ms after PAUSE */
    if (ctx->wd_state == 1 /* L1_WAIT_PLAY */) {
        if (now_ms >= ctx->wd_l1_pause_ms &&
            (now_ms - ctx->wd_l1_pause_ms) >= (uint64_t)HICAR_AUDIO_WD_L1_PAUSE_GAP_MS) {
            ctx->wd_state = 2; /* L1_OBSERVE */
            ctx->wd_l1_play_ms = now_ms;
            ctx->wd_l1_observe_since_ms = 0u;
            act = HICAR_AUDIO_WD_L1_PLAY;
        }
        au_mutex_unlock(&ctx->mx);
        if (act != HICAR_AUDIO_WD_NONE && cb) cb(cb_user, act);
        return act;
    }

    bool env_ok = foreground_ok &&
                  (tel.focus_held != 0) &&
                  (tel.muted == 0) &&
                  (tel.phone_call_active == 0) &&
                  (tel.mic_active == 0) &&
                  (tel.overlay_active == 0);
    if (!env_ok) {
        ctx->wd_silence_since_ms = 0u;
        if (ctx->wd_state == 2) ctx->wd_state = 0;
        au_mutex_unlock(&ctx->mx);
        return HICAR_AUDIO_WD_NONE;
    }

    if (ctx->wd_state == 2 /* L1_OBSERVE */) {
        if (!music_playing) {
            if (now_ms >= ctx->wd_l1_play_ms && (now_ms - ctx->wd_l1_play_ms) >= 1500u) {
                ctx->wd_state = 0;
                ctx->wd_silence_since_ms = 0u;
            } else {
                ctx->wd_l1_observe_since_ms = 0u;
            }
            au_mutex_unlock(&ctx->mx);
            return HICAR_AUDIO_WD_NONE;
        }
        if (ctx->wd_l1_observe_since_ms == 0u) {
            ctx->wd_l1_observe_since_ms = now_ms;
        }
        if (now_ms >= ctx->wd_l1_observe_since_ms &&
            (now_ms - ctx->wd_l1_observe_since_ms) >= (uint64_t)HICAR_AUDIO_WD_L2_OBSERVE_MS) {
            bool max_hit = (ctx->wd_l2_consecutive >= HICAR_AUDIO_WD_L2_MAX_ATTEMPTS);
            bool in_cool = (ctx->wd_last_l2_ms > 0u && now_ms >= ctx->wd_last_l2_ms &&
                            (now_ms - ctx->wd_last_l2_ms) < (uint64_t)HICAR_AUDIO_WD_L2_COOLDOWN_MS);
            if (max_hit || in_cool) {
                ctx->wd_state = 3; /* COOLDOWN */
                ctx->wd_silence_since_ms = 0u;
            } else {
                ctx->wd_l2_consecutive++;
                ctx->wd_last_l2_ms = now_ms;
                ctx->wd_state = 3; /* COOLDOWN */
                ctx->wd_silence_since_ms = 0u;
                act = HICAR_AUDIO_WD_L2_RESET;
            }
        }
        au_mutex_unlock(&ctx->mx);
        if (act != HICAR_AUDIO_WD_NONE && cb) cb(cb_user, act);
        return act;
    }

    if (ctx->wd_state == 3 /* COOLDOWN */) {
        if (ctx->wd_l2_consecutive < HICAR_AUDIO_WD_L2_MAX_ATTEMPTS &&
            (ctx->wd_last_l2_ms == 0u ||
             (now_ms >= ctx->wd_last_l2_ms &&
              (now_ms - ctx->wd_last_l2_ms) >= (uint64_t)HICAR_AUDIO_WD_L2_COOLDOWN_MS))) {
            ctx->wd_state = 0;
            ctx->wd_silence_since_ms = 0u;
        }
        au_mutex_unlock(&ctx->mx);
        return HICAR_AUDIO_WD_NONE;
    }

    /* IDLE: accumulate continuous all-zero silence while music_playing */
    if (!music_playing) {
        ctx->wd_silence_since_ms = 0u;
        au_mutex_unlock(&ctx->mx);
        return HICAR_AUDIO_WD_NONE;
    }
    if (ctx->wd_silence_since_ms == 0u) {
        ctx->wd_silence_since_ms       = now_ms;
        ctx->wd_silence_start_aac_rx   = tel.music_aac_rx_count;
        ctx->wd_silence_start_music_in = tel.music_frames_in;
        au_mutex_unlock(&ctx->mx);
        return HICAR_AUDIO_WD_NONE;
    }
    if (now_ms >= ctx->wd_silence_since_ms &&
        (now_ms - ctx->wd_silence_since_ms) >= (uint64_t)HICAR_AUDIO_WD_L1_SILENCE_MS) {
        bool zero_stream = (tel.music_aac_rx_count > ctx->wd_silence_start_aac_rx) ||
                           (tel.music_frames_in > ctx->wd_silence_start_music_in);
        if (zero_stream) {
            if (ctx->wd_l2_consecutive >= HICAR_AUDIO_WD_L2_MAX_ATTEMPTS) {
                ctx->wd_state = 3;
                ctx->wd_silence_since_ms = 0u;
            } else {
                ctx->wd_state = 1; /* L1_WAIT_PLAY */
                ctx->wd_l1_pause_ms = now_ms;
                act = HICAR_AUDIO_WD_L1_PAUSE;
            }
        }
    }
    au_mutex_unlock(&ctx->mx);
    if (act != HICAR_AUDIO_WD_NONE && cb) cb(cb_user, act);
    return act;
}

void hicar_audio_set_volume(hicar_audio_t *ctx, int vol_0_100) {
    if (!ctx) return;
    if (vol_0_100 < 0) vol_0_100 = 0;
    if (vol_0_100 > 100) vol_0_100 = 100;
    ctx->volume_0_100 = vol_0_100;
}

void hicar_audio_set_mute(hicar_audio_t *ctx, bool mute) {
    if (ctx) ctx->mute = mute ? 1 : 0;
}

void hicar_audio_get_stats(hicar_audio_t *ctx, hicar_audio_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    out->aac_frames_decoded      = ctx->aac_frames_decoded;
    out->aac_decode_errors       = ctx->aac_decode_errors;
    out->music_frames_in         = ctx->music_frames_in;
    out->overlay_frames_in       = ctx->overlay_frames_in;
    out->mixed_frames_out        = ctx->mixed_frames_out;
    out->ducked_frames           = ctx->ducked_frames;
    out->clipped_samples         = ctx->clipped_samples;
    out->drift_trims             = ctx->drift_trims;
    out->ring_drops              = ctx->ring_drops;
    out->pcm_bytes_written       = ctx->pcm_bytes_written;
    out->underruns               = ctx->underruns;
    out->write_errors            = ctx->write_errors;
    out->gated_drops             = ctx->gated_drops;
    out->call_yield_drops        = ctx->call_yield_drops;
    out->tel_pcm_bytes_written   = ctx->tel_pcm_bytes_written;
    out->call_voice_rx_pkts      = ctx->call_voice_rx_pkts;
    out->call_first_rx_ms        = ctx->call_first_rx_ms;
    out->call_first_nz_ms        = ctx->call_first_nz_ms;
    out->call_first_nz_peak      = ctx->call_first_nz_peak;
    out->tel_probe_reqs          = ctx->tel_probe_reqs;
    out->tel_probe_ok            = ctx->tel_probe_ok;
    out->tel_hfp_yield_reqs      = ctx->tel_hfp_yield_reqs;
    out->tel_hfp_yield_ok        = ctx->tel_hfp_yield_ok;
    out->tel_hfp_restores        = ctx->tel_hfp_restores;
    out->ms_ent_heals            = ctx->ms_ent_heals;
    out->stuck_ann_heals         = ctx->stuck_ann_heals;
    out->tel_first_wr_ms         = ctx->tel_first_wr_ms;
    out->mic_bytes_captured      = ctx->mic_bytes_captured;
    out->mic_frames_emitted      = ctx->mic_frames_emitted;
    out->mic_starts              = ctx->mic_starts;
    out->mic_reuses              = ctx->mic_reuses;
    out->pkt_raw_adts            = ctx->pkt_raw_adts;
    out->pkt_hdr12_adts          = ctx->pkt_hdr12_adts;
    out->pkt_hdr12_pcm           = ctx->pkt_hdr12_pcm;
    out->pkt_trailer_bus         = ctx->pkt_trailer_bus;
    out->pkt_raw_pcm             = ctx->pkt_raw_pcm;
    out->music_buffered_frames   = ctx->music_bus.used;
    out->overlay_buffered_frames = au_max_overlay_used_locked(ctx);
    out->voice_buffered_frames   = ctx->voice_bus.used;
    out->ring_buffered_frames    = ctx->ring_bus.used;
    out->prompt_buffered_frames  = ctx->prompt_bus.used;
    out->tel_buffered_samples    = ctx->tel_bus.used;
    out->aac_sample_rate         = ctx->wfd_aac.sample_rate;
    out->aac_channels            = ctx->wfd_aac.channels;
    out->focus_want              = ctx->focus_want;
    out->focus_held              = ctx->focus_held;
    out->focus_port              = ctx->focus_port;
    out->active_conn             = ctx->active_conn;
    out->veh_active_conn         = ctx->veh_active_conn;
    out->veh_active_ent_conn     = ctx->veh_active_ent_conn;
    out->ms_ent_src              = ctx->ms_ent_src;
    out->ms_ent_verify_pending   = ctx->ms_ent_verify_pending;
    out->user_muted              = ctx->user_muted;
    out->last_peak_abs           = ctx->last_peak_abs;
    out->last_tel_peak_abs       = ctx->last_tel_peak_abs;
    out->phone_call_active       = ctx->phone_call_active;
    out->call_session_active     = ctx->call_session_active;
    out->call_route_mode         = ctx->call_route_mode;
    out->tel_focus_held          = ctx->tel_focus_held;
    out->tel_hfp_yielded         = ctx->tel_hfp_yielded;
    out->session_hfp_yielded     = ctx->session_hfp_yielded;
    out->session_hfp_armed       = ctx->session_hfp_armed;
    out->mic_active              = ctx->mic_active;
    out->mic_duck_q8             = ctx->mic_duck_q8;
    out->overlay_ducking_active  = ctx->overlay_ducking_active;
#ifdef HICAR_AUDIO_QNX_ALSA
    out->alsa_ready              = (ctx->pcm != NULL && ctx->pcm_rate > 0) ? 1 : 0;
    out->tel_alsa_ready          = (ctx->tel_pcm != NULL && ctx->tel_pcm_rate > 0) ? 1 : 0;
#else
    out->alsa_ready              = 0;
    out->tel_alsa_ready          = 0;
#endif
    out->last_focus_release_ms   = ctx->last_focus_release_ms;
    out->next_focus_retry_ms     = ctx->next_focus_retry_ms;
    snprintf(out->dev_name, sizeof(out->dev_name), "%s", ctx->dev_name);
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_get_silence_telemetry(hicar_audio_t *ctx, hicar_audio_silence_telemetry_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!ctx) return;
    uint64_t now_m = au_ctx_now_ms(ctx);
    au_mutex_lock(&ctx->mx);
    out->focus_want            = ctx->focus_want;
    out->focus_held            = ctx->focus_held;
    out->muted                 = (ctx->user_muted || ctx->mute || ctx->volume_0_100 <= 0) ? 1 : 0;
    out->phone_call_active     = ctx->phone_call_active;
    out->mic_active            = ctx->mic_active;
    out->overlay_active        = (ctx->overlay_hint_mask != 0 || au_max_overlay_used_locked(ctx) > 0u) ? 1 : 0;
    out->active_conn           = ctx->active_conn;
    int rpeak                  = ctx->recent_music_peak;
    if (ctx->last_music_rx_ms > 0u && now_m >= ctx->last_music_rx_ms &&
        (now_m - ctx->last_music_rx_ms) >= 500ULL) {
        rpeak = 0;
    }
    out->recent_peak           = rpeak;
    out->music_aac_rx_count    = ctx->music_aac_rx_count;
    out->music_frames_in       = ctx->music_frames_in;
    out->music_non_zero_frames = ctx->music_non_zero_frames;
    out->music_non_zero_ms     = ctx->music_non_zero_ms;
    out->last_music_rx_ms      = ctx->last_music_rx_ms;
    out->wd_l2_consecutive     = ctx->wd_l2_consecutive;
    out->wd_last_l2_ms         = ctx->wd_last_l2_ms;
    snprintf(out->dev_name, sizeof(out->dev_name), "%s", ctx->dev_name);
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_clear_recent_peak(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->recent_music_peak = 0;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_wd_record_l2(hicar_audio_t *ctx, uint64_t now_ms) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->wd_l2_consecutive++;
    ctx->wd_last_l2_ms = now_ms;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_wd_reset_l2_failures(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->wd_l2_consecutive = 0u;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_set_focus_hooks(hicar_audio_t *ctx, const hicar_audio_focus_hooks_t *hooks) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    if (hooks) {
        ctx->focus_hooks = *hooks;
    } else {
        memset(&ctx->focus_hooks, 0, sizeof(ctx->focus_hooks));
    }
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_set_ms_ent_hook(hicar_audio_t *ctx, hicar_audio_read_ms_ent_fn fn, void *user) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->ms_ent_hook_fn = fn;
    ctx->ms_ent_hook_user = user;
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_drive_focus_begin_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    do_focus_begin_sync(ctx);
}

void hicar_audio_drive_focus_end_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    do_focus_end_sync(ctx);
}

void hicar_audio_drive_tel_probe_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    int pending = ctx->tel_probe_req;
    au_mutex_unlock(&ctx->mx);
    if (!pending) return;
    do_tel_focus_probe_sync(ctx);
}

void hicar_audio_drive_tel_release_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    int pending = ctx->tel_release_req;
    au_mutex_unlock(&ctx->mx);
    if (!pending) return;
    do_tel_focus_release_sync(ctx);
}

void hicar_audio_drive_session_hfp_yield_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    int pending = ctx->session_hfp_yield_req;
    au_mutex_unlock(&ctx->mx);
    if (!pending) return;
    do_session_hfp_yield_sync(ctx);
}

void hicar_audio_drive_hfp_restore_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    int pending = ctx->tel_hfp_restore_req || ctx->tel_hfp_yielded ||
                  ctx->session_hfp_yielded || ctx->session_hfp_armed;
    au_mutex_unlock(&ctx->mx);
    if (!pending) return;
    do_hfp_restore_sync(ctx);
}

void hicar_audio_drive_ms_ent_refresh_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    int pending = ctx->ms_ent_refresh_req;
    au_mutex_unlock(&ctx->mx);
    if (!pending) return;
    do_ms_ent_refresh_sync(ctx);
}

void hicar_audio_drive_self_heal_sync(hicar_audio_t *ctx) {
    if (!ctx) return;
    int do_ann = 0, do_ref = 0;
    au_mutex_lock(&ctx->mx);
    if (ctx->stuck_ann_heal_req) do_ann = 1;
    if (ctx->ms_ent_refresh_req) do_ref = 1;
    au_mutex_unlock(&ctx->mx);
    if (do_ann) do_stuck_ann_heal_sync(ctx);
    if (do_ref) do_ms_ent_refresh_sync(ctx);
}

void hicar_audio_set_no_ann_heal_path(hicar_audio_t *ctx, const char *path) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    snprintf(ctx->no_ann_heal_path, sizeof(ctx->no_ann_heal_path), "%s",
             (path && path[0]) ? path : HICAR_AUDIO_NO_ANN_HEAL_PATH);
    au_mutex_unlock(&ctx->mx);
}

void hicar_audio_set_test_focus_state(hicar_audio_t *ctx, int focus_held, int user_muted) {
    if (!ctx) return;
    au_mutex_lock(&ctx->mx);
    ctx->focus_held = focus_held ? 1 : 0;
    ctx->user_muted = user_muted ? 1 : 0;
    au_mutex_unlock(&ctx->mx);
}
