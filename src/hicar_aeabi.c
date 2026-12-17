/**
 * @file hicar_aeabi.c
 * @brief Platform runtime for touareg-hicar:
 *        - QNX 6.6 ARMv7 softfp __aeabi_memcpy/memmove/memset/memclr hidden shims
 *        - mbedtls_hardware_poll() & hicar_random_bytes() (/dev/urandom on QNX/POSIX, rand_s() on Windows)
 *        - Thread-safe tiered logger (/tmp/hicar_debug.log + stdout, QNX /tmp RAMFS safe)
 *        - Monotonic/wall clocks, persist readiness retry, error strings, and config defaults
 */

#ifdef _WIN32
#define _CRT_RAND_S
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "hicar_common.h"

/* ============================================================================
 * 1. QNX 6.6 ARMv7 softfp EABI Memory Shims
 * ============================================================================ */

#if defined(__QNX__) || defined(__QNXNTO__)

#define HICAR_EABI __attribute__((visibility("hidden"), used))

static void *(*volatile hicar_mc_)(void *, const void *, size_t) = memcpy;
static void *(*volatile hicar_mm_)(void *, const void *, size_t) = memmove;
static void *(*volatile hicar_ms_)(void *, int, size_t) = memset;

HICAR_EABI void __aeabi_memcpy(void *d, const void *s, size_t n)  { hicar_mc_(d, s, n); }
HICAR_EABI void __aeabi_memcpy4(void *d, const void *s, size_t n) { hicar_mc_(d, s, n); }
HICAR_EABI void __aeabi_memcpy8(void *d, const void *s, size_t n) { hicar_mc_(d, s, n); }
HICAR_EABI void __aeabi_memmove(void *d, const void *s, size_t n)  { hicar_mm_(d, s, n); }
HICAR_EABI void __aeabi_memmove4(void *d, const void *s, size_t n) { hicar_mm_(d, s, n); }
HICAR_EABI void __aeabi_memmove8(void *d, const void *s, size_t n) { hicar_mm_(d, s, n); }
/* Note: ARM EABI swaps (size, value) arguments compared to standard memset(d, c, n) */
HICAR_EABI void __aeabi_memset(void *d, size_t n, int c)  { hicar_ms_(d, c, n); }
HICAR_EABI void __aeabi_memset4(void *d, size_t n, int c) { hicar_ms_(d, c, n); }
HICAR_EABI void __aeabi_memset8(void *d, size_t n, int c) { hicar_ms_(d, c, n); }
HICAR_EABI void __aeabi_memclr(void *d, size_t n)  { hicar_ms_(d, 0, n); }
HICAR_EABI void __aeabi_memclr4(void *d, size_t n) { hicar_ms_(d, 0, n); }
HICAR_EABI void __aeabi_memclr8(void *d, size_t n) { hicar_ms_(d, 0, n); }

#endif /* __QNX__ || __QNXNTO__ */

/* ============================================================================
 * 2. mbedTLS Hardware Entropy Callback (MBEDTLS_ENTROPY_HARDWARE_ALT) & CSPRNG
 * ============================================================================ */

#define HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED (-0x003C)

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen);

int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    if (!olen || (!output && len > 0u)) {
        return HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    *olen = 0u;
    if (len == 0u) {
        return 0;
    }

#if defined(_WIN32)
    size_t pos = 0u;
    while (pos < len) {
        unsigned int r = 0u;
        if (rand_s(&r) != 0) {
            return HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        size_t chunk = HICAR_MIN(sizeof(r), len - pos);
        memcpy(output + pos, &r, chunk);
        pos += chunk;
    }
    *olen = pos;
    return 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    }
    size_t got = 0u;
    while (got < len) {
        ssize_t r = read(fd, output + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        if (r == 0) {
            close(fd);
            return HICAR_MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        }
        got += (size_t)r;
    }
    close(fd);
    *olen = got;
    return 0;
#endif
}

int hicar_random_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0u) {
        return HICAR_ERR_INVAL;
    }
    size_t olen = 0u;
    int rc = mbedtls_hardware_poll(NULL, out, len, &olen);
    if (rc != 0 || olen != len) {
        return HICAR_ERR_CRYPTO;
    }
    return HICAR_OK;
}

/* ============================================================================
 * 3. Error Strings
 * ============================================================================ */

const char *hicar_err_str(int err) {
    switch (err) {
        case HICAR_OK:                return "OK";
        case HICAR_ERR_INVAL:         return "INVAL";
        case HICAR_ERR_NOMEM:         return "NOMEM";
        case HICAR_ERR_OVERFLOW:      return "OVERFLOW";
        case HICAR_ERR_CRC:           return "CRC_MISMATCH";
        case HICAR_ERR_PROTO:         return "PROTO_ERROR";
        case HICAR_ERR_CRYPTO:        return "CRYPTO_ERROR";
        case HICAR_ERR_AUTH_NEED_PIN: return "AUTH_NEED_PIN";
        case HICAR_ERR_AUTH_FAILED:   return "AUTH_FAILED";
        case HICAR_ERR_IO:            return "IO_ERROR";
        case HICAR_ERR_NOT_FOUND:     return "NOT_FOUND";
        case HICAR_ERR_TIMEOUT:       return "TIMEOUT";
        case HICAR_ERR_AGAIN:         return "AGAIN";
        case HICAR_ERR_UNSUPPORTED:   return "UNSUPPORTED";
        case HICAR_ERR_USB_UNPLUGGED: return "USB_UNPLUGGED";
        default:                      return "UNKNOWN";
    }
}

/* ============================================================================
 * 4. Cross-Platform Clocks & Sleep
 * ============================================================================ */

uint64_t hicar_time_ms(void) {
#if defined(_WIN32)
    FILETIME ft;
    ULARGE_INTEGER uli;
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    /* FILETIME epoch 1601-01-01 to Unix epoch 1970-01-01 = 116444736000000000 * 100ns */
    if (uli.QuadPart < 116444736000000000ULL) {
        return 0u;
    }
    return (uli.QuadPart - 116444736000000000ULL) / 10000ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

uint32_t hicar_time_sec(void) {
    return (uint32_t)(hicar_time_ms() / 1000ULL);
}

uint64_t hicar_monotonic_ms(void) {
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return hicar_time_ms();
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

void hicar_sleep_ms(uint32_t ms) {
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
#endif
}

/* ============================================================================
 * 5. Startup Persist Directory Readiness Retry (up to 60s @ 500ms step)
 * ============================================================================ */

bool hicar_persist_dir_try_ready(const char *persist_dir) {
    if (!persist_dir || persist_dir[0] == '\0') {
        return false;
    }
    char dir[300];
    size_t len = strlen(persist_dir);
    if (len >= sizeof(dir)) {
        return false;
    }
    memcpy(dir, persist_dir, len + 1u);
    while (len > 1u && (dir[len - 1u] == '/' || dir[len - 1u] == '\\')) {
        dir[--len] = '\0';
    }

#if defined(_WIN32)
    DWORD attr = GetFileAttributesA(dir);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        if (!CreateDirectoryA(dir, NULL)) {
            if (GetLastError() != ERROR_ALREADY_EXISTS) {
                return false;
            }
        }
        attr = GetFileAttributesA(dir);
    }
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return false;
    }
    char probe[340];
    int n = snprintf(probe, sizeof(probe), "%s\\.hicar_rw_probe", dir);
    if (n <= 0 || (size_t)n >= sizeof(probe)) {
        return false;
    }
    HANDLE h = CreateFileA(probe, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    CloseHandle(h);
    (void)DeleteFileA(probe);
    return true;
#else
    struct stat st;
    if (stat(dir, &st) != 0) {
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
            return false;
        }
        if (stat(dir, &st) != 0) {
            return false;
        }
    }
    if (!S_ISDIR(st.st_mode)) {
        return false;
    }
    if (access(dir, W_OK | X_OK) != 0) {
        return false;
    }
    char probe[340];
    int n = snprintf(probe, sizeof(probe), "%s/.hicar_rw_probe", dir);
    if (n <= 0 || (size_t)n >= sizeof(probe)) {
        return false;
    }
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    close(fd);
    (void)unlink(probe);
    return true;
#endif
}

int hicar_persist_dir_wait_ready(const char *persist_dir,
                                 uint32_t max_wait_ms,
                                 uint32_t step_ms,
                                 hicar_stop_check_fn should_stop,
                                 hicar_dir_ready_fn probe_fn,
                                 void *user,
                                 uint32_t *out_attempts) {
    if (!persist_dir || persist_dir[0] == '\0') {
        if (out_attempts) *out_attempts = 0u;
        return HICAR_ERR_INVAL;
    }
    uint32_t eff_step = (step_ms > 0u) ? step_ms : HICAR_PERSIST_WAIT_STEP_MS;
    uint64_t start_ms = hicar_monotonic_ms();
    uint64_t deadline = start_ms + (uint64_t)max_wait_ms;
    uint32_t attempts = 0u;

    for (;;) {
        if (should_stop && should_stop(user)) {
            if (out_attempts) *out_attempts = attempts;
            return HICAR_ERR_AGAIN;
        }
        attempts++;
        bool ready = probe_fn ? probe_fn(persist_dir, user)
                              : hicar_persist_dir_try_ready(persist_dir);
        if (ready) {
            if (out_attempts) *out_attempts = attempts;
            return HICAR_OK;
        }
        uint64_t now = hicar_monotonic_ms();
        if (max_wait_ms == 0u || now >= deadline) {
            if (out_attempts) *out_attempts = attempts;
            return HICAR_ERR_TIMEOUT;
        }
        if (attempts == 1u || (attempts % 10u) == 0u) {
            HICAR_LOGW("PERSIST", "Waiting for persist_dir '%s' to become writable (attempt=%u, elapsed=%llu/%u ms)...",
                       persist_dir, (unsigned)attempts,
                       (unsigned long long)(now - start_ms), (unsigned)max_wait_ms);
        }
        uint64_t rem = deadline - now;
        uint32_t sleep_target = (rem < (uint64_t)eff_step) ? (uint32_t)rem : eff_step;
        uint32_t slept = 0u;
        while (slept < sleep_target) {
            if (should_stop && should_stop(user)) {
                if (out_attempts) *out_attempts = attempts;
                return HICAR_ERR_AGAIN;
            }
            uint32_t chunk = sleep_target - slept;
            if (should_stop && chunk > 100u) {
                chunk = 100u;
            }
            hicar_sleep_ms(chunk);
            slept += chunk;
        }
    }
}

/* ============================================================================
 * 6. Global Config Defaults
 * ============================================================================ */

void hicar_config_init_defaults(hicar_config_t *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->device_id, sizeof(cfg->device_id), "56573238373848433031"); /* 20-char uppercase hex ASCII */
    snprintf(cfg->model_id, sizeof(cfg->model_id), "%s", HICAR_DEFAULT_MODEL_ID);
    snprintf(cfg->short_name, sizeof(cfg->short_name), "%s", HICAR_DEFAULT_SHORT_NAME);
    snprintf(cfg->ncm_ip, sizeof(cfg->ncm_ip), "%s", HICAR_DEFAULT_NCM_IP);
    cfg->nearby_port     = HICAR_DEFAULT_NEARBY_PORT;

    cfg->video_w         = HICAR_DEFAULT_VIDEO_W;
    cfg->video_h         = HICAR_DEFAULT_VIDEO_H;
    cfg->screen_w        = HICAR_DEFAULT_VIDEO_W;
    cfg->screen_h        = HICAR_DEFAULT_VIDEO_H;
    cfg->dpi             = HICAR_DEFAULT_DPI;
    cfg->fps             = HICAR_DEFAULT_FPS;
    cfg->day_night_mode  = HICAR_DAY_NIGHT_DAY;

    cfg->support_hevc    = false; /* Tegra K1 NVDEC is H.264 only */
    cfg->support_mic     = true;
    cfg->multi_audio_bus = true;

    snprintf(cfg->persist_dir, sizeof(cfg->persist_dir), "%s", HICAR_DEFAULT_PERSIST_DIR);
    snprintf(cfg->log_path, sizeof(cfg->log_path), "%s", HICAR_DEFAULT_LOG_PATH);
    cfg->log_level       = HICAR_LOG_INFO;
}

/* ============================================================================
 * 7. Thread-Safe Tiered Logger (/tmp/hicar_debug.log + stdout)
 * ============================================================================ */

#define HICAR_LOG_MAX_FILE_BYTES (2u * 1024u * 1024u)

static FILE  *g_log_fp          = NULL;
static char   g_log_path[256]   = { 0 };
static int    g_log_level       = HICAR_LOG_INFO;
static bool   g_log_stdout      = true;
static size_t g_log_file_bytes  = 0;

#if defined(_WIN32)
static INIT_ONCE        g_log_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_log_cs;

static BOOL CALLBACK hicar_log_init_cs(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_log_cs);
    return TRUE;
}

static void hicar_log_lock(void) {
    InitOnceExecuteOnce(&g_log_once, hicar_log_init_cs, NULL, NULL);
    EnterCriticalSection(&g_log_cs);
}

static void hicar_log_unlock(void) {
    LeaveCriticalSection(&g_log_cs);
}
#else
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;

static void hicar_log_lock(void) {
    pthread_mutex_lock(&g_log_mu);
}

static void hicar_log_unlock(void) {
    pthread_mutex_unlock(&g_log_mu);
}
#endif

static const char *hicar_level_name(int level) {
    switch (level) {
        case HICAR_LOG_ERROR: return "ERR";
        case HICAR_LOG_WARN:  return "WRN";
        case HICAR_LOG_INFO:  return "INF";
        case HICAR_LOG_DEBUG: return "DBG";
        case HICAR_LOG_TRACE: return "TRC";
        default:              return "UNK";
    }
}

int hicar_log_init(const char *log_path, int min_level, bool also_stdout) {
    hicar_log_lock();
    if (g_log_fp) {
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    g_log_level      = min_level;
    g_log_stdout     = also_stdout;
    g_log_file_bytes = 0u;
    g_log_path[0]    = '\0';

    if (log_path && log_path[0] != '\0') {
        snprintf(g_log_path, sizeof(g_log_path), "%s", log_path);
        g_log_fp = fopen(g_log_path, "ab");
        if (g_log_fp) {
#ifndef _WIN32
            (void)chmod(g_log_path, 0644);
#endif
            if (fseek(g_log_fp, 0, SEEK_END) == 0) {
                long pos = ftell(g_log_fp);
                if (pos > 0) {
                    g_log_file_bytes = (size_t)pos;
                }
            }
        }
    }
    int rc = (log_path && log_path[0] != '\0' && !g_log_fp) ? HICAR_ERR_IO : HICAR_OK;
    hicar_log_unlock();
    return rc;
}

void hicar_log_close(void) {
    hicar_log_lock();
    if (g_log_fp) {
        fflush(g_log_fp);
        fclose(g_log_fp);
        g_log_fp = NULL;
    }
    g_log_file_bytes = 0u;
    hicar_log_unlock();
}

void hicar_log_set_level(int min_level) {
    hicar_log_lock();
    g_log_level = min_level;
    hicar_log_unlock();
}

int hicar_log_get_level(void) {
    hicar_log_lock();
    int lvl = g_log_level;
    hicar_log_unlock();
    return lvl;
}

static void hicar_format_timestamp(char out[32]) {
    uint64_t ms = hicar_time_ms();
    time_t sec = (time_t)(ms / 1000ULL);
    unsigned rem_ms = (unsigned)(ms % 1000ULL);
    struct tm tm_buf;
#if defined(_WIN32)
    localtime_s(&tm_buf, &sec);
#else
    localtime_r(&sec, &tm_buf);
#endif
    snprintf(out, 32, "%04d-%02d-%02d %02d:%02d:%02d.%03u",
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, rem_ms);
}

void hicar_log_write(int level, const char *tag, const char *fmt, ...) {
    if (!fmt) {
        return;
    }
    if (level > g_log_level) {
        return;
    }

    char ts[32];
    hicar_format_timestamp(ts);

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    char line[1152];
    int n = snprintf(line, sizeof(line), "[%s] [%s] [%s] %s\n",
                     ts, hicar_level_name(level), tag ? tag : "HICAR", msg);
    if (n <= 0) {
        return;
    }
    size_t write_len = (size_t)n;
    if (write_len >= sizeof(line)) {
        write_len = sizeof(line) - 1u;
        line[write_len - 1u] = '\n';
    }

    hicar_log_lock();
    if (level <= g_log_level) {
        if (g_log_stdout) {
            fwrite(line, 1, write_len, stdout);
            fflush(stdout);
        }
        if (g_log_fp) {
            /* In-place truncate on cap: QNX /tmp RAMFS forbids rename() and mkdir() */
            if (g_log_file_bytes + write_len > HICAR_LOG_MAX_FILE_BYTES && g_log_path[0] != '\0') {
                fclose(g_log_fp);
                g_log_fp = fopen(g_log_path, "wb");
#ifndef _WIN32
                if (g_log_fp) {
                    (void)chmod(g_log_path, 0644);
                }
#endif
                g_log_file_bytes = 0u;
            }
            if (g_log_fp) {
                size_t wr = fwrite(line, 1, write_len, g_log_fp);
                g_log_file_bytes += wr;
                fflush(g_log_fp);
            }
        }
    }
    hicar_log_unlock();
}

void hicar_log_hexdump(int level, const char *tag, const char *label,
                       const uint8_t *data, size_t len) {
    if (level > g_log_level || (!data && len > 0u)) {
        return;
    }
    size_t dump_len = HICAR_MIN(len, 64u);
    char hexbuf[64 * 3 + 16];
    size_t pos = 0u;
    for (size_t i = 0u; i < dump_len; i++) {
        int n = snprintf(hexbuf + pos, sizeof(hexbuf) - pos, "%02X%s",
                         data[i], (i + 1u < dump_len) ? " " : "");
        if (n <= 0) break;
        pos += (size_t)n;
    }
    if (len > dump_len) {
        snprintf(hexbuf + pos, sizeof(hexbuf) - pos, " ...");
    } else if (dump_len == 0u) {
        snprintf(hexbuf, sizeof(hexbuf), "(empty)");
    }
    hicar_log_write(level, tag, "%s (%zu B): %s", label ? label : "hex", len, hexbuf);
}
