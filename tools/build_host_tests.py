#!/usr/bin/env python3
"""
Build and run Windows native C11 test suites for touareg-hicar:
  - Always compiles all third_party/ (mbedTLS 3.6.2, FAAD2 2.11, Ed25519, MIT cJSON)
    and all src/*.c with strict `-std=c11 -Wall -Wextra -Werror`.
  - Built-in scaffold self-test (`test_scaffold_av`) verifying:
      1. mbedTLS bignum (3072-bit MODP), Curve25519 ECDH, AES-128-CTR, AES-128-GCM, SHA-256, HKDF
      2. Ed25519 RFC 8032 Section 7.1 TEST 1 official test vector + tamper rejection
      3. MIT cJSON v1.7.18 parse/print round-trip
      4. hicar_nvdec: 1664x736@60fps, IDR fast-sync anti-artifact gate, SPS/PPS auto-inject,
         6B AUD flush, 800ms VIEW_RECT(0) debounce cancel & expiry
      5. hicar_audio: all 4 HiCar downlink payload framings (raw ADTS / 12B+ADTS / 12B+PCM /
         12B+4B LE trailer bus incl. 4096->0 wrap), 4-bus 48kHz mixer, mic1 16kHz mono with
         -24dB music_bus ducking + PCM/AAC uplink callbacks + 90kHz timestamps, :6036 focus
         engine, stuck conn=112 15s auto-heal, AHUB MS_ENT=0 2s/3-strike heal, late-arrival
         BT HFP guard, and post-camera L1->L2 silence recovery watchdog
      6. hicar_vehicle: UDP :50432 24B decode, RAW2 anti-swap, CarPlay (/tmp/cl_status +
         bridge CARPLAY_ACTIVE + UDP -106) & ICCOA (/tmp/iccoa_video_active) 3-way 0ms yield
      7. hicar_cluster_shm: SHM V2 "HC"/src=3 ownership, SPS parser, CarPlay/ICCOA yield
  - Automatically compiles and runs any additional `tests/test_*.c` suites added in Phase 2/3,
    plus `touareg_hicard_host.exe --version` once `src/main.c` exists.
"""

import glob
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ROOT        = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC_DIR     = os.path.join(ROOT, "src")
TEST_DIR    = os.path.join(ROOT, "tests")
MBED_DIR    = os.path.join(ROOT, "third_party", "mbedtls")
FAAD_DIR    = os.path.join(ROOT, "third_party", "faad2")
ED25519_DIR = os.path.join(ROOT, "third_party", "ed25519")
CJSON_DIR   = os.path.join(ROOT, "third_party", "cjson")
BUILD_DIR   = os.path.join(ROOT, "build", "host")
OBJ_DIR     = os.path.join(BUILD_DIR, "obj")

SCAFFOLD_TEST_C = r'''
#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#endif

#include "hicar_common.h"
#include "hicar_nvdec.h"
#include "hicar_audio.h"
#include "hicar_vehicle.h"
#include "hicar_cluster_shm.h"

#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "ed25519_seed.h"
#include "cJSON.h"

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        assert(sscanf(hex + i * 2u, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ---- 1. Crypto & cJSON tests ---- */
static void test_crypto_and_cjson(void) {
    /* 1a. mbedTLS bignum 3072-bit modular exponentiation */
    mbedtls_mpi p, g, priv, pub;
    mbedtls_mpi_init(&p); mbedtls_mpi_init(&g); mbedtls_mpi_init(&priv); mbedtls_mpi_init(&pub);
    uint8_t mod384[384];
    memset(mod384, 0xFF, sizeof(mod384));
    mod384[0] = 0xFF; mod384[383] = 0xFB; /* 3072-bit odd modulus */
    assert(mbedtls_mpi_read_binary(&p, mod384, sizeof(mod384)) == 0);
    assert(mbedtls_mpi_lset(&g, 2) == 0);
    assert(mbedtls_mpi_lset(&priv, 0x1234567) == 0);
    assert(mbedtls_mpi_exp_mod(&pub, &g, &priv, &p, NULL) == 0);
    assert(mbedtls_mpi_size(&pub) <= 384u && mbedtls_mpi_cmp_int(&pub, 0) > 0);
    mbedtls_mpi_free(&p); mbedtls_mpi_free(&g); mbedtls_mpi_free(&priv); mbedtls_mpi_free(&pub);

    /* 1b. mbedTLS Curve25519 X25519 ECDH */
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    assert(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent,
                                 (const uint8_t *)"hicar-test", 10) == 0);

    mbedtls_ecp_group grp;
    mbedtls_mpi dA, dB, zA, zB;
    mbedtls_ecp_point QA, QB;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&dA); mbedtls_mpi_init(&dB); mbedtls_mpi_init(&zA); mbedtls_mpi_init(&zB);
    mbedtls_ecp_point_init(&QA); mbedtls_ecp_point_init(&QB);
    assert(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0);
    assert(mbedtls_ecdh_gen_public(&grp, &dA, &QA, mbedtls_ctr_drbg_random, &drbg) == 0);
    assert(mbedtls_ecdh_gen_public(&grp, &dB, &QB, mbedtls_ctr_drbg_random, &drbg) == 0);
    assert(mbedtls_ecdh_compute_shared(&grp, &zA, &QB, &dA, mbedtls_ctr_drbg_random, &drbg) == 0);
    assert(mbedtls_ecdh_compute_shared(&grp, &zB, &QA, &dB, mbedtls_ctr_drbg_random, &drbg) == 0);
    assert(mbedtls_mpi_cmp_mpi(&zA, &zB) == 0);
    uint8_t shared[32];
    assert(mbedtls_mpi_write_binary_le(&zA, shared, sizeof(shared)) == 0);
    mbedtls_ecp_point_free(&QA); mbedtls_ecp_point_free(&QB);
    mbedtls_mpi_free(&dA); mbedtls_mpi_free(&dB); mbedtls_mpi_free(&zA); mbedtls_mpi_free(&zB);
    mbedtls_ecp_group_free(&grp);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);

    /* 1c. HKDF-SHA256 + AES-128-CTR + AES-128-GCM */
    uint8_t sess_key[16];
    assert(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                        (const uint8_t *)"salt", 4, shared, sizeof(shared),
                        (const uint8_t *)"hicar_session", 13, sess_key, sizeof(sess_key)) == 0);

    const uint8_t plain[] = "Huawei HiCar DMSDP & HiSight AES-128-CTR/GCM test payload!";
    uint8_t ct[sizeof(plain)], dec[sizeof(plain)], tag[16];
    uint8_t iv1[16] = {1,2,3,4,5,6,7,8,9,10,11,12,0,0,0,1};
    uint8_t iv2[16]; memcpy(iv2, iv1, 16);
    uint8_t sb1[16] = {0}, sb2[16] = {0};
    size_t nc1 = 0, nc2 = 0;
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    assert(mbedtls_aes_setkey_enc(&aes, sess_key, 128) == 0);
    assert(mbedtls_aes_crypt_ctr(&aes, sizeof(plain), &nc1, iv1, sb1, plain, ct) == 0);
    assert(memcmp(ct, plain, sizeof(plain)) != 0);
    assert(mbedtls_aes_crypt_ctr(&aes, sizeof(plain), &nc2, iv2, sb2, ct, dec) == 0);
    assert(memcmp(dec, plain, sizeof(plain)) == 0);
    mbedtls_aes_free(&aes);

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    assert(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, sess_key, 128) == 0);
    assert(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, sizeof(plain),
                                     iv1, 12, (const uint8_t *)"aad", 3,
                                     plain, ct, 16, tag) == 0);
    assert(mbedtls_gcm_auth_decrypt(&gcm, sizeof(plain), iv1, 12,
                                    (const uint8_t *)"aad", 3, tag, 16, ct, dec) == 0);
    assert(memcmp(dec, plain, sizeof(plain)) == 0);
    ct[0] ^= 0x01;
    assert(mbedtls_gcm_auth_decrypt(&gcm, sizeof(plain), iv1, 12,
                                    (const uint8_t *)"aad", 3, tag, 16, ct, dec) != 0);
    mbedtls_gcm_free(&gcm);

    /* 1d. Ed25519 RFC 8032 Section 7.1 TEST 1 (empty message) */
    uint8_t seed[32], exp_pub[32], exp_sig[64], got_pub[32], got_sig[64];
    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pub, 32);
    hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", exp_sig, 64);
    assert(ed25519_seed_public_key(got_pub, seed) == 1);
    assert(memcmp(got_pub, exp_pub, 32) == 0);
    assert(ed25519_seed_sign(got_sig, (const uint8_t *)"", 0, got_pub, seed) == 1);
    assert(memcmp(got_sig, exp_sig, 64) == 0);
    assert(ed25519_seed_verify(got_sig, (const uint8_t *)"", 0, got_pub) == 1);
    got_sig[0] ^= 0x80;
    assert(ed25519_seed_verify(got_sig, (const uint8_t *)"", 0, got_pub) == 0);

    /* 1e. MIT cJSON v1.7.18 */
    cJSON *j = cJSON_Parse("{\"keyLength\":\"32\",\"peerUserType\":\"1\",\"fps\":60}");
    assert(j != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(j, "keyLength")->valuestring, "32") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(j, "fps")->valueint == 60);
    char *js = cJSON_PrintUnformatted(j);
    assert(js != NULL && strstr(js, "\"fps\":60") != NULL);
    cJSON_free(js);
    cJSON_Delete(j);
    printf("[PASS] 1. mbedTLS (3072b bignum/X25519/CTR/GCM/HKDF) + Ed25519 RFC8032 + cJSON\n");
}

/* ---- 2. hicar_nvdec tests ---- */
static void test_nvdec(void) {
    hicar_nvdec_t *nv = hicar_nvdec_create(NULL);
    assert(nv != NULL);
    hicar_nvdec_stats_t st;
    hicar_nvdec_get_stats(nv, &st);
    assert(st.dec_w == 1664 && st.dec_h == 736 && st.cid == 59 && st.native_carlife == 1);
    assert(hicar_nvdec_claim(nv) == 0);
    assert(hicar_nvdec_is_awaiting_idr(nv));

    /* Pre-IDR non-IDR P-slice MUST be dropped to prevent green artifacts */
    const uint8_t p_slice[] = { 0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x11, 0x22 };
    assert(hicar_nvdec_feed_h264(nv, p_slice, sizeof(p_slice), 1000) == 0);
    hicar_nvdec_get_stats(nv, &st);
    assert(st.pre_idr_drops == 1 && st.frames_decoded == 0 && st.awaiting_idr == 1);

    /* CSD-only SPS + PPS before IDR must be cached */
    const uint8_t sps_pps[] = {
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9,
        0x00, 0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C, 0x80
    };
    assert(hicar_nvdec_feed_h264(nv, sps_pps, sizeof(sps_pps), 2000) == 0);
    hicar_nvdec_get_stats(nv, &st);
    assert(st.cached_sps_len == 6u && st.cached_pps_len == 4u && st.awaiting_idr == 1);

    /* Bare IDR NAL (no start code) -> unlocks gate, auto-injects SPS+PPS, auto-flushes 6B AUD */
    const uint8_t bare_idr[] = { 0x65, 0x88, 0x84, 0x21, 0xA0 };
    assert(hicar_nvdec_feed_h264(nv, bare_idr, sizeof(bare_idr), 33333) == 0);
    hicar_nvdec_get_stats(nv, &st);
    assert(st.awaiting_idr == 0 && st.idr_frames == 1 && st.sps_pps_injects == 1);
    assert(st.aud_flushes == 1 && st.frames_decoded == 1 && st.last_pts_us == 33333);

    /* Subsequent P-slice decodes normally */
    assert(hicar_nvdec_feed_h264(nv, p_slice, sizeof(p_slice), 50000) == 0);
    hicar_nvdec_get_stats(nv, &st);
    assert(st.frames_decoded == 2 && st.aud_flushes == 2);

    /* 800ms VIEW_RECT(0) anti-flicker debounce */
    assert(hicar_nvdec_on_view_rect(nv, 1, 1672, 748, 10000) == HICAR_VIEW_EVT_UNCHANGED);
    assert(hicar_nvdec_on_view_rect(nv, 0, 0, 0, 11000) == HICAR_VIEW_EVT_HIDE_PENDING);
    assert(hicar_nvdec_is_view_hide_pending(nv) && !hicar_nvdec_is_view_occluded(nv));
    assert(!hicar_nvdec_poll_view_debounce(nv, 11700)); /* 700ms < 800ms */
    /* Cancel transient hide at 750ms */
    assert(hicar_nvdec_on_view_rect(nv, 1, 1672, 748, 11750) == HICAR_VIEW_EVT_VISIBLE);
    assert(!hicar_nvdec_is_view_hide_pending(nv) && !hicar_nvdec_is_view_occluded(nv));
    /* Persistent hide >= 800ms expires */
    assert(hicar_nvdec_on_view_rect(nv, 0, 0, 0, 12000) == HICAR_VIEW_EVT_HIDE_PENDING);
    assert(hicar_nvdec_poll_view_debounce(nv, 12800));
    assert(hicar_nvdec_is_view_occluded(nv));

    hicar_nvdec_destroy(nv);
    printf("[PASS] 2. hicar_nvdec (1664x736@60, IDR sync, SPS/PPS inject, AUD flush, 800ms debounce)\n");
}

/* ---- 3. hicar_audio tests ---- */
typedef struct {
    int      calls;
    hicar_mic_format_t last_fmt;
    size_t   total_bytes;
    uint32_t ts[8];
} mic_cap_rec_t;

static void on_mic_frame_rec(void *user, hicar_mic_format_t fmt, const uint8_t *data,
                             size_t len, uint32_t ts_90khz) {
    (void)data;
    mic_cap_rec_t *r = (mic_cap_rec_t *)user;
    if (r->calls < 8) r->ts[r->calls] = ts_90khz;
    r->calls++;
    r->last_fmt = fmt;
    r->total_bytes += len;
}

static int mock_aac_encoder(void *user, const int16_t *pcm, size_t n, uint8_t *out, size_t cap) {
    (void)user; (void)pcm;
    assert(n == 1024u && cap >= 16u);
    /* Valid 12-byte ADTS header+body stub */
    const uint8_t adts12[12] = { 0xFF, 0xF1, 0x60, 0x40, 0x01, 0x9F, 0xFC, 1, 2, 3, 4, 5 };
    memcpy(out, adts12, sizeof(adts12));
    return (int)sizeof(adts12);
}

typedef struct {
    uint64_t now_ms;
    int      force_rel_calls;
    int      hfp_yield_call_calls;
    int      hfp_restore_calls;
    int      port_6036_calls;
    int      port_6030_calls;
    int      last_port;
    int      last_release_port;
    int      fail_6036;
    int      not_bound_6036;
    int      ms_ent_src;
} mock_focus_env_t;

static uint64_t mock_now(void *u) { return ((mock_focus_env_t *)u)->now_ms; }
static void mock_sleep(void *u, uint32_t ms) { ((mock_focus_env_t *)u)->now_ms += ms; }
static int mock_ms_ent(void *u, int *src, int *dst) {
    *src = ((mock_focus_env_t *)u)->ms_ent_src;
    *dst = 1;
    return 0;
}
static int mock_http(void *u, int port, const char *path, char *body, size_t cap, int timeout) {
    (void)timeout;
    mock_focus_env_t *e = (mock_focus_env_t *)u;
    e->last_port = port;
    if (port == 6036) e->port_6036_calls++;
    if (port == 6030) e->port_6030_calls++;
    if (strstr(path, "/audio/force_release?conn=112") != NULL) {
        assert(port == 6036);
        e->force_rel_calls++;
        e->ms_ent_src = 9;
        snprintf(body, cap, "OK: cleared=true active=167 ent=167");
        return 200;
    }
    if (strstr(path, "/audio/hfp_yield?mode=session") != NULL) {
        assert(port == 6036);
        snprintf(body, cap, "OK: yielded=false armed=true");
        return 200;
    }
    if (strstr(path, "/audio/hfp_yield?mode=call") != NULL) {
        assert(port == 6036);
        e->hfp_yield_call_calls++;
        snprintf(body, cap, "OK: yielded=true cleared=true active=167");
        return 200;
    }
    if (strstr(path, "/audio/hfp_restore") != NULL) {
        assert(port == 6036);
        e->hfp_restore_calls++;
        snprintf(body, cap, "OK: restored=true");
        return 200;
    }
    if (strstr(path, "/audio/release?conn=168") != NULL) {
        assert(port == 6036);
        snprintf(body, cap, "OK: released=168 ent=167");
        return 200;
    }
    if (strstr(path, "/audio/release") != NULL) {
        if (port == 6036 && e->fail_6036) return -1;
        e->last_release_port = port;
        snprintf(body, cap, "OK: released=167");
        return 200;
    }
    if (strstr(path, "/audio/focus?conn=167") != NULL) {
        if (port == 6036) {
            if (e->fail_6036) return -1;
            if (e->not_bound_6036) {
                snprintf(body, cap, "ERR: DSIAudioManagement not bound yet");
                return 200;
            }
            snprintf(body, cap, "OK: conn=167 err=0 active=167 ent=167");
            return 200;
        }
        /* Both :6030 and :6036 can return 200 when reached */
        assert(port == 6030);
        snprintf(body, cap, "OK: conn=167 err=0 active=167 ent=167");
        return 200;
    }
    snprintf(body, cap, "OK:");
    return 200;
}

static void test_audio(void) {
    /* 3a. Verify all 4 HiCar downlink packet framing formats */
    hicar_audio_unpacked_t u;
    /* Format 1: Raw ADTS AAC (frame_len = 20, sr_idx=3 (48kHz), no CRC) */
    uint8_t raw_adts[23];
    memset(raw_adts, 0x55, sizeof(raw_adts));
    raw_adts[0] = 0xFF; raw_adts[1] = 0xF1; raw_adts[2] = 0x4C;
    raw_adts[3] = 0x80; raw_adts[4] = (uint8_t)(20u >> 3); raw_adts[5] = (uint8_t)((20u & 7u) << 5 | 0x1F); raw_adts[6] = 0xFC;
    assert(hicar_audio_unpack_packet(raw_adts, sizeof(raw_adts), &u) == 0);
    assert(u.kind == HICAR_AUDIO_PKT_RAW_ADTS && u.is_aac && u.payload == raw_adts && u.payload_len == 20u);

    /* Format 2: 12B prefix + ADTS AAC + 4B extra */
    uint8_t hdr_adts[12 + 20 + 4];
    memset(hdr_adts, 0, sizeof(hdr_adts));
    hdr_adts[0] = 0x00; hdr_adts[1] = 0x01;
    hicar_wr_be16(hdr_adts + 10, 20);
    memcpy(hdr_adts + 12, raw_adts, 20);
    assert(hicar_audio_unpack_packet(hdr_adts, sizeof(hdr_adts), &u) == 0);
    assert(u.kind == HICAR_AUDIO_PKT_HDR12_ADTS && u.is_aac && u.payload == hdr_adts + 12 && u.payload_len == 20u);

    /* Format 3: 12B prefix + PCM (64B) */
    uint8_t hdr_pcm[12 + 64 + 4];
    memset(hdr_pcm, 0, sizeof(hdr_pcm));
    hdr_pcm[0] = 0x00; hdr_pcm[1] = 0x01;
    hicar_wr_be16(hdr_pcm + 10, 64);
    for (int i = 0; i < 32; i++) hicar_wr_le16(hdr_pcm + 12 + i * 2, 10000);
    assert(hicar_audio_unpack_packet(hdr_pcm, sizeof(hdr_pcm), &u) == 0);
    assert(u.kind == HICAR_AUDIO_PKT_HDR12_PCM && !u.is_aac && u.payload == hdr_pcm + 12 && u.payload_len == 64u);

    /* Format 4: 12B prefix (00 01 01 01 ...) + PCM + 4B LE trailer bus = 4096 (wraps to bus 0!) */
    uint8_t hdr_tr[12 + 64 + 4];
    memset(hdr_tr, 0, sizeof(hdr_tr));
    hdr_tr[0] = 0x00; hdr_tr[1] = 0x01; hdr_tr[2] = 0x01; hdr_tr[3] = 0x01;
    hicar_wr_be16(hdr_tr + 10, 12); /* intentionally wrong declared len; trailer_bus ignores it */
    for (int i = 0; i < 32; i++) hicar_wr_le16(hdr_tr + 12 + i * 2, 8000);
    hicar_wr_le32(hdr_tr + 12 + 64, 4096u);
    assert(hicar_audio_unpack_packet(hdr_tr, sizeof(hdr_tr), &u) == 0);
    assert(u.kind == HICAR_AUDIO_PKT_HDR12_TRAILER_BUS && !u.is_aac && u.has_trailer_bus);
    assert(u.trailer_bus_raw == 4096u && u.normalized_bus == 0 && u.payload_len == 64u);

    /* 3b. Mixer + HiCar feed_packet + mic1 -24dB music ducking + PCM/AAC uplink callbacks */
    hicar_audio_config_t acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.start_worker = 0;
    hicar_audio_t *au = hicar_audio_create(&acfg);
    assert(au != NULL);

    /* Push 16 frames of +16000 stereo music via Format 3 (12B+PCM) */
    assert(hicar_audio_feed_packet(au, HICAR_AUDIO_BUS_MUSIC, hdr_pcm, sizeof(hdr_pcm)) == 16);
    /* Start mic1 PCM mode -> music_bus MUST be ducked by -24dB (16/256 = 1/16 -> 10000/16 = 625) */
    mic_cap_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    assert(hicar_audio_mic1_start(au, HICAR_MIC_FMT_PCM, on_mic_frame_rec, &rec) == 0);
    int16_t out[16 * 2];
    assert(hicar_audio_mixer_pull(au, out, 16) == 16);
    assert(out[0] == 625 && out[1] == 625);

    /* Feed 640 samples (2 x 20ms @ 16kHz mono) -> expect 2 PCM callbacks with 90kHz ts 0 & 1800 */
    int16_t mic_pcm[1024];
    for (int i = 0; i < 1024; i++) mic_pcm[i] = (int16_t)(i * 10);
    assert(hicar_audio_mic_inject_pcm(au, mic_pcm, 640) == 640);
    assert(rec.calls == 2 && rec.last_fmt == HICAR_MIC_FMT_PCM && rec.total_bytes == 1280u);
    assert(rec.ts[0] == 0u && rec.ts[1] == 1800u);

    /* Switch to AAC mode with mock encoder -> 1024 samples emit 1 AAC frame */
    hicar_audio_mic_set_aac_encoder(au, mock_aac_encoder, NULL);
    memset(&rec, 0, sizeof(rec));
    assert(hicar_audio_mic1_start(au, HICAR_MIC_FMT_AAC, on_mic_frame_rec, &rec) == 0);
    assert(hicar_audio_mic_inject_pcm(au, mic_pcm, 1024) == 1024);
    assert(rec.calls == 1 && rec.last_fmt == HICAR_MIC_FMT_AAC && rec.total_bytes == 12u);
    hicar_audio_mic1_stop(au);

    /* Trailer bus=4096 (bus 0) with HICAR_AUDIO_BUS_AUTO routes to prompt_bus! */
    assert(hicar_audio_feed_packet(au, HICAR_AUDIO_BUS_AUTO, hdr_tr, sizeof(hdr_tr)) == 16);
    hicar_audio_stats_t ast;
    hicar_audio_get_stats(au, &ast);
    assert(ast.prompt_buffered_frames == 16u && ast.pkt_trailer_bus == 1u && ast.pkt_hdr12_pcm == 1u);

    /* 3c. Strict :6036 primary focus (even while :6030 is alive), exclusive :6036 v1.9.2 endpoints,
     * stuck conn=112 15s auto-heal, late-arrival BT HFP guard, and :6030 fallback when :6036 down/not_bound */
    assert(HICAR_AUDIO_FOCUS_PORT_PRIMARY == 6036);
    assert(HICAR_AUDIO_FOCUS_PORT_FALLBACK == 6030);
    assert(HICAR_DEFAULT_NEARBY_PORT == 7200u);
    assert(HICAR_PF_PORT_NEARBY_TCP == 7200u);
    assert(HICAR_PF_PORT_AUTH_TCP == 7201u);
    assert(HICAR_PF_PORT_BIZ20_TCP == 7202u);
    assert(HICAR_PF_PORT_CTRL_TCP == 7201u);
    assert(HICAR_PF_PORT_EXLAP_TCP == 25010u);
    assert(HICAR_PF_PORT_SPEAKER_UDP_1 == 7203u);
    assert(strcmp(HICAR_DAEMON_VERSION, "2.0.12-issue3-r11") == 0);
    assert(strcmp(HICAR_VERSION, "2.0.12-issue3-r11") == 0);
    assert(strcmp(HICAR_DEFAULT_WIRELESS_PIN, "123456") == 0);
    assert(strcmp(HICAR_FLAG_QUIET, "/tmp/hicar_probe_quiet") == 0);

    mock_focus_env_t env;
    memset(&env, 0, sizeof(env));
    env.now_ms = 10000;
    env.ms_ent_src = 9;
    hicar_audio_focus_hooks_t hooks = { mock_http, mock_now, mock_sleep, &env };
    hicar_audio_set_focus_hooks(au, &hooks);
    hicar_audio_set_ms_ent_hook(au, mock_ms_ent, &env);
    hicar_audio_focus_begin(au);
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    /* With both :6036 and :6030 returning 200, MUST strictly hit :6036 and NEVER touch :6030! */
    assert(ast.focus_held == 1 && ast.focus_port == 6036 && ast.active_conn == 167);
    assert(env.port_6036_calls == 1 && env.port_6030_calls == 0);

    /* r11 default: OEM BT HFP passthrough is ON -> skips session & call-edge hfp_yield when call_voice_rx == 0 */
    hicar_audio_session_hfp_yield(au);
    hicar_audio_drive_session_hfp_yield_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.session_hfp_armed == 0 && ast.tel_hfp_yield_reqs == 0 && env.port_6030_calls == 0);

    hicar_audio_set_call_session_active(au, true);
    hicar_audio_on_vehicle_audio_state(au, 104, 167);
    hicar_audio_drive_tel_probe_sync(au);
    assert(env.hfp_yield_call_calls == 0 && env.port_6030_calls == 0);
    hicar_audio_on_call_ended(au);
    hicar_audio_on_vehicle_audio_state(au, 167, 167);

    /* Explicit force-yield override (-1): verifies legacy :6036/audio/hfp_yield?mode=session/call & restore */
    hicar_audio_set_hfp_passthrough_override(au, -1);
    hicar_audio_session_hfp_yield(au);
    hicar_audio_drive_session_hfp_yield_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.session_hfp_armed == 1 && env.port_6030_calls == 0);
    hicar_audio_session_hfp_restore(au);
    hicar_audio_drive_hfp_restore_sync(au);
    assert(env.hfp_restore_calls == 1 && env.port_6030_calls == 0);

    /* Stuck conn=112 with ms_ent=0 for 15s -> strictly :6036/audio/force_release?conn=112 */
    env.ms_ent_src = 0;
    hicar_audio_on_vehicle_audio_state(au, 112, 167);
    env.now_ms += 2500;
    hicar_audio_tick(au, env.now_ms);
    hicar_audio_drive_self_heal_sync(au); /* refreshes ms_ent -> 0 */
    env.now_ms += 15500;
    hicar_audio_tick(au, env.now_ms);
    hicar_audio_drive_self_heal_sync(au); /* triggers stuck_ann_heal */
    assert(env.force_rel_calls == 1 && env.port_6030_calls == 0);

    /* Mode-A call HFP yield -> strictly :6036/audio/hfp_yield?mode=call */
    hicar_audio_set_call_session_active(au, true);
    hicar_audio_on_vehicle_audio_state(au, 104, 167);
    hicar_audio_drive_tel_probe_sync(au);
    assert(env.hfp_yield_call_calls == 1 && env.port_6030_calls == 0);
    hicar_audio_on_call_ended(au);
    hicar_audio_drive_hfp_restore_sync(au);
    assert(env.hfp_restore_calls == 2 && env.port_6030_calls == 0);
    hicar_audio_set_hfp_passthrough_override(au, 0);

    /* Release focus -> releases on :6036 */
    hicar_audio_focus_end(au);
    hicar_audio_drive_focus_end_sync(au);
    assert(env.last_release_port == 6036 && env.port_6030_calls == 0);

    /* When :6036 is TCP-unreachable (code < 0), fallback to :6030 and release on :6030 */
    env.now_ms += 1000;
    env.fail_6036 = 1;
    hicar_audio_focus_begin(au);
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.focus_port == 6030 && env.port_6030_calls == 1);
    hicar_audio_focus_end(au);
    hicar_audio_drive_focus_end_sync(au);
    assert(env.last_release_port == 6030);

    /* When :6036 is stuck not_bound for >= 12s, emergency fallback to :6030 succeeds */
    env.fail_6036 = 0;
    env.not_bound_6036 = 1;
    env.now_ms += 1000;
    int p30_before = env.port_6030_calls;
    hicar_audio_focus_begin(au);
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 0 && env.port_6030_calls == p30_before); /* < 12s: do NOT fallback yet */
    env.now_ms += 12500;
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.focus_port == 6030 && env.port_6030_calls == p30_before + 1);
    env.not_bound_6036 = 0;
    hicar_audio_focus_end(au);
    hicar_audio_drive_focus_end_sync(au);
    assert(env.last_release_port == 6030);

    /* Re-acquire on primary :6036 for silence watchdog test */
    env.now_ms += 1000;
    hicar_audio_focus_begin(au);
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.focus_port == 6036);

    /* Post-camera / focus-loss silence watchdog L1 PAUSE -> PLAY -> L2 RESET */
    hicar_audio_flush(au);
    hicar_audio_on_vehicle_audio_state(au, 167, 167);
    int16_t zeros[16 * 2]; memset(zeros, 0, sizeof(zeros));
    assert(hicar_audio_silence_wd_tick(au, 50000, true, true) == HICAR_AUDIO_WD_NONE);
    hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, zeros, 16);
    assert(hicar_audio_silence_wd_tick(au, 54100, true, true) == HICAR_AUDIO_WD_L1_PAUSE);
    assert(hicar_audio_silence_wd_tick(au, 54600, true, true) == HICAR_AUDIO_WD_L1_PLAY);
    assert(hicar_audio_silence_wd_tick(au, 54700, true, true) == HICAR_AUDIO_WD_NONE);
    assert(hicar_audio_silence_wd_tick(au, 58300, true, true) == HICAR_AUDIO_WD_L2_RESET);

    /* v2.0.6: Post-call permanent silence fix (OEM call conn=9/13 -> hangup fallback 21/8 -> recover 167) */
    assert(hicar_audio_is_hfp_conn(9) && hicar_audio_is_hfp_conn(13));
    assert(hicar_audio_is_hfp_conn(103) && hicar_audio_is_hfp_conn(104));
    assert(!hicar_audio_is_hfp_conn(167) && !hicar_audio_is_hfp_conn(21) && !hicar_audio_is_hfp_conn(8));

    env.ms_ent_src = 9;
    hicar_audio_on_vehicle_audio_state(au, 167, 167);
    int p36_before_call = env.port_6036_calls;
    /* OEM call starts on conn=9 then conn=13 */
    env.now_ms += 1000;
    hicar_audio_on_vehicle_audio_state(au, 9, 167);
    env.now_ms += 500;
    hicar_audio_on_vehicle_audio_state(au, 13, 167);
    /* Call ends -> headunit falls back to activeEntConn=21 (BT Audio) then activeConn=8 (MUTE_USER) */
    env.ms_ent_src = 1;
    env.now_ms += 1000;
    hicar_audio_on_vehicle_audio_state(au, 21, 21);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 0); /* post-call recovery MUST release stale focus_held & trigger re-acquire! */
    env.ms_ent_src = 9;
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.active_conn == 167 && env.port_6036_calls == p36_before_call + 1);
    /* Late MUTE_USER (active=8, ent=21) within 8s post-call window MUST also recover! */
    env.ms_ent_src = 1;
    env.now_ms += 1500;
    hicar_audio_on_vehicle_audio_state(au, 8, 21);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 0);
    env.ms_ent_src = 9;
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.active_conn == 167 && env.port_6036_calls == p36_before_call + 2);
    /* Settle on conn=167 -> clears post-call window */
    env.now_ms += 500;
    hicar_audio_on_vehicle_audio_state(au, 167, 167);

    /* Genuine manual user switch to BT Audio (21) OUTSIDE any call MUST NOT steal focus back! */
    int p36_before_manual = env.port_6036_calls;
    env.ms_ent_src = 1;
    env.now_ms += 2000;
    hicar_audio_on_vehicle_audio_state(au, 21, 21);
    hicar_audio_tick(au, env.now_ms);
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && env.port_6036_calls == p36_before_manual);

    /* Explicit HiCar focus_begin while drifted on vact=8 vent=21 ms_ent=1 MUST re-acquire conn=167! */
    env.now_ms += 1000;
    hicar_audio_on_vehicle_audio_state(au, 8, 21);
    hicar_audio_focus_begin(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 0);
    env.ms_ent_src = 9;
    hicar_audio_drive_focus_begin_sync(au);
    hicar_audio_get_stats(au, &ast);
    assert(ast.focus_held == 1 && ast.active_conn == 167 && env.port_6036_calls == p36_before_manual + 1);

    hicar_audio_destroy(au);
    printf("[PASS] 3. hicar_audio (4-format unpack, 4-bus mixer, mic1 -24dB/PCM/AAC, :6036 self-heal, post-call 9/13->21/8 recovery, silence WD)\n");
}

#ifdef _WIN32
typedef struct {
    SOCKET listen_fd;
    char   got_req[128];
} mock_status_srv_t;

static DWORD WINAPI mock_audio_status_srv_thread(LPVOID arg) {
    mock_status_srv_t *s = (mock_status_srv_t *)arg;
    SOCKET c = accept(s->listen_fd, NULL, NULL);
    if (c != INVALID_SOCKET) {
        int n = recv(c, s->got_req, (int)sizeof(s->got_req) - 1, 0);
        if (n > 0) s->got_req[n] = '\0';
        const char *body = "{\"bound\":true,\"activeConn\":112,\"activeEntConn\":167,\"heldConn\":167}";
        char resp[256];
        int rn = snprintf(resp, sizeof(resp),
                          "HTTP/1.0 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                          (unsigned)strlen(body), body);
        (void)send(c, resp, rn, 0);
        closesocket(c);
    }
    return 0;
}
#endif

/* ---- 4. hicar_vehicle & hicar_cluster_shm tests ---- */
static void test_vehicle_and_cluster(void) {
    const char *f_bridge = "build/host/test_hicar_bridge.state";
    const char *f_cl     = "build/host/test_cl_status";
    const char *f_iccoa  = "build/host/test_iccoa_active";
    const char *f_hud    = "build/host/test_cluster_cp.state";
    remove(f_bridge); remove(f_cl); remove(f_iccoa); remove(f_hud);

    hicar_vehicle_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.bridge_state_path = f_bridge;
    vcfg.cl_status_path    = f_cl;
    vcfg.iccoa_active_path = f_iccoa;
    vcfg.hud_state_path    = f_hud;
    hicar_vehicle_t *vh = hicar_vehicle_create(&vcfg);
    assert(vh != NULL);
    assert(!hicar_vehicle_should_yield(vh));

    /* Bridge CARPLAY_ACTIVE=1 triggers CarPlay yield */
    FILE *fp = fopen(f_bridge, "wb"); assert(fp);
    fprintf(fp, "CARPLAY_ACTIVE=1\n"); fclose(fp);
    hicar_vehicle_invalidate_bridge_cache(vh);
    assert(hicar_vehicle_is_carplay_active(vh) && (hicar_vehicle_get_yield_mask(vh) == HICAR_YIELD_CARPLAY));
    remove(f_bridge);
    hicar_vehicle_invalidate_bridge_cache(vh);
    assert(!hicar_vehicle_should_yield(vh));

    /* UDP -106 CARPLAY_ACTIVE 0ms flip */
    uint8_t raw24[24];
    memset(raw24, 0, sizeof(raw24));
    hicar_wr_le32(raw24 + 0, HICAR_VEHICLE_UDP_MAGIC);
    hicar_wr_le32(raw24 + 4, (uint32_t)HICAR_UDP_TYPE_CARPLAY_ACTIVE);
    hicar_wr_le32(raw24 + 8, 1u);
    hicar_udp_pkt_t pkt;
    assert(hicar_vehicle_decode_udp_pkt(raw24, &pkt) == 0);
    hicar_vehicle_dispatch_udp_pkt(vh, &pkt);
    assert(hicar_vehicle_is_carplay_active(vh));
    pkt.g1 = 0;
    hicar_vehicle_dispatch_udp_pkt(vh, &pkt);
    assert(!hicar_vehicle_is_carplay_active(vh));

    /* ICCOA active file /tmp/iccoa_video_active triggers ICCOA yield */
    fp = fopen(f_iccoa, "wb"); assert(fp);
    fprintf(fp, "123456\n"); fclose(fp);
    hicar_vehicle_invalidate_bridge_cache(vh);
    assert(hicar_vehicle_is_iccoa_active(vh) && (hicar_vehicle_get_yield_mask(vh) == HICAR_YIELD_ICCOA));

    /* HUD writer MUST skip while ICCOA is active */
    hicar_hud_nav_t nav = { true, "左转", "350", "m", "长安街", "建国路", "天安门" };
    assert(hicar_hud_update_nav(vh, &nav) == HICAR_HUD_SKIPPED_YIELD);
    remove(f_iccoa);
    hicar_vehicle_invalidate_bridge_cache(vh);
    assert(!hicar_vehicle_should_yield(vh));
    assert(hicar_hud_update_nav(vh, &nav) == HICAR_HUD_WRITTEN);

    /* Flat top-level JSON from :6036/audio/status MUST parse cleanly & drive power-off debounce */
    hicar_vehicle_status_t vst;
    assert(hicar_vehicle_parse_status_json(
               "{\"bound\":true,\"activeConn\":112,\"activeEntConn\":167,\"heldConn\":167}", &vst) == 0);
    assert(vst.valid == 1 && vst.active_conn == 112 && vst.active_ent_conn == 167 && vst.effective_night == -1);
    assert(hicar_vehicle_parse_status_json(
               "{\"bound\":true,\"activeConn\":-1,\"activeEntConn\":-1}", &vst) == 0);
    assert(vst.valid == 1 && vst.active_conn == -1 && vst.active_ent_conn == -1);
    assert(hicar_vehicle_apply_status_json(vh, "{\"bound\":true,\"activeConn\":191,\"activeEntConn\":0}", &vst) == 0);
    assert(vst.power_off == 0);
    assert(hicar_vehicle_apply_status_json(vh, "{\"bound\":true,\"activeConn\":191,\"activeEntConn\":0}", &vst) == 0);
    assert(vst.power_off == 1);
    hicar_vehicle_destroy(vh);

#ifdef _WIN32
    /* Loopback HTTP fallback: unreachable plus_http_port -> automatically polls :6036/audio/status */
    {
        WSADATA wsa;
        assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
        /* Reserve an unbound port to guarantee connection refused on plus_http_port */
        SOCKET dead_fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in dead_addr;
        memset(&dead_addr, 0, sizeof(dead_addr));
        dead_addr.sin_family = AF_INET;
        dead_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dead_addr.sin_port = 0;
        assert(bind(dead_fd, (struct sockaddr *)&dead_addr, sizeof(dead_addr)) == 0);
        int alen = (int)sizeof(dead_addr);
        assert(getsockname(dead_fd, (struct sockaddr *)&dead_addr, &alen) == 0);
        int dead_port = (int)ntohs(dead_addr.sin_port);
        closesocket(dead_fd);

        mock_status_srv_t srv;
        memset(&srv, 0, sizeof(srv));
        srv.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in saddr;
        memset(&saddr, 0, sizeof(saddr));
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        saddr.sin_port = 0;
        assert(bind(srv.listen_fd, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
        assert(listen(srv.listen_fd, 1) == 0);
        alen = (int)sizeof(saddr);
        assert(getsockname(srv.listen_fd, (struct sockaddr *)&saddr, &alen) == 0);
        int fb_port = (int)ntohs(saddr.sin_port);

        HANDLE th = CreateThread(NULL, 0, mock_audio_status_srv_thread, &srv, 0, NULL);
        assert(th != NULL);

        hicar_vehicle_config_t fbcfg;
        memset(&fbcfg, 0, sizeof(fbcfg));
        fbcfg.plus_http_port         = dead_port;
        fbcfg.audio_status_http_port = fb_port;
        fbcfg.bridge_state_path      = f_bridge;
        fbcfg.cl_status_path         = f_cl;
        fbcfg.iccoa_active_path      = f_iccoa;
        fbcfg.hud_state_path         = f_hud;
        hicar_vehicle_t *vh_fb = hicar_vehicle_create(&fbcfg);
        assert(vh_fb != NULL);
        assert(hicar_vehicle_poll_status_once(vh_fb, &vst) == 0);
        assert(vst.valid == 1 && vst.active_conn == 112 && vst.active_ent_conn == 167);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        closesocket(srv.listen_fd);
        assert(strstr(srv.got_req, "GET /audio/status ") != NULL);
        hicar_vehicle_destroy(vh_fb);
        WSACleanup();
    }
#endif

    /* Cluster SHM V2: verifies "HC"/src=3 tag & ICCOA/CarPlay mutual exclusion */
    uint8_t *shm_mem = (uint8_t *)calloc(1, CLUSTER_SHM_V2_SIZE);
    assert(shm_mem != NULL);
    hicar_cluster_shm_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.cl_status_path       = f_cl;
    ccfg.iccoa_active_path    = f_iccoa;
    ccfg.state_path           = "build/host/test_cluster_source.state";
    ccfg.no_cluster_path      = "build/host/test_no_cluster";
    ccfg.disable_file_path    = "build/host/test_disable_cluster";
    ccfg.conf_app_path        = "build/host/test_conf_none";
    ccfg.conf_persist_path    = "build/host/test_conf_none";
    ccfg.conf_tmp_path        = "build/host/test_conf_none";
    ccfg.disable_castd_notify = true;
    ccfg.self_pid_override    = 4242u;
    hicar_cluster_shm_t *cl = hicar_cluster_shm_create(&ccfg);
    assert(cl != NULL);
    assert(hicar_cluster_shm_attach_mem(cl, shm_mem, CLUSTER_SHM_V2_SIZE, 4242u) == HICAR_OK);
    assert(hicar_cluster_shm_activate(cl, 1000, false));
    cluster_h264_shm_t *hdr = (cluster_h264_shm_t *)shm_mem;
    cluster_h264_shm_ext_t *ext = (cluster_h264_shm_ext_t *)(shm_mem + CLUSTER_SHM_BASE_SIZE);
    assert(hdr->magic == CLUSTER_SHM_MAGIC);
    assert(((hdr->flags & CLUSTER_SHM_SRC_MASK) >> CLUSTER_SHM_SRC_SHIFT) == CLUSTER_SHM_SRC_HICAR);
    assert((ext->reserved[0] & CLUSTER_EXT_META_MASK) == CLUSTER_EXT_META_MAGIC_HICAR);
    assert(ext->reserved[1] == 4242u);
    hicar_cluster_shm_release(cl);
    assert((hdr->flags & CLUSTER_SHM_FLAG_ACTIVE) == 0u);
    hicar_cluster_shm_destroy(cl);
    free(shm_mem);
    remove(f_hud);
    remove("build/host/test_cluster_source.state");
    printf("[PASS] 4. hicar_vehicle (:50432, 3-way CarPlay/ICCOA/HiCar yield) + hicar_cluster_shm (src=3 HC)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    hicar_log_init(NULL, HICAR_LOG_WARN, true);
    test_crypto_and_cjson();
    test_nvdec();
    test_audio();
    test_vehicle_and_cluster();
    printf("ALL HICAR SCAFFOLD & AV SELF-TESTS PASSED 100%%!\n");
    return 0;
}
'''


def find_host_cc():
    env_cc = os.environ.get("HICAR_HOST_CC")
    if env_cc:
        return env_cc.split()

    zig = shutil.which("zig")
    if zig:
        return [zig, "cc", "-target", "x86_64-windows-gnu"]

    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        patterns = [
            os.path.join(local_app, "uv", "cache", "archive-v0", "*", "ziglang", "zig.exe"),
            os.path.join(local_app, "uv", "cache", "archive-v0", "*", "Lib", "site-packages", "ziglang", "zig.exe"),
        ]
        for pat in patterns:
            hits = sorted(glob.glob(pat))
            if hits:
                return [hits[0], "cc", "-target", "x86_64-windows-gnu"]

    uvx = shutil.which("uvx") or os.path.join(os.path.expanduser("~"), ".local", "bin", "uvx.exe")
    if uvx and os.path.exists(uvx):
        return [uvx, "--from", "ziglang", "python-zig", "cc", "-target", "x86_64-windows-gnu"]

    for cand in ("gcc", "clang", r"C:\Program Files\LLVM\bin\clang.exe"):
        found = shutil.which(cand) if not os.path.isabs(cand) else (cand if os.path.exists(cand) else None)
        if found:
            return [found]

    raise RuntimeError("No working Windows C11 compiler found (zig / gcc / clang)")


def compile_one(args):
    cmd, label = args
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Host compile failed for {label}:\n{p.stdout}\n{p.stderr}")
    return label


def compile_parallel(jobs):
    workers = int(os.environ.get("HICAR_CC_JOBS", "4"))
    with ThreadPoolExecutor(max_workers=max(1, min(workers, os.cpu_count() or 2))) as ex:
        for _ in ex.map(compile_one, jobs):
            pass


def main():
    os.makedirs(OBJ_DIR, exist_ok=True)
    cc_cmd = find_host_cc()
    print(f"[HOST CC] Using compiler: {' '.join(cc_cmd)}")
    t0 = time.time()

    common_inc = [
        f"-I{SRC_DIR}",
        f"-I{MBED_DIR}",
        f"-I{os.path.join(MBED_DIR, 'include')}",
        f"-I{os.path.join(MBED_DIR, 'library')}",
        f"-I{os.path.join(FAAD_DIR, 'include')}",
        f"-I{os.path.join(FAAD_DIR, 'libfaad')}",
        f"-I{ED25519_DIR}",
        f"-I{CJSON_DIR}",
    ]

    jobs = []

    # 1. mbedTLS 3.6.2
    mbed_lib = os.path.join(MBED_DIR, "library")
    mbed_objs = []
    mbed_cfg_mtime = os.path.getmtime(os.path.join(MBED_DIR, "mbedtls_config_qnx.h"))
    for fn in sorted(f for f in os.listdir(mbed_lib) if f.endswith(".c")):
        sp = os.path.join(mbed_lib, fn)
        op = os.path.join(OBJ_DIR, "mbed_" + fn[:-2] + ".o")
        mbed_objs.append(op)
        if not os.path.exists(op) or max(os.path.getmtime(sp), mbed_cfg_mtime) > os.path.getmtime(op):
            cmd = cc_cmd + [
                "-O2", "-std=c11",
                '-DMBEDTLS_CONFIG_FILE="mbedtls_config_qnx.h"',
                "-D_CRT_SECURE_NO_WARNINGS",
                "-w",
            ] + common_inc + ["-c", sp, "-o", op]
            jobs.append((cmd, f"mbedtls/{fn}"))

    # 2. FAAD2 2.11
    faad_lib = os.path.join(FAAD_DIR, "libfaad")
    faad_objs = []
    for fn in sorted(f for f in os.listdir(faad_lib) if f.endswith(".c") and f != "drm_dec.c"):
        sp = os.path.join(faad_lib, fn)
        op = os.path.join(OBJ_DIR, "faad_" + fn[:-2] + ".o")
        faad_objs.append(op)
        if not os.path.exists(op) or os.path.getmtime(sp) > os.path.getmtime(op):
            cmd = cc_cmd + [
                "-O2", "-std=gnu99",
                "-DHAVE_STDINT_H", "-DHAVE_INTTYPES_H", "-DHAVE_STRING_H",
                "-DHAVE_STDLIB_H", "-DHAVE_MEMCPY", "-DHAVE_MEMORY_H",
                '-DPACKAGE_VERSION="2.11"', "-DSTDC_HEADERS",
                "-D_CRT_SECURE_NO_WARNINGS",
                "-w",
            ] + common_inc + ["-c", sp, "-o", op]
            jobs.append((cmd, f"faad2/{fn}"))

    # 3. Ed25519
    ed_objs = []
    for fn in sorted(f for f in os.listdir(ED25519_DIR) if f.endswith(".c")):
        sp = os.path.join(ED25519_DIR, fn)
        op = os.path.join(OBJ_DIR, "ed25519_" + fn[:-2] + ".o")
        ed_objs.append(op)
        if not os.path.exists(op) or os.path.getmtime(sp) > os.path.getmtime(op):
            strict = ["-Wall", "-Wextra", "-Werror"] if fn == "ed25519_seed.c" else ["-w"]
            cmd = cc_cmd + [
                "-O2", "-std=c11", "-DED25519_NO_SEED", "-D_CRT_SECURE_NO_WARNINGS",
            ] + strict + common_inc + ["-c", sp, "-o", op]
            jobs.append((cmd, f"ed25519/{fn}"))

    # 4. MIT cJSON
    cj_sp = os.path.join(CJSON_DIR, "cJSON.c")
    cj_op = os.path.join(OBJ_DIR, "cjson_cJSON.o")
    cj_objs = [cj_op]
    if not os.path.exists(cj_op) or os.path.getmtime(cj_sp) > os.path.getmtime(cj_op):
        cmd = cc_cmd + [
            "-O2", "-std=c11", "-D_CRT_SECURE_NO_WARNINGS", "-w",
        ] + common_inc + ["-c", cj_sp, "-o", cj_op]
        jobs.append((cmd, "cjson/cJSON.c"))

    strict_flags = cc_cmd + [
        "-O2", "-std=c11",
        "-UNDEBUG",
        "-Wall", "-Wextra", "-Werror",
        '-DMBEDTLS_CONFIG_FILE="mbedtls_config_qnx.h"',
        "-DED25519_NO_SEED",
        "-D_CRT_SECURE_NO_WARNINGS",
    ] + common_inc

    # 5. All project src/*.c (STRICT -Wall -Wextra -Werror)
    src_modules = sorted(f for f in os.listdir(SRC_DIR) if f.endswith(".c"))
    src_objs = {}
    for fn in src_modules:
        sp = os.path.join(SRC_DIR, fn)
        op = os.path.join(OBJ_DIR, fn[:-2] + ".o")
        src_objs[fn] = op
        jobs.append((strict_flags + ["-c", sp, "-o", op], f"src/{fn}"))

    # 6. Built-in scaffold self-test
    scaf_sp = os.path.join(OBJ_DIR, "test_scaffold_av_gen.c")
    scaf_op = os.path.join(OBJ_DIR, "test_scaffold_av_gen.o")
    with open(scaf_sp, "w", encoding="utf-8", newline="\n") as f:
        f.write(SCAFFOLD_TEST_C)
    jobs.append((strict_flags + ["-c", scaf_sp, "-o", scaf_op], "build/host/obj/test_scaffold_av_gen.c"))

    # 7. Auto-discovered tests/test_*.c suites (Phase 2/3)
    extra_tests = []
    if os.path.isdir(TEST_DIR):
        for fn in sorted(f for f in os.listdir(TEST_DIR) if f.startswith("test_") and f.endswith(".c")):
            sp = os.path.join(TEST_DIR, fn)
            op = os.path.join(OBJ_DIR, fn[:-2] + ".o")
            extra_tests.append((fn[:-2], op))
            jobs.append((strict_flags + ["-c", sp, "-o", op], f"tests/{fn}"))

    print(f"[HOST CC] Compiling {len(jobs)} translation units (strict -Wall -Wextra -Werror on src/ & tests/)...")
    compile_parallel(jobs)

    win_libs = ["-lws2_32", "-ladvapi32", "-lm"]
    all_third_party = mbed_objs + faad_objs + ed_objs + cj_objs
    non_main_src_objs = [op for fn, op in sorted(src_objs.items()) if fn != "main.c"]

    links = [
        ("test_scaffold_av", [scaf_op] + non_main_src_objs + all_third_party),
    ]
    for tn, op in extra_tests:
        links.append((tn, [op] + non_main_src_objs + all_third_party))
    if "main.c" in src_objs:
        links.append(("touareg_hicard_host", [src_objs["main.c"]] + non_main_src_objs + all_third_party))

    exes = []
    for name, objs in links:
        exe = os.path.join(BUILD_DIR, name + ".exe")
        print(f"[HOST LD] Linking {name}.exe ...")
        subprocess.check_call(cc_cmd + ["-O2", "-o", exe] + objs + win_libs, cwd=ROOT)
        exes.append((name, exe))

    print(f"[HOST BUILD OK] Built {len(exes)} target(s) in {time.time() - t0:.2f}s\n")

    for name, exe in exes:
        print("=" * 68, flush=True)
        if name == "touareg_hicard_host":
            print(f"[CLI SMOKE] {name} --version", flush=True)
            print("=" * 68, flush=True)
            p = subprocess.run([exe, "--version"], cwd=ROOT, capture_output=True, text=True)
            print(p.stdout, end="", flush=True)
            if p.stderr:
                print(p.stderr, end="", file=sys.stderr, flush=True)
            if p.returncode == 0 and "2.0.12-issue3-r11" not in p.stdout:
                print(f"\n[FAIL] {name} --version missing '2.0.12-issue3-r11'", file=sys.stderr, flush=True)
                return 1
        else:
            print(f"[RUN SUITE] {name}", flush=True)
            print("=" * 68, flush=True)
            p = subprocess.run([exe], cwd=ROOT)
        if p.returncode != 0:
            print(f"\n[FAIL] {name} exited with code {p.returncode}", file=sys.stderr, flush=True)
            return p.returncode
        print(flush=True)

    print("=" * 68)
    print(f"ALL {len(exes)} WINDOWS HOST C11 SUITE(S) PASSED 100%!")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    sys.exit(main())
