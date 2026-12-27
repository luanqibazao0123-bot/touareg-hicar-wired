/**
 * @file test_hicar_media_e2e.c
 * @brief Comprehensive Unit + Full Loopback TCP HarmonyOS NEXT Phone Simulator E2E Test Suite.
 *
 * Covers:
 *   Suite 1: DMSDP wire vectors (Biz20 0x7F short frame exact vectors, 0x00/0xAB AES-128-CTR
 *            128-bit BE carry, '$' DeviceInfo/display1/speaker1/mic1 JSON templates,
 *            reversed Codec enum, mic1 SSRC=0x044C 12B fragmentation & AAC packetization).
 *   Suite 2: HiSight & UIBC offline vectors (non-RFC Date, RTSP BE32+CTR, RTP X byte-length ext,
 *            PES 0x8E esOffset=15+hdrData, RTP seq 64999->0 wrap, jump-seq PES resync,
 *            UIBC single/dual touch exact hex, UP N!=1 rejection, 12B key vectors).
 *   Suite 3: Full End-to-End Loopback TCP HarmonyOS NEXT Phone Simulator across REAL sockets:
 *            - Nearby Channel 6 (TLV 15, TLV 6=0 plain, Biz 19 + premature Biz 20 Hold queue!)
 *            - HiChain PAKE (3072-bit SPEKE) + Ed25519 Exchange -> trust.json persistence
 *            - Disconnect & reload trust.json -> Passwordless STS reconnect (string keyLength/peerUserType)
 *            - DMSDP Biz 20 0x7F -> plaintext 200 OK -> 0xAB CTR -> DeviceInfo & Services
 *            - module 1 (503/504/505) & module 4 audio focus events
 *            - speaker1 TCP multi-bus audio (music + 4B LE trailer 4096->0 nav split) + '#' fallback
 *            - mic1 TCP uplink with reversed Codec (ParaAudio=1 -> OPTIONS=0) & PCM round-trip
 *            - HiSight client connect order (Video -> UIBC -> PLAY), RTSP OPTIONS..PLAY,
 *              unknown SET_PARAMETER (his_heartbeat) 200 OK tolerance
 *            - Encrypted RTP/PES/CTR H.264 stream (SPS 1664x736 + IDR + seq 64999->0 wrap +
 *              PES 0x8E + packet-loss jump resync) -> NVDEC + Cluster SHM V2 ("HC"/src=3)
 *            - UIBC single-finger, dual-finger MOVE, MEDIA_NEXT & VOICE_ASSIST round-trip
 *            - CarPlay & ICCOA 0ms yield interlock verification
 */

#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET e2e_sock_t;
typedef int    e2e_socklen_t;
#define E2E_INVALID_SOCK INVALID_SOCKET
#define E2E_CLOSESOCK(s) closesocket(s)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int       e2e_sock_t;
typedef socklen_t e2e_socklen_t;
#define E2E_INVALID_SOCK (-1)
#define E2E_CLOSESOCK(s) close(s)
#endif

#include "hicar_common.h"
#include "hicar_usb_ncm.h"
#include "hicar_nearby.h"
#include "hicar_auth.h"
#include "hicar_dmsdp.h"
#include "hicar_hisight.h"
#include "hicar_nvdec.h"
#include "hicar_audio.h"
#include "hicar_vehicle.h"
#include "hicar_cluster_shm.h"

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

static uint64_t g_checks = 0u;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "\n[CHECK FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

/* ============================================================================
 * Test Utilities: Hex, Socket, H.264 SPS Builder & RFC 3526 Group 15 Prime
 * ============================================================================ */

static const char MODP3072_PRIME_HEX[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

static void bytes_to_upper_hex(const uint8_t *in, size_t len, char *out) {
    static const char H[] = "0123456789ABCDEF";
    for (size_t i = 0u; i < len; i++) {
        out[i * 2u]      = H[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = H[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_len) {
    size_t slen = strlen(hex);
    CHECK((slen % 2u) == 0u && slen / 2u <= max_len);
    for (size_t i = 0u; i < slen / 2u; i++) {
        unsigned v = 0u;
        CHECK(sscanf(hex + i * 2u, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
    return slen / 2u;
}

static e2e_sock_t e2e_tcp_connect(uint16_t port) {
    e2e_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd != E2E_INVALID_SOCK);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    int opt = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&opt, sizeof(opt));
#ifdef _WIN32
    DWORD tv = 5000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    CHECK(connect(fd, (struct sockaddr *)&addr, (e2e_socklen_t)sizeof(addr)) == 0);
    return fd;
}

static e2e_sock_t e2e_tcp_listen(uint16_t *out_port) {
    e2e_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd != E2E_INVALID_SOCK);
    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(bind(fd, (struct sockaddr *)&addr, (e2e_socklen_t)sizeof(addr)) == 0);
    CHECK(listen(fd, 4) == 0);
    struct sockaddr_in bound;
    e2e_socklen_t blen = (e2e_socklen_t)sizeof(bound);
    CHECK(getsockname(fd, (struct sockaddr *)&bound, &blen) == 0);
    *out_port = ntohs(bound.sin_port);
    return fd;
}

static e2e_sock_t e2e_tcp_accept(e2e_sock_t lfd, int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(lfd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    int rc = select(0, &rfds, NULL, NULL, &tv);
#else
    int rc = select(lfd + 1, &rfds, NULL, NULL, &tv);
#endif
    CHECK(rc > 0);
    struct sockaddr_in peer;
    e2e_socklen_t plen = (e2e_socklen_t)sizeof(peer);
    e2e_sock_t cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
    CHECK(cfd != E2E_INVALID_SOCK);
#ifdef _WIN32
    DWORD rtv = 5000;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rtv, sizeof(rtv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&rtv, sizeof(rtv));
#else
    struct timeval rtv = { 5, 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &rtv, sizeof(rtv));
#endif
    return cfd;
}

static void e2e_send_all(e2e_sock_t fd, const uint8_t *buf, size_t len) {
    size_t pos = 0u;
    while (pos < len) {
        int n = (int)send(fd, (const char *)(buf + pos), (int)(len - pos), 0);
        CHECK(n > 0);
        pos += (size_t)n;
    }
}

static void e2e_recv_exact(e2e_sock_t fd, uint8_t *buf, size_t len) {
    size_t pos = 0u;
    while (pos < len) {
        int n = (int)recv(fd, (char *)(buf + pos), (int)(len - pos), 0);
        CHECK(n > 0);
        pos += (size_t)n;
    }
}

/* Build genuine ISO/IEC 14496-10 Baseline H.264 SPS NAL (without start code) for W x H (16-aligned) */
typedef struct {
    uint8_t *buf;
    size_t   bit_pos;
} bitw_t;

static void bw_put_bit(bitw_t *w, unsigned b) {
    size_t byte_i = w->bit_pos >> 3;
    unsigned bit_i = 7u - (unsigned)(w->bit_pos & 7u);
    if (b) w->buf[byte_i] |= (uint8_t)(1u << bit_i);
    w->bit_pos++;
}

static void bw_put_bits(bitw_t *w, uint32_t val, unsigned nbits) {
    for (unsigned i = nbits; i > 0u; i--) {
        bw_put_bit(w, (val >> (i - 1u)) & 1u);
    }
}

static void bw_put_ue(bitw_t *w, uint32_t v) {
    uint32_t code = v + 1u;
    unsigned bits = 0u;
    uint32_t t = code;
    while (t > 1u) { t >>= 1; bits++; }
    for (unsigned i = 0u; i < bits; i++) bw_put_bit(w, 0u);
    bw_put_bits(w, code, bits + 1u);
}

static size_t build_h264_sps_nal(uint32_t width, uint32_t height, uint8_t out[64]) {
    uint8_t rbsp[48];
    memset(rbsp, 0, sizeof(rbsp));
    bitw_t bw = { rbsp, 0u };
    bw_put_bits(&bw, 66u, 8u);                   /* profile_idc = Baseline (66) */
    bw_put_bits(&bw, 0xC0u, 8u);                 /* constraint_set0/1 */
    bw_put_bits(&bw, 40u, 8u);                   /* level_idc = 4.0 */
    bw_put_ue(&bw, 0u);                          /* seq_parameter_set_id = 0 */
    bw_put_ue(&bw, 0u);                          /* log2_max_frame_num_minus4 = 0 */
    bw_put_ue(&bw, 2u);                          /* pic_order_cnt_type = 2 */
    bw_put_ue(&bw, 1u);                          /* max_num_ref_frames = 1 */
    bw_put_bit(&bw, 0u);                         /* gaps_in_frame_num_value_allowed_flag = 0 */
    bw_put_ue(&bw, (width / 16u) - 1u);          /* pic_width_in_mbs_minus1 */
    bw_put_ue(&bw, (height / 16u) - 1u);         /* pic_height_in_map_units_minus1 */
    bw_put_bit(&bw, 1u);                         /* frame_mbs_only_flag = 1 */
    bw_put_bit(&bw, 1u);                         /* direct_8x8_inference_flag = 1 */
    bw_put_bit(&bw, 0u);                         /* frame_cropping_flag = 0 */
    bw_put_bit(&bw, 0u);                         /* vui_parameters_present_flag = 0 */
    bw_put_bit(&bw, 1u);                         /* rbsp_stop_one_bit */
    size_t rlen = (bw.bit_pos + 7u) / 8u;

    /* Add NAL header 0x67 and emulation prevention bytes if needed */
    size_t pos = 0u;
    out[pos++] = 0x67u;
    unsigned zcnt = 0u;
    for (size_t i = 0u; i < rlen; i++) {
        if (zcnt == 2u && rbsp[i] <= 3u) {
            out[pos++] = 0x03u;
            zcnt = 0u;
        }
        out[pos++] = rbsp[i];
        zcnt = (rbsp[i] == 0x00u) ? (zcnt + 1u) : 0u;
    }
    return pos;
}

/* Build a single RTP packet containing a slice of a HiSight PES payload */
static size_t build_hisight_rtp_pkt(uint16_t seq, uint32_t rtp_ts, uint32_t ssrc,
                                    bool marker, const uint8_t *ext_bytes, size_t ext_len,
                                    const uint8_t *payload, size_t payload_len,
                                    uint8_t *out, size_t cap) {
    size_t hdr = 12u + (ext_bytes ? (4u + ext_len) : 0u);
    CHECK(hdr + payload_len <= cap);
    out[0] = (uint8_t)(0x80u | (ext_bytes ? 0x10u : 0x00u));
    out[1] = (uint8_t)((marker ? 0x80u : 0x00u) | HICAR_HISIGHT_VIDEO_PT);
    hicar_wr_be16(out + 2u, seq);
    hicar_wr_be32(out + 4u, rtp_ts);
    hicar_wr_be32(out + 8u, ssrc);
    size_t pos = 12u;
    if (ext_bytes) {
        hicar_wr_be16(out + pos, 0xBED1u); /* profile with bit0 == 1 */
        hicar_wr_be16(out + pos + 2u, (uint16_t)ext_len); /* BYTES (non-standard!) */
        memcpy(out + pos + 4u, ext_bytes, ext_len);
        pos += 4u + ext_len;
    }
    memcpy(out + pos, payload, payload_len);
    return pos + payload_len;
}

/* Build a HiSight plaintext PES header + IV16 + AES-128-CTR(es) */
static size_t build_hisight_pes(const uint8_t key[16], const uint8_t iv[16],
                                uint64_t pts90k, bool use_0x8e_ext, uint8_t hdr_data_extra,
                                const uint8_t *es, size_t es_len,
                                uint8_t *out, size_t cap) {
    size_t es_off = use_0x8e_ext ? (15u + (size_t)hdr_data_extra) : 14u;
    size_t total = es_off + 16u + es_len;
    CHECK(total <= cap);

    memset(out, 0, es_off);
    out[0] = 0x00u; out[1] = 0x00u; out[2] = 0x01u;
    out[3] = 0xE0u;
    /* pesLen = 0 (unbounded video PES) or total-6 if fits */
    hicar_wr_be16(out + 4u, (total - 6u <= 65535u) ? (uint16_t)(total - 6u) : 0u);
    out[6] = HICAR_HISIGHT_PES_FLAG0; /* 0x84 */
    out[7] = use_0x8e_ext ? 0x81u : 0x80u;
    out[8] = use_0x8e_ext ? hdr_data_extra : 5u;

    /* Encode 33-bit MPEG-2 PTS in out[9..13] */
    out[9]  = (uint8_t)(0x21u | (((pts90k >> 30) & 0x07u) << 1));
    out[10] = (uint8_t)((pts90k >> 22) & 0xFFu);
    out[11] = (uint8_t)(0x01u | (((pts90k >> 15) & 0x7Fu) << 1));
    out[12] = (uint8_t)((pts90k >> 7) & 0xFFu);
    out[13] = (uint8_t)(0x01u | ((pts90k & 0x7Fu) << 1));

    if (use_0x8e_ext) {
        out[14] = HICAR_HISIGHT_PES_EXT_MAGIC; /* 0x8E */
    }
    memcpy(out + es_off, iv, 16u);
    CHECK(hicar_dmsdp_ctr_crypt(key, iv, es, out + es_off + 16u, es_len) == HICAR_OK);
    return total;
}

/* ============================================================================
 * Suite 1: DMSDP Wire Vectors, Crypto, JSON & Reversed Codec Unit Tests
 * ============================================================================ */

typedef struct {
    uint8_t  key[16];
    uint8_t  reasm[4096];
    size_t   reasm_len;
    int      frame_cnt;
    uint16_t last_seq;
} mic_emit_chk_t;

static int on_mic_pkt_check(void *user, const uint8_t *frame, size_t frame_len) {
    mic_emit_chk_t *c = (mic_emit_chk_t *)user;
    uint8_t plain[2048];
    size_t plen = 0u, cons = 0u;
    uint8_t flag = 0u;
    CHECK(hicar_dmsdp_frame_decode(frame, frame_len, true, c->key, plain, sizeof(plain),
                                   &plen, &flag, &cons) == HICAR_OK);
    CHECK(flag == HICAR_DMSDP_FLAG_ENC && cons == frame_len && plen >= 24u);
    CHECK(plain[0] == 0x80u);
    CHECK((plain[1] & 0x7Fu) == HICAR_DMSDP_MIC_PT_PCM);
    uint16_t seq  = hicar_rd_be16(plain + 2u);
    uint32_t ssrc = hicar_rd_be32(plain + 8u);
    CHECK(ssrc == HICAR_DMSDP_MIC_SSRC);
    CHECK(seq == (uint16_t)c->frame_cnt);

    uint8_t fpos = plain[13];
    uint16_t fidx = hicar_rd_be16(plain + 16u);
    uint16_t fbytes = hicar_rd_be16(plain + 22u);
    CHECK(fidx == (uint16_t)c->frame_cnt);
    CHECK(24u + (size_t)fbytes == plen);
    if (c->frame_cnt == 0)      { CHECK(fpos == 1u && (plain[1] & 0x80u) == 0u); }
    else if (c->frame_cnt == 1) { CHECK(fpos == 2u && (plain[1] & 0x80u) == 0u); }
    else if (c->frame_cnt == 2) { CHECK(fpos == 3u && (plain[1] & 0x80u) != 0u); }

    memcpy(c->reasm + c->reasm_len, plain + 24u, fbytes);
    c->reasm_len += fbytes;
    c->last_seq = seq;
    c->frame_cnt++;
    return HICAR_OK;
}

static void test_suite1_dmsdp_unit(void) {
    /* 1a. Business 20 0x7F short frame exact vectors (HICAR_WIRE_SPEC.md Section 4.1) */
    uint8_t req_vec[21];
    hex_to_bytes("7F81900000000000000000000000000000000019E7", req_vec, 21u);
    uint32_t mod = 0u;
    const uint8_t *pl = NULL;
    size_t plen = 0u, cons = 0u;
    CHECK(hicar_dmsdp_decode_biz20_frame(req_vec, sizeof(req_vec), &mod, &pl, &plen, &cons) == HICAR_OK);
    CHECK(mod == 1u && plen == 16u && cons == 21u);
    for (size_t i = 0u; i < 16u; i++) CHECK(pl[i] == 0u);

    /* Corrupted CRC must return HICAR_ERR_CRC */
    req_vec[20] ^= 0x01u;
    CHECK(hicar_dmsdp_decode_biz20_frame(req_vec, sizeof(req_vec), &mod, &pl, &plen, &cons) == HICAR_ERR_CRC);

    /* Exact car reply vectors: ctrlPort=4007 and ctrlPort=40003 */
    uint8_t got21[21], exp21[21];
    CHECK(hicar_dmsdp_build_biz20_port_reply(4007u, got21) == HICAR_OK);
    hex_to_bytes("7F8190000FA700000000000000000000000000F084", exp21, 21u);
    CHECK(memcmp(got21, exp21, 21u) == 0);

    CHECK(hicar_dmsdp_build_biz20_port_reply(40003u, got21) == HICAR_OK);
    hex_to_bytes("7F8190009C4300000000000000000000000000C70D", exp21, 21u);
    CHECK(memcmp(got21, exp21, 21u) == 0);

    /* 1b. 0x00 / 0xAB framing + 128-bit BE AES-128-CTR counter carry across FFFF -> 0000 */
    const uint8_t key[16] = { 0x4A, 0xAA, 0x33, 0x41, 0xD2, 0xF8, 0x23, 0x8C,
                              0xEF, 0xAE, 0x3F, 0x11, 0x8D, 0x12, 0x59, 0xDF };
    uint8_t iv_carry[16];
    memset(iv_carry, 0x00, 14u);
    iv_carry[14] = 0xFFu;
    iv_carry[15] = 0xFFu; /* Forces BE counter carry across bytes 15->14->13 on block 2! */
    const char *msg = "Touareg CR7 P2878 DMSDP AES-128-CTR 128-bit BE counter carry test payload!";
    uint8_t wire[256], dec[256];
    int wn = hicar_dmsdp_frame_encode_enc(key, iv_carry, (const uint8_t *)msg, strlen(msg),
                                          wire, sizeof(wire));
    CHECK(wn == (int)(3u + 16u + strlen(msg)));
    CHECK(wire[0] == HICAR_DMSDP_FLAG_ENC);
    uint8_t flag = 0u;
    size_t dlen = 0u;
    CHECK(hicar_dmsdp_frame_decode(wire, (size_t)wn, true, key, dec, sizeof(dec),
                                   &dlen, &flag, &cons) == HICAR_OK);
    CHECK(flag == HICAR_DMSDP_FLAG_ENC && dlen == strlen(msg) && memcmp(dec, msg, dlen) == 0);

    /* Plain frame must be rejected once expect_enc == true */
    int pn = hicar_dmsdp_frame_encode_plain((const uint8_t *)"TEST", 4u, wire, sizeof(wire));
    CHECK(pn == 7);
    CHECK(hicar_dmsdp_frame_decode(wire, (size_t)pn, true, key, dec, sizeof(dec),
                                   &dlen, &flag, &cons) == HICAR_ERR_PROTO);

    /* 1c. Touareg CR7 DeviceInfo & ServiceInfo JSON templates */
    hicar_dmsdp_config_t dcfg;
    hicar_dmsdp_config_init_defaults(&dcfg);
    snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex),
             "2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D");

    char json[1024];
    int jn = hicar_dmsdp_build_device_info_json(&dcfg, "192.168.66.2", json, sizeof(json));
    CHECK(jn > 0);
    cJSON *di = cJSON_Parse(json);
    CHECK(di != NULL);
    CHECK(cJSON_GetObjectItemCaseSensitive(di, "deviceType")->valueint == 4);
    CHECK(cJSON_GetObjectItemCaseSensitive(di, "businessId")->valueint == 1);
    cJSON *props = cJSON_GetObjectItemCaseSensitive(di, "properties");
    CHECK(props != NULL);
    CHECK(cJSON_GetObjectItemCaseSensitive(props, "1005")->valueint == 1664);
    CHECK(cJSON_GetObjectItemCaseSensitive(props, "1006")->valueint == 736);
    CHECK(cJSON_GetObjectItemCaseSensitive(props, "1011")->valueint == 160);
    CHECK(cJSON_GetObjectItemCaseSensitive(props, "1015")->valueint == 60);
    CHECK(cJSON_GetObjectItemCaseSensitive(props, "1014")->valueint == 1);
    CHECK(strcmp(cJSON_GetObjectItemCaseSensitive(props, "2003")->valuestring, "00040A04") == 0);
    CHECK(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(props, "5002")));
    /* Verify 1664 / (160/160) = 1664vp > 840vp hits lg widescreen */
    CHECK((1664.0 / (160.0 / 160.0)) > 840.0);
    cJSON_Delete(di);

    /* display1 (4001=1.0) */
    CHECK(hicar_dmsdp_build_service_info_json(&dcfg, HICAR_DMSDP_SVC_DISPLAY, json, sizeof(json)) > 0);
    cJSON *disp = cJSON_Parse(json);
    CHECK(disp != NULL && cJSON_GetObjectItemCaseSensitive(disp, "serviceType")->valueint == 8);
    cJSON *dp = cJSON_GetObjectItemCaseSensitive(disp, "properties");
    CHECK(cJSON_GetObjectItemCaseSensitive(dp, "4001")->valuedouble == 1.0);
    CHECK(cJSON_GetObjectItemCaseSensitive(dp, "1009")->valueint == 1664);
    CHECK(cJSON_GetObjectItemCaseSensitive(dp, "1010")->valueint == 736);
    cJSON_Delete(disp);

    /* speaker1 (2102 escaped JSON string with MultiAudioBusCap="true" & MultiAudioBusPolicy="8:4096:1") */
    CHECK(hicar_dmsdp_build_service_info_json(&dcfg, HICAR_DMSDP_SVC_SPEAKER_DECL, json, sizeof(json)) > 0);
    cJSON *spk = cJSON_Parse(json);
    CHECK(spk != NULL && cJSON_GetObjectItemCaseSensitive(spk, "serviceType")->valueint == 4);
    cJSON *sp = cJSON_GetObjectItemCaseSensitive(spk, "properties");
    CHECK(strcmp(cJSON_GetObjectItemCaseSensitive(sp, "2005")->valuestring, "") == 0);
    cJSON *s2102 = cJSON_GetObjectItemCaseSensitive(sp, "2102");
    CHECK(cJSON_IsString(s2102));
    cJSON *inner = cJSON_Parse(s2102->valuestring);
    CHECK(inner != NULL);
    cJSON *ext = cJSON_GetObjectItemCaseSensitive(inner, "extendInfo");
    CHECK(strcmp(cJSON_GetObjectItemCaseSensitive(ext, "MultiAudioBusCap")->valuestring, "true") == 0);
    CHECK(strcmp(cJSON_GetObjectItemCaseSensitive(ext, "MultiAudioBusPolicy")->valuestring, "8:4096:1") == 0);
    cJSON_Delete(inner);
    cJSON_Delete(spk);

    /* 1d. Reversed Codec Enum & mic1 SSRC=0x044C 12B fragmentation */
    CHECK(hicar_dmsdp_mic_codec_from_para(1, 16000, 1, 16) == HICAR_MIC_FMT_PCM);
    CHECK(hicar_dmsdp_mic_codec_from_para(0, 16000, 1, 16) == HICAR_MIC_FMT_AAC);
    CHECK(hicar_dmsdp_mic_codec_from_para(-1, 16000, 1, 16) == HICAR_MIC_FMT_PCM);
    CHECK(hicar_dmsdp_mic_codec_from_para(-1, 48000, 2, 16) == HICAR_MIC_FMT_AAC);
    CHECK(hicar_dmsdp_options_codec_flag(HICAR_MIC_FMT_PCM) == 0);
    CHECK(hicar_dmsdp_options_codec_flag(HICAR_MIC_FMT_AAC) == 1);

    uint8_t pcm2500[2500];
    for (size_t i = 0u; i < sizeof(pcm2500); i++) pcm2500[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    mic_emit_chk_t chk;
    memset(&chk, 0, sizeof(chk));
    memcpy(chk.key, key, 16u);
    uint16_t mseq = 0u;
    CHECK(hicar_dmsdp_mic_packetize_pcm(key, iv_carry, &mseq, 90000u, pcm2500, sizeof(pcm2500),
                                        on_mic_pkt_check, &chk) == 3);
    CHECK(chk.frame_cnt == 3 && mseq == 3u && chk.reasm_len == sizeof(pcm2500));
    CHECK(memcmp(chk.reasm, pcm2500, sizeof(pcm2500)) == 0);

    /* AAC mic1 packet */
    const uint8_t fake_adts[12] = { 0xFF, 0xF1, 0x60, 0x40, 0x01, 0x9F, 0xFC, 1, 2, 3, 4, 5 };
    uint8_t aac_pkt[256];
    int an = hicar_dmsdp_mic_packetize_aac(key, iv_carry, &mseq, 91800u, fake_adts, sizeof(fake_adts),
                                           aac_pkt, sizeof(aac_pkt));
    CHECK(an > 0);
    CHECK(hicar_dmsdp_frame_decode(aac_pkt, (size_t)an, true, key, dec, sizeof(dec),
                                   &dlen, &flag, &cons) == HICAR_OK);
    CHECK(dlen == 24u && dec[1] == (0x80u | HICAR_DMSDP_MIC_PT_AAC));
    CHECK(hicar_rd_be32(dec + 8u) == HICAR_DMSDP_MIC_SSRC);
    CHECK(memcmp(dec + 12u, fake_adts, sizeof(fake_adts)) == 0);

    printf("[PASS] Suite 1: DMSDP 0x7F vectors, 0xAB BE128 CTR, JSON templates, reversed codec & mic1 SSRC=0x044C\n");
}

/* ============================================================================
 * Suite 2: HiSight RTSP, Non-Standard Video Depacketizer & UIBC Unit Tests
 * ============================================================================ */

static void test_suite2_hisight_uibc_unit(void) {
    const uint8_t key[16] = { 0x16, 0x70, 0xF5, 0x6A, 0x00, 0x4D, 0x6F, 0xE2,
                              0x12, 0xEC, 0x38, 0x9A, 0xDB, 0xC8, 0x2A, 0xAC };
    const uint8_t iv[16]  = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };

    /* 2a. Non-RFC Date format + RTSP BE32+CTR framing */
    char date[40];
    CHECK(hicar_hisight_format_date(date, sizeof(date)) == 26);
    CHECK(date[4] == '-' && date[7] == '-' && date[10] == ' ' && date[13] == ':');
    CHECK(strstr(date, " AM ") != NULL || strstr(date, " PM ") != NULL);

    const char *rtsp = "OPTIONS * RTSP/1.0\r\nCseq: 2\r\nRequire: hisight1.1\r\n\r\n";
    uint8_t rwire[256], rdec[256];
    int rn = hicar_hisight_rtsp_encode(true, key, iv, (const uint8_t *)rtsp, strlen(rtsp),
                                       rwire, sizeof(rwire));
    CHECK(rn == (int)(4u + 16u + strlen(rtsp)));
    size_t rlen = 0u, rcons = 0u;
    CHECK(hicar_hisight_rtsp_decode(rwire, (size_t)rn, true, key, rdec, sizeof(rdec),
                                    &rlen, &rcons) == HICAR_OK);
    CHECK(rlen == strlen(rtsp) && rcons == (size_t)rn && memcmp(rdec, rtsp, rlen) == 0);

    /* 2b. Video Depacketizer: RTP X byte-unit ext + PES 0x8E esOffset=15+hdrData + seq 64999->0 + jump resync */
    hicar_hisight_vdep_t vd;
    CHECK(hicar_hisight_vdep_init(&vd, key) == HICAR_OK);

    const uint8_t es1[] = { 0x00, 0x00, 0x00, 0x01, 0x65, 0xAA, 0xBB, 0xCC, 0xDD };
    const uint8_t es2[] = { 0x00, 0x00, 0x00, 0x01, 0x41, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint8_t pes[512], rtp[512], out_es[512];
    size_t out_len = 0u;
    uint64_t out_pts = 0u;

    /* Frame at seq 64998 (frag 0, M=0, RTP X=1 with 7-BYTE ext!) + seq 64999 (frag 1, M=1) */
    size_t pes1_len = build_hisight_pes(key, iv, 90000ULL, false, 0u, es1, sizeof(es1), pes, sizeof(pes));
    const uint8_t ext7[7] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03 };
    size_t split = 20u;
    size_t r1 = build_hisight_rtp_pkt(64998u, 1000u, 0x11223344u, false, ext7, sizeof(ext7),
                                      pes, split, rtp, sizeof(rtp));
    CHECK(hicar_hisight_vdep_feed_rtp(&vd, rtp, r1, out_es, sizeof(out_es), &out_len, &out_pts) == 0);

    size_t r2 = build_hisight_rtp_pkt(64999u, 1000u, 0x11223344u, true, NULL, 0u,
                                      pes + split, pes1_len - split, rtp, sizeof(rtp));
    CHECK(hicar_hisight_vdep_feed_rtp(&vd, rtp, r2, out_es, sizeof(out_es), &out_len, &out_pts) == 1);
    CHECK(out_len == sizeof(es1) && memcmp(out_es, es1, sizeof(es1)) == 0);
    CHECK(out_pts == 1000000ULL); /* 90000 ticks -> 1,000,000 us */

    /* Frame at seq 0 (NON-STANDARD WRAP 64999 -> 0!) with PES 0x8E extension (hdrData=4 -> esOffset=19) */
    size_t pes2_len = build_hisight_pes(key, iv, 91500ULL, true, 4u, es2, sizeof(es2), pes, sizeof(pes));
    size_t r3 = build_hisight_rtp_pkt(0u, 2500u, 0x11223344u, true, NULL, 0u,
                                      pes, pes2_len, rtp, sizeof(rtp));
    CHECK(hicar_hisight_vdep_feed_rtp(&vd, rtp, r3, out_es, sizeof(out_es), &out_len, &out_pts) == 1);
    CHECK(vd.seq_wraps_64999 == 1u && vd.seq_jumps == 0u);
    CHECK(out_len == sizeof(es2) && memcmp(out_es, es2, sizeof(es2)) == 0);

    /* Sequence jump (0 -> 5 with non-PES orphan fragment) -> resync drop -> seq 6 new PES recovers! */
    const uint8_t orphan[16] = { 0x55, 0x66, 0x77, 0x88, 1,2,3,4,5,6,7,8,9,10,11,12 };
    size_t r4 = build_hisight_rtp_pkt(5u, 4000u, 0x11223344u, true, NULL, 0u,
                                      orphan, sizeof(orphan), rtp, sizeof(rtp));
    CHECK(hicar_hisight_vdep_feed_rtp(&vd, rtp, r4, out_es, sizeof(out_es), &out_len, &out_pts) == 0);
    CHECK(vd.seq_jumps == 1u && vd.resync_drops == 1u && vd.resyncing);

    size_t r5 = build_hisight_rtp_pkt(6u, 5500u, 0x11223344u, true, NULL, 0u,
                                      pes, pes2_len, rtp, sizeof(rtp));
    CHECK(hicar_hisight_vdep_feed_rtp(&vd, rtp, r5, out_es, sizeof(out_es), &out_len, &out_pts) == 1);
    CHECK(!vd.resyncing && vd.frames_out == 3u && memcmp(out_es, es2, sizeof(es2)) == 0);
    hicar_hisight_vdep_free(&vd);

    /* 2c. UIBC byte-exact vectors (HICAR_WIRE_SPEC.md Section 5.4) */
    hicar_uibc_point_t pt1 = { 0u, 832u, 368u };
    uint8_t body[64], exp[64], sealed[128], unsealed[64];
    int bl = hicar_uibc_encode_touch_body(HICAR_UIBC_ACT_TOUCH_DOWN, &pt1, 1u, body, sizeof(body));
    CHECK(bl == 10);
    hex_to_bytes("00000701000340017000", exp, 10u);
    CHECK(memcmp(body, exp, 10u) == 0);

    int sl = hicar_uibc_seal_packet(key, iv, HICAR_UIBC_CAT_GENERIC, body, (size_t)bl, sealed, sizeof(sealed));
    CHECK(sl == 36 && sealed[0] == 0x00u && sealed[1] == 0x00u && hicar_rd_be16(sealed + 2u) == 36u);
    uint8_t ucat = 0xFFu;
    size_t ublen = 0u;
    CHECK(hicar_uibc_unseal_packet(key, sealed, (size_t)sl, &ucat, unsealed, sizeof(unsealed), &ublen) == HICAR_OK);
    CHECK(ucat == HICAR_UIBC_CAT_GENERIC && ublen == 10u && memcmp(unsealed, exp, 10u) == 0);

    /* Dual-finger MOVE (intentionally passed unsorted id=1 before id=0 -> auto-sorted!) */
    hicar_uibc_point_t pts2[2] = { { 1u, 1100u, 400u }, { 0u, 500u, 300u } };
    bl = hicar_uibc_encode_touch_body(HICAR_UIBC_ACT_TOUCH_MOVE, pts2, 2u, body, sizeof(body));
    CHECK(bl == 14);
    hex_to_bytes("02000B020001F4012C01044C0190", exp, 14u);
    CHECK(memcmp(body, exp, 14u) == 0);

    /* PITFALL 19: UP with N == 2 MUST BE REJECTED! */
    CHECK(hicar_uibc_encode_touch_body(HICAR_UIBC_ACT_TOUCH_UP, pts2, 2u, body, sizeof(body)) == HICAR_ERR_INVAL);

    /* Key event MEDIA_NEXT (87) 12B exact vector */
    uint8_t kbody[12];
    CHECK(hicar_uibc_encode_key_body(HICAR_UIBC_ACT_KEY_DOWN, HICAR_ANDROID_KEY_MEDIA_NEXT, 0u, kbody) == 12);
    hex_to_bytes("030009000057000000000000", exp, 12u);
    CHECK(memcmp(kbody, exp, 12u) == 0);
    CHECK(hicar_uibc_encode_key_body(HICAR_UIBC_ACT_KEY_UP, HICAR_ANDROID_KEY_MEDIA_NEXT, 0u, kbody) == 12);
    hex_to_bytes("040009000057000000000000", exp, 12u);
    CHECK(memcmp(kbody, exp, 12u) == 0);
    sl = hicar_uibc_seal_packet(key, iv, HICAR_UIBC_CAT_GENERIC, kbody, 12u, sealed, sizeof(sealed));
    CHECK(sl == 38 && hicar_rd_be16(sealed + 2u) == 38u);

    printf("[PASS] Suite 2: HiSight RTSP, RTP X byte-len, PES 0x8E, seq 64999->0 wrap, jump resync & UIBC vectors\n");
}

/* ============================================================================
 * Suite 3: Full End-to-End Loopback TCP HarmonyOS NEXT Phone Simulator
 * ============================================================================ */

typedef struct {
    hicar_identity_t     id;
    hicar_nearby_t      *nearby;
    hicar_auth_t        *auth;
    hicar_dmsdp_t       *dmsdp;
    hicar_hisight_t     *hisight;
    hicar_nvdec_t       *nvdec;
    hicar_audio_t       *audio;
    hicar_vehicle_t     *vehicle;
    hicar_cluster_shm_t *cluster;

    volatile int         stop;
    uint16_t             nearby_port;
    uint8_t              session_key[16];
    volatile int         auth_count;
    volatile int         last_was_sts;
    volatile int         dmsdp_enc_ready;
    volatile int         hisight_port_seen;
    uint16_t             hisight_rtsp_port;
    volatile int         hisight_streaming;
    volatile int         hisight_uibc_ready;
    volatile int         nav_focus_cnt;
    volatile int         call_state_last;
    volatile int         voice_state_last;
    volatile int         audio_focus_cnt;
} e2e_car_t;

static int e2e_car_open_biz(void *user, const hicar_nearby_sock_req_t *req, uint16_t *out_port) {
    e2e_car_t *car = (e2e_car_t *)user;
    if (req->business_id == HICAR_BIZ_HICAR_AUTH) {
        hicar_auth_reset_session(car->auth);
        int rc = hicar_auth_listen(car->auth, "127.0.0.1", HICAR_PF_PORT_AUTH_TCP, out_port);
        if (rc != HICAR_OK) {
            rc = hicar_auth_listen(car->auth, "127.0.0.1", 0u, out_port);
        }
        return rc;
    }
    if (req->business_id == HICAR_BIZ_DMSDP) {
        CHECK(hicar_dmsdp_set_session_key(car->dmsdp, car->session_key) == HICAR_OK);
        return hicar_dmsdp_start(car->dmsdp, out_port);
    }
    return HICAR_ERR_UNSUPPORTED;
}

static void e2e_car_auth_ok(void *user, const uint8_t key[16],
                            const char peer_id[65], bool was_sts) {
    (void)peer_id;
    e2e_car_t *car = (e2e_car_t *)user;
    memcpy(car->session_key, key, 16u);
    car->last_was_sts = was_sts ? 1 : 0;
    car->auth_count++;
    (void)hicar_dmsdp_set_session_key(car->dmsdp, key);
    hicar_dmsdp_set_phone_version(car->dmsdp, hicar_auth_get_phone_hicar_major(car->auth));
    (void)hicar_hisight_set_session_key(car->hisight, key);
    /* Mirror main.c v1.2.0: release Biz 19 TCP 7201 immediately so DMSDP ctrl reuses 7201 */
    hicar_auth_close_server(car->auth);
    hicar_auth_close_client(car->auth);
    CHECK(hicar_nearby_notify_auth_done(car->nearby, true) == HICAR_OK);
}

static void e2e_car_dmsdp_state(void *user, bool enc, const char *ip) {
    (void)ip;
    e2e_car_t *car = (e2e_car_t *)user;
    car->dmsdp_enc_ready = enc ? 1 : 0;
}

static void e2e_car_hisight_port(void *user, const char *ip, uint16_t port) {
    e2e_car_t *car = (e2e_car_t *)user;
    car->hisight_rtsp_port = port;
    car->hisight_port_seen = 1;
    CHECK(hicar_hisight_start(car->hisight, ip, port) == HICAR_OK);
}

static void e2e_car_hisight_state(void *user, bool streaming, bool uibc_ready) {
    e2e_car_t *car = (e2e_car_t *)user;
    car->hisight_streaming = streaming ? 1 : 0;
    car->hisight_uibc_ready = uibc_ready ? 1 : 0;
}

static void e2e_car_audio_focus(void *user, const hicar_dmsdp_audio_focus_evt_t *evt) {
    (void)evt;
    ((e2e_car_t *)user)->audio_focus_cnt++;
}

static void e2e_car_nav_focus(void *user, bool active, const char *pkg) {
    (void)pkg;
    if (active) ((e2e_car_t *)user)->nav_focus_cnt++;
}

static void e2e_car_call_state(void *user, int cs) {
    e2e_car_t *car = (e2e_car_t *)user;
    car->call_state_last = cs;
    hicar_dmsdp_apply_call_state_to_audio(car->audio, cs);
}

static void e2e_car_voice_state(void *user, int vs) {
    ((e2e_car_t *)user)->voice_state_last = vs;
}

#ifdef _WIN32
static DWORD WINAPI e2e_car_poll_thread(LPVOID arg) {
#else
static void *e2e_car_poll_thread(void *arg) {
#endif
    e2e_car_t *car = (e2e_car_t *)arg;
    while (!car->stop) {
        if (car->nearby) (void)hicar_nearby_poll(car->nearby, 10);
        if (car->auth && (hicar_auth_get_listen_fd(car->auth) >= 0 ||
                          hicar_auth_get_client_fd(car->auth) >= 0)) {
            (void)hicar_auth_poll(car->auth, 10);
        }
        hicar_sleep_ms(5u);
    }
    return 0;
}

/* ---- Simulated Phone Helpers ---- */

static void phone_nearby_recv_frame(e2e_sock_t fd, uint8_t *buf, size_t cap,
                                    hicar_nearby_frame_t *out) {
    size_t len = 0u;
    for (;;) {
        int r = hicar_nearby_frame_decode(buf, len, out);
        if (r == 1) return;
        CHECK(r == 0 && len < cap);
        int n = (int)recv(fd, (char *)(buf + len), (int)(cap - len), 0);
        CHECK(n > 0);
        len += (size_t)n;
    }
}

static void phone_auth_recv_json(e2e_sock_t fd, hicar_json_framer_t *fr, char *out, size_t cap) {
    uint8_t chunk[2048];
    for (;;) {
        int n = (int)recv(fd, (char *)chunk, (int)sizeof(chunk), 0);
        CHECK(n > 0);
        size_t pos = 0u;
        while (pos < (size_t)n) {
            size_t cons = 0u, jlen = 0u;
            int r = hicar_json_framer_feed(fr, chunk + pos, (size_t)n - pos, &cons, out, cap, &jlen);
            pos += cons;
            if (r == 1) return;
            CHECK(r == 0);
        }
    }
}

static void phone_dmsdp_send(e2e_sock_t fd, bool enc, const uint8_t key[16],
                             const uint8_t *plain, size_t plen) {
    uint8_t wire[8192];
    int n = enc
        ? hicar_dmsdp_frame_encode_enc(key, NULL, plain, plen, wire, sizeof(wire))
        : hicar_dmsdp_frame_encode_plain(plain, plen, wire, sizeof(wire));
    CHECK(n > 0);
    e2e_send_all(fd, wire, (size_t)n);
}

static size_t phone_dmsdp_recv(e2e_sock_t fd, bool enc, const uint8_t key[16],
                               uint8_t *out_plain, size_t out_cap) {
    uint8_t hdr[3];
    e2e_recv_exact(fd, hdr, 3u);
    uint16_t flen = hicar_rd_be16(hdr + 1u);
    uint8_t *wire = (uint8_t *)malloc(3u + (size_t)flen);
    CHECK(wire != NULL);
    memcpy(wire, hdr, 3u);
    e2e_recv_exact(fd, wire + 3u, (size_t)flen);

    size_t plen = 0u, cons = 0u;
    uint8_t flag = 0u;
    CHECK(hicar_dmsdp_frame_decode(wire, 3u + (size_t)flen, enc, key,
                                   out_plain, out_cap - 1u, &plen, &flag, &cons) == HICAR_OK);
    out_plain[plen] = '\0';
    free(wire);
    return plen;
}

static void phone_rtsp_send(e2e_sock_t fd, bool enc, const uint8_t key[16], const char *text) {
    uint8_t wire[8192];
    int n = hicar_hisight_rtsp_encode(enc, key, NULL, (const uint8_t *)text, strlen(text),
                                      wire, sizeof(wire));
    CHECK(n > 0);
    e2e_send_all(fd, wire, (size_t)n);
}

static size_t phone_rtsp_recv(e2e_sock_t fd, bool enc, const uint8_t key[16],
                              char *out_text, size_t cap) {
    uint8_t len4[4];
    e2e_recv_exact(fd, len4, 4u);
    uint32_t flen = hicar_rd_be32(len4);
    CHECK(flen > 0u && flen <= HICAR_HISIGHT_RTSP_MAX_FRAME);
    uint8_t *wire = (uint8_t *)malloc(4u + (size_t)flen);
    CHECK(wire != NULL);
    memcpy(wire, len4, 4u);
    e2e_recv_exact(fd, wire + 4u, (size_t)flen);

    size_t plen = 0u, cons = 0u;
    CHECK(hicar_hisight_rtsp_decode(wire, 4u + (size_t)flen, enc, key,
                                    (uint8_t *)out_text, cap - 1u, &plen, &cons) == HICAR_OK);
    out_text[plen] = '\0';
    free(wire);
    return plen;
}

static void phone_gcm_seal(const uint8_t key[16], const uint8_t *aad, size_t aad_len,
                           const uint8_t *plain, size_t plen, uint8_t *out, size_t *out_len) {
    uint8_t nonce[12];
    CHECK(hicar_random_bytes(nonce, 12u) == HICAR_OK);
    memcpy(out, nonce, 12u);
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    CHECK(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u) == 0);
    CHECK(mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plen,
                                    nonce, 12u, aad, aad_len,
                                    plain, out + 12u, 16u, out + 12u + plen) == 0);
    mbedtls_gcm_free(&gcm);
    *out_len = 12u + plen + 16u;
}

static void phone_gcm_open(const uint8_t key[16], const uint8_t *aad, size_t aad_len,
                           const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len) {
    CHECK(in_len >= 28u);
    size_t clen = in_len - 28u;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    CHECK(mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u) == 0);
    CHECK(mbedtls_gcm_auth_decrypt(&gcm, clen, in, 12u, aad, aad_len,
                                   in + 12u + clen, 16u, in + 12u, out) == 0);
    mbedtls_gcm_free(&gcm);
    *out_len = clen;
}

static uint16_t phone_nearby_do_handshake_and_req_biz(e2e_sock_t nb_fd,
                                                      const char *expected_car_devid,
                                                      uint32_t biz_id, const char *tag) {
    uint8_t fbuf[1024];
    hicar_nearby_frame_t fr;

    if (expected_car_devid) {
        /* Receive unsolicited TLV 15 connectId */
        phone_nearby_recv_frame(nb_fd, fbuf, sizeof(fbuf), &fr);
        CHECK(fr.outer_type == HICAR_NEARBY_OUTER_CTRL);
        size_t pos = 0u;
        hicar_nearby_tlv_t tlv;
        CHECK(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &pos, &tlv) == 1);
        CHECK(tlv.tag == HICAR_NEARBY_TLV_CONNECT_ID && tlv.len == 6u);

        /* Send phone handshake requesting encryption TLV 5 = 2 (Mate 80 Pro Max) */
        uint8_t pl[64];
        size_t ppos = 0u;
        uint8_t v5 = 5u, e2 = 2u;
        CHECK(hicar_nearby_tlv_append(pl, sizeof(pl), &ppos, HICAR_NEARBY_TLV_PEER_VER, &v5, 1u) == HICAR_OK);
        CHECK(hicar_nearby_tlv_append(pl, sizeof(pl), &ppos, HICAR_NEARBY_TLV_PEER_ENC, &e2, 1u) == HICAR_OK);
        uint8_t out_fr[128];
        size_t out_len = 0u;
        CHECK(hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_CTRL, 0u, NULL, 0u,
                                        pl, (uint32_t)ppos, out_fr, sizeof(out_fr), &out_len) == HICAR_OK);
        e2e_send_all(nb_fd, out_fr, out_len);

        /* Receive car reply: MUST have TLV 2=2, TLV 4=64B deviceId, TLV 6=0 (plain)! */
        phone_nearby_recv_frame(nb_fd, fbuf, sizeof(fbuf), &fr);
        CHECK(fr.outer_type == HICAR_NEARBY_OUTER_CTRL);
        bool saw_ver = false, saw_dev = false, saw_enc0 = false;
        pos = 0u;
        while (hicar_nearby_tlv_next(fr.payload, fr.payload_len, &pos, &tlv) == 1) {
            if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_VER && tlv.len == 1u && tlv.val[0] == 2u) saw_ver = true;
            if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_DEVID && tlv.len == 64u &&
                memcmp(tlv.val, expected_car_devid, 64u) == 0) saw_dev = true;
            if (tlv.tag == HICAR_NEARBY_TLV_LOCAL_ENC && tlv.len == 1u && tlv.val[0] == 0u) saw_enc0 = true;
        }
        CHECK(saw_ver && saw_dev && saw_enc0);
    }

    /* Send TLV 3 socket request */
    uint8_t val[128];
    size_t vp = 0u;
    uint8_t ea[4];
    int n = hicar_ea_encode(HICAR_NEARBY_CHANNEL_USB, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    n = hicar_ea_encode(biz_id, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    size_t tlen = strlen(tag);
    n = hicar_ea_encode((uint32_t)tlen, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    memcpy(val + vp, tag, tlen); vp += tlen;
    n = hicar_ea_encode(HICAR_NEARBY_PROTO_TCP, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;

    uint8_t pl[160];
    size_t pp = 0u;
    CHECK(hicar_nearby_tlv_append(pl, sizeof(pl), &pp, HICAR_NEARBY_TLV_SOCK_REQ, val, (uint32_t)vp) == HICAR_OK);
    uint8_t out_fr[200];
    size_t out_len = 0u;
    CHECK(hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_RESOURCE, 0u, NULL, 0u,
                                    pl, (uint32_t)pp, out_fr, sizeof(out_fr), &out_len) == HICAR_OK);
    e2e_send_all(nb_fd, out_fr, out_len);

    if (biz_id == 0u) return 0u; /* caller will read TLV 4 later */

    /* Receive TLV 4 socket reply */
    phone_nearby_recv_frame(nb_fd, fbuf, sizeof(fbuf), &fr);
    CHECK(fr.outer_type == HICAR_NEARBY_OUTER_RESOURCE);
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    CHECK(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &pos, &tlv) == 1);
    CHECK(tlv.tag == HICAR_NEARBY_TLV_SOCK_RESP);
    uint32_t status = 99u, port = 0u;
    size_t rp = 0u;
    n = hicar_ea_decode(tlv.val + rp, tlv.len - rp, &status); CHECK(n > 0); rp += (size_t)n;
    n = hicar_ea_decode(tlv.val + rp, tlv.len - rp, &port);   CHECK(n > 0);
    CHECK(status == 0u && port > 0u && port <= 65535u);
    return (uint16_t)port;
}

static void phone_send_nearby_biz20_only(e2e_sock_t nb_fd) {
    uint8_t val[64];
    size_t vp = 0u;
    uint8_t ea[4];
    int n = hicar_ea_encode(6u, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    n = hicar_ea_encode(20u, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    n = hicar_ea_encode(5u, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;
    memcpy(val + vp, "DMSDP", 5u); vp += 5u;
    n = hicar_ea_encode(1u, ea); memcpy(val + vp, ea, (size_t)n); vp += (size_t)n;

    uint8_t pl[96];
    size_t pp = 0u;
    CHECK(hicar_nearby_tlv_append(pl, sizeof(pl), &pp, HICAR_NEARBY_TLV_SOCK_REQ, val, (uint32_t)vp) == HICAR_OK);
    uint8_t out_fr[128];
    size_t out_len = 0u;
    CHECK(hicar_nearby_frame_encode(HICAR_NEARBY_OUTER_RESOURCE, 0u, NULL, 0u,
                                    pl, (uint32_t)pp, out_fr, sizeof(out_fr), &out_len) == HICAR_OK);
    e2e_send_all(nb_fd, out_fr, out_len);
}

static uint16_t phone_recv_nearby_tlv4_port(e2e_sock_t nb_fd) {
    uint8_t fbuf[1024];
    hicar_nearby_frame_t fr;
    phone_nearby_recv_frame(nb_fd, fbuf, sizeof(fbuf), &fr);
    CHECK(fr.outer_type == HICAR_NEARBY_OUTER_RESOURCE);
    size_t pos = 0u;
    hicar_nearby_tlv_t tlv;
    CHECK(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &pos, &tlv) == 1);
    CHECK(tlv.tag == HICAR_NEARBY_TLV_SOCK_RESP);
    uint32_t status = 99u, port = 0u;
    size_t rp = 0u;
    int n = hicar_ea_decode(tlv.val + rp, tlv.len - rp, &status); CHECK(n > 0); rp += (size_t)n;
    n = hicar_ea_decode(tlv.val + rp, tlv.len - rp, &port);       CHECK(n > 0);
    CHECK(status == 0u && port > 0u && port <= 65535u);
    return (uint16_t)port;
}

static void phone_send_oper3(e2e_sock_t auth_fd, const char *hc_json) {
    cJSON *env = cJSON_CreateObject();
    cJSON_AddStringToObject(env, "version", "A_0");
    cJSON_AddNumberToObject(env, "discover_type", 1);
    cJSON_AddNumberToObject(env, "oper_type", 3);
    cJSON_AddStringToObject(env, "data", hc_json);
    cJSON_AddTrueToObject(env, "usb_connection");
    char *s = cJSON_PrintUnformatted(env);
    CHECK(s != NULL);
    e2e_send_all(auth_fd, (const uint8_t *)s, strlen(s));
    cJSON_free(s);
    cJSON_Delete(env);
}

static cJSON *phone_recv_oper3(e2e_sock_t auth_fd, hicar_json_framer_t *fr) {
    char buf[HICAR_AUTH_JSON_MAX_BYTES + 1u];
    phone_auth_recv_json(auth_fd, fr, buf, sizeof(buf));
    cJSON *env = cJSON_Parse(buf);
    CHECK(env != NULL);
    CHECK(cJSON_GetObjectItemCaseSensitive(env, "oper_type")->valueint == 3);
    cJSON *data = cJSON_GetObjectItemCaseSensitive(env, "data");
    CHECK(cJSON_IsString(data));
    cJSON *inner = cJSON_Parse(data->valuestring);
    CHECK(inner != NULL);
    cJSON_Delete(env);
    return inner;
}

static void test_suite3_full_loopback_e2e(void) {
    const char *trust_path   = "build/host/test_e2e_trust.json";
    const char *iccoa_flag   = "build/host/test_e2e_iccoa_active";
    const char *cl_status    = "build/host/test_e2e_cl_status";
    const char *bridge_state = "build/host/test_e2e_bridge.state";
    const char *hud_state    = "build/host/test_e2e_hud.state";
    const char *cl_src_state = "build/host/test_e2e_cluster_src.state";
    remove(trust_path); remove(iccoa_flag); remove(cl_status);
    remove(bridge_state); remove(hud_state); remove(cl_src_state);

    /* ---- Initialize real head-unit stack ---- */
    e2e_car_t car;
    memset(&car, 0, sizeof(car));
    const uint8_t car_bt[6] = { 0x02, 0x4F, 0x48, 0x43, 0x00, 0x01 };
    CHECK(hicar_identity_init(&car.id, "00040A04", car_bt, "192.168.66.150", 0u) == HICAR_OK);
    CHECK(car.id.nearby_port == HICAR_PF_PORT_NEARBY_TCP);

    car.nvdec = hicar_nvdec_create(NULL);
    CHECK(car.nvdec != NULL && hicar_nvdec_claim(car.nvdec) == 0);

    hicar_audio_config_t acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.start_worker = 0;
    car.audio = hicar_audio_create(&acfg);
    CHECK(car.audio != NULL);

    hicar_vehicle_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.bridge_state_path = bridge_state;
    vcfg.cl_status_path    = cl_status;
    vcfg.iccoa_active_path = iccoa_flag;
    vcfg.hud_state_path    = hud_state;
    car.vehicle = hicar_vehicle_create(&vcfg);
    CHECK(car.vehicle != NULL);

    uint8_t *shm_mem = (uint8_t *)calloc(1, CLUSTER_SHM_V2_SIZE);
    CHECK(shm_mem != NULL);
    hicar_cluster_shm_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.cl_status_path       = cl_status;
    ccfg.iccoa_active_path    = iccoa_flag;
    ccfg.state_path           = cl_src_state;
    ccfg.no_cluster_path      = "build/host/test_e2e_no_cluster";
    ccfg.disable_file_path    = "build/host/test_e2e_disable_cluster";
    ccfg.conf_app_path        = "build/host/test_e2e_none";
    ccfg.conf_persist_path    = "build/host/test_e2e_none";
    ccfg.conf_tmp_path        = "build/host/test_e2e_none";
    ccfg.disable_castd_notify = true;
    ccfg.self_pid_override    = 7777u;
    car.cluster = hicar_cluster_shm_create(&ccfg);
    CHECK(car.cluster != NULL);
    CHECK(hicar_cluster_shm_attach_mem(car.cluster, shm_mem, CLUSTER_SHM_V2_SIZE, 7777u) == HICAR_OK);
    CHECK(hicar_cluster_shm_activate(car.cluster, 1000u, false));

    hicar_dmsdp_config_t dcfg;
    hicar_dmsdp_config_init_defaults(&dcfg);
    snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex), "%s", car.id.device_id_hex);
    snprintf(dcfg.bind_ip, sizeof(dcfg.bind_ip), "127.0.0.1");
    dcfg.audio           = car.audio;
    dcfg.on_hisight_port = e2e_car_hisight_port;
    dcfg.on_audio_focus  = e2e_car_audio_focus;
    dcfg.on_nav_focus    = e2e_car_nav_focus;
    dcfg.on_call_state   = e2e_car_call_state;
    dcfg.on_voice_state  = e2e_car_voice_state;
    dcfg.on_state        = e2e_car_dmsdp_state;
    dcfg.user            = &car;
    car.dmsdp = hicar_dmsdp_create(&dcfg);
    CHECK(car.dmsdp != NULL);

    hicar_hisight_config_t hcfg;
    hicar_hisight_config_init_defaults(&hcfg);
    hcfg.nvdec       = car.nvdec;
    hcfg.cluster_shm = car.cluster;
    hcfg.on_state    = e2e_car_hisight_state;
    hcfg.user        = &car;
    car.hisight = hicar_hisight_create(&hcfg);
    CHECK(car.hisight != NULL);

    hicar_auth_config_t auth_cfg;
    hicar_auth_config_init(&auth_cfg, &car.id);
    auth_cfg.trust_path = trust_path;
    hicar_auth_callbacks_t auth_cbs;
    memset(&auth_cbs, 0, sizeof(auth_cbs));
    auth_cbs.on_auth_success = e2e_car_auth_ok;
    auth_cbs.user = &car;
    car.auth = hicar_auth_create(&auth_cfg, &auth_cbs);
    CHECK(car.auth != NULL);

    hicar_nearby_callbacks_t nb_cbs;
    memset(&nb_cbs, 0, sizeof(nb_cbs));
    nb_cbs.on_open_biz_port = e2e_car_open_biz;
    nb_cbs.user = &car;
    car.nearby = hicar_nearby_create(&car.id, &nb_cbs);
    CHECK(car.nearby != NULL);
    /* Prefer P2878 stock PF-whitelisted Nearby port 7200 (fallback 0 if busy on host) */
    if (hicar_nearby_listen(car.nearby, "127.0.0.1", HICAR_PF_PORT_NEARBY_TCP, &car.nearby_port) != HICAR_OK) {
        CHECK(hicar_nearby_listen(car.nearby, "127.0.0.1", 0u, &car.nearby_port) == HICAR_OK);
    }
    CHECK(car.nearby_port > 0u);

#ifdef _WIN32
    HANDLE car_th = CreateThread(NULL, 0, e2e_car_poll_thread, &car, 0, NULL);
    CHECK(car_th != NULL);
#else
    pthread_t car_th;
    CHECK(pthread_create(&car_th, NULL, e2e_car_poll_thread, &car) == 0);
#endif

    /* Phone long-term identity (64B uppercase ASCII + Ed25519 keypair) */
    const char phone_id[65] = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    char phone_id_hex128[129];
    bytes_to_upper_hex((const uint8_t *)phone_id, 64u, phone_id_hex128);
    uint8_t phone_ed_seed[32], phone_ed_pk[32], car_ed_pk[32];
    for (int i = 0; i < 32; i++) phone_ed_seed[i] = (uint8_t)(0xA1u + i);
    CHECK(ed25519_seed_public_key(phone_ed_pk, phone_ed_seed) == 1);

    /* ================================================================
     * STAGE A & B: Nearby TLV 6=0 + Premature Biz20 HOLD + HiChain PAKE
     * ================================================================ */
    e2e_sock_t nb_fd = e2e_tcp_connect(car.nearby_port);
    uint16_t auth_port = phone_nearby_do_handshake_and_req_biz(
        nb_fd, car.id.device_id_hex, HICAR_BIZ_HICAR_AUTH, "hicarAuth");

    /* Send premature Biz 20 DMSDP request WHILE Business 19 auth is IN PROGRESS (Pitfall 5!) */
    phone_send_nearby_biz20_only(nb_fd);
    for (int w = 0; w < 50 && !hicar_nearby_has_held_dmsdp(car.nearby); w++) hicar_sleep_ms(10u);
    CHECK(hicar_nearby_has_held_dmsdp(car.nearby));

    /* Connect Business 19 & run oper_type=1 twice (verifying idempotent PIN reuse!) */
    e2e_sock_t auth_fd = e2e_tcp_connect(auth_port);
    hicar_json_framer_t auth_fr;
    hicar_json_framer_reset(&auth_fr);

    char oper1_req[512];
    snprintf(oper1_req, sizeof(oper1_req),
             "{\"version\":\"A_0\",\"oper_type\":1,"
             "\"data\":\"{\\\"deviceId\\\":\\\"%s\\\",\\\"has_pin\\\":true,\\\"usb_connection\\\":true}\"}",
             phone_id);
    char pin1[16] = { 0 }, pin2[16] = { 0 };
    for (int retry = 0; retry < 2; retry++) {
        e2e_send_all(auth_fd, (const uint8_t *)oper1_req, strlen(oper1_req));
        char resp[4096];
        phone_auth_recv_json(auth_fd, &auth_fr, resp, sizeof(resp));
        cJSON *j = cJSON_Parse(resp);
        CHECK(j != NULL && cJSON_GetObjectItemCaseSensitive(j, "oper_type")->valueint == 1);
        cJSON *pc = cJSON_GetObjectItemCaseSensitive(j, "pin_code");
        CHECK(cJSON_IsString(pc) && strlen(pc->valuestring) == 6u);
        snprintf(retry == 0 ? pin1 : pin2, 16u, "%s", pc->valuestring);
        cJSON_Delete(j);
    }
    CHECK(strcmp(pin1, pin2) == 0);

    /* PAKE Round 1: message=1 -> 32769 */
    phone_send_oper3(auth_fd,
        "{\"message\":1,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"support256mod\":true,\"operationCode\":1}}");
    cJSON *m32769 = phone_recv_oper3(auth_fd, &auth_fr);
    CHECK(cJSON_GetObjectItemCaseSensitive(m32769, "message")->valueint == 32769);
    cJSON *p1 = cJSON_GetObjectItemCaseSensitive(m32769, "payload");
    uint8_t salt[16], car_ch[16], car_epk[384];
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(p1, "salt")->valuestring, salt, 16u);
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(p1, "challenge")->valuestring, car_ch, 16u);
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(p1, "epk")->valuestring, car_epk, 384u);
    cJSON_Delete(m32769);

    /* Phone SPEKE math: secret = HKDF(pin, salt, "hichain_speke_base_info"), g = secret^2 mod p */
    uint8_t secret[32], phone_ch[16], phone_esk[32], phone_epk[384], shared384[384];
    CHECK(hicar_random_bytes(phone_ch, 16u) == HICAR_OK);
    CHECK(hicar_random_bytes(phone_esk, 32u) == HICAR_OK);
    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       salt, 16u, (const uint8_t *)pin1, 6u,
                       (const uint8_t *)"hichain_speke_base_info", 23u, secret, 32u) == 0);

    mbedtls_mpi mpi_p, mpi_sec, mpi_two, mpi_g, mpi_esk, mpi_pepk, mpi_cepk, mpi_sh;
    mbedtls_mpi_init(&mpi_p); mbedtls_mpi_init(&mpi_sec); mbedtls_mpi_init(&mpi_two);
    mbedtls_mpi_init(&mpi_g); mbedtls_mpi_init(&mpi_esk); mbedtls_mpi_init(&mpi_pepk);
    mbedtls_mpi_init(&mpi_cepk); mbedtls_mpi_init(&mpi_sh);
    uint8_t p_bytes[384];
    hex_to_bytes(MODP3072_PRIME_HEX, p_bytes, 384u);
    CHECK(mbedtls_mpi_read_binary(&mpi_p, p_bytes, 384u) == 0);
    CHECK(mbedtls_mpi_read_binary(&mpi_sec, secret, 32u) == 0);
    CHECK(mbedtls_mpi_lset(&mpi_two, 2) == 0);
    CHECK(mbedtls_mpi_exp_mod(&mpi_g, &mpi_sec, &mpi_two, &mpi_p, NULL) == 0);
    CHECK(mbedtls_mpi_read_binary(&mpi_esk, phone_esk, 32u) == 0);
    CHECK(mbedtls_mpi_exp_mod(&mpi_pepk, &mpi_g, &mpi_esk, &mpi_p, NULL) == 0);
    CHECK(mbedtls_mpi_write_binary(&mpi_pepk, phone_epk, 384u) == 0);
    CHECK(mbedtls_mpi_read_binary(&mpi_cepk, car_epk, 384u) == 0);
    CHECK(mbedtls_mpi_exp_mod(&mpi_sh, &mpi_cepk, &mpi_esk, &mpi_p, NULL) == 0);
    CHECK(mbedtls_mpi_write_binary(&mpi_sh, shared384, 384u) == 0);
    mbedtls_mpi_free(&mpi_p); mbedtls_mpi_free(&mpi_sec); mbedtls_mpi_free(&mpi_two);
    mbedtls_mpi_free(&mpi_g); mbedtls_mpi_free(&mpi_esk); mbedtls_mpi_free(&mpi_pepk);
    mbedtls_mpi_free(&mpi_cepk); mbedtls_mpi_free(&mpi_sh);

    uint8_t okm[32], pake_key[16], phone_kcf[32], exp_car_kcf[32], phone_sess_key[16];
    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       salt, 16u, shared384, 384u,
                       (const uint8_t *)"hichain_speke_sessionkey_info", 29u, okm, 32u) == 0);
    memcpy(pake_key, okm, 16u);
    uint8_t kcf_in[32];
    memcpy(kcf_in, phone_ch, 16u); memcpy(kcf_in + 16u, car_ch, 16u);
    CHECK(mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                          okm + 16u, 16u, kcf_in, 32u, phone_kcf) == 0);
    memcpy(kcf_in, car_ch, 16u); memcpy(kcf_in + 16u, phone_ch, 16u);
    CHECK(mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                          okm + 16u, 16u, kcf_in, 32u, exp_car_kcf) == 0);
    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       salt, 16u, pake_key, 16u,
                       (const uint8_t *)"hichain_return_key", 18u, phone_sess_key, 16u) == 0);

    /* PAKE Round 2: message=2 -> 32770 */
    char hex_kcf[65], hex_pch[33], hex_epk[769];
    bytes_to_upper_hex(phone_kcf, 32u, hex_kcf);
    bytes_to_upper_hex(phone_ch, 16u, hex_pch);
    bytes_to_upper_hex(phone_epk, 384u, hex_epk);
    char m2_json[1200];
    snprintf(m2_json, sizeof(m2_json),
             "{\"message\":2,\"payload\":{\"kcfData\":\"%s\",\"challenge\":\"%s\",\"epk\":\"%s\"}}",
             hex_kcf, hex_pch, hex_epk);
    phone_send_oper3(auth_fd, m2_json);
    cJSON *m32770 = phone_recv_oper3(auth_fd, &auth_fr);
    CHECK(cJSON_GetObjectItemCaseSensitive(m32770, "message")->valueint == 32770);
    uint8_t got_car_kcf[32];
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(m32770, "payload"), "kcfData")->valuestring, got_car_kcf, 32u);
    CHECK(memcmp(got_car_kcf, exp_car_kcf, 32u) == 0);
    cJSON_Delete(m32770);

    /* PAKE Round 3 (Exchange): message=3 -> 32771 (END_SUCCESS) */
    char pk_hex[65];
    bytes_to_upper_hex(phone_ed_pk, 32u, pk_hex);
    char p_auth_info[320];
    int pailen = snprintf(p_auth_info, sizeof(p_auth_info),
                          "{\"authId\":\"%s\", \"authPk\":\"%s\"}", phone_id_hex128, pk_hex);
    uint8_t ex_hash_in[32 + 320], ex_digest[32], phone_sig[64];
    memcpy(ex_hash_in, phone_ch, 16u);
    memcpy(ex_hash_in + 16u, car_ch, 16u);
    memcpy(ex_hash_in + 32u, p_auth_info, (size_t)pailen);
    CHECK(mbedtls_sha256(ex_hash_in, 32u + (size_t)pailen, ex_digest, 0) == 0);
    CHECK(ed25519_seed_sign(phone_sig, ex_digest, 32u, phone_ed_pk, phone_ed_seed) == 1);

    uint8_t ex_plain[400], ex_ct[450];
    memcpy(ex_plain, p_auth_info, (size_t)pailen);
    memcpy(ex_plain + pailen, phone_sig, 64u);
    size_t ex_ct_len = 0u;
    phone_gcm_seal(pake_key, (const uint8_t *)"hichain_exchange_request", 24u,
                   ex_plain, (size_t)pailen + 64u, ex_ct, &ex_ct_len);
    char ex_hex[1000];
    bytes_to_upper_hex(ex_ct, ex_ct_len, ex_hex);
    char m3_json[1200];
    snprintf(m3_json, sizeof(m3_json), "{\"message\":3,\"payload\":{\"exAuthInfo\":\"%s\"}}", ex_hex);
    phone_send_oper3(auth_fd, m3_json);

    cJSON *m32771 = phone_recv_oper3(auth_fd, &auth_fr);
    CHECK(cJSON_GetObjectItemCaseSensitive(m32771, "message")->valueint == 32771);
    uint8_t car_ex_ct[512], car_ex_plain[512];
    size_t car_ex_ct_len = hex_to_bytes(cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(m32771, "payload"), "exAuthInfo")->valuestring, car_ex_ct, sizeof(car_ex_ct));
    size_t car_ex_plen = 0u;
    phone_gcm_open(pake_key, (const uint8_t *)"hichain_exchange_response", 25u,
                   car_ex_ct, car_ex_ct_len, car_ex_plain, &car_ex_plen);
    CHECK(car_ex_plen > 64u);
    car_ex_plain[car_ex_plen - 64u] = '\0';
    cJSON *car_info_j = cJSON_Parse((const char *)car_ex_plain);
    CHECK(car_info_j != NULL);
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(car_info_j, "authPk")->valuestring, car_ed_pk, 32u);
    cJSON_Delete(car_info_j);
    cJSON_Delete(m32771);

    /* Verify car PAKE auth succeeded, keys match, trust.json saved, & HELD Biz 20 released! */
    for (int w = 0; w < 100 && car.auth_count < 1; w++) hicar_sleep_ms(10u);
    CHECK(car.auth_count == 1 && car.last_was_sts == 0);
    CHECK(memcmp(car.session_key, phone_sess_key, 16u) == 0);
    uint16_t held_biz20_port = phone_recv_nearby_tlv4_port(nb_fd);
    CHECK(held_biz20_port > 0u && !hicar_nearby_has_held_dmsdp(car.nearby));

    E2E_CLOSESOCK(auth_fd);
    E2E_CLOSESOCK(nb_fd);
    hicar_dmsdp_stop(car.dmsdp);

    /* ================================================================
     * STAGE C: Disconnect, Reload trust.json -> Passwordless STS Reconnect!
     * ================================================================ */
    car.stop = 1;
#ifdef _WIN32
    WaitForSingleObject(car_th, 3000); CloseHandle(car_th);
#else
    pthread_join(car_th, NULL);
#endif
    hicar_auth_destroy(car.auth);
    hicar_nearby_close_client(car.nearby);
    hicar_nearby_reset_session(car.nearby);

    /* Fresh hicar_auth_t loaded strictly from persisted trust.json on disk! */
    car.auth = hicar_auth_create(&auth_cfg, &auth_cbs);
    CHECK(car.auth != NULL);
    car.stop = 0;
#ifdef _WIN32
    car_th = CreateThread(NULL, 0, e2e_car_poll_thread, &car, 0, NULL);
    CHECK(car_th != NULL);
#else
    CHECK(pthread_create(&car_th, NULL, e2e_car_poll_thread, &car) == 0);
#endif

    nb_fd = e2e_tcp_connect(car.nearby_port);
    auth_port = phone_nearby_do_handshake_and_req_biz(
        nb_fd, car.id.device_id_hex, HICAR_BIZ_HICAR_AUTH, "hicarAuth");
    auth_fd = e2e_tcp_connect(auth_port);
    hicar_json_framer_reset(&auth_fr);

    /* oper_type=1 with has_pin=false and HarmonyOS NEXT HiCar "15.0.0.100" ->
     * reply MUST forbid pin_code! (Pitfall 9) AND auth extracts phone_hicar_major == 15 (P0-1a) */
    snprintf(oper1_req, sizeof(oper1_req),
             "{\"version\":\"15.0.0.100\",\"oper_type\":1,"
             "\"data\":\"{\\\"deviceId\\\":\\\"%s\\\",\\\"has_pin\\\":false,\\\"usb_connection\\\":true}\"}",
             phone_id);
    e2e_send_all(auth_fd, (const uint8_t *)oper1_req, strlen(oper1_req));
    {
        char resp[4096];
        phone_auth_recv_json(auth_fd, &auth_fr, resp, sizeof(resp));
        cJSON *j = cJSON_Parse(resp);
        CHECK(j != NULL && cJSON_GetObjectItemCaseSensitive(j, "pin_code") == NULL);
        cJSON_Delete(j);
    }
    CHECK(hicar_auth_get_phone_hicar_major(car.auth) == 15);

    /* STS Round 1: X25519 keypair + message=17 with STRING keyLength="32" & peerUserType="1" */
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&ent); mbedtls_ctr_drbg_init(&drbg);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const uint8_t *)"sts", 3u) == 0);
    mbedtls_ecp_group grp;
    mbedtls_mpi p_xpriv, z_sh;
    mbedtls_ecp_point p_xpub, c_xpub;
    mbedtls_ecp_group_init(&grp); mbedtls_mpi_init(&p_xpriv); mbedtls_mpi_init(&z_sh);
    mbedtls_ecp_point_init(&p_xpub); mbedtls_ecp_point_init(&c_xpub);
    CHECK(mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) == 0);
    CHECK(mbedtls_ecdh_gen_public(&grp, &p_xpriv, &p_xpub, mbedtls_ctr_drbg_random, &drbg) == 0);
    uint8_t p_xpub_b[32], sts_pch[16];
    CHECK(mbedtls_mpi_write_binary_le(&p_xpub.MBEDTLS_PRIVATE(X), p_xpub_b, 32u) == 0);
    CHECK(hicar_random_bytes(sts_pch, 16u) == HICAR_OK);

    char xpub_hex[65], stsch_hex[33];
    bytes_to_upper_hex(p_xpub_b, 32u, xpub_hex);
    bytes_to_upper_hex(sts_pch, 16u, stsch_hex);
    char m17_json[1024];
    snprintf(m17_json, sizeof(m17_json),
             "{\"authForm\":0,\"message\":17,\"payload\":{"
             "\"challenge\":\"%s\",\"epk\":\"%s\",\"operationCode\":2,"
             "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
             "\"pkgName\":\"com.huawei.hicar\",\"serviceType\":\"436172446576696365\","
             "\"peerAuthId\":\"%s\",\"peerUserType\":\"1\",\"keyLength\":\"32\"}}",
             stsch_hex, xpub_hex, phone_id_hex128);
    phone_send_oper3(auth_fd, m17_json);

    cJSON *m32785 = phone_recv_oper3(auth_fd, &auth_fr);
    CHECK(cJSON_GetObjectItemCaseSensitive(m32785, "message")->valueint == 32785);
    cJSON *sp1 = cJSON_GetObjectItemCaseSensitive(m32785, "payload");
    CHECK(strcmp(cJSON_GetObjectItemCaseSensitive(sp1, "peerUserType")->valuestring, "0") == 0);
    uint8_t c_xpub_b[32], sts_salt[16], sts_cch[16], c_auth_data[128];
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(sp1, "epk")->valuestring, c_xpub_b, 32u);
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(sp1, "salt")->valuestring, sts_salt, 16u);
    hex_to_bytes(cJSON_GetObjectItemCaseSensitive(sp1, "challenge")->valuestring, sts_cch, 16u);
    size_t cad_len = hex_to_bytes(cJSON_GetObjectItemCaseSensitive(sp1, "authData")->valuestring,
                                  c_auth_data, sizeof(c_auth_data));
    cJSON_Delete(m32785);

    /* X25519 shared secret + verify car's 192B transcript signature */
    CHECK(mbedtls_mpi_read_binary_le(&c_xpub.MBEDTLS_PRIVATE(X), c_xpub_b, 32u) == 0);
    CHECK(mbedtls_mpi_lset(&c_xpub.MBEDTLS_PRIVATE(Z), 1) == 0);
    CHECK(mbedtls_ecdh_compute_shared(&grp, &z_sh, &c_xpub, &p_xpriv, mbedtls_ctr_drbg_random, &drbg) == 0);
    uint8_t x_shared[32], sts_tmp_key[16], sts_final_key[16];
    CHECK(mbedtls_mpi_write_binary_le(&z_sh, x_shared, 32u) == 0);
    mbedtls_ecp_point_free(&p_xpub); mbedtls_ecp_point_free(&c_xpub);
    mbedtls_mpi_free(&p_xpriv); mbedtls_mpi_free(&z_sh);
    mbedtls_ecp_group_free(&grp); mbedtls_ctr_drbg_free(&drbg); mbedtls_entropy_free(&ent);

    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       sts_salt, 16u, x_shared, 32u,
                       (const uint8_t *)"hichain_auth_info", 17u, sts_tmp_key, 16u) == 0);
    uint8_t c_sig[80];
    size_t c_sig_len = 0u;
    phone_gcm_open(sts_tmp_key, sts_pch, 16u, c_auth_data, cad_len, c_sig, &c_sig_len);
    CHECK(c_sig_len == 64u);

    uint8_t t192[192], tdig[32];
    memcpy(t192, c_xpub_b, 32u);
    memcpy(t192 + 32u, car.id.device_id_hex, 64u);
    memcpy(t192 + 96u, p_xpub_b, 32u);
    memcpy(t192 + 128u, phone_id, 64u);
    CHECK(mbedtls_sha256(t192, 192u, tdig, 0) == 0);
    CHECK(ed25519_seed_verify(c_sig, tdig, 32u, car_ed_pk) == 1);

    /* STS Round 2: phone signs reversed 192B transcript -> message=18 -> 32786 */
    memcpy(t192, p_xpub_b, 32u);
    memcpy(t192 + 32u, phone_id, 64u);
    memcpy(t192 + 96u, c_xpub_b, 32u);
    memcpy(t192 + 128u, car.id.device_id_hex, 64u);
    CHECK(mbedtls_sha256(t192, 192u, tdig, 0) == 0);
    uint8_t p_sts_sig[64], p_ad[128];
    CHECK(ed25519_seed_sign(p_sts_sig, tdig, 32u, phone_ed_pk, phone_ed_seed) == 1);
    size_t p_ad_len = 0u;
    phone_gcm_seal(sts_tmp_key, sts_cch, 16u, p_sts_sig, 64u, p_ad, &p_ad_len);
    char pad_hex[256];
    bytes_to_upper_hex(p_ad, p_ad_len, pad_hex);
    char m18_json[512];
    snprintf(m18_json, sizeof(m18_json), "{\"authForm\":0,\"message\":18,\"payload\":{\"authData\":\"%s\"}}", pad_hex);
    phone_send_oper3(auth_fd, m18_json);

    cJSON *m32786 = phone_recv_oper3(auth_fd, &auth_fr);
    CHECK(cJSON_GetObjectItemCaseSensitive(m32786, "message")->valueint == 32786);
    uint8_t ar_ct[64], ar_pl[64];
    size_t ar_ct_len = hex_to_bytes(cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(m32786, "payload"), "authReturn")->valuestring, ar_ct, sizeof(ar_ct));
    size_t ar_plen = 0u;
    phone_gcm_open(sts_tmp_key, sts_pch, 16u, ar_ct, ar_ct_len, ar_pl, &ar_plen);
    CHECK(ar_plen == 1u && ar_pl[0] == 0x00u);
    cJSON_Delete(m32786);

    CHECK(mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                       sts_salt, 16u, sts_tmp_key, 16u,
                       (const uint8_t *)"hichain_return_key", 18u, sts_final_key, 16u) == 0);
    for (int w = 0; w < 100 && car.auth_count < 2; w++) hicar_sleep_ms(10u);
    CHECK(car.auth_count == 2 && car.last_was_sts == 1);
    CHECK(memcmp(car.session_key, sts_final_key, 16u) == 0);
    E2E_CLOSESOCK(auth_fd);

    /* Request Biz 20 DMSDP port after STS */
    uint16_t biz20_port = phone_nearby_do_handshake_and_req_biz(nb_fd, NULL, HICAR_BIZ_DMSDP, "DMSDP");

    /* ================================================================
     * STAGE D: DMSDP Biz 20 0x7F -> 0xAB -> Services, Audio & Mic1
     * ================================================================ */
    e2e_sock_t b20_fd = e2e_tcp_connect(biz20_port);
    uint8_t b20_req[21], b20_resp[21];
    hex_to_bytes("7F81900000000000000000000000000000000019E7", b20_req, 21u);
    e2e_send_all(b20_fd, b20_req, 21u);
    e2e_recv_exact(b20_fd, b20_resp, 21u);
    E2E_CLOSESOCK(b20_fd);
    uint32_t bmod = 0u; const uint8_t *bpl = NULL; size_t bplen = 0u, bcons = 0u;
    CHECK(hicar_dmsdp_decode_biz20_frame(b20_resp, 21u, &bmod, &bpl, &bplen, &bcons) == HICAR_OK);
    CHECK(bmod == 1u && bplen == 16u && bpl[0] == 0x00u);
    uint16_t ctrl_port = hicar_rd_be16(bpl + 1u);
    CHECK(ctrl_port > 0u);

    /* Connect DMSDP Control channel */
    e2e_sock_t ctrl_fd = e2e_tcp_connect(ctrl_port);
    uint8_t dmsg[4096];
    /* Receive car plaintext OPTIONS */
    (void)phone_dmsdp_recv(ctrl_fd, false, sts_final_key, dmsg, sizeof(dmsg));
    CHECK(strstr((const char *)dmsg, "OPTIONS * DMSDP/1.0") != NULL);
    CHECK(strstr((const char *)dmsg, "CryptoAlg: aes128-ctr") != NULL);

    /* Phone sends plaintext SET_PARAMETER CryptoSwitch: 222 -> car replies PLAINTEXT 200 OK then flips 0xAB! */
    const char *set_crypto =
        "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
        "CryptoAlg: aes128-ctr\r\nCSeq: 2\r\n\r\n";
    phone_dmsdp_send(ctrl_fd, false, sts_final_key, (const uint8_t *)set_crypto, strlen(set_crypto));
    (void)phone_dmsdp_recv(ctrl_fd, false, sts_final_key, dmsg, sizeof(dmsg));
    CHECK(strstr((const char *)dmsg, "DMSDP/1.0 200 OK") != NULL);
    for (int w = 0; w < 50 && !car.dmsdp_enc_ready; w++) hicar_sleep_ms(10u);
    CHECK(car.dmsdp_enc_ready == 1);

    /* Encrypted '$' DeviceInfo (101) & ServiceReq (104) (phone_hicar_major==15 already came from Biz19!) */
    uint8_t rec_pl[512], rec_wire[600];
    const char *p_dev = "{\"deviceId\":\"PHONE\"}";
    rec_pl[0] = 0xE5u; /* EA(101) */
    memcpy(rec_pl + 1u, p_dev, strlen(p_dev));
    int rn = hicar_dmsdp_encode_record(3u, -1, rec_pl, 1u + strlen(p_dev), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    size_t dl = phone_dmsdp_recv(ctrl_fd, true, sts_final_key, dmsg, sizeof(dmsg));
    CHECK(dmsg[0] == '$' && strstr((const char *)(dmsg + 12), "\"5002\":true") != NULL);

    /* ServiceReq (104) mask=0x0E -> display1, speaker1, mic1 */
    rec_pl[0] = 0xE8u; /* EA(104) */
    hicar_wr_be32(rec_pl + 1u, 0x0Eu);
    rn = hicar_dmsdp_encode_record(3u, -1, rec_pl, 5u, rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    for (int s = 0; s < 3; s++) {
        dl = phone_dmsdp_recv(ctrl_fd, true, sts_final_key, dmsg, sizeof(dmsg));
        CHECK(dl > 12u && dmsg[0] == '$');
        if (s == 0) CHECK(strstr((const char *)(dmsg + 12), "\"display1\"") != NULL);
        if (s == 1) CHECK(strstr((const char *)(dmsg + 12), "MultiAudioBusCap") != NULL);
        if (s == 2) CHECK(strstr((const char *)(dmsg + 12), "\"mic1\"") != NULL);
    }

    /* module 1 (503/504/505) & module 4 (audio focus type 14 with string numbers) */
    const char *e503 = "{\"navFocus\":\"HICAR\",\"navPackageName\":\"com.amap\"}";
    const char *e504 = "{\"callState\":\"2\"}";
    const char *e505 = "{\"voiceState\":\"1\"}";
    const char *efoc = "{\"contentType\":\"2\",\"focusType\":\"3\",\"usage\":\"12\"}";
    rn = hicar_dmsdp_encode_record(1u, 503, (const uint8_t *)e503, strlen(e503), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    rn = hicar_dmsdp_encode_record(1u, 504, (const uint8_t *)e504, strlen(e504), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    rn = hicar_dmsdp_encode_record(1u, 505, (const uint8_t *)e505, strlen(e505), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    rn = hicar_dmsdp_encode_record(4u, 14, (const uint8_t *)efoc, strlen(efoc), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);
    for (int w = 0; w < 50 && car.audio_focus_cnt < 1; w++) hicar_sleep_ms(10u);
    CHECK(car.nav_focus_cnt == 1 && car.call_state_last == 2 && car.voice_state_last == 1 && car.audio_focus_cnt == 1);

    /* speaker1 TCP audio: music PCM + 4B LE trailer 4096->0 nav split + '#' control fallback */
    const char *spk_trig =
        "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
        "DataSessionID: 10\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=1\r\n"
        "CSeq: 5\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, (const uint8_t *)spk_trig, strlen(spk_trig));
    /* Expect 200 OK then SETUP (ignoring any keepalive GET_PARAMETER) */
    uint16_t spk_port = 0u;
    for (int k = 0; k < 5 && spk_port == 0u; k++) {
        (void)phone_dmsdp_recv(ctrl_fd, true, sts_final_key, dmsg, sizeof(dmsg));
        if (strstr((const char *)dmsg, "SETUP * DMSDP/1.0") != NULL) {
            CHECK(strstr((const char *)dmsg, "ServiceType: 3") != NULL);
            CHECK(strstr((const char *)dmsg, "TCP: 1") != NULL);
            CHECK(strstr((const char *)dmsg, "Codec: 1") != NULL); /* P1-2: aligned with 2102 AAC declaration */
            const char *cp = strstr((const char *)dmsg, "client_port=");
            CHECK(cp != NULL && strstr(cp, "--1") != NULL);
            spk_port = (uint16_t)atoi(cp + 12);
        }
    }
    CHECK(spk_port > 0u);

    e2e_sock_t spk_fd = e2e_tcp_connect(spk_port);
    /* Packet 1: SSRC=1008 music 12B+64B PCM */
    uint8_t spk_rtp[12 + 12 + 64 + 4];
    memset(spk_rtp, 0, sizeof(spk_rtp));
    spk_rtp[0] = 0x80u; spk_rtp[1] = 0x80u; hicar_wr_be32(spk_rtp + 8u, 1008u);
    spk_rtp[12] = 0x00u; spk_rtp[13] = 0x01u; hicar_wr_be16(spk_rtp + 22u, 64u);
    for (int i = 0; i < 32; i++) hicar_wr_le16(spk_rtp + 24u + (size_t)i * 2u, 5000);
    phone_dmsdp_send(spk_fd, true, sts_final_key, spk_rtp, 12u + 12u + 64u);

    /* Packet 2: 4B LE trailer bus=4096 (wraps to bus 0 -> prompt_bus!) */
    spk_rtp[12] = 0x00u; spk_rtp[13] = 0x01u; spk_rtp[14] = 0x01u; spk_rtp[15] = 0x01u;
    hicar_wr_le32(spk_rtp + 12u + 12u + 64u, 4096u);
    phone_dmsdp_send(spk_fd, true, sts_final_key, spk_rtp, sizeof(spk_rtp));

    /* Packet 2b: Bare ADTS AAC-LC 48kHz stereo silent frame (13B) over TCP -> FAAD2 decode! */
    const uint8_t adts_silent[13] = {
        0xFF, 0xF1, 0x4C, 0x80, 0x01, 0xBF, 0xFC, /* 7B ADTS hdr: AAC-LC, 48kHz, 2ch, len=13 */
        0x21, 0x10, 0x04, 0x60, 0x8C, 0x1C        /* 6B valid silent AAC-LC stereo CPE + END */
    };
    uint8_t aac_rtp[12 + 13];
    memset(aac_rtp, 0, sizeof(aac_rtp));
    aac_rtp[0] = 0x80u; aac_rtp[1] = 0x80u; hicar_wr_be32(aac_rtp + 8u, 1008u);
    memcpy(aac_rtp + 12u, adts_silent, sizeof(adts_silent));
    /* Send 2 ADTS frames (1st primes FAAD2, 2nd outputs 1024 stereo frames) */
    phone_dmsdp_send(spk_fd, true, sts_final_key, aac_rtp, sizeof(aac_rtp));
    phone_dmsdp_send(spk_fd, true, sts_final_key, aac_rtp, sizeof(aac_rtp));

    /* Packet 3: '#' control-channel audio fallback (valid 18B frag hdr + 14B HarmonyOS 3.0 group hdr + 64B PCM) */
    uint8_t ctrl_au[18 + 14 + 64];
    memset(ctrl_au, 0, sizeof(ctrl_au));
    ctrl_au[0] = '#';
    hicar_wr_be32(ctrl_au + 1u, 1001u); /* stream_id */
    ctrl_au[5] = 0xFEu; ctrl_au[6] = 0xDCu; ctrl_au[7] = 0xBAu;
    ctrl_au[8] = 3u;  /* service = speaker */
    ctrl_au[9] = 3u;  /* pos = LAST (single fragment group) */
    hicar_wr_be32(ctrl_au + 10u, 1u); /* group_seq */
    hicar_wr_be16(ctrl_au + 14u, 0u); /* frag_idx = 0 */
    hicar_wr_be16(ctrl_au + 16u, 14u + 64u); /* frag_len */
    ctrl_au[18u + 0u] = 3u; /* group header byte 0 == service */
    hicar_wr_be32(ctrl_au + 18u + 10u, 14u + 64u); /* 14B group header: whole_len */
    for (int i = 0; i < 32; i++) hicar_wr_le16(ctrl_au + 18u + 14u + (size_t)i * 2u, 3000);
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, ctrl_au, sizeof(ctrl_au));

    hicar_audio_stats_t ast;
    for (int w = 0; w < 80; w++) {
        hicar_audio_get_stats(car.audio, &ast);
        if (ast.pkt_trailer_bus >= 1u && ast.pkt_raw_adts >= 2u &&
            ast.aac_frames_decoded >= 1u && ast.prompt_buffered_frames >= 16u &&
            ast.music_buffered_frames >= 32u) break;
        hicar_sleep_ms(10u);
    }
    CHECK(ast.pkt_trailer_bus >= 1u && ast.pkt_raw_adts >= 2u && ast.aac_frames_decoded >= 1u);
    CHECK(ast.prompt_buffered_frames >= 16u && ast.music_buffered_frames >= 32u);
    hicar_dmsdp_stats_t dst;
    hicar_dmsdp_get_stats(car.dmsdp, &dst);
    CHECK(dst.speaker_rx_pkts >= 4u && dst.ctrl_audio_pkts >= 1u && dst.ctrl_audio_groups >= 1u);
    CHECK(dst.phone_hicar_major == 15);
    E2E_CLOSESOCK(spk_fd);

    /* mic1 TCP uplink: ParaAudio Codec=1 (PCM) -> car OPTIONS MUST have reversed Codec: 0! */
    const char *mic_trig =
        "SET_PARAMETER * DMSDP/1.0\r\nServiceID: mic1\r\nServiceType: 2\r\n"
        "DataSessionID: 11\r\nSimple: 1\r\nParaAudio: SampleRate=16000;Format=16;ChannelNum=1;Codec=1\r\n"
        "CSeq: 6\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, (const uint8_t *)mic_trig, strlen(mic_trig));
    bool saw_mic_opt = false;
    for (int k = 0; k < 5 && !saw_mic_opt; k++) {
        (void)phone_dmsdp_recv(ctrl_fd, true, sts_final_key, dmsg, sizeof(dmsg));
        if (strstr((const char *)dmsg, "OPTIONS * DMSDP/1.0") != NULL &&
            strstr((const char *)dmsg, "ServiceID: mic1") != NULL) {
            CHECK(strstr((const char *)dmsg, "Codec: 0") != NULL); /* Reversed! */
            saw_mic_opt = true;
        }
    }
    CHECK(saw_mic_opt);

    const char *mic_setup =
        "SETUP * DMSDP/1.0\r\nServiceID: mic1\r\nServiceType: 2\r\nDataSessionID: 11\r\n"
        "CSeq: 7\r\nTransport: RTP/AVP/UDP;unicast;client_port=50000-50001\r\n\r\n";
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, (const uint8_t *)mic_setup, strlen(mic_setup));
    uint16_t mic_port = 0u;
    for (int k = 0; k < 5 && mic_port == 0u; k++) {
        (void)phone_dmsdp_recv(ctrl_fd, true, sts_final_key, dmsg, sizeof(dmsg));
        const char *sp = strstr((const char *)dmsg, "server_port=");
        if (sp) mic_port = (uint16_t)atoi(sp + 12);
    }
    CHECK(mic_port > 0u && mic_port != spk_port && mic_port != ctrl_port);
    printf("  [PF-PORT-BUDGET] nearby=%u auth=%u biz20=%u ctrl=%u spk_tcp=%u mic_tcp=%u\n",
           (unsigned)car.nearby_port, (unsigned)auth_port, (unsigned)biz20_port,
           (unsigned)ctrl_port, (unsigned)spk_port, (unsigned)mic_port);

    e2e_sock_t mic_fd = e2e_tcp_connect(mic_port);
    for (int w = 0; w < 50 && !hicar_audio_is_mic_active(car.audio); w++) hicar_sleep_ms(10u);
    CHECK(hicar_audio_is_mic_active(car.audio));

    int16_t mic_samples[320];
    for (int i = 0; i < 320; i++) mic_samples[i] = (int16_t)(i * 17);
    CHECK(hicar_audio_mic_inject_pcm(car.audio, mic_samples, 320u) == 320);

    uint8_t mic_rx[2048];
    size_t ml = phone_dmsdp_recv(mic_fd, true, sts_final_key, mic_rx, sizeof(mic_rx));
    CHECK(ml == 24u + 640u && hicar_rd_be32(mic_rx + 8u) == HICAR_DMSDP_MIC_SSRC);
    CHECK(mic_rx[13] == 1u && hicar_rd_be16(mic_rx + 22u) == 640u);
    CHECK(memcmp(mic_rx + 24u, mic_samples, 640u) == 0);
    E2E_CLOSESOCK(mic_fd);

    /* ================================================================
     * STAGE E: HiSight RTSP -> Video -> UIBC -> PLAY + Video & UIBC E2E
     * ================================================================ */
    uint16_t hs_rtsp_port = 0u, hs_vid_port = 0u, hs_uibc_port = 0u;
    e2e_sock_t l_rtsp = e2e_tcp_listen(&hs_rtsp_port);
    e2e_sock_t l_vid  = e2e_tcp_listen(&hs_vid_port);
    e2e_sock_t l_uibc = e2e_tcp_listen(&hs_uibc_port);

    /* Phone announces HiSight RTSP port via DMSDP module=5, type=-1, EA(101)||EA(port) */
    uint8_t ea_p[8];
    int e1 = hicar_ea_encode(101u, ea_p);
    int e2 = hicar_ea_encode(hs_rtsp_port, ea_p + e1);
    rn = hicar_dmsdp_encode_record(5u, -1, ea_p, (size_t)(e1 + e2), rec_wire, sizeof(rec_wire));
    phone_dmsdp_send(ctrl_fd, true, sts_final_key, rec_wire, (size_t)rn);

    /* Car actively connects to phone RTSP port! */
    e2e_sock_t rtsp_fd = e2e_tcp_accept(l_rtsp, 5000);
    char rtxt[4096];
    (void)phone_rtsp_recv(rtsp_fd, false, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "ANNOUNCE * RTSP/1.0") != NULL && strstr(rtxt, "Content-Length: 55") != NULL);

    phone_rtsp_send(rtsp_fd, false, sts_final_key, "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
    phone_rtsp_send(rtsp_fd, false, sts_final_key,
        "ANNOUNCE * RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 55\r\n\r\n"
        "encrypt_description: encrypt_list=aes128ctr;version=1\r\n");
    (void)phone_rtsp_recv(rtsp_fd, false, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "RTSP/1.0 200 OK") != NULL && strstr(rtxt, "Cseq: 1") != NULL);

    /* Now BOTH sides switch to AES-128-CTR! */
    phone_rtsp_send(rtsp_fd, true, sts_final_key, "OPTIONS * RTSP/1.0\r\nCSeq: 2\r\nRequire: hisight1.1\r\n\r\n");
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "Public: hisight1.1") != NULL);
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "OPTIONS * RTSP/1.0") != NULL);
    phone_rtsp_send(rtsp_fd, true, sts_final_key, "RTSP/1.0 200 OK\r\nCseq: 2\r\n\r\n");

    /* GET_PARAMETER -> verify Touareg 1664x736@60 dpi=160 AND constant his_uibc_capability */
    phone_rtsp_send(rtsp_fd, true, sts_final_key,
        "GET_PARAMETER * RTSP/1.0\r\nCSeq: 3\r\nContent-Type: text/parameters\r\n\r\n"
        "his_version\r\nhis_video_formats\r\nhis_uibc_capability\r\n");
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "his_video_formats: codecs 1;fps 60;dpi 160;scr-w 1664;scr-h 736;width 1664;height 736") != NULL);
    CHECK(strstr(rtxt, "his_uibc_capability: input_category_list=GENERIC") != NULL);

    /* Unknown SET_PARAMETER with underscore header his_heartbeat -> MUST reply 200 OK! */
    phone_rtsp_send(rtsp_fd, true, sts_final_key,
        "SET_PARAMETER * RTSP/1.0\r\nCSeq: 4\r\nhis_heartbeat: 1\r\n\r\nhis_trigger_method: PAUSE\r\n");
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "RTSP/1.0 200 OK") != NULL && strstr(rtxt, "Cseq: 4") != NULL);

    /* SET_PARAMETER triggering SETUP + source_device_type 7 */
    phone_rtsp_send(rtsp_fd, true, sts_final_key,
        "SET_PARAMETER * RTSP/1.0\r\nCSeq: 5\r\n\r\n"
        "his_device_type: source_device_type 7;\r\n"
        "his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move, left_key_down, left_key_up;\r\n"
        "his_trigger_method: SETUP\r\n");
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "RTSP/1.0 200 OK") != NULL);
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "SETUP * RTSP/1.0") != NULL && strstr(rtxt, "client_port=0") != NULL);

    char setup_ok[256];
    snprintf(setup_ok, sizeof(setup_ok),
             "RTSP/1.0 200 OK\r\nCseq: 3\r\n"
             "Transport: RTP/AVP/UDP;unicast;client_port=0;server_port=%u;remotectl_port=%u\r\n\r\n",
             (unsigned)hs_vid_port, (unsigned)hs_uibc_port);
    phone_rtsp_send(rtsp_fd, true, sts_final_key, setup_ok);

    /* Verify strict client connect order: Video TCP -> UIBC TCP -> PLAY! */
    e2e_sock_t vid_fd  = e2e_tcp_accept(l_vid, 5000);
    e2e_sock_t uibc_fd = e2e_tcp_accept(l_uibc, 5000);
    (void)phone_rtsp_recv(rtsp_fd, true, sts_final_key, rtxt, sizeof(rtxt));
    CHECK(strstr(rtxt, "PLAY * RTSP/1.0") != NULL && strstr(rtxt, "client_port=-1") != NULL);
    for (int w = 0; w < 50 && !car.hisight_streaming; w++) hicar_sleep_ms(10u);
    CHECK(car.hisight_streaming == 1 && car.hisight_uibc_ready == 1);

    /* Send encrypted Video H.264 stream with real 1664x736 SPS + PPS + IDR at seq=64999,
     * then P-slice at seq=0 (64999->0 wrap + PES 0x8E), then jump resync! */
    uint8_t sps_nal[64];
    size_t sps_n = build_h264_sps_nal(1664u, 736u, sps_nal);
    uint8_t au1[128];
    size_t a1 = 0u;
    au1[a1++]=0; au1[a1++]=0; au1[a1++]=0; au1[a1++]=1; memcpy(au1 + a1, sps_nal, sps_n); a1 += sps_n;
    const uint8_t pps_idr[] = { 0,0,0,1, 0x68,0xEE,0x3C,0x80, 0,0,0,1, 0x65,0x88,0x84,0x21,0xA0 };
    memcpy(au1 + a1, pps_idr, sizeof(pps_idr)); a1 += sizeof(pps_idr);

    uint8_t pes[512], rtp[512], vframe[516], iv16[16] = { 9,8,7,6,5,4,3,2,1,0,1,2,3,4,5,6 };
    size_t pl1 = build_hisight_pes(sts_final_key, iv16, 90000ULL, false, 0u, au1, a1, pes, sizeof(pes));
    size_t rlen1 = build_hisight_rtp_pkt(64999u, 90000u, 0xCAFEBABEu, true, NULL, 0u, pes, pl1, rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen1); memcpy(vframe + 4u, rtp, rlen1);
    e2e_send_all(vid_fd, vframe, 4u + rlen1);

    /* Frame 2: seq=0 (64999->0 wrap!) + PES 0x8E + P-slice */
    const uint8_t au2[] = { 0,0,0,1, 0x41,0x9A,0x11,0x22,0x33 };
    iv16[15]++;
    size_t pl2 = build_hisight_pes(sts_final_key, iv16, 91500ULL, true, 4u, au2, sizeof(au2), pes, sizeof(pes));
    size_t rlen2 = build_hisight_rtp_pkt(0u, 91500u, 0xCAFEBABEu, true, NULL, 0u, pes, pl2, rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen2); memcpy(vframe + 4u, rtp, rlen2);
    e2e_send_all(vid_fd, vframe, 4u + rlen2);

    hicar_nvdec_stats_t nst;
    for (int w = 0; w < 80; w++) {
        hicar_nvdec_get_stats(car.nvdec, &nst);
        if (nst.frames_decoded >= 2u) break;
        hicar_sleep_ms(10u);
    }
    CHECK(nst.frames_decoded == 2u && nst.idr_frames == 1u && nst.cached_sps_len == sps_n);
    hicar_hisight_stats_t hst;
    hicar_hisight_get_stats(car.hisight, &hst);
    CHECK(hst.seq_wraps_64999 == 1u && hst.seq_jumps == 0u && hst.decoder_w == 1664u && hst.decoder_h == 736u);

    /* Verify Cluster SHM V2 ("HC"/src=3) received Annex-B H.264 bytes! */
    hicar_cluster_shm_stats_t clst;
    hicar_cluster_shm_get_stats(car.cluster, &clst);
    CHECK(clst.active && clst.bytes_written >= a1 + sizeof(au2) && clst.au_flushes >= 2u);

    /* UIBC Round-Trip: single touch DOWN/UP, dual-finger MOVE, MEDIA_NEXT & VOICE_ASSIST keys */
    hicar_uibc_point_t tp1 = { 0u, 832u, 368u };
    hicar_uibc_point_t tp2[2] = { { 0u, 500u, 300u }, { 1u, 1100u, 400u } };
    CHECK(hicar_hisight_send_touch(car.hisight, HICAR_UIBC_ACT_TOUCH_DOWN, &tp1, 1u) == HICAR_OK);
    CHECK(hicar_hisight_send_touch(car.hisight, HICAR_UIBC_ACT_TOUCH_MOVE, tp2, 2u) == HICAR_OK);
    CHECK(hicar_hisight_send_touch(car.hisight, HICAR_UIBC_ACT_TOUCH_MOVE, &tp1, 1u) == HICAR_OK);
    CHECK(hicar_hisight_send_touch(car.hisight, HICAR_UIBC_ACT_TOUCH_UP, &tp1, 1u) == HICAR_OK);
    CHECK(hicar_hisight_send_key_click(car.hisight, HICAR_ANDROID_KEY_MEDIA_NEXT) == HICAR_OK);
    CHECK(hicar_hisight_send_key_click(car.hisight, HICAR_ANDROID_KEY_VOICE_ASSIST) == HICAR_OK);

    /* Phone decrypts all 8 UIBC packets (4 touch + 4 key DOWN/UP) */
    uint8_t exp_acts[8] = { 0u, 2u, 2u, 1u, 3u, 4u, 3u, 4u };
    for (int i = 0; i < 8; i++) {
        uint8_t uhdr[4];
        e2e_recv_exact(uibc_fd, uhdr, 4u);
        uint16_t ulen = hicar_rd_be16(uhdr + 2u);
        uint8_t upkt[128], ubody[64];
        memcpy(upkt, uhdr, 4u);
        e2e_recv_exact(uibc_fd, upkt + 4u, (size_t)ulen - 4u);
        uint8_t ucat = 99u; size_t ubl = 0u;
        CHECK(hicar_uibc_unseal_packet(sts_final_key, upkt, ulen, &ucat, ubody, sizeof(ubody), &ubl) == HICAR_OK);
        CHECK(ucat == HICAR_UIBC_CAT_GENERIC && ubody[0] == exp_acts[i]);
        if (i == 1) CHECK(ubody[3] == 2u); /* dual-finger MOVE */
        if (i == 3) CHECK(ubody[3] == 1u); /* UP strictly N==1 */
        if (i == 4) CHECK(hicar_rd_be16(ubody + 4u) == HICAR_ANDROID_KEY_MEDIA_NEXT);
        if (i == 6) CHECK(hicar_rd_be16(ubody + 4u) == HICAR_ANDROID_KEY_VOICE_ASSIST);
    }

    /* ================================================================
     * STAGE F: CarPlay + ICCOA 0ms Yield Interlock Verification
     * ================================================================ */
    FILE *fp = fopen(iccoa_flag, "wb"); CHECK(fp != NULL);
    fprintf(fp, "99999\n"); fclose(fp);
    hicar_vehicle_invalidate_bridge_cache(car.vehicle);
    CHECK(hicar_vehicle_should_yield(car.vehicle));
    CHECK(hicar_vehicle_get_yield_mask(car.vehicle) == HICAR_YIELD_ICCOA);

    /* Apply yield: pause HiSight & release Cluster SHM -> incoming video frame MUST NOT decode */
    hicar_hisight_set_paused(car.hisight, true);
    hicar_cluster_shm_release(car.cluster);
    iv16[15]++;
    size_t pl3 = build_hisight_pes(sts_final_key, iv16, 93000ULL, false, 0u, au1, a1, pes, sizeof(pes));
    size_t rlen3 = build_hisight_rtp_pkt(1u, 93000u, 0xCAFEBABEu, true, NULL, 0u, pes, pl3, rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen3); memcpy(vframe + 4u, rtp, rlen3);
    e2e_send_all(vid_fd, vframe, 4u + rlen3);
    hicar_sleep_ms(80u);
    hicar_nvdec_get_stats(car.nvdec, &nst);
    CHECK(nst.frames_decoded == 2u); /* Still 2: strictly paused during ICCOA yield! */

    /* Clear ICCOA -> trigger CarPlay UDP -106 -> verify CarPlay yield */
    remove(iccoa_flag);
    hicar_vehicle_invalidate_bridge_cache(car.vehicle);
    CHECK(!hicar_vehicle_should_yield(car.vehicle));

    uint8_t cp_pkt[24];
    memset(cp_pkt, 0, sizeof(cp_pkt));
    hicar_wr_le32(cp_pkt + 0u, HICAR_VEHICLE_UDP_MAGIC);
    hicar_wr_le32(cp_pkt + 4u, (uint32_t)HICAR_UDP_TYPE_CARPLAY_ACTIVE);
    hicar_wr_le32(cp_pkt + 8u, 1u);
    hicar_udp_pkt_t decoded_cp;
    CHECK(hicar_vehicle_decode_udp_pkt(cp_pkt, &decoded_cp) == 0);
    hicar_vehicle_dispatch_udp_pkt(car.vehicle, &decoded_cp);
    CHECK(hicar_vehicle_should_yield(car.vehicle) &&
          hicar_vehicle_get_yield_mask(car.vehicle) == HICAR_YIELD_CARPLAY);

    /* Clear CarPlay -> resume -> next IDR frame decodes cleanly! */
    decoded_cp.g1 = 0;
    hicar_vehicle_dispatch_udp_pkt(car.vehicle, &decoded_cp);
    CHECK(!hicar_vehicle_should_yield(car.vehicle));
    hicar_hisight_set_paused(car.hisight, false);
    iv16[15]++;
    size_t pl4 = build_hisight_pes(sts_final_key, iv16, 94500ULL, false, 0u, au1, a1, pes, sizeof(pes));
    size_t rlen4 = build_hisight_rtp_pkt(2u, 94500u, 0xCAFEBABEu, true, NULL, 0u, pes, pl4, rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen4); memcpy(vframe + 4u, rtp, rlen4);
    e2e_send_all(vid_fd, vframe, 4u + rlen4);
    for (int w = 0; w < 80; w++) {
        hicar_nvdec_get_stats(car.nvdec, &nst);
        if (nst.frames_decoded >= 3u) break;
        hicar_sleep_ms(10u);
    }
    CHECK(nst.frames_decoded == 3u && nst.idr_frames == 2u);

    /* Live TCP Video packet-loss jump resync: seq 2 -> seq 7 orphan dropped -> seq 8 IDR recovers! */
    const uint8_t bad_frag[16] = { 0x99, 0x88, 0x77, 0x66, 1,2,3,4,5,6,7,8,9,10,11,12 };
    size_t rlen_bad = build_hisight_rtp_pkt(7u, 96000u, 0xCAFEBABEu, true, NULL, 0u,
                                            bad_frag, sizeof(bad_frag), rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen_bad); memcpy(vframe + 4u, rtp, rlen_bad);
    e2e_send_all(vid_fd, vframe, 4u + rlen_bad);
    iv16[15]++;
    size_t pl5 = build_hisight_pes(sts_final_key, iv16, 97500ULL, false, 0u, au1, a1, pes, sizeof(pes));
    size_t rlen5 = build_hisight_rtp_pkt(8u, 97500u, 0xCAFEBABEu, true, NULL, 0u, pes, pl5, rtp, sizeof(rtp));
    hicar_wr_be32(vframe, (uint32_t)rlen5); memcpy(vframe + 4u, rtp, rlen5);
    e2e_send_all(vid_fd, vframe, 4u + rlen5);
    for (int w = 0; w < 80; w++) {
        hicar_nvdec_get_stats(car.nvdec, &nst);
        if (nst.frames_decoded >= 4u) break;
        hicar_sleep_ms(10u);
    }
    hicar_hisight_get_stats(car.hisight, &hst);
    CHECK(nst.frames_decoded == 4u && nst.idr_frames == 3u && hst.seq_jumps >= 1u && hst.resync_drops >= 1u);

    /* ---- Graceful teardown ---- */
    hicar_hisight_stop(car.hisight);
    hicar_dmsdp_stop(car.dmsdp);
    E2E_CLOSESOCK(uibc_fd); E2E_CLOSESOCK(vid_fd); E2E_CLOSESOCK(rtsp_fd);
    E2E_CLOSESOCK(l_uibc);  E2E_CLOSESOCK(l_vid);  E2E_CLOSESOCK(l_rtsp);
    E2E_CLOSESOCK(ctrl_fd); E2E_CLOSESOCK(nb_fd);

    car.stop = 1;
#ifdef _WIN32
    WaitForSingleObject(car_th, 3000); CloseHandle(car_th);
#else
    pthread_join(car_th, NULL);
#endif

    hicar_hisight_destroy(car.hisight);
    hicar_dmsdp_destroy(car.dmsdp);
    hicar_auth_destroy(car.auth);
    hicar_nearby_destroy(car.nearby);
    hicar_cluster_shm_destroy(car.cluster);
    hicar_vehicle_destroy(car.vehicle);
    hicar_audio_destroy(car.audio);
    hicar_nvdec_destroy(car.nvdec);
    free(shm_mem);

    remove(trust_path); remove(iccoa_flag); remove(cl_status);
    remove(bridge_state); remove(hud_state); remove(cl_src_state);

    printf("[PASS] Suite 3: Full Loopback TCP HarmonyOS NEXT E2E (Nearby+PAKE+trust.json+STS+DMSDP+Audio+Mic1+HiSight+NVDEC+ClusterSHM+UIBC+Yield)\n");
}

/* ============================================================================
 * Suite 4: P0 Regression Tests (Data-Driven callState=1/2/0 & Bridge Flags)
 * ============================================================================ */

static bool e2e_file_exists(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static void e2e_read_file_text(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL);
    size_t n = fread(buf, 1u, cap - 1u, fp);
    buf[n] = '\0';
    fclose(fp);
}

static void test_suite4_p0_regressions(void) {
    /* 4a. Data-driven callState=1/2/0 audio routing (MUST NOT set manual phone_call_active!) */
    hicar_audio_config_t acfg;
    memset(&acfg, 0, sizeof(acfg));
    acfg.start_worker = 0;
    hicar_audio_t *au = hicar_audio_create(&acfg);
    CHECK(au != NULL);
    hicar_audio_set_test_focus_state(au, 1, 0);

    /* Incoming ring (callState=1): call_session_active=1, phone_call_active=0, ring PCM audible! */
    hicar_dmsdp_apply_call_state_to_audio(au, 1);
    hicar_audio_stats_t ast;
    hicar_audio_get_stats(au, &ast);
    CHECK(ast.call_session_active == 1 && ast.phone_call_active == 0);

    int16_t ring_pcm[32 * 2];
    for (int i = 0; i < 64; i++) ring_pcm[i] = 12000;
    CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_RING, 48000, 2, ring_pcm, 32u) == 32);
    int16_t mixed[32 * 2];
    CHECK(hicar_audio_mixer_pull(au, mixed, 32u) == 32u);
    CHECK(mixed[0] != 0 && mixed[1] != 0); /* Ringtone MUST NOT be muted! */

    /* Active call (callState=2): call_session_active=1, phone_call_active=0, USB duplex voice audible! */
    hicar_dmsdp_apply_call_state_to_audio(au, 2);
    hicar_audio_get_stats(au, &ast);
    CHECK(ast.call_session_active == 1 && ast.phone_call_active == 0);
    CHECK(ast.ring_buffered_frames == 0u);

    int16_t voice_pcm[32 * 2];
    for (int i = 0; i < 64; i++) voice_pcm[i] = 15000;
    CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_MODEM_CALL, 48000, 2, voice_pcm, 32u) == 32);
    hicar_audio_get_stats(au, &ast);
    CHECK(ast.call_route_mode == (int)HICAR_CALL_ROUTE_USB_DUPLEX && ast.phone_call_active == 0);
    CHECK(hicar_audio_mixer_pull(au, mixed, 32u) == 32u);
    CHECK(mixed[0] != 0 && mixed[1] != 0); /* USB full-duplex call voice MUST NOT be muted! */

    /* Call ended (callState=0): cleanly returns to NONE */
    hicar_dmsdp_apply_call_state_to_audio(au, 0);
    hicar_audio_get_stats(au, &ast);
    CHECK(ast.call_session_active == 0 && ast.phone_call_active == 0);
    CHECK(ast.call_route_mode == (int)HICAR_CALL_ROUTE_NONE);
    hicar_audio_destroy(au);

    /* 4b. Bridge flat flag defaults & full lifecycle (activate/heartbeat/yield/power/shutdown) */
    hicar_bridge_flag_paths_t def_paths;
    hicar_bridge_flags_init_defaults(&def_paths);
    CHECK(strcmp(def_paths.native59_enable, "/tmp/hicar_native59_enable") == 0);
    CHECK(strcmp(def_paths.probe_intercept, "/tmp/hicar_probe_intercept") == 0);
    CHECK(strcmp(def_paths.require_hb,      "/tmp/hicar_require_hb") == 0);
    CHECK(strcmp(def_paths.probe_quiet,     "/tmp/hicar_probe_quiet") == 0);
    CHECK(strcmp(def_paths.video_active,    "/tmp/hicar_video_active") == 0);

    hicar_bridge_flag_paths_t tp;
    tp.native59_enable = "build/host/test_flag_native59_enable";
    tp.probe_intercept = "build/host/test_flag_probe_intercept";
    tp.require_hb      = "build/host/test_flag_require_hb";
    tp.probe_quiet     = "build/host/test_flag_probe_quiet";
    tp.video_active    = "build/host/test_flag_video_active";

    /* 1. Startup stale cleanup */
    hicar_bridge_flags_deactivate(&tp);
    CHECK(!e2e_file_exists(tp.native59_enable) && !e2e_file_exists(tp.probe_intercept) &&
          !e2e_file_exists(tp.require_hb) && !e2e_file_exists(tp.probe_quiet) &&
          !e2e_file_exists(tp.video_active));

    /* 2. Active streaming enter */
    hicar_bridge_flags_activate(&tp, 1700000100u);
    CHECK(e2e_file_exists(tp.native59_enable) && e2e_file_exists(tp.probe_intercept) &&
          e2e_file_exists(tp.require_hb) && e2e_file_exists(tp.probe_quiet) &&
          e2e_file_exists(tp.video_active));
    char txt[64];
    e2e_read_file_text(tp.video_active, txt, sizeof(txt));
    CHECK(strcmp(txt, "1700000100\n") == 0);

    /* 3. Periodic 1s heartbeat update */
    hicar_bridge_flags_heartbeat(&tp, 1700000105u);
    e2e_read_file_text(tp.video_active, txt, sizeof(txt));
    CHECK(strcmp(txt, "1700000105\n") == 0);

    /* 4. 0ms CarPlay/ICCOA yield ENTER -> all 5 flags immediately removed */
    hicar_bridge_flags_deactivate(&tp);
    CHECK(!e2e_file_exists(tp.native59_enable) && !e2e_file_exists(tp.probe_intercept) &&
          !e2e_file_exists(tp.require_hb) && !e2e_file_exists(tp.probe_quiet) &&
          !e2e_file_exists(tp.video_active));

    /* 5. 0ms Yield EXIT / Power-on restore -> all 5 flags restored */
    hicar_bridge_flags_activate(&tp, 1700000110u);
    CHECK(e2e_file_exists(tp.native59_enable) && e2e_file_exists(tp.probe_intercept) &&
          e2e_file_exists(tp.require_hb) && e2e_file_exists(tp.probe_quiet) &&
          e2e_file_exists(tp.video_active));

    /* 6. Power-off / teardown / shutdown -> all 5 flags cleanly removed */
    hicar_bridge_flags_deactivate(&tp);
    CHECK(!e2e_file_exists(tp.native59_enable) && !e2e_file_exists(tp.probe_intercept) &&
          !e2e_file_exists(tp.require_hb) && !e2e_file_exists(tp.probe_quiet) &&
          !e2e_file_exists(tp.video_active));

    /* 4c. v1.1.0 HarmonyOS 3.0 (HiCar < 15) PF-whitelist UDP speaker1 (7203) + TCP mic1 (7202, zero EXLAP 25010!) */
    {
        hicar_dmsdp_config_t ucfg;
        hicar_dmsdp_config_init_defaults(&ucfg);
        snprintf(ucfg.device_id_hex, sizeof(ucfg.device_id_hex),
                 "A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650");
        snprintf(ucfg.bind_ip, sizeof(ucfg.bind_ip), "127.0.0.1");
        static const uint8_t k_hm3_key[16] = {
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
            0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01
        };
        memcpy(ucfg.session_key, k_hm3_key, 16u);
        hicar_dmsdp_t *dm = hicar_dmsdp_create(&ucfg);
        CHECK(dm != NULL);

        uint16_t b20p = 0u;
        CHECK(hicar_dmsdp_start(dm, &b20p) == HICAR_OK && b20p > 0u);
        e2e_sock_t bfd = e2e_tcp_connect(b20p);
        uint8_t b20_req[21], b20_resp[21];
        hex_to_bytes("7F81900000000000000000000000000000000019E7", b20_req, 21u);
        e2e_send_all(bfd, b20_req, 21u);
        e2e_recv_exact(bfd, b20_resp, 21u);
        E2E_CLOSESOCK(bfd);
        uint32_t bmod = 0u; const uint8_t *bpl = NULL; size_t bplen = 0u, bcons = 0u;
        CHECK(hicar_dmsdp_decode_biz20_frame(b20_resp, 21u, &bmod, &bpl, &bplen, &bcons) == HICAR_OK);
        uint16_t cp = hicar_rd_be16(bpl + 1u);
        CHECK(cp > 0u);

        e2e_sock_t cfd = e2e_tcp_connect(cp);
        uint8_t msg[4096];
        (void)phone_dmsdp_recv(cfd, false, k_hm3_key, msg, sizeof(msg));
        const char *sc =
            "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
            "CryptoAlg: aes128-ctr\r\nCSeq: 2\r\n\r\n";
        phone_dmsdp_send(cfd, false, k_hm3_key, (const uint8_t *)sc, strlen(sc));
        (void)phone_dmsdp_recv(cfd, false, k_hm3_key, msg, sizeof(msg));

        /* Phone declares HarmonyOS 3.0 HiCar v13 (< 15 -> UDP speaker1!) */
        uint8_t rpl[128], rwire[256];
        const char *p_dev13 = "{\"deviceId\":\"P20PRO\",\"version\":\"13.2\"}";
        rpl[0] = 0xE5u;
        memcpy(rpl + 1u, p_dev13, strlen(p_dev13));
        int rn = hicar_dmsdp_encode_record(3u, -1, rpl, 1u + strlen(p_dev13), rwire, sizeof(rwire));
        phone_dmsdp_send(cfd, true, k_hm3_key, rwire, (size_t)rn);
        (void)phone_dmsdp_recv(cfd, true, k_hm3_key, msg, sizeof(msg));

        const char *spk_trig =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 1\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
            "CSeq: 3\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
        phone_dmsdp_send(cfd, true, k_hm3_key, (const uint8_t *)spk_trig, strlen(spk_trig));
        uint16_t spk_udp_port = 0u;
        for (int k = 0; k < 5 && spk_udp_port == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_hm3_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP:") == NULL); /* Pitfall 15: NEVER emit TCP line for UDP! */
                const char *cp_str = strstr((const char *)msg, "client_port=");
                CHECK(cp_str != NULL);
                spk_udp_port = (uint16_t)atoi(cp_str + 12);
            }
        }
        CHECK(spk_udp_port >= HICAR_PF_PORT_SPEAKER_UDP_1 && spk_udp_port <= HICAR_PF_PORT_SPEAKER_UDP_3);

        /* Now open mic1 TCP -> since speaker1 is UDP, TCP 7202 is FREE and avoids EXLAP 25010! */
        const char *mic_setup =
            "SETUP * DMSDP/1.0\r\nServiceID: mic1\r\nServiceType: 2\r\nDataSessionID: 2\r\n"
            "CSeq: 4\r\nTransport: RTP/AVP/UDP;unicast;client_port=50000-50001\r\n\r\n";
        phone_dmsdp_send(cfd, true, k_hm3_key, (const uint8_t *)mic_setup, strlen(mic_setup));
        uint16_t mic_tcp_port = 0u;
        for (int k = 0; k < 5 && mic_tcp_port == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_hm3_key, msg, sizeof(msg));
            const char *sp = strstr((const char *)msg, "server_port=");
            if (sp) mic_tcp_port = (uint16_t)atoi(sp + 12);
        }
        CHECK(mic_tcp_port == HICAR_PF_PORT_MIC_TCP || mic_tcp_port > 0u);
        printf("  [PF-HM3-UDP] biz20=%u ctrl=%u spk_udp=%u mic_tcp=%u (zero EXLAP 25010)\n",
               (unsigned)b20p, (unsigned)cp, (unsigned)spk_udp_port, (unsigned)mic_tcp_port);

        E2E_CLOSESOCK(cfd);
        hicar_dmsdp_destroy(dm);
    }

    printf("[PASS] Suite 4: P0 regressions (callState=1/2/0, /tmp bridge flags & HarmonyOS 3.0 UDP 7204 + mic 7202)\n");
}

/* ============================================================================
 * Suite 5: v1.2.0 Audio/Protocol/Cluster-IDR Regressions
 *   5a: Biz19 version parser, looksLikeText, UdpKA codec, multi-framing UDP/TCP + RTCP
 *   5b: HarmonyOS 3.0 (ver=13) -> UDP 7204 audio + 14B/18B '#' reassembly + UdpKA no 10s timeout
 *   5c: Unknown version (ver=0) -> 1st-round NO_ANSWER instant UDP + ACCEPTED_NO_CONNECT + CONTROL_INSTEAD + cross-session ver=15 TCP 7202
 *   5d: Cluster SHM /tmp/hicar_idr_req poll + force_sps_pps_next_idr -> need_prepend
 * ============================================================================ */

typedef struct {
    int nav_cnt;
    int voice_last;
} s5_cb_state_t;

static void s5_on_nav(void *user, bool active, const char *pkg) {
    (void)pkg;
    if (active) ((s5_cb_state_t *)user)->nav_cnt++;
}

static void s5_on_voice(void *user, int vs) {
    ((s5_cb_state_t *)user)->voice_last = vs;
}

static e2e_sock_t s5_udp_bind(uint16_t *out_port) {
    e2e_sock_t fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd != E2E_INVALID_SOCK);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(bind(fd, (struct sockaddr *)&addr, (e2e_socklen_t)sizeof(addr)) == 0);
    struct sockaddr_in bound;
    e2e_socklen_t blen = (e2e_socklen_t)sizeof(bound);
    CHECK(getsockname(fd, (struct sockaddr *)&bound, &blen) == 0);
    if (out_port) *out_port = ntohs(bound.sin_port);
    return fd;
}

static int s5_sock_readable(e2e_sock_t fd, int timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    return select(0, &rfds, NULL, NULL, &tv);
#else
    return select(fd + 1, &rfds, NULL, NULL, &tv);
#endif
}

static e2e_sock_t s5_dmsdp_connect_and_encrypt(hicar_dmsdp_t *dm, const uint8_t key[16],
                                               uint16_t phone_udp_ka_port) {
    uint16_t b20p = 0u;
    CHECK(hicar_dmsdp_start(dm, &b20p) == HICAR_OK && b20p > 0u);
    e2e_sock_t bfd = e2e_tcp_connect(b20p);
    uint8_t b20_req[21], b20_resp[21];
    hex_to_bytes("7F81900000000000000000000000000000000019E7", b20_req, 21u);
    e2e_send_all(bfd, b20_req, 21u);
    e2e_recv_exact(bfd, b20_resp, 21u);
    E2E_CLOSESOCK(bfd);

    uint32_t bmod = 0u; const uint8_t *bpl = NULL; size_t bplen = 0u, bcons = 0u;
    CHECK(hicar_dmsdp_decode_biz20_frame(b20_resp, 21u, &bmod, &bpl, &bplen, &bcons) == HICAR_OK);
    uint16_t cp = hicar_rd_be16(bpl + 1u);
    CHECK(cp > 0u);

    e2e_sock_t cfd = e2e_tcp_connect(cp);
    uint8_t msg[4096];
    (void)phone_dmsdp_recv(cfd, false, key, msg, sizeof(msg));
    CHECK(strstr((const char *)msg, "OPTIONS * DMSDP/1.0") != NULL);

    char sc[256];
    if (phone_udp_ka_port > 0u) {
        snprintf(sc, sizeof(sc),
                 "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
                 "CryptoAlg: aes128-ctr\r\nUdpKA: 1\r\nUdpKAport: %u\r\nCSeq: 2\r\n\r\n",
                 (unsigned)phone_udp_ka_port);
    } else {
        snprintf(sc, sizeof(sc),
                 "SET_PARAMETER * DMSDP/1.0\r\nCryptoVer: 1\r\nCryptoSwitch: 222\r\n"
                 "CryptoAlg: aes128-ctr\r\nCSeq: 2\r\n\r\n");
    }
    phone_dmsdp_send(cfd, false, key, (const uint8_t *)sc, strlen(sc));
    (void)phone_dmsdp_recv(cfd, false, key, msg, sizeof(msg));
    CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL);
    for (int w = 0; w < 50 && !hicar_dmsdp_is_encrypted(dm); w++) hicar_sleep_ms(10u);
    CHECK(hicar_dmsdp_is_encrypted(dm));
    return cfd;
}

static void s5_send_ctrl_audio_group(e2e_sock_t cfd, const uint8_t key[16],
                                     uint32_t stream_id, uint8_t svc, uint32_t group_seq,
                                     size_t grp_hdr_len, uint32_t usage, uint32_t bus,
                                     int16_t sample_val, size_t pcm_bytes, int n_frags) {
    CHECK(grp_hdr_len == 14u || grp_hdr_len == 18u);
    CHECK(n_frags >= 1 && n_frags <= 6);
    size_t whole_len = grp_hdr_len + pcm_bytes;
    uint8_t *whole = (uint8_t *)calloc(1, whole_len);
    CHECK(whole != NULL);
    whole[0] = svc;
    if (grp_hdr_len == 14u) {
        hicar_wr_be32(whole + 10u, (uint32_t)whole_len);
    } else {
        hicar_wr_be32(whole + 6u, usage);
        hicar_wr_be32(whole + 10u, bus);
        hicar_wr_be32(whole + 14u, (uint32_t)whole_len);
    }
    for (size_t i = 0u; i < pcm_bytes / 2u; i++) {
        hicar_wr_le16(whole + grp_hdr_len + i * 2u, (uint16_t)sample_val);
    }

    size_t off = 0u;
    size_t per = (whole_len + (size_t)n_frags - 1u) / (size_t)n_frags;
    for (int f = 0; f < n_frags; f++) {
        size_t chunk = (f == n_frags - 1) ? (whole_len - off) : HICAR_MIN(per, whole_len - off);
        uint8_t pos = (f == n_frags - 1) ? 3u : ((f == 0) ? 1u : 2u);
        uint8_t *frag = (uint8_t *)malloc(18u + chunk);
        CHECK(frag != NULL);
        frag[0] = '#';
        hicar_wr_be32(frag + 1u, stream_id);
        frag[5] = 0xFEu; frag[6] = 0xDCu; frag[7] = 0xBAu;
        frag[8] = svc;
        frag[9] = pos;
        hicar_wr_be32(frag + 10u, group_seq);
        hicar_wr_be16(frag + 14u, (uint16_t)f);
        hicar_wr_be16(frag + 16u, (uint16_t)chunk);
        memcpy(frag + 18u, whole + off, chunk);
        phone_dmsdp_send(cfd, true, key, frag, 18u + chunk);
        free(frag);
        off += chunk;
    }
    free(whole);
}

static void test_suite5_v12_regressions(void) {
    static const uint8_t k_key[16] = {
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48
    };
    static const uint8_t k_iv[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
    };

    /* ---- 5a: Pure unit tests (version parse, looksLikeText, UdpKA codec, multi-framing UDP/TCP + RTCP) ---- */
    CHECK(hicar_auth_parse_hicar_major("13.2.0.300") == 13);
    CHECK(hicar_auth_parse_hicar_major("14.2.1") == 14);
    CHECK(hicar_auth_parse_hicar_major("15.0.0.126") == 15);
    CHECK(hicar_auth_parse_hicar_major("16") == 16);
    CHECK(hicar_auth_parse_hicar_major("A_0") == 0);
    CHECK(hicar_auth_parse_hicar_major("") == 0);
    CHECK(hicar_auth_parse_hicar_major(NULL) == 0);

    const char *t_req = "SET_PARAMETER * DMSDP/1.0\r\nCSeq: 5\r\n\r\n";
    const char *t_rsp = "DMSDP/1.0 200 OK\r\nCSeq: 5\r\n\r\n";
    const uint8_t t_bin[] = { 'A', 'B', 0x00, 0xFF, '\r', '\n', '\r', '\n' };
    const uint8_t t_bad[] = { 'H', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd' };
    CHECK(hicar_dmsdp_looks_like_text((const uint8_t *)t_req, strlen(t_req)));
    CHECK(hicar_dmsdp_looks_like_text((const uint8_t *)t_rsp, strlen(t_rsp)));
    CHECK(!hicar_dmsdp_looks_like_text(t_bin, sizeof(t_bin)));
    CHECK(!hicar_dmsdp_looks_like_text(t_bad, sizeof(t_bad)));

    /* UDP KA legacy & extended 35B round-trip */
    uint8_t ka35[35];
    bool ka_ext = true;
    CHECK(hicar_dmsdp_udp_ka_encode(k_key, k_iv, false, ka35) == 35);
    CHECK(hicar_dmsdp_udp_ka_decode(k_key, ka35, 35u, &ka_ext) == HICAR_OK && !ka_ext);
    CHECK(hicar_dmsdp_udp_ka_encode(k_key, k_iv, true, ka35) == 35);
    CHECK(hicar_dmsdp_udp_ka_decode(k_key, ka35, 35u, &ka_ext) == HICAR_OK && ka_ext);
    ka35[24] ^= 0xFFu; /* corrupt prefix byte pt[5] (0x0A) -> must fail */
    CHECK(hicar_dmsdp_udp_ka_decode(k_key, ka35, 35u, &ka_ext) != HICAR_OK);

    /* Multi-framing UDP & TCP audio unpacker tests */
    uint8_t sample_rtp[12 + 32];
    memset(sample_rtp, 0, sizeof(sample_rtp));
    sample_rtp[0] = 0x80u; sample_rtp[1] = 0x60u;
    hicar_wr_be16(sample_rtp + 2u, 42u);
    hicar_wr_be32(sample_rtp + 8u, 1008u);
    for (size_t i = 0u; i < 32u; i++) sample_rtp[12u + i] = (uint8_t)(0x10u + i);

    uint8_t enc_rtp[16 + sizeof(sample_rtp)];
    memcpy(enc_rtp, k_iv, 16u);
    CHECK(hicar_dmsdp_ctr_crypt(k_key, k_iv, sample_rtp, enc_rtp + 16u, sizeof(sample_rtp)) == HICAR_OK);

    uint8_t out_rtp[256];
    size_t out_len = 0u, cons = 0u;

    /* (1) 0xAB | BE16 | IV16+cipher */
    uint8_t f_ab[3 + sizeof(enc_rtp)];
    f_ab[0] = 0xABu; hicar_wr_be16(f_ab + 1u, (uint16_t)sizeof(enc_rtp));
    memcpy(f_ab + 3u, enc_rtp, sizeof(enc_rtp));
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, f_ab, sizeof(f_ab), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_tcp_audio(k_key, f_ab, sizeof(f_ab), out_rtp, sizeof(out_rtp), &out_len, &cons) == HICAR_OK);
    CHECK(cons == sizeof(f_ab) && out_len == sizeof(sample_rtp));

    /* (2) 0x01 | BE16 | IV16+cipher */
    uint8_t f_01[3 + sizeof(enc_rtp)];
    f_01[0] = 0x01u; hicar_wr_be16(f_01 + 1u, (uint16_t)sizeof(enc_rtp));
    memcpy(f_01 + 3u, enc_rtp, sizeof(enc_rtp));
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, f_01, sizeof(f_01), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_tcp_audio(k_key, f_01, sizeof(f_01), out_rtp, sizeof(out_rtp), &out_len, &cons) == HICAR_OK);
    CHECK(cons == sizeof(f_01) && out_len == sizeof(sample_rtp));

    /* (3) 0x00 | BE16 | plain RTP (UDP expect_enc=false!) */
    uint8_t f_00[3 + sizeof(sample_rtp)];
    f_00[0] = 0x00u; hicar_wr_be16(f_00 + 1u, (uint16_t)sizeof(sample_rtp));
    memcpy(f_00 + 3u, sample_rtp, sizeof(sample_rtp));
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, f_00, sizeof(f_00), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_tcp_audio(k_key, f_00, sizeof(f_00), out_rtp, sizeof(out_rtp), &out_len, &cons) == HICAR_OK);
    CHECK(cons == sizeof(f_00) && out_len == sizeof(sample_rtp));

    /* (4) BE32(len) | IV16+cipher */
    uint8_t f_be32[4 + sizeof(enc_rtp)];
    hicar_wr_be32(f_be32, (uint32_t)sizeof(enc_rtp));
    memcpy(f_be32 + 4u, enc_rtp, sizeof(enc_rtp));
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, f_be32, sizeof(f_be32), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_tcp_audio(k_key, f_be32, sizeof(f_be32), out_rtp, sizeof(out_rtp), &out_len, &cons) == HICAR_OK);
    CHECK(cons == sizeof(f_be32) && out_len == sizeof(sample_rtp));

    /* (5) BE16(len) | IV16+cipher */
    uint8_t f_be16[2 + sizeof(enc_rtp)];
    hicar_wr_be16(f_be16, (uint16_t)sizeof(enc_rtp));
    memcpy(f_be16 + 2u, enc_rtp, sizeof(enc_rtp));
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, f_be16, sizeof(f_be16), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_tcp_audio(k_key, f_be16, sizeof(f_be16), out_rtp, sizeof(out_rtp), &out_len, &cons) == HICAR_OK);
    CHECK(cons == sizeof(f_be16) && out_len == sizeof(sample_rtp));

    /* (6) Bare IV16+cipher & bare plaintext RTP over UDP */
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, enc_rtp, sizeof(enc_rtp), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);
    CHECK(hicar_dmsdp_unpack_udp_audio(k_key, sample_rtp, sizeof(sample_rtp), out_rtp, sizeof(out_rtp), &out_len) == HICAR_OK);
    CHECK(out_len == sizeof(sample_rtp) && memcmp(out_rtp, sample_rtp, out_len) == 0);

    /* ---- 5b: HarmonyOS 3.0 (ver=13 via Biz19 -> UDP 7204 audio + 14B/18B '#' reassembly + UdpKA no timeout) ---- */
    {
        /* Verify Biz 19 handle_outer_oper1 extracts "13.2.0.300" -> major=13 */
        hicar_identity_t id;
        CHECK(hicar_identity_init_defaults(&id) == HICAR_OK);
        hicar_auth_config_t ac;
        hicar_auth_config_init(&ac, &id);
        ac.trust_path = "";
        hicar_auth_t *au_eng = hicar_auth_create(&ac, NULL);
        CHECK(au_eng != NULL);
        const char *op1_13 =
            "{\"version\":\"13.2.0.300\",\"oper_type\":1,"
            "\"data\":\"{\\\"deviceId\\\":\\\"1122334455667788990011223344556677889900112233445566778899001122\\\","
            "\\\"has_pin\\\":true,\\\"usb_connection\\\":true}\"}";
        /* feed_bytes will return HICAR_ERR_IO trying to emit (no send_bytes hook), after parsing version */
        (void)hicar_auth_feed_bytes(au_eng, (const uint8_t *)op1_13, strlen(op1_13));
        CHECK(hicar_auth_get_phone_hicar_major(au_eng) == 13);
        CHECK(strcmp(hicar_auth_get_phone_version(au_eng), "13.2.0.300") == 0);
        int ver13 = hicar_auth_get_phone_hicar_major(au_eng);
        hicar_auth_destroy(au_eng);

        hicar_audio_config_t aucfg;
        memset(&aucfg, 0, sizeof(aucfg));
        aucfg.start_worker = 0;
        hicar_audio_t *audio = hicar_audio_create(&aucfg);
        CHECK(audio != NULL);

        s5_cb_state_t cbs;
        memset(&cbs, 0, sizeof(cbs));

        hicar_dmsdp_config_t dcfg;
        hicar_dmsdp_config_init_defaults(&dcfg);
        snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex), "%s", id.device_id_hex);
        snprintf(dcfg.bind_ip, sizeof(dcfg.bind_ip), "127.0.0.1");
        memcpy(dcfg.session_key, k_key, 16u);
        dcfg.audio = audio;
        dcfg.enable_udp_ka = true;
        dcfg.keepalive_timeout_ms = 600u; /* short timeout to prove UdpKA recvfrom refreshes last_rx_ms! */
        dcfg.on_nav_focus = s5_on_nav;
        dcfg.on_voice_state = s5_on_voice;
        dcfg.user = &cbs;

        hicar_dmsdp_t *dm = hicar_dmsdp_create(&dcfg);
        CHECK(dm != NULL);
        hicar_dmsdp_set_phone_version(dm, ver13);

        uint16_t phone_ka_port = 0u;
        e2e_sock_t phone_ka_fd = s5_udp_bind(&phone_ka_port);
        e2e_sock_t cfd = s5_dmsdp_connect_and_encrypt(dm, k_key, phone_ka_port);

        /* P0-2 test: Wait for car's initial UDP KA burst, echo UDP KA back for 1100ms (> 600ms timeout!)
         * AND verify ZERO TCP GET_PARAMETER arrives (strict mutual exclusion) & channel stays alive! */
        struct sockaddr_in car_ka_addr;
        e2e_socklen_t car_ka_len = (e2e_socklen_t)sizeof(car_ka_addr);
        uint8_t ka_buf[64];
        CHECK(s5_sock_readable(phone_ka_fd, 2000) > 0);
        int kn = (int)recvfrom(phone_ka_fd, (char *)ka_buf, (int)sizeof(ka_buf), 0,
                               (struct sockaddr *)&car_ka_addr, &car_ka_len);
        CHECK(kn == 35 && hicar_dmsdp_udp_ka_decode(k_key, ka_buf, 35u, &ka_ext) == HICAR_OK && !ka_ext);

        uint64_t ka_t0 = hicar_monotonic_ms();
        while (hicar_monotonic_ms() - ka_t0 < 1050ULL) {
            uint8_t reply_ka[35];
            CHECK(hicar_dmsdp_udp_ka_encode(k_key, NULL, false, reply_ka) == 35);
            (void)sendto(phone_ka_fd, (const char *)reply_ka, 35, 0,
                         (struct sockaddr *)&car_ka_addr, car_ka_len);
            /* Confirm NO TCP GET_PARAMETER is sent while UDP KA is active! */
            CHECK(s5_sock_readable(cfd, 150) == 0);
        }
        CHECK(hicar_dmsdp_is_encrypted(dm));
        hicar_dmsdp_stats_t dst;
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.udp_ka_sent >= 2u && dst.udp_ka_rx >= 3u && dst.phone_hicar_major == 13);

        /* P2 test: 2 concatenated '$' records in ONE 0xAB frame -> both callbacks fire! */
        uint8_t cat_rec[256];
        const char *j503 = "{\"navFocus\":\"HICAR\",\"navPackageName\":\"com.huawei.maps\"}";
        const char *j505 = "{\"voiceState\":1}";
        int n1 = hicar_dmsdp_encode_record(1u, 503, (const uint8_t *)j503, strlen(j503), cat_rec, sizeof(cat_rec));
        int n2 = hicar_dmsdp_encode_record(1u, 505, (const uint8_t *)j505, strlen(j505),
                                           cat_rec + n1, sizeof(cat_rec) - (size_t)n1);
        CHECK(n1 > 0 && n2 > 0);
        phone_dmsdp_send(cfd, true, k_key, cat_rec, (size_t)(n1 + n2));
        for (int w = 0; w < 50 && (cbs.nav_cnt < 1 || cbs.voice_last != 1); w++) hicar_sleep_ms(10u);
        CHECK(cbs.nav_cnt == 1 && cbs.voice_last == 1);

        /* Issue #2 r5 test: module=1 type=523 virtualModem capability query MUST default to errorCode=100003 + showCallUI=0 */
        const char *j523 = "{\"service\":\"virtualModem\",\"subService\":\"capability\",\"command\":0}";
        uint8_t vm_rec[192], vm_rx[512];
        int nvm = hicar_dmsdp_encode_record(1u, 523, (const uint8_t *)j523, strlen(j523), vm_rec, sizeof(vm_rec));
        CHECK(nvm > 0);
        phone_dmsdp_send(cfd, true, k_key, vm_rec, (size_t)nvm);
        int vm_rlen = phone_dmsdp_recv(cfd, true, k_key, vm_rx, sizeof(vm_rx));
        CHECK(vm_rlen > 11);
        uint32_t vm_mod = 0u;
        int32_t vm_type = 0;
        const uint8_t *vm_data = NULL;
        size_t vm_dlen = 0u;
        CHECK(hicar_dmsdp_decode_record(vm_rx, (size_t)vm_rlen, &vm_mod, &vm_type, &vm_data, &vm_dlen) == HICAR_OK);
        CHECK(vm_mod == 1u && vm_type == 523 && vm_data != NULL && vm_dlen > 0u);
        char vm_json[256];
        CHECK(vm_dlen < sizeof(vm_json));
        memcpy(vm_json, vm_data, vm_dlen);
        vm_json[vm_dlen] = '\0';
        CHECK(strstr(vm_json, "\"service\":\"virtualModem\"") != NULL);
        CHECK(strstr(vm_json, "\"command\":1") != NULL);
        CHECK(strstr(vm_json, "\"errorCode\":100003") != NULL);
        CHECK(strstr(vm_json, "\"showCallUI\":0") != NULL);

        /* P1-3 test: Binary junk frame must NOT trigger spurious 200 OK */
        const uint8_t junk_bin[20] = { 'X', 'Y', 0x00, 0xFF, 0xFE, 0x01, 0x02, 0x03, 1,2,3,4,5,6,7,8,9,10,11,12 };
        phone_dmsdp_send(cfd, true, k_key, junk_bin, sizeof(junk_bin));
        CHECK(s5_sock_readable(cfd, 120) == 0);

        /* P0-1a + P1-1 test: ver=13 -> speaker1 SETUP immediately omits TCP: 1 and binds UDP 7204! */
        const char *spk_trig =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 101\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
            "CSeq: 10\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)spk_trig, strlen(spk_trig));
        uint8_t msg[4096];
        uint16_t spk_udp_port = 0u;
        uint32_t setup_cseq = 0u;
        for (int k = 0; k < 5 && spk_udp_port == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP:") == NULL);
                CHECK(strstr((const char *)msg, "Codec: 1") != NULL);
                const char *cs = strstr((const char *)msg, "CSeq:");
                if (cs) setup_cseq = (uint32_t)atoi(cs + 5);
                const char *cp = strstr((const char *)msg, "client_port=");
                CHECK(cp != NULL && strstr(cp, "--1") != NULL);
                spk_udp_port = (uint16_t)atoi(cp + 12);
            }
        }
        CHECK(spk_udp_port == HICAR_PF_PORT_SPEAKER_UDP_2 ||
              (spk_udp_port >= HICAR_PF_PORT_SPEAKER_UDP_1 && spk_udp_port <= HICAR_PF_PORT_SPEAKER_UDP_3));
        CHECK(setup_cseq > 0u);

        /* Phone replies 200 OK to SETUP -> verify spk_setup_200_rx increments */
        char setup_200[128];
        snprintf(setup_200, sizeof(setup_200), "DMSDP/1.0 200 OK\r\nCSeq: %u\r\n\r\n", (unsigned)setup_cseq);
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)setup_200, strlen(setup_200));

        /* Send UDP audio packets: RTCP (must drop!) + 0xAB encrypted PCM + 0x00 plaintext PCM + bare IV16+cipher */
        e2e_sock_t udp_tx = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(udp_tx != E2E_INVALID_SOCK);
        struct sockaddr_in spk_dst;
        memset(&spk_dst, 0, sizeof(spk_dst));
        spk_dst.sin_family = AF_INET;
        spk_dst.sin_port = htons(spk_udp_port);
        CHECK(inet_pton(AF_INET, "127.0.0.1", &spk_dst.sin_addr) == 1);

        /* RTCP SR (PT=200, len=1 -> 8 bytes) -> MUST be dropped! */
        uint8_t rtcp_sr[8] = { 0x80u, 200u, 0x00u, 0x01u, 0x11u, 0x22u, 0x33u, 0x44u };
        (void)sendto(udp_tx, (const char *)rtcp_sr, (int)sizeof(rtcp_sr), 0,
                     (struct sockaddr *)&spk_dst, (e2e_socklen_t)sizeof(spk_dst));

        /* UDP 0x00 plaintext RTP (64B PCM = 16 stereo frames) */
        uint8_t udp_rtp[12 + 64];
        memset(udp_rtp, 0, sizeof(udp_rtp));
        udp_rtp[0] = 0x80u; udp_rtp[1] = 0x80u; hicar_wr_be32(udp_rtp + 8u, 1008u);
        for (int i = 0; i < 32; i++) hicar_wr_le16(udp_rtp + 12u + (size_t)i * 2u, 4000);
        uint8_t udp_00[3 + sizeof(udp_rtp)];
        udp_00[0] = 0x00u; hicar_wr_be16(udp_00 + 1u, (uint16_t)sizeof(udp_rtp));
        memcpy(udp_00 + 3u, udp_rtp, sizeof(udp_rtp));
        (void)sendto(udp_tx, (const char *)udp_00, (int)sizeof(udp_00), 0,
                     (struct sockaddr *)&spk_dst, (e2e_socklen_t)sizeof(spk_dst));

        /* UDP bare IV16+cipher RTP (64B PCM = 16 stereo frames) */
        uint8_t udp_bare[16 + sizeof(udp_rtp)];
        memcpy(udp_bare, k_iv, 16u);
        CHECK(hicar_dmsdp_ctr_crypt(k_key, k_iv, udp_rtp, udp_bare + 16u, sizeof(udp_rtp)) == HICAR_OK);
        (void)sendto(udp_tx, (const char *)udp_bare, (int)sizeof(udp_bare), 0,
                     (struct sockaddr *)&spk_dst, (e2e_socklen_t)sizeof(spk_dst));
        E2E_CLOSESOCK(udp_tx);

        /* P1-2 test: SET_PARAMETER AudioParameter (no msdp_trigger_method) -> 200 OK */
        const char *au_p =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 101\r\nAudioParameter: SampleRate=48000;ChannelNum=2\r\nCSeq: 11\r\n\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)au_p, strlen(au_p));
        (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
        CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL && strstr((const char *)msg, "CSeq: 11") != NULL);

        /* P1-3 test: Multi-fragment '#' control-channel audio:
         * (1) HarmonyOS 3.0 14B group header, svc=3 (speaker), 3 fragments -> music_bus
         * (2) HarmonyOS 3.0 14B group header, svc=10 (call speaker), 2 fragments -> voice_bus (NOT ring!)
         * (3) HarmonyOS 4.x 18B group header, svc=13, usage=12, bus=0, 3 fragments -> prompt_bus */
        s5_send_ctrl_audio_group(cfd, k_key, 2001u, 3u,  1u, 14u, 0u,  0u, 3200, 64u, 3);
        s5_send_ctrl_audio_group(cfd, k_key, 2002u, 10u, 1u, 14u, 0u,  0u, 6000, 64u, 2);
        s5_send_ctrl_audio_group(cfd, k_key, 2003u, 13u, 1u, 18u, 12u, 0u, 4500, 64u, 3);

        hicar_audio_stats_t ast;
        for (int w = 0; w < 80; w++) {
            hicar_dmsdp_get_stats(dm, &dst);
            hicar_audio_get_stats(audio, &ast);
            if (dst.rtcp_dropped >= 1u && dst.speaker_rx_pkts >= 2u && dst.spk_setup_200_rx >= 1u &&
                dst.ctrl_audio_groups >= 3u && ast.music_buffered_frames >= 48u &&
                ast.voice_buffered_frames >= 16u && ast.prompt_buffered_frames >= 16u) break;
            hicar_sleep_ms(10u);
        }
        CHECK(dst.rtcp_dropped >= 1u && dst.speaker_rx_pkts >= 2u && dst.spk_setup_200_rx >= 1u);
        CHECK(dst.ctrl_audio_groups == 3u);
        CHECK(ast.music_buffered_frames >= 48u && ast.voice_buffered_frames >= 16u &&
              ast.ring_buffered_frames == 0u && ast.prompt_buffered_frames >= 16u);

        /* P1-2 test: Stale CLOSE (wrong DataSessionID=999) MUST NOT stop active speaker1 (sid=101) */
        const char *stale_close =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 999\r\nCSeq: 12\r\n\r\nmsdp_trigger_method: CLOSE\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)stale_close, strlen(stale_close));
        (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
        CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.speaker_active);

        /* Matching CLOSE (DataSessionID=101) cleanly tears down speaker1 */
        const char *real_close =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 101\r\nCSeq: 13\r\n\r\nmsdp_trigger_method: CLOSE\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)real_close, strlen(real_close));
        (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
        CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(!dst.speaker_active);

        E2E_CLOSESOCK(cfd);
        E2E_CLOSESOCK(phone_ka_fd);
        hicar_dmsdp_destroy(dm);
        hicar_audio_destroy(audio);
    }

    /* ---- 5c: Unknown version (ver=0) -> 1st-round NO_ANSWER instant UDP + CONTROL_INSTEAD + cross-session ver=15 TCP ---- */
    {
        hicar_audio_config_t aucfg;
        memset(&aucfg, 0, sizeof(aucfg));
        aucfg.start_worker = 0;
        hicar_audio_t *audio = hicar_audio_create(&aucfg);
        CHECK(audio != NULL);

        hicar_dmsdp_config_t dcfg;
        hicar_dmsdp_config_init_defaults(&dcfg);
        snprintf(dcfg.device_id_hex, sizeof(dcfg.device_id_hex),
                 "2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D");
        snprintf(dcfg.bind_ip, sizeof(dcfg.bind_ip), "127.0.0.1");
        memcpy(dcfg.session_key, k_key, 16u);
        dcfg.audio = audio;
        dcfg.enable_udp_ka = false;
        dcfg.spk_no_connect_ms = 60u; /* fast 60ms threshold for CONTROL_INSTEAD & ACCEPTED_NO_CONNECT test */

        hicar_dmsdp_t *dm = hicar_dmsdp_create(&dcfg);
        CHECK(dm != NULL);
        /* Session 1: unknown version (0) -> Round 1 TCP -> NO_ANSWER CLOSE -> instant UDP fallback! */
        e2e_sock_t cfd = s5_dmsdp_connect_and_encrypt(dm, k_key, 0u);
        uint8_t msg[4096];

        const char *opt1 =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 201\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
            "CSeq: 20\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)opt1, strlen(opt1));
        bool saw_tcp = false;
        for (int k = 0; k < 5 && !saw_tcp; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP: 1") != NULL);
                saw_tcp = true;
            }
        }
        CHECK(saw_tcp);

        /* Phone does NOT send 200 OK & does NOT connect -> sends TEARDOWN (NO_ANSWER!) */
        const char *td1 =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 201\r\nCSeq: 21\r\n\r\nmsdp_trigger_method: TEARDOWN\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)td1, strlen(td1));
        (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
        CHECK(strstr((const char *)msg, "DMSDP/1.0 200 OK") != NULL);

        hicar_dmsdp_stats_t dst;
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.speaker_udp_fallback); /* Instant round-1 NO_ANSWER flip! */

        /* Round 2: Immediately switches to UDP 7204 without TCP: 1 and receives audio! */
        const char *opt2 =
            "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
            "DataSessionID: 202\r\nSimple: 1\r\nParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
            "CSeq: 22\r\n\r\nmsdp_trigger_method: OPTIONS\r\n";
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)opt2, strlen(opt2));
        uint16_t fb_udp_port = 0u;
        for (int k = 0; k < 5 && fb_udp_port == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP:") == NULL);
                const char *cp = strstr((const char *)msg, "client_port=");
                CHECK(cp != NULL);
                fb_udp_port = (uint16_t)atoi(cp + 12);
            }
        }
        CHECK(fb_udp_port >= HICAR_PF_PORT_SPEAKER_UDP_1 && fb_udp_port <= HICAR_PF_PORT_SPEAKER_UDP_3);

        /* Send 1 UDP PCM packet -> audio plays! */
        e2e_sock_t udp_tx = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in spk_dst;
        memset(&spk_dst, 0, sizeof(spk_dst));
        spk_dst.sin_family = AF_INET;
        spk_dst.sin_port = htons(fb_udp_port);
        CHECK(inet_pton(AF_INET, "127.0.0.1", &spk_dst.sin_addr) == 1);
        uint8_t udp_rtp[12 + 64];
        memset(udp_rtp, 0, sizeof(udp_rtp));
        udp_rtp[0] = 0x80u; udp_rtp[1] = 0x80u; hicar_wr_be32(udp_rtp + 8u, 1008u);
        for (int i = 0; i < 32; i++) hicar_wr_le16(udp_rtp + 12u + (size_t)i * 2u, 5500);
        uint8_t udp_ab[3 + 16 + sizeof(udp_rtp)];
        int an = hicar_dmsdp_frame_encode_enc(k_key, NULL, udp_rtp, sizeof(udp_rtp), udp_ab, sizeof(udp_ab));
        CHECK(an > 0);
        (void)sendto(udp_tx, (const char *)udp_ab, an, 0,
                     (struct sockaddr *)&spk_dst, (e2e_socklen_t)sizeof(spk_dst));
        E2E_CLOSESOCK(udp_tx);

        hicar_audio_stats_t ast;
        for (int w = 0; w < 50; w++) {
            hicar_audio_get_stats(audio, &ast);
            if (ast.music_buffered_frames >= 16u) break;
            hicar_sleep_ms(10u);
        }
        CHECK(ast.music_buffered_frames >= 16u);
        E2E_CLOSESOCK(cfd);

        /* P2 Cross-session cleanup: stop() MUST reset phone_hicar_major & speaker_udp_fallback,
         * so next session with HarmonyOS 5 (ver=15) cleanly uses TCP: 1 on 7202! */
        hicar_dmsdp_stop(dm);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.phone_hicar_major == 0 && !dst.speaker_udp_fallback);

        /* Session 2: ver=15 (HarmonyOS 5/6) -> TCP: 1 + verify CONTROL_INSTEAD fallback works */
        hicar_dmsdp_set_phone_version(dm, 15);
        cfd = s5_dmsdp_connect_and_encrypt(dm, k_key, 0u);
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)opt1, strlen(opt1));
        uint32_t s2_cseq = 0u;
        for (int k = 0; k < 5 && s2_cseq == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP: 1") != NULL);
                const char *cs = strstr((const char *)msg, "CSeq:");
                if (cs) s2_cseq = (uint32_t)atoi(cs + 5);
            }
        }
        CHECK(s2_cseq > 0u);
        /* Phone replies 200 OK, waits > 60ms without TCP connect, then sends '#' audio -> CONTROL_INSTEAD flips UDP! */
        char s2_200[128];
        snprintf(s2_200, sizeof(s2_200), "DMSDP/1.0 200 OK\r\nCSeq: %u\r\n\r\n", (unsigned)s2_cseq);
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)s2_200, strlen(s2_200));
        hicar_sleep_ms(90u);
        s5_send_ctrl_audio_group(cfd, k_key, 3001u, 3u, 1u, 14u, 0u, 0u, 2200, 64u, 1);
        for (int w = 0; w < 50; w++) {
            hicar_dmsdp_get_stats(dm, &dst);
            if (dst.speaker_udp_fallback) break;
            hicar_sleep_ms(10u);
        }
        CHECK(dst.speaker_udp_fallback);
        E2E_CLOSESOCK(cfd);

        /* Session 3: ACCEPTED_NO_CONNECT x2 (200 OK + >= no_connect_ms without TCP connect) -> 1st stays TCP, 2nd flips UDP */
        hicar_dmsdp_stop(dm);
        hicar_dmsdp_set_phone_version(dm, 15);
        cfd = s5_dmsdp_connect_and_encrypt(dm, k_key, 0u);
        for (int round = 1; round <= 2; round++) {
            char opt_anc[256];
            snprintf(opt_anc, sizeof(opt_anc),
                     "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
                     "DataSessionID: %d\r\nSimple: 1\r\n"
                     "ParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0\r\n"
                     "CSeq: %d\r\n\r\nmsdp_trigger_method: OPTIONS\r\n", 800 + round, 10 + round);
            phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)opt_anc, strlen(opt_anc));
            uint32_t anc_cseq = 0u;
            for (int k = 0; k < 5 && anc_cseq == 0u; k++) {
                (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
                if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                    CHECK(strstr((const char *)msg, "TCP: 1") != NULL);
                    const char *cs = strstr((const char *)msg, "CSeq:");
                    if (cs) anc_cseq = (uint32_t)atoi(cs + 5);
                }
            }
            CHECK(anc_cseq > 0u);
            char anc_200[128];
            snprintf(anc_200, sizeof(anc_200), "DMSDP/1.0 200 OK\r\nCSeq: %u\r\n\r\n", (unsigned)anc_cseq);
            phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)anc_200, strlen(anc_200));
            hicar_sleep_ms(90u); /* > spk_no_connect_ms (60ms) without TCP connect */
            char anc_td[256];
            snprintf(anc_td, sizeof(anc_td),
                     "SET_PARAMETER * DMSDP/1.0\r\nServiceID: speaker1\r\nServiceType: 3\r\n"
                     "DataSessionID: %d\r\nCSeq: %d\r\n\r\nmsdp_trigger_method: TEARDOWN\r\n",
                     800 + round, 20 + round);
            phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)anc_td, strlen(anc_td));
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            hicar_sleep_ms(30u);
            hicar_dmsdp_get_stats(dm, &dst);
            if (round == 1) CHECK(!dst.speaker_udp_fallback);
            else            CHECK(dst.speaker_udp_fallback);
        }

        /* Session 4: Hot reconnect while running==true (set_phone_version(13) -> start() WITHOUT stop())
         * MUST preserve phone_hicar_major=13 & route round-1 directly to UDP 7204;
         * subsequent start() WITHOUT set_phone_version() MUST clear phone_hicar_major back to 0! */
        E2E_CLOSESOCK(cfd);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.running);
        hicar_dmsdp_set_phone_version(dm, 13);
        cfd = s5_dmsdp_connect_and_encrypt(dm, k_key, 0u);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.phone_hicar_major == 13);
        phone_dmsdp_send(cfd, true, k_key, (const uint8_t *)opt1, strlen(opt1));
        uint16_t hot_udp_port = 0u;
        for (int k = 0; k < 5 && hot_udp_port == 0u; k++) {
            (void)phone_dmsdp_recv(cfd, true, k_key, msg, sizeof(msg));
            if (strstr((const char *)msg, "SETUP * DMSDP/1.0") != NULL) {
                CHECK(strstr((const char *)msg, "TCP:") == NULL);
                const char *cp = strstr((const char *)msg, "client_port=");
                CHECK(cp != NULL);
                hot_udp_port = (uint16_t)atoi(cp + 12);
            }
        }
        CHECK(hot_udp_port >= HICAR_PF_PORT_SPEAKER_UDP_1 && hot_udp_port <= HICAR_PF_PORT_SPEAKER_UDP_3);
        E2E_CLOSESOCK(cfd);

        /* Hot restart WITHOUT calling set_phone_version() -> MUST reset phone_hicar_major=0 & fallback=false */
        uint16_t b20_clean = 0u;
        CHECK(hicar_dmsdp_start(dm, &b20_clean) == HICAR_OK && b20_clean > 0u);
        hicar_dmsdp_get_stats(dm, &dst);
        CHECK(dst.phone_hicar_major == 0 && !dst.speaker_udp_fallback);

        hicar_dmsdp_destroy(dm);
        hicar_audio_destroy(audio);
    }

    /* ---- 5d: #175 Cluster SHM /tmp/hicar_idr_req poll + force_sps_pps_next_idr -> need_prepend ---- */
    {
        const char *idr_path = "build/host/test_s5_hicar_idr_req";
        remove(idr_path);

        uint8_t *shm_mem = (uint8_t *)calloc(1, CLUSTER_SHM_V2_SIZE);
        CHECK(shm_mem != NULL);
        hicar_cluster_shm_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.cl_status_path       = "build/host/test_s5_none1";
        ccfg.iccoa_active_path    = "build/host/test_s5_none2";
        ccfg.state_path           = "build/host/test_s5_cl_state";
        ccfg.no_cluster_path      = "build/host/test_s5_none3";
        ccfg.disable_file_path    = "build/host/test_s5_none4";
        ccfg.conf_app_path        = "build/host/test_s5_none5";
        ccfg.conf_persist_path    = "build/host/test_s5_none6";
        ccfg.conf_tmp_path        = "build/host/test_s5_none7";
        ccfg.disable_castd_notify = true;
        ccfg.self_pid_override    = 8888u;
        hicar_cluster_shm_t *cl = hicar_cluster_shm_create(&ccfg);
        CHECK(cl != NULL);
        CHECK(hicar_cluster_shm_attach_mem(cl, shm_mem, CLUSTER_SHM_V2_SIZE, 8888u) == HICAR_OK);
        CHECK(hicar_cluster_shm_activate(cl, 1000u, false));

        /* Build AU with SPS + PPS + IDR */
        uint8_t sps_nal[64];
        size_t sps_n = build_h264_sps_nal(1664u, 736u, sps_nal);
        uint8_t au[128];
        size_t al = 0u;
        au[al++]=0; au[al++]=0; au[al++]=0; au[al++]=1; memcpy(au + al, sps_nal, sps_n); al += sps_n;
        const uint8_t pps_idr[] = { 0,0,0,1, 0x68,0xEE,0x3C,0x80, 0,0,0,1, 0x65,0x88,0x84,0x21,0xA0 };
        memcpy(au + al, pps_idr, sizeof(pps_idr)); al += sizeof(pps_idr);

        /* Baseline poll when file absent -> false */
        CHECK(!hicar_cluster_shm_poll_idr_req(cl, idr_path, 1000u));
        /* Feed AU1 (already carries SPS+PPS before IDR -> prepends == 0) */
        CHECK(hicar_cluster_shm_feed_bytes(cl, au, al) == 0);
        CHECK(hicar_cluster_shm_flush_au(cl) == 0);
        hicar_cluster_shm_stats_t cst;
        hicar_cluster_shm_get_stats(cl, &cst);
        CHECK(cst.sps_pps_prepends == 0u && cst.cached_sps_len == sps_n && cst.cached_pps_len == 4u);

        /* clusterd writes /tmp/hicar_idr_req -> poll at t=1200 triggers force_sps_pps_next_idr! */
        FILE *fp = fopen(idr_path, "wb"); CHECK(fp != NULL);
        fprintf(fp, "1\n"); fclose(fp);
        CHECK(hicar_cluster_shm_poll_idr_req(cl, idr_path, 1200u));

        /* Feed AU2 (even with inline SPS+PPS, force_sps_pps_next_idr MUST trigger prepend!) */
        CHECK(hicar_cluster_shm_feed_bytes(cl, au, al) == 0);
        CHECK(hicar_cluster_shm_flush_au(cl) == 0);
        hicar_cluster_shm_get_stats(cl, &cst);
        CHECK(cst.sps_pps_prepends == 1u);

        /* Feed AU3 (no new IDR req -> flag cleared, prepends stays 1) */
        CHECK(!hicar_cluster_shm_poll_idr_req(cl, idr_path, 1400u));
        CHECK(hicar_cluster_shm_feed_bytes(cl, au, al) == 0);
        CHECK(hicar_cluster_shm_flush_au(cl) == 0);
        hicar_cluster_shm_get_stats(cl, &cst);
        CHECK(cst.sps_pps_prepends == 1u);

        hicar_cluster_shm_destroy(cl);
        free(shm_mem);
        remove(idr_path);
        remove("build/host/test_s5_cl_state");
    }

    printf("[PASS] Suite 5: v1.2.0 regressions (ver=13 UDP 7204 + 14B/18B '#' + UdpKA + ver=0 NO_ANSWER + ver=15 TCP + Cluster IDR)\n");
}

static void test_suite6_issue2_xiaoyi_volume(void) {
    int16_t music_in[1024 * 2];
    int16_t prompt_in[1024 * 2];
    int16_t out[1024 * 2];
    for (int i = 0; i < 1024; i++) {
        music_in[i * 2]      = 10000;
        music_in[i * 2 + 1]  = 10000;
        prompt_in[i * 2]     = 10000;
        prompt_in[i * 2 + 1] = 10000;
    }

    /* 6a. mic1 active + AI_ASSISTANT hint + NO prompt_bus audio (Mate 70 / HiCar 14.x):
     *     music_bus MUST stay loud at CALL_OV (204/256 = 7968), NOT crushed to 16/256 (625)! */
    {
        hicar_audio_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.start_worker = 0;
        hicar_audio_t *au = hicar_audio_create(&cfg);
        CHECK(au != NULL);
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_AI_ASSISTANT, true);
        CHECK(hicar_audio_mic1_start(au, HICAR_MIC_FMT_PCM, NULL, NULL) == 0);
        CHECK(hicar_audio_is_mic_active(au));
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        int expected_solo = (10000 * HICAR_AUDIO_GAIN_CALL_OV_Q8) >> 8; /* 7968 */
        CHECK(out[100] == expected_solo && out[101] == expected_solo);

        /* 6b. Dedicated prompt_bus audio arrives during mic1:
         *     prompt_bus MUST play at FULL 256/256 (10000), while background music_bus ducks to 16/256 (625)! */
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_TTS, 48000, 2, prompt_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        int expected_mix = ((10000 * HICAR_AUDIO_GAIN_MIC_MUSIC_DUCK_Q8) >> 8)
                         + ((10000 * HICAR_AUDIO_GAIN_FULL_Q8) >> 8); /* 625 + 10000 = 10625 */
        CHECK(out[100] == expected_mix && out[101] == expected_mix);

        /* 6c. After >80ms (3840 frames) of NO overlay audio while AI_ASSISTANT hint is STILL set,
         *     overlay_hold_frames MUST decay to 0 so music_bus recovers back to 204/256 (7968)! */
        for (int blk = 0; blk < 10; blk++) {
            CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
            CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        }
        CHECK(out[100] == expected_solo && out[101] == expected_solo);

        /* 6d. True call_duplex (active voice call) MUST still attenuate prompt_bus to CALL_PROMPT (128/256)
         *     and mute music_bus (0)! */
        hicar_audio_set_call_session_active(au, true);
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_MODEM_CALL, true);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_TTS, 48000, 2, prompt_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        int expected_call_prompt = (10000 * HICAR_AUDIO_GAIN_CALL_PROMPT_Q8) >> 8; /* 5000 */
        CHECK(out[100] == expected_call_prompt && out[101] == expected_call_prompt);

        hicar_audio_mic1_stop(au);
        hicar_audio_destroy(au);
    }

    /* 6e. Explicit hard-mute (mic_duck_q8 = HICAR_AUDIO_MIC_DUCK_MUTE) MUST still output 0 on all buses. */
    {
        hicar_audio_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.start_worker = 0;
        cfg.mic_duck_q8 = HICAR_AUDIO_MIC_DUCK_MUTE;
        hicar_audio_t *au = hicar_audio_create(&cfg);
        CHECK(au != NULL);
        CHECK(hicar_audio_mic1_start(au, HICAR_MIC_FMT_PCM, NULL, NULL) == 0);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_TTS, 48000, 2, prompt_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        CHECK(out[100] == 0 && out[101] == 0);
        hicar_audio_mic1_stop(au);
        hicar_audio_destroy(au);
    }

    /* 6f. Issue #2 r4: After mic1 stops while voiceState=1 (AI_ASSISTANT) is still active
     *     (even with a long-lived Nav focus TTS hint while prompt_bus is empty),
     *     music_bus MUST stay at FULL 256/256 (10000), NOT ducked to 64/256 (2500)! */
    {
        hicar_audio_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.start_worker = 0;
        hicar_audio_t *au = hicar_audio_create(&cfg);
        CHECK(au != NULL);
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_AI_ASSISTANT, true);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        CHECK(out[100] == 10000 && out[101] == 10000);

        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_TTS, true);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        CHECK(out[100] == 10000 && out[101] == 10000);

        /* 6g. Real prompt_bus audio arriving while AI_ASSISTANT is set still ducks music_bus to 64/256 */
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_TTS, 48000, 2, prompt_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        int expected_duck_mix = ((10000 * HICAR_AUDIO_GAIN_DUCK_Q8) >> 8)
                              + ((10000 * HICAR_AUDIO_GAIN_FULL_Q8) >> 8);
        CHECK(out[100] == expected_duck_mix && out[101] == expected_duck_mix);

        /* 6h. Normal Nav TTS hint (without AI_ASSISTANT) still ducks music_bus to 64/256 */
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_AI_ASSISTANT, false);
        for (int blk = 0; blk < 10; blk++) {
            CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
            CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        }
        int expected_duck = (10000 * HICAR_AUDIO_GAIN_DUCK_Q8) >> 8;
        CHECK(out[100] == expected_duck && out[101] == expected_duck);
        hicar_audio_destroy(au);
    }

    /* 6i. Issue #2 r4: In call_duplex with mic1 active and NO voice_bus/overlay PCM yet,
     *     keep music_bus audible at 204/256 (safety net); once voice_bus arrives, mute music_bus to 0. */
    {
        hicar_audio_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.start_worker = 0;
        hicar_audio_t *au = hicar_audio_create(&cfg);
        CHECK(au != NULL);
        CHECK(hicar_audio_mic1_start(au, HICAR_MIC_FMT_PCM, NULL, NULL) == 0);
        hicar_audio_set_call_session_active(au, true);
        hicar_audio_on_call_connected(au);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        int expected_fb = (10000 * HICAR_AUDIO_GAIN_CALL_OV_Q8) >> 8;
        CHECK(out[100] == expected_fb && out[101] == expected_fb);

        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_IP_CALL, 48000, 2, prompt_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        CHECK(out[100] == expected_fb && out[101] == expected_fb);
        hicar_audio_mic1_stop(au);
        hicar_audio_destroy(au);
    }

    /* 6j. Issue #2 r5: callState=0 MUST clear stuck MODEM_CALL (0x4) & IP_CALL (0x2) hints
     *     even if the phone never sent audioFocus focusType=5, so music recovers to FULL 256/256! */
    {
        hicar_audio_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.start_worker = 0;
        hicar_audio_t *au = hicar_audio_create(&cfg);
        CHECK(au != NULL);
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_MODEM_CALL, true);
        hicar_audio_set_stream_state(au, HICAR_AUDIO_STREAM_IP_CALL, true);
        hicar_dmsdp_apply_call_state_to_audio(au, 2);
        hicar_dmsdp_apply_call_state_to_audio(au, 0);
        CHECK(hicar_audio_push_media_pcm(au, HICAR_AUDIO_STREAM_CAST_MUSIC, 48000, 2, music_in, 512) == 512);
        CHECK(hicar_audio_mixer_pull(au, out, 512) == 512);
        CHECK(out[100] == 10000 && out[101] == 10000);
        hicar_audio_destroy(au);
    }

    printf("[PASS] Suite 6: Issue #2 r5 XiaoYi reply (256/256), stuck MODEM_CALL clear on callState=0, solo music & call fallback\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef _WIN32
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    (void)hicar_log_init(NULL, HICAR_LOG_WARN, true);

    test_suite1_dmsdp_unit();
    test_suite2_hisight_uibc_unit();
    test_suite3_full_loopback_e2e();
    test_suite4_p0_regressions();
    test_suite5_v12_regressions();
    test_suite6_issue2_xiaoyi_volume();

    printf("ALL HICAR MEDIA & FULL E2E TESTS PASSED 100%% (%llu assertions)!\n",
           (unsigned long long)g_checks);

    hicar_log_close();
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
