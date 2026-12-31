/**
 * @file test_hicar_crypto_nearby.c
 * @brief Byte-exact verification suite for hicar_usb_ncm, hicar_nearby, and hicar_auth
 *        against ALL test vectors in docs/HICAR_WIRE_SPEC.md (Sections 1, 2, 3 & OpenHC vectors).
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "mbedtls/sha256.h"
#include "ed25519_seed.h"
#include "cJSON.h"

#include "hicar_common.h"
#include "hicar_usb_ncm.h"
#include "hicar_nearby.h"
#include "hicar_auth.h"

/* ============================================================================
 * Helpers
 * ============================================================================ */

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    assert(strlen(hex) == n * 2u);
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0u;
        assert(sscanf(hex + i * 2u, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char k_h[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        out[i * 2u]      = k_h[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_h[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

/* OpenHC deterministic SequenceRandom(seed_ascii): SHA-256(seed_ascii || BE32(i)), i=0,1,2... */
typedef struct seq_rng {
    const char *seed;
    uint32_t    counter;
    uint8_t     block[32];
    size_t      pos;
} seq_rng_t;

static void seq_rng_init(seq_rng_t *r, const char *seed) {
    r->seed    = seed;
    r->counter = 0u;
    r->pos     = 32u;
}

static int seq_rng_next(void *user, uint8_t *out, size_t len) {
    seq_rng_t *r = (seq_rng_t *)user;
    size_t done = 0u;
    while (done < len) {
        if (r->pos >= 32u) {
            uint8_t be_idx[4];
            hicar_wr_be32(be_idx, r->counter++);
            mbedtls_sha256_context sha;
            mbedtls_sha256_init(&sha);
            assert(mbedtls_sha256_starts(&sha, 0) == 0);
            assert(mbedtls_sha256_update(&sha, (const unsigned char *)r->seed, strlen(r->seed)) == 0);
            assert(mbedtls_sha256_update(&sha, be_idx, 4u) == 0);
            assert(mbedtls_sha256_finish(&sha, r->block) == 0);
            mbedtls_sha256_free(&sha);
            r->pos = 0u;
        }
        size_t take = HICAR_MIN(len - done, 32u - r->pos);
        memcpy(out + done, r->block + r->pos, take);
        r->pos += take;
        done   += take;
    }
    return HICAR_OK;
}

/* ============================================================================
 * 1. USB carInfo 91B Vectors (3 Vectors), identity.conf, USB Filter, pfctl Merge
 * ============================================================================ */

static void test_carinfo_and_usb_ncm(void) {
    /* Vector 1: OpenHC CAR_INFO_1 */
    const uint8_t mac1[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    hicar_identity_t id1;
    assert(hicar_identity_init(&id1, "ABCDEF01", mac1, "192.168.66.150", 40001u) == HICAR_OK);
    assert(strcmp(id1.device_id_hex,
                  "CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F") == 0);
    uint8_t ci1[HICAR_CARINFO_LEN], exp1[HICAR_CARINFO_LEN];
    assert(hicar_carinfo_build(&id1, ci1) == HICAR_OK);
    hex_to_bytes(
        "68776E65617262795B000100000101000001010103ABCDEF0201010320"
        "CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F"
        "0406021122334455060E3139322E3136382E36362E3135300704419C0000",
        exp1, HICAR_CARINFO_LEN);
    assert(memcmp(ci1, exp1, HICAR_CARINFO_LEN) == 0);

    hicar_identity_t parsed1;
    assert(hicar_carinfo_parse(ci1, &parsed1) == HICAR_OK);
    assert(strcmp(parsed1.device_id_hex, id1.device_id_hex) == 0);
    assert(parsed1.nearby_port == 40001u && strcmp(parsed1.host_ip, "192.168.66.150") == 0);

    /* Vector 2: Touareg CR7 normal BT MAC */
    const uint8_t mac2[6] = { 0x02, 0x4F, 0x48, 0x43, 0x00, 0x01 };
    hicar_identity_t id2;
    assert(hicar_identity_init(&id2, "00040A04", mac2, "192.168.66.150", 40001u) == HICAR_OK);
    assert(strcmp(id2.device_id_hex,
                  "2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D") == 0);
    uint8_t ci2[HICAR_CARINFO_LEN], exp2[HICAR_CARINFO_LEN];
    assert(hicar_carinfo_build(&id2, ci2) == HICAR_OK);
    hex_to_bytes(
        "68776E65617262795B00010000010100000101010300040A0201040320"
        "2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D"
        "0406024F48430001060E3139322E3136382E36362E3135300704419C0000",
        exp2, HICAR_CARINFO_LEN);
    assert(memcmp(ci2, exp2, HICAR_CARINFO_LEN) == 0);

    /* Vector 3: Touareg CR7 fallback 02:00:00:00:00:00 -> hashes 000000000000, wire TLV4 keeps 020000000000 */
    const uint8_t mac3[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    hicar_identity_t id3;
    assert(hicar_identity_init(&id3, "00040A04", mac3, "192.168.66.150", 40001u) == HICAR_OK);
    assert(strcmp(id3.device_id_hex,
                  "A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650") == 0);
    uint8_t ci3[HICAR_CARINFO_LEN], exp3[HICAR_CARINFO_LEN];
    assert(hicar_carinfo_build(&id3, ci3) == HICAR_OK);
    hex_to_bytes(
        "68776E65617262795B00010000010100000101010300040A0201040320"
        "A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650"
        "0406020000000000060E3139322E3136382E36362E3135300704419C0000",
        exp3, HICAR_CARINFO_LEN);
    assert(memcmp(ci3, exp3, HICAR_CARINFO_LEN) == 0);

    /* Vector 4 (v1.1.0 default): P2878 stock PF ncm0 whitelisted port 7200 (0x1C20 -> u32le 20 1C 00 00) */
    hicar_identity_t id_def;
    assert(hicar_identity_init_defaults(&id_def) == HICAR_OK);
    assert(id_def.nearby_port == 7200u);
    assert(strcmp(id_def.device_id_hex,
                  "A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650") == 0);
    uint8_t ci_def[HICAR_CARINFO_LEN], exp_def[HICAR_CARINFO_LEN];
    assert(hicar_carinfo_build(&id_def, ci_def) == HICAR_OK);
    hex_to_bytes(
        "68776E65617262795B00010000010100000101010300040A0201040320"
        "A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650"
        "0406020000000000060E3139322E3136382E36362E3135300704201C0000",
        exp_def, HICAR_CARINFO_LEN);
    assert(memcmp(ci_def, exp_def, HICAR_CARINFO_LEN) == 0);
    hicar_identity_t parsed_def;
    assert(hicar_carinfo_parse(ci_def, &parsed_def) == HICAR_OK);
    assert(parsed_def.nearby_port == 7200u && strcmp(parsed_def.host_ip, "192.168.66.150") == 0);

    /* Strict 14B IPv4 check for carInfo (12B IP MUST be rejected!) */
    hicar_identity_t bad_ip;
    assert(hicar_identity_init(&bad_ip, "00040A04", mac2, "192.168.66.1", 40001u) == HICAR_OK);
    assert(hicar_carinfo_build(&bad_ip, ci3) == HICAR_ERR_INVAL);

    /* identity.conf override test */
    const char *conf_path = "build/host/test_identity.conf";
    FILE *fp = fopen(conf_path, "wb");
    assert(fp != NULL);
    fprintf(fp,
            "# Touareg HiCar override\n"
            "model_id = 00040A04\n"
            "bt_mac = 02:4F:48:43:00:01\n"
            "ncm_ip = 192.168.66.150\n"
            "nearby_port = 40001\n"
            "tlv6_enc = 0\n");
    fclose(fp);
    hicar_identity_t id_conf;
    assert(hicar_identity_init_defaults(&id_conf) == HICAR_OK);
    assert(hicar_identity_load_conf(&id_conf, conf_path) == HICAR_OK);
    assert(strcmp(id_conf.device_id_hex, id2.device_id_hex) == 0);
    assert(id_conf.tlv6_enc == 0u && id_conf.nearby_port == 40001u);
    remove(conf_path);

    /* USB VID / NCM / ADB classifiers */
    assert(hicar_usb_is_hicar_vid(0x12D1u));
    assert(hicar_usb_is_hicar_vid(0x339Bu));
    assert(!hicar_usb_is_hicar_vid(0x05ACu)); /* Apple strictly passive */
    assert(!hicar_usb_is_hicar_vid(0x18D1u));

    const uint8_t cls_ncm[2] = { 0x02, 0x0A };
    const uint8_t sub_ncm[2] = { 0x0D, 0x00 };
    const uint8_t pro_ncm[2] = { 0x00, 0x01 };
    int cidx = -1, didx = -1;
    assert(hicar_usb_has_ncm_interface(cls_ncm, sub_ncm, pro_ncm, 2u, &cidx, &didx));
    assert(cidx == 0 && didx == 1);

    const uint8_t cls_adb[3] = { 0x06, 0x08, 0xFF };
    const uint8_t sub_adb[3] = { 0x01, 0x06, 0x42 };
    const uint8_t pro_adb[3] = { 0x01, 0x50, 0x01 };
    assert(!hicar_usb_has_ncm_interface(cls_adb, sub_adb, pro_adb, 3u, NULL, NULL));
    assert(hicar_usb_has_adb_interface(cls_adb, sub_adb, pro_adb, 3u));

    /* pfctl live rule merge: preserves bcm2 SSH rules, idempotent, clean removal */
    const char *live_pf =
        "scrub in all\n"
        "pass in quick on bcm2 proto tcp from any to (bcm2) port 22 keep state\n"
        "block drop in all\n";
    char merged1[1024], merged2[1024], removed[1024];
    assert(hicar_pfctl_merge_ncm_rule(live_pf, "ncm0", "192.168.66.0/24",
                                      merged1, sizeof(merged1)) == HICAR_OK);
    const char *p_scrub = strstr(merged1, "scrub in all");
    const char *p_ncm   = strstr(merged1, "pass in quick on ncm0 inet from 192.168.66.0/24 to (ncm0) keep state");
    const char *p_bcm2  = strstr(merged1, "pass in quick on bcm2 proto tcp");
    const char *p_block = strstr(merged1, "block drop in all");
    assert(p_scrub && p_ncm && p_bcm2 && p_block);
    assert(p_scrub < p_ncm && p_ncm < p_bcm2 && p_bcm2 < p_block);

    /* Idempotent second merge */
    assert(hicar_pfctl_merge_ncm_rule(merged1, "ncm0", "192.168.66.0/24",
                                      merged2, sizeof(merged2)) == HICAR_OK);
    assert(strcmp(merged1, merged2) == 0);

    /* Clean removal restores original bcm2 SSH & block rules */
    assert(hicar_pfctl_remove_ncm_rule(merged1, "ncm0", removed, sizeof(removed)) == HICAR_OK);
    assert(strcmp(removed, live_pf) == 0);

    /* v1.1.0 PF whitelist detector against real P2878 13_pfctl_ncm_block.txt */
    const char *p2878_live_ncm =
        "pass in quick on ncm0 proto tcp from any to any port 7200:7202 keep state (if-bound)\n"
        "pass in quick on ncm0 proto tcp from any to any port = 25010 keep state (if-bound)\n"
        "pass in quick on ncm0 proto udp from any to any port 7203:7205 keep state (if-bound)\n"
        "block drop in quick on ncm0 all\n"
        "pass out quick on ncm0 all keep state (if-bound)\n"
        "block drop all\n";
    assert(hicar_pfctl_is_stock_ncm_whitelist_active(p2878_live_ncm, "ncm0", 7200u));
    assert(hicar_pfctl_is_stock_ncm_whitelist_active(p2878_live_ncm, "ncm0", 7201u));
    assert(hicar_pfctl_is_stock_ncm_whitelist_active(p2878_live_ncm, "ncm0", 7202u));
    assert(!hicar_pfctl_is_stock_ncm_whitelist_active(p2878_live_ncm, "ncm0", 40001u));
    assert(!hicar_pfctl_is_stock_ncm_whitelist_active(p2878_live_ncm, "usbnet0", 7200u));
    assert(!hicar_pfctl_is_stock_ncm_whitelist_active("block drop all\n", "ncm0", 7200u));

    /* v1.1.0 queue(...) clause stripper on real P2878 bcm0/bcm1 rules */
    char stripped[512];
    assert(hicar_pfctl_strip_queue_clause(
               "pass in quick on bcm1 inet proto udp from any port bootpc to any port bootp keep state queue(control_out, control_ack)",
               stripped, sizeof(stripped)) == HICAR_OK);
    assert(strcmp(stripped,
                  "pass in quick on bcm1 inet proto udp from any port bootpc to any port bootp keep state") == 0);
    assert(hicar_pfctl_strip_queue_clause(
               "pass in quick on bcm1 proto tcp from any to (bcm1) port = 25010 keep state (max 70, overload <blacklist> flush) queue(med_out, med_ack)",
               stripped, sizeof(stripped)) == HICAR_OK);
    assert(strcmp(stripped,
                  "pass in quick on bcm1 proto tcp from any to (bcm1) port = 25010 keep state (max 70, overload <blacklist> flush)") == 0);
    assert(hicar_pfctl_strip_queue_clause(
               "pass out quick on bcm0 all keep state queue default_out",
               stripped, sizeof(stripped)) == HICAR_OK);
    assert(strcmp(stripped, "pass out quick on bcm0 all keep state") == 0);

    /* v1.1.0 atomic pf.conf builder (both with_queues=true using /etc/pf.conf ALTQ and
     * with_queues=false stripping queue(...) clauses so `pfctl -nf` NEVER fails exit=1!) */
    const char *p2878_etc_pf =
        "wlan_if = \"bcm1\"\n"
        "wla2_if = \"bcm0\"\n"
        "table <multicast> persist { 224.0.0.0/4, FF00::/8 }\n"
        "table <blacklist> persist\n"
        "set block-policy drop\n"
        "set skip on lo0\n"
        "altq on $wlan_if priq bandwidth 300Mb qlimit 400 queue { default_out, default_ack, control_out, control_ack }\n"
        "queue default_out qlimit 50 priority 2 priq(red, default)\n"
        "queue control_out qlimit 100 priority 10 priq\n";
    const char *p2878_live_r =
        "scrub in all\n"
        "pass in quick on bcm1 inet proto udp from any port bootpc to any port bootp keep state queue(control_out, control_ack)\n"
        "pass in quick on bcm2 proto tcp from any to (bcm2) port = 2012 keep state\n"
        "block drop in quick on ncm0 all\n"
        "block drop all\n";
    const char *p2878_live_n =
        "nat pass on ecm0 all tagged WLAN -> (ecm0)\n";

    char pf_with_q[4096], pf_no_q[4096];
    assert(hicar_pfctl_build_atomic_conf(p2878_etc_pf, p2878_live_r, p2878_live_n,
                                         "ncm0", "192.168.66.0/24", true,
                                         pf_with_q, sizeof(pf_with_q)) == HICAR_OK);
    /* Verify strict PF section ordering: macro -> table -> set -> scrub -> altq -> nat -> filter */
    const char *q_macro = strstr(pf_with_q, "wlan_if = \"bcm1\"");
    const char *q_tbl   = strstr(pf_with_q, "table <multicast>");
    const char *q_set   = strstr(pf_with_q, "set skip on lo0");
    const char *q_scrub = strstr(pf_with_q, "scrub in all");
    const char *q_altq  = strstr(pf_with_q, "altq on $wlan_if");
    const char *q_nat   = strstr(pf_with_q, "nat pass on ecm0");
    const char *q_hin   = strstr(pf_with_q, "pass in quick on ncm0 inet from 192.168.66.0/24 to (ncm0) keep state");
    const char *q_ssh   = strstr(pf_with_q, "pass in quick on bcm2 proto tcp");
    const char *q_qref  = strstr(pf_with_q, "queue(control_out, control_ack)");
    assert(q_macro && q_tbl && q_set && q_scrub && q_altq && q_nat && q_hin && q_ssh && q_qref);
    assert(q_macro < q_tbl && q_tbl < q_set && q_set < q_scrub &&
           q_scrub < q_altq && q_altq < q_nat && q_nat < q_hin && q_hin < q_ssh);

    assert(hicar_pfctl_build_atomic_conf(p2878_etc_pf, p2878_live_r, p2878_live_n,
                                         "ncm0", "192.168.66.0/24", false,
                                         pf_no_q, sizeof(pf_no_q)) == HICAR_OK);
    assert(strstr(pf_no_q, "altq ") == NULL);
    assert(strstr(pf_no_q, "queue(") == NULL);
    assert(strstr(pf_no_q, "table <multicast>") != NULL);
    assert(strstr(pf_no_q, "set skip on lo0") != NULL);
    assert(strstr(pf_no_q, "pass in quick on bcm2 proto tcp") != NULL);
    assert(strstr(pf_no_q, "pass in quick on bcm1 inet proto udp from any port bootpc to any port bootp keep state\n") != NULL);
    assert(strstr(pf_no_q, "pass in quick on ncm0 inet from 192.168.66.0/24 to (ncm0) keep state") != NULL);

    printf("[PASS] 1. carInfo 91B (4 exact vectors incl. 7200) + identity.conf + USB filter + PF whitelist/atomic-conf\n");
}

/* ============================================================================
 * 2. EA Varint & CRC-16/ARC Official Vectors
 * ============================================================================ */

static void test_ea_and_crc16(void) {
    struct { uint32_t val; const char *hex; } ea_vecs[] = {
        { 0u,          "80"       },
        { 1u,          "81"       },
        { 127u,        "FF"       },
        { 128u,        "0081"     },
        { 155u,        "1B81"     },
        { 300u,        "2C82"     },
        { 16383u,      "7FFF"     },
        { 16384u,      "000081"   },
        { 65535u,      "7F7F83"   },
        { 40001u,      "413882"   },
        { 40003u,      "433882"   },
        { 268435455u,  "7F7F7FFF" },
    };
    for (size_t i = 0; i < HICAR_ARRAY_LEN(ea_vecs); i++) {
        uint8_t enc[4], exp[4];
        size_t exp_len = strlen(ea_vecs[i].hex) / 2u;
        hex_to_bytes(ea_vecs[i].hex, exp, exp_len);
        int n = hicar_ea_encode(ea_vecs[i].val, enc);
        assert(n == (int)exp_len);
        assert(memcmp(enc, exp, exp_len) == 0);

        uint32_t dec = 0xDEADBEEFu;
        assert(hicar_ea_decode(enc, exp_len, &dec) == (int)exp_len);
        assert(dec == ea_vecs[i].val);
    }
    uint8_t dummy[4];
    assert(hicar_ea_encode(0x10000000u, dummy) == -1);
    const uint8_t non_min[2] = { 0x00, 0x80 };
    uint32_t dv = 99u;
    assert(hicar_ea_decode(non_min, 2u, &dv) == 2 && dv == 0u);
    const uint8_t incomplete[2] = { 0x00, 0x01 };
    assert(hicar_ea_decode(incomplete, 2u, &dv) == 0);
    const uint8_t too_long[4] = { 0x01, 0x02, 0x03, 0x04 };
    assert(hicar_ea_decode(too_long, 4u, &dv) == -1);

    /* CRC-16/ARC vectors */
    assert(hicar_crc16_arc((const uint8_t *)"", 0u) == 0x0000u);
    assert(hicar_crc16_arc((const uint8_t *)"123456789", 9u) == 0xBB3Du);
    uint8_t seq64[64];
    for (int i = 0; i < 64; i++) {
        seq64[i] = (uint8_t)((7 * i + 3) & 0xFF);
    }
    assert(hicar_crc16_arc(seq64, sizeof(seq64)) == 0x412Eu);

    printf("[PASS] 2. EA varint (12 vectors + edge cases) + CRC-16/ARC (3 vectors)\n");
}

/* ============================================================================
 * 3. Nearby 0x7F Frames, TLV 15, 79B TLV 6=0, Biz 19/20 & Hold Queue
 * ============================================================================ */

typedef struct mock_nb_sink {
    uint8_t buf[2048];
    size_t  len;
    int     tx_calls;
    bool    handshake_ok;
    int     biz19_opens;
    int     biz20_opens;
} mock_nb_sink_t;

static int mock_nb_send(void *user, const uint8_t *data, size_t len) {
    mock_nb_sink_t *s = (mock_nb_sink_t *)user;
    assert(s->len + len <= sizeof(s->buf));
    memcpy(s->buf + s->len, data, len);
    s->len += len;
    s->tx_calls++;
    return HICAR_OK;
}

static void mock_nb_hs_done(void *user, const hicar_nearby_handshake_req_t *peer, const char *ip) {
    mock_nb_sink_t *s = (mock_nb_sink_t *)user;
    assert(peer->has_peer_ver && peer->peer_ver == 5u);
    assert(peer->has_peer_enc && peer->peer_enc == 2u);
    assert(strcmp(ip, "192.168.66.42") == 0);
    s->handshake_ok = true;
}

static int mock_nb_open_biz(void *user, const hicar_nearby_sock_req_t *req, uint16_t *out_port) {
    mock_nb_sink_t *s = (mock_nb_sink_t *)user;
    if (req->business_id == HICAR_BIZ_HICAR_AUTH) {
        s->biz19_opens++;
        *out_port = 40001u;
        return HICAR_OK;
    }
    if (req->business_id == HICAR_BIZ_DMSDP) {
        s->biz20_opens++;
        *out_port = 40003u;
        return HICAR_OK;
    }
    return HICAR_ERR_UNSUPPORTED;
}

static void test_nearby_protocol_and_hold_queue(void) {
    /* 3a. TLV 15 connectId="123456" exact 15B vector */
    uint8_t f_cid[32], exp_cid[15];
    size_t flen = 0u;
    assert(hicar_nearby_build_connect_id_frame("123456", f_cid, sizeof(f_cid), &flen) == HICAR_OK);
    hex_to_bytes("7F808080888F863132333435364AAC", exp_cid, 15u);
    assert(flen == 15u && memcmp(f_cid, exp_cid, 15u) == 0);

    /* 3b. 79B TLV 6=0 response vectors (OpenHC Vector 1 & Touareg CR7 Vector 2) */
    uint8_t f_hs1[128], f_hs2[128], exp_hs2[79];
    size_t l1 = 0u, l2 = 0u;
    assert(hicar_nearby_build_handshake_resp_frame(
               "CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F",
               0u, NULL, f_hs1, sizeof(f_hs1), &l1) == HICAR_OK);
    assert(l1 == 79u);
    assert(f_hs1[77] == 0xB0u && f_hs1[78] == 0xABu); /* OpenHC TestSupport.kt CAR_REPLY_PLAIN CRC */

    assert(hicar_nearby_build_handshake_resp_frame(
               "2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D",
               0u, NULL, f_hs2, sizeof(f_hs2), &l2) == HICAR_OK);
    hex_to_bytes(
        "7F808080C882810284C0"
        "3242454639434331413542433542363532383441384242383938333231464432"
        "4542364536314630314638423435463842313544333335443341413631433144"
        "868100BCC2",
        exp_hs2, 79u);
    assert(l2 == 79u && memcmp(f_hs2, exp_hs2, 79u) == 0);

    /* Verify CRC tamper rejection */
    f_hs2[10] ^= 0x01u;
    hicar_nearby_frame_t bad_fr;
    assert(hicar_nearby_frame_decode(f_hs2, l2, &bad_fr) == HICAR_ERR_CRC);

    /* 3c. Biz 19 & Biz 20 exact TLV 3/4 payload vectors */
    uint8_t b19_req_pl[15], b19_exp_resp[19], b19_got_resp[64];
    hex_to_bytes("838D86938968696361724175746881", b19_req_pl, 15u);
    hex_to_bytes("84918041388286938968696361724175746881", b19_exp_resp, 19u);
    hicar_nearby_sock_req_t sreq19;
    assert(hicar_nearby_parse_sock_req(4u, b19_req_pl, 15u, &sreq19) == HICAR_OK);
    assert(sreq19.channel == 6u && sreq19.business_id == 19u &&
           strcmp(sreq19.tag, "hicarAuth") == 0 && sreq19.protocol == 1u);
    size_t rlen19 = 0u;
    assert(hicar_nearby_build_sock_resp_payload(0u, 40001u, &sreq19,
                                                b19_got_resp, sizeof(b19_got_resp), &rlen19) == HICAR_OK);
    assert(rlen19 == 19u && memcmp(b19_got_resp, b19_exp_resp, 19u) == 0);

    uint8_t b20_req_pl[11], b20_exp_resp[15], b20_got_resp[64];
    hex_to_bytes("8389869485444D53445081", b20_req_pl, 11u);
    hex_to_bytes("848D80433882869485444D53445081", b20_exp_resp, 15u);
    hicar_nearby_sock_req_t sreq20;
    assert(hicar_nearby_parse_sock_req(4u, b20_req_pl, 11u, &sreq20) == HICAR_OK);
    assert(sreq20.channel == 6u && sreq20.business_id == 20u &&
           strcmp(sreq20.tag, "DMSDP") == 0 && sreq20.protocol == 1u);
    size_t rlen20 = 0u;
    assert(hicar_nearby_build_sock_resp_payload(0u, 40003u, &sreq20,
                                                b20_got_resp, sizeof(b20_got_resp), &rlen20) == HICAR_OK);
    assert(rlen20 == 15u && memcmp(b20_got_resp, b20_exp_resp, 15u) == 0);

    /* 3d. Full session + Business 20 Hold queue during Business 19 auth */
    const uint8_t mac2[6] = { 0x02, 0x4F, 0x48, 0x43, 0x00, 0x01 };
    hicar_identity_t id;
    assert(hicar_identity_init(&id, "00040A04", mac2, "192.168.66.150", 40001u) == HICAR_OK);

    mock_nb_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    hicar_nearby_callbacks_t cbs = { mock_nb_send, mock_nb_hs_done, mock_nb_open_biz, NULL, &sink };
    hicar_nearby_t *nb = hicar_nearby_create(&id, &cbs);
    assert(nb != NULL);
    assert(hicar_nearby_set_connect_id(nb, "123456") == HICAR_OK);
    assert(hicar_nearby_on_connected(nb, "192.168.66.42") == HICAR_OK);
    assert(sink.len == 15u && memcmp(sink.buf, exp_cid, 15u) == 0);

    /* Feed phone handshake (TLV 1=5, TLV 5=2) fragmented 1 byte at a time */
    uint8_t hs_pl[16];
    size_t hp = 0u;
    const uint8_t v5 = 5u, e2 = 2u;
    assert(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hp, 1u, &v5, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hp, 5u, &e2, 1u) == HICAR_OK);
    uint8_t hs_fr[64];
    size_t hs_flen = 0u;
    assert(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, hs_pl, (uint32_t)hp,
                                     hs_fr, sizeof(hs_fr), &hs_flen) == HICAR_OK);
    sink.len = 0u;
    for (size_t i = 0; i < hs_flen; i++) {
        assert(hicar_nearby_feed_bytes(nb, hs_fr + i, 1u) == HICAR_OK);
    }
    assert(sink.handshake_ok && hicar_nearby_is_handshake_done(nb));
    assert(sink.len == 79u && memcmp(sink.buf, exp_hs2, 79u) == 0);

    /* Biz 20 BEFORE Biz 19 -> MUST deny immediately (status=1, port=0) */
    uint8_t b20_fr[64];
    size_t b20_flen = 0u;
    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, b20_req_pl, 11u,
                                     b20_fr, sizeof(b20_fr), &b20_flen) == HICAR_OK);
    sink.len = 0u;
    assert(hicar_nearby_feed_bytes(nb, b20_fr, b20_flen) == HICAR_OK);
    assert(!hicar_nearby_has_held_dmsdp(nb) && sink.biz20_opens == 0);
    hicar_nearby_frame_t deny_fr;
    assert(hicar_nearby_frame_decode(sink.buf, sink.len, &deny_fr) == 1);
    assert(deny_fr.outer_type == 4u && deny_fr.payload[2] == 0x81u && deny_fr.payload[3] == 0x80u); /* status=1, port=0 */

    /* Biz 19 request -> opens auth port 40001 and enters AUTH_IN_PROGRESS */
    uint8_t b19_fr[64];
    size_t b19_flen = 0u;
    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, b19_req_pl, 15u,
                                     b19_fr, sizeof(b19_fr), &b19_flen) == HICAR_OK);
    sink.len = 0u;
    assert(hicar_nearby_feed_bytes(nb, b19_fr, b19_flen) == HICAR_OK);
    assert(sink.biz19_opens == 1 && hicar_nearby_get_auth_state(nb) == HICAR_NEARBY_AUTH_IN_PROGRESS);
    hicar_nearby_frame_t ok19_fr;
    assert(hicar_nearby_frame_decode(sink.buf, sink.len, &ok19_fr) == 1);
    assert(ok19_fr.payload_len == 19u && memcmp(ok19_fr.payload, b19_exp_resp, 19u) == 0);

    /* Biz 20 DURING Biz 19 auth -> HELD (zero bytes sent, biz20_opens still 0!) */
    sink.len = 0u;
    assert(hicar_nearby_feed_bytes(nb, b20_fr, b20_flen) == HICAR_OK);
    assert(hicar_nearby_has_held_dmsdp(nb) && sink.len == 0u && sink.biz20_opens == 0);

    /* Notify auth success -> flushes held Biz 20 with exact TLV 4 port 40003 response! */
    assert(hicar_nearby_notify_auth_done(nb, true) == HICAR_OK);
    assert(!hicar_nearby_has_held_dmsdp(nb) && sink.biz20_opens == 1);
    hicar_nearby_frame_t ok20_fr;
    assert(hicar_nearby_frame_decode(sink.buf, sink.len, &ok20_fr) == 1);
    assert(ok20_fr.outer_type == 4u && ok20_fr.payload_len == 15u &&
           memcmp(ok20_fr.payload, b20_exp_resp, 15u) == 0);

    /* Also test auth failure flushing held Biz 20 -> MUST reply status=1 deny! */
    hicar_nearby_reset_session(nb);
    sink.len = 0u;
    assert(hicar_nearby_feed_bytes(nb, b19_fr, b19_flen) == HICAR_OK);
    sink.len = 0u;
    assert(hicar_nearby_feed_bytes(nb, b20_fr, b20_flen) == HICAR_OK);
    assert(hicar_nearby_has_held_dmsdp(nb) && sink.len == 0u);
    assert(hicar_nearby_notify_auth_done(nb, false) == HICAR_OK);
    assert(!hicar_nearby_has_held_dmsdp(nb) && sink.len > 0u);
    assert(hicar_nearby_frame_decode(sink.buf, sink.len, &deny_fr) == 1);
    assert(deny_fr.payload[2] == 0x81u && deny_fr.payload[3] == 0x80u); /* status=1, port=0 */

    hicar_nearby_destroy(nb);
    printf("[PASS] 3. Nearby 0x7F (TLV 15, 79B TLV 6=0, Biz 19/20 vectors & Biz 20 Hold queue)\n");
}

/* ============================================================================
 * 4. Bare JSON Stream Framer & oper_type=1 Envelope Rules
 * ============================================================================ */

typedef struct mock_auth_sink {
    char   last_out[4096];
    int    tx_count;
    int    pin_cb_count;
    char   last_pin[7];
    bool   auth_ok;
    bool   auth_failed;
    uint16_t fail_code;
} mock_auth_sink_t;

static int mock_auth_send(void *user, const uint8_t *data, size_t len) {
    mock_auth_sink_t *s = (mock_auth_sink_t *)user;
    assert(len < sizeof(s->last_out));
    memcpy(s->last_out, data, len);
    s->last_out[len] = '\0';
    s->tx_count++;
    return HICAR_OK;
}

static void mock_auth_pin(void *user, const char pin_code[7]) {
    mock_auth_sink_t *s = (mock_auth_sink_t *)user;
    memcpy(s->last_pin, pin_code, 7u);
    s->pin_cb_count++;
}

static void test_json_framer_and_oper1(void) {
    /* 4a. Sticky + fragmented + escaped-brace JSON stream */
    hicar_json_framer_t f;
    hicar_json_framer_reset(&f);
    const char *stream = "  {\"a\":\"{\\\"x\\\":1}\",\"b\":2}{\"c\":\"\\\\\"}";
    size_t slen = strlen(stream);
    char obj[256];
    size_t off = 0u, got_objs = 0u;
    for (size_t i = 0; i < slen; i++) {
        size_t consumed = 0u, olen = 0u;
        int r = hicar_json_framer_feed(&f, (const uint8_t *)(stream + i), 1u,
                                       &consumed, obj, sizeof(obj), &olen);
        assert(consumed == 1u);
        if (r == 1) {
            got_objs++;
            if (got_objs == 1u) assert(strcmp(obj, "{\"a\":\"{\\\"x\\\":1}\",\"b\":2}") == 0);
            if (got_objs == 2u) assert(strcmp(obj, "{\"c\":\"\\\\\"}") == 0);
        } else {
            assert(r == 0);
        }
        off += consumed;
    }
    assert(off == slen && got_objs == 2u);

    /* Reject leading non-'{' and >10240B overflow */
    size_t c = 0u, ol = 0u;
    assert(hicar_json_framer_feed(&f, (const uint8_t *)"[1,2]", 5u, &c, obj, sizeof(obj), &ol) == HICAR_ERR_PROTO);
    hicar_json_framer_reset(&f);
    uint8_t huge[HICAR_AUTH_JSON_MAX_BYTES + 16u];
    huge[0] = '{';
    memset(huge + 1u, ' ', sizeof(huge) - 1u);
    assert(hicar_json_framer_feed(&f, huge, sizeof(huge), &c, obj, sizeof(obj), &ol) == HICAR_ERR_OVERFLOW);

    /* 4b. oper_type=1 wired has_pin=true (3x resend reuses exact same PIN!) */
    hicar_identity_t id;
    assert(hicar_identity_init_defaults(&id) == HICAR_OK);
    hicar_auth_config_t cfg;
    hicar_auth_config_init(&cfg, &id);
    cfg.trust_path = ""; /* in-memory */

    mock_auth_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    hicar_auth_callbacks_t cbs = { mock_auth_send, mock_auth_pin, NULL, NULL, &sink };
    hicar_auth_t *auth = hicar_auth_create(&cfg, &cbs);
    assert(auth != NULL);

    const char *req_pin_true =
        "{\"version\":\"A_0\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":true,\\\"usb_connection\\\":true}\"}";
    char first_pin[7] = { 0 };
    for (int retry = 0; retry < 3; retry++) {
        assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_true, strlen(req_pin_true)) == HICAR_OK);
        cJSON *resp = cJSON_Parse(sink.last_out);
        assert(resp != NULL);
        const cJSON *jpin = cJSON_GetObjectItemCaseSensitive(resp, "pin_code");
        assert(cJSON_IsString(jpin) && strlen(jpin->valuestring) == 6u);
        if (retry == 0) {
            memcpy(first_pin, jpin->valuestring, 7u);
        } else {
            assert(strcmp(first_pin, jpin->valuestring) == 0);
        }
        const cJSON *jdata = cJSON_GetObjectItemCaseSensitive(resp, "data");
        assert(cJSON_IsString(jdata));
        cJSON *inner = cJSON_Parse(jdata->valuestring);
        assert(inner != NULL);
        assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(inner, "has_pin")));
        assert(strcmp(cJSON_GetObjectItemCaseSensitive(inner, "CONNECT_ABILITY_KEY")->valuestring, "2") == 0);
        assert(strcmp(cJSON_GetObjectItemCaseSensitive(inner, "CAR_MODE_ID")->valuestring, "00040A04") == 0);
        cJSON_Delete(inner);
        cJSON_Delete(resp);
    }
    assert(sink.pin_cb_count == 1 && strcmp(sink.last_pin, first_pin) == 0);

    /* 4c. oper_type=1 wired has_pin=false (STS reconnect): MUST NOT contain pin_code! */
    hicar_auth_reset_session(auth);
    const char *req_pin_false =
        "{\"version\":\"A_0\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":false,\\\"usb_connection\\\":true}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false, strlen(req_pin_false)) == HICAR_OK);
    cJSON *resp_sts = cJSON_Parse(sink.last_out);
    assert(resp_sts != NULL);
    assert(cJSON_GetObjectItemCaseSensitive(resp_sts, "pin_code") == NULL); /* STRICTLY FORBIDDEN */
    cJSON *inner_sts = cJSON_Parse(cJSON_GetObjectItemCaseSensitive(resp_sts, "data")->valuestring);
    assert(inner_sts != NULL && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(inner_sts, "has_pin")));
    cJSON_Delete(inner_sts);
    cJSON_Delete(resp_sts);

    /* 4d. Issue #3/#1 wired STS inform_error code=17 self-healing:
     *   - Enabled by default in wired mode
     *   - Forces has_pin=true + pin_code ONLY for the exact wired peer that failed
     *   - Different peer is NOT affected
     *   - Wireless mode is NEVER forced
     *   - Capped at 3 consecutive attempts per peer
     *   - Escape valve (disable) clears pending repair state
     *   - PAKE M1 carrying pkgName/serviceType does NOT alter wire output */
    {
        hicar_trust_identity_t self_rec;
        memset(&self_rec, 0, sizeof(self_rec));
        assert(hicar_auth_compute_service_id("com.huawei.hicar", "CarDevice",
                                             self_rec.service_id) == HICAR_OK);
        snprintf(self_rec.auth_id, sizeof(self_rec.auth_id), "%s", id.device_id_hex);
        memset(self_rec.priv_seed, 0x42, sizeof(self_rec.priv_seed));
        assert(ed25519_seed_public_key(self_rec.pub_key, self_rec.priv_seed) == 1);
        assert(hicar_trust_store_put_identity(hicar_auth_get_trust_store(auth), &self_rec) == HICAR_OK);

        const char *peer_a_id =
            "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100";
        hicar_trust_peer_t peer_rec;
        memset(&peer_rec, 0, sizeof(peer_rec));
        memcpy(peer_rec.service_id, self_rec.service_id, 32u);
        snprintf(peer_rec.auth_id, sizeof(peer_rec.auth_id), "%s", peer_a_id);
        memset(peer_rec.pub_key, 0x24, sizeof(peer_rec.pub_key));
        peer_rec.user_type = 1;
        assert(hicar_trust_store_put_peer(hicar_auth_get_trust_store(auth), &peer_rec) == HICAR_OK);

        const char *m17_sfx =
            "{\"authForm\":0,\"message\":17,\"payload\":{"
            "\"challenge\":\"2AB36344F8A6B097DA6F42AB259C6871\","
            "\"epk\":\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\","
            "\"operationCode\":2,"
            "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
            "\"pkgName\":\"com.huawei.hicar\",\"serviceType\":\"53465854455354\","
            "\"peerUserType\":\"1\",\"keyLength\":\"16\"}}";
        const char *err17 = "{\"message\":32896, \"payload\":{\"errorCode\":17}}";
        const char *req_other_peer =
            "{\"version\":\"A_0\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
            "\\\"11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF\\\","
            "\\\"has_pin\\\":false,\\\"usb_connection\\\":true}\"}";
        char out4[4096];
        int hc_res4 = -1;

        /* Enabled by default */
        assert(hicar_auth_is_sts_code17_repair_enabled(auth));

        /* Wireless inform_error 17 MUST NOT request wired repair */
        hicar_auth_set_wireless_mode(auth, true, false);
        hicar_auth_reset_session(auth);
        assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        assert(hc_res4 == HICHAIN_RES_PROCESSING);
        assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        assert(hc_res4 == HICHAIN_RES_END_FAILED && out4[0] == '\0');
        hicar_auth_set_wireless_mode(auth, false, false);
        hicar_auth_reset_session(auth);
        assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false,
                                     strlen(req_pin_false)) == HICAR_OK);
        cJSON *resp_wl = cJSON_Parse(sink.last_out);
        assert(resp_wl != NULL);
        assert(cJSON_GetObjectItemCaseSensitive(resp_wl, "pin_code") == NULL);
        cJSON_Delete(resp_wl);

        /* Wired inform_error 17 forces PAKE re-pair ONLY for peer A, capped at 3 attempts */
        for (int attempt = 1; attempt <= 3; attempt++) {
            hicar_auth_reset_session(auth);
            assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hc_res4 == HICHAIN_RES_PROCESSING);
            /* Trust store MUST NOT be polluted by unauthenticated STS M17 */
            assert(hicar_auth_get_trust_store(auth)->identity_count == 1u);
            assert(hicar_auth_get_trust_store(auth)->peer_count == 1u);
            assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hc_res4 == HICHAIN_RES_END_FAILED);

            /* Different peer B MUST NOT be forced */
            hicar_auth_reset_session(auth);
            assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_other_peer,
                                         strlen(req_other_peer)) == HICAR_OK);
            cJSON *resp_b = cJSON_Parse(sink.last_out);
            assert(resp_b != NULL);
            assert(cJSON_GetObjectItemCaseSensitive(resp_b, "pin_code") == NULL);
            cJSON_Delete(resp_b);

            /* Same peer A MUST receive has_pin=true + 6-digit pin_code */
            hicar_auth_reset_session(auth);
            assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false,
                                         strlen(req_pin_false)) == HICAR_OK);
            cJSON *resp_repair = cJSON_Parse(sink.last_out);
            assert(resp_repair != NULL);
            const cJSON *jpin_repair = cJSON_GetObjectItemCaseSensitive(resp_repair, "pin_code");
            assert(cJSON_IsString(jpin_repair) && strlen(jpin_repair->valuestring) == 6u);
            cJSON *inner_repair = cJSON_Parse(
                cJSON_GetObjectItemCaseSensitive(resp_repair, "data")->valuestring);
            assert(inner_repair != NULL &&
                   cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(inner_repair, "has_pin")));
            cJSON_Delete(inner_repair);
            cJSON_Delete(resp_repair);
        }

        /* 4th consecutive failure on same peer A MUST be capped (no forced pin_code) */
        hicar_auth_reset_session(auth);
        assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        assert(hc_res4 == HICHAIN_RES_PROCESSING);
        assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        assert(hc_res4 == HICHAIN_RES_END_FAILED);
        hicar_auth_reset_session(auth);
        assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false,
                                     strlen(req_pin_false)) == HICAR_OK);
        cJSON *resp_cap = cJSON_Parse(sink.last_out);
        assert(resp_cap != NULL);
        assert(cJSON_GetObjectItemCaseSensitive(resp_cap, "pin_code") == NULL);
        cJSON_Delete(resp_cap);

        /* Escape valve OFF clears state and blocks further repair */
        hicar_auth_set_sts_code17_repair(auth, false);
        assert(!hicar_auth_is_sts_code17_repair_enabled(auth));
        hicar_auth_reset_session(auth);
        assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
        hicar_auth_reset_session(auth);
        assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false,
                                     strlen(req_pin_false)) == HICAR_OK);
        cJSON *resp_off = cJSON_Parse(sink.last_out);
        assert(resp_off != NULL);
        assert(cJSON_GetObjectItemCaseSensitive(resp_off, "pin_code") == NULL);
        cJSON_Delete(resp_off);

        /* Re-enable and verify PAKE M1 carrying pkgName/serviceType produces identical 32769 output */
        hicar_auth_set_sts_code17_repair(auth, true);
        seq_rng_t r1, r2;
        seq_rng_init(&r1, "issue3-pake-diag");
        seq_rng_init(&r2, "issue3-pake-diag");
        char out_plain[4096], out_sfx[4096];
        int res1 = -1, res2 = -1;
        hicar_auth_reset_session(auth);
        hicar_auth_set_rng(auth, seq_rng_next, &r1);
        assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, "024680") == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(
                   auth,
                   "{\"message\":1,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
                   "\"support256mod\":true,\"operationCode\":1}}",
                   out_plain, sizeof(out_plain), &res1) == HICAR_OK);
        hicar_auth_reset_session(auth);
        hicar_auth_set_rng(auth, seq_rng_next, &r2);
        assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, "024680") == HICAR_OK);
        assert(hicar_auth_process_hichain_msg(
                   auth,
                   "{\"message\":1,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
                   "\"support256mod\":true,\"operationCode\":1,"
                   "\"pkgName\":\"com.huawei.hicar\",\"serviceType\":\"53465854455354\"}}",
                   out_sfx, sizeof(out_sfx), &res2) == HICAR_OK);
        assert(res1 == HICHAIN_RES_PROCESSING && res2 == HICHAIN_RES_PROCESSING);
        assert(strcmp(out_plain, out_sfx) == 0);

        /* Experimental Issue #3 r6: identity rotation MAC helper, trust prune, and state machine */
        {
            const uint8_t cur_dummy[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
            const uint8_t r_zero[6]    = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
            const uint8_t r_same[6]    = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
            const uint8_t r_norm[6]    = { 0xF3, 0x12, 0x34, 0x56, 0x78, 0x9A };
            uint8_t out_m[6];
            assert(hicar_identity_generate_rotated_bt_mac(cur_dummy, r_zero, out_m) == HICAR_OK);
            assert((out_m[0] & 0x03u) == 0x02u && memcmp(out_m, cur_dummy, 6u) != 0);
            assert(hicar_identity_generate_rotated_bt_mac(cur_dummy, r_same, out_m) == HICAR_OK);
            assert((out_m[0] & 0x03u) == 0x02u && memcmp(out_m, cur_dummy, 6u) != 0);
            assert(hicar_identity_generate_rotated_bt_mac(cur_dummy, r_norm, out_m) == HICAR_OK);
            assert(out_m[0] == 0xF2u && out_m[5] == 0x9Au);
            hicar_identity_t id_old, id_new;
            assert(hicar_identity_init(&id_old, "00040A04", cur_dummy, "192.168.66.150", 7200u) == HICAR_OK);
            assert(hicar_identity_init(&id_new, "00040A04", out_m, "192.168.66.150", 7200u) == HICAR_OK);
            assert(strcmp(id_old.device_id_hex, id_new.device_id_hex) != 0);

            /* Targeted trust prune must delete ONLY target peer/identity, keeping peer B */
            hicar_trust_store_t ts;
            hicar_trust_store_init(&ts);
            hicar_trust_identity_t tid_a, tid_b;
            memset(&tid_a, 0, sizeof(tid_a));
            memset(&tid_b, 0, sizeof(tid_b));
            snprintf(tid_a.auth_id, sizeof(tid_a.auth_id), "%s", id_old.device_id_hex);
            snprintf(tid_b.auth_id, sizeof(tid_b.auth_id), "%s", id_new.device_id_hex);
            assert(hicar_trust_store_put_identity(&ts, &tid_a) == HICAR_OK);
            assert(hicar_trust_store_put_identity(&ts, &tid_b) == HICAR_OK);
            hicar_trust_peer_t tp_a, tp_b;
            memset(&tp_a, 0, sizeof(tp_a));
            memset(&tp_b, 0, sizeof(tp_b));
            snprintf(tp_a.auth_id, sizeof(tp_a.auth_id), "%s", peer_a_id);
            snprintf(tp_b.auth_id, sizeof(tp_b.auth_id), "%s", "1111111111111111222222222222222233333333333333334444444444444444");
            assert(hicar_trust_store_put_peer(&ts, &tp_a) == HICAR_OK);
            assert(hicar_trust_store_put_peer(&ts, &tp_b) == HICAR_OK);
            assert(hicar_trust_store_remove_peer(&ts, peer_a_id) == 1u);
            assert(hicar_trust_store_remove_identity(&ts, id_old.device_id_hex) == 1u);
            assert(ts.peer_count == 1u && strcmp(ts.peers[0].auth_id, tp_b.auth_id) == 0);
            assert(ts.identity_count == 1u && strcmp(ts.identities[0].auth_id, tid_b.auth_id) == 0);

            /* Rotation request state machine:
             * 1) Disabled -> never triggers even after ignored forced repair
             * 2) 1st code=17 (no forced repair yet) -> MUST NOT trigger
             * 3) 2nd code=17 AFTER forced has_pin=true session -> triggers once with peer A ID
             * 4) Wireless code=17 -> MUST NOT trigger */
            char got_peer[HICAR_AUTH_ID_BYTES + 1u];
            hicar_auth_set_code17_id_rotate(auth, false);
            assert(!hicar_auth_is_code17_id_rotate_enabled(auth));
            hicar_auth_reset_session(auth);
            assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(!hicar_auth_consume_code17_id_rotate(auth, got_peer, sizeof(got_peer)));
            hicar_auth_reset_session(auth);
            assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false, strlen(req_pin_false)) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(!hicar_auth_consume_code17_id_rotate(auth, got_peer, sizeof(got_peer)));

            hicar_auth_set_code17_id_rotate(auth, true);
            assert(hicar_auth_is_code17_id_rotate_enabled(auth));
            hicar_auth_set_sts_code17_repair(auth, false);
            hicar_auth_set_sts_code17_repair(auth, true);
            /* Attempt 1: initial code=17 -> arms forced repair, MUST NOT trigger rotation */
            hicar_auth_reset_session(auth);
            assert(hicar_auth_set_peer_and_pin(auth, peer_a_id, NULL) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(!hicar_auth_consume_code17_id_rotate(auth, got_peer, sizeof(got_peer)));
            /* Attempt 2: forced repair active, phone ignores PIN and sends STS M17 -> code=17 -> MUST trigger once */
            hicar_auth_reset_session(auth);
            assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_pin_false, strlen(req_pin_false)) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, m17_sfx, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            assert(hicar_auth_process_hichain_msg(auth, err17, out4, sizeof(out4), &hc_res4) == HICAR_OK);
            got_peer[0] = '\0';
            assert(hicar_auth_consume_code17_id_rotate(auth, got_peer, sizeof(got_peer)));
            assert(strcmp(got_peer, peer_a_id) == 0);
            assert(!hicar_auth_consume_code17_id_rotate(auth, got_peer, sizeof(got_peer)));
        }
    }

    hicar_auth_destroy(auth);
    printf("[PASS] 4. Bare JSON stream framer + oper_type=1 (3x PIN reuse & has_pin=false guard)\n");
}

/* ============================================================================
 * 5. OpenHC accessory-vectors.json: PAKE+Exchange (4aaa3341...) + trust.json + STS (1670f56a...)
 * ============================================================================ */

static void test_openhc_pake_sts_vectors_and_trust_roundtrip(void) {
    const char *trust_file = "build/host/test_hicar_trust.json";
    remove(trust_file);

    hicar_identity_t car_id;
    assert(hicar_identity_init_defaults(&car_id) == HICAR_OK);
    snprintf(car_id.device_id_hex, sizeof(car_id.device_id_hex),
             "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");

    seq_rng_t pair_rng;
    seq_rng_init(&pair_rng, "openhc-vector/pair/car");

    hicar_auth_config_t cfg;
    hicar_auth_config_init(&cfg, &car_id);
    cfg.trust_path   = trust_file;
    cfg.pkg_name     = "org.example.auth";
    cfg.service_type = "EXAMPLE";
    cfg.rng_fn       = seq_rng_next;
    cfg.rng_user     = &pair_rng;

    hicar_auth_t *auth = hicar_auth_create(&cfg, NULL);
    assert(auth != NULL);
    /* OpenHC CVectorsTest draws car's long-term Ed25519 seed (32B, block 0 of openhc-vector/pair/car)
     * when initializing the accessory identity prior to M1; blocks 1..3 then supply salt/challenge/esk/nonce. */
    {
        hicar_trust_identity_t car_ident;
        memset(&car_ident, 0, sizeof(car_ident));
        assert(hicar_auth_compute_service_id("org.example.auth", "EXAMPLE", car_ident.service_id) == HICAR_OK);
        snprintf(car_ident.auth_id, sizeof(car_ident.auth_id), "%s", car_id.device_id_hex);
        assert(seq_rng_next(&pair_rng, car_ident.priv_seed, 32u) == HICAR_OK);
        assert(ed25519_seed_public_key(car_ident.pub_key, car_ident.priv_seed) == 1);
        assert(hicar_trust_store_put_identity(hicar_auth_get_trust_store(auth), &car_ident) == HICAR_OK);
    }
    assert(hicar_auth_set_peer_and_pin(
               auth,
               "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
               "024680") == HICAR_OK);

    char out[4096];
    int hc_res = -1;

    /* ---- Vector A Step 1: Phone M1 -> Car M32769 (PROCESSING) ---- */
    const char *pair_m1 =
        "{\"message\":1,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"support256mod\":true,\"operationCode\":1}}";
    const char *exp_32769 =
        "{\"message\":32769,\"payload\":{\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"challenge\":\"4154BDA02D7D27FBB75833D764DD1836\","
        "\"salt\":\"1D16253295DC7913E107358E2FEEB494\","
        "\"epk\":\"97CA57DDDE06A5224E91CED97A22F698668CE511DC45A2A07BBBEA4B14D4AA9A"
        "85939F7AF2796F5DCE14D49AE4B46BCBA04D6F115003531C4C3EC1ACC441401C"
        "672B9B3CCF49AFE5CF00DB07D93030E97BE360D010E66ED829A0073512119E13"
        "BC1802C3F407FFC70E48DE9D3D7E6AEA299AE75AC03D36DAC1E6FEEC78F634F2"
        "D03CEBAD0CF9DEAC3457BB4FE2D157CE70C3B949F6696AF050B2DEBEC2B17B1E"
        "DEAB90B750166C47A85B9CB7D0C9484A3FD2ABB0A900382404310B6DCA35CE40"
        "5220EBF4CA33706A4FD1E7553D6AEE4181D25E0F68282D9F1DA7928736822F1E"
        "FACBC2B7829DAEF9CCDC87978726C31B1E4F4E9FC98E3B1CA84D1576233629F0"
        "0BBA932850A75CC9F467274D28407E9643F8382CE6E3E8FA51D36E73C24B2EEA"
        "486ADA7EABC73ABAE9F6E5246BCC701196A44CCE32BB0220F8356BC399F3C05A"
        "EB76A6D4192849AE0F9D80CFC8AA9D7B2283CFBDB6129B4A9869E5E6846D609B"
        "099C606EFA886BD87A43059ADA166E986F83A112CD6693DD9F40FB9A01CA5BF4\"}}";
    assert(hicar_auth_process_hichain_msg(auth, pair_m1, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING);
    assert(strcmp(out, exp_32769) == 0);

    /* ---- Vector A Step 2: Phone M2 -> Car M32770 (KEY_AGREEMENT_END, NOT finished!) ---- */
    const char *pair_m2 =
        "{\"message\":2,\"payload\":{"
        "\"kcfData\":\"7FEE20238A4D6998158F64ED897A4456EA86523B8CBB9D17558971EF28845AA2\", "
        "\"challenge\":\"C4156B223103A04C5980523E827EF651\", "
        "\"epk\":\"53EB3FD10F36A66B01A127D277A190E5BA0926236DDBA74571EDF2B5677606C8"
        "578ECD4D13B9449CC3008D43489A372E06A9678E68A62CBE77EB85B7BBBCA837"
        "2034C5BE0D0878CDF3AB2CF9B0316216D24413AA21BD473B9EC75B3B8D8B5E8D"
        "F178F9D2799D43B0D804EC7E752A741A4AE631C4FB249F2B22082290513468E5"
        "07C9951C986F5A8B3376331FF7D75A4F2BB54F3AAEC32453084D9330CD62ADC0"
        "B8D375B801B9E3E0BD0E63F2BEC265BB617A21FCCD3263AFAD8DFDDF2DC996EA"
        "79065F41F94688165C1B5EB47ECDCFE40EF9BFA5B7B5E73393335BF7D4144982"
        "564BD3177A6FF17C4348CF597169E72B8F4052F24EFD4572BF5F461511ACB54D"
        "8B4871A412FDD81378AAE149C9E25E46D1D0BA0EC95BC6AA34B3BF356F8F46FB"
        "EF852171E1DEB62891F5CC2750D37E9467D41F56AA0D96FD2700DA403045DF0F"
        "CB779D3B3020DD14549AF8303DA780493C8B936832E2E1C9C97F29BD2C168AD7"
        "94E817D84483B43C151007F38DC38293EFD41AC2A96DAD1EA631399431667629\"}}";
    const char *exp_32770 =
        "{\"message\":32770,\"payload\":{\"kcfData\":\"A2B360B2892D18B6995E7275694900391AF1DBACAADF0C19ACBEC3A90FE55224\"}}";
    assert(hicar_auth_process_hichain_msg(auth, pair_m2, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_KEY_AGREEMENT_END);
    assert(strcmp(out, exp_32770) == 0);
    uint8_t key_tmp[16];
    assert(!hicar_auth_get_session_key(auth, key_tmp)); /* MUST NOT release before M3 Exchange! */

    /* ---- Vector A Step 3: Phone M3 Exchange -> Car M32771 (END_SUCCESS) ---- */
    const char *pair_m3 =
        "{\"message\":3,\"payload\":{\"exAuthInfo\":"
        "\"09B9B37118E5DFA6571746BE0FA01CC724A99BFF83BE7BB415CE04471A0887DC"
        "D49FEEE07EE6EC70ED99880DBF0FE691C5CEEE97268B92452BC637DCD8E991B3"
        "894C1177A2D53585018B1D954F911C549256A9AD11532252C75ED1C925B40829"
        "5518D37B4054BDEEFF780AD0D4F64DD0A56DEA6E40966F5799562BDA05B6F20E"
        "38C240BD6F3B0AAEB92BD0EF5B2D4E63695870512F6E869C294DCBFB864C73B1"
        "3B7E267DD4F3AD033FFE8738F75C4B7C43BD5471D7F104E06137C8C0E1C219A3"
        "72824612E19FFE56FC491EB1C4815899DF118662A31FE6342BF874629D57DACE"
        "5442D74D522A5CEAB28F67F5F47212111E872D2EB20A4B6A2DDEE85B77892148"
        "E52E5E5D291ED8EF6B396D6C413982557BD10DB85437AB2C35CB4722DB5D20B3"
        "B34EEDF58B3E90378771393DFD544279011D93B96188\"}}";
    const char *exp_32771 =
        "{\"message\":32771,\"payload\":{\"exAuthInfo\":"
        "\"E0740DCCFDCA206180952F831E8297C083F56C63C5FBB358B51C6ECB5A42C70A"
        "781ED07BBFED4E05B9F4AB0B1B9030D1D9FF7829A186AF2083781A26DB3D8C07"
        "866639FF3A35BD7E48145DD408E2454E0152207F7731D343620F43FECAFC2868"
        "7D9EEE7C26CBE3E3FA07E47D8CB79E6203CFE113FD994E6B9E92D687319397F0"
        "B162F74CA40D3C27F47765FFCC4FC4B3AB029E5131D50F29FE39FF0C779B952B"
        "2A1BB7836F2E2221AF741197D086B5B05B2CE90CEA2E93B1216FDA218196FF35"
        "55DA4E3BD74DA67DBA113743D9E512DC92810215F4919102F5125565D140E3BD"
        "C963680F22B2DE1DEC86E879E0D6D3E4100C06AD13955138BAA8A8DDF2F84176"
        "3AED205ACEDFE3E9B882D522F5AD50FDD8CBA2EED1536441C239C02B61E98A23"
        "78A2B824740DEFD6DB8FF7090B73808098B2FDABDBAF\"}}";
    assert(hicar_auth_process_hichain_msg(auth, pair_m3, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_SUCCESS);
    assert(strcmp(out, exp_32771) == 0);

    uint8_t pair_key[16];
    char pair_key_hex[33];
    assert(hicar_auth_get_session_key(auth, pair_key));
    bytes_to_hex(pair_key, 16u, pair_key_hex);
    assert(strcmp(pair_key_hex, "4AAA3341D2F8238CEFAE3F118D1259DF") == 0);

    /* ---- Issue #1 Regression A: Same-instance PAKE+Exchange -> reset_session -> immediate STS ---- */
    seq_rng_t sts_rng;
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    hicar_auth_reset_session(auth);
    hicar_auth_set_rng(auth, seq_rng_next, &sts_rng);
    const char *sts_m17 =
        "{\"authForm\":0,\"message\":17,\"payload\":{"
        "\"challenge\":\"2AB36344F8A6B097DA6F42AB259C6871\","
        "\"epk\":\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\","
        "\"operationCode\":2,"
        "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"pkgName\":\"org.example.auth\","
        "\"serviceType\":\"4558414D504C45\","
        "\"peerAuthId\":\"4646454544444343424241413939383837373636353534343333323231313030"
        "4646454544444343424241413939383837373636353534343333323231313030\","
        "\"peerUserType\":\"1\",\"keyLength\":\"16\"}}";
    const char *exp_32785 =
        "{\"authForm\":0,\"message\":32785,\"payload\":{"
        "\"authData\":\"8DE4C8B37E7AA95E63890BDA37170D845854865D8519914D69892D7140845394"
        "2F3DF1C3DECA9310E39D4B1877884B3E5607F888D96C4930EFC4E91911DAB160C"
        "55B658CEFA5045A4D65E339446C66B15263F9B9A53249FCAD0224DE\","
        "\"challenge\":\"DD90E1D2EC67455501591F81B0AF1AC7\","
        "\"epk\":\"126B5A68A1F7027E037864E8A58ABA53A3C1874850C80D9839C723051AD28374\","
        "\"salt\":\"BBDB9EC23305E4F86AB36956756BF7F4\","
        "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"peerAuthId\":\"3030313132323333343435353636373738383939414142424343444445454646"
        "3030313132323333343435353636373738383939414142424343444445454646\","
        "\"peerUserType\":\"0\"}}";
    const char *sts_m18 =
        "{\"authForm\":0,\"message\":18,\"payload\":{\"authData\":"
        "\"B7342A5AD6D3C251A40901E30761194A32067DFCDC5E1FE6EBB4AD876DA79838"
        "00AC42BDA62406016F18E6F04B037707DED74FC4C0E62BF13C81D3FE568AC0AC"
        "3B1FDADF7E3AF01121B8A603687A656ADE972B9B6D9B89557286EF82\"}}";
    const char *exp_32786 =
        "{\"authForm\":0,\"message\":32786,\"payload\":{\"authReturn\":"
        "\"381D82CB2C9A4C740EEFA682F64979DD513EE7BFDF8A0332AABAAC7CA3\"}}";
    assert(hicar_auth_process_hichain_msg(auth, sts_m17, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING && strcmp(out, exp_32785) == 0);
    assert(hicar_auth_process_hichain_msg(auth, sts_m18, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_SUCCESS && strcmp(out, exp_32786) == 0);

    /* ---- Issue #1 Regression B: Mismatched pkgName/serviceType falls back safely to default_service_id ---- */
    hicar_auth_reset_session(auth);
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    const char *sts_m17_alt_sid =
        "{\"authForm\":0,\"message\":17,\"payload\":{"
        "\"challenge\":\"2AB36344F8A6B097DA6F42AB259C6871\","
        "\"epk\":\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\","
        "\"operationCode\":2,"
        "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"pkgName\":\"com.huawei.ohos.hicar.other\","
        "\"serviceType\":\"4849434152\","
        "\"peerAuthId\":\"4646454544444343424241413939383837373636353534343333323231313030"
        "4646454544444343424241413939383837373636353534343333323231313030\","
        "\"peerUserType\":\"1\",\"keyLength\":\"16\"}}";
    assert(hicar_auth_process_hichain_msg(auth, sts_m17_alt_sid, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING && strcmp(out, exp_32785) == 0);
    assert(hicar_auth_process_hichain_msg(auth, sts_m18, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_SUCCESS && strcmp(out, exp_32786) == 0);

    /* ---- Issue #1 Regression C: Untrusted peerAuthId MUST still be rejected (errorCode=4) ---- */
    hicar_auth_reset_session(auth);
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    const char *sts_m17_untrusted =
        "{\"authForm\":0,\"message\":17,\"payload\":{"
        "\"challenge\":\"2AB36344F8A6B097DA6F42AB259C6871\","
        "\"epk\":\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\","
        "\"operationCode\":2,"
        "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"pkgName\":\"com.huawei.ohos.hicar.other\","
        "\"serviceType\":\"4849434152\","
        "\"peerAuthId\":\"3939393939393939393939393939393939393939393939393939393939393939"
        "3939393939393939393939393939393939393939393939393939393939393939\","
        "\"peerUserType\":\"1\",\"keyLength\":\"16\"}}";
    assert(hicar_auth_process_hichain_msg(auth, sts_m17_untrusted, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_FAILED);
    assert(strcmp(out, "{\"message\":32896, \"payload\":{\"errorCode\":4}}") == 0);

    hicar_auth_destroy(auth);

    /* ---- Trust.json Persistence Round-Trip + Vector B (STS Reconnect) ---- */
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    cfg.rng_fn   = seq_rng_next;
    cfg.rng_user = &sts_rng;

    /* Create brand new auth instance that loads trust.json from disk! */
    hicar_auth_t *sts_auth = hicar_auth_create(&cfg, NULL);
    assert(sts_auth != NULL);
    assert(hicar_auth_get_trust_store(sts_auth)->identity_count == 1u);
    assert(hicar_auth_get_trust_store(sts_auth)->peer_count == 1u);

    /* ---- Vector B Step 1: Phone M17 -> Car M32785 (PROCESSING) ---- */
    assert(hicar_auth_process_hichain_msg(sts_auth, sts_m17, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING);
    assert(strcmp(out, exp_32785) == 0);

    /* ---- Vector B Step 2: Phone M18 -> Car M32786 (END_SUCCESS) ---- */
    assert(hicar_auth_process_hichain_msg(sts_auth, sts_m18, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_SUCCESS);
    assert(strcmp(out, exp_32786) == 0);

    uint8_t sts_key[16];
    char sts_key_hex[33];
    assert(hicar_auth_get_session_key(sts_auth, sts_key));
    bytes_to_hex(sts_key, 16u, sts_key_hex);
    assert(strcmp(sts_key_hex, "1670F56A004D6FE212EC389ADBC82AAC") == 0);

    /* ---- Dual compatibility: numeric peerUserType=1 & keyLength=32 ---- */
    hicar_auth_reset_session(sts_auth);
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    const char *sts_m17_num =
        "{\"authForm\":0,\"message\":17,\"payload\":{"
        "\"challenge\":\"2AB36344F8A6B097DA6F42AB259C6871\","
        "\"epk\":\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\","
        "\"operationCode\":2,"
        "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
        "\"pkgName\":\"org.example.auth\","
        "\"serviceType\":\"4558414D504C45\","
        "\"peerAuthId\":\"4646454544444343424241413939383837373636353534343333323231313030"
        "4646454544444343424241413939383837373636353534343333323231313030\","
        "\"peerUserType\":1,\"keyLength\":32}}";
    assert(hicar_auth_process_hichain_msg(sts_auth, sts_m17_num, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING && strcmp(out, exp_32785) == 0);

    /* ---- Receiving 0x8080 MUST abort without sending a reply (no error loop!) ---- */
    assert(hicar_auth_process_hichain_msg(sts_auth,
               "{\"message\":32896, \"payload\":{\"errorCode\":17}}",
               out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_FAILED && out[0] == '\0');
    assert(hicar_auth_get_state(sts_auth) == HICAR_AUTH_STATE_FAILED);

    /* ---- Wrong PIN in PAKE M2 MUST return 0x8080 errorCode=17 ---- */
    hicar_auth_reset_session(sts_auth);
    seq_rng_init(&pair_rng, "openhc-vector/pair/car");
    hicar_auth_set_rng(sts_auth, seq_rng_next, &pair_rng);
    assert(hicar_auth_set_peer_and_pin(
               sts_auth,
               "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100",
               "999999") == HICAR_OK); /* Wrong PIN */
    assert(hicar_auth_process_hichain_msg(sts_auth, pair_m1, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_PROCESSING);
    assert(hicar_auth_process_hichain_msg(sts_auth, pair_m2, out, sizeof(out), &hc_res) == HICAR_OK);
    assert(hc_res == HICHAIN_RES_END_FAILED);
    assert(strcmp(out, "{\"message\":32896, \"payload\":{\"errorCode\":17}}") == 0);

    /* ---- Verify trust.json rejects tampered Ed25519 pubkey on load ---- */
    hicar_trust_store_t bad_ts;
    assert(hicar_trust_store_load(&bad_ts, trust_file) == HICAR_OK);
    assert(bad_ts.identity_count == 1u);
    bad_ts.identities[0].pub_key[0] ^= 0xFFu; /* Corrupt pubkey != Ed25519(seed) */
    const char *bad_trust_file = "build/host/test_hicar_trust_bad.json";
    assert(hicar_trust_store_save(&bad_ts, bad_trust_file) == HICAR_OK);
    hicar_trust_store_t check_ts;
    assert(hicar_trust_store_load(&check_ts, bad_trust_file) == HICAR_OK);
    assert(check_ts.identity_count == 0u); /* Corrupted keypair rejected! */
    remove(bad_trust_file);
    remove(trust_file);

    hicar_auth_destroy(sts_auth);
    printf("[PASS] 5. OpenHC PAKE+Exchange (4aaa3341...) + trust.json roundtrip + STS (1670f56a...) + error guards\n");
}

/* ============================================================================
 * 6. Loopback TCP Server Smoke Test (Nearby + Auth sockets on 127.0.0.1)
 * ============================================================================ */

static void test_tcp_loopback_smoke(void) {
#ifdef _WIN32
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    hicar_identity_t id;
    assert(hicar_identity_init(&id, "00040A04", NULL, "127.0.0.1", 0u) == HICAR_OK);

    hicar_nearby_t *nb = hicar_nearby_create(&id, NULL);
    assert(nb != NULL);
    assert(hicar_nearby_set_connect_id(nb, "123456") == HICAR_OK);
    uint16_t nb_port = 0u;
    assert(hicar_nearby_listen(nb, "127.0.0.1", 0u, &nb_port) == HICAR_OK && nb_port > 0u);

#ifdef _WIN32
    SOCKET cli = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli != INVALID_SOCKET);
#else
    int cli = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli >= 0);
#endif
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(nb_port);
    assert(inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) == 1);
    assert(connect(cli, (struct sockaddr *)&dst, sizeof(dst)) == 0);

    /* Server polls, accepts, and automatically emits 15B TLV 15 connectId! */
    assert(hicar_nearby_poll(nb, 200) == HICAR_OK);
    uint8_t rx[32], exp_cid[15];
    hex_to_bytes("7F808080888F863132333435364AAC", exp_cid, 15u);
    int r = (int)recv(cli, (char *)rx, (int)sizeof(rx), 0);
    assert(r == 15 && memcmp(rx, exp_cid, 15u) == 0);

#ifdef _WIN32
    closesocket(cli);
#else
    close(cli);
#endif
    hicar_nearby_destroy(nb);

    /* Also exercise hicar_auth TCP server (listen/poll/oper_type=1) + usb_ncm net_only lifecycle */
    hicar_usb_ncm_config_t ucfg;
    hicar_usb_ncm_config_init(&ucfg);
    ucfg.identity_conf_path = "";
    ucfg.net_only           = true;
    hicar_usb_ncm_t *ncm = hicar_usb_ncm_create(&ucfg, NULL);
    assert(ncm != NULL);
    assert(hicar_usb_ncm_start(ncm) == HICAR_OK);
    assert(hicar_usb_ncm_is_ready(ncm));
    assert(!hicar_usb_ncm_is_apple_present(ncm));
    hicar_usb_ncm_stop(ncm);
    assert(!hicar_usb_ncm_is_ready(ncm));
    hicar_usb_ncm_destroy(ncm);

    hicar_auth_config_t acfg;
    hicar_auth_config_init(&acfg, &id);
    acfg.trust_path = "";
    acfg.fixed_pin  = "024680";
    hicar_auth_t *auth = hicar_auth_create(&acfg, NULL);
    assert(auth != NULL);
    uint16_t auth_port = 0u;
    assert(hicar_auth_listen(auth, "127.0.0.1", 0u, &auth_port) == HICAR_OK && auth_port > 0u);
#ifdef _WIN32
    SOCKET acli = socket(AF_INET, SOCK_STREAM, 0);
    assert(acli != INVALID_SOCKET);
#else
    int acli = socket(AF_INET, SOCK_STREAM, 0);
    assert(acli >= 0);
#endif
    dst.sin_port = htons(auth_port);
    assert(connect(acli, (struct sockaddr *)&dst, sizeof(dst)) == 0);
    assert(hicar_auth_poll(auth, 200) == HICAR_OK);
    const char *op1 =
        "{\"version\":\"A_0\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":true,\\\"usb_connection\\\":true}\"}";
    assert(send(acli, op1, (int)strlen(op1), 0) == (int)strlen(op1));
    assert(hicar_auth_poll(auth, 200) == HICAR_OK);
    char arx[1024];
    int ar = (int)recv(acli, arx, (int)sizeof(arx) - 1, 0);
    assert(ar > 0);
    arx[ar] = '\0';
    assert(strstr(arx, "\"pin_code\":\"024680\"") != NULL);
#ifdef _WIN32
    closesocket(acli);
#else
    close(acli);
#endif
    hicar_auth_destroy(auth);

    printf("[PASS] 6. Nearby & Auth loopback TCP server + USB/NCM net_only smoke test (nb=%u auth=%u)\n",
           (unsigned)nb_port, (unsigned)auth_port);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    hicar_log_init(NULL, HICAR_LOG_WARN, true);
    test_carinfo_and_usb_ncm();
    test_ea_and_crc16();
    test_nearby_protocol_and_hold_queue();
    test_json_framer_and_oper1();
    test_openhc_pake_sts_vectors_and_trust_roundtrip();
    test_tcp_loopback_smoke();
    printf("ALL HICAR CRYPTO, NEARBY & USB/NCM WIRE VECTOR TESTS PASSED 100%%!\n");
    return 0;
}
