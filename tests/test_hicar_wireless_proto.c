/**
 * @file test_hicar_wireless_proto.c
 * @brief Comprehensive verification suite for Huawei HiCar Wireless Protocol
 *        (P20 Pro HarmonyOS 3.0 & HarmonyOS 4/5/6) and P2878 `bcm0` 5GHz SoftAP:
 *   1. OpenHC/HiPlay wire vectors: 5GHz capability bitmap, cmd=1/2/7, BT RFCOMM TLV4+UUID,
 *      Hotspot/Direct connection strings, QR URL builder.
 *   2. End-to-end passive first-pairing (P20 Pro HarmonyOS 3.0): Ch2 BT RFCOMM + FE36
 *      3072-bit SPEKE/Exchange + 5GHz negotiation + Hotspot tag=3 + real loopback TCP Ch3 +
 *      Biz 20 pass-through + BT drop resilience + tag=5->6 graceful disconnect.
 *   3. End-to-end active reconnect: Ch2 initiator + cmd=3/4 remote SCN + passwordless STS
 *      reconnect + active reconnect has_pin=true repair guard + untrusted !has_pin reject.
 *   4. `ap.config.bcm0` parser, `/tmp/hicar_wireless_info.json`, `last_peer_bt.txt`, and
 *      zero-plaintext-PSK leak audit across both JSON and debug logs.
 *   5. P2878 OpenBSD 4.x `pfctl` RAM merge (preserving `bcm2:2012/8080`, `50421`, `ncm0`,
 *      `carplay0`, AND ICCOA `57209/15550`), idempotency, queue stripping & 30s keepalive.
 *   6. Bidirectional interlocks: sticky `carPlayYield` ignored, real CarPlay/ICCOA yield,
 *      `/tmp/proj_owner.state` non-interference with `iccoa*`, and loopback `castd /stop`.
 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET t_sock_t;
#define T_INVALID_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int t_sock_t;
#define T_INVALID_SOCK (-1)
#endif

#include "mbedtls/sha256.h"
#include "ed25519_seed.h"
#include "cJSON.h"

#include "hicar_common.h"
#include "hicar_usb_ncm.h"
#include "hicar_nearby.h"
#include "hicar_auth.h"
#include "hicar_wifi_ap.h"

/* ============================================================================
 * Common Test Helpers & OpenHC Deterministic SequenceRandom
 * ============================================================================ */

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    assert(strlen(hex) == n * 2u);
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0u;
        assert(sscanf(hex + i * 2u, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

static void bytes_to_hex_lower(const uint8_t *in, size_t n, char *out) {
    static const char k_h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2u]      = k_h[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_h[in[i] & 0x0Fu];
    }
    out[n * 2u] = '\0';
}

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

static size_t read_entire_file(const char *path, char *buf, size_t cap) {
    buf[0] = '\0';
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0u;
    size_t n = fread(buf, 1u, cap - 1u, fp);
    buf[n] = '\0';
    fclose(fp);
    return n;
}

static void write_text_file(const char *path, const char *text) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    assert(fwrite(text, 1u, strlen(text), fp) == strlen(text));
    fclose(fp);
}

static void t_sock_close(t_sock_t s) {
    if (s == T_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

/* ============================================================================
 * Suite 1: Wireless Wire Vectors (DataChannel cmd=1/2/7, RFCOMM TLV4, Hotspot, QR)
 * ============================================================================ */

static void test_suite1_wireless_wire_vectors(void) {
    /* 1a. Real 2026-11-22 Huawei Mate 70 DataChannel request (33B payload from OpenHC) */
    uint8_t mate70_pl[33];
    hex_to_bytes("819f83839c818182818381848186818c7fbf857f83878089808b808a8091819280", mate70_pl, 33u);
    hicar_nearby_data_chan_req_t dreq;
    assert(hicar_nearby_parse_data_chan_req(mate70_pl, sizeof(mate70_pl), &dreq) == HICAR_OK);
    assert(dreq.data_channel == 3u);
    assert(dreq.cap.has_can_be_go && dreq.cap.can_be_go);
    assert(dreq.cap.has_can_be_gc && dreq.cap.can_be_gc);
    assert(dreq.cap.has_supports_2g && dreq.cap.supports_2g);
    assert(dreq.cap.has_supports_5g && dreq.cap.supports_5g);
    assert(dreq.cap.has_channel_bitmap && dreq.cap.channel_bitmap == 0x1FFu);
    assert(dreq.cap.unparsed_from == -1);
    assert(hicar_nearby_wifi_cap_can_use(&dreq.cap, 5180u));
    assert(hicar_nearby_wifi_cap_can_use(&dreq.cap, 5745u));

    /* 1b. >4B channel bitmap (5B varint63) + unknown long tag + partial unreadable tail */
    uint8_t cap_long[17];
    hex_to_bytes("83819401020304818481857f7f7f7f81", cap_long, 16u);
    hicar_nearby_wifi_cap_t cap_l;
    assert(hicar_nearby_parse_wifi_cap(cap_long, 16u, &cap_l) == HICAR_OK);
    assert(cap_l.has_supports_2g && cap_l.supports_2g);
    assert(cap_l.has_supports_5g && cap_l.supports_5g);
    assert(cap_l.has_channel_bitmap && cap_l.channel_bitmap == 0x1FFFFFFFull);
    assert(cap_l.unparsed_from == -1);

    uint8_t cap_tail[14] = { 0x83, 0x81, 0x84, 0x81, 0x95, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    hicar_nearby_wifi_cap_t cap_t;
    assert(hicar_nearby_parse_wifi_cap(cap_tail, sizeof(cap_tail), &cap_t) == HICAR_OK);
    assert(cap_t.has_supports_2g && cap_t.supports_2g);
    assert(cap_t.has_supports_5g && cap_t.supports_5g);
    assert(cap_t.unparsed_from == 4);

    /* 1c. Exact DataChannel cmd=2 response payloads (OpenHC WirelessMessagesTest vectors) */
    uint8_t pl[64];
    size_t plen = 0u;
    char hex_out[128];

    assert(hicar_nearby_build_data_chan_resp_payload(3u, HICAR_NEARBY_DATA_RES_OK,
                                                     HICAR_NEARBY_ROLE_GO, 5745u,
                                                     pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "8287838183830171ac") == 0);

    assert(hicar_nearby_build_data_chan_resp_payload(3u, HICAR_NEARBY_DATA_RES_OK,
                                                     HICAR_NEARBY_ROLE_GO, 2437u,
                                                     pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "828783818383010593") == 0);

    assert(hicar_nearby_build_data_chan_resp_payload(3u, HICAR_NEARBY_DATA_RES_OK,
                                                     HICAR_NEARBY_ROLE_GO, 5180u,
                                                     pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "828783818383013ca8") == 0);

    assert(hicar_nearby_build_data_chan_resp_payload(3u, HICAR_NEARBY_DATA_RES_BUSY,
                                                     0u, 0u, pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "82828382") == 0);

    assert(hicar_nearby_build_data_chan_resp_payload(3u, HICAR_NEARBY_DATA_RES_NO_CHAN,
                                                     0u, 0u, pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "8283837f81") == 0);

    /* 1d. DataChannel cmd=7 result parse (OK + refused + malformed rejection) */
    uint8_t res_ok_pl[9], res_ref_pl[5];
    hex_to_bytes("8787838183830271ac", res_ok_pl, 9u);
    hicar_nearby_data_chan_result_t dres;
    assert(hicar_nearby_parse_data_chan_result(res_ok_pl, 9u, &dres) == HICAR_OK);
    assert(dres.data_channel == 3u && dres.result == 1u &&
           dres.has_detail && dres.peer_role == 2u && dres.freq_mhz == 5745u);

    hex_to_bytes("8783837f81", res_ref_pl, 5u);
    assert(hicar_nearby_parse_data_chan_result(res_ref_pl, 5u, &dres) == HICAR_OK);
    assert(dres.data_channel == 3u && dres.result == 255u && !dres.has_detail);

    /* 1e. BT RFCOMM TLV 4 socket response with 16B FE36 UUID (OpenHC exact vector) */
    hicar_nearby_sock_req_t rf_req;
    memset(&rf_req, 0, sizeof(rf_req));
    rf_req.outer_type  = HICAR_NEARBY_OUTER_MSG;
    rf_req.channel     = HICAR_NEARBY_CHANNEL_BT;
    rf_req.business_id = HICAR_BIZ_HICAR_AUTH;
    snprintf(rf_req.tag, sizeof(rf_req.tag), "%s", "hicarAuth");
    rf_req.protocol    = HICAR_NEARBY_PROTO_RFCOMM;
    assert(hicar_nearby_build_rfcomm_sock_resp_payload(0u, 4u, &rf_req, HICAR_NEARBY_UUID_FE36,
                                                       pl, sizeof(pl), &plen) == HICAR_OK);
    bytes_to_hex_lower(pl, plen, hex_out);
    assert(strcmp(hex_out, "84a0808482938968696361724175746880900000fe3600001000800000805f9b34fb") == 0);

    hicar_nearby_sock_resp_t rf_parsed;
    assert(hicar_nearby_parse_sock_resp(2u, pl, plen, &rf_parsed) == HICAR_OK);
    assert(rf_parsed.status == 0u && rf_parsed.port == 4u && rf_parsed.channel == 2u &&
           rf_parsed.business_id == 19u && rf_parsed.protocol == 0u &&
           rf_parsed.has_uuid && rf_parsed.uuid_raw_len == 16u &&
           memcmp(rf_parsed.uuid_raw, HICAR_NEARBY_UUID_FE36, 16u) == 0);

    /* 1f. Hotspot & Direct connection strings (P2878 bcm0 Ch36 5180MHz + backslash escape) */
    hicar_nearby_wifi_conn_info_t hs;
    memset(&hs, 0, sizeof(hs));
    hs.mode     = HICAR_NEARBY_WIFI_HOTSPOT;
    snprintf(hs.phone_ip, sizeof(hs.phone_ip), "10.174.189.2");
    snprintf(hs.ssid, sizeof(hs.ssid), "\"VW\\Touareg_5G\"");
    snprintf(hs.bssid, sizeof(hs.bssid), "AA:BB:CC:DD:EE:FF");
    snprintf(hs.passphrase, sizeof(hs.passphrase), "12345678");
    hs.freq_mhz = 5180u;
    hs.tcp_port = 7200u;
    hs.channel  = 36;
    snprintf(hs.car_ip, sizeof(hs.car_ip), "10.174.189.1");

    char conn_str[256];
    assert(hicar_nearby_format_wifi_conn_info(&hs, conn_str, sizeof(conn_str)) == HICAR_OK);
    assert(strcmp(conn_str,
                  "10.174.189.2##VW\\\\Touareg_5G\naa:bb:cc:dd:ee:ff\n12345678\n5180\n1##version:3##7200##0##hicarApIp:10.174.189.1") == 0);

    hicar_nearby_wifi_conn_info_t hs_back;
    assert(hicar_nearby_parse_wifi_conn_info(conn_str, &hs_back) == HICAR_OK);
    assert(hs_back.mode == HICAR_NEARBY_WIFI_HOTSPOT && strcmp(hs_back.ssid, "VW\\Touareg_5G") == 0 &&
           strcmp(hs_back.bssid, "aa:bb:cc:dd:ee:ff") == 0 && hs_back.freq_mhz == 5180u &&
           hs_back.tcp_port == 7200u && hs_back.channel == 36 &&
           strcmp(hs_back.car_ip, "10.174.189.1") == 0);

    /* Reject malformed Hotspot strings (bad IPv4, non-zero ipAssignType that disables DHCP!) */
    assert(hicar_nearby_parse_wifi_conn_info("10.174.189.02##VW\naa:bb:cc:dd:ee:ff\n12345678\n5180\n1##version:3##7200##0##hicarApIp:10.174.189.1", &hs_back) != HICAR_OK);
    assert(hicar_nearby_parse_wifi_conn_info("10.174.189.2##VW\naa:bb:cc:dd:ee:ff\n12345678\n5180\n1##version:3##7200##6##hicarApIp:10.174.189.1", &hs_back) != HICAR_OK);

    /* 1g. Pairing QR URL format + placeholder MAC guard */
    char qr[256];
    assert(hicar_wifi_build_qr_url("VW Touareg", "0a:1b:2c:3d:4e:5f", "00040A04",
                                   "024680", true, qr, sizeof(qr)) == HICAR_OK);
    assert(strcmp(qr,
                  "hicar://car/connect?devicename=VW_Touareg&mac=0A:1B:2C:3D:4E:5F&moduleid=00040A&submoduleid=04&pin=024680&ability=6") == 0);
    assert(hicar_wifi_build_qr_url("VW Touareg", "02:00:00:00:00:00", "00040A04",
                                   "024680", true, qr, sizeof(qr)) == HICAR_ERR_INVAL);
    assert(hicar_wifi_build_qr_url("VW Touareg", "0A:1B:2C:3D:4E:5F", "00040A04",
                                   "12345a", true, qr, sizeof(qr)) == HICAR_ERR_INVAL);

    printf("[PASS] 1. Wireless wire vectors (Mate 70 cap, cmd=1/2/7, BT TLV4+UUID, Hotspot string, QR URL)\n");
}

/* ============================================================================
 * Suite 2: Passive First-Pairing E2E (Ch2 BT + FE36 SPEKE + Hotspot + Ch3 Loopback TCP)
 * ============================================================================ */

typedef struct bt_mock_env {
    uint8_t  tx_buf[4096];
    size_t   tx_len;
    int      hs_done_cnt;
    int      rfcomm_open_cnt;
    int      data_req_cnt;
    int      data_conf_cnt;
    int      peer_mac_cnt;
    char     peer_wifi_mac[18];
    int      disconnect_cnt;
    uint16_t wifi_tcp_port;
    hicar_nearby_t *nb_wifi;
} bt_mock_env_t;

static int bt_mock_send(void *user, const uint8_t *data, size_t len) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    assert(e->tx_len + len <= sizeof(e->tx_buf));
    memcpy(e->tx_buf + e->tx_len, data, len);
    e->tx_len += len;
    return HICAR_OK;
}

static void bt_mock_hs_done(void *user, const hicar_nearby_handshake_req_t *peer, const char *peer_ctx) {
    (void)peer; (void)peer_ctx;
    ((bt_mock_env_t *)user)->hs_done_cnt++;
}

static void bt_mock_on_disconnect(void *user, int err) {
    (void)err;
    ((bt_mock_env_t *)user)->disconnect_cnt++;
}

static int bt_mock_open_rfcomm(void *user, const hicar_nearby_sock_req_t *req,
                               uint8_t *out_scn, uint8_t out_uuid16[16]) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    assert(req->channel == 2u && req->business_id == 19u && req->protocol == 0u);
    e->rfcomm_open_cnt++;
    *out_scn = HICAR_NEARBY_DEFAULT_AUTH_SCN; /* SCN=6 */
    memcpy(out_uuid16, HICAR_NEARBY_UUID_FE36, 16u);
    return HICAR_OK;
}

static int bt_mock_data_req(void *user, const hicar_nearby_data_chan_req_t *req, uint32_t *out_freq) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    e->data_req_cnt++;
    assert(req->data_channel == 3u);
    assert(hicar_nearby_wifi_cap_can_use(&req->cap, 5180u));
    *out_freq = 5180u;
    return HICAR_OK;
}

static int bt_mock_data_conf(void *user, const hicar_nearby_data_chan_result_t *res,
                             uint16_t *out_wifi_tcp_port) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    e->data_conf_cnt++;
    assert(res->data_channel == 3u && res->result == 1u && res->peer_role == 2u && res->freq_mhz == 5180u);
    assert(out_wifi_tcp_port != NULL);
    /* Open real Ch3 Wi-Fi TCP listener on loopback ephemeral port */
    assert(hicar_nearby_configure_wifi_server(e->nb_wifi, true) == HICAR_OK);
    assert(hicar_nearby_listen(e->nb_wifi, "127.0.0.1", 0u, &e->wifi_tcp_port) == HICAR_OK);
    assert(e->wifi_tcp_port > 0u);
    *out_wifi_tcp_port = e->wifi_tcp_port;
    return HICAR_OK;
}

static void bt_mock_peer_mac(void *user, const char *mac) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    e->peer_mac_cnt++;
    snprintf(e->peer_wifi_mac, sizeof(e->peer_wifi_mac), "%s", mac);
}

typedef struct wifi_ch3_env {
    int  hs_done_cnt;
    int  biz20_open_cnt;
    int  wifi_disconn_req_cnt;
} wifi_ch3_env_t;

static void ch3_hs_done(void *user, const hicar_nearby_handshake_req_t *peer, const char *phone_ip) {
    (void)peer;
    assert(phone_ip && phone_ip[0] != '\0');
    ((wifi_ch3_env_t *)user)->hs_done_cnt++;
}

static int ch3_open_biz(void *user, const hicar_nearby_sock_req_t *req, uint16_t *out_port) {
    wifi_ch3_env_t *e = (wifi_ch3_env_t *)user;
    assert(req->channel == 3u && req->business_id == 20u && strcmp(req->tag, "DMSDP") == 0);
    e->biz20_open_cnt++;
    *out_port = 7201u;
    return HICAR_OK;
}

static void ch3_disconn_req(void *user) {
    ((wifi_ch3_env_t *)user)->wifi_disconn_req_cnt++;
}

typedef struct rfcomm_auth_sink {
    char     last_out[4096];
    int      tx_cnt;
    bool     ok;
    bool     was_sts;
    uint8_t  key[16];
    bool     failed;
    uint16_t fail_code;
    char     fail_reason[64];
} rfcomm_auth_sink_t;

static int auth_sink_send(void *user, const uint8_t *data, size_t len) {
    rfcomm_auth_sink_t *s = (rfcomm_auth_sink_t *)user;
    assert(len < sizeof(s->last_out));
    memcpy(s->last_out, data, len);
    s->last_out[len] = '\0';
    s->tx_cnt++;
    return HICAR_OK;
}

static void auth_sink_ok(void *user, const uint8_t key[16], const char peer_id[65], bool was_sts) {
    (void)peer_id;
    rfcomm_auth_sink_t *s = (rfcomm_auth_sink_t *)user;
    memcpy(s->key, key, 16u);
    s->ok      = true;
    s->was_sts = was_sts;
}

static void auth_sink_fail(void *user, uint16_t code, const char *reason) {
    rfcomm_auth_sink_t *s = (rfcomm_auth_sink_t *)user;
    s->failed    = true;
    s->fail_code = code;
    snprintf(s->fail_reason, sizeof(s->fail_reason), "%s", reason ? reason : "");
}

static size_t recv_all_frames_nonblock(t_sock_t fd, uint8_t *buf, size_t cap,
                                       hicar_nearby_t *srv, int min_bytes) {
    size_t got = 0u;
    for (int iter = 0; iter < 50 && (int)got < min_bytes; iter++) {
        (void)hicar_nearby_poll(srv, 10);
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = { 0, 20000 };
#ifdef _WIN32
        int sel = select(0, &rfds, NULL, NULL, &tv);
#else
        int sel = select((int)fd + 1, &rfds, NULL, NULL, &tv);
#endif
        if (sel > 0 && FD_ISSET(fd, &rfds)) {
            int n = (int)recv(fd, (char *)(buf + got), (int)(cap - got), 0);
            if (n > 0) got += (size_t)n;
        }
    }
    return got;
}

static void test_suite2_passive_first_pair_and_ch3_loopback(const char *trust_file) {
    remove(trust_file);

    hicar_identity_t car_id;
    assert(hicar_identity_init_defaults(&car_id) == HICAR_OK);
    snprintf(car_id.device_id_hex, sizeof(car_id.device_id_hex),
             "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");
    snprintf(car_id.bt_mac_str, sizeof(car_id.bt_mac_str), "0A:1B:2C:3D:4E:5F");

    /* Create Ch3 Wi-Fi Nearby server instance (independent from Ch2 BT!) */
    wifi_ch3_env_t ch3_env;
    memset(&ch3_env, 0, sizeof(ch3_env));
    hicar_nearby_callbacks_t ch3_cbs = { NULL, ch3_hs_done, ch3_open_biz, NULL, &ch3_env };
    hicar_nearby_t *nb_wifi = hicar_nearby_create(&car_id, &ch3_cbs);
    assert(nb_wifi != NULL);
    assert(hicar_nearby_set_connect_id(nb_wifi, "654321") == HICAR_OK);
    hicar_nearby_wireless_callbacks_t ch3_wcbs;
    memset(&ch3_wcbs, 0, sizeof(ch3_wcbs));
    ch3_wcbs.on_wifi_disconnect_req = ch3_disconn_req;
    ch3_wcbs.user                   = &ch3_env;
    hicar_nearby_set_wireless_callbacks(nb_wifi, &ch3_wcbs);

    /* Create Ch2 BT RFCOMM Nearby instance */
    bt_mock_env_t bt_env;
    memset(&bt_env, 0, sizeof(bt_env));
    bt_env.nb_wifi = nb_wifi;
    hicar_nearby_callbacks_t bt_cbs = { bt_mock_send, bt_mock_hs_done, NULL, bt_mock_on_disconnect, &bt_env };
    hicar_nearby_t *nb_bt = hicar_nearby_create(&car_id, &bt_cbs);
    assert(nb_bt != NULL);
    assert(hicar_nearby_set_connect_id(nb_bt, "123456") == HICAR_OK);

    hicar_nearby_wireless_callbacks_t bt_wcbs;
    memset(&bt_wcbs, 0, sizeof(bt_wcbs));
    bt_wcbs.on_open_rfcomm_subchannel = bt_mock_open_rfcomm;
    bt_wcbs.on_data_channel_req       = bt_mock_data_req;
    bt_wcbs.on_data_channel_confirmed = bt_mock_data_conf;
    bt_wcbs.on_wifi_peer_mac          = bt_mock_peer_mac;
    bt_wcbs.user                      = &bt_env;
    hicar_nearby_set_wireless_callbacks(nb_bt, &bt_wcbs);

    hicar_nearby_wifi_conn_info_t hs;
    memset(&hs, 0, sizeof(hs));
    hs.mode = HICAR_NEARBY_WIFI_HOTSPOT;
    snprintf(hs.phone_ip, sizeof(hs.phone_ip), "10.174.189.2");
    snprintf(hs.ssid, sizeof(hs.ssid), "VW_Touareg_5G");
    snprintf(hs.bssid, sizeof(hs.bssid), "a0:b1:c2:d3:e4:f5");
    snprintf(hs.passphrase, sizeof(hs.passphrase), "Touareg5GPass88");
    hs.freq_mhz = 5180u;
    hs.channel  = 36;
    snprintf(hs.car_ip, sizeof(hs.car_ip), "10.174.189.1");
    assert(hicar_nearby_set_wifi_hotspot_params(nb_bt, &hs, true) == HICAR_OK);

    /* Step 1: BT passive connect -> sends TLV 15 */
    assert(hicar_nearby_start_bt(nb_bt, false, "AA:BB:CC:11:22:33") == HICAR_OK);
    hicar_nearby_frame_t fr;
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 0u && fr.wire_len == bt_env.tx_len);

    /* Step 2: Phone sends Ch2 handshake (TLV 1=5, TLV 3, TLV 5=2, TLV 7=phone_bt) */
    uint8_t ph_hs_pl[64], ph_hs_fr[128];
    size_t php = 0u, phfl = 0u;
    const uint8_t v5 = 5u, e2 = 2u;
    assert(hicar_nearby_tlv_append(ph_hs_pl, sizeof(ph_hs_pl), &php, 1u, &v5, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(ph_hs_pl, sizeof(ph_hs_pl), &php, 3u, (const uint8_t *)"P20PRO001", 9u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(ph_hs_pl, sizeof(ph_hs_pl), &php, 5u, &e2, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(ph_hs_pl, sizeof(ph_hs_pl), &php, 7u, (const uint8_t *)"AA:BB:CC:11:22:33", 17u) == HICAR_OK);
    assert(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, ph_hs_pl, (uint32_t)php, ph_hs_fr, sizeof(ph_hs_fr), &phfl) == HICAR_OK);

    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, ph_hs_fr, phfl) == HICAR_OK);
    assert(bt_env.hs_done_cnt == 1 && hicar_nearby_is_handshake_done(nb_bt));
    assert(strcmp(hicar_nearby_get_peer_bt_mac(nb_bt), "AA:BB:CC:11:22:33") == 0);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 0u && fr.flag == 0u);
    hicar_nearby_handshake_req_t car_hs_reply;
    assert(hicar_nearby_parse_handshake_req(fr.payload, fr.payload_len, &car_hs_reply) == HICAR_OK);
    assert(car_hs_reply.peer_ver == 2u && car_hs_reply.peer_enc == 0u &&
           strcmp(car_hs_reply.peer_id, car_id.device_id_hex) == 0 &&
           strcmp(car_hs_reply.peer_bt_mac, "0A:1B:2C:3D:4E:5F") == 0);

    /* Step 3: Message-layer probe cmd=1 -> auto replies cmd=2 (82 80) */
    uint8_t probe_pl[4] = { 0x81, 0x80 }, probe_fr[32];
    size_t prfl = 0u;
    assert(hicar_nearby_frame_encode(2u, 0u, NULL, 0u, probe_pl, 2u, probe_fr, sizeof(probe_fr), &prfl) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, probe_fr, prfl) == HICAR_OK);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 2u && fr.payload_len == 2u && fr.payload[0] == 0x82u && fr.payload[1] == 0x80u);

    /* Step 4: Phone requests BT RFCOMM Biz 19 subchannel (channel=0 normalized to 2) */
    uint8_t b19_fr[64];
    size_t b19_fl = 0u;
    assert(hicar_nearby_build_sock_req_frame(2u, 0u, 19u, "hicarAuth", 0u, NULL, 0u,
                                             b19_fr, sizeof(b19_fr), &b19_fl) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, b19_fr, b19_fl) == HICAR_OK);
    assert(bt_env.rfcomm_open_cnt == 1);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    hicar_nearby_sock_resp_t b19_resp;
    assert(hicar_nearby_parse_sock_resp(fr.outer_type, fr.payload, fr.payload_len, &b19_resp) == HICAR_OK);
    assert(b19_resp.status == 0u && b19_resp.port == 6u && b19_resp.channel == 2u &&
           b19_resp.business_id == 19u && b19_resp.protocol == 0u &&
           b19_resp.has_uuid && b19_resp.uuid_raw_len == 16u &&
           memcmp(b19_resp.uuid_raw, HICAR_NEARBY_UUID_FE36, 16u) == 0);

    /* DataChannel cmd=1 BEFORE auth done -> MUST return BUSY(2) */
    uint8_t dc_pl[33], dc_fr[64];
    size_t dc_fl = 0u;
    hex_to_bytes("819f83839c818182818381848186818c7fbf857f83878089808b808a8091819280", dc_pl, 33u);
    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, dc_pl, 33u, dc_fr, sizeof(dc_fr), &dc_fl) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, dc_fr, dc_fl) == HICAR_OK);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 4u && fr.payload_len == 4u && fr.payload[3] == 0x82u); /* BUSY */

    /* Step 5: Wireless FE36 HiChain SPEKE + Exchange first-time pairing (P20 Pro HarmonyOS 3.0) */
    seq_rng_t pair_rng;
    seq_rng_init(&pair_rng, "openhc-vector/pair/car");
    hicar_auth_config_t acfg;
    hicar_auth_config_init(&acfg, &car_id);
    acfg.trust_path     = trust_file;
    acfg.pkg_name       = "org.example.auth";
    acfg.service_type   = "EXAMPLE";
    acfg.usb_connection = false;
    acfg.rng_fn         = seq_rng_next;
    acfg.rng_user       = &pair_rng;

    rfcomm_auth_sink_t asink;
    memset(&asink, 0, sizeof(asink));
    hicar_auth_callbacks_t acbs = { auth_sink_send, NULL, auth_sink_ok, auth_sink_fail, &asink };
    hicar_auth_t *auth = hicar_auth_create(&acfg, &acbs);
    assert(auth != NULL);
    assert(hicar_auth_is_wireless_mode(auth) && !hicar_auth_is_active_reconnect(auth));
    assert(hicar_auth_set_wireless_pin(auth, "024680") == HICAR_OK);
    assert(hicar_auth_set_peer_bt_mac(auth, "aa:bb:cc:11:22:33") == HICAR_OK);
    assert(strcmp(hicar_auth_get_peer_bt_mac(auth), "AA:BB:CC:11:22:33") == 0);

    /* Seed car Ed25519 identity block 0 matching OpenHC pair vector */
    {
        hicar_trust_identity_t car_ident;
        memset(&car_ident, 0, sizeof(car_ident));
        assert(hicar_auth_compute_service_id("org.example.auth", "EXAMPLE", car_ident.service_id) == HICAR_OK);
        snprintf(car_ident.auth_id, sizeof(car_ident.auth_id), "%s", car_id.device_id_hex);
        assert(seq_rng_next(&pair_rng, car_ident.priv_seed, 32u) == HICAR_OK);
        assert(ed25519_seed_public_key(car_ident.pub_key, car_ident.priv_seed) == 1);
        assert(hicar_trust_store_put_identity(hicar_auth_get_trust_store(auth), &car_ident) == HICAR_OK);
    }

    /* Phone sends oper_type=1 wireless (HarmonyOS 3.0 P20 Pro version "13.2.0.300") */
    const char *wl_oper1 =
        "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":true,\\\"usb_connection\\\":false}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)wl_oper1, strlen(wl_oper1)) == HICAR_OK);
    assert(hicar_auth_get_phone_hicar_major(auth) == 13);
    cJSON *env1 = cJSON_Parse(asink.last_out);
    assert(env1 != NULL);
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(env1, "usb_connection")));
    assert(cJSON_GetObjectItemCaseSensitive(env1, "pin_code") == NULL); /* FORBIDDEN in wireless! */
    cJSON *in1 = cJSON_Parse(cJSON_GetObjectItemCaseSensitive(env1, "data")->valuestring);
    assert(in1 != NULL);
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(in1, "usb_connection")));
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(in1, "CONNECT_ABILITY_KEY")->valuestring, "1") == 0);
    cJSON_Delete(in1);
    cJSON_Delete(env1);

    /* Feed PAKE M1, M2, M3 Exchange wrapped in oper_type=3 envelopes over FE36 RFCOMM */
    const char *m1_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":1,\\\"payload\\\":{\\\"version\\\":{\\\"currentVersion\\\":\\\"1.0.0\\\",\\\"minVersion\\\":\\\"1.0.0\\\"},"
        "\\\"support256mod\\\":true,\\\"operationCode\\\":1}}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)m1_env, strlen(m1_env)) == HICAR_OK);
    assert(strstr(asink.last_out, "32769") != NULL);

    const char *m2_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":2,\\\"payload\\\":{"
        "\\\"kcfData\\\":\\\"7FEE20238A4D6998158F64ED897A4456EA86523B8CBB9D17558971EF28845AA2\\\","
        "\\\"challenge\\\":\\\"C4156B223103A04C5980523E827EF651\\\","
        "\\\"epk\\\":\\\"53EB3FD10F36A66B01A127D277A190E5BA0926236DDBA74571EDF2B5677606C8"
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
        "94E817D84483B43C151007F38DC38293EFD41AC2A96DAD1EA631399431667629\\\"}}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)m2_env, strlen(m2_env)) == HICAR_OK);
    assert(strstr(asink.last_out, "32770") != NULL && !asink.ok);

    const char *m3_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"message\\\":3,\\\"payload\\\":{\\\"exAuthInfo\\\":"
        "\\\"09B9B37118E5DFA6571746BE0FA01CC724A99BFF83BE7BB415CE04471A0887DC"
        "D49FEEE07EE6EC70ED99880DBF0FE691C5CEEE97268B92452BC637DCD8E991B3"
        "894C1177A2D53585018B1D954F911C549256A9AD11532252C75ED1C925B40829"
        "5518D37B4054BDEEFF780AD0D4F64DD0A56DEA6E40966F5799562BDA05B6F20E"
        "38C240BD6F3B0AAEB92BD0EF5B2D4E63695870512F6E869C294DCBFB864C73B1"
        "3B7E267DD4F3AD033FFE8738F75C4B7C43BD5471D7F104E06137C8C0E1C219A3"
        "72824612E19FFE56FC491EB1C4815899DF118662A31FE6342BF874629D57DACE"
        "5442D74D522A5CEAB28F67F5F47212111E872D2EB20A4B6A2DDEE85B77892148"
        "E52E5E5D291ED8EF6B396D6C413982557BD10DB85437AB2C35CB4722DB5D20B3"
        "B34EEDF58B3E90378771393DFD544279011D93B96188\\\"}}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)m3_env, strlen(m3_env)) == HICAR_OK);
    assert(asink.ok && !asink.was_sts);
    char key_hex[33];
    bytes_to_hex_lower(asink.key, 16u, key_hex);
    assert(strcmp(key_hex, "4aaa3341d2f8238cefae3f118d1259df") == 0);
    assert(hicar_trust_store_find_peer_by_bt_mac(hicar_auth_get_trust_store(auth), "AA:BB:CC:11:22:33") != NULL);
    hicar_auth_destroy(auth);

    /* Step 6: Notify Ch2 auth done -> 5GHz cmd=1 -> cmd=2(5180) -> cmd=7 -> tag=1 -> tag=2 -> tag=3 Hotspot! */
    assert(hicar_nearby_notify_auth_done(nb_bt, true) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, dc_fr, dc_fl) == HICAR_OK);
    assert(bt_env.data_req_cnt == 1 && hicar_nearby_get_negotiated_freq(nb_bt) == 5180u);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 4u);
    char resp_hex[64];
    bytes_to_hex_lower(fr.payload, fr.payload_len, resp_hex);
    assert(strcmp(resp_hex, "828783818383013ca8") == 0);

    /* Phone confirms cmd=7 (ch=3, ok=1, role=2, freq=5180=3c a8) */
    uint8_t dc7_pl[9], dc7_fr[32];
    size_t dc7_fl = 0u;
    hex_to_bytes("878783818383023ca8", dc7_pl, 9u);
    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, dc7_pl, 9u, dc7_fr, sizeof(dc7_fr), &dc7_fl) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, dc7_fr, dc7_fl) == HICAR_OK);
    assert(bt_env.data_conf_cnt == 1 && bt_env.wifi_tcp_port > 0u);
    /* Auto-sent outerType=33 tag=1 (81 80) */
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 33u && fr.payload_len == 2u && fr.payload[0] == 0x81u && fr.payload[1] == 0x80u);

    /* Phone sends outerType=33 tag=2 (Wi-Fi MAC) -> car auto-sends tag=3 Hotspot string! */
    uint8_t mac2_fr[64];
    size_t mac2_fl = 0u;
    assert(hicar_nearby_build_wifi_link_frame(2u, (const uint8_t *)"11:22:33:44:55:66", 17u,
                                              mac2_fr, sizeof(mac2_fr), &mac2_fl) == HICAR_OK);
    bt_env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb_bt, mac2_fr, mac2_fl) == HICAR_OK);
    assert(bt_env.peer_mac_cnt == 1 && strcmp(bt_env.peer_wifi_mac, "11:22:33:44:55:66") == 0);
    assert(hicar_nearby_frame_decode(bt_env.tx_buf, bt_env.tx_len, &fr) == 1);
    assert(fr.outer_type == 33u);
    size_t tp = 0u;
    hicar_nearby_tlv_t t3;
    assert(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &tp, &t3) == 1 && t3.tag == 3u);
    char sent_hs[256];
    assert(t3.len < sizeof(sent_hs));
    memcpy(sent_hs, t3.val, t3.len);
    sent_hs[t3.len] = '\0';
    hicar_nearby_wifi_conn_info_t parsed_hs;
    assert(hicar_nearby_parse_wifi_conn_info(sent_hs, &parsed_hs) == HICAR_OK);
    assert(parsed_hs.mode == HICAR_NEARBY_WIFI_HOTSPOT &&
           parsed_hs.tcp_port == bt_env.wifi_tcp_port &&
           parsed_hs.freq_mhz == 5180u && parsed_hs.channel == 36 &&
           strcmp(parsed_hs.car_ip, "10.174.189.1") == 0 &&
           strcmp(parsed_hs.phone_ip, "10.174.189.2") == 0);

    /* Step 7: Real loopback TCP connect to Ch3 Wi-Fi server! */
    t_sock_t ph_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(ph_sock != T_INVALID_SOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port   = htons(parsed_hs.tcp_port);
    assert(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) == 1);
    assert(connect(ph_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0);

    /* Ch3 must emit 2 frames: TLV 15 connectId + initiator TLV 1/3/5(0) */
    uint8_t ch3_rx[512];
    size_t ch3_got = recv_all_frames_nonblock(ph_sock, ch3_rx, sizeof(ch3_rx), nb_wifi, 90);
    hicar_nearby_frame_t f1, f2;
    assert(hicar_nearby_frame_decode(ch3_rx, ch3_got, &f1) == 1 && f1.outer_type == 0u);
    assert(hicar_nearby_frame_decode(ch3_rx + f1.wire_len, ch3_got - f1.wire_len, &f2) == 1 && f2.outer_type == 0u);
    hicar_nearby_handshake_req_t ch3_init;
    assert(hicar_nearby_parse_handshake_req(f2.payload, f2.payload_len, &ch3_init) == HICAR_OK);
    assert(ch3_init.peer_ver == 2u && ch3_init.peer_enc == 0u &&
           strcmp(ch3_init.peer_id, car_id.device_id_hex) == 0);

    /* BT RFCOMM disconnects AFTER Wi-Fi handoff -> MUST NOT kill Ch3 or fire on_disconnect! */
    hicar_nearby_set_wifi_handed_off(nb_bt, true);
    assert(hicar_nearby_on_bt_link_closed(nb_bt) == HICAR_OK);
    assert(bt_env.disconnect_cnt == 0);
    assert(hicar_nearby_get_auth_state(nb_wifi) == HICAR_NEARBY_AUTH_DONE);

    /* Phone sends handshake reply (TLV 2/4/6=0) + Biz 20 DMSDP request over Ch3 TCP */
    uint8_t ch3_ans_pl[32], ch3_ans_fr[64];
    size_t capl = 0u, cafl = 0u;
    const uint8_t e0 = 0u;
    assert(hicar_nearby_tlv_append(ch3_ans_pl, sizeof(ch3_ans_pl), &capl, 2u, &v5, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(ch3_ans_pl, sizeof(ch3_ans_pl), &capl, 4u, (const uint8_t *)"P20PRO001", 9u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(ch3_ans_pl, sizeof(ch3_ans_pl), &capl, 6u, &e0, 1u) == HICAR_OK);
    assert(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, ch3_ans_pl, (uint32_t)capl, ch3_ans_fr, sizeof(ch3_ans_fr), &cafl) == HICAR_OK);

    uint8_t biz20_fr[64];
    size_t biz20_fl = 0u;
    assert(hicar_nearby_build_sock_req_frame(4u, 3u, 20u, "DMSDP", 1u, NULL, 0u,
                                             biz20_fr, sizeof(biz20_fr), &biz20_fl) == HICAR_OK);
    assert(send(ph_sock, (const char *)ch3_ans_fr, (int)cafl, 0) == (int)cafl);
    assert(send(ph_sock, (const char *)biz20_fr, (int)biz20_fl, 0) == (int)biz20_fl);

    uint8_t b20_rx[128];
    size_t b20_got = recv_all_frames_nonblock(ph_sock, b20_rx, sizeof(b20_rx), nb_wifi, 20);
    assert(ch3_env.hs_done_cnt == 1 && ch3_env.biz20_open_cnt == 1);
    assert(hicar_nearby_frame_decode(b20_rx, b20_got, &fr) == 1 && fr.outer_type == 4u);
    hicar_nearby_sock_resp_t b20_resp;
    assert(hicar_nearby_parse_sock_resp(4u, fr.payload, fr.payload_len, &b20_resp) == HICAR_OK);
    assert(b20_resp.status == 0u && b20_resp.port == 7201u && b20_resp.channel == 3u && b20_resp.business_id == 20u);

    /* Phone sends outerType=33 tag=5 disconnect -> Ch3 replies tag=6 (86 80) */
    uint8_t bye_fr[32];
    size_t bye_fl = 0u;
    assert(hicar_nearby_build_wifi_link_frame(5u, NULL, 0u, bye_fr, sizeof(bye_fr), &bye_fl) == HICAR_OK);
    assert(send(ph_sock, (const char *)bye_fr, (int)bye_fl, 0) == (int)bye_fl);
    uint8_t ack_rx[64];
    size_t ack_got = recv_all_frames_nonblock(ph_sock, ack_rx, sizeof(ack_rx), nb_wifi, 9);
    assert(ch3_env.wifi_disconn_req_cnt == 1);
    assert(hicar_nearby_frame_decode(ack_rx, ack_got, &fr) == 1 && fr.outer_type == 33u &&
           fr.payload_len == 2u && fr.payload[0] == 0x86u && fr.payload[1] == 0x80u);

    t_sock_close(ph_sock);
    hicar_nearby_destroy(nb_bt);
    hicar_nearby_destroy(nb_wifi);
    printf("[PASS] 2. Passive first-pairing E2E (Ch2 BT + FE36 SPEKE + 5GHz Hotspot + Ch3 TCP + Biz20 + BT-drop safe)\n");
}

static int bt2g_data_conf(void *user, const hicar_nearby_data_chan_result_t *res,
                          uint16_t *out_wifi_tcp_port) {
    bt_mock_env_t *e = (bt_mock_env_t *)user;
    e->data_conf_cnt++;
    assert(res->data_channel == 3u && res->result == 1u && res->peer_role == 2u && res->freq_mhz == 2437u);
    if (out_wifi_tcp_port) *out_wifi_tcp_port = e->wifi_tcp_port;
    return HICAR_OK;
}

static void test_suite2b_24ghz_ch6_compat(void) {
    /* P2878 real-car /tmp/ap.config.bcm1 defaults to hw_mode=g channel=6 (2437MHz).
     * Verify outerType=4 cmd=1 does NOT hard-reject with NO_CHAN(255) even when phone
     * advertises 5G-only bitmap & supports_2g=0; must reply actual freq=2437 / ch=6! */
    hicar_identity_t car_id;
    assert(hicar_identity_init_defaults(&car_id) == HICAR_OK);
    snprintf(car_id.device_id_hex, sizeof(car_id.device_id_hex),
             "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");

    bt_mock_env_t bt;
    memset(&bt, 0, sizeof(bt));
    hicar_nearby_callbacks_t bt_cbs;
    memset(&bt_cbs, 0, sizeof(bt_cbs));
    bt_cbs.send_bytes        = bt_mock_send;
    bt_cbs.on_handshake_done = bt_mock_hs_done;
    bt_cbs.user              = &bt;

    hicar_nearby_wireless_callbacks_t bt_wcbs;
    memset(&bt_wcbs, 0, sizeof(bt_wcbs));
    bt_wcbs.on_data_channel_confirmed = bt2g_data_conf;
    bt_wcbs.on_wifi_peer_mac          = bt_mock_peer_mac;
    bt_wcbs.user                      = &bt;
    bt.wifi_tcp_port                  = 7200u;

    hicar_nearby_t *nb = hicar_nearby_create(&car_id, &bt_cbs);
    assert(nb != NULL);
    hicar_nearby_set_wireless_callbacks(nb, &bt_wcbs);

    hicar_nearby_wifi_conn_info_t hs2g;
    memset(&hs2g, 0, sizeof(hs2g));
    hs2g.mode = HICAR_NEARBY_WIFI_HOTSPOT;
    snprintf(hs2g.phone_ip, sizeof(hs2g.phone_ip), "10.174.189.2");
    snprintf(hs2g.ssid, sizeof(hs2g.ssid), "VW_WLAN_8777");
    snprintf(hs2g.bssid, sizeof(hs2g.bssid), "10:98:c3:a7:07:ad");
    snprintf(hs2g.passphrase, sizeof(hs2g.passphrase), "RealCarBcm1Pass");
    hs2g.freq_mhz = 2437u;
    hs2g.channel  = 6;
    hs2g.tcp_port = 7200u;
    snprintf(hs2g.car_ip, sizeof(hs2g.car_ip), "10.174.189.1");
    assert(hicar_nearby_set_wifi_hotspot_params(nb, &hs2g, true) == HICAR_OK);

    assert(hicar_nearby_start_bt(nb, false, "AA:BB:CC:11:22:33") == HICAR_OK);
    bt.tx_len = 0u;

    /* Handshake + mark HiChain auth done */
    uint8_t hs_pl[32], hs_fr[64];
    size_t hpl = 0u, hfl = 0u;
    const uint8_t v2 = 2u, enc0 = 0u;
    assert(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 1u, &v2, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 3u, (const uint8_t *)"P20PRO2G", 8u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(hs_pl, sizeof(hs_pl), &hpl, 5u, &enc0, 1u) == HICAR_OK);
    assert(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, hs_pl, (uint32_t)hpl, hs_fr, sizeof(hs_fr), &hfl) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, hs_fr, hfl) == HICAR_OK);
    assert(bt.hs_done_cnt == 1);
    assert(hicar_nearby_notify_auth_done(nb, true) == HICAR_OK);
    bt.tx_len = 0u;

    /* Phone sends outerType=4 cmd=1 advertising supports_2g=0 + 5G-only bitmap 0x1FF */
    const uint8_t cap_5g_only[11] = {
        0x81, 0x81,       /* can_be_go = 1 */
        0x82, 0x81,       /* can_be_gc = 1 */
        0x83, 0x80,       /* supports_2g = 0 (strictly 5G-only claim!) */
        0x84, 0x81,       /* supports_5g = 1 */
        0x85, 0x7F, 0x83  /* 5G channel_bitmap = 0x1FF */
    };
    uint8_t cmd1_val[32], cmd1_pl[40], cmd1_fr[64];
    size_t c1v = 0u, c1p = 0u, c1f = 0u;
    cmd1_val[c1v++] = 0x83u; /* data_channel = 3 (Wi-Fi) */
    assert(hicar_nearby_tlv_append(cmd1_val, sizeof(cmd1_val), &c1v, 3u, cap_5g_only, sizeof(cap_5g_only)) == HICAR_OK);
    assert(hicar_nearby_tlv_append(cmd1_pl, sizeof(cmd1_pl), &c1p, 1u, cmd1_val, (uint32_t)c1v) == HICAR_OK);

    hicar_nearby_data_chan_req_t chk_req;
    assert(hicar_nearby_parse_data_chan_req(cmd1_pl, c1p, &chk_req) == HICAR_OK);
    assert(chk_req.cap.has_supports_2g && !chk_req.cap.supports_2g);
    assert(chk_req.cap.has_supports_5g && chk_req.cap.supports_5g);
    assert(chk_req.cap.has_channel_bitmap && chk_req.cap.channel_bitmap == 0x1FFu);
    assert(!hicar_nearby_wifi_cap_can_use(&chk_req.cap, 2437u));

    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, cmd1_pl, (uint32_t)c1p, cmd1_fr, sizeof(cmd1_fr), &c1f) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, cmd1_fr, c1f) == HICAR_OK);

    /* Must reply OK with actual 2437MHz (exact OpenHC vector 828783818383010593), NOT NO_CHAN! */
    hicar_nearby_frame_t fr;
    assert(hicar_nearby_frame_decode(bt.tx_buf, bt.tx_len, &fr) == 1 && fr.outer_type == 4u);
    char hex_resp[64];
    bytes_to_hex_lower(fr.payload, fr.payload_len, hex_resp);
    assert(strcmp(hex_resp, "828783818383010593") == 0);
    assert(hicar_nearby_get_negotiated_freq(nb) == 2437u);
    bt.tx_len = 0u;

    /* Phone confirms cmd=7 on 2437MHz (87 87 83 81 83 83 02 05 93) -> triggers tag=1 */
    uint8_t cmd7_pl[9], cmd7_fr[32];
    size_t c7f = 0u;
    hex_to_bytes("878783818383020593", cmd7_pl, 9u);
    assert(hicar_nearby_frame_encode(4u, 0u, NULL, 0u, cmd7_pl, 9u, cmd7_fr, sizeof(cmd7_fr), &c7f) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, cmd7_fr, c7f) == HICAR_OK);
    assert(bt.data_conf_cnt == 1);
    assert(hicar_nearby_frame_decode(bt.tx_buf, bt.tx_len, &fr) == 1 && fr.outer_type == 33u &&
           fr.payload_len == 2u && fr.payload[0] == 0x81u && fr.payload[1] == 0x80u);
    bt.tx_len = 0u;

    /* Phone sends tag=2 Wi-Fi MAC -> car sends tag=3 Hotspot string with 2437MHz & ch=6 */
    uint8_t t2_fr[64];
    size_t t2f = 0u;
    const char *ph_wmac = "aa:bb:cc:dd:ee:06";
    assert(hicar_nearby_build_wifi_link_frame(2u, (const uint8_t *)ph_wmac, strlen(ph_wmac),
                                              t2_fr, sizeof(t2_fr), &t2f) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, t2_fr, t2f) == HICAR_OK);
    assert(hicar_nearby_frame_decode(bt.tx_buf, bt.tx_len, &fr) == 1 && fr.outer_type == 33u);
    size_t tp = 0u;
    hicar_nearby_tlv_t t3;
    assert(hicar_nearby_tlv_next(fr.payload, fr.payload_len, &tp, &t3) == 1 && t3.tag == 3u);
    char hs_str[256];
    assert(t3.len < sizeof(hs_str));
    memcpy(hs_str, t3.val, t3.len);
    hs_str[t3.len] = '\0';
    assert(strcmp(hs_str,
                  "10.174.189.2##VW_WLAN_8777\n10:98:c3:a7:07:ad\nRealCarBcm1Pass\n2437\n1##version:3##7200##0##hicarApIp:10.174.189.1") == 0);

    hicar_nearby_destroy(nb);
    printf("[PASS] 2b. P2878 2.4GHz Ch6 (2437MHz) DataChannel compatibility (supports_2g=0 fallback + Hotspot ch=6)\n");
}

/* ============================================================================
 * Suite 3: Active Reconnect E2E (Ch2 Initiator + cmd=3/4 + STS + Safety Guards)
 * ============================================================================ */

typedef struct active_bt_env {
    uint8_t tx_buf[2048];
    size_t  tx_len;
    int     hs_done_cnt;
    int     auth_ready_cnt;
    uint8_t remote_scn;
    uint8_t remote_uuid[16];
    int     auth_rej_cnt;
    uint32_t rej_status;
} active_bt_env_t;

static int act_send(void *user, const uint8_t *data, size_t len) {
    active_bt_env_t *e = (active_bt_env_t *)user;
    assert(e->tx_len + len <= sizeof(e->tx_buf));
    memcpy(e->tx_buf + e->tx_len, data, len);
    e->tx_len += len;
    return HICAR_OK;
}

static void act_hs_done(void *user, const hicar_nearby_handshake_req_t *peer, const char *ctx) {
    (void)peer; (void)ctx;
    ((active_bt_env_t *)user)->hs_done_cnt++;
}

static void act_auth_ready(void *user, uint8_t scn, const uint8_t uuid16[16]) {
    active_bt_env_t *e = (active_bt_env_t *)user;
    e->auth_ready_cnt++;
    e->remote_scn = scn;
    memcpy(e->remote_uuid, uuid16, 16u);
}

static void act_auth_rej(void *user, uint32_t status) {
    active_bt_env_t *e = (active_bt_env_t *)user;
    e->auth_rej_cnt++;
    e->rej_status = status;
}

static void test_suite3_active_reconnect_and_sts(const char *trust_file) {
    hicar_identity_t car_id;
    assert(hicar_identity_init_defaults(&car_id) == HICAR_OK);
    snprintf(car_id.device_id_hex, sizeof(car_id.device_id_hex),
             "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF");

    active_bt_env_t env;
    memset(&env, 0, sizeof(env));
    hicar_nearby_callbacks_t cbs = { act_send, act_hs_done, NULL, NULL, &env };
    hicar_nearby_t *nb = hicar_nearby_create(&car_id, &cbs);
    assert(nb != NULL);
    assert(hicar_nearby_set_connect_id(nb, "246810") == HICAR_OK);

    hicar_nearby_wireless_callbacks_t wcbs;
    memset(&wcbs, 0, sizeof(wcbs));
    wcbs.on_auth_channel_ready    = act_auth_ready;
    wcbs.on_auth_channel_rejected = act_auth_rej;
    wcbs.user                     = &env;
    hicar_nearby_set_wireless_callbacks(nb, &wcbs);

    /* Step 1: Active initiator sends TLV 15 + TLV 1=2/3=deviceId64/5=0 */
    assert(hicar_nearby_start_bt(nb, true, "AA:BB:CC:11:22:33") == HICAR_OK);
    hicar_nearby_frame_t f1, f2;
    assert(hicar_nearby_frame_decode(env.tx_buf, env.tx_len, &f1) == 1 && f1.outer_type == 0u);
    assert(hicar_nearby_frame_decode(env.tx_buf + f1.wire_len, env.tx_len - f1.wire_len, &f2) == 1 && f2.outer_type == 0u);
    hicar_nearby_handshake_req_t init_req;
    assert(hicar_nearby_parse_handshake_req(f2.payload, f2.payload_len, &init_req) == HICAR_OK);
    assert(init_req.peer_ver == 2u && init_req.peer_enc == 0u &&
           strcmp(init_req.peer_id, car_id.device_id_hex) == 0);

    /* Step 2: Phone replies TLV 2/4/6=0 */
    uint8_t rpl[32], rfr[64];
    size_t rp = 0u, rfl = 0u;
    const uint8_t v2 = 2u, e0 = 0u;
    assert(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 2u, &v2, 1u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 4u, (const uint8_t *)"PHONESUMMARY", 12u) == HICAR_OK);
    assert(hicar_nearby_tlv_append(rpl, sizeof(rpl), &rp, 6u, &e0, 1u) == HICAR_OK);
    assert(hicar_nearby_frame_encode(0u, 0u, NULL, 0u, rpl, (uint32_t)rp, rfr, sizeof(rfr), &rfl) == HICAR_OK);
    env.tx_len = 0u;
    assert(hicar_nearby_feed_bytes(nb, rfr, rfl) == HICAR_OK);
    assert(env.hs_done_cnt == 1 && env.tx_len == 0u);

    /* Step 3: Car sends cmd=3(ch=2, biz=19, tag="HUAWEI P20 Pro", proto=0) */
    assert(hicar_nearby_request_bt_auth_channel(nb, "HUAWEI P20 Pro") == HICAR_OK);
    assert(hicar_nearby_frame_decode(env.tx_buf, env.tx_len, &f1) == 1 && f1.outer_type == 2u);
    hicar_nearby_sock_req_t out_req;
    assert(hicar_nearby_parse_sock_req(2u, f1.payload, f1.payload_len, &out_req) == HICAR_OK);
    assert(out_req.channel == 2u && out_req.business_id == 19u && out_req.protocol == 0u &&
           strcmp(out_req.tag, "HUAWEI P20 Pro") == 0 && !out_req.has_uuid);

    /* Step 4: Unmatched tag cmd=4 ignored; matched cmd=4 (SCN=9, FE36) fires on_auth_channel_ready */
    hicar_nearby_sock_req_t wrong_req = out_req;
    snprintf(wrong_req.tag, sizeof(wrong_req.tag), "OtherPhone");
    uint8_t c4_fr[128];
    size_t c4_fl = 0u;
    assert(hicar_nearby_build_rfcomm_sock_resp_frame(0u, 9u, &wrong_req, HICAR_NEARBY_UUID_FE36,
                                                     c4_fr, sizeof(c4_fr), &c4_fl) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, c4_fr, c4_fl) == HICAR_OK);
    assert(env.auth_ready_cnt == 0);

    assert(hicar_nearby_build_rfcomm_sock_resp_frame(0u, 9u, &out_req, HICAR_NEARBY_UUID_FE36,
                                                     c4_fr, sizeof(c4_fr), &c4_fl) == HICAR_OK);
    assert(hicar_nearby_feed_bytes(nb, c4_fr, c4_fl) == HICAR_OK);
    assert(env.auth_ready_cnt == 1 && env.remote_scn == 9u &&
           memcmp(env.remote_uuid, HICAR_NEARBY_UUID_FE36, 16u) == 0);
    hicar_nearby_destroy(nb);

    /* Step 5: Passwordless STS reconnect loading persisted trust.json from Suite 2 */
    seq_rng_t sts_rng;
    seq_rng_init(&sts_rng, "openhc-vector/sts/car");
    hicar_auth_config_t acfg;
    hicar_auth_config_init(&acfg, &car_id);
    acfg.trust_path     = trust_file;
    acfg.pkg_name       = "org.example.auth";
    acfg.service_type   = "EXAMPLE";
    acfg.usb_connection = false;
    acfg.rng_fn         = seq_rng_next;
    acfg.rng_user       = &sts_rng;

    rfcomm_auth_sink_t asink;
    memset(&asink, 0, sizeof(asink));
    hicar_auth_callbacks_t acbs = { auth_sink_send, NULL, auth_sink_ok, auth_sink_fail, &asink };
    hicar_auth_t *auth = hicar_auth_create(&acfg, &acbs);
    assert(auth != NULL);
    hicar_auth_set_wireless_mode(auth, true, true);
    assert(hicar_auth_is_wireless_mode(auth) && hicar_auth_is_active_reconnect(auth));
    assert(hicar_auth_is_peer_trusted(auth, "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100"));

    /* 5a. Active reconnect + has_pin=true -> MUST fail with HICAR_ERR_AUTH_NEED_PIN (re-pair needed!) */
    const char *req_need_pin =
        "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":true,\\\"usb_connection\\\":false}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_need_pin, strlen(req_need_pin)) == HICAR_ERR_AUTH_NEED_PIN);
    assert(asink.tx_cnt == 0 && asink.failed && strcmp(asink.fail_reason, "reconnect_requires_repairing") == 0);

    /* 5b. Wireless mode + usb_connection=true -> MUST reject HICAR_ERR_PROTO */
    hicar_auth_reset_session(auth);
    memset(&asink, 0, sizeof(asink));
    const char *req_usb_mismatch =
        "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":false,\\\"usb_connection\\\":true}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_usb_mismatch, strlen(req_usb_mismatch)) == HICAR_ERR_PROTO);
    assert(asink.tx_cnt == 0 && asink.failed && strcmp(asink.fail_reason, "wireless_usb_mismatch") == 0);

    /* 5c. Valid active reconnect STS (has_pin=false, usb_connection=false -> 1670f56a...) */
    hicar_auth_reset_session(auth);
    memset(&asink, 0, sizeof(asink));
    const char *req_sts =
        "{\"version\":\"13.2.0.300\",\"oper_type\":1,\"data\":\"{\\\"deviceId\\\":"
        "\\\"FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100\\\","
        "\\\"has_pin\\\":false,\\\"usb_connection\\\":false}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_sts, strlen(req_sts)) == HICAR_OK);
    assert(asink.tx_cnt == 1 && strstr(asink.last_out, "pin_code") == NULL);

    /* 5d. v2.0.6: Active reconnect + has_pin=true WITH fixed default PIN 123456 MUST seamlessly accept! */
    hicar_auth_reset_session(auth);
    memset(&asink, 0, sizeof(asink));
    assert(hicar_auth_set_wireless_pin(auth, HICAR_DEFAULT_WIRELESS_PIN) == HICAR_OK);
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_need_pin, strlen(req_need_pin)) == HICAR_OK);
    assert(asink.tx_cnt == 1 && !asink.failed);
    assert(hicar_auth_set_wireless_pin(auth, NULL) == HICAR_OK);
    hicar_auth_reset_session(auth);
    memset(&asink, 0, sizeof(asink));
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)req_sts, strlen(req_sts)) == HICAR_OK);
    assert(asink.tx_cnt == 1 && strstr(asink.last_out, "pin_code") == NULL);

    const char *sts_m17_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"authForm\\\":0,\\\"message\\\":17,\\\"payload\\\":{"
        "\\\"challenge\\\":\\\"2AB36344F8A6B097DA6F42AB259C6871\\\","
        "\\\"epk\\\":\\\"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34\\\","
        "\\\"operationCode\\\":2,\\\"version\\\":{\\\"currentVersion\\\":\\\"1.0.0\\\",\\\"minVersion\\\":\\\"1.0.0\\\"},"
        "\\\"pkgName\\\":\\\"org.example.auth\\\",\\\"serviceType\\\":\\\"4558414D504C45\\\","
        "\\\"peerAuthId\\\":\\\"46464545444443434242414139393838373736363535343433333232313130304646454544444343424241413939383837373636353534343333323231313030\\\","
        "\\\"peerUserType\\\":\\\"1\\\",\\\"keyLength\\\":\\\"16\\\"}}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)sts_m17_env, strlen(sts_m17_env)) == HICAR_OK);
    assert(strstr(asink.last_out, "32785") != NULL);

    const char *sts_m18_env =
        "{\"version\":\"13.2.0.300\",\"oper_type\":3,\"data\":"
        "\"{\\\"authForm\\\":0,\\\"message\\\":18,\\\"payload\\\":{\\\"authData\\\":"
        "\\\"B7342A5AD6D3C251A40901E30761194A32067DFCDC5E1FE6EBB4AD876DA79838"
        "00AC42BDA62406016F18E6F04B037707DED74FC4C0E62BF13C81D3FE568AC0AC"
        "3B1FDADF7E3AF01121B8A603687A656ADE972B9B6D9B89557286EF82\\\"}}\"}";
    assert(hicar_auth_feed_bytes(auth, (const uint8_t *)sts_m18_env, strlen(sts_m18_env)) == HICAR_OK);
    assert(asink.ok && asink.was_sts);
    char key_hex[33];
    bytes_to_hex_lower(asink.key, 16u, key_hex);
    assert(strcmp(key_hex, "1670f56a004d6fe212ec389adbc82aac") == 0);
    hicar_auth_destroy(auth);

    /* 5d. Untrusted phone sending !has_pin -> safely rejected with HICAR_ERR_AUTH_FAILED */
    acfg.trust_path = "";
    memset(&asink, 0, sizeof(asink));
    hicar_auth_t *untrusted = hicar_auth_create(&acfg, &acbs);
    assert(untrusted != NULL);
    hicar_auth_set_wireless_mode(untrusted, true, false);
    assert(hicar_auth_feed_bytes(untrusted, (const uint8_t *)req_sts, strlen(req_sts)) == HICAR_ERR_AUTH_FAILED);
    assert(asink.tx_cnt == 0 && asink.failed && strcmp(asink.fail_reason, "peer_not_trusted") == 0);
    hicar_auth_destroy(untrusted);

    remove(trust_file);
    printf("[PASS] 3. Active BT reconnect (cmd=3/4 SCN, STS passwordless, has_pin=true & untrusted guards)\n");
}

/* ============================================================================
 * Suite 4: ap.config.bcm0 Parser, wireless_info.json, last_peer_bt & Zero PSK Leak
 * ============================================================================ */

static size_t count_substr(const char *hay, const char *needle) {
    size_t cnt = 0u;
    size_t nlen = strlen(needle);
    if (!hay || !needle || nlen == 0u) return 0u;
    const char *p = hay;
    while ((p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    return cnt;
}

static void test_suite4_ap_conf_and_zero_psk_leak(void) {
    const char *ap_conf_file   = "build/host/test_wl_ap.config.bcm0";
    const char *info_json_file = "build/host/test_wl_wireless_info.json";
    const char *last_bt_file   = "build/host/test_wl_last_peer_bt.txt";
    const char *audit_log_file = "build/host/test_wl_audit.log";
    const char *secret_psk     = "SuperSecretBcm0Psk_2026!";

    remove(ap_conf_file);
    remove(info_json_file);
    remove(last_bt_file);
    remove(audit_log_file);

    /* Redirect HiCar logger to audit file at DEBUG level so every log line is audited for PSK leaks! */
    assert(hicar_log_init(audit_log_file, HICAR_LOG_DEBUG, false) == HICAR_OK);

    char conf_txt[512];
    snprintf(conf_txt, sizeof(conf_txt),
             "# P2878 hostapd bcm0\n"
             "interface=bcm0\n"
             "hw_mode=a\n"
             "channel=36\n"
             "ssid=VW_Touareg_5G\n"
             "wpa_passphrase=%s\n"
             "bssid=AA:BB:CC:DD:EE:FF\n"
             "ignore_broadcast_ssid=1\n",
             secret_psk);
    write_text_file(ap_conf_file, conf_txt);

    hicar_wifi_ap_config_t cfg;
    hicar_wifi_ap_config_init(&cfg);
    cfg.ap_conf_path       = ap_conf_file;
    cfg.wireless_info_path = info_json_file;
    cfg.last_peer_bt_path  = last_bt_file;

    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    hicar_wifi_ap_info_t info;
    assert(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK);
    assert(info.valid);
    assert(strcmp(info.iface, "bcm0") == 0);
    assert(strcmp(info.ssid, "VW_Touareg_5G") == 0);
    assert(strcmp(info.psk, secret_psk) == 0);
    assert(strcmp(info.ip_addr, "10.174.189.1") == 0);
    assert(strcmp(info.subnet_cidr, "10.174.189.0/24") == 0);
    assert(strcmp(info.bssid, "aa:bb:cc:dd:ee:ff") == 0);
    assert(info.channel == 36 && info.freq_mhz == 5180u);
    assert(info.ignore_broadcast_ssid == 1 && info.ssid_hidden);

    char phone_ip[32];
    assert(hicar_wifi_pick_phone_ip(info.ip_addr, phone_ip) == HICAR_OK);
    assert(strcmp(phone_ip, "10.174.189.2") == 0);

    /* Publish wireless_info.json and verify schema + ZERO plaintext PSK! */
    hicar_wireless_info_t wi;
    memset(&wi, 0, sizeof(wi));
    snprintf(wi.pin, sizeof(wi.pin), "024680");
    snprintf(wi.bt_mac, sizeof(wi.bt_mac), "0A:1B:2C:3D:4E:5F");
    assert(hicar_wifi_build_qr_url("VW Touareg", wi.bt_mac, "00040A04", wi.pin, true,
                                   wi.qr_url, sizeof(wi.qr_url)) == HICAR_OK);
    snprintf(wi.bcm0_ip, sizeof(wi.bcm0_ip), "%s", info.ip_addr);
    wi.bcm0_channel  = info.channel;
    wi.bcm0_freq_mhz = info.freq_mhz;
    snprintf(wi.state, sizeof(wi.state), "ready");
    assert(hicar_wifi_ap_write_wireless_info(ap, &wi) == HICAR_OK);

    char json_buf[2048];
    assert(read_entire_file(info_json_file, json_buf, sizeof(json_buf)) > 0u);
    assert(strstr(json_buf, secret_psk) == NULL);
    assert(strstr(json_buf, "passphrase") == NULL);
    assert(strstr(json_buf, "psk") == NULL);

    cJSON *j = cJSON_Parse(json_buf);
    assert(j != NULL);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(j, "pin")->valuestring, "024680") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(j, "bt_mac")->valuestring, "0A:1B:2C:3D:4E:5F") == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(j, "bcm0_ip")->valuestring, "10.174.189.1") == 0);
    assert(cJSON_GetObjectItemCaseSensitive(j, "bcm0_channel")->valueint == 36);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(j, "state")->valuestring, "ready") == 0);
    assert(strstr(cJSON_GetObjectItemCaseSensitive(j, "qr_url")->valuestring,
                  "hicar://car/connect?devicename=VW_Touareg&mac=0A:1B:2C:3D:4E:5F&moduleid=00040A&submoduleid=04&pin=024680&ability=6") != NULL);
    cJSON_Delete(j);

    /* Persist & reload last_peer_bt.txt */
    assert(hicar_wifi_ap_save_last_peer_bt(ap, "02:00:00:00:00:00", "Bad") == HICAR_ERR_INVAL);
    assert(hicar_wifi_ap_save_last_peer_bt(ap, "aa:bb:cc:11:22:33", "HUAWEI P20 Pro") == HICAR_OK);
    char loaded_mac[32], loaded_name[64];
    assert(hicar_wifi_ap_load_last_peer_bt(ap, loaded_mac, sizeof(loaded_mac),
                                           loaded_name, sizeof(loaded_name)) == HICAR_OK);
    assert(strcmp(loaded_mac, "AA:BB:CC:11:22:33") == 0);
    assert(strcmp(loaded_name, "HUAWEI P20 Pro") == 0);

    /* Close logger and audit entire log file for ZERO plaintext PSK leaks! */
    hicar_log_close();
    char log_buf[16384];
    size_t lsz = read_entire_file(audit_log_file, log_buf, sizeof(log_buf));
    assert(lsz > 0u);
    assert(strstr(log_buf, secret_psk) == NULL);

    /* Re-init console logger at WARN */
    hicar_log_init(NULL, HICAR_LOG_WARN, true);

    hicar_wifi_ap_remove_wireless_info(ap);
    hicar_wifi_ap_destroy(ap);
    remove(ap_conf_file);
    remove(info_json_file);
    remove(last_bt_file);
    remove(audit_log_file);

    /* 4b. P2878 real-car /tmp/ap.config.bcm1 auto-discovery (when ap.config.bcm0 absent OR wrong iface) */
    const char *missing_bcm0 = "build/host/test_wl_missing_ap.config.bcm0";
    const char *wrong_bcm0   = "build/host/test_wl_wrong_ap.config.bcm0";
    const char *real_bcm1    = "build/host/test_wl_ap.config.bcm1";
    const char *bcm1_log     = "build/host/test_wl_bcm1_audit.log";
    const char *secret_bcm1  = "RealCarP2878Bcm1Secret!";
    remove(missing_bcm0);
    remove(wrong_bcm0);
    remove(real_bcm1);
    remove(bcm1_log);

    assert(hicar_log_init(bcm1_log, HICAR_LOG_DEBUG, false) == HICAR_OK);

    /* Exact structure of real P2878 /tmp/ap.config.bcm1 (interface=bcm0, hw_mode=g, channel=6) */
    char bcm1_txt[768];
    snprintf(bcm1_txt, sizeof(bcm1_txt),
             "interface=bcm0\n"
             "driver=bsd\n"
             "ctrl_interface=/var/run/hostapd\n"
             "hw_mode=g\n"
             "channel=6\n"
             "ieee80211n=1\n"
             "ignore_broadcast_ssid=0\n"
             "ssid=VW_WLAN_8777\n"
             "wpa=2\n"
             "wpa_passphrase=%s\n"
             "wpa_key_mgmt=WPA-PSK\n"
             "rsn_pairwise=CCMP\n",
             secret_bcm1);
    write_text_file(real_bcm1, bcm1_txt);

    hicar_wifi_ap_config_t cfg_b1;
    hicar_wifi_ap_config_init(&cfg_b1);
    cfg_b1.ap_conf_path          = missing_bcm0;
    cfg_b1.ap_conf_fallback_path = real_bcm1;
    hicar_wifi_ap_t *ap_b1 = hicar_wifi_ap_create(&cfg_b1);
    assert(ap_b1 != NULL);

    hicar_wifi_ap_info_t info_b1;
    assert(hicar_wifi_ap_refresh_info(ap_b1, &info_b1) == HICAR_OK);
    assert(info_b1.valid);
    assert(strcmp(info_b1.conf_path, real_bcm1) == 0);
    assert(strcmp(info_b1.iface, "bcm0") == 0);
    assert(strcmp(info_b1.ssid, "VW_WLAN_8777") == 0);
    assert(strcmp(info_b1.psk, secret_bcm1) == 0);
    assert(strcmp(info_b1.hw_mode, "g") == 0);
    assert(info_b1.channel == 6 && info_b1.freq_mhz == 2437u);
    assert(!info_b1.ssid_hidden);

    /* Unchanged repeated refreshes (simulating 15s idle polling) MUST stay silent (no log spam!) */
    for (int rep = 0; rep < 4; rep++) {
        hicar_wifi_ap_info_t again;
        assert(hicar_wifi_ap_refresh_info(ap_b1, &again) == HICAR_OK);
        assert(again.valid && again.channel == 6 && strcmp(again.ssid, "VW_WLAN_8777") == 0);
    }

    /* Changing channel/ssid MUST emit exactly one fresh Loaded SoftAP log (and then stay silent again) */
    snprintf(bcm1_txt, sizeof(bcm1_txt),
             "interface=bcm0\n"
             "hw_mode=a\n"
             "channel=36\n"
             "ignore_broadcast_ssid=0\n"
             "ssid=VW_WLAN_8777_5G\n"
             "wpa_passphrase=%s\n",
             secret_bcm1);
    write_text_file(real_bcm1, bcm1_txt);
    assert(hicar_wifi_ap_refresh_info(ap_b1, &info_b1) == HICAR_OK);
    assert(info_b1.valid && info_b1.channel == 36 && info_b1.freq_mhz == 5180u &&
           strcmp(info_b1.ssid, "VW_WLAN_8777_5G") == 0);
    assert(hicar_wifi_ap_refresh_info(ap_b1, &info_b1) == HICAR_OK);
    assert(hicar_wifi_ap_refresh_info(ap_b1, &info_b1) == HICAR_OK);

    hicar_wifi_ap_destroy(ap_b1);

    /* Also verify wrong-interface primary conf is skipped in favor of matching fallback */
    write_text_file(wrong_bcm0, "interface=bcm2\nssid=WrongIface\nwpa_passphrase=WrongPass12345\nchannel=36\n");
    hicar_wifi_ap_info_t disc_info;
    assert(hicar_wifi_ap_discover_conf(wrong_bcm0, real_bcm1, "bcm0", &disc_info) == HICAR_OK);
    assert(strcmp(disc_info.conf_path, real_bcm1) == 0 && strcmp(disc_info.ssid, "VW_WLAN_8777_5G") == 0);

    hicar_log_close();
    char b1_log_buf[16384];
    assert(read_entire_file(bcm1_log, b1_log_buf, sizeof(b1_log_buf)) > 0u);
    assert(strstr(b1_log_buf, real_bcm1) != NULL);
    assert(strstr(b1_log_buf, "band=2.4GHz") != NULL);
    assert(strstr(b1_log_buf, "band=5GHz") != NULL);
    assert(count_substr(b1_log_buf, "Loaded SoftAP") == 2u);
    assert(count_substr(b1_log_buf, "2.4GHz Ch6") == 1u);
    assert(strstr(b1_log_buf, secret_bcm1) == NULL); /* ZERO plaintext PSK leak! */

    hicar_log_init(NULL, HICAR_LOG_WARN, true);
    remove(missing_bcm0);
    remove(wrong_bcm0);
    remove(real_bcm1);
    remove(bcm1_log);
    printf("[PASS] 4. ap.config.bcm0/bcm1 auto-discovery + wireless_info.json + last_peer_bt.txt + ZERO PSK leak audit\n");
}

static int mock_hostapd_status_cb(void *user, const char *iface, char *out_buf, size_t cap) {
    const char *txt = (const char *)user;
    if (!txt || !iface || !out_buf || cap == 0u) return HICAR_ERR_INVAL;
    snprintf(out_buf, cap, "%s", txt);
    return HICAR_OK;
}

static int mock_wl_chanspec_cb(void *user, const char *iface, char *out_buf, size_t cap) {
    const char *txt = (const char *)user;
    if (!txt || !iface || !out_buf || cap == 0u) return HICAR_ERR_INVAL;
    snprintf(out_buf, cap, "%s", txt);
    return HICAR_OK;
}

static int mock_wpa_bcm2_status_cb(void *user, char *out_buf, size_t cap) {
    const char *txt = (const char *)user;
    if (!txt || !out_buf || cap == 0u) return HICAR_ERR_INVAL;
    snprintf(out_buf, cap, "%s", txt);
    return HICAR_OK;
}

static void test_suite4c_live_hostapd_status_override(void) {
    /* 1. Pure Broadcom wl chanspec & wl status parsers */
    int ch = 0;
    uint32_t freq = 0u;
    assert(hicar_wifi_ap_parse_wl_chanspec("1 (0x1001)\n", &ch, &freq) == HICAR_OK && ch == 1 && freq == 2412u);
    assert(hicar_wifi_ap_parse_wl_chanspec("11l (0x1909)\n", &ch, &freq) == HICAR_OK && ch == 11 && freq == 2462u);
    assert(hicar_wifi_ap_parse_wl_chanspec("36/40 (0xd826)\n", &ch, &freq) == HICAR_OK && ch == 36 && freq == 5180u);
    assert(hicar_wifi_ap_parse_wl_chanspec("149/80 (0xe09b)\n", &ch, &freq) == HICAR_OK && ch == 149 && freq == 5745u);
    assert(hicar_wifi_ap_parse_wl_chanspec(
               "SSID: \"VW_WLAN_8777\"\nMode: Managed\tRSSI: 0 dBm\n"
               "Chanspec: 2.4GHz channel 1 20MHz (0x1001)\nPrimary channel: 1\n",
               &ch, &freq) == HICAR_OK && ch == 1 && freq == 2412u);
    assert(hicar_wifi_ap_parse_wl_chanspec("SSID: \"Only\"\nChannel: 11\n", &ch, &freq) == HICAR_OK && ch == 11 && freq == 2462u);
    assert(hicar_wifi_ap_parse_wl_chanspec("invalid output\n", &ch, &freq) != HICAR_OK);

    /* 2. Pure wpa_supplicant bcm2 STATUS parser */
    hicar_wpa_status_t wst;
    const char *wpa_ch1 = "bssid=12:72:08:56:c5:6e\nfreq=2412\nssid=PhoneHotspot\nwpa_state=COMPLETED\n";
    assert(hicar_wifi_ap_parse_wpa_status(wpa_ch1, &wst) == HICAR_OK);
    assert(wst.completed && wst.freq_mhz == 2412u && wst.channel == 1 && strcmp(wst.ssid, "PhoneHotspot") == 0);
    assert(hicar_wifi_ap_parse_wpa_status("wpa_state=SCANNING\nfreq=2462\n", &wst) == HICAR_OK && !wst.completed);

    /* 3. Pure hostapd STATUS parser */
    const char *live_status_2g =
        "state=ENABLED\n"
        "phy=phy0\n"
        "freq=2412\n"
        "channel=1\n"
        "ssid[0]=VW_WLAN_8777\n"
        "bssid[0]=10:98:C3:A7:07:AD\n";
    const char *stale_hostapd_ch6 =
        "state=ENABLED\nfreq=2437\nchannel=6\nssid[0]=VW_WLAN_8777\nbssid[0]=10:98:C3:A7:07:AD\n";
    hicar_hostapd_status_t hst;
    assert(hicar_wifi_ap_parse_hostapd_status(live_status_2g, &hst) == HICAR_OK);
    assert(hst.enabled && hst.freq_mhz == 2412u && hst.channel == 1);
    assert(strcmp(hst.ssid, "VW_WLAN_8777") == 0);
    assert(hst.has_bssid && strcmp(hst.bssid, "10:98:c3:a7:07:ad") == 0);

    const char *stale_conf = "build/host/test_wl_stale_bcm1.conf";
    const char *hapd_log   = "build/host/test_wl_hapd_audit.log";
    const char *secret_psk = "LiveHapdNoLeakSecret99!";
    remove(stale_conf);
    remove(hapd_log);
    assert(hicar_log_init(hapd_log, HICAR_LOG_INFO, false) == HICAR_OK);

    char conf_txt[512];
    snprintf(conf_txt, sizeof(conf_txt),
             "interface=bcm0\nhw_mode=g\nchannel=6\nssid=VW_WLAN_8777\nwpa_passphrase=%s\n",
             secret_psk);
    write_text_file(stale_conf, conf_txt);

    /* Tier 3: hostapd STATUS overrides stale ap.config ch6 -> ch1 (2412MHz) */
    hicar_wifi_ap_config_t cfg;
    hicar_wifi_ap_config_init(&cfg);
    cfg.ap_conf_path          = stale_conf;
    cfg.ap_conf_fallback_path = "";
    cfg.read_hostapd_status   = mock_hostapd_status_cb;
    cfg.hostapd_user          = (void *)live_status_2g;

    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    hicar_wifi_ap_info_t info;
    assert(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK);
    assert(info.valid && info.channel == 1 && info.freq_mhz == 2412u);
    assert(strcmp(info.hw_mode, "g") == 0);
    assert(info.has_bssid && strcmp(info.bssid, "10:98:c3:a7:07:ad") == 0);
    assert(strcmp(info.psk, secret_psk) == 0);
    hicar_wifi_ap_destroy(ap);

    /* Tier 2: bcm2 2.4GHz SCC COMPLETED beats stale hostapd ch6 (qwdi driver case!) */
    hicar_wifi_ap_config_init(&cfg);
    cfg.ap_conf_path          = stale_conf;
    cfg.ap_conf_fallback_path = "";
    cfg.read_wpa_bcm2_status  = mock_wpa_bcm2_status_cb;
    cfg.wpa_status_user       = (void *)wpa_ch1;
    cfg.read_hostapd_status   = mock_hostapd_status_cb;
    cfg.hostapd_user          = (void *)stale_hostapd_ch6;
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    assert(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK);
    assert(info.valid && info.channel == 1 && info.freq_mhz == 2412u);
    assert(info.has_bssid && strcmp(info.bssid, "10:98:c3:a7:07:ad") == 0);
    hicar_wifi_ap_destroy(ap);

    /* Tier 1: Hardware wl chanspec (ch11) beats BOTH stale hostapd ch6 and bcm2 ch1! */
    hicar_wifi_ap_config_init(&cfg);
    cfg.ap_conf_path          = stale_conf;
    cfg.ap_conf_fallback_path = "";
    cfg.read_wl_chanspec      = mock_wl_chanspec_cb;
    cfg.wl_user               = (void *)"11 (0x100b)\n";
    cfg.read_wpa_bcm2_status  = mock_wpa_bcm2_status_cb;
    cfg.wpa_status_user       = (void *)wpa_ch1;
    cfg.read_hostapd_status   = mock_hostapd_status_cb;
    cfg.hostapd_user          = (void *)stale_hostapd_ch6;
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    assert(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK);
    assert(info.valid && info.channel == 11 && info.freq_mhz == 2462u);
    hicar_wifi_ap_destroy(ap);

    /* Guard: 2.4GHz bcm2 MUST NOT drag a true 5GHz bcm0 (ch=36) down to 2.4GHz! */
    snprintf(conf_txt, sizeof(conf_txt),
             "interface=bcm0\nhw_mode=a\nchannel=36\nssid=VW_WLAN_8777\nwpa_passphrase=%s\n",
             secret_psk);
    write_text_file(stale_conf, conf_txt);
    hicar_wifi_ap_config_init(&cfg);
    cfg.ap_conf_path          = stale_conf;
    cfg.ap_conf_fallback_path = "";
    cfg.read_wpa_bcm2_status  = mock_wpa_bcm2_status_cb;
    cfg.wpa_status_user       = (void *)wpa_ch1;
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    assert(hicar_wifi_ap_refresh_info(ap, &info) == HICAR_OK);
    assert(info.valid && info.channel == 36 && info.freq_mhz == 5180u);
    hicar_wifi_ap_destroy(ap);

    hicar_log_close();
    char log_buf[16384];
    assert(read_entire_file(hapd_log, log_buf, sizeof(log_buf)) > 0u);
    assert(strstr(log_buf, "overrides config ch=6(2437MHz) -> ch=1(2412MHz)") != NULL);
    assert(strstr(log_buf, "src=bcm2_scc") != NULL);
    assert(strstr(log_buf, "src=wl") != NULL);
    assert(strstr(log_buf, secret_psk) == NULL); /* ZERO plaintext PSK leak! */

    hicar_log_init(NULL, HICAR_LOG_WARN, true);
    remove(stale_conf);
    remove(hapd_log);
    printf("[PASS] 4c. 3-Tier Live RF probe (wl -> bcm2_scc -> hostapd) + 5GHz non-drag guard + ZERO PSK leak\n");
}

/* ============================================================================
 * Suite 5: P2878 OpenBSD 4.x PF RAM Merge + 30s Keepalive + ICCOA Coexistence
 * ============================================================================ */

typedef struct mock_pf_state {
    char live_r[8192];
    char live_n[1024];
    char etc_pf[2048];
    int  dry_run_calls;
    int  apply_calls;
    bool fail_first_dry_run;
    int  fail_apply_altq_busy_remaining;
    bool last_apply_had_altq;
    int  read_r_rc;
    int  read_n_rc;
} mock_pf_state_t;

static int mock_pf_read_r(void *u, char *out, size_t cap) {
    mock_pf_state_t *st = (mock_pf_state_t *)u;
    if (st->read_r_rc != HICAR_OK) {
        out[0] = '\0';
        return st->read_r_rc;
    }
    snprintf(out, cap, "%s", st->live_r);
    return HICAR_OK;
}

static int mock_pf_read_n(void *u, char *out, size_t cap) {
    mock_pf_state_t *st = (mock_pf_state_t *)u;
    if (st->read_n_rc != HICAR_OK) {
        out[0] = '\0';
        return st->read_n_rc;
    }
    snprintf(out, cap, "%s", st->live_n);
    return HICAR_OK;
}

static int mock_pf_read_etc(void *u, char *out, size_t cap) {
    snprintf(out, cap, "%s", ((mock_pf_state_t *)u)->etc_pf);
    return HICAR_OK;
}

static int mock_pf_dry_run(void *u, const char *conf_path, const char *err_path) {
    mock_pf_state_t *st = (mock_pf_state_t *)u;
    st->dry_run_calls++;
    if (st->fail_first_dry_run && st->dry_run_calls == 1) {
        write_text_file(err_path, "pfctl: queue control_out does not exist\n");
        return HICAR_ERR_IO;
    }
    char buf[8192];
    assert(read_entire_file(conf_path, buf, sizeof(buf)) > 0u);
    assert(strstr(buf, "port 7200:7205 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)") != NULL);
    assert(strstr(buf, "port 7203:7205 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)") != NULL);
    assert(strstr(buf, "port 6036 keep state (max 64, source-track rule, max-src-nodes 8)") != NULL);
    return HICAR_OK;
}

static int mock_pf_apply(void *u, const char *conf_path, const char *err_path) {
    mock_pf_state_t *st = (mock_pf_state_t *)u;
    st->apply_calls++;
    char cand[8192];
    assert(read_entire_file(conf_path, cand, sizeof(cand)) > 0u);
    st->last_apply_had_altq = (strstr(cand, "altq ") != NULL && strstr(cand, "queue(") != NULL);
    if (st->fail_apply_altq_busy_remaining > 0) {
        st->fail_apply_altq_busy_remaining--;
        write_text_file(err_path, "pfctl: DIOCADDALTQ: Resource busy\n");
        return HICAR_ERR_IO;
    }
    snprintf(st->live_r, sizeof(st->live_r), "%s", cand);
    return HICAR_OK;
}

static void test_suite5_p2878_pf_merge_and_keepalive(void) {
    const char *etc_pf =
        "wlan_if = \"bcm1\"\n"
        "table <multicast> persist { 224.0.0.0/4, FF00::/8 }\n"
        "set block-policy drop\n"
        "set skip on lo0\n"
        "altq on $wlan_if priq bandwidth 300Mb qlimit 400 queue { default_out, control_out }\n"
        "queue default_out qlimit 50 priority 2 priq(red, default)\n"
        "queue control_out qlimit 100 priority 10 priq\n";

    const char *live_r_base =
        "scrub in all\n"
        "pass in quick on bcm2 proto tcp from any to (bcm2) port = 2012 keep state\n"
        "pass in quick on bcm2 proto tcp from any to (bcm2) port = 8080 keep state\n"
        "pass in quick on bcm0 inet proto tcp from any to (bcm0) port = 6030 keep state\n"
        "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port = 50421 keep state queue(control_out)\n"
        "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 57209 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)\n"
        "pass in quick on bcm0 inet proto {tcp, udp} from 10.174.189.0/24 to (bcm0) port 15550 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)\n"
        "pass in quick on ncm0 proto tcp from any to any port 7200:7202 keep state (if-bound)\n"
        "pass in quick on carplay0 all keep state\n"
        "block drop in quick on bcm0 from any to (bcm0)\n"
        "block drop in quick on bcm0 all queue(default_out)\n"
        "block drop in all\n";

    const char *live_n = "nat pass on ecm0 all tagged WLAN -> (ecm0)\n";

    /* Partial HiCar rules missing TCP 6036 MUST return false so keepalive self-heals :6036/qr! */
    const char *live_r_missing_6036 =
        "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 7200:7205 keep state\n"
        "pass in quick on bcm0 inet proto udp from 10.174.189.0/24 to (bcm0) port 7203:7205 keep state\n"
        "block drop in quick on bcm0 from any to (bcm0)\n";
    assert(!hicar_wifi_pf_has_hicar_rules(live_r_missing_6036, "bcm0", 7200u, 7205u, 7203u, 7205u));

    char merged1[8192], merged2[8192];
    assert(hicar_wifi_pf_build_merged_conf(etc_pf, live_r_base, live_n,
                                           "bcm0", "10.174.189.0/24",
                                           7200u, 7205u, 7203u, 7205u,
                                           true, merged1, sizeof(merged1)) == HICAR_OK);

    /* Verify strict preservation of OEM + ICCOA rules & placement before real P2878 bcm0 block */
    const char *p_bcm2_2012 = strstr(merged1, "on bcm2 proto tcp from any to (bcm2) port = 2012");
    const char *p_bcm2_8080 = strstr(merged1, "on bcm2 proto tcp from any to (bcm2) port = 8080");
    const char *p_oem_6030  = strstr(merged1, "on bcm0 inet proto tcp from any to (bcm0) port = 6030");
    const char *p_50421     = strstr(merged1, "port = 50421 keep state\n");
    const char *p_iccoa_1   = strstr(merged1, "port 57209 keep state");
    const char *p_iccoa_2   = strstr(merged1, "port 15550 keep state");
    const char *p_ncm0      = strstr(merged1, "on ncm0 proto tcp");
    const char *p_carplay0  = strstr(merged1, "on carplay0 all");
    const char *p_hc_tcp    = strstr(merged1, "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 7200:7205 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)");
    const char *p_hc_udp    = strstr(merged1, "pass in quick on bcm0 inet proto udp from 10.174.189.0/24 to (bcm0) port 7203:7205 keep state (max 128, source-track rule, max-src-nodes 8, max-src-states 64)");
    const char *p_hc_qr     = strstr(merged1, "pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 6036 keep state (max 64, source-track rule, max-src-nodes 8)");
    const char *p_blk_to    = strstr(merged1, "block drop in quick on bcm0 from any to (bcm0)\n");
    const char *p_blk_bcm0  = strstr(merged1, "block drop in quick on bcm0 all\n");
    const char *p_blk_all   = strstr(merged1, "block drop in all\n");

    assert(p_bcm2_2012 && p_bcm2_8080 && p_oem_6030 && p_50421 && p_iccoa_1 && p_iccoa_2 &&
           p_ncm0 && p_carplay0 && p_hc_tcp && p_hc_udp && p_hc_qr &&
           p_blk_to && p_blk_bcm0 && p_blk_all);
    assert(p_hc_tcp < p_blk_to && p_hc_udp < p_blk_to && p_hc_qr < p_blk_to &&
           p_blk_to < p_blk_bcm0 && p_blk_bcm0 < p_blk_all);
    assert(strstr(merged1, "queue(") == NULL && strstr(merged1, "altq ") == NULL);

    /* Idempotency check (including `pfctl -sr` canonical `port = 6036` form): zero duplicates! */
    assert(hicar_wifi_pf_has_hicar_rules(merged1, "bcm0", 7200u, 7205u, 7203u, 7205u));
    char merged1_sr[8192];
    const char *p6036 = strstr(merged1, "port 6036");
    assert(p6036 != NULL);
    size_t pre6036 = (size_t)(p6036 - merged1);
    snprintf(merged1_sr, sizeof(merged1_sr), "%.*sport = 6036%s",
             (int)pre6036, merged1, p6036 + 9);
    assert(hicar_wifi_pf_has_hicar_rules(merged1_sr, "bcm0", 7200u, 7205u, 7203u, 7205u));
    assert(hicar_wifi_pf_build_merged_conf(etc_pf, merged1_sr, live_n,
                                           "bcm0", "10.174.189.0/24",
                                           7200u, 7205u, 7203u, 7205u,
                                           true, merged2, sizeof(merged2)) == HICAR_OK);
    assert(strstr(merged2, "port 7200:7205") != NULL);
    assert(strstr(strstr(merged2, "port 7200:7205") + 1, "port 7200:7205") == NULL);
    assert(strstr(merged2, "port 6036") != NULL);
    assert(strstr(strstr(merged2, "port 6036") + 1, "port 6036") == NULL);
    assert(strstr(merged2, "port = 6036") == NULL);
    assert(strstr(merged2, "port = 6030") != NULL);
    assert(strstr(merged2, "port 57209") != NULL && strstr(merged2, "port 15550") != NULL);

    /* Stateful manager: Pass-0 -nf fail fallback to strip_queues=true + 30s keepalive self-heal */
    mock_pf_state_t pfst;
    memset(&pfst, 0, sizeof(pfst));
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    snprintf(pfst.live_n, sizeof(pfst.live_n), "%s", live_n);
    snprintf(pfst.etc_pf, sizeof(pfst.etc_pf), "%s", etc_pf);
    pfst.fail_first_dry_run = true;

    hicar_wifi_pf_ops_t ops = {
        mock_pf_read_r, mock_pf_read_n, mock_pf_read_etc,
        mock_pf_dry_run, mock_pf_apply, &pfst
    };
    hicar_wifi_ap_config_t cfg;
    hicar_wifi_ap_config_init(&cfg);
    cfg.pf_tmp_path  = "build/host/test_wl_pf.conf";
    cfg.pf_err_path  = "build/host/test_wl_pf_err.txt";
    cfg.pf_fail_path = "build/host/test_wl_pf_fail.conf";
    cfg.pf_ops       = &ops;

    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 1000u) == HICAR_OK);
    assert(pfst.dry_run_calls == 2 && pfst.apply_calls == 1); /* Pass 0 failed -> Pass 1 succeeded */

    /* Within 30s -> skipped; at +30s with rules still present -> fast path zero reload */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 15000u) == HICAR_OK);
    assert(pfst.apply_calls == 1);
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 32000u) == HICAR_OK);
    assert(pfst.apply_calls == 1);

    /* Simulate touareg_netd wiping bcm0 HiCar rules -> next 30s tick auto-heals! */
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    pfst.fail_first_dry_run = false;
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 63000u) == HICAR_OK);
    assert(pfst.apply_calls == 2);
    assert(hicar_wifi_pf_has_hicar_rules(pfst.live_r, "bcm0", 7200u, 7205u, 7203u, 7205u));
    assert(strstr(pfst.live_r, "port 57209") != NULL && strstr(pfst.live_r, "port 15550") != NULL);

    hicar_wifi_ap_destroy(ap);

    /* 5b. Early-boot PF gate: wait for /tmp/startupFinishedFlag before first pfctl -f */
    const char *startup_flag = "build/host/test_wl_startup_flag";
    remove(startup_flag);
    memset(&pfst, 0, sizeof(pfst));
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    snprintf(pfst.live_n, sizeof(pfst.live_n), "%s", live_n);
    snprintf(pfst.etc_pf, sizeof(pfst.etc_pf), "%s", etc_pf);

    cfg.startup_flag_path = startup_flag;
    cfg.pf_boot_defer_ms  = 25000u;
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    /* At t=5s and t=18s without startupFinishedFlag -> deferred, ZERO pfctl -f calls! */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 5000u) == HICAR_ERR_AGAIN);
    assert(pfst.apply_calls == 0);
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 18000u) == HICAR_ERR_AGAIN);
    assert(pfst.apply_calls == 0);
    hicar_wifi_ap_stats_t pstats;
    hicar_wifi_ap_get_stats(ap, &pstats);
    assert(pstats.pf_deferred_boot == 2u);

    /* startupFinishedFlag appears -> next poll (+2.5s >= 2s boot poll) applies with ALTQ preserved! */
    write_text_file(startup_flag, "1\n");
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 20500u) == HICAR_OK);
    assert(pfst.apply_calls == 1 && pfst.last_apply_had_altq);
    assert(hicar_wifi_pf_has_hicar_rules(pfst.live_r, "bcm0", 7200u, 7205u, 7203u, 7205u));
    hicar_wifi_ap_destroy(ap);
    remove(startup_flag);

    /* 5c. Early-boot PF gate fallback: without startupFinishedFlag, 25s uptime releases gate */
    memset(&pfst, 0, sizeof(pfst));
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    snprintf(pfst.live_n, sizeof(pfst.live_n), "%s", live_n);
    snprintf(pfst.etc_pf, sizeof(pfst.etc_pf), "%s", etc_pf);
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 10000u) == HICAR_ERR_AGAIN);
    assert(pfst.apply_calls == 0);
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 25000u) == HICAR_OK);
    assert(pfst.apply_calls == 1 && pfst.last_apply_had_altq);
    hicar_wifi_ap_destroy(ap);

    /* 5d. DIOCADDALTQ: Resource busy -> defer & retry instead of degrading strip_q=1! */
    memset(&pfst, 0, sizeof(pfst));
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    snprintf(pfst.live_n, sizeof(pfst.live_n), "%s", live_n);
    snprintf(pfst.etc_pf, sizeof(pfst.etc_pf), "%s", etc_pf);
    pfst.fail_apply_altq_busy_remaining = 2; /* 2 transient ALTQ busy errors, then clear */

    cfg.startup_flag_path = "";
    cfg.pf_boot_defer_ms  = 0u;
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    /* Attempt 1 at t=30s -> DIOCADDALTQ busy -> HICAR_ERR_AGAIN, did NOT drop to strip_q=1! */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 30000u) == HICAR_ERR_AGAIN);
    assert(pfst.apply_calls == 1 && pfst.last_apply_had_altq);
    hicar_wifi_ap_get_stats(ap, &pstats);
    assert(pstats.pf_altq_busy_retries == 1u && pstats.pf_reloads_fail == 0u);

    /* Within 5s retry backoff (t=32s) -> throttled, no extra call */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 32000u) == HICAR_OK);
    assert(pfst.apply_calls == 1);

    /* Attempt 2 at t=35s -> still DIOCADDALTQ busy -> deferred again with ALTQ intact */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 35000u) == HICAR_ERR_AGAIN);
    assert(pfst.apply_calls == 2 && pfst.last_apply_had_altq);

    /* Attempt 3 at t=40s -> ALTQ free -> succeeds with strip_q=0 preserving OEM ALTQ! */
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 40000u) == HICAR_OK);
    assert(pfst.apply_calls == 3 && pfst.last_apply_had_altq);
    hicar_wifi_ap_get_stats(ap, &pstats);
    assert(pstats.pf_altq_busy_retries == 2u && pstats.pf_reloads_ok == 1u && pstats.pf_reloads_fail == 0u);
    assert(hicar_wifi_pf_has_hicar_rules(pfst.live_r, "bcm0", 7200u, 7205u, 7203u, 7205u));
    hicar_wifi_ap_destroy(ap);

    /* 5e. PF anti-wipe guard: pfctl -sr error, empty/comment-only output, or pfctl -sn error
     *     MUST refuse to run pfctl -f (0 overwrites, OEM 62 rules & ICCOA rules preserved)! */
    memset(&pfst, 0, sizeof(pfst));
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    snprintf(pfst.live_n, sizeof(pfst.live_n), "%s", live_n);
    snprintf(pfst.etc_pf, sizeof(pfst.etc_pf), "%s", etc_pf);
    ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    /* 5e-1: pfctl -sr returns HICAR_ERR_IO -> skip pfctl -f */
    pfst.read_r_rc = HICAR_ERR_IO;
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 1000u) == HICAR_ERR_IO);
    assert(pfst.dry_run_calls == 0 && pfst.apply_calls == 0);
    assert(strstr(pfst.live_r, "port = 2012") != NULL && strstr(pfst.live_r, "port 57209") != NULL);

    /* 5e-2: pfctl -sr returns HICAR_OK but empty string -> MUST still refuse to overwrite! */
    pfst.read_r_rc = HICAR_OK;
    pfst.live_r[0] = '\0';
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 35000u) == HICAR_ERR_IO);
    assert(pfst.dry_run_calls == 0 && pfst.apply_calls == 0);

    /* 5e-3: pfctl -sr returns whitespace/comment-only output -> MUST refuse to overwrite! */
    snprintf(pfst.live_r, sizeof(pfst.live_r), "   \n# comment only\n\t\r\n");
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 70000u) == HICAR_ERR_IO);
    assert(pfst.dry_run_calls == 0 && pfst.apply_calls == 0);

    /* 5e-4: pfctl -sr valid, but pfctl -sn fails -> skip pfctl -f to protect OEM NAT rules! */
    snprintf(pfst.live_r, sizeof(pfst.live_r), "%s", live_r_base);
    pfst.read_n_rc = HICAR_ERR_IO;
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 105000u) == HICAR_ERR_IO);
    assert(pfst.dry_run_calls == 0 && pfst.apply_calls == 0);

    /* 5e-5: Next keepalive tick after transient failure clears -> merges cleanly preserving OEM+ICCOA! */
    pfst.read_n_rc = HICAR_OK;
    assert(hicar_wifi_ap_check_pf_keepalive(ap, 140000u) == HICAR_OK);
    assert(pfst.apply_calls == 1);
    assert(hicar_wifi_pf_has_hicar_rules(pfst.live_r, "bcm0", 7200u, 7205u, 7203u, 7205u));
    assert(strstr(pfst.live_r, "port = 2012") != NULL && strstr(pfst.live_r, "port 57209") != NULL);
    hicar_wifi_ap_destroy(ap);

    remove(startup_flag);
    remove(cfg.pf_tmp_path);
    remove(cfg.pf_err_path);
    remove(cfg.pf_fail_path);
    printf("[PASS] 5. P2878 PF merge (ICCOA preserved) + 30s keepalive + early-boot gate + DIOCADDALTQ retry + empty/-sr-fail anti-wipe guard\n");
}

/* ============================================================================
 * Suite 6: Bidirectional Interlocks, Sticky carPlayYield Guard & castd /stop
 * ============================================================================ */

#ifdef _WIN32
typedef struct castd_srv_ctx {
    SOCKET listen_fd;
    char   got_req[128];
} castd_srv_ctx_t;

static DWORD WINAPI mock_castd_thread(LPVOID arg) {
    castd_srv_ctx_t *s = (castd_srv_ctx_t *)arg;
    SOCKET c = accept(s->listen_fd, NULL, NULL);
    if (c != INVALID_SOCKET) {
        int n = recv(c, s->got_req, (int)sizeof(s->got_req) - 1, 0);
        if (n > 0) s->got_req[n] = '\0';
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        (void)send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}
#endif

static void test_suite6_interlocks_and_castd(void) {
    const char *f_iccoa  = "build/host/test_wl_iccoa_active";
    const char *f_cp     = "build/host/test_wl_carplay_active";
    const char *f_cl     = "build/host/test_wl_cl_status";
    const char *f_bridge = "build/host/test_wl_bridge.state";
    const char *f_owner  = "build/host/test_wl_proj_owner.state";
    remove(f_iccoa); remove(f_cp); remove(f_cl); remove(f_bridge); remove(f_owner);

    hicar_wifi_ap_config_t cfg;
    hicar_wifi_ap_config_init(&cfg);
    cfg.iccoa_active_path   = f_iccoa;
    cfg.carplay_active_path = f_cp;
    cfg.cl_status_path      = f_cl;
    cfg.bridge_state_path   = f_bridge;
    cfg.proj_owner_path     = f_owner;

    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    /* 6a. Sticky `carPlayYield=1` MUST be ignored! */
    write_text_file(f_bridge, "carPlayYield=1\nactiveEntConn=162\nreal_carplay_busy=false\n");
    assert(!hicar_wifi_ap_is_carplay_active(ap));
    assert(!hicar_wifi_ap_should_yield(ap, NULL));

    /* 6b. Real CarPlay signals (cl_status rx=1 / bridge real_carplay_busy=true) MUST yield */
    write_text_file(f_cl, "state=connected rx=1 fps=60\n");
    uint32_t mask = 0u;
    assert(hicar_wifi_ap_should_yield(ap, &mask) && (mask & HICAR_INTERLOCK_CARPLAY));
    assert(hicar_wifi_ap_on_session_start(ap) == HICAR_ERR_AGAIN);
    remove(f_cl);
    assert(!hicar_wifi_ap_should_yield(ap, NULL));

    /* 6c. ICCOA active flag & proj_owner="iccoa_wifi" MUST block HiCar AND NEVER be deleted by HiCar! */
    write_text_file(f_iccoa, "1\n");
    assert(hicar_wifi_ap_is_iccoa_active(ap));
    assert(hicar_wifi_ap_should_yield(ap, &mask) && (mask & HICAR_INTERLOCK_ICCOA));
    assert(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_WIFI) == HICAR_ERR_AGAIN);
    remove(f_iccoa);

    char iccoa_ow[128];
    snprintf(iccoa_ow, sizeof(iccoa_ow), "owner=iccoa_wifi pid=7777 ts=%lld\n", (long long)time(NULL));
    write_text_file(f_owner, iccoa_ow);
    assert(hicar_wifi_ap_should_yield(ap, &mask) && (mask & HICAR_INTERLOCK_OWNER_OTHER));
    assert(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_WIFI) == HICAR_ERR_AGAIN);
    /* Release by HiCar MUST NOT delete iccoa_wifi's owner file! */
    hicar_wifi_ap_owner_release(ap, HICAR_WIFI_OWNER_HICAR);
    hicar_proj_owner_t ow_chk;
    assert(hicar_wifi_ap_owner_read(ap, &ow_chk) == HICAR_OK && strcmp(ow_chk.owner, "iccoa_wifi") == 0);
    remove(f_owner);

    /* 6d. HiCar claim + hicar_usb <-> hicar_wifi seamless switch + clean release */
    assert(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_USB) == HICAR_OK);
    assert(hicar_wifi_ap_owner_try_claim(ap, HICAR_WIFI_OWNER_HICAR_WIFI) == HICAR_OK);
    assert(!hicar_wifi_ap_should_yield(ap, NULL));
    hicar_wifi_ap_on_session_end(ap);
    assert(hicar_wifi_ap_owner_read(ap, &ow_chk) == HICAR_ERR_NOT_FOUND);

#ifdef _WIN32
    /* 6e. Loopback HTTP castd GET /stop */
    {
        castd_srv_ctx_t cs;
        memset(&cs, 0, sizeof(cs));
        cs.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family      = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port        = 0;
        assert(bind(cs.listen_fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        assert(listen(cs.listen_fd, 1) == 0);
        int alen = (int)sizeof(sa);
        assert(getsockname(cs.listen_fd, (struct sockaddr *)&sa, &alen) == 0);

        cfg.castd_port = ntohs(sa.sin_port);
        hicar_wifi_ap_t *ap_cast = hicar_wifi_ap_create(&cfg);
        assert(ap_cast != NULL);

        HANDLE th = CreateThread(NULL, 0, mock_castd_thread, &cs, 0, NULL);
        assert(th != NULL);
        assert(hicar_wifi_ap_stop_castd(ap_cast) == HICAR_OK);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        closesocket(cs.listen_fd);
        assert(strstr(cs.got_req, "GET /stop HTTP/1.1") != NULL);

        hicar_wifi_ap_stats_t st;
        hicar_wifi_ap_get_stats(ap_cast, &st);
        assert(st.castd_stops_sent == 1u);
        hicar_wifi_ap_destroy(ap_cast);
    }
#endif

    hicar_wifi_ap_destroy(ap);
    remove(f_iccoa); remove(f_cp); remove(f_cl); remove(f_bridge); remove(f_owner);
    printf("[PASS] 6. Bidirectional interlocks (sticky carPlayYield ignored, ICCOA non-interference, castd /stop)\n");
}

typedef struct {
    char cmds[8][64];
    int  cmd_count;
    int  pf_apply_count;
    int  wl_ch_calls;
    int  wl_assoc_calls;
    int  wpa_st_calls;
} v209_mock_ctx_t;

static int v209_mock_wpa_cmd(void *user, const char *cmd, char *out_reply, size_t cap) {
    v209_mock_ctx_t *m = (v209_mock_ctx_t *)user;
    if (m->cmd_count < 8) {
        snprintf(m->cmds[m->cmd_count++], 64u, "%s", cmd ? cmd : "");
    }
    if (out_reply && cap > 0u) {
        snprintf(out_reply, cap, "OK\n");
    }
    return HICAR_OK;
}

static int v209_mock_wl_chanspec(void *user, const char *iface, char *out_buf, size_t cap) {
    (void)iface;
    v209_mock_ctx_t *m = (v209_mock_ctx_t *)user;
    m->wl_ch_calls++;
    snprintf(out_buf, cap, "6 (0x1006)\n");
    return HICAR_OK;
}

static int v209_mock_wl_assoclist(void *user, const char *iface, char *out_buf, size_t cap) {
    (void)iface;
    v209_mock_ctx_t *m = (v209_mock_ctx_t *)user;
    m->wl_assoc_calls++;
    snprintf(out_buf, cap, "assoclist A2:57:E3:B3:44:C3\n");
    return HICAR_OK;
}

static int v209_mock_wpa_status(void *user, char *out_buf, size_t cap) {
    v209_mock_ctx_t *m = (v209_mock_ctx_t *)user;
    m->wpa_st_calls++;
    snprintf(out_buf, cap, "wpa_state=SCANNING\n");
    return HICAR_OK;
}

static int v209_mock_pf_read_r(void *user, char *buf, size_t cap) {
    (void)user;
    snprintf(buf, cap,
             "pass in quick on bcm2 proto tcp to (bcm2) port 2012 keep state\n"
             "block in quick on bcm0 from any to (bcm0)\n");
    return HICAR_OK;
}

static int v209_mock_pf_read_n(void *user, char *buf, size_t cap) {
    (void)user;
    if (buf && cap > 0u) buf[0] = '\0';
    return HICAR_OK;
}

static int v209_mock_pf_read_etc(void *user, char *buf, size_t cap) {
    (void)user;
    snprintf(buf, cap, "set skip on lo0\n");
    return HICAR_OK;
}

static int v209_mock_pf_dry(void *user, const char *tmp_path, const char *err_path) {
    (void)user; (void)tmp_path; (void)err_path;
    return HICAR_OK;
}

static int v209_mock_pf_apply(void *user, const char *tmp_path, const char *err_path) {
    (void)tmp_path; (void)err_path;
    v209_mock_ctx_t *m = (v209_mock_ctx_t *)user;
    m->pf_apply_count++;
    return HICAR_OK;
}

static void test_suite7_v209_handoff_rf_shield_and_diag(void) {
    /* 7a. Privacy-safe assoclist parser */
    char sum[96];
    int cnt = -1;
    assert(hicar_wifi_ap_format_assoclist_summary("", sum, sizeof(sum), &cnt) == HICAR_OK);
    assert(cnt == 0 && strcmp(sum, "count=0") == 0);

    assert(hicar_wifi_ap_format_assoclist_summary(
               "assoclist A2:57:E3:B3:44:C3\nassoclist 10:20:30:40:50:60\n",
               sum, sizeof(sum), &cnt) == HICAR_OK);
    assert(cnt == 2);
    assert(strcmp(sum, "count=2 [a2:57:e3...,10:20:30...]") == 0);
    assert(strstr(sum, "44:c3") == NULL && strstr(sum, "44:C3") == NULL);

    /* 7b. Handoff RF shield: freezes bcm2 5s scan storm + bypasses passive early-boot PF wait */
    const char *f_startup = "build/host/test_v209_no_startup_flag";
    const char *f_pf_tmp  = "build/host/test_v209_pf.conf";
    const char *f_pf_err  = "build/host/test_v209_pf_err.txt";
    const char *f_pf_fail = "build/host/test_v209_pf_fail.conf";
    const char *f_iccoa   = "build/host/test_v209_iccoa_active";
    const char *f_cp      = "build/host/test_v209_carplay_active";
    const char *f_cl      = "build/host/test_v209_cl_status";
    const char *f_bridge  = "build/host/test_v209_bridge.state";
    const char *f_owner   = "build/host/test_v209_owner.state";
    remove(f_startup); remove(f_pf_tmp); remove(f_pf_err); remove(f_pf_fail);
    remove(f_iccoa); remove(f_cp); remove(f_cl); remove(f_bridge); remove(f_owner);

    v209_mock_ctx_t m;
    memset(&m, 0, sizeof(m));

    hicar_wifi_pf_ops_t pf_ops;
    memset(&pf_ops, 0, sizeof(pf_ops));
    pf_ops.read_live_rules = v209_mock_pf_read_r;
    pf_ops.read_live_nat   = v209_mock_pf_read_n;
    pf_ops.read_etc_pf     = v209_mock_pf_read_etc;
    pf_ops.dry_run_file    = v209_mock_pf_dry;
    pf_ops.apply_file      = v209_mock_pf_apply;
    pf_ops.user            = &m;

    hicar_wifi_ap_config_t cfg;
    hicar_wifi_ap_config_init(&cfg);
    cfg.pf_tmp_path         = f_pf_tmp;
    cfg.pf_err_path         = f_pf_err;
    cfg.pf_fail_path        = f_pf_fail;
    cfg.startup_flag_path   = f_startup;
    cfg.pf_boot_defer_ms    = 25000u;
    cfg.iccoa_active_path   = f_iccoa;
    cfg.carplay_active_path = f_cp;
    cfg.cl_status_path      = f_cl;
    cfg.bridge_state_path   = f_bridge;
    cfg.proj_owner_path     = f_owner;
    cfg.pf_ops              = &pf_ops;
    cfg.send_wpa_bcm2_cmd   = v209_mock_wpa_cmd;
    cfg.wpa_cmd_user        = &m;
    cfg.read_wl_chanspec    = v209_mock_wl_chanspec;
    cfg.read_wl_assoclist   = v209_mock_wl_assoclist;
    cfg.wl_user             = &m;
    cfg.read_wpa_bcm2_status = v209_mock_wpa_status;
    cfg.wpa_status_user     = &m;

    hicar_wifi_ap_t *ap = hicar_wifi_ap_create(&cfg);
    assert(ap != NULL);

    /* Passive boot check still defers during early boot */
    assert(hicar_wifi_ap_ensure_pf_rules(ap) == HICAR_ERR_AGAIN);
    assert(m.pf_apply_count == 0);

    /* Active handoff bypasses passive defer, freezes bcm2 scan (NEVER DISABLE_NETWORK!), and applies PF immediately */
    assert(hicar_wifi_ap_on_handoff_begin(ap) == HICAR_OK);
    assert(m.pf_apply_count == 1);
    assert(m.cmd_count == 2);
    assert(strcmp(m.cmds[0], "SCAN_INTERVAL 180") == 0);
    assert(strcmp(m.cmds[1], "ABORT_SCAN") == 0);

    hicar_wifi_ap_stats_t st;
    hicar_wifi_ap_get_stats(ap, &st);
    assert(st.bcm2_scan_backed_off == true);
    assert(st.pf_reloads_ok == 1u);

    /* Timeout RF diagnostic snapshot invokes wl chanspec + assoclist + bcm2 STATUS cleanly */
    hicar_wifi_ap_log_handoff_diag(ap);
    assert(m.wl_ch_calls == 1);
    assert(m.wl_assoc_calls == 1);
    assert(m.wpa_st_calls == 1);

    /* Teardown restores SCAN_INTERVAL 20 even when Ch3 TCP never connected */
    hicar_wifi_ap_on_session_end(ap);
    assert(m.cmd_count == 3);
    assert(strcmp(m.cmds[2], "SCAN_INTERVAL 20") == 0);
    hicar_wifi_ap_get_stats(ap, &st);
    assert(st.bcm2_scan_backed_off == false);

    /* Interlock guard: when ICCOA is active, handoff RF shield must NOT touch bcm2 or PF */
    write_text_file(f_iccoa, "1\n");
    assert(hicar_wifi_ap_on_handoff_begin(ap) == HICAR_ERR_AGAIN);
    assert(m.cmd_count == 3);
    assert(m.pf_apply_count == 1);

    hicar_wifi_ap_destroy(ap);
    remove(f_startup); remove(f_pf_tmp); remove(f_pf_err); remove(f_pf_fail);
    remove(f_iccoa); remove(f_cp); remove(f_cl); remove(f_bridge); remove(f_owner);
    printf("[PASS] 7. v2.0.9 handoff RF shield (bcm2 SCAN_INTERVAL 180 + ABORT_SCAN + immediate PF + assoclist diag + restore)\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    hicar_log_init(NULL, HICAR_LOG_WARN, true);

#ifdef _WIN32
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif

    const char *trust_file = "build/host/test_wl_trust.json";
    test_suite1_wireless_wire_vectors();
    test_suite2_passive_first_pair_and_ch3_loopback(trust_file);
    test_suite2b_24ghz_ch6_compat();
    test_suite3_active_reconnect_and_sts(trust_file);
    test_suite4_ap_conf_and_zero_psk_leak();
    test_suite4c_live_hostapd_status_override();
    test_suite5_p2878_pf_merge_and_keepalive();
    test_suite6_interlocks_and_castd();
    test_suite7_v209_handoff_rf_shield_and_diag();

#ifdef _WIN32
    WSACleanup();
#endif
    printf("\nALL HICAR WIRELESS PROTOCOL & P2878 BCM0 INFRASTRUCTURE TESTS PASSED 100%%!\n");
    return 0;
}
