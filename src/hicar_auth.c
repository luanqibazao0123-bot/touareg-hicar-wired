/**
 * @file hicar_auth.c
 * @brief 100% Clean-Room Pure C11 Huawei HiChain Authentication Engine (Business 19).
 */

#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET auth_sock_t;
#define AUTH_INVALID_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
typedef int auth_sock_t;
#define AUTH_INVALID_SOCK (-1)
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/bignum.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/gcm.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "ed25519_seed.h"
#include "cJSON.h"

#include "hicar_auth.h"

#define TAG "HICHAIN"

#define HICHAIN_INFO_SPEKE_BASE   "hichain_speke_base_info"
#define HICHAIN_INFO_SPEKE_KEY    "hichain_speke_sessionkey_info"
#define HICHAIN_INFO_RETURN_KEY   "hichain_return_key"
#define HICHAIN_INFO_STS_AUTH     "hichain_auth_info"
#define HICHAIN_AAD_EXCHANGE_REQ  "hichain_exchange_request"
#define HICHAIN_AAD_EXCHANGE_RESP "hichain_exchange_response"

/* RFC 3526 Group 15: 3072-bit (384-byte) MODP safe prime p */
static const char k_modp3072_p_hex[] =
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

/* ============================================================================
 * 1. Utility, Constant-Time, Hex & Socket Helpers
 * ============================================================================ */

static void secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) {
        *vp++ = 0u;
    }
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

static bool ct_is_all_zero(const uint8_t *a, size_t len) {
    uint8_t acc = 0u;
    for (size_t i = 0; i < len; i++) {
        acc |= a[i];
    }
    return acc == 0u;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void bytes_to_hex_upper(const uint8_t *in, size_t len, char *out) {
    static const char k_hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u]      = k_hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = k_hex[in[i] & 0x0Fu];
    }
    out[len * 2u] = '\0';
}

static int hex_to_bytes_dyn(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!hex || !out || !out_len) {
        return HICAR_ERR_INVAL;
    }
    size_t hlen = strlen(hex);
    if ((hlen & 1u) != 0u) {
        return HICAR_ERR_INVAL;
    }
    size_t nbytes = hlen / 2u;
    if (nbytes > out_cap) {
        return HICAR_ERR_OVERFLOW;
    }
    for (size_t i = 0; i < nbytes; i++) {
        int hi = hex_val(hex[i * 2u]);
        int lo = hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return HICAR_ERR_INVAL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = nbytes;
    return HICAR_OK;
}

static void pad16_copy(uint8_t dst[16], const uint8_t *src, size_t src_len) {
    memset(dst, 0, 16u);
    if (src && src_len > 0u) {
        memcpy(dst, src, HICAR_MIN(src_len, 16u));
    }
}

static void auth_sock_init_once(void) {
#ifdef _WIN32
    static bool wsa_ok = false;
    if (!wsa_ok) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            wsa_ok = true;
        }
    }
#endif
}

static void auth_sock_close(auth_sock_t *s) {
    if (!s || *s == AUTH_INVALID_SOCK) return;
#ifdef _WIN32
    closesocket(*s);
#else
    close(*s);
#endif
    *s = AUTH_INVALID_SOCK;
}

static void auth_sock_set_nonblock(auth_sock_t s) {
#ifdef _WIN32
    u_long nb = 1ul;
    (void)ioctlsocket(s, FIONBIO, &nb);
#else
    int fl = fcntl(s, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(s, F_SETFL, fl | O_NONBLOCK);
    }
#endif
}

static int auth_sock_send_all(auth_sock_t s, const uint8_t *data, size_t len) {
    if (s == AUTH_INVALID_SOCK) return HICAR_ERR_IO;
    size_t sent = 0u;
    int retries = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(s, (const char *)(data + sent), (int)(len - sent), 0);
        if (n > 0) {
            sent += (size_t)n;
            retries = 0;
            continue;
        }
        if (WSAGetLastError() == WSAEWOULDBLOCK && retries < 200) {
            retries++;
            hicar_sleep_ms(5u);
            continue;
        }
        return HICAR_ERR_IO;
#else
        ssize_t n = send(s, data + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            retries = 0;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && retries < 200) {
            retries++;
            hicar_sleep_ms(5u);
            continue;
        }
        return HICAR_ERR_IO;
#endif
    }
    return HICAR_OK;
}

/* ============================================================================
 * 2. Crypto Primitives (HKDF-SHA256, HMAC-SHA256, AES-128-GCM, MODP3072, X25519)
 * ============================================================================ */

static int hkdf_sha256(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       const char *info,
                       uint8_t *okm, size_t okm_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return HICAR_ERR_CRYPTO;
    int rc = mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len,
                          (const unsigned char *)info, strlen(info),
                          okm, okm_len);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

static int hmac_sha256(const uint8_t *key, size_t key_len,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t out[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return HICAR_ERR_CRYPTO;
    int rc = mbedtls_md_hmac(md, key, key_len, msg, msg_len, out);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

static int aes128_gcm_encrypt(const uint8_t key[16],
                              const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *plain, size_t plain_len,
                              uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t need = HICAR_GCM_NONCE_BYTES + plain_len + HICAR_GCM_TAG_BYTES;
    if (need > out_cap) return HICAR_ERR_OVERFLOW;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u);
    if (rc == 0) {
        memcpy(out, nonce, HICAR_GCM_NONCE_BYTES);
        rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, plain_len,
                                       nonce, HICAR_GCM_NONCE_BYTES,
                                       aad, aad_len,
                                       plain,
                                       out + HICAR_GCM_NONCE_BYTES,
                                       HICAR_GCM_TAG_BYTES,
                                       out + HICAR_GCM_NONCE_BYTES + plain_len);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) return HICAR_ERR_CRYPTO;
    *out_len = need;
    return HICAR_OK;
}

static int aes128_gcm_decrypt(const uint8_t key[16],
                              const uint8_t *sealed, size_t sealed_len,
                              const uint8_t *aad, size_t aad_len,
                              uint8_t *plain_out, size_t plain_cap, size_t *plain_len) {
    if (sealed_len < HICAR_GCM_NONCE_BYTES + HICAR_GCM_TAG_BYTES) {
        return HICAR_ERR_CRYPTO;
    }
    size_t ct_len = sealed_len - HICAR_GCM_NONCE_BYTES - HICAR_GCM_TAG_BYTES;
    if (ct_len > plain_cap) {
        return HICAR_ERR_OVERFLOW;
    }
    const uint8_t *nonce = sealed;
    const uint8_t *ct    = sealed + HICAR_GCM_NONCE_BYTES;
    const uint8_t *tag   = sealed + HICAR_GCM_NONCE_BYTES + ct_len;

    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    int rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 128u);
    if (rc == 0) {
        rc = mbedtls_gcm_auth_decrypt(&gcm, ct_len,
                                      nonce, HICAR_GCM_NONCE_BYTES,
                                      aad, aad_len,
                                      tag, HICAR_GCM_TAG_BYTES,
                                      ct, plain_out);
    }
    mbedtls_gcm_free(&gcm);
    if (rc != 0) return HICAR_ERR_CRYPTO;
    *plain_len = ct_len;
    return HICAR_OK;
}

/* Blinding RNG callback for mbedTLS ECP (independent of deterministic test RNG) */
static int ecp_blinding_rng(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    return (hicar_random_bytes(out, len) == HICAR_OK) ? 0 : -1;
}

static int x25519_public_from_priv(const uint8_t priv32[32], uint8_t out_pub32[32]) {
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_keypair_init(&kp);
    int rc = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &kp, priv32, 32u);
    if (rc == 0) {
        rc = mbedtls_ecp_mul(&kp.MBEDTLS_PRIVATE(grp),
                             &kp.MBEDTLS_PRIVATE(Q),
                             &kp.MBEDTLS_PRIVATE(d),
                             &kp.MBEDTLS_PRIVATE(grp).G,
                             ecp_blinding_rng, NULL);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_write_binary_le(&kp.MBEDTLS_PRIVATE(Q).MBEDTLS_PRIVATE(X),
                                         out_pub32, 32u);
    }
    mbedtls_ecp_keypair_free(&kp);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

static int x25519_compute_shared(const uint8_t priv32[32],
                                 const uint8_t peer_pub32[32],
                                 uint8_t out_shared32[32]) {
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_point q_peer;
    mbedtls_mpi z;
    mbedtls_ecp_keypair_init(&kp);
    mbedtls_ecp_point_init(&q_peer);
    mbedtls_mpi_init(&z);

    int rc = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &kp, priv32, 32u);
    if (rc == 0) {
        rc = mbedtls_ecp_point_read_binary(&kp.MBEDTLS_PRIVATE(grp), &q_peer, peer_pub32, 32u);
    }
    if (rc == 0) {
        rc = mbedtls_ecdh_compute_shared(&kp.MBEDTLS_PRIVATE(grp), &z, &q_peer,
                                         &kp.MBEDTLS_PRIVATE(d),
                                         ecp_blinding_rng, NULL);
    }
    if (rc == 0) {
        rc = mbedtls_mpi_write_binary_le(&z, out_shared32, 32u);
    }

    mbedtls_mpi_free(&z);
    mbedtls_ecp_point_free(&q_peer);
    mbedtls_ecp_keypair_free(&kp);

    if (rc != 0 || ct_is_all_zero(out_shared32, 32u)) {
        secure_zero(out_shared32, 32u);
        return HICAR_ERR_CRYPTO;
    }
    return HICAR_OK;
}

static int modp3072_load_p(mbedtls_mpi *p) {
    uint8_t p_bytes[HICAR_MODP3072_BYTES];
    size_t plen = 0u;
    if (hex_to_bytes_dyn(k_modp3072_p_hex, p_bytes, sizeof(p_bytes), &plen) != HICAR_OK ||
        plen != HICAR_MODP3072_BYTES) {
        return HICAR_ERR_CRYPTO;
    }
    return (mbedtls_mpi_read_binary(p, p_bytes, sizeof(p_bytes)) == 0)
               ? HICAR_OK : HICAR_ERR_CRYPTO;
}

/* ============================================================================
 * 3. Trust Store (trust.json atomic persistence)
 * ============================================================================ */

int hicar_auth_compute_service_id(const char *pkg_name,
                                  const char *service_type,
                                  uint8_t out_service_id[32]) {
    if (!pkg_name || !service_type || !out_service_id) {
        return HICAR_ERR_INVAL;
    }
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    int rc = mbedtls_sha256_starts(&ctx, 0);
    if (rc == 0) rc = mbedtls_sha256_update(&ctx, (const unsigned char *)pkg_name, strlen(pkg_name));
    if (rc == 0) rc = mbedtls_sha256_update(&ctx, (const unsigned char *)service_type, strlen(service_type));
    if (rc == 0) rc = mbedtls_sha256_finish(&ctx, out_service_id);
    mbedtls_sha256_free(&ctx);
    return (rc == 0) ? HICAR_OK : HICAR_ERR_CRYPTO;
}

void hicar_trust_store_init(hicar_trust_store_t *ts) {
    if (!ts) return;
    memset(ts, 0, sizeof(*ts));
}

int hicar_trust_store_put_identity(hicar_trust_store_t *ts, const hicar_trust_identity_t *id) {
    if (!ts || !id) return HICAR_ERR_INVAL;
    for (size_t i = 0; i < ts->identity_count; i++) {
        if (memcmp(ts->identities[i].service_id, id->service_id, 32u) == 0 &&
            strcmp(ts->identities[i].auth_id, id->auth_id) == 0) {
            ts->identities[i] = *id;
            return HICAR_OK;
        }
    }
    if (ts->identity_count >= HICAR_TRUST_MAX_IDENTITIES) {
        return HICAR_ERR_OVERFLOW;
    }
    ts->identities[ts->identity_count++] = *id;
    return HICAR_OK;
}

int hicar_trust_store_put_peer(hicar_trust_store_t *ts, const hicar_trust_peer_t *peer) {
    if (!ts || !peer) return HICAR_ERR_INVAL;
    for (size_t i = 0; i < ts->peer_count; i++) {
        if (memcmp(ts->peers[i].service_id, peer->service_id, 32u) == 0 &&
            strcmp(ts->peers[i].auth_id, peer->auth_id) == 0) {
            ts->peers[i] = *peer;
            return HICAR_OK;
        }
    }
    if (ts->peer_count >= HICAR_TRUST_MAX_PEERS) {
        /* Evict oldest slot (index 0) so pairing a new phone never fails permanently */
        memmove(&ts->peers[0], &ts->peers[1],
                (HICAR_TRUST_MAX_PEERS - 1u) * sizeof(ts->peers[0]));
        ts->peers[HICAR_TRUST_MAX_PEERS - 1u] = *peer;
        return HICAR_OK;
    }
    ts->peers[ts->peer_count++] = *peer;
    return HICAR_OK;
}

size_t hicar_trust_store_remove_identity(hicar_trust_store_t *ts, const char *auth_id) {
    if (!ts || !auth_id || auth_id[0] == '\0') return 0u;
    size_t removed = 0u;
    size_t dst = 0u;
    for (size_t i = 0; i < ts->identity_count; i++) {
        if (strcmp(ts->identities[i].auth_id, auth_id) == 0) {
            removed++;
            continue;
        }
        if (dst != i) {
            ts->identities[dst] = ts->identities[i];
        }
        dst++;
    }
    if (removed > 0u) {
        memset(&ts->identities[dst], 0, (ts->identity_count - dst) * sizeof(ts->identities[0]));
        ts->identity_count = dst;
    }
    return removed;
}

size_t hicar_trust_store_remove_peer(hicar_trust_store_t *ts, const char *auth_id) {
    if (!ts || !auth_id || auth_id[0] == '\0') return 0u;
    size_t removed = 0u;
    size_t dst = 0u;
    for (size_t i = 0; i < ts->peer_count; i++) {
        if (strcmp(ts->peers[i].auth_id, auth_id) == 0) {
            removed++;
            continue;
        }
        if (dst != i) {
            ts->peers[dst] = ts->peers[i];
        }
        dst++;
    }
    if (removed > 0u) {
        memset(&ts->peers[dst], 0, (ts->peer_count - dst) * sizeof(ts->peers[0]));
        ts->peer_count = dst;
    }
    return removed;
}

const hicar_trust_identity_t *hicar_trust_store_find_identity(const hicar_trust_store_t *ts,
                                                              const uint8_t service_id[32],
                                                              const char *auth_id) {
    if (!ts || !service_id || !auth_id) return NULL;
    for (size_t i = 0; i < ts->identity_count; i++) {
        if (memcmp(ts->identities[i].service_id, service_id, 32u) == 0 &&
            strcmp(ts->identities[i].auth_id, auth_id) == 0) {
            return &ts->identities[i];
        }
    }
    return NULL;
}

const hicar_trust_peer_t *hicar_trust_store_find_peer(const hicar_trust_store_t *ts,
                                                      const uint8_t service_id[32],
                                                      const char *auth_id) {
    if (!ts || !service_id || !auth_id) return NULL;
    for (size_t i = 0; i < ts->peer_count; i++) {
        if (memcmp(ts->peers[i].service_id, service_id, 32u) == 0 &&
            strcmp(ts->peers[i].auth_id, auth_id) == 0) {
            return &ts->peers[i];
        }
    }
    return NULL;
}

static bool auth_normalize_bt_mac(const char *str, char out_upper[18]) {
    if (!str || !out_upper) return false;
    uint8_t mac[6];
    if (hicar_identity_parse_mac(str, mac) != HICAR_OK) {
        return false;
    }
    static const uint8_t k_zero[6]  = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t k_dummy[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    if (memcmp(mac, k_zero, 6u) == 0 || memcmp(mac, k_dummy, 6u) == 0) {
        return false;
    }
    snprintf(out_upper, 18u, "%02X:%02X:%02X:%02X:%02X:%02X",
             (unsigned)mac[0], (unsigned)mac[1], (unsigned)mac[2],
             (unsigned)mac[3], (unsigned)mac[4], (unsigned)mac[5]);
    return true;
}

const hicar_trust_peer_t *hicar_trust_store_find_peer_by_bt_mac(const hicar_trust_store_t *ts,
                                                                const char *bt_mac) {
    if (!ts || !bt_mac || bt_mac[0] == '\0') return NULL;
    char norm[18];
    if (!auth_normalize_bt_mac(bt_mac, norm)) return NULL;
    for (size_t i = 0; i < ts->peer_count; i++) {
        if (ts->peers[i].peer_bt_mac[0] != '\0' &&
            strcmp(ts->peers[i].peer_bt_mac, norm) == 0) {
            return &ts->peers[i];
        }
    }
    return NULL;
}

int hicar_trust_store_load(hicar_trust_store_t *ts, const char *path) {
    if (!ts || !path || path[0] == '\0') {
        return HICAR_ERR_INVAL;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return HICAR_ERR_NOT_FOUND;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return HICAR_ERR_IO;
    }
    long fsz = ftell(fp);
    if (fsz <= 0 || fsz > 262144L) {
        fclose(fp);
        return HICAR_ERR_PROTO;
    }
    rewind(fp);
    char *buf = (char *)malloc((size_t)fsz + 1u);
    if (!buf) {
        fclose(fp);
        return HICAR_ERR_NOMEM;
    }
    size_t rd = fread(buf, 1u, (size_t)fsz, fp);
    fclose(fp);
    if (rd != (size_t)fsz) {
        free(buf);
        return HICAR_ERR_IO;
    }
    buf[rd] = '\0';

    cJSON *root = cJSON_Parse(buf);
    free(buf);
    if (!root || !cJSON_IsObject(root)) {
        if (root) cJSON_Delete(root);
        return HICAR_ERR_PROTO;
    }

    hicar_trust_store_t tmp;
    hicar_trust_store_init(&tmp);

    const cJSON *idents = cJSON_GetObjectItemCaseSensitive(root, "identities");
    if (cJSON_IsArray(idents)) {
        const cJSON *it = NULL;
        cJSON_ArrayForEach(it, idents) {
            const cJSON *jsid  = cJSON_GetObjectItemCaseSensitive(it, "serviceId");
            const cJSON *jaid  = cJSON_GetObjectItemCaseSensitive(it, "authId");
            const cJSON *jseed = cJSON_GetObjectItemCaseSensitive(it, "privateKeySeed");
            const cJSON *jpub  = cJSON_GetObjectItemCaseSensitive(it, "publicKey");
            if (!cJSON_IsString(jsid) || !cJSON_IsString(jaid) ||
                !cJSON_IsString(jseed) || !cJSON_IsString(jpub)) {
                continue;
            }
            hicar_trust_identity_t rec;
            memset(&rec, 0, sizeof(rec));
            size_t n1 = 0u, n2 = 0u, n3 = 0u;
            if (hex_to_bytes_dyn(jsid->valuestring, rec.service_id, 32u, &n1) != HICAR_OK || n1 != 32u) continue;
            if (hex_to_bytes_dyn(jseed->valuestring, rec.priv_seed, 32u, &n2) != HICAR_OK || n2 != 32u) continue;
            if (hex_to_bytes_dyn(jpub->valuestring, rec.pub_key, 32u, &n3) != HICAR_OK || n3 != 32u) continue;
            if (strlen(jaid->valuestring) > HICAR_AUTH_ID_BYTES) continue;
            snprintf(rec.auth_id, sizeof(rec.auth_id), "%s", jaid->valuestring);

            /* Spec Section 3.6: verify Ed25519_PublicKey(privateKeySeed) == publicKey on load! */
            uint8_t derived_pub[32];
            if (ed25519_seed_public_key(derived_pub, rec.priv_seed) != 1 ||
                !ct_equal(derived_pub, rec.pub_key, 32u)) {
                HICAR_LOGW(TAG, "trust.json: skipping identity with mismatched Ed25519 keypair");
                continue;
            }
            (void)hicar_trust_store_put_identity(&tmp, &rec);
        }
    }

    const cJSON *peers = cJSON_GetObjectItemCaseSensitive(root, "peers");
    if (cJSON_IsArray(peers)) {
        const cJSON *it = NULL;
        cJSON_ArrayForEach(it, peers) {
            const cJSON *jsid = cJSON_GetObjectItemCaseSensitive(it, "serviceId");
            const cJSON *jaid = cJSON_GetObjectItemCaseSensitive(it, "authId");
            const cJSON *jpub = cJSON_GetObjectItemCaseSensitive(it, "publicKey");
            const cJSON *jut  = cJSON_GetObjectItemCaseSensitive(it, "userType");
            const cJSON *jpt  = cJSON_GetObjectItemCaseSensitive(it, "pairType");
            const cJSON *jbt  = cJSON_GetObjectItemCaseSensitive(it, "peerBtMac");
            if (!cJSON_IsString(jsid) || !cJSON_IsString(jaid) || !cJSON_IsString(jpub)) {
                continue;
            }
            hicar_trust_peer_t rec;
            memset(&rec, 0, sizeof(rec));
            size_t n1 = 0u, n2 = 0u;
            if (hex_to_bytes_dyn(jsid->valuestring, rec.service_id, 32u, &n1) != HICAR_OK || n1 != 32u) continue;
            if (hex_to_bytes_dyn(jpub->valuestring, rec.pub_key, 32u, &n2) != HICAR_OK || n2 != 32u) continue;
            if (strlen(jaid->valuestring) > HICAR_AUTH_ID_BYTES) continue;
            snprintf(rec.auth_id, sizeof(rec.auth_id), "%s", jaid->valuestring);
            rec.user_type = cJSON_IsNumber(jut) ? jut->valueint : 1;
            rec.pair_type = cJSON_IsNumber(jpt) ? jpt->valueint : 0;
            if (cJSON_IsString(jbt) && jbt->valuestring && jbt->valuestring[0] != '\0') {
                (void)auth_normalize_bt_mac(jbt->valuestring, rec.peer_bt_mac);
            }
            (void)hicar_trust_store_put_peer(&tmp, &rec);
        }
    }

    cJSON_Delete(root);
    *ts = tmp;
    return HICAR_OK;
}

int hicar_trust_store_save(const hicar_trust_store_t *ts, const char *path) {
    if (!ts || !path || path[0] == '\0') {
        return HICAR_ERR_INVAL;
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) return HICAR_ERR_NOMEM;
    cJSON_AddNumberToObject(root, "version", 1);

    cJSON *idents = cJSON_AddArrayToObject(root, "identities");
    cJSON *peers  = cJSON_AddArrayToObject(root, "peers");
    if (!idents || !peers) {
        cJSON_Delete(root);
        return HICAR_ERR_NOMEM;
    }

    char hex64[65];
    for (size_t i = 0; i < ts->identity_count; i++) {
        cJSON *obj = cJSON_CreateObject();
        if (!obj) { cJSON_Delete(root); return HICAR_ERR_NOMEM; }
        bytes_to_hex_upper(ts->identities[i].service_id, 32u, hex64);
        cJSON_AddStringToObject(obj, "serviceId", hex64);
        cJSON_AddStringToObject(obj, "authId", ts->identities[i].auth_id);
        bytes_to_hex_upper(ts->identities[i].priv_seed, 32u, hex64);
        cJSON_AddStringToObject(obj, "privateKeySeed", hex64);
        bytes_to_hex_upper(ts->identities[i].pub_key, 32u, hex64);
        cJSON_AddStringToObject(obj, "publicKey", hex64);
        cJSON_AddItemToArray(idents, obj);
    }

    for (size_t i = 0; i < ts->peer_count; i++) {
        cJSON *obj = cJSON_CreateObject();
        if (!obj) { cJSON_Delete(root); return HICAR_ERR_NOMEM; }
        bytes_to_hex_upper(ts->peers[i].service_id, 32u, hex64);
        cJSON_AddStringToObject(obj, "serviceId", hex64);
        cJSON_AddStringToObject(obj, "authId", ts->peers[i].auth_id);
        bytes_to_hex_upper(ts->peers[i].pub_key, 32u, hex64);
        cJSON_AddStringToObject(obj, "publicKey", hex64);
        cJSON_AddNumberToObject(obj, "userType", ts->peers[i].user_type);
        cJSON_AddNumberToObject(obj, "pairType", ts->peers[i].pair_type);
        if (ts->peers[i].peer_bt_mac[0] != '\0') {
            cJSON_AddStringToObject(obj, "peerBtMac", ts->peers[i].peer_bt_mac);
        }
        cJSON_AddItemToArray(peers, obj);
    }

    char *printed = cJSON_Print(root);
    cJSON_Delete(root);
    if (!printed) {
        return HICAR_ERR_NOMEM;
    }

    char tmp_path[320];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.new", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        cJSON_free(printed);
        return HICAR_ERR_OVERFLOW;
    }

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        cJSON_free(printed);
        return HICAR_ERR_IO;
    }
    size_t plen = strlen(printed);
    size_t wr = fwrite(printed, 1u, plen, fp);
    int fl = fflush(fp);
#ifndef _WIN32
    int fd = fileno(fp);
    if (fd >= 0) {
        (void)fsync(fd);
    }
#endif
    fclose(fp);
    cJSON_free(printed);

    if (wr != plen || fl != 0) {
        (void)remove(tmp_path);
        return HICAR_ERR_IO;
    }

#ifdef _WIN32
    if (!MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        (void)remove(path);
        if (rename(tmp_path, path) != 0) {
            (void)remove(tmp_path);
            return HICAR_ERR_IO;
        }
    }
#else
    (void)chmod(tmp_path, 0600);
    if (rename(tmp_path, path) != 0) {
        (void)unlink(tmp_path);
        return HICAR_ERR_IO;
    }
#endif
    return HICAR_OK;
}

/* ============================================================================
 * 4. Bare JSON Object Stream Framer (Spec Section 3.1, Max 10240B)
 * ============================================================================ */

void hicar_json_framer_reset(hicar_json_framer_t *f) {
    if (!f) return;
    memset(f, 0, sizeof(*f));
}

int hicar_json_framer_feed(hicar_json_framer_t *f,
                           const uint8_t *data, size_t len,
                           size_t *out_consumed,
                           char *out_json, size_t out_cap,
                           size_t *out_json_len) {
    if (!f || !out_consumed || !out_json || !out_json_len || (len > 0u && !data)) {
        return HICAR_ERR_INVAL;
    }
    *out_consumed = 0u;
    *out_json_len = 0u;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        if (!f->started) {
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                *out_consumed = i + 1u;
                continue;
            }
            if (c != '{') {
                hicar_json_framer_reset(f);
                return HICAR_ERR_PROTO;
            }
            f->started   = true;
            f->depth     = 1;
            f->in_string = false;
            f->escape    = false;
            f->len       = 0u;
            f->buf[f->len++] = c;
            *out_consumed = i + 1u;
            continue;
        }

        if (f->len >= HICAR_AUTH_JSON_MAX_BYTES) {
            hicar_json_framer_reset(f);
            return HICAR_ERR_OVERFLOW;
        }
        f->buf[f->len++] = c;
        *out_consumed = i + 1u;

        if (f->in_string) {
            if (f->escape) {
                f->escape = false;
            } else if (c == '\\') {
                f->escape = true;
            } else if (c == '"') {
                f->in_string = false;
            }
        } else {
            if (c == '"') {
                f->in_string = true;
            } else if (c == '{') {
                f->depth++;
            } else if (c == '}') {
                f->depth--;
                if (f->depth == 0) {
                    if (f->len + 1u > out_cap) {
                        hicar_json_framer_reset(f);
                        return HICAR_ERR_OVERFLOW;
                    }
                    memcpy(out_json, f->buf, f->len);
                    out_json[f->len] = '\0';
                    *out_json_len    = f->len;
                    hicar_json_framer_reset(f);
                    return 1;
                }
                if (f->depth < 0) {
                    hicar_json_framer_reset(f);
                    return HICAR_ERR_PROTO;
                }
            }
        }
    }

    return 0;
}

/* ============================================================================
 * 5. HiChain JSON Parsing & Message Helpers
 * ============================================================================ */

static bool json_get_int_flex(const cJSON *obj, const char *key, int *out_val) {
    if (!obj || !key || !out_val) return false;
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!it) return false;
    if (cJSON_IsNumber(it)) {
        *out_val = it->valueint;
        return true;
    }
    if (cJSON_IsString(it) && it->valuestring && it->valuestring[0] != '\0') {
        char *endp = NULL;
        long v = strtol(it->valuestring, &endp, 10);
        if (endp != it->valuestring && *endp == '\0') {
            *out_val = (int)v;
            return true;
        }
    }
    return false;
}

static bool json_get_bool_flex(const cJSON *obj, const char *key, bool *out_val) {
    if (!obj || !key || !out_val) return false;
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (!it) return false;
    if (cJSON_IsBool(it)) {
        *out_val = cJSON_IsTrue(it) ? true : false;
        return true;
    }
    if (cJSON_IsNumber(it)) {
        *out_val = (it->valueint != 0);
        return true;
    }
    return false;
}

static int parse_semver3(const char *s, int v[3]) {
    if (!s) return -1;
    int a = 0, b = 0, c = 0;
    if (sscanf(s, "%d.%d.%d", &a, &b, &c) != 3) {
        return -1;
    }
    v[0] = a; v[1] = b; v[2] = c;
    return 0;
}

static int cmp_semver3(const int a[3], const int b[3]) {
    for (int i = 0; i < 3; i++) {
        if (a[i] != b[i]) return (a[i] < b[i]) ? -1 : 1;
    }
    return 0;
}

static bool check_hichain_version_compat(const cJSON *payload) {
    const cJSON *ver = cJSON_GetObjectItemCaseSensitive(payload, "version");
    if (!cJSON_IsObject(ver)) return false;
    const cJSON *cur = cJSON_GetObjectItemCaseSensitive(ver, "currentVersion");
    const cJSON *min = cJSON_GetObjectItemCaseSensitive(ver, "minVersion");
    if (!cJSON_IsString(cur) || !cJSON_IsString(min)) return false;

    int cur_v[3], min_v[3];
    static const int k_v100[3] = { 1, 0, 0 };
    if (parse_semver3(cur->valuestring, cur_v) != 0 ||
        parse_semver3(min->valuestring, min_v) != 0) {
        return false;
    }
    return (cmp_semver3(cur_v, k_v100) >= 0 && cmp_semver3(min_v, k_v100) <= 0);
}

static int format_inform_err(uint16_t err_code, char *out_json, size_t out_cap) {
    /* Spec Section 3.6: note space after comma */
    int n = snprintf(out_json, out_cap,
                     "{\"message\":%u, \"payload\":{\"errorCode\":%u}}",
                     (unsigned)HICHAIN_MSG_INFORM_ERR, (unsigned)err_code);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }
    return HICAR_OK;
}

/* ============================================================================
 * 6. HiChain Auth Session Struct & Engine
 * ============================================================================ */

struct hicar_auth {
    hicar_auth_config_t    cfg;
    hicar_auth_callbacks_t cbs;
    char                   trust_path[256];
    char                   pkg_name[64];
    char                   service_type[64];
    char                   car_brand[32];
    char                   fixed_pin[8];
    bool                   has_fixed_pin;
    bool                   wireless_mode;
    bool                   active_reconnect;
    char                   wireless_pin[8];
    bool                   has_wireless_pin;
    char                   peer_bt_mac[18];
    uint8_t                default_service_id[32];
    /* Wired-only self-healing for STS inform_error code=17 (Issue #3/#1).
     * Enabled by default; disable via /tmp/hicar_no_sts_code17_repair.
     * Survives hicar_auth_reset_session() and is capped per peer. */
    bool                   sts_code17_repair_enabled;
    bool                   repair_requested;
    bool                   repair_active_this_session;
    char                   repair_peer_id[HICAR_AUTH_ID_BYTES + 1u];
    uint32_t               repair_attempts;
    /* Experimental Issue #3 r6: wired-only identity rotation + trust prune after
     * forced PAKE re-pair was ignored AND STS returned code=17 again. */
    bool                   id_rotate_enabled;
    bool                   id_rotate_requested;
    char                   id_rotate_peer_id[HICAR_AUTH_ID_BYTES + 1u];

    hicar_trust_store_t    trust;
    hicar_json_framer_t    framer;

    hicar_auth_state_t     state;
    bool                   seen_oper3;
    uint32_t               handshake_count;
    bool                   peer_has_pin;
    bool                   peer_usb_conn;
    char                   peer_id[HICAR_AUTH_ID_BYTES + 1u];
    char                   phone_version[32];
    int                    phone_hicar_major;
    char                   pin_code[7];
    bool                   has_pin;

    /* PAKE state (SPEKE + Exchange) */
    bool                   pake_m1_generated;
    uint8_t                pake_salt[16];
    uint8_t                pake_self_ch[16];
    uint8_t                pake_peer_ch[16];
    uint8_t                pake_esk[32];
    uint8_t                pake_self_epk[HICAR_MODP3072_BYTES];
    uint8_t                pake_session_key[16];
    uint8_t                pake_pending_service_key[16];

    /* STS state (X25519 + Ed25519 + GCM) */
    uint8_t                sts_service_id[32];
    uint8_t                sts_salt[16];
    uint8_t                sts_peer_ch[16];
    uint8_t                sts_self_ch[16];
    uint8_t                sts_self_pub[32];
    uint8_t                sts_peer_pub[32];
    uint8_t                sts_session_key[16];
    uint8_t                sts_peer_ed_pub[32];

    /* Final output */
    uint8_t                session_key[HICAR_SESSION_KEY_BYTES];
    bool                   has_session_key;
    bool                   was_sts;
    uint16_t               last_hc_error;
    int                    last_hc_auth_form;
    char                   last_hc_root_keys[96];

    /* Built-in Business 19 TCP server */
    auth_sock_t            listen_fd;
    auth_sock_t            client_fd;
};

static int auth_rand(hicar_auth_t *auth, uint8_t *out, size_t len) {
    if (auth && auth->cfg.rng_fn) {
        return auth->cfg.rng_fn(auth->cfg.rng_user, out, len);
    }
    return hicar_random_bytes(out, len);
}

static void auth_generate_pin(hicar_auth_t *auth) {
    if (auth->has_fixed_pin) {
        memcpy(auth->pin_code, auth->fixed_pin, 7u);
        auth->has_pin = true;
        return;
    }
    uint32_t r = 0u;
    if (auth_rand(auth, (uint8_t *)&r, sizeof(r)) != HICAR_OK) {
        r = (uint32_t)hicar_monotonic_ms() ^ 0x13579Bu;
    }
    snprintf(auth->pin_code, sizeof(auth->pin_code), "%06u", (unsigned)(r % 1000000u));
    auth->has_pin = true;
}

static int auth_fail_with_err(hicar_auth_t *auth, uint16_t err_code,
                              char *out_json, size_t out_cap, int *out_res) {
    auth->state         = HICAR_AUTH_STATE_FAILED;
    auth->last_hc_error = err_code;
    if (out_res) *out_res = HICHAIN_RES_END_FAILED;
    return format_inform_err(err_code, out_json, out_cap);
}

#define HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS 3u

static void auth_pubkey_fp_hex(const uint8_t pub32[32], char out_hex17[17]) {
    uint8_t fp[32];
    if (mbedtls_sha256(pub32, 32u, fp, 0) == 0) {
        bytes_to_hex_upper(fp, 8u, out_hex17);
    } else {
        snprintf(out_hex17, 17u, "0000000000000000");
    }
}

/* Format JSON object key names only (never values) for privacy-safe wire diagnostics. */
static void auth_format_json_keys(const cJSON *obj, char *out, size_t cap) {
    if (!out || cap == 0u) return;
    out[0] = '\0';
    if (!obj || !cJSON_IsObject(obj)) return;
    size_t pos = 0u;
    const cJSON *it = obj->child;
    while (it && pos + 1u < cap) {
        const char *k = it->string ? it->string : "?";
        int n = snprintf(out + pos, cap - pos, "%s%s", (pos > 0u) ? "," : "", k);
        if (n <= 0) break;
        size_t adv = (size_t)n;
        if (adv >= cap - pos) {
            pos = cap - 1u;
            break;
        }
        pos += adv;
        it = it->next;
    }
    out[pos] = '\0';
}

static const char *auth_json_item_type(const cJSON *it) {
    if (!it) return "none";
    if (cJSON_IsString(it)) return "str";
    if (cJSON_IsNumber(it)) return "num";
    if (cJSON_IsBool(it)) return "bool";
    if (cJSON_IsObject(it)) return "obj";
    if (cJSON_IsArray(it)) return "arr";
    return "other";
}

static void auth_extract_ver_pair(const cJSON *payload, const char **out_cur, const char **out_min) {
    if (out_cur) *out_cur = "";
    if (out_min) *out_min = "";
    const cJSON *ver = cJSON_GetObjectItemCaseSensitive(payload, "version");
    if (!cJSON_IsObject(ver)) return;
    const cJSON *cur = cJSON_GetObjectItemCaseSensitive(ver, "currentVersion");
    const cJSON *min = cJSON_GetObjectItemCaseSensitive(ver, "minVersion");
    if (out_cur && cJSON_IsString(cur) && cur->valuestring) *out_cur = cur->valuestring;
    if (out_min && cJSON_IsString(min) && min->valuestring) *out_min = min->valuestring;
}

/* Parse pkgName + hex-encoded serviceType from a HiChain payload and compute
 * serviceId = SHA-256(pkgName || serviceType) for privacy-safe diagnostics
 * without altering any wire bytes or trust store contents. */
static bool auth_parse_service_id(const cJSON *payload, uint8_t sid[32],
                                  const char **out_pkg, const char **out_st_hex,
                                  char *st_ascii, size_t st_ascii_cap) {
    const cJSON *j_pkg = cJSON_GetObjectItemCaseSensitive(payload, "pkgName");
    const cJSON *j_st  = cJSON_GetObjectItemCaseSensitive(payload, "serviceType");
    if (out_pkg) *out_pkg = (cJSON_IsString(j_pkg) && j_pkg->valuestring) ? j_pkg->valuestring : "";
    if (out_st_hex) *out_st_hex = (cJSON_IsString(j_st) && j_st->valuestring) ? j_st->valuestring : "";
    if (st_ascii && st_ascii_cap > 0u) st_ascii[0] = '\0';
    if (!cJSON_IsString(j_pkg) || !j_pkg->valuestring || j_pkg->valuestring[0] == '\0' ||
        !cJSON_IsString(j_st) || !j_st->valuestring || j_st->valuestring[0] == '\0') {
        return false;
    }
    uint8_t st_raw[128];
    size_t st_len = 0u;
    if (hex_to_bytes_dyn(j_st->valuestring, st_raw, sizeof(st_raw) - 1u, &st_len) != HICAR_OK ||
        st_len == 0u) {
        return false;
    }
    st_raw[st_len] = '\0';
    if (st_ascii && st_ascii_cap > 0u) {
        size_t copy_n = HICAR_MIN(st_len, st_ascii_cap - 1u);
        for (size_t i = 0u; i < copy_n; i++) {
            unsigned char ch = st_raw[i];
            st_ascii[i] = (ch >= 0x20u && ch <= 0x7Eu) ? (char)ch : '.';
        }
        st_ascii[copy_n] = '\0';
    }
    return hicar_auth_compute_service_id(j_pkg->valuestring, (const char *)st_raw, sid) == HICAR_OK;
}

/* ---- PAKE Round 1: message 1 -> 32769 (0x8001) ---- */
static int handle_pake_m1(hicar_auth_t *auth, const cJSON *payload,
                          char *out_json, size_t out_cap, int *out_res) {
    int op = 0;
    if (!json_get_int_flex(payload, "operationCode", &op) || op != HICHAIN_OP_BIND) {
        return auth_fail_with_err(auth, HICHAIN_ERR_OPERATION_CODE, out_json, out_cap, out_res);
    }
    if (!check_hichain_version_compat(payload)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERSION_UNSUPPORT, out_json, out_cap, out_res);
    }
    if (!auth->has_pin || auth->pin_code[0] == '\0') {
        return auth_fail_with_err(auth, HICHAIN_ERR_SERVICE_CONFIRM, out_json, out_cap, out_res);
    }

    /* Privacy-safe diagnostic: log whether PAKE M1 carries pkgName/serviceType
     * and wire field schema without changing any wire bytes or trust store keys. */
    {
        uint8_t m1_sid[32];
        const char *m1_pkg = "";
        const char *m1_st_hex = "";
        const char *m1_vc = "", *m1_vm = "";
        char m1_st_ascii[64], m1_keys[160], def_sid_hex[65];
        auth_format_json_keys(payload, m1_keys, sizeof(m1_keys));
        auth_extract_ver_pair(payload, &m1_vc, &m1_vm);
        bytes_to_hex_upper(auth->default_service_id, 32u, def_sid_hex);
        if (auth_parse_service_id(payload, m1_sid, &m1_pkg, &m1_st_hex,
                                  m1_st_ascii, sizeof(m1_st_ascii))) {
            char m1_sid_hex[65];
            bytes_to_hex_upper(m1_sid, 32u, m1_sid_hex);
            HICAR_LOGI(TAG, "PAKE M1: hasSid=1 pkg='%s' st='%s' ver=%s/%s keys=[%s] pakeSid=%.16s... defSid=%.16s... match=%d",
                       m1_pkg, m1_st_ascii, m1_vc, m1_vm, m1_keys, m1_sid_hex, def_sid_hex,
                       memcmp(m1_sid, auth->default_service_id, 32u) == 0 ? 1 : 0);
        } else {
            HICAR_LOGI(TAG, "PAKE M1: hasSid=0 pkg='%s' stHex='%.32s' ver=%s/%s keys=[%s] defSid=%.16s...",
                       m1_pkg, m1_st_hex, m1_vc, m1_vm, m1_keys, def_sid_hex);
        }
    }

    if (!auth->pake_m1_generated) {
        /* EXACT OpenHC / deviceauth_lite RNG draw order: salt(16) -> selfChallenge(16) -> esk(32) */
        if (auth_rand(auth, auth->pake_salt, 16u) != HICAR_OK ||
            auth_rand(auth, auth->pake_self_ch, 16u) != HICAR_OK ||
            auth_rand(auth, auth->pake_esk, 32u) != HICAR_OK) {
            return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
        }

        uint8_t secret[32];
        if (hkdf_sha256(auth->pake_salt, 16u,
                        (const uint8_t *)auth->pin_code, strlen(auth->pin_code),
                        HICHAIN_INFO_SPEKE_BASE, secret, sizeof(secret)) != HICAR_OK) {
            return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
        }

        mbedtls_mpi p, m_sec, m_two, m_base, m_esk, m_epk;
        mbedtls_mpi_init(&p); mbedtls_mpi_init(&m_sec); mbedtls_mpi_init(&m_two);
        mbedtls_mpi_init(&m_base); mbedtls_mpi_init(&m_esk); mbedtls_mpi_init(&m_epk);

        int mrc = (modp3072_load_p(&p) == HICAR_OK) ? 0 : -1;
        if (mrc == 0) mrc = mbedtls_mpi_read_binary(&m_sec, secret, sizeof(secret));
        if (mrc == 0) mrc = mbedtls_mpi_lset(&m_two, 2);
        if (mrc == 0) mrc = mbedtls_mpi_exp_mod(&m_base, &m_sec, &m_two, &p, NULL);
        if (mrc == 0) mrc = mbedtls_mpi_read_binary(&m_esk, auth->pake_esk, sizeof(auth->pake_esk));
        if (mrc == 0) mrc = mbedtls_mpi_exp_mod(&m_epk, &m_base, &m_esk, &p, NULL);
        if (mrc == 0) mrc = mbedtls_mpi_write_binary(&m_epk, auth->pake_self_epk, HICAR_MODP3072_BYTES);

        mbedtls_mpi_free(&p); mbedtls_mpi_free(&m_sec); mbedtls_mpi_free(&m_two);
        mbedtls_mpi_free(&m_base); mbedtls_mpi_free(&m_esk); mbedtls_mpi_free(&m_epk);
        secure_zero(secret, sizeof(secret));

        if (mrc != 0) {
            return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
        }
        auth->pake_m1_generated = true;
    }

    char ch_hex[33], salt_hex[33], epk_hex[HICAR_MODP3072_BYTES * 2u + 1u];
    bytes_to_hex_upper(auth->pake_self_ch, 16u, ch_hex);
    bytes_to_hex_upper(auth->pake_salt, 16u, salt_hex);
    bytes_to_hex_upper(auth->pake_self_epk, HICAR_MODP3072_BYTES, epk_hex);

    int n = snprintf(out_json, out_cap,
                     "{\"message\":%u,\"payload\":{"
                     "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
                     "\"challenge\":\"%s\",\"salt\":\"%s\",\"epk\":\"%s\"}}",
                     (unsigned)HICHAIN_MSG_PAKE_RESP, ch_hex, salt_hex, epk_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }
    auth->state = HICAR_AUTH_STATE_PAKE_WAIT_M2;
    if (out_res) *out_res = HICHAIN_RES_PROCESSING;
    return HICAR_OK;
}

/* ---- PAKE Round 2: message 2 -> 32770 (0x8002) ---- */
static int handle_pake_m2(hicar_auth_t *auth, const cJSON *payload,
                          char *out_json, size_t out_cap, int *out_res) {
    if (auth->state != HICAR_AUTH_STATE_PAKE_WAIT_M2) {
        return auth_fail_with_err(auth, HICHAIN_ERR_PROTOCOL_STATE, out_json, out_cap, out_res);
    }
    const cJSON *j_kcf = cJSON_GetObjectItemCaseSensitive(payload, "kcfData");
    const cJSON *j_ch  = cJSON_GetObjectItemCaseSensitive(payload, "challenge");
    const cJSON *j_epk = cJSON_GetObjectItemCaseSensitive(payload, "epk");
    if (!cJSON_IsString(j_kcf) || !cJSON_IsString(j_ch) || !cJSON_IsString(j_epk)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }

    uint8_t peer_kcf[32], peer_ch_raw[16], peer_epk_raw[HICAR_MODP3072_BYTES];
    size_t kcf_len = 0u, ch_len = 0u, epk_len = 0u;
    if (hex_to_bytes_dyn(j_kcf->valuestring, peer_kcf, sizeof(peer_kcf), &kcf_len) != HICAR_OK ||
        kcf_len != 32u ||
        hex_to_bytes_dyn(j_ch->valuestring, peer_ch_raw, sizeof(peer_ch_raw), &ch_len) != HICAR_OK ||
        ch_len == 0u || ch_len > 16u ||
        hex_to_bytes_dyn(j_epk->valuestring, peer_epk_raw, sizeof(peer_epk_raw), &epk_len) != HICAR_OK ||
        epk_len == 0u || epk_len > HICAR_MODP3072_BYTES) {
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    pad16_copy(auth->pake_peer_ch, peer_ch_raw, ch_len);

    mbedtls_mpi p, p_minus_1, m_pepk, m_esk, m_shared;
    mbedtls_mpi_init(&p); mbedtls_mpi_init(&p_minus_1);
    mbedtls_mpi_init(&m_pepk); mbedtls_mpi_init(&m_esk); mbedtls_mpi_init(&m_shared);

    uint8_t shared384[HICAR_MODP3072_BYTES];
    int mrc = (modp3072_load_p(&p) == HICAR_OK) ? 0 : -1;
    if (mrc == 0) mrc = mbedtls_mpi_sub_int(&p_minus_1, &p, 1);
    if (mrc == 0) mrc = mbedtls_mpi_read_binary(&m_pepk, peer_epk_raw, epk_len);
    /* Spec Section 3.3: MUST verify 1 < peer_epk < p - 1 */
    if (mrc == 0) {
        if (mbedtls_mpi_cmp_int(&m_pepk, 1) <= 0 || mbedtls_mpi_cmp_mpi(&m_pepk, &p_minus_1) >= 0) {
            mrc = -1;
        }
    }
    if (mrc == 0) mrc = mbedtls_mpi_read_binary(&m_esk, auth->pake_esk, sizeof(auth->pake_esk));
    if (mrc == 0) mrc = mbedtls_mpi_exp_mod(&m_shared, &m_pepk, &m_esk, &p, NULL);
    if (mrc == 0) mrc = mbedtls_mpi_write_binary(&m_shared, shared384, sizeof(shared384));

    mbedtls_mpi_free(&p); mbedtls_mpi_free(&p_minus_1);
    mbedtls_mpi_free(&m_pepk); mbedtls_mpi_free(&m_esk); mbedtls_mpi_free(&m_shared);

    if (mrc != 0) {
        secure_zero(shared384, sizeof(shared384));
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    uint8_t okm[32];
    int rc = hkdf_sha256(auth->pake_salt, 16u, shared384, sizeof(shared384),
                         HICHAIN_INFO_SPEKE_KEY, okm, sizeof(okm));
    secure_zero(shared384, sizeof(shared384));
    if (rc != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    memcpy(auth->pake_session_key, okm, 16u);
    uint8_t hmac_key[32];
    memset(hmac_key, 0, sizeof(hmac_key));
    memcpy(hmac_key, okm + 16u, 16u);
    secure_zero(okm, sizeof(okm));

    /* Verify peer KCF = HMAC-SHA256(hmacKey, pad16(peerChallenge) || pad16(selfChallenge)) */
    uint8_t ch_cat[32], expected_kcf[32];
    memcpy(ch_cat, auth->pake_peer_ch, 16u);
    memcpy(ch_cat + 16u, auth->pake_self_ch, 16u);
    rc = hmac_sha256(hmac_key, sizeof(hmac_key), ch_cat, sizeof(ch_cat), expected_kcf);
    if (rc != HICAR_OK || !ct_equal(peer_kcf, expected_kcf, 32u)) {
        secure_zero(hmac_key, sizeof(hmac_key));
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_PROOF, out_json, out_cap, out_res);
    }

    /* Compute pending serviceKey = HKDF-SHA256(ikm=pakeSessionKey, salt=salt, info="hichain_return_key", 16B) */
    rc = hkdf_sha256(auth->pake_salt, 16u, auth->pake_session_key, 16u,
                     HICHAIN_INFO_RETURN_KEY, auth->pake_pending_service_key, 16u);
    if (rc != HICAR_OK) {
        secure_zero(hmac_key, sizeof(hmac_key));
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    /* Compute my KCF = HMAC-SHA256(hmacKey, pad16(selfChallenge) || pad16(peerChallenge)) */
    uint8_t my_kcf[32];
    memcpy(ch_cat, auth->pake_self_ch, 16u);
    memcpy(ch_cat + 16u, auth->pake_peer_ch, 16u);
    rc = hmac_sha256(hmac_key, sizeof(hmac_key), ch_cat, sizeof(ch_cat), my_kcf);
    secure_zero(hmac_key, sizeof(hmac_key));
    if (rc != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    char kcf_hex[65];
    bytes_to_hex_upper(my_kcf, 32u, kcf_hex);
    int n = snprintf(out_json, out_cap,
                     "{\"message\":%u,\"payload\":{\"kcfData\":\"%s\"}}",
                     (unsigned)HICHAIN_MSG_PAKE_CONFIRM_RESP, kcf_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    /* CRITICAL Spec Section 3.4: 0x8002 is KEY_AGREEMENT_END (3), NOT END_SUCCESS!
     * Must proceed to Round 3 Exchange (message 3 -> 32771) before releasing sessionKey! */
    auth->state = HICAR_AUTH_STATE_PAKE_WAIT_M3;
    if (out_res) *out_res = HICHAIN_RES_KEY_AGREEMENT_END;
    return HICAR_OK;
}

/* ---- PAKE Round 3 (Exchange): message 3 -> 32771 (0x8003) ---- */
static int handle_pake_m3_exchange(hicar_auth_t *auth, const cJSON *payload,
                                   char *out_json, size_t out_cap, int *out_res) {
    if (auth->state != HICAR_AUTH_STATE_PAKE_WAIT_M3) {
        return auth_fail_with_err(auth, HICHAIN_ERR_PROTOCOL_STATE, out_json, out_cap, out_res);
    }
    const cJSON *j_ex = cJSON_GetObjectItemCaseSensitive(payload, "exAuthInfo");
    if (!cJSON_IsString(j_ex)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }

    uint8_t sealed[512];
    size_t sealed_len = 0u;
    if (hex_to_bytes_dyn(j_ex->valuestring, sealed, sizeof(sealed), &sealed_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_DECRYPT, out_json, out_cap, out_res);
    }

    uint8_t plain[384];
    size_t plain_len = 0u;
    if (aes128_gcm_decrypt(auth->pake_session_key, sealed, sealed_len,
                           (const uint8_t *)HICHAIN_AAD_EXCHANGE_REQ,
                           strlen(HICHAIN_AAD_EXCHANGE_REQ),
                           plain, 300u, &plain_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_DECRYPT, out_json, out_cap, out_res);
    }
    if (plain_len <= 64u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_SIGN_TOO_SHORT, out_json, out_cap, out_res);
    }

    size_t auth_info_len = plain_len - 64u;
    const uint8_t *peer_sig = plain + auth_info_len;

    char auth_info_str[320];
    memcpy(auth_info_str, plain, auth_info_len);
    auth_info_str[auth_info_len] = '\0';

    cJSON *info_json = cJSON_Parse(auth_info_str);
    if (!info_json || !cJSON_IsObject(info_json)) {
        if (info_json) cJSON_Delete(info_json);
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_EXCHANGE, out_json, out_cap, out_res);
    }
    const cJSON *j_aid = cJSON_GetObjectItemCaseSensitive(info_json, "authId");
    const cJSON *j_apk = cJSON_GetObjectItemCaseSensitive(info_json, "authPk");
    if (!cJSON_IsString(j_aid) || !cJSON_IsString(j_apk)) {
        cJSON_Delete(info_json);
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_EXCHANGE, out_json, out_cap, out_res);
    }

    uint8_t peer_aid_bytes[HICAR_AUTH_ID_BYTES + 1u];
    size_t peer_aid_len = 0u;
    uint8_t peer_ed_pk[32];
    size_t peer_pk_len = 0u;
    int d1 = hex_to_bytes_dyn(j_aid->valuestring, peer_aid_bytes, HICAR_AUTH_ID_BYTES, &peer_aid_len);
    int d2 = hex_to_bytes_dyn(j_apk->valuestring, peer_ed_pk, 32u, &peer_pk_len);
    cJSON_Delete(info_json);
    if (d1 != HICAR_OK || peer_aid_len == 0u || d2 != HICAR_OK || peer_pk_len != 32u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_EXCHANGE, out_json, out_cap, out_res);
    }
    peer_aid_bytes[peer_aid_len] = '\0';

    /* Verify peer Ed25519 signature over SHA-256(pad16(peerChallenge) || pad16(selfChallenge) || authInfo_raw) */
    uint8_t digest[32];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, auth->pake_peer_ch, 16u);
    mbedtls_sha256_update(&sha, auth->pake_self_ch, 16u);
    mbedtls_sha256_update(&sha, plain, auth_info_len);
    mbedtls_sha256_finish(&sha, digest);
    mbedtls_sha256_free(&sha);

    if (ed25519_seed_verify(peer_sig, digest, sizeof(digest), peer_ed_pk) != 1) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_EXCHANGE, out_json, out_cap, out_res);
    }

    /* Obtain or generate car's long-term Ed25519 keypair for (default_service_id, selfId) */
    const char *self_id_str = auth->cfg.identity.device_id_hex;
    size_t self_id_len = strlen(self_id_str);
    hicar_trust_identity_t self_rec;
    const hicar_trust_identity_t *existing =
        hicar_trust_store_find_identity(&auth->trust, auth->default_service_id, self_id_str);
    if (existing) {
        self_rec = *existing;
    } else {
        memset(&self_rec, 0, sizeof(self_rec));
        memcpy(self_rec.service_id, auth->default_service_id, 32u);
        snprintf(self_rec.auth_id, sizeof(self_rec.auth_id), "%s", self_id_str);
        /* RNG draw #4 in pair vector: 32B Ed25519 seed */
        if (auth_rand(auth, self_rec.priv_seed, 32u) != HICAR_OK ||
            ed25519_seed_public_key(self_rec.pub_key, self_rec.priv_seed) != 1) {
            return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
        }
    }

    /* Build exact selfInfo JSON (NOTE exact space after comma per Spec Section 3.4!) */
    char self_id_hex_enc[HICAR_AUTH_ID_BYTES * 2u + 1u];
    char self_pk_hex[65];
    bytes_to_hex_upper((const uint8_t *)self_id_str, self_id_len, self_id_hex_enc);
    bytes_to_hex_upper(self_rec.pub_key, 32u, self_pk_hex);

    char self_info[320];
    int si_len = snprintf(self_info, sizeof(self_info),
                          "{\"authId\":\"%s\", \"authPk\":\"%s\"}",
                          self_id_hex_enc, self_pk_hex);
    if (si_len <= 0 || (size_t)si_len >= sizeof(self_info)) {
        return HICAR_ERR_OVERFLOW;
    }

    /* Sign SHA-256(pad16(selfChallenge) || pad16(peerChallenge) || selfInfo) */
    uint8_t self_digest[32], self_sig[64];
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, auth->pake_self_ch, 16u);
    mbedtls_sha256_update(&sha, auth->pake_peer_ch, 16u);
    mbedtls_sha256_update(&sha, (const unsigned char *)self_info, (size_t)si_len);
    mbedtls_sha256_finish(&sha, self_digest);
    mbedtls_sha256_free(&sha);

    if (ed25519_seed_sign(self_sig, self_digest, sizeof(self_digest),
                          self_rec.pub_key, self_rec.priv_seed) != 1) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    /* Encrypt selfInfo || selfSig with pakeSessionKey, new 12B nonce, AAD "hichain_exchange_response" */
    uint8_t resp_plain[400];
    memcpy(resp_plain, self_info, (size_t)si_len);
    memcpy(resp_plain + si_len, self_sig, 64u);

    uint8_t resp_nonce[12];
    /* RNG draw #5 in pair vector: 12B GCM nonce */
    if (auth_rand(auth, resp_nonce, 12u) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    uint8_t resp_sealed[512];
    size_t resp_sealed_len = 0u;
    if (aes128_gcm_encrypt(auth->pake_session_key, resp_nonce,
                           (const uint8_t *)HICHAIN_AAD_EXCHANGE_RESP,
                           strlen(HICHAIN_AAD_EXCHANGE_RESP),
                           resp_plain, (size_t)si_len + 64u,
                           resp_sealed, sizeof(resp_sealed), &resp_sealed_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    /* Persist identity & trusted peer record to trust store + trust.json */
    (void)hicar_trust_store_put_identity(&auth->trust, &self_rec);
    hicar_trust_peer_t peer_rec;
    memset(&peer_rec, 0, sizeof(peer_rec));
    memcpy(peer_rec.service_id, auth->default_service_id, 32u);
    snprintf(peer_rec.auth_id, sizeof(peer_rec.auth_id), "%s", (const char *)peer_aid_bytes);
    memcpy(peer_rec.pub_key, peer_ed_pk, 32u);
    peer_rec.user_type = 1;
    peer_rec.pair_type = 0;
    if (auth->peer_bt_mac[0] != '\0') {
        snprintf(peer_rec.peer_bt_mac, sizeof(peer_rec.peer_bt_mac), "%s", auth->peer_bt_mac);
    }
    (void)hicar_trust_store_put_peer(&auth->trust, &peer_rec);
    snprintf(auth->peer_id, sizeof(auth->peer_id), "%s", peer_rec.auth_id);

    /* Completed PAKE+Exchange refreshes both sides' trust records -> clear repair state. */
    auth->repair_requested = false;
    auth->repair_peer_id[0] = '\0';
    auth->repair_attempts = 0u;
    auth->id_rotate_requested = false;
    auth->id_rotate_peer_id[0] = '\0';

    {
        char self_fp[17], peer_fp[17], def_sid_hex[65];
        auth_pubkey_fp_hex(self_rec.pub_key, self_fp);
        auth_pubkey_fp_hex(peer_rec.pub_key, peer_fp);
        bytes_to_hex_upper(auth->default_service_id, 32u, def_sid_hex);
        HICAR_LOGI(TAG, "PAKE M3: bound selfIdLen=%zu selfId=%.16s... selfPubFp=%s "
                        "peerIdLen=%zu peerId=%.16s... peerPubFp=%s defSid=%.16s... idCnt=%zu peerCnt=%zu",
                   self_id_len, self_id_str, self_fp,
                   strlen(peer_rec.auth_id), peer_rec.auth_id, peer_fp,
                   def_sid_hex, auth->trust.identity_count, auth->trust.peer_count);
    }

    if (auth->trust_path[0] != '\0') {
        int s_rc = hicar_trust_store_save(&auth->trust, auth->trust_path);
        if (s_rc != HICAR_OK) {
            HICAR_LOGW(TAG, "Failed to save trust.json to '%s' rc=%d", auth->trust_path, s_rc);
        } else {
            HICAR_LOGI(TAG, "Saved trust.json atomically to '%s'", auth->trust_path);
        }
    }

    /* Release final 16-byte sessionKey */
    memcpy(auth->session_key, auth->pake_pending_service_key, HICAR_SESSION_KEY_BYTES);
    auth->has_session_key = true;
    auth->was_sts         = false;
    auth->state           = HICAR_AUTH_STATE_SUCCESS;

    char ex_hex[1024];
    bytes_to_hex_upper(resp_sealed, resp_sealed_len, ex_hex);
    int n = snprintf(out_json, out_cap,
                     "{\"message\":%u,\"payload\":{\"exAuthInfo\":\"%s\"}}",
                     (unsigned)HICHAIN_MSG_EXCHANGE_RESP, ex_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    if (out_res) *out_res = HICHAIN_RES_END_SUCCESS;
    return HICAR_OK;
}

/* ---- STS Round 1: message 17 (0x0011) -> 32785 (0x8011) ---- */
static int handle_sts_m17(hicar_auth_t *auth, const cJSON *payload,
                          char *out_json, size_t out_cap, int *out_res) {
    int op = 0;
    if (!json_get_int_flex(payload, "operationCode", &op) || op != HICHAIN_OP_AUTHENTICATE) {
        return auth_fail_with_err(auth, HICHAIN_ERR_OPERATION_CODE, out_json, out_cap, out_res);
    }
    if (!check_hichain_version_compat(payload)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERSION_UNSUPPORT, out_json, out_cap, out_res);
    }

    const cJSON *j_ch  = cJSON_GetObjectItemCaseSensitive(payload, "challenge");
    const cJSON *j_epk = cJSON_GetObjectItemCaseSensitive(payload, "epk");
    if (!cJSON_IsString(j_ch) || !cJSON_IsString(j_epk)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }

    /* Dual number/string compatibility check for keyLength and peerUserType (Spec Section 3.5!) */
    int req_key_len = 16;
    int req_peer_ut = 1;
    (void)json_get_int_flex(payload, "keyLength", &req_key_len);
    (void)json_get_int_flex(payload, "peerUserType", &req_peer_ut);
    HICAR_LOGD(TAG, "STS M17: peerUserType=%d keyLength=%d", req_peer_ut, req_key_len);

    /* Compute serviceId from pkgName + hex-decoded serviceType if supplied, else default.
     * Note (Issue #1): First-time PAKE+Exchange does not carry pkgName/serviceType, so records
     * are stored under auth->default_service_id. Newer HarmonyOS/HiCar phones (e.g. 15.2.x) may
     * send a different pkgName/serviceType in STS M17; keep computing sid first and safely fall
     * back to default_service_id when lookup misses. Full X25519+Ed25519+GCM verification still
     * executes unconditionally. */
    uint8_t sid[32];
    memcpy(sid, auth->default_service_id, 32u);
    const char *m17_pkg = "";
    const char *m17_st_hex = "";
    char m17_st_ascii[64];
    m17_st_ascii[0] = '\0';
    bool m17_computed_sid = false;

    const cJSON *j_pkg = cJSON_GetObjectItemCaseSensitive(payload, "pkgName");
    const cJSON *j_st  = cJSON_GetObjectItemCaseSensitive(payload, "serviceType");
    if (cJSON_IsString(j_pkg) && j_pkg->valuestring[0] != '\0') {
        m17_pkg = j_pkg->valuestring;
    }
    if (cJSON_IsString(j_st) && j_st->valuestring[0] != '\0') {
        m17_st_hex = j_st->valuestring;
    }
    if (cJSON_IsString(j_pkg) && cJSON_IsString(j_st)) {
        uint8_t st_raw[128];
        size_t st_len = 0u;
        if (hex_to_bytes_dyn(j_st->valuestring, st_raw, sizeof(st_raw) - 1u, &st_len) == HICAR_OK) {
            st_raw[st_len] = '\0';
            size_t copy_n = HICAR_MIN(st_len, sizeof(m17_st_ascii) - 1u);
            for (size_t i = 0u; i < copy_n; i++) {
                unsigned char ch = st_raw[i];
                m17_st_ascii[i] = (ch >= 0x20u && ch <= 0x7Eu) ? (char)ch : '.';
            }
            m17_st_ascii[copy_n] = '\0';
            if (hicar_auth_compute_service_id(j_pkg->valuestring, (const char *)st_raw, sid) == HICAR_OK) {
                m17_computed_sid = true;
            }
        }
    }

    /* Optional peerAuthId (hex-encoded 64B ASCII -> decode to 64B ASCII) */
    char oper1_peer_id[HICAR_AUTH_ID_BYTES + 1u];
    snprintf(oper1_peer_id, sizeof(oper1_peer_id), "%s", auth->peer_id);
    int paid_present = 0;
    int paid_match = -1;
    const cJSON *j_paid = cJSON_GetObjectItemCaseSensitive(payload, "peerAuthId");
    if (cJSON_IsString(j_paid) && j_paid->valuestring[0] != '\0') {
        paid_present = 1;
        uint8_t paid_buf[HICAR_AUTH_ID_BYTES + 1u];
        size_t paid_len = 0u;
        if (hex_to_bytes_dyn(j_paid->valuestring, paid_buf, HICAR_AUTH_ID_BYTES, &paid_len) == HICAR_OK &&
            paid_len > 0u) {
            paid_buf[paid_len] = '\0';
            paid_match = (oper1_peer_id[0] == '\0')
                             ? 1
                             : (strcmp(oper1_peer_id, (const char *)paid_buf) == 0 ? 1 : 0);
            snprintf(auth->peer_id, sizeof(auth->peer_id), "%s", (const char *)paid_buf);
        }
    }

    uint8_t peer_ch_raw[16];
    size_t ch_len = 0u, epk_len = 0u;
    if (hex_to_bytes_dyn(j_ch->valuestring, peer_ch_raw, sizeof(peer_ch_raw), &ch_len) != HICAR_OK ||
        ch_len == 0u || ch_len > 16u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }
    pad16_copy(auth->sts_peer_ch, peer_ch_raw, ch_len);

    if (hex_to_bytes_dyn(j_epk->valuestring, auth->sts_peer_pub, 32u, &epk_len) != HICAR_OK ||
        epk_len != 32u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_STS_SHARED_SECRET, out_json, out_cap, out_res);
    }

    const char *self_id = auth->cfg.identity.device_id_hex;
    char def_sid_hex[65], m17_sid_hex[65];
    bytes_to_hex_upper(auth->default_service_id, 32u, def_sid_hex);
    bytes_to_hex_upper(sid, 32u, m17_sid_hex);

    const hicar_trust_identity_t *self_ident =
        hicar_trust_store_find_identity(&auth->trust, sid, self_id);
    const hicar_trust_peer_t *peer_ident =
        hicar_trust_store_find_peer(&auth->trust, sid, auth->peer_id);
    int used_fallback = 0;

    if ((!self_ident || !peer_ident) &&
        memcmp(sid, auth->default_service_id, 32u) != 0) {
        const hicar_trust_identity_t *fb_self =
            hicar_trust_store_find_identity(&auth->trust, auth->default_service_id, self_id);
        const hicar_trust_peer_t *fb_peer =
            hicar_trust_store_find_peer(&auth->trust, auth->default_service_id, auth->peer_id);
        if (fb_self && fb_peer) {
            HICAR_LOGW(TAG,
                       "STS M17: serviceId mismatch (pkg='%s' st='%s' m17Sid=%.16s... != defSid=%.16s...) "
                       "-> safely fell back to default_service_id (self=1 peer=1)",
                       m17_pkg, m17_st_ascii, m17_sid_hex, def_sid_hex);
            memcpy(sid, auth->default_service_id, 32u);
            self_ident = fb_self;
            peer_ident = fb_peer;
            used_fallback = 1;
        }
    }

    memcpy(auth->sts_service_id, sid, 32u);

    if (!self_ident || !peer_ident) {
        char stored_id_sid[19] = "none";
        char stored_peer_sid[19] = "none";
        char stored_peer_aid[19] = "none";
        if (auth->trust.identity_count > 0u) {
            char tmp_hex[65];
            bytes_to_hex_upper(auth->trust.identities[0].service_id, 32u, tmp_hex);
            snprintf(stored_id_sid, sizeof(stored_id_sid), "%.16s", tmp_hex);
        }
        if (auth->trust.peer_count > 0u) {
            char tmp_hex[65];
            bytes_to_hex_upper(auth->trust.peers[0].service_id, 32u, tmp_hex);
            snprintf(stored_peer_sid, sizeof(stored_peer_sid), "%.16s", tmp_hex);
            snprintf(stored_peer_aid, sizeof(stored_peer_aid), "%.16s", auth->trust.peers[0].auth_id);
        }
        HICAR_LOGW(TAG,
                   "STS M17: missing trust record (self=%d peer=%d id_cnt=%zu peer_cnt=%zu "
                   "defSid=%.16s... m17Sid=%.16s... comp=%d pkg='%s' stHex='%.32s' st='%s' "
                   "storedIdSid=%s... storedPeerSid=%s... selfId=%.16s... peerId=%.16s... storedPeerId=%s...)",
                   self_ident ? 1 : 0, peer_ident ? 1 : 0,
                   auth->trust.identity_count, auth->trust.peer_count,
                   def_sid_hex, m17_sid_hex, m17_computed_sid ? 1 : 0,
                   m17_pkg, m17_st_hex, m17_st_ascii,
                   stored_id_sid, stored_peer_sid,
                   self_id, auth->peer_id, stored_peer_aid);
        return auth_fail_with_err(auth, HICHAIN_ERR_SERVICE_CONFIRM, out_json, out_cap, out_res);
    }
    memcpy(auth->sts_peer_ed_pub, peer_ident->pub_key, 32u);

    /* Privacy-safe diagnostics to pin down identity/key/lengths used to sign 32785
     * when comparing against peer VERIFY_PROOF_FAILED (code=17). Never logs privateKeySeed. */
    {
        char self_fp[17], peer_fp[17], matched_sid_hex[65];
        auth_pubkey_fp_hex(self_ident->pub_key, self_fp);
        auth_pubkey_fp_hex(peer_ident->pub_key, peer_fp);
        bytes_to_hex_upper(sid, 32u, matched_sid_hex);
        HICAR_LOGI(TAG,
                   "STS M17: signing proof selfIdLen=%zu selfId=%.16s... selfPubFp=%s "
                   "peerIdLen=%zu peerId=%.16s... peerPubFp=%s paidPresent=%d paidMatch=%d "
                   "chLen=%zu epkLen=%zu keyLength=%d peerUserType=%d "
                   "defSid=%.16s... m17Sid=%.16s... matchedSid=%.16s... fallback=%d",
                   strlen(self_id), self_id, self_fp,
                   strlen(auth->peer_id), auth->peer_id, peer_fp,
                   paid_present, paid_match,
                   ch_len, epk_len, req_key_len, req_peer_ut,
                   def_sid_hex, m17_sid_hex, matched_sid_hex, used_fallback);
    }

    /* EXACT STS RNG draw order (88B total):
     * 1. selfX25519Priv(32) -> 2. salt(16) -> 3. authDataNonce(12) -> 4. myChallenge(16) [-> 5. authReturnNonce(12)] */
    uint8_t x_priv[32], shared32[32];
    if (auth_rand(auth, x_priv, 32u) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_STS_SHARED_SECRET, out_json, out_cap, out_res);
    }
    if (x25519_public_from_priv(x_priv, auth->sts_self_pub) != HICAR_OK ||
        x25519_compute_shared(x_priv, auth->sts_peer_pub, shared32) != HICAR_OK) {
        secure_zero(x_priv, sizeof(x_priv));
        return auth_fail_with_err(auth, HICHAIN_ERR_STS_SHARED_SECRET, out_json, out_cap, out_res);
    }
    secure_zero(x_priv, sizeof(x_priv));

    if (auth_rand(auth, auth->sts_salt, 16u) != HICAR_OK) {
        secure_zero(shared32, sizeof(shared32));
        return auth_fail_with_err(auth, HICHAIN_ERR_STS_SHARED_SECRET, out_json, out_cap, out_res);
    }

    int rc = hkdf_sha256(auth->sts_salt, 16u, shared32, sizeof(shared32),
                         HICHAIN_INFO_STS_AUTH, auth->sts_session_key, 16u);
    secure_zero(shared32, sizeof(shared32));
    if (rc != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_STS_SHARED_SECRET, out_json, out_cap, out_res);
    }

    /* Car transcript (192B = 32 + 64 + 32 + 64):
     * selfX25519Pub[32] || selfId[64] || peerX25519Pub[32] || peerId[64] */
    uint8_t car_digest[32], car_sig[64];
    size_t self_id_len = strlen(self_id);
    size_t peer_id_len = strlen(auth->peer_id);
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, auth->sts_self_pub, 32u);
    mbedtls_sha256_update(&sha, (const unsigned char *)self_id, self_id_len);
    mbedtls_sha256_update(&sha, auth->sts_peer_pub, 32u);
    mbedtls_sha256_update(&sha, (const unsigned char *)auth->peer_id, peer_id_len);
    mbedtls_sha256_finish(&sha, car_digest);
    mbedtls_sha256_free(&sha);

    if (ed25519_seed_sign(car_sig, car_digest, sizeof(car_digest),
                          self_ident->pub_key, self_ident->priv_seed) != 1) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    /* Privacy-safe local self-verification & incoming schema check (zero wire impact):
     * proves whether QNX ARMv7 Ed25519 signature verifies cleanly against stored pub_key
     * and exposes any HarmonyOS 7.0 / HiCar 15.2.x M17 extra keys or field types. */
    {
        int self_verify = ed25519_seed_verify(car_sig, car_digest, sizeof(car_digest),
                                              self_ident->pub_key);
        char sig_fp[17], digest_fp[17], m17_keys[192];
        const char *m17_vc = "", *m17_vm = "";
        auth_pubkey_fp_hex(car_sig, sig_fp);
        bytes_to_hex_upper(car_digest, 8u, digest_fp);
        auth_format_json_keys(payload, m17_keys, sizeof(m17_keys));
        auth_extract_ver_pair(payload, &m17_vc, &m17_vm);
        const char *klen_t = auth_json_item_type(cJSON_GetObjectItemCaseSensitive(payload, "keyLength"));
        const char *put_t  = auth_json_item_type(cJSON_GetObjectItemCaseSensitive(payload, "peerUserType"));
        HICAR_LOGI(TAG,
                   "STS M17 schema: selfVerify=%d carSigFp=%.8s digestFp=%.8s authForm=%d op=%d ver=%s/%s "
                   "keyLenType=%s peerUtType=%s stHex='%.32s' rootKeys=[%s] keys=[%s]",
                   self_verify, sig_fp, digest_fp, auth->last_hc_auth_form, op, m17_vc, m17_vm,
                   klen_t, put_t, m17_st_hex, auth->last_hc_root_keys, m17_keys);
        if (self_verify != 1) {
            HICAR_LOGE(TAG, "STS M17 CRITICAL: local Ed25519 self-verify FAILED on car_sig!");
        }
        if (auth->repair_active_this_session) {
            HICAR_LOGW(TAG,
                       "STS M17 arrived AFTER forced has_pin=true + pin_code (attempt %u/%u): "
                       "phone ignored repair request and insists on STS (peer='%.16s...')",
                       (unsigned)auth->repair_attempts,
                       (unsigned)HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS,
                       auth->peer_id);
        }
    }

    /* RNG draw #3: authDataNonce(12) */
    uint8_t ad_nonce[12], auth_data[92];
    size_t auth_data_len = 0u;
    if (auth_rand(auth, ad_nonce, 12u) != HICAR_OK ||
        aes128_gcm_encrypt(auth->sts_session_key, ad_nonce,
                           auth->sts_peer_ch, 16u,
                           car_sig, 64u,
                           auth_data, sizeof(auth_data), &auth_data_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    /* RNG draw #4: myChallenge(16) */
    if (auth_rand(auth, auth->sts_self_ch, 16u) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    char ad_hex[185], ch_hex[33], epk_hex[65], salt_hex[33], self_id_hex_enc[HICAR_AUTH_ID_BYTES * 2u + 1u];
    bytes_to_hex_upper(auth_data, auth_data_len, ad_hex);
    bytes_to_hex_upper(auth->sts_self_ch, 16u, ch_hex);
    bytes_to_hex_upper(auth->sts_self_pub, 32u, epk_hex);
    bytes_to_hex_upper(auth->sts_salt, 16u, salt_hex);
    bytes_to_hex_upper((const uint8_t *)self_id, self_id_len, self_id_hex_enc);

    /* peerUserType MUST be string "0" (accessory/car role) */
    int n = snprintf(out_json, out_cap,
                     "{\"authForm\":0,\"message\":%u,\"payload\":{"
                     "\"authData\":\"%s\",\"challenge\":\"%s\",\"epk\":\"%s\",\"salt\":\"%s\","
                     "\"version\":{\"currentVersion\":\"1.0.0\",\"minVersion\":\"1.0.0\"},"
                     "\"peerAuthId\":\"%s\",\"peerUserType\":\"0\"}}",
                     (unsigned)HICHAIN_MSG_STS_START_RESP,
                     ad_hex, ch_hex, epk_hex, salt_hex, self_id_hex_enc);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    auth->state = HICAR_AUTH_STATE_STS_WAIT_M18;
    if (out_res) *out_res = HICHAIN_RES_PROCESSING;
    return HICAR_OK;
}

/* ---- STS Round 2: message 18 (0x0012) -> 32786 (0x8012) ---- */
static int handle_sts_m18(hicar_auth_t *auth, const cJSON *payload,
                          char *out_json, size_t out_cap, int *out_res) {
    if (auth->state != HICAR_AUTH_STATE_STS_WAIT_M18) {
        return auth_fail_with_err(auth, HICHAIN_ERR_PROTOCOL_STATE, out_json, out_cap, out_res);
    }
    const cJSON *j_ad = cJSON_GetObjectItemCaseSensitive(payload, "authData");
    if (!cJSON_IsString(j_ad)) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }

    uint8_t sealed[256], peer_sig[128];
    size_t sealed_len = 0u, sig_len = 0u;
    if (hex_to_bytes_dyn(j_ad->valuestring, sealed, sizeof(sealed), &sealed_len) != HICAR_OK ||
        aes128_gcm_decrypt(auth->sts_session_key, sealed, sealed_len,
                           auth->sts_self_ch, 16u,
                           peer_sig, sizeof(peer_sig), &sig_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_DECRYPT, out_json, out_cap, out_res);
    }
    if (sig_len > 64u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_res);
    }
    if (sig_len != 64u) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_PROOF, out_json, out_cap, out_res);
    }

    /* Phone transcript (192B = 32 + 64 + 32 + 64):
     * peerX25519Pub[32] || peerId[64] || selfX25519Pub[32] || selfId[64] */
    const char *self_id = auth->cfg.identity.device_id_hex;
    uint8_t phone_digest[32];
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    mbedtls_sha256_update(&sha, auth->sts_peer_pub, 32u);
    mbedtls_sha256_update(&sha, (const unsigned char *)auth->peer_id, strlen(auth->peer_id));
    mbedtls_sha256_update(&sha, auth->sts_self_pub, 32u);
    mbedtls_sha256_update(&sha, (const unsigned char *)self_id, strlen(self_id));
    mbedtls_sha256_finish(&sha, phone_digest);
    mbedtls_sha256_free(&sha);

    if (ed25519_seed_verify(peer_sig, phone_digest, sizeof(phone_digest), auth->sts_peer_ed_pub) != 1) {
        return auth_fail_with_err(auth, HICHAIN_ERR_VERIFY_PROOF, out_json, out_cap, out_res);
    }

    /* RNG draw #5: authReturnNonce(12); encrypt single 0x00 byte with aad=peerChallenge[16] */
    uint8_t ret_nonce[12], auth_ret[32];
    size_t auth_ret_len = 0u;
    const uint8_t zero_byte[1] = { 0x00u };
    if (auth_rand(auth, ret_nonce, 12u) != HICAR_OK ||
        aes128_gcm_encrypt(auth->sts_session_key, ret_nonce,
                           auth->sts_peer_ch, 16u,
                           zero_byte, 1u,
                           auth_ret, sizeof(auth_ret), &auth_ret_len) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_BUILD_OBJECT, out_json, out_cap, out_res);
    }

    /* Derive final 16-byte serviceKey */
    if (hkdf_sha256(auth->sts_salt, 16u, auth->sts_session_key, 16u,
                    HICHAIN_INFO_RETURN_KEY, auth->session_key, HICAR_SESSION_KEY_BYTES) != HICAR_OK) {
        return auth_fail_with_err(auth, HICHAIN_ERR_GEN_SESSION_KEY, out_json, out_cap, out_res);
    }

    auth->has_session_key = true;
    auth->was_sts         = true;
    auth->state           = HICAR_AUTH_STATE_SUCCESS;

    /* If we learned/updated peer_bt_mac during wireless STS reconnect, persist it in trust.json */
    if (auth->peer_bt_mac[0] != '\0') {
        const hicar_trust_peer_t *existing_peer =
            hicar_trust_store_find_peer(&auth->trust, auth->sts_service_id, auth->peer_id);
        if (existing_peer && strcmp(existing_peer->peer_bt_mac, auth->peer_bt_mac) != 0) {
            hicar_trust_peer_t updated = *existing_peer;
            snprintf(updated.peer_bt_mac, sizeof(updated.peer_bt_mac), "%s", auth->peer_bt_mac);
            (void)hicar_trust_store_put_peer(&auth->trust, &updated);
            if (auth->trust_path[0] != '\0') {
                (void)hicar_trust_store_save(&auth->trust, auth->trust_path);
            }
        }
    }

    char ret_hex[65];
    bytes_to_hex_upper(auth_ret, auth_ret_len, ret_hex);
    int n = snprintf(out_json, out_cap,
                     "{\"authForm\":0,\"message\":%u,\"payload\":{\"authReturn\":\"%s\"}}",
                     (unsigned)HICHAIN_MSG_STS_ACK_RESP, ret_hex);
    if (n <= 0 || (size_t)n >= out_cap) {
        return HICAR_ERR_OVERFLOW;
    }

    if (out_res) *out_res = HICHAIN_RES_END_SUCCESS;
    return HICAR_OK;
}

int hicar_auth_process_hichain_msg(hicar_auth_t *auth,
                                   const char *in_json,
                                   char *out_json, size_t out_cap,
                                   int *out_hc_result) {
    if (!auth || !in_json || !out_json || out_cap < 64u) {
        return HICAR_ERR_INVAL;
    }
    out_json[0] = '\0';
    if (out_hc_result) *out_hc_result = HICHAIN_RES_END_FAILED;

    cJSON *root = cJSON_Parse(in_json);
    if (!root || !cJSON_IsObject(root)) {
        if (root) cJSON_Delete(root);
        return auth_fail_with_err(auth, HICHAIN_ERR_UNKNOWN_MSG, out_json, out_cap, out_hc_result);
    }

    int msg_id = -1;
    if (!json_get_int_flex(root, "message", &msg_id)) {
        cJSON_Delete(root);
        return auth_fail_with_err(auth, HICHAIN_ERR_UNKNOWN_MSG, out_json, out_cap, out_hc_result);
    }
    auth->last_hc_auth_form = -1;
    (void)json_get_int_flex(root, "authForm", &auth->last_hc_auth_form);
    auth_format_json_keys(root, auth->last_hc_root_keys, sizeof(auth->last_hc_root_keys));

    const cJSON *payload = cJSON_GetObjectItemCaseSensitive(root, "payload");
    if (!cJSON_IsObject(payload)) {
        cJSON_Delete(root);
        if ((uint32_t)msg_id == HICHAIN_MSG_INFORM_ERR) {
            /* NEVER reply to 0x8080 with another 0x8080! */
            auth->state         = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = 0u;
            out_json[0]         = '\0';
            if (out_hc_result) *out_hc_result = HICHAIN_RES_END_FAILED;
            return HICAR_OK;
        }
        return auth_fail_with_err(auth, HICHAIN_ERR_INVALID_PARAMS, out_json, out_cap, out_hc_result);
    }

    int rc = HICAR_OK;
    switch ((uint32_t)msg_id) {
        case HICHAIN_MSG_PAKE_REQ:
            rc = handle_pake_m1(auth, payload, out_json, out_cap, out_hc_result);
            break;
        case HICHAIN_MSG_PAKE_CONFIRM_REQ:
            rc = handle_pake_m2(auth, payload, out_json, out_cap, out_hc_result);
            break;
        case HICHAIN_MSG_EXCHANGE_REQ:
            rc = handle_pake_m3_exchange(auth, payload, out_json, out_cap, out_hc_result);
            break;
        case HICHAIN_MSG_STS_START_REQ:
            rc = handle_sts_m17(auth, payload, out_json, out_cap, out_hc_result);
            break;
        case HICHAIN_MSG_STS_ACK_REQ:
            rc = handle_sts_m18(auth, payload, out_json, out_cap, out_hc_result);
            break;
        case HICHAIN_MSG_INFORM_ERR: {
            int ec = 0;
            (void)json_get_int_flex(payload, "errorCode", &ec);
            bool was_sts_wait = (auth->state == HICAR_AUTH_STATE_STS_WAIT_M18);
            HICAR_LOGW(TAG, "Received peer 0x8080 inform_error code=%d state=%d stsWait=%d wireless=%d peer='%.16s...' (aborting without reply)",
                       ec, (int)auth->state, was_sts_wait ? 1 : 0, auth->wireless_mode ? 1 : 0, auth->peer_id);
            if (ec == (int)HICHAIN_ERR_VERIFY_PROOF && was_sts_wait && !auth->wireless_mode) {
                if (!auth->sts_code17_repair_enabled) {
                    HICAR_LOGW(TAG, "STS code=17 repair disabled via %s", HICAR_FLAG_NO_STS_CODE17_REPAIR);
                } else {
                    if (strcmp(auth->repair_peer_id, auth->peer_id) != 0) {
                        snprintf(auth->repair_peer_id, sizeof(auth->repair_peer_id), "%s", auth->peer_id);
                        auth->repair_attempts = 0u;
                    }
                    if (auth->repair_attempts < HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS) {
                        auth->repair_requested = true;
                        HICAR_LOGW(TAG, "STS code=17 self-heal armed (%u/%u): next wired oper_type=1 will force PAKE re-pair for peer='%.16s...'",
                                   (unsigned)(auth->repair_attempts + 1u),
                                   (unsigned)HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS,
                                   auth->repair_peer_id);
                    } else {
                        auth->repair_requested = false;
                        HICAR_LOGW(TAG, "STS code=17 self-heal capped (%u/%u) for peer='%.16s...'; please delete car pairing on phone and retry",
                                   (unsigned)auth->repair_attempts,
                                   (unsigned)HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS,
                                   auth->repair_peer_id);
                    }
                    /* Experimental Issue #3 r6: only request identity rotation AFTER a forced
                     * has_pin=true + pin_code session was ignored by the phone and still hit code=17. */
                    if (auth->repair_active_this_session) {
                        if (!auth->id_rotate_enabled) {
                            HICAR_LOGW(TAG, "[EXP-R6] STS code=17 identity rotation disabled via %s",
                                       HICAR_FLAG_NO_CODE17_ID_ROTATE);
                        } else {
                            auth->id_rotate_requested = true;
                            snprintf(auth->id_rotate_peer_id, sizeof(auth->id_rotate_peer_id),
                                     "%s", auth->peer_id);
                            HICAR_LOGW(TAG, "[EXP-R6] STS code=17 persisted AFTER forced PAKE re-pair (attempt %u/%u) "
                                            "-> requesting experimental wired identity rotation + trust prune for peer='%.16s...'",
                                       (unsigned)auth->repair_attempts,
                                       (unsigned)HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS,
                                       auth->id_rotate_peer_id);
                        }
                    }
                }
            }
            auth->state         = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = (uint16_t)(ec & 0xFFFF);
            out_json[0]         = '\0';
            if (out_hc_result) *out_hc_result = HICHAIN_RES_END_FAILED;
            rc = HICAR_OK;
            break;
        }
        default:
            rc = auth_fail_with_err(auth, HICHAIN_ERR_UNKNOWN_MSG, out_json, out_cap, out_hc_result);
            break;
    }

    cJSON_Delete(root);
    return rc;
}

/* ============================================================================
 * 7. Outer Envelope Handling (oper_type=1 Handshake & oper_type=3 HiChain)
 * ============================================================================ */

static int auth_emit_bytes(hicar_auth_t *auth, const uint8_t *data, size_t len) {
    if (auth->cbs.send_bytes) {
        return auth->cbs.send_bytes(auth->cbs.user, data, len);
    }
    if (auth->client_fd != AUTH_INVALID_SOCK) {
        return auth_sock_send_all(auth->client_fd, data, len);
    }
    return HICAR_ERR_IO;
}

static int handle_outer_oper1(hicar_auth_t *auth, const cJSON *env) {
    const cJSON *j_data = cJSON_GetObjectItemCaseSensitive(env, "data");
    if (!cJSON_IsString(j_data)) {
        return HICAR_ERR_PROTO;
    }

    cJSON *inner = cJSON_Parse(j_data->valuestring);
    if (!inner || !cJSON_IsObject(inner)) {
        if (inner) cJSON_Delete(inner);
        return HICAR_ERR_PROTO;
    }

    /* P0-1a: Extract phone HiCar version from Biz 19 oper_type=1 outer JSON "version"
     * (e.g. "13.2.0.300" -> 13 for HarmonyOS 3.0, "15.0.0.1" -> 15 for HarmonyOS NEXT,
     * "A_0" -> 0 unknown). OpenHC HiCarAuthSession.kt:107,258,285. */
    const cJSON *j_ver = cJSON_GetObjectItemCaseSensitive(env, "version");
    if (cJSON_IsString(j_ver) && j_ver->valuestring && j_ver->valuestring[0] != '\0') {
        snprintf(auth->phone_version, sizeof(auth->phone_version), "%s", j_ver->valuestring);
        auth->phone_hicar_major = hicar_auth_parse_hicar_major(j_ver->valuestring);
    }

    char env_keys[160], inner_keys[160];
    auth_format_json_keys(env, env_keys, sizeof(env_keys));
    auth_format_json_keys(inner, inner_keys, sizeof(inner_keys));
    const cJSON *j_devid = cJSON_GetObjectItemCaseSensitive(inner, "deviceId");
    bool has_pin = false;
    bool usb_conn = auth->wireless_mode ? false : auth->cfg.usb_connection;
    (void)json_get_bool_flex(inner, "has_pin", &has_pin);
    (void)json_get_bool_flex(inner, "usb_connection", &usb_conn);
    bool raw_has_pin = has_pin;
    bool raw_usb_conn = usb_conn;

    char incoming_peer_id[HICAR_AUTH_ID_BYTES + 1u];
    incoming_peer_id[0] = '\0';
    if (cJSON_IsString(j_devid) && j_devid->valuestring[0] != '\0') {
        snprintf(incoming_peer_id, sizeof(incoming_peer_id), "%s", j_devid->valuestring);
    }
    cJSON_Delete(inner);

    /* Wireless mode safety guards (OpenHC HiCarAuthSession.kt & WirelessReceiverSession.kt):
     * 100% isolated under auth->wireless_mode so wired USB behavior is zero-regression! */
    if (auth->wireless_mode) {
        if (auth->handshake_count > 0u &&
            (auth->seen_oper3 || auth->handshake_count >= 3u ||
             (incoming_peer_id[0] != '\0' && auth->peer_id[0] != '\0' &&
              strcmp(incoming_peer_id, auth->peer_id) != 0))) {
            auth->state = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = HICHAIN_ERR_PROTOCOL_STATE;
            if (auth->cbs.on_auth_failed) {
                auth->cbs.on_auth_failed(auth->cbs.user, HICHAIN_ERR_PROTOCOL_STATE,
                                         "wireless_duplicate_handshake");
            }
            return HICAR_ERR_PROTO;
        }
        if (incoming_peer_id[0] != '\0') {
            snprintf(auth->peer_id, sizeof(auth->peer_id), "%s", incoming_peer_id);
        }
        if (usb_conn) {
            HICAR_LOGW(TAG, "Wireless auth rejected phone oper_type=1 claiming usb_connection=true");
            auth->state = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = HICHAIN_ERR_INVALID_PARAMS;
            if (auth->cbs.on_auth_failed) {
                auth->cbs.on_auth_failed(auth->cbs.user, HICHAIN_ERR_INVALID_PARAMS,
                                         "wireless_usb_mismatch");
            }
            return HICAR_ERR_PROTO;
        }
        if (auth->active_reconnect && has_pin &&
            !auth->has_fixed_pin && !auth->has_wireless_pin) {
            HICAR_LOGW(TAG, "Active wireless reconnect encountered has_pin=true -> phone forgot car, re-pairing required");
            auth->state = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = HICHAIN_ERR_SERVICE_CONFIRM;
            if (auth->cbs.on_auth_failed) {
                auth->cbs.on_auth_failed(auth->cbs.user, HICHAIN_ERR_SERVICE_CONFIRM,
                                         "reconnect_requires_repairing");
            }
            return HICAR_ERR_AUTH_NEED_PIN;
        }
        if (!has_pin && !hicar_auth_is_peer_trusted(auth, auth->peer_id)) {
            HICAR_LOGW(TAG, "Wireless auth rejected untrusted peer requesting passwordless STS (!has_pin)");
            auth->state = HICAR_AUTH_STATE_FAILED;
            auth->last_hc_error = HICHAIN_ERR_SERVICE_CONFIRM;
            if (auth->cbs.on_auth_failed) {
                auth->cbs.on_auth_failed(auth->cbs.user, HICHAIN_ERR_SERVICE_CONFIRM,
                                         "peer_not_trusted");
            }
            return HICAR_ERR_AUTH_FAILED;
        }
        if (has_pin) {
            const char *wpin = auth->has_wireless_pin ? auth->wireless_pin
                                                      : (auth->has_fixed_pin ? auth->fixed_pin : NULL);
            if (!wpin) {
                HICAR_LOGW(TAG, "Wireless pairing requires pre-set 6-digit PIN (none configured)");
                auth->state = HICAR_AUTH_STATE_FAILED;
                auth->last_hc_error = HICHAIN_ERR_SERVICE_CONFIRM;
                if (auth->cbs.on_auth_failed) {
                    auth->cbs.on_auth_failed(auth->cbs.user, HICHAIN_ERR_SERVICE_CONFIRM,
                                             "wireless_pin_not_set");
                }
                return HICAR_ERR_AUTH_NEED_PIN;
            }
            memcpy(auth->pin_code, wpin, 7u);
            auth->has_pin = true;
        } else {
            auth->has_pin     = false;
            auth->pin_code[0] = '\0';
        }
        auth->peer_has_pin  = has_pin;
        auth->peer_usb_conn = false;
        auth->handshake_count++;
        auth->state = HICAR_AUTH_STATE_HANDSHAKE_DONE;
    } else {
        if (incoming_peer_id[0] != '\0') {
            snprintf(auth->peer_id, sizeof(auth->peer_id), "%s", incoming_peer_id);
        }

        /* Issue #3/#1 self-healing (enabled by default in wired mode; disable with
         * /tmp/hicar_no_sts_code17_repair): only triggers for the exact wired peer
         * whose STS proof got code=17, capped at 3 attempts per peer. */
        if (!has_pin && auth->sts_code17_repair_enabled && auth->repair_requested &&
            (auth->repair_peer_id[0] == '\0' ||
             strcmp(auth->repair_peer_id, auth->peer_id) == 0)) {
            if (auth->handshake_count == 0u || auth->seen_oper3) {
                if (auth->repair_attempts >= HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS) {
                    auth->repair_requested = false;
                } else {
                    auth->repair_attempts++;
                    auth->repair_active_this_session = true;
                    HICAR_LOGW(TAG, "Forcing PAKE re-pair (%u/%u) for peer='%.16s...' after STS code=17 "
                                    "(answering has_pin=true + pin_code)",
                               (unsigned)auth->repair_attempts,
                               (unsigned)HICAR_STS_CODE17_REPAIR_MAX_ATTEMPTS,
                               auth->peer_id);
                    has_pin = true;
                }
            } else {
                auth->repair_active_this_session = true;
                has_pin = true;
            }
        }

        /* Spec Section 3.2.1: Phone may resend oper_type=1 up to 3 times within 150ms
         * before oper_type=3 arrives. Reuse the EXACT SAME PIN idempotently! */
        bool first_pin_gen = false;
        if (auth->handshake_count == 0u || auth->seen_oper3) {
            auth->peer_has_pin  = has_pin;
            auth->peer_usb_conn = usb_conn;
            if (has_pin) {
                auth_generate_pin(auth);
                first_pin_gen = true;
            } else {
                auth->has_pin     = false;
                auth->pin_code[0] = '\0';
            }
        } else if (has_pin && !auth->has_pin) {
            auth->peer_has_pin = true;
            auth_generate_pin(auth);
            first_pin_gen = true;
        }
        auth->handshake_count++;
        auth->state = HICAR_AUTH_STATE_HANDSHAKE_DONE;

        if (first_pin_gen && auth->cbs.on_pin_generated) {
            auth->cbs.on_pin_generated(auth->cbs.user, auth->pin_code);
        }
    }

    HICAR_LOGI(TAG, "oper_type=1 #%u (%s): peerId='%.16s...' version='%s'(major=%d) has_pin=%d(raw=%d) usb=%d(raw=%d) forcedRepair=%d envKeys=[%s] innerKeys=[%s]",
               (unsigned)auth->handshake_count,
               auth->wireless_mode ? (auth->active_reconnect ? "wireless-reconnect" : "wireless") : "wired",
               auth->peer_id,
               auth->phone_version[0] ? auth->phone_version : "none",
               auth->phone_hicar_major,
               auth->peer_has_pin ? 1 : 0, raw_has_pin ? 1 : 0,
               auth->peer_usb_conn ? 1 : 0, raw_usb_conn ? 1 : 0,
               auth->repair_active_this_session ? 1 : 0,
               env_keys, inner_keys);

    /* Build inner data compact JSON (Spec Section 3.2.2) */
    cJSON *resp_inner = cJSON_CreateObject();
    if (!resp_inner) return HICAR_ERR_NOMEM;
    cJSON_AddStringToObject(resp_inner, "deviceId", auth->cfg.identity.device_id_hex);
    cJSON_AddStringToObject(resp_inner, "devicename", auth->cfg.identity.short_name);
    cJSON_AddBoolToObject(resp_inner, "has_pin", auth->peer_has_pin);
    cJSON_AddBoolToObject(resp_inner, "usb_connection", auth->peer_usb_conn);
    cJSON_AddStringToObject(resp_inner, "CONNECT_ABILITY_KEY", auth->peer_usb_conn ? "2" : "1");
    cJSON_AddStringToObject(resp_inner, "CAR_MODE_ID", auth->cfg.identity.model_id_hex);
    cJSON_AddStringToObject(resp_inner, "CAR_BRAND", auth->car_brand);

    char *inner_str = cJSON_PrintUnformatted(resp_inner);
    cJSON_Delete(resp_inner);
    if (!inner_str) return HICAR_ERR_NOMEM;

    /* Build outer envelope JSON:
     * CRITICAL Spec Section 3.2.2:
     * - Include "pin_code" ONLY when wired (!wireless_mode && usb_connection) AND has_pin == true!
     * - STRICTLY FORBID "pin_code" in wireless mode OR when has_pin == false (STS reconnect)! */
    cJSON *resp_env = cJSON_CreateObject();
    if (!resp_env) {
        cJSON_free(inner_str);
        return HICAR_ERR_NOMEM;
    }
    cJSON_AddStringToObject(resp_env, "version", "A_0");
    cJSON_AddNumberToObject(resp_env, "discover_type", 1);
    cJSON_AddNumberToObject(resp_env, "oper_type", HICAR_AUTH_OPER_HANDSHAKE);
    cJSON_AddStringToObject(resp_env, "data", inner_str);
    cJSON_AddBoolToObject(resp_env, "usb_connection", auth->peer_usb_conn);
    if (!auth->wireless_mode && auth->peer_usb_conn && auth->peer_has_pin && auth->has_pin) {
        cJSON_AddStringToObject(resp_env, "pin_code", auth->pin_code);
    }
    cJSON_free(inner_str);

    char *env_str = cJSON_PrintUnformatted(resp_env);
    cJSON_Delete(resp_env);
    if (!env_str) return HICAR_ERR_NOMEM;

    int rc = auth_emit_bytes(auth, (const uint8_t *)env_str, strlen(env_str));
    cJSON_free(env_str);
    return rc;
}

static int handle_outer_oper3(hicar_auth_t *auth, const cJSON *env) {
    const cJSON *j_data = cJSON_GetObjectItemCaseSensitive(env, "data");
    if (!cJSON_IsString(j_data)) {
        return HICAR_ERR_PROTO;
    }
    auth->seen_oper3 = true;

    char hc_resp[4096];
    int hc_res = HICHAIN_RES_END_FAILED;
    int rc = hicar_auth_process_hichain_msg(auth, j_data->valuestring,
                                            hc_resp, sizeof(hc_resp), &hc_res);
    if (rc != HICAR_OK) {
        return rc;
    }

    if (hc_resp[0] != '\0') {
        cJSON *resp_env = cJSON_CreateObject();
        if (!resp_env) return HICAR_ERR_NOMEM;
        cJSON_AddStringToObject(resp_env, "version", "A_0");
        cJSON_AddNumberToObject(resp_env, "discover_type", 1);
        cJSON_AddNumberToObject(resp_env, "oper_type", HICAR_AUTH_OPER_HICHAIN);
        cJSON_AddStringToObject(resp_env, "data", hc_resp);
        cJSON_AddBoolToObject(resp_env, "usb_connection", auth->peer_usb_conn);
        char *env_str = cJSON_PrintUnformatted(resp_env);
        cJSON_Delete(resp_env);
        if (!env_str) return HICAR_ERR_NOMEM;
        rc = auth_emit_bytes(auth, (const uint8_t *)env_str, strlen(env_str));
        cJSON_free(env_str);
        if (rc != HICAR_OK) {
            return rc;
        }
    }

    if (hc_res == HICHAIN_RES_END_SUCCESS) {
        HICAR_LOGI(TAG, "HiChain auth END_SUCCESS (%s, peer='%.16s...')",
                   auth->was_sts ? "STS" : "PAKE+Exchange", auth->peer_id);
        if (auth->cbs.on_auth_success) {
            auth->cbs.on_auth_success(auth->cbs.user, auth->session_key,
                                      auth->peer_id, auth->was_sts);
        }
    } else if (hc_res == HICHAIN_RES_END_FAILED) {
        HICAR_LOGW(TAG, "HiChain auth END_FAILED (errCode=%u)", (unsigned)auth->last_hc_error);
        if (auth->cbs.on_auth_failed) {
            auth->cbs.on_auth_failed(auth->cbs.user, auth->last_hc_error, "hichain_failed");
        }
    }
    return HICAR_OK;
}

static int handle_outer_envelope(hicar_auth_t *auth, const char *json_str) {
    cJSON *env = cJSON_Parse(json_str);
    if (!env || !cJSON_IsObject(env)) {
        if (env) cJSON_Delete(env);
        return HICAR_ERR_PROTO;
    }

    int oper_type = 0;
    if (!json_get_int_flex(env, "oper_type", &oper_type)) {
        cJSON_Delete(env);
        return HICAR_ERR_PROTO;
    }

    int rc = HICAR_OK;
    if (oper_type == HICAR_AUTH_OPER_HANDSHAKE) {
        rc = handle_outer_oper1(auth, env);
    } else if (oper_type == HICAR_AUTH_OPER_HICHAIN) {
        rc = handle_outer_oper3(auth, env);
    } else {
        HICAR_LOGW(TAG, "Ignoring unknown auth oper_type=%d", oper_type);
    }
    cJSON_Delete(env);
    return rc;
}

/* ============================================================================
 * 8. Lifecycle, Session API & Built-in Business 19 TCP Server
 * ============================================================================ */

void hicar_auth_config_init(hicar_auth_config_t *cfg, const hicar_identity_t *id) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    if (id) {
        cfg->identity = *id;
    } else {
        (void)hicar_identity_init_defaults(&cfg->identity);
    }
    cfg->trust_path     = HICAR_DEFAULT_TRUST_PATH;
    cfg->pkg_name       = HICAR_DEFAULT_PKG_NAME;
    cfg->service_type   = HICAR_DEFAULT_SERVICE_TYPE;
    cfg->car_brand      = HICAR_DEFAULT_CAR_BRAND;
    cfg->usb_connection = true;
}

hicar_auth_t *hicar_auth_create(const hicar_auth_config_t *cfg,
                                const hicar_auth_callbacks_t *cbs) {
    hicar_auth_t *auth = (hicar_auth_t *)calloc(1u, sizeof(*auth));
    if (!auth) return NULL;

    if (cfg) {
        auth->cfg = *cfg;
    } else {
        hicar_auth_config_init(&auth->cfg, NULL);
    }
    if (auth->cfg.identity.device_id_hex[0] == '\0') {
        (void)hicar_identity_init_defaults(&auth->cfg.identity);
    }
    if (cbs) {
        auth->cbs = *cbs;
    }

    const char *tp = auth->cfg.trust_path;
    if (tp == NULL) {
        snprintf(auth->trust_path, sizeof(auth->trust_path), "%s", HICAR_DEFAULT_TRUST_PATH);
    } else {
        snprintf(auth->trust_path, sizeof(auth->trust_path), "%s", tp);
    }
    snprintf(auth->pkg_name, sizeof(auth->pkg_name), "%s",
             (auth->cfg.pkg_name && auth->cfg.pkg_name[0]) ? auth->cfg.pkg_name : HICAR_DEFAULT_PKG_NAME);
    snprintf(auth->service_type, sizeof(auth->service_type), "%s",
             (auth->cfg.service_type && auth->cfg.service_type[0]) ? auth->cfg.service_type : HICAR_DEFAULT_SERVICE_TYPE);
    snprintf(auth->car_brand, sizeof(auth->car_brand), "%s",
             (auth->cfg.car_brand && auth->cfg.car_brand[0]) ? auth->cfg.car_brand : HICAR_DEFAULT_CAR_BRAND);
    if (auth->cfg.fixed_pin && strlen(auth->cfg.fixed_pin) == 6u) {
        memcpy(auth->fixed_pin, auth->cfg.fixed_pin, 7u);
        auth->has_fixed_pin = true;
    }
    auth->wireless_mode = !auth->cfg.usb_connection;
    auth->sts_code17_repair_enabled = true;
    auth->id_rotate_enabled = true;

    (void)hicar_auth_compute_service_id(auth->pkg_name, auth->service_type, auth->default_service_id);
    hicar_trust_store_init(&auth->trust);
    if (auth->trust_path[0] != '\0') {
        int lrc = hicar_trust_store_load(&auth->trust, auth->trust_path);
        if (lrc == HICAR_OK) {
            HICAR_LOGI(TAG, "Loaded trust store from '%s' (identities=%zu peers=%zu)",
                       auth->trust_path, auth->trust.identity_count, auth->trust.peer_count);
        }
    }

    auth->listen_fd = AUTH_INVALID_SOCK;
    auth->client_fd = AUTH_INVALID_SOCK;
    hicar_auth_reset_session(auth);
    return auth;
}

void hicar_auth_destroy(hicar_auth_t *auth) {
    if (!auth) return;
    hicar_auth_close_client(auth);
    hicar_auth_close_server(auth);
    secure_zero(auth->wireless_pin, sizeof(auth->wireless_pin));
    secure_zero(auth->pin_code, sizeof(auth->pin_code));
    secure_zero(auth->pake_esk, sizeof(auth->pake_esk));
    secure_zero(auth->pake_session_key, sizeof(auth->pake_session_key));
    secure_zero(auth->pake_pending_service_key, sizeof(auth->pake_pending_service_key));
    secure_zero(auth->sts_session_key, sizeof(auth->sts_session_key));
    secure_zero(auth->session_key, sizeof(auth->session_key));
    secure_zero(&auth->trust, sizeof(auth->trust));
    free(auth);
}

void hicar_auth_reset_session(hicar_auth_t *auth) {
    if (!auth) return;
    hicar_json_framer_reset(&auth->framer);
    auth->state             = HICAR_AUTH_STATE_IDLE;
    auth->seen_oper3        = false;
    auth->repair_active_this_session = false;
    auth->handshake_count   = 0u;
    auth->peer_has_pin      = false;
    auth->peer_usb_conn     = auth->cfg.usb_connection;
    auth->peer_id[0]        = '\0';
    auth->phone_version[0]  = '\0';
    auth->phone_hicar_major = 0;
    auth->pin_code[0]       = '\0';
    auth->has_pin           = false;
    auth->pake_m1_generated = false;
    secure_zero(auth->pake_salt, sizeof(auth->pake_salt));
    secure_zero(auth->pake_self_ch, sizeof(auth->pake_self_ch));
    secure_zero(auth->pake_peer_ch, sizeof(auth->pake_peer_ch));
    secure_zero(auth->pin_code, sizeof(auth->pin_code));
    secure_zero(auth->pake_esk, sizeof(auth->pake_esk));
    secure_zero(auth->pake_self_epk, sizeof(auth->pake_self_epk));
    secure_zero(auth->pake_session_key, sizeof(auth->pake_session_key));
    secure_zero(auth->pake_pending_service_key, sizeof(auth->pake_pending_service_key));
    secure_zero(auth->sts_salt, sizeof(auth->sts_salt));
    secure_zero(auth->sts_peer_ch, sizeof(auth->sts_peer_ch));
    secure_zero(auth->sts_self_ch, sizeof(auth->sts_self_ch));
    secure_zero(auth->sts_self_pub, sizeof(auth->sts_self_pub));
    secure_zero(auth->sts_peer_pub, sizeof(auth->sts_peer_pub));
    secure_zero(auth->sts_session_key, sizeof(auth->sts_session_key));
    secure_zero(auth->sts_peer_ed_pub, sizeof(auth->sts_peer_ed_pub));
    secure_zero(auth->session_key, sizeof(auth->session_key));
    auth->has_session_key   = false;
    auth->was_sts           = false;
    auth->last_hc_error     = 0u;
    auth->last_hc_auth_form = -1;
    auth->last_hc_root_keys[0] = '\0';
}

void hicar_auth_set_rng(hicar_auth_t *auth, hicar_auth_rng_fn rng_fn, void *rng_user) {
    if (!auth) return;
    auth->cfg.rng_fn   = rng_fn;
    auth->cfg.rng_user = rng_user;
}

int hicar_auth_set_peer_and_pin(hicar_auth_t *auth, const char *peer_auth_id, const char *pin_opt) {
    if (!auth) return HICAR_ERR_INVAL;
    if (peer_auth_id) {
        snprintf(auth->peer_id, sizeof(auth->peer_id), "%s", peer_auth_id);
    }
    if (pin_opt && pin_opt[0] != '\0') {
        snprintf(auth->pin_code, sizeof(auth->pin_code), "%s", pin_opt);
        auth->has_pin = true;
    } else {
        auth->pin_code[0] = '\0';
        auth->has_pin     = false;
    }
    return HICAR_OK;
}

void hicar_auth_set_wireless_mode(hicar_auth_t *auth, bool wireless, bool active_reconnect) {
    if (!auth) return;
    auth->wireless_mode      = wireless;
    auth->active_reconnect   = wireless ? active_reconnect : false;
    auth->cfg.usb_connection = !wireless;
    auth->peer_usb_conn      = !wireless;
}

bool hicar_auth_is_wireless_mode(const hicar_auth_t *auth) {
    return auth ? auth->wireless_mode : false;
}

bool hicar_auth_is_active_reconnect(const hicar_auth_t *auth) {
    return auth ? (auth->wireless_mode && auth->active_reconnect) : false;
}

int hicar_auth_set_wireless_pin(hicar_auth_t *auth, const char *pin6) {
    if (!auth) return HICAR_ERR_INVAL;
    if (!pin6 || pin6[0] == '\0') {
        auth->wireless_pin[0]  = '\0';
        auth->has_wireless_pin = false;
        return HICAR_OK;
    }
    if (strlen(pin6) != 6u) {
        return HICAR_ERR_INVAL;
    }
    for (int i = 0; i < 6; i++) {
        if (pin6[i] < '0' || pin6[i] > '9') {
            return HICAR_ERR_INVAL;
        }
    }
    memcpy(auth->wireless_pin, pin6, 7u);
    auth->has_wireless_pin = true;
    return HICAR_OK;
}

void hicar_auth_set_sts_code17_repair(hicar_auth_t *auth, bool enable) {
    if (!auth) return;
    auth->sts_code17_repair_enabled = enable;
    if (!enable) {
        auth->repair_requested = false;
        auth->repair_peer_id[0] = '\0';
        auth->repair_attempts = 0u;
    }
}

bool hicar_auth_is_sts_code17_repair_enabled(const hicar_auth_t *auth) {
    return auth ? auth->sts_code17_repair_enabled : false;
}

void hicar_auth_set_code17_id_rotate(hicar_auth_t *auth, bool enable) {
    if (!auth) return;
    auth->id_rotate_enabled = enable;
    if (!enable) {
        auth->id_rotate_requested = false;
        auth->id_rotate_peer_id[0] = '\0';
    }
}

bool hicar_auth_is_code17_id_rotate_enabled(const hicar_auth_t *auth) {
    return auth ? auth->id_rotate_enabled : false;
}

bool hicar_auth_consume_code17_id_rotate(hicar_auth_t *auth, char *out_peer_id, size_t out_cap) {
    if (!auth || !auth->id_rotate_requested) return false;
    if (out_peer_id && out_cap > 0u) {
        snprintf(out_peer_id, out_cap, "%s", auth->id_rotate_peer_id);
    }
    auth->id_rotate_requested = false;
    auth->id_rotate_peer_id[0] = '\0';
    return true;
}

int hicar_auth_set_peer_bt_mac(hicar_auth_t *auth, const char *peer_bt_mac) {
    if (!auth) return HICAR_ERR_INVAL;
    if (!peer_bt_mac || peer_bt_mac[0] == '\0') {
        auth->peer_bt_mac[0] = '\0';
        return HICAR_OK;
    }
    char norm[18];
    if (!auth_normalize_bt_mac(peer_bt_mac, norm)) {
        return HICAR_ERR_INVAL;
    }
    memcpy(auth->peer_bt_mac, norm, sizeof(auth->peer_bt_mac));
    return HICAR_OK;
}

const char *hicar_auth_get_peer_bt_mac(const hicar_auth_t *auth) {
    return auth ? auth->peer_bt_mac : "";
}

bool hicar_auth_is_peer_trusted(const hicar_auth_t *auth, const char *peer_auth_id) {
    if (!auth || !peer_auth_id || peer_auth_id[0] == '\0') return false;
    const hicar_trust_identity_t *self_ident =
        hicar_trust_store_find_identity(&auth->trust, auth->default_service_id,
                                        auth->cfg.identity.device_id_hex);
    const hicar_trust_peer_t *peer_ident =
        hicar_trust_store_find_peer(&auth->trust, auth->default_service_id, peer_auth_id);
    return (self_ident != NULL && peer_ident != NULL);
}

int hicar_auth_feed_bytes(hicar_auth_t *auth, const uint8_t *data, size_t len) {
    if (!auth || (len > 0u && !data)) {
        return HICAR_ERR_INVAL;
    }
    size_t off = 0u;
    char obj[HICAR_AUTH_JSON_MAX_BYTES + 1u];
    while (off < len) {
        size_t consumed = 0u;
        size_t obj_len = 0u;
        int fr = hicar_json_framer_feed(&auth->framer, data + off, len - off,
                                        &consumed, obj, sizeof(obj), &obj_len);
        off += consumed;
        if (fr < 0) {
            HICAR_LOGE(TAG, "Auth JSON framer error rc=%d", fr);
            auth->state = HICAR_AUTH_STATE_FAILED;
            if (auth->cbs.on_auth_failed) {
                auth->cbs.on_auth_failed(auth->cbs.user, 0u, "json_frame_error");
            }
            return fr;
        }
        if (fr == 1) {
            int hrc = handle_outer_envelope(auth, obj);
            if (hrc != HICAR_OK) {
                return hrc;
            }
        }
        if (consumed == 0u && fr == 0) {
            break;
        }
    }
    return HICAR_OK;
}

hicar_auth_state_t hicar_auth_get_state(const hicar_auth_t *auth) {
    return auth ? auth->state : HICAR_AUTH_STATE_IDLE;
}

bool hicar_auth_get_session_key(const hicar_auth_t *auth, uint8_t out_key[HICAR_SESSION_KEY_BYTES]) {
    if (!auth || !out_key || !auth->has_session_key) {
        return false;
    }
    memcpy(out_key, auth->session_key, HICAR_SESSION_KEY_BYTES);
    return true;
}

const char *hicar_auth_get_peer_id(const hicar_auth_t *auth) {
    return auth ? auth->peer_id : "";
}

const char *hicar_auth_get_pin(const hicar_auth_t *auth) {
    return (auth && auth->has_pin) ? auth->pin_code : "";
}

int hicar_auth_parse_hicar_major(const char *version_str) {
    if (!version_str || version_str[0] == '\0') {
        return 0;
    }
    /* Match OpenHC SpeakerSession.kt:488: version.substringBefore('.').toIntOrNull() */
    const char *p = version_str;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p < '0' || *p > '9') {
        return 0;
    }
    unsigned val = 0u;
    size_t digits = 0u;
    while (*p >= '0' && *p <= '9') {
        if (digits >= 4u) {
            return 0;
        }
        val = val * 10u + (unsigned)(*p - '0');
        digits++;
        p++;
    }
    if (*p != '\0' && *p != '.' && *p != ' ' && *p != '\t') {
        return 0;
    }
    if (val == 0u || val > 999u) {
        return 0;
    }
    return (int)val;
}

int hicar_auth_get_phone_hicar_major(const hicar_auth_t *auth) {
    return auth ? auth->phone_hicar_major : 0;
}

const char *hicar_auth_get_phone_version(const hicar_auth_t *auth) {
    return auth ? auth->phone_version : "";
}

hicar_trust_store_t *hicar_auth_get_trust_store(hicar_auth_t *auth) {
    return auth ? &auth->trust : NULL;
}

int hicar_auth_listen(hicar_auth_t *auth, const char *bind_ip, uint16_t port,
                      uint16_t *out_bound_port) {
    if (!auth) return HICAR_ERR_INVAL;
    auth_sock_init_once();
    hicar_auth_close_server(auth);

    auth_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == AUTH_INVALID_SOCK) return HICAR_ERR_IO;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    if (bind_ip && bind_ip[0] != '\0' && strcmp(bind_ip, "0.0.0.0") != 0) {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            auth_sock_close(&fd);
            return HICAR_ERR_INVAL;
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 4) != 0) {
        auth_sock_close(&fd);
        return HICAR_ERR_IO;
    }
    auth_sock_set_nonblock(fd);

    if (out_bound_port) {
        struct sockaddr_in actual;
        socklen_t alen = (socklen_t)sizeof(actual);
        memset(&actual, 0, sizeof(actual));
        if (getsockname(fd, (struct sockaddr *)&actual, &alen) == 0) {
            *out_bound_port = ntohs(actual.sin_port);
        } else {
            *out_bound_port = port;
        }
    }

    auth->listen_fd = fd;
    return HICAR_OK;
}

int hicar_auth_poll(hicar_auth_t *auth, int timeout_ms) {
    if (!auth) return HICAR_ERR_INVAL;
    if (auth->listen_fd == AUTH_INVALID_SOCK && auth->client_fd == AUTH_INVALID_SOCK) {
        return HICAR_OK;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    int maxfd = -1;
    if (auth->listen_fd != AUTH_INVALID_SOCK) {
        FD_SET(auth->listen_fd, &rfds);
#ifndef _WIN32
        if ((int)auth->listen_fd > maxfd) maxfd = (int)auth->listen_fd;
#endif
    }
    if (auth->client_fd != AUTH_INVALID_SOCK) {
        FD_SET(auth->client_fd, &rfds);
#ifndef _WIN32
        if ((int)auth->client_fd > maxfd) maxfd = (int)auth->client_fd;
#endif
    }

    struct timeval tv;
    if (timeout_ms < 0) timeout_ms = 0;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int sel = select(maxfd + 1, &rfds, NULL, NULL, &tv);
    if (sel <= 0) {
        return HICAR_OK;
    }

    if (auth->listen_fd != AUTH_INVALID_SOCK && FD_ISSET(auth->listen_fd, &rfds)) {
        struct sockaddr_in peer;
        socklen_t plen = (socklen_t)sizeof(peer);
        auth_sock_t cfd = accept(auth->listen_fd, (struct sockaddr *)&peer, &plen);
        if (cfd != AUTH_INVALID_SOCK) {
            auth_sock_close(&auth->client_fd);
            auth_sock_set_nonblock(cfd);
            int nodelay = 1;
            (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY,
                             (const char *)&nodelay, sizeof(nodelay));
            auth->client_fd = cfd;
            hicar_auth_reset_session(auth);
            HICAR_LOGI(TAG, "Business 19 (hicarAuth) TCP client connected");
        }
    }

    if (auth->client_fd != AUTH_INVALID_SOCK && FD_ISSET(auth->client_fd, &rfds)) {
        uint8_t tmp[4096];
#ifdef _WIN32
        int r = recv(auth->client_fd, (char *)tmp, (int)sizeof(tmp), 0);
        if (r > 0) {
            int frc = hicar_auth_feed_bytes(auth, tmp, (size_t)r);
            if (frc != HICAR_OK) {
                auth_sock_close(&auth->client_fd);
                return frc;
            }
        } else if (r == 0 || WSAGetLastError() != WSAEWOULDBLOCK) {
            auth_sock_close(&auth->client_fd);
        }
#else
        ssize_t r = recv(auth->client_fd, tmp, sizeof(tmp), 0);
        if (r > 0) {
            int frc = hicar_auth_feed_bytes(auth, tmp, (size_t)r);
            if (frc != HICAR_OK) {
                auth_sock_close(&auth->client_fd);
                return frc;
            }
        } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            auth_sock_close(&auth->client_fd);
        }
#endif
    }

    return HICAR_OK;
}

void hicar_auth_close_client(hicar_auth_t *auth) {
    if (!auth) return;
    auth_sock_close(&auth->client_fd);
}

void hicar_auth_close_server(hicar_auth_t *auth) {
    if (!auth) return;
    auth_sock_close(&auth->listen_fd);
}

int hicar_auth_get_listen_fd(const hicar_auth_t *auth) {
    if (!auth || auth->listen_fd == AUTH_INVALID_SOCK) return -1;
    return (int)auth->listen_fd;
}

int hicar_auth_get_client_fd(const hicar_auth_t *auth) {
    if (!auth || auth->client_fd == AUTH_INVALID_SOCK) return -1;
    return (int)auth->client_fd;
}
