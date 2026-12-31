/**
 * @file hicar_auth.h
 * @brief 100% Clean-Room Pure C11 Huawei HiChain Authentication Engine (Business 19).
 *
 * Implements (docs/HICAR_WIRE_SPEC.md Section 3):
 *   - Length-prefix-free continuous UTF-8 JSON object stream framer (max 10,240 bytes).
 *   - Outer envelope oper_type=1 (wired handshake with 3-retry idempotent PIN reuse,
 *     strict has_pin==true -> include pin_code / has_pin==false -> forbid pin_code) and oper_type=3.
 *   - 64-byte uppercase ASCII selfId / peerId preserved verbatim (never hex-decoded to 32B).
 *   - First-time Pairing: 3-round / 6-message SPEKE PAKE (RFC 3526 Group 15 3072-bit prime p,
 *     password-derived base g = secret^2 mod p, HMAC-SHA256 KCF) + Ed25519 Exchange (0x0003->0x8003
 *     END_SUCCESS, AES-128-GCM).
 *   - Passwordless Reconnect: 2-round / 4-message STS (0x0011->0x8011, 0x0012->0x8012) with X25519 ECDH,
 *     Ed25519 over SHA-256 of 192B transcript (32+64+32+64), AES-128-GCM, dual number/string
 *     compatibility for keyLength and peerUserType, 16-byte sessionKey output.
 *   - Atomic trust.json persistence (.new + fsync + chmod 0600 + rename) under /mnt/persist_new/vw_hicar/.
 */
#ifndef HICAR_AUTH_H
#define HICAR_AUTH_H

#include "hicar_common.h"
#include "hicar_usb_ncm.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * HiChain Protocol Constants (docs/HICAR_WIRE_SPEC.md Section 3)
 * ============================================================================ */

#define HICAR_AUTH_JSON_MAX_BYTES       10240u
#define HICAR_AUTH_OPER_HANDSHAKE       1
#define HICAR_AUTH_OPER_HICHAIN         3
#define HICAR_AUTH_ID_BYTES             64u
#define HICAR_MODP3072_BYTES            384u
#define HICAR_GCM_NONCE_BYTES           12u
#define HICAR_GCM_TAG_BYTES             16u
#define HICAR_SESSION_KEY_BYTES         16u

#define HICAR_DEFAULT_TRUST_PATH        "/mnt/persist_new/vw_hicar/trust.json"
#define HICAR_DEFAULT_PKG_NAME          "com.huawei.hicar"
#define HICAR_DEFAULT_SERVICE_TYPE      "CarDevice"
#define HICAR_DEFAULT_CAR_BRAND         "VW"

/* HiChain message codes */
#define HICHAIN_MSG_PAKE_REQ            0x0001u /* 1 */
#define HICHAIN_MSG_PAKE_RESP           0x8001u /* 32769 */
#define HICHAIN_MSG_PAKE_CONFIRM_REQ    0x0002u /* 2 */
#define HICHAIN_MSG_PAKE_CONFIRM_RESP   0x8002u /* 32770 */
#define HICHAIN_MSG_EXCHANGE_REQ        0x0003u /* 3 */
#define HICHAIN_MSG_EXCHANGE_RESP       0x8003u /* 32771 */
#define HICHAIN_MSG_STS_START_REQ       0x0011u /* 17 */
#define HICHAIN_MSG_STS_START_RESP      0x8011u /* 32785 */
#define HICHAIN_MSG_STS_ACK_REQ         0x0012u /* 18 */
#define HICHAIN_MSG_STS_ACK_RESP        0x8012u /* 32786 */
#define HICHAIN_MSG_INFORM_ERR          0x8080u /* 32896 */

/* HiChain operation codes */
#define HICHAIN_OP_BIND                 1
#define HICHAIN_OP_AUTHENTICATE         2

/* HiChain step result codes (deviceauth_lite / OpenHC parity) */
#define HICHAIN_RES_END_SUCCESS         0
#define HICHAIN_RES_END_FAILED          1
#define HICHAIN_RES_PROCESSING          2
#define HICHAIN_RES_KEY_AGREEMENT_END   3

/* HiChain error codes (HcError) */
#define HICHAIN_ERR_STATE               3u
#define HICHAIN_ERR_SERVICE_CONFIRM     4u
#define HICHAIN_ERR_UNKNOWN_MSG         5u
#define HICHAIN_ERR_BUILD_OBJECT        9u
#define HICHAIN_ERR_VERSION_UNSUPPORT   12u
#define HICHAIN_ERR_VERIFY_PROOF        17u
#define HICHAIN_ERR_GEN_SESSION_KEY     19u
#define HICHAIN_ERR_STS_SHARED_SECRET   21u
#define HICHAIN_ERR_DECRYPT             26u
#define HICHAIN_ERR_SIGN_TOO_SHORT      28u
#define HICHAIN_ERR_VERIFY_EXCHANGE     29u
#define HICHAIN_ERR_MSG_INCONSISTENCY   38u
#define HICHAIN_ERR_OPERATION_CODE      39u
#define HICHAIN_ERR_INVALID_PARAMS      40u
#define HICHAIN_ERR_PROTOCOL_STATE      41u

/* ============================================================================
 * Trust Store (trust.json atomic persistence)
 * ============================================================================ */

#define HICAR_TRUST_MAX_IDENTITIES      8u
#define HICAR_TRUST_MAX_PEERS           16u

typedef struct hicar_trust_identity {
    uint8_t service_id[32];
    char    auth_id[HICAR_AUTH_ID_BYTES + 1u]; /* 64B uppercase ASCII + '\0' */
    uint8_t priv_seed[32];                     /* RFC 8032 Ed25519 32B seed */
    uint8_t pub_key[32];                       /* Ed25519 32B public key */
} hicar_trust_identity_t;

typedef struct hicar_trust_peer {
    uint8_t service_id[32];
    char    auth_id[HICAR_AUTH_ID_BYTES + 1u]; /* 64B uppercase ASCII + '\0' */
    uint8_t pub_key[32];                       /* Peer Ed25519 32B public key */
    int     user_type;                         /* Default 1 (phone) */
    int     pair_type;                         /* Default 0 */
    char    peer_bt_mac[18];                   /* Optional uppercase "AA:BB:CC:DD:EE:FF" for wireless reconnect */
} hicar_trust_peer_t;

typedef struct hicar_trust_store {
    hicar_trust_identity_t identities[HICAR_TRUST_MAX_IDENTITIES];
    size_t                 identity_count;
    hicar_trust_peer_t     peers[HICAR_TRUST_MAX_PEERS];
    size_t                 peer_count;
} hicar_trust_store_t;

void hicar_trust_store_init(hicar_trust_store_t *ts);

/** Load trust.json and verify Ed25519 public keys match stored seeds. */
int  hicar_trust_store_load(hicar_trust_store_t *ts, const char *path);

/** Atomically write trust.json via <path>.new + fsync + chmod(0600) + rename(). */
int  hicar_trust_store_save(const hicar_trust_store_t *ts, const char *path);

int  hicar_trust_store_put_identity(hicar_trust_store_t *ts, const hicar_trust_identity_t *id);
int  hicar_trust_store_put_peer(hicar_trust_store_t *ts, const hicar_trust_peer_t *peer);
size_t hicar_trust_store_remove_identity(hicar_trust_store_t *ts, const char *auth_id);
size_t hicar_trust_store_remove_peer(hicar_trust_store_t *ts, const char *auth_id);

const hicar_trust_identity_t *hicar_trust_store_find_identity(const hicar_trust_store_t *ts,
                                                              const uint8_t service_id[32],
                                                              const char *auth_id);
const hicar_trust_peer_t *hicar_trust_store_find_peer(const hicar_trust_store_t *ts,
                                                      const uint8_t service_id[32],
                                                      const char *auth_id);
const hicar_trust_peer_t *hicar_trust_store_find_peer_by_bt_mac(const hicar_trust_store_t *ts,
                                                                const char *bt_mac);

/** Compute 32-byte serviceId = SHA-256(pkg_name_ascii || service_type_ascii). */
int  hicar_auth_compute_service_id(const char *pkg_name,
                                   const char *service_type,
                                   uint8_t out_service_id[32]);

/* ============================================================================
 * Bare JSON Object Stream Framer (No Length Prefix, Max 10240B)
 * ============================================================================ */

typedef struct hicar_json_framer {
    uint8_t buf[HICAR_AUTH_JSON_MAX_BYTES + 1u];
    size_t  len;
    int     depth;
    bool    in_string;
    bool    escape;
    bool    started;
} hicar_json_framer_t;

void hicar_json_framer_reset(hicar_json_framer_t *f);

/**
 * Feed data[0..len-1] into JSON object stream framer.
 * Sets *out_consumed to the number of input bytes consumed.
 * Returns:
 *   1                    if a complete NUL-terminated JSON object was copied to out_json
 *   0                    if more bytes are needed
 *   HICAR_ERR_OVERFLOW   if object exceeds HICAR_AUTH_JSON_MAX_BYTES or out_cap
 *   HICAR_ERR_PROTO      if leading non-whitespace is not '{' or brace structure is invalid
 */
int  hicar_json_framer_feed(hicar_json_framer_t *f,
                            const uint8_t *data, size_t len,
                            size_t *out_consumed,
                            char *out_json, size_t out_cap,
                            size_t *out_json_len);

/* ============================================================================
 * HiChain Authentication Session & TCP Server
 * ============================================================================ */

typedef int (*hicar_auth_rng_fn)(void *user, uint8_t *out, size_t len);

typedef enum hicar_auth_state {
    HICAR_AUTH_STATE_IDLE = 0,
    HICAR_AUTH_STATE_HANDSHAKE_DONE,
    HICAR_AUTH_STATE_PAKE_WAIT_M2,
    HICAR_AUTH_STATE_PAKE_WAIT_M3,
    HICAR_AUTH_STATE_STS_WAIT_M18,
    HICAR_AUTH_STATE_SUCCESS,
    HICAR_AUTH_STATE_FAILED
} hicar_auth_state_t;

typedef struct hicar_auth_config {
    hicar_identity_t  identity;
    const char       *trust_path;      /* NULL -> HICAR_DEFAULT_TRUST_PATH; "" -> memory-only */
    const char       *pkg_name;        /* NULL -> "com.huawei.hicar" */
    const char       *service_type;    /* NULL -> "CarDevice" */
    const char       *car_brand;       /* NULL -> "VW" */
    bool              usb_connection;  /* default true */
    const char       *fixed_pin;       /* NULL -> random 6-digit PIN; non-NULL -> 6-digit override */
    hicar_auth_rng_fn rng_fn;          /* NULL -> hicar_random_bytes */
    void             *rng_user;
} hicar_auth_config_t;

typedef struct hicar_auth_callbacks {
    /* Optional raw output hook (if NULL, sends on accepted TCP client socket). */
    int  (*send_bytes)(void *user, const uint8_t *data, size_t len);
    /* Fired when a 6-digit wired pairing PIN is generated/reused on oper_type=1 (has_pin=true). */
    void (*on_pin_generated)(void *user, const char pin_code[7]);
    /* Fired when PAKE+Exchange (0x8003) or STS (0x8012) reaches END_SUCCESS. */
    void (*on_auth_success)(void *user,
                            const uint8_t session_key[HICAR_SESSION_KEY_BYTES],
                            const char peer_device_id[HICAR_AUTH_ID_BYTES + 1u],
                            bool was_sts);
    /* Fired when authentication fails or peer sends 0x8080. */
    void (*on_auth_failed)(void *user, uint16_t hc_error_code, const char *reason);
    void *user;
} hicar_auth_callbacks_t;

typedef struct hicar_auth hicar_auth_t;

/** Initialize config with Touareg CR7 defaults. */
void hicar_auth_config_init(hicar_auth_config_t *cfg, const hicar_identity_t *id);

hicar_auth_t *hicar_auth_create(const hicar_auth_config_t *cfg,
                                const hicar_auth_callbacks_t *cbs);
void hicar_auth_destroy(hicar_auth_t *auth);

/** Reset per-connection auth session state while keeping loaded trust_store and listening socket. */
void hicar_auth_reset_session(hicar_auth_t *auth);

/** Configure RNG hook (e.g., deterministic SequenceRandom for vector tests). */
void hicar_auth_set_rng(hicar_auth_t *auth, hicar_auth_rng_fn rng_fn, void *rng_user);

/** Set peer authId and optional 6-digit PIN directly (for unit tests invoking process_hichain_msg). */
int  hicar_auth_set_peer_and_pin(hicar_auth_t *auth, const char *peer_auth_id, const char *pin_opt);

/**
 * Configure wireless authentication mode (runs over BT RFCOMM 0xFE36 via cbs.send_bytes):
 *   - wireless==true: enforces usb_connection=false, CONNECT_ABILITY_KEY="1", never attaches
 *     outer "pin_code", rejects untrusted !has_pin safely, and uses pre-set wireless PIN for pairing.
 *   - active_reconnect==true: rejects has_pin=true with HICAR_ERR_AUTH_NEED_PIN (re-pairing needed).
 */
void hicar_auth_set_wireless_mode(hicar_auth_t *auth, bool wireless, bool active_reconnect);
bool hicar_auth_is_wireless_mode(const hicar_auth_t *auth);
bool hicar_auth_is_active_reconnect(const hicar_auth_t *auth);

/** Pre-set the 6-digit wireless pairing PIN (matching QR code / popup). Pass NULL/"" to clear. */
int  hicar_auth_set_wireless_pin(hicar_auth_t *auth, const char *pin6);

/**
 * Enable/disable wired-only self-healing for Issue #3/#1 (inform_error code=17
 * while waiting for STS M18). Enabled by default in wired mode; disable with
 * /tmp/hicar_no_sts_code17_repair. Never affects wireless mode and is capped
 * at 3 consecutive attempts per peer.
 */
void hicar_auth_set_sts_code17_repair(hicar_auth_t *auth, bool enable);
bool hicar_auth_is_sts_code17_repair_enabled(const hicar_auth_t *auth);

/**
 * Experimental Issue #3 r6: enable/disable wired-only identity rotation + trust
 * prune request when STS code=17 persists AFTER a forced PAKE re-pair attempt
 * was ignored by the phone. Disable via /tmp/hicar_no_code17_id_rotate.
 */
void hicar_auth_set_code17_id_rotate(hicar_auth_t *auth, bool enable);
bool hicar_auth_is_code17_id_rotate_enabled(const hicar_auth_t *auth);

/**
 * Consume pending code=17 identity rotation request (one-shot).
 * Returns true and writes peer authId into out_peer_id if rotation is requested.
 */
bool hicar_auth_consume_code17_id_rotate(hicar_auth_t *auth, char *out_peer_id, size_t out_cap);

/** Associate peer Bluetooth MAC ("AA:BB:CC:DD:EE:FF") so trust.json persists it for auto-reconnect. */
int  hicar_auth_set_peer_bt_mac(hicar_auth_t *auth, const char *peer_bt_mac);
const char *hicar_auth_get_peer_bt_mac(const hicar_auth_t *auth);

/** Returns true iff both local identity and peer_auth_id exist in trust store for default serviceId. */
bool hicar_auth_is_peer_trusted(const hicar_auth_t *auth, const char *peer_auth_id);

/**
 * Process a single raw HiChain JSON message (PAKE 1/2/3, STS 17/18, or error 32896).
 * Writes response JSON into out_json (empty string when peer sent 0x8080) and sets *out_hc_result
 * to HICHAIN_RES_{END_SUCCESS, END_FAILED, PROCESSING, KEY_AGREEMENT_END}.
 */
int  hicar_auth_process_hichain_msg(hicar_auth_t *auth,
                                    const char *in_json,
                                    char *out_json, size_t out_cap,
                                    int *out_hc_result);

/**
 * Feed raw TCP stream bytes from Business 19 ("hicarAuth") connection.
 * Handles bare JSON framing, oper_type=1 handshake (with 3-retry PIN reuse),
 * and oper_type=3 HiChain passthrough.
 */
int  hicar_auth_feed_bytes(hicar_auth_t *auth, const uint8_t *data, size_t len);

hicar_auth_state_t hicar_auth_get_state(const hicar_auth_t *auth);
bool hicar_auth_get_session_key(const hicar_auth_t *auth, uint8_t out_key[HICAR_SESSION_KEY_BYTES]);
const char *hicar_auth_get_peer_id(const hicar_auth_t *auth);
const char *hicar_auth_get_pin(const hicar_auth_t *auth);
/** Parse phone HiCar major version from Biz 19 oper_type=1 outer "version" (e.g. "13.2"->13, "15.0"->15, "A_0"->0). */
int  hicar_auth_parse_hicar_major(const char *version_str);
/** Return phone HiCar major version extracted from oper_type=1 outer JSON (0 if unknown/absent). */
int  hicar_auth_get_phone_hicar_major(const hicar_auth_t *auth);
/** Return raw phone version string from oper_type=1 outer JSON ("" if absent). */
const char *hicar_auth_get_phone_version(const hicar_auth_t *auth);
hicar_trust_store_t *hicar_auth_get_trust_store(hicar_auth_t *auth);

/* Cross-platform TCP Server API for Business 19 (hicarAuth) */
int  hicar_auth_listen(hicar_auth_t *auth, const char *bind_ip, uint16_t port, uint16_t *out_bound_port);
int  hicar_auth_poll(hicar_auth_t *auth, int timeout_ms);
void hicar_auth_close_client(hicar_auth_t *auth);
void hicar_auth_close_server(hicar_auth_t *auth);
int  hicar_auth_get_listen_fd(const hicar_auth_t *auth);
int  hicar_auth_get_client_fd(const hicar_auth_t *auth);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_AUTH_H */
