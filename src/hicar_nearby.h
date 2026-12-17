/**
 * @file hicar_nearby.h
 * @brief Huawei HiCar Nearby Control Channel (Wired Ch6 + Wireless Ch2 BT RFCOMM + Ch3 Wi-Fi TCP).
 *
 * Implements (docs/HICAR_WIRE_SPEC.md Section 2 & OpenHC/HiPlay wireless protocol):
 *   - EA (Extended Address) little-endian 7-bit varint (bit7=1 terminates, max 4B, 0..0x0FFFFFFF).
 *   - CRC-16/ARC (reflected poly 0xA001, init 0x0000, LE 2B trailer covering 0x7F..payload_end).
 *   - 0x7F frame encoder/decoder and EA-TLV builder/parser.
 *   - Channel 6 (Wired USB): unsolicited TLV 15, passive handshake -> TLV 2=2/4=deviceId64/6=0,
 *     Biz 19/20 socket port negotiation + Business 20 Hold queue (100% zero regression).
 *   - Channel 2 (Wireless BT RFCOMM 0xFE35):
 *       * Passive pairing/QR & active initiator auto-reconnect (TLV 5/6=0 plaintext Nearby,
 *         zero closed-source nearbyKeys dependency).
 *       * Message layer probe (outerType=2 cmd=1 -> cmd=2), RFCOMM auth subchannel
 *         passive accept (cmd=3 -> cmd=4 with SCN + 16B FE36 UUID) and active initiator
 *         request (cmd=3 -> parse cmd=4 remote SCN).
 *       * Resource layer 5GHz data channel negotiation (outerType=4 cmd=1 -> cmd=2 -> cmd=7).
 *       * Wi-Fi link layer (outerType=33 tag=1 get peer MAC -> tag=2 peer MAC / busy ->
 *         tag=3 Hotspot connection string).
 *   - Channel 3 (Wireless bcm0 5GHz Wi-Fi TCP):
 *       * Pre-authorized AUTH_DONE mode, initiator handshake (compatible with both phone-first
 *         and car-first handshakes), direct Biz 20 (DMSDP) pass-through, outerType=33 tag=5->6
 *         graceful disconnect, and full decoupling from BT RFCOMM link drop.
 */
#ifndef HICAR_NEARBY_H
#define HICAR_NEARBY_H

#include "hicar_common.h"
#include "hicar_usb_ncm.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Nearby Protocol Wire Constants
 * ============================================================================ */

#define HICAR_NEARBY_SOF                0x7Fu
#define HICAR_CRC16_ARC_POLY_REF        0xA001u
#define HICAR_NEARBY_CHANNEL_BT         2u
#define HICAR_NEARBY_CHANNEL_WIFI       3u
#define HICAR_NEARBY_CHANNEL_USB        6u

#define HICAR_NEARBY_OUTER_CTRL         0u
#define HICAR_NEARBY_OUTER_MSG          2u
#define HICAR_NEARBY_OUTER_RESOURCE     4u
#define HICAR_NEARBY_OUTER_WIFI_LINK    33u

#define HICAR_NEARBY_TLV_PEER_VER       1u
#define HICAR_NEARBY_TLV_LOCAL_VER      2u   /* Fixed 0x02 */
#define HICAR_NEARBY_TLV_PEER_ID        3u
#define HICAR_NEARBY_TLV_LOCAL_DEVID    4u   /* 64B uppercase ASCII deviceId, no NUL */
#define HICAR_NEARBY_TLV_PEER_ENC       5u
#define HICAR_NEARBY_TLV_LOCAL_ENC      6u   /* Fixed 0x00: plain Nearby, no nearbyKeys */
#define HICAR_NEARBY_TLV_PEER_BT        7u
#define HICAR_NEARBY_TLV_LOCAL_BT       8u
#define HICAR_NEARBY_TLV_CONNECT_ID     15u  /* 6B decimal ASCII 100000..999999 */

/* Message layer (outerType=2) & Resource layer (outerType=4) commands */
#define HICAR_NEARBY_MSG_PROBE          1u
#define HICAR_NEARBY_MSG_PROBE_ACK      2u
#define HICAR_NEARBY_TLV_SOCK_REQ       3u
#define HICAR_NEARBY_TLV_SOCK_RESP      4u
#define HICAR_BIZ_HICAR_AUTH            19u  /* tag = "hicarAuth" */
#define HICAR_BIZ_DMSDP                 20u  /* tag = "DMSDP" */

#define HICAR_NEARBY_PROTO_RFCOMM       0u
#define HICAR_NEARBY_PROTO_TCP          1u
#define HICAR_NEARBY_SOCK_STATUS_OK     0u
#define HICAR_NEARBY_SOCK_STATUS_DENY   1u
#define HICAR_NEARBY_MAX_RFCOMM_SCN     30u
#define HICAR_NEARBY_DEFAULT_AUTH_SCN   6u
#define HICAR_NEARBY_UUID_BYTES         16u

/* Resource layer (outerType=4) 5GHz data channel negotiation commands */
#define HICAR_NEARBY_DATA_CMD_REQ       1u
#define HICAR_NEARBY_DATA_CMD_RESP      2u
#define HICAR_NEARBY_DATA_CMD_RESULT    7u
#define HICAR_NEARBY_DATA_TAG_DETAIL    3u
#define HICAR_NEARBY_DATA_RES_OK        1u
#define HICAR_NEARBY_DATA_RES_BUSY      2u
#define HICAR_NEARBY_DATA_RES_NO_CHAN   255u
#define HICAR_NEARBY_ROLE_GO            1u   /* Group Owner / SoftAP (car) */
#define HICAR_NEARBY_ROLE_GC            2u   /* Group Client (phone) */

/* Wi-Fi link layer (outerType=33) TLVs */
#define HICAR_NEARBY_WLINK_GET_PEER_MAC 1u
#define HICAR_NEARBY_WLINK_PEER_MAC     2u
#define HICAR_NEARBY_WLINK_CONN_INFO    3u
#define HICAR_NEARBY_WLINK_DISCONNECT   5u
#define HICAR_NEARBY_WLINK_DISCONN_ACK  6u

#define HICAR_NEARBY_MAX_FRAME_SIZE     16384u

/* Standard Huawei HiCar 128-bit RFCOMM Service UUIDs (big-endian wire order) */
extern const uint8_t HICAR_NEARBY_UUID_FE35[16];
extern const uint8_t HICAR_NEARBY_UUID_FE36[16];

/* ============================================================================
 * EA Varint & CRC-16/ARC Primitives (Shared with DMSDP / Tests)
 * ============================================================================ */

/** Encode value (0..0x0FFFFFFF) into 1..4 EA bytes (LE 7-bit, bit7=1 on last byte). Returns bytes written or -1. */
int hicar_ea_encode(uint32_t value, uint8_t out[4]);

/** Decode EA varint. Returns consumed bytes (1..4), 0 if incomplete, or -1 if malformed (>4 bytes). */
int hicar_ea_decode(const uint8_t *buf, size_t len, uint32_t *out_val);

/** Compute CRC-16/ARC (poly 0x8005 / reflected 0xA001, init 0x0000, no final XOR). */
uint16_t hicar_crc16_arc(const uint8_t *data, size_t len);

/* ============================================================================
 * EA-TLV & 0x7F Frame Codec
 * ============================================================================ */

typedef struct hicar_nearby_tlv {
    uint32_t       tag;
    uint32_t       len;
    const uint8_t *val;
} hicar_nearby_tlv_t;

int hicar_nearby_tlv_append(uint8_t *buf, size_t cap, size_t *pos,
                            uint32_t tag, const uint8_t *val, uint32_t len);

/**
 * Parse next EA-TLV from buf[*pos .. len-1].
 * Returns 1 if TLV decoded, 0 if cleanly at end of buffer, negative hicar_err_t on malformed data.
 */
int hicar_nearby_tlv_next(const uint8_t *buf, size_t len, size_t *pos,
                          hicar_nearby_tlv_t *out);

typedef struct hicar_nearby_frame {
    uint32_t       outer_type;
    uint32_t       flag;
    const uint8_t *flag_val;
    uint32_t       flag_val_len;
    const uint8_t *payload;
    uint32_t       payload_len;
    size_t         wire_len;   /* Total bytes consumed from stream including SOF and CRC16 */
} hicar_nearby_frame_t;

int hicar_nearby_frame_encode(uint32_t outer_type,
                              uint32_t flag,
                              const uint8_t *flag_val,
                              uint32_t flag_val_len,
                              const uint8_t *payload,
                              uint32_t payload_len,
                              uint8_t *out,
                              size_t out_cap,
                              size_t *out_len);

/**
 * Decode one 0x7F frame from buf[0..len-1].
 * Returns 1 on complete valid frame, 0 if more bytes needed,
 * HICAR_ERR_CRC on CRC mismatch, or HICAR_ERR_PROTO on invalid header/bounds.
 */
int hicar_nearby_frame_decode(const uint8_t *buf, size_t len,
                              hicar_nearby_frame_t *out);

/* ============================================================================
 * Handshake, Socket, Data-Channel Negotiation & Wi-Fi Hotspot Messages
 * ============================================================================ */

typedef struct hicar_nearby_handshake_req {
    uint32_t peer_ver;
    bool     has_peer_ver;
    char     peer_id[128];
    bool     has_peer_id;
    uint8_t  peer_enc;
    bool     has_peer_enc;
    char     peer_bt_mac[32];
    bool     has_peer_bt_mac;
} hicar_nearby_handshake_req_t;

typedef struct hicar_nearby_sock_req {
    uint32_t outer_type;   /* 4 or 2 (echoed back in response frame) */
    uint32_t channel;      /* 6=USB, 2=BT, 3=Wi-Fi */
    uint32_t business_id;  /* 19=hicarAuth, 20=DMSDP */
    char     tag[64];      /* "hicarAuth" / "DMSDP" / phone BT name */
    uint32_t protocol;     /* bit0 = TCP, 0 = BT RFCOMM */
    char     uuid[64];
    bool     has_uuid;
    uint8_t  uuid_raw[32]; /* Binary UUID bytes (16B for RFCOMM subchannel) */
    size_t   uuid_raw_len;
} hicar_nearby_sock_req_t;

typedef struct hicar_nearby_sock_resp {
    uint32_t outer_type;
    uint32_t status;       /* 0=accepted, 1=denied */
    uint32_t port;         /* TCP port or RFCOMM SCN (1..30) */
    uint32_t channel;
    uint32_t business_id;
    char     tag[64];
    uint32_t protocol;
    uint8_t  uuid_raw[32];
    size_t   uuid_raw_len;
    bool     has_uuid;
} hicar_nearby_sock_resp_t;

/* Phone Wi-Fi capability parsed from outerType=4 cmd=1 TLV 3 (DataChannel.kt) */
typedef struct hicar_nearby_wifi_cap {
    bool     has_can_be_go;
    bool     can_be_go;
    bool     has_can_be_gc;
    bool     can_be_gc;
    bool     has_supports_2g;
    bool     supports_2g;
    bool     has_supports_5g;
    bool     supports_5g;
    bool     has_channel_bitmap;
    uint64_t channel_bitmap;    /* bit0..8 = CH {36,40,44,48,149,153,157,161,165} */
    bool     has_dual_band;
    bool     dual_band;
    bool     has_connected_freq;
    uint32_t connected_freq_mhz;
    int      unparsed_from;     /* -1 if fully parsed, else byte offset where parsing stopped */
} hicar_nearby_wifi_cap_t;

typedef struct hicar_nearby_data_chan_req {
    uint32_t                data_channel; /* 3 = Wi-Fi */
    hicar_nearby_wifi_cap_t cap;
} hicar_nearby_data_chan_req_t;

typedef struct hicar_nearby_data_chan_result {
    uint32_t data_channel;
    uint32_t result;        /* 1 = OK, 2 = BUSY, 255 = NO_CHANNEL */
    bool     has_detail;
    uint8_t  peer_role;     /* 2 = GC */
    uint32_t freq_mhz;
} hicar_nearby_data_chan_result_t;

typedef enum hicar_nearby_wifi_mode {
    HICAR_NEARBY_WIFI_HOTSPOT = 0, /* Car 5GHz SoftAP bcm0 (6-section string with \n1 & ##ch##) */
    HICAR_NEARBY_WIFI_DIRECT  = 1  /* Wi-Fi Direct P2P GO (5-section string) */
} hicar_nearby_wifi_mode_t;

typedef struct hicar_nearby_wifi_conn_info {
    hicar_nearby_wifi_mode_t mode;
    char     phone_ip[32];    /* e.g. "10.174.189.2" */
    char     ssid[64];        /* unescaped SSID (quotes stripped) */
    char     bssid[18];       /* lowercase "aa:bb:cc:dd:ee:ff" */
    char     passphrase[128]; /* WPA2-PSK (NEVER logged!) */
    uint32_t freq_mhz;        /* e.g. 5180 */
    uint16_t tcp_port;        /* e.g. 7200 */
    int      channel;         /* e.g. 36 (derived from freq_mhz if 0) */
    char     car_ip[32];      /* e.g. "10.174.189.1" */
} hicar_nearby_wifi_conn_info_t;

/* Core wired + wireless message builders & parsers */
int hicar_nearby_build_connect_id_frame(const char connect_id[6],
                                        uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_parse_handshake_req(const uint8_t *payload, size_t len,
                                     hicar_nearby_handshake_req_t *out);

/** Build initiator handshake frame (outerType=0: TLV 1=2, TLV 3=deviceId64, TLV 5=local_enc). */
int hicar_nearby_build_handshake_req_frame(const char device_id_hex[65],
                                           uint8_t local_enc,
                                           const char *local_bt_mac_opt,
                                           uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_build_handshake_resp_frame(const char device_id_hex[65],
                                            uint8_t local_enc,
                                            const char *local_bt_mac_opt,
                                            uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_parse_sock_req(uint32_t outer_type,
                                const uint8_t *payload, size_t len,
                                hicar_nearby_sock_req_t *out);

int hicar_nearby_parse_sock_resp(uint32_t outer_type,
                                 const uint8_t *payload, size_t len,
                                 hicar_nearby_sock_resp_t *out);

int hicar_nearby_build_sock_req_frame(uint32_t outer_type,
                                      uint32_t channel,
                                      uint32_t business_id,
                                      const char *tag,
                                      uint32_t protocol,
                                      const uint8_t *uuid_opt,
                                      size_t uuid_len,
                                      uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_build_sock_resp_payload(uint32_t status, uint32_t port,
                                         const hicar_nearby_sock_req_t *req,
                                         uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_build_sock_resp_frame(uint32_t status, uint32_t port,
                                       const hicar_nearby_sock_req_t *req,
                                       uint8_t *out, size_t cap, size_t *out_len);

/** Build BT RFCOMM subchannel TLV 4 response payload/frame (preserves protocol & appends 16B UUID). */
int hicar_nearby_build_rfcomm_sock_resp_payload(uint32_t status, uint32_t rfcomm_scn,
                                                const hicar_nearby_sock_req_t *req,
                                                const uint8_t uuid16_opt[16],
                                                uint8_t *out, size_t cap, size_t *out_len);

int hicar_nearby_build_rfcomm_sock_resp_frame(uint32_t status, uint32_t rfcomm_scn,
                                              const hicar_nearby_sock_req_t *req,
                                              const uint8_t uuid16_opt[16],
                                              uint8_t *out, size_t cap, size_t *out_len);

/* Wireless 5GHz Data Channel Negotiation (outerType=4 cmd=1/2/7) */
int  hicar_nearby_parse_wifi_cap(const uint8_t *bytes, size_t len, hicar_nearby_wifi_cap_t *out);
bool hicar_nearby_wifi_cap_can_use(const hicar_nearby_wifi_cap_t *cap, uint32_t freq_mhz);

int  hicar_nearby_parse_data_chan_req(const uint8_t *payload, size_t len,
                                      hicar_nearby_data_chan_req_t *out);
int  hicar_nearby_build_data_chan_resp_payload(uint32_t data_channel,
                                               uint32_t result,
                                               uint8_t role,
                                               uint32_t freq_mhz,
                                               uint8_t *out, size_t cap, size_t *out_len);
int  hicar_nearby_build_data_chan_resp_frame(uint32_t data_channel,
                                             uint32_t result,
                                             uint8_t role,
                                             uint32_t freq_mhz,
                                             uint8_t *out, size_t cap, size_t *out_len);
int  hicar_nearby_parse_data_chan_result(const uint8_t *payload, size_t len,
                                         hicar_nearby_data_chan_result_t *out);

/* Wireless Wi-Fi Link Layer (outerType=33 tag=1/2/3/5/6) & Hotspot Connection String */
int  hicar_nearby_format_wifi_conn_info(const hicar_nearby_wifi_conn_info_t *info,
                                        char *out, size_t out_cap);
int  hicar_nearby_parse_wifi_conn_info(const char *text,
                                       hicar_nearby_wifi_conn_info_t *out);
int  hicar_nearby_build_wifi_link_frame(uint32_t tag,
                                        const uint8_t *val, uint32_t val_len,
                                        uint8_t *out, size_t cap, size_t *out_len);

/* ============================================================================
 * Nearby Session & TCP Server (Wired Ch6 + Wireless Ch2 BT + Ch3 Wi-Fi)
 * ============================================================================ */

typedef enum hicar_nearby_link {
    HICAR_NEARBY_LINK_USB       = HICAR_NEARBY_CHANNEL_USB,
    HICAR_NEARBY_LINK_BLUETOOTH = HICAR_NEARBY_CHANNEL_BT,
    HICAR_NEARBY_LINK_WIFI      = HICAR_NEARBY_CHANNEL_WIFI
} hicar_nearby_link_t;

typedef enum hicar_nearby_auth_state {
    HICAR_NEARBY_AUTH_IDLE = 0,
    HICAR_NEARBY_AUTH_IN_PROGRESS,
    HICAR_NEARBY_AUTH_DONE,
    HICAR_NEARBY_AUTH_FAILED
} hicar_nearby_auth_state_t;

/* Original wired callback table (FROZEN layout for 100% wired backward compatibility!) */
typedef struct hicar_nearby_callbacks {
    /* Optional raw output hook (if NULL, uses accepted TCP client socket). */
    int  (*send_bytes)(void *user, const uint8_t *data, size_t len);
    /* Fired after phone channel handshake completes and our TLV 6=0 reply is sent. */
    void (*on_handshake_done)(void *user, const hicar_nearby_handshake_req_t *peer, const char *phone_ip);
    /* Fired when business 19 or 20 is ready to open a listening TCP socket.
     * Return HICAR_OK and fill *out_port to accept; return non-zero to deny (status=1). */
    int  (*on_open_biz_port)(void *user, const hicar_nearby_sock_req_t *req, uint16_t *out_port);
    /* Fired when TCP client disconnects or encounters fatal protocol error. */
    void (*on_disconnect)(void *user, int err);
    void *user;
} hicar_nearby_callbacks_t;

/* Extended wireless callback table (Ch2 BT RFCOMM + Ch3 Wi-Fi TCP) */
typedef struct hicar_nearby_wireless_callbacks {
    /* Passive BT Ch2: phone requested RFCOMM Biz 19 subchannel.
     * Return HICAR_OK and fill *out_scn (1..30, default 6) and optional 16B UUID. */
    int  (*on_open_rfcomm_subchannel)(void *user,
                                      const hicar_nearby_sock_req_t *req,
                                      uint8_t *out_scn,
                                      uint8_t out_uuid16[16]);
    /* Active BT Ch2 reconnect: phone replied cmd=4 with remote RFCOMM SCN for FE36 auth. */
    void (*on_auth_channel_ready)(void *user, uint8_t remote_scn, const uint8_t uuid16[16]);
    /* Active BT Ch2 reconnect: phone rejected cmd=3 auth subchannel request. */
    void (*on_auth_channel_rejected)(void *user, uint32_t status);
    /* BT Ch2: phone sent outerType=4 cmd=1 5GHz data channel request.
     * Return HICAR_OK and fill *out_freq_mhz (e.g. 5180) to accept;
     * return HICAR_ERR_AGAIN to refuse BUSY(2); any other error refuses NO_CHANNEL(255). */
    int  (*on_data_channel_req)(void *user,
                                const hicar_nearby_data_chan_req_t *req,
                                uint32_t *out_freq_mhz);
    /* BT Ch2: phone sent outerType=4 cmd=7 negotiation result.
     * If res->result==1, caller starts bcm0 Ch3 TCP listener and fills *out_wifi_tcp_port
     * (e.g. 7200) and returns HICAR_OK to trigger outerType=33 tag=1 peer MAC request. */
    int  (*on_data_channel_confirmed)(void *user,
                                      const hicar_nearby_data_chan_result_t *res,
                                      uint16_t *out_wifi_tcp_port);
    /* BT Ch2: phone sent outerType=33 tag=2 peer Wi-Fi MAC (lowercase aa:bb:cc:dd:ee:ff). */
    void (*on_wifi_peer_mac)(void *user, const char *peer_wifi_mac);
    /* BT Ch2: phone sent outerType=33 tag=2 "busy". */
    void (*on_wifi_peer_busy)(void *user);
    /* Wi-Fi Ch3 / BT Ch2: peer sent outerType=33 tag=5 disconnect (tag=6 ACK auto-sent). */
    void (*on_wifi_disconnect_req)(void *user);
    /* Wi-Fi Ch3: peer acknowledged our outerType=33 tag=5 with tag=6. */
    void (*on_wifi_disconnect_ack)(void *user);
    void *user;
} hicar_nearby_wireless_callbacks_t;

typedef struct hicar_nearby hicar_nearby_t;

hicar_nearby_t *hicar_nearby_create(const hicar_identity_t *id,
                                    const hicar_nearby_callbacks_t *cbs);
void hicar_nearby_destroy(hicar_nearby_t *nb);

/** Attach extended wireless callbacks (Ch2 BT + Ch3 Wi-Fi). */
void hicar_nearby_set_wireless_callbacks(hicar_nearby_t *nb,
                                         const hicar_nearby_wireless_callbacks_t *wcbs);

/** Configure link mode (USB=6, BLUETOOTH=2, WIFI=3) and initiator role. */
int  hicar_nearby_set_link_mode(hicar_nearby_t *nb, hicar_nearby_link_t link, bool initiator);
hicar_nearby_link_t hicar_nearby_get_link_mode(const hicar_nearby_t *nb);
bool hicar_nearby_is_initiator(const hicar_nearby_t *nb);

/** Pre-configure bcm0 SoftAP parameters used for Ch2 negotiation & auto Hotspot tag=3 reply. */
int  hicar_nearby_set_wifi_hotspot_params(hicar_nearby_t *nb,
                                          const hicar_nearby_wifi_conn_info_t *info,
                                          bool auto_send_wifi_link);

/** Reset per-connection protocol state (preserves listening TCP server socket & link mode). */
void hicar_nearby_reset_session(hicar_nearby_t *nb);

/** Override the 6-digit ASCII connectId for deterministic testing (default: random 100000..999999). */
int  hicar_nearby_set_connect_id(hicar_nearby_t *nb, const char connect_id[6]);

/** Trigger connection start (Wired Ch6: sends TLV 15; Wi-Fi Ch3 / BT initiator: TLV 15 + TLV 1/3/5(0)). */
int  hicar_nearby_on_connected(hicar_nearby_t *nb, const char *phone_ip);

/**
 * Start a Wireless BT RFCOMM (Ch2, 0xFE35) session over send_bytes callback.
 * - initiator == false: passive pairing/QR mode (sends TLV 15, waits for phone TLV 1/3/5).
 * - initiator == true : active reconnect mode (sends TLV 15 + plaintext TLV 1=2/3=devId/5=0).
 */
int  hicar_nearby_start_bt(hicar_nearby_t *nb, bool initiator, const char *peer_bt_mac_opt);

/**
 * Configure this instance as a Wireless Wi-Fi Ch3 TCP server (10.174.189.1:7200).
 * When a phone connects via hicar_nearby_poll() / accept(), hicar_nearby_on_connected()
 * automatically presets AUTH_DONE (if pre_authed==true) and sends TLV 15 + TLV 1/3/5(0).
 */
int  hicar_nearby_configure_wifi_server(hicar_nearby_t *nb, bool pre_authed);

/**
 * Start a Wireless Wi-Fi Ch3 session immediately (for mock stream or externally accepted socket).
 * Presets AUTH_DONE when pre_authed==true so phone Biz 20 (DMSDP) is accepted immediately.
 */
int  hicar_nearby_start_wifi(hicar_nearby_t *nb, const char *phone_ip, bool pre_authed);

/** Active BT Ch2 reconnect: send outerType=2 cmd=3(ch=2, biz=19, tag, proto=0) to open phone FE36. */
int  hicar_nearby_request_bt_auth_channel(hicar_nearby_t *nb, const char *peer_tag);

/** BT Ch2: explicitly send outerType=33 tag=1 (request phone Wi-Fi MAC) after Ch3 TCP is listening. */
int  hicar_nearby_request_wifi_peer_mac(hicar_nearby_t *nb);

/** BT Ch2: explicitly send outerType=33 tag=3 Hotspot/Direct connection string. */
int  hicar_nearby_send_wifi_hotspot_info(hicar_nearby_t *nb,
                                         const hicar_nearby_wifi_conn_info_t *info);

/** Wi-Fi Ch3: send outerType=33 tag=5 graceful disconnect request. */
int  hicar_nearby_send_wifi_disconnect(hicar_nearby_t *nb);

/**
 * Mark that BT Ch2 has handed off to Wi-Fi Ch3 so subsequent BT RFCOMM closure by the phone
 * is treated as normal (does NOT invoke on_disconnect or tear down Wi-Fi projection!).
 */
void hicar_nearby_set_wifi_handed_off(hicar_nearby_t *nb, bool handed_off);
bool hicar_nearby_is_wifi_handed_off(const hicar_nearby_t *nb);

/**
 * Notify Ch2 BT session that the underlying RFCOMM link closed.
 * Returns HICAR_OK without calling on_disconnect if wifi_handed_off==true;
 * otherwise invokes on_disconnect(HICAR_ERR_IO) and returns HICAR_ERR_IO.
 */
int  hicar_nearby_on_bt_link_closed(hicar_nearby_t *nb);

/** Feed incoming bytes from the Nearby stream; handles framing, handshake, biz 19/20, Hold & wireless ops. */
int  hicar_nearby_feed_bytes(hicar_nearby_t *nb, const uint8_t *data, size_t len);

/**
 * Notify Nearby that Business 19 (HiChain) authentication has finished.
 * If success==true and a Business 20 ("DMSDP") request was held during auth,
 * immediately invokes on_open_biz_port and sends the TLV 4 response!
 * If success==false and a Business 20 request was held, replies status=1 (deny).
 */
int  hicar_nearby_notify_auth_done(hicar_nearby_t *nb, bool success);

bool hicar_nearby_is_handshake_done(const hicar_nearby_t *nb);
bool hicar_nearby_has_held_dmsdp(const hicar_nearby_t *nb);
hicar_nearby_auth_state_t hicar_nearby_get_auth_state(const hicar_nearby_t *nb);
const char *hicar_nearby_get_phone_ip(const hicar_nearby_t *nb);
const char *hicar_nearby_get_peer_bt_mac(const hicar_nearby_t *nb);
const char *hicar_nearby_get_peer_wifi_mac(const hicar_nearby_t *nb);
uint32_t    hicar_nearby_get_negotiated_freq(const hicar_nearby_t *nb);
const char *hicar_nearby_get_connect_id(const hicar_nearby_t *nb);

/* Cross-platform TCP Server API (Winsock2 on Windows, BSD sockets on QNX/POSIX) */
int  hicar_nearby_listen(hicar_nearby_t *nb, const char *bind_ip, uint16_t port, uint16_t *out_bound_port);
int  hicar_nearby_poll(hicar_nearby_t *nb, int timeout_ms);
void hicar_nearby_close_client(hicar_nearby_t *nb);
void hicar_nearby_close_server(hicar_nearby_t *nb);
int  hicar_nearby_get_listen_fd(const hicar_nearby_t *nb);
int  hicar_nearby_get_client_fd(const hicar_nearby_t *nb);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_NEARBY_H */
