/**
 * @file hicar_usb_ncm.h
 * @brief Native Wired Huawei HiCar USB Trigger (91B carInfo) & QNX CDC-NCM Network Layer.
 *
 * Implements:
 *   - Identity derivation: deviceId = SHA-256(20B uppercase hex ASCII of model3||subModel||btMacForHash),
 *     with 02:00:00:00:00:00 fallback hashing all-zero 000000000000 while keeping 020000000000 on wire.
 *   - /mnt/persist_new/vw_hicar/identity.conf override loader (model_id, bt_mac, ncm_ip, nearby_port, tlv6_enc).
 *   - Exact 91-byte carInfo builder/parser (Vendor Control OUT 0x40/0x34/0/0xA0, u8 tag/len, 14B IPv4, u32le port).
 *   - QNX 6.6 libusbdi.so.2 hotplug listener for Huawei (0x12D1) / Honor (0x339B), strictly passive on Apple (0x05AC),
 *     never rejecting by PID, sending carInfo at most once per physical plug-in.
 *   - Dynamic QNX CDC-NCM mount (devnp-ncm.so with automatic devnp-usbnet.so iface=<I> fallback),
 *     ifconfig ncm0 <ip>/24 up, live pfctl -sr rule merge + pfctl -nf precheck + atomic pfctl -f apply
 *     (preserving all existing bcm2 SSH rules), and clean ncm0 teardown on unplug.
 *   - Stage 0 real-car diagnostic probe hicar_usb_ncm_run_probe() for `touareg_hicard --probe`.
 */
#ifndef HICAR_USB_NCM_H
#define HICAR_USB_NCM_H

#include "hicar_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * USB Trigger & CDC-NCM Wire Constants (docs/HICAR_WIRE_SPEC.md Section 1)
 * ============================================================================ */

#define HICAR_USB_REQ_TYPE_CARINFO     0x40u   /* Host->Dev | Vendor | Device */
#define HICAR_USB_REQ_CARINFO          0x34u
#define HICAR_USB_WVALUE_CARINFO       0x0000u
#define HICAR_USB_WINDEX_CARINFO       0x00A0u
#define HICAR_CARINFO_LEN              91u
#define HICAR_CARINFO_IP_LEN           14u     /* Strictly 14B ASCII IPv4, e.g. "192.168.66.150" */

#define HICAR_CDC_CLASS_COMM           0x02u
#define HICAR_CDC_SUBCLASS_NCM         0x0Du
#define HICAR_CDC_CLASS_DATA           0x0Au
#define HICAR_ADB_CLASS                0xFFu
#define HICAR_ADB_SUBCLASS             0x42u
#define HICAR_ADB_PROTOCOL             0x01u

#define HICAR_NCM_REQ_GET_NTB_PARAMS   0x80u
#define HICAR_NCM_REQ_SET_NTB_IN_SIZE  0x86u
#define HICAR_NTH16_SIG                0x484D434Eu /* "NCMH" LE */
#define HICAR_NDP16_SIG                0x304D434Eu /* "NCM0" LE */
#define HICAR_ETH_MIN_FRAME_LEN        60u

#define HICAR_USB_DEFAULT_NEARBY_PORT  HICAR_DEFAULT_NEARBY_PORT
#define HICAR_DEFAULT_IDENTITY_CONF    "/mnt/persist_new/vw_hicar/identity.conf"
#define HICAR_QNX_USB_STACK_PATH       "/dev/io-usb/io-usb"
#define HICAR_QNX_DEVNP_NCM_PATH       "/mnt/app/armle/lib/dll/devnp-ncm.so"
#define HICAR_QNX_DEVNP_USBNET_PATH    "/mnt/app/armle/lib/dll/devnp-usbnet.so"
#define HICAR_QNX_NCM_IFACE            "ncm0"
#define HICAR_QNX_NCM_SUBNET_CIDR      "192.168.66.0/24"

/* ============================================================================
 * Head-Unit Identity & 91-Byte carInfo
 * ============================================================================ */

typedef struct hicar_identity {
    uint8_t  model3[3];         /* First 3 bytes of 8-hex modelId, e.g. {0x00, 0x04, 0x0A} */
    uint8_t  sub_model;         /* Last byte of modelId, e.g. 0x04 */
    char     model_id_hex[9];   /* 8 uppercase hex chars + '\0', e.g. "00040A04" */
    uint8_t  bt_mac[6];         /* Display order; fallback {0x02,0x00,0x00,0x00,0x00,0x00} */
    char     bt_mac_str[18];    /* "AA:BB:CC:DD:EE:FF" + '\0' */
    uint8_t  device_id_bin[32]; /* SHA-256(20B uppercase hex ASCII) */
    char     device_id_hex[65]; /* 64 uppercase hex ASCII + '\0' */
    char     short_name[32];    /* UTF-8 display name, default "VW Touareg" */
    char     host_ip[16];       /* Strictly 14B ASCII IPv4 + '\0', e.g. "192.168.66.150" */
    uint32_t nearby_port;       /* Nearby TCP listening port, default 7200 (PF whitelist) */
    uint8_t  tlv6_enc;          /* Default 0 (plain Nearby control, no nearbyKeys) */
} hicar_identity_t;

/**
 * Initialize head-unit identity and derive device_id_bin[32] / device_id_hex[65].
 * - model_id_hex: 8 hex chars (NULL -> "00040A04")
 * - bt_mac: 6 bytes (NULL -> fallback 02:00:00:00:00:00)
 * - host_ip: strictly 14-char IPv4 string (NULL -> "192.168.66.150")
 * - nearby_port: TCP port (0 -> HICAR_USB_DEFAULT_NEARBY_PORT = 7200)
 */
int hicar_identity_init(hicar_identity_t *id,
                        const char *model_id_hex,
                        const uint8_t bt_mac[6],
                        const char *host_ip,
                        uint32_t nearby_port);

/** Initialize identity with Touareg CR7 defaults (00040A04, 02:00:00:00:00:00, 192.168.66.150:7200). */
int hicar_identity_init_defaults(hicar_identity_t *id);

/** Parse "AA:BB:CC:DD:EE:FF" or "AABBCCDDEEFF" into 6 bytes. */
int hicar_identity_parse_mac(const char *str, uint8_t out_mac[6]);

/**
 * Derive a fresh locally-administered unicast BT MAC (02:xx:xx:xx:xx:xx)
 * guaranteed distinct from 00:00:00:00:00:00, 02:00:00:00:00:00, and cur_mac.
 * Used by experimental Issue #3 r6 code=17 identity rotation.
 */
int hicar_identity_generate_rotated_bt_mac(const uint8_t cur_mac[6],
                                           const uint8_t rand_bytes[6],
                                           uint8_t out_mac[6]);

/**
 * Load key=value overrides from identity.conf (e.g. /mnt/persist_new/vw_hicar/identity.conf).
 * Supported keys: model_id, bt_mac, ncm_ip, nearby_port, short_name, tlv6_enc.
 * Re-derives device_id_bin/device_id_hex after applying overrides.
 * Returns HICAR_ERR_NOT_FOUND if file does not exist (caller may keep defaults).
 */
int hicar_identity_load_conf(hicar_identity_t *id, const char *conf_path);

/** Build the exact 91-byte Huawei carInfo Vendor Control payload. */
int hicar_carinfo_build(const hicar_identity_t *id, uint8_t out[HICAR_CARINFO_LEN]);

/** Parse and validate a 91-byte carInfo payload back into hicar_identity_t. */
int hicar_carinfo_parse(const uint8_t in[HICAR_CARINFO_LEN], hicar_identity_t *out);

/* ============================================================================
 * Pure USB Classification & pfctl Rule Merge Helpers (Host-Testable)
 * ============================================================================ */

/** Returns true iff vid is Huawei (0x12D1) or Honor (0x339B). Strictly false for Apple (0x05AC). */
bool hicar_usb_is_hicar_vid(uint16_t vid);

/**
 * Inspect interface class/subclass/protocol arrays for standard USB CDC-NCM (02/0D + 0A/00).
 * Optionally outputs the Comm and Data interface numbers (array indices if matched).
 */
bool hicar_usb_has_ncm_interface(const uint8_t *classes,
                                 const uint8_t *subclasses,
                                 const uint8_t *protos,
                                 size_t count,
                                 int *out_comm_idx,
                                 int *out_data_idx);

/** Returns true if any interface is ADB (0xFF / 0x42 / 0x01). */
bool hicar_usb_has_adb_interface(const uint8_t *classes,
                                 const uint8_t *subclasses,
                                 const uint8_t *protos,
                                 size_t count);

/**
 * Incrementally merge `pass in quick on <iface> inet from <subnet_cidr> to (<iface>) keep state`
 * into live `pfctl -sr` rule text without disturbing existing rules (such as bcm2 SSH rules).
 * Idempotent: if the exact pass rule is already present, returns unmodified rules.
 */
int hicar_pfctl_merge_ncm_rule(const char *current_rules,
                               const char *iface,
                               const char *subnet_cidr,
                               char *out_buf,
                               size_t out_cap);

/** Remove our HiCar NCM pass rule from pfctl rules while preserving all other rules. */
int hicar_pfctl_remove_ncm_rule(const char *current_rules,
                                const char *iface,
                                char *out_buf,
                                size_t out_cap);

/**
 * Returns true iff iface is "ncm0", nearby_port is within stock PF TCP whitelist (7200..7202),
 * AND live `pfctl -sr` confirms the stock ncm0 inbound (7200:7202) and outbound pass rules exist.
 * When true, all 6 HiCar inbound ports + outbound traffic pass natively with zero pfctl reload risk.
 */
bool hicar_pfctl_is_stock_ncm_whitelist_active(const char *live_rules,
                                               const char *iface,
                                               uint32_t nearby_port);

/**
 * Strip `queue(...)` / `queue <name>` clauses from a single PF filter rule line so a
 * queue-less fallback ruleset (`with_queues=false`) passes `pfctl -nf` cleanly on P2878.
 */
int hicar_pfctl_strip_queue_clause(const char *line, char *out_buf, size_t out_cap);

/**
 * Assemble a syntax-valid QNX/OpenBSD pf.conf ruleset preserving OEM tables, options, macros,
 * ALTQ/queues (loaded verbatim from /etc/pf.conf when with_queues=true, NEVER from `pfctl -sq`),
 * scrub, NAT/RDR, bcm2 SSH rules, and HiCar NCM pass rules. When with_queues=false, strips
 * `queue(...)` references from filter rules so `pfctl -nf` never fails with "queue does not exist".
 */
int hicar_pfctl_build_atomic_conf(const char *etc_pf_conf,
                                  const char *live_r,
                                  const char *live_n,
                                  const char *iface,
                                  const char *subnet_cidr,
                                  bool with_queues,
                                  char *out_buf,
                                  size_t out_cap);

/* ============================================================================
 * USB / CDC-NCM Runtime Manager (QNX libusbdi.so.2 + Host Net-Only Mode)
 * ============================================================================ */

typedef enum hicar_usb_ncm_state {
    HICAR_USB_NCM_IDLE = 0,
    HICAR_USB_NCM_DEVICE_SEEN,
    HICAR_USB_NCM_CARINFO_SENT,
    HICAR_USB_NCM_WAIT_REENUM,
    HICAR_USB_NCM_MOUNTED,
    HICAR_USB_NCM_READY,
    HICAR_USB_NCM_ERROR
} hicar_usb_ncm_state_t;

typedef struct hicar_usb_ncm_callbacks {
    void (*on_ncm_ready)(void *user, const char *iface_name, const char *local_ip, uint32_t nearby_port);
    void (*on_ncm_down)(void *user, const char *iface_name);
    void (*on_apple_presence)(void *user, bool present);
    void (*on_adb_warning)(void *user, uint16_t vid, uint16_t pid);
    void *user;
} hicar_usb_ncm_callbacks_t;

typedef struct hicar_usb_ncm_config {
    hicar_identity_t identity;
    const char      *usb_stack_path;     /* NULL -> "/dev/io-usb/io-usb" */
    const char      *devnp_ncm_path;     /* NULL -> "/mnt/app/armle/lib/dll/devnp-ncm.so" */
    const char      *devnp_usbnet_path;  /* NULL -> "/mnt/app/armle/lib/dll/devnp-usbnet.so" */
    const char      *ncm_iface;          /* NULL -> "ncm0" */
    const char      *identity_conf_path; /* NULL -> "/mnt/persist_new/vw_hicar/identity.conf" */
    uint32_t         carinfo_timeout_ms; /* 0 -> 1500 */
    uint32_t         carinfo_retries;    /* 0 -> 3 */
    uint32_t         reenum_timeout_ms;  /* 0 -> 15000 */
    bool             net_only;           /* true -> skip USB/mount, signal ready immediately */
} hicar_usb_ncm_config_t;

typedef struct hicar_usb_ncm_stats {
    hicar_usb_ncm_state_t state;
    uint16_t last_vid;
    uint16_t last_pid;
    uint8_t  last_busnum;
    uint8_t  last_devnum;
    uint32_t carinfo_sent_count;
    uint32_t carinfo_fail_count;
    uint32_t ncm_mount_count;
    uint32_t usbnet_fallback_count;
    uint32_t pfctl_apply_count;
    bool     ncm_up;
    bool     used_usbnet_fallback;
    bool     apple_present;
    bool     adb_detected;
} hicar_usb_ncm_stats_t;

typedef struct hicar_usb_ncm hicar_usb_ncm_t;

/** Initialize config struct with defaults and optional identity.conf overrides. */
void hicar_usb_ncm_config_init(hicar_usb_ncm_config_t *cfg);

hicar_usb_ncm_t *hicar_usb_ncm_create(const hicar_usb_ncm_config_t *cfg,
                                      const hicar_usb_ncm_callbacks_t *cbs);
void hicar_usb_ncm_destroy(hicar_usb_ncm_t *ctx);

int  hicar_usb_ncm_start(hicar_usb_ncm_t *ctx);
void hicar_usb_ncm_stop(hicar_usb_ncm_t *ctx);

bool hicar_usb_ncm_is_ready(const hicar_usb_ncm_t *ctx);
bool hicar_usb_ncm_is_apple_present(const hicar_usb_ncm_t *ctx);
void hicar_usb_ncm_get_stats(const hicar_usb_ncm_t *ctx, hicar_usb_ncm_stats_t *out);
const hicar_identity_t *hicar_usb_ncm_get_identity(const hicar_usb_ncm_t *ctx);

/** Thread-safely replace head-unit identity used for subsequent 91B carInfo sends. */
int  hicar_usb_ncm_set_identity(hicar_usb_ncm_t *ctx, const hicar_identity_t *id);

/** Cleanly tear down ncm0 (`ifconfig ncm0 down; ifconfig ncm0 destroy`). */
int  hicar_usb_ncm_teardown_iface(hicar_usb_ncm_t *ctx);

/* ============================================================================
 * Stage 0 Real-Car Probe (`touareg_hicard --probe`)
 * ============================================================================ */

typedef struct hicar_probe_result {
    bool     usb_connected;
    bool     huawei_found;
    uint16_t vid;
    uint16_t pid;
    uint8_t  busnum;
    uint8_t  devnum;
    bool     adb_detected;
    bool     carinfo_sent;
    int      carinfo_xfer_len;
    bool     ncm_enumerated;
    bool     ncm_mounted;
    bool     used_usbnet_fallback;
    bool     ip_configured;
    bool     pfctl_ok;
    bool     tcp_listening;
    bool     phone_connected;
    bool     nearby_first_pkt_ok;
    size_t   first_pkt_len;
    char     phone_ip[32];
} hicar_probe_result_t;

/**
 * Run Stage 0 real-car end-to-end USB/NCM/pfctl/TCP first-packet probe.
 * Prints detailed diagnostic report to stdout and logger.
 * Returns HICAR_OK if phone connected and sent its first Nearby TCP packet.
 */
int hicar_usb_ncm_run_probe(const hicar_usb_ncm_config_t *cfg,
                            uint32_t wait_timeout_ms,
                            hicar_probe_result_t *out_res);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_USB_NCM_H */
