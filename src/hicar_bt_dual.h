/**
 * @file hicar_bt_dual.h
 * @brief Pure C11 Dual-Mode Bluetooth Engine (BR/EDR + BLE) directly driving
 *        Realtek RTL8761B (0BDA:8771) over QNX 6.6 libusbdi.so.2 (or injectable
 *        mock HCI transport on host) for Huawei HiCar (HarmonyOS 3.0/4/5/6)
 *        plus shared local UDP :50441 ICCOA CarLink proxy.
 *
 * Capabilities:
 *   1. Native QNX 6.6 USB-HCI driver (/lib/libusbdi.so.2) with strict Realtek
 *      RTL8761B whitelist (VID=0x0BDA, PID=8771/A725/877B/B85B), hot-replug
 *      pending_reattach, and zero intrusion on Apple/Huawei/Honor/Samsung phones.
 *   2. Realtek btrtl EPATCH firmware loader (0x8761 -> 0x64CD via 0xFC20,
 *      skip on warm-boot 0x64CD, external override file -> embedded fallback).
 *   3. Classic BR/EDR lightweight stack for Huawei HiCar:
 *      - Non-discoverable Page-Scan-only by default (Write_Scan_Enable=0x02)
 *      - Pairing-free SSP Just-Works (NoInputNoOutput, AuthReq=0x00, no Link Key)
 *      - L2CAP Classic (CID 0x0001 signaling, MTU 1021, ACL PB reassembly/tx)
 *      - SDP Server (0xFE35 SCN=5 "HiCarNearby", 0xFE36 SCN=6 "HiCarAuth",
 *        128-bit & 16-bit queries, Continuation State) + SDP Client (active dial)
 *      - RFCOMM TS 07.10 (standard CRC-8 FCS, PN CL=0xF0/0xE0 credit flow control,
 *        MSC, MFS<=990B, auto credit replenishment & 16KB TX queue for 3072-bit SPEKE)
 *      - Active reverse-dial APIs: hicar_bt_dual_dial_peer() & dial_auth_channel()
 *   4. Dual-protocol BLE Peripheral + shared ICCOA UDP :50441 Hub Proxy:
 *      - HiCar 0xFDEE ADV_IND (Public MAC, Flags 02 01 02, 11B Service Data)
 *      - Joint GATT table: GAP + GATT + HiCar FE35 (2A00..2A03) + 046A/046C ("busy")
 *        + ICCOA UnionShare (2abcc850-...9100/9101/9102, Samsung no-CCCD & OV/MI CCCD)
 *      - Flat heartbeat file /tmp/touareg_bt_hub.port (updated every 2s, deleted on exit)
 *      - 1.2s time-sliced BLE advertising rotation (0xFDEE <-> 0xFCFB) when ICCOA is active
 *      - Hard RF silence protection on shutdown (Disconnect + Adv=0 + Scan=0 + HCI_Reset)
 */
#ifndef HICAR_BT_DUAL_H
#define HICAR_BT_DUAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hicar_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. USB Dongle, Realtek btrtl & HCI Protocol Constants
 * ============================================================================ */

#define HICAR_BT_USB_STACK_PATH          "/dev/io-usb/io-usb"
#define HICAR_BT_USB_VID_REALTEK         0x0BDAu
#define HICAR_BT_USB_PID_RTL8761B_8771   0x8771u
#define HICAR_BT_USB_PID_RTL8761B_A725   0xA725u
#define HICAR_BT_USB_PID_RTL8761B_877B   0x877Bu
#define HICAR_BT_USB_PID_RTL8761B_B85B   0xB85Bu

#define HICAR_BT_USB_CLASS_WIRELESS      0xE0u
#define HICAR_BT_USB_SUBCLASS_RF         0x01u
#define HICAR_BT_USB_PROTO_BT            0x01u

/* Realtek RTL8761B LMP & HCI Vendor Opcodes */
#define HICAR_RTL_MANUFACTURER_ID        0x005Du
#define HICAR_RTL_LMP_SUBVER_8761_ROM    0x8761u
#define HICAR_RTL_LMP_SUBVER_8761_PATCH  0x64CDu
#define HICAR_RTL_HCI_OP_DOWNLOAD        0xFC20u
#define HICAR_RTL_HCI_OP_READ_ROM_VER    0xFC6Du
#define HICAR_RTL_FRAG_LEN               252u
#define HICAR_RTL_EPATCH_EXT_SIG_LE32    0x77FD0451u

/* Standard HCI Command Opcodes (BR/EDR + LE) */
#define HICAR_HCI_OP_CREATE_CONN         0x0405u
#define HICAR_HCI_OP_DISCONNECT          0x0406u
#define HICAR_HCI_OP_CREATE_CONN_CANCEL  0x0408u
#define HICAR_HCI_OP_ACCEPT_CONN_REQ     0x0409u
#define HICAR_HCI_OP_REJECT_CONN_REQ     0x040Au
#define HICAR_HCI_OP_LINK_KEY_NEG_REPLY  0x040Cu
#define HICAR_HCI_OP_PIN_CODE_NEG_REPLY  0x040Eu
#define HICAR_HCI_OP_IO_CAP_REQ_REPLY    0x042Bu
#define HICAR_HCI_OP_USER_CFM_REQ_REPLY  0x042Cu

#define HICAR_HCI_OP_SET_EVENT_MASK      0x0C01u
#define HICAR_HCI_OP_RESET               0x0C03u
#define HICAR_HCI_OP_WRITE_LOCAL_NAME    0x0C13u
#define HICAR_HCI_OP_WRITE_PAGE_TIMEOUT  0x0C18u
#define HICAR_HCI_OP_WRITE_SCAN_ENABLE   0x0C1Au
#define HICAR_HCI_OP_WRITE_CLASS_OF_DEV  0x0C24u
#define HICAR_HCI_OP_WRITE_SSP_MODE      0x0C56u
#define HICAR_HCI_OP_WRITE_LE_HOST_SUPP  0x0C6Du

#define HICAR_HCI_OP_READ_LOCAL_VER      0x1001u
#define HICAR_HCI_OP_READ_BUFFER_SIZE    0x1005u
#define HICAR_HCI_OP_READ_BD_ADDR        0x1009u

#define HICAR_HCI_OP_LE_SET_EVENT_MASK   0x2001u
#define HICAR_HCI_OP_LE_READ_BUF_SIZE    0x2002u
#define HICAR_HCI_OP_LE_SET_ADV_PARAMS   0x2006u
#define HICAR_HCI_OP_LE_READ_ADV_TXPWR   0x2007u
#define HICAR_HCI_OP_LE_SET_ADV_DATA     0x2008u
#define HICAR_HCI_OP_LE_SET_SCAN_RSP     0x2009u
#define HICAR_HCI_OP_LE_SET_ADV_ENABLE   0x200Au
#define HICAR_HCI_OP_LE_WRITE_SUGG_DLEN  0x2024u

/* Standard HCI Event Codes */
#define HICAR_HCI_EVT_CONN_COMPLETE      0x03u
#define HICAR_HCI_EVT_CONN_REQUEST       0x04u
#define HICAR_HCI_EVT_DISCONN_COMPLETE   0x05u
#define HICAR_HCI_EVT_AUTH_COMPLETE      0x06u
#define HICAR_HCI_EVT_ENC_CHANGE         0x08u
#define HICAR_HCI_EVT_CMD_COMPLETE       0x0Eu
#define HICAR_HCI_EVT_CMD_STATUS         0x0Fu
#define HICAR_HCI_EVT_HARDWARE_ERROR     0x10u
#define HICAR_HCI_EVT_NUM_COMP_PKTS      0x13u
#define HICAR_HCI_EVT_PIN_CODE_REQ       0x16u
#define HICAR_HCI_EVT_LINK_KEY_REQ       0x17u
#define HICAR_HCI_EVT_LINK_KEY_NOTIF     0x18u
#define HICAR_HCI_EVT_DATA_BUF_OVERFLOW  0x1Au
#define HICAR_HCI_EVT_IO_CAP_REQ         0x31u
#define HICAR_HCI_EVT_IO_CAP_RSP         0x32u
#define HICAR_HCI_EVT_USER_CFM_REQ       0x33u
#define HICAR_HCI_EVT_SSP_COMPLETE       0x36u
#define HICAR_HCI_EVT_LE_META            0x3Eu

#define HICAR_HCI_LE_SUBEVT_CONN_COMP     0x01u
#define HICAR_HCI_LE_SUBEVT_CONN_UPDATE   0x03u
#define HICAR_HCI_LE_SUBEVT_DATA_LEN_CHG  0x07u
#define HICAR_HCI_LE_SUBEVT_ENH_CONN_COMP 0x0Au

/* Scan Enable Modes (HCI_Write_Scan_Enable 0x0C1A) */
#define HICAR_BT_SCAN_DISABLED           0x00u
#define HICAR_BT_SCAN_INQUIRY_ONLY       0x01u
#define HICAR_BT_SCAN_PAGE_ONLY          0x02u /* Default: connectable, non-discoverable */
#define HICAR_BT_SCAN_INQUIRY_AND_PAGE   0x03u

/* L2CAP Fixed CIDs & Classic PSMs */
#define HICAR_L2CAP_CID_SIGNALING        0x0001u
#define HICAR_L2CAP_CID_ATT              0x0004u
#define HICAR_L2CAP_CID_LE_SIG           0x0005u
#define HICAR_L2CAP_CID_SMP              0x0006u

#define HICAR_L2CAP_PSM_SDP              0x0001u
#define HICAR_L2CAP_PSM_RFCOMM           0x0003u
#define HICAR_L2CAP_CLASSIC_MTU          1021u
#define HICAR_RFCOMM_DEFAULT_MFS         990u

/* Huawei HiCar Service UUID16s & Local RFCOMM SCNs */
#define HICAR_BLE_ADV_UUID_HICAR         0xFDEEu
#define HICAR_BT_UUID16_HICAR_NEARBY     0xFE35u
#define HICAR_BT_UUID16_HICAR_AUTH       0xFE36u
#define HICAR_BT_UUID16_HICAR_LEGACY_SVC 0x046Au
#define HICAR_BT_UUID16_HICAR_LEGACY_CHR 0x046Cu
#define HICAR_RFCOMM_SCN_FE35            5u
#define HICAR_RFCOMM_SCN_FE36            6u

/* Shared ICCOA CarLink BLE & Local UDP Hub Constants */
#define HICAR_ICCOA_ADV_UUID             0xFCFBu
#define HICAR_ICCOA_ADV_UUID_SVC_1       0x0001u
#define HICAR_ICCOA_ADV_UUID_SVC_2       0x0002u
#define HICAR_ICCOA_WIFI_TYPE_P2P        1001
#define HICAR_ICCOA_WIFI_TYPE_SOFTAP     1002
#define HICAR_ICCOA_DEFAULT_PORT         57209u
#define HICAR_ICCOA_DEFAULT_RSSI_GATE    (-60)
#define HICAR_ICCOA_DEFAULT_PIN          "123456"
#define HICAR_ICCOA_MAX_TRUSTED_IDS      16u
#define HICAR_ICCOA_TRUSTED_ID_MAX_LEN   64u

#define HICAR_BT_HUB_DEFAULT_PORT        50441u
#define HICAR_BT_HUB_DEFAULT_PORT_FILE   "/tmp/touareg_bt_hub.port"
#define HICAR_BT_HUB_DEFAULT_HB_MS       2000u
#define HICAR_BT_ADV_ROTATION_DEFAULT_MS 2500u
#define HICAR_BT_ADV_LOCK_DEFAULT_MS     30000u
#define HICAR_BT_ICCOA_TIMEOUT_MS        15000u

/* Conservative LE ACL in-flight TX window cap:
 * RTL8761B reports le_pkts=8, while 2-frag bursts are 100% field-proven.
 * Pacing 6-frag ...9102 Notify in 2-frag steps via 0x13 avoids FIFO drops. */
#define HICAR_BLE_LE_ACL_TX_WINDOW       2u

/* ATT Opcodes */
#define HICAR_ATT_OP_ERROR_RSP           0x01u
#define HICAR_ATT_OP_EXCHANGE_MTU_REQ    0x02u
#define HICAR_ATT_OP_EXCHANGE_MTU_RSP    0x03u
#define HICAR_ATT_OP_FIND_INFO_REQ       0x04u
#define HICAR_ATT_OP_FIND_INFO_RSP       0x05u
#define HICAR_ATT_OP_FIND_BY_TYPE_REQ    0x06u
#define HICAR_ATT_OP_FIND_BY_TYPE_RSP    0x07u
#define HICAR_ATT_OP_READ_BY_TYPE_REQ    0x08u
#define HICAR_ATT_OP_READ_BY_TYPE_RSP    0x09u
#define HICAR_ATT_OP_READ_REQ            0x0Au
#define HICAR_ATT_OP_READ_RSP            0x0Bu
#define HICAR_ATT_OP_READ_BLOB_REQ       0x0Cu
#define HICAR_ATT_OP_READ_BLOB_RSP       0x0Du
#define HICAR_ATT_OP_READ_BY_GRP_REQ     0x10u
#define HICAR_ATT_OP_READ_BY_GRP_RSP     0x11u
#define HICAR_ATT_OP_WRITE_REQ           0x12u
#define HICAR_ATT_OP_WRITE_RSP           0x13u
#define HICAR_ATT_OP_PREP_WRITE_REQ      0x16u
#define HICAR_ATT_OP_PREP_WRITE_RSP      0x17u
#define HICAR_ATT_OP_EXEC_WRITE_REQ      0x18u
#define HICAR_ATT_OP_EXEC_WRITE_RSP      0x19u
#define HICAR_ATT_OP_HANDLE_VAL_NTF      0x1Bu
#define HICAR_ATT_OP_WRITE_CMD           0x52u

/* Joint GATT Attribute Handles (GAP + GATT + HiCar FE35 + HiCar 046A + ICCOA UnionShare) */
#define HICAR_GATT_HDL_GAP_SVC           0x0001u
#define HICAR_GATT_HDL_GAP_NAME_DECL     0x0002u
#define HICAR_GATT_HDL_GAP_NAME_VAL      0x0003u
#define HICAR_GATT_HDL_GAP_APPEAR_DECL   0x0004u
#define HICAR_GATT_HDL_GAP_APPEAR_VAL    0x0005u
#define HICAR_GATT_HDL_GATT_SVC          0x0006u
#define HICAR_GATT_HDL_GATT_SC_DECL      0x0007u
#define HICAR_GATT_HDL_GATT_SC_VAL       0x0008u
#define HICAR_GATT_HDL_GATT_SC_CCCD      0x0009u
#define HICAR_GATT_HDL_FE35_SVC          0x000Au
#define HICAR_GATT_HDL_FE35_2A00_DECL    0x000Bu
#define HICAR_GATT_HDL_FE35_2A00_VAL     0x000Cu
#define HICAR_GATT_HDL_FE35_2A01_DECL    0x000Du
#define HICAR_GATT_HDL_FE35_2A01_VAL     0x000Eu
#define HICAR_GATT_HDL_FE35_2A01_CCCD    0x000Fu
#define HICAR_GATT_HDL_FE35_2A02_DECL    0x0010u
#define HICAR_GATT_HDL_FE35_2A02_VAL     0x0011u
#define HICAR_GATT_HDL_FE35_2A03_DECL    0x0012u
#define HICAR_GATT_HDL_FE35_2A03_VAL     0x0013u
#define HICAR_GATT_HDL_FE35_2A03_CCCD    0x0014u
#define HICAR_GATT_HDL_046A_SVC          0x0015u
#define HICAR_GATT_HDL_046C_DECL         0x0016u
#define HICAR_GATT_HDL_046C_VAL          0x0017u /* Read returns "busy" */
#define HICAR_GATT_HDL_UNION_SVC         0x0018u
#define HICAR_GATT_HDL_UNION_RX_DECL     0x0019u
#define HICAR_GATT_HDL_UNION_RX_VAL      0x001Au /* ...9101 Client Info Write */
#define HICAR_GATT_HDL_UNION_TX_DECL     0x001Bu
#define HICAR_GATT_HDL_UNION_TX_VAL      0x001Cu /* ...9102 Server Info Notify/Read */
#define HICAR_GATT_HDL_UNION_TX_CCCD     0x001Du /* 0x2902 CCCD */

/* ============================================================================
 * 2. Enumerations & Pure Protocol Helpers
 * ============================================================================ */

typedef enum hicar_rfcomm_channel {
    HICAR_RFCOMM_FE35 = 1, /* Nearby Control Channel (UUID 0xFE35, local SCN=5) */
    HICAR_RFCOMM_FE36 = 2  /* HiChain Auth Channel   (UUID 0xFE36, local SCN=6) */
} hicar_rfcomm_channel_t;

typedef enum hicar_ble_adv_slot {
    HICAR_ADV_SLOT_NONE  = 0,
    HICAR_ADV_SLOT_HICAR = 1, /* Huawei HiCar 0xFDEE */
    HICAR_ADV_SLOT_ICCOA = 2  /* Shared ICCOA 0xFCFB */
} hicar_ble_adv_slot_t;

/* Strict Realtek RTL8761B USB dongle whitelist (NEVER touches Apple/Huawei/Honor/Samsung!). */
bool hicar_bt_usb_is_supported_dongle(uint16_t vid, uint16_t pid);

/* Matches USB Bluetooth HCI Primary Controller interface (0xE0 / 0x01 / 0x01). */
bool hicar_bt_usb_is_bt_hci_interface(uint8_t cls, uint8_t sub, uint8_t proto);

/* Parse/format canonical MSB-first MAC address ("AA:BB:CC:DD:EE:FF"). */
int  hicar_bt_parse_mac_str(const char *str, uint8_t out_msb[6]);
void hicar_bt_format_mac_msb(const uint8_t mac_msb[6], char out[18]);

/* Realtek EPATCH selection & download payload builder */
typedef struct hicar_rtl_epatch_info {
    uint32_t fw_version;
    uint16_t num_patches;
    uint16_t selected_chip_id;
    uint16_t patch_len;
    uint32_t patch_offset;
    uint8_t  project_id;
    bool     has_project_id;
} hicar_rtl_epatch_info_t;

int hicar_rtl_epatch_select_patch(const uint8_t *fw, size_t fw_len,
                                  uint8_t rom_ver,
                                  hicar_rtl_epatch_info_t *out);

int hicar_rtl_epatch_build_payload(const uint8_t *fw, size_t fw_len,
                                   uint8_t rom_ver,
                                   const uint8_t *cfg, size_t cfg_len,
                                   uint8_t **out_buf, size_t *out_len,
                                   uint32_t *out_fw_ver);

/* Huawei HiCar 0xFDEE ADV_IND builder:
 *   Flags: 02 01 02 (LE General Discoverable, BR/EDR Supported!)
 *   AD 0x16 UUID 0xFDEE (EE FD) + 11B: 01 01 01 03 <model3> 04 <sub1> 10 <seq> */
int hicar_bt_build_hicar_adv_data(const uint8_t model_id[3],
                                  uint8_t sub_model_id,
                                  uint8_t seq,
                                  uint8_t out_data[31],
                                  uint8_t *out_len);

/* Shared ICCOA proxy credentials received via local UDP :50441 */
typedef struct hicar_iccoa_proxy_creds {
    char     car_name[32];
    char     ssid[64];
    char     psk[64];
    char     bssid[24];     /* Empty or all-zero falls back to "02:00:00:00:00:00" */
    char     ip[32];        /* e.g. "10.174.189.1" */
    uint16_t port;          /* Default 57209; serialized as JSON String "57209" */
    uint16_t freq_mhz;      /* e.g. 5180 or 5745 */
    int32_t  wifi_type;     /* Default 1002 (SoftAP STA) */
    uint8_t  car_id[6];     /* MSB-first 6B ID */
    bool     has_car_id;
} hicar_iccoa_proxy_creds_t;

int hicar_bt_build_iccoa_adv_data(const uint8_t car_id_6b[6],
                                  uint8_t serial,
                                  int8_t rssi_threshold,
                                  uint8_t out_data[31],
                                  uint8_t *out_len);

int hicar_bt_build_iccoa_scan_rsp_data(const char *car_name,
                                       int8_t tx_power_dbm,
                                       uint8_t out_data[31],
                                       uint8_t *out_len);

int hicar_bt_build_iccoa_server_info_json(const hicar_iccoa_proxy_creds_t *creds,
                                          char *out_json,
                                          size_t out_cap);

/* Standard TS 07.10 RFCOMM CRC-8 FCS helpers */
uint8_t hicar_rfcomm_calc_fcs(const uint8_t *data, size_t len);
bool    hicar_rfcomm_check_fcs(const uint8_t *data, size_t len, uint8_t rx_fcs);

/* Portable QNX 6.6 <sys/usbdi.h> URB/USB status masks & Bulk OUT completion evaluator
 * (compile-time verified via _Static_assert on QNX 6.6; directly unit-tested on host). */
#define HICAR_USBD_URB_STATUS_MASK     0xFF000000u
#define HICAR_USBD_USB_STATUS_MASK     0x00FFFFFFu
#define HICAR_USBD_STATUS_INPROG       0x00000000u
#define HICAR_USBD_STATUS_CMP          0x01000000u
#define HICAR_USBD_STATUS_CMP_ERR      0x02000000u
#define HICAR_USBD_STATUS_TIMEOUT      0x04000000u
#define HICAR_USBD_STATUS_ABORTED      0x08000000u
#define HICAR_USBD_STATUS_STALL        0x00000004u
#define HICAR_USBD_STATUS_DEV_NOANSWER 0x00000005u

typedef struct hicar_bt_bulk_tx_eval {
    uint32_t urb_st;
    uint32_t usb_st;
    bool     is_ok;
    bool     is_timeout;
    bool     is_aborted;
    bool     is_noanswer;
    bool     is_stall;
    int      rc;
} hicar_bt_bulk_tx_eval_t;

bool hicar_bt_qnx_bulk_tx_need_reset_pipe(int st_rc, uint32_t status);
void hicar_bt_qnx_bulk_tx_eval(bool completed,
                               int st_rc,
                               uint32_t status,
                               uint32_t xfer_len,
                               uint32_t req_len,
                               bool attached,
                               bool guard_timed_out,
                               hicar_bt_bulk_tx_eval_t *out);

/* ============================================================================
 * 3. Injectable HCI Transport & Native QNX libusbdi.so.2 Backend
 * ============================================================================ */

#define HICAR_HCI_POLL_EVT  0x01
#define HICAR_HCI_POLL_ACL  0x02

typedef struct hicar_hci_transport_ops {
    int  (*send_cmd)(void *impl, const uint8_t *cmd, size_t len, uint32_t timeout_ms);
    int  (*recv_evt)(void *impl, uint8_t *buf, size_t cap, uint32_t timeout_ms);
    int  (*send_acl)(void *impl, const uint8_t *acl, size_t len, uint32_t timeout_ms);
    int  (*recv_acl)(void *impl, uint8_t *buf, size_t cap, uint32_t timeout_ms);
    bool (*is_ready)(void *impl);
    int  (*poll_rx)(void *impl, uint32_t timeout_ms);
    bool (*is_contended)(void *impl);
} hicar_hci_transport_ops_t;

typedef struct hicar_hci_transport {
    const hicar_hci_transport_ops_t *ops;
    void                            *impl;
} hicar_hci_transport_t;

typedef struct hicar_bt_usb hicar_bt_usb_t;

hicar_bt_usb_t       *hicar_bt_usb_create(void);
void                  hicar_bt_usb_destroy(hicar_bt_usb_t *usb);
int                   hicar_bt_usb_start(hicar_bt_usb_t *usb);
void                  hicar_bt_usb_stop(hicar_bt_usb_t *usb);
bool                  hicar_bt_usb_is_ready(const hicar_bt_usb_t *usb);
bool                  hicar_bt_usb_is_contended(const hicar_bt_usb_t *usb);
int                   hicar_bt_usb_wait_ready(hicar_bt_usb_t *usb, uint32_t timeout_ms);
hicar_hci_transport_t hicar_bt_usb_as_transport(hicar_bt_usb_t *usb);

/* ============================================================================
 * 4. Dual-Mode Bluetooth Engine Configuration, Callbacks & Stats
 * ============================================================================ */

typedef struct hicar_bt_dual_config {
    char     local_name[32];        /* BR/EDR Local Name & GAP Name, default "VW_Touareg" */
    uint32_t class_of_device;       /* Default 0x200408 */
    uint16_t page_timeout;          /* Default 0x2000 */
    uint8_t  scan_enable;           /* Default 0x02 (Page Scan only, non-discoverable) */

    uint8_t  model_id[3];           /* Default {0x00, 0x04, 0x0A} */
    uint8_t  sub_model_id;          /* Default 0x04 */
    uint8_t  hicar_adv_seq;         /* Default 0x01 */
    uint16_t adv_interval_min;      /* Default 0x0050 (50ms) */
    uint16_t adv_interval_max;      /* Default 0x0060 (60ms) */
    uint32_t adv_rotation_ms;       /* Idle HiCar<->ICCOA equal rotation period, default 2500ms */
    bool     start_hicar_adv_paused;/* Start with HiCar 0xFDEE paused */
    uint32_t cmd_timeout_ms;        /* HCI command timeout, default 2000ms */

    char     fw_override_path[256]; /* Default /mnt/app/eso/bin/apps/touareg_hicar/rtl8761b_fw.bin */
    char     cfg_override_path[256];/* Default /mnt/app/eso/bin/apps/touareg_hicar/rtl8761b_config.bin */

    /* Shared ICCOA UDP Proxy Hub */
    bool     enable_iccoa_hub;      /* Default true */
    uint16_t hub_udp_port;          /* Default 50441 (0 = OS ephemeral for tests) */
    char     hub_port_file[256];    /* Default /tmp/touareg_bt_hub.port */
    uint32_t hub_hb_interval_ms;    /* Default 2000ms */
    uint32_t iccoa_sync_timeout_ms; /* Default 15000ms */

    /* v2.0.8 Smart protocol lock duration when phone activity is detected (0 -> 30000ms) */
    uint32_t adv_lock_ms;
} hicar_bt_dual_config_t;

void hicar_bt_dual_config_init_defaults(hicar_bt_dual_config_t *cfg);

typedef void (*hicar_bt_rfcomm_conn_cb_t)(void *user,
                                          hicar_rfcomm_channel_t ch,
                                          bool initiator,
                                          const uint8_t peer_mac_msb[6]);

typedef void (*hicar_bt_rfcomm_data_cb_t)(void *user,
                                          hicar_rfcomm_channel_t ch,
                                          const uint8_t *data,
                                          size_t len);

typedef void (*hicar_bt_rfcomm_disc_cb_t)(void *user,
                                          hicar_rfcomm_channel_t ch,
                                          uint8_t reason);

typedef void (*hicar_bt_dial_fail_cb_t)(void *user,
                                        hicar_rfcomm_channel_t ch,
                                        int err);

typedef void (*hicar_bt_br_conn_cb_t)(void *user,
                                      uint16_t conn_handle,
                                      const uint8_t peer_mac_msb[6]);

typedef void (*hicar_bt_br_disc_cb_t)(void *user,
                                      uint16_t conn_handle,
                                      uint8_t reason);

typedef void (*hicar_bt_ble_conn_cb_t)(void *user,
                                       uint16_t conn_handle,
                                       uint8_t peer_addr_type,
                                       const uint8_t peer_addr_lsb[6]);

typedef void (*hicar_bt_ble_disc_cb_t)(void *user,
                                       uint16_t conn_handle,
                                       uint8_t reason);

typedef void (*hicar_bt_iccoa_client_cb_t)(void *user,
                                           const char *pin,
                                           const char *peer_bt_mac,
                                           const char *client_json,
                                           size_t json_len);

typedef struct hicar_bt_dual_callbacks {
    hicar_bt_rfcomm_conn_cb_t  on_rfcomm_connected;
    hicar_bt_rfcomm_data_cb_t  on_rfcomm_data;
    hicar_bt_rfcomm_disc_cb_t  on_rfcomm_disconnected;
    hicar_bt_dial_fail_cb_t    on_dial_failed;
    hicar_bt_br_conn_cb_t      on_br_connected;
    hicar_bt_br_disc_cb_t      on_br_disconnected;
    hicar_bt_ble_conn_cb_t     on_ble_connected;
    hicar_bt_ble_disc_cb_t     on_ble_disconnected;
    hicar_bt_iccoa_client_cb_t on_iccoa_client_info;
    void                      *user;
} hicar_bt_dual_callbacks_t;

typedef struct hicar_bt_dual_stats {
    bool     initialized;
    bool     fw_patched_this_boot;
    bool     fw_used_external_file;
    uint16_t manufacturer;
    uint16_t lmp_subver_initial;
    uint16_t lmp_subver_active;
    uint8_t  rom_version;
    uint32_t fw_frags_sent;
    uint8_t  bd_addr_lsb[6];
    uint16_t br_acl_mtu;
    uint16_t le_acl_mtu;
    uint16_t br_acl_max_pkts;
    uint16_t le_acl_max_pkts;
    uint16_t le_acl_tx_window;
    uint16_t le_acl_inflight;
    uint8_t  scan_enable;

    /* BLE Advertising & Hub State */
    bool                 adv_enabled;
    bool                 hicar_adv_paused;
    hicar_ble_adv_slot_t active_adv_slot;
    uint8_t              hicar_adv_seq;
    uint8_t              iccoa_adv_serial;
    int8_t               adv_tx_power_dbm;
    uint64_t             adv_rotations;

    bool                 iccoa_registered;
    bool                 iccoa_paused;
    uint16_t             hub_udp_bound_port;
    uint16_t             iccoa_reply_port;
    uint64_t             iccoa_syncs_rx;
    uint64_t             iccoa_client_forwards_tx;
    uint64_t             iccoa_pin_rejects;
    uint32_t             iccoa_trusted_id_count;
    uint64_t             iccoa_trusted_reconnects;

    /* Active Connections */
    bool     ble_connected;
    uint16_t ble_conn_handle;
    uint16_t ble_att_mtu;
    bool     br_connected;
    uint16_t br_conn_handle;
    uint8_t  br_peer_mac_msb[6];
    bool     rfcomm_fe35_open;
    bool     rfcomm_fe36_open;

    /* Counters */
    uint64_t hci_cmds_sent;
    uint64_t hci_evts_rx;
    uint64_t acl_pkts_rx;
    uint64_t acl_pkts_tx;
    uint64_t sdp_reqs_rx;
    uint64_t sdp_client_queries;
    uint64_t rfcomm_tx_bytes;
    uint64_t rfcomm_rx_bytes;
    uint64_t rfcomm_credits_replenished;
    uint64_t att_reqs_rx;
    uint64_t le_num_comp_evts_rx;
    uint64_t le_acl_pkts_completed;
    uint64_t le_acl_fc_waits;
    uint64_t hci_data_buf_overflows;
    uint64_t ble_dle_evts_rx;
    uint64_t ble_conn_update_evts_rx;
    uint64_t union_ntf_acked;
    bool     union_ntf_pending_ack;
    hicar_ble_adv_slot_t adv_lock_slot;
    uint64_t adv_lock_events;
    uint64_t br_fail_recoveries;
} hicar_bt_dual_stats_t;

typedef struct hicar_bt_dual hicar_bt_dual_t;

/* ============================================================================
 * 5. Dual-Mode Bluetooth Engine Public API
 * ============================================================================ */

hicar_bt_dual_t *hicar_bt_dual_create(hicar_hci_transport_t transport,
                                      const hicar_bt_dual_config_t *cfg,
                                      const hicar_bt_dual_callbacks_t *cbs);
void             hicar_bt_dual_destroy(hicar_bt_dual_t *ctx);

/* Synchronous controller bring-up:
 *   HCI_Reset -> Read_Local_Version -> (if 0x8761: btrtl EPATCH 0xFC20 -> verify)
 *   -> Read_BD_ADDR -> Event masks -> BR/EDR setup (Name, CoD 0x200408, SSP=1,
 *      PageTimeout=0x2000, ScanEnable=0x02) -> Read buffer sizes -> Start Hub UDP
 *      + /tmp/touareg_bt_hub.port -> Program & enable BLE Advertising. */
int  hicar_bt_dual_init(hicar_bt_dual_t *ctx);

/* Drive one iteration: deferred HCI events, transport HCI EVT/ACL, local UDP :50441
 * ICCOA proxy messages, 2s hub heartbeat refresh, and 1.2s BLE advertising rotation.
 * Returns: 1 = processed HCI/UDP work, 0 = idle/timeout, <0 = transport error/unplugged. */
int  hicar_bt_dual_poll_once(hicar_bt_dual_t *ctx, uint32_t timeout_ms);

/* Background worker thread (auto-initializes on dongle attach & auto-recovers on replug). */
int  hicar_bt_dual_start(hicar_bt_dual_t *ctx);
void hicar_bt_dual_stop(hicar_bt_dual_t *ctx);

/* Pause or resume Huawei HiCar 0xFDEE BLE advertising (yield to CarPlay / active session).
 * Immediately switches to ICCOA 0xFCFB if ICCOA is active, or emits LE_Set_Adv_Enable(0). */
int  hicar_bt_dual_set_hicar_adv_paused(hicar_bt_dual_t *ctx, bool paused);

/* v2.0.8: Lock BLE advertising to a specific protocol slot (HICAR or ICCOA) for `duration_ms`
 * (0 -> default 30000ms) so switching pauses whenever phone activity is detected.
 * Pass HICAR_ADV_SLOT_NONE to immediately unlock and resume idle equal rotation. */
int  hicar_bt_dual_lock_adv_slot(hicar_bt_dual_t *ctx,
                                 hicar_ble_adv_slot_t slot,
                                 uint32_t duration_ms);

/* Increment HiCar 0xFDEE <seq> byte and refresh ADV payload immediately if active. */
int  hicar_bt_dual_bump_hicar_adv_seq(hicar_bt_dual_t *ctx);

/* Adjust BR/EDR Scan Enable at runtime (e.g. 0x02 Page-only default, 0x03 temporary pairing, 0x00 off). */
int  hicar_bt_dual_set_scan_enable(hicar_bt_dual_t *ctx, uint8_t scan_enable);

/* Active reverse-dial to a trusted phone's BR/EDR MAC (MSB-first 6B or "AA:BB:CC:DD:EE:FF"):
 *   HCI_Create_Connection -> SDP Client query 0xFE35 -> RFCOMM Client connect ->
 *   triggers on_rfcomm_connected(HICAR_RFCOMM_FE35, initiator=true). */
int  hicar_bt_dual_dial_peer(hicar_bt_dual_t *ctx, const uint8_t peer_br_mac_msb[6]);
int  hicar_bt_dual_dial_peer_str(hicar_bt_dual_t *ctx, const char *peer_mac_str);

/* Open HiChain auth RFCOMM channel (0xFE36) on the active BR/EDR connection:
 *   If remote_scn in 1..30 (from Nearby cmd=4): connects directly to that RFCOMM SCN.
 *   If remote_scn == 0: queries phone's SDP for 0xFE36 first, then connects RFCOMM.
 *   Triggers on_rfcomm_connected(HICAR_RFCOMM_FE36, initiator=true). */
int  hicar_bt_dual_dial_auth_channel(hicar_bt_dual_t *ctx, uint8_t remote_scn);

/* Send raw bytes over an open RFCOMM channel (FE35 or FE36).
 * Automatically segments to <= MFS and buffers into TX queue when waiting for RFCOMM credits. */
int  hicar_bt_dual_rfcomm_send(hicar_bt_dual_t *ctx,
                               hicar_rfcomm_channel_t ch,
                               const uint8_t *data,
                               size_t len);

/* Close an individual RFCOMM channel (sends TS 07.10 DISC) or disconnect the BR/EDR ACL link. */
int  hicar_bt_dual_rfcomm_close(hicar_bt_dual_t *ctx, hicar_rfcomm_channel_t ch);
int  hicar_bt_dual_disconnect_br(hicar_bt_dual_t *ctx);

/* Hard RF-silence shutdown:
 *   stops worker -> disconnects BR/EDR & BLE -> LE_Set_Adv_Enable(0) ->
 *   Write_Scan_Enable(0x00) -> HCI_Reset(0x0C03) -> deletes /tmp/touareg_bt_hub.port. */
int  hicar_bt_dual_shutdown(hicar_bt_dual_t *ctx);

/* Diagnostics & BD_ADDR query (out_str formatted uppercase "XX:XX:XX:XX:XX:XX"). */
void hicar_bt_dual_get_stats(const hicar_bt_dual_t *ctx, hicar_bt_dual_stats_t *out);
bool hicar_bt_dual_get_bd_addr(const hicar_bt_dual_t *ctx,
                               uint8_t out_bd_addr_lsb[6],
                               char out_str[18]);

#ifdef __cplusplus
}
#endif

#endif /* HICAR_BT_DUAL_H */
