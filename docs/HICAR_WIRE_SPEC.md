# 华为有线 HiCar 字节级线协议规范（Touareg CR7 / Pure C11 移植版）

> **适用目标**：大众途锐 CR7（MH2p / CN P2878 / QNX 6.6 ARMv7 softfp）纯 C11、零闭源 `.so` 原生有线华为 HiCar 协议栈。  
> **兼容基线**：HarmonyOS 3.0 / 4.x、HarmonyOS NEXT 5.0.0.126 SP8+ / 6.0（含 Mate 80 Pro Max 实车验证路径）。  
> **规范依据**：本规范所有字节偏移、魔数、TLV 标签、多项式、JSON 键名、密码原语与测试向量均逐行核实自只读参考源码 `OpenHC`（`core:common`、`core:nearby`、`core:auth`、`core:dmsdp`、`core:hisight`、`core:session`、`platform:usb`、`platform:net`）与 `HiPlay`（含实车排障记录 `HICAR_WIRED.md`、`HICAR_AUDIO.md`、`HICAR_MIC_RESEARCH.md`、`HICAR_KEYS.md`、`HICAR_MIGRATION.md`），无任何猜测或臆造字段。

---

## 0. 端到端架构、端口拓扑与途锐 CR7 集成基线

### 0.1 有线 HiCar 完整建链与媒体时序

有线 HiCar **不是**一套独立于无线的应用层协议，而是用 **USB Vendor Control 触发 + USB CDC-NCM 虚拟以太网** 替代了无线版的 BLE 广播 + RFCOMM + Wi-Fi P2P。一旦 NCM 网卡建通且 ARP 应答成功，TCP 及其上层协议（Nearby → HiChain → DMSDP → HiSight）与无线版共享同一套字节规范。

```mermaid
sequenceDiagram
    participant HU as 车机 (192.168.66.150, QNX C11)
    participant PH as 手机 (HarmonyOS / Mate 80 Pro Max)

    Note over HU,PH: 阶段 1：USB 触发与 CDC-NCM 建网
    HU->>PH: USB Control OUT (0x40, 0x34, wValue=0, wIndex=0xA0, 91B carInfo)
    Note over PH: 手机断开重枚举 (1~4s) 为标准 CDC-NCM (02/0D + 0A/00)
    HU->>PH: GET_NTB_PARAMETERS / SET_NTB_INPUT_SIZE / SetInterface(Alt1)
    Note over HU: 本地先 bind+listen Nearby TCP(40001)，再启动 NTB16 收发
    PH->>HU: ARP Request (Who has 192.168.66.150?)
    HU->>PH: ARP Reply (60B 零补齐, MAC 02:4F:48:43:00:01)

    Note over HU,PH: 阶段 2：Nearby TCP 控制通道 (通道 6)
    PH->>HU: TCP Connect → 192.168.66.150:40001
    HU->>PH: 0x7F 明文帧 outerType=0 TLV 15 (6位 ASCII connectId)
    PH->>HU: 0x7F 明文帧 outerType=0 (TLV 1=5, TLV 3, TLV 5=2, TLV 7, TLV 16/18)
    HU->>PH: 0x7F 明文帧 outerType=0 (TLV 2=2, TLV 4=64B deviceId, TLV 6=0 关加密)
    PH->>HU: 0x7F outerType=4 TLV 3 (请求建 Socket: businessId=19, tag="hicarAuth")
    HU->>PH: 0x7F outerType=4 TLV 4 (status=0, port=40002, TCP)

    Note over HU,PH: 阶段 3：HiChain 认证通道 (业务 19, 独立 TCP 裸 JSON 流)
    PH->>HU: TCP Connect → 192.168.66.150:40002
    PH->>HU: oper_type=1 设备握手 (deviceId, has_pin, usb_connection)
    HU->>PH: oper_type=1 应答 (有线且 has_pin=true 时外层附 pin_code)
    PH<<->>HU: oper_type=3 (首次绑定: PAKE 1/8001/2/8002 + Exchange 3/8003; 重连: STS 11/8011/12/8012)
    Note over HU,PH: 双方导出 16B sessionKey (AES-128-CTR)

    Note over HU,PH: 阶段 4：DMSDP 通道 (业务 20, 若在认证中到达须扣住待 sessionKey 就绪回复)
    PH->>HU: 0x7F outerType=4 TLV 3 (businessId=20, tag="DMSDP")
    HU->>PH: 0x7F outerType=4 TLV 4 (status=0, port=40003, TCP)
    PH->>HU: TCP Connect → 192.168.66.150:40003 (0x7F module=1 16B全0)
    HU->>PH: 0x7F module=1 (0x00 || BE16(ctrlPort=40004) || 13×0x00)
    PH->>HU: TCP Connect → 192.168.66.150:40004 (DMSDP 控制通道)
    HU->>PH: 明文 OPTIONS * DMSDP/1.0 (CryptoAlg: aes128-ctr)
    PH->>HU: 明文 SET_PARAMETER (CryptoSwitch: 222)
    HU->>PH: 明文 200 OK → 双向切换 0xAB + IV16 + AES-128-CTR
    PH<<->>HU: $ 记录: DeviceInfo(101) / ServiceReq(104)→display1,speaker1,mic1(102) / AudioFocus
    PH->>HU: $ 记录 module=5 cmd=101: 通告手机 HiSight RTSP 端口 (rtspPort)

    Note over HU,PH: 阶段 5：HiSight 视频与 UIBC 反控 (三条全由车机主动 TCP 连接手机!)
    HU->>PH: TCP Connect → phoneIp:rtspPort (明文 ANNOUNCE → 200 OK → 切 AES-128-CTR)
    PH<<->>HU: OPTIONS / GET_PARAMETER(能力) / SET_PARAMETER(触发 SETUP) / SETUP→200(server_port, remotectl_port)
    HU->>PH: TCP Connect → phoneIp:videoPort (先连视频)
    HU->>PH: TCP Connect → phoneIp:remotectlPort (再连 UIBC)
    HU->>PH: RTSP PLAY (client_port=-1)
    PH-->>HU: Video TCP: BE32(rtpLen) || RTP(PT=96) || 明文PES || IV16 || AES-128-CTR(H.264)
    HU-->>PH: UIBC TCP: 0x00 | cat | BE16(len) | IV16 || AES-128-CTR(FF×6 || touch/key)
```

### 0.2 全部传输连接方向与端口分配总表

> [!IMPORTANT]
> 下游 C11 网络层必须严格区分 **Server（车机监听、手机接入）** 与 **Client（车机主动连接手机 IP）**，方向搞反将导致静默超时。

| 序号 | 通道名称 | 协议 | 连接方向 | 端口来源 | 加密方式 |
|---|---|---|---|---|---|
| 1 | Nearby 控制通道（通道 6） | TCP | **手机 → 车机** | 车机 `carInfo` `tag=0x07`（示例 `40001`） | 明文（握手回 `TLV 6 = 0` 关闭外层加密） |
| 2 | 业务 19（`hicarAuth`） | TCP | **手机 → 车机** | 车机动态监听并经 Nearby `TLV 4` 返回 | 裸 UTF-8 JSON 流（HiChain 内层 GCM） |
| 3 | 业务 20 入口（`DMSDP`） | TCP | **手机 → 车机** | 车机动态监听并经 Nearby `TLV 4` 返回 | 明文 `0x7F`（仅一问一答后即可关闭或闲置） |
| 4 | DMSDP 控制通道 | TCP | **手机 → 车机** | 车机动态监听并经业务 20 首包 `BE16(ctrlPort)` 返回 | 明文至 `SET_PARAMETER 200 OK` 后切 `0xAB` AES-128-CTR |
| 5 | DMSDP UDP 保活（可选） | UDP | **双向** | 手机 `SET_PARAMETER` 的 `UdpKAport` | `0xAB` + `BE16(32)` + `IV16` + AES-128-CTR(16B) |
| 6 | `speaker1` 下行音频通道 | TCP 优先 / UDP | **手机 → 车机**（TCP 时手机主动连车机；UDP 时手机发往车机端口） | 车机在 `SETUP` `Transport: client_port=P--1` 声明 | `0xAB` + `BE16(len)` + `IV16` + AES-128-CTR(RTP) |
| 7 | `mic1` 上行音频通道 | TCP | **手机 → 车机** | 车机在 `SETUP 200 OK` `server_port=S--1` 声明 | `0xAB` + `BE16(len)` + `IV16` + AES-128-CTR(RTP) |
| 8 | HiSight RTSP 控制通道 | TCP | **车机 → 手机** | DMSDP `module=5, type=-1, cmd=101` | 明文至回复手机 `ANNOUNCE 200 OK` 后切 `BE32` + `IV16` + AES-128-CTR |
| 9 | HiSight 视频流通道 | TCP | **车机 → 手机** | HiSight `SETUP 200 OK` 的 `server_port=` | `BE32(rtpLen)` + 明文 RTP/PES + `IV16` + AES-128-CTR(H.264) |
| 10 | HiSight UIBC 反控通道 | TCP | **车机 → 手机** | HiSight `SETUP 200 OK` 的 `remotectl_port=` | `0x00\|cat\|BE16(len)` + `IV16` + AES-128-CTR(`FF×6 \|\| body`) |

### 0.3 途锐 CR7（MH2p / CN P2878）固化协议参数

| 参数项 | 固化取值 | 说明与依据 |
|---|---|---|
| 车型码 `modelId` + `subModelId` | `00040A04`（3B `00 04 0A` + 1B `04`） | 华为公版车机模型 ID；在 `carInfo`、`oper_type=1` `CAR_MODE_ID`、DMSDP `101` `properties["2003"]` 三处保持一致 |
| 车机固定 IPv4 | `192.168.66.150`（子网 `/24`） | **严格 14 字节 ASCII**（`192.168.66.150` 恰好 14 字符，满足 `carInfo` `tag=0x06, len=14` 约束） |
| Nearby 监听端口 | `40001`（或任意固定端口如 `4005`） | 写入 `carInfo` `tag=0x07`（`u32le`），须在放通 NCM/ARP 前完成 `bind+listen` |
| 虚拟以太网 MAC | `02:4F:48:43:00:01`（本地单播） | `bit0=0`（单播）、`bit1=1`（LAA），用于 NCM 以太网帧与 ARP 应答 |
| 声明分辨率与帧率 | `1664 × 736 @ 60 fps` | 16 对齐（`1664=104×16, 736=46×16`），适配途锐宽屏视口，避免编码器二次补边 |
| 声明 DPI 与逻辑密度 | `dpi = 260`，`density(4001) = 1.625`（`260 / 160.0`） | 逻辑宽度 `1664 / (260/160) = 1024.0 vp > 840 vp`，精准命中 HarmonyOS `lg` 宽屏卡片布局 |
| 视频编码器锁定 | `codecs = 1`（`1014: 1`） | 仅声明 H.264（AVC），匹配 QNX 硬件解码器能力 |
| 车机蓝牙 MAC（Identity 派生） | 读取实车 BT MAC；无则用固定本机 MAC 或 `02:00:00:00:00:00` | 一经首次配对落盘后不可变动，否则手机 STS 重连必报 `errorCode=17` |

---

## 1. USB 触发与 CDC-NCM 网络

### 1.1 USB VID 白名单与 PID 策略

依据 `OpenHC` (`HuaweiPhone.kt`) 与 `HiPlay` (`HiCarWiredLink.kt`) 源码：

| 字段 | 精确值 | 说明 |
|---|---|---|
| **华为 VID** | `0x12D1` | 华为品牌手机 |
| **荣耀 VID** | `0x339B` | 荣耀品牌手机 |
| 普通态实测 PID（参考） | `0x107D`, `0x107E`, `0x107F` | 典型接口：`06/01/01`（PTP/MTP）+ `08/06/50`（Mass Storage） |
| USB 调试态实测 PID（参考） | `0x5000`（含接口 `FF/42/01` ADB） | 手机开启 USB 调试时通常忽略 `carInfo` 切换请求 |

> [!WARNING]
> **实车策略（HiPlay 实测结论）**：**严禁仅凭 PID 白名单拒发 `carInfo`**！只要接入设备的 VID ∈ `{0x12D1, 0x339B}` 且当前尚未枚举出 CDC-NCM 接口（见 §1.4），就应发送 `carInfo` 并将 VID/PID/接口列表与返回值写入日志（若检测到 `FF/42/01` ADB 接口可在 UI 提示用户关闭 USB 调试，但仍尝试发送）。

### 1.2 Vendor Control 触发请求参数

通过 USB 默认控制管道（Endpoint 0）发送：

| USB Setup 字段 | 十六进制值 | 含义 |
|---|---|---|
| `bmRequestType` | `0x40` | `Dir=Host-to-Device(0) \| Type=Vendor(2<<5) \| Recipient=Device(0)` |
| `bRequest` | `0x34` | 华为有线 HiCar 触发请求码 |
| `wValue` | `0x0000` | 固定为 0 |
| `wIndex` | `0x00A0` | 固定为 `0x00A0`（160） |
| `wLength` | `0x005B` (`91`) | 固定 91 字节 `carInfo` 载荷 |

**时序与重发规则（铁律）**：
1. 单次控制传输超时设为 `1000..2000 ms`；返回值**必须严格等于 `91`** 才算手机接受。
2. 若控制传输失败（如刚插入未就绪），最多重试 **3 次**，间隔 **300 ms**。
3. **单次物理插拔只允许成功发送一次 `carInfo`**！手机切入 NCM 后若再对同一物理插拔重复发 `carInfo`，手机会全部忽略。
4. 发送返回 `91` 后**立即关闭 USB 设备句柄**，等待手机断开并重新枚举为 CDC-NCM（实测耗时 1~4 秒，等待超时建议设 15 秒）。
5. 切入 NCM 后，若约 **19 秒**内无 TCP 控制连接接入，手机会自动退回普通模式（实测行为）。

### 1.3 91 字节 `carInfo` 逐字节布局

依据 `OpenHC` (`CarInfo.kt`) 与 `HiPlay` (`HiCarCarInfo.kt`)，**多字节整数字段全部使用小端序（Little-Endian）**，**6 个 TLV 均采用 1 字节 `tag` + 1 字节 `len`（不是 EA 编码！）**：

| 字节偏移 | 长度 | 类型 / 字节序 | 字段名 | 精确值 / 编码规则 |
|---|---|---|---|---|
| `0..7` | 8B | ASCII | `magic` | 固定 `"hwnearby"` = `68 77 6E 65 61 72 62 79` |
| `8..9` | 2B | `uint16_le` | `totalLen` | 固定 `91` = `5B 00` |
| `10..11` | 2B | `uint16_le` | `hdr_ver` | 固定 `0x0001` = `01 00` |
| `12..13` | 2B | `uint16_le` | `hdr_flag` | 固定 `0x0100` = `00 01` |
| `14..15` | 2B | `uint16_le` | `hdr_type` | 固定 `0x0001` = `01 00` |
| `16..18` | 3B | Raw bytes | `hdr_tail` | 固定 `00 01 01`（注：`10..18` 9B 整体恒为 `01 00 00 01 01 00 00 01 01`） |
| `19` | 1B | `uint8` | `tlv1.tag` | `0x01`（Model ID 主体） |
| `20` | 1B | `uint8` | `tlv1.len` | `0x03`（3B） |
| `21..23` | 3B | Raw bytes | `modelId[3]` | 8 位十六进制机型码的前 3 字节；`00040A04` → `00 04 0A` |
| `24` | 1B | `uint8` | `tlv2.tag` | `0x02`（Sub-Model ID） |
| `25` | 1B | `uint8` | `tlv2.len` | `0x01`（1B） |
| `26` | 1B | `uint8` | `subModelId` | 机型码末字节；`00040A04` → `04` |
| `27` | 1B | `uint8` | `tlv3.tag` | `0x03`（Device ID 摘要） |
| `28` | 1B | `uint8` | `tlv3.len` | `0x20`（32B） |
| `29..60` | 32B | Raw bytes | `deviceId[32]` | SHA-256 原始 32 字节摘要（派生公式见 §1.3.1） |
| `61` | 1B | `uint8` | `tlv4.tag` | `0x04`（车机蓝牙 MAC） |
| `62` | 1B | `uint8` | `tlv4.len` | `0x06`（6B） |
| `63..68` | 6B | Raw bytes | `btMac[6]` | 书写顺序（如 `02:4F:48:43:00:01` → `02 4F 48 43 00 01`）；无蓝牙填 `02 00 00 00 00 00` |
| `69` | 1B | `uint8` | `tlv5.tag` | `0x06`（跳过 0x05！车机 IPv4 字符串） |
| `70` | 1B | `uint8` | `tlv5.len` | `0x0E`（严格 14B） |
| `71..84` | 14B | ASCII | `hostIp[14]` | **必须正好 14 字节规范点分十进制 IPv4，无 NUL 终止符、无空格补齐**（例如 `"192.168.66.150"` = `31 39 32 2E 31 36 38 2E 36 36 2E 31 35 30`；`192.168.66.1` 为 12B 非法，须选 100~254 末段！） |
| `85` | 1B | `uint8` | `tlv6.tag` | `0x07`（Nearby TCP 端口） |
| `86` | 1B | `uint8` | `tlv6.len` | `0x04`（4B） |
| `87..90` | 4B | `uint32_le` | `port` | 小端 32 位端口号（如 `40001` = `0x00009C41` → `41 9C 00 00`；`4005` = `0x00000FA5` → `A5 0F 00 00`） |

#### 1.3.1 `deviceId` 精确派生算法与测试向量

> [!CAUTION]
> **高频致命坑**：`deviceId` **不是**对 `modelId(3) || subModelId(1) || btMac(6)` 共 10 字节原始二进制做 SHA-256，而是**先把这 10 字节格式化为 20 字符大写十六进制 ASCII 字符串，再对这 20 字节 ASCII 做 SHA-256**！  
> 另外，当 `btMac` 缺失或等于退化占位地址 `02:00:00:00:00:00` 时：参与 SHA-256 计算的 `btMacForHash` 替换为 **6 字节全零**（`"000000000000"`），但线上 `carInfo` 的 `tag=0x04` 仍填 `02 00 00 00 00 00`。

```c
// 伪代码（精确字节行为）
uint8_t bt_for_hash[6];
static const uint8_t FALLBACK_BT[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
if (memcmp(bt_mac, FALLBACK_BT, 6) == 0) {
    memset(bt_for_hash, 0, 6);
} else {
    memcpy(bt_for_hash, bt_mac, 6);
}
char ascii_in[21];
snprintf(ascii_in, sizeof(ascii_in),
         "%02X%02X%02X%02X%02X%02X%02X%02X%02X%02X",
         model3[0], model3[1], model3[2], sub_model,
         bt_for_hash[0], bt_for_hash[1], bt_for_hash[2],
         bt_for_hash[3], bt_for_hash[4], bt_for_hash[5]);
// 对 ascii_in[0..19] 共 20 字节做 SHA-256 -> device_id_raw[32]
// 线上 carInfo TLV 0x03 填 device_id_raw[32] (32B 原始字节)
// 后续 Nearby TLV 4 / HiChain selfId / DMSDP deviceId 均使用 64 字节大写 Hex ASCII 字符串!
```

**已交叉验证的 3 组完整测试向量**：

1. **OpenHC 官方单测向量 1**（`CarInfoTest.kt` / `TestSupport.kt:CAR_INFO_1`）：
   - 输入：`modelId=ABCDEF`, `subModelId=01`, `btMac=02:11:22:33:44:55`, `ip="192.168.66.150"`, `port=40001`
   - 20B ASCII 输入：`"ABCDEF01021122334455"`
   - `deviceId` (32B / 64 Hex)：`CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F`
   - 完整 91 字节 `carInfo`（182 Hex）：
     ```text
     68776E65617262795B000100000101000001010103ABCDEF0201010320CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F0406021122334455060E3139322E3136382E36362E3135300704419C0000
     ```
2. **途锐 CR7 示例向量（正常蓝牙 MAC）**：
   - 输入：`modelId=00040A`, `subModelId=04`, `btMac=02:4F:48:43:00:01`, `ip="192.168.66.150"`, `port=40001`
   - 20B ASCII 输入：`"00040A04024F48430001"`
   - `deviceId` (32B / 64 Hex)：`2BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D`
   - 完整 91 字节 `carInfo`（182 Hex）：
     ```text
     68776E65617262795B00010000010100000101010300040A02010403202BEF9CC1A5BC5B65284A8BB898321FD2EB6E61F01F8B45F8B15D335D3AA61C1D0406024F48430001060E3139322E3136382E36362E3135300704419C0000
     ```
3. **途锐 CR7 示例向量（无蓝牙退化 `02:00:00:00:00:00`）**：
   - 输入：`modelId=00040A`, `subModelId=04`, `btMac=02:00:00:00:00:00`, `ip="192.168.66.150"`, `port=40001`
   - 20B ASCII 输入（注意后 12 位为全零！）：`"00040A04000000000000"`
   - `deviceId` (32B / 64 Hex)：`A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D4650`
   - 完整 91 字节 `carInfo`（182 Hex，注意 `TLV 0x04` 仍为 `020000000000`）：
     ```text
     68776E65617262795B00010000010100000101010300040A0201040320A3AC2DA015FB8C31670EE87B1A6F71B80CAB5A5C85D8D876599D1529B20D46500406020000000000060E3139322E3136382E36362E3135300704419C0000
     ```

### 1.4 CDC-NCM 接口特征、控制请求与 NTB16 封装

手机接受 `carInfo` 重枚举后暴露**标准 USB CDC-NCM**（USB-IF NCM 1.0），而**不是**华为私有的 `FF/02/{16,46,76}`（因此内核若仅有 `huawei_cdc_ncm` 将不会自动绑定，QNX 需使用 `devnp-ncm.so` 或通过 `libusbdi` 自行驱动用户态 NCM + TUN/TAP）：

| 接口角色 | `bInterfaceClass` | `bInterfaceSubClass` | `bInterfaceProtocol` | 端点与 Alternate Setting |
|---|---|---|---|---|
| **控制接口（Comm）** | `0x02`（CDC） | `0x0D`（NCM） | `0x00` | 1 个 Interrupt IN 端点（用于 `NETWORK_CONNECTION` / `CONNECTION_SPEED_CHANGE` 通知） |
| **数据接口（Data）** | `0x0A`（CDC Data） | `0x00` | `0x00` 或 `0x01`（实机日志常见 `0a/00/01`） | **Alt 0**：0 端点（Idle 复位态）；**Alt 1**（活跃态）：1 个 Bulk IN + 1 个 Bulk OUT（`wMaxPacketSize` 高速为 512B） |

**CDC-NCM 精确初始化顺序**（`CdcNcm.kt` / `HiCarNcmUsb.kt`）：
1. Claim 控制接口与数据接口。
2. 发送 `GET_NTB_PARAMETERS`：`bmRequestType=0xA1`, `bRequest=0x80`, `wValue=0`, `wIndex=ctrlIfNum`, `wLength=28`，读取 28 字节小端参数表：
   - 偏移 `0`: `u16le wLength`（28）
   - 偏移 `2`: `u16le bmNtbFormatsSupported`（bit0=NTB16，实测手机报 `0x0003`）
   - 偏移 `4`: `u32le dwNtbInMaxSize`（实测 `16384`）
   - 偏移 `8`: `u16le wNdpInDivisor`, `10`: `wNdpInPayloadRemainder`, `12`: `wNdpInAlignment`
   - 偏移 `16`: `u32le dwNtbOutMaxSize`（实测 `3568`）
   - 偏移 `20`: `u16le wNdpOutDivisor`（实测 `4`）, `22`: `wNdpOutPayloadRemainder`（实测 `0`）, `24`: `wNdpOutAlignment`（实测 `4`）, `26`: `wNtbOutMaxDatagrams`
3. 切数据接口至 **Alt 0**（清状态）。
4. 若手机上报的 `dwNtbInMaxSize` 大于本机单次 Bulk IN 缓冲上限（如 `16384`），发送 `SET_NTB_INPUT_SIZE`：`bmRequestType=0x21`, `bRequest=0x86`, `wValue=0`, `wIndex=ctrlIfNum`, `wLength=4`，载荷为 `u32le(desiredInMaxSize)`。
5. 切数据接口至 **Alt 1**（激活 Bulk 端点）。
6. 可选从 Interrupt IN 读取一条 16B 通知（超时忽略，不可阻塞）。

**NTB16 逐字节组帧格式（全小端，单帧发送布局，以手机常见 `4/0/4` 对齐为例）**：

| 偏移 | 长度 | 字段 | 值（小端） |
|---|---|---|---|
| `0..3` | 4B | `NTH16.dwSignature` | `"NCMH"` = `4E 43 4D 48` (`0x484D434E`) |
| `4..5` | 2B | `NTH16.wHeaderLength` | `12` (`0C 00`) |
| `6..7` | 2B | `NTH16.wSequence` | 每发出一个 NTB 递增 1（`uint16` 回绕） |
| `8..9` | 2B | `NTH16.wBlockLength` | 整个 NTB 字节数（见下方补齐规则） |
| `10..11` | 2B | `NTH16.wNdpIndex` | `align_up(12, wNdpOutAlignment)`（`4/0/4` 时为 `12` = `0C 00`） |
| `12..15` | 4B | `NDP16.dwSignature` | `"NCM0"` = `4E 43 4D 30` (`0x304D434E`) |
| `16..17` | 2B | `NDP16.wLength` | `16` (`10 00`，8B 头 + 1 个数据报项 4B + 1 个全零终止项 4B) |
| `18..19` | 2B | `NDP16.wNextNdpIndex` | `0` (`00 00`) |
| `20..21` | 2B | `Datagram[0].wDatagramIndex` | 满足 `idx % wNdpOutDivisor == wNdpOutPayloadRemainder` 且 `>= ndpIdx + 16`（`4/0/4` 时为 `28` = `1C 00`） |
| `22..23` | 2B | `Datagram[0].wDatagramLength` | 以太网帧长度（**小于 60B 时须零补齐至 60B，且此字段填 `60`**） |
| `24..27` | 4B | `Datagram[1]`（终止项） | `00 00 00 00` |
| `28..` | `dgLen` | 以太网帧 | 14B Ethernet II 头（`dstMac[6] \| srcMac[6] \| ethType(BE16)`）+ 载荷（42B ARP 须补 18B 零到 60B） |

> [!TIP]
> **两条实测 NTB16 补齐铁律**：
> 1. **短帧补齐**：42 字节 ARP Reply 必须零补齐到 **60 字节**并在 `wDatagramLength` 中声明 `60`，否则手机网卡静默丢弃。
> 2. **防 ZLP 挂起**：`wBlockLength` 先按 4 字节向上对齐；若 `wBlockLength % bulkOutMaxPacketSize == 0`（如 512 的整数倍）且未超过 `dwNtbOutMaxSize`，**额外再多补 1 字节零**（并相应更新 `wBlockLength`），避免手机 USB 栈死等 ZLP（Zero-Length Packet）。

### 1.5 网络配置、ARP 与 mDNS 核实

- **监听先后顺序铁律**：车机必须**先配置接口 IP `192.168.66.150/24` 并完成 Nearby TCP 端口（`carInfo.port`）的 `bind()` + `listen()`**，然后再启动 NCM 数据面应答 ARP！手机收到 ARP Reply 后仅几毫秒即发起 TCP SYN，若监听尚未就绪将直接收到 RST 并中止连接。
- **ARP 处理（用户态 TUN 模式适用；若 QNX 用内核网卡 `devnp-ncm.so` 则内核自动处理）**：
  - 手机在同 `/24` 网段自选 IP（常见如 `192.168.66.x`）并每秒发 ARP Request 探测 `192.168.66.150`。
  - 须忽略 RFC 5227 ARP Probe（`senderIp == 0.0.0.0`）与 ARP Announcement（`senderIp == targetIp`）；仅当 `opcode == 1 (Request)` 且 `targetIp == 192.168.66.150` 时回复 `opcode == 2 (Reply)`（目标填请求方 MAC/IP，源填 `02:4F:48:43:00:01` / `192.168.66.150`），并将该手机 MAC 缓存用于出向 IPv4 封装。
- **mDNS / Bonjour 核实结论**：**完全不需要！** 经逐文件核查 `OpenHC` 与 `HiPlay`，有线与无线华为 HiCar 协议均**不使用** mDNS/DNS-SD（`HiPlay` 中的 `CarPlayBonjour.kt` 仅为 CarPlay 遗留）。有线场景下手机严格按照 91 字节 `carInfo` 中指定的 `hostIp:port` 主动发起 TCP 连接。

---

## 2. Nearby TCP 控制通道（通道 6）

### 2.1 EA 变长整数编码（低 7 位在前，最高位 `bit7=1` 终止）

> [!CAUTION]
> **与 Protobuf Varint 相反！** 华为 Nearby/DMSDP 的 EA（Extended Address）变长编码以 **`bit7 == 1` 表示最后一个字节**，`bit7 == 0` 表示后续还有字节；低 7 位在前（Little-Endian 7-bit），最大 4 字节，值域 `0 .. 0x0FFFFFFF`（268,435,455）。

```c
// C11 EA 编码：返回写入字节数 (1..4)，超范围返回 -1
int hicar_ea_encode(uint32_t value, uint8_t out[4]) {
    if (value > 0x0FFFFFFFu) return -1;
    int n = 0;
    for (;;) {
        uint8_t b = (uint8_t)(value & 0x7Fu);
        value >>= 7;
        if (value == 0) {
            out[n++] = (uint8_t)(b | 0x80u);
            return n;
        }
        out[n++] = b;
    }
}

// C11 EA 解码：返回消耗字节数 (1..4)；0 表示数据不足需继续收；-1 表示超 4 字节非法
// 注：容忍非最短编码（如 00 80 -> 0），与 OpenHC Ea.kt 一致
int hicar_ea_decode(const uint8_t *buf, size_t len, uint32_t *out_val) {
    uint32_t v = 0;
    size_t max_n = len < 4 ? len : 4;
    for (size_t i = 0; i < max_n; i++) {
        v |= (uint32_t)(buf[i] & 0x7Fu) << (7u * i);
        if (buf[i] & 0x80u) {
            *out_val = v;
            return (int)(i + 1);
        }
    }
    return (len >= 4) ? -1 : 0;
}
```

**EA 官方测试向量**（`OpenHC/core/common/src/test/.../EaTest.kt`）：

| 十进制值 | 十六进制值 | EA 编码字节 |
|---:|---|---|
| `0` | `0x0` | `80` |
| `1` | `0x1` | `81` |
| `127` | `0x7F` | `FF` |
| `128` | `0x80` | `00 81` |
| `155` | `0x9B` | `1B 81` |
| `300` | `0x12C` | `2C 82` |
| `16383` | `0x3FFF` | `7F FF` |
| `16384` | `0x4000` | `00 00 81` |
| `65535` | `0xFFFF` | `7F 7F 83` |
| `268435455` | `0x0FFFFFFF` | `7F 7F 7F FF` |

### 2.2 CRC-16/ARC 校验算法与向量

| 参数 | 值 |
|---|---|
| 名称 | CRC-16/ARC（又称 CRC-16/IBM） |
| 生成多项式 | `0x8005`（低位优先反射多项式 **`0xA001`**） |
| 初始值 `Init` | `0x0000` |
| 输入/输出反射 `RefIn / RefOut` | `true / true` |
| 异或输出 `XorOut` | `0x0000` |
| 线上字节序 | **小端 2 字节（`uint16_le`）**附在帧尾 |
| 覆盖范围 | 从首字节 `0x7F` 起至载荷最后一个字节止（含 `0x7F`；加密帧覆盖密文载荷） |

```c
uint16_t hicar_crc16_arc(const uint8_t *data, size_t len) {
    uint16_t crc = 0x0000u;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc & 1u) ? (uint16_t)((crc >> 1) ^ 0xA001u) : (uint16_t)(crc >> 1);
        }
    }
    return crc;
}
```

**CRC-16/ARC 测试向量**（`Crc16ArcTest.kt`）：
- 空输入 `""` → `0x0000`（线上 `00 00`）
- ASCII `"123456789"` → `0xBB3D`（线上 `3D BB`）
- 64 字节序列 `b[i] = (7*i + 3) & 0xFF`（`i=0..63`）→ `0x412E`（线上 `2E 41`）

### 2.3 `0x7F` 帧头布局与 TLV 编码

```text
+------+---------------+----------+------------------+---------+-----------------+---------+-----------+
| 0x7F | EA(outerType) | EA(flag) | EA(flagValLen)   | flagVal | EA(payloadLen)  | payload | CRC16(LE) |
|  1B  |    1..4B      |  1..4B   |     1..4B        | 0..n B  |     1..4B       |  0..m B |    2B     |
+------+---------------+----------+------------------+---------+-----------------+---------+-----------+
```

- **明文帧**（本规范全部使用）：`flag = 0`（`80`），`flagValLen = 0`（`80`），`flagVal` 为空。
- **加密帧**（仅了解；因 `TLV 6 = 0` 车机永不启用）：`flag & 1 == 1`，`flagVal = TLV(tag=1, val=seed[8])`（即 `81 8A 81 88 <8B seed>`），外层使用 AES-128-CFB。
- **`outerType` 取值**：
  - `0`：通道管理（`connectId` 首发与参数握手）
  - `2`：消息层（部分手机型号可能经此发建 Socket 请求，接收端须与 `4` 等价接受）
  - `4`：资源层（有线建 Socket 请求/应答的标准类型，如业务 19/20）
  - `33`：Wi-Fi 组网层（无线用，有线不使用）
- **Nearby 帧内 TLV 编码**：与 `carInfo` 不同，Nearby 载荷内全部使用 **EA 变长 TLV**：`EA(tag) | EA(len) | value[len]`，连续拼接。

### 2.4 通道管理握手（`outerType = 0`）与 `TLV 6 = 0` 免 `nearbyKeys` 机制

车机在 `accept()` 手机连入 Nearby TCP 端口后，**必须立即主动发送** `TLV 15`（`connectId`），随后等待手机发来参数握手帧（握手总超时 `5000 ms`）：

| TLV Tag | 方向 | 值编码 | 精确语义与处理规则 |
|---:|---|---|---|
| `15` (`0x0F`) | **车机 → 手机（首发）** | 6 字节十进制 ASCII | 随机 6 位数字 `connectId`（范围 `100000..999999`，首位非 0）。示例 `"123456"` 完整帧（16B）：`7F 80 80 80 88 8F 86 31 32 33 34 35 36 4A AC` |
| `1` | 手机 → 车机 | 1..4B 无符号小端整数 | 手机通道管理版本（实测发 `0x05`） |
| `2` | 车机 → 手机 | 1B 无符号整数 | 车机通道管理版本，**固定回 `0x02`** |
| `3` | 手机 → 车机 | ASCII + `\0` | 发起方设备摘要（实测为 12 字符 Hex + `\0`），仅记录 |
| `4` | 车机 → 手机 | 64B ASCII（**无 NUL**） | 车机 `deviceId` 的 **64 字符大写 Hex ASCII**（与 §1.3.1 派生值一致！`EA(64) = C0`） |
| `5` | 手机 → 车机 | 1B+（首字节判断） | 手机加密请求：首字节 `0`=明文，非 `0`=加密（Mate 80 Pro Max 发 `0x02`） |
| **`6`** | **车机 → 手机** | **1B** | **加密协商结果：固定回 `0x00`（明文）！** 经 HiPlay 实车（Mate 80 Pro Max / HarmonyOS NEXT）验证，回 `TLV 6 = 0x00` 手机接受明文控制帧，**彻底省去闭源 `nearbyKeys` 依赖** |
| `7` | 手机 → 车机 | ASCII | 手机蓝牙地址（`AA:BB:CC:DD:EE:FF`）；若收到 `TLV 7`，车机可在回复中附 `TLV 8`（本机蓝牙 MAC ASCII） |
| `8` | 双向 | ASCII | 应答方蓝牙地址；有线若未收到 `TLV 7` 可省略 `TLV 8` |
| `16` / `18` | 手机 → 车机 | 文本 / 网卡列表 | 手机首包附加信息（`&&` 分隔文本等），直接忽略 |

**车机通道管理应答完整字节示例（`outerType=0`, `TLV 2=2`, `TLV 4=64B deviceId`, `TLV 6=0`）**：

- 载荷结构：`82 81 02`（TLV 2=2）+ `84 C0 <64B 大写 ASCII deviceId>`（TLV 4，注意 `EA(64) = 0xC0`）+ `86 81 00`（TLV 6=0），共 `3 + 66 + 3 = 72` 字节，`EA(72) = 0xC8`，总帧长 `1 + 1 + 1 + 1 + 1 + 72 + 2 = 79` 字节。
- **OpenHC 测试向量**（`TestSupport.kt:CAR_REPLY_PLAIN`，使用 Vector 1 的 `deviceId = CD1C73...FBADCB6F`）：
  ```text
  7F 80 80 80 C8 82 81 02 84 C0 <ASCII("CD1C73F369C5FE0B80808D3D0335EAF7D99B2AB9FE15403DC621C166FBADCB6F")> 86 81 00 B0 AB
  ```
- **途锐 CR7 示例完整 79B 帧**（`00040A04` + `02:4F:48:43:00:01`，CRC=`BC C2`）：
  ```text
  7F808080C882810284C032424546394343314135424335423635323834413842423839383332314644324542364536314630314638423435463842313544333335443341413631433144868100BCC2
  ```

### 2.5 业务端口协商：业务 19（`hicarAuth`）与业务 20（`DMSDP`）

通道握手完成后，手机通过 `outerType = 4`（亦兼容 `outerType = 2`）发来建 Socket 请求，载荷包含 `TLV 3`；车机以相同的 `outerType` 回复 `TLV 4`：

- **手机请求 `TLV 3` 的 Value 布局**：
  ```text
  EA(channel) | EA(businessId) | EA(tagLen) | tag[tagLen] | EA(protocol) [| EA(uuidLen) | uuid[uuidLen]]
  ```
  - `channel`：有线通道号固定为 `6`（`86`）。
  - `businessId`：`19`（`93`）= `hicarAuth`；`20`（`94`）= `DMSDP`。
  - `tag`：UTF-8 字符串，业务 19 为 `"hicarAuth"`（9B），业务 20 为 `"DMSDP"`（5B）。
  - `protocol`：位掩码，`protocol & 1 != 0` 表示请求 TCP。
- **车机应答 `TLV 4` 的 Value 布局**：
  ```text
  EA(status) | EA(port) | EA(channel) | EA(businessId) | EA(tagLen) | tag[tagLen] | EA(protocol)
  ```
  - **接受**：`status = 0`（`80`），`port` = 车机新 `bind()+listen()` 的 TCP 端口，`channel`/`businessId`/`tag` 原样回显，`protocol = 1`（`81`，TCP）。
  - **拒绝**：`status = 1`（`81`），`port = 0`（`80`），`protocol = 0`（`80`）。

**实测/单测完整载荷向量**（`OpenHC/core/nearby/.../TestSupport.kt`）：
- **业务 19 请求载荷**（`channel=6, businessId=19, tag="hicarAuth", protocol=1`，15B）：
  ```text
  83 8D 86 93 89 68 69 63 61 72 41 75 74 68 81
  ```
  （分解：`83`=TLV tag 3, `8D`=len 13, `86`=channel 6, `93`=biz 19, `89`=tagLen 9, `"hicarAuth"`, `81`=TCP）
- **业务 19 应答载荷**（接受，分配端口 `40001` → `EA(40001) = 41 38 82`，19B）：
  ```text
  84 91 80 41 38 82 86 93 89 68 69 63 61 72 41 75 74 68 81
  ```
  （分解：`84`=TLV tag 4, `91`=len 17, `80`=status 0, `41 38 82`=port 40001, `86`=channel 6, `93`=biz 19, `89`+`"hicarAuth"`, `81`=TCP）
- **业务 20 请求载荷**（`channel=6, businessId=20, tag="DMSDP", protocol=1`，11B）：
  ```text
  83 89 86 94 85 44 4D 53 44 50 81
  ```
- **业务 20 应答载荷**（接受，示例分配端口 `40003` → `EA(40003) = 43 38 82`，15B）：
  ```text
  84 8D 80 43 38 82 86 94 85 44 4D 53 44 50 81
  ```

> [!IMPORTANT]
> **业务 20 扣住（Hold）规则（`NearbySession.kt` / `HiCarCableControl.kt`）**：
> - 若在业务 19 认证**开始前**就收到业务 20 请求：直接回 `status = 1` 拒绝。
> - 若在业务 19 认证**进行中**（实机极常见：手机并行或提前发起业务 20 请求）收到业务 20 请求：**严禁立即拒绝，也严禁在没有 `sessionKey` 时放行！** 必须把该请求对象暂存（Hold），等到业务 19 HiChain 认证达到 `END_SUCCESS` 并产出 `sessionKey` 后，立即开业务 20 TCP 监听并通过 Nearby 通道异步写回 `TLV 4` 应答。

---

## 3. HiChain 干净室 C11 认证算法

本节完整翻译自 `OpenHC` `core:auth`（基于 Apache-2.0 OpenHarmony `security_device_auth` / `deviceauth_lite` v4.0-Release 干净室实现）并经 `HiPlay` 实车交叉核对。纯 C11 只需 mbedTLS/OpenSSL（或轻量单文件实现）提供 **SHA-256、HMAC-SHA256、HKDF-SHA256、AES-128-GCM、3072-bit 大数模幂、Ed25519（RFC 8032）、X25519（RFC 7748）** 七个标准原语，完全零闭源 `.so` 依赖。

### 3.1 TCP 承载与无长度头 JSON 流分帧

业务 19（`hicarAuth`）独立 TCP 连接上**没有** `0x7F` 帧头、**没有**长度前缀、**没有**换行分隔符，而是连续的 UTF-8 JSON 对象字节流（一条信封可能被 TCP 拆成多次 `recv()`，也可能多条粘包）：
- **分帧状态机**（`AuthJsonFramer.kt`）：扫描字节流，跟踪 `{` / `}` 嵌套深度，忽略 JSON 字符串双引号内部（处理 `\"` 与 `\\` 转义）的花括号；首字节跳过空白后必为 `{`，当深度从 `1` 回到 `0` 时切出一条完整 JSON 对象。
- 单条对象长度上限：**10,240 字节**（超限判协议错并断开）。

### 3.2 外层信封 JSON（`oper_type = 1` 与 `oper_type = 3`）

#### 3.2.1 手机 → 车机：`oper_type = 1`（设备握手）

```json
{
  "version": "A_0",
  "oper_type": 1,
  "data": "{\"deviceId\":\"<64B手机大写Hex>\",\"has_pin\":true,\"usb_connection\":true}"
}
```

- 注意 `data` 字段是**内嵌 JSON 字符串**（不是 JSON 对象），需要先取字符串再二次 JSON 解析。
- **幂等重发铁律**：实测手机在收到回复前可能于 150ms 内连续重发最多 **3 次** `oper_type = 1`。在收到首条 `oper_type = 3` 之前，重复收到 `oper_type = 1` 必须**复用同一份 6 位随机 PIN 码**并幂等回复，切勿换 PIN 或断开。

#### 3.2.2 车机 → 手机：`oper_type = 1`（握手应答）

内层 `data` 紧凑 JSON 字符串包含字段：
```json
{
  "deviceId": "<64B车机大写Hex>",
  "devicename": "VW Touareg",
  "has_pin": true,
  "usb_connection": true,
  "CONNECT_ABILITY_KEY": "2",
  "CAR_MODE_ID": "00040A04",
  "CAR_BRAND": "VW"
}
```
> 注：`CONNECT_ABILITY_KEY` 在 `OpenHC` 有线模式下写 `"2"`（无线写 `"1"`），`HiPlay` 统一写 `"1"`，实车均可通过；推荐有线按 `OpenHC` 写 `"2"`。

外层 JSON 信封（将上述内层 JSON 转义放进 `data` 字符串）：
```json
{
  "version": "A_0",
  "discover_type": 1,
  "oper_type": 1,
  "data": "{\"deviceId\":\"...\",\"devicename\":\"VW Touareg\",\"has_pin\":true,\"usb_connection\":true,\"CONNECT_ABILITY_KEY\":\"2\",\"CAR_MODE_ID\":\"00040A04\",\"CAR_BRAND\":\"VW\"}",
  "usb_connection": true,
  "pin_code": "024680"
}
```

> [!CAUTION]
> **有线 `pin_code` 精确条件（极易踩坑）**：
> - **仅当**有线连接且手机发来的内层 `has_pin == true`（首次绑定、尚未信任）时：外层必须附 `"pin_code": "<6位数字>"`，内层 `"has_pin": true`（有线无二维码，由车机下发 6 位 PIN 给手机，用户无需手动输码！）。
> - 当手机发来的内层 `has_pin == false`（免码重连 STS）时：内层 `"has_pin": false`，且**外层严禁包含 `pin_code` 字段**！

#### 3.2.3 双向：`oper_type = 3`（HiChain 协议透传）

```json
{
  "version": "A_0",
  "discover_type": 1,
  "oper_type": 3,
  "data": "<HiChain JSON 转义字符串>",
  "usb_connection": true
}
```

> [!WARNING]
> **身份字节形状铁律（HiPlay 7.43–7.48 血泪教训，与 OpenHC 及原厂 `com.byd.hicar` 100% 统一）**：
> - 参与 HiChain 密码运算（签名原文、信任库索引）的 `selfId` 与 `peerId` 必须是 **64 字节 ASCII 字符数组原文**（即 `deviceId` 的 64 个大写十六进制字符本身的 ASCII 编码，长度 = 64 字节），**绝对不可**再做一次 hex 解码变成 32 字节！
> - 在 HiChain JSON 的 `authId` / `peerAuthId` 字段中传输时，再将这 64 字节 ASCII 做大写十六进制编码变成 **128 个十六进制字符**（例如 ASCII `'0'`→`"30"`，详见 §3.7 测试向量）。
> - `serviceId` 固定为 32 字节：`SHA-256(pkgName_ASCII || serviceType_ASCII)`。HiCar 线上实测 `pkgName = "com.huawei.hicar"`，`serviceType = "CarDevice"`（线上传输的 `serviceType` 字段为其大写 Hex `"436172446576696365"`）。

### 3.3 RFC 3526 Group 15 3072-bit MODP 素数 `p` 与 SPEKE 数学定义

经逐字节核对 `OpenHC` (`AuthCrypto.kt:92-106`)，HiChain PAKE 固定使用 **RFC 3526 Group 15（3072-bit / 384 字节）安全素数 `p`**（即使手机在 `message=1` 中传 `support256mod: true`，也**固定使用 3072-bit**，与 OpenHarmony 原库一致）：

```text
p (384 字节 = 768 Hex 字符，无符号大端):
FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74
020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437
4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05
98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB
9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718
3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33
A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7
ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864
D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2
08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
```

- **SPEKE 基点 `g` 派生公式**（非固定常量 `2`，而是口令派生二次剩余）：
  1. `secret[32] = HKDF-SHA256(ikm = PIN_ASCII[6], salt = salt[16], info = "hichain_speke_base_info", len = 32)`
  2. `g[384] = secret^2 mod p`（无符号大端，左补零定长 384 字节）
- **公开值合法性校验**：收到对端 `epk` 后必须检查长度 `<= 384` 且 `1 < epk < p - 1`；否则回 `0x8080` 错误 `errorCode = 19`（`GENERATE_SESSION_KEY_FAILED`）。
- **所有模幂输出**：一律写成**定长 384 字节无符号大端**（高位不足补 `0x00`），参与 HKDF 时也按完整 384 字节输入。
- **挑战值填充规则 `pad16(ch)`**：在 HMAC 与签名原文中，挑战值总是拷贝进 16 字节零初始化缓冲（若不足 16B 右补零）。
- **AES-128-GCM 封装统一格式**：`nonce[12] || ciphertext[N] || gcm_tag[16]`（其中 `nonce` 每次随机生成 12 字节）。

### 3.4 首次配对：PAKE（SPEKE）+ Exchange 完整 3 轮 6 条消息

> [!IMPORTANT]
> 首次绑定（`operationCode = 1` / `BIND`）共 **3 轮 6 条消息**（`1→32769`, `2→32770`, `3→32771`）。在发完 `32770` 时虽然已算出 `serviceKey`，但认证**尚未结束**（状态为 `KEY_AGREEMENT_END = 3`）；必须继续处理手机发来的 `message = 3`（Exchange 长期公钥交换）并返回 `message = 32771`（`END_SUCCESS = 0`）后才算绑定完成！

#### 第 1 轮：`0x0001` (1) → `0x8001` (32769)
1. **手机 → 车机（`message = 1`）**：
   ```json
   {"message":1,"payload":{"version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"support256mod":true,"operationCode":1}}
   ```
   - 校验：`operationCode == 1`（否则回错误 `39`）；版本满足 `peer.current >= 1.0.0 && peer.min <= 1.0.0`（否则回错误 `12`）；已处于有 PIN 可配对态（无 PIN 回错误 `4`）。
2. **车机计算**（随机数顺序若做向量测试必须严格按此顺序消耗）：
   - 生成随机 `salt[16]`、`selfChallenge[16]`、`esk[32]`（重发 `message=1` 时复用已生成值）。
   - `secret[32] = HKDF-SHA256(ikm=PIN_ASCII, salt=salt, info="hichain_speke_base_info", len=32)`
   - `base[384] = secret^2 mod p`
   - `epk[384] = base^esk mod p`
3. **车机 → 手机（`message = 32769`）**（所有 Hex 必须**大写**）：
   ```json
   {"message":32769,"payload":{"version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"challenge":"<HEX16>","salt":"<HEX16>","epk":"<HEX384>"}}
   ```

#### 第 2 轮：`0x0002` (2) → `0x8002` (32770)
1. **手机 → 车机（`message = 2`）**：
   ```json
   {"message":2,"payload":{"kcfData":"<HEX32>","challenge":"<HEX16>","epk":"<HEX384>"}}
   ```
2. **车机计算与校验**：
   - 校验 `1 < peer_epk < p - 1`（失败回 `errorCode = 19`）。
   - `shared[384] = peer_epk^esk mod p`
   - `okm[32] = HKDF-SHA256(ikm=shared, salt=salt, info="hichain_speke_sessionkey_info", len=32)`
   - `pakeSessionKey[16] = okm[0..15]`
   - `hmacKey[32] = okm[16..31] || 0x00×16`（注：HMAC 块长 64B，等价于直接用 16B `okm[16..31]`）
   - 期望校验值：`expectedKcf[32] = HMAC-SHA256(hmacKey, pad16(peerChallenge) || pad16(selfChallenge))`
   - 常量时间比对 `kcfData == expectedKcf`（**失败即 PIN 不一致，回 `errorCode = 17` `VERIFY_PROOF_FAILED`**）。
   - 计算最终业务会话密钥（暂存，待 Exchange 完成后交付）：
     `serviceKey = HKDF-SHA256(ikm=pakeSessionKey, salt=salt, info="hichain_return_key", len=16)`（注：见 §3.5 关于 16B/32B 说明）。
   - 计算车机确认值：`myKcf[32] = HMAC-SHA256(hmacKey, pad16(selfChallenge) || pad16(peerChallenge))`。
3. **车机 → 手机（`message = 32770`）**：
   ```json
   {"message":32770,"payload":{"kcfData":"<HEX32>"}}
   ```

#### 第 3 轮：`0x0003` (3) → `0x8003` (32771)（Ed25519 长期公钥交换）
1. **手机 → 车机（`message = 3`）**：
   ```json
   {"message":3,"payload":{"exAuthInfo":"<HEX>"}}
   ```
2. **车机解密与验签**：
   - 使用 `key = pakeSessionKey[16]`、`aad = "hichain_exchange_request"`（24B ASCII）解密 `exAuthInfo`（`nonce[12] || ct || tag[16]`），明文上限 `300` 字节（失败回 `errorCode = 26` `DECRYPT_FAILED`）。
   - 校验 `plainLen > 64`（否则回 `errorCode = 28` `SIGN_TOO_SHORT`）。
   - 拆分：`authInfo = plain[0 .. plainLen-65]`，`peerSig = plain[plainLen-64 .. plainLen-1]`。
   - 从 `authInfo` 解析 JSON `{"authId":"<HEX>", "authPk":"<HEX32>"}` 得 `peerAuthId`（64B ASCII）与 `peerEd25519Pk`（32B）。
   - 计算摘要：`digest = SHA-256(pad16(peerChallenge) || pad16(selfChallenge) || authInfo)`（注意用 `authInfo` 原始字节，不可重新序列化！）。
   - 调用 `Ed25519_Verify(peerEd25519Pk, digest, peerSig)`（失败回 `errorCode = 29` `VERIFY_EXCHANGE_FAILED`）。
3. **车机签发长期公钥并落盘**：
   - 若本机尚未为该 `(serviceId, selfId)` 生成 Ed25519 密钥对，生成 32B 随机种子 `selfSeed32` 并派生 `selfPk32 = Ed25519_PublicKey(selfSeed32)`；已有则复用。
   - 按精确格式串拼装身份信息（**注意逗号后有一个空格！**）：
     ```text
     selfInfo = {"authId":"<UPPER_HEX(selfId)>", "authPk":"<UPPER_HEX(selfPk32)>"}
     ```
   - 计算签名：`selfSig[64] = Ed25519_Sign(selfSeed32, SHA-256(pad16(selfChallenge) || pad16(peerChallenge) || selfInfo))`
   - 用 `key = pakeSessionKey[16]`、新随机 12B `nonce`、`aad = "hichain_exchange_response"`（25B ASCII）做 AES-128-GCM 加密 `selfInfo || selfSig` 得到 `exAuthInfoResp`。
   - 持久化保存本机 `(serviceId, selfId, selfSeed32, selfPk32)` 与手机信任记录 `(serviceId, peerAuthId, peerEd25519Pk, userType=1, pairType=0)` 到 `trust.json`。
4. **车机 → 手机（`message = 32771`）**：
   ```json
   {"message":32771,"payload":{"exAuthInfo":"<HEX>"}}
   ```
   认证进入 `END_SUCCESS (0)`，释放 `serviceKey` 给业务 20（DMSDP）！

### 3.5 免码重连：STS 完整 2 轮 4 条消息

已配对手机再次插入时（`has_pin = false`），直接发起 `operationCode = 2`（`AUTHENTICATE`）的 2 轮 STS 认证（`0x0011→0x8011`, `0x0012→0x8012`）。

#### 第 1 轮：`0x0011` (17) → `0x8011` (32785)
1. **手机 → 车机（`message = 17`）**：
   ```json
   {
     "authForm": 0,
     "message": 17,
     "payload": {
       "challenge": "<HEX16>",
       "epk": "<HEX32>",
       "operationCode": 2,
       "version": {"currentVersion": "1.0.0", "minVersion": "1.0.0"},
       "pkgName": "com.huawei.hicar",
       "serviceType": "436172446576696365",
       "peerAuthId": "<HEX(64B手机ID)=128字符>",
       "peerUserType": "1",
       "keyLength": "32"
     }
   }
   ```
   > [!CAUTION]
   > **JSON 类型双兼容坑（`HiCarAuth.kt:306,482` & `HiChainMessages.kt`）**：手机端经常把 `keyLength` 和 `peerUserType` 写成 **JSON 字符串**（如 `"32"`/`"16"`、`"1"`），而非 JSON 数字！C11 解析器（如 cJSON）若仅检查 `cJSON_IsNumber` 将读成 `0` 导致认证失败。必须同时兼容 JSON 数字与十进制数字字符串（且按 `OpenHC` 做法，`pkgName`/`peerAuthId`/`peerUserType`/`keyLength` 在车机端仅作参考/校验，不应因字符串形态拒收）。

2. **车机查找信任与计算**：
   - 在 `trust.json` 中查本机 `(serviceId, selfId)` 长期密钥对及手机 `(serviceId, peerId)` 长期公钥（缺失回 `errorCode = 4` `SERVICE_CONFIRM_ERROR`）。
   - 生成 32B 随机 `selfX25519Priv`，计算 `selfX25519Pub[32] = X25519_PublicKey(selfX25519Priv)`；生成 16B 随机 `salt`。
   - 计算临时共享秘密：`shared[32] = X25519(selfX25519Priv, peerX25519Pub)`（若对端公钥长度 != 32 或结果全零小阶点，回 `errorCode = 21` `COMPUTE_STS_SHARED_SECRET_FAILED`）。
   - 派生 STS 临时会话密钥：
     `stsSessionKey[16] = HKDF-SHA256(ikm=shared, salt=salt, info="hichain_auth_info", len=16)`
   - **车机签名 transcript 精确拼接顺序（192 字节 = `32 + 64 + 32 + 64`）**：
     ```text
     carTranscript = selfX25519Pub[32] || selfId[64] || peerX25519Pub[32] || peerId[64]
     carSig[64]    = Ed25519_Sign(selfSeed32, SHA-256(carTranscript))
     ```
   - 加密签名：`authData = nonce[12] || AES-128-GCM(key=stsSessionKey, nonce, aad=peerChallenge[16], plain=carSig[64])`（共 `12 + 64 + 16 = 92` 字节）。
   - 生成 16B 随机 `myChallenge`。
3. **车机 → 手机（`message = 32785`）**（注意 `peerUserType` 必须以字符串 `"0"` 写出，代表车机/配件角色）：
   ```json
   {"authForm":0,"message":32785,"payload":{"authData":"<HEX92>","challenge":"<HEX16>","epk":"<HEX32>","salt":"<HEX16>","version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"peerAuthId":"<HEX(64B车机ID)>","peerUserType":"0"}}
   ```

#### 第 2 轮：`0x0012` (18) → `0x8012` (32786)
1. **手机 → 车机（`message = 18`）**：
   ```json
   {"authForm":0,"message":18,"payload":{"authData":"<HEX92>"}}
   ```
2. **车机解密、验签与导出密钥**：
   - 使用 `key = stsSessionKey[16]`、`aad = myChallenge[16]` 解密 `authData` 得手机签名 `peerSig`（校验长度 `<= 64`，失败分别回 `26` / `40`）。
   - **手机签名 transcript 精确拼接顺序（192 字节，与车机方向对称互换）**：
     ```text
     phoneTranscript = peerX25519Pub[32] || peerId[64] || selfX25519Pub[32] || selfId[64]
     ```
   - 调用 `Ed25519_Verify(peerEd25519Pk, SHA-256(phoneTranscript), peerSig)`（失败回 `errorCode = 17` `VERIFY_PROOF_FAILED`）。
   - 构造加密确认值（加密单个零字节 `0x00`）：
     `authReturn = nonce[12] || AES-128-GCM(key=stsSessionKey, nonce, aad=peerChallenge[16], plain={0x00})`（共 `12 + 1 + 16 = 29` 字节）。
   - 导出最终业务会话密钥：
     `serviceKey = HKDF-SHA256(ikm=stsSessionKey, salt=salt, info="hichain_return_key", len=16)`
3. **车机 → 手机（`message = 32786`）**：
   ```json
   {"authForm":0,"message":32786,"payload":{"authReturn":"<HEX29>"}}
   ```
   认证进入 `END_SUCCESS (0)`，释放 `serviceKey` 给业务 20（DMSDP）！

> [!NOTE]
> **关于 `keyLength` 16 字节 vs 32 字节的数学等价性核实**：
> `OpenHC` (`KeyAgreement.kt`) 固定输出 16B `serviceKey`，而手机在 STS 中常请求 `keyLength="32"`（`HiPlay` 的 C 引擎输出 32B）。经核实 `HiPlay` `SessionCipher.java:17`（`key = Arrays.copyOf(sessionKey, 16)`）及 `OpenHC` `AesCtr.kt`：
> 1. 后续 DMSDP、Audio、HiSight RTSP、Video、UIBC 全部协商 `aes128-ctr` 并只取 `sessionKey` 前 **16 字节**；
> 2. 按 RFC 5869 HKDF-SHA256，`T(1)` 恰好 32 字节，`HKDF(..., len=32)[0..15]` 与 `HKDF(..., len=16)` **逐比特 100% 相同**！因此 C11 实现导出 16B 或 32B 后取前 16B 均完全兼容。

### 3.6 错误通知 `0x8080` 与信任库 `trust.json` 规范

- **错误通知格式**（注意逗号后有空格，`errorCode` 为无符号 16 位）：
  ```json
  {"message":32896, "payload":{"errorCode":17}}
  ```
- **防死循环铁律**：收到对端发来的 `0x8080` 时，立即置失败态并中止认证，**绝对不可**再回复 `0x8080`。
- **关键错误码（`HcError.kt`）**：`3` STATE_ERROR、`4` SERVICE_CONFIRM_ERROR（无 PIN 或未配对）、`5` UNKNOW_MESSAGE、`9` BUILD_OBJECT_FAILED、`12` VERSION_UNSUPPORT、`17` VERIFY_PROOF_FAILED（PIN 错或 STS 验签失败）、`19` GENERATE_SESSION_KEY_FAILED（DH epk 非法）、`21` COMPUTE_STS_SHARED_SECRET_FAILED、`26` DECRYPT_FAILED、`28` SIGN_TOO_SHORT、`29` VERIFY_EXCHANGE_FAILED、`38` MESSAGE_INCONSISTENCY、`39` OPERATION_CODE_ERROR、`41` PROTOCOL_STATE_ERROR。
- **`trust.json` 持久化字段规范**（语义与 `OpenHC` `TrustStoreCodec.kt` 二进制结构 1:1 对应，便于 QNX 原子落盘与人工排障；敏感私钥文件权限应设为 `0600`）：
  ```json
  {
    "version": 1,
    "identities": [
      {
        "serviceId": "<HEX32: SHA-256(pkgName || serviceType)>",
        "authId": "<64字符大写ASCII原文，如 2BEF9CC1...>",
        "privateKeySeed": "<HEX32: Ed25519 32B种子>",
        "publicKey": "<HEX32: Ed25519 32B公钥>"
      }
    ],
    "peers": [
      {
        "serviceId": "<HEX32>",
        "authId": "<64字符手机大写ASCII原文>",
        "publicKey": "<HEX32: 手机Ed25519 32B公钥>",
        "userType": 1,
        "pairType": 0
      }
    ]
  }
  ```
  加载时须校验 `Ed25519_PublicKey(privateKeySeed) == publicKey`，并在收到同一 `(serviceId, authId)` 的新配对时覆盖旧记录。

### 3.7 端到端完整测试向量（源自 `OpenHC` `accessory-vectors.json`）

以下测试向量由 OpenHarmony `deviceauth_lite` v4.0-Release 车机角色在确定性随机流下实测生成，并与 `OpenHC` `CVectorsTest.kt` 逐字节通过比对。C11 单元测试实现可注入相同的 `SequenceRandom` 逐字复现全部输出与最终 `sessionKey`：

- **确定性随机流 `SequenceRandom(seed_ascii)`**：按块序号 `i = 0, 1, 2, ...` 计算 `SHA-256(seed_ascii || BE32(i))` 依次拼接，按代码消耗顺序切片取字节：
  - `pair` 车机侧消耗顺序（总计 `108` 字节）：① `salt(16)` → ② `selfChallenge(16)` → ③ `esk(32)` → ④ `selfEd25519Seed(32)`（首次生成）→ ⑤ `exchangeResponseNonce(12)`。
  - `sts` 车机侧消耗顺序（总计 `88` 字节）：① `selfX25519Priv(32)` → ② `salt(16)` → ③ `authDataNonce(12)` → ④ `myChallenge(16)` → ⑤ `authReturnNonce(12)`。
- **公共测试参数**：
  - `packageName = "org.example.auth"`, `serviceType = "EXAMPLE"`（`HEX("EXAMPLE") = "4558414D504C45"`）
  - `carAuthId = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF"`（64B ASCII）
  - `phoneAuthId = "FFEEDDCCBBAA99887766554433221100FFEEDDCCBBAA99887766554433221100"`（64B ASCII）
  - `pin = "024680"`

#### 向量 A：PAKE + Exchange 首次配对（`carSeed = "openhc-vector/pair/car"`）
1. **Phone → Car (`message=1`)**：
   ```json
   {"message":1,"payload":{"version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"support256mod":true,"operationCode":1}}
   ```
2. **Car → Phone (`message=32769`, result=`2` PROCESSING)**：
   ```json
   {"message":32769,"payload":{"version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"challenge":"4154BDA02D7D27FBB75833D764DD1836","salt":"1D16253295DC7913E107358E2FEEB494","epk":"97CA57DDDE06A5224E91CED97A22F698668CE511DC45A2A07BBBEA4B14D4AA9A85939F7AF2796F5DCE14D49AE4B46BCBA04D6F115003531C4C3EC1ACC441401C672B9B3CCF49AFE5CF00DB07D93030E97BE360D010E66ED829A0073512119E13BC1802C3F407FFC70E48DE9D3D7E6AEA299AE75AC03D36DAC1E6FEEC78F634F2D03CEBAD0CF9DEAC3457BB4FE2D157CE70C3B949F6696AF050B2DEBEC2B17B1EDEAB90B750166C47A85B9CB7D0C9484A3FD2ABB0A900382404310B6DCA35CE405220EBF4CA33706A4FD1E7553D6AEE4181D25E0F68282D9F1DA7928736822F1EFACBC2B7829DAEF9CCDC87978726C31B1E4F4E9FC98E3B1CA84D1576233629F00BBA932850A75CC9F467274D28407E9643F8382CE6E3E8FA51D36E73C24B2EEA486ADA7EABC73ABAE9F6E5246BCC701196A44CCE32BB0220F8356BC399F3C05AEB76A6D4192849AE0F9D80CFC8AA9D7B2283CFBDB6129B4A9869E5E6846D609B099C606EFA886BD87A43059ADA166E986F83A112CD6693DD9F40FB9A01CA5BF4"}}
   ```
3. **Phone → Car (`message=2`)**：
   ```json
   {"message":2,"payload":{"kcfData":"7FEE20238A4D6998158F64ED897A4456EA86523B8CBB9D17558971EF28845AA2", "challenge":"C4156B223103A04C5980523E827EF651", "epk":"53EB3FD10F36A66B01A127D277A190E5BA0926236DDBA74571EDF2B5677606C8578ECD4D13B9449CC3008D43489A372E06A9678E68A62CBE77EB85B7BBBCA8372034C5BE0D0878CDF3AB2CF9B0316216D24413AA21BD473B9EC75B3B8D8B5E8DF178F9D2799D43B0D804EC7E752A741A4AE631C4FB249F2B22082290513468E507C9951C986F5A8B3376331FF7D75A4F2BB54F3AAEC32453084D9330CD62ADC0B8D375B801B9E3E0BD0E63F2BEC265BB617A21FCCD3263AFAD8DFDDF2DC996EA79065F41F94688165C1B5EB47ECDCFE40EF9BFA5B7B5E73393335BF7D4144982564BD3177A6FF17C4348CF597169E72B8F4052F24EFD4572BF5F461511ACB54D8B4871A412FDD81378AAE149C9E25E46D1D0BA0EC95BC6AA34B3BF356F8F46FBEF852171E1DEB62891F5CC2750D37E9467D41F56AA0D96FD2700DA403045DF0FCB779D3B3020DD14549AF8303DA780493C8B936832E2E1C9C97F29BD2C168AD794E817D84483B43C151007F38DC38293EFD41AC2A96DAD1EA631399431667629"}}
   ```
4. **Car → Phone (`message=32770`, result=`3` KEY_AGREEMENT_END)**：
   ```json
   {"message":32770,"payload":{"kcfData":"A2B360B2892D18B6995E7275694900391AF1DBACAADF0C19ACBEC3A90FE55224"}}
   ```
5. **Phone → Car (`message=3`)**：
   ```json
   {"message":3,"payload":{"exAuthInfo":"09B9B37118E5DFA6571746BE0FA01CC724A99BFF83BE7BB415CE04471A0887DCD49FEEE07EE6EC70ED99880DBF0FE691C5CEEE97268B92452BC637DCD8E991B3894C1177A2D53585018B1D954F911C549256A9AD11532252C75ED1C925B408295518D37B4054BDEEFF780AD0D4F64DD0A56DEA6E40966F5799562BDA05B6F20E38C240BD6F3B0AAEB92BD0EF5B2D4E63695870512F6E869C294DCBFB864C73B13B7E267DD4F3AD033FFE8738F75C4B7C43BD5471D7F104E06137C8C0E1C219A372824612E19FFE56FC491EB1C4815899DF118662A31FE6342BF874629D57DACE5442D74D522A5CEAB28F67F5F47212111E872D2EB20A4B6A2DDEE85B77892148E52E5E5D291ED8EF6B396D6C413982557BD10DB85437AB2C35CB4722DB5D20B3B34EEDF58B3E90378771393DFD544279011D93B96188"}}
   ```
6. **Car → Phone (`message=32771`, result=`0` END_SUCCESS)**：
   ```json
   {"message":32771,"payload":{"exAuthInfo":"E0740DCCFDCA206180952F831E8297C083F56C63C5FBB358B51C6ECB5A42C70A781ED07BBFED4E05B9F4AB0B1B9030D1D9FF7829A186AF2083781A26DB3D8C07866639FF3A35BD7E48145DD408E2454E0152207F7731D343620F43FECAFC28687D9EEE7C26CBE3E3FA07E47D8CB79E6203CFE113FD994E6B9E92D687319397F0B162F74CA40D3C27F47765FFCC4FC4B3AB029E5131D50F29FE39FF0C779B952B2A1BB7836F2E2221AF741197D086B5B05B2CE90CEA2E93B1216FDA218196FF3555DA4E3BD74DA67DBA113743D9E512DC92810215F4919102F5125565D140E3BDC963680F22B2DE1DEC86E879E0D6D3E4100C06AD13955138BAA8A8DDF2F841763AED205ACEDFE3E9B882D522F5AD50FDD8CBA2EED1536441C239C02B61E98A2378A2B824740DEFD6DB8FF7090B73808098B2FDABDBAF"}}
   ```
- **最终输出 16B `sessionKey`**：`4aaa3341d2f8238cefae3f118d1259df`

#### 向量 B：STS 免码重连（承接向量 A 信任库，`carSeed = "openhc-vector/sts/car"`）
1. **Phone → Car (`message=17`)**：
   ```json
   {"authForm":0,"message":17,"payload":{"challenge":"2AB36344F8A6B097DA6F42AB259C6871","epk":"E05DE08F1BAD7FBC1975CA2C1D95470220445C9E2E635D7462ACC02A3A3A4C34","operationCode":2,"version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"pkgName":"org.example.auth","serviceType":"4558414D504C45","peerAuthId":"46464545444443434242414139393838373736363535343433333232313130304646454544444343424241413939383837373636353534343333323231313030","peerUserType":"1","keyLength":"16"}}
   ```
2. **Car → Phone (`message=32785`, result=`2` PROCESSING)**：
   ```json
   {"authForm":0,"message":32785,"payload":{"authData":"8DE4C8B37E7AA95E63890BDA37170D845854865D8519914D69892D71408453942F3DF1C3DECA9310E39D4B1877884B3E5607F888D96C4930EFC4E91911DAB160C55B658CEFA5045A4D65E339446C66B15263F9B9A53249FCAD0224DE","challenge":"DD90E1D2EC67455501591F81B0AF1AC7","epk":"126B5A68A1F7027E037864E8A58ABA53A3C1874850C80D9839C723051AD28374","salt":"BBDB9EC23305E4F86AB36956756BF7F4","version":{"currentVersion":"1.0.0","minVersion":"1.0.0"},"peerAuthId":"30303131323233333434353536363737383839394141424243434444454546463030313132323333343435353636373738383939414142424343444445454646","peerUserType":"0"}}
   ```
3. **Phone → Car (`message=18`)**：
   ```json
   {"authForm":0,"message":18,"payload":{"authData":"B7342A5AD6D3C251A40901E30761194A32067DFCDC5E1FE6EBB4AD876DA7983800AC42BDA62406016F18E6F04B037707DED74FC4C0E62BF13C81D3FE568AC0AC3B1FDADF7E3AF01121B8A603687A656ADE972B9B6D9B89557286EF82"}}
   ```
4. **Car → Phone (`message=32786`, result=`0` END_SUCCESS)**：
   ```json
   {"authForm":0,"message":32786,"payload":{"authReturn":"381D82CB2C9A4C740EEFA682F64979DD513EE7BFDF8A0332AABAAC7CA3"}}
   ```
- **最终输出 16B `sessionKey`**：`1670f56a004d6fe212ec389adbc82aac`

---

## 4. DMSDP 通道（业务 20）

### 4.1 业务 20 首轮端口协商（独立 `0x7F` 短帧）

手机经 Nearby 业务 20 拿到入口端口并建立 TCP 连接后，进行**一问一答**以获取真正的 DMSDP 控制连接端口。

> [!CAUTION]
> **与 Nearby 帧头的区别**：业务 20 入口帧虽然也以 `0x7F` 开头、尾部附小端 CRC-16/ARC，但**没有 Nearby 的 `flag` 与 `flagValLen` 字段**！布局为：
> ```text
> 0x7F | EA(module) | EA(payloadLen) | payload[payloadLen] | CRC16-ARC(u16le)
> ```

- **手机请求（21 字节）**：`module = 1` (`81`)，`payloadLen = 16` (`90`)，`payload = 16 × 0x00`：
  ```text
  7F 81 90 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 19 E7
  ```
- **车机应答（21 字节）**：车机先 `bind()+listen()` 打开新的 DMSDP 控制 TCP 端口 `ctrlPort`，回 `module = 1`，`payload = 0x00 || BE16(ctrlPort) || 13 × 0x00`：
  - 测试向量（`ctrlPort = 4007 = 0x0FA7`，源自 `dmsdp-vectors.txt`）：
    ```text
    7F 81 90 00 0F A7 00 00 00 00 00 00 00 00 00 00 00 00 00 F0 84
    ```
  - 途锐示例（`ctrlPort = 40003 = 0x9C43`）：
    ```text
    7F 81 90 00 9C 43 00 00 00 00 00 00 00 00 00 00 00 00 00 C7 0D
    ```

### 4.2 DMSDP 控制帧与 AES-128-CTR 加密规则

手机连入 `ctrlPort` 后，整条控制连接（以及后续音频数据连接、UDP 保活）统一使用 **3 字节定长帧头**：

```text
+-----------+-----------------+---------------------------------------------+
| flag (1B) | length (BE16)   | payload (length bytes)                      |
+-----------+-----------------+---------------------------------------------+
```

| `flag` | 含义 | `payload` 布局 |
|---|---|---|
| `0x00` | 明文帧 | 直接为 ASCII 文本控制报文（仅用于加密切换前的首轮 `OPTIONS`/`SET_PARAMETER`/`200 OK`） |
| `0xAB` | 加密帧 | `IV[16] \|\| AES-128-CTR(key=sessionKey[0..15], iv=IV, plain)`（`length >= 17`） |

**AES-128-CTR 精确规范（全协议栈 DMSDP / Audio / HiSight / UIBC 通用）**：
- **密钥**：HiChain 产出的 `sessionKey` 前 **16 字节**（`AES-128`）。
- **IV**：**每一帧独立随机生成 16 字节**（绝不可跨帧复用同一 IV）。
- **计数器递增规则**：将 16 字节 IV 视为一个 **128-bit 无符号大端整数**，每加密/解密 16 字节明文块整体 `+1`（从 `iv[15]` 向前逐字节进位至 `iv[0]`，与 NIST SP 800-38A / OpenSSL `EVP_aes_128_ctr()` / mbedTLS `mbedtls_aes_crypt_ctr()` 默认行为 100% 一致），无填充（NoPadding）。

### 4.3 加密切换、保活与时间同步

1. **车机主动首发（明文 `flag = 0x00`）**：`accept()` 控制连接后立即发送：
   ```text
   OPTIONS * DMSDP/1.0\r\n
   CryptoVer: 1\r\n
   CryptoAbility: 222\r\n
   CryptoAlg: aes128-ctr\r\n
   UdpKA: 1\r\n
   KaRetry: 160\r\n
   LowDelay: 1\r\n
   CSeq: 1\r\n
   \r\n
   ```
   （注：若不启用 UDP 保活可将 `UdpKA` 写为 `0`。）
2. **手机协商回复（明文 `flag = 0x00`）**：发送 `SET_PARAMETER * DMSDP/1.0`，含 `CryptoVer: 1`、`CryptoSwitch: 222`、`CryptoAlg: aes128-ctr`、可选 `UdpKA: 1` & `UdpKAport: <port>`、`CSeq: <N>`。
3. **车机切换加密（铁律：先明文回 `200 OK`，再切 `0xAB`！）**：
   - 先用 **`flag = 0x00` 明文**发送：
     ```text
     DMSDP/1.0 200 OK\r\n
     CSeq: <N>\r\n
     CryptoVer: 1\r\n
     CryptoSwitch: 222\r\n
     CryptoAlg: aes128-ctr\r\n
     Platform: 0\r\n
     \r\n
     ```
   - 该条明文 200 发出后，**此后所有双向控制帧一律使用 `flag = 0xAB` 加密**！
4. **TCP 心跳保活**（加密态）：
   - 手机每秒发送 `GET_PARAMETER * DMSDP/1.0\r\nCSeq: <k>\r\n\r\n`（**不需要也不应该回 200 OK**）。
   - 收到手机心跳后，车机同步每秒发送一条 `GET_PARAMETER * DMSDP/1.0\r\nCSeq: <selfCSeq>\r\n\r\n`；若连续 10 轮（10 秒）未收到手机心跳或业务帧可判定断连。
5. **UDP 保活（当手机协商 `UdpKA: 1` 且给出 `UdpKAport` 时）**：
   - 发往 `phoneIp:UdpKAport`，载荷为 `0xAB | BE16(32) | IV[16] | AES-128-CTR(plain[16])`（共 35 字节）。
   - 明文 16 字节：前 6 字节恒为 `00 00 00 00 00 0A`；兼容模式后 10 字节全零（1s 间隔），扩展模式后 10 字节为 `0A DE 00 00 00 1E 00 00 00 00`（周期 30 → 15s 间隔）；偶数轮连发 2 包。
6. **时间同步**（加密态，用于 `mic1` 90kHz 时间戳对齐）：
   - 手机发送 `SET_PARAMETER * DMSDP/1.0` 携带 `TimeServerPort`、`TimeUsHigh`、`TimeUsLow`、`CSeq: <k>`；
   - 车机立即回仅带 `CSeq: <k>` 的 `DMSDP/1.0 200 OK\r\nCSeq: <k>\r\n\r\n`，并记录手机微秒时钟 `phoneUs = ((uint64_t)TimeUsHigh << 32) | TimeUsLow` 与本机单调时钟的偏移。

### 4.4 设备二进制记录（`$` 记录）与全部关键 JSON 模板

解密后的 `0xAB` 控制帧载荷若以 ASCII `'$'`（`0x24`）开头，则为**二进制设备记录**（否则为 `DMSDP/1.0` 文本报文，或以 `'#'` 开头的控制通道音频回退包）：

```text
+----------+---------------+----------------+-------------+------------------+
| '$'(0x24)| module (BE32) | type (s32 BE)  | len (BE16)  | data (len bytes) |
+----------+---------------+----------------+-------------+------------------+
```

> **重要**：同一条 `0xAB` 解密载荷内可能只有一条 `$` 记录；重连新建控制连接时必须重置 `localInfoSent` 等设备会话状态。

#### 4.4.1 `module = 3, type = -1 (0xFFFFFFFF)`：设备与服务管理

`data` 以 **`EA(cmd)`** 开头，后接命令体：

| `cmd` | 方向 | 命令体格式 | 车机精确行为 |
|---:|---|---|---|
| `101` | 双向 | UTF-8 JSON（DeviceInfo） | 首次收到手机 `101` 时回发车机 `101`（**每条控制连接仅回一次**防回声）；解析手机 `deviceId` 与版本号（判断 HiCar 版本是否 `>= 15` 以决定音频 TCP/UDP） |
| `104` | 手机 → 车机 | `BE32(serviceMask)`（4B） | 按位命中逐条回发 `cmd = 102` ServiceInfo：<br>`bit3 (0x08)` = `display1`、`bit2 (0x04)` = `speaker1`、`bit1 (0x02)` = `mic1`（顺序：display → speaker → mic） |
| `102` | 双向 | UTF-8 JSON（ServiceInfo） | 车机响应 `104` 上报自身服务能力；收到手机 `102` 仅记录不回 |
| `103` | 手机 → 车机 | `BE32(action) \|\| serviceJSON` | 服务状态变化通知，记录不回 |
| `105` | 手机 → 车机 | `BE32(reason)` | 断开原因通知，记录不回 |

**① 车机 DeviceInfo（`module=3, type=-1, cmd=101`）——途锐 CR7 完整 JSON 模板**  
（字段顺序与 OpenHC `DeviceMessageHandler.kt:89-113` 一致；`5002: true` 依据 `HiPlay` 实车验证——缺失会导致手机不触发 `mic1`）：

```json
{
  "deviceId": "<64B车机大写Hex>",
  "deviceName": "VW Touareg",
  "deviceType": 4,
  "bluetoothMac": "02:4F:48:43:00:01",
  "btName": "VW Touareg",
  "localIp": "192.168.66.150",
  "remoteIp": "<手机IPv4>",
  "port": -1,
  "businessId": 1,
  "properties": {
    "1005": 1664,
    "1006": 736,
    "1012": 1664,
    "1013": 736,
    "1011": 260,
    "1015": 60,
    "1014": 1,
    "2003": "00040A04",
    "5002": true
  }
}
```
> **属性键精确含义**：`1005/1006` = 视频宽高（`1664×736`）、`1012/1013` = 屏幕物理宽高（`1664×736`）、`1011` = DPI（`260` → 逻辑宽 `1664 / (260/160) = 1024 vp > 840 vp`，精准触发 HarmonyOS `lg` 宽屏卡片布局）、`1015` = 帧率（`60`）、`1014` = 编码器（`1` = H.264 锁定）、可选 `1016` = GOP / `1017` = bitrate、`2003` = 完整 8 位车型码（`"00040A04"`）、`5002` = `true`（启用麦克风服务触发开关）、`deviceType = 4`（车机）、`businessId = 1`（注意不是 20）。

**② `display1` ServiceInfo（`cmd = 102, serviceType = 8`）完整 JSON 模板**：
```json
{
  "deviceId": "<64B车机大写Hex>",
  "deviceName": "VW Touareg",
  "serviceType": 8,
  "serviceId": "display1",
  "properties": {
    "4001": 1.625,
    "1009": 1664,
    "1010": 736
  },
  "status": {}
}
```
> 注：`4001` = 逻辑像素密度 `dpi / 160.0 = 260 / 160.0 = 1.625`；`1009/1010` = 屏幕宽高 `1664/736`。

**③ `speaker1` ServiceInfo（`cmd = 102, serviceType = 4`）完整 JSON 模板**：
> [!CAUTION]
> **两个致命 JSON 坑（`OpenHC` `DeviceMessageHandler.kt` & `HiPlay` `HICAR_AUDIO.md`）**：
> 1. `properties["2102"]` 的值是**转义后的 JSON 字符串**（不是嵌套对象），且 `2005`/`2004`/`2003` 三个空串属性须保留顺序！
> 2. 多路音频分流键必须用具名键 **`"MultiAudioBusCap": "true"`** 与 **`"MultiAudioBusPolicy": "8:4096:1"`**（值均为字符串，切勿写成数字键 `"1000"`/`"1001"` 或布尔值）。

- **AAC 推荐配置**（`codecs: []`、`profiles: []`，全机型最稳，输出 48kHz 立体声 ADTS AAC，适配 FAAD2 解码）：
  ```json
  {
    "deviceId": "<64B车机大写Hex>",
    "deviceName": "VW Touareg",
    "serviceType": 4,
    "serviceId": "speaker1",
    "properties": {
      "2005": "",
      "2004": "",
      "2003": "",
      "2102": "{\"codecs\":[],\"currentVolume\":{\"a\":false},\"extendInfo\":{\"MultiAudioBusCap\":\"true\",\"MultiAudioBusPolicy\":\"8:4096:1\"},\"profiles\":[],\"soundEffect\":0}"
    },
    "status": {}
  }
  ```
- **PCM 可选配置**（将 `2102` 内 `codecs` 改为 `[1]`、`profiles` 改为 `[{"sampleRate":48000,"channel":12,"format":1}]`，其中 `channel: 12` = 立体声、`format: 1` = 16-bit PCM；注意部分纯血鸿蒙机型在声明 PCM 时可能仍发 AAC 或静音噪声，因此接收端必须按 §4.5 载荷嗅探动态识别）。

**④ `mic1` ServiceInfo（`cmd = 102, serviceType = 2`）完整 JSON 模板**：
```json
{
  "deviceId": "<64B车机大写Hex>",
  "deviceName": "VW Touareg",
  "serviceType": 2,
  "serviceId": "mic1",
  "properties": {
    "2005": "",
    "2004": "",
    "2003": "",
    "2102": "{\"codecs\":[1],\"currentVolume\":{\"a\":false},\"extendInfo\":{},\"profiles\":[{\"sampleRate\":16000,\"channel\":16,\"format\":1}],\"soundEffect\":0}"
  },
  "status": {}
}
```
> 注：`sampleRate: 16000`、`channel: 16` = 单声道（`CHANNEL_IN_MONO`；立体声为 `12`）、`format: 1` = 16-bit LE PCM、`codecs: [1]`（`2102` 中 `1 = PCM, 0 = AAC`）。

#### 4.4.2 `module = 5, type = -1`：HiSight 控制端口通告

手机下发视频投屏控制端口的二进制载荷：
```text
data = EA(101) || EA(hisightRtspPort)
```
- `EA(101) = 0xE5`；例如 `hisightRtspPort = 41129` → `EA(41129) = 29 41 82`，完整 `data` 为 `E5 29 41 82`。
- 收到此消息后，车机立即**主动 TCP 连接 `phoneIp:hisightRtspPort`** 启动第 5 章 HiSight 流程！

#### 4.4.3 `module = 4`（音频焦点）与 `module = 1`（导航/通话/语音状态）

| `module` | `type` | 方向 | 载荷格式 | 精确含义 |
|---:|---:|---|---|---|
| `4` | `1..4` | 手机 → 车机 | 十进制 ASCII `USAGE_*`（如 `"1"`） | 手机请求焦点：`type` 1=长期、2=短暂、3=短暂压低（Duck）、4=短暂独占；用途 `1/14`=媒体、`12`=导航、`2/3`=通话、`6`=铃声、`4/5/7..11/13/16..18`=提示/语音 |
| `4` | `5` | 手机 → 车机 | 十进制 ASCII `USAGE_*` | 手机放弃该用途音频焦点 |
| `4` | `14` / `16` | 手机 → 车机 | UTF-8 JSON `{"contentType":2,"focusType":3,"usage":12}` | 多路分流后的单路焦点（数字可能被手机写成字符串，须双兼容！`focusType` 1..4=请求，5=放弃） |
| `4` | `15` | 手机 → 车机 | UTF-8 JSON（含 `multiPolicy`） | 手机下发多路音频分流策略 |
| `4` | `57` | 手机 → 车机 | 忽略 | 放弃全部音频焦点 |
| `4` | `1 / -1 / -2 / -3` | **车机 → 手机** | 车机 `deviceId` UTF-8（64B） | 车机向手机回告焦点变化（`1` 获得、` -1` 永久失去、`-2` 短暂失去、`-3` 失去且可压低） |
| `1` | `503` | 手机 → 车机 | UTF-8 JSON `{"navFocus":"HICAR"\|"HICAR_STOP","navPackageName":"..."}` | 导航播报焦点事件（可用于实车混音/单路音频导航压低策略） |
| `1` 或 `4` | `504` | 手机 → 车机 | UTF-8 JSON `{"callState":0\|1\|2}`（兼容字符串） | 通话状态（`0` 空闲、`1` 来电/响铃、`2` 通话中） |
| `1` 或 `4` | `505` | 手机 → 车机 | UTF-8 JSON `{"voiceState":0\|1\|...}`（兼容字符串） | 手机小艺语音助手状态（`0` 空闲、非 `0` 活跃） |

### 4.5 `speaker1` 下行音频数据会话与 4 种分包格式

> [!CAUTION]
> **服务类型号段坑**：在 `cmd=102` 服务声明里 `speaker1` 的 `serviceType = 4`，但在 DMSDP 控制通道文本报文（`SET_PARAMETER`/`200 OK`/`SETUP`）中 **`ServiceType` 固定写 `3`**！

1. **会话建立（Simple 流程，无 PLAY）**：
   - 手机在加密控制通道发 `SET_PARAMETER * DMSDP/1.0`，携带 `ServiceID: speaker1`, `ServiceType: 3`, `DataSessionID: <id>`, `Simple: 1`, `ParaAudio: SampleRate=48000;Format=16;ChannelNum=2;Codec=0`, `CSeq: <N>`，正文 `msdp_trigger_method: OPTIONS`。
   - 车机先回 `200 OK`（头部顺序：`ServiceID`, `ServiceType: 3`, `DataSessionID`, `CSeq: <N>`）。
   - 车机打开数据端口 `P`（HiCar 主版本 `>= 15` 优先 TCP `bind+listen`；`< 15` 或连续两次 TCP 200 后 5s 不连则降级 UDP）。
   - 车机主动发 `SETUP`（头部严格按此顺序；**UDP 时不写 `TCP` 头，绝不写 `TCP: 0`；Transport 无论 TCP/UDP 均写 `RTP/AVP/UDP`，且第二个 RTCP 端口必须写 `-1`，写单端口会被手机判成 `0` 并返回 `-4` 失败！**）：
     ```text
     SETUP * DMSDP/1.0\r\n
     ServiceID: speaker1\r\n
     ServiceType: 3\r\n
     DataSessionID: <id>\r\n
     CSeq: <selfCSeq>\r\n
     Simple: 1\r\n
     CryptoVer: 1\r\n
     CryptoAbility: 222\r\n
     CryptoAlg: aes128-ctr\r\n
     Fillp: 0\r\n
     TCP: 1\r\n
     Codec: 1\r\n
     Transport: RTP/AVP/UDP;unicast;client_port=<P>--1\r\n
     \r\n
     ```
     > 注：`SETUP` 的 `Codec` 是压缩标志：**`0 = PCM, 1 = AAC`**（与 `ParaAudio` 相反！见 §4.6）。
   - 手机回 `200 OK` 后主动连车机端口 `P` 推送音频帧；拆除时手机发 `SET_PARAMETER`（正文 `msdp_trigger_method: TEARDOWN`），车机回 `200 OK` 并关闭端口 `P`。

2. **下行帧外壳与 SSRC 分路**：
   - 正常外壳与控制通道一致：`0xAB | BE16(len) | IV[16] | AES-128-CTR(RTP)`（`OpenHC` 兼容自动嗅探 `BE32`/`BE16`/`$ch` 等帧头并锁定连续 3 个合法 RTP 包）。
   - 标准 12B RTP 头解析后，SSRC（32-bit BE）：
     - **高 16 位**：音频用途 `usage = ssrc >> 16`（如 `2` 通话、`6` 铃声、`12` 导航、`0` 走流号默认）。
     - **低 12 位**：流号 `busId = ssrc & 0x0FFF`（基址 `1000`：`1008` = bus 8 媒体音乐，`1000` = bus 0 分流导航/提示音）。

3. **下行 RTP 载荷 4 种封装的精确判定顺序（`AudioDepacketizer.kt` + `HiCarAudioPayload.kt`）**：

   设剥离 RTP 头后的载荷为 `p[0..L-1]`，**必须严格按以下 4 级优先级判定**：

   | 优先级 | 封装类型 | 精确判定条件 | 拆包与路由动作 |
   |---:|---|---|---|
   | **1** | **12B 头 + 数据 + 4B LE 尾标路号**（HarmonyOS NEXT 多路分流常见） | `L > 16` 且 `p[0] == 0x00` 且 `p[1] ∈ {1, 2, 3}` 且 `p[2] == 0x01` 且 `p[3] != 0x00` | 剥离前 12B 头与末尾 4B 小端 `trailerBus = u32le(p[L-4..L-1])`（例如 `8` 或 `4096`），取中间 `p[12..L-5]`（**此时头内 `p[10..11]` 长度字段不作数**）。路号覆盖 SSRC：`bus = (1000 + trailerBus) & 0x0FFF`（`8→1008` 媒体，`4096→1000` 导航）。中间数据再按 ADTS 同步字判 AAC/PCM |
   | **2** | **12B 头 + ADTS（AAC）** | `L > 19` 且 `p[0] == 0x00` 且 `p[1] ∈ {1, 2, 3}`，设 `declared = BE16(p[10..11])`，满足 `L - 12 - declared ∈ [0..16]` 且 `p[12..]` 含合法 ADTS 同步头且 ADTS 帧长 `== declared` | 剥离前 12B，取 `p[12 .. 12+declared-1]` 送 FAAD2 解码 |
   | **3** | **裸 ADTS（AAC）** | `L >= 7` 且 `p[0] == 0xFF` 且 `(p[1] & 0xF6) == 0xF0` 且采样率索引 `((p[2]>>2)&0xF) <= 12` 且 ADTS 帧长 `∈ [hdrLen .. L]`（`hdrLen = (p[1]&1)?7:9`） | 直接将 `p[0..frameLen-1]` 送 FAAD2 解码 |
   | **4** | **12B 头 + PCM / 裸 PCM** | 若符合 12B 头且 `declared = BE16(p[10..11])` 为正偶数且 `L - 12 - declared ∈ [0..16]` → 剥离前 12B 取 `declared` 字节；否则作为裸 16-bit LE PCM | 交由 QNX PCM 播放器输出（可用相邻采样平均绝对差 `< 13000` 做噪声静默保护） |

4. **鸿蒙 3.0 / 4.x 控制通道音频回退（`ControlChannelAudio.kt`）**：
   - 老版本手机若直接把声音塞进加密控制通道：解密后载荷首字节为 `'#'`（`0x23`），偏移 `5..7` 为魔数 `FE DC BA`，偏移 `8` 为服务类型（`3` 扬声器、`10` 铃声、`13` 通话扬声器），经 18B 片头重组 + 14B/18B 组头后得 48kHz 立体声 16-bit LE PCM。

### 4.6 `mic1` 上行音频数据会话与反转 Codec 枚举

> [!CAUTION]
> **致命反转 Codec 枚举坑（`HiPlay/docs/HICAR_MIC_RESEARCH.md` & `OpenHC/MicSession.kt`）**：
> - 在手机 `ParaAudio` 头部和车机 `2102` 属性 JSON 中：**`1 = PCM`，`0 = AAC`**（编解码器枚举号）。
> - 在车机回复手机的 `OPTIONS`（以及 `speaker1` 的 `SETUP`）头部 `Codec:` 中：**`0 = PCM`，`1 = AAC`**（是否压缩标志位：`compressedFlag`）！
> 写反将导致手机按 AAC 解 PCM（或按 PCM 播 AAC），小艺语音全程哑巴或杂音！

1. **会话建立流程（车机当 TCP Server，手机来连）**：
   - 手机发加密 `SET_PARAMETER * DMSDP/1.0`：`ServiceID: mic1`, `ServiceType: 2`, `DataSessionID: <id>`, `Simple: 1`, 可选 `ParaAudio: SampleRate=16000;Format=16;ChannelNum=1;Codec=1`（无 `Codec` 时按 `rate*ch*bits <= 520000` 判 PCM），`CSeq: <N>`，正文 `msdp_trigger_method: OPTIONS`。
   - 车机先回 `200 OK`（`ServiceID: mic1`, `ServiceType: 2`, `DataSessionID`, `CSeq: <N>`）。
   - 车机紧接着主动发 **`OPTIONS * DMSDP/1.0`**（头部顺序严格如下）：
     ```text
     OPTIONS * DMSDP/1.0\r\n
     ServiceID: mic1\r\n
     ServiceType: 2\r\n
     DataSessionID: <id>\r\n
     CSeq: <selfCSeq>\r\n
     CryptoVer: 1\r\n
     CryptoAbility: 222\r\n
     CryptoAlg: aes128-ctr\r\n
     Fillp: 0\r\n
     TCP: 1\r\n
     Codec: 0\r\n
     Simple: 1\r\n
     \r\n
     ```
     （上面 `Codec: 0` 表示 PCM；若手机要求 AAC 则写 `Codec: 1`。）
   - 手机随后发 `SETUP * DMSDP/1.0` 带 `Transport: RTP/AVP/UDP;unicast;client_port=<P>-<Q>` 与 `CSeq: <M>`。
   - 车机 `bind()+listen()` 打开新的 TCP 端口 `S`，回 `200 OK`：
     ```text
     DMSDP/1.0 200 OK\r\n
     ServiceID: mic1\r\n
     ServiceType: 2\r\n
     DataSessionID: <id>\r\n
     CSeq: <M>\r\n
     Transport: RTP/AVP/UDP;unicast;client_port=<P>-<Q>;server_port=<S>--1\r\n
     \r\n
     ```
   - 手机连上 `carIp:S` 后，车机即开始推流！
2. **上行 RTP 打包布局（`MicPacketizer.kt`）**：
   - 外壳：`0xAB | BE16(16 + rtpLen) | IV[16] | AES-128-CTR(RTP)`（单帧总加密体上限 `1500` 字节）。
   - RTP 头（12B）：`b0 = 0x80`，`b1 = (marker ? 0x80 : 0) | PT`，`BE16(seq++)`，`BE32(ts90k)`（起点优先用手机时间同步时钟 `phoneUs * 9 / 100`，每块按采样数递增 `samples * 90000 / sampleRate`），`SSRC = 0x0000044C`（固定流号 1100，用途 0）。
   - **PCM（`PT = 0`）**：单块上限 `4096` 字节，按每片最多 `1024` 字节切片；每片载荷前加 **12 字节分片头**（末片或单片置 `M=1`，其余 `M=0`）：
     | 偏移 | 长度 | 值 |
     |---:|---:|---|
     | `0` | 1B | `0x00` |
     | `1` | 1B | 分片位置：`1` = 首片（或唯一一片），`2` = 中间片，`3` = 末片 |
     | `2..3` | 2B | `0x0000` |
     | `4..5` | 2B | `BE16(fragIndex)`（从 0 起） |
     | `6..9` | 4B | `0x00000000` |
     | `10..11` | 2B | `BE16(fragBytes)`（本片 PCM 数据字节数） |
   - **AAC（`PT = 96`）**：单个带 7B ADTS 头的 AAC-LC 帧（`<= 1472` 字节）装一包，置 `M = 1`，无 12B 分片头。

### 4.7 车辆事件（日夜模式 / 方向盘按键 / 车速 / 语音）实证边界说明

经全面检索 `OpenHC` 与 `HiPlay` 全部源码及实车日志，按**零猜测原则**将车辆事件分为「已源码实证」与「开源参考未包含」两类：

1. **已源码逐字节实证的事件**：
   - **方向盘媒体/通话按键**：走 **第 5 章 HiSight UIBC 回控通道**（§5.4），通过 Android KeyCode 发送 `KEY_DOWN (3)` / `KEY_UP (4)`。无需额外协商的基础键包含：主页 `3`（注：OpenHC 基础键集合见 §5.4）、返回 `4`、接听 `5`、挂断 `6`、方向/确认 `19..23`、音量 `24..25`、媒体 `85(播放/暂停), 86(停止), 87(下一首), 88(上一首), 89(快退), 90(快进), 126(播放), 127(暂停)`。
   - **手机导航焦点 / 通话状态 / 语音助手状态**：走 DMSDP `$` 记录 `module=1 type=503/504/505`（及 `module=4` 音频焦点），见 §4.4.3。
2. **开源参考未包含（严禁臆造线协议字节）的扩展事件**：
   - **车机日夜模式（Day/Night）、实时车速（Speed/DrivingState）、传感器（GPS/档位）及小艺物理语音键（DMSDP 专用指令）**：`OpenHC` 与 `HiPlay` 源码中**均未实现也未抓包验证**其 DMSDP 自定义 `module 1` 上行 JSON 协议（`HiPlay` 实车日志仅观察到手机下行了未知的 `module 1` type `17/500/502/519/523` 且均忽略不影响完整投屏/音频/麦克风/触控）。
   - **Phase 2 C11 建议**：对未确认的 `module 1` 手机下行记录一律日志记录并静默忽略；**切勿**臆造日夜/车速 DMSDP 报文发给手机（避免触发手机解析异常断链）。若后续在实车对 `com.huawei.hicar` 抓包获得确切 `module 1` 日夜/车速 JSON，再增补本节。

---

## 5. HiSight 视频与 UIBC 反控

### 5.1 连接建立顺序与 RTSP 控制通道封装

收到 DMSDP `module=5, cmd=101` 通告的 `hisightRtspPort` 后，**全部 3 条 HiSight TCP 连接均由车机作为 TCP Client 主动连接 `phoneIp`**，并严格遵守以下顺序：
1. 车机主动 TCP 连接 `phoneIp:hisightRtspPort`（RTSP 控制通道）完成协商至 `SETUP 200 OK`；
2. 车机主动 TCP 连接 `phoneIp:videoPort`（来自 `SETUP 200 OK` 的 `server_port=`）；
3. 若 `SETUP 200 OK` 给出了 `remotectl_port=`，**待视频连接成功后再**主动 TCP 连接 `phoneIp:remotectlPort`（UIBC 回控通道）；
4. 两条数据通道均就绪后，车机在 RTSP 控制通道发送 `PLAY`。

**RTSP 控制通道帧封装**（`ControlFraming.kt`）：
```text
+--------------------+-----------------------------------------------------+
| length (BE32, 4B)  | payload (length bytes, 1 <= length <= 65000)        |
+--------------------+-----------------------------------------------------+
```
- **注意无 `0xAB` 标志字节**！
- **明文阶段**：初始连接后为明文 ASCII RTSP 报文。
- **加密切换点**：车机发送明文 `ANNOUNCE` → 收到手机明文 `200 OK` → 收到手机明文 `ANNOUNCE`（选定 `aes128ctr`）→ **车机发完明文 `200 OK` 回复手机 `ANNOUNCE` 后，双向立即切换为加密态**：`payload = IV[16] || AES-128-CTR(sessionKey[0..15], IV, ascii_rtsp)`！

### 5.2 完整 RTSP 报文交互模板与非标准语法坑

> [!WARNING]
> **必须严格照抄的 6 处非标准 RTSP 写法（`OpenHC` `RtspTemplates.kt` & `HiPlay` 实车验证）**：
> 1. **`Date:` 非 RFC 格式**：本地时间 `yyyy-MM-dd HH:mm:ss AM/PM EEE`（**24 小时制** + `AM`/`PM` 以 12 点为界 + 3 字母英文星期），如 `2026-12-12 13:04:05 PM Sat`。
> 2. **`Cseq:` 与 `CSeq:` 混用**：车机 `200 OK` 与 `OPTIONS` 写 `Cseq:`，其余请求（`ANNOUNCE`/`SETUP`/`PLAY`/`TEARDOWN`）写 `CSeq:`；**解析手机报文时所有头名必须大小写不敏感**！
> 3. **头名允许下划线与点号**：手机会发 `his_heartbeat` 等含 `_` 的头部，解析正则须放宽至 `[A-Za-z][A-Za-z0-9._-]*`。
> 4. **无 `DESCRIBE` 报文**：HiSight 投屏协议（类似 Miracast WFD）**不使用 `DESCRIBE`**，能力交换全部经由 `OPTIONS` → `GET_PARAMETER` → `SET_PARAMETER` 完成！
> 5. **容错与回 200 铁律**：部分鸿蒙 4.2/MagicOS 手机会跳过 `OPTIONS` 直接发 `GET_PARAMETER`；投屏期间手机发的未知 `SET_PARAMETER`（如 `PAUSE`/`PLAY`/`SEND_EVENT_CHANGE`/心跳）或单条非关键头异常的请求，**必须回 `200 OK`**，切勿断开视频会话！
> 6. **`his_uibc_capability` 恒声明**：`GET_PARAMETER` 发生在 UIBC socket 建立之前，必须无条件声明 `his_uibc_capability`，否则手机虽然仍会给 `remotectl_port`，但会静默丢弃所有触摸事件！

**完整交互序列与逐字节报文模板（行尾一律 `\r\n`）**：

1. **车机 → 手机（明文）：`ANNOUNCE`**（`CSeq` 固定 `1`）：
   ```text
   ANNOUNCE * RTSP/1.0\r\n
   CSeq: 1\r\n
   Content-Type: text/parameters\r\n
   Content-Length: 55\r\n
   \r\n
   encrypt_description: encrypt_list=aes128ctr;version=1\r\n
   ```
2. **手机 → 车机（明文）**：`RTSP/1.0 200 OK`；随后手机发明文 `ANNOUNCE`（正文确认 `aes128ctr`）。
3. **车机 → 手机（明文，发完后双向切 AES-128-CTR！）**：
   ```text
   RTSP/1.0 200 OK\r\n
   Date: <yyyy-MM-dd HH:mm:ss AM/PM EEE>\r\n
   Cseq: <phoneCSeq>\r\n
   \r\n
   ```
4. **加密态 `OPTIONS` 互探**：
   - 收到手机 `OPTIONS` 时，车机回带 `Public` 头的 `200 OK`，并紧接着发本机 `OPTIONS`：
     ```text
     RTSP/1.0 200 OK\r\n
     Date: <date>\r\n
     Cseq: <phoneCSeq>\r\n
     Public: hisight1.1, GET_PARAMETER, SET_PARAMETER\r\n
     \r\n
     ```
     ```text
     OPTIONS * RTSP/1.0\r\n
     Date: <date>\r\n
     Cseq: <selfCSeq>\r\n
     Require: hisight1.1\r\n
     \r\n
     ```
5. **手机 → 车机：`GET_PARAMETER`**（正文每行一个待查询参数名），**车机按查询顺序回 `200 OK`（注意无 `Date:` 头！）**：
   - 途锐 CR7 完整支持项映射表（查询到哪几项就按原顺序输出哪几项，未实现项省略）：
     ```text
     RTSP/1.0 200 OK\r\n
     Cseq: <phoneCSeq>\r\n
     Content-Type: text/parameters\r\n
     Content-Length: <bodyLen>\r\n
     \r\n
     his_version: 1.1\r\n
     his_video_formats: codecs 1;fps 60;dpi 260;scr-w 1664;scr-h 736;width 1664;height 736\r\n
     his_feature: input_feature_set=;\r\n
     his_device_type: device_type 4;subtype 0;\r\n
     his_uibc_capability: input_category_list=GENERIC;generic_cap_list=left_point_down, left_point_up, left_move, left_key_down, left_key_up;\r\n
     ```
6. **手机 → 车机：`SET_PARAMETER`**（含能力选择 `his_video_formats` / `his_uibc_capability` / `his_presentation_url` 以及 `his_trigger_method: SETUP`）：
   - 车机记录手机选定的输入事件集合（`generic_cap_list`）及是否含 `source_device_type 7`（见 §5.4），回普通 `200 OK`（带 `Date:` 与 `Cseq:`）。
   - 遇到 `his_trigger_method: SETUP` 时，车机发 **`SETUP`**（**走 TCP 仍固定写 `RTP/AVP/UDP;unicast;client_port=0`**）：
     ```text
     SETUP * RTSP/1.0\r\n
     CSeq: <selfCSeq>\r\n
     Transport: RTP/AVP/UDP;unicast;client_port=0\r\n
     \r\n
     ```
7. **手机 → 车机：`SETUP 200 OK`**，头部示例：
   ```text
   Transport: RTP/AVP/UDP;unicast;client_port=0;server_port=41130;remotectl_port=41131
   ```
   - 解析 `server_port=`（视频端口）与可选 `remotectl_port=`（UIBC 端口）；按顺序连上视频 TCP、再连上 UIBC TCP。
8. **车机 → 手机：`PLAY`**（**`client_port` 固定 `-1`，不带 `Session` 头！**）：
   ```text
   PLAY * RTSP/1.0\r\n
   CSeq: <selfCSeq>\r\n
   Transport: RTP/AVP/UDP;unicast;client_port=-1\r\n
   \r\n
   ```
9. **拆除：`TEARDOWN`**（收到手机 `SET_PARAMETER` `his_trigger_method: TEARDOWN` 回 200 后发出，或车机主动断开时发出；注意 `OpenHC` 模板方法后为**两个空格**）：
   ```text
   TEARDOWN  RTSP/1.0\r\n
   CSeq: <selfCSeq>\r\n
   \r\n
   ```

### 5.3 HiSight 视频流通道逐字节解包规范

车机连上 `phoneIp:videoPort` 并发送 `PLAY` 后，手机持续推送以下二进制流（`VideoDepacketizer.kt`）：

```text
TCP 流循环:
+-------------------+---------------------------------------------------------+
| rtpLen (BE32, 4B) | RTP Packet (rtpLen bytes, 12 <= rtpLen <= 10 MiB)       |
+-------------------+---------------------------------------------------------+

单个 RTP Packet:
+------------------+--------------------+-------------------------+-----------+
| Fixed Header 12B | CSRC (4*CC bytes)  | [ExtHdr 4B + ExtBytes]  | RTP载荷   |
+------------------+--------------------+-------------------------+-----------+

按 M(marker)=1 拼接完整的明文 PES 包:
+------------------------------------------+----------+-----------------------+
| 明文 PES Header (14B 或 15+hdrData B)     | IV (16B) | AES-128-CTR(H.264 ES) |
+------------------------------------------+----------+-----------------------+
```

**逐字节偏移与非标准陷阱清单（全部核实自 `VideoDepacketizer.kt`）**：

1. **RTP 固定头（12 字节）**：
   - `b[0]`：`V = b[0] >> 6` 必须 `== 2`；`P = (b[0] >> 5) & 1` 必须 `== 0`；`X = (b[0] >> 4) & 1`；`CC = b[0] & 0x0F`。
   - `b[1]`：`M = (b[1] >> 7) & 1`（`1` 表示当前 PES 结束，触发解密并交付一帧 Access Unit）；`PT = b[1] & 0x7F` 必须 `== 96`。
   - `b[2..3]`：`BE16(seq)` —— **非标准回绕：`seq` 在 `64999` 之后回绕到 `0`（不是 65535！）**，即 `expected = (lastSeq == 64999) ? 0 : (lastSeq + 1)`。
   - `b[4..7]`：`BE32(rtpTimestamp)`（同一 PES 内必须不变）。
   - `b[8..11]`：`BE32(ssrc)`（同一视频连接内必须不变）。
2. **RTP 扩展头（仅当 `X == 1` 时存在，非标准字节单位！）**：
   - `ext[0..1]`：`BE16(profile)`，必须满足 `(profile & 1) == 1`。
   - `ext[2..3]`：`BE16(extLen)` —— **单位是字节（bytes），不是 RFC 3550 的 32-bit words！切勿乘以 4！** 跳过 `extLen` 字节即为 RTP 载荷。
3. **序号跳变与断档重同步（绝不可判致命断连！）**：
   - 手机拥塞时会直接丢弃队列中的 P 帧跳发 IDR 帧，导致 `seq != expected`。
   - 处理方法：丢弃当前拼了一半的 PES 缓冲，置 `resyncing = true`；此后丢弃一切不以合法 PES 头开头（`len >= 14 && p[0..2] == 00 00 01 && p[6] == 0x84 && (p[7] & 0x80) != 0`）的包，直到找到新 PES 首包恢复拼接。
4. **明文 PES 头（14 字节基础，含非标准 `0x8E` 扩展偏移！）**：
   - `p[0..2]`：起始码固定 `00 00 01`。
   - `p[3]`：`stream_id`（通常 `0xE0`）。
   - `p[4..5]`：`BE16(pesLen)`；若非 `0`，则须满足 `pesLen + 6 == totalPesBytes`（`0` 表示不限长）。
   - `p[6]`：固定 **`0x84`**。
   - `p[7]`：`flags`，最高位 `(flags & 0x80)` 必须为 `1`（携带 PTS）。
   - `p[8]`：`headerData`（PES 头部附加数据长度字段）。
   - `p[9..13]`：5 字节 MPEG-2 33-bit PTS（90 kHz）：
     ```c
     uint64_t pts90k =
         (((uint64_t)(p[9]  & 0x06u)) << 29) |
         (((uint64_t)(p[10] & 0xFFu)) << 22) |
         (((uint64_t)(p[11] & 0xFEu)) << 14) |
         (((uint64_t)(p[12] & 0xFFu)) << 7)  |
         (((uint64_t)(p[13] & 0xFEu)) >> 1);
     ```
   - **ES 起点 `esOffset` 计算（非标准！）**：
     ```c
     size_t esOffset = 14;
     if ((flags & 0x01u) && headerData > 0) {
         // 必须校验 headerData != 1 且 p[14] == 0x8E
         // 注意：是 15 + headerData，不是 MPEG-2 标准的 9 + headerData！
         esOffset = 15 + headerData;
     }
     ```
5. **AES-128-CTR 解密出 Annex-B H.264 ES**：
   - `IV[16] = p[esOffset .. esOffset + 15]`（每个 PES/帧独立随机 16B IV）。
   - `cipher = p[esOffset + 16 .. totalPesBytes - 1]`（长度必须 `>= 1`）。
   - 使用 `sessionKey[0..15]` 与该 16B IV 做 AES-128-CTR 解密，直接得到标准 **Annex-B（`00 00 00 01` 起始码）H.264 NAL Unit 流**（含 SPS/PPS/IDR/P 帧），可直接喂入硬件解码器！
   - **分辨率权威铁律**：手机实际编码分辨率可能与车机声明略有差异（如 16 对齐补边），**视频渲染比例与 UIBC 触控坐标空间必须跟随 H.264 SPS / 解码器实际输出宽高**！

### 5.4 UIBC 回控通道逐字节封包规范

车机连上 `phoneIp:remotectlPort` 后，所有触摸、方向盘按键和文本输入共用同一套加密封包格式（`UibcEncoder.kt` + `HiCarUiInput.kt`）：

```text
+------+--------------+--------------------+----------+-----------------------------------------+
| 0x00 | category(1B) | totalLen (BE16)    | IV (16B) | AES-128-CTR( 0xFF×6 || body[bodyLen] )  |
+------+--------------+--------------------+----------+-----------------------------------------+
```
- `totalLen` = **整包总字节数（包含前 4B 头 + 16B IV + 6B `0xFF` + `bodyLen`）** = `26 + bodyLen`。
- `category`：`0` = `GENERIC`（触控与按键）；`2` = `VENDOR`（成文 UTF-8 文本输入）。
- 加密前明文前缀：固定 **6 字节 `FF FF FF FF FF FF`**，紧跟 `body`。

#### 5.4.1 触控事件 `body`（`category = 0`，单指 / 双指 / 多指）

设触点数 `N ∈ [1..10]`，偶数对齐补齐字节 `pad = (4 + 5 * N) % 2`（`N` 为奇数时 `pad = 1` 末尾补 1 字节 `0x00`；`N` 为偶数时 `pad = 0`），`bodyLen = 4 + 5 * N + pad`：

| 偏移 | 长度 | 字段 | 精确值 |
|---:|---:|---|---|
| `0` | 1B | `action` | `0` = `DOWN`（首指按下），`1` = `UP`（结束抬起），`2` = `MOVE`（移动 / 多指增减） |
| `1..2` | 2B | `innerLen` | `BE16(1 + 5 * N + pad)`（即 `bodyLen - 3`） |
| `3` | 1B | `count` | 触点个数 `N`（`1..10`） |
| `4 + 5*i` | 1B | `point[i].id` | 触点 ID（`0..31`，**必须按 `id` 严格升序排列且不可重复**） |
| `5 + 5*i` | 2B | `point[i].x` | `BE16(x)`（`0 <= x < decoderWidth`） |
| `7 + 5*i` | 2B | `point[i].y` | `BE16(y)`（`0 <= y < decoderHeight`） |
| 末尾（若 `pad=1`） | 1B | `padding` | `0x00` |

> [!CAUTION]
> **多指快照状态机铁律（`UibcEncoder.kt:26-30`）**：
> HiCar UIBC 触摸采用**当前全部按着触点的完整快照语义**，而非 Android 单指增量事件：
> 1. **`DOWN (0)`** 只能在当前无按下触点时发送（单指按下 `N=1`，或极少数同时落指）；
> 2. **双指缩放 / 增减手指全程发 `MOVE (2)`**：例如手势已有指 0 按下，指 1 落下时发 `MOVE` 带 `[指0, 指1]`（`N=2`）；双指移动发 `MOVE` 带 `[指0, 指1]`；指 1 先抬起仅剩指 0 时，仍发 `MOVE` 带 `[指0]`（`N=1`），手机通过对比快照自动识别新指按下与旧指抬起；
> 3. **`UP (1)` 只能带恰好 1 个当前按着的点（`N == 1`）**，代表整组手势结束！**若发 `N > 1` 的 `UP`，手机会将其误当成 `MOVE` 导致手指永久卡死在屏幕上！**
> 4. **坐标范围**：`x`/`y` 必须映射至 **H.264 解码器实际输出宽高**（不是车机屏幕分辨率或声明值）。
> 5. **单指示例明文 `body`（`N=1`, `id=0`, `x=832 (0x0340)`, `y=368 (0x0170)`, `pad=1`, `bodyLen=10`）**：
>    - `DOWN`: `00 00 07 01 00 03 40 01 70 00`（整包 `totalLen = 26 + 10 = 36 = 0x0024`）
>    - `MOVE`: `02 00 07 01 00 03 40 01 70 00`
>    - `UP`:   `01 00 07 01 00 03 40 01 70 00`
> 6. **双指 `MOVE` 示例明文 `body`（`N=2`, `id=0 (500,300)` & `id=1 (1100,400)`, `pad=0`, `bodyLen=14`）**：
>    - `MOVE`: `02 00 0B 02 00 01 F4 01 2C 01 04 4C 01 90`（整包 `totalLen = 26 + 14 = 40 = 0x0028`）

#### 5.4.2 按键事件 `body`（`category = 0`，固定 12 字节）

| 偏移 | 长度 | 字段 | 精确值 |
|---:|---:|---|---|
| `0` | 1B | `action` | `3` = `KEY_DOWN`（按下），`4` = `KEY_UP`（抬起） |
| `1..2` | 2B | `innerLen` | 固定 `BE16(9)` = `00 09` |
| `3` | 1B | `reserved0` | `0x00` |
| `4..5` | 2B | `keyCode` | `BE16(androidKeyCode)`（Android `KeyEvent.KEYCODE_*`） |
| `6..7` | 2B | `reserved1` | `0x0000` |
| `8..11` | 4B | `metaState` | `BE32(metaState)`（基础键固定 `0x00000000`） |

- **协商与键码白名单**：
  - 只有当手机在 `SET_PARAMETER` 的 `his_uibc_capability` 中选回了 `left_key_down` / `left_key_up` 才可发送按键包。
  - 若手机未选 `source_device_type 7`，**只能发基础键集合且 `metaState = 0`**：`4(BACK), 5(CALL), 6(ENDCALL), 19(DPAD_UP), 20(DPAD_DOWN), 21(DPAD_LEFT), 22(DPAD_RIGHT), 23(DPAD_CENTER), 24(VOL_UP), 25(VOL_DOWN), 85(MEDIA_PLAY_PAUSE), 86(MEDIA_STOP), 87(MEDIA_NEXT), 88(MEDIA_PREVIOUS), 89(MEDIA_REWIND), 90(MEDIA_FAST_FORWARD), 126(MEDIA_PLAY), 127(MEDIA_PAUSE)`（注：HiPlay 方向盘实测亦使用 `3(HOME)`；若手机选了 `source_device_type 7`，则任意 Android KeyCode 与修饰位均可发）。
  - **防卡键规则**：按下/抬起必须配对；长按自动重复按下须吞掉；收到重复按下前先补发 `KEY_UP`；连接关闭前调用 `release()` 释放尚按着的触点（发 1 点 `UP`）与尚按着的按键（逆序发 `KEY_UP`）。
- **示例：下一首（`KEYCODE_MEDIA_NEXT = 87 = 0x0057`）明文 `body`（12B，`totalLen = 38 = 0x0026`）**：
  - `KEY_DOWN`: `03 00 09 00 00 57 00 00 00 00 00 00`
  - `KEY_UP`:   `04 00 09 00 00 57 00 00 00 00 00 00`

#### 5.4.3 文本输入 `body`（`category = 2`，仅当协商了 `vendor_cap_list=input_content`）

`pad = (5 + n) % 2`（`1 <= n <= 472` 字节无 NUL UTF-8）：
`0x00 | BE16(2 + n + pad) | BE16(n) | utf8[n] | [0x00 pad]`。

---

## 6. HarmonyOS NEXT / Mate 80 Pro Max 实车避坑清单

以下 20 条致命字节坑全部提炼自 `HiPlay`（Mate 80 Pro Max + HarmonyOS NEXT 实车日志）与 `OpenHC` 跨机型排障记录，C11 实现必须逐条内置防线：

| # | 模块 | 致命现象 | 根因与精确字节防线 |
|---:|---|---|---|
| 1 | USB | 车机发完 `carInfo` 手机直接无视，或鉴权认不出车机 | **`deviceId` 派生错误**：必须对 `model(3B)+subModel(1B)+btMac(6B)` 的 **20 字符大写 Hex ASCII** 做 SHA-256，绝不可对 10B 二进制哈希；无蓝牙 `02:00:00:00:00:00` 哈希时用 `000000000000`，线上 TLV 4 仍发 `020000000000`。 |
| 2 | USB | 手机接了 `carInfo` 却不切 NCM 或重连失败 | **单次插入限发 1 次 + 14B 定长 IP + 不要按 PID 拒发**：IP 必须正好 14B（如 `192.168.66.150`，`192.168.66.1` 不够 14B 必败）；`carInfo` 6 个 TLV 用 `u8 tag/u8 len`（不是 EA）；非 NCM 的 `0x12D1`/`0x339B` 一律发 `carInfo`。 |
| 3 | NCM | 手机切了 NCM 却永远不连车机 TCP | **三重 NCM 坑**：① ARP Reply 42B 必须零补齐到 **60B**（且 `dgLen=60`）；② NTB 块长恰好是 `wMaxPacketSize`（512）整数倍时**多补 1 字节 0** 防止手机死等 ZLP；③ 必须**先 `bind+listen` 40001 再答 ARP**（手机答完 ARP 几毫秒就发 SYN）。 |
| 4 | Nearby | 依赖闭源 `nearbyKeys` 导致无法纯 C11 化 | **Mate 80 Pro Max 实测可关闭 Nearby 外层加密**：收到手机 `TLV 5 = 2` 时，车机在 `outerType=0` 回复 **`TLV 6 = 0x00`**，即可全程明文跑 Nearby 控制通道并免除闭源 `nearbyKeys`。 |
| 5 | Nearby | 认证刚过手机就断开、DMSDP 建不起来 | **业务 20 竞态**：手机常在业务 19 认证进行中就提前发业务 20 (`DMSDP`) 建 Socket 请求；**不可直接拒绝，必须扣住（Hold）待 HiChain `END_SUCCESS` 产出 `sessionKey` 后再开端口并异步回 `TLV 4`**。 |
| 6 | HiChain | 首次输码成功、一秒后手机立刻重拨再要密码 | **把 `KEY_AGREEMENT_END` (`0x8002`) 当成结束**：首次 BIND 有 **3 轮 6 消息**，`0x8002` 虽已算出 `sessionKey`，但必须继续处理手机的 **`message = 3` (Exchange)** 并回 `0x8003` 拿到 `END_SUCCESS (0)` 才算绑定完成！ |
| 7 | HiChain | 首次绑定成功，但每次免码重连（STS）必报 `errorCode = 17` | **ID 字节形状错误（HiPlay 7.43–7.48 最大坑）**：`selfId` 与 `peerId` 必须是 **64 字节大写 ASCII 原文**（与 `deviceId` 同形同长，STS 签名原文恰好 `32+64+32+64 = 192` 字节），**绝不可**二次 hex 解码成 32B 或缩短为 16 字符！ |
| 8 | HiChain | STS 免码重连解析直接报参数错/长度 0 | **`keyLength`/`peerUserType` 字符串化**：手机在 `message=17` 中把 `keyLength` 写成 `"32"`/`"16"`、`peerUserType` 写成 `"1"`（JSON 字符串而非数字），C11 JSON 解析必须数字与字符串双兼容；车机 `0x8011` 中 `peerUserType` 须以字符串 `"0"` 写出。 |
| 9 | HiChain | 有线免码重连卡死或手机反复弹框 | **`pin_code` 与 `oper_type=1` 重发**：① `oper_type=1` 150ms 内可能重发 3 次，收到 `oper_type=3` 前须幂等复用同一 6 位 PIN；② 仅当有线且 `has_pin == true` 时外层附 `pin_code`，重连 `has_pin == false` **严禁附 `pin_code`**。 |
| 10 | HiChain | TCP 粘包/拆包导致认证中途断开 | 业务 19 为**无长度头连续 JSON 对象流**，不可假设一次 `recv()` 就是一条完整 JSON，也不能靠首字节是不是 `{` 判别协议（续包首字节可能是引号或数字），必须用 `{}` 深度 + 字符串转义状态机拼帧。 |
| 11 | DMSDP | 加密协商刚结束就解密乱码断连 | **切换时机差一包**：对手机 `SET_PARAMETER (CryptoSwitch: 222)` 的 **`200 OK` 必须先明文 (`flag=0x00`) 发出**，发出后才切 `flag=0xAB` 加密态！且重连控制通道时须重置 `localInfoSent` 状态。 |
| 12 | DMSDP | 手机从不触发 `mic1` 麦克风会话 | DeviceInfo (`cmd=101`) 的 `properties` 缺少 **`"5002": true`**！实车验证缺此键手机不拉起车机麦克风。 |
| 13 | DMSDP | 扬声器建链失败（手机返回 `-4`） | **两处号段/端口坑**：① 控制文本里 `speaker1` 的 `ServiceType` 是 **`3`**（不是声明的 `4`）；② `SETUP` 的 `Transport` 必须写 **`client_port=P--1`**（RTCP 端口显式 `-1`，漏写会被判 `0` 返回 `-4`）；③ UDP 时不写 `TCP` 头（绝不写 `TCP: 0`）。 |
| 14 | DMSDP | 声音破音、杂音或导航/音乐混不出来 | **4 种载荷封装 + `2102` 键名**：① 下行 RTP 载荷可能带 `12B头 + 数据 + 4B LE 尾标路号`（须优先识别并剥头去尾，以 `(1000+trailerBus)&0xFFF` 覆盖 SSRC）；② `2102` 中多路属性必须写具名键 `"MultiAudioBusCap":"true"` 与 `"MultiAudioBusPolicy":"8:4096:1"`。 |
| 15 | DMSDP | 麦克风录音小艺听不懂或全是爆音 | **反转 Codec 枚举**：`ParaAudio` / `2102` 中 **`1=PCM, 0=AAC`**，而车机 `OPTIONS`（与 `speaker1 SETUP`）中 `Codec:` 为压缩标志 **`0=PCM, 1=AAC`**！ |
| 16 | HiSight | RTSP 刚连上 `OPTIONS` 后立刻报语法错断开 | **非标 RTSP 语法与容错**：① 允许头名含 `_`（`his_heartbeat`）；② `CSeq`/`Cseq` 大小写不敏感；③ `Date` 用 `yyyy-MM-dd HH:mm:ss AM/PM EEE`；④ 未知 `SET_PARAMETER` 或单条坏记录记录日志并回 `200 OK`，绝不杀会话！ |
| 17 | HiSight | 视频流播几秒就报序号错或解析偏移崩溃 | **3 处非标准视频拆包**：① RTP `seq` 在 **`64999`** 回绕到 `0`（不是 65535）；② RTP `X=1` 扩展头长度单位是**字节**（不乘 4）；③ PES 扩展 `(flags&1)&&hdrData>0` 时验证 `p[14]==0x8E` 且 `esOffset = 15 + hdrData`（不是 `9 + hdrData`）；丢包跳号须 PES 重同步不可断连。 |
| 18 | UIBC | UIBC 端口连上了、包也发了，点屏幕毫无反应 | **`his_uibc_capability` 漏声明**：`GET_PARAMETER` 发生在建 UIBC 连接之前，车机必须**恒声明** `his_uibc_capability`；另外须按「视频 TCP 先连 → UIBC TCP 后连 → 再发 `PLAY`」顺序启动。 |
| 19 | UIBC | 双指缩放后手指卡死在屏幕上，或高分屏点击偏移 | **双指快照与坐标空间**：① `UP (1)` **只能带 1 个触点**（多指增减用 `MOVE` 传快照）；② 触摸坐标必须映射到 **H.264 解码器实际输出宽高**（不是声明值或车机面板值，手机可能 16 对齐补边如 `1600×912`）。 |
| 20 | UI 布局 | 途锐宽屏显示为窄屏手机界面、图标过大或过小 | **DPI 必须随宽度联动**：途锐声明 `1664×736@60fps` + **`dpi=260`**（`density=1.625`），使逻辑宽 `1664 / 1.625 = 1024 vp > 840 vp`，稳定命中 HarmonyOS `lg` 宽屏卡片布局且 16 对齐免补边。 |

---

## 附录 A：C11 核心常量与结构体索引（`hicar_wire_defs.h` 速查）

下游 Phase 2 C11 工程师可直接将以下精确常量与结构体拷贝至 `src/hicar_wire_defs.h`：

```c
#ifndef HICAR_WIRE_DEFS_H
#define HICAR_WIRE_DEFS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ==================== 1. USB & CDC-NCM ==================== */
#define HICAR_USB_VID_HUAWEI           0x12D1u
#define HICAR_USB_VID_HONOR            0x339Bu

#define HICAR_USB_REQ_TYPE_CARINFO     0x40u   /* Host->Dev | Vendor | Device */
#define HICAR_USB_REQ_CARINFO          0x34u
#define HICAR_USB_WVALUE_CARINFO       0x0000u
#define HICAR_USB_WINDEX_CARINFO       0x00A0u
#define HICAR_CARINFO_LEN              91u
#define HICAR_CARINFO_IP_LEN           14u     /* 严格14字节 ASCII, 如 "192.168.66.150" */

#define HICAR_CDC_CLASS_COMM           0x02u
#define HICAR_CDC_SUBCLASS_NCM         0x0Du
#define HICAR_CDC_CLASS_DATA           0x0Au
#define HICAR_NCM_REQ_GET_NTB_PARAMS   0x80u   /* bmRequestType = 0xA1 */
#define HICAR_NCM_REQ_SET_NTB_IN_SIZE  0x86u   /* bmRequestType = 0x21 */
#define HICAR_NTH16_SIG                0x484D434Eu /* "NCMH" LE */
#define HICAR_NDP16_SIG                0x304D434Eu /* "NCM0" LE */
#define HICAR_ETH_MIN_FRAME_LEN        60u     /* ARP 42B 必须零补齐至 60B */

/* 途锐 CR7 固化默认值 */
#define HICAR_TOUAREG_MODEL_STR        "00040A04"
#define HICAR_TOUAREG_HOST_IP          "192.168.66.150"
#define HICAR_TOUAREG_NEARBY_PORT      40001u
#define HICAR_TOUAREG_WIDTH            1664u
#define HICAR_TOUAREG_HEIGHT           736u
#define HICAR_TOUAREG_FPS              60u
#define HICAR_TOUAREG_DPI              260u    /* 1664 / (260/160) = 1024vp > 840vp */
#define HICAR_TOUAREG_CODEC_H264       1u

/* ==================== 2. Nearby 0x7F 控制通道 ==================== */
#define HICAR_NEARBY_SOF               0x7Fu
#define HICAR_CRC16_ARC_POLY_REF       0xA001u /* 多项式 0x8005 反射值, 初值 0x0000 */
#define HICAR_NEARBY_CHANNEL_USB       6u
#define HICAR_NEARBY_OUTER_CTRL        0u
#define HICAR_NEARBY_OUTER_MSG         2u
#define HICAR_NEARBY_OUTER_RESOURCE    4u

#define HICAR_NEARBY_TLV_PEER_VER      1u
#define HICAR_NEARBY_TLV_LOCAL_VER     2u      /* 固定回 0x02 */
#define HICAR_NEARBY_TLV_PEER_ID       3u
#define HICAR_NEARBY_TLV_LOCAL_DEVID   4u      /* 64B 大写 ASCII deviceId, 无 NUL */
#define HICAR_NEARBY_TLV_PEER_ENC      5u
#define HICAR_NEARBY_TLV_LOCAL_ENC     6u      /* 固定回 0x00 关闭外层加密免 nearbyKeys */
#define HICAR_NEARBY_TLV_PEER_BT       7u
#define HICAR_NEARBY_TLV_LOCAL_BT      8u
#define HICAR_NEARBY_TLV_CONNECT_ID    15u     /* 车机首发 6B 十进制 ASCII */

#define HICAR_NEARBY_TLV_SOCK_REQ      3u
#define HICAR_NEARBY_TLV_SOCK_RESP     4u
#define HICAR_BIZ_HICAR_AUTH           19u     /* tag = "hicarAuth" */
#define HICAR_BIZ_DMSDP                20u     /* tag = "DMSDP" */

/* ==================== 3. HiChain 干净室认证 ==================== */
#define HICAR_AUTH_JSON_MAX_BYTES      10240u
#define HICAR_AUTH_OPER_HANDSHAKE      1
#define HICAR_AUTH_OPER_HICHAIN        3
#define HICAR_AUTH_ID_BYTES            64u     /* 64B ASCII 文本原文，绝不二次 Hex 解码 */
#define HICAR_MODP3072_BYTES           384u    /* RFC 3526 Group 15 */
#define HICAR_GCM_NONCE_BYTES          12u
#define HICAR_GCM_TAG_BYTES            16u
#define HICAR_SESSION_KEY_BYTES        16u     /* AES-128-CTR 取前 16B */

#define HICHAIN_MSG_PAKE_REQ           0x0001u /* 1 */
#define HICHAIN_MSG_PAKE_RESP          0x8001u /* 32769 */
#define HICHAIN_MSG_PAKE_CONFIRM_REQ   0x0002u /* 2 */
#define HICHAIN_MSG_PAKE_CONFIRM_RESP  0x8002u /* 32770 */
#define HICHAIN_MSG_EXCHANGE_REQ       0x0003u /* 3 */
#define HICHAIN_MSG_EXCHANGE_RESP      0x8003u /* 32771 */
#define HICHAIN_MSG_STS_START_REQ      0x0011u /* 17 */
#define HICHAIN_MSG_STS_START_RESP     0x8011u /* 32785 */
#define HICHAIN_MSG_STS_ACK_REQ        0x0012u /* 18 */
#define HICHAIN_MSG_STS_ACK_RESP       0x8012u /* 32786 */
#define HICHAIN_MSG_INFORM_ERR         0x8080u /* 32896 */

#define HICHAIN_INFO_SPEKE_BASE        "hichain_speke_base_info"
#define HICHAIN_INFO_SPEKE_KEY         "hichain_speke_sessionkey_info"
#define HICHAIN_INFO_RETURN_KEY        "hichain_return_key"
#define HICHAIN_INFO_STS_AUTH          "hichain_auth_info"
#define HICHAIN_AAD_EXCHANGE_REQ       "hichain_exchange_request"
#define HICHAIN_AAD_EXCHANGE_RESP      "hichain_exchange_response"

/* ==================== 4. DMSDP 通道 ==================== */
#define HICAR_DMSDP_FLAG_PLAIN         0x00u
#define HICAR_DMSDP_FLAG_ENC           0xABu
#define HICAR_DMSDP_REC_MAGIC          0x24u   /* '$' */
#define HICAR_DMSDP_MOD_APP            1u      /* 503 导航 / 504 通话 / 505 语音 */
#define HICAR_DMSDP_MOD_DEVICE         3u      /* type=-1, EA cmd 101..105 */
#define HICAR_DMSDP_MOD_AUDIO_FOCUS    4u      /* type 1..5, 14, 15, 16, 57 */
#define HICAR_DMSDP_MOD_DISPLAY        5u      /* type=-1, EA(101)||EA(hisightPort) */

#define HICAR_DMSDP_CMD_DEVICE_INFO    101u
#define HICAR_DMSDP_CMD_SERVICE_INFO   102u
#define HICAR_DMSDP_CMD_SERVICE_STATUS 103u
#define HICAR_DMSDP_CMD_SERVICE_REQ    104u
#define HICAR_DMSDP_CMD_DISCONNECT     105u

#define HICAR_SVC_TYPE_MIC             2u
#define HICAR_SVC_TYPE_SPEAKER_DECL    4u      /* cmd=102 声明用 4 */
#define HICAR_SVC_TYPE_SPEAKER_DATA    3u      /* RTSP SETUP/200 文本用 3! */
#define HICAR_SVC_TYPE_DISPLAY         8u

#define HICAR_MIC_SSRC                 0x0000044Cu /* 流号 1100 */
#define HICAR_MIC_PT_PCM               0u
#define HICAR_MIC_PT_AAC               96u
#define HICAR_MIC_PCM_FRAG_MAX         1024u
#define HICAR_MIC_PCM_BLOCK_MAX        4096u
#define HICAR_MIC_SEALED_MAX           1500u

/* ==================== 5. HiSight 视频 & UIBC ==================== */
#define HICAR_HISIGHT_RTSP_MAX_FRAME   65000u
#define HICAR_HISIGHT_VIDEO_MAX_PKT    (10u * 1024u * 1024u)
#define HICAR_HISIGHT_VIDEO_PT         96u
#define HICAR_HISIGHT_VIDEO_SEQ_MAX    64999u  /* 64999 -> 0 非标回绕! */
#define HICAR_HISIGHT_PES_FLAG0        0x84u
#define HICAR_HISIGHT_PES_EXT_MAGIC    0x8Eu

#define HICAR_UIBC_CAT_GENERIC         0u
#define HICAR_UIBC_CAT_VENDOR          2u
#define HICAR_UIBC_ACT_TOUCH_DOWN      0u
#define HICAR_UIBC_ACT_TOUCH_UP        1u      /* 仅允许 N==1! */
#define HICAR_UIBC_ACT_TOUCH_MOVE      2u
#define HICAR_UIBC_ACT_KEY_DOWN        3u
#define HICAR_UIBC_ACT_KEY_UP          4u
#define HICAR_UIBC_MAX_POINTS          10u

/* ==================== 核心结构定义 ==================== */
typedef struct {
    uint8_t  model3[3];        /* 如 {0x00, 0x04, 0x0A} */
    uint8_t  sub_model;        /* 如 0x04 */
    uint8_t  bt_mac[6];        /* 书写顺序; 无蓝牙填 02:00:00:00:00:00 */
    uint8_t  device_id_bin[32];/* SHA-256(20B大写ASCII) */
    char     device_id_hex[65];/* 64B 大写 ASCII + '\0' */
    char     host_ip[15];      /* 严格14B IPv4 + '\0' */
    uint32_t nearby_port;      /* 如 40001 */
} hicar_identity_t;

typedef struct {
    uint8_t  id;               /* 0..31, 按升序排列 */
    uint16_t x;                /* 0..decoder_width-1 */
    uint16_t y;                /* 0..decoder_height-1 */
} hicar_uibc_point_t;

typedef struct {
    uint8_t  session_key[16];  /* AES-128-CTR 会话密钥 */
    bool     has_session_key;
    uint32_t phone_ipv4_be;    /* 手机 IPv4 (从业务 20 accept 对端取得) */
    uint16_t hisight_rtsp_port;
    uint16_t hisight_video_port;
    uint16_t hisight_uibc_port;
    uint16_t decoder_width;    /* 以 H.264 解码器实际输出为准 */
    uint16_t decoder_height;
} hicar_session_ctx_t;

#endif /* HICAR_WIRE_DEFS_H */
```
