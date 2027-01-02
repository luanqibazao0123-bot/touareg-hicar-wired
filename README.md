<div align="center">

# 途锐原生华为 HiCar

<p>一根 U 盘，免拆免费<br><b>有线 + 无线 HiCar · 满屏投屏 · 小艺语音</b><br>适用于 2019–2023 款中规途锐（15 寸中控 + 12 寸全液晶仪表，MH2p 车机）</p>

<p>
  <a href="https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_usb_v2.0.14.zip"><b>⬇️ 直接下载正式版 v2.0.14 刷机包</b></a> ·
  <a href="https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/latest">Release 详情与校验值</a> ·
  <a href="#能不能装">能不能装</a> ·
  <a href="#安装">怎么装</a> ·
  <a href="#更新日志">更新日志</a> ·
  <a href="https://github.com/luanqibazao0123-bot/touareg-hicar-wired/issues">问题反馈</a>
</p>

</div>

## ⬇️ 立即下载（正式版 v2.0.14）

| 下载项 | 说明 |
|---|---|
| **[`touareg_hicar_usb_v2.0.14.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_usb_v2.0.14.zip)**（1.29 MB） | **点一下直接下载完整单 U 盘直刷包**（`v2.0.12` 内核 + 风格 1 高清 `HUAWEI HiCar` 图标 `v1.1` + 增强导日志与控车探测） |
| [`touareg_hicar_uninstall_usb_v2.0.14.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_uninstall_usb_v2.0.14.zip)（465 KB） | 一键无损卸载 U 盘包（还原 MirrorLink 槽位，保留 ICCOA / CarLife / CarPlay） |
| [`touareg_hicar_hd_icon_v1.1.tar`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_hd_icon_v1.1.tar)（330 KB） | 独立风格 1 高清图标 SSH 增量包（刷机包已内置，仅单独换标时使用） |
| [`SHA256SUMS_v2.0.14.txt`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/SHA256SUMS_v2.0.14.txt) | 校验值文件（全部版本见 [Releases 页面](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/latest)） |

> [!WARNING]
> **需要车友协助实测与导日志（作者没有华为手机）**：
>
> 作者本人没有华为 / 荣耀手机，**本版未经作者实车测试，尤其是小艺语音/控车（`type=500/508`）和蓝牙通话 HFP 请大家自行实测**。刷机包**已内置自动导日志功能**（不用 SSH）：测完别熄火，另备一个不含 `Data/`、`Meta/` 的 FAT32 U 盘，根目录建空文件夹 **`hicar_logs`** 插前排数据 USB 口等 15 秒拔下，打包 zip 传到 Issue，作者就能根据日志继续修复完善！

> [!IMPORTANT]
> **无线 HiCar 请买奥睿科（ORICO）BTA-508 蓝牙棒。**
>
> 插上这款蓝牙棒，**鸿蒙 7.0 手机能连上无线 HiCar**，上车自动连，不用插线。已适配 **HUAWEI Pura X Max 典藏版（HarmonyOS 7.0.0.130 SP6）**。
>
> 其他型号蓝牙棒不保证能用，买错了连不上先别怪包。蓝牙通话问题目前还没有完全解决，这点先说清。

---

## 更新日志

### v2.0.14（正式版，2027-01-02）
- **未经作者实车测试（作者无华为手机），欢迎车友协助测试并上传 `hicar_logs` 日志包**；核心音视频/蓝牙/触摸/投屏逻辑沿用 `v2.0.13`，小艺控车两个主动开关默认关闭不影响正常使用。
- **自动抓取小艺控车 `type=500/508` 完整报文**：默认只读记录脱敏 JSON（每会话 32 条 / 每条最多 960 B），方便后续根据实车日志补齐小艺控车；另提供默认关闭的 `/tmp/hicar_veh_ctrl_probe_reply` 与 `/tmp/hicar_enable_veh_ctrl` 试验开关（白名单对接 `127.0.0.1:6001`，硬拦截车窗/天窗/门锁/尾门）。
- **增强 `hicar_logs` 导日志与 `status_hicar.sh`**：自动检测 `RTL8761B (0BDA:8771)` 蓝牙棒并提示无线条件；补收 `icon_on_mirrorlink` 状态、`images.mcf` 大小摘要、`video.conf`、`cluster_map.conf`（严守零私钥/零 `trust.json`）。
- **换标脚本极端 `noexec` 加固与卸载清理**：`/tmp` 无法执行时临时挂载 `/mnt/app` 探测运行并回挂只读；非 P2878 皮肤清晰提示安全跳过；卸载还原后清理 `/mnt/persist_new/backup/hicar_icon/`（保留 `*.orig`）。
- **版本横幅统一为 `v2.0.14`**，同步补齐高清图标预览展示。

### v2.0.13（正式版，2027-01-02）
- **基于 `v2.0.12` 正式版，仅合入高清图标修复（不改变 `v2.0.12` 任何核心功能）**：
  - 集成「风格 1」原厂风纯白镂空 **`HUAWEI HiCar`** 高清图标（`skin_pack v1.1`），像素级对齐途锐 P2878 `Apple CarPlay` / `ICCOA` 几何与透明度（激活态 `alpha=255`、待机态 `alpha=115`）；
  - 完整覆盖全部 **11 个 MirrorLink 专属槽位**（`1492, 2269, 2273, 2397, 2401, 2402, 2652, 2674, 2675, 2933, 2934`），**零改动** ICCOA CarLink、Baidu CarLife、Apple CarPlay 与 Android Auto；
  - 修复窄版图标 `MCF[2397/2401/2402]`（`206×92`）右边缘裁切与横版 `MCF[2269/2273]`（`240×64`）边距过紧，全量 11 槽位 `edge_a=0`、左右对称留白；
  - 修复 QNX `/mnt/persist_new`（`noexec`）分区下换标器执行隐患并加固备份/标记写入校验。

### v2.0.12（正式版，2026-12-31）
- **合入全部分支优化（#1 / #2 / #3 / #4）**：
  - 有线重连 STS `code=17` 自愈与身份轮换（HarmonyOS 7.0 免删记录重连）；
  - 全屏居中/偏移裁剪自动归一化与 `[59,16]` 重连粘性保持（弹窗/空调/R 档 0ms 让位）；
  - 输入法单击双字符修复（`on_veh_touch` anti-double-tap 状态机）；
  - 小艺麦克风彻底打通（`speaker1` UDP 7204 让出 TCP 7202 给 `mic1` + 内置 `:6036/mic/route` `MIC6 conn=169`）+ 修正回应音量被 `-12 dB` 压低；
  - 微信/VoIP 通话下行防静音，挂断后自动清理 `MODEM_CALL`/`IP_CALL` 恢复音乐音量；
  - 默认开启原厂蓝牙 HFP 透传 + `virtualModem (523)` 默认回 `100003, showCallUI=0`（逃生开关见 [`CHANGELOG.md`](CHANGELOG.md)）。
- **新增 HiCar 仪表投屏资料（SHM V2）**：`hicar_cluster_shm` 旁路（有线/无线同源代码路径）+ [`docs/cluster-projection.md`](docs/cluster-projection.md) 规范与实拍图。
- **无线提示修正**：如实说明途锐 P2878 无独立 5GHz 切换开关，代码自动跟随 `bcm0` 真实信道（2.4GHz 兼容）。
- **说明**：默认 HFP 透传与 `virtualModem(523)` 的组合行为仍建议实车回测确认；默认 DPI 保持 `220`（可在 `video.conf` 自调为 `160`）。

### v2.0.11（正式版，2026-12-24）
- 修复小艺语音音量太小、静音看门狗误触、开机首启加载防护。
- 默认 DPI 调整为 220，画面更清晰。

### v2.0.10（2026-12-23）
- 修复首次配对后拔插重连报 STS 错误、免码重连失败。

### v2.0.9（2026-12-17）
- 首发开源版本：原生有线 HiCar，U 盘免拆直刷。

---

<a id="能不能装"></a>

## 能不能装

✅ **能装**：2019–2023 款中规途锐，**15 寸中控 + 12 寸全液晶仪表**，MH2p 车机（实车验证固件 P2878）。华为 / 荣耀鸿蒙手机，有线直接插线用；无线请配奥睿科 BTA-508 蓝牙棒。

❌ **不能装**：9.2 寸小屏 + 机械指针仪表、2025 款以后新途锐、老款二代途锐（7P）。

与原厂 Apple CarPlay、[ICCOA CarLink](https://github.com/luanqibazao0123-bot/touareg-iccoa) 三协议共存，互不冲突。

---

## 实车效果

<div align="center">
  <img src="docs/media/appconnect_home.jpg" alt="大众途锐 CR7 原厂中控屏 App-Connect 界面：Android Auto / Apple CarPlay / ICCOA CarLink / HUAWEI HiCar 四协议同框" width="80%">
  <br>
  <sub>实车效果：原厂 App-Connect 主界面中 HUAWEI HiCar（第 3 槽位）与 Apple CarPlay、ICCOA CarLink 同框共存</sub>
  <br><br>
  <img src="docs/media/hicar_usage_music.jpg" alt="大众途锐 CR7 车机 HiCar 投屏实车使用：音乐卡片播放 + 百度地图安装提示" width="80%">
  <br>
  <sub>HiCar 投屏实车使用：车机音乐卡片与手机同步播放，导航未安装时弹窗引导安装百度地图</sub>
  <br><br>
  <img src="docs/media/hicar_cluster_projection.jpg" alt="大众途锐 CR7 华为 HiCar 投屏全液晶仪表实车效果：15 寸中控与 12 寸全液晶仪表同步显示" width="80%">
  <br>
  <sub>HiCar 投仪表实车效果：15 寸中控与 12 寸全液晶仪表 Display 4 同步显示，详见 <a href="docs/cluster-projection.md">仪表投屏文档（SHM V2）</a></sub>
</div>

---

## 核心特性

- **零外接盒子、纯原生有线 HiCar**：以 USB Vendor Control 触发 + CDC-NCM 虚拟以太网替代无线版 BLE/RFCOMM/Wi-Fi P2P，一旦 NCM 网卡建通，上层 Nearby/HiChain/DMSDP/HiSight 与无线版共享同一套字节规范。
- **完整字节级协议栈（逐行核实自只读参考源码）**：
  - **Nearby 控制通道**（TCP 40001，`0x7F` 明文帧 + TLV）→ **HiChain 认证**（业务 19，TCP 40002，PAKE/STS 首次绑定与快速回连，AES-128-CTR 会话密钥）→ **DMSDP 通道**（业务 20，TCP 40003/40004）→ **HiSight**（RTSP + H.264 视频 + UIBC 触控反控，车机主动 TCP 连接手机）。
  - 完整规范见 [`docs/HICAR_WIRE_SPEC.md`](docs/HICAR_WIRE_SPEC.md)（108 KB，含全部字节偏移、魔数、TLV 标签、多项式、测试向量）。
- **Tegra K1 硬件解码 + 原生视口融合**：声明 `1664×736@60fps`（16 像素对齐，命中 HarmonyOS `lg` 宽屏卡片布局），直连 QNX 硬件解码器，锁 H.264/AVC 编码。
- **USB 双模蓝牙 Hub + Wi-Fi 并存**：RTL8761B（`0BDA:8771`，如奥睿科 BTA-508）蓝牙 Hub、bcm0 SoftAP（自动探测真实信道，兼容途锐 P2878 2.4GHz Ch6）、BT HFP 透传、`:6036` 扫码配对与 `/mic/route` 上行路由协同。
- **原厂交互无缝集成**：多点触控 + UIBC 反控、方向盘按键联动、日夜模式与挡位/车速传感器同步，隐藏闲置 MirrorLink 图标（`/tmp/hicar_show_mirrorlink` 一键还原）。
- **仪表投屏旁路（Display 4 / SHM V2）**：`hicar_cluster_shm` 提供无锁、零阻塞（`<5 μs`）的 H.264 Annex-B 共享内存旁路（`/cluster_h264_shm`，`2,097,184 B`，`"SEQ2"` / `"HC"` / `src=3`），与 CarPlay、ICCOA 三协议自动让位；协议规范、配置开关与实车效果图见 [`docs/cluster-projection.md`](docs/cluster-projection.md)。
- **三协议零冲突共存**：绝对不触碰 Apple `0x05AC`，与 CarPlay、ICCOA CarLink 自动检测与让位；皮肤包将第 3 槽位 MirrorLink 原位换标为 HiCar 图标，三图标同框。
- **安全护栏**：安装前 `FILE_SIZES` + `SHA256SUMS` + ELF/JAR 魔数 + MH2p 环境审计，NOR Flash 写前校验、只读回挂，一键无损卸载恢复原厂配置。

---

## 系统架构

```mermaid
flowchart LR
    Phone["华为/荣耀手机 (HarmonyOS)\nUSB CDC-NCM 虚拟以太网"]
    Phone <-->|"USB Vendor Control 触发\nNTB16 收发 + ARP"| NCM["hicar_usb_ncm\n192.168.66.150 (CDC-NCM)"]
    NCM <-->|"TCP 40001\n0x7F 明文帧 + TLV"| Nearby["hicar_nearby\nNearby 控制通道"]
    Nearby <-->|"TCP 40002\n业务19 hicarAuth"| HiChain["hicar_auth\nHiChain PAKE/STS + AES-128-CTR"]
    HiChain <-->|"TCP 40003/40004\n业务20 DMSDP"| DMSDP["hicar_dmsdp\nDMSDP 控制通道"]
    DMSDP -->|"RTSP + H.264 + UIBC\n车机主动连手机"| HiSight["hicar_hisight\nHiSight 视频/反控"]
    HiSight -->|"H.264"| NvDec["hicar_nvdec\nTegra K1 硬件解码 & QNX Screen"]
    HiSight -->|"AAC/PCM"| Audio["hicar_audio\nFAAD2 + 混音 + ALSA"]
    HiSight <-->|"UDP 127.0.0.1:50431\n触控/视口/按键"| Vehicle["hicar_vehicle"]
    Vehicle <--> Bridge["VWHicarBridge.jar\n(OSGi 桥接)"]
    HiSight <--> BT["hicar_bt_dual\nRTL8761B 双模蓝牙"]
    HiSight <--> WiFi["hicar_wifi_ap\nbcm0 5GHz AP"]
```

---

## 协议栈与端口拓扑

| 序号 | 通道 | 协议 | 连接方向 | 端口 | 加密 |
|---|---|---|---|---|---|
| 1 | Nearby 控制通道 | TCP | 手机 → 车机 | `40001` | 明文（`TLV 6 = 0`） |
| 2 | 业务 19 `hicarAuth` | TCP | 手机 → 车机 | `40002` | 裸 JSON（HiChain 内层 GCM） |
| 3 | 业务 20 入口 `DMSDP` | TCP | 手机 → 车机 | `40003` | 明文 `0x7F` |
| 4 | DMSDP 控制通道 | TCP | 手机 → 车机 | `40004` | 切 `0xAB` AES-128-CTR |
| 5 | HiSight RTSP 控制 | TCP | 车机 → 手机 | `rtspPort` | `BE32` + AES-128-CTR |
| 6 | HiSight 视频流 | TCP | 车机 → 手机 | `server_port` | `BE32` + RTP/PES + AES-128-CTR |
| 7 | HiSight UIBC 反控 | TCP | 车机 → 手机 | `remotectl_port` | `0x00\|cat\|BE16(len)` + AES-128-CTR |

**途锐 CR7（MH2p / CN P2878）固化协议参数**：车型码 `00040A04`、车机固定 IPv4 `192.168.66.150`（严格 14 字节 ASCII）、虚拟以太网 MAC `02:4F:48:43:00:01`、声明分辨率 `1664×736@60fps`、默认 DPI `220`（逻辑密度 `1.375`，可在 `video.conf` 自调为 `160`）、编码器锁 H.264（`codecs = 1`）。

---

## 适配环境与支持机型

| 项目 | 说明 |
|---|---|
| **已验证车型与车机** | 2019–2023 大众途锐 CR7（MH2p / QNX 6.6，实车验证固件 `MH2p_CN_VWG36_P2878`） |
| **已验证连接方式** | 有线：原厂中控 USB 数据口（USB CDC-NCM）；无线：奥睿科 BTA-508（`RTL8761B`）蓝牙棒 + 车机 `bcm0` Wi-Fi，上车自动连接 |
| **支持手机系统** | HarmonyOS 3.0 / 4.x、HarmonyOS NEXT 5.0 / 6.0 / **7.0（Pura X Max 典藏版已适配，无线可连接）** |
| **支持手机品牌** | 华为（VID `0x12D1`）、荣耀（VID `0x339B`）支持有线 HiCar 的机型 |
| **原厂 CarPlay 共存** | 完全共存；iPhone 有线/无线接入时自动让位，不修改 Apple `0x05AC` 配置 |
| **ICCOA CarLink 共存** | 与 [touareg-iccoa](https://github.com/luanqibazao0123-bot/touareg-iccoa) 三槽位零冲突 |
| **开机自启** | 支持通过 ModKit Persist Hook 以 `root` 自动拉起并守护 |

---

## 目录结构

```
touareg-hicar-wired/
├── src/               # 核心 C11 协议栈源码（hicar_*.c/h）
├── docs/              # HICAR_WIRE_SPEC.md 线协议规范、cluster-projection.md 仪表投屏规范与实拍图
├── third_party/       # 第三方开源库（cjson / ed25519 / faad2 / mbedtls）
├── tools/             # 构建与打包脚本（build_qnx.py / package_*.py）
├── deploy/            # 车机端安装 / 卸载 / 状态 / 回滚脚本
├── java_bridge/       # VWHicarBridge OSGi 桥接（Java 1.4 / IBM J9）
├── skin_pack_hd_v11/  # 最新风格 1 原厂风纯白镂空高清 HiCar 图标 v1.1（已内置于 v2.0.14 刷机包）
├── skin_pack/         # 历史换标工具源码与 v1.0 归档（qnx patcher / res 补丁）
└── tests/             # 主机端 E2E / 加密 / 无线协议测试
```

## 编译

### QNX 目标（车机）

```sh
python tools/build_qnx.py
```

### 主机端测试（Linux/macOS 沙箱验证）

```sh
python tools/build_host_tests.py
```

构建产物与发布包由 `tools/package_release.py` / `tools/package_usb_modkit.py` 打包，输出至 `dist/`（不纳入版本库，发布请使用 GitHub Releases）。

---

## 安装

> 首选 **U 盘免拆直刷**：免拆机、免 SSH，插盘即刷。刷机包下载自 [Release v2.0.14](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/tag/v2.0.14)。

### 方式一：U 盘免拆直刷（推荐）

1. **准备 U 盘**：全新、空白、容量 ≤ 32 GB 的 **FAT32** U 盘（不要 exFAT / NTFS，不要往旧安装盘上覆盖解压）。
2. **解压到根目录**：下载 [touareg_hicar_usb_v2.0.14.zip](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_usb_v2.0.14.zip)，把全部内容解压到 U 盘**第一层根目录**，确保第一层直接能看到 `Data/`、`Meta/`、`Mods/`、`Logs/`（不要多套一层文件夹；macOS 请清理自动生成的 `._*` 和 `.DS_Store`）。
3. **上车插盘自动安装**：
   - 安全弹出 U 盘 → 启动车辆（确保全过程不断电）→ 插入**前排扶手箱或中控下方的数据 USB 口**（后排仅充电口不可用，勿接拓展坞）。
   - 约 10 秒后车机自动进入更新界面并重启安装（全程约 2–3 分钟，期间切勿拔盘或熄火）。
   - 屏幕提示「更新完成 / 移除介质」后拔出 U 盘即可生效（切勿把刷机 U 盘长期插在车上）。
4. **连接华为 / 荣耀手机**：
   - 【重要】连接前先关闭手机「开发者选项 → USB 调试」（开启 USB 调试会导致手机枚举在调试模式，无法切入有线 HiCar）。
   - 用高速数据线连接车机前排原厂数据 USB 口；首次连接按手机弹窗确认 6 位 PIN 授权，后续插线自动免码无感重连。
   - 支持 `1664×736@60fps` 宽屏卡片布局、多指触控缩放、方向盘切歌/接挂电话、短按语音键唤醒小艺、5 连击顶部状态栏应急撤防。

**一键无损卸载**：下载 [touareg_hicar_uninstall_usb_v2.0.14.zip](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_uninstall_usb_v2.0.14.zip) 解压到 FAT32 盘根目录插车刷一次即可（若与 ICCOA CarLink 共存，会自动保留其配置不被误删）；或在刷机盘 `Mods/VW_HiCar/` 内新建空文件 `uninstall.txt` 再插车刷一次。

### 遇到问题？先导出日志发给我，我来帮你看

连不上、分辨率不对、拔线重连失败、无线连不上……**先按下面几步把日志导出来发到 Issue 里，我看到日志就能帮你定位解决。** 没有日志只能猜，有日志基本一眼看出问题。

日志在车机内存里，**熄火或重启车机就会清空**，所以顺序千万别反：**先复现问题 → 不熄火、不重启 → 插 U 盘导出**，导出的就是最近这段时间的完整日志。

1. **准备日志 U 盘（只做一次）**：普通 **FAT32** U 盘，里面**不要有** `Data/` 和 `Meta/` 文件夹（有会触发刷机；只有刷机盘就把它们改名为 `_Data` / `_Meta`）。在 U 盘**根目录**新建空文件夹 `hicar_logs`（全小写，里面什么都不用放，它是触发导出的开关，车机看到它就自动把日志写进去）。做好后放车上，以后随手就能导。
2. **复现问题**：正常连接手机把问题复现出来（连不上就保持连不上，画面不对就保持画面），**不要熄火、不要重启车机**。
3. **插盘导出**：把日志 U 盘插到前排另一个数据 USB 口，等 **15 秒**拔下即可，不用按任何按钮（插着期间每 30 秒自动刷新）。待机也能导，但导的是旧日志，所以必须先复现再插盘。
4. **发给我**：`hicar_logs` 文件夹里会生成 `EXPORT_DONE.txt`（看到它说明导出成功）、`hicar_debug.log`、`status_hicar.txt`、`system_snapshot.txt` 等文件。把**整个文件夹打包 zip** 拖到 Issue 上传，**不要改名、不要只截一段**，并写上手机型号、系统版本、有线/无线（无线写蓝牙棒型号）和复现步骤。

导出自动跳过配对私钥和原厂备份，不会带出隐私；**不要**手动上传 `trust.json` 或 `/mnt/persist_new/backup/`（含长期私钥种子）。图文版完整说明（含常见问题）见 [`docs/log-export.md`](docs/log-export.md)。

### 方式二：车机端脚本（开发 / SSH 场景）

```sh
# 安装 / 原地升级（幂等）
sh deploy/install_hicar.sh

# 查看运行状态
sh deploy/status_hicar.sh

# 一键无损卸载，100% 恢复原厂配置
sh deploy/uninstall_hicar.sh

# 回滚到 v2.0 快照
sh deploy/rollback_hicar_v20.sh
```

安装脚本遵循严格的 QNX 6.6 / P2878 安全规则：纯 POSIX sh + awk（零 bashism）、Unix LF、写盘前校验、首次备份、`sync && mount -ur` 兜底。U 盘刷机包由 `tools/package_usb_modkit.py` 基于上游 [LawPaul/MH2p_SD_ModKit](https://github.com/LawPaul/MH2p_SD_ModKit)（CC BY-NC-SA 4.0）的 `Data/` + `Meta/` 引导框架打包。

---

## 皮肤换标包（skin_pack_hd_v11）

**`v2.0.14` 刷机包已内置「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`v1.1`）**，无需再单独刷图标包。如需仅通过 SSH 单独更新或还原图标，可下载 [touareg_hicar_hd_icon_v1.1.tar](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_hd_icon_v1.1.tar)：

<div align="center">
  <img src="skin_pack_hd_v11/preview_hicar_icons_v11.png" alt="风格 1 原厂风纯白镂空 HUAWEI HiCar 高清图标 v1.1 全部 11 槽位预览" width="85%">
  <br>
  <sub>风格 1 高清纯白镂空 HUAWEI HiCar 图标 v1.1（全部 11 个 MirrorLink 槽位零裁切，对齐原厂 CarPlay / ICCOA / Android Auto）</sub>
</div>

将 App-Connect 第 3 槽位闲置的 **MirrorLink** 原位替换为原厂风 **HUAWEI HiCar** 图标（全部 11 个专属槽位，零裁切），与 CarPlay / ICCOA CarLink / Baidu CarLife / Android Auto 零冲突。零依赖纯 C11 增量换标器 `hicar_skin_patcher` 只替换 11 个 MirrorLink 专属 Logo 块，其余 3,430 个块逐字节原样保留，全程离线校验后原子切换。

```sh
# 解压并安装（图标 + 5 语种文本 + 写入 icon_on_mirrorlink 放行标志）
tar -xvf touareg_hicar_hd_icon_v1.1.tar
sh touareg_hicar_hd_icon_v1.1/install_hicar_icon.sh

# 一键无损还原（仅还原 MirrorLink 槽位）
sh /mnt/persist_new/backup/hicar_icon/uninstall_hicar_icon.sh
```

详见 [`skin_pack/README.md`](skin_pack/README.md)。

---

## 免责声明

本项目仅用于**个人技术研究与学习**，逆向工程结论来自对只读参考源码（OpenHC、HiPlay）与实车排障记录的逐行核实。**本项目与华为技术有限公司无任何关联**，不提供任何商业用途授权或技术支持。请勿将本项目用于违反当地法律法规、侵犯第三方知识产权或影响行车安全的用途。**因使用本项目造成的任何车辆损坏、设备故障、数据丢失或其他损失，作者不承担任何责任。**

---

## 致谢

- [OpenHC](https://github.com/timoxd7/openhc) — 只读参考实现（core / nearby / auth / dmsdp / hisight / session）
- HiPlay — 有线 HiCar 实车排障记录（HICAR_WIRED / HICAR_AUDIO / HICAR_KEYS 等）
- [a78c7/touareg-cn-carplay-mods](https://github.com/a78c7/touareg-cn-carplay-mods) — 途锐 CR7 车机改装的先行探索与思路借鉴
- [LawPaul/MH2p_SD_ModKit](https://github.com/LawPaul/MH2p_SD_ModKit) — U 盘 `Data/` + `Meta/` 免拆直刷引导框架（CC BY-NC-SA 4.0）
- 第三方库：cjson、ed25519、faad2、mbedtls（各自保留其原始许可证）

## License

[GPL-2.0](LICENSE) — 本项目遵循 GNU General Public License v2.0 开源协议。
