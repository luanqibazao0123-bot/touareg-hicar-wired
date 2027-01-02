# Touareg HiCar `v2.0.14` 正式版更新说明（诚邀车友协助实测与导日志）

> **重要说明（请先看）**：  
> **作者本人没有华为 / 荣耀手机，本版未经作者实车测试！**  
> 特别是 **小艺语音 / 语音控车（`type=500/508`）和蓝牙通话 HFP** 需要大家上车协助实测。  
> **刷机包内已自带自动导日志功能（无需 SSH）**——麻烦大家测完把日志包传到 Issue，作者会直接根据大家的实车日志持续定位和修复，非常感谢各位车友协助开发！

![风格 1 原厂风纯白镂空 HUAWEI HiCar 高清图标 v1.1 预览](https://raw.githubusercontent.com/luanqibazao0123-bot/touareg-hicar-wired/v2.0.14/skin_pack_hd_v11/preview_hicar_icons_v11.png)

---

## 一、本版改了什么（相对 `v2.0.13`）

- **完整保留 `v2.0.13` 稳定核心与高清图标**：未改动音视频/蓝牙/触摸/投屏/无线建链核心逻辑，**已内置「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`v1.1`，全部 11 个 MirrorLink 槽位零裁切，零改动 ICCOA / CarLife / CarPlay / Android Auto）**。
- **自动完整抓取小艺控车 `type=500/508` 报文**：默认只读记录完整脱敏 JSON（每会话 32 条 / 每条最多 960 B，不再截断），正常连手机喊一次小艺就会自动写进 `hicar_debug.log`。
- **新增 2 个默认关闭的控车试验开关**（平时不建文件就不生效，不影响正常使用；都在 `/tmp/` 下，重启自动清空）：
  - `/tmp/hicar_veh_ctrl_probe_reply`：收到 `type=500` 时查 `127.0.0.1:6001/caps` 并回最小能力探测 JSON（绝不声明车窗/门锁/尾门可写）；
  - `/tmp/hicar_enable_veh_ctrl`：收到 `type=508` 时仅将白名单空调/风速/除雾/内外循环/座椅加热通风/方向盘加热转发至 `127.0.0.1:6001/ac?k=&v=`，**硬拦截车窗/天窗/门锁/尾门**。
- **增强 `hicar_logs` 自动导日志与 `status_hicar.sh`**：自动检测是否插有兼容的 **RTL8761B（`0BDA:8771`，如奥睿科 BTA-508）** 蓝牙棒、补收 `icon_on_mirrorlink` 状态、`images.mcf` 大小摘要、`video.conf`、`cluster_map.conf`、控车开关状态及 P2878 原厂 `audio.json` 黑名单 `[325]` 备注。
- **换标脚本极端 `noexec` 加固与卸载清理**：`/tmp` 无法执行时临时挂载 `/mnt/app` 探测运行并回挂只读；非 P2878 皮肤清晰提示安全跳过换标（HiCar 核心正常可用）；卸载还原后清理 `/mnt/persist_new/backup/hicar_icon/`（严格保留 `*.orig`）。
- **脚本版本横幅与测试统一为 `v2.0.14`**。

---

## 二、下载文件与 SHA-256 校验

| 文件名 | 大小 | SHA-256 | 用途 |
|---|---|---|---|
| **[`touareg_hicar_usb_v2.0.14.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_usb_v2.0.14.zip)** | `1,350,494 B` | `1b5c5160b5137bbaf83d27af192a3d05abcdcfade9b30bde1d603c141b82c98a` | **完整单 U 盘直刷包**（内置风格 1 高清图标 + 自动导日志） |
| [`touareg_hicar_uninstall_usb_v2.0.14.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_uninstall_usb_v2.0.14.zip) | `476,535 B` | `4b0b09ec6fd82784afd8a016d0a4f815d926826d03d3e0882ea2bc60af57c040` | 一键无损卸载包（保留 ICCOA/CarLife/CarPlay） |
| [`touareg_hicar_hd_icon_v1.1.tar`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/touareg_hicar_hd_icon_v1.1.tar) | `337,920 B` | `f5973668bc662343bef751509297b01c7f88edef028809dbc257a899b9a429dd` | 独立风格 1 高清图标 SSH 增量包（刷机包已内置） |
| [`SHA256SUMS_v2.0.14.txt`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.14/SHA256SUMS_v2.0.14.txt) | `299 B` | `0b442f7ac8d15d9439a6e63f40245b8c3f8e250a1ed80ec324a24023314ebcbf` | SHA-256 校验值清单 |

---

## 三、如何帮作者测试并导出日志包（免 SSH，4 步搞定）

> **重要提醒**：`touareg_hicar_usb_v2.0.14.zip` 解压出来的是**刷机盘**（含 `Data/`、`Meta/`），**不要往刷机盘里建 `hicar_logs`**！导日志请另备一个普通 FAT32 U 盘。

1. **刷机**：把 `touareg_hicar_usb_v2.0.14.zip` 解压到 FAT32 U 盘第一层根目录（直接看到 `Data/`、`Meta/`、`Mods/`、`Logs/`），发动车插前排数据 USB 口，提示更新完成后拔盘重启。
2. **准备日志 U 盘**：另找一个不含 `Data/` 和 `Meta/` 的 FAT32 U 盘，在**根目录**新建空文件夹 **`hicar_logs`**（全小写，里面什么都不用放）。
3. **正常连手机使用并复现问题**（**测完不要熄火、不要重启车机**）：
   - 确认 App-Connect 里有没有出现新的高清 **`HUAWEI HiCar`** 图标；
   - **重点帮测语音**：喊一次小艺（比如“把空调调到 22 度”“打开导航”），听声音大小和麦克风收音是否正常；
   - 如有条件请拨打一次电话，确认蓝牙通话 HFP 是否正常。
4. **插盘导日志上传**：保持车机不熄火，插上 `hicar_logs` U 盘等 **15 秒**拔下，`hicar_logs/` 里会自动生成 `EXPORT_DONE.txt`、`hicar_debug.log`、`status_hicar.txt`、`system_snapshot.txt` 等文件。把**整个文件夹打包 `.zip`** 发到 GitHub Issue，并备注：
   - 手机型号 + 鸿蒙版本
   - 车机固件版本（如 P2878 / P2838）
   - 有线还是无线（无线请写蓝牙棒型号）
   - 图标、小艺语音、蓝牙通话的实测结果

**隐私安全提醒**：自动导出已跳过配对密钥与原厂备份，请**不要**手动上传 `trust.json` 或 `/mnt/persist_new/backup/`。
