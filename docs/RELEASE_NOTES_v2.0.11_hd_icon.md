# Touareg HiCar `v2.0.11 + HD Icon v1.1` 完整版更新说明

> **版本定位**：基于稳定正式版 **`v2.0.11`** + **「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`skin_pack v1.1`）** 的单 U 盘完整直刷版。  
> **适用范围**：大众途锐 CR7（MH2p / QNX 6.6，兼容原厂未刷 ICCOA 及已刷 ICCOA 共存车辆）。  
> **发布日期**：2027-01-02  
> **提示**：仓库 `Latest` 仍保留为 `v2.0.12`（含仪表投屏 SHM V2 等特性）；本版面向需要 **`v2.0.11` 稳定内核 + 原厂风高清 `HUAWEI HiCar` 图标** 的车友。

![HUAWEI HiCar HD Monochrome Icon Pack v1.1 Preview](https://raw.githubusercontent.com/luanqibazao0123-bot/touareg-hicar-wired/v2.0.11-hd-icon/skin_pack_hd_v11/preview_hicar_icons_v11.png)

---

## 一、本次修复与更新内容

### 1. 新增并集成「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`skin_pack v1.1`）
- **解决痛点**：旧版 HiCar U 盘安装包未包含图标补丁，导致刷完后默认隐藏 MirrorLink 槽位、界面上看不到 `HUAWEI HiCar` 图标；同时替换掉此前偏虚/风格不统一的图标。
- **100% 对齐途锐原厂风格**（逐像素实测自 P2878 `images.mcf` 中 `Apple CarPlay MCF[2270/2274]` 与 `ICCOA MCF[2271/2275/2399]`）：
  - `240×64` 横版卡片（`2269/2273`）：白色圆角方块 `48×48`（`y=8..55`，`r=10px`），间距 `10px`，Regular 大写字高 `17px`，左右留白对称 `L12/R12`（零裁切、`edge_a=0`）
  - `206×92` 窄版按钮（`2397/2401/2402`）：白色圆角方块 `42×42`，间距 `8px`，Regular 大写字高 `14.5px`，左右留白对称 `L11/R11`（彻底修复右侧 `'r'` 像素裁切）
  - 状态透明度：激活态 **`alpha=255`** / App-Connect 待机态 **`alpha=115`**（与原厂 CarPlay / CarLife 亮度完全一致）
  - 16x 超采样矢量绘制 + 透明边缘 RGB 溢色处理（消除 QNX OpenGL ES 双线性滤波黑边/灰边）
- **完整覆盖 11 个 MirrorLink 专属槽位**：首页卡片（`2269`）、App-Connect 待机（`2273`）、4 协议窄版及设备按钮（`2397/2401/2402`）、侧边栏（`1492`）、主菜单 3D 金属瓷砖（`2652`）、大小音频源底板角标（`2934/2933/2675/2674`）。
- **只加 HiCar 图标，零触碰其他协议**：**100% 不改动 ICCOA CarLink、Baidu CarLife、Apple CarPlay 和 Android Auto** 的任何图标或文字（无论是否刷过 ICCOA 均可直接刷）。

### 2. 复审修复项（关键稳定性加固）
- **修复 P0 致命校验错误**：原上游 `touareg_hicar_usb_v2.0.11.zip` 内 `install_hicar.sh` 硬编码 `EXPECT_BIN_VER="2.0.10"`，而二进制 `touareg_hicard` 实为 `2.0.11`，真车刷机会在 `STEP 6` 直接 `ABORT: --version mismatch`。本完整版已修正为 `EXPECT_BIN_VER="2.0.11"` 并同步更新横幅版本号（未改动历史 `v2.0.11.zip`）。
- **修复 3 个窄版图标右边缘裁切**：初版 `MCF[2397/2401/2402]`（`206×92`）右边贴边溢色，且 `2269/2273`（`240×64`）留白过紧；现已全部收进安全边距，通过全量 11 槽位 `edge_a=0` 像素断言。
- **修复 QNX `/mnt/persist_new`（`noexec`）执行隐患与脚本加固**：自动在可执行分区（`/tmp` → `/mnt/app/eso/bin/apps` → 备份目录）临时运行 `hicar_skin_patcher` 并于退出后清理；补齐 `oem_ml_blocks.bin` 首次备份与 `icon_on_mirrorlink` 写入校验。
- **统一沙盒环境变量并补全全链路验收**：`Update/install.sh` 与 `Update/uninstall.sh` 完整透传 `HICAR20_*`（兼容 `HICAR_*`），通过 4 场景全链路沙盒测试（ICCOA 共存安装、纯原厂安装、覆盖重刷幂等、ICCOA 共存无损卸载）。
- **`i18n/*.res` 与固件兼容降级说明**：`hicar_skin_patcher` 默认严格校验 P2878 `skin3` 的 **3,441 块** `images.mcf` 及 5 重 CRC32；若遇非 P2878 固件（如部分 `P2838`）或脏 CRC 皮肤文件，安装器会安全跳过换标并保留 HiCar `v2.0.11` 核心正常生效；`i18n/*.res` 文本偏移不匹配时同样自动跳过且保留 11 个高清图标。

### 3. 内核稳定版保持 `v2.0.11`（零引入实验代码）
- 包含 **`v2.0.10`**（Issue #1 STS M17 `serviceId` 回退修复）及 **`v2.0.11`** 全部正式修复：
  - 小艺音量偏小修复（仅对背景音乐做本地防回声压低，不再压低语音/提示音）
  - 语音对话期间暂停静音看门狗（避免误发暂停/播放打断小艺）
  - 开机早期 `libscreen.so.1` 加载重试防护
  - 默认 DPI `260 → 220`（逻辑宽度更宽、画面更细腻）

---

## 二、发布文件与 SHA-256 校验

| 文件名 | 大小 | SHA-256 | 用途 |
|---|---|---|---|
| **`touareg_hicar_usb_v2.0.11_hd_icon.zip`** | 1,330,563 B | `560f82f042b6186c2c6927937fa202aebde034d2c60ee6b922fb2e29fa171621` | **完整单 U 盘安装/升级包**（`v2.0.11` + 风格 1 高清图标，**推荐**） |
| **`touareg_hicar_uninstall_usb_v2.0.11_hd_icon.zip`** | 476,509 B | `7515263b8abb45e5a61aa3f8170768077d1df8466e96bdb628ba761abf9ec66d` | **完整单 U 盘无损卸载包**（还原 MirrorLink，保留 ICCOA/CarPlay/CarLife） |
| **`touareg_hicar_hd_icon_v1.1.tar`** | 337,920 B | `560bf55c175c8588a66c44bf7477eae64fd4f49a6b7e8a3aae1d7f0d2f36878b` | 独立纯高清图标 SSH 增量包 |

---

## 三、升级与使用说明

1. **已刷过旧版 `v2.0.x` 的车友**：无需先卸载，直接把 `touareg_hicar_usb_v2.0.11_hd_icon.zip` 解压到 **FAT32 U 盘根目录**（直接看到 `Data/`、`Meta/`、`Mods/`、`Logs/`；Mac 用户删掉 `._*` 与 `.DS_Store`），发动车子插前排数据 USB 口，等待提示「软件更新完成 / 请移除更新媒体」后拔盘重启，即可同时获得 `v2.0.11` + **风格 1 高清 `HUAWEI HiCar` 图标**。
2. **连接提醒**：
   - **有线 HiCar**：使用支持数据传输的 USB 线直连前排数据口即可（无需蓝牙适配器）。
   - **无线 HiCar**：需另插 **Realtek `RTL8761B`（`0BDA:8771`）** USB 蓝牙适配器；车机无 5G 开关也没关系，`v2.0.11` 已兼容 2.4GHz 热点。
3. **验证状态说明**：已完成 11 槽位全量像素/CRC32 断言、纯 LF / QNX POSIX lint / `bash -n`、ModKit 15 文件签名、MCF & 5 国 `.res` 往返位级隔离证明以及 4 场景 Host 全链路沙盒验证；建议实车刷入后确认图标与连接正常。
