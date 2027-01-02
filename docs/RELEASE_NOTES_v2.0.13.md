# Touareg HiCar `v2.0.13` 正式版更新说明

> **版本基线**：基于 **`v2.0.12` 正式版**（`0ea6baa`），**仅合入「风格 1」高清纯白 `HUAWEI HiCar` 图标修复（`skin_pack v1.1`）及配套脚本加固**。  
> **未合入内容**：不包含 `test/hicar-double-ok-switch` 分支中尚未实车验证的双击 OK 切换实验改动。  
> **发布日期**：2027-01-02

![HUAWEI HiCar HD Monochrome Icon Pack v1.1 Preview](https://raw.githubusercontent.com/luanqibazao0123-bot/touareg-hicar-wired/v2.0.13/skin_pack_hd_v11/preview_hicar_icons_v11.png)

---

## 一、本次更新（相对 `v2.0.12`）

### 1. 合入「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`skin_pack v1.1`）
- **解决痛点**：`v2.0.12` 及更早 U 盘安装包未内嵌图标补丁，刷完后界面默认隐藏 MirrorLink 槽位、看不到 `HUAWEI HiCar` 图标。
- **像素级对齐途锐 P2878 原厂风格**（对照 `images.mcf` 中 `Apple CarPlay MCF[2270/2274]` 与 `ICCOA MCF[2271/2275/2399]`）：
  - `240×64` 横版卡片（`2269/2273`）：白色圆角方块 `48×48`（`y=8..55`，`r=10px`），间距 `10px`，Regular 大写字高 `17px`，对称留白 `L12/R12`，`edge_a=0`；
  - `206×92` 窄版按钮（`2397/2401/2402`）：白色圆角方块 `42×42`，间距 `8px`，Regular 大写字高 `14.5px`，对称留白 `L11/R11`，`edge_a=0`（彻底修复右边缘裁切）；
  - 亮度与原厂一致：激活态 `alpha=255`、待机态 `alpha=115`，16x 超采样矢量绘制 + 透明边缘 RGB 溢色。
- **覆盖全部 11 个 MirrorLink 专属槽位**：`1492, 2269, 2273, 2397, 2401, 2402, 2652, 2674, 2675, 2933, 2934`。
- **零触碰其他协议**：**100% 不改动 ICCOA CarLink、Baidu CarLife、Apple CarPlay 和 Android Auto**（无论是否刷过 ICCOA 均可直接覆盖升级）。

### 2. 安装/卸载脚本稳定性加固
- 修复 QNX `/mnt/persist_new`（`noexec`）分区下 `hicar_skin_patcher` 无法执行的问题（自动在可执行分区暂存并在退出时清理）。
- 补齐 `oem_ml_blocks.bin` 首次备份失败退出与 `icon_on_mirrorlink` 写入校验（失败自动 remount RO）。
- `Update/install.sh` / `Update/uninstall.sh` 统一透传 `HICAR20_*`（兼容 `HICAR_*`），`EXPECT_BIN_VER` 与新编译守护进程严格对齐为 `2.0.13`。
- **固件兼容降级**：`hicar_skin_patcher` 默认严格校验 P2878 `skin3` 的 **3,441 块** `images.mcf` 及 5 重 CRC32；非 P2878 或脏 CRC 皮肤文件会自动安全跳过换标并保留 HiCar `v2.0.13` 核心正常运行；`i18n/*.res` 偏移不匹配时同样自动跳过并保留 11 个图标。

### 3. 完整保留 `v2.0.12` 全部核心功能
- `touareg_hicard`（`749,608 B`，从 `main` 升版 `2.0.13` 重新交叉编译并过 ELF ABI 审计）与 `VWHicarBridge.jar`（`165,707 B`，与 `v2.0.12` 字节一致）完整保留 `v2.0.12` 所有优化（BTA-508 无线建链、STS `code=17` 自愈、全屏归一、防双击、小艺麦克风、微信通话、HFP 透传、SHM V2 仪表投屏）。

---

## 二、发布文件与 SHA-256 校验

| 文件名 | 大小 | SHA-256 | 用途 |
|---|---|---|---|
| **[`touareg_hicar_usb_v2.0.13.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.13/touareg_hicar_usb_v2.0.13.zip)** | 1,346,832 B | `2d22ec5b671fc76151de69c7a4d1a8b65465555d66e5163012317dd900c76f88` | **完整单 U 盘直刷包**（新装 / 旧版覆盖升级推荐） |
| [`touareg_hicar_uninstall_usb_v2.0.13.zip`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.13/touareg_hicar_uninstall_usb_v2.0.13.zip) | 476,430 B | `fbafb3b1a49efa21fda9a8fa3870cf026d3d113fbe4a087d4ac9cdba887f16c7` | 完整单 U 盘无损卸载包（保留 ICCOA/CarLife/CarPlay） |
| [`touareg_hicar_hd_icon_v1.1.tar`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.13/touareg_hicar_hd_icon_v1.1.tar) | 337,920 B | `dd97e33862623db492945144d9083a13b5821d27b3cbf7ce33699960e8c6874c` | 独立高清图标 SSH 增量包 |
| [`SHA256SUMS_v2.0.13.txt`](https://github.com/luanqibazao0123-bot/touareg-hicar-wired/releases/download/v2.0.13/SHA256SUMS_v2.0.13.txt) | 299 B | `2a61377d3af86d9f838e325a36eedec3e3502a87138d9c3ba5ce71fd7de07911` | SHA-256 校验值清单 |

---

## 三、升级与验证说明

1. **升级方法**：已装 `v2.0.x` 无需先卸载，将 `touareg_hicar_usb_v2.0.13.zip` 全部内容解压到 **FAT32 U 盘第一层根目录**（直接看到 `Data/`、`Meta/`、`Mods/`、`Logs/`），发动车辆插前排数据 USB 口，提示「软件更新完成 / 请移除更新媒体」后拔盘重启即可。
2. **已完成自动化验证**：
   - QNX 6.6 ARMv7 ELF ABI 审计（`PT_INTERP=/usr/lib/ldqnx.so.2`、`DT_HASH=True`、`Bad Undef=0`）
   - 11 槽位全量像素/边距/CRC32 零裁切断言（`edge_a=0`）
   - 9 个部署脚本 Pure LF + QNX POSIX lint + `bash -n`
   - ModKit 15 文件签名、无 macOS 垃圾文件与隐私扫描
   - `images.mcf` 与 5 国 `.res` 往返位级隔离证明（仅改 11 个 MirrorLink 块）
   - 4 场景全链路 E2E 沙盒（ICCOA+CarPlay 共存安装、覆盖重刷幂等、共存无损卸载、纯原厂安装）
3. 图标补丁合入 `v2.0.12` 内核后建议在一台实车上确认刷入后图标显示与功能正常。
