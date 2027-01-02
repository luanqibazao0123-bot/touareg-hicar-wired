# Touareg CR7 (P2878) HUAWEI HiCar Incremental Skin Pack v1.0

> **版本提示**：本目录保留历史 `v1.0` 归档与底层工具源码。**最新「风格 1」原厂风纯白镂空高清 `HUAWEI HiCar` 图标（`v1.1`，全部 11 槽位零裁切）位于 [`../skin_pack_hd_v11/`](../skin_pack_hd_v11/)，并已直接内置于正式版 `v2.0.14` U 盘刷机包中，无需单独刷图标。**

增量在机换标补丁包：将大众途锐 CR7（MH2p_CN_VWG36_P2878 / QNX 6.6）App-Connect 原本闲置隐藏的第 3 槽位 **MirrorLink** 原位替换为原厂风 **HUAWEI HiCar**（经典华为 HiCar 蓝青渐变 + 白色无线波纹与 `HiCar` 标志），与 **Apple CarPlay**（槽位 1）及 **ICCOA CarLink**（原 CarLife 槽位 2）**三图标同框零冲突共存**。

## 为什么采用增量原位替换（约 390 KB 而非 37 MB 整包覆盖）

- 车机现役 `/mnt/app/eso/hmi/lsd/Resources/skin3/images.mcf` 可能已装有 **ICCOA CarLink** 皮肤补丁（替换了 11 个 CarLife 专属 MCF ID）。
- 本补丁包内置零依赖纯 C11 QNX 6.6 ARMv7 增量换标器 `hicar_skin_patcher`（仅依赖 `libc.so.3`，22/22 P2878 符号解析通过，峰值内存 `< 512 KB`），直接流式读取车机当前 `images.mcf`，**只替换 11 个 MirrorLink 专属 Logo 块**，其余 3,430 个块（含 Apple CarPlay 14 块、ICCOA CarLink 11 块、Android Auto 12 块、无 Logo 光晕环 `2932/2673`）**100% 逐字节原样保留**。
- 所有写盘与 3,441 块 5 重 CRC32 校验均在 `/mnt/app` **仍处于只读状态**时于 `/mnt/persist_new` 离线完成，全部校验通过后才瞬时 `mount -uw /mnt/app` 执行原子 `cp + mv`，并立即 `sync && mount -ur /mnt/app`。

## 替换范围清单

### 1. `images.mcf`（严格 11 个 MirrorLink 专属物理 MCF ID，经 `images.res` 3,967 项 1 对 1 隔离证明）

| MCF ID | 逻辑 ID | 像素尺寸 | 界面位置 |
|---:|---:|---|---|
| `2269` | `IMAGE_3481` | `240x64` | 主屏 App-Connect 大卡片（`Smlbt`，激活态 A=255） |
| `2273` | `IMAGE_2350` | `240x64` | App-Connect 全屏页 3 图标并列待机态（`Sm_B005`） |
| `2397` | `IMAGE_2362` | `206x92` | App-Connect 4 协议窄版模式 |
| `2401` | `IMAGE_2358` | `206x92` | 设备列表 HiCar 按钮激活态（`Sm_B005`，A=255） |
| `2402` | `IMAGE_2357` | `206x92` | 设备列表 HiCar 按钮未激活态 |
| `2652` | `IMAGE_3406` | `192x198` | 主菜单大众原厂 3D 金属质感图标 |
| `1492` | `IMAGE_3407` | `72x72` | 侧边快捷栏小图标 |
| `2934` | `IMAGE_2971` | `302x302` | 大音频源底板常态（仅替换右上角标，保留原厂音箱纹理） |
| `2933` | `IMAGE_2972` | `302x302` | 大音频源底板激活态（仅替换右上角标，不动光晕 `2932`） |
| `2675` | `IMAGE_3075` | `182x214` | 小音频源底板常态（仅替换右上角标，保留原厂音箱纹理） |
| `2674` | `IMAGE_3076` | `182x214` | 小音频源底板激活态（仅替换右上角标，不动光晕 `2673`） |

### 2. `i18n/*.res`（5 语种 48 处等长 UTF-16LE 增量替换，0 字节位移，与 ICCOA 23 处 CarLife 偏移 0 重叠）

- `zh_CN.res`（10 处）、`en_US.res`（10 处）、`zh_HK.res`（10 处）、`zh_TW.res`（10 处）：`MirrorLink®` -> `HuaweiHiCar`
- `default.res`（8 处）：`Mirrorlink`/`MirrorLink` -> `HiCar Link`，`mirror link` -> `HuaweiHiCar`

### 3. 双桥接自动放行标志

- 安装脚本写入 `/mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink`，通知 `VWICCOABridge`（v1.9.3+）与 `VWHicarBridge`（v1.1.0+）的 `MirrorLinkHider` 自动放行第 3 槽位显示。
- 卸载脚本删除该标志文件并仅还原 MirrorLink 槽位原图与文本，**100% 保留 ICCOA CarLink 与 CarPlay**。

## 车机端安装与一键还原

```sh
# 1. 解压并安装（图标 + 5 语种文本 + 写入 icon_on_mirrorlink）
tar -xvf touareg_hicar_icon_v1.0.tar
sh touareg_hicar_icon_v1.0/install_hicar_icon.sh

# 可选：仅替换图标不改文本 / 暂不重启车机
sh touareg_hicar_icon_v1.0/install_hicar_icon.sh --icons-only --no-reboot

# 2. 一键无损还原（仅还原 MirrorLink 槽位，100% 保留 ICCOA CarLink 与 CarPlay）
sh /mnt/persist_new/backup/hicar_icon/uninstall_hicar_icon.sh
```
