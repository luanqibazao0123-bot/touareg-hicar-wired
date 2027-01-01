# [测试版 / 未实车验证] 华为 HiCar 方向盘双击 OK 切换仪表投屏（v2.0.12-double-ok-r1）

> **状态声明：测试分支构建，尚未实车验证（NOT YET REAL-CAR TESTED）**
> - 本版仅发布于测试分支 `test/hicar-double-ok-switch` 与 GitHub Pre-release（Tag：`v2.0.12-double-ok-r1`）
> - **未合并 `main`、未发布正式 Release、未关闭任何 Issue**

---

## 一、功能说明

- 在**「原车地图」**（`stock`）与**「华为 HiCar 投屏仪表」**（`hicar`）**两状态之间切换**；
- **无菜单、无上下键选择、无第三种模式**；
- **即时生效**：不依赖修改 `cluster_map.conf` 后重启车机；
- **状态持久化**：切换结果写入运行态 `/tmp/hicar_cluster_mode`，并由 root 守护进程 `touareg_hicard` 镜像持久化到 `/mnt/persist_new/vw_hicar/cluster_mode.state`（目录权限保持 `700 root:root`），车机重启后自动恢复上次选择；
- **零侵入 `cluster_map.conf`**：未显式切换前（两个状态文件都不存在时）仍沿用 `cluster_map.conf` 默认值（默认 `enabled=0`，保护未安装 SHM V2 仪表消费端的车机）；硬禁用开关 `/tmp/hicar_no_cluster` 与 `disable_cluster_map` 保持最高熔断优先级。

---

## 二、按键事件来源与触发条件

### 按键事件来源（已查清，非猜测）

根据途锐 CR7（MH2p P2878）实测：方向盘 OK 键与上下键**不上报** `DSIKeyPanel ATTR_KEY2`，而是走 **BAP 导航协议层**：

- `de.vw.mib.bap.mqbab2.common.api.APIFactory.navigationService`（接口 `de.vw.mib.bap.mqbab2.common.api.navigation.NavigationService`）
  - `activateAutozoom()`：OK 键按下（`act = +1`）
  - `deactivateAutozoom()`：OK 键（`act = -1`）或上下键伴随上报
  - `incrementZoomIndex()` / `decrementZoomIndex()`：上下键（用于 200ms 窗口内吞掉伴随的 `deactivateAutozoom`，绝不误计 OK 按键）

`VWHicarBridge` 新增纯反射、Java 1.4 兼容的 `ClusterSwitchController`，以**100% 透传观察代理**方式链式挂在 `APIFactory.navigationService` 外层（无论下层是原厂对象还是 `a78c7` `vwcn.NavZoom` 代理），绝不修改参数、返回值或拦截原有按键。

### 严格触发条件（缺一不可）

1. **华为 HiCar 已连接**（`HmiViewProbe.isVirtualHiCarActive()` 或新鲜 `/tmp/hicar_video_active` / `/tmp/proj_owner.state` 含 `source=hicar`）；
2. **苹果 CarPlay 模式绝对不执行、不抢按键**（检查 `CarlifeNativeHost.isRealDeviceBusy()`、`/tmp/cl_status` 6s 内含 `rx=1`、`/tmp/cluster_cp.state` 非 HiCar 活跃会话），完整保留原厂 / `a78c7` 双击行为；
3. **ICCOA CarLink 未活跃**（`/tmp/iccoa_video_active`）；
4. **越野仪表弹出态未显示**（`/tmp/v23_offroad_shown` 不存在，让位给 `NavZoom`）；
5. **Display 4 处于地图上下文**（若已观测到 Display 4 `showDisplayables(4, ids)`，要求包含地图图层 `33`，即 `[33]` 原车地图或 `[58, 33]` 投屏地图）；
6. **未触发硬禁用开关**（`/tmp/hicar_no_cluster` 与 `disable_cluster_map` 不存在）。

防误触窗口与 `a78c7` `NavZoom` 实测时序对齐：
- `DEACT_DELAY_MS = 200ms`（过滤上下键伴随 `deactivateAutozoom`）
- `RETRY_MIN/MAX_MS = 500..700ms`（过滤同向 600ms BAP 重试帧）
- `DOUBLE_TAP_MAX_MS = 2000ms`（两次独立 OK 按键间隔 `100..2000ms`）
- `MAP_COOLDOWN_MS = 2500ms`（切换后防抖冷却）

---

## 三、主要改动文件

- **C 守护进程（`touareg_hicard`）**：
  - `src/hicar_cluster_shm.h` / `src/hicar_cluster_shm.c`：新增两态持久化模式 `stock` / `hicar`、200ms 实时轮询、root 同步落盘 `/mnt/persist_new/vw_hicar/cluster_mode.state`、开机自动恢复并镜像到 `/tmp/hicar_cluster_mode`、修复从 `stock` 切回 `hicar` 时无法自动重新 `activate()` 的问题并置位 `force_sps_pps_next_idr`。
  - `src/main.c`：同步 `hicar_cluster_shm_set_stream_live(app->cluster, streaming && !deep_sleep)`。
- **Java 桥（`VWHicarBridge.jar`，Java 1.4）**：
  - `java_bridge/src/vwhicar/ClusterSwitchController.java`：新增透明 BAP `NavigationService` 观察代理、严格互斥门禁、两态切换执行、探针日志 `[CL_SW]` 与 `:6036` 端点处理器。
  - `java_bridge/src/vwhicar/HmiViewProbe.java`：暴露 `isVirtualHiCarActive()`，只读记录 Display 4 图层数组（不修改参数）。
  - `java_bridge/src/vwhicar/AudioFocusServer.java`：新增仅 `127.0.0.1` loopback 可访问的 `GET /cluster/status` 与 `GET /cluster/mode?set=hicar|stock|toggle`。
  - `java_bridge/src/vwhicar/Activator.java`：启动与优雅停止 `ClusterSwitchController`。
- **单元测试**：
  - `java_bridge/test/vwhicar/HicarBridgeTest.java`：新增 `testDoubleOkClusterSwitchController()`（1421 断言全过）。
  - `tests/test_hicar_media_e2e.c`：新增 `Suite 6` 两态即时切换与重启持久化回归测试。

---

## 四、下载与校验

- **测试刷机包**：`touareg_hicar_test_double_ok_v2.0.12_r1_usb.zip`
- **文件大小**：`1,064,202` 字节
- **SHA-256**：`347f0ab916972dd1be8ed9b7e8548d6578e3603c8c9ea74edbfb97d03c10fa97`
- **基线版本**：基于 `main` (`v2.0.12`, `0ea6baa`)，未包含 `test/issue3` 分支未合入的 `r12` 改动。
- **前提条件**：实际在仪表盘显示 HiCar 画面需车机 Display 4 侧已安装兼容 SHM V2（`"SEQ2"` / `src=3`）的 `cl_render` / `clusterd` v1.7+ 消费端。

---

## 五、刷机方法（单 U 盘免拆直刷）

1. 准备 <= 32GB、**FAT32** 格式 U 盘，将 `touareg_hicar_test_double_ok_v2.0.12_r1_usb.zip` 内全部文件解压到 U 盘根目录（根目录直接可见 `Data/`、`Meta/`、`Mods/`、`Logs/`，勿多套一层文件夹）。
2. 启动车辆保持供电，插入前排扶手箱或中控下方数据 USB 口，等待车机自动更新并重启（约 2–3 分钟）。
3. 提示完成后拔出 U 盘；**升级不会改动现有 `cluster_map.conf`、`iccoa_crop.conf`、`hicar_crop.conf` 或原车 CarPlay / ICCOA 配置**。

### 应急禁用 / 回退

- 临时禁用仪表投屏（不卸载）：`touch /tmp/hicar_no_cluster`（重启失效）
- 持久化禁用仪表投屏：`touch /mnt/app/eso/bin/apps/touareg_hicar/disable_cluster_map`
- 切回正式版 `v2.0.12`：刷入正式版 `touareg_hicar_usb_v2.0.zip` 覆盖升级即可。

---

## 六、实车验证方法（未实车验证，请按以下项逐条核验）

### 1. 基础双击切换验证（华为 HiCar 已连接）
1. 连接华为手机并确认中控 HiCar 正常出画面、仪表切到原车地图页；
2. 快速双击方向盘右侧 **OK** 键 → 预期切换至 **华为 HiCar 投屏仪表**（无需改 `cluster_map.conf`，无需重启）；
3. 再次快速双击方向盘右侧 **OK** 键 → 预期即时退回 **原车地图**；
4. 验证过程中无菜单弹窗、上下键不触发 HiCar 模式菜单、无第三种模式。

### 2. 重启持久化验证
1. 在「华为 HiCar 投屏仪表」状态下熄火/重启车机，重新连接华为手机 → 预期保持上次选择的 `hicar` 模式；
2. 切回「原车地图」后重启车机，重新连接华为手机 → 预期保持上次选择的 `stock` 模式。

### 3. 苹果 CarPlay 互斥验证（关键）
1. 断开 HiCar，连接苹果 CarPlay（有线或无线）；
2. 在仪表地图界面双击方向盘 OK 键 → 预期 HiCar **不执行、不抢按键**，原厂 / `a78c7` 双击行为完全正常；
3. `/tmp/hicar_cluster_mode` 不应因 CarPlay 双击而发生变化。

### 4. SSH 本地探针与日志检查（可选）
```sh
# 1) 查看控制器状态、门禁与计数（仅车机本机 127.0.0.1）
# 若无 curl 可查看 /tmp/hicar_probe.log 与 /tmp/hicar_debug.log
awk '/\[CL_SW\]/' /tmp/hicar_probe.log
awk '/CL_SHM/' /tmp/hicar_debug.log
cat /tmp/hicar_cluster_mode
cat /mnt/persist_new/vw_hicar/cluster_mode.state
```

> 若实车出现 `navProxyStatus=waiting_navzoom` / `api_unavailable` / `hook_err`，或双击 OK 未见 `[CL_SW] OK tap` 日志，请导出 `/tmp/hicar_probe.log` 与 `/tmp/hicar_debug.log`（或使用 `hicar_logs` 空文件夹 U 盘免 SSH 导出）反馈。

---

## 七、构建与主机审计结果

- `java_bridge/build_bridge.py`：PASS — `35` 个 class，100% Java 1.4 (`major <= 48`)，`HicarBridgeTest` **1421 assertions** 全过；`VWHicarBridge.jar` `178,537 B`（SHA-256 `575bab3c5ce80146c3bed8d1c8d2141997454f73e33995a040d69ab2f440930d`）
- `tools/build_host_tests.py`：PASS — 全部 **7 个** C11 主机测试套件（含新增 `Suite 6` 两态即时切换与重启持久化）100% 通过
- `tools/build_qnx.py`：PASS — QNX 6.6 ARMv7 `-Wall -Wextra -Werror` 零警告，`153/153` P2878 符号解析通过；`touareg_hicard` `752,168 B`（SHA-256 `9f38823d2976adb2159dc0d38ef268f1a7e3e9fda4b22d91061561f88bd8ee17`）
- `tools/package_usb_modkit.py`：PASS — SWDL 15 文件 SHA-1、Unix LF、POSIX lint、QNX ELF ABI、Java 1.4、隐私零泄漏审计全部通过

---

## 八、已知局限与待实车确认项

1. **未实车验证**：上述主机测试与交叉编译已通过，但尚未在实车 IBM J9 OSGi 与 `VWClusterNav`（`vwcn.NavZoom`）共存环境下验证 `APIFactory.navigationService` 链式代理的运行时行为；
2. 若车机使用其他未公开的 `NavigationService` 实现路径或 `vwcn.RGGate` 安装时机晚于 45s，控制器会按 5s 周期复查并在外层重挂，但仍需实车日志确认；
3. 切回 `hicar` 时目前通过 `force_sps_pps_next_idr` 置位等待下一 IDR + 缓存 SPS/PPS 补发，首帧出图耗时需实车评估；
4. 实际在仪表上屏仍依赖车机侧兼容 SHM V2（`"SEQ2"` / `src=3`）的 `cl_render` / `clusterd` v1.7+ 消费端。
