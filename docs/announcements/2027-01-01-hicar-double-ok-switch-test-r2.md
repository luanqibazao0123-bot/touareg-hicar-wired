# [测试版 r2 / 未实车验证] 修复自定义皮肤（v23_idle）与 HiCar 双击 OK 抢键冲突（v2.0.12-double-ok-r2）

> **状态声明：测试分支构建，尚未实车验证（NOT YET REAL-CAR TESTED）**
> - 本版仅发布于测试分支 `test/hicar-double-ok-switch` 与 GitHub Pre-release（Tag：`v2.0.12-double-ok-r2`）
> - **未合并 `main`、未发布正式 Release、未关闭任何 Issue**

---

## 一、本次修复的冲突根因（对照实车源码定位）

针对网友反馈「**装有自定义皮肤时，双击 OK 无法呼出 HiCar 投屏仪表**」，核查 `VWClusterNav`（`NavZoom.java` / `Rebind.java`）与 `clusterd.c` 后定位到 4 处真实冲突：

1. **`vwcn.NavZoom` 把自定义皮肤（`v23_idle` / `gles60_mode`）误判为 CarPlay，正面抢键**：
   - `clusterd` 在开启 `gles60_mode`（自定义皮肤）且无投屏流时会发 `idle58,33;rate30;st`，`Rebind.java` 会将 `Rebind.streamHold` 设为 `[58, 33]`；
   - `NavZoom.java` 仅判断 `!offroadShown && Rebind.streamHold == null`，因此在 `r1` 全透传下，`NavZoom` 会同时触发 `Rebind.requestToggle("ok-double-tap")`，写入 `/tmp/vwcn_user_native=1` 并把图层踢回 `[33]`（或把 `[58, 33]` 皮肤切回），与 HiCar 双击状态机正面打架。
2. **自定义皮肤下保存态为 `hicar` 但实际未推流时，首次双击被反向切成 `stock`**：
   - 若此前 `cluster_map.conf` 为 `enabled=1` 或存有 `mode=hicar`，但自定义皮肤正占屏（`/tmp/cluster_source.state` 中 `active=0` 或不存在），`r1` 仅看保存态 `hicar` 会把目标翻转为 `stock`，反而无法呼出 HiCar。
3. **Display 4 门禁过死，拦截仅含 `[58]` 的自定义皮肤图层**：
   - `r1` 仅允许包含 `33` 的 Display 4 图层，若自定义皮肤配置仅挂载 `[58]`（不含 `33`），会被 `display4_not_map:[58]` 拦死。
4. **切入 `hicar` 时未清理 `v23_idle` 遗留的 `/tmp/vwcn_user_native` 标志，且等待 `NavZoom` 挂载偏慢（`45s → 35s`）**。

---

## 二、r2 修复内容

- **HiCar 模式下安全绕过 `vwcn.NavZoom` 双击状态机**：
  - 仅在 **华为 HiCar 已连接 + 苹果 CarPlay 未活跃 + ICCOA 未活跃 + `/tmp/v23_offroad_shown` 不存在 + 无硬禁用开关** 时，对 `activateAutozoom` / `deactivateAutozoom` 反射直达 `NavZoom.delegate`（原厂 `NavigationService`），保留 BAP `Status ACK` 避免重传，同时彻底阻止 `vwcn.NavZoom` 误抢键和乱写 `/tmp/vwcn_user_native`；
  - **苹果 CarPlay 模式 / 未连 HiCar / ICCOA / 越野仪表弹出态**：100% 照常调用 `vwcn.NavZoom`，原有 CarPlay 双击、退出越野、上下键切皮肤行为零影响。
- **实况对齐防止反向切换**：
  - 仅当保存态为 `hicar` **且** 新鲜 `/tmp/cluster_source.state` 确认 `source=hicar` + `active=1` 时，双击 OK 才切回 `stock`；否则重新断言 `hicar`（递增 `seq` 触发 `touareg_hicard` 激活 SHM V2 + `force_sps_pps_next_idr`）。
- **Display 4 图层兼容 `[58]` 与 `[33]`**：自定义皮肤单层 `[58]` 或 `[58, 33]` 与原车地图 `[33]` 均可响应双击 OK。
- **切入 `hicar` 时清理残余 `/tmp/vwcn_user_native`**，并将 `NavZoom` 挂载等待时间由 `45s` 缩短至 `35s`。
- **增强 `[CL_SW]` 探针日志与 `:6036/cluster/status`**：补充 `vwcnUserNative`、`clusterSourceHiCarActive`、`navZoomBypassStatus`、`navZoomBypasses` 字段，方便实车一把定位。

---

## 三、下载与校验

- **测试刷机包**：`touareg_hicar_test_double_ok_v2.0.12_r2_usb.zip`
- **文件大小**：`1,065,261` 字节
- **SHA-256**：`98eb36a9644130b3a66ab499e9e0a7d40e320af702043c466c6e7d161beae7bd`
- **`VWHicarBridge.jar`**：`179,548` 字节（SHA-256 `d62fbd1d0aa42bee3057ddcf61ba0c188d0d6457521fa9852f57627f07989565`）
- **`touareg_hicard`**：`752,168` 字节（沿用 r1，SHA-256 `9f38823d2976adb2159dc0d38ef268f1a7e3e9fda4b22d91061561f88bd8ee17`）

---

## 四、刷机与验证方法

1. FAT32（≤32 GB）U 盘根目录解压 `touareg_hicar_test_double_ok_v2.0.12_r2_usb.zip`（直接可见 `Data/`、`Meta/`、`Mods/`、`Logs/`），插前排数据 USB 口升级重启。
2. 装有自定义皮肤的车机上连接华为 HiCar：
   - 在自定义皮肤画面（`[58, 33]` 或 `[58]`）或原车地图（`[33]`）双击方向盘 OK → 预期呼出 **HiCar 投屏仪表**（不再被 `NavZoom` 踢回 `[33]` 或切回皮肤）；
   - 再次双击 OK → 预期即时退回 **原车地图**。
3. 断开 HiCar 连接苹果 CarPlay，在仪表地图页双击 OK → 预期 HiCar **不执行、不抢按键**，原厂 / `a78c7` 双击行为完全不变。
4. 若仍异常，请导出 `/tmp/hicar_probe.log`（重点 `[CL_SW]` 行）与 `/tmp/vwcn.log`（重点 `switch:` / `v23-select:` 行）及 `cat /tmp/hicar_cluster_mode /tmp/cluster_source.state`。

---

## 五、主机审计结果

- `java_bridge/build_bridge.py`：PASS — `35` 个 class，100% Java 1.4 (`major <= 48`)，`HicarBridgeTest` **1425 assertions** 全过（新增 `[58]` 自定义皮肤、失活态防反向切换、清理残留 `/tmp/vwcn_user_native`、HiCar 绕过 `vwcn.NavZoom`、CarPlay 放行 `vwcn.NavZoom` 用例）
- `tools/package_usb_modkit.py`：PASS — SWDL 15 文件 SHA-1、LF、POSIX lint、QNX ELF ABI、Java 1.4、0 隐私泄漏审计全部通过
- **待实车确认**：若网友使用**老版本自定义皮肤包**（非 `vwcn.NavZoom` 或混淆过 `delegate` 字段），日志会输出 `navZoomBypass=field_missing`，请回传日志以便精准适配。
