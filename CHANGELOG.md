# Changelog

本项目所有显著变更均记录于此。版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [2.0.14] - 2027-01-02

> 全面完善候选版（基于正式版 `v2.0.13`）：新增小艺控车 `type=500/508` 探测与 `:6001` 白名单桥接（默认安全关闭）、诊断日志与蓝牙棒检测增强、换标脚本极端 `noexec` 加固与卸载清理、脚本横幅版本统一。

### Added
- **小艺控车 `type=500/508` 协议探测与 `:6001` 白名单桥接（默认关闭、安全可控）**：
  - `src/hicar_dmsdp.c` 对 `module=1 type=500/508` 独立限额输出完整脱敏 JSON 日志（每会话 32 条 / 每条最多 960 B），方便实车抓取真实华为手机 schema。
  - 可选开关 `/tmp/hicar_veh_ctrl_probe_reply`：收到 `type=500` 时查询 `127.0.0.1:6001/caps` 并返回最小能力探测 JSON（绝不声明车窗/门锁/尾门可写）。
  - 可选开关 `/tmp/hicar_enable_veh_ctrl`：通过 `hicar_dmsdp_veh_ctrl_build_ac_path()` 严格白名单转发空调/风速/除雾/内外循环/座椅加热通风/方向盘加热至 `127.0.0.1:6001/ac?k=&v=`，**硬拦截一切 `window/sunroof/moonroof/door/lock/unlock/trunk/boot/tailgate` 指令**（新增 Suite 6 单元测试验证）。
- **诊断与蓝牙棒排查增强（`deploy/status_hicar.sh`、`deploy/modkit_persist_install.sh`）**：
  - 实时检测 `RTL8761B (0BDA:8771)` 蓝牙棒并提示无线前置条件；
  - `hicar_logs` 导出包新增 `icon_on_mirrorlink` 状态、`images.mcf` 大小摘要、`video.conf`、`cluster_map.conf` 及控车开关状态（严守零私钥/零 `trust.json`/零大文件）；
  - 备注 P2878 拆包核实的原厂 `efs-system/etc/eso/production/audio.json` 黑名单 `[325]`，便于后续蓝牙通话 HFP 实车排查。

### Fixed
- **换标脚本极端 `noexec` 加固与卸载清理（`tools/build_v2014_release.py`）**：
  - 若 `/tmp` 无法执行 `hicar_skin_patcher`，候选探测 `$APP_ROOT/eso/bin/apps` 前临时 `mount -uw "$APP_ROOT"` 并在 `cleanup_all` trap 恢复 RO；
  - `verify-mcf` 失败时清晰提示非 P2878 3,441 块皮肤或脏 CRC（安全跳过换标，核心正常）；
  - `uninstall_hicar_icon.sh` 还原成功后清理 `/mnt/persist_new/backup/hicar_icon/` 工具残留目录（保留 `*.orig`）。
- **版本横幅与测试断言统一**：`src/hicar_common.h`、`deploy/install_hicar.sh`、`deploy/uninstall_hicar.sh`、`deploy/rollback_hicar_v20.sh`、`deploy/status_hicar.sh`、`deploy/modkit_usb/update_*.sh`、`tests/test_hicar_wireless_e2e.c`、`tools/build_host_tests.py` 全部统一为 `2.0.14`。
- **代码复审加固（`v2.0.14` 原地修复更新）**：
  - `deploy/status_hicar.sh`：移除 QNX BWK `awk` 不支持的 `IGNORECASE=1` 单行蓝牙棒检测，复用上方正确的多行 `RTL_USB` 检测；
  - `src/hicar_dmsdp.c`：修复 `dmsdp_fmt_ac_bool` 子串误判（改用 `dmsdp_strcasecmp`）、`dmsdp_fmt_ac_temp` `NaN` 穿透校验、`dmsdp_fmt_ac_int` `strtol` 溢出截断与小数校验、`dmsdp_http_status_is_200` 精确状态行判断、`dmsdp_json_has_forbidden_ctrl` 超深嵌套 fail-closed、`vc_log_count` 每会话 32 条重置；
  - `tools/build_v2014_release.py`（`uninstall_hicar_icon.sh`）：补齐极端 `noexec` 分区下探测 `/mnt/app/eso/bin/apps` 前临时 `mount -uw` 及退出回挂 RO；
  - `tests/test_hicar_media_e2e.c`：补充上述全部边界回归断言。

## [2.0.13] - 2027-01-02

基于正式版 **`v2.0.12`**，**仅合入「风格 1」高清纯白 `HUAWEI HiCar` 图标修复（`skin_pack v1.1`）及配套安装/卸载脚本加固**；完整保留 `v2.0.12` 全部核心功能（不包含 `test/hicar-double-ok-switch` 分支未实车验证的双击 OK 切换实验改动）。

### Added
- **风格 1 原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`skin_pack_hd_v11` / `v1.1`）**：
  - 像素级对齐途锐 P2878 原厂 `Apple CarPlay` / `ICCOA` 几何与透明度（激活态 `alpha=255`、待机态 `alpha=115`）。
  - 完整覆盖全部 **11 个 MirrorLink 专属槽位**（`1492, 2269, 2273, 2397, 2401, 2402, 2652, 2674, 2675, 2933, 2934`）；**零改动** ICCOA CarLink、Baidu CarLife、Apple CarPlay 与 Android Auto。
  - 新增 `tools/build_v2013_release.py` 构建与全链路校验脚本及 `docs/RELEASE_NOTES_v2.0.13.md`。
- **`README.md` 顶部下载区升级**：下载板块置顶，点击即可直接下载 `touareg_hicar_usb_v2.0.13.zip` 刷机包。

### Fixed
- **窄版与横版图标边距零裁切**：修正 `MCF[2397/2401/2402]`（`206×92`）右边缘像素裁切与 `MCF[2269/2273]`（`240×64`）留白过紧问题；全量 11 槽位通过 `edge_a=0`、对称留白硬断言（`240×64` `L12/R12`、`206×92` `L11/R11`）。
- **QNX `/mnt/persist_new`（`noexec`）换标器执行隐患**：`install_hicar_icon.sh` / `uninstall_hicar_icon.sh` 自动在可执行分区（`/tmp` → `/mnt/app/eso/bin/apps` → 备份目录）临时运行 `hicar_skin_patcher` 并于退出后清理；补齐 `oem_ml_blocks.bin` 首次备份与 `icon_on_mirrorlink` 写入校验。
- **`deploy/modkit_usb/update_install.sh` / `update_uninstall.sh`**：集成图标安装/还原步骤，统一透传 `HICAR20_*`（兼容 `HICAR_*`），通过 4 场景全链路沙盒 E2E 验证。

## [2.0.12] - 2026-12-31

整合全部分支优化（`test/issue1-v2.0.12`、`test/issue2-v2.0.12`、`test/issue3`、`test/issue4-v2.0.12`）与 **HiCar 投仪表（SHM V2）文档及实拍图**。

### Added
- **HiCar 仪表投屏（Display 4 / SHM V2）**：`hicar_cluster_shm` 提供无锁、零阻塞（`<5 μs`）的 `/cluster_h264_shm`（`2,097,184 B`，`"SEQ2"` / `"HC"` / `src=3`）H.264 Annex-B 旁路写入（有线/无线同一套代码路径），与原厂 CarPlay、ICCOA 自动让位；新增 [`docs/cluster-projection.md`](docs/cluster-projection.md) 与实拍图 `docs/media/hicar_cluster_projection.jpg`。默认 `deploy/cluster_map.conf` 保持 `enabled=0` 以保证未装仪表消费端的车机安全，升级时零触碰保留用户既有配置。
- **内置 `:6036/mic/route` 纯上行路由端点（`VWHicarBridge.jar`）**：新增 `GET /mic/route?op=<start|stop>&conn=<169|159|113>`（严格白名单、`requestConnection` 绝不调用 `fadeToConnection`、通话退让 409、50s 安全熔断、状态上报）。
- **HarmonyOS 7.0 适配验证**：收录 Pura X Max 典藏版截图（`docs/media/pura-x-max-harmonyos7.svg`）与 `ORICO BTA-508`（`RTL8761B`）蓝牙棒无线说明。

### Fixed
- **Issue #1 & #3（有线重连 STS `code=17`）**：新增强制 PAKE 重配自愈（`has_pin=true + pin_code`、3 次熔断）与实验性身份轮换 + 精准 `trust` 清理（`/mnt/persist_new/vw_hicar/code17_rotated_id`，禁用开关 `/tmp/hicar_no_code17_id_rotate`），并补充脱敏 `selfVerify` / `digestFp` / `authForm` 诊断日志。
- **Issue #3 & #4（真全屏显示与重连保持）**：`HmiViewProbe` 归一化 `(395,80,1525x720)`（#4）与 `(423,173,1276x570)`（#3/#1 原厂未补丁 `Cm_429C`）至 `(240,80,1672x748)`；检测到居中缩小框时前置 `[59,16]` 并以车机级粘性标记 `unitHasCenteredCarlifeBox` 在重连时持续保持，弹窗/语音/空调/座椅 PushUp/R 档（`[16,17]`）0ms 让位回 `[16,59]`；默认开启大瓷砖触控（逃生开关 `/tmp/hicar_no_dm_front`、`/tmp/hicar_no_crop_fix`、`/tmp/hicar_bigtile_passthrough`）。
- **Issue #3（搜索输入法双字符）**：重构 `src/main.c` `on_veh_touch()` 为终态收束 anti-double-tap 状态机，`PRESS -> TAP` 仅发送一次 `TOUCH_DOWN + TOUCH_UP`。
- **Issue #2 & #3（小艺语音上行与回应音量）**：
  - `hicar_dmsdp.c`：有线 `ncm0` 检测到 `bind_ip:25010` 被原厂 EXLAP 占用时，自动将 `speaker1` 切到 UDP `7204` 并为 `mic1` 独占保留 TCP `7202`（逃生开关 `/tmp/hicar_wired_spk_tcp_always`）；
  - `hicar_audio.c`：将 MIC 路由端口由不存在的 `:6039` 修正为内置 `:6036/mic/route`（逃生开关 `/tmp/hicar_no_mic_route`）；
  - `hicar_audio.c`（合入 `test/issue2-v2.0.12` r4）：修正 `AI_ASSISTANT` 提示位导致的 `music_bus` 回复后 `-12 dB` 压低问题，并新增心跳字段 `mg=` / `ovh=`；
  - `hicar_audio.c`（r8）：`call_duplex` 且 `voice_bus`/`ring_bus` 为空时保留 `music_bus` `204/256`，修复微信/VoIP 通话下行静音。
- **Issue #2 & #3（原厂蓝牙 HFP 通话透传与挂断恢复）**：
  - `hicar_audio.c`（合入 `test/issue3` r11 + `test/issue2-v2.0.12` r5）：**默认开启原厂蓝牙 HFP 透传**（不再在会话启动时踢掉原车蓝牙 HFP；`call_voice_rx_frames < 3` 时跳过通话边沿让位），保留逃生开关 `/tmp/hicar_force_session_hfp_yield` 与 `/tmp/hicar_force_call_hfp_yield`；
  - `hicar_dmsdp.c`（合入 `test/issue2-v2.0.12` r5）：默认回复 `virtualModem (type=523)` 能力查询 `errorCode=100003, data.showCallUI=0` 以引导蜂窝通话走原车蓝牙 HFP（实验开关 `/tmp/hicar_enable_virtual_modem` 可改回 `100000`），并在 `callState=0` 时主动清除 `MODEM_CALL`/`IP_CALL` 防止挂断后音乐卡在 `-12 dB`；新增限频 `audioFocus` / RTP 路由诊断日志。
- **P2878 无线日志文案修正**：修正 `hicar_wifi_ap.c` 中“切到 5GHz”的误导提示，如实反映途锐 P2878 原厂菜单无独立 5GHz 开关、当前以 2.4GHz 兼容模式运行。

### Notes
- 默认 DPI 保持 `220`（与 `v2.0.11` / `test/issue3` 一致）；偏好 `160`（1:1 像素）的用户可在 `/mnt/persist_new/vw_hicar/video.conf` 中设置 `dpi=160`。
- 本版整合了已经在实车验证通过的多项修复（重连、全屏、触摸去重、小艺收音、微信通话、BTA-508 无线建链）；其中**默认 HFP 透传（r11）与 `virtualModem(523)` 组合行为**及**无线 + 仪表投屏同开场景**仍待更多车型/手机持续实车回测。
- 因目前尚未自动读取原车真实蓝牙适配器 MAC，`DeviceInfo (101)` 中的 `bluetoothMac` 暂未与轮换认证 ID 解耦；部分手机拨打蜂窝电话时可能仍需手动点一次蓝牙输出。

## [2.0.11] - 2026-12-24

### Fixed
- **Issue #2（小艺声音小）**：修复 `hicar_audio.c` 在 `mic1` 激活期间误将 `voice_gain_q8` / `ring_gain_q8` 一并压低至 `-24 dB`（`16/256`）的 Bug；现仅对背景 `music_bus` 压低做本地防回声，小艺语音与提示音保持清晰响度（`204/256` / `230/256`）。
- **Issue #2（静音看门狗误触）**：在语音助手激活（`voiceState=1`）期间暂停 `Silence WD L1/L2` 静音恢复看门狗，避免误发 `MEDIA_PAUSE/PLAY` 打断小艺对话。
- **Issue #2（开机首启加载防护）**：在 `hicar_nvdec.c` 中为 `libscreen.so.1` 的 `dlopen` 增加一次 200ms 延迟重试与详细告警日志，缓解开机早期图形服务未就绪导致首启退出的情况。

### Changed
- **Issue #2（画面清晰度与 DPI 优化）**：默认 DPI 从 `260` 调整为 `220`（逻辑宽度 `1024vp → 1210vp`，保留 `lg` 宽屏卡片布局，图标与文字更细腻紧凑）。
- **新增视频/DPI 可选配置**：支持通过 `/mnt/persist_new/vw_hicar/video.conf`（或临时调试 `/tmp/hicar_video.conf`）覆盖 `dpi`、`video_w`、`video_h`、`fps`（严格校验范围与 16 对齐），无需重新编译即可按个人偏好微调。

### Diagnostics
- 新增 `mic1` 上行采集轻量电平日志（约每秒 1 行 `MIC uplink stats: peak=...`），便于排查麦克风收音增益问题。
- 新增未识别 DMSDP JSON 报文限频采样日志（前 12 条，脱敏截断 220B），为后续接通有线 HiCar 导航 TBT → HUD 转向箭头做准备。

### Notes
- 包含 `v2.0.10` 的全部修复（含 Issue #1 STS M17 fallback）。
- 原车 P2878 投屏物理窗口固定为 `1680×746`，当前 `1664×736@60fps` 已接近 1:1 点对点输出；本版通过调低 DPI 与开放配置改善观感细腻度。
- 无线多点触控与有线仪表/HUD 投屏仍在适配验证中，暂未包含在本次公开发布版内。

## [2.0.10] - 2026-12-20

### Fixed
- **Issue #1**：首次配对 STS M17 找不到对应 `serviceId` 时回退至 `default_service_id`，修复部分华为机型首连认证失败问题。

## [2.0.9] - 2026-12-17

### Added
- 完整开源发布：核心 C11 协议栈、字节级线协议规范（`docs/HICAR_WIRE_SPEC.md`）、构建/部署脚本、OSGi 桥接、增量换标皮肤包与主机端测试套件。
- 有线 USB CDC-NCM 虚拟以太网承载完整 HiCar 协议栈（Nearby → HiChain → DMSDP → HiSight）。
- RTL8761B 双模蓝牙 Hub、bcm0 5GHz Wi-Fi AP、BT HFP 来电唤醒协同通道。
- 增量换标皮肤包（`skin_pack`）：MirrorLink 槽位原位替换为 HiCar 图标，三图标零冲突共存。
- 严格 QNX 6.6 / P2878 安全安装器（幂等升级、写盘前校验、一键无损卸载/回滚）。

### Changed
- 与 Apple CarPlay、ICCOA CarLink 三协议零冲突共存。

### Security
- 安装前 `FILE_SIZES` + `SHA256SUMS` + ELF/JAR 魔数 + MH2p 环境审计，NOR Flash 写前校验与只读回挂。

## [1.x - 2.0.x] - 2026-12-16 及更早

- 内部迭代版本（未公开），覆盖有线 HiCar 建链、HiChain 认证、DMSDP/HiSight 媒体通道与实车验证。
