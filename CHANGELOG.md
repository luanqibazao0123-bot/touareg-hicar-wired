# Changelog

本项目所有显著变更均记录于此。版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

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
