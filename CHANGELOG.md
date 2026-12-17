# Changelog

本项目所有显著变更均记录于此。版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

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
