# 途锐 CR7 华为 HiCar 仪表投屏（SHM V2）

本文档整理了大众途锐 CR7（MH2p / QNX 6.6，15 寸中控 + 12 寸全液晶仪表，Display 4）上 **HUAWEI HiCar 投屏到全液晶仪表** 的实车效果、跨进程共享内存（SHM V2）协议规范、三协议共存让位规则与配置开关说明，所有协议字段均与仓库源码 [`src/hicar_cluster_shm.h`](../src/hicar_cluster_shm.h) / [`src/hicar_cluster_shm.c`](../src/hicar_cluster_shm.c) 逐字节对齐。

---

## 实车效果

<div align="center">
  <img src="media/hicar_cluster_projection.jpg" alt="大众途锐 CR7 华为 HiCar 双屏实车效果：15 寸中控屏与 12 寸全液晶仪表同步投屏" width="88%">
  <br>
  <sub>实车效果：15 寸中控与 12 寸全液晶仪表 Display 4 同步显示 HiCar 界面（仪表左侧保留油耗/挡位，右侧保留车速与媒体圆环）</sub>
</div>

---

## 架构总览

HiCar 主进程（`touareg_hicard`）在 HiSight 收到 H.264 Annex-B 视频流后，直接通过**无锁、零阻塞**的旁路写入器将码流镜像至 QNX 共享内存 `/cluster_h264_shm`，由仪表端渲染进程（支持 SHM V2 `"SEQ2"` / `src=3` 的 `cl_render` / `clusterd` v1.7+）实时读取并在 Display 4 解码上屏，不影响中控主屏 60fps 硬件解码。

```mermaid
flowchart LR
    Phone["华为 / 荣耀手机\n(HiSight H.264 视频流)"] --> HiSight["hicar_hisight\nRTSP + RTP/PES 解包"]
    HiSight --> NvDec["hicar_nvdec\n中控屏 1664×736@60fps 硬件解码"]
    HiSight -->|"Annex-B 旁路 (<5 μs, 零锁)"| SHM["hicar_cluster_shm\n/cluster_h264_shm (2,097,184 B)"]
    SHM -->|"SHM V2 (SEQ2 / HC / src=3)"| Cluster["仪表端 Display 4\ncl_render / clusterd v1.7+"]
    Interlock["三协议让位检测\n/tmp/cl_status & /tmp/iccoa_video_active"] -.->|"占用时 0ms 让位"| SHM
```

> **说明**：本开源仓库包含**发送端完整实现**（`hicar_cluster_shm` 写入、SPS 尺寸解析、SPS/PPS 缓存、AU 结束符补齐、三协议让位与主机单元测试），**有线与无线共用同一套 `HiSight → SHM V2` 旁路路径**（无线投仪表尚未单独标为实车回归）。默认安装配置 `deploy/cluster_map.conf` 为 `enabled=0`（保护未装仪表消费端的车机），如需启用请将 `/mnt/persist_new/vw_hicar/cluster_map.conf` 设为 `enabled=1`；实际仪表上屏需仪表 Display 4 侧配备兼容 SHM V2（`"SEQ2"`、`src=3`）的 `cl_render` / `clusterd` v1.7+ 消费端。

---

## 跨进程 SHM V2 二进制协议

- **共享内存名称**：`/cluster_h264_shm`（`shm_open`，权限 `0666`）
- **总大小**：`CLUSTER_SHM_V2_SIZE = 2,097,184` 字节（编译期 `_Static_assert` 强校验）

| 偏移范围 | 大小 | 字段 / 结构 | 说明 |
| --- | --- | --- | --- |
| `+0x000000 .. +0x00000F` | 16 B | `cluster_h264_shm_t` 头部 | `magic`、`write_pos`、`total_bytes`、`flags` |
| `+0x000010 .. +0x20000F` | 2,097,152 B (2 MiB) | `ring[CLUSTER_RING_SIZE]` | 循环 Annex-B H.264 字节环形缓冲（掩码 `0x1FFFFF`） |
| `+0x200010 .. +0x20001F` | 16 B | `cluster_h264_shm_ext_t` 尾部 | `ext_magic`、`write_begin`、`reserved[2]` |

### 头部字段（`+0x000000`）

| 偏移 | 类型 | 字段 | 取值与含义 |
| --- | --- | --- | --- |
| `+0x00` | `uint32_t` | `magic` | `0x48323634`（`"H264"`） |
| `+0x04` | `uint32_t` | `write_pos` | 环形缓冲写入偏移 `[0, 2 MiB - 1]` |
| `+0x08` | `uint32_t` | `total_bytes` | 单调递增累计写入字节数 |
| `+0x0C` | `uint32_t` | `flags` | 位定义见下表 |

**`flags` 位定义**：

| 位范围 | 宏 | 含义 |
| --- | --- | --- |
| `bit 0` | `CLUSTER_SHM_FLAG_ACTIVE` (`1u << 0`) | 投屏激活标志 |
| `bit 1` | `CLUSTER_SHM_FLAG_EXT_V2` (`1u << 1`) | 启用 16B V2 尾部扩展 |
| `bits 2..3` | `CLUSTER_SHM_SRC_MASK` (`0x3u << 2`) | 视频源：`0`=LEGACY，`1`=CARPLAY，`2`=ICCOA，**`3`=HICAR** |
| `bits 8..31` | 24-bit 心跳 | 非零单调递增心跳计数（`0xFFFFFF` 回绕到 `1`） |

### V2 尾部扩展（`+0x200010`）

| 偏移 | 类型 | 字段 | 取值与含义 |
| --- | --- | --- | --- |
| `+0x200010` | `uint32_t` | `ext_magic` | `0x53455132`（`"SEQ2"`） |
| `+0x200014` | `uint32_t` | `write_begin` | 写入 `ring` **之前**先发布的序号，用于无锁撕裂检测 |
| `+0x200018` | `uint32_t` | `reserved[0]` | `0x48430000 \| ((brand_id & 0xFF) << 8) \| 3`（高 16 位 `"HC"`；`brand_id`：`1`=huawei，`2`=honor，`7`=fullscreen） |
| `+0x20001C` | `uint32_t` | `reserved[1]` | 写入端进程 PID（用于存活检测，避免误抢占活进程） |

### 低延迟 AU 尾标与热路径特性

- 每个 Access Unit 刷新时附加 12 字节尾标 `00 00 00 01 09 E0 00 00 00 01 12 FF`（AUD + End of Sequence），对齐消费端低延迟解码（`ZeroDisplayDelay=1`）。
- 收到 SPS/PPS 时自动解析视频宽高（`hicar_cluster_parse_sps_dimensions`）并缓存（各自上限 `256 B`），在需要首帧/关键帧恢复时前置补发，确保仪表切入画面即可快速出图。
- 热路径写入目标 `<5 μs`：零锁、零系统调用、零阻塞。

---

## 三协议共存与让位规则

`hicar_cluster_shm` 严格遵守「**CarPlay / ICCOA 优先让位**」原则，绝不强行抢占或清除其他源的 `ACTIVE` 标志：

1. **原厂 CarPlay 检测**：读取 `/tmp/cl_status`，若文件修改时间在 **6 秒**内且含独立令牌 `rx=1`，立即判定 CarPlay 占用并让位。
2. **ICCOA CarLink 检测**：读取 `/tmp/iccoa_video_active`，若文件修改时间在 **6 秒**内且内容不是 `0`（空标志文件视为激活），立即判定 ICCOA 占用并让位。
3. **SHM 归属检测**：若 `/cluster_h264_shm` 已置 `ACTIVE` 且不满足（`ext_magic == "SEQ2"`、`reserved[0]` 高 16 位为 `"HC"`、`src == 3` 且 PID 非自己/已存活），则判定被其他活源占用，跳过写入与清零。
4. **通知 `touareg_castd` 让位**：激活时通过本地回环 `127.0.0.1:50423` 非阻塞（`<=200 ms`）通知 `touareg_castd` 释放 Display 4。
5. **断线重连宽限**：默认宽限 `6000 ms`，避免瞬断闪屏。

---

## 配置、状态与调试开关

### 配置文件 `cluster_map.conf`

按以下优先级覆盖加载（后者覆盖前者）：

1. `/mnt/app/eso/bin/apps/touareg_hicar/cluster_map.conf`
2. `/mnt/persist_new/vw_hicar/cluster_map.conf`
3. `/tmp/hicar_cluster_map.conf`

支持键名（默认均为 `1`）：

```ini
enabled=1
keep_video_in_bg=1
```

### 运行时文件说明

| 路径 | 作用 |
| --- | --- |
| `/tmp/cluster_source.state` | 实时状态输出（`source`、`brand`、`brand_id`、`model`、`product_name`、`vid`、`pid`、`src_w`、`src_h`、`fps`、`active`、`reconnecting`、`ts_ms`） |
| `/tmp/hicar_idr_req` | 关键帧请求触发文件（`150 ms` 轮询） |
| `/tmp/hicar_no_cluster` | 临时禁用开关（重启后失效） |
| `/mnt/app/eso/bin/apps/touareg_hicar/disable_cluster_map` | 持久化禁用开关 |
| `/tmp/cl_status` | 原厂 CarPlay 占用检测（只读） |
| `/tmp/iccoa_video_active` | ICCOA CarLink 占用检测（只读） |

---

## 主机验证

仓库自带的主机测试会直接注入一块 `2,097,184 B` 的内存缓冲，校验 SHM V2 `"H264"` / `"SEQ2"` / `"HC"` / `src=3` 归属、SPS 解析以及 CarPlay / ICCOA 让位逻辑：

```sh
python tools/build_host_tests.py
```

对应源码入口：

- 头文件与协议定义：[`src/hicar_cluster_shm.h`](../src/hicar_cluster_shm.h)
- 写入器与让位实现：[`src/hicar_cluster_shm.c`](../src/hicar_cluster_shm.c)
- 视频流旁路接入：[`src/hicar_hisight.c`](../src/hicar_hisight.c)
- 生命周期与 1Hz 心跳：[`src/main.c`](../src/main.c)
