# luci-app-zwrt-turboacc

**ZWRT 网络加速中心（TurboACC）** —— 基于 [Arthur97172/luci-app-turboacc](https://github.com/Arthur97172/luci-app-turboacc) 深度适配 ImmortalWrt 上游（`firewall4` / `nftables` / Linux 6.12–6.18+）与社区实战经验重构的独立通用插件。

## 核心进化与 ImmortalWrt 上游适配

1. **全架构自包含（`PKGARCH:=all`，免 `luci.mk` 与外部补丁）**
   - 原生支持 ARM64（MT798x / IPQ / RK3588 / 树莓派）、x86_64 等全平台，直接纳入 ZWRT ImageBuilder 1~3 分钟快速重打包（Fast-Repack）。
   - 保留 `/etc/config/turboacc` 配置名与 `luci.turboacc` ubus 兼容接口，内置 **Arthur97172 / 经典 chenmozhijin / 既有 `firewall` 配置自动迁移** 与旧版 Lua 残留清理。

2. **真实 `nftables` 核验与硬件溯源（告别“伪开启”假象）**
   - 直接解析 `nft list flowtables` 核验 **`flags offload`** 硬件流表是否真正激活，并结合网卡驱动溯源定位导致 `fw4` 自动降级软件分载的具体接口（如 USB 5G 网卡 `eth2`）；
   - 自动解析 `srcnat`/`dstnat` 中的 `jump srcnat_<zone>` / `dstnat_<zone>` 区域子链精准核验 IPv4/IPv6 Full-Cone NAT 实态（彻底修复仅查顶层链漏判 `fullcone6` 的盲区），且避免全表 `nft list ruleset` 的 CPU 尖峰；
   - 实时读取 MediaTek Filogic `/sys/kernel/debug/mtk_ppe/entries` 硬件绑定条目数、`bridger` 二层硬解与 `irqbalance` 状态。

3. **透明代理深度兼容、配置漂移检测与 SQM 体检**
   - 自动区分 **TUN 代理** 与 **TProxy/nftables 代理**（Open-Box / sing-box / OpenClash / HomeProxy / PassWall / Nikki / Mihomo / SSR+ / DAE）及 **SQM QoS**；
   - 支持 **「代理标记流自动旁路流分载」**：通过 `fw4` 原生原子包含目录 `/usr/share/nftables.d/ruleset-post/` 在 `flow offload @ft` 之前跳过带 `meta/ct mark` 的代理与策略路由连接，兼顾直连加速与代理不漏流；
   - **双源 UCI 配置漂移体检**：自动比对 `/etc/config/turboacc` 与 `/etc/config/firewall`，发现不一致时支持一键「以防火墙为准同步」或「以 TurboACC 覆盖生效」。

4. **完整加速栈一屏统筹与持久化**
   - **4 大场景一键预设**：`极速硬件直连` / `代理兼容均衡（推荐）` / `游戏低延迟 NAT1` / `纯净排障 / SQM 友好`；
   - **BBR + 队列调度器 (`default_qdisc`) + Conntrack 上限调优**：自动发现 `tcp_bbr` 与 `fq_codel`/`fq`/`cake`，支持按内存推荐调优 `nf_conntrack_max` 并持久化写入 `/etc/sysctl.d/90-zwrt-turboacc.conf`；
   - **MediaTek WED 持久化**：同步维护 `/etc/modules.d/mt7915e`（或 `mt7996e`）`wed_enable=Y/N` 启动参数并诚实提示重启及 `bridger` 二层加速需求；
   - **多核 Packet Steering / RFS**：直接联动 ImmortalWrt 原生 `network.@globals[0].packet_steering`（`0/1/2` 全核）与 `steering_flows` 流表深度；
   - **实时诊断面板**：直达 ZWRT `nftables` 数据包流向图，一屏查看 `flowtable ft` 网卡驱动归因、Conntrack 负载条、PPE 硬件流数、活跃 nftables 表与 `fw4.uc` 能力矩阵。

## 固件选包示例

```text
CONFIG_PACKAGE_luci-app-zwrt-turboacc=y
CONFIG_PACKAGE_kmod-nft-offload=y
CONFIG_PACKAGE_kmod-nft-fullcone=y
CONFIG_PACKAGE_kmod-tcp-bbr=y
```

## 命令行与 RPC

```sh
ubus call luci.zwrt_turboacc summary
ubus call luci.turboacc getStatus
/usr/share/ucode/zwrt_turboacc/main.uc summary
```

## 致谢与许可

本项目衍生自 [Arthur97172/luci-app-turboacc](https://github.com/Arthur97172/luci-app-turboacc)，遵循 **GPL-3.0-only** 开源协议。
