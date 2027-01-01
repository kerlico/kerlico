# Kerlico 文档

[English](../README.md) · [简体中文](README.md)

先看[构建说明和协议支持表](../../README.zh-CN.md)。主程序固定了每个协议的提交版本。要确认某个发行版的行为，请在对应版本的 `protocols/<name>/docs/zh/design.md` 中查阅协议设计。

| 任务 | 参考文档 |
| --- | --- |
| 跟踪连接、选择出口或配置落地节点 | [系统架构](architecture.md) |
| 连接路由器、配置 DNS 或查看管理 API | [服务端组件](architecture.md#4-服务端组件) |
| 分析性能热点或比较实测基线 | [优化指南](optimization.md) |
| 修改模块、图表或发布版本 | [仓库规范](standards.md) |
| 了解历史决策 | [协议分仓](adr/0001-one-repository-per-protocol.md) · [MP-BGP 与对等链路](adr/0002-layered-bgp-and-link-modules.md) · [双语文档](adr/0003-bilingual-documentation.md) |
| 跟踪进行中的工作 | [工作计划（英文）](../plans/README.md) |

已采纳的决策记录反映决策当时的设计。当前行为以系统架构和各模块的设计文档为准。例如，BLAKE3 由 SDK 提供，Nitrogen 实现当前的 TCP 对等链路。

## 协议设计

- 代理入站和落地拨号支持 [SOCKS5](https://github.com/kerlico/socks/blob/main/docs/zh/design.md)、[Shadowsocks](https://github.com/kerlico/shadowsocks/blob/main/docs/zh/design.md)、[VLESS](https://github.com/kerlico/vless/blob/main/docs/zh/design.md)、[AnyTLS](https://github.com/kerlico/anytls/blob/main/docs/zh/design.md)、[mieru](https://github.com/kerlico/mieru/blob/main/docs/zh/design.md) 和 [Hysteria 2](https://github.com/kerlico/hysteria2/blob/main/docs/zh/design.md)。
- IP 隧道中，[WireGuard](https://github.com/kerlico/wireguard/blob/main/docs/zh/design.md) 同时支持入站和落地，[OpenVPN](https://github.com/kerlico/openvpn/blob/main/docs/zh/design.md) 仅支持入站。
- 路由器之间由 [Nitrogen](https://github.com/kerlico/nitrogen/blob/main/docs/zh/design.md) 传输 IP 数据包和 BGP 消息。
