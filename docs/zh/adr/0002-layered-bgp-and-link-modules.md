# 0002. SDK 内的通用 MP-BGP 路由器与经过认证的对等链路模块

[English](../../adr/0002-layered-bgp-and-link-modules.md) · [简体中文](0002-layered-bgp-and-link-modules.md)

- 状态为已采纳
- 日期为 2026-12-30

## 背景

`kerlico` 的入站和落地模块移交四层 TCP 流和 UDP 关联（`InboundStream` 和 `Handoff`），终止内层连接，并根据节点规则得到 `OutboundChoice`。将多台 Kerlico 服务器组成多跳 IPv4 和 IPv6 路由网络，需要保留客户端源地址、逐跳扣减跳数、返回 ICMP 错误、通过多协议 BGP 交换动态前缀，并可选接入一个主机 `TUN` 接口。该设计需要在境内链路使用企业级 IPsec-over-TCP（`RFC 9329` / `GM/T 0022-2023`），在跨境链路复用已有的抗审查 `Landing`。

## 决策

```mermaid
flowchart LR
    BGP["sdk/kerlico/bgp<br/>BgpEngine + FibRouter +<br/>TunDevice + KernelRouteSync"] --> MOD["sdk/kerlico/module<br/>PeerLink + BgpByteChannel +<br/>validate_link / make_link"]
    MOD --> OUT["sdk/kerlico/outbound<br/>dial_direct_tcp_stream +<br/>dial_landing_stream"]
    N2["kerlico/nitrogen<br/>noise / ipsec-tcp / gm-ipsec-tcp"] -->|"实现"| MOD
```

- 为 `ProtocolModule`（`sdk/kerlico/module/module.hpp`）增加可选回调 `validate_link` 和 `make_link`，用于校验链路并创建 `PeerLink`。接口包含 `send_ip_packet`、`set_packet_sink`、`bgp_channel`、`metrics` 和 `stop`。已有入站和落地模块无需改动即可编译。
- 将 MP-BGP 路由进程（`RFC 4271`、`RFC 4760`、`RFC 6793`、`RFC 8950`、`RFC 7606`、`RFC 7311` 和 `RFC 4456`）、基于不可变快照的无锁最长前缀匹配 `FibSnapshot` / `FibRouter`、`TunDevice`（`MemoryTunDevice`、Linux `/dev/net/tun`、macOS `utun`）和 `KernelRouteSync`（`NETLINK_ROUTE`、`PF_ROUTE`）放入 `sdk/kerlico/bgp`（`kerlico-bgp`）。该模块不引用任何具体协议名。
- 代理节点路由（`NodeRoute` 和 `OutboundChoice`）与覆盖网络的 FIB 完全独立。未配置 `links` 和 `bgp` 时，服务器不创建路由线程、TUN 设备或路由套接字。
- 增加 `Outbound::dial_direct_tcp_stream` 和 `Outbound::dial_landing_stream`。管理员显式为链路配置 `via` 时，可经 `Landing` 连接绑定在远端 `127.0.0.1` 或私有地址的监听器。所有代理节点流量仍遵守 `bypass_private_ip`，同一活跃链路会话中的各条流固定使用同一个落地节点。
- 独立协议仓 `kerlico/nitrogen`（`protocols/nitrogen`）实现链路传输，包含原生 `noise`、`ipsec-tcp`（`RFC 9329` 的 IKEv2 和直接隧道模式 ESP）和 `gm-ipsec-tcp`（`GM/T 0022-2023`）。后者在 `third_party/gmssl` 内私有集成 GmSSL 3 的纯 C99 国密子集，隐藏符号，避免与 BoringSSL 共享全局符号。

## 备选方案

- **将 BGP 直接放入 `kerlico/nitrogen`。** 路由状态将绑定到单个传输仓，或需重复实现，后续传输模块无法共享 FIB、`TunDevice` 和 `KernelRouteSync`。
- **内核 `WireGuard` / `XFRM` 接口搭配外部 `FRR` 或 `BIRD`。** 内核 UDP 和 `ESP` 隧道无法仅经 Kerlico `Landing` 主动拨出，无法在无特权条件下进行用户态中转（`tun.enabled = false`），且每个无编号动态对等方都需要一个内核接口。
- **境内直连使用 TLCP `1.1`（`GM/T 0024` / `GB/T 38636` `0x0101`）。** TLCP `1.1` 在 `ChangeCipherSpec` 之前以明文传输服务端和客户端的 `Certificate` 载荷，被动流量分析能读取 X.509 字段。IKEv2（`RFC 9329` 和 `GM/T 0022-2023`）将对等方身份和证书加密封装在 `IKE_AUTH` 的 `SK` / `SKF` 载荷中。

## 影响

- `Server::check_config` 在绑定套接字和打开 TUN 设备前校验 `links`、`bgp` 策略并调用 `ProtocolModule::validate_link`。
- `Server::stop` 先撤销 BGP 通告，只移除自身拥有的主机路由并释放 TUN，随后停止 `PeerLink` 工作线程。
- `kerlico/nitrogen` 既能通过 `cmake/KerlicoSdk.cmake` 独立构建和测试，也能在主仓作为 `protocols/nitrogen`（`KERLICO_WITH_NITROGEN`）构建和测试。
