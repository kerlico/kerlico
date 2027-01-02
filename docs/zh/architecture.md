# Kerlico 系统架构

[English](../architecture.md) · [简体中文](architecture.md)

## 1. 服务端的职责

一个 `kerlico-server` 进程可承载多个入站节点。每个节点都有监听器、账户、规则和默认出口。服务端负责认证外部客户端，也能以客户端身份连接上游代理（即落地节点）。项目不提供 `kerlico-client` 可执行文件。

可选的覆盖网络在三层连接路由器。`links` 承载 IP 数据包和 BGP 控制流量，`bgp` 选择路由，`forwards` 将本机端口映射到覆盖网络中的目标。代理路由和覆盖网络路由使用独立的表。

### 1.1 支持的协议组合

[协议支持表](../../README.zh-CN.md#协议支持)列出九个仓库和各自的角色。[设计索引](README.md#协议设计)提供线格式和客户端兼容性说明。用 `kerlico-server --version` 查看当前构建实际包含的模块。

| 模块 | 配置别名 | 支持范围 |
| --- | --- | --- |
| `socks` | `socks`、`socks5` | CONNECT 和 UDP ASSOCIATE，支持密码认证或免认证 |
| `shadowsocks` | `ss2022`、`ss`、`shadowsocks` | TCP 或 UDP 上的 SIP022 和经典 AEAD。`ss2022` 拒绝经典算法。 |
| `vless` | `vless` | TCP 搭配 XTLS-Vision 和 REALITY，XHTTP 搭配 REALITY，或在 TCP、`h2c` XHTTP 或 REALITY 上使用 `mlkem768x25519plus`。支持 CommandMux 和 XUDP。 |
| `anytls` | `anytls` | TLS 或 ShadowTLS v1/v2/v3，支持 UoT v1/v2 |
| `mieru` | `mieru` | TCP 或 UDP 载体 |
| `hysteria2` | `hy2`、`hysteria2` | QUIC 上的 HTTP/3 和 UDP 数据报 |
| `wireguard` | `wg`、`wireguard` | 支持 UDP 或 Fake-TCP（`SOCK_RAW`）的隧道与对等链路，使用共享用户态 IP 协议栈 |
| `openvpn` | `openvpn` | 仅支持 TCP 入站，使用双向 TLS 认证和 AEAD，不支持 `tls-crypt` 封装。 |
| `nitrogen` | `nitrogen` | 仅用于对等链路，经真实 TCP 直连或落地节点连接（UDP/Fake-TCP 存在严重乱序或严格仅放行真实 TCP 中间盒时的备用传输） |

前七个模块同时提供落地拨号功能。若所选模块缺少对应的工厂函数，注册表会拒绝该角色配置。

## 2. 总体架构

### 2.1 进程与模块布局

```mermaid
flowchart LR
    Client["外部客户端"] --> Node["已认证入站"]
    Node -->|"Handoff"| Out["Outbound"]
    Out --> DNS["DNS / FakeDNS"]
    Out --> Stats["Stats"]
    Out --> Native["原生 TCP / UDP"]
    Out --> Policy["落地策略"] --> Proxy["上游代理"]
    API["gRPC API"] --> Node & Stats
    Router["MP-BGP / FIB"] --> Link["PeerLink"]
    Link -->|"TCP"| Out
```

只有 `Outbound` 负责拨号。入站通过 `Outbound::dispatch_node` 移交节点、用户、目的地址和流。链路传输使用独立的直连或落地拨号接口。管理 API 可以访问用户和计数器。

### 2.2 流的生命周期

```mermaid
sequenceDiagram
    participant C as 客户端
    participant I as 入站
    participant O as 出站
    participant E as 出口
    C->>I: 认证并请求连接目标
    I->>O: Handoff
    O->>O: 还原 FakeDNS 域名并匹配节点规则
    O->>O: 检查所选路由和目标
    alt 原生出口
        O->>E: 使用选定的地址族连接
    else 落地出口
        O->>E: 按序尝试获准的落地节点
    end
    E-->>O: 返回连接结果
    O-->>I: 若尚未报告则通知连接结果
    O->>E: 成功后双向转发并计量
```

部分 TCP 协议要求先收到连接应答才发送数据，探测主机名时可能需要提前报告成功。此后若连接失败，就中止流。其他情况会在开始转发前报告失败。

### 2.3 出口选择

| `outbound` | 运行时行为 |
| --- | --- |
| `default` | 能解析到 IPv4 地址时优先使用 `NativeV4`。只有 IPv6 地址时使用 `NativeV6`。没有可用地址则失败。 |
| `native-v4`、`native-v6` | 按指定地址族直连，与监听地址族无关。 |
| `landing`、`landing:<name>` | 按下文规则解析已获授权的策略或落地节点。 |
| `warp-v4`、`warp-v6` | 解析器识别这两个名称。两个出口都没有拨号器，分发会失败。 |

拨号失败不会切换出口类型。WireGuard 落地是独立配置的上游代理，与预留的 WARP 出口无关。服务端拒绝访问元数据服务地址，并在选定出口后执行私有地址检查。落地请求被拒绝时不会悄悄改用直连。

## 3. 落地策略

### 3.1 配置

下面定义两个 SOCKS5 落地节点和一条有序策略。入站可以使用策略，也可以直接指定备用节点。示例地址仅供文档演示。

```json
{
  "landings": {
    "primary": { "protocol": "socks", "address": "203.0.113.10", "port": 1080, "settings": {} },
    "backup": { "protocol": "socks", "address": "203.0.113.11", "port": 1080, "settings": {} }
  },
  "landingPolicies": { "pool": { "targets": ["primary", "backup"] } },
  "defaultLandingPolicy": "pool",
  "inbounds": [{
    "tag": "local",
    "protocol": "socks",
    "listen": "127.0.0.1",
    "port": 1080,
    "settings": { "auth": "noauth" },
    "outbound": "default",
    "landingPolicy": "pool",
    "landingAccess": ["pool", "backup"],
    "rules": [
      { "domain": ["full:backup.example.com"], "outbound": "landing:backup" },
      { "domain": ["domain:example.com"], "outbound": "landing" }
    ]
  }]
}
```

单写 `landing` 时优先使用节点的 `landingPolicy`，其次使用 `defaultLandingPolicy`。若未提供可用策略，配置校验直接失败。`landing:<name>` 可指定策略或落地节点，两者共用一个命名空间。全局及节点的策略字段必须指向策略。节点的默认出口即使显式指定了落地节点，也只影响未匹配规则的流量，不会覆盖规则中单写 `landing` 所用的策略。

### 3.2 权限

```mermaid
flowchart TD
    Ref["请求的名称"] --> Known{"已定义的策略或落地节点？"}
    Known -->|否| Reject["拒绝配置"]
    Known -->|是| Access{"已设置 landingAccess？"}
    Access -->|否| Resolve["解析有序节点列表"]
    Access -->|是| Allowed{"名称在列表中？"}
    Allowed -->|是| Resolve
    Allowed -->|否| Reject
```

省略 `landingAccess` 时允许所有名称。空数组禁止使用任何落地节点。获得策略使用权不代表能直接点名使用该策略中的每个节点。即使规则选择了其他出口，节点配置的策略本身也必须得到授权。策略的 `targets` 必须是非空数组，且每项都指向已定义的节点。每个节点需要已编译的落地模块、合法地址和非零端口。

管理员通过节点配置和路由规则选择落地节点。用户和协议设置不能覆盖该选择。落地传输不能递归选择其他落地节点。日志、管理响应和错误消息均不得包含凭据。

### 3.3 按序故障切换

```mermaid
stateDiagram-v2
    [*] --> Dial
    Dial --> Dial: 失败且有下一节点
    Dial --> Relay: 连接成功
    Dial --> Closed: 节点已用尽
    Relay --> Closed: 流结束、错误或超时
    Closed --> [*]
```

TCP 在提交用户数据前可尝试下一节点。已经建立的流不会重放字节或中途切换。通过落地节点查询 DNS 时，每个节点可尝试一次交换。不使用权重、随机选择、轮询或主动健康探测。

UDP 在拨号成功后绑定桥接流或共享关联。同一会话再次分发时优先尝试记录的节点。若新的拨号失败，可在提交数据报前尝试其余节点。会话记录默认在空闲 300 秒后过期。

### 3.4 流量统计

`Stats::bind` 返回以原子计数器为基础的 `TrafficCounters`。每个线程缓存最近的八个绑定。下列名称分别提供 `uplink` 和 `downlink` 计数。

```text
user>>>email>>>traffic>>>uplink
inbound>>>node>>>traffic>>>uplink
outbound>>>exit-name>>>traffic>>>uplink
outbound>>>landing>>>endpoint>>>name>>>traffic>>>uplink
```

## 4. 服务端组件

### 4.0 入站节点

`inbounds` 中每个条目将一个协议模块绑定到一个监听地址和端口。账户变更只影响该节点。外层传输与内层流量需要区分，例如一个 QUIC 监听器可以同时承载 TCP 流和 UDP 数据报。对于只选择一种载体或只监听 IPv6 的模块，请为其他载体或地址族分别配置节点。

### 4.1 服务依赖

```mermaid
flowchart LR
    Server --> Registry["ModuleRegistry"]
    Server --> Node["InboundNode"]
    Server --> API["gRPC"]
    Node --> Outbound
    Outbound --> DNS["DnsResolver"]
    Outbound --> Stats
    API --> Stats
    API --> Users["UserOps"] --> Node
    Server --> Router["OverlayRouter"] --> PeerLink
```

管理 API 借用节点的回调，因此停机时要先等待 API 回调结束。随后停止端口转发和 DNS 监听，释放节点及其用户操作，趁链路仍然可用时停止路由器。链路协调器、对等链路和辅助服务都停止后，才销毁路由器对象。

### 4.2 节点规则

- 首条命中的规则决定 `OutboundChoice`，未命中时使用节点默认值。规则匹配目标主机名或 IP，不匹配 URL 路径、源地址或端口。
- 每条规则必须包含 `outbound`，并在 `domain`、`geosite`、`ip` 或 `geoip` 中提供至少一个非空字符串数组。域名条目支持 `domain:`、`full:`、`keyword:` 和 `regexp:`。IP 条目支持地址和 CIDR。安装路由时预先处理域名、正则表达式和二进制前缀。
- 匹配前先还原 FakeDNS 名称。TCP 目标为 IP 字面量时，可启用探测，在最多 200 毫秒内读取首批数据，识别 TLS SNI 或 HTTP Host。探测仅改变规则使用的主机名，拨号地址保持不变，预读的字节仍须转发。

### 4.3 UDP 会话

```mermaid
flowchart LR
    Key["节点、用户、目标主机和端口"] --> Cache{"记录仍有效？"}
    Cache -->|是| Reuse["沿用出口，优先尝试上次的节点"]
    Cache -->|否| Select["匹配节点规则"]
    Select & Reuse --> Dial["拨号成功后记录选择"]
```

`make_udp_session_key` 按节点、用户和目标标识路由选择。协议关联可另外跟踪客户端源地址。查表和更新由表锁保护，网络 I/O 在锁外进行。失败时移除失效的选择。

### 4.4 DNS 与 FakeDNS

`kerlico-dns` 提供默认解析器和可选的 UDP、TCP 监听器。各节点可覆盖 `dns`。精确命中 `hosts` 时优先使用该记录，不再访问 FakeDNS 或上游。`queryStrategy` 可取 `UseIP`（A 和 AAAA）、`UseIPv4`（A）或 `UseIPv6`（AAAA）。

RFC 1035 解析器检查向后指向的压缩指针，跟随 CNAME 链，支持 EDNS0，并按 TTL 缓存应答。有地址的应答缓存 5 至 300 秒，空应答缓存 10 秒。缓存命中时，返回缓存有效期剩余的整秒数。若上游回调抛出异常，UDP 返回 `SERVFAIL`，TCP 则关闭出错的连接。UDP 应答被截断（`TC=1`）时会改用 TCP 重试。每个上游可独立选择出口，落地策略按序选择节点。

FakeDNS 从 `198.18.0.0/15` 和 `fc00::/18` 分配地址。没有映射的虚拟地址不能用于拨号。规则匹配和拨号复用同一次解析结果。落地节点通常收到原始目标域名；WireGuard 落地需要 IP 地址，因此会使用服务端解析器。

### 4.5 管理 API

gRPC 服务通过使用 HPACK 的 HTTP/2 提供 `Users/Add`、`Users/Remove`、`Stats/Get`、`Status/Get` 和 `Config/Reload`。由于服务不提供 TLS，`api.listen` 仅允许绑定回环或物理内网地址（默认 `127.0.0.1`），默认排除虚拟覆盖网段（`bgp.tun.addresses` 与 `bgp.networks`），并拒绝通配符和公网地址；只有在 `api.allowCidrs` 中显式指定网段后才允许绑定或放行对应客户端源地址。默认不开启鉴权；如需额外保护，可按需配置 Bearer 鉴权（`0600` 权限的 `api.tokenFile` 或 `api.token`），以常量时间比对校验。`Status/Get` 返回不含凭证的运行态 JSON 快照，涵盖入站节点、对等链路、BGP 邻居、Loc-RIB 路由、内核路由同步失败、端口转发和流量统计。`Config/Reload` 与 `SIGHUP` 会先执行全量配置校验，再对 `Outbound`（DNS、落地、策略与节点规则）、入站用户与节点、`forwards`、`links` 以及 MP-BGP（`networks`、路由图、邻居策略与增删）执行差分热重载，保持未变更的连接、`PeerLink` 隧道和 `Established` BGP 会话不断流。涉及不可热改的基础字段（`api`、`p2pAssist`、`bgp.asn`、`bgp.routerId`、`bgp.tun`、`bgp.listen`）的变更会返回 `requiresRestart: true` 并保持当前运行状态不变。回调抛出异常时，服务器仅向当前请求返回 gRPC 状态码 `13`（内部错误），不传出异常文本。`kerlico-server` 二进制同时提供 `check --json`、`keygen`、`status --json` 和 `reload --json` 子命令。

```mermaid
flowchart TB
    Wake["通知停止管道"] --> Accept["等待接入线程退出"]
    Accept --> Interrupt["关闭客户端套接字的读写"]
    Interrupt --> Join["等待工作线程退出"] --> Release["释放回调"]
```

接入线程为每个连接启动一个工作线程。等待接入线程退出后就不会再有新连接注册。工作线程将关闭描述符与停机操作串行化，避免误伤复用同一描述符的连接。未完成的读取会被唤醒，运行中的回调会执行完毕，但尚未发出的响应可能丢失。启动失败时走同一清理流程，以便重新使用端口。

### 4.6 MP-BGP 与对等链路

`OverlayRouter` 协调 `BgpEngine`、`FibRouter`、`TunDevice` 和 `KernelRouteSync`。每个自治系统在 `bgp.networks` 中通告 IPv4 或 IPv6 前缀，常见私有地址段包括 `10.0.0.0/8`、`172.16.0.0/12` 和 `fc00::/7`。路由器独立选路，不使用代理节点规则。

```mermaid
flowchart TB
    Client["外部客户端"] -->|"forwards"| A["边缘 AS 65201"]
    A -->|"客户"| B["中转 AS 65001"]
    B <-->|"对等"| C["中转 AS 65002"]
    C -->|"提供商"| D["业务 AS 65202"]
    D --> TUN["kerlico0 / utun"]
```

中转流量经用户态 FIB 在 `PeerLink` 实例之间传递。业务主机通过辅助 TUN 接口收发本机覆盖网络地址的流量。SSH、互联网流量和底层链路仍走物理接口。

#### 接入主机与端口转发

| 角色 | `bgp.tun.enabled` | 行为 |
| --- | --- | --- |
| 中转 | `false` | 使用 `MemoryTunDevice`，无需主机 TUN 或内核路由。中转数据包不经过主机转发链。 |
| 转发入口 | 均可 | `PortForwardManager` 经 `OverlayForwardClientTun` 将跟踪的 TCP 和 UDP 流直接注入 `FibRouter`。 |
| 业务或边缘主机 | `true` | Linux 使用 `/dev/net/tun`，默认名称为 `kerlico%d`。macOS 使用 `utun`。主机应用可监听覆盖网络地址。 |

`KernelRouteSync` 通过 `NETLINK_ROUTE` 或 `PF_ROUTE` 同步 `allowInPrefixes` 允许的已学习前缀。在 Linux 上，`bgp.tun.initcwnd` 与 `bgp.tun.initrwnd`（`0..1000`）仅向覆盖网络 TUN 路由附加 `RTA_METRICS`（`RTAX_INITCWND` / `RTAX_INITRWND`），不影响底层旁路路由。主机默认路由 `0.0.0.0/0` 和 `::/0` 保持不变，对等方、辅助服务和映射端点仍经物理网关访问。路由删除失败会记入 `last_failures()`。路由器保留未删除的记录以便重试，覆盖这些端点的路由撤销后才释放底层路由预留。关闭 TUN 前，每条删除失败的路由最多再重试一次。释放接口后，路由器保留错误记录，不再尝试删除。主机防火墙规则由管理员维护。

`FibRouter` 会在转发路径上对 TCP `SYN` 和 `SYN|ACK` 报文的 MSS 选项（`Kind 2, Len 4`）执行原地裁剪并按 RFC 1624 增量更新校验和，使不同 MTU 的混合链路（如 `1408 B` Fake-TCP WireGuard 与 `4000 B` Nitrogen TCP）在三次握手阶段即协商出瓶颈 MSS，避免 PMTUD 黑洞。

可选配置 `bgp.transitTcpPep`（支持 `enabled`、`onlyOnTransportMismatch`、`0..10000` 范围内的 `minCombinedRttMs`、`prefixes`、默认 `[179]` 的 `excludePorts`、`1..2048` 范围内的 `maxSessions` 和 `10..3600` 秒的 `idleTimeoutSec`）在中间 BGP 路由器上为对等链路间的中转 TCP 流启用透明分段加速（Split-TCP PEP）。启用 `onlyOnTransportMismatch` 后，`TransitTcpPep` 在数据报链路与流式链路边界（如 WireGuard UDP/Fake-TCP 与 Nitrogen TCP 互转）处介入分段；同时配置 `minCombinedRttMs` 时，出入链路 `PeerLink::fast_rtt_us()` 之和达到阈值的跨洋同类型多跳也会自动介入，低延迟同类型跳点保持零开销 L3 直通。`TransitTcpPep` 在两端完整保留原始源/目的 IP 与端口四元组，在远端真实接受连接前延迟向客户端回复 `SYN-ACK`（端口拒绝时透传 `RST`），在双端 `16 MiB`（`WS = 8`、支持 SACK、类 BBR 节拍控制与延迟 ACK 合并）用户态 TCP 间无连接线程桥接数据，并支持在不中断 BGP 会话的前提下热重载。在 Linux 上，组网 `TUN` 设备优先协商 `IFF_VNET_HDR`（`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`）以启用 64 KiB 发送 GSO 分片与按波次用户态接收 TCP GRO 合并（内核不支持时自动回退至普通 `IFF_NO_PI`），`FibRouter` 通过线程本地无锁代际缓存同时固定 `FibSnapshot` 与设备绑定（`TunDevice`、`HostGatewaySinkFn`、`TransitTcpPep`）。

顶层 `forwards` 条目包含 `tag`、`listen`、`ports`（单个端口、数组或 `start-end` 范围）、`transport`（`tcp`、`udp` 或 `both`）、`target`，以及可选的 `targetPort` 和 `targetPortMode`（`offset` 或 `fixed`）。最多绑定 16,384 个套接字。源地址取自 `bgp.tun.addresses` 或位于 `bgp.networks` 内的 `bgp.routerId`。远端主机从常规接口接收路由数据包。

管理器可调高 `RLIMIT_NOFILE` 软限制。所有监听器共用一个 `kqueue` 或 `epoll` 事件循环。`IpStackRelayReactor` 接管已接受的 TCP 套接字。`TunnelStream::set_datagram_sink` 交付 UDP 回包，无需为每个会话创建线程。`UserSpaceStack::consume_if_tracked` 根据五元组识别回程流量。转发连接关闭后，IP 栈在 2 秒的端口复用等待期内仍会接收与原五元组完全匹配的 TCP 重置报文。最近关闭记录最多保留 2,048 条。其他未跟踪流量仍交给主机。

端口转发按规则缓存正向解析结果 30 秒。经过 24 秒后，UDP 可以继续使用缓存并发起后台刷新。首次解析失败时，转发器丢弃等待中的数据报并在 1 秒后允许重试。已有地址的后台刷新失败时，保留地址并将下次刷新推迟 1 秒。DNS 回调异常与空应答走相同的清理流程。TCP 连接只有在隧道接管成功后才移交套接字，其他路径均关闭连接。

#### 邻居、角色和路由策略

`bgp.asn` 支持四字节自治系统号（`1..4294967295`）。私有编号范围为 `64512..65534` 或 `4200000000..4294967294`。跨管理域的 eBGP 使用不同编号。同一自治系统内的路由器直接通过 iBGP 交换路由，或使用路由反射器（`routeReflectorClient`）。选路会考虑 `LOCAL_PREF`、`AS_PATH`、AIGP 和 MED。

| 本端 `localRole` | 对端角色 | 默认 `localPref` |
| --- | --- | --- |
| `provider`, `rs` | `customer`, `rs-client` | 150 |
| `peer`, `rs-client` | `peer`, `rs` | 100 |
| `customer` | `provider` | 50 |

- `bgp.neighbors` 或 `bgp.externalNeighbors` 中的 eBGP 邻居按表中顺序逐一配对。显式设置的优先级覆盖默认值。OPEN 能力码 9 检测到角色冲突时以子码 11 拒绝会话。`strictRole` 默认是 `false`，开启后也会拒绝未声明该能力的邻居。
- 导入时拒绝客户和路由服务器客户端携带 `OTC` 的路由。对等方携带的 `OTC` 若不等于 `remoteAsn`，也要拒绝。来自提供商、对等方或路由服务器的路由若缺少该值，补写 `remoteAsn`。属性 35 的标志异常或长度不等于四字节时，按撤销处理。
- 导出时不向提供商、对等方和路由服务器发布携带 `OTC` 的路由。向客户、对等方和路由服务器客户端发送时，若缺少该值，补写 `bgp.asn`。iBGP 和路由反射保留 `OTC`。
- `bgp.routeMaps` 定义有序策略。`importPolicy` 和 `exportPolicy` 接受名称或内联规则。可匹配 `prefixes`、`communities` / `anyCommunities`、`largeCommunities` / `anyLargeCommunities`、`asPathContains`、`firstAs`、`minAsPathLength` / `maxAsPathLength`、`origin` 和 `hasOtc`。使用 `permit` 或 `deny`，可指定 `continue: true` 继续匹配。未命中的路由默认拒绝。
- 动作包括 `setLocalPref`、`setMed` / `clearMed`、`setOrigin`、`prependCount`（导入时用对端编号，导出时用本端编号）、`prependAsns` 和 `addAigpUs`。标准团体和大型团体均支持清空、设置、添加和删除值。显式设置的 MED 会通过 eBGP 通告。

#### 路径分配与链路传输

`bgp.maxPaths` 取值为 `1..64`，默认 `1`。引擎发布不可变的 `FibSnapshot`。`FibRouter` 在就绪的等价 `PeerLink` 之间采用 64 位最高随机权重哈希，优先选择未拥塞的路径，并让分片走同一路径。`strictRpf` 接受任一活跃等价路径。每个邻居的 `addPath` 可取 `none`、`receive`、`send` 或 `both`。`addPathMax` 范围为 `1..64` 条路径，默认 `4`。每条通告的路径使用本地分配的四字节标识符。

实现覆盖 BGP-4 和 MP-BGP（RFC 4271、4760）、能力协商和扩展消息（5492、8654）、四字节自治系统号（6793）、两个地址族的 IPv6 下一跳（8950）、UPDATE 错误处理（7606）、路由反射（4456）、AIGP（7311）、ADD-PATH（7911）、团体（1997、3765、8092）和角色（9234）。

`links.<name>` 支持 `"both"`、`"dial"` 和 `"listen"` 三种连接模式。非 P2P 链路省略 `mode` 时，同时提供 `listen` 与 `address` 默认采用 `"both"`，仅提供 `address` 采用 `"dial"`，仅提供 `listen` 采用 `"listen"`。`"both"` 模式下两端同时在 `listen` 与 `listenPort`（默认等于 `port`）监听并向 `address` 和 `port` 主动拨号，入站可选配置 `allowFrom`，出站可选配置 `via`；双方并发发起 `OPEN` 时按确定性规则消解为单条全双工会话。显式指定 `"dial"` 与 `"listen"` 可固定由指定一方主动建连并维持保活与重连。启用 `p2p` 时必须显式指定 `"dial"` 或 `"listen"`。

`links.<name>.reliability` 是可选配置，支持 `adaptive`、`fec`、`duplicate` 和 `off`。默认恢复窗口为 5 毫秒。`flushMs` 和 `jitterBufferMs` 均不得超过 `windowMs`。分片数量、复制阈值、顺序和载体选择见 [Nitrogen 设计](https://github.com/kerlico/nitrogen/blob/main/docs/zh/design.md)。

可选的 `p2pAssist` 服务按 16 字节的 `rendezvousId` 配对已认证的对等方。启用时需设置 `listen`、`port` 和 `secretFile`（文件权限为 `0600`，保存经 Base64 编码的 32 字节密钥）。`dualStack` 允许 IPv6 通配监听器接收映射的 IPv4 地址。无需使用时保持关闭。

链路的 `p2p` 设置指定辅助服务器（`assistAddress` 和 `assistPort`）、`secretFile` 和配对标识。配对标识可继承 `settings.linkId`。`enableIpv6`、`bindAddress`、`bindPort`、`bindAddressV6`、`bindPortV6` 和 `mappedEndpoints` 描述可用地址。`punchTimeoutMs`、`maxFailures`、`cooldownMs` 和 `directFallback` 控制重试。协调器会从候选地址中排除链路本地地址、FakeDNS 地址和已配置的覆盖网络地址。

## 5. C++ 项目结构

```mermaid
flowchart TB
    BIN["kerlico-server"] --> SRV["kerlico-server 库"] & GEN["kerlico-modules"]
    IT["tests/"] --> SRV & GEN
    GEN --> P["protocols/*"]
    P --> MOD["kerlico-module"]
    SRV --> MOD & BGP["kerlico-bgp"]
    BGP --> MOD & IPS["kerlico-ipstack"]
    MOD & IPS --> OUT["kerlico-outbound"]
    OUT --> DNS["kerlico-dns"] & CORE["kerlico-core"]
    DNS --> CORE
```

可执行文件和集成测试都链接服务端库和自动生成的注册表。SDK 统一依赖模块接口，在组装时才引入具体协议。

### 5.1 共享 SDK

| 路径 | 职责 |
| --- | --- |
| `sdk/kerlico/core` | `Destination`、`Exit`、`OutboundChoice`、`Settings`、监听工具、套接字调优、容器和并行加密辅助函数 |
| `sdk/kerlico/dns` | DNS 报文、查询、缓存、FakeDNS 和监听器 |
| `sdk/kerlico/outbound` | 节点规则、拨号、落地故障切换、转发、统计和对等连接协调 |
| `sdk/kerlico/ip_stack` | 隧道、端口转发和中转 Split-TCP PEP 共用的用户态 IPv4 和 IPv6 协议栈。TCP 使用 16 MiB 窗口、缩放因子 8 和 RFC 2018 SACK。 |
| `sdk/kerlico/module` | `ProtocolModule`、`ModuleRegistry`、`InboundSpec`、`LandingSpec`、`LinkSpec`、`PeerLink`、`BgpByteChannel` 和 JSON 辅助函数 |
| `sdk/kerlico/bgp` | BGP 路由进程、转发表、TUN 和主机路由同步 |
| `sdk/kerlico/server` | `ServerConfig`、`PortForwardManager`、管理 API 和 `Server` 生命周期 |
| `sdk/kerlico/app/main.cpp` | 各可执行程序共用的入口 |
| `sdk/third_party` | BoringSSL、nlohmann JSON、BLAKE3 和 ls-hpack |
| `sdk/cmake` | 编译器默认值、SDK 定位、模块注册和依赖构建 |

#### 按职责定位代码

| 职责 | `sdk/kerlico/` 下的实现 |
| --- | --- |
| 配置 | `server/config.cpp` 协调校验顺序。`server/config/` 按地址及绑定冲突、代理节点和策略、链路、BGP 和端口转发分工。 |
| 管理 API | `server/api.cpp` 管理监听和工作线程。`server/api/` 下的 `http2.cpp` 收发帧，`connection.cpp` 维护流与窗口，`rpc.cpp` 解析请求并调用处理程序。 |
| 端口转发 | `server/port_forward.cpp` 管理绑定和关闭。`server/forward/` 下的 `reactor.cpp` 处理就绪事件，`targets.cpp` 维护解析缓存，`workers.cpp` 管理线程和 TCP 接入，`udp.cpp` 管理数据报与会话。 |
| DNS | `dns/dns.cpp` 管理解析器、缓存和 FakeDNS。`wire.cpp` 处理 DNS 报文，`io.cpp` 与上游交换数据，`listener.cpp` 管理客户端套接字。 |
| 代理流量 | `outbound/routing.cpp` 负责选路。`destination.cpp` 检查地址，`sniff.cpp` 探测首批数据，`stats.cpp` 绑定计数器，`outbound.cpp` 管理拨号和转发。 |
| 对等连接建立 | 在 `outbound/` 下，`p2p_assist.cpp` 解析设置，`p2p_wire.cpp` 处理帧，`p2p_server.cpp` 维护辅助服务，`p2p_coordinator.cpp` 管理对等连接。 |
| IP 协议栈 | 在 `ip_stack/` 下，`address.cpp` 和 `packet.cpp` 处理地址和数据包。`tcp.cpp` 和 `tcp_receive.cpp` 管理 TCP 状态及接收流程。`udp.cpp` 处理数据报流，`ip_stack.cpp` 管理分发和生命周期。 |
| BGP | 在 `bgp/` 下，`router_config.cpp` 校验路由器设置，`wire.cpp` 处理报文，`policy.cpp` 执行路由策略，`bgp.cpp` 驱动会话，`rib.cpp` 选路并导出路由。`overlay.cpp` 协调 FIB、TUN 和主机路由后端。 |

路由表将每个节点的配置和编译后的匹配器一起发布。分发期间持有对应的路由快照和解析器。节点配置变更不会使正在使用上一份快照的流失效。每个出站实例独立管理路由状态，每个 `Stats` 实例也独立持有计数器。流绑定的句柄保证计数器在流清理完成前始终有效。

#### 借用的 IP 数据包

`ip_stack::trim_and_extract_ips` 检查 IPv4 首部长度和总长度，或 IPv6 固定首部和载荷长度。成功时将只读视图缩短到声明的包长。失败时视图和两个地址保持原样。接收向量的重载仅在成功时调整存储长度。

检查和交付期间，字节始终由调用方持有。调用 `UserSpaceStack::receive_ip_packet` 前，入站先确认该源地址属于已认证对等方的允许范围。

#### 原生隧道流

```mermaid
flowchart TB
    Packet["已校验数据包"] --> Flow["TCP 或 UDP 流"] --> Route["Outbound"]
    Route -->|"接管原生套接字"| Shard["共享 epoll 或 kqueue 工作线程"]
    Route -->|"落地或未接管"| Stream["阻塞式隧道流"]
    Shard & Stream --> Send["载体回调"]
```

每个协议栈从最多四个按需创建的分片中选择一个工作线程，保留该分片直到关闭。接管后拨号线程可以返回，其 `finish_downlink()` 调用不再影响流。只有目标端 EOF 才会触发下行 FIN。收到内层 FIN 时须等待队列排空再执行 `SHUT_WR`。错误或超时会中止流。工作线程遵守 TCP 窗口限制，每批最多处理 32 个 UDP 回包。

移除对等方或关闭协议栈时，要等描述符撤销且在途回调结束。此期间载体和协议栈必须保持有效。回调若调用 `close_all()`，由它在本分片清理流，外部关闭或销毁协议栈时再等待工作线程退出。UDP 先发布已初始化的描述符，再设置接管标志。发送方在非阻塞发送期间持有描述符。工作线程先撤下描述符，再等待最后一个发送方退出。

#### 监听器生命周期

`kerlico/core/listener.hpp` 提供 `StopPipe`、`prepare_listener` 和 `accept_client`。所有者在启动等待线程前打开一条管道，并负责套接字和线程的整个生命周期。

```mermaid
sequenceDiagram
    participant Owner as 所有者
    participant Pipe as StopPipe
    participant Loops as TCP 和 UDP 事件循环
    participant Clients as 客户端工作线程
    Owner->>Pipe: 发送一次信号
    Pipe-->>Loops: 持续可读，唤醒所有等待者
    Loops-->>Owner: 等待接入线程退出
    Owner->>Clients: 关闭客户端套接字的读写
    Clients-->>Owner: 释放套接字并退出
    Loops-->>Owner: 等待其余事件循环退出
    Owner->>Pipe: 全部等待者退出后重置
```

等待者不读取管道中的字节。事件循环可以完成正在处理的工作。先停止接入再清理客户端，避免过晚注册的连接比所有者存活更久。DNS 监听器还需等待同步上游查询返回，才能释放解析器。

### 5.2 协议仓库

每个 `protocols/<name>` 都指向独立仓库，包含自己的测试、`examples/config.json` 和 `docs/design.md`。跨仓改动遵循[仓库规范](standards.md)。Hysteria 2 私有维护 `lsquic`。Shadowsocks 和 VLESS 共用 BLAKE3，VLESS 和管理 API 共用 ls-hpack，WireGuard 和 OpenVPN 共用 IP 协议栈。

### 5.3 模块注册与启动

```mermaid
sequenceDiagram
    participant S as Server
    participant R as ModuleRegistry
    participant P as ProtocolModule
    S->>S: ServerConfig::parse
    S->>R: 检查每个别名及所需角色
    S->>P: validate_link
    alt 仅校验
        S-->>S: 返回校验后的配置
    else 启动服务
        S->>P: make_landing
        P-->>S: LandFn
        S->>P: make_link
        P-->>S: PeerLink
        S->>P: make_inbound
        P-->>S: InboundNode / UserOps
    end
```

`Server::check_config` 解析通用设置、检查别名和角色、校验链路参数及 BGP 策略，不调用运行时工厂。`--check` 和 `Server::run` 共用这套校验逻辑。启动时仍可能因协议设置、文件或端口绑定失败。

`src/module.cpp` 定义唯一入口 `kerlico::modules::<name>()`，并解释模块的 JSON。`kerlico_add_protocol(NAME <name> TARGET <target>)` 记录模块，`kerlico_add_module_registry()` 依据选定的模块生成 `builtin_modules()`。缺少角色时分别报告 `protocol not compiled: <alias>`、`landing protocol not compiled: <alias>` 或 `link protocol not compiled: <alias>`。

### 5.4 构建方式

根目录 `CMakeLists.txt` 只添加一次 SDK，再按 `KERLICO_PROTOCOLS` 的顺序处理已启用的子模块。切换版本后运行 `git submodule update --init --recursive`。可用 `-DKERLICO_WITH_<NAME>=OFF` 禁用模块。API 测试依赖 SOCKS5，服务端测试另需 Shadowsocks，组网测试依赖 Nitrogen 和 VLESS。

独立的 `kerlico-<name>-server` 使用相同入口和配置格式。`cmake/KerlicoSdk.cmake` 先查找 `KERLICO_SDK_DIR`。未指定时，`FetchContent` 从 `KERLICO_SDK_GIT_URL` 获取 `KERLICO_SDK_REF` 对应的版本，不取子模块。默认值分别为 `https://github.com/kerlico/kerlico.git` 和 `main`。所选版本必须含 `sdk/`。只有独立构建可以用 `KERLICO_SERVER_VERSION` 为可执行文件覆盖 `sdk/cmake/KerlicoVersion.cmake` 中的 SDK 版本。

设置 `-DKERLICO_BUILD_MODULE_SERVERS=ON` 可以在主仓同时构建完整服务和每个已启用协议的独立服务。各可执行文件共享 SDK 与协议静态库，每个文件只链接自己的模块注册表。独立程序默认显示 SDK 版本，使用 `-DKERLICO_<NAME>_VERSION=MAJOR.MINOR.PATCH` 可为单个协议指定版本。

## 6. 数据面行为

实现技术、权衡、实测基线和各协议的注意事项见[优化指南](optimization.md)。线格式兼容性和测试覆盖见[各协议设计](README.md)。以下约束适用于多个协议。

- 正常 EOF 保留 TCP 半关闭语义，等待反向数据排空再关闭。遇到错误或空闲超时则中止双向传输。支持该能力的 Linux 描述符可用 256 KiB 管道和 `splice()` 转发。
- 原生连接建立超时为 10 秒。转发双向空闲 300 秒后回收流。阻塞式读取优先使用 `SO_RCVTIMEO`，不可用时回退到 `poll`。
- `tune_tcp_socket` 请求启用 `TCP_NODELAY`、保活（空闲 45 秒，间隔 15 秒，探测四次）、可用时的 Linux BBR 和 128 KiB 的 `TCP_NOTSENT_LOWAT`。轻量工作线程使用 1 MiB 栈。
- Linux 进程请求 `PR_SET_THP_DISABLE`。使用 glibc 时将 `M_ARENA_MAX` 设为 4、`M_TRIM_THRESHOLD` 设为 256 KiB、`M_MMAP_THRESHOLD` 设为 512 KiB。维护任务约每 30 秒清理过期 DNS 和 UDP 记录，在 glibc 上还会调用 `malloc_trim(0)`。

## 7. 构建要求与验证

在 macOS 或 Linux 上使用 C++20 和 CMake 3.22 或更高版本构建。`sdk/cmake/BuildBoringSSL.cmake` 构建 BoringSSL 并导入 `kerlico-crypto` 和 `kerlico-ssl`。Hysteria 2 依赖这些目标和 zlib 构建 lsquic。`kerlico_test_certificate()` 在配置阶段调用 `openssl` 命令行工具，将测试证书与密钥写入构建目录。

构建命令见 [README](../../README.zh-CN.md)。提交 PR 或推送至 `main` 时，[CI](../../.github/workflows/ci.yml) 在 Ubuntu 上构建服务端并检查模块列表。各个固定版本的协议还会使用当前 SDK 独立构建、运行 CTest，并通过 `-t -c` 校验示例。

发布后，[二进制验证流程](../../.github/workflows/release-smoke.yml) 按主仓锁定的协议提交查找对应标签，在 Linux x86-64 和 ARM64 上下载并校验可执行文件，检查版本、模块列表及各协议示例配置。
