# Kerlico 项目总体设计

本文是整个项目的唯一总体设计文档：说明项目做什么、支持哪些协议组合、各部分架构与关键细节。所有架构图用 mermaid 表示。实现语言为 C++20。

> 分支约定：既有 Rust 实现已整体归档在分支 `archive/rust`（及更早的 `archive/unsupported-combinations`），`old` 分支永不参考。主分支从零开始 C++ 重写，以本文档为准。

> **范围（2026-12-18 起）：只做服务端。** 客户端（本机 SOCKS5/HTTP 入口、TUN 设备、代理上游入口）不在本仓库范围内。协议的"客户端"代码只在一种情况下存在：作为服务端的**落地**（服务端以该协议的客户端身份去拨远端代理）。

## 1. 项目做什么

Kerlico 服务端是一个多协议代理服务端：

- 一个进程同时运行多个入站节点（相同或不同协议、不同端口与凭据），每个节点可以配置自己的分流规则与默认出口；
- 统一出站模块负责拨号；
- 支持多落地（多上游出口节点）与故障自动转移（不做负载均衡）；
- 带 gRPC 管理 API（用户增删、流量统计）。

### 1.1 支持的协议组合（服务端入站 / 落地）

| # | 组合 | 说明 |
|---|------|------|
| 1 | ss2022 | Shadowsocks 2022（SIP022：`2022-blake3-aes-128-gcm` / `256-gcm` / `chacha20-poly1305`） |
| 2 | ss / shadowsocks | 经典 Shadowsocks AEAD（SIP004：`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`，TCP + UDP） |
| 3 | socks5 | 带密码与不带密码两种认证 |
| 4 | vless + tcp + XTLS-Vision + REALITY | tcp/raw 载体 |
| 5 | vless + xhttp + REALITY | XHTTP（H2）载体 |
| 6 | AnyTLS + TLS | |
| 7 | AnyTLS + ShadowTLS v1/v2/v3 | |
| 8 | mieru | 与官方 mita/mihomo 互通 |
| 9 | hy2 | Hysteria 2 |
| 10 | wg | WireGuard |
| 11 | openvpn + tcp | 仅 TCP 外层载体 |

其它组合一律不支持（历史实现归档于 `archive/unsupported-combinations`）。

落地（服务端把整条流交给远端代理）支持：VLESS、AnyTLS、SOCKS5、SS2022、SS（AEAD）、mieru、Hy2、WireGuard。OpenVPN 无落地能力。

## 2. 总体架构

### 2.1 进程与模块划分

```mermaid
flowchart TB
    subgraph SERVER["kerlico-server 进程（唯一可执行程序）"]
        subgraph NODES["入站节点（可多个，同/异协议）"]
            N1["节点A vless:443<br/>rules/outbound"]
            N2["节点B socks5:1080<br/>rules/outbound"]
            N3["节点C hy2:8443<br/>rules/outbound"]
        end
        SCHED["调度线程<br/>轮询各节点就绪流"]
        OUT["统一出站模块<br/>src/outbound"]
        DNS["DNS 模块<br/>hosts/上游/监听"]
        FAKE["FakeDNS / 嗅探"]
        STATS["Stats 计数"]
        API["gRPC 管理 API<br/>Users/Stats"]
        subgraph EXITS["五种出口 Exit"]
            E1["NativeV4/V6"]
            E2["WarpV4/V6"]
            E3["Landing → 多落地策略"]
        end
        LAND["落地客户端池<br/>vless/anytls/socks/ss2022/mieru/hy2/wg"]
    end
    PEER["远端代理客户端<br/>（外部任意实现）"] -->|"公网 协议握手"| NODES
    NODES --> SCHED --> OUT
    SCHED --> FAKE
    FAKE --> OUT
    OUT --> DNS
    OUT --> E1 & E2
    E3 --> LAND --> NET1["公网<br/>上游落地节点"]
    OUT --> STATS
    API --> STATS
```

要点：

1. **入站不拨号**：协议入站完成认证后交出 `Handoff`（节点、用户、目标、字节流），拨号只在出站模块。
2. **一个进程多个节点**：每个节点独立监听、独立凭据、独立规则与默认出口。
3. **落地是出站模块的出口之一**：`Landing` 出口后面是多落地策略与多个命名落地端点。

### 2.2 一条流的完整生命周期（服务端）

```mermaid
sequenceDiagram
    participant C as 外部代理客户端
    participant I as 入站节点
    participant S as 调度线程
    participant R as 路由(FakeDNS/嗅探/规则)
    participant O as 出站模块
    participant L as 落地策略
    participant T as 目标

    C->>I: 协议握手 + 请求目标
    I->>I: 认证、解析目标
    I->>S: Handoff(节点,用户,目标,流)
    S->>R: 取就绪流
    R->>R: FakeDNS还原(可选) / 嗅探主机名
    R->>R: 依序匹配节点规则(domain/full/keyword/regexp/geosite/geoip)
    R->>R: 未命中→节点默认出口; 内置私网规则
    R-->>O: Exit + DialTarget
    alt Exit = Native/Warp
        O->>T: 直接拨号(一次,失败即终止)
    else Exit = Landing
        O->>L: 按策略解析出的有序端点列表
        L->>L: 端点1失败→端点2…(仅提交用户数据前)
        L-->>O: 已建立的远端流
    end
    O->>T: 双向复制,计数
    T-->>C: 回程经同一节点写回
```

### 2.3 五种出口与默认选择

| 节点选择 | 目标 | 本机原生 | 出口 |
|---|---|---|---|
| Manual(任一) | 任意 | 任意 | 指定出口 |
| Default | 有 IPv4 | 有 v4 | NativeV4 |
| Default | 有 IPv4 | 无 v4 | WarpV4 |
| Default | 只有 IPv6 | 有 v6 | NativeV6 |
| Default | 只有 IPv6 | 无 v6 | WarpV6 |

选定出口后**只拨一次**，失败即结束该流；不做出口间自动兜底。`Landing` 只在规则或节点明确指定时使用。

```mermaid
flowchart LR
    F["Handoff"] --> P1{"目标为 IP 字面量?"}
    P1 -- 否/UDP会话 --> SN{"嗅探主机名?"}
    SN -- 是 --> RU["rule_host"]
    P1 -- 是 --> NR["无规则主机名"]
    SN -- 否 --> NR
    RU & NR --> M{"节点规则按序匹配"}
    M -- 命中 --> CH["规则 OutboundChoice"]
    M -- 未命中 --> FB["节点默认 OutboundChoice"]
    CH & FB --> PV{"私网/本机地址?"}
    PV -- 是 --> NAT["Native 同族"]
    PV -- 否 --> FIN["Exit"]
    FIN --> D{Exit?}
    D -- NativeV4/V6 --> DN["原生拨号"]
    D -- WarpV4/V6 --> DW["WARP 隧道"]
    D -- Landing --> DL["落地策略→命名端点→failover"]
```

## 3. 多落地扩展模式（核心新特性）

### 3.1 配置模型

```json
{
  "landings": {
    "hk-socks-a": { "protocol": "socks", "address": "203.0.113.10", "port": 1080, "settings": { "user": "u", "pass": "p" } },
    "hk-socks-b": { "protocol": "socks", "address": "203.0.113.11", "port": 1080, "settings": { } },
    "us-vless":   { "protocol": "vless", "address": "198.51.100.5", "port": 443, "settings": { "id": "...", "security": "reality", "flow": "xtls-rprx-vision", "serverName": "www.example.com", "publicKey": "...", "shortId": "12ab" } }
  },
  "landingPolicies": {
    "pool-a": { "targets": ["hk-socks-a", "hk-socks-b", "us-vless"] }
  },
  "defaultLandingPolicy": "pool-a"
}
```

节点级权限与默认：

```json
{
  "tag": "node1",
  "protocol": "socks",
  "listen": "0.0.0.0",
  "port": 1080,
  "outbound": "default",
  "landingPolicy": "pool-a",
  "landingAccess": ["pool-a", "hk-socks-b"],
  "rules": [
    { "geosite": ["netflix"], "outbound": "landing:pool-a" },
    { "domain": ["example.com"], "outbound": "landing:hk-socks-b" }
  ]
}
```

规则 `outbound` 取值扩展：

- `default` / `native-v4` / `native-v6` / `warp-v4` / `warp-v6`：同现有。
- `landing`：走节点 `landingPolicy`，未配置则全局 `defaultLandingPolicy`，都没有则失败。
- `landing:<name>`：按名字引用 landing policy 或单个落地端点；名字全局唯一（policy 与 endpoint 不允许重名）。

### 3.2 解析与权限体系

```mermaid
flowchart TB
    CFG["配置解析"] --> EP["landings: 命名端点注册表<br/>校验: 名字唯一、协议已编译、port≠0"]
    CFG --> POL["landingPolicies: 命名策略<br/>校验: targets 非空且都存在、与端点名不重名"]
    CFG --> DEF["defaultLandingPolicy: 全局默认<br/>校验: 必须指向已存在的 policy"]
    CFG --> NODE["每节点: landingPolicy / landingAccess"]
    NODE --> CHK1{"节点 landingPolicy<br/>存在?"}
    CHK1 -- 否且全局默认有 --> OK1["用全局默认"]
    CHK1 -- 否且无默认 --> BARE["节点裸 landing 失败"]
    NODE --> CHK2{"landingAccess 指定?"}
    CHK2 -- 未指定 --> ALL["允许全部 policy 与 endpoint"]
    CHK2 -- 指定 --> STRICT["只允许列表中的名字;<br>空列表=禁止一切 landing"]
    CHK2 -- 非法名字 --> REJECT["启动失败(不静默回退)"]
    EP & POL --> REG["出站模块内的注册表<br/>(端点→拨号函数+设置+关联池)"]
    DEF --> REG
```

权限边界：

1. **入站节点是认证边界**。用户只属于节点；API 增删用户只影响该节点。
2. **用户/协议设置不能指定 landing**。只有服务端管理员配置（节点级字段与规则）可以。
3. **落地凭据不外泄**：不进日志、不进 API、不回错误消息（错误只说 “landing dial failed”）。
4. **节点只能使用它被授权的 policy/endpoint**；未授权名字在启动时直接拒绝。
5. **递归保护**：落地客户端的载体拨号禁止再选择任何 `Landing`（沿用 `landing_allowed=false` 的 landing runtime，泛化到多 landing）。
6. **管理 API 只读流量、增删用户**，不改 landing/规则/DNS。

### 3.3 故障转移（failover，不做负载均衡）

```mermaid
flowchart TB
    subgraph POLICY["policy: [e1, e2, e3]（固定顺序）"]
        T1["TCP 每连接"] --> L1{"land(e1) 成功?"}
        L1 -- 是 --> C1["report_connect(成功)<br/>绑定 e1, 开始复制"]
        L1 -- 否 --> L2{"land(e2) 成功?"}
        L2 -- 是 --> C1
        L2 -- 否 --> L3{"land(e3) 成功?"}
        L3 -- 是 --> C1
        L3 -- 否 --> FAIL["全部失败<br/>report_connect(失败),流结束"]
        C1 --> MID["复制中失败: 不切换不重放<br/>直接结束流"]
    end
```

- **TCP**：`land()` 成功且向入站 `report_connect(成功)` 之后才提交用户数据；此前每个端点按序尝试。一旦开始复制，中途失败不再切换。
- **UDP（桥接型落地，无共享关联）**：同一 UDP 会话（node/user/源/目标键）首个成功 `land()` 后绑定该端点；绑定后不中途切换。会话空闲 300 秒重置，重新选择时仍按顺序（不记忆坏端点，不做主动健康检查）。
- **UDP（共享关联型落地：SOCKS5/AnyTLS/Hy2/SS2022/mieru/WireGuard）**：首个数据报提交前按序尝试建立关联；绑定后不中途切换。
- **始终固定顺序**，无轮询、无权重、无随机。
- **DNS over landing**：策略名解析为顺序端点，每个端点各试一次 DNS 交换。

### 3.4 统计口径

计数名沿用 Xray 风格：

```text
user>>>邮箱>>>traffic>>>uplink / downlink
inbound>>>节点>>>traffic>>>uplink / downlink
outbound>>>出口名>>>traffic>>>uplink / downlink      （native-v4/native-v6/warp-v4/warp-v6/landing）
outbound>>>landing>>>endpoint>>>名字>>>traffic>>>uplink / downlink   （每端点名额外细分）
```

每条流建立时由 `Traffic::bind` 取 6 个原子计数句柄，数据路径上无锁累加。

## 4. 服务端组件细节

### 4.0 节点粒度：一个节点 = 协议 × TCP/UDP × IPv4/IPv6 的一个组合

入站节点是最小的部署单元。一个节点只承载**一种**确定组合：

- **一种协议**（vless / socks5 / ss2022 / …）
- **一种传输**（TCP 或 UDP）——TCP 协议与 UDP 协议分开建节点
- **一个地址族**（只听 IPv4 或只听 IPv6，v6 监听设 `IPV6_V6ONLY`）

要两族都收、或同协议的 TCP/UDP 都收，就建多个节点。各节点独立端口、独立凭据、独立规则与默认出口；凭据不跨节点复用。下面所有"节点"均指这种单一组合节点。

出站不受此约束：五种出口对每个节点每条流单独选择，`Exit` 的 v4/v6 是**拨号地址族**，与入站监听的族无关。一个 v4 节点的流完全可以从 v6 出口出去，反之亦然。

```mermaid
flowchart LR
    subgraph IN["同一服务端进程"]
        direction TB
        A["节点: vless-tcp-v4<br/>listen 0.0.0.0:443"]
        B["节点: vless-tcp-v6<br/>listen [::]:443"]
        C["节点: hy2-udp-v4<br/>listen 0.0.0.0:8443"]
        D["节点: socks-tcp-v4<br/>listen 0.0.0.0:1080"]
    end
    A & B & C & D --> OUT["统一出站模块<br/>按各节点自己的规则/默认<br/>任意分配 NativeV4/V6、WARP、Landing"]
```

### 4.1 模块图

```mermaid
flowchart LR
    subgraph CORE["服务端核心"]
        SRV["Server"]
        SRV --> ND["Node{tag, protocol, transport,<br/>listen_family, inbound, rules,<br/>outbound, sniff, landing_policy,<br/>landing_access}"]
        SRV --> OB["Outbound"]
        SRV --> ST["Stats"]
        SRV --> DM["dns::Config"]
        SRV --> RT["runtime contexts<br/>(主 / landing)"]
    end
    subgraph PROTO["协议入站（每节点一个实例）"]
        direction TB
        V["vless"] & A["anytls"] & S["socks"] & M["mieru"] & H["hy2"] & SS["ss2022"] & WG["wireguard"] & OVPN["openvpn"]
    end
    ND -.->|"Accept::accept → Handoff"| PROTO
    PROTO -->|Handoff| SCHED["dispatch 调度"]
    SCHED --> OB
    OB --> NATX["原生 TCP/UDP"] & WARPX["WARP 隧道"] & LANDX["多落地注册表"]
```

### 4.2 节点与规则

- 一个节点只承载一种"协议 × TCP/UDP × v4/v6"组合（见 4.0）。同协议要覆盖更多组合就多建节点，各带独立端口与凭据。
- 规则只属于节点，按序匹配；`geosite:`、`geoip:`、`domain:`、`full:`、`keyword:`、`regexp:`、`geoip:!`、`ext:` 与 Xray 写法一致。
- 匹配目标是主机名/IP，不匹配 URL 路径、端口、来源。
- 未命中→节点默认 `OutboundChoice`；内置私网规则在用户规则之后。
- FakeDNS 假地址在规则之前还原；嗅探只补主机名，不改拨号 IP。

### 4.3 UDP 会话与出口粘性

```mermaid
flowchart TB
    U["UDP Handoff (node,user,peer,host,port)"] --> K["会话键"]
    K --> T["udp::Table"]
    T --> FST{"首次选路?"}
    FST -- 是 --> SEL["规则/默认选 Exit(+Landing端点)<br/>OnceLock 共享给并发包"]
    FST -- 否 --> KEEP["沿用该会话第一次的选择<br/>空闲300s后重置"]
    SEL & KEEP --> DP["出站按 Exit 拨号<br/>Native: 共享本地socket<br/>Landing: 共享关联"]
```

### 4.4 独立 DNS 模块（`src/dns`）

- DNS 为独立模块 `libkerlico-dns`（`src/dns`），每个入站节点通过 `Outbound` 默认调用它（节点亦可单独覆盖 `dns` 配置）。
- `queryStrategy`：`UseIP` / `UseIPv4` / `UseIPv6`；`hosts` 精确匹配优先，命中后不再查上游。
- RFC 1035 线格式引擎（EDNS0、CNAME 链追踪、压缩指针回跳校验、UDP `TC=1` 自动 TCP 回退、TTL 缓存）。
- 上游带各自 `OutboundChoice`（含 `landing` / `landing:<name>` 顺序 failover）；支持监听 UDP+TCP 对外提供 DNS 服务；FakeDNS 打开时 A/AAAA 从假地址池（`198.18.0.0/15` / `fc00::/18`）确定性分配，并在节点规则匹配前自动还原。
- 落地不解析：规则/节点选 `Landing` 时不再发起本地 DNS 查询（目标主机名原样交给远端，WireGuard 落地除外——它用服务端 DNS 解析为 IP）；同一条流的选路和拨号复用一次 DNS 查询结果。

### 4.5 管理 API（gRPC over HTTP/2）

仅三个方法：`Users/Add`、`Users/Remove`、`Stats/Get`。手写 HTTP/2 + HPACK，不做 TLS；建议只监听 loopback。不能修改 landing/规则/DNS/节点。

## 5. C++ 工程结构（只做服务端）

```mermaid
flowchart TB
    subgraph TREE["CMake 工程"]
        ROOT["CMakeLists.txt (root)"] --> LIBCORE["libkerlico-core<br/>领域类型: Destination/Exit/OutboundChoice"]
        ROOT --> LIBDNS["libkerlico-dns<br/>独立 DNS 模块: hosts/RFC1035 上游/<br/>TTL 缓存/FakeDNS/UDP+TCP 监听"]
        ROOT --> LIBOUT["libkerlico-outbound<br/>唯一拨号: 原生/多落地 failover/<br/>节点默认调用 DNS/复制循环"]
        ROOT --> LIBSERVER["libkerlico-server<br/>JSON 配置校验/节点工厂/路由装载"]
        ROOT --> LIBINBOUND["libkerlico-inbound<br/>SOCKS5 入站(CONNECT/UDP)"]
        ROOT --> LIBIPSTACK["libkerlico-ipstack<br/>共享用户态 TCP/IP 栈(WG/OpenVPN)"]
        ROOT --> LIBPROTO["src/protocols/<proto><br/>每协议密码/协议层 + 入站/落地"]
        ROOT --> BINSERVER["kerlico-server（唯一可执行程序）"]
        ROOT --> BSSL["third_party/boringssl<br/>(CMake 内联构建)"]
        ROOT --> LSQUIC["third_party/lsquic<br/>(QUIC/HTTP3, hy2)"]
    end
    LIBCORE --> LIBDNS --> LIBOUT --> LIBSERVER
    LIBOUT --> LIBIPSTACK --> LIBPROTO
    LIBINBOUND --> LIBSERVER
    LIBPROTO --> LIBSERVER
    BSSL --> LIBPROTO
    LSQUIC --> LIBPROTO
    LIBSERVER --> BINSERVER
```

- 模块边界与 Rust 版一致：协议入站不拨号、出站唯一、落地客户端仅由服务端链接。
- 不做客户端：没有本机 SOCKS5/HTTP 前端、没有 TUN 入口、没有 `kerlico-client` 可执行程序。连入本服务端的客户端由外部任意实现（官方 mita、Xray、sing-box 等）。
- TLS/加密栈：BoringSSL（CMake 构建期内联构建为 imported target）；BLAKE2s（WireGuard）按 RFC 7693 自实现（BoringSSL 无 blake2s）；lsquic（MIT）作 hy2 的 QUIC/HTTP3 栈。
- 构建系统 CMake ≥ 3.20，C++20，AppleClang 21 已验证可用。

## 6. 当前实现状态与数据面优化

```mermaid
flowchart LR
    P1["阶段1: 核心骨架与独立 DNS<br/>libkerlico-core / libkerlico-dns /<br/>libkerlico-outbound"] --> P2["阶段2: 十种入站 + 七种落地<br/>全部接入 Server 工厂与 gRPC API"]
    P2 --> P3["阶段3: 海外多机跨实现互通<br/>Xray / sing-box / Hysteria2 /<br/>ss-rust / mita / WG / OpenVPN"]
    P3 --> P4["阶段4: 全协议数据面性能优化<br/>Linux splice 零拷贝 / 零分配 AEAD /<br/>recvmmsg 批处理 / 环形缓冲"]
```

全部 11 种服务端入站组合、8 种落地拨号器、VLESS `CommandMux (0x03 / XUDP)`、独立 `libkerlico-dns`（含 FakeDNS 与 UDP/TCP 监听）、嗅探与 gRPC 管理接口均已完成并通过本机 `ctest`（29/29）及海外多机跨实现分流测试。

### 6.1 协议保真与数据面性能架构

每一种协议组合的**线格式、握手、凭据语义都以官方实现为准，内部数据面针对高吞吐低 CPU/内存占用深度优化**（跨协议复用的底层算法、零拷贝管线、C++20 微架构与内核 `io_uring`/GSO/GRO 优化方法论见 [`docs/optimization.md`](optimization.md)）：

| 协议 | 权威线格式参考 | 数据面关键优化 |
|---|---|---|
| ss2022 / ss | Shadowsocks 2022（SIP022）与经典 AEAD（SIP004）规范 / shadowsocks-rust | TCP 用 `AlignedRawBuf` 收发，SIP022 每块最多 65535 B，经典 AEAD 每块最多 16383 B。接收端预留完整线帧空间，直接解密至调用方缓冲。使用 BLAKE3 上下文复用与 SIMD（AVX2/SSE4.1/NEON）、HKDF-SHA1 经典子密钥派生、CoW 用户快照、原地零拷贝 UDP 封装；SIP022 统一 `SO_LINGER` 关流与 60s 双代窗（内联定长盐键零堆分配 + UDP 空闲自动轮转），经典 SS 失败静默排空抗探测、落地首包合并（含服务端先发包 50ms 兜底）、独立容量驱动 Ping-Pong Bloom TCP 防重放、300s 双向空闲回收（纯下行流不断流）与 `reply_salt != request_salt` 防反射 |
| socks5 | RFC 1928 / RFC 1929 | `InboundStream` 暴露底层 fd，Linux 下走内核 `splice()` 零拷贝管道；UDP `sendmsg` 双段 `iovec` 零拷贝封装、控制连接同源 IP 校验、15s 握手超时、UDP ASSOCIATE 300s 双向空闲回收，接收线程退出后才关闭中继 fd |
| vless | Xray-core（VLESS / XUDP / REALITY / Vision / XHTTP） | 内联 `EVP_AEAD_CTX` 零堆间接 TLS 1.3 记录引擎（小端 `bswap64` Nonce、`EVP_AEAD_CTX_seal_scatter` / `sealv` / `open_gather` 原地加解密零拷贝 + 序号批申领 `claim_{write,read}_sequences` 解锁 `ParallelCryptoPool` 多核无锁并行 AEAD）、`AlignedRawBuf` 无清零收发缓冲（REALITY 双端 `32 KiB -> 256 KiB` 按需扩容，尾部放不下最大记录时只前移残帧，不为保留已消费前缀扩容，握手完成即释放握手缓冲）与 `SO_RCVTIMEO` 单次阻塞读，Vision `kCommandEnd` 后直接消费原地解密的明文视图；`4..16` 自适应分片无线程 `VlessRelayReactor`（macOS `kqueue` / Linux 零依赖 True Proactor `io_uring` `SINGLE_ISSUER\|DEFER_TASKRUN` + Fixed Files + L2 驻留 `PBUF_RING` + 多发 `IORING_OP_RECV` + 取消优先刷出与 `256 KiB/64 KiB` 高低水位背压滞回，自动回退 `epoll`）由 `Outbound::dial_native` 通过 `try_adopt_native_tcp_fd` / `try_adopt_native_udp_fd` 零线程接管：Vision 采用零分配 `seal_write_into` 与按 `8171B` 分块 `filter_tls`（大块普通明文单次写入即切入 `kCommandEnd` 并当场销毁释放 `VisionCodec`），双向进入 `kCommandDirect` 后在 Linux 上优先通过零依赖原生 **eBPF `SOCKHASH`（`BPF_SK_SKB_STREAM_VERDICT` + `SO_COOKIE` + 原子字节统计，`KERLICO_NO_SOCKMAP=1` 或无权限自动回落）** 做内核态零唤醒直通转发（半关闭无损回落 256 KiB 管道 `::splice()` 排空），稳态外层 TLS 1.3 下行采用 `PBUF_RING` / 8 槽 `128 KiB` `::readv` 原地多核并行 `seal_inplace_at_seq` + 非阻塞 `sendmsg`（同一方向只由多发 `RECV` 取数，可写回调只排空积压，发送队列全部刷出后才半关闭）、上行 16 记录原地多核并行 `open_inplace_at_seq` 散射 `::writev`（短读即止零冗余 `EAGAIN`）；XHTTP HTTP/2 采用 `16375B` 对齐分片（`16375+9=16384B` 满 TLS 1.3 记录根除 9B 碎记录倍增）+ 多核并行 `seal_two_into_at_seq` 合包单次 `::send`、严格强校验 `1.5 MiB` H2 接收流控窗口（违规即回 `GOAWAY(FLOW_CONTROL_ERROR)` 断连）、`FlatHashMap` + 单槽 MRU 流表、无拷贝帧视图解析、`DirectDataSink` 直写上行与无线程 `VlessXhttpReactorSession` 下行（含 `PacketUp` `2 MiB/8 MiB` 背压上限）、合批 26B 双层 `WINDOW_UPDATE` 与零分配 `PacketUp` `AlignedRawBuf` 路径；`CommandMux (0x03 / XUDP)` 零拷贝 `MuxFrameView` 解码、预编码二进制回复头模板、二进制 `MuxTargetKey` `FlatHashMap`+MRU 与 TCP/UDP 双协议无线程原生套接字接管（消除每 UDP 腿线程与每包 `futex` 唤醒），配合不可变 `UserSnapshot` 无锁用户认证、16 分片零误判 `RealityReplayFilter` `ClientHello` 防重放回落过滤器与有界握手在途保护 `CompactWorkerPool`；完整保留 REALITY 24B 加密 Fatal Alert、启动期目标站 Post-Handshake 探测、15s 请求头超时、300s 双向空闲回收与 XUDP `GlobalID` FullCone 保持 |
| anytls | enfein/anytls、shadow-tls（v1/v2/v3） | `[7B 帧头 + 负载]` 合并单 TLS 记录写出、非阻塞 Mux 防队头死锁、拨号完成延后 `CmdSynAck`、300s 双向空闲回收（纯下行长连接安全）与 Landing 会话池复用；ShadowTLS v3 支持 TLS 1.3 `HelloRetryRequest` 与 TLS 1.2 降级无篡改回落 |
| mieru | enfein/mieru 官方 `docs/protocol.md` | 直连 BoringSSL 融合汇编 `chacha20_poly1305_seal/open`（零 `EVP_AEAD_CTX` 初始化/清零开销）+ 16 KiB SIMD `ChaCha20` 批量线程私有 CSPRNG 池 + 4 路转置 NEON/SSE2 与 8 路转置 AVX2 批量 `HChaCha20` 及 32B 元数据 `ChaCha20-Poly1305`（展开 3 块 $2^{44}$ 基数 128-bit `Poly1305` MAC + 跨客户端多端口主密钥 `WindowKeyEntry*` 聚簇拼满 8 通道 + Reactor 待发 ACK 队列出口 8/4 路 SIMD 批量封包 + 1..3 尾包掩码补齐 100% SIMD 覆盖零标量回退）+ TCP $2^{64}$ 子密钥缓存 `StreamAead`（含 `seal_frame_inplace`、8/4 路 SIMD 流式元数据批封装 `seal_meta32_stream_batch` + Nonce 批预约 `ParallelCryptoPool` 多核并行原地加密与 16 帧前瞻剥头多核并行原地解密）与 UDP 同包双段子密钥共享 `PacketSubkeyAead`（原地 `in-place` / `open_gather` 解密零中间缓冲）、`SHA256_TransformBlocks` 硬件中间态批量 `UserHintHasher` 与寄存器级预置密钥 PBKDF2、无锁三窗密钥快照 + Peer-IP 亲和预测与函数指针直调 SoA 用户目录、周期 32 轨道 + 5 级并行前缀 SIMD/CPUID BMI2 零分配低熵编解码、两级开放寻址平面表 + Reactor/Reader 线程私有 2 路组相联无锁裸指针会话缓存 $O(1)$ 分派（抗多端口生日碰撞，稳态零 `std::shared_ptr` 原子引用计数修改）、64 分片 16 路 SIMD 防重放表、2 的幂环形序列窗/位图重组窗、`alignas(64)` 免零初始化 `AlignedRawBuf` / 栈内联免默认构造 `SmallVec<T, N>` / `ContiguousByteRing` + 阻塞读线程缓冲零拷贝直写绕过（Parked-Reader Direct Copy）+ 引用计数零拷贝线帧池 `RefWireSlabPool`（`flights_` 重传窗、异步发送池与 Linux `IORING_OP_SENDMSG_ZC` 网卡 DMA 零拷贝双阶段 `F_MORE`/`F_NOTIF` 页生命周期共享，仅在罕见丢包时原地解密恢复明文）、`alignas(64)` 全双工锁解耦、寄存器直写/直解 32B 元数据与定和随机切分 UDP Padding（使满包分片等长以解锁 Linux `UDP_SEGMENT` GSO 超数据报发送卸载并自动回退 `sendmmsg`，接收端同步启用 Linux `UDP_GRO` 超数据报零拷贝切片）、**零第三方依赖 Linux `io_uring` 原生 UAPI 双后端**（动态协商 `SINGLE_ISSUER | COOP_TASKRUN`，遇老内核或容器 `seccomp` 拦截自动无缝回退 `epoll`/`sendmmsg`：`NativeRelayShard` 零 `epoll_ctl` 内存提交 + 同链路多流批量 `IORING_OP_READV` 原地加密与 UDP 16 流批量 `IORING_OP_RECV`、UDP Reactor 多会话上行 `IORING_OP_WRITEV` 与回发 ACK `IORING_OP_SENDMSG` 单次 `io_uring_enter` 合批、UDP 下行 `>= 16 KiB` GSO 超数据报 `IORING_OP_SENDMSG_ZC` DMA 零拷贝发送）、`4..16` 自适应分片事件驱动无线程原生 TCP 转发器 `NativeRelayReactor`（由 `Outbound::dial_native` 拨号完成后移交 `target_fd`，macOS `kqueue` / Linux `io_uring`+`epoll` 同链路分片亲和 + **TCP 下行 8 段 `256 KiB` `::readv` 预留帧头空间直读进 `tcp_tx_buf_` 原地多核并行加密 + 多流 `tcp_cork` 聚簇** + **TCP 上行 `in.buf` 16 帧前瞻原地多核并行解密切片跨 `MSG_DONTWAIT` 边界直散射 `::writev` 绕过 `pipe_` 零用户态拷贝** + **UDP 上行 `1.0 ms / 64 KiB` 自适应流式微聚合 `::writev` 且交互首包零延迟**，零每流转发线程与零条件变量上下文切换）、TCP 多分片聚簇 + 单缓冲区 L2 热缓存 Flat-Combining（`thread_local` 条件变量复用）、UDP 多包窗口批申领 + 96B 紧凑槽位异步 Flat-Combining 发送池、64-bit 定点 **BBRv3**（`minmax` 滤波器 + ACK 聚合补偿 + 高丢包 `inflight_hi`）+ **RFC 8985 RACK-TLP** 尾丢包探测 + 连续多轮免轮询排空 + Reactor 线程私有无锁自适应 ACK 抽稀/1.5ms 捎带 ACK + `kqueue`/`ppoll` 微秒级唤醒与 4 叉定时堆驱动的批量 UDP Reactor（Linux `SO_REUSEPORT` `1..8` 分片 + `recvmmsg`/`sendmmsg`）、零分配二进制内层 UDP 帧模板与有界可复用工作线程池（完整保留上游 `#332` / `44524e35` / `b99dde99` 优雅关流与双向空闲回收语义） |
| hy2 | apernet/hysteria 官方协议文档 | 默认启用 `lsquic` 用户态 **BBRv3**（`LSQUIC_CC_BBR3` + `Medium` 丢包档位 + pacing，支持配置 `congestion`/`lossMode`），连续 2-span `RingBuffer`（空闲自动回收）+ `lsquic_stream_wantread` 真流控背压 + `lsquic_stream_writev` 零拷贝刷写、2 MiB/512 KiB 低驻留流控窗口、Linux `recvmmsg`/`sendmmsg` 批量收发、Salamander `-8B` MTU 适配与未知 H3 流隔离 |
| wg | RFC 8436 / WireGuard 白皮书 | 共享 `libkerlico-ipstack`（RFC 9293 零窗口持久探测、`SND.WL1/WL2`、三次握手后派发、RFC 6298 1s 初始 RTO）、`TransportKeys` 常驻缓存 `EVP_AEAD_CTX`、120s 主动 Rekey / 180s 密钥过期 / 双密钥槽 / Type 3 `CookieReply` 与 `MAC2` |
| openvpn | OpenVPN 2.x TCP 载体与 control/data 帧格式 | 共享 `libkerlico-ipstack`、`EVP_AEAD_CTX_seal_scatter` 写入复用发送缓冲、1 小时 `key_id` 软重置无缝重协商与双槽数据密钥、控制通道 8 帧滑动重传窗口、内层 IPv4/IPv6 源地址防伪造 |

核心出站与 DNS 热路径保证：

1. **字节级互通**：外部任意官方客户端（`Xray`、`sing-box`、`Hysteria 2`、`shadowsocks-rust`、`mita`、`WireGuard`、`OpenVPN`）均可直连入站，且任意入站节点可按节点规则分流至第三方服务端创建的远端落地节点。
2. **零拷贝与低内存驻留**：`Outbound` 在 Linux 上对支持直通描述符的 TCP 流启用 256 KiB 管道 `splice()` 零拷贝转发，并完整保留远端正常 `EOF` 下的 TCP 半关闭（`close_write` / `SHUT_WR`）下行排空语义，而在空闲超时或传输异常时通过 `abort()` 立即双向唤醒回收；所有入站/出站 TCP 套接字通过统一 `tune_tcp_socket()` 自动启用 `TCP_NODELAY`、TCP Keepalive（`45s/15s/4`）、`TCP_CONGESTION=bbr`（Linux 有 `tcp_bbr` 即生效，无需改 sysctl，不支持静默回退）与 `TCP_NOTSENT_LOWAT=128 KiB` 抗 bufferbloat；采用非阻塞 10s `connect` 与 300s 转发双向空闲回收。原生 TCP 阻塞下行用 `SO_RCVTIMEO` 定期检查空闲，设置失败时保留 `poll`。嗅探采用 200ms 有界读（不死锁 SOCKS5 IP 直连与服务端先发包协议）；连接/转发工作线程统一采用 1 MiB 紧凑线程栈（避免 Linux 默认 8 MiB 栈膨胀），Linux 进程启动期自动禁用透明大页（`PR_SET_THP_DISABLE` 防 `khugepaged` 2 MiB `AnonHugePages` 驻留膨胀）、配置 glibc `M_ARENA_MAX=4` + `M_TRIM_THRESHOLD=256 KiB` + `M_MMAP_THRESHOLD=512 KiB`（`>= 512 KiB` 突发块直接 `munmap` 归还 OS，常规 `64~256 KiB` 数据面块留在 arena 复用防跨核 TLB shootdown）并以 30s 周期清理过期 DNS 缓存 / UDP 粘性会话及触发 `malloc_trim(0)`。
3. **无锁热路径与安全边界**：节点规则在装载时预编译为二进制 CIDR、预编译正则与小写域名视图（`std::shared_mutex` 读共享），生产服务端默认开启规则后置私网/环回 IP 防泄漏拦截；流量统计通过 `thread_local` 8 槽 MRU 缓存无锁绑定原子计数器；DNS 使用 CSPRNG 随机 TXID、完整 EDNS0 `OPT` 回应与 `SERVFAIL` 语义，FakeDNS 遵循 `hosts` 优先、LRU 淘汰与未映射假地址拦截。

## 7. 环境备忘（本机与跨平台构建）

- AppleClang 21.0.0（macOS arm64）与 GCC 11+（Linux x86_64 / aarch64，glibc ≥ 2.34）、C++20；本机 cmake 装在 `/tmp/kerlico-cmake`（先 `export PATH=/tmp/kerlico-cmake/cmake/data/bin:$PATH`）。
- BoringSSL 位于 `third_party/boringssl`，`cmake/BuildBoringSSL.cmake` 构建期内联构建并导出 `kerlico-crypto`/`kerlico-ssl`。
- lsquic（含 ls-qpack/ls-hpack）位于 `third_party/lsquic`，`cmake/BuildLsquic.cmake` 以 BoringSSL 后端构建为 `kerlico-quic`；BLAKE3 位于 `third_party/blake3`（按目标架构自动启用 x86 SIMD 或 ARM NEON）。
- 验证：`cmake -S . -B build && cmake --build build -j8 && ctest --test-dir build --output-on-failure`（当前 29/29 通过）。
- 测试用证书由 configure 阶段 openssl 生成到 `build/testdata/`。
