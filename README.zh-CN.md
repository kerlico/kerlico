# Kerlico

[English](README.md) · [简体中文](README.zh-CN.md)

Kerlico 是用 C++20 编写的代理服务端。单个 `kerlico-server` 进程可以运行多个入站节点，每个节点都有独立的凭据、路由规则和默认出口。客户端可以使用 Xray、sing-box、Hysteria 2、shadowsocks-rust、mita、mihomo、WireGuard 和 OpenVPN 等现有实现。不同自治系统中的 Kerlico 服务器还能通过 MP-BGP 交换 IPv4 和 IPv6 路由。

## 协议支持

| 仓库 | 支持的传输方式与功能 | 入站 | 落地 | 对等链路 |
| --- | --- | --- | --- | --- |
| [SOCKS5](https://github.com/kerlico/socks) | `noauth` 或 `password` 认证，支持 CONNECT 和 UDP ASSOCIATE | 是 | 是 | 否 |
| [Shadowsocks](https://github.com/kerlico/shadowsocks) | TCP 和 UDP 上的 SIP022 `2022-blake3-*` 和经典 AEAD | 是 | 是 | 否 |
| [VLESS](https://github.com/kerlico/vless) | TCP 搭配 XTLS-Vision 和 REALITY，XHTTP 搭配 REALITY，VLESS Encryption（`mlkem768x25519plus` 可用于裸 TCP、`h2c` XHTTP 或嵌套在 REALITY 中），支持 CommandMux 和 XUDP | 是 | 是 | 否 |
| [AnyTLS](https://github.com/kerlico/anytls) | TLS、ShadowTLS v1/v2/v3 和 UoT v1/v2 | 是 | 是 | 否 |
| [mieru](https://github.com/kerlico/mieru) | TCP 和 UDP，与 `mita` 互通 | 是 | 是 | 否 |
| [Hysteria 2](https://github.com/kerlico/hysteria2) | QUIC、HTTP/3、UDP 数据报和 Salamander | 是 | 是 | 否 |
| [WireGuard](https://github.com/kerlico/wireguard) | `Noise_IKpsk2` 与用户态 IPv4/IPv6 协议栈 | 是 | 是 | 否 |
| [OpenVPN](https://github.com/kerlico/openvpn) | TCP 上的 OpenVPN 2.x，使用双向 TLS 认证和 AEAD 数据通道 | 是 | 否 | 否 |
| [Nitrogen](https://github.com/kerlico/nitrogen) | 经过认证的 TCP 链路，可直连或经 `via` 指定的落地节点连接 | 否 | 否 | 是 |

落地节点是具名的上游代理。`landingAccess` 限制每个入站节点可以使用的落地节点，`landingPolicies` 中的每条策略规定故障切换顺序。对等链路（`links`）为 SDK 的 MP-BGP 路由器（`bgp`）传输 IP 数据包并提供控制通道。

## 构建和检查服务端

需要安装 Git、CMake 3.22 或更高版本、C 编译器、支持 C++20 的编译器、zlib 开发文件和 `openssl` 命令行工具。CMake 在配置阶段构建仓库自带的 BoringSSL。

```bash
git clone --recurse-submodules https://github.com/kerlico/kerlico.git
cd kerlico
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j8
ctest --test-dir build --output-on-failure --no-tests=error
./build/kerlico-server --version
./build/kerlico-server -t -c protocols/socks/examples/config.json
```

切换版本后，运行 `git submodule update --init --recursive`。若要排除某个协议，请在配置时设置对应的 CMake 选项，例如 `-DKERLICO_WITH_OPENVPN=OFF`。用 `--version` 确认已注册的模块。

`-t` 检查通用配置和各协议别名能否承担配置指定的角色，不会打开监听端口或发起对外连接。协议设置、证书文件和地址可用性仍需在启动时检查。准备好自己的配置文件后即可启动服务端。

```bash
./build/kerlico-server -c config.json
```

## 单独构建协议

```mermaid
flowchart LR
    Full["kerlico-server"] --> Modules["protocols/ 中固定版本的模块"]
    Single["kerlico-socks-server"] --> Socks["SOCKS5 模块"]
    Modules --> SDK["共享 SDK"]
    Socks --> SDK
```

主仓维护 SDK 和集成测试。每个协议都有独立仓库，构建时使用同一套 SDK。要用 SOCKS5 验证本地 SDK 改动，请在主仓根目录运行以下命令。

```bash
git submodule update --init --recursive -- protocols/socks
cmake -S protocols/socks -B build-socks -DKERLICO_SDK_DIR="$PWD"
cmake --build build-socks -j8
ctest --test-dir build-socks --output-on-failure --no-tests=error
./build-socks/kerlico-socks-server --version
```

在独立协议仓内，可将 `KERLICO_SDK_DIR` 设为主仓或其 `sdk/` 目录的绝对路径。若未设置，CMake 将从 `kerlico/kerlico` 获取 SDK，跳过协议子模块。可用 `-DKERLICO_SDK_REF=<ref>` 指定分支或标签，默认使用 `main`。切换 SDK 来源时请使用新的构建目录。

两类程序默认都显示 SDK 版本。发布单协议版本时可传入 `-DKERLICO_SERVER_VERSION=1.2.3`，省略标签的 `v` 前缀。完整服务端始终显示 SDK 版本。

## 文档

从[文档索引](docs/zh/README.md)查阅[系统架构](docs/zh/architecture.md)、[优化指南](docs/zh/optimization.md)、[仓库规范](docs/zh/standards.md)、协议设计、工作计划和决策记录。

开发以 `main` 为主线。`archive/rust` 中的 Rust 实现和 `archive/unsupported-combinations` 中的早期协议组合均已冻结。

## 许可证

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）
