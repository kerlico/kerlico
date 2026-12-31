# 0001. 每个协议独立建仓，SDK 留在主仓

[English](../../adr/0001-one-repository-per-protocol.md) · [简体中文](0001-one-repository-per-protocol.md)

- 状态为已采纳
- 日期为 2026-12-24

## 背景

在 v2.6.0 及以前，所有协议都位于 `kerlico/kerlico` 的 `src/protocols/<name>` 目录下。服务端的 `server.cpp` 引用了所有协议的头文件，还包含约 600 行协议专属的 JSON 解析代码。`kerlico/vless` 和 `kerlico/mieru` 虽然可以独立使用，但各自维护着一份 `core`、`dns` 和 `outbound` 的分支，两者都已与主仓出现差异。

## 决策

```mermaid
flowchart TB
    subgraph BEFORE["拆分前"]
        S1["server.cpp<br/>包含所有协议"] --> V1["src/protocols/vless"]
        S1 --> M1["src/protocols/mieru"]
        S1 --> X1["…"]
        CV["kerlico/vless<br/>各自复制 core/dns/outbound"]
        CM["kerlico/mieru<br/>各自复制 core/dns/outbound"]
    end
    subgraph AFTER["拆分后"]
        S2["sdk/kerlico/server<br/>与协议无关"] --> R2["ModuleRegistry<br/>（自动生成）"]
        R2 --> V2["kerlico/vless<br/>module.cpp"]
        R2 --> M2["kerlico/mieru<br/>module.cpp"]
        R2 --> X2["…"]
        V2 & M2 & X2 -->|"构建时依赖"| SDK2["sdk/ （共享一份）"]
    end
```

- `kerlico/kerlico` 维护 SDK（`sdk/`），包含框架、`ProtocolModule` 接口、独立于具体协议的服务端和 CMake 辅助工具。每个协议都以 Git 子模块形式放在 `protocols/<name>`。
- 每个协议都有独立仓库，唯一入口 `kerlico::modules::<name>()` 定义在 `src/module.cpp` 中，该文件负责该协议的所有配置解析。独立构建时，`cmake/KerlicoSdk.cmake` 从本地检出目录查找 SDK，也可从 `kerlico/kerlico` 获取。
- CMake 根据 `kerlico_add_protocol()` 调用生成注册表，新增协议无需编辑服务端。
- 各协议仓通过对原目录执行 `git subtree split` 创建，保留提交历史。已有的 `kerlico/vless` 和 `kerlico/mieru` 将此前历史保存在 `archive/standalone-v1` 分支，`main` 接续拆分后的历史。
- 仓库名为 `socks`、`shadowsocks`、`anytls`、`mieru`、`hysteria2`、`vless`、`wireguard` 和 `openvpn`，采用协议全名，不用配置别名。

## 备选方案

- **单仓配合各协议的 CMake 选项。** 方案更简单，且能原子地修改多个协议，但无法让每个协议拥有独立的仓库、历史、问题跟踪和版本发布。
- **将 SDK 拆到 `kerlico/sdk`。** 依赖图更清晰，但又多了一个需要同步维护的仓库，主仓几乎只剩子模块。协议仅通过 `KERLICO_SDK_DIR` 定位 SDK，日后拆分也无需修改协议代码。
- **运行时加载协议动态库。** 静态注册表已覆盖所有所需功能。动态加载还会损失跨 SDK 边界的链接时优化和内联机会，并增加 ABI 维护成本。

## 影响

- 同时涉及 SDK 和协议的改动需要两个 PR。先合并 SDK，再合并协议，最后在主仓更新子模块指针。
- 协议仓的 CI 必须使用已知的 SDK 版本，通过 `KERLICO_SDK_REF` 固定。
- 共享依赖（BoringSSL、nlohmann JSON、ls-hpack）统一放在 `sdk/third_party`。私有依赖归各协议管理，如 `hysteria2` 中的 lsquic 和 `shadowsocks` 中的 BLAKE3。
- `kerlico-vless-server` 和 `kerlico-mieru-server` 采用主服务端的配置格式，取代各自原有的专用格式。
