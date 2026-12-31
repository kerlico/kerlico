# Kerlico 仓库规范

[English](../standards.md) · [简体中文](standards.md)

本规范适用于主仓 `kerlico/kerlico` 和每个协议仓 `kerlico/<name>`。若某仓的 `AGENTS.md` 与本规范冲突，请遵循本规范并修正该仓的指南。

## 1. 仓库布局

```mermaid
flowchart TB
    Full["kerlico-server"] --> SDK["sdk/"]
    Full --> Pinned["protocols/&lt;name&gt;"]
    Pinned -.->|"固定提交版本"| Protocol["kerlico/&lt;name&gt;"]
    Protocol --> Module["src/module.cpp"]
    Module --> SDK
    Test["集成测试"] --> Full
    Standalone["协议测试"] --> Module
```

每个协议既能依托 SDK 独立构建，也能以固定版本的子模块参与完整服务端的构建。

### 1.1 所有仓库

| 路径 | 用途 |
| --- | --- |
| `AGENTS.md` | 在约 80 行内说明职责、阅读顺序、修改规则和确切的验证命令。 |
| `CLAUDE.md` | 只写 `Follow AGENTS.md.` 和必要的分支限制。 |
| `README.md` 和 `README.zh-CN.md` | 介绍范围和功能，给出构建、测试、运行命令和设计文档链接。 |
| `LICENSE` | 各仓统一使用 MIT + NO CLAUDE License（MITNC-1.0）。 |
| `docs/` | 设计文档、译文和工作计划。 |
| `.gitignore` | 至少忽略 `build/`、`.DS_Store`、`*.log`、`.env` 和 `.env.*`。 |

### 1.2 主仓

- `sdk/` 包含框架、服务端和构建工具。SDK 不得引用具体协议名，详见[系统架构](architecture.md)。
- `protocols/<name>` 固定一个协议提交。不可在主仓直接编辑协议。若需要修改 SDK，先合并 SDK 变更，再合并协议变更，最后更新子模块指针。
- `tests/` 包含完整服务端的集成测试。

### 1.3 协议仓

- `src/module.cpp` 定义唯一入口 `kerlico::modules::<name>()`，负责解析协议专属 JSON 配置。通过 `kerlico_add_protocol()` 注册模块。
- `cmake/KerlicoSdk.cmake` 必须与主仓 `sdk/cmake/KerlicoSdk.cmake` 逐字节一致。
- `third_party/` 只存放协议私有依赖，例如 Hysteria 2 的 `lsquic`。只要两个模块需要同一个库，就应将其放在 `sdk/third_party/` 下共享，参见 `kerlico-blake3` 和 `kerlico-lshpack`。
- 每个协议都要通过独立构建测试和完整服务端测试。用 `-DKERLICO_SDK_DIR=<path-to-checkout>` 测试本地 SDK，或用 `KERLICO_SDK_REF` 选择远端分支或标签，默认为 `main`。

## 2. 文档

### 2.1 语言与范围

- 以英文版为准。`README.md` 对应 `README.zh-CN.md`，长期维护的 `docs/<path>` 对应 `docs/zh/<path>`，涵盖索引、设计、规范、优化指南和决策记录。`docs/plans/`、代理指令、代码注释、诊断、日志、提交信息和 PR 描述只用英文。
- 日常工作从英文版开始。同步改动或明确处理中文文档时再读取中文镜像。两种语言同次更新，保留条件、限制、实测结果、标识符、命令和图表结构。图中标签可按需翻译。除已冻结的决策记录外，两种语言的页面应互相链接。
- 按 `AGENTS.md` 的规定使用 `dsh-prose-standard` 和 `dsh-trim-cot-leakage`。先写事实，保留影响决策的原因。省去宣传用语、表情符号和起草过程。
- 标识符、路径、选项、系统调用和配置键用反引号标注。测量值需注明单位和条件，例如 `943.7 Mbit/s, 4 streams, MTU 1500, Linux 7.1.6`。
- 在主仓运行 `python3 scripts/check_docs.py` 检查主仓页面，或运行 `python3 scripts/check_docs.py --workspace ..` 一并检查同级仓库。结构检查之外，还要核对译文和渲染后的图表。

### 2.2 Mermaid 图表

设计文档使用 Mermaid 解释结构和流程。每张图后用文字点明结论。一张图说明一个问题，节点尽量控制在 15 个以内。修改代码时同步更新相关图表。

| 内容 | 形式 |
| --- | --- |
| 组件和依赖 | 用 `flowchart`，箭头指向被依赖方 |
| 握手、请求或故障切换 | `sequenceDiagram` |
| 连接或会话状态 | `stateDiagram-v2` |
| 帧字段 | 支持时用 `packet-beta`，也可用表格 |
| 存储或配置 | `classDiagram` 或表格 |

含标点的标签加引号，例如 `A["recv() + decrypt"]`。用 `<br/>` 换行，用 `#lt;` 和 `#gt;` 表示字面量尖括号。

### 2.3 文档分工

```mermaid
flowchart LR
    Change{"变更内容"} -->|"系统或配置"| A["docs/architecture.md"]
    Change -->|"技术、注意事项或基准测试"| O["docs/optimization.md"]
    Change -->|"协议行为"| D["协议仓 docs/design.md"]
    Change -->|"跨仓决策"| R["docs/adr/"]
    Change -->|"进行中的工作"| P["docs/plans/"]
```

每项内容只在一处解释，其他地方引用链接。设计和代码在同一提交中更新。新的数据面技术和注意事项按编号补充到优化指南。

### 2.4 协议设计

每份 `docs/design.md` 按以下顺序组织。

1. **范围**列出支持的组合、别名、入站、落地或链路角色以及明确不支持的功能。
2. **互操作性**说明参考实现、版本和验证方法。
3. **架构**用表格列出源文件和职责，用流程图说明依赖。
4. **线格式**用表格或数据包图说明帧和字段。
5. **握手和会话生命周期**给出时序图，有状态机时一并画出。
6. **数据面**用流程图说明缓冲区、线程和 `epoll`、`kqueue`、`io_uring` 等 I/O 后端。
7. **配置**列出各角色的 `settings` 键、类型、默认值和别名。
8. **安全说明**涵盖认证、重放防护、回退行为和禁止写入日志的数据。
9. **测试**列出每个测试程序的覆盖范围。
10. **性能**给出实测结果及条件，或链接到优化指南。

### 2.5 工作计划（`docs/plans/`）

涉及多次改动或多个仓库的工作，按以下模板创建 `YYYY-MM-DD-short-title.md`。及时更新状态，完成后保留计划并注明成果所在位置。

```markdown
# <Title>

- Status: proposed | in progress | done | dropped
- Owner: <who>
- Repositories: kerlico/kerlico, kerlico/<name>, …

## Goal
One paragraph: what is true when this is done.

## Context
Why now; links to the code and docs involved.

## Design
The approach, with at least one mermaid diagram.

## Steps
- [ ] step — repository — how it is verified

## Verification
Exact commands and expected results.

## Outcome
Filled in when done: what landed, where, and what was left out.
```

### 2.6 架构决策记录

在主仓使用 `docs/adr/NNNN-short-title.md` 命名。记录背景、决策、备选方案和影响。需要替代已采纳的决策时，新增记录并保留原记录的两个语言版本。

## 3. 代码

- 使用 C++20 和 CMake 3.22 或更高版本，满足仓库内 BoringSSL 的要求。由 `sdk/cmake/KerlicoDefaults.cmake` 统一启用 `-Wall -Wextra`，Debug 和 Release 均保留断言。
- 从头文件搜索根目录引用文件。SDK 示例为 `#include "kerlico/outbound/outbound.hpp"`，协议仓 `src/` 下的示例为 `#include "foo.hpp"`。
- 按职责组织文件。当解析、状态转换和 I/O 的所有者或生命周期不同时，将它们分开。在相关声明处说明不易从代码看出的所有权、线程亲和性、关闭顺序和失败行为。
- 入站负责认证和移交流量。只有 `kerlico-outbound` 可以拨号。代理路由归节点所有。落地策略按序故障切换，不做负载均衡。日志、API 响应和错误消息中不得出现落地凭据。
- 用 `kerlico_add_test()` 注册基于 `assert` 的测试程序。每次修复缺陷都要提供在修复前会失败的回归测试。

## 4. Git 和版本发布

- 在分支上工作，通过 PR 合入 `main`。遵循英文 Conventional Commits 格式（`feat(vless)`、`fix(outbound)`、`docs`）。标题不超过 72 个字符，在正文解释原因。
- 单独提交子模块指针变更，例如 `chore(protocols): bump vless to <short-sha>`。
- 各仓独立使用 `vMAJOR.MINOR.PATCH` 标签。主仓发行说明列出各协议固定的提交。
- 主程序版本只在 `sdk/cmake/KerlicoVersion.cmake` 设置。独立发布时传入 `-DKERLICO_SERVER_VERSION=MAJOR.MINOR.PATCH`，省略 `v`。核对各程序 `--version` 输出的版本和模块列表。
- 禁止提交密钥、机器清单、`.env` 文件和构建产物。
