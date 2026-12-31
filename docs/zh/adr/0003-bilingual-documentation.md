# 0003. 各仓独立维护双语文档

[English](../../adr/0003-bilingual-documentation.md) · [简体中文](0003-bilingual-documentation.md)

- 状态为已采纳
- 日期为 2027-01-01

## 背景

每个 Kerlico 协议都能独立检出、构建和发布。使用固定版本的读者需要在英文和简体中文文档中看到相同的配置说明、使用限制和图表。

## 决策

两种语言的文档都与对应代码放在同一仓库。以 `README.md` 和 `docs/<path>` 为英文原文，对应译文放在 `README.zh-CN.md` 和 `docs/zh/<path>`。长期维护的页面在同一次改动中同步。计划、代理指令和代码注释保留英文。

```mermaid
flowchart TB
    Change["模块变更"] --> Design["docs/design.md"]
    Design --> Mirror["docs/zh/design.md"]
    Design & Mirror --> Check["核对两个版本"]
    Check --> Release["协议提交版本"]
    Release --> Pin["主仓子模块指针"]
```

一个协议提交同时包含两种语言的页面。主仓更新子模块指针时，文档和实现随之一起切换。

## 备选方案

集中存放译文需要为每个协议的发布额外维护版本映射。在一个文件中交替书写两种语言会造成标题重复、图表过长，也会增加查找特定版本链接的难度。

## 影响

审阅时需要对照技术含义和渲染后的图表。主仓的 `scripts/check_docs.py` 检查同级仓库中的页面配对、内部链接、示例和结构。已采纳的决策记录保留原文，文档索引会说明历史决策与当前实现的区别。
