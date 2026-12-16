# PACKETSCOPE 文档索引

本目录是项目的完整设计与工程文档。按「想了解什么」选择入口。

## 我想快速上手

| 文档 | 内容 |
|---|---|
| [../README.md](../README.md) | 项目是什么、怎么跑起来、支持哪些能力 |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | 文件归属边界、提交规范、PR 要求 |
| [onboarding.md](./onboarding.md) | 同伴上手清单：clone / 分支 / PR 全流程操作路径 |
| [development.md](./development.md) | 本地开发环境、命令、调试技巧、常见坑 |

## 我想理解设计

| 文档 | 内容 |
|---|---|
| [architecture.md](./architecture.md) | 分层架构、数据流、状态机、模块职责与依赖关系 |
| [pcap-parsing.md](./pcap-parsing.md) | pcap/pcapng 二进制格式、Radiotap 逐 bit 解码、802.11 帧解析 |
| [dissection.md](./dissection.md) | 协议树解码器：LLC/SNAP → IP → TCP/UDP → 应用层 |
| [diagnostics.md](./diagnostics.md) | 32 类异常检测规则、严重度分级、结论生成 |
| [wpa2-decryption.md](./wpa2-decryption.md) | WPA2 四次握手、PMK/PTK 推导、MIC 校验、CCMP 解密 |
| [large-file-streaming.md](./large-file-streaming.md) | 数十 GB 文件的流式索引与按需读盘 |
| [ui-design.md](./ui-design.md) | 三视图工作台布局、交互协议、视觉规范 |

## 我想验证或发布

| 文档 | 内容 |
|---|---|
| [testing.md](./testing.md) | 测试分层、77 项用例覆盖范围、如何新增用例 |
| [release.md](./release.md) | 构建产物、发布流程、GitHub 推送步骤 |

## 文档维护约定

- 文档与代码同仓，改代码时同步改文档，PR 里一起提交。
- 每篇文档开头写「本文解决什么问题」，避免写成代码复述。
- 涉及具体数值（阈值、上限、帧数）时，标注来源文件与常量名，便于核对。
- 文档中的代码片段只用于说明设计意图，不作为可直接复制的实现。
