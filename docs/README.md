# PACKETSCOPE 文档索引

本目录是项目的完整设计与工程文档。按「想了解什么」选择入口。

## 我想快速上手

| 文档 | 内容 |
|---|---|
| [../README.md](../README.md) | 项目是什么、怎么跑起来、支持哪些能力 |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | 文件归属边界、提交规范、PR 要求 |
| [onboarding.md](./onboarding.md) | 同伴上手清单：clone / 分支 / PR 全流程操作路径 |
| [development.md](./development.md) | 本地开发环境、命令、调试技巧、常见坑 |
| [code-style.md](./code-style.md) | TypeScript / React 编码规范、命名约定、导入顺序 |

## 我想理解设计

| 文档 | 内容 |
|---|---|
| [architecture.md](./architecture.md) | 分层架构、数据流、状态机、模块职责与依赖关系 |
| [data-contracts.md](./data-contracts.md) | 共享类型契约、AppState 三态、派生管线、改契约检查清单 |
| [pcap-parsing.md](./pcap-parsing.md) | pcap/pcapng 二进制格式、Radiotap 逐 bit 解码、802.11 帧解析 |
| [dissection.md](./dissection.md) | 协议树解码器：LLC/SNAP → IP → TCP/UDP → 应用层 |
| [diagnostics.md](./diagnostics.md) | 32 类异常检测规则、严重度分级、结论生成 |
| [wpa2-decryption.md](./wpa2-decryption.md) | WPA2 四次握手、PMK/PTK 推导、MIC 校验、CCMP 解密 |
| [large-file-streaming.md](./large-file-streaming.md) | 数十 GB 文件的流式索引与按需读盘 |
| [multi-file-session.md](./multi-file-session.md) | 文件夹多 pcap 按时间线拼接：排序口径、字节路由、能力降级 |
| [ui-design.md](./ui-design.md) | 三视图工作台布局、交互协议、视觉规范 |

## 我想保证质量

| 文档 | 内容 |
|---|---|
| [testing.md](./testing.md) | 测试分层、77 项用例覆盖范围、如何新增用例 |
| [visual-audit.md](./visual-audit.md) | 视觉白盒审计：几何判定规则、场景矩阵、扩展方法 |
| [performance.md](./performance.md) | 性能预算、渲染优化、分包策略、大文件专项 |
| [accessibility.md](./accessibility.md) | 键盘可达、对比度、语义化、动效降级 |
| [security.md](./security.md) | 本地数据边界、密钥处理、依赖安全、输入校验 |
| [troubleshooting.md](./troubleshooting.md) | 按现象查故障：白屏、0 帧、解密失败、导出为空、遮挡 |

## 我想发布或维护

| 文档 | 内容 |
|---|---|
| [release.md](./release.md) | 构建产物、部署流程、GitHub 推送步骤 |
| [versioning.md](./versioning.md) | 语义化版本规则、变更日志、发布检查清单 |
| [dependency-management.md](./dependency-management.md) | 依赖引入流程、升级规范、锁文件规则、清理策略 |

## 文档维护约定

- 文档与代码同仓，改代码时同步改文档，PR 里一起提交。
- 每篇文档开头写「本文解决什么问题」，避免写成代码复述。
- 涉及具体数值（阈值、上限、帧数）时，标注来源文件与常量名，便于核对。
- 文档中的代码片段只用于说明设计意图，不作为可直接复制的实现。
- 新增文档必须在本索引登记，否则视为未完成。
