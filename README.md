# PACKETSCOPE

Wi-Fi 抓包本地分析工作台。拖入 `.pcap` / `.pcapng` 文件，即可看到 STA↔AP 流分析、异常诊断、WPA2 解密明文和 AP 资源利用率。

**所有数据不出本机**——解析、解密、导出全部在浏览器内完成，不上传任何服务器。

## 能力

| 能力 | 说明 |
|---|---|
| 流分析 | 按 STA↔AP 聚合，统计上下行帧数/字节、重传率、健康分、主导服务 |
| 异常诊断 | 37 类异常，分空口/管理/传输/应用四层，每类带结论和证据（含「邻区抢占 / 介质饱和」AP 级判定） |
| 协议树 | Wireshark 风格逐字段解码，覆盖 LLC/SNAP、IPv4/IPv6/ARP、TCP/UDP/ICMP、DNS/DHCP/TLS/HTTP/RADIUS/MQTT |
| WPA2 解密 | 从四次握手推导 PMK/PTK，校验 MIC，CCMP 解密数据帧；已录密钥本机记忆、下次启动自动恢复；明文可导出为 Ethernet pcap 供 Wireshark 复核 |
| 大文件 | 数十 GB 文件流式索引，元数据常驻内存、payload 常驻磁盘 |
| 批量导出 | 按异常层过滤，导出带上下文的小 pcap ZIP 与诊断报告 CSV；可设置结果输出目录直写（跨启动延续，不支持的浏览器回退下载） |
| 完整诊断报告 | 一键导出单文件 HTML：诊断结论 + 可信度 + 依据帧 + 误报风险 + 事件时间线 + AP 压力，可直接转发 |
| 会话恢复 | 关掉页面再打开能接着看：远端直链/本地句柄可完整重新载入，普通本地文件恢复结论视图 |
| 多抓包对比 | 按 BSSID 对齐逐 AP 比较改配置前后差异（帧数/异常/利用率/重传/吞吐），可导出 CSV |
| 远端抓包 | HTTP(S) 直链直接拉取分析，支持 Range 分块流式读取，几十 GB 不必先下载到本地 |
| 演示场景 | 内置 13 个典型异常场景，无需准备抓包即可体验 |

## 快速开始

```bash
pnpm install
pnpm run dev      # 本地开发
pnpm test         # 单元测试
pnpm run build    # 生产构建
```

打开页面后，把 pcap 文件拖进窗口即可。没有抓包文件时，点击「演示场景」载入内置样本。

## 环境要求

- Node.js 20+
- pnpm 10+（仓库只维护 `pnpm-lock.yaml`，请勿用 npm / yarn）
- 大文件流式模式需要 Chrome / Edge 86+（依赖 File System Access API）

## 技术栈

React 19 + Vite 7 + TanStack Router + Tailwind v4 + shadcn/ui。

**无后端、无第三方协议库**。pcap 解析、Radiotap 解码、802.11 帧解析、协议 dissect、WPA2 密码学全部手写实现，位于 `src/lib/`。

## 文档

完整设计与工程文档见 [docs/](./docs/README.md)：

- [架构设计](./docs/architecture.md) — 分层、数据流、状态机
- [pcap 解析](./docs/pcap-parsing.md) — 二进制格式、Radiotap、802.11
- [协议树解码](./docs/dissection.md) — 懒解码机制
- [异常诊断](./docs/diagnostics.md) — 37 类规则与分级
- [WPA2 解密](./docs/wpa2-decryption.md) — 密码学链路
- [大文件流式](./docs/large-file-streaming.md) — 分块索引与按需读盘
- [UI 设计](./docs/ui-design.md) — 三视图布局与交互协议
- [开发指南](./docs/development.md) — 调试技巧与常见坑
- [测试说明](./docs/testing.md) — 测试分层与覆盖范围
- [发布说明](./docs/release.md) — 构建产物与 GitHub 推送

协作规范见 [CONTRIBUTING.md](./CONTRIBUTING.md)。

## 项目结构

```
src/
├── types/pcap.ts          共享类型契约（PcapFrame / FrameStatus / …）
├── lib/
│   ├── pcap-parser.ts     pcap/pcapng 解析 + Radiotap + 802.11 帧头
│   ├── pcap-index.ts      大文件分块扫描与按需读盘
│   ├── dissect.ts         协议树解码器
│   ├── diagnostics.ts     异常检测引擎
│   ├── ap-utilization.ts  AP 资源利用率
│   ├── wpa-crypto.ts      WPA2 密码学原语
│   ├── eapol-extract.ts   四次握手提取
│   ├── ccmp-run.ts        CCMP 批量解密
│   ├── analysis-store.tsx 全局状态机
│   ├── pcap-export.ts     子 pcap 与 ZIP 导出
│   └── demo-scenarios/    13 个演示场景合成器
├── components/            业务组件（ui/ 为 shadcn 预置）
└── routes/index.tsx       三视图工作台
tests/                     77 项单元测试 + 视觉白盒审计
docs/                      设计与工程文档
```

## 许可

内部项目，未开源。
