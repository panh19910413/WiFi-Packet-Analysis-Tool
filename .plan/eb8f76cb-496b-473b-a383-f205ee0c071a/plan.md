# 需求文档

## 应用概述
- **应用名称**：PACKETSCOPE（现有 WiFi pcap 本地分析工具）
- **本次目标**：把大文件支持从「几百 MB 级、整文件进内存」升级为「数十 GB 级、流式索引」。核心思路：不再把整个 pcap 读进 RAM，而是通过文件系统句柄按需读取，先分块扫描建立轻量帧索引与异常清单，用户查看/导出某个异常点时才回磁盘取该窗口的原始字节。

## 现状 vs 目标
| 环节 | 现状 | 目标 |
|------|------|------|
| 载入 | `file.arrayBuffer()` 整文件进内存 | 选择文件句柄，原文件零拷贝常驻磁盘 |
| 解析 | 一次性解析全部帧为 JS 对象数组 | 分块扫描（chunk 顺序读），每帧只留 ~64B 定长索引记录 |
| 跨 chunk 帧 | 不存在此问题 | 尾部不完整帧自动 carry-over 到下一块 |
| 协议头字段 | 解析时全量提取 | 扫描阶段同样全量提取（Radiotap/802.11/L3-L7 头都在单帧内，无需整文件） |
| 查看/解密/导出 | 从内存 buffer 切片 | 按 offset 用 `FileHandle.getFile().slice(start,end).arrayBuffer()` 按需读窗口 |
| 兼容路径 | — | 小文件（≤512MB）保留现有整内存链路，行为不变 |

## 页面结构与功能说明
- **DropZone（改动）**：新增「打开大文件」入口——优先调用 `showOpenFilePicker` 拿句柄；浏览器不支持时降级为 `<input type=file>` + 整内存旧链路。载入超大文件时显示分块扫描进度（已扫字节数 / 总大小）。
- **新增 lib/pcap-index.ts**：`scanPcapIndex(handle, onProgress)` —— 分块解码 pcap/pcapng 记录头，产出 `FrameRecord[]`（定长紧凑对象：index/offset/capturedLen/originalLen/tsMs/linktype/status 等）、linktype、warnings；不做任何字节级 payload 保留。
- **analysis-store（改动）**：AppState 增加 `fileHandle` 与 `isStreaming` 标记；`parseFile` 分流：小文件走旧 `runAnalyze`，大文件走 `scanPcapIndex` → 构造 summary（flows/anomalies/utilization 基于 FrameRecord 复用现有检测逻辑）→ PARSE_DONE。
- **frameReader（改动）**：流式模式下返回异步读取器 `(f) => handle.getFile().slice(off, off+len).arrayBuffer()` 包装；所有消费点（ContextInspector 懒 dissect、DecryptedViewer、BatchExportBar、eapol-extract）改为 await。
- **BatchExportBar（改动）**：每个异常点的上下文窗口字节改为按需从磁盘读（一次读 `[contextStart.offset, contextEnd.offset+capturedLen]` 连续区间），拼小 pcap 后仍走 ZipBuilder 流式追加。

## 业务规则与逻辑
- **阈值**：文件 > 512MB 自动进入流式索引模式；≤512MB 保持现有体验（含 ?autoDemo/?demo 演示链路完全不受影响）。
- **扫描进度**：每读完一个 chunk（建议 32MB）回调一次进度；可取消。
- **内存预算**：索引记录控制在每帧 ≤128B，1 亿帧 ≈ 12GB 仍偏大 → 首版对 >3000 万帧的文件提示「仅索引前 N 帧并标注截断」，避免 OOM（诚实披露，不假装无限支持）。
- **解密**：EAPOL 握手提取在扫描阶段完成（msg1/msg2 头部信息已在索引里）；CCMP 解密改为按帧异步读取密文块，沿用现有分片泵节奏。

## 异常与边界情况
| 场景 | 处理方式 |
|------|---------|
| 浏览器无 showOpenFilePicker（Firefox/Safari） | 隐藏大文件入口，仅保留旧链路并提示「需 Chrome/Edge 打开超大抓包」 |
| 用户在文件被移动/删除后才点击异常点 | 按需读取抛 NotFoundError → toast 提示重新选择文件 |
| chunk 尾部出现半截帧 | 保留残余字节拼接下一 chunk 再解析 |
| pcapng 块跨 chunk | 先读块头 12B 拿 blockTotal，不足则补读；EPB 数据区超 chunk 时单独 slice 读 |
| 扫描中用户切换页面/重复载入 | 中止上一轮扫描（AbortController + cancelled 标记） |
| 帧数超过索引预算 | 截断并在 ParseDiagnostics 显示「已索引 X/Y 帧」 |

## 验收标准
1. 用 Node 脚本合成一个 ~3GB 的多异常 pcap 放到 /home/user-files/outputs/，Chrome 下经「打开大文件」载入：扫描有进度、完成后异常列表非空、内存占用稳定（任务管理器观察 <2GB）。
2. 点击任一异常点：ContextInspector 协议树正常渲染（证明按需读盘生效）。
3. 批量导出 100 个异常点：ZIP 成功下载且各小 pcap 可被本工具再次打开解析。
4. 小文件（演示场景、?demo= 链路）行为与现在完全一致，67 项单测全绿。
5. 不支持 File System Access 的浏览器：旧链路照常工作，无报错。

## 本期不实现功能
- 不把几十 GB 文件的「全量逐帧协议树浏览」做进 UI（仍聚焦异常点驱动的抽查）。
- 不做多文件会话/虚拟滚动之外的列表性能重构。
- 不为 Firefox/Safari 实现等效流式读取（受限于其 API，只能整文件）。
- 不解压 .gz/.zst 压缩抓包。