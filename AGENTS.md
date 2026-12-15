# AGENTS.md

## Dependencies
- 除模板默认依赖（React/Vite/Tailwind/shadcn）外，无 WiFi/网络分析相关第三方库。pcap 解析、Radiotap 解码、802.11 帧解析、协议 dissect、WPA2 密码学（PBKDF2-SHA1/PRF-X/HMAC-MD5/CCMP）、ZIP 打包全部为 `src/lib/` 手写实现。

## Architecture
- `src/types/pcap.ts` — 共享契约：FrameStatus（31 类异常）、STATUS_GROUPS（radio/mgmt/transport/app 四层分组）、DissectInfo、PcapFrame 等。新增异常类型必须同时补 FRAME_STATUS_META 与 STATUS_GROUPS。
- `src/lib/pcap-parser.ts` — pcap/pcapng 二进制解析 + Radiotap 逐 bit 字段解析 + 802.11 帧头/管理帧 body 解析；导出 `getFrameBytes(source, f)` 按帧偏移回读原始字节、`channelToFreq(mhz)` 频点↔信道换算。
- `src/lib/dissect.ts` — Wireshark 风格协议树解码器：`dissectFrame()` / `ensureDissect(f, readBytes)`（懒解码并缓存到 `f.dissect`）。覆盖 LLC/SNAP、IPv4/IPv6/ARP/EAPOL、TCP/UDP/ICMP、DNS/DHCP/TLS(SNI)/HTTP/RADIUS/MQTT。
- `src/lib/diagnostics.ts` — 异常检测引擎（annotateTcp/NoResponse/Eapol/Amsdu/Signal 等），SEV/CONCLUSION 表须覆盖全部 FrameStatus；detectAnomalies 输出上限 600。
- `src/lib/analysis-store.tsx` — Context+useReducer 全局会话状态；解密管线：extractHandshakes → derivePmk/Ptk → verifyEapolMic → cacheTemporalKey → ccmpDecryptFrames。UI 懒解码用 `frameReader(state.source)`。
- 三视图工作台（`src/routes/index.tsx`）：异常事件 / AP 资源利用率 / 解密明文；ContextInspector 展示结论卡+协议树+上下文帧窗口；BatchExportBar 按 STATUS_GROUPS 四层过滤后批量导出小 pcap ZIP。
- URL 参数 `?autoDemo=1` 自动载入演示抓包，`?demo=<场景id>` 自动载入测试数据库指定场景，仅供截图验收使用。
- `src/lib/demo-library.ts` — 典型异常 pcap 合成库（DEMO_SCENARIOS 共 13 场景：10 个 2.4G/5G + 3 个 6GHz WiFi 6E/7）；手工构造 Radiotap+802.11 字节流，linktype 0（无 radiotap）或 127（带 radiotap，6GHz 场景用）。
- 频段识别链路：`pcap-parser.ts` 导出 `freqToBand(mhz)`（2.4G/5G/6G 划分）与 `freqOfChannel(ch, f?)`（信道号→中心频点，6GHz 为 5950+5n）；PcapFrame.band 在解析时打标；`ap-utilization.ts` 按帧投票输出 AP 主导 band；ApUtilizationPanel 以徽标展示（6G=violet、5G=sky、2.4G=emerald）。

## Lessons
- 802.11 管理帧 subtype：0=AssocReq 1=AssocResp 2=ReassocReq 3=ReassocResp 11=Authentication 12=Deauth 13=Disassoc——曾把 Auth 误写为 subtype 1 导致 TS2367 窄化冲突；外层分支条件必须覆盖实际判定的所有子类型值。
- Radiotap present flags 按 IEEE 802.11 位序逐 bit 解析，字段需按各自 align 对齐跳字节；channel 字段在 modern 抓包里常直接是频点（≥5000 视为 MHz 需换算信道）。
- 浏览器端 Blob 读取用 `arrayBuffer()` 而非 `array()`；构造 BlobPart 时 `Uint8Array<ArrayBufferLike>` 不能直接赋值，需先拷贝为 ArrayBufferView。
- CCMP 解密校验链路：MIC 通过后才 cacheTemporalKey，帧内容变化（重新解密/换密钥）时必须清旧 decrypted 标记再重跑，否则 UI 出现陈旧明文。
