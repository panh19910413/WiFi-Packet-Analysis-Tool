# AGENTS.md

## Dependencies
- 除模板默认依赖（React/Vite/Tailwind/shadcn）外，无 WiFi/网络分析相关第三方库。pcap 解析、Radiotap 解码、802.11 帧解析、协议 dissect、WPA2 密码学（PBKDF2-SHA1/PRF-X/HMAC-MD5/CCMP）、ZIP 打包全部为 `src/lib/` 手写实现。

## Architecture
- `src/types/pcap.ts` — 共享契约：FrameStatus（31 类异常）、STATUS_GROUPS（radio/mgmt/transport/app 四层分组）、DissectInfo、PcapFrame 等。新增异常类型必须同时补 FRAME_STATUS_META 与 STATUS_GROUPS。
- `src/lib/pcap-parser.ts` — pcap/pcapng 二进制解析 + Radiotap 逐 bit 字段解析 + 802.11 帧头/管理帧 body 解析；导出 `getFrameBytes(source, f)` 按帧偏移回读原始字节、`channelToFreq(mhz)` 频点↔信道换算。
- `src/lib/dissect.ts` — Wireshark 风格协议树解码器：`dissectFrame()` / `ensureDissect(f, readBytes)`（懒解码并缓存到 `f.dissect`）。覆盖 LLC/SNAP、IPv4/IPv6/ARP/EAPOL、TCP/UDP/ICMP、DNS/DHCP/TLS(SNI)/HTTP/RADIUS/MQTT。
- `src/lib/diagnostics.ts` — 异常检测引擎（annotateTcp/NoResponse/Eapol/Amsdu/Signal 等），SEV/CONCLUSION 表须覆盖全部 FrameStatus；detectAnomalies 输出上限 600。
- `src/lib/analysis-store.tsx` — Context+useReducer 全局会话状态；解密管线：extractHandshakes → derivePmk/Ptk → verifyEapolMic → cacheTemporalKey → ccmpDecryptFrames。UI 懒解码用 `frameReader(state.source)`。
- `src/lib/key-store.ts` — WPA2 密钥持久化：localStorage（packetscope-keys / packetscope-keys-masked），KeyPanel 挂载时恢复并 dispatch ADD_KEY、dec.keys 变化时同步保存；支持掩码显示切换与一键清除。
- `src/lib/output-store.ts` — 结果输出统一出口 outputArtifact(blob,name,kind)：优先经 backup-store 写「结果输出目录」，失败回退 downloadBlob；全部分析产物导出点（BatchExportBar ZIP/CSV、ContextInspector 单点 pcap、demo pcap）必须走此出口，禁止散调 downloadBlob。
- `src/lib/backup-store.ts` — 结果输出目录持久化（用户定名「结果输出目录」，非「备份目录」）：File System Access API 目录句柄存 IndexedDB（packetscope-settings/kv），loadBackupDir 启动恢复、saveBackupZip 直写（同名自动加序号，权限被拒清配置回退下载）；BackupSettings 常驻顶栏（routes/index.tsx），任意视图可达。
- `src/lib/report-export.ts` — buildAnomalyCsv：异常点清单 → UTF-8 BOM CSV（Excel 友好），随当前协议层筛选范围导出。
- `src/lib/decrypted-export.ts` — buildDecryptedPcap：已解密帧按 TK 缓存重解明文 MSDU，剥 CCMP 头、LLC/SNAP 转 Ethernet II（linktype=1）导出小 pcap；依赖 ccmp-run.getCachedTk（cacheTemporalKey 后有效，会话失效需重新应用密钥）。
- 三视图工作台（`src/routes/index.tsx`）：异常事件 / AP 资源利用率 / 解密明文；ContextInspector 展示结论卡+协议树+上下文帧窗口；BatchExportBar 按 STATUS_GROUPS 四层过滤后批量导出小 pcap ZIP。DropZone 不再提供「打开大文件」独立按钮——超过 STREAM_THRESHOLD 的文件在拖入/选择时自动改走 parseFileStreaming 流式链路。
- URL 参数 `?autoDemo=1` 自动载入演示抓包，`?demo=<场景id>` 自动载入测试数据库指定场景，仅供截图验收使用。
- `src/lib/demo-library.ts` — 典型异常 pcap 合成库（DEMO_SCENARIOS 共 13 场景：10 个 2.4G/5G + 3 个 6GHz WiFi 6E/7）；手工构造 Radiotap+802.11 字节流，linktype 0（无 radiotap）或 127（带 radiotap，6GHz 场景用）。
- 频段识别链路：`pcap-parser.ts` 导出 `freqToBand(mhz)`（2.4G/5G/6G 划分）与 `freqOfChannel(ch, f?)`（信道号→中心频点，6GHz 为 5950+5n）；PcapFrame.band 在解析时打标；`ap-utilization.ts` 按帧投票输出 AP 主导 band；ApUtilizationPanel 以徽标展示（6G=violet、5G=sky、2.4G=emerald）。
- 多 STA 场景的 AP 视角：`src/lib/ap-overview.ts` 的 `buildApOverview` 把 flows/anomalies/utilization 按 BSSID 归并成总览表；utilization 只用于补充已有 AP 的画像，**不得**因 utilization 单独建行——`analyzeApUtilization` 会把只发 Beacon 的 AP 也纳入，这类 AP 无数据流，单独成行会显示「0 STA 0 帧 占用 100%」的误导条目。`activeGroupId`（形如 `tg_<bssid 去冒号>`）是 AP 范围选择的唯一来源，FlowList / AnomalyTable / ApUtilizationPanel / StreamPatternPanel 均据此收敛。
- 三栏布局断点：`xl`（1280px）以下为 `grid-cols-1` 纵向堆叠，`main` 需 `overflow-y-auto`、grid 用 `min-h-full`（不能用 `h-full`），否则固定高度会把左栏下方的流列表裁掉；`xl` 及以上左栏 section 必须显式 `xl:h-full`——ResizablePane 内部的 `min-w-0 flex-1 overflow-hidden` 包裹层是块级 div 而非 flex 容器，写 `xl:flex-1` 不生效，section 只按内容收缩、流列表吃不到剩余高度；`FlowList` 外层再用 `xl:flex-1`。`ResizablePane` 的拖拽宽度只能经 CSS 变量并在 `xl` 生效（`w-full xl:w-[var(--pane-w)]`），直接 `style={{width}}` 会让窄屏单列布局只剩 300px 并留出右侧空白，拖拽手柄需 `hidden xl:block`。左栏各区块的常驻包裹 div 带 `border-b`，组件在空数据时返回 null（如 SourceFilesPanel 单文件会话）必须同步用条件渲染包裹层，否则留下一条悬空分割线。
- `src/lib/text-selection.ts` — 文本拖选与行选中的冲突消解：`hasTextSelection()`（`window.getSelection()` 非折叠且内容非空白）+ `onClickUnlessSelecting(fn)`。流卡片（FlowList）／异常行（AnomalyTable）／AP 行（ApOverviewPanel）／目标组行（TargetGroupPanel）凡是外层为 button 又内嵌 MAC 文本的，点击一律包这一层，否则拖选复制 MAC 松手时浏览器派发的 click 会切换当前选中项。
- `src/components/VirtualList.tsx` — 定高虚拟列表，`resetKey` prop 变化时把 `scrollTop` 归零（容器 DOM 节点复用，切视图/换筛选后不重置会停在旧位置甚至超出新列表总高度显示空白）。调用方须把自身筛选维度拼进 resetKey：FlowList 用 `activeGroupId|搜索词`，AnomalyTable 用 `activeGroupId|selectedFlowId|严重级|过滤源`。

## Lessons
- TS5+ BlobPart 不接受 `Uint8Array<ArrayBufferLike>`：向 new Blob([...]) 传入外部持有的 typed array 时需 `bytes.slice().buffer as ArrayBuffer` 拷贝；类内部字段声明用 `Uint8Array<ArrayBuffer>[]` 收窄。
- 批量导出已改为 ZipBuilder 流式追加（add/addSync + finalize），BatchExportBar 每 16 个异常点让出主线程并更新进度、支持取消；diagnostics.ts 的 ANOMALY_CAP 从 600 提至 5000（导出侧不再受 600 封顶限制）。
- EAPOL 合成与校验必须同口径：demo-synth eapolFrame() 的 key descriptor 从 SNAP+4 起写入、EAPOL 头占 SNAP..SNAP+3（绝对索引写，勿用游标 p 推断）；计算 MIC 前必须先 `fill(0, descStart+80, descStart+96)` 清零占位区再调 eapolMicFn，否则输入被 DEADBEEF 假数据污染导致两侧 MIC 不一致。analysis-store.findEapolOff 与 eapol-extract.findEapol 已统一返回 SNAP 起点 hdr+8（EtherType 在 d[hdr+6..7]，非 hdr+8..9），eapolBodyOf 内 blen 读 off+2..3、desc 从 off+4 起。
- decrypt.test 绕过 MIC 校验（直接 derivePmk/derivePtk 取 TK 解密），单测全绿不能证明合成侧 MIC 有效——浏览器端验收必须走 runKeys→verifyEapolMic 链路。
- 几十 GB 流式索引链路（src/lib/pcap-index.ts）：>512MB 走 File System Access 句柄 + 32MB 分块扫描，帧元数据常驻内存、payload 常驻磁盘；跨块半截帧必须 `carry = buf.subarray(p).slice()` 且 **pos 只推进到 p**（推进整块会丢 carry 重复计数——曾导致 3GB 样本只索引 245/3362 万帧）。pcapng 巨型块处理后用 `continue outer` 回主循环。store 侧 PARSE_DONE_STREAM → withDerivedStream（异步 extractHandshakesAsync → MERGE_HANDSHAKES，流式下重放 ADD_KEY 触发 runKeysStream）→ APPLY_KEYS_STREAM → DECRYPT_CONTINUE（ccmpDecryptFramesAsync 分片泵 + MERGE_DECRYPTED 回写）。消费点：ContextInspector 流式 useEffect 异步 dissect；导出统一走 buildContextPcap（内存切片或 readRawRange 连续区间 + buildSubPcapFromSegments(base)）。
- KeyPanel ?ssid=&pass= 自动应用口令与 demo 场景载入存在时序竞争：ADD_KEY 在 source 未就绪时只暂存（不跑 runKeys），由 PARSE_DONE→withDerived→runKeys 补跑；KeyPanel effect 需等 state.summary 就绪再 dispatch。
- 802.11 地址归属必须按 DS 位判定，且组播/广播地址绝不能当 STA 或 BSSID：`isGroupMac()`（首字节 LSB=1）识别 `FF:FF:FF:FF:FF:FF`、`01:00:5E:xx:xx:xx`（mDNS）、`33:33:xx:xx:xx:xx`。上行（toDS&&!fromDS）addr1=BSSID、addr2=SA(STA)、addr3=DA——AP 归属取 addr1，addr3 为组播时记入 `f.groupAddr`（旧代码用 addr3 当 apMac，ARP/mDNS 广播会造出伪 AP）；下行（!toDS&&fromDS）addr1=RA、addr2=TA(AP)、addr3=SA——RA 为组播时 STA 归属取 addr3，addr3 也是组播则无 STA（旧代码直接 `staMac=addr1`，导致 AP 下 STA 数虚高，实测 4 个 STA 显示 6 个）。Probe Request 的 addr3 常为广播，不能当 BSSID；BlockAck（type=1/subtype=9）addr1=RA、addr2=TA，方向是 dl 而非 unknown，否则 AP 发给 STA 的 BlockAck 会凭空造出以 STA MAC 为 BSSID 的伪 AP。
- 802.11 管理帧 subtype：0=AssocReq 1=AssocResp 2=ReassocReq 3=ReassocResp 11=Authentication 12=Deauth 13=Disassoc——曾把 Auth 误写为 subtype 1 导致 TS2367 窄化冲突；外层分支条件必须覆盖实际判定的所有子类型值。
- Radiotap present flags 按 IEEE 802.11 位序逐 bit 解析，字段需按各自 align 对齐跳字节；channel 字段在 modern 抓包里常直接是频点（≥5000 视为 MHz 需换算信道）。
- 浏览器端 Blob 读取用 `arrayBuffer()` 而非 `array()`；构造 BlobPart 时 `Uint8Array<ArrayBufferLike>` 不能直接赋值，需先拷贝为 ArrayBufferView。
- 在 `<button>` 内拖选文本，mouseup 时浏览器仍向该 button 派发一次 click（不是冒泡到父级的额外事件，而是浏览器合成），`onClick` 里读 `window.getSelection()` 才能分辨「复制」还是「选中行」；不要把行容器从 button 换成 div + role，键盘可达性会一起丢掉。AnomalyTable 的 scrollIntoView 定位还需在 `document.activeElement` 为 INPUT/TEXTAREA/contentEditable 时直接 return——否则 ↑↓ 逐条浏览时容器带着过滤输入框一起下移，输入框被顶出可视区。
- 会话级错误提示不能挂在「无会话」组件里：`parseError` 原先只在 DropZone（`!summary` 分支）渲染，已有会话时再拖入损坏文件完全静默、summary 未清空页面上什么都看不到。现在由顶栏下方的 `ParseErrorBanner`（components/ParseErrorBanner.tsx）常驻渲染，用新增的 `DISMISS_PARSE_ERROR` 动作手动关闭；`PARSE_START` 仍会自动清空。同理，筛选态失效的选中项必须主动清：AnomalyTable 的 list 受 AP/流/严重度/过滤表达式收敛，而 ContextInspector 是按全量 anomalies 查 `selectedAnomalyId` 的，AnomalyTable 需在选中项不在 list 时 dispatch `SELECT_ANOMALY null`，否则右栏会继续展示已不可见的陈旧异常点；StreamPatternPanel 的 `selId` 切 AP 后同样要清，否则高亮落在首条兜底、selId 却指向他 AP 的模式。
- CCMP 解密校验链路：MIC 通过后才 cacheTemporalKey，帧内容变化（重新解密/换密钥）时必须清旧 decrypted 标记再重跑，否则 UI 出现陈旧明文。
- GitHub 推送（scripts/push-to-github.sh）：凭据持久化在 `/home/user-files/.github/pat`（跨沙箱重建保留，chmod 600，绝不进 git/源码）；脚本按 GITHUB_TOKEN 环境变量→该文件→SSH 顺序探测，经 credential.helper 注入（远端 URL 与日志均不含 token），并强制 `http.version=HTTP/1.1`（沙箱默认 HTTP/2 会让 git push/ls-remote 挂起超时，EXIT=124）。无凭据时 GIT_TERMINAL_PROMPT=0 直接报错而非挂起。重建后重跑脚本即可免重输 token；全局 credential.helper 与 http.version 存于 /root/.gitconfig，重建会重置，脚本自带兜底不依赖它。
