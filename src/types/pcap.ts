// ============ pcap 分析工具共享类型契约 ============

/** 单帧解析结果 */
export interface PcapFrame {
  index: number;            // 全局帧序号（从1开始）
  offset: number;           // 在原始文件中的字节偏移（用于导出子pcap）
  capturedLen: number;      // 抓取长度
  originalLen: number;      // 实际线长
  tsMs: number;             // epoch 毫秒时间戳
  linktype: number;
  /** 802.11 字段 */
  subtype?: number;         // 802.11 frame subtype
  fcType?: number;          // 2=数据 0=管理
  dir?: 'ul' | 'dl' | 'ds' | 'unknown'; // uplink/downlink
  addr1?: string;           // RA/TA
  addr2?: string;           // TA/BSS
  addr3?: string;           // BSSID/DS
  addr4?: string;
  /** 多文件会话：该帧来自哪个源文件（单文件会话为 undefined） */
  sourceFileId?: string;
  staMac?: string;          // 数据帧归属 STA
  apMac?: string;           // 数据帧归属 AP
  /** 下行帧接收方为广播/组播时的地址（如 FF:FF:FF:FF:FF:FF、01:00:5E:xx:xx:xx），非 STA */
  groupAddr?: string;
  ssid?: string;            // Beacon 提取的 SSID
  hiddenSsid?: boolean;     // SSID IE 长度为 0：隐藏网络
  signalDbmHint?: number;   // radiotap dBM_AntSignal
  channel?: number;         // radiotap/dsss 推导信道
  band?: '2.4G' | '5G' | '6G'; // 工作频段（由中心频点推导）
  moreFrags?: boolean;      // M 标志：分片未结束 → 重传风险
  retry?: boolean;          // 802.11 retry 位
  order?: boolean;
  powerSave?: boolean;
  /** 高层信息 */
  ethertype?: number;
  ipProto?: number;         // 6=tcp 17=udp
  srcIP?: string;
  dstIP?: string;
  srcPort?: number;
  dstPort?: number;
  tcpFlags?: number;        // raw flags
  tlsVersion?: string;      // e.g. "TLS 1.2" / "TLS Alert"
  httpMethod?: string;
  dnsName?: string;
  icmpType?: number;
  serviceHint?: string;     // 可读服务名，如 "TCP · HTTPS"
  /** EAPOL / 加密状态 */
  eapol?: boolean;          // 是 EAPOL 帧
  eapolKeyMsg?: number;     // 4-way handshake 第几副（1-4，启发式）
  encrypted?: boolean;      // Protected Frames bit 置位
  keyId?: number;           // TKIP/CCMP key index
  /** 解密结果 */
  decrypted?: boolean;      // 已成功 CCMP 解密
  decSummary?: string;      // 解密后摘要，如 "ARP · who-has 192.168.1.1"
  decHex?: string;          // 解密后前 ~128 字节 hex dump
  decAscii?: string;        // 可打印 ASCII 预览
  /** 解密所用密钥来源：ptk=成对密钥（KeyID=0 单播），gtk=组密钥（组播/广播），tkip=TKIP 单播 */
  decKeySource?: 'ptk' | 'gtk' | 'tkip';
  decKeyId?: number;        // CCMP 头里的 Key ID
  amsduSubframes?: number;  // 明文为 A-MSDU 时拆出的子帧数
  /** 状态 */
  status: FrameStatus[];    // 异常标签
  /** 深度解码信息（由 dissect.ts 填充） */
  dissect?: DissectInfo;
  /** Radiotap 扩展字段 */
  rateKbps?: number;        // 空口速率 (kbps)
  chanWidthMHz?: number;    // radiotap 信道带宽 MHz（20/40/80/160），速率与空口时长折算用
  noiseDbm?: number;        // 噪声底
  ssiQuality?: number;      // 锁质量
  ssiLevel?: number;        // RSSI 原始值
  fcsError?: boolean;       // FCS 校验错误标记
  flags?: number;           // radiotap flags 位图
  preamble?: number;        // 前导码长度
  mcsKnown?: boolean;       // 携带 MCS 字段
  mcsIndex?: number;        // MCS 索引
  vht?: boolean;            // 携带 VHT 字段（11ac/11ax 5G/6G 常见）
  sgi?: boolean;            // 短保护间隔（短 GI）：速率折算需 ×1.11
  channelFreqMHz?: number;  // 中心频点 MHz
  /** 管理帧细节 */
  statusReason?: number;
  /** Authentication 帧算法号：0=Open 3=SAE(WPA3) 4=OWE */
  authAlgo?: number;
  /** RSN IE：PMF capable (MFPC) */
  pmfCapable?: boolean;
  /** RSN IE：PMF required (MFPC+MFMR，WPA3 强制管理帧保护) */
  pmfRequired?: boolean;
  probeReq?: boolean;       // Probe Request
  /** 管理帧定长字段（Beacon / Probe Response） */
  beaconIntervalTu?: number; // Beacon Interval，单位 TU(1024µs)
  /** TSF 低位：仅用于「时间基准异常」判定（远低于同场景其他 BSS），不做绝对时间使用 */
  tsfLo?: number;
  /** Sequence Control 序号 0-4095（序列号异常低的 BSS 是伪 AP 特征之一） */
  seq?: number;
  /** 安全体制（由 RSN/WPA IE + Capability Privacy 位推导） */
  security?: SecurityMode;
  /** RSN IE 的加密套件名称（按出现顺序，如 ['CCMP','TKIP']） */
  rsnCiphers?: string[];
  /** RSN IE 的 AKM 套件名称（如 ['PSK','SAE']） */
  rsnAkms?: string[];
  /** Capability Information 的 Privacy 位：置位表示启用过加密（WEP 只能靠它识别） */
  privacy?: boolean;
  /**
   * 该帧 IE / 长度字段与实际数据不符（匿名化抓包常见），已降级处理且未丢弃。
   * 与 truncated 的区别：truncated 是抓包本身被截断，malformed 是帧内结构自相矛盾。
   */
  malformed?: boolean;
  /** 802.11w：该管理帧受 PMF/BIP 保护（FC Protected 位置位），帧体为加密载荷 + MIC */
  pmfProtected?: boolean;
  actionCategory?: number;  // Action 帧类别（0=Spectrum Mgmt 1=QoS 3=BlockAck …）
  /** QoS Control（QoS Data 帧 subtype bit4 置位时存在，2 字节） */
  qosTid?: number;          // Traffic ID 0-15（音频实时流通常 TID 6）
  qosEosp?: boolean;        // End of Service Period
  qosAckPolicy?: number;    // 0=Normal Ack 1=No Ack 2=No Explicit Ack 3=Block Ack
  qosAmsdu?: boolean;       // A-MSDU Present
  qosTxopLimit?: number;    // TXOP Limit（单位 32µs，0 表示无限制）
  /** A-MPDU：Radiotap flags bit0（F_AGGREGATE）或帧 order 位标记 */
  ampdu?: boolean;
  /** RTP（UDP 载荷识别成功时填充） */
  rtpSsrc?: number;
  rtpSeq?: number;
  rtpTimestamp?: number;
  rtpPayloadType?: number;
  rtpMarker?: boolean;
}

/** 单帧协议树解码结果 */
export interface DissectInfo {
  /** 协议链，如 ["Radio","802.11 Management · Beacon","LLC/SNAP","IPv4","UDP","DNS"] */
  layers: string[];
  /** 逐字段明细（name/value 已格式化） */
  fields: Array<{ name: string; value: string }>;
}

export type FrameStatus =
  | 'sae-reject'
  | 'retransmit'   // 重传
  | 'dup-ack'      // 重复ACK
  | 'zero-window'  // 零窗口
  | 'rst'          // 连接重置
  | 'frag'         // IP分片
  | 'tls-alert'    // TLS告警
  | 'deauth'       // 802.11 Deauth
  | 'weak-signal'  // 信号弱
  | 'retry-bit'    // 802.11重传位
  | 'slow-resp'    // 响应慢
  | 'timeout'      // 超时
  | 'truncated'    // 截断帧
  // ===== 802.11 空口层 =====
  | 'assoc-fail'        // 关联/认证失败（status code ≠ 0）
  | 'ps-poll-timeout'   // 省电轮询异常
  | 'no-response'       // 请求无响应（ARP/DNS 超时）
  | 'amsdu-anomaly'     // A-MSDU 聚合帧结构异常
  | 'bad-fcs'           // Radiotap 标记 FCS 错误
  | 'unknown-mgmt'      // 未知管理帧子类型
  | 'eapol-retry'       // EAPOL 握手重传（认证不稳定）
  | 'gtk-rekey-fail'    // GTK 组播密钥更新异常
  | 'rogue-ap'          // 伪 AP / Evil Twin（本地管理位 BSSID、低 TSF/序列号、加密降级、同 SSID 多 OUI）
  | 'malformed'         // 帧内结构损坏（匿名化抓包的 length tag 不符），已降级未丢弃
  | 'co-channel-contention' // 邻区同信道/重叠信道抢占空口
  | 'medium-saturated'  // 介质饱和（本 AP + 可见邻区合计）
  | 'rtp-loss'          // RTP 音频流丢包
  | 'rtp-jitter'        // RTP 音频流抖动超阈
  | 'ampdu-disabled'    // 聚合关闭（小包高频发送，空口开销放大）
  // ===== TCP 传输层 =====
  | 'out-of-order'      // 乱序
  | 'fast-retransmit'   // 快重传（3+ dup-ack 后重传）
  | 'window-update-stall' // 窗口不增长
  | 'keepalive'         // TCP keepalive 探测
  | 'fin-wait'          // 四次挥手异常
  // ===== 应用层 =====
  | 'http-error'        // HTTP 4xx/5xx
  | 'dns-error'         // DNS NXDOMAIN/SERVFAIL
  | 'dhcp-nak'          // DHCP NAK/拒绝
  | 'tls-handshake-fail'// TLS 握手失败/版本协商降级
  | 'radius-reject'     // RADIUS Access-Reject
  | 'icmp-unreachable'; // ICMP 不可达/端口关闭

export const FRAME_STATUS_META: Record<FrameStatus, { label: string; color: string; bg: string }> = {
  'retransmit':  { label: 'TCP重传',   color: '#fbbf24', bg: 'rgba(251,191,36,.14)' },
  'dup-ack':     { label: '重复ACK',   color: '#fb923c', bg: 'rgba(251,146,60,.14)' },
  'zero-window': { label: '零窗口',     color: '#f87171', bg: 'rgba(248,113,113,.16)' },
  'rst':         { label: 'RST重置',   color: '#ef4444', bg: 'rgba(239,68,68,.18)' },
  'frag':        { label: 'IP分片',    color: '#a78bfa', bg: 'rgba(167,139,250,.14)' },
  'tls-alert':   { label: 'TLS告警',   color: '#f472b6', bg: 'rgba(244,114,182,.16)' },
  'deauth':      { label: 'Deauth',    color: '#ff5c5c', bg: 'rgba(255,92,92,.2)' },
  'sae-reject':  { label: 'SAE认证拒绝', color: '#f97316', bg: 'rgba(249,115,22,.16)' },
  'weak-signal': { label: '弱信号',     color: '#38bdf8', bg: 'rgba(56,189,248,.14)' },
  'retry-bit':   { label: '空口重传',   color: '#facc15', bg: 'rgba(250,204,21,.14)' },
  'slow-resp':   { label: '响应缓慢',   color: '#fdba74', bg: 'rgba(253,186,116,.14)' },
  'timeout':     { label: '流中断',     color: '#dc2626', bg: 'rgba(220,38,38,.2)' },
  'truncated':   { label: '截断帧',     color: '#cbd5e1', bg: 'rgba(203,213,225,.14)' },
  'assoc-fail':  { label: '关联失败',   color: '#fb7185', bg: 'rgba(251,113,133,.18)' },
  'ps-poll-timeout': { label: 'PS-Poll超时', color: '#38bdf8', bg: 'rgba(56,189,248,.14)' },
  'no-response': { label: '请求无响应', color: '#f97316', bg: 'rgba(249,115,22,.14)' },
  'amsdu-anomaly': { label: 'A-MSDU异常', color: '#a78bfa', bg: 'rgba(167,139,250,.14)' },
  'bad-fcs':     { label: 'FCS错误',    color: '#94a3b8', bg: 'rgba(148,163,184,.14)' },
  'unknown-mgmt': { label: '未知管理帧', color: '#94a3b8', bg: 'rgba(148,163,184,.14)' },
  'eapol-retry': { label: '握手重传',   color: '#facc15', bg: 'rgba(250,204,21,.14)' },
  'gtk-rekey-fail': { label: 'GTK更新异常', color: '#f472b6', bg: 'rgba(244,114,182,.16)' },
  // 同层色必须互不相同（status-layer.test.ts 断言）：e879f9 / b0b7c3 在 mgmt 层未被占用
  'rogue-ap':    { label: '伪AP/仿冒', color: '#e879f9', bg: 'rgba(232,121,249,.16)' },
  'malformed':   { label: '帧结构损坏', color: '#b0b7c3', bg: 'rgba(176,183,195,.14)' },
  'co-channel-contention': { label: '邻区抢占', color: '#fb923c', bg: 'rgba(251,146,60,.16)' },
  'medium-saturated': { label: '介质饱和', color: '#ef4444', bg: 'rgba(239,68,68,.18)' },
  'rtp-loss':    { label: 'RTP丢包',   color: '#ef4444', bg: 'rgba(239,68,68,.16)' },
  'rtp-jitter':  { label: 'RTP抖动',   color: '#fbbf24', bg: 'rgba(251,191,36,.14)' },
  'ampdu-disabled': { label: '聚合关闭', color: '#a78bfa', bg: 'rgba(167,139,250,.14)' },
  'out-of-order': { label: '乱序',      color: '#fcd34d', bg: 'rgba(252,211,77,.14)' },
  'fast-retransmit': { label: '快重传', color: '#fca5a5', bg: 'rgba(252,165,165,.16)' },
  'window-update-stall': { label: '窗口停滞', color: '#d97706', bg: 'rgba(217,119,6,.18)' },
  'keepalive':   { label: 'Keepalive',  color: '#38bdf8', bg: 'rgba(56,189,248,.14)' },
  'fin-wait':    { label: '挥手异常',   color: '#c4b5fd', bg: 'rgba(196,181,253,.14)' },
  'http-error':  { label: 'HTTP错误',   color: '#f87171', bg: 'rgba(248,113,113,.16)' },
  'dns-error':   { label: 'DNS解析失败', color: '#fb923c', bg: 'rgba(251,146,60,.14)' },
  'dhcp-nak':    { label: 'DHCP拒绝',   color: '#ff5c5c', bg: 'rgba(255,92,92,.2)' },
  'tls-handshake-fail': { label: 'TLS握手失败', color: '#e879f9', bg: 'rgba(232,121,249,.16)' },
  'radius-reject': { label: 'RADIUS拒绝', color: '#f97316', bg: 'rgba(249,115,22,.16)' },
  'icmp-unreachable': { label: 'ICMP不可达', color: '#f59e0b', bg: 'rgba(245,158,11,.16)' },
};

/** 状态标签分组（供 UI 过滤） */
export const STATUS_GROUPS: Record<'radio' | 'mgmt' | 'transport' | 'app', FrameStatus[]> = {
  radio: ['weak-signal', 'retry-bit', 'bad-fcs', 'truncated', 'co-channel-contention', 'medium-saturated', 'ampdu-disabled'],
  mgmt: ['deauth', 'sae-reject', 'assoc-fail', 'eapol-retry', 'gtk-rekey-fail', 'ps-poll-timeout', 'unknown-mgmt', 'rogue-ap', 'malformed'],
  transport: ['retransmit', 'dup-ack', 'fast-retransmit', 'out-of-order', 'zero-window', 'window-update-stall', 'rst', 'fin-wait', 'keepalive', 'frag', 'slow-resp', 'timeout', 'no-response', 'icmp-unreachable'],
  app: ['tls-alert', 'tls-handshake-fail', 'http-error', 'dns-error', 'dhcp-nak', 'radius-reject', 'amsdu-anomaly', 'rtp-loss', 'rtp-jitter'],
};

/**
 * 协议层视觉标识：37 类异常只有一条色阶（红/橙/黄/紫/粉/灰），
 * 「TCP重传 #fbbf24」「空口重传 #facc15」「响应缓慢 #fb923c」「重复ACK #fb923c」同屏出现时
 * 光看颜色和文字分不清属于哪一层。这里给每层一个独立几何形状 + 浅色，做成第二条编码通道，
 * 不改动类型本身的配色语义（颜色仍表示类型，形状表示层）。
 */
export type StatusLayer = keyof typeof STATUS_GROUPS;

export const STATUS_LAYER_META: Record<StatusLayer, { label: string; glyph: string; glyphColor: string }> = {
  radio: { label: '空口层', glyph: '◉', glyphColor: '#7dd3fc' },
  mgmt: { label: '管理/认证', glyph: '◆', glyphColor: '#c4b5fd' },
  transport: { label: '传输层', glyph: '■', glyphColor: '#6ee7b7' },
  app: { label: '应用层', glyph: '▲', glyphColor: '#fda4af' },
};

/**
 * 状态 → 所属层。由 STATUS_GROUPS 反查生成，不再维护第二份映射
 * （BatchExportBar 里曾自己拼过一份 GROUPS_OF，两份真相一旦漂移就会分组错乱）。
 */
export const STATUS_LAYER_OF: Record<FrameStatus, StatusLayer> = (() => {
  const m = {} as Record<FrameStatus, StatusLayer>;
  (Object.keys(STATUS_GROUPS) as StatusLayer[]).forEach((g) => STATUS_GROUPS[g].forEach((s) => (m[s] = g)));
  return m;
})();

/** 取状态所属层；未登记的状态按传输层兜底，保证徽标永远有形状可渲染 */
export function statusLayer(s: FrameStatus | string): StatusLayer {
  return STATUS_LAYER_OF[s as FrameStatus] ?? 'transport';
}


/** STA-AP 聚合流 */
export interface StaApFlow {
  id: string;
  staMac: string;
  apMac: string;
  ssid?: string;
  frames: number[];         // 帧 index 列表（升序）
  upFrames: number;
  downFrames: number;
  bytesUp: number;
  bytesDown: number;
  firstTs: number;
  lastTs: number;
  durationMs: number;
  retransmits: number;
  anomalyCount: number;
  healthScore: number;      // 0-100
  dominantService?: string;
  signalAvgDbm?: number;    // 由 radiotap 估算的平均信号
  decryptedFrames?: number; // 成功解密的帧数
}

/** 异常点（可点击展开上下文） */
export interface AnomalyPoint {
  id: string;
  flowId: string;
  frameIndex: number;       // 主问题帧
  type: FrameStatus;
  severity: 'critical' | 'warning' | 'info';
  title: string;
  conclusion: string;       // 问题原因/结论
  evidence: string;         // 映射证据描述
  contextStart: number;     // 上下文窗口起始帧 index
  contextEnd: number;       // 上下文窗口结束帧 index
  tsMs: number;
  /**
   * 结论可信度。排障现场要把结论讲给同事听，必须先说清「这条有多硬」：
   * high = 有量化证据（流级/AP 级计数直接支撑，如丢包率 4.2%、邻区占窗 18%）
   * medium = 单帧字段命中，且同流上下文有旁证帧
   * low = 仅单帧字段命中、窗口内无旁证，必须人工复核后才能写进结论
   */
  confidence?: 'high' | 'medium' | 'low';
  /** 判定实际依据的帧序号（中心帧在前，最多 6 个）：结论要能逐帧回溯，而不是只有一句文字 */
  evidenceFrames?: number[];
  /** 该类结论的已知误报风险（取自 protocol-basis 的 FALSE_POSITIVE_RISK） */
  riskNote?: string;
}

// ==================== P0：目标组 / 周期流 / 事件 / 校验 契约 ====================

/** 目标组定位：SSID → BSSID → STA 清单，含候选打分与握手匹配摘要 */
export interface TargetGroup {
  id: string;
  ssid?: string;
  bssid: string;
  /** 该 BSSID 下观测到的 STA（按帧数降序） */
  stas: Array<{ mac: string; frames: number; upFrames: number; downFrames: number }>;
  /** 候选置信度 0-100（帧量、双向性、握手完整度综合） */
  score: number;
  /** 判定依据（人类可读） */
  reasons: string[];
  /** 握手匹配摘要：该组内完整/不完整握手数 */
  handshake: { total: number; complete: number; pmkid?: string };
  /** 模式判定：A=可解密（有完整握手或已装密钥），B=仅观测（无密钥） */
  mode: 'A' | 'B';
  /** 是否由用户人工指定（人工兜底优先于自动打分） */
  manual?: boolean;
}

/** 周期流识别结果（模式 A：udp.stream；模式 B：STA×方向节奏签名） */
export interface StreamPattern {
  id: string;
  flowId: string;
  /** A = 应用层周期流（UDP 端口对稳定）；B = 空口节奏签名（无应用层可见性） */
  mode: 'A' | 'B';
  /** 识别依据：udp.stream / cadence / frame-length-signature */
  detector: 'udp.stream' | 'cadence' | 'frame-length-signature';
  /** 周期估计（ms） */
  periodMs: number;
  /** 周期抖动（ms，标准差） */
  jitterMs: number;
  /** 置信分层：high ≥0.8 / medium ≥0.5 / low <0.5 */
  confidence: 'high' | 'medium' | 'low';
  confidenceScore: number;
  /** 参与识别的帧数 */
  samples: number;
  /** 双向探测：是否上下行都观测到节奏 */
  bidirectional: boolean;
  /** 端点描述，如 "192.168.1.50:51234 → 10.0.0.5:5000/udp" */
  endpoint?: string;
}

/** Δt 指标与分级（RFC 3550 J + 30/60ms 双口径） */
export interface DeltaMetrics {
  /** 样本数 */
  samples: number;
  /** 平均 Δt（ms） */
  meanMs: number;
  /** Δt 偏差 d = |Δt - 期望周期| 的均值（ms） */
  meanDeviationMs: number;
  /** RFC 3550 抖动 J（ms） */
  jitterMs: number;
  /** 30ms 口径超阈帧数 */
  over30: number;
  /** 60ms 口径超阈帧数 */
  over60: number;
  /** 疑似套包（30ms 口径命中但未达 60ms） */
  suspected: number;
  /** 确认套包（60ms 口径命中） */
  confirmed: number;
  /** 被剔除的 retry/重复帧数 */
  excluded: number;
}

// ==================== 事件级抢占叙事契约（实现见 lib/contention-narrative.ts） ====================
// 与 AP 级 `contention-anomaly` 的分工：那边回答「这个 BSS 长期被谁分走空口」，
// 这里回答「这一次卡顿是谁抢的、我这条流从哪一帧开始重传、它什么时候松手、谁接上」。
// 所有字段都只能来自事件窗口内真实采到的帧；取不到就留空，界面显示「未发现」。

/** 抢占来源：他方 BSS（外部干扰）或同 BSS 其他 STA（内部争抢） */
export interface ContentionParty {
  kind: 'peer-bss' | 'same-bss-other-sta';
  mac: string;
  ssid?: string;
  channel?: number;
  band?: '2.4G' | '5G' | '6G';
}

/**
 * 释放判定依据：
 * target-resumed = 段后静默期内目标流恢复成功发送，或本次重传被 ACK/BlockAck 确认（最强证据）
 * busy-ended = 该方确已停发且段后静默超过其自身发包节奏，但窗口内目标流没有成功帧
 * still-active = 观测窗口结束时该方仍在发送，本次未观察到释放（只记最后观测帧）
 * unverified = 样本不足以判定
 */
export type ContentionReleaseEvidence = 'target-resumed' | 'busy-ended' | 'still-active' | 'unverified';

export interface ContentionRelease {
  /** 释放时刻（epoch ms）；未确认释放时是最后观测帧的时刻，不是释放时刻 */
  atMs: number;
  /** 释放判定的锚点帧号；未确认释放时是最后观测帧号 */
  frameIndex: number;
  evidence: ContentionReleaseEvidence;
  /**
   * 是否真的观察到释放。
   * 只有 target-resumed / busy-ended 为 true；
   * still-active / unverified 为 false，界面必须显示「未观察到释放」而不是给一个释放时刻。
   */
  confirmsRelease: boolean;
}

/** 一段连续抢占：谁、起止帧与时刻、累计空口占用 */
export interface ContentionSegment {
  id: string;
  party: ContentionParty;
  startMs: number;
  endMs: number;
  firstFrame: number;
  lastFrame: number;
  frames: number;
  /** 该段累计空口时长（µs，按 frameAirtimeUs 折算） */
  airtimeUs: number;
  release: ContentionRelease;
}

/** 接力交接：A 释放后 B 立刻接上 */
export interface ContentionHandoff {
  fromSegmentId: string;
  fromMac: string;
  toMac: string;
  atMs: number;
  gapMs: number;
}

/** 目标流的重传起点（含首传回溯与重传成功证据，缺 seq 时只给帧号并注明原因） */
export interface ContentionRetransmit {
  frameIndex: number;
  tsMs: number;
  seq?: number;
  firstAttemptFrame?: number;
  waitedMs?: number;
  note?: string;
  /** 同 seq 连续重发了几次（含首次重传本身）；缺 seq 时为 1 */
  retryCount?: number;
  /** 重传链尾帧号（最后一次重发） */
  lastRetryFrame?: number;
  /** 能证明重传送达的确认帧 */
  successFrame?: number;
  successMs?: number;
  /** ack = 802.11 ACK 控制帧；blockack = BlockAck；next-seq = 同流随后出现下一序列号 */
  successKind?: 'ack' | 'blockack' | 'next-seq' | 'resumed';
  /** 取不到确认时写明原因，界面原样展示 */
  successNote?: string;
}

export interface ContentionNarrative {
  segments: ContentionSegment[];
  handoffs: ContentionHandoff[];
  preemptor?: { segmentId: string; party: ContentionParty; frames: number; airtimeUs: number; sharePct: number };
  retransmit?: ContentionRetransmit;
  release?: ContentionRelease;
  handoff?: ContentionHandoff;
  window: { startMs: number; endMs: number };
  scannedFrames: number;
  targetChannel?: number;
  /** 数据缺口与已排除项（跨信道帧、扫描截断…），界面必须原样展示 */
  gaps: string[];
}

/** 事件状态机：由异常点/套包证据聚合而成，带生命周期 */
export interface StreamEvent {
  id: string;
  flowId: string;
  /** 事件类型（取主导异常类型） */
  type: FrameStatus;
  severity: 'critical' | 'warning' | 'info';
  /** 生命周期状态 */
  state: 'open' | 'closed' | 'merged' | 'escalated' | 'orphan';
  /** 开始/结束时间（epoch ms） */
  startMs: number;
  endMs: number;
  /** 持续时长（ms） */
  durationMs: number;
  /** 事件内异常点 id 列表 */
  anomalyIds: string[];
  /** 事件内帧 index 范围 */
  frameStart: number;
  frameEnd: number;
  /** 峰值指标（如最大 Δt / 最大抖动） */
  peakMs: number;
  /** 峰值发生时刻 */
  peakAtMs: number;
  /** 合并来源事件 id（state=merged 时） */
  mergedFrom?: string[];
  /** 升级来源事件 id（state=escalated 时） */
  escalatedFrom?: string;
  // ===== 归属（由 event-attribution 在异常点标注后补齐，排障要能直接读出「谁的故障」） =====
  apMac?: string;
  staMac?: string;
  ssid?: string;
  /** 该 BSS 的 SSID IE 为空/全 NUL：隐藏网络，UI 显示「隐藏 SSID」而不是「未知 SSID」 */
  hiddenSsid?: boolean;
  channel?: number;
  band?: '2.4G' | '5G' | '6G';
  /** 归因：受谁影响/为什么发生；取不到证据时为 undefined，UI 统一显示「未发现」 */
  attribution?: string;
  /** 受影响范围 */
  impact?: string;
  /** 逐条可核对证据 */
  evidence?: string[];
  /** 峰值单位（ms / dBm / 帧/秒 / 点/秒 / % / 个） */
  peakUnit?: string;
  /** 峰值指标名（最大到达间隔 / 最低 RSSI / 重传速率 …），禁止再用持续时间冒充峰值 */
  peakLabel?: string;
  /** 结论摘要（含归属与归因的一句话） */
  summary: string;
  /** 事件级抢占叙事：谁抢、谁重传、何时释放、谁接力（见 lib/contention-narrative.ts） */
  contention?: ContentionNarrative;
}

/** verify 五项门禁结果 */
export interface VerifyReport {
  /** 1. 覆盖完整性：解析帧 / 总帧 */
  coverage: { parsed: number; total: number; skipped: number; ok: boolean };
  /** 2. 事件一致性：事件帧范围是否落在已解析帧内 */
  events: { total: number; consistent: number; ok: boolean };
  /** 3. 切片可读性：导出切片能否回读为合法 pcap */
  slices: { total: number; readable: number; ok: boolean };
  /** 4. 清单完整性：sha256 清单条目数是否与产物数一致 */
  manifest: { entries: number; expected: number; ok: boolean };
  /** 5. 报告完整性：CSV/JSON 是否含必需列/字段 */
  reports: { checked: number; ok: boolean };
  /** 总体是否通过 */
  pass: boolean;
  /** 未通过项说明 */
  failures: string[];
}

export interface AnalysisSummary {
  fileName: string;
  fileSize: number;
  linktype: number;
  captureStart: number;
  captureEnd: number;
  totalFrames: number;
  parsedFrames: number;
  frames: PcapFrame[];      // 检测标注后的帧（含 status/dissect）
  flows: StaApFlow[];
  anomalies: AnomalyPoint[];
  /** 抽样前的异常点真实总数（未抽样时等于 anomalies.length）；超过上限时 anomalies 是按时间桶抽样后的结果 */
  anomalyTotal?: number;
  /** anomalies 是否为按时间桶抽样后的结果（界面必须明示，不能把抽样当全量） */
  anomalySampled?: boolean;
  warnings: string[];
  /** 逐帧容错：处理失败被跳过的统计单元数 */
  skippedFrames?: number;
  /** 解析错误按消息聚合（Top10） */
  parseErrors?: Array<{ message: string; count: number }>;
  /** 多文件会话：参与拼接的源文件清单（按时间线顺序） */
  sources?: PcapSourceInfo[];
}

/** 多文件会话中的单个源文件描述 */
export interface PcapSourceInfo {
  id: string;
  name: string;
  size: number;
  linktype: number;
  /** 该文件首帧/末帧时间戳（epoch ms） */
  startMs: number;
  endMs: number;
  frames: number;
  /** 该文件在全局时间线中的帧序号区间（含端点） */
  firstIndex: number;
  lastIndex: number;
  /** 解析告警（如帧数超预算被截断） */
  warnings: string[];
}

/** 上下文窗口导出任务状态 */
export type ExportState = 'idle' | 'pending' | 'done' | 'error';

// ==================== WPA2 解密相关契约 ====================

/** 一次 EAPOL 四次握手的完整记录 */
export interface HandshakeRecord {
  id: string;
  apMac: string;
  staMac: string;
  msg1Frame?: number;   // ANonce 所在帧
  msg2Frame?: number;   // SNonce + MIC 所在帧
  msg3Frame?: number;   // GTK+IGTK 所在帧
  msg4Frame?: number;
  anonce?: string;      // hex
  snonce?: string;      // hex
  mic?: string;         // hex（msg2 携带）
  keyData?: string;     // msg3 的 Key Data（含加密 GTK）
  /** msg3 的 Key Information：bit12(0x1000) 表示 Key Data 已用 KEK 封装，解 GTK 前需先 unwrap */
  msg3KeyInfo?: number;
  /**
   * Key Descriptor Version（Key Information 低 3 位）：2=CCMP/AES-128，1=TKIP，3=AES-256。
   * 解密必须先按它选算法——拿 CCMP 的 CTR/CBC-MAC 去解 TKIP 帧只会得到一堆 MIC 不符的垃圾。
   */
  keyVersion?: number;
  pmkid?: string;       // 由 msg1+msg2 计算的 PMKID（hex），可用于离线口令校验
  complete: boolean;    // 是否抓到完整握手
}

/** 无线加密体制（BSS 扫描视图与伪 AP 判定的共享口径） */
export type SecurityMode = 'open' | 'wep' | 'wpa' | 'wpa2' | 'wpa2-wpa3' | 'wpa3' | 'owe' | 'unknown';

/** 一个 BSS（按 BSSID 聚合的管理帧画像） */
export interface BssEntry {
  bssid: string;
  ssid?: string;
  /** SSID IE 长度为 0 或全 NUL：隐藏网络 */
  hiddenSsid: boolean;
  channel?: number;
  band?: '2.4G' | '5G' | '6G';
  freqMHz?: number;
  /** Beacon Interval（TU，1TU=1024µs）；无信标帧时为 undefined */
  beaconIntervalTu?: number;
  security: SecurityMode;
  ciphers: string[];
  akms: string[];
  pmfCapable: boolean;
  pmfRequired: boolean;
  /** 本 BSS 的 BSSID 是否为本地管理地址（第一字节 bit1），伪 AP 强特征 */
  localAdminBssid: boolean;
  firstMs: number;
  lastMs: number;
  /** 该 BSS 广播/响应次数 */
  beacons: number;
  probeResponses: number;
  /** 被该 BSS 应答过的 STA 数（去重） */
  clients: number;
  frames: number;
  rssiAvg?: number;
  rssiMin?: number;
  rssiMax?: number;
  /** 序列号倒退次数（正常 AP 单调递增，模 4096） */
  seqRegressions: number;
  /** TSF 倒退次数（正常硬件计时器只增不减） */
  tsfRegressions: number;
  /** 伪 AP 置信分 0-100 */
  rogueScore: number;
  /** 伪 AP 判定依据（人类可读，逐条可核对） */
  rogueReasons: string[];
}

/** 同一 STA 在两个 BSSID 之间的切换（漫游轨迹的一段） */
export interface RoamingHop {
  staMac: string;
  fromBssid: string;
  toBssid: string;
  fromSsid?: string;
  toSsid?: string;
  /** 在目标 BSS 首次出现的时间 */
  atMs: number;
  /** 两个 BSS 之间的静默间隔 */
  gapMs: number;
}

/** 设备画像：把 BSSID 与 STA 地址统一去重后的「真实设备」清单 */
export interface DeviceEntry {
  mac: string;
  kind: 'ap' | 'sta';
  /** 随机化 MAC（本地管理位置位，且不是 AP） */
  randomized: boolean;
  frames: number;
  ssids: string[];
  bssids: string[];
  firstMs: number;
  lastMs: number;
}

/** BSS 扫描结果（由 src/lib/bss-scan.ts 的 analyzeBss(frames) 产出；UI 用 BssScanPanel） */
export interface BssScanResult {
  bss: BssEntry[];
  devices: DeviceEntry[];
  roamings: RoamingHop[];
  /** 去重后的设备总数（AP + STA） */
  uniqueDevices: number;
  uniqueStations: number;
  randomizedStations: number;
  hiddenBss: number;
  /** rogueScore ≥ 阈值的 BSS */
  rogueAlerts: BssEntry[];
  /** 只有管理帧、没有任何 STA↔AP 数据流时为 true：UI 用它解释「为什么流列表是空的」 */
  mgmtOnly: boolean;
}

/** 用户提供的密钥来源 */
export interface KeyInput {
  kind: 'passphrase' | 'pmk';
  ssid?: string;        // passphrase 时必填
  value: string;        // passphrase 明文 或 32字节 PMK hex
}

/** 解密会话状态 */
export interface DecryptionState {
  handshakes: HandshakeRecord[];
  keys: KeyInput[];
  /** staMac|apMac → 已安装 PTK/GTK 说明 */
  installed: Array<{ staMac: string; apMac: string; via: 'passphrase' | 'pmk'; micOk: boolean }>;
  decryptedCount: number;
  encryptedTotal: number;
  lastError?: string;
}

// ==================== AP 资源利用率契约 ====================

export interface ApUtilization {
  apMac: string;
  ssid?: string;
  channel?: number;
  /** AP 主导工作频段（由中心频点推导） */
  band?: '2.4G' | '5G' | '6G';
  /** RSN IE：该 AP 广播 PMF required（WPA3 强制管理帧保护） */
  pmfRequired?: boolean;
  /** RSN IE：该 AP 广播 PMF capable（管理帧保护可选） */
  pmfCapable?: boolean;
  /** 空口占用率估算 %：所有帧 airtime 之和 / 捕获时长 */
  airtimeUtilPct: number;
  /** 重试占比 %：retry 位置位帧 / 总帧 */
  retryPct: number;
  /** 每 STA 空口公平性指数（Jain's fairness over 空口时间，不是帧数） */
  fairnessIndex: number;
  /** 公平性计算依据：每 STA 空口时间分配（按 airtime 降序，最多 12 条） */
  fairnessBasis?: Array<{
    staMac: string;
    frames: number;
    /** 该 STA 数据帧累计空口时间（ms） */
    airtimeMs: number;
    /** 占该 AP 全部空口时间的比例 % */
    sharePct: number;
    /** 单帧平均空口占用（µs）：谁在用低速率小包吃掉空口 */
    avgFrameUs: number;
    /** 该 STA 重传帧占比 % */
    retryPct: number;
  }>;
  /** 公平性计算依据：参与计算的 STA 总数（Jain 公式中的 n） */
  fairnessStaCount?: number;
  /** 公平性计算依据：空口时间总和 Σxi（ms） */
  fairnessBasisSum?: number;
  /** 公平性计算依据：空口时间平方和 Σxi² */
  fairnessBasisSqSum?: number;
  /**
   * 空口时间预算四分解：各项为占该 AP 总空口时间的比例 %。
   * 有效数据 / 重传 / 管理帧 / 控制帧，加空闲后合计 100%；
   * 「满 airtime 被什么吃掉」看这里，而不是只看单一利用率数字。
   */
  airtimeBudget?: {
    dataPct: number;
    retryPct: number;
    mgmtPct: number;
    ctrlPct: number;
    idlePct: number;
    /** 统计窗口长度（ms）：窗口越短，利用率越容易被单帧放大 */
    windowMs: number;
  };
  /** 关联 STA 数 */
  assocStas: number;
  /** 管理帧开销占比 %（Beacon/Probe/Deauth 等） */
  mgmtOverheadPct: number;
  /** 吞吐 kbps */
  throughputKbps: number;
  /** 干扰源：同信道其他 BSSID 数量 */
  coChannelBssids: number;
  /**
   * 邻区竞争明细：与本 AP 占频区间重叠的其他 BSS（同信道 / 邻信道 / 宽信道覆盖），
   * 按可见空口时间降序，最多 8 条。
   * 口径说明：只能统计「这张网卡抓到的」邻区帧，是真实干扰的下界，不是完整干扰源清单。
   */
  neighbors?: Array<{
    bssid: string;
    ssid?: string;
    channel?: number;
    /** 与本 AP 占频区间的重叠比例 %（100 = 完全重叠） */
    overlapPct: number;
    /** co-channel=同信道；adjacent=相邻或部分重叠（含 40/80MHz 宽信道覆盖） */
    kind: 'co-channel' | 'adjacent';
    /** 该邻区在统计窗口内的累计空口时间（ms） */
    airtimeMs: number;
    frames: number;
    /** 占本 AP 统计窗口的比例 %：与自身利用率可直接相加对比 */
    sharePct: number;
    /** 该邻区平均信号强度（dBm）：越强说明物理位置越近、实际扣减越狠 */
    signalDbm?: number;
  }>;
  /** 邻区可见空口占用 / 本 AP 统计窗口 %：本 AP 之外被别的 BSS 抢走的介质时间 */
  interferencePct?: number;
  /** 介质竞争份额 %：本 AP 空口时间 /（本 AP + 可见邻区空口时间） */
  selfSharePct?: number;
  /** 综合评级 */
  grade: 'excellent' | 'good' | 'busy' | 'congested';
  /** 时序采样：用于迷你趋势图，[t, util%] */
  timeline: Array<[number, number]>;
  /**
   * 跨信道分段的占用率明细：同一 BSS 在不同信道上分别统计，
   * 首个（utilPct 最高）即标题位所用值。跳变抓包（信道扫描、多信道轮询）只有这一层能看出真实压力。
   */
  channelSegments?: Array<{
    channel: number;
    frames: number;
    /** 该信道累计空口时间（ms） */
    airtimeMs: number;
    /** 该信道的观测窗口（ms，未做 1s 兜底，便于用户判断采样是否够） */
    windowMs: number;
    utilPct: number;
  }>;
  /** 统计窗口是否达到 1s 下限；false 表示该 AP 的占用率属于短窗口估值，不能当拥塞证据 */
  windowReliable?: boolean;
}
