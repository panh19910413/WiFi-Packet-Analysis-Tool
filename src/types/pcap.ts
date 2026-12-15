// ============ pcap 分析工具共享类型契约 ============

/** 链路层类型（pcap global header linktype） */
export type LinkType = 0 | 1 | 105 | 127 | 147 | number;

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
  staMac?: string;          // 数据帧归属 STA
  apMac?: string;           // 数据帧归属 AP
  ssid?: string;            // Beacon 提取的 SSID
  signalDbmHint?: number;   // radiotap dBM_AntSignal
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
  /** 状态 */
  status: FrameStatus[];    // 异常标签
}

export type FrameStatus =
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
  | 'truncated';   // 截断帧

export const FRAME_STATUS_META: Record<FrameStatus, { label: string; color: string; bg: string }> = {
  'retransmit':  { label: 'TCP重传',   color: '#fbbf24', bg: 'rgba(251,191,36,.14)' },
  'dup-ack':     { label: '重复ACK',   color: '#fb923c', bg: 'rgba(251,146,60,.14)' },
  'zero-window': { label: '零窗口',     color: '#f87171', bg: 'rgba(248,113,113,.16)' },
  'rst':         { label: 'RST重置',   color: '#ef4444', bg: 'rgba(239,68,68,.18)' },
  'frag':        { label: 'IP分片',    color: '#a78bfa', bg: 'rgba(167,139,250,.14)' },
  'tls-alert':   { label: 'TLS告警',   color: '#f472b6', bg: 'rgba(244,114,182,.16)' },
  'deauth':      { label: 'Deauth',    color: '#ff5c5c', bg: 'rgba(255,92,92,.2)' },
  'weak-signal': { label: '弱信号',     color: '#38bdf8', bg: 'rgba(56,189,248,.14)' },
  'retry-bit':   { label: '空口重传',   color: '#facc15', bg: 'rgba(250,204,21,.14)' },
  'slow-resp':   { label: '响应缓慢',   color: '#fb923c', bg: 'rgba(251,146,60,.14)' },
  'timeout':     { label: '流中断',     color: '#ef4444', bg: 'rgba(239,68,68,.18)' },
  'truncated':   { label: '截断帧',     color: '#94a3b8', bg: 'rgba(148,163,184,.14)' },
};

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
}

export interface AnalysisSummary {
  fileName: string;
  fileSize: number;
  linktype: number;
  captureStart: number;
  captureEnd: number;
  totalFrames: number;
  parsedFrames: number;
  flows: StaApFlow[];
  anomalies: AnomalyPoint[];
  warnings: string[];
}

/** 上下文窗口导出任务状态 */
export type ExportState = 'idle' | 'pending' | 'done' | 'error';
