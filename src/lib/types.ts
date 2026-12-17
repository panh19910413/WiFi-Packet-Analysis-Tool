/**
 * 共享类型契约（Workbench）—— 所有模块与 UI 组件统一从此处 import，不得各自定义。
 *
 * 模块导出签名（实现必须严格匹配，供 store 调用）：
 *  - src/lib/pcap/parser.ts        export async function parseCapture(buffer: ArrayBuffer, fileName: string): Promise<ParseResult>
 *  - src/lib/demo.ts               export async function buildDemoParseResult(): Promise<ParseResult>
 *  - src/lib/analysis/streams.ts   export function buildStreams(frames: WifiFrame[]): StaApStream[]
 *  - src/lib/analysis/anomalies.ts export function detectAnomalies(frames: WifiFrame[], streams: StaApStream[]): AnomalyPoint[]
 *  - src/lib/analysis/channel.ts   export function analyzeChannels(frames: WifiFrame[]): ChannelBssStat[]
 *  - src/lib/pcap/decrypt.ts       export async function installWpaKey(frames: WifiFrame[], input: KeyInput): Promise<KeyInstallResult>
 *  - src/lib/export/context-pcap.ts export function buildContextPcap(frames: WifiFrame[], centerIndex: number, radius: number): Blob
 *                                   export async function buildContextsZip(frames: WifiFrame[], anomalies: AnomalyPoint[], radius: number): Promise<Blob>
 *  - src/lib/export/demo-pcap.ts   export async function buildDemoPcap(): Promise<Blob>
 */

/* ---------------------------------- 帧层 ---------------------------------- */

export interface IpInfo {
  src: string;
  dst: string;
  proto: number;
  protoName: "TCP" | "UDP" | "ICMP" | "OTHER";
  ttl: number;
  id: number;
  totalLen: number;
  fragOffset: number;
  moreFrag: boolean;
}

export interface TcpInfo {
  srcPort: number;
  dstPort: number;
  seq: number;
  ack: number;
  flags: string;
  syn: boolean;
  ackFlag: boolean;
  fin: boolean;
  rst: boolean;
  psh: boolean;
  win: number;
  payloadLen: number;
}

export interface UdpInfo {
  srcPort: number;
  dstPort: number;
  len: number;
}

export interface EapolInfo {
  msg: 1 | 2 | 3 | 4;
  keyInfo: number;
  replay: number;
  nonceHex: string;
}

export type FrameType = "mgmt" | "ctrl" | "data" | "ext";

export interface WifiFrame {
  /** 文件内帧序号，从 1 开始 */
  index: number;
  /** 绝对时间戳（秒，浮点） */
  ts: number;
  caplen: number;
  wireLen: number;
  truncated: boolean;
  frameType: FrameType;
  subtypeLabel: string;
  src: string;
  dst: string;
  bssid: string;
  toDS: boolean;
  fromDS: boolean;
  retry: boolean;
  protectedFrame: boolean;
  qos: boolean;
  fragment: number;
  seq: number;
  rssi: number | null;
  channel: number | null;
  /** 空口占用时长（微秒），基于速率与长度估算 */
  durationUs: number;
  /** 链路层原始字节（含 Radiotap），用于导出 */
  bytes: Uint8Array;
  ip: IpInfo | null;
  tcp: TcpInfo | null;
  udp: UdpInfo | null;
  eapol: EapolInfo | null;
  /** 解密后的明文载荷（LLC/SNAP 之后，通常为 IP 报文） */
  plaintext: Uint8Array | null;
  decrypted: boolean;
  note: string | null;
}

export interface ParseResult {
  fileName: string;
  fileSize: number;
  format: "pcap" | "pcapng" | "demo";
  linkType: number;
  linkTypeName: string;
  frames: WifiFrame[];
  warnings: string[];
  parseMs: number;
  durationSec: number;
}

/* --------------------------------- 流分析 --------------------------------- */

export interface StaApStream {
  id: string;
  sta: string;
  ap: string;
  bssid: string;
  ssid: string | null;
  upFrames: number;
  downFrames: number;
  upBytes: number;
  downBytes: number;
  firstTs: number;
  lastTs: number;
  retries: number;
  avgRssi: number | null;
  channel: number | null;
  encryptedFrames: number;
}

/* --------------------------------- 异常诊断 -------------------------------- */

export type AnomalySeverity = "critical" | "warning" | "info";

export type AnomalyKind =
  | "retransmission"
  | "dup-ack"
  | "zero-window"
  | "rst"
  | "fragment"
  | "handshake-abort"
  | "deauth"
  | "weak-signal"
  | "retry-bit"
  | "slow-server"
  | "stream-silent"
  | "truncated-frame";

export interface AnomalyPoint {
  id: string;
  kind: AnomalyKind;
  severity: AnomalySeverity;
  /** 关联流 id；无关联流时为空字符串 */
  streamId: string;
  /** 问题中心帧序号 */
  frameIndex: number;
  ts: number;
  title: string;
  detail: string;
  evidence: string;
  relatedFrames: number[];
  metric: string | null;
}

/* --------------------------------- 信道分析 -------------------------------- */

export type ChannelPressure = "idle" | "good" | "busy" | "congested";

export interface ChannelBssStat {
  bssid: string;
  ssid: string | null;
  channel: number;
  frames: number;
  airtimeMs: number;
  /** 0-1 */
  airtimeRatio: number;
  retryRatio: number;
  mgmtRatio: number;
  /** 0-1，越接近 1 越公平 */
  jainIndex: number;
  staCount: number;
  throughputMbps: number;
  coChannel: number;
  pressure: ChannelPressure;
  /** 每 500ms 桶的空口占用（0-1），供时间线绘制 */
  timeline: number[];
  suggestions: string[];
}

/* ---------------------------------- 解密 ---------------------------------- */

export type KeyKind = "passphrase" | "pmk";

export interface KeyInput {
  ssid: string;
  kind: KeyKind;
  secret: string;
  /** 单独导入的握手 pcap 中的 EAPOL 帧，用于补齐当前抓包缺失的握手 */
  handshakeFrames?: WifiFrame[];
}

export interface InstalledKey {
  id: string;
  ssid: string;
  kind: KeyKind;
  installed: boolean;
  note: string;
  decryptedCount: number;
}

/** 一组 STA↔AP 的四次握手指纹，用于判定「已解密 / 待校验 / msg x/4」 */
export interface HandshakeStat {
  id: string;
  /** AP MAC */
  ap: string;
  sta: string;
  /** 已捕获的 msg1..msg4 数量 */
  msgCount: number;
  complete: boolean;
  /** 该握手是否已成功解出明文 */
  decrypted: boolean;
  /** 参与握手的 EAPOL 帧序号 */
  frames: number[];
}

export interface DecryptSummary {
  encryptedFrames: number;
  decryptedFrames: number;
  keysInstalled: number;
  handshakeFound: boolean;
  message: string | null;
  handshakes: HandshakeStat[];
}

export interface KeyInstallResult {
  frames: WifiFrame[];
  summary: DecryptSummary;
  key: InstalledKey;
}

/* -------------------------------- 工作台状态 ------------------------------- */

export type ViewId = "explorer" | "streams" | "anomalies" | "decrypt" | "channel";

export type TabKind = "welcome" | "overview" | "stream" | "anomaly" | "frame" | "channel" | "decrypted";

export interface EditorTab {
  id: string;
  kind: TabKind;
  title: string;
  hint?: string;
  refId?: string;
}

export interface LogLine {
  id: string;
  ts: number;
  level: "info" | "warn" | "error" | "success";
  text: string;
}

export interface WorkbenchState {
  parse: ParseResult | null;
  streams: StaApStream[];
  anomalies: AnomalyPoint[];
  channels: ChannelBssStat[];
  keys: InstalledKey[];
  decrypt: DecryptSummary;
  view: ViewId;
  sidebarOpen: boolean;
  selectedStreamId: string | null;
  selectedAnomalyId: string | null;
  selectedFrameIndex: number | null;
  tabs: EditorTab[];
  activeTabId: string;
  loading: boolean;
  /** 批量导出打包中 */
  exporting: boolean;
  error: string | null;
  logs: LogLine[];
  contextRadius: number;
  /** 外部导入的 EAPOL 握手帧 */
  handshakeFrames: WifiFrame[];
  /** 握手包导入摘要 */
  handshakeImport: { fileName: string; count: number; msgs: number[] } | null;
}

export interface WorkbenchActions {
  loadFile(file: File): Promise<void>;
  loadDemo(): Promise<void>;
  clear(): void;
  setView(view: ViewId): void;
  toggleSidebar(): void;
  selectStream(id: string | null): void;
  openStream(id: string): void;
  selectAnomaly(id: string | null): void;
  openAnomaly(id: string): void;
  openFrame(index: number): void;
  openChannel(bssid: string): void;
  openOverview(): void;
  openDecryptedFrames(): void;
  closeTab(id: string): void;
  setActiveTab(id: string): void;
  installKey(input: KeyInput): Promise<void>;
  removeKey(id: string): void;
  exportContext(anomalyId: string): Promise<void>;
  exportAllContexts(): Promise<void>;
  downloadDemoPcap(): Promise<void>;
  importHandshakePcap(file: File): Promise<void>;
  setContextRadius(radius: number): void;
  pushLog(level: LogLine["level"], text: string): void;
}

export type Workbench = WorkbenchState & WorkbenchActions;

/* ------------------------------- 文案 / 样式映射 ---------------------------- */

export const ANOMALY_LABEL: Record<AnomalyKind, string> = {
  retransmission: "重传",
  "dup-ack": "重复 ACK",
  "zero-window": "零窗口",
  rst: "连接重置",
  fragment: "分片传输",
  "handshake-abort": "握手告警",
  deauth: "Deauth 踢出",
  "weak-signal": "弱信号",
  "retry-bit": "空口重传位",
  "slow-server": "响应缓慢",
  "stream-silent": "流静默",
  "truncated-frame": "截断帧",
};

export const SEVERITY_LABEL: Record<AnomalySeverity, string> = {
  critical: "严重",
  warning: "警告",
  info: "提示",
};

export const SEVERITY_CLASS: Record<AnomalySeverity, string> = {
  critical: "text-rose-300 border-rose-400/40 bg-rose-500/10",
  warning: "text-amber-300 border-amber-400/40 bg-amber-500/10",
  info: "text-sky-300 border-sky-400/40 bg-sky-500/10",
};

export const SEVERITY_DOT: Record<AnomalySeverity, string> = {
  critical: "bg-rose-400",
  warning: "bg-amber-400",
  info: "bg-sky-400",
};

export const PRESSURE_LABEL: Record<ChannelPressure, string> = {
  idle: "空闲",
  good: "良好",
  busy: "繁忙",
  congested: "拥塞",
};

export const PRESSURE_CLASS: Record<ChannelPressure, string> = {
  idle: "text-slate-300 border-slate-400/30 bg-slate-500/10",
  good: "text-emerald-300 border-emerald-400/40 bg-emerald-500/10",
  busy: "text-amber-300 border-amber-400/40 bg-amber-500/10",
  congested: "text-rose-300 border-rose-400/40 bg-rose-500/10",
};

export const VIEW_META: Record<ViewId, { label: string; title: string }> = {
  explorer: { label: "资源管理器", title: "抓包文件" },
  streams: { label: "流分析", title: "STA-AP 流" },
  anomalies: { label: "异常诊断", title: "异常点定位" },
  decrypt: { label: "解密", title: "WPA2 密钥" },
  channel: { label: "信道资源", title: "BSS 空口占用" },
};

export const EMPTY_DECRYPT: DecryptSummary = {
  encryptedFrames: 0,
  decryptedFrames: 0,
  keysInstalled: 0,
  handshakeFound: false,
  message: null,
  handshakes: [],
};
