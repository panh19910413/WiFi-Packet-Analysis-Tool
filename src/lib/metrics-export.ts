// ============ 按 STA / 流的指标导出（CSV + JSON）============
// 定位：白盒测试人员要拿数据核对，而不是只看界面上的结论。
// 因此这里把「每条流 + 每路 RTP + 每个 AP」的原始指标一次性摊平成表格，
// 口径与界面完全一致（空口时长走 airtime.ts、RTP 走 rtp.ts），避免两套数字打架。
import type { AnalysisSummary, ApUtilization, PcapFrame, StaApFlow } from '@/types/pcap';
import { analyzeRtpStreams, type RtpStreamStats } from './rtp';
import { frameAirtimeUs } from './airtime';

/** 单条 STA-AP 流的指标行（CSV 一行 / JSON 一个对象） */
export interface FlowMetricRow {
  flowId: string;
  staMac: string;
  apMac: string;
  ssid: string;
  /** 该流主导服务（如 "UDP · RTP PCMU"） */
  service: string;
  frames: number;
  upFrames: number;
  downFrames: number;
  bytesUp: number;
  bytesDown: number;
  durationMs: number;
  /** 该流累计空口时间（ms）：与 AP 利用率面板同一口径 */
  airtimeMs: number;
  /** 单帧平均空口占用（µs）：小包高频场景的关键指标 */
  avgFrameUs: number;
  retransmits: number;
  retryPct: number;
  anomalyCount: number;
  healthScore: number;
  signalAvgDbm: string;
  /** 该流上的 RTP 流数（0 表示非实时音频流） */
  rtpStreams: number;
  rtpPackets: number;
  rtpLost: number;
  rtpLossPct: number;
  rtpJitterMs: number;
  rtpGapP95Ms: number;
  rtpLongestStallMs: number;
  /** 该流数据帧的 A-MPDU 聚合率 % */
  ampduRatePct: number;
}

/** 单路 RTP 流的指标行 */
export interface RtpMetricRow {
  ssrc: string;
  payloadType: string;
  src: string;
  dst: string;
  packets: number;
  expected: number;
  lost: number;
  lossPct: number;
  reordered: number;
  duplicated: number;
  jitterMs: number;
  gapP50Ms: number;
  gapP95Ms: number;
  gapP99Ms: number;
  maxGapMs: number;
  longestStallMs: number;
  clockRate: number;
  /** 该 RTP 流归属的 STA-AP 流 id（按锚定帧反查） */
  flowId: string;
}

/** 单个 AP 的指标行 */
export interface ApMetricRow {
  apMac: string;
  ssid: string;
  channel: string;
  band: string;
  airtimeUtilPct: number;
  retryPct: number;
  assocStas: number;
  throughputKbps: number;
  fairnessIndex: number;
  mgmtOverheadPct: number;
  interferencePct: number;
  selfSharePct: number;
  coChannelBssids: number;
  grade: string;
}

export interface MetricsBundle {
  flows: FlowMetricRow[];
  rtp: RtpMetricRow[];
  aps: ApMetricRow[];
}

const r1 = (n: number) => Math.round(n * 10) / 10;

/** 从会话数据摊平出三类指标行 */
export function buildMetrics(
  summary: AnalysisSummary,
  frames: PcapFrame[],
  utilization: ApUtilization[],
): MetricsBundle {
  const byIdx = new Map<number, PcapFrame>();
  for (const f of frames) byIdx.set(f.index, f);

  // RTP 流级指标：一次算完，再按锚定帧归属到 STA-AP 流
  let rtpStreams: RtpStreamStats[] = [];
  try {
    rtpStreams = analyzeRtpStreams(frames);
  } catch {
    // RTP 聚合异常不能拖垮整张指标表
    rtpStreams = [];
  }
  const flowOfFrame = new Map<number, string>();
  for (const fl of summary.flows) for (const i of fl.frames) flowOfFrame.set(i, fl.id);

  const rtpByFlow = new Map<string, RtpStreamStats[]>();
  const rtpRows: RtpMetricRow[] = [];
  for (const s of rtpStreams) {
    const fid = flowOfFrame.get(s.anchorFrameIndex) ?? '';
    if (fid) {
      if (!rtpByFlow.has(fid)) rtpByFlow.set(fid, []);
      rtpByFlow.get(fid)!.push(s);
    }
    rtpRows.push({
      ssrc: `0x${s.ssrc.toString(16)}`,
      payloadType: String(s.payloadType),
      src: `${s.srcIP ?? '?'}:${s.srcPort ?? '?'}`,
      dst: `${s.dstIP ?? '?'}:${s.dstPort ?? '?'}`,
      packets: s.packets,
      expected: s.expected,
      lost: s.lost,
      lossPct: s.lossPct,
      reordered: s.reordered,
      duplicated: s.duplicated,
      jitterMs: s.jitterMs,
      gapP50Ms: s.gapP50Ms,
      gapP95Ms: s.gapP95Ms,
      gapP99Ms: s.gapP99Ms,
      maxGapMs: s.maxGapMs,
      longestStallMs: s.longestStallMs,
      clockRate: s.clockRate,
      flowId: fid,
    });
  }

  const flowRows: FlowMetricRow[] = summary.flows.map((fl) => {
    let airtimeUs = 0;
    let dataFrames = 0;
    let aggFrames = 0;
    for (const i of fl.frames) {
      const f = byIdx.get(i);
      if (!f) continue;
      airtimeUs += frameAirtimeUs(f);
      if (f.fcType === 2) {
        dataFrames++;
        if (f.ampdu) aggFrames++;
      }
    }
    const rs = rtpByFlow.get(fl.id) ?? [];
    const rtpPackets = rs.reduce((n, s) => n + s.packets, 0);
    const rtpLost = rs.reduce((n, s) => n + s.lost, 0);
    const rtpExpected = rs.reduce((n, s) => n + s.expected, 0);
    return {
      flowId: fl.id,
      staMac: fl.staMac,
      apMac: fl.apMac,
      ssid: fl.ssid ?? '',
      service: fl.dominantService ?? '',
      frames: fl.frames.length,
      upFrames: fl.upFrames,
      downFrames: fl.downFrames,
      bytesUp: fl.bytesUp,
      bytesDown: fl.bytesDown,
      durationMs: fl.durationMs,
      airtimeMs: r1(airtimeUs / 1000),
      avgFrameUs: Math.round(airtimeUs / Math.max(1, fl.frames.length)),
      retransmits: fl.retransmits,
      retryPct: fl.frames.length ? r1((fl.retransmits / fl.frames.length) * 100) : 0,
      anomalyCount: fl.anomalyCount,
      healthScore: fl.healthScore,
      signalAvgDbm: fl.signalAvgDbm !== undefined ? String(fl.signalAvgDbm) : '',
      rtpStreams: rs.length,
      rtpPackets,
      rtpLost,
      rtpLossPct: rtpExpected ? r1((rtpLost / rtpExpected) * 100) : 0,
      rtpJitterMs: rs.length ? Math.max(...rs.map((s) => s.jitterMs)) : 0,
      rtpGapP95Ms: rs.length ? Math.max(...rs.map((s) => s.gapP95Ms)) : 0,
      rtpLongestStallMs: rs.length ? Math.max(...rs.map((s) => s.longestStallMs)) : 0,
      ampduRatePct: dataFrames ? r1((aggFrames / dataFrames) * 100) : 0,
    };
  });

  const apRows: ApMetricRow[] = utilization.map((u) => ({
    apMac: u.apMac,
    ssid: u.ssid ?? '',
    channel: u.channel !== undefined ? String(u.channel) : '',
    band: u.band ?? '',
    airtimeUtilPct: u.airtimeUtilPct,
    retryPct: u.retryPct,
    assocStas: u.assocStas,
    throughputKbps: u.throughputKbps,
    fairnessIndex: u.fairnessIndex,
    mgmtOverheadPct: u.mgmtOverheadPct,
    interferencePct: u.interferencePct ?? 0,
    selfSharePct: u.selfSharePct ?? 100,
    coChannelBssids: u.coChannelBssids,
    grade: u.grade,
  }));

  return { flows: flowRows, rtp: rtpRows, aps: apRows };
}

/** 列定义：CSV 表头与取值一一对应，JSON 直接用对象键 */
const FLOW_COLS: Array<[keyof FlowMetricRow, string]> = [
  ['flowId', '流ID'], ['staMac', 'STA MAC'], ['apMac', 'AP MAC'], ['ssid', 'SSID'],
  ['service', '主导服务'], ['frames', '帧数'], ['upFrames', '上行帧'], ['downFrames', '下行帧'],
  ['bytesUp', '上行字节'], ['bytesDown', '下行字节'], ['durationMs', '持续时长ms'],
  ['airtimeMs', '空口时间ms'], ['avgFrameUs', '单帧空口µs'], ['retransmits', '重传帧'],
  ['retryPct', '重传率%'], ['anomalyCount', '异常点'], ['healthScore', '健康分'],
  ['signalAvgDbm', '平均信号dBm'], ['rtpStreams', 'RTP流数'], ['rtpPackets', 'RTP包数'],
  ['rtpLost', 'RTP丢包'], ['rtpLossPct', 'RTP丢包率%'], ['rtpJitterMs', 'RTP抖动ms'],
  ['rtpGapP95Ms', '到达间隔P95ms'], ['rtpLongestStallMs', '最长停顿ms'], ['ampduRatePct', '聚合率%'],
];

const RTP_COLS: Array<[keyof RtpMetricRow, string]> = [
  ['ssrc', 'SSRC'], ['payloadType', '载荷类型'], ['src', '源'], ['dst', '目的'],
  ['packets', '收包数'], ['expected', '期望包数'], ['lost', '丢包'], ['lossPct', '丢包率%'],
  ['reordered', '乱序'], ['duplicated', '重复'], ['jitterMs', '抖动ms'],
  ['gapP50Ms', '间隔P50ms'], ['gapP95Ms', '间隔P95ms'], ['gapP99Ms', '间隔P99ms'],
  ['maxGapMs', '最大间隔ms'], ['longestStallMs', '最长停顿ms'], ['clockRate', '时钟Hz'],
  ['flowId', '归属流ID'],
];

const AP_COLS: Array<[keyof ApMetricRow, string]> = [
  ['apMac', 'AP MAC'], ['ssid', 'SSID'], ['channel', '信道'], ['band', '频段'],
  ['airtimeUtilPct', '空口利用率%'], ['retryPct', '重传率%'], ['assocStas', '关联STA'],
  ['throughputKbps', '吞吐kbps'], ['fairnessIndex', '公平性'], ['mgmtOverheadPct', '管理帧开销%'],
  ['interferencePct', '邻区占用%'], ['selfSharePct', '介质份额%'], ['coChannelBssids', '同信道BSS'],
  ['grade', '评级'],
];

function esc(v: string): string {
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

function toCsv<T>(cols: Array<[keyof T, string]>, rows: T[]): string {
  const head = cols.map(([, label]) => esc(label)).join(',');
  const body = rows.map((r) => cols.map(([k]) => esc(String(r[k] ?? ''))).join(','));
  return [head, ...body].join('\r\n') + '\r\n';
}

/** 三张表拼成一个 CSV（分节标题 + 空行分隔，Excel 可直接打开） */
export function buildMetricsCsv(bundle: MetricsBundle): Blob {
  const parts = [
    `# 按 STA-AP 流指标（${bundle.flows.length} 条）`,
    toCsv(FLOW_COLS, bundle.flows),
    `# RTP 音频流指标（${bundle.rtp.length} 路）`,
    toCsv(RTP_COLS, bundle.rtp),
    `# AP 资源指标（${bundle.aps.length} 个）`,
    toCsv(AP_COLS, bundle.aps),
  ];
  const csv = parts.join('\r\n');
  return new Blob([new Uint8Array([0xef, 0xbb, 0xbf]), csv], { type: 'text/csv;charset=utf-8' });
}

/** 完整指标 JSON：带会话元信息，便于脚本二次处理 */
export function buildMetricsJson(summary: AnalysisSummary, bundle: MetricsBundle): Blob {
  const payload = {
    file: summary.fileName,
    fileSize: summary.fileSize,
    linktype: summary.linktype,
    captureStart: summary.captureStart,
    captureEnd: summary.captureEnd,
    totalFrames: summary.totalFrames,
    anomalyCount: summary.anomalies.length,
    generatedAt: new Date().toISOString(),
    flows: bundle.flows,
    rtp: bundle.rtp,
    aps: bundle.aps,
  };
  return new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
}

/** 供 UI 展示的摘要数字（导出前让用户知道会导出多少行） */
export function metricsSummaryText(bundle: MetricsBundle): string {
  return `${bundle.flows.length} 条流 · ${bundle.rtp.length} 路 RTP · ${bundle.aps.length} 个 AP`;
}

/** 单条流是否值得在 UI 上高亮（有 RTP 或空口占用异常） */
export function isAudioFlow(row: FlowMetricRow): boolean {
  return row.rtpStreams > 0;
}

export type { StaApFlow };
