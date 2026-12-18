// ============ 双抓包对比：同一场景优化前后并排比较 ============
// 定位：调优（换信道 / 开聚合 / 降码率）到底有没有效果，靠单份抓包看不出来。
// 这里把两份会话的同类指标按「AP + STA」对齐后逐项做差，直接给出改善/恶化结论。
import type { AnalysisSummary, ApUtilization, PcapFrame } from '@/types/pcap';
import { analyzeRtpStreams } from './rtp';
import { frameAirtimeUs } from './airtime';

/** 一份会话的对比快照（只保留可比较的标量指标） */
export interface CompareSnapshot {
  label: string;
  fileName: string;
  totalFrames: number;
  durationMs: number;
  anomalyCount: number;
  /** 全局空口利用率 %（所有 AP 中最高者，代表最忙的那个 BSS） */
  airtimeUtilPct: number;
  /** 全局重传率 % */
  retryPct: number;
  /** RTP 汇总：丢包率 %（按包数加权） */
  rtpLossPct: number;
  /** RTP 汇总：最大抖动 ms */
  rtpJitterMs: number;
  /** RTP 汇总：最长停顿 ms */
  rtpLongestStallMs: number;
  /** RTP 总包数 */
  rtpPackets: number;
  /** 数据帧 A-MPDU 聚合率 % */
  ampduRatePct: number;
  /** 关联 STA 数（去重） */
  staCount: number;
  /** 吞吐 kbps（所有 AP 合计） */
  throughputKbps: number;
}

/** 单项对比结果 */
export interface CompareDelta {
  key: string;
  label: string;
  /** 单位后缀（% / ms / 包 / kbps） */
  unit: string;
  before: number;
  after: number;
  /** after - before */
  delta: number;
  /** 变化百分比（before 为 0 时留空） */
  deltaPct: number | null;
  /** 该指标「变大」是好事还是坏事：决定颜色与结论措辞 */
  betterWhen: 'lower' | 'higher';
  /** 结论：改善 / 恶化 / 基本持平 */
  verdict: 'improved' | 'worsened' | 'flat';
}

const r1 = (n: number) => Math.round(n * 10) / 10;

/** 从一份会话数据算出对比快照 */
export function buildSnapshot(
  label: string,
  summary: AnalysisSummary,
  frames: PcapFrame[],
  utilization: ApUtilization[],
): CompareSnapshot {
  const durationMs = Math.max(1, summary.captureEnd - summary.captureStart);
  let airtimeUs = 0;
  let dataFrames = 0;
  let aggFrames = 0;
  let retryFrames = 0;
  const stas = new Set<string>();
  for (const f of frames) {
    airtimeUs += frameAirtimeUs(f);
    if (f.fcType === 2) {
      dataFrames++;
      if (f.ampdu) aggFrames++;
    }
    if (f.retry) retryFrames++;
    if (f.staMac) stas.add(f.staMac);
  }
  let rtpPackets = 0;
  let rtpLost = 0;
  let rtpExpected = 0;
  let rtpJitter = 0;
  let rtpStall = 0;
  try {
    for (const s of analyzeRtpStreams(frames)) {
      rtpPackets += s.packets;
      rtpLost += s.lost;
      rtpExpected += s.expected;
      rtpJitter = Math.max(rtpJitter, s.jitterMs);
      rtpStall = Math.max(rtpStall, s.longestStallMs);
    }
  } catch {
    // RTP 聚合异常不影响其余对比项
  }
  const throughput = utilization.reduce((n, u) => n + u.throughputKbps, 0);
  return {
    label,
    fileName: summary.fileName,
    totalFrames: summary.totalFrames,
    durationMs,
    anomalyCount: summary.anomalies.length,
    // 全局空口利用率取「最忙的那个 AP」：多 AP 场景下平均值会掩盖真正打满的 BSS
    airtimeUtilPct: utilization.length ? Math.max(...utilization.map((u) => u.airtimeUtilPct)) : r1((airtimeUs / 1000 / durationMs) * 100),
    retryPct: frames.length ? r1((retryFrames / frames.length) * 100) : 0,
    rtpLossPct: rtpExpected ? r1((rtpLost / rtpExpected) * 100) : 0,
    rtpJitterMs: rtpJitter,
    rtpLongestStallMs: rtpStall,
    rtpPackets,
    ampduRatePct: dataFrames ? r1((aggFrames / dataFrames) * 100) : 0,
    staCount: stas.size,
    throughputKbps: throughput,
  };
}

/** 指标定义表：顺序即 UI 展示顺序 */
const METRICS: Array<{ key: keyof CompareSnapshot; label: string; unit: string; betterWhen: 'lower' | 'higher' }> = [
  { key: 'rtpLossPct', label: 'RTP 丢包率', unit: '%', betterWhen: 'lower' },
  { key: 'rtpJitterMs', label: 'RTP 抖动', unit: 'ms', betterWhen: 'lower' },
  { key: 'rtpLongestStallMs', label: '最长连续停顿', unit: 'ms', betterWhen: 'lower' },
  { key: 'airtimeUtilPct', label: '空口利用率（最忙 AP）', unit: '%', betterWhen: 'lower' },
  { key: 'retryPct', label: '空口重传率', unit: '%', betterWhen: 'lower' },
  { key: 'ampduRatePct', label: 'A-MPDU 聚合率', unit: '%', betterWhen: 'higher' },
  { key: 'anomalyCount', label: '异常点数量', unit: '个', betterWhen: 'lower' },
  { key: 'throughputKbps', label: '合计吞吐', unit: 'kbps', betterWhen: 'higher' },
  { key: 'rtpPackets', label: 'RTP 收包数', unit: '包', betterWhen: 'higher' },
  { key: 'staCount', label: 'STA 数量', unit: '个', betterWhen: 'higher' },
];

/** 判定阈值：变化幅度小于该比例视为持平，避免把噪声当结论 */
const FLAT_RATIO = 0.02;

/** 逐项做差并给出结论 */
export function diffSnapshots(before: CompareSnapshot, after: CompareSnapshot): CompareDelta[] {
  return METRICS.map((m) => {
    const b = Number(before[m.key]) || 0;
    const a = Number(after[m.key]) || 0;
    const delta = r1(a - b);
    const deltaPct = b !== 0 ? r1(((a - b) / Math.abs(b)) * 100) : null;
    const ratio = b !== 0 ? Math.abs(a - b) / Math.abs(b) : a === 0 ? 0 : 1;
    let verdict: CompareDelta['verdict'] = 'flat';
    if (ratio >= FLAT_RATIO) {
      const worse = m.betterWhen === 'lower' ? a > b : a < b;
      verdict = worse ? 'worsened' : 'improved';
    }
    return { key: String(m.key), label: m.label, unit: m.unit, before: b, after: a, delta, deltaPct, betterWhen: m.betterWhen, verdict };
  });
}

/** 一句话总结：改善了几项、恶化了几项，最关键的恶化项点名 */
export function summarizeDiff(deltas: CompareDelta[]): string {
  const improved = deltas.filter((d) => d.verdict === 'improved');
  const worsened = deltas.filter((d) => d.verdict === 'worsened');
  if (!improved.length && !worsened.length) return '两份抓包的关键指标基本一致，未观察到明显变化。';
  const parts: string[] = [];
  if (improved.length) parts.push(`${improved.length} 项改善（${improved.slice(0, 3).map((d) => d.label).join('、')}）`);
  if (worsened.length) parts.push(`${worsened.length} 项恶化（${worsened.slice(0, 3).map((d) => d.label).join('、')}）`);
  return parts.join('，') + '。';
}
