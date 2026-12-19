// ============ 双抓包对比：同一场景优化前后并排比较 ============
// 定位：调优（换信道 / 开聚合 / 降码率）到底有没有效果，靠单份抓包看不出来。
// 这里把两份会话的同类指标按「AP + STA」对齐后逐项做差，直接给出改善/恶化结论。
// 两层对齐：
//   · 全局标量（本文件 buildSnapshot）—— 一眼看整体趋势；
//   · 按 BSSID 对齐（buildApRows）—— 多 AP 场景下整体平均值会互相抵消，
//     只有逐 BSSID 对比才能看出「是哪个 AP 变好了、哪个反而更差」。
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

/** 单项做差（全局与按 AP 两层共用同一套阈值与方向语义） */
function deltaOf(
  key: string, label: string, unit: string, betterWhen: 'lower' | 'higher', b: number, a: number,
): CompareDelta {
  const delta = r1(a - b);
  const deltaPct = b !== 0 ? r1(((a - b) / Math.abs(b)) * 100) : null;
  const ratio = b !== 0 ? Math.abs(a - b) / Math.abs(b) : a === 0 ? 0 : 1;
  let verdict: CompareDelta['verdict'] = 'flat';
  if (ratio >= FLAT_RATIO) {
    const worse = betterWhen === 'lower' ? a > b : a < b;
    verdict = worse ? 'worsened' : 'improved';
  }
  return { key, label, unit, before: b, after: a, delta, deltaPct, betterWhen, verdict };
}

/** 逐项做差并给出结论 */
export function diffSnapshots(before: CompareSnapshot, after: CompareSnapshot): CompareDelta[] {
  return METRICS.map((m) => {
    const b = Number(before[m.key]) || 0;
    const a = Number(after[m.key]) || 0;
    return deltaOf(String(m.key), m.label, m.unit, m.betterWhen, b, a);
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

// ============ 按 BSSID 对齐 ============
// 同一份部署在不同时段抓包，AP 的 BSSID 是唯一稳定身份（SSID 会重名、信道会变、有时序漂移）。
// 因此 AP 维度只用 BSSID 对齐，SSID/信道仅作展示与「配置是否变了」的提示。

/** 单个 AP 在一份抓包里的可比指标 */
export interface ApCompareRow {
  bssid: string;
  ssid?: string;
  channel?: number;
  frames: number;
  anomalies: number;
  airtimeUtilPct: number;
  retryPct: number;
  throughputKbps: number;
  staCount: number;
}

/** AP 指标定义：key 同时用于取值与 CSV 列名 */
export const AP_METRICS = [
  { key: 'frames', label: '帧数', unit: '', betterWhen: 'higher' },
  { key: 'anomalies', label: '异常', unit: '个', betterWhen: 'lower' },
  { key: 'airtimeUtilPct', label: '利用率', unit: '%', betterWhen: 'lower' },
  { key: 'retryPct', label: '重传率', unit: '%', betterWhen: 'lower' },
  { key: 'throughputKbps', label: '吞吐', unit: 'kbps', betterWhen: 'higher' },
] as const;

/** 一个 AP 的对比结果；presence 用于表达「这个 AP 只在一边出现」 */
export interface ApDeltaRow {
  bssid: string;
  ssid?: string;
  channel?: number;
  presence: 'both' | 'only-before' | 'only-after';
  before?: ApCompareRow;
  after?: ApCompareRow;
  metrics: CompareDelta[];
  verdict: 'improved' | 'worsened' | 'flat' | 'added' | 'removed';
}

/**
 * 归并出每个 BSSID 的可比指标。
 * frames 为空（会话从结论快照恢复、没有帧字节）时退化为按流聚合 + 利用率补充，
 * 保证「重开页面接着看」的会话也能参与对比，而不是一片 0。
 */
export function buildApRows(
  summary: AnalysisSummary,
  frames: PcapFrame[],
  utilization: ApUtilization[],
): ApCompareRow[] {
  const acc = new Map<string, { frames: number; retry: number; airtimeUs: number; stas: Set<string> }>();
  const touch = (bssid: string) => {
    let e = acc.get(bssid);
    if (!e) {
      e = { frames: 0, retry: 0, airtimeUs: 0, stas: new Set<string>() };
      acc.set(bssid, e);
    }
    return e;
  };
  for (const f of frames) {
    if (!f.apMac) continue;
    const e = touch(f.apMac);
    e.frames++;
    if (f.retry) e.retry++;
    e.airtimeUs += frameAirtimeUs(f);
    if (f.staMac) e.stas.add(f.staMac);
  }
  const noFrames = frames.length === 0;
  // 结论快照里没有帧字节，只能靠流自带的帧 index 列表还帧数；
  // 同一帧可能被多条流引用，必须去重，否则会把 1 帧数成 2 帧。
  const seenFrame = new Set<number>();
  for (const fl of summary.flows) {
    const e = touch(fl.apMac);
    if (noFrames) {
      for (const idx of fl.frames) {
        if (seenFrame.has(idx)) continue;
        seenFrame.add(idx);
        e.frames++;
      }
      e.retry += fl.retransmits ?? 0;
    }
    if (fl.staMac) e.stas.add(fl.staMac);
  }
  // 只发 Beacon 的邻区 BSS 也要出现：改配置前后「邻区多了/少了」本身就是结论
  for (const u of utilization) touch(u.apMac);

  const apOfFlow = new Map<string, string>();
  for (const fl of summary.flows) apOfFlow.set(fl.id, fl.apMac);
  const anomaliesOfAp = new Map<string, number>();
  for (const an of summary.anomalies) {
    const ap = apOfFlow.get(an.flowId);
    if (ap) anomaliesOfAp.set(ap, (anomaliesOfAp.get(ap) ?? 0) + 1);
  }
  const utilOf = new Map(utilization.map((u) => [u.apMac, u]));
  const durationMs = Math.max(1, summary.captureEnd - summary.captureStart);
  const flowOfAp = new Map<string, (typeof summary.flows)[number]>();
  for (const fl of summary.flows) if (!flowOfAp.has(fl.apMac)) flowOfAp.set(fl.apMac, fl);

  const out: ApCompareRow[] = [];
  for (const [bssid, e] of acc) {
    const u = utilOf.get(bssid);
    const fl = flowOfAp.get(bssid);
    out.push({
      bssid,
      ssid: u?.ssid ?? fl?.ssid,
      channel: u?.channel,
      frames: e.frames,
      anomalies: anomaliesOfAp.get(bssid) ?? 0,
      airtimeUtilPct: u ? u.airtimeUtilPct : r1((e.airtimeUs / 1000 / durationMs) * 100),
      retryPct: u ? u.retryPct : e.frames ? r1((e.retry / e.frames) * 100) : 0,
      throughputKbps: u?.throughputKbps ?? 0,
      staCount: e.stas.size,
    });
  }
  return out.sort((a, b) => b.frames - a.frames || a.bssid.localeCompare(b.bssid));
}

const AP_VERDICT_RANK: Record<ApDeltaRow['verdict'], number> = {
  worsened: 0, improved: 1, flat: 2, removed: 3, added: 4,
};

/** 两份抓包按 BSSID 对齐做差；恶化项排在最前，方便直接看向哪里坏了 */
export function diffApRows(before: ApCompareRow[], after: ApCompareRow[]): ApDeltaRow[] {
  const bMap = new Map(before.map((r) => [r.bssid, r]));
  const aMap = new Map(after.map((r) => [r.bssid, r]));
  const keys = new Set<string>([...bMap.keys(), ...aMap.keys()]);
  const rows: ApDeltaRow[] = [];
  for (const bssid of keys) {
    const b = bMap.get(bssid);
    const a = aMap.get(bssid);
    const presence: ApDeltaRow['presence'] = b && a ? 'both' : b ? 'only-before' : 'only-after';
    const metrics = AP_METRICS.map((m) => deltaOf(m.key, m.label, m.unit, m.betterWhen, b ? b[m.key] : 0, a ? a[m.key] : 0));
    const worsened = metrics.some((d) => d.verdict === 'worsened');
    const improved = metrics.some((d) => d.verdict === 'improved');
    const verdict: ApDeltaRow['verdict'] =
      presence === 'only-after' ? 'added'
        : presence === 'only-before' ? 'removed'
          : worsened ? 'worsened'
            : improved ? 'improved' : 'flat';
    rows.push({ bssid, ssid: a?.ssid ?? b?.ssid, channel: a?.channel ?? b?.channel, presence, before: b, after: a, metrics, verdict });
  }
  return rows.sort(
    (x, y) => AP_VERDICT_RANK[x.verdict] - AP_VERDICT_RANK[y.verdict] || (y.before?.frames ?? 0) - (x.before?.frames ?? 0),
  );
}

/** CSV 单元格转义：逗号/引号/换行都要包起来，否则报告在 Excel 里会串列 */
function csvCell(v: unknown): string {
  const s = v === undefined || v === null ? '' : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

const CSV_VERDICT: Record<string, string> = {
  improved: '改善', worsened: '恶化', flat: '持平', added: '新增 AP', removed: '消失 AP',
};

/** 对比结论导出为 CSV（全局指标 + 逐 AP 明细同一张表，带 BOM 便于 Excel 直接打开） */
export function buildCompareCsv(input: {
  before: CompareSnapshot;
  after: CompareSnapshot;
  deltas: CompareDelta[];
  apDeltas: ApDeltaRow[];
}): string {
  const lines: string[] = [];
  lines.push(['范围', '对象', 'BSSID', 'SSID', '指标', '优化前', '优化后', '变化', '结论'].join(','));
  for (const d of input.deltas) {
    lines.push(['全局', '整份抓包', '', '', d.label, d.before, d.after, d.delta, CSV_VERDICT[d.verdict]].map(csvCell).join(','));
  }
  for (const ap of input.apDeltas) {
    for (const d of ap.metrics) {
      lines.push([
        'AP', ap.ssid ?? ap.bssid, ap.bssid, ap.ssid ?? '', d.label,
        d.before, d.after, d.delta, CSV_VERDICT[ap.verdict] ?? '',
      ].map(csvCell).join(','));
    }
  }
  lines.push('');
  lines.push(csvCell(`# 优化前：${input.before.fileName}（${input.before.totalFrames} 帧）`));
  lines.push(csvCell(`# 优化后：${input.after.fileName}（${input.after.totalFrames} 帧）`));
  lines.push(csvCell('# 变化幅度小于 2% 视为持平；AP 维度按 BSSID 对齐，SSID/信道仅作配置变化提示。'));
  return '\uFEFF' + lines.join('\r\n');
}
