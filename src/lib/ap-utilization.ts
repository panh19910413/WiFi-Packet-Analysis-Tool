// ============ AP 空口资源利用率分析器 ============
// 基于帧时序 / 802.11 retry 位 / 管理帧开销 / STA 分布，估算每个 AP 的信道占用与负载评级。
import type { PcapFrame, ApUtilization } from '@/types/pcap';
import { freqToBand } from './pcap-parser';

/** 帧 → 工作频段（优先已解析字段，回退按信道号换算） */
function freqToBandOf(f: PcapFrame): '2.4G' | '5G' | '6G' | undefined {
  if (f.channelFreqMHz) return freqToBand(f.channelFreqMHz);
  if (!f.channel) return undefined;
  if (f.channel === 14 || (f.channel >= 1 && f.channel <= 13)) return '2.4G';
  if (f.channel >= 34 && f.channel <= 233) return '5G';
  return undefined;
}

/** 粗略估算单帧空口占用时间（ms）：按 802.11n 混合速率模型 */
function frameAirtimeMs(f: PcapFrame): number {
  const bytes = f.originalLen || f.capturedLen;
  // 前导 + 头约 50us；数据按 65Mbps、管理按 6.5Mbps 估
  const rate = f.fcType === 0 ? 6.5 : 65; // Mbps
  const txMs = (bytes * 8) / (rate * 1000);
  return 0.05 + txMs;
}

const isMgmt = (f: PcapFrame) => f.fcType === 0;
const isDataOrMgmt = (f: PcapFrame) => f.fcType === 0 || f.fcType === 2;

/** Jain's fairness index over per-STA frame counts */
function jainFairness(counts: number[]): number {
  if (counts.length < 2) return 1;
  const sum = counts.reduce((a, b) => a + b, 0);
  const sumSq = counts.reduce((a, b) => a + b * b, 0);
  const n = counts.length;
  if (sumSq === 0) return 1;
  return (sum * sum) / (n * sumSq);
}

function gradeOf(util: number, retry: number): ApUtilization['grade'] {
  if (util < 25 && retry < 8) return 'excellent';
  if (util < 50 && retry < 15) return 'good';
  if (util < 75) return 'busy';
  return 'congested';
}

/**
 * 主入口：对全部帧按 AP（BSSID）聚合，输出各 AP 的资源利用率画像。
 * @param frames 已解析帧列表
 * @param apFilter 可选：只分析指定 AP MAC 集合
 */
export function analyzeApUtilization(frames: PcapFrame[], apFilter?: Set<string>): ApUtilization[] {
  interface Acc {
    airtime: number; total: number; retry: number; mgmt: number; bytes: number;
    stas: Map<string, number>; channels: Map<number, number>; ssids: Set<string>;
    buckets: Map<number, { air: number; span: number }>; // bucket(ms) → 该桶内 airtime 与首末帧时刻
    bands: Map<'2.4G' | '5G' | '6G', number>; // 频段投票（单次扫描内累计，避免二次全帧扫描）
    pmfRequired: boolean; pmfCapable: boolean;
    firstTs: number; lastTs: number;
  }
  const map = new Map<string, Acc>();

  for (const f of frames) {
    if (!isDataOrMgmt(f)) continue;
    const ap = f.apMac ?? (f.fcType === 0 ? f.addr2 : undefined);
    if (!ap) continue;
    if (apFilter && !apFilter.has(ap)) continue;
    let a = map.get(ap);
    if (!a) {
      a = { airtime: 0, total: 0, retry: 0, mgmt: 0, bytes: 0, stas: new Map(), channels: new Map(), ssids: new Set(), buckets: new Map(), bands: new Map(), pmfRequired: false, pmfCapable: false, firstTs: f.tsMs, lastTs: f.tsMs };
      map.set(ap, a);
    }
    const at = frameAirtimeMs(f);
    a.airtime += at;
    a.total++;
    a.bytes += f.originalLen || f.capturedLen;
    if (f.retry) a.retry++;
    if (isMgmt(f)) a.mgmt++;
    if (f.staMac) a.stas.set(f.staMac, (a.stas.get(f.staMac) ?? 0) + 1);
    if (f.channel) a.channels.set(f.channel, (a.channels.get(f.channel) ?? 0) + 1);
    if (f.ssid) a.ssids.add(f.ssid);
    const bd = f.band ?? freqToBandOf(f);
    if (bd) a.bands.set(bd, (a.bands.get(bd) ?? 0) + 1);
    if (f.pmfRequired) a.pmfRequired = true;
    else if (f.pmfCapable) a.pmfCapable = true;
    a.firstTs = Math.min(a.firstTs, f.tsMs);
    a.lastTs = Math.max(a.lastTs, f.tsMs);
    // 500ms 时间桶用于趋势
    const bk = Math.floor(f.tsMs / 500);
    const b = a.buckets.get(bk) ?? { air: 0, span: 0 };
    b.air += at;
    a.buckets.set(bk, b);
  }

  // 同信道 BSS 统计：channel → 出现的 BSSID 集合
  const chanBss = new Map<number, Set<string>>();
  for (const [ap, a] of map) {
    for (const ch of a.channels.keys()) {
      if (!chanBss.has(ch)) chanBss.set(ch, new Set());
      chanBss.get(ch)!.add(ap);
    }
  }

  const out: ApUtilization[] = [];
  for (const [ap, a] of map) {
    const spanMs = Math.max(1, a.lastTs - a.firstTs);
    const util = Math.min(100, (a.airtime / (spanMs / 1000)) * 100);
    const retryPct = a.total ? (a.retry / a.total) * 100 : 0;
    const mgmtPct = a.total ? (a.mgmt / a.total) * 100 : 0;
    const staCounts = [...a.stas.values()];
    const fairness = jainFairness(staCounts);
    // 公平性指数计算依据：保留 STA 帧数分布与 Jain 公式中间量，供 UI 展开查看结论来源
    const frameSum = staCounts.reduce((x, y) => x + y, 0);
    const frameSqSum = staCounts.reduce((x, y) => x + y * y, 0);
    const fairnessBasis = [...a.stas.entries()]
      .sort((x, y) => y[1] - x[1])
      .slice(0, 12)
      .map(([staMac, frames]) => ({
        staMac,
        frames,
        sharePct: frameSum ? Math.round((frames / frameSum) * 1000) / 10 : 0,
      }));
    const throughputKbps = (a.bytes * 8) / (spanMs / 1000) / 1000;
    // 主导信道
    let channel: number | undefined; let best = 0;
    for (const [ch, n] of a.channels) if (n > best) { best = n; channel = ch; }
    // 主导频段（按帧数投票，已在主循环内累计）
    let band: '2.4G' | '5G' | '6G' | undefined; let bb = 0;
    for (const [b, n] of a.bands) if (n > bb) { bb = n; band = b; }
    // 同信道其他 BSSID
    const co = channel !== undefined ? Math.max(0, (chanBss.get(channel)?.size ?? 1) - 1) : 0;
    // 趋势线（最多 40 点，归一化到 %）
    const bucketKeys = [...a.buckets.keys()].sort((x, y) => x - y);
    const timeline: Array<[number, number]> = [];
    const step = Math.max(1, Math.ceil(bucketKeys.length / 40));
    for (let i = 0; i < bucketKeys.length; i += step) {
      const k = bucketKeys[i];
      const pct = Math.min(100, (a.buckets.get(k)!.air / 0.5) * 100); // 每桶 500ms
      timeline.push([k * 500, Math.round(pct)]);
    }
    out.push({
      apMac: ap,
      ssid: [...a.ssids][0],
      channel,
      band,
      pmfRequired: a.pmfRequired,
      pmfCapable: a.pmfCapable,
      airtimeUtilPct: Math.round(util * 10) / 10,
      retryPct: Math.round(retryPct * 10) / 10,
      fairnessIndex: Math.round(fairness * 1000) / 1000,
      fairnessBasis,
      fairnessStaCount: staCounts.length,
      fairnessFrameSum: frameSum,
      fairnessFrameSqSum: frameSqSum,
      assocStas: a.stas.size,
      mgmtOverheadPct: Math.round(mgmtPct * 10) / 10,
      throughputKbps: Math.round(throughputKbps),
      coChannelBssids: co,
      grade: gradeOf(util, retryPct),
      timeline,
    });
  }
  return out.sort((x, y) => y.airtimeUtilPct - x.airtimeUtilPct);
}

export const GRADE_META: Record<ApUtilization['grade'], { label: string; color: string; advice: string }> = {
  excellent: { label: '空闲', color: '#34d399', advice: '信道资源充裕，可承载更多终端或高带宽业务。' },
  good: { label: '良好', color: '#38bdf8', advice: '负载正常，暂无明显瓶颈。' },
  busy: { label: '繁忙', color: '#fbbf24', advice: '空口占用偏高，建议错峰调度或引导部分 STA 漫游至邻频。' },
  congested: { label: '拥塞', color: '#f87171', advice: '信道接近饱和，重传与延迟将显著上升；建议调整信道、缩短 Beacon 周期或扩容 AP。' },
};
