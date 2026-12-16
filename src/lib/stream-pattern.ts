// ============ P0-2 周期流识别：模式 A（udp.stream）+ 模式 B（STA×方向节奏/帧长签名）============
// 定位：排障要区分「业务周期流」与「随机流量」。模式 A 有应用层可见性（UDP 端口对稳定），
// 模式 B 只能靠空口节奏与帧长签名推断，因此必须给出置信分层，不能一律当确定结论。
import type { PcapFrame, StreamPattern } from '@/types/pcap';

/** 判定周期性的最小样本数 */
const MIN_SAMPLES = 8;
/** 周期抖动容忍比：jitter / period 超过该值视为非周期 */
const JITTER_RATIO_MAX = 0.35;

function stats(deltas: number[]): { mean: number; sd: number } {
  if (!deltas.length) return { mean: 0, sd: 0 };
  const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
  const varr = deltas.reduce((a, b) => a + (b - mean) ** 2, 0) / deltas.length;
  return { mean, sd: Math.sqrt(varr) };
}

/**
 * 抗故障段的节奏估计。
 * 真实音频/媒体流是「大部分正常 + 偶发卡顿」，若直接用全体 Δt 算标准差，
 * 少数 80ms 卡顿会把抖动比推到阈值外，导致整条流被判为非周期——正常段的节奏被故障掩盖。
 * 因此以中位 Δt 为基准，只保留落在基准 ±50% 内的样本估计周期与抖动，
 * 被剔除的离群间隔单独计数（outliers），供上层判断「周期流 + 卡顿」而非「非周期流」。
 */
function robustCadence(deltas: number[]): { period: number; sd: number; ratio: number; outliers: number } {
  if (!deltas.length) return { period: 0, sd: 0, ratio: 1, outliers: 0 };
  const sorted = [...deltas].sort((a, b) => a - b);
  const median = sorted[Math.floor(sorted.length / 2)];
  if (median <= 0) return { period: 0, sd: 0, ratio: 1, outliers: 0 };
  const lo = median * 0.5, hi = median * 1.5;
  const inliers = deltas.filter((d) => d >= lo && d <= hi);
  const outliers = deltas.length - inliers.length;
  // 内点不足一半 → 节奏本身不成立
  if (inliers.length < Math.max(3, Math.ceil(deltas.length * 0.5))) {
    return { period: median, sd: 0, ratio: 1, outliers };
  }
  const { mean, sd } = stats(inliers);
  return { period: mean, sd, ratio: mean > 0 ? sd / mean : 1, outliers };
}

function confidenceOf(score: number): StreamPattern['confidence'] {
  return score >= 0.8 ? 'high' : score >= 0.5 ? 'medium' : 'low';
}

/** 模式 A：同一 UDP 端口对（双向合并）的发送节奏 */
function detectUdpStreams(frames: PcapFrame[]): StreamPattern[] {
  const byPair = new Map<string, { frames: PcapFrame[]; up: number; down: number; endpoint: string }>();
  for (const f of frames) {
    if (f.ipProto !== 17 || !f.srcIP || !f.dstIP || f.srcPort === undefined || f.dstPort === undefined) continue;
    // 端口对归一化：小端口在前，保证双向落到同一 key
    const a = `${f.srcIP}:${f.srcPort}`, b = `${f.dstIP}:${f.dstPort}`;
    const key = a < b ? `${a}|${b}` : `${b}|${a}`;
    let e = byPair.get(key);
    if (!e) { e = { frames: [], up: 0, down: 0, endpoint: `${a} → ${b}/udp` }; byPair.set(key, e); }
    e.frames.push(f);
    if (f.dir === 'ul') e.up++; else if (f.dir === 'dl') e.down++;
  }

  const out: StreamPattern[] = [];
  for (const [key, e] of byPair) {
    if (e.frames.length < MIN_SAMPLES) continue;
    const ts = e.frames.map((f) => f.tsMs).sort((x, y) => x - y);
    const deltas: number[] = [];
    for (let i = 1; i < ts.length; i++) {
      const d = ts[i] - ts[i - 1];
      if (d > 0) deltas.push(d);
    }
    if (deltas.length < MIN_SAMPLES - 1) continue;
    const { period, sd, ratio, outliers } = robustCadence(deltas);
    if (period <= 0) continue;
    if (ratio > JITTER_RATIO_MAX) continue;
    // 置信度：样本量 + 节奏稳定性 + 双向性；离群间隔（卡顿）越多置信度越低
    const sampleScore = Math.min(1, e.frames.length / 40);
    const stableScore = Math.max(0, 1 - ratio / JITTER_RATIO_MAX);
    const biScore = e.up > 0 && e.down > 0 ? 1 : 0.6;
    const outlierPenalty = 1 - Math.min(0.4, (outliers / deltas.length) * 0.8);
    const score = (sampleScore * 0.3 + stableScore * 0.5 + biScore * 0.2) * outlierPenalty;
    out.push({
      id: `sp_udp_${key.replace(/[^a-zA-Z0-9]/g, '_')}`,
      flowId: `${e.frames[0].staMac}>${e.frames[0].apMac}`,
      mode: 'A',
      detector: 'udp.stream',
      periodMs: Math.round(period),
      jitterMs: Math.round(sd * 10) / 10,
      confidence: confidenceOf(score),
      confidenceScore: Math.round(score * 100) / 100,
      samples: e.frames.length,
      bidirectional: e.up > 0 && e.down > 0,
      endpoint: e.endpoint,
    });
  }
  return out;
}

/** 模式 B：按 STA×方向 的发送节奏 + 帧长签名（无应用层可见性时的兜底） */
function detectCadence(frames: PcapFrame[]): StreamPattern[] {
  const byDir = new Map<string, PcapFrame[]>();
  for (const f of frames) {
    if (!f.staMac || !f.apMac || !f.dir || f.dir === 'unknown') continue;
    if (f.fcType !== 2) continue; // 只看数据帧
    const key = `${f.staMac}|${f.apMac}|${f.dir}`;
    if (!byDir.has(key)) byDir.set(key, []);
    byDir.get(key)!.push(f);
  }

  const out: StreamPattern[] = [];
  for (const [key, list] of byDir) {
    if (list.length < MIN_SAMPLES) continue;
    const sorted = [...list].sort((a, b) => a.tsMs - b.tsMs);
    const deltas: number[] = [];
    for (let i = 1; i < sorted.length; i++) {
      const d = sorted[i].tsMs - sorted[i - 1].tsMs;
      if (d > 0) deltas.push(d);
    }
    if (deltas.length < MIN_SAMPLES - 1) continue;
    const { period, sd, ratio, outliers } = robustCadence(deltas);
    if (period <= 0) continue;
    if (ratio > JITTER_RATIO_MAX) continue;

    // 帧长签名：长度众数占比，越高越像固定报文周期流
    const lenCount = new Map<number, number>();
    for (const f of sorted) lenCount.set(f.capturedLen, (lenCount.get(f.capturedLen) ?? 0) + 1);
    const modeLen = Math.max(...lenCount.values());
    const lenRatio = modeLen / sorted.length;
    if (lenRatio < 0.5) continue; // 帧长离散 → 不像周期流

    const [sta, ap, dir] = key.split('|');
    const sampleScore = Math.min(1, sorted.length / 40);
    const stableScore = Math.max(0, 1 - ratio / JITTER_RATIO_MAX);
    const outlierPenalty = 1 - Math.min(0.4, (outliers / deltas.length) * 0.8);
    const score = (sampleScore * 0.35 + stableScore * 0.4 + lenRatio * 0.25) * outlierPenalty;
    out.push({
      id: `sp_cad_${key.replace(/[^a-zA-Z0-9]/g, '_')}`,
      flowId: `${sta}>${ap}`,
      mode: 'B',
      detector: 'cadence',
      periodMs: Math.round(period),
      jitterMs: Math.round(sd * 10) / 10,
      confidence: confidenceOf(score),
      confidenceScore: Math.round(score * 100) / 100,
      samples: sorted.length,
      bidirectional: false,
      endpoint: `${sta} ${dir === 'ul' ? '↑' : '↓'} ${ap} · 帧长 ${[...lenCount.entries()].sort((a, b) => b[1] - a[1])[0][0]}B`,
    });
  }
  return out;
}

/** 主入口：双向探测（A 优先，B 兜底），按置信度降序 */
export function detectStreamPatterns(frames: PcapFrame[]): StreamPattern[] {
  const a = detectUdpStreams(frames);
  const b = detectCadence(frames);
  // 同一 flow 已有模式 A 结论时，模式 B 只作为补充（不重复报同一流）
  const aFlows = new Set(a.map((p) => p.flowId));
  const merged = [...a, ...b.filter((p) => !aFlows.has(p.flowId))];
  return merged.sort((x, y) => y.confidenceScore - x.confidenceScore);
}
