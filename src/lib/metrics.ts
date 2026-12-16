// ============ P0-3 Δt 指标与分级：偏差 d / RFC 3550 J / 30-60ms 双口径 / 疑似-确认套包 ============
// 定位：套包（packet bunching）是 Wi-Fi 排障的高频结论，但「多慢算慢」必须双口径：
// 30ms 口径命中只算「疑似」，60ms 口径命中才算「确认」，避免把正常抖动误判成故障。
import type { PcapFrame, DeltaMetrics } from '@/types/pcap';

/** 双口径阈值（ms） */
export const THRESHOLD_SUSPECT_MS = 30;
export const THRESHOLD_CONFIRM_MS = 60;

/** 剔除 retry 位与重复帧（同 STA/方向/长度/时间戳过近视为重复） */
export function excludeRetryAndDup(frames: PcapFrame[]): { kept: PcapFrame[]; excluded: number } {
  const kept: PcapFrame[] = [];
  let excluded = 0;
  const lastByKey = new Map<string, { ts: number; len: number }>();
  for (const f of frames) {
    if (f.retry) { excluded++; continue; }
    const key = `${f.staMac}|${f.dir}`;
    const prev = lastByKey.get(key);
    // 同 key 且长度相同、时间差 < 2ms → 视为重复帧
    if (prev && prev.len === f.capturedLen && Math.abs(f.tsMs - prev.ts) < 2) { excluded++; continue; }
    lastByKey.set(key, { ts: f.tsMs, len: f.capturedLen });
    kept.push(f);
  }
  return { kept, excluded };
}

/**
 * 计算 Δt 指标。
 * @param frames 已按时间升序的帧
 * @param expectedPeriodMs 期望周期（来自周期流识别；缺省用中位 Δt 作为基准）
 */
export function computeDeltaMetrics(frames: PcapFrame[], expectedPeriodMs?: number): DeltaMetrics {
  const { kept, excluded } = excludeRetryAndDup(frames);
  const ts = kept.map((f) => f.tsMs).sort((a, b) => a - b);
  const deltas: number[] = [];
  for (let i = 1; i < ts.length; i++) {
    const d = ts[i] - ts[i - 1];
    if (d > 0) deltas.push(d);
  }
  if (!deltas.length) {
    return { samples: 0, meanMs: 0, meanDeviationMs: 0, jitterMs: 0, over30: 0, over60: 0, suspected: 0, confirmed: 0, excluded };
  }

  const mean = deltas.reduce((a, b) => a + b, 0) / deltas.length;
  // 期望周期：显式传入优先，否则用中位数（抗离群）
  const sortedD = [...deltas].sort((a, b) => a - b);
  const median = sortedD[Math.floor(sortedD.length / 2)];
  const expected = expectedPeriodMs && expectedPeriodMs > 0 ? expectedPeriodMs : median;

  // Δt 偏差 d = |Δt - 期望周期|
  const meanDeviation = deltas.reduce((a, b) => a + Math.abs(b - expected), 0) / deltas.length;

  // RFC 3550 抖动 J：J += (|D(i-1,i)| - J) / 16，D 为相邻到达间隔差
  let jitter = 0;
  for (let i = 1; i < deltas.length; i++) {
    const d = Math.abs(deltas[i] - deltas[i - 1]);
    jitter += (d - jitter) / 16;
  }

  const over30 = deltas.filter((d) => d > THRESHOLD_SUSPECT_MS).length;
  const over60 = deltas.filter((d) => d > THRESHOLD_CONFIRM_MS).length;

  return {
    samples: deltas.length,
    meanMs: Math.round(mean * 10) / 10,
    meanDeviationMs: Math.round(meanDeviation * 10) / 10,
    jitterMs: Math.round(jitter * 10) / 10,
    over30,
    over60,
    // 疑似 = 30ms 口径命中但未达 60ms；确认 = 60ms 口径命中
    suspected: over30 - over60,
    confirmed: over60,
    excluded,
  };
}

/** 分级：由确认/疑似比例给出结论等级 */
export function gradeDelta(m: DeltaMetrics): { level: 'ok' | 'suspected' | 'confirmed'; text: string } {
  if (!m.samples) return { level: 'ok', text: '样本不足，无法判定' };
  const confirmRatio = m.confirmed / m.samples;
  const suspectRatio = (m.confirmed + m.suspected) / m.samples;
  if (confirmRatio >= 0.1) {
    return { level: 'confirmed', text: `确认套包：${m.confirmed}/${m.samples} 个间隔 >60ms（${(confirmRatio * 100).toFixed(1)}%）` };
  }
  if (suspectRatio >= 0.1) {
    return { level: 'suspected', text: `疑似套包：${m.suspected}/${m.samples} 个间隔 >30ms 未达 60ms` };
  }
  return { level: 'ok', text: `节奏正常：抖动 J=${m.jitterMs}ms，偏差 d=${m.meanDeviationMs}ms` };
}
