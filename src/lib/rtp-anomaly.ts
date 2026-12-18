// ============ RTP 音频流质量结论 → 帧级异常标签 ============
// 与 contention-anomaly 同一套路：先做流级聚合，再把结论锚定到该流
// 「最直观的那一帧」（造成最大到达间隔的帧），从而复用既有的帧级异常管线，
// 自动进入异常事件表、批量导出与 CSV 报告。
import type { PcapFrame } from '@/types/pcap';
import { analyzeRtpStreams, RTP_JITTER_WARN_MS, RTP_LOSS_WARN_PCT, RTP_LOSS_CRIT_PCT, rtpPayloadName } from './rtp';

export interface RtpHit {
  /** 丢包结论（lossPct ≥ 告警线时） */
  loss?: string;
  /** 抖动结论（jitterMs ≥ 告警线时） */
  jitter?: string;
}

function lossLine(s: ReturnType<typeof analyzeRtpStreams>[number]): string {
  const parts = [
    `RTP ${rtpPayloadName(s.payloadType)} SSRC 0x${s.ssrc.toString(16)} 丢包 ${s.lost}/${s.expected}（${s.lossPct}%）`,
  ];
  if (s.reordered) parts.push(`乱序 ${s.reordered} 包`);
  if (s.duplicated) parts.push(`重复 ${s.duplicated} 包`);
  parts.push(`时钟 ${s.clockRate}Hz`);
  if (s.srcIP) parts.push(`${s.srcIP}:${s.srcPort ?? '?'} → ${s.dstIP ?? '?'}:${s.dstPort ?? '?'}`);
  return parts.join(' · ');
}

function jitterLine(s: ReturnType<typeof analyzeRtpStreams>[number]): string {
  const parts = [
    `RTP 抖动 J=${s.jitterMs}ms（告警线 ${RTP_JITTER_WARN_MS}ms）`,
    `到达间隔 P50 ${s.gapP50Ms}ms / P95 ${s.gapP95Ms}ms / P99 ${s.gapP99Ms}ms`,
    `最大间隔 ${s.maxGapMs}ms`,
  ];
  if (s.longestStallMs > 0) parts.push(`最长连续停顿 ${s.longestStallMs}ms`);
  parts.push(`共 ${s.packets} 包`);
  return parts.join(' · ');
}

/**
 * 扫描 RTP 流并给锚定帧打标。
 * 返回 Map<frameIndex, RtpHit>，由 diagnostics 在生成异常点时取量化证据。
 */
export function annotateRtp(frames: PcapFrame[]): Map<number, RtpHit> {
  const hits = new Map<number, RtpHit>();
  let streams;
  try {
    streams = analyzeRtpStreams(frames);
  } catch {
    // RTP 聚合异常不能拖垮其余检测
    return hits;
  }
  const byIdx = new Map<number, PcapFrame>();
  for (const f of frames) byIdx.set(f.index, f);
  for (const s of streams) {
    const anchor = byIdx.get(s.anchorFrameIndex);
    if (!anchor) continue;
    const hit: RtpHit = {};
    if (s.lossPct >= RTP_LOSS_WARN_PCT) {
      hit.loss = lossLine(s);
      if (!anchor.status.includes('rtp-loss')) anchor.status.push('rtp-loss');
    }
    if (s.jitterMs >= RTP_JITTER_WARN_MS) {
      hit.jitter = jitterLine(s);
      if (!anchor.status.includes('rtp-jitter')) anchor.status.push('rtp-jitter');
    }
    if (hit.loss || hit.jitter) hits.set(anchor.index, hit);
  }
  return hits;
}

/** 丢包严重度分级：≥5% 视为 critical（音频已不可用），1-5% 为 warning */
export function rtpLossSeverity(lossPct: number): 'critical' | 'warning' {
  return lossPct >= RTP_LOSS_CRIT_PCT ? 'critical' : 'warning';
}
