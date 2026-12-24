// ============ 邻区抢占 / 介质饱和：AP 级聚合结论 → 帧级异常标签 ============
// 这两类问题原先天生是「整个 BSS 的时间预算被谁吃掉」，没有单帧能独立证明；
// 但异常事件表、批量导出、诊断报告 CSV 全都按帧锚定（AnomalyPoint.frameIndex）。
// 所以这里把 AP 级判定折算到该 AP「单帧最费空口」的那一帧上：既让结论进入统一管线，
// 又让上下文窗口正好落在真实竞争最激烈的时刻。阈值与折算口径都导出，供面板/测试对齐。
import type { PcapFrame, ApUtilization } from '@/types/pcap';
import { analyzeApUtilization } from './ap-utilization';
import { frameAirtimeUs } from './airtime';

type Ext = PcapFrame & { apMac?: string };

/** 邻区抢占触发线：可见邻区占统计窗口的比例 %。只统计本网卡听得到的邻区，是真实干扰的下界 */
export const PREEMPT_FOREIGN_PCT = 12;
/** 介质饱和触发线：本 AP 自身 + 可见邻区合计占用统计窗口的比例 % */
export const SATURATION_TOTAL_PCT = 85;

export interface ContentionHit {
  /** 该 AP 的代表帧索引（异常点挂载位置） */
  frameIndex: number;
  /** 邻区抢占的量化证据（为空表示未触发） */
  preempt?: string;
  /** 介质饱和的量化证据（为空表示未触发） */
  saturated?: string;
}

/** 邻区抢占证据：点名到具体邻区，否则「有干扰」这句话无法定位到是谁 */
function neighborLine(u: ApUtilization): string {
  const nb = u.neighbors ?? [];
  const top = nb[0];
  const parts: string[] = [];
  if (top) {
    const kind = top.kind === 'co-channel' ? '同信道' : `重叠${top.overlapPct}%`;
    parts.push(`邻区 ${top.ssid ? `${top.ssid} ` : ''}${top.bssid} ${kind} ch${top.channel ?? '?'} 占 ${top.sharePct}%`);
    if (top.signalDbm !== undefined) parts.push(`信号 ${top.signalDbm}dBm`);
  }
  parts.push(`可见邻区合计 ${u.interferencePct ?? 0}%`);
  parts.push(`本 AP 介质份额仅 ${u.selfSharePct ?? 100}%`);
  parts.push(`共 ${nb.length} 个重叠 BSS`);
  return parts.join(' · ');
}

/** 介质饱和证据：把「满了」拆成谁占了多少，顺带给出重传与公平性 */
function saturationLine(u: ApUtilization): string {
  const foreign = u.interferencePct ?? 0;
  const total = Math.min(100, Math.round((u.airtimeUtilPct + foreign) * 10) / 10);
  const parts = [`介质合计占用 ${total}%（本 AP ${u.airtimeUtilPct}% + 邻区 ${foreign}%）`];
  parts.push(`重传 ${u.retryPct}%`);
  if (u.airtimeBudget) parts.push(`空闲仅 ${u.airtimeBudget.idlePct}%`);
  if (u.fairnessStaCount && u.fairnessStaCount >= 2) parts.push(`公平性 ${u.fairnessIndex}（${u.fairnessStaCount} 个 STA）`);
  return parts.join(' · ');
}

/**
 * 判定各 AP 是否发生「邻区抢占 / 介质饱和」，并把标签打到代表帧的 status 上。
 * 返回 帧索引 → 证据文本，供 detectCore 组装异常点时替换通用证据。
 */
export function annotateContention(frames: Ext[]): Map<number, ContentionHit> {
  const hits = new Map<number, ContentionHit>();
  if (frames.length < 2) return hits;
  let util: ApUtilization[];
  try {
    util = analyzeApUtilization(frames);
  } catch {
    // 利用率聚合异常不能拖垮其余检测：宁可少这两类结论，也不能让整张异常表为空
    return hits;
  }
  // AP → 单帧空口时间最长的那一帧：它最能代表这个 BSS 抢介质付出的实际代价
  // 与利用率面板同口径：抓包自带 ACK 帧时数据帧不再补计 ACK，避免重复入账
  const hasExplicitAck = frames.some((f) => f.fcType === 1 && (f.subtype === 13 || f.subtype === 9));
  const busiest = new Map<string, { f: Ext; us: number }>();
  for (const f of frames) {
    if (!f.apMac) continue;
    const us = frameAirtimeUs(f, { hasExplicitAck });
    const cur = busiest.get(f.apMac);
    if (!cur || us > cur.us) busiest.set(f.apMac, { f, us });
  }
  for (const u of util) {
    const nb = u.neighbors ?? [];
    const foreign = u.interferencePct ?? 0;
    const preempt = nb.length > 0 && foreign >= PREEMPT_FOREIGN_PCT;
    const saturated = u.airtimeUtilPct + foreign >= SATURATION_TOTAL_PCT;
    if (!preempt && !saturated) continue;
    const anchor = busiest.get(u.apMac);
    // 只发 Beacon 的 AP 没有数据帧可挂，与 AP 总览面板同口径跳过
    if (!anchor) continue;
    const f = anchor.f;
    const hit: ContentionHit = { frameIndex: f.index };
    if (preempt) {
      hit.preempt = neighborLine(u);
      if (!f.status.includes('co-channel-contention')) f.status.push('co-channel-contention');
    }
    if (saturated) {
      hit.saturated = saturationLine(u);
      if (!f.status.includes('medium-saturated')) f.status.push('medium-saturated');
    }
    hits.set(f.index, hit);
  }
  return hits;
}
