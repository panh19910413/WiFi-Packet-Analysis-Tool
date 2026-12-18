// ============ AP 空口资源利用率分析器 ============
// 定位：多 STA 单 AP 满 airtime 场景下，「利用率百分比」必须能解释成时间预算。
// 单帧时长按 radiotap 实测速率折算，并把 SIFS+ACK/BA、管理帧、控制帧、重传全部计入空口；
// 旧版固定 65/6.5Mbps 模型会把低速小包严重低估，看到 100% 也不知道底数。
import type { PcapFrame, ApUtilization } from '@/types/pcap';
import { freqToBand, freqOfChannel } from './pcap-parser';
import { overlapRatio } from './channel-overlap';

/** 帧 → 工作频段（优先已解析字段，回退按信道号换算） */
function freqToBandOf(f: PcapFrame): '2.4G' | '5G' | '6G' | undefined {
  if (f.channelFreqMHz) return freqToBand(f.channelFreqMHz);
  if (!f.channel) return undefined;
  if (f.channel === 14 || (f.channel >= 1 && f.channel <= 13)) return '2.4G';
  if (f.channel >= 34 && f.channel <= 233) return '5G';
  return undefined;
}

const isMgmt = (f: PcapFrame) => f.fcType === 0;

// ---------- 空口时长精算 ----------
/** 802.11n 单流 MCS0–31 在 20MHz/LGI 下的速率（Mbps）；MCS32 是 40MHz 复制模式，按 MCS0 处理 */
const HT_MCS_20 = [
  6.5, 13, 19.5, 26, 39, 52, 58.5, 65,
  13, 26, 39, 52, 78, 104, 117, 130,
  19.5, 39, 58.5, 78, 117, 156, 175.5, 195,
  26, 52, 78, 104, 156, 208, 234, 260,
];

/** SIFS 与一次 ACK / BlockAck 的典型空口时间（µs，含前导） */
const SIFS_US = 16;
const ACK_US = 24;
const BA_US = 32;
/** 控制帧（ACK/BA/CTS/RTS）单帧典型时长：这类帧本身也占空口，旧模型完全没计 */
const CTL_US = 48;

/** 前端开销（µs）：Legacy 20 / HT-mixed 36 / VHT 40 */
function preambleUs(f: PcapFrame): number {
  const bw = f.chanWidthMHz ?? 20;
  if (bw >= 80) return 40;
  if (f.mcsKnown || (f.rateKbps ?? 0) > 54000) return 36;
  return 20;
}

/** 单帧发送速率（Mbps）：radiotap 实测优先，其次 MCS 表，最后按帧类型/长度给典型值 */
function txRateMbps(f: PcapFrame): number {
  if (f.rateKbps && f.rateKbps > 0) return f.rateKbps / 1000;
  if (f.mcsKnown && f.mcsIndex !== undefined) {
    const bw = f.chanWidthMHz ?? 20;
    // 相对 20MHz 单流的带宽增益（40MHz≈2.08x、80MHz≈4.34x，均为单空间流近似）
    const scale = bw >= 80 ? 4.34 : bw >= 40 ? 2.08 : 1;
    return (HT_MCS_20[f.mcsIndex & 0x1f] ?? 65) * scale;
  }
  // 回退：仅影响缺 rate/MCS 字段的抓包（如部分合成样本）
  const bytes = f.originalLen || f.capturedLen;
  if (f.fcType === 0) return 6.5;
  if (f.fcType === 1) return 24;
  return bytes < 220 ? 24 : bytes < 700 ? 65 : 144;
}

/**
 * 单帧空口占用时间（µs）。
 * 组成：前导/PLCP 头 + 按实测速率折算的传输时间 + 一次响应开销（SIFS + ACK/BA）。
 * 重传帧实际占用两次发送，按 2 倍计——否则满 airtime 下重传的压力会被系统性低估。
 */
function frameAirtimeUs(f: PcapFrame): number {
  const bytes = f.originalLen || f.capturedLen;
  const rate = Math.max(1, txRateMbps(f));
  // bytes*8 kbit ÷ Mbps = µs
  let us = preambleUs(f) + (bytes * 8) / rate;
  if (f.retry) us *= 2;
  if (f.fcType === 2) us += SIFS_US + (f.order ? BA_US : ACK_US);
  else if (isMgmt(f) || f.fcType === 1) us += CTL_US;
  return us;
}

/** Jain's fairness index over per-STA airtime（不是帧数：帧数相同的小包与大包占用天差地别） */
function jainFairness(values: number[]): number {
  if (values.length < 2) return 1;
  const sum = values.reduce((a, b) => a + b, 0);
  const sumSq = values.reduce((a, b) => a + b * b, 0);
  if (sumSq === 0) return 1;
  return (sum * sum) / (values.length * sumSq);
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
  // 预扫描：控制帧没有 BSSID 字段，只能靠 RA（addr1）反查它属于哪个 BSS；
  // 不归属就会把 ACK/BA 这部分空口时间整块丢掉，满 airtime 场景下偏差很明显。
  const staToAp = new Map<string, string>();
  const apSet = new Set<string>();
  for (const f of frames) {
    if (f.fcType !== 2 || !f.staMac || !f.apMac) continue;
    apSet.add(f.apMac);
    if (!staToAp.has(f.staMac)) staToAp.set(f.staMac, f.apMac);
  }
  const ctrlApOf = (f: PcapFrame): string | undefined => {
    const ra = f.addr1;
    if (!ra) return undefined;
    if (apSet.has(ra)) return ra;
    return staToAp.get(ra);
  };

  interface StaAcc { frames: number; air: number; retry: number }
  interface Acc {
    /** 累计空口时间（µs） */
    airtime: number; total: number; retry: number; mgmt: number; bytes: number;
    byCat: { data: number; retry: number; mgmt: number; ctrl: number };
    stas: Map<string, StaAcc>;
    channels: Map<number, number>; ssids: Set<string>;
    /** bucket(500ms) → 该桶累计空口时间（µs） */
    buckets: Map<number, number>;
    bands: Map<'2.4G' | '5G' | '6G', number>;
    /** radiotap 信道带宽投票：宽信道会覆盖邻信道，邻区判定必须带带宽，不能只看信道号 */
    widths: Map<number, number>;
    /** 信号强度累计（dBm）：邻区列表用平均值提示「谁离得更近」 */
    signalSum: number; signalCount: number;
    pmfRequired: boolean; pmfCapable: boolean;
    firstTs: number; lastTs: number;
  }
  const map = new Map<string, Acc>();

  for (const f of frames) {
    const isData = f.fcType === 2;
    const isCtl = f.fcType === 1;
    if (!isData && !isMgmt(f) && !isCtl) continue; // 扩展帧（type=3）不计入空口预算
    const ap = isCtl ? ctrlApOf(f) : f.apMac ?? (isMgmt(f) ? f.addr2 : undefined);
    if (!ap) continue;
    if (apFilter && !apFilter.has(ap)) continue;
    let a = map.get(ap);
    if (!a) {
      a = {
        airtime: 0, total: 0, retry: 0, mgmt: 0, bytes: 0,
        byCat: { data: 0, retry: 0, mgmt: 0, ctrl: 0 },
        stas: new Map(), channels: new Map(), ssids: new Set(), buckets: new Map(), bands: new Map(),
        widths: new Map(), signalSum: 0, signalCount: 0,
        pmfRequired: false, pmfCapable: false, firstTs: f.tsMs, lastTs: f.tsMs,
      };
      map.set(ap, a);
    }
    const us = frameAirtimeUs(f);
    a.airtime += us;
    a.total++;
    a.bytes += f.originalLen || f.capturedLen;
    a.byCat[isData ? (f.retry ? 'retry' : 'data') : isMgmt(f) ? 'mgmt' : 'ctrl'] += us;
    if (f.retry) a.retry++;
    if (isMgmt(f)) a.mgmt++;
    if (isData && f.staMac) {
      const s = a.stas.get(f.staMac) ?? { frames: 0, air: 0, retry: 0 };
      s.frames++;
      s.air += us;
      if (f.retry) s.retry++;
      a.stas.set(f.staMac, s);
    }
    if (f.channel) a.channels.set(f.channel, (a.channels.get(f.channel) ?? 0) + 1);
    if (f.chanWidthMHz) a.widths.set(f.chanWidthMHz, (a.widths.get(f.chanWidthMHz) ?? 0) + 1);
    if (f.signalDbmHint !== undefined && f.signalDbmHint !== 0) { a.signalSum += f.signalDbmHint; a.signalCount++; }
    if (f.ssid) a.ssids.add(f.ssid);
    const bd = f.band ?? freqToBandOf(f);
    if (bd) a.bands.set(bd, (a.bands.get(bd) ?? 0) + 1);
    if (f.pmfRequired) a.pmfRequired = true;
    else if (f.pmfCapable) a.pmfCapable = true;
    a.firstTs = Math.min(a.firstTs, f.tsMs);
    a.lastTs = Math.max(a.lastTs, f.tsMs);
    const bk = Math.floor(f.tsMs / 500);
    a.buckets.set(bk, (a.buckets.get(bk) ?? 0) + us);
  }

  // ---- BSS 地理画像：邻区竞争按「中心频点 + 带宽」算占频重叠，不能只比信道号 ----
  const pick = <T,>(m: Map<T, number>): T | undefined => {
    let best = 0; let k: T | undefined;
    for (const [key, n] of m) if (n > best) { best = n; k = key; }
    return k;
  };
  interface BssGeo {
    bssid: string; ssid?: string; channel?: number; freq?: number;
    width: number; airtimeMs: number; frames: number; signal?: number;
  }
  const geos: BssGeo[] = [...map.entries()].map(([bssid, a]) => {
    const ch = pick(a.channels);
    return {
      bssid,
      ssid: [...a.ssids][0],
      channel: ch,
      freq: ch !== undefined ? freqOfChannel(ch) : undefined,
      width: pick(a.widths) ?? 20,
      airtimeMs: a.airtime / 1000,
      frames: a.total,
      signal: a.signalCount ? a.signalSum / a.signalCount : undefined,
    };
  });

  /**
   * 目标 AP 的邻区：占频区间重叠 > 0 的其他 BSS，按可见空口时间降序（最多 8 条）。
   * 只看信道号会把「40/80MHz 宽信道覆盖相邻窄信道」和「2.4G 相邻信道」这两类真实竞争判成无邻区。
   */
  const neighborsOf = (self: BssGeo, spanMs: number): NonNullable<ApUtilization['neighbors']> => {
    if (self.freq === undefined) return [];
    const list: NonNullable<ApUtilization['neighbors']> = [];
    for (const g of geos) {
      if (g.bssid === self.bssid || g.freq === undefined) continue;
      const ov = overlapRatio(self.freq, self.width, g.freq, g.width);
      if (ov <= 0) continue;
      list.push({
        bssid: g.bssid,
        ssid: g.ssid,
        channel: g.channel,
        overlapPct: Math.round(ov * 100),
        kind: ov >= 0.999 ? 'co-channel' : 'adjacent',
        airtimeMs: Math.round(g.airtimeMs * 10) / 10,
        frames: g.frames,
        sharePct: Math.round((g.airtimeMs / spanMs) * 1000) / 10,
        signalDbm: g.signal !== undefined ? Math.round(g.signal) : undefined,
      });
    }
    return list.sort((x, y) => y.airtimeMs - x.airtimeMs).slice(0, 8);
  };

  const out: ApUtilization[] = [];
  for (const [ap, a] of map) {
    const spanMs = Math.max(1, a.lastTs - a.firstTs);
    const airtimeMs = a.airtime / 1000;
    const util = Math.min(100, (airtimeMs / spanMs) * 100);
    const retryPct = a.total ? (a.retry / a.total) * 100 : 0;
    // 空口时间预算各项占比：以「统计窗口」为分母，四项 + 空闲合计 100%，
    // 否则利用率只有 8% 时四项仍合计 100%，加空闲后凭空超过 100%
    const shareOfWindow = (us: number) => Math.round((us / 1000 / spanMs) * 1000) / 10;
    // per-STA / 管理帧占比以「总空口时间」为分母，回答的是「这块时间被谁拿走」
    const shareOfAir = (us: number) => (a.airtime ? Math.round((us / a.airtime) * 1000) / 10 : 0);

    const staShares = [...a.stas.entries()]
      .map(([staMac, s]) => ({
        staMac,
        frames: s.frames,
        airtimeMs: Math.round((s.air / 1000) * 10) / 10,
        sharePct: a.airtime ? Math.round((s.air / a.airtime) * 1000) / 10 : 0,
        avgFrameUs: Math.round(s.air / Math.max(1, s.frames)),
        retryPct: s.frames ? Math.round((s.retry / s.frames) * 1000) / 10 : 0,
      }))
      .sort((x, y) => y.airtimeMs - x.airtimeMs);

    const fairness = jainFairness(staShares.map((s) => s.airtimeMs));
    const basisSum = Math.round(staShares.reduce((n, s) => n + s.airtimeMs, 0));
    const basisSqSum = Math.round(staShares.reduce((n, s) => n + s.airtimeMs * s.airtimeMs, 0));
    const fairnessBasis = staShares.slice(0, 12);

    const throughputKbps = (a.bytes * 8) / (spanMs / 1000) / 1000;
    // 主导信道（已在 BSS 地理画像里算过，直接复用）
    const geo = geos.find((g) => g.bssid === ap)!;
    const channel = geo.channel;
    // 主导频段（按帧数投票，已在主循环内累计）
    let band: '2.4G' | '5G' | '6G' | undefined; let bb = 0;
    for (const [b, n] of a.bands) if (n > bb) { bb = n; band = b; }
    // 邻区竞争：本 AP 的空口数字里，有一部分其实是被别的 BSS 抢走的介质时间
    const neighbors = neighborsOf(geo, spanMs);
    const foreignMs = neighbors.reduce((n, x) => n + x.airtimeMs, 0);
    const contentionMs = airtimeMs + foreignMs;
    // 同信道 BSS 数保持旧口径（严格同信道），邻区明细另见 neighbors
    const co = channel === undefined ? 0 : Math.max(0, geos.filter((g) => g.bssid !== ap && g.channel === channel).length);
    // 趋势线（最多 40 点，归一化到 %）：每桶 500ms，µs → %
    const bucketKeys = [...a.buckets.keys()].sort((x, y) => x - y);
    const timeline: Array<[number, number]> = [];
    const step = Math.max(1, Math.ceil(bucketKeys.length / 40));
    for (let i = 0; i < bucketKeys.length; i += step) {
      const k = bucketKeys[i];
      const pct = Math.min(100, (a.buckets.get(k)! / 1000 / 500) * 100);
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
      fairnessStaCount: staShares.length,
      fairnessBasisSum: basisSum,
      fairnessBasisSqSum: basisSqSum,
      airtimeBudget: {
        dataPct: shareOfWindow(a.byCat.data),
        retryPct: shareOfWindow(a.byCat.retry),
        mgmtPct: shareOfWindow(a.byCat.mgmt),
        ctrlPct: shareOfWindow(a.byCat.ctrl),
        idlePct: Math.max(0, Math.round((100 - util) * 10) / 10),
        windowMs: Math.round(spanMs),
      },
      assocStas: a.stas.size,
      // 管理帧开销改按空口时间口径（旧版按帧数，会把大量短 Beacon 的占用算低）
      mgmtOverheadPct: shareOfAir(a.byCat.mgmt),
      throughputKbps: Math.round(throughputKbps),
      coChannelBssids: co,
      neighbors,
      interferencePct: Math.min(100, Math.round((foreignMs / spanMs) * 1000) / 10),
      selfSharePct: contentionMs > 0 ? Math.round((airtimeMs / contentionMs) * 1000) / 10 : 100,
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
