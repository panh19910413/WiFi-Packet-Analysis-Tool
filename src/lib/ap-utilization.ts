// ============ AP 空口资源利用率分析器 ============
// 定位：多 STA 单 AP 满 airtime 场景下，「利用率百分比」必须能解释成时间预算。
// 单帧时长按 radiotap 实测速率折算，并把 SIFS+ACK/BA、管理帧、控制帧、重传全部计入空口；
// 旧版固定 65/6.5Mbps 模型会把低速小包严重低估，看到 100% 也不知道底数。
import type { PcapFrame, ApUtilization } from '@/types/pcap';
// 频段/频点换算与空口时长都从无依赖模块取：诊断引擎要复用本文件的 AP 级聚合，
// 若继续 import pcap-parser 会形成 pcap-parser → diagnostics → 本文件 → pcap-parser 的模块环
import { overlapRatio, freqToBand, channelCenterMhz } from './channel-overlap';
import { frameAirtimeUs } from './airtime';

/** 信道号 → 中心频点（MHz）：带频点字段的帧优先用实测值 */
const freqOfChannel = (ch: number, f?: PcapFrame): number | undefined =>
  f?.channelFreqMHz ?? channelCenterMhz(ch);

/** 帧 → 工作频段（优先已解析字段，回退按信道号换算） */
function freqToBandOf(f: PcapFrame): '2.4G' | '5G' | '6G' | undefined {
  if (f.channelFreqMHz) return freqToBand(f.channelFreqMHz);
  if (!f.channel) return undefined;
  if (f.channel === 14 || (f.channel >= 1 && f.channel <= 13)) return '2.4G';
  if (f.channel >= 34 && f.channel <= 233) return '5G';
  return undefined;
}

const isMgmt = (f: PcapFrame) => f.fcType === 0;

/** 占用率统计窗口下限（ms）：不足 1s 的抓包片段按 1s 预算折算，避免单帧把利用率顶到 100% */
const MIN_WINDOW_MS = 1000;

// ---------- 空口时长精算 ----------
// 折算口径与异常标注共用 airtime.ts，避免面板显示与异常触发各用一套数字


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
    /** 数据帧条数：评级里的重传率只对它有参考意义 */
    dataFrames: number;
    byCat: { data: number; retry: number; mgmt: number; ctrl: number };
    stas: Map<string, StaAcc>;
    channels: Map<number, number>; ssids: Set<string>;
    /** 按信道分段的空口累计：跨信道跳变抓包必须分段算占用率，不能合并成一个窗口 */
    chanStats: Map<number, { air: number; frames: number; firstTs: number; lastTs: number }>;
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
  // 抓包自带独立 ACK/BA 控制帧时，数据帧不再补计一次 SIFS+ACK：
  // 否则同一段响应时间会被「数据帧补计 + ACK 帧自身」重复入账（真实抓包里 ACK 常占半数帧）
  const hasExplicitAck = frames.some((f) => f.fcType === 1 && (f.subtype === 13 || f.subtype === 9));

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
        airtime: 0, total: 0, retry: 0, mgmt: 0, bytes: 0, dataFrames: 0,
        byCat: { data: 0, retry: 0, mgmt: 0, ctrl: 0 },
        stas: new Map(), channels: new Map(), ssids: new Set(), chanStats: new Map(), buckets: new Map(), bands: new Map(),
        widths: new Map(), signalSum: 0, signalCount: 0,
        pmfRequired: false, pmfCapable: false, firstTs: f.tsMs, lastTs: f.tsMs,
      };
      map.set(ap, a);
    }
    const us = frameAirtimeUs(f, { hasExplicitAck });
    a.airtime += us;
    a.total++;
    a.bytes += f.originalLen || f.capturedLen;
    a.byCat[isData ? (f.retry ? 'retry' : 'data') : isMgmt(f) ? 'mgmt' : 'ctrl'] += us;
    if (f.retry) a.retry++;
    if (isData) a.dataFrames++;
    if (isMgmt(f)) a.mgmt++;
    if (isData && f.staMac) {
      const s = a.stas.get(f.staMac) ?? { frames: 0, air: 0, retry: 0 };
      s.frames++;
      s.air += us;
      if (f.retry) s.retry++;
      a.stas.set(f.staMac, s);
    }
    if (f.channel) {
      a.channels.set(f.channel, (a.channels.get(f.channel) ?? 0) + 1);
      const cs = a.chanStats.get(f.channel) ?? { air: 0, frames: 0, firstTs: f.tsMs, lastTs: f.tsMs };
      cs.air += us;
      cs.frames++;
      if (f.tsMs < cs.firstTs) cs.firstTs = f.tsMs;
      if (f.tsMs > cs.lastTs) cs.lastTs = f.tsMs;
      a.chanStats.set(f.channel, cs);
    }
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
    const rawSpanMs = Math.max(0, a.lastTs - a.firstTs);
    // 窗口下限 1s：几百毫秒的抓包片段里，单个高速帧就能把 airtime/片段长度 顶到 100%，
    // 直接显示「信道拥塞」是采样误差而非真实现象。窗口按 1s 兜底后，
    // 不足 1s 的会话给出的占用率是「按 1s 预算折算的估值」，并由 windowReliable=false 明示。
    const spanMs = Math.max(MIN_WINDOW_MS, rawSpanMs);
    const airtimeMs = a.airtime / 1000;
    // 跨信道跳变：同一 BSS 在多条信道上的空口时间不能相加后除以一个合并窗口，
    // 否则信道扫描/多信道轮询的抓包会把同一 AP 摊成一条失真占用率。按信道分段各算各的，
    // 标题位取最忙那一段（该 AP 在其主用信道上的真实压力），完整明细见 channelSegments。
    const channelSegments = [...a.chanStats.entries()]
      .map(([ch, s]) => {
        const segSpan = Math.max(MIN_WINDOW_MS, s.lastTs - s.firstTs);
        return {
          channel: ch,
          frames: s.frames,
          airtimeMs: Math.round((s.air / 1000) * 10) / 10,
          windowMs: Math.round(s.lastTs - s.firstTs),
          utilPct: Math.round(Math.min(100, (s.air / 1000 / segSpan) * 100) * 10) / 10,
        };
      })
      .sort((x, y) => y.utilPct - x.utilPct);
    const util = channelSegments.length ? channelSegments[0].utilPct : Math.min(100, (airtimeMs / spanMs) * 100);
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
      // 无数据帧的 BSS（只发 Beacon 的邻区 AP）重传率会算成 100%，
      // 直接把 0.1% 占用的信道误判为「繁忙」；此时只按占用率评级
      grade: gradeOf(util, a.dataFrames > 0 ? retryPct : 0),
      timeline,
      channelSegments: channelSegments.length > 1 ? channelSegments : undefined,
      windowReliable: rawSpanMs >= MIN_WINDOW_MS,
    });
  }
  if (import.meta.env.DEV) {
    // 排查用：利用率失真的第一现场（字段错位 / 速率单位 / ACK 缺失）都从这里暴露
    console.log(
      `[ap-utilization] BSS=${out.length} 帧=${frames.length} 显式ACK=${hasExplicitAck} ` +
      out.map((u) => `${u.apMac} ch${u.channel ?? '?'} util=${u.airtimeUtilPct}% 邻区=${u.interferencePct ?? 0}% 重传=${u.retryPct}% ${u.grade}`).join(' | '),
    );
  }
  return out.sort((x, y) => y.airtimeUtilPct - x.airtimeUtilPct);
}

export const GRADE_META: Record<ApUtilization['grade'], { label: string; color: string; advice: string }> = {
  excellent: { label: '空闲', color: '#34d399', advice: '信道资源充裕，可承载更多终端或高带宽业务。' },
  good: { label: '良好', color: '#38bdf8', advice: '负载正常，暂无明显瓶颈。' },
  busy: { label: '繁忙', color: '#fbbf24', advice: '空口占用偏高，建议错峰调度或引导部分 STA 漫游至邻频。' },
  congested: { label: '拥塞', color: '#f87171', advice: '信道接近饱和，重传与延迟将显著上升；建议调整信道、缩短 Beacon 周期或扩容 AP。' },
};
