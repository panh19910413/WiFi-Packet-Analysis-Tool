// ============ RTP 识别与音频流质量分析（纯函数，无内部依赖）============
// 多音频设备场景的核心证据链：空口指标（重传/空口时长）只能说明「介质忙」，
// 真正让用户感知到的是 RTP 层的丢包、乱序与抖动。这里把 UDP 载荷还原成
// 序列号/时间戳序列，算出可直接写进报告的量化结论。
import type { PcapFrame } from '@/types/pcap';

/** RTP 固定头 12 字节 */
export const RTP_HDR_LEN = 12;

export interface RtpHeader {
  version: number;
  padding: boolean;
  extension: boolean;
  csrcCount: number;
  marker: boolean;
  payloadType: number;
  seq: number;
  timestamp: number;
  ssrc: number;
  /** 头部总长（含 CSRC 与扩展头），载荷从这里开始 */
  headerLen: number;
}

/**
 * 从 UDP 载荷解析 RTP 头。
 * 判定条件：version=2、payloadType 落在 0-127、且载荷长度足够容纳固定头。
 * 动态载荷类型（96-127）是音频/视频的常态，静态类型（0-95）也一并接受，
 * 但要求 CSRC 数与扩展头长度不越界，避免把随机 UDP 数据误判成 RTP。
 */
export function parseRtp(p: Uint8Array): RtpHeader | undefined {
  if (p.length < RTP_HDR_LEN) return undefined;
  const version = p[0] >> 6;
  if (version !== 2) return undefined;
  const padding = !!(p[0] & 0x20);
  const extension = !!(p[0] & 0x10);
  const csrcCount = p[0] & 0x0f;
  const marker = !!(p[1] & 0x80);
  const payloadType = p[1] & 0x7f;
  const seq = (p[2] << 8) | p[3];
  const timestamp = ((p[4] << 24) | (p[5] << 16) | (p[6] << 8) | p[7]) >>> 0;
  const ssrc = ((p[8] << 24) | (p[9] << 16) | (p[10] << 8) | p[11]) >>> 0;
  let headerLen = RTP_HDR_LEN + csrcCount * 4;
  if (headerLen > p.length) return undefined;
  if (extension) {
    if (headerLen + 4 > p.length) return undefined;
    const extWords = (p[headerLen + 2] << 8) | p[headerLen + 3];
    headerLen += 4 + extWords * 4;
    if (headerLen > p.length) return undefined;
  }
  void padding;
  return { version, padding, extension, csrcCount, marker, payloadType, seq, timestamp, ssrc, headerLen };
}

/** 常见音频载荷类型名（静态 PT 与常用动态 PT 约定） */
export function rtpPayloadName(pt: number): string {
  const map: Record<number, string> = {
    0: 'PCMU', 3: 'GSM', 4: 'G723', 8: 'PCMA', 9: 'G722', 10: 'L16', 11: 'L16',
    13: 'CN', 14: 'MPA', 18: 'G729', 25: 'CelB', 26: 'JPEG', 31: 'H261',
    32: 'MPV', 33: 'MP2T', 34: 'H263',
  };
  if (map[pt]) return map[pt];
  if (pt >= 96 && pt <= 127) return `动态 PT ${pt}`;
  return `PT ${pt}`;
}

/** 单条 RTP 流的质量指标 */
export interface RtpStreamStats {
  /** 流标识：srcIP:srcPort → dstIP:dstPort / ssrc */
  key: string;
  ssrc: number;
  payloadType: number;
  srcIP?: string;
  dstIP?: string;
  srcPort?: number;
  dstPort?: number;
  /** 收到的包数 */
  packets: number;
  /** 按序列号推算的期望包数（含丢失） */
  expected: number;
  /** 丢包数 */
  lost: number;
  /** 丢包率 % */
  lossPct: number;
  /** 乱序包数（序列号回退但非重复） */
  reordered: number;
  /** 重复包数 */
  duplicated: number;
  /** RFC 3550 抖动 J（ms，按时间戳时钟频率折算） */
  jitterMs: number;
  /** 到达间隔分位（ms） */
  gapP50Ms: number;
  gapP95Ms: number;
  gapP99Ms: number;
  /** 最大到达间隔（ms） */
  maxGapMs: number;
  /** 超过阈值的连续最长间隔段（ms） */
  longestStallMs: number;
  /** 首末包时间 */
  firstTs: number;
  lastTs: number;
  /** 代表帧（丢包/抖动最严重的那一帧），用于锚定异常点 */
  anchorFrameIndex: number;
  /** 时钟频率（Hz），由时间戳增量与到达间隔估算 */
  clockRate: number;
}

/** 抖动超阈线（ms）：音频实时流超过 30ms 即开始出现可感知的卡顿 */
export const RTP_JITTER_WARN_MS = 30;
/** 丢包率告警线 % */
export const RTP_LOSS_WARN_PCT = 1;
/** 丢包率严重线 % */
export const RTP_LOSS_CRIT_PCT = 5;

interface Sample {
  f: PcapFrame;
  seq: number;
  ts: number;
  arrival: number;
}

function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[i];
}

/**
 * 从帧序列中提取 RTP 流并计算质量指标。
 * 只处理已解析出 RTP 头的帧（f.rtpSsrc 由解析阶段写入），
 * 因此本函数不依赖 pcap-parser，可被诊断引擎安全引用。
 */
export function analyzeRtpStreams(frames: PcapFrame[]): RtpStreamStats[] {
  const groups = new Map<string, Sample[]>();
  for (const f of frames) {
    if (f.rtpSsrc === undefined || f.rtpSeq === undefined || f.rtpTimestamp === undefined) continue;
    const key = `${f.srcIP ?? '?'}:${f.srcPort ?? '?'}>${f.dstIP ?? '?'}:${f.dstPort ?? '?'}/${f.rtpSsrc}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push({ f, seq: f.rtpSeq, ts: f.rtpTimestamp, arrival: f.tsMs });
  }
  const out: RtpStreamStats[] = [];
  for (const [key, list] of groups) {
    if (list.length < 2) continue;
    list.sort((a, b) => a.arrival - b.arrival);
    const first = list[0];
    const last = list[list.length - 1];

    // 序列号回绕处理：16 位序号，按到达顺序展开成单调递增的扩展序号
    let ext = first.seq;
    let prevRaw = first.seq;
    let reordered = 0;
    let duplicated = 0;
    const seen = new Set<number>([ext]);
    const extSeqs: number[] = [ext];
    for (let i = 1; i < list.length; i++) {
      const raw = list[i].seq;
      let delta = raw - prevRaw;
      if (delta > 32768) delta -= 65536;
      else if (delta < -32768) delta += 65536;
      if (delta <= 0) {
        // 回退：重复包（同一扩展序号已出现）或乱序
        const cand = ext + delta;
        if (seen.has(cand)) duplicated++;
        else reordered++;
        ext = cand;
      } else {
        ext += delta;
      }
      prevRaw = raw;
      seen.add(ext);
      extSeqs.push(ext);
    }
    const maxExt = Math.max(...extSeqs);
    const minExt = Math.min(...extSeqs);
    const expected = maxExt - minExt + 1;
    const lost = Math.max(0, expected - (list.length - duplicated));

    // 到达间隔分位
    const gaps: number[] = [];
    for (let i = 1; i < list.length; i++) gaps.push(list[i].arrival - list[i - 1].arrival);
    const sortedGaps = [...gaps].sort((a, b) => a - b);

    // RFC 3550 抖动：J += (|D| - J) / 16，D 为到达间隔差与时间戳间隔差之差
    // 时间戳单位需折算成 ms，时钟频率由「时间戳增量 / 到达间隔」中位数估算
    const ratios: number[] = [];
    for (let i = 1; i < list.length; i++) {
      const dArr = list[i].arrival - list[i - 1].arrival;
      const dTs = list[i].ts - list[i - 1].ts;
      if (dArr > 0 && dTs > 0) ratios.push(dTs / dArr);
    }
    ratios.sort((a, b) => a - b);
    // 常见音频时钟：8000 / 16000 / 48000 / 90000；取最接近的规范值，避免估算抖动
    const guess = ratios.length ? ratios[Math.floor(ratios.length / 2)] : 8;
    const clockRate = [8000, 16000, 22050, 24000, 32000, 44100, 48000, 90000]
      .reduce((best, c) => (Math.abs(c - guess) < Math.abs(best - guess) ? c : best), 8000);
    let jitter = 0;
    for (let i = 1; i < list.length; i++) {
      const dArr = list[i].arrival - list[i - 1].arrival;
      const dTsMs = ((list[i].ts - list[i - 1].ts) / clockRate) * 1000;
      const d = Math.abs(dArr - dTsMs);
      jitter += (d - jitter) / 16;
    }

    // 最长停顿：连续超过 2 倍 P95 间隔的累计时长
    const p95 = percentile(sortedGaps, 95);
    const stallThreshold = Math.max(RTP_JITTER_WARN_MS, p95 * 2);
    let longestStall = 0;
    let run = 0;
    for (const g of gaps) {
      if (g > stallThreshold) { run += g; longestStall = Math.max(longestStall, run); }
      else run = 0;
    }

    // 锚定帧：优先取「造成最大到达间隔」的那一帧（用户最直观的卡顿点）
    let anchor = first.f.index;
    let worst = -1;
    for (let i = 1; i < list.length; i++) {
      const g = list[i].arrival - list[i - 1].arrival;
      if (g > worst) { worst = g; anchor = list[i].f.index; }
    }

    out.push({
      key,
      ssrc: first.f.rtpSsrc!,
      payloadType: first.f.rtpPayloadType ?? 0,
      srcIP: first.f.srcIP, dstIP: first.f.dstIP,
      srcPort: first.f.srcPort, dstPort: first.f.dstPort,
      packets: list.length,
      expected,
      lost,
      lossPct: expected > 0 ? Math.round((lost / expected) * 1000) / 10 : 0,
      reordered,
      duplicated,
      jitterMs: Math.round(jitter * 10) / 10,
      gapP50Ms: Math.round(percentile(sortedGaps, 50) * 10) / 10,
      gapP95Ms: Math.round(p95 * 10) / 10,
      gapP99Ms: Math.round(percentile(sortedGaps, 99) * 10) / 10,
      maxGapMs: Math.round(worst * 10) / 10,
      longestStallMs: Math.round(longestStall),
      firstTs: first.arrival,
      lastTs: last.arrival,
      anchorFrameIndex: anchor,
      clockRate,
    });
  }
  return out.sort((a, b) => b.lossPct - a.lossPct || b.jitterMs - a.jitterMs);
}
