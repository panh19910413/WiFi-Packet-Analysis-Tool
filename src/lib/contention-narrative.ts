// ============ 单次干扰事件的时间叙事：谁抢、谁重传、何时释放、谁接力 ============
// 定位：AP 级邻区统计只能说明「这个 BSS 长期被谁分走空口」，回答不了排障现场问的
// 「刚才这一次卡顿，是哪个邻区抢的、我这条流从哪一帧开始重传、它什么时候松手、谁接上」。
// 本模块只用「事件窗口内真正采到的帧」说话：
//   · 他方帧按时间切成抢占段，给出起止时刻与起止帧号；
//   · 重传帧按 seq 回溯同流首传帧，给出「从哪一帧开始重传」；
//   · 每个抢占段给出释放判定（目标流恢复成功 / 该方停发 / 窗口结束仍未释放 / 不可判定）；
//   · 相邻不同来源的段间隔足够小判为接力，产出交接边。
// 取不到数据一律留空并写进 gaps，绝不用邻区统计或 TCP 端点信息顶替。
import type {
  ContentionHandoff, ContentionNarrative, ContentionParty, ContentionRelease,
  ContentionRetransmit, ContentionSegment, PcapFrame, StaApFlow,
} from '@/types/pcap';
import { frameAirtimeUs } from './airtime';
import { channelCenterMhz, overlapRatio } from './channel-overlap';

/** 窗口向前回溯量（ms）：重传前的竞争往往在首传前后就开始了 */
export const PREEMPT_LOOKBACK_MS = 50;
/** 窗口向后尾巴（ms）：用于捕捉「释放」的恢复帧 */
export const RELEASE_TAIL_MS = 20;
/** 同一抢占方相邻帧间隔 ≤ 该值视为同一段（ms） */
export const SEGMENT_GAP_MS = 10;
/** 相邻两段间隔 ≤ 该值且来源不同视为接力（ms） */
export const HANDOFF_GAP_MS = 20;
/** 成段门槛：帧数或持续时长任一满足即可，避免单帧噪声被当成抢占 */
export const MIN_SEGMENT_FRAMES = 3;
export const MIN_SEGMENT_MS = 2;
/** 目标流「恢复成功」要求段结束后至少静默这么久才算真的释放（ms） */
export const RELEASE_QUIET_MS = 2;
/** 窗口帧扫描上限：超出即截断并写入数据缺口，不做静默忽略 */
export const SCAN_CAP = 20_000;

/** 组播/广播地址不能当抢占方（首字节 LSB=1） */
function isGroupAddr(mac?: string): boolean {
  if (!mac) return false;
  const first = parseInt(mac.slice(0, 2), 16);
  return Number.isFinite(first) && (first & 1) === 1;
}

/** 信道中心频点：6GHz 的 ch1-13 与 2.4G 同号，必须靠 band 消歧 */
function centerMhz(ch?: number, band?: string): number | undefined {
  if (ch === undefined) return undefined;
  if (band === '6G') return 5950 + (ch - 1) * 5;
  return channelCenterMhz(ch);
}

/** 按 tsMs 取第一个 ≥ ts 的位置（frames 需已升序） */
function lowerBoundTs(frames: PcapFrame[], ts: number): number {
  let lo = 0;
  let hi = frames.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (frames[mid].tsMs < ts) lo = mid + 1; else hi = mid;
  }
  return lo;
}

function isSortedByTs(frames: PcapFrame[]): boolean {
  for (let i = 1; i < frames.length; i++) if (frames[i].tsMs < frames[i - 1].tsMs) return false;
  return true;
}

/** 取窗口中位数（信道这种离散值不能取平均） */
function modeOf(values: number[]): number | undefined {
  if (!values.length) return undefined;
  const m = new Map<number, number>();
  for (const v of values) m.set(v, (m.get(v) ?? 0) + 1);
  let best: number | undefined;
  let bestN = 0;
  for (const [v, n] of m) if (n > bestN) { bestN = n; best = v; }
  return best;
}

export interface NarrativeInput {
  /** 事件的时间与帧范围（StreamEvent 的子集） */
  event: { startMs: number; endMs: number; frameStart: number; frameEnd: number; flowId: string };
  flows: StaApFlow[];
  frames: PcapFrame[];
  byIdx: Map<number, PcapFrame>;
}

interface RawSegment {
  party: ContentionParty;
  frames: PcapFrame[];
  airtimeUs: number;
}

/**
 * 计算单次事件的抢占段与四问答。
 * 纯函数：不修改入参帧对象，不依赖 store，可在流式/多文件会话下直接复用。
 */
export function computeContentionNarrative(input: NarrativeInput): ContentionNarrative {
  const { event, flows, frames, byIdx } = input;
  const gaps: string[] = [];
  const [staMac, apMac] = event.flowId.split('>');
  const flow = flows.find((x) => x.id === event.flowId);
  const sorted = isSortedByTs(frames) ? frames : [...frames].sort((a, b) => a.tsMs - b.tsMs);

  // ---------- 1. 事件内重传帧：按时间取第一个，并回溯同流首传 ----------
  const retries: PcapFrame[] = [];
  for (let i = event.frameStart; i <= event.frameEnd && i - event.frameStart < SCAN_CAP; i++) {
    const f = byIdx.get(i);
    if (f && (f.retry || f.status.includes('retry-bit'))) retries.push(f);
  }
  retries.sort((a, b) => a.tsMs - b.tsMs);
  const firstRetry = retries[0];
  const firstAttempt = firstRetry ? findFirstAttempt(sorted, firstRetry) : undefined;

  // ---------- 2. 窗口 ----------
  const startMs = Math.min(event.startMs - PREEMPT_LOOKBACK_MS, firstAttempt?.tsMs ?? Number.MAX_SAFE_INTEGER);
  const endMs = event.endMs + RELEASE_TAIL_MS;
  const from = lowerBoundTs(sorted, startMs);
  let to = lowerBoundTs(sorted, endMs);
  let scanned = to - from;
  if (scanned > SCAN_CAP) {
    to = from + SCAN_CAP;
    scanned = SCAN_CAP;
    gaps.push(`窗口内帧数超过扫描上限 ${SCAN_CAP}，仅分析前 ${SCAN_CAP} 帧，结论可能不完整`);
  }
  const windowFrames = sorted.slice(from, to);

  // 目标 BSS 的信道：取窗口内自身帧的众数
  const ownFrames = windowFrames.filter((f) => f.apMac === apMac && f.staMac === staMac);
  const targetChannel = modeOf(ownFrames.map((f) => f.channel).filter((v): v is number => v !== undefined));
  const targetBand = ownFrames.map((f) => f.band).find(Boolean);
  const targetFreq = centerMhz(targetChannel, targetBand);

  // ---------- 3. 他方帧分类 ----------
  const peerBss = new Map<string, { frames: PcapFrame[]; channel?: number; band?: ContentionParty['band'] }>();
  const sameBss = new Map<string, PcapFrame[]>();
  let crossChannel = 0;

  for (const f of windowFrames) {
    if (!f.apMac) continue;
    if (isGroupAddr(f.apMac) || isGroupAddr(f.staMac)) continue;
    // 自身流
    if (f.apMac === apMac && f.staMac === staMac) continue;
    // 同 BSS 的其他 STA：内部竞争（同一 AP 下的空口争抢）
    if (f.apMac === apMac) {
      if (!f.staMac || f.staMac === staMac) continue;
      const arr = sameBss.get(f.staMac) ?? [];
      arr.push(f);
      sameBss.set(f.staMac, arr);
      continue;
    }
    // 他方 BSS：频段不重叠的直接排除（跨信道不是干扰）
    const fFreq = centerMhz(f.channel, f.band);
    if (targetFreq !== undefined && fFreq !== undefined) {
      const ov = overlapRatio(targetFreq, 20, fFreq, f.chanWidthMHz);
      if (ov <= 0) { crossChannel++; continue; }
    }
    const slot = peerBss.get(f.apMac) ?? { frames: [], channel: f.channel, band: f.band };
    slot.frames.push(f);
    if (slot.channel === undefined) slot.channel = f.channel;
    if (slot.band === undefined) slot.band = f.band;
    peerBss.set(f.apMac, slot);
  }

  if (crossChannel > 0) gaps.push(`${crossChannel} 个他方帧与本 BSS 频段不重叠（换道/相邻信道），已排除`);

  // ---------- 4. 切段 ----------
  const raw: RawSegment[] = [];
  for (const [mac, slot] of peerBss) {
    const party = toParty('peer-bss', mac, slot.frames, slot.channel, slot.band);
    pushSegments(raw, party, slot.frames);
  }
  for (const [mac, list] of sameBss) {
    const party = toParty('same-bss-other-sta', mac, list, targetChannel, targetBand);
    pushSegments(raw, party, list);
  }

  const totalPeerUs = raw.reduce((n, s) => n + s.airtimeUs, 0);
  const segments: ContentionSegment[] = raw.map((r, i) => {
    const first = r.frames[0];
    const last = r.frames[r.frames.length - 1];
    const seg: ContentionSegment = {
      id: `cs_${r.party.mac.replace(/[^0-9a-f]/gi, '').slice(-6)}_${i}`,
      party: r.party,
      startMs: first.tsMs,
      endMs: last.tsMs,
      firstFrame: first.index,
      lastFrame: last.index,
      frames: r.frames.length,
      airtimeUs: Math.round(r.airtimeUs),
      release: { atMs: last.tsMs, frameIndex: last.index, evidence: 'unknown' },
    };
    seg.release = judgeRelease(seg, windowFrames, event.endMs, apMac, staMac);
    return seg;
  }).sort((a, b) => a.startMs - b.startMs);

  if (!segments.length) {
    gaps.push(scanned < 3
      ? `窗口内只采到 ${scanned} 帧，不足以判定抢占`
      : '窗口内未采到他方 BSS 或其他 STA 的帧（监听点不可见或该时段无外部流量）');
  }

  // ---------- 5. 接力 ----------
  const handoffs: ContentionHandoff[] = [];
  for (let i = 1; i < segments.length; i++) {
    const prev = segments[i - 1];
    const cur = segments[i];
    if (prev.party.mac === cur.party.mac) continue;
    const gapMs = cur.startMs - prev.endMs;
    if (gapMs >= -1 && gapMs <= HANDOFF_GAP_MS) {
      handoffs.push({
        fromSegmentId: prev.id, fromMac: prev.party.mac, toMac: cur.party.mac,
        atMs: cur.startMs, gapMs: Math.max(0, Math.round(gapMs)),
      });
    }
  }

  // ---------- 6. 四问答 ----------
  const top = [...segments].sort((a, b) => b.airtimeUs - a.airtimeUs)[0];
  const preemptor = top
    ? {
      segmentId: top.id,
      party: top.party,
      frames: top.frames,
      airtimeUs: top.airtimeUs,
      sharePct: totalPeerUs > 0 ? Math.round((top.airtimeUs / totalPeerUs) * 1000) / 10 : 0,
    }
    : undefined;

  let retransmit: ContentionRetransmit | undefined;
  if (firstRetry) {
    retransmit = {
      frameIndex: firstRetry.index,
      tsMs: firstRetry.tsMs,
      seq: firstRetry.seq,
      firstAttemptFrame: firstAttempt?.index,
      waitedMs: firstAttempt ? Math.max(0, Math.round(firstRetry.tsMs - firstAttempt.tsMs)) : undefined,
    };
    if (firstRetry.seq === undefined) retransmit.note = '该抓包未提供 802.11 序列号，无法回溯首传帧';
    else if (!firstAttempt) retransmit.note = '同流窗口内未找到该序列号的首传帧（可能落在抓包起点之前）';
  }

  if (import.meta.env.DEV) {
    console.log('[contention-narrative] 事件窗口', { scanned, segments: segments.length, handoffs: handoffs.length, gaps: gaps.length });
  }

  return {
    segments,
    handoffs,
    preemptor,
    retransmit,
    release: preemptor
      ? segments.find((s) => s.id === preemptor.segmentId)?.release
      : undefined,
    handoff: handoffs[0],
    window: { startMs: Math.round(startMs), endMs: Math.round(endMs) },
    scannedFrames: scanned,
    targetChannel,
    gaps,
  };
}

/** 同流同 seq、时间更早、未置重传位的最近一帧 = 这次重传的首传帧 */
function findFirstAttempt(sorted: PcapFrame[], retry: PcapFrame): PcapFrame | undefined {
  if (retry.seq === undefined) return undefined;
  const from = lowerBoundTs(sorted, retry.tsMs - 500);
  let best: PcapFrame | undefined;
  for (let i = from; i < sorted.length && sorted[i].tsMs < retry.tsMs; i++) {
    const f = sorted[i];
    if (f.seq !== retry.seq) continue;
    if (f.apMac !== retry.apMac || f.staMac !== retry.staMac) continue;
    if (f.retry) continue;
    if (!best || f.tsMs > best.tsMs) best = f;
  }
  return best;
}

function toParty(kind: ContentionParty['kind'], mac: string, list: PcapFrame[], channel?: number, band?: ContentionParty['band']): ContentionParty {
  return {
    kind, mac,
    ssid: list.find((f) => f.ssid)?.ssid,
    channel: channel ?? list.find((f) => f.channel !== undefined)?.channel,
    band: band ?? list.find((f) => f.band)?.band,
  };
}

/** 同一方相邻帧间隔 ≤ SEGMENT_GAP_MS 并入同一段，再按成段门槛过滤 */
function pushSegments(out: RawSegment[], party: ContentionParty, list: PcapFrame[]) {
  const frames = [...list].sort((a, b) => a.tsMs - b.tsMs);
  let cur: PcapFrame[] = [];
  const flush = () => {
    if (!cur.length) return;
    const dur = cur[cur.length - 1].tsMs - cur[0].tsMs;
    if (cur.length >= MIN_SEGMENT_FRAMES || dur >= MIN_SEGMENT_MS) {
      out.push({ party, frames: cur, airtimeUs: cur.reduce((n, f) => n + frameAirtimeUs(f), 0) });
    }
    cur = [];
  };
  for (const f of frames) {
    if (cur.length && f.tsMs - cur[cur.length - 1].tsMs > SEGMENT_GAP_MS) flush();
    cur.push(f);
  }
  flush();
}

/**
 * 释放判定：优先用「目标流恢复成功发送」这一最强证据；
 * 拿到目标帧不算释放——必须先有一段静默，否则那次发送是在竞争里抢到的。
 */
function judgeRelease(
  seg: ContentionSegment,
  windowFrames: PcapFrame[],
  eventEndMs: number,
  apMac: string,
  staMac: string,
): ContentionRelease {
  // ① 最强证据：段后静默期内「目标流首传成功」。
  //    重传帧不能算——它恰恰说明这次发送仍在竞争里挣扎。
  const resumed = windowFrames.find((f) =>
    f.tsMs >= seg.endMs + RELEASE_QUIET_MS
    && f.tsMs <= seg.endMs + RELEASE_TAIL_MS
    && !f.retry
    && f.apMac === apMac && f.staMac === staMac);
  if (resumed) return { atMs: Math.round(resumed.tsMs), frameIndex: resumed.index, evidence: 'target-resumed' };

  // ② 该方一直发到事件结束（段尾与事件终点没有可观察的停顿）→ 判定为未释放
  if (eventEndMs - seg.endMs <= SEGMENT_GAP_MS) {
    return { atMs: Math.round(seg.endMs), frameIndex: seg.lastFrame, evidence: 'not-released' };
  }
  // ③ 该方确已停发，但静默期内目标流没有成功帧 → 只能说「它停了」，不能说「链路恢复了」
  if (windowFrames.length >= 3) {
    return { atMs: Math.round(seg.endMs), frameIndex: seg.lastFrame, evidence: 'busy-ended' };
  }
  // ④ 样本太少：不猜
  return { atMs: Math.round(seg.endMs), frameIndex: seg.lastFrame, evidence: 'unknown' };
}
