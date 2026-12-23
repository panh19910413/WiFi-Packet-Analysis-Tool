// ============ 单次干扰事件的时间叙事：谁抢、谁重传、何时释放、谁接力 ============
// 定位：AP 级邻区统计只能说明「这个 BSS 长期被谁分走空口」，回答不了排障现场问的
// 「刚才这一次卡顿，是哪个邻区抢的、我这条流从哪一帧开始重传、它什么时候松手、谁接上」。
// 本模块只用「事件窗口内真正采到的帧」说话：
//   · 他方帧按时间切成抢占段，切段阈值按该方自身发包节奏自适应；
//   · 因果链（首传 → 末次重传）范围内的同源帧强制并为同一次抢占；
//   · 重传帧按 seq 回溯同流首传帧，向后找 ACK / BlockAck / 下一序列号作为送达证据；
//   · 每个抢占段给出释放判定（已确认 / 未观察到释放），未确认时只报最后观测帧；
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
/**
 * 同源切段基准（ms）：既作自适应阈值下限，也在样本不足（只有一帧）时兜底。
 * 实际阈值由 adaptiveGapMs 按该方自身帧间隔中位数放大得到。
 */
export const SEGMENT_GAP_MS = 10;
/** 自适应系数：阈值 = 该方相邻帧间隔中位数 × 4 */
export const SEGMENT_GAP_FACTOR = 4;
/** 自适应上限（ms）：再稀疏的发包节奏也不该把两次独立抢占并成一段 */
export const SEGMENT_GAP_MAX_MS = 120;
/** 相邻两段间隔 ≤ 该值且来源不同视为接力（ms） */
export const HANDOFF_GAP_MS = 20;
/** 成段门槛：帧数或持续时长任一满足即可，避免单帧噪声被当成抢占 */
export const MIN_SEGMENT_FRAMES = 3;
export const MIN_SEGMENT_MS = 2;
/** 目标流「恢复成功」要求段结束后至少静默这么久才算真的释放（ms） */
export const RELEASE_QUIET_MS = 2;
/** 重传后等确认的窗口（ms）：ACK/BlockAck 通常在同一 SIFS 内返回 */
export const ACK_WINDOW_MS = 2;
/** 回溯重传链的最大跨度（ms），防止在同 seq 上无限往后找 */
export const CHAIN_SPAN_CAP_MS = 3000;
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

function median(values: number[]): number | undefined {
  if (!values.length) return undefined;
  const s = [...values].sort((a, b) => a - b);
  const mid = s.length >> 1;
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

/**
 * 自适应切段阈值：按该方自身相邻帧间隔中位数放大。
 * 发包节奏快的干扰源（3ms/帧）阈值收到 12ms；节奏慢的（60ms/帧）放到上限 120ms，
 * 这样「退避几十毫秒」不会被误判成两次独立抢占，而真正的长间隔仍能断开。
 */
export function adaptiveGapMs(sortedFrames: PcapFrame[]): number {
  const gaps: number[] = [];
  for (let i = 1; i < sortedFrames.length; i++) {
    const d = sortedFrames[i].tsMs - sortedFrames[i - 1].tsMs;
    if (d > 0) gaps.push(d);
  }
  const med = median(gaps);
  if (med === undefined) return SEGMENT_GAP_MS;
  const raw = med * SEGMENT_GAP_FACTOR;
  return Math.min(SEGMENT_GAP_MAX_MS, Math.max(SEGMENT_GAP_MS, raw));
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

/** 重传成功证据：三种可核对来源 */
interface RetransmitSuccess {
  frame: PcapFrame;
  kind: 'ack' | 'blockack' | 'next-seq';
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

  // ---------- 1. 事件内重传帧：按时间排序，并回溯同流首传 ----------
  const retries: PcapFrame[] = [];
  for (let i = event.frameStart; i <= event.frameEnd && i - event.frameStart < SCAN_CAP; i++) {
    const f = byIdx.get(i);
    if (f && (f.retry || f.status.includes('retry-bit'))) retries.push(f);
  }
  retries.sort((a, b) => a.tsMs - b.tsMs);
  const firstRetry = retries[0];
  const firstAttempt = firstRetry ? findFirstAttempt(sorted, firstRetry) : undefined;

  // 同 seq 的重传链：从首次重传起，同 seq 连续重发到哪一帧。
  // 没有序列号时不能按「seq 相等」归链（undefined === undefined 会把所有重传并成一条假链，
  // 链尾被拉到抓包末帧、因果窗口退化成整段抓包），只能以首次重传为准。
  const chainRetries = firstRetry && firstRetry.seq !== undefined
    ? retries.filter((f) => f.seq === firstRetry.seq)
    : [];
  const lastRetry = chainRetries.length ? chainRetries[chainRetries.length - 1] : firstRetry;
  const chainStartMs = firstAttempt?.tsMs ?? firstRetry?.tsMs;
  const chainEndMs = lastRetry?.tsMs;

  // ---------- 2. 因果链窗口 ----------
  // 有重传时窗口跟链走：起点覆盖首传前的竞争，终点只到链尾 + 尾巴。
  // 这样「重传之后很远的另一波突发」不会被吸进这次事件。
  let startMs: number;
  let endMs: number;
  if (firstRetry && chainStartMs !== undefined && chainEndMs !== undefined) {
    startMs = Math.min(event.startMs - PREEMPT_LOOKBACK_MS, chainStartMs - PREEMPT_LOOKBACK_MS);
    const baseEnd = chainEndMs + RELEASE_TAIL_MS;
    const success = findRetransmitSuccess(sorted, lastRetry ?? firstRetry);
    const confirmMs = success?.frame.tsMs;
    endMs = confirmMs !== undefined && confirmMs <= baseEnd + ACK_WINDOW_MS
      ? Math.max(baseEnd, confirmMs + ACK_WINDOW_MS)
      : baseEnd;
    gaps.push(`观测窗口按因果链收拢：${Math.round(startMs)}–${Math.round(endMs)}ms（首传→末次重传），链内同源干扰帧强制并为同一次抢占`);
  } else {
    startMs = event.startMs - PREEMPT_LOOKBACK_MS;
    endMs = event.endMs + RELEASE_TAIL_MS;
  }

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

  // ---------- 4. 切段（自适应阈值 + 链内强制同段） ----------
  /** 帧是否落在因果链范围内：链内的同源帧一律算同一次抢占 */
  const inChain = (f: PcapFrame): boolean =>
    chainStartMs !== undefined && chainEndMs !== undefined
    && f.tsMs >= chainStartMs && f.tsMs <= chainEndMs;

  const raw: RawSegment[] = [];
  for (const [mac, slot] of peerBss) {
    const party = toParty('peer-bss', mac, slot.frames, slot.channel, slot.band);
    pushSegments(raw, party, slot.frames, inChain);
  }
  for (const [mac, list] of sameBss) {
    const party = toParty('same-bss-other-sta', mac, list, targetChannel, targetBand);
    pushSegments(raw, party, list, inChain);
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
      release: { atMs: last.tsMs, frameIndex: last.index, evidence: 'unverified', confirmsRelease: false },
    };
    seg.release = judgeRelease(seg, windowFrames, endMs, apMac, staMac, r.frames);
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
  // 抢占方必须是「先于这次重传发生」的干扰：重传之后才出现的段与本次重传没有因果关系。
  const anchorMs = firstAttempt?.tsMs ?? firstRetry?.tsMs;
  let candidates = segments;
  if (anchorMs !== undefined) {
    candidates = segments.filter((s) => s.startMs <= anchorMs);
    if (!candidates.length && segments.length) {
      // 重传之后才出现的干扰与这次重传没有因果关系，不能拿来顶罪
      gaps.push('他方抢占段都出现在本次重传之后，未能与这次重传建立因果，本次不认定抢占方');
    }
  }
  const top = [...candidates].sort((a, b) => b.airtimeUs - a.airtimeUs)[0];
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

    if (chainRetries.length) {
      retransmit.retryCount = chainRetries.length;
      retransmit.lastRetryFrame = lastRetry?.index;
    }
    const success = findRetransmitSuccess(sorted, lastRetry ?? firstRetry);
    if (success) {
      retransmit.successFrame = success.frame.index;
      retransmit.successMs = success.frame.tsMs;
      retransmit.successKind = success.kind;
    } else {
      retransmit.successNote = '重传后窗口内未采到 ACK/BlockAck，也没有同流下一序列号的后续帧';
    }
  }

  if (import.meta.env.DEV) {
    console.log('[contention-narrative] 事件窗口', {
      scanned, segments: segments.length, handoffs: handoffs.length, gaps: gaps.length,
      success: retransmit?.successKind, release: preemptor ? segments.find((s) => s.id === preemptor.segmentId)?.release.evidence : undefined,
    });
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

/**
 * 重传成功证据：先找紧跟在链尾的 802.11 ACK / BlockAck 控制帧，
 * 找不到再看同流是否出现下一序列号的非重传帧。
 * 两者都没有就返回 undefined —— 不拿别的帧凑数。
 */
function findRetransmitSuccess(sorted: PcapFrame[], lastRetry: PcapFrame | undefined): RetransmitSuccess | undefined {
  if (!lastRetry) return undefined;
  const sender = lastRetry.apMac ?? lastRetry.addr2;
  const limit = lastRetry.tsMs + CHAIN_SPAN_CAP_MS;
  if (sender) {
    for (let i = lowerBoundTs(sorted, lastRetry.tsMs); i < sorted.length; i++) {
      const f = sorted[i];
      if (f.tsMs <= lastRetry.tsMs) continue;
      if (f.tsMs > lastRetry.tsMs + ACK_WINDOW_MS * 8) break;
      if (f.fcType !== 1) continue;
      if (f.subtype !== 13 && f.subtype !== 9) continue;
      if (f.addr1 !== sender) continue;
      return { frame: f, kind: f.subtype === 9 ? 'blockack' : 'ack' };
    }
  }
  if (lastRetry.seq === undefined) return undefined;
  const nextSeq = (lastRetry.seq + 1) % 4096;
  for (let i = lowerBoundTs(sorted, lastRetry.tsMs); i < sorted.length; i++) {
    const f = sorted[i];
    if (f.tsMs <= lastRetry.tsMs) continue;
    if (f.tsMs > limit) break;
    if (f.apMac !== lastRetry.apMac || f.staMac !== lastRetry.staMac) continue;
    if (f.retry) continue;
    if (f.seq !== nextSeq) continue;
    return { frame: f, kind: 'next-seq' };
  }
  return undefined;
}

function toParty(kind: ContentionParty['kind'], mac: string, list: PcapFrame[], channel?: number, band?: ContentionParty['band']): ContentionParty {
  return {
    kind, mac,
    ssid: list.find((f) => f.ssid)?.ssid,
    channel: channel ?? list.find((f) => f.channel !== undefined)?.channel,
    band: band ?? list.find((f) => f.band)?.band,
  };
}

/**
 * 同一方切段：阈值由该方自身帧间隔自适应得出；
 * 因果链范围内的帧强制并入当前段（干扰方退避、发信标造成的空档不算换了一次抢占）。
 */
function pushSegments(
  out: RawSegment[],
  party: ContentionParty,
  list: PcapFrame[],
  inChain: (f: PcapFrame) => boolean,
) {
  const frames = [...list].sort((a, b) => a.tsMs - b.tsMs);
  const gapMs = adaptiveGapMs(frames);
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
    if (cur.length) {
      const gap = f.tsMs - cur[cur.length - 1].tsMs;
      const keep = inChain(f) && inChain(cur[cur.length - 1]);
      if (gap > gapMs && !keep) flush();
    }
    cur.push(f);
  }
  flush();
}

/**
 * 释放判定：优先用「目标流恢复成功发送」这一最强证据；
 * 拿不到成功帧时只能说「它停了」，不能顺手宣布链路恢复。
 * 未确认的两类（still-active / unverified）一律 confirmsRelease=false，
 * 界面显示「未观察到释放 · 最后观测帧 #N」，不再把最后观测帧当释放时刻。
 */
function judgeRelease(
  seg: ContentionSegment,
  windowFrames: PcapFrame[],
  observedEndMs: number,
  apMac: string,
  staMac: string,
  partyFrames: PcapFrame[],
): ContentionRelease {
  const last = { atMs: Math.round(seg.endMs), frameIndex: seg.lastFrame };
  /** 该方自己的发包节奏（间距中位数）：用来定义「停了多久才算松手」 */
  const partyGap = median(
    partyFrames.slice(1).map((f, i) => f.tsMs - partyFrames[i].tsMs).filter((d) => d > 0),
  ) ?? SEGMENT_GAP_MS;
  const tail = Math.min(RELEASE_TAIL_MS, Math.max(SEGMENT_GAP_MS, partyGap));
  const quietFrom = seg.endMs + RELEASE_QUIET_MS;
  const after = partyFrames.filter((f) => f.tsMs >= quietFrom && f.tsMs <= observedEndMs);

  // ① 最强证据：段后静默期内「目标流首传成功」。重传帧不算——它说明还在竞争里挣扎。
  const resumed = windowFrames.find((f) =>
    f.tsMs >= quietFrom
    && f.tsMs <= observedEndMs
    && !f.retry
    && f.apMac === apMac && f.staMac === staMac);
  if (resumed) {
    return { atMs: Math.round(resumed.tsMs), frameIndex: resumed.index, evidence: 'target-resumed', confirmsRelease: true };
  }

  // ② 到窗口末端仍在发：只能说「未观察到释放」，最后观测帧要如实给出
  if (after.length || observedEndMs - seg.endMs <= tail) {
    const obs = after.length ? after[after.length - 1] : partyFrames[partyFrames.length - 1];
    return {
      atMs: Math.round(obs?.tsMs ?? seg.endMs),
      frameIndex: obs?.index ?? seg.lastFrame,
      evidence: 'still-active',
      confirmsRelease: false,
    };
  }

  // ③ 该方确已停发，且静默超过它自己的发包节奏 → 可以确认「它停手了」
  const ownInWindow = windowFrames.filter((f) => f.apMac === apMac && f.staMac === staMac).length;
  if (ownInWindow >= 2) {
    return { ...last, evidence: 'busy-ended', confirmsRelease: true };
  }
  // ④ 目标流样本不足：不猜
  return { ...last, evidence: 'unverified', confirmsRelease: false };
}
