// ============ 事件归属与归因：口径收紧后的验收 ============
// 口径变更（本轮）：空口层（retry-bit / co-channel-contention / medium-saturated）的归因
// 只认「本次事件窗口内真实采到的他方帧」。窗口里没有他方帧时写「未发现」，
// AP 级邻区/公平性统计降级为背景证据，不再拿来顶替「这次是谁抢的」。
// 因此原「优先命中同信道邻区」的用例按新口径改写，并补两条方向相反的用例。
import { describe, it, expect } from 'vitest';
import type { AnomalyPoint, ApUtilization, PcapFrame, StaApFlow } from '@/types/pcap';
import { buildEvents } from '@/lib/event-engine';
import { attributeEvents, eventSentence, NO_ATTRIBUTION } from '@/lib/event-attribution';

const STA = 'AA:AA:AA:AA:AA:01';
const AP = 'BB:BB:BB:BB:BB:01';
const FLOW = `${STA}>${AP}`;
/** 同信道邻区 BSS：既出现在 AP 级统计里，也会在窗口用例中作为真实他方帧出现 */
const NB = 'CC:CC:CC:CC:CC:01';
const NB_STA = 'CC:CC:CC:CC:CC:09';

const frame = (index: number, tsMs: number, extra: Partial<PcapFrame> = {}): PcapFrame => ({
  index, offset: 0, capturedLen: 60, originalLen: 60, tsMs, linktype: 127,
  fcType: 2, dir: 'dl', staMac: STA, apMac: AP, status: [],
  ...extra,
});

const flow: StaApFlow = {
  id: FLOW, staMac: STA, apMac: AP, ssid: 'Lab-5G', frames: [1, 2, 3, 4, 5, 6],
  upFrames: 1, downFrames: 5, bytesUp: 60, bytesDown: 300, firstTs: 1000, lastTs: 1500,
  durationMs: 500, retransmits: 3, anomalyCount: 1, healthScore: 60,
};

const util = {
  apMac: AP, ssid: 'Lab-5G', channel: 36, band: '5G',
  airtimeUtilPct: 55, retryPct: 12, fairnessIndex: 0.8, assocStas: 2,
  mgmtOverheadPct: 8, throughputKbps: 12000, coChannelBssids: 1,
  grade: 'busy', timeline: [],
  neighbors: [{
    bssid: NB, ssid: 'Neighbor-5G', channel: 36, overlapPct: 100,
    kind: 'co-channel', airtimeMs: 900, frames: 300, sharePct: 40, signalDbm: -62,
  }],
  fairnessBasis: [{ staMac: 'DD:DD:DD:DD:DD:01', frames: 120, airtimeMs: 700, sharePct: 45, avgFrameUs: 5800, retryPct: 9 }],
  airtimeBudget: { dataPct: 50, retryPct: 20, mgmtPct: 10, ctrlPct: 5, idlePct: 15, windowMs: 5000 },
  selfSharePct: 60, interferencePct: 40,
} as unknown as ApUtilization;

const anomaly: AnomalyPoint = {
  id: 'a1', flowId: FLOW, frameIndex: 2, type: 'retry-bit', severity: 'warning',
  title: '空口重传', conclusion: '重传 3/6', evidence: '重传位 3/6 帧',
  contextStart: 1, contextEnd: 6, tsMs: 1200,
};

/** 基础帧集：全部属于目标流、窗口很窄，因此窗口内「没有任何他方帧」 */
const frames = [1, 2, 3, 4, 5, 6].map((i) => frame(i, 1000 + i * 80, {
  retry: i <= 3,
  signalDbmHint: -72 - i,
}));

/**
 * 密集帧集：目标流与同信道邻区交织，用于验证「窗口内确有他方帧时点名到具体来源」。
 * 每 5ms 一帧；index 2 是 seq=100 的首传（1005ms），index 3 是同一 seq 的重传（1010ms）；
 * index 8–13 是邻区 BSS 连续 6 帧（975–1000ms，间隔 5ms，能成一整段抢占）。
 * 邻区帧必须排在首传之前：抢占要先于重传发生，才谈得上「它导致我重传」；
 * 排在首传之后会被因果过滤排除，抢占段直接归零。
 */
const denseFrames: PcapFrame[] = Array.from({ length: 40 }, (_, k) => {
  const i = k + 1;
  const peer = i >= 8 && i <= 13;
  const common: Partial<PcapFrame> = { channel: 36, band: '5G', originalLen: 400, capturedLen: 400 };
  if (peer) return frame(i, 975 + (i - 8) * 5, { ...common, apMac: NB, staMac: NB_STA, dir: 'dl' });
  return frame(i, 1000 + (i - 1) * 5, {
    ...common,
    seq: i === 2 || i === 3 ? 100 : 400 + i,
    retry: i === 3,
  });
});

function ctxOf(extra: {
  anomalies?: AnomalyPoint[];
  flows?: StaApFlow[];
  utilization?: ApUtilization[];
  frames?: PcapFrame[];
} = {}) {
  const fs = extra.frames ?? frames;
  return {
    flows: extra.flows ?? [flow],
    anomalies: extra.anomalies ?? [anomaly],
    frames: fs,
    byIdx: new Map(fs.map((f) => [f.index, f])),
    utilization: extra.utilization ?? [util],
  };
}

/** 覆盖时间与帧范围的事件：直接由 buildEvents 产出的单点事件窗口太窄，用例里显式放宽 */
function wideEvent(over: Partial<StreamEventInput> = {}): StreamEventInput {
  return {
    ...buildEvents([anomaly])[0],
    id: 'ev_wide',
    flowId: FLOW,
    frameStart: 1,
    frameEnd: 40,
    startMs: 1100,
    endMs: 1100,
    peakAtMs: 1100,
    ...over,
  };
}

describe('事件归属与归因', () => {
  const events = buildEvents([anomaly]);

  it('从 flowId 补齐 AP/STA/SSID/信道/频段', () => {
    const [e] = attributeEvents(events, ctxOf());
    expect(e.apMac).toBe(AP);
    expect(e.staMac).toBe(STA);
    expect(e.ssid).toBe('Lab-5G');
    expect(e.channel).toBe(36);
    expect(e.band).toBe('5G');
  });

  it('窗口内没有他方帧时不拿邻区统计顶替：归因写未发现，邻区只作 AP 级背景', () => {
    const [e] = attributeEvents(events, ctxOf());
    // 这是本轮收紧的核心：AP 级统计说「邻区占 40%」也不等于「这次是它抢的」
    expect(e.attribution).toBeUndefined();
    expect(eventSentence(e)).toContain(NO_ATTRIBUTION);
    // 邻区信息不能丢，但必须标明是背景而非本次事件的直接证据
    const bg = (e.evidence ?? []).join(' ');
    expect(bg).toContain('AP 级背景');
    expect(bg).toContain(NB);
  });

  it('窗口内确有他方帧时，归因点名到具体 BSSID，不用邻区统计泛化表述', () => {
    const [e] = attributeEvents([wideEvent()], ctxOf({ frames: denseFrames }));
    expect(e.attribution).toBeTruthy();
    // 无论在结论句还是证据里，都必须能读到具体来源 MAC
    expect(`${e.attribution} ${(e.evidence ?? []).join(' ')}`).toContain(NB);
    // 不得再退回「某邻区占 X%」这种没有本次帧支撑的说法
    expect(e.attribution).not.toContain('Neighbor-5G');
  });

  it('叙事挂到事件上：给出抢占段、重传起点与释放依据', () => {
    const [e] = attributeEvents([wideEvent()], ctxOf({ frames: denseFrames }));
    const n = e.contention;
    expect(n).toBeTruthy();
    expect(n!.segments.length).toBeGreaterThanOrEqual(1);
    expect(n!.preemptor?.party.mac).toBe(NB);
    // 重传起点：事件内第一个 retry 帧（index 3），并回溯到同 seq 的首传（index 2）
    expect(n!.retransmit?.frameIndex).toBe(3);
    expect(n!.retransmit?.firstAttemptFrame).toBe(2);
    // 段后目标流恢复成功发送 → 释放依据为最强证据
    expect(n!.release?.evidence).toBe('target-resumed');
  });

  it('抓包缺序列号时不编造首传帧，只给帧号与原因', () => {
    const [e] = attributeEvents(events, ctxOf());
    const r = e.contention?.retransmit;
    expect(r?.frameIndex).toBe(1);
    expect(r?.firstAttemptFrame).toBeUndefined();
    expect(r?.note).toContain('序列号');
  });

  it('受影响范围写明同 AP 其他流', () => {
    const other: StaApFlow = { ...flow, id: `EE:EE:EE:EE:EE:01>${AP}`, staMac: 'EE:EE:EE:EE:EE:01' };
    const [e] = attributeEvents(events, ctxOf({ flows: [flow, other] }));
    expect(e.impact).toContain('其他流');
  });

  it('峰值不再用持续时间冒充：重传类给出重传速率', () => {
    const [e] = attributeEvents(events, ctxOf());
    expect(e.peakUnit).toBe('帧/秒');
    expect(e.peakLabel).toBe('重传速率');
    expect(e.peakMs).not.toBe(e.durationMs);
  });

  it('没有可核对数据时归因写「未发现」，绝不留空或编造', () => {
    const bare: StreamEventInput = { ...events[0], flowId: 'X>Y', apMac: undefined, staMac: undefined };
    const [e] = attributeEvents([bare], { flows: [], anomalies: [], frames: [], utilization: [] });
    expect(e.attribution).toBeUndefined();
    expect(eventSentence(e)).toContain(NO_ATTRIBUTION);
  });

  it('结论句含类型中文名、归属与归因', () => {
    const [e] = attributeEvents(events, ctxOf());
    expect(e.summary).toContain('空口重传');
    expect(e.summary).toContain('Lab-5G');
    expect(e.summary).toContain(STA);
  });

  it('峰值密度：同一秒内的多个异常点不再等于持续时间', () => {
    const pts: AnomalyPoint[] = [
      { ...anomaly, id: 'p1', tsMs: 1000 },
      { ...anomaly, id: 'p2', tsMs: 1100 },
      { ...anomaly, id: 'p3', tsMs: 1200 },
    ];
    const [e] = buildEvents(pts);
    expect(e.durationMs).toBe(200);
    expect(e.peakMs).toBe(3);       // 3 点落在同一秒
    expect(e.peakUnit).toBe('点/秒');
  });
});

type StreamEventInput = Parameters<typeof attributeEvents>[0][number];
