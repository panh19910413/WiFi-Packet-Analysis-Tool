import { describe, it, expect } from 'vitest';
import type { AnomalyPoint, ApUtilization, PcapFrame, StaApFlow } from '@/types/pcap';
import { buildEvents } from '@/lib/event-engine';
import { attributeEvents, eventSentence, NO_ATTRIBUTION } from '@/lib/event-attribution';

const STA = 'AA:AA:AA:AA:AA:01';
const AP = 'BB:BB:BB:BB:BB:01';
const FLOW = `${STA}>${AP}`;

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
    bssid: 'CC:CC:CC:CC:CC:01', ssid: 'Neighbor-5G', channel: 36, overlapPct: 100,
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

const frames = [1, 2, 3, 4, 5, 6].map((i) => frame(i, 1000 + i * 80, {
  retry: i <= 3,
  signalDbmHint: -72 - i,
}));

function ctxOf(extra: { anomalies?: AnomalyPoint[]; flows?: StaApFlow[]; utilization?: ApUtilization[] } = {}) {
  return {
    flows: extra.flows ?? [flow],
    anomalies: extra.anomalies ?? [anomaly],
    frames,
    byIdx: new Map(frames.map((f) => [f.index, f])),
    utilization: extra.utilization ?? [util],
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

  it('空口层归因优先命中同信道邻区，并给出可核对证据', () => {
    const [e] = attributeEvents(events, ctxOf());
    expect(e.attribution).toContain('邻区');
    expect(e.attribution).toContain('Neighbor-5G');
    expect(e.evidence?.length).toBeGreaterThan(0);
    expect(e.evidence?.join(' ')).toContain('CC:CC:CC:CC:CC:01');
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
