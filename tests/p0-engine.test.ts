// ============ P0 核心算法白盒测试：目标组 / 周期流 / Δt 指标 / 事件状态机 / 切片 / 归档命名 ============
import { describe, it, expect } from 'vitest';
import type { PcapFrame, AnomalyPoint, HandshakeRecord } from '@/types/pcap';
import { detectTargetGroups, pinTargetGroup, groupSummary } from '@/lib/target-group';
import { detectStreamPatterns } from '@/lib/stream-pattern';
import { computeDeltaMetrics, gradeDelta, excludeRetryAndDup, THRESHOLD_CONFIRM_MS } from '@/lib/metrics';
import { buildEvents, eventsToJson } from '@/lib/event-engine';
import { buildSliceWindows, sliceFileName, SLICE_MIN_MS } from '@/lib/event-slice';
import { analysisRootDir, timelineName, eventFileName } from '@/lib/archive-tree';
import { verifyArchive } from '@/lib/verify';
import { checkUpgradeReadiness } from '@/lib/upgrade';

/** 构造最小帧 */
function frame(p: Partial<PcapFrame> & { index: number; tsMs: number }): PcapFrame {
  return {
    offset: 0, capturedLen: 100, originalLen: 100, linktype: 127,
    status: [], ...p,
  } as PcapFrame;
}

const AP1 = 'aa:bb:cc:00:00:01';
const AP2 = 'aa:bb:cc:00:00:02';
const STA1 = '11:22:33:44:55:01';
const STA2 = '11:22:33:44:55:02';

describe('P0-1 目标组定位', () => {
  it('按 BSSID 聚合 STA 清单并打分排序', () => {
    const frames: PcapFrame[] = [];
    let i = 1;
    // AP1：STA1 双向 100 帧 + Beacon 带 SSID
    for (let n = 0; n < 100; n++) {
      frames.push(frame({ index: i++, tsMs: 1000 + n * 10, apMac: AP1, staMac: STA1, dir: n % 2 ? 'ul' : 'dl', fcType: 2 }));
    }
    frames.push(frame({ index: i++, tsMs: 1000, apMac: AP1, ssid: 'OfficeWiFi', fcType: 0, subtype: 8 }));
    // AP2：STA2 单向 10 帧
    for (let n = 0; n < 10; n++) {
      frames.push(frame({ index: i++, tsMs: 2000 + n * 10, apMac: AP2, staMac: STA2, dir: 'dl', fcType: 2 }));
    }

    const groups = detectTargetGroups(frames);
    expect(groups).toHaveLength(2);
    expect(groups[0].bssid).toBe(AP1);
    expect(groups[0].ssid).toBe('OfficeWiFi');
    expect(groups[0].stas[0].mac).toBe(STA1);
    expect(groups[0].score).toBeGreaterThan(groups[1].score);
    expect(groups[0].mode).toBe('B'); // 无握手 → 仅观测
    expect(groupSummary(groups[0])).toContain('OfficeWiFi');
  });

  it('有完整握手时判定模式 A', () => {
    const frames = [frame({ index: 1, tsMs: 1000, apMac: AP1, staMac: STA1, dir: 'ul', fcType: 2 })];
    const hs = [{ staMac: STA1, apMac: AP1, complete: true } as HandshakeRecord];
    const groups = detectTargetGroups(frames, hs);
    expect(groups[0].mode).toBe('A');
    expect(groups[0].handshake.complete).toBe(1);
  });

  it('人工兜底置顶', () => {
    const frames = [
      frame({ index: 1, tsMs: 1000, apMac: AP1, staMac: STA1, dir: 'ul', fcType: 2 }),
      frame({ index: 2, tsMs: 1000, apMac: AP2, staMac: STA2, dir: 'ul', fcType: 2 }),
    ];
    const groups = detectTargetGroups(frames);
    const pinned = pinTargetGroup(groups, AP2);
    expect(pinned[0].bssid).toBe(AP2);
    expect(pinned[0].manual).toBe(true);
  });
});

describe('P0-2 周期流识别', () => {
  it('模式 A：稳定 UDP 端口对识别为 udp.stream', () => {
    const frames: PcapFrame[] = [];
    for (let n = 0; n < 20; n++) {
      frames.push(frame({
        index: n + 1, tsMs: 1000 + n * 20, apMac: AP1, staMac: STA1, dir: n % 2 ? 'dl' : 'ul', fcType: 2,
        ipProto: 17, srcIP: '192.168.1.50', dstIP: '10.0.0.5', srcPort: 51234, dstPort: 5000,
      }));
    }
    const ps = detectStreamPatterns(frames);
    const a = ps.find((p) => p.mode === 'A');
    expect(a).toBeDefined();
    expect(a!.detector).toBe('udp.stream');
    expect(a!.periodMs).toBe(20);
    expect(a!.bidirectional).toBe(true);
    expect(['high', 'medium']).toContain(a!.confidence);
  });

  it('模式 B：无应用层可见性时按节奏+帧长签名兜底', () => {
    const frames: PcapFrame[] = [];
    for (let n = 0; n < 20; n++) {
      frames.push(frame({ index: n + 1, tsMs: 1000 + n * 50, apMac: AP1, staMac: STA1, dir: 'ul', fcType: 2, capturedLen: 200 }));
    }
    const ps = detectStreamPatterns(frames);
    const b = ps.find((p) => p.mode === 'B');
    expect(b).toBeDefined();
    expect(b!.detector).toBe('cadence');
    expect(b!.periodMs).toBe(50);
  });

  it('随机流量不误报', () => {
    const frames: PcapFrame[] = [];
    const gaps = [3, 400, 12, 900, 55, 7, 1200, 30, 800, 2, 600, 90, 15, 300, 44];
    let t = 1000;
    gaps.forEach((g, n) => {
      t += g;
      frames.push(frame({ index: n + 1, tsMs: t, apMac: AP1, staMac: STA1, dir: 'ul', fcType: 2, capturedLen: 100 + n * 7 }));
    });
    expect(detectStreamPatterns(frames)).toHaveLength(0);
  });
});

describe('P0-3 Δt 指标与分级', () => {
  it('剔除 retry 与重复帧', () => {
    const frames = [
      frame({ index: 1, tsMs: 1000, staMac: STA1, dir: 'ul', capturedLen: 100 }),
      frame({ index: 2, tsMs: 1000.5, staMac: STA1, dir: 'ul', capturedLen: 100 }), // 重复
      frame({ index: 3, tsMs: 1010, staMac: STA1, dir: 'ul', capturedLen: 100, retry: true }), // retry
      frame({ index: 4, tsMs: 1020, staMac: STA1, dir: 'ul', capturedLen: 100 }),
    ];
    const r = excludeRetryAndDup(frames);
    expect(r.kept).toHaveLength(2);
    expect(r.excluded).toBe(2);
  });

  it('双口径：30ms 疑似 / 60ms 确认', () => {
    // 间隔：10,10,40,10,80 → >30 有 2 个（40,80），>60 有 1 个（80）
    const gaps = [10, 10, 40, 10, 80];
    let t = 1000;
    const frames = [frame({ index: 1, tsMs: t, staMac: STA1, dir: 'ul' })];
    gaps.forEach((g, n) => {
      t += g;
      frames.push(frame({ index: n + 2, tsMs: t, staMac: STA1, dir: 'ul' }));
    });
    const m = computeDeltaMetrics(frames, 10);
    expect(m.over30).toBe(2);
    expect(m.over60).toBe(1);
    expect(m.suspected).toBe(1);
    expect(m.confirmed).toBe(1);
    expect(m.meanDeviationMs).toBeGreaterThan(0);
    expect(m.jitterMs).toBeGreaterThan(0);
    expect(THRESHOLD_CONFIRM_MS).toBe(60);
  });

  it('分级：确认套包 / 疑似套包 / 正常', () => {
    const base = { samples: 10, meanMs: 10, meanDeviationMs: 1, jitterMs: 1, over30: 0, over60: 0, suspected: 0, confirmed: 0, excluded: 0 };
    expect(gradeDelta({ ...base, confirmed: 3, over60: 3 }).level).toBe('confirmed');
    expect(gradeDelta({ ...base, suspected: 3, over30: 3 }).level).toBe('suspected');
    expect(gradeDelta(base).level).toBe('ok');
  });
});

describe('P0-4 事件状态机', () => {
  const ap = (id: string, tsMs: number, ctx = 1): AnomalyPoint => ({
    id, flowId: 'f1', type: 'retransmit', severity: 'warning', tsMs,
    frameIndex: ctx, contextStart: ctx, contextEnd: ctx + 2,
    title: 't', conclusion: 'c', evidence: 'e',
  } as unknown as AnomalyPoint);

  it('相邻同类异常合并为一个事件', () => {
    const evs = buildEvents([ap('a1', 1000), ap('a2', 2000), ap('a3', 2500)]);
    expect(evs).toHaveLength(1);
    expect(evs[0].anomalyIds).toHaveLength(3);
    expect(evs[0].durationMs).toBe(1500);
  });

  it('间隔超窗口拆分为两个事件', () => {
    const evs = buildEvents([ap('a1', 1000), ap('a2', 20000)]);
    expect(evs).toHaveLength(2);
  });

  it('孤立单点标记 orphan', () => {
    const evs = buildEvents([ap('a1', 1000)]);
    expect(evs[0].state).toBe('orphan');
  });

  it('严重异常多点标记 escalated', () => {
    const crit = (id: string, ts: number) => ({ ...ap(id, ts), severity: 'critical' as const });
    const evs = buildEvents([crit('c1', 1000), crit('c2', 1500), crit('c3', 2000)]);
    expect(evs[0].state).toBe('escalated');
  });

  it('事件 JSON 含 schema 与生命周期字段', () => {
    const json = JSON.parse(eventsToJson(buildEvents([ap('a1', 1000)]), 'x.pcap'));
    expect(json.schema).toBe('packetscope.events/v1');
    expect(json.events[0].state).toBe('orphan');
  });
});

describe('P0-5 事件快照切片', () => {
  it('窗口加余量且最短 1s', () => {
    const frames = [frame({ index: 1, tsMs: 1000, staMac: STA1, apMac: AP1 })];
    const ev = {
      id: 'e1', flowId: 'f1', type: 'retransmit' as const, severity: 'warning' as const, state: 'closed' as const,
      startMs: 5000, endMs: 5000, durationMs: 0, anomalyIds: ['a1'], frameStart: 1, frameEnd: 1,
      peakMs: 0, peakAtMs: 5000, summary: 's',
    };
    const w = buildSliceWindows([ev], frames);
    expect(w).toHaveLength(1);
    expect(w[0].endMs - w[0].startMs).toBeGreaterThanOrEqual(SLICE_MIN_MS);
  });

  it('重叠窗口合并', () => {
    const frames = [frame({ index: 1, tsMs: 5000, staMac: STA1, apMac: AP1 })];
    const mk = (id: string, s: number, e: number) => ({
      id, flowId: 'f1', type: 'retransmit' as const, severity: 'warning' as const, state: 'closed' as const,
      startMs: s, endMs: e, durationMs: e - s, anomalyIds: [id], frameStart: 1, frameEnd: 1,
      peakMs: 0, peakAtMs: e, summary: 's',
    });
    const w = buildSliceWindows([mk('e1', 5000, 5200), mk('e2', 5500, 5600)], frames);
    expect(w).toHaveLength(1);
  });

  it('握手帧前置自包含', () => {
    const frames = [
      frame({ index: 1, tsMs: 1000, staMac: STA1, apMac: AP1, eapol: true }),
      frame({ index: 2, tsMs: 5000, staMac: STA1, apMac: AP1 }),
    ];
    const ev = {
      id: 'e1', flowId: 'f1', type: 'retransmit' as const, severity: 'warning' as const, state: 'closed' as const,
      startMs: 5000, endMs: 5000, durationMs: 0, anomalyIds: ['a1'], frameStart: 2, frameEnd: 2,
      peakMs: 0, peakAtMs: 5000, summary: 's',
    };
    const w = buildSliceWindows([ev], frames);
    expect(w[0].handshakeIndexes).toContain(1);
  });

  it('切片文件名时间线可排序且含级别/峰值', () => {
    const name = sliceFileName({ eventId: 'e1', startMs: Date.UTC(2026, 0, 2, 3, 4, 5, 6), endMs: 0, frameIndexes: [], handshakeIndexes: [] }, 'critical', 123);
    expect(name).toMatch(/^\d{8}-\d{6}-\d{3}_critical_123ms\.pcap$/);
  });
});

describe('P0-6 目录归档与命名', () => {
  it('分析根目录含源文件名与时间戳', () => {
    const d = analysisRootDir('office.pcap', Date.UTC(2026, 0, 2, 3, 4, 5));
    expect(d).toMatch(/^office_\d{8}-\d{6}$/);
  });

  it('非法字符被替换', () => {
    expect(analysisRootDir('a/b:c.pcapng', 0)).not.toContain('/');
  });

  it('时间线命名可排序', () => {
    const a = timelineName(Date.UTC(2026, 0, 2, 3, 4, 5, 6), 'warning', 'x', 'json');
    const b = timelineName(Date.UTC(2026, 0, 2, 3, 4, 5, 7), 'warning', 'x', 'json');
    expect(a < b).toBe(true);
  });

  it('事件文件名含级别与峰值', () => {
    const n = eventFileName({
      id: 'e1', flowId: 'f', type: 'retransmit', severity: 'critical', state: 'closed',
      startMs: 0, endMs: 0, durationMs: 0, anomalyIds: [], frameStart: 1, frameEnd: 1,
      peakMs: 88, peakAtMs: 0, summary: '',
    });
    expect(n).toContain('critical');
    expect(n).toContain('peak88ms');
  });
});

describe('P0-7 verify 五项门禁', () => {
  const summary = {
    fileName: 'x.pcap', fileSize: 1, linktype: 127, captureStart: 0, captureEnd: 1,
    totalFrames: 10, parsedFrames: 10, frames: [{ index: 1 }, { index: 10 }],
    flows: [], anomalies: [], warnings: [], skippedFrames: 0, parseErrors: [],
  } as never;
  const ev = {
    id: 'e1', flowId: 'f', type: 'retransmit' as const, severity: 'warning' as const, state: 'closed' as const,
    startMs: 0, endMs: 0, durationMs: 0, anomalyIds: [], frameStart: 1, frameEnd: 10,
    peakMs: 0, peakAtMs: 0, summary: '',
  };

  it('全部满足时通过', () => {
    const r = verifyArchive({
      summary, events: [ev], slices: [{ eventId: 'e1', startMs: 0, endMs: 0, frameIndexes: [], handshakeIndexes: [] }],
      manifest: [{ path: 'a', bytes: 1, sha256: 'x' }], expectedArtifacts: 1, reportsOk: true, readableSlices: 1,
    });
    expect(r.pass).toBe(true);
    expect(r.failures).toHaveLength(0);
  });

  it('切片不可读时门禁失败并给出原因', () => {
    const r = verifyArchive({
      summary, events: [ev], slices: [{ eventId: 'e1', startMs: 0, endMs: 0, frameIndexes: [], handshakeIndexes: [] }],
      manifest: [], expectedArtifacts: 1, reportsOk: true, readableSlices: 0,
    });
    expect(r.pass).toBe(false);
    expect(r.failures.join()).toContain('切片不可读');
  });

  it('事件帧范围越界时门禁失败', () => {
    const r = verifyArchive({
      summary, events: [{ ...ev, frameEnd: 999 }], slices: [],
      manifest: [], expectedArtifacts: 0, reportsOk: true, readableSlices: 0,
    });
    expect(r.pass).toBe(false);
    expect(r.failures.join()).toContain('事件不一致');
  });
});

describe('P0-8 upgrade 就绪清单', () => {
  const group = {
    id: 'tg1', ssid: 'X', bssid: AP1, score: 50, reasons: [], mode: 'B' as const,
    stas: [{ mac: STA1, frames: 10, upFrames: 5, downFrames: 5 }],
    handshake: { total: 0, complete: 0 },
  };

  it('缺握手与密钥时不可升级并给出阻塞原因', () => {
    const frames = [frame({ index: 1, tsMs: 1, apMac: AP1, staMac: STA1, encrypted: true })];
    const r = checkUpgradeReadiness(group, frames, [], false);
    expect(r.ready).toBe(false);
    expect(r.blockers.length).toBeGreaterThan(0);
  });

  it('握手+密钥+加密帧齐备时可升级', () => {
    const frames = [frame({ index: 1, tsMs: 1, apMac: AP1, staMac: STA1, encrypted: true })];
    const hs = [{ staMac: STA1, apMac: AP1, complete: true } as HandshakeRecord];
    const r = checkUpgradeReadiness(group, frames, hs, true);
    expect(r.ready).toBe(true);
    expect(r.items.find((i) => i.key === 'handshake')!.ok).toBe(true);
  });
});
