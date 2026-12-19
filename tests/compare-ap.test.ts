// ============ 多抓包对比：按 BSSID 对齐的构造用例 ============
// 为什么要单独测这一层：不同时段的抓包里「同一个 AP」只能靠 BSSID 认，
// SSID 会重名、信道会因换配置而变；对齐错了，周报上就会得出「优化后更差」的反向结论。
import { describe, expect, it } from 'vitest';
import type { AnalysisSummary, AnomalyPoint, ApUtilization, PcapFrame, StaApFlow } from '@/types/pcap';
import {
  AP_METRICS, buildApRows, buildCompareCsv, buildSnapshot, diffApRows, diffSnapshots,
} from '@/lib/compare';

const AP1 = 'aa:bb:cc:00:00:01';
const AP2 = 'aa:bb:cc:00:00:02';
const AP3 = 'aa:bb:cc:00:00:03';
const STA = '11:22:33:44:55:66';

function frame(over: Partial<PcapFrame>): PcapFrame {
  return { index: 1, tsMs: 0, fcType: 2, retry: false, apMac: AP1, staMac: STA, length: 100, ...over } as PcapFrame;
}

function flow(over: Partial<StaApFlow>): StaApFlow {
  return {
    id: 'f1', apMac: AP1, staMac: STA, ssid: 'Lab-5G',
    frames: [], upFrames: 50, downFrames: 50, bytesUp: 50_000, bytesDown: 50_000,
    firstTs: 0, lastTs: 60_000, durationMs: 60_000, retransmits: 3, anomalyCount: 0,
    healthScore: 90, dominantService: 'HTTP', ...over,
  } as StaApFlow;
}

function anomaly(over: Partial<AnomalyPoint>): AnomalyPoint {
  return {
    id: 'A1', flowId: 'f1', frameIndex: 1, type: 'retransmit', severity: 'warning',
    title: 'TCP 重传', conclusion: 'c', evidence: 'seq=1', contextStart: 0, contextEnd: 2,
    tsMs: 0, ...over,
  } as AnomalyPoint;
}

function util(over: Partial<ApUtilization>): ApUtilization {
  return {
    apMac: AP1, ssid: 'Lab-5G', channel: 36, band: '5G', airtimeUtilPct: 20, retryPct: 3,
    fairnessIndex: 0.8, assocStas: 1, mgmtOverheadPct: 3, throughputKbps: 10_000,
    coChannelBssids: 0, grade: 'good', timeline: [], ...over,
  } as ApUtilization;
}

function summary(over: Partial<AnalysisSummary>): AnalysisSummary {
  return {
    fileName: 'before.pcap', fileSize: 1000, linktype: 127,
    captureStart: 0, captureEnd: 60_000, totalFrames: 300, parsedFrames: 300,
    frames: [], flows: [], anomalies: [], warnings: [], ...over,
  };
}

describe('按 BSSID 对齐', () => {
  it('帧数与异常按 AP 归属，不会被别的 AP 摊薄', () => {
    const frames = [
      frame({ apMac: AP1 }), frame({ apMac: AP1 }), frame({ apMac: AP2 }), frame({ apMac: AP2 }),
      frame({ apMac: AP2, retry: true }),
    ];
    const sum = summary({
      frames,
      flows: [flow({ id: 'f1', apMac: AP1 }), flow({ id: 'f2', apMac: AP2 })],
      anomalies: [anomaly({ id: 'A1', flowId: 'f2' }), anomaly({ id: 'A2', flowId: 'f2' })],
    });
    const rows = buildApRows(sum, frames, [util({ apMac: AP1 }), util({ apMac: AP2, retryPct: 20 })]);
    const r1 = rows.find((r) => r.bssid === AP1)!;
    const r2 = rows.find((r) => r.bssid === AP2)!;
    expect(r1.frames).toBe(2);
    expect(r1.anomalies).toBe(0);
    expect(r2.frames).toBe(3);
    expect(r2.anomalies).toBe(2);
    expect(r2.retryPct).toBe(20);
    // 帧数多的排前面：一眼先看到主用 AP
    expect(rows[0].bssid).toBe(AP2);
  });

  it('只发 Beacon 的邻区 BSS 也要出现——邻区变多本身就是结论', () => {
    const rows = buildApRows(
      summary({ flows: [flow({})] }),
      [],
      [util({ apMac: AP1 }), util({ apMac: AP3, ssid: 'Neighbor', airtimeUtilPct: 0.2, throughputKbps: 0 })],
    );
    expect(rows.map((r) => r.bssid)).toContain(AP3);
    expect(rows.find((r) => r.bssid === AP3)!.frames).toBe(0);
  });

  it('从结论快照恢复的会话（没有帧字节）也能参与对比，而不是一片 0', () => {
    const rows = buildApRows(
      summary({
        frames: [],
        flows: [
          flow({ id: 'f1', apMac: AP1, frames: Array.from({ length: 100 }, (_, i) => i) }),
          flow({ id: 'f2', apMac: AP2, staMac: '22:33:44:55:66:77', frames: Array.from({ length: 40 }, (_, i) => 100 + i) }),
        ],
      }),
      [],
      [],
    );
    expect(rows.find((r) => r.bssid === AP1)!.frames).toBe(100);
    expect(rows.find((r) => r.bssid === AP2)!.frames).toBe(40);
    expect(rows.find((r) => r.bssid === AP2)!.staCount).toBe(1);
  });
});

describe('AP 级做差', () => {
  const before = buildApRows(
    summary({
      flows: [flow({ id: 'f1', apMac: AP1 }), flow({ id: 'f2', apMac: AP2, staMac: '22:33:44:55:66:77' })],
      anomalies: [anomaly({ id: 'A1', flowId: 'f1' })],
    }),
    [],
    [util({ apMac: AP1, airtimeUtilPct: 30, retryPct: 10, throughputKbps: 4000 }),
      util({ apMac: AP2, ssid: 'Lab-2G', airtimeUtilPct: 12, retryPct: 2, throughputKbps: 3000 })],
  );
  const after = buildApRows(
    summary({
      flows: [flow({ id: 'f1', apMac: AP1 }), flow({ id: 'f3', apMac: AP3, staMac: '33:44:55:66:77:88' })],
    }),
    [],
    [util({ apMac: AP1, airtimeUtilPct: 45, retryPct: 22, throughputKbps: 1500 }),
      util({ apMac: AP3, ssid: 'Lab-6G', channel: 37, airtimeUtilPct: 5, retryPct: 1, throughputKbps: 9000 })],
  );

  it('恶化的 AP 排最前，然后是改善、持平，新出现与消失的放最后', () => {
    const rows = diffApRows(before, after);
    const verdicts = rows.map((r) => [r.bssid, r.verdict]);
    expect(verdicts[0]).toEqual([AP1, 'worsened']);
    expect(verdicts).toContainEqual([AP2, 'removed']);
    expect(verdicts).toContainEqual([AP3, 'added']);
    // AP2 只在前一份出现、AP3 只在后一份出现，必须显式标注，不能让读者以为「同一个 AP 改了名」
    expect(rows.find((r) => r.bssid === AP2)!.presence).toBe('only-before');
    expect(rows.find((r) => r.bssid === AP3)!.presence).toBe('only-after');
  });

  it('恶化判定看指标方向：利用率/重传上升算恶化，吞吐下降也算恶化', () => {
    const ap1 = diffApRows(before, after).find((r) => r.bssid === AP1)!;
    const byKey = new Map(ap1.metrics.map((m) => [m.key, m]));
    expect(byKey.get('airtimeUtilPct')!.verdict).toBe('worsened');
    expect(byKey.get('retryPct')!.verdict).toBe('worsened');
    expect(byKey.get('throughputKbps')!.verdict).toBe('worsened');
    expect(ap1.metrics.map((m) => m.key)).toEqual(AP_METRICS.map((m) => m.key));
  });

  it('新出现的 AP 不算「改善」——它只是之前没抓到，不能当成优化成果', () => {
    const rows = diffApRows(before, after);
    const ap3 = rows.find((r) => r.bssid === AP3)!;
    expect(ap3.verdict).toBe('added');
    expect(ap3.before).toBeUndefined();
    expect(ap3.after!.throughputKbps).toBe(9000);
  });

  it('全局指标仍然可用，且与 AP 级结论不冲突', () => {
    const b = buildSnapshot('前', summary({ flows: [], anomalies: [] }), [], [
      util({ apMac: AP1, airtimeUtilPct: 30 }), util({ apMac: AP2, airtimeUtilPct: 12 }),
    ]);
    const a = buildSnapshot('后', summary({ flows: [], anomalies: [] }), [], [
      util({ apMac: AP1, airtimeUtilPct: 45 }),
    ]);
    // 全局利用率取最忙 AP：30 → 45，变差
    expect(b.airtimeUtilPct).toBe(30);
    expect(a.airtimeUtilPct).toBe(45);
    const d = diffSnapshots(b, a).find((x) => x.key === 'airtimeUtilPct')!;
    expect(d.verdict).toBe('worsened');
  });
});

describe('对比报告导出', () => {
  it('CSV 带 BOM、含全局与逐 AP 明细，并正确转义逗号/引号', () => {
    const before = buildSnapshot('前', summary({ fileName: 'before.pcap', flows: [], anomalies: [] }), [], [
      util({ apMac: AP1, ssid: 'Lab,5G' }),
    ]);
    const afterSnap = buildSnapshot('后', summary({ fileName: 'after.pcap', flows: [], anomalies: [] }), [], [
      util({ apMac: AP1, ssid: 'Lab,5G', airtimeUtilPct: 40 }),
    ]);
    const rowsBefore = buildApRows(summary({ flows: [flow({})], anomalies: [] }), [], [util({ apMac: AP1, ssid: 'Lab,5G' })]);
    const rowsAfter = buildApRows(summary({ flows: [flow({})], anomalies: [] }), [], [util({ apMac: AP1, ssid: 'Lab,5G', airtimeUtilPct: 40 })]);
    const csv = buildCompareCsv({
      before, after: afterSnap,
      deltas: diffSnapshots(before, afterSnap),
      apDeltas: diffApRows(rowsBefore, rowsAfter),
    });

    expect(csv.startsWith('\uFEFF')).toBe(true);
    expect(csv).toContain('范围,对象,BSSID,SSID,指标,优化前,优化后,变化,结论');
    expect(csv).toContain('全局,整份抓包');
    expect(csv).toContain(AP1);
    // SSID 内含逗号必须被引号包住，否则 Excel 里整行串列
    expect(csv).toContain('"Lab,5G"');
    expect(csv).toContain('优化前：before.pcap');
    expect(csv).toContain('优化后：after.pcap');
    expect(csv).toContain('变化幅度小于 2% 视为持平');
  });

  it('没有可比 AP 时导出仍是一份可打开的完整表（不抛错）', () => {
    const s = buildSnapshot('前', summary({ flows: [], anomalies: [] }), [], []);
    const csv = buildCompareCsv({ before: s, after: s, deltas: diffSnapshots(s, s), apDeltas: [] });
    expect(csv.split('\r\n').length).toBeGreaterThan(10);
    expect(csv).toContain('空口利用率');
  });
});
