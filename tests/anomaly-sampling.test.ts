// ============ 异常点全时段抽样 + 时序时间轴范围回归 ============
// 复现审计缺陷：1.88M 帧 / 600s 的抓包，异常表被 5000 上限按帧序硬截断，
// 时序视图时间轴又用「可见异常点」反推范围，结果整段抓包只显示前 5s（跨度 5037ms）。
import { describe, expect, it } from 'vitest';
import { ANOMALY_CAP, stratifyAnomalies } from '../src/lib/diagnostics';
import { sequenceRange } from '../src/lib/sequence-range';
import type { AnomalyPoint } from '../src/types/pcap';

function pt(ts: number, i: number, severity: AnomalyPoint['severity'] = 'warning'): AnomalyPoint {
  return {
    id: `A${i}`, flowId: 'f1', frameIndex: i, type: 'retry-bit', severity,
    title: 't', conclusion: 'c', evidence: 'e', contextStart: 1, contextEnd: 2, tsMs: ts,
  };
}

describe('stratifyAnomalies 全时段抽样', () => {
  it('未超上限时原样返回，不标记抽样', () => {
    const list = [pt(1000, 1), pt(2000, 2)];
    const r = stratifyAnomalies(list, ANOMALY_CAP);
    expect(r.sampled).toBe(false);
    expect(r.total).toBe(2);
    expect(r.points).toBe(list);
  });

  it('6 万点 / 600s 抽样后仍覆盖首尾，不再只剩前 5s', () => {
    const t0 = 1_700_000_000_000;
    const span = 600_000;
    const all: AnomalyPoint[] = [];
    for (let i = 0; i < 60_000; i++) all.push(pt(t0 + Math.round((span * i) / 59_999), i + 1));
    const r = stratifyAnomalies(all, ANOMALY_CAP);
    expect(r.sampled).toBe(true);
    expect(r.total).toBe(60_000);
    expect(r.points.length).toBeLessThanOrEqual(ANOMALY_CAP);
    expect(r.points.length).toBeGreaterThan(ANOMALY_CAP * 0.9);
    const first = r.points[0].tsMs;
    const last = r.points[r.points.length - 1].tsMs;
    expect(first - t0).toBeLessThan(span / 64);
    expect(t0 + span - last).toBeLessThan(span / 64);
    // 跨度为整段抓包时长，而不是被压到开头几秒
    expect(last - first).toBeGreaterThan(span * 0.9);
  });

  it('抽样后编号连续，桶间密度均匀（每个时间桶都有代表点）', () => {
    const t0 = 1_700_000_000_000;
    const span = 600_000;
    const all: AnomalyPoint[] = [];
    for (let i = 0; i < 60_000; i++) all.push(pt(t0 + Math.round((span * i) / 59_999), i + 1));
    const r = stratifyAnomalies(all, ANOMALY_CAP);
    r.points.forEach((p, i) => expect(p.id).toBe(`A${i + 1}`));
    const buckets = new Set<number>();
    for (const p of r.points) buckets.add(Math.floor(((p.tsMs - t0) / span) * 64));
    expect(buckets.size).toBe(64);
  });

  it('抽样优先保留严重级更高的点', () => {
    const t0 = 1_700_000_000_000;
    const all: AnomalyPoint[] = [];
    for (let i = 0; i < 20_000; i++) {
      all.push(pt(t0 + i * 10, i + 1, i % 2 === 0 ? 'critical' : 'info'));
    }
    const r = stratifyAnomalies(all, 1000);
    const critical = r.points.filter((p) => p.severity === 'critical').length;
    expect(critical / r.points.length).toBeGreaterThan(0.8);
  });
});

describe('sequenceRange 时间轴范围', () => {
  it('优先整份抓包起止时间，不被可见异常点范围收缩', () => {
    const t0 = 1_700_000_000_000;
    // 抓包 600s，但可见异常点只落在前 5s（历史 truncation 现象）
    const visible = Array.from({ length: 100 }, (_, i) => ({ tsMs: t0 + i * 50 }));
    const r = sequenceRange(t0, t0 + 600_000, [{ tsMs: t0 }, { tsMs: t0 + 600_000 }], visible);
    expect(r.span).toBe(600_000);
    expect(r.t0).toBe(t0);
  });

  it('无抓包起止时间时退回异常点范围', () => {
    const r = sequenceRange(0, 0, [], [{ tsMs: 5000 }, { tsMs: 6000 }]);
    expect(r).toEqual({ t0: 5000, span: 1000 });
  });

  it('完全空的数据给出安全默认值', () => {
    expect(sequenceRange(0, 0, [], [])).toEqual({ t0: 0, span: 1 });
  });
});
