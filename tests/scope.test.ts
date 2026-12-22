// ============ 范围口径：会话 / AP / 单流三层的收敛与选中态清理 ============
// 这组用例锁的是「同屏两个范围」的回归点：
// 中栏按 AP 显示 4223 个异常点，右栏概览与导出条却报全会话的 5000 个。
import { describe, expect, it } from 'vitest';
import { resolveScope } from '@/lib/scope';
import { selectionInScope, type AppState } from '@/lib/analysis-store';
import type { AnomalyPoint, StaApFlow, TargetGroup } from '@/types/pcap';

const AP_A = 'AA:BB:CC:00:00:01';
const AP_B = 'AA:BB:CC:00:00:02';
const TG_A = `tg_${AP_A.replace(/:/g, '')}`;
const TG_B = `tg_${AP_B.replace(/:/g, '')}`;

function flow(id: string, ap: string, sta: string, frames: number): StaApFlow {
  return {
    id, apMac: ap, staMac: sta, ssid: ap === AP_A ? 'TestA' : 'TestB',
    frames: Array.from({ length: frames }, (_, i) => ({ index: i })),
    bytesUp: 10, bytesDown: 20, retransmits: 1, durationMs: 1000,
    upFrames: frames, downFrames: frames, healthScore: 70, anomalyCount: 1,
  } as unknown as StaApFlow;
}

function anomaly(id: string, flowId: string): AnomalyPoint {
  return { id, flowId, type: 'retry-bit', severity: 'warning', tsMs: 0, evidence: [] } as unknown as AnomalyPoint;
}

const flows = [flow('f1', AP_A, '11:11:11:11:11:11', 10), flow('f2', AP_A, '22:22:22:22:22:22', 20), flow('f3', AP_B, '33:33:33:33:33:33', 30)];
const anomalies = [anomaly('a1', 'f1'), anomaly('a2', 'f2'), anomaly('a3', 'f3')];
const groups: TargetGroup[] = [{ id: TG_A, ssid: 'TestA', bssid: AP_A } as unknown as TargetGroup];

describe('resolveScope', () => {
  it('全会话：不收窄，异常点与帧数用全局口径', () => {
    const s = resolveScope(flows, anomalies, groups, null, null, 999);
    expect(s.narrowed).toBe(false);
    expect(s.flows).toHaveLength(3);
    expect(s.anomalies).toHaveLength(3);
    expect(s.frames).toBe(999);
    expect(s.label).toContain('全部 3 条');
  });

  it('选中 AP：流、异常点、帧数一并收敛到该 AP', () => {
    const s = resolveScope(flows, anomalies, groups, TG_A, null, 999);
    expect(s.narrowed).toBe(true);
    expect(s.flows.map((f) => f.id).sort()).toEqual(['f1', 'f2']);
    expect(s.anomalies.map((a) => a.id).sort()).toEqual(['a1', 'a2']);
    expect(s.frames).toBe(30);
    expect(s.label).toContain(AP_A);
  });

  it('AP + 单流：再收敛到一条流', () => {
    const s = resolveScope(flows, anomalies, groups, TG_A, 'f1', 999);
    expect(s.flows.map((f) => f.id)).toEqual(['f1']);
    expect(s.anomalies.map((a) => a.id)).toEqual(['a1']);
    expect(s.frames).toBe(10);
  });

  it('旧流属于别的 AP：按未选中处理，不把范围外数据算进来', () => {
    const s = resolveScope(flows, anomalies, groups, TG_B, 'f1', 999);
    expect(s.flow).toBeNull();
    expect(s.flows.map((f) => f.id)).toEqual(['f3']);
    expect(s.anomalies.map((a) => a.id)).toEqual(['a3']);
  });

  it('会话恢复后 targetGroups 为空也照样按 bssid 收敛', () => {
    const s = resolveScope(flows, anomalies, [], TG_B, null, 999);
    expect(s.group).toBeNull();
    expect(s.flows.map((f) => f.id)).toEqual(['f3']);
    expect(s.anomalies.map((a) => a.id)).toEqual(['a3']);
  });
});

function state(): AppState {
  return {
    summary: { flows, anomalies } as unknown as AppState['summary'],
    selectedFlowId: 'f1', selectedAnomalyId: 'a1', selectedFrameIndex: 7,
  } as unknown as AppState;
}

describe('selectionInScope', () => {
  it('切到同一 AP：保留流、异常点与帧定位', () => {
    const out = selectionInScope(state(), TG_A);
    expect(out).toEqual({ selectedFlowId: 'f1', selectedAnomalyId: 'a1', selectedFrameIndex: 7 });
  });

  it('切到另一台 AP：清空不属于新 AP 的流、异常点与帧定位', () => {
    const out = selectionInScope(state(), TG_B);
    expect(out).toEqual({ selectedFlowId: null, selectedAnomalyId: null, selectedFrameIndex: null });
  });

  it('清除范围（id=null）：选中态原样保留', () => {
    const out = selectionInScope(state(), null);
    expect(out).toEqual({ selectedFlowId: 'f1', selectedAnomalyId: 'a1', selectedFrameIndex: 7 });
  });

  it('无会话：全部归零，不残留旧选中', () => {
    const out = selectionInScope({ summary: null } as unknown as AppState, TG_A);
    expect(out).toEqual({ selectedFlowId: null, selectedAnomalyId: null, selectedFrameIndex: null });
  });
});
