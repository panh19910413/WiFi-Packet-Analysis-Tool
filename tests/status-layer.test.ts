// ============ 协议层标识契约守卫：层归属唯一、同层配色不重复、layer 过滤可用 ============
// 这套约束是「37 类徽标可分辨」的地基：形状区分层、颜色区分类型。
// 任一处漂移（漏登一层 / 同层撞色）都会让表格里的徽标重新变得难以辨认，因此固化成断言。
import { describe, expect, it } from 'vitest';
import {
  FRAME_STATUS_META,
  STATUS_GROUPS,
  STATUS_LAYER_META,
  STATUS_LAYER_OF,
  statusLayer,
  type AnomalyPoint,
  type FrameStatus,
} from '../src/types/pcap';
import { compileFilter } from '../src/lib/anomaly-filter';

const ALL = Object.keys(FRAME_STATUS_META) as FrameStatus[];

describe('STATUS_LAYER 契约', () => {
  it('每个异常类型恰好归属一层，且与 STATUS_GROUPS 一致', () => {
    const seen = new Map<FrameStatus, string>();
    for (const layer of Object.keys(STATUS_GROUPS) as (keyof typeof STATUS_GROUPS)[]) {
      for (const s of STATUS_GROUPS[layer]) {
        expect(seen.has(s), `${s} 重复出现在 ${seen.get(s)} 与 ${layer}`).toBe(false);
        seen.set(s, layer);
        expect(statusLayer(s)).toBe(layer);
        expect(STATUS_LAYER_OF[s]).toBe(layer);
      }
    }
    // 37 类全覆盖，不多不少
    expect(seen.size).toBe(ALL.length);
    for (const s of ALL) expect(seen.has(s), `${s} 未登记到 STATUS_GROUPS`).toBe(true);
  });

  it('每层都有形状与层色（徽标的第二条编码通道不能空缺）', () => {
    for (const layer of Object.keys(STATUS_GROUPS)) {
      const m = STATUS_LAYER_META[layer as keyof typeof STATUS_LAYER_META];
      expect(m, `缺失层 ${layer} 的视觉标识`).toBeTruthy();
      expect(m.glyph.length).toBeGreaterThan(0);
      expect(m.label.length).toBeGreaterThan(0);
      expect(m.glyphColor).toMatch(/^#[0-9a-f]{6}$/i);
    }
  });

  it('同一层内颜色互不相同：形状只解决跨层，同层近义项必须靠色差分开', () => {
    for (const layer of Object.keys(STATUS_GROUPS) as (keyof typeof STATUS_GROUPS)[]) {
      const byColor = new Map<string, FrameStatus[]>();
      for (const s of STATUS_GROUPS[layer]) {
        const c = FRAME_STATUS_META[s].color.toLowerCase();
        byColor.set(c, [...(byColor.get(c) ?? []), s]);
      }
      const dup = [...byColor.entries()].filter(([, list]) => list.length > 1);
      expect(dup, `${layer} 层内撞色：${dup.map(([c, l]) => `${c} → ${l.join('/')}`).join('; ')}`).toEqual([]);
    }
  });
});

describe('按协议层过滤', () => {
  const mk = (type: FrameStatus): AnomalyPoint => ({
    id: 'A1',
    flowId: 'f1',
    frameIndex: 12,
    type,
    severity: 'warning',
    title: '样本',
    conclusion: '样本结论',
    evidence: '样本证据',
    contextStart: 10,
    contextEnd: 14,
    tsMs: Date.parse('2026-01-01T10:00:00'),
  });

  it('layer=空口 命中空口层、排除传输层', () => {
    const f = compileFilter('layer=空口');
    expect(f.ok).toBe(true);
    expect(f.test!(mk('weak-signal'))).toBe(true);
    expect(f.test!(mk('retransmit'))).toBe(false);
  });

  it('layer 可与 type / sev 组合', () => {
    const f = compileFilter('type=重传 and layer=传输');
    expect(f.ok).toBe(true);
    expect(f.test!(mk('retransmit'))).toBe(true);
    expect(f.test!(mk('retry-bit'))).toBe(false); // 空口层
  });
});
