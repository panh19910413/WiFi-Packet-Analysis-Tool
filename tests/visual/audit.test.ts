// ============ 视觉白盒审计：纯函数判定逻辑单测（不依赖浏览器）============
// 覆盖历史上真实出现过的四类显示异常，确保判定规则不会退化。
import { describe, expect, it } from 'vitest';
import { analyze, dedupe, type RawAudit } from './audit';

type Node = RawAudit['nodes'][number];

function node(over: Partial<Node> & { rect: Node['rect'] }): Node {
  return {
    path: 'div.test',
    tag: 'DIV',
    text: '',
    scrollW: over.rect.w,
    scrollH: over.rect.h,
    clientW: over.rect.w,
    clientH: over.rect.h,
    overflowX: 'visible',
    overflowY: 'visible',
    isControl: false,
    hasText: false,
    fontSize: 12,
    lineHeight: 16,
    pointerEvents: 'auto',
    zIndex: 'auto',
    position: 'static',
    ...over,
  };
}

function raw(nodes: Node[]): RawAudit {
  return { nodes, viewport: { w: 1280, h: 800 }, scroll: { w: 1280, h: 800 } };
}

describe('视觉审计判定', () => {
  it('检出左下角多功能区坐标重叠（历史问题）', () => {
    const issues = analyze(
      raw([
        node({ path: 'div.key-panel', rect: { x: 0, y: 600, w: 300, h: 200 }, hasText: true, text: 'WPA2 解密' }),
        node({ path: 'div.flow-list', rect: { x: 0, y: 700, w: 300, h: 200 }, hasText: true, text: 'STA-AP 流' }),
      ]),
    );
    expect(issues.some((i) => i.kind === 'overlap')).toBe(true);
  });

  it('父子嵌套不算重叠', () => {
    const issues = analyze(
      raw([
        node({ path: 'div.parent', rect: { x: 0, y: 0, w: 300, h: 400 }, hasText: true, text: '父容器' }),
        node({ path: 'div.child', rect: { x: 10, y: 10, w: 100, h: 50 }, hasText: true, text: '子元素' }),
      ]),
    );
    expect(issues.filter((i) => i.kind === 'overlap')).toHaveLength(0);
  });

  it('检出密钥面板被容器裁切（历史问题）', () => {
    const issues = analyze(
      raw([
        node({
          path: 'div.left-col',
          rect: { x: 0, y: 0, w: 300, h: 400 },
          overflowY: 'hidden',
          scrollH: 620,
          clientH: 400,
        }),
      ]),
    );
    expect(issues.some((i) => i.kind === 'clip' && i.detail.includes('纵向'))).toBe(true);
  });

  it('滚动容器（overflow auto）不算裁切', () => {
    const issues = analyze(
      raw([
        node({
          path: 'div.scroll',
          rect: { x: 0, y: 0, w: 300, h: 400 },
          overflowY: 'auto',
          scrollH: 620,
          clientH: 400,
        }),
      ]),
    );
    expect(issues.filter((i) => i.kind === 'clip')).toHaveLength(0);
  });

  it('检出表格列被压成竖排文字（历史问题）', () => {
    const issues = analyze(
      raw([
        node({
          path: 'td.col',
          rect: { x: 100, y: 0, w: 8, h: 120 },
          hasText: true,
          text: '异常类型',
          fontSize: 12,
          lineHeight: 16,
        }),
      ]),
    );
    expect(issues.some((i) => i.kind === 'vertical-text')).toBe(true);
  });

  it('正常横排文字不误报', () => {
    const issues = analyze(
      raw([
        node({ path: 'span.ok', rect: { x: 0, y: 0, w: 80, h: 18 }, hasText: true, text: '异常类型', fontSize: 12, lineHeight: 16 }),
      ]),
    );
    expect(issues.filter((i) => i.kind === 'vertical-text')).toHaveLength(0);
  });

  it('检出元素被挤出视口右侧', () => {
    const issues = analyze(
      raw([node({ path: 'div.wide', rect: { x: 1200, y: 0, w: 300, h: 100 }, hasText: true, text: '溢出块' })]),
    );
    expect(issues.some((i) => i.kind === 'overflow')).toBe(true);
  });

  it('检出有内容却零尺寸的面板', () => {
    const issues = analyze(
      raw([node({ path: 'div.empty', rect: { x: 0, y: 0, w: 0, h: 0 }, hasText: true, text: '应有内容' })]),
    );
    expect(issues.some((i) => i.kind === 'zero-size')).toBe(true);
  });

  it('去重后同一元素同类问题只报一次', () => {
    const dup = [
      { kind: 'clip' as const, target: 'div.a', detail: 'x' },
      { kind: 'clip' as const, target: 'div.a', detail: 'x' },
    ];
    expect(dedupe(dup)).toHaveLength(1);
  });
});
