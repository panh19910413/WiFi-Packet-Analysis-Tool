// ============ 左栏面板容量预算回归 ============
// 复现审计缺陷：AP 总览 / 目标组 / 周期流 三个面板可同时展开（240+220+180），
// 加上标题行与流列表后总高 885px，超过 1536×864 下左列可用的 918px 之外的部分被
// overflow-hidden 直接裁掉，流栏起点 y≈975，连「STA-AP 流」标题都看不到。
import { describe, expect, it } from 'vitest';
import {
  FLOW_FLOOR_H,
  PANEL_MAX_H,
  PANEL_TITLE_H,
  leftPanelBudget,
  needsAutoCollapse,
} from '../src/lib/left-layout';

describe('左栏面板容量预算', () => {
  it('预算 = 所有标题行 + 一个展开面板 + 流列表保底高度', () => {
    expect(leftPanelBudget(3)).toBe(3 * PANEL_TITLE_H + PANEL_MAX_H + FLOW_FLOOR_H);
    expect(leftPanelBudget(4)).toBe(leftPanelBudget(3) + PANEL_TITLE_H);
    // 互斥展开后预算远小于「三面板同时展开」的 885px
    expect(leftPanelBudget(4)).toBeLessThan(600);
  });

  it('常见笔记本视口（1536×750 / 1366×768 / 1680×1000）不会触发自动收起', () => {
    // 顶栏 + 解析横幅约占 60~70px
    for (const vh of [750, 768, 864, 1000]) {
      expect(needsAutoCollapse(vh - 70, 4)).toBe(false);
    }
  });

  it('极矮视口自动收起，避免流列表被裁掉', () => {
    expect(needsAutoCollapse(480, 3)).toBe(true);
    expect(needsAutoCollapse(leftPanelBudget(3) - 1, 3)).toBe(true);
    expect(needsAutoCollapse(leftPanelBudget(3), 3)).toBe(false);
  });

  it('尚未测量（0 / NaN）时不做判断，防止首帧误收', () => {
    expect(needsAutoCollapse(0, 3)).toBe(false);
    expect(needsAutoCollapse(Number.NaN, 3)).toBe(false);
  });
});
