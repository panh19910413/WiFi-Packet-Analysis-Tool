// ============ 左栏面板互斥手风琴：同一时刻只允许一个面板展开 ============
// 起因：AP 总览 / 目标组 / 周期流 三个面板各自可展开，max-h 叠加后（240+220+180）远超左栏高度，
// 而 xl 下左列锁定视口高度且 overflow-hidden、自身不滚动，流列表被推到视口外直接裁掉：
// 实测 1536×864 流栏起点 y≈975（左列可用 918px），连「STA-AP 流」标题都看不到。
// 现在：面板互斥展开（开一个自动收其他）+ 流列表保底高度 + 左栏纵向滚动兜底，
// 任何折叠状态、任何 1280+ 视口都必须能看到流列表标题和至少一张流卡。
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';

const STORE_KEY = 'packetscope-left-open';

/** 流列表保底高度：标题行 + 搜索框 + 一张流卡（132px），低于此值必须收缩上方面板 */
export const FLOW_FLOOR_H = 220;
/** 单个面板展开后的最大内容高度（取各面板内部 max-h 的最大者 240px） */
export const PANEL_MAX_H = 240;
/** 折叠区块标题行高度（字号 11px + py-1.5） */
export const PANEL_TITLE_H = 28;

/** 互斥展开所需的最小左栏高度：所有标题行 + 一个展开面板 + 流列表保底高度 */
export function leftPanelBudget(panelCount: number): number {
  return panelCount * PANEL_TITLE_H + PANEL_MAX_H + FLOW_FLOOR_H;
}

/** 可用高度不足以同时容纳「展开的面板 + 流列表保底」时必须自动收起；未测量（0）时不判断 */
export function needsAutoCollapse(availableH: number, panelCount: number): boolean {
  if (!Number.isFinite(availableH) || availableH <= 0) return false;
  return availableH < leftPanelBudget(panelCount);
}

interface LeftLayoutContext {
  /** 当前唯一展开的面板 storageKey（null = 全部收起） */
  openKey: string | null;
  toggle: (key: string) => void;
  collapseAll: () => void;
  resetLayout: () => void;
  /** 左栏实测可用高度（ResizeObserver 上报），0 表示尚未测量 */
  reportAvailable: (h: number) => void;
}

const Ctx = createContext<LeftLayoutContext | null>(null);

const FALLBACK: LeftLayoutContext = {
  openKey: null,
  toggle: () => {},
  collapseAll: () => {},
  resetLayout: () => {},
  reportAvailable: () => {},
};

export function LeftLayoutProvider({ panelCount, children }: { panelCount: number; children: ReactNode }) {
  const [openKey, setOpenKey] = useState<string | null>(() => {
    // ?leftOpen=<面板key> 指定初始展开的面板（?leftOpen=none 强制全部收起），
    // 与 ?demo= / ?giant=1 同属截图复现入口：展开态靠一次真实渲染就能检验，无需模拟点击
    if (typeof window !== 'undefined') {
      const q = new URLSearchParams(window.location.search).get('leftOpen');
      if (q !== null) return q === 'none' ? null : q;
    }
    try {
      return localStorage.getItem(STORE_KEY) || null;
    } catch {
      /* 隐私模式下 localStorage 不可用，回退全部收起 */
      return null;
    }
  });
  const [availableH, setAvailableH] = useState(0);

  useEffect(() => {
    try {
      if (openKey) localStorage.setItem(STORE_KEY, openKey);
      else localStorage.removeItem(STORE_KEY);
    } catch {
      /* 忽略配额/隐私模式错误 */
    }
  }, [openKey]);

  const toggle = useCallback((key: string) => setOpenKey((k) => (k === key ? null : key)), []);
  const collapseAll = useCallback(() => setOpenKey(null), []);
  const resetLayout = useCallback(() => {
    setOpenKey(null);
    try {
      localStorage.removeItem(STORE_KEY);
    } catch {
      /* 忽略 */
    }
  }, []);
  const reportAvailable = useCallback((h: number) => setAvailableH(h), []);

  // 容量校验：恢复的展开态若让流列表拿不到保底高度，直接回到「全部收起」。
  // 只信实测高度，不按 window.innerHeight 猜，避免顶栏/解析横幅高度变化时误判。
  useEffect(() => {
    if (!openKey || !needsAutoCollapse(availableH, panelCount)) return;
    if (import.meta.env.DEV) {
      console.log(
        `[left-layout] 左栏可用 ${availableH}px < 预算 ${leftPanelBudget(panelCount)}px，自动收起面板 ${openKey}`,
      );
    }
    setOpenKey(null);
  }, [availableH, openKey, panelCount]);

  const value = useMemo(
    () => ({ openKey, toggle, collapseAll, resetLayout, reportAvailable }),
    [openKey, toggle, collapseAll, resetLayout, reportAvailable],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useLeftLayout(): LeftLayoutContext {
  return useContext(Ctx) ?? FALLBACK;
}

/**
 * 面板接入互斥手风琴：返回受控展开态，直接展开到 CollapsibleSection 上（`<CollapsibleSection {...layout}>`）。
 * 不在 Provider 内（如单组件渲染/测试）时返回空对象，CollapsibleSection 退回各自的本地折叠状态。
 */
export interface LeftPanelControl {
  open?: boolean;
  onToggle?: () => void;
}

export function useLeftPanel(key: string): LeftPanelControl {
  const ctx = useContext(Ctx);
  if (!ctx) return {};
  return { open: ctx.openKey === key, onToggle: () => ctx.toggle(key) };
}
