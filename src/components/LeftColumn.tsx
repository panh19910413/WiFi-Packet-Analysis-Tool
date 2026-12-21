// ============ 左栏：上方四个折叠面板 + STA-AP 流列表 ============
// 布局契约（xl ≥1280px 三栏并排）：
//   1. 面板互斥展开——同一时刻只有一个面板占用高度（left-layout.tsx）；
//   2. 流列表保底 220px（标题 + 搜索 + 一张流卡），任何展开组合都不许把它压没；
//   3. 左栏自身允许纵向滚动兜底，内容超出时滚动而不是被 overflow-hidden 直接裁掉；
//   4. 展开态从 localStorage 恢复后做一次容量校验，放不下就自动收起（left-layout 里的 effect）。
// 窄屏（<xl）是单列堆叠、由外层 main 滚动，本列按内容自然高度展开。
import { useEffect, useRef } from 'react';
import { useAnalysis } from '@/lib/analysis-store';
import { LeftLayoutProvider, useLeftLayout } from '@/lib/left-layout';
import { ResizablePane } from './ResizablePane';
import { LeftLayoutBar } from './LeftLayoutBar';
import { ApOverviewPanel } from './ApOverviewPanel';
import { TargetGroupPanel } from './TargetGroupPanel';
import { SourceFilesPanel } from './SourceFilesPanel';
import { StreamPatternPanel } from './StreamPatternPanel';
import { FlowList } from './FlowList';

export function LeftColumn() {
  const { state } = useAnalysis();
  // 源文件时间线只在多文件会话出现：面板数量随之变化，容量预算也要跟着变
  const multi = (state.summary?.sources?.length ?? 0) > 0;
  return (
    <LeftLayoutProvider panelCount={multi ? 4 : 3}>
      <ResizablePane
        storageKey="packetscope-left-col"
        initial={300}
        min={220}
        max={560}
        className="flex-col bg-background xl:overflow-hidden"
      >
        <LeftColumnBody multi={multi} />
      </ResizablePane>
    </LeftLayoutProvider>
  );
}

function LeftColumnBody({ multi }: { multi: boolean }) {
  const { reportAvailable } = useLeftLayout();
  const ref = useRef<HTMLElement>(null);

  // 只上报 xl 下的真实可用高度：窄屏是单列堆叠，clientHeight 等于内容高度，
  // 拿它做容量判断会把面板全误收掉
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const report = () => {
      if (typeof window !== 'undefined' && window.innerWidth < 1280) {
        reportAvailable(0);
        return;
      }
      reportAvailable(el.clientHeight);
    };
    report();
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', report);
      return () => window.removeEventListener('resize', report);
    }
    const ro = new ResizeObserver(report);
    ro.observe(el);
    window.addEventListener('resize', report);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', report);
    };
  }, [reportAvailable]);

  return (
    <section ref={ref} className="thin-scroll flex min-h-0 flex-col xl:h-full xl:overflow-y-auto">
      <LeftLayoutBar />
      <div className="shrink-0 border-b border-border/60">
        <ApOverviewPanel />
      </div>
      <div className="shrink-0 border-b border-border/60">
        <TargetGroupPanel />
      </div>
      {/* 多文件会话才渲染：组件在单文件会话下返回 null，包裹层若常驻会留下一条悬空分割线 */}
      {multi && (
        <div className="shrink-0 border-b border-border/60">
          <SourceFilesPanel />
        </div>
      )}
      <div className="shrink-0 border-b border-border/60">
        <StreamPatternPanel />
      </div>
      {/* 流列表保底高度：132px 流卡 + 标题与搜索框，低于此值时左栏整体滚动，绝不裁掉标题 */}
      <div className="min-h-[320px] xl:min-h-[220px] xl:flex-1">
        <FlowList />
      </div>
    </section>
  );
}
