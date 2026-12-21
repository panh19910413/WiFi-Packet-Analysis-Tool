// ============ 左栏面板工具条：显示当前展开的面板，提供「全部收起 / 重置布局」出口 ============
// 用户把 AP 总览展开到处翻查后，需要一键回到「只有流列表」的主视图。
import { Layers, RotateCcw } from 'lucide-react';
import { useLeftLayout } from '@/lib/left-layout';

export function LeftLayoutBar() {
  const { openKey, collapseAll, resetLayout } = useLeftLayout();
  return (
    <div className="flex shrink-0 items-center gap-1.5 border-b border-border/60 bg-card/30 px-2 py-1">
      <Layers size={11} className="shrink-0 text-muted-foreground" aria-hidden />
      <span className="text-[10px] text-muted-foreground">上方面板</span>
      <span className="font-hex truncate text-[10px] text-muted-foreground/70">
        {openKey ? '已展开 1 个' : '均未展开'}
      </span>
      <button
        type="button"
        onClick={collapseAll}
        disabled={!openKey}
        aria-label="收起左栏所有面板"
        title="收起左栏所有面板，只留流列表"
        className="ml-auto shrink-0 rounded px-1.5 py-0.5 text-[10px] text-muted-foreground transition-colors duration-150 hover:bg-secondary hover:text-foreground disabled:opacity-40 disabled:hover:bg-transparent disabled:hover:text-muted-foreground"
      >
        全部收起
      </button>
      <button
        type="button"
        onClick={resetLayout}
        aria-label="重置左栏布局"
        title="重置左栏布局（清掉记住的展开态）"
        className="flex shrink-0 items-center gap-0.5 rounded px-1.5 py-0.5 text-[10px] text-muted-foreground transition-colors duration-150 hover:bg-secondary hover:text-foreground"
      >
        <RotateCcw size={10} aria-hidden /> 重置布局
      </button>
    </div>
  );
}
