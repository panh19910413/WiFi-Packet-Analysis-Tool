// ============ 解析诊断面板：Worker 管线状态 + 逐帧容错错误聚合 ============
import { useState } from 'react';
import { useAnalysis } from '@/lib/analysis-store';
import { AlertTriangle, Activity } from 'lucide-react';

export function ParseDiagnostics() {
  const { state } = useAnalysis();
  const [open, setOpen] = useState(false);
  const s = state.summary;
  if (!s) return null;
  const skipped = s.skippedFrames ?? 0;
  const errs = s.parseErrors ?? [];
  const warns = s.warnings ?? [];
  if (!skipped && !errs.length && !warns.length) return null;

  return (
    <div className="border-b border-border/60 bg-amber-500/[0.04]">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-xs text-amber-300/90 transition-colors hover:bg-amber-500/10"
        aria-expanded={open}
      >
        <AlertTriangle className="size-3.5 shrink-0" />
        <span>
          解析诊断：跳过 {skipped} 个统计单元 · 错误类型 {errs.length} 种 · 警告 {warns.length} 条
        </span>
        <span className="ml-auto text-[10px] text-muted-foreground">{open ? '收起' : '展开'}</span>
      </button>
      {open && (
        <div className="thin-scroll max-h-40 space-y-2 overflow-y-auto px-3 pb-2.5">
          {errs.length > 0 && (
            <div>
              <div className="mb-1 flex items-center gap-1 text-[10px] uppercase tracking-wide text-muted-foreground">
                <Activity className="size-3" /> 错误聚合（按出现次数）
              </div>
              <ul className="space-y-0.5 font-mono text-[11px] text-amber-200/80">
                {errs.map((e, i) => (
                  <li key={i} className="flex justify-between gap-3">
                    <span className="truncate">{e.message}</span>
                    <span className="shrink-0 text-muted-foreground">×{e.count}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {warns.length > 0 && (
            <div>
              <div className="mb-1 text-[10px] uppercase tracking-wide text-muted-foreground">解析警告</div>
              <ul className="space-y-0.5 text-[11px] text-muted-foreground">
                {warns.map((w, i) => (<li key={i}>· {w}</li>))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
