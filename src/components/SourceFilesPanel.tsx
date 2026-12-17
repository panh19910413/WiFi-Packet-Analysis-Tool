// ============ 多文件会话源文件面板：展示参与时间线拼接的抓包清单 ============
// 仅在多文件会话（state.sourceFiles 非空）时渲染；单文件/流式会话不占位。
import { useState } from 'react';
import { ChevronDown, ChevronRight, Files, TriangleAlert } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';

function fmtBytes(n: number): string {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

function fmtClock(ms: number): string {
  if (!ms) return '—';
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function SourceFilesPanel() {
  const { state } = useAnalysis();
  const [open, setOpen] = useState(true);
  const sources = state.summary?.sources ?? [];
  if (!sources.length) return null;

  const totalFrames = sources.reduce((s, x) => s + x.frames, 0);
  const totalSize = sources.reduce((s, x) => s + x.size, 0);
  const warnCount = sources.filter((x) => x.warnings.length).length;
  // 时间线跨度：用于每行占比条
  const spanStart = Math.min(...sources.map((x) => x.startMs || Infinity));
  const spanEnd = Math.max(...sources.map((x) => x.endMs || 0));
  const span = Math.max(1, spanEnd - spanStart);

  return (
    <div className="flex flex-col">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-1.5 px-3 py-1.5 text-left transition-colors duration-150 hover:bg-accent/40"
      >
        {open ? <ChevronDown size={12} className="text-primary" /> : <ChevronRight size={12} className="text-muted-foreground" />}
        <Files size={12} className="text-sky-400" />
        <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">源文件时间线</span>
        <span className="ml-auto font-hex text-[10.5px] text-muted-foreground">
          {sources.length} 个 · {totalFrames.toLocaleString()} 帧 · {fmtBytes(totalSize)}
        </span>
      </button>

      {open && (
        <div className="thin-scroll max-h-[168px] min-h-0 shrink-0 overflow-y-auto overflow-x-hidden px-2 pb-2">
          {warnCount > 0 && (
            <p className="mb-1.5 flex items-start gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10.5px] leading-snug text-amber-300">
              <TriangleAlert size={11} className="mt-0.5 shrink-0" />
              {warnCount} 个文件存在解析告警，详见解析诊断
            </p>
          )}
          <ul className="flex flex-col gap-1">
            {sources.map((src, i) => {
              const left = ((src.startMs - spanStart) / span) * 100;
              const width = Math.max(2, ((src.endMs - src.startMs) / span) * 100);
              return (
                <li key={src.id} className="rounded border border-border/50 bg-card/50 px-2 py-1.5">
                  <div className="flex items-center gap-1.5">
                    <span className="font-hex shrink-0 text-[10px] text-muted-foreground/70">#{i + 1}</span>
                    <span className="truncate text-[11px] font-medium text-foreground/90" title={src.name}>{src.name}</span>
                    <span className="ml-auto shrink-0 font-hex text-[10px] text-muted-foreground">
                      {src.frames.toLocaleString()} 帧
                    </span>
                  </div>
                  <div className="mt-1 flex items-center gap-1.5">
                    <span className="font-hex shrink-0 text-[9.5px] text-muted-foreground/70">
                      {fmtClock(src.startMs)}–{fmtClock(src.endMs)}
                    </span>
                    {/* 时间线占比条：直观看出各文件在全局时间轴上的位置与重叠 */}
                    <div className="relative h-1 min-w-0 flex-1 overflow-hidden rounded-full bg-secondary/70">
                      <div
                        className="absolute inset-y-0 rounded-full bg-sky-400/70"
                        style={{ left: `${Math.min(98, Math.max(0, left))}%`, width: `${Math.min(100 - Math.min(98, Math.max(0, left)), width)}%` }}
                      />
                    </div>
                    <span className="font-hex shrink-0 text-[9.5px] text-muted-foreground/70">{fmtBytes(src.size)}</span>
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
