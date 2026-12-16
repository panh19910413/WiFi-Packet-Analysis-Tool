// ============ 当前流异常点表格：严重度色条 / 类型 / 时间 / 证据摘要，行点击选中 + 过滤表达式 + ↑↓/Enter 键盘导航 ============
import { useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Filter, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META, type AnomalyPoint } from '@/types/pcap';
import { VirtualList } from '@/components/VirtualList';
import { compileFilter } from '@/lib/anomaly-filter';

const SEV_META = {
  critical: { label: '严重', bar: 'bg-red-500', text: 'text-red-400' },
  warning: { label: '警告', bar: 'bg-amber-400', text: 'text-amber-300' },
  info: { label: '提示', bar: 'bg-slate-400', text: 'text-slate-300' },
} as const;

type SevFilter = 'all' | 'critical' | 'warning' | 'info';

function fmtClock(tsMs: number) {
  if (!tsMs) return '--:--:--.---';
  const d = new Date(tsMs);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function AnomalyTable() {
  const { state, dispatch } = useAnalysis();
  const [sev, setSev] = useState<SevFilter>('all');
  const [filterSrc, setFilterSrc] = useState(() => {
    try { return typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('filter') ?? '' : ''; } catch { return ''; }
  });
  const s = state.summary;
  const listRef = useRef<HTMLDivElement>(null);

  // 过滤表达式编译（失败时保留旧结果并展示错误）
  const compiled = useMemo(() => compileFilter(filterSrc), [filterSrc]);

  const list = useMemo(() => {
    if (!s) return [];
    let arr = s.anomalies;
    if (state.selectedFlowId) arr = arr.filter((a) => a.flowId === state.selectedFlowId);
    if (sev !== 'all') arr = arr.filter((a) => a.severity === sev);
    if (compiled.ok && compiled.test) arr = arr.filter(compiled.test);
    // 严重度优先排序，保证「严重」异常点不被海量提示淹没
    const rank = { critical: 0, warning: 1, info: 2 } as const;
    return [...arr].sort((x, y) => rank[x.severity] - rank[y.severity] || x.tsMs - y.tsMs);
  }, [s, state.selectedFlowId, sev, compiled]);

  const flowLabel = useMemo(() => {
    const f = s?.flows.find((x) => x.id === state.selectedFlowId);
    return f ? `${f.staMac} ⇄ ${f.apMac}` : '全部 STA-AP 流';
  }, [s, state.selectedFlowId]);

  const counts = useMemo(() => {
    const c = { critical: 0, warning: 0, info: 0 };
    for (const a of list) c[a.severity]++;
    return c;
  }, [list]);

  // ↑↓/Enter 键盘导航：在过滤输入框或列表容器聚焦时移动选中项
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!list.length) return;
      const t = e.target as HTMLElement | null;
      const inInput = !!t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
      // 输入框内保留原生光标移动，不劫持方向键
      if (inInput) return;
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Enter') return;
      const cur = list.findIndex((a) => a.id === state.selectedAnomalyId);
      if (e.key === 'Enter') {
        if (cur >= 0) return; // 已选中则不重复触发
        e.preventDefault();
        dispatch({ type: 'SELECT_ANOMALY', id: list[0].id });
        return;
      }
      e.preventDefault();
      const next = e.key === 'ArrowDown' ? Math.min(list.length - 1, cur + 1) : Math.max(0, cur < 0 ? 0 : cur - 1);
      dispatch({ type: 'SELECT_ANOMALY', id: list[next].id });
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [list, state.selectedAnomalyId, dispatch]);

  // 选中项滚出可视区时滚动定位
  useEffect(() => {
    const el = listRef.current?.querySelector('[data-selected="true"]');
    if (el) el.scrollIntoView({ block: 'nearest' });
  }, [state.selectedAnomalyId]);

  if (!s) return null;

  return (
    <div ref={listRef} className="flex min-h-0 flex-1 flex-col bg-background">
      {/* 工具条 */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border/60 px-3 py-2">
        <ShieldAlert size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">异常点定位</h2>
        <span className="truncate font-hex text-[11px] text-muted-foreground" title={flowLabel}>
          · {flowLabel}
        </span>
        <div className="relative ml-auto flex items-center gap-1">
          <Filter size={12} className="mr-0.5 text-muted-foreground" />
          <input
            value={filterSrc}
            onChange={(e) => setFilterSrc(e.target.value)}
            placeholder='过滤：sev=critical type=dns time>12:00:00'
            aria-label="异常过滤表达式"
            spellCheck={false}
            className={`h-6 w-52 rounded border bg-card/70 px-2 font-hex text-[11px] text-foreground outline-none transition-colors placeholder:text-muted-foreground/60 focus:ring-1 ${
              filterSrc && !compiled.ok ? 'border-red-500/70 ring-red-500/40' : 'border-border/60 focus:border-primary/60 focus:ring-primary/40'
            }`}
          />
          {filterSrc && (
            <button onClick={() => setFilterSrc('')} aria-label="清除过滤" className="rounded p-0.5 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground">
              <X size={12} />
            </button>
          )}
          {(['all', 'critical', 'warning', 'info'] as SevFilter[]).map((k) => (
            <button
              key={k}
              onClick={() => setSev(k)}
              className={`rounded px-2 py-0.5 text-[11px] transition-colors duration-150 ${
                sev === k
                  ? 'bg-primary/20 text-primary ring-1 ring-primary/50'
                  : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
              }`}
            >
              {k === 'all' ? `全部 ${list.length}` : `${SEV_META[k].label} ${counts[k]}`}
            </button>
          ))}
        </div>
        {filterSrc && !compiled.ok && (
          <p className="w-full font-hex text-[10.5px] text-red-400">✕ {compiled.error}</p>
        )}
      </div>

      {/* 表头 */}
      <div className="grid shrink-0 grid-cols-[8px_72px_110px_120px_minmax(0,1fr)_88px] items-center gap-2 border-b border-border/40 bg-card/50 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
        <span />
        <span>编号</span>
        <span>异常类型</span>
        <span className="font-hex normal-case">时间戳</span>
        <span>证据摘要（问题帧映射）</span>
        <span className="text-right">上下文帧</span>
      </div>

      {/* 列表（定高虚拟滚动，万级异常点仅渲染可视窗口行；↑↓ 键移动选中） */}
      <VirtualList
        items={list}
        itemHeight={57}
        className="thin-scroll min-h-0 flex-1 overflow-y-auto"
        empty={
          <div className="flex h-full min-h-40 flex-col items-center justify-center gap-2 text-muted-foreground">
            <ShieldCheck size={28} className="text-emerald-400/70" />
            <p className="text-[12px]">{filterSrc && compiled.ok ? '过滤条件下无匹配异常点' : '当前筛选下未发现异常点'}</p>
            <p className="text-[11px] opacity-70">调整过滤表达式、严重度或选择其他 STA-AP 流查看</p>
          </div>
        }
        renderItem={(a) => <AnomalyRow key={a.id} a={a} selected={state.selectedAnomalyId === a.id} onSelect={(id) => dispatch({ type: 'SELECT_ANOMALY', id })} />}
      />
    </div>
  );
}

function AnomalyRow({ a, selected, onSelect }: { a: AnomalyPoint; selected: boolean; onSelect: (id: string) => void }) {
  const meta = FRAME_STATUS_META[a.type];
  const sev = SEV_META[a.severity];
  return (
    <button
      data-selected={selected ? 'true' : undefined}
      onClick={() => onSelect(a.id)}
      className={`group grid h-[56px] w-full grid-cols-[8px_72px_110px_120px_minmax(0,1fr)_88px] items-center gap-2 border-b border-border/25 px-3 text-left transition-colors duration-150 ${
        selected ? 'bg-primary/12 ring-1 ring-inset ring-primary/40' : 'hover:bg-secondary/60'
      }`}
    >
      <span className={`h-7 w-full rounded-sm ${sev.bar} ${selected ? 'opacity-100' : 'opacity-70 group-hover:opacity-100'}`} />
      <span className="font-hex text-[11px] font-semibold text-foreground">{a.id}</span>
      <span
        className="inline-flex w-fit items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold"
        style={{ color: meta.color, background: meta.bg }}
      >
        <AlertTriangle size={10} /> {meta.label}
      </span>
      <span className="font-hex text-[11px] text-muted-foreground">{fmtClock(a.tsMs)}</span>
      <span className="min-w-0">
        <span className="block truncate text-[12px] font-medium text-foreground">{a.title}</span>
        <span className="block truncate font-hex text-[10.5px] text-muted-foreground">{a.evidence}</span>
      </span>
      <span className="text-right font-hex text-[10.5px] text-muted-foreground">
        #{a.contextStart}–{a.contextEnd}
        <span className={`ml-1 text-[9px] ${sev.text}`}>{sev.label}</span>
      </span>
    </button>
  );
}
