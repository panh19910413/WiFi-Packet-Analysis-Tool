// ============ 当前流异常点表格：严重度色条 / 类型 / 时间 / 证据摘要，行点击选中 ============
import { useMemo, useState } from 'react';
import { AlertTriangle, Filter, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META, type AnomalyPoint } from '@/types/pcap';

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
  const s = state.summary;

  const list = useMemo(() => {
    if (!s) return [];
    let arr = s.anomalies;
    if (state.selectedFlowId) arr = arr.filter((a) => a.flowId === state.selectedFlowId);
    if (sev !== 'all') arr = arr.filter((a) => a.severity === sev);
    // 严重度优先排序，保证「严重」异常点不被海量提示淹没
    const rank = { critical: 0, warning: 1, info: 2 } as const;
    return [...arr].sort((x, y) => rank[x.severity] - rank[y.severity] || x.tsMs - y.tsMs);
  }, [s, state.selectedFlowId, sev]);

  const flowLabel = useMemo(() => {
    const f = s?.flows.find((x) => x.id === state.selectedFlowId);
    return f ? `${f.staMac} ⇄ ${f.apMac}` : '全部 STA-AP 流';
  }, [s, state.selectedFlowId]);

  const counts = useMemo(() => {
    const c = { critical: 0, warning: 0, info: 0 };
    for (const a of list) c[a.severity]++;
    return c;
  }, [list]);

  if (!s) return null;

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background">
      {/* 工具条 */}
      <div className="flex shrink-0 items-center gap-2 border-b border-border/60 px-3 py-2">
        <ShieldAlert size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">异常点定位</h2>
        <span className="truncate font-hex text-[11px] text-muted-foreground" title={flowLabel}>
          · {flowLabel}
        </span>
        <div className="ml-auto flex items-center gap-1">
          <Filter size={12} className="mr-0.5 text-muted-foreground" />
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

      {/* 列表 */}
      <div className="thin-scroll min-h-0 flex-1 overflow-y-auto">
        {list.length === 0 ? (
          <div className="flex h-full min-h-40 flex-col items-center justify-center gap-2 text-muted-foreground">
            <ShieldCheck size={28} className="text-emerald-400/70" />
            <p className="text-[12px]">当前筛选下未发现异常点</p>
            <p className="text-[11px] opacity-70">切换严重度或选择其他 STA-AP 流查看</p>
          </div>
        ) : (
          list.map((a) => <AnomalyRow key={a.id} a={a} selected={state.selectedAnomalyId === a.id} onSelect={(id) => dispatch({ type: 'SELECT_ANOMALY', id })} />)
        )}
      </div>
    </div>
  );
}

function AnomalyRow({ a, selected, onSelect }: { a: AnomalyPoint; selected: boolean; onSelect: (id: string) => void }) {
  const meta = FRAME_STATUS_META[a.type];
  const sev = SEV_META[a.severity];
  return (
    <button
      onClick={() => onSelect(a.id)}
      className={`group grid w-full grid-cols-[8px_72px_110px_120px_minmax(0,1fr)_88px] items-center gap-2 border-b border-border/25 px-3 py-2 text-left transition-colors duration-150 ${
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
