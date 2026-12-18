// ============ 当前流异常点表格：严重度色条 / 类型 / 时间 / 证据摘要，行点击选中 + 过滤表达式 + ↑↓/Enter 键盘导航 ============
import { useEffect, useMemo, useRef, useState } from 'react';
import { Filter, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import type { AnomalyPoint } from '@/types/pcap';
import { StatusBadge } from '@/components/StatusBadge';
import { FilterCheatSheet } from '@/components/FilterCheatSheet';
import { VirtualList } from '@/components/VirtualList';
import { compileFilter } from '@/lib/anomaly-filter';
import { onClickUnlessSelecting } from '@/lib/text-selection';

const SEV_META = {
  critical: { label: '严重', bar: 'bg-red-500', text: 'text-red-400' },
  warning: { label: '警告', bar: 'bg-amber-400', text: 'text-amber-300' },
  info: { label: '提示', bar: 'bg-slate-400', text: 'text-slate-300' },
} as const;

type SevFilter = 'all' | 'critical' | 'warning' | 'info';

/** 证据摘要列宽度：可拖拽调整、双击复位，持久化到 localStorage */
const EVIDENCE_COL_KEY = 'packetscope-anomaly-evidence-col';
const EVIDENCE_COL_DEFAULT = 0; // 0 表示自适应剩余空间
const EVIDENCE_COL_MIN = 160;
const EVIDENCE_COL_MAX = 900;

function readEvidenceCol() {
  try {
    const v = Number(localStorage.getItem(EVIDENCE_COL_KEY));
    if (Number.isFinite(v) && v >= EVIDENCE_COL_MIN && v <= EVIDENCE_COL_MAX) return v;
  } catch { /* 隐私模式回退自适应 */ }
  return EVIDENCE_COL_DEFAULT;
}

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

  // 证据摘要列宽度可拖拽调整：长证据不再被固定列宽截断
  const [evCol, setEvCol] = useState(readEvidenceCol);
  const [colDrag, setColDrag] = useState(false);
  const colStart = useRef({ x: 0, w: 0 });

  useEffect(() => {
    if (!colDrag) return;
    const onMove = (e: MouseEvent) => {
      const next = colStart.current.w + (e.clientX - colStart.current.x);
      setEvCol(Math.min(EVIDENCE_COL_MAX, Math.max(EVIDENCE_COL_MIN, next)));
    };
    const onUp = () => setColDrag(false);
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    };
  }, [colDrag]);

  useEffect(() => {
    if (colDrag) return;
    try {
      if (evCol > 0) localStorage.setItem(EVIDENCE_COL_KEY, String(Math.round(evCol)));
      else localStorage.removeItem(EVIDENCE_COL_KEY);
    } catch { /* 忽略配额/隐私模式错误 */ }
  }, [evCol, colDrag]);

  // 列模板：证据摘要列 0 表示自适应剩余空间，拖拽后固定为像素宽度
  // 窄屏（<xl）下固定列宽合计已超过容器宽度，会把证据摘要列压成 0 宽、表头文字竖排；
  // 因此窄屏改用「固定列收窄 + 证据摘要最小宽度」的模板，并允许表格横向滚动。
  const gridCols = `8px 72px 110px 120px ${evCol > 0 ? `${Math.round(evCol)}px` : 'minmax(0,1fr)'} 88px`;
  const gridColsNarrow = `8px 56px 92px 104px ${evCol > 0 ? `${Math.round(evCol)}px` : 'minmax(180px,1fr)'} 76px`;
  // 表头与行共用同一套列模板：通过 CSS 变量下发，避免两处各写一份导致错位
  // 窄屏（<xl）用收窄模板，宽屏用完整模板
  const colsVar = {
    '--anomaly-cols': gridCols,
    '--anomaly-cols-narrow': gridColsNarrow,
    // 列宽拖拽手柄要贴合当前证据列右缘：宽屏/窄屏两套模板的固定列宽度不同，
    // 手柄偏移统一走这个变量，避免窄屏下按宽屏数值算而飘到列边界右侧
    '--anomaly-ev-w': `${evCol > 0 ? Math.round(evCol) : 0}px`,
  } as React.CSSProperties;
  // 窄屏下证据摘要列有最小宽度，整表可能超出容器，故外层允许横向滚动
  const colsClass = 'max-xl:[grid-template-columns:var(--anomaly-cols-narrow)]';
  // 窄屏最小宽度：与收窄模板的固定列合计（8+56+92+104+180+76 + 5×8 gap + 24 padding ≈ 580）对齐，
  // 留出余量避免横向滚动条常驻
  const minWClass = 'max-xl:min-w-[600px]';

  // 过滤表达式编译（失败时保留旧结果并展示错误）
  const compiled = useMemo(() => compileFilter(filterSrc), [filterSrc]);

  const list = useMemo(() => {
    if (!s) return [];
    let arr = s.anomalies;
    // 目标组（AP）范围约束：activeGroupId 形如 tg_<bssid 去冒号>，先按 AP 收敛再按流收敛
    if (state.activeGroupId) {
      const bssid = state.activeGroupId.replace(/^tg_/, '');
      const apFlows = new Set(
        s.flows.filter((f) => f.apMac.replace(/:/g, '') === bssid).map((f) => f.id),
      );
      arr = arr.filter((a) => apFlows.has(a.flowId));
    }
    if (state.selectedFlowId) arr = arr.filter((a) => a.flowId === state.selectedFlowId);
    if (sev !== 'all') arr = arr.filter((a) => a.severity === sev);
    if (compiled.ok && compiled.test) arr = arr.filter(compiled.test);
    // 严重度优先排序，保证「严重」异常点不被海量提示淹没
    const rank = { critical: 0, warning: 1, info: 2 } as const;
    return [...arr].sort((x, y) => rank[x.severity] - rank[y.severity] || x.tsMs - y.tsMs);
  }, [s, state.activeGroupId, state.selectedFlowId, sev, compiled]);

  // 目标组内该 AP 下的全部 STA 流（多 STA 单 AP 时供用户逐个切换查看）
  const groupStas = useMemo(() => {
    if (!s || !state.activeGroupId) return [];
    const bssid = state.activeGroupId.replace(/^tg_/, '');
    return s.flows
      .filter((f) => f.apMac.replace(/:/g, '') === bssid)
      .sort((a, b) => (b.upFrames + b.downFrames) - (a.upFrames + a.downFrames));
  }, [s, state.activeGroupId]);

  // 行内 MAC 展示：按 flowId 反查 STA/AP，避免每行重复查找
  const flowMacs = useMemo(() => {
    const m = new Map<string, { sta: string; ap: string }>();
    for (const f of s?.flows ?? []) m.set(f.id, { sta: f.staMac, ap: f.apMac });
    return m;
  }, [s]);

  const flowLabel = useMemo(() => {
    const f = s?.flows.find((x) => x.id === state.selectedFlowId);
    if (f) return `${f.staMac} ⇄ ${f.apMac}`;
    if (state.activeGroupId) {
      const bssid = state.activeGroupId.replace(/^tg_/, '');
      const ap = s?.flows.find((x) => x.apMac.replace(/:/g, '') === bssid)?.apMac;
      return ap ? `全部 STA ⇄ ${ap}` : '全部 STA-AP 流';
    }
    return '全部 STA-AP 流';
  }, [s, state.selectedFlowId, state.activeGroupId]);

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
  // 焦点在输入框时不滚：用 ↑↓ 逐条浏览异常点时，scrollIntoView 会让整个滚动容器带着输入框下移，
  // 输入框被顶出可视区、过滤表达式看不到自己在改什么
  useEffect(() => {
    const t = document.activeElement as HTMLElement | null;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable)) return;
    const el = listRef.current?.querySelector('[data-selected="true"]');
    if (el) el.scrollIntoView({ block: 'nearest' });
  }, [state.selectedAnomalyId]);

  // 选中项被当前筛选排除后必须清空：右栏检查器是按全量 anomalies 查选中项的，
  // 不清空会继续展示一条中栏已看不到、也不在当前 AP/严重度/过滤范围内的陈旧异常点，
  // 用户会误以为它仍属于当前筛选结果
  useEffect(() => {
    if (!state.selectedAnomalyId) return;
    if (list.some((a) => a.id === state.selectedAnomalyId)) return;
    if (import.meta.env.DEV) console.log('[anomaly-table] 选中项已被筛选排除，清空选中：', state.selectedAnomalyId);
    dispatch({ type: 'SELECT_ANOMALY', id: null });
  }, [list, state.selectedAnomalyId, dispatch]);

  if (!s) return null;

  return (
    <div ref={listRef} className="flex min-h-0 flex-1 flex-col bg-background" style={colsVar}>
      {/* 工具条 */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border/60 px-3 py-2">
        <ShieldAlert size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">异常点定位</h2>
        <span className="truncate font-hex text-[11px] text-muted-foreground select-text" title={flowLabel}>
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
          {/* 字段速查：示例点击后按 and 追加，不覆盖已输入的条件 */}
          <FilterCheatSheet
            onPick={(expr) => setFilterSrc((v) => (v.trim() ? `${v.trim()} and ${expr}` : expr))}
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

      {/* 目标组内 STA 切换：多 STA 单 AP 时逐个查看，或直接看全 STA 汇总 */}
      {groupStas.length > 1 && (
        <div className="flex shrink-0 flex-wrap items-center gap-1 border-b border-border/40 bg-card/30 px-3 py-1.5">
          <span className="mr-0.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">STA</span>
          <button
            onClick={() => dispatch({ type: 'SELECT_FLOW', id: null })}
            className={`rounded px-2 py-0.5 font-hex text-[10.5px] transition-colors duration-150 ${
              !state.selectedFlowId
                ? 'bg-primary/20 text-primary ring-1 ring-primary/50'
                : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
            }`}
            title="查看该 AP 下全部 STA 的异常事件"
          >
            全部 STA（{groupStas.length}）
          </button>
          {groupStas.map((f) => (
            <button
              key={f.id}
              onClick={() => dispatch({ type: 'SELECT_FLOW', id: state.selectedFlowId === f.id ? null : f.id })}
              className={`rounded px-2 py-0.5 font-hex text-[10.5px] transition-colors duration-150 ${
                state.selectedFlowId === f.id
                  ? 'bg-primary/20 text-primary ring-1 ring-primary/50'
                  : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
              }`}
              title={`${f.staMac} ⇄ ${f.apMac}`}
            >
              {f.staMac}
            </button>
          ))}
        </div>
      )}

      {/* 表头（证据摘要列右缘可拖拽调宽，双击复位） */}
      <div
        className={`relative grid shrink-0 items-center gap-2 border-b border-border/40 bg-card/50 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground ${minWClass} ${colsClass}`}
        style={{ gridTemplateColumns: 'var(--anomaly-cols)' }}
      >
        <span />
        <span className="whitespace-nowrap">编号</span>
        <span className="whitespace-nowrap">异常类型</span>
        <span className="whitespace-nowrap font-hex normal-case">时间戳</span>
        <span className="whitespace-nowrap">证据摘要（问题帧映射）</span>
        <span className="whitespace-nowrap text-right">上下文帧</span>
        {/* 列宽拖拽手柄：宽屏/窄屏两套列模板的固定列宽度不同（72/110/120/88 与 56/92/104/76），
            原先只按宽屏数值定位，窄屏下会飘到实际列边界右侧；这里按断点各放一个 */}
        {[
          { key: 'wide', cls: 'max-xl:hidden', left: 'calc(8px + 72px + 110px + 120px + var(--anomaly-ev-w) + 3rem)' },
          { key: 'narrow', cls: 'xl:hidden', left: 'calc(8px + 56px + 92px + 104px + var(--anomaly-ev-w) + 3rem)' },
        ].map((g) => (
          <div
            key={g.key}
            role="separator"
            aria-orientation="vertical"
            aria-label="拖拽调整证据摘要列宽度，双击复位"
            title="拖拽调整列宽 · 双击复位"
            onMouseDown={(e) => {
              e.preventDefault();
              // evCol 为 0（自适应）时按当前实际列宽起步，否则面板宽度与起始值对不上会跳变
              const hostW = e.currentTarget.parentElement?.clientWidth ?? 0;
              colStart.current = { x: e.clientX, w: evCol > 0 ? evCol : Math.max(200, Math.round(hostW * 0.4)) };
              setColDrag(true);
            }}
            onDoubleClick={() => setEvCol(EVIDENCE_COL_DEFAULT)}
            className={`group/col absolute inset-y-0 z-10 w-2 cursor-col-resize ${g.cls}`}
            style={{ left: g.left }}
          >
            <span
              className={`absolute inset-y-0 left-1/2 w-px -translate-x-1/2 transition-colors duration-150 ${
                colDrag ? 'bg-primary' : 'bg-transparent group-hover/col:bg-primary/60'
              }`}
            />
          </div>
        ))}
      </div>

      {/* 列表（定高虚拟滚动，万级异常点仅渲染可视窗口行；↑↓ 键移动选中） */}
      {/* 虚拟列表内部用绝对定位 + translateY 渲染行，行高固定 57px；
          容器必须裁掉超出部分，否则滚动时行会溢出到下方批量导出条上 */}
      <VirtualList
        items={list}
        itemHeight={57}
        resetKey={`${state.activeGroupId ?? ''}|${state.selectedFlowId ?? ''}|${sev}|${filterSrc}`}
        className="thin-scroll min-h-0 flex-1 overflow-y-auto overflow-x-hidden max-xl:overflow-x-auto"
        empty={
          <div className="flex h-full min-h-40 flex-col items-center justify-center gap-2 text-muted-foreground">
            <ShieldCheck size={28} className="text-emerald-400/70" />
            <p className="text-[12px]">{filterSrc && compiled.ok ? '过滤条件下无匹配异常点' : '当前筛选下未发现异常点'}</p>
            <p className="text-[11px] opacity-70">调整过滤表达式、严重度或选择其他 STA-AP 流查看</p>
          </div>
        }
        renderItem={(a) => (
          <AnomalyRow
            key={a.id}
            a={a}
            macs={flowMacs.get(a.flowId)}
            showMacs={!state.selectedFlowId}
            colsClass={colsClass}
            minWClass={minWClass}
            selected={state.selectedAnomalyId === a.id}
            onSelect={(id) => dispatch({ type: 'SELECT_ANOMALY', id })}
          />
        )}
      />
    </div>
  );
}

function AnomalyRow({ a, macs, showMacs, selected, onSelect, colsClass, minWClass }: { a: AnomalyPoint; macs?: { sta: string; ap: string }; showMacs: boolean; selected: boolean; onSelect: (id: string) => void; colsClass: string; minWClass: string }) {
  const sev = SEV_META[a.severity];
  return (
    <button
      data-selected={selected ? 'true' : undefined}
      onClick={onClickUnlessSelecting(() => onSelect(a.id))}
      className={`group grid h-[56px] w-full items-center gap-2 border-b border-border/25 px-3 text-left transition-colors duration-150 ${minWClass} ${colsClass} ${
        selected ? 'bg-primary/12 ring-1 ring-inset ring-primary/40' : 'hover:bg-secondary/60'
      }`}
      style={{ gridTemplateColumns: 'var(--anomaly-cols)' }}
    >
      <span className={`h-7 w-full rounded-sm ${sev.bar} ${selected ? 'opacity-100' : 'opacity-70 group-hover:opacity-100'}`} />
      <span className="whitespace-nowrap font-hex text-[11px] font-semibold text-foreground">{a.id}</span>
      <StatusBadge status={a.type} />
      <span className="whitespace-nowrap font-hex text-[11px] text-muted-foreground">{fmtClock(a.tsMs)}</span>
      <span className="min-w-0">
        <span className="block truncate text-[12px] font-medium text-foreground">{a.title}</span>
        <span className="block truncate font-hex text-[10.5px] text-muted-foreground">{a.evidence}</span>
        {macs && showMacs && (
          <span className="block truncate font-hex text-[10px] text-muted-foreground/80 select-text" title={`${macs.sta} ⇄ ${macs.ap}`}>
            {macs.sta} ⇄ {macs.ap}
          </span>
        )}
      </span>
      <span className="whitespace-nowrap text-right font-hex text-[10.5px] text-muted-foreground">
        #{a.contextStart}–{a.contextEnd}
        <span className={`ml-1 text-[9px] ${sev.text}`}>{sev.label}</span>
      </span>
    </button>
  );
}
