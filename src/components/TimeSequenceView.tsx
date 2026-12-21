// ============ 异常时序泳道图：以 AP 为轴分组，同一 AP 下每个 STA 独立泳道，MAC 栏可拖拽调宽 ============
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { GitCommitHorizontal, Radio } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META, type AnomalyPoint } from '@/types/pcap';
import { sequenceRange } from '@/lib/sequence-range';
import { StatusBadge } from './StatusBadge';

const SEV_COLOR = { critical: '#ef4444', warning: '#fbbf24', info: '#94a3b8' } as const;

/** 每个 AP 分组最多展开的 STA 泳道数，避免单 AP 下几十个 STA 撑爆视图 */
const MAX_STA_PER_AP = 12;

/** MAC 栏宽度：可拖拽调整、双击复位，宽度持久化到 localStorage */
const MAC_COL_KEY = 'packetscope-seq-maccol';
const MAC_COL_DEFAULT = 176;
const MAC_COL_MIN = 96;
const MAC_COL_MAX = 420;

function readMacCol() {
  try {
    const v = Number(localStorage.getItem(MAC_COL_KEY));
    if (Number.isFinite(v) && v >= MAC_COL_MIN && v <= MAC_COL_MAX) return v;
  } catch { /* 隐私模式回退默认值 */ }
  return MAC_COL_DEFAULT;
}

function fmtClock(tsMs: number) {
  if (!tsMs) return '--:--:--';
  const d = new Date(tsMs);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

interface Lane {
  key: string;
  staMac: string;
  apMac: string;
  ssid?: string;
  list: AnomalyPoint[];
  critical: number;
  warning: number;
}

interface ApGroup {
  apMac: string;
  ssid?: string;
  lanes: Lane[];
  total: number;
  hiddenSta: number;
  hiddenPoints: number;
}

export function TimeSequenceView() {
  const { state, dispatch } = useAnalysis();
  const s = state.summary;
  const wrapRef = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<{ a: AnomalyPoint; x: number; y: number } | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());

  // MAC 栏宽度可拖拽调整：长 MAC / 带 SSID 的标签不再被固定宽度截断
  const [macCol, setMacCol] = useState(readMacCol);
  const [colDrag, setColDrag] = useState(false);
  const colStart = useRef({ x: 0, w: 0 });

  useEffect(() => {
    if (!colDrag) return;
    const onMove = (e: MouseEvent) => {
      const next = colStart.current.w + (e.clientX - colStart.current.x);
      setMacCol(Math.min(MAC_COL_MAX, Math.max(MAC_COL_MIN, next)));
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
    try { localStorage.setItem(MAC_COL_KEY, String(Math.round(macCol))); } catch { /* 忽略配额/隐私模式错误 */ }
  }, [macCol, colDrag]);

  const resetMacCol = useCallback(() => setMacCol(MAC_COL_DEFAULT), []);

  // 以 AP 为轴分组：同一 AP 下每个 STA 单独一条泳道，绝不把多个 STA 的异常点合并到一条时间线
  const groups = useMemo<ApGroup[]>(() => {
    if (!s || !s.anomalies.length) return [];
    const flowById = new Map(s.flows.map((f) => [f.id, f]));

    const byAp = new Map<string, Map<string, AnomalyPoint[]>>();
    for (const a of s.anomalies) {
      const flow = flowById.get(a.flowId);
      // 无归属流的异常（全局/广播）单独归到「全局」分组，不混进任何 STA 泳道
      const apMac = flow?.apMac ?? 'global';
      const staMac = flow?.staMac ?? 'global';
      let staMap = byAp.get(apMac);
      if (!staMap) { staMap = new Map(); byAp.set(apMac, staMap); }
      const arr = staMap.get(staMac) ?? [];
      arr.push(a);
      staMap.set(staMac, arr);
    }

    const out: ApGroup[] = [];
    for (const [apMac, staMap] of byAp) {
      const allLanes: Lane[] = [];
      for (const [staMac, list] of staMap) {
        const flow = list.map((a) => flowById.get(a.flowId)).find(Boolean);
        allLanes.push({
          key: `${apMac}|${staMac}`,
          staMac,
          apMac,
          ssid: flow?.ssid,
          list: list.sort((x, y) => x.tsMs - y.tsMs),
          critical: list.filter((a) => a.severity === 'critical').length,
          warning: list.filter((a) => a.severity === 'warning').length,
        });
      }
      allLanes.sort((a, b) => b.list.length - a.list.length);
      const lanes = allLanes.slice(0, MAX_STA_PER_AP);
      const rest = allLanes.slice(MAX_STA_PER_AP);
      out.push({
        apMac,
        ssid: lanes.find((l) => l.ssid)?.ssid,
        lanes,
        total: allLanes.reduce((n, l) => n + l.list.length, 0),
        hiddenSta: rest.length,
        hiddenPoints: rest.reduce((n, l) => n + l.list.length, 0),
      });
    }
    out.sort((a, b) => b.total - a.total);
    return out;
  }, [s]);

  const laneCount = useMemo(() => groups.reduce((n, g) => n + g.lanes.length, 0), [groups]);

  // 时间轴必须覆盖整份抓包，不能由「可见异常点」反推（详见 sequence-range.ts）
  const range = useMemo(() => {
    if (!s) return { t0: 0, span: 1 };
    const visible: AnomalyPoint[] = [];
    for (const g of groups) for (const l of g.lanes) visible.push(...l.list);
    return sequenceRange(s.captureStart, s.captureEnd, s.frames, visible);
  }, [s, groups]);

  // 多文件会话：把每个源文件的时间区间映射到时间轴，画出文件边界
  const fileBands = useMemo(() => {
    const srcs = s?.sources;
    if (!srcs || srcs.length < 2) return [];
    return srcs.map((f, i) => ({
      id: f.id,
      name: f.name,
      left: ((f.startMs - range.t0) / range.span) * 100,
      width: Math.max(0.4, ((f.endMs - f.startMs) / range.span) * 100),
      tone: i % 2 === 0 ? 'bg-sky-500/10' : 'bg-violet-500/10',
      edge: i % 2 === 0 ? 'border-sky-400/40' : 'border-violet-400/40',
    }));
  }, [s, range]);

  if (!s) return null;

  const toggle = (apMac: string) => {
    setCollapsed((prev) => {
      const next = new Set(prev);
      if (next.has(apMac)) next.delete(apMac); else next.add(apMac);
      return next;
    });
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background">
      <div className="flex shrink-0 items-center gap-2 border-b border-border/60 px-3 py-2">
        <GitCommitHorizontal size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">异常时序分布</h2>
        <span className="font-hex text-[10.5px] text-muted-foreground">
          · {groups.length} 个 AP / {laneCount} 条 STA 泳道 /{' '}
          {s.anomalySampled
            ? `${s.anomalies.length} / ${s.anomalyTotal ?? s.anomalies.length} 个异常点（全时段抽样）`
            : `${s.anomalies.length} 个异常点`}
          {' '}/ 跨度 {Math.round(range.span)}ms
          {fileBands.length > 0 && ` / ${fileBands.length} 个文件拼接`}
        </span>
        <div className="ml-auto flex items-center gap-2 text-[10px] text-muted-foreground">
          {(['critical', 'warning', 'info'] as const).map((k) => (
            <span key={k} className="flex items-center gap-1">
              <i className="size-2 rounded-full" style={{ background: SEV_COLOR[k] }} />
              {k === 'critical' ? '严重' : k === 'warning' ? '警告' : '提示'}
            </span>
          ))}
        </div>
      </div>

      {s.anomalySampled && (
        <p className="shrink-0 border-b border-amber-500/25 bg-amber-500/5 px-3 py-1 text-[10px] leading-relaxed text-amber-300/90">
          异常点共 {s.anomalyTotal ?? 0} 条，超出单次展示上限，已按时间等分抽样保留 {s.anomalies.length} 条；
          异常表、批量导出与诊断报告同此范围，时间轴仍覆盖整份抓包。
        </p>
      )}

      {!groups.length ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 text-muted-foreground">
          <p className="text-[12px]">当前抓包未检测到异常点</p>
        </div>
      ) : (
        <div ref={wrapRef} className="thin-scroll relative min-h-0 flex-1 overflow-y-auto px-3 py-2" onMouseLeave={() => setHover(null)}>
          {/* 时间刻度：左侧留出 MAC 栏宽度 + 右侧计数列，与泳道对齐 */}
          <div
            className="mb-1 grid grid-cols-5 font-hex text-[9.5px] text-muted-foreground"
            style={{ marginLeft: macCol + 8, marginRight: 64 }}
          >
            {[0, 0.25, 0.5, 0.75, 1].map((p) => (
              <span key={p} className={p === 1 ? 'text-right' : undefined}>{fmtClock(range.t0 + range.span * p)}</span>
            ))}
          </div>

          {groups.map((g) => {
            const isCollapsed = collapsed.has(g.apMac);
            return (
              <div key={g.apMac} className="mb-2 rounded-md border border-border/50 bg-card/30">
                {/* AP 分组头：以 AP 为轴，点标题可折叠该 AP 下所有 STA 泳道 */}
                <button
                  type="button"
                  onClick={() => toggle(g.apMac)}
                  className="flex w-full items-center gap-2 border-b border-border/40 px-2 py-1.5 text-left transition-colors hover:bg-accent/40"
                >
                  <Radio size={12} className="shrink-0 text-primary" />
                  <span className="font-hex text-[11px] font-semibold text-foreground select-text">
                    {g.apMac === 'global' ? '全局 / 广播' : g.apMac}
                  </span>
                  {g.ssid && <span className="truncate text-[10.5px] text-muted-foreground">· {g.ssid}</span>}
                  <span className="ml-auto shrink-0 font-hex text-[10px] text-muted-foreground">
                    {g.lanes.length} STA / {g.total} 异常
                    {g.hiddenSta > 0 && `（另有 ${g.hiddenSta} STA / ${g.hiddenPoints} 点未展开）`}
                  </span>
                  <span className="shrink-0 text-[10px] text-muted-foreground">{isCollapsed ? '展开' : '收起'}</span>
                </button>

                {!isCollapsed && (
                  <div className="px-2 py-1.5">
                    {g.lanes.map((lane) => (
                      <div key={lane.key} className="group/lane mb-1 flex items-center">
                        <span
                          className="shrink-0 truncate pr-2 font-hex text-[10px] text-muted-foreground select-text"
                          style={{ width: macCol }}
                          title={`${lane.staMac} ⇄ ${lane.apMac}`}
                        >
                          {lane.staMac === 'global' ? '全局/广播' : lane.staMac}
                        </span>
                        {/* 泳道轨道左右各留 6px 内边距：首尾异常点圆点（直径 10px、居中于时间点）
                            不再压到左侧 MAC 标签上，避免标签与圆点重叠 */}
                        <div className="relative h-6 flex-1 rounded bg-card/60 px-1.5 ring-1 ring-inset ring-border/40 transition-colors group-hover/lane:bg-card">
                          <div className="relative h-full">
                            {fileBands.map((b) => (
                              <span
                                key={b.id}
                                title={`${b.name} · ${fmtClock(range.t0 + (b.left / 100) * range.span)}`}
                                className={`pointer-events-none absolute inset-y-0 border-l ${b.tone} ${b.edge}`}
                                style={{ left: `${b.left}%`, width: `${b.width}%` }}
                              />
                            ))}
                            <span className="absolute left-0 right-0 top-1/2 h-px bg-border/50" />
                            {lane.list.map((a) => {
                              const left = ((a.tsMs - range.t0) / range.span) * 100;
                              const meta = FRAME_STATUS_META[a.type];
                              const sel = state.selectedAnomalyId === a.id;
                              return (
                                <button
                                  key={a.id}
                                  aria-label={`${a.id} ${meta?.label ?? a.type}`}
                                  onMouseEnter={(e) => {
                                    const r = wrapRef.current?.getBoundingClientRect();
                                    if (r) setHover({ a, x: e.clientX - r.left, y: e.clientY - r.top });
                                  }}
                                  onClick={() => dispatch({ type: 'SELECT_ANOMALY', id: a.id })}
                                  className={`absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full transition-transform duration-100 hover:scale-150 ${sel ? 'scale-150 ring-2 ring-primary' : ''}`}
                                  style={{ left: `${left}%`, background: meta?.color ?? SEV_COLOR[a.severity], boxShadow: sel ? `0 0 6px ${meta?.color ?? SEV_COLOR[a.severity]}` : undefined }}
                                />
                              );
                            })}
                          </div>
                        </div>
                        <span className="w-14 shrink-0 pl-2 text-right font-hex text-[9.5px] text-muted-foreground">
                          {lane.critical > 0 && <span className="text-red-400">{lane.critical}!</span>}
                          {lane.critical > 0 && lane.warning > 0 && ' '}
                          {lane.warning > 0 && <span className="text-amber-400">{lane.warning}△</span>}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}

          {/* MAC 栏拖拽手柄：覆盖在泳道左侧标签列右缘，双击复位 */}
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label="拖拽调整 MAC 栏宽度，双击复位"
            title="拖拽调整 MAC 栏宽度 · 双击复位"
            onMouseDown={(e) => {
              e.preventDefault();
              colStart.current = { x: e.clientX, w: macCol };
              setColDrag(true);
            }}
            onDoubleClick={resetMacCol}
            className="group/col absolute bottom-2 top-6 z-10 w-2 cursor-col-resize"
            style={{ left: macCol + 4 }}
          >
            <span
              className={`absolute inset-y-0 left-1/2 w-px -translate-x-1/2 transition-colors duration-150 ${
                colDrag ? 'bg-primary' : 'bg-transparent group-hover/col:bg-primary/60'
              }`}
            />
          </div>

          {hover && (
            <div
              className="pointer-events-none absolute z-20 max-w-64 rounded-md border border-border/70 bg-popover/95 px-2.5 py-1.5 shadow-xl backdrop-blur-sm"
              style={{ left: Math.min(hover.x + 10, (wrapRef.current?.clientWidth ?? 300) - 260), top: hover.y + 12 }}
            >
              <p className="flex items-center gap-1.5">
                <span className="font-hex text-[10.5px] font-semibold text-foreground">{hover.a.id}</span>
                <StatusBadge status={hover.a.type} className="!px-1 !py-px !text-[9.5px]" />
              </p>
              <p className="mt-0.5 line-clamp-2 text-[10.5px] leading-snug text-muted-foreground">{hover.a.title}</p>
              <p className="mt-0.5 font-hex text-[9.5px] text-muted-foreground/80">{fmtClock(hover.a.tsMs)} · 帧 #{hover.a.frameIndex}</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
