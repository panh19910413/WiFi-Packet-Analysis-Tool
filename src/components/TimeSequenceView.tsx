// ============ 异常时序泳道图：按 STA-AP 流分泳道，时间轴上散布异常点，点击联动选中 ============
import { useMemo, useRef, useState } from 'react';
import { GitCommitHorizontal } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META, type AnomalyPoint } from '@/types/pcap';

const SEV_COLOR = { critical: '#ef4444', warning: '#fbbf24', info: '#94a3b8' } as const;

function fmtClock(tsMs: number) {
  if (!tsMs) return '--:--:--';
  const d = new Date(tsMs);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function TimeSequenceView() {
  const { state, dispatch } = useAnalysis();
  const s = state.summary;
  const wrapRef = useRef<HTMLDivElement>(null);
  const [hover, setHover] = useState<{ a: AnomalyPoint; x: number; y: number } | null>(null);

  // 泳道 = 有异常的流（按异常数降序，最多 12 条）
  const lanes = useMemo(() => {
    if (!s || !s.anomalies.length) return [];
    const byFlow = new Map<string, AnomalyPoint[]>();
    for (const a of s.anomalies) {
      const arr = byFlow.get(a.flowId) ?? [];
      arr.push(a);
      byFlow.set(a.flowId, arr);
    }
    const rows = [...byFlow.entries()].map(([fid, list]) => {
      const flow = s.flows.find((f) => f.id === fid);
      return {
        fid,
        label: flow ? `${flow.staMac} ⇄ ${flow.apMac}` : fid === 'global' ? '全局/广播' : fid,
        list: list.sort((x, y) => x.tsMs - y.tsMs),
      };
    });
    rows.sort((a, b) => b.list.length - a.list.length);
    return rows.slice(0, 12);
  }, [s]);

  const range = useMemo(() => {
    if (!lanes.length) return { t0: 0, span: 1 };
    let t0 = Infinity;
    let t1 = -Infinity;
    for (const l of lanes) for (const a of l.list) { t0 = Math.min(t0, a.tsMs); t1 = Math.max(t1, a.tsMs); }
    return { t0, span: Math.max(1, t1 - t0) };
  }, [lanes]);

  if (!s) return null;

  return (
    <div className="flex min-h-0 flex-1 flex-col bg-background">
      <div className="flex shrink-0 items-center gap-2 border-b border-border/60 px-3 py-2">
        <GitCommitHorizontal size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">异常时序分布</h2>
        <span className="font-hex text-[10.5px] text-muted-foreground">
          · {lanes.length} 条泳道 / {s.anomalies.length} 个异常点 / 跨度 {Math.round(range.span)}ms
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

      {!lanes.length ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 text-muted-foreground">
          <p className="text-[12px]">当前抓包未检测到异常点</p>
        </div>
      ) : (
        <div ref={wrapRef} className="thin-scroll relative min-h-0 flex-1 overflow-y-auto px-3 py-2" onMouseLeave={() => setHover(null)}>
          {/* 时间刻度 */}
          <div className="mb-1 ml-40 grid grid-cols-4 font-hex text-[9.5px] text-muted-foreground">
            {[0, 0.25, 0.5, 0.75].map((p) => (
              <span key={p}>{fmtClock(range.t0 + range.span * p)}</span>
            ))}
          </div>
          {lanes.map((lane) => (
            <div key={lane.fid} className="group/lane mb-1 flex items-center">
              <span className="w-40 shrink-0 truncate pr-2 font-hex text-[10px] text-muted-foreground" title={lane.label}>
                {lane.label}
              </span>
              <div className="relative h-6 flex-1 rounded bg-card/60 ring-1 ring-inset ring-border/40 transition-colors group-hover/lane:bg-card">
                {/* 中位基线 */}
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
          ))}
          {hover && (
            <div
              className="pointer-events-none absolute z-20 max-w-64 rounded-md border border-border/70 bg-popover/95 px-2.5 py-1.5 shadow-xl backdrop-blur-sm"
              style={{ left: Math.min(hover.x + 10, (wrapRef.current?.clientWidth ?? 300) - 260), top: hover.y + 12 }}
            >
              <p className="font-hex text-[10.5px] font-semibold text-foreground">
                {hover.a.id} · {FRAME_STATUS_META[hover.a.type]?.label ?? hover.a.type}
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
