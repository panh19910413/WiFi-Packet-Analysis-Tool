// ============ STA-AP 流列表：健康分环 + 流量统计，点击过滤异常表 ============
import { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, CheckCircle2, Search, Wifi, X } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { VirtualList } from './VirtualList';
import type { StaApFlow } from '@/types/pcap';

/** 单张流卡片固定高度（px）：VirtualList 依赖固定行高做定位，卡片内容需在此高度内 */
const FLOW_CARD_HEIGHT = 132;

function fmtBytes(n: number) {
  if (n < 1024) return `${n}B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / 1024 / 1024).toFixed(2)}M`;
}

function healthColor(score: number) {
  if (score >= 80) return '#34d399';
  if (score >= 60) return '#fbbf24';
  if (score >= 40) return '#fb923c';
  return '#f87171';
}

/** SVG 健康分环 */
function HealthRing({ score }: { score: number }) {
  const r = 15;
  const c = 2 * Math.PI * r;
  const color = healthColor(score);
  return (
    <div className="relative size-10 shrink-0">
      <svg viewBox="0 0 36 36" className="size-full -rotate-90">
        <circle cx="18" cy="18" r={r} fill="none" stroke="rgba(148,163,184,.15)" strokeWidth="3.5" />
        <circle
          cx="18" cy="18" r={r} fill="none" stroke={color} strokeWidth="3.5" strokeLinecap="round"
          strokeDasharray={`${(score / 100) * c} ${c}`}
          style={{ transition: 'stroke-dasharray .5s ease-out' }}
        />
      </svg>
      <span className="font-hex absolute inset-0 grid place-items-center text-[10px] font-bold" style={{ color }}>
        {score}
      </span>
    </div>
  );
}

function FlowCard({ flow, active, onClick }: { flow: StaApFlow; active: boolean; onClick: () => void }) {
  const retransRate = flow.frames.length ? (flow.retransmits / flow.frames.length) * 100 : 0;
  const durSec = Math.max(0.1, flow.durationMs / 1000);
  const upRate = flow.bytesUp / durSec;
  const downRate = flow.bytesDown / durSec;
  return (
    <button
      onClick={onClick}
      className={[
        'group w-full rounded border px-3 py-2.5 text-left transition-all duration-200',
        active
          ? 'border-primary/60 bg-primary/10 shadow-[0_0_0_1px_rgba(56,189,248,.25),0_4px_16px_-6px_rgba(56,189,248,.35)]'
          : 'border-border/60 bg-card/50 hover:border-primary/35 hover:bg-card',
      ].join(' ')}
    >
      <div className="flex items-start gap-2.5">
        <HealthRing score={flow.healthScore} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <Wifi size={12} className={active ? 'text-primary' : 'text-muted-foreground'} />
            <span className="font-hex truncate text-[11.5px] font-semibold tracking-tight">
              {flow.ssid || flow.apMac}
            </span>
            {flow.anomalyCount > 0 ? (
              <span className="font-hex ml-auto shrink-0 rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] font-bold text-red-400 ring-1 ring-red-500/30">
                {flow.anomalyCount} 异常
              </span>
            ) : (
              <CheckCircle2 size={13} className="ml-auto shrink-0 text-emerald-400/80" />
            )}
          </div>
          <p className="font-hex mt-0.5 truncate text-[10px] text-muted-foreground">
            STA {flow.staMac} → AP {flow.apMac}
          </p>
          {/* 上下行速率条 */}
          <div className="mt-2 space-y-1">
            <div className="flex items-center gap-1.5 text-[10px]">
              <ArrowUp size={10} className="shrink-0 text-sky-400" />
              <div className="h-1 flex-1 overflow-hidden rounded-full bg-muted/60">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-sky-500 to-cyan-400 transition-all duration-500"
                  style={{ width: `${Math.min(100, (upRate / 12500) * 100)}%` }}
                />
              </div>
              <span className="font-hex w-14 text-right text-muted-foreground">{fmtBytes(flow.bytesUp)}</span>
            </div>
            <div className="flex items-center gap-1.5 text-[10px]">
              <ArrowDown size={10} className="shrink-0 text-violet-400" />
              <div className="h-1 flex-1 overflow-hidden rounded-full bg-muted/60">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-violet-500 to-fuchsia-400 transition-all duration-500"
                  style={{ width: `${Math.min(100, (downRate / 12500) * 100)}%` }}
                />
              </div>
              <span className="font-hex w-14 text-right text-muted-foreground">{fmtBytes(flow.bytesDown)}</span>
            </div>
          </div>
          {/* 元信息 */}
          <div className="font-hex mt-2 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10px] text-muted-foreground">
            <span>{flow.frames.length} 帧</span>
            <span className={retransRate > 5 ? 'font-semibold text-amber-400' : ''}>
              重传 {retransRate.toFixed(1)}%
            </span>
            {flow.signalAvgDbm !== undefined && (
              <span className={flow.signalAvgDbm < -70 ? 'text-orange-400' : ''}>
                RSSI {flow.signalAvgDbm}dBm
              </span>
            )}
            {flow.dominantService && (
              <span className="truncate text-[9.5px] text-primary/70">{flow.dominantService}</span>
            )}
          </div>
        </div>
      </div>
    </button>
  );
}

export function FlowList() {
  const { state, dispatch } = useAnalysis();
  const flows = state.summary?.flows ?? [];
  const [q, setQ] = useState('');
  const totalAnomalies = flows.reduce((s, f) => s + f.anomalyCount, 0);

  const shown = useMemo(() => {
    const kw = q.trim().toLowerCase();
    if (!kw) return flows;
    return flows.filter(
      (f) =>
        (f.ssid ?? '').toLowerCase().includes(kw) ||
        f.staMac.toLowerCase().includes(kw) ||
        f.apMac.toLowerCase().includes(kw) ||
        (f.dominantService ?? '').toLowerCase().includes(kw),
    );
  }, [flows, q]);

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      <div className="flex shrink-0 items-center gap-2 border-b border-border/60 px-3 py-2">
        <h2 className="text-[12px] font-bold tracking-wide">STA-AP 流</h2>
        <span className="font-hex ml-auto rounded bg-muted/70 px-1.5 py-0.5 text-[10px] text-muted-foreground">
          {flows.length} 条 · {totalAnomalies} 异常
        </span>
      </div>
      <div className="relative shrink-0 border-b border-border/40 px-2.5 py-1.5">
        <Search size={12} className="pointer-events-none absolute left-4 top-1/2 -translate-y-1/2 text-muted-foreground" />
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="按 SSID / MAC / 协议过滤"
          className="h-6 w-full rounded border border-border/50 bg-background pl-6 pr-6 text-[11px] outline-none transition-colors focus:border-primary/60"
        />
        {q && (
          <button
            onClick={() => setQ('')}
            aria-label="清除过滤"
            className="absolute right-4 top-1/2 -translate-y-1/2 text-muted-foreground transition-colors hover:text-foreground"
          >
            <X size={11} />
          </button>
        )}
      </div>
      <div className="thin-scroll min-h-0 flex-1 overflow-y-auto p-2.5">
        {flows.length === 0 ? (
          <p className="px-2 py-8 text-center text-[11px] text-muted-foreground">
            未识别到 STA↔AP 数据流（文件可能不含 802.11 数据帧）
          </p>
        ) : shown.length === 0 ? (
          <p className="px-2 py-8 text-center text-[11px] text-muted-foreground">
            没有匹配「{q}」的流
          </p>
        ) : (
          <VirtualList
            items={shown}
            itemHeight={FLOW_CARD_HEIGHT}
            overscan={4}
            renderItem={(f) => (
              <div style={{ height: FLOW_CARD_HEIGHT }} className="pb-2">
                <FlowCard
                  flow={f}
                  active={state.selectedFlowId === f.id}
                  onClick={() => dispatch({ type: 'SELECT_FLOW', id: state.selectedFlowId === f.id ? null : f.id })}
                />
              </div>
            )}
          />
        )}
      </div>
    </div>
  );
}
