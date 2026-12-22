// ============ STA-AP 流列表：健康分环 + 流量统计，点击过滤异常表 ============
// 支持按 activeGroupId（目标组 / AP 总览选中的 AP）收敛范围，标题显示当前 AP 范围并可一键清除
import { useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, CheckCircle2, Search, Wifi, X } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { onClickUnlessSelecting } from '@/lib/text-selection';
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

function FlowCard({
  flow, active, anomalyCount, onClick,
}: {
  flow: StaApFlow;
  active: boolean;
  /** 异常点条数（与中栏异常表同口径），不是 flow.anomalyCount 的帧级标记数 */
  anomalyCount: number;
  onClick: () => void;
}) {
  const retransRate = flow.frames.length ? (flow.retransmits / flow.frames.length) * 100 : 0;
  const durSec = Math.max(0.1, flow.durationMs / 1000);
  const upRate = flow.bytesUp / durSec;
  const downRate = flow.bytesDown / durSec;
  return (
    <button
      onClick={onClickUnlessSelecting(onClick)}
      className={[
        'group w-full overflow-hidden rounded border px-3 py-2.5 text-left transition-all duration-200 select-text',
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
            {anomalyCount > 0 ? (
              <span className="font-hex ml-auto shrink-0 rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] font-bold text-red-400 ring-1 ring-red-500/30">
                {anomalyCount} 异常
              </span>
            ) : (
              <CheckCircle2 size={13} className="ml-auto shrink-0 text-emerald-400/80" />
            )}
          </div>
          {/* MAC 支持鼠标拖选复制：select-text 覆盖按钮默认的 user-select:none */}
          <p className="font-hex mt-0.5 truncate text-[10px] text-muted-foreground select-text">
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
  const allFlows = state.summary?.flows ?? [];
  const [q, setQ] = useState('');

  // 目标组 / AP 总览选中的 AP：activeGroupId 形如 tg_<bssid 去冒号>
  const activeGroup = useMemo(
    () => state.targetGroups.find((g) => g.id === state.activeGroupId) ?? null,
    [state.targetGroups, state.activeGroupId],
  );

  // 先按 AP 范围收敛，再按关键字过滤
  // 直接用 activeGroupId 里的 bssid 匹配，不依赖 targetGroups：会话恢复（结论视图）时
  // targetGroups 恒为空，只认 activeGroup 会让中栏/右栏按 AP 收窄、左栏却仍列出全部流。
  const bssid = state.activeGroupId ? state.activeGroupId.replace(/^tg_/, '') : null;
  const scoped = useMemo(() => {
    if (!bssid) return allFlows;
    return allFlows.filter((f) => f.apMac.replace(/:/g, '') === bssid);
  }, [allFlows, bssid]);

  // 异常数统一按「异常点条数」统计：flow.anomalyCount 是解析阶段带异常标记的帧数，
  // AP 级结论（介质饱和 / 聚合关闭）挂在单帧上时它仍为 0，会和右侧异常表条数打架。
  const scopedIds = useMemo(() => new Set(scoped.map((f) => f.id)), [scoped]);
  const anomalyByFlow = useMemo(() => {
    const m = new Map<string, number>();
    for (const a of state.summary?.anomalies ?? []) {
      if (scopedIds.has(a.flowId)) m.set(a.flowId, (m.get(a.flowId) ?? 0) + 1);
    }
    return m;
  }, [state.summary?.anomalies, scopedIds]);
  const totalAnomalies = useMemo(
    () => scoped.reduce((n, f) => n + (anomalyByFlow.get(f.id) ?? 0), 0),
    [scoped, anomalyByFlow],
  );

  useEffect(() => {
    if (import.meta.env.DEV) {
      console.log(
        `[flow-list] 范围收敛 bssid=${bssid ?? '全部'} 流=${scoped.length}/${allFlows.length} 异常点=${totalAnomalies} 选中流=${state.selectedFlowId ?? '无'}`,
      );
    }
  }, [bssid, scoped.length, allFlows.length, totalAnomalies, state.selectedFlowId]);

  const shown = useMemo(() => {
    const kw = q.trim().toLowerCase();
    if (!kw) return scoped;
    return scoped.filter(
      (f) =>
        (f.ssid ?? '').toLowerCase().includes(kw) ||
        f.staMac.toLowerCase().includes(kw) ||
        f.apMac.toLowerCase().includes(kw) ||
        (f.dominantService ?? '').toLowerCase().includes(kw),
    );
  }, [scoped, q]);

  return (
    <div className="flex h-full min-h-0 flex-col bg-background">
      {/* 标题行 sticky：左栏内容超出、整列滚动时，「STA-AP 流」仍钉在顶部可见 */}
      <div className="sticky top-0 z-10 flex shrink-0 items-center gap-2 border-b border-border/60 bg-background px-3 py-2">
        <h2 className="text-[12px] font-bold tracking-wide">STA-AP 流</h2>
        <span className="font-hex ml-auto rounded bg-muted/70 px-1.5 py-0.5 text-[10px] text-muted-foreground">
          {scoped.length} 条 · {totalAnomalies} 异常
        </span>
      </div>
      {/* 当前 AP 范围提示：选中目标组/AP 时显示，可一键清除回到全网 */}
      {bssid && (
        <div className="flex shrink-0 items-center gap-1.5 border-b border-primary/25 bg-primary/[0.07] px-2.5 py-1">
          <span className="shrink-0 text-[10px] text-muted-foreground">范围</span>
          <span className="font-hex min-w-0 flex-1 truncate text-[10.5px] font-semibold text-primary">
            {activeGroup?.ssid || '未知 SSID'} · {scoped[0]?.apMac ?? bssid.replace(/(.{2})(?=.)/g, '$1:')}
          </span>
          <button
            onClick={() => dispatch({ type: 'SELECT_GROUP', id: null })}
            aria-label="清除 AP 范围"
            title="清除范围，查看全部 AP"
            className="shrink-0 rounded p-0.5 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
          >
            <X size={11} />
          </button>
        </div>
      )}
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
        {allFlows.length === 0 ? (
          <p className="px-2 py-8 text-center text-[11px] text-muted-foreground">
            未识别到 STA↔AP 数据流（文件可能不含 802.11 数据帧）
          </p>
        ) : shown.length === 0 ? (
          <p className="px-2 py-8 text-center text-[11px] text-muted-foreground">
            {q ? `没有匹配「${q}」的流` : '该 AP 下没有数据流'}
          </p>
        ) : (
          <VirtualList
            items={shown}
            itemHeight={FLOW_CARD_HEIGHT}
            overscan={4}
            resetKey={`${state.activeGroupId ?? ''}|${q}`}
            renderItem={(f) => (
              <div style={{ height: FLOW_CARD_HEIGHT }} className="pb-2">
                <FlowCard
                  flow={f}
                  active={state.selectedFlowId === f.id}
                  anomalyCount={anomalyByFlow.get(f.id) ?? 0}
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
