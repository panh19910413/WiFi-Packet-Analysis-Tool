// ============ 右栏空态：会话概览面板 ============
// 未选中异常点时右栏仍有 420px 宽的空档，只放一句「请点击列表」等于浪费四分之一屏。
// 这里补上「当前范围 → 关键指标 → 异常构成 → 下一步」，让人不点也能先掌握全局，
// 也顺便把「这条会话到底靠不靠得住」用一个健康分直说。
import { Activity, ArrowRight, ShieldAlert } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { FRAME_STATUS_META, type FrameStatus } from '@/types/pcap';

const SEV_ORDER = [
  { key: 'critical', label: '严重', bar: 'bg-red-500', text: 'text-red-400' },
  { key: 'warning', label: '警告', bar: 'bg-amber-400', text: 'text-amber-300' },
  { key: 'info', label: '提示', bar: 'bg-slate-400', text: 'text-slate-300' },
] as const;

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="min-w-0 rounded border border-border/50 bg-card/50 px-2 py-1.5">
      <p className="truncate text-[10px] leading-tight text-muted-foreground">{label}</p>
      <p className={`font-hex mt-0.5 truncate text-[15px] font-bold leading-tight ${tone ?? 'text-foreground'}`}>{value}</p>
    </div>
  );
}

export function InspectorOverview() {
  const { state } = useAnalysis();
  const sum = state.summary;
  if (!sum) return null;

  // 与中栏保持同一范围：选中某条流时概览也只统计它，避免「概览说 346、列表只剩 87」的错位
  const flow = state.selectedFlowId ? sum.flows.find((f) => f.id === state.selectedFlowId) : undefined;
  const anomalies = flow ? sum.anomalies.filter((a) => a.flowId === flow.id) : sum.anomalies;

  const sevCount = { critical: 0, warning: 0, info: 0 };
  const byType = new Map<FrameStatus, number>();
  for (const a of anomalies) {
    sevCount[a.severity]++;
    const k = a.type as FrameStatus;
    byType.set(k, (byType.get(k) ?? 0) + 1);
  }
  const top = [...byType.entries()].sort((x, y) => y[1] - x[1]).slice(0, 3);

  // 所有统计都收敛到同一范围：选中单流时不能「关联 STA 显 3、流显 1」自相矛盾
  const scopedFlows = flow ? [flow] : sum.flows;
  const staCount = new Set(scopedFlows.map((f) => f.staMac)).size;
  const apCount = new Set(scopedFlows.map((f) => f.apMac)).size;
  // 健康分按帧数加权平均：小流不能和大流同权拉低整体
  const totalFlowFrames = scopedFlows.reduce((n, f) => n + f.frames.length, 0) || 1;
  const health = Math.round(
    scopedFlows.reduce((n, f) => n + f.healthScore * f.frames.length, 0) / totalFlowFrames,
  );
  const healthTone = health >= 80 ? 'text-emerald-400' : health >= 60 ? 'text-amber-400' : 'text-red-400';
  // SSID 为空时不要写「未知 SSID」占位，直接给 MAC 链路
  const scopeLabel = flow
    ? `${flow.ssid ? `${flow.ssid} · ` : ''}${flow.staMac} → ${flow.apMac}`
    : `全部 ${sum.flows.length} 条 STA-AP 流`;

  return (
    <div className="thin-scroll flex h-full min-h-0 flex-col overflow-y-auto">
      <div className="shrink-0 border-b border-border/60 px-3 py-2.5">
        <h2 className="flex items-center gap-1.5 text-[12px] font-bold tracking-wide">
          <Activity size={13} className="text-primary" />
          会话概览
        </h2>
        <p className="font-hex mt-0.5 truncate text-[10.5px] text-muted-foreground" title={scopeLabel}>
          当前范围：{scopeLabel}
        </p>
      </div>

      <div className="grid shrink-0 grid-cols-3 gap-1.5 px-3 py-2.5">
        <Stat label="帧数" value={String(sum.totalFrames)} />
        <Stat
          label="异常点"
          value={String(anomalies.length)}
          tone={anomalies.length ? 'text-red-400' : 'text-emerald-400'}
        />
        <Stat label="健康分" value={String(health)} tone={healthTone} />
        <Stat label="关联 STA" value={String(staCount)} />
        <Stat label="AP" value={String(apCount)} />
        <Stat label="流" value={String(scopedFlows.length)} />
      </div>

      <div className="shrink-0 border-t border-border/60 px-3 py-2.5">
        <p className="mb-1.5 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          <ShieldAlert size={11} className="text-primary" />
          异常构成
        </p>
        {/* 严重度分布条：一眼分清「少数严重」与「海量警告」，比看四个数字快 */}
        <div className="flex h-1.5 overflow-hidden rounded-full bg-secondary">
          {SEV_ORDER.map((v) => (
            <div
              key={v.key}
              className={v.bar}
              style={{ width: `${anomalies.length ? (sevCount[v.key] / anomalies.length) * 100 : 0}%` }}
            />
          ))}
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
          {SEV_ORDER.map((v) => (
            <span key={v.key} className="flex items-center gap-1 text-[10.5px]">
              <span className={`size-1.5 rounded-full ${v.bar}`} />
              <span className="text-muted-foreground">{v.label}</span>
              <span className={`font-hex font-semibold ${v.text}`}>{sevCount[v.key]}</span>
            </span>
          ))}
        </div>
        {top.length > 0 ? (
          <ul className="mt-2 space-y-1">
            {top.map(([t, n]) => {
              const m = FRAME_STATUS_META[t];
              return (
                <li key={t} className="flex items-center gap-1.5 text-[11px]">
                  <span className="size-1.5 shrink-0 rounded-full" style={{ background: m.color }} />
                  <span className="min-w-0 flex-1 truncate text-foreground/85">{m.label}</span>
                  <span className="font-hex shrink-0 text-[10.5px] text-muted-foreground">{n}</span>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="mt-1.5 text-[10.5px] text-emerald-400">当前范围内没有命中异常规则</p>
        )}
      </div>

      <div className="mt-auto shrink-0 border-t border-border/60 px-3 py-2.5">
        <p className="flex items-start gap-1.5 text-[10.5px] leading-relaxed text-muted-foreground">
          <ArrowRight size={12} className="mt-px shrink-0 text-primary" />
          在中间列表点击任意异常行，这里会展开该问题的结论、证据映射、协议依据与上下文帧窗口。
        </p>
      </div>
    </div>
  );
}
