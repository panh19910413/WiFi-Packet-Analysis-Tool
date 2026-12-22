// ============ 右栏空态：会话概览面板 ============
// 未选中异常点时右栏仍有 420px 宽的空档，只放一句「请点击列表」等于浪费四分之一屏。
// 这里补上「当前范围 → 关键指标 → 异常构成 → 下一步」，让人不点也能先掌握全局，
// 也顺便把「这条会话到底靠不靠得住」用一个健康分直说。
//
// 范围口径：与中栏异常表、左栏流列表共用 lib/scope 的 resolveScope（AP ∩ 单流），
// 不再只按 selectedFlowId 过滤——那样选中 AP 后中栏显示该 AP 的异常点，右栏却报整个会话的数字。
import { useEffect, useMemo } from 'react';
import { Activity, ArrowRight, ShieldAlert } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { resolveScope } from '@/lib/scope';
import { FRAME_STATUS_META, type FrameStatus } from '@/types/pcap';
import { StatusLayerDot } from './StatusBadge';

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

  // 与中栏保持同一范围：选中 AP 时收敛到该 AP 的流，选中单流时再收敛到这条流
  const scope = useMemo(
    () => (sum
      ? resolveScope(
          sum.flows,
          sum.anomalies,
          state.targetGroups,
          state.activeGroupId,
          state.selectedFlowId,
          sum.totalFrames,
        )
      : null),
    [sum, state.targetGroups, state.activeGroupId, state.selectedFlowId],
  );

  useEffect(() => {
    if (!import.meta.env.DEV || !scope) return;
    console.log('[inspector-overview] 范围收敛', {
      group: state.activeGroupId,
      flow: state.selectedFlowId,
      flows: scope.flows.length,
      anomalies: scope.anomalies.length,
      frames: scope.frames,
    });
  }, [scope, state.activeGroupId, state.selectedFlowId]);

  if (!sum || !scope) return null;

  const anomalies = scope.anomalies;
  const sevCount = { critical: 0, warning: 0, info: 0 };
  const byType = new Map<FrameStatus, number>();
  for (const a of anomalies) {
    sevCount[a.severity]++;
    const k = a.type as FrameStatus;
    byType.set(k, (byType.get(k) ?? 0) + 1);
  }
  const top = [...byType.entries()].sort((x, y) => y[1] - x[1]).slice(0, 3);

  // 所有统计都收敛到同一范围：不能「关联 STA 显 3、流显 1」自相矛盾
  const staCount = new Set(scope.flows.map((f) => f.staMac)).size;
  const apCount = new Set(scope.flows.map((f) => f.apMac)).size;
  // 健康分按帧数加权平均：小流不能和大流同权拉低整体
  const totalFlowFrames = scope.flows.reduce((n, f) => n + f.frames.length, 0);
  const health = totalFlowFrames
    ? Math.round(scope.flows.reduce((n, f) => n + f.healthScore * f.frames.length, 0) / totalFlowFrames)
    : null;
  const healthTone = health === null
    ? 'text-muted-foreground'
    : health >= 80 ? 'text-emerald-400' : health >= 60 ? 'text-amber-400' : 'text-red-400';

  return (
    <div className="thin-scroll flex h-full min-h-0 flex-col overflow-y-auto">
      <div className="shrink-0 border-b border-border/60 px-3 py-2.5">
        <h2 className="flex items-center gap-1.5 text-[12px] font-bold tracking-wide">
          <Activity size={13} className="text-primary" />
          会话概览
        </h2>
        <p className="font-hex mt-0.5 truncate text-[10.5px] text-muted-foreground" title={scope.label}>
          当前范围：{scope.label}
        </p>
        {/* 收窄时把全会话基数一并写明，避免把范围内数字误当全会话总量 */}
        {scope.narrowed && (
          <p className="font-hex mt-0.5 truncate text-[9.5px] text-muted-foreground/70">
            全会话：{sum.flows.length} 条流 · {sum.totalFrames} 帧 · {sum.anomalies.length} 异常点
          </p>
        )}
      </div>

      <div className="grid shrink-0 grid-cols-3 gap-1.5 px-3 py-2.5">
        <Stat label={scope.narrowed ? '帧数（本范围）' : '帧数'} value={String(scope.frames)} />
        <Stat
          label="异常点"
          value={String(anomalies.length)}
          tone={anomalies.length ? 'text-red-400' : 'text-emerald-400'}
        />
        <Stat label="健康分" value={health === null ? '—' : String(health)} tone={healthTone} />
        <Stat label="关联 STA" value={String(staCount)} />
        <Stat label="AP" value={String(apCount)} />
        <Stat label="流" value={String(scope.flows.length)} />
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
                  <StatusLayerDot status={t} />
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
