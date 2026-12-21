// ============ P0-2/3 周期流与 Δt 指标面板：模式 A/B 识别 + 双口径套包分级 ============
// 多 STA 场景：按 activeGroupId（目标 AP）过滤周期流，只展示当前 AP 下的节奏异常。
import { useEffect, useMemo, useState } from 'react';
import { Activity, ArrowLeftRight, Radio, Waves } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { computeDeltaMetrics, gradeDelta } from '@/lib/metrics';
import { CollapsibleSection } from './CollapsibleSection';
import { useLeftPanel } from '@/lib/left-layout';

const CONF_TONE: Record<string, string> = {
  high: 'text-emerald-400 ring-emerald-400/40 bg-emerald-400/10',
  medium: 'text-amber-400 ring-amber-400/40 bg-amber-400/10',
  low: 'text-muted-foreground ring-border bg-secondary/60',
};

export function StreamPatternPanel() {
  const { state } = useAnalysis();
  const [selId, setSelId] = useState<string | null>(null);
  const layout = useLeftPanel('stream-pattern');

  // 当前选中的目标 AP（activeGroupId 形如 tg_<bssid 去冒号>）
  const activeAp = useMemo(() => {
    const id = state.activeGroupId;
    if (!id) return null;
    const g = state.targetGroups.find((x) => x.id === id);
    if (g) return g.bssid;
    // 兜底：从 id 反解 BSSID
    const hex = id.replace(/^tg_/, '');
    if (hex.length !== 12) return null;
    return hex.match(/.{2}/g)!.join(':').toUpperCase();
  }, [state.activeGroupId, state.targetGroups]);

  // 该 AP 下的流 id 集合，用于过滤周期流
  const apFlowIds = useMemo(() => {
    if (!activeAp) return null;
    return new Set((state.summary?.flows ?? []).filter((f) => f.apMac === activeAp).map((f) => f.id));
  }, [activeAp, state.summary]);

  const patterns = useMemo(() => {
    if (!apFlowIds) return state.patterns;
    return state.patterns.filter((p) => apFlowIds.has(p.flowId));
  }, [state.patterns, apFlowIds]);

  // 切换目标 AP 后旧选中项可能已不在当前列表：必须清掉。
  // 否则高亮会落在「首条兜底」上而 selId 仍指向他 AP 的模式，再点同一条会被误判成取消选择
  useEffect(() => {
    if (!selId) return;
    if (patterns.some((p) => p.id === selId)) return;
    if (import.meta.env.DEV) console.log('[stream-pattern] 选中模式已不在当前 AP 列表，清空选中：', selId);
    setSelId(null);
  }, [patterns, selId]);

  // 选中流的 Δt 指标（按 flowId 取帧，剔除 retry/重复帧后计算）
  const metrics = useMemo(() => {
    const p = patterns.find((x) => x.id === selId) ?? patterns[0];
    if (!p) return null;
    const frames = state.frames.filter((f) => `${f.staMac}>${f.apMac}` === p.flowId);
    const m = computeDeltaMetrics(frames, p.periodMs);
    return { pattern: p, m, grade: gradeDelta(m) };
  }, [selId, patterns, state.frames]);

  if (!patterns.length) {
    // 空态也走折叠壳：保持左栏各区块标题行对齐、空态占位可收起
    return (
      <CollapsibleSection
        {...layout}
        storageKey="stream-pattern"
        title="周期流识别"
        icon={<Waves size={12} className="shrink-0 text-primary" />}
        meta="0 条"
      >
        <p className="px-3 pb-2 text-[11px] text-muted-foreground">
          {activeAp
            ? '该 AP 下未识别到周期流（需同一端点/方向至少 8 帧且节奏稳定）'
            : '未识别到周期流（需同一端点/方向至少 8 帧且节奏稳定）'}
        </p>
      </CollapsibleSection>
    );
  }

  return (
    <CollapsibleSection
      {...layout}
      storageKey="stream-pattern"
      title="周期流识别"
      icon={<Waves size={12} className="shrink-0 text-primary" />}
      meta={`${patterns.length} 条${activeAp ? ' · 当前 AP' : ''}`}
    >
      {/* 周期流列表：max-h 限制高度并内部滚动。
          必须同时给 min-h-0 + overflow-y-auto：父级是 flex 列，默认 min-height:auto 会让
          容器被内容撑开、行溢出到面板外压住中列批量导出条（曾出现该压盖）。 */}
      <div className="thin-scroll max-h-[180px] min-h-0 shrink-0 overflow-y-auto overflow-x-hidden px-2">
        {patterns.slice(0, 30).map((p) => (
          <button
            key={p.id}
            onClick={() => setSelId(p.id)}
            className={`mb-1 flex w-full items-center gap-1.5 rounded border px-2 py-1 text-left transition-colors duration-150 ${
              (selId ?? patterns[0]?.id) === p.id
                ? 'border-primary/50 bg-primary/10'
                : 'border-border/60 bg-card/40 hover:bg-secondary/60'
            }`}
          >
            {p.mode === 'A' ? (
              <Radio size={11} className="shrink-0 text-sky-400" />
            ) : (
              <Activity size={11} className="shrink-0 text-violet-400" />
            )}
            <span className="shrink-0 font-hex text-[10.5px] font-semibold text-foreground">{p.periodMs}ms</span>
            <span className="truncate text-[10px] text-muted-foreground">{p.endpoint ?? p.flowId}</span>
            {p.bidirectional && <ArrowLeftRight size={10} className="shrink-0 text-emerald-400" />}
            <span className={`ml-auto shrink-0 rounded px-1 py-px text-[9px] ring-1 ${CONF_TONE[p.confidence]}`}>
              {p.mode}
            </span>
          </button>
        ))}
      </div>
      {metrics && (
        <div className="mx-2 mb-2 rounded border border-border/60 bg-card/50 p-2">
          <div className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold text-foreground">
            <Activity size={11} className="text-primary" /> Δt 指标（{metrics.pattern.detector}）
          </div>
          <div className="grid grid-cols-2 gap-x-2 gap-y-0.5 font-hex text-[10px]">
            <span className="text-muted-foreground">平均 Δt</span>
            <span className="text-right text-foreground">{metrics.m.meanMs}ms</span>
            <span className="text-muted-foreground">偏差 d</span>
            <span className="text-right text-foreground">{metrics.m.meanDeviationMs}ms</span>
            <span className="text-muted-foreground">抖动 J</span>
            <span className="text-right text-foreground">{metrics.m.jitterMs}ms</span>
            <span className="text-muted-foreground">&gt;30ms / &gt;60ms</span>
            <span className="text-right text-foreground">
              {metrics.m.over30} / {metrics.m.over60}
            </span>
            <span className="text-muted-foreground">剔除 retry/重复</span>
            <span className="text-right text-foreground">{metrics.m.excluded}</span>
          </div>
          <div
            className={`mt-1.5 rounded px-1.5 py-1 text-[10px] leading-snug ${
              metrics.grade.level === 'confirmed'
                ? 'bg-red-500/10 text-red-400'
                : metrics.grade.level === 'suspected'
                  ? 'bg-amber-500/10 text-amber-400'
                  : 'bg-emerald-500/10 text-emerald-400'
            }`}
          >
            {metrics.grade.text}
          </div>
        </div>
      )}
    </CollapsibleSection>
  );
}
