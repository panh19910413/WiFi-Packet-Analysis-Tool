// ============ P0-1/8 目标组定位面板：候选打分 + 人工兜底 + 握手匹配摘要 + upgrade 就绪清单 ============
import { useMemo, useState } from 'react';
import { CheckCircle2, ChevronDown, ChevronRight, CircleAlert, Crosshair, Lock, LockOpen, Pin } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { groupSummary } from '@/lib/target-group';
import { checkUpgradeReadiness } from '@/lib/upgrade';
import { CollapsibleSection } from './CollapsibleSection';
import { useLeftPanel } from '@/lib/left-layout';
import { onClickUnlessSelecting } from '@/lib/text-selection';

export function TargetGroupPanel() {
  const { state, dispatch } = useAnalysis();
  const [openId, setOpenId] = useState<string | null>(null);
  const groups = state.targetGroups;
  const layout = useLeftPanel('target-group');

  const readiness = useMemo(() => {
    if (!openId) return null;
    const g = groups.find((x) => x.id === openId);
    if (!g) return null;
    return checkUpgradeReadiness(g, state.frames, state.decryption.handshakes, state.decryption.keys.length > 0);
  }, [openId, groups, state.frames, state.decryption.handshakes, state.decryption.keys.length]);

  if (!groups.length) {
    // 空态也走折叠壳：保持左栏各区块标题行对齐、空态占位可收起
    return (
      <CollapsibleSection
        {...layout}
        storageKey="target-group"
        title="目标组候选"
        icon={<Crosshair size={12} className="shrink-0 text-primary" />}
        meta="0 组"
      >
        <p className="px-3 pb-2 text-[11px] text-muted-foreground">
          未识别到目标组（需至少一个 BSSID 下存在数据帧）
        </p>
      </CollapsibleSection>
    );
  }

  return (
    <CollapsibleSection
      {...layout}
      storageKey="target-group"
      title="目标组候选"
      icon={<Crosshair size={12} className="shrink-0 text-primary" />}
      meta={`${groups.length} 组`}
    >
      <div className="max-h-[220px] overflow-y-auto px-2 pb-2">
        {groups.map((g) => {
          const active = state.activeGroupId === g.id;
          const open = openId === g.id;
          return (
            <div
              key={g.id}
              className={`mb-1 rounded border transition-colors duration-150 ${
                active ? 'border-primary/50 bg-primary/10' : 'border-border/60 bg-card/40 hover:bg-secondary/60'
              }`}
            >
              <div className="flex items-start gap-1.5 px-2 py-1.5">
                <button
                  onClick={() => setOpenId(open ? null : g.id)}
                  className="mt-0.5 shrink-0 text-muted-foreground hover:text-foreground"
                  aria-expanded={open}
                  aria-label={open ? `收起 ${g.ssid ?? g.bssid} 的判定依据` : `展开 ${g.ssid ?? g.bssid} 的判定依据`}
                >
                  {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                </button>
                <button
                  onClick={onClickUnlessSelecting(() => dispatch({ type: 'SELECT_GROUP', id: active ? null : g.id }))}
                  aria-pressed={active}
                  aria-label={`${active ? '取消选中' : '选中'}目标组 ${g.ssid ?? g.bssid}`}
                  className="min-w-0 flex-1 text-left"
                >
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-[11.5px] font-semibold text-foreground">{g.ssid ?? '未知 SSID'}</span>
                    {g.mode === 'A' ? (
                      <LockOpen size={11} className="shrink-0 text-emerald-400" />
                    ) : (
                      <Lock size={11} className="shrink-0 text-amber-400" />
                    )}
                    {g.manual && <Pin size={10} className="shrink-0 text-primary" />}
                    <span className="ml-auto shrink-0 font-hex text-[10px] text-muted-foreground">{g.score}</span>
                  </div>
                  <div className="truncate font-hex text-[10px] text-muted-foreground">{g.bssid}</div>
                  <div className="truncate text-[10px] text-muted-foreground">{groupSummary(g)}</div>
                </button>
                <button
                  onClick={() => dispatch({ type: 'PIN_GROUP', bssid: g.bssid })}
                  className="mt-0.5 shrink-0 rounded p-0.5 text-muted-foreground transition-colors hover:bg-secondary hover:text-primary"
                  title="人工指定该组为分析目标"
                  aria-label={`人工指定 ${g.ssid ?? g.bssid} 为分析目标`}
                  aria-pressed={g.manual}
                >
                  <Pin size={11} />
                </button>
              </div>
              {open && (
                <div className="border-t border-border/50 px-2 py-1.5">
                  <ul className="space-y-0.5">
                    {g.reasons.map((r, i) => (
                      <li key={i} className="flex items-start gap-1 text-[10px] text-muted-foreground">
                        <span className="mt-1 size-1 shrink-0 rounded-full bg-primary/60" />
                        {r}
                      </li>
                    ))}
                  </ul>
                  <div className="mt-1.5 space-y-0.5">
                    {g.stas.slice(0, 5).map((s) => (
                      <div key={s.mac} className="flex items-center gap-1.5 font-hex text-[10px] text-muted-foreground">
                        <span className="truncate">{s.mac}</span>
                        <span className="ml-auto shrink-0">
                          ↑{s.upFrames} ↓{s.downFrames}
                        </span>
                      </div>
                    ))}
                  </div>
                  {readiness && (
                    <div className="mt-2 rounded border border-border/60 bg-background/60 p-1.5">
                      <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold">
                        {readiness.ready ? (
                          <CheckCircle2 size={11} className="text-emerald-400" />
                        ) : (
                          <CircleAlert size={11} className="text-amber-400" />
                        )}
                        upgrade 就绪清单
                      </div>
                      {readiness.items.map((it) => (
                        <div key={it.key} className="flex items-start gap-1 text-[10px]">
                          <span className={it.ok ? 'text-emerald-400' : 'text-muted-foreground'}>{it.ok ? '✓' : '○'}</span>
                          <span className={it.ok ? 'text-foreground' : 'text-muted-foreground'}>{it.label}</span>
                        </div>
                      ))}
                      {!readiness.ready && (
                        <div className="mt-1 text-[10px] leading-snug text-amber-400/90">{readiness.blockers[0]}</div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </CollapsibleSection>
  );
}
