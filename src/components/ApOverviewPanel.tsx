// ============ AP 网络总览面板：多 STA 场景下先看清全网 AP 分布，再下钻到具体流 ============
// 定位：目标组面板回答「哪个 BSSID 值得分析」，本面板回答「全网有几台 AP、每台挂多少 STA、
// 谁在拖后腿」。点击某台 AP 即把下游（流列表 / 异常表 / AP 利用率 / 周期流）全部收敛到该 AP。
import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Network, RadioTower, TriangleAlert } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { buildApOverview, overviewTotals, type ApOverview } from '@/lib/ap-overview';
import { CollapsibleSection } from './CollapsibleSection';
import { useLeftPanel } from '@/lib/left-layout';
import { onClickUnlessSelecting } from '@/lib/text-selection';

const BAND_TONE: Record<string, string> = {
  '6G': 'text-violet-400 ring-violet-400/40 bg-violet-400/10',
  '5G': 'text-sky-400 ring-sky-400/40 bg-sky-400/10',
  '2.4G': 'text-emerald-400 ring-emerald-400/40 bg-emerald-400/10',
};

function healthTone(score: number) {
  if (score >= 80) return 'text-emerald-400';
  if (score >= 60) return 'text-amber-400';
  if (score >= 40) return 'text-orange-400';
  return 'text-red-400';
}

function ApRow({ ap, active, onSelect }: { ap: ApOverview; active: boolean; onSelect: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div
      className={`mb-1 rounded border transition-colors duration-150 ${
        active ? 'border-primary/50 bg-primary/10' : 'border-border/60 bg-card/40 hover:bg-secondary/60'
      }`}
    >
      <div className="flex items-start gap-1.5 px-2 py-1.5">
        <button
          onClick={() => setOpen((v) => !v)}
          className="mt-0.5 shrink-0 text-muted-foreground transition-colors hover:text-foreground"
          aria-label="展开 AP 明细"
        >
          {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
        </button>
        {/* MAC 允许拖选复制：拖选松手时浏览器仍会派发 click，需跳过该次点击 */}
        <button onClick={onClickUnlessSelecting(onSelect)} className="min-w-0 flex-1 text-left">
          <div className="flex items-center gap-1.5">
            <RadioTower size={11} className={active ? 'shrink-0 text-primary' : 'shrink-0 text-muted-foreground'} />
            <span className="truncate text-[11.5px] font-semibold text-foreground">{ap.ssid || '未知 SSID'}</span>
            {ap.band && (
              <span className={`shrink-0 rounded px-1 py-px font-mono text-[9px] font-bold ring-1 ${BAND_TONE[ap.band]}`}>
                {ap.band}
              </span>
            )}
            <span className={`ml-auto shrink-0 font-hex text-[10px] font-bold ${healthTone(ap.healthScore)}`}>
              {ap.healthScore}
            </span>
          </div>
          <div className="truncate font-hex text-[10px] text-muted-foreground select-text">{ap.apMac}</div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-hex text-[10px] text-muted-foreground">
            <span className="text-foreground/80">{ap.staCount} STA</span>
            <span>{ap.frames} 帧</span>
            {ap.anomalyCount > 0 && (
              <span className={ap.criticalCount > 0 ? 'font-semibold text-red-400' : 'text-amber-400'}>
                {ap.anomalyCount} 异常{ap.criticalCount > 0 ? ` · ${ap.criticalCount} 严重` : ''}
              </span>
            )}
            {ap.airtimeUtilPct !== undefined && <span>占用 {ap.airtimeUtilPct}%</span>}
          </div>
        </button>
      </div>
      {open && (
        <div className="border-t border-border/50 px-2 py-1.5">
          <div className="grid grid-cols-2 gap-x-2 gap-y-0.5 font-hex text-[10px]">
            <span className="text-muted-foreground">信道</span>
            <span className="text-right text-foreground">{ap.channel ?? '?'}</span>
            <span className="text-muted-foreground">流条数</span>
            <span className="text-right text-foreground">{ap.flowCount}</span>
            <span className="text-muted-foreground">公平性 Jain</span>
            <span className="text-right text-foreground">
              {ap.fairnessIndex !== undefined ? ap.fairnessIndex.toFixed(3) : '—'}
            </span>
            <span className="text-muted-foreground">最差流健康分</span>
            <span className={`text-right ${healthTone(ap.worstFlowScore)}`}>{ap.worstFlowScore}</span>
          </div>
          {ap.worstStaMac && ap.worstFlowScore < 80 && (
            <div className="mt-1 flex items-start gap-1 rounded bg-amber-500/10 px-1.5 py-1 text-[10px] leading-snug text-amber-400">
              <TriangleAlert size={10} className="mt-0.5 shrink-0" />
              <span className="font-hex">STA {ap.worstStaMac} 健康分最低（{ap.worstFlowScore}），优先排查</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ApOverviewPanel() {
  const { state, dispatch } = useAnalysis();
  const list = useMemo(
    () => buildApOverview(state.summary?.flows ?? [], state.summary?.anomalies ?? [], state.utilization),
    [state.summary, state.utilization],
  );
  const totals = useMemo(() => overviewTotals(list), [list]);
  // 左栏互斥手风琴：同一时刻只允许一个面板展开，避免多个 max-h 叠加把流列表挤出可视区
  const layout = useLeftPanel('ap-overview');

  if (!list.length) {
    // 空态也走折叠壳：否则左栏各区块标题行不齐，且空态占位无法收起
    return (
      <CollapsibleSection
        {...layout}
        storageKey="ap-overview"
        title="AP 网络总览"
        icon={<Network size={12} className="shrink-0 text-primary" />}
        meta="0 AP · 0 STA"
      >
        <p className="px-3 pb-2 text-[11px] text-muted-foreground">
          未识别到 AP（需至少一个 BSSID 下存在数据帧）
        </p>
      </CollapsibleSection>
    );
  }

  return (
    <CollapsibleSection
      {...layout}
      storageKey="ap-overview"
      title="AP 网络总览"
      icon={<Network size={12} className="shrink-0 text-primary" />}
      meta={`${totals.apCount} AP · ${totals.staCount} STA`}
    >
      <div className="thin-scroll max-h-[240px] overflow-y-auto px-2 pb-2">
        {list.map((ap) => {
          const active = state.activeGroupId === `tg_${ap.apMac.replace(/:/g, '')}`;
          return (
            <ApRow
              key={ap.apMac}
              ap={ap}
              active={active}
              onSelect={() => dispatch({ type: 'SELECT_GROUP', id: active ? null : `tg_${ap.apMac.replace(/:/g, '')}` })}
            />
          );
        })}
      </div>
    </CollapsibleSection>
  );
}
