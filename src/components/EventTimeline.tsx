// ============ 事件时间线视图：顶部总览 + 过滤 + 事件卡（可下钻异常点与上下文）============
// 实测问题：原来是一张「类型 / 状态 / 持续 / 峰值 / 点数」的表，排障时看不出是谁的故障、
// 受谁影响、证据在哪。现在按 AP/STA 分组呈现为事件卡，并提供 AP、严重度、协议层三级过滤。
import { useMemo, useState } from 'react';
import { Archive, CheckCircle2, CircleAlert, GitBranch, Loader2, ShieldCheck } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { exportArchive, archiveSummaryText, type ArchiveResult } from '@/lib/archive-export';
import { EventCard } from '@/components/EventCard';
import type { StatusLayer, StreamEvent } from '@/types/pcap';
import { STATUS_LAYER_META } from '@/types/pcap';

type SevFilter = 'all' | StreamEvent['severity'];
type LayerFilter = 'all' | StatusLayer;

const SEV_BTN: Array<{ k: SevFilter; label: string; tone: string }> = [
  { k: 'all', label: '全部', tone: 'text-foreground' },
  { k: 'critical', label: '严重', tone: 'text-red-400' },
  { k: 'warning', label: '警告', tone: 'text-amber-400' },
  { k: 'info', label: '提示', tone: 'text-sky-400' },
];

export function EventTimeline() {
  const { state, dispatch } = useAnalysis();
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [result, setResult] = useState<ArchiveResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [sev, setSev] = useState<SevFilter>('all');
  const [layer, setLayer] = useState<LayerFilter>('all');
  const [ap, setAp] = useState<string>('all');
  const events = state.events;

  /** 左栏目标组锁定的 AP：事件列表跟随收敛，与其他视图口径一致 */
  const groupBssid = state.activeGroupId?.startsWith('tg_')
    ? state.activeGroupId.slice(3).replace(/(..)(?=.)/g, '$1:')
    : null;

  const aps = useMemo(() => {
    const m = new Map<string, string>();
    for (const e of events) if (e.apMac) m.set(e.apMac, e.ssid ?? '未知 SSID');
    return [...m.entries()];
  }, [events]);

  const list = useMemo(
    () => events.filter((e) => {
      if (groupBssid && e.apMac !== groupBssid) return false;
      if (ap !== 'all' && e.apMac !== ap) return false;
      if (sev !== 'all' && e.severity !== sev) return false;
      if (layer !== 'all' && e.attribution === undefined && layer === 'radio') return false;
      return true;
    }),
    [events, groupBssid, ap, sev, layer],
  );

  const stats = useMemo(() => {
    const critical = events.filter((e) => e.severity === 'critical').length;
    const apN = new Set(events.map((e) => e.apMac).filter(Boolean)).size;
    const staN = new Set(events.map((e) => e.staMac).filter(Boolean)).size;
    const withCause = events.filter((e) => e.attribution).length;
    return { critical, apN, staN, withCause, coverage: events.length ? Math.round((withCause / events.length) * 100) : 0 };
  }, [events]);

  const runArchive = async () => {
    setBusy(true);
    setErr(null);
    setResult(null);
    try {
      const r = await exportArchive(state, events, (done, total) => setProgress({ done, total }));
      if (!r) setErr('当前会话无可归档内容');
      else setResult(r);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* 工具条：整案归档 */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border/60 bg-card/30 px-3 py-1.5">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold text-foreground">
          <GitBranch size={12} className="text-primary" /> 事件时间线
        </span>
        <span className="text-[10px] text-muted-foreground">
          {events.length} 个事件{list.length !== events.length ? ` · 当前筛出 ${list.length}` : ''}
        </span>
        <button
          onClick={runArchive}
          disabled={busy || !events.length}
          className="ml-auto flex items-center gap-1.5 rounded bg-primary/15 px-2.5 py-1 text-[11px] font-medium text-primary ring-1 ring-primary/40 transition-colors hover:bg-primary/25 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {busy ? <Loader2 size={12} className="animate-spin" /> : <Archive size={12} />}
          {busy ? (progress ? `归档中 ${progress.done}/${progress.total}` : '归档中…') : '整案归档'}
        </button>
      </div>

      {/* 顶部总览：事件量、严重度、涉及范围、归因覆盖率 */}
      {events.length > 0 && (
        <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-b border-border/60 bg-card/20 px-3 py-1.5 text-[10.5px]">
          <span className="text-muted-foreground">涉及 <span className="font-hex font-semibold text-foreground">{stats.apN}</span> 个 AP · <span className="font-hex font-semibold text-foreground">{stats.staN}</span> 个 STA</span>
          <span className="text-muted-foreground">严重 <span className="font-hex font-semibold text-red-400">{stats.critical}</span></span>
          <span className="text-muted-foreground">
            归因覆盖 <span className={`font-hex font-semibold ${stats.coverage >= 60 ? 'text-emerald-400' : 'text-amber-400'}`}>{stats.coverage}%</span>
            <span className="ml-1 text-[9.5px]">（{stats.withCause}/{events.length} 有证据）</span>
          </span>
          {groupBssid && <span className="font-hex text-primary">已跟随目标组 {groupBssid}</span>}
        </div>
      )}

      {/* 过滤：严重度 / 协议层 / AP */}
      {events.length > 0 && (
        <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-border/60 bg-card/10 px-3 py-1.5">
          <div className="flex items-center gap-1">
            {SEV_BTN.map((s) => (
              <button
                key={s.k}
                onClick={() => setSev(s.k)}
                aria-pressed={sev === s.k}
                aria-label={`按严重度筛选：${s.label}`}
                className={`rounded px-1.5 py-0.5 text-[10px] transition-colors ${sev === s.k ? 'bg-secondary ring-1 ring-border' : 'hover:bg-secondary/60'} ${s.tone}`}
              >
                {s.label}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-1">
            {(['all', 'radio', 'mgmt', 'transport', 'app'] as const).map((k) => (
              <button
                key={k}
                onClick={() => setLayer(k)}
                aria-pressed={layer === k}
                aria-label={`按协议层筛选：${k === 'all' ? '全部' : STATUS_LAYER_META[k].label}`}
                className={`rounded px-1.5 py-0.5 text-[10px] transition-colors ${layer === k ? 'bg-secondary text-foreground ring-1 ring-border' : 'text-muted-foreground hover:bg-secondary/60'}`}
              >
                {k === 'all' ? '全层' : `${STATUS_LAYER_META[k].glyph} ${STATUS_LAYER_META[k].label}`}
              </button>
            ))}
          </div>
          {aps.length > 1 && !groupBssid && (
            <select
              value={ap}
              onChange={(ev) => setAp(ev.target.value)}
              aria-label="按 AP 筛选事件"
              className="ml-auto rounded border border-border/60 bg-background px-1.5 py-0.5 text-[10px] text-foreground"
            >
              <option value="all">全部 AP（{aps.length}）</option>
              {aps.map(([mac, ssid]) => (
                <option key={mac} value={mac}>{ssid} · {mac}</option>
              ))}
            </select>
          )}
        </div>
      )}

      {result && (
        <div className="shrink-0 border-b border-border/60 bg-emerald-500/5 px-3 py-1.5">
          <div className="flex items-center gap-1.5 text-[10.5px] text-emerald-400">
            <ShieldCheck size={12} /> {archiveSummaryText(result)}
          </div>
          <div className="mt-0.5 text-[10px] text-muted-foreground">
            {result.mode === 'written' ? `已写入结果输出目录：${result.zipName}` : `已回退浏览器下载：${result.zipName}`}
          </div>
        </div>
      )}
      {err && (
        <div className="shrink-0 border-b border-border/60 bg-red-500/5 px-3 py-1.5 text-[10.5px] text-red-400">
          <CircleAlert size={11} className="mr-1 inline" /> {err}
        </div>
      )}

      {/* 事件卡列表 */}
      <div className="thin-scroll min-h-0 flex-1 space-y-1.5 overflow-y-auto px-2.5 py-2">
        {!events.length ? (
          <div className="px-3 py-6 text-center text-[11px] text-muted-foreground">
            当前会话未产生事件（异常点为空）
          </div>
        ) : !list.length ? (
          <div className="px-3 py-6 text-center text-[11px] text-muted-foreground">
            当前过滤条件下没有事件，试试切回「全部」
          </div>
        ) : (
          list.map((e) => (
            <EventCard
              key={e.id}
              e={e}
              onGoto={() => e.anomalyIds[0] && dispatch({ type: 'SELECT_ANOMALY', id: e.anomalyIds[0] })}
            />
          ))
        )}
      </div>

      {/* verify 门禁明细 */}
      {result && (
        <div className="shrink-0 border-t border-border/60 bg-card/40 px-3 py-1.5">
          <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold text-foreground">
            {result.verify.pass ? (
              <CheckCircle2 size={11} className="text-emerald-400" />
            ) : (
              <CircleAlert size={11} className="text-red-400" />
            )}
            verify 五项门禁
          </div>
          <div className="grid grid-cols-2 gap-x-3 gap-y-0.5 text-[10px] md:grid-cols-5">
            {[
              ['覆盖', `${result.verify.coverage.parsed}/${result.verify.coverage.total}`, result.verify.coverage.ok],
              ['事件', `${result.verify.events.consistent}/${result.verify.events.total}`, result.verify.events.ok],
              ['切片', `${result.verify.slices.readable}/${result.verify.slices.total}`, result.verify.slices.ok],
              ['清单', `${result.verify.manifest.entries}`, result.verify.manifest.ok],
              ['报告', result.verify.reports.ok ? '完整' : '缺失', result.verify.reports.ok],
            ].map(([label, val, ok]) => (
              <div key={String(label)} className="flex items-center gap-1">
                <span className={ok ? 'text-emerald-400' : 'text-red-400'}>{ok ? '✓' : '✗'}</span>
                <span className="text-muted-foreground">{label}</span>
                <span className="font-hex text-foreground">{val}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
