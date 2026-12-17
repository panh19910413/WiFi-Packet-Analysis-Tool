// ============ P0-4/5/6/7 事件时间线视图：事件生命周期 + 整案归档 + verify 门禁 ============
import { useState } from 'react';
import { Archive, CheckCircle2, CircleAlert, Clock, GitBranch, Loader2, ShieldCheck } from 'lucide-react';
import { useAnalysis } from '@/lib/analysis-store';
import { exportArchive, archiveSummaryText, type ArchiveResult } from '@/lib/archive-export';
import type { StreamEvent } from '@/types/pcap';

const STATE_LABEL: Record<StreamEvent['state'], string> = {
  open: '进行中',
  closed: '已结束',
  merged: '已合并',
  escalated: '已升级',
  orphan: '孤立',
};

const STATE_TONE: Record<StreamEvent['state'], string> = {
  open: 'text-sky-400 bg-sky-400/10 ring-sky-400/40',
  closed: 'text-muted-foreground bg-secondary/60 ring-border',
  merged: 'text-violet-400 bg-violet-400/10 ring-violet-400/40',
  escalated: 'text-red-400 bg-red-400/10 ring-red-400/40',
  orphan: 'text-amber-400 bg-amber-400/10 ring-amber-400/40',
};

const SEV_TONE: Record<StreamEvent['severity'], string> = {
  critical: 'text-red-400',
  warning: 'text-amber-400',
  info: 'text-sky-400',
};

function fmtTime(ms: number) {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function EventTimeline() {
  const { state, dispatch } = useAnalysis();
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [result, setResult] = useState<ArchiveResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const events = state.events;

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
      {/* 工具条：整案归档 + verify 门禁 */}
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border/60 bg-card/30 px-3 py-1.5">
        <span className="flex items-center gap-1.5 text-[11px] font-semibold text-foreground">
          <GitBranch size={12} className="text-primary" /> 事件时间线
        </span>
        <span className="text-[10px] text-muted-foreground">{events.length} 个事件</span>
        <button
          onClick={runArchive}
          disabled={busy || !events.length}
          className="ml-auto flex items-center gap-1.5 rounded bg-primary/15 px-2.5 py-1 text-[11px] font-medium text-primary ring-1 ring-primary/40 transition-colors hover:bg-primary/25 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {busy ? <Loader2 size={12} className="animate-spin" /> : <Archive size={12} />}
          {busy ? (progress ? `归档中 ${progress.done}/${progress.total}` : '归档中…') : '整案归档'}
        </button>
      </div>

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

      {/* 事件列表：窄屏下表格列宽合计会超出容器，外层允许横向滚动，避免单元格被压成竖排 */}
      <div className="thin-scroll min-h-0 flex-1 overflow-y-auto max-xl:overflow-x-auto">
        {!events.length ? (
          <div className="px-3 py-6 text-center text-[11px] text-muted-foreground">
            当前会话未产生事件（异常点为空）
          </div>
        ) : (
          <table className="w-full border-collapse text-[11px] max-xl:min-w-[600px]">
            <thead className="sticky top-0 z-10 bg-card/95 backdrop-blur">
              <tr className="border-b border-border/60 text-left text-[10px] text-muted-foreground">
                <th className="whitespace-nowrap px-2 py-1.5 font-medium">开始时刻</th>
                <th className="whitespace-nowrap px-2 py-1.5 font-medium">类型</th>
                <th className="whitespace-nowrap px-2 py-1.5 font-medium">状态</th>
                <th className="whitespace-nowrap px-2 py-1.5 text-right font-medium">持续</th>
                <th className="whitespace-nowrap px-2 py-1.5 text-right font-medium">峰值</th>
                <th className="whitespace-nowrap px-2 py-1.5 text-right font-medium">点数</th>
                <th className="px-2 py-1.5 font-medium">结论</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr
                  key={e.id}
                  onClick={() => e.anomalyIds[0] && dispatch({ type: 'SELECT_ANOMALY', id: e.anomalyIds[0] })}
                  className="cursor-pointer border-b border-border/40 transition-colors hover:bg-secondary/50"
                >
                  <td className="whitespace-nowrap px-2 py-1 font-hex text-[10px] text-muted-foreground">
                    <Clock size={9} className="mr-1 inline" />
                    {fmtTime(e.startMs)}
                  </td>
                  <td className={`whitespace-nowrap px-2 py-1 font-hex text-[10px] ${SEV_TONE[e.severity]}`}>{e.type}</td>
                  <td className="whitespace-nowrap px-2 py-1">
                    <span className={`inline-block whitespace-nowrap rounded px-1 py-px text-[9px] ring-1 ${STATE_TONE[e.state]}`}>{STATE_LABEL[e.state]}</span>
                  </td>
                  <td className="whitespace-nowrap px-2 py-1 text-right font-hex text-[10px] text-foreground">{e.durationMs}ms</td>
                  <td className="whitespace-nowrap px-2 py-1 text-right font-hex text-[10px] text-foreground">
                    {Math.round(e.peakMs)}ms
                  </td>
                  <td className="whitespace-nowrap px-2 py-1 text-right font-hex text-[10px] text-muted-foreground">{e.anomalyIds.length}</td>
                  <td className="px-2 py-1 text-[10px] text-muted-foreground">{e.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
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
