// ============ 双抓包对比面板：优化前后并排比较 ============
// 定位：调优（换信道 / 开聚合 / 降码率）到底有没有效果，单份抓包看不出来。
// 这里让用户选第二份 pcap，与当前会话逐项做差，直接给出改善/恶化结论。
// 两层结论：先给整体趋势，再按 BSSID 逐 AP 对齐，指出「哪个 AP 变好、哪个反而更差」。
import { useMemo, useRef, useState } from 'react';
import { ArrowDownRight, ArrowRight, ArrowUpRight, Download, FileDiff, Loader2, Minus, Upload, X } from 'lucide-react';
import { toast } from 'sonner';
import { useAnalysis } from '@/lib/analysis-store';
import { analyzePcapAsync } from '@/lib/analyze-worker';
import { analyzeApUtilization } from '@/lib/ap-utilization';
import {
  buildApRows, buildCompareCsv, buildSnapshot, diffApRows, diffSnapshots, summarizeDiff,
  type ApCompareRow, type ApDeltaRow, type CompareSnapshot,
} from '@/lib/compare';
import { outputArtifact } from '@/lib/output-store';

const ACCEPT_EXT = ['.pcap', '.pcapng', '.cap', '.dmp'];

const VERDICT_META = {
  improved: { label: '改善', cls: 'text-emerald-400', Icon: ArrowDownRight },
  worsened: { label: '恶化', cls: 'text-red-400', Icon: ArrowUpRight },
  flat: { label: '持平', cls: 'text-muted-foreground', Icon: Minus },
} as const;

const AP_VERDICT_META = {
  improved: { label: '改善', cls: 'text-emerald-400' },
  worsened: { label: '恶化', cls: 'text-red-400' },
  flat: { label: '持平', cls: 'text-muted-foreground' },
  added: { label: '新 AP', cls: 'text-sky-400' },
  removed: { label: '消失', cls: 'text-orange-400' },
} as const;

const PRESENCE_LABEL: Record<ApDeltaRow['presence'], string> = {
  both: '',
  'only-before': '仅优化前出现',
  'only-after': '仅优化后出现',
};

function fmtNum(n: number, unit: string): string {
  if (unit === 'kbps') return n >= 1000 ? `${(n / 1000).toFixed(1)} Mbps` : `${Math.round(n)} kbps`;
  if (Number.isInteger(n)) return `${n}${unit ? ` ${unit}` : ''}`;
  return `${n.toFixed(1)}${unit ? ` ${unit}` : ''}`;
}

/** 窄表格里的紧凑数字：单位已写进表头，不再重复 */
function cellNum(n: number, unit: string): string {
  if (unit === 'kbps') return n >= 1000 ? `${(n / 1000).toFixed(1)}M` : String(Math.round(n));
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function ComparePanel() {
  const { state } = useAnalysis();
  const inputRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [after, setAfter] = useState<{ snap: CompareSnapshot; rows: ApCompareRow[]; fileName: string } | null>(null);

  const before = useMemo<CompareSnapshot | null>(() => {
    if (!state.summary) return null;
    return buildSnapshot('优化前（当前会话）', state.summary, state.frames, state.utilization);
  }, [state.summary, state.frames, state.utilization]);

  const beforeRows = useMemo<ApCompareRow[]>(() => {
    if (!state.summary) return [];
    return buildApRows(state.summary, state.frames, state.utilization);
  }, [state.summary, state.frames, state.utilization]);

  const deltas = useMemo(() => (before && after ? diffSnapshots(before, after.snap) : []), [before, after]);
  const apDeltas = useMemo(() => (after ? diffApRows(beforeRows, after.rows) : []), [beforeRows, after]);

  const pick = async (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    if (!ACCEPT_EXT.some((e) => file.name.toLowerCase().endsWith(e))) {
      toast.error('请选择 .pcap / .pcapng 抓包文件');
      return;
    }
    setBusy(true);
    try {
      const buf = await file.arrayBuffer();
      const summary = await analyzePcapAsync(buf, file.name, file.size);
      const util = analyzeApUtilization(summary.frames);
      setAfter({
        snap: buildSnapshot('优化后（对比文件）', summary, summary.frames, util),
        rows: buildApRows(summary, summary.frames, util),
        fileName: file.name,
      });
    } catch (e) {
      console.error('[compare] 对比文件解析失败', e);
      toast.error('对比文件解析失败', { description: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = '';
    }
  };

  /** 对比结论要能直接进周报：导成 CSV，全局指标与逐 AP 明细在同一张表里 */
  const exportCsv = async () => {
    if (!before || !after) return;
    const base = (state.summary?.fileName ?? 'capture').replace(/\.(pcap|pcapng|cap|dmp)$/i, '');
    setExporting(true);
    try {
      const blob = new Blob([buildCompareCsv({ before, after: after.snap, deltas, apDeltas })], {
        type: 'text/csv;charset=utf-8',
      });
      const out = await outputArtifact(blob, `${base}_对比报告.csv`, 'compare-csv');
      toast.success('已导出对比报告', {
        description: out.mode === 'written' ? `已写入「${out.fileName}」` : '已通过浏览器下载，可直接贴进周报',
      });
    } catch (e) {
      console.error('[compare] 导出 CSV 失败', e);
      toast.error('对比报告导出失败', { description: e instanceof Error ? e.message : String(e) });
    } finally {
      setExporting(false);
    }
  };

  if (!before) return null;

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-y-auto bg-background">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border/60 px-3 py-2">
        <FileDiff size={14} className="text-primary" />
        <h2 className="text-[12px] font-bold tracking-wide">双抓包对比</h2>
        <span className="truncate text-[11px] text-muted-foreground">
          当前会话作为「优化前」，再选一份同场景抓包作为「优化后」
        </span>
        <div className="ml-auto flex items-center gap-2">
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPT_EXT.join(',')}
            className="hidden"
            onChange={(e) => void pick(e.target.files)}
          />
          {after && (
            <button
              onClick={() => void exportCsv()}
              disabled={exporting}
              title="导出全局指标 + 逐 AP 明细的对比报告 CSV"
              className="flex items-center gap-1.5 whitespace-nowrap rounded border border-border/70 bg-secondary/60 px-3 py-1.5 text-[12px] font-medium text-foreground transition-colors duration-200 hover:bg-secondary disabled:opacity-50"
            >
              {exporting ? <Loader2 size={13} className="animate-spin" /> : <Download size={13} />}
              导出对比
            </button>
          )}
          <button
            onClick={() => inputRef.current?.click()}
            disabled={busy}
            className="flex items-center gap-1.5 whitespace-nowrap rounded border border-primary/50 bg-primary/15 px-3 py-1.5 text-[12px] font-semibold text-primary transition-colors duration-200 hover:bg-primary/25 disabled:opacity-50"
          >
            {busy ? <Loader2 size={13} className="animate-spin" /> : <Upload size={13} />}
            {after ? '换一份对比文件' : '选择对比文件'}
          </button>
          {after && (
            <button
              onClick={() => setAfter(null)}
              aria-label="清除对比文件"
              className="rounded p-1 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
            >
              <X size={13} />
            </button>
          )}
        </div>
      </div>

      {!after ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-16 text-center text-muted-foreground">
          <FileDiff size={30} className="text-primary/60" />
          <p className="text-[12.5px] font-medium text-foreground">还没有对比文件</p>
          <p className="max-w-md text-[11.5px] leading-relaxed">
            选一份「优化后」的抓包（例如换信道、开启 A-MPDU 聚合、降低码率之后重抓的同一场景），
            这里会逐项比较 RTP 丢包率、抖动、最长停顿、空口利用率、重传率与聚合率的变化，
            并按 BSSID 对齐到每个 AP，指出到底是哪个 AP 变好了。
          </p>
        </div>
      ) : (
        <>
          {/* 结论条 */}
          <div className="shrink-0 border-b border-border/40 bg-card/40 px-3 py-2">
            <p className="text-[12px] font-medium text-foreground">{summarizeDiff(deltas)}</p>
            <p className="mt-0.5 font-hex text-[10.5px] text-muted-foreground">
              前：{before.fileName}（{before.totalFrames} 帧） · 后：{after.snap.fileName}（{after.snap.totalFrames} 帧）
            </p>
          </div>

          {/* 全局指标对比表 */}
          <div className="min-w-0 shrink-0 overflow-x-auto">
            <div className="min-w-[560px]">
              <div className="grid grid-cols-[minmax(0,1fr)_92px_92px_104px_64px] items-center gap-2 border-b border-border/40 bg-card/50 px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                <span>指标</span>
                <span className="text-right">优化前</span>
                <span className="text-right">优化后</span>
                <span className="text-right">变化</span>
                <span className="text-right">结论</span>
              </div>
              {deltas.map((d) => {
                const meta = VERDICT_META[d.verdict];
                return (
                  <div
                    key={d.key}
                    className="grid grid-cols-[minmax(0,1fr)_92px_92px_104px_64px] items-center gap-2 border-b border-border/25 px-3 py-2 text-[11.5px] transition-colors hover:bg-secondary/40"
                  >
                    <span className="truncate text-foreground" title={d.label}>{d.label}</span>
                    <span className="text-right font-hex text-muted-foreground">{fmtNum(d.before, d.unit)}</span>
                    <span className="text-right font-hex font-semibold text-foreground">{fmtNum(d.after, d.unit)}</span>
                    <span className={`text-right font-hex ${meta.cls}`}>
                      {d.delta > 0 ? '+' : ''}{fmtNum(d.delta, d.unit)}
                      {d.deltaPct !== null && (
                        <span className="ml-1 text-[10px] opacity-80">({d.deltaPct > 0 ? '+' : ''}{d.deltaPct}%)</span>
                      )}
                    </span>
                    <span className={`flex items-center justify-end gap-0.5 text-[10.5px] font-semibold ${meta.cls}`}>
                      <meta.Icon size={11} /> {meta.label}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* 按 AP 对齐：多 AP 场景下整体平均会互相抵消，必须逐 BSSID 看 */}
          <div className="shrink-0 border-t border-border/60">
            <div className="flex flex-wrap items-center gap-2 px-3 py-1.5">
              <h3 className="text-[11px] font-bold tracking-wide text-foreground/90">按 AP 对齐</h3>
              <span className="text-[10.5px] text-muted-foreground">
                以 BSSID 为唯一键（SSID 会重名、信道会变），恶化项排在最前
              </span>
            </div>
            <div className="min-w-0 overflow-x-auto">
              <div className="min-w-[720px]">
                <div className="grid grid-cols-[minmax(0,1fr)_64px_56px_72px_64px_84px_52px] items-center gap-1.5 border-b border-border/40 bg-card/50 px-3 py-1.5 text-[9.5px] font-semibold uppercase tracking-wider text-muted-foreground">
                  <span>BSSID / SSID</span>
                  <span className="text-right">帧数</span>
                  <span className="text-right">异常</span>
                  <span className="text-right">利用率%</span>
                  <span className="text-right">重传%</span>
                  <span className="text-right">吞吐</span>
                  <span className="text-right">结论</span>
                </div>
                {apDeltas.length === 0 ? (
                  <p className="px-3 py-4 text-[11px] text-muted-foreground">
                    两份抓包都没有可归属到 BSSID 的帧，无法做 AP 级对齐（可能是纯加密帧或抓包点看不到 AP 地址）。
                  </p>
                ) : (
                  apDeltas.slice(0, 40).map((row) => {
                    const meta = AP_VERDICT_META[row.verdict];
                    return (
                      <div
                        key={row.bssid}
                        className="grid grid-cols-[minmax(0,1fr)_64px_56px_72px_64px_84px_52px] items-center gap-1.5 border-b border-border/25 px-3 py-1.5 text-[10.5px] transition-colors hover:bg-secondary/40"
                      >
                        <div className="min-w-0">
                          <p className="truncate text-foreground" title={row.ssid ?? row.bssid}>{row.ssid || '（无 SSID）'}</p>
                          <p className="truncate font-hex text-[9.5px] text-muted-foreground">
                            {row.bssid}{row.channel ? ` · CH${row.channel}` : ''}
                            {row.presence !== 'both' && (
                              <span className="ml-1 text-orange-400/90">{PRESENCE_LABEL[row.presence]}</span>
                            )}
                          </p>
                        </div>
                        {row.metrics.map((m) => (
                          <span key={m.key} className="text-right font-hex">
                            <span className="text-muted-foreground">{cellNum(m.before, m.unit)}</span>
                            <span className="mx-0.5 text-muted-foreground/50">→</span>
                            <span
                              className={
                                m.verdict === 'worsened' ? 'font-semibold text-red-400'
                                  : m.verdict === 'improved' ? 'font-semibold text-emerald-400'
                                    : 'text-foreground'
                              }
                            >
                              {cellNum(m.after, m.unit)}
                            </span>
                          </span>
                        ))}
                        <span className={`text-right text-[10px] font-semibold ${meta.cls}`}>{meta.label}</span>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
            {apDeltas.length > 40 && (
              <p className="px-3 py-1 text-[10px] text-muted-foreground">
                共 {apDeltas.length} 个 BSSID，表格只列前 40 个；完整明细见「导出对比」。
              </p>
            )}
          </div>

          <p className="shrink-0 border-t border-border/40 px-3 py-2 text-[10.5px] leading-relaxed text-muted-foreground">
            变化幅度小于 2% 视为持平，避免把噪声当结论。空口利用率取「最忙的那个 AP」，多 AP 场景下平均值会掩盖真正打满的 BSS。
          </p>
        </>
      )}
    </div>
  );
}

/** 供外部复用的箭头图标（保持具名导出风格一致） */
export { ArrowRight };
