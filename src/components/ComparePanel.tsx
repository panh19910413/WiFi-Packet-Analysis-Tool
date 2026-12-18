// ============ 双抓包对比面板：优化前后并排比较 ============
// 定位：调优（换信道 / 开聚合 / 降码率）到底有没有效果，单份抓包看不出来。
// 这里让用户选第二份 pcap，与当前会话逐项做差，直接给出改善/恶化结论。
import { useMemo, useRef, useState } from 'react';
import { ArrowDownRight, ArrowRight, ArrowUpRight, FileDiff, Loader2, Minus, Upload, X } from 'lucide-react';
import { toast } from 'sonner';
import { useAnalysis } from '@/lib/analysis-store';
import { analyzePcapAsync } from '@/lib/analyze-worker';
import { analyzeApUtilization } from '@/lib/ap-utilization';
import { buildSnapshot, diffSnapshots, summarizeDiff, type CompareSnapshot } from '@/lib/compare';

const ACCEPT_EXT = ['.pcap', '.pcapng', '.cap', '.dmp'];

const VERDICT_META = {
  improved: { label: '改善', cls: 'text-emerald-400', Icon: ArrowDownRight },
  worsened: { label: '恶化', cls: 'text-red-400', Icon: ArrowUpRight },
  flat: { label: '持平', cls: 'text-muted-foreground', Icon: Minus },
} as const;

function fmtNum(n: number, unit: string): string {
  if (unit === 'kbps') return n >= 1000 ? `${(n / 1000).toFixed(1)} Mbps` : `${Math.round(n)} kbps`;
  if (Number.isInteger(n)) return `${n}${unit ? ` ${unit}` : ''}`;
  return `${n.toFixed(1)}${unit ? ` ${unit}` : ''}`;
}

export function ComparePanel() {
  const { state } = useAnalysis();
  const inputRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [after, setAfter] = useState<CompareSnapshot | null>(null);

  const before = useMemo<CompareSnapshot | null>(() => {
    if (!state.summary) return null;
    return buildSnapshot('优化前（当前会话）', state.summary, state.frames, state.utilization);
  }, [state.summary, state.frames, state.utilization]);

  const deltas = useMemo(() => (before && after ? diffSnapshots(before, after) : []), [before, after]);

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
      setAfter(buildSnapshot('优化后（对比文件）', summary, summary.frames, util));
    } catch (e) {
      console.error('[compare] 对比文件解析失败', e);
      toast.error('对比文件解析失败', { description: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = '';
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
            这里会逐项比较 RTP 丢包率、抖动、最长停顿、空口利用率、重传率与聚合率的变化。
          </p>
        </div>
      ) : (
        <>
          {/* 结论条 */}
          <div className="shrink-0 border-b border-border/40 bg-card/40 px-3 py-2">
            <p className="text-[12px] font-medium text-foreground">{summarizeDiff(deltas)}</p>
            <p className="mt-0.5 font-hex text-[10.5px] text-muted-foreground">
              前：{before.fileName}（{before.totalFrames} 帧） · 后：{after.fileName}（{after.totalFrames} 帧）
            </p>
          </div>

          {/* 指标对比表 */}
          <div className="min-w-0 flex-1 overflow-x-auto">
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
