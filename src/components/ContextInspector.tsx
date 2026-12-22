// ============ 异常点上下文检查器：结论卡 + 帧窗口 + 协议树 + 小 pcap 导出（支持流式按需读盘）============
import { useEffect, useMemo, useState } from 'react';
import { BookMarked, ChevronDown, ChevronRight, Download, Maximize2, PackageOpen, TreeDeciduous, TriangleAlert } from 'lucide-react';
import { toast } from 'sonner';
import { useAnalysis, anomalyById, frameReader, frameReaderMulti, frameReaderAsync, buildContextPcap } from '@/lib/analysis-store';
import { isStreamingSession } from '@/lib/multi-file';
import { outputArtifact } from '@/lib/output-store';
import { ensureDissect } from '@/lib/dissect';
import { dot11Start } from '@/lib/pcap-parser';
import { bytesToHexDump, fmtOffset } from '@/lib/hexdump';
import { useFrameBytes } from '@/hooks/useFrameBytes';
import { FRAME_STATUS_META, type FrameStatus, type PcapFrame, type DissectInfo } from '@/types/pcap';
import { basisOf } from '@/lib/protocol-basis';
import { InspectorOverview } from './InspectorOverview';
import { StatusBadge } from './StatusBadge';
import { FrameDetailDialog } from './FrameDetailDialog';

const SEV_META = {
  critical: { label: '严重', cls: 'bg-red-500/15 text-red-400 ring-red-500/40' },
  warning: { label: '警告', cls: 'bg-amber-500/15 text-amber-400 ring-amber-500/40' },
  info: { label: '提示', cls: 'bg-sky-500/15 text-sky-400 ring-sky-500/40' },
} as const;

// 可信度是第三条编码通道：颜色沿用语义（绿=可直接引用、灰=需旁证、橙=待复核），
// 与严重度徽标并排显示，避免用户把「严重」误读成「确定是故障」
const CONF_META = {
  high: { label: '高可信', hint: '有流级/AP 级量化证据直接支撑，可直接引用', cls: 'bg-emerald-500/15 text-emerald-400 ring-emerald-500/40' },
  medium: { label: '中·需旁证', hint: '单帧字段命中，同流窗口内有旁证帧；建议结合上下文复核', cls: 'bg-slate-400/15 text-slate-300 ring-slate-400/40' },
  low: { label: '低·待复核', hint: '仅单帧字段命中，窗口内无旁证；引用前需人工确认', cls: 'bg-orange-500/15 text-orange-300 ring-orange-500/40' },
} as const;

function fmtTime(tsMs: number) {
  const d = new Date(tsMs);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function rowClass(f: PcapFrame, centerIdx: number | null): string {
  if (centerIdx !== null && f.index === centerIdx) return 'frame-row-center';
  if (f.status.some((s) => ['rst', 'deauth', 'zero-window', 'tls-alert', 'timeout'].includes(s))) return 'frame-row-critical';
  if (f.status.length) return 'frame-row-warning';
  return 'frame-row-ok';
}

export function ContextInspector() {
  const { state, dispatch } = useAnalysis();
  const [exporting, setExporting] = useState(false);
  // 行内展开（固定高度摘要区）与放大详情弹窗各自独立：展开看快速字段，放大看全量 hex
  const [expandedIdx, setExpandedIdx] = useState<number | null>(null);
  const [detailIdx, setDetailIdx] = useState<number | null>(null);
  const anomaly = useMemo(
    () => anomalyById(state.summary?.anomalies ?? [], state.selectedAnomalyId),
    [state.summary, state.selectedAnomalyId],
  );

  const ctxFrames = useMemo(() => {
    if (!anomaly) return [];
    const list: PcapFrame[] = [];
    for (let i = anomaly.contextStart; i <= anomaly.contextEnd; i++) {
      const f = state.byIdx.get(i);
      if (f) list.push(f);
    }
    return list;
  }, [anomaly, state.byIdx]);

  // Hook 必须无条件调用：treeOpen 与协议树懒解码不能放在 early-return 之后，
  // 否则「未选择 → 已选择」切换时 hook 数量变化触发 Rendered more hooks 崩溃
  const centerFrame = anomaly ? state.byIdx.get(anomaly.frameIndex) : undefined;
  // 上下文帧表里点选某一行后，协议树与高亮跟随该帧（原先 SELECT_FRAME 没有任何消费方，
  // 点击只改状态、界面毫无反应）。未点选时仍以异常中心帧为准。
  const activeFrame =
    anomaly && state.selectedFrameIndex !== null
      ? state.byIdx.get(state.selectedFrameIndex) ?? centerFrame
      : centerFrame;
  const [treeOpen, setTreeOpen] = useState(false); // 协议树默认收起，点击标题栏再展开
  const [asyncDissect, setAsyncDissect] = useState<DissectInfo | null>(null);
  // 流式判定统一走 isStreamingSession：单文件 fileHandle 与超大文件夹（无内存字节的 File 源）都算，
  // 否则文件夹流式会话会落进内存分支、用空字节解码协议树
  const streaming = isStreamingSession(state);
  const multi = state.sourceFiles.length > 0;
  if (import.meta.env.DEV && streaming && !state.fileHandle) {
    console.log('[ContextInspector] 文件夹流式会话：协议树按 sourceFileId 切片读取', state.sourceFiles.length, '个源');
  }

  // 排查日志：确认点选上下文帧确实改写了 selectedFrameIndex（该状态此前没有消费方，
  // 点击只改 store、界面无反馈，属「无效点击」；现在它驱动协议树与行高亮）
  const selectFrame = (index: number | null) => {
    if (import.meta.env.DEV) console.log('[ContextInspector] 切换查看帧', { from: state.selectedFrameIndex, to: index });
    dispatch({ type: 'SELECT_FRAME', index });
  };

  // 内存模式：同步懒解码（沿用缓存的 dissect 结果）；多文件会话按 sourceFileId 路由取字节
  const syncDissect = useMemo(() => {
    if (!activeFrame || streaming) return null;
    const read = multi ? frameReaderMulti(state.sourceFiles) : frameReader(state.source);
    const d = ensureDissect(activeFrame, read);
    return d;
  }, [activeFrame, state.source, state.sourceFiles, streaming, multi, anomaly?.id]);

  // 流式模式：帧字节按需读盘后懒解码；优先复用扫描阶段已缓存的 dissect
  useEffect(() => {
    if (!streaming || !activeFrame) { setAsyncDissect(null); return; }
    let cancelled = false;
    const reader = frameReaderAsync(state);
    if (!reader) { setAsyncDissect(null); return; }
    void (async () => {
      try {
        const bytes = await reader(activeFrame);
        if (cancelled) return;
        if (!bytes) { console.warn('[ContextInspector] stream read failed for frame', activeFrame.index); setAsyncDissect(null); return; }
        const d = activeFrame.dissect ?? ensureDissect(activeFrame, () => bytes);
        if (!cancelled) setAsyncDissect(d ?? null);
      } catch (e) {
        console.error('[ContextInspector] stream dissect failed', e);
        if (!cancelled) setAsyncDissect(null);
      }
    })();
    return () => { cancelled = true; };
  }, [streaming, activeFrame, state, anomaly?.id]);

  const dissect = streaming ? asyncDissect : syncDissect;

  if (!state.summary) return null;

  // 未选中时不再留一块 420px 的空白占位：改为会话概览（范围 / 指标 / 异常构成），
  // 让人不点也能先看清全局，点开明细后仍回到检查器本体
  if (!anomaly) return <InspectorOverview />;

  const sev = SEV_META[anomaly.severity];
  const meta = FRAME_STATUS_META[anomaly.type as FrameStatus] ?? FRAME_STATUS_META['retransmit'];
  const basis = basisOf(anomaly.type as FrameStatus);

  const handleExport = () => {
    if ((!state.source && !state.fileHandle && !state.sourceFiles.length) || !ctxFrames.length) return;
    setExporting(true);
    void (async () => {
      try {
        // 流式会话经 buildContextPcap 按需读盘；内存会话内部直接切片，行为不变
        const blob = await buildContextPcap(state, ctxFrames);
        if (!blob) throw new Error('无可导出的帧数据');
        const name = `ctx_${anomaly.id}_frame${anomaly.frameIndex}_${fmtTime(anomaly.tsMs).replace(/[:.]/g, '-')}.pcap`;
        const out = await outputArtifact(blob, name, 'context-pcap');
        toast.success(`已导出上下文窗口（${ctxFrames.length} 帧）`, {
          description: out.mode === 'written' ? `已写入结果输出目录：${out.fileName}` : name,
        });
      } catch (e) {
        toast.error('导出失败', { description: e instanceof Error ? e.message : String(e) });
      } finally {
        setExporting(false);
      }
    })();
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* 结论卡 */}
      <div className="shrink-0 border-b border-border/70 p-3">
        <div className="mb-2 flex items-center gap-2">
          <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold ring-1 ${sev.cls}`}>{sev.label}</span>
          {(() => {
            const c = CONF_META[anomaly.confidence ?? 'low'];
            return (
              <span className={`rounded px-1.5 py-0.5 text-[10px] font-medium ring-1 ${c.cls}`} title={c.hint}>
                {c.label}
              </span>
            );
          })()}
          <span className="font-hex text-[11px] text-muted-foreground">{anomaly.id}</span>
          <span className="ml-auto font-hex text-[11px] text-muted-foreground">{fmtTime(anomaly.tsMs)}</span>
        </div>
        <h3 className="flex items-center gap-1.5 text-[13px] font-bold text-foreground">
          <TriangleAlert size={14} style={{ color: meta.color }} />
          {anomaly.title}
        </h3>
        <p className="mt-1.5 rounded border-l-2 bg-card/70 px-2.5 py-2 text-[11.5px] leading-relaxed text-foreground/90"
          style={{ borderColor: meta.color }}>
          {anomaly.conclusion}
        </p>
        <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted-foreground">
          <span className="font-semibold text-foreground/70">证据映射：</span>{anomaly.evidence}
        </p>
        {/* 依据帧：结论要能逐帧回溯。点击直接跳到该帧的协议解码，而不是让用户自己翻窗口 */}
        {(anomaly.evidenceFrames?.length ?? 0) > 0 && (
          <div className="mt-1.5 flex flex-wrap items-center gap-1">
            <span className="text-[10px] font-semibold text-foreground/70">依据帧：</span>
            {anomaly.evidenceFrames!.map((idx) => (
              <button
                key={idx}
                onClick={() => selectFrame(state.selectedFrameIndex === idx ? null : idx)}
                className={`rounded px-1 py-px font-hex text-[10px] transition-colors duration-150 ${
                  state.selectedFrameIndex === idx
                    ? 'bg-primary/25 text-primary ring-1 ring-primary/50'
                    : 'bg-secondary/60 text-foreground/80 hover:bg-accent'
                }`}
                title={`跳到帧 #${idx} 的协议解码`}
                aria-label={`查看依据帧 #${idx}`}
              >
                #{idx}
              </button>
            ))}
          </div>
        )}
        {anomaly.riskNote && (
          <p className="mt-1.5 rounded bg-orange-500/8 px-2 py-1.5 text-[10.5px] leading-relaxed text-orange-300/90 ring-1 ring-orange-500/25">
            <span className="font-semibold">误报风险：</span>{anomaly.riskNote}
          </p>
        )}
        {basis && (
          <div className="mt-2 rounded border border-border/60 bg-secondary/30 px-2.5 py-2">
            <p className="mb-1 flex items-center gap-1 text-[10px] font-semibold tracking-wide text-muted-foreground">
              <BookMarked size={11} className="text-primary" />
              协议依据
            </p>
            <p className="font-hex text-[10.5px] leading-relaxed text-foreground/85">{basis.spec}</p>
            <p className="mt-1 text-[10.5px] leading-relaxed text-muted-foreground">
              <span className="text-foreground/60">机制：</span>{basis.mechanism}
            </p>
            <p className="mt-0.5 text-[10.5px] leading-relaxed text-muted-foreground">
              <span className="text-foreground/60">判定口径：</span>{basis.criterion}
            </p>
          </div>
        )}
        <button
          onClick={handleExport}
          disabled={exporting || !ctxFrames.length}
          className="mt-2.5 flex w-full items-center justify-center gap-1.5 rounded bg-primary px-3 py-1.5 text-[12px] font-semibold text-primary-foreground transition-colors duration-150 hover:bg-primary/85 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Download size={13} />
          {exporting ? '正在打包…' : `导出上下文小 pcap（${ctxFrames.length} 帧）`}
        </button>
      </div>

      {/* 中心帧协议树 */}
      {dissect && (
        <div className="shrink-0 border-t border-border/60">
          <button
            onClick={() => setTreeOpen((v) => !v)}
            className="flex w-full items-center gap-1.5 px-3 py-1.5 text-left transition-colors duration-150 hover:bg-accent/40"
          >
            {treeOpen ? <ChevronDown size={12} className="text-primary" /> : <ChevronRight size={12} className="text-muted-foreground" />}
            <TreeDeciduous size={12} className="text-primary" />
            <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
              协议解码 · 帧 #{activeFrame?.index ?? anomaly.frameIndex}
            </span>
            <span className="ml-auto truncate font-hex text-[10px] text-muted-foreground">
              {dissect.layers.slice(-3).join(' → ')}
            </span>
          </button>
          {treeOpen && (
            <div className="thin-scroll max-h-44 overflow-y-auto px-3 pb-2">
              <div className="mb-1.5 flex flex-wrap items-center gap-1">
                {dissect.layers.map((l, i) => (
                  <span key={i} className="flex items-center gap-1">
                    {i > 0 && <span className="text-[9px] text-muted-foreground/60">›</span>}
                    <span className="rounded bg-secondary/70 px-1.5 py-px text-[10px] font-medium text-foreground/85">{l}</span>
                  </span>
                ))}
              </div>
              <table className="w-full border-collapse text-[10.5px]">
                <tbody>
                  {dissect.fields.map((fd, i) => (
                    <tr key={i} className="border-b border-border/20 last:border-0">
                      <td className="whitespace-nowrap py-0.5 pr-3 align-top text-muted-foreground">{fd.name}</td>
                      <td className="font-hex break-all py-0.5 align-top text-foreground/90">{fd.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* 上下文帧窗口列表 */}
      <div className="flex shrink-0 items-center justify-between px-3 pt-2.5 pb-1">
        <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
          上下文帧窗口 #{anomaly.contextStart} – #{anomaly.contextEnd}
        </span>
        {state.selectedFrameIndex !== null ? (
          <button
            onClick={() => dispatch({ type: 'SELECT_FRAME', index: null })}
            className="rounded px-1.5 py-0.5 font-hex text-[10px] text-primary ring-1 ring-primary/40 transition-colors duration-150 hover:bg-primary/15"
            aria-label="回到异常中心帧"
          >
            已看 #{state.selectedFrameIndex} · 回到中心帧 #{anomaly.frameIndex}
          </button>
        ) : (
          <span className="font-hex text-[10px] text-muted-foreground">中心帧 #{anomaly.frameIndex} · 点击任意行查看该帧解码</span>
        )}
      </div>
      <div className="thin-scroll min-h-0 flex-1 overflow-y-auto px-2 pb-3">
        {ctxFrames.length === 0 ? (
          <div className="flex flex-col items-center gap-2 py-10 text-muted-foreground">
            <PackageOpen size={18} />
            <p className="text-[11px]">该窗口内无可展示的帧</p>
          </div>
        ) : (
          <table className="w-full border-collapse text-[11px]">
            <thead>
              <tr className="sticky top-0 z-10 bg-card text-left text-[10px] text-muted-foreground">
                <th className="px-1.5 py-1 font-medium">#</th>
                <th className="px-1.5 py-1 font-medium">时间</th>
                <th className="px-1.5 py-1 font-medium">方向</th>
                <th className="px-1.5 py-1 font-medium">摘要</th>
                <th className="px-1.5 py-1 font-medium">状态</th>
                <th className="px-1.5 py-1 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {ctxFrames.map((f) => (
                <FrameRow
                  key={f.index}
                  f={f}
                  isCenter={(activeFrame?.index ?? null) === f.index}
                  isSelected={state.selectedFrameIndex === f.index}
                  expanded={expandedIdx === f.index}
                  onSelect={() => selectFrame(state.selectedFrameIndex === f.index ? null : f.index)}
                  onToggleExpand={() => setExpandedIdx((v) => (v === f.index ? null : f.index))}
                  onZoom={() => setDetailIdx(f.index)}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>
      <FrameDetailDialog
        open={detailIdx !== null}
        onOpenChange={(v) => { if (!v) setDetailIdx(null); }}
        frame={detailIdx !== null ? state.byIdx.get(detailIdx) ?? null : null}
      />
    </div>
  );
}

/** 上下文帧行：点击切查看帧；行尾「展开」在下方插入固定高度摘要区，「放大」打开完整详情弹窗 */
function FrameRow({
  f, isCenter, isSelected, expanded, onSelect, onToggleExpand, onZoom,
}: {
  f: PcapFrame;
  isCenter: boolean;
  isSelected: boolean;
  expanded: boolean;
  onSelect: () => void;
  onToggleExpand: () => void;
  onZoom: () => void;
}) {
  return (
    <>
      <tr
        // 再次点击同一行 = 取消选中，回到异常中心帧
        onClick={onSelect}
        className={`cursor-pointer border-b border-border/30 transition-colors duration-100 hover:bg-accent/40 ${rowClass(f, isCenter ? f.index : null)} ${
          isSelected ? 'shadow-[inset_0_0_0_1px_var(--color-primary)]' : ''
        }`}
      >
        <td className="px-1.5 py-1 font-hex text-muted-foreground">{f.index}</td>
        <td className="px-1.5 py-1 font-hex whitespace-nowrap text-foreground/80">{fmtTime(f.tsMs)}</td>
        <td className="px-1.5 py-1">
          <span className={f.dir === 'ul' ? 'text-emerald-400' : f.dir === 'dl' ? 'text-sky-400' : 'text-muted-foreground'}>
            {f.dir === 'ul' ? '↑上行' : f.dir === 'dl' ? '↓下行' : '—'}
          </span>
        </td>
        <td className="max-w-[120px] truncate px-1.5 py-1 text-foreground/85" title={f.serviceHint}>
          {f.serviceHint ?? (f.ssid ? `Beacon · ${f.ssid}` : '802.11')}
        </td>
        <td className="px-1.5 py-1">
          <span className="flex flex-wrap gap-1">
            {f.status.slice(0, 2).map((st) => (
              <StatusBadge key={st} status={st} className="!px-1 !py-px !text-[9px]" />
            ))}
          </span>
        </td>
        <td className="whitespace-nowrap px-1 py-1 text-right">
          <span className="inline-flex items-center gap-0.5">
            <button
              onClick={(ev) => { ev.stopPropagation(); onToggleExpand(); }}
              aria-expanded={expanded}
              aria-label={expanded ? `收起帧 #${f.index} 摘要` : `展开帧 #${f.index} 摘要`}
              title={expanded ? '收起原始数据摘要' : '展开头字段与 hex 摘要'}
              className={`rounded px-1 py-px font-hex text-[9.5px] transition-colors ${
                expanded ? 'bg-primary/20 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-secondary hover:text-foreground'
              }`}
            >
              {expanded ? '收起' : '展开'}
            </button>
            <button
              onClick={(ev) => { ev.stopPropagation(); onZoom(); }}
              aria-label={`放大查看帧 #${f.index} 详情`}
              title="放大查看协议树、头部字段明细与全量 hex dump"
              className="rounded p-0.5 text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
            >
              <Maximize2 size={11} />
            </button>
          </span>
        </td>
      </tr>
      {expanded && <FrameSummaryRow f={f} />}
    </>
  );
}

/** 行内摘要：固定高度（max-h + overflow），避免撑破表格布局；只放最关键的头字段与前 64 字节 */
function FrameSummaryRow({ f }: { f: PcapFrame }) {
  const { status, bytes } = useFrameBytes(f.index);
  const d11 = bytes ? dot11Start(bytes, f.linktype) : -1;
  const dump = useMemo(() => bytesToHexDump(bytes, { maxBytes: 64 }), [bytes]);
  const fields: Array<[string, string]> = [];
  if (f.channel !== undefined) fields.push(['信道', `ch${f.channel}${f.channelFreqMHz ? ` / ${f.channelFreqMHz}MHz` : ''}`]);
  if (f.signalDbmHint !== undefined) fields.push(['信号', `${f.signalDbmHint} dBm`]);
  if (f.rateKbps) fields.push(['速率', `${f.rateKbps} kbps`]);
  if (f.chanWidthMHz) fields.push(['带宽', `${f.chanWidthMHz} MHz`]);
  if (f.addr2) fields.push(['TA', f.addr2]);
  if (f.addr1) fields.push(['RA', f.addr1]);
  if (f.seq !== undefined) fields.push(['seq', String(f.seq)]);
  if (f.qosTid !== undefined) fields.push(['TID', String(f.qosTid)]);
  fields.push(['retry', f.retry ? '1' : '0']);
  if (f.ampdu) fields.push(['A-MPDU', '聚合']);
  if (f.fcsError) fields.push(['FCS', '错误']);
  return (
    <tr className="border-b border-border/30 bg-background/60">
      <td colSpan={6} className="px-2 py-1.5">
        <div className="grid gap-2 md:grid-cols-[minmax(0,220px)_minmax(0,1fr)]">
          <div className="thin-scroll max-h-24 overflow-y-auto">
            <table className="w-full border-collapse text-[10px]">
              <tbody>
                {fields.map(([k, v]) => (
                  <tr key={k}>
                    <td className="whitespace-nowrap py-px pr-2 align-top text-muted-foreground">{k}</td>
                    <td className="break-all py-px align-top font-hex text-foreground/90">{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="thin-scroll max-h-24 overflow-auto rounded border border-border/40 bg-background/70 p-1.5">
            {status === 'loading' ? (
              <p className="font-hex text-[10px] text-muted-foreground">正在从磁盘读取该帧原始字节…</p>
            ) : dump.rows.length ? (
              <table className="border-collapse font-hex text-[10px] leading-relaxed">
                <tbody>
                  {dump.rows.map((r) => (
                    <tr key={r.offset}>
                      <td className="pr-2 align-top text-muted-foreground/70">{fmtOffset(r.offset)}</td>
                      <td className="whitespace-pre pr-3 align-top text-foreground/90">{r.hex}</td>
                      <td className="whitespace-pre align-top text-emerald-400/80">|{r.ascii}|</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="text-[10px] text-amber-400/85">原始字节不可用（源文件已释放或该帧未入索引）。</p>
            )}
            {d11 > 0 && (
              <p className="mt-1 text-[9px] text-muted-foreground/70">802.11 帧头起于第 {d11} 字节（Radiotap/Prism 头之后）</p>
            )}
          </div>
        </div>
      </td>
    </tr>
  );
}
