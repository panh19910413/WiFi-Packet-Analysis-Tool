// ============ 批量导出：全部异常点上下文 → 小 pcap 打包 ZIP（流式分片，兼容内存/磁盘两种会话）============
import { useMemo, useRef, useState } from 'react';
import { Archive, Braces, CheckCircle2, FileSpreadsheet, FileText, Loader2, PackageOpen, Table2 } from 'lucide-react';
import { toast } from 'sonner';
import { useAnalysis, buildContextPcap } from '@/lib/analysis-store';
import { resolveScope } from '@/lib/scope';
import { isStreamingSession } from '@/lib/multi-file';
import { ZipBuilder } from '@/lib/pcap-export';
import { outputArtifact } from '@/lib/output-store';
import { buildAnomalyCsv } from '@/lib/report-export';
import { buildHtmlReport } from '@/lib/html-report';
import { buildMetrics, buildMetricsCsv, buildMetricsJson, metricsSummaryText } from '@/lib/metrics-export';
import { STATUS_LAYER_META, STATUS_LAYER_OF, type AnomalyPoint, type PcapFrame } from '@/types/pcap';

type Phase = 'idle' | 'working' | 'done';
type GroupKey = keyof typeof STATUS_LAYER_META;

// 层名与形状统一取自契约 STATUS_LAYER_META：这里曾自己拼一份 GROUP_LABEL + GROUPS_OF，
// 与 STATUS_GROUPS 是两份真相，漂移后分组会静默错位

/** 每处理多少个异常点让出一次主线程（保持进度条与 UI 响应） */
const YIELD_EVERY = 16;

const shortMac = (m: string) => m.replace(/:/g, '').slice(-6).toUpperCase();

/** 从帧列表构建单个异常点的上下文子 pcap（frames 按 index 升序，二分定位窗口，避免逐点全量 filter） */
function contextFrames(frames: PcapFrame[], a: AnomalyPoint): PcapFrame[] {
  let lo = 0, hi = frames.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (frames[mid].index < a.contextStart) lo = mid + 1; else hi = mid;
  }
  const out: PcapFrame[] = [];
  for (let i = lo; i < frames.length && frames[i].index <= a.contextEnd; i++) out.push(frames[i]);
  return out;
}

export function BatchExportBar() {
  const { state } = useAnalysis();
  const [phase, setPhase] = useState<Phase>('idle');
  const [progress, setProgress] = useState({ done: 0, total: 0 });
  const [backupCount, setBackupCount] = useState(0);
  const [savedTo, setSavedTo] = useState<string | null>(null);
  const [groups, setGroups] = useState<Set<GroupKey>>(new Set(['radio', 'mgmt', 'transport', 'app']));
  const cancelRef = useRef(false);

  // 导出集合必须与中栏列表同口径：统一走 resolveScope（全会话 / 某 AP / 单条流）。
  // 原先直接取 summary.anomalies 全量，选中 AP 后中栏 4223 个异常点、这里却写「共 5000 个异常点」，
  // 还把别的 AP 的上下文窗口一起打包进 ZIP。
  const scope = useMemo(
    () => resolveScope(
      state.summary?.flows ?? [],
      state.summary?.anomalies ?? [],
      state.targetGroups,
      state.activeGroupId,
      state.selectedFlowId,
      state.summary?.totalFrames,
    ),
    [state.summary, state.targetGroups, state.activeGroupId, state.selectedFlowId],
  );
  const anomalies = scope.anomalies;
  const selected = useMemo(
    () => anomalies.filter((a) => groups.has(STATUS_LAYER_OF[a.type] ?? 'transport')),
    [anomalies, groups],
  );
  // 真实窗口统计：逐点 ±帧数取中位数，不再用 anomalies[0] 估算
  const windowHalf = useMemo(() => {
    if (!selected.length) return 0;
    const spans = selected.map((a) => Math.max(1, a.contextEnd - a.contextStart + 1)).sort((x, y) => x - y);
    return Math.round(spans[Math.floor(spans.length / 2)] / 2);
  }, [selected]);
  const flowLabel = useMemo(() => {
    const map = new Map<string, string>();
    for (const fl of state.summary?.flows ?? []) {
      map.set(fl.id, `${shortMac(fl.staMac)}→${shortMac(fl.apMac)}`);
    }
    return map;
  }, [state.summary]);

  if (!state.summary) return null;

  async function exportAll() {
    if (!state.summary) return;
    if (!state.source && !state.fileHandle && !state.sourceFiles.length) return;
    if (import.meta.env.DEV) {
      // 排查口径问题时先看这一行：导出范围与集合大小必须与中栏表头一致
      console.log('[batch-export] 导出范围', {
        scope: scope.narrowed ? scope.label : '全会话',
        anomalies: anomalies.length,
        selected: selected.length,
      });
    }
    cancelRef.current = false;
    setPhase('working');
    setProgress({ done: 0, total: selected.length });
    try {
      const zb = new ZipBuilder();
      let i = 0;
      for (const a of selected) {
        if (cancelRef.current) {
          // 取消后必须一并清掉上一轮的产物信息，否则再进来会混用旧的「已写入 X 个窗口」
          if (import.meta.env.DEV) console.log('[batch-export] 用户取消，已处理', i, '个窗口');
          setPhase('idle');
          setSavedTo(null);
          setBackupCount(0);
          setProgress({ done: 0, total: 0 });
          return;
        }
        const list = contextFrames(state.frames, a);
        // 内存会话直接切片；流式会话按需读盘取连续区间后重建
        const blob = await buildContextPcap(state, list);
        if (!blob) {
          console.warn('[batch-export] skip empty window', a.id);
          continue;
        }
        const name = `ctx_${a.id}_${flowLabel.get(a.flowId) ?? 'global'}_f${a.contextStart}-${a.contextEnd}.pcap`;
        await zb.add(name, blob);
        i++;
        if (i % YIELD_EVERY === 0 || i === selected.length) {
          setProgress({ done: i, total: selected.length });
          // 让出主线程，避免大文件同步打包卡 UI
          await new Promise((r) => setTimeout(r, 0));
        }
      }
      const zip = zb.finalize();
      const base = state.summary.fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
      // 文件名带上范围后缀：只导某个 AP 时，产物不该看起来和全会话备份一样
      const zipName = `${base}${scope.narrowed ? '_scoped' : ''}_anomaly_contexts.zip`;
      // 统一走结果输出出口：已配置目录直写，否则回退浏览器下载
      const out = await outputArtifact(zip, zipName, 'context-zip');
      setSavedTo(out.mode === 'written' ? out.fileName : null);
      setBackupCount(i);
      setPhase('done');
    } catch (e) {
      // 失败必须让用户看到：原先只 console.error + 回 idle，进度条静默消失，用户以为导出成功
      console.error('[batch-export] failed', e);
      toast.error('批量导出失败', { description: e instanceof Error ? e.message : String(e) });
      setPhase('idle');
      setProgress({ done: 0, total: 0 });
    }
  }

  async function exportCsv() {
    if (!state.summary) return;
    const base = state.summary.fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
    const csv = buildAnomalyCsv(state.summary, selected);
    try {
      await outputArtifact(csv, `${base}${scope.narrowed ? '_scoped' : ''}_diagnosis_report.csv`, 'report-csv');
    } catch (e) {
      console.error('[batch-export] csv failed', e);
      toast.error('诊断报告导出失败', { description: e instanceof Error ? e.message : String(e) });
    }
  }

  /** 按 STA/流导出指标：CSV 给白盒测试人员直接看表，JSON 给脚本二次处理 */
  async function exportMetrics(kind: 'csv' | 'json') {
    if (!state.summary) return;
    const base = state.summary.fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
    try {
      const bundle = buildMetrics(state.summary, state.frames, state.utilization);
      const blob = kind === 'csv' ? buildMetricsCsv(bundle) : buildMetricsJson(state.summary, bundle);
      const out = await outputArtifact(blob, `${base}_metrics.${kind}`, 'report-csv');
      toast.success(`指标表已导出（${metricsSummaryText(bundle)}）`, {
        description: out.mode === 'written' ? `已写入「${out.fileName}」` : '已通过浏览器下载',
      });
    } catch (e) {
      console.error('[batch-export] metrics failed', e);
      toast.error('指标表导出失败', { description: e instanceof Error ? e.message : String(e) });
    }
  }

  /** 完整诊断报告：把结论、可信度、依据帧、误报风险、事件时间线、AP 压力与方法论局限串成一份可直接转发的单文件 */
  async function exportHtmlReport() {
    if (!state.summary) return;
    const base = state.summary.fileName.replace(/\.(pcap|pcapng|cap)$/i, '');
    try {
      const blob = buildHtmlReport({
        summary: state.summary,
        anomalies: selected,
        utilization: state.utilization,
        events: state.events,
        decrypted: { decrypted: state.decryption.decryptedCount, encrypted: state.decryption.encryptedTotal },
      });
      const out = await outputArtifact(blob, `${base}_diagnosis_report.html`, 'report-html');
      toast.success(`已生成完整诊断报告（${selected.length} 条结论）`, {
        description: out.mode === 'written' ? `已写入「${out.fileName}」` : '已通过浏览器下载，可直接邮件转发',
      });
    } catch (e) {
      console.error('[batch-export] html report failed', e);
      toast.error('完整报告生成失败', { description: e instanceof Error ? e.message : String(e) });
    }
  }

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-border/70 bg-card/70 px-3 py-2">
      <div className="grid size-7 shrink-0 place-items-center rounded bg-primary/12 ring-1 ring-primary/35">
        <Archive size={14} className="text-primary" />
      </div>
      {/* 说明区：窄屏下独占一行（basis-full），避免与右侧按钮挤在同一行互相压盖 */}
      <div className="min-w-0 flex-1 basis-full sm:basis-0">
        <p className="truncate text-[12px] font-semibold leading-tight">异常上下文批量备份</p>
        {phase === 'working' ? (
          <div className="mt-0.5 flex items-center gap-2">
            <div className="h-1 w-32 overflow-hidden rounded-full bg-secondary">
              <div
                className="h-full rounded-full bg-primary transition-[width] duration-150"
                style={{ width: progress.total ? `${Math.round((progress.done / progress.total) * 100)}%` : '0%' }}
              />
            </div>
            <span className="font-hex text-[10.5px] text-muted-foreground">{progress.done}/{progress.total}</span>
          </div>
        ) : (
          <p className="text-[10.5px] leading-tight text-muted-foreground">
            {/* 范围语义写在数字旁边：全会话 / 当前 AP / 当前流，避免与顶栏的会话总量当成同一口径 */}
            <span
              className={scope.narrowed ? 'font-semibold text-primary' : ''}
              title={scope.narrowed ? `仅导出「${scope.label}」下的异常点` : '未选择 AP/流，导出整个会话的异常点'}
            >
              {scope.narrowed ? `当前范围 ${scope.label}` : '全会话'}
            </span>
            {' · '}
            共 {anomalies.length} 个异常点 · 已选 {selected.length} 个生成 ±{Math.max(1, windowHalf)} 帧窗口的小 pcap，打包 ZIP
            {isStreamingSession(state) ? '（流式模式：按需读盘）' : ''}
          </p>
        )}
      </div>
      {/* 按协议层分组过滤 */}
      <div className="flex shrink-0 items-center gap-1">
        {(Object.keys(STATUS_LAYER_META) as GroupKey[]).map((g) => (
          <button
            key={g}
            onClick={() =>
              setGroups((prev) => {
                const n = new Set(prev);
                if (n.has(g)) n.delete(g); else n.add(g);
                return n.size ? n : prev;
              })
            }
            className={`flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[10.5px] transition-colors duration-150 ${
              groups.has(g) ? 'bg-primary/15 text-primary ring-1 ring-primary/40' : 'text-muted-foreground hover:bg-secondary'
            }`}
            aria-pressed={groups.has(g)}
            aria-label={`${groups.has(g) ? '取消导出' : '加入导出'}${STATUS_LAYER_META[g].label}异常点`}
            title={`${STATUS_LAYER_META[g].label}异常点`}
          >
            {/* 形状与异常徽标里的层标记一致，用户能把这里的按钮和表格里的标记对上 */}
            <span
              aria-hidden="true"
              className="text-[11px] font-bold leading-none"
              style={{ color: STATUS_LAYER_META[g].glyphColor }}
            >
              {STATUS_LAYER_META[g].glyph}
            </span>
            {STATUS_LAYER_META[g].label}
          </button>
        ))}
      </div>
      {phase === 'done' && (
        <span className="flex shrink-0 items-center gap-1 whitespace-nowrap text-[11px] font-medium text-emerald-400">
          <CheckCircle2 size={13} />
          {savedTo ? `已写入「${savedTo}」共 ${backupCount} 个窗口` : `已备份 ${backupCount} 个窗口`}
        </span>
      )}
      <button
        onClick={exportCsv}
        disabled={selected.length === 0}
        title={`按${scope.narrowed ? '当前 AP/流范围与' : ''}当前协议层筛选导出异常点清单 CSV（Excel 可直接打开）`}
        className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-border/60 px-3 py-1.5 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40"
      >
        <FileSpreadsheet size={13} /> 诊断报告 CSV
      </button>
      <button
        onClick={exportHtmlReport}
        disabled={selected.length === 0}
        title="生成可直接发同事/客户的单文件诊断报告：结论 + 可信度 + 依据帧 + 误报风险 + 时间线 + AP 压力"
        className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-primary/50 bg-primary/10 px-3 py-1.5 text-[12px] font-semibold text-primary transition-colors hover:bg-primary/20 disabled:cursor-not-allowed disabled:opacity-40"
      >
        <FileText size={13} /> 完整诊断报告
      </button>
      <button
        onClick={() => void exportMetrics('csv')}
        title="按 STA-AP 流 / RTP 流 / AP 三类导出完整指标表（含空口时间、单帧空口 µs、丢包抖动、聚合率）"
        className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-border/60 px-3 py-1.5 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
      >
        <Table2 size={13} /> 指标表 CSV
      </button>
      <button
        onClick={() => void exportMetrics('json')}
        title="导出同一套指标的 JSON（带会话元信息），便于脚本核对与回归比对"
        className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-border/60 px-3 py-1.5 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
      >
        <Braces size={13} /> 指标 JSON
      </button>
      {phase === 'working' ? (
        <button
          onClick={() => { cancelRef.current = true; }}
          className="shrink-0 whitespace-nowrap rounded border border-border/60 px-3 py-1.5 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-secondary hover:text-foreground"
        >
          取消
        </button>
      ) : (
        <button
          onClick={exportAll}
          disabled={selected.length === 0}
          className="flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-primary/50 bg-primary/15 px-3 py-1.5 text-[12px] font-semibold text-primary transition-colors duration-200 hover:bg-primary/25 disabled:cursor-not-allowed disabled:opacity-40"
        >
          <PackageOpen size={13} /> 导出全部 ZIP
        </button>
      )}
      {phase === 'working' && <Loader2 size={13} className="shrink-0 animate-spin text-primary" />}
    </div>
  );
}

// 状态 → 层的反向映射已上提到契约（STATUS_LAYER_OF），此处不再维护第二份
