// ============ 诊断报告 CSV：当前会话异常点清单（Excel 友好，BOM + CRLF）============
import type { AnalysisSummary, AnomalyPoint } from '@/types/pcap';
import { FRAME_STATUS_META, STATUS_LAYER_META, statusLayer } from '@/types/pcap';

const SEV_LABEL = { critical: '严重', warning: '警告', info: '提示' } as const;

function esc(v: string): string {
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

function fmtClock(tsMs: number): string {
  if (!tsMs) return '';
  const d = new Date(tsMs);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

/** 生成 UTF-8 BOM CSV Blob；无异常点时仅含表头 */
export function buildAnomalyCsv(summary: AnalysisSummary, anomalies: AnomalyPoint[]): Blob {
  const flowById = new Map(summary.flows.map((f) => [f.id, f]));
  // 「协议层」单独成列，Excel 里能直接按层做透视；层序与批量导出条一致
  const header = ['编号', '严重度', '协议层', '异常类型', '时间戳', 'STA MAC', 'AP MAC', '问题帧', '上下文帧', '结论', '证据摘要'];
  const rows = anomalies.map((a) => {
    const meta = FRAME_STATUS_META[a.type];
    const flow = flowById.get(a.flowId);
    return [
      a.id,
      SEV_LABEL[a.severity],
      STATUS_LAYER_META[statusLayer(a.type)].label,
      meta?.label ?? String(a.type),
      fmtClock(a.tsMs),
      flow?.staMac ?? '',
      flow?.apMac ?? '',
      `#${a.frameIndex}`,
      `#${a.contextStart}-${a.contextEnd}`,
      a.title,
      a.evidence,
    ].map(esc).join(',');
  });
  const csv = [header.join(','), ...rows].join('\r\n') + '\r\n';
  return new Blob([new Uint8Array([0xef, 0xbb, 0xbf]), csv], { type: 'text/csv;charset=utf-8' });
}
