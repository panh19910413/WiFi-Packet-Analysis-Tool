// ============ 结果输出统一出口：所有分析产物（pcap/ZIP/CSV）经此落盘 ============
// 定位：PC 端本地排障工作台，结果输出目录是「分析产物」的统一去处；
// 未配置目录或权限被拒时回退浏览器下载，保证任何环境都能拿到结果。
import { saveBackupZip } from './backup-store';
import { downloadBlob } from './pcap-export';

export type OutputKind = 'context-zip' | 'context-pcap' | 'report-csv' | 'report-html' | 'compare-csv' | 'demo-pcap' | 'decrypted-pcap' | 'archive-zip' | 'event-slice';

const KIND_LABEL: Record<OutputKind, string> = {
  'context-zip': '异常上下文批量备份',
  'context-pcap': '单异常点上下文窗口',
  'report-csv': '诊断报告',
  'report-html': '完整诊断报告（单文件 HTML）',
  'compare-csv': '双抓包对比（按 AP 对齐 CSV）',
  'demo-pcap': '演示抓包样本',
  'decrypted-pcap': '解密明文帧',
  'archive-zip': '整案归档（事件/切片/报告/清单）',
  'event-slice': '事件窗口切片',
};

export interface OutputResult {
  /** 实际落盘文件名（同名冲突时可能带序号） */
  fileName: string;
  /** written = 写入结果输出目录；download = 回退浏览器下载 */
  mode: 'written' | 'download';
}

/** 把 Blob 作为一类分析产物输出：优先写结果输出目录，失败回退浏览器下载 */
export async function outputArtifact(blob: Blob, name: string, kind: OutputKind): Promise<OutputResult> {
  const saved = await saveBackupZip(blob, name);
  if (saved) return { fileName: saved, mode: 'written' };
  downloadBlob(blob, name);
  return { fileName: name, mode: 'download' };
}

export function outputKindLabel(kind: OutputKind): string {
  return KIND_LABEL[kind];
}
